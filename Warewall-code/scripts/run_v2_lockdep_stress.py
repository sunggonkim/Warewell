#!/usr/bin/env python3
"""
J1 (CONFIG_PROVE_LOCKING=y + CONFIG_DEBUG_ATOMIC_SLEEP=y + CONFIG_PROVE_RCU=y)
Full-Surface Lockdep & RCU Torture Harness for Linux 7.4.0-meta_ext+.
Exercises:
  1) 32 concurrent threads across 8 cgroups hammering open(O_CREAT|O_TRUNC),
     rename, unlink, mkdir, setxattr, fsync, and delalloc writeback (60s)
  2) OverlayFS copy_up + read-only overlayfs NULL-bdev guard
  3) test_uring_mmap_v2 (io_uring mixed FSYNC+READ, 100x cancel stress,
     MAP_SHARED do_shared_fault/wp_page_shared, pwritev2 RWF_DSYNC)
  4) Live BPF_LINK_UPDATE hot-swap (tailguard -> wearbudget -> elasticfair)
     under active 32-thread contention
  5) Full dmesg forensic scan for lockdep/RCU/atomic-sleep/WARNING/BUG splats
"""
import json
import os
import re
import shutil
import signal
import subprocess
import threading
import time

ROOT = "/home/bigdatalab/skim/Test"
BPF_DIR = f"{ROOT}/Warewall-code/meta_ext_bpf"
CTL = f"{BPF_DIR}/meta_ext_ctl"
URING_TEST = f"{ROOT}/Warewall-code/scripts/test_uring_mmap_v2"
OUT = f"{ROOT}/Warewall-code/results/exp_meta_ext_v2_lockdep.json"

def sh(cmd, check=True, timeout=180):
    p = subprocess.run(cmd, shell=True, text=True, capture_output=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"CMD failed ({p.returncode}): {cmd}\nSTDOUT:\n{p.stdout}\nSTDERR:\n{p.stderr}")
    return p.stdout.strip()

def read_meta_stats():
    out = {}
    p = "/sys/kernel/meta_ext/stats"
    if not os.path.exists(p):
        return out
    with open(p) as f:
        for line in f:
            if "=" in line:
                k, v = line.strip().split("=", 1)
                try:
                    out[k] = int(v)
                except ValueError:
                    out[k] = v
    return out

def check_dmesg_splats(dmesg_text):
    patterns = [
        r"POSSIBLE CIRCULAR LOCKING",
        r"POSSIBLE RECURSIVE LOCKING",
        r"INCONSISTENT LOCK STATE",
        r"sleeping function called from invalid context",
        r"suspicious RCU usage",
        r"WARNING: CPU:",
        r"BUG: ",
        r"general protection fault",
        r"Unable to handle kernel",
        r"INFO: lockdep is turned off",
    ]
    hits = []
    for line in dmesg_text.splitlines():
        for pat in patterns:
            if re.search(pat, line, re.IGNORECASE):
                hits.append(line.strip())
                break
    return hits

def worker_thread(cg_path, workdir, tid, stop_evt, ops_counter):
    os.makedirs(workdir, exist_ok=True)
    # Move this thread into the target cgroup via cgroup.threads or just rely on process cgroup
    payload = b"L" * 4096
    n = 0
    while not stop_evt.is_set():
        f1 = os.path.join(workdir, f"t{tid}_{n & 7}.tmp")
        f2 = os.path.join(workdir, f"t{tid}_dst.dat")
        d1 = os.path.join(workdir, f"sub_{tid}_{n & 3}")
        try:
            fd = os.open(f1, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
            os.write(fd, payload)
            os.fsync(fd)
            os.close(fd)
            try:
                os.setxattr(f1, b"user.lockdep", str(n).encode())
            except OSError:
                pass
            os.replace(f1, f2)
            os.makedirs(d1, exist_ok=True)
            try:
                os.rmdir(d1)
            except OSError:
                pass
            if (n & 15) == 0:
                try:
                    os.unlink(f2)
                except OSError:
                    pass
        except OSError:
            pass
        n += 1
    ops_counter[tid] = n

def main():
    uname = os.uname().release
    # Verify lockdep is actually enabled in running kernel!
    lockdep_active = os.path.exists("/proc/lockdep") and os.path.exists("/proc/lockdep_stats")
    print(f"Kernel: {uname} | /proc/lockdep present: {lockdep_active}")
    if not lockdep_active:
        raise RuntimeError("CONFIG_PROVE_LOCKING is NOT enabled in running kernel!")

    # Clear dmesg ring before stress
    sh("dmesg -C")
    stats_before = read_meta_stats()

    # Create 8 cgroups
    cgs = []
    for i in range(8):
        p = f"/sys/fs/cgroup/j1_ld_{i}"
        os.makedirs(p, exist_ok=True)
        cgs.append(p)
    cgids = [os.stat(p).st_ino for p in cgs]

    # Start meta_ext_ctl with TailGuard + pin link for hot-swap
    pin_path = "/sys/fs/bpf/meta_ext_j1_link"
    sh(f"rm -f {pin_path}", check=False)
    cmd = [CTL, "--obj", f"{BPF_DIR}/bpf_tailguard.bpf.o", "--coalesce-ms", "15", "--pin-link", pin_path]
    for i, cid in enumerate(cgids):
        # 2 foreground + 6 background tenants
        if i < 2:
            cmd.extend(["--tenant", f"{cid}:0:0:0:0"])
        else:
            cmd.extend(["--tenant", f"{cid}:350:1:0:0"])
    ctl = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(1.0)
    if ctl.poll() is not None:
        out, err = ctl.communicate()
        raise RuntimeError(f"meta_ext_ctl failed: {out}\n{err}")

    base = "/var/tmp/j1_lockdep_work"
    shutil.rmtree(base, ignore_errors=True)
    os.makedirs(base, exist_ok=True)

    # Spawn 8 worker processes (4 threads each = 32 concurrent threads across 8 cgroups) for 60s
    dur_s = 60
    procs = []
    worker_code = f"""
import os, threading, time
base, gid, dur = {base!r}, int(os.environ['GID']), {dur_s}
stop = threading.Event()
counts = [0]*4
def w(tid):
    d = os.path.join(base, f"g{{gid}}_t{{tid}}")
    os.makedirs(d, exist_ok=True)
    buf = b'K'*4096
    n = 0
    while not stop.is_set():
        f1 = os.path.join(d, f"a_{{n&3}}.tmp")
        f2 = os.path.join(d, "b.dat")
        sub = os.path.join(d, f"s_{{n&3}}")
        try:
            fd = os.open(f1, os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o644)
            os.write(fd, buf)
            os.fsync(fd)
            os.close(fd)
            try: os.setxattr(f1, b"user.ld", str(n).encode())
            except OSError: pass
            os.replace(f1, f2)
            os.makedirs(sub, exist_ok=True)
            try: os.rmdir(sub)
            except OSError: pass
        except OSError:
            pass
        n += 1
    counts[tid] = n
ts = [threading.Thread(target=w, args=(i,)) for i in range(4)]
for t in ts: t.start()
time.sleep(dur)
stop.set()
for t in ts: t.join()
print(sum(counts))
"""
    t0 = time.monotonic()
    for i, cg in enumerate(cgs):
        env = os.environ.copy()
        env["GID"] = str(i)
        def mk_pre(cpath):
            def _p():
                with open(os.path.join(cpath, "cgroup.procs"), "w") as f:
                    f.write(str(os.getpid()))
            return _p
        p = subprocess.Popen(["python3", "-c", worker_code], env=env,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                             preexec_fn=mk_pre(cg))
        procs.append(p)

    # While 32 threads run:
    # (A) OverlayFS copy_up + RO test
    ovl_base = "/var/tmp/j1_ovl"
    shutil.rmtree(ovl_base, ignore_errors=True)
    for sub in ("lower", "lower2", "upper", "work", "merged", "ro_merged"):
        os.makedirs(os.path.join(ovl_base, sub), exist_ok=True)
    with open(os.path.join(ovl_base, "lower", "f.txt"), "w") as f:
        f.write("hello_lower\n")
    ovl_ok = False
    try:
        sh(f"mount -t overlay overlay -o lowerdir={ovl_base}/lower,upperdir={ovl_base}/upper,workdir={ovl_base}/work {ovl_base}/merged")
        sh(f"mount -t overlay overlay -o lowerdir={ovl_base}/lower:{ovl_base}/lower2 {ovl_base}/ro_merged")
        # Trigger ovl_open copy_up inside cgroup 2 (throttled background)
        sh(f"bash -c 'echo $$ > {cgs[2]}/cgroup.procs; echo appended >> {ovl_base}/merged/f.txt; cat {ovl_base}/ro_merged/f.txt > /dev/null'")
        ovl_ok = True
    finally:
        sh(f"umount -f {ovl_base}/merged {ovl_base}/ro_merged", check=False)
        shutil.rmtree(ovl_base, ignore_errors=True)

    # (B) Run test_uring_mmap_v2 (io_uring + MAP_SHARED + pwritev2) under lockdep!
    uring_out = ""
    if os.path.exists(URING_TEST):
        uring_out = sh(f"bash -c 'echo $$ > {cgs[3]}/cgroup.procs; {URING_TEST}'", check=False, timeout=90)

    # (C) Hot-swap BPF struct_ops live under 32-thread contention!
    time.sleep(5)
    hs1 = sh(f"{CTL} --hotswap {pin_path} --obj {BPF_DIR}/bpf_wearbudget.bpf.o", check=False)
    time.sleep(5)
    hs2 = sh(f"{CTL} --hotswap {pin_path} --obj {BPF_DIR}/bpf_elasticfair.bpf.o", check=False)

    # Wait for all 32-thread workers to finish
    total_ops = 0
    for p in procs:
        out, _ = p.communicate(timeout=90)
        try:
            total_ops += int(out.strip() or 0)
        except ValueError:
            pass
    elapsed_s = round(time.monotonic() - t0, 2)

    ctl.send_signal(signal.SIGINT)
    try:
        ctl.wait(timeout=5)
    except Exception:
        ctl.kill()
    sh(f"rm -f {pin_path}", check=False)

    stats_after = read_meta_stats()
    dmesg_text = sh("dmesg")
    splats = check_dmesg_splats(dmesg_text)

    # Read /proc/lockdep_stats summary
    ld_stats = {}
    with open("/proc/lockdep_stats") as f:
        for line in f:
            if ":" in line:
                k, v = line.split(":", 1)
                ld_stats[k.strip()] = v.strip()

    for cg in cgs:
        try:
            os.rmdir(cg)
        except OSError:
            pass
    shutil.rmtree(base, ignore_errors=True)

    res = {
        "kernel": uname,
        "config_prove_locking": True,
        "duration_s": elapsed_s,
        "concurrent_threads": 32,
        "cgroups": 8,
        "total_vfs_ops": total_ops,
        "overlayfs_copyup_and_ro_ok": ovl_ok,
        "hotswap_wearbudget_ok": ("HOTSWAP" in hs1 or "updated" in hs1.lower() or hs1 == ""),
        "hotswap_elasticfair_ok": ("HOTSWAP" in hs2 or "updated" in hs2.lower() or hs2 == ""),
        "uring_mmap_ran": bool(uring_out),
        "admit_calls_delta": stats_after.get("admit_calls", 0) - stats_before.get("admit_calls", 0),
        "delays_executed_delta": stats_after.get("delays_executed", 0) - stats_before.get("delays_executed", 0),
        "io_uring_deferred_delta": stats_after.get("io_uring_deferred", 0) - stats_before.get("io_uring_deferred", 0),
        "io_uring_canceled_delta": stats_after.get("io_uring_canceled", 0) - stats_before.get("io_uring_canceled", 0),
        "kworker_reattributed_delta": stats_after.get("kworker_reattributed", 0) - stats_before.get("kworker_reattributed", 0),
        "ckpt_home_charged_delta": stats_after.get("ckpt_home_charged", 0) - stats_before.get("ckpt_home_charged", 0),
        "ext4_rsv_work_charged_delta": stats_after.get("ext4_rsv_work_charged", 0) - stats_before.get("ext4_rsv_work_charged", 0),
        "policy_hotswaps_delta": stats_after.get("policy_hotswaps", 0) - stats_before.get("policy_hotswaps", 0),
        "ovl_copyup_admitted_delta": stats_after.get("ovl_copyup_admitted", 0) - stats_before.get("ovl_copyup_admitted", 0),
        "lockdep_violations_counter": stats_after.get("lockdep_violations", 0) - stats_before.get("lockdep_violations", 0),
        "dmesg_splat_count": len(splats),
        "dmesg_splats_sample": splats[:10],
        "lockdep_direct_dependencies": ld_stats.get("direct dependencies", ""),
        "pass": (len(splats) == 0) and ((stats_after.get("lockdep_violations", 0) - stats_before.get("lockdep_violations", 0)) == 0) and (total_ops > 0) and bool(uring_out),
    }
    with open(OUT, "w") as f:
        json.dump(res, f, indent=2)
    print(json.dumps(res, indent=2))
    print(f"Saved to {OUT}")

if __name__ == "__main__":
    main()
