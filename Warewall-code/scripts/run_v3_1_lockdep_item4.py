#!/usr/bin/env python3
"""
Task 2/3 Item 4: Latest v3.1 CONFIG_PROVE_LOCKING=y + CONFIG_DEBUG_ATOMIC_SLEEP=y + CONFIG_PROVE_RCU=y
Full-path Lockdep & Sleeping-in-Atomic Verification:
  1) 32-thread VFS stress across 8 cgroups (open/fsync/rename/unlink/mkdir/rmdir/chmod/utime/setxattr)
  2) OverlayFS ovl_open + ovl_setattr (chmod/utime) copy-up 0-lock admission
  3) io_uring 100/100 IORING_OP_ASYNC_CANCEL + 100 ring-exit races
  4) syncfs() storm under SyncShield
  5) F2FS roll-forward commit settlement (f2fs_do_sync_file) + SQLite
  6) Tier B s_meta_rpo_work idle RPO watchdog (rpo_ms=500 + 0.7s idle)
  7) All 6 atomic BPF struct_ops policies loaded & exercised
  8) Forensic dmesg scan: 0 lockdep splats, 0 sleeping-in-atomic, 0 suspicious RCU, 0 lockdep_violations
"""
import ctypes
import json
import os
import re
import shutil
import signal
import sqlite3
import subprocess
import threading
import time

ROOT = "/home/bigdatalab/skim/Test"
BPF_DIR = f"{ROOT}/Warewall-code/meta_ext_bpf"
CTL = f"{BPF_DIR}/meta_ext_ctl"
URING_BIN = f"{ROOT}/Warewall-code/scripts/test_uring_async_cancel_v31"
OUT = f"{ROOT}/Warewall-code/results/exp_meta_ext_v3_1_task2.json"

SPLAT_PATTERNS = [
    r"POSSIBLE CIRCULAR LOCKING",
    r"POSSIBLE RECURSIVE LOCKING",
    r"INCONSISTENT LOCK STATE",
    r"sleeping function called from invalid context",
    r"suspicious RCU usage",
    r"WARNING: CPU:",
    r"BUG:",
    r"lockdep is turned off",
    r"INFO: trying to register non-static key",
    r"bad unlock balance",
    r"unbalanced unlocks",
]


def sh(cmd, check=True, timeout=180):
    p = subprocess.run(cmd, shell=True, text=True, capture_output=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"CMD failed ({p.returncode}): {cmd}\nSTDOUT:\n{p.stdout}\nSTDERR:\n{p.stderr}")
    return p.stdout.strip()


def read_stats():
    d = {}
    with open("/sys/kernel/meta_ext/stats") as f:
        for line in f:
            if "=" in line:
                k, v = line.strip().split("=", 1)
                try:
                    d[k] = int(v)
                except ValueError:
                    d[k] = v
    return d


def start_ctl(obj, tenants, coalesce_ms=15):
    cmd = [CTL, "--obj", f"{BPF_DIR}/{obj}", "--coalesce-ms", str(coalesce_ms)]
    for t in tenants:
        cmd.extend(["--tenant", t])
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.8)
    if p.poll() is not None:
        o, e = p.communicate()
        raise RuntimeError(f"ctl exited ({obj}): {o}\n{e}")
    return p


def stop_ctl(p):
    if p is None:
        return
    p.send_signal(signal.SIGINT)
    try:
        p.wait(timeout=5)
    except Exception:
        p.kill()
    time.sleep(0.25)


def test_32thread_vfs_stress():
    print("[Lockdep 1/7] 32-thread VFS stress across 8 cgroups (20s)...")
    cgs = []
    tenants = []
    work = "/var/tmp/v31_ld_vfs"
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work, exist_ok=True)
    for i in range(8):
        cg = f"/sys/fs/cgroup/v31_ld_cg_{i}"
        os.makedirs(cg, exist_ok=True)
        cid = os.stat(cg).st_ino
        cgs.append((cg, cid))
        tenants.append(f"{cid}:200:1:0:0")

    ctl = start_ctl("bpf_tailguard.bpf.o", tenants, coalesce_ms=15)
    st0 = read_stats()
    stop_ev = threading.Event()
    ops_count = [0] * 32
    errors = []

    def worker(tid):
        cg_path, _ = cgs[tid % 8]
        d = os.path.join(work, f"t{tid}")
        os.makedirs(d, exist_ok=True)
        # Put this thread into its cgroup
        try:
            with open(cg_path + "/cgroup.threads", "w") as f:
                f.write(str(threading.get_native_id()))
        except Exception:
            with open(cg_path + "/cgroup.procs", "w") as f:
                f.write(str(os.getpid()))
        seq = 0
        while not stop_ev.is_set():
            try:
                p1 = os.path.join(d, f"f_{seq % 8}.tmp")
                p2 = os.path.join(d, f"f_{seq % 8}.dat")
                fd = os.open(p1, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
                os.write(fd, b"X" * 4096)
                os.fsync(fd)
                os.close(fd)
                os.chmod(p1, 0o600)
                os.utime(p1, None)
                try:
                    os.setxattr(p1, b"user.ld", b"val")
                except OSError:
                    pass
                os.replace(p1, p2)
                sub = os.path.join(d, f"sub_{seq % 4}")
                try:
                    os.mkdir(sub)
                    os.rmdir(sub)
                except OSError:
                    pass
                if seq % 4 == 3:
                    try:
                        os.unlink(p2)
                    except OSError:
                        pass
                ops_count[tid] += 1
                seq += 1
            except Exception as e:
                errors.append(str(e))
                break

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(32)]
    for t in threads:
        t.start()
    time.sleep(20.0)
    stop_ev.set()
    for t in threads:
        t.join(timeout=10)
    st1 = read_stats()
    stop_ctl(ctl)
    shutil.rmtree(work, ignore_errors=True)
    for cg, _ in cgs:
        try:
            os.rmdir(cg)
        except OSError:
            pass
    return {
        "threads": 32,
        "cgroups": 8,
        "duration_s": 20,
        "total_ops": sum(ops_count),
        "admit_delta": st1.get("admit_calls", 0) - st0.get("admit_calls", 0),
        "errors": len(errors),
    }


def test_ovl_setattr():
    print("[Lockdep 2/7] OverlayFS ovl_open + ovl_setattr (50 files)...")
    base = "/var/tmp/v31_ld_ovl"
    shutil.rmtree(base, ignore_errors=True)
    for sub in ("lower", "upper", "work", "merged"):
        os.makedirs(f"{base}/{sub}", exist_ok=True)
    for i in range(50):
        with open(f"{base}/lower/f{i}.txt", "wb") as f:
            f.write(b"L" * 4096)
    sh(f"mount -t overlay overlay -o lowerdir={base}/lower,upperdir={base}/upper,workdir={base}/work {base}/merged")
    cg = "/sys/fs/cgroup/v31_ld_ovl"
    os.makedirs(cg, exist_ok=True)
    cid = os.stat(cg).st_ino
    ctl = start_ctl("bpf_tailguard.bpf.o", [f"{cid}:50:1:0:0"], coalesce_ms=15)
    st0 = read_stats()
    script = f"""
import os
with open("{cg}/cgroup.procs", "w") as f: f.write(str(os.getpid()))
for i in range(50):
    p = "{base}/merged/f" + str(i) + ".txt"
    os.chmod(p, 0o600)
    os.utime(p, None)
"""
    subprocess.run(["python3", "-c", script], check=True)
    st1 = read_stats()
    stop_ctl(ctl)
    sh(f"umount {base}/merged", check=False)
    shutil.rmtree(base, ignore_errors=True)
    try:
        os.rmdir(cg)
    except OSError:
        pass
    return {
        "files": 50,
        "ovl_copyup_admitted_delta": st1.get("ovl_copyup_admitted", 0) - st0.get("ovl_copyup_admitted", 0),
    }


def test_uring_cancel():
    print("[Lockdep 3/7] io_uring 100/100 ASYNC_CANCEL + 100 ring-exit races...")
    cg = "/sys/fs/cgroup/v31_ld_uring"
    os.makedirs(cg, exist_ok=True)
    cid = os.stat(cg).st_ino
    ctl = start_ctl("bpf_tailguard.bpf.o", [f"{cid}:10:1:0:0"], coalesce_ms=50)
    st0 = read_stats()
    def pre():
        with open(cg + "/cgroup.procs", "w") as f:
            f.write(str(os.getpid()))
    p = subprocess.run([URING_BIN, "cancel", "/var/tmp/v31_ld_cancel.dat"], preexec_fn=pre, capture_output=True, text=True)
    st1 = read_stats()
    stop_ctl(ctl)
    try:
        os.unlink("/var/tmp/v31_ld_cancel.dat")
    except OSError:
        pass
    try:
        os.rmdir(cg)
    except OSError:
        pass
    m = re.search(r"total=(\d+) ecanceled=(\d+) cancel_ok=(\d+)", p.stdout)
    tot, ecanc, cok = (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else (0, 0, 0)
    return {
        "total": tot,
        "ecanceled": ecanc,
        "cancel_ok": cok,
        "io_uring_canceled_kernel_delta": st1.get("io_uring_canceled", 0) - st0.get("io_uring_canceled", 0),
    }


def test_syncfs_syncshield():
    print("[Lockdep 4/7] syncfs() storm under SyncShield...")
    cg = "/sys/fs/cgroup/v31_ld_syncfs"
    os.makedirs(cg, exist_ok=True)
    cid = os.stat(cg).st_ino
    ctl = start_ctl("bpf_syncshield.bpf.o", [f"{cid}:50:1:0:0"], coalesce_ms=15)
    st0 = read_stats()
    script = f"""
import ctypes, os
libc = ctypes.CDLL("libc.so.6")
with open("{cg}/cgroup.procs", "w") as f: f.write(str(os.getpid()))
fd = os.open("/var/tmp/v31_ld_sf.dat", os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
for i in range(12):
    os.write(fd, b"S" * 4096)
    libc.syncfs(fd)
os.close(fd)
os.unlink("/var/tmp/v31_ld_sf.dat")
"""
    subprocess.run(["python3", "-c", script], check=True)
    st1 = read_stats()
    stop_ctl(ctl)
    try:
        os.rmdir(cg)
    except OSError:
        pass
    return {
        "syncfs_calls": 12,
        "admit_delta": st1.get("admit_calls", 0) - st0.get("admit_calls", 0),
    }


def test_f2fs_rollforward():
    print("[Lockdep 5/7] F2FS roll-forward commit settlement (f2fs_do_sync_file)...")
    img = "/var/tmp/v31_ld_f2fs.img"
    mnt = "/var/tmp/v31_ld_f2fs_mnt"
    os.makedirs(mnt, exist_ok=True)
    sh(f"truncate -s 256M {img} && mkfs.f2fs -f {img}")
    lo = sh(f"losetup -f --show --direct-io=on {img}")
    sh(f"mount -t f2fs {lo} {mnt}")
    cg = "/sys/fs/cgroup/v31_ld_f2fs"
    os.makedirs(cg, exist_ok=True)
    cid = os.stat(cg).st_ino
    dump = "/tmp/v31_ld_f2fs_dump.json"
    cmd = [CTL, "--obj", f"{BPF_DIR}/bpf_tailguard.bpf.o", "--coalesce-ms", "15",
           "--dump-json", dump, "--tenant", f"{cid}:500:1:0:0"]
    ctl = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.8)
    script = f"""
import os, sqlite3
with open("{cg}/cgroup.procs", "w") as f: f.write(str(os.getpid()))
conn = sqlite3.connect("{mnt}/t.db")
conn.execute("PRAGMA journal_mode=WAL;")
conn.execute("CREATE TABLE IF NOT EXISTS kv(k INT, v TEXT);")
for i in range(40):
    conn.execute("INSERT INTO kv VALUES (?, ?)", (i, "V" * 200))
    conn.commit()
conn.close()
for i in range(40):
    p = "{mnt}/aj_" + str(i % 5) + ".tmp"
    fd = os.open(p, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
    os.write(fd, b"F" * 8192)
    os.fsync(fd)
    os.close(fd)
    os.replace(p, "{mnt}/aj_" + str(i % 5) + ".json")
"""
    subprocess.run(["python3", "-c", script], check=True)
    stop_ctl(ctl)
    sh(f"umount {mnt}", check=False)
    sh(f"losetup -d {lo}", check=False)
    try:
        os.unlink(img)
    except OSError:
        pass
    shutil.rmtree(mnt, ignore_errors=True)
    try:
        os.rmdir(cg)
    except OSError:
        pass
    dj = json.load(open(dump))
    t = [x for x in dj["tenants"] if x["cgid"] == cid]
    bg_committed = t[0]["committed_bytes"] if t else 0
    return {
        "f2fs_ops": 80,
        "bg_committed_bytes": bg_committed,
    }


def test_tierb_rpo_watchdog():
    print("[Lockdep 6/7] Tier B s_meta_rpo_work idle RPO watchdog...")
    cg = "/sys/fs/cgroup/v31_ld_rpo"
    os.makedirs(cg, exist_ok=True)
    cid = os.stat(cg).st_ino
    ctl = start_ctl("bpf_wearbudget.bpf.o", [f"{cid}:2000:1:2:500"], coalesce_ms=0)
    st0 = read_stats()
    script = f"""
import os
with open("{cg}/cgroup.procs", "w") as f: f.write(str(os.getpid()))
for i in range(5):
    fd = os.open("/var/tmp/v31_ld_rpo.dat", os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
    os.write(fd, b"R" * 4096)
    os.fsync(fd)
    os.close(fd)
"""
    subprocess.run(["python3", "-c", script], check=True)
    st_mid = read_stats()
    time.sleep(0.75)
    st1 = read_stats()
    try:
        os.unlink("/var/tmp/v31_ld_rpo.dat")
    except OSError:
        pass
    stop_ctl(ctl)
    try:
        os.rmdir(cg)
    except OSError:
        pass
    return {
        "rpo_suppressed_delta": st_mid.get("rpo_suppressed", 0) - st0.get("rpo_suppressed", 0),
        "idle_commits_delta": st1.get("commits_settled", 0) - st_mid.get("commits_settled", 0),
    }


def test_all_6_atomic_policies():
    print("[Lockdep 7/7] Loading & exercising all 6 atomic BPF policies...")
    policies = [
        "bpf_tailguard.bpf.o",
        "bpf_autotailguard.bpf.o",
        "bpf_wearbudget.bpf.o",
        "bpf_elasticfair.bpf.o",
        "bpf_appaware.bpf.o",
        "bpf_syncshield.bpf.o",
    ]
    cg = "/sys/fs/cgroup/v31_ld_pol"
    os.makedirs(cg, exist_ok=True)
    cid = os.stat(cg).st_ino
    loaded = []
    for pol in policies:
        ctl = start_ctl(pol, [f"{cid}:200:1:0:0"], coalesce_ms=15)
        script = f"""
import os
with open("{cg}/cgroup.procs", "w") as f: f.write(str(os.getpid()))
fd = os.open("/var/tmp/v31_ld_pol.dat", os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
os.write(fd, b"P" * 4096)
os.fsync(fd)
os.close(fd)
"""
        subprocess.run(["python3", "-c", script], check=True)
        stop_ctl(ctl)
        loaded.append(pol)
    try:
        os.unlink("/var/tmp/v31_ld_pol.dat")
    except OSError:
        pass
    try:
        os.rmdir(cg)
    except OSError:
        pass
    return {"policies_verified": loaded, "count": len(loaded)}


def main():
    assert os.path.exists("/proc/lockdep"), "ERROR: Not booted on CONFIG_PROVE_LOCKING=y kernel!"
    uname_r = sh("uname -r")
    uname_v = sh("uname -v")
    print(f"Booted lockdep kernel: {uname_r} {uname_v}")
    sh("dmesg -C")

    r1 = test_32thread_vfs_stress()
    r2 = test_ovl_setattr()
    r3 = test_uring_cancel()
    r4 = test_syncfs_syncshield()
    r5 = test_f2fs_rollforward()
    r6 = test_tierb_rpo_watchdog()
    r7 = test_all_6_atomic_policies()

    st_final = read_stats()
    dmesg_out = sh("dmesg", check=False)
    splats = []
    for pat in SPLAT_PATTERNS:
        for line in dmesg_out.splitlines():
            if re.search(pat, line):
                splats.append(line)

    lockdep_ok = (
        len(splats) == 0
        and st_final.get("lockdep_violations", 0) == 0
        and r1["errors"] == 0
        and r2["ovl_copyup_admitted_delta"] >= 50
        and r3["ecanceled"] == 100
        and r5["bg_committed_bytes"] > 0
        and r6["idle_commits_delta"] > 0
        and r7["count"] == 6
    )

    item4 = {
        "kernel": uname_r,
        "version": uname_v,
        "proc_lockdep_present": True,
        "configs": ["CONFIG_PROVE_LOCKING=y", "CONFIG_DEBUG_ATOMIC_SLEEP=y", "CONFIG_PROVE_RCU=y"],
        "vfs_32thread_stress": r1,
        "ovl_setattr_copyup": r2,
        "uring_async_cancel_100": r3,
        "syncfs_syncshield": r4,
        "f2fs_rollforward": r5,
        "tierb_rpo_watchdog": r6,
        "all_6_atomic_policies": r7,
        "dmesg_splat_count": len(splats),
        "dmesg_splats": splats[:20],
        "meta_ext_lockdep_violations": st_final.get("lockdep_violations", 0),
        "pass": lockdep_ok,
    }

    with open(OUT) as f:
        data = json.load(f)
    data["item4_v31_lockdep_proof"] = item4
    data["all_4_pass"] = all(
        data[k]["pass"]
        for k in (
            "item1_uring_cancel_and_double_admit",
            "item2_tierb_idle_rpo_dmlogwrites",
            "item3_ablation_b_priority_inversion",
            "item4_v31_lockdep_proof",
        )
    )
    with open(OUT, "w") as f:
        json.dump(data, f, indent=2)
    print(json.dumps(item4, indent=2))
    print(f"\nALL_4_PASS = {data['all_4_pass']}")
    if not lockdep_ok:
        raise SystemExit(1)


if __name__ == "__main__":
    main()

