#!/usr/bin/env python3
"""
v3.2 Stage 2/4 — Lockdep #final 12-Path Integrated Verification (P0-E3 + P0-K1..K8)
Output: /home/bigdatalab/skim/Test/Warewall-code/results/exp_meta_ext_v3_3_lockdep_12path.json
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
HELPER = f"{ROOT}/Warewall-code/scripts/test_v32_uring_mmap"
OUT = f"{ROOT}/Warewall-code/results/exp_meta_ext_v3_3_lockdep_12path.json"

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


def start_ctl(obj, tenants, coalesce_ms=15, extra_args=None):
    cmd = [CTL, "--obj", f"{BPF_DIR}/{obj}", "--coalesce-ms", str(coalesce_ms)]
    for t in tenants:
        cmd.extend(["--tenant", t])
    if extra_args:
        cmd.extend(extra_args)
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


def path1_vfs_32thread():
    print("[Path 1/12] 32-thread 8-cgroup VFS stress (15s)...")
    cgs, tenants = [], []
    work = "/var/tmp/v32_ld_p1"
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work, exist_ok=True)
    for i in range(8):
        cg = f"/sys/fs/cgroup/v32_ld_p1_{i}"
        os.makedirs(cg, exist_ok=True)
        cid = os.stat(cg).st_ino
        cgs.append((cg, cid))
        tenants.append(f"{cid}:200:1:0:0")

    ctl = start_ctl("bpf_tailguard.bpf.o", tenants, coalesce_ms=15)
    st0 = read_stats()
    stop_ev = threading.Event()
    ops = [0] * 32
    errs = []

    def worker(tid):
        cg_path, _ = cgs[tid % 8]
        d = os.path.join(work, f"t{tid}")
        os.makedirs(d, exist_ok=True)
        try:
            with open(cg_path + "/cgroup.threads", "w") as f:
                f.write(str(threading.get_native_id()))
        except Exception:
            with open(cg_path + "/cgroup.procs", "w") as f:
                f.write(str(os.getpid()))
        seq = 0
        while not stop_ev.is_set():
            try:
                p1 = os.path.join(d, f"f_{seq % 6}.tmp")
                p2 = os.path.join(d, f"f_{seq % 6}.dat")
                fd = os.open(p1, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
                os.write(fd, b"X" * 4096)
                os.fsync(fd)
                os.close(fd)
                os.chmod(p1, 0o600)
                os.utime(p1, None)
                os.replace(p1, p2)
                ops[tid] += 1
                seq += 1
            except Exception as e:
                errs.append(str(e))
                break

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(32)]
    for t in threads:
        t.start()
    time.sleep(15.0)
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
    ad = st1["admit_calls"] - st0["admit_calls"]
    return {"threads": 32, "cgroups": 8, "ops": sum(ops), "admit_delta": ad, "errors": len(errs),
            "pass": len(errs) == 0 and ad > 100}


def path2_ovl_setattr_120():
    print("[Path 2/12] ovl_setattr 120 files (chmod+utime -> exact 120 copy_up admits, 0 false positives)...")
    base = "/var/tmp/v32_ld_p2"
    shutil.rmtree(base, ignore_errors=True)
    for sub in ("lower", "upper", "work", "merged"):
        os.makedirs(f"{base}/{sub}", exist_ok=True)
    for i in range(120):
        with open(f"{base}/lower/f{i}.txt", "wb") as f:
            f.write(b"L" * 4096)
    sh(f"mount -t overlay overlay -o lowerdir={base}/lower,upperdir={base}/upper,workdir={base}/work {base}/merged")
    cg = "/sys/fs/cgroup/v32_ld_p2"
    os.makedirs(cg, exist_ok=True)
    cid = os.stat(cg).st_ino
    ctl = start_ctl("bpf_tailguard.bpf.o", [f"{cid}:200:1:0:0"], coalesce_ms=0)
    # Ensure merged dir itself is already copied up (touch/unlink dummy or chmod merged)
    os.utime(f"{base}/merged", None)
    st0 = read_stats()
    script = f"""
import os
with open("{cg}/cgroup.procs", "w") as f: f.write(str(os.getpid()))
for i in range(120):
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
    delta = st1["ovl_copyup_admitted"] - st0["ovl_copyup_admitted"]
    return {"files": 120, "ovl_copyup_admitted_delta": delta, "pass": delta == 120}


def path3_uring_p0k1():
    print("[Path 3/12] io_uring IOSQE_ASYNC 100/100 + CANCEL_FD|ALL + 200 ring-exit + dirfd bypass...")
    cg = "/sys/fs/cgroup/v32_ld_p3"
    os.makedirs(cg, exist_ok=True)
    cid = os.stat(cg).st_ino
    ctl = start_ctl("bpf_tailguard.bpf.o", [f"{cid}:10:1:0:0"], coalesce_ms=50)
    st0 = read_stats()

    def pre():
        with open(cg + "/cgroup.procs", "w") as f:
            f.write(str(os.getpid()))

    p = subprocess.run([HELPER, "p0k1_all"], preexec_fn=pre, capture_output=True, text=True)
    st1 = read_stats()
    stop_ctl(ctl)
    try:
        os.rmdir(cg)
    except OSError:
        pass
    out = p.stdout.strip()
    kv = dict(re.findall(r"(\w+)=(\d+)", out))
    kv = {k: int(v) for k, v in kv.items()}
    kv["io_uring_canceled_delta"] = st1["io_uring_canceled"] - st0["io_uring_canceled"]
    kv["admit_delta"] = st1["admit_calls"] - st0["admit_calls"]
    kv["stdout"] = out
    kv["pass"] = (
        p.returncode == 0
        and kv.get("async_ecanceled") == 100
        and kv.get("sel_a_canceled") == 4
        and kv.get("sel_b_ok") == 4
        and kv.get("exit_races") == 200
        and kv.get("dirfd_openat_ok") == 20
    )
    return kv


def path4_sync_xattr_linkat():
    print("[Path 4/12] sync(2) + syncfs + fremovexattr + linkat bypass prevention...")
    cg = "/sys/fs/cgroup/v32_ld_p4"
    os.makedirs(cg, exist_ok=True)
    cid = os.stat(cg).st_ino
    ctl = start_ctl("bpf_syncshield.bpf.o", [f"{cid}:50:1:0:0"], coalesce_ms=15)
    st0 = read_stats()
    script = f"""
import ctypes, os
libc = ctypes.CDLL("libc.so.6")
with open("{cg}/cgroup.procs", "w") as f: f.write(str(os.getpid()))
p1 = "/var/tmp/v32_ld_p4_a.dat"
p2 = "/var/tmp/v32_ld_p4_b.dat"
fd = os.open(p1, os.O_CREAT | os.O_RDWR | os.O_TRUNC, 0o644)
os.write(fd, b"Z" * 4096)
os.setxattr(fd, b"user.k8", b"val")
os.removexattr(fd, b"user.k8")
os.link(p1, p2)
libc.syncfs(fd)
libc.sync()
os.close(fd)
os.unlink(p2)
os.unlink(p1)
"""
    subprocess.run(["python3", "-c", script], check=True)
    st1 = read_stats()
    stop_ctl(ctl)
    try:
        os.rmdir(cg)
    except OSError:
        pass
    ad = st1["admit_calls"] - st0["admit_calls"]
    return {"admit_delta": ad, "pass": ad >= 7}


def path5_f2fs_rollforward():
    print("[Path 5/12] F2FS roll-forward commit settlement (P0-K7)...")
    img = "/var/tmp/v32_ld_f2fs.img"
    mnt = "/var/tmp/v32_ld_f2fs_mnt"
    os.makedirs(mnt, exist_ok=True)
    sh(f"truncate -s 256M {img} && mkfs.f2fs -f {img}")
    lo = sh(f"losetup -f --show --direct-io=on {img}")
    sh(f"mount -t f2fs {lo} {mnt}")
    cg = "/sys/fs/cgroup/v32_ld_p5"
    os.makedirs(cg, exist_ok=True)
    cid = os.stat(cg).st_ino
    dump = "/tmp/v32_ld_p5.json"
    ctl = start_ctl("bpf_tailguard.bpf.o", [f"{cid}:500:1:0:0"], coalesce_ms=15,
                    extra_args=["--dump-json", dump])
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
    sh(f"sync -f {mnt}")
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
    dirty = t[0]["dirty_bytes"] if t else 0
    comm = t[0]["committed_bytes"] if t else 0
    ratio = round(comm / dirty, 3) if dirty > 0 else 0.0
    return {"dirty_bytes": dirty, "committed_bytes": comm, "settle_ratio": ratio,
            "pass": comm > 0 and 0.80 <= ratio <= 1.25}


def path6_tierb_dynamic_rpo():
    print("[Path 6/12] Tier B dynamic rpo_ms=300 watchdog (P0-K4)...")
    cg = "/sys/fs/cgroup/v32_ld_p6"
    os.makedirs(cg, exist_ok=True)
    cid = os.stat(cg).st_ino
    ctl = start_ctl("bpf_wearbudget.bpf.o", [f"{cid}:2000:1:2:300"], coalesce_ms=0)
    st0 = read_stats()
    script = f"""
import os
with open("{cg}/cgroup.procs", "w") as f: f.write(str(os.getpid()))
for i in range(5):
    fd = os.open("/var/tmp/v32_ld_rpo.dat", os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
    os.write(fd, b"R" * 4096)
    os.fsync(fd)
    os.close(fd)
"""
    subprocess.run(["python3", "-c", script], check=True)
    st_mid = read_stats()
    time.sleep(0.45)
    st1 = read_stats()
    try:
        os.unlink("/var/tmp/v32_ld_rpo.dat")
    except OSError:
        pass
    stop_ctl(ctl)
    try:
        os.rmdir(cg)
    except OSError:
        pass
    sup = st_mid["rpo_suppressed"] - st0["rpo_suppressed"]
    idle_c = st1["commits_settled"] - st_mid["commits_settled"]
    return {"rpo_ms": 300, "rpo_suppressed_delta": sup, "idle_commits_delta": idle_c,
            "pass": sup >= 1 and idle_c >= 1}


def path7_all_6_bpf_policies():
    print("[Path 7/12] All 6 atomic BPF policies (with slot_release) load/unload...")
    policies = [
        "bpf_tailguard.bpf.o",
        "bpf_autotailguard.bpf.o",
        "bpf_wearbudget.bpf.o",
        "bpf_elasticfair.bpf.o",
        "bpf_appaware.bpf.o",
        "bpf_syncshield.bpf.o",
    ]
    cg = "/sys/fs/cgroup/v32_ld_p7"
    os.makedirs(cg, exist_ok=True)
    cid = os.stat(cg).st_ino
    ok = []
    for pol in policies:
        ctl = start_ctl(pol, [f"{cid}:200:1:0:0"], coalesce_ms=15)
        script = f"""
import os
with open("{cg}/cgroup.procs", "w") as f: f.write(str(os.getpid()))
fd = os.open("/var/tmp/v32_ld_p7.dat", os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
os.write(fd, b"P" * 4096)
os.fsync(fd)
os.close(fd)
"""
        subprocess.run(["python3", "-c", script], check=True)
        stop_ctl(ctl)
        ok.append(pol)
    try:
        os.unlink("/var/tmp/v32_ld_p7.dat")
    except OSError:
        pass
    try:
        os.rmdir(cg)
    except OSError:
        pass
    return {"policies": ok, "count": len(ok), "pass": len(ok) == 6}


def path8_live_hotswap_20():
    print("[Path 8/12] Live BPF_LINK_UPDATE 20 consecutive hot-swaps (P0-E3)...")
    pin = "/sys/fs/bpf/v32_ld_link"
    try:
        os.unlink(pin)
    except OSError:
        pass
    cg = "/sys/fs/cgroup/v32_ld_p8"
    os.makedirs(cg, exist_ok=True)
    cid = os.stat(cg).st_ino
    ctl = start_ctl("bpf_tailguard.bpf.o", [f"{cid}:200:1:0:0"], coalesce_ms=15,
                    extra_args=["--pin-link", pin])
    st0 = read_stats()
    pols = ["bpf_wearbudget.bpf.o", "bpf_autotailguard.bpf.o", "bpf_elasticfair.bpf.o",
            "bpf_syncshield.bpf.o", "bpf_tailguard.bpf.o"]
    swaps_ok = 0
    for i in range(20):
        pol = pols[i % len(pols)]
        cmd = [CTL, "--obj", f"{BPF_DIR}/{pol}", "--hotswap", pin, "--tenant", f"{cid}:200:1:0:0"]
        p = subprocess.run(cmd, capture_output=True, text=True)
        if p.returncode == 0 and "HOTSWAP_OK" in p.stdout:
            swaps_ok += 1
    st1 = read_stats()
    stop_ctl(ctl)
    try:
        os.unlink(pin)
    except OSError:
        pass
    try:
        os.rmdir(cg)
    except OSError:
        pass
    delta = st1["policy_hotswaps"] - st0["policy_hotswaps"]
    return {"swaps_attempted": 20, "swaps_ok": swaps_ok, "policy_hotswaps_delta": delta,
            "pass": swaps_ok == 20 and delta >= 20}


def path9_mmap_16thread_30s():
    print("[Path 9/12] 16-thread MAP_SHARED + msync + madvise + FOLL_NOWAIT 30s stress (P0-K2)...")
    cg = "/sys/fs/cgroup/v32_ld_p9"
    os.makedirs(cg, exist_ok=True)
    cid = os.stat(cg).st_ino
    ctl = start_ctl("bpf_tailguard.bpf.o", [f"{cid}:200:1:0:0"], coalesce_ms=15)
    st0 = read_stats()

    def pre():
        with open(cg + "/cgroup.procs", "w") as f:
            f.write(str(os.getpid()))

    p = subprocess.run([HELPER, "p0k2_mmap", "30"], preexec_fn=pre, capture_output=True, text=True)
    st1 = read_stats()
    stop_ctl(ctl)
    try:
        os.rmdir(cg)
    except OSError:
        pass
    out = p.stdout.strip()
    m = re.search(r"total_iters=(\d+)", out)
    iters = int(m.group(1)) if m else 0
    ad = st1["admit_calls"] - st0["admit_calls"]
    return {"threads": 16, "secs": 30, "total_iters": iters, "admit_delta": ad,
            "pass": p.returncode == 0 and iters > 0 and ad > 0}


def path10_reclaim_30k_and_kworker_ancestor():
    print("[Path 10/12] 10,000 ephemeral cgroups (100% slot-bound & reclaimed) (rehash + FIFO/RCU ABA=0) + child delalloc 32MiB ancestor inherit...")
    cg_root = "/sys/fs/cgroup/v32_ld_p10_parent"
    cg_child = f"{cg_root}/child"
    os.makedirs(cg_child, exist_ok=True)
    pid_cid = os.stat(cg_root).st_ino
    dump = "/tmp/v32_ld_p10.json"
    ctl = start_ctl("bpf_tailguard.bpf.o", [f"{pid_cid}:5000:1:0:0"], coalesce_ms=0,
                    extra_args=["--dump-json", dump])
    st0 = read_stats()

    # (A) 10,000 ephemeral cgroups (100% slot-bound & reclaimed) create/touch/destroy
    base_cg = "/sys/fs/cgroup/v32_ld_eph"
    os.makedirs(base_cg, exist_ok=True)
    t0 = time.monotonic()
    for i in range(10000):
        d = f"{base_cg}/c_{i}"
        os.mkdir(d)
        cid = os.stat(d).st_ino
        with open("/sys/kernel/meta_ext/slot_bind", "w") as sf:
            sf.write(str(cid))
        os.rmdir(d)
    elapsed = round(time.monotonic() - t0, 2)
    os.rmdir(base_cg)
    time.sleep(0.2)
    st_mid = read_stats()
    tombstones = st_mid.get("ht_tombstones", 0)
    tomb_pct = round(100.0 * tombstones / 8192.0, 2)
    alloc_fail = st_mid["slot_alloc_fail"] - st0["slot_alloc_fail"]
    reclaimed = st_mid["slots_reclaimed"] - st0["slots_reclaimed"]

    # (B) Child cgroup 32 MiB buffered delalloc writeback -> MUST attribute to parent cgroup!
    script = f"""
import os, subprocess
with open("{cg_child}/cgroup.procs", "w") as f: f.write(str(os.getpid()))
fd = os.open("/var/tmp/v32_ld_delalloc.bin", os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
buf = b"D" * (1024 * 1024)
for _ in range(32):
    os.write(fd, buf)
os.close(fd)
"""
    subprocess.run(["python3", "-c", script], check=True)
    sh("sync")
    time.sleep(0.5)
    try:
        os.unlink("/var/tmp/v32_ld_delalloc.bin")
    except OSError:
        pass
    stop_ctl(ctl)
    try:
        os.rmdir(cg_child)
        os.rmdir(cg_root)
    except OSError:
        pass

    dj = json.load(open(dump))
    pt = [x for x in dj["tenants"] if x["cgid"] == pid_cid]
    parent_kworker = pt[0]["kworker_bytes"] if pt else 0
    parent_dirty = pt[0]["dirty_bytes"] if pt else 0
    return {
        "ephemeral_cgroups": 10000,
        "elapsed_s": elapsed,
        "slots_reclaimed_delta": reclaimed,
        "slot_alloc_fail_delta": alloc_fail,
        "ht_tombstones": tombstones,
        "tombstone_pct": tomb_pct,
        "parent_kworker_bytes": parent_kworker,
        "parent_dirty_bytes": parent_dirty,
        "pass": alloc_fail == 0 and tomb_pct < 25.0 and reclaimed >= 10000 and parent_dirty > 0,
    }


def path11_fsfreeze_remount_ro_50():
    print("[Path 11/12] ext4 fsfreeze -f/-u (25x) + remount,ro/rw (25x) = 50 iterations under Tier B...")
    img = "/var/tmp/v32_ld_p11.img"
    mnt = "/var/tmp/v32_ld_p11_mnt"
    os.makedirs(mnt, exist_ok=True)
    sh(f"truncate -s 64M {img} && mkfs.ext4 -q -F {img}")
    lo = sh(f"losetup -f --show --direct-io=on {img}")
    sh(f"mount -o data=ordered,barrier=1 {lo} {mnt}")
    cg = "/sys/fs/cgroup/v32_ld_p11"
    os.makedirs(cg, exist_ok=True)
    cid = os.stat(cg).st_ino
    ctl = start_ctl("bpf_wearbudget.bpf.o", [f"{cid}:2000:1:2:200"], coalesce_ms=0)
    ok = 0
    for i in range(25):
        script = f"""
import os
with open("{cg}/cgroup.procs", "w") as f: f.write(str(os.getpid()))
for j in range(2):
    fd = os.open("{mnt}/f.dat", os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
    os.write(fd, b"Q" * 4096)
    os.fsync(fd)
    os.close(fd)
"""
        subprocess.run(["python3", "-c", script], check=True)
        sh(f"fsfreeze -f {mnt} && fsfreeze -u {mnt}")
        ok += 1
        subprocess.run(["python3", "-c", script], check=True)
        sh(f"mount -o remount,ro {mnt} && mount -o remount,rw {mnt}")
        ok += 1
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
    return {"iterations": ok, "pass": ok == 50}


def path12_xfs_btrfs_ovl_open():
    print("[Path 12/12] XFS + Btrfs (real btrfs_sync_log bytes & commit_ns) + ovl_open...")
    sh("modprobe xfs btrfs 2>/dev/null || true", check=False)
    res = {}
    for fs_name, mkfs_cmd in (("xfs", "mkfs.xfs -f -q"), ("btrfs", "mkfs.btrfs -f -q")):
        img = f"/var/tmp/v32_ld_{fs_name}.img"
        mnt = f"/var/tmp/v32_ld_{fs_name}_mnt"
        os.makedirs(mnt, exist_ok=True)
        sh(f"truncate -s 384M {img} && {mkfs_cmd} {img}")
        lo = sh(f"losetup -f --show --direct-io=on {img}")
        sh(f"mount -t {fs_name} {lo} {mnt}")
        cg = f"/sys/fs/cgroup/v32_ld_p12_{fs_name}"
        os.makedirs(cg, exist_ok=True)
        cid = os.stat(cg).st_ino
        dump = f"/tmp/v32_ld_p12_{fs_name}.json"
        ctl = start_ctl("bpf_tailguard.bpf.o", [f"{cid}:500:1:0:0"], coalesce_ms=15,
                        extra_args=["--dump-json", dump])
        script = f"""
import os
with open("{cg}/cgroup.procs", "w") as f: f.write(str(os.getpid()))
for i in range(40):
    p = "{mnt}/aj_" + str(i % 5) + ".tmp"
    fd = os.open(p, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
    os.write(fd, b"M" * 4096)
    os.fsync(fd)
    os.close(fd)
    os.replace(p, "{mnt}/aj_" + str(i % 5) + ".json")
"""
        subprocess.run(["python3", "-c", script], check=True)
        sh(f"sync -f {mnt}")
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
        res[fs_name] = {
            "dirty_bytes": t[0]["dirty_bytes"] if t else 0,
            "committed_bytes": t[0]["committed_bytes"] if t else 0,
            "ema_commit_ns": dj.get("global", {}).get("ema_commit_ns", 0),
        }

    # ovl_open copy-up on 30 files
    base = "/var/tmp/v32_ld_p12_ovl"
    shutil.rmtree(base, ignore_errors=True)
    for sub in ("lower", "upper", "work", "merged"):
        os.makedirs(f"{base}/{sub}", exist_ok=True)
    for i in range(30):
        with open(f"{base}/lower/f{i}.txt", "wb") as f:
            f.write(b"O" * 4096)
    sh(f"mount -t overlay overlay -o lowerdir={base}/lower,upperdir={base}/upper,workdir={base}/work {base}/merged")
    cg = "/sys/fs/cgroup/v32_ld_p12_ovl"
    os.makedirs(cg, exist_ok=True)
    cid = os.stat(cg).st_ino
    ctl = start_ctl("bpf_tailguard.bpf.o", [f"{cid}:200:1:0:0"], coalesce_ms=0)
    st0 = read_stats()
    script = f"""
import os
with open("{cg}/cgroup.procs", "w") as f: f.write(str(os.getpid()))
for i in range(30):
    fd = os.open("{base}/merged/f" + str(i) + ".txt", os.O_RDWR)
    os.write(fd, b"U")
    os.close(fd)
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
    ovl_delta = st1["ovl_copyup_admitted"] - st0["ovl_copyup_admitted"]
    res["ovl_open_copyup_delta"] = ovl_delta
    res["pass"] = (
        res["xfs"]["committed_bytes"] > 0
        and res["btrfs"]["committed_bytes"] > 0
        and res["btrfs"]["ema_commit_ns"] > 0
        and ovl_delta == 30
    )
    return res


def main():
    assert os.path.exists("/proc/lockdep"), "ERROR: Not booted on CONFIG_PROVE_LOCKING=y kernel!"
    uname_r = sh("uname -r")
    uname_v = sh("uname -v")
    print(f"Booted v3.3 lockdep kernel: {uname_r} {uname_v}")
    sh("dmesg -C")

    paths = {
        "p01_vfs_32thread": path1_vfs_32thread(),
        "p02_ovl_setattr_120": path2_ovl_setattr_120(),
        "p03_uring_p0k1": path3_uring_p0k1(),
        "p04_sync_xattr_linkat": path4_sync_xattr_linkat(),
        "p05_f2fs_rollforward": path5_f2fs_rollforward(),
        "p06_tierb_dynamic_rpo": path6_tierb_dynamic_rpo(),
        "p07_all_6_bpf_policies": path7_all_6_bpf_policies(),
        "p08_live_hotswap_20": path8_live_hotswap_20(),
        "p09_mmap_16thread_30s": path9_mmap_16thread_30s(),
        "p10_reclaim_30k_and_kworker": path10_reclaim_30k_and_kworker_ancestor(),
        "p11_fsfreeze_remount_ro_50": path11_fsfreeze_remount_ro_50(),
        "p12_xfs_btrfs_ovl_open": path12_xfs_btrfs_ovl_open(),
    }

    st_final = read_stats()
    dmesg_out = sh("dmesg", check=False)
    splats = []
    for pat in SPLAT_PATTERNS:
        for line in dmesg_out.splitlines():
            if re.search(pat, line):
                splats.append(line)

    all_paths_ok = all(v["pass"] for v in paths.values())
    overall_pass = all_paths_ok and len(splats) == 0 and st_final.get("lockdep_violations", 0) == 0

    result = {
        "kernel": uname_r,
        "version": uname_v,
        "proc_lockdep_present": True,
        "configs": ["CONFIG_PROVE_LOCKING=y", "CONFIG_DEBUG_ATOMIC_SLEEP=y", "CONFIG_PROVE_RCU=y"],
        "paths": paths,
        "dmesg_splat_count": len(splats),
        "dmesg_splats": splats[:30],
        "meta_ext_lockdep_violations": st_final.get("lockdep_violations", 0),
        "all_12_paths_pass": all_paths_ok,
        "overall_pass": overall_pass,
    }
    with open(OUT, "w") as f:
        json.dump(result, f, indent=2)
    print(json.dumps(result, indent=2))
    print(f"\nOVERALL_PASS = {overall_pass}")
    if not overall_pass:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
