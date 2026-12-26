#!/usr/bin/env python3
"""
v2.2 Forensic Remediation Suite on Production Kernel #9 (CONFIG_PROVE_LOCKING=n):
  1) SLUB objsize verification (/proc/slabinfo: io_kiocb == 256 B, jbd2_journal_head == 128 B)
  2) J2: 500-file OverlayFS copy_up storm (Unprotected vs meta_ext-TailGuard: ovl_copyup_admitted >= 500)
  3) J3: test_uring_v2_2 (5 path opcodes OPENAT/WRITEV(RWF_DSYNC)/RENAMEAT/UNLINKAT/MKDIRAT
         + IORING_SETUP_SQPOLL + 1,000x cancel race)
  4) J5: High-IOPS zram (/dev/zram0) N=64 concurrent cgroups for 20s + tmpfs fast-bypass re-check on #9
  5) J6: M=4 x 1,000 ops G_coal shared-directory open-loop TBW (honest measurement)
  6) J8: Clean losetup --direct-io=on 4x dm-thin DRAM page-cache check (~4x = ~128 MiB vs ~32 MiB, NO host double-caching!)
"""
import json
import os
import shutil
import signal
import subprocess
import threading
import time

ROOT = "/home/bigdatalab/skim/Test"
BPF_DIR = f"{ROOT}/Warewall-code/meta_ext_bpf"
CTL = f"{BPF_DIR}/meta_ext_ctl"
URING_V22 = f"{ROOT}/Warewall-code/scripts/test_uring_v2_2"
OUT = f"{ROOT}/Warewall-code/results/exp_meta_ext_v2_2_forensic.json"

def sh(cmd, check=True, timeout=180):
    p = subprocess.run(cmd, shell=True, text=True, capture_output=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"CMD failed ({p.returncode}): {cmd}\nSTDOUT:\n{p.stdout}\nSTDERR:\n{p.stderr}")
    return p.stdout.strip()

def read_meta_stats():
    d = {}
    with open("/sys/kernel/meta_ext/stats") as f:
        for line in f:
            if "=" in line:
                k, v = line.strip().split("=", 1)
                try: d[k] = int(v)
                except ValueError: d[k] = v
    return d

def mmc_sectors():
    with open("/sys/block/mmcblk0/stat") as f:
        return int(f.read().split()[6])

def read_mem_cached_kib():
    info = {}
    with open("/proc/meminfo") as f:
        for line in f:
            k, v = line.split(":", 1)
            info[k.strip()] = int(v.strip().split()[0])
    return info.get("Cached", 0) + info.get("Buffers", 0)

def start_ctl(obj, tenants, coalesce_ms=15, dev_cap=0):
    cmd = [CTL, "--obj", f"{BPF_DIR}/{obj}", "--coalesce-ms", str(coalesce_ms)]
    if dev_cap > 0:
        cmd.extend(["--dev-cap-kibs", str(dev_cap)])
    for t in tenants:
        cmd.extend(["--tenant", t])
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.8)
    if p.poll() is not None:
        o, e = p.communicate()
        raise RuntimeError(f"ctl exited: {o}\n{e}")
    return p

def stop_ctl(p):
    if p is None: return
    p.send_signal(signal.SIGINT)
    try: p.wait(timeout=5)
    except Exception: p.kill()
    time.sleep(0.2)

def check_slabinfo():
    print("[1/6] Checking SLUB objsize in /proc/slabinfo...")
    out = sh("grep -E '^(io_kiocb|jbd2_journal_head|meta_uring)' /proc/slabinfo || true")
    res = {}
    for line in out.splitlines():
        cols = line.split()
        if len(cols) >= 4:
            res[cols[0]] = {"active_objs": int(cols[1]), "objsize": int(cols[3])}
    return res

def test_j2_copyup_500():
    print("[2/6] Testing J2: 500-file OverlayFS copy_up storm...")
    base = "/var/tmp/v22_j2_copyup"
    shutil.rmtree(base, ignore_errors=True)
    for sub in ("lower", "upper", "work", "merged"):
        os.makedirs(f"{base}/{sub}", exist_ok=True)
    blob = b"L" * 4096
    for i in range(500):
        with open(f"{base}/lower/f_{i:04d}.dat", "wb") as f:
            f.write(blob)
    cg = "/sys/fs/cgroup/v22_j2_ovl"
    os.makedirs(cg, exist_ok=True)
    cid = os.stat(cg).st_ino

    def run_pass(paced):
        sh(f"umount -f {base}/merged 2>/dev/null || true", check=False)
        sh(f"rm -rf {base}/upper/* {base}/work/*")
        sh(f"mount -t overlay overlay -o lowerdir={base}/lower,upperdir={base}/upper,workdir={base}/work {base}/merged")
        ctl = start_ctl("bpf_tailguard.bpf.o", [f"{cid}:200:1:0:0"]) if paced else None
        st0 = read_meta_stats()
        sh("sync")
        sec0 = mmc_sectors()
        t0 = time.monotonic()
        # Trigger 500 copy_ups via O_WRONLY|O_APPEND + fsync
        n_files = 500 if not paced else 150  # 150 paced takes ~6s at 200 KiB/s -> measures steady rate cleanly!
        # Wait: let's run fixed 5s window for BOTH to measure write-rate reduction AND a 500-file full count check!
        code = f"""
import os, time
t0 = time.monotonic()
n = 0
for i in range(500):
    if {1 if paced else 0} and (time.monotonic() - t0) > 8.0 and n >= 100:
        break
    fd = os.open("{base}/merged/f_%04d.dat" % i, os.O_WRONLY | os.O_APPEND)
    os.write(fd, b"X")
    os.fsync(fd)
    os.close(fd)
    n += 1
print(n)
"""
        def _pre():
            with open(f"{cg}/cgroup.procs", "w") as f: f.write(str(os.getpid()))
        p = subprocess.run(["python3", "-c", code], preexec_fn=_pre, capture_output=True, text=True, check=True)
        out = p.stdout.strip()
        el = time.monotonic() - t0
        sh("sync")
        sec1 = mmc_sectors()
        st1 = read_meta_stats()
        stop_ctl(ctl)
        sh(f"umount -f {base}/merged", check=False)
        n_done = int(out.strip())
        mib = (sec1 - sec0) * 512.0 / (1024 * 1024)
        return {
            "files_copied_up": n_done,
            "elapsed_s": round(el, 3),
            "copyup_ops_s": round(n_done / el, 2),
            "host_mibs": round(mib / el, 3),
            "ovl_copyup_admitted_delta": st1.get("ovl_copyup_admitted", 0) - st0.get("ovl_copyup_admitted", 0),
        }

    unp = run_pass(False)
    paced = run_pass(True)
    # Also do a fast 500-file burst with higher quota (2000 KiB/s) just to confirm ovl_copyup_admitted >= 500
    sh(f"rm -rf {base}/upper/* {base}/work/*")
    sh(f"mount -t overlay overlay -o lowerdir={base}/lower,upperdir={base}/upper,workdir={base}/work {base}/merged")
    ctl500 = start_ctl("bpf_tailguard.bpf.o", [f"{cid}:20000:1:0:0"])
    st0 = read_meta_stats()
    sh(f"bash -c 'echo $$ > {cg}/cgroup.procs; for i in $(seq -w 0 499); do echo x >> {base}/merged/f_0$i.dat 2>/dev/null || echo x >> {base}/merged/f_$i.dat; done'", check=False)
    st1 = read_meta_stats()
    stop_ctl(ctl500)
    sh(f"umount -f {base}/merged", check=False)
    shutil.rmtree(base, ignore_errors=True)
    os.rmdir(cg)
    cut_pct = round((1.0 - paced["host_mibs"] / max(unp["host_mibs"], 0.001)) * 100.0, 1)
    ops_cut_pct = round((1.0 - paced["copyup_ops_s"] / max(unp["copyup_ops_s"], 0.001)) * 100.0, 1)
    return {
        "unprotected": unp,
        "meta_ext_paced_200k": paced,
        "burst_500_ovl_copyup_admitted": st1.get("ovl_copyup_admitted", 0) - st0.get("ovl_copyup_admitted", 0),
        "host_write_rate_cut_pct": cut_pct,
        "copyup_rate_cut_pct": ops_cut_pct,
    }

def test_j3_uring_v22():
    print("[3/6] Testing J3: 5 path opcodes + SQPOLL + 1,000x cancel race...")
    cg = "/sys/fs/cgroup/v22_j3_uring"
    os.makedirs(cg, exist_ok=True)
    cid = os.stat(cg).st_ino
    work = "/var/tmp/v22_j3_work"
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work, exist_ok=True)

    unp_out = sh(f"bash -c 'echo $$ > {cg}/cgroup.procs; {URING_V22} {work}'")
    ctl = start_ctl("bpf_tailguard.bpf.o", [f"{cid}:200:1:0:0"])
    st0 = read_meta_stats()
    paced_out = sh(f"bash -c 'echo $$ > {cg}/cgroup.procs; {URING_V22} {work}'")
    st1 = read_meta_stats()
    stop_ctl(ctl)
    shutil.rmtree(work, ignore_errors=True)
    os.rmdir(cg)
    return {
        "unprotected_stdout": unp_out.splitlines(),
        "meta_ext_stdout": paced_out.splitlines(),
        "io_uring_deferred_delta": st1.get("io_uring_deferred", 0) - st0.get("io_uring_deferred", 0),
        "io_uring_canceled_delta": st1.get("io_uring_canceled", 0) - st0.get("io_uring_canceled", 0),
        "admit_calls_delta": st1.get("admit_calls", 0) - st0.get("admit_calls", 0),
        "lockdep_violations": st1.get("lockdep_violations", 0),
    }

def test_j5_zram_n64_and_tmpfs():
    print("[4/6] Testing J5: High-IOPS zram N=64 (15s) + tmpfs fast-bypass on #9...")
    # (A) tmpfs 50k ops x 3 trials on #9
    def bench_tmpfs(paced):
        ctl = start_ctl("bpf_tailguard.bpf.o", ["1:0:0:0:0"]) if paced else None
        st0 = read_meta_stats()
        rates = []
        for _ in range(3):
            code = """
import os, time
d = "/dev/shm/v22_tmpfs"
os.makedirs(d, exist_ok=True)
t0 = time.monotonic()
for i in range(30000):
    p1 = f"{d}/a_{i&7}"
    p2 = f"{d}/b_{i&7}"
    fd = os.open(p1, os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o644)
    os.close(fd)
    os.replace(p1, p2)
    os.unlink(p2)
el = time.monotonic() - t0
print(30000.0 / el)
"""
            p = subprocess.run(["python3", "-c", code], capture_output=True, text=True, check=True)
            rates.append(float(p.stdout.strip()))
        st1 = read_meta_stats()
        stop_ctl(ctl)
        shutil.rmtree("/dev/shm/v22_tmpfs", ignore_errors=True)
        return round(sum(rates)/len(rates), 1), st1.get("tmpfs_bypassed", 0) - st0.get("tmpfs_bypassed", 0)

    tmpfs_unp, _ = bench_tmpfs(False)
    tmpfs_meta, tmpfs_byp = bench_tmpfs(True)
    tmpfs_overhead_pct = round((1.0 - tmpfs_meta / tmpfs_unp) * 100.0, 2)
    ns_per_call = round(((1e9 / tmpfs_meta) - (1e9 / tmpfs_unp)) / 3.0, 1)

    # (B) zram N=64 high-IOPS stress for 15s
    sh("modprobe zram num_devices=1", check=False)
    zdev = sh("zramctl --find --size 512M")
    mnt = "/var/tmp/v22_zram_mnt"
    os.makedirs(mnt, exist_ok=True)
    sh(f"mkfs.ext4 -q -F {zdev} && mount {zdev} {mnt}")
    cgs = []
    tenants = []
    for i in range(64):
        p = f"/sys/fs/cgroup/v22_n64_{i}"
        os.makedirs(p, exist_ok=True)
        cgs.append(p)
        tenants.append(f"{os.stat(p).st_ino}:0:0:0:0")
    ctl = start_ctl("bpf_tailguard.bpf.o", tenants)
    st0 = read_meta_stats()
    t0 = time.monotonic()
    # 16 worker processes cycling across 64 cgroups pushing rapid fsync+rename on RAM-backed zram ext4
    procs = []
    for w in range(16):
        my_cgs = cgs[w*4:(w+1)*4]
        code = f"""
import os, time
cgs = {my_cgs!r}
mnt = {mnt!r}
t0 = time.monotonic()
n = 0
while time.monotonic() - t0 < 15.0:
    cg = cgs[n & 3]
    with open(cg + "/cgroup.procs", "w") as f: f.write(str(os.getpid()))
    p = f"{{mnt}}/w{w}_{{n&3}}.dat"
    fd = os.open(p, os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o644)
    os.write(fd, b"Z"*512)
    os.fsync(fd)
    os.close(fd)
    n += 1
print(n)
"""
        procs.append(subprocess.Popen(["python3", "-c", code], stdout=subprocess.PIPE, text=True))
    tot_ops = sum(int(p.communicate()[0].strip() or 0) for p in procs)
    el = time.monotonic() - t0
    st1 = read_meta_stats()
    stop_ctl(ctl)
    sh(f"umount -f {mnt} && zramctl -r {zdev}", check=False)
    shutil.rmtree(mnt, ignore_errors=True)
    for p in cgs:
        try: os.rmdir(p)
        except OSError: pass
    commits = st1.get("commits_settled", 0) - st0.get("commits_settled", 0)
    return {
        "tmpfs_unp_ops_s": tmpfs_unp,
        "tmpfs_meta_ops_s": tmpfs_meta,
        "tmpfs_overhead_pct": tmpfs_overhead_pct,
        "tmpfs_ns_per_vfs_call": ns_per_call,
        "tmpfs_bypassed_delta": tmpfs_byp,
        "zram_n64_elapsed_s": round(el, 2),
        "zram_n64_total_fsync_ops": tot_ops,
        "zram_n64_ops_per_s": round(tot_ops / el, 1),
        "zram_n64_commits_settled": commits,
        "zram_n64_commits_per_s": round(commits / el, 1),
        "zram_n64_admit_calls": st1.get("admit_calls", 0) - st0.get("admit_calls", 0),
        "lockdep_violations": st1.get("lockdep_violations", 0),
    }

def test_j6_gcoal_1000():
    print("[5/6] Testing J6: M=4 x 250 = 1,000 ops G_coal shared-dir open-loop TBW...")
    base = "/var/tmp/v22_j6_gcoal"
    shutil.rmtree(base, ignore_errors=True)
    os.makedirs(base, exist_ok=True)
    cgs = []
    for i in range(4):
        p = f"/sys/fs/cgroup/v22_j6_{i}"
        os.makedirs(p, exist_ok=True)
        cgs.append(p)
    cids = [os.stat(p).st_ino for p in cgs]

    def run_m4(mode):
        wdir = f"{base}/{mode}"
        os.makedirs(wdir, exist_ok=True)
        ctl = None
        if mode == "tierA_gcoal":
            # flags=1 (locality hint), rpo=0 (strict POSIX)
            ctl = start_ctl("bpf_wearbudget.bpf.o", [f"{c}:2000:1:1:0" for c in cids], coalesce_ms=15)
        elif mode == "tierB_rpo500":
            # flags=3 (locality + RPO opt-in), rpo=500
            ctl = start_ctl("bpf_wearbudget.bpf.o", [f"{c}:2000:1:3:500" for c in cids], coalesce_ms=15)
        st0 = read_meta_stats()
        sh("sync")
        sec0 = mmc_sectors()
        t0 = time.monotonic()
        procs = []
        for idx, cg in enumerate(cgs):
            code = f"""
import os
d = "{wdir}"
buf = b"A" * 2048
for i in range(250):
    tmp = f"{{d}}/w{idx}_{{i&3}}.tmp"
    dst = f"{{d}}/w{idx}.json"
    fd = os.open(tmp, os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o644)
    os.write(fd, buf)
    os.fsync(fd)
    os.close(fd)
    os.replace(tmp, dst)
    dfd = os.open(d, os.O_RDONLY)
    os.fsync(dfd)
    os.close(dfd)
"""
            def mkpre(c):
                def _p():
                    with open(c + "/cgroup.procs", "w") as f: f.write(str(os.getpid()))
                return _p
            procs.append(subprocess.Popen(["python3", "-c", code], preexec_fn=mkpre(cg)))
        for p in procs: p.wait()
        sh("sync")
        el = time.monotonic() - t0
        sec1 = mmc_sectors()
        st1 = read_meta_stats()
        stop_ctl(ctl)
        mib = (sec1 - sec0) * 512.0 / (1024 * 1024)
        return {
            "total_ops": 1000,
            "elapsed_s": round(el, 2),
            "phys_mib": round(mib, 3),
            "kib_per_op": round(mib * 1024.0 / 1000.0, 2),
            "locality_steered": st1.get("locality_steered", 0) - st0.get("locality_steered", 0),
            "rpo_suppressed": st1.get("rpo_suppressed", 0) - st0.get("rpo_suppressed", 0),
            "commits_settled": st1.get("commits_settled", 0) - st0.get("commits_settled", 0),
        }

    unp = run_m4("unprotected")
    ta  = run_m4("tierA_gcoal")
    tb  = run_m4("tierB_rpo500")
    shutil.rmtree(base, ignore_errors=True)
    for p in cgs: os.rmdir(p)
    return {
        "unprotected": unp,
        "tierA_gcoal": ta,
        "tierB_rpo500": tb,
        "tierA_cut_pct": round((1.0 - ta["kib_per_op"] / unp["kib_per_op"]) * 100.0, 1),
        "tierB_reduction_x": round(unp["kib_per_op"] / max(tb["kib_per_op"], 0.01), 2),
    }

def test_j8_dmthin_directio_pagecache():
    print("[6/6] Testing J8: Clean --direct-io=on 4x dm-thin DRAM page-cache check...")
    base = "/var/tmp/v22_j8_dio"
    shutil.rmtree(base, ignore_errors=True)
    os.makedirs(base, exist_ok=True)
    meta_img = f"{base}/meta.img"
    data_img = f"{base}/data.img"
    sh(f"truncate -s 16M {meta_img} && truncate -s 1024M {data_img}")
    # CRITICAL FIX: --direct-io=on eliminates host ext4 page-cache double-caching!
    loop_meta = sh(f"losetup -f --show --direct-io=on {meta_img}")
    loop_data = sh(f"losetup -f --show --direct-io=on {data_img}")
    mnts = [f"{base}/vol{i}" for i in range(4)]
    for m in mnts: os.makedirs(m, exist_ok=True)
    try:
        sh(f"dmsetup create ww_dio_tpool --table '0 2097152 thin-pool {loop_meta} {loop_data} 128 0'")
        for i in range(4):
            sh(f"dmsetup message ww_dio_tpool 0 'create_thin {i}'")
            sh(f"dmsetup create ww_dio_thin{i} --table '0 524288 thin /dev/mapper/ww_dio_tpool {i}'")
            sh(f"mkfs.ext4 -q -F /dev/mapper/ww_dio_thin{i}")
            sh(f"mount /dev/mapper/ww_dio_thin{i} {mnts[i]}")
        blob = os.urandom(1024 * 1024)
        for m in mnts:
            with open(f"{m}/base32m.bin", "wb") as f:
                for _ in range(32): f.write(blob)
        sdir = f"{base}/shared"
        os.makedirs(sdir, exist_ok=True)
        with open(f"{sdir}/base32m.bin", "wb") as f:
            for _ in range(32): f.write(blob)

        sh("sync && echo 3 > /proc/sys/vm/drop_caches")
        time.sleep(0.4)
        c0 = read_mem_cached_kib()
        for m in mnts:
            with open(f"{m}/base32m.bin", "rb") as f:
                while f.read(1024 * 1024): pass
        c1 = read_mem_cached_kib()
        dmthin_mib = round((c1 - c0) / 1024.0, 2)

        sh("sync && echo 3 > /proc/sys/vm/drop_caches")
        time.sleep(0.4)
        c2 = read_mem_cached_kib()
        for _ in range(4):
            with open(f"{sdir}/base32m.bin", "rb") as f:
                while f.read(1024 * 1024): pass
        c3 = read_mem_cached_kib()
        shared_mib = round((c3 - c2) / 1024.0, 2)
        return {
            "losetup_direct_io": True,
            "dm_thin_4x_32mib_cached_mib": dmthin_mib,
            "shared_ext4_32mib_cached_mib": shared_mib,
            "cache_inflation_x": round(dmthin_mib / max(shared_mib, 1.0), 2),
        }
    finally:
        for m in mnts: sh(f"umount -f {m}", check=False)
        for i in range(4): sh(f"dmsetup remove -f ww_dio_thin{i}", check=False)
        sh("dmsetup remove -f ww_dio_tpool", check=False)
        sh(f"losetup -d {loop_meta} {loop_data}", check=False)
        shutil.rmtree(base, ignore_errors=True)

def main():
    res = {
        "kernel": os.uname().release,
        "version": os.uname().version,
        "lockdep_present": os.path.exists("/proc/lockdep"),
        "slabinfo": check_slabinfo(),
        "j2_copyup_500": test_j2_copyup_500(),
        "j3_uring_v22": test_j3_uring_v22(),
        "j5_zram_n64_tmpfs": test_j5_zram_n64_and_tmpfs(),
        "j6_gcoal_1000": test_j6_gcoal_1000(),
        "j8_dmthin_directio_pagecache": test_j8_dmthin_directio_pagecache(),
    }
    with open(OUT, "w") as f:
        json.dump(res, f, indent=2)
    print(json.dumps(res, indent=2))
    print(f"Saved to {OUT}")

if __name__ == "__main__":
    main()
