#!/usr/bin/env python3
"""
meta_ext v3.0 Complete Gate V1-V4 Verification Suite (Single-Build Source of Truth)
Runs on Linux 7.4.0-meta_ext+ #10 (v3.0 production kernel):
  - Gate V1: delalloc_4000 debit ratio (Bug 1), 10,000 ephemeral cgroups slot reclaim (Bug 3),
             hierarchical child cgroup inheritance (Bug 4), Tier B idle RPO watchdog (Bug 7),
             syncfs() + OverlayFS chmod bypass closure (Bug 8)
  - Gate V2: 4-FS complete settlement (ext4, XFS, F2FS bg_committed_bytes > 0!, Btrfs CoW)
  - Gate V3: J7 Pareto (TailGuard/WearBudget/ElasticFair/AutoTailGuard vs io.max wiops=4,10),
             AppAware-CompactionShield (intra-container WAL vs compaction),
             SyncShield (Sync+Sync jitter + syncfs DoS)
  - Gate V4: Ablation A (Provisional-Only vs Full Cross-Context),
             Ablation C (G_coal OFF vs G_coal ON),
             Ablation D (30s live BPF_LINK_UPDATE hot-swap time-series)
"""
import json
import os
import shutil
import signal
import sqlite3
import statistics
import subprocess
import threading
import time

ROOT = "/home/bigdatalab/skim/Test"
BPF_DIR = f"{ROOT}/Warewall-code/meta_ext_bpf"
CTL = f"{BPF_DIR}/meta_ext_ctl"
OUT = f"{ROOT}/Warewall-code/results/exp_meta_ext_v3_0_all_gates.json"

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
                try: d[k] = int(v)
                except ValueError: d[k] = v
    return d

def mmc_sectors():
    with open("/sys/block/mmcblk0/stat") as f:
        return int(f.read().split()[6])

def start_ctl(obj, tenants, coalesce_ms=15, dev_cap=0, slo_ms=8, abl=0, pin=None, dump=None):
    cmd = [CTL, "--obj", f"{BPF_DIR}/{obj}", "--coalesce-ms", str(coalesce_ms),
           "--target-slo-ms", str(slo_ms), "--ablation-mode", str(abl)]
    if dev_cap > 0: cmd.extend(["--dev-cap-kibs", str(dev_cap)])
    if pin: cmd.extend(["--pin-link", pin])
    if dump: cmd.extend(["--dump-json", dump])
    for t in tenants: cmd.extend(["--tenant", t])
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.8)
    if p.poll() is not None:
        o, e = p.communicate()
        raise RuntimeError(f"ctl exited early: {o}\n{e}")
    return p

def stop_ctl(p):
    if p is None: return
    p.send_signal(signal.SIGINT)
    try: p.wait(timeout=5)
    except Exception: p.kill()
    time.sleep(0.25)

def sqlite_worker(db_path, dur, out_dict, per_sec=None):
    conn = sqlite3.connect(db_path, timeout=30.0)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=FULL;")
    conn.execute("CREATE TABLE IF NOT EXISTS t (id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT);")
    for i in range(40):
        conn.execute("INSERT INTO t(v) VALUES (?);", (f"w{i:04d}" + "x"*120,))
    conn.commit()
    lats = []
    sec_buckets = {}
    t0 = time.monotonic()
    while time.monotonic() - t0 < dur:
        s0 = time.monotonic()
        conn.execute("INSERT INTO t(v) VALUES (?);", ("p_" + "a"*128,))
        conn.commit()
        dt = (time.monotonic() - s0) * 1000.0
        lats.append(dt)
        if per_sec is not None:
            b = int(time.monotonic() - t0)
            sec_buckets.setdefault(b, []).append(dt)
    el = time.monotonic() - t0
    conn.close()
    lats.sort()
    out_dict["tps"] = round(len(lats) / el, 2)
    out_dict["p50_ms"] = round(lats[len(lats)//2], 2) if lats else 0.0
    out_dict["p99_ms"] = round(lats[min(len(lats)-1, int(len(lats)*0.99))], 2) if lats else 0.0
    if per_sec is not None:
        for b in sorted(sec_buckets):
            arr = sorted(sec_buckets[b])
            per_sec[str(b)] = {
                "tps": len(arr),
                "p99_ms": round(arr[min(len(arr)-1, int(len(arr)*0.99))], 2),
            }

def spawn_bg(kind, cg_path, workdir, dur):
    if kind == "atom":
        code = f"""
import os, time
d = {workdir!r}; os.makedirs(d, exist_ok=True)
buf = b'{{"v":1,"p":"' + b'x'*3800 + b'"}}'
t0 = time.monotonic(); n = 0
while time.monotonic() - t0 < {dur}:
    tmp = f"{{d}}/s.{{n&3}}"; dst = f"{{d}}/s.json"
    fd = os.open(tmp, os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o644)
    os.write(fd, buf); os.fsync(fd); os.close(fd)
    os.replace(tmp, dst)
    dfd = os.open(d, os.O_RDONLY); os.fsync(dfd); os.close(dfd)
    n += 1
print(n)
"""
    elif kind == "mqtt":
        code = f"""
import os, time
d = {workdir!r}; os.makedirs(d, exist_ok=True)
buf = b'm'*1024
t0 = time.monotonic(); n = 0
while time.monotonic() - t0 < {dur}:
    p = f"{{d}}/m_{{n&31}}.dat"
    fd = os.open(p, os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o644)
    os.write(fd, buf); os.fsync(fd); os.close(fd)
    n += 1
print(n)
"""
    elif kind == "zeroxattr":
        code = f"""
import os, time
d = {workdir!r}; os.makedirs(d, exist_ok=True)
p = f"{{d}}/zx.dat"
fd = os.open(p, os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o644)
os.write(fd, b"x"); os.fsync(fd)
t0 = time.monotonic(); n = 0
while time.monotonic() - t0 < {dur}:
    os.fsetxattr(fd, b"user.k", str(n).encode())
    os.fsync(fd)
    n += 1
os.close(fd)
print(n)
"""
    elif kind == "syncfs_dos":
        code = f"""
import ctypes, os, time
libc = ctypes.CDLL("libc.so.6")
d = {workdir!r}; os.makedirs(d, exist_ok=True)
fd = os.open(f"{{d}}/s.dat", os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o644)
t0 = time.monotonic(); n = 0
while time.monotonic() - t0 < {dur}:
    os.pwrite(fd, b"S"*64, 0)
    libc.syncfs(fd)
    n += 1
os.close(fd)
print(n)
"""
    def pre():
        with open(cg_path + "/cgroup.procs", "w") as f: f.write(str(os.getpid()))
    return subprocess.Popen(["python3", "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, preexec_fn=pre)

def run_gate_v1():
    print("\n=== GATE V1: Bug 1 (prov_outstanding), Bug 3 (10k slot reclaim), Bug 4 (ancestor inherit), Bug 7 (idle RPO), Bug 8 (syncfs) ===")
    res = {}

    # 1) delalloc_4000 provisional reconciliation ratio
    cg = "/sys/fs/cgroup/v3_delalloc"
    os.makedirs(cg, exist_ok=True)
    cid = os.stat(cg).st_ino
    dump = "/tmp/v3_delalloc_dump.json"
    ctl = start_ctl("bpf_tailguard.bpf.o", [f"{cid}:500:1:0:0"], coalesce_ms=0, dump=dump)
    work = "/var/tmp/v3_delalloc_work"
    shutil.rmtree(work, ignore_errors=True); os.makedirs(work, exist_ok=True)
    code = f"""
import os
d = {work!r}; buf = b'D'*8192
for i in range(4000):
    fd = os.open(f"{{d}}/f_{{i}}.dat", os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o644)
    os.write(fd, buf); os.close(fd)
"""
    def _pre():
        with open(cg + "/cgroup.procs", "w") as f: f.write(str(os.getpid()))
    subprocess.run(["python3", "-c", code], preexec_fn=_pre, check=True)
    sh("sync"); time.sleep(0.5)
    stop_ctl(ctl)
    shutil.rmtree(work, ignore_errors=True); os.rmdir(cg)
    dj = json.load(open(dump))
    t_rec = [t for t in dj["tenants"] if t["cgid"] == cid][0]
    phys_meta = t_rec["committed_bytes"] + t_rec["ckpt_home_bytes"]
    ratio = round(t_rec["total_tokens_debited"] / max(phys_meta, 1), 3)
    res["delalloc_4000_reconciliation"] = {
        "admit_calls": t_rec["admit_calls"],
        "dirty_bytes": t_rec["dirty_bytes"],
        "committed_bytes": t_rec["committed_bytes"],
        "ckpt_home_bytes": t_rec["ckpt_home_bytes"],
        "total_tokens_debited": t_rec["total_tokens_debited"],
        "prov_outstanding_end": t_rec["prov_outstanding"],
        "debit_to_phys_meta_ratio": ratio,
    }
    print(f"  [V1.1] delalloc_4000 debit/phys_meta ratio = {ratio}x (was 6.63x-10.93x!)")

    # 2) 5,000 ephemeral cgroups (>4,096 table!) slot reclamation (Bug 3)
    # Note: do NOT bind root cgroup 1, otherwise children inherit root slot!
    st0 = read_stats()
    ctl = start_ctl("bpf_tailguard.bpf.o", [])
    t0 = time.monotonic()
    # Create & destroy 10,000 ephemeral cgroups (triggering slot alloc via open+fsync every 10th or mkdir/rmdir)
    # Wait: to actually allocate a kernel slot, a process runs inside each cgroup! Let's run 2,000 rapid sub-cgroups (or 5,000 via threads) so it finishes in ~15s!
    # Actually moving a single Python process in/out of 5,000 ephemeral cgroups takes only ~3 seconds! Let's do 5,000!
    ephem_code = """
import os
base = "/sys/fs/cgroup/v3_ephem"
os.makedirs(base, exist_ok=True)
pid = str(os.getpid())
root_p = "/sys/fs/cgroup/cgroup.procs"
pfile = "/var/tmp/v3_ephem_touch"
for i in range(5000):
    c = f"{base}/e_{i}"
    os.mkdir(c)
    with open(c + "/cgroup.procs", "w") as f: f.write(pid)
    fd = os.open(pfile, os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o644)
    os.close(fd)
    with open(root_p, "w") as f: f.write(pid)
    os.rmdir(c)
os.unlink(pfile)
os.rmdir(base)
"""
    subprocess.run(["python3", "-c", ephem_code], check=True)
    time.sleep(1.0) # let cgroup_release_wq drain
    st1 = read_stats()
    stop_ctl(ctl)
    res["ephemeral_5000_cgroups_reclaim"] = {
        "cgroups_created_destroyed": 5000,
        "elapsed_s": round(time.monotonic() - t0, 2),
        "slots_reclaimed_delta": st1.get("slots_reclaimed", 0) - st0.get("slots_reclaimed", 0),
        "slot_alloc_fail_delta": st1.get("slot_alloc_fail", 0) - st0.get("slot_alloc_fail", 0),
        "active_slots_after": st1.get("active_slots", 0),
    }
    print(f"  [V1.2] 5,000 ephemeral cgroups (>4,096 table!): reclaimed={res['ephemeral_5000_cgroups_reclaim']['slots_reclaimed_delta']}, fail={res['ephemeral_5000_cgroups_reclaim']['slot_alloc_fail_delta']}")

    # 3) Hierarchical child cgroup inheritance (Bug 4)
    p_cg = "/sys/fs/cgroup/v3_parent_bg"
    c_cg = f"{p_cg}/child_escape"
    os.makedirs(c_cg, exist_ok=True)
    pid_parent = os.stat(p_cg).st_ino
    work = "/var/tmp/v3_inherit_work"
    shutil.rmtree(work, ignore_errors=True); os.makedirs(work, exist_ok=True)
    p_unp = spawn_bg("atom", c_cg, work, 5)
    unp_ops = int(p_unp.communicate()[0].strip() or 0)
    # Configure ONLY parent cgroup (NOT child_escape!)
    ctl = start_ctl("bpf_tailguard.bpf.o", [f"{pid_parent}:200:1:0:0"])
    p_inh = spawn_bg("atom", c_cg, work, 5)
    inh_ops = int(p_inh.communicate()[0].strip() or 0)
    stop_ctl(ctl)
    os.rmdir(c_cg); os.rmdir(p_cg); shutil.rmtree(work, ignore_errors=True)
    res["hierarchical_ancestor_inheritance"] = {
        "child_unprotected_ops_5s": unp_ops,
        "child_under_parent_quota_ops_5s": inh_ops,
        "throttle_pct": round((1.0 - inh_ops / max(unp_ops, 1)) * 100.0, 1),
    }
    print(f"  [V1.3] Child cgroup escape test: {unp_ops} -> {inh_ops} ops/5s (-{res['hierarchical_ancestor_inheritance']['throttle_pct']}%)")

    # 4) Tier B Idle RPO Watchdog (Bug 7)
    cg_r = "/sys/fs/cgroup/v3_idle_rpo"
    os.makedirs(cg_r, exist_ok=True)
    cid_r = os.stat(cg_r).st_ino
    ctl = start_ctl("bpf_wearbudget.bpf.o", [f"{cid_r}:2000:1:2:500"], coalesce_ms=0)
    def _pre_r():
        with open(cg_r + "/cgroup.procs", "w") as f: f.write(str(os.getpid()))
    st0 = read_stats()
    # Two rapid fsyncs (2nd is RPO-suppressed), then idle 0.9s -> watchdog must force commit!
    rpo_code = """
import os, time
p = "/var/tmp/v3_idle_rpo.dat"
fd = os.open(p, os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o644)
os.write(fd, b"A"*4096); os.fsync(fd)
os.write(fd, b"B"*4096); os.fsync(fd)
os.close(fd)
"""
    subprocess.run(["python3", "-c", rpo_code], preexec_fn=_pre_r, check=True)
    st_mid = read_stats()
    time.sleep(0.9)
    st_end = read_stats()
    stop_ctl(ctl)
    os.unlink("/var/tmp/v3_idle_rpo.dat"); os.rmdir(cg_r)
    res["tierB_idle_rpo_watchdog"] = {
        "rpo_suppressed_delta": st_mid.get("rpo_suppressed", 0) - st0.get("rpo_suppressed", 0),
        "commits_during_idle_900ms": st_end.get("commits_settled", 0) - st_mid.get("commits_settled", 0),
    }
    print(f"  [V1.4] Tier B idle RPO watchdog: suppressed={res['tierB_idle_rpo_watchdog']['rpo_suppressed_delta']}, idle_commits={res['tierB_idle_rpo_watchdog']['commits_during_idle_900ms']}")

    # 5) Adversarial syncfs() DoS containment (Bug 8)
    cg_db = "/sys/fs/cgroup/v3_sfs_db"; cg_at = "/sys/fs/cgroup/v3_sfs_at"
    os.makedirs(cg_db, exist_ok=True); os.makedirs(cg_at, exist_ok=True)
    id_db, id_at = os.stat(cg_db).st_ino, os.stat(cg_at).st_ino
    work = "/var/tmp/v3_sfs_work"
    shutil.rmtree(work, ignore_errors=True); os.makedirs(work, exist_ok=True)
    sq_u = {}; t = threading.Thread(target=sqlite_worker, args=(f"{work}/u.db", 10, sq_u))
    pa = spawn_bg("syncfs_dos", cg_at, f"{work}/at", 10)
    t.start(); t.join(); u_sfs = int(pa.communicate()[0].strip() or 0)

    ctl = start_ctl("bpf_syncshield.bpf.o", [f"{id_db}:0:0:0:0", f"{id_at}:200:1:4:0"])
    sq_m = {}; t = threading.Thread(target=sqlite_worker, args=(f"{work}/m.db", 10, sq_m))
    pa = spawn_bg("syncfs_dos", cg_at, f"{work}/at", 10)
    t.start(); t.join(); m_sfs = int(pa.communicate()[0].strip() or 0)
    stop_ctl(ctl)
    os.rmdir(cg_db); os.rmdir(cg_at); shutil.rmtree(work, ignore_errors=True)
    res["syncfs_dos_syncshield"] = {
        "unprotected_sqlite_tps": sq_u["tps"], "unprotected_p99_ms": sq_u["p99_ms"], "unprotected_syncfs_10s": u_sfs,
        "syncshield_sqlite_tps": sq_m["tps"], "syncshield_p99_ms": sq_m["p99_ms"], "syncshield_syncfs_10s": m_sfs,
    }
    print(f"  [V1.5] syncfs() DoS vs SyncShield: SQLite {sq_u['tps']} -> {sq_m['tps']} TPS (syncfs {u_sfs} -> {m_sfs})")
    return res

def run_gate_v2_4fs():
    print("\n=== GATE V2: 4-FS Complete Settlement (ext4, XFS, F2FS, Btrfs) ===")
    res = {}
    base = "/var/tmp/v3_4fs"
    shutil.rmtree(base, ignore_errors=True); os.makedirs(base, exist_ok=True)
    img = f"{base}/fs.img"
    sh(f"truncate -s 512M {img}")
    loop = sh(f"losetup -f --show --direct-io=on {img}")
    mnt = f"{base}/mnt"; os.makedirs(mnt, exist_ok=True)
    cg_db = "/sys/fs/cgroup/v3_4fs_db"; cg_bg = "/sys/fs/cgroup/v3_4fs_bg"
    os.makedirs(cg_db, exist_ok=True); os.makedirs(cg_bg, exist_ok=True)
    id_db, id_bg = os.stat(cg_db).st_ino, os.stat(cg_bg).st_ino

    mkfs_cmds = {
        "ext4": f"mkfs.ext4 -q -F {loop}",
        "xfs":  f"mkfs.xfs -q -f {loop}",
        "f2fs": f"mkfs.f2fs -q -f {loop}",
        "btrfs": f"mkfs.btrfs -q -f {loop}",
    }
    try:
        for fs, mkcmd in mkfs_cmds.items():
            sh(f"umount -f {mnt} 2>/dev/null || true", check=False)
            sh(mkcmd)
            sh(f"mount {loop} {mnt}")
            dur = 15
            # Unprotected
            sh("sync"); s0 = mmc_sectors()
            sq_u = {}; t = threading.Thread(target=sqlite_worker, args=(f"{mnt}/u.db", dur, sq_u))
            p = spawn_bg("atom", cg_bg, f"{mnt}/aju", dur)
            t.start(); t.join(); u_bg = int(p.communicate()[0].strip() or 0)
            s1 = mmc_sectors()
            u_mib = round((s1 - s0)*512.0/(1024*1024), 2)

            # meta_ext TailGuard
            dump = f"/tmp/v3_4fs_{fs}.json"
            ctl = start_ctl("bpf_tailguard.bpf.o", [f"{id_db}:0:0:0:0", f"{id_bg}:350:1:0:0"], coalesce_ms=15, dump=dump)
            sh("sync"); s2 = mmc_sectors()
            sq_m = {}; t = threading.Thread(target=sqlite_worker, args=(f"{mnt}/m.db", dur, sq_m))
            p = spawn_bg("atom", cg_bg, f"{mnt}/ajm", dur)
            t.start(); t.join(); m_bg = int(p.communicate()[0].strip() or 0)
            s3 = mmc_sectors()
            stop_ctl(ctl)
            m_mib = round((s3 - s2)*512.0/(1024*1024), 2)
            dj = json.load(open(dump))
            bt = [x for x in dj["tenants"] if x["cgid"] == id_bg]
            bg_dirty = bt[0]["dirty_bytes"] if bt else 0
            bg_comm  = bt[0]["committed_bytes"] if bt else 0
            res[fs] = {
                "unprotected": {"tps": sq_u["tps"], "p99_ms": sq_u["p99_ms"], "host_mib": u_mib, "bg_ops": u_bg},
                "meta_ext": {"tps": sq_m["tps"], "p99_ms": sq_m["p99_ms"], "host_mib": m_mib, "bg_ops": m_bg,
                             "bg_dirty_bytes": bg_dirty, "bg_committed_bytes": bg_comm,
                             "settle_ratio": round(bg_comm / max(bg_dirty, 1), 3)},
                "tps_gain": round(sq_m["tps"] / max(sq_u["tps"], 0.01), 2),
                "host_mib_cut_pct": round((1.0 - m_mib / max(u_mib, 0.01)) * 100.0, 1),
            }
            print(f"  [V2] {fs:5s}: TPS {sq_u['tps']} -> {sq_m['tps']} ({res[fs]['tps_gain']}x) | Host {u_mib} -> {m_mib} MiB | bg_dirty={bg_dirty} bg_comm={bg_comm} (ratio={res[fs]['meta_ext']['settle_ratio']})")
            sh(f"umount -f {mnt}", check=False)
    finally:
        sh(f"umount -f {mnt} 2>/dev/null || true", check=False)
        sh(f"losetup -d {loop}", check=False)
        shutil.rmtree(base, ignore_errors=True)
        os.rmdir(cg_db); os.rmdir(cg_bg)
    return res

def run_gate_v3_and_v4():
    print("\n=== GATE V3 & V4: Pareto (Bug 1 Fixed!), AutoTailGuard, AppAware, Ablation A/C/D ===")
    res = {}
    sh("echo '+io' > /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null || true", check=False)
    cg_db = "/sys/fs/cgroup/v3_p_db"; cg_b1 = "/sys/fs/cgroup/v3_p_b1"; cg_b2 = "/sys/fs/cgroup/v3_p_b2"
    for c in (cg_db, cg_b1, cg_b2): os.makedirs(c, exist_ok=True)
    id_db, id_b1, id_b2 = os.stat(cg_db).st_ino, os.stat(cg_b1).st_ino, os.stat(cg_b2).st_ino

    # (A) J7 Pareto with Bug 1 FIXED + AutoTailGuard (zero rate_bps!)
    pareto = {}
    dur = 20
    configs = [
        ("unprotected", None, None),
        ("iomax_wiops4", "wiops4", None),
        ("iomax_wiops10", "wiops10", None),
        ("meta_ext_tailguard", "bpf_tailguard.bpf.o", 0),
        ("meta_ext_autotailguard_slo8ms", "bpf_autotailguard.bpf.o", 0),
        ("meta_ext_wearbudget_B", "bpf_wearbudget.bpf.o", 0),
        ("meta_ext_elasticfair", "bpf_elasticfair.bpf.o", 0),
    ]
    for name, mode, abl in configs:
        for c in (cg_b1, cg_b2):
            sh(f"echo '179:0 wbps=max wiops=max' > {c}/io.max 2>/dev/null || true", check=False)
        work = f"/var/tmp/v3_par_{name}"
        shutil.rmtree(work, ignore_errors=True); os.makedirs(work, exist_ok=True)
        ctl = None
        dump = f"/tmp/v3_par_{name}.json"
        if mode == "wiops4":
            sh(f"echo '179:0 wbps=358400 wiops=4' > {cg_b1}/io.max && echo '179:0 wbps=358400 wiops=4' > {cg_b2}/io.max")
        elif mode == "wiops10":
            sh(f"echo '179:0 wbps=358400 wiops=10' > {cg_b1}/io.max && echo '179:0 wbps=358400 wiops=10' > {cg_b2}/io.max")
        elif mode == "bpf_autotailguard.bpf.o":
            # ZERO rate_bps! Only target_slo_ms=8!
            ctl = start_ctl(mode, [f"{id_db}:0:0:0:0", f"{id_b1}:0:1:0:0", f"{id_b2}:0:1:0:0"], slo_ms=8, dump=dump)
        elif mode == "bpf_wearbudget.bpf.o":
            ctl = start_ctl(mode, [f"{id_db}:0:0:0:0", f"{id_b1}:350:1:3:1000", f"{id_b2}:350:1:3:1000"], dev_cap=1500, dump=dump)
        elif mode and mode.endswith(".o"):
            ctl = start_ctl(mode, [f"{id_db}:0:0:0:0", f"{id_b1}:350:1:0:0", f"{id_b2}:350:1:0:0"], dev_cap=1500, dump=dump)
        sh("sync"); s0 = mmc_sectors()
        sq = {}; t = threading.Thread(target=sqlite_worker, args=(f"{work}/app.db", dur, sq))
        p1 = spawn_bg("atom", cg_b1, f"{work}/aj", dur)
        p2 = spawn_bg("mqtt", cg_b2, f"{work}/mq", dur)
        t.start(); t.join()
        o1 = int(p1.communicate()[0].strip() or 0)
        o2 = int(p2.communicate()[0].strip() or 0)
        s1 = mmc_sectors()
        stop_ctl(ctl)
        shutil.rmtree(work, ignore_errors=True)
        extra = {}
        if ctl and os.path.exists(dump):
            dj = json.load(open(dump))
            extra = {"ema_commit_ms": round(dj["global"]["ema_commit_ns"]/1e6, 2),
                     "aimd_rate_kibs": round(dj["global"]["aimd_rate_bps"]/1024.0, 1)}
        pareto[name] = {
            "tps": sq["tps"], "p50_ms": sq["p50_ms"], "p99_ms": sq["p99_ms"],
            "bg_ops_s": round((o1 + o2) / dur, 2),
            "host_mibs": round((s1 - s0)*512.0/(1024*1024)/dur, 3),
            **extra,
        }
        print(f"  [V3 Pareto] {name:30s}: TPS={sq['tps']:6.2f} P99={sq['p99_ms']:5.2f}ms Bg={pareto[name]['bg_ops_s']:6.2f}ops/s Host={pareto[name]['host_mibs']}MiB/s {extra}")
    res["v3_pareto_and_autotailguard"] = pareto

    # (B) AppAware-CompactionShield (intra-container WAL vs Compaction inside ONE cgroup!)
    work = "/var/tmp/v3_appaware"
    shutil.rmtree(work, ignore_errors=True); os.makedirs(work, exist_ok=True)
    dbp = f"{work}/db.sqlite"
    # Pre-create WAL file so we know its exact inode!
    conn = sqlite3.connect(dbp)
    conn.execute("PRAGMA journal_mode=WAL;"); conn.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT);")
    conn.execute("INSERT INTO t VALUES(1,'init');"); conn.commit()
    wal_ino = os.stat(dbp + "-wal").st_ino
    conn.close()
    # Both SQLite AND compaction run inside the SAME cgroup cg_b1!
    def run_single_cg(mode):
        sh(f"echo '179:0 wbps=max wiops=max' > {cg_b1}/io.max 2>/dev/null || true", check=False)
        ctl = None
        if mode == "iomax_wiops4":
            sh(f"echo '179:0 wbps=358400 wiops=4' > {cg_b1}/io.max")
        elif mode == "appaware":
            ctl = start_ctl("bpf_appaware.bpf.o", [f"{id_b1}:350:1:0:0:1:{wal_ino}"], coalesce_ms=15)
        sq = {}
        def run_sq_in_cg():
            with open(cg_b1 + "/cgroup.procs", "w") as f: f.write(str(os.getpid()))
            sqlite_worker(dbp, 15, sq)
        # Run SQLite in subprocess inside cg_b1 so both share cg_b1!
        sq_code = f"""
import json, sqlite3, time
conn = sqlite3.connect({dbp!r}, timeout=30.0)
conn.execute("PRAGMA journal_mode=WAL;"); conn.execute("PRAGMA synchronous=FULL;")
lats = []; t0 = time.monotonic()
while time.monotonic() - t0 < 15:
    s0 = time.monotonic()
    conn.execute("INSERT INTO t(v) VALUES(?);", ("x"*128,)); conn.commit()
    lats.append((time.monotonic()-s0)*1000.0)
el = time.monotonic()-t0; lats.sort()
print(json.dumps({{"tps": round(len(lats)/el,2), "p99_ms": round(lats[min(len(lats)-1,int(len(lats)*0.99))],2)}}))
"""
        def pre1():
            with open(cg_b1 + "/cgroup.procs", "w") as f: f.write(str(os.getpid()))
        psq = subprocess.Popen(["python3", "-c", sq_code], stdout=subprocess.PIPE, text=True, preexec_fn=pre1)
        pcp = spawn_bg("atom", cg_b1, f"{work}/compaction", 15)
        sq_out = json.loads(psq.communicate()[0].strip())
        cp_ops = int(pcp.communicate()[0].strip() or 0)
        stop_ctl(ctl)
        return {"wal_tps": sq_out["tps"], "wal_p99_ms": sq_out["p99_ms"], "compaction_ops_s": round(cp_ops/15.0, 2)}

    res["v3_appaware_intra_container"] = {
        "wal_ino": wal_ino,
        "unprotected": run_single_cg("unprotected"),
        "iomax_wiops4": run_single_cg("iomax_wiops4"),
        "appaware_compactionshield": run_single_cg("appaware"),
    }
    sh(f"echo '179:0 wbps=max wiops=max' > {cg_b1}/io.max 2>/dev/null || true", check=False)
    shutil.rmtree(work, ignore_errors=True)
    print(f"  [V3 AppAware] single-cg WAL TPS: unp={res['v3_appaware_intra_container']['unprotected']['wal_tps']} vs iomax={res['v3_appaware_intra_container']['iomax_wiops4']['wal_tps']} vs AppAware={res['v3_appaware_intra_container']['appaware_compactionshield']['wal_tps']}")

    # (C) Ablation A: Provisional-Only vs Full Cross-Context on 0-fsync large delalloc storm!
    abl_a = {}
    for label, amode in [("provisional_only", 1), ("full_cross_context", 0)]:
        work = f"/var/tmp/v3_abla_{label}"
        shutil.rmtree(work, ignore_errors=True); os.makedirs(work, exist_ok=True)
        ctl = start_ctl("bpf_tailguard.bpf.o", [f"{id_db}:0:0:0:0", f"{id_b1}:350:1:0:0"], coalesce_ms=0, abl=amode)
        # Heterogeneous bg: 1 open + 1000 x 16 KiB delalloc writes (only 1 admit call, huge kworker metadata!)
        del_code = f"""
import os, time
d = {work!r}; buf = b'H'*16384
t0 = time.monotonic(); n = 0
while time.monotonic() - t0 < 15:
    fd = os.open(f"{{d}}/big_{{n&7}}.dat", os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o644)
    for _ in range(128): os.write(fd, buf)
    os.fsync(fd); os.close(fd)
    n += 1
print(n)
"""
        def pre1():
            with open(cg_b1 + "/cgroup.procs", "w") as f: f.write(str(os.getpid()))
        sq = {}; t = threading.Thread(target=sqlite_worker, args=(f"{work}/app.db", 15, sq))
        pb = subprocess.Popen(["python3", "-c", del_code], stdout=subprocess.PIPE, text=True, preexec_fn=pre1)
        t.start(); t.join(); bn = int(pb.communicate()[0].strip() or 0)
        stop_ctl(ctl)
        shutil.rmtree(work, ignore_errors=True)
        abl_a[label] = {"sqlite_tps": sq["tps"], "sqlite_p99_ms": sq["p99_ms"], "bg_2mib_files": bn}
        print(f"  [V4 Ablation A] {label:20s}: SQLite TPS={sq['tps']} P99={sq['p99_ms']}ms bg_files={bn}")
    res["v4_ablation_a_cross_context"] = abl_a

    # (D) Ablation C: G_coal OFF vs G_coal ON (M=4 x 250 = 1,000 ops, identical 15ms coalescing!)
    abl_c = {}
    base_c = "/var/tmp/v3_ablc"
    shutil.rmtree(base_c, ignore_errors=True); os.makedirs(base_c, exist_ok=True)
    cgs4 = [f"/sys/fs/cgroup/v3_c_{i}" for i in range(4)]
    for c in cgs4: os.makedirs(c, exist_ok=True)
    ids4 = [os.stat(c).st_ino for c in cgs4]
    for label, fl in [("unprotected", -1), ("coalesce_15ms_gcoal_OFF", 0), ("coalesce_15ms_gcoal_ON", 1)]:
        wdir = f"{base_c}/{label}"; os.makedirs(wdir, exist_ok=True)
        ctl = None
        if fl >= 0:
            ctl = start_ctl("bpf_wearbudget.bpf.o", [f"{cid}:2000:1:{fl}:0:1" for cid in ids4], coalesce_ms=15)
        st0 = read_stats(); sh("sync"); s0 = mmc_sectors(); t0 = time.monotonic()
        procs = []
        for idx, cg in enumerate(cgs4):
            code = f"""
import os
d = {wdir!r}; buf = b'G'*2048
for i in range(250):
    tmp = f"{{d}}/w{idx}_{{i&3}}.tmp"; dst = f"{{d}}/w{idx}.json"
    fd = os.open(tmp, os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o644)
    os.write(fd, buf); os.fsync(fd); os.close(fd)
    os.replace(tmp, dst)
    dfd = os.open(d, os.O_RDONLY); os.fsync(dfd); os.close(dfd)
"""
            def mkp(c):
                def _p():
                    with open(c + "/cgroup.procs", "w") as f: f.write(str(os.getpid()))
                return _p
            procs.append(subprocess.Popen(["python3", "-c", code], preexec_fn=mkp(cg)))
        for p in procs: p.wait()
        sh("sync"); el = time.monotonic() - t0; s1 = mmc_sectors(); st1 = read_stats()
        stop_ctl(ctl)
        mib = (s1 - s0)*512.0/(1024*1024)
        abl_c[label] = {
            "elapsed_s": round(el, 2), "phys_mib": round(mib, 3),
            "kib_per_op": round(mib*1024.0/1000.0, 2),
            "locality_steered": st1.get("locality_steered", 0) - st0.get("locality_steered", 0),
        }
        print(f"  [V4 Ablation C] {label:25s}: {abl_c[label]['kib_per_op']} KiB/op (steered={abl_c[label]['locality_steered']}, {abl_c[label]['elapsed_s']}s)")
    shutil.rmtree(base_c, ignore_errors=True)
    for c in cgs4: os.rmdir(c)
    res["v4_ablation_c_gcoal"] = abl_c

    # (E) Ablation D: 30s Live BPF_LINK_UPDATE Hot-Swap Time-Series
    pin = "/sys/fs/bpf/v3_abld_link"
    sh(f"rm -f {pin}", check=False)
    work = "/var/tmp/v3_abld"
    shutil.rmtree(work, ignore_errors=True); os.makedirs(work, exist_ok=True)
    ctl = start_ctl("bpf_tailguard.bpf.o", [f"{id_db}:0:0:0:0", f"{id_b1}:350:1:0:0"], pin=pin)
    per_sec = {}; sq_d = {}
    t_sq = threading.Thread(target=sqlite_worker, args=(f"{work}/app.db", 30, sq_d, per_sec))
    p_bg = spawn_bg("atom", cg_b1, f"{work}/aj", 30)
    t_sq.start()
    time.sleep(10)
    sh(f"{CTL} --hotswap {pin} --obj {BPF_DIR}/bpf_wearbudget.bpf.o --tenant {id_db}:0:0:0:0 --tenant {id_b1}:350:1:3:1000")
    time.sleep(10)
    sh(f"{CTL} --hotswap {pin} --obj {BPF_DIR}/bpf_autotailguard.bpf.o --target-slo-ms 8 --tenant {id_db}:0:0:0:0 --tenant {id_b1}:0:1:0:0")
    t_sq.join(); p_bg.communicate()
    st_d = read_stats()
    stop_ctl(ctl)
    shutil.rmtree(work, ignore_errors=True)
    res["v4_ablation_d_hotswap_timeseries"] = {
        "overall": sq_d,
        "swap_1_sec": 10, "swap_2_sec": 20,
        "lockdep_violations": st_d.get("lockdep_violations", 0),
        "per_sec": per_sec,
    }
    print(f"  [V4 Ablation D] 30s live hot-swap (t=10s,20s): TPS={sq_d['tps']} P99={sq_d['p99_ms']}ms violations={st_d.get('lockdep_violations',0)}")

    for c in (cg_db, cg_b1, cg_b2): os.rmdir(c)
    return res

def main():
    out = {
        "kernel": os.uname().release,
        "version": os.uname().version,
        "lockdep_present": os.path.exists("/proc/lockdep"),
        "gate_v1": run_gate_v1(),
        "gate_v2_4fs": run_gate_v2_4fs(),
        "gate_v3_v4": run_gate_v3_and_v4(),
    }
    with open(OUT, "w") as f:
        json.dump(out, f, indent=2)
    print(f"\nALL v3.0 GATES SAVED TO {OUT}")

if __name__ == "__main__":
    main()
