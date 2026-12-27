#!/usr/bin/env python3
"""
meta_ext Phase 2 — Bare-Metal x86_64 (Intel i9-12900K, 24 threads) +
Samsung PM9A1 PCIe Gen4 NVMe + Samsung 870 EVO SATA SSD Evaluation Suite.

SAFETY: Operates strictly inside /nvme_ssd_hint/meta_ext_test and
/mnt_ssd_hint/meta_ext_test; NEVER touches existing jsm1 or user data.
"""
import json
import math
import os
import shutil
import signal
import sqlite3
import statistics
import subprocess
import threading
import time

ROOT = "/home/bigdatalab/meta_ext_phase2/Warewell"
BPF = f"{ROOT}/Warewall-code/meta_ext_bpf"
CTL = f"{BPF}/meta_ext_ctl"
NVME_WORK = "/nvme_ssd_hint/meta_ext_test"
SATA_WORK = "/mnt_ssd_hint/meta_ext_test"
OUT = "/home/bigdatalab/meta_ext_phase2/exp_meta_ext_phase2_x86_nvme.json"


def sh(cmd, check=True, timeout=300):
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


def dev_write_sectors(dev_name):
    # /sys/block/<dev>/stat field 7 (0-indexed 6) = sectors written
    with open(f"/sys/block/{dev_name}/stat") as f:
        return int(f.read().split()[6])


def ensure_cg(name):
    p = f"/sys/fs/cgroup/{name}"
    os.makedirs(p, exist_ok=True)
    return p, os.stat(p).st_ino


def set_iomax(cg, dev_maj_min, wiops=0, wbps=0):
    if wiops == 0 and wbps == 0:
        val = f"{dev_maj_min} rbps=max wbps=max riops=max wiops=max"
    else:
        w_s = str(wbps) if wbps > 0 else "max"
        i_s = str(wiops) if wiops > 0 else "max"
        val = f"{dev_maj_min} wbps={w_s} wiops={i_s}"
    try:
        with open(f"{cg}/io.max", "w") as f:
            f.write(val)
    except OSError:
        pass


def start_ctl(obj, tenants, coalesce_ms=1, slo_ms=1, dev_cap_kibs=0, dump=None):
    cmd = [CTL, "--obj", f"{BPF}/{obj}", "--coalesce-ms", str(coalesce_ms),
           "--target-slo-ms", str(slo_ms)]
    if dev_cap_kibs > 0:
        cmd += ["--dev-cap-kibs", str(dev_cap_kibs)]
    if dump:
        cmd += ["--dump-json", dump]
    for t in tenants:
        cmd += ["--tenant", t]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.6)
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
    time.sleep(0.2)


def stats_ci(vals):
    m = statistics.mean(vals)
    sd = statistics.stdev(vals) if len(vals) > 1 else 0.0
    # Student-t critical values for 95% CI
    tcrit = {2: 12.706, 3: 4.303, 4: 3.182, 5: 2.776}.get(len(vals), 1.96)
    ci = tcrit * sd / math.sqrt(len(vals)) if len(vals) > 1 else 0.0
    return {"mean": round(m, 3), "sd": round(sd, 3), "ci95": round(ci, 3), "raw": [round(x, 3) for x in vals]}


def run_sqlite_proc(db_path, cg_path, dur):
    code = f"""
import json, os, sqlite3, time
with open({cg_path!r} + "/cgroup.procs", "w") as f: f.write(str(os.getpid()))
conn = sqlite3.connect({db_path!r}, timeout=30)
conn.execute("PRAGMA journal_mode=WAL;")
conn.execute("PRAGMA synchronous=FULL;")
conn.execute("CREATE TABLE IF NOT EXISTS t(id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT);")
conn.commit()
lats = []
t0 = time.monotonic()
while time.monotonic() - t0 < {dur}:
    ts = time.monotonic()
    conn.execute("INSERT INTO t(v) VALUES('payload_0123456789abcdef_0123456789abcdef');")
    conn.commit()
    lats.append((time.monotonic() - ts) * 1000.0)
el = time.monotonic() - t0
conn.close()
lats.sort()
n = len(lats)
p50 = lats[n // 2] if n else 0.0
p99 = lats[min(n - 1, int(n * 0.99))] if n else 0.0
print(json.dumps({{"tps": round(n / el, 2), "p50_ms": round(p50, 3), "p99_ms": round(p99, 3), "tx": n}}))
"""
    return subprocess.Popen(["python3", "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def spawn_bg_storm(cg_path, workdir, dur, threads=4):
    os.makedirs(workdir, exist_ok=True)
    code = f"""
import os, threading, time
with open({cg_path!r} + "/cgroup.procs", "w") as f: f.write(str(os.getpid()))
stop_t = time.monotonic() + {dur}
counts = [0] * {threads}
buf = b"B" * 4096
def w(tid):
    d = f"{workdir}/w_{{tid}}"
    os.makedirs(d, exist_ok=True)
    seq = 0
    while time.monotonic() < stop_t:
        tmp = f"{{d}}/f_{{seq & 7}}.tmp"
        dst = f"{{d}}/f_{{seq & 7}}.json"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        os.write(fd, buf)
        os.fsync(fd)
        os.close(fd)
        os.replace(tmp, dst)
        dfd = os.open(d, os.O_RDONLY)
        os.fsync(dfd)
        os.close(dfd)
        counts[tid] += 1
        seq += 1
ts = [threading.Thread(target=w, args=(i,)) for i in range({threads})]
for t in ts: t.start()
for t in ts: t.join()
print(sum(counts))
"""
    return subprocess.Popen(["python3", "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def spawn_zeroxattr_storm(cg_path, workdir, dur, threads=4):
    os.makedirs(workdir, exist_ok=True)
    code = f"""
import os, threading, time
with open({cg_path!r} + "/cgroup.procs", "w") as f: f.write(str(os.getpid()))
stop_t = time.monotonic() + {dur}
counts = [0] * {threads}
def w(tid):
    p = f"{workdir}/zx_{{tid}}.dat"
    fd = os.open(p, os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o644)
    seq = 0
    while time.monotonic() < stop_t:
        os.setxattr(fd, b"user.k", str(seq).encode())
        os.fsync(fd)
        counts[tid] += 1
        seq += 1
    os.close(fd)
ts = [threading.Thread(target=w, args=(i,)) for i in range({threads})]
for t in ts: t.start()
for t in ts: t.join()
print(sum(counts))
"""
    return subprocess.Popen(["python3", "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def run_p2_1_tmpfs_and_64cg(nvme_mnt):
    print("\n=== [P2-1] x86_64 tmpfs Fast-Path (5x100k) & N=64 Concurrent Cgroups NVMe Scaling ===")
    def measure_tmpfs():
        p = "/dev/shm/meta_x86_probe"
        with open(p, "wb") as f:
            f.write(b"1")
        t0 = time.perf_counter_ns()
        for _ in range(100000):
            fd = os.open(p, os.O_RDONLY)
            os.close(fd)
        dt = time.perf_counter_ns() - t0
        os.unlink(p)
        return 100000.0 / (dt / 1e9)

    base_ops, meta_ops = [], []
    for _ in range(5):
        base_ops.append(measure_tmpfs())
    ctl = start_ctl("bpf_tailguard.bpf.o", [], coalesce_ms=1)
    for _ in range(5):
        meta_ops.append(measure_tmpfs())
    stop_ctl(ctl)
    bm = statistics.mean(base_ops)
    mm = statistics.mean(meta_ops)
    tmpfs_res = {
        "base_ops_s": stats_ci(base_ops),
        "meta_ext_ops_s": stats_ci(meta_ops),
        "base_ns_per_op": round(1e9 / bm, 1),
        "meta_ext_ns_per_op": round(1e9 / mm, 1),
        "overhead_ns": round(1e9 / mm - 1e9 / bm, 1),
        "drop_pct": round((bm - mm) / bm * 100.0, 2),
    }
    print(f"  x86_64 tmpfs 5x100k: base={bm:.0f} -> meta_ext={mm:.0f} ops/s (delta={tmpfs_res['overhead_ns']} ns, {tmpfs_res['drop_pct']}%)")

    # N=64 concurrent cgroups across 24 threads on PCIe Gen4 NVMe ext4
    cgs, tenants = [], []
    for i in range(64):
        cg, cid = ensure_cg(f"p2_s64_{i}")
        cgs.append((cg, cid))
        tenants.append(f"{cid}:50000:1:0:0")
    dump = "/tmp/p2_scale64.json"
    st0 = read_stats()
    ctl = start_ctl("bpf_tailguard.bpf.o", tenants, coalesce_ms=0, dump=dump)
    work64 = f"{nvme_mnt}/scale64"
    shutil.rmtree(work64, ignore_errors=True)
    os.makedirs(work64, exist_ok=True)
    code64 = f"""
import os, threading, time
stop_t = time.monotonic() + 15.0
ops = [0] * 64
buf = b"S" * 4096
def w(i):
    cg = f"/sys/fs/cgroup/p2_s64_{{i}}"
    try:
        with open(cg + "/cgroup.threads", "w") as f: f.write(str(threading.get_native_id()))
    except Exception:
        with open(cg + "/cgroup.procs", "w") as f: f.write(str(os.getpid()))
    d = f"{work64}/c_{{i}}"
    os.makedirs(d, exist_ok=True)
    seq = 0
    while time.monotonic() < stop_t:
        p = f"{{d}}/f_{{seq & 3}}.dat"
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        os.write(fd, buf)
        os.fsync(fd)
        os.close(fd)
        ops[i] += 1
        seq += 1
ts = [threading.Thread(target=w, args=(i,)) for i in range(64)]
for t in ts: t.start()
for t in ts: t.join()
print(sum(ops))
"""
    t0 = time.monotonic()
    out64 = sh(f"python3 -c {json.dumps(code64)}")
    el = time.monotonic() - t0
    st1 = read_stats()
    stop_ctl(ctl)
    shutil.rmtree(work64, ignore_errors=True)
    for cg, _ in cgs:
        try:
            os.rmdir(cg)
        except OSError:
            pass
    dj = json.load(open(dump))
    total_ops = int(out64.splitlines()[-1])
    scale64_res = {
        "cgroups": 64,
        "elapsed_s": round(el, 2),
        "total_fsync_ops": total_ops,
        "fsync_ops_s": round(total_ops / el, 1),
        "commits_settled": st1["commits_settled"] - st0["commits_settled"],
        "tx_per_sec": round((st1["commits_settled"] - st0["commits_settled"]) / el, 1),
        "ring_overwrites": dj["global"]["ring_overwrites"],
        "participant_drops": dj["global"]["participant_drops"],
        "slot_alloc_fail": st1["slot_alloc_fail"] - st0["slot_alloc_fail"],
        "ema_commit_us": round(dj["global"]["ema_commit_ns"] / 1000.0, 1),
    }
    print(f"  x86_64 N=64 NVMe: {scale64_res['fsync_ops_s']} fsync/s, {scale64_res['tx_per_sec']} tx/s, ema={scale64_res['ema_commit_us']} us, ring_overwrites={scale64_res['ring_overwrites']}, drops={scale64_res['participant_drops']}")
    return tmpfs_res, scale64_res


def run_p2_2_nvme_pareto_and_apps(nvme_mnt, loop_maj_min):
    print("\n=== [P2-2] PCIe Gen4 NVMe Multi-Tenant Isolation (n=5 x 15s) + ZeroXattr + AppAware + SyncShield ===")
    fg_cg, fg_id = ensure_cg("p2_par_fg")
    bg_cg, bg_id = ensure_cg("p2_par_bg")
    db = f"{nvme_mnt}/fg.sqlite"
    # Pre-warm DB
    conn = sqlite3.connect(db)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=FULL;")
    conn.execute("CREATE TABLE IF NOT EXISTS t(id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT);")
    for _ in range(50):
        conn.execute("INSERT INTO t(v) VALUES('init');")
        conn.commit()
    conn.close()

    configs = [
        ("unprotected", None, 0),
        ("iomax_wiops20", None, 20),
        ("iomax_wiops100", None, 100),
        ("meta_ext_tailguard", ("bpf_tailguard.bpf.o", [f"{fg_id}:0:0:0:0", f"{bg_id}:2000:1:0:0"], 2, 1, 0), 0),
        ("meta_ext_autotailguard_slo1ms", ("bpf_autotailguard.bpf.o", [f"{fg_id}:0:0:0:0", f"{bg_id}:0:1:0:0"], 2, 1, 0), 0),
        ("meta_ext_wearbudget_B_rpo500", ("bpf_wearbudget.bpf.o", [f"{fg_id}:0:0:0:0", f"{bg_id}:2000:1:2:500"], 2, 1, 4000), 0),
        ("meta_ext_elasticfair", ("bpf_elasticfair.bpf.o", [f"{fg_id}:0:0:0:0", f"{bg_id}:2000:1:0:0"], 2, 1, 8000), 0),
    ]
    raw = {n: {"tps": [], "p50": [], "p99": [], "bg_ops_s": [], "nvme_mibs": []} for n, _, _ in configs}
    aimd_samples = []
    dur = 15
    for trial in range(5):
        order = configs[trial % len(configs):] + configs[:trial % len(configs)]
        print(f"  -- NVMe Trial {trial+1}/5 --")
        for name, spec, wiops in order:
            sh("sync")
            set_iomax(bg_cg, loop_maj_min, wiops=wiops)
            ctl = None
            dump = f"/tmp/p2_{name}_{trial}.json"
            if spec:
                obj, tens, cms, slo, dcap = spec
                ctl = start_ctl(obj, tens, coalesce_ms=cms, slo_ms=slo, dev_cap_kibs=dcap, dump=dump)
            s0 = dev_write_sectors("nvme0n1")
            bdir = f"{nvme_mnt}/bg_{name}_{trial}"
            p_bg = spawn_bg_storm(bg_cg, bdir, dur, threads=4)
            p_fg = run_sqlite_proc(db, fg_cg, dur)
            fo, _ = p_fg.communicate(timeout=dur + 30)
            bo, _ = p_bg.communicate(timeout=dur + 30)
            s1 = dev_write_sectors("nvme0n1")
            stop_ctl(ctl)
            set_iomax(bg_cg, loop_maj_min, wiops=0)
            shutil.rmtree(bdir, ignore_errors=True)
            fg = json.loads(fo.strip().splitlines()[-1])
            bg_ops = int(bo.strip().splitlines()[-1]) / dur
            mibs = ((s1 - s0) * 512.0 / 1048576.0) / dur
            raw[name]["tps"].append(fg["tps"])
            raw[name]["p50"].append(fg["p50_ms"])
            raw[name]["p99"].append(fg["p99_ms"])
            raw[name]["bg_ops_s"].append(bg_ops)
            raw[name]["nvme_mibs"].append(mibs)
            if name == "meta_ext_autotailguard_slo1ms" and os.path.exists(dump):
                dj = json.load(open(dump))
                aimd_samples.append({
                    "ema_commit_us": round(dj["global"]["ema_commit_ns"] / 1000.0, 1),
                    "aimd_rate_kibs": round(dj["global"]["aimd_rate_bps"] / 1024.0, 1),
                })

    pareto = {}
    for name, d in raw.items():
        pareto[name] = {k: stats_ci(v) for k, v in d.items()}
        print(f"  {name:32s}: TPS={pareto[name]['tps']['mean']:7.1f} +/- {pareto[name]['tps']['ci95']:5.1f} | P99={pareto[name]['p99']['mean']:6.2f}ms | bg={pareto[name]['bg_ops_s']['mean']:6.1f} ops/s | NVMe={pareto[name]['nvme_mibs']['mean']:5.1f} MiB/s")
    pareto["autotailguard_aimd_samples"] = aimd_samples

    # ZeroXattr 0-byte metadata storm on Gen4 NVMe
    zx = {}
    for mode, wiops, use_bpf in [("unprotected", 0, False), ("iomax_wiops20", 20, False), ("meta_ext_tailguard", 0, True)]:
        sh("sync")
        set_iomax(bg_cg, loop_maj_min, wiops=wiops)
        ctl = start_ctl("bpf_tailguard.bpf.o", [f"{fg_id}:0:0:0:0", f"{bg_id}:2000:1:0:0"], coalesce_ms=2) if use_bpf else None
        zdir = f"{nvme_mnt}/zx_{mode}"
        p_bg = spawn_zeroxattr_storm(bg_cg, zdir, 15, threads=4)
        p_fg = run_sqlite_proc(db, fg_cg, 15)
        fo, _ = p_fg.communicate(timeout=45)
        bo, _ = p_bg.communicate(timeout=45)
        stop_ctl(ctl)
        set_iomax(bg_cg, loop_maj_min, wiops=0)
        shutil.rmtree(zdir, ignore_errors=True)
        fg = json.loads(fo.strip().splitlines()[-1])
        zx[mode] = {"tps": fg["tps"], "p99_ms": fg["p99_ms"], "bg_ops_s": round(int(bo.strip().splitlines()[-1]) / 15.0, 1)}
    print(f"  NVMe ZeroXattr: unp={zx['unprotected']['tps']} | wiops20={zx['iomax_wiops20']['tps']} | tailguard={zx['meta_ext_tailguard']['tps']} TPS (P99={zx['meta_ext_tailguard']['p99_ms']}ms)")

    # AppAware intra-container on Gen4 NVMe
    aa_cg, aa_id = ensure_cg("p2_aa")
    aa_db = f"{nvme_mnt}/aa.sqlite"
    c2 = sqlite3.connect(aa_db)
    c2.execute("PRAGMA journal_mode=WAL;"); c2.execute("PRAGMA synchronous=FULL;")
    c2.execute("CREATE TABLE IF NOT EXISTS t(id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT);")
    c2.execute("INSERT INTO t(v) VALUES('init');"); c2.commit()
    wal_ino = os.stat(aa_db + "-wal").st_ino
    db_ino = os.stat(aa_db).st_ino
    aa = {}
    for mode in ("unprotected", "iomax_wiops20", "appaware"):
        set_iomax(aa_cg, loop_maj_min, wiops=(20 if mode == "iomax_wiops20" else 0))
        ctl = start_ctl("bpf_appaware.bpf.o", [f"{aa_id}:2000:1:0:0:1:{wal_ino}:{db_ino}"], coalesce_ms=2) if mode == "appaware" else None
        p_bg = spawn_bg_storm(aa_cg, f"{nvme_mnt}/aa_bg_{mode}", 15, threads=4)
        p_fg = run_sqlite_proc(aa_db, aa_cg, 15)
        fo, _ = p_fg.communicate(timeout=45); bo, _ = p_bg.communicate(timeout=45)
        stop_ctl(ctl); set_iomax(aa_cg, loop_maj_min, wiops=0)
        shutil.rmtree(f"{nvme_mnt}/aa_bg_{mode}", ignore_errors=True)
        fg = json.loads(fo.strip().splitlines()[-1])
        aa[mode] = {"tps": fg["tps"], "p99_ms": fg["p99_ms"], "bg_ops_s": round(int(bo.strip().splitlines()[-1]) / 15.0, 1)}
    c2.close()
    print(f"  NVMe AppAware: unp={aa['unprotected']['tps']} | wiops20={aa['iomax_wiops20']['tps']} | appaware={aa['appaware']['tps']} TPS ({aa['appaware']['p99_ms']}ms P99)")

    return pareto, zx, aa


def run_p2_3_multi_device_isolation(nvme_mnt):
    print("\n=== [P2-3] 2-Device Per-Device Sharding Isolation (PM9A1 Gen4 NVMe + 870 EVO SATA SSD) ===")
    os.makedirs(SATA_WORK, exist_ok=True)
    dev_a_fg, da_fg_id = ensure_cg("p2_deva_fg")
    dev_a_bg, da_bg_id = ensure_cg("p2_deva_bg")
    dev_b_fg, db_fg_id = ensure_cg("p2_devb_fg")
    dev_b_bg, db_bg_id = ensure_cg("p2_devb_bg")

    db_a = f"{nvme_mnt}/deva.sqlite"
    db_b = f"{SATA_WORK}/devb.sqlite"
    for p in (db_a, db_b):
        c = sqlite3.connect(p)
        c.execute("PRAGMA journal_mode=WAL;"); c.execute("PRAGMA synchronous=FULL;")
        c.execute("CREATE TABLE IF NOT EXISTS t(id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT);")
        c.execute("INSERT INTO t(v) VALUES('init');"); c.commit(); c.close()

    # 1. Baseline Device B (870 EVO) while Device A (NVMe) is IDLE
    dump1 = "/tmp/p2_multidev_idle.json"
    ctl = start_ctl("bpf_elasticfair.bpf.o",
                    [f"{da_fg_id}:0:0:0:0", f"{da_bg_id}:2000:1:0:0",
                     f"{db_fg_id}:0:0:0:0", f"{db_bg_id}:2000:1:0:0"],
                    coalesce_ms=2, dev_cap_kibs=4000, dump=dump1)
    p_bb = spawn_bg_storm(dev_b_bg, f"{SATA_WORK}/bg_idle", 15, threads=2)
    p_bf = run_sqlite_proc(db_b, dev_b_fg, 15)
    fo_b_idle, _ = p_bf.communicate(timeout=45); bo_b_idle, _ = p_bb.communicate(timeout=45)
    stop_ctl(ctl)
    shutil.rmtree(f"{SATA_WORK}/bg_idle", ignore_errors=True)
    b_idle = json.loads(fo_b_idle.strip().splitlines()[-1])

    # 2. Device B (870 EVO) while Device A (PM9A1 Gen4 NVMe) is SATURATED by 8-thread storm
    dump2 = "/tmp/p2_multidev_sat.json"
    ctl = start_ctl("bpf_elasticfair.bpf.o",
                    [f"{da_fg_id}:0:0:0:0", f"{da_bg_id}:2000:1:0:0",
                     f"{db_fg_id}:0:0:0:0", f"{db_bg_id}:2000:1:0:0"],
                    coalesce_ms=2, dev_cap_kibs=4000, dump=dump2)
    p_ab = spawn_bg_storm(dev_a_bg, f"{nvme_mnt}/bg_sat_a", 15, threads=8)
    p_af = run_sqlite_proc(db_a, dev_a_fg, 15)
    p_bb = spawn_bg_storm(dev_b_bg, f"{SATA_WORK}/bg_sat_b", 15, threads=2)
    p_bf = run_sqlite_proc(db_b, dev_b_fg, 15)
    fo_a, _ = p_af.communicate(timeout=45); bo_a, _ = p_ab.communicate(timeout=45)
    fo_b_sat, _ = p_bf.communicate(timeout=45); bo_b_sat, _ = p_bb.communicate(timeout=45)
    stop_ctl(ctl)
    shutil.rmtree(f"{nvme_mnt}/bg_sat_a", ignore_errors=True)
    shutil.rmtree(f"{SATA_WORK}/bg_sat_b", ignore_errors=True)
    a_sat = json.loads(fo_a.strip().splitlines()[-1])
    b_sat = json.loads(fo_b_sat.strip().splitlines()[-1])
    dj2 = json.load(open(dump2))

    tps_drift = round((b_sat["tps"] - b_idle["tps"]) / max(0.01, b_idle["tps"]) * 100.0, 2)
    res = {
        "device_b_870evo_when_nvme_idle": b_idle,
        "device_b_870evo_when_nvme_saturated": b_sat,
        "device_a_pm9a1_nvme_saturated": a_sat,
        "device_b_tps_drift_pct": tps_drift,
        "sharded_devices_reported": dj2.get("devices", []),
        "active_devices": dj2["global"].get("active_devices", 0),
    }
    print(f"  2-Device Isolation: 870 EVO TPS idle={b_idle['tps']} -> sat={b_sat['tps']} (drift={tps_drift}%), active_devices={res['active_devices']}")
    return res


def run_p2_4_dmthin_vs_shared(nvme_mnt):
    print("\n=== [P2-4] Native LVM dm-thin Pool (4x Volumes) vs. Shared ext4 + meta_ext on Gen4 NVMe ===")
    thin_img = f"{NVME_WORK}/dmthin_pv.img"
    sh(f"truncate -s 6G {thin_img}")
    lo = sh(f"losetup --direct-io=on -f --show {thin_img}")
    vg = "vg_meta_p2"
    res = {}
    try:
        sh(f"pvcreate -ff -y {lo}")
        sh(f"vgcreate {vg} {lo}")
        sh(f"lvcreate -L 5G -T {vg}/thinpool")
        mnts = []
        for i in range(4):
            sh(f"lvcreate -V 1G -T {vg}/thinpool -n vol{i}")
            sh(f"mkfs.ext4 -F -q /dev/{vg}/vol{i}")
            m = f"{NVME_WORK}/thin_m{i}"
            os.makedirs(m, exist_ok=True)
            sh(f"mount /dev/{vg}/vol{i} {m}")
            mnts.append(m)

        # (A) DRAM page-cache duplication: 64 MiB identical file read across 4 containers
        payload = os.urandom(64 * 1024 * 1024)
        for m in mnts:
            with open(f"{m}/base.bin", "wb") as f:
                f.write(payload)
        sh("sync && echo 3 > /proc/sys/vm/drop_caches")
        time.sleep(0.3)
        c0 = int(sh("awk '/^Cached:/{print $2}' /proc/meminfo"))
        for m in mnts:
            with open(f"{m}/base.bin", "rb") as f:
                while f.read(1048576):
                    pass
        c1 = int(sh("awk '/^Cached:/{print $2}' /proc/meminfo"))
        dmthin_cache_mib = round((c1 - c0) / 1024.0, 2)

        # Shared ext4 page-cache
        with open(f"{nvme_mnt}/shared_base.bin", "wb") as f:
            f.write(payload)
        sh("sync && echo 3 > /proc/sys/vm/drop_caches")
        time.sleep(0.3)
        c2 = int(sh("awk '/^Cached:/{print $2}' /proc/meminfo"))
        for _ in range(4):
            with open(f"{nvme_mnt}/shared_base.bin", "rb") as f:
                while f.read(1048576):
                    pass
        c3 = int(sh("awk '/^Cached:/{print $2}' /proc/meminfo"))
        shared_cache_mib = round((c3 - c2) / 1024.0, 2)
        os.unlink(f"{nvme_mnt}/shared_base.bin")

        # (B) Performance: 1 FG SQLite + 3 BG AtomicJSON across 4 dm-thin volumes vs shared ext4 + meta_ext
        fg_cg, fg_id = ensure_cg("p2_thin_fg")
        bg_cg, bg_id = ensure_cg("p2_thin_bg")
        s0 = dev_write_sectors("nvme0n1")
        p_bgs = [spawn_bg_storm(bg_cg, f"{mnts[i]}/bg", 20, threads=1) for i in range(1, 4)]
        p_fg = run_sqlite_proc(f"{mnts[0]}/fg.sqlite", fg_cg, 20)
        fo_t, _ = p_fg.communicate(timeout=50)
        bg_t = sum(int(p.communicate(timeout=50)[0].strip().splitlines()[-1]) for p in p_bgs) / 20.0
        s1 = dev_write_sectors("nvme0n1")
        dmthin_fg = json.loads(fo_t.strip().splitlines()[-1])
        dmthin_mibs = round(((s1 - s0) * 512.0 / 1048576.0) / 20.0, 2)

        # Shared ext4 + meta_ext TailGuard
        ctl = start_ctl("bpf_tailguard.bpf.o", [f"{fg_id}:0:0:0:0", f"{bg_id}:2000:1:0:0"], coalesce_ms=2)
        s0 = dev_write_sectors("nvme0n1")
        p_bgs = [spawn_bg_storm(bg_cg, f"{nvme_mnt}/sh_bg_{i}", 20, threads=1) for i in range(1, 4)]
        p_fg = run_sqlite_proc(f"{nvme_mnt}/sh_fg.sqlite", fg_cg, 20)
        fo_s, _ = p_fg.communicate(timeout=50)
        bg_s = sum(int(p.communicate(timeout=50)[0].strip().splitlines()[-1]) for p in p_bgs) / 20.0
        s1 = dev_write_sectors("nvme0n1")
        stop_ctl(ctl)
        shared_fg = json.loads(fo_s.strip().splitlines()[-1])
        shared_mibs = round(((s1 - s0) * 512.0 / 1048576.0) / 20.0, 2)

        res = {
            "dmthin_4x_cache_mib": dmthin_cache_mib,
            "shared_ext4_cache_mib": shared_cache_mib,
            "cache_inflation_x": round(dmthin_cache_mib / max(1.0, shared_cache_mib), 2),
            "dmthin_4x_perf": {**dmthin_fg, "bg_ops_s": round(bg_t, 1), "nvme_mibs": dmthin_mibs},
            "shared_meta_ext_perf": {**shared_fg, "bg_ops_s": round(bg_s, 1), "nvme_mibs": shared_mibs},
        }
        print(f"  dm-thin 4x vs Shared+meta_ext: Cache={dmthin_cache_mib} vs {shared_cache_mib} MiB ({res['cache_inflation_x']}x), TPS={dmthin_fg['tps']} vs {shared_fg['tps']}, P99={dmthin_fg['p99_ms']} vs {shared_fg['p99_ms']}ms, NVMe={dmthin_mibs} vs {shared_mibs} MiB/s")
    finally:
        for i in range(4):
            sh(f"umount {NVME_WORK}/thin_m{i} 2>/dev/null || true", check=False)
            shutil.rmtree(f"{NVME_WORK}/thin_m{i}", ignore_errors=True)
        sh(f"vgremove -ff -y {vg} 2>/dev/null || true", check=False)
        sh(f"pvremove -ff -y {lo} 2>/dev/null || true", check=False)
        sh(f"losetup -d {lo} 2>/dev/null || true", check=False)
        try:
            os.unlink(thin_img)
        except OSError:
            pass
    return res


def run_p2_5_4fs_nvme():
    print("\n=== [P2-5] 4-FS Generalization on x86_64 PCIe Gen4 NVMe (ext4, XFS, F2FS, Btrfs, n=3 x 15s) ===")
    fg_cg, fg_id = ensure_cg("p2_4fs_fg")
    bg_cg, bg_id = ensure_cg("p2_4fs_bg")
    img = f"{NVME_WORK}/fourfs_nvme.img"
    mnt = f"{NVME_WORK}/fourfs_mnt"
    os.makedirs(mnt, exist_ok=True)
    sh(f"truncate -s 2G {img}")
    lo = sh(f"losetup --direct-io=on -f --show {img}")
    res = {}
    fs_cmds = [
        ("ext4",  f"mkfs.ext4 -F -q {lo}",  f"mount {lo} {mnt}"),
        ("xfs",   f"mkfs.xfs -f -q {lo}",   f"mount {lo} {mnt}"),
        ("f2fs",  f"mkfs.f2fs -f {lo}",     f"mount {lo} {mnt}"),
        ("btrfs", f"mkfs.btrfs -f -q {lo}", f"mount {lo} {mnt}"),
    ]
    try:
        for fsname, mkcmd, mntcmd in fs_cmds:
            sh(f"umount {mnt} 2>/dev/null || true", check=False)
            sh(mkcmd); sh(mntcmd)
            u_tps, u_p99, m_tps, m_p99, m_sr = [], [], [], [], []
            for r in range(3):
                db = f"{mnt}/fg_{r}.sqlite"
                sh("sync")
                p_bg = spawn_bg_storm(bg_cg, f"{mnt}/bgu_{r}", 15, threads=4)
                p_fg = run_sqlite_proc(db, fg_cg, 15)
                fo, _ = p_fg.communicate(timeout=45); p_bg.communicate(timeout=45)
                fg = json.loads(fo.strip().splitlines()[-1])
                u_tps.append(fg["tps"]); u_p99.append(fg["p99_ms"])
                shutil.rmtree(f"{mnt}/bgu_{r}", ignore_errors=True)

                sh("sync")
                dump = f"/tmp/p2_4fs_{fsname}_{r}.json"
                ctl = start_ctl("bpf_tailguard.bpf.o", [f"{fg_id}:0:0:0:0", f"{bg_id}:2000:1:0:0"], coalesce_ms=2, dump=dump)
                p_bg = spawn_bg_storm(bg_cg, f"{mnt}/bgm_{r}", 15, threads=4)
                p_fg = run_sqlite_proc(db, fg_cg, 15)
                fo, _ = p_fg.communicate(timeout=45); p_bg.communicate(timeout=45)
                sh("sync")
                stop_ctl(ctl)
                fg = json.loads(fo.strip().splitlines()[-1])
                dj = json.load(open(dump))
                bt = [x for x in dj["tenants"] if x["cgid"] == bg_id]
                d_b = bt[0]["dirty_bytes"] if bt else 0
                c_b = bt[0]["committed_bytes"] if bt else 0
                m_tps.append(fg["tps"]); m_p99.append(fg["p99_ms"])
                m_sr.append(c_b / max(1, d_b))
                shutil.rmtree(f"{mnt}/bgm_{r}", ignore_errors=True)
            gain = round(statistics.mean(m_tps) / max(0.01, statistics.mean(u_tps)), 2)
            res[fsname] = {
                "unprotected_tps": stats_ci(u_tps), "unprotected_p99_ms": stats_ci(u_p99),
                "meta_ext_tps": stats_ci(m_tps), "meta_ext_p99_ms": stats_ci(m_p99),
                "tps_gain": gain, "settle_ratio_mean": round(statistics.mean(m_sr), 3),
            }
            print(f"  NVMe {fsname:6s}: {res[fsname]['unprotected_tps']['mean']:.1f} ({res[fsname]['unprotected_p99_ms']['mean']:.2f}ms) -> {res[fsname]['meta_ext_tps']['mean']:.1f} TPS ({gain}x, {res[fsname]['meta_ext_p99_ms']['mean']:.2f}ms P99, settle={res[fsname]['settle_ratio_mean']})")
    finally:
        sh(f"umount {mnt} 2>/dev/null || true", check=False)
        sh(f"losetup -d {lo} 2>/dev/null || true", check=False)
        try:
            os.unlink(img)
        except OSError:
            pass
        shutil.rmtree(mnt, ignore_errors=True)
    return res


def main():
    os.makedirs(NVME_WORK, exist_ok=True)
    os.makedirs(SATA_WORK, exist_ok=True)
    # Create dedicated 4 GiB ext4 image on PM9A1 Gen4 NVMe via --direct-io=on
    nvme_img = f"{NVME_WORK}/nvme_ext4.img"
    nvme_mnt = f"{NVME_WORK}/nvme_ext4_mnt"
    os.makedirs(nvme_mnt, exist_ok=True)
    sh(f"umount {nvme_mnt} 2>/dev/null || true", check=False)
    sh(f"truncate -s 4G {nvme_img} && mkfs.ext4 -F -q {nvme_img}")
    lo = sh(f"losetup --direct-io=on -f --show {nvme_img}")
    sh(f"mount -o data=ordered,barrier=1 {lo} {nvme_mnt}")
    st_dev = os.stat(lo).st_rdev
    loop_maj_min = f"{os.major(st_dev)}:{os.minor(st_dev)}"

    try:
        out = {
            "schema_version": "v4.0-phase2-x86_64-nvme",
            "host": sh("hostname"),
            "arch": sh("uname -m"),
            "kernel_release": sh("uname -r"),
            "kernel_version": sh("uname -v"),
            "cpu_model": sh("lscpu | awk -F: '/Model name/{print $2}' | xargs"),
            "cpus": int(sh("nproc")),
            "nvme_device": "Samsung PM9A1 1TB PCIe Gen4 NVMe (nvme0n1)",
            "sata_device": "Samsung 870 EVO 500GB SATA SSD (sda)",
            "lockdep_present": os.path.exists("/proc/lockdep"),
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        }
        tmpfs_res, scale64_res = run_p2_1_tmpfs_and_64cg(nvme_mnt)
        out["p2_1_tmpfs_5x100k"] = tmpfs_res
        out["p2_1_scale64_nvme"] = scale64_res
        pareto, zx, aa = run_p2_2_nvme_pareto_and_apps(nvme_mnt, loop_maj_min)
        out["p2_2_nvme_pareto_n5"] = pareto
        out["p2_2_nvme_zeroxattr"] = zx
        out["p2_2_nvme_appaware"] = aa
        out["p2_3_multi_device_isolation"] = run_p2_3_multi_device_isolation(nvme_mnt)
        out["p2_4_dmthin_vs_shared_nvme"] = run_p2_4_dmthin_vs_shared(nvme_mnt)
        out["p2_5_4fs_nvme_n3"] = run_p2_5_4fs_nvme()
        with open(OUT, "w") as f:
            json.dump(out, f, indent=2)
        print(f"\nPHASE2_X86_NVME_DONE -> {OUT}")
    finally:
        sh(f"umount {nvme_mnt} 2>/dev/null || true", check=False)
        sh(f"losetup -d {lo} 2>/dev/null || true", check=False)
        shutil.rmtree(NVME_WORK, ignore_errors=True)
        shutil.rmtree(SATA_WORK, ignore_errors=True)


if __name__ == "__main__":
    main()
