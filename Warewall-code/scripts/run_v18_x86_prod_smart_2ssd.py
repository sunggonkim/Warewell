#!/usr/bin/env python3
"""
run_v18_x86_prod_smart_2ssd.py — x86_64 Prod Verification Suite (v18)

Runs 4 clean, SOSP-grade validations on lab-nvme (7.4.0-meta_ext Prod):
  Sec 1: Hardware NVMe SMART Telemetry (nvme smart-log /dev/nvme0n1:
         data_units_written & host_write_commands) + /sys/block/nvme0n1/stat
         on open-loop M=4 (Linux vs G_coal K=4 vs meta_ext-RPO 500ms, n=3 x 30s).
  Sec 2: Matched-Condition 60s Dual-SSD SLC-Preconditioned 2-SSD Sharding
         (n=5 x 20s interleaved): solo vs unsharded_1slot vs sharded_256slot
         in the EXACT SAME SLC-preconditioned session!
  Sec 3: Intra-Container AppAware Dynamic Directory Bypass Performance across
         Live SQLite VACUUM on Native Zero-Loop SATA (/dev/sda, n=3 x 20s):
         unprotected vs io.max wiops=4 vs appaware_static_ino (breaks after VACUUM)
         vs appaware_dir_exempt (survives VACUUM seamlessly!).
  Sec 4: XFS & F2FS kworker delalloc End-to-End FG SQLite Protection + Attribution
         on Prod kernel (Linux vs meta_ext TailGuard).

SAFETY: Operates strictly inside /mnt_ssd_hint/meta_ext_v18_tmp and
        /nvme_ssd_hint/meta_ext_v18_tmp; NEVER touches existing host data.
"""
import argparse
import json
import math
import os
import shutil
import signal
import sqlite3
import statistics
import subprocess
import sys
import threading
import time
from pathlib import Path

try:
    from scipy import stats as sp_stats
except ImportError:
    sp_stats = None

BASE_DIR = Path("/home/bigdatalab/meta_ext_phase2")
BPF_DIR = BASE_DIR / "meta_ext_bpf"
CTL = BPF_DIR / "meta_ext_ctl"
SATA_TMP = Path("/mnt_ssd_hint/meta_ext_v18_tmp")
NVME_TMP = Path("/nvme_ssd_hint/meta_ext_v18_tmp")
DEFAULT_OUT = BASE_DIR / "results" / "exp_v18_x86_prod.json"

META_CFG_F_DIR_EXEMPT = 16


def sh(cmd, check=True, timeout=600):
    p = subprocess.run(cmd, shell=True, text=True, capture_output=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"CMD failed ({p.returncode}): {cmd}\nSTDOUT:\n{p.stdout}\nSTDERR:\n{p.stderr}")
    return p.stdout.strip()


def ci_stats(vals):
    n = len(vals)
    if n == 0:
        return {"n": 0, "mean": 0.0, "sd": 0.0, "ci95": 0.0, "values": []}
    m = statistics.mean(vals)
    sd = statistics.stdev(vals) if n > 1 else 0.0
    if n > 1:
        t_crit = float(sp_stats.t.ppf(0.975, df=n - 1)) if sp_stats is not None else 2.7764451
        ci = t_crit * sd / math.sqrt(n)
    else:
        ci = 0.0
    return {
        "n": n,
        "mean": round(m, 3),
        "sd": round(sd, 3),
        "ci95": round(ci, 3),
        "values": [round(float(v), 3) for v in vals],
    }


def ensure_cg(name):
    p = Path(f"/sys/fs/cgroup/{name}")
    p.mkdir(parents=True, exist_ok=True)
    return str(p), p.stat().st_ino


def remove_cg(p):
    try:
        os.rmdir(p)
    except OSError:
        pass


def start_ctl(obj, tenants, coalesce_ms=0, dev_cap_kibs=0, dump=None):
    cmd = [str(CTL), "--obj", str(BPF_DIR / obj)]
    if coalesce_ms:
        cmd += ["--coalesce-ms", str(coalesce_ms)]
    if dev_cap_kibs:
        cmd += ["--dev-cap-kibs", str(dev_cap_kibs)]
    if dump:
        cmd += ["--dump-json", str(dump)]
    for t in tenants:
        cmd += ["--tenant", t]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.6)
    if p.poll() is not None:
        o, e = p.communicate()
        raise RuntimeError(f"meta_ext_ctl exited ({obj}): {o}\n{e}")
    return p


def stop_ctl(p):
    if p is None:
        return
    if p.poll() is None:
        p.send_signal(signal.SIGINT)
        try:
            p.wait(timeout=8)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()


def read_nvme_smart():
    out = sh("nvme smart-log /dev/nvme0n1 -o json")
    d = json.loads(out)
    return {
        "data_units_written": int(d["data_units_written"]),
        "host_write_commands": int(d["host_write_commands"]),
        "data_units_read": int(d["data_units_read"]),
        "percentage_used": int(d.get("percentage_used", 0)),
        "temperature": int(d.get("temperature", 0)),
    }


def read_blk_write_bytes(dev_name: str):
    parts = Path(f"/sys/block/{dev_name}/stat").read_text().split()
    return int(parts[6]) * 512


def run_sec1_nvme_smart_openloop(trials: int = 3, dur: int = 30):
    print(f"\n================ [Sec 1] Hardware NVMe SMART Telemetry on Open-Loop M=4 (n={trials} x {dur}s) ================", flush=True)
    img = NVME_TMP / "smart_ext4.img"
    mnt = NVME_TMP / "smart_mnt"
    mnt.mkdir(parents=True, exist_ok=True)
    sh(f"dd if=/dev/zero of={img} bs=1M count=2048 status=none")
    sh(f"mkfs.ext4 -F -q {img}")
    loop_dev = sh(f"losetup -f --show --direct-io=on {img}")

    cgs = [ensure_cg(f"v18_smart_t{i}") for i in range(4)]
    modes = [
        ("linux_unprotected", None),
        ("meta_ext_gcoal_k4", ("bpf_wearbudget.bpf.o", 0, 0)),
        ("meta_ext_rpo_500ms", ("bpf_wearbudget.bpf.o", 2, 500)),
    ]
    raw = {
        m: {"smart_written_mib": [], "host_blk_mib": [], "smart_write_cmds": [], "ops_total": [], "ops_s": [], "smart_to_blk_ratio": []}
        for m, _ in modes
    }

    try:
        sh(f"mount -o data=ordered,barrier=1 {loop_dev} {mnt}")
        for i in range(4):
            (mnt / f"t{i}").mkdir(exist_ok=True)
        sh("sync")

        for tr in range(trials):
            order = modes[tr % len(modes):] + modes[:tr % len(modes)]
            for mname, cfg in order:
                ctl = None
                try:
                    if cfg is not None:
                        obj, tflags, rpo_ms = cfg
                        # loc_pool = 1 (G_coal enabled via flag 1) for gcoal; RPO+G_coal for rpo
                        f_arg = (tflags | 1)
                        tenants = [f"{cid}:200000:1:{f_arg}:{rpo_ms}:{2 + i}" for i, (_, cid) in enumerate(cgs)]
                        ctl = start_ctl(obj, tenants, coalesce_ms=0, dev_cap_kibs=0)

                    sh("sync")
                    time.sleep(0.5)
                    s0 = read_nvme_smart()
                    b0 = read_blk_write_bytes("nvme0n1")

                    # Open-loop M=4 containers each running paced 250 ops/s AtomicJSON (1000 ops/s aggregate!)
                    # Identical useful work across all 3 modes so SMART reduction is pure write-amp savings!
                    procs = []
                    for idx, (cgp, _) in enumerate(cgs):
                        wdir = str(mnt / f"t{idx}")
                        code = f"""
import os, time
with open({cgp!r} + "/cgroup.procs", "w") as f:
    f.write(str(os.getpid()) + "\\n")
d = {wdir!r}
dfd = os.open(d, os.O_RDONLY)
payload = b"S" * 4096
rate = 250.0
interval = 1.0 / rate
t0 = time.monotonic()
end = t0 + {dur}
n = 0
while True:
    target = t0 + n * interval
    now = time.monotonic()
    if now >= end:
        break
    if target > now:
        time.sleep(target - now)
    tmp = os.path.join(d, f"j_{{n & 31}}.tmp")
    dst = os.path.join(d, f"j_{{n & 31}}.json")
    fd = os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
    os.write(fd, payload)
    os.fsync(fd)
    os.close(fd)
    os.replace(tmp, dst)
    os.fsync(dfd)
    n += 1
os.close(dfd)
print(n)
"""
                        procs.append(subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True))

                    ops_total = 0
                    for p in procs:
                        o, e = p.communicate(timeout=dur + 45)
                        if p.returncode != 0:
                            raise RuntimeError(f"Sec1 worker failed: {e}")
                        ops_total += int(o.strip().splitlines()[-1])

                    sh("sync")
                    time.sleep(0.8)  # allow NVMe SMART counters to flush cleanly
                    s1 = read_nvme_smart()
                    b1 = read_blk_write_bytes("nvme0n1")

                    # NVMe spec: 1 data unit = 1000 * 512 bytes = 512,000 bytes
                    smart_bytes = (s1["data_units_written"] - s0["data_units_written"]) * 512000
                    smart_mib = smart_bytes / 1048576.0
                    blk_mib = (b1 - b0) / 1048576.0
                    smart_cmds = s1["host_write_commands"] - s0["host_write_commands"]
                    ratio = smart_mib / max(blk_mib, 1e-6)

                    raw[mname]["smart_written_mib"].append(smart_mib)
                    raw[mname]["host_blk_mib"].append(blk_mib)
                    raw[mname]["smart_write_cmds"].append(smart_cmds)
                    raw[mname]["ops_total"].append(ops_total)
                    raw[mname]["ops_s"].append(ops_total / float(dur))
                    raw[mname]["smart_to_blk_ratio"].append(ratio)

                    print(
                        f"  [Sec1 tr={tr+1}/{trials}] {mname:20s}: SMART={smart_mib:6.1f} MiB "
                        f"({s1['data_units_written']-s0['data_units_written']} units, {smart_cmds} cmds), "
                        f"blk={blk_mib:6.1f} MiB (ratio={ratio:.3f}), ops={ops_total} ({ops_total/dur:.1f}/s)",
                        flush=True,
                    )
                finally:
                    stop_ctl(ctl)
    finally:
        sh(f"umount {mnt}", check=False)
        sh(f"losetup -d {loop_dev}", check=False)
        img.unlink(missing_ok=True)
        shutil.rmtree(mnt, ignore_errors=True)
        for cgp, _ in cgs:
            remove_cg(cgp)

    summary = {m: {k: ci_stats(v) for k, v in raw[m].items()} for m, _ in modes}
    lin_smart = summary["linux_unprotected"]["smart_written_mib"]["mean"]
    gcoal_smart = summary["meta_ext_gcoal_k4"]["smart_written_mib"]["mean"]
    rpo_smart = summary["meta_ext_rpo_500ms"]["smart_written_mib"]["mean"]
    lin_blk = summary["linux_unprotected"]["host_blk_mib"]["mean"]
    gcoal_blk = summary["meta_ext_gcoal_k4"]["host_blk_mib"]["mean"]
    rpo_blk = summary["meta_ext_rpo_500ms"]["host_blk_mib"]["mean"]
    summary["reductions"] = {
        "gcoal_vs_linux_smart_pct": round((1.0 - gcoal_smart / max(lin_smart, 1e-6)) * 100.0, 2),
        "gcoal_vs_linux_blk_pct": round((1.0 - gcoal_blk / max(lin_blk, 1e-6)) * 100.0, 2),
        "rpo_vs_linux_smart_factor": round(lin_smart / max(rpo_smart, 1e-6), 2),
        "rpo_vs_linux_blk_factor": round(lin_blk / max(rpo_blk, 1e-6), 2),
        "rpo_vs_linux_smart_pct": round((1.0 - rpo_smart / max(lin_smart, 1e-6)) * 100.0, 2),
    }
    return {"trials": trials, "duration_s": dur, "modes": summary}


def slc_precondition_ssd(work_dir: Path, duration_s: int = 60, threads: int = 4):
    pre_dir = work_dir / "slc_precond"
    pre_dir.mkdir(parents=True, exist_ok=True)
    stop_evt = threading.Event()
    payload = os.urandom(64 * 1024)
    counts = [0] * threads

    def writer(tid):
        fpath = pre_dir / f"slc_w{tid}.bin"
        fd = os.open(str(fpath), os.O_CREAT | os.O_RDWR | os.O_TRUNC, 0o644)
        try:
            n = 0
            while not stop_evt.is_set():
                os.pwrite(fd, payload, (n % 256) * 65536)
                os.fdatasync(fd)
                n += 1
            counts[tid] = n
        finally:
            os.close(fd)

    def sqlite_warm():
        db = pre_dir / "warm.sqlite"
        conn = sqlite3.connect(str(db), timeout=30.0)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=FULL;")
        conn.execute("CREATE TABLE IF NOT EXISTS w (id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT);")
        conn.commit()
        blob = "x" * 256
        while not stop_evt.is_set():
            conn.execute("INSERT INTO w(v) VALUES (?);", (blob,))
            conn.commit()
        conn.close()

    tlist = [threading.Thread(target=writer, args=(i,), daemon=True) for i in range(threads)]
    tlist.append(threading.Thread(target=sqlite_warm, daemon=True))
    t0 = time.monotonic()
    for t in tlist:
        t.start()
    time.sleep(duration_s)
    stop_evt.set()
    for t in tlist:
        t.join(timeout=15)
    el = time.monotonic() - t0
    shutil.rmtree(pre_dir, ignore_errors=True)
    return {"elapsed_s": round(el, 2), "total_64k_syncs": sum(counts)}


def spawn_sqlite_fg(db_path: Path, cg_path: str, duration_s: int):
    code = f"""
import json, os, sqlite3, time
with open({cg_path!r} + "/cgroup.procs", "w") as f:
    f.write(str(os.getpid()) + "\\n")
conn = sqlite3.connect({str(db_path)!r}, timeout=60.0)
conn.execute("PRAGMA journal_mode=WAL;")
conn.execute("PRAGMA synchronous=FULL;")
conn.execute("CREATE TABLE IF NOT EXISTS kv (id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT);")
conn.commit()
for _ in range(32):
    conn.execute("INSERT INTO kv(v) VALUES (?);", ("w" * 256,))
    conn.commit()
lats = []
t0 = time.monotonic()
end = t0 + {duration_s}
while True:
    now = time.monotonic()
    if now >= end:
        break
    conn.execute("INSERT INTO kv(v) VALUES (?);", ("v" * 256,))
    conn.commit()
    lats.append((time.monotonic() - now) * 1000.0)
el = time.monotonic() - t0
conn.close()
lats.sort()
n = len(lats)
p50 = lats[int(0.50 * n)] if n else 0.0
p99 = lats[min(n - 1, int(0.99 * n))] if n else 0.0
print(json.dumps({{"tx": n, "tps": round(n / max(el, 1e-6), 3), "p50_ms": round(p50, 3), "p99_ms": round(p99, 3)}}))
"""
    return subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def spawn_bg_storm(work_dir: Path, cg_path: str, duration_s: int, threads: int):
    work_dir.mkdir(parents=True, exist_ok=True)
    code = f"""
import os, threading, time
with open({cg_path!r} + "/cgroup.procs", "w") as f:
    f.write(str(os.getpid()) + "\\n")
wdir = {str(work_dir)!r}
stop_at = time.monotonic() + {duration_s}
counts = [0] * {threads}
payload = b"A" * 1024
def worker(tid):
    c = 0
    dfd = os.open(wdir, os.O_RDONLY)
    try:
        while time.monotonic() < stop_at:
            tmp = os.path.join(wdir, f"t{{tid}}_{{c & 7}}.tmp")
            dst = os.path.join(wdir, f"t{{tid}}_{{c & 7}}.json")
            fd = os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
            os.write(fd, payload)
            os.fsync(fd)
            os.close(fd)
            os.replace(tmp, dst)
            os.fsync(dfd)
            c += 1
    finally:
        os.close(dfd)
    counts[tid] = c
ts = [threading.Thread(target=worker, args=(i,)) for i in range({threads})]
for t in ts: t.start()
for t in ts: t.join()
print(sum(counts))
"""
    return subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def run_sec2_matched_slc_2ssd(precond_s: int = 60, trials: int = 5, dur: int = 20):
    print(f"\n================ [Sec 2] Matched 60s SLC-Preconditioned 2-SSD Sharding: Unsharded vs Sharded (n={trials} x {dur}s) ================", flush=True)
    cg_nvme_bg, id_nvme_bg = ensure_cg("v18_2ssd_nvme_bg")
    cg_sata_fg, id_sata_fg = ensure_cg("v18_2ssd_sata_fg")
    cg_sata_bg, id_sata_bg = ensure_cg("v18_2ssd_sata_bg")
    tenants = [
        f"{id_nvme_bg}:20000:1:0:0",
        f"{id_sata_fg}:0:0:0:0",
        f"{id_sata_bg}:20000:1:0:0",
    ]
    modes = [
        ("solo_sharded", "bpf_wearbudget.bpf.o", False),
        ("storm_unsharded", "bpf_wearbudget_unsharded.bpf.o", True),
        ("storm_sharded", "bpf_wearbudget.bpf.o", True),
    ]
    try:
        pre_res = {}
        def _pre(k, p):
            pre_res[k] = slc_precondition_ssd(p, duration_s=precond_s, threads=4)
        t1 = threading.Thread(target=_pre, args=("sata", SATA_TMP))
        t2 = threading.Thread(target=_pre, args=("nvme", NVME_TMP))
        t1.start(); t2.start(); t1.join(); t2.join()
        sh("sync")
        print(f"  Dual-SSD SLC preconditioning done: {pre_res}", flush=True)

        trial_recs = []
        for tr in range(trials):
            order = modes[tr % len(modes):] + modes[:tr % len(modes)]
            mres = {}
            for mname, obj, with_nvme in order:
                db = SATA_TMP / f"2ssd_t{tr}_{mname}.sqlite"
                sata_bg_dir = SATA_TMP / f"2ssd_t{tr}_{mname}_sbg"
                nvme_bg_dir = NVME_TMP / f"2ssd_t{tr}_{mname}_nbg"
                dump = Path(f"/tmp/v18_2ssd_t{tr}_{mname}.json")
                dump.unlink(missing_ok=True)
                ctl = start_ctl(obj, tenants, coalesce_ms=2, dev_cap_kibs=2500, dump=dump)
                try:
                    p_sbg = spawn_bg_storm(sata_bg_dir, cg_sata_bg, dur, threads=2)
                    p_nbg = spawn_bg_storm(nvme_bg_dir, cg_nvme_bg, dur, threads=8) if with_nvme else None
                    p_fg = spawn_sqlite_fg(db, cg_sata_fg, dur)
                    fg_o, fg_e = p_fg.communicate(timeout=dur + 45)
                    sbg_o, sbg_e = p_sbg.communicate(timeout=dur + 45)
                    n_ops = 0
                    if p_nbg is not None:
                        nbg_o, nbg_e = p_nbg.communicate(timeout=dur + 45)
                        n_ops = int(nbg_o.strip().splitlines()[-1])
                    fg = json.loads(fg_o.strip().splitlines()[-1])
                    s_ops_s = round(int(sbg_o.strip().splitlines()[-1]) / float(dur), 3)
                    n_ops_s = round(n_ops / float(dur), 3)
                finally:
                    stop_ctl(ctl)
                    shutil.rmtree(sata_bg_dir, ignore_errors=True)
                    shutil.rmtree(nvme_bg_dir, ignore_errors=True)
                    for p in (db, Path(str(db) + "-wal"), Path(str(db) + "-shm")):
                        p.unlink(missing_ok=True)
                active_devs = 0
                if dump.exists():
                    try:
                        active_devs = json.loads(dump.read_text()).get("global", {}).get("active_devices", 0)
                    except Exception:
                        pass
                    dump.unlink(missing_ok=True)
                mres[mname] = {
                    "fg_tps": fg["tps"], "fg_p99_ms": fg["p99_ms"],
                    "sata_bg_ops_s": s_ops_s, "nvme_bg_ops_s": n_ops_s, "active_devices": active_devs,
                }
            solo = mres["solo_sharded"]
            unsh = mres["storm_unsharded"]
            shar = mres["storm_sharded"]
            rec = {
                "trial": tr + 1,
                "solo": solo,
                "unsharded": unsh,
                "sharded": shar,
                "unsharded_fg_drift_pct": round((unsh["fg_tps"] - solo["fg_tps"]) / max(solo["fg_tps"], 1e-6) * 100.0, 3),
                "unsharded_bg_crosstalk_pct": round((unsh["sata_bg_ops_s"] - solo["sata_bg_ops_s"]) / max(solo["sata_bg_ops_s"], 1e-6) * 100.0, 3),
                "sharded_fg_drift_pct": round((shar["fg_tps"] - solo["fg_tps"]) / max(solo["fg_tps"], 1e-6) * 100.0, 3),
                "sharded_bg_crosstalk_pct": round((shar["sata_bg_ops_s"] - solo["sata_bg_ops_s"]) / max(solo["sata_bg_ops_s"], 1e-6) * 100.0, 3),
            }
            trial_recs.append(rec)
            print(
                f"  [Sec2 tr={tr+1}/{trials}] FG solo={solo['fg_tps']:.1f} | "
                f"unsharded={unsh['fg_tps']:.1f} ({rec['unsharded_fg_drift_pct']:+.1f}% FG, {rec['unsharded_bg_crosstalk_pct']:+.1f}% BG) | "
                f"sharded={shar['fg_tps']:.1f} ({rec['sharded_fg_drift_pct']:+.1f}% FG, {rec['sharded_bg_crosstalk_pct']:+.1f}% BG)",
                flush=True,
            )

        summary = {
            "solo_fg_tps": ci_stats([r["solo"]["fg_tps"] for r in trial_recs]),
            "solo_sata_bg_ops_s": ci_stats([r["solo"]["sata_bg_ops_s"] for r in trial_recs]),
            "unsharded_fg_tps": ci_stats([r["unsharded"]["fg_tps"] for r in trial_recs]),
            "unsharded_sata_bg_ops_s": ci_stats([r["unsharded"]["sata_bg_ops_s"] for r in trial_recs]),
            "unsharded_fg_drift_pct": ci_stats([r["unsharded_fg_drift_pct"] for r in trial_recs]),
            "unsharded_bg_crosstalk_pct": ci_stats([r["unsharded_bg_crosstalk_pct"] for r in trial_recs]),
            "sharded_fg_tps": ci_stats([r["sharded"]["fg_tps"] for r in trial_recs]),
            "sharded_sata_bg_ops_s": ci_stats([r["sharded"]["sata_bg_ops_s"] for r in trial_recs]),
            "sharded_fg_drift_pct": ci_stats([r["sharded_fg_drift_pct"] for r in trial_recs]),
            "sharded_bg_crosstalk_pct": ci_stats([r["sharded_bg_crosstalk_pct"] for r in trial_recs]),
        }
        return {"precond_s": precond_s, "trials": trials, "duration_s": dur, "slc_precond": pre_res, "summary": summary, "raw": trial_recs}
    finally:
        for cg in (cg_nvme_bg, cg_sata_fg, cg_sata_bg):
            remove_cg(cg)


def run_sec3_appaware_vacuum_sata(trials: int = 3, dur: int = 20):
    print(f"\n================ [Sec 3] Intra-Container AppAware Dynamic Directory Bypass Across Live VACUUM on SATA (n={trials} x {dur}s) ================", flush=True)
    cg_path, cgid = ensure_cg("v18_aa_sata")
    # Enable io controller on root
    try:
        Path("/sys/fs/cgroup/cgroup.subtree_control").write_text("+io\n")
    except Exception:
        pass
    # Get /dev/sda major:minor
    st_dev = os.stat("/mnt_ssd_hint").st_dev
    dev_mm = f"{os.major(st_dev)}:{os.minor(st_dev)}"
    # Find parent block device major:minor (sda is 8:0)
    blk_mm = sh("lsblk -ndo MAJ:MIN /dev/sda").strip()

    modes = ["unprotected", "iomax_wiops4", "appaware_static_ino", "appaware_dir_exempt"]
    raw = {m: {"tps": [], "p99_ms": [], "bg_ops_s": [], "vacuum_changed_ino": []} for m in modes}

    try:
        for tr in range(trials):
            order = modes[tr % len(modes):] + modes[:tr % len(modes)]
            for mname in order:
                wroot = SATA_TMP / f"aa_t{tr}_{mname}"
                shutil.rmtree(wroot, ignore_errors=True)
                db_dir = wroot / "db_dir"
                bg_dir = wroot / "bg_dir"
                db_dir.mkdir(parents=True)
                bg_dir.mkdir(parents=True)
                db_path = db_dir / "app.sqlite"

                # Initialize SQLite WAL DB and capture initial static inodes BEFORE VACUUM
                conn = sqlite3.connect(str(db_path))
                conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute("PRAGMA synchronous=FULL;")
                conn.execute("CREATE TABLE kv(k INTEGER PRIMARY KEY, v TEXT);")
                for i in range(64):
                    conn.execute("INSERT INTO kv VALUES (?, ?)", (i, "X" * 512))
                conn.commit()
                conn.close()

                init_db_ino = db_path.stat().st_ino
                wal_p = Path(str(db_path) + "-wal")
                init_wal_ino = wal_p.stat().st_ino if wal_p.exists() else init_db_ino
                db_dir_ino = db_dir.stat().st_ino

                # Reset io.max
                try:
                    Path(f"{cg_path}/io.max").write_text(f"{blk_mm} rbps=max wbps=max riops=max wiops=max\n")
                except Exception:
                    pass
                ctl = None
                try:
                    if mname == "iomax_wiops4":
                        Path(f"{cg_path}/io.max").write_text(f"{blk_mm} wiops=4\n")
                    elif mname == "appaware_static_ino":
                        # Static inode registration (pre-v18): breaks once VACUUM swaps DB/WAL inode!
                        ctl = start_ctl(
                            "bpf_appaware.bpf.o",
                            [f"{cgid}:150:1:0:0:1:{init_wal_ino}:{init_db_ino}"],
                            coalesce_ms=15,
                        )
                    elif mname == "appaware_dir_exempt":
                        # v18 K2 dynamic directory registration: survives VACUUM & WAL rotation!
                        ctl = start_ctl(
                            "bpf_appaware.bpf.o",
                            [f"{cgid}:150:1:{META_CFG_F_DIR_EXEMPT}:0:1:{db_dir_ino}:{db_dir_ino}"],
                            coalesce_ms=15,
                        )

                    # Spawn sibling compaction storm in bg_dir INSIDE THE SAME CGROUP
                    bg_p = spawn_bg_storm(bg_dir, cg_path, dur + 2, threads=4)

                    # Foreground SQLite inside THE SAME CGROUP: executes VACUUM right at start, then runs timed loop!
                    fg_code = f"""
import json, os, sqlite3, time
with open({cg_path!r} + "/cgroup.procs", "w") as f:
    f.write(str(os.getpid()) + "\\n")
dbp = {str(db_path)!r}
conn = sqlite3.connect(dbp, timeout=60.0)
conn.execute("PRAGMA journal_mode=WAL;")
conn.execute("PRAGMA synchronous=FULL;")
old_ino = os.stat(dbp).st_ino
# Live VACUUM changes db inode and recreates WAL file with new inode!
conn.execute("DELETE FROM kv WHERE k < 32;")
conn.commit()
conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
conn.execute("VACUUM;")
new_ino = os.stat(dbp).st_ino
# Timed measurement AFTER VACUUM
lats = []
t0 = time.monotonic()
end = t0 + {dur}
idx = 0
while True:
    now = time.monotonic()
    if now >= end:
        break
    conn.execute("INSERT OR REPLACE INTO kv VALUES (?, ?)", (idx & 255, "V" * 256))
    conn.commit()
    lats.append((time.monotonic() - now) * 1000.0)
    idx += 1
el = time.monotonic() - t0
conn.close()
lats.sort()
n = len(lats)
p99 = lats[min(n - 1, int(0.99 * n))] if n else 0.0
print(json.dumps({{"tps": round(n/max(el,1e-6), 2), "p99_ms": round(p99, 2), "changed": (old_ino != new_ino)}}))
"""
                    fg_p = subprocess.Popen([sys.executable, "-c", fg_code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                    fg_o, fg_e = fg_p.communicate(timeout=dur + 60)
                    bg_o, bg_e = bg_p.communicate(timeout=dur + 60)
                    if fg_p.returncode != 0:
                        raise RuntimeError(f"Sec3 FG failed ({mname}): {fg_e}")
                    rec = json.loads(fg_o.strip().splitlines()[-1])
                    bg_ops_s = round(int(bg_o.strip().splitlines()[-1]) / float(dur + 2), 2)
                    raw[mname]["tps"].append(rec["tps"])
                    raw[mname]["p99_ms"].append(rec["p99_ms"])
                    raw[mname]["bg_ops_s"].append(bg_ops_s)
                    raw[mname]["vacuum_changed_ino"].append(1 if rec["changed"] else 0)
                    print(
                        f"  [Sec3 tr={tr+1}/{trials}] {mname:20s}: TPS={rec['tps']:6.1f}, P99={rec['p99_ms']:6.2f}ms, "
                        f"bg={bg_ops_s:5.1f}/s, vac_ino_changed={rec['changed']}",
                        flush=True,
                    )
                finally:
                    stop_ctl(ctl)
                    try:
                        Path(f"{cg_path}/io.max").write_text(f"{blk_mm} rbps=max wbps=max riops=max wiops=max\n")
                    except Exception:
                        pass
                    shutil.rmtree(wroot, ignore_errors=True)
    finally:
        remove_cg(cg_path)

    return {
        "trials": trials,
        "duration_s": dur,
        "modes": {m: {k: ci_stats(v) for k, v in raw[m].items()} for m in modes},
    }


def run_sec4_xfs_f2fs_kworker_prod():
    print("\n================ [Sec 4] XFS & F2FS kworker delalloc Attribution & Protection on x86_64 Prod ================", flush=True)
    out = {}
    for fstype in ("xfs", "f2fs"):
        img = SATA_TMP / f"prod_{fstype}.img"
        mnt = SATA_TMP / f"prod_mnt_{fstype}"
        mnt.mkdir(parents=True, exist_ok=True)
        size_mb = 512 if fstype == "f2fs" else 384
        sh(f"dd if=/dev/zero of={img} bs=1M count={size_mb} status=none")
        sh(f"mkfs.{fstype} -f -q {img}")
        loop_dev = sh(f"losetup -f --show --direct-io=on {img}")
        cg_fg, id_fg = ensure_cg(f"v18_p_{fstype}_fg")
        cg_bg, id_bg = ensure_cg(f"v18_p_{fstype}_bg")
        try:
            sh(f"mount -t {fstype} {loop_dev} {mnt}")
            fs_res = {}
            for mode in ("linux", "meta_ext"):
                db = mnt / f"{mode}.sqlite"
                bdir = mnt / f"{mode}_bg"
                shutil.rmtree(bdir, ignore_errors=True)
                bdir.mkdir()
                dump = Path(f"/tmp/v18_prod_{fstype}_{mode}.json")
                dump.unlink(missing_ok=True)
                ctl = None
                if mode == "meta_ext":
                    ctl = start_ctl("bpf_tailguard.bpf.o", [f"{id_fg}:0:0:0:0", f"{id_bg}:300:1:0:0:1"], coalesce_ms=10, dump=dump)
                try:
                    # Pure buffered delalloc bg writer (4 threads appending 64 KiB chunks, NO fsync)
                    bg_code = f"""
import os, threading, time
with open({cg_bg!r} + "/cgroup.procs", "w") as f:
    f.write(str(os.getpid()) + "\\n")
stop_at = time.monotonic() + 15
buf = b"K" * 65536
tot = [0] * 4
def w(tid):
    n = 0
    fd = os.open(os.path.join({str(bdir)!r}, f"f{{tid}}.bin"), os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
    while time.monotonic() < stop_at:
        os.write(fd, buf)
        n += 1
        if (n & 63) == 0:
            os.ftruncate(fd, 0)
            os.lseek(fd, 0, os.SEEK_SET)
    os.close(fd)
    tot[tid] = n
ts = [threading.Thread(target=w, args=(i,)) for i in range(4)]
for t in ts: t.start()
for t in ts: t.join()
print(sum(tot))
"""
                    p_bg = subprocess.Popen([sys.executable, "-c", bg_code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                    p_fg = spawn_sqlite_fg(db, cg_fg, 15)
                    fg_o, fg_e = p_fg.communicate(timeout=60)
                    bg_o, bg_e = p_bg.communicate(timeout=60)
                    sh("sync")
                    time.sleep(0.5)
                    fg = json.loads(fg_o.strip().splitlines()[-1])
                    bg_mib_s = round(int(bg_o.strip().splitlines()[-1]) * 65536 / 1048576.0 / 15.0, 2)
                finally:
                    stop_ctl(ctl)
                kw_bytes = dirty_bytes = comm_bytes = 0
                if dump.exists():
                    dj = json.loads(dump.read_text())
                    t_bg = next((t for t in dj.get("tenants", []) if t.get("cgid") == id_bg), {})
                    kw_bytes = t_bg.get("kworker_bytes", 0)
                    dirty_bytes = t_bg.get("dirty_bytes", 0)
                    comm_bytes = t_bg.get("committed_bytes", 0)
                    dump.unlink(missing_ok=True)
                fs_res[mode] = {
                    "fg_tps": fg["tps"], "fg_p99_ms": fg["p99_ms"],
                    "bg_mib_s": bg_mib_s,
                    "kworker_bytes": kw_bytes, "dirty_bytes": dirty_bytes, "committed_bytes": comm_bytes,
                }
                print(
                    f"  [Sec4 {fstype.upper()}] {mode:10s}: FG={fg['tps']:.1f} TPS (P99={fg['p99_ms']:.2f}ms), "
                    f"bg={bg_mib_s:.1f} MiB/s, kworker_B={kw_bytes}, dirty_B={dirty_bytes}",
                    flush=True,
                )
            out[fstype] = fs_res
        finally:
            sh(f"umount {mnt}", check=False)
            sh(f"losetup -d {loop_dev}", check=False)
            img.unlink(missing_ok=True)
            shutil.rmtree(mnt, ignore_errors=True)
            remove_cg(cg_fg)
            remove_cg(cg_bg)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(DEFAULT_OUT))
    args = ap.parse_args()

    SATA_TMP.mkdir(parents=True, exist_ok=True)
    NVME_TMP.mkdir(parents=True, exist_ok=True)
    out_p = Path(args.out)
    out_p.parent.mkdir(parents=True, exist_ok=True)

    res = {
        "meta": {
            "kernel": sh("uname -r"),
            "uname": sh("uname -a"),
            "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
    }
    try:
        res["sec1_nvme_smart_openloop_m4"] = run_sec1_nvme_smart_openloop(trials=3, dur=30)
        out_p.write_text(json.dumps(res, indent=2) + "\n")

        res["sec2_matched_slc_2ssd_sharding"] = run_sec2_matched_slc_2ssd(precond_s=60, trials=5, dur=20)
        out_p.write_text(json.dumps(res, indent=2) + "\n")

        res["sec3_appaware_vacuum_sata"] = run_sec3_appaware_vacuum_sata(trials=3, dur=20)
        out_p.write_text(json.dumps(res, indent=2) + "\n")

        res["sec4_xfs_f2fs_kworker_prod"] = run_sec4_xfs_f2fs_kworker_prod()
        out_p.write_text(json.dumps(res, indent=2) + "\n")
        print(f"\nALL X86_64 PROD v18 SECTIONS DONE -> {out_p}", flush=True)
    finally:
        shutil.rmtree(SATA_TMP, ignore_errors=True)
        shutil.rmtree(NVME_TMP, ignore_errors=True)


if __name__ == "__main__":
    main()
