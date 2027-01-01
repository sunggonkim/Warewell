#!/usr/bin/env python3
"""
run_v15_2ssd_slc_sharding.py — P2-9 SLC-Preconditioned 2-SSD Sharding Verification (v15)

Eliminates the Trial-1 SATA SLC write-cache exhaustion confounder (-42.2% in unconditioned
runs) by running a 60-second SLC-exhaustion preconditioning phase on BOTH SSDs
(/mnt_ssd_hint and /nvme_ssd_hint) before n=3 x 20s interleaved measurement:
  1. sata_fg_solo:            SQLite FG + 2-thread BG on SATA; NVMe idle.
  2. sata_fg_with_nvme_storm: Identical SATA workload + 8-thread NVMe metadata storm,
                              under meta_ext per-device 256-slot sharding (bpf_wearbudget.bpf.o).

SAFETY:
  - Operates strictly inside /mnt_ssd_hint/meta_ext_v15_2ssd_tmp and
    /nvme_ssd_hint/meta_ext_v15_2ssd_tmp; NEVER touches existing host data.
  - Cleans up all temporary files, cgroups, and meta_ext_ctl inside try/finally.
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

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
BPF_DIR = REPO_ROOT / "Warewall-code" / "meta_ext_bpf"
CTL_BIN = BPF_DIR / "meta_ext_ctl"

SATA_TMP = Path("/mnt_ssd_hint/meta_ext_v15_2ssd_tmp")
NVME_TMP = Path("/nvme_ssd_hint/meta_ext_v15_2ssd_tmp")
DEFAULT_OUT = REPO_ROOT / "Warewall-code" / "results" / "v9.0_frozen" / "exp_v15_2ssd_slc_sharding.json"


def sh(cmd, check=True, timeout=600):
    p = subprocess.run(cmd, shell=True, text=True, capture_output=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"CMD failed ({p.returncode}): {cmd}\nSTDOUT:\n{p.stdout}\nSTDERR:\n{p.stderr}")
    return p.stdout.strip()


def ensure_cg(name):
    p = Path(f"/sys/fs/cgroup/{name}")
    p.mkdir(parents=True, exist_ok=True)
    return str(p), p.stat().st_ino


def remove_cg(cg_path):
    try:
        os.rmdir(cg_path)
    except OSError:
        pass


def start_ctl(obj, tenants, coalesce_ms=2, dev_cap_kibs=2500, dump=None):
    cmd = [
        str(CTL_BIN),
        "--obj", str(BPF_DIR / obj),
        "--coalesce-ms", str(coalesce_ms),
        "--dev-cap-kibs", str(dev_cap_kibs),
    ]
    if dump:
        cmd += ["--dump-json", str(dump)]
    for t in tenants:
        cmd += ["--tenant", t]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.5)
    if p.poll() is not None:
        o, e = p.communicate()
        raise RuntimeError(f"meta_ext_ctl exited early ({obj}): {o}\n{e}")
    return p


def stop_ctl(p):
    if p is None:
        return "", ""
    if p.poll() is None:
        p.send_signal(signal.SIGINT)
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
    return p.communicate()


def summarize_ci(vals):
    n = len(vals)
    mean = statistics.mean(vals) if n else 0.0
    sd = statistics.stdev(vals) if n > 1 else 0.0
    if n > 1:
        t_crit = float(sp_stats.t.ppf(0.975, df=n - 1)) if sp_stats is not None else 4.3026527
        ci95 = t_crit * sd / math.sqrt(n)
    else:
        ci95 = 0.0
    return {
        "n": n,
        "mean": round(mean, 3),
        "sd": round(sd, 3),
        "ci95": round(ci95, 3),
        "values": [round(v, 3) for v in vals],
    }


def slc_precondition_ssd(work_dir: Path, duration_s: int = 60, threads: int = 4):
    """Saturate an SSD's SLC write cache with concurrent O_DSYNC/fsync writes + SQLite warmup."""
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
    elapsed = time.monotonic() - t0
    shutil.rmtree(pre_dir, ignore_errors=True)
    return {"elapsed_s": round(elapsed, 2), "total_64k_syncs": sum(counts)}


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
# Warm WAL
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
elapsed = time.monotonic() - t0
conn.close()
lats.sort()
n = len(lats)
p50 = lats[int(0.50 * n)] if n else 0.0
p99 = lats[min(n - 1, int(0.99 * n))] if n else 0.0
print(json.dumps({{"tx": n, "tps": round(n / max(elapsed, 1e-6), 3), "p50_ms": round(p50, 3), "p99_ms": round(p99, 3)}}))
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


def run_trial_pair(trial_idx: int, duration_s: int, order_storm_first: bool,
                   cg_nvme_bg, cg_sata_fg, cg_sata_bg, tenants, obj: str):
    def run_mode(mode: str):
        db = SATA_TMP / f"t{trial_idx}_{mode}.sqlite"
        sata_bg_dir = SATA_TMP / f"t{trial_idx}_{mode}_sata_bg"
        nvme_bg_dir = NVME_TMP / f"t{trial_idx}_{mode}_nvme_bg"
        dump_p = Path(f"/tmp/v15_2ssd_t{trial_idx}_{mode}.json")
        if dump_p.exists():
            dump_p.unlink()

        ctl = start_ctl(obj, tenants, coalesce_ms=2, dev_cap_kibs=2500, dump=dump_p)
        try:
            p_sata_bg = spawn_bg_storm(sata_bg_dir, cg_sata_bg, duration_s, threads=2)
            p_nvme_bg = (
                spawn_bg_storm(nvme_bg_dir, cg_nvme_bg, duration_s, threads=8)
                if mode == "sata_fg_with_nvme_storm"
                else None
            )
            p_sata_fg = spawn_sqlite_fg(db, cg_sata_fg, duration_s)

            fg_out, fg_err = p_sata_fg.communicate(timeout=duration_s + 45)
            sbg_out, sbg_err = p_sata_bg.communicate(timeout=duration_s + 45)
            nvme_ops = 0
            if p_nvme_bg is not None:
                nbg_out, nbg_err = p_nvme_bg.communicate(timeout=duration_s + 45)
                if p_nvme_bg.returncode != 0:
                    raise RuntimeError(f"NVMe BG failed: {nbg_err}")
                nvme_ops = int(nbg_out.strip().splitlines()[-1])
            if p_sata_fg.returncode != 0:
                raise RuntimeError(f"SATA FG failed: {fg_err}")
            if p_sata_bg.returncode != 0:
                raise RuntimeError(f"SATA BG failed: {sbg_err}")
        finally:
            stop_ctl(ctl)
            shutil.rmtree(sata_bg_dir, ignore_errors=True)
            shutil.rmtree(nvme_bg_dir, ignore_errors=True)
            for p in (db, Path(str(db) + "-wal"), Path(str(db) + "-shm")):
                try:
                    p.unlink()
                except OSError:
                    pass

        fg = json.loads(fg_out.strip().splitlines()[-1])
        sata_bg_ops_s = round(int(sbg_out.strip().splitlines()[-1]) / float(duration_s), 3)
        nvme_bg_ops_s = round(nvme_ops / float(duration_s), 3)
        active_devs = 0
        if dump_p.exists():
            try:
                dj = json.loads(dump_p.read_text())
                active_devs = dj.get("global", {}).get("active_devices", 0)
            except Exception:
                pass
            try:
                dump_p.unlink()
            except OSError:
                pass
        return {
            "fg_tps": fg["tps"],
            "fg_p50_ms": fg["p50_ms"],
            "fg_p99_ms": fg["p99_ms"],
            "sata_bg_ops_s": sata_bg_ops_s,
            "nvme_bg_ops_s": nvme_bg_ops_s,
            "active_devices": active_devs,
        }

    seq = (
        ("sata_fg_with_nvme_storm", "sata_fg_solo")
        if order_storm_first
        else ("sata_fg_solo", "sata_fg_with_nvme_storm")
    )
    res = {}
    for m in seq:
        res[m] = run_mode(m)

    solo = res["sata_fg_solo"]
    storm = res["sata_fg_with_nvme_storm"]
    fg_drift_pct = round((storm["fg_tps"] - solo["fg_tps"]) / max(solo["fg_tps"], 1e-6) * 100.0, 3)
    bg_crosstalk_pct = round(
        (storm["sata_bg_ops_s"] - solo["sata_bg_ops_s"]) / max(solo["sata_bg_ops_s"], 1e-6) * 100.0, 3
    )
    rec = {
        "trial": trial_idx + 1,
        "order": list(seq),
        "sata_fg_solo": solo,
        "sata_fg_with_nvme_storm": storm,
        "fg_drift_pct": fg_drift_pct,
        "bg_crosstalk_pct": bg_crosstalk_pct,
    }
    print(
        f"  [Trial {trial_idx+1}] order={seq[0]}->{seq[1]} | "
        f"FG: {solo['fg_tps']:.1f} -> {storm['fg_tps']:.1f} TPS ({fg_drift_pct:+.2f}%) | "
        f"SATA BG: {solo['sata_bg_ops_s']:.1f} -> {storm['sata_bg_ops_s']:.1f} ops/s ({bg_crosstalk_pct:+.2f}%) | "
        f"NVMe BG: {storm['nvme_bg_ops_s']:.1f} ops/s | devs={storm['active_devices']}",
        flush=True,
    )
    return rec


def main():
    ap = argparse.ArgumentParser(description="P2-9 SLC-Preconditioned 2-SSD Sharding Verification (v15)")
    ap.add_argument("--precond-sec", type=int, default=60, help="SLC preconditioning duration per SSD (default: 60s)")
    ap.add_argument("--trials", type=int, default=3, help="Interleaved trial pairs (default: 3)")
    ap.add_argument("--duration", type=int, default=20, help="Seconds per mode run (default: 20s)")
    ap.add_argument("--obj", default="bpf_wearbudget.bpf.o", help="Sharded BPF policy object")
    ap.add_argument("--out", default=str(DEFAULT_OUT), help="Output JSON path")
    args = ap.parse_args()

    if not CTL_BIN.exists():
        raise FileNotFoundError(f"meta_ext_ctl not found at {CTL_BIN}")
    if not (BPF_DIR / args.obj).exists():
        raise FileNotFoundError(f"BPF policy object not found at {BPF_DIR / args.obj}")
    if not Path("/mnt_ssd_hint").is_dir() or not Path("/nvme_ssd_hint").is_dir():
        raise RuntimeError("Both /mnt_ssd_hint (SATA) and /nvme_ssd_hint (NVMe) must be mounted.")

    SATA_TMP.mkdir(parents=True, exist_ok=True)
    NVME_TMP.mkdir(parents=True, exist_ok=True)

    cg_nvme_bg, id_nvme_bg = ensure_cg("v15_2ssd_nvme_bg")
    cg_sata_fg, id_sata_fg = ensure_cg("v15_2ssd_sata_fg")
    cg_sata_bg, id_sata_bg = ensure_cg("v15_2ssd_sata_bg")
    tenants = [
        f"{id_nvme_bg}:20000:1:0:0",
        f"{id_sata_fg}:0:0:0:0",
        f"{id_sata_bg}:20000:1:0:0",
    ]

    try:
        print(f"=== [Phase 1] Concurrent {args.precond_sec}s SLC Preconditioning on SATA + NVMe ===", flush=True)
        pre_res = {}

        def _pre(key, path):
            pre_res[key] = slc_precondition_ssd(path, duration_s=args.precond_sec, threads=4)

        t_sata = threading.Thread(target=_pre, args=("sata", SATA_TMP))
        t_nvme = threading.Thread(target=_pre, args=("nvme", NVME_TMP))
        t_sata.start()
        t_nvme.start()
        t_sata.join()
        t_nvme.join()
        sh("sync")
        print(f"  Preconditioning complete: {pre_res}", flush=True)

        print(f"\n=== [Phase 2] Interleaved n={args.trials} x {args.duration}s 2-SSD Sharding ({args.obj}) ===", flush=True)
        trials = []
        for i in range(args.trials):
            rec = run_trial_pair(
                trial_idx=i,
                duration_s=args.duration,
                order_storm_first=(i % 2 == 1),
                cg_nvme_bg=cg_nvme_bg,
                cg_sata_fg=cg_sata_fg,
                cg_sata_bg=cg_sata_bg,
                tenants=tenants,
                obj=args.obj,
            )
            trials.append(rec)

        out = {
            "meta": {
                "script": Path(__file__).name,
                "kernel": sh("uname -r", check=False),
                "policy_obj": args.obj,
                "precond_sec": args.precond_sec,
                "trials": args.trials,
                "duration_sec": args.duration,
                "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            },
            "slc_preconditioning": pre_res,
            "summary": {
                "fg_solo_tps": summarize_ci([r["sata_fg_solo"]["fg_tps"] for r in trials]),
                "fg_storm_tps": summarize_ci([r["sata_fg_with_nvme_storm"]["fg_tps"] for r in trials]),
                "fg_drift_pct": summarize_ci([r["fg_drift_pct"] for r in trials]),
                "sata_bg_solo_ops_s": summarize_ci([r["sata_fg_solo"]["sata_bg_ops_s"] for r in trials]),
                "sata_bg_storm_ops_s": summarize_ci([r["sata_fg_with_nvme_storm"]["sata_bg_ops_s"] for r in trials]),
                "bg_crosstalk_pct": summarize_ci([r["bg_crosstalk_pct"] for r in trials]),
            },
            "trials": trials,
        }

        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(out, indent=2) + "\n")
        print(f"\nSaved -> {out_path}", flush=True)
        print(json.dumps(out["summary"], indent=2), flush=True)
    finally:
        for cg in (cg_nvme_bg, cg_sata_fg, cg_sata_bg):
            remove_cg(cg)
        shutil.rmtree(SATA_TMP, ignore_errors=True)
        shutil.rmtree(NVME_TMP, ignore_errors=True)


if __name__ == "__main__":
    main()
