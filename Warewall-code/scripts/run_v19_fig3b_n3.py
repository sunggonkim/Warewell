#!/usr/bin/env python3
"""
run_v19_fig3b_n3.py — Honest n=3 x 20s Interleaved ext4 Mount-Tuning Motivation Benchmark
(Figure 3(b) on Physical ARM64 microSD under Saturated 2-Tenant Metadata Contention)

Evaluates SQLite WAL (synchronous=FULL) co-located with saturated AtomicJSON + MQTTSpool
background writers across four stock ext4 mount modes (n=3 interleaved trials, +/-95% CI):
  1. data=ordered (default)
  2. data=writeback
  3. FastCommit (-O fast_commit, data=ordered)
  4. min_batch_time=15ms (data=ordered,min_batch_time=15000)

Outputs exact raw trials, mean, SD, and 95% CI to:
  Warewall-code/results/v9.0_frozen/exp_v19_fig3b_mount_tuning_n3.json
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
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT_JSON = ROOT / "Warewall-code" / "results" / "v9.0_frozen" / "exp_v19_fig3b_mount_tuning_n3.json"


def sh(cmd, check=True, timeout=180):
    p = subprocess.run(cmd, shell=True, text=True, capture_output=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"CMD failed ({p.returncode}): {cmd}\n{p.stdout}\n{p.stderr}")
    return p.stdout.strip()


def mmc_write_bytes():
    fields = Path("/sys/block/mmcblk0/stat").read_text().split()
    return int(fields[6]) * 512


def run_sqlite(db_path: Path, dur_s: float):
    conn = sqlite3.connect(str(db_path), timeout=30.0)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=FULL;")
    conn.execute("CREATE TABLE IF NOT EXISTS kv (k INTEGER PRIMARY KEY, v TEXT);")
    conn.execute("DELETE FROM kv;")
    conn.commit()
    payload = "X" * 256
    for i in range(50):
        conn.execute("INSERT OR REPLACE INTO kv VALUES (?, ?)", (i, payload))
        conn.commit()
    lats = []
    t0 = time.monotonic()
    t_end = t0 + dur_s
    idx = 0
    while True:
        ts = time.monotonic()
        if ts >= t_end:
            break
        conn.execute("INSERT OR REPLACE INTO kv VALUES (?, ?)", (idx & 1023, payload))
        conn.commit()
        lats.append((time.monotonic() - ts) * 1000.0)
        idx += 1
    el = time.monotonic() - t0
    conn.close()
    lats.sort()
    n = len(lats)
    return {
        "tx": n,
        "tps": round(n / max(el, 1e-6), 2),
        "p50_ms": round(lats[n // 2], 3) if n else 0.0,
        "p99_ms": round(lats[int(n * 0.99)], 3) if n else 0.0,
    }


def spawn_bg_pair(bg_dir: Path, dur_s: float):
    """Spawn 2 saturated background metadata writers: AtomicJSON + MQTTSpool."""
    rfd, wfd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(rfd)
        import threading
        counts = [0, 0]
        stop_at = time.monotonic() + dur_s

        def w_atomic():
            ad = bg_dir / "atom"
            ad.mkdir(exist_ok=True)
            pay = b"{" + b"a" * 1000 + b"}\n"
            ops = 0
            while time.monotonic() < stop_at:
                tmp = ad / f"c.{ops & 7}.tmp"
                dst = ad / "c.json"
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
                os.write(fd, pay)
                os.fsync(fd)
                os.close(fd)
                os.replace(tmp, dst)
                dfd = os.open(ad, os.O_RDONLY)
                os.fsync(dfd)
                os.close(dfd)
                ops += 1
            counts[0] = ops

        def w_mqtt():
            md = bg_dir / "mqtt"
            md.mkdir(exist_ok=True)
            pay = b"M" * 256
            ops = 0
            while time.monotonic() < stop_at:
                p = md / f"m_{ops & 31}.msg"
                fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
                os.write(fd, pay)
                os.fsync(fd)
                os.close(fd)
                try:
                    os.unlink(p)
                except OSError:
                    pass
                ops += 1
            counts[1] = ops

        t1 = threading.Thread(target=w_atomic)
        t2 = threading.Thread(target=w_mqtt)
        t1.start(); t2.start()
        t1.join(); t2.join()
        os.write(wfd, json.dumps({"atom": counts[0], "mqtt": counts[1], "total_ops_s": round((counts[0] + counts[1]) / dur_s, 2)}).encode())
        os.close(wfd)
        os._exit(0)
    os.close(wfd)
    return pid, rfd


def stats_summary(vals):
    n = len(vals)
    m = statistics.mean(vals)
    sd = statistics.stdev(vals) if n > 1 else 0.0
    t_crit = {2: 12.706, 3: 4.3027, 4: 3.1824, 5: 2.7764}.get(n, 1.96)
    ci95 = t_crit * sd / math.sqrt(n) if n > 1 else 0.0
    return {"n": n, "mean": round(m, 3), "sd": round(sd, 3), "ci95": round(ci95, 3), "values": [round(x, 3) for x in vals]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--trials", type=int, default=3)
    ap.add_argument("--dur", type=float, default=20.0)
    ap.add_argument("--out", default=str(OUT_JSON))
    args = ap.parse_args()

    modes = [
        ("ordered", ["-q", "-F"], "data=ordered"),
        ("writeback", ["-q", "-F"], "data=writeback"),
        ("fast_commit", ["-q", "-F", "-O", "fast_commit"], "data=ordered"),
        ("min_batch_15ms", ["-q", "-F"], "data=ordered,min_batch_time=15000"),
    ]
    raw = {m[0]: {"tps": [], "p50_ms": [], "p99_ms": [], "host_mibs": [], "bg_ops_s": []} for m in modes}

    img = Path("/var/tmp/v19_fig3b.img")
    mnt = Path("/mnt/v19_fig3b")
    mnt.mkdir(parents=True, exist_ok=True)

    try:
        sh(f"dd if=/dev/zero of={img} bs=1M count=384 status=none")
        for tr in range(args.trials):
            order = modes[tr % len(modes):] + modes[:tr % len(modes)]
            for name, mkfs_opts, mount_opts in order:
                loop_dev = None
                mounted = False
                try:
                    sh("mkfs.ext4 " + " ".join(mkfs_opts) + f" {img}")
                    loop_dev = sh(f"losetup -f --show --direct-io=on {img}").strip()
                    sh(f"mount -o {mount_opts} {loop_dev} {mnt}")
                    mounted = True
                    bg_dir = mnt / "bg"
                    bg_dir.mkdir(exist_ok=True)
                    db_path = mnt / "fg.db"
                    sh("sync"); time.sleep(0.3)
                    b0 = mmc_write_bytes()
                    bp, br = spawn_bg_pair(bg_dir, args.dur + 1.0)
                    sq = run_sqlite(db_path, args.dur)
                    chunks = []
                    while True:
                        b = os.read(br, 4096)
                        if not b: break
                        chunks.append(b)
                    os.close(br); os.waitpid(bp, 0)
                    bg = json.loads(b"".join(chunks).decode())
                    sh("sync")
                    b1 = mmc_write_bytes()
                    hm = round((b1 - b0) / 1048576.0 / args.dur, 3)
                    raw[name]["tps"].append(sq["tps"])
                    raw[name]["p50_ms"].append(sq["p50_ms"])
                    raw[name]["p99_ms"].append(sq["p99_ms"])
                    raw[name]["host_mibs"].append(hm)
                    raw[name]["bg_ops_s"].append(bg["total_ops_s"])
                    print(f"  [tr={tr}] {name:16s}: TPS={sq['tps']:6.2f}, P50={sq['p50_ms']:5.2f}ms, P99={sq['p99_ms']:6.2f}ms, Bg={bg['total_ops_s']:5.1f}/s, Host={hm:.2f} MiB/s", flush=True)
                finally:
                    if mounted:
                        sh(f"umount {mnt}", check=False)
                    if loop_dev:
                        sh(f"losetup -d {loop_dev}", check=False)
    finally:
        img.unlink(missing_ok=True)
        try: mnt.rmdir()
        except OSError: pass

    summary = {k: {mk: stats_summary(mv) for mk, mv in v.items()} for k, v in raw.items()}
    res = {
        "meta": {
            "kernel": sh("uname -r"),
            "arch": sh("uname -m"),
            "trials": args.trials,
            "duration_s": args.dur,
            "workload": "SQLite WAL (synchronous=FULL) + saturated AtomicJSON + MQTTSpool",
            "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        },
        "summary": summary,
    }
    Path(args.out).write_text(json.dumps(res, indent=2) + "\n")
    print(f"Saved {args.out}")


if __name__ == "__main__":
    main()
