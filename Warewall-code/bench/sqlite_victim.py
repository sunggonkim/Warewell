#!/usr/bin/env python3
"""
Unmodified SQLite 3.46 WAL transaction workload driver for WearWall evaluation.
Runs under wearwall_gate (SECCOMP_RET_USER_NOTIF) and outputs exact TPS and
p50/p95/p99/max commit latencies to a JSON metrics file.
"""
import json
import os
import random
import sqlite3
import sys
import time
from pathlib import Path


def main():
    if len(sys.argv) < 4:
        print("Usage: sqlite_victim.py <workdir> <duration_s> <metrics_json> [rate_hz]", file=sys.stderr)
        sys.exit(1)

    workdir = Path(sys.argv[1])
    duration_s = float(sys.argv[2])
    metrics_path = Path(sys.argv[3])
    rate_hz = float(sys.argv[4]) if len(sys.argv) >= 5 else 0.0
    jmode = sys.argv[5] if len(sys.argv) >= 6 else "WAL"
    warmup = int(sys.argv[6]) if len(sys.argv) >= 7 else 1

    workdir.mkdir(parents=True, exist_ok=True)
    db_path = workdir / f"sqlite_{jmode.lower()}_{os.getpid()}.db"
    for ext in ["", "-wal", "-shm", "-journal"]:
        Path(str(db_path) + ext).unlink(missing_ok=True)

    conn = sqlite3.connect(str(db_path))
    conn.execute("PRAGMA page_size = 4096")
    conn.execute(f"PRAGMA journal_mode = {jmode}")
    conn.execute("PRAGMA synchronous = FULL")
    conn.execute("CREATE TABLE kv (k INTEGER PRIMARY KEY, v TEXT)")
    conn.executemany("INSERT INTO kv VALUES (?, ?)", [(i, "init_" + "a" * 80) for i in range(1000)])
    conn.commit()
    if warmup and jmode.upper() == "WAL":
        # Pre-allocate the WAL file past one full autocheckpoint cycle (1,050 distinct
        # commit frames) with synchronous=OFF for fast setup (<0.2s), checkpoint once,
        # then restore synchronous=FULL so 10s, 60s, and 300s runs all measure the
        # identical warm steady-state WAL regime without cold-growth transients.
        conn.execute("PRAGMA synchronous = OFF")
        for wi in range(1050):
            conn.execute("UPDATE kv SET v = ? WHERE k = ?", (f"warm_{wi:06d}_" + "w" * 80, wi % 1000))
            conn.commit()
        conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
        conn.execute("PRAGMA synchronous = FULL")

    rng = random.Random(2026)
    lats_ms = []
    t0 = time.perf_counter()
    t_end = t0 + duration_s
    ops = 0
    logical_bytes = 0
    gap = (1.0 / rate_hz) if rate_hz > 0 else 0.0

    while time.perf_counter() < t_end:
        k = rng.randint(0, 999)
        val = f"tx_{ops:07d}_" + "b" * 90
        ts = time.perf_counter()
        conn.execute("UPDATE kv SET v = ? WHERE k = ?", (val, k))
        conn.commit()
        dt_ms = (time.perf_counter() - ts) * 1000.0
        lats_ms.append(dt_ms)
        ops += 1
        logical_bytes += len(val)
        if gap > 0:
            rem = gap - (dt_ms / 1000.0)
            if rem > 0:
                time.sleep(rem)

    elapsed = time.perf_counter() - t0
    conn.close()
    for ext in ["", "-wal", "-shm", "-journal"]:
        Path(str(db_path) + ext).unlink(missing_ok=True)

    lats_s = sorted(lats_ms)
    n = len(lats_s)
    res = {
        "workload": f"sqlite_{jmode.lower()}",
        "ops": ops,
        "logical_bytes": logical_bytes,
        "elapsed_s": round(elapsed, 4),
        "tps": round(ops / elapsed, 2) if elapsed > 0 else 0.0,
        "p50_ms": round(lats_s[int(0.50 * n)], 3) if n else 0.0,
        "p95_ms": round(lats_s[int(0.95 * n)], 3) if n else 0.0,
        "p99_ms": round(lats_s[int(0.99 * n)], 3) if n else 0.0,
        "max_ms": round(lats_s[-1], 3) if n else 0.0,
    }
    metrics_path.write_text(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
