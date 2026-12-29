#!/usr/bin/env python3
"""
run_v10_rpi5_addon.py — Frozen #36 Add-on Benchmarks (Fig. 3(b) Mount Tuning + PostgreSQL 17 P99)

Part 1 (fig3b): Re-measures Fig. 3(b) ext4 mount tuning (ordered, writeback, FastCommit,
                min_batch_time=15ms) on the frozen #36 kernel over physical flash (--direct-io=on)
                so 100% of ARM64 figures originate from a single frozen build.
                Output: results/v9.0_frozen/v10_fig3b_mount_tuning.json

Part 2 (pg17):  Runs 4-client PostgreSQL 17 (pgbench TPC-B, synchronous_commit=on, n=3 x 30s
                interleaved) with per-transaction latency logging (`pgbench -l`) to report exact
                P50, P99, and avg latency (+-95% CI) and Welch Student-t tests.
                Output: results/v9.0_frozen/v10_pg17_with_p99.json

Usage (as root after booting #36):
  sudo python3 Warewall-code/scripts/run_v10_rpi5_addon.py --part all
"""
import argparse
import glob
import json
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test")
SCRIPTS = ROOT / "Warewall-code" / "scripts"
BENCH = ROOT / "Warewall-code" / "meta_ext_bpf" / "bench_meta_ext"
OUT_DIR = ROOT / "results" / "v9.0_frozen"
BLK_DEV = "179:0"

sys.path.insert(0, str(SCRIPTS))
import run_v90_stage1_2_3 as s1


def run_sqlite_wal_loop(db_path: Path, dur_s: float):
    """Run warm SQLite WAL (synchronous=FULL) transactions for dur_s seconds."""
    conn = sqlite3.connect(str(db_path), timeout=30.0)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=FULL;")
    conn.execute("CREATE TABLE IF NOT EXISTS kv (k INTEGER PRIMARY KEY, v TEXT);")
    conn.execute("DELETE FROM kv;")
    conn.commit()
    # Warm WAL
    payload = "X" * 256
    for i in range(50):
        conn.execute("INSERT OR REPLACE INTO kv VALUES (?, ?)", (i, payload))
        conn.commit()

    lats_ms = []
    t_start = time.monotonic()
    t_end = t_start + dur_s
    idx = 0
    while True:
        t0 = time.monotonic()
        if t0 >= t_end:
            break
        conn.execute("INSERT OR REPLACE INTO kv VALUES (?, ?)", (idx & 1023, payload))
        conn.commit()
        lats_ms.append((time.monotonic() - t0) * 1000.0)
        idx += 1
    elapsed = time.monotonic() - t_start
    conn.close()
    lats_ms.sort()
    n = len(lats_ms)
    p50 = lats_ms[n // 2] if n else 0.0
    p99 = lats_ms[int(n * 0.99)] if n else 0.0
    return {
        "tx": n,
        "elapsed_s": round(elapsed, 3),
        "tps": round(n / max(elapsed, 1e-6), 2),
        "p50_ms": round(p50, 3),
        "p99_ms": round(p99, 3),
    }


def run_fig3b_mount_tuning(dur_s: float = 20.0):
    print("\n================ [Part 1/2] Fig. 3(b) ext4 Mount Tuning on #36 ================")
    res = {"meta": s1.check_prod_kernel(), "duration_s": dur_s, "modes": {}}
    img = Path("/var/tmp/v10_fig3b_ext4.img")
    mnt = Path("/mnt/v10_fig3b_ext4")
    mnt.mkdir(parents=True, exist_ok=True)

    modes = [
        ("ordered", ["-q", "-F"], "data=ordered"),
        ("writeback", ["-q", "-F"], "data=writeback"),
        ("fast_commit", ["-q", "-F", "-O", "fast_commit"], "data=ordered"),
        ("min_batch_15ms", ["-q", "-F"], "data=ordered,min_batch_time=15000"),
    ]

    try:
        s1.sh(f"dd if=/dev/zero of={img} bs=1M count=256 status=none")
        for name, mkfs_opts, mount_opts in modes:
            loop_dev = None
            mounted = False
            try:
                mkfs_cmd = "mkfs.ext4 " + " ".join(mkfs_opts) + f" {img}"
                s1.sh(mkfs_cmd)
                loop_dev = s1.sh(f"losetup -f --show --direct-io=on {img}").strip()
                s1.sh(f"mount -o {mount_opts} {loop_dev} {mnt}")
                mounted = True

                bg_dir = mnt / "bg_json"
                bg_dir.mkdir(exist_ok=True)
                db_path = mnt / "sqlite_wal.db"

                s1.sh("sync")
                time.sleep(0.3)
                b0 = s1.mmc_write_bytes()

                bg_proc = subprocess.Popen(
                    [
                        str(BENCH),
                        "--mode", "openloop",
                        "--dir", str(bg_dir),
                        "--workload", "atomicjson",
                        "--rate-hz", "60",
                        "--duration", str(int(dur_s * 4)),
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                sq = run_sqlite_wal_loop(db_path, dur_s)
                bg_proc.send_signal(signal.SIGTERM)
                bg_out, _ = bg_proc.communicate(timeout=15)
                s1.sh("sync")
                b1 = s1.mmc_write_bytes()

                bg_ops = 0
                if bg_out.strip():
                    try:
                        bg_ops = json.loads(bg_out.strip().splitlines()[-1]).get("completed_ops", 0)
                    except Exception:
                        bg_ops = 0

                host_mibs = round((b1 - b0) / 1048576.0 / max(sq["elapsed_s"], 1e-6), 3)
                entry = {
                    "mount_opts": mount_opts,
                    "tps": sq["tps"],
                    "p50_ms": sq["p50_ms"],
                    "p99_ms": sq["p99_ms"],
                    "tx": sq["tx"],
                    "bg_ops_s": round(bg_ops / max(sq["elapsed_s"], 1e-6), 2),
                    "host_mibs": host_mibs,
                }
                res["modes"][name] = entry
                print(
                    f"  [Fig 3(b)] {name:16s}: TPS={entry['tps']:6.2f}, "
                    f"P50={entry['p50_ms']:5.2f}ms, P99={entry['p99_ms']:5.2f}ms, "
                    f"bg={entry['bg_ops_s']:5.1f}/s, host={entry['host_mibs']:.2f} MiB/s"
                )
            finally:
                if mounted:
                    s1.sh(f"umount {mnt}", check=False)
                if loop_dev:
                    s1.sh(f"losetup -d {loop_dev}", check=False)
    finally:
        img.unlink(missing_ok=True)
        try:
            mnt.rmdir()
        except OSError:
            pass

    res["dmesg_warnings"] = s1.dmesg_warn_count()
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out_p = OUT_DIR / "v10_fig3b_mount_tuning.json"
    out_p.write_text(json.dumps(res, indent=2) + "\n")
    print(f"  Saved {out_p}")
    return res


def parse_pgbench_latencies_ms(log_prefix: Path):
    """Parse pgbench -l per-transaction latency logs (col 2 = latency in microseconds)."""
    lats_us = []
    for lf in glob.glob(f"{log_prefix}.*"):
        with open(lf, "r") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 3:
                    try:
                        lats_us.append(int(parts[2]))
                    except ValueError:
                        pass
    if not lats_us:
        return {"n_tx": 0, "p50_ms": 0.0, "p99_ms": 0.0, "avg_ms": 0.0}
    lats_us.sort()
    n = len(lats_us)
    return {
        "n_tx": n,
        "p50_ms": round(lats_us[n // 2] / 1000.0, 3),
        "p99_ms": round(lats_us[int(n * 0.99)] / 1000.0, 3),
        "avg_ms": round((sum(lats_us) / n) / 1000.0, 3),
    }


def run_pg17_with_p99(trials: int = 3, dur: int = 30):
    print(f"\n================ [Part 2/2] PostgreSQL 17 4-Client pgbench (n={trials} x {dur}s) + P99 ================")
    res = {"meta": s1.check_prod_kernel(), "trials": trials, "duration_s": dur}

    pg_bin = None
    for cand in sorted(Path("/usr/lib/postgresql").glob("*/bin"), reverse=True):
        if (cand / "initdb").exists():
            pg_bin = cand
            break
    assert pg_bin is not None, "PostgreSQL 17 binaries not found under /usr/lib/postgresql/*/bin!"

    pgdata = Path("/var/tmp/v10_pgdata")
    log_dir = Path("/var/tmp/v10_pg_logs")
    bg_dir = Path("/var/tmp/v10_pg_bg")
    shutil.rmtree(pgdata, ignore_errors=True)
    shutil.rmtree(log_dir, ignore_errors=True)
    pgdata.mkdir(parents=True)
    log_dir.mkdir(parents=True)
    s1.sh(f"chown -R postgres:postgres {pgdata} {log_dir}")

    s1.sh(f'su - postgres -c "{pg_bin}/initdb -D {pgdata} --no-locale --encoding=UTF8 >/dev/null"')
    (pgdata / "postgresql.auto.conf").write_text(
        "port = 55433\nlisten_addresses = '127.0.0.1'\nmax_connections = 64\n"
        "shared_buffers = '256MB'\nsynchronous_commit = on\nfsync = on\n"
        "full_page_writes = on\nwal_sync_method = fdatasync\ncheckpoint_timeout = '10min'\n"
    )
    s1.sh(f"chown postgres:postgres {pgdata}/postgresql.auto.conf")

    cg_pg, cid_pg = s1.ensure_cg("v10_pg_fg")
    cg_b1, cid_b1 = s1.ensure_cg("v10_pg_bg1")
    cg_b2, cid_b2 = s1.ensure_cg("v10_pg_bg2")
    s1.enable_io_ctrl()

    s1.sh(f'bash -c "echo $$ > {cg_pg}/cgroup.procs; su - postgres -c \\"{pg_bin}/pg_ctl -D {pgdata} -l {pgdata}/pg.log start\\""')
    time.sleep(2.0)
    for pid in s1.sh(f'pgrep -f "{pgdata}" || true', check=False).split():
        try:
            (cg_pg / "cgroup.procs").write_text(pid + "\n")
        except OSError:
            pass

    s1.sh(f'su - postgres -c "{pg_bin}/createdb -p 55433 pgbench_db"')
    s1.sh(f'su - postgres -c "{pg_bin}/pgbench -p 55433 -i -s 5 pgbench_db >/dev/null 2>&1"')
    s1.sh("sync")

    pg_configs = [
        ("pg_solo_fg_only", None, 0, False),
        ("linux_unprotected", None, 0, True),
        ("io_max_350k_20wiops", None, 20, True),
        ("meta_ext_tailguard", ("bpf_tailguard.bpf.o", [f"{cid_pg}:0:0:0:0", f"{cid_b1}:300:1:1:0:2", f"{cid_b2}:300:1:1:0:2"], 15, 8, 0), 0, True),
        ("meta_ext_auto_slo12ms", ("bpf_autotailguard.bpf.o", [f"{cid_pg}:0:0:0:0", f"{cid_b1}:0:1:1:0:2", f"{cid_b2}:0:1:1:0:2"], 15, 12, 0), 0, True),
        ("meta_ext_rpo_500ms", ("bpf_wearbudget.bpf.o", [f"{cid_pg}:0:0:0:0", f"{cid_b1}:300:1:3:500:2", f"{cid_b2}:300:1:3:500:2"], 0, 8, 1500), 0, True),
    ]
    metrics = ("tps", "lat_avg_ms", "p50_ms", "p99_ms", "bg_ops_s", "host_mibs")
    pg_raw = {k: {m: [] for m in metrics} for k, _, _, _ in pg_configs}

    try:
        for tr in range(trials):
            order = pg_configs[tr % len(pg_configs):] + pg_configs[:tr % len(pg_configs)]
            for name, pol, wiops, with_bg in order:
                s1.reset_cg_io(cg_b1)
                s1.reset_cg_io(cg_b2)
                if wiops > 0:
                    (cg_b1 / "io.max").write_text(f"{BLK_DEV} wbps=358400 wiops={wiops}\n")
                    (cg_b2 / "io.max").write_text(f"{BLK_DEV} wbps=358400 wiops={wiops}\n")
                shutil.rmtree(bg_dir, ignore_errors=True)
                (bg_dir / "a1").mkdir(parents=True)
                (bg_dir / "a2").mkdir(parents=True)

                # Clean previous pgbench logs
                for old_l in glob.glob(f"{log_dir}/pg_{name}_{tr}.*"):
                    try:
                        os.unlink(old_l)
                    except OSError:
                        pass
                log_prefix = log_dir / f"pg_{name}_{tr}"

                ctl = s1.start_ctl(pol[0], pol[1], coalesce_ms=pol[2], slo_ms=pol[3], dev_cap_kibs=pol[4]) if pol else None
                s1.sh("sync")
                b0 = s1.mmc_write_bytes()
                p_a1 = p_a2 = None
                if with_bg:
                    p_a1 = s1.run_in_cg(
                        cg_b1,
                        [str(BENCH), "--mode", "openloop", "--dir", str(bg_dir / "a1"),
                         "--workload", "atomicjson", "--rate-hz", "80", "--duration", str(dur * 10)],
                    )
                    p_a2 = s1.run_in_cg(
                        cg_b2,
                        [str(BENCH), "--mode", "openloop", "--dir", str(bg_dir / "a2"),
                         "--workload", "mqttspool", "--rate-hz", "80", "--duration", str(dur * 10)],
                    )

                pg_out = s1.sh(
                    f'su - postgres -c "{pg_bin}/pgbench -p 55433 -c 4 -j 4 -T {dur} '
                    f'-l --log-prefix={log_prefix} -P {dur} pgbench_db"'
                )
                bg_ops = 0
                if with_bg:
                    p_a1.send_signal(signal.SIGTERM)
                    p_a2.send_signal(signal.SIGTERM)
                    o1, _ = p_a1.communicate(timeout=15)
                    o2, _ = p_a2.communicate(timeout=15)
                    if o1.strip():
                        bg_ops += json.loads(o1.strip().splitlines()[-1]).get("completed_ops", 0)
                    if o2.strip():
                        bg_ops += json.loads(o2.strip().splitlines()[-1]).get("completed_ops", 0)
                s1.sh("sync")
                b1 = s1.mmc_write_bytes()
                s1.stop_ctl(ctl)

                tps = lat = 0.0
                for line in pg_out.splitlines():
                    if line.startswith("tps ="):
                        tps = float(line.split("=")[1].split("(")[0].strip())
                    if line.startswith("latency average ="):
                        lat = float(line.split("=")[1].split("ms")[0].strip())

                pstats = parse_pgbench_latencies_ms(log_prefix)
                for old_l in glob.glob(f"{log_prefix}.*"):
                    try:
                        os.unlink(old_l)
                    except OSError:
                        pass

                pg_raw[name]["tps"].append(tps)
                pg_raw[name]["lat_avg_ms"].append(lat)
                pg_raw[name]["p50_ms"].append(pstats["p50_ms"])
                pg_raw[name]["p99_ms"].append(pstats["p99_ms"])
                pg_raw[name]["bg_ops_s"].append(round(bg_ops / dur, 2))
                pg_raw[name]["host_mibs"].append(round((b1 - b0) / 1048576.0 / dur, 3))
                print(
                    f"  [tr={tr}] {name:22s}: TPS={tps:6.1f}, avg={lat:5.2f}ms, "
                    f"P50={pstats['p50_ms']:5.2f}ms, P99={pstats['p99_ms']:6.2f}ms, "
                    f"bg={bg_ops/dur:5.1f}/s, host={(b1-b0)/1048576.0/dur:.2f} MiB/s"
                )
    finally:
        s1.sh(f'su - postgres -c "{pg_bin}/pg_ctl -D {pgdata} -m fast stop" || true', check=False)
        shutil.rmtree(pgdata, ignore_errors=True)
        shutil.rmtree(log_dir, ignore_errors=True)
        shutil.rmtree(bg_dir, ignore_errors=True)

    pg_out_d = {
        k: {m: s1.stats_ci(pg_raw[k][m]) for m in metrics}
        for k, _, _, _ in pg_configs
    }
    pg_out_d["welch_student_t"] = {
        "tailguard_vs_unprotected_tps": s1.welch_student_t(pg_raw["meta_ext_tailguard"]["tps"], pg_raw["linux_unprotected"]["tps"]),
        "tailguard_vs_unprotected_p99": s1.welch_student_t(pg_raw["meta_ext_tailguard"]["p99_ms"], pg_raw["linux_unprotected"]["p99_ms"]),
        "tailguard_vs_iomax_tps": s1.welch_student_t(pg_raw["meta_ext_tailguard"]["tps"], pg_raw["io_max_350k_20wiops"]["tps"]),
        "tailguard_vs_iomax_p99": s1.welch_student_t(pg_raw["meta_ext_tailguard"]["p99_ms"], pg_raw["io_max_350k_20wiops"]["p99_ms"]),
        "auto_vs_unprotected_tps": s1.welch_student_t(pg_raw["meta_ext_auto_slo12ms"]["tps"], pg_raw["linux_unprotected"]["tps"]),
    }
    res["postgresql_17_pgbench_4client"] = pg_out_d
    res["dmesg_warnings"] = s1.dmesg_warn_count()
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out_p = OUT_DIR / "v10_pg17_with_p99.json"
    out_p.write_text(json.dumps(res, indent=2) + "\n")
    print(f"  Saved {out_p}")
    return res


def main():
    ap = argparse.ArgumentParser(description="Run #36 add-on benchmarks (Fig. 3(b) + PG17 P99)")
    ap.add_argument("--part", choices=["fig3b", "pg17", "all"], default="all")
    ap.add_argument("--fig3b-dur", type=float, default=20.0)
    ap.add_argument("--pg-trials", type=int, default=3)
    ap.add_argument("--pg-dur", type=int, default=30)
    args = ap.parse_args()

    if os.geteuid() != 0:
        print("ERROR: Must run as root (sudo).", file=sys.stderr)
        sys.exit(2)
    if args.part in ("fig3b", "all"):
        run_fig3b_mount_tuning(dur_s=args.fig3b_dur)
    if args.part in ("pg17", "all"):
        run_pg17_with_p99(trials=args.pg_trials, dur=args.pg_dur)


if __name__ == "__main__":
    main()
