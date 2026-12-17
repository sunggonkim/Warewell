#!/usr/bin/env python3
"""
Experiment B: 7-Workload Generality & Benign Protection Evaluation

Tests 7 diverse storage workloads from the paper plan:
  Benign:
    1. sqlite_wal      (edge transactional DB, ~80 tx/s realistic rate)
    2. lsm_compaction  (RocksDB-style WAL append + 64KB SST flush + rename)
    3. append_log      (append-heavy sensor/app logger, 256B x 8 + fdatasync)
    4. ota_update      (bursty 1MB firmware replacement + fsync + atomic rename)
  Adversarial / Metadata-Storm:
    5. small_files     (small-file create + 512B + fsync + unlink churn)
    6. rename_heavy    (rapid directory rename + fsync(dir) storm)
    7. xattr_zero      (zero-data fsetxattr + fsync pure-metadata attack)

Compares each workload under Unprotected (none) vs WearWall (metadata wear budget
= 1.0 MB/s + 512 KB burst, using calibrated alpha/beta/gamma from Experiment A).
Reports: Host-Visible Block Writes, Unaccounted %, BL-WAF, Throughput/Latency impact,
and Estimated MicroSD Endurance Extension (assuming 50 TBW consumer TLC microSD).
"""
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
GATE = ROOT / "bin" / "wearwall_gate"
WORK = ROOT / "bin" / "workloads"
SQLITE = ROOT / "bench" / "sqlite_victim.py"
RES_DIR = ROOT / "results"
TMP_DIR = RES_DIR / "_tmp_exp_b"


def load_calibrated_params():
    ea = RES_DIR / "exp_a_results.json"
    if ea.exists():
        d = json.loads(ea.read_text())["calibrated_model"]
        return d["alpha_bytes_per_handle"], d["beta_bytes_per_dirty_meta"], d["gamma_bytes_per_sync"]
    return 2048.0, 4096.0, 12288.0


def run_one(name, cmd, mode, alpha, beta, gamma, budget_bps=1000000.0, burst_bytes=524288.0):
    out_g = TMP_DIR / f"{name}_{mode}_g.json"
    spec = f"{name}|{budget_bps}|{burst_bytes}|0|{cmd}"
    subprocess.run([
        str(GATE), "--mode", mode,
        "--alpha", str(alpha), "--beta", str(beta), "--gamma", str(gamma),
        "--out", str(out_g),
        "--tenant", spec,
    ], check=True)
    return json.loads(out_g.read_text())


def main():
    shutil.rmtree(TMP_DIR, ignore_errors=True)
    TMP_DIR.mkdir(parents=True, exist_ok=True)
    alpha, beta, gamma = load_calibrated_params()
    print(f"[Exp B] Using calibrated model: alpha={alpha}, beta={beta}, gamma={gamma}")

    workloads = [
        ("sqlite_wal",     "benign",      lambda d, m: f"{sys.executable} {SQLITE} {d} 5.0 {m} 80"),
        ("lsm_compaction", "benign",      lambda d, m: f"{WORK} lsm_compaction {d} 5.0 {m}"),
        ("append_log",     "benign",      lambda d, m: f"{WORK} append_log {d} 5.0 {m} 8"),
        ("ota_update",     "benign",      lambda d, m: f"{WORK} ota_update {d} 5.0 {m} 3"),
        ("small_files",    "adversarial", lambda d, m: f"{WORK} small_files {d} 5.0 {m}"),
        ("rename_heavy",   "adversarial", lambda d, m: f"{WORK} rename_heavy {d} 5.0 {m}"),
        ("xattr_zero",     "adversarial", lambda d, m: f"{WORK} xattr_zero {d} 5.0 {m}"),
    ]

    results = {}
    TBW_50_BYTES = 50e12  # 50 TBW typical 128-256GB consumer microSD

    for name, wclass, cmd_fn in workloads:
        entry = {"class": wclass}
        for mode in ["none", "wearwall"]:
            wdir = TMP_DIR / f"{name}_{mode}"
            mpath = TMP_DIR / f"{name}_{mode}_m.json"
            g = run_one(name, cmd_fn(wdir, mpath), mode, alpha, beta, gamma)
            m = json.loads(mpath.read_text())
            t = g["tenants"][0]
            host_b = g["host_visible_mmc_bytes"]
            task_b = t["exact_task_write_bytes"]
            unacc_b = max(0, host_b - task_b)
            wall = max(0.1, t["wall_s"])
            mbps = host_b / (1024 * 1024) / wall
            gb_per_day = mbps * 86400.0 / 1024.0
            days_to_50tbw = round((TBW_50_BYTES / (host_b / wall)) / 86400.0, 1) if host_b > 0 else 999999.0
            log_b = m.get("logical_bytes", 0)
            bl_waf = round(host_b / log_b, 1) if log_b > 0 else "INF"

            entry[mode] = {
                "ops": m["ops"],
                "ops_per_s": m.get("tps", m.get("ops_per_s", 0)),
                "p50_ms": m["p50_ms"],
                "p99_ms": m["p99_ms"],
                "logical_bytes": log_b,
                "exact_task_write_bytes": task_b,
                "host_visible_mmc_bytes": host_b,
                "host_visible_MB_per_s": round(mbps, 3),
                "projected_GB_per_day": round(gb_per_day, 1),
                "est_days_to_50TBW": days_to_50tbw,
                "unacc_jbd2_pct": round(100.0 * unacc_b / max(1, host_b), 1),
                "bl_waf_vs_logical": bl_waf,
                "jbd2_tx": g["jbd2_transactions_delta"],
                "paced_count": t["paced_count"],
                "paced_sleep_ms": t["paced_sleep_ms"],
            }

        b0 = max(1, entry["none"]["host_visible_mmc_bytes"])
        b1 = entry["wearwall"]["host_visible_mmc_bytes"]
        entry["host_write_reduction_pct"] = round(100.0 * (b0 - b1) / b0, 1)
        o0 = max(1e-6, entry["none"]["ops_per_s"])
        o1 = entry["wearwall"]["ops_per_s"]
        entry["throughput_delta_pct"] = round(100.0 * (o1 - o0) / o0, 1)
        results[name] = entry

        print(f"  {name:15s} ({wclass:11s}) | "
              f"None: {entry['none']['host_visible_MB_per_s']:5.2f} MB/s (unacc {entry['none']['unacc_jbd2_pct']:5.1f}%, {entry['none']['ops_per_s']:6.1f} ops/s) | "
              f"WW: {entry['wearwall']['host_visible_MB_per_s']:5.2f} MB/s ({entry['host_write_reduction_pct']:+5.1f}% wear, {entry['throughput_delta_pct']:+5.1f}% ops)")

    out = {
        "calibrated_model": {"alpha": alpha, "beta": beta, "gamma": gamma},
        "wearwall_policy": {"metadata_budget_bps": 1000000.0, "burst_bytes": 524288.0},
        "workloads": results,
    }
    out_file = RES_DIR / "exp_b_results.json"
    out_file.write_text(json.dumps(out, indent=2))
    shutil.rmtree(TMP_DIR, ignore_errors=True)
    print(f"\nSaved -> {out_file}")


if __name__ == "__main__":
    main()
