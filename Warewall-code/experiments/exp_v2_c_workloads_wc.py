#!/usr/bin/env python3
"""
Experiment v2-C: 7-Workload Generality (3-Trial CI, None vs Data-Only io.max vs Closed-Loop WearWall)
                 + Work-Conserving Endurance-Derived Dynamic Quota Borrowing (30s Phased Trace)

Consistent IEC binary units (KiB/s, MiB/s, GiB/day) and exact 50 TBW (50e12 B) endurance formula.
"""
import json
import math
import shutil
import statistics
import subprocess
import sys
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
GATE = ROOT / "bin" / "wearwall_gate"
WORK = ROOT / "bin" / "workloads"
SQLITE = ROOT / "bench" / "sqlite_victim.py"
RES_DIR = ROOT / "results"
TMP_DIR = RES_DIR / "_tmp_v2_c"

TBW_50_BYTES = 50e12  # Explicit 50 TBW = 50 * 10^12 B


def load_prior():
    p = RES_DIR / "exp_v2_a_attribution.json"
    if p.exists():
        c = json.loads(p.read_text())["primitive_calibration"]
        return c["alpha"], c["beta"], c["gamma"]
    return 535.9, 6734.5, 7405.3


def ci95(vals):
    if len(vals) < 2:
        return 0.0
    return 1.96 * statistics.stdev(vals) / math.sqrt(len(vals))


def main():
    shutil.rmtree(TMP_DIR, ignore_errors=True)
    TMP_DIR.mkdir(parents=True, exist_ok=True)
    alpha, beta, gamma = load_prior()

    print("[v2-C] Part C1: 7-Workload Generality (3 trials x 6s; quota = 1.0 MiB/s metadata, 512 KiB burst)...")
    # Unified 1.0 MiB/s (1048576 B/s) metadata-only quota (--include-data-budget 0 for benign data workloads like OTA,
    # OR 2.0 MiB/s unified host-visible quota! Actually using 1.0 MiB/s metadata quota lets 1 MiB OTA data pass while
    # capping metadata churn — let's test metadata quota (--include-data-budget 0) vs data_only_iomax @ 1.0 MiB/s!)
    # Wait: even cleaner and more rigorous -> unified host-visible quota = 1.5 MiB/s (1572864 B/s) with 1 MiB burst!
    # Check: AppendLog (1.1 MiB/s) < 1.5, OTA (1.5 MiB/s + 1 MiB burst) fits, SQLite@60Hz (~1.9 MiB/s -> let's use 60Hz ~1.4 MiB/s),
    # while LSM (6.7), SmallFiles (8.0), RenameHeavy (5.3), Xattr (4.0), AtomicJSON (8.1) all get capped strictly <= 1.5 MiB/s!
    Q_UNIF = 1572864  # 1.50 MiB/s (126.6 GiB/day -> ~368 days to 50 TBW!)
    B_UNIF = 1048576  # 1.00 MiB burst

    workloads = [
        ("sqlite_wal_50hz", "benign",     lambda d, m: f"{sys.executable} {SQLITE} {d} 6.0 {m} 50 WAL"),
        ("append_log",      "benign",     lambda d, m: f"{WORK} append_log {d} 6.0 {m} 8"),
        ("ota_update",      "benign",     lambda d, m: f"{WORK} ota_update {d} 6.0 {m} 3"),
        ("lsm_compaction",  "high_churn", lambda d, m: f"{WORK} lsm_compaction {d} 6.0 {m}"),
        ("atomic_json",     "high_churn", lambda d, m: f"{WORK} atomic_json {d} 6.0 {m}"),
        ("small_files",     "high_churn", lambda d, m: f"{WORK} small_files {d} 6.0 {m}"),
        ("rename_heavy",    "high_churn", lambda d, m: f"{WORK} rename_heavy {d} 6.0 {m}"),
        ("xattr_zero",      "high_churn", lambda d, m: f"{WORK} xattr_zero {d} 6.0 {m}"),
    ]

    c1_res = {}
    for name, wclass, cmd_fn in workloads:
        entry = {"class": wclass}
        for mode in ["none", "data_only_iomax", "wearwall"]:
            mib_s_l, ops_l, unacc_l = [], [], []
            for tr in range(3):
                wd = TMP_DIR / f"c1_{name}_{mode}_{tr}"
                mp = TMP_DIR / f"c1_{name}_{mode}_{tr}_m.json"
                og = TMP_DIR / f"c1_{name}_{mode}_{tr}_g.json"
                subprocess.run([
                    str(GATE), "--mode", mode,
                    "--alpha", str(alpha), "--beta", str(beta), "--gamma", str(gamma),
                    "--include-data-budget", "1",
                    "--out", str(og),
                    "--tenant", f"{name}|{Q_UNIF}|{B_UNIF}|0|{cmd_fn(wd, mp)}",
                ], check=True)
                g = json.loads(og.read_text())
                m = json.loads(mp.read_text())
                t = g["tenants"][0]
                wall = max(0.1, t["wall_s"])
                hb = g["host_visible_mmc_bytes"]
                tb = t["exact_task_write_bytes"]
                mib_s_l.append(hb / 1048576.0 / wall)
                ops_l.append(m.get("tps", m.get("ops_per_s", 0)))
                unacc_l.append(100.0 * max(0, hb - tb) / max(1, hb))
            m_mib = statistics.mean(mib_s_l)
            bps = m_mib * 1048576.0
            days_50tbw = round((TBW_50_BYTES / bps) / 86400.0, 1) if bps > 0 else 999999.0
            entry[mode] = {
                "host_mib_s_mean": round(m_mib, 3),
                "host_mib_s_ci95": round(ci95(mib_s_l), 3),
                "gib_per_day": round(m_mib * 86400.0 / 1024.0, 1),
                "est_days_50tbw": days_50tbw,
                "ops_per_s_mean": round(statistics.mean(ops_l), 2),
                "unacc_pct_mean": round(statistics.mean(unacc_l), 1),
            }
        n0 = max(1e-6, entry["none"]["host_mib_s_mean"])
        w0 = entry["wearwall"]["host_mib_s_mean"]
        entry["wear_reduction_pct"] = round(100.0 * (n0 - w0) / n0, 1)
        o0 = max(1e-6, entry["none"]["ops_per_s_mean"])
        o1 = entry["wearwall"]["ops_per_s_mean"]
        entry["ops_delta_pct"] = round(100.0 * (o1 - o0) / o0, 1)
        c1_res[name] = entry
        print(f"  {name:16s} | None={entry['none']['host_mib_s_mean']:5.2f} | io.max={entry['data_only_iomax']['host_mib_s_mean']:5.2f} | "
              f"WW={entry['wearwall']['host_mib_s_mean']:5.2f} MiB/s ({entry['wear_reduction_pct']:+5.1f}% wear, {entry['ops_delta_pct']:+5.1f}% ops, "
              f"50TBW: {entry['none']['est_days_50tbw']:.0f}d->{entry['wearwall']['est_days_50tbw']:.0f}d)")

    print("\n[v2-C] Part C2: Work-Conserving Dynamic Endurance Borrowing (30s Phased Trace)...")
    # Target total device wear = 3.0 MiB/s (3145728 B/s).
    # Static cap: SQLite gets fixed 1.5 MiB/s, Addon gets fixed 0.5 MiB/s (wastes 1.5 MiB/s when Addon is idle!)
    # Work-Conserving: Device wear pool = 3.0 MiB/s, weights 3:1 (SQLite=1572864, Addon=524288)
    #   - [0..10s] & [20..30s]: Addon idle -> SQLite dynamically borrows FULL 3.0 MiB/s!
    #   - [10..20s]: Addon active -> SQLite gets 2.25 MiB/s, Addon gets 0.75 MiB/s!
    c2_res = {}
    for label, wc_flag in [("static_cap", 0), ("work_conserving", 1)]:
        d_sq, m_sq = TMP_DIR / f"c2_{label}_sq", TMP_DIR / f"c2_{label}_sq_m.json"
        d_ph, m_ph = TMP_DIR / f"c2_{label}_ph", TMP_DIR / f"c2_{label}_ph_m.json"
        og = TMP_DIR / f"c2_{label}_g.json"
        ts_csv = RES_DIR / f"ts_wc_30s_{label}.csv"
        subprocess.run([
            str(GATE), "--mode", "wearwall",
            "--alpha", str(alpha), "--beta", str(beta), "--gamma", str(gamma),
            "--include-data-budget", "1",
            "--work-conserving", str(wc_flag),
            "--device-wear-bps", "3145728",
            "--timeseries", str(ts_csv),
            "--out", str(og),
            "--tenant", f"sqlite_core|1572864|262144|0|{sys.executable} {SQLITE} {d_sq} 30.0 {m_sq} 0 WAL",
            "--tenant", f"phased_addon|524288|65536|0|{WORK} phased_atomic {d_ph} 30.0 {m_ph}",
        ], check=True)
        g = json.loads(og.read_text())
        msq = json.loads(m_sq.read_text())
        mph = json.loads(m_ph.read_text())
        c2_res[label] = {
            "sqlite_tps": msq["tps"],
            "sqlite_ops": msq["ops"],
            "sqlite_p50_ms": msq["p50_ms"],
            "sqlite_p99_ms": msq["p99_ms"],
            "addon_ops": mph["ops"],
            "total_host_mib_s": round(g["host_visible_mmc_bytes"] / 1048576.0 / max(0.1, g["wall_s"]), 3),
        }
        print(f"  {label:16s}: SQLite TPS={msq['tps']:5.1f} (ops={msq['ops']}, p99={msq['p99_ms']:.2f}ms) | "
              f"Addon ops={mph['ops']} | Host={c2_res[label]['total_host_mib_s']:.2f} MiB/s")

    out = {"c1_8workload_generality": c1_res, "c2_work_conserving_30s": c2_res}
    of = RES_DIR / "exp_v2_c_workloads_wc.json"
    of.write_text(json.dumps(out, indent=2))
    shutil.rmtree(TMP_DIR, ignore_errors=True)
    print(f"\nSaved -> {of}")


if __name__ == "__main__":
    main()
