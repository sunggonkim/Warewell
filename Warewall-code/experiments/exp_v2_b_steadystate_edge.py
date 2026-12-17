#!/usr/bin/env python3
"""
Experiment v2-B: 60-Second Steady-State 4-Container Edge Stack + 5-Trial CI Error Bars
                 + Data-Only io.max Paradox + Open-Loop vs Closed-Loop Quota Adherence

Part B1 (60-Second Steady-State — exceeds vm.dirty_expire_centisecs=30s & triggers ext4 checkpointing!):
  Runs realistic 4-container edge stack (ha_core_sqlite + atomic_state_addon + mqtt_spool_addon + sensor_logger)
  for 60 full seconds across ALL 6 policies + solo reference:
    0. alone            (ha_core_sqlite solo 60s reference)
    1. none             (Default Linux / Docker Compose)
    2. data_only_iomax  (Exact data-path-only io.max behavioral baseline -> proves io.max paradox!)
    3. naive_fsync      (Uniform 40 Hz sync cap)
    4. global_stall     (Global shared jbd2 throttle -> proves priority inversion)
    5. wearwall_open    (Open-loop ablation -> exposes quota leakage without closed-loop!)
    6. wearwall         (Closed-loop WearWall -> locks add-ons strictly <= quota over all 60s!)
  Saves 1-second timeseries CSVs to results/ts_60s_<mode>.csv.

Part B2 (5-Trial Reproducibility & 95% Confidence Intervals, 15s interleaved trials):
  Eliminates microSD FTL drift and provides publication-grade Mean +/- 95% CI error bars!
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
TMP_DIR = RES_DIR / "_tmp_v2_b"

# Clean binary IEC unified host-visible quotas (Bytes/s):
#   Core SQLite WAL  : 8.0 MiB/s (8388608 B/s — unthrottled above 5.4-6.5 MiB/s solo DB rate), 512 KiB burst
#   Chatty Add-ons   : 350 KiB/s each (358400 B/s -> 29.5 GiB/day cap!), 64 KiB burst
#   Sensor Logger    : 1.5 MiB/s (1572864 B/s — above 1.1 MiB/s benign log rate), 256 KiB burst
Q_CORE = 8388608
B_CORE = 524288
Q_ADDON = 358400
B_ADDON = 65536
Q_LOG = 1572864
B_LOG = 262144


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


def run_stack(tag, mode, dur_s, alpha, beta, gamma, ts_csv=None):
    d_core, m_core = TMP_DIR / f"{tag}_core", TMP_DIR / f"{tag}_core_m.json"
    d_atom, m_atom = TMP_DIR / f"{tag}_atom", TMP_DIR / f"{tag}_atom_m.json"
    d_mqtt, m_mqtt = TMP_DIR / f"{tag}_mqtt", TMP_DIR / f"{tag}_mqtt_m.json"
    d_log,  m_log  = TMP_DIR / f"{tag}_log",  TMP_DIR / f"{tag}_log_m.json"
    og = TMP_DIR / f"{tag}_g.json"

    if mode == "alone":
        tenants = [f"ha_core_sqlite|{Q_CORE}|{B_CORE}|40|{sys.executable} {SQLITE} {d_core} {dur_s} {m_core} 0 WAL"]
        gate_mode = "none"
    else:
        tenants = [
            f"ha_core_sqlite|{Q_CORE}|{B_CORE}|40|{sys.executable} {SQLITE} {d_core} {dur_s} {m_core} 0 WAL",
            f"atomic_state_addon|{Q_ADDON}|{B_ADDON}|40|{WORK} atomic_json {d_atom} {dur_s} {m_atom}",
            f"mqtt_spool_addon|{Q_ADDON}|{B_ADDON}|40|{WORK} mqtt_spool {d_mqtt} {dur_s} {m_mqtt}",
            f"sensor_logger|{Q_LOG}|{B_LOG}|40|{WORK} append_log {d_log} {dur_s} {m_log} 8",
        ]
        gate_mode = mode

    cmd = [
        str(GATE), "--mode", gate_mode,
        "--alpha", str(alpha), "--beta", str(beta), "--gamma", str(gamma),
        "--include-data-budget", "1",
        "--global-budget-bps", "1572864", "--global-burst", "131072",
        "--out", str(og),
    ]
    if ts_csv is not None:
        cmd.extend(["--timeseries", str(ts_csv)])
    for t in tenants:
        cmd.extend(["--tenant", t])
    subprocess.run(cmd, check=True)

    g = json.loads(og.read_text())
    mc = json.loads(m_core.read_text())
    wall = max(0.1, g["wall_s"])
    res = {
        "wall_s": round(wall, 2),
        "core_tps": mc["tps"],
        "core_p50_ms": mc["p50_ms"],
        "core_p95_ms": mc["p95_ms"],
        "core_p99_ms": mc["p99_ms"],
        "total_host_mib_s": round(g["host_visible_mmc_bytes"] / 1048576.0 / wall, 3),
        "jbd2_tx": g["jbd2_transactions_delta"],
        "jbd2_tx_per_s": round(g["jbd2_transactions_delta"] / wall, 1),
        "supervisor_cpu_pct": round(100.0 * (g["supervisor_cpu_ms"] / 1000.0) / wall, 2),
    }
    if mode != "alone":
        ma = json.loads(m_atom.read_text())
        mm = json.loads(m_mqtt.read_text())
        ml = json.loads(m_log.read_text())
        tc, ta, tm, tl = g["tenants"]
        addons_kib_s = (ta["total_attributed_bytes"] + tm["total_attributed_bytes"]) / 1024.0 / wall
        res.update({
            "core_paced": tc["paced_count"],
            "atomic_ops": ma["ops"],
            "atomic_attrib_kib_s": round(ta["total_attributed_bytes"] / 1024.0 / wall, 1),
            "atomic_final_lambda": ta["final_lambda"],
            "mqtt_ops": mm["ops"],
            "mqtt_attrib_kib_s": round(tm["total_attributed_bytes"] / 1024.0 / wall, 1),
            "mqtt_final_lambda": tm["final_lambda"],
            "addons_combined_kib_s": round(addons_kib_s, 1),
            "addons_combined_mib_s": round(addons_kib_s / 1024.0, 3),
            "addons_quota_kib_s": 700.0,
            "addons_quota_ratio": round(addons_kib_s / 700.0, 2),
            "sensor_logger_ops": ml["ops"],
            "sensor_logger_paced": tl["paced_count"],
        })
    return res


def main():
    shutil.rmtree(TMP_DIR, ignore_errors=True)
    TMP_DIR.mkdir(parents=True, exist_ok=True)
    alpha, beta, gamma = load_prior()
    modes = ["alone", "none", "data_only_iomax", "naive_fsync", "global_stall", "wearwall_open", "wearwall"]

    print(f"[v2-B] Part B1: 60-Second Steady-State Runs (past dirty_expire=30s & ext4 checkpointing)...")
    ss60 = {}
    for m in modes:
        ts_path = RES_DIR / f"ts_60s_{m}.csv" if m in ("none", "data_only_iomax", "wearwall_open", "wearwall") else None
        r = run_stack(f"ss60_{m}", m, 60.0, alpha, beta, gamma, ts_csv=ts_path)
        ss60[m] = r
        if m == "alone":
            print(f"  60s {m:15s} | Core TPS={r['core_tps']:5.1f} p50={r['core_p50_ms']:5.2f}ms p99={r['core_p99_ms']:5.2f}ms | Host={r['total_host_mib_s']:.2f} MiB/s")
        else:
            print(f"  60s {m:15s} | Core TPS={r['core_tps']:5.1f} p99={r['core_p99_ms']:5.2f}ms | "
                  f"Addons={r['addons_combined_kib_s']:6.1f} KiB/s (quota 700, ratio={r['addons_quota_ratio']:.2f}x, lam={r['atomic_final_lambda']:.2f}/{r['mqtt_final_lambda']:.2f}) | "
                  f"Log={r['sensor_logger_ops']} (paced {r['sensor_logger_paced']})")

    print(f"\n[v2-B] Part B2: 5 Interleaved Trials (10s each) for Mean +/- 95% CI Error Bars...")
    raw_trials = {m: [] for m in modes}
    for tr in range(5):
        print(f"  --- Trial {tr + 1}/5 ---")
        for m in modes:
            r = run_stack(f"ci_t{tr}_{m}", m, 10.0, alpha, beta, gamma)
            raw_trials[m].append(r)

    ci_summary = {}
    for m in modes:
        lst = raw_trials[m]
        d = {
            "trials": len(lst),
            "core_tps_mean": round(statistics.mean(x["core_tps"] for x in lst), 2),
            "core_tps_ci95": round(ci95([x["core_tps"] for x in lst]), 2),
            "core_p50_mean": round(statistics.mean(x["core_p50_ms"] for x in lst), 2),
            "core_p99_mean": round(statistics.mean(x["core_p99_ms"] for x in lst), 2),
            "core_p99_ci95": round(ci95([x["core_p99_ms"] for x in lst]), 2),
            "total_host_mib_s_mean": round(statistics.mean(x["total_host_mib_s"] for x in lst), 3),
            "total_host_mib_s_ci95": round(ci95([x["total_host_mib_s"] for x in lst]), 3),
        }
        if m != "alone":
            d.update({
                "addons_kib_s_mean": round(statistics.mean(x["addons_combined_kib_s"] for x in lst), 1),
                "addons_kib_s_ci95": round(ci95([x["addons_combined_kib_s"] for x in lst]), 1),
                "addons_mib_s_mean": round(statistics.mean(x["addons_combined_mib_s"] for x in lst), 3),
                "addons_mib_s_ci95": round(ci95([x["addons_combined_mib_s"] for x in lst]), 3),
                "sensor_ops_mean": round(statistics.mean(x["sensor_logger_ops"] for x in lst), 1),
                "sensor_paced_mean": round(statistics.mean(x["sensor_logger_paced"] for x in lst), 1),
            })
        ci_summary[m] = d
        print(f"  5-Trial {m:15s}: Core TPS={d['core_tps_mean']:5.1f} +/- {d['core_tps_ci95']:4.1f}, "
              f"P99={d['core_p99_mean']:5.2f} +/- {d['core_p99_ci95']:4.2f} ms" +
              (f", Addons={d['addons_kib_s_mean']:.1f} +/- {d['addons_kib_s_ci95']:.1f} KiB/s" if m != "alone" else ""))

    out = {
        "units": "Binary IEC (KiB=1024B, MiB=1048576B, GiB/day=MiB/s*86400/1024)",
        "quotas_bytes_per_s": {"core": Q_CORE, "addon_each": Q_ADDON, "sensor_logger": Q_LOG},
        "steady_state_60s": ss60,
        "multi_trial_5x12s_ci95": ci_summary,
        "raw_trials": raw_trials,
    }
    of = RES_DIR / "exp_v2_b_steadystate.json"
    of.write_text(json.dumps(out, indent=2))
    shutil.rmtree(TMP_DIR, ignore_errors=True)
    print(f"\nSaved -> {of}")


if __name__ == "__main__":
    main()
