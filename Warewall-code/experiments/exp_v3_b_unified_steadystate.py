#!/usr/bin/env python3
"""
Experiment v3-B: Unified Warm-WAL 60-Second Steady-State + 5-Trial Interleaved CI
Eliminates the v2 cold-WAL vs warm-WAL 2.17x gap AND fixes 16 KiB folio /proc/io
overcounting via jbd2_tx-guided floor + Online Bounded RLS!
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
TMP_DIR = RES_DIR / "_tmp_v3_b"

Q_CORE = 8388608   # 8.0 MiB/s
B_CORE = 524288    # 512 KiB
Q_ADDON = 358400   # 350 KiB/s each -> 700 KiB/s combined
B_ADDON = 65536    # 64 KiB
Q_LOG = 1572864    # 1.5 MiB/s
B_LOG = 262144     # 256 KiB


def load_prior():
    p = RES_DIR / "exp_v2_a_attribution.json"
    if p.exists():
        c = json.loads(p.read_text())["primitive_calibration"]
        return c["alpha"], c["beta"], c["gamma"]
    return 2094.9, 4234.7, 5955.4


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

    # warmup=1 on SQLite WAL ensures identical warm pre-allocated WAL steady state across 10s & 60s!
    if mode == "alone":
        tenants = [f"ha_core_sqlite|{Q_CORE}|{B_CORE}|40|{sys.executable} {SQLITE} {d_core} {dur_s} {m_core} 0 WAL 1"]
        gate_mode = "none"
    else:
        tenants = [
            f"ha_core_sqlite|{Q_CORE}|{B_CORE}|40|{sys.executable} {SQLITE} {d_core} {dur_s} {m_core} 0 WAL 1",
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
            "core_final_lambda": tc["final_lambda"],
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

    print("[v3-B] Part B1: Unified Warm-WAL 60-Second Steady-State Runs...")
    ss60 = {}
    for m in modes:
        ts_path = RES_DIR / f"ts_v3_60s_{m}.csv" if m in ("none", "data_only_iomax", "wearwall_open", "wearwall") else None
        r = run_stack(f"ss60_{m}", m, 60.0, alpha, beta, gamma, ts_csv=ts_path)
        ss60[m] = r
        if m == "alone":
            print(f"  60s {m:15s} | Core TPS={r['core_tps']:5.1f} p99={r['core_p99_ms']:5.2f}ms | Host={r['total_host_mib_s']:.2f} MiB/s")
        else:
            print(f"  60s {m:15s} | Core TPS={r['core_tps']:5.1f} p99={r['core_p99_ms']:5.2f}ms | "
                  f"Addons={r['addons_combined_kib_s']:6.1f} KiB/s (ratio={r['addons_quota_ratio']:.2f}x, lam={r['atomic_final_lambda']:.2f}/{r['mqtt_final_lambda']:.2f}) | "
                  f"Log={r['sensor_logger_ops']} (paced {r['sensor_logger_paced']})")

    print("\n[v3-B] Part B2: Unified Warm-WAL 5 Interleaved Trials (10s each, Mean +/- 95% CI)...")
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
                "addons_quota_ratio_mean": round(statistics.mean(x["addons_quota_ratio"] for x in lst), 2),
                "sensor_ops_mean": round(statistics.mean(x["sensor_logger_ops"] for x in lst), 1),
                "sensor_paced_mean": round(statistics.mean(x["sensor_logger_paced"] for x in lst), 1),
            })
        ci_summary[m] = d
        print(f"  5-Trial {m:15s}: Core TPS={d['core_tps_mean']:5.1f} +/- {d['core_tps_ci95']:4.1f}, "
              f"P99={d['core_p99_mean']:5.2f} +/- {d['core_p99_ci95']:4.2f} ms" +
              (f", Addons={d['addons_kib_s_mean']:.1f} +/- {d['addons_kib_s_ci95']:.1f} KiB/s ({d['addons_quota_ratio_mean']:.2f}x)" if m != "alone" else ""))

    out = {
        "units": "Binary IEC (KiB=1024B, MiB=1048576B); Warm pre-allocated SQLite WAL",
        "quotas_bytes_per_s": {"core": Q_CORE, "addon_each": Q_ADDON, "sensor_logger": Q_LOG},
        "steady_state_60s": ss60,
        "multi_trial_5x10s_ci95": ci_summary,
        "raw_trials": raw_trials,
    }
    of = RES_DIR / "exp_v3_b_unified_steadystate.json"
    of.write_text(json.dumps(out, indent=2))
    shutil.rmtree(TMP_DIR, ignore_errors=True)
    print(f"\nSaved -> {of}")


if __name__ == "__main__":
    main()
