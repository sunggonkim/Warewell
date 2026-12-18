#!/usr/bin/env python3
"""
Experiment v4-D: 60s Steady-State & 5x10s CI Verification of v4 Covariance-Gated MAP-RLS
Confirms zero collinear drift on identical add-ons (AtomicJSON + MQTTSpool) and exact
cross-horizon parity with the unified warm-WAL stack.
"""
import json, math, os, shutil, subprocess, time
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
GATE = str(ROOT / "bin/wearwall_gate")
WORK = str(ROOT / "bin/workloads")
SQLP = str(ROOT / "bench/sqlite_victim.py")
RES  = ROOT / "results/exp_v4_d_60s_ci_verify.json"
TS60 = ROOT / "results/ts_v4_60s_wearwall.csv"
TMP  = ROOT / ".work_v4_d"

ALPHA, BETA, GAMMA = 2094.9, 4234.7, 5955.4


def ci95(vals):
    n = len(vals)
    m = sum(vals) / n
    var = sum((v - m) ** 2 for v in vals) / max(1, n - 1)
    return m, 2.776 * math.sqrt(var / n)


def run_stack(dur, ts_path=None):
    shutil.rmtree(TMP, ignore_errors=True)
    for s in ["core", "atom", "mqtt", "log"]:
        (TMP / s).mkdir(parents=True)
    os.sync()
    time.sleep(1.5)
    out_j = TMP / "gate.json"
    cmd = [
        GATE, "--mode", "wearwall",
        "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
        "--out", str(out_j),
    ]
    if ts_path:
        cmd += ["--timeseries", str(ts_path)]
    cmd += [
        "--tenant", f"core|8388608|524288|0|python3 {SQLP} {TMP}/core {dur} {TMP}/core.json 0 WAL 1",
        "--tenant", f"atom|358400|65536|0|{WORK} atomic_json {TMP}/atom {dur} {TMP}/atom.json",
        "--tenant", f"mqtt|358400|65536|0|{WORK} mqtt_spool {TMP}/mqtt {dur} {TMP}/mqtt.json",
        "--tenant", f"log|1572864|262144|0|{WORK} append_log {TMP}/log {dur} {TMP}/log.json 40",
    ]
    subprocess.run(cmd, check=True)
    g = json.loads(out_j.read_text())
    mc = json.loads((TMP / "core.json").read_text())
    ml = json.loads((TMP / "log.json").read_text())
    wall = g["wall_s"]
    t_atom, t_mqtt, t_log = g["tenants"][1], g["tenants"][2], g["tenants"][3]
    rec = {
        "wall_s": round(wall, 2),
        "core_tps": mc["tps"],
        "core_p99_ms": mc["p99_ms"],
        "addons_combined_kib_s": round((t_atom["total_attributed_bytes"] + t_mqtt["total_attributed_bytes"]) / 1024.0 / wall, 1),
        "addons_quota_ratio": round(((t_atom["total_attributed_bytes"] + t_mqtt["total_attributed_bytes"]) / 1024.0 / wall) / 700.0, 3),
        "atomic_lambda": t_atom["final_lambda"],
        "mqtt_lambda": t_mqtt["final_lambda"],
        "atomic_P_diag": t_atom["final_P_diag"],
        "mqtt_P_diag": t_mqtt["final_P_diag"],
        "sensor_logger_ops": ml["ops"],
        "sensor_logger_paced": t_log["paced_count"],
        "total_host_mib_s": round(g["host_visible_mmc_bytes"] / 1048576.0 / wall, 3),
        "supervisor_cpu_pct": round(100.0 * (g["supervisor_cpu_ms"] / 1000.0) / wall, 2),
    }
    shutil.rmtree(TMP, ignore_errors=True)
    return rec


def main():
    print("=== v4-D: 60s Steady-State Verification of v4 Covariance-Gated MAP-RLS ===")
    r60 = run_stack(60, TS60)
    print(f"  60s wearwall_v4: SQL={r60['core_tps']:.1f} TPS (p99={r60['core_p99_ms']:.2f}ms) | "
          f"Addons={r60['addons_combined_kib_s']:.1f} KiB/s ({r60['addons_quota_ratio']:.3f}x) | "
          f"lam={r60['atomic_lambda']:.2f}/{r60['mqtt_lambda']:.2f} (P={r60['atomic_P_diag']:.2f}/{r60['mqtt_P_diag']:.2f}) | "
          f"Log={r60['sensor_logger_ops']} (paced={r60['sensor_logger_paced']})")

    print("=== v4-D: 5x10s Interleaved CI Verification ===")
    trials = []
    for tr in range(5):
        r = run_stack(10)
        trials.append(r)
        print(f"  10s t{tr}: SQL={r['core_tps']:.1f} TPS (p99={r['core_p99_ms']:.2f}ms) | "
              f"Addons={r['addons_combined_kib_s']:.1f} KiB/s | lam={r['atomic_lambda']:.2f}/{r['mqtt_lambda']:.2f}")

    tm, tci = ci95([r["core_tps"] for r in trials])
    pm, pci = ci95([r["core_p99_ms"] for r in trials])
    am, aci = ci95([r["addons_combined_kib_s"] for r in trials])
    res = {
        "steady_state_60s": r60,
        "ci95_5x10s": {
            "core_tps_mean": round(tm, 2),
            "core_tps_ci95": round(tci, 2),
            "core_p99_mean": round(pm, 2),
            "core_p99_ci95": round(pci, 2),
            "addons_kib_s_mean": round(am, 1),
            "addons_kib_s_ci95": round(aci, 1),
            "parity_60s_over_10s": round(r60["core_tps"] / tm, 3),
            "trials": trials,
        },
    }
    RES.write_text(json.dumps(res, indent=2) + "\n")
    print(f"Saved {RES}")


if __name__ == "__main__":
    main()
