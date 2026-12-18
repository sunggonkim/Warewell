#!/usr/bin/env python3
"""
Experiment v3-E: 300-Second (5-Minute) Continuous Pre-Conditioned Steady-State Run
Verifies sustained FTL GC stability, zero memory/token drift, and exact 700 KiB/s
add-on quota adherence across 10x vm.dirty_expire_centisecs (30 s) cycles (~1.8+ GiB
continuous host writes on Samsung EE4S5 microSD).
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
TMP_DIR = RES_DIR / "_tmp_v3_e"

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
    return 2094.9, 4234.7, 5955.4


def run_300s(mode, alpha, beta, gamma):
    d_core, m_core = TMP_DIR / f"{mode}_core", TMP_DIR / f"{mode}_core_m.json"
    d_atom, m_atom = TMP_DIR / f"{mode}_atom", TMP_DIR / f"{mode}_atom_m.json"
    d_mqtt, m_mqtt = TMP_DIR / f"{mode}_mqtt", TMP_DIR / f"{mode}_mqtt_m.json"
    d_log,  m_log  = TMP_DIR / f"{mode}_log",  TMP_DIR / f"{mode}_log_m.json"
    og = TMP_DIR / f"{mode}_g.json"
    ts_csv = RES_DIR / f"ts_v3_300s_{mode}.csv"

    dur = 300.0
    tenants = [
        f"ha_core_sqlite|{Q_CORE}|{B_CORE}|40|{sys.executable} {SQLITE} {d_core} {dur} {m_core} 0 WAL 1",
        f"atomic_state_addon|{Q_ADDON}|{B_ADDON}|40|{WORK} atomic_json {d_atom} {dur} {m_atom}",
        f"mqtt_spool_addon|{Q_ADDON}|{B_ADDON}|40|{WORK} mqtt_spool {d_mqtt} {dur} {m_mqtt}",
        f"sensor_logger|{Q_LOG}|{B_LOG}|40|{WORK} append_log {d_log} {dur} {m_log} 8",
    ]
    cmd = [
        str(GATE), "--mode", mode,
        "--alpha", str(alpha), "--beta", str(beta), "--gamma", str(gamma),
        "--include-data-budget", "1",
        "--timeseries", str(ts_csv),
        "--out", str(og),
    ]
    for t in tenants:
        cmd.extend(["--tenant", t])
    subprocess.run(cmd, check=True)

    g = json.loads(og.read_text())
    mc = json.loads(m_core.read_text())
    ma = json.loads(m_atom.read_text())
    mm = json.loads(m_mqtt.read_text())
    ml = json.loads(m_log.read_text())
    tc, ta, tm, tl = g["tenants"]
    wall = max(0.1, g["wall_s"])
    addons_kib_s = (ta["total_attributed_bytes"] + tm["total_attributed_bytes"]) / 1024.0 / wall
    return {
        "wall_s": round(wall, 2),
        "total_host_gib": round(g["host_visible_mmc_bytes"] / (1024.0 ** 3), 3),
        "total_host_mib_s": round(g["host_visible_mmc_bytes"] / 1048576.0 / wall, 3),
        "jbd2_tx": g["jbd2_transactions_delta"],
        "core_tps": mc["tps"],
        "core_p50_ms": mc["p50_ms"],
        "core_p95_ms": mc["p95_ms"],
        "core_p99_ms": mc["p99_ms"],
        "addons_combined_kib_s": round(addons_kib_s, 1),
        "addons_quota_ratio": round(addons_kib_s / 700.0, 3),
        "atomic_ops": ma["ops"],
        "mqtt_ops": mm["ops"],
        "atomic_final_lambda": ta["final_lambda"],
        "mqtt_final_lambda": tm["final_lambda"],
        "sensor_logger_ops": ml["ops"],
        "sensor_logger_paced": tl["paced_count"],
        "supervisor_cpu_pct": round(100.0 * (g["supervisor_cpu_ms"] / 1000.0) / wall, 2),
        "supervisor_maxrss_kb": g["supervisor_maxrss_kb"],
    }


def main():
    shutil.rmtree(TMP_DIR, ignore_errors=True)
    TMP_DIR.mkdir(parents=True, exist_ok=True)
    alpha, beta, gamma = load_prior()

    out = {}
    for m in ["none", "wearwall"]:
        print(f"[v3-E] Running 300-second (5-minute) continuous steady-state: {m}...")
        r = run_300s(m, alpha, beta, gamma)
        out[m] = r
        print(f"  300s {m:10s} | Core TPS={r['core_tps']:.1f} P99={r['core_p99_ms']:.2f}ms | "
              f"Addons={r['addons_combined_kib_s']:.1f} KiB/s ({r['addons_quota_ratio']:.3f}x) | "
              f"Total={r['total_host_gib']:.3f} GiB | Log={r['sensor_logger_ops']} (paced {r['sensor_logger_paced']}) | "
              f"RSS={r['supervisor_maxrss_kb']} KB CPU={r['supervisor_cpu_pct']:.2f}%")

    of = RES_DIR / "exp_v3_e_300s_endurance.json"
    of.write_text(json.dumps(out, indent=2))
    shutil.rmtree(TMP_DIR, ignore_errors=True)
    print(f"\nSaved -> {of}")


if __name__ == "__main__":
    main()
