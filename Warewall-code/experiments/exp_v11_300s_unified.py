#!/usr/bin/env python3
"""
Experiment v11-A: Full 300-Second (5-Minute) Continuous Run on Final v10/v11 Unified Binary.
Eliminates any v6 vs. v10 binary version drift in Section 4.2 and Fig 5(b).
"""
import json, os, shutil, subprocess, time
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
GATE = str(ROOT / "bin/wearwall_gate")
WORK = str(ROOT / "bin/workloads")
SQLP = str(ROOT / "bench/sqlite_victim.py")
RES  = ROOT / "results/exp_v11_300s_unified.json"
TS_WW = ROOT / "results/ts_v11_300s_wearwall.csv"
TS_NO = ROOT / "results/ts_v11_300s_none.csv"
TMP  = ROOT / ".work_v11_300s"

ALPHA, BETA, GAMMA = 2094.9, 4234.7, 5955.4
SOLO_ATOM_BOP = 82201.3
SOLO_MQTT_BOP = 83198.6


def main():
    dur = 300
    out = {}
    for mode in ["none", "wearwall"]:
        wd = TMP / f"dur300_{mode}"
        shutil.rmtree(wd, ignore_errors=True)
        for s in ["core", "atom", "mqtt", "log"]:
            (wd / s).mkdir(parents=True)
        out_j = wd / "gate.json"
        os.sync()
        time.sleep(2.0)
        ts_path = TS_WW if mode == "wearwall" else TS_NO
        cmd = [
            GATE, "--mode", mode,
            "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
            "--out", str(out_j),
            "--timeseries", str(ts_path),
            "--tenant", f"core_sqlite|8388608|524288|0|python3 {SQLP} {wd}/core {dur} {wd}/core.json 0 WAL 1",
            "--tenant", f"atomic_json|358400|65536|0|{WORK} atomic_json {wd}/atom {dur} {wd}/atom.json",
            "--tenant", f"mqtt_spool|358400|65536|0|{WORK} mqtt_spool {wd}/mqtt {dur} {wd}/mqtt.json",
            "--tenant", f"sensor_log|1572864|262144|0|{WORK} append_log {wd}/log {dur} {wd}/log.json 40",
        ]
        subprocess.run(cmd, check=True)
        g = json.loads(out_j.read_text())
        ms = json.loads((wd / "core.json").read_text())
        ma = json.loads((wd / "atom.json").read_text())
        mm = json.loads((wd / "mqtt.json").read_text())
        ml = json.loads((wd / "log.json").read_text())
        ws = g["wall_s"]
        ta, tm, tl = g["tenants"][1], g["tenants"][2], g["tenants"][3]
        indep_a = ma["ops"] * SOLO_ATOM_BOP / 1024.0 / ws
        indep_m = mm["ops"] * SOLO_MQTT_BOP / 1024.0 / ws
        led_a = ta["total_attributed_bytes"] / 1024.0 / ws
        led_m = tm["total_attributed_bytes"] / 1024.0 / ws
        host_gib = g["host_visible_mmc_bytes"] / (1024.0 ** 3)
        host_mib_s = g["host_visible_mmc_bytes"] / 1048576.0 / ws
        drain_kib = g["post_sync_drain_bytes"] / 1024.0
        drain_pct = 100.0 * g["post_sync_drain_bytes"] / max(1, g["host_visible_mmc_bytes"] + g["post_sync_drain_bytes"])
        rhs_a = ta["burst_bytes"] + ta["total_refilled_bytes"] - ta["terminal_tokens_bytes"] + ta["clipped_debt_bytes"]
        rhs_m = tm["burst_bytes"] + tm["total_refilled_bytes"] - tm["terminal_tokens_bytes"] + tm["clipped_debt_bytes"]
        out[mode] = {
            "wall_s": round(ws, 2),
            "core_tps": ms["tps"],
            "core_ops": ms["ops"],
            "core_p50_ms": ms["p50_ms"],
            "core_p99_ms": ms["p99_ms"],
            "atomic_ops": ma["ops"],
            "atomic_p50_ms": ma["p50_ms"],
            "atomic_p99_ms": ma["p99_ms"],
            "mqtt_ops": mm["ops"],
            "mqtt_p50_ms": mm["p50_ms"],
            "mqtt_p99_ms": mm["p99_ms"],
            "logger_ops": ml["ops"],
            "logger_paced": tl["paced_count"],
            "indep_atom_kib_s": round(indep_a, 1),
            "indep_mqtt_kib_s": round(indep_m, 1),
            "indep_addons_kib_s": round(indep_a + indep_m, 1),
            "ledger_atom_kib_s": round(led_a, 1),
            "ledger_mqtt_kib_s": round(led_m, 1),
            "ledger_addons_kib_s": round(led_a + led_m, 1),
            "host_gib": round(host_gib, 3),
            "host_mib_s": round(host_mib_s, 3),
            "peak_1s_host_mib_s": g["peak_1s_host_mib_s"],
            "post_sync_drain_kib": round(drain_kib, 1),
            "post_sync_drain_pct": round(drain_pct, 3),
            "forced_releases_total": ta["forced_release_count"] + tm["forced_release_count"],
            "clipped_debt_kib": round((ta["clipped_debt_bytes"] + tm["clipped_debt_bytes"]) / 1024.0, 1),
            "ledger_identity_atom_kib": {"lhs_attrib": round(ta["total_attributed_bytes"]/1024.0, 1), "rhs_recurrence": round(rhs_a/1024.0, 1)},
            "ledger_identity_mqtt_kib": {"lhs_attrib": round(tm["total_attributed_bytes"]/1024.0, 1), "rhs_recurrence": round(rhs_m/1024.0, 1)},
            "supervisor_cpu_pct": round(100.0 * (g["supervisor_cpu_ms"] / 1000.0) / ws, 2),
            "supervisor_rss_mib": round(g["supervisor_maxrss_kb"] / 1024.0, 2),
            "tx_per_gib": round(ms["ops"] / max(1e-6, host_gib), 1),
        }
        r = out[mode]
        print(f"  300s {mode:10s}: SQL={r['core_tps']:5.1f} TPS (p99={r['core_p99_ms']:5.2f}ms) | "
              f"INDEP Atom={r['indep_atom_kib_s']:6.1f} MQTT={r['indep_mqtt_kib_s']:6.1f} (sum={r['indep_addons_kib_s']:6.1f}) | "
              f"LEDGER={r['ledger_addons_kib_s']:6.1f} | host={r['host_gib']:.3f} GiB | drain={r['post_sync_drain_pct']:.3f}% | "
              f"forced={r['forced_releases_total']} | CPU={r['supervisor_cpu_pct']}% RSS={r['supervisor_rss_mib']}MiB", flush=True)
    shutil.rmtree(TMP, ignore_errors=True)
    RES.write_text(json.dumps(out, indent=2))
    print(f"SAVED {RES}", flush=True)


if __name__ == "__main__":
    main()
