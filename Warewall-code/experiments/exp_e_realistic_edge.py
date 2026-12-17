#!/usr/bin/env python3
"""
Experiment E: Realistic Non-Adversarial Multi-Container Edge Stack
(Home Assistant Add-ons / k3s / balenaOS / Tesla-MCU1 Failure Patterns)

Zero synthetic xattr attacks! 100% realistic crash-consistent software patterns
that CANNOT simply be moved to log2ram or read-only rootfs:

  E1. Real-App Shared-Journal Accounting Leak Audit (isolated 5s runs):
      - atomic_json   : POSIX crash-safe JSON state saver (HA .storage / atomicwrites)
      - mqtt_spool    : IoT store-and-forward persistent message spool
      - crashloop_log : Buggy container retry/error loop with fsync (Tesla MCU1)
      - sqlite_delete : Default SQLite DELETE journal mode (legacy embedded add-ons)
      - sqlite_wal    : SQLite WAL mode (modern core DB)

  E2. Full 4-Container Realistic Edge Stack (6s concurrent runs):
      - ha_core_sqlite     (critical core DB: SQLite WAL)
      - atomic_state_addon (chatty 3rd-party add-on doing POSIX atomic JSON saves)
      - mqtt_spool_addon   (chatty IoT spool queue creating/fsyncing/unlinking messages)
      - sensor_logger      (normal background logger — must remain 100% unaffected!)
      Compares: none vs naive_fsync vs global_stall vs wearwall.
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
TMP_DIR = RES_DIR / "_tmp_exp_e"


def load_calibrated_params():
    ea = RES_DIR / "exp_a_results.json"
    if ea.exists():
        d = json.loads(ea.read_text())["calibrated_model"]
        return d["alpha_bytes_per_handle"], d["beta_bytes_per_dirty_meta"], d["gamma_bytes_per_sync"]
    return 535.9, 6734.5, 7405.3


def run_gate(tag, mode, tenants, alpha, beta, gamma, global_bps=1500000.0):
    out_g = TMP_DIR / f"{tag}_{mode}_g.json"
    cmd = [
        str(GATE), "--mode", mode,
        "--alpha", str(alpha), "--beta", str(beta), "--gamma", str(gamma),
        "--global-budget-bps", str(global_bps),
        "--global-burst", "131072",
        "--out", str(out_g),
    ]
    for t in tenants:
        cmd.extend(["--tenant", t])
    subprocess.run(cmd, check=True)
    return json.loads(out_g.read_text())


def main():
    shutil.rmtree(TMP_DIR, ignore_errors=True)
    TMP_DIR.mkdir(parents=True, exist_ok=True)
    alpha, beta, gamma = load_calibrated_params()
    TBW_50_BYTES = 50e12

    print("[Exp E] E1: Real-World Non-Adversarial App Accounting Leak Audit (5s each)...")
    e1_apps = [
        ("atomic_json",   lambda d, m: f"{WORK} atomic_json {d} 5.0 {m}"),
        ("mqtt_spool",    lambda d, m: f"{WORK} mqtt_spool {d} 5.0 {m}"),
        ("crashloop_log", lambda d, m: f"{WORK} crashloop_log {d} 5.0 {m}"),
        ("sqlite_delete", lambda d, m: f"{sys.executable} {SQLITE} {d} 5.0 {m} 0 DELETE"),
        ("sqlite_wal",    lambda d, m: f"{sys.executable} {SQLITE} {d} 5.0 {m} 0 WAL"),
    ]
    e1_res = {}
    for name, cmd_fn in e1_apps:
        wdir = TMP_DIR / f"e1_{name}"
        mp = TMP_DIR / f"e1_{name}_m.json"
        g = run_gate(f"e1_{name}", "none", [f"{name}|100000000|10000000|0|{cmd_fn(wdir, mp)}"], alpha, beta, gamma)
        m = json.loads(mp.read_text())
        t = g["tenants"][0]
        wall = max(0.1, t["wall_s"])
        host_b = g["host_visible_mmc_bytes"]
        task_b = t["exact_task_write_bytes"]
        unacc_b = max(0, host_b - task_b)
        log_b = m["logical_bytes"]
        host_mbps = host_b / (1024 * 1024) / wall
        task_mbps = task_b / (1024 * 1024) / wall
        log_kbps = log_b / 1024.0 / wall
        gb_day = host_mbps * 86400.0 / 1024.0
        days_50tbw = round((TBW_50_BYTES / (host_b / wall)) / 86400.0, 1) if host_b > 0 else 999999.0

        e1_res[name] = {
            "ops": m["ops"],
            "ops_per_s": m.get("tps", m.get("ops_per_s", 0)),
            "logical_KB_per_s": round(log_kbps, 2),
            "task_write_MB_per_s": round(task_mbps, 3),
            "host_visible_MB_per_s": round(host_mbps, 3),
            "unacc_jbd2_MB_per_s": round(unacc_b / (1024 * 1024) / wall, 3),
            "unacc_jbd2_pct": round(100.0 * unacc_b / max(1, host_b), 1),
            "bl_waf_vs_logical": round(host_b / max(1, log_b), 1),
            "projected_GB_per_day": round(gb_day, 1),
            "est_days_to_50TBW": days_50tbw,
            "jbd2_tx": g["jbd2_transactions_delta"],
        }
        print(f"  {name:14s} | logical={log_kbps:6.1f} KB/s | task/cgroup={task_mbps:4.2f} MB/s | "
              f"ACTUAL host={host_mbps:4.2f} MB/s ({gb_day:5.0f} GB/d) | "
              f"LEAKED={e1_res[name]['unacc_jbd2_pct']:5.1f}% | BL-WAF={e1_res[name]['bl_waf_vs_logical']:6.1f}x")

    print("\n[Exp E] E2: Realistic 4-Container Edge Node (HA Core SQLite + Atomic State Addon + MQTT Spool + Sensor Logger)...")
    # Reference: HA Core SQLite alone
    vdir_a = TMP_DIR / "e2_alone"
    vm_a = TMP_DIR / "e2_alone_m.json"
    g_alone = run_gate("e2_alone", "none", [f"ha_core|3000000|524288|40|{sys.executable} {SQLITE} {vdir_a} 6.0 {vm_a} 0 WAL"], alpha, beta, gamma)
    m_alone = json.loads(vm_a.read_text())
    e2_alone = {
        "core_tps": m_alone["tps"],
        "core_p50_ms": m_alone["p50_ms"],
        "core_p99_ms": m_alone["p99_ms"],
        "host_visible_MB_per_s": round(g_alone["host_visible_mmc_bytes"] / (1024 * 1024) / g_alone["wall_s"], 3),
    }
    print(f"  ALONE ha_core_sqlite: TPS={e2_alone['core_tps']:.1f} p50={e2_alone['core_p50_ms']:.2f}ms p99={e2_alone['core_p99_ms']:.2f}ms")

    e2_modes = {}
    for mode in ["none", "naive_fsync", "global_stall", "wearwall"]:
        d_core, m_core = TMP_DIR / f"e2_{mode}_core", TMP_DIR / f"e2_{mode}_core_m.json"
        d_atom, m_atom = TMP_DIR / f"e2_{mode}_atom", TMP_DIR / f"e2_{mode}_atom_m.json"
        d_mqtt, m_mqtt = TMP_DIR / f"e2_{mode}_mqtt", TMP_DIR / f"e2_{mode}_mqtt_m.json"
        d_log,  m_log  = TMP_DIR / f"e2_{mode}_log",  TMP_DIR / f"e2_{mode}_log_m.json"

        # Realistic edge tier budgets:
        #  - Core DB (ha_core_sqlite)    : 3.0 MB/s metadata budget, 512 KB burst
        #  - 3rd-party Add-ons (atomic/mqtt): 0.35 MB/s each (~30 GB/day flash cap!), 64 KB burst
        #  - Normal background sensor_logger: 0.60 MB/s, 256 KB burst (stays cleanly under budget!)
        tenants = [
            f"ha_core_sqlite|3000000|524288|40|{sys.executable} {SQLITE} {d_core} 6.0 {m_core} 0 WAL",
            f"atomic_state_addon|350000|65536|40|{WORK} atomic_json {d_atom} 6.0 {m_atom}",
            f"mqtt_spool_addon|350000|65536|40|{WORK} mqtt_spool {d_mqtt} 6.0 {m_mqtt}",
            f"sensor_logger|600000|262144|40|{WORK} append_log {d_log} 6.0 {m_log} 8",
        ]
        g = run_gate("e2", mode, tenants, alpha, beta, gamma, global_bps=1500000.0)
        mc = json.loads(m_core.read_text())
        ma = json.loads(m_atom.read_text())
        mm = json.loads(m_mqtt.read_text())
        ml = json.loads(m_log.read_text())
        tc, ta, tm, tl = g["tenants"]

        host_mbps = g["host_visible_mmc_bytes"] / (1024 * 1024) / max(0.1, g["wall_s"])
        addons_attrib_mbps = (ta["total_attributed_bytes"] + tm["total_attributed_bytes"]) / (1024 * 1024) / max(0.1, g["wall_s"])

        e2_modes[mode] = {
            "core_tps": mc["tps"],
            "core_tps_vs_alone_pct": round(100.0 * mc["tps"] / max(1.0, e2_alone["core_tps"]), 1),
            "core_p50_ms": mc["p50_ms"],
            "core_p99_ms": mc["p99_ms"],
            "core_paced_count": tc["paced_count"],
            "sensor_logger_ops": ml["ops"],
            "sensor_logger_p99_ms": ml["p99_ms"],
            "sensor_logger_paced_count": tl["paced_count"],
            "atomic_addon_ops": ma["ops"],
            "mqtt_spool_ops": mm["ops"],
            "addons_combined_attrib_MB_per_s": round(addons_attrib_mbps, 3),
            "total_host_visible_MB_per_s": round(host_mbps, 3),
            "projected_total_GB_per_day": round(host_mbps * 86400.0 / 1024.0, 1),
            "jbd2_tx": g["jbd2_transactions_delta"],
        }
        print(f"  {mode:13s} | Core SQLite TPS={mc['tps']:5.1f} ({e2_modes[mode]['core_tps_vs_alone_pct']:5.1f}%) "
              f"p50={mc['p50_ms']:5.2f}ms p99={mc['p99_ms']:5.2f}ms | "
              f"SensorLog ops={ml['ops']:3d} (paced {tl['paced_count']}) | "
              f"Addons wear={addons_attrib_mbps:4.2f} MB/s | Host={host_mbps:4.2f} MB/s jbd2_tx={g['jbd2_transactions_delta']}")

    out = {
        "e1_realistic_app_leak_audit": e1_res,
        "e2_4container_edge_stack": {
            "baseline_core_alone": e2_alone,
            "policies": e2_modes,
        },
    }
    out_file = RES_DIR / "exp_e_results.json"
    out_file.write_text(json.dumps(out, indent=2))
    shutil.rmtree(TMP_DIR, ignore_errors=True)
    print(f"\nSaved -> {out_file}")


if __name__ == "__main__":
    main()
