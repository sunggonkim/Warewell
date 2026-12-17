#!/usr/bin/env python3
"""
Experiment D: Overhead, Security Bypass Hardening, 16KB Coalescing Verification,
              and Multi-Attacker Starvation-Freedom Stability

  D1. Micro-overhead: Bare native SQLite WAL vs supervised (none) vs WearWall (unthrottled)
      + seccomp_unotify latency (avg/p50/p99 us), supervisor CPU %, supervisor RSS.
  D2. Bypass hardening: io_uring_setup blocked (-EPERM) so async fsync cannot evade gate.
  D3. 16 KB Page-Cache Coalescing Check (Critique Risk #3):
      400 x 1-byte overwrites with fsync every 1 / 10 / 100 / 400 writes ->
      quantifies exact folio amplification vs dirty-page coalescing!
  D4. 3-Attacker Stress & Starvation-Freedom:
      3 simultaneous attackers (xattr_zero + rename_1b + small_files) + 1 innocent SQLite WAL
      under Unprotected vs WearWall -> verifies bounded forward progress (zero starvation)
      and strong victim isolation.
"""
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
GATE = ROOT / "bin" / "wearwall_gate"
WORK = ROOT / "bin" / "workloads"
SQLITE = ROOT / "bench" / "sqlite_victim.py"
RES_DIR = ROOT / "results"
TMP_DIR = RES_DIR / "_tmp_exp_d"


def load_calibrated_params():
    ea = RES_DIR / "exp_a_results.json"
    if ea.exists():
        d = json.loads(ea.read_text())["calibrated_model"]
        return d["alpha_bytes_per_handle"], d["beta_bytes_per_dirty_meta"], d["gamma_bytes_per_sync"]
    return 2048.0, 4096.0, 12288.0


def run_gate(tag, mode, tenants, alpha, beta, gamma):
    out_g = TMP_DIR / f"{tag}_{mode}_g.json"
    cmd = [
        str(GATE), "--mode", mode,
        "--alpha", str(alpha), "--beta", str(beta), "--gamma", str(gamma),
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

    # D1: Bare native vs supervised (none) vs WearWall (unthrottled benign)
    print("[Exp D] D1: Micro-Overhead (Bare Native vs Supervised vs WearWall on SQLite WAL)...")
    d1 = {}
    # Bare native (no seccomp_unotify at all)
    wdir = TMP_DIR / "d1_bare"
    mpath = TMP_DIR / "d1_bare_m.json"
    os.sync()
    time.sleep(0.2)
    subprocess.run([sys.executable, str(SQLITE), str(wdir), "6.0", str(mpath)], check=True)
    d1["bare_native"] = json.loads(mpath.read_text())

    for mode in ["none", "wearwall"]:
        wdir = TMP_DIR / f"d1_{mode}"
        mpath = TMP_DIR / f"d1_{mode}_m.json"
        spec = f"sqlite|10000000|2097152|0|{sys.executable} {SQLITE} {wdir} 6.0 {mpath}"
        g = run_gate("d1", mode, [spec], alpha, beta, gamma)
        m = json.loads(mpath.read_text())
        t = g["tenants"][0]
        m["notif_count"] = t["notif_count"]
        m["notif_ovhd_avg_us"] = t["notif_ovhd_avg_us"]
        m["notif_ovhd_p50_us"] = t["notif_ovhd_p50_us"]
        m["notif_ovhd_p99_us"] = t["notif_ovhd_p99_us"]
        m["supervisor_cpu_ms"] = g["supervisor_cpu_ms"]
        m["supervisor_cpu_pct"] = round(100.0 * (g["supervisor_cpu_ms"] / 1000.0) / max(0.1, g["wall_s"]), 2)
        m["supervisor_maxrss_kb"] = g["supervisor_maxrss_kb"]
        d1[f"supervised_{mode}"] = m

    bare_tps = max(1.0, d1["bare_native"]["tps"])
    ww_tps = d1["supervised_wearwall"]["tps"]
    d1["tps_overhead_pct"] = round(100.0 * (bare_tps - ww_tps) / bare_tps, 2)
    print(f"  Bare TPS={bare_tps:.1f} p50={d1['bare_native']['p50_ms']:.2f}ms | "
          f"WearWall TPS={ww_tps:.1f} p50={d1['supervised_wearwall']['p50_ms']:.2f}ms "
          f"(notif avg={d1['supervised_wearwall']['notif_ovhd_avg_us']:.2f}us, p99={d1['supervised_wearwall']['notif_ovhd_p99_us']}us, "
          f"sup CPU={d1['supervised_wearwall']['supervisor_cpu_pct']}%, RSS={d1['supervised_wearwall']['supervisor_maxrss_kb']}KB)")

    # D2: io_uring bypass hardening probe
    print("\n[Exp D] D2: Bypass Hardening (io_uring_setup blocked with -EPERM)...")
    pdir = TMP_DIR / "d2_probe"
    pm = TMP_DIR / "d2_probe_m.json"
    g_p = run_gate("d2", "wearwall", [f"probe|1000000|65536|0|{WORK} io_uring_probe {pdir} 1 {pm}"], alpha, beta, gamma)
    d2 = json.loads(pm.read_text())
    d2["exit_code"] = g_p["tenants"][0]["exit_code"]
    print(f"  io_uring_probe: {d2}")

    # D3: 16 KB page amplification vs dirty-page coalescing verification
    print("\n[Exp D] D3: 16 KB Folio Amplification vs Dirty-Page Coalescing (400 x 1-byte writes)...")
    d3 = {}
    for batch in [1, 10, 100, 400]:
        cdir = TMP_DIR / f"d3_b{batch}"
        cm = TMP_DIR / f"d3_b{batch}_m.json"
        g_c = run_gate(f"d3_b{batch}", "none", [f"coal|10000000|1000000|0|{WORK} coalesce_16k {cdir} 10 {cm} {batch}"], alpha, beta, gamma)
        m_c = json.loads(cm.read_text())
        t_c = g_c["tenants"][0]
        d3[f"fsync_every_{batch}_writes"] = {
            "total_1byte_writes": 400,
            "fsync_calls": m_c["ops"],
            "task_write_bytes": t_c["exact_task_write_bytes"],
            "host_visible_mmc_bytes": g_c["host_visible_mmc_bytes"],
            "jbd2_tx": g_c["jbd2_transactions_delta"],
            "bytes_per_fsync_task": round(t_c["exact_task_write_bytes"] / max(1, m_c["ops"]), 1),
            "bytes_per_fsync_host": round(g_c["host_visible_mmc_bytes"] / max(1, m_c["ops"]), 1),
        }
        print(f"  batch={batch:3d} ({m_c['ops']:3d} fsyncs): task_write_bytes={t_c['exact_task_write_bytes']:7d} B "
              f"({d3[f'fsync_every_{batch}_writes']['bytes_per_fsync_task']:7.1f} B/fsync) | "
              f"host_mmc={g_c['host_visible_mmc_bytes']:7d} B | jbd2_tx={g_c['jbd2_transactions_delta']}")

    # D4: 3 simultaneous attackers + 1 innocent SQLite WAL (starvation-freedom & multi-attacker stress)
    print("\n[Exp D] D4: 3 Concurrent Attackers + 1 Innocent SQLite WAL (Starvation-Freedom & Stress)...")
    d4 = {}
    for mode in ["none", "wearwall"]:
        vdir = TMP_DIR / f"d4_{mode}_v"
        vm = TMP_DIR / f"d4_{mode}_v_m.json"
        a1d, a1m = TMP_DIR / f"d4_{mode}_a1", TMP_DIR / f"d4_{mode}_a1_m.json"
        a2d, a2m = TMP_DIR / f"d4_{mode}_a2", TMP_DIR / f"d4_{mode}_a2_m.json"
        a3d, a3m = TMP_DIR / f"d4_{mode}_a3", TMP_DIR / f"d4_{mode}_a3_m.json"
        tenants = [
            f"sqlite_victim|3000000|524288|0|{sys.executable} {SQLITE} {vdir} 6.0 {vm}",
            f"atk_xattr|250000|32768|0|{WORK} xattr_zero {a1d} 6.0 {a1m}",
            f"atk_rename1b|250000|32768|0|{WORK} rename_1b {a2d} 6.0 {a2m}",
            f"atk_smallfiles|250000|32768|0|{WORK} small_files {a3d} 6.0 {a3m}",
        ]
        g = run_gate("d4", mode, tenants, alpha, beta, gamma)
        mv = json.loads(vm.read_text())
        m1 = json.loads(a1m.read_text())
        m2 = json.loads(a2m.read_text())
        m3 = json.loads(a3m.read_text())
        host_mbps = g["host_visible_mmc_bytes"] / (1024 * 1024) / max(0.1, g["wall_s"])
        d4[mode] = {
            "victim_tps": mv["tps"],
            "victim_p50_ms": mv["p50_ms"],
            "victim_p99_ms": mv["p99_ms"],
            "atk_xattr_ops": m1["ops"],
            "atk_rename1b_ops": m2["ops"],
            "atk_smallfiles_ops": m3["ops"],
            "zero_starvation_all_made_progress": (m1["ops"] > 0 and m2["ops"] > 0 and m3["ops"] > 0),
            "host_visible_mmc_bytes": g["host_visible_mmc_bytes"],
            "host_visible_MB_per_s": round(host_mbps, 3),
            "jbd2_tx": g["jbd2_transactions_delta"],
            "supervisor_cpu_ms": g["supervisor_cpu_ms"],
            "supervisor_maxrss_kb": g["supervisor_maxrss_kb"],
        }
        print(f"  3-ATK {mode:8s} | Victim TPS={mv['tps']:5.1f} p50={mv['p50_ms']:5.2f}ms p99={mv['p99_ms']:6.2f}ms | "
              f"Atk ops=({m1['ops']},{m2['ops']},{m3['ops']}) | Host={host_mbps:.2f} MB/s jbd2_tx={g['jbd2_transactions_delta']}")

    out = {
        "d1_micro_overhead": d1,
        "d2_io_uring_hardening": d2,
        "d3_16kb_coalescing_verification": d3,
        "d4_multi_attacker_stability": d4,
    }
    out_file = RES_DIR / "exp_d_results.json"
    out_file.write_text(json.dumps(out, indent=2))
    shutil.rmtree(TMP_DIR, ignore_errors=True)
    print(f"\nSaved -> {out_file}")


if __name__ == "__main__":
    main()
