#!/usr/bin/env python3
"""
Experiment v2-D: Complete Bypass Hardening (6 Vectors), Async HoL & SIGURG Safety,
                 Honest Tracee-Side Syscall RTT, Sensitivity Sweeps (Burst & tau_max),
                 and 16 KiB Folio Coalescing Verification.
"""
import json
import math
import os
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
GATE = ROOT / "bin" / "wearwall_gate"
WORK = ROOT / "bin" / "workloads"
SQLITE = ROOT / "bench" / "sqlite_victim.py"
RES_DIR = ROOT / "results"
TMP_DIR = RES_DIR / "_tmp_v2_d"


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


def run_gate(tag, mode, tenants, alpha, beta, gamma, max_pace_ms=200.0):
    og = TMP_DIR / f"{tag}_g.json"
    cmd = [
        str(GATE), "--mode", mode,
        "--alpha", str(alpha), "--beta", str(beta), "--gamma", str(gamma),
        "--include-data-budget", "1",
        "--max-pace-ms", str(max_pace_ms),
        "--out", str(og),
    ]
    for t in tenants:
        cmd.extend(["--tenant", t])
    subprocess.run(cmd, check=True)
    return json.loads(og.read_text())


def main():
    shutil.rmtree(TMP_DIR, ignore_errors=True)
    TMP_DIR.mkdir(parents=True, exist_ok=True)
    alpha, beta, gamma = load_prior()

    # D1: 6 Bypass Vectors (target cap = 350 KiB/s = 358400 B/s)
    print("[v2-D] D1: Complete Bypass Hardening Suite (6 Vectors, cap=350 KiB/s)...")
    d1 = {}
    for w in ["bypass_o_sync", "bypass_pwritev2", "bypass_msync", "bypass_open_creat", "multiproc_xattr"]:
        entry = {}
        for mode in ["none", "wearwall"]:
            wd = TMP_DIR / f"d1_{w}_{mode}"
            mp = TMP_DIR / f"d1_{w}_{mode}_m.json"
            extra = "4" if w == "multiproc_xattr" else "1"
            g = run_gate(f"d1_{w}_{mode}", mode, [f"t|358400|65536|0|{WORK} {w} {wd} 5.0 {mp} {extra}"], alpha, beta, gamma)
            m = json.loads(mp.read_text())
            t = g["tenants"][0]
            kib_s = g["host_visible_mmc_bytes"] / 1024.0 / max(0.1, g["wall_s"])
            entry[mode] = {
                "host_kib_s": round(kib_s, 1),
                "ops": m["ops"],
                "paced": t["paced_count"],
                "safety_pulses": t["safety_net_pulses"],
            }
        n0 = max(1e-6, entry["none"]["host_kib_s"])
        entry["host_reduction_pct"] = round(100.0 * (n0 - entry["wearwall"]["host_kib_s"]) / n0, 1) if entry["none"]["host_kib_s"] > 0 else round(100.0 * (entry["none"]["ops"] - entry["wearwall"]["ops"]) / max(1, entry["none"]["ops"]), 1)
        d1[w] = entry
        print(f"  {w:18s}: none={entry['none']['host_kib_s']:7.1f} KiB/s ({entry['none']['ops']:6d} ops) -> WW={entry['wearwall']['host_kib_s']:6.1f} KiB/s ({entry['wearwall']['ops']:4d} ops, -{entry['host_reduction_pct']:.1f}%)")

    # io_uring_probe
    mp_iu = TMP_DIR / "d1_iouring_m.json"
    run_gate("d1_iu", "wearwall", [f"p|358400|65536|0|{WORK} io_uring_probe {TMP_DIR}/d1_iu 1 {mp_iu}"], alpha, beta, gamma)
    d1["io_uring_setup"] = json.loads(mp_iu.read_text())
    print(f"  io_uring_setup    : {d1['io_uring_setup']}")

    # D2: SIGURG Signal Safety & Multi-Thread Async HoL Test
    print("\n[v2-D] D2: Non-Fatal SIGURG Safety (100 Hz) & Multi-Thread Async HoL Test...")
    mp_sig = TMP_DIR / "d2_sig_m.json"
    run_gate("d2_sig", "wearwall", [f"sig|204800|32768|0|{WORK} sigurg_safety {TMP_DIR}/d2_sig 5.0 {mp_sig}"], alpha, beta, gamma)
    d2_sig = json.loads(mp_sig.read_text())
    mp_hol = TMP_DIR / "d2_hol_m.json"
    run_gate("d2_hol", "wearwall", [f"hol|358400|65536|0|{WORK} multithread_hol {TMP_DIR}/d2_hol 5.0 {mp_hol}"], alpha, beta, gamma)
    d2_hol = json.loads(mp_hol.read_text())
    print(f"  SIGURG safety: {d2_sig}")
    print(f"  Async HoL    : {d2_hol}")

    # D3: Honest Tracee-Side Syscall RTT (3 trials x 2000 samples) + 5-trial SQLite WAL E2E Overhead
    print("\n[v2-D] D3: Honest Tracee-Side Syscall RTT (tmpfs) & 5-Trial E2E SQLite Overhead...")
    rtt_bare_l, rtt_ww_l = [], []
    for tr in range(3):
        mb = TMP_DIR / f"rtt_b_{tr}.json"
        mw = TMP_DIR / f"rtt_w_{tr}.json"
        subprocess.run([str(WORK), "syscall_rtt", str(TMP_DIR), "1", str(mb), "2000"], check=True)
        run_gate(f"rtt_{tr}", "wearwall", [f"rtt|104857600|10485760|0|{WORK} syscall_rtt {TMP_DIR} 1 {mw} 2000"], alpha, beta, gamma)
        rtt_bare_l.append(json.loads(mb.read_text()))
        rtt_ww_l.append(json.loads(mw.read_text()))

    def agg_rtt(lst, key):
        return {
            "avg_us": round(statistics.mean(x[key]["avg"] for x in lst), 2),
            "p50_us": round(statistics.mean(x[key]["p50"] for x in lst), 2),
            "p95_us": round(statistics.mean(x[key]["p95"] for x in lst), 2),
            "p99_us": round(statistics.mean(x[key]["p99"] for x in lst), 2),
        }

    d3_rtt = {
        "bare_ftruncate": agg_rtt(rtt_bare_l, "intercepted_ftruncate_us"),
        "wearwall_ftruncate_tracee_rtt": agg_rtt(rtt_ww_l, "intercepted_ftruncate_us"),
        "bare_openat_rdonly": agg_rtt(rtt_bare_l, "fastpath_openat_rdonly_us"),
        "wearwall_openat_rdonly_fastpath": agg_rtt(rtt_ww_l, "fastpath_openat_rdonly_us"),
    }
    print("  Tracee-side RTT:", json.dumps(d3_rtt))

    # 5-trial interleaved E2E SQLite WAL overhead (Bare vs WearWall unthrottled)
    sq_bare, sq_ww, sq_cpu, sq_sup_p50 = [], [], [], []
    for tr in range(5):
        os.sync(); time.sleep(0.25)
        mb = TMP_DIR / f"sq_b_{tr}.json"
        subprocess.run([sys.executable, str(SQLITE), str(TMP_DIR / f"sq_b_{tr}"), "6.0", str(mb), "0", "WAL"], check=True)
        sq_bare.append(json.loads(mb.read_text()))
        os.sync(); time.sleep(0.25)
        mw = TMP_DIR / f"sq_w_{tr}.json"
        g = run_gate(f"sq_w_{tr}", "wearwall", [f"sq|20971520|4194304|0|{sys.executable} {SQLITE} {TMP_DIR}/sq_w_{tr} 6.0 {mw} 0 WAL"], alpha, beta, gamma)
        sq_ww.append(json.loads(mw.read_text()))
        sq_cpu.append(100.0 * (g["supervisor_cpu_ms"] / 1000.0) / max(0.1, g["wall_s"]))
        sq_sup_p50.append(g["tenants"][0]["notif_ovhd_avg_us"])

    d3_e2e = {
        "trials": 5,
        "bare_tps_mean": round(statistics.mean(x["tps"] for x in sq_bare), 2),
        "bare_tps_ci95": round(ci95([x["tps"] for x in sq_bare]), 2),
        "bare_p99_mean": round(statistics.mean(x["p99_ms"] for x in sq_bare), 2),
        "wearwall_tps_mean": round(statistics.mean(x["tps"] for x in sq_ww), 2),
        "wearwall_tps_ci95": round(ci95([x["tps"] for x in sq_ww]), 2),
        "wearwall_p99_mean": round(statistics.mean(x["p99_ms"] for x in sq_ww), 2),
        "tps_delta_pct": round(100.0 * (statistics.mean(x["tps"] for x in sq_ww) - statistics.mean(x["tps"] for x in sq_bare)) / statistics.mean(x["tps"] for x in sq_bare), 2),
        "supervisor_cpu_pct": round(statistics.mean(sq_cpu), 2),
        "supervisor_internal_avg_us": round(statistics.mean(sq_sup_p50), 2),
    }
    print("  E2E SQLite 5-trial:", json.dumps(d3_e2e))

    # D4: Sensitivity Analysis (Burst size B_i on OTAUpdate vs AtomicJSON; tau_max on 2-container stack)
    print("\n[v2-D] D4: Sensitivity Analysis (Burst Size B_i & Max Pacing Bound tau_max)...")
    sens_burst = {}
    for b_kib in [16, 64, 256, 1024]:
        b_bytes = b_kib * 1024
        mp_ota = TMP_DIR / f"sb_ota_{b_kib}.json"
        g_ota = run_gate(f"sb_ota_{b_kib}", "wearwall",
                         [f"ota|524288|{b_bytes}|0|{WORK} ota_update {TMP_DIR}/sb_ota_{b_kib} 6.0 {mp_ota} 2"], alpha, beta, gamma)
        m_ota = json.loads(mp_ota.read_text())
        mp_aj = TMP_DIR / f"sb_aj_{b_kib}.json"
        g_aj = run_gate(f"sb_aj_{b_kib}", "wearwall",
                        [f"aj|358400|{b_bytes}|0|{WORK} atomic_json {TMP_DIR}/sb_aj_{b_kib} 6.0 {mp_aj}"], alpha, beta, gamma)
        sens_burst[f"{b_kib}KiB"] = {
            "ota_p50_ms": m_ota["p50_ms"],
            "ota_paced": g_ota["tenants"][0]["paced_count"],
            "atomic_host_kib_s": round(g_aj["host_visible_mmc_bytes"] / 1024.0 / max(0.1, g_aj["wall_s"]), 1),
        }
        print(f"  Burst {b_kib:4d} KiB: OTA p50={m_ota['p50_ms']:6.1f}ms (paced {g_ota['tenants'][0]['paced_count']}) | AtomicJSON={sens_burst[f'{b_kib}KiB']['atomic_host_kib_s']:.1f} KiB/s")

    sens_tau = {}
    for tau_ms in [50, 100, 200, 400]:
        msq = TMP_DIR / f"st_sq_{tau_ms}.json"
        maj = TMP_DIR / f"st_aj_{tau_ms}.json"
        g = run_gate(f"st_{tau_ms}", "wearwall", [
            f"core|3145728|524288|0|{sys.executable} {SQLITE} {TMP_DIR}/st_sq_{tau_ms} 8.0 {msq} 0 WAL",
            f"aj|358400|65536|0|{WORK} atomic_json {TMP_DIR}/st_aj_{tau_ms} 8.0 {maj}",
        ], alpha, beta, gamma, max_pace_ms=float(tau_ms))
        r_sq = json.loads(msq.read_text())
        r_aj = json.loads(maj.read_text())
        sens_tau[f"{tau_ms}ms"] = {
            "core_tps": r_sq["tps"],
            "core_p99_ms": r_sq["p99_ms"],
            "addon_ops": r_aj["ops"],
            "addon_attrib_kib_s": round(g["tenants"][1]["total_attributed_bytes"] / 1024.0 / max(0.1, g["wall_s"]), 1),
        }
        print(f"  tau_max {tau_ms:3d} ms: Core TPS={r_sq['tps']:5.1f} p99={r_sq['p99_ms']:5.2f}ms | Addon ops={r_aj['ops']:3d} ({sens_tau[f'{tau_ms}ms']['addon_attrib_kib_s']:.1f} KiB/s)")

    # D5: 16 KiB Folio Coalescing (400 x 1B overwrites)
    print("\n[v2-D] D5: 16 KiB Folio Amplification vs Dirty-Page Coalescing...")
    d5 = {}
    for batch in [1, 10, 100, 400]:
        mc = TMP_DIR / f"d5_b{batch}.json"
        g = run_gate(f"d5_b{batch}", "none", [f"coal|10485760|1048576|0|{WORK} coalesce_16k {TMP_DIR}/d5_b{batch} 10 {mc} {batch}"], alpha, beta, gamma)
        m = json.loads(mc.read_text())
        d5[f"batch_{batch}"] = {
            "fsyncs": m["ops"],
            "host_kib": round(g["host_visible_mmc_bytes"] / 1024.0, 1),
            "jbd2_tx": g["jbd2_transactions_delta"],
        }
        print(f"  batch={batch:3d} ({m['ops']:3d} fsyncs): host={d5[f'batch_{batch}']['host_kib']:7.1f} KiB | jbd2_tx={g['jbd2_transactions_delta']}")

    out = {
        "d1_bypass_hardening": d1,
        "d2_sigurg_and_hol": {"sigurg_safety": d2_sig, "multithread_hol": d2_hol},
        "d3_tracee_rtt_and_e2e": {"tracee_rtt": d3_rtt, "e2e_sqlite_5trial": d3_e2e},
        "d4_sensitivity": {"burst": sens_burst, "tau_max": sens_tau},
        "d5_16kib_coalescing": d5,
    }
    of = RES_DIR / "exp_v2_d_hardening_overhead_sens.json"
    of.write_text(json.dumps(out, indent=2))
    shutil.rmtree(TMP_DIR, ignore_errors=True)
    print(f"\nSaved -> {of}")


if __name__ == "__main__":
    main()
