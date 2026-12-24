#!/usr/bin/env python3
"""
WearWall v14 Hardware Evaluation Suite — Part 4:
  1. Unified P0 60-Second Sensitivity Matrix (60s x 3 trials per variant on the canonical
     4-container warm-WAL Mix A stack, sharing ONE single canonical default baseline from
     Part 1 wearwall_qos so Fig 8(b) and sensitivity table have zero dual-baseline drift!):
     - Burst bucket B_i in {16 KiB, 64 KiB [default], 256 KiB}
     - Max deferral tau_max in {50 ms, 200 ms [default], 500 ms}
     - Prior scale in {0.5x, 1.0x [default], 1.5x}
     - RLS forgetting factor beta_rls in {0.90, 0.96 [default], 0.99}
  2. Performance-governor 5 x 5,000 interleaved syscall_rtt microbenchmark (tmpfs /dev/shm,
     taskset -c 2,3, 1 TiB/s unthrottled quota -> fixes Table 10 DVFS 0.99 < 1.19 us artifact!).
  3. Merges Parts 1, 2, 3, and 4 into results/exp_v14_stator_grade_suite.json.
"""
import glob
import json
import os
import shutil
import subprocess
import time
from pathlib import Path

from exp_v14_part1_controllers_baselines import (
    ALPHA, BETA, GAMMA, GATE, ROOT, SQLP, WORK,
    mean_ci95, summarize_matrix_row,
)
from exp_v14_part2_transfer_regime_intermittent import summarize_dict_list

P1_JSON = ROOT / "results/exp_v14_part1.json"
P2_JSON = ROOT / "results/exp_v14_part2.json"
P3_JSON = ROOT / "results/exp_v14_part3.json"
OUT_P4  = ROOT / "results/exp_v14_part4.json"
MERGED  = ROOT / "results/exp_v14_stator_grade_suite.json"
TMP     = ROOT / ".work_v14_p4"
SHM_RTT = Path("/dev/shm/ww_v14_rtt")


def set_cpu_governor(gov):
    for p in glob.glob("/sys/devices/system/cpu/cpu*/cpufreq/scaling_governor"):
        Path(p).write_text(f"{gov}\n")


def run_sens_variant_60s(wd, s_atom, s_mqtt, addon_burst=65536, max_pace_ms=200.0, prior_mult=1.0, rls_beta=0.96):
    dur = 60
    shutil.rmtree(wd, ignore_errors=True)
    for s in ["core", "atom", "mqtt", "log"]:
        (wd / s).mkdir(parents=True)
    oj = wd / "gate.json"
    os.sync(); time.sleep(1.2)
    cmd = [
        GATE, "--mode", "wearwall",
        "--alpha", str(round(ALPHA * prior_mult, 2)),
        "--beta",  str(round(BETA * prior_mult, 2)),
        "--gamma", str(round(GAMMA * prior_mult, 2)),
        "--max-pace-ms", str(max_pace_ms),
        "--rls-beta", str(rls_beta),
        "--out", str(oj),
        "--tenant", f"core_sqlite|8388608|524288|0|python3 {SQLP} {wd}/core {dur} {wd}/core.json 0 WAL 1",
        "--tenant", f"atomic_json|358400|{addon_burst}|0|{WORK} atomic_json {wd}/atom {dur} {wd}/atom.json",
        "--tenant", f"mqtt_spool|358400|{addon_burst}|0|{WORK} mqtt_spool {wd}/mqtt {dur} {wd}/mqtt.json",
        "--tenant", f"sensor_log|1572864|262144|0|{WORK} append_log {wd}/log {dur} {wd}/log.json 40",
    ]
    subprocess.run(cmd, check=True)
    g = json.loads(oj.read_text())
    ms = json.loads((wd / "core.json").read_text())
    ma = json.loads((wd / "atom.json").read_text())
    mm = json.loads((wd / "mqtt.json").read_text())
    ml = json.loads((wd / "log.json").read_text())
    ws = g["wall_s"]
    tot_b = g["host_visible_mmc_bytes"] + g["post_sync_drain_bytes"]
    indep = (ma["ops"] * s_atom + mm["ops"] * s_mqtt) / 1024.0 / ws
    led = (g["tenants"][1]["total_attributed_bytes"] + g["tenants"][2]["total_attributed_bytes"]) / 1024.0 / ws
    shutil.rmtree(wd, ignore_errors=True)
    return {
        "wall_s": round(ws, 2),
        "core_tps": ms["tps"],
        "core_ops": ms["ops"],
        "core_p50_ms": ms["p50_ms"],
        "core_p99_ms": ms["p99_ms"],
        "addons_total_ops": ma["ops"] + mm["ops"],
        "addons_mean_p99_ms": round(0.5 * (ma["p99_ms"] + mm["p99_ms"]), 2),
        "logger_ops": ml["ops"],
        "indep_addons_kib_s": round(indep, 1),
        "ledger_addons_kib_s": round(led, 1),
        "overcharge_pct": round(100.0 * (led - indep) / max(1.0, indep), 2),
        "quota_err_pct": round(100.0 * (indep - 700.0) / 700.0, 2),
        "host_mib_s_incl_drain": round(tot_b / 1048576.0 / ws, 3),
        "tx_per_gib": round(ms["ops"] / max(1e-6, tot_b / (1024.0 ** 3)), 1),
        "forced_releases": sum(t["forced_release_count"] for t in g["tenants"]),
    }


def run_perf_governor_rtt_5x5000():
    print("\n=== [Part 4.2] Performance-Governor 5 x 5,000 Interleaved Syscall RTT ===", flush=True)
    shutil.rmtree(SHM_RTT, ignore_errors=True)
    SHM_RTT.mkdir(parents=True, exist_ok=True)
    bare_trs, ww_trs = [], []
    try:
        set_cpu_governor("performance")
        time.sleep(0.3)
        for r in range(5):
            bp = SHM_RTT / f"bare_{r}.json"
            wp = SHM_RTT / f"ww_{r}.json"
            gp = SHM_RTT / f"gate_{r}.json"
            subprocess.run(["taskset", "-c", "2", WORK, "syscall_rtt", str(SHM_RTT), "1", str(bp), "5000"], check=True)
            subprocess.run([
                "taskset", "-c", "2,3", GATE, "--mode", "wearwall",
                "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
                "--out", str(gp),
                "--tenant", f"rtt|1099511627776|1073741824|0|{WORK} syscall_rtt {SHM_RTT} 1 {wp} 5000",
            ], check=True)
            bj = json.loads(bp.read_text())
            wj = json.loads(wp.read_text())
            bare_trs.append({
                "fast_openat_avg_us": bj["fastpath_openat_rdonly_us"]["avg"],
                "fast_openat_p50_us": bj["fastpath_openat_rdonly_us"]["p50"],
                "fast_openat_p99_us": bj["fastpath_openat_rdonly_us"]["p99"],
                "openat2_avg_us": bj["intercepted_openat2_rdonly_us"]["avg"],
                "openat2_p50_us": bj["intercepted_openat2_rdonly_us"]["p50"],
                "openat2_p99_us": bj["intercepted_openat2_rdonly_us"]["p99"],
                "ftruncate_avg_us": bj["intercepted_ftruncate_us"]["avg"],
                "ftruncate_p50_us": bj["intercepted_ftruncate_us"]["p50"],
                "ftruncate_p99_us": bj["intercepted_ftruncate_us"]["p99"],
            })
            ww_trs.append({
                "fast_openat_avg_us": wj["fastpath_openat_rdonly_us"]["avg"],
                "fast_openat_p50_us": wj["fastpath_openat_rdonly_us"]["p50"],
                "fast_openat_p99_us": wj["fastpath_openat_rdonly_us"]["p99"],
                "openat2_avg_us": wj["intercepted_openat2_rdonly_us"]["avg"],
                "openat2_p50_us": wj["intercepted_openat2_rdonly_us"]["p50"],
                "openat2_p99_us": wj["intercepted_openat2_rdonly_us"]["p99"],
                "ftruncate_avg_us": wj["intercepted_ftruncate_us"]["avg"],
                "ftruncate_p50_us": wj["intercepted_ftruncate_us"]["p50"],
                "ftruncate_p99_us": wj["intercepted_ftruncate_us"]["p99"],
            })
        rk = list(bare_trs[0].keys())
        res = {
            "governor": "performance (restored to ondemand immediately after)",
            "samples_per_trial": 5000,
            "n_trials": 5,
            "bare": summarize_dict_list(bare_trs, rk),
            "wearwall": summarize_dict_list(ww_trs, rk),
        }
        print("  [RTT Bare fast_openat avg/P50]", res["bare"]["fast_openat_avg_us_mean"], res["bare"]["fast_openat_p50_us_mean"],
              "vs [WW]", res["wearwall"]["fast_openat_avg_us_mean"], res["wearwall"]["fast_openat_p50_us_mean"], flush=True)
        print("  [RTT WW ftruncate avg/P50/P99]", res["wearwall"]["ftruncate_avg_us_mean"],
              res["wearwall"]["ftruncate_p50_us_mean"], res["wearwall"]["ftruncate_p99_us_mean"], flush=True)
        return res
    finally:
        set_cpu_governor("ondemand")
        shutil.rmtree(SHM_RTT, ignore_errors=True)


def main():
    p1 = json.loads(P1_JSON.read_text())
    s_atom = p1["solo_refs"]["atomic_json"]["bytes_per_op"]
    s_mqtt = p1["solo_refs"]["mqtt_spool"]["bytes_per_op"]
    canonical_default = p1["steady_60s_matrix"]["wearwall_qos"]

    shutil.rmtree(TMP, ignore_errors=True); TMP.mkdir(parents=True, exist_ok=True)
    state = {}

    try:
        rtt_res = run_perf_governor_rtt_5x5000()
        state["syscall_rtt_perf_governor"] = rtt_res

        print("\n=== [Part 4.1] Unified 60s x 3 Sensitivity Sweep (Sharing Canonical Default Baseline!) ===", flush=True)
        variants = [
            ("burst_16k",   {"addon_burst": 16384}),
            ("burst_256k",  {"addon_burst": 262144}),
            ("tau_50ms",    {"max_pace_ms": 50.0}),
            ("tau_500ms",   {"max_pace_ms": 500.0}),
            ("prior_0.5x",  {"prior_mult": 0.5}),
            ("prior_1.5x",  {"prior_mult": 1.5}),
            ("beta_0.90",   {"rls_beta": 0.90}),
            ("beta_0.99",   {"rls_beta": 0.99}),
        ]
        sens_out = {"canonical_default_64k_200ms_1.0x_0.96": canonical_default}
        for vname, kwargs in variants:
            trs = []
            for r in range(3):
                tr = run_sens_variant_60s(TMP / f"s_{vname}_{r}", s_atom, s_mqtt, **kwargs)
                trs.append(tr)
                print(f"  [{vname:11s} r{r}] TPS={tr['core_tps']:6.1f} (P99={tr['core_p99_ms']:5.2f} ms), indep={tr['indep_addons_kib_s']:.1f} KiB/s, host={tr['host_mib_s_incl_drain']:.3f} MiB/s", flush=True)
            sens_out[vname] = summarize_matrix_row(trs)

        state["unified_sensitivity_60s"] = sens_out
        OUT_P4.write_text(json.dumps(state, indent=2))

        merged = {
            "part1_steady60s_and_baselines": p1,
            "part2_heldout_regime_intermittent_rdev": json.loads(P2_JSON.read_text()) if P2_JSON.exists() else {},
            "part3_endurance300s_docker_safety": json.loads(P3_JSON.read_text()) if P3_JSON.exists() else {},
            "part4_sensitivity_and_rtt": state,
        }
        MERGED.write_text(json.dumps(merged, indent=2))
        print("\n=== [All v14 Suites Merged] Saved to", MERGED, "===", flush=True)
    finally:
        set_cpu_governor("ondemand")
        shutil.rmtree(TMP, ignore_errors=True)


if __name__ == "__main__":
    main()
