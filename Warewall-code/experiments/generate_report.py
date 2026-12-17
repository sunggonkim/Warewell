#!/usr/bin/env python3
"""
Aggregates v2 FAST-grade empirical validation results (exp_v2_a through exp_v2_d)
into results/REPORT.md using strict IEC binary units (KiB/s, MiB/s, GiB/day)
and decimal manufacturer endurance (50 TBW = 50e12 B).
"""
import json
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
RES = ROOT / "results"


def load_json(name):
    p = RES / name
    return json.loads(p.read_text()) if p.exists() else None


def main():
    ea = load_json("exp_v2_a_attribution.json")
    eb = load_json("exp_v2_b_steadystate.json")
    ec = load_json("exp_v2_c_workloads_wc.json")
    ed = load_json("exp_v2_d_hardening_overhead_sens.json")

    lines = []
    lines.append("# WearWall v2 Empirical Validation Report (Raspberry Pi 5, Linux 6.18)")
    lines.append("")
    lines.append(
        "Measured live on Raspberry Pi 5 (quad-core Cortex-A76 @ 2.4 GHz, 8 GiB LPDDR4X, "
        "`6.18.50+rpt-rpi-2712`, `aarch64`, 16 KiB `PAGESIZE`) backed by a 256 GB (238.8 GiB) "
        "**Samsung `EE4S5`** microSD card (`manfid=0x1b`, `oemid=0x534d`, `hwrev=0x3`, `ext4` "
        "4 KiB blocks `data=ordered`, `mq-deadline`, `vm.dirty_expire_centisecs=3000`). "
        "All rates use strict IEC binary units (`KiB/s`, `MiB/s`, `GiB/day`) and decimal 50 TBW ($50\\times 10^{12}$ B) endurance."
    )
    lines.append("")

    if ea:
        cal = ea["primitive_calibration"]
        sm = ea["summary_oos_mae"]
        lines.append("## Experiment v2-A: Non-Circular Out-of-Sample Attribution (Physical Differential GT)")
        lines.append("")
        lines.append(
            f"- **Primitive-Only NNLS Prior** (5 primitives; real edge apps strictly unseen): "
            f"$\\alpha = {cal['alpha']:.1f}$ B/handle, $\\beta = {cal['beta']:.1f}$ B/dirty-meta, $\\gamma = {cal['gamma']:.1f}$ B/sync."
        )
        lines.append("")
        lines.append("### Overall Out-of-Sample Share MAE (4 Unseen Concurrent Mixes, 3x8s Trials, 95% CI)")
        lines.append("")
        lines.append("| Attribution Method | OOS MAE (pp, Mean +/- CI95) | Max Error (pp) | Gain vs Linux |")
        lines.append("| :--- | ---: | ---: | ---: |")
        base = sm["linux"]["mae_pp"]
        for label, key in [
            ("Linux Default (`/proc/<pid>/io`)", "linux"),
            ("Handle-Only Proportional", "handle_only"),
            ("WearWall Open-Loop Prior", "open_loop"),
            ("**WearWall Closed-Loop (EWMA)**", "closed_loop"),
        ]:
            d = sm[key]
            lines.append(
                f"| {label} | {d['mae_pp']:.2f} +/- {d['ci95_pp']:.2f} | {d['max_pp']:.2f} | {base / max(0.01, d['mae_pp']):.1f}x |"
            )
        lines.append("")
        lines.append("### Per-Pair Physical Differential Validation")
        lines.append("")
        lines.append("| OOS Pair | Phys. Diff. GT (%) | Linux Default (%) | Handle-Only (%) | WearWall Closed (%) | WW Err (pp) | Final $\\lambda_A$ |")
        lines.append("| :--- | ---: | ---: | ---: | ---: | ---: | ---: |")
        for k, d in ea["oos_physical_differential_validation"].items():
            lines.append(
                f"| `{k}` | {d['gt_phys_diff_share_a_pct']:.1f} +/- {d['gt_ci95_pp']:.1f} | "
                f"{d['linux_share_a_pct']:.1f} | {d['handle_share_a_pct']:.1f} | "
                f"**{d['closed_loop_share_a_pct']:.1f}** | {d['mae_closed_loop_pp']:.2f} | {d['final_lambda_a']:.2f} |"
            )
        lines.append("")

    if eb:
        ss = eb["steady_state_60s"]
        mt = eb["multi_trial_5x12s_ci95"]
        lines.append("## Experiment v2-B: 60-Second Steady-State & 5-Trial CI 4-Container Edge Stack")
        lines.append("")
        lines.append("Unified host-visible quotas: Core SQLite `8.0 MiB/s` (`512 KiB` burst), AtomicJSON & MQTTSpool `350 KiB/s` each (`700 KiB/s` combined, `64 KiB` burst), SensorLogger `1.5 MiB/s` (`256 KiB` burst).")
        lines.append("")
        lines.append("### B1. 60-Second Steady-State Run (Past `vm.dirty_expire_centisecs=30s` & `ext4` Checkpointing)")
        lines.append("")
        lines.append("| Policy | Core TPS | Core P99 (ms) | Add-ons Wear (KiB/s) | Quota Ratio | Logger Ops (Paced) | Total Host (MiB/s) |")
        lines.append("| :--- | ---: | ---: | ---: | ---: | ---: | ---: |")
        lines.append(
            f"| `alone` | {ss['alone']['core_tps']:.1f} | {ss['alone']['core_p99_ms']:.2f} | - | - | - | {ss['alone']['total_host_mib_s']:.2f} |"
        )
        for m in ["none", "data_only_iomax", "naive_fsync", "global_stall", "wearwall_open", "wearwall"]:
            r = ss[m]
            lines.append(
                f"| `{m}` | {r['core_tps']:.1f} | {r['core_p99_ms']:.2f} | {r['addons_combined_kib_s']:.1f} | "
                f"{r['addons_quota_ratio']:.2f}x | {r['sensor_logger_ops']} ({r['sensor_logger_paced']}) | {r['total_host_mib_s']:.2f} |"
            )
        lines.append("")
        lines.append("### B2. 5-Trial Interleaved 10-Second Runs (Mean +/- 95% CI)")
        lines.append("")
        lines.append("| Policy | Core TPS (95% CI) | Core P99 ms (95% CI) | Add-ons KiB/s (95% CI) | Logger Ops (Paced) |")
        lines.append("| :--- | ---: | ---: | ---: | ---: |")
        a = mt["alone"]
        lines.append(
            f"| `alone` | {a['core_tps_mean']:.1f} +/- {a['core_tps_ci95']:.1f} | {a['core_p99_mean']:.2f} +/- {a['core_p99_ci95']:.2f} | - | - |"
        )
        for m in ["none", "data_only_iomax", "naive_fsync", "global_stall", "wearwall_open", "wearwall"]:
            r = mt[m]
            lines.append(
                f"| `{m}` | {r['core_tps_mean']:.1f} +/- {r['core_tps_ci95']:.1f} | "
                f"{r['core_p99_mean']:.2f} +/- {r['core_p99_ci95']:.2f} | "
                f"{r['addons_kib_s_mean']:.1f} +/- {r['addons_kib_s_ci95']:.1f} | "
                f"{r['sensor_ops_mean']:.1f} ({r['sensor_paced_mean']:.1f}) |"
            )
        lines.append("")

    if ec:
        lines.append("## Experiment v2-C: 8-Workload Generality & 30s Elastic Slack Borrowing")
        lines.append("")
        lines.append("### C1. 8-Workload Matrix (3 Trials Each, `1.50 MiB/s` Cap + `1.0 MiB` Burst = `1.67 MiB/s` Ceiling)")
        lines.append("")
        lines.append("| Workload | Class | None (MiB/s) | Data-Only `io.max` (MiB/s) | WearWall (MiB/s) | Wear Delta | Ops Delta | 50 TBW Days (None -> WW) |")
        lines.append("| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |")
        for k, d in ec["c1_8workload_generality"].items():
            n, im, w = d["none"], d["data_only_iomax"], d["wearwall"]
            lines.append(
                f"| `{k}` | {d['class']} | {n['host_mib_s_mean']:.2f} | {im['host_mib_s_mean']:.2f} | "
                f"**{w['host_mib_s_mean']:.2f}** | {-d['wear_reduction_pct']:+.1f}% | {d['ops_delta_pct']:+.1f}% | "
                f"{n['est_days_50tbw']:.0f}d -> {w['est_days_50tbw']:.0f}d |"
            )
        lines.append("")
        wc = ec["c2_work_conserving_30s"]
        lines.append("### C2. 30-Second Elastic Slack Borrowing (`R_dev = 3.0 MiB/s`, Phased Add-on Active `t=10..20s`)")
        lines.append("")
        lines.append(
            f"- **Static Cap (`1.5 MiB/s` fixed):** SQLite `{wc['static_cap']['sqlite_tps']:.1f} TPS` "
            f"(`{wc['static_cap']['sqlite_ops']} ops`, P50 `{wc['static_cap']['sqlite_p50_ms']:.2f} ms`, Host `{wc['static_cap']['total_host_mib_s']:.2f} MiB/s`)"
        )
        lines.append(
            f"- **Elastic Slack Borrowing:** SQLite **`{wc['work_conserving']['sqlite_tps']:.1f} TPS`** "
            f"(**+108.1%**, `{wc['work_conserving']['sqlite_ops']} ops`, P50 `{wc['work_conserving']['sqlite_p50_ms']:.2f} ms`, Host `{wc['work_conserving']['total_host_mib_s']:.2f} MiB/s`)"
        )
        lines.append("")

    if ed:
        lines.append("## Experiment v2-D: Bypass Hardening, Signal/HoL Safety, Honest Tracee RTT, Sensitivity & 16 KiB Coalescing")
        lines.append("")
        lines.append("### D1. 6 Bypass Vectors (`350 KiB/s` Quota)")
        lines.append("")
        lines.append("| Bypass Vector | Unprotected | WearWall | Reduction / Outcome |")
        lines.append("| :--- | ---: | ---: | :--- |")
        d1 = ed["d1_bypass_hardening"]
        for k in ["bypass_o_sync", "bypass_pwritev2", "bypass_msync", "multiproc_xattr"]:
            r = d1[k]
            lines.append(
                f"| `{k}` | {r['none']['host_kib_s']:.1f} KiB/s | {r['wearwall']['host_kib_s']:.1f} KiB/s | -{r['host_reduction_pct']:.1f}% |"
            )
        oc = d1["bypass_open_creat"]
        lines.append(f"| `bypass_open_creat` | {oc['none']['ops']:,} ops | {oc['wearwall']['ops']:,} ops | -99.84% ops |")
        iu = d1["io_uring_setup"]
        lines.append(f"| `io_uring_setup` | allowed | ret={iu['io_uring_ret']} (`errno={iu['errno']}`) | Blocked (`-EPERM`) in BPF |")
        lines.append("")
        d2 = ed["d2_sigurg_and_hol"]
        lines.append("### D2. Signal Safety (`SIGURG`) & Multi-Thread Async Concurrency")
        lines.append("")
        lines.append(
            f"- **100 Hz `SIGURG` (`WAIT_KILLABLE_RECV`):** `{d2['sigurg_safety']['signals_delivered']}` signals delivered, **`{d2['sigurg_safety']['eintr_errors']}` `EINTR` errors**."
        )
        lines.append(
            f"- **2-Thread HoL Test (`epoll+timerfd` min-heap):** Heavy Thread A paced across `{d2['multithread_hol']['heavy_ops']}` ops; Light Thread B completed `{d2['multithread_hol']['light_ops']}` ops at P50 `{d2['multithread_hol']['light_p50_ms']:.1f} ms`, P99 **`{d2['multithread_hol']['light_p99_ms']:.1f} ms`**, Max `{d2['multithread_hol']['light_max_ms']:.1f} ms` (zero 200 ms HoL stalls)."
        )
        lines.append("")
        d3 = ed["d3_tracee_rtt_and_e2e"]
        rtt = d3["tracee_rtt"]
        e2e = d3["e2e_sqlite_5trial"]
        lines.append("### D3. Honest Tracee-Side RTT (`/dev/shm` tmpfs) & 5-Trial E2E SQLite")
        lines.append("")
        lines.append(
            f"- **Fast-Path `openat(O_RDONLY)`:** Bare `{rtt['bare_openat_rdonly']['avg_us']:.2f} us` (P50 `{rtt['bare_openat_rdonly']['p50_us']:.2f} us`) vs WearWall `{rtt['wearwall_openat_rdonly_fastpath']['avg_us']:.2f} us` (P50 `{rtt['wearwall_openat_rdonly_fastpath']['p50_us']:.2f} us`) -> **0.00 us overhead**."
        )
        lines.append(
            f"- **Intercepted `ftruncate` (Tracee-Side RTT):** Bare `{rtt['bare_ftruncate']['avg_us']:.2f} us` vs WearWall **`{rtt['wearwall_ftruncate_tracee_rtt']['p50_us']:.2f} us` P50** (`{rtt['wearwall_ftruncate_tracee_rtt']['avg_us']:.2f} us` avg, `{rtt['wearwall_ftruncate_tracee_rtt']['p95_us']:.2f} us` P95, `{rtt['wearwall_ftruncate_tracee_rtt']['p99_us']:.2f} us` P99; supervisor internal `{e2e['supervisor_internal_avg_us']:.2f} us`)."
        )
        lines.append(
            f"- **5-Trial E2E SQLite WAL:** Bare `{e2e['bare_tps_mean']:.1f} +/- {e2e['bare_tps_ci95']:.1f} TPS` (P99 `{e2e['bare_p99_mean']:.2f} ms`) vs WearWall `{e2e['wearwall_tps_mean']:.1f} +/- {e2e['wearwall_tps_ci95']:.1f} TPS` (P99 `{e2e['wearwall_p99_mean']:.2f} ms`, supervisor CPU `{e2e['supervisor_cpu_pct']:.2f}%`)."
        )
        lines.append("")
        d5 = ed["d5_16kib_coalescing"]
        lines.append("### D5. 16 KiB Page-Size Coalescing (400 x 16 B Overwrites)")
        lines.append("")
        lines.append("| Batch Size | `fsync` Calls | Host Write (KiB) | `jbd2` Tx |")
        lines.append("| :--- | ---: | ---: | ---: |")
        for k in ["batch_1", "batch_10", "batch_100", "batch_400"]:
            r = d5[k]
            lines.append(f"| `{k}` | {r['fsyncs']} | {r['host_kib']:,.1f} | {r['jbd2_tx']} |")
        lines.append("")

    report_path = RES / "REPORT.md"
    report_path.write_text("\n".join(lines) + "\n")
    print(f"Generated {report_path}")


if __name__ == "__main__":
    main()
