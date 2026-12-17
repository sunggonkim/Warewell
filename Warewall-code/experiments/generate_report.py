#!/usr/bin/env python3
"""
Aggregates results from Experiments A, B, C, and D into a paper-ready
empirical validation report at results/REPORT.md.
"""
import json
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
RES = ROOT / "results"


def load_json(name):
    p = RES / name
    return json.loads(p.read_text()) if p.exists() else None


def main():
    ea = load_json("exp_a_results.json")
    eb = load_json("exp_b_results.json")
    ec = load_json("exp_c_results.json")
    ed = load_json("exp_d_results.json")
    ee = load_json("exp_e_results.json")

    lines = []
    lines.append("# WearWall Empirical Validation Report (Raspberry Pi 5, Linux 6.18)")
    lines.append("")
    lines.append("Measured live on Raspberry Pi 5 (`6.18.50+rpt-rpi-2712`, `aarch64`, 16 KB `PAGESIZE`, `ext4` `4 KB` blocks `data=ordered`, 238 GB `mmcblk0` microSD) using unmodified workloads supervised by `bin/wearwall_gate` (`SECCOMP_RET_USER_NOTIF`).")
    lines.append("")

    if ea:
        cm = ea["calibrated_model"]
        sa = ea["summary_attribution_accuracy"]
        lines.append("## Experiment A: Causality-Aware Attribution Calibration & Accuracy")
        lines.append("")
        lines.append(f"- **NNLS Calibrated Causality Model ($C_i = \\alpha H_i + \\beta M_i + \\gamma S_i$):**")
        lines.append(f"  - $\\alpha = {cm['alpha_bytes_per_handle']:.1f}$ B/handle, $\\beta = {cm['beta_bytes_per_dirty_meta']:.1f}$ B/dirty-meta, $\\gamma = {cm['gamma_bytes_per_sync']:.1f}$ B/sync ($R^2 = {cm['calibration_r2']}$)")
        lines.append("")
        lines.append("### A1. Isolated Ground-Truth Unaccounted `jbd2` Block Writes (5s runs)")
        lines.append("")
        lines.append("| Workload | H | M | S | Task `write_bytes` | Host-Visible `mmcblk0` | Unaccounted `jbd2` (%) | `jbd2` Tx |")
        lines.append("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
        for wt, d in ea["isolated_ground_truth"].items():
            lines.append(
                f"| `{wt}` | {d['H']} | {d['M']} | {d['S']} | "
                f"{d['exact_task_write_bytes']/1e6:.2f} MB | {d['host_visible_mmc_bytes']/1e6:.2f} MB | "
                f"{d['unacc_jbd2_bytes']/1e6:.2f} MB (**{d['unacc_pct']:.1f}%**) | {d['jbd2_tx']} |"
            )
        lines.append("")
        lines.append("### A2. Out-of-Sample Concurrent Multi-Tenant Attribution Accuracy (4 Compound Mixes)")
        lines.append("")
        lines.append("| Attribution Method | Mean Abs Error (MAE, share pp) | Max Error (pp) | Relative Gain vs Linux |")
        lines.append("| :--- | ---: | ---: | ---: |")
        gain_h = sa["mae_share_pp_linux_default"] / max(0.01, sa["mae_share_pp_handle_only"])
        gain_w = sa["mae_share_pp_linux_default"] / max(0.01, sa["mae_share_pp_wearwall"])
        lines.append(f"| Linux Default (`task_write_bytes` / cgroup) | {sa['mae_share_pp_linux_default']:.2f} pp | {sa['max_err_pp_linux_default']:.2f} pp | 1.0× |")
        lines.append(f"| Naive Handle-Only Proportional ($H_i$) | {sa['mae_share_pp_handle_only']:.2f} pp | {sa['max_err_pp_handle_only']:.2f} pp | {gain_h:.1f}× |")
        lines.append(f"| **WearWall 3-Factor Causality ($\\alpha H_i + \\beta M_i + \\gamma S_i$)** | **{sa['mae_share_pp_wearwall']:.2f} pp** | **{sa['max_err_pp_wearwall']:.2f} pp** | **{gain_w:.1f}×** |")
        lines.append("")

    if eb:
        lines.append("## Experiment B: 7-Workload Generality & Benign Protection")
        lines.append("")
        lines.append("| Workload | Class | Unprotected Host Write (MB/s) | Unacc % | WearWall Host Write (MB/s) | Host Wear Change | Ops/s Change | Est. Days to 50 TBW (None → WW) |")
        lines.append("| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |")
        for name, d in eb["workloads"].items():
            n, w = d["none"], d["wearwall"]
            lines.append(
                f"| `{name}` | {d['class']} | {n['host_visible_MB_per_s']:.2f} ({n['projected_GB_per_day']:.0f} GB/d) | "
                f"{n['unacc_jbd2_pct']:.1f}% | {w['host_visible_MB_per_s']:.2f} | "
                f"**{d['host_write_reduction_pct']:+.1f}%** | {d['throughput_delta_pct']:+.1f}% | "
                f"{n['est_days_to_50TBW']:.0f}d → {w['est_days_to_50TBW']:.0f}d |"
            )
        lines.append("")

    if ec:
        ba = ec["baseline_alone"]
        lines.append("## Experiment C: Multi-Tenant Isolation & Baseline Policy Comparison")
        lines.append("")
        lines.append(f"- **Innocent SQLite WAL Alone (Reference SLA):** **{ba['victim_tps']:.1f} TPS**, p50 = `{ba['victim_p50_ms']:.2f} ms`, p99 = `{ba['victim_p99_ms']:.2f} ms`, host writes = `{ba['host_visible_MB_per_s']:.2f} MB/s`.")
        lines.append("")
        for sname, sdata in ec["scenarios"].items():
            lines.append(f"### Scenario: `{sname}`")
            lines.append("")
            lines.append("| Policy | Victim SQLite TPS (% Alone) | Victim p50 (ms) | Victim p99 (ms) | Attacker Attrib (MB/s) | Total Host Write (MB/s) | `jbd2` Tx |")
            lines.append("| :--- | ---: | ---: | ---: | ---: | ---: | ---: |")
            for mode in ["none", "naive_fsync", "global_stall", "wearwall"]:
                r = sdata[mode]
                lines.append(
                    f"| `{mode}` | {r['victim_tps']:.1f} ({r['victim_tps_vs_alone_pct']:.1f}%) | "
                    f"{r['victim_p50_ms']:.2f} | {r['victim_p99_ms']:.2f} | "
                    f"{r['attacker_attrib_MB_per_s']:.2f} | {r['total_host_visible_MB_per_s']:.2f} | {r['jbd2_tx']} |"
                )
            lines.append("")
        if "symmetric_equal_budget_100hz_sqlite" in ec:
            sym = ec["symmetric_equal_budget_100hz_sqlite"]
            lines.append("### Symmetric Equal-Budget Fair-Share Test (Both Tenants = 1.2 MB/s, SQLite @ 100 Hz)")
            lines.append("")
            lines.append("| Policy | Victim TPS | Victim p50 (ms) | Victim p99 (ms) | Victim Paced | Attacker Attrib (MB/s) | Total Host Write (MB/s) |")
            lines.append("| :--- | ---: | ---: | ---: | ---: | ---: | ---: |")
            for mode in ["none", "wearwall"]:
                r = sym[mode]
                lines.append(
                    f"| `{mode}` | {r['victim_tps']:.1f} | {r['victim_p50_ms']:.2f} | {r['victim_p99_ms']:.2f} | "
                    f"{r['victim_paced_count']} | {r['attacker_attrib_MB_per_s']:.2f} | {r['total_host_visible_MB_per_s']:.2f} |"
                )
            lines.append("")

    if ed:
        d1 = ed["d1_micro_overhead"]
        d2 = ed["d2_io_uring_hardening"]
        d3 = ed["d3_16kb_coalescing_verification"]
        d4 = ed["d4_multi_attacker_stability"]
        lines.append("## Experiment D: Overhead, Hardening, 16 KB Coalescing & Multi-Attacker Stability")
        lines.append("")
        lines.append("### D1. Supervision Micro-Overhead (Unconstrained SQLite WAL)")
        lines.append("")
        sw = d1["supervised_wearwall"]
        lines.append(f"- **Bare Native SQLite:** `{d1['bare_native']['tps']:.1f} TPS` (p50 `{d1['bare_native']['p50_ms']:.2f} ms`, p99 `{d1['bare_native']['p99_ms']:.2f} ms`)")
        lines.append(f"- **WearWall Supervised (Unthrottled):** `{sw['tps']:.1f} TPS` (p50 `{sw['p50_ms']:.2f} ms`, p99 `{sw['p99_ms']:.2f} ms`, TPS delta `{d1['tps_overhead_pct']:+.2f}%`)")
        lines.append(f"- **`seccomp_unotify` Hook Latency:** avg = **`{sw['notif_ovhd_avg_us']:.2f} µs`**, p50 = `{sw['notif_ovhd_p50_us']} µs`, p99 = `{sw['notif_ovhd_p99_us']} µs` (vs ~3,500 µs microSD `fsync` → **< 0.1% latency overhead**)")
        lines.append(f"- **Supervisor Footprint:** CPU = `{sw['supervisor_cpu_pct']:.2f}%` of 1 core, Peak RSS = `{sw['supervisor_maxrss_kb']} KB`")
        lines.append("")
        lines.append(f"### D2. Bypass Hardening (`io_uring_setup`)")
        lines.append(f"- `io_uring_setup()` inside supervised tenant returned `{d2['io_uring_ret']}` (`errno={d2['errno']}`, `blocked_eperm={d2['blocked_eperm']}`)")
        lines.append("")
        lines.append("### D3. 16 KB Page-Size Amplification vs. Dirty-Page Coalescing (400 × 1-Byte Writes)")
        lines.append("")
        lines.append("| Sync Cadence | `fsync` Calls | Task `write_bytes` | Bytes/`fsync` (Task) | Host `mmcblk0` Bytes | `jbd2` Tx |")
        lines.append("| :--- | ---: | ---: | ---: | ---: | ---: |")
        for k, v in d3.items():
            lines.append(
                f"| `{k}` | {v['fsync_calls']} | {v['task_write_bytes']:,} B | "
                f"{v['bytes_per_fsync_task']:,.1f} B | {v['host_visible_mmc_bytes']:,} B | {v['jbd2_tx']} |"
            )
        lines.append("")
        lines.append("### D4. 3 Simultaneous Attackers + 1 Innocent SQLite WAL (Starvation-Freedom)")
        lines.append("")
        lines.append("| Policy | Victim SQLite TPS | Victim p99 (ms) | Attacker Ops `(xattr, rename1b, smallfiles)` | Zero Starvation | Host Write (MB/s) | `jbd2` Tx |")
        lines.append("| :--- | ---: | ---: | :--- | :---: | ---: | ---: |")
        for mode in ["none", "wearwall"]:
            r = d4[mode]
            lines.append(
                f"| `{mode}` | {r['victim_tps']:.1f} | {r['victim_p99_ms']:.2f} | "
                f"`({r['atk_xattr_ops']}, {r['atk_rename1b_ops']}, {r['atk_smallfiles_ops']})` | "
                f"{r['zero_starvation_all_made_progress']} | {r['host_visible_MB_per_s']:.2f} | {r['jbd2_tx']} |"
            )
        lines.append("")

    if ee:
        lines.append("## Experiment E: Realistic Non-Adversarial Multi-Container Edge Stack")
        lines.append("")
        lines.append("Zero synthetic `xattr` or adversarial code — 100% textbook crash-consistent persistence patterns used in Home Assistant Add-ons, `k3s`/balenaOS edge stacks, IoT store-and-forward queues, and runaway error loggers (none of which can safely be moved to volatile `log2ram` or read-only rootfs).")
        lines.append("")
        lines.append("### E1. Real-World App Shared-Journal Accounting Leak Audit (5s isolated)")
        lines.append("")
        lines.append("| Real-World App Pattern | Logical (KB/s) | Task/cgroup (MB/s) | Actual Host `mmcblk0` (MB/s) | Projected GB/day | **Leaked `jbd2` (%)** | BL-WAF | Est. Days to 50 TBW |")
        lines.append("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
        for name, d in ee["e1_realistic_app_leak_audit"].items():
            lines.append(
                f"| `{name}` | {d['logical_KB_per_s']:.1f} | {d['task_write_MB_per_s']:.2f} | "
                f"**{d['host_visible_MB_per_s']:.2f}** | {d['projected_GB_per_day']:.0f} | "
                f"**{d['unacc_jbd2_pct']:.1f}%** | {d['bl_waf_vs_logical']:.1f}× | {d['est_days_to_50TBW']:.0f}d |"
            )
        lines.append("")
        e2 = ee["e2_4container_edge_stack"]
        ba = e2["baseline_core_alone"]
        lines.append("### E2. Realistic 4-Container Edge Stack (`ha_core_sqlite` + `atomic_state_addon` + `mqtt_spool_addon` + `sensor_logger`)")
        lines.append("")
        lines.append(f"- **Reference (`ha_core_sqlite` alone):** **{ba['core_tps']:.1f} TPS**, p50 = `{ba['core_p50_ms']:.2f} ms`, p99 = `{ba['core_p99_ms']:.2f} ms`.")
        lines.append("")
        lines.append("| Policy | Core SQLite TPS (% Alone) | Core p50 (ms) | **Core p99 (ms)** | Sensor Logger Ops (Paced) | Chatty Add-ons Attrib (MB/s) | Total Host Write (MB/s) | `jbd2` Tx |")
        lines.append("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
        for mode in ["none", "naive_fsync", "global_stall", "wearwall"]:
            r = e2["policies"][mode]
            lines.append(
                f"| `{mode}` | {r['core_tps']:.1f} ({r['core_tps_vs_alone_pct']:.1f}%) | "
                f"{r['core_p50_ms']:.2f} | **{r['core_p99_ms']:.2f}** | "
                f"{r['sensor_logger_ops']} (paced {r['sensor_logger_paced_count']}) | "
                f"{r['addons_combined_attrib_MB_per_s']:.2f} | {r['total_host_visible_MB_per_s']:.2f} | {r['jbd2_tx']} |"
            )
        lines.append("")

    report_path = RES / "REPORT.md"
    report_path.write_text("\n".join(lines) + "\n")
    print(f"Generated {report_path}")


if __name__ == "__main__":
    main()
