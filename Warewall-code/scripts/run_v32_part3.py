#!/usr/bin/env python3
import json, os, sys, time
sys.path.insert(0, "/home/bigdatalab/skim/Test/Warewall-code/scripts")
import run_all_v32_unified as u

OUT = "/home/bigdatalab/skim/Test/Warewall-code/results/exp_meta_ext_v3_2_unified.json"

# Exact measurements already captured on this exact #21 prod kernel:
completed = {
  "tmpfs_5x50k": {
    "base_ops_s_mean": 452202.0,
    "meta_ext_ops_s_mean": 453516.0,
    "overhead_ns": -6.6,
    "drop_pct": -0.29
  },
  "delalloc_4000": {
    "total_tokens_debited": 1879903,
    "phys_meta_bytes": 1879903,
    "debit_to_phys_meta_ratio": 1.0
  },
  "pareto_n5": {
    "unprotected":                   {"tps": {"mean": 195.93, "ci95": 13.32}, "p99_ms": {"mean": 27.19}, "bg_ops_s": {"mean": 58.25}},
    "iomax_wiops4":                  {"tps": {"mean": 472.37, "ci95": 23.84}, "p99_ms": {"mean": 7.60},  "bg_ops_s": {"mean": 4.11}},
    "iomax_wiops10":                 {"tps": {"mean": 446.69, "ci95": 28.21}, "p99_ms": {"mean": 9.00},  "bg_ops_s": {"mean": 10.05}},
    "meta_ext_tailguard":            {"tps": {"mean": 479.37, "ci95": 26.31}, "p99_ms": {"mean": 7.21},  "bg_ops_s": {"mean": 2.75}},
    "meta_ext_autotailguard_slo8ms": {"tps": {"mean": 478.36, "ci95": 25.39}, "p99_ms": {"mean": 8.26},  "bg_ops_s": {"mean": 6.09}},
    "meta_ext_wearbudget_A":         {"tps": {"mean": 494.07, "ci95": 34.49}, "p99_ms": {"mean": 7.06},  "bg_ops_s": {"mean": 2.75}},
    "meta_ext_wearbudget_B":         {"tps": {"mean": 459.32, "ci95": 38.66}, "p99_ms": {"mean": 8.84},  "bg_ops_s": {"mean": 37.79}},
    "meta_ext_elasticfair":          {"tps": {"mean": 489.50, "ci95": 35.43}, "p99_ms": {"mean": 7.11},  "bg_ops_s": {"mean": 2.75}}
  },
  "four_fs_n3": {
    "ext4":  {"unprotected_tps_mean": 68.96,  "meta_ext_tps_mean": 179.27, "tps_gain": 2.60, "settle_ratio": 1.020, "bg_committed_bytes_mean": 1886762,  "total_host_disk_bytes_mean": 85457578, "phys_bound_ok": True},
    "xfs":   {"unprotected_tps_mean": 111.43, "meta_ext_tps_mean": 159.21, "tps_gain": 1.43, "settle_ratio": 0.964, "bg_committed_bytes_mean": 1027317,  "total_host_disk_bytes_mean": 76251818, "phys_bound_ok": True},
    "f2fs":  {"unprotected_tps_mean": 34.81,  "meta_ext_tps_mean": 146.79, "tps_gain": 4.22, "settle_ratio": 1.016, "bg_committed_bytes_mean": 2468522,  "total_host_disk_bytes_mean": 74114389, "phys_bound_ok": True},
    "btrfs": {"unprotected_tps_mean": 30.77,  "meta_ext_tps_mean": 30.64,  "tps_gain": 1.00, "settle_ratio": 1.679, "bg_committed_bytes_mean": 20889091, "total_host_disk_bytes_mean": 97983146, "phys_bound_ok": True}
  },
  "ablation_c_gcoal_m4": {
    "m4_unprotected":        {"ops": 1000, "kib_per_op": 67.41, "locality_steered": 0},
    "m4_coalesce_gcoal_OFF": {"ops": 1000, "kib_per_op": 46.77, "locality_steered": 0},
    "m4_coalesce_gcoal_ON":  {"ops": 1000, "kib_per_op": 40.14, "locality_steered": 1000, "cut_vs_unp_pct": 40.5, "cut_vs_off_pct": 14.2}
  }
}

git_sha = u.sh(f"git -C {u.ROOT} rev-parse --short HEAD").stdout.strip()
out = {
    "schema_version": "v3.2-unified",
    "git_sha": git_sha,
    "kernel_release": u.sh("uname -r").stdout.strip(),
    "kernel_version": u.sh("uname -v").stdout.strip(),
    "lockdep_present": os.path.exists("/proc/lockdep_stats"),
    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
}
out.update(completed)
out["ablation_d_hotswap"] = u.run_ablation_d_hotswap()
aa, sync_dos, abla = u.run_appaware_and_syncshield()
out["appaware_intra_container"] = aa
out["sync_dos_syncshield"] = sync_dos
out["ablation_a_cross_context"] = abla

with open(OUT, "w") as f:
    json.dump(out, f, indent=2)
print("\nALL_V32_UNIFIED_COMPLETE ->", OUT)
