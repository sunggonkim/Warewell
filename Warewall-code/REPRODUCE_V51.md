# `meta_ext` Single-SHA Reproduction Manifest (`v5.1`)

| Paper Artifact | Primary Driver Script | Raw JSON Output | Platform & Approx. Time |
| :--- | :--- | :--- | :--- |
| **Table 4 (Kernel/BPF LOC)** | `git diff --numstat` / `audit_numbers.py` | `kernel/meta_ext_linux74.patch` | Any Linux host (<5 s) |
| **§4.1 Lockdep 12/12 PASS** | `scripts/run_v3_3_lockdep_12path.py` | `results/exp_meta_ext_v47_lockdep_12path.json` | ARM64 RPi 5 lockdep (~2.5 m) |
| **§4.1 `io_uring`/`mmap`/`pwritev2`** | `scripts/run_rpi5_v47_verify.py` | `results/exp_meta_ext_v47_verify.json` | ARM64 RPi 5 (~30 s) |
| **Fig 1, 7 & Table 7 (Baselines)** | `scripts/run_v3_3_unified.py` | `results/exp_meta_ext_g7_baselines.json`, `exp_meta_ext_v3_3_unified.json` | ARM64 RPi 5 (~15 m) |
| **Fig 8 & Table 8 (20 Hz Duty)** | `scripts/run_v3_3_unified.py` | `results/exp_meta_ext_extra.json`, `exp_meta_ext_per_tenant_telemetry.json` | ARM64 RPi 5 (~5 m) |
| **Fig 8(c) & Table 9 (4-FS)** | `scripts/run_v3_3_unified.py`, `run_rpi5_v47_btrfs_4fs.py` | `results/exp_meta_ext_v3_3_unified.json`, `exp_meta_ext_v47_btrfs_4fs.json` | ARM64 RPi 5 (~5 m) |
| **Fig 9 & §4.4 (TBW + 1,000 Crash)** | `scripts/run_rpi5_v50_m4_gcoal.py`, `run_rpi5_v43_fixes.py` | `results/exp_meta_ext_v50_m4_gcoal.json`, `exp_meta_ext_v43_rpi5_fixes.json` | ARM64 RPi 5 (~10 m) |
| **Fig 10 (`AutoTailGuard` `n=3`+1 Hz)** | `scripts/run_rpi5_v50_autotailguard_n3_trace.py` | `results/exp_meta_ext_v50_autotailguard_n3.json` | ARM64 RPi 5 (~3.5 m) |
| **Table 10 (`x86_64` NVMe + 2-SSD + `dm-thin` + 30m Soak)** | `scripts/run_phase2_x86_nvme.py`, `run_phase2_v41_fixes.py`, `run_phase2_v42_fixes.py`, `run_phase2_soak_1800s.py` | `results/exp_meta_ext_phase2_*.json` | Bare-metal `x86_64` NVMe (~45 m) |
