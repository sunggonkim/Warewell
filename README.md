# `meta_ext`: Extensible Cross-Context Storage Metadata Isolation and Pre-Lock Coalescing (Release `v5.1`)

Public artifact repository for **`meta_ext`** (Linux 7.4.0 kernel extension + 6 `BPF_MAP_TYPE_STRUCT_OPS` policies, targeting SOSP '27).

## 1. Exact `v5.1` Codebase & LOC Inventory
- **Linux 7.4.0 Kernel Patch (`Warewall-code/kernel/meta_ext_linux74.patch`):** **2,340 insertions, 27 deletions across 2 new + 43 modified files (45 files total)**:
  - Core `struct_ops` (7 files, **1,232 LOC**): `meta_ext.h` (323), `meta_ext.c` (887), `cgroup.c` (2), `sched.h` (8), `super_types.h` (2), `Kconfig` (9), `Makefile` (1).
  - VFS, `OverlayFS`, `mm`, `io_uring` (13 files, **660 LOC**): VFS (6 files, 242), `overlayfs/*` (3 files, 43), `mm/memory.c` (58), `io_uring/*` (3 files, 317).
  - `ext4` & `jbd2` (12 files, **262 LOC**): `ext4/*` (8 files, 195), `jbd2/*` (3 files, 64), `journal-head.h` (3, 0% slab bloat, `128 B`).
  - `XFS` / `F2FS` / `Btrfs` (13 files, **186 LOC**): `xfs_log_cil.c` (16), `f2fs/*` (5 files, 76), `btrfs/*` (7 files, 94, RCU-safe scalar `dev_t` `.meta_backing_dev`).
- **eBPF Policies & Control Plane (`Warewall-code/meta_ext_bpf/`):** **1,698 LOC total** (`meta_ext_common.h` 164 + `meta_ext_slot_helpers.h` 510 = **674 LOC** headers; 6 atomic-CAS `struct_ops` policies `TailGuard` 107, `AutoTailGuard` 148, `WearBudget` 131, `ElasticFair` 100, `AppAware` 107, `SyncShield` 101 = **694 LOC**; `meta_ext_ctl.c` = **330 LOC**).
- **Userspace Baseline `meta_ext-user` (`Warewall-code/src/` & `Warewall-code/bpf/`):** **3,439 LOC** core C (`wearwall_gate.c`, `wearwall_shim.c`, `wearwall_fdholder.c`, `wearwall_ebpf_jbd2.h`; 3,802 LOC incl. `bpf/*`, 4,837 LOC incl. `workloads.c`).
- **Raw Experimental Datasets (`Warewall-code/results/`):** **43 raw JSON logs** covering ARM64 RPi 5 microSD and bare-metal 24-thread `x86_64` Samsung PM9A1 PCIe Gen4 NVMe + 870 EVO SATA SSD (including `exp_meta_ext_v50_autotailguard_n3.json`, `exp_meta_ext_v50_m4_gcoal.json`, `exp_meta_ext_v47_lockdep_12path.json`, `exp_meta_ext_v47_btrfs_4fs.json`, `exp_meta_ext_v47_verify.json`, and `exp_meta_ext_phase2_*.json`).
- **Single-SHA Reproduction Manifest:** See [`Warewall-code/REPRODUCE_V51.md`](Warewall-code/REPRODUCE_V51.md) for exact table/figure-to-script/JSON mapping and commands.

## 2. Quick Verification
```bash
make -C Warewall-code/meta_ext_bpf
python3 Warewall-code/scripts/audit_numbers.py
```

## 3. License
Licensed under `GPL-2.0-only` (see [`LICENSE`](LICENSE)).
