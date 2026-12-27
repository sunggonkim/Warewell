# `meta_ext` (Linux 7.4.0 Kernel Extension + BPF `struct_ops` Policies) — Release `v5.0`

Public artifact repository for **`meta_ext`: Decoupling Metadata Admission from Cross-Context Causal Charging via Programmable Kernel Policies** (targeting SOSP '27).

## 1. Repository Layout & Exact `v5.0` LOC Inventory
- **`Warewall-code/kernel/meta_ext_linux74.patch`** — Complete Linux 7.4.0 kernel patch (**2,340 insertions, 27 deletions across 2 new + 43 modified files**):
  - Core `struct_ops` (7 files, **1,232 LOC**): `meta_ext.h` (323), `meta_ext.c` (887), `cgroup.c` (2), `sched.h` (8), `super_types.h` (2), `Kconfig` (9), `Makefile` (1).
  - VFS, `OverlayFS`, `mm`, `io_uring` (13 files, **660 LOC**): `namei.c`, `open.c`, `read_write.c` (pre-admit before `fdget_pos()`/`f_pos_lock`), `sync.c`, `utimes.c`, `xattr.c`, `overlayfs/{copy_up,file,super}.c`, `mm/memory.c`, `io_uring/{io_uring,cancel}.c`, `io_uring_types.h`.
  - `ext4` & `jbd2` (12 files, **262 LOC**): 8 `ext4/*`, 3 `jbd2/*`, `journal-head.h` (0% slab bloat, `128 B`).
  - `XFS` / `F2FS` / `Btrfs` (13 files, **186 LOC**): `xfs_log_cil.c`, 5 `f2fs/*`, 7 `btrfs/*` (including RCU-safe scalar `dev_t` `.meta_backing_dev`).
- **`Warewall-code/meta_ext_bpf/`** — **1,698 LOC** total (`meta_ext_common.h` + `meta_ext_slot_helpers.h` = 660 LOC; 6 verifier-checked atomic-CAS `struct_ops` policies `TailGuard`, `AutoTailGuard`, `WearBudget`, `ElasticFair`, `AppAware-CompactionShield`, `SyncShield` = 694 LOC; `meta_ext_ctl.c` = 330 LOC).
- **`Warewall-code/src/` & `Warewall-code/bpf/`** — Complete userspace **`meta_ext-user`** (`WearWall`, 3,439 LOC C + eBPF) baseline source (`wearwall_gate.c`, `wearwall_shim.c`, `wearwall_fdholder.c`, `wearwall_ebpf_jbd2.h`, `workloads.c`, `wearwall_attrib.bpf.c`, `wearwall_common.h`).
- **`Warewall-code/results/`** — All 28+ raw experimental JSON datasets (ARM64 RPi 5 microSD + bare-metal 24-thread `x86_64` Samsung PM9A1 Gen4 NVMe + 870 EVO SATA SSD + `meta_ext-user` `exp_v17_sosp_bestpaper.json` + `v5.0` dynamic `AutoTailGuard` convergence `exp_meta_ext_v46_autotailguard_dynamic.json`).
- **`Warewall-code/scripts/`** — Reproducible experiment drivers (`run_rpi5_v43_fixes.py`, `run_rpi5_v45_autotailguard_dynamic.py`, `run_phase2_x86_nvme.py`, `run_phase2_v41_fixes.py`, `run_phase2_v42_fixes.py`, `run_v3_3_lockdep_12path.py`, `run_v3_3_unified.py`), static verifier (`verify_prelock_ast.py`), and automated manuscript-vs-JSON consistency auditor (`audit_numbers.py`).
- **`Warewall-Paper/`** — 12-page SOSP '27 LaTeX manuscript (`main.pdf`, all TikZ sources in `Figures/src/`).

## 2. Quick Verification
```bash
# Verify BPF policies build on Linux 7.4.0-meta_ext
make -C Warewall-code/meta_ext_bpf

# Run automated manuscript-vs-JSON & LOC audit
python3 Warewall-code/scripts/audit_numbers.py
```

## 3. License
Dual/Kernel components are licensed under `GPL-2.0-only` (see [`LICENSE`](LICENSE)).
