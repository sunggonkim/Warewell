# `meta_ext`: Extensible Cross-Context Storage Metadata Isolation and Pre-Lock Coalescing

`meta_ext` is a minimal **2,236-LOC** Linux 7.4.0 kernel extension paired with **6 verifier-checked `BPF_MAP_TYPE_STRUCT_OPS` policies** (`TailGuard`, `AutoTailGuard`, `WearBudget`, `ElasticFair`, `AppAware`, `SyncShield`) that resolves the Shared-Metadata Isolation Trilemma across `ext4/jbd2`, `XFS`, `F2FS`, and `Btrfs`.

## Repository Structure

```text
├── Warewall-code/
│   ├── kernel/
│   │   └── meta_ext_linux74.patch       # Unified 2,236-LOC Linux 7.4.0 kernel patch (44 files, ARM64 + x86_64)
│   ├── meta_ext_bpf/
│   │   ├── meta_ext_common.h            # Shared kernel/BPF/libbpf ABI (META_MAX_SLOTS=4096, META_MAX_DEVS=256)
│   │   ├── meta_ext_slot_helpers.h      # Lockless 2-level slot array, 256-slot linear-probed per-device sharding, bpf_loop settlement
│   │   ├── bpf_tailguard.bpf.c          # Static rate-capped tail-latency guard
│   │   ├── bpf_autotailguard.bpf.c      # Zero-tuning AIMD P99 commit-latency controller
│   │   ├── bpf_wearbudget.bpf.c         # Device-wide flash endurance budget + Tier B bounded-RPO osync
│   │   ├── bpf_elasticfair.bpf.c        # Priority-aware elastic work-conserving fairness
│   │   ├── bpf_appaware.bpf.c           # Intra-container inode-aware WAL vs. temp-file policy
│   │   ├── bpf_syncshield.bpf.c         # Non-destructive anti-starvation fsync storm shield
│   │   └── meta_ext_ctl.c               # libbpf v1.9 userspace controller & atomic BPF_LINK_UPDATE hot-swap
│   ├── scripts/                         # Reproducible benchmark harnesses (ARM64 RPi 5 + x86_64 Gen4 NVMe)
│   └── results/                         # Raw JSON experimental artifacts (Lockdep 12/12, ARM64 unified, x86_64 NVMe, 30-min soak)
└── Warewall-Paper/                      # LaTeX source, TikZ figures, style checker, and compiled 12-page SOSP manuscript
```

## Key Verified Artifacts

| Artifact | File | Summary |
| :--- | :--- | :--- |
| Linux 7.4.0 Kernel Patch | `Warewall-code/kernel/meta_ext_linux74.patch` | 2,236 added / 26 deleted LOC across 45 files; 0% SLUB bloat (`io_kiocb = 256 B`, `jbd2_journal_head = 128 B`) |
| `CONFIG_PROVE_LOCKING=y` Proof | `Warewall-code/results/exp_meta_ext_v3_3_lockdep.json` | 12/12 PASS, `0` lockdep/RCU/atomic-sleep splats, 10,000/10,000 `io_uring` cancel/exit races |
| ARM64 Unified Suite | `Warewall-code/results/exp_meta_ext_v3_3_unified.json` | `tmpfs` `<10 ns`, 1,000/1,000 `dm-log-writes` adversarial crash replays, 4-FS, `etcd`, Docker `overlay2` |
| `x86_64` Gen4 NVMe Suite | `Warewall-code/results/exp_meta_ext_phase2_x86_nvme.json` | i9-12900K + PM9A1 Gen4 NVMe + 870 EVO: 64-cg 7.0k fsync/s, `AutoTailGuard` 2.03x, `AppAware` 171.4x |
| `x86_64` Fair `dm-thin` & 2-SSD A/B | `Warewall-code/results/exp_meta_ext_phase2_v41_fixes.json` | 4-way `dm-thin` (uncapped, `io.max` iso-bg, `TailGuard`, `WearBudget B`), Sharded vs. Unsharded 2-SSD A/B, 300s unprotected soak |
| 30-Min Gen4 NVMe Soak | `Warewall-code/results/exp_meta_ext_phase2_soak_1800s.json` | 501,686 SQLite tx, 9.7322 GiB, live RCU double-buffer rehash (`1,904 -> 435`), 3,630 cgroups reclaimed, 0 slab leak |

## Building & Running (Linux 7.4.0)

```bash
# 1. Apply kernel patch to upstream Linux 7.4.0
cd linux-7.4.0
git apply /path/to/Warewall-code/kernel/meta_ext_linux74.patch
# Enable CONFIG_BPF_SYSCALL=y (meta_ext builds automatically into kernel/bpf/meta_ext.o; optional CONFIG_META_EXT_ABLATION_HOOK=y), then build & boot Linux 7.4.0-meta_ext

# 2. Build BPF struct_ops policies & libbpf controller
cd Warewall-code/meta_ext_bpf
make ARCH=x86    # or ARCH=arm64

# 3. Attach a policy (example: zero-tuning AutoTailGuard with 1 ms target commit SLO)
sudo ./meta_ext_ctl --obj bpf_autotailguard.bpf.o --target-slo-ms 1 \
  --tenant <fg_cgid>:0:0:0:0 --tenant <bg_cgid>:2000:1:0:0
```

## Building the Paper

```bash
cd Warewall-Paper
python3 scripts/check_style.py
pdflatex main.tex && bibtex main && pdflatex main.tex && pdflatex main.tex
```
