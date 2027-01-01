# `meta_ext`: Extensible Cross-Context Storage Metadata Isolation and Pre-Lock Coalescing

Linux 7.4 kernel extension (`+3,037 / -36` LOC across 52 files, 0% hot-path SLUB bloat) and `BPF_MAP_TYPE_STRUCT_OPS` policy framework (`1,873` LOC across 6 hot-swappable policies, shared ABI/helpers, and a `libbpf` control CLI) resolving the **Shared-Metadata Isolation Trilemma** across `ext4`, `XFS`, `F2FS`, `Btrfs`, `OverlayFS`, `io_uring`, and `MAP_SHARED` `mmap`.

---

## Repository Layout

| Path | Contents |
| :--- | :--- |
| [`Warewall-code/kernel/meta_ext_linux74.patch`](Warewall-code/kernel/meta_ext_linux74.patch) | Canonical Linux 7.4 kernel patch (2 new + 50 modified files, `+3,037 / -36` LOC; 0% hot-path SLUB bloat: `journal_head = 128 B`, `io_kiocb = 256 B`, `task_struct = 8,192 B`). |
| [`Warewall-code/meta_ext_bpf/`](Warewall-code/meta_ext_bpf/) | 6 eBPF `struct_ops` policies (`TailGuard`, `AutoTailGuard`, `WearBudget`, `ElasticFair`, `AppAware`, `SyncShield`: `756` LOC), shared lockless slot/ring helpers (`760` LOC), `meta_ext_ctl` (`357` LOC), and `bench_meta_ext`. |
| [`Warewall-code/src/`](Warewall-code/src/) & [`Warewall-code/bench/`](Warewall-code/bench/) | Stock-kernel `Userspace` (`seccomp_unotify`) baseline (`3,439` LOC: `wearwall_gate.c`, `wearwall_ebpf_jbd2.h`, `wearwall_fdholder.c`, `wearwall_shim.c`), shared C workloads (`workloads.c`), and `sqlite_victim.py`. |
| [`Warewall-code/scripts/`](Warewall-code/scripts/) | Active benchmark, crash-replay (`dm-log-writes`), dual-arch Lockdep, and parity-audit scripts backing every table and figure in the paper. |
| [`Warewall-code/results/`](Warewall-code/results/) | Frozen JSON datasets (`v9.0_frozen/` + Phase-2 `x86_64` NVMe soak/calibration JSONs) backing all manuscript numbers. |
| [`Warewall-Paper/`](Warewall-Paper/) | 15-page SOSP manuscript (`12` body pages + `3` references, `main.pdf`), LaTeX sources, and TikZ/matplotlib figure generators (`Figures/`). |

---

## Quick Build & Verification

### 1. Apply Kernel Patch (Linux 7.4)
```bash
git apply Warewall-code/kernel/meta_ext_linux74.patch
```
- **Production build:** `CONFIG_LOCKDEP=n`, `CONFIG_BPF_SYSCALL=y`, `CONFIG_DEBUG_INFO_BTF=y`, `CONFIG_CGROUP_WRITEBACK=y`, `CONFIG_BLK_CGROUP_IOCOST=y`, `CONFIG_DM_LOG_WRITES=m`, `CONFIG_DM_THIN_PROVISIONING=m`.
- **Lockdep debug build:** enable `CONFIG_PROVE_LOCKING=y`, `CONFIG_DEBUG_ATOMIC_SLEEP=y`, `CONFIG_PROVE_RCU=y`.

### 2. Build eBPF Policies, Control CLI, and Userspace Baseline
```bash
make -C Warewall-code/meta_ext_bpf          # builds 6 *.bpf.o, meta_ext_ctl, bench_meta_ext (0 warnings)
make -C Warewall-code                       # builds Userspace seccomp baseline + C workload binaries
```

### 3. Rebuild Paper & Figures
```bash
make -C Warewall-Paper figs                 # regenerates all TikZ & matplotlib subfigures
make -C Warewall-Paper main.pdf             # builds 15-page anonymous UTC PDF (0 overfull hbox)
```

---

## Key Verified Results

- **Zero-Lock & Dual-Arch Lockdep Safety:** 36 zero-lock pre-admission hooks (`32 VFS`, `1 OverlayFS`, `2 mm`, `1 io_uring`) + per-task 64 KiB-sampled buffered `write`/`writev`/`pwrite64`/`pwritev`/`sendfile`/`copy_file_range`/`splice` & `io_uring` `WRITE*` `delalloc` guards + lock-free per-slot virtual pacing clock + live-cgroup `slot_bind` validation (`-ENOENT`) + `SyncShield` root-cgroup daemon exemption; **0 lockdep violations / 0 `dmesg` splats** across ARM64 (`14/14 + 5/5 + 3/3` incl. native Cortex-A76 KVM `ext4`/`XFS`/`F2FS` `kworker`, `AppAware` `VACUUM`/`pg_wal`, all 5 buffered write paths, and `io_uring` `AT_FDCWD`/`SQPOLL`/virtual clock) and 24-thread `x86_64` (`9/9 + 3/3`), plus `6/6 + 4/4` concurrency suites on both architectures.
- **Fast-Path & Attribution Overhead:** `+2.31 ns` bare-metal ARM64 (`+3.49 ns` KVM) and `+1.41 ns` `x86_64` (`performance` governor, `16.57M/s`) `tmpfs` `fdatasync` bypass (vs. `4.28–5.89 µs` ARM64 `seccomp_unotify`), `0 B` conservation error across `kworker` + home-WB ledger, `59,869.8 fsync/s` across 64 concurrent cgroups (`6,917` commits), and `3.97×` (`-83.8%` P99, `n=3`) over 15 ms post-entry `jbd2` delay.
- **ARM64 MicroSD (`n=3` / `n=5` interleaved, ±95% CI):**
  - Saturated 4-tenant `SQLite` (`n=3×30 s`): `TailGuard` **489.3 ± 35.1 TPS (3.11×)**, **7.05 ± 0.36 ms P99 (-82.8%)**; 1 s `meta_ext-RPO` dominates `io.max w20` on all four metrics (`466.5 TPS`, `7.15 ms`, `41.3 bg/s`, `6.55 MiB/s`).
  - Matched-rate Pareto (`n=5×20 s`): strict-POSIX `meta_ext` tightens P99 variance **3.3–6.5×** vs. `io.max w4`; same-session equal-RPO (`n=5×15 s`, single kernel) cuts P99 **-12.1%** (`7.47 ± 0.19` vs. `8.49 ± 0.59 ms`, Welch `p = 0.0063`, `3.1×` tighter CI) vs. userspace 500 ms-batched `io.max w20`.
  - Structural isolation where data-IOPS proxies fail: `ZeroXattr` **1.86× vs. `w4` (1.82× vs. Linux)**, intra-cgroup `AppAware` **241.5×** (and **145.7×** across live `SQLite VACUUM INTO` & `pg_wal` rotation via `META_CFG_F_DIR_EXEMPT`), `SyncShield` **2.81–3.08×**, Docker 26.1.5 `overlay2` **4.14×** (`n=3`, `p = 3.3×10⁻⁵`), 4-client `PostgreSQL 17` **3.32×** / **-79.4% P99** (`n=5`, `p = 7.7×10⁻⁵`).
- **`x86_64` Native Zero-Loop SATA (`/dev/sda`, 60 s SLC preconditioned) & NVMe:** Strict-POSIX `TailGuard` **745.7 TPS / 3.47 ms P99**, 500 ms `meta_ext-RPO` **748.3 TPS / 3.44 ms / 45.6 bg/s / 7.22 MiB/s** (Pareto-dominating `w20` in the same `n=5×30 s` session), 16-thread storm **1.91×** without `pids.max`, pure buffered `write(2)` `delalloc` **4.15×** (`-38.0%` P99), 4-FS acceleration on both architectures (`1.37–4.97×` ARM64; `1.58–2.91×` `x86_64`).
- **Open-Loop Host Writes & Crash Consistency:** Strict-POSIX $G_{\text{coal}}$ cuts multi-writer writes **24.0–40.5%** (`p = 1.1×10⁻⁵`), opt-in `meta_ext-RPO` cuts **3.73–8.10×** (suppressing `1.995` `fsync(file)+fsync(dir)` calls/op while forcing 100% sync on non-dir `i_nlink != 1` and cross-dir renames) and passes **1,000/1,000** single-tenant + **300/300** mixed `dm-log-writes` crash replays (`e2fsck -fn = 0`, `300/300 SQLite integrity_check = ok`).

---

## License

Licensed under `GPL-2.0-only` (see [`LICENSE`](LICENSE)).
