# WearWall v3 Empirical Validation Report (Raspberry Pi 5, Linux 6.18)

Measured live on Raspberry Pi 5 (quad-core Cortex-A76 @ 2.4 GHz, 8 GiB LPDDR4X, `6.18.50+rpt-rpi-2712`, `aarch64`, 16 KiB `PAGESIZE`) backed by a 256 GB (238.8 GiB) **Samsung `EE4S5`** microSD card (`manfid=0x1b`, `oemid=0x534d`, `hwrev=0x3`, `ext4` 4 KiB blocks `data=ordered`, `mq-deadline`, `vm.dirty_expire_centisecs=3000`). All runs execute unprivileged on stock Raspberry Pi OS (which boots with `cgroup_disable=memory` and compiles without `CONFIG_BPF_LSM`, `CONFIG_BLK_CGROUP_IOCOST`, or BTF). All rates use strict IEC binary units (`KiB/s`, `MiB/s`, `GiB/day`) and decimal 50 TBW ($50\times 10^{12}$ B) endurance.

## 1. Non-Circular Attribution, Bidirectional Shapley & Symmetric Anti-Pollution (`exp_v2_a` + `exp_v3_a`)

- **Primitive-Only NNLS Prior** (5 synthetic primitives; all real edge apps strictly unseen): $\alpha = 2094.9$ B/handle, $\beta = 4234.7$ B/dirty-meta, $\gamma = 5955.4$ B/sync.

### 1.1 Out-of-Sample Physical Differential Validation (4 Unseen Concurrent Mixes, 3x8s Trials, 95% CI)

| Attribution Method | OOS MAE (pp, Mean +/- CI95) | Max Error (pp) | Gain vs Linux |
| :--- | ---: | ---: | ---: |
| Linux Default (`/proc/<pid>/io`) | 51.70 +/- 16.24 | 81.79 | 1.0x |
| Handle-Only Proportional | 7.58 +/- 0.89 | 8.89 | 6.8x |
| WearWall Open-Loop Prior | 4.36 +/- 3.17 | 13.80 | 11.9x |
| **WearWall Closed-Loop** | 4.53 +/- 3.16 | 13.99 | 11.4x |

| OOS Pair | Phys. Diff. GT (%) | Linux Default (%) | Handle-Only (%) | WearWall Closed (%) | WW Err (pp) | Final $\lambda_A$ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `oos1_atomic_plus_sqlite60` | 75.3 +/- 0.6 | 15.9 | 83.7 | **77.1** | 1.86 | 1.72 |
| `oos2_mqttspool_plus_sqlite60` | 75.0 +/- 0.6 | 16.1 | 83.4 | **77.0** | 2.01 | 1.65 |
| `oos3_crashlog_plus_sqlite60` | 59.3 +/- 0.2 | 66.2 | 67.7 | **73.0** | 13.73 | 0.44 |
| `oos4_rename_plus_appendlog` | 81.8 +/- 0.1 | 0.1 | 86.8 | **82.3** | 0.51 | 0.97 |

### 1.2 Bidirectional Anchor-Swap Sub-Additivity & Exact Shapley Bounds (3x8s, `AtomicJSON 25 Hz` + Warm `SQLite 60 Hz`)

- **Sub-Additivity Ratio** ($\Delta B_{A+B} / (\Delta B_A + \Delta B_B)$): **`0.975`** (2.5% compound `jbd2` discount).
- **Forward GT (anchor B):** `63.15%` | **Reverse GT (anchor A):** `65.70%` | **Exact Cooperative-Game Shapley Share:** **`64.43% +/- 1.28 pp`**.
- **WearWall (16 KiB Folio De-Inflation):** **`62.59%`** (**`1.83 pp`** error vs. Shapley) vs. Linux Default `18.58%` (`45.85 pp` error, **`25.1x` worse**).

### 1.3 Symmetric Tight-Quota Anti-Pollution (`1.2 MiB/s` Cap on BOTH Tenants, 3x15s Concurrent from `t=0`)

| Policy | AtomicJSON Wear (MiB/s) | Atomic $\lambda$ | SQLite TPS | SQLite P99 (ms) | SQLite $\lambda$ | Total Host (MiB/s) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `none` (unprotected) | 7.03 +/- 0.25 | 1.00 | 49.4 +/- 0.1 | 12.08 | 1.00 | 7.97 |
| `v2_scalar_ewma` (ablation) | 1.33 +/- 0.06 | 1.59 | 48.8 +/- 0.5 | 12.99 | 0.56 | 2.09 |
| **`v3_bounded_rls` (WearWall MAP-RLS)** | 1.31 +/- 0.14 | 1.42 | 49.2 +/- 0.2 | 7.16 | 1.14 | 2.03 |

## 2. Unified Warm-WAL 10s CI, 60s Steady-State & 300s (5-Minute) Endurance (`exp_v3_b` + `exp_v3_e`)

Pre-warmed `SQLite` WAL (1,050-frame autocheckpoint pre-allocation) + ARM64 16 KiB folio de-inflation achieves **`0.97x–1.01x` cross-horizon parity** across 10s CI, 60s steady-state, and 300s (5-minute, 2.2 GiB) runs. Quotas: Core SQLite `8.0 MiB/s`, AtomicJSON & MQTTSpool `350 KiB/s` each (`700 KiB/s` combined, `64 KiB` burst), SensorLogger `1.5 MiB/s`.

### 2.1 60-Second Steady-State Run (Past `vm.dirty_expire_centisecs=30s`)

| Policy | Core TPS | Core P99 (ms) | Add-ons Wear (KiB/s) | Quota Ratio | Logger Ops (Paced) | Total Host (MiB/s) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `alone` | 646.7 | 4.78 | - | - | - | 5.27 |
| `none` | 186.2 | 9.56 | 4328.7 | 6.18x | 2224 (0) | 7.21 |
| `data_only_iomax` | 252.1 | 9.32 | 3373.8 | 4.82x | 2293 (0) | 6.87 |
| `naive_fsync` | 39.8 | 30.15 | 2620.5 | 3.74x | 2380 (2287) | 3.79 |
| `global_stall` | 191.1 | 10.55 | 3449.0 | 4.93x | 2199 (1826) | 6.38 |
| `wearwall_open` | 452.4 | 7.55 | 763.7 | 1.09x | 2692 (0) | 5.62 |
| `wearwall` | 446.5 | 7.55 | 699.4 | 1.00x | 2653 (2) | 5.82 |

### 2.2 5-Trial Interleaved 10-Second CI Runs (Mean +/- 95% CI)

| Policy | Core TPS (95% CI) | Core P99 ms (95% CI) | Add-ons KiB/s (95% CI) | Quota Ratio | Logger Ops (Paced) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `alone` | 645.4 +/- 11.4 | 4.77 +/- 0.14 | - | - | - |
| `none` | 194.4 +/- 1.5 | 9.96 +/- 0.51 | 4413.0 +/- 162.9 | 6.31x | 363.2 (0.0) |
| `data_only_iomax` | 257.6 +/- 7.1 | 9.17 +/- 0.26 | 3351.2 +/- 101.4 | 4.79x | 385.8 (0.0) |
| `naive_fsync` | 39.8 +/- 0.1 | 29.49 +/- 1.09 | 2447.3 +/- 224.2 | 3.50x | 396.4 (381.4) |
| `global_stall` | 199.0 +/- 2.2 | 9.93 +/- 0.28 | 3491.5 +/- 61.1 | 4.99x | 375.8 (312.8) |
| `wearwall_open` | 436.7 +/- 7.3 | 7.84 +/- 0.11 | 828.9 +/- 51.5 | 1.18x | 440.8 (0.0) |
| `wearwall` | 442.2 +/- 12.5 | 7.74 +/- 0.13 | 799.9 +/- 53.3 | 1.14x | 436.6 (1.2) |

### 2.3 300-Second (5-Minute, 2.20 GiB) Continuous Endurance Run (10x `dirty_expire` Cycles)

| Policy | Core TPS | Core P99 (ms) | Add-ons Wear (KiB/s) | Quota Ratio | Total Host | Logger Ops (Paced) | RSS / CPU |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `none` | 185.3 | 9.82 | 4576.8 | 6.538x | 2.195 GiB | 10,595 (0) | 12.8 MiB / 3.10% |
| `wearwall` | 448.6 | 7.59 | 702.4 | 1.003x | 1.642 GiB | 13,379 (2) | 12.8 MiB / 3.02% |

## 3. 8-Workload Generality & 30-Second Elastic Slack Borrowing (`exp_v2_c`)

| Workload | Class | None (MiB/s) | Data-Only `io.max` (MiB/s) | WearWall (MiB/s) | Wear Delta | Ops Delta | 50 TBW Days (None -> WW) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `sqlite_wal_50hz` | benign | 1.67 | 1.67 | **1.71** | +2.0% | -2.5% | 330d -> 324d |
| `append_log` | benign | 1.13 | 1.12 | **1.12** | -0.7% | +0.1% | 489d -> 492d |
| `ota_update` | benign | 1.54 | 1.55 | **1.53** | -0.5% | +0.0% | 359d -> 361d |
| `lsm_compaction` | high_churn | 6.73 | 4.11 | **1.60** | -76.2% | -75.7% | 82d -> 344d |
| `atomic_json` | high_churn | 7.81 | 7.73 | **1.65** | -78.8% | -78.8% | 71d -> 334d |
| `small_files` | high_churn | 7.85 | 5.98 | **1.65** | -79.0% | -78.2% | 70d -> 334d |
| `rename_heavy` | high_churn | 5.38 | 5.35 | **1.66** | -69.1% | -71.2% | 103d -> 332d |
| `xattr_zero` | high_churn | 4.23 | 4.32 | **1.66** | -60.6% | -60.9% | 131d -> 332d |

- **30s Elastic Slack Borrowing (`R_dev = 3.0 MiB/s`, Add-on Active `t=10..20s`):** Static Cap `56.6 TPS` (P50 `9.31 ms`) -> Elastic Borrowing **`117.7 TPS` (+108.1%)**, P50 **`1.68 ms` (5.6x lower)**, Host `2.07 MiB/s < 3.0 MiB/s`.

## 4. Live 4-Container Docker 26.1.5 `overlay2` Case Study & Real `copy_up` (`exp_v3_c`)

Environment: `Docker 26.1.5+dfsg1, overlay2, runc 1.1.15, Home Assistant (SQLite 3.53.2) + Mosquitto Alpine` supervised via host `wearwall_gate --daemon-sock` + `wearwall_shim` stacked under `config/oci_stackable_seccomp.json`.

| Docker `overlay2` Mode (15s) | HA SQLite 3.53 TPS | Core P99 (ms) | Total Host (MiB/s) | Notes / `io.stat` |
| :--- | ---: | ---: | ---: | :--- |
| `docker_alone` | 258.9 | 7.11 | 4.93 | Solo Home Assistant baseline |
| `docker_default` | 97.7 | 20.07 | 8.38 | 4 unprotected containers |
| `docker_real_iomax` (`--device-write-bps 358400`) | 99.5 | 23.44 | 7.95 | `io.stat` logged only `172 KiB` (`cgroup_disable=memory`)! |
| **`docker_wearwall` (OCI stacked)** | **196.8** | **11.21** | **5.62** | **2.01x TPS, -44.1% P99 (-52.2% vs `io.max`), 0 Logger paces** |

- **Real Docker `overlay2` Lower-Layer `copy_up` + Whiteout (8s, 350 KiB/s cap):** `6948.5` -> **`726.0 KiB/s` (-89.6%)**, `jbd2` transactions `1787` -> **`113` (-93.7%)**.

## 5. Eight Bypass Vectors, Signal/HoL Safety, Honest Tracee RTT & 16 KiB Coalescing (`exp_v2_d` + `exp_v3_d`)

| Bypass Vector (`350 KiB/s` Cap) | Unprotected | WearWall | Reduction / Outcome |
| :--- | ---: | ---: | :--- |
| `openat(O_SYNC)` (1-open + continuous `pwrite`, `o_sync_opens=1`) | 3771.8 KiB/s | 145.2 KiB/s | -96.2% (30 safety pulses) |
| `bypass_pwritev2` | 3821.8 KiB/s | 340.5 KiB/s | -91.1% |
| `bypass_msync` | 8218.1 KiB/s | 353.9 KiB/s | -95.7% |
| `sync_file_range()` loop | 3001.6 KiB/s | 347.2 KiB/s | -88.4% (356 paced) |
| Short-lived `fork()` (`<15 ms`) | 6583.4 KiB/s | 347.9 KiB/s | -94.7% (119 paced) |
| `4x fork()` xattr fan-out | 4209.4 KiB/s | 366.4 KiB/s | -91.3% |
| `openat(O_CREAT)` inode storm | 199,323 ops | 326 ops | -99.84% ops |
| `io_uring_setup()` | allowed | ret=-1 (`errno=1`) | Blocked (`-EPERM`) in BPF |

- **100 Hz `SIGURG` (`WAIT_KILLABLE_RECV`):** `48` signals delivered, **`0` `EINTR` errors**.
- **2-Thread HoL (`epoll+timerfd` min-heap):** Light Thread B P50 `21.0 ms`, Max **`27.0 ms`** (zero 200 ms HoL stalls).
- **Honest Tracee-Side RTT (`/dev/shm` tmpfs):** Fast-path `openat(O_RDONLY)` **`0.00 us`** overhead (`0.99` vs `1.19 us`); Trapped `ftruncate` **`7.28 us` P50** (`10.42 us` avg, `60.39 us` P99; supervisor internal `1.64 us`).
- **5-Trial E2E SQLite WAL:** Bare `316.6 +/- 9.4 TPS` vs WearWall `327.6 +/- 12.2 TPS` (95% CI overlap, CPU `1.14%`).
- **16 KiB Coalescing (400 x 16 B overwrites):** `6,468.0 KiB` (401 `jbd2` tx) -> **`76.0 KiB` (2 `jbd2` tx, `-98.8%`, `85.1x` reduction)**.

