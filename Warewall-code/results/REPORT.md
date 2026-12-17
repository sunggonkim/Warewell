# WearWall v2 Empirical Validation Report (Raspberry Pi 5, Linux 6.18)

Measured live on Raspberry Pi 5 (quad-core Cortex-A76 @ 2.4 GHz, 8 GiB LPDDR4X, `6.18.50+rpt-rpi-2712`, `aarch64`, 16 KiB `PAGESIZE`) backed by a 256 GB (238.8 GiB) **Samsung `EE4S5`** microSD card (`manfid=0x1b`, `oemid=0x534d`, `hwrev=0x3`, `ext4` 4 KiB blocks `data=ordered`, `mq-deadline`, `vm.dirty_expire_centisecs=3000`). All rates use strict IEC binary units (`KiB/s`, `MiB/s`, `GiB/day`) and decimal 50 TBW ($50\times 10^{12}$ B) endurance.

## Experiment v2-A: Non-Circular Out-of-Sample Attribution (Physical Differential GT)

- **Primitive-Only NNLS Prior** (5 primitives; real edge apps strictly unseen): $\alpha = 2094.9$ B/handle, $\beta = 4234.7$ B/dirty-meta, $\gamma = 5955.4$ B/sync.

### Overall Out-of-Sample Share MAE (4 Unseen Concurrent Mixes, 3x8s Trials, 95% CI)

| Attribution Method | OOS MAE (pp, Mean +/- CI95) | Max Error (pp) | Gain vs Linux |
| :--- | ---: | ---: | ---: |
| Linux Default (`/proc/<pid>/io`) | 51.70 +/- 16.24 | 81.79 | 1.0x |
| Handle-Only Proportional | 7.58 +/- 0.89 | 8.89 | 6.8x |
| WearWall Open-Loop Prior | 4.36 +/- 3.17 | 13.80 | 11.9x |
| **WearWall Closed-Loop (EWMA)** | 4.53 +/- 3.16 | 13.99 | 11.4x |

### Per-Pair Physical Differential Validation

| OOS Pair | Phys. Diff. GT (%) | Linux Default (%) | Handle-Only (%) | WearWall Closed (%) | WW Err (pp) | Final $\lambda_A$ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `oos1_atomic_plus_sqlite60` | 75.3 +/- 0.6 | 15.9 | 83.7 | **77.1** | 1.86 | 1.72 |
| `oos2_mqttspool_plus_sqlite60` | 75.0 +/- 0.6 | 16.1 | 83.4 | **77.0** | 2.01 | 1.65 |
| `oos3_crashlog_plus_sqlite60` | 59.3 +/- 0.2 | 66.2 | 67.7 | **73.0** | 13.73 | 0.44 |
| `oos4_rename_plus_appendlog` | 81.8 +/- 0.1 | 0.1 | 86.8 | **82.3** | 0.51 | 0.97 |

## Experiment v2-B: 60-Second Steady-State & 5-Trial CI 4-Container Edge Stack

Unified host-visible quotas: Core SQLite `8.0 MiB/s` (`512 KiB` burst), AtomicJSON & MQTTSpool `350 KiB/s` each (`700 KiB/s` combined, `64 KiB` burst), SensorLogger `1.5 MiB/s` (`256 KiB` burst).

### B1. 60-Second Steady-State Run (Past `vm.dirty_expire_centisecs=30s` & `ext4` Checkpointing)

| Policy | Core TPS | Core P99 (ms) | Add-ons Wear (KiB/s) | Quota Ratio | Logger Ops (Paced) | Total Host (MiB/s) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `alone` | 618.0 | 5.99 | - | - | - | 5.35 |
| `none` | 164.0 | 16.94 | 3013.7 | 4.31x | 2183 (0) | 7.30 |
| `data_only_iomax` | 227.5 | 15.31 | 2120.5 | 3.03x | 2292 (0) | 7.04 |
| `naive_fsync` | 39.9 | 32.97 | 2190.3 | 3.13x | 2388 (2326) | 4.03 |
| `global_stall` | 168.6 | 19.37 | 2213.6 | 3.16x | 2204 (1698) | 6.56 |
| `wearwall_open` | 421.9 | 8.91 | 409.2 | 0.58x | 2673 (0) | 5.65 |
| `wearwall` | 323.6 | 9.96 | 699.1 | 1.00x | 2496 (0) | 6.39 |

### B2. 5-Trial Interleaved 10-Second Runs (Mean +/- 95% CI)

| Policy | Core TPS (95% CI) | Core P99 ms (95% CI) | Add-ons KiB/s (95% CI) | Logger Ops (Paced) |
| :--- | ---: | ---: | ---: | ---: |
| `alone` | 451.0 +/- 4.2 | 7.11 +/- 0.17 | - | - |
| `none` | 75.5 +/- 4.1 | 24.06 +/- 2.16 | 5269.7 +/- 144.8 | 381.4 (0.0) |
| `data_only_iomax` | 108.2 +/- 7.8 | 20.29 +/- 1.50 | 3814.3 +/- 77.9 | 394.0 (0.0) |
| `naive_fsync` | 39.9 +/- 0.0 | 36.72 +/- 1.68 | 2530.9 +/- 216.5 | 396.8 (374.4) |
| `global_stall` | 81.7 +/- 1.9 | 26.44 +/- 7.90 | 4238.7 +/- 116.4 | 384.0 (239.6) |
| `wearwall_open` | 272.6 +/- 11.9 | 13.96 +/- 2.45 | 902.0 +/- 18.0 | 430.2 (0.0) |
| `wearwall` | 235.1 +/- 8.7 | 12.75 +/- 1.51 | 695.8 +/- 5.3 | 422.4 (0.0) |

## Experiment v2-C: 8-Workload Generality & 30s Elastic Slack Borrowing

### C1. 8-Workload Matrix (3 Trials Each, `1.50 MiB/s` Cap + `1.0 MiB` Burst = `1.67 MiB/s` Ceiling)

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

### C2. 30-Second Elastic Slack Borrowing (`R_dev = 3.0 MiB/s`, Phased Add-on Active `t=10..20s`)

- **Static Cap (`1.5 MiB/s` fixed):** SQLite `56.6 TPS` (`1698 ops`, P50 `9.31 ms`, Host `1.35 MiB/s`)
- **Elastic Slack Borrowing:** SQLite **`117.7 TPS`** (**+108.1%**, `3534 ops`, P50 `1.68 ms`, Host `2.07 MiB/s`)

## Experiment v2-D: Bypass Hardening, Signal/HoL Safety, Honest Tracee RTT, Sensitivity & 16 KiB Coalescing

### D1. 6 Bypass Vectors (`350 KiB/s` Quota)

| Bypass Vector | Unprotected | WearWall | Reduction / Outcome |
| :--- | ---: | ---: | :--- |
| `bypass_o_sync` | 3838.2 KiB/s | 185.8 KiB/s | -95.2% |
| `bypass_pwritev2` | 3821.8 KiB/s | 340.5 KiB/s | -91.1% |
| `bypass_msync` | 8218.1 KiB/s | 353.9 KiB/s | -95.7% |
| `multiproc_xattr` | 4209.4 KiB/s | 366.4 KiB/s | -91.3% |
| `bypass_open_creat` | 199,323 ops | 326 ops | -99.84% ops |
| `io_uring_setup` | allowed | ret=-1 (`errno=1`) | Blocked (`-EPERM`) in BPF |

### D2. Signal Safety (`SIGURG`) & Multi-Thread Async Concurrency

- **100 Hz `SIGURG` (`WAIT_KILLABLE_RECV`):** `48` signals delivered, **`0` `EINTR` errors**.
- **2-Thread HoL Test (`epoll+timerfd` min-heap):** Heavy Thread A paced across `724` ops; Light Thread B completed `94` ops at P50 `21.0 ms`, P99 **`27.0 ms`**, Max `27.0 ms` (zero 200 ms HoL stalls).

### D3. Honest Tracee-Side RTT (`/dev/shm` tmpfs) & 5-Trial E2E SQLite

- **Fast-Path `openat(O_RDONLY)`:** Bare `1.19 us` (P50 `1.18 us`) vs WearWall `0.99 us` (P50 `0.99 us`) -> **0.00 us overhead**.
- **Intercepted `ftruncate` (Tracee-Side RTT):** Bare `0.67 us` vs WearWall **`7.28 us` P50** (`10.42 us` avg, `29.99 us` P95, `60.39 us` P99; supervisor internal `1.64 us`).
- **5-Trial E2E SQLite WAL:** Bare `316.6 +/- 9.4 TPS` (P99 `7.24 ms`) vs WearWall `327.6 +/- 12.2 TPS` (P99 `7.18 ms`, supervisor CPU `1.14%`).

### D5. 16 KiB Page-Size Coalescing (400 x 16 B Overwrites)

| Batch Size | `fsync` Calls | Host Write (KiB) | `jbd2` Tx |
| :--- | ---: | ---: | ---: |
| `batch_1` | 400 | 6,468.0 | 401 |
| `batch_10` | 40 | 708.0 | 41 |
| `batch_100` | 4 | 116.0 | 5 |
| `batch_400` | 1 | 76.0 | 2 |

