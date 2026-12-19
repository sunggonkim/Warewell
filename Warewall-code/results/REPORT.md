# WearWall v6 Empirical Validation Report (Raspberry Pi 5, Linux 6.18)

Measured live on Raspberry Pi 5 (quad-core Cortex-A76 @ 2.4 GHz, 8 GiB LPDDR4X, `6.18.50+rpt-rpi-2712`, `aarch64`, 16 KiB `PAGESIZE`) backed by a 256 GB (238.8 GiB) **Samsung `EE4S5`** microSD card (`manfid=0x1b`, `oemid=0x534d`, `hwrev=0x3`, `ext4` 4 KiB blocks `data=ordered`, `mq-deadline`, `vm.dirty_expire_centisecs=3000`). All rates use strict IEC binary units (`KiB/s`, `MiB/s`, `GiB/day`); 50 TBW ($50\times 10^{12}$ B) day figures are illustrative host-write projections conditional on vendor host-write ratings and $\text{WAF}_{\text{FTL}}=1$.

## 0A. WearWall v6 Unified Final-Binary Validation (SOSP / FAST Hardening Suite)

- **Unified v6 300-Second Run (`exp_v6_a`):** `none` `190.2 TPS` (`P99 15.82 ms`, `2.141 GiB`, solo-inferred add-ons `5232.8 KiB/s`) -> **`wearwall_v6` `474.6 TPS` (`2.50x`, `P99 7.38 ms`, `-53.4%`)**, ledger **`699.8 KiB/s` (`99.97%` of 700 cap; exact recurrence identity `105177.4 vs 105190.4 KiB = 0.012%`, `clipped=0 KiB`, `forced=14`)**, solo-inferred add-ons **`412.6 / 419.8 KiB/s` (`-84.1%`)**, paced add-on latency `Atom P50/P99 = 173.1/499.1 ms`, `1.676 GiB` (`-21.7%`, drain `0.025%`), `84,951 tx/GiB` (`3.19x`), RSS flat `12.25 MiB`, CPU `2.91%` (1-core).
- **Unified v6 Live 4-Container Docker `overlay2` (`exp_v6_a`):** Alone `268.5 TPS` (`7.48 ms`) -> Default `87.3 TPS` (`62.87 ms`) -> **`docker_wearwall_v6` `182.3 TPS` (`2.09x` vs default, `2.04x` vs API `io.max`), `P99 11.36 ms` (`-81.9%` vs default, `-55.1%` vs API), add-on ops `-85.6%` (`P50 168.1 ms`, `P99 868.6 ms`)**.
- **5x20s Interleaved Matched-Rate Oracle (`exp_v6_b`):** Oracle `453.4 +/- 24.8 TPS` vs WearWall `441.6 +/- 21.5 TPS` — **Paired Diff $\Delta$TPS = `-11.8 +/- 33.1`, $\Delta$P99 = `-0.14 +/- 0.29 ms`** (both 95% CIs include zero); paced app cost `AtomicJSON P50/P99 = 183.1/433.3 ms`.
- **Partial-Donor + Simultaneous-Wakeup + Unallocated-Reserve Elastic (`exp_v6_c`):** Across all 600 50 ms epochs (**`122` partial-donor epochs**), **`max_50ms_sumQ = 3072.0 KiB/s <= 3,072.0`**, SQLite **`+52.7%`** (`126.3 -> 192.9 TPS`, P99 `-36.5%`), simultaneous-wakeup 1s peak **`3.05 MiB/s` (`+1.7%`)**.
- **Concurrent Async Buffered Writer (`1 MiB/s`, NO `fsync`) + `AtomicJSON` (`350 KiB/s`, `exp_v6_c`):** Sync-only immediate subtraction caps actual `mmcblk0` host writes to **`0.34 MiB/s` (`348 KiB/s`)**, ledger **`347.0 KiB/s`** (solo-inferred `387.3 KiB/s`, vs `0.78 MiB/s` = `2.25x` leak before sync-only guard).
- **Matched-Window Asymmetric 3-Pair Shapley (`exp_v6_d`):** **Open-Loop `1.53 pp`**, **Closed-Loop `2.12 pp`** vs Linux `34.12 pp` (**`16.1x–22.3x` lower**).
- **Loaded Tracee-Side RTT (`N=1 -> 32`, `exp_v6_d`):** Supervisor-internal stays `1–2 us` P50 (`3–7 us` P99), while loaded tracee-side `/dev/shm ftruncate` RTT scales gently from **`14.0` to `23.0 us` P50** (`P99 50.0 -> 94.0 us`), CPU **`12.68%` (1-core) / `3.17%` (4-core)**, RSS flat **`12.8 MiB`**.

## 0. v5 Independent Per-Tenant Quota Verification, Matched-Rate Oracle & Factorial Ablation

- **Solo Physical Costs (incl. post-`sync()` drain, 3x8s):** `AtomicJSON` = `80.27 +/- 0.30 KiB/op` (drain `0.26%`), `MQTTSpool` = `81.25 +/- 3.12 KiB/op` (drain `0.88%`).

### 0.1 Independent 60s Per-Add-On Verification (`exp_v5_a`, Cap = `350 KiB/s` Each)

| Policy (60s) | Core SQLite TPS (P99) | Indep. AtomicJSON | Indep. MQTTSpool | Ledger Combined | Post-`sync` Drain | 1s Peak | Re-deferred | Clipped Debt |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `none` | 184.9 (22.56 ms) | 2445.1 (6.99x) | 2481.5 (7.09x) | 5080.9 KiB/s | 228 KiB (0.05%) | 9.92 MiB/s | 0 | 0 KiB |
| `data_only_iomax` | 197.7 (9.85 ms) | 2637.5 (7.54x) | 2668.1 (7.62x) | 5317.5 KiB/s | 292 KiB (0.06%) | 10.98 MiB/s | 0 | 0 KiB |
| **`wearwall`** | **487.0 (7.15 ms)** | **365.7 (1.04x)** | **379.6 (1.08x)** | 726.3 KiB/s | 328 KiB (0.09%) | 9.16 MiB/s | 840 | 1667 KiB |

- **Matched-Rate Oracle Baseline (`3x15s`, `AtomicJSON 4.56 Hz` + `MQTTSpool 4.67 Hz`):** In-app Oracle `461.1 +/- 26.7 TPS` (`P99 7.58 +/- 0.27 ms`) vs. **WearWall v5 `472.8 +/- 67.6 TPS` (`P99 7.16 +/- 0.60 ms`)** — statistically equivalent without application changes.

### 0.2 Five-Variant Factorial Ablation (`exp_v5_b`, `2x15s`, Cap = `700 KiB/s` Combined)

| Variant | SQLite TPS | P99 (ms) | Indep. Add-ons (KiB/s) | Indep. vs. Cap | Ledger (KiB/s) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `1_open_raw` | 430.1 | 8.10 | 1536.1 | +119.5% | 979.0 |
| `2_open_folio` | 437.6 | 7.75 | 1537.1 | +119.6% | 1832.9 |
| `3_rls_no_residual` | 450.0 | 7.54 | 980.8 | +40.2% | 1172.8 |
| `4_closed_no_folio` | 437.0 | 7.48 | 844.7 | +20.7% | 773.9 |
| **`5_full_wearwall`** | **499.9** | **7.10** | **642.6** | **-8.2%** | 740.2 |

### 0.3 Expanded 3-Pair Strictly-Unseen 15s Bidirectional Shapley (`exp_v5_c`, 3x15s)

| Unseen Pair (3x15s) | Sub-add. | Shapley Ref (95% CI) | WearWall v5 (95% CI) | WW Err | Linux Err |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `pair1_atomic20_sqlite60` | 1.001 | 65.1 +/- 0.2% (+/-0.1 pp) | **69.4 +/- 0.4%** | **4.29 pp** | 47.32 pp |
| `pair2_mqtt25_sqlite60` | 0.989 | 70.4 +/- 0.1% (+/-0.6 pp) | **72.3 +/- 0.2%** | **1.88 pp** | 49.22 pp |
| `pair3_atomic20_mqtt20` | 0.908 | 50.1 +/- 0.0% (+/-5.0 pp) | **50.6 +/- 1.8%** | **0.92 pp** | 0.10 pp |

- **3-Pair Mean Error vs. Shapley:** WearWall **`2.36 pp`** vs. Linux Default `32.21 pp` (**13.6x lower**).

### 0.4 Strict-Conservation Elastic Borrowing & 1-to-32 Multi-Tenant Scaling (`exp_v5_d`)

- **Strict-Conservation Elastic Borrowing (`30s`, $R_{\text{dev}} = 3.0$ MiB/s = `3,072 KiB/s`):** `static_cap` `204.5 TPS` (`P99 101.4 ms`, avg `2.22 MiB/s`) -> **`strict_elastic_v5` `297.9 TPS` (`+45.7%`, `P99 51.1 ms`, avg `2.97 MiB/s <= 3.00`, `max_sum_Q = 3072.0 KiB/s`, 1s wakeup peak `3.28 MiB/s`)**.

| Concurrent Containers $N$ | Benign P50 / P99 (`us`) | Benign Paced | Sum Max Heap | Re-deferrals | Supervisor CPU | RSS (MiB) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `1` | `1 / 3 us` | `0` | `0` | `0` | `0.77%` | `12.8` |
| `4` | `2 / 6 us` | `0` | `2` | `78` | `2.31%` | `12.8` |
| `8` | `1 / 9 us` | `0` | `5` | `135` | `4.02%` | `12.8` |
| `16` | `2 / 54 us` | `0` | `9` | `266` | `6.84%` | `12.8` |
| `32` | `2 / 57 us` | `0` | `16` | `534` | `12.65%` | `12.8` |

## 1. Covariance-Gated MAP-RLS Convergence Proof (`exp_v4_rls_sim_proof.json`)

Unified clamp `[0.05, 3.5]`; conditional shrinkage $\eta_i = 0.0005 + 0.006 [\max(0, P_{ii}-0.02)/0.48]^2$ eliminates v3's 22%–29% fixed-shrinkage (`0.03`) bias while preserving symmetric collinear fallback:

| Scenario (200 Epochs) | True $k_{\text{true}}$ | v3 Fixed Shrink (`0.03`) | **v4 Cov-Gated MAP-RLS** | v4 Final $P_{ii}$ |
| :--- | :--- | :--- | :--- | :--- |
| `1_orthogonal_2_0` | `[2.0, 0.0]` | `[1.7734, 0.25]` | **`[1.9932, 0.05]`** | `[0.0488, 0.0449]` |
| `2_varying_2_0` | `[2.0, 0.0]` | `[1.4381, 0.5756]` | **`[1.9635, 0.0505]`** | `[0.0726, 0.0783]` |
| `3_asymmetric_2.89_0.60` | `[2.89, 0.6]` | `[2.0415, 1.1075]` | **`[2.8409, 0.6374]`** | `[0.0979, 0.1115]` |
| `4_pure_collinear_const` | `[2.89, 0.6]` | `[1.5553, 1.5553]` | **`[1.5652, 1.5652]`** | `[0.5, 0.5]` |
| `5_collinear_addons_1.10_1.10` | `[1.1, 1.1]` | `[1.0788, 1.072]` | **`[1.0843, 1.0672]`** | `[0.5, 0.5]` |

## 2. Non-Circular Attribution, Bidirectional Shapley, Anti-Pollution & Socket `wchar` Stress

- **OOS Physical Differential MAE (4 unseen mixes, 3x8s):** Linux Default `51.70 +/- 16.24 pp` -> Handle-Only `7.58 pp` -> **WearWall `4.53 +/- 3.16 pp` (11.4x gain)**.
- **Bidirectional Anchor-Swap Shapley (`AtomicJSON 25 Hz` + Warm `SQLite 60 Hz`):** Sub-additivity `0.975`, Exact Shapley `64.43% +/- 1.28 pp`, **WearWall `62.59%` (`1.83 pp` error)** vs. Linux `18.58%` (`45.85 pp`, 25.1x worse).

### 2.1 Live Symmetric Tight-Quota Anti-Pollution (`1.2 MiB/s` Cap on BOTH, 3x15s from `t=0`)

| Policy | AtomicJSON Wear (MiB/s) | Atomic $\lambda$ | SQLite TPS | SQLite P99 (ms) | Total Host (MiB/s) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `none` | 6.94 +/- 0.76 | 1.00 | 49.2 | 23.66 | 7.86 |
| `v2_scalar_ewma` | 1.37 +/- 0.09 | 1.69 | 48.9 | 6.47 | 2.04 |
| **`v4_cov_gated_rls`** | 1.33 +/- 0.15 | 2.01 | 49.0 | 6.75 | 1.98 |

### 2.2 Live `20 MiB/s` TCP + Pipe `/proc/io wchar` Contamination Stress Test (3x12s, `AtomicJSON 350 KiB/s` + Warm `SQLite 50 Hz`)

| Mode | AtomicJSON Ops | Total Host (MiB/s) | SQLite TPS / P99 | Guarded Epochs (of 240) |
| :--- | ---: | ---: | ---: | ---: |
| `none` | 1217 | **7.94 +/- 0.08** | 49.5 / 10.51 ms | 235.0 |
| `naive_wchar_no_guard` (v3 ablation) | 130 | **1.54 +/- 0.07** | 49.4 / 6.15 ms | 0.0 |
| **`v4_socket_guarded`** | 70 | **1.15 +/- 0.14** | 49.4 / 5.40 ms | 234.3 |

## 3. Unified Warm-WAL 10s CI, 60s Steady-State, 300s Endurance & Strict $R_{\text{dev}}$

### 3.1 60s Steady-State (`exp_v3_b`) & v4 Covariance-Gated 60s Check (`exp_v4_d`)

| Policy (60s) | Core TPS | Core P99 (ms) | Add-ons (KiB/s) | Quota Ratio | Logger Ops (Paced) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `alone` | 646.7 | 4.78 | - | - | - |
| `none` | 186.2 | 9.56 | 4328.7 | 6.18x | 2224 (0) |
| `data_only_iomax` | 252.1 | 9.32 | 3373.8 | 4.82x | 2293 (0) |
| `naive_fsync` | 39.8 | 30.15 | 2620.5 | 3.74x | 2380 (2287) |
| `global_stall` | 191.1 | 10.55 | 3449.0 | 4.93x | 2199 (1826) |
| `wearwall_open` | 452.4 | 7.55 | 763.7 | 1.09x | 2692 (0) |
| `wearwall` | 446.5 | 7.55 | 699.4 | 1.00x | 2653 (2) |
| **`wearwall_v4` (cov-gated)** | **430.9** | **7.59** | **730.3** | **1.043x** | **2487 (0)** |

### 3.2 300-Second (5-Minute, 2.20 GiB) Endurance & Productive-Write Efficiency (`exp_v3_e`)

- **Unprotected (`none`):** Total `2.195 GiB` (`7.48 MiB/s`, 50 TBW total life `73.7 d`), Add-ons `4,576.8 KiB/s` (**59.7%** of host writes), Productive share **40.3%**, SQLite `185.3 TPS` (`9.82 ms` P99).
- **WearWall (Core-Priority Mode):** Add-on wear **`-84.7%`** (`702.4 KiB/s`, `1.003x` quota), Total host writes **`-25.2%`** (`1.642 GiB`, 50 TBW total life `98.6 d`, `+33.8%`), **Productive write share `40.3% -> 87.8%` (`3.24x` more SQLite tx/GiB)**, SQLite **`448.6 TPS` (`2.42x`)**, RSS flat `13.1 MiB`, CPU `3.02%`. *(Scope: 2.20 GiB = 0.92% of card capacity, validating 10x `dirty_expire` checkpoint stability & zero RSS leak.)*
- **Strict Total-Device Cap ($R_{\text{dev}} = 1.50$ MiB/s, 15s, `exp_v4_b`):** Total host writes `7.74` -> **`2.15 MiB/s` (-72.2%)**, extending total 50 TBW card life **`3.60x`** (`71.3d` -> **`256.9d`**) while lifting DB efficiency **`2.69x`** (`25,712` -> **`69,217 tx/GiB`**).

## 4. Live 4-Container Docker 26.1.5 `overlay2` & Three-Tier `io.max` Forensics (`exp_v4_c` + `exp_v3_c`)

- **Tier 1 (`docker/cli #5321`):** Debian 13 `docker 26.1.5+dfsg1` CLI sends `BlkioDeviceWriteBps=[]` for `--device-write-bps`.
- **Tier 2 (Docker Engine API genuine `179:0 wbps=358400` in `/sys/fs/cgroup/io.max` on stock RPi OS `cgroup_disable=memory`):** `O_DIRECT` (`dd oflag=direct`) throttles cleanly to **`360.9 KiB/s`** (`io.stat wbytes=1,048,576`), whereas buffered `fsync` (`dd conv=fsync`) escapes at **`61.9 MiB/s`** (`io.stat: 0 B`).
- **Tier 3 (`memcg` enabled, `data_only_iomax`):** Throttling 100% of accounted data pages still leaks `4.79x–4.82x` via `jbd2` (and `100%` on metadata-only workloads). Turnkey reboot script: `experiments/run_v4_root_suite.sh`.

| Docker `overlay2` Mode (15s, HA SQLite 3.53.2 + 3 Mosquitto) | HA SQLite TPS | Core P99 (ms) | Host (MiB/s) | Notes |
| :--- | ---: | ---: | ---: | :--- |
| `docker_alone` | 257.7 | 7.11 | 4.90 | Solo Home Assistant |
| `docker_default` | 92.8 | 26.05 | 8.20 | Unprotected 4 containers |
| `docker_api_iomax` (`179:0 wbps=358400`) | 89.4 | 25.32 | 8.06 | Genuine `io.max`, bypassed by `cgroup_disable=memory` |
| **`docker_wearwall_v4` (OCI stacked)** | **191.2** | **11.44** | **5.91** | **2.06x vs default (2.14x vs API `io.max`), P99 -56.1%** |

- **Real Docker `overlay2` `copy_up` + whiteout (8s, 350 KiB/s cap):** `6948.5` -> **`726.0 KiB/s` (-89.6%)**, `jbd2` tx `-93.7%`.

## 5. Eight Bypass Vectors, Tuned `O_SYNC`, Safety & Honest Tracee RTT

| Bypass Vector (`350 KiB/s` Cap) | Unprotected | WearWall v4 | Outcome |
| :--- | ---: | ---: | :--- |
| `openat(O_SYNC)` (1-open + infinite `pwrite`) | 3921.1 KiB/s | **374.7 KiB/s** | -90.4% (107.1% cap, 25 `SIGSTOP` pulses) |
| `pwritev2(RWF_SYNC)` | 3821.8 KiB/s | 340.5 KiB/s | -91.1% |
| `msync(MS_SYNC)` | 8218.1 KiB/s | 353.9 KiB/s | -95.7% |
| `sync_file_range()` loop | 3001.6 KiB/s | 347.2 KiB/s | -88.4% |
| Short-lived `fork()` (`<15 ms`) | 6583.4 KiB/s | 347.9 KiB/s | -94.7% |
| `4x fork()` xattr fan-out | 4209.4 KiB/s | 366.4 KiB/s | -91.3% |
| `openat(O_CREAT)` inode storm | 199,323 ops | 326 ops | -99.84% ops |
| `io_uring_setup()` | allowed | `-1 (EPERM)` | Blocked in BPF |

- **Signal & HoL Safety:** 100 Hz `SIGURG` (`48` signals) -> **`0` `EINTR`** (`WAIT_KILLABLE_RECV`); 2-thread HoL -> Light Thread B Max **`27.0 ms`** (0 HoL stalls).
- **Honest Tracee RTT (`/dev/shm` tmpfs):** Fast-path `openat(O_RDONLY)` **zero userspace notification round trips** (`0.99 vs. 1.19 us` bare, within run-to-run variance); Trapped `ftruncate` **`7.28 us` P50** (`10.42 us` mean, supervisor internal `1.64 us`; `0.34%` of `3.05 ms` microSD sync vs `20.8%` of `50 us` NVMe).
- **5-Trial E2E SQLite WAL:** Bare `316.6 +/- 9.4 TPS` vs WearWall `327.6 +/- 12.2 TPS` (CPU `1.14%`).

## 6. v7 Root Storage Baselines & Lossless Kernel Tracepoint Ground Truth

| Storage Configuration (20s 4-Container Stack, Direct-IO Loopback ext4) | SQLite TPS | P99 (ms) | Guest (MiB/s) | mmcblk0 (MiB/s) |
| :--- | ---: | ---: | ---: | ---: |
| Shared ext4 (`none`) | 80.0 | 37.60 | 3.90 | 6.36 |
| Shared ext4 `-O fast_commit` (`none`) | 104.6 | 20.87 | 3.52 | 6.42 |
| Separate 4x ext4 (4 `jbd2` threads) | 93.1 | 61.49 | 3.57 | 6.83 |
| **Shared ext4 + WearWall** | 160.5 | 14.23 | 3.03 | 5.50 |
| **ext4 `-O fast_commit` + WearWall** | 158.1 | 19.12 | 2.49 | 5.08 |

- **`ext4 fast_commit` `fc_info`:** `ZeroXattr` triggers `985` ineligible fallbacks (`{'Extended attributes changed': 1970}`); `RenameHeavy` triggers `1037` full commits (1 fast commit).
- **F2FS on stock 16 KiB `kernel_2712.img`:** Mount fails (`rc=32`, `Invalid log_blocksize (12), supports only 14`) despite `CONFIG_F2FS_FS=y`.
- **Lossless `/sys/kernel/tracing` (`ratio=1.0000`, `overrun=0`):** Under `none`, `jbd2` (38.16%) + `kworker` checkpoint (34.92%) consume 73.08% of `mmcblk0` writes (host bg `0.10%`). Under `WearWall`, checkpoint drops -94.7% to `2.38%`, `jbd2` logged bytes drop -70.7% (`79.50` -> `23.29 MiB`), and useful tenant sync data surges to `73.45%`.
- **4-Tenant TID-Exact Kernel GT:** WearWall MAE `4.30 pp` (`jbd2`-only `3.37 pp`) vs Linux `20.46 pp` (`none`); under `WearWall`, MAE `4.22 pp` vs Linux `9.34 pp`, with true kernel add-on shares `AtomicJSON 5.3%` (~333 KiB/s) and `MQTTSpool 3.8%` (~239 KiB/s, combined ~572 KiB/s < 700 KiB/s cap).
- **Hardware Estimator Symmetry & Shared-`netns` TCP:** On synchronized identical add-ons, Cov-Gated RLS achieves `|Δλ|=0.0170` (11.0x tighter than Plain RLS `0.1878`, 40.7x tighter than EWMA `0.6920`). Under shared-`netns` 10 MiB/s TCP + disk writers, `0 B` `net/dev` double-subtraction (`SQLite 580.2 TPS`, `2.02 pp` MAE vs kernel GT).

