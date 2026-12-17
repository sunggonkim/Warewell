# WearWall Empirical Validation Report (Raspberry Pi 5, Linux 6.18)

Measured live on Raspberry Pi 5 (`6.18.50+rpt-rpi-2712`, `aarch64`, 16 KB `PAGESIZE`, `ext4` `4 KB` blocks `data=ordered`, 238 GB `mmcblk0` microSD) using unmodified workloads supervised by `bin/wearwall_gate` (`SECCOMP_RET_USER_NOTIF`).

## Experiment A: Causality-Aware Attribution Calibration & Accuracy

- **NNLS Calibrated Causality Model ($C_i = \alpha H_i + \beta M_i + \gamma S_i$):**
  - $\alpha = 535.9$ B/handle, $\beta = 6734.5$ B/dirty-meta, $\gamma = 7405.3$ B/sync ($R^2 = 0.6738$)

### A1. Isolated Ground-Truth Unaccounted `jbd2` Block Writes (5s runs)

| Workload | H | M | S | Task `write_bytes` | Host-Visible `mmcblk0` | Unaccounted `jbd2` (%) | `jbd2` Tx |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `xattr_zero` | 1726 | 1728 | 1725 | 0.02 MB | 21.38 MB | 21.36 MB (**99.9%**) | 1725 |
| `rename_1b` | 997 | 1497 | 994 | 8.03 MB | 39.80 MB | 31.77 MB (**79.8%**) | 994 |
| `small_files` | 780 | 1560 | 973 | 12.76 MB | 38.44 MB | 25.68 MB (**66.8%**) | 973 |
| `rename_heavy` | 1598 | 3196 | 1596 | 0.02 MB | 26.23 MB | 26.21 MB (**99.9%**) | 1596 |
| `append_log` | 2 | 4 | 259 | 4.24 MB | 4.56 MB | 0.32 MB (**6.9%**) | 259 |
| `sqlite_wal` | 15 | 27 | 1214 | 25.23 MB | 33.55 MB | 8.32 MB (**24.8%**) | 927 |
| `seq_data` | 2 | 4 | 24 | 6.29 MB | 7.00 MB | 0.70 MB (**10.1%**) | 24 |

### A2. Out-of-Sample Concurrent Multi-Tenant Attribution Accuracy (4 Compound Mixes)

| Attribution Method | Mean Abs Error (MAE, share pp) | Max Error (pp) | Relative Gain vs Linux |
| :--- | ---: | ---: | ---: |
| Linux Default (`task_write_bytes` / cgroup) | 26.74 pp | 67.21 pp | 1.0× |
| Naive Handle-Only Proportional ($H_i$) | 7.07 pp | 17.80 pp | 3.8× |
| **WearWall 3-Factor Causality ($\alpha H_i + \beta M_i + \gamma S_i$)** | **2.38 pp** | **7.99 pp** | **11.2×** |

## Experiment B: 7-Workload Generality & Benign Protection

| Workload | Class | Unprotected Host Write (MB/s) | Unacc % | WearWall Host Write (MB/s) | Host Wear Change | Ops/s Change | Est. Days to 50 TBW (None → WW) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `sqlite_wal` | benign | 2.55 (215 GB/d) | 36.5% | 2.62 | **-2.5%** | +0.6% | 217d → 211d |
| `lsm_compaction` | benign | 6.67 (562 GB/d) | 45.6% | 4.14 | **+36.4%** | -36.9% | 83d → 133d |
| `append_log` | benign | 1.10 (93 GB/d) | 27.9% | 1.13 | **-2.3%** | -0.0% | 501d → 488d |
| `ota_update` | benign | 1.56 (132 GB/d) | 7.2% | 1.51 | **+0.6%** | -2.8% | 354d → 365d |
| `small_files` | adversarial | 8.01 (676 GB/d) | 66.7% | 2.23 | **+72.2%** | -72.2% | 69d → 247d |
| `rename_heavy` | adversarial | 5.32 (449 GB/d) | 99.9% | 0.84 | **+84.0%** | -85.0% | 104d → 655d |
| `xattr_zero` | adversarial | 4.03 (340 GB/d) | 99.9% | 0.89 | **+77.8%** | -77.8% | 137d → 619d |

## Experiment C: Multi-Tenant Isolation & Baseline Policy Comparison

- **Innocent SQLite WAL Alone (Reference SLA):** **324.9 TPS**, p50 = `2.43 ms`, p99 = `7.28 ms`, host writes = `6.05 MB/s`.

### Scenario: `s1_xattr_zero`

| Policy | Victim SQLite TPS (% Alone) | Victim p50 (ms) | Victim p99 (ms) | Attacker Attrib (MB/s) | Total Host Write (MB/s) | `jbd2` Tx |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `none` | 98.5 (30.3%) | 10.70 | 13.13 | 3.06 | 5.62 | 1764 |
| `naive_fsync` | 39.9 (12.3%) | 26.09 | 32.14 | 0.35 | 1.31 | 252 |
| `global_stall` | 97.0 (29.8%) | 10.56 | 16.63 | 1.56 | 3.96 | 1085 |
| `wearwall` | 266.1 (81.9%) | 3.44 | 7.50 | 0.41 | 5.78 | 972 |

### Scenario: `s2_rename_1b`

| Policy | Victim SQLite TPS (% Alone) | Victim p50 (ms) | Victim p99 (ms) | Attacker Attrib (MB/s) | Total Host Write (MB/s) | `jbd2` Tx |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `none` | 95.8 (29.5%) | 10.74 | 13.89 | 4.66 | 7.44 | 1339 |
| `naive_fsync` | 39.9 (12.3%) | 24.96 | 43.61 | 1.63 | 2.84 | 488 |
| `global_stall` | 95.1 (29.3%) | 10.57 | 17.36 | 3.06 | 5.84 | 975 |
| `wearwall` | 231.2 (71.1%) | 3.86 | 10.90 | 0.70 | 6.01 | 1022 |

### Scenario: `s3_multiproc_4x_atk`

| Policy | Victim SQLite TPS (% Alone) | Victim p50 (ms) | Victim p99 (ms) | Attacker Attrib (MB/s) | Total Host Write (MB/s) | `jbd2` Tx |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `none` | 138.1 (42.5%) | 6.88 | 10.83 | 3.01 | 5.92 | 1677 |
| `naive_fsync` | 40.0 (12.3%) | 26.10 | 28.87 | 0.34 | 1.30 | 252 |
| `global_stall` | 111.3 (34.2%) | 8.91 | 13.62 | 0.97 | 3.43 | 688 |
| `wearwall` | 264.6 (81.4%) | 3.46 | 7.34 | 0.40 | 5.57 | 947 |

### Symmetric Equal-Budget Fair-Share Test (Both Tenants = 1.2 MB/s, SQLite @ 100 Hz)

| Policy | Victim TPS | Victim p50 (ms) | Victim p99 (ms) | Victim Paced | Attacker Attrib (MB/s) | Total Host Write (MB/s) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `none` | 98.1 | 7.45 | 12.16 | 0 | 2.92 | 5.46 |
| `wearwall` | 98.4 | 4.79 | 11.80 | 0 | 1.03 | 3.51 |

## Experiment D: Overhead, Hardening, 16 KB Coalescing & Multi-Attacker Stability

### D1. Supervision Micro-Overhead (Unconstrained SQLite WAL)

- **Bare Native SQLite:** `257.2 TPS` (p50 `3.77 ms`, p99 `7.25 ms`)
- **WearWall Supervised (Unthrottled):** `256.7 TPS` (p50 `3.76 ms`, p99 `7.19 ms`, TPS delta `+0.18%`)
- **`seccomp_unotify` Hook Latency:** avg = **`1.83 µs`**, p50 = `1 µs`, p99 = `2 µs` (vs ~3,500 µs microSD `fsync` → **< 0.1% latency overhead**)
- **Supervisor Footprint:** CPU = `1.14%` of 1 core, Peak RSS = `13648 KB`

### D2. Bypass Hardening (`io_uring_setup`)
- `io_uring_setup()` inside supervised tenant returned `-1` (`errno=1`, `blocked_eperm=True`)

### D3. 16 KB Page-Size Amplification vs. Dirty-Page Coalescing (400 × 1-Byte Writes)

| Sync Cadence | `fsync` Calls | Task `write_bytes` | Bytes/`fsync` (Task) | Host `mmcblk0` Bytes | `jbd2` Tx |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `fsync_every_1_writes` | 400 | 6,406,144 B | 16,015.4 B | 6,627,328 B | 401 |
| `fsync_every_10_writes` | 40 | 622,592 B | 15,564.8 B | 712,704 B | 41 |
| `fsync_every_100_writes` | 4 | 0 B | 0.0 B | 118,784 B | 5 |
| `fsync_every_400_writes` | 1 | 0 B | 0.0 B | 73,728 B | 2 |

### D4. 3 Simultaneous Attackers + 1 Innocent SQLite WAL (Starvation-Freedom)

| Policy | Victim SQLite TPS | Victim p99 (ms) | Attacker Ops `(xattr, rename1b, smallfiles)` | Zero Starvation | Host Write (MB/s) | `jbd2` Tx |
| :--- | ---: | ---: | :--- | :---: | ---: | ---: |
| `none` | 72.5 | 22.59 | `(658, 258, 365)` | True | 7.96 | 1197 |
| `wearwall` | 216.6 | 12.25 | `(104, 43, 66)` | True | 6.18 | 1065 |

## Experiment E: Realistic Non-Adversarial Multi-Container Edge Stack

Zero synthetic `xattr` or adversarial code — 100% textbook crash-consistent persistence patterns used in Home Assistant Add-ons, `k3s`/balenaOS edge stacks, IoT store-and-forward queues, and runaway error loggers (none of which can safely be moved to volatile `log2ram` or read-only rootfs).

### E1. Real-World App Shared-Journal Accounting Leak Audit (5s isolated)

| Real-World App Pattern | Logical (KB/s) | Task/cgroup (MB/s) | Actual Host `mmcblk0` (MB/s) | Projected GB/day | **Leaked `jbd2` (%)** | BL-WAF | Est. Days to 50 TBW |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `atomic_json` | 20.4 | 1.67 | **8.14** | 687 | **79.5%** | 408.0× | 68d |
| `mqtt_spool` | 55.0 | 1.72 | **7.76** | 655 | **77.9%** | 144.6× | 71d |
| `crashloop_log` | 20.3 | 3.89 | **3.97** | 335 | **2.0%** | 199.9× | 139d |
| `sqlite_delete` | 10.5 | 6.64 | **6.41** | 541 | **0.0%** | 625.9× | 86d |
| `sqlite_wal` | 25.3 | 5.11 | **6.47** | 546 | **21.0%** | 261.5× | 85d |

### E2. Realistic 4-Container Edge Stack (`ha_core_sqlite` + `atomic_state_addon` + `mqtt_spool_addon` + `sensor_logger`)

- **Reference (`ha_core_sqlite` alone):** **323.3 TPS**, p50 = `2.45 ms`, p99 = `7.31 ms`.

| Policy | Core SQLite TPS (% Alone) | Core p50 (ms) | **Core p99 (ms)** | Sensor Logger Ops (Paced) | Chatty Add-ons Attrib (MB/s) | Total Host Write (MB/s) | `jbd2` Tx |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `none` | 73.4 (22.7%) | 13.51 | **25.13** | 228 (paced 0) | 4.82 | 8.01 | 1170 |
| `naive_fsync` | 40.0 (12.4%) | 25.10 | **36.01** | 238 (paced 224) | 2.15 | 4.34 | 799 |
| `global_stall` | 76.7 (23.7%) | 13.28 | **21.74** | 229 (paced 143) | 4.15 | 7.49 | 1149 |
| `wearwall` | 153.2 (47.4%) | 6.33 | **14.11** | 254 (paced 0) | 1.22 | 6.54 | 1211 |

