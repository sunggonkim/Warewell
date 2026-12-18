# WearWall Architecture: Isolating Shared Filesystem Metadata Costs on Edge Flash

> **Paper:** *WearWall: Isolating Shared Filesystem Metadata Costs across Containers on Edge Flash Storage* ([PDF](../../Warewall-Paper/main.pdf))

## 1. Research Problem: Logically Separated, Physically Unseparated Writes

Managed edge gateways (**Home Assistant Add-ons, `k3s`, Docker Compose, balenaOS, industrial PLC hubs**) co-locate latency-sensitive stateful databases (`SQLite` WAL, `etcd`) alongside configuration checkpointers, MQTT persistent spools, and sensor loggers on a single consumer microSD or industrial eMMC device.

Although each container receives an isolated directory, mount namespace, and `cgroup v2` I/O controller (`io.max`/`io.cost`), crash-consistent POSIX metadata operations (`openat(O_CREAT)`, `renameat2`, `unlinkat`, `setxattr`, `fsync`, `fdatasync`) converge into a single per-filesystem **`ext4/jbd2`** journaling daemon running in the **root cgroup** to prevent global lock priority inversion.

- **Real-world failure precedents:** Home Assistant microSD exhaustion (6–18 months); the 2021 **Tesla MCU1 recall of 134,951 vehicles** (NHTSA 21V-035) triggered by unthrottled Linux logging exhausting 8 GB eMMC flash.
- **Benign POSIX leakage:** `AtomicJSON` (`20.4 KiB/s` logical) injects **`8.14 MiB/s` (`687 GiB/day`)** onto flash with **79.5%** leaking past container accounting into `jbd2`; `MQTTSpool` (`55.0 KiB/s`) leaks **77.9%** of `7.79 MiB/s`.
- **Three-tier `cgroup v2 io.max` failure on stock edge Linux:**
  1. **Tier 1 (CLI bug `docker/cli #5321`):** Stock Debian 13 / Raspberry Pi OS `docker 26.1.5+dfsg1` CLI silently sends `BlkioDeviceWriteBps=[]` for `--device-write-bps`.
  2. **Tier 2 (Stock OS `cgroup_disable=memory`):** Even when setting genuine `179:0 rbps=max wbps=358400` via the Docker Engine API (verified by throttling `O_DIRECT` to `360.9 KiB/s` with exact `io.stat`), buffered `fsync` writes bypass `io.max` at **`61.9 MiB/s`** with **`0 B`** in `io.stat`.
  3. **Tier 3 (Fundamental `jbd2` architecture even with `memcg` enabled):** Throttling 100% of accounted data pages (`data_only_iomax`) still leaks **`4.79x–4.82x`** past quota through `jbd2` and fails `100%` on metadata-only churn (`RenameHeavy`, `ZeroXattr`).

---

## 2. Three-Layer Closed-Loop Architecture (v5)

```text
+-----------------------------------------------------------------------------+
| Layer 3: Closed-Loop Causality Controller (src/wearwall_gate.c, 1,895 LOC)  |
|  - S_meta / S_data ext4 fdatasync pigeonhole jbd2 transaction conservation  |
|  - Primitive-only NNLS prior:  a*H + b*M + g*S_meta + (a+2b+g)*S_data_eff   |
|  - Cross-epoch delayed-writeback reconciliation (pending_dirty_bytes, 30s)  |
|  - Covariance-Gated MAP-RLS (lambda_i in [0.05, 3.5], <1.8% excited bias)   |
|  - Residual debit (floored at -4*B_i, recording clipped_debt_bytes)         |
|  - Disjoint Donor-Borrower Elastic Allocator (strict sum Q_i^eff <= R_dev)  |
|  - Single-open O_SYNC userspace-boundary SIGSTOP/SIGCONT (104.7% ceiling)   |
+-----------------------------^-------------------------------+---------------+
                              | 50 ms telemetry               | lambda_i, tau
+-----------------------------+------------+  +---------------v---------------+
| Layer 1: 50 ms Host Telemetry            |  | Layer 2: Async Pre-Lock Gate  |
|  - /sys/block/mmcblk0/stat + jbd2/info   |  |  - SECCOMP_RET_USER_NOTIF +   |
|  - Three-Tier Socket-Immune Accounting:  |  |    WAIT_KILLABLE_RECV (0 EINTR|
|    (1) Native cgroup v2 io.stat wbytes   |  |    under 100 Hz Go SIGURG)    |
|    (2) net/dev TX sub + pipe guard +     |  |  - Strict AUDIT_ARCH_AARCH64  |
|        ARM64 16 KiB sub-block (0.25/0.45)|  |  - Kernel cBPF flag bitmasks: |
|    (3) jbd2_tx floor + idle bg bucket    |  |    openat(O_RDONLY: 0 notif), |
|  - Optional Privileged Extension:        |  |    openat2 trapped conserv.,  |
|    bpf/wearwall_attrib.bpf.c (296 LOC,   |  |    pwritev2, msync, sfr,      |
|    jbd2_* + Linux 6.18 lsm/uring_allowed)|  |    io_uring_setup -EPERM      |
|                                          |  |  - Two-phase wakeup re-check  |
|                                          |  |    epoll+timerfd heap (<=40)  |
+------------------------------------------+  +-------------------------------+
```

### Layer 1 — Three-Tier Socket-Immune Accounting & Optional Privileged eBPF
- Linux `/proc/<pid>/io` `wchar` sums non-disk writes (TCP/UDP sockets, pipes, `tmpfs`) per `Documentation/filesystems/proc.rst`. Layer 1 closes this via:
  1. **Tier 1 (Native `cgroup v2 io.stat wbytes`):** When `memcg` writeback populates non-root `io.stat wbytes > 0`, Layer 1 uses exact block-layer `io.stat` directly (zero 16 KiB folio overcount, zero socket contamination).
  2. **Tier 2 (Container `net/dev` Subtraction + Pipe/Socket Detector):** In isolated container network namespaces, Layer 1 subtracts `/proc/<pid>/net/dev` TX bytes from `wchar` before applying 4 KiB-aligned folio de-inflation; whenever remaining `dwc_disk > 1.25 * dwb`, Layer 1 detects pipe/tmpfs contamination and falls back to the empirical `0.40 * dwb` 4 KiB-on-16 KiB ratio (validated live under `20 MiB/s` TCP+Pipe traffic: `234/240` epochs guarded, host wear locked to `1.15 MiB/s` vs. `1.14 MiB/s` theoretical = `99.1%`).
  3. **Tier 3 (Physical Conservation Floor):** Enforces `Delta_B_unacc >= min(0.8 * d_host, 16,384 * d_tx)` during active `jbd2` commits.
- **Optional Privileged eBPF Extension:** Stock Raspberry Pi OS 6.18 compiles without `CONFIG_BPF_LSM` or BTF, so all evaluations execute 100% unprivileged. `bpf/wearwall_attrib.bpf.c` provides an optional privileged Linux 6.18 CO-RE path (`jbd2_handle_stats` + mainline `SEC("lsm/uring_allowed")`), while future Linux 7.0 `io_uring_register_bpf_filter_task` enables per-SQE filtering.

### Layer 3 — Covariance-Gated MAP-RLS (Zero Fixed-Shrinkage Bias)
- Unconditional `0.03` per-epoch shrinkage introduces 22%–29% estimation bias on excited signals.
- v4 scales prior pull quadratically with posterior diagonal covariance $P_{ii} \in [0.01, 0.50]$: $\eta_i = 0.0005 + 0.006\,[\max(0, P_{ii} - 0.02)/0.48]^2$, using damped gain `0.5 * g * innov`, off-diagonal decay `0.99` with Cauchy-Schwarz PSD enforcement, and unified clamp **`[0.05, 3.5]`**.
- **Persistent Excitation (PE) Property:** Fluctuating 50 ms bursts drive $P_{ii} \to 0.05$–$0.11$, separating orthogonal `[2.0, 0.0]` and asymmetric `[2.89, 0.60]` workloads within **`0.3%–1.8%` bias** (verified in `experiments/sim_rls_proof.py` and live on RPi 5). Under strictly static collinear traffic ($C_A = C_B = \text{const}$), $P_{ii} \to 0.50$ safely anchors $\boldsymbol{\lambda}$ to the symmetric prior average with zero nullspace drift.

### Layer 2 — Zero-Lock Wait Invariant, Tuned `O_SYNC` & Live OCI Integration
- **Zero-Lock Wait Invariant:** Pacing occurs before kernel syscall entry (zero VFS/inode/`jbd2` locks). For single-open `O_SYNC` + infinite `pwrite()` loops, Layer 3 refills epoch tokens, preserves a `-8 * B_i` debt floor, and issues proportional `SIGSTOP`/`SIGCONT` pulses; because Linux applies `SIGSTOP` solely in `kernel/signal.c:get_signal()` on return to userspace, zero kernel locks are retained while locking `O_SYNC` wear to **`374.7 KiB/s`** (`-90.4%`, `104.7%` of burst-adjusted ceiling — zero under-utilization).
- **Live Docker/OCI `overlay2` Integration:** Host daemon `wearwall_gate --daemon-sock` (`SO_PEERCRED` + `SCM_RIGHTS`) + static `bin/wearwall_shim` stacked beneath `config/oci_stackable_seccomp.json` isolates four real Docker 26.1.5 `overlay2` containers (`Home Assistant SQLite 3.53.2` + 3 `Mosquitto`).

---

## 3. Scope, Host Permissions, NVMe Boundary & Turnkey Root Scripts

1. **Host Permissions & Process Visibility:** Requires no kernel patches, no `CAP_BPF`/`CAP_SYS_ADMIN`, and no `UID 0`, but is not privilege-free: the host daemon requires read visibility into `/sys/block/<dev>/stat`, `/proc/fs/jbd2/*/info`, and supervised container `/proc/<pid>/io` (matching container UID or `hidepid=0`), write access to the listener socket directory, matching-UID `SIGSTOP`/`SIGCONT` permission for single-open `O_SYNC`, and OCI runtime seccomp stacking.
2. **Edge Flash vs. Datacenter NVMe Scoping:** Honest tracee-side RTT averages **`10.42 us`** (`7.28 us` P50; `openat(O_RDONLY)` incurs zero userspace notification round trips within run-to-run variance), representing **`0.34%`** of `3.05 ms` microSD sync commits vs. **`20.8%`** of `50 us` datacenter NVMe flushes. `WearWall` is scoped specifically to edge microSD/eMMC storage.
3. **Root/Reboot Evaluation Kit:** `experiments/run_v4_root_suite.sh` packages turnkey scripts for root-accessible hosts: `exp_v4_root_fs_baselines.py` (`ext4 fast_commit`, per-container loopback `ext4`, `F2FS` without reboot) and `exp_v4_root_memcg_iomax.py` (real `memcg+blkcg` Docker Engine API `io.max` after `cgroup_enable=memory` reboot).
