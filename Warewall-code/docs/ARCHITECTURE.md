# WearWall Architecture: Isolating Shared Filesystem Metadata Costs on Edge Flash

> **Paper:** *WearWall: Isolating Shared Filesystem Metadata Costs across Containers on Edge Flash Storage* ([PDF](../../Warewall-Paper/main.pdf))

## 1. Research Problem: Logically Separated, Physically Unseparated Writes

Managed edge gateways (**Home Assistant Add-ons, `k3s`, Docker Compose, balenaOS, industrial PLC hubs**) co-locate latency-sensitive stateful databases (`SQLite` WAL, `etcd`) alongside configuration checkpointers, MQTT persistent spools, and sensor loggers on a single consumer microSD or industrial eMMC device.

Although each container receives an isolated directory, mount namespace, and `cgroup v2` I/O controller (`io.max`/`io.cost`), crash-consistent POSIX metadata operations (`openat(O_CREAT)`, `renameat2`, `unlinkat`, `setxattr`, `fsync`, `fdatasync`) converge into a single per-filesystem **`ext4/jbd2`** journaling daemon running in the **root cgroup** to prevent global lock priority inversion.

- **Real-world failure precedents:** Home Assistant microSD exhaustion (6–18 months); the 2021 **Tesla MCU1 recall of 134,951 vehicles** (NHTSA 21V-035) triggered by unthrottled Linux logging exhausting 8 GB eMMC flash.
- **Benign POSIX leakage:** A textbook atomic checkpointer (`AtomicJSON`, `20.4 KiB/s` logical) injects **`8.14 MiB/s` (`687 GiB/day`)** onto flash with **79.5%** leaking past container accounting into `jbd2`; `MQTTSpool` (`55.0 KiB/s`) leaks **77.9%** of `7.79 MiB/s`.
- **Two-tier `cgroup v2 io.max` paradox:**
  1. **Stock Raspberry Pi OS (`cgroup_disable=memory`):** Linux buffered writeback cgroup throttling requires both `memcg` and `blkcg` active simultaneously; passing real Docker `--device-write-bps /dev/mmcblk0:358400` logs only `172 KiB` in `io.stat` over 15 s while leaking `7.95 MiB/s` onto flash.
  2. **With `memcg` writeback enabled (`data_only_iomax`):** Throttling only the 20.5% accounted data pages still leaks **`4.79x–4.82x`** past a `700 KiB/s` combined cap through `jbd2` and fails `100%` on metadata-only churn (`RenameHeavy`, `ZeroXattr`).
- **ARM64 16 KiB folio `/proc/io` overcounting:** On Raspberry Pi 5's default 16 KiB kernel (`kernel_2712.img`) over 4 KiB `ext4` blocks, Linux's `task_io_account_write()` charges warm 4 KiB `SQLite` WAL overwrites (`0 jbd2_tx`) as `20.6 KiB/tx` vs. actual `8.2 KiB/tx` on `mmcblk0` (**`2.51x` overcount**).

---

## 2. Three-Layer Closed-Loop Architecture

Mainline Linux eBPF tracepoints cannot safely call blocking `msleep()`, whereas throttling `jbd2` directly inside the block layer induces priority inversion. `WearWall` decouples **Observation (Layer 1)**, **Pre-Lock Enforcement (Layer 2)**, and **Closed-Loop Attribution & Elastic Control (Layer 3)**:

```text
+-----------------------------------------------------------------------------+
| Layer 3: Closed-Loop Causality Controller (src/wearwall_gate.c, 1,460 LOC)  |
|  - Primitive-only NNLS prior:  C_hat_i = alpha*H_i + beta*M_i + gamma*S_i   |
|  - Prior-Anchored Bounded MAP-RLS online multiplier lambda_i in [0.25, 3.5] |
|    (resolves multi-tenant scalar EWMA unidentifiability & collinear drift)  |
|  - Exact 50 ms residual debt debit:  Delta_err = (B_data_eff+B_jbd2)-D_est  |
|  - Endurance-derived aggregate cap R_dev = TBW / T_life + elastic borrowing |
|  - Single-open O_SYNC userspace-boundary SIGSTOP/SIGCONT safety net         |
+-----------------------------^-------------------------------+---------------+
                              | 50 ms telemetry               | lambda_i, tau
+-----------------------------+------------+  +---------------v---------------+
| Layer 1: Telemetry / Privileged eBPF     |  | Layer 2: Async Pre-Lock Gate  |
|  - Unprivileged (50 ms epochs):          |  |  - SECCOMP_RET_USER_NOTIF +   |
|    /sys/block/mmcblk0/stat +             |  |    WAIT_KILLABLE_RECV (0 EINTR|
|    /proc/fs/jbd2/*/info + /proc/<pid>/io |  |    under 100 Hz Go SIGURG)    |
|    + ARM64 16 KiB folio de-inflation     |  |  - Strict AUDIT_ARCH_AARCH64  |
|  - Privileged CAP_BPF backend            |  |  - Kernel BPF flag bitmasks:  |
|    (bpf/wearwall_attrib.bpf.c, 296 LOC): |  |    openat/openat2(CREAT|SYNC) |
|    jbd2_handle_start / handle_stats /    |  |    pwritev2(RWF_SYNC), msync, |
|    ext4_sync_file_enter / block_rq_issue |  |    sync_file_range, uring -E  |
|    + Linux 6.18 SEC("lsm/uring_allowed") |  |  - Async epoll+timerfd min-   |
|                                          |  |    heap + OCI --daemon-sock   |
+------------------------------------------+  +-------------------------------+
```

### Layer 1 — Unprivileged Folio-De-Inflated Telemetry vs. Privileged eBPF CO-RE
- **ARM64 16 KiB Folio De-Inflation:** Layer 1 bounds each container's physical data write contribution by its 4 KiB-aligned logical `wchar` (`min(dwb, max(ceil(dwc/4096)*4096, dwb/4))`, preserving a `dwb/4` floor for `mmap` writers) and enforces a `jbd2_tx` floor (`min(0.8 * d_host, 16384 * d_jbd2_tx)`). This matches physical `mmcblk0` writes on warm WAL to `99.8%` and cuts bidirectional Shapley attribution error to **`1.83 pp`**.
- **Mainline Linux 6.18 eBPF CO-RE Backend:** Stock Raspberry Pi OS 6.18 compiles without `CONFIG_BPF_LSM` or `/sys/kernel/btf/vmlinux`, so all empirical evaluations run 100% unprivileged. On privileged Linux 6.18 hosts with `CONFIG_BPF_LSM=y` and BTF, `bpf/wearwall_attrib.bpf.c` provides exact `jbd2_handle_stats` per-cgroup dirty block counts plus mainline-valid `SEC("lsm/uring_allowed")` (Linux 6.18 exposes only four `io_uring` LSM hooks: `uring_override_creds`, `uring_sqpoll`, `uring_cmd`, and `uring_allowed`). For selective per-SQE filtering (`IORING_OP_FSYNC`), future Linux 7.0 kernels provide `io_uring_register_bpf_filter_task` alongside `IORING_REGISTER_RESTRICTIONS`.

### Layer 3 — Prior-Anchored Bounded MAP-RLS
- Pure scalar EWMA on an aggregate residual $\Delta B_{\text{unacc}} = \sum_j k_j \hat{C}_j$ is mathematically unidentifiable under concurrent startups because every active tenant receives the same scalar update factor $S = \Delta B_{\text{unacc}} / \sum_j \lambda_j \hat{C}_j$.
- `WearWall` replaces scalar EWMA with **Prior-Anchored Bounded MAP-RLS** ($\min \sum \beta_{\text{rls}}^{t-\tau}(y - \mathbf{x}^\top \boldsymbol{\lambda})^2 + \mu \|\boldsymbol{\lambda} - \mathbf{1}\|^2$, $\beta_{\text{rls}}=0.96$, Levenberg-Marquardt damping `+0.10`, covariance bounds $P_{ii} \in [0.02, 0.50]$, shrinkage $0.97\lambda_i + 0.03$, clamp $[0.25, 3.5]$).
- Fluctuating 50 ms feature vectors separate distinct concurrent tenants cleanly (symmetric tight-quota anti-pollution: `AtomicJSON -81.4%`, benign `SQLite` `99.6%` TPS and `-40.7%` P99), while the prior prevents nullspace drift under collinear add-ons (`699.4 KiB/s` over 60 s and **`702.4 KiB/s`** over **300 s / 2.2 GiB** against a `700 KiB/s` cap).

### Layer 2 — Zero-Lock Wait Invariant, Hardening & Live OCI Integration
- **Zero-Lock Wait Invariant:** Pacing occurs strictly before kernel syscall entry when the tracee retains zero VFS inode mutexes, zero directory locks, and zero `jbd2` handles.
- **Fast Path & Zero HoL Blocking:** Read-only `openat(O_RDONLY)`, `read`, `write`, `stat`, and `mmap` return `SECCOMP_RET_ALLOW` in kernel BPF with **`0.00 us`** round-trip penalty. Deferred notifications run in a single non-blocking `epoll` + `CLOCK_MONOTONIC` `timerfd` binary min-heap (`0` HoL stalls; `0` `EINTR` under 100 Hz `SIGURG` via `SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV`).
- **8 Bypass Vectors Sealed:** Closes single-open `openat(O_SYNC)` + continuous `pwrite` (`-96.2%`), `pwritev2(RWF_SYNC)` (`-91.1%`), `msync(MS_SYNC)` (`-95.7%`), `sync_file_range()` (`-88.4%`), short-lived `<15 ms` `fork()` storms (`-94.7%`), `4x fork()` fan-out (`-91.3%`), `openat(O_CREAT)` inode storms (`-99.84%`), and `io_uring_setup()` (`-EPERM` in BPF).
- **Live Docker/OCI `overlay2` Integration:** Host daemon `wearwall_gate --daemon-sock <path>` accepts `SCM_RIGHTS` seccomp listener FDs and resolves host PIDs across PID namespaces via `SO_PEERCRED`, matching OCI `linux.seccomp.listenerPath` semantics. Static `bin/wearwall_shim` stacks cleanly beneath `config/oci_stackable_seccomp.json` inside live Docker 26.1.5 (`runc` 1.1.15, `overlay2`) containers.

---

## 3. Scope & Scientific Safeguards

1. **Edge Flash vs. Datacenter NVMe Scoping:** Honest tracee-side RTT on `/dev/shm` `tmpfs` averages **`10.42 us`** (`7.28 us` P50, `60.39 us` P99; supervisor internal `1.64 us`). On microSD/eMMC where synchronous commits take `1,500–7,200 us` (mean `3.05 ms`), `10.42 us` is **`0.34%`** of service time (statistically zero E2E SQLite overhead). On `50 us` datacenter NVMe SSDs, `10.42 us` would add `20.8%` to trapped metadata calls; thus `WearWall` is explicitly scoped to edge microSD/eMMC storage.
2. **Strict Binary IEC Units:** Host rates use `KiB/s`, `MiB/s`, `GiB/day` (`1 MiB = 1,048,576 B`); manufacturer endurance uses decimal TBW (`50 TBW = 50 x 10^12 B`).
3. **Host-Visible Block Writes vs. Physical NAND Wear:** `/sys/block/mmcblk0/stat` measures host-visible block traffic, forming a conservative lower bound on NAND P/E wear ($\text{WAF}_{\text{FTL}} \ge 1$).
