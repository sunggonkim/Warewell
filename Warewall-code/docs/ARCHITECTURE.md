# WearWall Architecture: Isolating Shared Filesystem Metadata Costs on Edge Flash

> **Paper:** *WearWall: Isolating Shared Filesystem Metadata Costs across Containers on Edge Flash Storage* ([PDF](../../Warewall-Paper/main.pdf))

## 1. Research Problem: Logically Separated, Physically Unseparated Writes

Managed edge gateways (**Home Assistant Add-ons, `k3s`, Docker Compose, balenaOS, industrial PLC hubs**) co-locate latency-sensitive stateful databases (`SQLite` WAL, `etcd`) alongside configuration checkpointers, MQTT persistent spools, and sensor loggers on a single consumer microSD or industrial eMMC device.

Although each container receives an isolated directory, mount namespace, and `cgroup v2` I/O controller (`io.max`/`io.cost`), crash-consistent POSIX metadata operations (`openat(O_CREAT)`, `renameat2`, `unlinkat`, `setxattr`, `fsync`, `fdatasync`) converge into a single per-filesystem **`ext4/jbd2`** journaling daemon running in the **root cgroup** to prevent global lock priority inversion.

- **Real-world failure precedents:** Home Assistant microSD exhaustion (6–18 months); the 2021 **Tesla MCU1 recall of 134,951 vehicles** (NHTSA 21V-035) triggered by unthrottled Linux logging exhausting 8 GB eMMC flash.
- **Benign POSIX leakage:** A textbook atomic checkpointer (`AtomicJSON`, `20.4 KiB/s` logical) injects **`8.14 MiB/s` (`687 GiB/day`)** onto flash with **79.5%** leaking past container accounting into `jbd2`; `MQTTSpool` (`55.0 KiB/s`) leaks **77.9%** of `7.79 MiB/s`.
- **The `cgroup v2 io.max` paradox:** Throttling only kernel-accounted data pages (`data_only_iomax`) slows `AtomicJSON`'s 20.5% data flushes only marginally while leaking **`3.03x` (60s steady-state) to `5.45x` (5-trial)** past quota through `jbd2`, and fails `100%` on metadata-only churn (`RenameHeavy`, `ZeroXattr`).

---

## 2. Three-Layer Closed-Loop Architecture

Mainline Linux eBPF tracepoints cannot safely call blocking `msleep()`, whereas throttling `jbd2` directly inside the block layer induces priority inversion. `WearWall` decouples **Observation (Layer 1)**, **Pre-Lock Enforcement (Layer 2)**, and **Closed-Loop Attribution & Elastic Control (Layer 3)**:

```text
+-----------------------------------------------------------------------------+
| Layer 3: Closed-Loop Causality Controller (src/wearwall_gate.c)             |
|  - Primitive-only NNLS prior:  C_hat_i = alpha*H_i + beta*M_i + gamma*S_i   |
|  - Decoupled metadata-only EWMA lambda_i (never mixed with task data bytes) |
|  - Exact 50 ms residual debt debit:  Delta_err = (B_task + B_jbd2) - D_est  |
|  - Endurance-derived aggregate cap R_dev = TBW / T_life + elastic borrowing |
|  - O_SYNC userspace-boundary SIGSTOP/SIGCONT safety net                     |
+-----------------------------^-------------------------------+---------------+
                              | 50 ms telemetry               | lambda_i, tau
+-----------------------------+------------+  +---------------v---------------+
| Layer 1: Telemetry / Privileged eBPF     |  | Layer 2: Async Pre-Lock Gate  |
|  - Eval (unprivileged, 50 ms epochs):    |  |  - SECCOMP_RET_USER_NOTIF +   |
|    /sys/block/mmcblk0/stat +             |  |    WAIT_KILLABLE_RECV (0 EINTR|
|    /proc/fs/jbd2/*/info + /proc/<pid>/io |  |    under 100 Hz Go SIGURG)    |
|  - Privileged CAP_BPF backend            |  |  - Strict AUDIT_ARCH_AARCH64  |
|    (bpf/wearwall_attrib.bpf.c):          |  |  - Kernel BPF flag bitmasks:  |
|    jbd2_handle_start / handle_stats /    |  |    openat(O_CREAT|TRUNC|SYNC) |
|    ext4_sync_file_enter / block_rq_issue |  |    pwritev2(RWF_SYNC), msync  |
|    + Linux 6.15+ SEC("lsm/uring_sqe")    |  |  - Async epoll+timerfd min-   |
|                                          |  |    heap (zero HoL blocking)   |
+------------------------------------------+  +-------------------------------+
```

### Layer 1 — Unprivileged Closed-Loop Telemetry vs. Privileged eBPF CO-RE
- All empirical evaluations in `Warewall-Paper` execute entirely **unprivileged** using the 50 ms `/sys/block` + `/proc/fs/jbd2` + `/proc/<pid>/io` backend so every number reflects a zero-privilege deployment.
- In root-managed container hosts (`Docker`, `containerd`, `k3s`), `bpf/wearwall_attrib.bpf.c` provides direct CO-RE tracepoint attribution (`jbd2_handle_stats`) and Linux 6.15+ `SEC("lsm/uring_sqe")` selective interception of `IORING_OP_FSYNC` / `OPENAT` / `RENAMEAT` / `UNLINKAT`.

### Layer 3 — Why Closed-Loop Decoupled EWMA Beats Open-Loop Static Models
- Static open-loop NNLS trained on primitives misses unseen `openat(O_CREAT)` bitmap/inode dynamics (`2.0x–2.9x` error) and cannot track temporal shifts once `ext4` checkpoint writeback and microSD FTL GC engage after 10–30 s (`wearwall_open` peaks at `1,347 KiB/s` early, overshoots `+28.9%` in 10s trials, yet over-throttles down to `0.58x` across 60s).
- `WearWall` splits actual measured unaccounted block writes $\Delta B_{\text{unacc}}$ by unbiased prior shares $\hat{C}_i / \sum_j \hat{C}_j$, updates $\lambda_i$ strictly from the metadata ratio $\Delta B_{\text{jbd2}, i} / \hat{C}_i$ (decoupled from $\Delta B_{\text{task}, i}$), and applies exact residual debt debiting every 50 ms — locking steady-state add-on wear to **`699.1 KiB/s`** against a `700 KiB/s` quota (**99.9% accuracy**).

### Layer 2 — Zero-Lock Wait Invariant & Hardening
- **Zero-Lock Wait Invariant:** Pacing occurs strictly before kernel syscall entry when the tracee retains zero VFS inode mutexes, zero directory locks, and zero `jbd2` handles.
- **Fast Path:** Read-only `openat(O_RDONLY)`, `read`, `write`, `stat`, and `mmap` return `SECCOMP_RET_ALLOW` directly inside kernel BPF with **`0.00 us`** round-trip penalty.
- **Zero HoL Blocking:** A single non-blocking `epoll` loop + `CLOCK_MONOTONIC` `timerfd` binary min-heap schedules deferred notifications per thread so a `200 ms` paced heavy thread never blocks a sibling light thread in the same container (light thread P99 `27.0 ms`).
- **Zero `EINTR` Corruption:** `SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV` defers non-fatal signals (`SIGURG` at 100 Hz -> `0 EINTR`) while preserving instant `SIGKILL` responsiveness.
- **Complete Bypass Closure:** Closes `openat(O_CREAT|O_TRUNC|O_SYNC|O_DSYNC)`, `pwritev2(RWF_SYNC|RWF_DSYNC)`, `msync(MS_SYNC)`, 4x `fork()` fan-out (automatic filter inheritance), and `io_uring_setup` (`-EPERM` in BPF or selective `lsm/uring_sqe`).
- **OCI Integration:** Standard OCI `runc`/`crun` `linux.seccomp.listenerPath` stacks `WearWall` beneath default security seccomp profiles with zero image or kernel modifications.

---

## 3. Terminology & Scientific Safeguards

1. **Strict Binary IEC Units:** Host rates use `KiB/s`, `MiB/s`, `GiB/day` (`1 MiB = 1,048,576 B`). Manufacturer endurance uses decimal TBW (`50 TBW = 50 x 10^12 B`).
2. **Host-Visible Block Writes vs. Physical NAND Wear:** `/sys/block/mmcblk0/stat` measures host-visible block traffic, forming a conservative lower bound on NAND P/E wear ($\text{WAF}_{\text{FTL}} \ge 1$).
3. **Honest Tracee-Side RTT:** Microbenchmarks measure end-to-end tracee clock deltas on `/dev/shm` `tmpfs` (`7.28 us` P50 / `10.42 us` avg / `60.39 us` P99 on trapped `ftruncate`; `0.00 us` on fast-path `openat(O_RDONLY)`), clearly distinguishing full round-trip latency from supervisor-internal `1.64 us` handling time.
