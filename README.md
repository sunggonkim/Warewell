# `meta_ext`: Extensible Cross-Context Storage Metadata Isolation and Pre-Lock Coalescing

> **Stop noisy containers from freezing your database and burning out your SSD — in 2,340 lines of Linux kernel code + programmable eBPF.**

[![Build](https://img.shields.io/badge/Kernel-Linux%207.4.0%20Patch%20(2%2C340%20LOC)-orange)](Warewall-code/kernel/meta_ext_linux74.patch)
[![Lockdep](https://img.shields.io/badge/CONFIG__PROVE__LOCKING-12%2F12%20PASS%20(0%20splats)-brightgreen)](results/v4.7/exp_meta_ext_v47_lockdep_12path.json)
[![Crash](https://img.shields.io/badge/dm--log--writes-1%2C000%2F1%2C000%20PASS-brightgreen)](results/v4.3/exp_meta_ext_v43_dmlogwrites_1000.json)
[![Interactive Demo](https://img.shields.io/badge/Interactive-Visualizer%20(docs%2Findex.html)-blue)](docs/index.html)
[![Design Guide](https://img.shields.io/badge/Guide-Undergrad%20Kernel%20Walkthrough-purple)](docs/DESIGN_WALKTHROUGH.md)

---

## 1. What is `meta_ext`? (Explained in 60 Seconds)

Imagine a **shared grocery store** where two customers shop at the same time:
- **Customer A (Priority-0 Database, e.g., SQLite / etcd):** Buying 1 critical item quickly every few milliseconds.
- **Customer B (Noisy Background Add-on, e.g., Telemetry / JSON Logger):** Dumping hundreds of tiny 1 KiB items onto the belt and demanding a printed receipt (`fsync`) for every single one.

Even though Docker and `cgroup v2` put Customer A and Customer B in separate "shopping lanes", **every filesystem metadata update (`open`, `rename`, `fsync`, `unlink`) must pass through ONE shared cashier** — the filesystem's **journal thread** (like `ext4`'s `jbd2`, `XFS`'s CIL, `F2FS`'s checkpoint, or `Btrfs`'s transaction committer).

### Why can't Linux fix this today? (The Shared-Metadata Isolation Trilemma)

```mermaid
flowchart TB
    subgraph H1["Horn 1: Block Layer (io.latency, blk-iocost, BFQ)"]
        A1[DB Container] --> J1[Shared Journal Thread<br/>Runs in ROOT cgroup!]
        A2[Noisy Add-on] --> J1
        J1 --> B1["Block Controller is BLIND<br/>(All journal I/O looks like root!)"]
    end

    subgraph H2["Horn 2: Inside Filesystem (BPF_LSM / Post-Entry)"]
        B2[Noisy Add-on enters FS] --> L2[Acquires Directory Lock<br/>+ Open Journal Handle]
        L2 --> S2["Throttling here FREEZES<br/>the Database! (23x slower)"]
    end

    subgraph H3["Horn 3: Userspace Trap (seccomp_unotify / PAIO)"]
        C1[Every syscall traps to userspace] --> U1["7.3–10.4 µs IPC Cliff!<br/>Misses io_uring & kworker<br/>No flash-wear reduction"]
    end

    style J1 fill:#fee2e2,stroke:#dc2626
    style L2 fill:#fee2e2,stroke:#dc2626
    style U1 fill:#fee2e2,stroke:#dc2626
```

1. **Bottom of the stack (Block Layer: `io.latency`, `blk-iocost`, `io.max`) is BLIND:** By the time data hits the SSD, the shared journal thread (`jbd2`) is wearing a **"Root Cgroup" badge**. Block controllers cannot tell which container caused the 40 KiB journal commit or flash cache flush (`REQ_PREFLUSH`).
2. **Middle of the stack (Inside the Filesystem) causes LOCK PRIORITY INVERSION:** If you slow down Customer B *while they are standing at the cashier* (holding directory locks or an open journal handle), Customer A (the database) is frozen behind them!
3. **Top of the stack (Userspace `seccomp_unotify`) is TOO SLOW and INCOMPLETE:** Trapping every syscall into userspace adds **7,280–10,420 ns** per call (crushing in-memory `tmpfs` and fast NVMe), completely misses asynchronous `io_uring` rings and background `kworker` flushers, and cannot reduce physical bytes written when workloads must finish 100% of their updates.

### `meta_ext`'s Core Idea: Decouple *Where You Wait* from *Where You Pay*

`meta_ext` puts a **smart, lock-free greeter** *before* the checkout line (**Plane 1: Zero-Lock Pre-Admission**), and puts a **non-blocking receipt scanner** *at* the cashier (**Plane 2: Cross-Context Causal Charging**), connected by **programmable eBPF policies** (**Plane 3: `BPF_MAP_TYPE_STRUCT_OPS`**):

- **Before any lock is taken:** Priority-0 databases walk straight through with **0 ns delay**. Pseudo-filesystems (`tmpfs`, `procfs`) take an in-register fast bypass in **`<10 ns`**. Over-budget background add-ons wait *outside* the lock zone (never stalling the database!).
- **At commit & checkpoint time:** Lightweight hooks in **`ext4`, `XFS`, `F2FS`, and `Btrfs`** never block the journal thread; they simply charge the exact physical journal bytes and background `kworker` writes back to the container that caused them.

---

## 2. Motivational Evaluation: Seeing the Problem in Real Numbers

![Motivational Evaluation: The Shared-Metadata Isolation Trilemma](docs/assets/01_trilemma_motivation.png)

* **Left (a) — Saturated 4-Tenant SQLite on Physical Flash:** Unprotected Linux collapses to **162.7 TPS** (32.5 ms P99). Neither `io.latency` (**168.9 TPS**) nor Meta's production `blk-iocost + flushiops` (**167.2 TPS**) helps, because root-cgroup `jbd2` commits bypass them. `meta_ext` recovers **573.6–577.8 TPS (3.55×)** and **6.31 ms P99**.
* **Middle (b) — Realistic 20 Hz Edge Database:** Unprotected Linux leaks **7.71 MiB/s** of unnecessary flash writes (`blk-iocost`: **8.17 MiB/s**). `meta_ext` cuts host flash writes by **87.6% (to 0.96 MiB/s)** — extending SD/SSD lifespan by **8×**!
* **Right (c) — The Userspace IPC Cliff:** Userspace `seccomp_unotify` adds **7,280–10,420 ns** per call. `meta_ext`'s in-kernel check adds **`<10 ns`** (within noise at 451k ops/s on ARM64 and 1.68M ops/s on `x86_64`).

---

## 3. Architecture & How It Works

```mermaid
flowchart LR
    subgraph U["Container Tenants (cgroup v2)"]
        DB["Priority-0 DB<br/>(SQLite / etcd)<br/>0 delay"]
        BG["Noisy Add-on<br/>(1 KiB JSON -> 40 KiB Journal)"]
        UR["Async io_uring / mmap"]
        TMP["tmpfs / procfs"]
    end

    subgraph P1["Plane 1: Zero-Lock Pre-Admission"]
        ADMIT["VFS / OverlayFS (Killable Sleep)<br/>io_uring (Detached Soft-Timer)<br/>mmap (Lock-Free Fault Retry)"]
        BYPASS["Fast Bypass (<10 ns)"]
    end

    subgraph P3["Plane 3: eBPF struct_ops Policy"]
        BPF["admit() | charge_dirty()<br/>charge_commit() | slot_release()<br/>6 Hot-Swappable Policies"]
    end

    subgraph P2["Plane 2: 4-FS Causal Charging (O(1) RCU)"]
        FS["ext4/jbd2 · XFS · F2FS · Btrfs<br/>kworker delalloc + Checkpoint Home-WB"]
    end

    DB --> ADMIT
    BG --> ADMIT
    UR --> ADMIT
    TMP --> BYPASS
    ADMIT <-->|"1. Query / 2. Delay <= 200ms"| BPF
    FS -->|"3. Dirty / 4. Commit Settle"| BPF
    FS --> SSD[("Shared Flash SSD / NVMe")]

    style P1 fill:#fff1eb,stroke:#e05a1e
    style P3 fill:#fde2d4,stroke:#b83a08
    style P2 fill:#ecfdf5,stroke:#059669
```

### Deep-Dive Documentation & Interactive Tools
- **Interactive Browser Visualizer:** Open [`docs/index.html`](docs/index.html) locally (or via GitHub Pages) to play with the **Live Trilemma Simulator**, click through every layer of the **3-Plane Kernel Architecture**, and explore all **real benchmark datasets**!
- **Undergraduate Kernel Walkthrough:** Read [`docs/DESIGN_WALKTHROUGH.md`](docs/DESIGN_WALKTHROUGH.md) for a plain-English, file-by-file explanation of *every* kernel modification (`VFS`, `OverlayFS`, `io_uring`, `mmap`, `ext4/jbd2`, `XFS`, `F2FS`, `Btrfs`, and `eBPF struct_ops`) with sequence diagrams and annotated code.

---

## 4. Key Experimental Results (Dual-Architecture: ARM64 Edge + `x86_64` PCIe Gen4 NVMe)

![Dual-Architecture Benchmark Dashboard](docs/assets/02_benchmarks_dual_arch.png)

![Programmable eBPF Policies and Causal Ablations](docs/assets/03_policies_and_ablations.png)

### Headline Numbers at a Glance

| Evaluation Dimension | Baseline / Competitor | `meta_ext` Result | Takeaway |
| :--- | :--- | :--- | :--- |
| **Fast-Path Overhead (`tmpfs`)** | `Userspace`: 7,280–10,420 ns | **`<10 ns`** (451k ARM64 / 1.68M `x86_64`) | Eliminates userspace IPC cliff (>700× faster) |
| **Lock Safety (`PROVE_LOCKING=y`)** | Post-entry pacing: 20.1 TPS (lock stall) | **12/12 PASS (0 splats)**, **463.0 TPS (23.0×)** | Proven zero priority inversion & zero deadlocks |
| **Saturated Flash (ARM64 microSD)** | `Linux`: 162.7 / `blk-iocost`: 167.2 TPS | **577.8 TPS (3.55×)**, **6.31 ms P99** | Protects DB + sustains 41.4 bg ops/s (`meta_ext-RPO`) |
| **Intermittent 20 Hz Edge DB** | `Linux`: 7.71 / `blk-iocost`: 8.17 MiB/s | **0.96 MiB/s (-87.6%)**, **8.49 ms P99** | 8× reduction in unnecessary flash wear |
| **4-Filesystem Generalization** | Unprotected `ext4/XFS/F2FS/Btrfs` | **2.45× / 1.55× / 4.86× / 1.72×** | Single eBPF policy binary works across all 4 FSes |
| **0-Byte Metadata / Intra-Container** | `io.max wiops=4`: 156.9 / 2.24 TPS | **475.5 TPS (3.03×)** / **534.1 TPS (238.4×)** | Isolates workloads invisible to block controllers |
| **Global Flush DoS (`sync`/`syncfs`)** | Unprotected: 129.2 / 97.1 TPS | **387.4 (3.00×)** / **404.2 TPS (4.16×)** | `SyncShield` stops cross-container flush storms |
| **Open-Loop TBW & Crash Safety** | `Linux`: 49.1 (`M=4`) / 83.3 KiB/op (1T) | **-34.6% to -41.5%** (POSIX) / **12.0×** (RPO) | **1,000/1,000** `dm-log-writes` crash replays PASS |
| **Bare-Metal `x86_64` Gen4 NVMe** | `4× dm-thin`: 213.3 TPS, 4× DRAM | **455.2 TPS (2.13×)**, **-73.7% P99**, **4× less DRAM** | Beats static volume isolation on TPS, latency & RAM |
| **Multi-SSD Crosstalk Isolation** | Unsharded 2-SSD: -50.9% bg drift | **-2.5% drift** (256-slot per-device sharding) | Saturating NVMe does not pollute independent SATA SSD |
| **30-Min NVMe Soak & Slot Lifecycle** | Unprotected steady: 137.7 TPS | **501,686 tx (1.95× ss)**, **10k/10k slots reclaimed** | Zero memory/slab leaks (`io_kiocb=256 B`, `jh=128 B`) |

---

## 5. Six Programmable eBPF Policies Included

| Policy | File | When to Use It |
| :--- | :--- | :--- |
| **`meta_ext` (`TailGuard`)** | `meta_ext_tailguard.bpf.c` | Default strict-POSIX protection: 0 delay for Priority-0 DBs, 15 ms pre-lock coalescing for background writers. |
| **`meta_ext-Auto` (`AutoTailGuard`)** | `meta_ext_autotailguard.bpf.c` | **Zero-tuning** closed-loop AIMD controller: just set a latency target (e.g., `12 ms`) and it auto-adapts in 1 s! |
| **`meta_ext-RPO` (`WearBudget`)** | `meta_ext_wearbudget.bpf.c` | Strict flash-wear budgeting with $G_{\text{coal}}$ locality (strict POSIX) + opt-in crash-atomic bounded-RPO flush coalescing. |
| **`ElasticFair`** | `meta_ext_elasticfair.bpf.c` | Work-conserving fairness: automatically lets active containers burst when siblings are idle. |
| **`AppAware`** | `meta_ext_appaware.bpf.c` | **Intra-container** isolation: shields SQLite/RocksDB WAL commits from compaction inside the *same* container. |
| **`SyncShield`** | `meta_ext_syncshield.bpf.c` | Defends multi-tenant hosts against `sync(2)` / `syncfs(2)` global-flush denial-of-service storms. |

---

## 6. Repository Layout & 5-Minute Quickstart

```text
Warewell/
├── README.md                          # You are here (undergrad-friendly overview + visuals)
├── docs/
│   ├── index.html                     # Interactive Trilemma Simulator & Benchmark Explorer
│   ├── DESIGN_WALKTHROUGH.md          # Deep-dive kernel modification guide with Mermaid diagrams
│   └── assets/                        # High-DPI visualizations generated from real data
├── Warewall-code/
│   ├── kernel/meta_ext_linux74.patch  # Complete Linux 7.4.0 kernel patch (45 files, +2,340 LOC)
│   ├── bpf/                           # 6 atomic eBPF struct_ops policies + lockless helpers + CLI
│   └── scripts/                       # Automated benchmark, lockdep, & dm-log-writes suites
├── Warewall-Paper/                    # SOSP '27 LaTeX manuscript, TikZ figures, & style checker
├── results/                           # Raw JSON experimental logs across ARM64 & x86_64
└── REPRODUCE_V51.md                   # Step-by-step artifact reproduction guide
```

### Quickstart (Build BPF Policies & Attach)

```bash
# 1. Apply the kernel patch to Linux 7.4.0 and boot with BTF enabled
git apply Warewall-code/kernel/meta_ext_linux74.patch

# 2. Build all 6 eBPF policies + meta_ext_ctl
cd Warewall-code/bpf
make

# 3. Attach a policy (e.g., zero-tuning meta_ext-Auto with 12 ms SLO)
sudo ./meta_ext_ctl attach meta_ext_autotailguard.bpf.o

# 4. Hot-swap live to WearBudget with zero dropped admissions
sudo ./meta_ext_ctl update meta_ext_wearbudget.bpf.o

# 5. Inspect live per-CPU kernel telemetry
cat /sys/kernel/meta_ext/stats
```

For full artifact reproduction (including the 12-path `CONFIG_PROVE_LOCKING=y` suite and 1,000-replay `dm-log-writes` crash harness), see [`REPRODUCE_V51.md`](REPRODUCE_V51.md).
