# `meta_ext`: Extensible Cross-Context Storage Metadata Isolation and Pre-Lock Coalescing
## Definitive SOSP '27 Best-Paper Master Blueprint (`v2-FINAL`, Zero-Compromise Edition)

> **Uncompromising Strategic Mandate:** Target **SOSP '27 Best Paper + Distinguished Artifact** without a single shortcut. Zero avoidance of Linux 7.4 kernel hardening (`~1.3–1.6K LOC`), zero avoidance of multi-hour/multi-day hardware experiments (`n = 5 × 180 s`, 12-hour Edge soak + 4-hour Cloud NVMe soak + 24-hour trace replay, 2,000+ adversarial `dm-log-writes` replays), zero avoidance of multi-architecture PCIe Gen4 NVMe scaling (`x86_64` + ARM64), and zero avoidance of `CONFIG_PROVE_LOCKING=y` proof. Every mechanism, experiment, and claim is governed by a **Single Unified Master Verification Matrix (`J1`–`J12`, subsuming `G1`–`G8`)** where **Best-Paper Stretch Targets are enforced as Mandatory Gates**.

---

## 1. Strategic Pivot Post-Mortem (`WearWall v1–v18` → `meta_ext v1` → `meta_ext v2`)

### 1.1 Why Kernel Modification Is Non-Negotiable for SOSP Best Paper
Across 17 hardware revisions (`v1`–`v17`) and 7 external AI/PC reviews (2 OSDI, 5 SOSP), our stock-kernel userspace prototype (`WearWall`, now retained as the motivating baseline **`meta_ext-user`**) reached USENIX FAST accept territory (`4.0/6.0`) yet hit an immovable **`Weak Reject` ceiling at SOSP**. The ceiling was structural, not engineering quality — the "zero kernel patch" constraint hits four physical walls:
1. **Userspace IPC Cliff (`SECCOMP_RET_USER_NOTIF`):** Monotonic trap costs `5.7–7.28 µs` unloaded P50 (`10.42–39.2 µs` with path resolution / `N=32` contention) → **24%–78% overhead on `50 µs` PCIe Gen4 NVMe** and **19%–48% throughput drop on `tmpfs` (`20k–100k ops/s`)**.
2. **Cross-Context Kernel Worker Blindness:** Userspace tracepoints cannot reliably attribute asynchronous `kworker` delayed allocation (`ext4_do_writepages`, Linux 7.4 `ext4_iomap_writepages`), clean-buffer checkpoint home writes, or `XFS`/`F2FS`/`Btrfs` internal async workers.
3. **Open-Loop TBW / Orlov Fragmentation Paradox:** Syscall pacing stretches time without reducing cumulative bytes (`KiB / completed op`) for non-droppable open-loop workloads, and userspace phase-aligned batching hits a **≤25% ceiling** (`M=4`) under `ext4` block-group dispersion.
4. **`io_uring` & `SIGSTOP` Incompatibility:** Blocking `io_uring_setup` (`-ENOSYS`) breaks modern storage engines (`RocksDB`, `PostgreSQL`, `etcd`), while `SIGSTOP` freezes entire thread groups (`tgid`).

Recent SOSP Best Paper winners — **`bpf_fault`** (SOSP '26 Best Paper & Distinguished Artifact, breaking `userfaultfd` via minimal kernel hooks + eBPF), **`cache_ext`** (SOSP '25, `BPF_MAP_TYPE_STRUCT_OPS` for page cache), **`CortenMM`** (SOSP '25 Best Paper), and **`Prove It to the Kernel`** (SOSP '25 Best Paper) — establish the exact winning blueprint: **a minimal, cleanly verified kernel extension paired with programmable `BPF_MAP_TYPE_STRUCT_OPS` policies and ironclad safety/crash verification**.

Even on **Linux 7.4** (released 2026-12-20, which merged upstream `blk-iocost flushiops`, while `struct iocost_model_ops` BPF `struct_ops` remains an in-flight LKML RFC v12–v15), block-layer controllers cannot solve the **Shared-Metadata Isolation Trilemma**:

| Trilemma Horn | Mechanism | Fundamental Failure Mode |
| :--- | :--- | :--- |
| **1. Bottom-of-Stack Blindness** | `io.max`, `BFQ`, `io.latency + blk-wbt`, Linux 7.4 `blk-iocost + flushiops` | Inspect only BIO `blkcg`; shared commit workers (`jbd2`, `kworker`, `xlog_cil_push_work`, `f2fs_write_checkpoint`, `btrfs-transaction`) run in **root cgroup**, leaking up to **79.5%** of host writes and barriers. |
| **2. Bottom-of-Stack Priority Inversion** | Charging/throttling `jbd2` or `F2FS` CP BIOs or sleeping inside `BPF_LSM` | Throttles workers/callers **holding global FS locks** (`mnt_want_write`, `inode_lock`, `lock_rename`, `j_state_lock`, `cp_global_sem`), freezing compliant foreground databases. |
| **3. Top-of-Stack Userspace IPC Cliff** | Userspace `seccomp_unotify` (`meta_ext-user` / `WearWall v17`) | Incurs `7.28–39.2 µs` IPC RTT (collapsing NVMe & `tmpfs`), misses `io_uring` and `kworker`, and cannot reduce open-loop physical TBW. |

### 1.2 Brutally Honest Audit of `meta_ext v1` (`0ce550c`) vs. Original SOSP Gates
We explicitly retire the re-indexed `§15` gate labels from `v1` and audit `meta_ext v1` honestly against the original SOSP bar:
- **Verified `v1` Proof-of-Concept Wins:** Booted `Linux 7.4.0-meta_ext+` (`798 LOC`), 3 verifier-checked `struct_ops` policies (`TailGuard`, `WearBudget`, `ElasticFair`), `tmpfs` bypass `+13.7 ns` (`0.17%` drop, `531×` vs `meta_ext-user`), `20 Hz` host writes `-87.6%`, open-loop Tier B TBW **`12.02×`** reduction, saturated `SQLite` **`3.05–3.55×`** with **`41.37 bg ops/s`** (`8.55×` vs `TailGuard`, refuting starvation), and 300 s soak `3.12×` TPS / `-29.5%` writes.
- **Honest `v1` Original Gate Score:** **0/8 Fully Passed**, **5/8 Partially Passed** (`G1`, `G3`, `G4`, `G6`, `G8`), **3/8 Missed** (`G2` `CONFIG_LOCKDEP=n`, `G5` only 10 `dm-flakey` runs without volatile-cache reordering, `G7` single RPi 5 microSD + `losetup` + uncalibrated `flushiops=0`).
- **Realistic Production Kernel LOC Target:** Drop the artificial `~580 LOC` cap. `v1` is `798 LOC`; adding full production hardening (`T1`–`T5` + Tier A/B = `+510–830 LOC`) yields **`~1,310–1,630 LOC`** on a **single unified Linux 7.4.0 kernel tree** (both ARM64 RPi 5 and `x86_64` PCIe Gen4 NVMe — zero Linux 6.18 backport divergence!), matching `cache_ext` / `bpf_fault` minimalism without sacrificing corner-case safety.

---

## 2. `meta_ext v2` Kernel Architecture: Eliminating All 7 Forensic Traps (`~1.3–1.6K LOC` on Linux 7.4.0)

Every design choice below incorporates all 7 forensic findings from auditing `v1` and the earlier `T1`–`T5` backlog against upstream Linux 7.4 source code.

### 2.1 Pillar 1: Lock-Free Pre-Admission Across VFS, `OverlayFS`, `io_uring`, and `mmap` (`T1`–`T3`)

#### Fix for Trap 1 (`T1`): Lazy RCU-Walk Exit + Full `mmap` (`wp_page_shared` & `do_shared_fault` + `FAULT_FLAG_VMA_LOCK`)
1. **Conditional `try_to_unlazy()` in `fs/namei.c:open_last_lookups()`:**
   - **Never** call `try_to_unlazy(nd)` unconditionally before checking the policy (that evicts Priority-0 DBs and unthrottled opens from fast multicore RCU-walk!).
   - Because `ops->admit()` is strictly sleep-free and RCU-safe, query `__meta_ext_pre_admit_query()` **inside `LOOKUP_RCU` first**. Only if `v.delay_ns > 0`:
     ```c
     if (nd->flags & LOOKUP_RCU) {
         if (!try_to_unlazy(nd))
             return ERR_PTR(-ECHILD); /* VFS retries cleanly in ref-walk */
     }
     __meta_ext_pre_admit_sleep(v.delay_ns);
     ```
2. **Complete `MAP_SHARED` Page-Fault Admission (`mm/memory.c`):**
   - Hook **both** `wp_page_shared()` (existing clean shared page) **and** `do_shared_fault()` (first write fault on newly mapped/extended shared page before `do_page_mkwrite()`).
   - **Support Per-VMA Locks (`FAULT_FLAG_VMA_LOCK`):** On Linux 6.4–7.4, most faults take per-VMA locks rather than `mmap_lock`. Do **not** skip `FAULT_FLAG_VMA_LOCK`; when `delay_ns > 0` and `FAULT_FLAG_ALLOW_RETRY` is set (and `!(flags & FAULT_FLAG_TRIED)`):
     - Release the folio reference (`folio_put()`),
     - Drop whichever lock is held via `release_fault_lock(vmf)` (which calls `vma_end_read(vma)` under `FAULT_FLAG_VMA_LOCK` or `mmap_read_unlock(mm)` under `mmap_lock`),
     - Sleep in `TASK_KILLABLE` with **0 locks held**, and return `VM_FAULT_RETRY`.
3. **Unconditional Atomic-Context Assertion + Dual `CONFIG_PROVE_LOCKING=y` Kernel Build:**
   - Place `WARN_ON_ONCE(in_atomic() || rcu_preempt_depth() > 0)` in `__meta_ext_pre_admit_sleep()` even on production builds, and maintain **`kernel_meta_ext_lockdep.img`** (`CONFIG_PROVE_LOCKING=y`, `CONFIG_DEBUG_ATOMIC_SLEEP=y`, `CONFIG_PROVE_RCU=y`) for mandatory CI verification (`J1`).

#### Fix for Trap 2 (`T2`): `OverlayFS` NULL-Safe Backing Resolution & Top-Level Zero-Lock `copy_up` Pre-Admission
1. **NULL-Safe `meta_ext_backing_bdev(sb)` (`fs/overlayfs/super.c`):**
   - Read-only (`lower-only`) OverlayFS mounts have `ovl_upper_mnt(ofs) == NULL`. Always guard `struct vfsmount *upper = ovl_upper_mnt(ofs); return upper ? upper->mnt_sb->s_bdev : NULL;` via `sb->s_op->meta_backing_bdev` so read-only containers never trigger a NULL-pointer OOPS.
2. **Abolish Sleeping Inside `ovl_copy_up_one()` (Lockdep Deadlock Prevention):**
   - `ovl_rename`/`ovl_unlink`/`ovl_setattr` reach `ovl_copy_up_one()` **already holding `mnt_want_write()` (`sb_writers`) and `lock_rename()` or parent `inode_lock()`**. Sleeping there violates `J1`.
   - Instead, at **top-level 0-lock VFS entry** (`open_last_lookups` with write flags, `filename_renameat2`, `filename_unlinkat`, `vfs_truncate`), detect stacked `OverlayFS` dentries lacking an upper inode (`ovl_dentry_upper(dentry) == NULL`), set `META_FL_OVL_COPYUP`, and pass `i_size_read(inode)` as `hint_bytes` so `meta_ext` charges and paces the entire `copy_up` cost **before any VFS or `ovl_inode_lock` is acquired**.
   - Increment/decrement `current->meta_ext_admitted_depth` around top-level VFS calls so lower-FS calls executed inside `ovl_override_creds()` never double-charge or sleep under `ovl_inode_lock`.

#### Fix for Trap 3 (`T3`): Zero-Bloat `io_uring` Per-SQE `hrtimer`, Cancel Safety, `SQPOLL` Identity, & Vector `pwritev2`
1. **Detached `kmem_cache` Timer (`sizeof(struct io_kiocb)` Growth `≤ 8 B`):**
   - **Never** embed `struct hrtimer` (~64 B) inside `struct io_kiocb` (25%+ slab bloat across all reads/sockets) and **never** reuse `req->async_data` (collides with `WRITEV`/`OPENAT2`/`RENAMEAT`).
   - Add a single 8-byte pointer `struct meta_uring_timer *meta_timer` to `struct io_kiocb` (NULL in the common unthrottled path). Only when `delay_ns > 0`, allocate `struct meta_uring_timer { struct hrtimer timer; struct list_head list; struct io_kiocb *req; }` from a dedicated `meta_uring_timer_cache` slab, arm `hrtimer`, and return `IOU_ISSUE_SKIP_COMPLETE` (`-EIOCBQUEUED`). Upon expiry, callback calls `io_req_task_work_add(req)` to resume issue with zero `io-wq` worker exhaustion.
2. **Cancel & Ring-Exit UAF Elimination:**
   - Link every armed `meta_uring_timer` onto `ctx->meta_timer_list` (protected by `ctx->meta_timer_lock`). Both `IORING_OP_ASYNC_CANCEL` and `io_ring_exit_work()` iterate and reclaim timers via `hrtimer_try_to_cancel()` before freeing `req` (0 UAF across 1,000+ cancel/exit races).
3. **Complete Opcode Coverage + `SQPOLL`/`ATTACH_WQ` Cgroup Identity:**
   - Cover `IORING_OP_FSYNC`, `SYNC_FILE_RANGE`, `FALLOCATE`, `FTRUNCATE`, `WRITE`/`WRITEV`/`WRITE_FIXED` (`IOCB_SYNC|IOCB_DSYNC|IOCB_DIRECT`), `OPENAT`, `OPENAT2`, `RENAMEAT`, `UNLINKAT`, `MKDIRAT`.
   - Hook `vfs_writev()` / `do_iter_write()` for `pwritev2(RWF_SYNC|RWF_DSYNC)`.
   - Snapshot `ctx->meta_cgid = meta_ext_current_cgid()` at `io_uring_setup()` creation time; during `IORING_SETUP_SQPOLL` (including shared `IORING_SETUP_ATTACH_WQ` rings), attribute SQEs to `ctx->meta_cgid` rather than `io_sq_thread`!

---

### 2.2 Pillar 2: Zero-Bloat 4-FS Cross-Context Causal Charging & `65 KiB` Eager `bpf_loop` Scaling (`T4`–`T5`)

#### Fix for Trap 4 (`T4`): Linux 7.4 `ext4_iomap_writepages`, `128 B` Compact `journal_head`, Split Dirty/Home-WB Ledger, & 4-FS Async Workers
1. **`ext4` / `jbd2` Complete Path Coverage:**
   - Propagate `wbc->wb->blkcg_css` in **both** `ext4_do_writepages()` **and** Linux 7.4's new **`ext4_iomap_writepages()`** (`buffered_iomap` mount option).
   - Propagate `io_end->meta_cgid` into **`ext4_end_io_rsv_work()`** (unwritten-extent conversion after `fallocate` + async DIO/writeback).
   - **Zero-Bloat Multi-Tenant Shared Checkpoint Block Attribution (`sizeof(struct journal_head) == 128 B`):** Maintain a compact kernel-side cgroup-slot table mapping active `u64 cgid` ↔ `u16 slot_id` (up to `65,535` active cgroups). Store **`u16 b_meta_slots[4]` (exact 8 bytes — identical size to v1's `u64 b_meta_cgid`, 0% slab bloat, stays strictly within 2 cachelines = `128 B`!)** in `struct journal_head`. When a shared bitmap or inode-table block is dirtied by up to 4 tenants before checkpoint removal, `__jbd2_journal_remove_checkpoint()` splits `b_size` proportionally across non-zero slots!
   - **Clean Accounting Separation (Fixing `v1` Table 6 Confusion):** Separate `journal_dirty_bytes` (`charge_dirty(..., flags & ~META_FL_HOME_WB)`) from `ckpt_home_bytes` (`charge_dirty(..., META_FL_HOME_WB)`) in BPF telemetry so `Journal Dirty`, `Committed Journal`, and `Checkpoint Home-WB` are strictly disjoint columns with zero double-counting.
2. **`XFS`, `F2FS`, and `Btrfs` Full Async Worker & Fast-Path Coverage:**
   - **`XFS`:** Tag `struct xfs_log_item::li_meta_cgid` in `xlog_cil_insert_items()` and charge home writeback in **`xfsaild_push()`**; propagate `wbc` cgroup in `xfs_vm_writepages()`.
   - **`F2FS`:** Propagate `wbc` cgroup in `f2fs_write_data_pages()` / `f2fs_write_node_pages()`; tag **`f2fs_gc` (`do_garbage_collect`)** blocks with `META_FL_FS_GC` so background LFS GC is accounted separately rather than mischarged to root or foreground DBs.
   - **`Btrfs` (Resolving `v1`'s `-7.75%` Regression):** Hook **`btrfs_sync_log()`** (`fs/btrfs/tree-log.c` — the fast `fsync` tree-log path used by `SQLite` WAL `fdatasync`) alongside `btrfs_commit_transaction()`, and carry `ordered_extent->meta_cgid` into **`btrfs_finish_ordered_io()`**!

#### Fix for Trap 5 (`T5` — Complete Architectural Replacement): Eager `bpf_loop` + `BPF_MAP_TYPE_CGRP_STORAGE` + Handle-Stop Coalescing
We **completely discard** `BPF_MAP_TYPE_LRU_PERCPU_HASH(65536)` + `4,096`-slot lazy settlement (which suffers cross-CPU lookup misses, `total_dirty` cacheline bouncing, `204.8 ms` wrap-around loss at 20k tx/s NVMe, and `69.5–133.5 MiB` unswappable kernel RAM). Instead:
1. **Per-Tenant State in `BPF_MAP_TYPE_CGRP_STORAGE`:** Native kernel cgroup-local storage (matching upstream `iocost_ms` RFC). Zero fixed hash limit (`N = 1,000+` containers), O(1) lock-free pointer lookup via `bpf_cgrp_storage_get()`, and **0-byte memory leak** automatically freed when a container cgroup exits.
2. **Handle-Stop / Per-CPU Dirty Coalescing:** Accumulate dirty metadata bytes in `handle_t` (or per-CPU scratch) and flush **once** at `jbd2_journal_stop()` / `xlog_cil_insert_items()`, reducing cross-CPU atomic traffic by **`3×–8×`**.
3. **Eager `bpf_loop()` Settlement on a `64`-Slot Active Transaction Table:** Because each block device has at most 2–16 concurrently uncommitted transactions (`ext4/jbd2` ≤ 2, `F2FS` ≤ 2, `Btrfs` ≤ 2, `XFS` CIL ≤ 16), a `64`-slot active transaction table with up to `64` participants per transaction settles **immediately (eagerly)** inside `charge_commit()` via verifier-bounded `bpf_loop()`:
   - **Total BPF Settlement Map Memory:** `64 × (16 B + 64 × 16 B) = 65.0 KiB` (**`1,095×` smaller** than `69.5 MiB` at 64 cores!).
   - **Cross-CPU Lookup Misses:** **0.00%**.
   - **Wrap-Around Settlement Loss for Idle/Paced Tenants:** **0.00%** (settled eagerly at commit, never waits for tenant wakeup!).

---

### 2.3 Pillar 3 & Pillar 4: True Open-Loop Physical TBW Reduction (`find_group_other` + `OptFS` Ordering) & Hot-Swappable `struct_ops` Policies

#### Fix for Trap 6: Tier A `find_group_other` + `mballoc`, Tier B Volatile-Cache Ordering, & Policy Fairness
1. **Tier A Strict-POSIX (`0-RPO`) Physical TBW Reduction (`fs/ext4/ialloc.c` & `mballoc.c`):**
   - Regular files (e.g., `AtomicJSON` `.tmp` files) call **`find_group_other()`** (NOT `find_group_orlov()`, which is `S_ISDIR` only!). Apply `G_coal` locality hinting inside `__ext4_new_inode()` immediately prior to `find_group_other()` **and** align `ext4_mb_regular_allocator()`'s `ac->ac_g_ex.fe_group` to `G_coal` (rotating whenever free inodes or clusters `< 15%`), while foreground Prio-0 DBs and files `> 64 KiB` use standard uncontended groups.
   - Pair with `filemap_fdatawrite_range()` pre-flush during the pre-lock coalescing window and `max_batch_blks` convoy bounding. Benchmark open-loop **`M = 1, 2, 4, 8`** streams (honestly reporting `M=1` single-thread boundary alongside `M=4, 8` multi-tenant group-commit savings targeting **`45–58%`** physical `KiB/op` reduction!).
2. **Tier B Opt-In Bounded-RPO `osync` With Full Volatile Write-Cache Safety (`fs/ext4/fsync.c` & `namei.c`):**
   - When `rpo_suppress == 1` on `ext4_sync_file()` (and before `ext4_rename()` of an RPO-suppressed `.tmp` inode), explicitly bind the inode's dirty pages to the running `jbd2` transaction's ordered-data list via **`jbd2_journal_inode_add_write()` / `jbd2_journal_inode_ranged_write()`** before eliding `ext4_fsync_journal()` + `blkdev_issue_flush()`.
   - Guarantees that even under adversarial volatile disk write-cache reordering between `REQ_PREFLUSH` barriers, `rename(tmp, dst)` **never** commits before `tmp`'s data blocks (**0 zero-byte files across 2,000+ adversarial `dm-log-writes` replays**).
3. **Pillar 4 Policy Engine Enhancements (`struct meta_qos_ops`):**
   - **Atomic Zero-Downtime Hot-Swap & Hierarchical Policy Coexistence:** Support `bpf_link` atomic policy replacement (`TailGuard` ↔ `WearBudget` ↔ `ElasticFair` with `0` dropped calls/errors) and cgroup-subtree policy routing.
   - **Unified Common Provisional Debits:** Standardize non-barrier provisional debit constants across `TailGuard`, `WearBudget`, and `ElasticFair` so every performance delta reflects pure policy semantics (not parameter asymmetry!).
   - **Static Call-Graph Zero-Lock Verifier (`scripts/verify_prelock_ast.py`):** Analyze compiled kernel ELF/LLVM call graphs to prove statically that no call chain into `__meta_ext_pre_admit_sleep()` holds `mnt_want_write`, `inode_lock`, `lock_rename`, `j_state_lock`, `cp_global_sem`, `uring_lock`, or `mmap_lock`.

---

## 3. Uncompromising Two-Tier Hardware & Long-Horizon Experimental Suite (`Exp M1` – `Exp M10`)

> **Zero-Compromise Evaluation Mandate:** No compressed shortcuts. Every comparative experiment executes **`n = 5 × 180 s`** interleaved trials (mean ± 95% CI, CV `< 5%`) on the **exact same Linux 7.4.0 kernel** with **zero `losetup` double-FS artifacts**. Long-horizon tests run **full 12-hour Edge continuous soak (`43,200 s`) + 4-hour Cloud PCIe Gen4 NVMe soak + 24-hour trace replay** and **2,000+ adversarial `dm-log-writes` crash replays**.

### 3.1 Three-Device, Two-Architecture Hardware Matrix

| Platform | Hardware & Architecture | Storage Media & Partitioning | Role in SOSP Best-Paper Proof |
| :--- | :--- | :--- | :--- |
| **Tier 1A: Edge Primary** | Raspberry Pi 5 (4× Cortex-A76, 8 GB RAM, ARM64) | 256 GB Samsung microSD (fresh + 79%-full `O_DIRECT` preconditioned) | Edge flash endurance (`SQLite`, `etcd 3.5.16`, Docker 26.1.5 `overlay2`, 12-hour soak, 24-hour trace replay). |
| **Tier 1B: Edge 2nd Physical Flash** | Raspberry Pi 5 M.2 PCIe NVMe HAT or USB 3.0 SSD (`/dev/nvme0n1` or `/dev/sda`) | **2nd independent flash controller**, tested as shared FS, **4× Raw Physical Partitions**, and **4× `dm-thin` volumes** | Eliminates single-FTL bias & `losetup` completely; proves raw 4-FS generalization & page-cache RAM savings (`≥ 40%`). |
| **Tier 2: Cloud Fast NVMe** | Multi-core `x86_64` PCIe Gen4 NVMe Server (CloudLab `c6525-25g` or lab NVMe server) | Enterprise PCIe Gen4 NVMe SSD (`10–50 µs` flush latency, `20k–50k+` tx/s) | Proves `meta_ext` `< 0.8%` CPU / `< 150 ns` fast-path vs `meta_ext-user` `24–78%` cliff; `N=64` scaling; `PostgreSQL 16`, `RocksDB 9 (io_uring)`, 3-node `etcd`, 4-hour Cloud soak. |

### 3.2 Complete 10-Suite Experimental Protocol (`Exp M1` – `Exp M10`)

1. **`Exp M1` (Fast-Path & `tmpfs` Cliff, `meta_ext` vs `meta_ext-user`):** `N = 1, 8, 16, 32, 64` containers across `10–50 µs` Gen4 NVMe, 2nd flash, and microSD; `tmpfs` `50k–100k ops/s` throughput drop & per-call ns overhead; `sizeof(io_kiocb)` & `sizeof(journal_head)` slab audit.
2. **`Exp M2` (4-FS Cross-Context Byte Conservation):** `4,000 × 8 KiB` multi-file async `delalloc` (`fsync=0`), `fallocate + DIO` (`ext4_end_io_rsv_work`), Linux 7.4 `ext4 buffered_iomap`, `XFS xfsaild`, `F2FS f2fs_gc`, `Btrfs btrfs_sync_log + btrfs_finish_ordered_io`, nested sub-cgroups, `+20 MiB/s` host noise. Disjoint 4-column balance (`Direct Data`, `Journal/Log`, `Home-WB`, `Unmatched < 1.0–1.5%`).
3. **`Exp M3` (Open-Loop 100% Completion TBW & 2,000+ Adversarial `dm-log-writes` Crash Proof):**
   - Fixed Poisson arrivals (`M = 1, 2, 4, 8` containers × `5, 15, 30 Hz`, **100.0% completion, 0 backlog**): Unprotected vs `ext4 min_batch_time` vs `Rate-Only` vs **Tier A (`0-RPO` + `G_coal` `find_group_other`/`mballoc` + pre-flush)** vs **Tier B (`rpo_ms = 100, 500` `osync` + `jbd2_journal_inode_add_write`)**.
   - **`dm-log-writes` 2,000+ Replays:** Both (a) strict `REQ_PREFLUSH` FIFO and (b) **adversarial volatile write-cache random un-flushed BIO dropping/reordering** (`CrashMonkey`/`OptFS` methodology); verify `0` `e2fsck -fn` errors, `0` 0-byte/corrupt files, and publish exact RPO rollback distribution (`≤ rate_hz × rpo_s + 1`).
4. **`Exp M4` (Zero-Strawman Linux 7.4 Baseline Showdown & Iso-Background-Throughput Pareto, `n = 5 × 180 s`):**
   - **All 10 baselines on identical Linux 7.4.0 kernel:** Unprotected, `io.max (wbps=350K)`, **`io.max (wiops = 4, 5, 10, 20)`** (on `AtomicJSON` 4K, `ZeroXattr` 0B, and variable 4K/64K SST), `BFQ 1000:1 + io.max`, `io.latency (5ms) + blk-wbt`, **`blk-iocost + flushiops` calibrated via `iocost_coef_gen.py` (6 coeffs) + dedicated `fio --direct=1 --fsync=1` (`REQ_PREFLUSH|REQ_FUA`) flush benchmark (full `io.cost.model` & `io.cost.qos` published!)**, `ext4 FastCommit` / `data=writeback`, **`PAIO-Byte`** (same `meta_ext` byte telemetry + static channel cap), `meta_ext-user`, and **`meta_ext` (`TailGuard` / `WearBudget` A & B / `ElasticFair` with unified provisional debits)**.
5. **`Exp M5` (Raw Physical Partitions & `dm-thin` vs. Shared FS + `meta_ext`, `n = 5 × 180 s`):** Zero `losetup`; `4×` Raw Partitions vs `4×` `dm-thin` vs Shared `overlay2` + `meta_ext` across 8–16 containers, measuring DB TPS/P99, `REQ_PREFLUSH` serialization, static space stranding, and **page-cache RAM footprint (`≥ 35–40%` savings)**.
6. **`Exp M6` (Raw-Partition 4-FS Generalization, `n = 5 × 180 s`):** Identical `TailGuard`/`WearBudget` BPF binary on raw-partition `ext4`, `XFS`, `F2FS`, and `Btrfs` (verifying `btrfs_sync_log` recovery to **`≥ 1.5–2.0×` TPS**!).
7. **`Exp M7` (Cloud `x86_64` PCIe Gen4 NVMe Scale-Up, `N = 4..64`, `n = 5 × 180 s`):** `RocksDB 9` (`io_uring` enabled) + `filebench varmail`, `PostgreSQL 16` (`pgbench` TPC-B) + `500 MiB` OCI tar unpack under `ElasticFair`, `65 KiB` eager `bpf_loop` settlement at `≥ 20,000 tx/s` (`0` ring overwrites, `< 0.8–1.5%` CPU).
8. **`Exp M8` (Edge Production Stack & Live Hot-Swap, `n = 5 × 180 s`):** Live Linux 7.4 `Docker 26.1.5 overlay2` (4–32 containers), single-node & 3-node `etcd 3.5.16` Raft (`5/25/50 Hz`, leader election stability), 90%-read / 10%-write `SQLite` mix, `apt`/OCI unpack, and **live `bpf_link` policy hot-swap (`TailGuard → WearBudget → ElasticFair`, 0 errors)**.
9. **`Exp M9` (Long-Horizon Endurance: 12-Hour Edge Soak + 4-Hour Cloud NVMe Soak + 24-Hour Trace Replay):** `MQTTSpool` `rate_hz=0` fixed so both add-ons genuinely saturate `700 KiB/s`; `144 × 5-min` windows on Edge + `48 × 5-min` windows on Cloud NVMe + 24-hour full trace replay; `0 B` slab/BPF leak, `±1.5–2.5%` stability, `0.00%` binary `GiB` audit error.
10. **`Exp M10` (14-Vector Adversarial Evasion & `lockdep` Security Audit):** `O_DIRECT` + `fork`/`SCM_RIGHTS`, `io_uring` `FSYNC`/`OPENAT2`/`RENAMEAT`/`WRITEV`/`SQPOLL+ATTACH_WQ` + 1,000× `ASYNC_CANCEL`/ring-exit races, `mmap(MAP_SHARED)` `wp_page_shared` & `do_shared_fault` under `VMA_LOCK`, `pwritev2(RWF_DSYNC)`, `splice`/`sendfile`/`truncate`, `K=64` threads, nested cgroups, read-only `OverlayFS`, `/tmp` `100k ops/s` storm — **0 `SIGSTOP`, 0 `lockdep` splats, 0 UAF**.

---

## 4. Single Unified Master Verification Matrix (`J1` – `J12`, Subsuming `G1` – `G8`)

Every SOSP requirement and Best-Paper stretch target is unified below. **Every gate is enforced automatically by CI (`scripts/verify_gates.py`, `scripts/verify_prelock_ast.py`, `scripts/audit_numbers.py`, `scripts/verify_dblp.py`).**

| ID (Orig. Gate) | Target & Task | Hard SOSP PASS Gate | **Mandatory Best-Paper Target (Zero-Compromise Goal)** | Automated Oracle & Mandatory Failure Action |
| :--- | :--- | :--- | :--- | :--- |
| **`J1` (`G2`)** | Zero-Lock Safety, Lazy `LOOKUP_RCU`, & `mmap` `VMA_LOCK` (`T1`) | `kernel_meta_ext_lockdep.img` (`PROVE_LOCKING=y`, `DEBUG_ATOMIC_SLEEP=y`, `PROVE_RCU=y`): `xfstests` quick + 32-thread 30 min stress → **`0`** lockdep splats, **`0`** sleeping-in-atomic, **`0`** static call-graph violations. | Full 10-suite execution (`>10^8` calls) **`0`** lockdep warnings + public `scripts/verify_prelock_ast.py` static ELF/LLVM proof. | Any single `BUG`/`WARNING` halts benchmarks immediately; relocate hook above `mnt_want_write`/`inode_lock`. |
| **`J2` (`G6`)** | Live Linux 7.4 `Docker overlay2` & `copy_up` (`T2`) | 4–16 Docker `overlay2` containers: `admit_calls > 0` (`tmpfs` false bypass `0`), `ovl_inode_lock` lockdep **`0`**, DB TPS **`≥ 2.2×`**, `copy_up` burst **`≥ 85%`** paced, read-only overlayfs OOPS **`0`**. | 16–32 Docker `overlay2` containers: `SQLite`/`etcd` TPS **`≥ 2.8×`**, 100% top-level `META_FL_OVL_COPYUP` pre-admission verified. | `admit_calls == 0` or nested sleep → fix `meta_ext_backing_bdev()` NULL guard & top-level `ovl_dentry_upper` check. |
| **`J3` (`G6`)** | Full `io_uring` + `pwritev2` + Non-Blocking Ring (`T3`, `M10`) | Mixed ring (64 `READ` + 256 delayed `FSYNC`/`OPENAT2`/`RENAMEAT`/`UNLINKAT`/`WRITEV`): quota **`±5%`**, co-sharing `READ` P99 drop **`< 10%`**, `io-wq` starvation **`0`**, `SQPOLL+ATTACH_WQ` `100%`, 1,000 cancel/exit UAF **`0`**, 14-vector `M10` `SIGSTOP = 0`. | Detached `kmem_cache` timer with `sizeof(io_kiocb)` delta **`≤ 8 B`**, co-sharing `READ` P99 drop **`< 3%`**. | `READ` stall `> 50 ms` or cancel UAF → audit `ctx->meta_timer_list` & `hrtimer_try_to_cancel()`. |
| **`J4` (`G3`)** | 4-FS Async Workers, `128 B` `jh`, & `Btrfs` Recovery (`T4`, `M2`) | `4,000×8 KiB` async `delalloc`, `ext4_end_io_rsv_work`, `ext4_iomap_writepages`, `xfsaild`, `f2fs_gc`, `btrfs_sync_log+ordered_io`: error **`< 5.0%`** (`delalloc ≥ 97%`), `Unmatched < 1.5%`, `Btrfs` TPS **`≥ 1.5×`**. | **`sizeof(journal_head) == 128 B`** (`0%` slab bloat via `u16 b_meta_slots[4]`), 4-FS `Unmatched < 1.0%`, `Btrfs` TPS **`≥ 2.0×`**, clean disjoint Dirty/Home-WB ledger. | `Btrfs` TPS `< 1.0×` or async root leak `> 5%` → propagate `meta_cgid` into work item struct & verify `btrfs_sync_log`. |
| **`J5` (`G1, G3`)** | High-IOPS NVMe (`20k+ tx/s`) & `N=64` Scaling (`T5`, `M1`) | Eager `bpf_loop` + `CGRP_STORAGE` + handle coalescing: `N=64`, `≥ 20,000 tx/s` NVMe → `ring_overwrites == 0`, participant drop **`0.00%`**, idle-tenant loss **`0.00%`**, CPU **`< 1.5%`**, `tmpfs` drop **`< 1.0%`**, fast-path **`< 150 ns`**. | Total BPF settlement map RAM **`≤ 128 KiB`** (`~65 KiB` target, `1,095×` vs `LRU_PERCPU_HASH`), `N=64` CPU **`< 0.8%`**. | `ring_overwrites > 0` or CPU `> 1.5%` → profile `jbd2_journal_stop` coalescing & `bpf_cgrp_storage_get`. |
| **`J6` (`G4, G5`)** | Open-Loop TBW (Tier A & B) + `dm-log-writes` Crash Proof (`T6`, `M3`) | ① 100.0% completion (`0` drops): Tier A (`G_coal` + pre-flush) `M=4` `KiB/op` **`≥ 40%`** cut (DB P99 `< 5%`, `M=1` reported honestly), Tier B (`rpo_ms=500`) **`≥ 8×`** cut.<br>② `≥ 1,000` `dm-log-writes` replays (incl. volatile-cache reordering): **`0`** `e2fsck -fn` errors, **`0`** 0-byte/corrupt files, RPO loss `≤ rate_hz × rpo_s + 1`. | Tier A `M=4` **`45–55%`** + `M=8` **`≥ 50%`** `KiB/op` cut; **`≥ 2,000`** adversarial volatile-cache `dm-log-writes` replays with `0` integrity errors. | Even `1` corrupt/0-byte file → enforce `jbd2_journal_inode_add_write()` before `rename`; if `M=4` Tier A lands `30–39%`, report exact number + block breakdown honestly. |
| **`J7` (`G7`)** | Calibrated Linux 7.4 Baselines & Pareto Frontier (`T7`, `M4`) | Same Linux 7.4.0 kernel, `n = 5 × 180 s` (95% CI): `io.max (wiops=4,5,10,20)`, `iocost_coef_gen.py` + `fio` calibrated `flushiops > 0` `blk-iocost`, `BFQ+io.max`, `PAIO-Byte`, `meta_ext-user`. Iso-bg-throughput DB TPS **`≥ 1.35×`** or P99 **`-35%`**, `ZeroXattr`/variable **`≥ 3×`**, unified provisional debits. | Strict Pareto-frontier dominance across all 10 baselines (Tier B **`≥ 7×`** bg `ops/s` at same journal budget + `20 Hz` writes **`-85%+`**). | Publish exact `io.cost.model` & `io.cost.qos`; if `wiops=5` ties on fixed-4K `AtomicJSON`, report parity honestly & contrast `ZeroXattr`/variable/`ElasticFair`/Tier B. |
| **`J8` (`G7`)** | Raw Partitions / `dm-thin` 4-FS & Page-Cache RAM (`T8`, `M5–M6`) | `losetup = 0%`, `n = 5 × 180 s` (fresh `mkfs` + warm WAL, CV `< 5%`): Shared FS + `meta_ext` saves **`≥ 35%`** page-cache RAM vs `4×` Partitions / `dm-thin` (16 containers) with DB P99 within `15%` or better. | Shared FS + `meta_ext` beats `4×` Partitions on **both** DB P99 (coalesced `REQ_PREFLUSH`) and RAM (**`-40%+`**). | CV `> 10%` → enforce `blkdiscard` + fixed steady-state warm-up before every trial. |
| **`J9` (`G7`)** | Multi-Architecture & Multi-Device Generalization (`T9`, `M1, M7`) | ≥ 2 independent physical devices & 2 architectures (RPi 5 microSD + `x86_64` PCIe Gen4 NVMe): NVMe fast-path **`< 1.0%`** (`< 150 ns` vs `24–78%` `meta_ext-user`), `PostgreSQL`/`RocksDB`/`etcd` P99 **`≥ 2.0×`**. | **All 3 physical tiers** (Edge microSD + 2nd USB/M.2 flash + Cloud `x86_64` PCIe Gen4 NVMe) fully reproduced. | Must secure `x86_64` NVMe node + RPi 5 2nd flash in Week 1; otherwise halt SOSP track. |
| **`J10` (`G6, G7`)** | Production Apps & Zero-Downtime Hot-Swap (`T9–T10`, `M7–M8`) | Linux 7.4 `n = 5 × 180 s`: `etcd 3.5.16` `>100 ms` spikes **`0.0%`**, `RocksDB 9 (io_uring)` `-ENOSYS = 0` & P99 **`≥ 2.0×`**, `PostgreSQL 16` P99 **`≥ 2.0×`**, `ElasticFair` OCI unpack **`≥ 2.5×`** vs `io.max`, `bpf_link` hot-swap errors **`0`**. | 3-node `etcd` leader-election stability + 90%-read `SQLite` read P99 **`-50%+`**. | Any app incompatibility → trace missing syscall/`io_uring` flag via `ftrace`/`dmesg`. |
| **`J11` (`G8`)** | Full-Length Endurance Soaks & Arithmetic CI (`M9`) | Fixed `MQTTSpool` `rate_hz=0`, **12-hour Edge soak (`43,200 s`, 144×5m)** + **24-hour trace replay**: rate **`±2.5%`**, slab/BPF leak **`0 B`**, `audit_numbers.py` binary `GiB = MiB / 1024` error **`0.00%`**. | **12-hour Edge soak + 4-hour Cloud NVMe soak + 24-hour trace replay** all completed at **`±1.5%`** stability & `0 B` leak. | `≥ 0.01 GiB` mismatch → `Makefile` aborts PDF build (`exit 1`). |
| **`J12` (`G8`)** | 12-Page SOSP Manuscript, DBLP CI & Distinguished Artifact | `11.5–12.0` pp body, `check_style.py = 0`, `Overfull \hbox > 2pt = 0`, `0` TikZ overlaps, `55+` refs 100% DBLP-verified (incl. Ref `[7]` `BMC` exact authors `Ghigoff, Sopena, Lazri, Blin, Muller`), `DOUBLE_BLIND_CLEAN`, `make artifact-verify`. | **SOSP Distinguished Artifact** (`bpf_fault`-grade one-click `run_all.sh` + KVM/bare-metal harness + auto-plot + `audit_numbers.py`). | Any visual overlap, DBLP mismatch, or unverified claim blocks commit. |

---

## 5. SOSP '27 Critical-Path Execution Roadmap (12.5 Weeks to Est. April 2, 2027 Deadline)

> **Timeline Baseline:** As of 2026-12-26, estimated SOSP '27 deadlines (based on SOSP '26 cadence: Abstract ~2027-03-26, Paper ~2027-04-02; official CFP TBD) leave **97 days (13.86 weeks)**. Because we refuse all experimental shortcuts (`n = 5 × 180 s`, 12h Edge + 4h Cloud soak + 24h trace replay + 2,000 `dm-log-writes` replays ≈ `75–100` machine hours run largely overnight/unattended across parallel RPi 5 + `x86_64` NVMe machines), total critical path is **12.5 weeks** (~1.4 weeks buffer).

| Phase | Weeks | Critical-Path Deliverables (Zero Compromise) | Mandatory Gate Exit |
| :--- | :--- | :--- | :--- |
| **Phase 0: Dual-Arch Infra & KVM `lockdep` CI** | **W1** | Lock in `x86_64` PCIe Gen4 NVMe node + RPi 5 2nd physical flash (`/dev/sda` or M.2 NVMe HAT); unify both on **Linux 7.4.0**; establish `/dev/kvm` 3-min automated `CONFIG_PROVE_LOCKING=y` regression CI + RPi 5 `tryboot` safety protocol. | Pre-`J1`, Pre-`J9` |
| **Phase A: Kernel Hardening (`T1`–`T5` Revised)** | **W1–W2.5** | Implement lazy `try_to_unlazy` + `do_shared_fault`/`VMA_LOCK` (`T1`), NULL-safe `OverlayFS` + top-level `META_FL_OVL_COPYUP` (`T2`), detached `kmem_cache` `io_uring` `hrtimer` + cancel list + `ctx->meta_cgid` (`T3`), `ext4_iomap_writepages` + `128 B` `u16 b_meta_slots[4]` + `xfsaild`/`f2fs_gc`/`btrfs_sync_log` (`T4`), **Eager `bpf_loop` + `CGRP_STORAGE` + handle coalescing (`65 KiB`)** (`T5`), `bpf_link` hot-swap, and `scripts/verify_prelock_ast.py`. | **`J1`, `J2`, `J3`, `J4`, `J5` PASS** |
| **Phase B: Tier A/B TBW & 2,000+ Adversarial Crash Proof (`T6`)** | **W2.5–W4.5** | Implement `find_group_other` + `mballoc` `G_coal` (`M=1,2,4,8`) and Tier B `jbd2_journal_inode_add_write` ordered-data binding; run **`≥ 2,000` `dm-log-writes` adversarial volatile-cache replays** (`Exp M3`). | **`J6` PASS** |
| **Phase C: Full-Length Edge + Raw-Partition Matrix (`T7`–`T8`)** | **W4.5–W7** | Execute full **`n = 5 × 180 s`** `Exp M1`, `M2`, `M4` (all 10 Linux 7.4 baselines with `iocost_coef_gen.py` + `fio` calibrated `flushiops > 0`, `wiops=4,5,10,20`, unified debits), `M5` (`4×` Raw Partitions / `dm-thin` RAM vs P99), `M6` (raw 4-FS). | **`J7`, `J8` PASS** |
| **Phase D: Cloud Gen4 NVMe Scale-Up, Prod Stack & Long Soaks (`T9`–`T10`)** | **W7–W10** | Execute full **`n = 5 × 180 s`** `Exp M7` (`x86_64` Gen4 NVMe `N=4..64`, `PostgreSQL 16`, `RocksDB 9 io_uring`, `varmail`), `M8` (3-node `etcd`, 32-cont. Docker `overlay2`, `bpf_link` hot-swap), `M10` (14-vector security audit), and **unattended overnight `M9` (12h Edge soak + 4h Cloud NVMe soak + 24h trace replay)**. | **`J9`, `J10`, `J11` PASS** |
| **Phase E: SOSP Best-Paper Manuscript & Distinguished Artifact** | **W10–W12.5** | Regenerate all `STATOR`-style TikZ figures from final `v2` JSONs, enforce `Makefile` gates (`check_style.py`, `audit_numbers.py`, `verify_dblp.py`), package one-click `make artifact-verify` KVM+bare-metal artifact, full page-by-page visual audit. | **`J12` PASS → Submit SOSP '27** |

### Strict Week-10 Go/Kill Rule
- **GO for SOSP '27 Best Paper:** All **`J1`–`J12` PASS** (including `x86_64` Gen4 NVMe `J9`, `CONFIG_PROVE_LOCKING=y` `J1`, `≥ 2,000` `dm-log-writes` `J6`, and 12h+4h+24h `J11`).
- **HOLD / PIVOT:** If at Week 10 either `J1` (`CONFIG_PROVE_LOCKING=y`) or `J9` (2nd architecture PCIe Gen4 NVMe) is still unmet, do **not** submit a compromised draft to SOSP '27 — hold until every gate passes or target USENIX FAST '28 Fall (est. Sept 2027).
