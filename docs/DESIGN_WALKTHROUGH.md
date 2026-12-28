# Undergrad's Deep-Dive Walkthrough: How `meta_ext` Modifies the Linux Kernel

> **Who is this guide for?** Any CS undergraduate or graduate student who knows basic C and OS concepts (processes, locks, filesystems, syscalls) and wants to understand **exactly why and how** `meta_ext` modifies 45 Linux kernel files (+2,340 LOC) without breaking locks, bloating memory, or slowing down `tmpfs`.

---

## 1. The Big Picture: Why 3 Planes?

In Linux, a single file operation like `rename("tmp.json", "state.json"); fsync(dir_fd);` passes through **three very different worlds**:

1. **System Call Entry (VFS / `io_uring` / `mmap`):** The kernel knows *who* called (which container `cgroup`), and holds **zero filesystem locks** — so it is 100% safe to sleep here!
2. **Filesystem & Journal (`ext4/jbd2`, `XFS`, `F2FS`, `Btrfs`):** The kernel holds directory locks, inode mutexes, and journal handles, and hands dirty metadata to shared background threads (`jbd2`, `kworker`) that run in the **root cgroup**. You **cannot** sleep here, or you freeze the entire system!
3. **eBPF Policy Engine (`struct meta_qos_ops`):** A programmable, verifier-checked brain that connects World 1 and World 2.

```mermaid
sequenceDiagram
    participant C as Container Process (cg=20)
    participant VFS as Plane 1: Pre-Lock Admission
    participant BPF as Plane 3: eBPF struct_ops
    participant FS as Plane 2: ext4 / jbd2 (Root)

    C->>VFS: fsync(fd) [0 locks held!]
    VFS->>VFS: Has backing block dev? (if tmpfs -> exit in <10 ns!)
    VFS->>BPF: ops->admit(cg=20, op=FSYNC)
    BPF-->>VFS: delay = 15 ms (over token budget)
    Note over VFS: Trigger non-blocking data pre-flush<br/>Sleep 15 ms (TASK_KILLABLE, 0 locks held!)
    VFS->>FS: Acquire inode/journal locks & dirty metadata
    FS->>BPF: ops->charge_dirty(cg=20, tx=1042, 12 KiB)
    Note over FS: Shared jbd2 thread commits 40 KiB<br/>(runs in ROOT cgroup!)
    FS->>BPF: ops->charge_commit(tx=1042, phys=40 KiB, commit_ns)
    BPF->>BPF: Settle proportional share to cg=20's token bucket!
```

---

## 2. Plane 1: Zero-Lock Pre-Admission (`+660 LOC`)

### The Golden Rule: **Zero-Lock Sleep Invariant**
> *Never sleep while holding a VFS superblock write counter (`mnt_want_write`), directory `inode_lock`, folio lock, journal handle, or `io_uring` ring lock.*

Why? In our controlled ablation, delaying a noisy add-on for just 15 ms **after** it acquires a `jbd2` handle crashes co-located SQLite throughput from **463.0 TPS down to 20.1 TPS (23× worse!)** because `jbd2` cannot close the transaction while the add-on is asleep!

### How `meta_ext` Enforces This Across All 4 Linux I/O Interfaces

#### (A) Standard POSIX Syscalls (`fs/sync.c`, `fs/namei.c`, `fs/open.c`, `fs/read_write.c`)
- **Fast Bypass (`<10 ns`):** Before touching any BPF map, `meta_ext` checks a static jump label (`static_branch_unlikely(&meta_ext_enabled)`) and `meta_ext_backing_dev(sb)`. If the file is on `tmpfs`, `procfs`, or a pipe (`dev == 0`), it returns immediately in registers.
- **Lazy RCU-Walk Exit:** Linux path lookups (`open()`) run lock-free under RCU (`LOOKUP_RCU`). Calling `try_to_unlazy()` unconditionally would hurt multicore scaling. Instead, `meta_ext` queries `ops->admit()` *inside* RCU (since BPF `admit()` never sleeps!) and only drops out of RCU walk when `delay_ns > 0`.
- **Re-entrancy Guard (`current->meta_ext_admitted_depth`):** Sometimes a top-level syscall (like `pwritev2(RWF_DSYNC)`) internally calls `vfs_fsync_range()` *after* acquiring `sb_writers`. Incrementing `admitted_depth` on top-level entry ensures nested internal calls never re-sleep while holding locks.

#### (B) Stacked Container Filesystems (`fs/overlayfs/`)
Docker containers run on `OverlayFS`, which stacks a read-only lower image and a writable upper directory. Two subtle traps exist:
1. **`ovl_sb->s_bdev` is always `NULL`!** Without special handling, `meta_ext` would mistake Docker containers for `tmpfs` and bypass them! We added a clean `super_operations::meta_backing_dev()` callback that safely resolves the upper filesystem's block device (returning `0` for read-only overlays so they never OOPS).
2. **`copy_up` amplification:** Modifying 1 byte (or even `chmod`/`chown`) on a lower-layer file forces `OverlayFS` to copy the entire file to the upper layer. `meta_ext` gates `copy_up` at zero-lock `ovl_open()` and VFS `setattr` entry points *before* `ovl_inode_lock` is acquired, cutting copy-up storms by **96.9%**.

#### (C) Asynchronous `io_uring` (`io_uring/io_uring.c`)
You **cannot** call `schedule_hrtimeout()` inside `io_uring` submission, because one ring can mix 64 throttled `FSYNC` requests with 64 fast `READ` requests!
- **Detached Soft-Timer (`0%` Slab Bloat):** We add a pointer `meta_timer` inside a disjoint `union` in `struct io_kiocb` (so `sizeof(struct io_kiocb)` stays **256 bytes** — zero memory overhead!).
- When an SQE needs a delay, `meta_ext` allocates a tiny timer from a dedicated slab cache, arms it with `HRTIMER_MODE_REL_SOFT`, and returns `IOU_ISSUE_SKIP_COMPLETE`. The ring immediately moves on to serve co-running `READ`s at **29.6 µs P99**!
- When the timer fires, it queues a task-work callback (`meta_ext_uring_resume_tw`) that marks `REQ_F_META_ADMITTED` and re-issues the SQE cleanly. An `atomic_cmpxchg` handshake guarantees zero use-after-free races even under 100% `ASYNC_CANCEL` and ring-exit storms.

#### (D) Shared-Memory `mmap` (`mm/memory.c`)
A process can bypass `write(2)` by mapping a file with `MAP_SHARED` and writing to memory addresses.
- `meta_ext` hooks `wp_page_shared()` and `do_shared_fault()` **after `folio_unlock()`** and **before `do_page_mkwrite()`**.
- When throttled, it sets a single-retry flag (`current->meta_ext_fault_retried = 1`), drops the folio and VMA/`mmap` lock via `release_fault_lock(vmf)`, sleeps in the 0-lock zone, and returns `VM_FAULT_RETRY`.

---

## 3. Plane 2: Cross-Context Causal Charging (`+448 LOC` Across 4 Filesystems)

### Problem: How do you bill Container A when a *different kernel thread* writes its metadata?

```mermaid
flowchart TD
    S["Sync Syscall (Tenant A)<br/>dirties 12 KiB"] --> T["Tag journal_head<br/>b_meta_slots[4] (u16 x 4 = 8 B)<br/>0% Slab Bloat (128 B)"]
    K["kworker Writeback (delalloc)<br/>reads wbc->wb->blkcg -> Tenant A<br/>dirties 4 KiB"] --> T
    T --> R["Lockless BPF Transaction Ring<br/>Tx #1042: A=16 KiB, B=16 KiB"]
    J["jbd2 Commit (Root Cgroup)<br/>writes 40 KiB phys (+8 KiB headers)"] --> R
    R --> P["Proportional Settlement (bpf_loop)<br/>Tenant A: 20 KiB | Tenant B: 20 KiB<br/>Debit 4 KiB residual each"]
    C["Checkpoint Home-WB<br/>__jbd2_journal_remove_checkpoint"] -->|"Splits across b_meta_slots[4]"| P
```

1. **Zero-Bloat `u16` Cgroup Slot Table:** Instead of storing 64-bit cgroup IDs everywhere or doing expensive hash lookups under journal locks, `meta_ext` maps each active cgroup to a compact **`u16` slot ID** (reclaimed via FIFO-RCU when containers exit — verified **10,000/10,000 ephemeral cgroups reclaimed in 3.98 s** with 0 leaks). Child sub-cgroups automatically inherit their parent's configured quota slot (**-97.0%** child-cgroup escape).
2. **Zero-Bloat `journal_head` Tagging (`128 B`):** `struct journal_head` stores `u16 b_meta_slots[4]` (8 bytes), fitting inside the existing 128-byte SLUB cacheline! Up to 4 tenants sharing a single bitmap or inode-table block split the checkpoint home-writeback cost fairly.
3. **`kworker` Delayed Allocation (`delalloc`):** Before `ext4_do_writepages()`, `ext4_iomap_writepages()`, or `ext4_end_io_rsv_work()` allocates blocks, `meta_ext` copies the writeback control's cgroup ID into `current->meta_ext_wbc_cgid`. Every metadata block dirtied by that `kworker` is automatically billed to the container that wrote the file!
4. **4-Filesystem Adapters:** The exact same two callbacks (`charge_dirty` + `charge_commit`) instrument:
   - **`ext4/jbd2`:** Sync handles, `kworker` writeback, `jbd2` commit, and checkpoint home-WB.
   - **`XFS`:** CIL item insertion (`xlog_cil_insert_items`) and log write chains (`xlog_cil_write_chain`).
   - **`F2FS`:** Node updates (`set_node_addr`), roll-forward `fsync`, checkpoints (`f2fs_write_checkpoint`), and GC (`META_FL_FS_GC`).
   - **`Btrfs`:** Delayed tree references, tree-log fast paths (`btrfs_sync_log`), ordered I/O completion, and a scalar `.meta_backing_dev` hook for multi-device volumes.

---

## 4. Plane 3: Programmable eBPF `struct_ops` & Two-Tier Flash Wear Reduction

### The Minimal 4-Callback Interface (`include/linux/meta_ext.h`)

```c
struct meta_qos_ops {
    /* Plane 1: Called with 0 locks held. Returns packed (delay_ns | locality_hint | rpo_flag) */
    u64  (*admit)(const struct meta_admit_ctx *ctx);

    /* Plane 2: Non-blocking O(1) RCU hooks reporting dirty & physical commit costs */
    void (*charge_dirty)(u64 cgid, u32 dev_id, u64 tx_seq, u64 bytes, u32 flags);
    void (*charge_commit)(u32 dev_id, u64 tx_seq, u64 phys_bytes, u32 flushes, u64 commit_ns);

    /* Lifecycle: Called post-RCU when a container's u16 slot is recycled */
    void (*slot_release)(u16 slot);
};
```

### Two-Tier Physical Flash Wear (TBW) Reduction

1. **Strict-POSIX Mode (`meta_ext`, 0-RPO):**
   - Keeps every `fsync()` 100% crash-durable!
   - When multiple background containers write to separate directories (`M=4`), `ext4` normally scatters their inodes and data across different block groups — dirtying 4× as many bitmaps and inode tables.
   - `meta_ext` returns a `locality_hint` that steers background allocations in `ialloc.c` and `mballoc.c` into a shared coalesce block group ($G_{\text{coal}}$), cutting physical flash writes by **34.6%–41.5%** with zero loss of POSIX semantics!
2. **Opt-In Bounded-RPO Mode (`meta_ext-RPO`):**
   - Telemetry add-ons often tolerate losing the last 500 ms of logs on power loss, as long as files are **never half-written or zero-byte** (crash-atomic).
   - For opted-in cgroups on `data=ordered` + `BARRIER` mounts, `ext4_sync_file()` writes data pages to disk but elides redundant journal commits and `REQ_PREFLUSH` barriers within `rpo_ms`.
   - **Crash-Atomicity Proof:** Inside `ext4_rename()`, `meta_ext` pins the renamed file's full byte range (`jbd2_journal_inode_ranged_write`) to the rename transaction so data blocks *always* hit flash before the rename commits — verified across **1,000/1,000 adversarial `dm-log-writes` replays with 0 corrupt or zero-byte files**!

---

## 5. Want to Explore Visually?

Open [`docs/index.html`](index.html) in any web browser to interact with the **Live Trilemma Simulator**, **Clickable Kernel Layer Explorer**, and **Benchmark Dashboard**!
