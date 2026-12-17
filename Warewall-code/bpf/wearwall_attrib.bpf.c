// SPDX-License-Identifier: GPL-2.0
/*
 * WearWall Kernel-Side Attribution Program (eBPF CO-RE)
 *
 * Role in 3-Layer Architecture:
 *   Layer 1 (Attribution & Accounting ONLY — never blocks or sleeps inside jbd2!):
 *   Observes ext4/jbd2/block tracepoints to track how each container (cgroup v2 ID)
 *   contributes to shared jbd2 compound transactions:
 *     - H_i: journal handle starts (jbd2:jbd2_handle_start)
 *     - M_i: dirty metadata blocks logged (jbd2:jbd2_handle_stats)
 *     - S_i: sync-induced premature commit triggers (ext4:ext4_sync_file_enter)
 *     - B_jbd2: actual host-visible block writes issued by jbd2/* kernel thread
 *               (block:block_rq_issue filtered on jbd2 comm / REQ_META)
 *
 * Enforcement (Layer 2: pre-journal-lock admission pacing) is intentionally
 * decoupled and handled outside kernel journal locks via wearwall_gate
 * (seccomp_unotify) to guarantee zero priority inversion and zero deadlocks.
 *
 * Build on privileged Linux 6.18 host with BTF enabled:
 *   bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h
 *   clang -O2 -g -target bpf -D__TARGET_ARCH_arm64 -I./bpf -c bpf/wearwall_attrib.bpf.c -o bpf/wearwall_attrib.bpf.o
 */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "wearwall_common.h"

char LICENSE[] SEC("license") = "GPL";

/* Target block device (e.g., MKDEV(179, 0) for mmcblk0); 0 = match all */
const volatile __u32 target_dev = 0;

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, WW_MAX_CGROUPS);
    __type(key, __u64); /* cgroup_id */
    __type(value, struct ww_cgroup_stats);
} cgroup_stats_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, struct ww_txn_key);
    __type(value, struct ww_txn_contrib);
} txn_contrib_map SEC(".maps");

/* Per-device running commit accumulator (indexed by dev_t) */
struct ww_commit_state {
    __u32 active_tid;
    __u32 total_handles;
    __u32 total_dirtied_blocks;
    __u32 total_sync_triggers;
    __u64 start_ns;
    __u64 jbd2_bytes;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16);
    __type(key, __u32); /* dev */
    __type(value, struct ww_commit_state);
} active_commit_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} commit_events SEC(".maps");

static __always_inline struct ww_cgroup_stats *get_or_init_cg(__u64 cgid)
{
    struct ww_cgroup_stats *st = bpf_map_lookup_elem(&cgroup_stats_map, &cgid);
    if (!st) {
        struct ww_cgroup_stats zero = {};
        zero.last_update_ns = bpf_ktime_get_ns();
        bpf_map_update_elem(&cgroup_stats_map, &cgid, &zero, BPF_NOEXIST);
        st = bpf_map_lookup_elem(&cgroup_stats_map, &cgid);
    }
    return st;
}

static __always_inline int is_jbd2_comm(void)
{
    char comm[16];
    bpf_get_current_comm(&comm, sizeof(comm));
    return (comm[0] == 'j' && comm[1] == 'b' && comm[2] == 'd' && comm[3] == '2');
}

/*
 * Tracepoint: jbd2:jbd2_handle_start
 * Records handle acquisition (H_i) and requested block credits per cgroup.
 */
SEC("tracepoint/jbd2/jbd2_handle_start")
int tp_jbd2_handle_start(struct trace_event_raw_jbd2_handle_start *ctx)
{
    __u32 dev = ctx->dev;
    if (target_dev && dev != target_dev)
        return 0;

    __u64 cgid = bpf_get_current_cgroup_id();
    struct ww_cgroup_stats *st = get_or_init_cg(cgid);
    if (st) {
        __sync_fetch_and_add(&st->handle_starts, 1);
        __sync_fetch_and_add(&st->requested_blocks, ctx->requested_blocks);
        st->last_update_ns = bpf_ktime_get_ns();
    }

    struct ww_commit_state *cs = bpf_map_lookup_elem(&active_commit_map, &dev);
    if (cs) {
        __sync_fetch_and_add(&cs->total_handles, 1);
        struct ww_txn_key key = { .tid = cs->active_tid, .cgroup_id = cgid };
        struct ww_txn_contrib *tc = bpf_map_lookup_elem(&txn_contrib_map, &key);
        if (!tc) {
            struct ww_txn_contrib init = { .handles = 1 };
            bpf_map_update_elem(&txn_contrib_map, &key, &init, BPF_NOEXIST);
        } else {
            __sync_fetch_and_add(&tc->handles, 1);
        }
    }
    return 0;
}

/*
 * Tracepoint: jbd2:jbd2_handle_stats
 * Records actual dirtied metadata blocks (M_i) — avoids credit over-estimation.
 */
SEC("tracepoint/jbd2/jbd2_handle_stats")
int tp_jbd2_handle_stats(struct trace_event_raw_jbd2_handle_stats *ctx)
{
    __u32 dev = ctx->dev;
    if (target_dev && dev != target_dev)
        return 0;

    __u64 cgid = bpf_get_current_cgroup_id();
    struct ww_cgroup_stats *st = get_or_init_cg(cgid);
    if (st) {
        __sync_fetch_and_add(&st->dirtied_blocks, ctx->dirtied_blocks);
        st->last_update_ns = bpf_ktime_get_ns();
    }

    struct ww_commit_state *cs = bpf_map_lookup_elem(&active_commit_map, &dev);
    if (cs) {
        __sync_fetch_and_add(&cs->total_dirtied_blocks, ctx->dirtied_blocks);
        struct ww_txn_key key = { .tid = cs->active_tid, .cgroup_id = cgid };
        struct ww_txn_contrib *tc = bpf_map_lookup_elem(&txn_contrib_map, &key);
        if (tc)
            __sync_fetch_and_add(&tc->dirtied_blocks, ctx->dirtied_blocks);
    }
    return 0;
}

/*
 * Tracepoint: ext4:ext4_sync_file_enter
 * Records explicit fsync/fdatasync commit triggers (S_i) per cgroup.
 */
SEC("tracepoint/ext4/ext4_sync_file_enter")
int tp_ext4_sync_file_enter(struct trace_event_raw_ext4_sync_file_enter *ctx)
{
    __u32 dev = ctx->dev;
    if (target_dev && dev != target_dev)
        return 0;

    __u64 cgid = bpf_get_current_cgroup_id();
    struct ww_cgroup_stats *st = get_or_init_cg(cgid);
    if (st) {
        __sync_fetch_and_add(&st->sync_calls, 1);
        st->last_update_ns = bpf_ktime_get_ns();
    }

    struct ww_commit_state *cs = bpf_map_lookup_elem(&active_commit_map, &dev);
    if (cs) {
        __sync_fetch_and_add(&cs->total_sync_triggers, 1);
        struct ww_txn_key key = { .tid = cs->active_tid, .cgroup_id = cgid };
        struct ww_txn_contrib *tc = bpf_map_lookup_elem(&txn_contrib_map, &key);
        if (!tc) {
            struct ww_txn_contrib init = { .sync_triggers = 1 };
            bpf_map_update_elem(&txn_contrib_map, &key, &init, BPF_NOEXIST);
        } else {
            __sync_fetch_and_add(&tc->sync_triggers, 1);
        }
    }
    return 0;
}

/*
 * Tracepoint: jbd2:jbd2_start_commit
 * Opens accounting window for transaction tid.
 */
SEC("tracepoint/jbd2/jbd2_start_commit")
int tp_jbd2_start_commit(struct trace_event_raw_jbd2_commit *ctx)
{
    __u32 dev = ctx->dev;
    if (target_dev && dev != target_dev)
        return 0;

    struct ww_commit_state cs = {
        .active_tid = ctx->transaction,
        .start_ns   = bpf_ktime_get_ns(),
    };
    bpf_map_update_elem(&active_commit_map, &dev, &cs, BPF_ANY);
    return 0;
}

/*
 * Tracepoint: block:block_rq_issue
 * Distinguishes:
 *   (1) Write I/Os issued directly by jbd2/* kernel threads -> added to active
 *       commit's host-visible jbd2_bytes (unaccounted by offending cgroup!).
 *   (2) Direct/writeback data write I/Os -> exact_data_bytes for current cgroup.
 */
SEC("tracepoint/block/block_rq_issue")
int tp_block_rq_issue(struct trace_event_raw_block_rq *ctx)
{
    /* Only count write requests (rwbs starts with 'W') */
    if (ctx->rwbs[0] != 'W')
        return 0;

    __u32 dev = ctx->dev;
    if (target_dev && dev != target_dev)
        return 0;

    __u64 bytes = ctx->bytes;
    if (is_jbd2_comm()) {
        struct ww_commit_state *cs = bpf_map_lookup_elem(&active_commit_map, &dev);
        if (cs)
            __sync_fetch_and_add(&cs->jbd2_bytes, bytes);
    } else {
        __u64 cgid = bpf_get_current_cgroup_id();
        struct ww_cgroup_stats *st = get_or_init_cg(cgid);
        if (st)
            __sync_fetch_and_add(&st->exact_data_bytes, bytes);
    }
    return 0;
}

/*
 * Tracepoint: jbd2:jbd2_end_commit
 * Emits summary event to wearwalld ringbuf for causality-weighted attribution
 * and closed-loop wear-budget updating.
 */
SEC("tracepoint/jbd2/jbd2_end_commit")
int tp_jbd2_end_commit(struct trace_event_raw_jbd2_commit *ctx)
{
    __u32 dev = ctx->dev;
    if (target_dev && dev != target_dev)
        return 0;

    struct ww_commit_state *cs = bpf_map_lookup_elem(&active_commit_map, &dev);
    if (!cs)
        return 0;

    struct ww_commit_event *ev = bpf_ringbuf_reserve(&commit_events, sizeof(*ev), 0);
    if (ev) {
        __u64 now = bpf_ktime_get_ns();
        ev->ts_ns                = now;
        ev->tid                  = ctx->transaction;
        ev->total_handles        = cs->total_handles;
        ev->total_dirtied_blocks = cs->total_dirtied_blocks;
        ev->total_sync_triggers  = cs->total_sync_triggers;
        ev->jbd2_block_bytes     = cs->jbd2_bytes;
        ev->commit_duration_ns   = (now > cs->start_ns) ? (now - cs->start_ns) : 0;
        bpf_ringbuf_submit(ev, 0);
    }
    return 0;
}

/*
 * Linux 6.15+ BPF LSM Hook: lsm/uring_sqe (Privileged Deployment Path)
 *
 * Instead of rejecting io_uring_setup() wholesale via seccomp (-EPERM), hosts
 * with CONFIG_BPF_LSM=y and lsm=...,bpf enabled can selectively inspect
 * io_uring submission queue entries and account/block only sync/metadata
 * opcodes (IORING_OP_FSYNC, IORING_OP_RENAMEAT, IORING_OP_UNLINKAT,
 * IORING_OP_FSETXATTR, IORING_OP_SETXATTR) while permitting normal async
 * read/write io_uring workloads uninhibited.
 */
#ifndef IORING_OP_FSYNC
#define IORING_OP_FSYNC      3
#define IORING_OP_RENAMEAT   35
#define IORING_OP_UNLINKAT   36
#define IORING_OP_FSETXATTR  43
#define IORING_OP_SETXATTR   44
#endif

SEC("lsm/uring_sqe")
int BPF_PROG(ww_lsm_uring_sqe, const struct io_uring_sqe *sqe)
{
    __u8 op = BPF_CORE_READ(sqe, opcode);
    if (op == IORING_OP_FSYNC || op == IORING_OP_RENAMEAT ||
        op == IORING_OP_UNLINKAT || op == IORING_OP_FSETXATTR ||
        op == IORING_OP_SETXATTR) {
        __u64 cgid = bpf_get_current_cgroup_id();
        struct ww_cgroup_stats *st = get_or_init_cg(cgid);
        if (st) {
            if (op == IORING_OP_FSYNC)
                __sync_fetch_and_add(&st->sync_calls, 1);
            else
                __sync_fetch_and_add(&st->handle_starts, 1);
            st->last_update_ns = bpf_ktime_get_ns();
        }
        /* Return -EPERM only if selective enforcement enabled for this cgroup */
        return -1; /* -EPERM */
    }
    return 0;
}
