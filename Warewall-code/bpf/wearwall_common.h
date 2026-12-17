#ifndef WEARWALL_COMMON_H
#define WEARWALL_COMMON_H

#ifdef __BPF__
typedef __u64 ww_u64;
typedef __u32 ww_u32;
#else
#include <stdint.h>
typedef uint64_t ww_u64;
typedef uint32_t ww_u32;
#endif

#define WW_MAX_CGROUPS 256
#define WW_MAX_TXNS    128

/*
 * Per-cgroup causality counters observed inside the kernel via eBPF
 * tracepoints (jbd2_handle_start, jbd2_handle_stats, ext4_sync_file_enter,
 * jbd2_start_commit, jbd2_end_commit, block_rq_issue).
 *
 * Maps directly to the 3-factor causality model:
 *   C_i = alpha * H_i + beta * M_i + gamma * S_i
 */
struct ww_cgroup_stats {
    ww_u64 handle_starts;      /* H_i: journal handle acquisitions */
    ww_u64 requested_blocks;   /* Requested credits across handles */
    ww_u64 dirtied_blocks;     /* M_i: actual dirty metadata blocks (jbd2_handle_stats) */
    ww_u64 sync_calls;         /* S_i: explicit fsync/fdatasync commit triggers */
    ww_u64 exact_data_bytes;   /* Data bio bytes attributed directly to cgroup */
    ww_u64 attrib_jbd2_bytes;  /* Causality-attributed shared jbd2 block bytes */
    ww_u64 shared_ovhd_bytes;  /* Shared/unattributable background overhead share */
    ww_u64 last_update_ns;
};

/*
 * Per-(transaction_id, cgroup_id) contribution record for compound
 * jbd2 transactions shared by multiple concurrent containers.
 */
struct ww_txn_key {
    ww_u32 tid;                /* jbd2 transaction ID */
    ww_u32 pad;
    ww_u64 cgroup_id;
};

struct ww_txn_contrib {
    ww_u32 handles;
    ww_u32 dirtied_blocks;
    ww_u32 sync_triggers;
    ww_u32 pad;
};

/*
 * Ring-buffer event emitted to wearwalld upon each jbd2 commit completion
 * so userspace can combine kernel causality counters with block-layer stats
 * and update per-tenant admission-control token buckets.
 */
struct ww_commit_event {
    ww_u64 ts_ns;
    ww_u32 tid;
    ww_u32 total_handles;
    ww_u32 total_dirtied_blocks;
    ww_u32 total_sync_triggers;
    ww_u64 jbd2_block_bytes;   /* Host-visible block bytes issued by jbd2 during commit */
    ww_u64 commit_duration_ns;
};

#endif /* WEARWALL_COMMON_H */
