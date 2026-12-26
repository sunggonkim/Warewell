/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _META_EXT_COMMON_H
#define _META_EXT_COMMON_H

#define META_MAX_TENANTS      64
#define META_TX_RING_SIZE     64
#define META_TX_RING_MASK     (META_TX_RING_SIZE - 1)
#define META_TX_MAX_PARTIC    8

#define META_PRIO_CRITICAL    0
#define META_PRIO_NORMAL      1
#define META_PRIO_BULK        2

#define META_CFG_F_ENABLED    (1U << 0)
#define META_CFG_F_LOCALITY   (1U << 1)
#define META_CFG_F_RPO_OPTIN  (1U << 2)

struct meta_tenant_cfg {
	__u64 rate_bps;        /* per-tenant metadata/journal budget (bytes/sec) */
	__u64 burst_bytes;     /* token bucket burst capacity (bytes) */
	__u32 priority;        /* 0=critical, 1=normal, 2=bulk */
	__u32 rpo_ms;          /* Tier B opt-in bounded-RPO window in ms (0=strict POSIX) */
	__u32 locality_pool;   /* Tier A rotating block-group hint (>0 enables) */
	__u32 flags;
};

struct meta_tenant_state {
	__s64 tokens;                 /* current token balance (bytes, can go negative for debt) */
	__u64 last_refill_ns;
	__u64 last_active_ns;
	__u64 last_rpo_flush_ns;
	__u64 dirty_bytes_total;      /* total metadata bytes dirtied in-kernel */
	__u64 kworker_bytes_total;    /* subset re-attributed from kworker delalloc writeback */
	__u64 ckpt_home_bytes_total;  /* subset charged from jbd2 clean-buffer checkpoint home WB */
	__u64 committed_bytes_total;  /* causal share of committed journal/checkpoint phys_bytes */
	__u64 admit_calls;
	__u64 delayed_calls;
	__u64 delay_ns_total;
	__u64 rpo_suppressed;
};

struct meta_global_cfg {
	__u64 dev_rate_bps;       /* device-wide physical write budget (0 = unlimited) */
	__u64 dev_burst_bytes;
	__u64 coalesce_delay_ns;  /* Tier A pre-lock coalescing window (e.g., 10-25 ms) */
	__u32 crit_grace_ms;      /* window after critical tenant activity for TailGuard */
	__u32 flags;
};

struct meta_global_state {
	__s64 dev_tokens;
	__u64 last_refill_ns;
	__u64 last_crit_ns;
	__u64 total_commits;
	__u64 total_commit_bytes;
	__u64 total_flushes;
};

struct meta_tx_slot {
	__u64 tx_seq;
	__u64 total_dirty;
	__u32 nr_entries;
	__u32 pad;
	__u64 cgids[META_TX_MAX_PARTIC];
	__u64 dirty[META_TX_MAX_PARTIC];
};

#endif /* _META_EXT_COMMON_H */
