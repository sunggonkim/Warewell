/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _META_EXT_COMMON_H
#define _META_EXT_COMMON_H

/*
 * v2.1-LOCKED: 64-slot active transaction table with up to 64 participants/tx
 * settled eagerly via bpf_loop() (total tx_ring_map = 65.0 KiB), paired with
 * lockless tenant_slots[4096] array and disjoint journal_dirty vs ckpt_home.
 */
#define META_MAX_TENANTS      4096
#define META_TX_RING_SIZE     64
#define META_TX_RING_MASK     (META_TX_RING_SIZE - 1)
#define META_TX_MAX_PARTIC    64

#define META_PRIO_CRITICAL    0
#define META_PRIO_NORMAL      1
#define META_PRIO_BULK        2

#define META_CFG_F_ENABLED    (1U << 0)
#define META_CFG_F_LOCALITY   (1U << 1)
#define META_CFG_F_RPO_OPTIN  (1U << 2)

/* Unified provisional debits across all 3 policies (apples-to-apples fairness) */
#define META_PROV_SYNC_BARRIER  12288ULL
#define META_PROV_DIR_OP        8192ULL
#define META_PROV_OTHER_OP      4096ULL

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
	__u64 dirty_bytes_total;      /* DISJOINT: journal/log metadata dirtied (excludes HOME_WB!) */
	__u64 kworker_bytes_total;    /* subset of dirty_bytes from kworker delalloc writeback */
	__u64 ckpt_home_bytes_total;  /* DISJOINT: clean-buffer checkpoint home-location writes */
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
	__u64 ring_overwrites;
	__u64 participant_drops;
};

struct meta_tx_slot {
	__u64 tx_seq;
	__u64 total_dirty;
	__u32 nr_entries;
	__u32 settled;
	__u64 cgids[META_TX_MAX_PARTIC];
	__u64 dirty[META_TX_MAX_PARTIC];
};

#endif /* _META_EXT_COMMON_H */
