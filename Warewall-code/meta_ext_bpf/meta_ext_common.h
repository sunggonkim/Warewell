/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _META_EXT_COMMON_H
#define _META_EXT_COMMON_H

/*
 * v2.1-LOCKED: 2-Level Slot Architecture
 *   - Level 1 (admit / sync charge_dirty): cgid -> u32 slot_id (1..4095)
 *   - Level 2 (charge_commit bpf_loop & HOME_WB): 100% lockless O(1)
 *     BPF_MAP_TYPE_ARRAY (tenant_cfg_slots[4096], tenant_state_slots[4096])
 *   - Active transaction table: 64 slots x 64 u16 participants = 42.0 KiB
 */
#define META_MAX_SLOTS        4096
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
	__u64 cgid;            /* reverse cgroup_id for JSON telemetry dump */
	__u64 rate_bps;        /* per-tenant metadata/journal budget (bytes/sec) */
	__u64 burst_bytes;     /* token bucket burst capacity (bytes) */
	__u32 priority;        /* 0=critical, 1=normal, 2=bulk */
	__u32 rpo_ms;          /* Tier B opt-in bounded-RPO window in ms (0=strict POSIX) */
	__u32 locality_pool;   /* Tier A rotating block-group pool K (>0 enables) */
	__u32 flags;
};

struct meta_tenant_state {
	__u64 cgid;                   /* bound cgroup_id (0 = unused slot) */
	__s64 tokens;                 /* current token balance (bytes, can go negative) */
	__u64 last_refill_ns;
	__u64 last_active_ns;
	__u64 last_rpo_flush_ns;
	__u64 dirty_bytes_total;      /* DISJOINT: journal/log metadata dirtied */
	__u64 kworker_bytes_total;    /* subset of dirty_bytes from kworker delalloc */
	__u64 ckpt_home_bytes_total;  /* DISJOINT: clean-buffer checkpoint home WB */
	__u64 committed_bytes_total;  /* causal share of committed phys_bytes */
	__u64 admit_calls;
	__u64 delayed_calls;
	__u64 delay_ns_total;
	__u64 rpo_suppressed;
};

struct meta_global_cfg {
	__u64 dev_rate_bps;       /* device-wide physical write budget (0 = unlimited) */
	__u64 dev_burst_bytes;
	__u64 coalesce_delay_ns;  /* Tier A pre-lock coalescing window */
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
	__u32 next_slot;          /* monotonic bump allocator for dynamic unregistered cgroups */
	__u32 pad;
};

struct meta_tx_slot {
	__u64 tx_seq;
	__u64 total_dirty;
	__u32 nr_entries;
	__u32 settled;
	__u16 slots[META_TX_MAX_PARTIC]; /* compact u16 slot_id -> lockless ARRAY lookup! */
	__u64 dirty[META_TX_MAX_PARTIC];
};

#endif /* _META_EXT_COMMON_H */
