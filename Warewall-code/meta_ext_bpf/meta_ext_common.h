/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * meta_ext_common.h — Shared ABI between Linux 7.4 kernel, eBPF policies,
 *                     and libbpf userspace controller (meta_ext_ctl).
 */
#ifndef _META_EXT_COMMON_H
#define _META_EXT_COMMON_H

#define META_MAX_SLOTS			4096
#define META_TX_RING_SIZE		256
#define META_MAX_DEVS			256
#define META_TX_MAX_PARTIC		64
#define META_MAX_DELAY_NS		200000000ULL
#define META_NS_PER_SEC			1000000000ULL

/* Operation classes (must match include/linux/meta_ext.h) */
#define META_OP_SYNC_BARRIER		1
#define META_OP_CREATE_UNLINK		2
#define META_OP_RENAME_LINK		3
#define META_OP_ATTR_EXTENT		4
#define META_OP_DIRECT_SYNC_IO		5
#define META_OP_MMAP_MKWRITE		6

/* Flags (low 16 bits; upper 16 bits carry kernel u16 slot) */
#define META_FL_DIR_SYNC		(1U << 0)
#define META_FL_KWORKER_WBC		(1U << 1)
#define META_FL_HOME_WB			(1U << 2)
#define META_FL_IO_URING		(1U << 3)
#define META_FL_OVL_COPYUP		(1U << 4)
#define META_FL_FS_GC			(1U << 5)
#define META_FL_RPO_UNSUPPORTED		(1U << 6)
#define META_FL_SYNCFS_GLOBAL		(1U << 7)
#define META_FL_DATASYNC_CLEAN		(1U << 8)
#define META_FL_COW_META		(1U << 9)
#define META_FL_BUFFERED_DELALLOC	(1U << 10)
#define META_FL_FLAGS_MASK		0x0000FFFFU
#define META_FL_SLOT_SHIFT		16

/* Packed 64-bit verdict */
#define META_VERDICT_LOCALITY_SHIFT	32
#define META_VERDICT_RPO_BIT		(1ULL << 40)
#define META_VERDICT_RPO_MS_SHIFT	41
#define META_VERDICT_RPO_MS_MASK	0x7FFULL

/* Per-tenant config flags */
#define META_CFG_F_LOCALITY		(1U << 0)
#define META_CFG_F_RPO_OPTIN		(1U << 1)
#define META_CFG_F_UNTRUSTED		(1U << 2) /* SyncShield untrusted tenant */
#define META_CFG_F_CONFIGURED		(1U << 3) /* Explicitly registered tenant */
#define META_CFG_F_DIR_EXEMPT		(1U << 4) /* AppAware: also match parent_ino (WAL rot / VACUUM) */

/* Magic numbers */
#define META_BTRFS_SUPER_MAGIC		0x9123683EU

/* Ablation modes in meta_global_cfg.ablation_mode */
#define META_ABL_FULL			0
#define META_ABL_PROV_ONLY		1	/* Ignore charge_dirty & charge_commit */
#define META_ABL_NO_COMMIT		2	/* Charge dirty only, ignore charge_commit */
#define META_ABL_NO_HOME_WB		3	/* Ignore META_FL_HOME_WB */

struct meta_tenant_cfg {
	__u64 rate_bps;		/* 0 = unlimited (Prio-0 foreground) */
	__u64 burst_bytes;
	__u16 priority;		/* 0 = foreground DB, 1 = background */
	__u16 flags;		/* META_CFG_F_* */
	__u16 rpo_ms;		/* Tier B bounded RPO window (ms) */
	__u16 locality_hint;	/* Non-zero G_coal group hint */
	__u32 wal_dev_id;	/* AppAware: WAL backing dev_id (0=wildcard for compat) */
	__u32 db_dev_id;	/* AppAware: DB backing dev_id (0=wildcard; 48 B total, 0 B bloat) */
	__u64 wal_ino;		/* AppAware: foreground WAL inode (0=disabled) */
	__u64 db_ino;		/* AppAware: foreground main DB inode (0=disabled) */
};

struct meta_tenant_state {
	__u64 cgid;
	__s64 tokens;
	__u64 last_refill_ns;
	__u64 last_rpo_flush_ns;
	__u64 prov_outstanding;		/* Unreconciled provisional debit */
	__u64 last_prov_ns;
	__u64 total_tokens_debited;	/* Net tokens debited for accounting audit */
	__u64 dirty_bytes;
	__u64 kworker_bytes;
	__u64 ckpt_home_bytes;
	__u64 committed_bytes;
	__u64 admit_calls;
	__u64 delayed_calls;
	__u64 delay_ns_total;
	__u64 rpo_suppressed;
};

struct meta_global_cfg {
	__u64 dev_cap_bps;
	__u64 dev_burst_bytes;
	__u64 coalesce_ns;
	__u64 fg_grace_ns;
	__u64 target_slo_ns;		/* AutoTailGuard target commit SLO (ns) */
	__u32 ablation_mode;		/* META_ABL_* */
	__u32 _pad;
};

struct meta_global_state {
	__u32 dev_id;
	__u32 dev_slot_overflows;
	__u64 last_fg_ns;
	__s64 dev_tokens;
	__u64 last_dev_refill_ns;
	__u64 last_activity_ns;
	__u64 last_aimd_ns;
	__u64 total_commits;
	__u64 total_commit_bytes;
	__u64 total_flushes;
	__u64 ema_commit_ns;		/* Closed-loop EWMA of hardware commit_ns */
	__u64 aimd_rate_bps;		/* AutoTailGuard dynamic background rate */
	__u64 ring_overwrites;
	__u64 participant_drops;
};

struct meta_tx_slot {
	__u32 dev_id;
	__u32 _pad;
	__u64 nr_entries;
	__u64 tx_seq;
	__u64 total_dirty;
	__u32 slots[META_TX_MAX_PARTIC];
	__u32 dirty[META_TX_MAX_PARTIC];
};

static __always_inline __u64 meta_pack_v(__u32 delay_ns, __u8 loc, __u8 rpo)
{
	return ((__u64)delay_ns) |
	       (((__u64)loc) << META_VERDICT_LOCALITY_SHIFT) |
	       (rpo ? META_VERDICT_RPO_BIT : 0ULL);
}

static __always_inline __u64 meta_pack_v_rpo(__u32 delay_ns, __u8 loc, __u8 rpo, __u16 rpo_ms)
{
	__u64 clamped = rpo_ms > 2047 ? 2047ULL : (__u64)rpo_ms;

	return ((__u64)delay_ns) |
	       (((__u64)loc) << META_VERDICT_LOCALITY_SHIFT) |
	       (rpo ? (META_VERDICT_RPO_BIT | (clamped << META_VERDICT_RPO_MS_SHIFT)) : 0ULL);
}

#ifdef __BPF__
static __always_inline __u64 calc_provisional(const struct meta_admit_ctx *mctx)
{
	__u64 cost = 1024ULL;

	if (mctx->op_class == META_OP_SYNC_BARRIER)
		cost = 8192ULL;
	else if (mctx->op_class == META_OP_RENAME_LINK)
		cost = 2048ULL;
	else if (mctx->op_class == META_OP_CREATE_UNLINK)
		cost = 1024ULL;

	/* CoW filesystems (flagged by FS adapter via META_FL_COW_META) amplify rename/sync metadata */
	if ((mctx->flags & META_FL_COW_META) &&
	    (mctx->op_class == META_OP_RENAME_LINK ||
	     mctx->op_class == META_OP_SYNC_BARRIER))
		cost = 32768ULL;

	if (mctx->flags & META_FL_SYNCFS_GLOBAL)
		cost = 65536ULL;
	return cost;
}
#endif

#endif /* _META_EXT_COMMON_H */
