/* SPDX-License-Identifier: GPL-2.0 */
/*
 * meta_ext_slot_helpers.h — Shared 2-Level Lockless Slot & Eager bpf_loop Helpers (v2.1-LOCKED)
 *
 * Level 1 (admit / sync charge_dirty): cgid_to_slot_map resolves cgid -> u32 slot [1..4095].
 * Level 2 (charge_commit bpf_loop & HOME_WB): 100% lockless O(1) BPF_MAP_TYPE_ARRAY
 * indexing into tenant_cfg_slots[4096] & tenant_state_slots[4096] (zero hash/cgroup locks!).
 */
#ifndef _META_EXT_SLOT_HELPERS_H
#define _META_EXT_SLOT_HELPERS_H

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, META_MAX_SLOTS);
	__type(key, __u64);
	__type(value, __u32);
} cgid_to_slot_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, META_MAX_SLOTS);
	__type(key, __u32);
	__type(value, struct meta_tenant_cfg);
} tenant_cfg_slots SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, META_MAX_SLOTS);
	__type(key, __u32);
	__type(value, struct meta_tenant_state);
} tenant_state_slots SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct meta_global_cfg);
} global_cfg_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct meta_global_state);
} global_state_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, META_TX_RING_SIZE);
	__type(key, __u32);
	__type(value, struct meta_tx_slot);
} tx_ring_map SEC(".maps");

static __always_inline __u32 resolve_or_alloc_slot(__u64 cgid, __u64 now, __u64 burst)
{
	__u32 *sp = bpf_map_lookup_elem(&cgid_to_slot_map, &cgid);
	if (sp) {
		__u32 slot = *sp;
		if (slot > 0 && slot < META_MAX_SLOTS) {
			struct meta_tenant_state *st = bpf_map_lookup_elem(&tenant_state_slots, &slot);
			if (st && st->cgid == 0) {
				st->cgid = cgid;
				st->tokens = (__s64)burst;
				st->last_refill_ns = now;
				st->last_active_ns = now;
				st->last_rpo_flush_ns = now;
			}
			return slot;
		}
	}
	__u32 zero = 0;
	struct meta_global_state *gst = bpf_map_lookup_elem(&global_state_map, &zero);
	if (!gst)
		return 0;
	__u32 next = gst->next_slot + 1;
	if (next >= META_MAX_SLOTS)
		return 0;
	gst->next_slot = next;
	bpf_map_update_elem(&cgid_to_slot_map, &cgid, &next, BPF_NOEXIST);
	sp = bpf_map_lookup_elem(&cgid_to_slot_map, &cgid);
	if (!sp)
		return 0;
	__u32 slot = *sp;
	if (slot > 0 && slot < META_MAX_SLOTS) {
		struct meta_tenant_state *st = bpf_map_lookup_elem(&tenant_state_slots, &slot);
		if (st && st->cgid == 0) {
			st->cgid = cgid;
			st->tokens = (__s64)burst;
			st->last_refill_ns = now;
			st->last_active_ns = now;
			st->last_rpo_flush_ns = now;
		}
		return slot;
	}
	return 0;
}

static __always_inline __u64 calc_provisional(const struct meta_admit_ctx *mctx)
{
	if (mctx->flags & (1U << 5)) { /* META_FL_OVL_COPYUP */
		__u64 h = mctx->hint_bytes;
		if (h > 65536) h = 65536;
		return h > META_PROV_DIR_OP ? h : META_PROV_DIR_OP;
	}
	if (mctx->op_class == 0) /* META_OP_SYNC_BARRIER */
		return META_PROV_SYNC_BARRIER;
	if (mctx->op_class == 1 || mctx->op_class == 2) /* CREATE/UNLINK/RENAME */
		return META_PROV_DIR_OP;
	return META_PROV_OTHER_OP;
}

struct tx_add_ctx {
	struct meta_tx_slot *slot;
	__u16 tslot;
	__u64 bytes;
	__u32 inserted;
};

static long tx_add_cb(__u32 i, void *data)
{
	struct tx_add_ctx *c = data;
	struct meta_tx_slot *slot = c->slot;

	if (i >= META_TX_MAX_PARTIC)
		return 1;
	__u32 idx = i;
	asm volatile("" : "+r"(idx));
	idx &= (META_TX_MAX_PARTIC - 1);
	if (idx < slot->nr_entries) {
		if (slot->slots[idx] == c->tslot) {
			__sync_fetch_and_add(&slot->dirty[idx], c->bytes);
			c->inserted = 1;
			return 1;
		}
		return 0;
	}
	slot->slots[idx] = c->tslot;
	slot->dirty[idx] = c->bytes;
	slot->nr_entries = idx + 1;
	c->inserted = 1;
	return 1;
}

struct tx_settle_ctx {
	struct meta_tx_slot *slot;
	__u64 phys_bytes;
	__u64 total_d;
	__u32 n;
	__u32 charge_all; /* 1 for ElasticFair, 0 for prio>0 only */
};

static long tx_settle_cb(__u32 i, void *data)
{
	struct tx_settle_ctx *c = data;

	if (i >= c->n || i >= META_TX_MAX_PARTIC)
		return 1;
	__u32 idx = i;
	asm volatile("" : "+r"(idx));
	idx &= (META_TX_MAX_PARTIC - 1);
	__u32 tslot = c->slot->slots[idx];
	__u64 d = c->slot->dirty[idx];
	if (tslot == 0 || tslot >= META_MAX_SLOTS)
		return 0;
	__u64 share = (c->phys_bytes * d) / c->total_d;

	/* 100% LOCKLESS O(1) ARRAY INDEXING — zero hash lock, zero cgroup refcount! */
	struct meta_tenant_state *st = bpf_map_lookup_elem(&tenant_state_slots, &tslot);
	struct meta_tenant_cfg *cfg = bpf_map_lookup_elem(&tenant_cfg_slots, &tslot);
	if (st) {
		__sync_fetch_and_add(&st->committed_bytes_total, share);
		if (cfg && (cfg->flags & META_CFG_F_ENABLED) &&
		    (c->charge_all || cfg->priority > META_PRIO_CRITICAL) &&
		    share > d) {
			__s64 floor = -((__s64)(cfg->burst_bytes ? cfg->burst_bytes : 65536) * 4);
			st->tokens -= (__s64)(share - d);
			if (st->tokens < floor)
				st->tokens = floor;
		}
	}
	return 0;
}

static __always_inline void common_charge_dirty(__u64 cgid, __u64 tx_seq, __u64 bytes,
						__u32 flags, __u32 charge_all)
{
	__u64 now = bpf_ktime_get_ns();
	__u32 zero = 0;
	__u32 tslot = resolve_or_alloc_slot(cgid, now, 65536);
	if (!tslot)
		return;

	struct meta_tenant_state *st = bpf_map_lookup_elem(&tenant_state_slots, &tslot);
	struct meta_tenant_cfg *cfg = bpf_map_lookup_elem(&tenant_cfg_slots, &tslot);
	if (st) {
		if (flags & (1U << 3)) { /* META_FL_HOME_WB */
			__sync_fetch_and_add(&st->ckpt_home_bytes_total, bytes);
		} else {
			__sync_fetch_and_add(&st->dirty_bytes_total, bytes);
			if (flags & (1U << 2)) /* META_FL_KWORKER_WBC */
				__sync_fetch_and_add(&st->kworker_bytes_total, bytes);
		}
		if (cfg && (cfg->flags & META_CFG_F_ENABLED) &&
		    (charge_all || cfg->priority > META_PRIO_CRITICAL)) {
			__s64 floor = -((__s64)(cfg->burst_bytes ? cfg->burst_bytes : 65536) * 4);
			st->tokens -= (__s64)bytes;
			if (st->tokens < floor)
				st->tokens = floor;
		}
	}

	if (flags & (1U << 3))
		return;

	__u32 ridx = (__u32)(tx_seq & META_TX_RING_MASK);
	struct meta_tx_slot *slot = bpf_map_lookup_elem(&tx_ring_map, &ridx);
	if (!slot)
		return;
	if (slot->tx_seq != tx_seq) {
		if (slot->tx_seq != 0 && !slot->settled) {
			struct meta_global_state *gst = bpf_map_lookup_elem(&global_state_map, &zero);
			if (gst)
				__sync_fetch_and_add(&gst->ring_overwrites, 1);
		}
		slot->tx_seq = tx_seq;
		slot->total_dirty = 0;
		slot->nr_entries = 0;
		slot->settled = 0;
	}
	__sync_fetch_and_add(&slot->total_dirty, bytes);

	struct tx_add_ctx actx = { .slot = slot, .tslot = (__u16)tslot, .bytes = bytes, .inserted = 0 };
	bpf_loop(META_TX_MAX_PARTIC, tx_add_cb, &actx, 0);
	if (!actx.inserted) {
		struct meta_global_state *gst = bpf_map_lookup_elem(&global_state_map, &zero);
		if (gst)
			__sync_fetch_and_add(&gst->participant_drops, 1);
	}
}

static __always_inline void common_charge_commit(__u64 tx_seq, __u64 phys_bytes,
						 __u32 flushes, __u32 charge_dev, __u32 charge_all)
{
	__u32 zero = 0;
	struct meta_global_cfg *gcfg = bpf_map_lookup_elem(&global_cfg_map, &zero);
	struct meta_global_state *gst = bpf_map_lookup_elem(&global_state_map, &zero);
	if (gst) {
		__sync_fetch_and_add(&gst->total_commits, 1);
		__sync_fetch_and_add(&gst->total_commit_bytes, phys_bytes);
		__sync_fetch_and_add(&gst->total_flushes, flushes);
		if (charge_dev && gcfg && gcfg->dev_rate_bps > 0) {
			__s64 dfloor = -((__s64)(gcfg->dev_burst_bytes ? gcfg->dev_burst_bytes : 262144) * 4);
			gst->dev_tokens -= (__s64)phys_bytes;
			if (gst->dev_tokens < dfloor)
				gst->dev_tokens = dfloor;
		}
	}

	__u32 ridx = (__u32)(tx_seq & META_TX_RING_MASK);
	struct meta_tx_slot *slot = bpf_map_lookup_elem(&tx_ring_map, &ridx);
	if (!slot || slot->tx_seq != tx_seq || slot->total_dirty == 0)
		return;

	__u32 n = slot->nr_entries;
	if (n > META_TX_MAX_PARTIC)
		n = META_TX_MAX_PARTIC;

	struct tx_settle_ctx sctx = {
		.slot = slot,
		.phys_bytes = phys_bytes,
		.total_d = slot->total_dirty,
		.n = n,
		.charge_all = charge_all,
	};
	bpf_loop(n, tx_settle_cb, &sctx, 0);
	slot->settled = 1;
}

#endif /* _META_EXT_SLOT_HELPERS_H */
