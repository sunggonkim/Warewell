/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * meta_ext_slot_helpers.h — v3.0 Lock-Free BPF_MAP_TYPE_ARRAY Settlement,
 *                           Provisional Reconciliation (Bug 1 Fix),
 *                           and Multi-Device (dev_id, tx_seq) Ring.
 *
 * ZERO BPF_MAP_TYPE_HASH lookups in admit(), charge_dirty(), or charge_commit()!
 * Kernel passes u16 slot directly via mctx->cgroup_slot and (slot_flags >> 16),
 * guaranteeing strict O(1) lock-free array access even under j_list_lock.
 */
#ifndef _META_EXT_SLOT_HELPERS_H
#define _META_EXT_SLOT_HELPERS_H

#include "meta_ext_common.h"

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

static __always_inline __u32 tx_ring_idx(__u32 dev_id, __u64 tx_seq)
{
	__u32 h = (dev_id * 2654435761U) ^ (__u32)tx_seq;
	return h & (META_TX_RING_SIZE - 1);
}

static __always_inline struct meta_tenant_state *
get_tenant_state(__u16 slot, __u64 cgid)
{
	__u32 key = (__u32)slot;
	struct meta_tenant_state *st;

	if (slot == 0 || slot >= META_MAX_SLOTS)
		return NULL;
	st = bpf_map_lookup_elem(&tenant_state_slots, &key);
	if (st && st->cgid != cgid && cgid != 0)
		st->cgid = cgid;
	return st;
}

static __always_inline struct meta_tenant_cfg *
get_tenant_cfg(__u16 slot)
{
	__u32 key = (__u32)slot;

	if (slot == 0 || slot >= META_MAX_SLOTS)
		return NULL;
	return bpf_map_lookup_elem(&tenant_cfg_slots, &key);
}

static __always_inline void
refill_tokens(struct meta_tenant_state *st, __u64 rate_bps, __u64 burst, __u64 now)
{
	if (st->last_refill_ns == 0) {
		st->last_refill_ns = now;
		st->tokens = (__s64)burst;
		return;
	}
	if (now > st->last_refill_ns) {
		__u64 dt = now - st->last_refill_ns;
		if (dt > META_NS_PER_SEC)
			dt = META_NS_PER_SEC;
		__u64 add = (rate_bps * dt) / META_NS_PER_SEC;
		if (add > 0) {
			__s64 nt = st->tokens + (__s64)add;
			if (nt > (__s64)burst)
				nt = (__s64)burst;
			st->tokens = nt;
			st->last_refill_ns = now;
		}
	}
	/* Decay/refund stale unreconciled provisional debits after 100 ms */
	if (st->prov_outstanding > 0 && st->last_prov_ns > 0 &&
	    now > st->last_prov_ns + 100000000ULL) {
		__u64 refund = st->prov_outstanding;
		st->prov_outstanding = 0;
		st->tokens += (__s64)refund;
		if (st->tokens > (__s64)burst)
			st->tokens = (__s64)burst;
		if (st->total_tokens_debited >= refund)
			st->total_tokens_debited -= refund;
	}
}

/*
 * Charge provisional debit atomically at admit() and track in prov_outstanding
 * so charge_dirty() reconciles against it without multicore data races!
 */
static __always_inline void
debit_provisional(struct meta_tenant_state *st, __u64 prov, __u64 burst, __u64 now)
{
	(void)burst;
	__sync_fetch_and_add(&st->tokens, -(__s64)prov);
	__sync_fetch_and_add(&st->total_tokens_debited, prov);
	__u64 prev = __sync_fetch_and_add(&st->prov_outstanding, prov);
	if (prev + prov > 4194304ULL)
		__sync_val_compare_and_swap(&st->prov_outstanding, prev + prov, 4194304ULL);
	st->last_prov_ns = now;
}

/*
 * Lock-free atomic CAS reconciliation of actual dirty/home_wb bytes against
 * prov_outstanding: zero multicore data races across CPUs!
 */
static __always_inline void
reconcile_and_debit(struct meta_tenant_state *st, __u64 bytes)
{
	__u64 net = bytes;
	__u64 rec = st->prov_outstanding;

	if (rec > 0) {
		__u64 take = (rec >= bytes) ? bytes : rec;
		if (__sync_val_compare_and_swap(&st->prov_outstanding, rec, rec - take) == rec) {
			net = bytes - take;
		} else {
			/* Single retry on concurrent CPU contention */
			rec = st->prov_outstanding;
			if (rec > 0) {
				take = (rec >= bytes) ? bytes : rec;
				if (__sync_val_compare_and_swap(&st->prov_outstanding, rec, rec - take) == rec)
					net = bytes - take;
			}
		}
	}
	if (net > 0) {
		__sync_fetch_and_add(&st->tokens, -(__s64)net);
		__sync_fetch_and_add(&st->total_tokens_debited, net);
	}
}

struct tx_add_ctx {
	struct meta_tx_slot *ts;
	__u16 slot;
	__u32 bytes;
	__u32 done;
};

static long tx_add_cb(__u32 idx, void *data)
{
	struct tx_add_ctx *c = data;

	asm volatile("" : "+r"(idx));
	idx &= (META_TX_MAX_PARTIC - 1);
	if (idx >= c->ts->nr_entries) {
		c->ts->slots[idx] = c->slot;
		c->ts->dirty[idx] = c->bytes;
		c->ts->nr_entries = idx + 1;
		c->done = 1;
		return 1;
	}
	if (c->ts->slots[idx] == c->slot) {
		c->ts->dirty[idx] += c->bytes;
		c->done = 1;
		return 1;
	}
	return 0;
}

static __always_inline void
common_charge_dirty(__u64 cgid, __u32 dev_id, __u64 tx_seq, __u64 bytes, __u32 slot_flags)
{
	__u32 z = 0;
	struct meta_global_cfg *gcfg = bpf_map_lookup_elem(&global_cfg_map, &z);
	struct meta_global_state *gst = bpf_map_lookup_elem(&global_state_map, &z);
	__u16 slot = (__u16)(slot_flags >> META_FL_SLOT_SHIFT);
	__u32 flags = slot_flags & META_FL_FLAGS_MASK;
	struct meta_tenant_state *st;

	if (gcfg && gcfg->ablation_mode == META_ABL_PROV_ONLY)
		return;
	if (slot == 0 || slot >= META_MAX_SLOTS)
		return;
	st = get_tenant_state(slot, cgid);
	if (!st)
		return;

	if (flags & META_FL_HOME_WB) {
		if (gcfg && gcfg->ablation_mode == META_ABL_NO_HOME_WB)
			return;
		__sync_fetch_and_add(&st->ckpt_home_bytes, bytes);
		reconcile_and_debit(st, bytes);
		return;
	}

	__sync_fetch_and_add(&st->dirty_bytes, bytes);
	if (flags & META_FL_KWORKER_WBC)
		__sync_fetch_and_add(&st->kworker_bytes, bytes);
	reconcile_and_debit(st, bytes);

	if (tx_seq == 0)
		return;

	__u32 ridx = tx_ring_idx(dev_id, tx_seq);
	struct meta_tx_slot *ts = bpf_map_lookup_elem(&tx_ring_map, &ridx);
	if (!ts)
		return;

	if (ts->tx_seq != tx_seq || ts->dev_id != dev_id) {
		if (ts->tx_seq != 0 && ts->total_dirty > 0 && gst)
			__sync_fetch_and_add(&gst->ring_overwrites, 1);
		ts->dev_id = dev_id;
		ts->tx_seq = tx_seq;
		ts->total_dirty = 0;
		ts->nr_entries = 0;
	}
	ts->total_dirty += bytes;

	struct tx_add_ctx actx = {
		.ts = ts,
		.slot = slot,
		.bytes = (__u32)bytes,
		.done = 0,
	};
	bpf_loop(META_TX_MAX_PARTIC, tx_add_cb, &actx, 0);
	if (!actx.done && gst)
		__sync_fetch_and_add(&gst->participant_drops, 1);
}

struct tx_settle_ctx {
	struct meta_tx_slot *ts;
	__u64 phys_bytes;
	__u64 total_dirty;
};

static long tx_settle_cb(__u32 idx, void *data)
{
	struct tx_settle_ctx *c = data;

	asm volatile("" : "+r"(idx));
	idx &= (META_TX_MAX_PARTIC - 1);
	if (idx >= c->ts->nr_entries)
		return 1;

	__u32 slot = (__u32)c->ts->slots[idx];
	__u64 d = (__u64)c->ts->dirty[idx];
	if (slot == 0 || slot >= META_MAX_SLOTS || d == 0)
		return 0;

	struct meta_tenant_state *st = bpf_map_lookup_elem(&tenant_state_slots, &slot);
	if (!st)
		return 0;

	__u64 share = (c->phys_bytes * d) / c->total_dirty;
	__sync_fetch_and_add(&st->committed_bytes, share);
	if (share > d) {
		reconcile_and_debit(st, share - d);
	}
	/* Refund any excess unreconciled provisional debit once commit settles */
	__u64 rem = st->prov_outstanding;
	if (rem > 0) {
		if (__sync_val_compare_and_swap(&st->prov_outstanding, rem, 0) == rem) {
			__sync_fetch_and_add(&st->tokens, (__s64)rem);
			if (st->total_tokens_debited >= rem)
				__sync_fetch_and_add(&st->total_tokens_debited, -(__s64)rem);
		}
	}
	return 0;
}

static __always_inline void
common_slot_release(__u16 slot)
{
	__u32 key = (__u32)slot;
	struct meta_tenant_cfg *cfg;
	struct meta_tenant_state *st;

	if (slot == 0 || slot >= META_MAX_SLOTS)
		return;
	cfg = bpf_map_lookup_elem(&tenant_cfg_slots, &key);
	if (cfg)
		__builtin_memset(cfg, 0, sizeof(*cfg));
	st = bpf_map_lookup_elem(&tenant_state_slots, &key);
	if (st)
		__builtin_memset(st, 0, sizeof(*st));
}

static __always_inline void
common_charge_commit(__u32 dev_id, __u64 tx_seq, __u64 phys_bytes,
		     __u32 flushes_kind, __u64 commit_ns)
{
	__u32 z = 0;
	struct meta_global_cfg *gcfg = bpf_map_lookup_elem(&global_cfg_map, &z);
	struct meta_global_state *gst = bpf_map_lookup_elem(&global_state_map, &z);
	__u32 flushes = flushes_kind & 0xFFFFU;

	if (gst) {
		__sync_fetch_and_add(&gst->total_commits, 1);
		__sync_fetch_and_add(&gst->total_commit_bytes, phys_bytes);
		__sync_fetch_and_add(&gst->total_flushes, flushes);
		__sync_fetch_and_add(&gst->dev_tokens, -(__s64)phys_bytes);
		if (commit_ns > 0) {
			if (gst->ema_commit_ns == 0)
				gst->ema_commit_ns = commit_ns;
			else
				gst->ema_commit_ns = (gst->ema_commit_ns * 7 + commit_ns) >> 3;
		}
	}

	if (gcfg && (gcfg->ablation_mode == META_ABL_PROV_ONLY ||
		     gcfg->ablation_mode == META_ABL_NO_COMMIT))
		return;

	__u32 ridx = tx_ring_idx(dev_id, tx_seq);
	struct meta_tx_slot *ts = bpf_map_lookup_elem(&tx_ring_map, &ridx);
	if (!ts || ts->tx_seq != tx_seq || ts->dev_id != dev_id || ts->total_dirty == 0)
		return;

	struct tx_settle_ctx sctx = {
		.ts = ts,
		.phys_bytes = phys_bytes,
		.total_dirty = ts->total_dirty,
	};
	bpf_loop(META_TX_MAX_PARTIC, tx_settle_cb, &sctx, 0);

	ts->tx_seq = 0;
	ts->dev_id = 0;
	ts->total_dirty = 0;
	ts->nr_entries = 0;
}

#endif /* _META_EXT_SLOT_HELPERS_H */
