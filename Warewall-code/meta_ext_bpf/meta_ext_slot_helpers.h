/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * meta_ext_slot_helpers.h — Lock-Free BPF_MAP_TYPE_ARRAY Settlement,
 *                           Bounded-Floor Atomic Token Buckets,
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
	__uint(max_entries, META_MAX_DEVS);
	__type(key, __u32);
	__type(value, struct meta_global_state);
} global_state_map SEC(".maps");

static __always_inline struct meta_global_state *
get_dev_state(__u32 dev_id, __u64 now)
{
#ifdef META_UNSHARDED_TEST
	__u32 dslot = 0;
	struct meta_global_state *gst = bpf_map_lookup_elem(&global_state_map, &dslot);
	(void)now;
	if (gst && gst->dev_id == 0 && dev_id != 0)
		__sync_bool_compare_and_swap(&gst->dev_id, 0, dev_id);
	return gst;
#else
	struct meta_global_state *gst;
	if (dev_id == 0) {
		__u32 z = 0;
		return bpf_map_lookup_elem(&global_state_map, &z);
	}
	/* Slot 0 reserved for dev_id==0 (ksys_sync); probe slots 1..255 */
	__u32 base = 1U + ((((dev_id * 2654435761U) >> 24) & 0xFFU) % (META_MAX_DEVS - 1));
#pragma unroll
	for (int i = 0; i < 8; i++) {
		__u32 dslot = 1U + ((base - 1U + (__u32)i) % (META_MAX_DEVS - 1));
		gst = bpf_map_lookup_elem(&global_state_map, &dslot);
		if (!gst)
			continue;
		if (*(volatile __u32 *)&gst->dev_id == dev_id) {
			/* Avoid hot-path atomic RMW & shared cacheline bouncing; sample last_activity_ns every 1s */
			if (now > gst->last_activity_ns + 1000000000ULL)
				gst->last_activity_ns = now;
			return gst;
		}
		if (gst->dev_id == 0 &&
		    __sync_bool_compare_and_swap(&gst->dev_id, 0, dev_id)) {
			gst->last_activity_ns = now;
			return gst;
		}
	}
	/* Universal stale-slot reclamation for ephemeral CSI/loop devices (>60s idle) */
#pragma unroll
	for (int i = 0; i < 8; i++) {
		__u32 dslot = 1U + ((base - 1U + (__u32)i) % (META_MAX_DEVS - 1));
		gst = bpf_map_lookup_elem(&global_state_map, &dslot);
		if (!gst)
			continue;
		__u32 old_dev = gst->dev_id;
		if (old_dev != 0 && old_dev != 0xFFFFFFFFU && gst->last_activity_ns > 0 &&
		    now > gst->last_activity_ns + 60000000000ULL &&
		    __sync_bool_compare_and_swap(&gst->dev_id, old_dev, 0xFFFFFFFFU)) {
			/* Exclusive ownership during zero-init via sentinel; publish dev_id last */
			gst->ema_commit_ns = 0;
			gst->last_fg_ns = 0;
			gst->aimd_rate_bps = 0;
			gst->dev_tokens = 0;
			gst->last_dev_refill_ns = 0;
			gst->last_aimd_ns = 0;
			gst->total_commits = 0;
			gst->total_commit_bytes = 0;
			gst->total_flushes = 0;
			gst->last_activity_ns = now;
			/* BPF_CMPXCHG compiles to ARM64 casal (full release fence before publish) */
			__sync_val_compare_and_swap(&gst->dev_id, 0xFFFFFFFFU, dev_id);
			return gst;
		}
	}
	/* Record explicit telemetry on 8-probe saturation before falling back */
	{
		__u32 z = 0;
		struct meta_global_state *g0 = bpf_map_lookup_elem(&global_state_map, &z);
		if (g0)
			__sync_fetch_and_add(&g0->dev_slot_overflows, 1);
	}
	return bpf_map_lookup_elem(&global_state_map, &base);
#endif
}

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
debit_tokens_bounded(__s64 *tok, __u64 bytes, __u64 burst)
{
	__s64 floor = -(__s64)(burst ? burst : 131072ULL);
	__s64 cur = *tok;

#pragma unroll
	for (int i = 0; i < 4; i++) {
		__s64 next = cur - (__s64)bytes;
		if (next < floor)
			next = floor;
		__s64 obs = __sync_val_compare_and_swap(tok, cur, next);
		if (obs == cur)
			return;
		cur = obs;
	}
	/* Fallback under extreme contention: atomic debit + bounded floor clamp */
	__s64 after = __sync_fetch_and_add(tok, -(__s64)bytes) - (__s64)bytes;
	if (after < floor)
		__sync_val_compare_and_swap(tok, after, floor);
}

static __always_inline void
credit_tokens_bounded(__s64 *tok, __u64 bytes, __u64 burst)
{
	__s64 ceil = (__s64)(burst ? burst : 131072ULL);
	__s64 floor = -ceil;
	__s64 cur = *(volatile __s64 *)tok;

#pragma unroll
	for (int i = 0; i < 4; i++) {
		__s64 base = cur < floor ? floor : cur;
		__s64 next = base + (__s64)bytes;
		if (next > ceil)
			next = ceil;
		__s64 obs = __sync_val_compare_and_swap(tok, cur, next);
		if (obs == cur)
			return;
		cur = obs;
	}
	__s64 after = __sync_fetch_and_add(tok, (__s64)bytes) + (__s64)bytes;
	if (after > ceil)
		__sync_val_compare_and_swap(tok, after, ceil);
}

static __always_inline void
refill_tokens(struct meta_tenant_state *st, __u64 rate_bps, __u64 burst, __u64 now)
{
	__u64 prev = st->last_refill_ns;

	if (prev == 0) {
		if (__sync_val_compare_and_swap(&st->last_refill_ns, 0, now) == 0)
			st->tokens = (__s64)burst;
		return;
	}
	if (now > prev) {
		__u64 dt = now - prev;
		if (dt > META_NS_PER_SEC)
			dt = META_NS_PER_SEC;
		__u64 add = (rate_bps * dt) / META_NS_PER_SEC;
		if (add > 0 &&
		    __sync_val_compare_and_swap(&st->last_refill_ns, prev, now) == prev) {
			credit_tokens_bounded(&st->tokens, add, burst);
		}
	}
	/* Smoothly decay stale unreconciled provisional debits (50% per 100 ms epoch) */
	__u64 lp = st->last_prov_ns;
	if (lp > 0 && now > lp + 100000000ULL &&
	    __sync_val_compare_and_swap(&st->last_prov_ns, lp, now) == lp) {
		__u64 refunded = 0;
#pragma unroll
		for (int i = 0; i < 4; i++) {
			__u64 rem = *(volatile __u64 *)&st->prov_outstanding;
			if (rem == 0)
				break;
			__u64 decay = (rem + 1) >> 1;
			if (__sync_val_compare_and_swap(&st->prov_outstanding,
							rem, rem - decay) == rem) {
				refunded = decay;
				break;
			}
		}
		if (refunded > 0) {
			credit_tokens_bounded(&st->tokens, refunded, burst);
#pragma unroll
			for (int i = 0; i < 4; i++) {
				__u64 deb = *(volatile __u64 *)&st->total_tokens_debited;
				__u64 next = (deb > refunded) ? (deb - refunded) : 0;
				if (__sync_val_compare_and_swap(&st->total_tokens_debited,
								deb, next) == deb)
					break;
			}
		}
		if (*(volatile __u64 *)&st->prov_outstanding == 0)
			st->last_prov_ns = 0;
	}
}

static __always_inline void
refill_dev_tokens(const struct meta_global_cfg *gcfg,
		  struct meta_global_state *gst, __u64 now)
{
	if (!gcfg || !gst || gcfg->dev_cap_bps == 0)
		return;
	__u64 dburst = gcfg->dev_burst_bytes ? gcfg->dev_burst_bytes : 524288ULL;
	__u64 prev = gst->last_dev_refill_ns;

	if (prev == 0) {
		if (__sync_val_compare_and_swap(&gst->last_dev_refill_ns, 0, now) == 0)
			gst->dev_tokens = (__s64)dburst;
		return;
	}
	if (now > prev) {
		__u64 dt = now - prev;
		if (dt > META_NS_PER_SEC)
			dt = META_NS_PER_SEC;
		__u64 add = (gcfg->dev_cap_bps * dt) / META_NS_PER_SEC;
		if (add > 0 &&
		    __sync_val_compare_and_swap(&gst->last_dev_refill_ns, prev, now) == prev) {
			credit_tokens_bounded(&gst->dev_tokens, add, dburst);
		}
	}
}

/*
 * Charge provisional debit atomically at admit() with bounded negative floor
 * and track in prov_outstanding so charge_dirty() reconciles without races.
 */
static __always_inline void
debit_provisional(struct meta_tenant_state *st, __u64 prov, __u64 burst, __u64 now)
{
	debit_tokens_bounded(&st->tokens, prov, burst);
	__sync_fetch_and_add(&st->total_tokens_debited, prov);
	__u64 prev = __sync_fetch_and_add(&st->prov_outstanding, prov);
	if (prev + prov > 4194304ULL)
		__sync_val_compare_and_swap(&st->prov_outstanding, prev + prov, 4194304ULL);
	if (st->last_prov_ns == 0)
		st->last_prov_ns = now;
}

/*
 * Lock-free atomic CAS reconciliation of actual dirty/home_wb bytes against
 * prov_outstanding with bounded negative token floor.
 */
static __always_inline void
reconcile_and_debit(struct meta_tenant_state *st, __u64 bytes, __u64 burst)
{
	__u64 net = bytes;
	__u64 rec = st->prov_outstanding;

	if (rec > 0) {
		__u64 take = (rec >= bytes) ? bytes : rec;
		if (__sync_val_compare_and_swap(&st->prov_outstanding, rec, rec - take) == rec) {
			net = bytes - take;
		} else {
			rec = st->prov_outstanding;
			if (rec > 0) {
				take = (rec >= bytes) ? bytes : rec;
				if (__sync_val_compare_and_swap(&st->prov_outstanding, rec, rec - take) == rec)
					net = bytes - take;
			}
		}
	}
	if (net > 0) {
		debit_tokens_bounded(&st->tokens, net, burst);
		__sync_fetch_and_add(&st->total_tokens_debited, net);
	}
}

struct tx_add_ctx {
	struct meta_tx_slot *ts;
	__u16 slot;
	__u32 bytes;
	__u32 done;
};

struct tx_zero_ctx {
	struct meta_tx_slot *ts;
};

static long tx_zero_cb(__u32 idx, void *data)
{
	struct tx_zero_ctx *z = data;
	if (idx >= META_TX_MAX_PARTIC)
		return 1;
	asm volatile("" : "+r"(idx));
	z->ts->slots[idx] = 0;
	z->ts->dirty[idx] = 0;
	return 0;
}

static long tx_add_cb(__u32 idx, void *data)
{
	struct tx_add_ctx *c = data;

	asm volatile("" : "+r"(idx));
	idx &= (META_TX_MAX_PARTIC - 1);
	__u32 cur = c->ts->slots[idx];
	if (cur == (__u32)c->slot) {
		__sync_fetch_and_add(&c->ts->dirty[idx], c->bytes);
		c->done = 1;
		return 1;
	}
	if (cur == 0) {
		__u32 prev = __sync_val_compare_and_swap(&c->ts->slots[idx], 0, (__u32)c->slot);
		if (prev == 0 || prev == (__u32)c->slot) {
			__sync_fetch_and_add(&c->ts->dirty[idx], c->bytes);
			if (prev == 0)
				__sync_fetch_and_add(&c->ts->nr_entries, 1);
			c->done = 1;
			return 1;
		}
	}
	return 0;
}

static __always_inline void
common_charge_dirty(__u64 cgid, __u32 dev_id, __u64 tx_seq, __u64 bytes, __u32 slot_flags)
{
	__u32 z = 0;
	struct meta_global_cfg *gcfg = bpf_map_lookup_elem(&global_cfg_map, &z);
	struct meta_global_state *gst = get_dev_state(dev_id, bpf_ktime_get_ns());
	__u16 slot = (__u16)(slot_flags >> META_FL_SLOT_SHIFT);
	__u32 flags = slot_flags & META_FL_FLAGS_MASK;
	struct meta_tenant_state *st;
	struct meta_tenant_cfg *cfg;
	__u64 burst = 131072ULL;

	if (gcfg && gcfg->ablation_mode == META_ABL_PROV_ONLY)
		return;
	if (slot == 0 || slot >= META_MAX_SLOTS) {
		if ((flags & META_FL_FS_GC) && gst && gcfg && gcfg->dev_cap_bps > 0) {
			__u64 dburst = gcfg->dev_burst_bytes ? gcfg->dev_burst_bytes : 262144ULL;
			debit_tokens_bounded(&gst->dev_tokens, bytes, dburst);
		}
		return;
	}
	st = get_tenant_state(slot, cgid);
	if (!st)
		return;
	cfg = get_tenant_cfg(slot);
	if (cfg && cfg->burst_bytes)
		burst = cfg->burst_bytes;

	if (flags & META_FL_HOME_WB) {
		if (gcfg && gcfg->ablation_mode == META_ABL_NO_HOME_WB)
			return;
		__sync_fetch_and_add(&st->ckpt_home_bytes, bytes);
		reconcile_and_debit(st, bytes, burst);
		return;
	}

	__sync_fetch_and_add(&st->dirty_bytes, bytes);
	if (flags & META_FL_KWORKER_WBC)
		__sync_fetch_and_add(&st->kworker_bytes, bytes);
	reconcile_and_debit(st, bytes, burst);

	if (tx_seq == 0)
		return;

	__u32 ridx = tx_ring_idx(dev_id, tx_seq);
	struct meta_tx_slot *ts = bpf_map_lookup_elem(&tx_ring_map, &ridx);
	if (!ts)
		return;

	/* Two-phase CAS sentinel (bit 63 = INITING) prevents concurrent zero-clobber */
	__u64 cur_seq = ts->tx_seq;
	if (cur_seq & (1ULL << 63)) {
		if (gst)
			__sync_fetch_and_add(&gst->participant_drops, 1);
		return;
	}
	if (cur_seq != tx_seq || ts->dev_id != dev_id) {
		__u64 init_tag = tx_seq | (1ULL << 63);
		if (__sync_val_compare_and_swap(&ts->tx_seq, cur_seq, init_tag) != cur_seq) {
			if (gst)
				__sync_fetch_and_add(&gst->participant_drops, 1);
			return;
		}
		if (cur_seq != 0 && ts->total_dirty > 0 && gst)
			__sync_fetch_and_add(&gst->ring_overwrites, 1);
		ts->dev_id = dev_id;
		ts->total_dirty = 0;
		ts->nr_entries = 0;
		{ struct tx_zero_ctx zctx = { .ts = ts }; bpf_loop(META_TX_MAX_PARTIC, tx_zero_cb, &zctx, 0); }
		__sync_lock_test_and_set(&ts->tx_seq, tx_seq);
	}
	/* Re-verify tx_seq wasn't concurrently sealed (bit-63) or recycled by commit */
	if (*(volatile __u64 *)&ts->tx_seq != tx_seq) {
		if (gst)
			__sync_fetch_and_add(&gst->participant_drops, 1);
		return;
	}
	__sync_fetch_and_add(&ts->total_dirty, bytes);

	struct tx_add_ctx actx = {
		.ts = ts,
		.slot = slot,
		.bytes = (__u32)bytes,
		.done = 0,
	};
	bpf_loop(META_TX_MAX_PARTIC, tx_add_cb, &actx, 0);
	if ((!actx.done || *(volatile __u64 *)&ts->tx_seq != tx_seq) && gst)
		__sync_fetch_and_add(&gst->participant_drops, 1);
}

struct tx_settle_ctx {
	struct meta_tx_slot *ts;
	__u64 phys_bytes;
	__u64 total_dirty;
	__u64 bg_phys_bytes;
};

static long tx_sum_cb(__u32 idx, void *data)
{
	struct tx_settle_ctx *c = data;

	asm volatile("" : "+r"(idx));
	idx &= (META_TX_MAX_PARTIC - 1);
	if (idx >= META_TX_MAX_PARTIC)
		return 1;
	__u32 slot = (__u32)c->ts->slots[idx];
	__u64 d = (__u64)c->ts->dirty[idx];
	if (slot > 0 && slot < META_MAX_SLOTS && d > 0)
		c->total_dirty += d;
	return 0;
}

static long tx_settle_cb(__u32 idx, void *data)
{
	struct tx_settle_ctx *c = data;

	asm volatile("" : "+r"(idx));
	idx &= (META_TX_MAX_PARTIC - 1);
	if (idx >= META_TX_MAX_PARTIC)
		return 1;

	__u32 slot = (__u32)c->ts->slots[idx];
	__u64 d = (__u64)c->ts->dirty[idx];
	if (slot == 0 || slot >= META_MAX_SLOTS || d == 0)
		return 0;

	struct meta_tenant_state *st = bpf_map_lookup_elem(&tenant_state_slots, &slot);
	if (!st)
		return 0;
	struct meta_tenant_cfg *cfg = bpf_map_lookup_elem(&tenant_cfg_slots, &slot);
	__u64 burst = (cfg && cfg->burst_bytes) ? cfg->burst_bytes : 131072ULL;

	__u64 share = (c->phys_bytes >= (1ULL << 32) || d >= (1ULL << 32))
		? (((c->phys_bytes >> 12) * d) / ((c->total_dirty >> 12) ? (c->total_dirty >> 12) : 1))
		: ((c->phys_bytes * d) / c->total_dirty);
	__sync_fetch_and_add(&st->committed_bytes, share);
	if (cfg && (cfg->flags & META_CFG_F_CONFIGURED) && cfg->priority > 0)
		c->bg_phys_bytes += share;

	/* Reconcile only the extra commit overhead (share - d) without wiping
	 * prov_outstanding belonging to other concurrent in-flight transactions.
	 */
	if (share > d)
		reconcile_and_debit(st, share - d, burst);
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
	struct meta_global_state *gst = get_dev_state(dev_id, bpf_ktime_get_ns());
	__u32 flushes = flushes_kind & 0xFFFFU;

	if (gst) {
		__sync_fetch_and_add(&gst->total_commits, 1);
		__sync_fetch_and_add(&gst->total_commit_bytes, phys_bytes);
		__sync_fetch_and_add(&gst->total_flushes, flushes);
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
	/* Acquire CLEARING sentinel BEFORE tx_settle_cb so no concurrent charge_dirty races */
	if (__sync_val_compare_and_swap(&ts->tx_seq, tx_seq, tx_seq | (1ULL << 63)) != tx_seq)
		return;

	struct tx_settle_ctx sctx = {
		.ts = ts,
		.phys_bytes = phys_bytes,
		.total_dirty = 0,
		.bg_phys_bytes = 0,
	};
	/* Re-sum participant dirty[] after acquiring CLEARING sentinel for exact I1 conservation */
	bpf_loop(META_TX_MAX_PARTIC, tx_sum_cb, &sctx, 0);
	if (sctx.total_dirty > 0)
		bpf_loop(META_TX_MAX_PARTIC, tx_settle_cb, &sctx, 0);

	/* Deduct ONLY background tenant committed bytes from dev_tokens
	 * with bounded negative floor (-dev_burst), so Prio-0 DB commits never
	 * starve background policies into a 200 ms clamp!
	 */
	if (gcfg && gst && gcfg->dev_cap_bps > 0 && sctx.bg_phys_bytes > 0) {
		__u64 dburst = gcfg->dev_burst_bytes ? gcfg->dev_burst_bytes : 524288ULL;
		debit_tokens_bounded(&gst->dev_tokens, sctx.bg_phys_bytes, dburst);
	}

	ts->dev_id = 0;
	ts->total_dirty = 0;
	ts->nr_entries = 0;
	__sync_lock_test_and_set(&ts->tx_seq, 0);
}

#endif /* _META_EXT_SLOT_HELPERS_H */
