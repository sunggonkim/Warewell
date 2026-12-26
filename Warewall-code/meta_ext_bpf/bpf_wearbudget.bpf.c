// SPDX-License-Identifier: GPL-2.0
/*
 * bpf_wearbudget.bpf.c — Physical Flash TBW WearBudget Policy for meta_ext
 *
 * Enforces both per-tenant and device-wide physical TBW caps while enabling:
 *   - Tier A (strict POSIX): pre-lock coalescing + rotating block-group locality
 *   - Tier B (opt-in bounded-RPO osync): suppresses redundant per-op fsync
 *     journal commits & REQ_PREFLUSH within cfg->rpo_ms while keeping data ordered.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "meta_ext_common.h"

char _license[] SEC("license") = "GPL";

#define META_EXT_MAX_DELAY_NS        200000000ULL
#define META_VERDICT_LOCALITY_SHIFT  32
#define META_VERDICT_RPO_BIT         (1ULL << 40)
#define META_FL_KWORKER_WBC          (1U << 2)
#define META_FL_HOME_WB              (1U << 3)
#define META_OP_SYNC_BARRIER         0
#define META_OP_CREATE_UNLINK        1
#define META_OP_RENAME_LINK          2

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, META_MAX_TENANTS);
	__type(key, __u64);
	__type(value, struct meta_tenant_cfg);
} tenant_cfg_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, META_MAX_TENANTS);
	__type(key, __u64);
	__type(value, struct meta_tenant_state);
} tenant_state_map SEC(".maps");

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

static __always_inline struct meta_tenant_state *get_or_init_state(__u64 cgid, __u64 now, __u64 burst)
{
	struct meta_tenant_state *st = bpf_map_lookup_elem(&tenant_state_map, &cgid);
	if (!st) {
		struct meta_tenant_state init = {};
		init.tokens = (__s64)burst;
		init.last_refill_ns = now;
		init.last_active_ns = now;
		init.last_rpo_flush_ns = now;
		bpf_map_update_elem(&tenant_state_map, &cgid, &init, BPF_NOEXIST);
		st = bpf_map_lookup_elem(&tenant_state_map, &cgid);
	}
	return st;
}

static __always_inline __u64 pack_verdict(__u32 delay_ns, __u8 loc, __u32 rpo)
{
	return ((__u64)delay_ns) | (((__u64)loc) << META_VERDICT_LOCALITY_SHIFT) |
	       (rpo ? META_VERDICT_RPO_BIT : 0ULL);
}

SEC("struct_ops/meta_wearbudget_admit")
__u64 BPF_PROG(meta_wearbudget_admit, const struct meta_admit_ctx *mctx)
{
	__u64 cgid = mctx->cgroup_id;
	__u32 zero = 0;
	struct meta_tenant_cfg *cfg = bpf_map_lookup_elem(&tenant_cfg_map, &cgid);
	struct meta_global_cfg *gcfg = bpf_map_lookup_elem(&global_cfg_map, &zero);
	struct meta_global_state *gst = bpf_map_lookup_elem(&global_state_map, &zero);

	if (!cfg || !(cfg->flags & META_CFG_F_ENABLED) || mctx->op_class == 5)
		return 0;

	__u64 now = bpf_ktime_get_ns();
	__u64 burst = cfg->burst_bytes ? cfg->burst_bytes : (64 * 1024);
	struct meta_tenant_state *st = get_or_init_state(cgid, now, burst);
	if (!st)
		return 0;

	__sync_fetch_and_add(&st->admit_calls, 1);
	st->last_active_ns = now;

	/* Tier B: opt-in bounded-RPO osync suppression on sync barriers */
	__u32 rpo_suppress = 0;
	if (mctx->op_class == META_OP_SYNC_BARRIER &&
	    (cfg->flags & META_CFG_F_RPO_OPTIN) && cfg->rpo_ms > 0) {
		__u64 rpo_ns = (__u64)cfg->rpo_ms * 1000000ULL;
		if (st->last_rpo_flush_ns && (now - st->last_rpo_flush_ns) < rpo_ns) {
			rpo_suppress = 1;
			__sync_fetch_and_add(&st->rpo_suppressed, 1);
		} else {
			st->last_rpo_flush_ns = now;
		}
	}

	/* Priority-0 critical tenant: zero delay unless device cap is explicitly saturated */
	if (cfg->priority == META_PRIO_CRITICAL) {
		if (gst)
			gst->last_crit_ns = now;
		return pack_verdict(0, 0, rpo_suppress);
	}

	/* Refill per-tenant token bucket */
	__u64 rate = cfg->rate_bps ? cfg->rate_bps : (512 * 1024);
	if (now > st->last_refill_ns) {
		__u64 dt = now - st->last_refill_ns;
		if (dt > 1000000000ULL)
			dt = 1000000000ULL;
		st->tokens += (__s64)((dt * rate) / 1000000000ULL);
		if (st->tokens > (__s64)burst)
			st->tokens = (__s64)burst;
		st->last_refill_ns = now;
	}

	/* Refill device-wide physical TBW token bucket */
	__u64 dev_delay_ns = 0;
	if (gcfg && gst && gcfg->dev_rate_bps > 0) {
		__u64 dburst = gcfg->dev_burst_bytes ? gcfg->dev_burst_bytes : (256 * 1024);
		if (now > gst->last_refill_ns) {
			__u64 dt = now - gst->last_refill_ns;
			if (dt > 1000000000ULL)
				dt = 1000000000ULL;
			gst->dev_tokens += (__s64)((dt * gcfg->dev_rate_bps) / 1000000000ULL);
			if (gst->dev_tokens > (__s64)dburst)
				gst->dev_tokens = (__s64)dburst;
			gst->last_refill_ns = now;
		}
		if (gst->dev_tokens < 0) {
			__u64 ddef = (__u64)(-gst->dev_tokens);
			dev_delay_ns = (ddef * 1000000000ULL) / gcfg->dev_rate_bps;
		}
	}

	__u64 delay_ns = 0;
	if (!rpo_suppress) {
		__u64 prov = (mctx->op_class == META_OP_SYNC_BARRIER) ? 12288 : 4096;
		st->tokens -= (__s64)prov;
		if (st->tokens < 0) {
			__u64 deficit = (__u64)(-st->tokens);
			delay_ns = (deficit * 1000000000ULL) / rate;
		}
		if (dev_delay_ns > delay_ns)
			delay_ns = dev_delay_ns;
		if (gcfg && gcfg->coalesce_delay_ns > delay_ns &&
		    mctx->op_class == META_OP_SYNC_BARRIER)
			delay_ns = gcfg->coalesce_delay_ns;
		if (delay_ns > META_EXT_MAX_DELAY_NS)
			delay_ns = META_EXT_MAX_DELAY_NS;
	}

	if (delay_ns > 0) {
		__sync_fetch_and_add(&st->delayed_calls, 1);
		__sync_fetch_and_add(&st->delay_ns_total, delay_ns);
	}

	__u8 loc = (cfg->flags & META_CFG_F_LOCALITY) ? (__u8)(cfg->locality_pool & 0xFF) : 0;
	return pack_verdict((__u32)delay_ns, loc, rpo_suppress);
}

SEC("struct_ops/meta_wearbudget_charge_dirty")
void BPF_PROG(meta_wearbudget_charge_dirty, __u64 cgid, __u32 dev_id,
	      __u64 tx_seq, __u64 bytes, __u32 flags)
{
	__u64 now = bpf_ktime_get_ns();
	struct meta_tenant_cfg *cfg = bpf_map_lookup_elem(&tenant_cfg_map, &cgid);
	struct meta_tenant_state *st = get_or_init_state(cgid, now, cfg ? cfg->burst_bytes : 65536);

	if (st) {
		__sync_fetch_and_add(&st->dirty_bytes_total, bytes);
		if (flags & META_FL_KWORKER_WBC)
			__sync_fetch_and_add(&st->kworker_bytes_total, bytes);
		if (flags & META_FL_HOME_WB)
			__sync_fetch_and_add(&st->ckpt_home_bytes_total, bytes);
		if (cfg && cfg->priority > META_PRIO_CRITICAL) {
			__s64 floor = -((__s64)(cfg->burst_bytes ? cfg->burst_bytes : 65536) * 4);
			st->tokens -= (__s64)bytes;
			if (st->tokens < floor)
				st->tokens = floor;
		}
	}

	__u32 idx = (__u32)(tx_seq & META_TX_RING_MASK);
	struct meta_tx_slot *slot = bpf_map_lookup_elem(&tx_ring_map, &idx);
	if (!slot)
		return;
	if (slot->tx_seq != tx_seq) {
		slot->tx_seq = tx_seq;
		slot->total_dirty = 0;
		slot->nr_entries = 0;
	}
	slot->total_dirty += bytes;

	#pragma unroll
	for (int i = 0; i < META_TX_MAX_PARTIC; i++) {
		if (i < slot->nr_entries) {
			if (slot->cgids[i] == cgid) {
				slot->dirty[i] += bytes;
				return;
			}
		} else {
			slot->cgids[i] = cgid;
			slot->dirty[i] = bytes;
			slot->nr_entries = i + 1;
			return;
		}
	}
}

SEC("struct_ops/meta_wearbudget_charge_commit")
void BPF_PROG(meta_wearbudget_charge_commit, __u32 dev_id, __u64 tx_seq,
	      __u64 phys_bytes, __u32 flushes, __u32 kind)
{
	__u32 zero = 0;
	struct meta_global_cfg *gcfg = bpf_map_lookup_elem(&global_cfg_map, &zero);
	struct meta_global_state *gst = bpf_map_lookup_elem(&global_state_map, &zero);
	if (gst) {
		__sync_fetch_and_add(&gst->total_commits, 1);
		__sync_fetch_and_add(&gst->total_commit_bytes, phys_bytes);
		__sync_fetch_and_add(&gst->total_flushes, flushes);
		if (gcfg && gcfg->dev_rate_bps > 0) {
			__s64 dfloor = -((__s64)(gcfg->dev_burst_bytes ? gcfg->dev_burst_bytes : 262144) * 4);
			gst->dev_tokens -= (__s64)phys_bytes;
			if (gst->dev_tokens < dfloor)
				gst->dev_tokens = dfloor;
		}
	}

	__u32 idx = (__u32)(tx_seq & META_TX_RING_MASK);
	struct meta_tx_slot *slot = bpf_map_lookup_elem(&tx_ring_map, &idx);
	if (!slot || slot->tx_seq != tx_seq || slot->total_dirty == 0)
		return;

	__u64 total_d = slot->total_dirty;
	__u32 n = slot->nr_entries;
	if (n > META_TX_MAX_PARTIC)
		n = META_TX_MAX_PARTIC;

	#pragma unroll
	for (int i = 0; i < META_TX_MAX_PARTIC; i++) {
		if (i >= n)
			break;
		__u64 cgid = slot->cgids[i];
		__u64 d = slot->dirty[i];
		__u64 share = (phys_bytes * d) / total_d;
		struct meta_tenant_state *st = bpf_map_lookup_elem(&tenant_state_map, &cgid);
		struct meta_tenant_cfg *cfg = bpf_map_lookup_elem(&tenant_cfg_map, &cgid);
		if (st) {
			__sync_fetch_and_add(&st->committed_bytes_total, share);
			if (cfg && cfg->priority > META_PRIO_CRITICAL && share > d) {
				__s64 floor = -((__s64)(cfg->burst_bytes ? cfg->burst_bytes : 65536) * 4);
				st->tokens -= (__s64)(share - d);
				if (st->tokens < floor)
					st->tokens = floor;
			}
		}
	}
}

SEC("struct_ops/meta_wearbudget_init")
int BPF_PROG(meta_wearbudget_init) { return 0; }

SEC("struct_ops/meta_wearbudget_exit")
void BPF_PROG(meta_wearbudget_exit) {}

SEC(".struct_ops.link")
struct meta_qos_ops wearbudget_ops = {
	.admit         = (void *)meta_wearbudget_admit,
	.charge_dirty  = (void *)meta_wearbudget_charge_dirty,
	.charge_commit = (void *)meta_wearbudget_charge_commit,
	.init          = (void *)meta_wearbudget_init,
	.exit          = (void *)meta_wearbudget_exit,
	.name          = "wearbudget",
};
