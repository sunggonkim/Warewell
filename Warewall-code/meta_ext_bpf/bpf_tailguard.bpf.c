// SPDX-License-Identifier: GPL-2.0
/*
 * bpf_tailguard.bpf.c — Latency-Critical TailGuard Policy for meta_ext
 *
 * Protects priority-0 tenants (e.g., SQLite, etcd) from shared-journal
 * tail-latency collapse with zero delay on critical paths, causal cross-context
 * charging (incl. kworker delalloc & checkpoint home WB), and Tier A rotating
 * block-group locality coalescing.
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

SEC("struct_ops/meta_tailguard_admit")
__u64 BPF_PROG(meta_tailguard_admit, const struct meta_admit_ctx *mctx)
{
	__u64 cgid = mctx->cgroup_id;
	__u32 zero = 0;
	struct meta_tenant_cfg *cfg = bpf_map_lookup_elem(&tenant_cfg_map, &cgid);
	struct meta_global_cfg *gcfg = bpf_map_lookup_elem(&global_cfg_map, &zero);
	struct meta_global_state *gst = bpf_map_lookup_elem(&global_state_map, &zero);
	__u64 now;

	if (!cfg || !(cfg->flags & META_CFG_F_ENABLED) || mctx->op_class == 5)
		return 0;

	now = bpf_ktime_get_ns();

	/* Priority-0 (latency-critical) tenants NEVER wait on admission! */
	if (cfg->priority == META_PRIO_CRITICAL) {
		if (gst)
			gst->last_crit_ns = now;
		struct meta_tenant_state *cst = get_or_init_state(cgid, now, cfg->burst_bytes);
		if (cst) {
			__sync_fetch_and_add(&cst->admit_calls, 1);
			cst->last_active_ns = now;
		}
		return 0;
	}

	struct meta_tenant_state *st = get_or_init_state(cgid, now, cfg->burst_bytes);
	if (!st)
		return 0;

	__sync_fetch_and_add(&st->admit_calls, 1);
	st->last_active_ns = now;

	/* Refill token bucket based on elapsed time */
	__u64 rate = cfg->rate_bps;
	if (rate == 0)
		rate = 512 * 1024;
	__u64 burst = cfg->burst_bytes ? cfg->burst_bytes : (64 * 1024);

	/* If critical tenant is idle beyond grace window, allow 2x elastic headroom */
	__u64 grace_ns = (gcfg && gcfg->crit_grace_ms) ?
			 ((__u64)gcfg->crit_grace_ms * 1000000ULL) : 250000000ULL;
	bool crit_active = (gst && gst->last_crit_ns && (now - gst->last_crit_ns) < grace_ns);
	if (!crit_active)
		rate = rate * 2;

	if (now > st->last_refill_ns) {
		__u64 dt = now - st->last_refill_ns;
		if (dt > 1000000000ULL)
			dt = 1000000000ULL;
		__u64 add = (dt * rate) / 1000000000ULL;
		st->tokens += (__s64)add;
		if (st->tokens > (__s64)burst)
			st->tokens = (__s64)burst;
		st->last_refill_ns = now;
	}

	/* Provisional operation charge (reconciled by exact causal charge_dirty/commit) */
	__u64 prov = 4096;
	if (mctx->op_class == META_OP_SYNC_BARRIER)
		prov = 12288;
	else if (mctx->op_class == META_OP_RENAME_LINK || mctx->op_class == META_OP_CREATE_UNLINK)
		prov = 8192;
	st->tokens -= (__s64)prov;

	__u64 delay_ns = 0;
	if (st->tokens < 0) {
		__u64 deficit = (__u64)(-st->tokens);
		delay_ns = (deficit * 1000000000ULL) / rate;
		if (delay_ns > META_EXT_MAX_DELAY_NS)
			delay_ns = META_EXT_MAX_DELAY_NS;
	} else if (crit_active && mctx->op_class == META_OP_SYNC_BARRIER &&
		   gcfg && gcfg->coalesce_delay_ns > 0) {
		/* Tier A coalescing: brief pre-lock delay lets jbd2 batch concurrent commits */
		delay_ns = gcfg->coalesce_delay_ns;
		if (delay_ns > META_EXT_MAX_DELAY_NS)
			delay_ns = META_EXT_MAX_DELAY_NS;
	}

	if (delay_ns > 0) {
		__sync_fetch_and_add(&st->delayed_calls, 1);
		__sync_fetch_and_add(&st->delay_ns_total, delay_ns);
	}

	__u8 loc = (cfg->flags & META_CFG_F_LOCALITY) ? (__u8)(cfg->locality_pool & 0xFF) : 0;
	return pack_verdict((__u32)delay_ns, loc, 0);
}

SEC("struct_ops/meta_tailguard_charge_dirty")
void BPF_PROG(meta_tailguard_charge_dirty, __u64 cgid, __u32 dev_id,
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

	/* Record participant in tx_ring_map for causal settlement at commit */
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

SEC("struct_ops/meta_tailguard_charge_commit")
void BPF_PROG(meta_tailguard_charge_commit, __u32 dev_id, __u64 tx_seq,
	      __u64 phys_bytes, __u32 flushes, __u32 kind)
{
	__u32 zero = 0;
	struct meta_global_state *gst = bpf_map_lookup_elem(&global_state_map, &zero);
	if (gst) {
		__sync_fetch_and_add(&gst->total_commits, 1);
		__sync_fetch_and_add(&gst->total_commit_bytes, phys_bytes);
		__sync_fetch_and_add(&gst->total_flushes, flushes);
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

SEC("struct_ops/meta_tailguard_init")
int BPF_PROG(meta_tailguard_init) { return 0; }

SEC("struct_ops/meta_tailguard_exit")
void BPF_PROG(meta_tailguard_exit) {}

SEC(".struct_ops.link")
struct meta_qos_ops tailguard_ops = {
	.admit         = (void *)meta_tailguard_admit,
	.charge_dirty  = (void *)meta_tailguard_charge_dirty,
	.charge_commit = (void *)meta_tailguard_charge_commit,
	.init          = (void *)meta_tailguard_init,
	.exit          = (void *)meta_tailguard_exit,
	.name          = "tailguard",
};
