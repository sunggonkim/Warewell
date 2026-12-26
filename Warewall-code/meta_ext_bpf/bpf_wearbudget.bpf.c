// SPDX-License-Identifier: GPL-2.0
/*
 * bpf_wearbudget.bpf.c — Physical Flash TBW WearBudget Policy (v2.1-LOCKED)
 * Uses 2-level lockless tenant_slots[4096] array + 42 KiB eager bpf_loop() settlement.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "meta_ext_common.h"
#include "meta_ext_slot_helpers.h"

char _license[] SEC("license") = "GPL";

#define META_EXT_MAX_DELAY_NS        200000000ULL
#define META_VERDICT_LOCALITY_SHIFT  32
#define META_VERDICT_RPO_BIT         (1ULL << 40)
#define META_OP_SYNC_BARRIER         0

SEC("struct_ops/meta_wearbudget_admit")
__u64 BPF_PROG(meta_wearbudget_admit, const struct meta_admit_ctx *mctx)
{
	__u64 cgid = mctx->cgroup_id;
	__u32 zero = 0;
	__u32 *sp = bpf_map_lookup_elem(&cgid_to_slot_map, &cgid);
	if (!sp)
		return 0;
	__u32 tslot = *sp;
	struct meta_tenant_cfg *cfg = bpf_map_lookup_elem(&tenant_cfg_slots, &tslot);
	struct meta_tenant_state *st = bpf_map_lookup_elem(&tenant_state_slots, &tslot);
	struct meta_global_cfg *gcfg = bpf_map_lookup_elem(&global_cfg_map, &zero);
	struct meta_global_state *gst = bpf_map_lookup_elem(&global_state_map, &zero);

	if (!cfg || !st || !(cfg->flags & META_CFG_F_ENABLED))
		return 0;

	__u64 now = bpf_ktime_get_ns();
	__u64 burst = cfg->burst_bytes ? cfg->burst_bytes : (64 * 1024);
	if (st->cgid == 0) {
		st->cgid = cgid;
		st->tokens = (__s64)burst;
		st->last_refill_ns = now;
		st->last_rpo_flush_ns = now;
	}
	__sync_fetch_and_add(&st->admit_calls, 1);
	st->last_active_ns = now;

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

	if (cfg->priority == META_PRIO_CRITICAL) {
		if (gst)
			gst->last_crit_ns = now;
		return rpo_suppress ? META_VERDICT_RPO_BIT : 0ULL;
	}

	__u64 rate = cfg->rate_bps ? cfg->rate_bps : (350 * 1024);
	if (now > st->last_refill_ns) {
		__u64 dt = now - st->last_refill_ns;
		if (dt > 1000000000ULL) dt = 1000000000ULL;
		st->tokens += (__s64)((dt * rate) / 1000000000ULL);
		if (st->tokens > (__s64)burst) st->tokens = (__s64)burst;
		st->last_refill_ns = now;
	}

	__u64 dev_delay_ns = 0;
	if (gcfg && gst && gcfg->dev_rate_bps > 0) {
		__u64 dburst = gcfg->dev_burst_bytes ? gcfg->dev_burst_bytes : (256 * 1024);
		if (now > gst->last_refill_ns) {
			__u64 dt = now - gst->last_refill_ns;
			if (dt > 1000000000ULL) dt = 1000000000ULL;
			gst->dev_tokens += (__s64)((dt * gcfg->dev_rate_bps) / 1000000000ULL);
			if (gst->dev_tokens > (__s64)dburst) gst->dev_tokens = (__s64)dburst;
			gst->last_refill_ns = now;
		}
		if (gst->dev_tokens < 0)
			dev_delay_ns = ((__u64)(-gst->dev_tokens) * 1000000000ULL) / gcfg->dev_rate_bps;
	}

	__u64 delay_ns = 0;
	if (!rpo_suppress) {
		st->tokens -= (__s64)calc_provisional(mctx);
		if (st->tokens < 0)
			delay_ns = ((__u64)(-st->tokens) * 1000000000ULL) / rate;
		if (dev_delay_ns > delay_ns) delay_ns = dev_delay_ns;
		if (gcfg && gcfg->coalesce_delay_ns > delay_ns &&
		    mctx->op_class == META_OP_SYNC_BARRIER)
			delay_ns = gcfg->coalesce_delay_ns;
		if (delay_ns > META_EXT_MAX_DELAY_NS) delay_ns = META_EXT_MAX_DELAY_NS;
	}

	if (delay_ns > 0) {
		__sync_fetch_and_add(&st->delayed_calls, 1);
		__sync_fetch_and_add(&st->delay_ns_total, delay_ns);
	}

	__u8 loc = (cfg->flags & META_CFG_F_LOCALITY) ? (__u8)(cfg->locality_pool & 0xFF) : 0;
	return ((__u64)(__u32)delay_ns) | (((__u64)loc) << META_VERDICT_LOCALITY_SHIFT) |
	       (rpo_suppress ? META_VERDICT_RPO_BIT : 0ULL);
}

SEC("struct_ops/meta_wearbudget_charge_dirty")
void BPF_PROG(meta_wearbudget_charge_dirty, __u64 cgid, __u32 dev_id,
	      __u64 tx_seq, __u64 bytes, __u32 flags)
{
	common_charge_dirty(cgid, tx_seq, bytes, flags, 0);
}

SEC("struct_ops/meta_wearbudget_charge_commit")
void BPF_PROG(meta_wearbudget_charge_commit, __u32 dev_id, __u64 tx_seq,
	      __u64 phys_bytes, __u32 flushes, __u32 kind)
{
	common_charge_commit(tx_seq, phys_bytes, flushes, 1, 0);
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
