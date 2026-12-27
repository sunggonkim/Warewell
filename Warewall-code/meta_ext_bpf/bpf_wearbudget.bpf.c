// SPDX-License-Identifier: GPL-2.0-only
/*
 * bpf_wearbudget.bpf.c — v3.0 WearBudget-Adaptive (DWPD + Tier A G_coal + Safe Tier B RPO)
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "meta_ext_slot_helpers.h"

char LICENSE[] SEC("license") = "GPL";

SEC("struct_ops/admit")
__u64 BPF_PROG(wearbudget_admit, const struct meta_admit_ctx *mctx)
{
	__u32 z = 0;
	__u16 slot = mctx->cgroup_slot;
	struct meta_tenant_cfg *cfg = get_tenant_cfg(slot);
	struct meta_tenant_state *st;
	struct meta_global_cfg *gcfg = bpf_map_lookup_elem(&global_cfg_map, &z);
	struct meta_global_state *gst = bpf_map_lookup_elem(&global_state_map, &z);
	__u64 now = bpf_ktime_get_ns();

	if (!cfg)
		return 0;
	st = get_tenant_state(slot, mctx->cgroup_id);
	if (!st)
		return 0;
	__sync_fetch_and_add(&st->admit_calls, 1);

	if (cfg->priority == 0 || cfg->rate_bps == 0) {
		if (gst)
			gst->last_fg_ns = now;
		return 0;
	}

	/* Device-wide DWPD token refill */
	if (gcfg && gst && gcfg->dev_cap_bps > 0) {
		__u64 dburst = gcfg->dev_burst_bytes ? gcfg->dev_burst_bytes : 524288ULL;
		if (gst->last_dev_refill_ns == 0) {
			gst->last_dev_refill_ns = now;
			gst->dev_tokens = (__s64)dburst;
		} else if (now > gst->last_dev_refill_ns) {
			__u64 dt = now - gst->last_dev_refill_ns;
			if (dt > META_NS_PER_SEC)
				dt = META_NS_PER_SEC;
			__u64 add = (gcfg->dev_cap_bps * dt) / META_NS_PER_SEC;
			if (add > 0) {
				__s64 nt = gst->dev_tokens + (__s64)add;
				if (nt > (__s64)dburst)
					nt = (__s64)dburst;
				gst->dev_tokens = nt;
				gst->last_dev_refill_ns = now;
			}
		}
	}

	__u8 loc = (cfg->flags & META_CFG_F_LOCALITY) ? (__u8)cfg->locality_hint : 0;
	__u8 rpo_sup = 0;

	/*
	 * Tier B opt-in bounded-RPO osync suppression:
	 * NEVER suppress when META_FL_RPO_UNSUPPORTED is set (non-ext4/unsafe mount).
	 * Keep lightweight data-writeback token accounting + coalescing active so
	 * suppressed background writers cannot flood file_write_and_wait_range().
	 */
	if (mctx->op_class == META_OP_SYNC_BARRIER &&
	    !(mctx->flags & META_FL_RPO_UNSUPPORTED) &&
	    (cfg->flags & META_CFG_F_RPO_OPTIN) && cfg->rpo_ms > 0) {
		__u64 rpo_ns = (__u64)cfg->rpo_ms * 1000000ULL;
		if (st->last_rpo_flush_ns > 0 && now < st->last_rpo_flush_ns + rpo_ns) {
			__sync_fetch_and_add(&st->rpo_suppressed, 1);
			rpo_sup = 1;
		} else {
			st->last_rpo_flush_ns = now;
		}
	}

	__u64 burst = cfg->burst_bytes ? cfg->burst_bytes : 131072ULL;
	refill_tokens(st, cfg->rate_bps, burst, now);

	__u64 prov = rpo_sup ? 4096ULL : calc_provisional(mctx);
	debit_provisional(st, prov, burst, now);

	__u64 delay_ns = 0;
	if (st->tokens < 0) {
		__u64 deficit = (__u64)(-st->tokens);
		delay_ns = (deficit * META_NS_PER_SEC) / cfg->rate_bps;
	}
	if (gcfg && gst && gcfg->dev_cap_bps > 0 && gst->dev_tokens < 0) {
		__u64 ddef = (__u64)(-gst->dev_tokens);
		__u64 ddel = (ddef * META_NS_PER_SEC) / gcfg->dev_cap_bps;
		if (ddel > delay_ns)
			delay_ns = ddel;
	}
	if (delay_ns > META_MAX_DELAY_NS)
		delay_ns = META_MAX_DELAY_NS;

	if (gcfg && gcfg->coalesce_ns > 0 && mctx->op_class == META_OP_SYNC_BARRIER) {
		__u64 fg_grace = gcfg->fg_grace_ns ? gcfg->fg_grace_ns : 250000000ULL;
		if (gst && gst->last_fg_ns > 0 && now < gst->last_fg_ns + fg_grace) {
			__u64 min_coal = rpo_sup ? (gcfg->coalesce_ns >> 1) : gcfg->coalesce_ns;
			if (delay_ns < min_coal)
				delay_ns = min_coal;
		}
	}

	if (delay_ns > 0) {
		__sync_fetch_and_add(&st->delayed_calls, 1);
		__sync_fetch_and_add(&st->delay_ns_total, delay_ns);
	}
	return meta_pack_v_rpo((__u32)delay_ns, loc, rpo_sup, rpo_sup ? (__u16)cfg->rpo_ms : 0);
}

SEC("struct_ops/charge_dirty")
void BPF_PROG(wearbudget_charge_dirty, __u64 cgid, __u32 dev_id,
	      __u64 tx_seq, __u64 bytes, __u32 slot_flags)
{
	common_charge_dirty(cgid, dev_id, tx_seq, bytes, slot_flags);
}

SEC("struct_ops/charge_commit")
void BPF_PROG(wearbudget_charge_commit, __u32 dev_id, __u64 tx_seq,
	      __u64 phys_bytes, __u32 flushes_kind, __u64 commit_ns)
{
	common_charge_commit(dev_id, tx_seq, phys_bytes, flushes_kind, commit_ns);
}

SEC("struct_ops/slot_release")
void BPF_PROG(wearbudget_slot_release, __u16 slot)
{
	common_slot_release(slot);
}

SEC("struct_ops/init")
int BPF_PROG(wearbudget_init) { return 0; }

SEC("struct_ops/exit")
void BPF_PROG(wearbudget_exit) {}

SEC(".struct_ops.link")
struct meta_qos_ops wearbudget_ops = {
	.admit         = (void *)wearbudget_admit,
	.charge_dirty  = (void *)wearbudget_charge_dirty,
	.charge_commit = (void *)wearbudget_charge_commit,
	.slot_release  = (void *)wearbudget_slot_release,
	.init          = (void *)wearbudget_init,
	.exit          = (void *)wearbudget_exit,
	.name          = "wearbudget",
};
