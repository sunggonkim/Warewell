// SPDX-License-Identifier: GPL-2.0-only
/*
 * bpf_tailguard.bpf.c — TailGuard Policy (Provisional Reconciliation + Btrfs CoW aware)
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "meta_ext_slot_helpers.h"

char LICENSE[] SEC("license") = "GPL";

SEC("struct_ops/admit")
__u64 BPF_PROG(tailguard_admit, const struct meta_admit_ctx *mctx)
{
	__u32 z = 0;
	__u16 slot = mctx->cgroup_slot;
	struct meta_tenant_cfg *cfg = get_tenant_cfg(slot);
	struct meta_tenant_state *st;
	struct meta_global_cfg *gcfg = bpf_map_lookup_elem(&global_cfg_map, &z);
	__u64 now = bpf_ktime_get_ns();
	struct meta_global_state *gst = get_dev_state(mctx->dev_id, now);

	if (!cfg || !(cfg->flags & META_CFG_F_CONFIGURED))
		return 0;
	st = get_tenant_state(slot, mctx->cgroup_id);
	if (!st)
		return 0;
	__sync_fetch_and_add(&st->admit_calls, 1);

	/* Priority-0 foreground DB: 0 delay, mark active */
	if (cfg->priority == 0) {
		if (gst)
			gst->last_fg_ns = now;
		return 0;
	}
	if (cfg->rate_bps == 0)
		return 0;

	__u64 eff_rate = cfg->rate_bps;
	__u64 fg_grace = (gcfg && gcfg->fg_grace_ns) ? gcfg->fg_grace_ns : 250000000ULL;
	int fg_active = (gst && gst->last_fg_ns > 0 && now < gst->last_fg_ns + fg_grace);
	if (!fg_active)
		eff_rate = cfg->rate_bps * 2;

	__u64 burst = cfg->burst_bytes ? cfg->burst_bytes : 131072ULL;
	refill_tokens(st, eff_rate, burst, now);

	if (!(mctx->flags & META_FL_BUFFERED_DELALLOC)) {
		__u64 prov = calc_provisional(mctx);
		debit_provisional(st, prov, burst, now);
	}

	__u64 delay_ns = 0;
	__s64 tok = *(volatile __s64 *)&st->tokens;
	if (tok < 0) {
		__u64 deficit = (__u64)(-tok);
		if (deficit > (256ULL << 20))
			delay_ns = META_MAX_DELAY_NS;
		else
			delay_ns = (deficit * META_NS_PER_SEC) / eff_rate;
		if (delay_ns > META_MAX_DELAY_NS)
			delay_ns = META_MAX_DELAY_NS;
	}

	if (fg_active && gcfg && gcfg->coalesce_ns > 0 &&
	    (mctx->op_class == META_OP_SYNC_BARRIER ||
	     ((mctx->flags & META_FL_COW_META) && mctx->op_class == META_OP_RENAME_LINK))) {
		if (delay_ns < gcfg->coalesce_ns)
			delay_ns = gcfg->coalesce_ns;
	}

	if (delay_ns > 0) {
		__sync_fetch_and_add(&st->delayed_calls, 1);
		__sync_fetch_and_add(&st->delay_ns_total, delay_ns);
	}
	__u8 loc = (cfg->flags & META_CFG_F_LOCALITY) ? (__u8)cfg->locality_hint : 0;
	return meta_pack_v((__u32)delay_ns, loc, 0);
}

SEC("struct_ops/charge_dirty")
void BPF_PROG(tailguard_charge_dirty, __u64 cgid, __u32 dev_id,
	      __u64 tx_seq, __u64 bytes, __u32 slot_flags)
{
	common_charge_dirty(cgid, dev_id, tx_seq, bytes, slot_flags);
}

SEC("struct_ops/charge_commit")
void BPF_PROG(tailguard_charge_commit, __u32 dev_id, __u64 tx_seq,
	      __u64 phys_bytes, __u32 flushes_kind, __u64 commit_ns)
{
	common_charge_commit(dev_id, tx_seq, phys_bytes, flushes_kind, commit_ns);
}

SEC("struct_ops/slot_release")
void BPF_PROG(tailguard_slot_release, __u16 slot)
{
	common_slot_release(slot);
}

SEC("struct_ops/init")
int BPF_PROG(tailguard_init) { return 0; }

SEC("struct_ops/exit")
void BPF_PROG(tailguard_exit) {}

SEC(".struct_ops.link")
struct meta_qos_ops tailguard_ops = {
	.admit         = (void *)tailguard_admit,
	.charge_dirty  = (void *)tailguard_charge_dirty,
	.charge_commit = (void *)tailguard_charge_commit,
	.slot_release  = (void *)tailguard_slot_release,
	.init          = (void *)tailguard_init,
	.exit          = (void *)tailguard_exit,
	.name          = "tailguard",
};
