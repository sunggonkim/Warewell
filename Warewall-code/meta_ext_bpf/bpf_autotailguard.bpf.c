// SPDX-License-Identifier: GPL-2.0-only
/*
 * bpf_autotailguard.bpf.c — Zero-Tuning Closed-Loop SLO AIMD Controller
 *
 * Operators specify ONLY target_slo_ns (e.g. 8 ms on microSD, 0.5 ms on NVMe) —
 * NO manual rate_bps! charge_commit() feeds real hardware commit_ns into an
 * AIMD rate controller (x0.5 multiplicative decrease when max(commit_ns, ema) > 0.75*T_slo,
 * +128 KiB/s additive increase when < 0.6*T_slo), epoch-damped at 50 ms intervals.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "meta_ext_slot_helpers.h"

char LICENSE[] SEC("license") = "GPL";

#define AIMD_INIT_BPS		4194304ULL	/* 4 MiB/s initial probe */
#define AIMD_MIN_BPS		262144ULL	/* 256 KiB/s anti-starvation floor */
#define AIMD_MAX_BPS		16777216ULL	/* 16 MiB/s bounded ceiling */
#define AIMD_ADD_STEP_BPS	131072ULL	/* +128 KiB/s per healthy 50 ms epoch */

SEC("struct_ops/admit")
__u64 BPF_PROG(autotailguard_admit, const struct meta_admit_ctx *mctx)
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

	if (cfg->priority == 0) {
		if (gst)
			gst->last_fg_ns = now;
		return 0;
	}

	__u64 eff_rate = AIMD_INIT_BPS;
	if (gst) {
		if (gst->aimd_rate_bps == 0)
			gst->aimd_rate_bps = AIMD_INIT_BPS;
		eff_rate = gst->aimd_rate_bps;
	}
	if (eff_rate < AIMD_MIN_BPS)
		eff_rate = AIMD_MIN_BPS;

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
	if (gcfg && gcfg->coalesce_ns > 0 &&
	    (mctx->op_class == META_OP_SYNC_BARRIER ||
	     ((mctx->flags & META_FL_COW_META) && mctx->op_class == META_OP_RENAME_LINK))) {
		__u64 fg_grace = gcfg->fg_grace_ns ? gcfg->fg_grace_ns : 250000000ULL;
		if (gst && gst->last_fg_ns > 0 && now < gst->last_fg_ns + fg_grace) {
			if (delay_ns < gcfg->coalesce_ns)
				delay_ns = gcfg->coalesce_ns;
		}
	}
	if (delay_ns > 0) {
		__sync_fetch_and_add(&st->delayed_calls, 1);
		__sync_fetch_and_add(&st->delay_ns_total, delay_ns);
	}
	return meta_pack_v((__u32)delay_ns, 0, 0);
}

SEC("struct_ops/charge_dirty")
void BPF_PROG(autotailguard_charge_dirty, __u64 cgid, __u32 dev_id,
	      __u64 tx_seq, __u64 bytes, __u32 slot_flags)
{
	common_charge_dirty(cgid, dev_id, tx_seq, bytes, slot_flags);
}

SEC("struct_ops/charge_commit")
void BPF_PROG(autotailguard_charge_commit, __u32 dev_id, __u64 tx_seq,
	      __u64 phys_bytes, __u32 flushes_kind, __u64 commit_ns)
{
	__u32 z = 0;
	struct meta_global_cfg *gcfg = bpf_map_lookup_elem(&global_cfg_map, &z);
	__u64 now = bpf_ktime_get_ns();
	struct meta_global_state *gst = get_dev_state(dev_id, now);

	common_charge_commit(dev_id, tx_seq, phys_bytes, flushes_kind, commit_ns);

	if (!gst || commit_ns == 0)
		return;
	/* Epoch damping: adjust AIMD rate at most once per 50 ms */
	__u64 prev_aimd = *(volatile __u64 *)&gst->last_aimd_ns;
	if (prev_aimd > 0 && now < prev_aimd + 50000000ULL)
		return;
	if (__sync_val_compare_and_swap(&gst->last_aimd_ns, prev_aimd, now) != prev_aimd)
		return;
	__u64 fg_grace = (gcfg && gcfg->fg_grace_ns) ? gcfg->fg_grace_ns : 250000000ULL;
	__u64 slo = (gcfg && gcfg->target_slo_ns) ? gcfg->target_slo_ns : 8000000ULL;
	__u64 cur = gst->aimd_rate_bps ? gst->aimd_rate_bps : AIMD_INIT_BPS;
	__u64 ema = gst->ema_commit_ns ? gst->ema_commit_ns : commit_ns;
	__u64 eff_lat = (commit_ns > ema) ? commit_ns : ema;
	int fg_active = (gst->last_fg_ns > 0 && now < gst->last_fg_ns + fg_grace);

	if (fg_active && eff_lat > (slo * 3) / 4) {
		/* Multiplicative Decrease: fast x0.5 backoff when FG is active & tail/EMA exceeds 0.75*SLO */
		cur >>= 1;
		if (cur < AIMD_MIN_BPS)
			cur = AIMD_MIN_BPS;
	} else if (!fg_active || eff_lat < (slo * 3) / 5) {
		/* Additive Increase: +128 KiB/s when FG is idle or latency is healthy */
		cur += AIMD_ADD_STEP_BPS;
		if (cur > AIMD_MAX_BPS)
			cur = AIMD_MAX_BPS;
	}
	gst->aimd_rate_bps = cur;
}

SEC("struct_ops/slot_release")
void BPF_PROG(autotailguard_slot_release, __u16 slot)
{
	common_slot_release(slot);
}

SEC("struct_ops/init")
int BPF_PROG(autotailguard_init) { return 0; }

SEC("struct_ops/exit")
void BPF_PROG(autotailguard_exit) {}

SEC(".struct_ops.link")
struct meta_qos_ops autotailguard_ops = {
	.admit         = (void *)autotailguard_admit,
	.charge_dirty  = (void *)autotailguard_charge_dirty,
	.charge_commit = (void *)autotailguard_charge_commit,
	.slot_release  = (void *)autotailguard_slot_release,
	.init          = (void *)autotailguard_init,
	.exit          = (void *)autotailguard_exit,
	.name          = "autotailguard",
};
