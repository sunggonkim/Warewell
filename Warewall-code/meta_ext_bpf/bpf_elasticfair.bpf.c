// SPDX-License-Identifier: GPL-2.0
/*
 * bpf_elasticfair.bpf.c — Work-Conserving Elastic Max-Min Fair Policy (v2.1-LOCKED)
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

SEC("struct_ops/meta_elasticfair_admit")
__u64 BPF_PROG(meta_elasticfair_admit, const struct meta_admit_ctx *mctx)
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

	if (cfg->priority == META_PRIO_CRITICAL)
		return 0;

	__u64 rate = cfg->rate_bps ? cfg->rate_bps : (350 * 1024);
	if (gcfg && gst && gcfg->dev_rate_bps > 0) {
		__u64 dburst = gcfg->dev_burst_bytes ? gcfg->dev_burst_bytes : (256 * 1024);
		if (now > gst->last_refill_ns) {
			__u64 dt = now - gst->last_refill_ns;
			if (dt > 1000000000ULL) dt = 1000000000ULL;
			gst->dev_tokens += (__s64)((dt * gcfg->dev_rate_bps) / 1000000000ULL);
			if (gst->dev_tokens > (__s64)dburst) gst->dev_tokens = (__s64)dburst;
			gst->last_refill_ns = now;
		}
		if (gst->dev_tokens > (__s64)(dburst >> 1))
			rate = gcfg->dev_rate_bps;
	}

	if (now > st->last_refill_ns) {
		__u64 dt = now - st->last_refill_ns;
		if (dt > 1000000000ULL) dt = 1000000000ULL;
		st->tokens += (__s64)((dt * rate) / 1000000000ULL);
		if (st->tokens > (__s64)burst) st->tokens = (__s64)burst;
		st->last_refill_ns = now;
	}

	st->tokens -= (__s64)calc_provisional(mctx);

	__u64 delay_ns = 0;
	if (st->tokens < 0) {
		delay_ns = ((__u64)(-st->tokens) * 1000000000ULL) / rate;
		if (delay_ns > META_EXT_MAX_DELAY_NS) delay_ns = META_EXT_MAX_DELAY_NS;
	}

	if (delay_ns > 0) {
		__sync_fetch_and_add(&st->delayed_calls, 1);
		__sync_fetch_and_add(&st->delay_ns_total, delay_ns);
	}

	__u8 loc = (cfg->flags & META_CFG_F_LOCALITY) ? (__u8)(cfg->locality_pool & 0xFF) : 0;
	return ((__u64)(__u32)delay_ns) | (((__u64)loc) << META_VERDICT_LOCALITY_SHIFT);
}

SEC("struct_ops/meta_elasticfair_charge_dirty")
void BPF_PROG(meta_elasticfair_charge_dirty, __u64 cgid, __u32 dev_id,
	      __u64 tx_seq, __u64 bytes, __u32 flags)
{
	common_charge_dirty(cgid, tx_seq, bytes, flags, 1);
}

SEC("struct_ops/meta_elasticfair_charge_commit")
void BPF_PROG(meta_elasticfair_charge_commit, __u32 dev_id, __u64 tx_seq,
	      __u64 phys_bytes, __u32 flushes, __u32 kind)
{
	common_charge_commit(tx_seq, phys_bytes, flushes, 1, 1);
}

SEC("struct_ops/meta_elasticfair_init")
int BPF_PROG(meta_elasticfair_init) { return 0; }

SEC("struct_ops/meta_elasticfair_exit")
void BPF_PROG(meta_elasticfair_exit) {}

SEC(".struct_ops.link")
struct meta_qos_ops elasticfair_ops = {
	.admit         = (void *)meta_elasticfair_admit,
	.charge_dirty  = (void *)meta_elasticfair_charge_dirty,
	.charge_commit = (void *)meta_elasticfair_charge_commit,
	.init          = (void *)meta_elasticfair_init,
	.exit          = (void *)meta_elasticfair_exit,
	.name          = "elasticfair",
};
