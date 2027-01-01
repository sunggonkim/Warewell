// SPDX-License-Identifier: GPL-2.0-only
/*
 * bpf_appaware.bpf.c — AppAware-CompactionShield Policy
 *
 * Differentiates foreground WAL fsyncs (mctx->ino == cfg->wal_ino -> 0 delay)
 * from background compaction/SSTable/checkpoint metadata INSIDE the SAME container!
 * Impossible to express with static cgroup v2 io.max/io.latency knobs.
 */
#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "meta_ext_slot_helpers.h"

char LICENSE[] SEC("license") = "GPL";

SEC("struct_ops/admit")
__u64 BPF_PROG(appaware_admit, const struct meta_admit_ctx *mctx)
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

	/* Intra-container WAL/DB fast-path: match (dev_id, ino) or parent_ino under META_CFG_F_DIR_EXEMPT */
	__u64 pino = bpf_core_field_exists(mctx->parent_ino) ? mctx->parent_ino : 0;
	int dir_exempt = (cfg->flags & META_CFG_F_DIR_EXEMPT) != 0;

	if ((cfg->wal_ino != 0 &&
	     (mctx->ino == cfg->wal_ino || (dir_exempt && pino == cfg->wal_ino)) &&
	     (cfg->wal_dev_id == 0 || mctx->dev_id == cfg->wal_dev_id)) ||
	    (cfg->db_ino != 0 &&
	     (mctx->ino == cfg->db_ino || (dir_exempt && pino == cfg->db_ino)) &&
	     (cfg->db_dev_id == 0 || mctx->dev_id == cfg->db_dev_id))) {
		if (gst)
			gst->last_fg_ns = now;
		return 0;
	}
	if (cfg->priority == 0 && cfg->wal_ino == 0 && cfg->db_ino == 0) {
		if (gst)
			gst->last_fg_ns = now;
		return 0;
	}

	__u64 eff_rate = cfg->rate_bps ? cfg->rate_bps : 358400ULL;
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
	if (gcfg && gcfg->coalesce_ns > 0 && mctx->op_class == META_OP_SYNC_BARRIER) {
		if (delay_ns < gcfg->coalesce_ns)
			delay_ns = gcfg->coalesce_ns;
	}
	if (delay_ns > 0) {
		__sync_fetch_and_add(&st->delayed_calls, 1);
		__sync_fetch_and_add(&st->delay_ns_total, delay_ns);
	}
	return meta_pack_v((__u32)delay_ns, 0, 0);
}

SEC("struct_ops/charge_dirty")
void BPF_PROG(appaware_charge_dirty, __u64 cgid, __u32 dev_id,
	      __u64 tx_seq, __u64 bytes, __u32 slot_flags)
{
	common_charge_dirty(cgid, dev_id, tx_seq, bytes, slot_flags);
}

SEC("struct_ops/charge_commit")
void BPF_PROG(appaware_charge_commit, __u32 dev_id, __u64 tx_seq,
	      __u64 phys_bytes, __u32 flushes_kind, __u64 commit_ns)
{
	common_charge_commit(dev_id, tx_seq, phys_bytes, flushes_kind, commit_ns);
}

SEC("struct_ops/slot_release")
void BPF_PROG(appaware_slot_release, __u16 slot)
{
	common_slot_release(slot);
}

SEC("struct_ops/init")
int BPF_PROG(appaware_init) { return 0; }

SEC("struct_ops/exit")
void BPF_PROG(appaware_exit) {}

SEC(".struct_ops.link")
struct meta_qos_ops appaware_ops = {
	.admit         = (void *)appaware_admit,
	.charge_dirty  = (void *)appaware_charge_dirty,
	.charge_commit = (void *)appaware_charge_commit,
	.slot_release  = (void *)appaware_slot_release,
	.init          = (void *)appaware_init,
	.exit          = (void *)appaware_exit,
	.name          = "appaware",
};
