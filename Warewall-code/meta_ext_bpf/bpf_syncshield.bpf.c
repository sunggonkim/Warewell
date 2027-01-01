// SPDX-License-Identifier: GPL-2.0-only
/*
 * bpf_syncshield.bpf.c — SyncShield Global-Flush DoS & Epoch-Pacing Policy
 *
 * Defends shared-journal storage against sync(2)/syncfs(2) global-flush DoS
 * storms from untrusted or unconfigured containers by pacing their sync/barrier
 * admissions onto quantized 20 ms epoch boundaries + bounded jitter (0..8.3 ms)
 * with an extra 80 ms penalty on global syncfs()/sync() calls.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "meta_ext_slot_helpers.h"

char LICENSE[] SEC("license") = "GPL";

#define SHIELD_EPOCH_NS		20000000ULL	/* 20 ms quantization bucket */
#define SHIELD_JITTER_MASK	0x007FFFFFULL	/* ~0..8.3 ms jitter */

SEC("struct_ops/admit")
__u64 BPF_PROG(syncshield_admit, const struct meta_admit_ctx *mctx)
{
	__u16 slot = mctx->cgroup_slot;
	struct meta_tenant_cfg *cfg;
	struct meta_tenant_state *st;
	__u64 now = bpf_ktime_get_ns();

	/* Never throttle root-cgroup host system daemons (sshd, systemd-journald) */
	if (mctx->cgroup_id <= 1)
		return 0;

	cfg = get_tenant_cfg(slot);

	if (!cfg) {
		if ((mctx->flags & META_FL_SYNCFS_GLOBAL) ||
		    mctx->op_class == META_OP_SYNC_BARRIER) {
			__u64 d = SHIELD_EPOCH_NS + (((__u64)bpf_get_prandom_u32()) & SHIELD_JITTER_MASK);
			return meta_pack_v((__u32)d, 0, 0);
		}
		return 0;
	}
	st = get_tenant_state(slot, mctx->cgroup_id);
	if (!st)
		return 0;
	__sync_fetch_and_add(&st->admit_calls, 1);

	/* Only explicitly configured Priority-0 tenants bypass SyncShield */
	if ((cfg->flags & META_CFG_F_CONFIGURED) && cfg->priority == 0)
		return 0;

	__u64 delay_ns = 0;
	/* Untrusted observer or global syncfs(): quantize to epoch + jitter */
	if ((cfg->flags & META_CFG_F_UNTRUSTED) ||
	    (mctx->flags & META_FL_SYNCFS_GLOBAL) ||
	    mctx->op_class == META_OP_SYNC_BARRIER) {
		__u64 rem = SHIELD_EPOCH_NS - (now % SHIELD_EPOCH_NS);
		__u64 jitter = ((__u64)bpf_get_prandom_u32()) & SHIELD_JITTER_MASK;
		delay_ns = rem + jitter;
		if (mctx->flags & META_FL_SYNCFS_GLOBAL)
			delay_ns += 80000000ULL; /* Heavy penalty for syncfs() DoS */
		if (delay_ns > META_MAX_DELAY_NS)
			delay_ns = META_MAX_DELAY_NS;
	}

	if (delay_ns > 0) {
		__sync_fetch_and_add(&st->delayed_calls, 1);
		__sync_fetch_and_add(&st->delay_ns_total, delay_ns);
	}
	return meta_pack_v((__u32)delay_ns, 0, 0);
}

SEC("struct_ops/charge_dirty")
void BPF_PROG(syncshield_charge_dirty, __u64 cgid, __u32 dev_id,
	      __u64 tx_seq, __u64 bytes, __u32 slot_flags)
{
	common_charge_dirty(cgid, dev_id, tx_seq, bytes, slot_flags);
}

SEC("struct_ops/charge_commit")
void BPF_PROG(syncshield_charge_commit, __u32 dev_id, __u64 tx_seq,
	      __u64 phys_bytes, __u32 flushes_kind, __u64 commit_ns)
{
	common_charge_commit(dev_id, tx_seq, phys_bytes, flushes_kind, commit_ns);
}

SEC("struct_ops/slot_release")
void BPF_PROG(syncshield_slot_release, __u16 slot)
{
	common_slot_release(slot);
}

SEC("struct_ops/init")
int BPF_PROG(syncshield_init) { return 0; }

SEC("struct_ops/exit")
void BPF_PROG(syncshield_exit) {}

SEC(".struct_ops.link")
struct meta_qos_ops syncshield_ops = {
	.admit         = (void *)syncshield_admit,
	.charge_dirty  = (void *)syncshield_charge_dirty,
	.charge_commit = (void *)syncshield_charge_commit,
	.slot_release  = (void *)syncshield_slot_release,
	.init          = (void *)syncshield_init,
	.exit          = (void *)syncshield_exit,
	.name          = "syncshield",
};
