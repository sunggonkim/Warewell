// SPDX-License-Identifier: GPL-2.0-only
/*
 * kernel/bpf/meta_ext.c — Extensible Cross-Context Storage Metadata Isolation (v2.1)
 *
 * Implements BPF_MAP_TYPE_STRUCT_OPS for struct meta_qos_ops (with atomic
 * BPF_LINK_UPDATE hot-swap), lock-free TASK_KILLABLE pre-lock admission sleeping
 * (verified unconditionally + with CONFIG_PROVE_LOCKING), compact u16 cgroup
 * slot mapping for 128 B journal_head multi-tenant checkpoint sharing, and
 * per-CPU /sys/kernel/meta_ext/stats telemetry counters.
 */
#include <linux/atomic.h>
#include <linux/bpf.h>
#include <linux/bpf_verifier.h>
#include <linux/btf.h>
#include <linux/hash.h>
#include <linux/hrtimer.h>
#include <linux/kobject.h>
#include <linux/lockdep.h>
#include <linux/meta_ext.h>
#include <linux/percpu.h>
#include <linux/preempt.h>
#include <linux/rcupdate.h>
#include <linux/sched/signal.h>
#include <linux/spinlock.h>
#include <linux/sysfs.h>

DEFINE_STATIC_KEY_FALSE(meta_ext_active_key);
EXPORT_SYMBOL_GPL(meta_ext_active_key);

static DEFINE_SPINLOCK(meta_ext_reg_lock);
static struct meta_qos_ops __rcu *meta_ext_active_ops;

/*
 * Lockless open-addressed u16 cgroup slot table (1..4095, 32 KiB static array).
 * Allows struct journal_head to keep sizeof(struct journal_head) == 128 B
 * using u16 b_meta_slots[4] (8 B) with zero slab bloat and O(1) lockless lookup
 * inside __jbd2_journal_remove_checkpoint() (under j_list_lock).
 */
static atomic64_t meta_ext_slot_cgids[META_EXT_MAX_SLOTS];

u16 meta_ext_slot_for_cgid(u64 cgid)
{
	u32 idx, probe;

	if (unlikely(!cgid))
		return 0;

	idx = hash_64(cgid, 12); /* 0..4095 */
	for (probe = 0; probe < 16; probe++) {
		u32 slot = (idx + probe) & (META_EXT_MAX_SLOTS - 1);
		s64 cur;

		if (unlikely(slot == 0))
			slot = 1;
		cur = atomic64_read(&meta_ext_slot_cgids[slot]);
		if (likely((u64)cur == cgid))
			return (u16)slot;
		if (cur == 0) {
			if (atomic64_cmpxchg(&meta_ext_slot_cgids[slot], 0,
					     (s64)cgid) == 0)
				return (u16)slot;
			if ((u64)atomic64_read(&meta_ext_slot_cgids[slot]) == cgid)
				return (u16)slot;
		}
	}
	return 0;
}
EXPORT_SYMBOL_GPL(meta_ext_slot_for_cgid);

u64 meta_ext_cgid_for_slot(u16 slot)
{
	if (unlikely(slot == 0 || slot >= META_EXT_MAX_SLOTS))
		return 0;
	return (u64)atomic64_read(&meta_ext_slot_cgids[slot]);
}
EXPORT_SYMBOL_GPL(meta_ext_cgid_for_slot);

struct meta_ext_pcpu_stats {
	u64 admit_calls;
	u64 tmpfs_bypassed;
	u64 delays_executed;
	u64 delay_ns_total;
	u64 io_uring_deferred;
	u64 io_uring_canceled;
	u64 ovl_copyup_admitted;
	u64 rpo_suppressed;
	u64 locality_steered;
	u64 kworker_reattributed;
	u64 ckpt_home_charged;
	u64 commits_settled;
	u64 btrfs_tree_log_settled;
	u64 ext4_rsv_work_charged;
	u64 policy_hotswaps;
	u64 lockdep_violations;
};

static DEFINE_PER_CPU(struct meta_ext_pcpu_stats, meta_ext_stats);

void __meta_ext_count_tmpfs_bypass(void)
{
	this_cpu_inc(meta_ext_stats.tmpfs_bypassed);
}
EXPORT_SYMBOL_GPL(__meta_ext_count_tmpfs_bypass);

void __meta_ext_count_locality(void)
{
	this_cpu_inc(meta_ext_stats.locality_steered);
}
EXPORT_SYMBOL_GPL(__meta_ext_count_locality);

void __meta_ext_count_rpo_suppress(void)
{
	this_cpu_inc(meta_ext_stats.rpo_suppressed);
}
EXPORT_SYMBOL_GPL(__meta_ext_count_rpo_suppress);

void __meta_ext_count_io_uring_defer(void)
{
	this_cpu_inc(meta_ext_stats.io_uring_deferred);
}
EXPORT_SYMBOL_GPL(__meta_ext_count_io_uring_defer);

void __meta_ext_count_io_uring_cancel(void)
{
	this_cpu_inc(meta_ext_stats.io_uring_canceled);
}
EXPORT_SYMBOL_GPL(__meta_ext_count_io_uring_cancel);

void __meta_ext_count_ovl_copyup(void)
{
	this_cpu_inc(meta_ext_stats.ovl_copyup_admitted);
}
EXPORT_SYMBOL_GPL(__meta_ext_count_ovl_copyup);

void __meta_ext_count_btrfs_tree_log(void)
{
	this_cpu_inc(meta_ext_stats.btrfs_tree_log_settled);
}
EXPORT_SYMBOL_GPL(__meta_ext_count_btrfs_tree_log);

void __meta_ext_count_ext4_rsv_work(void)
{
	this_cpu_inc(meta_ext_stats.ext4_rsv_work_charged);
}
EXPORT_SYMBOL_GPL(__meta_ext_count_ext4_rsv_work);

int __meta_ext_pre_admit_query(struct super_block *sb, u32 op_class, u32 flags,
			       u64 ino, u64 hint_bytes,
			       struct meta_admit_verdict *v_out)
{
	struct block_device *bdev;
	struct meta_qos_ops *ops;
	struct meta_admit_ctx ctx;
	u64 packed = 0;

	memset(v_out, 0, sizeof(*v_out));
	bdev = meta_ext_backing_bdev(sb);
	if (unlikely(!bdev)) {
		this_cpu_inc(meta_ext_stats.tmpfs_bypassed);
		return 0;
	}

	ctx.cgroup_id  = meta_ext_current_cgid();
	ctx.dev_id     = (u32)bdev->bd_dev;
	ctx.fs_magic   = (u32)sb->s_magic;
	ctx.op_class   = op_class;
	ctx.flags      = flags;
	ctx.ino        = ino;
	ctx.hint_bytes = hint_bytes;

	this_cpu_inc(meta_ext_stats.admit_calls);
	if (unlikely(flags & META_FL_OVL_COPYUP))
		this_cpu_inc(meta_ext_stats.ovl_copyup_admitted);

	rcu_read_lock();
	ops = rcu_dereference(meta_ext_active_ops);
	if (likely(ops && ops->admit))
		packed = ops->admit(&ctx);
	rcu_read_unlock();

	v_out->delay_ns      = packed & META_VERDICT_DELAY_MASK;
	v_out->locality_hint = (u32)((packed >> META_VERDICT_LOCALITY_SHIFT) & META_VERDICT_LOCALITY_MASK);
	v_out->rpo_suppress  = (packed & META_VERDICT_RPO_BIT) ? 1 : 0;

	if (unlikely(v_out->delay_ns > META_EXT_MAX_DELAY_NS))
		v_out->delay_ns = META_EXT_MAX_DELAY_NS;

	return 0;
}
EXPORT_SYMBOL_GPL(__meta_ext_pre_admit_query);

void __meta_ext_pre_admit_sleep(u64 delay_ns)
{
	ktime_t expires;

	if (unlikely(delay_ns == 0))
		return;
	if (unlikely(delay_ns > META_EXT_MAX_DELAY_NS))
		delay_ns = META_EXT_MAX_DELAY_NS;

	/* Unconditional atomic/RCU guard (active even when CONFIG_LOCKDEP=n!) */
	if (unlikely(in_atomic() || rcu_preempt_depth() > 0)) {
		this_cpu_inc(meta_ext_stats.lockdep_violations);
		WARN_ON_ONCE(1);
		return;
	}

	/* Zero-Lock Wait Invariant: must NEVER sleep while holding any VFS/FS/journal lock! */
#ifdef CONFIG_LOCKDEP
	if (unlikely(debug_locks && current->lockdep_depth > 0)) {
		this_cpu_inc(meta_ext_stats.lockdep_violations);
		WARN_ON_ONCE(1);
		return;
	}
#endif
	if (unlikely(fatal_signal_pending(current)))
		return;

	this_cpu_inc(meta_ext_stats.delays_executed);
	this_cpu_add(meta_ext_stats.delay_ns_total, delay_ns);

	expires = ktime_add_ns(ktime_get(), delay_ns);
	set_current_state(TASK_KILLABLE);
	schedule_hrtimeout_range(&expires, min_t(u64, delay_ns >> 4, 250000ULL),
				 HRTIMER_MODE_ABS);
}
EXPORT_SYMBOL_GPL(__meta_ext_pre_admit_sleep);

void __meta_ext_charge_dirty(u64 cgid, u32 dev_id, u64 tx_seq, u64 bytes, u32 flags)
{
	struct meta_qos_ops *ops;

	if (flags & META_FL_KWORKER_WBC)
		this_cpu_inc(meta_ext_stats.kworker_reattributed);
	if (flags & META_FL_HOME_WB)
		this_cpu_inc(meta_ext_stats.ckpt_home_charged);

	rcu_read_lock();
	ops = rcu_dereference(meta_ext_active_ops);
	if (likely(ops && ops->charge_dirty))
		ops->charge_dirty(cgid, dev_id, tx_seq, bytes, flags);
	rcu_read_unlock();
}
EXPORT_SYMBOL_GPL(__meta_ext_charge_dirty);

void __meta_ext_charge_commit(u32 dev_id, u64 tx_seq, u64 phys_bytes,
			      u32 flushes, u32 kind)
{
	struct meta_qos_ops *ops;

	this_cpu_inc(meta_ext_stats.commits_settled);

	rcu_read_lock();
	ops = rcu_dereference(meta_ext_active_ops);
	if (likely(ops && ops->charge_commit))
		ops->charge_commit(dev_id, tx_seq, phys_bytes, flushes, kind);
	rcu_read_unlock();
}
EXPORT_SYMBOL_GPL(__meta_ext_charge_commit);

/* ---- BPF_MAP_TYPE_STRUCT_OPS glue for struct meta_qos_ops ---- */

static u64 __meta_qos_stub_admit(const struct meta_admit_ctx *ctx)
{
	return 0;
}

static void __meta_qos_stub_charge_dirty(u64 cgid, u32 dev_id, u64 tx_seq,
					 u64 bytes, u32 flags)
{
}

static void __meta_qos_stub_charge_commit(u32 dev_id, u64 tx_seq,
					  u64 phys_bytes, u32 flushes, u32 kind)
{
}

static int __meta_qos_stub_init(void) { return 0; }
static void __meta_qos_stub_exit(void) {}

static struct meta_qos_ops __bpf_meta_qos_stubs = {
	.admit         = __meta_qos_stub_admit,
	.charge_dirty  = __meta_qos_stub_charge_dirty,
	.charge_commit = __meta_qos_stub_charge_commit,
	.init          = __meta_qos_stub_init,
	.exit          = __meta_qos_stub_exit,
};

static int meta_qos_bpf_init(struct btf *btf) { return 0; }

static int meta_qos_bpf_reg(void *kdata, struct bpf_link *link)
{
	struct meta_qos_ops *ops = kdata;
	int ret = 0;

	spin_lock(&meta_ext_reg_lock);
	if (rcu_dereference_protected(meta_ext_active_ops,
				      lockdep_is_held(&meta_ext_reg_lock))) {
		spin_unlock(&meta_ext_reg_lock);
		return -EBUSY;
	}
	if (ops->init) {
		ret = ops->init();
		if (ret) {
			spin_unlock(&meta_ext_reg_lock);
			return ret;
		}
	}
	rcu_assign_pointer(meta_ext_active_ops, ops);
	spin_unlock(&meta_ext_reg_lock);

	static_branch_enable(&meta_ext_active_key);
	pr_info("meta_ext: registered BPF policy '%s'\n", ops->name);
	return 0;
}

static int meta_qos_bpf_update(void *kdata, void *old_kdata, struct bpf_link *link)
{
	struct meta_qos_ops *new_ops = kdata;
	struct meta_qos_ops *old_ops = old_kdata;
	int ret = 0;

	spin_lock(&meta_ext_reg_lock);
	if (rcu_dereference_protected(meta_ext_active_ops,
				      lockdep_is_held(&meta_ext_reg_lock)) != old_ops) {
		spin_unlock(&meta_ext_reg_lock);
		return -EINVAL;
	}
	if (new_ops->init) {
		ret = new_ops->init();
		if (ret) {
			spin_unlock(&meta_ext_reg_lock);
			return ret;
		}
	}
	rcu_assign_pointer(meta_ext_active_ops, new_ops);
	spin_unlock(&meta_ext_reg_lock);

	synchronize_rcu();
	if (old_ops && old_ops->exit)
		old_ops->exit();
	this_cpu_inc(meta_ext_stats.policy_hotswaps);
	pr_info("meta_ext: atomically hot-swapped BPF policy '%s' -> '%s'\n",
		old_ops ? old_ops->name : "none", new_ops->name);
	return 0;
}

static void meta_qos_bpf_unreg(void *kdata, struct bpf_link *link)
{
	struct meta_qos_ops *ops = kdata;

	static_branch_disable(&meta_ext_active_key);
	spin_lock(&meta_ext_reg_lock);
	if (rcu_dereference_protected(meta_ext_active_ops,
				      lockdep_is_held(&meta_ext_reg_lock)) == ops)
		RCU_INIT_POINTER(meta_ext_active_ops, NULL);
	spin_unlock(&meta_ext_reg_lock);

	synchronize_rcu();
	if (ops->exit)
		ops->exit();
	pr_info("meta_ext: unregistered BPF policy '%s'\n", ops->name);
}

static int meta_qos_bpf_init_member(const struct btf_type *t,
				    const struct btf_member *member,
				    void *kdata, const void *udata)
{
	const struct meta_qos_ops *u_ops = udata;
	struct meta_qos_ops *k_ops = kdata;
	u32 moff = __btf_member_bit_offset(t, member) / 8;

	if (moff == offsetof(struct meta_qos_ops, name)) {
		if (bpf_obj_name_cpy(k_ops->name, u_ops->name,
				     sizeof(k_ops->name)) <= 0)
			return -EINVAL;
		return 1;
	}
	return 0;
}

static bool meta_qos_is_valid_access(int off, int size, enum bpf_access_type type,
				     const struct bpf_prog *prog,
				     struct bpf_insn_access_aux *info)
{
	return bpf_tracing_btf_ctx_access(off, size, type, prog, info);
}

static const struct bpf_func_proto *
meta_qos_get_func_proto(enum bpf_func_id func_id, const struct bpf_prog *prog)
{
	return bpf_base_func_proto(func_id, prog);
}

static const struct bpf_verifier_ops meta_qos_verifier_ops = {
	.get_func_proto  = meta_qos_get_func_proto,
	.is_valid_access = meta_qos_is_valid_access,
};

static struct bpf_struct_ops bpf_meta_qos_ops = {
	.name         = "meta_qos_ops",
	.init         = meta_qos_bpf_init,
	.reg          = meta_qos_bpf_reg,
	.update       = meta_qos_bpf_update,
	.unreg        = meta_qos_bpf_unreg,
	.cfi_stubs    = &__bpf_meta_qos_stubs,
	.verifier_ops = &meta_qos_verifier_ops,
	.init_member  = meta_qos_bpf_init_member,
	.owner        = THIS_MODULE,
};

/* ---- /sys/kernel/meta_ext/stats sysfs interface ---- */

static ssize_t stats_show(struct kobject *kobj, struct kobj_attribute *attr, char *buf)
{
	struct meta_ext_pcpu_stats tot = { 0 };
	struct meta_qos_ops *ops;
	char pol_name[META_EXT_NAME_LEN] = "none";
	int cpu;

	for_each_possible_cpu(cpu) {
		const struct meta_ext_pcpu_stats *s = per_cpu_ptr(&meta_ext_stats, cpu);

		tot.admit_calls            += READ_ONCE(s->admit_calls);
		tot.tmpfs_bypassed         += READ_ONCE(s->tmpfs_bypassed);
		tot.delays_executed        += READ_ONCE(s->delays_executed);
		tot.delay_ns_total         += READ_ONCE(s->delay_ns_total);
		tot.io_uring_deferred      += READ_ONCE(s->io_uring_deferred);
		tot.io_uring_canceled      += READ_ONCE(s->io_uring_canceled);
		tot.ovl_copyup_admitted    += READ_ONCE(s->ovl_copyup_admitted);
		tot.rpo_suppressed         += READ_ONCE(s->rpo_suppressed);
		tot.locality_steered       += READ_ONCE(s->locality_steered);
		tot.kworker_reattributed   += READ_ONCE(s->kworker_reattributed);
		tot.ckpt_home_charged      += READ_ONCE(s->ckpt_home_charged);
		tot.commits_settled        += READ_ONCE(s->commits_settled);
		tot.btrfs_tree_log_settled += READ_ONCE(s->btrfs_tree_log_settled);
		tot.ext4_rsv_work_charged  += READ_ONCE(s->ext4_rsv_work_charged);
		tot.policy_hotswaps        += READ_ONCE(s->policy_hotswaps);
		tot.lockdep_violations     += READ_ONCE(s->lockdep_violations);
	}

	rcu_read_lock();
	ops = rcu_dereference(meta_ext_active_ops);
	if (ops)
		strscpy(pol_name, ops->name, sizeof(pol_name));
	rcu_read_unlock();

	return sysfs_emit(buf,
		"policy=%s\nadmit_calls=%llu\ntmpfs_bypassed=%llu\n"
		"delays_executed=%llu\ndelay_ns_total=%llu\n"
		"io_uring_deferred=%llu\nio_uring_canceled=%llu\n"
		"ovl_copyup_admitted=%llu\nrpo_suppressed=%llu\n"
		"locality_steered=%llu\nkworker_reattributed=%llu\n"
		"ckpt_home_charged=%llu\ncommits_settled=%llu\n"
		"btrfs_tree_log_settled=%llu\next4_rsv_work_charged=%llu\n"
		"policy_hotswaps=%llu\nlockdep_violations=%llu\n",
		pol_name, tot.admit_calls, tot.tmpfs_bypassed,
		tot.delays_executed, tot.delay_ns_total,
		tot.io_uring_deferred, tot.io_uring_canceled,
		tot.ovl_copyup_admitted, tot.rpo_suppressed,
		tot.locality_steered, tot.kworker_reattributed,
		tot.ckpt_home_charged, tot.commits_settled,
		tot.btrfs_tree_log_settled, tot.ext4_rsv_work_charged,
		tot.policy_hotswaps, tot.lockdep_violations);
}

static struct kobj_attribute meta_ext_stats_attr = __ATTR_RO(stats);
static struct kobject *meta_ext_kobj;

static int __init meta_ext_subsys_init(void)
{
	int ret;

	ret = register_bpf_struct_ops(&bpf_meta_qos_ops, meta_qos_ops);
	if (ret) {
		pr_err("meta_ext: failed to register struct_ops (%d)\n", ret);
		return ret;
	}
	meta_ext_kobj = kobject_create_and_add("meta_ext", kernel_kobj);
	if (meta_ext_kobj) {
		if (sysfs_create_file(meta_ext_kobj, &meta_ext_stats_attr.attr))
			pr_warn("meta_ext: failed to create sysfs stats\n");
	}
	pr_info("meta_ext: initialized v2.1 (struct_ops + atomic hot-swap + u16 slots)\n");
	return 0;
}
late_initcall(meta_ext_subsys_init);
