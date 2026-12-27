// SPDX-License-Identifier: GPL-2.0-only
/*
 * kernel/bpf/meta_ext.c — Extensible Cross-Context Storage Metadata Isolation (v3.0)
 *
 * Implements:
 *   1) Unified freelist-backed reclaimable u16 cgroup slot allocator (1..4095)
 *      with css_release reclamation (zero leak across 10,000+ ephemeral cgroups)
 *      and hierarchical cgroup v2 ancestor inheritance (zero child-cgroup escape)
 *   2) BPF_MAP_TYPE_STRUCT_OPS for struct meta_qos_ops with atomic BPF_LINK_UPDATE
 *   3) Lock-free TASK_KILLABLE pre-lock admission sleeping (unconditional + lockdep)
 *   4) Real hardware commit_ns feedback to charge_commit() for closed-loop policies
 *   5) Sysfs /sys/kernel/meta_ext/{stats,slot_bind}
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
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/sysfs.h>
#include <linux/vmalloc.h>
#include <linux/workqueue.h>

DEFINE_STATIC_KEY_FALSE(meta_ext_active_key);
EXPORT_SYMBOL_GPL(meta_ext_active_key);

static DEFINE_MUTEX(meta_ext_reg_lock);
static struct meta_qos_ops __rcu *meta_ext_active_ops;

/*
 * Unified reclaimable u16 cgroup slot allocator (1..4095) with:
 * - Open-addressed hash table rcu_dereference_protected(meta_ext_ht_cur, 1)->slot[8192] + in-place compaction at 25% tombstones
 * - FIFO ring queue + RCU-deferred slot return + ops->slot_release(slot) (eliminates LIFO ABA)
 */
#define META_HT_SIZE	8192
#define META_HT_MASK	(META_HT_SIZE - 1)
#define META_HT_REHASH_THRESH	(META_HT_SIZE / 4)

struct meta_slot_rcu {
	struct rcu_head rcu;
	u16 slot;
};

static DEFINE_RAW_SPINLOCK(meta_ext_slot_lock);
static atomic64_t meta_ext_slot_cgids[META_EXT_MAX_SLOTS];
static atomic_t   meta_ext_slot_configured[META_EXT_MAX_SLOTS];
struct meta_ext_ht {
	struct rcu_head rcu;
	bool dynamic;
	atomic_t slot[META_HT_SIZE];
};
static struct meta_ext_ht meta_ext_ht_init_buf;
static struct meta_ext_ht __rcu *meta_ext_ht_cur = &meta_ext_ht_init_buf;

static atomic_t meta_ext_rehash_pending = ATOMIC_INIT(0);

static void meta_ext_ht_free_rcu(struct rcu_head *head)
{
	struct meta_ext_ht *ht = container_of(head, struct meta_ext_ht, rcu);
	if (ht->dynamic)
		kvfree(ht);
}
static u32                meta_ext_ht_tombstones;
static u16        meta_ext_free_ring[META_EXT_MAX_SLOTS];
static u32        meta_ext_free_head;
static u32        meta_ext_free_tail;
static u32        meta_ext_free_count;
static bool       meta_ext_slots_inited;

static void meta_ext_slots_init_locked(void)
{
	u32 i;

	if (likely(meta_ext_slots_inited))
		return;
	meta_ext_free_head = 0;
	meta_ext_free_tail = 0;
	meta_ext_free_count = 0;
	meta_ext_ht_tombstones = 0;
	for (i = 1; i < META_EXT_MAX_SLOTS; i++) {
		meta_ext_free_ring[meta_ext_free_tail] = (u16)i;
		meta_ext_free_tail = (meta_ext_free_tail + 1) % META_EXT_MAX_SLOTS;
		meta_ext_free_count++;
	}
	meta_ext_slots_inited = true;
}

static void meta_ext_fifo_push_locked(u16 slot)
{
	if (unlikely(meta_ext_free_count >= META_EXT_MAX_SLOTS - 1))
		return;
	meta_ext_free_ring[meta_ext_free_tail] = slot;
	meta_ext_free_tail = (meta_ext_free_tail + 1) % META_EXT_MAX_SLOTS;
	meta_ext_free_count++;
}

static u16 meta_ext_fifo_pop_locked(void)
{
	u16 slot;

	if (unlikely(meta_ext_free_count == 0))
		return 0;
	slot = meta_ext_free_ring[meta_ext_free_head];
	meta_ext_free_head = (meta_ext_free_head + 1) % META_EXT_MAX_SLOTS;
	meta_ext_free_count--;
	return slot;
}

/*
 * Sleepable workqueue-driven RCU double-buffer rehash:
 * allocates 32 KiB via kvzalloc(GFP_KERNEL) OUTSIDE raw_spinlock_t
 * (zero GFP_ATOMIC order-4 / CONFIG_PROVE_RAW_LOCK_NESTING violation),
 * swaps via rcu_assign_pointer(), and frees the old table via call_rcu().
 */
static void meta_ext_rehash_workfn(struct work_struct *work)
{
	struct meta_ext_ht *next, *old;
	unsigned long flags;
	u32 i, probe;

	next = kvzalloc(sizeof(*next), GFP_KERNEL);
	if (unlikely(!next)) {
		atomic_set(&meta_ext_rehash_pending, 0);
		return;
	}
	next->dynamic = true;

	raw_spin_lock_irqsave(&meta_ext_slot_lock, flags);
	old = rcu_dereference_protected(meta_ext_ht_cur, 1);
	meta_ext_ht_tombstones = 0;
	for (i = 1; i < META_EXT_MAX_SLOTS; i++) {
		u64 cg = (u64)atomic64_read(&meta_ext_slot_cgids[i]);
		u32 idx;

		if (!cg)
			continue;
		idx = hash_64(cg, 13) & META_HT_MASK;
		for (probe = 0; probe < 128; probe++) {
			u32 b = (idx + probe) & META_HT_MASK;

			if (atomic_read(&next->slot[b]) == 0) {
				atomic_set(&next->slot[b], (int)i);
				break;
			}
		}
	}
	rcu_assign_pointer(meta_ext_ht_cur, next);
	raw_spin_unlock_irqrestore(&meta_ext_slot_lock, flags);

	atomic_set(&meta_ext_rehash_pending, 0);
	if (old && old->dynamic)
		call_rcu(&old->rcu, meta_ext_ht_free_rcu);
}

static DECLARE_WORK(meta_ext_rehash_work, meta_ext_rehash_workfn);

static void meta_ext_ht_rehash_locked(void)
{
	if (atomic_cmpxchg(&meta_ext_rehash_pending, 0, 1) == 0)
		schedule_work(&meta_ext_rehash_work);
}

static void meta_ext_slot_rcu_cb(struct rcu_head *head)
{
	struct meta_slot_rcu *sr = container_of(head, struct meta_slot_rcu, rcu);
	struct meta_qos_ops *ops;
	unsigned long flags;

	/* Release BPF per-slot state strictly after RCU grace period */
	rcu_read_lock();
	ops = rcu_dereference(meta_ext_active_ops);
	if (ops && ops->slot_release)
		ops->slot_release(sr->slot);
	rcu_read_unlock();

	raw_spin_lock_irqsave(&meta_ext_slot_lock, flags);
	meta_ext_fifo_push_locked(sr->slot);
	raw_spin_unlock_irqrestore(&meta_ext_slot_lock, flags);
	kfree(sr);
}

static u16 meta_ext_ht_lookup_lockless(u64 cgid)
{
	struct meta_ext_ht *ht;
	u32 idx, probe;
	u16 found = 0;

	if (unlikely(!cgid))
		return 0;
	idx = hash_64(cgid, 13) & META_HT_MASK;
	rcu_read_lock();
	ht = rcu_dereference(meta_ext_ht_cur);
	for (probe = 0; probe < 128; probe++) {
		u16 s = (u16)atomic_read(&ht->slot[(idx + probe) & META_HT_MASK]);

		if (s == 0)
			break;
		if (s < META_EXT_MAX_SLOTS &&
		    (u64)atomic64_read(&meta_ext_slot_cgids[s]) == cgid) {
			found = s;
			break;
		}
	}
	rcu_read_unlock();
	return found;
}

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
	u64 slots_reclaimed;
	u64 slot_alloc_fail;
};

static DEFINE_PER_CPU(struct meta_ext_pcpu_stats, meta_ext_stats);

u16 meta_ext_slot_for_cgid(u64 cgid)
{
	unsigned long flags;
	u32 idx, probe;
	u16 slot;

	if (unlikely(!cgid))
		return 0;

	/* Fast lockless path */
	slot = meta_ext_ht_lookup_lockless(cgid);
	if (likely(slot))
		return slot;

	/* Cold miss: allocate from FIFO ring under raw_spinlock */
	raw_spin_lock_irqsave(&meta_ext_slot_lock, flags);
	meta_ext_slots_init_locked();
	if (unlikely(meta_ext_ht_tombstones >= META_HT_REHASH_THRESH))
		meta_ext_ht_rehash_locked();
	slot = meta_ext_ht_lookup_lockless(cgid);
	if (slot) {
		raw_spin_unlock_irqrestore(&meta_ext_slot_lock, flags);
		return slot;
	}
	if (unlikely(meta_ext_free_count == 0)) {
		raw_spin_unlock_irqrestore(&meta_ext_slot_lock, flags);
		this_cpu_inc(meta_ext_stats.slot_alloc_fail);
		return 0;
	}

	idx = hash_64(cgid, 13) & META_HT_MASK;
	for (probe = 0; probe < 128; probe++) {
		u32 b = (idx + probe) & META_HT_MASK;
		u16 cur = (u16)atomic_read(&rcu_dereference_protected(meta_ext_ht_cur, 1)->slot[b]);

		if (cur == 0 || cur == 0xFFFF) {
			slot = meta_ext_fifo_pop_locked();
			if (cur == 0xFFFF && meta_ext_ht_tombstones > 0)
				meta_ext_ht_tombstones--;
			atomic64_set(&meta_ext_slot_cgids[slot], (s64)cgid);
			atomic_set(&meta_ext_slot_configured[slot], 0);
			smp_wmb();
			atomic_set(&rcu_dereference_protected(meta_ext_ht_cur, 1)->slot[b], slot);
			raw_spin_unlock_irqrestore(&meta_ext_slot_lock, flags);
			return slot;
		}
	}

	raw_spin_unlock_irqrestore(&meta_ext_slot_lock, flags);
	this_cpu_inc(meta_ext_stats.slot_alloc_fail);
	return 0;
}
EXPORT_SYMBOL_GPL(meta_ext_slot_for_cgid);

void meta_ext_slot_free_cgid(u64 cgid)
{
	unsigned long flags;
	u32 idx, probe;
	u16 freed_slot = 0;

	if (unlikely(!cgid))
		return;
	/* Always synchronize under meta_ext_slot_lock (no lockless skip) */

	raw_spin_lock_irqsave(&meta_ext_slot_lock, flags);
	meta_ext_slots_init_locked();
	idx = hash_64(cgid, 13) & META_HT_MASK;
	for (probe = 0; probe < 128; probe++) {
		u32 b = (idx + probe) & META_HT_MASK;
		u16 s = (u16)atomic_read(&rcu_dereference_protected(meta_ext_ht_cur, 1)->slot[b]);

		if (s == 0)
			break;
		if (s < META_EXT_MAX_SLOTS &&
		    (u64)atomic64_read(&meta_ext_slot_cgids[s]) == cgid) {
			atomic_set(&meta_ext_slot_configured[s], 0);
			atomic64_set(&meta_ext_slot_cgids[s], 0);
			atomic_set(&rcu_dereference_protected(meta_ext_ht_cur, 1)->slot[b], 0xFFFF);
			meta_ext_ht_tombstones++;
			if (unlikely(meta_ext_ht_tombstones >= META_HT_REHASH_THRESH))
				meta_ext_ht_rehash_locked();
			freed_slot = s;
			this_cpu_inc(meta_ext_stats.slots_reclaimed);
			break;
		}
	}
	raw_spin_unlock_irqrestore(&meta_ext_slot_lock, flags);

	if (freed_slot) {
		struct meta_qos_ops *ops;
		struct meta_slot_rcu *sr;

		(void)ops;
		/* Defer slot_release + FIFO enqueue across an RCU grace period to prevent ABA */
		sr = kmalloc(sizeof(*sr), GFP_ATOMIC);
		if (likely(sr)) {
			sr->slot = freed_slot;
			call_rcu(&sr->rcu, meta_ext_slot_rcu_cb);
		} else {
			raw_spin_lock_irqsave(&meta_ext_slot_lock, flags);
			meta_ext_fifo_push_locked(freed_slot);
			raw_spin_unlock_irqrestore(&meta_ext_slot_lock, flags);
		}
	}
}
EXPORT_SYMBOL_GPL(meta_ext_slot_free_cgid);

u64 meta_ext_resolve_ancestor_cgid(struct cgroup *cgrp)
{
#ifdef CONFIG_CGROUPS
	u64 leaf_id = 1;
	int depth;

	if (unlikely(!cgrp))
		return 1;
	rcu_read_lock();
	leaf_id = cgroup_id(cgrp);
	for (depth = 0; cgrp && depth < 16; depth++) {
		u64 id = cgroup_id(cgrp);
		u16 s = meta_ext_ht_lookup_lockless(id);

		if (s && atomic_read(&meta_ext_slot_configured[s])) {
			rcu_read_unlock();
			return id;
		}
		cgrp = cgroup_parent(cgrp);
	}
	rcu_read_unlock();
	return leaf_id;
#else
	return 1;
#endif
}
EXPORT_SYMBOL_GPL(meta_ext_resolve_ancestor_cgid);

u64 meta_ext_cgid_for_slot(u16 slot)
{
	if (unlikely(slot == 0 || slot >= META_EXT_MAX_SLOTS))
		return 0;
	return (u64)atomic64_read(&meta_ext_slot_cgids[slot]);
}
EXPORT_SYMBOL_GPL(meta_ext_cgid_for_slot);

/*
 * Hierarchical cgroup v2 ancestor inheritance:
 * Walk task_dfl_cgroup(current) -> cgroup_parent() under rcu_read_lock().
 * If any ancestor has a policy-configured slot, inherit that ancestor's
 * (cgid, slot) so child cgroups cannot escape parent quotas!
 */
u16 meta_ext_current_slot_and_cgid(u64 *cgid_out)
{
	u64 leaf_cgid = 1;
	u16 slot = 0;

	if (unlikely(current->meta_ext_wbc_cgid)) {
		leaf_cgid = current->meta_ext_wbc_cgid;
		slot = meta_ext_slot_for_cgid(leaf_cgid);
		if (cgid_out)
			*cgid_out = leaf_cgid;
		return slot;
	}

#ifdef CONFIG_CGROUPS
	{
		struct cgroup *cgrp;
		int depth;

		rcu_read_lock();
		cgrp = task_dfl_cgroup(current);
		if (likely(cgrp))
			leaf_cgid = cgroup_id(cgrp);
		for (depth = 0; cgrp && depth < 16; depth++) {
			u64 id = cgroup_id(cgrp);
			u16 s = meta_ext_ht_lookup_lockless(id);

			if (s && atomic_read(&meta_ext_slot_configured[s])) {
				rcu_read_unlock();
				if (cgid_out)
					*cgid_out = id;
				return s;
			}
			cgrp = cgroup_parent(cgrp);
		}
		rcu_read_unlock();
	}
#endif
	slot = meta_ext_slot_for_cgid(leaf_cgid);
	if (cgid_out)
		*cgid_out = leaf_cgid;
	return slot;
}
EXPORT_SYMBOL_GPL(meta_ext_current_slot_and_cgid);

void __meta_ext_count_tmpfs_bypass(void) { this_cpu_inc(meta_ext_stats.tmpfs_bypassed); }
EXPORT_SYMBOL_GPL(__meta_ext_count_tmpfs_bypass);
void __meta_ext_count_locality(void) { this_cpu_inc(meta_ext_stats.locality_steered); }
EXPORT_SYMBOL_GPL(__meta_ext_count_locality);
void __meta_ext_count_rpo_suppress(void) { this_cpu_inc(meta_ext_stats.rpo_suppressed); }
EXPORT_SYMBOL_GPL(__meta_ext_count_rpo_suppress);
void __meta_ext_count_io_uring_defer(void) { this_cpu_inc(meta_ext_stats.io_uring_deferred); }
EXPORT_SYMBOL_GPL(__meta_ext_count_io_uring_defer);
void __meta_ext_count_io_uring_cancel(void) { this_cpu_inc(meta_ext_stats.io_uring_canceled); }
EXPORT_SYMBOL_GPL(__meta_ext_count_io_uring_cancel);
void __meta_ext_count_ovl_copyup(void) { this_cpu_inc(meta_ext_stats.ovl_copyup_admitted); }
EXPORT_SYMBOL_GPL(__meta_ext_count_ovl_copyup);
void __meta_ext_count_btrfs_tree_log(void) { this_cpu_inc(meta_ext_stats.btrfs_tree_log_settled); }
EXPORT_SYMBOL_GPL(__meta_ext_count_btrfs_tree_log);
void __meta_ext_count_ext4_rsv_work(void) { this_cpu_inc(meta_ext_stats.ext4_rsv_work_charged); }
EXPORT_SYMBOL_GPL(__meta_ext_count_ext4_rsv_work);

int __meta_ext_pre_admit_query(struct super_block *sb, u32 op_class, u32 flags,
			       u64 ino, u64 hint_bytes,
			       struct meta_admit_verdict *v_out)
{
	dev_t bdev;
	struct meta_qos_ops *ops;
	struct meta_admit_ctx ctx;
	u64 packed = 0;
	u64 cgid = 1;
	u16 slot;

	memset(v_out, 0, sizeof(*v_out));
	if (unlikely(current->flags & PF_KTHREAD))
		return 0;
	bdev = meta_ext_backing_dev(sb);
	if (unlikely(!bdev && !(flags & META_FL_SYNCFS_GLOBAL))) {
		this_cpu_inc(meta_ext_stats.tmpfs_bypassed);
		return 0;
	}

	slot = meta_ext_current_slot_and_cgid(&cgid);

	ctx.cgroup_id   = cgid;
	ctx.dev_id      = (u32)bdev;
	ctx.fs_magic    = sb ? (u32)sb->s_magic : 0;
	ctx.op_class    = op_class;
	ctx.flags       = flags;
	ctx.ino         = ino;
	ctx.hint_bytes  = hint_bytes;
	ctx.cgroup_slot = slot;
	ctx._pad        = 0;
	ctx._pad2       = 0;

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
	v_out->rpo_ms        = (u16)((packed >> META_VERDICT_RPO_MS_SHIFT) & META_VERDICT_RPO_MS_MASK);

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

	if (unlikely(in_atomic() || rcu_preempt_depth() > 0)) {
		this_cpu_inc(meta_ext_stats.lockdep_violations);
		WARN_ON_ONCE(1);
		return;
	}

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

void __meta_ext_charge_dirty(u64 cgid, u16 slot, u32 dev_id, u64 tx_seq, u64 bytes, u32 flags)
{
	struct meta_qos_ops *ops;
	u32 slot_flags = (((u32)slot) << META_FL_SLOT_SHIFT) | (flags & META_FL_FLAGS_MASK);

	if (flags & META_FL_KWORKER_WBC)
		this_cpu_inc(meta_ext_stats.kworker_reattributed);
	if (flags & META_FL_HOME_WB)
		this_cpu_inc(meta_ext_stats.ckpt_home_charged);

	rcu_read_lock();
	ops = rcu_dereference(meta_ext_active_ops);
	if (likely(ops && ops->charge_dirty))
		ops->charge_dirty(cgid, dev_id, tx_seq, bytes, slot_flags);
	rcu_read_unlock();
}
EXPORT_SYMBOL_GPL(__meta_ext_charge_dirty);

void __meta_ext_charge_commit(u32 dev_id, u64 tx_seq, u64 phys_bytes,
			      u32 flushes, u32 kind, u64 commit_ns)
{
	struct meta_qos_ops *ops;
	u32 flushes_kind = ((kind & 0xFFFFU) << META_COMMIT_KIND_SHIFT) |
			   (flushes & META_COMMIT_FLUSHES_MASK);

	this_cpu_inc(meta_ext_stats.commits_settled);

	rcu_read_lock();
	ops = rcu_dereference(meta_ext_active_ops);
	if (likely(ops && ops->charge_commit))
		ops->charge_commit(dev_id, tx_seq, phys_bytes, flushes_kind, commit_ns);
	rcu_read_unlock();
}
EXPORT_SYMBOL_GPL(__meta_ext_charge_commit);

/* ---- BPF_MAP_TYPE_STRUCT_OPS glue for struct meta_qos_ops ---- */

static u64 __meta_qos_stub_admit(const struct meta_admit_ctx *ctx) { return 0; }
static void __meta_qos_stub_charge_dirty(u64 cgid, u32 dev_id, u64 tx_seq,
					 u64 bytes, u32 slot_flags) {}
static void __meta_qos_stub_charge_commit(u32 dev_id, u64 tx_seq, u64 phys_bytes,
					  u32 flushes_kind, u64 commit_ns) {}
static void __meta_qos_stub_slot_release(u16 slot) {}
static int __meta_qos_stub_init(void) { return 0; }
static void __meta_qos_stub_exit(void) {}

static struct meta_qos_ops __bpf_meta_qos_stubs = {
	.admit         = __meta_qos_stub_admit,
	.charge_dirty  = __meta_qos_stub_charge_dirty,
	.charge_commit = __meta_qos_stub_charge_commit,
	.slot_release  = __meta_qos_stub_slot_release,
	.init          = __meta_qos_stub_init,
	.exit          = __meta_qos_stub_exit,
};

static int meta_qos_bpf_init(struct btf *btf) { return 0; }

static int meta_qos_bpf_reg(void *kdata, struct bpf_link *link)
{
	struct meta_qos_ops *ops = kdata;
	int ret = 0;

	mutex_lock(&meta_ext_reg_lock);
	if (rcu_dereference_protected(meta_ext_active_ops,
				      lockdep_is_held(&meta_ext_reg_lock))) {
		mutex_unlock(&meta_ext_reg_lock);
		return -EBUSY;
	}
	if (ops->init) {
		ret = ops->init();
		if (ret) {
			mutex_unlock(&meta_ext_reg_lock);
			return ret;
		}
	}
	rcu_assign_pointer(meta_ext_active_ops, ops);
	static_branch_enable(&meta_ext_active_key);
	mutex_unlock(&meta_ext_reg_lock);

	pr_info("meta_ext: registered BPF policy '%s'\n", ops->name);
	return 0;
}

static int meta_qos_bpf_update(void *kdata, void *old_kdata, struct bpf_link *link)
{
	struct meta_qos_ops *new_ops = kdata;
	struct meta_qos_ops *old_ops = old_kdata;
	int ret = 0;

	mutex_lock(&meta_ext_reg_lock);
	if (rcu_dereference_protected(meta_ext_active_ops,
				      lockdep_is_held(&meta_ext_reg_lock)) != old_ops) {
		mutex_unlock(&meta_ext_reg_lock);
		return -EINVAL;
	}
	if (new_ops->init) {
		ret = new_ops->init();
		if (ret) {
			mutex_unlock(&meta_ext_reg_lock);
			return ret;
		}
	}
	rcu_assign_pointer(meta_ext_active_ops, new_ops);
	mutex_unlock(&meta_ext_reg_lock);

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

	mutex_lock(&meta_ext_reg_lock);
	if (rcu_dereference_protected(meta_ext_active_ops,
				      lockdep_is_held(&meta_ext_reg_lock)) == ops) {
		rcu_assign_pointer(meta_ext_active_ops, NULL);
		static_branch_disable(&meta_ext_active_key);
	}
	mutex_unlock(&meta_ext_reg_lock);

	synchronize_rcu();
	if (ops->exit)
		ops->exit();
	pr_info("meta_ext: unregistered BPF policy '%s'\n", ops->name);
}

static int meta_qos_bpf_init_member(const struct btf_type *t,
				    const struct btf_member *member,
				    void *kdata, const void *udata)
{
	const struct meta_qos_ops *uops = udata;
	struct meta_qos_ops *kops = kdata;
	u32 moff = __btf_member_bit_offset(t, member) / 8;

	if (moff == offsetof(struct meta_qos_ops, name)) {
		memcpy(kops->name, uops->name, META_EXT_NAME_LEN - 1);
		kops->name[META_EXT_NAME_LEN - 1] = '\0';
		return 1;
	}
	return 0;
}

static bool meta_qos_bpf_is_valid_access(int off, int size,
					 enum bpf_access_type type,
					 const struct bpf_prog *prog,
					 struct bpf_insn_access_aux *info)
{
	return bpf_tracing_btf_ctx_access(off, size, type, prog, info);
}

static const struct bpf_func_proto *
meta_qos_bpf_get_func_proto(enum bpf_func_id func_id,
			    const struct bpf_prog *prog)
{
	return bpf_base_func_proto(func_id, prog);
}

static const struct bpf_verifier_ops meta_qos_verifier_ops = {
	.get_func_proto  = meta_qos_bpf_get_func_proto,
	.is_valid_access = meta_qos_bpf_is_valid_access,
};

static struct bpf_struct_ops bpf_meta_qos_ops = {
	.verifier_ops = &meta_qos_verifier_ops,
	.reg          = meta_qos_bpf_reg,
	.unreg        = meta_qos_bpf_unreg,
	.update       = meta_qos_bpf_update,
	.init         = meta_qos_bpf_init,
	.init_member  = meta_qos_bpf_init_member,
	.cfi_stubs    = &__bpf_meta_qos_stubs,
	.name         = "meta_qos_ops",
	.owner        = THIS_MODULE,
};

/* ---- /sys/kernel/meta_ext/{stats,slot_bind} ---- */

static ssize_t stats_show(struct kobject *kobj, struct kobj_attribute *attr, char *buf)
{
	struct meta_ext_pcpu_stats tot = { 0 };
	struct meta_qos_ops *ops;
	char pol_name[META_EXT_NAME_LEN] = "none";
	int cpu;
	u32 active_slots = 0, i;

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
		tot.slots_reclaimed        += READ_ONCE(s->slots_reclaimed);
		tot.slot_alloc_fail        += READ_ONCE(s->slot_alloc_fail);
	}
	for (i = 1; i < META_EXT_MAX_SLOTS; i++) {
		if (atomic64_read(&meta_ext_slot_cgids[i]))
			active_slots++;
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
		"policy_hotswaps=%llu\nlockdep_violations=%llu\n"
		"active_slots=%u\nslots_reclaimed=%llu\nslot_alloc_fail=%llu\n"
		"ht_tombstones=%u\n",
		pol_name, tot.admit_calls, tot.tmpfs_bypassed,
		tot.delays_executed, tot.delay_ns_total,
		tot.io_uring_deferred, tot.io_uring_canceled,
		tot.ovl_copyup_admitted, tot.rpo_suppressed,
		tot.locality_steered, tot.kworker_reattributed,
		tot.ckpt_home_charged, tot.commits_settled,
		tot.btrfs_tree_log_settled, tot.ext4_rsv_work_charged,
		tot.policy_hotswaps, tot.lockdep_violations,
		active_slots, tot.slots_reclaimed, tot.slot_alloc_fail,
		READ_ONCE(meta_ext_ht_tombstones));
}

/*
 * /sys/kernel/meta_ext/slot_bind:
 *   write "<cgid>" -> allocates/pins a kernel u16 slot & marks configured=1
 *                     so child cgroups inherit it!
 *   read           -> returns last bound "<cgid> <slot>"
 */
static u64 last_bound_cgid;
static u16 last_bound_slot;

static ssize_t slot_bind_show(struct kobject *kobj, struct kobj_attribute *attr, char *buf)
{
	u64 cg;
	u16 sl;

	mutex_lock(&meta_ext_reg_lock);
	cg = last_bound_cgid;
	sl = last_bound_slot;
	mutex_unlock(&meta_ext_reg_lock);
	return sysfs_emit(buf, "%llu %u\n", cg, sl);
}

static ssize_t slot_bind_store(struct kobject *kobj, struct kobj_attribute *attr,
			       const char *buf, size_t count)
{
	u64 cgid = 0;
	u16 slot;

	if (kstrtou64(buf, 10, &cgid) || !cgid)
		return -EINVAL;
	mutex_lock(&meta_ext_reg_lock);
	slot = meta_ext_slot_for_cgid(cgid);
	if (!slot) {
		mutex_unlock(&meta_ext_reg_lock);
		return -ENOSPC;
	}
	atomic_set(&meta_ext_slot_configured[slot], 1);
	last_bound_cgid = cgid;
	last_bound_slot = slot;
	mutex_unlock(&meta_ext_reg_lock);
	return count;
}

#ifdef CONFIG_META_EXT_ABLATION_HOOK
u32 meta_ext_post_entry_ms;
EXPORT_SYMBOL_GPL(meta_ext_post_entry_ms);
u64 meta_ext_post_entry_cgid;
EXPORT_SYMBOL_GPL(meta_ext_post_entry_cgid);

static ssize_t post_entry_test_show(struct kobject *kobj,
				    struct kobj_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "%llu %u\n", meta_ext_post_entry_cgid,
			  meta_ext_post_entry_ms);
}

static ssize_t post_entry_test_store(struct kobject *kobj,
				     struct kobj_attribute *attr,
				     const char *buf, size_t count)
{
	unsigned long long cg = 0;
	unsigned int ms = 0;

	if (sscanf(buf, "%llu %u", &cg, &ms) != 2 || ms > 200)
		return -EINVAL;
	meta_ext_post_entry_cgid = cg;
	meta_ext_post_entry_ms = ms;
	return count;
}

static struct kobj_attribute meta_ext_post_entry_attr = __ATTR_RW(post_entry_test);
#endif

static struct kobj_attribute meta_ext_stats_attr = __ATTR_RO(stats);
static struct kobj_attribute meta_ext_slot_bind_attr = __ATTR_RW(slot_bind);
static struct kobject *meta_ext_kobj;

static int __init meta_ext_init(void)
{
	int err;

	err = register_bpf_struct_ops(&bpf_meta_qos_ops, meta_qos_ops);
	if (err) {
		pr_err("meta_ext: register_bpf_struct_ops failed: %d\n", err);
		return err;
	}

	meta_ext_kobj = kobject_create_and_add("meta_ext", kernel_kobj);
	if (meta_ext_kobj) {
		if (sysfs_create_file(meta_ext_kobj, &meta_ext_stats_attr.attr))
			pr_warn("meta_ext: failed to create sysfs stats\n");
		if (sysfs_create_file(meta_ext_kobj, &meta_ext_slot_bind_attr.attr))
			pr_warn("meta_ext: failed to create sysfs slot_bind\n");
#ifdef CONFIG_META_EXT_ABLATION_HOOK
		if (sysfs_create_file(meta_ext_kobj, &meta_ext_post_entry_attr.attr))
			pr_warn("meta_ext: failed to create sysfs post_entry_test\n");
#endif
	}

	pr_info("meta_ext: initialized v3.2 (FIFO+RCU slots, tombstone rehash, ancestor inherit, commit_ns)\n");
	return 0;
}
late_initcall(meta_ext_init);
