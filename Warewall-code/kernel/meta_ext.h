/* SPDX-License-Identifier: GPL-2.0 */
/*
 * meta_ext v2.1: Extensible Cross-Context Storage Metadata Isolation & Pre-Lock Coalescing
 *
 * Breaks the Shared-Metadata Isolation Trilemma inside Linux 7.4 by decoupling:
 *   1) Pre-lock VFS / OverlayFS / io_uring / mmap admission (0 locks held,
 *      fast bypass for non-block mounts such as tmpfs/procfs/sockets).
 *   2) Cross-context causal metadata charging (meta_ext_charge_dirty / charge_commit)
 *      across ext4/jbd2 (incl. kworker delalloc, iomap writepages, rsv_work, &
 *      128 B compact multi-slot checkpoint home writes), XFS (CIL/AIL), F2FS (CP/GC),
 *      and Btrfs (delayed tree refs, tree-log, ordered_io, CoW commits).
 *   3) Programmable BPF_MAP_TYPE_STRUCT_OPS (struct meta_qos_ops) with atomic
 *      BPF_LINK_UPDATE hot-swap and compact u16 cgroup slots (1..4095).
 */
#ifndef _LINUX_META_EXT_H
#define _LINUX_META_EXT_H

#include <linux/types.h>
#include <linux/jump_label.h>
#include <linux/fs.h>
#include <linux/blkdev.h>
#include <linux/sched.h>
#include <linux/cgroup.h>

#define META_EXT_MAX_DELAY_NS  (200ULL * NSEC_PER_MSEC)
#define META_EXT_NAME_LEN      16
#define META_EXT_MAX_SLOTS     4096

enum meta_op_class {
	META_OP_SYNC_BARRIER = 0,  /* fsync, fdatasync, sync_file_range, msync(MS_SYNC) */
	META_OP_CREATE_UNLINK,     /* openat(O_CREAT|O_TRUNC), unlinkat, mkdirat, symlinkat */
	META_OP_RENAME_LINK,       /* renameat2, linkat */
	META_OP_ATTR_EXTENT,       /* truncate, ftruncate, fallocate, setxattr */
	META_OP_DIRECT_SYNC_IO,    /* O_DIRECT / O_SYNC / RWF_SYNC write / writev */
	META_OP_MMAP_MKWRITE,      /* MAP_SHARED clean-to-dirty fault */
};

enum meta_commit_kind {
	META_COMMIT_JOURNAL = 0,
	META_COMMIT_CHECKPOINT,
	META_COMMIT_HOME_WB,
};

#define META_FL_DATASYNC_CLEAN   (1U << 0)
#define META_FL_IO_URING         (1U << 1)
#define META_FL_KWORKER_WBC      (1U << 2)
#define META_FL_HOME_WB          (1U << 3)
#define META_FL_SMALL_HINT       (1U << 4)
#define META_FL_OVL_COPYUP       (1U << 5)
#define META_FL_FS_GC            (1U << 6)
#define META_FL_ORDERED_IO       (1U << 7)

struct meta_admit_ctx {
	u64 cgroup_id;
	u32 dev_id;
	u32 fs_magic;
	u32 op_class;
	u32 flags;
	u64 ino;
	u64 hint_bytes;
};

struct meta_admit_verdict {
	u64 delay_ns;       /* clamped to [0, META_EXT_MAX_DELAY_NS] by kernel */
	u32 locality_hint;  /* 0 = default allocator; >0 = rotating coalesce block-group pool */
	u32 rpo_suppress;   /* 1 = opt-in bounded-RPO osync (order-only, skip flush) */
};

/* Packed u64 return value from meta_qos_ops->admit(ctx) (verifier-clean read-only ctx!) */
#define META_VERDICT_DELAY_MASK      0xFFFFFFFFULL
#define META_VERDICT_LOCALITY_SHIFT  32
#define META_VERDICT_LOCALITY_MASK   0xFFULL
#define META_VERDICT_RPO_BIT         (1ULL << 40)

static inline u64 meta_pack_verdict(u32 delay_ns, u8 locality_hint, bool rpo_suppress)
{
	return ((u64)delay_ns) |
	       (((u64)locality_hint) << META_VERDICT_LOCALITY_SHIFT) |
	       (rpo_suppress ? META_VERDICT_RPO_BIT : 0ULL);
}

struct meta_qos_ops {
	u64  (*admit)(const struct meta_admit_ctx *ctx);
	void (*charge_dirty)(u64 cgroup_id, u32 dev_id, u64 tx_seq, u64 bytes, u32 flags);
	void (*charge_commit)(u32 dev_id, u64 tx_seq, u64 phys_bytes, u32 flushes, u32 kind);
	int  (*init)(void);
	void (*exit)(void);
	char name[META_EXT_NAME_LEN];
};

#ifdef CONFIG_BPF_SYSCALL
DECLARE_STATIC_KEY_FALSE(meta_ext_active_key);

int  __meta_ext_pre_admit_query(struct super_block *sb, u32 op_class, u32 flags,
				u64 ino, u64 hint_bytes, struct meta_admit_verdict *v_out);
void __meta_ext_pre_admit_sleep(u64 delay_ns);
void __meta_ext_charge_dirty(u64 cgid, u32 dev_id, u64 tx_seq, u64 bytes, u32 flags);
void __meta_ext_charge_commit(u32 dev_id, u64 tx_seq, u64 phys_bytes, u32 flushes, u32 kind);
u16  meta_ext_slot_for_cgid(u64 cgid);
u64  meta_ext_cgid_for_slot(u16 slot);
void __meta_ext_count_tmpfs_bypass(void);
void __meta_ext_count_locality(void);
void __meta_ext_count_rpo_suppress(void);
void __meta_ext_count_io_uring_defer(void);
void __meta_ext_count_io_uring_cancel(void);
void __meta_ext_count_ovl_copyup(void);
void __meta_ext_count_btrfs_tree_log(void);
void __meta_ext_count_ext4_rsv_work(void);

static inline bool meta_ext_enabled(void)
{
	return static_branch_unlikely(&meta_ext_active_key);
}

static inline struct block_device *meta_ext_backing_bdev(struct super_block *sb)
{
	if (unlikely(!sb))
		return NULL;
	if (likely(sb->s_bdev))
		return sb->s_bdev;
	if (sb->s_op && sb->s_op->meta_backing_bdev)
		return sb->s_op->meta_backing_bdev(sb);
	return NULL;
}

static inline u64 meta_ext_current_cgid(void)
{
	if (unlikely(current->meta_ext_wbc_cgid))
		return current->meta_ext_wbc_cgid;
#ifdef CONFIG_CGROUPS
	return cgroup_id(task_dfl_cgroup(current));
#else
	return 1;
#endif
}

static inline void meta_ext_admit_enter(void)
{
	current->meta_ext_admitted_depth++;
}

static inline void meta_ext_admit_exit(void)
{
	if (likely(current->meta_ext_admitted_depth > 0))
		current->meta_ext_admitted_depth--;
}

static inline void meta_ext_pre_admit_sb(struct super_block *sb, u32 op_class,
					 u32 flags, u64 ino, u64 hint_bytes,
					 struct meta_admit_verdict *v_out)
{
	struct meta_admit_verdict v = { 0 };
	struct block_device *bdev;

	if (!meta_ext_enabled() || unlikely(current->meta_ext_admitted_depth > 0)) {
		if (v_out)
			*v_out = v;
		return;
	}
	bdev = meta_ext_backing_bdev(sb);
	if (unlikely(!bdev)) {
		__meta_ext_count_tmpfs_bypass();
		if (v_out)
			*v_out = v;
		return;
	}
	__meta_ext_pre_admit_query(sb, op_class, flags, ino, hint_bytes, &v);
	if (v_out)
		*v_out = v;
	if (unlikely(v.delay_ns > 0))
		__meta_ext_pre_admit_sleep(v.delay_ns);
}

static inline void meta_ext_charge_dirty(u64 cgid, struct block_device *bdev,
					 u64 tx_seq, u64 bytes, u32 flags)
{
	if (!meta_ext_enabled() || unlikely(!bdev || !bytes))
		return;
	__meta_ext_charge_dirty(cgid, (u32)bdev->bd_dev, tx_seq, bytes, flags);
}

static inline void meta_ext_charge_commit(struct block_device *bdev, u64 tx_seq,
					  u64 phys_bytes, u32 flushes, u32 kind)
{
	if (!meta_ext_enabled() || unlikely(!bdev || !phys_bytes))
		return;
	__meta_ext_charge_commit((u32)bdev->bd_dev, tx_seq, phys_bytes, flushes, kind);
}
#else
static inline bool meta_ext_enabled(void) { return false; }
static inline struct block_device *meta_ext_backing_bdev(struct super_block *sb) { return NULL; }
static inline u64 meta_ext_current_cgid(void) { return 1; }
static inline u16 meta_ext_slot_for_cgid(u64 cgid) { return 0; }
static inline u64 meta_ext_cgid_for_slot(u16 slot) { return 0; }
static inline void meta_ext_admit_enter(void) {}
static inline void meta_ext_admit_exit(void) {}
static inline int __meta_ext_pre_admit_query(struct super_block *sb, u32 op_class, u32 flags,
					     u64 ino, u64 hint_bytes, struct meta_admit_verdict *v_out)
{
	if (v_out)
		memset(v_out, 0, sizeof(*v_out));
	return 0;
}
static inline void __meta_ext_pre_admit_sleep(u64 delay_ns) {}
static inline void meta_ext_pre_admit_sb(struct super_block *sb, u32 op_class,
					 u32 flags, u64 ino, u64 hint_bytes,
					 struct meta_admit_verdict *v_out)
{
	if (v_out)
		memset(v_out, 0, sizeof(*v_out));
}
static inline void meta_ext_charge_dirty(u64 cgid, struct block_device *bdev,
					 u64 tx_seq, u64 bytes, u32 flags) {}
static inline void meta_ext_charge_commit(struct block_device *bdev, u64 tx_seq,
					  u64 phys_bytes, u32 flushes, u32 kind) {}
static inline void __meta_ext_count_locality(void) {}
static inline void __meta_ext_count_rpo_suppress(void) {}
static inline void __meta_ext_count_io_uring_defer(void) {}
static inline void __meta_ext_count_io_uring_cancel(void) {}
static inline void __meta_ext_count_ovl_copyup(void) {}
static inline void __meta_ext_count_btrfs_tree_log(void) {}
static inline void __meta_ext_count_ext4_rsv_work(void) {}
#endif

#endif /* _LINUX_META_EXT_H */
