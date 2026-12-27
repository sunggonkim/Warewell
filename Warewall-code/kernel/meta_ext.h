/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * include/linux/meta_ext.h — Extensible Cross-Context Storage Metadata Isolation (v3.0)
 *
 * Three-plane kernel extension for Linux 7.4:
 *   1) Zero-lock pre-admission across VFS, OverlayFS, io_uring, and mm page faults
 *   2) Cross-context causal charging across ext4/jbd2, XFS, F2FS, and Btrfs
 *      (with unified reclaimable u16 cgroup slots, ancestor inheritance, and
 *       real hardware commit_ns feedback)
 *   3) Programmable BPF_MAP_TYPE_STRUCT_OPS policy plane with atomic BPF_LINK_UPDATE
 */
#ifndef _LINUX_META_EXT_H
#define _LINUX_META_EXT_H

#include <linux/types.h>
#include <linux/fs.h>
#include <linux/blkdev.h>
#include <linux/cgroup.h>
#include <linux/jump_label.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>

#define META_EXT_MAX_DELAY_NS		(200000000ULL)	/* 200 ms hard kernel clamp */
#define META_EXT_NAME_LEN		16
#define META_EXT_MAX_SLOTS		4096

/* Operation classes passed to ops->admit() */
enum meta_op_class {
	META_OP_SYNC_BARRIER   = 1,	/* fsync / fdatasync / sync_file_range / syncfs */
	META_OP_CREATE_TRUNC   = 2,	/* open(O_CREAT|O_TRUNC) / truncate / fallocate / mkdir */
	META_OP_CREATE_UNLINK  = 2,	/* alias for VFS/io_uring create/unlink/mkdir */
	META_OP_RENAME_LINK    = 3,	/* rename / unlink / rmdir */
	META_OP_XATTR_ATTR     = 4,	/* setxattr / removexattr / chmod / chown / utimes */
	META_OP_ATTR_EXTENT    = 4,	/* alias for truncate/fallocate/xattr/attr */
	META_OP_DIRECT_SYNC_IO = 5,	/* O_SYNC / O_DSYNC / O_DIRECT / RWF_SYNC write */
	META_OP_MMAP_MKWRITE   = 6,	/* MAP_SHARED dirty page fault */
};

/* Flags passed to admit() and charge_dirty() (low 16 bits; upper 16 bits carry u16 slot) */
#define META_FL_DIR_SYNC		(1U << 0)
#define META_FL_KWORKER_WBC		(1U << 1)
#define META_FL_HOME_WB			(1U << 2)
#define META_FL_IO_URING		(1U << 3)
#define META_FL_OVL_COPYUP		(1U << 4)
#define META_FL_FS_GC			(1U << 5)
#define META_FL_RPO_UNSUPPORTED		(1U << 6)
#define META_FL_SYNCFS_GLOBAL		(1U << 7)
#define META_FL_DATASYNC_CLEAN		(1U << 8)

#define META_FL_FLAGS_MASK		0x0000FFFFU
#define META_FL_SLOT_SHIFT		16

/* Commit kinds packed into upper 16 bits of flushes_kind in charge_commit() */
enum meta_commit_kind {
	META_COMMIT_JOURNAL    = 1,	/* ext4 jbd2 / XFS CIL / Btrfs tree-log / F2FS roll-forward */
	META_COMMIT_CHECKPOINT = 2,	/* F2FS checkpoint / Btrfs full CoW transaction */
};

#define META_COMMIT_FLUSHES_MASK	0x0000FFFFU
#define META_COMMIT_KIND_SHIFT		16

/* Packed 64-bit verdict returned by ops->admit() */
#define META_VERDICT_DELAY_MASK		0xFFFFFFFFULL
#define META_VERDICT_LOCALITY_SHIFT	32
#define META_VERDICT_LOCALITY_MASK	0xFFULL
#define META_VERDICT_RPO_BIT		(1ULL << 40)
#define META_VERDICT_RPO_MS_SHIFT	41
#define META_VERDICT_RPO_MS_MASK	0x7FFULL	/* bits 41..51: dynamic rpo_ms (0..2047) */

struct meta_admit_ctx {
	u64 cgroup_id;
	u32 dev_id;
	u32 fs_magic;
	u32 op_class;
	u32 flags;
	u64 ino;
	u64 hint_bytes;
	u16 cgroup_slot;
	u16 _pad;
	u32 _pad2;
};

struct meta_admit_verdict {
	u64 delay_ns;
	u32 locality_hint;
	u16 rpo_ms;
	u8  rpo_suppress;
};

static inline u64 meta_pack_verdict(u32 delay_ns, u8 locality_hint, bool rpo_suppress)
{
	return ((u64)delay_ns) |
	       (((u64)locality_hint) << META_VERDICT_LOCALITY_SHIFT) |
	       (rpo_suppress ? META_VERDICT_RPO_BIT : 0ULL);
}

struct meta_qos_ops {
	u64  (*admit)(const struct meta_admit_ctx *ctx);
	void (*charge_dirty)(u64 cgroup_id, u32 dev_id, u64 tx_seq, u64 bytes, u32 slot_flags);
	void (*charge_commit)(u32 dev_id, u64 tx_seq, u64 phys_bytes, u32 flushes_kind, u64 commit_ns);
	void (*slot_release)(u16 slot);
	int  (*init)(void);
	void (*exit)(void);
	char name[META_EXT_NAME_LEN];
};

#ifdef CONFIG_BPF_SYSCALL
DECLARE_STATIC_KEY_FALSE(meta_ext_active_key);

int  __meta_ext_pre_admit_query(struct super_block *sb, u32 op_class, u32 flags,
				u64 ino, u64 hint_bytes, struct meta_admit_verdict *v_out);
void __meta_ext_pre_admit_sleep(u64 delay_ns);
void __meta_ext_charge_dirty(u64 cgid, u16 slot, u32 dev_id, u64 tx_seq, u64 bytes, u32 flags);
void __meta_ext_charge_commit(u32 dev_id, u64 tx_seq, u64 phys_bytes,
			      u32 flushes, u32 kind, u64 commit_ns);
u16  meta_ext_slot_for_cgid(u64 cgid);
u16  meta_ext_current_slot_and_cgid(u64 *cgid_out);
u64  meta_ext_cgid_for_slot(u16 slot);
void meta_ext_slot_free_cgid(u64 cgid);
u64  meta_ext_resolve_ancestor_cgid(struct cgroup *cgrp);
#ifdef CONFIG_META_EXT_ABLATION_HOOK
extern u32 meta_ext_post_entry_ms;
extern u64 meta_ext_post_entry_cgid;
#endif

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

static inline dev_t meta_ext_backing_dev(struct super_block *sb)
{
	if (unlikely(!sb))
		return 0;
	if (likely(sb->s_bdev))
		return sb->s_bdev->bd_dev;
	if (sb->s_op && sb->s_op->meta_backing_dev)
		return sb->s_op->meta_backing_dev(sb);
	return 0;
}

static inline bool meta_ext_dentry_needs_copyup(struct dentry *dentry)
{
	if (unlikely(!dentry || !dentry->d_sb))
		return false;
	if (dentry->d_sb->s_op && dentry->d_sb->s_op->meta_needs_copyup)
		return dentry->d_sb->s_op->meta_needs_copyup(dentry);
	return false;
}

static inline u64 meta_ext_current_cgid(void)
{
	u64 id = 0;

	if (unlikely(current->meta_ext_wbc_cgid))
		return current->meta_ext_wbc_cgid;
	meta_ext_current_slot_and_cgid(&id);
	return id ? id : 1;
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
	dev_t bdev;

	if (!meta_ext_enabled() || unlikely(current->meta_ext_admitted_depth > 0)) {
		if (v_out)
			*v_out = v;
		return;
	}
	bdev = meta_ext_backing_dev(sb);
	if (unlikely(!bdev)) {
		__meta_ext_count_tmpfs_bypass();
		if (v_out)
			*v_out = v;
		return;
	}
	__meta_ext_pre_admit_query(sb, op_class, flags, ino, hint_bytes, &v);
	if (unlikely(v.delay_ns > 0))
		__meta_ext_pre_admit_sleep(v.delay_ns);
	if (v_out)
		*v_out = v;
}

static inline void meta_ext_charge_dirty(u64 cgid, struct block_device *bdev,
					 u64 tx_seq, u64 bytes, u32 flags)
{
	u16 slot;

	if (!meta_ext_enabled() || unlikely(!bdev || !bytes))
		return;
	slot = meta_ext_slot_for_cgid(cgid);
	__meta_ext_charge_dirty(cgid, slot, (u32)bdev->bd_dev, tx_seq, bytes, flags);
}

static inline void meta_ext_charge_dirty_slot(u16 slot, struct block_device *bdev,
					      u64 tx_seq, u64 bytes, u32 flags)
{
	u64 cgid;

	if (!meta_ext_enabled() || unlikely(!bdev || !bytes || !slot))
		return;
	cgid = meta_ext_cgid_for_slot(slot);
	__meta_ext_charge_dirty(cgid, slot, (u32)bdev->bd_dev, tx_seq, bytes, flags);
}

static inline void meta_ext_charge_commit(struct block_device *bdev, u64 tx_seq,
					  u64 phys_bytes, u32 flushes, u32 kind,
					  u64 commit_ns)
{
	if (!meta_ext_enabled() || unlikely(!bdev))
		return;
	__meta_ext_charge_commit((u32)bdev->bd_dev, tx_seq, phys_bytes,
				 flushes, kind, commit_ns);
}

static inline void meta_ext_charge_dirty_devid(u64 cgid, dev_t devid, u64 tx_seq,
					       u64 bytes, u32 flags)
{
	u16 slot;

	if (!meta_ext_enabled() || unlikely(!devid || !bytes))
		return;
	slot = meta_ext_slot_for_cgid(cgid);
	__meta_ext_charge_dirty(cgid, slot, (u32)devid, tx_seq, bytes, flags);
}

static inline void meta_ext_charge_commit_devid(dev_t devid, u64 tx_seq,
						u64 phys_bytes, u32 flushes, u32 kind,
						u64 commit_ns)
{
	if (!meta_ext_enabled() || unlikely(!devid))
		return;
	__meta_ext_charge_commit((u32)devid, tx_seq, phys_bytes,
				 flushes, kind, commit_ns);
}

#else /* !CONFIG_BPF_SYSCALL */

static inline int __meta_ext_pre_admit_query(struct super_block *sb, u32 op_class,
					     u32 flags, u64 ino, u64 hint_bytes,
					     struct meta_admit_verdict *v_out)
{
	if (v_out)
		memset(v_out, 0, sizeof(*v_out));
	return 0;
}
static inline int __meta_ext_pre_admit_query_cgid(struct super_block *sb, u64 cgid,
						  u32 op_class, u32 flags, u64 ino,
						  u64 hint_bytes,
						  struct meta_admit_verdict *v_out)
{
	if (v_out)
		memset(v_out, 0, sizeof(*v_out));
	return 0;
}
static inline void __meta_ext_pre_admit_sleep(u64 delay_ns) {}

static inline bool meta_ext_enabled(void) { return false; }
static inline dev_t meta_ext_backing_dev(struct super_block *sb)
{
	return (sb && sb->s_bdev) ? sb->s_bdev->bd_dev : 0;
}
static inline bool meta_ext_dentry_needs_copyup(struct dentry *dentry) { return false; }
static inline u64 meta_ext_resolve_ancestor_cgid(struct cgroup *cgrp) { return 1; }
static inline u64 meta_ext_current_cgid(void) { return 1; }
static inline u16 meta_ext_slot_for_cgid(u64 cgid) { return 0; }
static inline u16 meta_ext_current_slot_and_cgid(u64 *cgid_out) { if (cgid_out) *cgid_out = 1; return 0; }
static inline u64 meta_ext_cgid_for_slot(u16 slot) { return 0; }
static inline void meta_ext_slot_free_cgid(u64 cgid) {}
static inline void meta_ext_admit_enter(void) {}
static inline void meta_ext_admit_exit(void) {}
static inline void __meta_ext_count_locality(void) {}
static inline void __meta_ext_count_rpo_suppress(void) {}
static inline void __meta_ext_count_io_uring_defer(void) {}
static inline void __meta_ext_count_io_uring_cancel(void) {}
static inline void __meta_ext_count_ovl_copyup(void) {}
static inline void __meta_ext_count_btrfs_tree_log(void) {}
static inline void __meta_ext_count_ext4_rsv_work(void) {}
static inline void meta_ext_pre_admit_sb(struct super_block *sb, u32 op_class,
					 u32 flags, u64 ino, u64 hint_bytes,
					 struct meta_admit_verdict *v_out)
{
	if (v_out)
		memset(v_out, 0, sizeof(*v_out));
}
static inline void meta_ext_charge_dirty(u64 cgid, struct block_device *bdev,
					 u64 tx_seq, u64 bytes, u32 flags) {}
static inline void meta_ext_charge_dirty_slot(u16 slot, struct block_device *bdev,
					      u64 tx_seq, u64 bytes, u32 flags) {}
static inline void meta_ext_charge_commit(struct block_device *bdev, u64 tx_seq,
					  u64 phys_bytes, u32 flushes, u32 kind,
					  u64 commit_ns) {}
static inline void meta_ext_charge_dirty_devid(u64 cgid, dev_t devid, u64 tx_seq,
					       u64 bytes, u32 flags) {}
static inline void meta_ext_charge_commit_devid(dev_t devid, u64 tx_seq,
						u64 phys_bytes, u32 flushes, u32 kind,
						u64 commit_ns) {}
#endif /* CONFIG_BPF_SYSCALL */

#endif /* _LINUX_META_EXT_H */
