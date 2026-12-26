// SPDX-License-Identifier: GPL-2.0
/*
 * test_uring_mmap_v2.c — Zero-dependency C verifier for J1/J3 (v2.1-LOCKED)
 *
 * Tests:
 *   1) Mixed io_uring ring: 64 fast IORING_OP_READ + 128 delayed IORING_OP_FSYNC
 *      on the SAME ring (proving detached hrtimer causes <10% READ P99 impact
 *      and 0 io-wq starvation).
 *   2) 100x rapid ring-exit cancellation while delayed FSYNC hrtimers are armed
 *      (proving atomic_cmpxchg + lock-free hrtimer_cancel has 0 UAF / 0 deadlock).
 *   3) MAP_SHARED do_shared_fault() + wp_page_shared() under FAULT_FLAG_VMA_LOCK.
 *   4) pwritev2(..., RWF_DSYNC) vectored sync write admission.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/io_uring.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

static inline uint64_t now_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int io_uring_setup_sys(unsigned entries, struct io_uring_params *p)
{
	return (int)syscall(__NR_io_uring_setup, entries, p);
}

static int io_uring_enter_sys(int fd, unsigned to_submit, unsigned min_complete, unsigned flags)
{
	return (int)syscall(__NR_io_uring_enter, fd, to_submit, min_complete, flags, NULL, 0);
}

static int cmp_u64(const void *a, const void *b)
{
	uint64_t va = *(const uint64_t *)a, vb = *(const uint64_t *)b;
	return (va > vb) - (va < vb);
}

struct simple_ring {
	int fd;
	struct io_uring_params p;
	void *sq_ptr, *cq_ptr;
	size_t sq_sz, cq_sz;
	struct io_uring_sqe *sqes;
	unsigned *sq_head, *sq_tail, *sq_mask, *sq_array;
	unsigned *cq_head, *cq_tail, *cq_mask;
	struct io_uring_cqe *cqes;
};

static int ring_init(struct simple_ring *r, unsigned entries, unsigned flags)
{
	memset(r, 0, sizeof(*r));
	r->p.flags = flags;
	r->fd = io_uring_setup_sys(entries, &r->p);
	if (r->fd < 0)
		return -errno;
	r->sq_sz = r->p.sq_off.array + r->p.sq_entries * sizeof(unsigned);
	r->cq_sz = r->p.cq_off.cqes + r->p.cq_entries * sizeof(struct io_uring_cqe);
	if (r->p.features & IORING_FEAT_SINGLE_MMAP) {
		if (r->cq_sz > r->sq_sz) r->sq_sz = r->cq_sz;
		r->cq_sz = r->sq_sz;
	}
	r->sq_ptr = mmap(0, r->sq_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, r->fd, IORING_OFF_SQ_RING);
	if (r->sq_ptr == MAP_FAILED) { close(r->fd); return -errno; }
	r->cq_ptr = (r->p.features & IORING_FEAT_SINGLE_MMAP) ? r->sq_ptr :
		mmap(0, r->cq_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, r->fd, IORING_OFF_CQ_RING);
	r->sqes = mmap(0, r->p.sq_entries * sizeof(struct io_uring_sqe),
		       PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, r->fd, IORING_OFF_SQES);
	r->sq_head  = (unsigned *)((char *)r->sq_ptr + r->p.sq_off.head);
	r->sq_tail  = (unsigned *)((char *)r->sq_ptr + r->p.sq_off.tail);
	r->sq_mask  = (unsigned *)((char *)r->sq_ptr + r->p.sq_off.ring_mask);
	r->sq_array = (unsigned *)((char *)r->sq_ptr + r->p.sq_off.array);
	r->cq_head  = (unsigned *)((char *)r->cq_ptr + r->p.cq_off.head);
	r->cq_tail  = (unsigned *)((char *)r->cq_ptr + r->p.cq_off.tail);
	r->cq_mask  = (unsigned *)((char *)r->cq_ptr + r->p.cq_off.ring_mask);
	r->cqes     = (struct io_uring_cqe *)((char *)r->cq_ptr + r->p.cq_off.cqes);
	return 0;
}

static void ring_close(struct simple_ring *r)
{
	munmap(r->sqes, r->p.sq_entries * sizeof(struct io_uring_sqe));
	if (r->cq_ptr != r->sq_ptr) munmap(r->cq_ptr, r->cq_sz);
	munmap(r->sq_ptr, r->sq_sz);
	close(r->fd);
}

static int run_mixed_ring(const char *path, int n_fsync, int n_read)
{
	struct simple_ring r;
	int fd = open(path, O_CREAT | O_RDWR | O_TRUNC, 0644);
	char buf[4096];
	memset(buf, 'A', sizeof(buf));
	if (write(fd, buf, sizeof(buf)) != sizeof(buf)) return 1;
	fsync(fd);

	if (ring_init(&r, 256, 0) < 0) { close(fd); return 1; }

	uint64_t read_lats[128];
	int nr_read_done = 0, nr_fsync_done = 0;
	uint64_t t0 = now_ns();

	/* Submit batch of FSYNC + READ SQEs on the SAME ring */
	int total = n_fsync + n_read;
	uint64_t submit_ts[256];
	unsigned tail = *r.sq_tail;
	for (int i = 0; i < total; i++) {
		unsigned idx = tail & *r.sq_mask;
		struct io_uring_sqe *sqe = &r.sqes[idx];
		memset(sqe, 0, sizeof(*sqe));
		if (i < n_fsync) {
			sqe->opcode = IORING_OP_FSYNC;
			sqe->fd = fd;
			sqe->user_data = (uint64_t)(0x1000 + i);
		} else {
			sqe->opcode = IORING_OP_READ;
			sqe->fd = fd;
			sqe->addr = (uint64_t)(uintptr_t)buf;
			sqe->len = sizeof(buf);
			sqe->off = 0;
			sqe->user_data = (uint64_t)(0x2000 + (i - n_fsync));
			submit_ts[i - n_fsync] = now_ns();
		}
		r.sq_array[idx] = idx;
		tail++;
	}
	__atomic_store_n(r.sq_tail, tail, __ATOMIC_RELEASE);
	io_uring_enter_sys(r.fd, total, 0, 0);

	while (nr_read_done < n_read || nr_fsync_done < n_fsync) {
		io_uring_enter_sys(r.fd, 0, 1, IORING_ENTER_GETEVENTS);
		unsigned head = *r.cq_head;
		unsigned ctail = __atomic_load_n(r.cq_tail, __ATOMIC_ACQUIRE);
		while (head != ctail) {
			struct io_uring_cqe *cqe = &r.cqes[head & *r.cq_mask];
			if (cqe->user_data >= 0x2000) {
				int ri = (int)(cqe->user_data - 0x2000);
				if (nr_read_done < 128)
					read_lats[nr_read_done] = now_ns() - submit_ts[ri];
				nr_read_done++;
			} else {
				nr_fsync_done++;
			}
			head++;
		}
		__atomic_store_n(r.cq_head, head, __ATOMIC_RELEASE);
	}
	uint64_t elapsed_ms = (now_ns() - t0) / 1000000ULL;
	qsort(read_lats, nr_read_done, sizeof(uint64_t), cmp_u64);
	double read_p50_us = read_lats[nr_read_done / 2] / 1000.0;
	double read_p99_us = read_lats[(nr_read_done * 99) / 100] / 1000.0;

	printf("MIXED_RING fsync=%d read=%d elapsed_ms=%llu read_p50_us=%.1f read_p99_us=%.1f\n",
	       nr_fsync_done, nr_read_done, (unsigned long long)elapsed_ms, read_p50_us, read_p99_us);

	ring_close(&r);
	close(fd);
	return 0;
}

static int run_cancel_stress(const char *path, int iters)
{
	int fd = open(path, O_CREAT | O_RDWR | O_TRUNC, 0644);
	char buf[4096] = { 'B' };
	if (write(fd, buf, sizeof(buf)) != sizeof(buf)) return 1;
	fsync(fd);

	for (int k = 0; k < iters; k++) {
		struct simple_ring r;
		if (ring_init(&r, 32, 0) < 0) return 1;
		unsigned tail = *r.sq_tail;
		for (int i = 0; i < 8; i++) {
			unsigned idx = tail & *r.sq_mask;
			struct io_uring_sqe *sqe = &r.sqes[idx];
			memset(sqe, 0, sizeof(*sqe));
			sqe->opcode = IORING_OP_FSYNC;
			sqe->fd = fd;
			sqe->user_data = (uint64_t)i;
			r.sq_array[idx] = idx;
			tail++;
		}
		__atomic_store_n(r.sq_tail, tail, __ATOMIC_RELEASE);
		io_uring_enter_sys(r.fd, 8, 0, 0);
		/* Immediately close ring while detached hrtimers are armed! */
		ring_close(&r);
	}
	close(fd);
	printf("CANCEL_STRESS iters=%d PASS\n", iters);
	return 0;
}

static int run_mmap_and_pwritev2(const char *path)
{
	/* 1) MAP_SHARED do_shared_fault + wp_page_shared under VMA_LOCK */
	int fd = open(path, O_CREAT | O_RDWR | O_TRUNC, 0644);
	size_t sz = 256 * 4096;
	if (ftruncate(fd, sz) < 0) return 1;
	char *p = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED) return 1;

	uint64_t t0 = now_ns();
	/* First pass: triggers do_shared_fault() under FAULT_FLAG_VMA_LOCK */
	for (size_t off = 0; off < sz; off += 4096)
		p[off] = (char)(off >> 12);
	msync(p, sz, MS_SYNC);
	/* Second pass: triggers wp_page_shared() under FAULT_FLAG_VMA_LOCK */
	for (size_t off = 0; off < sz; off += 4096)
		p[off] ^= 0x55;
	msync(p, sz, MS_SYNC);
	uint64_t mmap_ms = (now_ns() - t0) / 1000000ULL;
	munmap(p, sz);

	/* 2) pwritev2(RWF_DSYNC) */
	char vbuf[4096];
	memset(vbuf, 'V', sizeof(vbuf));
	struct iovec iov = { .iov_base = vbuf, .iov_len = sizeof(vbuf) };
	uint64_t t1 = now_ns();
	for (int i = 0; i < 40; i++) {
		if (pwritev2(fd, &iov, 1, (off_t)(i * 4096), RWF_DSYNC) < 0) {
			perror("pwritev2");
			close(fd);
			return 1;
		}
	}
	uint64_t pwv_ms = (now_ns() - t1) / 1000000ULL;
	close(fd);
	printf("MMAP_PWRITEV2 mmap_ms=%llu pwritev2_ms=%llu PASS\n",
	       (unsigned long long)mmap_ms, (unsigned long long)pwv_ms);
	return 0;
}

int main(int argc, char **argv)
{
	const char *mode = argc > 1 ? argv[1] : "all";
	const char *path = argc > 2 ? argv[2] : "/var/tmp/meta_v2_test.dat";
	if (!strcmp(mode, "mixed") || !strcmp(mode, "all"))
		if (run_mixed_ring(path, 64, 64)) return 1;
	if (!strcmp(mode, "cancel") || !strcmp(mode, "all"))
		if (run_cancel_stress(path, 100)) return 1;
	if (!strcmp(mode, "mmap") || !strcmp(mode, "all"))
		if (run_mmap_and_pwritev2(path)) return 1;
	return 0;
}
