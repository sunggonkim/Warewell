// SPDX-License-Identifier: GPL-2.0-only
/*
 * test_v19_uring_p1.c — Verifies v19 io_uring P1 Fixes:
 *   1) Buffered IORING_OP_WRITE 64 KiB delalloc guard (META_FL_BUFFERED_DELALLOC)
 *   2) AT_FDCWD IORING_OP_OPENAT / UNLINKAT non-blocking soft-hrtimer deferral
 *   3) 8-SQE concurrent throttled IORING_OP_FSYNC virtual pacing serialization
 *   4) IORING_SETUP_SQPOLL safe path-op handling (no kernel-thread fdget fault)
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
#include <time.h>
#include <unistd.h>

static int ur_setup(unsigned entries, struct io_uring_params *p)
{
	return (int)syscall(__NR_io_uring_setup, entries, p);
}

static int ur_enter(int fd, unsigned to_submit, unsigned min_complete, unsigned flags)
{
	return (int)syscall(__NR_io_uring_enter, fd, to_submit, min_complete, flags, NULL, 0);
}

static uint64_t now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

struct ring {
	int fd;
	void *sq_ptr;
	size_t sq_sz;
	struct io_uring_sqe *sqes;
	size_t sqes_sz;
	uint32_t *sq_tail, *sq_mask, *sq_array;
	uint32_t *cq_head, *cq_tail, *cq_mask;
	struct io_uring_cqe *cqes;
	uint32_t flags;
};

static int ring_init(struct ring *r, unsigned entries, uint32_t flags)
{
	struct io_uring_params p = { 0 };
	p.flags = flags;
	memset(r, 0, sizeof(*r));
	r->flags = flags;
	r->fd = ur_setup(entries, &p);
	if (r->fd < 0)
		return -errno;
	r->sq_sz = p.sq_off.array + p.sq_entries * sizeof(uint32_t);
	size_t cq_sz = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
	if (cq_sz > r->sq_sz)
		r->sq_sz = cq_sz;
	r->sq_ptr = mmap(0, r->sq_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, r->fd, IORING_OFF_SQ_RING);
	r->sqes_sz = p.sq_entries * sizeof(struct io_uring_sqe);
	r->sqes = mmap(0, r->sqes_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, r->fd, IORING_OFF_SQES);
	if (r->sq_ptr == MAP_FAILED || r->sqes == MAP_FAILED)
		return -ENOMEM;
	r->sq_tail  = (uint32_t *)((char *)r->sq_ptr + p.sq_off.tail);
	r->sq_mask  = (uint32_t *)((char *)r->sq_ptr + p.sq_off.ring_mask);
	r->sq_array = (uint32_t *)((char *)r->sq_ptr + p.sq_off.array);
	r->cq_head  = (uint32_t *)((char *)r->sq_ptr + p.cq_off.head);
	r->cq_tail  = (uint32_t *)((char *)r->sq_ptr + p.cq_off.tail);
	r->cq_mask  = (uint32_t *)((char *)r->sq_ptr + p.cq_off.ring_mask);
	r->cqes     = (struct io_uring_cqe *)((char *)r->sq_ptr + p.cq_off.cqes);
	return 0;
}

static void ring_fini(struct ring *r)
{
	if (r->sqes && r->sqes != MAP_FAILED) munmap(r->sqes, r->sqes_sz);
	if (r->sq_ptr && r->sq_ptr != MAP_FAILED) munmap(r->sq_ptr, r->sq_sz);
	if (r->fd >= 0) close(r->fd);
}

static void submit_and_wait(struct ring *r, unsigned n, int *errs)
{
	uint32_t fl = IORING_ENTER_GETEVENTS;
	if (r->flags & IORING_SETUP_SQPOLL)
		fl |= IORING_ENTER_SQ_WAKEUP;
	int ret = ur_enter(r->fd, n, n, fl);
	if (ret < 0 && errs)
		(*errs)++;
	unsigned got = 0;
	while (got < n) {
		uint32_t head = __atomic_load_n(r->cq_head, __ATOMIC_ACQUIRE);
		uint32_t tail = __atomic_load_n(r->cq_tail, __ATOMIC_ACQUIRE);
		if (head == tail) {
			ur_enter(r->fd, 0, 1, fl);
			continue;
		}
		struct io_uring_cqe *cqe = &r->cqes[head & *r->cq_mask];
		if (cqe->res < 0 && errs)
			(*errs)++;
		__atomic_store_n(r->cq_head, head + 1, __ATOMIC_RELEASE);
		got++;
	}
}

int main(int argc, char **argv)
{
	if (argc < 2) {
		fprintf(stderr, "Usage: %s <ext4_dir>\n", argv[0]);
		return 1;
	}
	const char *dir = argv[1];
	if (chdir(dir) != 0) {
		perror("chdir");
		return 1;
	}

	struct ring r;
	if (ring_init(&r, 32, 0) != 0) {
		perror("ring_init");
		return 1;
	}

	/* 1) Buffered IORING_OP_WRITE (8 x 64 KiB = 512 KiB) */
	int wfd = open("uring_buf.dat", O_RDWR | O_CREAT | O_TRUNC, 0644);
	char *buf = calloc(1, 65536);
	memset(buf, 'B', 65536);
	int errs_buf = 0;
	uint64_t t0 = now_ms();
	for (int i = 0; i < 8; i++) {
		uint32_t idx = *r.sq_tail & *r.sq_mask;
		struct io_uring_sqe *sqe = &r.sqes[idx];
		memset(sqe, 0, sizeof(*sqe));
		sqe->opcode = IORING_OP_WRITE;
		sqe->fd = wfd;
		sqe->addr = (uint64_t)(uintptr_t)buf;
		sqe->len = 65536;
		sqe->off = (uint64_t)i * 65536ULL;
		r.sq_array[idx] = idx;
		__atomic_store_n(r.sq_tail, *r.sq_tail + 1, __ATOMIC_RELEASE);
		submit_and_wait(&r, 1, &errs_buf);
	}
	uint64_t buf_ms = now_ms() - t0;

	/* 2) AT_FDCWD IORING_OP_OPENAT (8 creates -> must defer via soft-hrtimer) */
	int errs_at = 0;
	t0 = now_ms();
	for (int i = 0; i < 8; i++) {
		char fname[64];
		snprintf(fname, sizeof(fname), "atfdcwd_%d.tmp", i);
		uint32_t idx = *r.sq_tail & *r.sq_mask;
		struct io_uring_sqe *sqe = &r.sqes[idx];
		memset(sqe, 0, sizeof(*sqe));
		sqe->opcode = IORING_OP_OPENAT;
		sqe->fd = AT_FDCWD;
		sqe->addr = (uint64_t)(uintptr_t)fname;
		sqe->open_flags = O_RDWR | O_CREAT | O_TRUNC;
		sqe->len = 0644;
		r.sq_array[idx] = idx;
		__atomic_store_n(r.sq_tail, *r.sq_tail + 1, __ATOMIC_RELEASE);
		int ret_fd = -1;
		ur_enter(r.fd, 1, 1, IORING_ENTER_GETEVENTS);
		uint32_t head = __atomic_load_n(r.cq_head, __ATOMIC_ACQUIRE);
		ret_fd = r.cqes[head & *r.cq_mask].res;
		__atomic_store_n(r.cq_head, head + 1, __ATOMIC_RELEASE);
		if (ret_fd >= 0) close(ret_fd); else errs_at++;
	}
	uint64_t at_ms = now_ms() - t0;

	/* 3) 8-SQE concurrent IORING_OP_FSYNC burst -> serialized via virtual pacing clock */
	int errs_fs = 0;
	t0 = now_ms();
	for (int i = 0; i < 8; i++) {
		uint32_t idx = *r.sq_tail & *r.sq_mask;
		struct io_uring_sqe *sqe = &r.sqes[idx];
		memset(sqe, 0, sizeof(*sqe));
		sqe->opcode = IORING_OP_FSYNC;
		sqe->fd = wfd;
		r.sq_array[idx] = idx;
		__atomic_store_n(r.sq_tail, *r.sq_tail + 1, __ATOMIC_RELEASE);
	}
	submit_and_wait(&r, 8, &errs_fs);
	uint64_t fs8_ms = now_ms() - t0;
	ring_fini(&r);

	/* 4) SQPOLL ring safety with FSYNC (no kernel-thread fdget crash) */
	struct ring rsq;
	int errs_sqp = 0;
	int sqp_ok = 0;
	if (ring_init(&rsq, 16, IORING_SETUP_SQPOLL) == 0) {
		for (int i = 0; i < 4; i++) {
			uint32_t idx = *rsq.sq_tail & *rsq.sq_mask;
			struct io_uring_sqe *sqe = &rsq.sqes[idx];
			memset(sqe, 0, sizeof(*sqe));
			sqe->opcode = IORING_OP_FSYNC;
			sqe->fd = wfd;
			rsq.sq_array[idx] = idx;
			__atomic_store_n(rsq.sq_tail, *rsq.sq_tail + 1, __ATOMIC_RELEASE);
		}
		submit_and_wait(&rsq, 4, &errs_sqp);
		sqp_ok = (errs_sqp == 0);
		ring_fini(&rsq);
	}

	close(wfd);
	free(buf);
	printf("{\"buf_write_ms\": %llu, \"buf_errs\": %d, \"atfdcwd_ms\": %llu, \"atfdcwd_errs\": %d, \"fsync8_ms\": %llu, \"fsync8_errs\": %d, \"sqpoll_ok\": %s}\n",
	       (unsigned long long)buf_ms, errs_buf,
	       (unsigned long long)at_ms, errs_at,
	       (unsigned long long)fs8_ms, errs_fs,
	       sqp_ok ? "true" : "false");
	return (errs_buf == 0 && errs_at == 0 && errs_fs == 0 && sqp_ok) ? 0 : 1;
}
