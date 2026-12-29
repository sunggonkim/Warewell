// SPDX-License-Identifier: GPL-2.0
/*
 * bench_meta_ext.c — High-precision microbenchmark & gate verifier for meta_ext
 *
 * Modes:
 *   --mode tmpfs   --dir /tmp/meta_tmp --ops 100000
 *   --mode delalloc --dir <mnt> --mb 64
 *   --mode openloop --dir <mnt> --workload atomicjson|mqttspool --rate-hz 40 --duration 30
 *   --mode iouring --dir <mnt> --ops 400 --inflight 8
 *   --mode mmap    --dir <mnt> --pages 2000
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
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <signal.h>
#include <unistd.h>
static volatile sig_atomic_t g_openloop_stop = 0;
static void on_openloop_sig(int sig) { (void)sig; g_openloop_stop = 1; }

static uint64_t now_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int cmp_u64(const void *a, const void *b)
{
	uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
	return (x > y) - (x < y);
}

static int run_tmpfs(const char *dir, int ops)
{
	char p1[512], p2[512];
	mkdir(dir, 0755);
	snprintf(p1, sizeof(p1), "%s/t1.tmp", dir);
	snprintf(p2, sizeof(p2), "%s/t2.tmp", dir);
	uint64_t *lats = calloc((size_t)ops, sizeof(uint64_t));
	uint64_t t0 = now_ns();
	for (int i = 0; i < ops; i++) {
		uint64_t s = now_ns();
		int fd = open(p1, O_WRONLY | O_CREAT | O_TRUNC, 0644);
		if (fd >= 0) {
			(void)write(fd, "x", 1);
			close(fd);
			rename(p1, p2);
			unlink(p2);
		}
		lats[i] = now_ns() - s;
	}
	uint64_t dt = now_ns() - t0;
	qsort(lats, (size_t)ops, sizeof(uint64_t), cmp_u64);
	printf("{\"mode\":\"tmpfs\",\"ops\":%d,\"elapsed_s\":%.4f,\"ops_per_s\":%.1f,\"p50_ns\":%llu,\"p99_ns\":%llu}\n",
	       ops, (double)dt / 1e9, (double)ops / ((double)dt / 1e9),
	       (unsigned long long)lats[ops / 2],
	       (unsigned long long)lats[(ops * 99) / 100]);
	free(lats);
	return 0;
}

static int run_delalloc(const char *dir, int mb)
{
	char path[512];
	mkdir(dir, 0755);
	snprintf(path, sizeof(path), "%s/delalloc_test.bin", dir);
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) { perror("open"); return 1; }
	size_t chunk = 65536;
	char *buf = malloc(chunk);
	memset(buf, 0x5a, chunk);
	uint64_t t0 = now_ns();
	size_t total = (size_t)mb * 1024 * 1024;
	for (size_t off = 0; off < total; off += chunk) {
		if (write(fd, buf, chunk) != (ssize_t)chunk)
			break;
	}
	close(fd);
	/* Let kworker background writeback flush delalloc extents */
	sync();
	uint64_t dt = now_ns() - t0;
	printf("{\"mode\":\"delalloc\",\"mb\":%d,\"elapsed_s\":%.3f}\n",
	       mb, (double)dt / 1e9);
	free(buf);
	return 0;
}

static int run_openloop(const char *dir, const char *workload, int rate_hz, int duration_s)
{
	char tmp[512], dst[512];
	mkdir(dir, 0755);
	char payload[1024];
	memset(payload, 'A', sizeof(payload));
	int total_target = rate_hz * duration_s;
	if (total_target < 1) total_target = 1;
	uint64_t *lats = calloc((size_t)total_target, sizeof(uint64_t));
	uint64_t interval_ns = 1000000000ULL / (uint64_t)(rate_hz > 0 ? rate_hz : 1);
	uint64_t t_start = now_ns();
	int completed = 0;
	g_openloop_stop = 0;
	signal(SIGTERM, on_openloop_sig);
	signal(SIGINT, on_openloop_sig);

	for (int i = 0; i < total_target && !g_openloop_stop; i++) {
		uint64_t target_ns = t_start + (uint64_t)i * interval_ns;
		uint64_t cur = now_ns();
		if (cur < target_ns) {
			struct timespec ts = {
				.tv_sec = (time_t)((target_ns - cur) / 1000000000ULL),
				.tv_nsec = (long)((target_ns - cur) % 1000000000ULL)
			};
			nanosleep(&ts, NULL);
		}
		uint64_t op_s = now_ns();
		if (!strcmp(workload, "atomicjson")) {
			snprintf(tmp, sizeof(tmp), "%s/state_%d.json.tmp", dir, i % 16);
			snprintf(dst, sizeof(dst), "%s/state_%d.json", dir, i % 16);
			int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
			if (fd >= 0) {
				int n = snprintf(payload, sizeof(payload),
						 "{\"seq\":%d,\"ts\":%llu,\"sensor\":\"edge_ok\",\"pad\":\"",
						 i, (unsigned long long)op_s);
				memset(payload + n, 'x', sizeof(payload) - (size_t)n - 3);
				payload[sizeof(payload) - 3] = '"';
				payload[sizeof(payload) - 2] = '}';
				payload[sizeof(payload) - 1] = '\n';
				(void)write(fd, payload, sizeof(payload));
				fsync(fd);
				close(fd);
				rename(tmp, dst);
				int dfd = open(dir, O_RDONLY | O_DIRECTORY);
				if (dfd >= 0) { fsync(dfd); close(dfd); }
				completed++;
			}
		} else {
			/* mqttspool: create small message file, fsync, unlink */
			snprintf(tmp, sizeof(tmp), "%s/msg_%06d.dat", dir, i);
			int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
			if (fd >= 0) {
				(void)write(fd, payload, 256);
				fsync(fd);
				close(fd);
				unlink(tmp);
				completed++;
			}
		}
		if (completed > 0) lats[completed - 1] = now_ns() - op_s;
	}
	uint64_t dt = now_ns() - t_start;
	qsort(lats, (size_t)completed, sizeof(uint64_t), cmp_u64);
	printf("{\"mode\":\"openloop\",\"workload\":\"%s\",\"rate_hz\":%d,\"target_ops\":%d,\"completed_ops\":%d,\"ops_per_s\":%.2f,\"elapsed_s\":%.3f,\"p50_ms\":%.3f,\"p99_ms\":%.3f}\n",
	       workload, rate_hz, total_target, completed, dt > 0 ? (double)completed / ((double)dt / 1e9) : 0.0, (double)dt / 1e9,
	       completed ? (double)lats[completed / 2] / 1e6 : 0.0,
	       completed ? (double)lats[(completed * 99) / 100] / 1e6 : 0.0);
	free(lats);
	return 0;
}

static int io_uring_setup_sys(unsigned entries, struct io_uring_params *p)
{
	return (int)syscall(__NR_io_uring_setup, entries, p);
}

static int io_uring_enter_sys(int fd, unsigned to_submit, unsigned min_complete, unsigned flags)
{
	return (int)syscall(__NR_io_uring_enter, fd, to_submit, min_complete, flags, NULL, 0);
}

static int run_iouring(const char *dir, int ops, int inflight)
{
	struct io_uring_params p;
	memset(&p, 0, sizeof(p));
	int rfd = io_uring_setup_sys(64, &p);
	if (rfd < 0) { perror("io_uring_setup"); return 1; }

	size_t sq_sz = p.sq_off.array + p.sq_entries * sizeof(uint32_t);
	size_t cq_sz = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
	if (cq_sz > sq_sz) sq_sz = cq_sz;
	void *sq_ptr = mmap(0, sq_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, rfd, IORING_OFF_SQ_RING);
	struct io_uring_sqe *sqes = mmap(0, p.sq_entries * sizeof(struct io_uring_sqe),
					 PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, rfd, IORING_OFF_SQES);
	if (sq_ptr == MAP_FAILED || sqes == MAP_FAILED) { perror("mmap"); return 1; }

	uint32_t *sq_tail = (uint32_t *)((char *)sq_ptr + p.sq_off.tail);
	uint32_t *sq_mask = (uint32_t *)((char *)sq_ptr + p.sq_off.ring_mask);
	uint32_t *sq_array = (uint32_t *)((char *)sq_ptr + p.sq_off.array);
	uint32_t *cq_head = (uint32_t *)((char *)sq_ptr + p.cq_off.head);
	uint32_t *cq_tail = (uint32_t *)((char *)sq_ptr + p.cq_off.tail);
	uint32_t *cq_mask = (uint32_t *)((char *)sq_ptr + p.cq_off.ring_mask);

	mkdir(dir, 0755);
	char path[512];
	snprintf(path, sizeof(path), "%s/uring_test.dat", dir);
	int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) { perror("open"); return 1; }
	char buf[4096];
	memset(buf, 'U', sizeof(buf));

	uint64_t t0 = now_ns();
	uint64_t submit_ns_sum = 0;
	int submitted = 0, completed = 0;
	if (inflight < 1) inflight = 1;
	if (inflight > 32) inflight = 32;

	while (completed < ops) {
		int batch = 0;
		while (submitted < ops && (submitted - completed) < inflight) {
			(void)pwrite(fd, buf, sizeof(buf), (off_t)(submitted % 16) * 4096);
			uint32_t idx = (*sq_tail) & (*sq_mask);
			struct io_uring_sqe *sqe = &sqes[idx];
			memset(sqe, 0, sizeof(*sqe));
			sqe->opcode = IORING_OP_FSYNC;
			sqe->fd = fd;
			sqe->user_data = (uint64_t)submitted;
			sq_array[idx] = idx;
			__sync_synchronize();
			(*sq_tail)++;
			submitted++;
			batch++;
		}
		uint64_t s0 = now_ns();
		io_uring_enter_sys(rfd, (unsigned)batch, 1, IORING_ENTER_GETEVENTS);
		submit_ns_sum += (now_ns() - s0);
		while (*cq_head != *cq_tail) {
			__sync_synchronize();
			(*cq_head)++;
			completed++;
		}
	}
	uint64_t dt = now_ns() - t0;
	printf("{\"mode\":\"iouring\",\"ops\":%d,\"inflight\":%d,\"elapsed_s\":%.3f,\"ops_per_s\":%.1f,\"avg_enter_us\":%.1f}\n",
	       ops, inflight, (double)dt / 1e9, (double)ops / ((double)dt / 1e9),
	       (double)submit_ns_sum / (double)(ops > 0 ? ops : 1) / 1e3);
	close(fd);
	close(rfd);
	return 0;
}

static int run_mmap(const char *dir, int pages)
{
	mkdir(dir, 0755);
	char path[512];
	snprintf(path, sizeof(path), "%s/mmap_test.dat", dir);
	int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) { perror("open"); return 1; }
	size_t sz = (size_t)pages * 4096;
	if (ftruncate(fd, (off_t)sz) < 0) { perror("ftruncate"); return 1; }
	char *p = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED) { perror("mmap"); return 1; }
	uint64_t t0 = now_ns();
	for (int i = 0; i < pages; i++) {
		p[(size_t)i * 4096] = (char)(i & 0xFF);
	}
	msync(p, sz, MS_SYNC);
	uint64_t dt = now_ns() - t0;
	printf("{\"mode\":\"mmap\",\"pages\":%d,\"elapsed_s\":%.3f}\n", pages, (double)dt / 1e9);
	munmap(p, sz);
	close(fd);
	return 0;
}

int main(int argc, char **argv)
{
	const char *mode = "tmpfs", *dir = "/tmp/meta_bench", *workload = "atomicjson";
	int ops = 50000, mb = 64, rate_hz = 40, duration_s = 30, inflight = 8, pages = 2000;
	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--mode") && i + 1 < argc) mode = argv[++i];
		else if (!strcmp(argv[i], "--dir") && i + 1 < argc) dir = argv[++i];
		else if (!strcmp(argv[i], "--workload") && i + 1 < argc) workload = argv[++i];
		else if (!strcmp(argv[i], "--ops") && i + 1 < argc) ops = atoi(argv[++i]);
		else if (!strcmp(argv[i], "--mb") && i + 1 < argc) mb = atoi(argv[++i]);
		else if (!strcmp(argv[i], "--rate-hz") && i + 1 < argc) rate_hz = atoi(argv[++i]);
		else if (!strcmp(argv[i], "--duration") && i + 1 < argc) duration_s = atoi(argv[++i]);
		else if (!strcmp(argv[i], "--inflight") && i + 1 < argc) inflight = atoi(argv[++i]);
		else if (!strcmp(argv[i], "--pages") && i + 1 < argc) pages = atoi(argv[++i]);
	}
	if (!strcmp(mode, "tmpfs")) return run_tmpfs(dir, ops);
	if (!strcmp(mode, "delalloc")) return run_delalloc(dir, mb);
	if (!strcmp(mode, "openloop")) return run_openloop(dir, workload, rate_hz, duration_s);
	if (!strcmp(mode, "iouring")) return run_iouring(dir, ops, inflight);
	if (!strcmp(mode, "mmap")) return run_mmap(dir, pages);
	return 1;
}
