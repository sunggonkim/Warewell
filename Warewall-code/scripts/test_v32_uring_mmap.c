#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/io_uring.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

static int io_uring_setup(unsigned entries, struct io_uring_params *p) {
    return syscall(__NR_io_uring_setup, entries, p);
}
static int io_uring_enter(int fd, unsigned to_submit, unsigned min_complete, unsigned flags) {
    return syscall(__NR_io_uring_enter, fd, to_submit, min_complete, flags, NULL, 0);
}

struct ring {
    int fd;
    unsigned *sq_head, *sq_tail, *sq_mask, *sq_array;
    struct io_uring_sqe *sqes;
    unsigned *cq_head, *cq_tail, *cq_mask;
    struct io_uring_cqe *cqes;
    void *sq_ptr, *cq_ptr;
    size_t sq_sz, cq_sz, sqes_sz;
};

static int ring_init(struct ring *r, unsigned entries) {
    struct io_uring_params p;
    memset(&p, 0, sizeof(p));
    int fd = io_uring_setup(entries, &p);
    if (fd < 0) return -errno;
    r->fd = fd;
    r->sq_sz = p.sq_off.array + p.sq_entries * sizeof(unsigned);
    r->cq_sz = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
    r->sqes_sz = p.sq_entries * sizeof(struct io_uring_sqe);
    r->sq_ptr = mmap(NULL, r->sq_sz, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_POPULATE, fd, IORING_OFF_SQ_RING);
    r->cq_ptr = mmap(NULL, r->cq_sz, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_POPULATE, fd, IORING_OFF_CQ_RING);
    r->sqes = mmap(NULL, r->sqes_sz, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_POPULATE, fd, IORING_OFF_SQES);
    r->sq_head = (unsigned *)((char *)r->sq_ptr + p.sq_off.head);
    r->sq_tail = (unsigned *)((char *)r->sq_ptr + p.sq_off.tail);
    r->sq_mask = (unsigned *)((char *)r->sq_ptr + p.sq_off.ring_mask);
    r->sq_array = (unsigned *)((char *)r->sq_ptr + p.sq_off.array);
    r->cq_head = (unsigned *)((char *)r->cq_ptr + p.cq_off.head);
    r->cq_tail = (unsigned *)((char *)r->cq_ptr + p.cq_off.tail);
    r->cq_mask = (unsigned *)((char *)r->cq_ptr + p.cq_off.ring_mask);
    r->cqes = (struct io_uring_cqe *)((char *)r->cq_ptr + p.cq_off.cqes);
    return 0;
}

static void ring_destroy(struct ring *r) {
    close(r->fd);
    munmap(r->sqes, r->sqes_sz);
    munmap(r->cq_ptr, r->cq_sz);
    munmap(r->sq_ptr, r->sq_sz);
}

static void submit_sqe(struct ring *r, struct io_uring_sqe *src) {
    unsigned tail = *r->sq_tail;
    unsigned idx = tail & *r->sq_mask;
    r->sqes[idx] = *src;
    r->sq_array[idx] = idx;
    __sync_synchronize();
    *r->sq_tail = tail + 1;
    __sync_synchronize();
    io_uring_enter(r->fd, 1, 0, 0);
}

static struct io_uring_cqe wait_cqe(struct ring *r) {
    while (*r->cq_head == *r->cq_tail)
        io_uring_enter(r->fd, 0, 1, IORING_ENTER_GETEVENTS);
    unsigned h = *r->cq_head;
    struct io_uring_cqe cqe = r->cqes[h & *r->cq_mask];
    __sync_synchronize();
    *r->cq_head = h + 1;
    return cqe;
}

static void burn_tokens(struct ring *r, int fd) {
    char buf[4096];
    memset(buf, 'B', sizeof(buf));
    for (int i = 0; i < 16; i++) {
        if (pwrite(fd, buf, 4096, 0) < 0) break;
        struct io_uring_sqe s;
        memset(&s, 0, sizeof(s));
        s.opcode = IORING_OP_FSYNC;
        s.fd = fd;
        s.user_data = 100 + i;
        submit_sqe(r, &s);
        wait_cqe(r);
    }
}

static int run_p0k1_all(void) {
    int fdA = open("/var/tmp/v32_p0k1_A.dat", O_RDWR|O_CREAT|O_TRUNC, 0644);
    int fdB = open("/var/tmp/v32_p0k1_B.dat", O_RDWR|O_CREAT|O_TRUNC, 0644);
    char buf[4096];
    memset(buf, 'A', sizeof(buf));
    if (write(fdA, buf, 4096) < 0 || write(fdB, buf, 4096) < 0) return 1;
    fsync(fdA); fsync(fdB);

    struct ring r;
    if (ring_init(&r, 64) < 0) return 2;
    burn_tokens(&r, fdA);

    /* (a) 100x IOSQE_ASYNC cancellation (tests lock-independent io_req_task_queue_fail!) */
    int async_ecanceled = 0, async_cancel_ok = 0;
    for (int i = 0; i < 100; i++) {
        unsigned long long ud = 10000ULL + i;
        struct io_uring_sqe s;
        memset(&s, 0, sizeof(s));
        s.opcode = IORING_OP_FSYNC;
        s.fd = fdA;
        s.user_data = ud;
        submit_sqe(&r, &s);
        usleep(2500); /* Let io-wq arm meta_uring_timer */

        memset(&s, 0, sizeof(s));
        s.opcode = IORING_OP_ASYNC_CANCEL;
        s.flags = IOSQE_ASYNC; /* Force io-wq unlocked path! */
        s.addr = ud;
        s.user_data = 20000ULL + i;
        submit_sqe(&r, &s);

        for (int k = 0; k < 2; k++) {
            struct io_uring_cqe c = wait_cqe(&r);
            if (c.user_data == ud && c.res == -ECANCELED) async_ecanceled++;
            if (c.user_data == 20000ULL + i && c.res == 0) async_cancel_ok++;
        }
    }

    /* (b) Selective IORING_ASYNC_CANCEL_FD | IORING_ASYNC_CANCEL_ALL */
    int sel_a_canceled = 0, sel_b_ok = 0;
    for (int i = 0; i < 4; i++) {
        struct io_uring_sqe s;
        memset(&s, 0, sizeof(s));
        s.opcode = IORING_OP_FSYNC;
        s.fd = fdA;
        s.user_data = 30000ULL + i;
        submit_sqe(&r, &s);

        memset(&s, 0, sizeof(s));
        s.opcode = IORING_OP_FSYNC;
        s.fd = fdB;
        s.user_data = 40000ULL + i;
        submit_sqe(&r, &s);
    }
    usleep(4000);
    {
        struct io_uring_sqe s;
        memset(&s, 0, sizeof(s));
        s.opcode = IORING_OP_ASYNC_CANCEL;
        s.fd = fdA;
        s.cancel_flags = IORING_ASYNC_CANCEL_FD | IORING_ASYNC_CANCEL_ALL;
        s.user_data = 50000ULL;
        submit_sqe(&r, &s);
    }
    for (int k = 0; k < 9; k++) {
        struct io_uring_cqe c = wait_cqe(&r);
        if (c.user_data >= 30000ULL && c.user_data < 30004ULL && c.res == -ECANCELED)
            sel_a_canceled++;
        if (c.user_data >= 40000ULL && c.user_data < 40004ULL && c.res == 0)
            sel_b_ok++;
    }
    ring_destroy(&r);

    /* (c) 200x [FIRED, ARMED] concurrent ring-exit races */
    int exit_races = 0;
    for (int i = 0; i < 200; i++) {
        struct ring r2;
        if (ring_init(&r2, 16) < 0) continue;
        for (int j = 0; j < 4; j++) {
            struct io_uring_sqe s;
            memset(&s, 0, sizeof(s));
            s.opcode = IORING_OP_FSYNC;
            s.fd = fdA;
            s.user_data = 60000ULL + j;
            submit_sqe(&r2, &s);
        }
        usleep(1000 + (i % 5) * 300);
        ring_destroy(&r2);
        exit_races++;
    }

    /* (d) cwd=/dev/shm flash OPENAT via dirfd bypass prevention */
    int dirfd = open("/var/tmp", O_RDONLY | O_DIRECTORY);
    if (chdir("/dev/shm") != 0) return 3;
    struct ring r3;
    if (ring_init(&r3, 32) < 0) return 4;
    int openat_ok = 0;
    for (int i = 0; i < 20; i++) {
        char fname[64];
        snprintf(fname, sizeof(fname), "v32_dirfd_open_%d.tmp", i);
        struct io_uring_sqe s;
        memset(&s, 0, sizeof(s));
        s.opcode = IORING_OP_OPENAT;
        s.fd = dirfd;
        s.addr = (unsigned long)fname;
        s.open_flags = O_CREAT | O_WRONLY | O_TRUNC;
        s.len = 0644;
        s.user_data = 70000ULL + i;
        submit_sqe(&r3, &s);
        struct io_uring_cqe c = wait_cqe(&r3);
        if (c.res >= 0) {
            close(c.res);
            unlinkat(dirfd, fname, 0);
            openat_ok++;
        }
    }
    ring_destroy(&r3);
    close(dirfd);
    close(fdA); close(fdB);
    unlink("/var/tmp/v32_p0k1_A.dat");
    unlink("/var/tmp/v32_p0k1_B.dat");

    printf("P0K1 async_ecanceled=%d async_cancel_ok=%d sel_a_canceled=%d sel_b_ok=%d exit_races=%d dirfd_openat_ok=%d\n",
           async_ecanceled, async_cancel_ok, sel_a_canceled, sel_b_ok, exit_races, openat_ok);
    return (async_ecanceled == 100 && sel_a_canceled == 4 && sel_b_ok == 4 &&
            exit_races == 200 && openat_ok == 20) ? 0 : 1;
}

static volatile int g_stop = 0;
static int g_mmap_fd = -1;
static char *g_map = NULL;
static size_t g_map_sz = 4 * 1024 * 1024;
static unsigned long g_fault_iters = 0;

static void *mmap_worker(void *arg) {
    int tid = (int)(long)arg;
    size_t slice = g_map_sz / 16;
    size_t off = (size_t)tid * slice;
    char tmp[4096];
    unsigned long local = 0;
    while (!g_stop) {
        for (size_t p = 0; p < slice; p += 4096) {
            g_map[off + p] = (char)(tid + local);
        }
        msync(g_map + off, slice, (local & 1) ? MS_SYNC : MS_ASYNC);
        madvise(g_map + off, slice, MADV_DONTNEED);
        /* Trigger GUP / process_vm_readv (exercises FOLL_NOWAIT / FAULT_FLAG_RETRY_NOWAIT!) */
        struct iovec liov = { .iov_base = tmp, .iov_len = sizeof(tmp) };
        struct iovec riov = { .iov_base = g_map + off, .iov_len = sizeof(tmp) };
        process_vm_readv(getpid(), &liov, 1, &riov, 1, 0);
        local++;
    }
    __sync_fetch_and_add(&g_fault_iters, local);
    return NULL;
}

static int run_p0k2_mmap(int secs) {
    g_mmap_fd = open("/var/tmp/v32_p0k2_mmap.dat", O_RDWR|O_CREAT|O_TRUNC, 0644);
    if (g_mmap_fd < 0) return 1;
    if (ftruncate(g_mmap_fd, g_map_sz) != 0) return 2;
    g_map = mmap(NULL, g_map_sz, PROT_READ|PROT_WRITE, MAP_SHARED, g_mmap_fd, 0);
    if (g_map == MAP_FAILED) return 3;

    pthread_t th[16];
    for (int i = 0; i < 16; i++)
        pthread_create(&th[i], NULL, mmap_worker, (void *)(long)i);
    sleep(secs);
    g_stop = 1;
    for (int i = 0; i < 16; i++)
        pthread_join(th[i], NULL);

    munmap(g_map, g_map_sz);
    close(g_mmap_fd);
    unlink("/var/tmp/v32_p0k2_mmap.dat");
    printf("P0K2 threads=16 secs=%d total_iters=%lu\n", secs, g_fault_iters);
    return (g_fault_iters > 0) ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "p0k2_mmap")) {
        int secs = (argc > 2) ? atoi(argv[2]) : 30;
        return run_p0k2_mmap(secs);
    }
    return run_p0k1_all();
}
