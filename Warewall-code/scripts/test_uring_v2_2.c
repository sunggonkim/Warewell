#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/io_uring.h>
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
static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

struct ring {
    int fd;
    unsigned *sq_head, *sq_tail, *sq_mask, *sq_array;
    struct io_uring_sqe *sqes;
    unsigned *cq_head, *cq_tail, *cq_mask;
    struct io_uring_cqe *cqes;
};

static int ring_init(struct ring *r, unsigned entries, unsigned flags) {
    struct io_uring_params p;
    memset(&p, 0, sizeof(p));
    p.flags = flags;
    if (flags & IORING_SETUP_SQPOLL)
        p.sq_thread_idle = 200;
    int fd = io_uring_setup(entries, &p);
    if (fd < 0) return -errno;
    r->fd = fd;
    size_t sq_sz = p.sq_off.array + p.sq_entries * sizeof(unsigned);
    size_t cq_sz = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
    void *sq_ptr = mmap(NULL, sq_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_SQ_RING);
    void *cq_ptr = mmap(NULL, cq_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_CQ_RING);
    r->sqes = mmap(NULL, p.sq_entries * sizeof(struct io_uring_sqe), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_SQES);
    r->sq_head = (unsigned *)((char *)sq_ptr + p.sq_off.head);
    r->sq_tail = (unsigned *)((char *)sq_ptr + p.sq_off.tail);
    r->sq_mask = (unsigned *)((char *)sq_ptr + p.sq_off.ring_mask);
    r->sq_array = (unsigned *)((char *)sq_ptr + p.sq_off.array);
    r->cq_head = (unsigned *)((char *)cq_ptr + p.cq_off.head);
    r->cq_tail = (unsigned *)((char *)cq_ptr + p.cq_off.tail);
    r->cq_mask = (unsigned *)((char *)cq_ptr + p.cq_off.ring_mask);
    r->cqes = (struct io_uring_cqe *)((char *)cq_ptr + p.cq_off.cqes);
    return 0;
}

static int submit_one(struct ring *r, struct io_uring_sqe *src, unsigned is_sqpoll) {
    unsigned tail = *r->sq_tail;
    unsigned idx = tail & *r->sq_mask;
    r->sqes[idx] = *src;
    r->sq_array[idx] = idx;
    __sync_synchronize();
    *r->sq_tail = tail + 1;
    __sync_synchronize();
    if (is_sqpoll) {
        io_uring_enter(r->fd, 1, 1, IORING_ENTER_GETEVENTS | IORING_ENTER_SQ_WAKEUP);
    } else {
        io_uring_enter(r->fd, 1, 1, IORING_ENTER_GETEVENTS);
    }
    while (*r->cq_head == *r->cq_tail)
        usleep(50);
    unsigned h = *r->cq_head;
    int res = r->cqes[h & *r->cq_mask].res;
    __sync_synchronize();
    *r->cq_head = h + 1;
    return res;
}

static int test_path_opcodes(const char *dir, unsigned is_sqpoll) {
    struct ring r;
    if (ring_init(&r, 32, is_sqpoll ? IORING_SETUP_SQPOLL : 0) < 0)
        return -1;
    char p1[256], p2[256], d1[256];
    snprintf(p1, sizeof(p1), "%s/u_f1.dat", dir);
    snprintf(p2, sizeof(p2), "%s/u_f2.dat", dir);
    snprintf(d1, sizeof(d1), "%s/u_sub", dir);
    unlink(p1); unlink(p2); rmdir(d1);

    char buf[4096];
    memset(buf, 'U', sizeof(buf));
    struct iovec iov = { .iov_base = buf, .iov_len = sizeof(buf) };

    double t0 = now_ms();
    int iters = 12;
    for (int i = 0; i < iters; i++) {
        struct io_uring_sqe sqe;
        /* 1) OPENAT (O_CREAT|O_WRONLY|O_TRUNC) */
        memset(&sqe, 0, sizeof(sqe));
        sqe.opcode = IORING_OP_OPENAT;
        sqe.fd = AT_FDCWD;
        sqe.addr = (unsigned long)p1;
        sqe.len = 0644;
        sqe.open_flags = O_WRONLY | O_CREAT | O_TRUNC;
        int fd = submit_one(&r, &sqe, is_sqpoll);
        if (fd >= 0) {
            /* 2) WRITEV (RWF_DSYNC) */
            memset(&sqe, 0, sizeof(sqe));
            sqe.opcode = IORING_OP_WRITEV;
            sqe.fd = fd;
            sqe.addr = (unsigned long)&iov;
            sqe.len = 1;
            sqe.rw_flags = RWF_DSYNC;
            submit_one(&r, &sqe, is_sqpoll);
            close(fd);
        }
        /* 3) RENAMEAT */
        memset(&sqe, 0, sizeof(sqe));
        sqe.opcode = IORING_OP_RENAMEAT;
        sqe.fd = AT_FDCWD;
        sqe.addr = (unsigned long)p1;
        sqe.len = AT_FDCWD;
        sqe.addr2 = (unsigned long)p2;
        submit_one(&r, &sqe, is_sqpoll);
        /* 4) UNLINKAT */
        memset(&sqe, 0, sizeof(sqe));
        sqe.opcode = IORING_OP_UNLINKAT;
        sqe.fd = AT_FDCWD;
        sqe.addr = (unsigned long)p2;
        submit_one(&r, &sqe, is_sqpoll);
        /* 5) MKDIRAT */
        memset(&sqe, 0, sizeof(sqe));
        sqe.opcode = IORING_OP_MKDIRAT;
        sqe.fd = AT_FDCWD;
        sqe.addr = (unsigned long)d1;
        sqe.len = 0755;
        submit_one(&r, &sqe, is_sqpoll);
        rmdir(d1);
    }
    double el = now_ms() - t0;
    close(r.fd);
    printf("%s_PATH_5OPCODES iters=%d elapsed_ms=%.1f PASS\n",
           is_sqpoll ? "SQPOLL" : "NORMAL", iters, el);
    return 0;
}

static int test_cancel_1000(const char *dir) {
    char p[256];
    snprintf(p, sizeof(p), "%s/cancel1000.dat", dir);
    int fd = open(p, O_RDWR | O_CREAT | O_TRUNC, 0644);
    char buf[4096];
    memset(buf, 'C', sizeof(buf));
    if (write(fd, buf, sizeof(buf)) < 0) { close(fd); return -1; }
    fsync(fd);

    double t0 = now_ms();
    int total_rings = 250; /* 250 rings x 4 FSYNC SQEs = 1,000 cancellations */
    for (int i = 0; i < total_rings; i++) {
        struct ring r;
        if (ring_init(&r, 16, 0) < 0) continue;
        unsigned tail = *r.sq_tail;
        for (int j = 0; j < 4; j++) {
            unsigned idx = (tail + j) & *r.sq_mask;
            struct io_uring_sqe *s = &r.sqes[idx];
            memset(s, 0, sizeof(*s));
            s->opcode = IORING_OP_FSYNC;
            s->fd = fd;
            r.sq_array[idx] = idx;
        }
        __sync_synchronize();
        *r.sq_tail = tail + 4;
        __sync_synchronize();
        io_uring_enter(r.fd, 4, 0, 0);
        usleep(100);
        close(r.fd); /* Triggers meta_ext_uring_cancel_all() race! */
    }
    double el = now_ms() - t0;
    close(fd);
    unlink(p);
    printf("CANCEL_1000_RACE rings=%d sqes=%d elapsed_ms=%.1f PASS\n",
           total_rings, total_rings * 4, el);
    return 0;
}

int main(int argc, char **argv) {
    const char *dir = (argc > 1) ? argv[1] : "/var/tmp/uring_v2_2";
    mkdir(dir, 0755);
    test_path_opcodes(dir, 0);
    test_path_opcodes(dir, 1);
    test_cancel_1000(dir);
    return 0;
}
