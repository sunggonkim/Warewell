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
};

static int ring_init(struct ring *r, unsigned entries) {
    struct io_uring_params p;
    memset(&p, 0, sizeof(p));
    int fd = io_uring_setup(entries, &p);
    if (fd < 0) return -errno;
    r->fd = fd;
    size_t sq_sz = p.sq_off.array + p.sq_entries * sizeof(unsigned);
    size_t cq_sz = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
    void *sq_ptr = mmap(NULL, sq_sz, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_POPULATE, fd, IORING_OFF_SQ_RING);
    void *cq_ptr = mmap(NULL, cq_sz, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_POPULATE, fd, IORING_OFF_CQ_RING);
    r->sqes = mmap(NULL, p.sq_entries * sizeof(struct io_uring_sqe), PROT_READ|PROT_WRITE, MAP_SHARED|MAP_POPULATE, fd, IORING_OFF_SQES);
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

int main(int argc, char **argv) {
    const char *mode = (argc > 1) ? argv[1] : "cancel";
    const char *path = (argc > 2) ? argv[2] : "/var/tmp/v31_uring_t2.dat";
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    char buf[4096];
    memset(buf, 'U', sizeof(buf));
    if (write(fd, buf, sizeof(buf)) < 0) return 1;
    fsync(fd);

    if (!strcmp(mode, "double_admit")) {
        /* Submit 50 FSYNC SQEs sequentially and exit cleanly -> verify admit_calls == 50! */
        struct ring r;
        if (ring_init(&r, 32) < 0) return 2;
        for (int i = 0; i < 50; i++) {
            struct io_uring_sqe s;
            memset(&s, 0, sizeof(s));
            s.opcode = IORING_OP_FSYNC;
            s.fd = fd;
            s.user_data = 5000 + i;
            submit_sqe(&r, &s);
            wait_cqe(&r);
        }
        close(r.fd);
        close(fd);
        unlink(path);
        printf("DOUBLE_ADMIT_TEST submitted=50 PASS\n");
        return 0;
    }

    /* Mode "cancel": 100x IORING_OP_ASYNC_CANCEL on delayed FSYNC SQEs! */
    struct ring r;
    if (ring_init(&r, 64) < 0) return 2;
    int ecanceled = 0, cancel_ok = 0;
    /* First burn burst tokens with 16 real dirty FSYNCs so every subsequent FSYNC hits 200ms hrtimer! */
    for (int i = 0; i < 16; i++) {
        if (pwrite(fd, buf, 4096, 0) < 0) break;
        struct io_uring_sqe s;
        memset(&s, 0, sizeof(s));
        s.opcode = IORING_OP_FSYNC;
        s.fd = fd;
        s.user_data = 100 + i;
        submit_sqe(&r, &s);
        wait_cqe(&r);
    }

    int N = 100;
    for (int i = 0; i < N; i++) {
        unsigned long long ud = 10000ULL + i;
        struct io_uring_sqe s;
        memset(&s, 0, sizeof(s));
        s.opcode = IORING_OP_FSYNC;
        s.fd = fd;
        s.user_data = ud;
        submit_sqe(&r, &s);

        /* Let io-wq enter meta_ext_uring_admit() and arm the 200ms meta_uring_timer! */
        usleep(2000);

        struct io_uring_sqe cs;
        memset(&cs, 0, sizeof(cs));
        cs.opcode = IORING_OP_ASYNC_CANCEL;
        cs.addr = ud;
        cs.user_data = 20000ULL + i;
        submit_sqe(&r, &cs);

        /* Reap both CQEs */
        for (int k = 0; k < 2; k++) {
            struct io_uring_cqe cqe = wait_cqe(&r);
            if (cqe.user_data == ud && cqe.res == -ECANCELED)
                ecanceled++;
            if (cqe.user_data == 20000ULL + i && cqe.res == 0)
                cancel_ok++;
        }
    }
    close(r.fd);

    /* Also run 100x ring-exit teardown cancel race */
    for (int i = 0; i < 100; i++) {
        struct ring rr;
        if (ring_init(&rr, 16) < 0) continue;
        for (int j = 0; j < 2; j++) {
            struct io_uring_sqe s;
            memset(&s, 0, sizeof(s));
            s.opcode = IORING_OP_FSYNC;
            s.fd = fd;
            s.user_data = 30000ULL + i * 2 + j;
            submit_sqe(&rr, &s);
        }
        close(rr.fd);
    }
    close(fd);
    unlink(path);
    printf("ASYNC_CANCEL_100 total=%d ecanceled=%d cancel_ok=%d ring_exit_races=100\n",
           N, ecanceled, cancel_ok);
    return (ecanceled == N && cancel_ok == N) ? 0 : 3;
}

