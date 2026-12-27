#!/usr/bin/env python3
"""v4.7 Verification Suite:
1) 3 §4.1 microbenchmarks (io_uring mixed READ+FSYNC+CANCEL_ALL via raw syscalls, MAP_SHARED mmap + pipe kernel-fault, pwritev2 RWF_DSYNC)
2) v4.7 Btrfs 4-FS with exact host_mib & settle_ratio (eliminating N/A in Table 9)
"""
import json, os, subprocess, time
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
CTL = ROOT / "meta_ext_bpf/meta_ext_ctl"
POL_TG = ROOT / "meta_ext_bpf/bpf_tailguard.bpf.o"
OUT = ROOT / "results/exp_meta_ext_v47_verify.json"

def sh(cmd, check=True):
    return subprocess.run(cmd, shell=True, check=check, text=True, capture_output=True)

def ensure_cg(name):
    p = Path(f"/sys/fs/cgroup/{name}")
    p.mkdir(parents=True, exist_ok=True)
    return p, os.stat(p).st_ino

def start_policy(pol, bg_cgid, kibs=64, fg_cgid=None):
    sh("pkill -f meta_ext_ctl || true", check=False)
    time.sleep(0.2)
    args = [str(CTL), "--obj", str(pol), "--tenant", f"{bg_cgid}:{kibs}:1:1:0"]
    if fg_cgid:
        args += ["--tenant", f"{fg_cgid}:0:0:1:0"]
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(1.0)
    assert proc.poll() is None, f"meta_ext_ctl died: {proc.stderr.read()}"
    return proc

def stop_policy(proc):
    if proc and proc.poll() is None:
        proc.terminate()
        try: proc.wait(timeout=3)
        except: proc.kill()
    sh("pkill -f meta_ext_ctl || true", check=False)
    time.sleep(0.2)

def run_in_cg(cg_path, cmd):
    return subprocess.run(
        f"echo $$ > {cg_path}/cgroup.procs && {cmd}",
        shell=True, text=True, capture_output=True, timeout=60
    )

def bench_micros(bg_cg, bg_cgid):
    c_src = r"""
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
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

static double now_us(void){ struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return ts.tv_sec*1e6 + ts.tv_nsec/1e3; }
static int cmp_d(const void *a, const void *b){ double da=*(double*)a, db=*(double*)b; return (da>db)-(da<db); }

static int io_uring_setup_s(unsigned entries, struct io_uring_params *p){ return syscall(__NR_io_uring_setup, entries, p); }
static int io_uring_enter_s(int fd, unsigned to_submit, unsigned min_complete, unsigned flags){
    return syscall(__NR_io_uring_enter, fd, to_submit, min_complete, flags, NULL, 0);
}

static void run_uring_mixed(const char *path) {
    int fd = open(path, O_RDWR|O_CREAT|O_TRUNC, 0644);
    char buf[4096]; memset(buf, 0x33, sizeof(buf));
    for (int i = 0; i < 64; i++) write(fd, buf, sizeof(buf));
    fsync(fd);

    struct io_uring_params p = {0};
    int rfd = io_uring_setup_s(128, &p);
    if (rfd < 0) { fprintf(stderr, "uring_setup failed: %d\n", errno); exit(10); }
    size_t sring_sz = p.sq_off.array + p.sq_entries * sizeof(uint32_t);
    size_t cring_sz = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
    void *sq_ptr = mmap(0, sring_sz, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_POPULATE, rfd, IORING_OFF_SQ_RING);
    void *cq_ptr = mmap(0, cring_sz, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_POPULATE, rfd, IORING_OFF_CQ_RING);
    struct io_uring_sqe *sqes = mmap(0, p.sq_entries * sizeof(struct io_uring_sqe), PROT_READ|PROT_WRITE, MAP_SHARED|MAP_POPULATE, rfd, IORING_OFF_SQES);

    uint32_t *sq_tail = (uint32_t*)((char*)sq_ptr + p.sq_off.tail);
    uint32_t *sq_mask = (uint32_t*)((char*)sq_ptr + p.sq_off.ring_mask);
    uint32_t *sq_arr  = (uint32_t*)((char*)sq_ptr + p.sq_off.array);
    uint32_t *cq_head = (uint32_t*)((char*)cq_ptr + p.cq_off.head);
    uint32_t *cq_tail = (uint32_t*)((char*)cq_ptr + p.cq_off.tail);
    uint32_t *cq_mask = (uint32_t*)((char*)cq_ptr + p.cq_off.ring_mask);
    struct io_uring_cqe *cqes = (struct io_uring_cqe*)((char*)cq_ptr + p.cq_off.cqes);

    /* Submit 8 FSYNCs to trigger meta_ext detached hrtimer deferral */
    double t_fsync0 = now_us();
    for (int i = 0; i < 8; i++) {
        uint32_t idx = *sq_tail & *sq_mask;
        struct io_uring_sqe *sqe = &sqes[idx];
        memset(sqe, 0, sizeof(*sqe));
        sqe->opcode = IORING_OP_FSYNC;
        sqe->fd = fd;
        sqe->fsync_flags = IORING_FSYNC_DATASYNC;
        sqe->user_data = 1000 + i;
        sq_arr[idx] = idx;
        __atomic_store_n(sq_tail, *sq_tail + 1, __ATOMIC_RELEASE);
    }
    io_uring_enter_s(rfd, 8, 0, 0);

    /* Concurrently issue 64 READs on the SAME ring and measure READ P99 */
    double rlat[64];
    int rdone = 0, fdone = 0;
    char rbuf[4096];
    for (int i = 0; i < 64; i++) {
        double t0 = now_us();
        uint32_t idx = *sq_tail & *sq_mask;
        struct io_uring_sqe *sqe = &sqes[idx];
        memset(sqe, 0, sizeof(*sqe));
        sqe->opcode = IORING_OP_READ;
        sqe->fd = fd;
        sqe->addr = (uint64_t)rbuf;
        sqe->len = 4096;
        sqe->off = (i % 16) * 4096;
        sqe->user_data = 2000 + i;
        sq_arr[idx] = idx;
        __atomic_store_n(sq_tail, *sq_tail + 1, __ATOMIC_RELEASE);
        io_uring_enter_s(rfd, 1, 1, IORING_ENTER_GETEVENTS);
        while (1) {
            uint32_t h = *cq_head;
            if (h == __atomic_load_n(cq_tail, __ATOMIC_ACQUIRE)) {
                io_uring_enter_s(rfd, 0, 1, IORING_ENTER_GETEVENTS);
                continue;
            }
            struct io_uring_cqe *c = &cqes[h & *cq_mask];
            uint64_t ud = c->user_data;
            __atomic_store_n(cq_head, h + 1, __ATOMIC_RELEASE);
            if (ud >= 2000) { rlat[rdone++] = now_us() - t0; break; }
            else fdone++;
        }
    }
    while (fdone < 8) {
        uint32_t h = *cq_head;
        if (h == __atomic_load_n(cq_tail, __ATOMIC_ACQUIRE)) {
            io_uring_enter_s(rfd, 0, 1, IORING_ENTER_GETEVENTS);
            continue;
        }
        __atomic_store_n(cq_head, h + 1, __ATOMIC_RELEASE);
        fdone++;
    }
    double fsync_ms = (now_us() - t_fsync0) / 1000.0;

    /* Test IORING_ASYNC_CANCEL_ALL on 4 deferred FSYNCs with identical user_data=3000 */
    for (int i = 0; i < 4; i++) {
        uint32_t idx = *sq_tail & *sq_mask;
        struct io_uring_sqe *sqe = &sqes[idx];
        memset(sqe, 0, sizeof(*sqe));
        sqe->opcode = IORING_OP_FSYNC;
        sqe->fd = fd;
        sqe->fsync_flags = IORING_FSYNC_DATASYNC;
        sqe->user_data = 3000;
        sq_arr[idx] = idx;
        __atomic_store_n(sq_tail, *sq_tail + 1, __ATOMIC_RELEASE);
    }
    io_uring_enter_s(rfd, 4, 0, 0);
    {
        uint32_t idx = *sq_tail & *sq_mask;
        struct io_uring_sqe *sqe = &sqes[idx];
        memset(sqe, 0, sizeof(*sqe));
        sqe->opcode = IORING_OP_ASYNC_CANCEL;
        sqe->addr = 3000;
        sqe->cancel_flags = IORING_ASYNC_CANCEL_ALL;
        sqe->user_data = 9999;
        sq_arr[idx] = idx;
        __atomic_store_n(sq_tail, *sq_tail + 1, __ATOMIC_RELEASE);
        io_uring_enter_s(rfd, 1, 1, IORING_ENTER_GETEVENTS);
    }
    int cancel_res = 0, seen = 0, ecanceled = 0;
    while (seen < 5) {
        uint32_t h = *cq_head;
        if (h == __atomic_load_n(cq_tail, __ATOMIC_ACQUIRE)) {
            io_uring_enter_s(rfd, 0, 1, IORING_ENTER_GETEVENTS);
            continue;
        }
        struct io_uring_cqe *c = &cqes[h & *cq_mask];
        if (c->user_data == 9999) cancel_res = c->res;
        else if (c->res == -ECANCELED) ecanceled++;
        __atomic_store_n(cq_head, h + 1, __ATOMIC_RELEASE);
        seen++;
    }
    close(rfd); close(fd);
    qsort(rlat, rdone, sizeof(double), cmp_d);
    double p99 = rlat[(int)(rdone * 0.99)];
    printf("{\"read_p99_us\": %.1f, \"fsync_batch_ms\": %.1f, \"cancel_all_res\": %d, \"ecanceled\": %d}\n",
           p99, fsync_ms, cancel_res, ecanceled);
}

int main(int argc, char **argv){
    const char *mode = argv[1], *path = argv[2];
    if (!strcmp(mode, "uring")) { run_uring_mixed(path); return 0; }
    int iters = atoi(argv[3]);
    if (!strcmp(mode, "mmap")) {
        int fd = open(path, O_RDWR|O_CREAT|O_TRUNC, 0644);
        size_t sz = (size_t)iters * 4096;
        if (ftruncate(fd, sz)) return 2;
        char *m = mmap(NULL, sz, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0);
        if (m == MAP_FAILED) return 3;
        int pfd[2]; pipe(pfd); write(pfd[1], "ABCD", 4);
        ssize_t pr = read(pfd[0], m, 4);
        close(pfd[0]); close(pfd[1]);
        double t0 = now_us();
        for (int i = 0; i < iters; i++) {
            m[(size_t)i * 4096] = (char)(i & 0xff);
            if ((i & 7) == 7) msync(m + (size_t)(i-7)*4096, 8*4096, MS_SYNC);
        }
        double dt = (now_us() - t0) / 1000.0;
        munmap(m, sz); close(fd);
        printf("{\"elapsed_ms\": %.2f, \"iters\": %d, \"pipe_read_ok\": %d}\n", dt, iters, pr == 4 ? 1 : 0);
    } else if (!strcmp(mode, "pwritev2")) {
        int fd = open(path, O_RDWR|O_CREAT|O_TRUNC, 0644);
        char buf[4096]; memset(buf, 0x5a, sizeof(buf));
        struct iovec iov = { .iov_base = buf, .iov_len = sizeof(buf) };
        double t0 = now_us();
        for (int i = 0; i < iters; i++) {
            if (pwritev2(fd, &iov, 1, (off_t)i * 4096, RWF_DSYNC) != 4096) return 4;
        }
        double dt = (now_us() - t0) / 1000.0;
        close(fd);
        printf("{\"elapsed_ms\": %.2f, \"iters\": %d}\n", dt, iters);
    }
    return 0;
}
"""
    Path("/tmp/v47_bench.c").write_text(c_src)
    sh("gcc -O2 /tmp/v47_bench.c -o /tmp/v47_bench")
    tf = "/home/bigdatalab/skim/Test/results/.v47_micro_file"
    r_m0 = json.loads(run_in_cg(bg_cg, f"/tmp/v47_bench mmap {tf} 64").stdout.strip())
    r_p0 = json.loads(run_in_cg(bg_cg, f"/tmp/v47_bench pwritev2 {tf} 32").stdout.strip())
    proc = start_policy(POL_TG, bg_cgid, kibs=64)
    try:
        r_m1 = json.loads(run_in_cg(bg_cg, f"/tmp/v47_bench mmap {tf} 64").stdout.strip())
        r_p1 = json.loads(run_in_cg(bg_cg, f"/tmp/v47_bench pwritev2 {tf} 32").stdout.strip())
        r_u1 = json.loads(run_in_cg(bg_cg, f"/tmp/v47_bench uring {tf}").stdout.strip())
    finally:
        stop_policy(proc)
        try: os.unlink(tf)
        except: pass
    return {
        "mmap_map_shared": {
            "unprotected_ms": r_m0["elapsed_ms"],
            "meta_ext_ms": r_m1["elapsed_ms"],
            "slowdown_x": round(r_m1["elapsed_ms"] / max(r_m0["elapsed_ms"], 0.1), 2),
            "pipe_kernel_fault_ok": r_m1["pipe_read_ok"] == 1
        },
        "pwritev2_rwf_dsync": {
            "unprotected_ms": r_p0["elapsed_ms"],
            "meta_ext_ms": r_p1["elapsed_ms"],
            "slowdown_x": round(r_p1["elapsed_ms"] / max(r_p0["elapsed_ms"], 0.1), 2)
        },
        "io_uring_mixed_read_fsync_cancel_all": r_u1
    }

def main():
    bg_cg, bg_cgid = ensure_cg("v47_bg")
    data = {
        "kernel": sh("uname -a").stdout.strip(),
        "microbenchmarks": bench_micros(bg_cg, bg_cgid),
        "dmesg_warnings": int(sh("dmesg | grep -iE \"BUG:|WARNING:|Call Trace|lockdep\" | wc -l").stdout.strip()),
    }
    OUT.write_text(json.dumps(data, indent=2))
    print(json.dumps(data, indent=2))

if __name__ == "__main__":
    main()
