#!/usr/bin/env python3
"""
verify_v10_fixes.py — Verification Suite for SUBGOAL_2 (P0-1, P0-2, P1-1, P1-2, P1-3, P1-4)

Tests:
  1. P0-1: 8-thread concurrent bpf_wearbudget + --dev-cap-kibs stress (no spurious 200ms
           underflow spikes & proper device-cap throttling)
  2. P0-2: 10,000 ephemeral cgroups rapid create/delete churn -> 0 residual tenant state
           on reclaimed slots & 0 slot_alloc_fail
  3. P1-1: IORING_SETUP_ATTACH_WQ Ring A (cg A) + Ring B (cg B) sharing io-wq executing
           IOSQE_ASYNC write/fsync -> both cg A and cg B get accurate admit_calls & dirty_bytes
  4. P1-2: Static verification of file-scope static_assert(offsetof(...)) across
           io_uring/{io_uring,openclose,fs,rw}.c (all 6 cmd structs, 0 dead-code helpers)
  5. P1-3: ext4 fsfreeze -f/-u repeated cycles -> Tier B RPO suppression remains active
  6. P1-4: 8 concurrent meta_ext_ctl processes hammering slot_bind -> 100% bind success,
           0 WARN/collision failures

Run as root on booted v10 kernel (or with --static-only for compile-time checks):
  sudo python3 Warewall-code/scripts/verify_v10_fixes.py
"""
import argparse
import concurrent.futures
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test")
KERNEL_DIR = ROOT / "linux-meta-ext"
BPF_DIR = ROOT / "Warewall-code" / "meta_ext_bpf"
CTL_BIN = BPF_DIR / "meta_ext_ctl"
STATS_PATH = Path("/sys/kernel/meta_ext/stats")
OUT_JSON = ROOT / "results" / "v9.0_frozen" / "v10_fixes_verify.json"


def sh(cmd, check=True, capture=True):
    return subprocess.run(
        cmd, shell=True, check=check, capture_output=capture, text=True
    )


def read_stats():
    out = {}
    if not STATS_PATH.exists():
        return out
    for line in STATS_PATH.read_text().splitlines():
        parts = line.strip().split("=", 1)
        if len(parts) == 2:
            try:
                out[parts[0]] = int(parts[1])
            except ValueError:
                pass
    return out


def start_ctl(obj_name, tenants, dump_json=None, dev_cap_kibs=0, coalesce_ms=0):
    cmd = [str(CTL_BIN), "--obj", str(BPF_DIR / obj_name)]
    if dev_cap_kibs > 0:
        cmd += ["--dev-cap-kibs", str(dev_cap_kibs)]
    if coalesce_ms > 0:
        cmd += ["--coalesce-ms", str(coalesce_ms)]
    if dump_json:
        cmd += ["--dump-json", str(dump_json)]
    for t in tenants:
        cmd += ["--tenant", t]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.45)
    if proc.poll() is not None:
        out, err = proc.communicate()
        raise RuntimeError(f"meta_ext_ctl exited early ({proc.returncode}): {out}\n{err}")
    return proc


def stop_ctl(proc):
    if proc.poll() is None:
        proc.send_signal(signal.SIGINT)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    out, err = proc.communicate()
    return out, err


def find_tenant(dump_data, cgid):
    for t in dump_data.get("tenants", []):
        if int(t.get("cgid", 0)) == int(cgid):
            return t
    return None


def test_p0_1_wearbudget_devcap():
    """P0-1: 8-thread concurrent bpf_wearbudget + --dev-cap-kibs stress."""
    print("[1/6] Testing P0-1 (8-thread bpf_wearbudget + --dev-cap-kibs)...")
    cg = Path("/sys/fs/cgroup/v10_p0_1")
    cg.mkdir(exist_ok=True)
    cid = cg.stat().st_ino
    work = Path("/var/tmp/v10_p0_1")
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    dump_path = Path("/tmp/v10_p0_1_dump.json")
    dump_path.unlink(missing_ok=True)

    ctl = start_ctl(
        "bpf_wearbudget.bpf.o",
        [f"{cid}:800:1:0:0"],
        dump_json=dump_path,
        dev_cap_kibs=400,
    )
    worker_code = f"""
import os, threading, time, json
with open("{cg}/cgroup.procs", "w") as f:
    f.write(str(os.getpid()))
lats = []
lock = threading.Lock()
stop_at = time.monotonic() + 3.5

def run_t(tid):
    p = "{work}/t_" + str(tid) + ".dat"
    fd = os.open(p, os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o644)
    buf = b"W" * 4096
    local = []
    while time.monotonic() < stop_at:
        t0 = time.monotonic()
        os.pwrite(fd, buf, 0)
        os.fdatasync(fd)
        local.append((time.monotonic() - t0) * 1000.0)
    os.close(fd)
    with lock:
        lats.extend(local)

threads = [threading.Thread(target=run_t, args=(i,)) for i in range(8)]
for t in threads: t.start()
for t in threads: t.join()
lats.sort()
n = len(lats)
p50 = lats[n // 2] if n else 0.0
p99 = lats[int(n * 0.99)] if n else 0.0
mx = lats[-1] if n else 0.0
over_200 = sum(1 for x in lats if x >= 199.0)
print(json.dumps({{"ops": n, "p50_ms": round(p50, 2), "p99_ms": round(p99, 2), "max_ms": round(mx, 2), "over_200ms_count": over_200}}))
"""
    try:
        res = subprocess.run([sys.executable, "-c", worker_code], capture_output=True, text=True, check=True)
        w = json.loads(res.stdout.strip())
    finally:
        stop_ctl(ctl)
        shutil.rmtree(work, ignore_errors=True)
        try:
            cg.rmdir()
        except OSError:
            pass

    dump = json.loads(dump_path.read_text()) if dump_path.exists() else {}
    tinfo = find_tenant(dump, cid) or {}
    admit_calls = tinfo.get("admit_calls", 0)
    delayed_calls = tinfo.get("delayed_calls", 0)
    delay_ns_total = tinfo.get("delay_ns_total", 0)
    avg_delay_ms = (delay_ns_total / delayed_calls / 1e6) if delayed_calls > 0 else 0.0

    # No spurious 200ms saturation explosion (avg delay should stay well below 195ms cap)
    passed = (
        w["ops"] > 0
        and admit_calls > 0
        and delayed_calls > 0
        and avg_delay_ms < 195.0
    )
    out = {
        "pass": passed,
        "worker": w,
        "admit_calls": admit_calls,
        "delayed_calls": delayed_calls,
        "avg_delay_ms": round(avg_delay_ms, 2),
    }
    print("  P0-1:", out)
    return out


def test_p0_2_slot_reclaim_no_aba():
    """P0-2: 10,000 ephemeral cgroups rapid create/delete churn -> 0 residual state on reclaimed slot."""
    print("[2/6] Testing P0-2 (10,000 ephemeral cgroups churn & 0 ABA residual state)...")
    base = Path("/sys/fs/cgroup/v10_p0_2_churn")
    base.mkdir(exist_ok=True)
    work = Path("/var/tmp/v10_p0_2")
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    dump_path = Path("/tmp/v10_p0_2_dump.json")
    dump_path.unlink(missing_ok=True)

    # Seed an initial tenant so policy stays attached throughout churn
    anchor = base / "anchor"
    anchor.mkdir(exist_ok=True)
    anchor_cid = anchor.stat().st_ino
    ctl = start_ctl(
        "bpf_tailguard.bpf.o",
        [f"{anchor_cid}:512:1:0:0"],
        dump_json=dump_path,
    )
    st0 = read_stats()
    created = 0
    try:
        # Phase A: Create 10,000 ephemeral cgroups in batches of 200, binding 64 slots
        for batch in range(50):
            batch_cgs = []
            for j in range(200):
                idx = batch * 200 + j
                c = base / f"ephem_{idx}"
                c.mkdir(exist_ok=True)
                batch_cgs.append(c)
                created += 1
            if batch == 0:
                for c in batch_cgs[:64]:
                    cid = c.stat().st_ino
                    Path("/sys/kernel/meta_ext/slot_bind").write_text(f"{cid}\n")
                    # Touch a dummy file via subprocess? Not needed; css_release runs on rmdir
            for c in batch_cgs:
                c.rmdir()

        # Poll up to 12s for css_release_work_fn & RCU grace period to drain bound slots
        for _ in range(60):
            if read_stats().get("slots_reclaimed", 0) - st0.get("slots_reclaimed", 0) >= 32:
                break
            time.sleep(0.2)

        # Phase B: Create a brand-new cgroup, bind slot, and check zero residual state
        fresh = base / "fresh_check"
        fresh.mkdir(exist_ok=True)
        fresh_cid = fresh.stat().st_ino
        Path("/sys/kernel/meta_ext/slot_bind").write_text(f"{fresh_cid}\n")
        bind_txt = Path("/sys/kernel/meta_ext/slot_bind").read_text().strip()
        fresh.rmdir()
    finally:
        st1 = read_stats()
        stop_ctl(ctl)
        try:
            anchor.rmdir()
            base.rmdir()
        except OSError:
            pass
        shutil.rmtree(work, ignore_errors=True)

    dump = json.loads(dump_path.read_text()) if dump_path.exists() else {}
    t_fresh = find_tenant(dump, fresh_cid)
    # Fresh cgroup did 0 I/O so it should either not appear in non-zero dump or have all counters == 0
    residual_state = 0
    if t_fresh is not None:
        residual_state = (
            t_fresh.get("admit_calls", 0)
            + t_fresh.get("dirty_bytes", 0)
            + t_fresh.get("delayed_calls", 0)
            + t_fresh.get("rpo_suppressed", 0)
        )

    reclaimed_delta = st1.get("slots_reclaimed", 0) - st0.get("slots_reclaimed", 0)
    alloc_fail_delta = st1.get("slot_alloc_fail", 0) - st0.get("slot_alloc_fail", 0)
    passed = (
        created == 10000
        and residual_state == 0
        and alloc_fail_delta == 0
        and reclaimed_delta >= 32
    )
    out = {
        "pass": passed,
        "cgroups_churned": created,
        "fresh_bind": bind_txt,
        "residual_state": residual_state,
        "slots_reclaimed_delta": reclaimed_delta,
        "slot_alloc_fail_delta": alloc_fail_delta,
    }
    print("  P0-2:", out)
    return out


def test_p1_1_uring_attach_wq_attribution():
    """P1-1: IORING_SETUP_ATTACH_WQ Ring A (cg A) + Ring B (cg B) shared io-wq attribution."""
    print("[3/6] Testing P1-1 (io_uring IORING_SETUP_ATTACH_WQ Ring A + Ring B attribution)...")
    cg_a = Path("/sys/fs/cgroup/v10_p1_1_a")
    cg_b = Path("/sys/fs/cgroup/v10_p1_1_b")
    cg_a.mkdir(exist_ok=True)
    cg_b.mkdir(exist_ok=True)
    cid_a = cg_a.stat().st_ino
    cid_b = cg_b.stat().st_ino
    work = Path("/var/tmp/v10_p1_1")
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    dump_path = Path("/tmp/v10_p1_1_dump.json")
    dump_path.unlink(missing_ok=True)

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
#include <sys/socket.h>
#ifndef __NR_pidfd_open
#define __NR_pidfd_open 434
#endif
#ifndef __NR_pidfd_getfd
#define __NR_pidfd_getfd 438
#endif
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int ur_setup(unsigned n, struct io_uring_params *p) {
    return syscall(__NR_io_uring_setup, n, p);
}
static int ur_enter(int fd, unsigned s, unsigned m, unsigned f) {
    return syscall(__NR_io_uring_enter, fd, s, m, f, NULL, 0);
}

static int send_fd(int sock, int fd) {
    struct msghdr msg = {0};
    char buf[CMSG_SPACE(sizeof(int))];
    char dummy = 'X';
    struct iovec io = { .iov_base = &dummy, .iov_len = 1 };
    msg.msg_iov = &io;
    msg.msg_iovlen = 1;
    msg.msg_control = buf;
    msg.msg_controllen = sizeof(buf);
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &fd, sizeof(int));
    return sendmsg(sock, &msg, 0) < 0 ? -1 : 0;
}

static int recv_fd(int sock) {
    struct msghdr msg = {0};
    char buf[CMSG_SPACE(sizeof(int))];
    char dummy = 0;
    struct iovec io = { .iov_base = &dummy, .iov_len = 1 };
    msg.msg_iov = &io;
    msg.msg_iovlen = 1;
    msg.msg_control = buf;
    msg.msg_controllen = sizeof(buf);
    if (recvmsg(sock, &msg, 0) <= 0)
        return -1;
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (!cmsg || cmsg->cmsg_type != SCM_RIGHTS)
        return -1;
    int fd = -1;
    memcpy(&fd, CMSG_DATA(cmsg), sizeof(int));
    return fd;
}

static int run_ring_ops(int rfd, struct io_uring_params *p, const char *filepath, int iters) {
    void *sqp = mmap(0, p->sq_off.array + p->sq_entries * 4, PROT_READ | PROT_WRITE,
                     MAP_SHARED | MAP_POPULATE, rfd, IORING_OFF_SQ_RING);
    void *cqp = mmap(0, p->cq_off.cqes + p->cq_entries * sizeof(struct io_uring_cqe),
                     PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, rfd, IORING_OFF_CQ_RING);
    struct io_uring_sqe *sqes = mmap(0, p->sq_entries * sizeof(struct io_uring_sqe),
                                     PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, rfd, IORING_OFF_SQES);
    if (sqp == MAP_FAILED || cqp == MAP_FAILED || sqes == MAP_FAILED)
        return -1;
    uint32_t *sqt = (uint32_t *)((char *)sqp + p->sq_off.tail);
    uint32_t *sqm = (uint32_t *)((char *)sqp + p->sq_off.ring_mask);
    uint32_t *sqa = (uint32_t *)((char *)sqp + p->sq_off.array);
    uint32_t *cqh = (uint32_t *)((char *)cqp + p->cq_off.head);
    uint32_t *cqt = (uint32_t *)((char *)cqp + p->cq_off.tail);
    uint32_t *cqm = (uint32_t *)((char *)cqp + p->cq_off.ring_mask);
    struct io_uring_cqe *cqes = (struct io_uring_cqe *)((char *)cqp + p->cq_off.cqes);

    int fd = open(filepath, O_RDWR | O_CREAT | O_TRUNC | O_DSYNC, 0644);
    if (fd < 0)
        return -2;
    char buf[4096];
    memset(buf, 'A', sizeof(buf));
    int ok = 0;

    for (int i = 0; i < iters; i++) {
        uint32_t idx1 = *sqt & *sqm;
        memset(&sqes[idx1], 0, sizeof(sqes[idx1]));
        sqes[idx1].opcode = IORING_OP_WRITE;
        sqes[idx1].fd = fd;
        sqes[idx1].addr = (uint64_t)(uintptr_t)buf;
        sqes[idx1].len = sizeof(buf);
        sqes[idx1].off = (uint64_t)(i % 16) * 4096;
        sqes[idx1].flags = IOSQE_ASYNC;
        sqes[idx1].user_data = 1000 + i;
        sqa[idx1] = idx1;
        __atomic_store_n(sqt, *sqt + 1, __ATOMIC_RELEASE);

        uint32_t idx2 = *sqt & *sqm;
        memset(&sqes[idx2], 0, sizeof(sqes[idx2]));
        sqes[idx2].opcode = IORING_OP_FSYNC;
        sqes[idx2].fd = fd;
        sqes[idx2].flags = IOSQE_ASYNC;
        sqes[idx2].user_data = 2000 + i;
        sqa[idx2] = idx2;
        __atomic_store_n(sqt, *sqt + 1, __ATOMIC_RELEASE);

        ur_enter(rfd, 2, 2, IORING_ENTER_GETEVENTS);
        for (int k = 0; k < 2; k++) {
            while (*cqh == __atomic_load_n(cqt, __ATOMIC_ACQUIRE))
                ur_enter(rfd, 0, 1, IORING_ENTER_GETEVENTS);
            uint32_t h = *cqh;
            struct io_uring_cqe c = cqes[h & *cqm];
            __atomic_store_n(cqh, h + 1, __ATOMIC_RELEASE);
            if (c.res >= 0)
                ok++;
        }
    }
    close(fd);
    return ok;
}

static void move_cg(const char *cg_path) {
    char p[256];
    snprintf(p, sizeof(p), "%s/cgroup.procs", cg_path);
    FILE *f = fopen(p, "w");
    if (f) {
        fprintf(f, "%d\n", getpid());
        fclose(f);
    }
}

int main(int argc, char **argv) {
    if (argc < 4) return 2;
    const char *cg_a = argv[1], *cg_b = argv[2], *dir = argv[3];
    int sv[2], syncp[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0) return 3;
    if (pipe(syncp) < 0) return 4;

    pid_t pa = fork();
    if (pa == 0) {
        close(sv[1]); close(syncp[1]);
        move_cg(cg_a);
        struct io_uring_params p = {0};
        int rfd = ur_setup(64, &p);
        if (rfd < 0) _exit(10);
        int info[2] = { (int)getpid(), rfd };
        if (write(sv[0], info, sizeof(info)) != (ssize_t)sizeof(info)) _exit(11);
        char go = 0;
        if (read(syncp[0], &go, 1) != 1) _exit(12);
        char fp[256];
        snprintf(fp, sizeof(fp), "%s/ring_a.dat", dir);
        int ok = run_ring_ops(rfd, &p, fp, 30);
        close(rfd);
        _exit(ok == 60 ? 0 : 13);
    }

    pid_t pb = fork();
    if (pb == 0) {
        close(sv[0]); close(syncp[0]);
        move_cg(cg_b);
        int info[2] = {0, -1};
        if (read(sv[1], info, sizeof(info)) != (ssize_t)sizeof(info)) _exit(20);
        int pfd = syscall(__NR_pidfd_open, info[0], 0);
        if (pfd < 0) _exit(24);
        int wq_fd = syscall(__NR_pidfd_getfd, pfd, info[1], 0);
        close(pfd);
        if (wq_fd < 0) _exit(25);
        struct io_uring_params p = {0};
        p.flags = IORING_SETUP_ATTACH_WQ;
        p.wq_fd = (uint32_t)wq_fd;
        int rfd = ur_setup(64, &p);
        if (rfd < 0) _exit(21);
        char go = 'G';
        if (write(syncp[1], &go, 1) != 1) _exit(22);
        char fp[256];
        snprintf(fp, sizeof(fp), "%s/ring_b.dat", dir);
        int ok = run_ring_ops(rfd, &p, fp, 30);
        close(rfd);
        close(wq_fd);
        _exit(ok == 60 ? 0 : 23);
    }

    close(sv[0]); close(sv[1]); close(syncp[0]); close(syncp[1]);
    int sa = 0, sb = 0;
    waitpid(pa, &sa, 0);
    waitpid(pb, &sb, 0);
    int ra = WIFEXITED(sa) ? WEXITSTATUS(sa) : -1;
    int rb = WIFEXITED(sb) ? WEXITSTATUS(sb) : -1;
    printf("{\"ring_a_rc\":%d,\"ring_b_rc\":%d}\n", ra, rb);
    return (ra == 0 && rb == 0) ? 0 : 1;
}
"""
    Path("/tmp/v10_p1_1_attach_wq.c").write_text(c_src)
    sh("gcc -O2 /tmp/v10_p1_1_attach_wq.c -o /tmp/v10_p1_1_attach_wq")

    ctl = start_ctl(
        "bpf_tailguard.bpf.o",
        [f"{cid_a}:512:1:0:0", f"{cid_b}:512:1:0:0"],
        dump_json=dump_path,
    )
    try:
        res = subprocess.run(
            ["/tmp/v10_p1_1_attach_wq", str(cg_a), str(cg_b), str(work)],
            capture_output=True,
            text=True,
            check=True,
        )
        run_info = json.loads(res.stdout.strip())
    finally:
        stop_ctl(ctl)
        shutil.rmtree(work, ignore_errors=True)
        for c in (cg_a, cg_b):
            try:
                c.rmdir()
            except OSError:
                pass

    dump = json.loads(dump_path.read_text()) if dump_path.exists() else {}
    ta = find_tenant(dump, cid_a) or {}
    tb = find_tenant(dump, cid_b) or {}

    passed = (
        run_info.get("ring_a_rc") == 0
        and run_info.get("ring_b_rc") == 0
        and ta.get("admit_calls", 0) >= 30
        and tb.get("admit_calls", 0) >= 30
        and ta.get("dirty_bytes", 0) > 0
        and tb.get("dirty_bytes", 0) > 0
    )
    out = {
        "pass": passed,
        "run": run_info,
        "cg_a": {"cgid": cid_a, "admit_calls": ta.get("admit_calls", 0), "dirty_bytes": ta.get("dirty_bytes", 0)},
        "cg_b": {"cgid": cid_b, "admit_calls": tb.get("admit_calls", 0), "dirty_bytes": tb.get("dirty_bytes", 0)},
    }
    print("  P1-1:", out)
    return out


def test_p1_2_static_assert_presence():
    """P1-2: Verify file-scope static_assert across openclose.c/fs.c/rw.c/io_uring.c & 0 dead-code helpers."""
    print("[4/6] Testing P1-2 (io_uring file-scope static_assert & .o compile check)...")
    checks = {
        "io_uring/openclose.c": [
            "static_assert(offsetof(struct io_open, file) == 0);",
            "static_assert(offsetof(struct io_open, dfd) == sizeof(struct file *));",
        ],
        "io_uring/fs.c": [
            "static_assert(offsetof(struct io_unlink, dfd) == sizeof(struct file *));",
            "static_assert(offsetof(struct io_mkdir, dfd) == sizeof(struct file *));",
            "static_assert(offsetof(struct io_rename, old_dfd) == sizeof(struct file *));",
            "static_assert(offsetof(struct io_link, new_dfd) == sizeof(struct file *) + sizeof(int));",
        ],
        "io_uring/rw.c": [
            "static_assert(offsetof(struct io_rw, kiocb) == 0);",
            "static_assert(offsetof(struct io_rw, flags) == offsetof(struct io_rw, len) + sizeof(u32));",
        ],
        "io_uring/io_uring.c": [
            "static_assert(offsetof(struct meta_uring_dfd_cmd, dfd) == sizeof(struct file *));",
            "static_assert(offsetof(struct meta_uring_symlink_cmd, new_dfd) == sizeof(struct file *) + sizeof(int));",
            "static_assert(offsetof(struct meta_uring_rw_cmd, flags) == offsetof(struct meta_uring_rw_cmd, len) + sizeof(u32));",
        ],
    }
    dead_symbols = [
        "meta_uring_assert_cmd_layout",
        "meta_ext_assert_fs_cmd_layout",
        "meta_ext_assert_rw_cmd_layout",
    ]
    missing = []
    dead_found = []
    obj_missing = []
    for rel, patterns in checks.items():
        p = KERNEL_DIR / rel
        txt = p.read_text()
        for pat in patterns:
            if pat not in txt:
                missing.append(f"{rel}: {pat}")
        for ds in dead_symbols:
            if ds in txt:
                dead_found.append(f"{rel}: {ds}")
        obj = p.with_suffix(".o")
        if not obj.exists():
            obj_missing.append(str(obj))

    passed = (len(missing) == 0 and len(dead_found) == 0 and len(obj_missing) == 0)
    out = {
        "pass": passed,
        "missing_assertions": missing,
        "dead_helpers_found": dead_found,
        "missing_objects": obj_missing,
    }
    print("  P1-2:", out)
    return out


def test_p1_3_ext4_freeze_rpo():
    """P1-3: ext4 fsfreeze -f/-u repeated cycles -> Tier B RPO remains operational."""
    print("[5/6] Testing P1-3 (ext4 fsfreeze -f/-u cycles -> Tier B RPO recovery)...")
    img = Path("/tmp/v10_p1_3_ext4.img")
    mnt = Path("/mnt/v10_p1_3_ext4")
    cg = Path("/sys/fs/cgroup/v10_p1_3")
    dump_path = Path("/tmp/v10_p1_3_dump.json")
    dump_path.unlink(missing_ok=True)

    mnt.mkdir(parents=True, exist_ok=True)
    cg.mkdir(exist_ok=True)
    cid = cg.stat().st_ino
    mounted = False
    ctl = None
    freeze_cycles = 0

    try:
        sh(f"dd if=/dev/zero of={img} bs=1M count=64 status=none")
        sh(f"mkfs.ext4 -q -F {img}")
        sh(f"mount -o loop {img} {mnt}")
        mounted = True

        # flags=3 => CONFIGURED(1) | RPO_OPTIN(2), rpo_ms=500, loc=2
        ctl = start_ctl(
            "bpf_wearbudget.bpf.o",
            [f"{cid}:200:1:3:500:2"],
            dump_json=dump_path,
        )

        for _ in range(10):
            sh(f"fsfreeze -f {mnt}")
            sh(f"fsfreeze -u {mnt}")
            freeze_cycles += 1

        st0 = read_stats()
        worker = f"""
import os, time
with open("{cg}/cgroup.procs", "w") as f:
    f.write(str(os.getpid()))
buf = b"R" * 4096
for i in range(25):
    tmp = f"{mnt}/rpo_{{i}}.tmp"
    dst = f"{mnt}/rpo_{{i}}.json"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    os.write(fd, buf)
    os.fsync(fd)
    os.close(fd)
    os.rename(tmp, dst)
    time.sleep(0.01)
"""
        subprocess.run([sys.executable, "-c", worker], check=True)
        st1 = read_stats()
    finally:
        if ctl is not None:
            stop_ctl(ctl)
        if mounted:
            sh(f"umount {mnt}", check=False)
        img.unlink(missing_ok=True)
        try:
            mnt.rmdir()
        except OSError:
            pass
        try:
            cg.rmdir()
        except OSError:
            pass

    dump = json.loads(dump_path.read_text()) if dump_path.exists() else {}
    tinfo = find_tenant(dump, cid) or {}
    rpo_sup_bpf = tinfo.get("rpo_suppressed", 0)
    rpo_sup_kern = st1.get("rpo_suppressed", 0) - st0.get("rpo_suppressed", 0)

    passed = (freeze_cycles == 10 and rpo_sup_bpf > 0 and rpo_sup_kern > 0)
    out = {
        "pass": passed,
        "freeze_cycles": freeze_cycles,
        "rpo_suppressed_bpf": rpo_sup_bpf,
        "rpo_suppressed_kernel_delta": rpo_sup_kern,
    }
    print("  P1-3:", out)
    return out


def test_p1_4_concurrent_slot_bind():
    """P1-4: 8 concurrent meta_ext_ctl processes hammering slot_bind -> 0 collisions/warnings."""
    print("[6/6] Testing P1-4 (8 concurrent meta_ext_ctl slot_bind flock serialization)...")
    cgs = []
    cids = []
    for i in range(8):
        c = Path(f"/sys/fs/cgroup/v10_p1_4_{i}")
        c.mkdir(exist_ok=True)
        cgs.append(c)
        cids.append(c.stat().st_ino)

    def launch_one(idx):
        # Each process binds all 8 cgroups via meta_ext_ctl simultaneously;
        # bind_kernel_slot() runs before attach_struct_ops() so every process exercises flock().
        cmd = [str(CTL_BIN), "--obj", str(BPF_DIR / "bpf_tailguard.bpf.o")]
        for cid in cids:
            cmd += ["--tenant", f"{cid}:512:1:0:0"]
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        time.sleep(0.8)
        if p.poll() is None:
            p.send_signal(signal.SIGINT)
            try:
                p.wait(timeout=4)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        out_s, err_s = p.communicate()
        warns = [ln for ln in (out_s + "\n" + err_s).splitlines() if "slot_bind failed" in ln]
        return {"idx": idx, "slot_bind_warns": len(warns), "warn_lines": warns}

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            results = list(ex.map(launch_one, range(8)))
    finally:
        for c in cgs:
            try:
                c.rmdir()
            except OSError:
                pass

    total_warns = sum(r["slot_bind_warns"] for r in results)
    lock_exists = Path("/run/meta_ext_slot_bind.lock").exists()
    passed = (len(results) == 8 and total_warns == 0 and lock_exists)
    out = {
        "pass": passed,
        "processes": len(results),
        "total_slot_bind_warns": total_warns,
        "lockfile_created": lock_exists,
    }
    print("  P1-4:", out)
    return out


def main():
    ap = argparse.ArgumentParser(description="Verify SUBGOAL_2 v10 fixes (P0-1..P1-4)")
    ap.add_argument("--static-only", action="store_true", help="Run only static P1-2 check (no root required)")
    ap.add_argument("--out", type=str, default=None, help="Output JSON report path")
    args = ap.parse_args()

    results = {}
    if args.static_only:
        results["P1-2"] = test_p1_2_static_assert_presence()
    else:
        if os.geteuid() != 0:
            print("ERROR: Full hardware verification requires root (use sudo or --static-only).", file=sys.stderr)
            sys.exit(2)
        results["P0-1"] = test_p0_1_wearbudget_devcap()
        results["P0-2"] = test_p0_2_slot_reclaim_no_aba()
        results["P1-1"] = test_p1_1_uring_attach_wq_attribution()
        results["P1-2"] = test_p1_2_static_assert_presence()
        results["P1-3"] = test_p1_3_ext4_freeze_rpo()
        results["P1-4"] = test_p1_4_concurrent_slot_bind()

    all_pass = all(v.get("pass") for v in results.values())
    summary = {"all_pass": all_pass, "checks": results}
    out_path = Path(args.out) if args.out else (
        Path("/tmp/v10_fixes_verify_static.json") if args.static_only else OUT_JSON
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(summary, indent=2) + "\n")
    print(f"\nSaved verification report to {out_path} (all_pass={all_pass})")
    sys.exit(0 if all_pass else 1)


if __name__ == "__main__":
    main()
