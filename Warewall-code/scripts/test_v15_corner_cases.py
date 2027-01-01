#!/usr/bin/env python3
"""
test_v15_corner_cases.py — v15 Best-Paper Corner-Case Regression Suite

Validates all 4 kernel/eBPF corner cases fixed in v15 Task 1:
  1. v15_c1_eagain_non_async:
     Non-IOSQE_ASYNC IORING_OP_FSYNC (-EAGAIN -> io-wq handoff) preserves RPO verdict
     with exact 1:1 kernel vs BPF rpo_suppressed counting (0 double-count, 0 loss),
     and non-IOSQE_ASYNC IORING_OP_OPENAT(O_CREAT) preserves G_coal locality steering.
  2. v15_c2_delay0_clean_meta_timer:
     Priority-0 (delay_ns == 0) 200x IORING_OP_FSYNC fast-path produces 0 spurious
     rpo_suppressed and 0 spurious locality_steered verdicts (verifies req->meta_timer=NULL).
  3. v15_c3_nested_sqpoll_inherit:
     A pre-existing IORING_SETUP_SQPOLL ring created in a child cgroup BEFORE policy
     attachment dynamically inherits the parent cgroup's quota via ctx->meta_cgrp +
     meta_ext_resolve_ancestor_cgid().
  4. v15_c4_appaware_split_dev:
     AppAware (wal_dev_id, wal_ino) + (db_dev_id, db_ino) exempts matching (dev, ino)
     with 0 delay while throttling identical inode number on a mismatched device ID.

Usage (as root after booting v15 kernel):
  sudo python3 Warewall-code/scripts/test_v15_corner_cases.py
"""
import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BPF_DIR = ROOT / "Warewall-code" / "meta_ext_bpf"
CTL_BIN = BPF_DIR / "meta_ext_ctl"
STATS_PATH = Path("/sys/kernel/meta_ext/stats")
OUT_JSON = ROOT / "Warewall-code" / "results" / "v9.0_frozen" / "exp_v15_corner_cases.json"


def sh(cmd, check=True):
    return subprocess.run(cmd, shell=True, check=check, capture_output=True, text=True)


def read_kstats():
    out = {}
    if not STATS_PATH.exists():
        return out
    for line in STATS_PATH.read_text().splitlines():
        if "=" in line:
            k, v = line.strip().split("=", 1)
        else:
            parts = line.strip().split()
            if len(parts) != 2:
                continue
            k, v = parts
        try:
            out[k] = int(v)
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
        o, e = proc.communicate()
        raise RuntimeError(f"meta_ext_ctl failed ({obj_name}): {o}\n{e}")
    return proc


def stop_ctl(proc):
    if proc is None:
        return "", ""
    if proc.poll() is None:
        proc.send_signal(signal.SIGINT)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    return proc.communicate()


def find_tenant(dump_data, cgid):
    for t in dump_data.get("tenants", []):
        if int(t.get("cgid", 0)) == int(cgid):
            return t
    return {}


def build_uring_helper():
    c_src = Path("/tmp/v15_uring_corner_helper.c")
    c_bin = Path("/tmp/v15_uring_corner_helper")
    c_src.write_text(r"""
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
#include <unistd.h>

static int ur_setup(unsigned n, struct io_uring_params *p) {
    return syscall(__NR_io_uring_setup, n, p);
}
static int ur_enter(int fd, unsigned s, unsigned m, unsigned f) {
    return syscall(__NR_io_uring_enter, fd, s, m, f, NULL, 0);
}

int main(int argc, char **argv) {
    if (argc < 4) return 2;
    const char *mode = argv[1];
    const char *dir = argv[2];
    int iters = atoi(argv[3]);
    int use_sqpoll = (strcmp(mode, "sqpoll_fsync") == 0);
    int wait_sig = (argc >= 5 && strcmp(argv[4], "wait_stdin") == 0);

    struct io_uring_params p = {0};
    if (use_sqpoll) {
        p.flags = IORING_SETUP_SQPOLL;
        p.sq_thread_idle = 2000;
    }
    int rfd = ur_setup(64, &p);
    if (rfd < 0) { perror("io_uring_setup"); return 3; }

    void *sqp = mmap(0, p.sq_off.array + p.sq_entries * 4, PROT_READ | PROT_WRITE,
                     MAP_SHARED | MAP_POPULATE, rfd, IORING_OFF_SQ_RING);
    void *cqp = mmap(0, p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe),
                     PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, rfd, IORING_OFF_CQ_RING);
    struct io_uring_sqe *sqes = mmap(0, p.sq_entries * sizeof(struct io_uring_sqe),
                                     PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, rfd, IORING_OFF_SQES);
    uint32_t *sqt = (uint32_t *)((char *)sqp + p.sq_off.tail);
    uint32_t *sqm = (uint32_t *)((char *)sqp + p.sq_off.ring_mask);
    uint32_t *sqa = (uint32_t *)((char *)sqp + p.sq_off.array);
    uint32_t *cqh = (uint32_t *)((char *)cqp + p.cq_off.head);
    uint32_t *cqt = (uint32_t *)((char *)cqp + p.cq_off.tail);
    uint32_t *cqm = (uint32_t *)((char *)cqp + p.cq_off.ring_mask);
    struct io_uring_cqe *cqes = (struct io_uring_cqe *)((char *)cqp + p.cq_off.cqes);

    if (wait_sig) {
        printf("READY\n");
        fflush(stdout);
        char c = 0;
        if (read(0, &c, 1) <= 0) return 4;
    }

    char fp[256];
    snprintf(fp, sizeof(fp), "%s/uring_test.dat", dir);
    int fd = open(fp, O_RDWR | O_CREAT | O_TRUNC, 0644);
    int dfd = open(dir, O_RDONLY | O_DIRECTORY);
    char buf[4096];
    memset(buf, 'V', sizeof(buf));
    int ok = 0;

    if (strcmp(mode, "openat_creat") == 0) {
        for (int i = 0; i < iters; i++) {
            char fn[64];
            snprintf(fn, sizeof(fn), "cfile_%d.dat", i);
            unlinkat(dfd, fn, 0);
            uint32_t idx = *sqt & *sqm;
            memset(&sqes[idx], 0, sizeof(sqes[idx]));
            sqes[idx].opcode = IORING_OP_OPENAT;
            sqes[idx].fd = dfd;
            sqes[idx].addr = (uint64_t)(uintptr_t)fn;
            sqes[idx].open_flags = O_RDWR | O_CREAT | O_TRUNC;
            sqes[idx].len = 0644;
            sqes[idx].flags = 0; /* non-IOSQE_ASYNC */
            sqes[idx].user_data = 100 + i;
            sqa[idx] = idx;
            __atomic_store_n(sqt, *sqt + 1, __ATOMIC_RELEASE);
            ur_enter(rfd, 1, 1, IORING_ENTER_GETEVENTS);
            while (*cqh == __atomic_load_n(cqt, __ATOMIC_ACQUIRE))
                ur_enter(rfd, 0, 1, IORING_ENTER_GETEVENTS);
            uint32_t h = *cqh;
            struct io_uring_cqe c = cqes[h & *cqm];
            __atomic_store_n(cqh, h + 1, __ATOMIC_RELEASE);
            if (c.res >= 0) { close(c.res); ok++; }
        }
    } else {
        for (int i = 0; i < iters; i++) {
            pwrite(fd, buf, sizeof(buf), 0);
            uint32_t idx = *sqt & *sqm;
            memset(&sqes[idx], 0, sizeof(sqes[idx]));
            sqes[idx].opcode = IORING_OP_FSYNC;
            sqes[idx].fd = fd;
            sqes[idx].flags = 0; /* non-IOSQE_ASYNC */
            sqes[idx].user_data = 500 + i;
            sqa[idx] = idx;
            __atomic_store_n(sqt, *sqt + 1, __ATOMIC_RELEASE);
            if (use_sqpoll) {
                while (*cqh == __atomic_load_n(cqt, __ATOMIC_ACQUIRE))
                    ur_enter(rfd, 0, 1, IORING_ENTER_GETEVENTS | IORING_ENTER_SQ_WAKEUP);
            } else {
                ur_enter(rfd, 1, 1, IORING_ENTER_GETEVENTS);
                while (*cqh == __atomic_load_n(cqt, __ATOMIC_ACQUIRE))
                    ur_enter(rfd, 0, 1, IORING_ENTER_GETEVENTS);
            }
            uint32_t h = *cqh;
            struct io_uring_cqe c = cqes[h & *cqm];
            __atomic_store_n(cqh, h + 1, __ATOMIC_RELEASE);
            if (c.res == 0) ok++;
        }
    }

    close(fd);
    close(dfd);
    close(rfd);
    printf("{\"ok\":%d,\"iters\":%d}\n", ok, iters);
    return 0;
}
""")
    sh(f"gcc -O2 {c_src} -o {c_bin}")
    return c_bin


def test_c1_eagain_non_async(helper_bin):
    """v15_c1: non-IOSQE_ASYNC FSYNC (-EAGAIN -> io-wq) RPO 1:1 counting + OPENAT G_coal."""
    print("[1/4] v15_c1_eagain_non_async ...")
    cg = Path("/sys/fs/cgroup/v15_c1")
    cg.mkdir(exist_ok=True)
    cid = cg.stat().st_ino
    work = Path("/var/tmp/v15_c1_work")
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    dump_p = Path("/tmp/v15_c1_dump.json")
    dump_p.unlink(missing_ok=True)

    ctl = start_ctl("bpf_wearbudget.bpf.o", [f"{cid}:2000:1:3:500:2"], dev_cap_kibs=4000, dump_json=dump_p)
    st0 = read_kstats()
    try:
        def pre():
            (cg / "cgroup.procs").write_text(f"{os.getpid()}\n")
        p1 = subprocess.run([str(helper_bin), "fsync", str(work), "30"], preexec_fn=pre, capture_output=True, text=True, check=True)
        p2 = subprocess.run([str(helper_bin), "openat_creat", str(work), "25"], preexec_fn=pre, capture_output=True, text=True, check=True)
        st1 = read_kstats()
    finally:
        stop_ctl(ctl)
        shutil.rmtree(work, ignore_errors=True)
        try: cg.rmdir()
        except OSError: pass

    j1 = json.loads(p1.stdout.strip().splitlines()[-1])
    j2 = json.loads(p2.stdout.strip().splitlines()[-1])
    t = find_tenant(json.loads(dump_p.read_text()), cid)
    bpf_rpo = int(t.get("rpo_suppressed", 0))
    kern_rpo = st1.get("rpo_suppressed", 0) - st0.get("rpo_suppressed", 0)
    kern_loc = st1.get("locality_steered", 0) - st0.get("locality_steered", 0)
    passed = (j1["ok"] == 30 and j2["ok"] == 25 and bpf_rpo >= 20 and kern_rpo == bpf_rpo and kern_loc >= 20)
    out = {
        "pass": passed,
        "fsync_ok": j1["ok"],
        "openat_ok": j2["ok"],
        "bpf_rpo_suppressed": bpf_rpo,
        "kern_rpo_suppressed_delta": kern_rpo,
        "kern_locality_steered_delta": kern_loc,
    }
    print(" ", out)
    return out


def test_c2_delay0_clean_meta_timer(helper_bin):
    """v15_c2: Priority-0 delay_ns==0 200x IORING_OP_FSYNC -> 0 spurious RPO/locality verdicts."""
    print("[2/4] v15_c2_delay0_clean_meta_timer ...")
    cg = Path("/sys/fs/cgroup/v15_c2")
    cg.mkdir(exist_ok=True)
    cid = cg.stat().st_ino
    work = Path("/var/tmp/v15_c2_work")
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)

    ctl = start_ctl("bpf_tailguard.bpf.o", [f"{cid}:0:0:0:0"])
    st0 = read_kstats()
    try:
        def pre():
            (cg / "cgroup.procs").write_text(f"{os.getpid()}\n")
        p = subprocess.run([str(helper_bin), "fsync", str(work), "200"], preexec_fn=pre, capture_output=True, text=True, check=True)
        st1 = read_kstats()
    finally:
        stop_ctl(ctl)
        shutil.rmtree(work, ignore_errors=True)
        try: cg.rmdir()
        except OSError: pass

    j = json.loads(p.stdout.strip().splitlines()[-1])
    kern_rpo = st1.get("rpo_suppressed", 0) - st0.get("rpo_suppressed", 0)
    kern_loc = st1.get("locality_steered", 0) - st0.get("locality_steered", 0)
    passed = (j["ok"] == 200 and kern_rpo == 0 and kern_loc == 0)
    out = {"pass": passed, "fsync_ok": j["ok"], "spurious_rpo": kern_rpo, "spurious_locality": kern_loc}
    print(" ", out)
    return out


def test_c3_nested_sqpoll_inherit(helper_bin):
    """v15_c3: Pre-existing child SQPOLL ring inherits dynamically attached parent policy."""
    print("[3/4] v15_c3_nested_sqpoll_inherit ...")
    par = Path("/sys/fs/cgroup/v15_c3_parent")
    ch = par / "child"
    par.mkdir(exist_ok=True)
    ch.mkdir(exist_ok=True)
    cid_par = par.stat().st_ino
    work = Path("/var/tmp/v15_c3_work")
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    dump_p = Path("/tmp/v15_c3_dump.json")
    dump_p.unlink(missing_ok=True)

    def pre_child():
        (ch / "cgroup.procs").write_text(f"{os.getpid()}\n")

    # 1. Start SQPOLL ring in child cgroup BEFORE policy is attached
    proc = subprocess.Popen(
        [str(helper_bin), "sqpoll_fsync", str(work), "40", "wait_stdin"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, preexec_fn=pre_child,
    )
    ctl = None
    try:
        ready = proc.stdout.readline().strip()
        assert ready == "READY", f"Expected READY, got {ready!r}"
        # 2. Dynamically attach policy to PARENT cgroup only
        ctl = start_ctl("bpf_tailguard.bpf.o", [f"{cid_par}:64:1:0:0"], dump_json=dump_p)
        # 3. Release child SQPOLL ring to submit 40 FSYNCs
        proc.stdin.write("G\n")
        proc.stdin.flush()
        out_s, err_s = proc.communicate(timeout=30)
        j = json.loads(out_s.strip().splitlines()[-1])
    finally:
        stop_ctl(ctl)
        if proc.poll() is None:
            proc.kill(); proc.wait()
        shutil.rmtree(work, ignore_errors=True)
        for c in (ch, par):
            try: c.rmdir()
            except OSError: pass

    t_par = find_tenant(json.loads(dump_p.read_text()), cid_par)
    admits = int(t_par.get("admit_calls", 0))
    delayed = int(t_par.get("delayed_calls", 0))
    passed = (j["ok"] == 40 and admits >= 40 and delayed > 0)
    out = {"pass": passed, "sqpoll_ok": j["ok"], "parent_admit_calls": admits, "parent_delayed_calls": delayed}
    print(" ", out)
    return out


def test_c4_appaware_split_dev():
    """v15_c4: AppAware (wal_dev_id, wal_ino) exempts matching device while throttling mismatched db_dev_id."""
    print("[4/4] v15_c4_appaware_split_dev ...")
    cg = Path("/sys/fs/cgroup/v15_c4")
    cg.mkdir(exist_ok=True)
    cid = cg.stat().st_ino
    work = Path("/var/tmp/v15_c4_work")
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    f_wal = work / "fg.wal"
    f_db = work / "bg_mismatch.db"
    f_wal.write_bytes(b"W" * 4096)
    f_db.write_bytes(b"D" * 4096)

    st_wal = f_wal.stat()
    st_db = f_db.stat()
    # Linux kernel MKDEV encoding: (major << 20) | minor
    kdev_real = (os.major(st_wal.st_dev) << 20) | os.minor(st_wal.st_dev)
    kdev_fake = kdev_real ^ 0x1  # Mismatched device ID

    dump_wal = Path("/tmp/v15_c4_wal.json")
    dump_db = Path("/tmp/v15_c4_db.json")
    for p in (dump_wal, dump_db):
        p.unlink(missing_ok=True)

    # Tenant spec: cg:kibs:prio:flags:rpo:loc:wal_ino:db_ino:wal_dev_id:db_dev_id
    spec = f"{cid}:64:1:0:0:1:{st_wal.st_ino}:{st_db.st_ino}:{kdev_real}:{kdev_fake}"

    def run_syncs(fpath):
        code = f"""
import os
with open({str(cg / 'cgroup.procs')!r}, 'w') as f: f.write(str(os.getpid()))
fd = os.open({str(fpath)!r}, os.O_RDWR)
buf = b'X' * 4096
for _ in range(30):
    os.pwrite(fd, buf, 0)
    os.fdatasync(fd)
os.close(fd)
"""
        subprocess.check_call([sys.executable, "-c", code])

    try:
        # Phase A: matching (wal_dev_id, wal_ino) -> must have 0 delayed_calls
        ctl = start_ctl("bpf_appaware.bpf.o", [spec], dump_json=dump_wal)
        run_syncs(f_wal)
        stop_ctl(ctl)

        # Phase B: mismatched db_dev_id (even though db_ino matches!) -> must be throttled
        ctl = start_ctl("bpf_appaware.bpf.o", [spec], dump_json=dump_db)
        run_syncs(f_db)
        stop_ctl(ctl)
    finally:
        shutil.rmtree(work, ignore_errors=True)
        try: cg.rmdir()
        except OSError: pass

    t_wal = find_tenant(json.loads(dump_wal.read_text()), cid)
    t_db = find_tenant(json.loads(dump_db.read_text()), cid)
    wal_del = int(t_wal.get("delayed_calls", -1))
    db_del = int(t_db.get("delayed_calls", 0))
    passed = (wal_del == 0 and db_del > 0)
    out = {
        "pass": passed,
        "matching_wal_delayed_calls": wal_del,
        "mismatched_db_delayed_calls": db_del,
        "kdev_real": kdev_real,
        "kdev_fake": kdev_fake,
    }
    print(" ", out)
    return out


def main():
    ap = argparse.ArgumentParser(description="v15 Best-Paper Corner-Case Regression Suite")
    ap.add_argument("--out", type=str, default=str(OUT_JSON))
    args = ap.parse_args()
    if os.geteuid() != 0:
        print("ERROR: Must run as root (sudo).", file=sys.stderr)
        sys.exit(2)

    helper = build_uring_helper()
    checks = {
        "v15_c1_eagain_non_async": test_c1_eagain_non_async(helper),
        "v15_c2_delay0_clean_meta_timer": test_c2_delay0_clean_meta_timer(helper),
        "v15_c3_nested_sqpoll_inherit": test_c3_nested_sqpoll_inherit(helper),
        "v15_c4_appaware_split_dev": test_c4_appaware_split_dev(),
    }
    all_pass = all(v.get("pass") for v in checks.values())
    res = {"all_pass": all_pass, "checks": checks}
    out_p = Path(args.out)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(res, indent=2) + "\n")
    print(f"\nSaved v15 corner-case results to {out_p} (all_pass={all_pass})")
    sys.exit(0 if all_pass else 1)


if __name__ == "__main__":
    main()
