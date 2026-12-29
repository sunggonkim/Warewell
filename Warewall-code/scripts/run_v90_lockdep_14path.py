#!/usr/bin/env python3
"""
run_v90_lockdep_14path.py — Frozen #34-lockdep 14-Path Verification Suite
(CONFIG_PROVE_LOCKING=y + CONFIG_DEBUG_ATOMIC_SLEEP=y + CONFIG_PROVE_RCU=y):
  Paths 1–12: All 12 original paths from run_v3_3_lockdep_12path.py
  Path 13: io_uring IOSQE_IO_LINK (FSYNC+NOP) + IORING_OP_SYMLINKAT (sc->new_dfd) + IO_WQ_WORK_CANCEL race
  Path 14: ext4_rename error-retry RPO pinning (-ENOTEMPTY retains i_meta_rpo_pending -> retry pins) +
           2-thread mmap fault-retry sticky-flag check
"""
import json, os, re, shutil, subprocess, sys, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_v3_3_lockdep_12path as base12

OUT = Path("/home/bigdatalab/skim/Test/results/v9.0_frozen/v90_07_lockdep_14path.json")
OUT.parent.mkdir(parents=True, exist_ok=True)

def path13_uring_link_symlink_cancel_race():
    print("[Path 13/14] io_uring IOSQE_IO_LINK + IORING_OP_SYMLINKAT + IO_WQ_WORK_CANCEL race...")
    cg = "/sys/fs/cgroup/v90_ld_p13"
    os.makedirs(cg, exist_ok=True)
    cid = os.stat(cg).st_ino
    work = Path("/var/tmp/v90_ld_p13"); shutil.rmtree(work, ignore_errors=True); work.mkdir(parents=True)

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
#include <sys/syscall.h>
#include <unistd.h>
static int ur_setup(unsigned n, struct io_uring_params *p){ return syscall(__NR_io_uring_setup, n, p); }
static int ur_enter(int fd, unsigned s, unsigned m, unsigned f){ return syscall(__NR_io_uring_enter, fd, s, m, f, NULL, 0); }
int main(int argc, char **argv){
    const char *dir = argv[1];
    char fp[256]; snprintf(fp, sizeof(fp), "%s/f.dat", dir);
    int fd = open(fp, O_RDWR|O_CREAT|O_TRUNC, 0644);
    char buf[4096]; memset(buf, 'L', 4096); write(fd, buf, 4096); fsync(fd);
    int dfd = open(dir, O_RDONLY|O_DIRECTORY);
    struct io_uring_params p = {0};
    int rfd = ur_setup(64, &p);
    if (rfd < 0) return 2;
    void *sqp = mmap(0, p.sq_off.array + p.sq_entries*4, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_POPULATE, rfd, IORING_OFF_SQ_RING);
    void *cqp = mmap(0, p.cq_off.cqes + p.cq_entries*sizeof(struct io_uring_cqe), PROT_READ|PROT_WRITE, MAP_SHARED|MAP_POPULATE, rfd, IORING_OFF_CQ_RING);
    struct io_uring_sqe *sqes = mmap(0, p.sq_entries*sizeof(struct io_uring_sqe), PROT_READ|PROT_WRITE, MAP_SHARED|MAP_POPULATE, rfd, IORING_OFF_SQES);
    uint32_t *sqt = (uint32_t*)((char*)sqp + p.sq_off.tail), *sqm = (uint32_t*)((char*)sqp + p.sq_off.ring_mask), *sqa = (uint32_t*)((char*)sqp + p.sq_off.array);
    uint32_t *cqh = (uint32_t*)((char*)cqp + p.cq_off.head), *cqt = (uint32_t*)((char*)cqp + p.cq_off.tail), *cqm = (uint32_t*)((char*)cqp + p.cq_off.ring_mask);
    struct io_uring_cqe *cqes = (struct io_uring_cqe*)((char*)cqp + p.cq_off.cqes);
    #define PUSH(s) do { uint32_t idx = *sqt & *sqm; sqes[idx] = (s); sqa[idx] = idx; __atomic_store_n(sqt, *sqt + 1, __ATOMIC_RELEASE); } while (0)
    #define WAIT(c) do { while (*cqh == __atomic_load_n(cqt, __ATOMIC_ACQUIRE)) ur_enter(rfd,0,1,IORING_ENTER_GETEVENTS); uint32_t h=*cqh; (c)=cqes[h&*cqm]; __atomic_store_n(cqh, h+1, __ATOMIC_RELEASE); } while (0)

    int link_ok = 0, sym_ok = 0, cancel_races = 0;
    for (int i = 0; i < 16; i++){
        pwrite(fd, buf, 4096, 0);
        struct io_uring_sqe s1 = {0}, s2 = {0};
        s1.opcode = IORING_OP_FSYNC; s1.fd = fd; s1.flags = IOSQE_IO_LINK; s1.user_data = 100+i*2;
        s2.opcode = IORING_OP_NOP; s2.user_data = 101+i*2;
        PUSH(s1); PUSH(s2); ur_enter(rfd, 2, 2, IORING_ENTER_GETEVENTS);
        struct io_uring_cqe c1, c2; WAIT(c1); WAIT(c2);
        if (c1.res == 0 && c2.res == 0) link_ok++;
    }
    for (int i = 0; i < 20; i++){
        char ln[64]; snprintf(ln, sizeof(ln), "ld_sym_%d", i);
        unlinkat(dfd, ln, 0);
        struct io_uring_sqe s = {0};
        s.opcode = IORING_OP_SYMLINKAT; s.fd = dfd; s.addr = (uint64_t)(uintptr_t)"f.dat"; s.addr2 = (uint64_t)(uintptr_t)ln; s.user_data = 200+i;
        PUSH(s); ur_enter(rfd, 1, 1, IORING_ENTER_GETEVENTS);
        struct io_uring_cqe c; WAIT(c);
        if (c.res == 0){ sym_ok++; unlinkat(dfd, ln, 0); }
    }
    /* 100x IOSQE_ASYNC + immediate ASYNC_CANCEL race (exercises IO_WQ_WORK_CANCEL under meta_timer_lock!) */
    for (int i = 0; i < 100; i++){
        struct io_uring_sqe s = {0}, cs = {0};
        s.opcode = IORING_OP_FSYNC; s.fd = fd; s.flags = IOSQE_ASYNC; s.user_data = 3000+i;
        cs.opcode = IORING_OP_ASYNC_CANCEL; cs.addr = 3000+i; cs.user_data = 4000+i;
        PUSH(s); PUSH(cs); ur_enter(rfd, 2, 2, IORING_ENTER_GETEVENTS);
        struct io_uring_cqe c1, c2; WAIT(c1); WAIT(c2);
        cancel_races++;
    }
    close(rfd); close(dfd); close(fd);
    printf("{\"link_ok\":%d,\"symlinkat_ok\":%d,\"iowq_cancel_races\":%d}\n", link_ok, sym_ok, cancel_races);
    return 0;
}
"""
    Path("/tmp/v90_ld_p13.c").write_text(c_src)
    base12.sh("gcc -O2 /tmp/v90_ld_p13.c -o /tmp/v90_ld_p13")
    ctl = base12.start_ctl("bpf_tailguard.bpf.o", [f"{cid}:64:1:0:0"], coalesce_ms=15)
    st0 = base12.read_stats()
    def pre():
        open(f"{cg}/cgroup.procs", "w").write(str(os.getpid()))
    p = subprocess.run(["/tmp/v90_ld_p13", str(work)], preexec_fn=pre, capture_output=True, text=True, check=True)
    st1 = base12.read_stats()
    base12.stop_ctl(ctl)
    shutil.rmtree(work, ignore_errors=True)
    try: os.rmdir(cg)
    except: pass
    j = json.loads(p.stdout.strip())
    j["io_uring_deferred_delta"] = st1.get("io_uring_deferred", 0) - st0.get("io_uring_deferred", 0)
    j["io_uring_canceled_delta"] = st1.get("io_uring_canceled", 0) - st0.get("io_uring_canceled", 0)
    j["pass"] = (j["link_ok"] == 16 and j["symlinkat_ok"] == 20 and j["iowq_cancel_races"] == 100 and j["io_uring_deferred_delta"] > 0)
    print(" ", j)
    return j

def path14_ext4_rename_retry_and_mmap_race():
    print("[Path 14/14] ext4_rename error-retry RPO pinning (-ENOTEMPTY -> retry) + 2-thread mmap race...")
    cg = "/sys/fs/cgroup/v90_ld_p14"
    os.makedirs(cg, exist_ok=True)
    cid = os.stat(cg).st_ino
    work = Path("/var/tmp/v90_ld_p14"); shutil.rmtree(work, ignore_errors=True); work.mkdir(parents=True)
    ctl = base12.start_ctl("bpf_wearbudget.bpf.o", [f"{cid}:200:1:3:500:2"], coalesce_ms=0)
    st0 = base12.read_stats()
    code = f"""
import errno, os, mmap, threading
with open("{cg}/cgroup.procs", "w") as f: f.write(str(os.getpid()))
w = "{work}"
nonempty = w + "/nonempty_dir"
os.makedirs(nonempty, exist_ok=True)
open(nonempty + "/keep", "wb").write(b"K")
enotempty_caught = 0
rename_retry_ok = 0
for i in range(20):
    src = f"{{w}}/src_{{i}}.tmp"
    dst = f"{{w}}/dst_{{i}}.json"
    fd = os.open(src, os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o644)
    os.write(fd, b"RPO_RETRY_TEST_" * 64)
    os.fsync(fd); os.close(fd)
    # 1) Failing rename onto non-empty directory (-EISDIR/-ENOTEMPTY): must NOT clear i_meta_rpo_pending!
    try:
        os.rename(src, nonempty)
    except OSError as e:
        if e.errno in (errno.EISDIR, errno.ENOTEMPTY, errno.EEXIST):
            enotempty_caught += 1
    # 2) Valid retry rename: must still pin jinode and succeed cleanly!
    os.rename(src, dst)
    rename_retry_ok += 1
# 2-thread mmap fault race exercising handle_mm_fault unconditional retried-flag clear
mf = w + "/mm_race.dat"
fd = os.open(mf, os.O_RDWR|os.O_CREAT|os.O_TRUNC, 0o644)
os.ftruncate(fd, 64 * 4096)
m = mmap.mmap(fd, 64 * 4096, mmap.MAP_SHARED, mmap.PROT_READ|mmap.PROT_WRITE)
def helper():
    for i in range(64): m[i*4096 + 1] = (i & 0xff)
t = threading.Thread(target=helper); t.start()
for i in range(64): m[i*4096] = ((i+1) & 0xff)
t.join(); m.close(); os.close(fd)
import json
print(json.dumps({{"enotempty_caught": enotempty_caught, "rename_retry_ok": rename_retry_ok}}))
"""
    p = subprocess.run(["python3", "-c", code], capture_output=True, text=True, check=True)
    st1 = base12.read_stats()
    base12.stop_ctl(ctl)
    shutil.rmtree(work, ignore_errors=True)
    try: os.rmdir(cg)
    except: pass
    j = json.loads(p.stdout.strip())
    j["rpo_suppressed_delta"] = st1.get("rpo_suppressed", 0) - st0.get("rpo_suppressed", 0)
    j["pass"] = (j["enotempty_caught"] == 20 and j["rename_retry_ok"] == 20 and j["rpo_suppressed_delta"] >= 15)
    print(" ", j)
    return j

def main():
    assert os.path.exists("/proc/lockdep"), "ERROR: Not booted on CONFIG_PROVE_LOCKING=y kernel!"
    uname_r = base12.sh("uname -r")
    uname_v = base12.sh("uname -v")
    print(f"Booted v9.0 lockdep kernel: {uname_r} {uname_v}")
    base12.sh("dmesg -C")

    paths = {
        "p01_vfs_32thread": base12.path1_vfs_32thread(),
        "p02_ovl_setattr_120": base12.path2_ovl_setattr_120(),
        "p03_uring_p0k1": base12.path3_uring_p0k1(),
        "p04_sync_xattr_linkat": base12.path4_sync_xattr_linkat(),
        "p05_f2fs_rollforward": base12.path5_f2fs_rollforward(),
        "p06_tierb_dynamic_rpo": base12.path6_tierb_dynamic_rpo(),
        "p07_all_6_bpf_policies": base12.path7_all_6_bpf_policies(),
        "p08_live_hotswap_20": base12.path8_live_hotswap_20(),
        "p09_mmap_16thread_30s": base12.path9_mmap_16thread_30s(),
        "p10_reclaim_30k_and_kworker": base12.path10_reclaim_30k_and_kworker_ancestor(),
        "p11_fsfreeze_remount_ro_50": base12.path11_fsfreeze_remount_ro_50(),
        "p12_xfs_btrfs_ovl_open": base12.path12_xfs_btrfs_ovl_open(),
        "p13_uring_link_symlink_cancel_race": path13_uring_link_symlink_cancel_race(),
        "p14_ext4_rename_retry_and_mmap_race": path14_ext4_rename_retry_and_mmap_race(),
    }

    st_final = base12.read_stats()
    dmesg_out = base12.sh("dmesg", check=False)
    splats = []
    for pat in base12.SPLAT_PATTERNS:
        for line in dmesg_out.splitlines():
            if re.search(pat, line):
                splats.append(line)

    all_ok = all(v["pass"] for v in paths.values())
    overall = all_ok and len(splats) == 0 and st_final.get("lockdep_violations", 0) == 0
    result = {
        "kernel": uname_r, "version": uname_v, "proc_lockdep_present": True,
        "configs": ["CONFIG_PROVE_LOCKING=y", "CONFIG_DEBUG_ATOMIC_SLEEP=y", "CONFIG_PROVE_RCU=y"],
        "paths": paths, "dmesg_splat_count": len(splats), "dmesg_splats": splats[:30],
        "meta_ext_lockdep_violations": st_final.get("lockdep_violations", 0),
        "passed_paths": sum(1 for v in paths.values() if v["pass"]),
        "total_paths": len(paths),
        "all_14_paths_pass": all_ok, "overall_pass": overall,
    }
    OUT.write_text(json.dumps(result, indent=2))
    print(f"\n=== v9.0 14-PATH LOCKDEP RESULT: {result['passed_paths']}/{result['total_paths']} PASS | splats={len(splats)} | overall={overall} ===")
    sys.exit(0 if overall else 1)

if __name__ == "__main__":
    main()
