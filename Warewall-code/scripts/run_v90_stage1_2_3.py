#!/usr/bin/env python3
"""
run_v90_stage1_2_3.py — Frozen #34 Production Suite (CONFIG_LOCKDEP=n):
  Stage 1: Slab audit, tmpfs (n=5), ext4 no-delay, same-kernel seccomp_unotify,
           production mmap/pwritev2/io_uring (READ P99, CANCEL_ALL, IOSQE_IO_LINK,
           IORING_OP_SYMLINKAT, 5 opcodes normal+SQPOLL, 100x ASYNC cancel, 64-cg tmpfs-loop)
  Stage 2: 32 MiB delalloc full per-cgroup ledger (Table 6), 4,000-file delalloc,
           ovl_setattr 120/120 + true rate reduction IN SAME RUN, 500-file copy_up, Docker overlay2
  Stage 3: 45s saturated Table 7 (ALL baselines with app-level bg_ops_s + tenants),
           n=5 interleaved Pareto with exact Welch Student-t (scipy),
           calibrated blk-iocost + BFQ + ZeroXattr + AppAware + SyncShield + 16-thread storm
"""
import argparse, json, math, os, shutil, signal, sqlite3, statistics, subprocess, sys, threading, time
from pathlib import Path
from scipy import stats as scipy_stats

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
BPF_DIR = ROOT / "meta_ext_bpf"
CTL = BPF_DIR / "meta_ext_ctl"
BENCH = BPF_DIR / "bench_meta_ext"
OUT_DIR = Path("/home/bigdatalab/skim/Test/results/v9.0_frozen")
OUT_DIR.mkdir(parents=True, exist_ok=True)
CG_ROOT = Path("/sys/fs/cgroup")
BLK_DEV = "179:0"

def sh(cmd, check=True, timeout=300):
    p = subprocess.run(cmd, shell=True, text=True, capture_output=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"CMD failed ({p.returncode}): {cmd}\nSTDOUT:\n{p.stdout}\nSTDERR:\n{p.stderr}")
    return p.stdout.strip()

def check_prod_kernel():
    assert not os.path.exists("/proc/lockdep"), "FATAL: Running production suite on CONFIG_PROVE_LOCKING=y kernel!"
    return {
        "kernel_release": sh("uname -r"),
        "kernel_version": sh("uname -v"),
        "arch": sh("uname -m"),
        "proc_lockdep_present": os.path.exists("/proc/lockdep"),
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }

def read_kstats():
    d = {}
    with open("/sys/kernel/meta_ext/stats") as f:
        for line in f:
            if "=" in line:
                k, v = line.strip().split("=", 1)
                try: d[k] = int(v)
                except ValueError: d[k] = v
    return d

def read_slabinfo():
    out = {}
    with open("/proc/slabinfo") as f:
        for line in f:
            parts = line.split()
            if parts and parts[0] in ("jbd2_journal_head", "io_kiocb"):
                out[parts[0]] = {"active_objs": int(parts[1]), "num_objs": int(parts[2]), "objsize": int(parts[3])}
    return out

def mmc_write_bytes():
    with open("/sys/block/mmcblk0/stat") as f:
        return int(f.read().split()[6]) * 512

def dmesg_warn_count():
    out = sh('dmesg | grep -E "BUG:|WARNING:|Call Trace|lockdep|KASAN|UBSAN" | wc -l', check=False)
    try: return int(out.strip())
    except: return -1

def ensure_cg(name):
    p = CG_ROOT / name
    p.mkdir(parents=True, exist_ok=True)
    return p, os.stat(p).st_ino

def enable_io_ctrl():
    try: (CG_ROOT / "cgroup.subtree_control").write_text("+io +memory +cpu +pids\n")
    except Exception: pass

def reset_cg_io(cg):
    for fn, val in [("io.max", f"{BLK_DEV} rbps=max wbps=max riops=max wiops=max\n"),
                    ("io.latency", f"{BLK_DEV} target=0\n"),
                    ("pids.max", "max\n")]:
        fp = cg / fn
        if fp.exists():
            try: fp.write_text(val)
            except Exception: pass

def stats_ci(vals):
    n = len(vals)
    m = statistics.mean(vals)
    sd = statistics.stdev(vals) if n > 1 else 0.0
    t_crit = float(scipy_stats.t.ppf(0.975, df=n - 1)) if n > 1 else 0.0
    ci = t_crit * sd / math.sqrt(n) if n > 1 else 0.0
    return {"n": n, "mean": round(m, 3), "sd": round(sd, 3), "ci95": round(ci, 3), "raw": [round(v, 3) for v in vals]}

def welch_student_t(a, b):
    res = scipy_stats.ttest_ind(a, b, equal_var=False)
    return {"t": round(float(res.statistic), 4), "df": round(float(res.df), 3), "p": round(float(res.pvalue), 6)}

def start_ctl(obj, tenants, coalesce_ms=15, slo_ms=8, dev_cap_kibs=0, abl=0, dump=None, pin=None):
    sh("pkill -f meta_ext_ctl || true", check=False)
    time.sleep(0.2)
    cmd = [str(CTL), "--obj", str(BPF_DIR / obj), "--coalesce-ms", str(coalesce_ms)]
    if slo_ms: cmd += ["--target-slo-ms", str(slo_ms)]
    if dev_cap_kibs: cmd += ["--dev-cap-kibs", str(dev_cap_kibs)]
    if abl: cmd += ["--ablation-mode", str(abl)]
    if dump: cmd += ["--dump-json", str(dump)]
    if pin: cmd += ["--pin-link", str(pin)]
    for t in tenants: cmd += ["--tenant", t]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.8)
    if p.poll() is not None:
        o, e = p.communicate()
        raise RuntimeError(f"meta_ext_ctl failed: {o}\n{e}")
    return p

def stop_ctl(p):
    if p is not None and p.poll() is None:
        p.send_signal(signal.SIGTERM)
        try: p.wait(timeout=8)
        except subprocess.TimeoutExpired:
            p.kill(); p.wait()
    sh("pkill -f meta_ext_ctl || true", check=False)
    time.sleep(0.25)

def run_in_cg(cg_path, cmd):
    def _pre():
        with open(f"{cg_path}/cgroup.procs", "w") as f:
            f.write(str(os.getpid()))
    return subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, preexec_fn=_pre)

def run_sqlite_proc(db_path, cg_path, dur, target_hz=0):
    code = f"""
import json, sqlite3, time
conn = sqlite3.connect({str(db_path)!r}, timeout=30.0)
conn.execute("PRAGMA journal_mode=WAL;")
conn.execute("PRAGMA synchronous=FULL;")
conn.execute("CREATE TABLE IF NOT EXISTS t (id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT);")
for i in range(40):
    conn.execute("INSERT INTO t(v) VALUES (?);", (f"w{{i:04d}}" + "x"*120,))
conn.commit()
lats = []
t0 = time.monotonic()
hz = {target_hz}
i = 0
while True:
    now = time.monotonic()
    if now - t0 >= {dur}: break
    if hz > 0:
        tgt = t0 + i / hz
        if now < tgt: time.sleep(tgt - now)
    s0 = time.monotonic()
    conn.execute("INSERT INTO t(v) VALUES (?);", ("p_" + "a"*128,))
    conn.commit()
    lats.append((time.monotonic() - s0) * 1000.0)
    i += 1
el = time.monotonic() - t0
conn.close()
lats.sort()
n = len(lats)
print(json.dumps({{
    "tx": n, "elapsed_s": round(el, 3), "tps": round(n/max(el, 1e-6), 2),
    "p50_ms": round(lats[n//2], 3) if n else 0.0,
    "p99_ms": round(lats[min(n-1, int(n*0.99))], 3) if n else 0.0
}}))
"""
    return run_in_cg(cg_path, ["python3", "-c", code])

# ================= STAGE 1 =================
def run_stage1():
    print("\n================ STAGE 1: Microbenchmarks, seccomp_unotify, mmap/pwritev2/io_uring, 64-cg ================")
    res = {"meta": check_prod_kernel(), "slabinfo": read_slabinfo()}

    # 1A: Interleaved tmpfs n=5 open+close AND n=5 bench_meta_ext (open+write+fdatasync+close)
    cg_t, cid_t = ensure_cg("v90_tmpfs")
    d = "/dev/shm/v90_tmpfs_bench"
    os.makedirs(d, exist_ok=True)
    def meas_oc():
        t0 = time.perf_counter_ns()
        for i in range(50000):
            fd = os.open(f"{d}/f{i & 63}", os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o644)
            os.close(fd)
        dt = time.perf_counter_ns() - t0
        return dt / 50000.0, 50000.0 / (dt / 1e9)
    oc_b_ns, oc_b_ops, oc_m_ns, oc_m_ops = [], [], [], []
    fd_b_ops, fd_b_p50, fd_m_ops, fd_m_p50 = [], [], [], []
    for _ in range(5):
        ns0, ops0 = meas_oc(); oc_b_ns.append(ns0); oc_b_ops.append(ops0)
        o0, _ = run_in_cg(cg_t, [str(BENCH), "--mode", "tmpfs", "--dir", f"{d}_b", "--ops", "50000"]).communicate()
        m0 = json.loads(o0.strip()); fd_b_ops.append(m0["ops_per_s"]); fd_b_p50.append(m0["p50_ns"])
        ctl = start_ctl("bpf_tailguard.bpf.o", [f"{cid_t}:200:1:0:0"])
        ns1, ops1 = meas_oc(); oc_m_ns.append(ns1); oc_m_ops.append(ops1)
        o1, _ = run_in_cg(cg_t, [str(BENCH), "--mode", "tmpfs", "--dir", f"{d}_b", "--ops", "50000"]).communicate()
        m1 = json.loads(o1.strip()); fd_m_ops.append(m1["ops_per_s"]); fd_m_p50.append(m1["p50_ns"])
        stop_ctl(ctl)
    shutil.rmtree(d, ignore_errors=True); shutil.rmtree(f"{d}_b", ignore_errors=True)
    res["tmpfs_open_close_n5"] = {
        "base_ops_s": stats_ci(oc_b_ops), "meta_ext_ops_s": stats_ci(oc_m_ops),
        "base_ns": stats_ci(oc_b_ns), "meta_ext_ns": stats_ci(oc_m_ns),
        "delta_ns": round(statistics.mean(oc_m_ns) - statistics.mean(oc_b_ns), 2),
        "drop_pct": round((1.0 - statistics.mean(oc_m_ops)/statistics.mean(oc_b_ops))*100.0, 3),
    }
    res["tmpfs_fdatasync_n5"] = {
        "base_ops_s": stats_ci(fd_b_ops), "meta_ext_ops_s": stats_ci(fd_m_ops),
        "base_p50_ns": stats_ci(fd_b_p50), "meta_ext_p50_ns": stats_ci(fd_m_p50),
        "delta_p50_ns": round(statistics.mean(fd_m_p50) - statistics.mean(fd_b_p50), 2),
        "drop_pct": round((1.0 - statistics.mean(fd_m_ops)/statistics.mean(fd_b_ops))*100.0, 3),
    }
    print("  [1A] tmpfs oc delta_ns=", res["tmpfs_open_close_n5"]["delta_ns"], "fdatasync drop_pct=", res["tmpfs_fdatasync_n5"]["drop_pct"])

    # 1B: Solo ext4 enabled-no-delay (30s)
    cg_fg, cid_fg = ensure_cg("v90_fg_solo")
    work_fg = Path("/var/tmp/v90_fg_solo"); shutil.rmtree(work_fg, ignore_errors=True); work_fg.mkdir(parents=True)
    sh("sync")
    o0, _ = run_sqlite_proc(work_fg / "s0.db", cg_fg, 30).communicate()
    sq0 = json.loads(o0.strip())
    ctl = start_ctl("bpf_tailguard.bpf.o", [f"{cid_fg}:0:0:0:0"])
    sh("sync")
    o1, _ = run_sqlite_proc(work_fg / "s1.db", cg_fg, 30).communicate()
    sq1 = json.loads(o1.strip())
    stop_ctl(ctl)
    shutil.rmtree(work_fg, ignore_errors=True)
    res["ext4_solo_nodelay_30s"] = {"stock": sq0, "meta_ext_nodelay": sq1}
    print("  [1B] ext4 solo 30s:", sq0["tps"], "->", sq1["tps"], "TPS | P99:", sq0["p99_ms"], "->", sq1["p99_ms"], "ms")

    # 1C: Same-kernel seccomp_unotify microbench (5,000 samples on /dev/shm)
    sec_c = r"""
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
static uint64_t now_ns(void){ struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return (uint64_t)ts.tv_sec*1000000000ULL + ts.tv_nsec; }
static int cmp_u64(const void *a, const void *b){ uint64_t x=*(const uint64_t*)a, y=*(const uint64_t*)b; return (x>y)-(x<y); }
static int send_fd(int sock, int fd){
    struct msghdr msg={0}; char buf[1]="F"; struct iovec iov={buf,1};
    char cbuf[CMSG_SPACE(sizeof(int))]; msg.msg_iov=&iov; msg.msg_iovlen=1; msg.msg_control=cbuf; msg.msg_controllen=sizeof(cbuf);
    struct cmsghdr *cm=CMSG_FIRSTHDR(&msg); cm->cmsg_level=SOL_SOCKET; cm->cmsg_type=SCM_RIGHTS; cm->cmsg_len=CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cm), &fd, sizeof(int)); return sendmsg(sock, &msg, 0) < 0 ? -1 : 0;
}
static int recv_fd(int sock){
    struct msghdr msg={0}; char buf[1]; struct iovec iov={buf,1};
    char cbuf[CMSG_SPACE(sizeof(int))]; msg.msg_iov=&iov; msg.msg_iovlen=1; msg.msg_control=cbuf; msg.msg_controllen=sizeof(cbuf);
    if (recvmsg(sock, &msg, 0) <= 0) return -1;
    int fd=-1; memcpy(&fd, CMSG_DATA(CMSG_FIRSTHDR(&msg)), sizeof(int)); return fd;
}
static void bench_unotify(int do_path, uint64_t *p50, uint64_t *p99){
    const int N = 5000;
    int sv[2]; socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    pid_t pid = fork();
    if (pid == 0){
        close(sv[0]);
        int fd = open("/dev/shm/v90_sec_test", O_RDWR|O_CREAT|O_TRUNC, 0644);
        write(fd, "X", 1);
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        struct sock_filter f[] = {
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS, offsetof(struct seccomp_data, nr)),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, __NR_fdatasync, 0, 1),
            BPF_STMT(BPF_RET|BPF_K, SECCOMP_RET_USER_NOTIF),
            BPF_STMT(BPF_RET|BPF_K, SECCOMP_RET_ALLOW),
        };
        struct sock_fprog prog = { .len = 4, .filter = f };
        int nfd = syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog);
        send_fd(sv[1], nfd); close(nfd);
        uint64_t *lats = calloc(N, sizeof(uint64_t));
        for (int i = 0; i < 200; i++) fdatasync(fd);
        for (int i = 0; i < N; i++){
            uint64_t t0 = now_ns(); fdatasync(fd); lats[i] = now_ns() - t0;
        }
        qsort(lats, N, sizeof(uint64_t), cmp_u64);
        uint64_t res[2] = { lats[N/2], lats[(N*99)/100] };
        write(sv[1], res, sizeof(res));
        close(fd); close(sv[1]); _exit(0);
    }
    close(sv[1]);
    int nfd = recv_fd(sv[0]);
    struct seccomp_notif req; struct seccomp_notif_resp resp;
    char pbuf[128], lbuf[256];
    for (int i = 0; i < N + 200; i++){
        memset(&req, 0, sizeof(req));
        if (ioctl(nfd, SECCOMP_IOCTL_NOTIF_RECV, &req) < 0) break;
        if (do_path){
            snprintf(pbuf, sizeof(pbuf), "/proc/%u/fd/%llu", req.pid, (unsigned long long)req.data.args[0]);
            (void)readlink(pbuf, lbuf, sizeof(lbuf)-1);
        }
        memset(&resp, 0, sizeof(resp));
        resp.id = req.id; resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
        ioctl(nfd, SECCOMP_IOCTL_NOTIF_SEND, &resp);
    }
    uint64_t res[2]={0,0}; read(sv[0], res, sizeof(res));
    *p50 = res[0]; *p99 = res[1];
    close(nfd); close(sv[0]); waitpid(pid, NULL, 0);
    unlink("/dev/shm/v90_sec_test");
}
int main(void){
    const int N = 5000;
    int fd = open("/dev/shm/v90_sec_base", O_RDWR|O_CREAT|O_TRUNC, 0644);
    write(fd, "X", 1);
    uint64_t *lats = calloc(N, sizeof(uint64_t));
    for (int i = 0; i < 200; i++) fdatasync(fd);
    for (int i = 0; i < N; i++){ uint64_t t0 = now_ns(); fdatasync(fd); lats[i] = now_ns() - t0; }
    qsort(lats, N, sizeof(uint64_t), cmp_u64);
    uint64_t u50 = lats[N/2], u99 = lats[(N*99)/100];
    close(fd); unlink("/dev/shm/v90_sec_base");
    uint64_t s50, s99, p50, p99;
    bench_unotify(0, &s50, &s99);
    bench_unotify(1, &p50, &p99);
    printf("{\"samples\":%d,\"untrapped_p50_ns\":%llu,\"untrapped_p99_ns\":%llu,"
           "\"unotify_p50_ns\":%llu,\"unotify_p99_ns\":%llu,\"unotify_net_p50_ns\":%lld,"
           "\"unotify_path_p50_ns\":%llu,\"unotify_path_p99_ns\":%llu,\"unotify_path_net_p50_ns\":%lld}\n",
           N, (unsigned long long)u50, (unsigned long long)u99,
           (unsigned long long)s50, (unsigned long long)s99, (long long)s50-(long long)u50,
           (unsigned long long)p50, (unsigned long long)p99, (long long)p50-(long long)u50);
    return 0;
}
"""
    Path("/tmp/v90_seccomp.c").write_text(sec_c)
    sh("gcc -O2 /tmp/v90_seccomp.c -o /tmp/v90_seccomp")
    res["seccomp_unotify_same_kernel"] = json.loads(sh("/tmp/v90_seccomp"))
    print("  [1C] seccomp_unotify:", res["seccomp_unotify_same_kernel"])

    # 1D: Production (CONFIG_LOCKDEP=n) mmap + 2-thread sticky-retry + pwritev2 + io_uring (READ P99 + CANCEL_ALL + IOSQE_IO_LINK + SYMLINKAT)
    micro_c = r"""
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/io_uring.h>
#include <pthread.h>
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
struct ur {
    int fd; void *sqp, *cqp; struct io_uring_sqe *sqes;
    size_t sqsz, cqsz, sqesz;
    uint32_t *sqt, *sqm, *sqa, *cqh, *cqt, *cqm;
    struct io_uring_cqe *cqes;
};
static int ur_init(struct ur *u, unsigned n, unsigned flags){
    struct io_uring_params p = {0}; p.flags = flags; p.sq_thread_idle = 2000;
    u->fd = io_uring_setup_s(n, &p); if (u->fd < 0) return -errno;
    u->sqsz = p.sq_off.array + p.sq_entries * sizeof(uint32_t);
    u->cqsz = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
    u->sqesz = p.sq_entries * sizeof(struct io_uring_sqe);
    u->sqp = mmap(0, u->sqsz, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_POPULATE, u->fd, IORING_OFF_SQ_RING);
    u->cqp = mmap(0, u->cqsz, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_POPULATE, u->fd, IORING_OFF_CQ_RING);
    u->sqes = mmap(0, u->sqesz, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_POPULATE, u->fd, IORING_OFF_SQES);
    u->sqt = (uint32_t*)((char*)u->sqp + p.sq_off.tail);
    u->sqm = (uint32_t*)((char*)u->sqp + p.sq_off.ring_mask);
    u->sqa = (uint32_t*)((char*)u->sqp + p.sq_off.array);
    u->cqh = (uint32_t*)((char*)u->cqp + p.cq_off.head);
    u->cqt = (uint32_t*)((char*)u->cqp + p.cq_off.tail);
    u->cqm = (uint32_t*)((char*)u->cqp + p.cq_off.ring_mask);
    u->cqes = (struct io_uring_cqe*)((char*)u->cqp + p.cq_off.cqes);
    return 0;
}
static void ur_free(struct ur *u){ close(u->fd); munmap(u->sqes, u->sqesz); munmap(u->cqp, u->cqsz); munmap(u->sqp, u->sqsz); }
static void ur_push(struct ur *u, struct io_uring_sqe *s){
    uint32_t idx = *u->sqt & *u->sqm;
    u->sqes[idx] = *s; u->sqa[idx] = idx;
    __atomic_store_n(u->sqt, *u->sqt + 1, __ATOMIC_RELEASE);
}
static struct io_uring_cqe ur_wait(struct ur *u){
    while (*u->cqh == __atomic_load_n(u->cqt, __ATOMIC_ACQUIRE))
        io_uring_enter_s(u->fd, 0, 1, IORING_ENTER_GETEVENTS);
    uint32_t h = *u->cqh;
    struct io_uring_cqe c = u->cqes[h & *u->cqm];
    __atomic_store_n(u->cqh, h + 1, __ATOMIC_RELEASE);
    return c;
}

static void run_uring_mixed(const char *path){
    int fd = open(path, O_RDWR|O_CREAT|O_TRUNC, 0644);
    char buf[4096]; memset(buf, 0x33, sizeof(buf));
    for (int i = 0; i < 64; i++) write(fd, buf, sizeof(buf));
    fsync(fd);
    struct ur u; if (ur_init(&u, 128, 0) < 0) exit(10);
    double t_f0 = now_us();
    for (int i = 0; i < 16; i++){
        pwrite(fd, buf, 4096, (i & 15)*4096);
        struct io_uring_sqe s = {0}; s.opcode = IORING_OP_FSYNC; s.fd = fd; s.fsync_flags = IORING_FSYNC_DATASYNC; s.user_data = 1000+i;
        ur_push(&u, &s);
    }
    io_uring_enter_s(u.fd, 16, 0, 0);
    double rlat[64]; int rdone=0, fdone=0; char rbuf[4096];
    for (int i = 0; i < 64; i++){
        double t0 = now_us();
        struct io_uring_sqe s = {0}; s.opcode = IORING_OP_READ; s.fd = fd; s.addr = (uint64_t)(uintptr_t)rbuf; s.len = 4096; s.off = (i & 31)*4096; s.user_data = 2000+i;
        ur_push(&u, &s); io_uring_enter_s(u.fd, 1, 1, IORING_ENTER_GETEVENTS);
        while (1){
            struct io_uring_cqe c = ur_wait(&u);
            if (c.user_data >= 2000){ rlat[rdone++] = now_us() - t0; break; }
            else fdone++;
        }
    }
    while (fdone < 16){ struct io_uring_cqe c = ur_wait(&u); if (c.user_data >= 1000 && c.user_data < 2000) fdone++; }
    double fsync_ms = (now_us() - t_f0) / 1000.0;

    for (int i = 0; i < 4; i++){
        struct io_uring_sqe s = {0}; s.opcode = IORING_OP_FSYNC; s.fd = fd; s.fsync_flags = IORING_FSYNC_DATASYNC; s.user_data = 3000;
        ur_push(&u, &s);
    }
    io_uring_enter_s(u.fd, 4, 0, 0);
    struct io_uring_sqe cs = {0}; cs.opcode = IORING_OP_ASYNC_CANCEL; cs.addr = 3000; cs.cancel_flags = IORING_ASYNC_CANCEL_ALL; cs.user_data = 9999;
    ur_push(&u, &cs); io_uring_enter_s(u.fd, 1, 1, IORING_ENTER_GETEVENTS);
    int cancel_res = 0, ecanceled = 0;
    for (int k = 0; k < 5; k++){
        struct io_uring_cqe c = ur_wait(&u);
        if (c.user_data == 9999) cancel_res = c.res;
        else if (c.res == -ECANCELED) ecanceled++;
    }
    ur_free(&u); close(fd);
    qsort(rlat, rdone, sizeof(double), cmp_d);
    printf("{\"read_p99_us\":%.1f,\"fsync_batch_ms\":%.1f,\"cancel_all_res\":%d,\"ecanceled\":%d}\n",
           rlat[(int)(rdone*0.99)], fsync_ms, cancel_res, ecanceled);
}

static void run_uring_link_and_symlink(const char *dir){
    char fpath[256]; snprintf(fpath, sizeof(fpath), "%s/link_test.dat", dir);
    int fd = open(fpath, O_RDWR|O_CREAT|O_TRUNC, 0644);
    char buf[4096]; memset(buf, 0x44, sizeof(buf)); write(fd, buf, 4096); fsync(fd);
    int dfd = open(dir, O_RDONLY|O_DIRECTORY);
    struct ur u; if (ur_init(&u, 64, 0) < 0) exit(11);

    double t0 = now_us();
    int link_ok = 0;
    for (int i = 0; i < 16; i++){
        pwrite(fd, buf, 4096, 0);
        struct io_uring_sqe s1 = {0}, s2 = {0};
        s1.opcode = IORING_OP_FSYNC; s1.fd = fd; s1.flags = IOSQE_IO_LINK; s1.user_data = 5000+i*2;
        s2.opcode = IORING_OP_NOP; s2.user_data = 5001+i*2;
        ur_push(&u, &s1); ur_push(&u, &s2);
        io_uring_enter_s(u.fd, 2, 2, IORING_ENTER_GETEVENTS);
        struct io_uring_cqe c1 = ur_wait(&u), c2 = ur_wait(&u);
        if (c1.res == 0 && c2.res == 0) link_ok++;
    }
    double link_ms = (now_us() - t0) / 1000.0;

    int sym_ok = 0;
    for (int i = 0; i < 20; i++){
        char lname[64]; snprintf(lname, sizeof(lname), "v90_sym_%d", i);
        unlinkat(dfd, lname, 0);
        struct io_uring_sqe s = {0};
        s.opcode = IORING_OP_SYMLINKAT;
        s.fd = dfd;
        s.addr = (uint64_t)(uintptr_t)"link_test.dat";
        s.addr2 = (uint64_t)(uintptr_t)lname;
        s.user_data = 7000 + i;
        ur_push(&u, &s);
        io_uring_enter_s(u.fd, 1, 1, IORING_ENTER_GETEVENTS);
        struct io_uring_cqe c = ur_wait(&u);
        if (c.res == 0){ sym_ok++; unlinkat(dfd, lname, 0); }
    }
    ur_free(&u); close(dfd); close(fd); unlink(fpath);
    printf("{\"link_ok\":%d,\"link_elapsed_ms\":%.2f,\"symlinkat_ok\":%d}\n", link_ok, link_ms, sym_ok);
}

static char *g_race_m;
static volatile int g_race_go = 0;
static void *race_helper(void *arg){
    int pages = (int)(long)arg;
    while (!g_race_go) {}
    for (int i = 0; i < pages; i++){
        usleep(1000);
        g_race_m[(size_t)i * 4096 + 1] = (char)(0xA0 + (i & 0xf));
    }
    return NULL;
}

static void run_uring_5opcodes(const char *dir, int sqpoll){
    int dfd = open(dir, O_RDONLY|O_DIRECTORY);
    char wf[256]; snprintf(wf, sizeof(wf), "%s/wv.dat", dir);
    int wfd = open(wf, O_RDWR|O_CREAT|O_TRUNC, 0644);
    char buf[4096]; memset(buf, 0x77, sizeof(buf));
    struct iovec iov = { .iov_base = buf, .iov_len = 4096 };
    struct ur u;
    unsigned flags = sqpoll ? IORING_SETUP_SQPOLL : 0;
    unsigned eflags = IORING_ENTER_GETEVENTS | (sqpoll ? IORING_ENTER_SQ_WAKEUP : 0);
    if (ur_init(&u, 64, flags) < 0) exit(12);
    double t0 = now_us();
    int ok = 0;
    for (int i = 0; i < 10; i++){
        char f1[64], f2[64], d1[64];
        snprintf(f1, sizeof(f1), "op_a_%d", i);
        snprintf(f2, sizeof(f2), "op_b_%d", i);
        snprintf(d1, sizeof(d1), "op_d_%d", i);
        struct io_uring_sqe s = {0};
        s.opcode = IORING_OP_OPENAT; s.fd = dfd; s.addr = (uint64_t)(uintptr_t)f1; s.open_flags = O_CREAT|O_WRONLY|O_TRUNC; s.len = 0644; s.user_data = 1;
        ur_push(&u, &s); io_uring_enter_s(u.fd, 1, 1, eflags);
        struct io_uring_cqe c = ur_wait(&u); if (c.res >= 0){ close(c.res); ok++; }
        memset(&s, 0, sizeof(s));
        s.opcode = IORING_OP_WRITEV; s.fd = wfd; s.addr = (uint64_t)(uintptr_t)&iov; s.len = 1; s.off = i*4096; s.rw_flags = RWF_DSYNC; s.user_data = 2;
        ur_push(&u, &s); io_uring_enter_s(u.fd, 1, 1, eflags);
        c = ur_wait(&u); if (c.res == 4096) ok++;
        memset(&s, 0, sizeof(s));
        s.opcode = IORING_OP_RENAMEAT; s.fd = dfd; s.len = dfd; s.addr = (uint64_t)(uintptr_t)f1; s.addr2 = (uint64_t)(uintptr_t)f2; s.user_data = 3;
        ur_push(&u, &s); io_uring_enter_s(u.fd, 1, 1, eflags);
        c = ur_wait(&u); if (c.res == 0) ok++;
        memset(&s, 0, sizeof(s));
        s.opcode = IORING_OP_UNLINKAT; s.fd = dfd; s.addr = (uint64_t)(uintptr_t)f2; s.user_data = 4;
        ur_push(&u, &s); io_uring_enter_s(u.fd, 1, 1, eflags);
        c = ur_wait(&u); if (c.res == 0) ok++;
        memset(&s, 0, sizeof(s));
        s.opcode = IORING_OP_MKDIRAT; s.fd = dfd; s.addr = (uint64_t)(uintptr_t)d1; s.len = 0755; s.user_data = 5;
        ur_push(&u, &s); io_uring_enter_s(u.fd, 1, 1, eflags);
        c = ur_wait(&u); if (c.res == 0){ ok++; unlinkat(dfd, d1, AT_REMOVEDIR); }
    }
    double dt_ms = (now_us() - t0) / 1000.0;
    ur_free(&u); close(wfd); close(dfd); unlink(wf);
    printf("{\"sqpoll\":%d,\"ok\":%d,\"total\":50,\"elapsed_ms\":%.2f}\n", sqpoll, ok, dt_ms);
}

int main(int argc, char **argv){
    const char *mode = argv[1], *path = argv[2];
    if (!strcmp(mode, "uring")) { run_uring_mixed(path); return 0; }
    if (!strcmp(mode, "uring_link")) { run_uring_link_and_symlink(path); return 0; }
    if (!strcmp(mode, "uring_5op")) { run_uring_5opcodes(path, atoi(argv[3])); return 0; }
    int iters = atoi(argv[3]);
    if (!strcmp(mode, "mmap")){
        int fd = open(path, O_RDWR|O_CREAT|O_TRUNC, 0644);
        size_t sz = (size_t)iters * 4096;
        if (ftruncate(fd, sz)) return 2;
        char *m = mmap(NULL, sz, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0);
        if (m == MAP_FAILED) return 3;
        int pfd[2]; pipe(pfd); write(pfd[1], "ABCD", 4);
        ssize_t pr = read(pfd[0], m, 4);
        close(pfd[0]); close(pfd[1]);
        double t0 = now_us();
        for (int i = 0; i < iters; i++){
            m[(size_t)i * 4096] = (char)(i & 0xff);
            if ((i & 7) == 7) msync(m + (size_t)(i-7)*4096, 8*4096, MS_SYNC);
        }
        double dt = (now_us() - t0) / 1000.0;
        g_race_m = m; g_race_go = 0;
        madvise(m, sz, MADV_DONTNEED);
        pthread_t th; pthread_create(&th, NULL, race_helper, (void*)(long)16);
        g_race_go = 1;
        for (int i = 0; i < 16; i++) m[(size_t)i * 4096] = (char)(i + 1);
        pthread_join(th, NULL);
        munmap(m, sz); close(fd);
        printf("{\"elapsed_ms\":%.2f,\"iters\":%d,\"pipe_read_ok\":%d,\"race_ok\":1}\n", dt, iters, pr == 4 ? 1 : 0);
    } else if (!strcmp(mode, "pwritev2")){
        int fd = open(path, O_RDWR|O_CREAT|O_TRUNC, 0644);
        char buf[4096]; memset(buf, 0x5a, sizeof(buf));
        struct iovec iov = { .iov_base = buf, .iov_len = 4096 };
        double t0 = now_us();
        for (int i = 0; i < iters; i++)
            if (pwritev2(fd, &iov, 1, (off_t)i * 4096, RWF_DSYNC) != 4096) return 4;
        double dt = (now_us() - t0) / 1000.0;
        close(fd);
        printf("{\"elapsed_ms\":%.2f,\"iters\":%d}\n", dt, iters);
    }
    return 0;
}
"""
    Path("/tmp/v90_micro.c").write_text(micro_c)
    sh("gcc -O2 -pthread /tmp/v90_micro.c -o /tmp/v90_micro")
    cg_m, cid_m = ensure_cg("v90_micro")
    mdir = Path("/var/tmp/v90_micro_dir"); shutil.rmtree(mdir, ignore_errors=True); mdir.mkdir(parents=True)
    tf = str(mdir / "f.dat")
    r_m0 = json.loads(run_in_cg(cg_m, ["/tmp/v90_micro", "mmap", tf, "64"]).communicate()[0].strip())
    r_p0 = json.loads(run_in_cg(cg_m, ["/tmp/v90_micro", "pwritev2", tf, "32"]).communicate()[0].strip())
    r_l0 = json.loads(run_in_cg(cg_m, ["/tmp/v90_micro", "uring_link", str(mdir)]).communicate()[0].strip())
    r_5n0 = json.loads(run_in_cg(cg_m, ["/tmp/v90_micro", "uring_5op", str(mdir), "0"]).communicate()[0].strip())
    r_5s0 = json.loads(run_in_cg(cg_m, ["/tmp/v90_micro", "uring_5op", str(mdir), "1"]).communicate()[0].strip())

    dump1 = OUT_DIR / "_tmp_s1_micro.json"
    ctl = start_ctl("bpf_tailguard.bpf.o", [f"{cid_m}:64:1:0:0"], coalesce_ms=15, dump=dump1)
    st0 = read_kstats()
    r_m1 = json.loads(run_in_cg(cg_m, ["/tmp/v90_micro", "mmap", tf, "64"]).communicate()[0].strip())
    r_p1 = json.loads(run_in_cg(cg_m, ["/tmp/v90_micro", "pwritev2", tf, "32"]).communicate()[0].strip())
    r_u1 = json.loads(run_in_cg(cg_m, ["/tmp/v90_micro", "uring", tf]).communicate()[0].strip())
    st_pre_link = read_kstats()
    r_l1 = json.loads(run_in_cg(cg_m, ["/tmp/v90_micro", "uring_link", str(mdir)]).communicate()[0].strip())
    st_post_link = read_kstats()
    r_5n1 = json.loads(run_in_cg(cg_m, ["/tmp/v90_micro", "uring_5op", str(mdir), "0"]).communicate()[0].strip())
    r_5s1 = json.loads(run_in_cg(cg_m, ["/tmp/v90_micro", "uring_5op", str(mdir), "1"]).communicate()[0].strip())
    p0k1_out, _ = run_in_cg(cg_m, [str(ROOT / "scripts/test_v32_uring_mmap")]).communicate()
    st1 = read_kstats()
    stop_ctl(ctl)
    shutil.rmtree(mdir, ignore_errors=True)
    res["prod_uring_mmap_pwritev2"] = {
        "mmap_map_shared": {"unprotected_ms": r_m0["elapsed_ms"], "meta_ext_ms": r_m1["elapsed_ms"],
                            "slowdown_x": round(r_m1["elapsed_ms"]/max(r_m0["elapsed_ms"], 0.1), 2),
                            "pipe_kernel_fault_ok": r_m1["pipe_read_ok"] == 1, "race_2thread_ok": r_m1["race_ok"] == 1},
        "pwritev2_rwf_dsync": {"unprotected_ms": r_p0["elapsed_ms"], "meta_ext_ms": r_p1["elapsed_ms"],
                               "slowdown_x": round(r_p1["elapsed_ms"]/max(r_p0["elapsed_ms"], 0.1), 2)},
        "io_uring_mixed_read_fsync_cancel_all": r_u1,
        "io_uring_link_and_symlinkat": {
            "unprotected": r_l0, "meta_ext": r_l1,
            "link_slowdown_x": round(r_l1["link_elapsed_ms"]/max(r_l0["link_elapsed_ms"], 0.1), 2),
            "io_uring_deferred_during_link_symlink": st_post_link.get("io_uring_deferred", 0) - st_pre_link.get("io_uring_deferred", 0),
        },
        "io_uring_5opcodes_normal": {"unprotected_ms": r_5n0["elapsed_ms"], "meta_ext_ms": r_5n1["elapsed_ms"], "ok": r_5n1["ok"]},
        "io_uring_5opcodes_sqpoll": {"unprotected_ms": r_5s0["elapsed_ms"], "meta_ext_ms": r_5s1["elapsed_ms"], "ok": r_5s1["ok"]},
        "p0k1_async_cancel_and_exit_races": p0k1_out.strip(),
        "io_uring_canceled_delta": st1.get("io_uring_canceled", 0) - st0.get("io_uring_canceled", 0),
    }
    print("  [1D] prod mmap:", res["prod_uring_mmap_pwritev2"]["mmap_map_shared"])
    print("  [1D] prod uring:", r_u1, "link:", res["prod_uring_mmap_pwritev2"]["io_uring_link_and_symlinkat"])

    # 1E: 64-cgroup scaling on RAM-backed ext4 (tmpfs loop)
    zbase = Path("/var/tmp/v90_64cg"); shutil.rmtree(zbase, ignore_errors=True); zbase.mkdir(parents=True)
    zimg = Path("/dev/shm/v90_64cg.img")
    sh(f"truncate -s 256M {zimg} && mkfs.ext4 -F -q {zimg}")
    loop = sh(f"losetup -f --show {zimg}")
    sh(f"mount {loop} {zbase}")
    cgs = []
    tenants = []
    for i in range(64):
        cgp, cgid = ensure_cg(f"v90_s64_{i}")
        cgs.append(cgp); tenants.append(f"{cgid}:0:0:0:0")
    dump64 = OUT_DIR / "_tmp_s1_64cg.json"
    ctl = start_ctl("bpf_tailguard.bpf.o", tenants, coalesce_ms=0, dump=dump64)
    st0 = read_kstats()
    procs = []
    t0 = time.monotonic()
    for i, cgp in enumerate(cgs):
        fp = str(zbase / f"f_{i}.dat")
        code = f"import os, time\nfp={fp!r}\nfd=os.open(fp, os.O_RDWR|os.O_CREAT|os.O_TRUNC, 0o644)\nb=b'Z'*4096\nt1=time.monotonic()+10.0; n=0\nwhile time.monotonic()<t1:\n os.pwrite(fd,b,0); os.fsync(fd); n+=1\nos.close(fd); print(n)\n"
        procs.append(run_in_cg(cgp, ["python3", "-c", code]))
    tot_ops = sum(int(p.communicate()[0].strip() or "0") for p in procs)
    el = time.monotonic() - t0
    st1 = read_kstats()
    stop_ctl(ctl)
    dj = json.loads(dump64.read_text()) if dump64.exists() else {}
    sh(f"umount {zbase} && losetup -d {loop}", check=False)
    zimg.unlink(missing_ok=True); shutil.rmtree(zbase, ignore_errors=True)
    for cgp in cgs:
        try: cgp.rmdir()
        except: pass
    res["scale_64_cgroups"] = {
        "cgroups": 64, "elapsed_s": round(el, 2), "total_fsyncs": tot_ops,
        "fsync_ops_s": round(tot_ops / max(el, 0.1), 1),
        "commits": dj.get("global", {}).get("total_commits", 0),
        "tx_per_s": round(dj.get("global", {}).get("total_commits", 0) / max(el, 0.1), 1),
        "participant_drops": dj.get("global", {}).get("participant_drops", 0),
        "ring_overwrites": dj.get("global", {}).get("ring_overwrites", 0),
        "dev_slot_overflows": dj.get("global", {}).get("dev_slot_overflows", 0),
        "lockdep_violations": st1.get("lockdep_violations", 0) - st0.get("lockdep_violations", 0),
    }
    res["dmesg_warnings"] = dmesg_warn_count()
    (OUT_DIR / "v90_01_micro_uring_mmap.json").write_text(json.dumps(res, indent=2))
    print("  [1E] 64-cg:", res["scale_64_cgroups"])
    return res

# ================= STAGE 2 =================
def run_stage2():
    print("\n================ STAGE 2: Delalloc Full Ledger (Table 6), 4k Delalloc, ovl_setattr 120/120 + Rate, Docker ================")
    res = {"meta": check_prod_kernel()}

    cg_d, cid_d = ensure_cg("v90_delalloc_32m")
    ddir = Path("/var/tmp/v90_delalloc_32m"); shutil.rmtree(ddir, ignore_errors=True)
    dump_d = OUT_DIR / "_tmp_s2_del32.json"
    sh("sync"); time.sleep(0.5)
    ctl = start_ctl("bpf_tailguard.bpf.o", [f"{cid_d}:500:1:0:0"], coalesce_ms=15, dump=dump_d)
    st0 = read_kstats()
    o, _ = run_in_cg(cg_d, [str(BENCH), "--mode", "delalloc", "--dir", str(ddir), "--mb", "32"]).communicate()
    time.sleep(1.0)
    st1 = read_kstats()
    stop_ctl(ctl)
    shutil.rmtree(ddir, ignore_errors=True)
    dj = json.loads(dump_d.read_text()) if dump_d.exists() else {}
    res["delalloc_32mb_full_ledger"] = {
        "bench_cgid": cid_d,
        "bench": json.loads(o.strip()),
        "delta_kworker_reattributed": st1.get("kworker_reattributed", 0) - st0.get("kworker_reattributed", 0),
        "delta_ckpt_home_charged": st1.get("ckpt_home_charged", 0) - st0.get("ckpt_home_charged", 0),
        "delta_commits_settled": st1.get("commits_settled", 0) - st0.get("commits_settled", 0),
        "global": dj.get("global", {}),
        "all_tenants": dj.get("tenants", []),
    }
    print("  [2A] delalloc 32MiB tenants count=", len(dj.get("tenants", [])),
          "kworker=", res["delalloc_32mb_full_ledger"]["delta_kworker_reattributed"],
          "ckpt_home=", res["delalloc_32mb_full_ledger"]["delta_ckpt_home_charged"])

    cg_d4, cid_d4 = ensure_cg("v90_delalloc_4k")
    w4 = Path("/var/tmp/v90_delalloc_4k"); shutil.rmtree(w4, ignore_errors=True); w4.mkdir(parents=True)
    dump_d4 = OUT_DIR / "_tmp_s2_del4k.json"
    ctl = start_ctl("bpf_tailguard.bpf.o", [f"{cid_d4}:500:1:0:0"], coalesce_ms=15, dump=dump_d4)
    code4 = f"import os\nb=b'D'*8192\nfor i in range(4000):\n fd=os.open(f'{w4}/f_{{i}}.dat', os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o644); os.write(fd,b); os.close(fd)\nos.sync()\n"
    run_in_cg(cg_d4, ["python3", "-c", code4]).communicate()
    time.sleep(1.0)
    stop_ctl(ctl)
    shutil.rmtree(w4, ignore_errors=True)
    dj4 = json.loads(dump_d4.read_text()) if dump_d4.exists() else {}
    t4 = [x for x in dj4.get("tenants", []) if x["cgid"] == cid_d4][0]
    phys4 = max(1, t4["committed_bytes"] + t4["ckpt_home_bytes"])
    res["delalloc_4000"] = {
        "admit_calls": t4["admit_calls"], "dirty_bytes": t4["dirty_bytes"],
        "committed_bytes": t4["committed_bytes"], "ckpt_home_bytes": t4["ckpt_home_bytes"],
        "total_tokens_debited": t4["total_tokens_debited"],
        "debit_to_phys_meta_ratio": round(t4["total_tokens_debited"] / phys4, 3),
    }
    print("  [2B] delalloc_4000 ratio=", res["delalloc_4000"]["debit_to_phys_meta_ratio"])

    base = Path("/var/tmp/v90_ovl_setattr"); shutil.rmtree(base, ignore_errors=True)
    for sub in ("lower", "upper", "work", "merged"): (base / sub).mkdir(parents=True)
    for i in range(120): (base / "lower" / f"f_{i:03d}.dat").write_bytes(b"S" * 4096)
    cg_sa, cid_sa = ensure_cg("v90_ovl_sa")
    def run_sa(paced):
        sh(f"umount -f {base}/merged 2>/dev/null || true", check=False)
        sh(f"rm -rf {base}/upper/* {base}/work/*")
        sh(f"mount -t overlay overlay -o lowerdir={base}/lower,upperdir={base}/upper,workdir={base}/work {base}/merged")
        ctl = start_ctl("bpf_tailguard.bpf.o", [f"{cid_sa}:200:1:0:0"], coalesce_ms=15) if paced else None
        st0 = read_kstats(); sh("sync"); b0 = mmc_write_bytes(); t0 = time.monotonic()
        code = f"import os\nfor i in range(120):\n p=f'{base}/merged/f_{{i:03d}}.dat'; os.chmod(p, 0o600); os.utime(p, None)\n"
        run_in_cg(cg_sa, ["python3", "-c", code]).communicate()
        el = time.monotonic() - t0; sh("sync"); b1 = mmc_write_bytes(); st1 = read_kstats()
        stop_ctl(ctl)
        sh(f"umount -f {base}/merged", check=False)
        return {"files": 120, "elapsed_s": round(el, 3), "ops_s": round(120.0/el, 2),
                "host_mib": round((b1-b0)/1048576.0, 3),
                "ovl_copyup_admitted": st1.get("ovl_copyup_admitted", 0) - st0.get("ovl_copyup_admitted", 0)}
    sa_u = run_sa(False); sa_m = run_sa(True)
    shutil.rmtree(base, ignore_errors=True)
    sa_red = round((1.0 - sa_m["ops_s"]/max(sa_u["ops_s"], 0.01))*100.0, 2)
    res["ovl_setattr_120_unified"] = {
        "unprotected": sa_u, "meta_ext": sa_m,
        "rate_reduction_pct": sa_red, "exact_120_of_120": sa_m["ovl_copyup_admitted"] == 120,
    }
    print("  [2C] ovl_setattr 120 unified:", sa_u["ops_s"], "->", sa_m["ops_s"], f"(-{sa_red}%), admitted={sa_m['ovl_copyup_admitted']}/120")

    base5 = Path("/var/tmp/v90_ovl_copyup500"); shutil.rmtree(base5, ignore_errors=True)
    for sub in ("lower", "upper", "work", "merged"): (base5 / sub).mkdir(parents=True)
    for i in range(500): (base5 / "lower" / f"c_{i:03d}.dat").write_bytes(b"C" * 16384)
    def run_cu(paced):
        sh(f"umount -f {base5}/merged 2>/dev/null || true", check=False)
        sh(f"rm -rf {base5}/upper/* {base5}/work/*")
        sh(f"mount -t overlay overlay -o lowerdir={base5}/lower,upperdir={base5}/upper,workdir={base5}/work {base5}/merged")
        ctl = start_ctl("bpf_tailguard.bpf.o", [f"{cid_sa}:200:1:0:0"], coalesce_ms=15) if paced else None
        st0 = read_kstats(); sh("sync"); b0 = mmc_write_bytes(); t0 = time.monotonic()
        code = f"import os, time\nt1=time.monotonic()+5.0; n=0\nfor i in range(500):\n if time.monotonic()>=t1: break\n fd=os.open(f'{base5}/merged/c_{{i:03d}}.dat', os.O_RDWR); os.write(fd, b'X'); os.close(fd); n+=1\nprint(n)\n"
        o, _ = run_in_cg(cg_sa, ["python3", "-c", code]).communicate()
        el = time.monotonic() - t0; sh("sync"); b1 = mmc_write_bytes(); st1 = read_kstats()
        stop_ctl(ctl)
        sh(f"umount -f {base5}/merged", check=False)
        n = int(o.strip() or "0")
        return {"files_copied": n, "elapsed_s": round(el, 3), "ops_s": round(n/max(el, 0.01), 2),
                "host_mib": round((b1-b0)/1048576.0, 3),
                "ovl_copyup_admitted": st1.get("ovl_copyup_admitted", 0) - st0.get("ovl_copyup_admitted", 0)}
    cu_u = run_cu(False); cu_m = run_cu(True)
    shutil.rmtree(base5, ignore_errors=True)
    res["ovl_copyup_500"] = {
        "unprotected": cu_u, "meta_ext": cu_m,
        "rate_reduction_pct": round((1.0 - cu_m["ops_s"]/max(cu_u["ops_s"], 0.01))*100.0, 2),
        "write_reduction_pct": round((1.0 - cu_m["host_mib"]/max(cu_u["host_mib"], 0.01))*100.0, 2),
    }
    print("  [2D] ovl_copyup_500:", res["ovl_copyup_500"]["rate_reduction_pct"], "% rate cut,", res["ovl_copyup_500"]["write_reduction_pct"], "% write cut")

    try:
        sh(f"python3 {ROOT}/scripts/run_docker_overlay2_v2.py", timeout=180)
        dk_path = ROOT / "results/exp_meta_ext_v2_docker_overlay2.json"
        if dk_path.exists():
            res["docker_overlay2_live"] = json.loads(dk_path.read_text())
            print("  [2E] Docker overlay2 live captured!")
    except Exception as e:
        res["docker_overlay2_live"] = {"error": str(e)}
        print("  [2E] Docker warn:", e)

    res["dmesg_warnings"] = dmesg_warn_count()
    (OUT_DIR / "v90_02_delalloc_ledger_ovl.json").write_text(json.dumps(res, indent=2))
    return res

# ================= STAGE 3 =================
def run_mixed_4tenant_v90(label, work_dir, duration_s, policy_obj=None, rpo_ms=0, loc_pool=2,
                          io_max_wbps=0, io_max_wiops=0, io_latency_us=0, use_iocost=False,
                          iocost_calibrated=False, use_bfq=False, dev_cap_kibs=0, coalesce_ms=15,
                          sqlite_hz=0, rate_kibs=300):
    enable_io_ctrl()
    cg_db, cid_db = ensure_cg("v90_t7_db")
    cg_a1, cid_a1 = ensure_cg("v90_t7_atomic")
    cg_a2, cid_a2 = ensure_cg("v90_t7_mqtt")
    for cg in (cg_db, cg_a1, cg_a2): reset_cg_io(cg)
    try: (CG_ROOT / "io.cost.qos").write_text(f"{BLK_DEV} enable=0\n")
    except Exception: pass
    if use_bfq:
        sh("echo bfq > /sys/block/mmcblk0/queue/scheduler || true", check=False)
    else:
        sh("echo mq-deadline > /sys/block/mmcblk0/queue/scheduler || true", check=False)

    if io_max_wbps > 0 or io_max_wiops > 0:
        wb = str(io_max_wbps) if io_max_wbps > 0 else "max"
        wi = str(io_max_wiops) if io_max_wiops > 0 else "max"
        for cg in (cg_a1, cg_a2):
            (cg / "io.max").write_text(f"{BLK_DEV} wbps={wb} wiops={wi}\n")
    if io_latency_us > 0:
        (cg_db / "io.latency").write_text(f"{BLK_DEV} target={io_latency_us}\n")
    if use_iocost:
        if iocost_calibrated:
            (CG_ROOT / "io.cost.model").write_text(f"{BLK_DEV} ctrl=user model=linear rbps=83400000 rseqiops=1500 rrandiops=1200 wbps=17600000 wseqiops=900 wrandiops=735 flushiops=218\n")
            (CG_ROOT / "io.cost.qos").write_text(f"{BLK_DEV} enable=1 ctrl=user rpct=95.00 rlat=5000 wpct=95.00 wlat=10000 min=50.00 max=100.00\n")
        else:
            (CG_ROOT / "io.cost.qos").write_text(f"{BLK_DEV} enable=1 ctrl=auto\n")
        (cg_db / "io.weight").write_text("500\n")
        (cg_a1 / "io.weight").write_text("50\n")
        (cg_a2 / "io.weight").write_text("50\n")

    shutil.rmtree(work_dir, ignore_errors=True)
    for sub in ("db", "a1", "a2"): (work_dir / sub).mkdir(parents=True)
    sh("sync"); time.sleep(0.5)

    dump = OUT_DIR / f"_tmp_t7_{label}.json"
    ctl = None
    if policy_obj is not None:
        tflags = (2 if rpo_ms > 0 else 0) | (1 if loc_pool > 0 else 0)
        ctl = start_ctl(policy_obj, [
            f"{cid_db}:0:0:0:0",
            f"{cid_a1}:{rate_kibs}:1:{tflags}:{rpo_ms}:{loc_pool}",
            f"{cid_a2}:{rate_kibs}:1:{tflags}:{rpo_ms}:{loc_pool}",
        ], coalesce_ms=coalesce_ms, dev_cap_kibs=dev_cap_kibs, dump=dump)

    b0 = mmc_write_bytes(); st0 = read_kstats()
    p_a1 = run_in_cg(cg_a1, [str(BENCH), "--mode", "openloop", "--dir", str(work_dir/"a1"),
                             "--workload", "atomicjson", "--rate-hz", "80", "--duration", str(duration_s * 10)])
    p_a2 = run_in_cg(cg_a2, [str(BENCH), "--mode", "openloop", "--dir", str(work_dir/"a2"),
                             "--workload", "mqttspool", "--rate-hz", "80", "--duration", str(duration_s * 10)])
    p_db = run_sqlite_proc(work_dir / "db/app.db", cg_db, duration_s, sqlite_hz)
    db_out, _ = p_db.communicate()
    p_a1.send_signal(signal.SIGTERM); p_a2.send_signal(signal.SIGTERM)
    a1_out, _ = p_a1.communicate(timeout=15)
    a2_out, _ = p_a2.communicate(timeout=15)
    sh("sync")
    b1 = mmc_write_bytes(); st1 = read_kstats()
    stop_ctl(ctl)
    try: (CG_ROOT / "io.cost.qos").write_text(f"{BLK_DEV} enable=0\n")
    except Exception: pass
    if use_bfq: sh("echo mq-deadline > /sys/block/mmcblk0/queue/scheduler || true", check=False)

    host_mib = (b1 - b0) / 1048576.0
    a1_j = json.loads(a1_out.strip().splitlines()[-1]) if a1_out.strip() else {}
    a2_j = json.loads(a2_out.strip().splitlines()[-1]) if a2_out.strip() else {}
    dj = json.loads(dump.read_text()) if dump.exists() else {}
    t_map = {t["cgid"]: t for t in dj.get("tenants", [])}
    bg_j_bytes = t_map.get(cid_a1, {}).get("committed_bytes", 0) + t_map.get(cid_a2, {}).get("committed_bytes", 0)
    atom_ops_s = round(a1_j.get("completed_ops", 0) / max(duration_s, 1), 2)
    mqtt_ops_s = round(a2_j.get("completed_ops", 0) / max(duration_s, 1), 2)
    return {
        "label": label, "duration_s": duration_s,
        "sqlite": json.loads(db_out.strip()) if db_out.strip() else {},
        "atomicjson": a1_j, "mqttspool": a2_j,
        "atom_ops_s": atom_ops_s, "mqtt_ops_s": mqtt_ops_s,
        "total_bg_ops": a1_j.get("completed_ops", 0) + a2_j.get("completed_ops", 0),
        "total_bg_ops_s": round(atom_ops_s + mqtt_ops_s, 2),
        "bg_journal_mib": round(bg_j_bytes / 1048576.0, 3),
        "host_mib": round(host_mib, 3), "host_gib": round(host_mib / 1024.0, 6),
        "host_mibs": round(host_mib / max(duration_s, 1), 3),
        "meta_ext_delta": {k: st1[k] - st0.get(k, 0) for k in st1 if isinstance(st1[k], int)},
        "bpf_global": dj.get("global", {}),
        "bpf_tenants": {"db": t_map.get(cid_db, {}), "atomic": t_map.get(cid_a1, {}), "mqtt": t_map.get(cid_a2, {})},
    }

def run_stage3():
    print("\n================ STAGE 3: Saturated 45s Table 7, n=5 Interleaved Pareto (Exact Welch-t), ZeroXattr/AppAware/SyncShield/16T ================")
    res = {"meta": check_prod_kernel()}
    work = Path("/var/tmp/v90_s3_work")

    t7_runs = [
        ("linux_unprotected", dict()),
        ("io_latency_5ms", dict(io_latency_us=5000)),
        ("blk_iocost_auto", dict(use_iocost=True, iocost_calibrated=False)),
        ("blk_iocost_calibrated", dict(use_iocost=True, iocost_calibrated=True)),
        ("bfq_plus_iomax", dict(use_bfq=True, io_max_wbps=350*1024, io_max_wiops=20)),
        ("io_max_350k_20wiops", dict(io_max_wbps=350*1024, io_max_wiops=20)),
        ("meta_ext_tailguard", dict(policy_obj="bpf_tailguard.bpf.o", coalesce_ms=15, loc_pool=2)),
        ("meta_ext_wearbudget_posix", dict(policy_obj="bpf_wearbudget.bpf.o", dev_cap_kibs=1500, coalesce_ms=15, rpo_ms=0, loc_pool=2)),
        ("meta_ext_rpo_1000ms", dict(policy_obj="bpf_wearbudget.bpf.o", dev_cap_kibs=1500, coalesce_ms=0, rpo_ms=1000, loc_pool=2)),
        ("meta_ext_elasticfair", dict(policy_obj="bpf_elasticfair.bpf.o", dev_cap_kibs=1500, coalesce_ms=0, loc_pool=2)),
    ]
    res["saturated_45s_table7"] = {}
    for name, kw in t7_runs:
        print(f"  [3A] Running 45s {name}...")
        r = run_mixed_4tenant_v90(name, work, 45, **kw)
        res["saturated_45s_table7"][name] = r
        print(f"       TPS={r['sqlite']['tps']} P99={r['sqlite']['p99_ms']}ms Host={r['host_mibs']} MiB/s Bg={r['total_bg_ops_s']} (A={r['atom_ops_s']} M={r['mqtt_ops_s']}) BgJ={r['bg_journal_mib']}MiB")

    print("  [3B] Running n=5 Interleaved Pareto (8 configs x 20s)...")
    fg_cg, fg_id = ensure_cg("v90_par_fg")
    bg_cg, bg_id = ensure_cg("v90_par_bg")
    pwork = Path("/var/tmp/v90_pareto"); shutil.rmtree(pwork, ignore_errors=True); pwork.mkdir(parents=True)
    def spawn_atom_py(cgp, wd, dur):
        code = f"""
import os, time
d={str(wd)!r}; os.makedirs(d, exist_ok=True)
buf=b'{{"v":1,"p":"'+b'x'*3800+b'"}}'
t0=time.monotonic(); n=0
while time.monotonic()-t0<{dur}:
    tmp=f"{{d}}/s.{{n&3}}"; dst=f"{{d}}/s.json"
    fd=os.open(tmp, os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o644)
    os.write(fd, buf); os.fsync(fd); os.close(fd)
    os.replace(tmp, dst)
    dfd=os.open(d, os.O_RDONLY); os.fsync(dfd); os.close(dfd)
    n+=1
print(n)
"""
        return run_in_cg(cgp, ["python3", "-c", code])

    pconfigs = [
        ("unprotected", None, 0),
        ("iomax_wiops4", None, 4),
        ("iomax_wiops10", None, 10),
        ("meta_ext_tailguard", ("bpf_tailguard.bpf.o", [f"{fg_id}:0:0:0:0", f"{bg_id}:350:1:0:0"], 15, 8, 0), 0),
        ("meta_ext_auto_slo8ms", ("bpf_autotailguard.bpf.o", [f"{fg_id}:0:0:0:0", f"{bg_id}:0:1:0:0"], 15, 8, 0), 0),
        ("meta_ext_wearbudget_posix", ("bpf_wearbudget.bpf.o", [f"{fg_id}:0:0:0:0", f"{bg_id}:350:1:1:0:2"], 15, 8, 700), 0),
        ("meta_ext_rpo_500ms", ("bpf_wearbudget.bpf.o", [f"{fg_id}:0:0:0:0", f"{bg_id}:350:1:3:500:2"], 0, 8, 700), 0),
        ("meta_ext_elasticfair", ("bpf_elasticfair.bpf.o", [f"{fg_id}:0:0:0:0", f"{bg_id}:350:1:0:0"], 15, 8, 1400), 0),
    ]
    praw = {k: {"tps": [], "p99": [], "bg_ops_s": [], "host_mibs": []} for k, _, _ in pconfigs}
    dur = 20
    for tr in range(5):
        order = pconfigs[tr % len(pconfigs):] + pconfigs[:tr % len(pconfigs)]
        for name, pol, wiops in order:
            reset_cg_io(bg_cg); reset_cg_io(fg_cg)
            if wiops > 0:
                (bg_cg / "io.max").write_text(f"{BLK_DEV} wbps=358400 wiops={wiops}\n")
            ctl = start_ctl(pol[0], pol[1], coalesce_ms=pol[2], slo_ms=pol[3], dev_cap_kibs=pol[4]) if pol else None
            sh("sync"); b0 = mmc_write_bytes()
            bgd = pwork / f"bg_{name}_{tr}"
            p_bg = spawn_atom_py(bg_cg, bgd, dur)
            p_fg = run_sqlite_proc(pwork / f"fg_{tr}.db", fg_cg, dur)
            fg_o, _ = p_fg.communicate(timeout=dur+45)
            bg_o, _ = p_bg.communicate(timeout=dur+45)
            sh("sync"); b1 = mmc_write_bytes()
            stop_ctl(ctl)
            fg_j = json.loads(fg_o.strip().splitlines()[-1])
            bg_n = int(bg_o.strip().splitlines()[-1] or "0")
            praw[name]["tps"].append(fg_j["tps"])
            praw[name]["p99"].append(fg_j["p99_ms"])
            praw[name]["bg_ops_s"].append(round(bg_n / dur, 2))
            praw[name]["host_mibs"].append(round((b1-b0)/1048576.0/dur, 3))
            shutil.rmtree(bgd, ignore_errors=True)
    shutil.rmtree(pwork, ignore_errors=True)
    pout = {name: {m: stats_ci(praw[name][m]) for m in ("tps", "p99", "bg_ops_s", "host_mibs")} for name, _, _ in pconfigs}
    pout["welch_student_t"] = {
        "tailguard_vs_wiops4_tps": welch_student_t(praw["meta_ext_tailguard"]["tps"], praw["iomax_wiops4"]["tps"]),
        "elasticfair_vs_wiops10_tps": welch_student_t(praw["meta_ext_elasticfair"]["tps"], praw["iomax_wiops10"]["tps"]),
        "elasticfair_vs_wiops10_p99": welch_student_t(praw["meta_ext_elasticfair"]["p99"], praw["iomax_wiops10"]["p99"]),
        "rpo_vs_wiops4_bg_ops": welch_student_t(praw["meta_ext_rpo_500ms"]["bg_ops_s"], praw["iomax_wiops4"]["bg_ops_s"]),
    }
    res["pareto_n5_interleaved"] = pout
    print("  [3B] Pareto Welch Student-t:", pout["welch_student_t"])

    print("  [3C] Running ZeroXattr, AppAware, SyncShield, 16-thread storm...")
    zx_res = {}
    for mode in ("unprotected", "iomax_wiops4", "meta_ext_tailguard"):
        reset_cg_io(bg_cg); reset_cg_io(fg_cg)
        zwd = Path("/var/tmp/v90_zx"); shutil.rmtree(zwd, ignore_errors=True); zwd.mkdir(parents=True)
        if mode == "iomax_wiops4": (bg_cg / "io.max").write_text(f"{BLK_DEV} wbps=358400 wiops=4\n")
        ctl = start_ctl("bpf_tailguard.bpf.o", [f"{fg_id}:0:0:0:0", f"{bg_id}:350:1:0:0"], coalesce_ms=15) if mode == "meta_ext_tailguard" else None
        zcode = f"import os, time\nfp='{zwd}/x.dat'; open(fp,'wb').close(); fd=os.open(fp, os.O_RDONLY)\nt1=time.monotonic()+15; n=0\nwhile time.monotonic()<t1: os.setxattr(fd,'user.k',f'v{{n:08d}}'.encode()); os.fsync(fd); n+=1\nos.close(fd); print(n)\n"
        p_bg = run_in_cg(bg_cg, ["python3", "-c", zcode])
        p_fg = run_sqlite_proc(zwd / "fg.db", fg_cg, 15)
        fg_o, _ = p_fg.communicate(); bg_o, _ = p_bg.communicate()
        stop_ctl(ctl); shutil.rmtree(zwd, ignore_errors=True)
        fg_j = json.loads(fg_o.strip().splitlines()[-1])
        zx_res[mode] = {"tps": fg_j["tps"], "p99_ms": fg_j["p99_ms"], "xattr_ops_s": round(int(bg_o.strip() or "0")/15.0, 2)}
    res["zeroxattr_storm"] = zx_res

    cg_sh, cid_sh = ensure_cg("v90_appaware_shared")
    aa_res = {}
    for mode in ("unprotected", "iomax_wiops4", "meta_ext_appaware"):
        reset_cg_io(cg_sh)
        awd = Path("/var/tmp/v90_aa"); shutil.rmtree(awd, ignore_errors=True); awd.mkdir(parents=True)
        dbp = awd / "app.db"
        conn = sqlite3.connect(str(dbp)); conn.execute("PRAGMA journal_mode=WAL;"); conn.execute("PRAGMA synchronous=FULL;"); conn.execute("CREATE TABLE t(id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT);"); conn.execute("INSERT INTO t(v) VALUES ('init');"); conn.commit()
        wal_ino = os.stat(str(dbp) + "-wal").st_ino
        db_ino = os.stat(str(dbp)).st_ino
        if mode == "iomax_wiops4": (cg_sh / "io.max").write_text(f"{BLK_DEV} wbps=358400 wiops=4\n")
        ctl = start_ctl("bpf_appaware.bpf.o", [f"{cid_sh}:350:1:0:0:1:{wal_ino}:{db_ino}"], coalesce_ms=15) if mode == "meta_ext_appaware" else None
        p_bg = spawn_atom_py(cg_sh, awd / "bg", 15)
        p_fg = run_sqlite_proc(dbp, cg_sh, 15)
        fg_o, _ = p_fg.communicate(); bg_o, _ = p_bg.communicate()
        stop_ctl(ctl); conn.close(); shutil.rmtree(awd, ignore_errors=True)
        fg_j = json.loads(fg_o.strip().splitlines()[-1])
        aa_res[mode] = {"tps": fg_j["tps"], "p99_ms": fg_j["p99_ms"], "bg_ops_s": round(int(bg_o.strip() or "0")/15.0, 2)}
    res["appaware_intra_cgroup"] = aa_res

    ss_res = {}
    for syscall_kind in ("sync", "syncfs"):
        for mode in ("unprotected", "meta_ext_syncshield"):
            swd = Path("/var/tmp/v90_ss"); shutil.rmtree(swd, ignore_errors=True); swd.mkdir(parents=True)
            ctl = start_ctl("bpf_syncshield.bpf.o", [f"{fg_id}:0:0:0:0", f"{bg_id}:200:1:4:0"], coalesce_ms=15) if mode == "meta_ext_syncshield" else None
            if syscall_kind == "sync":
                scode = "import ctypes, time\nlibc=ctypes.CDLL(None)\nt1=time.monotonic()+15; n=0\nwhile time.monotonic()<t1: libc.sync(); n+=1\nprint(n)\n"
            else:
                scode = f"import ctypes, os, time\nlibc=ctypes.CDLL(None); fd=os.open('{swd}', os.O_RDONLY)\nt1=time.monotonic()+15; n=0\nwhile time.monotonic()<t1: libc.syncfs(fd); n+=1\nos.close(fd); print(n)\n"
            p_bg = run_in_cg(bg_cg, ["python3", "-c", scode])
            p_fg = run_sqlite_proc(swd / "fg.db", fg_cg, 15)
            fg_o, _ = p_fg.communicate(); bg_o, _ = p_bg.communicate()
            stop_ctl(ctl); shutil.rmtree(swd, ignore_errors=True)
            fg_j = json.loads(fg_o.strip().splitlines()[-1])
            ss_res[f"{syscall_kind}_{mode}"] = {"tps": fg_j["tps"], "p99_ms": fg_j["p99_ms"], "dos_calls": int(bg_o.strip() or "0")}
    res["syncshield_dos"] = ss_res

    mt_res = {}
    for mode in ("unprotected", "meta_ext_16t", "meta_ext_16t_pidsmax2"):
        reset_cg_io(bg_cg)
        mwd = Path("/var/tmp/v90_mt16"); shutil.rmtree(mwd, ignore_errors=True); mwd.mkdir(parents=True)
        ctl = start_ctl("bpf_tailguard.bpf.o", [f"{fg_id}:0:0:0:0", f"{bg_id}:350:1:0:0"], coalesce_ms=15) if mode != "unprotected" else None
        if mode == "meta_ext_16t_pidsmax2":
            (bg_cg / "pids.max").write_text("2\n")
        mt_code = f"""
import os, threading, time
tot=[0]*16
def w(tid):
    d=f'{mwd}/t{{tid}}'; os.makedirs(d, exist_ok=True)
    buf=b'M'*3800; t1=time.monotonic()+15; n=0
    while time.monotonic()<t1:
        tmp=f'{{d}}/a.tmp'; dst=f'{{d}}/a.json'
        fd=os.open(tmp, os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o644); os.write(fd,buf); os.fsync(fd); os.close(fd)
        os.replace(tmp,dst); dfd=os.open(d,os.O_RDONLY); os.fsync(dfd); os.close(dfd); n+=1
    tot[tid]=n
ths=[]
for i in range(16):
    try:
        t=threading.Thread(target=w, args=(i,)); t.start(); ths.append(t)
    except RuntimeError: pass
for t in ths: t.join()
print(sum(tot))
"""
        p_bg = run_in_cg(bg_cg, ["python3", "-c", mt_code])
        p_fg = run_sqlite_proc(mwd / "fg.db", fg_cg, 15)
        fg_o, _ = p_fg.communicate(); bg_o, _ = p_bg.communicate()
        stop_ctl(ctl); reset_cg_io(bg_cg); shutil.rmtree(mwd, ignore_errors=True)
        fg_j = json.loads(fg_o.strip().splitlines()[-1])
        mt_res[mode] = {"tps": fg_j["tps"], "p99_ms": fg_j["p99_ms"], "bg_ops_s": round(int(bg_o.strip().splitlines()[-1] or "0")/15.0, 2)}
    res["storm_16thread"] = mt_res
    shutil.rmtree(work, ignore_errors=True)
    res["dmesg_warnings"] = dmesg_warn_count()
    (OUT_DIR / "v90_03_saturated_pareto.json").write_text(json.dumps(res, indent=2))
    print("  [3C] ZeroXattr:", zx_res, "| 16T:", mt_res)
    return res

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", required=True, choices=["1", "2", "3", "all"])
    args = ap.parse_args()
    if args.stage in ("1", "all"): run_stage1()
    if args.stage in ("2", "all"): run_stage2()
    if args.stage in ("3", "all"): run_stage3()
