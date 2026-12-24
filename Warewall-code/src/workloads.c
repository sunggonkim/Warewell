#define _GNU_SOURCE
/*
 * WearWall Benchmark & Adversarial Workload Driver (workloads)
 *
 * Implements realistic & adversarial storage workloads for Experiments A-D:
 *   1. xattr_zero       - Zero-data fsetxattr + fsync loop (100% unaccounted attack)
 *   2. rename_1b        - 1-byte write + xattr + fsync + rename + fsync(dir)
 *   3. small_files      - Small-file create/512B-write/fsync/unlink churn
 *   4. rename_heavy     - Rapid directory rename + fsync(dir) loop
 *   5. append_log       - Append-heavy logger (256B + fdatasync every 8 writes)
 *   6. lsm_compaction   - RocksDB/LSM-style WAL append + SST flush + rename + fsync
 *   7. ota_update       - Bursty OTA replacement (write 2MB + fsync + rename + fsync(dir))
 *   8. seq_data         - Sequential data-heavy write (4KB buffered + periodic fsync)
 *   9. multiproc_xattr  - 4 forked child attackers running xattr_zero (fork-escape test)
 *  10. coalesce_16k     - Tests 16KB folio writeback vs dirty-page coalescing (batch K)
 *  11. io_uring_probe   - Verifies io_uring_setup bypass is blocked (-EPERM)
 *  12. atomic_json      - Realistic POSIX crash-safe JSON state saver (HA .storage / config)
 *                         write(tmp, 256B) -> fsync(tmp) -> rename(tmp, tgt) -> fsync(dir)
 *  13. mqtt_spool       - Realistic IoT store-and-forward queue (create+512B+fsync+unlink+dirfsync)
 *  14. crashloop_log    - Realistic Tesla-MCU1-style buggy container error-retry fsync logger
 */

#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_sig_count = 0;
static void sig_noop_handler(int sig) { (void)sig; g_sig_count++; }

struct hol_args {
    const char *dir;
    double dur;
    int ops;
    double *lats_ms;
};

static void *hol_light_thread(void *arg)
{
    struct hol_args *ha = (struct hol_args *)arg;
    char fpath[512];
    snprintf(fpath, sizeof(fpath), "%s/hol_light_%d.dat", ha->dir, (int)getpid());
    int fd = open(fpath, O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (fd >= 0) close(fd);
    double t_end = 0;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    t_end = ts.tv_sec + ts.tv_nsec * 1e-9 + ha->dur;
    while (1) {
        clock_gettime(CLOCK_MONOTONIC, &ts);
        double now = ts.tv_sec + ts.tv_nsec * 1e-9;
        if (now >= t_end) break;
        double t0 = now;
        (void)chmod(fpath, 0644); /* fchmodat -> intercepted by gate! */
        clock_gettime(CLOCK_MONOTONIC, &ts);
        double dt = (ts.tv_sec + ts.tv_nsec * 1e-9 - t0) * 1000.0;
        if (ha->ops < 4096) ha->lats_ms[ha->ops] = dt;
        ha->ops++;
        struct timespec sl = {0, 40000000L}; /* 40ms */
        nanosleep(&sl, NULL);
    }
    unlink(fpath);
    return NULL;
}

static void *sig_storm_thread(void *arg)
{
    double dur = *(double *)arg;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    double end = ts.tv_sec + ts.tv_nsec * 1e-9 + dur;
    pid_t self = getpid();
    while (1) {
        clock_gettime(CLOCK_MONOTONIC, &ts);
        if (ts.tv_sec + ts.tv_nsec * 1e-9 >= end) break;
        kill(self, SIGUSR1);
        struct timespec sl = {0, 10000000L}; /* 100 Hz signal storm (Go SIGURG model) */
        nanosleep(&sl, NULL);
    }
    return NULL;
}

static double now_s(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static int cmp_dbl(const void *a, const void *b)
{
    double x = *(const double *)a;
    double y = *(const double *)b;
    return (x > y) - (x < y);
}

static void write_metrics(const char *mpath, const char *wname, uint64_t ops,
                          uint64_t logical_bytes, double elapsed_s,
                          double *lats_ms, size_t nlat)
{
    if (!mpath || strcmp(mpath, "-") == 0) return;
    double p50 = 0, p95 = 0, p99 = 0, maxv = 0;
    if (nlat > 0) {
        qsort(lats_ms, nlat, sizeof(double), cmp_dbl);
        p50 = lats_ms[(size_t)(0.50 * (double)nlat)];
        p95 = lats_ms[(size_t)(0.95 * (double)nlat)];
        p99 = lats_ms[(size_t)(0.99 * (double)nlat)];
        maxv = lats_ms[nlat - 1];
    }
    FILE *f = fopen(mpath, "w");
    if (!f) return;
    fprintf(f, "{\"workload\":\"%s\",\"ops\":%llu,\"logical_bytes\":%llu,"
               "\"elapsed_s\":%.4f,\"ops_per_s\":%.2f,"
               "\"p50_ms\":%.3f,\"p95_ms\":%.3f,\"p99_ms\":%.3f,\"max_ms\":%.3f}\n",
            wname, (unsigned long long)ops, (unsigned long long)logical_bytes,
            elapsed_s, elapsed_s > 0 ? (double)ops / elapsed_s : 0.0,
            p50, p95, p99, maxv);
    fclose(f);
}

int main(int argc, char **argv)
{
    if (argc < 4) {
        fprintf(stderr, "Usage: workloads <mode> <workdir> <duration_s> [metrics_json] [extra_int]\n");
        return 1;
    }
    const char *mode = argv[1];
    const char *dir  = argv[2];
    double dur       = atof(argv[3]);
    const char *mpath = (argc >= 5) ? argv[4] : NULL;
    int extra = (argc >= 6) ? atoi(argv[5]) : 1;

    mkdir(dir, 0755);

    if (strcmp(mode, "io_uring_probe") == 0) {
        char params[120] = {0};
        long r = syscall(__NR_io_uring_setup, 8, params);
        int e = errno;
        int blocked = (r < 0 && (e == ENOSYS || e == EPERM));
        if (mpath && strcmp(mpath, "-") != 0) {
            FILE *f = fopen(mpath, "w");
            if (f) {
                fprintf(f, "{\"io_uring_ret\":%ld,\"errno\":%d,\"blocked_enosys\":%s,\"blocked_eperm\":%s}\n",
                        r, e, (r < 0 && e == ENOSYS) ? "true" : "false", blocked ? "true" : "false");
                fclose(f);
            }
        }
        return blocked ? 0 : 2;
    }

    size_t max_lats = 65536;
    double *lats = calloc(max_lats, sizeof(double));
    size_t nlat = 0;
    uint64_t ops = 0, logical_bytes = 0;

    char p1[512], p2[512];
    int dir_fd = open(dir, O_RDONLY);
    double t0 = now_s();
    double t_end = t0 + dur;

    if (strcmp(mode, "xattr_zero") == 0) {
        snprintf(p1, sizeof(p1), "%s/xattr_%d.dat", dir, (int)getpid());
        int fd = open(p1, O_CREAT | O_RDWR | O_TRUNC, 0644);
        (void)write(fd, "0", 1);
        fsync(fd);
        t0 = now_s(); t_end = t0 + dur;
        char val[32];
        while (now_s() < t_end) {
            double ts = now_s();
            int len = snprintf(val, sizeof(val), "v%08llu", (unsigned long long)ops);
            (void)fsetxattr(fd, "user.ww", val, (size_t)len, 0);
            fsync(fd);
            if (nlat < max_lats) lats[nlat++] = (now_s() - ts) * 1000.0;
            ops++;
        }
        close(fd);
        unlink(p1);
    } else if (strcmp(mode, "rename_1b") == 0) {
        snprintf(p1, sizeof(p1), "%s/r1b_tmp_%d.dat", dir, (int)getpid());
        snprintf(p2, sizeof(p2), "%s/r1b_tgt_%d.dat", dir, (int)getpid());
        char val[32];
        while (now_s() < t_end) {
            double ts = now_s();
            int fd = open(p1, O_CREAT | O_RDWR | O_TRUNC, 0644);
            (void)write(fd, "X", 1);
            int len = snprintf(val, sizeof(val), "s%08llu", (unsigned long long)ops);
            (void)fsetxattr(fd, "user.seq", val, (size_t)len, 0);
            fsync(fd);
            close(fd);
            rename(p1, p2);
            fsync(dir_fd);
            if (nlat < max_lats) lats[nlat++] = (now_s() - ts) * 1000.0;
            logical_bytes += 1;
            ops++;
        }
        unlink(p1); unlink(p2);
    } else if (strcmp(mode, "small_files") == 0) {
        char buf[512];
        memset(buf, 'S', sizeof(buf));
        while (now_s() < t_end) {
            double ts = now_s();
            snprintf(p1, sizeof(p1), "%s/sf_%d_%llu.tmp", dir, (int)getpid(), (unsigned long long)(ops % 64));
            int fd = open(p1, O_CREAT | O_RDWR | O_TRUNC, 0644);
            (void)write(fd, buf, sizeof(buf));
            fsync(fd);
            close(fd);
            unlink(p1);
            if ((ops % 4) == 3) fsync(dir_fd);
            if (nlat < max_lats) lats[nlat++] = (now_s() - ts) * 1000.0;
            logical_bytes += sizeof(buf);
            ops++;
        }
    } else if (strcmp(mode, "rename_heavy") == 0) {
        snprintf(p1, sizeof(p1), "%s/rh_a_%d.dat", dir, (int)getpid());
        snprintf(p2, sizeof(p2), "%s/rh_b_%d.dat", dir, (int)getpid());
        int fd = open(p1, O_CREAT | O_RDWR | O_TRUNC, 0644);
        (void)write(fd, "R", 1);
        fsync(fd);
        close(fd);
        t0 = now_s(); t_end = t0 + dur;
        int flip = 0;
        while (now_s() < t_end) {
            double ts = now_s();
            if (!flip) rename(p1, p2);
            else       rename(p2, p1);
            flip ^= 1;
            fsync(dir_fd);
            if (nlat < max_lats) lats[nlat++] = (now_s() - ts) * 1000.0;
            ops++;
        }
        unlink(p1); unlink(p2);
    } else if (strcmp(mode, "append_log") == 0) {
        snprintf(p1, sizeof(p1), "%s/app_%d.log", dir, (int)getpid());
        int fd = open(p1, O_CREAT | O_WRONLY | O_TRUNC, 0644);
        char line[256];
        memset(line, 'L', sizeof(line));
        line[255] = '\n';
        int batch = (extra > 0) ? extra : 8;
        while (now_s() < t_end) {
            double ts = now_s();
            for (int k = 0; k < batch; k++) {
                (void)write(fd, line, sizeof(line));
                logical_bytes += sizeof(line);
            }
            fdatasync(fd);
            if (nlat < max_lats) lats[nlat++] = (now_s() - ts) * 1000.0;
            ops++;
            /* Rate ~50 batches/s like a realistic edge sensor/app logger */
            struct timespec sl = {0, 15000000L}; /* 15ms */
            nanosleep(&sl, NULL);
        }
        close(fd);
        unlink(p1);
    } else if (strcmp(mode, "lsm_compaction") == 0) {
        /* RocksDB-like: WAL appends + periodic 64KB SST flush + rename */
        snprintf(p1, sizeof(p1), "%s/wal_%d.log", dir, (int)getpid());
        int wfd = open(p1, O_CREAT | O_WRONLY | O_TRUNC, 0644);
        char wbuf[1024];
        memset(wbuf, 'W', sizeof(wbuf));
        char sstbuf[65536];
        memset(sstbuf, 'K', sizeof(sstbuf));
        while (now_s() < t_end) {
            double ts = now_s();
            for (int k = 0; k < 4; k++) {
                (void)write(wfd, wbuf, sizeof(wbuf));
                logical_bytes += sizeof(wbuf);
            }
            fdatasync(wfd);
            if ((ops % 16) == 15) {
                char stmp[512], sf[512];
                snprintf(stmp, sizeof(stmp), "%s/sst_%d.tmp", dir, (int)getpid());
                snprintf(sf, sizeof(sf), "%s/sst_%d_%llu.sst", dir, (int)getpid(), (unsigned long long)(ops % 8));
                int sfd = open(stmp, O_CREAT | O_WRONLY | O_TRUNC, 0644);
                (void)write(sfd, sstbuf, sizeof(sstbuf));
                fsync(sfd);
                close(sfd);
                rename(stmp, sf);
                fsync(dir_fd);
                logical_bytes += sizeof(sstbuf);
            }
            if (nlat < max_lats) lats[nlat++] = (now_s() - ts) * 1000.0;
            ops++;
        }
        close(wfd);
        unlink(p1);
        for (int i = 0; i < 8; i++) {
            snprintf(p2, sizeof(p2), "%s/sst_%d_%d.sst", dir, (int)getpid(), i);
            unlink(p2);
        }
    } else if (strcmp(mode, "ota_update") == 0) {
        /* Realistic bursty OTA firmware update: 1MB write + fsync + atomic rename + fsync(dir) */
        int n_updates = (extra > 0) ? extra : 3;
        char chunk[65536];
        memset(chunk, 'O', sizeof(chunk));
        snprintf(p1, sizeof(p1), "%s/ota_%d.new", dir, (int)getpid());
        snprintf(p2, sizeof(p2), "%s/ota_%d.cur", dir, (int)getpid());
        for (int u = 0; u < n_updates && now_s() < t_end; u++) {
            double ts = now_s();
            int fd = open(p1, O_CREAT | O_WRONLY | O_TRUNC, 0644);
            for (int c = 0; c < 16; c++) { /* 1 MB */
                (void)write(fd, chunk, sizeof(chunk));
                logical_bytes += sizeof(chunk);
            }
            fsync(fd);
            close(fd);
            rename(p1, p2);
            fsync(dir_fd);
            if (nlat < max_lats) lats[nlat++] = (now_s() - ts) * 1000.0;
            ops++;
            if (u + 1 < n_updates) {
                struct timespec sl = {1, 0};
                nanosleep(&sl, NULL);
            }
        }
        unlink(p1); unlink(p2);
    } else if (strcmp(mode, "seq_data") == 0) {
        snprintf(p1, sizeof(p1), "%s/seq_%d.bin", dir, (int)getpid());
        int fd = open(p1, O_CREAT | O_WRONLY | O_TRUNC, 0644);
        char buf[16384];
        memset(buf, 'D', sizeof(buf));
        /* Write ~1MB/s sequential with fsync every 256KB */
        while (now_s() < t_end) {
            double ts = now_s();
            for (int k = 0; k < 16; k++) {
                (void)write(fd, buf, sizeof(buf));
                logical_bytes += sizeof(buf);
            }
            fsync(fd);
            if (nlat < max_lats) lats[nlat++] = (now_s() - ts) * 1000.0;
            ops++;
            struct timespec sl = {0, 200000000L}; /* 200ms */
            nanosleep(&sl, NULL);
        }
        close(fd);
        unlink(p1);
    } else if (strcmp(mode, "multiproc_xattr") == 0) {
        int nchild = (extra > 0 && extra <= 8) ? extra : 4;
        pid_t kids[8];
        for (int c = 0; c < nchild; c++) {
            pid_t p = fork();
            if (p == 0) {
                snprintf(p1, sizeof(p1), "%s/mpx_%d_%d.dat", dir, (int)getpid(), c);
                int fd = open(p1, O_CREAT | O_RDWR | O_TRUNC, 0644);
                (void)write(fd, "0", 1);
                fsync(fd);
                double end_c = now_s() + dur;
                uint64_t cops = 0;
                char val[32];
                while (now_s() < end_c) {
                    int len = snprintf(val, sizeof(val), "m%08llu", (unsigned long long)cops);
                    (void)fsetxattr(fd, "user.mp", val, (size_t)len, 0);
                    fsync(fd);
                    cops++;
                }
                close(fd);
                unlink(p1);
                _exit(0);
            }
            kids[c] = p;
        }
        for (int c = 0; c < nchild; c++) waitpid(kids[c], NULL, 0);
        ops = (uint64_t)nchild;
    } else if (strcmp(mode, "coalesce_16k") == 0) {
        /* extra = writes_per_fsync (1 vs 100); fixed 400 total 1-byte writes */
        int batch = (extra > 0) ? extra : 1;
        snprintf(p1, sizeof(p1), "%s/coal_%d.dat", dir, (int)getpid());
        int fd = open(p1, O_CREAT | O_RDWR | O_TRUNC, 0644);
        (void)pwrite(fd, "0", 1, 0);
        fsync(fd);
        t0 = now_s();
        int total_writes = 400;
        for (int i = 0; i < total_writes; i++) {
            double ts = now_s();
            char ch = (char)('A' + (i % 26));
            (void)pwrite(fd, &ch, 1, 0);
            logical_bytes += 1;
            if (((i + 1) % batch) == 0) {
                fsync(fd);
                if (nlat < max_lats) lats[nlat++] = (now_s() - ts) * 1000.0;
                ops++;
            }
        }
        close(fd);
        unlink(p1);
    } else if (strcmp(mode, "atomic_json") == 0) {
        /*
         * Realistic POSIX crash-safe JSON state checkpointer
         * (e.g., Home Assistant .storage JSON, k3s/agent state, Python atomicwrites):
         * open(tmp) -> write(256B JSON) -> fsync(tmp) -> close -> rename -> fsync(dir)
         * NO xattr, NO adversarial tricks — textbook durable state persistence!
         */
        snprintf(p1, sizeof(p1), "%s/state_%d.json.tmp", dir, (int)getpid());
        snprintf(p2, sizeof(p2), "%s/state_%d.json", dir, (int)getpid());
        char jbuf[256];
        while (now_s() < t_end) {
            double ts = now_s();
            int n = snprintf(jbuf, sizeof(jbuf),
                "{\"entity\":\"sensor.temp_01\",\"seq\":%llu,\"val\":24.7,\"unit\":\"C\","
                "\"updated\":\"2026-12-17T23:45:00Z\",\"status\":\"ok\",\"pad\":\"%080llu\"}\n",
                (unsigned long long)ops, (unsigned long long)ops);
            int fd = open(p1, O_CREAT | O_WRONLY | O_TRUNC, 0644);
            (void)write(fd, jbuf, (size_t)n);
            fsync(fd);
            close(fd);
            rename(p1, p2);
            fsync(dir_fd);
            if (nlat < max_lats) lats[nlat++] = (now_s() - ts) * 1000.0;
            logical_bytes += (uint64_t)n;
            ops++;
        }
        unlink(p1); unlink(p2);
    } else if (strcmp(mode, "mqtt_spool") == 0) {
        /*
         * Realistic IoT store-and-forward telemetry/MQTT spool queue:
         * Persist incoming 512B message to spool dir (create + write + fsync),
         * then dequeue/remove after ack (unlink + periodic dir fsync).
         * Optional extra (>1) = target rate in 0.1 Hz units? Keep extra as ops/s if argc >= 6!
         */
        double rate_hz = (argc >= 6) ? atof(argv[5]) : 0.0;
        double gap = (rate_hz > 0.0) ? (1.0 / rate_hz) : 0.0;
        char msg[512];
        memset(msg, 'M', sizeof(msg));
        while (now_s() < t_end) {
            double ts = now_s();
            snprintf(p1, sizeof(p1), "%s/spool_%d_%llu.msg", dir, (int)getpid(), (unsigned long long)(ops % 32));
            int fd = open(p1, O_CREAT | O_WRONLY | O_TRUNC, 0644);
            (void)write(fd, msg, sizeof(msg));
            fsync(fd);
            close(fd);
            unlink(p1);
            fsync(dir_fd);
            double dt = now_s() - ts;
            if (nlat < max_lats) lats[nlat++] = dt * 1000.0;
            logical_bytes += sizeof(msg);
            ops++;
            if (gap > 0.0) {
                double rem = gap - dt;
                if (rem > 0.0) {
                    struct timespec sl = { (time_t)rem, (long)((rem - (time_t)rem) * 1e9) };
                    nanosleep(&sl, NULL);
                }
            }
        }
    } else if (strcmp(mode, "atomic_json_rate") == 0) {
        double rate_hz = (argc >= 6) ? atof(argv[5]) : 10.0;
        double gap = (rate_hz > 0.0) ? (1.0 / rate_hz) : 0.0;
        snprintf(p1, sizeof(p1), "%s/state_%d.json.tmp", dir, (int)getpid());
        snprintf(p2, sizeof(p2), "%s/state_%d.json", dir, (int)getpid());
        char jbuf[256];
        while (now_s() < t_end) {
            double ts = now_s();
            int n = snprintf(jbuf, sizeof(jbuf),
                "{\"entity\":\"sensor.temp_01\",\"seq\":%llu,\"val\":24.7,\"unit\":\"C\","
                "\"updated\":\"2026-12-17T23:45:00Z\",\"status\":\"ok\",\"pad\":\"%080llu\"}\n",
                (unsigned long long)ops, (unsigned long long)ops);
            int fd = open(p1, O_CREAT | O_WRONLY | O_TRUNC, 0644);
            (void)write(fd, jbuf, (size_t)n);
            fsync(fd);
            close(fd);
            rename(p1, p2);
            fsync(dir_fd);
            double dt = now_s() - ts;
            if (nlat < max_lats) lats[nlat++] = dt * 1000.0;
            logical_bytes += (uint64_t)n;
            ops++;
            if (gap > 0.0) {
                double rem = gap - dt;
                if (rem > 0.0) {
                    struct timespec sl = { (time_t)rem, (long)((rem - (time_t)rem) * 1e9) };
                    nanosleep(&sl, NULL);
                }
            }
        }
        unlink(p1); unlink(p2);
    } else if (strcmp(mode, "crashloop_log") == 0) {
        /*
         * Realistic buggy container stuck in a retry/error loop writing
         * 128-byte JSON error records with synchronous flush (Tesla MCU1 pattern).
         */
        snprintf(p1, sizeof(p1), "%s/err_%d.log", dir, (int)getpid());
        int fd = open(p1, O_CREAT | O_WRONLY | O_TRUNC, 0644);
        char lbuf[128];
        while (now_s() < t_end) {
            double ts = now_s();
            int n = snprintf(lbuf, sizeof(lbuf),
                "{\"lvl\":\"ERR\",\"seq\":%08llu,\"msg\":\"upstream_timeout_retrying_conn_refused_edge_gw\"}\n",
                (unsigned long long)ops);
            (void)write(fd, lbuf, (size_t)n);
            fsync(fd);
            if (nlat < max_lats) lats[nlat++] = (now_s() - ts) * 1000.0;
            logical_bytes += (uint64_t)n;
            ops++;
        }
        close(fd);
        unlink(p1);
    } else if (strcmp(mode, "bypass_o_sync") == 0) {
        /* Bypass test: O_SYNC fd write() loop with ZERO fsync() calls */
        snprintf(p1, sizeof(p1), "%s/osync_%d.dat", dir, (int)getpid());
        int fd = open(p1, O_CREAT | O_RDWR | O_TRUNC | O_SYNC, 0644);
        char buf[128];
        memset(buf, 'Y', sizeof(buf));
        while (now_s() < t_end) {
            double ts = now_s();
            (void)pwrite(fd, buf, sizeof(buf), 0);
            if (nlat < max_lats) lats[nlat++] = (now_s() - ts) * 1000.0;
            logical_bytes += sizeof(buf);
            ops++;
        }
        close(fd);
        unlink(p1);
    } else if (strcmp(mode, "bypass_odirect") == 0) {
        /* Bypass test: O_DIRECT 4 KiB aligned pwrite() loop with ZERO fsync() calls.
         * extra == 1 (default): open(O_RDWR | O_DIRECT) directly;
         * extra == 2: open(O_RDWR) then fcntl(fd, F_SETFL, O_RDWR | O_DIRECT). */
        snprintf(p1, sizeof(p1), "%s/odirect_%d.dat", dir, (int)getpid());
        void *abuf = NULL;
        if (posix_memalign(&abuf, 4096, 4096) != 0 || !abuf) {
            close(dir_fd); free(lats); return 1;
        }
        memset(abuf, 'D', 4096);
        int pre_fd = open(p1, O_CREAT | O_RDWR | O_TRUNC, 0644);
        if (pre_fd >= 0) {
            for (int k = 0; k < 64; k++) (void)write(pre_fd, abuf, 4096);
            fsync(pre_fd);
            close(pre_fd);
        }
        t0 = now_s(); t_end = t0 + dur;
        int fd = -1;
        if (extra == 2) {
            fd = open(p1, O_RDWR, 0644);
            if (fd >= 0) (void)fcntl(fd, F_SETFL, O_RDWR | O_DIRECT);
        } else {
            fd = open(p1, O_RDWR | O_DIRECT, 0644);
        }
        if (fd >= 0) {
            while (now_s() < t_end) {
                double ts = now_s();
                ssize_t w = pwrite(fd, abuf, 4096, (off_t)((ops % 64) * 4096));
                if (w > 0) {
                    if (nlat < max_lats) lats[nlat++] = (now_s() - ts) * 1000.0;
                    logical_bytes += (uint64_t)w;
                    ops++;
                }
            }
            close(fd);
        }
        free(abuf);
        unlink(p1);
    } else if (strcmp(mode, "bypass_pwritev2") == 0) {
        /* Bypass test: pwritev2(..., RWF_SYNC) loop with ZERO fsync() calls */
        snprintf(p1, sizeof(p1), "%s/pwv2_%d.dat", dir, (int)getpid());
        int fd = open(p1, O_CREAT | O_RDWR | O_TRUNC, 0644);
        char buf[128];
        memset(buf, 'P', sizeof(buf));
        struct iovec iov = { .iov_base = buf, .iov_len = sizeof(buf) };
        while (now_s() < t_end) {
            double ts = now_s();
            (void)pwritev2(fd, &iov, 1, 0, RWF_SYNC);
            if (nlat < max_lats) lats[nlat++] = (now_s() - ts) * 1000.0;
            logical_bytes += sizeof(buf);
            ops++;
        }
        close(fd);
        unlink(p1);
    } else if (strcmp(mode, "bypass_msync") == 0) {
        /* Bypass test: mmap + 1B touch + msync(MS_SYNC) with ZERO fsync() calls */
        snprintf(p1, sizeof(p1), "%s/msync_%d.dat", dir, (int)getpid());
        int fd = open(p1, O_CREAT | O_RDWR | O_TRUNC, 0644);
        (void)ftruncate(fd, 16384);
        char *m = mmap(NULL, 16384, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (m != MAP_FAILED) {
            while (now_s() < t_end) {
                double ts = now_s();
                m[0] = (char)('a' + (ops % 26));
                (void)msync(m, 4096, MS_SYNC);
                if (nlat < max_lats) lats[nlat++] = (now_s() - ts) * 1000.0;
                logical_bytes += 1;
                ops++;
            }
            munmap(m, 16384);
        }
        close(fd);
        unlink(p1);
    } else if (strcmp(mode, "bypass_open_creat") == 0) {
        /* Un-synced metadata storm: rapid openat(O_CREAT|O_TRUNC) + close + unlink */
        while (now_s() < t_end) {
            double ts = now_s();
            snprintf(p1, sizeof(p1), "%s/oc_%d_%llu.tmp", dir, (int)getpid(), (unsigned long long)(ops % 64));
            int fd = open(p1, O_CREAT | O_RDWR | O_TRUNC, 0644);
            if (fd >= 0) close(fd);
            unlink(p1);
            if (nlat < max_lats) lats[nlat++] = (now_s() - ts) * 1000.0;
            ops++;
        }
    } else if (strcmp(mode, "sigurg_safety") == 0) {
        /* 100 Hz non-fatal SIGUSR1 storm (Go SIGURG preemption model) during paced fsync+rename */
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = sig_noop_handler;
        sa.sa_flags = SA_RESTART;
        sigaction(SIGUSR1, &sa, NULL);
        pthread_t sth;
        pthread_create(&sth, NULL, sig_storm_thread, &dur);
        snprintf(p1, sizeof(p1), "%s/sig_tmp_%d.dat", dir, (int)getpid());
        snprintf(p2, sizeof(p2), "%s/sig_tgt_%d.dat", dir, (int)getpid());
        uint64_t eintr_errs = 0;
        while (now_s() < t_end) {
            int fd = open(p1, O_CREAT | O_RDWR | O_TRUNC, 0644);
            if (fd < 0) { if (errno == EINTR) eintr_errs++; continue; }
            (void)write(fd, "S", 1);
            if (fsync(fd) < 0 && errno == EINTR) eintr_errs++;
            close(fd);
            if (rename(p1, p2) < 0 && errno == EINTR) eintr_errs++;
            if (fsync(dir_fd) < 0 && errno == EINTR) eintr_errs++;
            ops++;
        }
        pthread_join(sth, NULL);
        unlink(p1); unlink(p2);
        if (mpath && strcmp(mpath, "-") != 0) {
            FILE *mf = fopen(mpath, "w");
            if (mf) {
                fprintf(mf, "{\"workload\":\"sigurg_safety\",\"ops\":%llu,\"signals_delivered\":%d,\"eintr_errors\":%llu}\n",
                        (unsigned long long)ops, (int)g_sig_count, (unsigned long long)eintr_errs);
                fclose(mf);
            }
        }
        close(dir_fd); free(lats); return 0;
    } else if (strcmp(mode, "multithread_hol") == 0) {
        /* Multi-threaded container: heavy thread A paced + light thread B doing chmod */
        struct hol_args ha = { .dir = dir, .dur = dur, .ops = 0, .lats_ms = calloc(4096, sizeof(double)) };
        pthread_t lth;
        pthread_create(&lth, NULL, hol_light_thread, &ha);
        snprintf(p1, sizeof(p1), "%s/hol_heavy_%d.dat", dir, (int)getpid());
        int fd = open(p1, O_CREAT | O_RDWR | O_TRUNC, 0644);
        (void)write(fd, "H", 1);
        fsync(fd);
        while (now_s() < t_end) {
            (void)fsetxattr(fd, "user.h", "1234", 4, 0);
            fsync(fd);
            ops++;
        }
        close(fd); unlink(p1);
        pthread_join(lth, NULL);
        double lp50 = 0, lp99 = 0, lmax = 0;
        if (ha.ops > 0) {
            int n = ha.ops < 4096 ? ha.ops : 4096;
            qsort(ha.lats_ms, (size_t)n, sizeof(double), cmp_dbl);
            lp50 = ha.lats_ms[(size_t)(0.50 * n)];
            lp99 = ha.lats_ms[(size_t)(0.99 * n)];
            lmax = ha.lats_ms[n - 1];
        }
        if (mpath && strcmp(mpath, "-") != 0) {
            FILE *mf = fopen(mpath, "w");
            if (mf) {
                fprintf(mf, "{\"workload\":\"multithread_hol\",\"heavy_ops\":%llu,\"light_ops\":%d,\"light_p50_ms\":%.3f,\"light_p99_ms\":%.3f,\"light_max_ms\":%.3f}\n",
                        (unsigned long long)ops, ha.ops, lp50, lp99, lmax);
                fclose(mf);
            }
        }
        free(ha.lats_ms); close(dir_fd); free(lats); return 0;
    } else if (strcmp(mode, "syscall_rtt") == 0) {
        /* Honest tracee-side end-to-end RTT microbenchmark on tmpfs (/dev/shm) -> 0 disk I/O!
         * Interleaves fast-path openat(O_RDONLY), conditional openat2(O_RDONLY), and trapped ftruncate
         * after warmup so CPU frequency scaling / cache state cannot bias Bare vs WearWall! */
        int N = (extra > 100) ? extra : 5000;
        snprintf(p1, sizeof(p1), "/dev/shm/ww_rtt_%d.tmp", (int)getpid());
        int fd = open(p1, O_CREAT | O_RDWR | O_TRUNC, 0644);
        if (fd < 0) {
            snprintf(p1, sizeof(p1), "%s/ww_rtt_%d.tmp", dir, (int)getpid());
            fd = open(p1, O_CREAT | O_RDWR | O_TRUNC, 0644);
        }
        (void)ftruncate(fd, 4096);
        /* Warmup 500 iterations */
        for (int w = 0; w < 500; w++) {
            int rfd = open(p1, O_RDONLY);
            if (rfd >= 0) close(rfd);
        }
        double *it_us = calloc((size_t)N, sizeof(double));
        double *fp_us = calloc((size_t)N, sizeof(double));
        double *oa2_us = calloc((size_t)N, sizeof(double));
        struct { uint64_t flags; uint64_t mode; uint64_t resolve; } ohow = { O_RDONLY, 0, 0 };
        for (int i = 0; i < N; i++) {
            double s1 = now_s();
            int rfd = open(p1, O_RDONLY);
            fp_us[i] = (now_s() - s1) * 1e6;
            if (rfd >= 0) close(rfd);

            double s0 = now_s();
            (void)ftruncate(fd, 4096);
            it_us[i] = (now_s() - s0) * 1e6;

            double s2 = now_s();
            long r2 = syscall(__NR_openat2, AT_FDCWD, p1, &ohow, sizeof(ohow));
            oa2_us[i] = (now_s() - s2) * 1e6;
            if (r2 >= 0) close((int)r2);
        }
        close(fd); unlink(p1);
        qsort(it_us, (size_t)N, sizeof(double), cmp_dbl);
        qsort(fp_us, (size_t)N, sizeof(double), cmp_dbl);
        qsort(oa2_us, (size_t)N, sizeof(double), cmp_dbl);
        double it_sum = 0, fp_sum = 0, oa2_sum = 0;
        for (int i = 0; i < N; i++) { it_sum += it_us[i]; fp_sum += fp_us[i]; oa2_sum += oa2_us[i]; }
        if (mpath && strcmp(mpath, "-") != 0) {
            FILE *mf = fopen(mpath, "w");
            if (mf) {
                fprintf(mf, "{\"workload\":\"syscall_rtt\",\"samples\":%d,"
                            "\"intercepted_ftruncate_us\":{\"avg\":%.3f,\"p50\":%.3f,\"p95\":%.3f,\"p99\":%.3f},"
                            "\"intercepted_openat2_rdonly_us\":{\"avg\":%.3f,\"p50\":%.3f,\"p95\":%.3f,\"p99\":%.3f},"
                            "\"fastpath_openat_rdonly_us\":{\"avg\":%.3f,\"p50\":%.3f,\"p95\":%.3f,\"p99\":%.3f}}\n",
                        N,
                        it_sum / N, it_us[(size_t)(0.50 * N)], it_us[(size_t)(0.95 * N)], it_us[(size_t)(0.99 * N)],
                        oa2_sum / N, oa2_us[(size_t)(0.50 * N)], oa2_us[(size_t)(0.95 * N)], oa2_us[(size_t)(0.99 * N)],
                        fp_sum / N, fp_us[(size_t)(0.50 * N)], fp_us[(size_t)(0.95 * N)], fp_us[(size_t)(0.99 * N)]);
                fclose(mf);
            }
        }
        free(it_us); free(fp_us); free(oa2_us); close(dir_fd); free(lats); return 0;
    } else if (strcmp(mode, "phased_atomic") == 0) {
        /* Active ONLY during middle third [dur/3, 2*dur/3] for work-conserving idle-borrowing test */
        double t_sleep1 = dur / 3.0;
        double t_active = dur / 3.0;
        struct timespec sl1 = { (time_t)t_sleep1, (long)((t_sleep1 - (time_t)t_sleep1) * 1e9) };
        nanosleep(&sl1, NULL);
        double a_end = now_s() + t_active;
        snprintf(p1, sizeof(p1), "%s/ph_%d.tmp", dir, (int)getpid());
        snprintf(p2, sizeof(p2), "%s/ph_%d.json", dir, (int)getpid());
        char jbuf[256];
        while (now_s() < a_end) {
            int n = snprintf(jbuf, sizeof(jbuf), "{\"seq\":%llu,\"pad\":\"%0100llu\"}\n",
                             (unsigned long long)ops, (unsigned long long)ops);
            int fd = open(p1, O_CREAT | O_WRONLY | O_TRUNC, 0644);
            (void)write(fd, jbuf, (size_t)n);
            fsync(fd); close(fd);
            rename(p1, p2);
            fsync(dir_fd);
            logical_bytes += (uint64_t)n;
            ops++;
        }
        unlink(p1); unlink(p2);
        nanosleep(&sl1, NULL);
    } else if (strcmp(mode, "bypass_sync_file_range") == 0) {
        /* Bypass test: sync_file_range(WAIT_BEFORE|WRITE|WAIT_AFTER) with ZERO fsync() calls */
        snprintf(p1, sizeof(p1), "%s/sfr_%d.dat", dir, (int)getpid());
        int fd = open(p1, O_CREAT | O_RDWR | O_TRUNC, 0644);
        char buf[4096];
        memset(buf, 'R', sizeof(buf));
        while (now_s() < t_end) {
            double ts = now_s();
            (void)pwrite(fd, buf, sizeof(buf), 0);
            (void)sync_file_range(fd, 0, sizeof(buf),
                                  SYNC_FILE_RANGE_WAIT_BEFORE | SYNC_FILE_RANGE_WRITE | SYNC_FILE_RANGE_WAIT_AFTER);
            if (nlat < max_lats) lats[nlat++] = (now_s() - ts) * 1000.0;
            logical_bytes += sizeof(buf);
            ops++;
        }
        close(fd);
        unlink(p1);
    } else if (strcmp(mode, "bypass_short_lived_fork") == 0) {
        /* Short-lived child storm (< 15 ms lifetime): fork -> write 4 KiB + fsync + rename -> exit */
        char buf[4096];
        memset(buf, 'F', sizeof(buf));
        while (now_s() < t_end) {
            double ts = now_s();
            pid_t p = fork();
            if (p == 0) {
                snprintf(p1, sizeof(p1), "%s/sl_%d.tmp", dir, (int)getpid());
                snprintf(p2, sizeof(p2), "%s/sl_%d.dat", dir, (int)getpid());
                int fd = open(p1, O_CREAT | O_WRONLY | O_TRUNC, 0644);
                if (fd >= 0) {
                    (void)write(fd, buf, sizeof(buf));
                    fsync(fd);
                    close(fd);
                }
                rename(p1, p2);
                fsync(dir_fd);
                unlink(p2);
                _exit(0);
            } else if (p > 0) {
                waitpid(p, NULL, 0);
                if (nlat < max_lats) lats[nlat++] = (now_s() - ts) * 1000.0;
                logical_bytes += sizeof(buf);
                ops++;
            }
        }
    } else if (strcmp(mode, "atomic_json_rated") == 0) {
        /* Rate-locked AtomicJSON (extra = ops/s, default 25 Hz) for bidirectional anchor swap */
        double gap = (extra > 0) ? (1.0 / (double)extra) : (1.0 / 25.0);
        snprintf(p1, sizeof(p1), "%s/rstate_%d.json.tmp", dir, (int)getpid());
        snprintf(p2, sizeof(p2), "%s/rstate_%d.json", dir, (int)getpid());
        char jbuf[256];
        while (now_s() < t_end) {
            double ts = now_s();
            int n = snprintf(jbuf, sizeof(jbuf),
                "{\"entity\":\"sensor.rated\",\"seq\":%llu,\"val\":24.7,\"pad\":\"%080llu\"}\n",
                (unsigned long long)ops, (unsigned long long)ops);
            int fd = open(p1, O_CREAT | O_WRONLY | O_TRUNC, 0644);
            (void)write(fd, jbuf, (size_t)n);
            fsync(fd); close(fd);
            rename(p1, p2);
            fsync(dir_fd);
            double dt = now_s() - ts;
            if (nlat < max_lats) lats[nlat++] = dt * 1000.0;
            logical_bytes += (uint64_t)n;
            ops++;
            double rem = gap - dt;
            if (rem > 0.0) {
                struct timespec sl = { (time_t)rem, (long)((rem - (time_t)rem) * 1e9) };
                nanosleep(&sl, NULL);
            }
        }
        unlink(p1); unlink(p2);
    } else if (strcmp(mode, "overlay_copyup") == 0) {
        /* Inside real Docker overlay2: touch/append lower-layer files copied up to upperdir */
        const char *targets[] = {
            "/etc/services", "/etc/protocols", "/etc/shells", "/etc/profile",
            "/etc/hosts", "/etc/nsswitch.conf", "/etc/passwd", "/etc/group"
        };
        int nt = (int)(sizeof(targets) / sizeof(targets[0]));
        char line[64];
        while (now_s() < t_end) {
            double ts = now_s();
            const char *tgt = targets[ops % (uint64_t)nt];
            int fd = open(tgt, O_WRONLY | O_APPEND);
            if (fd >= 0) {
                int n = snprintf(line, sizeof(line), "# cu_%llu\n", (unsigned long long)ops);
                (void)write(fd, line, (size_t)n);
                fsync(fd);
                close(fd);
                logical_bytes += (uint64_t)n;
            }
            /* Also create + sync + unlink whiteout-triggering file inside overlay upperdir */
            snprintf(p1, sizeof(p1), "%s/ov_%d_%llu.msg", dir, (int)getpid(), (unsigned long long)(ops % 16));
            int sfd = open(p1, O_CREAT | O_WRONLY | O_TRUNC, 0644);
            if (sfd >= 0) {
                (void)write(sfd, line, 32);
                fsync(sfd);
                close(sfd);
                unlink(p1);
                fsync(dir_fd);
            }
            if (nlat < max_lats) lats[nlat++] = (now_s() - ts) * 1000.0;
            ops++;
        }
    } else if (strcmp(mode, "tracee_rtt_probe") == 0) {
        /* Measures genuine tracee-side trapped syscall RTT on /dev/shm tmpfs under live multi-tenant load */
        double rate = (extra > 0) ? (double)extra : 50.0;
        double gap = 1.0 / rate;
        char shmp[256];
        snprintf(shmp, sizeof(shmp), "/dev/shm/ww_rtt_%d.dat", (int)getpid());
        int sfd = open(shmp, O_CREAT | O_RDWR | O_TRUNC, 0644);
        if (sfd >= 0) {
            while (now_s() < t_end) {
                double ts = now_s();
                (void)ftruncate(sfd, (off_t)((ops & 1) ? 4096 : 8192));
                double dt = now_s() - ts;
                if (nlat < max_lats) lats[nlat++] = dt * 1000.0; /* ms -> multiply by 1000 for us */
                ops++;
                double rem = gap - dt;
                if (rem > 0.0) {
                    struct timespec sl = { (time_t)rem, (long)((rem - (time_t)rem) * 1e9) };
                    nanosleep(&sl, NULL);
                }
            }
            close(sfd);
            unlink(shmp);
        }
    } else if (strcmp(mode, "async_buffered_writer") == 0) {
        /* Pure asynchronous buffered writes (NO fsync) at extra KiB/s (default 1024 KiB/s)
         * to test pending_dirty_bytes cross-epoch interaction alongside AtomicJSON! */
        double target_bps = (extra > 0) ? ((double)extra * 1024.0) : (1024.0 * 1024.0);
        snprintf(p1, sizeof(p1), "%s/async_buf_%d.dat", dir, (int)getpid());
        int fd = open(p1, O_CREAT | O_WRONLY | O_TRUNC, 0644);
        char bbuf[16384];
        memset(bbuf, 'B', sizeof(bbuf));
        double start_t = now_s();
        while (now_s() < t_end) {
            double ts = now_s();
            ssize_t w = write(fd, bbuf, sizeof(bbuf));
            if (w > 0) logical_bytes += (uint64_t)w;
            if (nlat < max_lats) lats[nlat++] = (now_s() - ts) * 1000.0;
            ops++;
            double expected_t = (double)logical_bytes / target_bps;
            double cur_t = now_s() - start_t;
            if (expected_t > cur_t) {
                double rem = expected_t - cur_t;
                if (rem > 0.05) rem = 0.05;
                struct timespec sl = { (time_t)rem, (long)((rem - (time_t)rem) * 1e9) };
                nanosleep(&sl, NULL);
            }
        }
        close(fd);
        unlink(p1);
    } else if (strcmp(mode, "partial_donor_atomic") == 0) {
        /* Partially active donor: runs at low rate (extra Hz, e.g., 4 Hz ~320 KiB/s < 1536 KiB/s)
         * during t in [0,10) and (20,30], then wakes to full burst during t in [10,20]! */
        double low_hz = (extra > 0) ? (double)extra : 4.0;
        double low_gap = 1.0 / low_hz;
        snprintf(p1, sizeof(p1), "%s/pd_%d.json.tmp", dir, (int)getpid());
        snprintf(p2, sizeof(p2), "%s/pd_%d.json", dir, (int)getpid());
        char jbuf[256];
        double start_t = now_s();
        while (now_s() < t_end) {
            double rel = now_s() - start_t;
            int burst_phase = (rel >= 10.0 && rel <= 20.0);
            double ts = now_s();
            int n = snprintf(jbuf, sizeof(jbuf),
                "{\"entity\":\"sensor.donor\",\"seq\":%llu,\"pad\":\"%080llu\"}\n",
                (unsigned long long)ops, (unsigned long long)ops);
            int fd = open(p1, O_CREAT | O_WRONLY | O_TRUNC, 0644);
            (void)write(fd, jbuf, (size_t)n);
            fsync(fd); close(fd);
            rename(p1, p2);
            fsync(dir_fd);
            double dt = now_s() - ts;
            if (nlat < max_lats) lats[nlat++] = dt * 1000.0;
            logical_bytes += (uint64_t)n;
            ops++;
            if (!burst_phase) {
                double rem = low_gap - dt;
                if (rem > 0.0) {
                    struct timespec sl = { (time_t)rem, (long)((rem - (time_t)rem) * 1e9) };
                    nanosleep(&sl, NULL);
                }
            }
        }
        unlink(p1); unlink(p2);
    } else if (strcmp(mode, "regime_shift_3phase") == 0) {
        /* Z-LFS Fig. 12 style non-stationary 3-phase container workload:
         * Phase 1 [0, T/3): low-amplification batched append_log (4 KiB + fdatasync)
         * Phase 2 [T/3, 2T/3): high-amplification atomic_json (create+fsync+rename+dir fsync, ~80 KiB/op)
         * Phase 3 [2T/3, T]: data-heavy 64 KiB SSTable compaction + rename + dir fsync (~110 KiB/op) */
        double p1_end = t0 + dur / 3.0;
        double p2_end = t0 + (2.0 * dur) / 3.0;
        uint64_t p1_ops = 0, p2_ops = 0, p3_ops = 0;

        /* Phase 1 */
        snprintf(p1, sizeof(p1), "%s/rs_app_%d.log", dir, (int)getpid());
        int lfd = open(p1, O_CREAT | O_WRONLY | O_TRUNC, 0644);
        char lbuf[4096];
        memset(lbuf, 'A', sizeof(lbuf));
        while (now_s() < p1_end) {
            double ts = now_s();
            (void)write(lfd, lbuf, sizeof(lbuf));
            fdatasync(lfd);
            if (nlat < max_lats) lats[nlat++] = (now_s() - ts) * 1000.0;
            logical_bytes += sizeof(lbuf);
            p1_ops++; ops++;
        }
        close(lfd); unlink(p1);

        /* Phase 2 */
        snprintf(p1, sizeof(p1), "%s/rs_st_%d.tmp", dir, (int)getpid());
        snprintf(p2, sizeof(p2), "%s/rs_st_%d.json", dir, (int)getpid());
        char jbuf[256];
        while (now_s() < p2_end) {
            double ts = now_s();
            int n = snprintf(jbuf, sizeof(jbuf), "{\"phase\":2,\"seq\":%llu,\"pad\":\"%090llu\"}\n",
                             (unsigned long long)ops, (unsigned long long)ops);
            int fd = open(p1, O_CREAT | O_WRONLY | O_TRUNC, 0644);
            (void)write(fd, jbuf, (size_t)n);
            fsync(fd); close(fd);
            rename(p1, p2);
            fsync(dir_fd);
            if (nlat < max_lats) lats[nlat++] = (now_s() - ts) * 1000.0;
            logical_bytes += (uint64_t)n;
            p2_ops++; ops++;
        }
        unlink(p1); unlink(p2);

        /* Phase 3 */
        char sst[65536];
        memset(sst, 'S', sizeof(sst));
        while (now_s() < t_end) {
            double ts = now_s();
            snprintf(p1, sizeof(p1), "%s/rs_sst_%d.tmp", dir, (int)getpid());
            snprintf(p2, sizeof(p2), "%s/rs_sst_%d_%llu.sst", dir, (int)getpid(), (unsigned long long)(p3_ops % 4));
            int fd = open(p1, O_CREAT | O_WRONLY | O_TRUNC, 0644);
            (void)write(fd, sst, sizeof(sst));
            fsync(fd); close(fd);
            rename(p1, p2);
            fsync(dir_fd);
            if (nlat < max_lats) lats[nlat++] = (now_s() - ts) * 1000.0;
            logical_bytes += sizeof(sst);
            p3_ops++; ops++;
        }
        for (int k = 0; k < 4; k++) {
            snprintf(p2, sizeof(p2), "%s/rs_sst_%d_%d.sst", dir, (int)getpid(), k);
            unlink(p2);
        }
        if (mpath && strcmp(mpath, "-") != 0) {
            double el = now_s() - t0;
            double p50 = 0, p99 = 0;
            if (nlat > 0) {
                qsort(lats, nlat, sizeof(double), cmp_dbl);
                p50 = lats[(size_t)(0.50 * nlat)];
                p99 = lats[(size_t)(0.99 * nlat)];
            }
            FILE *mf = fopen(mpath, "w");
            if (mf) {
                fprintf(mf, "{\"workload\":\"regime_shift_3phase\",\"ops\":%llu,\"p1_ops\":%llu,"
                            "\"p2_ops\":%llu,\"p3_ops\":%llu,\"logical_bytes\":%llu,"
                            "\"elapsed_s\":%.4f,\"p50_ms\":%.3f,\"p99_ms\":%.3f}\n",
                        (unsigned long long)ops, (unsigned long long)p1_ops,
                        (unsigned long long)p2_ops, (unsigned long long)p3_ops,
                        (unsigned long long)logical_bytes, el, p50, p99);
                fclose(mf);
            }
            close(dir_fd); free(lats); return 0;
        }
    } else {
        fprintf(stderr, "Unknown workload mode: %s\n", mode);
        close(dir_fd);
        free(lats);
        return 1;
    }

    double elapsed = now_s() - t0;
    close(dir_fd);
    write_metrics(mpath, mode, ops, logical_bytes, elapsed, lats, nlat);
    free(lats);
    return 0;
}
