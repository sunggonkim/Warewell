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
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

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
        if (mpath && strcmp(mpath, "-") != 0) {
            FILE *f = fopen(mpath, "w");
            if (f) {
                fprintf(f, "{\"io_uring_ret\":%ld,\"errno\":%d,\"blocked_eperm\":%s}\n",
                        r, e, (r < 0 && e == EPERM) ? "true" : "false");
                fclose(f);
            }
        }
        return (r < 0 && e == EPERM) ? 0 : 2;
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
         */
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
            if (nlat < max_lats) lats[nlat++] = (now_s() - ts) * 1000.0;
            logical_bytes += sizeof(msg);
            ops++;
        }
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
