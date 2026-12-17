#define _GNU_SOURCE
/*
 * WearWall Admission-Control & Causality-Aware Attribution Supervisor (wearwall_gate)
 *
 * Implements the 3-layer separation cleanly on unmodified Linux 6.18:
 *   Layer 1 (Attribution):  Tracks per-tenant (H_i, M_i, S_i) causality counters +
 *                           /proc/<pid>/io exact task write_bytes +
 *                           /sys/block/mmcblk0/stat host-visible block writes +
 *                           /proc/fs/jbd2/<dev>/info transaction counts.
 *                           Decomposes host-visible writes into:
 *                             (a) exact_task_bytes
 *                             (b) exact_single_tenant_jbd2_bytes
 *                             (c) causality_proportional_jbd2_bytes
 *                             (d) shared_background_overhead_bytes
 *   Layer 2 (Enforcement):  SECCOMP_RET_USER_NOTIF pre-syscall-entry admission gate.
 *                           Sleeps ONLY before entering kernel/jbd2 locks ->
 *                           guaranteed deadlock-free and priority-inversion-free.
 *                           Blocks io_uring_setup (-EPERM) to prevent async fsync bypass.
 *   Layer 3 (Controller):   4 selectable policies for apples-to-apples evaluation:
 *                             - none          (unprotected cgroup v2 baseline)
 *                             - naive_fsync   (uniform fsync/s cap for all tenants)
 *                             - global_stall  (simulates direct jbd2/global throttling)
 *                             - wearwall      (per-tenant wear-aware token bucket + burst)
 */

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <math.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MAX_TENANTS 16
#define MAX_ARGS    64
#define MAX_LAT_SAMPLES 65536

enum ww_mode {
    MODE_NONE = 0,
    MODE_NAIVE_FSYNC = 1,
    MODE_GLOBAL_STALL = 2,
    MODE_WEARWALL = 3,
};

struct tenant_cfg {
    char name[64];
    double wear_budget_bps;   /* Host-visible estimated block write budget (bytes/s) */
    double burst_bytes;       /* Token bucket burst capacity (bytes) */
    double naive_sync_hz;     /* Used only in MODE_NAIVE_FSYNC */
    int    block_io_uring;    /* 1 = return EPERM on io_uring_setup */
    char   cmd_buf[1024];
    char  *argv[MAX_ARGS];
};

struct tenant_state {
    struct tenant_cfg cfg;
    int idx;
    pid_t pid;
    int listener_fd;
    volatile int exited;
    int exit_code;
    uint64_t start_ns;
    uint64_t end_ns;

    /* Causality counters (protected by mu) */
    pthread_mutex_t mu;
    uint64_t H_handles;
    uint64_t M_dirty_meta;
    uint64_t S_syncs;
    uint64_t xattr_ops;
    uint64_t dir_meta_ops;
    uint64_t alloc_meta_ops;

    /* Snapshot for 100ms window attribution */
    uint64_t prev_H;
    uint64_t prev_M;
    uint64_t prev_S;
    uint64_t prev_task_wbytes;
    uint64_t prev_task_wchar;

    /* Attributed bytes (exact vs proportional) */
    uint64_t exact_task_wbytes;
    uint64_t exact_task_wchar;
    double   exact_jbd2_bytes;
    double   prop_jbd2_bytes;
    double   model_est_bytes;

    /* Token bucket state (MODE_WEARWALL & MODE_NAIVE_FSYNC) */
    double   tokens;
    uint64_t last_refill_ns;
    uint64_t last_sync_ns;

    /* Pacing & overhead telemetry */
    uint64_t notif_count;
    uint64_t paced_count;
    uint64_t paced_sleep_ns;
    uint64_t notif_ovhd_sum_ns;
    uint32_t *lat_samples_us;
    size_t   lat_count;

    pthread_t thread;
};

/* Global controller parameters */
static enum ww_mode g_mode = MODE_NONE;
static double g_alpha = 2048.0;    /* Cost per handle start H_i (bytes) */
static double g_beta  = 4096.0;    /* Cost per dirty metadata block M_i (bytes) */
static double g_gamma = 12288.0;   /* Cost per sync commit trigger S_i (bytes) */
static double g_global_budget_bps = 1500000.0; /* Used in MODE_GLOBAL_STALL */
static double g_global_burst_bytes = 262144.0;
static double g_max_pace_ms = 200.0; /* Starvation bound: max single syscall sleep */
static int g_include_data_budget = 0; /* 1 = also charge exact_task_wbytes to wear bucket */

static pthread_mutex_t g_global_mu = PTHREAD_MUTEX_INITIALIZER;
static double g_global_tokens = 262144.0;
static uint64_t g_global_last_refill_ns = 0;

static struct tenant_state g_tenants[MAX_TENANTS];
static int g_num_tenants = 0;
static volatile int g_all_done = 0;

/* Shared background overhead accumulator */
static double g_shared_bg_overhead_bytes = 0.0;
static uint64_t g_host_bytes_total = 0;
static uint64_t g_host_wios_total = 0;
static uint64_t g_jbd2_tx_total = 0;

static uint64_t mono_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void sleep_ns(uint64_t ns)
{
    if (ns == 0) return;
    struct timespec req = {
        .tv_sec = (time_t)(ns / 1000000000ULL),
        .tv_nsec = (long)(ns % 1000000000ULL),
    };
    while (nanosleep(&req, &req) == -1 && errno == EINTR) {}
}

/* Read /sys/block/mmcblk0/stat -> write IOs and host-visible write bytes */
static int read_mmc_stat(uint64_t *wios, uint64_t *wbytes)
{
    FILE *f = fopen("/sys/block/mmcblk0/stat", "r");
    if (!f) return -1;
    unsigned long long vals[11] = {0};
    int n = fscanf(f, "%llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu",
                   &vals[0], &vals[1], &vals[2], &vals[3], &vals[4],
                   &vals[5], &vals[6], &vals[7], &vals[8], &vals[9], &vals[10]);
    fclose(f);
    if (n < 7) return -1;
    *wios = (uint64_t)vals[4];
    *wbytes = (uint64_t)vals[6] * 512ULL;
    return 0;
}

/* Read /proc/fs/jbd2/mmcblk0p2-8/info -> transactions count */
static int read_jbd2_tx(uint64_t *tx_out)
{
    FILE *f = fopen("/proc/fs/jbd2/mmcblk0p2-8/info", "r");
    if (!f) return -1;
    unsigned long long tx = 0;
    int ok = (fscanf(f, "%llu transactions", &tx) == 1) ? 0 : -1;
    fclose(f);
    if (ok == 0) *tx_out = (uint64_t)tx;
    return ok;
}

/* Read /proc/<pid>/io -> wchar and write_bytes */
static int read_pid_io(pid_t pid, uint64_t *wchar_out, uint64_t *wbytes_out)
{
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/io", (int)pid);
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    char line[128];
    uint64_t wc = 0, wb = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "wchar:", 6) == 0)
            wc = strtoull(line + 6, NULL, 10);
        else if (strncmp(line, "write_bytes:", 12) == 0)
            wb = strtoull(line + 12, NULL, 10);
    }
    fclose(f);
    *wchar_out = wc;
    *wbytes_out = wb;
    return 0;
}

/* Sum /proc/<pid>/io for root pid + direct/descendant children sharing pgid */
static void read_tenant_tree_io(pid_t root_pid, uint64_t *wchar_sum, uint64_t *wbytes_sum)
{
    uint64_t wc_tot = 0, wb_tot = 0;
    pid_t target_pgid = root_pid;
    DIR *d = opendir("/proc");
    if (!d) {
        read_pid_io(root_pid, &wc_tot, &wb_tot);
        *wchar_sum = wc_tot;
        *wbytes_sum = wb_tot;
        return;
    }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!isdigit((unsigned char)de->d_name[0])) continue;
        pid_t p = (pid_t)atoi(de->d_name);
        if (p == root_pid || getpgid(p) == target_pgid) {
            uint64_t wc = 0, wb = 0;
            if (read_pid_io(p, &wc, &wb) == 0) {
                wc_tot += wc;
                wb_tot += wb;
            }
        }
    }
    closedir(d);
    *wchar_sum = wc_tot;
    *wbytes_sum = wb_tot;
}

/* Pass fd over Unix domain socket via SCM_RIGHTS */
static int send_fd(int sock, int fd)
{
    struct msghdr msg = {0};
    char buf[CMSG_SPACE(sizeof(fd))];
    memset(buf, 0, sizeof(buf));
    char dummy = 'F';
    struct iovec io = { .iov_base = &dummy, .iov_len = 1 };
    msg.msg_iov = &io;
    msg.msg_iovlen = 1;
    msg.msg_control = buf;
    msg.msg_controllen = sizeof(buf);
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(fd));
    memcpy(CMSG_DATA(cmsg), &fd, sizeof(fd));
    return sendmsg(sock, &msg, 0) < 0 ? -1 : 0;
}

static int recv_fd(int sock)
{
    struct msghdr msg = {0};
    char buf[CMSG_SPACE(sizeof(int))];
    char dummy = 0;
    struct iovec io = { .iov_base = &dummy, .iov_len = 1 };
    msg.msg_iov = &io;
    msg.msg_iovlen = 1;
    msg.msg_control = buf;
    msg.msg_controllen = sizeof(buf);
    if (recvmsg(sock, &msg, 0) <= 0) return -1;
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (!cmsg || cmsg->cmsg_type != SCM_RIGHTS) return -1;
    int fd = -1;
    memcpy(&fd, CMSG_DATA(cmsg), sizeof(fd));
    return fd;
}

/* Install seccomp BPF filter returning listener fd for metadata & sync syscalls */
static int install_seccomp_filter(int block_io_uring)
{
    struct sock_filter filter[64];
    int i = 0;

    /* Check arch == AUDIT_ARCH_AARCH64 */
    filter[i++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch));
    filter[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 1, 0);
    filter[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);

    /* Load syscall nr */
    filter[i++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));

    /* Optional io_uring_setup guard to prevent async fsync bypass */
    if (block_io_uring) {
        filter[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_io_uring_setup, 0, 1);
        filter[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA));
    }

    static const int watched_nrs[] = {
        __NR_fsync,
        __NR_fdatasync,
        __NR_sync,
        __NR_syncfs,
        __NR_setxattr,
        __NR_lsetxattr,
        __NR_fsetxattr,
        __NR_removexattr,
        __NR_fremovexattr,
        __NR_renameat,
        __NR_renameat2,
        __NR_unlinkat,
        __NR_mkdirat,
        __NR_linkat,
        __NR_symlinkat,
        __NR_fallocate,
        __NR_ftruncate,
    };
    int n_watched = (int)(sizeof(watched_nrs) / sizeof(watched_nrs[0]));
    for (int k = 0; k < n_watched; k++) {
        /* Jump to USER_NOTIF (at end - 1) if matched, else next */
        int jt = (n_watched - 1 - k) + 1; /* skip remaining jumps + ALLOW */
        filter[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, watched_nrs[k], jt, 0);
    }
    filter[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    filter[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF);

    struct sock_fprog prog = {
        .len = (unsigned short)i,
        .filter = filter,
    };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) return -1;
    return (int)syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog);
}

/* Compute pacing delay in ns for a tenant before allowing syscall into kernel */
static uint64_t compute_admission_delay_ns(struct tenant_state *ts, int is_sync, double op_cost)
{
    uint64_t now = mono_ns();
    if (g_mode == MODE_NONE) {
        return 0;
    }

    if (g_mode == MODE_NAIVE_FSYNC) {
        if (!is_sync || ts->cfg.naive_sync_hz <= 0.0) return 0;
        double min_gap_ns = 1e9 / ts->cfg.naive_sync_hz;
        pthread_mutex_lock(&ts->mu);
        uint64_t delay = 0;
        if (ts->last_sync_ns != 0 && (double)(now - ts->last_sync_ns) < min_gap_ns) {
            delay = (uint64_t)(min_gap_ns - (double)(now - ts->last_sync_ns));
        }
        ts->last_sync_ns = now + delay;
        pthread_mutex_unlock(&ts->mu);
        return delay;
    }

    if (g_mode == MODE_GLOBAL_STALL) {
        /* Shared global journal throttle -> stalls ALL tenants when global budget depleted! */
        pthread_mutex_lock(&g_global_mu);
        if (g_global_last_refill_ns == 0) g_global_last_refill_ns = now;
        double dt_s = (double)(now - g_global_last_refill_ns) * 1e-9;
        g_global_tokens += dt_s * g_global_budget_bps;
        if (g_global_tokens > g_global_burst_bytes) g_global_tokens = g_global_burst_bytes;
        g_global_last_refill_ns = now;

        uint64_t delay = 0;
        if (g_global_tokens >= op_cost) {
            g_global_tokens -= op_cost;
        } else {
            double deficit = op_cost - g_global_tokens;
            double wait_s = deficit / g_global_budget_bps;
            if (wait_s * 1000.0 > g_max_pace_ms) wait_s = g_max_pace_ms * 1e-3;
            delay = (uint64_t)(wait_s * 1e9);
            g_global_tokens = 0.0;
        }
        pthread_mutex_unlock(&g_global_mu);
        return delay;
    }

    /* MODE_WEARWALL: Per-tenant causality-aware wear token bucket (isolated!) */
    pthread_mutex_lock(&ts->mu);
    if (ts->last_refill_ns == 0) ts->last_refill_ns = now;
    double dt_s = (double)(now - ts->last_refill_ns) * 1e-9;
    ts->tokens += dt_s * ts->cfg.wear_budget_bps;
    if (ts->tokens > ts->cfg.burst_bytes) ts->tokens = ts->cfg.burst_bytes;
    ts->last_refill_ns = now;

    uint64_t delay = 0;
    if (ts->tokens >= op_cost) {
        ts->tokens -= op_cost;
    } else {
        double deficit = op_cost - ts->tokens;
        double wait_s = deficit / ts->cfg.wear_budget_bps;
        if (wait_s * 1000.0 > g_max_pace_ms) wait_s = g_max_pace_ms * 1e-3;
        delay = (uint64_t)(wait_s * 1e9);
        /* Deduct post-sleep net tokens */
        ts->tokens = 0.0;
        ts->last_refill_ns = now + delay;
    }
    pthread_mutex_unlock(&ts->mu);
    return delay;
}

static void *tenant_supervisor_thread(void *arg)
{
    struct tenant_state *ts = (struct tenant_state *)arg;
    struct seccomp_notif req;
    struct seccomp_notif_resp resp;

    while (1) {
        struct pollfd pfd = { .fd = ts->listener_fd, .events = POLLIN };
        int pr = poll(&pfd, 1, 50);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) {
            if (ts->exited) break;
            continue;
        }
        if ((pfd.revents & POLLHUP) && !(pfd.revents & POLLIN)) {
            break;
        }

        memset(&req, 0, sizeof(req));
        if (ioctl(ts->listener_fd, SECCOMP_IOCTL_NOTIF_RECV, &req) < 0) {
            if (errno == EINTR) continue;
            if (errno == ENOENT) continue;
            break;
        }

        uint64_t t0 = mono_ns();
        int nr = req.data.nr;
        int is_sync = 0;
        uint64_t dH = 0, dM = 0, dS = 0;
        double op_cost = 0.0;

        switch (nr) {
        case __NR_fsync:
        case __NR_fdatasync:
            is_sync = 1;
            dS = 1;
            op_cost = g_gamma;
            break;
        case __NR_sync:
        case __NR_syncfs:
            is_sync = 1;
            dS = 4; /* global sync forces full journal + dirty page flush */
            op_cost = 4.0 * g_gamma;
            break;
        case __NR_setxattr:
        case __NR_lsetxattr:
        case __NR_fsetxattr:
        case __NR_removexattr:
        case __NR_fremovexattr:
            dH = 1; dM = 1;
            op_cost = g_alpha + g_beta;
            ts->xattr_ops++;
            break;
        case __NR_renameat:
        case __NR_renameat2:
        case __NR_unlinkat:
        case __NR_mkdirat:
        case __NR_linkat:
        case __NR_symlinkat:
            dH = 1; dM = 2;
            op_cost = g_alpha + 2.0 * g_beta;
            ts->dir_meta_ops++;
            break;
        case __NR_fallocate:
        case __NR_ftruncate:
            dH = 1; dM = 1;
            op_cost = g_alpha + g_beta;
            ts->alloc_meta_ops++;
            break;
        default:
            break;
        }

        pthread_mutex_lock(&ts->mu);
        ts->H_handles += dH;
        ts->M_dirty_meta += dM;
        ts->S_syncs += dS;
        ts->model_est_bytes += op_cost;
        pthread_mutex_unlock(&ts->mu);

        uint64_t pace_ns = compute_admission_delay_ns(ts, is_sync, op_cost);
        uint64_t t_pre_sleep = mono_ns();
        if (pace_ns > 0) {
            sleep_ns(pace_ns);
            ts->paced_count++;
            ts->paced_sleep_ns += pace_ns;
        }

        uint64_t t_send = mono_ns();
        memset(&resp, 0, sizeof(resp));
        resp.id = req.id;
        resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
        if (ioctl(ts->listener_fd, SECCOMP_IOCTL_NOTIF_SEND, &resp) < 0) {
            if (errno != ENOENT && errno != EINTR) {
                /* Process likely terminated while waiting */
            }
        }
        uint64_t t_done = mono_ns();

        /* Pure supervision overhead = (t_pre_sleep - t0) + (t_done - t_send) */
        uint64_t ovhd_ns = (t_pre_sleep - t0) + (t_done - t_send);
        ts->notif_count++;
        ts->notif_ovhd_sum_ns += ovhd_ns;
        if (ts->lat_count < MAX_LAT_SAMPLES) {
            ts->lat_samples_us[ts->lat_count++] = (uint32_t)(ovhd_ns / 1000ULL);
        }
    }
    return NULL;
}

/* Periodic 100 ms closed-loop attribution thread */
static void *telemetry_thread(void *arg)
{
    (void)arg;
    uint64_t prev_wios = 0, prev_wbytes = 0, prev_tx = 0;
    read_mmc_stat(&prev_wios, &prev_wbytes);
    read_jbd2_tx(&prev_tx);

    while (!g_all_done) {
        sleep_ns(50000000ULL); /* 50 ms window */

        uint64_t cur_wios = 0, cur_wbytes = 0, cur_tx = 0;
        if (read_mmc_stat(&cur_wios, &cur_wbytes) != 0) continue;
        read_jbd2_tx(&cur_tx);

        uint64_t d_host = (cur_wbytes >= prev_wbytes) ? (cur_wbytes - prev_wbytes) : 0;
        uint64_t d_wios = (cur_wios >= prev_wios) ? (cur_wios - prev_wios) : 0;
        uint64_t d_tx   = (cur_tx >= prev_tx) ? (cur_tx - prev_tx) : 0;
        prev_wbytes = cur_wbytes;
        prev_wios = cur_wios;
        prev_tx = cur_tx;

        g_host_bytes_total += d_host;
        g_host_wios_total += d_wios;
        g_jbd2_tx_total += d_tx;

        double scores[MAX_TENANTS] = {0};
        double score_sum = 0.0;
        int active_cnt = 0;
        int single_idx = -1;
        uint64_t d_task_sum = 0;

        for (int i = 0; i < g_num_tenants; i++) {
            struct tenant_state *ts = &g_tenants[i];
            uint64_t wc = 0, wb = 0;
            if (!ts->exited) {
                read_tenant_tree_io(ts->pid, &wc, &wb);
                if (wb >= ts->prev_task_wbytes) {
                    uint64_t dwb = wb - ts->prev_task_wbytes;
                    ts->exact_task_wbytes += dwb;
                    d_task_sum += dwb;
                    ts->prev_task_wbytes = wb;
                    if (g_include_data_budget && g_mode == MODE_WEARWALL && dwb > 0) {
                        pthread_mutex_lock(&ts->mu);
                        ts->tokens -= (double)dwb;
                        if (ts->tokens < -ts->cfg.burst_bytes) ts->tokens = -ts->cfg.burst_bytes;
                        pthread_mutex_unlock(&ts->mu);
                    }
                }
                if (wc >= ts->prev_task_wchar) {
                    ts->exact_task_wchar += (wc - ts->prev_task_wchar);
                    ts->prev_task_wchar = wc;
                }
            }

            pthread_mutex_lock(&ts->mu);
            uint64_t dH = ts->H_handles - ts->prev_H;
            uint64_t dM = ts->M_dirty_meta - ts->prev_M;
            uint64_t dS = ts->S_syncs - ts->prev_S;
            ts->prev_H = ts->H_handles;
            ts->prev_M = ts->M_dirty_meta;
            ts->prev_S = ts->S_syncs;
            pthread_mutex_unlock(&ts->mu);

            double sc = g_alpha * (double)dH + g_beta * (double)dM + g_gamma * (double)dS;
            scores[i] = sc;
            if (sc > 0.0) {
                score_sum += sc;
                active_cnt++;
                single_idx = i;
            }
        }

        double d_unacc = (d_host > d_task_sum) ? (double)(d_host - d_task_sum) : 0.0;
        if (d_unacc > 0.0) {
            if (active_cnt == 0) {
                g_shared_bg_overhead_bytes += d_unacc;
            } else if (active_cnt == 1) {
                g_tenants[single_idx].exact_jbd2_bytes += d_unacc;
            } else {
                for (int i = 0; i < g_num_tenants; i++) {
                    if (scores[i] > 0.0) {
                        g_tenants[i].prop_jbd2_bytes += d_unacc * (scores[i] / score_sum);
                    }
                }
            }
        }
    }
    return NULL;
}

static int cmp_u32(const void *a, const void *b)
{
    uint32_t x = *(const uint32_t *)a;
    uint32_t y = *(const uint32_t *)b;
    return (x > y) - (x < y);
}

static int parse_tenant_spec(const char *spec, struct tenant_cfg *cfg)
{
    /* Format: name|wear_budget_bps|burst_bytes|naive_sync_hz|cmd arg1 arg2 ... */
    char tmp[1280];
    snprintf(tmp, sizeof(tmp), "%s", spec);
    char *p1 = strchr(tmp, '|'); if (!p1) return -1; *p1++ = '\0';
    char *p2 = strchr(p1, '|');  if (!p2) return -1; *p2++ = '\0';
    char *p3 = strchr(p2, '|');  if (!p3) return -1; *p3++ = '\0';
    char *p4 = strchr(p3, '|');  if (!p4) return -1; *p4++ = '\0';

    snprintf(cfg->name, sizeof(cfg->name), "%.63s", tmp);
    cfg->wear_budget_bps = atof(p1);
    cfg->burst_bytes     = atof(p2);
    cfg->naive_sync_hz   = atof(p3);
    cfg->block_io_uring  = 1;
    snprintf(cfg->cmd_buf, sizeof(cfg->cmd_buf), "%s", p4);

    int argc = 0;
    char *saveptr = NULL;
    char *tok = strtok_r(cfg->cmd_buf, " \t", &saveptr);
    while (tok && argc < MAX_ARGS - 1) {
        cfg->argv[argc++] = tok;
        tok = strtok_r(NULL, " \t", &saveptr);
    }
    cfg->argv[argc] = NULL;
    return (argc > 0) ? 0 : -1;
}

int main(int argc, char **argv)
{
    const char *out_path = NULL;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
            const char *m = argv[++i];
            if (strcmp(m, "none") == 0) g_mode = MODE_NONE;
            else if (strcmp(m, "naive_fsync") == 0) g_mode = MODE_NAIVE_FSYNC;
            else if (strcmp(m, "global_stall") == 0) g_mode = MODE_GLOBAL_STALL;
            else if (strcmp(m, "wearwall") == 0) g_mode = MODE_WEARWALL;
            else { fprintf(stderr, "Unknown mode: %s\n", m); return 1; }
        } else if (strcmp(argv[i], "--alpha") == 0 && i + 1 < argc) {
            g_alpha = atof(argv[++i]);
        } else if (strcmp(argv[i], "--beta") == 0 && i + 1 < argc) {
            g_beta = atof(argv[++i]);
        } else if (strcmp(argv[i], "--gamma") == 0 && i + 1 < argc) {
            g_gamma = atof(argv[++i]);
        } else if (strcmp(argv[i], "--global-budget-bps") == 0 && i + 1 < argc) {
            g_global_budget_bps = atof(argv[++i]);
        } else if (strcmp(argv[i], "--global-burst") == 0 && i + 1 < argc) {
            g_global_burst_bytes = atof(argv[++i]);
            g_global_tokens = g_global_burst_bytes;
        } else if (strcmp(argv[i], "--max-pace-ms") == 0 && i + 1 < argc) {
            g_max_pace_ms = atof(argv[++i]);
        } else if (strcmp(argv[i], "--include-data-budget") == 0 && i + 1 < argc) {
            g_include_data_budget = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
            out_path = argv[++i];
        } else if (strcmp(argv[i], "--tenant") == 0 && i + 1 < argc) {
            if (g_num_tenants >= MAX_TENANTS) { fprintf(stderr, "Too many tenants\n"); return 1; }
            if (parse_tenant_spec(argv[++i], &g_tenants[g_num_tenants].cfg) != 0) {
                fprintf(stderr, "Bad --tenant spec\n"); return 1;
            }
            g_num_tenants++;
        }
    }

    if (g_num_tenants == 0) {
        fprintf(stderr, "Usage: wearwall_gate --mode <none|naive_fsync|global_stall|wearwall> --out <json> --tenant 'name|bps|burst|sync_hz|cmd...'\n");
        return 1;
    }

    int start_pipe[2];
    if (pipe(start_pipe) < 0) { perror("pipe"); return 1; }

    uint64_t wall_t0 = mono_ns();
    uint64_t mmc_wios_b = 0, mmc_wbytes_b = 0, jbd_tx_b = 0;
    sync();
    sleep_ns(200000000ULL);
    read_mmc_stat(&mmc_wios_b, &mmc_wbytes_b);
    read_jbd2_tx(&jbd_tx_b);

    for (int i = 0; i < g_num_tenants; i++) {
        struct tenant_state *ts = &g_tenants[i];
        ts->idx = i;
        pthread_mutex_init(&ts->mu, NULL);
        ts->tokens = ts->cfg.burst_bytes;
        ts->lat_samples_us = calloc(MAX_LAT_SAMPLES, sizeof(uint32_t));

        int sv[2];
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0) { perror("socketpair"); return 1; }

        pid_t pid = fork();
        if (pid < 0) { perror("fork"); return 1; }
        if (pid == 0) {
            close(sv[0]);
            close(start_pipe[1]);
            setpgid(0, 0); /* Own process group so child forks are attributed together */
            int nfd = install_seccomp_filter(ts->cfg.block_io_uring);
            if (nfd < 0) { perror("install_seccomp_filter"); _exit(126); }
            if (send_fd(sv[1], nfd) < 0) { perror("send_fd"); _exit(125); }
            close(nfd);
            close(sv[1]);
            /* Wait for synchronized start barrier */
            char b = 0;
            (void)read(start_pipe[0], &b, 1);
            close(start_pipe[0]);
            execvp(ts->cfg.argv[0], ts->cfg.argv);
            perror("execvp");
            _exit(127);
        }

        close(sv[1]);
        ts->pid = pid;
        ts->listener_fd = recv_fd(sv[0]);
        close(sv[0]);
        if (ts->listener_fd < 0) {
            fprintf(stderr, "Failed to receive seccomp listener fd for tenant %s\n", ts->cfg.name);
            return 1;
        }
        pthread_create(&ts->thread, NULL, tenant_supervisor_thread, ts);
    }

    pthread_t tel_th;
    pthread_create(&tel_th, NULL, telemetry_thread, NULL);

    /* Release start barrier for all tenants simultaneously */
    uint64_t launch_ns = mono_ns();
    for (int i = 0; i < g_num_tenants; i++) g_tenants[i].start_ns = launch_ns;
    close(start_pipe[0]);
    close(start_pipe[1]);

    /* Reap all tenant root processes */
    int remaining = g_num_tenants;
    while (remaining > 0) {
        int st = 0;
        pid_t w = waitpid(-1, &st, 0);
        if (w < 0) {
            if (errno == EINTR) continue;
            break;
        }
        for (int i = 0; i < g_num_tenants; i++) {
            if (g_tenants[i].pid == w) {
                /* Final exact /proc/<pid>/io already captured up to last 100ms window */
                g_tenants[i].end_ns = mono_ns();
                g_tenants[i].exit_code = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
                g_tenants[i].exited = 1;
                remaining--;
                break;
            }
        }
    }

    /* Final settle window (150ms) so in-flight jbd2 commits are flushed into stats */
    sleep_ns(150000000ULL);
    g_all_done = 1;
    pthread_join(tel_th, NULL);
    for (int i = 0; i < g_num_tenants; i++) {
        pthread_join(g_tenants[i].thread, NULL);
        close(g_tenants[i].listener_fd);
    }

    uint64_t mmc_wios_a = 0, mmc_wbytes_a = 0, jbd_tx_a = 0;
    read_mmc_stat(&mmc_wios_a, &mmc_wbytes_a);
    read_jbd2_tx(&jbd_tx_a);
    uint64_t wall_t1 = mono_ns();

    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);
    double sup_cpu_ms = (ru.ru_utime.tv_sec + ru.ru_stime.tv_sec) * 1000.0 +
                        (ru.ru_utime.tv_usec + ru.ru_stime.tv_usec) / 1000.0;

    FILE *out = out_path ? fopen(out_path, "w") : stdout;
    if (!out) { perror("fopen out"); return 1; }

    const char *mode_str = (g_mode == MODE_NONE) ? "none" :
                           (g_mode == MODE_NAIVE_FSYNC) ? "naive_fsync" :
                           (g_mode == MODE_GLOBAL_STALL) ? "global_stall" : "wearwall";

    fprintf(out, "{\n");
    fprintf(out, "  \"mode\": \"%s\",\n", mode_str);
    fprintf(out, "  \"wall_s\": %.4f,\n", (double)(wall_t1 - launch_ns) * 1e-9);
    fprintf(out, "  \"model_params\": {\"alpha\": %.1f, \"beta\": %.1f, \"gamma\": %.1f},\n",
            g_alpha, g_beta, g_gamma);
    fprintf(out, "  \"host_visible_mmc_bytes\": %llu,\n", (unsigned long long)(mmc_wbytes_a - mmc_wbytes_b));
    fprintf(out, "  \"host_visible_mmc_wios\": %llu,\n", (unsigned long long)(mmc_wios_a - mmc_wios_b));
    fprintf(out, "  \"jbd2_transactions_delta\": %llu,\n", (unsigned long long)(jbd_tx_a - jbd_tx_b));
    fprintf(out, "  \"shared_bg_overhead_bytes\": %.1f,\n", g_shared_bg_overhead_bytes);
    fprintf(out, "  \"supervisor_cpu_ms\": %.2f,\n", sup_cpu_ms);
    fprintf(out, "  \"supervisor_maxrss_kb\": %ld,\n", ru.ru_maxrss);
    fprintf(out, "  \"tenants\": [\n");

    for (int i = 0; i < g_num_tenants; i++) {
        struct tenant_state *ts = &g_tenants[i];
        double avg_ovhd_us = ts->notif_count ? ((double)ts->notif_ovhd_sum_ns / (double)ts->notif_count / 1000.0) : 0.0;
        uint32_t p50_us = 0, p99_us = 0;
        if (ts->lat_count > 0) {
            qsort(ts->lat_samples_us, ts->lat_count, sizeof(uint32_t), cmp_u32);
            p50_us = ts->lat_samples_us[(size_t)(0.50 * (double)ts->lat_count)];
            p99_us = ts->lat_samples_us[(size_t)(0.99 * (double)ts->lat_count)];
        }
        double total_attrib = (double)ts->exact_task_wbytes + ts->exact_jbd2_bytes + ts->prop_jbd2_bytes;

        fprintf(out, "    {\n");
        fprintf(out, "      \"name\": \"%s\",\n", ts->cfg.name);
        fprintf(out, "      \"exit_code\": %d,\n", ts->exit_code);
        fprintf(out, "      \"wall_s\": %.4f,\n", (double)(ts->end_ns - ts->start_ns) * 1e-9);
        fprintf(out, "      \"wear_budget_bps\": %.1f,\n", ts->cfg.wear_budget_bps);
        fprintf(out, "      \"burst_bytes\": %.1f,\n", ts->cfg.burst_bytes);
        fprintf(out, "      \"H_handles\": %llu,\n", (unsigned long long)ts->H_handles);
        fprintf(out, "      \"M_dirty_meta\": %llu,\n", (unsigned long long)ts->M_dirty_meta);
        fprintf(out, "      \"S_syncs\": %llu,\n", (unsigned long long)ts->S_syncs);
        fprintf(out, "      \"xattr_ops\": %llu,\n", (unsigned long long)ts->xattr_ops);
        fprintf(out, "      \"dir_meta_ops\": %llu,\n", (unsigned long long)ts->dir_meta_ops);
        fprintf(out, "      \"model_est_bytes\": %.1f,\n", ts->model_est_bytes);
        fprintf(out, "      \"exact_task_wchar\": %llu,\n", (unsigned long long)ts->exact_task_wchar);
        fprintf(out, "      \"exact_task_write_bytes\": %llu,\n", (unsigned long long)ts->exact_task_wbytes);
        fprintf(out, "      \"exact_jbd2_bytes\": %.1f,\n", ts->exact_jbd2_bytes);
        fprintf(out, "      \"prop_jbd2_bytes\": %.1f,\n", ts->prop_jbd2_bytes);
        fprintf(out, "      \"total_attributed_bytes\": %.1f,\n", total_attrib);
        fprintf(out, "      \"notif_count\": %llu,\n", (unsigned long long)ts->notif_count);
        fprintf(out, "      \"paced_count\": %llu,\n", (unsigned long long)ts->paced_count);
        fprintf(out, "      \"paced_sleep_ms\": %.2f,\n", (double)ts->paced_sleep_ns / 1e6);
        fprintf(out, "      \"notif_ovhd_avg_us\": %.2f,\n", avg_ovhd_us);
        fprintf(out, "      \"notif_ovhd_p50_us\": %u,\n", p50_us);
        fprintf(out, "      \"notif_ovhd_p99_us\": %u\n", p99_us);
        fprintf(out, "    }%s\n", (i + 1 < g_num_tenants) ? "," : "");
        free(ts->lat_samples_us);
    }

    fprintf(out, "  ]\n");
    fprintf(out, "}\n");
    if (out_path) fclose(out);
    (void)wall_t0;
    return 0;
}
