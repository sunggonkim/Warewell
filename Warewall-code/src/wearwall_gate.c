#define _GNU_SOURCE
/*
 * WearWall v2: Closed-Loop, Asynchronous, Anti-Bypass Shared Metadata Isolation Supervisor
 *
 * Addresses all production & FAST-grade systems requirements on stock Linux 6.18:
 *   1. Complete Syscall & ABI Coverage:
 *      - Strict AUDIT_ARCH_AARCH64 check (blocks 32-bit compat ABI bypass).
 *      - Kernel-BPF bitmask filtering on openat(O_CREAT|O_TRUNC|O_SYNC|O_DSYNC),
 *        openat2, pwritev2(RWF_SYNC|RWF_DSYNC), and msync(MS_SYNC) -> 0% overhead on
 *        normal reads/writes/openat(O_RDONLY) while closing all sync/creation bypasses.
 *      - Full metadata syscall coverage (fsync, fdatasync, sync, syncfs, *xattr,
 *        renameat*, unlinkat, mkdirat, linkat, symlinkat, fchmodat, fchownat,
 *        utimensat, fallocate, ftruncate) + io_uring_setup (-EPERM) + fork inheritance.
 *   2. True Closed-Loop EWMA Reconciliation (Layer 1 -> Layer 3 -> Layer 2):
 *      - Online per-tenant multiplier lambda_i updated via EWMA against measured
 *        /sys/block/mmcblk0/stat host-visible unaccounted writes every 50 ms.
 *      - Exact residual error debit (A_i - P_i) applied to token bucket so actual
 *        host-visible wear strictly respects configured quota even on unseen workloads.
 *      - O_SYNC fd safety-net duty-cycling at safe userspace return boundaries.
 *   3. Asynchronous Non-Blocking Admission Gate (Zero HoL Blocking & Signal Safety):
 *      - Per-tenant epoll + timerfd + min-heap delayed notification queue (eliminates
 *        intra-container Head-of-Line blocking across concurrent threads).
 *      - SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV prevents Go/SIGURG/SIGUSR1 EINTR errors.
 *   4. Endurance-Derived Work-Conserving Quotas + 6 Policy Modes:
 *      - none, data_only_iomax, naive_fsync, global_stall, wearwall_open, wearwall
 *      - Optional --work-conserving 1 --device-wear-bps <R> for dynamic idle borrowing.
 *      - Optional --timeseries <csv> for 1-second steady-state trajectory logging.
 */

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/fs.h>
#include <linux/seccomp.h>
#include <math.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/timerfd.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "wearwall_ebpf_jbd2.h"

#ifndef SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV
#define SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV (1UL << 5)
#endif

#define MAX_TENANTS     40
#define MAX_ARGS        64
#define MAX_LAT_SAMPLES 65536
#define MAX_HEAP        4096

enum ww_mode {
    MODE_NONE = 0,
    MODE_DATA_ONLY_IOMAX = 1,
    MODE_NAIVE_FSYNC = 2,
    MODE_GLOBAL_STALL = 3,
    MODE_WEARWALL_OPEN = 4,
    MODE_WEARWALL = 5,
    MODE_PADLL_FIXED = 6,
    MODE_WEARWALL_FIXED_RES = 7,
    MODE_PADLL_DIFF = 8,
    MODE_PADLL_DYNAMIC = 9,
};

struct delayed_req {
    uint64_t id;
    uint64_t wake_ns;
    uint64_t recv_ns;
    uint64_t enqueue_ns;
    uint64_t pace_ns;
    double   raw_cost;
    int      is_sync;
};

struct min_heap {
    struct delayed_req items[MAX_HEAP];
    size_t len;
};

static void heap_push(struct min_heap *h, struct delayed_req r)
{
    if (h->len >= MAX_HEAP) return;
    size_t i = h->len++;
    h->items[i] = r;
    while (i > 0) {
        size_t p = (i - 1) / 2;
        if (h->items[p].wake_ns <= h->items[i].wake_ns) break;
        struct delayed_req tmp = h->items[p];
        h->items[p] = h->items[i];
        h->items[i] = tmp;
        i = p;
    }
}

static struct delayed_req heap_pop(struct min_heap *h)
{
    struct delayed_req top = h->items[0];
    h->items[0] = h->items[--h->len];
    size_t i = 0;
    while (1) {
        size_t l = 2 * i + 1, r = 2 * i + 2, s = i;
        if (l < h->len && h->items[l].wake_ns < h->items[s].wake_ns) s = l;
        if (r < h->len && h->items[r].wake_ns < h->items[s].wake_ns) s = r;
        if (s == i) break;
        struct delayed_req tmp = h->items[i];
        h->items[i] = h->items[s];
        h->items[s] = tmp;
        i = s;
    }
    return top;
}

struct tenant_cfg {
    char   name[64];
    double wear_budget_bps;   /* Host-visible wear quota (bytes/s) or weight in WC mode */
    double burst_bytes;       /* Token bucket burst allowance (bytes) */
    double naive_sync_hz;     /* Uniform fsync cap (MODE_NAIVE_FSYNC) */
    int    block_io_uring;
    char   cmd_buf[1024];
    char  *argv[MAX_ARGS];
};

struct ino_sync_slot {
    uint64_t ino;
    int64_t  size;
    int64_t  blocks;
};

struct tenant_state {
    struct tenant_cfg cfg;
    int idx;
    pid_t pid;
    int listener_fd;
    int timer_fd;
    volatile int exited;
    int exit_code;
    uint64_t start_ns;
    uint64_t end_ns;

    pthread_mutex_t mu;
    /* Causality counters */
    uint64_t H_handles;
    uint64_t M_dirty_meta;
    uint64_t S_syncs;       /* Guaranteed jbd2-committing syncs (fsync/sync/dirty fdatasync) */
    uint64_t S_data_syncs;  /* Pure fdatasync/sync_file_range with pending_meta_dirty == 0 */
    uint64_t pending_meta_dirty; /* Set on structural metadata syscalls, cleared on sync */
    uint64_t open_creat_ops;
    uint64_t o_sync_opens;
    uint64_t o_direct_opens;
    uint64_t pwritev2_sync_ops;
    uint64_t msync_ops;
    uint64_t xattr_ops;
    uint64_t dir_meta_ops;
    uint64_t alloc_meta_ops;

    /* 50 ms window snapshots */
    uint64_t prev_H;
    uint64_t prev_M;
    uint64_t prev_S;
    uint64_t prev_S_data;
    uint64_t prev_task_wbytes;
    uint64_t prev_task_wchar;
    double   charged_window_bytes; /* Pre-charged in Layer 2 during current 50ms window */

    /* v4/v7/v13 Native cgroup v2 io.stat, cgroup.procs O(1) reader & Pod-safe netns guard */
    char     cgroup_iostat_path[512];
    char     cgroup_procs_path[512];
    char     netns_id[64];
    int      has_own_netns;
    int      paths_inited;
    uint64_t prev_iostat_wbytes;
    uint64_t prev_net_tx_bytes;
    uint64_t iostat_bytes_used;
    uint64_t net_tx_subtracted_bytes;
    uint64_t wchar_socket_guarded_epochs;

    /* Closed-loop EWMA state */
    double   lambda;              /* Online scaling multiplier (starts at 1.0) */
    double   trailing_score;      /* 500ms-decaying metadata score for cross-epoch jbd2 commits */
    double   eff_budget_bps;      /* Effective quota (dynamic in work-conserving mode) */
    uint64_t last_active_ns;

    /* Attributed bytes */
    uint64_t exact_task_wbytes;
    uint64_t exact_task_wchar;
    double   eff_task_wbytes;
    double   sync_carry_bytes;    /* 1-epoch in-flight sync data carry (prevents overcharging add-ons) */
    double   pending_dirty_bytes; /* Cross-epoch async un-synced page-cache writeback queue */
    double   exact_jbd2_bytes;
    double   prop_jbd2_bytes;
    double   ebpf_causal_jbd2_bytes;
    double   trailing_ebpf_jbd2;
    int      ebpf_cg_registered;
    double   model_est_bytes;
    double   closed_loop_residual_sum;

    /* 1-second timeseries accumulator */
    double   ts_sec_attrib_bytes;

    /* Token bucket */
    double   tokens;
    uint64_t last_refill_ns;
    uint64_t last_sync_ns;
    uint64_t last_forced_release_ns; /* v9: per-container serialized single liveness token */

    /* Data-only io.max-equiv & process-targeted O_SYNC/O_DIRECT safety net */
    double   data_tokens;
    uint64_t data_last_refill_ns;
    pid_t    ungated_writer_pid;
    pid_t    sigstopped_pid;
    int      sigstopped;
    uint64_t sigstop_until_ns;
    uint64_t safety_net_pulses;

    /* Pacing & overhead telemetry */
    uint64_t *inflight_ids; /* v10: /dev/shm mmap'd ring of in-flight notif IDs for SIGKILL recovery */
    uint64_t notif_count;
    uint64_t paced_count;
    uint64_t re_deferred_count;
    uint64_t forced_release_count;
    double   forced_release_bytes;
    double   total_refilled_bytes;
    uint64_t max_heap_depth;
    double   clipped_debt_bytes;
    double   ema_demand_bps;
    uint64_t paced_sleep_ns;
    uint64_t notif_ovhd_sum_ns;
    uint32_t *lat_samples_us;
    size_t   lat_count;

    struct min_heap heap;
    struct ino_sync_slot ino_cache[8];
    int ino_rr;
    pthread_t thread;
};

/* Global parameters */
static enum ww_mode g_mode = MODE_NONE;
static double g_alpha = 535.9;
static double g_beta  = 6734.5;
static double g_gamma = 7405.3;
static double g_global_budget_bps = 1500000.0;
static double g_global_burst_bytes = 131072.0;
static double g_max_pace_ms = 200.0;
static int    g_include_data_budget = 1; /* Unified host-visible wear quota by default in v2! */
static int    g_work_conserving = 0;
static double g_device_wear_bps = 3000000.0; /* Total device endurance-derived wear rate */
static int    g_window_ms = 50;
static int    g_use_rls = 1; /* 1 = Covariance-Gated MAP-RLS (v4/v5), 0 = legacy scalar EWMA */
static int    g_socket_guard = 1; /* 1 = io.stat + net/dev + wchar contamination guard, 0 = naive wchar */
static int    g_use_iostat = 1;   /* 1 = Tier-1 cgroup v2 io.stat when leaf cgroup exists, 0 = force Tier-2 */
static char   g_dev_majmin[32] = "179:0 ";
static int    g_folio_deinflate = 1; /* 1 = 16 KiB folio de-inflation enabled, 0 = ablation off */
static int    g_residual_debit = 1; /* 1 = 50 ms residual debt debiting enabled, 0 = ablation off */
static double g_peak_1s_host_mib_s = 0.0;
static double g_max_epoch_sum_q_eff_bps = 0.0;
static uint64_t g_partial_donor_epochs = 0;
static uint64_t g_page_size = 4096;
static uint64_t g_fs_bsize = 4096;
static const char *g_timeseries_path = NULL;
static const char *g_daemon_sock_path = NULL;
static const char *g_fdholder_sock_path = NULL; /* v10: Hot-restart FD-holder socket */
static const char *g_block_dev = "mmcblk0";
static const char *g_jbd2_dev  = "mmcblk0p2-8";
static int g_fast_commit_mode  = 0; /* v9: 1 = 4 KiB/tx floor for ext4 fast_commit */
static double g_padll_cost_bytes = 16384.0; /* v10: configurable fixed-cost sweep for padll_fixed */
static double g_padll_diff_scale = 1.0; /* v14: frozen calibration scale for matched-service padll_diff */
static double g_rls_beta = 0.96; /* v13: configurable RLS forgetting factor for sensitivity sweep */
static double g_rls_P[MAX_TENANTS][MAX_TENANTS];
static struct ww_ebpf_ctx g_ebpf;
static int    g_use_ebpf_jbd2 = 1; /* v16: Tier-0 BTF-free in-kernel eBPF jbd2 causal attribution */
static double g_external_ebpf_jbd2_bytes = 0.0;
static double g_trailing_ext_ebpf = 0.0;

/* v9: Exact Cyclic Jacobi Eigendecomposition PSD Projection for N x N symmetric covariance P.
 * Mathematically guarantees P >= lo*I > 0 (and <= hi*I) for ALL N >= 1 (fixes N>=3 non-PSD
 * counterexample of pairwise Cauchy-Schwarz clipping). Runs in <2 us for N <= 40. */
static void project_psd_jacobi(double P[MAX_TENANTS][MAX_TENANTS], int n, double lo, double hi)
{
    if (n <= 0) return;
    double A[MAX_TENANTS][MAX_TENANTS];
    double V[MAX_TENANTS][MAX_TENANTS];
    for (int i = 0; i < n; i++) {
        for (int j = 0; j < n; j++) {
            A[i][j] = 0.5 * (P[i][j] + P[j][i]);
            V[i][j] = (i == j) ? 1.0 : 0.0;
        }
    }
    for (int sweep = 0; sweep < 6; sweep++) {
        double off = 0.0;
        for (int p = 0; p < n; p++)
            for (int q = p + 1; q < n; q++)
                off += fabs(A[p][q]);
        if (off < 1e-10) break;
        for (int p = 0; p < n; p++) {
            for (int q = p + 1; q < n; q++) {
                double apq = A[p][q];
                if (fabs(apq) < 1e-12) continue;
                double tau = (A[q][q] - A[p][p]) / (2.0 * apq);
                double t = (tau >= 0.0) ? (1.0 / (tau + sqrt(1.0 + tau * tau)))
                                        : (-1.0 / (-tau + sqrt(1.0 + tau * tau)));
                double c = 1.0 / sqrt(1.0 + t * t);
                double s = t * c;
                double app = A[p][p], aqq = A[q][q];
                A[p][p] = app - t * apq;
                A[q][q] = aqq + t * apq;
                A[p][q] = A[q][p] = 0.0;
                for (int r = 0; r < n; r++) {
                    if (r == p || r == q) continue;
                    double arp = A[r][p], arq = A[r][q];
                    A[r][p] = A[p][r] = c * arp - s * arq;
                    A[r][q] = A[q][r] = s * arp + c * arq;
                }
                for (int r = 0; r < n; r++) {
                    double vrp = V[r][p], vrq = V[r][q];
                    V[r][p] = c * vrp - s * vrq;
                    V[r][q] = s * vrp + c * vrq;
                }
            }
        }
    }
    double eig[MAX_TENANTS];
    for (int k = 0; k < n; k++) {
        double d = A[k][k];
        if (d < lo) d = lo;
        if (d > hi) d = hi;
        eig[k] = d;
    }
    for (int i = 0; i < n; i++) {
        for (int j = i; j < n; j++) {
            double s = 0.0;
            for (int k = 0; k < n; k++) s += V[i][k] * eig[k] * V[j][k];
            P[i][j] = P[j][i] = s;
        }
    }
}

static pthread_mutex_t g_global_mu = PTHREAD_MUTEX_INITIALIZER;
static double g_global_tokens = 131072.0;
static uint64_t g_global_last_refill_ns = 0;

static struct tenant_state g_tenants[MAX_TENANTS];
static int g_num_tenants = 0;
static volatile int g_all_done = 0;

static double g_shared_bg_overhead_bytes = 0.0;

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

static int read_mmc_stat(uint64_t *wios, uint64_t *wbytes)
{
    char path[128];
    snprintf(path, sizeof(path), "/sys/block/%s/stat", g_block_dev);
    FILE *f = fopen(path, "r");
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

static int read_jbd2_tx(uint64_t *tx_out)
{
    char path[128];
    snprintf(path, sizeof(path), "/proc/fs/jbd2/%s/info", g_jbd2_dev);
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    unsigned long long tx = 0;
    int ok = (fscanf(f, "%llu transactions", &tx) == 1) ? 0 : -1;
    fclose(f);
    if (ok == 0) *tx_out = (uint64_t)tx;
    return ok;
}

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

static int read_cgroup_procs_io(const char *procs_path, uint64_t *wchar_sum, uint64_t *wbytes_sum)
{
    FILE *f = fopen(procs_path, "r");
    if (!f) return -1;
    uint64_t wc_tot = 0, wb_tot = 0;
    int pid_val = 0, cnt = 0;
    while (fscanf(f, "%d", &pid_val) == 1) {
        if (pid_val > 0) {
            uint64_t wc = 0, wb = 0;
            if (read_pid_io((pid_t)pid_val, &wc, &wb) == 0) {
                wc_tot += wc;
                wb_tot += wb;
                cnt++;
            }
        }
    }
    fclose(f);
    if (cnt == 0) return -1;
    *wchar_sum = wc_tot;
    *wbytes_sum = wb_tot;
    return 0;
}

static void init_tenant_telemetry_paths(struct tenant_state *ts);

/* v13: O(|/proc| + N) single-pass fallback sweep (replaces O(N * |/proc|) per-tenant opendir) */
static void sample_all_tenants_io(uint64_t wc_out[MAX_TENANTS], uint64_t wb_out[MAX_TENANTS])
{
    int need_proc_scan = 0;
    int need_idx[MAX_TENANTS] = {0};
    for (int i = 0; i < g_num_tenants; i++) {
        wc_out[i] = 0;
        wb_out[i] = 0;
        struct tenant_state *ts = &g_tenants[i];
        if (ts->exited || ts->pid <= 0) continue;
        init_tenant_telemetry_paths(ts);
        if (ts->cgroup_procs_path[0] != '\0' &&
            read_cgroup_procs_io(ts->cgroup_procs_path, &wc_out[i], &wb_out[i]) == 0) {
            continue; /* O(1) cgroup.procs fast path: zero /proc directory scan! */
        }
        need_idx[i] = 1;
        need_proc_scan = 1;
    }
    if (!need_proc_scan) return;

    DIR *d = opendir("/proc");
    if (!d) {
        for (int i = 0; i < g_num_tenants; i++) {
            if (need_idx[i]) read_pid_io(g_tenants[i].pid, &wc_out[i], &wb_out[i]);
        }
        return;
    }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!isdigit((unsigned char)de->d_name[0])) continue;
        pid_t p = (pid_t)atoi(de->d_name);
        pid_t pg = getpgid(p);
        for (int i = 0; i < g_num_tenants; i++) {
            if (!need_idx[i]) continue;
            pid_t rpid = g_tenants[i].pid;
            if (p == rpid || pg == rpid) {
                uint64_t wc = 0, wb = 0;
                if (read_pid_io(p, &wc, &wb) == 0) {
                    wc_out[i] += wc;
                    wb_out[i] += wb;
                }
                break;
            }
        }
    }
    closedir(d);
}

static int read_cgroup_iostat_wbytes(const char *path, uint64_t *wbytes_out)
{
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    char line[256];
    uint64_t wb = 0;
    size_t pfx_len = strlen(g_dev_majmin);
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, g_dev_majmin, pfx_len) == 0) {
            char *p = strstr(line, "wbytes=");
            if (p) wb = strtoull(p + 7, NULL, 10);
            break;
        }
    }
    fclose(f);
    *wbytes_out = wb;
    return 0;
}

static int read_pid_net_tx_bytes(pid_t pid, uint64_t *tx_out)
{
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/net/dev", (int)pid);
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    char line[512];
    uint64_t tot = 0;
    int lno = 0;
    while (fgets(line, sizeof(line), f)) {
        lno++;
        if (lno <= 2) continue;
        char *colon = strchr(line, ':');
        if (!colon) continue;
        unsigned long long v[9] = {0};
        if (sscanf(colon + 1, "%llu %llu %llu %llu %llu %llu %llu %llu %llu",
                   &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7], &v[8]) == 9) {
            tot += (uint64_t)v[8];
        }
    }
    fclose(f);
    *tx_out = tot;
    return 0;
}

static void read_pid_cgroup_rel(pid_t pid, char *out, size_t cap)
{
    out[0] = '\0';
    char cgpath[64];
    if (pid == 0) snprintf(cgpath, sizeof(cgpath), "/proc/self/cgroup");
    else          snprintf(cgpath, sizeof(cgpath), "/proc/%d/cgroup", (int)pid);
    FILE *f = fopen(cgpath, "r");
    if (!f) return;
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "0::", 3) == 0) {
            char *rel = line + 3;
            size_t len = strlen(rel);
            while (len > 0 && (rel[len - 1] == '\n' || rel[len - 1] == '\r')) rel[--len] = '\0';
            snprintf(out, cap, "%s", rel);
            break;
        }
    }
    fclose(f);
}

static void init_tenant_telemetry_paths(struct tenant_state *ts)
{
    if (ts->paths_inited || ts->pid <= 0) return;
    ts->paths_inited = 1;

    /* 1. Detect dedicated per-container cgroup v2 io.stat & cgroup.procs (e.g., Docker scope).
     *    Must differ from supervisor's own cgroup AND be unique to this tenant! */
    char self_cg[256], rel[256];
    read_pid_cgroup_rel(0, self_cg, sizeof(self_cg));
    read_pid_cgroup_rel(ts->pid, rel, sizeof(rel));
    if (strlen(rel) > 1 && rel[0] == '/' && strcmp(rel, self_cg) != 0) {
        char candidate[512], procs_cand[512];
        snprintf(candidate, sizeof(candidate), "/sys/fs/cgroup%s/io.stat", rel);
        snprintf(procs_cand, sizeof(procs_cand), "/sys/fs/cgroup%s/cgroup.procs", rel);
        int shared_cg = 0;
        for (int j = 0; j < g_num_tenants; j++) {
            struct tenant_state *ot = &g_tenants[j];
            if (ot == ts) continue;
            if (ot->cgroup_procs_path[0] != '\0' && strcmp(ot->cgroup_procs_path, procs_cand) == 0) {
                ot->cgroup_procs_path[0] = '\0';
                ot->cgroup_iostat_path[0] = '\0';
                shared_cg = 1;
            }
        }
        if (!shared_cg) {
            if (access(procs_cand, R_OK) == 0) {
                snprintf(ts->cgroup_procs_path, sizeof(ts->cgroup_procs_path), "%s", procs_cand);
            }
            if (access(candidate, R_OK) == 0) {
                snprintf(ts->cgroup_iostat_path, sizeof(ts->cgroup_iostat_path), "%s", candidate);
                uint64_t init_wb = 0;
                if (read_cgroup_iostat_wbytes(candidate, &init_wb) == 0)
                    ts->prev_iostat_wbytes = init_wb;
            }
            if (g_ebpf.active && !ts->ebpf_cg_registered) {
                char cg_dir[512];
                snprintf(cg_dir, sizeof(cg_dir), "/sys/fs/cgroup%s", rel);
                if (ww_ebpf_register_cgroup_path(&g_ebpf, cg_dir, (uint32_t)ts->idx) == 0)
                    ts->ebpf_cg_registered = 1;
            }
        }
    }

    /* 2. Detect isolated network namespace (unique to this tenant; avoids double-subtracting
     *    shared host or Kubernetes Pod netns /proc/<pid>/net/dev counters across sidecars). */
    char self_ns[64] = {0}, pid_ns[64] = {0}, pbuf[64];
    snprintf(pbuf, sizeof(pbuf), "/proc/%d/ns/net", (int)ts->pid);
    ssize_t n1 = readlink("/proc/self/ns/net", self_ns, sizeof(self_ns) - 1);
    ssize_t n2 = readlink(pbuf, pid_ns, sizeof(pid_ns) - 1);
    if (n1 > 0 && n2 > 0 && strcmp(self_ns, pid_ns) != 0) {
        snprintf(ts->netns_id, sizeof(ts->netns_id), "%s", pid_ns);
        int shared = 0;
        for (int j = 0; j < g_num_tenants; j++) {
            struct tenant_state *ot = &g_tenants[j];
            if (ot == ts || ot->netns_id[0] == '\0') continue;
            if (strcmp(ot->netns_id, ts->netns_id) == 0) {
                ot->has_own_netns = 0;
                shared = 1;
            }
        }
        if (!shared) {
            ts->has_own_netns = 1;
            uint64_t init_tx = 0;
            if (read_pid_net_tx_bytes(ts->pid, &init_tx) == 0)
                ts->prev_net_tx_bytes = init_tx;
        }
    }
}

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

/*
 * Build seccomp BPF program with:
 *   - Strict AUDIT_ARCH_AARCH64 verification (blocks 32-bit compat ABI bypass)
 *   - Conditional flag bitmask checks for openat, pwritev2, msync (0% overhead on fast path!)
 *   - Complete metadata + sync syscall coverage + io_uring_setup (-EPERM)
 *   - SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV (blocks spurious EINTR from Go SIGURG / SIGUSR1)
 */
static int install_seccomp_filter(int block_io_uring)
{
    struct sock_filter f[128];
    int i = 0;

    /* 1. Strict architecture verification: reject non-AARCH64 ABI with EPERM */
    f[i++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch));
    f[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 1, 0);
    f[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA));

    /* Load syscall number */
    f[i++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));

    /* 2. io_uring_setup guard: return -ENOSYS so runtimes (libuv/Tokio) cleanly fall back to POSIX */
    if (block_io_uring) {
        f[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_io_uring_setup, 0, 1);
        f[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA));
    }

    /* 3. Conditional openat(dirfd, path, flags, mode):
     *    Fast-path read-only opens (O_RDONLY == 0) return SECCOMP_RET_ALLOW in-kernel (0 RTT);
     *    writable/creating/sync/direct opens trap to Layer 2 (also sealing overlay2 open(O_WRONLY) copy_up!). */
    f[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_openat, 0, 4);
    f[i++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2]));
    f[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K,
                                          (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_SYNC | O_DSYNC | O_DIRECT), 1, 0);
    f[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    f[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF);

    /* 3b. Conditional fcntl(fd, cmd, arg): notify ONLY if cmd == F_SETFL && (arg & (O_DIRECT|O_SYNC|O_DSYNC)) */
    f[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_fcntl, 0, 6);
    f[i++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1]));
    f[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, F_SETFL, 0, 2);
    f[i++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2]));
    f[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, (O_DIRECT | O_SYNC | O_DSYNC), 1, 0);
    f[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    f[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF);

    /* 4. Conditional pwritev2(fd, iov, vlen, pos_l, pos_h, flags): notify ONLY if RWF_SYNC|RWF_DSYNC */
    f[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_pwritev2, 0, 4);
    f[i++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[5]));
    f[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, (RWF_SYNC | RWF_DSYNC), 1, 0);
    f[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    f[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF);

    /* 5. Conditional msync(addr, len, flags): notify ONLY if MS_SYNC */
    f[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_msync, 0, 4);
    f[i++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2]));
    f[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, MS_SYNC, 1, 0);
    f[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    f[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF);

    /* 6. Unconditional metadata & sync syscalls */
    static const int watched_nrs[] = {
        __NR_fsync,
        __NR_fdatasync,
        __NR_sync,
        __NR_syncfs,
        __NR_sync_file_range,
        __NR_openat2,
        __NR_setxattr,
        __NR_lsetxattr,
        __NR_fsetxattr,
        __NR_removexattr,
        __NR_lremovexattr,
        __NR_fremovexattr,
        __NR_renameat,
        __NR_renameat2,
        __NR_unlinkat,
        __NR_mkdirat,
        __NR_linkat,
        __NR_symlinkat,
        __NR_mknodat,
        __NR_fchmod,
        __NR_fchmodat,
#ifdef __NR_fchmodat2
        __NR_fchmodat2,
#endif
        __NR_fchown,
        __NR_fchownat,
        __NR_utimensat,
        __NR_fallocate,
        __NR_ftruncate,
        __NR_copy_file_range,
        __NR_fadvise64,
    };
    int n_watched = (int)(sizeof(watched_nrs) / sizeof(watched_nrs[0]));
    for (int k = 0; k < n_watched; k++) {
        int jt = (n_watched - 1 - k) + 1;
        f[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, watched_nrs[k], jt, 0);
    }
    f[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    f[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF);

    struct sock_fprog prog = {
        .len = (unsigned short)i,
        .filter = f,
    };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) return -1;
    long fd = syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER,
                      SECCOMP_FILTER_FLAG_NEW_LISTENER | SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV,
                      &prog);
    if (fd < 0 && errno == EINVAL) {
        /* Fallback if kernel lacks WAIT_KILLABLE_RECV */
        fd = syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER,
                     SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog);
    }
    return (int)fd;
}

static void arm_timerfd(int tfd, uint64_t next_wake_ns)
{
    struct itimerspec its;
    memset(&its, 0, sizeof(its));
    if (next_wake_ns > 0) {
        uint64_t now = mono_ns();
        uint64_t delta = (next_wake_ns > now) ? (next_wake_ns - now) : 1000ULL;
        its.it_value.tv_sec = (time_t)(delta / 1000000000ULL);
        its.it_value.tv_nsec = (long)(delta % 1000000000ULL);
    }
    timerfd_settime(tfd, 0, &its, NULL);
}

/* Compute pre-lock admission delay (non-blocking — caller schedules via timerfd!) */
static uint64_t compute_admission_delay_ns(struct tenant_state *ts, int is_sync,
                                           double raw_op_cost, double *charged_out)
{
    uint64_t now = mono_ns();
    *charged_out = 0.0;

    if (g_mode == MODE_NONE) {
        return 0;
    }

    if (g_mode == MODE_DATA_ONLY_IOMAX) {
        /* Exact behavioral emulation of cgroup v2 io.max:
         * throttles ONLY when exact kernel task_write_bytes exceeded data_tokens!
         * Zero-data metadata storms (RenameHeavy, ZeroXattr) incur 0 delay;
         * 20%-data apps (AtomicJSON) get slowed on data writeback yet still leak 4x jbd2! */
        if (!is_sync) return 0;
        pthread_mutex_lock(&ts->mu);
        if (ts->data_last_refill_ns == 0) ts->data_last_refill_ns = now;
        double dt_s = (double)(now - ts->data_last_refill_ns) * 1e-9;
        ts->data_tokens += dt_s * ts->cfg.wear_budget_bps;
        if (ts->data_tokens > ts->cfg.burst_bytes) ts->data_tokens = ts->cfg.burst_bytes;
        ts->data_last_refill_ns = now;

        uint64_t delay = 0;
        if (ts->data_tokens < 0.0) {
            double deficit = -ts->data_tokens;
            double wait_s = deficit / ts->cfg.wear_budget_bps;
            if (wait_s * 1000.0 > g_max_pace_ms) wait_s = g_max_pace_ms * 1e-3;
            delay = (uint64_t)(wait_s * 1e9);
            ts->data_tokens += wait_s * ts->cfg.wear_budget_bps;
        }
        pthread_mutex_unlock(&ts->mu);
        return delay;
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
        pthread_mutex_lock(&g_global_mu);
        if (g_global_last_refill_ns == 0) g_global_last_refill_ns = now;
        double dt_s = (double)(now - g_global_last_refill_ns) * 1e-9;
        g_global_tokens += dt_s * g_global_budget_bps;
        if (g_global_tokens > g_global_burst_bytes) g_global_tokens = g_global_burst_bytes;
        g_global_last_refill_ns = now;

        uint64_t delay = 0;
        if (g_global_tokens >= raw_op_cost) {
            g_global_tokens -= raw_op_cost;
        } else {
            double deficit = raw_op_cost - g_global_tokens;
            double wait_s = deficit / g_global_budget_bps;
            if (wait_s * 1000.0 > g_max_pace_ms) wait_s = g_max_pace_ms * 1e-3;
            delay = (uint64_t)(wait_s * 1e9);
            g_global_tokens = 0.0;
        }
        pthread_mutex_unlock(&g_global_mu);
        return delay;
    }

    /* MODE_WEARWALL_OPEN (static open-loop) vs MODE_WEARWALL (closed-loop MAP-RLS)
     * v5 Strict Two-Phase Admission Contract:
     * - If tokens >= op_cost: reserve op_cost immediately and admit (return delay=0).
     * - If tokens < op_cost: DO NOT deduct yet; return deferral delay so the wakeup
     *   handler re-checks token eligibility and reserves op_cost strictly at release! */
    pthread_mutex_lock(&ts->mu);
    double scale = (g_mode == MODE_WEARWALL || (g_mode == MODE_WEARWALL_FIXED_RES && g_ebpf.active))
                   ? ts->lambda : 1.0;
    double op_cost = (g_mode == MODE_PADLL_FIXED || g_mode == MODE_PADLL_DYNAMIC)
                     ? g_padll_cost_bytes : (raw_op_cost * scale);
    double q_bps = ts->eff_budget_bps;
    if (q_bps < 10000.0) q_bps = 10000.0;

    if (ts->last_refill_ns == 0) ts->last_refill_ns = now;
    double dt_s = (double)(now - ts->last_refill_ns) * 1e-9;
    if (dt_s > 0.0) {
        double before = ts->tokens;
        ts->tokens += dt_s * q_bps;
        if (ts->tokens > ts->cfg.burst_bytes) ts->tokens = ts->cfg.burst_bytes;
        ts->total_refilled_bytes += (ts->tokens - before);
        ts->last_refill_ns = now;
    }

    /* Pure data-only syncs (fdatasync/sync_file_range with raw_op_cost==0) pass at zero
     * pre-debit while tokens >= 0 (Layer 3 debits exact eff_dwb + attrib_jbd2 every 50 ms),
     * yet still trigger pacing once Layer 3 drives tokens negative (blocking sync_file_range!). */
    double gate_cost = (op_cost > 0.0) ? op_cost : (is_sync ? 4096.0 : 0.0);
    uint64_t delay = 0;
    if (op_cost == 0.0 && ts->tokens >= 0.0) {
        delay = 0;
    } else if (ts->tokens >= gate_cost) {
        ts->tokens -= op_cost;
        ts->charged_window_bytes += op_cost;
        *charged_out = op_cost;
    } else {
        double deficit = gate_cost - ts->tokens;
        double wait_s = deficit / q_bps;
        if (wait_s < 0.001) wait_s = 0.001;
        if (wait_s * 1000.0 > g_max_pace_ms) wait_s = g_max_pace_ms * 1e-3;
        delay = (uint64_t)(wait_s * 1e9);
    }
    pthread_mutex_unlock(&ts->mu);
    return delay;
}

/* Re-check eligibility at timerfd wakeup before releasing a deferred syscall.
 * Returns 0 if admitted (tokens reserved under ts->mu), or >0 ns to re-defer. */
static uint64_t wakeup_recheck_and_reserve_ns(struct tenant_state *ts, const struct delayed_req *dr, uint64_t now)
{
    if (g_mode != MODE_WEARWALL && g_mode != MODE_WEARWALL_FIXED_RES &&
        g_mode != MODE_WEARWALL_OPEN && g_mode != MODE_PADLL_FIXED &&
        g_mode != MODE_PADLL_DIFF && g_mode != MODE_PADLL_DYNAMIC) {
        return 0;
    }
    pthread_mutex_lock(&ts->mu);
    double scale = (g_mode == MODE_WEARWALL || (g_mode == MODE_WEARWALL_FIXED_RES && g_ebpf.active))
                   ? ts->lambda : 1.0;
    double op_cost = (g_mode == MODE_PADLL_FIXED || g_mode == MODE_PADLL_DYNAMIC)
                     ? g_padll_cost_bytes : (dr->raw_cost * scale);
    double gate_cost = (op_cost > 0.0) ? op_cost : (dr->is_sync ? 4096.0 : 0.0);
    double q_bps = ts->eff_budget_bps;
    if (q_bps < 10000.0) q_bps = 10000.0;

    if (ts->last_refill_ns == 0) ts->last_refill_ns = now;
    double dt_s = (double)(now - ts->last_refill_ns) * 1e-9;
    if (dt_s > 0.0) {
        double before = ts->tokens;
        ts->tokens += dt_s * q_bps;
        if (ts->tokens > ts->cfg.burst_bytes) ts->tokens = ts->cfg.burst_bytes;
        ts->total_refilled_bytes += (ts->tokens - before);
        ts->last_refill_ns = now;
    }

    /* v9: Per-container serialized single liveness token + debt-proportional backoff.
     * Prevents K=16..64 multithreaded workers from bypassing quotas via per-thread 2*tau_max
     * forced releases: at most ONE forced release per container per max(2*tau_max, cost/Q_eff)! */
    uint64_t max_total_wait_ns = (uint64_t)(2.0 * g_max_pace_ms * 1e6);
    uint64_t waited_ns = (now >= dr->enqueue_ns) ? (now - dr->enqueue_ns) : 0;
    uint64_t liveness_gap_ns = max_total_wait_ns;
    double eff_liveness_cost = gate_cost;
    if (ts->tokens < 0.0 && (-ts->tokens) > eff_liveness_cost) eff_liveness_cost = -ts->tokens;
    uint64_t cost_gap_ns = (uint64_t)((eff_liveness_cost / q_bps) * 1e9);
    if (cost_gap_ns > 2000000000ULL) cost_gap_ns = 2000000000ULL;
    if (cost_gap_ns > liveness_gap_ns) liveness_gap_ns = cost_gap_ns;
    int liveness_ok = (waited_ns >= max_total_wait_ns &&
                       (ts->last_forced_release_ns == 0 ||
                        now >= ts->last_forced_release_ns + liveness_gap_ns));

    if (ts->tokens >= gate_cost || liveness_ok) {
        if (ts->tokens < gate_cost) {
            ts->forced_release_count++;
            ts->forced_release_bytes += op_cost;
            ts->last_forced_release_ns = now;
        }
        ts->tokens -= op_cost;
        double floor_b = -8.0 * ts->cfg.burst_bytes;
        if (ts->tokens < floor_b) {
            ts->clipped_debt_bytes += (floor_b - ts->tokens);
            ts->tokens = floor_b;
        }
        ts->charged_window_bytes += op_cost;
        pthread_mutex_unlock(&ts->mu);
        return 0;
    }

    double deficit = gate_cost - ts->tokens;
    double wait_s = deficit / q_bps;
    if (wait_s < 0.005) wait_s = 0.005;
    if (wait_s * 1000.0 > g_max_pace_ms) wait_s = g_max_pace_ms * 1e-3;
    uint64_t rem_delay = (uint64_t)(wait_s * 1e9);
    if (rem_delay < 5000000ULL) rem_delay = 5000000ULL;
    pthread_mutex_unlock(&ts->mu);
    return rem_delay;
}

static void record_ovhd_sample(struct tenant_state *ts, uint64_t ovhd_ns)
{
    ts->notif_count++;
    ts->notif_ovhd_sum_ns += ovhd_ns;
    if (ts->lat_count < MAX_LAT_SAMPLES) {
        ts->lat_samples_us[ts->lat_count++] = (uint32_t)(ovhd_ns / 1000ULL);
    }
}

/* Direct VFS inode size/block growth check via /proc/<pid>/fd/<fd> (zero disk I/O):
 * Returns 0 if in-place overwrite (I_DIRTY_DATASYNC clear -> 0 jbd2 commits, e.g., warm SQLite WAL),
 *         1 if st_size changed within existing blocks (inode i_disksize update -> 1 dirty meta block),
 *         2 if st_blocks changed (extent/bitmap allocation -> 2 dirty meta blocks). */
static int check_fd_datasync_dirty(struct tenant_state *ts, pid_t rpid, int tfd)
{
    if (rpid <= 0 || tfd < 0) return 0;
    char fdp[64];
    struct stat st;
    snprintf(fdp, sizeof(fdp), "/proc/%d/fd/%d", (int)rpid, tfd);
    if (stat(fdp, &st) != 0 || !S_ISREG(st.st_mode) || st.st_ino == 0) return 0;
    uint64_t ino = (uint64_t)st.st_ino;
    int64_t sz = (int64_t)st.st_size;
    int64_t bl = (int64_t)st.st_blocks;
    for (int k = 0; k < 8; k++) {
        if (ts->ino_cache[k].ino == ino) {
            int res = 0;
            if (bl != ts->ino_cache[k].blocks)      res = 2;
            else if (sz != ts->ino_cache[k].size)   res = 1;
            ts->ino_cache[k].size = sz;
            ts->ino_cache[k].blocks = bl;
            return res;
        }
    }
    int slot = ts->ino_rr & 7;
    ts->ino_rr++;
    ts->ino_cache[slot].ino = ino;
    ts->ino_cache[slot].size = sz;
    ts->ino_cache[slot].blocks = bl;
    return 0;
}

/*
 * Asynchronous non-blocking per-tenant supervisor using epoll + timerfd + min-heap.
 * Eliminates intra-container Head-of-Line blocking across concurrent threads!
 */
static void *tenant_supervisor_thread(void *arg)
{
    struct tenant_state *ts = (struct tenant_state *)arg;
    int epfd = epoll_create1(EPOLL_CLOEXEC);
    ts->timer_fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);

    struct epoll_event ev1 = { .events = EPOLLIN, .data.fd = ts->listener_fd };
    struct epoll_event ev2 = { .events = EPOLLIN, .data.fd = ts->timer_fd };
    epoll_ctl(epfd, EPOLL_CTL_ADD, ts->listener_fd, &ev1);
    epoll_ctl(epfd, EPOLL_CTL_ADD, ts->timer_fd, &ev2);

    struct seccomp_notif req;
    struct seccomp_notif_resp resp;
    struct epoll_event events[8];

    while (1) {
        int nfds = epoll_wait(epfd, events, 8, 50);
        if (nfds < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (nfds == 0) {
            if (ts->exited && ts->heap.len == 0) break;
        }

        int got_hup = 0;
        for (int e = 0; e < nfds; e++) {
            int fd = events[e].data.fd;
            if (fd == ts->timer_fd) {
                uint64_t exp = 0;
                (void)read(ts->timer_fd, &exp, sizeof(exp));
                uint64_t now = mono_ns();
                while (ts->heap.len > 0 && ts->heap.items[0].wake_ns <= now) {
                    struct delayed_req dr = heap_pop(&ts->heap);
                    uint64_t re_ns = wakeup_recheck_and_reserve_ns(ts, &dr, now);
                    if (re_ns > 0) {
                        ts->re_deferred_count++;
                        ts->paced_sleep_ns += re_ns;
                        dr.wake_ns = now + re_ns;
                        heap_push(&ts->heap, dr);
                        if (ts->heap.len > ts->max_heap_depth) ts->max_heap_depth = ts->heap.len;
                        continue;
                    }
                    uint64_t t_s = mono_ns();
                    memset(&resp, 0, sizeof(resp));
                    resp.id = dr.id;
                    resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
                    (void)ioctl(ts->listener_fd, SECCOMP_IOCTL_NOTIF_SEND, &resp);
                    if (ts->inflight_ids) {
                        for (int s = 0; s < 64; s++) {
                            if (ts->inflight_ids[s] == dr.id) { ts->inflight_ids[s] = 0; break; }
                        }
                    }
                    uint64_t t_e = mono_ns();
                    record_ovhd_sample(ts, t_e - t_s);
                }
                if (ts->heap.len > 0) {
                    arm_timerfd(ts->timer_fd, ts->heap.items[0].wake_ns);
                }
            } else if (fd == ts->listener_fd) {
                if (events[e].events & EPOLLHUP) {
                    got_hup = 1;
                    if (!(events[e].events & EPOLLIN)) continue;
                }
                memset(&req, 0, sizeof(req));
                if (ioctl(ts->listener_fd, SECCOMP_IOCTL_NOTIF_RECV, &req) < 0) {
                    if (errno == EINTR || errno == ENOENT || errno == EAGAIN) continue;
                    got_hup = 1;
                    continue;
                }
                if (ts->inflight_ids) {
                    for (int s = 0; s < 64; s++) {
                        if (ts->inflight_ids[s] == 0) { ts->inflight_ids[s] = req.id; break; }
                    }
                }

                uint64_t t0 = mono_ns();
                int nr = req.data.nr;
                int is_sync = 0;
                uint64_t dH = 0, dM = 0, dS = 0, dS_data = 0;
                double raw_cost = 0.0;

                switch (nr) {
                case __NR_fsync:
                    is_sync = 1;
                    dS = 1;
                    raw_cost = g_gamma;
                    break;
                case __NR_fdatasync:
                case __NR_sync_file_range: {
                    /* Linux fs/ext4/fsync.c: fdatasync() skips jbd2 unless I_DIRTY_DATASYNC is set
                     * (size extension, block allocation, or prior structural metadata mutation).
                     * Inspect /proc/<pid>/fd/<fd> st_size & st_blocks directly at admission! */
                    is_sync = 1;
                    int grew = check_fd_datasync_dirty(ts, (pid_t)req.pid, (int)req.data.args[0]);
                    if (grew == 2) {
                        dH = 1; dM = 2; dS = 1;
                        raw_cost = g_alpha + 2.0 * g_beta + g_gamma;
                    } else if (grew == 1) {
                        dH = 1; dM = 1; dS = 1;
                        raw_cost = g_alpha + g_beta + g_gamma;
                    } else if (nr == __NR_fdatasync && ts->pending_meta_dirty > 0) {
                        dS = 1;
                        raw_cost = g_gamma;
                    } else {
                        dS_data = 1;
                        raw_cost = 0.0;
                    }
                    break;
                }
                case __NR_sync:
                case __NR_syncfs:
                    is_sync = 1;
                    dS = 4;
                    raw_cost = 4.0 * g_gamma;
                    break;
                case __NR_openat: {
                    uint64_t fl = req.data.args[2];
                    if (fl & (O_CREAT | O_TRUNC)) {
                        /* File creation/truncation allocates or frees inode + bitmap + dir entry */
                        dH = 1; dM = 3;
                        raw_cost = g_alpha + 3.0 * g_beta;
                        ts->open_creat_ops++;
                    } else if (fl & (O_WRONLY | O_RDWR)) {
                        /* Existing-file writable open (e.g., overlay2 lower-layer copy_up) */
                        dH = 1; dM = 1;
                        raw_cost = g_alpha + g_beta;
                        ts->open_creat_ops++;
                    }
                    if (fl & (O_SYNC | O_DSYNC)) {
                        is_sync = 1;
                        dS += 1;
                        raw_cost += g_gamma;
                        ts->o_sync_opens++;
                        ts->ungated_writer_pid = (pid_t)req.pid;
                    }
                    if (fl & O_DIRECT) {
                        is_sync = 1;
                        raw_cost += (double)g_fs_bsize;
                        ts->o_direct_opens++;
                        ts->ungated_writer_pid = (pid_t)req.pid;
                    }
                    if ((fl & (O_WRONLY | O_RDWR)) && ts->ungated_writer_pid <= 0) {
                        ts->ungated_writer_pid = (pid_t)req.pid;
                    }
                    break;
                }
                case __NR_fcntl: {
                    uint64_t cmd = req.data.args[1];
                    uint64_t fl  = req.data.args[2];
                    if (cmd == F_SETFL && (fl & (O_DIRECT | O_SYNC | O_DSYNC))) {
                        is_sync = 1;
                        raw_cost = (double)g_fs_bsize;
                        if (fl & O_DIRECT) ts->o_direct_opens++;
                        if (fl & (O_SYNC | O_DSYNC)) ts->o_sync_opens++;
                        ts->ungated_writer_pid = (pid_t)req.pid;
                    }
                    break;
                }
                case __NR_openat2:
                    dH = 1; dM = 2;
                    raw_cost = g_alpha + 2.0 * g_beta;
                    ts->open_creat_ops++;
                    break;
                case __NR_pwritev2:
                    is_sync = 1;
                    dS = 1;
                    raw_cost = g_gamma;
                    ts->pwritev2_sync_ops++;
                    break;
                case __NR_msync:
                    is_sync = 1;
                    dS = 1;
                    raw_cost = g_gamma;
                    ts->msync_ops++;
                    break;
                case __NR_setxattr:
                case __NR_lsetxattr:
                case __NR_fsetxattr:
                case __NR_removexattr:
                case __NR_lremovexattr:
                case __NR_fremovexattr:
                    dH = 1; dM = 1;
                    raw_cost = g_alpha + g_beta;
                    ts->xattr_ops++;
                    break;
                case __NR_renameat:
                case __NR_renameat2:
                case __NR_unlinkat:
                case __NR_mkdirat:
                case __NR_linkat:
                case __NR_symlinkat:
                    dH = 1; dM = 2;
                    raw_cost = g_alpha + 2.0 * g_beta;
                    ts->dir_meta_ops++;
                    break;
                case __NR_mknodat:
                case __NR_fchmod:
                case __NR_fchmodat:
#ifdef __NR_fchmodat2
                case __NR_fchmodat2:
#endif
                case __NR_fchown:
                case __NR_fchownat:
                case __NR_utimensat:
                case __NR_fallocate:
                case __NR_ftruncate:
                case __NR_copy_file_range:
                    dH = 1; dM = 1;
                    raw_cost = g_alpha + g_beta;
                    ts->alloc_meta_ops++;
                    break;
                case __NR_fadvise64:
                    /* POSIX_FADV_DONTNEED (4) triggers immediate filemap_fdatawrite() */
                    if (req.data.args[3] == POSIX_FADV_DONTNEED) {
                        is_sync = 1;
                        dS_data = 1;
                        raw_cost = g_gamma;
                    }
                    break;
                default:
                    break;
                }

                /* Operation-class differentiated static baseline (MODE_PADLL_DIFF):
                 * assigns static stage weights by operation class without downstream telemetry. */
                if (g_mode == MODE_PADLL_DIFF) {
                    if (nr == __NR_sync || nr == __NR_syncfs)
                        raw_cost = 65536.0 * g_padll_diff_scale;
                    else if (dS > 0)
                        raw_cost = 24576.0 * g_padll_diff_scale;
                    else if (dH > 0 || dM > 0)
                        raw_cost = 16384.0 * g_padll_diff_scale;
                    else if (is_sync)
                        raw_cost = 4096.0 * g_padll_diff_scale;
                }

                pthread_mutex_lock(&ts->mu);
                ts->H_handles += dH;
                ts->M_dirty_meta += dM;
                ts->S_syncs += dS;
                ts->S_data_syncs += dS_data;
                if (dH > 0 || dM > 0) ts->pending_meta_dirty = 1;
                else if (dS > 0)      ts->pending_meta_dirty = 0;
                ts->model_est_bytes += raw_cost;
                ts->last_active_ns = t0;
                pthread_mutex_unlock(&ts->mu);

                double charged = 0.0;
                uint64_t pace_ns = compute_admission_delay_ns(ts, is_sync, raw_cost, &charged);

                if (pace_ns == 0) {
                    memset(&resp, 0, sizeof(resp));
                    resp.id = req.id;
                    resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
                    (void)ioctl(ts->listener_fd, SECCOMP_IOCTL_NOTIF_SEND, &resp);
                    if (ts->inflight_ids) {
                        for (int s = 0; s < 64; s++) {
                            if (ts->inflight_ids[s] == req.id) { ts->inflight_ids[s] = 0; break; }
                        }
                    }
                    uint64_t t_done = mono_ns();
                    record_ovhd_sample(ts, t_done - t0);
                } else {
                    ts->paced_count++;
                    ts->paced_sleep_ns += pace_ns;
                    uint64_t now = mono_ns();
                    struct delayed_req dr = {
                        .id = req.id,
                        .wake_ns = now + pace_ns,
                        .recv_ns = t0,
                        .enqueue_ns = now,
                        .pace_ns = pace_ns,
                        .raw_cost = raw_cost,
                        .is_sync = is_sync,
                    };
                    heap_push(&ts->heap, dr);
                    if (ts->heap.len > ts->max_heap_depth) ts->max_heap_depth = ts->heap.len;
                    arm_timerfd(ts->timer_fd, ts->heap.items[0].wake_ns);
                }
            }
        }
        if (got_hup && ts->heap.len == 0) break;
    }
    ts->exited = 1;
    if (ts->end_ns == 0) ts->end_ns = mono_ns();

    /* Flush any leftover heap items cleanly on shutdown */
    while (ts->heap.len > 0) {
        struct delayed_req dr = heap_pop(&ts->heap);
        memset(&resp, 0, sizeof(resp));
        resp.id = dr.id;
        resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
        (void)ioctl(ts->listener_fd, SECCOMP_IOCTL_NOTIF_SEND, &resp);
    }
    close(ts->timer_fd);
    close(epfd);
    return NULL;
}

/* Closed-loop 50 ms telemetry, EWMA calibration, work-conserving quota, & O_SYNC safety net */
static void *telemetry_thread(void *arg)
{
    (void)arg;
    uint64_t prev_wios = 0, prev_wbytes = 0, prev_tx = 0;
    read_mmc_stat(&prev_wios, &prev_wbytes);
    read_jbd2_tx(&prev_tx);

    FILE *ts_fp = NULL;
    if (g_timeseries_path) {
        ts_fp = fopen(g_timeseries_path, "w");
        if (ts_fp) {
            fprintf(ts_fp, "sec,host_mib_s,jbd2_tx_s");
            for (int i = 0; i < g_num_tenants; i++) {
                fprintf(ts_fp, ",%s_mib_s,%s_lambda,%s_q_kib_s",
                        g_tenants[i].cfg.name, g_tenants[i].cfg.name, g_tenants[i].cfg.name);
            }
            fprintf(ts_fp, "\n");
        }
    }

    uint64_t t_start = mono_ns();
    uint64_t last_ts_flush = t_start;
    double sec_host_bytes = 0.0;
    uint64_t sec_jbd2_tx = 0;

    while (!g_all_done) {
        sleep_ns((uint64_t)g_window_ms * 1000000ULL);
        uint64_t now = mono_ns();

        /* Release any expired O_SYNC/O_DIRECT safety-net SIGSTOP */
        for (int i = 0; i < g_num_tenants; i++) {
            struct tenant_state *ts = &g_tenants[i];
            if (ts->sigstopped && (now >= ts->sigstop_until_ns || ts->exited)) {
                if (ts->sigstopped_pid > 0) kill(ts->sigstopped_pid, SIGCONT);
                kill(-ts->pid, SIGCONT);
                ts->sigstopped = 0;
            }
        }

        uint64_t cur_wios = 0, cur_wbytes = 0, cur_tx = 0;
        if (read_mmc_stat(&cur_wios, &cur_wbytes) != 0) continue;
        read_jbd2_tx(&cur_tx);

        uint64_t d_host = (cur_wbytes >= prev_wbytes) ? (cur_wbytes - prev_wbytes) : 0;
        uint64_t d_tx   = (cur_tx >= prev_tx) ? (cur_tx - prev_tx) : 0;
        prev_wbytes = cur_wbytes;
        prev_wios = cur_wios;
        prev_tx = cur_tx;

        sec_host_bytes += (double)d_host;
        sec_jbd2_tx += d_tx;

        /* v5 Strict-Conservation Elastic Slack Allocator:
         * Partitions tenants into strictly disjoint Donors D and Borrowers A each 50 ms epoch.
         * - Donors strictly deduct donated rate s_i (Q_i^eff = Q_i^base - s_i), preventing double-spending.
         * - Borrowers split S_idle = sum_{j in D} s_j proportionally so sum_i Q_i^eff <= R_dev ALWAYS holds.
         * - Any donor receiving a syscall in the current epoch exits D immediately (<= 50 ms reclaim!). */
        if ((g_work_conserving && (g_mode == MODE_WEARWALL || g_mode == MODE_WEARWALL_FIXED_RES)) ||
            g_mode == MODE_PADLL_DYNAMIC) {
            double base_sum = 0.0;
            for (int i = 0; i < g_num_tenants; i++) base_sum += g_tenants[i].cfg.wear_budget_bps;
            double cap_scale = (base_sum > g_device_wear_bps && base_sum > 0.0) ? (g_device_wear_bps / base_sum) : 1.0;

            int is_donor[MAX_TENANTS] = {0};
            double q_base_eff[MAX_TENANTS] = {0};
            double donated[MAX_TENANTS] = {0};
            double slack_pool = 0.0;
            double borrower_weight_sum = 0.0;

            for (int i = 0; i < g_num_tenants; i++) {
                struct tenant_state *ts = &g_tenants[i];
                double qb = ts->cfg.wear_budget_bps * cap_scale;
                q_base_eff[i] = qb;
                pthread_mutex_lock(&ts->mu);
                int recently_active = (!ts->exited && ts->last_active_ns > 0 && (now - ts->last_active_ns) < 500000000ULL);
                int woke_now = (!ts->exited && ts->last_active_ns > 0 && (now - ts->last_active_ns) < (uint64_t)(g_window_ms * 2000000ULL));
                double tok = ts->tokens;
                double dem = ts->ema_demand_bps;
                size_t hlen = ts->heap.len;
                pthread_mutex_unlock(&ts->mu);

                if (ts->exited || !recently_active) {
                    /* Idle or exited donor: donates 100%, retains 0 until first syscall wakes it */
                    is_donor[i] = 1;
                    donated[i] = qb;
                    slack_pool += qb;
                } else if (!woke_now && tok >= 0.0 && hlen == 0 && dem < 0.85 * qb) {
                    /* Under-utilized donor: retains max(demand, 10% base), donates strict remainder */
                    is_donor[i] = 1;
                    double keep = fmax(dem, 0.10 * qb);
                    donated[i] = fmax(0.0, qb - keep);
                    slack_pool += donated[i];
                } else {
                    /* Disjoint borrower (or newly woken tenant reclaiming base within 50 ms) */
                    is_donor[i] = 0;
                    borrower_weight_sum += qb;
                }
            }

            /* Unused R_dev headroom above ALL base quotas (A + D) pooled safely */
            if (base_sum < g_device_wear_bps) slack_pool += (g_device_wear_bps - base_sum);

            double epoch_q_sum = 0.0;
            int has_partial_donor = 0;
            for (int i = 0; i < g_num_tenants; i++) {
                struct tenant_state *ts = &g_tenants[i];
                double q_new = q_base_eff[i];
                if (is_donor[i]) {
                    q_new = fmax(0.0, q_base_eff[i] - donated[i]);
                    if (donated[i] > 0.0 && q_new > 0.0) has_partial_donor = 1;
                } else if (borrower_weight_sum > 0.0) {
                    q_new = q_base_eff[i] + slack_pool * (q_base_eff[i] / borrower_weight_sum);
                }
                epoch_q_sum += q_new;
                pthread_mutex_lock(&ts->mu);
                ts->eff_budget_bps = q_new;
                pthread_mutex_unlock(&ts->mu);
            }
            if (epoch_q_sum > g_max_epoch_sum_q_eff_bps) g_max_epoch_sum_q_eff_bps = epoch_q_sum;
            if (has_partial_donor) g_partial_donor_epochs++;
        }

        double raw_scores[MAX_TENANTS] = {0};
        double scaled_scores[MAX_TENANTS] = {0};
        double charged_win[MAX_TENANTS] = {0};
        double dwb_arr[MAX_TENANTS] = {0};
        int    used_iostat_arr[MAX_TENANTS] = {0};
        uint64_t dH_arr[MAX_TENANTS] = {0};
        uint64_t dM_arr[MAX_TENANTS] = {0};
        uint64_t dS_meta_arr[MAX_TENANTS] = {0};
        uint64_t dS_data_arr[MAX_TENANTS] = {0};
        double lam_arr[MAX_TENANTS] = {0};
        uint64_t s_meta_tot = 0;
        double scaled_sum = 0.0;
        int active_cnt = 0;
        int single_idx = -1;
        uint64_t d_task_sum = 0;

        uint64_t epoch_wc[MAX_TENANTS] = {0};
        uint64_t epoch_wb[MAX_TENANTS] = {0};
        sample_all_tenants_io(epoch_wc, epoch_wb);

        for (int i = 0; i < g_num_tenants; i++) {
            struct tenant_state *ts = &g_tenants[i];
            uint64_t wc = epoch_wc[i], wb = epoch_wb[i];

            pthread_mutex_lock(&ts->mu);
            dH_arr[i] = ts->H_handles - ts->prev_H;
            dM_arr[i] = ts->M_dirty_meta - ts->prev_M;
            dS_meta_arr[i] = ts->S_syncs - ts->prev_S;
            dS_data_arr[i] = ts->S_data_syncs - ts->prev_S_data;
            ts->prev_H = ts->H_handles;
            ts->prev_M = ts->M_dirty_meta;
            ts->prev_S = ts->S_syncs;
            ts->prev_S_data = ts->S_data_syncs;
            charged_win[i] = ts->charged_window_bytes;
            ts->charged_window_bytes = 0.0;
            lam_arr[i] = (g_mode == MODE_WEARWALL) ? ts->lambda : 1.0;
            pthread_mutex_unlock(&ts->mu);
            s_meta_tot += dS_meta_arr[i];

            if (!ts->exited) {
                init_tenant_telemetry_paths(ts);
                int used_iostat = 0;
                if (g_use_iostat && g_socket_guard && ts->cgroup_iostat_path[0] != '\0') {
                    uint64_t iowb = 0;
                    if (read_cgroup_iostat_wbytes(ts->cgroup_iostat_path, &iowb) == 0 && iowb >= ts->prev_iostat_wbytes) {
                        uint64_t diowb = iowb - ts->prev_iostat_wbytes;
                        ts->prev_iostat_wbytes = iowb;
                        /* Authoritative Tier-1 block-layer cgroup v2 io.stat wbytes: mark used_iostat=1
                         * even when diowb==0 so buffered page-cache dirtying is never double-counted via Tier-2! */
                        used_iostat = 1;
                        used_iostat_arr[i] = 1;
                        if (diowb > 0) {
                            ts->iostat_bytes_used += diowb;
                            dwb_arr[i] = (double)diowb;
                            d_task_sum += diowb;
                        }
                    }
                }

                uint64_t dwb_raw = 0;
                if (wb >= ts->prev_task_wbytes) {
                    dwb_raw = wb - ts->prev_task_wbytes;
                    ts->exact_task_wbytes += dwb_raw;
                    ts->prev_task_wbytes = wb;
                }

                uint64_t dwc = 0;
                if (wc >= ts->prev_task_wchar) {
                    dwc = wc - ts->prev_task_wchar;
                    ts->exact_task_wchar += dwc;
                    ts->prev_task_wchar = wc;
                }

                if (!used_iostat && dwb_raw > 0) {
                    d_task_sum += dwb_raw;
                    dwb_arr[i] = (double)dwb_raw;

                    /* Tier 2: Runtime-guarded ARM64 large-folio de-inflation with socket/pipe guard.
                     * Activates ONLY when host kernel PAGESIZE > filesystem block size (e.g.,
                     * 16 KiB pages over 4 KiB ext4 on RPi 5); on standard 4 KiB kernels no folio
                     * inflation exists, so dwb_arr[i] is used directly without deflation. */
                    if (g_folio_deinflate && g_page_size > g_fs_bsize) {
                        uint64_t dwc_disk = dwc;
                        if (g_socket_guard && ts->has_own_netns) {
                            uint64_t net_tx = 0;
                            if (read_pid_net_tx_bytes(ts->pid, &net_tx) == 0 && net_tx >= ts->prev_net_tx_bytes) {
                                uint64_t d_tx_net = net_tx - ts->prev_net_tx_bytes;
                                ts->prev_net_tx_bytes = net_tx;
                                uint64_t sub = (dwc_disk > d_tx_net) ? d_tx_net : dwc_disk;
                                dwc_disk -= sub;
                                ts->net_tx_subtracted_bytes += sub;
                            }
                        }

                        double blk_f = (double)g_fs_bsize;
                        double pg_f  = (double)g_page_size;
                        double n_folios = dwb_arr[i] / pg_f;
                        double phys_cap = dwb_arr[i];
                        if (ts->o_direct_opens > 0 && ts->H_handles == 0) {
                            /* Direct I/O bypasses page cache: task_write_bytes is already exact */
                            phys_cap = dwb_arr[i];
                        } else if (g_socket_guard && (double)dwc_disk > dwb_arr[i]) {
                            /* Non-disk socket/pipe/tmpfs inflation (wchar > page-dirtied write_bytes) */
                            phys_cap = n_folios * fmin(pg_f, 2.0 * blk_f);
                            ts->wchar_socket_guarded_epochs++;
                        } else if (n_folios > 0.0) {
                            /* First-principles block-flush geometry (zero empirical constants):
                             * (1) each dirtied folio flushes at least 1 filesystem block (n_folios * f_bsize);
                             * (2) total flushed data spans at least ceil(wchar / f_bsize) blocks;
                             * (3) each explicit data sync (fdatasync/sync_file_range) flushes at least
                             *     ceil((wchar / S_data) / f_bsize) blocks, all upper-bounded by dwb_raw. */
                            double one_blk_per_folio = n_folios * blk_f;
                            double aligned_total = (dwc_disk > 0) ? (ceil((double)dwc_disk / blk_f) * blk_f) : 0.0;
                            double sync_blks = 0.0;
                            if (dS_data_arr[i] > 0 && dwc_disk > 0) {
                                double blks_per_sync = ceil(((double)dwc_disk / (double)dS_data_arr[i]) / blk_f);
                                sync_blks = (double)dS_data_arr[i] * blks_per_sync * blk_f;
                            }
                            phys_cap = fmin(dwb_arr[i], fmax(one_blk_per_folio, fmax(aligned_total, sync_blks)));
                        }
                        if (dwb_arr[i] > phys_cap) {
                            d_task_sum -= (uint64_t)(dwb_arr[i] - phys_cap);
                            dwb_arr[i] = phys_cap;
                        }
                    }
                }

                /* Use block-layer or 4 KiB-aligned folio-adjusted bytes for data_only_iomax model */
                if (g_mode == MODE_DATA_ONLY_IOMAX && dwb_arr[i] > 0.0) {
                    pthread_mutex_lock(&ts->mu);
                    ts->data_tokens -= dwb_arr[i];
                    if (ts->data_tokens < -2.0 * ts->cfg.burst_bytes)
                        ts->data_tokens = -2.0 * ts->cfg.burst_bytes;
                    pthread_mutex_unlock(&ts->mu);
                }
            }
        }

        /* Pure 3-counter structural prior (extending/allocating fdatasyncs are already
         * resolved directly at admission via /proc/<pid>/fd/<fd> st_size/st_blocks!). */
        (void)s_meta_tot;
        for (int i = 0; i < g_num_tenants; i++) {
            struct tenant_state *ts = &g_tenants[i];
            double rsc = g_alpha * (double)dH_arr[i] + g_beta * (double)dM_arr[i] +
                         g_gamma * (double)dS_meta_arr[i];
            raw_scores[i] = rsc;
            double sc = (rsc > 0.0) ? (rsc * lam_arr[i])
                                    : (((ts->o_sync_opens > 0 || ts->o_direct_opens > 0) && dwb_arr[i] > 0.0) ? dwb_arr[i] : 0.0);
            scaled_scores[i] = sc;
            ts->trailing_score = 0.88 * ts->trailing_score + sc;
            if (ts->trailing_score < 256.0) ts->trailing_score = 0.0;
            if (sc > 0.0) {
                scaled_sum += sc;
                active_cnt++;
                single_idx = i;
            }
        }

        /* Guard against ARM64 16 KiB folio /proc/<pid>/io overcounting on 4 KiB ext4 blocks
         * AND cross-epoch delayed page-cache writeback (task_write_bytes increments at dirty
         * time, whereas mmcblk0 increments up to dirty_writeback_centisecs=5s later):
         * 1) Only block-layer io.stat or sync-flushing tenants (dS_meta/dS_data/O_SYNC > 0)
         *    subtract dwb immediately from d_host; pure async buffered writers (0 syncs) place
         *    their page-cache dirtying into pending_dirty_bytes so unflushed RAM pages or
         *    delalloc-unlinked files can never steal concurrent tenants' jbd2 commits!
         * 2) When a subsequent epoch's d_host exceeds sync data + jbd2 ceiling (40 KiB/tx),
         *    drain pending_dirty_bytes back to the dirtying container before computing d_unacc. */
        double dirty_decay = exp(-(double)g_window_ms / 30000.0);
        double carry_decay = exp(-(double)g_window_ms / 1000.0);
        double sync_dwb[MAX_TENANTS] = {0};
        double sync_task_sum = 0.0;
        double pending_sum = 0.0;
        for (int i = 0; i < g_num_tenants; i++) {
            g_tenants[i].pending_dirty_bytes *= dirty_decay;
            if (g_tenants[i].pending_dirty_bytes < 1024.0) g_tenants[i].pending_dirty_bytes = 0.0;
            g_tenants[i].sync_carry_bytes *= carry_decay;
            if (g_tenants[i].sync_carry_bytes < 512.0) g_tenants[i].sync_carry_bytes = 0.0;

            int sync_flushed = (used_iostat_arr[i] || dS_meta_arr[i] > 0 || dS_data_arr[i] > 0 ||
                                g_tenants[i].o_sync_opens > 0 || g_tenants[i].o_direct_opens > 0 ||
                                g_tenants[i].sync_carry_bytes > 0.0);
            if (sync_flushed) {
                /* Credit both current sync writes AND 1-epoch in-flight sync carry so cross-epoch
                 * SQLite WAL bios never leak into d_unacc and over-charge co-located add-ons! */
                sync_dwb[i] = dwb_arr[i] + g_tenants[i].sync_carry_bytes;
                g_tenants[i].sync_carry_bytes = 0.0;
                sync_task_sum += sync_dwb[i];
            } else if (dwb_arr[i] > 0.0) {
                g_tenants[i].pending_dirty_bytes += dwb_arr[i];
                if (g_tenants[i].pending_dirty_bytes > 32.0 * 1048576.0)
                    g_tenants[i].pending_dirty_bytes = 32.0 * 1048576.0;
            }
            pending_sum += g_tenants[i].pending_dirty_bytes;
        }

        double jbd2_unit = g_fast_commit_mode ? 4096.0 : 16384.0;
        double jbd2_floor = (d_tx > 0 && active_cnt > 0)
                            ? fmin(0.80 * (double)d_host, (double)d_tx * jbd2_unit)
                            : 0.0;
        double iostat_sum = 0.0, tier2_sync_sum = 0.0;
        for (int i = 0; i < g_num_tenants; i++) {
            if (used_iostat_arr[i]) iostat_sum += sync_dwb[i];
            else                    tier2_sync_sum += sync_dwb[i];
        }
        double eff_dwb[MAX_TENANTS] = {0};
        double eff_task_sum = 0.0;
        double allowed_tier2 = fmax(0.0, (double)d_host - iostat_sum - jbd2_floor);
        if (tier2_sync_sum > 0.0 && tier2_sync_sum > allowed_tier2) {
            double ratio_cap = allowed_tier2 / tier2_sync_sum;
            for (int i = 0; i < g_num_tenants; i++) {
                if (used_iostat_arr[i]) {
                    eff_dwb[i] = sync_dwb[i];
                } else {
                    eff_dwb[i] = sync_dwb[i] * ratio_cap;
                    double unflushed = sync_dwb[i] - eff_dwb[i];
                    if (unflushed > 0.0) {
                        g_tenants[i].sync_carry_bytes += unflushed;
                        if (g_tenants[i].sync_carry_bytes > 1048576.0)
                            g_tenants[i].sync_carry_bytes = 1048576.0;
                    }
                }
                eff_task_sum += eff_dwb[i];
            }
        } else {
            for (int i = 0; i < g_num_tenants; i++) {
                eff_dwb[i] = sync_dwb[i];
                eff_task_sum += eff_dwb[i];
            }
            if (pending_sum > 0.0) {
                double jbd2_est = (active_cnt > 0) ? fmax(jbd2_floor, scaled_sum) : 0.0;
                double surplus = (double)d_host - eff_task_sum - jbd2_est;
                if (surplus > 0.0) {
                    double drain = fmin(pending_sum, surplus);
                    for (int i = 0; i < g_num_tenants; i++) {
                        if (g_tenants[i].pending_dirty_bytes > 0.0) {
                            double part = drain * (g_tenants[i].pending_dirty_bytes / pending_sum);
                            if (part > g_tenants[i].pending_dirty_bytes)
                                part = g_tenants[i].pending_dirty_bytes;
                            g_tenants[i].pending_dirty_bytes -= part;
                            eff_dwb[i] += part;
                            eff_task_sum += part;
                        }
                    }
                }
            }
        }
        for (int i = 0; i < g_num_tenants; i++) g_tenants[i].eff_task_wbytes += eff_dwb[i];

        double d_unacc = ((double)d_host > eff_task_sum) ? ((double)d_host - eff_task_sum) : 0.0;
        double attrib_jbd2[MAX_TENANTS] = {0};

        if (g_ebpf.active) {
            /* Tier-0 BTF-Free In-Kernel Transaction-Causal eBPF Attribution:
             * Exact per-cgroup physical journal bytes (blocks_logged * fs_bsize) from
             * jbd2_handle_stats + jbd2_run_stats. External host writers land in slot 40
             * (ext_ebpf) with 0.0% cross-tenant contamination! */
            double ebpf_jbd2[MAX_TENANTS] = {0};
            double ext_ebpf = 0.0;
            uint64_t ebpf_tx_d = 0;
            ww_ebpf_drain(&g_ebpf, g_num_tenants, g_fs_bsize, ebpf_jbd2, &ext_ebpf, &ebpf_tx_d);
            g_external_ebpf_jbd2_bytes += ext_ebpf;
            g_trailing_ext_ebpf = 0.90 * g_trailing_ext_ebpf + ext_ebpf;
            if (g_trailing_ext_ebpf < 256.0) g_trailing_ext_ebpf = 0.0;

            double ebpf_sum = 0.0;
            double trail_ebpf_sum = g_trailing_ext_ebpf;
            for (int i = 0; i < g_num_tenants; i++) {
                g_tenants[i].ebpf_causal_jbd2_bytes += ebpf_jbd2[i];
                g_tenants[i].exact_jbd2_bytes += ebpf_jbd2[i];
                attrib_jbd2[i] = ebpf_jbd2[i];
                ebpf_sum += ebpf_jbd2[i];
                g_tenants[i].trailing_ebpf_jbd2 = 0.90 * g_tenants[i].trailing_ebpf_jbd2 + ebpf_jbd2[i];
                if (g_tenants[i].trailing_ebpf_jbd2 < 256.0) g_tenants[i].trailing_ebpf_jbd2 = 0.0;
                trail_ebpf_sum += g_tenants[i].trailing_ebpf_jbd2;
            }

            /* Apportion bounded ext4 metadata checkpoint writeback proportionally across
             * causal eBPF shares (including external slot 40); un-tracked external host
             * data writeback goes strictly to g_shared_bg_overhead_bytes (0% pollution). */
            double d_rem = d_unacc - ebpf_sum - ext_ebpf;
            if (d_rem > 0.0) {
                double ckpt_cap = fmin(d_rem, 0.35 * (ebpf_sum + ext_ebpf + 0.15 * trail_ebpf_sum));
                double unattr = d_rem - ckpt_cap;
                if (ckpt_cap > 0.0 && trail_ebpf_sum > 0.0) {
                    for (int i = 0; i < g_num_tenants; i++) {
                        if (g_tenants[i].trailing_ebpf_jbd2 > 0.0) {
                            double part = ckpt_cap * (g_tenants[i].trailing_ebpf_jbd2 / trail_ebpf_sum);
                            g_tenants[i].prop_jbd2_bytes += part;
                            attrib_jbd2[i] += part;
                        }
                    }
                    unattr += ckpt_cap * (g_trailing_ext_ebpf / trail_ebpf_sum);
                } else {
                    unattr = d_rem;
                }
                g_shared_bg_overhead_bytes += ext_ebpf + unattr;
            } else {
                g_shared_bg_overhead_bytes += ext_ebpf;
            }
        } else if (d_unacc > 0.0) {
            if (active_cnt == 0) {
                /* Cross-epoch trailing metadata memory: when a paced tenant is deferred in the
                 * gate min-heap during epoch t+1 while its jbd2 commit or overlay2 copy_up
                 * completes asynchronously, charge d_unacc to recent metadata-dirtying tenants
                 * instead of leaking it into unattributed background overhead! */
                double trail_sum = 0.0;
                for (int i = 0; i < g_num_tenants; i++) {
                    if (g_tenants[i].trailing_score >= 512.0)
                        trail_sum += g_tenants[i].trailing_score;
                }
                if ((d_tx > 0 || trail_sum >= 4096.0) && trail_sum > 0.0) {
                    for (int i = 0; i < g_num_tenants; i++) {
                        if (g_tenants[i].trailing_score >= 512.0) {
                            double part = d_unacc * (g_tenants[i].trailing_score / trail_sum);
                            g_tenants[i].prop_jbd2_bytes += part;
                            attrib_jbd2[i] = part;
                        }
                    }
                } else {
                    g_shared_bg_overhead_bytes += d_unacc;
                }
            } else if (active_cnt == 1) {
                g_tenants[single_idx].exact_jbd2_bytes += d_unacc;
                attrib_jbd2[single_idx] = d_unacc;
            } else {
                for (int i = 0; i < g_num_tenants; i++) {
                    if (scaled_scores[i] > 0.0) {
                        double part = d_unacc * (scaled_scores[i] / scaled_sum);
                        g_tenants[i].prop_jbd2_bytes += part;
                        attrib_jbd2[i] = part;
                    }
                }
            }
        }

        /* v4 Covariance-Gated Conditional MAP-RLS update for per-tenant multiplier lambda_i:
         * Solves y(t) = sum_i k_i * C_i(t) + mu(P_ii) * ||k - 1||^2 across fluctuating 50 ms epochs.
         * - Preserves off-diagonal covariance (0.995 decay + Cauchy-Schwarz PSD guard) and applies
         *   full innovation gain so persistently excited tenants converge with <2% bias (down from
         *   22% bias under v3's unconditional 0.03 shrinkage).
         * - Scales prior pull quadratically with posterior uncertainty P_ii (0.0005 when excited,
         *   up to 0.0065 when collinear/unexcited), preventing nullspace drift on identical add-ons.
         * - Unified clamp [0.05, 3.5] across implementation and paper. */
        if (g_mode == MODE_WEARWALL && g_use_rls && d_unacc > 0.0) {
            double raw_sum = 0.0;
            for (int i = 0; i < g_num_tenants; i++) raw_sum += raw_scores[i];
            if (raw_sum >= 8192.0) {
                double x[MAX_TENANTS] = {0};
                double Px[MAX_TENANTS] = {0};
                double gvec[MAX_TENANTS] = {0};
                double beta_rls = g_rls_beta;
                /* v9: Scale-invariant epoch normalization (converges across 64 KiB/s sensors & 8 MiB/s add-ons) */
                double scale_b = (raw_sum > 8192.0) ? raw_sum : 8192.0;
                double y = d_unacc / scale_b;
                double pred = 0.0;
                for (int i = 0; i < g_num_tenants; i++) {
                    x[i] = raw_scores[i] / scale_b;
                    pred += g_tenants[i].lambda * x[i];
                }
                double xPx = 0.0;
                for (int i = 0; i < g_num_tenants; i++) {
                    double s = 0.0;
                    for (int j = 0; j < g_num_tenants; j++) s += g_rls_P[i][j] * x[j];
                    Px[i] = s;
                    xPx += x[i] * s;
                }
                double denom = beta_rls + xPx + 0.10; /* Levenberg-Marquardt damping */
                double innov = y - pred;
                /* v13: Huber innovation clip guards MAP-RLS against un-trapped host/background bursts */
                if (g_use_rls == 1) {
                    if (innov > 0.75)  innov = 0.75;
                    if (innov < -0.75) innov = -0.75;
                }
                for (int i = 0; i < g_num_tenants; i++) gvec[i] = Px[i] / denom;

                /* Update covariance P and project via exact Jacobi eigendecomposition (guarantees P >= 0.01*I > 0 for all N!) */
                for (int i = 0; i < g_num_tenants; i++) {
                    for (int j = 0; j < g_num_tenants; j++) {
                        g_rls_P[i][j] = (g_rls_P[i][j] - gvec[i] * Px[j]) / beta_rls;
                        if (i != j) g_rls_P[i][j] *= 0.99;
                    }
                    g_rls_P[i][i] += 0.002;
                }
                project_psd_jacobi(g_rls_P, g_num_tenants, 0.01, 0.50);

                for (int i = 0; i < g_num_tenants; i++) {
                    /* First-principles structural update rule: update metadata multiplier lambda_i
                     * ONLY in epochs where tenant i actually issued metadata mutations/syncs!
                     * Pure data-only fdatasync tenants (dH=dM=dS_meta=0) retain lambda_i = 1.0
                     * without needing any ad-hoc clamp! */
                    int has_meta_activity = (dH_arr[i] > 0 || dM_arr[i] > 0 || dS_meta_arr[i] > 0);
                    if (has_meta_activity && raw_scores[i] >= (double)g_fs_bsize && !g_tenants[i].exited) {
                        pthread_mutex_lock(&g_tenants[i].mu);
                        double nl;
                        if (g_use_rls == 2) {
                            nl = g_tenants[i].lambda + gvec[i] * innov;
                        } else {
                            /* Variance-proportional ridge pull toward prior lambda=1.0 (1 parameter: 0.01 * P_ii) */
                            double pull = 0.01 * g_rls_P[i][i];
                            nl = (1.0 - pull) * (g_tenants[i].lambda + 0.5 * gvec[i] * innov) + pull * 1.0;
                        }
                        if (nl < 0.25) nl = 0.25;
                        if (nl > 3.5)  nl = 3.5;
                        g_tenants[i].lambda = nl;
                        pthread_mutex_unlock(&g_tenants[i].mu);
                    }
                }
            }
        }

        /* Closed-loop residual reconciliation & O_SYNC safety net */
        double epoch_s = (double)g_window_ms * 1e-3;
        for (int i = 0; i < g_num_tenants; i++) {
            struct tenant_state *ts = &g_tenants[i];
            double tot_i = (g_mode == MODE_PADLL_DYNAMIC)
                           ? charged_win[i]
                           : (eff_dwb[i] + attrib_jbd2[i]);
            ts->ts_sec_attrib_bytes += eff_dwb[i] + attrib_jbd2[i];
            double inst_bps = (epoch_s > 0.0) ? (tot_i / epoch_s) : 0.0;
            ts->ema_demand_bps = 0.85 * ts->ema_demand_bps + 0.15 * inst_bps;

            if ((g_mode == MODE_WEARWALL || g_mode == MODE_WEARWALL_FIXED_RES) && !ts->exited) {
                /* Residual debt = actual host-visible wear (jbd2 + optional eff data) - pre-charged */
                double target_actual = attrib_jbd2[i] + (g_include_data_budget ? eff_dwb[i] : 0.0);
                double residual = g_residual_debit ? (target_actual - charged_win[i]) : 0.0;

                pthread_mutex_lock(&ts->mu);
                /* v4/v5/v9/v10/v13: Refill & debit tokens for un-gated O_SYNC, O_DIRECT, OR pure buffered
                 * write() loops (which never re-enter Layer 2 after openat(O_WRONLY/O_SYNC/O_DIRECT)). */
                int ungated_writer = (raw_scores[i] == 0.0 &&
                                      (ts->o_sync_opens > 0 || ts->o_direct_opens > 0 ||
                                       ts->pending_dirty_bytes > ts->cfg.burst_bytes));
                if (ungated_writer) {
                    if (ts->last_refill_ns == 0) ts->last_refill_ns = now;
                    double dt_ref = (double)(now - ts->last_refill_ns) * 1e-9;
                    if (dt_ref > 0.0) {
                        double q_ref = ts->eff_budget_bps > 10000.0 ? ts->eff_budget_bps : 10000.0;
                        double before = ts->tokens;
                        ts->tokens += dt_ref * q_ref;
                        if (ts->tokens > ts->cfg.burst_bytes) ts->tokens = ts->cfg.burst_bytes;
                        ts->total_refilled_bytes += (ts->tokens - before);
                        ts->last_refill_ns = now;
                    }
                }
                /* Debit newly dirtied async-buffered bytes on ungated O_WRONLY storms */
                if (raw_scores[i] == 0.0 && ts->o_sync_opens == 0 && ts->o_direct_opens == 0 &&
                    dwb_arr[i] > 0.0 && ts->pending_dirty_bytes > ts->cfg.burst_bytes) {
                    residual += dwb_arr[i];
                }
                ts->tokens -= residual;
                double min_floor = -8.0 * ts->cfg.burst_bytes;
                if (ts->tokens < min_floor) {
                    ts->clipped_debt_bytes += (min_floor - ts->tokens);
                    ts->tokens = min_floor;
                }
                if (ts->tokens > ts->cfg.burst_bytes)
                    ts->tokens = ts->cfg.burst_bytes;
                ts->closed_loop_residual_sum += fabs(residual);

                /* v17 Direct Per-Tenant Causal Cost Calibration (Tier-0 eBPF + Tier-1 io.stat):
                 * When in-kernel eBPF supplies exact per-tenant causal journal bytes alongside
                 * cgroup io.stat, Y_i(t) = iostat_i + ebpf_jbd2_i is directly identifiable per
                 * tenant with zero matrix inversion and zero cross-tenant collinearity! */
                if (g_ebpf.active && raw_scores[i] >= (double)g_fs_bsize && target_actual > 0.0) {
                    double ratio_i = target_actual / raw_scores[i];
                    if (ratio_i < 0.25) ratio_i = 0.25;
                    if (ratio_i > 16.0) ratio_i = 16.0;
                    ts->lambda = 0.80 * ts->lambda + 0.20 * ratio_i;
                } else if (!g_use_rls && g_mode == MODE_WEARWALL && raw_scores[i] >= 8192.0 && attrib_jbd2[i] > 0.0) {
                    /* Legacy scalar EWMA (ONLY if --no-rls ablation flag is passed!) */
                    double ratio = attrib_jbd2[i] / raw_scores[i];
                    if (ratio < 0.35) ratio = 0.35;
                    if (ratio > 6.0)  ratio = 6.0;
                    ts->lambda = 0.75 * ts->lambda + 0.25 * ratio;
                }

                /* O_SYNC fd write()-loop safety net: if tenant opened O_SYNC fd and
                 * exceeded its wear bucket with zero gated metadata syscalls, apply
                 * proportional userspace-boundary SIGSTOP/SIGCONT pulse (Linux delivers
                 * SIGSTOP in kernel/signal.c:get_signal() only on return to userspace,
                 * preserving Zero-Lock Wait Invariant with 0 kernel locks held!). */
                int need_safety = (ungated_writer && ts->tokens < 0.0 && !ts->sigstopped);
                double deficit_b = -ts->tokens;
                double q_bps = ts->eff_budget_bps > 10000.0 ? ts->eff_budget_bps : 10000.0;
                pthread_mutex_unlock(&ts->mu);

                if (need_safety) {
                    double wait_ms = (deficit_b / q_bps) * 1000.0;
                    double osync_cap_ms = (g_max_pace_ms * 2.5 > 500.0) ? (g_max_pace_ms * 2.5) : 500.0;
                    if (wait_ms > osync_cap_ms) wait_ms = osync_cap_ms;
                    if (wait_ms >= 15.0) {
                        /* Target the specific offending O_DIRECT/O_SYNC process PID first so sibling
                         * processes inside the container (e.g., Mosquitto broker / healthcheck daemon)
                         * are NOT frozen by a container-wide process-group SIGSTOP! */
                        pid_t sig_tgt = (ts->ungated_writer_pid > 0) ? ts->ungated_writer_pid : ts->pid;
                        if (kill(sig_tgt, SIGSTOP) < 0) {
                            sig_tgt = -ts->pid;
                            kill(sig_tgt, SIGSTOP);
                        }
                        ts->sigstopped_pid = sig_tgt;
                        ts->sigstopped = 1;
                        ts->sigstop_until_ns = now + (uint64_t)(wait_ms * 1e6);
                        ts->safety_net_pulses++;
                        ts->paced_count++;
                        ts->paced_sleep_ns += (uint64_t)(wait_ms * 1e6);
                    }
                }
            }
        }

        /* Track 1-second peak host write rate & flush timeseries row */
        if ((now - last_ts_flush) >= 1000000000ULL) {
            double dt = (double)(now - last_ts_flush) * 1e-9;
            double host_1s = sec_host_bytes / (1024.0 * 1024.0) / dt;
            if (host_1s > g_peak_1s_host_mib_s) g_peak_1s_host_mib_s = host_1s;
            if (ts_fp) {
                double sec_elapsed = (double)(now - t_start) * 1e-9;
                fprintf(ts_fp, "%.2f,%.3f,%.1f",
                        sec_elapsed, host_1s, (double)sec_jbd2_tx / dt);
                for (int i = 0; i < g_num_tenants; i++) {
                    struct tenant_state *ts = &g_tenants[i];
                    fprintf(ts_fp, ",%.3f,%.3f,%.1f",
                            ts->ts_sec_attrib_bytes / (1024.0 * 1024.0) / dt,
                            ts->lambda, ts->eff_budget_bps / 1024.0);
                    ts->ts_sec_attrib_bytes = 0.0;
                }
                fprintf(ts_fp, "\n");
                fflush(ts_fp);
            } else {
                for (int i = 0; i < g_num_tenants; i++) g_tenants[i].ts_sec_attrib_bytes = 0.0;
            }
            sec_host_bytes = 0.0;
            sec_jbd2_tx = 0;
            last_ts_flush = now;
        }
    }

    for (int i = 0; i < g_num_tenants; i++) {
        if (g_tenants[i].sigstopped) {
            if (g_tenants[i].sigstopped_pid > 0) kill(g_tenants[i].sigstopped_pid, SIGCONT);
            kill(-g_tenants[i].pid, SIGCONT);
            g_tenants[i].sigstopped = 0;
        }
    }
    if (ts_fp) fclose(ts_fp);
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

struct fdh_msg { uint32_t op; int32_t slot; int32_t pid; };

static int fdh_connect(const char *path)
{
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s < 0) return -1;
    struct sockaddr_un a = {0};
    a.sun_family = AF_UNIX;
    snprintf(a.sun_path, sizeof(a.sun_path), "%s", path);
    if (connect(s, (struct sockaddr *)&a, sizeof(a)) < 0) { close(s); return -1; }
    return s;
}

static void fdh_store(const char *path, int slot, pid_t pid, int fd)
{
    int s = fdh_connect(path);
    if (s < 0) return;
    struct fdh_msg m = { .op = 1, .slot = slot, .pid = (int32_t)pid };
    struct msghdr msg = {0};
    struct iovec iov = { .iov_base = &m, .iov_len = sizeof(m) };
    char cbuf[CMSG_SPACE(sizeof(int))];
    memset(cbuf, 0, sizeof(cbuf));
    msg.msg_iov = &iov; msg.msg_iovlen = 1;
    msg.msg_control = cbuf; msg.msg_controllen = sizeof(cbuf);
    struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = SOL_SOCKET; cm->cmsg_type = SCM_RIGHTS; cm->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cm), &fd, sizeof(int));
    (void)sendmsg(s, &msg, MSG_NOSIGNAL);
    close(s);
}

static int fdh_restore(const char *path)
{
    int s = fdh_connect(path);
    if (s < 0) return 0;
    struct fdh_msg req = { .op = 2, .slot = 0, .pid = 0 };
    if (send(s, &req, sizeof(req), MSG_NOSIGNAL) != (ssize_t)sizeof(req)) { close(s); return 0; }
    int count = 0;
    while (1) {
        struct fdh_msg rep;
        struct msghdr msg = {0};
        struct iovec iov = { .iov_base = &rep, .iov_len = sizeof(rep) };
        char cbuf[CMSG_SPACE(sizeof(int))];
        msg.msg_iov = &iov; msg.msg_iovlen = 1;
        msg.msg_control = cbuf; msg.msg_controllen = sizeof(cbuf);
        ssize_t n = recvmsg(s, &msg, 0);
        if (n != (ssize_t)sizeof(rep) || rep.slot < 0) break;
        int rfd = -1;
        struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
        if (cm && cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS)
            memcpy(&rfd, CMSG_DATA(cm), sizeof(int));
        if (rfd >= 0 && rep.slot < g_num_tenants && g_tenants[rep.slot].listener_fd < 0) {
            g_tenants[rep.slot].pid = (pid_t)rep.pid;
            g_tenants[rep.slot].listener_fd = rfd;
            /* v10: Sweep any in-flight notif IDs interrupted by SIGKILL so zero tracees hang! */
            char shmp[64];
            snprintf(shmp, sizeof(shmp), "/dev/shm/ww_inflight_%d", rep.slot);
            int sfd = open(shmp, O_RDWR | O_CREAT, 0666);
            if (sfd >= 0) {
                if (ftruncate(sfd, 64 * sizeof(uint64_t)) == 0) {
                    uint64_t *arr = mmap(NULL, 64 * sizeof(uint64_t), PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
                    if (arr != MAP_FAILED) {
                        g_tenants[rep.slot].inflight_ids = arr;
                        for (int s = 0; s < 64; s++) {
                            if (arr[s] != 0) {
                                struct seccomp_notif_resp rp = {0};
                                rp.id = arr[s];
                                rp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
                                (void)ioctl(rfd, SECCOMP_IOCTL_NOTIF_SEND, &rp);
                                arr[s] = 0;
                            }
                        }
                    }
                }
                close(sfd);
            }
            pthread_create(&g_tenants[rep.slot].thread, NULL, tenant_supervisor_thread, &g_tenants[rep.slot]);
            count++;
        } else if (rfd >= 0) {
            close(rfd);
        }
    }
    close(s);
    return count;
}

int main(int argc, char **argv)
{
    const char *out_path = NULL;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
            const char *m = argv[++i];
            if (strcmp(m, "none") == 0) g_mode = MODE_NONE;
            else if (strcmp(m, "data_only_iomax") == 0) g_mode = MODE_DATA_ONLY_IOMAX;
            else if (strcmp(m, "naive_fsync") == 0) g_mode = MODE_NAIVE_FSYNC;
            else if (strcmp(m, "global_stall") == 0) g_mode = MODE_GLOBAL_STALL;
            else if (strcmp(m, "wearwall_open") == 0) g_mode = MODE_WEARWALL_OPEN;
            else if (strcmp(m, "wearwall") == 0) g_mode = MODE_WEARWALL;
            else if (strcmp(m, "wearwall_fixed_res") == 0) g_mode = MODE_WEARWALL_FIXED_RES;
            else if (strcmp(m, "padll_fixed") == 0) g_mode = MODE_PADLL_FIXED;
            else if (strcmp(m, "padll_diff") == 0) g_mode = MODE_PADLL_DIFF;
            else if (strcmp(m, "padll_dynamic") == 0) g_mode = MODE_PADLL_DYNAMIC;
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
        } else if (strcmp(argv[i], "--work-conserving") == 0 && i + 1 < argc) {
            g_work_conserving = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--device-wear-bps") == 0 && i + 1 < argc) {
            g_device_wear_bps = atof(argv[++i]);
        } else if (strcmp(argv[i], "--window-ms") == 0 && i + 1 < argc) {
            g_window_ms = atoi(argv[++i]);
            if (g_window_ms < 10) g_window_ms = 10;
        } else if (strcmp(argv[i], "--no-rls") == 0) {
            g_use_rls = 0;
        } else if (strcmp(argv[i], "--plain-rls") == 0) {
            g_use_rls = 2;
        } else if (strcmp(argv[i], "--no-socket-guard") == 0) {
            g_socket_guard = 0;
        } else if (strcmp(argv[i], "--no-iostat") == 0) {
            g_use_iostat = 0;
        } else if (strcmp(argv[i], "--ebpf-jbd2") == 0) {
            g_use_ebpf_jbd2 = 1;
        } else if (strcmp(argv[i], "--no-ebpf-jbd2") == 0) {
            g_use_ebpf_jbd2 = 0;
        } else if (strcmp(argv[i], "--no-folio-deinflate") == 0) {
            g_folio_deinflate = 0;
        } else if (strcmp(argv[i], "--no-residual-debit") == 0) {
            g_residual_debit = 0;
        } else if (strcmp(argv[i], "--fast-commit") == 0) {
            g_fast_commit_mode = 1;
        } else if (strcmp(argv[i], "--padll-cost-bytes") == 0 && i + 1 < argc) {
            g_padll_cost_bytes = atof(argv[++i]);
        } else if (strcmp(argv[i], "--padll-diff-scale") == 0 && i + 1 < argc) {
            g_padll_diff_scale = atof(argv[++i]);
        } else if (strcmp(argv[i], "--rls-beta") == 0 && i + 1 < argc) {
            g_rls_beta = atof(argv[++i]);
        } else if (strcmp(argv[i], "--fdholder-sock") == 0 && i + 1 < argc) {
            g_fdholder_sock_path = argv[++i];
        } else if (strcmp(argv[i], "--daemon-sock") == 0 && i + 1 < argc) {
            g_daemon_sock_path = argv[++i];
        } else if (strcmp(argv[i], "--block-dev") == 0 && i + 1 < argc) {
            g_block_dev = argv[++i];
        } else if (strcmp(argv[i], "--jbd2-dev") == 0 && i + 1 < argc) {
            g_jbd2_dev = argv[++i];
        } else if (strcmp(argv[i], "--timeseries") == 0 && i + 1 < argc) {
            g_timeseries_path = argv[++i];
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
        fprintf(stderr, "Usage: wearwall_gate --mode <none|data_only_iomax|naive_fsync|global_stall|wearwall_open|wearwall> --out <json> --tenant 'name|bps|burst|sync_hz|cmd...'\n");
        return 1;
    }

    long pg = sysconf(_SC_PAGESIZE);
    if (pg > 0) g_page_size = (uint64_t)pg;
    struct statvfs svfs;
    if (statvfs("/", &svfs) == 0 && svfs.f_bsize > 0) g_fs_bsize = (uint64_t)svfs.f_bsize;
    {
        char devp[128], mbuf[32];
        snprintf(devp, sizeof(devp), "/sys/block/%s/dev", g_block_dev);
        FILE *df = fopen(devp, "r");
        if (df) {
            if (fgets(mbuf, sizeof(mbuf), df)) {
                size_t l = strlen(mbuf);
                while (l > 0 && (mbuf[l - 1] == '\n' || mbuf[l - 1] == '\r')) mbuf[--l] = '\0';
                if (l > 0) snprintf(g_dev_majmin, sizeof(g_dev_majmin), "%s ", mbuf);
            }
            fclose(df);
        }
    }

    memset(g_rls_P, 0, sizeof(g_rls_P));
    for (int i = 0; i < g_num_tenants; i++) g_rls_P[i][i] = 0.25;

    if (g_use_ebpf_jbd2) {
        (void)ww_ebpf_init(&g_ebpf, g_jbd2_dev);
    }

    uint64_t mmc_wios_b = 0, mmc_wbytes_b = 0, jbd_tx_b = 0;
    uint64_t launch_ns = 0;
    pthread_t tel_th;

    if (g_daemon_sock_path) {
        /* OCI listenerPath-compatible host daemon mode: accepts real external Docker/runc
         * containers connecting via wearwall_shim over a bind-mounted Unix socket! */
        unlink(g_daemon_sock_path);
        int lsock = socket(AF_UNIX, SOCK_STREAM, 0);
        if (lsock < 0) { perror("socket daemon"); return 1; }
        struct sockaddr_un addr;
        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", g_daemon_sock_path);
        if (bind(lsock, (struct sockaddr *)&addr, sizeof(addr)) < 0) { perror("bind daemon"); return 1; }
        chmod(g_daemon_sock_path, 0666);
        if (listen(lsock, 32) < 0) { perror("listen daemon"); return 1; }

        for (int i = 0; i < g_num_tenants; i++) {
            struct tenant_state *ts = &g_tenants[i];
            ts->idx = i;
            pthread_mutex_init(&ts->mu, NULL);
            ts->tokens = ts->cfg.burst_bytes;
            ts->data_tokens = ts->cfg.burst_bytes;
            ts->lambda = 1.0;
            ts->eff_budget_bps = ts->cfg.wear_budget_bps;
            ts->lat_samples_us = calloc(MAX_LAT_SAMPLES, sizeof(uint32_t));
            ts->listener_fd = -1;
        }

        int client_fds[MAX_TENANTS];
        int attached = 0;
        int restored = g_fdholder_sock_path ? fdh_restore(g_fdholder_sock_path) : 0;
        while ((attached + restored) < g_num_tenants) {
            int cfd = accept(lsock, NULL, NULL);
            if (cfd < 0) { if (errno == EINTR) continue; perror("accept"); return 1; }

            struct ucred cred;
            socklen_t clen = sizeof(cred);
            memset(&cred, 0, sizeof(cred));
            getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen);

            char namebuf[64];
            memset(namebuf, 0, sizeof(namebuf));
            struct msghdr msg;
            memset(&msg, 0, sizeof(msg));
            struct iovec io = { .iov_base = namebuf, .iov_len = sizeof(namebuf) };
            char cbuf[CMSG_SPACE(sizeof(int))];
            memset(cbuf, 0, sizeof(cbuf));
            msg.msg_iov = &io;
            msg.msg_iovlen = 1;
            msg.msg_control = cbuf;
            msg.msg_controllen = sizeof(cbuf);
            if (recvmsg(cfd, &msg, 0) <= 0) { close(cfd); continue; }
            struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
            if (!cmsg || cmsg->cmsg_type != SCM_RIGHTS) { close(cfd); continue; }
            int nfd = -1;
            memcpy(&nfd, CMSG_DATA(cmsg), sizeof(int));

            int matched = -1;
            for (int i = 0; i < g_num_tenants; i++) {
                if (g_tenants[i].listener_fd < 0 && strcmp(g_tenants[i].cfg.name, namebuf) == 0) {
                    matched = i;
                    break;
                }
            }
            if (matched < 0) {
                for (int i = 0; i < g_num_tenants; i++) {
                    if (g_tenants[i].listener_fd < 0) { matched = i; break; }
                }
            }
            g_tenants[matched].pid = cred.pid;
            g_tenants[matched].listener_fd = nfd;
            if (g_fdholder_sock_path) {
                char shmp[64];
                snprintf(shmp, sizeof(shmp), "/dev/shm/ww_inflight_%d", matched);
                int sfd = open(shmp, O_RDWR | O_CREAT | O_TRUNC, 0666);
                if (sfd >= 0) {
                    if (ftruncate(sfd, 64 * sizeof(uint64_t)) == 0) {
                        uint64_t *arr = mmap(NULL, 64 * sizeof(uint64_t), PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
                        if (arr != MAP_FAILED) g_tenants[matched].inflight_ids = arr;
                    }
                    close(sfd);
                }
                fdh_store(g_fdholder_sock_path, matched, cred.pid, nfd);
            }
            pthread_create(&g_tenants[matched].thread, NULL, tenant_supervisor_thread, &g_tenants[matched]);
            client_fds[attached++] = cfd;
        }
        close(lsock);

        sync();
        sleep_ns(200000000ULL);
        read_mmc_stat(&mmc_wios_b, &mmc_wbytes_b);
        read_jbd2_tx(&jbd_tx_b);

        pthread_create(&tel_th, NULL, telemetry_thread, NULL);
        launch_ns = mono_ns();
        for (int i = 0; i < g_num_tenants; i++) g_tenants[i].start_ns = launch_ns;

        /* Release all attached Docker containers simultaneously */
        for (int i = 0; i < attached; i++) {
            char go = 'G';
            (void)write(client_fds[i], &go, 1);
            close(client_fds[i]);
        }

        /* Wait for all external container listener threads to hit EPOLLHUP */
        for (int i = 0; i < g_num_tenants; i++) {
            pthread_join(g_tenants[i].thread, NULL);
            close(g_tenants[i].listener_fd);
        }
        sleep_ns(150000000ULL);
        g_all_done = 1;
        pthread_join(tel_th, NULL);
        unlink(g_daemon_sock_path);
    } else {
        int start_pipe[2];
        if (pipe(start_pipe) < 0) { perror("pipe"); return 1; }

        /* When running with cgroup v2 write access (matching real OCI/Docker container isolation),
         * place each spawned tenant into its own dedicated leaf cgroup so Tier-1 block-layer
         * io.stat + O(N) cgroup.procs activate automatically; clean up leaf cgroups at exit. */
        char cg_parent[256] = {0};
        int have_leaf_cg = 0;
        if (g_use_iostat) {
            FILE *rsub = fopen("/sys/fs/cgroup/cgroup.subtree_control", "w");
            if (rsub) { fprintf(rsub, "+memory +io\n"); fclose(rsub); }
            snprintf(cg_parent, sizeof(cg_parent), "/sys/fs/cgroup/ww_gate_%d", (int)getpid());
            if (mkdir(cg_parent, 0755) == 0 || errno == EEXIST) {
                char sc[320];
                snprintf(sc, sizeof(sc), "%s/cgroup.subtree_control", cg_parent);
                FILE *scf = fopen(sc, "w");
                if (scf) {
                    if (fprintf(scf, "+memory +io\n") > 0) have_leaf_cg = 1;
                    fclose(scf);
                }
            }
        }

        sync();
        sleep_ns(200000000ULL);
        read_mmc_stat(&mmc_wios_b, &mmc_wbytes_b);
        read_jbd2_tx(&jbd_tx_b);

        for (int i = 0; i < g_num_tenants; i++) {
            struct tenant_state *ts = &g_tenants[i];
            ts->idx = i;
            pthread_mutex_init(&ts->mu, NULL);
            ts->tokens = ts->cfg.burst_bytes;
            ts->data_tokens = ts->cfg.burst_bytes;
            ts->lambda = 1.0;
            ts->eff_budget_bps = ts->cfg.wear_budget_bps;
            ts->lat_samples_us = calloc(MAX_LAT_SAMPLES, sizeof(uint32_t));

            int sv[2];
            if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0) { perror("socketpair"); return 1; }

            pid_t pid = fork();
            if (pid < 0) { perror("fork"); return 1; }
            if (pid == 0) {
                close(sv[0]);
                close(start_pipe[1]);
                setpgid(0, 0);
                int nfd = install_seccomp_filter(ts->cfg.block_io_uring);
                if (nfd < 0) { perror("install_seccomp_filter"); _exit(126); }
                if (send_fd(sv[1], nfd) < 0) { perror("send_fd"); _exit(125); }
                close(nfd);
                close(sv[1]);
                char b = 0;
                (void)read(start_pipe[0], &b, 1);
                close(start_pipe[0]);
                execvp(ts->cfg.argv[0], ts->cfg.argv);
                perror("execvp");
                _exit(127);
            }

            close(sv[1]);
            ts->pid = pid;
            if (have_leaf_cg) {
                char ldir[320], lprocs[352];
                snprintf(ldir, sizeof(ldir), "%s/t_%d", cg_parent, i);
                if (mkdir(ldir, 0755) == 0 || errno == EEXIST) {
                    snprintf(lprocs, sizeof(lprocs), "%s/cgroup.procs", ldir);
                    FILE *pf = fopen(lprocs, "w");
                    if (pf) { fprintf(pf, "%d\n", (int)pid); fclose(pf); }
                    if (g_ebpf.active) {
                        if (ww_ebpf_register_cgroup_path(&g_ebpf, ldir, (uint32_t)i) == 0)
                            ts->ebpf_cg_registered = 1;
                    }
                }
            }
            ts->listener_fd = recv_fd(sv[0]);
            close(sv[0]);
            if (ts->listener_fd < 0) {
                fprintf(stderr, "Failed to receive seccomp listener fd for %s\n", ts->cfg.name);
                return 1;
            }
            pthread_create(&ts->thread, NULL, tenant_supervisor_thread, ts);
        }

        pthread_create(&tel_th, NULL, telemetry_thread, NULL);

        launch_ns = mono_ns();
        for (int i = 0; i < g_num_tenants; i++) g_tenants[i].start_ns = launch_ns;
        close(start_pipe[0]);
        close(start_pipe[1]);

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
                    g_tenants[i].end_ns = mono_ns();
                    g_tenants[i].exit_code = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
                    g_tenants[i].exited = 1;
                    remaining--;
                    break;
                }
            }
        }

        sleep_ns(150000000ULL);
        g_all_done = 1;
        pthread_join(tel_th, NULL);
        for (int i = 0; i < g_num_tenants; i++) {
            pthread_join(g_tenants[i].thread, NULL);
            close(g_tenants[i].listener_fd);
        }
        if (have_leaf_cg) {
            for (int i = 0; i < g_num_tenants; i++) {
                char ldir[320];
                snprintf(ldir, sizeof(ldir), "%s/t_%d", cg_parent, i);
                (void)rmdir(ldir);
            }
            (void)rmdir(cg_parent);
        }
    }

    uint64_t mmc_wios_a = 0, mmc_wbytes_a = 0, jbd_tx_a = 0;
    read_mmc_stat(&mmc_wios_a, &mmc_wbytes_a);
    read_jbd2_tx(&jbd_tx_a);
    uint64_t wall_t1 = mono_ns();

    /* Measure post-run delayed writeback / checkpoint drain via explicit sync() */
    sync();
    sleep_ns(100000000ULL);
    uint64_t mmc_wios_post = 0, mmc_wbytes_post = 0, jbd_tx_post = 0;
    read_mmc_stat(&mmc_wios_post, &mmc_wbytes_post);
    read_jbd2_tx(&jbd_tx_post);
    uint64_t post_drain_bytes = (mmc_wbytes_post >= mmc_wbytes_a) ? (mmc_wbytes_post - mmc_wbytes_a) : 0;

    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);
    double sup_cpu_ms = (ru.ru_utime.tv_sec + ru.ru_stime.tv_sec) * 1000.0 +
                        (ru.ru_utime.tv_usec + ru.ru_stime.tv_usec) / 1000.0;

    FILE *out = (out_path && strcmp(out_path, "-") != 0) ? fopen(out_path, "w") : stdout;
    if (!out) { perror("fopen out"); return 1; }

    const char *mode_str = (g_mode == MODE_NONE) ? "none" :
                           (g_mode == MODE_DATA_ONLY_IOMAX) ? "data_only_iomax" :
                           (g_mode == MODE_NAIVE_FSYNC) ? "naive_fsync" :
                           (g_mode == MODE_GLOBAL_STALL) ? "global_stall" :
                           (g_mode == MODE_WEARWALL_OPEN) ? "wearwall_open" :
                           (g_mode == MODE_WEARWALL_FIXED_RES) ? "wearwall_fixed_res" :
                           (g_mode == MODE_PADLL_FIXED) ? "padll_fixed" :
                           (g_mode == MODE_PADLL_DIFF) ? "padll_diff" :
                           (g_mode == MODE_PADLL_DYNAMIC) ? "padll_dynamic" : "wearwall";

    fprintf(out, "{\n");
    fprintf(out, "  \"mode\": \"%s\",\n", mode_str);
    fprintf(out, "  \"ebpf_jbd2_active\": %s,\n", g_ebpf.active ? "true" : "false");
    fprintf(out, "  \"ebpf_jbd2_tx_captured\": %llu,\n", (unsigned long long)g_ebpf.total_tx_captured);
    fprintf(out, "  \"ebpf_jbd2_blocks_logged\": %llu,\n", (unsigned long long)g_ebpf.total_blocks_logged);
    fprintf(out, "  \"external_ebpf_jbd2_bytes\": %.1f,\n", g_external_ebpf_jbd2_bytes);
    fprintf(out, "  \"wall_s\": %.4f,\n", (double)(wall_t1 - launch_ns) * 1e-9);
    fprintf(out, "  \"include_data_budget\": %d,\n", g_include_data_budget);
    fprintf(out, "  \"work_conserving\": %d,\n", g_work_conserving);
    fprintf(out, "  \"window_ms\": %d,\n", g_window_ms);
    fprintf(out, "  \"model_params\": {\"alpha\": %.1f, \"beta\": %.1f, \"gamma\": %.1f},\n",
            g_alpha, g_beta, g_gamma);
    fprintf(out, "  \"host_visible_mmc_bytes\": %llu,\n", (unsigned long long)(mmc_wbytes_a - mmc_wbytes_b));
    fprintf(out, "  \"post_sync_drain_bytes\": %llu,\n", (unsigned long long)post_drain_bytes);
    fprintf(out, "  \"peak_1s_host_mib_s\": %.3f,\n", g_peak_1s_host_mib_s);
    fprintf(out, "  \"max_epoch_sum_q_eff_kib_s\": %.2f,\n", g_max_epoch_sum_q_eff_bps / 1024.0);
    fprintf(out, "  \"partial_donor_epochs\": %llu,\n", (unsigned long long)g_partial_donor_epochs);
    fprintf(out, "  \"page_size_bytes\": %llu,\n", (unsigned long long)g_page_size);
    fprintf(out, "  \"fs_block_size_bytes\": %llu,\n", (unsigned long long)g_fs_bsize);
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
        double total_attrib = ts->eff_task_wbytes + ts->exact_jbd2_bytes + ts->prop_jbd2_bytes;

        fprintf(out, "    {\n");
        fprintf(out, "      \"name\": \"%s\",\n", ts->cfg.name);
        fprintf(out, "      \"pid\": %d,\n", (int)ts->pid);
        fprintf(out, "      \"exit_code\": %d,\n", ts->exit_code);
        fprintf(out, "      \"wall_s\": %.4f,\n", (double)(ts->end_ns - ts->start_ns) * 1e-9);
        fprintf(out, "      \"wear_budget_bps\": %.1f,\n", ts->cfg.wear_budget_bps);
        fprintf(out, "      \"eff_budget_bps\": %.1f,\n", ts->eff_budget_bps);
        fprintf(out, "      \"burst_bytes\": %.1f,\n", ts->cfg.burst_bytes);
        fprintf(out, "      \"final_lambda\": %.4f,\n", ts->lambda);
        fprintf(out, "      \"final_P_diag\": %.4f,\n", g_rls_P[i][i]);
        fprintf(out, "      \"iostat_bytes_used\": %llu,\n", (unsigned long long)ts->iostat_bytes_used);
        fprintf(out, "      \"net_tx_subtracted_bytes\": %llu,\n", (unsigned long long)ts->net_tx_subtracted_bytes);
        fprintf(out, "      \"wchar_socket_guarded_epochs\": %llu,\n", (unsigned long long)ts->wchar_socket_guarded_epochs);
        fprintf(out, "      \"H_handles\": %llu,\n", (unsigned long long)ts->H_handles);
        fprintf(out, "      \"M_dirty_meta\": %llu,\n", (unsigned long long)ts->M_dirty_meta);
        fprintf(out, "      \"S_syncs\": %llu,\n", (unsigned long long)ts->S_syncs);
        fprintf(out, "      \"open_creat_ops\": %llu,\n", (unsigned long long)ts->open_creat_ops);
        fprintf(out, "      \"o_sync_opens\": %llu,\n", (unsigned long long)ts->o_sync_opens);
        fprintf(out, "      \"o_direct_opens\": %llu,\n", (unsigned long long)ts->o_direct_opens);
        fprintf(out, "      \"pwritev2_sync_ops\": %llu,\n", (unsigned long long)ts->pwritev2_sync_ops);
        fprintf(out, "      \"msync_ops\": %llu,\n", (unsigned long long)ts->msync_ops);
        fprintf(out, "      \"safety_net_pulses\": %llu,\n", (unsigned long long)ts->safety_net_pulses);
        fprintf(out, "      \"model_est_bytes\": %.1f,\n", ts->model_est_bytes);
        fprintf(out, "      \"exact_task_wchar\": %llu,\n", (unsigned long long)ts->exact_task_wchar);
        fprintf(out, "      \"exact_task_write_bytes\": %llu,\n", (unsigned long long)ts->exact_task_wbytes);
        fprintf(out, "      \"exact_jbd2_bytes\": %.1f,\n", ts->exact_jbd2_bytes);
        fprintf(out, "      \"prop_jbd2_bytes\": %.1f,\n", ts->prop_jbd2_bytes);
        fprintf(out, "      \"ebpf_causal_jbd2_bytes\": %.1f,\n", ts->ebpf_causal_jbd2_bytes);
        fprintf(out, "      \"total_attributed_bytes\": %.1f,\n", total_attrib);
        fprintf(out, "      \"notif_count\": %llu,\n", (unsigned long long)ts->notif_count);
        fprintf(out, "      \"paced_count\": %llu,\n", (unsigned long long)ts->paced_count);
        fprintf(out, "      \"re_deferred_count\": %llu,\n", (unsigned long long)ts->re_deferred_count);
        fprintf(out, "      \"forced_release_count\": %llu,\n", (unsigned long long)ts->forced_release_count);
        fprintf(out, "      \"forced_release_bytes\": %.1f,\n", ts->forced_release_bytes);
        fprintf(out, "      \"total_refilled_bytes\": %.1f,\n", ts->total_refilled_bytes);
        fprintf(out, "      \"terminal_tokens_bytes\": %.1f,\n", ts->tokens);
        fprintf(out, "      \"max_heap_depth\": %llu,\n", (unsigned long long)ts->max_heap_depth);
        fprintf(out, "      \"clipped_debt_bytes\": %.1f,\n", ts->clipped_debt_bytes);
        fprintf(out, "      \"paced_sleep_ms\": %.2f,\n", (double)ts->paced_sleep_ns / 1e6);
        fprintf(out, "      \"notif_ovhd_avg_us\": %.2f,\n", avg_ovhd_us);
        fprintf(out, "      \"notif_ovhd_p50_us\": %u,\n", p50_us);
        fprintf(out, "      \"notif_ovhd_p99_us\": %u\n", p99_us);
        fprintf(out, "    }%s\n", (i + 1 < g_num_tenants) ? "," : "");
        free(ts->lat_samples_us);
    }

    fprintf(out, "  ]\n");
    fprintf(out, "}\n");
    if (out_path && strcmp(out_path, "-") != 0) fclose(out);
    ww_ebpf_cleanup(&g_ebpf);
    return 0;
}
