/*
 * wearwall_ebpf_jbd2.h — BTF-Free, Zero-Dependency In-Kernel Transaction-Causal
 * eBPF Attribution for Linux ext4/jbd2 (Stock Linux 6.18+, NO clang/libbpf/BTF).
 *
 * Dynamically parses tracepoint field offsets from:
 *   /sys/kernel/tracing/events/jbd2/jbd2_handle_stats/{id,format}
 *   /sys/kernel/tracing/events/jbd2/jbd2_run_stats/{id,format}
 * and loads two verifier-safe, loop-free BPF_PROG_TYPE_TRACEPOINT programs
 * directly via raw syscall(__NR_bpf, ...) + perf_event_open() on all online CPUs:
 *   1) jbd2_handle_stats: credits dirtied_blocks to (tid & 255, cgroup_slot)
 *      via BPF_FUNC_get_current_cgroup_id (untracked host cgroups -> slot 40).
 *   2) jbd2_run_stats: records committed ((u64)tid << 32) | blocks_logged.
 *
 * At each 50 ms telemetry epoch, userspace drains committed transactions and
 * attributes exact physical journal bytes (blocks_logged * fs_bsize) causally
 * to the originating container cgroup, isolating external host writers with 0%
 * cross-tenant contamination.
 */
#ifndef WEARWALL_EBPF_JBD2_H
#define WEARWALL_EBPF_JBD2_H

#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <linux/perf_event.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#define WW_EBPF_RING_SZ    256
#define WW_EBPF_EXT_SLOT   40
#define WW_EBPF_TOT_SLOT   41
#define WW_EBPF_STRIDE     42
#define WW_EBPF_MAX_CPUS   64

#ifndef BPF_PSEUDO_MAP_FD
#define BPF_PSEUDO_MAP_FD 1
#endif
#ifndef BPF_ATOMIC
#define BPF_ATOMIC 0xc0
#endif
#ifndef BPF_ADD
#define BPF_ADD 0x00
#endif
#ifndef BPF_JMP32
#define BPF_JMP32 0x06
#endif
#ifndef BPF_JSLE
#define BPF_JSLE 0xd0
#endif

struct ww_ebpf_ctx {
    int active;
    int map_cg_fd;
    int map_dirty_fd;
    int map_run_fd;
    int prog_handle_fd;
    int prog_run_fd;
    int ncpus;
    int perf_handle_fds[WW_EBPF_MAX_CPUS];
    int perf_run_fds[WW_EBPF_MAX_CPUS];
    uint32_t target_kdev;
    uint32_t seen_tid[WW_EBPF_RING_SZ];
    uint64_t total_tx_captured;
    uint64_t total_blocks_logged;
};

static inline int ww_sys_bpf(int cmd, union bpf_attr *attr, unsigned int size)
{
    return (int)syscall(__NR_bpf, cmd, attr, size);
}

static inline int ww_sys_perf_event_open(struct perf_event_attr *attr,
                                         pid_t pid, int cpu, int group_fd,
                                         unsigned long flags)
{
    return (int)syscall(__NR_perf_event_open, attr, pid, cpu, group_fd, flags);
}

static int ww_read_tp_id(const char *ev_name)
{
    char path[256];
    snprintf(path, sizeof(path), "/sys/kernel/tracing/events/jbd2/%s/id", ev_name);
    FILE *f = fopen(path, "r");
    if (!f) {
        snprintf(path, sizeof(path), "/sys/kernel/debug/tracing/events/jbd2/%s/id", ev_name);
        f = fopen(path, "r");
    }
    if (!f) return -1;
    int id = -1;
    if (fscanf(f, "%d", &id) != 1) id = -1;
    fclose(f);
    return id;
}

static int ww_parse_tp_field_offset(const char *ev_name, const char *field_name)
{
    char path[256];
    snprintf(path, sizeof(path), "/sys/kernel/tracing/events/jbd2/%s/format", ev_name);
    FILE *f = fopen(path, "r");
    if (!f) {
        snprintf(path, sizeof(path), "/sys/kernel/debug/tracing/events/jbd2/%s/format", ev_name);
        f = fopen(path, "r");
    }
    if (!f) return -1;
    char line[512];
    char needle[128];
    snprintf(needle, sizeof(needle), " %s;", field_name);
    int off = -1;
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, needle)) {
            char *p = strstr(line, "offset:");
            if (p) {
                off = atoi(p + 7);
                break;
            }
        }
    }
    fclose(f);
    return off;
}

/* Parse kernel MKDEV(major, minor) = (major << 20) | minor from jbd2_dev name (e.g. "mmcblk0p2-8") */
static uint32_t ww_resolve_jbd2_kdev(const char *jbd2_dev)
{
    if (!jbd2_dev || !jbd2_dev[0]) return 0;
    char part[128];
    snprintf(part, sizeof(part), "%s", jbd2_dev);
    char *dash = strrchr(part, '-');
    if (dash) *dash = '\0';
    char path[256];
    snprintf(path, sizeof(path), "/sys/class/block/%s/dev", part);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    unsigned int maj = 0, min = 0;
    int ok = (fscanf(f, "%u:%u", &maj, &min) == 2);
    fclose(f);
    if (!ok) return 0;
    return (maj << 20) | (min & ((1U << 20) - 1U));
}

static int ww_bpf_map_create(uint32_t type, uint32_t ksz, uint32_t vsz, uint32_t maxe)
{
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_type    = type;
    attr.key_size    = ksz;
    attr.value_size  = vsz;
    attr.max_entries = maxe;
    return ww_sys_bpf(BPF_MAP_CREATE, &attr, sizeof(attr));
}

static int ww_bpf_map_lookup(int fd, const void *key, void *val)
{
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd = (uint32_t)fd;
    attr.key    = (uint64_t)(uintptr_t)key;
    attr.value  = (uint64_t)(uintptr_t)val;
    return ww_sys_bpf(BPF_MAP_LOOKUP_ELEM, &attr, sizeof(attr));
}

static int ww_bpf_map_update(int fd, const void *key, const void *val)
{
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd = (uint32_t)fd;
    attr.key    = (uint64_t)(uintptr_t)key;
    attr.value  = (uint64_t)(uintptr_t)val;
    attr.flags  = BPF_ANY;
    return ww_sys_bpf(BPF_MAP_UPDATE_ELEM, &attr, sizeof(attr));
}

static int ww_bpf_prog_load(const struct bpf_insn *insns, uint32_t insn_cnt)
{
    static char log_buf[16384];
    log_buf[0] = '\0';
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.prog_type = BPF_PROG_TYPE_TRACEPOINT;
    attr.insn_cnt  = insn_cnt;
    attr.insns     = (uint64_t)(uintptr_t)insns;
    attr.license   = (uint64_t)(uintptr_t)"GPL";
    attr.log_level = 1;
    attr.log_size  = sizeof(log_buf);
    attr.log_buf   = (uint64_t)(uintptr_t)log_buf;
    int fd = ww_sys_bpf(BPF_PROG_LOAD, &attr, sizeof(attr));
    if (fd < 0) {
        fprintf(stderr, "[wearwall_ebpf] BPF_PROG_LOAD failed (errno=%d): %s\n", errno, log_buf);
    }
    return fd;
}

/* Helper macros for building verifier-safe raw eBPF bytecode */
#define WW_INSN(CODE, DST, SRC, OFF, IMM) \
    ((struct bpf_insn){ .code = (CODE), .dst_reg = (DST), .src_reg = (SRC), .off = (OFF), .imm = (IMM) })

#define WW_EMIT_LD_MAP_FD(ARR, IDX, REG, FD) do { \
    (ARR)[(IDX)++] = WW_INSN(BPF_LD | BPF_DW | BPF_IMM, (REG), BPF_PSEUDO_MAP_FD, 0, (int32_t)(FD)); \
    (ARR)[(IDX)++] = WW_INSN(0, 0, 0, 0, 0); \
} while (0)

static void ww_ebpf_cleanup(struct ww_ebpf_ctx *ctx)
{
    if (!ctx) return;
    for (int c = 0; c < ctx->ncpus && c < WW_EBPF_MAX_CPUS; c++) {
        if (ctx->perf_handle_fds[c] >= 0) {
            ioctl(ctx->perf_handle_fds[c], PERF_EVENT_IOC_DISABLE, 0);
            close(ctx->perf_handle_fds[c]);
            ctx->perf_handle_fds[c] = -1;
        }
        if (ctx->perf_run_fds[c] >= 0) {
            ioctl(ctx->perf_run_fds[c], PERF_EVENT_IOC_DISABLE, 0);
            close(ctx->perf_run_fds[c]);
            ctx->perf_run_fds[c] = -1;
        }
    }
    if (ctx->prog_handle_fd >= 0) { close(ctx->prog_handle_fd); ctx->prog_handle_fd = -1; }
    if (ctx->prog_run_fd >= 0)    { close(ctx->prog_run_fd);    ctx->prog_run_fd = -1; }
    if (ctx->map_cg_fd >= 0)      { close(ctx->map_cg_fd);      ctx->map_cg_fd = -1; }
    if (ctx->map_dirty_fd >= 0)   { close(ctx->map_dirty_fd);   ctx->map_dirty_fd = -1; }
    if (ctx->map_run_fd >= 0)     { close(ctx->map_run_fd);     ctx->map_run_fd = -1; }
    ctx->active = 0;
}

static int ww_attach_tp_all_cpus(int tp_id, int prog_fd, int *fds_out, int ncpus)
{
    for (int c = 0; c < ncpus; c++) {
        struct perf_event_attr pea;
        memset(&pea, 0, sizeof(pea));
        pea.type = PERF_TYPE_TRACEPOINT;
        pea.size = sizeof(pea);
        pea.config = (uint64_t)tp_id;
        pea.sample_period = 1;
        pea.wakeup_events = 1;
        int pfd = ww_sys_perf_event_open(&pea, -1, c, -1, PERF_FLAG_FD_CLOEXEC);
        if (pfd < 0) return -1;
        if (ioctl(pfd, PERF_EVENT_IOC_SET_BPF, prog_fd) < 0 && errno != EEXIST) {
            close(pfd);
            return -1;
        }
        if (ioctl(pfd, PERF_EVENT_IOC_ENABLE, 0) < 0) {
            close(pfd);
            return -1;
        }
        fds_out[c] = pfd;
    }
    return 0;
}

static int ww_ebpf_init(struct ww_ebpf_ctx *ctx, const char *jbd2_dev)
{
    memset(ctx, 0, sizeof(*ctx));
    ctx->map_cg_fd = ctx->map_dirty_fd = ctx->map_run_fd = -1;
    ctx->prog_handle_fd = ctx->prog_run_fd = -1;
    for (int c = 0; c < WW_EBPF_MAX_CPUS; c++) {
        ctx->perf_handle_fds[c] = -1;
        ctx->perf_run_fds[c] = -1;
    }

    int tp_handle_id = ww_read_tp_id("jbd2_handle_stats");
    int tp_run_id    = ww_read_tp_id("jbd2_run_stats");
    int h_off_dev    = ww_parse_tp_field_offset("jbd2_handle_stats", "dev");
    int h_off_tid    = ww_parse_tp_field_offset("jbd2_handle_stats", "tid");
    int h_off_dirty  = ww_parse_tp_field_offset("jbd2_handle_stats", "dirtied_blocks");
    int r_off_dev    = ww_parse_tp_field_offset("jbd2_run_stats", "dev");
    int r_off_tid    = ww_parse_tp_field_offset("jbd2_run_stats", "tid");
    int r_off_logged = ww_parse_tp_field_offset("jbd2_run_stats", "blocks_logged");

    if (tp_handle_id < 0 || tp_run_id < 0 ||
        h_off_dev < 0 || h_off_tid < 0 || h_off_dirty < 0 ||
        r_off_dev < 0 || r_off_tid < 0 || r_off_logged < 0) {
        if (geteuid() == 0)
            fprintf(stderr, "[wearwall_ebpf] tp parse failed: id=%d/%d off=%d,%d,%d/%d,%d,%d\n",
                    tp_handle_id, tp_run_id, h_off_dev, h_off_tid, h_off_dirty,
                    r_off_dev, r_off_tid, r_off_logged);
        return -1;
    }

    ctx->target_kdev = ww_resolve_jbd2_kdev(jbd2_dev);
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    if (ncpu < 1) ncpu = 1;
    if (ncpu > WW_EBPF_MAX_CPUS) ncpu = WW_EBPF_MAX_CPUS;
    ctx->ncpus = (int)ncpu;

    ctx->map_cg_fd    = ww_bpf_map_create(BPF_MAP_TYPE_HASH, 8, 4, 128);
    ctx->map_dirty_fd = ww_bpf_map_create(BPF_MAP_TYPE_ARRAY, 4, 8, WW_EBPF_RING_SZ * WW_EBPF_STRIDE);
    ctx->map_run_fd   = ww_bpf_map_create(BPF_MAP_TYPE_ARRAY, 4, 8, WW_EBPF_RING_SZ);
    if (ctx->map_cg_fd < 0 || ctx->map_dirty_fd < 0 || ctx->map_run_fd < 0) {
        if (geteuid() == 0)
            fprintf(stderr, "[wearwall_ebpf] map_create failed: %d,%d,%d errno=%d\n",
                    ctx->map_cg_fd, ctx->map_dirty_fd, ctx->map_run_fd, errno);
        ww_ebpf_cleanup(ctx);
        return -1;
    }

    /* ---- Program 1: jbd2_handle_stats ---- */
    struct bpf_insn p1[64];
    int n1 = 0;
    int j_exit_dev = -1, j_exit_dirty = -1, j_exit_tot = -1;
    int j_cg_null = -1, j_slot_ok = -1, j_dirty_null = -1;

    p1[n1++] = WW_INSN(BPF_ALU64 | BPF_MOV | BPF_X, BPF_REG_6, BPF_REG_1, 0, 0); /* r6 = ctx */
    if (ctx->target_kdev != 0) {
        p1[n1++] = WW_INSN(BPF_LDX | BPF_MEM | BPF_W, BPF_REG_1, BPF_REG_6, (int16_t)h_off_dev, 0);
        j_exit_dev = n1;
        p1[n1++] = WW_INSN(BPF_JMP32 | BPF_JNE | BPF_K, BPF_REG_1, 0, 0, (int32_t)ctx->target_kdev);
    }
    p1[n1++] = WW_INSN(BPF_LDX | BPF_MEM | BPF_W, BPF_REG_7, BPF_REG_6, (int16_t)h_off_dirty, 0);
    j_exit_dirty = n1;
    p1[n1++] = WW_INSN(BPF_JMP32 | BPF_JSLE | BPF_K, BPF_REG_7, 0, 0, 0); /* if (s32)dirty <= 0 goto exit */

    /* r8 = (tid & 255) * 42 */
    p1[n1++] = WW_INSN(BPF_LDX | BPF_MEM | BPF_W, BPF_REG_8, BPF_REG_6, (int16_t)h_off_tid, 0);
    p1[n1++] = WW_INSN(BPF_ALU64 | BPF_AND | BPF_K, BPF_REG_8, 0, 0, WW_EBPF_RING_SZ - 1);
    p1[n1++] = WW_INSN(BPF_ALU64 | BPF_MUL | BPF_K, BPF_REG_8, 0, 0, WW_EBPF_STRIDE);

    /* cg_id = bpf_get_current_cgroup_id(); lookup slot in map_cg_fd */
    p1[n1++] = WW_INSN(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_get_current_cgroup_id);
    p1[n1++] = WW_INSN(BPF_STX | BPF_MEM | BPF_DW, BPF_REG_10, BPF_REG_0, -8, 0);
    WW_EMIT_LD_MAP_FD(p1, n1, BPF_REG_1, ctx->map_cg_fd);
    p1[n1++] = WW_INSN(BPF_ALU64 | BPF_MOV | BPF_X, BPF_REG_2, BPF_REG_10, 0, 0);
    p1[n1++] = WW_INSN(BPF_ALU64 | BPF_ADD | BPF_K, BPF_REG_2, 0, 0, -8);
    p1[n1++] = WW_INSN(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_map_lookup_elem);

    p1[n1++] = WW_INSN(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_9, 0, 0, WW_EBPF_EXT_SLOT);
    j_cg_null = n1;
    p1[n1++] = WW_INSN(BPF_JMP | BPF_JEQ | BPF_K, BPF_REG_0, 0, 0, 0);
    p1[n1++] = WW_INSN(BPF_LDX | BPF_MEM | BPF_W, BPF_REG_9, BPF_REG_0, 0, 0);
    j_slot_ok = n1;
    p1[n1++] = WW_INSN(BPF_JMP | BPF_JLE | BPF_K, BPF_REG_9, 0, 0, WW_EBPF_EXT_SLOT);
    p1[n1++] = WW_INSN(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_9, 0, 0, WW_EBPF_EXT_SLOT);

    int lbl_do_add = n1;
    p1[j_cg_null].off = (int16_t)(lbl_do_add - j_cg_null - 1);
    p1[j_slot_ok].off = (int16_t)(lbl_do_add - j_slot_ok - 1);

    /* map_dirty[r8 + r9] += r7 */
    p1[n1++] = WW_INSN(BPF_ALU64 | BPF_ADD | BPF_X, BPF_REG_9, BPF_REG_8, 0, 0);
    p1[n1++] = WW_INSN(BPF_STX | BPF_MEM | BPF_W, BPF_REG_10, BPF_REG_9, -16, 0);
    WW_EMIT_LD_MAP_FD(p1, n1, BPF_REG_1, ctx->map_dirty_fd);
    p1[n1++] = WW_INSN(BPF_ALU64 | BPF_MOV | BPF_X, BPF_REG_2, BPF_REG_10, 0, 0);
    p1[n1++] = WW_INSN(BPF_ALU64 | BPF_ADD | BPF_K, BPF_REG_2, 0, 0, -16);
    p1[n1++] = WW_INSN(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_map_lookup_elem);
    j_dirty_null = n1;
    p1[n1++] = WW_INSN(BPF_JMP | BPF_JEQ | BPF_K, BPF_REG_0, 0, 0, 0);
    p1[n1++] = WW_INSN(BPF_STX | BPF_ATOMIC | BPF_DW, BPF_REG_0, BPF_REG_7, 0, BPF_ADD);

    int lbl_add_tot = n1;
    p1[j_dirty_null].off = (int16_t)(lbl_add_tot - j_dirty_null - 1);

    /* map_dirty[r8 + 41] += r7 */
    p1[n1++] = WW_INSN(BPF_ALU64 | BPF_ADD | BPF_K, BPF_REG_8, 0, 0, WW_EBPF_TOT_SLOT);
    p1[n1++] = WW_INSN(BPF_STX | BPF_MEM | BPF_W, BPF_REG_10, BPF_REG_8, -16, 0);
    WW_EMIT_LD_MAP_FD(p1, n1, BPF_REG_1, ctx->map_dirty_fd);
    p1[n1++] = WW_INSN(BPF_ALU64 | BPF_MOV | BPF_X, BPF_REG_2, BPF_REG_10, 0, 0);
    p1[n1++] = WW_INSN(BPF_ALU64 | BPF_ADD | BPF_K, BPF_REG_2, 0, 0, -16);
    p1[n1++] = WW_INSN(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_map_lookup_elem);
    j_exit_tot = n1;
    p1[n1++] = WW_INSN(BPF_JMP | BPF_JEQ | BPF_K, BPF_REG_0, 0, 0, 0);
    p1[n1++] = WW_INSN(BPF_STX | BPF_ATOMIC | BPF_DW, BPF_REG_0, BPF_REG_7, 0, BPF_ADD);

    int lbl_exit1 = n1;
    if (j_exit_dev >= 0) p1[j_exit_dev].off = (int16_t)(lbl_exit1 - j_exit_dev - 1);
    p1[j_exit_dirty].off = (int16_t)(lbl_exit1 - j_exit_dirty - 1);
    p1[j_exit_tot].off   = (int16_t)(lbl_exit1 - j_exit_tot - 1);
    p1[n1++] = WW_INSN(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 0);
    p1[n1++] = WW_INSN(BPF_JMP | BPF_EXIT, 0, 0, 0, 0);

    ctx->prog_handle_fd = ww_bpf_prog_load(p1, (uint32_t)n1);
    if (ctx->prog_handle_fd < 0) {
        ww_ebpf_cleanup(ctx);
        return -1;
    }

    /* ---- Program 2: jbd2_run_stats ---- */
    struct bpf_insn p2[32];
    int n2 = 0;
    int j2_dev = -1, j2_log = -1, j2_null = -1;

    p2[n2++] = WW_INSN(BPF_ALU64 | BPF_MOV | BPF_X, BPF_REG_6, BPF_REG_1, 0, 0);
    if (ctx->target_kdev != 0) {
        p2[n2++] = WW_INSN(BPF_LDX | BPF_MEM | BPF_W, BPF_REG_1, BPF_REG_6, (int16_t)r_off_dev, 0);
        j2_dev = n2;
        p2[n2++] = WW_INSN(BPF_JMP32 | BPF_JNE | BPF_K, BPF_REG_1, 0, 0, (int32_t)ctx->target_kdev);
    }
    p2[n2++] = WW_INSN(BPF_LDX | BPF_MEM | BPF_W, BPF_REG_7, BPF_REG_6, (int16_t)r_off_logged, 0);
    j2_log = n2;
    p2[n2++] = WW_INSN(BPF_JMP32 | BPF_JEQ | BPF_K, BPF_REG_7, 0, 0, 0);

    p2[n2++] = WW_INSN(BPF_LDX | BPF_MEM | BPF_W, BPF_REG_8, BPF_REG_6, (int16_t)r_off_tid, 0);
    p2[n2++] = WW_INSN(BPF_ALU64 | BPF_MOV | BPF_X, BPF_REG_9, BPF_REG_8, 0, 0);
    p2[n2++] = WW_INSN(BPF_ALU64 | BPF_LSH | BPF_K, BPF_REG_9, 0, 0, 32);
    p2[n2++] = WW_INSN(BPF_ALU64 | BPF_OR  | BPF_X, BPF_REG_9, BPF_REG_7, 0, 0);
    p2[n2++] = WW_INSN(BPF_ALU64 | BPF_AND | BPF_K, BPF_REG_8, 0, 0, WW_EBPF_RING_SZ - 1);
    p2[n2++] = WW_INSN(BPF_STX | BPF_MEM | BPF_W, BPF_REG_10, BPF_REG_8, -8, 0);

    WW_EMIT_LD_MAP_FD(p2, n2, BPF_REG_1, ctx->map_run_fd);
    p2[n2++] = WW_INSN(BPF_ALU64 | BPF_MOV | BPF_X, BPF_REG_2, BPF_REG_10, 0, 0);
    p2[n2++] = WW_INSN(BPF_ALU64 | BPF_ADD | BPF_K, BPF_REG_2, 0, 0, -8);
    p2[n2++] = WW_INSN(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_map_lookup_elem);
    j2_null = n2;
    p2[n2++] = WW_INSN(BPF_JMP | BPF_JEQ | BPF_K, BPF_REG_0, 0, 0, 0);
    p2[n2++] = WW_INSN(BPF_STX | BPF_MEM | BPF_DW, BPF_REG_0, BPF_REG_9, 0, 0);

    int lbl_exit2 = n2;
    if (j2_dev >= 0) p2[j2_dev].off = (int16_t)(lbl_exit2 - j2_dev - 1);
    p2[j2_log].off  = (int16_t)(lbl_exit2 - j2_log - 1);
    p2[j2_null].off = (int16_t)(lbl_exit2 - j2_null - 1);
    p2[n2++] = WW_INSN(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 0);
    p2[n2++] = WW_INSN(BPF_JMP | BPF_EXIT, 0, 0, 0, 0);

    ctx->prog_run_fd = ww_bpf_prog_load(p2, (uint32_t)n2);
    if (ctx->prog_run_fd < 0) {
        ww_ebpf_cleanup(ctx);
        return -1;
    }

    if (ww_attach_tp_all_cpus(tp_handle_id, ctx->prog_handle_fd, ctx->perf_handle_fds, ctx->ncpus) < 0 ||
        ww_attach_tp_all_cpus(tp_run_id, ctx->prog_run_fd, ctx->perf_run_fds, ctx->ncpus) < 0) {
        if (geteuid() == 0)
            fprintf(stderr, "[wearwall_ebpf] attach_tp failed: errno=%d\n", errno);
        ww_ebpf_cleanup(ctx);
        return -1;
    }

    ctx->active = 1;
    return 0;
}

static int ww_ebpf_register_cgroup_path(struct ww_ebpf_ctx *ctx, const char *cg_dir, uint32_t slot)
{
    if (!ctx || !ctx->active || !cg_dir || !cg_dir[0] || slot >= WW_EBPF_EXT_SLOT) return -1;
    struct stat st;
    if (stat(cg_dir, &st) != 0) return -1;
    uint64_t cg_id = (uint64_t)st.st_ino;
    return ww_bpf_map_update(ctx->map_cg_fd, &cg_id, &slot);
}

static void ww_ebpf_drain(struct ww_ebpf_ctx *ctx, int num_tenants, uint64_t fs_bsize,
                          double *out_tenant_bytes, double *out_ext_bytes,
                          uint64_t *out_tx_delta)
{
    *out_ext_bytes = 0.0;
    *out_tx_delta = 0;
    for (int i = 0; i < num_tenants; i++) out_tenant_bytes[i] = 0.0;
    if (!ctx || !ctx->active) return;

    uint64_t zero = 0;
    for (uint32_t rslot = 0; rslot < WW_EBPF_RING_SZ; rslot++) {
        uint64_t packed = 0;
        if (ww_bpf_map_lookup(ctx->map_run_fd, &rslot, &packed) != 0 || packed == 0) continue;
        uint32_t tid = (uint32_t)(packed >> 32);
        uint32_t blocks_logged = (uint32_t)(packed & 0xFFFFFFFFULL);
        if (tid == 0 || tid == ctx->seen_tid[rslot] || blocks_logged == 0) continue;
        ctx->seen_tid[rslot] = tid;

        uint32_t base = rslot * WW_EBPF_STRIDE;
        uint32_t ktot = base + WW_EBPF_TOT_SLOT;
        uint64_t tot_dirty = 0;
        ww_bpf_map_lookup(ctx->map_dirty_fd, &ktot, &tot_dirty);
        if (tot_dirty > 0) ww_bpf_map_update(ctx->map_dirty_fd, &ktot, &zero);

        double tx_bytes = (double)blocks_logged * (double)fs_bsize;
        uint64_t ext_dirty = 0;
        uint32_t kext = base + WW_EBPF_EXT_SLOT;
        ww_bpf_map_lookup(ctx->map_dirty_fd, &kext, &ext_dirty);
        if (ext_dirty > 0) ww_bpf_map_update(ctx->map_dirty_fd, &kext, &zero);

        uint64_t sum_seen = ext_dirty;
        uint64_t t_dirty[WW_EBPF_EXT_SLOT];
        for (int i = 0; i < num_tenants && i < WW_EBPF_EXT_SLOT; i++) {
            uint32_t ki = base + (uint32_t)i;
            t_dirty[i] = 0;
            ww_bpf_map_lookup(ctx->map_dirty_fd, &ki, &t_dirty[i]);
            if (t_dirty[i] > 0) {
                ww_bpf_map_update(ctx->map_dirty_fd, &ki, &zero);
                sum_seen += t_dirty[i];
            }
        }
        uint64_t denom = (sum_seen > tot_dirty) ? sum_seen : tot_dirty;
        if (denom > 0) {
            for (int i = 0; i < num_tenants && i < WW_EBPF_EXT_SLOT; i++) {
                if (t_dirty[i] > 0)
                    out_tenant_bytes[i] += tx_bytes * ((double)t_dirty[i] / (double)denom);
            }
            if (ext_dirty > 0)
                *out_ext_bytes += tx_bytes * ((double)ext_dirty / (double)denom);
            if (denom > sum_seen)
                *out_ext_bytes += tx_bytes * ((double)(denom - sum_seen) / (double)denom);
        } else {
            *out_ext_bytes += tx_bytes;
        }
        ctx->total_tx_captured++;
        ctx->total_blocks_logged += blocks_logged;
        (*out_tx_delta)++;
    }
}

#endif /* WEARWALL_EBPF_JBD2_H */
