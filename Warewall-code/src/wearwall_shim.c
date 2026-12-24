#define _GNU_SOURCE
/*
 * wearwall_shim: Lightweight OCI-compatible seccomp_unotify entrypoint wrapper.
 *
 * Installs the identical WearWall hardened seccomp BPF filter inside a real
 * Docker/runc/containerd container (stacked atop the container's OCI profile),
 * transmits the listener FD and container name to a host-side wearwall_gate
 * daemon over a bind-mounted Unix domain socket via SCM_RIGHTS (matching OCI
 * linux.seccomp.listenerPath semantics), waits for daemon ack, and execs the
 * target container workload.
 */
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/fs.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

#ifndef SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV
#define SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV (1UL << 5)
#endif

static int install_seccomp_filter(int block_io_uring)
{
    struct sock_filter f[128];
    int i = 0;

    f[i++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch));
    f[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 1, 0);
    f[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA));

    f[i++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));

    if (block_io_uring) {
        f[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_io_uring_setup, 0, 1);
        f[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA));
    }

    /* openat(dirfd, path, flags, mode): allow read-only opens (O_RDONLY==0) with 0 RTT;
     * trap writable/creating/sync/direct opens (also sealing overlay2 open(O_WRONLY) copy_up!). */
    f[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_openat, 0, 4);
    f[i++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2]));
    f[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K,
                                          (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_SYNC | O_DSYNC | O_DIRECT), 1, 0);
    f[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    f[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF);

    /* fcntl(fd, cmd, arg): notify ONLY on F_SETFL && (arg & (O_DIRECT|O_SYNC|O_DSYNC)) */
    f[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_fcntl, 0, 6);
    f[i++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1]));
    f[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, F_SETFL, 0, 2);
    f[i++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2]));
    f[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, (O_DIRECT | O_SYNC | O_DSYNC), 1, 0);
    f[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    f[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF);

    /* pwritev2(..., flags): notify ONLY on RWF_SYNC|RWF_DSYNC */
    f[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_pwritev2, 0, 4);
    f[i++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[5]));
    f[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, (RWF_SYNC | RWF_DSYNC), 1, 0);
    f[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    f[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF);

    /* msync(addr, len, flags): notify ONLY on MS_SYNC */
    f[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_msync, 0, 4);
    f[i++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2]));
    f[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, MS_SYNC, 1, 0);
    f[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    f[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF);

    static const int watched_nrs[] = {
        __NR_fsync, __NR_fdatasync, __NR_sync, __NR_syncfs,
        __NR_sync_file_range, __NR_openat2,
        __NR_setxattr, __NR_lsetxattr, __NR_fsetxattr,
        __NR_removexattr, __NR_lremovexattr, __NR_fremovexattr,
        __NR_renameat, __NR_renameat2, __NR_unlinkat, __NR_mkdirat,
        __NR_linkat, __NR_symlinkat, __NR_fchmodat, __NR_fchownat,
        __NR_utimensat, __NR_fallocate, __NR_ftruncate,
    };
    int n_watched = (int)(sizeof(watched_nrs) / sizeof(watched_nrs[0]));
    for (int k = 0; k < n_watched; k++) {
        int jt = (n_watched - 1 - k) + 1;
        f[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, watched_nrs[k], jt, 0);
    }
    f[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    f[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF);

    struct sock_fprog prog = { .len = (unsigned short)i, .filter = f };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) return -1;
    long fd = syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER,
                      SECCOMP_FILTER_FLAG_NEW_LISTENER | SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV,
                      &prog);
    if (fd < 0 && errno == EINVAL) {
        fd = syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER,
                     SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog);
    }
    return (int)fd;
}

int main(int argc, char **argv)
{
    if (argc < 4) {
        fprintf(stderr, "Usage: wearwall_shim <sock_path> <tenant_name> <cmd...>\n");
        return 2;
    }
    const char *sock_path = argv[1];
    const char *name = argv[2];

    int sfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (sfd < 0) { perror("socket"); return 120; }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    if (connect(sfd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("connect");
        return 121;
    }

    int nfd = install_seccomp_filter(1);
    if (nfd < 0) { perror("install_seccomp_filter"); return 122; }

    char namebuf[64];
    memset(namebuf, 0, sizeof(namebuf));
    snprintf(namebuf, sizeof(namebuf), "%.63s", name);

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    struct iovec io = { .iov_base = namebuf, .iov_len = sizeof(namebuf) };
    char cbuf[CMSG_SPACE(sizeof(int))];
    memset(cbuf, 0, sizeof(cbuf));
    msg.msg_iov = &io;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &nfd, sizeof(int));

    if (sendmsg(sfd, &msg, 0) < 0) { perror("sendmsg"); return 123; }
    close(nfd);

    /* Wait for host daemon go-signal so all containers launch synchronized */
    char ack = 0;
    if (read(sfd, &ack, 1) <= 0) { perror("read ack"); return 124; }
    close(sfd);

    execvp(argv[3], &argv[3]);
    perror("execvp");
    return 127;
}
