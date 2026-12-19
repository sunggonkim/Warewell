/*
 * wearwall_fdholder.c — Minimal Unix SCM_RIGHTS FD-Holder Daemon for Hot-Restart.
 *
 * Keeps an open duplicate of every supervised container's SECCOMP_RET_USER_NOTIF
 * listener FD so that if `wearwall_gate` crashes or receives SIGKILL, the kernel
 * never closes the listener FD and running containers never receive -ENOSYS on
 * trapped syscalls. When `wearwall_gate --fdholder-sock <path>` restarts, it
 * retrieves all active (slot, pid, listener_fd) entries and resumes seamlessly.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#define MAX_SLOTS 40
#define OP_STORE   1
#define OP_RESTORE 2
#define OP_CLEAR   3

struct fd_msg {
    uint32_t op;
    int32_t  slot;
    int32_t  pid;
};

struct held_slot {
    int   active;
    int   fd;
    pid_t pid;
};

static struct held_slot g_slots[MAX_SLOTS];
static volatile sig_atomic_t g_stop = 0;

static void on_sig(int s) { (void)s; g_stop = 1; }

static int send_msg_fd(int sock, const struct fd_msg *m, int fd)
{
    struct msghdr msg = {0};
    struct iovec iov = { .iov_base = (void *)m, .iov_len = sizeof(*m) };
    char cbuf[CMSG_SPACE(sizeof(int))];
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    if (fd >= 0) {
        memset(cbuf, 0, sizeof(cbuf));
        msg.msg_control = cbuf;
        msg.msg_controllen = sizeof(cbuf);
        struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
        cm->cmsg_level = SOL_SOCKET;
        cm->cmsg_type = SCM_RIGHTS;
        cm->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(cm), &fd, sizeof(int));
    }
    return (sendmsg(sock, &msg, MSG_NOSIGNAL) == (ssize_t)sizeof(*m)) ? 0 : -1;
}

static int recv_msg_fd(int sock, struct fd_msg *m, int *fd_out)
{
    struct msghdr msg = {0};
    struct iovec iov = { .iov_base = m, .iov_len = sizeof(*m) };
    char cbuf[CMSG_SPACE(sizeof(int))];
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);
    *fd_out = -1;
    ssize_t n = recvmsg(sock, &msg, 0);
    if (n != (ssize_t)sizeof(*m)) return -1;
    struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    if (cm && cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
        memcpy(fd_out, CMSG_DATA(cm), sizeof(int));
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <fdholder_sock_path>\n", argv[0]);
        return 1;
    }
    const char *sock_path = argv[1];
    struct sigaction sa = {0};
    sa.sa_handler = on_sig;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    unlink(sock_path);
    int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (lfd < 0) { perror("socket"); return 1; }

    struct sockaddr_un addr = {0};
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind"); close(lfd); return 1;
    }
    chmod(sock_path, 0666);
    if (listen(lfd, 16) < 0) { perror("listen"); close(lfd); return 1; }

    while (!g_stop) {
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        struct fd_msg req;
        int rfd = -1;
        while (recv_msg_fd(cfd, &req, &rfd) == 0) {
            if (req.op == OP_STORE && req.slot >= 0 && req.slot < MAX_SLOTS && rfd >= 0) {
                if (g_slots[req.slot].active && g_slots[req.slot].fd >= 0)
                    close(g_slots[req.slot].fd);
                g_slots[req.slot].active = 1;
                g_slots[req.slot].fd = rfd;
                g_slots[req.slot].pid = (pid_t)req.pid;
            } else if (req.op == OP_CLEAR && req.slot >= 0 && req.slot < MAX_SLOTS) {
                if (g_slots[req.slot].active && g_slots[req.slot].fd >= 0)
                    close(g_slots[req.slot].fd);
                g_slots[req.slot].active = 0;
                g_slots[req.slot].fd = -1;
                g_slots[req.slot].pid = 0;
                if (rfd >= 0) close(rfd);
            } else if (req.op == OP_RESTORE) {
                if (rfd >= 0) close(rfd);
                for (int i = 0; i < MAX_SLOTS; i++) {
                    if (g_slots[i].active && g_slots[i].fd >= 0) {
                        /* Only restore slots whose process is still alive */
                        if (g_slots[i].pid > 0 && kill(g_slots[i].pid, 0) == 0) {
                            struct fd_msg rep = { .op = OP_RESTORE, .slot = i, .pid = (int32_t)g_slots[i].pid };
                            send_msg_fd(cfd, &rep, g_slots[i].fd);
                        } else {
                            close(g_slots[i].fd);
                            g_slots[i].active = 0;
                            g_slots[i].fd = -1;
                        }
                    }
                }
                struct fd_msg done = { .op = OP_RESTORE, .slot = -1, .pid = 0 };
                send_msg_fd(cfd, &done, -1);
            } else {
                if (rfd >= 0) close(rfd);
            }
        }
        close(cfd);
    }

    for (int i = 0; i < MAX_SLOTS; i++) {
        if (g_slots[i].active && g_slots[i].fd >= 0) close(g_slots[i].fd);
    }
    close(lfd);
    unlink(sock_path);
    return 0;
}
