// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * chrix-virgl-relay — guest-side raw byte relay for Mesa virpipe (vtest protocol 0).
 *
 * Mesa's user-space "virpipe" Gallium driver speaks the vtest wire protocol (protocol
 * version 0) over a local AF_UNIX stream socket named by VTEST_SOCKET_NAME (Mesa's
 * built-in default is the shared /tmp/.virgl_test, which this relay deliberately never
 * touches). The relay owns one private UNIX socket and forwards its byte stream
 * unchanged to the host over virtio-vsock CID 2, port 4047. It never parses, frames or
 * reorders the vtest bytes.
 *
 * Deliberately explicit and local:
 *   - starts only with --enable (no auto-start, no ambient default);
 *   - serves exactly one client connection at a time (later connects wait in the
 *     listen backlog of one and are only accepted after the active client ends);
 *   - requires the socket directory to be a private 0700 directory owned by the
 *     calling user (pairs with VTEST_SOCKET_NAME in a per-user runtime dir);
 *   - on client disconnect, EOF from the host, any stream error, SIGTERM or SIGINT it
 *     closes both ends, unlinks the socket and exits cleanly (--once: after one client);
 *   - has no network fallback: the only peer is AF_VSOCK (2, 4047); a missing host
 *     simply closes the client. A test build (-DCHRIX_VIRGL_TEST_ENDPOINT) can point
 *     the host side at a local AF_UNIX path via CHRIX_VIRGL_ENDPOINT=unix:/path.
 *
 * Usage: chrix-virgl-relay --enable [--socket PATH] [--once] [--quiet]
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#if defined(__has_include)
#if __has_include(<linux/vm_sockets.h>)
#include <linux/vm_sockets.h>
#define CHRIX_HAVE_VM_SOCKETS 1
#endif
#endif
#ifndef CHRIX_HAVE_VM_SOCKETS
/* musl-tools ships without kernel headers; these are the stable Linux UAPI values. */
#ifndef AF_VSOCK
#define AF_VSOCK 40
#endif
struct sockaddr_vm {
    sa_family_t svm_family;
    unsigned short svm_reserved1;
    unsigned int svm_port;
    unsigned int svm_cid;
    uint8_t svm_flags;
    unsigned char svm_zero[sizeof(struct sockaddr) - sizeof(sa_family_t) - sizeof(unsigned short)
                          - sizeof(unsigned int) - sizeof(unsigned int) - sizeof(uint8_t)];
};
#endif

#define VR_CID 2u
#define VR_PORT 4047u
#define VR_BUFSZ 65536u
#define VR_CONNECT_TIMEOUT_MS 5000
#define VR_DEFAULT_SOCKET "/run/chrix-virgl/vtest.sock"

volatile sig_atomic_t vr_stop;

static void vr_on_signal(int sig)
{
    (void)sig;
    vr_stop = 1;
}

/* ------------------------------------------------------------------ host connect (vsock) */

static int vr_wait_fd(int fd, short events, int timeout_ms)
{
    for (;;) {
        struct pollfd p = { .fd = fd, .events = events, .revents = 0 };
        int n = poll(&p, 1, timeout_ms);
        if (n > 0) return (p.revents & (events | POLLERR | POLLHUP)) ? 0 : -1;
        if (n < 0 && errno == EINTR) { if (vr_stop) return -1; continue; }
        return -1;
    }
}

/* Same shape as the guest Wayland/audio relays: non-blocking connect, bounded wait,
 * SO_ERROR check. The connected socket stays non-blocking; the pump drives poll(). */
static int __attribute__((unused)) vr_connect_host(void)
{
#ifdef CHRIX_VIRGL_TEST_ENDPOINT
    /* Test build only: local AF_UNIX peer instead of AF_VSOCK (never set in a guest). */
    const char *override = getenv("CHRIX_VIRGL_ENDPOINT");
    if (override && !strncmp(override, "unix:", 5)) {
        struct sockaddr_un a;
        memset(&a, 0, sizeof a);
        a.sun_family = AF_UNIX;
        if (strlen(override + 5) >= sizeof a.sun_path) { errno = ENAMETOOLONG; return -1; }
        strcpy(a.sun_path, override + 5);
        int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (fd < 0) return -1;
        if (connect(fd, (struct sockaddr *)&a, sizeof a) != 0) {
            int err = 0;
            socklen_t len = sizeof err;
            if (errno != EINPROGRESS || vr_wait_fd(fd, POLLOUT, VR_CONNECT_TIMEOUT_MS) != 0 ||
                getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0 || err != 0) {
                int e = err != 0 ? err : errno;
                close(fd);
                errno = e;
                return -1;
            }
        }
        return fd;
    }
#endif
    int fd = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return -1;
    struct sockaddr_vm a;
    memset(&a, 0, sizeof a);
    a.svm_family = AF_VSOCK;
    a.svm_cid = VR_CID;
    a.svm_port = VR_PORT;
    if (connect(fd, (struct sockaddr *)&a, sizeof a) != 0) {
        int err = 0;
        socklen_t len = sizeof err;
        if (errno != EINPROGRESS || vr_wait_fd(fd, POLLOUT, VR_CONNECT_TIMEOUT_MS) != 0 ||
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0 || err != 0) {
            int e = err != 0 ? err : errno;
            close(fd);
            errno = e;
            return -1;
        }
    }
    return fd;
}

/* ------------------------------------------------------------------ raw byte pump */

struct vr_stats {
    unsigned long long from_client, from_host;
};

struct vr_half {
    int src, dst;
    uint8_t buf[VR_BUFSZ];
    size_t off, len;
    int eof;  /* src reached EOF */
    int shut; /* dst got shutdown(SHUT_WR) */
};

static int vr_nonblock(int fd)
{
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0) return -1;
    return fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

/* Transparent bidirectional copy. Returns 0 when both directions ended with EOF,
 * 1 when a signal asked to stop, -1 on a stream error. Each direction is half-closed
 * with shutdown(SHUT_WR) when its source reaches EOF, so the vtest peer still gets
 * its final bytes before the socket goes away. */
static int __attribute__((unused)) vr_pump(int client, int host, struct vr_stats *st)
{
    struct vr_half half[2];
    memset(half, 0, sizeof half);
    if (vr_nonblock(client) != 0 || vr_nonblock(host) != 0) return -1;
    half[0].src = client;
    half[0].dst = host;
    half[1].src = host;
    half[1].dst = client;
    if (!st) { static struct vr_stats sink; st = &sink; }
    memset(st, 0, sizeof *st);
    enum { SLOT_READ0 = 0, SLOT_WRITE0 = 1, SLOT_READ1 = 2, SLOT_WRITE1 = 3 };
    for (;;) {
        if (vr_stop) return 1;
        for (int i = 0; i < 2; i++)
            if (half[i].eof && half[i].len == 0 && !half[i].shut) {
                (void)shutdown(half[i].dst, SHUT_WR);
                half[i].shut = 1;
            }
        struct pollfd pfd[4];
        int slot_of[4];
        int nfd = 0;
        for (int i = 0; i < 2; i++) {
            if (!half[i].eof && half[i].len == 0) {
                pfd[nfd].fd = half[i].src;
                pfd[nfd].events = POLLIN;
                pfd[nfd].revents = 0;
                slot_of[nfd++] = i == 0 ? SLOT_READ0 : SLOT_READ1;
            }
            if (half[i].len > 0) {
                pfd[nfd].fd = half[i].dst;
                pfd[nfd].events = POLLOUT;
                pfd[nfd].revents = 0;
                slot_of[nfd++] = i == 0 ? SLOT_WRITE0 : SLOT_WRITE1;
            }
        }
        if (nfd == 0) return 0; /* both directions EOF'd and flushed */
        int r = poll(pfd, (nfds_t)nfd, 250);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) continue;
        for (int k = 0; k < nfd; k++) {
            short rev = pfd[k].revents;
            if (!rev) continue;
            int slot = slot_of[k];
            int i = slot == SLOT_READ0 || slot == SLOT_WRITE0 ? 0 : 1;
            if (slot == SLOT_READ0 || slot == SLOT_READ1) {
                if (rev & (POLLERR | POLLNVAL)) return -1;
                if (!(rev & (POLLIN | POLLHUP))) continue;
                ssize_t n = read(half[i].src, half[i].buf, VR_BUFSZ);
                if (n > 0) {
                    half[i].off = 0;
                    half[i].len = (size_t)n;
                } else if (n == 0) {
                    half[i].eof = 1;
                } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                    return -1;
                }
            } else {
                if (rev & (POLLERR | POLLNVAL)) return -1;
                ssize_t n = write(half[i].dst, half[i].buf + half[i].off, half[i].len);
                if (n > 0) {
                    half[i].off += (size_t)n;
                    half[i].len -= (size_t)n;
                    if (i == 0) st->from_client += (unsigned long long)n;
                    else st->from_host += (unsigned long long)n;
                } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                    return -1;
                }
            }
        }
    }
}

/* ------------------------------------------------------------------ private socket */

/* Only a 0700 directory owned by this user is accepted, so the relay never exposes
 * the vtest socket through a shared path such as /tmp/.virgl_test. */
static int vr_ensure_private_dir(const char *sockpath, char *dir, size_t dirsz)
{
    const char *slash = strrchr(sockpath, '/');
    if (!slash || slash == sockpath) { errno = EINVAL; return -1; }
    size_t n = (size_t)(slash - sockpath);
    if (n >= dirsz) { errno = ENAMETOOLONG; return -1; }
    memcpy(dir, sockpath, n);
    dir[n] = '\0';
    if (mkdir(dir, 0700) == 0) return 0;
    if (errno != EEXIST) return -1;
    struct stat st;
    if (stat(dir, &st) != 0) return -1;
    if (!S_ISDIR(st.st_mode)) { errno = ENOTDIR; return -1; }
    if (st.st_uid != geteuid()) { errno = EPERM; return -1; }
    if ((st.st_mode & 077) != 0) { errno = EACCES; return -1; }
    return 0;
}

static int vr_listen(const char *sockpath)
{
    struct sockaddr_un a;
    memset(&a, 0, sizeof a);
    if (strlen(sockpath) >= sizeof a.sun_path) { errno = ENAMETOOLONG; return -1; }
    a.sun_family = AF_UNIX;
    strcpy(a.sun_path, sockpath);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0) {
        if (errno != EADDRINUSE) { int e = errno; close(fd); errno = e; return -1; }
        /* A stale socket file is removed only when nothing is accepting on it. */
        int probe = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        int live = 0;
        if (probe >= 0) {
            if (connect(probe, (struct sockaddr *)&a, sizeof a) == 0) live = 1;
            close(probe);
        }
        if (live) { close(fd); errno = EADDRINUSE; return -1; }
        if (unlink(sockpath) != 0 || bind(fd, (struct sockaddr *)&a, sizeof a) != 0) {
            int e = errno;
            close(fd);
            errno = e;
            return -1;
        }
    }
    (void)chmod(sockpath, 0600);
    if (listen(fd, 1) != 0) { int e = errno; close(fd); unlink(sockpath); errno = e; return -1; }
    return fd;
}

/* ------------------------------------------------------------------ entry */

static int __attribute__((unused)) vr_relay_main(int argc, char **argv)
{
    const char *sockpath = VR_DEFAULT_SOCKET;
    int enable = 0, once = 0, quiet = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--enable")) enable = 1;
        else if (!strcmp(argv[i], "--once")) once = 1;
        else if (!strcmp(argv[i], "--quiet")) quiet = 1;
        else if (!strcmp(argv[i], "--socket") && i + 1 < argc) sockpath = argv[++i];
        else {
            fprintf(stderr, "usage: chrix-virgl-relay --enable [--socket PATH] [--once] [--quiet]\n");
            return 2;
        }
    }
    if (!enable) {
        fprintf(stderr, "chrix-virgl-relay: explicit --enable is required; nothing starts by default\n");
        return 2;
    }
    umask(077);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = vr_on_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);
    vr_stop = 0;

    char dir[256];
    if (vr_ensure_private_dir(sockpath, dir, sizeof dir) != 0) {
        fprintf(stderr, "chrix-virgl-relay: socket directory for %s must be a private 0700 directory owned by this user: %s\n",
                sockpath, strerror(errno));
        return 3;
    }
    int lfd = vr_listen(sockpath);
    if (lfd < 0) {
        fprintf(stderr, "chrix-virgl-relay: cannot listen on %s: %s\n", sockpath, strerror(errno));
        return 4;
    }
    if (!quiet)
        fprintf(stderr, "chrix-virgl-relay: listening on %s -> vsock %u:%u (single client, raw bytes)\n",
                sockpath, VR_CID, VR_PORT);

    int rc = 0;
    while (!vr_stop) {
        int client = accept(lfd, NULL, NULL);
        if (client < 0) {
            if (errno == EINTR) continue;
            fprintf(stderr, "chrix-virgl-relay: accept: %s\n", strerror(errno));
            rc = 1;
            break;
        }
        if (vr_stop) { close(client); break; }
        (void)fcntl(client, F_SETFD, FD_CLOEXEC);
        int host = vr_connect_host();
        if (host < 0) {
            /* No network fallback: without the vsock peer the client is simply closed. */
            if (!quiet)
                fprintf(stderr, "chrix-virgl-relay: vsock %u:%u unavailable (%s); client closed\n",
                        VR_CID, VR_PORT, strerror(errno));
            close(client);
            continue;
        }
        struct vr_stats st;
        int r = vr_pump(client, host, &st);
        close(host);
        close(client);
        if (!quiet)
            fprintf(stderr, "chrix-virgl-relay: session closed (%s): client->host %llu bytes, host->client %llu bytes\n",
                    r == 0 ? "eof" : r == 1 ? "signal" : "error", st.from_client, st.from_host);
        if (once) break;
    }
    close(lfd);
    unlink(sockpath);
    return rc;
}

#ifndef CHRIX_VIRGL_UNIT
int main(int argc, char **argv)
{
    return vr_relay_main(argc, argv);
}
#endif
