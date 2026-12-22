/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Guest-side probe for tests/live/host_roundtrip (no Python dependency in the guest).
 *
 * Built by build_probe.py with Zig 0.16.0 for aarch64-linux-musl and x86_64-linux-musl
 * and handed to the guest images by the caller. It is a Linux ELF binary: it cannot run
 * on the Windows test host, and the build script never executes it or opens any listener
 * on the host. The only listener this probe can create is the guest TCP port given to
 * `listen`, bound to 0.0.0.0 inside the guest.
 *
 *   probe listen <port>    bind 0.0.0.0:<port> (1024..65535), listen(16), fork into a new
 *                          session, close fds 0..2; the parent prints "started" and exits 0.
 *                          The background process answers every TCP connection with
 *                          "PONG:" + the bytes it received (test protocol: the host sends
 *                          "PING" and expects "PONG:PING"), one connection after another.
 *   probe stale <path>     open(path, O_CREAT|O_EXCL|O_WRONLY, 0600) for an absolute path
 *                          under /mnt/: exit 0 only when errno == ESTALE; exit 1 if the
 *                          file was unexpectedly created; exit 2 for any other errno.
 *   probe witness          fork+setsid a child that lives 1800 s; confirm through
 *                          /proc/<pid>/stat that the real process is alive in its own
 *                          session; write its pid to /dev/shm/hostrt-bg.pid and
 *                          "hostrt-marker" to /dev/shm/hostrt-marker (the same files as the
 *                          existing shell/Python witness); print "witness <pid>" and exit 0.
 *                          The parent exits and the child keeps running for 1800 s.
 *
 * Argument limits: exactly the arities above; unknown subcommands print usage and exit 2;
 * the port is a canonical decimal in 1024..65535; the stale path must be absolute, at most
 * 512 bytes, under /mnt/, with no trailing slash and no "." or ".." components.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

#define PID_FILE "/dev/shm/hostrt-bg.pid"
#define MARKER_FILE "/dev/shm/hostrt-marker"
#define MARKER_TEXT "hostrt-marker"
#define WITNESS_SECONDS 1800
#define LISTEN_MIN_PORT 1024
#define LISTEN_MAX_PORT 65535
#define STALE_PATH_LIMIT 512
#define SYNC_TIMEOUT_MS 5000

static int usage(void) {
    fputs("usage: probe listen <1024..65535> | probe stale </mnt/... path> | probe witness\n", stderr);
    return 2;
}

static int fail(const char *what) {
    fprintf(stderr, "probe: %s: %s\n", what, strerror(errno));
    return 1;
}

static int parse_port(const char *text, int *out) {
    if (text == NULL || *text == '\0' || strlen(text) > 5) return -1;
    int value = 0;
    for (const char *p = text; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') return -1;
        value = value * 10 + (*p - '0');
    }
    if (value < LISTEN_MIN_PORT || value > LISTEN_MAX_PORT) return -1;
    *out = value;
    return 0;
}

static int valid_mnt_path(const char *path) {
    size_t length = strlen(path);
    if (length < 6 || length > STALE_PATH_LIMIT) return 0;
    if (path[0] != '/' || strncmp(path, "/mnt/", 5) != 0) return 0;
    if (path[length - 1] == '/') return 0;
    const char *p = path + 1;
    while (*p != '\0') {
        const char *slash = strchr(p, '/');
        size_t part = slash != NULL ? (size_t)(slash - p) : strlen(p);
        if (part == 0) return 0;
        if (part == 1 && p[0] == '.') return 0;
        if (part == 2 && p[0] == '.' && p[1] == '.') return 0;
        if (slash == NULL) break;
        p = slash + 1;
    }
    return 1;
}

static int write_all(int fd, const void *data, size_t length) {
    const unsigned char *bytes = data;
    size_t done = 0;
    while (done < length) {
        ssize_t wrote = write(fd, bytes + done, length - done);
        if (wrote < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (wrote == 0) return -1;
        done += (size_t)wrote;
    }
    return 0;
}

static int write_file(const char *path, const void *data, size_t length) {
    int fd = open(path, O_CREAT | O_TRUNC | O_WRONLY | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    int ok = write_all(fd, data, length);
    int saved = errno;
    if (close(fd) != 0 && ok == 0) {
        errno = saved;
        return -1;
    }
    if (ok != 0) errno = saved;
    return ok;
}

/* ---- listen ------------------------------------------------------------------------- */

static void serve_connections(int listener) {
    for (;;) {
        int conn = accept(listener, NULL, NULL);
        if (conn < 0) {
            if (errno == EINTR || errno == ECONNABORTED) continue;
            _exit(1);
        }
        struct timeval limit;
        limit.tv_sec = 5;
        limit.tv_usec = 0;
        (void)setsockopt(conn, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit);
        (void)setsockopt(conn, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof limit);
        unsigned char request[16];
        ssize_t received = recv(conn, request, sizeof request, 0);
        if (received > 0) {
            unsigned char reply[5 + sizeof request];
            memcpy(reply, "PONG:", 5);
            memcpy(reply + 5, request, (size_t)received);
            size_t total = (size_t)received + 5, done = 0;
            while (done < total) {
                ssize_t wrote = send(conn, reply + done, total - done, MSG_NOSIGNAL);
                if (wrote <= 0) {
                    if (wrote < 0 && errno == EINTR) continue;
                    break;
                }
                done += (size_t)wrote;
            }
        }
        close(conn);
    }
}

static int wait_readable(int fd, int timeout_ms);
static int process_is_live_session_leader(pid_t pid);

/* Wait for the child to leave the command's process group before announcing
 * readiness. A child not yet scheduled after fork is still subject to group
 * cleanup when the foreground command exits. */
static pid_t detached_child(void) {
    int sync_pipe[2];
    if (pipe(sync_pipe) != 0) return -1;
    pid_t child = fork();
    if (child < 0) {
        int saved = errno;
        close(sync_pipe[0]);
        close(sync_pipe[1]);
        errno = saved;
        return -1;
    }
    if (child == 0) {
        close(sync_pipe[0]);
        if (setsid() < 0) _exit(1);
        close(STDIN_FILENO);
        close(STDOUT_FILENO);
        close(STDERR_FILENO);
        if (write_all(sync_pipe[1], "R", 1) != 0) _exit(1);
        close(sync_pipe[1]);
        return 0;
    }
    close(sync_pipe[1]);
    char token = 0;
    int ready = wait_readable(sync_pipe[0], SYNC_TIMEOUT_MS);
    if (ready == 1 && read(sync_pipe[0], &token, 1) != 1) ready = -1;
    close(sync_pipe[0]);
    if (ready != 1 || token != 'R' || process_is_live_session_leader(child) != 0) {
        kill(child, SIGKILL);
        errno = ready == 0 ? ETIMEDOUT : EIO;
        return -1;
    }
    return child;
}

static int cmd_listen(const char *port_text) {
    int port = 0;
    if (parse_port(port_text, &port) != 0) return usage();
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0) return fail("socket");
    int one = 1;
    (void)setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in address;
    memset(&address, 0, sizeof address);
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_ANY); /* 0.0.0.0 */
    address.sin_port = htons((unsigned short)port);
    if (bind(listener, (struct sockaddr *)&address, sizeof address) != 0) {
        close(listener);
        return fail("bind");
    }
    if (listen(listener, 16) != 0) {
        close(listener);
        return fail("listen");
    }
    pid_t child = detached_child();
    if (child < 0) {
        close(listener);
        return fail("listener readiness");
    }
    if (child > 0) {
        close(listener);
        printf("started\n");
        fflush(stdout);
        _exit(0);
    }
    serve_connections(listener);
    _exit(0);
}

/* ---- stale -------------------------------------------------------------------------- */

static int cmd_stale(const char *path) {
    if (path == NULL || !valid_mnt_path(path)) return usage();
    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0600);
    if (fd >= 0) {
        close(fd);
        fprintf(stderr, "probe: stale: unexpected create succeeded: %s\n", path);
        return 1;
    }
    if (errno == ESTALE) return 0;
    fprintf(stderr, "probe: stale: %s: errno=%d (%s)\n", path, errno, strerror(errno));
    return 2;
}

/* ---- witness ------------------------------------------------------------------------ */

/* 0 when /proc/<pid> shows a live (non-zombie) process whose session id is its own pid. */
static int process_is_live_session_leader(pid_t pid) {
    char path[64];
    if (snprintf(path, sizeof path, "/proc/%ld/stat", (long)pid) >= (int)sizeof path) return -1;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    char buffer[512];
    ssize_t got = read(fd, buffer, sizeof buffer - 1);
    close(fd);
    if (got <= 0) return -1;
    buffer[got] = '\0';
    char *close_paren = strrchr(buffer, ')');
    if (close_paren == NULL || close_paren[1] != ' ') return -1;
    char state = 0;
    long long ppid = 0, pgrp = 0, session = 0;
    if (sscanf(close_paren + 2, "%c %lld %lld %lld", &state, &ppid, &pgrp, &session) != 4) return -1;
    if (state == 'Z' || state == 'X' || state == 'x') return -1;
    if (session != (long long)pid) return -1;
    return 0;
}

static int wait_readable(int fd, int timeout_ms) {
    struct pollfd item;
    item.fd = fd;
    item.events = POLLIN;
    item.revents = 0;
    for (;;) {
        int ready = poll(&item, 1, timeout_ms);
        if (ready < 0 && errno == EINTR) continue;
        if (ready < 0) return -1;
        if (ready == 0) return 0;
        return (item.revents & (POLLIN | POLLHUP)) != 0 ? 1 : -1;
    }
}

static int cmd_witness(void) {
    pid_t child = detached_child();
    if (child < 0) return fail("witness readiness");
    if (child == 0) {
        alarm(WITNESS_SECONDS);
        for (;;) pause();
    }
    char pid_text[32];
    int length = snprintf(pid_text, sizeof pid_text, "%ld", (long)child);
    if (length <= 0 || length >= (int)sizeof pid_text) {
        kill(child, SIGKILL);
        return 1;
    }
    if (write_file(PID_FILE, pid_text, (size_t)length) != 0) {
        int saved = errno;
        kill(child, SIGKILL);
        errno = saved;
        return fail("write " PID_FILE);
    }
    if (write_file(MARKER_FILE, MARKER_TEXT, sizeof MARKER_TEXT - 1) != 0) {
        int saved = errno;
        kill(child, SIGKILL);
        errno = saved;
        return fail("write " MARKER_FILE);
    }
    printf("witness %s\n", pid_text);
    fflush(stdout);
    return 0;
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    if (argc < 2) return usage();
    if (strcmp(argv[1], "listen") == 0) {
        if (argc != 3) return usage();
        return cmd_listen(argv[2]);
    }
    if (strcmp(argv[1], "stale") == 0) {
        if (argc != 3) return usage();
        return cmd_stale(argv[2]);
    }
    if (strcmp(argv[1], "witness") == 0) {
        if (argc != 2) return usage();
        return cmd_witness();
    }
    return usage();
}
