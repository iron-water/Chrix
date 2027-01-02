// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Chrix guest task init.
 *
 * Minimal C17 PID 1 for an upstream Linux initramfs: executes the packed
 * /task/argv command, relays its output to the serial console (and an
 * optional vsock mirror), enforces the timeout, cleans the task process
 * tree, flushes the filesystem and powers off.
 *
 * The same binary also runs as an ordinary process on a non-PID 1 Linux host
 * for tests: `task-init --stdio --task DIR`.  In stdio mode it never mounts,
 * never reboots and only ever signals processes derived from the task child.
 *
 * Wire protocol (line based, serial console; see guest/task/README.md):
 *   \nCHRIX_READY\n            task validated, command about to run
 *   \nCHRIX_TIMEOUT=<sec>\n    timeout expired, process tree killed (exit 124)
 *   \nCHRIX_ERROR=<reason>\n   task/config/exec failure
 *   \nCHRIX_WARN=<reason>\n    non-fatal note
 *   \nCHRIX_EXIT=<code>\n      last line: actual command exit code
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#if defined(__has_include)
#  if __has_include(<linux/reboot.h>)
#    include <linux/reboot.h>
#  endif
#  if __has_include(<linux/vm_sockets.h>)
#    include <linux/vm_sockets.h>
#  endif
#endif

#ifndef LINUX_REBOOT_MAGIC1
#define LINUX_REBOOT_MAGIC1 0xfee1dead
#define LINUX_REBOOT_MAGIC2 672274793
#define LINUX_REBOOT_CMD_RESTART 0x01234567
#define LINUX_REBOOT_CMD_HALT 0xcdef0123
#define LINUX_REBOOT_CMD_POWER_OFF 0x4321fedc
#endif

#define TASK_DIR_DEFAULT "/task"
#define ARGV_FILE_MAX (1u << 20)
#define ARGV_MAX_COUNT 4096
#define DEFAULT_TIMEOUT_SECONDS 60u
#define TIMEOUT_MAX_SECONDS 2592000u /* 30 days */
#define VSOCK_WAIT_MAX_MS 600000
#define RELAY_BUFFER (64u * 1024u)

#define EXIT_TIMEOUT 124
#define EXIT_INVALID 125
#define EXIT_EXEC_FAIL 126
#define EXIT_NOT_FOUND 127

static int g_serial = STDOUT_FILENO;
static int g_vsock = -1;
static bool g_pid1;

struct options {
    bool force_stdio;
    const char *task_dir;
    bool have_timeout;
    uint64_t timeout;
    const char *cwd;
    bool sync;
    bool have_vsock;
    uint32_t vsock_port;
    uint32_t vsock_cid;
    int vsock_wait_ms;
    bool help;
};

static int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void sleep_ms(int ms)
{
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) < 0 && errno == EINTR)
        ;
}

static const char *errno_name(int e)
{
    switch (e) {
    case ENOENT: return "ENOENT";
    case ENOTDIR: return "ENOTDIR";
    case EACCES: return "EACCES";
    case ENOEXEC: return "ENOEXEC";
    case E2BIG: return "E2BIG";
    case EPERM: return "EPERM";
    case ETXTBSY: return "ETXTBSY";
    case ELOOP: return "ELOOP";
    case ENAMETOOLONG: return "ENAMETOOLONG";
    case EMFILE: return "EMFILE";
    case ENFILE: return "ENFILE";
    case ENOMEM: return "ENOMEM";
    case EAGAIN: return "EAGAIN";
    case ECONNREFUSED: return "ECONNREFUSED";
    case ENOTCONN: return "ENOTCONN";
    case EADDRNOTAVAIL: return "EADDRNOTAVAIL";
    case EAFNOSUPPORT: return "EAFNOSUPPORT";
    case EPROTONOSUPPORT: return "EPROTONOSUPPORT";
    case EPIPE: return "EPIPE";
    case ECONNRESET: return "ECONNRESET";
    case EIO: return "EIO";
    case EINVAL: return "EINVAL";
    case EBUSY: return "EBUSY";
    default: return "ERRNO";
    }
}

static int write_full(int fd, const char *p, size_t n)
{
    while (n > 0) {
        ssize_t k = write(fd, p, n);
        if (k < 0) {
            if (errno == EINTR)
                continue;
            return -errno;
        }
        if (k == 0)
            return -EIO;
        p += (size_t)k;
        n -= (size_t)k;
    }
    return 0;
}

/* Every protocol byte goes to the serial console; the optional vsock mirror
 * receives the same stream.  A broken mirror is dropped, never fatal. */
static void sinks_write(const void *data, size_t n)
{
    const char *p = data;
    if (g_serial >= 0)
        (void)write_full(g_serial, p, n);
    if (g_vsock >= 0) {
        if (write_full(g_vsock, p, n) != 0) {
            close(g_vsock);
            g_vsock = -1;
        }
    }
}

/* Emit a complete marker line.  The leading newline guarantees the marker
 * starts at the beginning of a console line even after unterminated output. */
static void emit_line(const char *fmt, ...)
{
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (n < 0)
        return;
    if ((size_t)n >= sizeof buf)
        n = (int)sizeof buf - 1;
    sinks_write("\n", 1);
    sinks_write(buf, (size_t)n);
    sinks_write("\n", 1);
}

static void vsock_emit_line(const char *fmt, ...)
{
    char buf[512];
    va_list ap;
    if (g_vsock < 0)
        return;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (n < 0)
        return;
    if ((size_t)n >= sizeof buf)
        n = (int)sizeof buf - 1;
    if (write_full(g_vsock, "\n", 1) != 0 || write_full(g_vsock, buf, (size_t)n) != 0 ||
        write_full(g_vsock, "\n", 1) != 0) {
        close(g_vsock);
        g_vsock = -1;
    }
}

static int join_path(char *out, size_t cap, const char *dir, const char *name)
{
    size_t a = strlen(dir);
    size_t b = strlen(name);
    while (a > 1 && dir[a - 1] == '/')
        a--;
    if (a + 1 + b + 1 > cap)
        return -ENAMETOOLONG;
    memcpy(out, dir, a);
    out[a] = '/';
    memcpy(out + a + 1, name, b + 1);
    return 0;
}

/* Read up to `cap` bytes; a larger file is an error (-EFBIG). */
static int read_small_file(const char *path, char *buf, size_t cap, size_t *len)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -errno;
    size_t n = 0;
    for (;;) {
        if (n >= cap) {
            close(fd);
            return -EFBIG;
        }
        ssize_t k = read(fd, buf + n, cap - n);
        if (k < 0) {
            if (errno == EINTR)
                continue;
            int e = errno;
            close(fd);
            return -e;
        }
        if (k == 0)
            break;
        n += (size_t)k;
    }
    close(fd);
    *len = n;
    return 0;
}

static int parse_u64(const char *s, uint64_t max, uint64_t *out)
{
    while (*s && isspace((unsigned char)*s))
        s++;
    if (!*s)
        return -1;
    uint64_t v = 0;
    int digits = 0;
    while (*s >= '0' && *s <= '9') {
        unsigned d = (unsigned)(*s - '0');
        if (v > (max - d) / 10)
            return -1;
        v = v * 10 + d;
        digits++;
        s++;
    }
    while (*s && isspace((unsigned char)*s))
        s++;
    if (digits == 0 || *s)
        return -1;
    *out = v;
    return 0;
}

/* Return 1 and copy the value of `key=` from a space separated cmdline. */
static int cmdline_value(const char *cmdline, const char *key, char *out, size_t cap)
{
    size_t klen = strlen(key);
    const char *p = cmdline;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
            p++;
        if (!*p)
            break;
        const char *start = p;
        while (*p && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r')
            p++;
        size_t len = (size_t)(p - start);
        if (len > klen && memcmp(start, key, klen) == 0 && start[klen] == '=') {
            size_t vlen = len - klen - 1;
            if (vlen == 0 || vlen >= cap)
                return -1;
            memcpy(out, start + klen + 1, vlen);
            out[vlen] = '\0';
            return 1;
        }
    }
    return 0;
}

static int parse_options(int argc, char **argv, struct options *o)
{
    memset(o, 0, sizeof *o);
    o->task_dir = TASK_DIR_DEFAULT;
    o->cwd = "/";
    o->vsock_cid = 2; /* VMADDR_CID_HOST */
    o->vsock_wait_ms = 2000;
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "--stdio")) {
            o->force_stdio = true;
        } else if (!strcmp(a, "--sync")) {
            o->sync = true;
        } else if (!strcmp(a, "--help") || !strcmp(a, "-h")) {
            o->help = true;
            return 0;
        } else if (!strcmp(a, "--task") || !strcmp(a, "--cwd") || !strcmp(a, "--timeout") ||
                   !strcmp(a, "--vsock-port") || !strcmp(a, "--vsock-cid") ||
                   !strcmp(a, "--vsock-wait-ms")) {
            if (i + 1 >= argc)
                return -1;
            const char *v = argv[++i];
            uint64_t num = 0;
            if (!strcmp(a, "--task")) {
                o->task_dir = v;
            } else if (!strcmp(a, "--cwd")) {
                o->cwd = v;
            } else if (!strcmp(a, "--timeout")) {
                if (parse_u64(v, TIMEOUT_MAX_SECONDS, &num) != 0)
                    return -1;
                o->have_timeout = true;
                o->timeout = num;
            } else if (!strcmp(a, "--vsock-port")) {
                if (parse_u64(v, UINT32_MAX, &num) != 0 || num == 0)
                    return -1;
                o->have_vsock = true;
                o->vsock_port = (uint32_t)num;
            } else if (!strcmp(a, "--vsock-cid")) {
                if (parse_u64(v, UINT32_MAX, &num) != 0)
                    return -1;
                o->vsock_cid = (uint32_t)num;
            } else {
                if (parse_u64(v, VSOCK_WAIT_MAX_MS, &num) != 0)
                    return -1;
                o->vsock_wait_ms = (int)num;
            }
        } else {
            return -1;
        }
    }
    return 0;
}

static void print_usage(void)
{
    static const char usage[] =
        "usage: task-init [--stdio] [--task DIR] [--timeout SEC] [--cwd DIR] [--sync]\n"
        "                 [--vsock-port PORT] [--vsock-cid CID] [--vsock-wait-ms MS]\n"
        "PID 1 mode (default when pid == 1): runs /task/argv, syncfs, poweroff.\n"
        "stdio mode (--stdio or pid != 1): runs the task against --task DIR, prints\n"
        "the serial protocol on stdout, never mounts or reboots, exits with the code.\n";
    (void)write_full(STDOUT_FILENO, usage, sizeof usage - 1);
}

#if defined(AF_VSOCK) && defined(VMADDR_CID_HOST)
static int vsock_connect(uint32_t cid, uint32_t port, int wait_ms)
{
    int s = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0)
        return -errno;
    struct sockaddr_vm sa;
    memset(&sa, 0, sizeof sa);
    sa.svm_family = AF_VSOCK;
    sa.svm_cid = cid;
    sa.svm_port = port;
    int64_t deadline = now_ms() + (wait_ms > 0 ? wait_ms : 0);
    int err = 0;
    for (;;) {
        if (connect(s, (struct sockaddr *)&sa, sizeof sa) == 0)
            break;
        err = errno;
        bool retry = (err == EINTR || err == ECONNREFUSED || err == ENOTCONN ||
                      err == EAGAIN || err == EINPROGRESS);
        if (!retry || now_ms() >= deadline) {
            close(s);
            return -err;
        }
        sleep_ms(50);
    }
    struct timeval tv;
    tv.tv_sec = 5;
    tv.tv_usec = 0;
    (void)setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    return s;
}
#else
static int vsock_connect(uint32_t cid, uint32_t port, int wait_ms)
{
    (void)cid;
    (void)port;
    (void)wait_ms;
    return -EAFNOSUPPORT;
}
#endif

/* ------------------------------------------------------------------ */
/* Process tree cleanup                                                */

static int read_proc_stat(pid_t pid, char *state, long *ppid, long *pgrp, long *session)
{
    char path[64];
    int n = snprintf(path, sizeof path, "/proc/%ld/stat", (long)pid);
    if (n <= 0 || (size_t)n >= sizeof path)
        return -1;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    char buf[512];
    ssize_t k = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (k <= 0)
        return -1;
    buf[k] = '\0';
    /* comm is parenthesised and may contain spaces or parentheses */
    char *rp = strrchr(buf, ')');
    if (!rp || rp[1] != ' ')
        return -1;
    char st;
    long pp, pg, se;
    if (sscanf(rp + 2, "%c %ld %ld %ld", &st, &pp, &pg, &se) != 4)
        return -1;
    *state = st;
    *ppid = pp;
    *pgrp = pg;
    *session = se;
    return 0;
}

/* Signal every process that belongs to the task: same session or process
 * group as the child, or reparented to us (PID 1 / child subreaper). */
static bool kill_tree_scan(pid_t self, pid_t root)
{
    DIR *d = opendir("/proc");
    if (!d)
        return false;
    bool found = false;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] < '1' || e->d_name[0] > '9')
            continue;
        char *endp = NULL;
        long v = strtol(e->d_name, &endp, 10);
        if (!endp || *endp || v <= 0 || v > INT_MAX)
            continue;
        pid_t pid = (pid_t)v;
        if (pid == self)
            continue;
        char st;
        long pp, pg, se;
        if (read_proc_stat(pid, &st, &pp, &pg, &se) != 0)
            continue;
        if (se != (long)root && pg != (long)root && pp != (long)self)
            continue;
        if (st == 'Z')
            continue; /* dead, only waiting to be reaped */
        (void)kill(pid, SIGKILL);
        found = true;
    }
    closedir(d);
    return found;
}

static void kill_tree(pid_t root, pid_t main_pid, int *main_status, bool *main_reaped)
{
    pid_t self = getpid();
    for (int round = 0; round < 300; round++) {
        (void)kill(-root, SIGKILL);
        (void)kill(root, SIGKILL);
        bool alive = kill_tree_scan(self, root);
        for (;;) {
            int st = 0;
            pid_t p = waitpid(-1, &st, WNOHANG);
            if (p > 0) {
                if (p == main_pid && !*main_reaped) {
                    *main_status = st;
                    *main_reaped = true;
                }
                continue;
            }
            break;
        }
        if (!alive) {
            int st = 0;
            pid_t p = waitpid(-1, &st, WNOHANG);
            if (p < 0 && errno == ECHILD)
                break;
            if (p > 0) {
                if (p == main_pid && !*main_reaped) {
                    *main_status = st;
                    *main_reaped = true;
                }
                continue;
            }
        }
        sleep_ms(10);
    }
}

/* ------------------------------------------------------------------ */
/* Shutdown                                                            */

static int do_syncfs(void)
{
    int fd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0)
        return -errno;
    errno = 0;
    int r = syncfs(fd);
    int e = errno;
    close(fd);
    if (r != 0)
        return -(e ? e : EIO);
    return 0;
}

static void power_off(void)
{
    if (g_vsock >= 0) {
        close(g_vsock);
        g_vsock = -1;
    }
    if (g_serial >= 0)
        (void)tcdrain(g_serial);
    sleep_ms(20);
    long rc;
    rc = syscall(SYS_reboot, LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2,
                 LINUX_REBOOT_CMD_POWER_OFF, NULL);
    (void)rc;
    rc = syscall(SYS_reboot, LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2,
                 LINUX_REBOOT_CMD_RESTART, NULL);
    (void)rc;
    rc = syscall(SYS_reboot, LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2,
                 LINUX_REBOOT_CMD_HALT, NULL);
    (void)rc;
    for (;;)
        pause();
}

static int finish(int code, bool do_sync)
{
    if (do_sync) {
        int r = do_syncfs();
        if (r < 0)
            emit_line("CHRIX_WARN=syncfs:%s", errno_name(-r));
    }
    emit_line("CHRIX_EXIT=%d", code);
    if (g_pid1)
        power_off();
    return code;
}

static int fail_task(const char *reason)
{
    emit_line("CHRIX_ERROR=%s", reason);
    return finish(EXIT_INVALID, false);
}

/* ------------------------------------------------------------------ */
/* Task file parsing                                                   */

static int parse_task_argv(char *buf, size_t len, char ***out_argv, int *out_argc)
{
    if (len == 0 || buf[len - 1] != '\0' || buf[0] == '\0')
        return -EINVAL;
    char **argv = calloc(ARGV_MAX_COUNT + 1, sizeof *argv);
    if (!argv)
        return -ENOMEM;
    int argc = 0;
    size_t i = 0;
    while (i < len) {
        if (argc >= ARGV_MAX_COUNT) {
            free(argv);
            return -E2BIG;
        }
        argv[argc++] = buf + i;
        i += strlen(buf + i) + 1;
    }
    if (argv[0][0] != '/') {
        free(argv);
        return -EINVAL;
    }
    argv[argc] = NULL;
    *out_argv = argv;
    *out_argc = argc;
    return 0;
}

struct task_spec {
    char **argv;
    uint64_t timeout;
    bool have_vsock;
    bool task_stream;
    uint32_t vsock_port;
    uint32_t vsock_cid;
};

static int load_task(const struct options *o, bool pid1, struct task_spec *spec)
{
    memset(spec, 0, sizeof *spec);
    spec->timeout = DEFAULT_TIMEOUT_SECONDS;
    spec->vsock_cid = 2;
    bool timeout_set = false;

    /* 1. Kernel command line (PID 1 only). */
    if (pid1) {
        char cl[4096];
        size_t clen = 0;
        if (read_small_file("/proc/cmdline", cl, sizeof cl - 1, &clen) == 0) {
            cl[clen] = '\0';
            char val[64];
            int r = cmdline_value(cl, "chrix.timeout", val, sizeof val);
            if (r < 0)
                return -EINVAL;
            if (r > 0) {
                uint64_t t;
                if (parse_u64(val, TIMEOUT_MAX_SECONDS, &t) != 0)
                    return -EINVAL;
                spec->timeout = t;
                timeout_set = true;
            }
            if (cmdline_value(cl, "chrix.result", val, sizeof val) == 1 && strcmp(val, "vsock") == 0) {
                spec->task_stream = true;
                spec->have_vsock = true;
                spec->vsock_port = 5556;
            }
            r = cmdline_value(cl, "chrix.vsock", val, sizeof val);
            if (r < 0)
                return -EINVAL;
            if (r > 0) {
                uint64_t p;
                if (parse_u64(val, UINT32_MAX, &p) != 0 || p == 0)
                    return -EINVAL;
                spec->have_vsock = true;
                spec->vsock_port = (uint32_t)p;
                spec->vsock_cid = 2;
            }
        }
    }

    /* 2. Explicit CLI options (tests / direct invocation). */
    if (o->have_timeout) {
        spec->timeout = o->timeout;
        timeout_set = true;
    }
    if (o->have_vsock) {
        spec->have_vsock = true;
        spec->vsock_port = o->vsock_port;
        spec->vsock_cid = o->vsock_cid;
    }

    char path[PATH_MAX];
    /* 3. Packed task files. */
    if (!timeout_set) {
        if (join_path(path, sizeof path, o->task_dir, "timeout") != 0)
            return -ENAMETOOLONG;
        char tbuf[64];
        size_t tlen = 0;
        int r = read_small_file(path, tbuf, sizeof tbuf - 1, &tlen);
        if (r == 0) {
            tbuf[tlen] = '\0';
            uint64_t t;
            if (parse_u64(tbuf, TIMEOUT_MAX_SECONDS, &t) != 0)
                return -EINVAL;
            spec->timeout = t;
        } else if (r != -ENOENT && r != -ENOTDIR) {
            return r;
        }
    }
    if (!spec->have_vsock) {
        if (join_path(path, sizeof path, o->task_dir, "vsock_port") != 0)
            return -ENAMETOOLONG;
        char vbuf[64];
        size_t vlen = 0;
        int r = read_small_file(path, vbuf, sizeof vbuf - 1, &vlen);
        if (r == 0) {
            vbuf[vlen] = '\0';
            uint64_t p;
            if (parse_u64(vbuf, UINT32_MAX, &p) != 0 || p == 0)
                return -EINVAL;
            spec->have_vsock = true;
            spec->vsock_port = (uint32_t)p;
            spec->vsock_cid = 2;
        } else if (r != -ENOENT && r != -ENOTDIR) {
            return r;
        }
    }

    /* 4. The command itself: NUL separated, absolute program, trailing NUL. */
    if (join_path(path, sizeof path, o->task_dir, "argv") != 0)
        return -ENAMETOOLONG;
    char *buf = malloc(ARGV_FILE_MAX);
    if (!buf)
        return -ENOMEM;
    size_t len = 0;
    int r = read_small_file(path, buf, ARGV_FILE_MAX, &len);
    if (r != 0) {
        free(buf);
        return r;
    }
    int arg_count = 0;
    r = parse_task_argv(buf, len, &spec->argv, &arg_count);
    if (r != 0) {
        free(buf);
        return r;
    }
    return 0;
}

int main(int argc, char **argv)
{
    struct options o;
    bool native_pid1 = (getpid() == 1);
    if (native_pid1) {
        /* The kernel may pass arbitrary cmdline arguments after "--" to
         * init.  Only honour our own options when --stdio is explicitly
         * requested; otherwise keep the PID 1 defaults. */
        bool wants_stdio = false;
        for (int i = 1; i < argc; i++) {
            if (!strcmp(argv[i], "--stdio"))
                wants_stdio = true;
        }
        if (!wants_stdio) {
            memset(&o, 0, sizeof o);
            o.task_dir = TASK_DIR_DEFAULT;
            o.cwd = "/";
            o.vsock_cid = 2;
            o.vsock_wait_ms = 2000;
        } else if (parse_options(argc, argv, &o) != 0) {
            emit_line("CHRIX_ERROR=usage");
            emit_line("CHRIX_EXIT=%d", EXIT_INVALID);
            return EXIT_INVALID;
        }
    } else if (parse_options(argc, argv, &o) != 0) {
        emit_line("CHRIX_ERROR=usage");
        emit_line("CHRIX_EXIT=%d", EXIT_INVALID);
        return EXIT_INVALID;
    }
    if (o.help) {
        print_usage();
        return 0;
    }

    g_pid1 = (getpid() == 1) && !o.force_stdio;
    (void)signal(SIGPIPE, SIG_IGN);

    if (g_pid1) {
        /* The kernel normally opens /dev/console on 0/1/2 for init. */
        if (fcntl(STDOUT_FILENO, F_GETFL) < 0) {
            int fd = open("/dev/console", O_RDWR | O_CLOEXEC);
            if (fd >= 0) {
                (void)dup2(fd, STDIN_FILENO);
                (void)dup2(fd, STDOUT_FILENO);
                (void)dup2(fd, STDERR_FILENO);
                if (fd > STDERR_FILENO)
                    close(fd);
            }
        }
        g_serial = STDOUT_FILENO;
        (void)mkdir("/proc", 0555);
        (void)mkdir("/sys", 0555);
        (void)mkdir("/dev", 0755);
        (void)mkdir("/tmp", 01777);
        if (mount("proc", "/proc", "proc", 0, NULL) != 0 && errno != EBUSY) {
            /* keep going without /proc: only the cmdline and /proc scan degrade */
        }
        (void)mount("sysfs", "/sys", "sysfs", 0, NULL);
        /* Optional signed driver from the same Ubuntu build as bzImage. Only the
         * fixed base archive supplies it. Per-command files are under /work. */
        int module = open("/task/vmgenid.ko", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (module >= 0) {
            int rc = (int)syscall(SYS_finit_module, module, "", 0);
            int err = errno;
            close(module);
            if (rc != 0 && err != EEXIST) return fail_task("vmgenid-module");
        }
    } else {
        /* Never mount anything on a real host.  As a child subreaper we
         * inherit orphaned task descendants so the cleanup scan can find
         * them without ever touching unrelated processes. */
        (void)prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
    }

    struct task_spec spec;
    int lr = load_task(&o, g_pid1, &spec);
    if (lr != 0) {
        if (lr == -ENOENT || lr == -ENOTDIR)
            return fail_task("missing-argv");
        if (lr == -EFBIG)
            return fail_task("argv-too-large");
        if (lr == -E2BIG)
            return fail_task("too-many-args");
        if (lr == -ENAMETOOLONG)
            return fail_task("path-too-long");
        if (lr == -ENOMEM)
            return fail_task("no-memory");
        if (lr == -EINVAL)
            return fail_task("bad-task");
        return fail_task("bad-task");
    }
    if (chdir(o.cwd) != 0)
        return fail_task("bad-cwd");

    emit_line("CHRIX_READY");

    if (spec.task_stream) {
        const char *drivers[] = { "/task/vsock.ko", "/task/vmw_vsock_virtio_transport_common.ko",
                                  "/task/vmw_vsock_virtio_transport.ko" };
        for (size_t i = 0; i < sizeof drivers / sizeof drivers[0]; ++i) {
            int fd = open(drivers[i], O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            if (fd < 0 && errno == ENOENT) continue; /* built-in driver */
            if (fd < 0) return fail_task("vsock-module");
            int rc = (int)syscall(SYS_finit_module, fd, "", 0);
            int err = errno;
            close(fd);
            if (rc != 0 && err != EEXIST) return fail_task("vsock-module");
        }
    }
    if (spec.have_vsock) {
        int s = vsock_connect(spec.vsock_cid, spec.vsock_port, o.vsock_wait_ms);
        if (s >= 0) {
            g_vsock = s;
            if (spec.task_stream) g_serial = -1;
            vsock_emit_line("CHRIX_READY");
        } else if (spec.task_stream) {
            return fail_task("vsock-connect");
        } else {
            emit_line("CHRIX_WARN=vsock:%s", errno_name(-s));
        }
    }

    int out_pipe[2];
    int err_pipe[2];
    if (pipe2(out_pipe, O_CLOEXEC) != 0)
        return fail_task("pipe-failed");
    if (pipe2(err_pipe, O_CLOEXEC) != 0) {
        close(out_pipe[0]);
        close(out_pipe[1]);
        return fail_task("pipe-failed");
    }

    pid_t child = fork();
    if (child < 0) {
        close(out_pipe[0]);
        close(out_pipe[1]);
        close(err_pipe[0]);
        close(err_pipe[1]);
        return fail_task("fork-failed");
    }
    if (child == 0) {
        (void)signal(SIGPIPE, SIG_DFL);
        (void)setsid();
        int dn = open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (dn >= 0) {
            (void)dup2(dn, STDIN_FILENO);
            if (dn > STDERR_FILENO)
                close(dn);
        }
        (void)dup2(out_pipe[1], STDOUT_FILENO);
        (void)dup2(out_pipe[1], STDERR_FILENO);
        if (out_pipe[1] > STDERR_FILENO)
            close(out_pipe[1]);
        close(out_pipe[0]);
        close(err_pipe[0]);
        execv(spec.argv[0], spec.argv);
        int e = errno;
        ssize_t wr = write(err_pipe[1], &e, sizeof e);
        (void)wr;
        _exit((e == ENOENT || e == ENOTDIR) ? EXIT_NOT_FOUND : EXIT_EXEC_FAIL);
    }

    close(out_pipe[1]);
    close(err_pipe[1]);

    int exec_err = 0;
    ssize_t en;
    do {
        en = read(err_pipe[0], &exec_err, sizeof exec_err);
    } while (en < 0 && errno == EINTR);
    close(err_pipe[0]);
    if (en == (ssize_t)sizeof exec_err) {
        int st;
        while (waitpid(child, &st, 0) < 0 && errno == EINTR)
            ;
        emit_line("CHRIX_ERROR=exec:%s", errno_name(exec_err));
        return finish((exec_err == ENOENT || exec_err == ENOTDIR) ? EXIT_NOT_FOUND : EXIT_EXEC_FAIL,
                      g_pid1 || o.sync);
    }

    (void)fcntl(out_pipe[0], F_SETFL, O_NONBLOCK);
    int64_t deadline = spec.timeout > 0 ? now_ms() + (int64_t)spec.timeout * 1000 : 0;
    bool timed_out = false;
    bool main_reaped = false;
    bool eof = false;
    int status = 0;
    char buf[RELAY_BUFFER];

    for (;;) {
        if (!eof) {
            struct pollfd p;
            p.fd = out_pipe[0];
            p.events = POLLIN;
            p.revents = 0;
            int slice = 50;
            if (deadline > 0 && !timed_out) {
                int64_t left = deadline - now_ms();
                if (left <= 0) {
                    timed_out = true;
                    break;
                }
                if (left < slice)
                    slice = (int)left;
            }
            int pr = poll(&p, 1, slice);
            if (pr > 0) {
                for (;;) {
                    ssize_t k = read(out_pipe[0], buf, sizeof buf);
                    if (k > 0) {
                        sinks_write(buf, (size_t)k);
                        continue;
                    }
                    if (k == 0) {
                        eof = true;
                        break;
                    }
                    if (errno == EINTR)
                        continue;
                    break;
                }
            }
        } else {
            sleep_ms(10);
        }

        if (!main_reaped) {
            pid_t w = waitpid(child, &status, WNOHANG);
            if (w == child) {
                main_reaped = true;
            } else if (w < 0 && errno == ECHILD) {
                main_reaped = true;
                status = 0;
            }
        }
        if (!timed_out && deadline > 0 && !main_reaped && now_ms() >= deadline) {
            timed_out = true;
            break;
        }
        if (main_reaped)
            break;
    }

    /* Kill every remaining descendant (including ones that called setsid and
     * held the output pipe open), reap them, then drain what they wrote. */
    kill_tree(child, child, &status, &main_reaped);

    if (!eof) {
        int64_t drain_end = now_ms() + 2000;
        while (!eof && now_ms() < drain_end) {
            struct pollfd p;
            p.fd = out_pipe[0];
            p.events = POLLIN;
            p.revents = 0;
            int pr = poll(&p, 1, 50);
            if (pr <= 0)
                continue;
            for (;;) {
                ssize_t k = read(out_pipe[0], buf, sizeof buf);
                if (k > 0) {
                    sinks_write(buf, (size_t)k);
                    continue;
                }
                if (k == 0) {
                    eof = true;
                    break;
                }
                if (errno == EINTR)
                    continue;
                break;
            }
        }
    }
    close(out_pipe[0]);

    int code;
    if (timed_out)
        code = EXIT_TIMEOUT;
    else if (main_reaped && WIFEXITED(status))
        code = WEXITSTATUS(status);
    else if (main_reaped && WIFSIGNALED(status))
        code = 128 + WTERMSIG(status);
    else
        code = EXIT_INVALID;

    /* The timeout note follows all drained child output and precedes EXIT. */
    if (timed_out)
        emit_line("CHRIX_TIMEOUT=%llu", (unsigned long long)spec.timeout);

    return finish(code, g_pid1 || o.sync);
}
