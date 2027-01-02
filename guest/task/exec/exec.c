// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Chrix guest command executor (/task/exec).
 *
 * Runs inside the one-shot Linux guest started by guest/task/task-init.c.
 * task-init executes /task/exec (from /task/argv); this program reads the real
 * command from /task/exec-argv, prepares /work, drops privileges to nobody,
 * runs the command with merged stdout/stderr and reports exactly one machine
 * readable line on its stdout (the task-init relay forwards it to the serial
 * console before CHRIX_EXIT=):
 *
 *   \nCHRIX_EXEC={"exitCode":N,"output":"<base64>","totalBytes":N,
 *                 "lines":N,"truncated":false,"cpus":N}\n
 *
 * The executor itself exits 0 whenever that line was written; the command's
 * result lives in "exitCode".  A command killed by the PID 1 timeout never
 * reaches this program's report (task-init emits CHRIX_TIMEOUT/CHRIX_EXIT=124).
 *
 * The command never writes to the console directly: its stdout/stderr are
 * merged through a pipe, the retained bytes are base64 encoded (the base64
 * alphabet cannot spell "CHRIX_EXEC="), and the child runs as nobody so the
 * root-only /dev/console and /dev/ttyS0 nodes cannot be opened for writing.
 *
 * See guest/task/exec/README.md for the full contract.
 */
#define _GNU_SOURCE

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define ARGV_PATH "/task/exec-argv"
#define LIMIT_PATH "/task/exec-limit"
#define WORK_DIR "/work"

#define ARGV_FILE_MAX (1u << 20) /* bytes, including the trailing NUL */
#define ARGV_MAX_COUNT 4096
#define OUTPUT_LIMIT_DEFAULT 65536u
#define OUTPUT_LIMIT_MAX 65536u
#define DRAIN_GRACE_MS 2000 /* keep draining after the main child exits */
#define READ_CHUNK (64u * 1024u)
#define CHOWN_MAX_DEPTH 64

/*
 * nobody:nogroup.  The standard Linux ids (Debian/Ubuntu/Alpine/BusyBox all
 * use 65534:65534); the initramfs has no /etc/passwd and a static binary must
 * not depend on NSS, so the ids are fixed rather than looked up.
 */
#define NOBODY_UID 65534
#define NOBODY_GID 65534

#define EXIT_CONFIG 125 /* bad /task/exec-argv or /work */
#define EXIT_SPAWN 126  /* setup/exec failure other than not-found */
#define EXIT_NOT_FOUND 127

#define EXEC_PATH "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

/* The complete environment the command sees: nothing is inherited. */
static char *const kEnvp[] = {
    (char *)("PATH=" EXEC_PATH),
    (char *)"HOME=/work",
    (char *)"PWD=/work",
    (char *)"TMPDIR=/tmp",
    (char *)"LANG=C.UTF-8",
    (char *)"TERM=dumb",
    (char *)"USER=nobody",
    (char *)"LOGNAME=nobody",
    NULL,
};

enum spawn_kind { SPAWN_DROP = 1, SPAWN_EXEC = 2 };

struct spawn_report {
    int kind;
    int err; /* positive errno */
};

struct capture {
    char *buf;
    size_t limit;
    size_t kept;
    uint64_t total;
    uint64_t newlines;
    bool any;
    bool last_nl;
};

/* ------------------------------------------------------------------ */
/* Small helpers                                                       */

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

static int write_full(int fd, const void *data, size_t n)
{
    const char *p = data;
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

static const char *errno_text(int e)
{
    static char buf[24];
    switch (e) {
    case ENOENT: return "ENOENT";
    case ENOTDIR: return "ENOTDIR";
    case EACCES: return "EACCES";
    case EPERM: return "EPERM";
    case ENOEXEC: return "ENOEXEC";
    case EISDIR: return "EISDIR";
    case E2BIG: return "E2BIG";
    case ELOOP: return "ELOOP";
    case ENAMETOOLONG: return "ENAMETOOLONG";
    case ENOMEM: return "ENOMEM";
    case EMFILE: return "EMFILE";
    case ENFILE: return "ENFILE";
    case ETXTBSY: return "ETXTBSY";
    case EROFS: return "EROFS";
    case ENOSPC: return "ENOSPC";
    case EIO: return "EIO";
    case EINVAL: return "EINVAL";
    case EBUSY: return "EBUSY";
    case EFAULT: return "EFAULT";
    case EAGAIN: return "EAGAIN";
    case EFBIG: return "EFBIG";
    default: break;
    }
    snprintf(buf, sizeof buf, "E%d", e);
    return buf;
}

static long cpus_online(void)
{
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    return n > 0 ? n : 1;
}

/*
 * Read at most `cap` bytes.  A file with more than `cap` bytes fails with
 * -EFBIG; a file of exactly `cap` bytes succeeds.
 */
static int read_file(const char *path, char *buf, size_t cap, size_t *out_len)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -errno;
    size_t n = 0;
    for (;;) {
        if (n == cap) {
            char extra;
            ssize_t k = read(fd, &extra, 1);
            if (k < 0) {
                if (errno == EINTR)
                    continue;
                int e = errno;
                close(fd);
                return -e;
            }
            close(fd);
            if (k == 0) {
                *out_len = n;
                return 0;
            }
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
        if (k == 0) {
            close(fd);
            *out_len = n;
            return 0;
        }
        n += (size_t)k;
    }
}

/* /task/exec-limit: optional ASCII decimal 1..65536, surrounding blanks ok. */
static bool parse_limit(const char *s, size_t len, uint32_t *out)
{
    size_t i = 0;
    while (i < len && isspace((unsigned char)s[i]))
        i++;
    size_t digits = 0;
    uint64_t v = 0;
    while (i < len && s[i] >= '0' && s[i] <= '9') {
        v = v * 10 + (uint64_t)(s[i] - '0');
        digits++;
        if (v > OUTPUT_LIMIT_MAX)
            return false;
        i++;
    }
    if (digits == 0)
        return false;
    while (i < len && isspace((unsigned char)s[i]))
        i++;
    if (i != len || v < 1 || v > OUTPUT_LIMIT_MAX)
        return false;
    *out = (uint32_t)v;
    return true;
}

/* ------------------------------------------------------------------ */
/* Output capture                                                      */

static void capture_init(struct capture *c, char *buf, size_t limit)
{
    memset(c, 0, sizeof *c);
    c->buf = buf;
    c->limit = limit;
}

static void capture_feed(struct capture *c, const unsigned char *p, size_t n)
{
    if (n == 0)
        return;
    c->total += n;
    c->any = true;
    c->last_nl = p[n - 1] == '\n';
    const unsigned char *q = p, *end = p + n;
    while (q < end) {
        const unsigned char *nl = memchr(q, '\n', (size_t)(end - q));
        if (!nl)
            break;
        c->newlines++;
        q = nl + 1;
    }
    if (c->kept < c->limit) {
        size_t room = c->limit - c->kept;
        size_t take = n < room ? n : room;
        memcpy(c->buf + c->kept, p, take);
        c->kept += take;
    }
}

/* Number of lines: newlines plus one for a non-empty unterminated tail. */
static uint64_t capture_lines(const struct capture *c)
{
    return c->newlines + ((c->any && !c->last_nl) ? 1u : 0u);
}

static void base64_encode(const unsigned char *in, size_t n, char *out)
{
    static const char tbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0, i = 0;
    while (i + 3 <= n) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
        out[o++] = tbl[(v >> 6) & 63];
        out[o++] = tbl[v & 63];
        i += 3;
    }
    if (n - i == 1) {
        uint32_t v = (uint32_t)in[i] << 16;
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
        out[o++] = '=';
        out[o++] = '=';
    } else if (n - i == 2) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8);
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
        out[o++] = tbl[(v >> 6) & 63];
        out[o++] = '=';
    }
    out[o] = '\0';
}

/*
 * Emit the single CHRIX_EXEC= line: leading newline so the marker starts at
 * the beginning of a console line even after unterminated output.  Returns 0
 * when the whole line was written.
 */
static int emit_result(int exit_code, const struct capture *c)
{
    size_t b64cap = ((c->kept + 2) / 3) * 4 + 1;
    char *b64 = malloc(b64cap);
    if (!b64)
        return 1;
    base64_encode((const unsigned char *)c->buf, c->kept, b64);

    char head[128];
    int hn = snprintf(head, sizeof head, "\nCHRIX_EXEC={\"exitCode\":%d,\"output\":\"", exit_code);
    char tail[256];
    int tn = snprintf(tail, sizeof tail,
                      "\",\"totalBytes\":%llu,\"lines\":%llu,\"truncated\":%s,\"cpus\":%ld}\n",
                      (unsigned long long)c->total, (unsigned long long)capture_lines(c),
                      c->total > c->limit ? "true" : "false", cpus_online());

    int rc = 1;
    if (hn > 0 && (size_t)hn < sizeof head && tn > 0 && (size_t)tn < sizeof tail) {
        if (write_full(STDOUT_FILENO, head, (size_t)hn) == 0 &&
            write_full(STDOUT_FILENO, b64, strlen(b64)) == 0 &&
            write_full(STDOUT_FILENO, tail, (size_t)tn) == 0)
            rc = 0;
    }
    free(b64);
    return rc;
}

/* Report an executor-level failure: one short diagnostic inside "output". */
static int emit_failure(int exit_code, const char *fmt, ...)
{
    char text[256];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(text, sizeof text, fmt, ap);
    va_end(ap);
    if (n < 0)
        n = 0;
    if ((size_t)n >= sizeof text)
        n = (int)sizeof text - 1;

    char *buf = malloc(n > 0 ? (size_t)n : 1);
    if (!buf)
        return 1;
    memcpy(buf, text, (size_t)n);

    struct capture c;
    capture_init(&c, buf, (size_t)n);
    capture_feed(&c, (const unsigned char *)buf, (size_t)n);
    int rc = emit_result(exit_code, &c);
    free(buf);
    return rc;
}

static void print_usage(int fd)
{
    static const char usage[] =
        "usage: /task/exec\n"
        "  Runs the NUL separated argv in /task/exec-argv inside the Chrix guest,\n"
        "  in /work as nobody, and prints one CHRIX_EXEC=<json> line.\n"
        "  Optional /task/exec-limit (1..65536) caps the retained output bytes.\n"
        "  Control files are supplied by the task runtime.\n";
    (void)write_full(fd, usage, sizeof usage - 1);
}

/* task-init always provides open 0/1/2; make sure a bare invocation cannot
 * hand pipe descriptors out as stdio (which would collide with dup2 below). */
static void ensure_stdio(void)
{
    for (int fd = 0; fd <= 2; fd++) {
        if (fcntl(fd, F_GETFD) >= 0)
            continue;
        int n = open("/dev/null", fd == 0 ? O_RDONLY : O_WRONLY);
        if (n >= 0 && n != fd) {
            (void)dup2(n, fd);
            close(n);
        }
    }
}

/*
 * TMPDIR=/tmp must be writable by nobody.  pack.py carries /tmp as 01777, but
 * a hand-made cpio may omit it (task-init then mkdir()s it under the kernel's
 * 0022 umask -> 01755) or ship it narrower; create it and force 01777.  The
 * owner stays root: a world-writable sticky /tmp is the standard layout.
 */
static void ensure_tmp(void)
{
    struct stat st;
    if (lstat("/tmp", &st) != 0) {
        if (errno != ENOENT)
            return;
        if (mkdir("/tmp", 01777) != 0 && errno != EEXIST)
            return;
    }
    if (stat("/tmp", &st) != 0)
        return;
    if (!S_ISDIR(st.st_mode))
        return;
    if ((st.st_mode & 07777) != 01777)
        (void)chmod("/tmp", 01777);
}

/*
 * The command's stdin is /dev/null.  pack.py carries the node and devtmpfs
 * usually overmounts /dev, but if both are absent create the node ourselves
 * (best effort) so stdin still reads EOF instead of a closed descriptor.
 */
static void ensure_dev_null(void)
{
    struct stat st;
    if (stat("/dev/null", &st) == 0)
        return;
    if (mkdir("/dev", 0755) != 0 && errno != EEXIST)
        return;
    if (mknod("/dev/null", S_IFCHR | 0666, makedev(1, 3)) != 0 && errno != EEXIST)
        return;
    (void)chmod("/dev/null", 0666);
}

/* ------------------------------------------------------------------ */
/* /work preparation                                                   */

static void resolve_nobody(uid_t *uid, gid_t *gid)
{
    *uid = NOBODY_UID;
    *gid = NOBODY_GID;
}

/*
 * Give the whole /work tree to nobody so the command can edit anything that
 * was packed into it.  Symlinks are re-owned, never followed.  Best effort:
 * individual failures are ignored (a read-only /work simply stays read-only).
 */
static void chown_tree(const char *path, uid_t uid, gid_t gid, int depth)
{
    if (depth > CHOWN_MAX_DEPTH)
        return;
    struct stat st;
    if (lstat(path, &st) != 0)
        return;
    if (lchown(path, uid, gid) != 0) {
        /* best effort: a read-only /work simply stays as it is */
    }
    if (!S_ISDIR(st.st_mode))
        return;
    DIR *d = opendir(path);
    if (!d)
        return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
            continue;
        size_t plen = strlen(path), nlen = strlen(de->d_name);
        if (plen + 1 + nlen + 1 > PATH_MAX)
            continue;
        char child[PATH_MAX];
        memcpy(child, path, plen);
        child[plen] = '/';
        memcpy(child + plen + 1, de->d_name, nlen + 1);
        chown_tree(child, uid, gid, depth + 1);
    }
    closedir(d);
}

static int ensure_work(uid_t uid, gid_t gid)
{
    struct stat st;
    if (lstat(WORK_DIR, &st) != 0) {
        if (errno != ENOENT)
            return -errno;
        if (mkdir(WORK_DIR, 0777) != 0 && errno != EEXIST)
            return -errno;
    }
    if (stat(WORK_DIR, &st) != 0)
        return -errno;
    if (!S_ISDIR(st.st_mode))
        return -ENOTDIR;

    char resolved[PATH_MAX];
    if (!realpath(WORK_DIR, resolved))
        return -errno;
    if (strcmp(resolved, "/") == 0)
        return -EINVAL; /* refuse to re-own the whole root filesystem */

    chown_tree(resolved, uid, gid, 0);
    if (stat(resolved, &st) == 0) {
        mode_t mode = st.st_mode & 07777;
        if ((mode & S_IRWXU) != S_IRWXU)
            (void)chmod(resolved, mode | S_IRWXU);
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Command lookup and exec                                             */

static int try_exec(const char *dir, size_t dlen, const char *prog,
                    char *const argv[], char *const envp[])
{
    size_t plen = strlen(prog);
    char cand[PATH_MAX];
    if (dlen == 0) {
        dir = ".";
        dlen = 1;
    }
    if (dlen + 1 + plen + 1 > sizeof cand)
        return -ENAMETOOLONG;
    memcpy(cand, dir, dlen);
    cand[dlen] = '/';
    memcpy(cand + dlen + 1, prog, plen + 1);
    execve(cand, argv, envp);
    return -errno;
}

/*
 * execve() with a fixed PATH search (the fixed environment's PATH, never the
 * inherited one).  No shell fallback: a file that is not a valid executable
 * fails with ENOEXEC instead of being handed to /bin/sh.
 */
static int exec_command(char *const argv[], char *const envp[])
{
    const char *prog = argv[0];
    if (strchr(prog, '/')) {
        execve(prog, argv, envp);
        return -errno;
    }
    int saved = ENOENT;
    const char *p = EXEC_PATH;
    for (;;) {
        const char *colon = strchr(p, ':');
        size_t dlen = colon ? (size_t)(colon - p) : strlen(p);
        int e = try_exec(p, dlen, prog, argv, envp);
        if (e == -ENOENT || e == -ENOTDIR) {
            /* not in this directory, keep looking */
        } else if (saved == ENOENT || saved == ENOTDIR) {
            saved = -e; /* remember EACCES etc. if nothing else works */
        }
        if (!colon)
            break;
        p = colon + 1;
    }
    return -saved;
}

static void child_fail(int err_fd, int kind, int err)
{
    struct spawn_report r;
    r.kind = kind;
    r.err = err;
    ssize_t k = write(err_fd, &r, sizeof r);
    (void)k;
    _exit(127);
}

/* ------------------------------------------------------------------ */

int main(int argc, char **argv)
{
    if (argc > 1) {
        if (argc == 2 && (!strcmp(argv[1], "--help") || !strcmp(argv[1], "-h"))) {
            print_usage(STDOUT_FILENO);
            return 0;
        }
        print_usage(STDERR_FILENO);
        return 2;
    }

    (void)signal(SIGPIPE, SIG_IGN);
    (void)umask(022);
    ensure_stdio();

    /* 1. /task/exec-argv: NUL separated, trailing NUL, argv[0] non-empty. */
    char *argv_buf = malloc(ARGV_FILE_MAX);
    if (!argv_buf)
        return emit_failure(EXIT_SPAWN, "chrix-exec: spawn:ENOMEM\n");
    size_t argv_len = 0;
    int r = read_file(ARGV_PATH, argv_buf, ARGV_FILE_MAX, &argv_len);
    if (r != 0) {
        if (r == -ENOENT || r == -ENOTDIR)
            return emit_failure(EXIT_CONFIG, "chrix-exec: bad-argv: missing\n");
        if (r == -EFBIG)
            return emit_failure(EXIT_CONFIG, "chrix-exec: bad-argv: too-large\n");
        return emit_failure(EXIT_CONFIG, "chrix-exec: bad-argv: read:%s\n", errno_text(-r));
    }
    if (argv_len == 0)
        return emit_failure(EXIT_CONFIG, "chrix-exec: bad-argv: empty\n");
    if (argv_buf[argv_len - 1] != '\0')
        return emit_failure(EXIT_CONFIG, "chrix-exec: bad-argv: unterminated\n");
    if (argv_buf[0] == '\0')
        return emit_failure(EXIT_CONFIG, "chrix-exec: bad-argv: empty-argv0\n");

    char **cmd_argv = calloc(ARGV_MAX_COUNT + 1, sizeof *cmd_argv);
    if (!cmd_argv)
        return emit_failure(EXIT_SPAWN, "chrix-exec: spawn:ENOMEM\n");
    int cmd_argc = 0;
    size_t off = 0;
    while (off < argv_len) {
        if (cmd_argc >= ARGV_MAX_COUNT)
            return emit_failure(EXIT_CONFIG, "chrix-exec: bad-argv: too-many-args\n");
        cmd_argv[cmd_argc++] = argv_buf + off;
        off += strlen(argv_buf + off) + 1;
    }
    cmd_argv[cmd_argc] = NULL;

    /* 2. Optional /task/exec-limit: invalid values fall back to the default. */
    uint32_t limit = OUTPUT_LIMIT_DEFAULT;
    char lbuf[64];
    size_t llen = 0;
    if (read_file(LIMIT_PATH, lbuf, sizeof lbuf, &llen) == 0) {
        uint32_t v = 0;
        if (parse_limit(lbuf, llen, &v))
            limit = v;
    }

    /* 3. /work: exists, is a directory, owned by nobody, writable by nobody.
     *    /tmp and /dev/null are made usable for the unprivileged command. */
    uid_t uid;
    gid_t gid;
    resolve_nobody(&uid, &gid);
    ensure_tmp();
    ensure_dev_null();
    r = ensure_work(uid, gid);
    if (r != 0) {
        if (r == -ENOTDIR)
            return emit_failure(EXIT_CONFIG, "chrix-exec: bad-work: ENOTDIR\n");
        if (r == -EINVAL)
            return emit_failure(EXIT_CONFIG, "chrix-exec: bad-work: EINVAL\n");
        return emit_failure(EXIT_CONFIG, "chrix-exec: bad-work: %s\n", errno_text(-r));
    }
    if (chdir(WORK_DIR) != 0)
        return emit_failure(EXIT_CONFIG, "chrix-exec: bad-work: chdir:%s\n", errno_text(errno));

    const bool service = access("/task/service.json", F_OK) == 0;
    const bool progress = access("/task/watch", F_OK) == 0;
    if (service) {
        // Only the Linux guest's private loopback. There is no host network device in this profile.
        int control = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        struct ifreq lo = { .ifr_name = "lo" };
        if (control < 0 || ioctl(control, SIOCGIFFLAGS, &lo) < 0)
            return emit_failure(EXIT_CONFIG, "chrix-exec: loopback unavailable\n");
        lo.ifr_flags |= IFF_UP;
        if (ioctl(control, SIOCSIFFLAGS, &lo) < 0)
            return emit_failure(EXIT_CONFIG, "chrix-exec: loopback unavailable\n");
        close(control);
    }

    /* 4. Spawn the command with merged stdout/stderr. */
    int out_pipe[2];
    int err_pipe[2];
    if (pipe2(out_pipe, O_CLOEXEC) != 0)
        return emit_failure(EXIT_SPAWN, "chrix-exec: spawn:pipe:%s\n", errno_text(errno));
    if (pipe2(err_pipe, O_CLOEXEC) != 0) {
        int e = errno;
        close(out_pipe[0]);
        close(out_pipe[1]);
        return emit_failure(EXIT_SPAWN, "chrix-exec: spawn:pipe:%s\n", errno_text(e));
    }

    pid_t child = fork();
    if (child < 0) {
        int e = errno;
        close(out_pipe[0]);
        close(out_pipe[1]);
        close(err_pipe[0]);
        close(err_pipe[1]);
        return emit_failure(EXIT_SPAWN, "chrix-exec: spawn:fork:%s\n", errno_text(e));
    }
    if (child == 0) {
        (void)signal(SIGPIPE, SIG_DFL);
        (void)setpgid(0, 0); /* own process group; the session stays task-init's */
        (void)umask(022);

        int dn = open("/dev/null", O_RDONLY);
        if (dn >= 0) {
            if (dn != STDIN_FILENO) {
                (void)dup2(dn, STDIN_FILENO);
                close(dn);
            }
        } else {
            close(STDIN_FILENO);
        }
        // The fixed service supervisor closes this status descriptor before passing control to the check.
        if (service && dup2(STDOUT_FILENO, 100) < 0) child_fail(err_pipe[1], SPAWN_DROP, errno);
        if (dup2(out_pipe[1], STDOUT_FILENO) < 0 || dup2(out_pipe[1], STDERR_FILENO) < 0)
            child_fail(err_pipe[1], SPAWN_DROP, errno);
        if (out_pipe[1] > STDERR_FILENO)
            close(out_pipe[1]);
        close(out_pipe[0]);
        close(err_pipe[0]);

        if (setgroups(0, NULL) != 0)
            child_fail(err_pipe[1], SPAWN_DROP, errno);
        if (setgid(gid) != 0)
            child_fail(err_pipe[1], SPAWN_DROP, errno);
        if (setuid(uid) != 0)
            child_fail(err_pipe[1], SPAWN_DROP, errno);
        if (getuid() != uid || geteuid() != uid || getgid() != gid || getegid() != gid)
            child_fail(err_pipe[1], SPAWN_DROP, EPERM);
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) child_fail(err_pipe[1], SPAWN_DROP, errno);

        int e = exec_command(cmd_argv, kEnvp);
        child_fail(err_pipe[1], SPAWN_EXEC, e < 0 ? -e : EIO);
    }

    close(out_pipe[1]);
    close(err_pipe[1]);

    /* A report on err_pipe means the child failed before exec (CLOEXEC closes
     * the pipe on a successful exec). */
    struct spawn_report rep;
    ssize_t got = 0;
    while (got < (ssize_t)sizeof rep) {
        ssize_t k = read(err_pipe[0], (char *)&rep + got, sizeof rep - (size_t)got);
        if (k < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (k == 0)
            break;
        got += k;
    }
    close(err_pipe[0]);

    if (got == (ssize_t)sizeof rep) {
        int st;
        while (waitpid(child, &st, 0) < 0 && errno == EINTR)
            ;
        if (rep.kind == SPAWN_DROP)
            return emit_failure(EXIT_SPAWN, "chrix-exec: drop:%s\n", errno_text(rep.err));
        if (rep.err == ENOENT || rep.err == ENOTDIR)
            return emit_failure(EXIT_NOT_FOUND, "chrix-exec: spawn:%s\n", errno_text(rep.err));
        return emit_failure(EXIT_SPAWN, "chrix-exec: spawn:%s\n", errno_text(rep.err));
    }

    /* 5. Drain the merged pipe, keep at most `limit` bytes, count everything. */
    char *keep = malloc(limit);
    if (!keep) {
        close(out_pipe[0]);
        return emit_failure(EXIT_SPAWN, "chrix-exec: spawn:ENOMEM\n");
    }
    struct capture cap;
    capture_init(&cap, keep, limit);

    (void)fcntl(out_pipe[0], F_SETFL, O_NONBLOCK);
    bool eof = false;
    bool main_reaped = false;
    int status = 0;
    int64_t grace_deadline = 0;
    unsigned char buf[READ_CHUNK];

    for (;;) {
        if (!eof) {
            struct pollfd p;
            p.fd = out_pipe[0];
            p.events = POLLIN;
            p.revents = 0;
            int slice = 50;
            if (main_reaped) {
                int64_t left = grace_deadline - now_ms();
                if (left <= 0)
                    break;
                if (left < slice)
                    slice = (int)left;
            }
            int pr = poll(&p, 1, slice);
            if (pr > 0) {
                for (;;) {
                    ssize_t k = read(out_pipe[0], buf, sizeof buf);
                    if (k > 0) {
                        size_t before = cap.kept;
                        capture_feed(&cap, buf, (size_t)k);
                        if (progress && cap.kept != before) {
                            char frame[4096];
                            // Short frames stay within PIPE_BUF. Never place unescaped child text on the control stream.
                            while (before < cap.kept) {
                                size_t part = cap.kept - before;
                                if (part > 3000) part = 3000;
                                memcpy(frame, "CHRIX_LOG=", 10);
                                base64_encode((const unsigned char *)cap.buf + before, part, frame + 10);
                                size_t end = 10 + ((part + 2) / 3) * 4;
                                frame[end] = '\n';
                                if (write_full(STDOUT_FILENO, frame, end + 1) != 0) return 1;
                                before += part;
                            }
                        }
                        continue;
                    }
                    if (k == 0) {
                        eof = true;
                        break;
                    }
                    if (errno == EINTR)
                        continue;
                    if (errno == EAGAIN || errno == EWOULDBLOCK)
                        break;
                    eof = true; /* read error: stop reading */
                    break;
                }
            }
        } else if (!main_reaped) {
            sleep_ms(10);
        }

        if (!main_reaped) {
            pid_t w = waitpid(child, &status, WNOHANG);
            if (w == child) {
                main_reaped = true;
                grace_deadline = now_ms() + DRAIN_GRACE_MS;
            } else if (w < 0 && errno == ECHILD) {
                main_reaped = true;
                status = 0;
                grace_deadline = now_ms() + DRAIN_GRACE_MS;
            }
        }
        if (eof && main_reaped)
            break;
        if (main_reaped && now_ms() >= grace_deadline)
            break;
    }
    close(out_pipe[0]);

    int code;
    if (WIFEXITED(status))
        code = WEXITSTATUS(status);
    else if (WIFSIGNALED(status))
        code = 128 + WTERMSIG(status);
    else
        code = EXIT_CONFIG;

    int rc = emit_result(code, &cap);
    free(keep);
    free(cmd_argv);
    free(argv_buf);
    return rc;
}
