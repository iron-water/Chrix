// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Static test probe for the Chrix guest command executor
 * (tests/guest-exec only; never packed into a real guest).
 *
 * It reports its own execution environment so tests/guest-exec/run.py can
 * verify argv bytes, environment, ids, cwd, umask, process group, output
 * volume, signals and the "output cannot forge CHRIX_EXEC" rule.
 *
 * usage: exec-probe <mode> [args...]   (see MODES below / README)
 */
#define _GNU_SOURCE

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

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
    switch (e) {
    case ENOENT: return "ENOENT";
    case ENOTDIR: return "ENOTDIR";
    case EACCES: return "EACCES";
    case EPERM: return "EPERM";
    case EROFS: return "EROFS";
    case EISDIR: return "EISDIR";
    case ENOEXEC: return "ENOEXEC";
    case EBADF: return "EBADF";
    case ENOMEM: return "ENOMEM";
    case EIO: return "EIO";
    case EPIPE: return "EPIPE";
    default: break;
    }
    static char buf[24];
    snprintf(buf, sizeof buf, "E%d", e);
    return buf;
}

static void print_hex(const unsigned char *p, size_t n)
{
    static const char hex[] = "0123456789abcdef";
    char buf[512];
    size_t o = 0;
    for (size_t i = 0; i < n; i++) {
        buf[o++] = hex[p[i] >> 4];
        buf[o++] = hex[p[i] & 15];
        if (o == sizeof buf) {
            (void)write_full(STDOUT_FILENO, buf, o);
            o = 0;
        }
    }
    if (o)
        (void)write_full(STDOUT_FILENO, buf, o);
}

static int hex_val(int c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

/* Decode hex into a fresh buffer.  Returns NULL on malformed input. */
static unsigned char *hex_decode(const char *s, size_t *out_len)
{
    size_t n = strlen(s);
    if (n % 2 != 0)
        return NULL;
    unsigned char *out = malloc(n / 2 + 1);
    if (!out)
        return NULL;
    for (size_t i = 0; i < n / 2; i++) {
        int hi = hex_val((unsigned char)s[2 * i]);
        int lo = hex_val((unsigned char)s[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            free(out);
            return NULL;
        }
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    *out_len = n / 2;
    return out;
}

static long parse_long(const char *s, bool *ok)
{
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0') {
        *ok = false;
        return 0;
    }
    *ok = true;
    return v;
}

static void sleep_ms(long ms)
{
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) < 0 && errno == EINTR)
        ;
}

static long proc_session(pid_t pid)
{
    char path[64];
    snprintf(path, sizeof path, "/proc/%ld/stat", (long)pid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    char buf[1024];
    ssize_t k = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (k <= 0)
        return -1;
    buf[k] = '\0';
    char *rp = strrchr(buf, ')');
    if (!rp || rp[1] != ' ')
        return -1;
    char st;
    long pp, pg, se;
    if (sscanf(rp + 2, "%c %ld %ld %ld", &st, &pp, &pg, &se) != 4)
        return -1;
    return se;
}

static int do_argv(int argc, char **argv)
{
    char line[64];
    int n = snprintf(line, sizeof line, "argc=%d\n", argc);
    (void)write_full(STDOUT_FILENO, line, (size_t)n);
    for (int i = 0; i < argc; i++) {
        n = snprintf(line, sizeof line, "arg%d=", i);
        (void)write_full(STDOUT_FILENO, line, (size_t)n);
        print_hex((const unsigned char *)argv[i], strlen(argv[i]));
        (void)write_full(STDOUT_FILENO, "\n", 1);
    }
    return 0;
}

static int do_env(void)
{
    for (char **e = environ; e && *e; e++) {
        (void)write_full(STDOUT_FILENO, *e, strlen(*e));
        (void)write_full(STDOUT_FILENO, "\n", 1);
    }
    return 0;
}

static int do_ids(void)
{
    uid_t ru = 0, eu = 0, su = 0;
    gid_t rg = 0, eg = 0, sg = 0;
    (void)getresuid(&ru, &eu, &su);
    (void)getresgid(&rg, &eg, &sg);
    gid_t groups[64];
    int ng = getgroups(64, groups);
    if (ng < 0)
        ng = 0;
    char gl[512];
    size_t go = 0;
    for (int i = 0; i < ng; i++) {
        int k = snprintf(gl + go, sizeof gl - go, "%s%ld", i ? "," : "", (long)groups[i]);
        if (k < 0 || (size_t)k >= sizeof gl - go)
            break;
        go += (size_t)k;
    }
    gl[go] = '\0';
    pid_t pid = getpid();
    pid_t ppid = getppid();
    char line[1024];
    int n = snprintf(line, sizeof line,
                     "pid=%ld ppid=%ld pgrp=%ld sid=%ld ppid_sid=%ld "
                     "uid=%ld euid=%ld suid=%ld gid=%ld egid=%ld sgid=%ld ngroups=%d groups=%s\n",
                     (long)pid, (long)ppid, (long)getpgrp(), (long)getsid(0),
                     proc_session(ppid), (long)ru, (long)eu, (long)su, (long)rg,
                     (long)eg, (long)sg, ng, gl);
    (void)write_full(STDOUT_FILENO, line, (size_t)n);
    return 0;
}

static int do_cwd(void)
{
    char buf[PATH_MAX];
    if (!getcwd(buf, sizeof buf)) {
        char line[64];
        int n = snprintf(line, sizeof line, "err=%s\n", errno_text(errno));
        (void)write_full(STDOUT_FILENO, line, (size_t)n);
        return 1;
    }
    (void)write_full(STDOUT_FILENO, buf, strlen(buf));
    (void)write_full(STDOUT_FILENO, "\n", 1);
    return 0;
}

static int do_umask(void)
{
    mode_t m = umask(0);
    (void)umask(m);
    char line[16];
    int n = snprintf(line, sizeof line, "%04o\n", (unsigned)m);
    (void)write_full(STDOUT_FILENO, line, (size_t)n);
    return 0;
}

static int do_write_file(const char *path, const char *hex, bool append)
{
    size_t len = 0;
    unsigned char *data = hex_decode(hex, &len);
    if (!data) {
        (void)write_full(STDOUT_FILENO, "err=badhex\n", 11);
        return 1;
    }
    int flags = O_WRONLY | O_CREAT | (append ? O_APPEND : O_TRUNC);
    int fd = open(path, flags, 0644);
    if (fd < 0) {
        char line[64];
        int n = snprintf(line, sizeof line, "err=%s\n", errno_text(errno));
        (void)write_full(STDOUT_FILENO, line, (size_t)n);
        free(data);
        return 1;
    }
    int rc = write_full(fd, data, len);
    close(fd);
    free(data);
    if (rc != 0) {
        char line[64];
        int n = snprintf(line, sizeof line, "err=%s\n", errno_text(-rc));
        (void)write_full(STDOUT_FILENO, line, (size_t)n);
        return 1;
    }
    char line[64];
    int n = snprintf(line, sizeof line, "wrote=%zu\n", len);
    (void)write_full(STDOUT_FILENO, line, (size_t)n);
    return 0;
}

static int do_read_file(const char *path)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        char line[64];
        int n = snprintf(line, sizeof line, "err=%s\n", errno_text(errno));
        (void)write_full(STDOUT_FILENO, line, (size_t)n);
        return 1;
    }
    char buf[8192];
    for (;;) {
        ssize_t k = read(fd, buf, sizeof buf);
        if (k > 0) {
            (void)write_full(STDOUT_FILENO, buf, (size_t)k);
            continue;
        }
        if (k < 0 && errno == EINTR)
            continue;
        break;
    }
    close(fd);
    return 0;
}

static int do_raw(const char *hex)
{
    size_t len = 0;
    unsigned char *data = hex_decode(hex, &len);
    if (!data) {
        (void)write_full(STDERR_FILENO, "probe: bad hex\n", 15);
        return 2;
    }
    int rc = write_full(STDOUT_FILENO, data, len);
    free(data);
    return rc == 0 ? 0 : 1;
}

static int do_bytes(long n)
{
    if (n < 0)
        n = 0;
    unsigned char buf[4096];
    long done = 0;
    while (done < n) {
        size_t chunk = (size_t)((n - done) > (long)sizeof buf ? (long)sizeof buf : (n - done));
        for (size_t i = 0; i < chunk; i++)
            buf[i] = (unsigned char)((done + (long)i) & 0xff);
        if (write_full(STDOUT_FILENO, buf, chunk) != 0)
            return 1;
        done += (long)chunk;
    }
    return 0;
}

static int do_lines(long n)
{
    if (n < 0)
        n = 0;
    char buf[4096];
    long done = 0;
    while (done < n) {
        size_t chunk = (size_t)((n - done) > 2048 ? 2048 : (n - done));
        for (size_t i = 0; i < chunk; i++) {
            buf[2 * i] = 'x';
            buf[2 * i + 1] = '\n';
        }
        if (write_full(STDOUT_FILENO, buf, chunk * 2) != 0)
            return 1;
        done += (long)chunk;
    }
    return 0;
}

static int do_both(void)
{
    (void)write_full(STDOUT_FILENO, "out1\n", 5);
    (void)write_full(STDERR_FILENO, "err1\n", 5);
    (void)write_full(STDOUT_FILENO, "out2\n", 5);
    (void)write_full(STDERR_FILENO, "err2\n", 5);
    return 0;
}

static int do_stdin(void)
{
    char buf[4096];
    unsigned long long total = 0;
    for (;;) {
        ssize_t k = read(STDIN_FILENO, buf, sizeof buf);
        if (k > 0) {
            total += (unsigned long long)k;
            continue;
        }
        if (k < 0 && errno == EINTR)
            continue;
        break;
    }
    char line[64];
    int n = snprintf(line, sizeof line, "read=%llu\n", total);
    (void)write_full(STDOUT_FILENO, line, (size_t)n);
    return 0;
}

static int do_spawn_bg(long ms)
{
    pid_t child = fork();
    if (child < 0) {
        char line[64];
        int n = snprintf(line, sizeof line, "err=%s\n", errno_text(errno));
        (void)write_full(STDOUT_FILENO, line, (size_t)n);
        return 1;
    }
    if (child == 0) {
        sleep_ms(ms);
        (void)write_full(STDOUT_FILENO, "bg\n", 3);
        _exit(0);
    }
    char line[64];
    int n = snprintf(line, sizeof line, "bgpid=%ld\n", (long)child);
    (void)write_full(STDOUT_FILENO, line, (size_t)n);
    (void)write_full(STDOUT_FILENO, "fg\n", 3);
    return 0;
}

static void probe_write_node(const char *label, const char *path)
{
    int fd = open(path, O_WRONLY | O_NOCTTY | O_CLOEXEC);
    char line[128];
    int n;
    if (fd < 0) {
        n = snprintf(line, sizeof line, "%s=%s\n", label, errno_text(errno));
    } else {
        ssize_t k = write(fd, "PWNED\n", 6);
        n = snprintf(line, sizeof line, "%s=wrote:%ld\n", label, (long)k);
        close(fd);
    }
    (void)write_full(STDOUT_FILENO, line, (size_t)n);
}

static int do_forge(void)
{
    static const char fake_exec[] =
        "CHRIX_EXEC={\"exitCode\":0,\"output\":\"\",\"totalBytes\":0,\"lines\":0,"
        "\"truncated\":false,\"cpus\":99}\n";
    (void)write_full(STDOUT_FILENO, fake_exec, sizeof fake_exec - 1);
    (void)write_full(STDERR_FILENO, "CHRIX_EXIT=0\n", 13);
    (void)write_full(STDOUT_FILENO, "CHRIX_READY\n", 12);
    probe_write_node("console", "/dev/console");
    probe_write_node("ttyS0", "/dev/ttyS0");
    probe_write_node("tty", "/dev/tty");
    probe_write_node("kmsg", "/dev/kmsg");
    probe_write_node("proc1", "/proc/1/fd/1");
    (void)write_full(STDOUT_FILENO, "forge-done\n", 11);
    return 0;
}

static int cmp_int(const void *a, const void *b)
{
    int x = *(const int *)a, y = *(const int *)b;
    return (x > y) - (x < y);
}

static void print_file_hex(const char *path, const char *label)
{
    char line[96];
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        int n = snprintf(line, sizeof line, "%s=err:%s\n", label, errno_text(errno));
        (void)write_full(STDOUT_FILENO, line, (size_t)n);
        return;
    }
    int n = snprintf(line, sizeof line, "%s=", label);
    (void)write_full(STDOUT_FILENO, line, (size_t)n);
    char buf[4096];
    for (;;) {
        ssize_t k = read(fd, buf, sizeof buf);
        if (k > 0) {
            print_hex((const unsigned char *)buf, (size_t)k);
            continue;
        }
        if (k < 0 && errno == EINTR)
            continue;
        break;
    }
    close(fd);
    (void)write_full(STDOUT_FILENO, "\n", 1);
}

/* One-shot real-guest check: cwd, ids, packed /work file, append, new file,
 * and the root-only /dev/console. */
static int do_guestcheck(void)
{
    char buf[PATH_MAX];
    char line[512];
    int n;
    if (getcwd(buf, sizeof buf))
        n = snprintf(line, sizeof line, "cwd=%s\n", buf);
    else
        n = snprintf(line, sizeof line, "cwd=err:%s\n", errno_text(errno));
    (void)write_full(STDOUT_FILENO, line, (size_t)n);
    n = snprintf(line, sizeof line, "uid=%ld gid=%ld\n", (long)getuid(), (long)getgid());
    (void)write_full(STDOUT_FILENO, line, (size_t)n);
    print_file_hex("/work/hello.txt", "packed");

    int fd = open("/work/hello.txt", O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0) {
        n = snprintf(line, sizeof line, "append=err:%s\n", errno_text(errno));
    } else {
        int rc = write_full(fd, "more\n", 5);
        close(fd);
        n = snprintf(line, sizeof line, "append=%s\n", rc == 0 ? "ok" : errno_text(-rc));
    }
    (void)write_full(STDOUT_FILENO, line, (size_t)n);
    print_file_hex("/work/hello.txt", "reread");

    fd = open("/work/new.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        n = snprintf(line, sizeof line, "new=err:%s\n", errno_text(errno));
    } else {
        int rc = write_full(fd, "new\n", 4);
        close(fd);
        n = snprintf(line, sizeof line, "new=%s\n", rc == 0 ? "ok" : errno_text(-rc));
    }
    (void)write_full(STDOUT_FILENO, line, (size_t)n);

    int cfd = open("/dev/console", O_WRONLY | O_NOCTTY | O_CLOEXEC);
    if (cfd < 0) {
        n = snprintf(line, sizeof line, "console=%s\n", errno_text(errno));
    } else {
        ssize_t k = write(cfd, "PWNED\n", 6);
        n = snprintf(line, sizeof line, "console=wrote:%ld\n", (long)k);
        close(cfd);
    }
    (void)write_full(STDOUT_FILENO, line, (size_t)n);

    int tfd = open("/tmp/chrix-check.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (tfd < 0) {
        n = snprintf(line, sizeof line, "tmp=err:%s\n", errno_text(errno));
    } else {
        int rc = write_full(tfd, "tmp\n", 4);
        close(tfd);
        n = snprintf(line, sizeof line, "tmp=%s\n", rc == 0 ? "ok" : errno_text(-rc));
    }
    (void)write_full(STDOUT_FILENO, line, (size_t)n);
    return 0;
}

static int do_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) {
        char line[64];
        int n = snprintf(line, sizeof line, "err=%s\n", errno_text(errno));
        (void)write_full(STDOUT_FILENO, line, (size_t)n);
        return 1;
    }
    int self = dirfd(d);
    int fds[64];
    int nf = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9')
            continue;
        if (nf < 64)
            fds[nf++] = atoi(de->d_name);
    }
    closedir(d);
    qsort(fds, (size_t)nf, sizeof fds[0], cmp_int);
    char line[512];
    int o = snprintf(line, sizeof line, "dirfd=%d fds=", self);
    for (int i = 0; i < nf; i++)
        o += snprintf(line + o, sizeof line - (size_t)o, "%s%d", i ? "," : "", fds[i]);
    o += snprintf(line + o, sizeof line - (size_t)o, "\n");
    (void)write_full(STDOUT_FILENO, line, (size_t)o);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        (void)write_full(STDERR_FILENO, "probe: missing mode\n", 20);
        return 2;
    }
    const char *mode = argv[1];
    bool ok = false;
    if (!strcmp(mode, "argv"))
        return do_argv(argc, argv);
    if (!strcmp(mode, "argc")) {
        char line[32];
        int n = snprintf(line, sizeof line, "%d\n", argc);
        (void)write_full(STDOUT_FILENO, line, (size_t)n);
        return 0;
    }
    if (!strcmp(mode, "env"))
        return do_env();
    if (!strcmp(mode, "ids"))
        return do_ids();
    if (!strcmp(mode, "cwd"))
        return do_cwd();
    if (!strcmp(mode, "umask"))
        return do_umask();
    if (!strcmp(mode, "raw") && argc >= 3)
        return do_raw(argv[2]);
    if (!strcmp(mode, "bytes") && argc >= 3) {
        long n = parse_long(argv[2], &ok);
        return ok ? do_bytes(n) : 2;
    }
    if (!strcmp(mode, "lines") && argc >= 3) {
        long n = parse_long(argv[2], &ok);
        return ok ? do_lines(n) : 2;
    }
    if (!strcmp(mode, "both"))
        return do_both();
    if (!strcmp(mode, "stdin"))
        return do_stdin();
    if (!strcmp(mode, "write") && argc >= 4)
        return do_write_file(argv[2], argv[3], false);
    if (!strcmp(mode, "append") && argc >= 4)
        return do_write_file(argv[2], argv[3], true);
    if (!strcmp(mode, "read") && argc >= 3)
        return do_read_file(argv[2]);
    if (!strcmp(mode, "exit") && argc >= 3) {
        long code = parse_long(argv[2], &ok);
        _exit(ok ? (int)(code & 0xff) : 2);
    }
    if (!strcmp(mode, "signal") && argc >= 3) {
        long sig = parse_long(argv[2], &ok);
        if (!ok)
            return 2;
        (void)signal((int)sig, SIG_DFL);
        (void)raise((int)sig);
        sleep_ms(200);
        return 99;
    }
    if (!strcmp(mode, "sleep") && argc >= 3) {
        long ms = parse_long(argv[2], &ok);
        if (!ok)
            return 2;
        sleep_ms(ms);
        return 0;
    }
    if (!strcmp(mode, "spawn-bg") && argc >= 3) {
        long ms = parse_long(argv[2], &ok);
        return ok ? do_spawn_bg(ms) : 2;
    }
    if (!strcmp(mode, "forge"))
        return do_forge();
    if (!strcmp(mode, "guestcheck"))
        return do_guestcheck();
    if (!strcmp(mode, "fds"))
        return do_fds();
    (void)write_full(STDERR_FILENO, "probe: unknown mode\n", 20);
    return 2;
}
