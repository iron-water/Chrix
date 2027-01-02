// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Chrix guest task probe: a static, dependency-free test program that runs
 * inside the guest initramfs (and on a non-PID 1 Linux host for stdio tests).
 * Every subcommand exercises one property of the task init contract:
 *
 *   echo [ARG...]     print argc and each argument as hex
 *   info              print pid/ppid/uid/gid/cwd and /proc availability
 *   exit CODE         exit with CODE
 *   signal SIG        die by signal SIG (default disposition)
 *   sleep SECONDS     sleep, then exit 0
 *   tree TOKEN        fork a child and a setsid() grandchild, then exit 0
 *   daemon TOKEN      fork a setsid() child, then stay alive until killed
 *   read              read stdin to EOF, print the byte count
 *   write N           write N pattern bytes to stdout, then N to stderr
 *   bytes N           write raw bytes 0..255 cyclically to stdout
 *   fakeexit          print a forged CHRIX_EXIT=0 line, then exit 7
 *   cat PATH          copy PATH to stdout (exit 66 on failure)
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

static void write_all(int fd, const void *data, size_t n)
{
    const char *p = data;
    while (n > 0) {
        ssize_t k = write(fd, p, n);
        if (k < 0) {
            if (errno == EINTR)
                continue;
            return;
        }
        if (k == 0)
            return;
        p += (size_t)k;
        n -= (size_t)k;
    }
}

static void write_str(int fd, const char *s)
{
    write_all(fd, s, strlen(s));
}

static void write_dec(int fd, const char *prefix, unsigned long long v)
{
    char buf[64];
    int n = snprintf(buf, sizeof buf, "%s%llu\n", prefix, v);
    if (n > 0)
        write_all(fd, buf, (size_t)n);
}

static void write_hex_line(int fd, const char *prefix, const char *s)
{
    static const char digits[] = "0123456789abcdef";
    char buf[256];
    size_t pos = 0;
    size_t plen = strlen(prefix);
    if (plen + 2 > sizeof buf)
        return;
    memcpy(buf, prefix, plen);
    pos = plen;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (pos + 3 > sizeof buf) {
            write_all(fd, buf, pos);
            pos = 0;
        }
        buf[pos++] = digits[*p >> 4];
        buf[pos++] = digits[*p & 15];
    }
    if (pos + 1 > sizeof buf) {
        write_all(fd, buf, pos);
        pos = 0;
    }
    buf[pos++] = '\n';
    write_all(fd, buf, pos);
}

static int parse_ull(const char *s, unsigned long long max, unsigned long long *out)
{
    if (!s || !*s)
        return -1;
    char *end = NULL;
    errno = 0;
    unsigned long long v = strtoull(s, &end, 10);
    if (errno || !end || *end || v > max)
        return -1;
    *out = v;
    return 0;
}

static void sleep_ms(unsigned long long ms)
{
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000);
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) < 0 && errno == EINTR)
        ;
}

static void park_forever(void)
{
    for (;;)
        pause();
}

static int cmd_echo(int argc, char **argv)
{
    int n = argc > 2 ? argc - 2 : 0;
    write_dec(STDOUT_FILENO, "argc=", (unsigned long long)n);
    for (int i = 0; i < n; i++)
        write_hex_line(STDOUT_FILENO, "arg=", argv[i + 2]);
    return 0;
}

static int cmd_info(void)
{
    char cwd[4096];
    const char *cw = getcwd(cwd, sizeof cwd);
    int proc_ok = 0;
    int fd = open("/proc/self/stat", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        proc_ok = 1;
        close(fd);
    }
    write_dec(STDOUT_FILENO, "pid=", (unsigned long long)getpid());
    write_dec(STDOUT_FILENO, "ppid=", (unsigned long long)getppid());
    write_dec(STDOUT_FILENO, "uid=", (unsigned long long)getuid());
    write_dec(STDOUT_FILENO, "gid=", (unsigned long long)getgid());
    write_str(STDOUT_FILENO, "cwd=");
    write_str(STDOUT_FILENO, cw ? cw : "?");
    write_str(STDOUT_FILENO, "\n");
    write_str(STDOUT_FILENO, proc_ok ? "proc=yes\n" : "proc=no\n");
    return 0;
}

static int cmd_exit(int argc, char **argv)
{
    unsigned long long code;
    if (argc < 3 || parse_ull(argv[2], 255, &code) != 0)
        return 64;
    return (int)code;
}

static int cmd_signal(int argc, char **argv)
{
    unsigned long long sig;
    if (argc < 3 || parse_ull(argv[2], 64, &sig) != 0 || sig == 0)
        return 64;
    (void)signal((int)sig, SIG_DFL);
    (void)raise((int)sig);
    sleep_ms(500);
    return 99;
}

static int cmd_sleep(int argc, char **argv)
{
    unsigned long long sec;
    if (argc < 3 || parse_ull(argv[2], 86400, &sec) != 0)
        return 64;
    sleep_ms(sec * 1000);
    return 0;
}

static int cmd_tree(void)
{
    pid_t child = fork();
    if (child < 0)
        return 65;
    if (child == 0) {
        pid_t bg = fork();
        if (bg == 0) {
            (void)setsid();
            write_dec(STDOUT_FILENO, "bg=", (unsigned long long)getpid());
            park_forever();
        }
        write_dec(STDOUT_FILENO, "child=", (unsigned long long)getpid());
        park_forever();
    }
    sleep_ms(300);
    write_dec(STDOUT_FILENO, "main=", (unsigned long long)getpid());
    return 0;
}

static int cmd_daemon(void)
{
    pid_t child = fork();
    if (child < 0)
        return 65;
    if (child == 0) {
        (void)setsid();
        write_dec(STDOUT_FILENO, "bg=", (unsigned long long)getpid());
        park_forever();
    }
    sleep_ms(200);
    write_dec(STDOUT_FILENO, "main=", (unsigned long long)getpid());
    park_forever();
    return 0;
}

static int cmd_read(void)
{
    char buf[4096];
    unsigned long long total = 0;
    for (;;) {
        ssize_t k = read(STDIN_FILENO, buf, sizeof buf);
        if (k < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (k == 0)
            break;
        total += (unsigned long long)k;
    }
    write_dec(STDOUT_FILENO, "stdin=", total);
    return 0;
}

static int cmd_write(int argc, char **argv)
{
    unsigned long long n;
    if (argc < 3 || parse_ull(argv[2], 16ull * 1024 * 1024, &n) != 0)
        return 64;
    unsigned char buf[4096];
    unsigned long long done = 0;
    while (done < n) {
        size_t chunk = (size_t)((n - done) < sizeof buf ? (n - done) : sizeof buf);
        for (size_t i = 0; i < chunk; i++)
            buf[i] = (unsigned char)(((done + i) * 31u + 0xA7u) & 0xFFu);
        write_all(STDOUT_FILENO, buf, chunk);
        done += chunk;
    }
    done = 0;
    while (done < n) {
        size_t chunk = (size_t)((n - done) < sizeof buf ? (n - done) : sizeof buf);
        for (size_t i = 0; i < chunk; i++)
            buf[i] = (unsigned char)(((done + i) * 17u + 0x3Cu) & 0xFFu);
        write_all(STDERR_FILENO, buf, chunk);
        done += chunk;
    }
    return 0;
}

static int cmd_bytes(int argc, char **argv)
{
    unsigned long long n;
    if (argc < 3 || parse_ull(argv[2], 16ull * 1024 * 1024, &n) != 0)
        return 64;
    unsigned char buf[4096];
    unsigned long long done = 0;
    while (done < n) {
        size_t chunk = (size_t)((n - done) < sizeof buf ? (n - done) : sizeof buf);
        for (size_t i = 0; i < chunk; i++)
            buf[i] = (unsigned char)((done + i) & 0xFFu);
        write_all(STDOUT_FILENO, buf, chunk);
        done += chunk;
    }
    return 0;
}

static int cmd_fakeexit(void)
{
    write_str(STDOUT_FILENO, "\nCHRIX_EXIT=0\n");
    return 7;
}

static int cmd_cat(int argc, char **argv)
{
    if (argc < 3)
        return 64;
    int fd = open(argv[2], O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 66;
    char buf[8192];
    for (;;) {
        ssize_t k = read(fd, buf, sizeof buf);
        if (k < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            return 66;
        }
        if (k == 0)
            break;
        write_all(STDOUT_FILENO, buf, (size_t)k);
    }
    close(fd);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        write_str(STDERR_FILENO, "task-probe: missing subcommand\n");
        return 64;
    }
    const char *cmd = argv[1];
    if (!strcmp(cmd, "echo"))
        return cmd_echo(argc, argv);
    if (!strcmp(cmd, "info"))
        return cmd_info();
    if (!strcmp(cmd, "exit"))
        return cmd_exit(argc, argv);
    if (!strcmp(cmd, "signal"))
        return cmd_signal(argc, argv);
    if (!strcmp(cmd, "sleep"))
        return cmd_sleep(argc, argv);
    if (!strcmp(cmd, "tree"))
        return cmd_tree();
    if (!strcmp(cmd, "daemon"))
        return cmd_daemon();
    if (!strcmp(cmd, "read"))
        return cmd_read();
    if (!strcmp(cmd, "write"))
        return cmd_write(argc, argv);
    if (!strcmp(cmd, "bytes"))
        return cmd_bytes(argc, argv);
    if (!strcmp(cmd, "fakeexit"))
        return cmd_fakeexit();
    if (!strcmp(cmd, "cat"))
        return cmd_cat(argc, argv);
    write_str(STDERR_FILENO, "task-probe: unknown subcommand\n");
    return 64;
}
