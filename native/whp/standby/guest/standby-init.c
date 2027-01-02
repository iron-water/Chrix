// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Chrix one-shot standby guest init (native/whp/standby/guest/standby-init.c).
 *
 * Trusted static C17 PID 1 for the pre-started WHP Linux standby pool.  It
 * boots without any project data or user accounts, initializes the minimum
 * kernel filesystems and prints
 *
 *     \nSTANDBY_READY boot=<32 hex> proto=1\n
 *
 * on the serial console, then parks on COM1 stdin (/dev/console) waiting for
 * exactly one lease line from the host pool:
 *
 *     STANDBY_LEASE id=<id> nonce=<nonce> mode=<shell|argv> <cmd|argv>=<b64> timeout=<ms>
 *
 * A valid lease echoes its identity ("STANDBY_ACCEPT"), runs the task as
 * nobody in /work with a fixed minimal environment plus CHRIX_LEASE_ID and
 * CHRIX_BOOT_ID, relays at most 4096 output bytes in small base64 chunk lines
 * ("STANDBY_OUT"), reports the exit code ("STANDBY_RESULT"), syncs and powers
 * the machine off ("STANDBY_BYE").  Every guest serves exactly one lease and
 * is consumed; the host destroys the VMM process afterwards.
 *
 * Why this file exists: guest/task/task-init.c takes its command from the
 * initramfs (/task/argv) at boot, so it cannot accept a task that arrives
 * after the machine is already warm.  This agent inverts the order: the
 * initramfs is static and generic, the identity and the task only arrive on
 * the serial console when the instance is leased.
 *
 * Protocol lines (one per line, LF; the host strips CR):
 *   STANDBY_READY boot=<hex32> proto=1
 *   STANDBY_ACCEPT id=<id> nonce=<nonce> boot=<hex32>
 *   STANDBY_OUT id=<id> i=<1..n> n=<n> d=<base64 chunk, <=128 raw bytes>
 *   STANDBY_RESULT id=<id> exit=<code> bytes=<total> lines=<n> truncated=<0|1>
 *                  timeout=<0|1> chunks=<n> kept=<bytes> ms=<task ms>
 *   STANDBY_BYE id=<id>
 *   STANDBY_ERROR reason=<token>
 *   STANDBY_CLOSED
 *
 * Exit codes inside "exit=": 0..255 command status, 128+n killed by signal,
 * 124 guest watchdog expiry, 125 bad task/config, 126 spawn failure,
 * 127 program not found.  The init itself always leaves through ACPI S5.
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
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#if defined(__has_include)
#  if __has_include(<linux/reboot.h>)
#    include <linux/reboot.h>
#  endif
#endif

#ifndef LINUX_REBOOT_MAGIC1
#define LINUX_REBOOT_MAGIC1 0xfee1dead
#define LINUX_REBOOT_MAGIC2 672274793
#define LINUX_REBOOT_CMD_RESTART 0x01234567
#define LINUX_REBOOT_CMD_HALT 0xcdef0123
#define LINUX_REBOOT_CMD_POWER_OFF 0x4321fedc
#endif

#define PROTO_VERSION 1
#define MAX_LINE_BYTES 3072       /* lease line cap (host keeps lines < 3000) */
#define MAX_PAYLOAD_BYTES 2048    /* decoded cmd / argv bytes */
#define MAX_ARGS 64
#define OUTPUT_LIMIT 4096         /* retained task output bytes */
#define OUT_CHUNK 128             /* raw bytes per STANDBY_OUT line (~172 b64) */
#define DEFAULT_TIMEOUT_MS 20000
#define MAX_TIMEOUT_MS 120000
#define DRAIN_GRACE_MS 1500

#define NOBODY_UID 65534
#define NOBODY_GID 65534

#define EXIT_TIMEOUT 124
#define EXIT_INVALID 125
#define EXIT_SPAWN 126
#define EXIT_NOT_FOUND 127

#define WORK_DIR "/work"
#define SHELL_PATH "/bin/sh"

static int g_serial = STDOUT_FILENO;
static int g_port_fd = -1; /* /dev/port, polled COM1 TX (see emit_line) */

#define COM1_PORT 0x3F8

/* ------------------------------------------------------------------ */
/* small helpers                                                       */
/* ------------------------------------------------------------------ */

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

/*
 * The emulated 16550 TX path behind the tty driver can stall for good once a
 * few hundred bytes have been written through /dev/console (the runtime probe
 * in tests/whp/runtime hit the same wall).  The polled /dev/port path (one
 * pwrite per byte at 0x3F8) delivers arbitrary output reliably, so every
 * protocol line goes there when available; the tty stays as a fallback.
 */
static void emit_line(const char *fmt, ...)
{
    char text[1536];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(text, sizeof text, fmt, ap);
    va_end(ap);
    if (n < 0)
        return;
    if ((size_t)n >= sizeof text)
        n = (int)(sizeof text - 1);

    if (g_port_fd >= 0) {
        char out[1540];
        out[0] = '\r';
        out[1] = '\n';
        memcpy(out + 2, text, (size_t)n);
        out[n + 2] = '\r';
        out[n + 3] = '\n';
        size_t len = (size_t)n + 4;
        for (size_t i = 0; i < len; ++i) {
            ssize_t k = pwrite(g_port_fd, out + i, 1, COM1_PORT);
            if (k == 1)
                continue;
            if (k < 0 && errno == EINTR) {
                --i;
                continue;
            }
            /* port path failed: drop to the tty for the rest of this line */
            (void)write_full(g_serial, out + i, len - i);
            break;
        }
        return;
    }
    char buf[1540];
    buf[0] = '\n';
    memcpy(buf + 1, text, (size_t)n);
    buf[n + 1] = '\n';
    (void)write_full(g_serial, buf, (size_t)n + 2);
}

static const char *errno_name(int e)
{
    switch (e) {
    case ENOENT: return "ENOENT";
    case ENOTDIR: return "ENOTDIR";
    case EACCES: return "EACCES";
    case EPERM: return "EPERM";
    case ENOEXEC: return "ENOEXEC";
    case E2BIG: return "E2BIG";
    case EISDIR: return "EISDIR";
    case ELOOP: return "ELOOP";
    case ENAMETOOLONG: return "ENAMETOOLONG";
    case ENOMEM: return "ENOMEM";
    case EMFILE: return "EMFILE";
    case ENFILE: return "ENFILE";
    case ETXTBSY: return "ETXTBSY";
    case EIO: return "EIO";
    case EINVAL: return "EINVAL";
    case EBUSY: return "EBUSY";
    default: break;
    }
    static char unknown[16];
    snprintf(unknown, sizeof unknown, "E%d", e);
    return unknown;
}

static bool fill_random(unsigned char *buf, size_t n)
{
    size_t done = 0;
    while (done < n) {
        long k = syscall(SYS_getrandom, buf + done, n - done, 0);
        if (k < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (k == 0)
            break;
        done += (size_t)k;
    }
    if (done == n)
        return true;
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    while (done < n) {
        ssize_t k = read(fd, buf + done, n - done);
        if (k < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (k == 0)
            break;
        done += (size_t)k;
    }
    close(fd);
    if (done == n)
        return true;
    /* Last resort: never fail the boot; the boot id only needs to be distinct. */
    uint64_t mix = (uint64_t)now_ms() ^ ((uint64_t)getpid() << 32) ^ 0x9E3779B97F4A7C15ull;
    for (size_t i = 0; i < n; ++i) {
        mix = mix * 6364136223846793005ull + 1442695040888963407ull;
        buf[i] ^= (unsigned char)(mix >> 33);
    }
    return false;
}

static void format_hex(const unsigned char *raw, size_t n, char *out)
{
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < n; ++i) {
        out[i * 2] = digits[raw[i] >> 4];
        out[i * 2 + 1] = digits[raw[i] & 15];
    }
    out[n * 2] = '\0';
}

/* ------------------------------------------------------------------ */
/* base64 (strict, standard alphabet, padded)                          */
/* ------------------------------------------------------------------ */

static int b64_value(int c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static void b64_encode(const unsigned char *in, size_t n, char *out)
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

/* 0 ok, -1 malformed, -2 does not fit */
static int b64_decode(const char *s, unsigned char *out, size_t cap, size_t *out_len)
{
    size_t n = strlen(s);
    if (n == 0 || (n % 4) != 0 || n > (MAX_PAYLOAD_BYTES / 3 + 1) * 4 + 4)
        return -1;
    size_t o = 0;
    for (size_t i = 0; i < n; i += 4) {
        int v[4];
        int pad = 0;
        for (int j = 0; j < 4; ++j) {
            int c = (unsigned char)s[i + (size_t)j];
            if (c == '=') {
                if (i + 4 != n || j < 2)
                    return -1; /* padding only at the very end, at most two */
                v[j] = 0;
            } else {
                int val = b64_value(c);
                if (val < 0 || pad > 0)
                    return -1;
                v[j] = val;
            }
            if (c == '=')
                pad++;
        }
        if (pad == 2 && (v[1] & 0x0F) != 0)
            return -1;
        if (pad == 1 && (v[2] & 0x03) != 0)
            return -1;
        uint32_t triple = ((uint32_t)v[0] << 18) | ((uint32_t)v[1] << 12) |
                          ((uint32_t)v[2] << 6) | (uint32_t)v[3];
        int bytes = 3 - pad;
        if (o + (size_t)bytes > cap)
            return -2;
        out[o++] = (unsigned char)((triple >> 16) & 0xFF);
        if (bytes >= 2)
            out[o++] = (unsigned char)((triple >> 8) & 0xFF);
        if (bytes >= 3)
            out[o++] = (unsigned char)(triple & 0xFF);
    }
    *out_len = o;
    return 0;
}

/* ------------------------------------------------------------------ */
/* serial line input (raw mode on /dev/console)                         */
/* ------------------------------------------------------------------ */

/* returns 1 line, 0 EOF, -1 line too long (drained), -2 read error */
static int read_line(char *buf, size_t cap, size_t *out_len)
{
    size_t n = 0;
    bool overflow = false;
    for (;;) {
        struct pollfd p;
        p.fd = STDIN_FILENO;
        p.events = POLLIN;
        p.revents = 0;
        int pr = poll(&p, 1, 200);
        if (pr < 0) {
            if (errno == EINTR)
                continue;
            return -2;
        }
        if (pr == 0)
            continue;
        char c;
        ssize_t k = read(STDIN_FILENO, &c, 1);
        if (k < 0) {
            if (errno == EINTR)
                continue;
            return -2;
        }
        if (k == 0)
            return overflow ? -1 : 0;
        if (c == '\n') {
            if (overflow)
                return -1;
            if (n > 0 && buf[n - 1] == '\r')
                n--;
            buf[n] = '\0';
            *out_len = n;
            return 1;
        }
        if (n + 1 < cap)
            buf[n++] = c;
        else
            overflow = true;
    }
}

/* ------------------------------------------------------------------ */
/* lease parsing                                                       */
/* ------------------------------------------------------------------ */

struct lease_req {
    char id[65];
    char nonce[65];
    bool have_id;
    bool have_nonce;
    bool have_cmd;
    bool have_argv;
    int mode; /* 0 shell, 1 argv */
    bool have_mode;
    uint32_t timeout_ms;
    unsigned char payload[MAX_PAYLOAD_BYTES + 1];
    size_t payload_len;
};

static bool valid_token_chars(const char *s, const char *extra)
{
    for (const char *p = s; *p; ++p) {
        unsigned char c = (unsigned char)*p;
        if (isalnum(c) || strchr(extra, (int)c))
            continue;
        return false;
    }
    return true;
}

static bool parse_u32(const char *s, uint32_t min, uint32_t max, uint32_t *out)
{
    if (!*s)
        return false;
    uint64_t v = 0;
    for (const char *p = s; *p; ++p) {
        if (*p < '0' || *p > '9')
            return false;
        v = v * 10 + (uint64_t)(*p - '0');
        if (v > max)
            return false;
    }
    if (v < min)
        return false;
    *out = (uint32_t)v;
    return true;
}

static const char *parse_lease(char *line, struct lease_req *req)
{
    memset(req, 0, sizeof *req);
    req->timeout_ms = DEFAULT_TIMEOUT_MS;

    char *save = NULL;
    char *tok = strtok_r(line, " ", &save);
    if (!tok || strcmp(tok, "STANDBY_LEASE") != 0)
        return "not_a_lease";
    int count = 0;
    while ((tok = strtok_r(NULL, " ", &save)) != NULL) {
        if (++count > 12)
            return "too_many_fields";
        char *eq = strchr(tok, '=');
        if (!eq || eq == tok || eq[1] == '\0')
            return "bad_field";
        *eq = '\0';
        const char *key = tok;
        const char *val = eq + 1;
        if (strcmp(key, "id") == 0) {
            if (req->have_id || strlen(val) > 64 || !valid_token_chars(val, "._-"))
                return "bad_id";
            strcpy(req->id, val);
            req->have_id = true;
        } else if (strcmp(key, "nonce") == 0) {
            if (req->have_nonce || strlen(val) > 64 || !valid_token_chars(val, ""))
                return "bad_nonce";
            strcpy(req->nonce, val);
            req->have_nonce = true;
        } else if (strcmp(key, "mode") == 0) {
            if (req->have_mode)
                return "bad_mode";
            if (strcmp(val, "shell") == 0)
                req->mode = 0;
            else if (strcmp(val, "argv") == 0)
                req->mode = 1;
            else
                return "bad_mode";
            req->have_mode = true;
        } else if (strcmp(key, "cmd") == 0 || strcmp(key, "argv") == 0) {
            bool is_cmd = key[0] == 'c';
            if (is_cmd ? req->have_cmd : req->have_argv)
                return "duplicate_payload";
            int r = b64_decode(val, req->payload, MAX_PAYLOAD_BYTES, &req->payload_len);
            if (r == -1)
                return "bad_base64";
            if (r == -2)
                return "payload_too_large";
            if (req->payload_len == 0)
                return "empty_payload";
            req->payload[req->payload_len] = '\0';
            if (is_cmd)
                req->have_cmd = true;
            else
                req->have_argv = true;
        } else if (strcmp(key, "timeout") == 0) {
            if (!parse_u32(val, 1, MAX_TIMEOUT_MS, &req->timeout_ms))
                return "bad_timeout";
        } else {
            return "unknown_field";
        }
    }
    if (!req->have_id || !req->have_nonce || !req->have_mode)
        return "missing_field";
    if (req->mode == 0 && (!req->have_cmd || req->have_argv))
        return "mode_payload_mismatch";
    if (req->mode == 1 && (!req->have_argv || req->have_cmd))
        return "mode_payload_mismatch";
    return NULL;
}

static bool safe_absolute_path(const char *p)
{
    if (p[0] != '/')
        return false;
    const char *s = p;
    while (*s) {
        while (*s == '/')
            s++;
        if (!*s)
            break;
        const char *e = s;
        while (*e && *e != '/')
            e++;
        if (e - s == 2 && s[0] == '.' && s[1] == '.')
            return false;
        s = e;
    }
    return true;
}

static const char *build_argv(struct lease_req *req, char **argv, int *argc_out)
{
    if (req->mode == 0) {
        if (memchr(req->payload, '\0', req->payload_len) != NULL)
            return "cmd_has_nul";
        argv[0] = (char *)SHELL_PATH;
        argv[1] = (char *)"-c";
        argv[2] = (char *)req->payload;
        argv[3] = NULL;
        *argc_out = 3;
        return NULL;
    }
    if (req->payload[req->payload_len - 1] != '\0')
        return "argv_unterminated";
    int argc = 0;
    size_t i = 0;
    while (i < req->payload_len) {
        if (argc >= MAX_ARGS)
            return "too_many_args";
        char *item = (char *)(req->payload + i);
        size_t len = strlen(item);
        if (len == 0)
            return "empty_arg";
        argv[argc++] = item;
        i += len + 1;
    }
    if (i != req->payload_len)
        return "argv_malformed";
    argv[argc] = NULL;
    if (!safe_absolute_path(argv[0]))
        return "argv0_not_absolute";
    *argc_out = argc;
    return NULL;
}

/* ------------------------------------------------------------------ */
/* process tree cleanup (same shape as guest/task/task-init.c)         */
/* ------------------------------------------------------------------ */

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
            continue;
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
/* shutdown                                                            */
/* ------------------------------------------------------------------ */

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

static void do_poweroff(void)
{
    if (g_serial >= 0)
        (void)tcdrain(g_serial);
    sleep_ms(20);
    (void)syscall(SYS_reboot, LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2,
                  LINUX_REBOOT_CMD_POWER_OFF, NULL);
    (void)syscall(SYS_reboot, LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2,
                  LINUX_REBOOT_CMD_RESTART, NULL);
    (void)syscall(SYS_reboot, LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2,
                  LINUX_REBOOT_CMD_HALT, NULL);
    for (;;)
        pause();
}

/* ------------------------------------------------------------------ */
/* task execution                                                      */
/* ------------------------------------------------------------------ */

struct capture {
    unsigned char kept[OUTPUT_LIMIT];
    size_t kept_len;
    uint64_t total;
    uint64_t newlines;
    bool any;
    bool last_nl;
};

static void capture_init(struct capture *c)
{
    memset(c, 0, sizeof *c);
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
    if (c->kept_len < OUTPUT_LIMIT) {
        size_t room = OUTPUT_LIMIT - c->kept_len;
        size_t take = n < room ? n : room;
        memcpy(c->kept + c->kept_len, p, take);
        c->kept_len += take;
    }
}

static uint64_t capture_lines(const struct capture *c)
{
    return c->newlines + ((c->any && !c->last_nl) ? 1u : 0u);
}

static void capture_text(struct capture *c, const char *text)
{
    capture_feed(c, (const unsigned char *)text, strlen(text));
}

static void emit_output_chunks(const char *id, const struct capture *c)
{
    size_t chunks = (c->kept_len + OUT_CHUNK - 1) / OUT_CHUNK;
    for (size_t i = 0; i < chunks; ++i) {
        size_t off = i * OUT_CHUNK;
        size_t take = c->kept_len - off;
        if (take > OUT_CHUNK)
            take = OUT_CHUNK;
        char b64[OUT_CHUNK / 3 * 4 + 8];
        b64_encode(c->kept + off, take, b64);
        emit_line("STANDBY_OUT id=%s i=%zu n=%zu d=%s", id, i + 1, chunks, b64);
    }
}

static void emit_result(const char *id, const struct capture *c, int code,
                        bool timed_out, int64_t task_ms)
{
    size_t chunks = (c->kept_len + OUT_CHUNK - 1) / OUT_CHUNK;
    emit_output_chunks(id, c);
    emit_line("STANDBY_RESULT id=%s exit=%d bytes=%llu lines=%llu truncated=%d timeout=%d chunks=%zu kept=%zu ms=%lld",
              id, code, (unsigned long long)c->total, (unsigned long long)capture_lines(c),
              c->total > (uint64_t)c->kept_len ? 1 : 0, timed_out ? 1 : 0, chunks, c->kept_len,
              (long long)task_ms);
}

struct spawn_report {
    int kind;
    int err;
};

static void child_fail(int err_fd, int kind, int err)
{
    struct spawn_report r;
    r.kind = kind;
    r.err = err;
    ssize_t k = write(err_fd, &r, sizeof r);
    (void)k;
    _exit(127);
}

static void ensure_tmp(void)
{
    if (mkdir("/tmp", 01777) != 0 && errno != EEXIST)
        return;
    (void)chmod("/tmp", 01777);
}

static void prepare_work(void)
{
    if (mkdir(WORK_DIR, 0755) != 0 && errno != EEXIST)
        return;
    int cr = chown(WORK_DIR, NOBODY_UID, NOBODY_GID);
    (void)cr;
    (void)chmod(WORK_DIR, 0755);
}

/* Runs exactly one lease and never returns to the accept loop. */
static void serve_once(const struct lease_req *req, const char *boot, char **argv)
{
    char env_id[96];
    char env_boot[64];
    snprintf(env_id, sizeof env_id, "CHRIX_LEASE_ID=%s", req->id);
    snprintf(env_boot, sizeof env_boot, "CHRIX_BOOT_ID=%s", boot);
    char *const envp[] = {
        (char *)"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        (char *)"HOME=/work",
        (char *)"PWD=/work",
        (char *)"TMPDIR=/tmp",
        (char *)"LANG=C.UTF-8",
        (char *)"TERM=dumb",
        (char *)"USER=nobody",
        (char *)"LOGNAME=nobody",
        env_id,
        env_boot,
        NULL,
    };

    struct capture cap;
    capture_init(&cap);
    int64_t task_start = now_ms();

    emit_line("STANDBY_ACCEPT id=%s nonce=%s boot=%s", req->id, req->nonce, boot);

    ensure_tmp();
    prepare_work();

    int out_pipe[2];
    int err_pipe[2];
    if (pipe2(out_pipe, O_CLOEXEC) != 0 || pipe2(err_pipe, O_CLOEXEC) != 0) {
        capture_text(&cap, "chrix-standby: spawn:pipe\n");
        emit_result(req->id, &cap, EXIT_SPAWN, false, now_ms() - task_start);
        (void)do_syncfs();
        emit_line("STANDBY_BYE id=%s", req->id);
        do_poweroff();
    }

    pid_t child = fork();
    if (child < 0) {
        capture_text(&cap, "chrix-standby: spawn:fork\n");
        emit_result(req->id, &cap, EXIT_SPAWN, false, now_ms() - task_start);
        (void)do_syncfs();
        emit_line("STANDBY_BYE id=%s", req->id);
        do_poweroff();
    }
    if (child == 0) {
        (void)signal(SIGPIPE, SIG_DFL);
        (void)setpgid(0, 0);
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
        if (dup2(out_pipe[1], STDOUT_FILENO) < 0 || dup2(out_pipe[1], STDERR_FILENO) < 0)
            child_fail(err_pipe[1], 1, errno);
        if (out_pipe[1] > STDERR_FILENO)
            close(out_pipe[1]);
        close(out_pipe[0]);
        close(err_pipe[0]);
        if (chdir(WORK_DIR) != 0)
            child_fail(err_pipe[1], 1, errno);
        if (setgroups(0, NULL) != 0)
            child_fail(err_pipe[1], 1, errno);
        if (setgid(NOBODY_GID) != 0)
            child_fail(err_pipe[1], 1, errno);
        if (setuid(NOBODY_UID) != 0)
            child_fail(err_pipe[1], 1, errno);
        if (getuid() != NOBODY_UID || geteuid() != NOBODY_UID || getgid() != NOBODY_GID)
            child_fail(err_pipe[1], 1, EPERM);
        (void)prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        execve(argv[0], argv, envp);
        child_fail(err_pipe[1], 2, errno);
        _exit(127);
    }

    close(out_pipe[1]);
    close(err_pipe[1]);

    struct spawn_report rep;
    ssize_t got = 0;
    for (;;) {
        ssize_t k = read(err_pipe[0], (char *)&rep + got, sizeof rep - (size_t)got);
        if (k < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (k == 0)
            break;
        got += k;
        if (got == (ssize_t)sizeof rep)
            break;
    }
    close(err_pipe[0]);

    if (got == (ssize_t)sizeof rep) {
        int st = 0;
        while (waitpid(child, &st, 0) < 0 && errno == EINTR)
            ;
        char text[160];
        if (rep.kind == 2 && (rep.err == ENOENT || rep.err == ENOTDIR)) {
            snprintf(text, sizeof text, "chrix-standby: spawn:%s\n", errno_name(rep.err));
            capture_text(&cap, text);
            emit_result(req->id, &cap, EXIT_NOT_FOUND, false, now_ms() - task_start);
        } else {
            snprintf(text, sizeof text, "chrix-standby: spawn:%s\n", errno_name(rep.err));
            capture_text(&cap, text);
            emit_result(req->id, &cap, EXIT_SPAWN, false, now_ms() - task_start);
        }
        (void)do_syncfs();
        emit_line("STANDBY_BYE id=%s", req->id);
        do_poweroff();
    }

    (void)fcntl(out_pipe[0], F_SETFL, O_NONBLOCK);
    bool timed_out = false;
    bool main_reaped = false;
    bool eof = false;
    int status = 0;
    int64_t deadline = now_ms() + (int64_t)req->timeout_ms;
    int64_t drain_deadline = 0;
    unsigned char buf[4096];

    for (;;) {
        if (!eof) {
            struct pollfd p;
            p.fd = out_pipe[0];
            p.events = POLLIN;
            p.revents = 0;
            int slice = 50;
            int64_t now = now_ms();
            if (!main_reaped && now >= deadline) {
                timed_out = true;
                break;
            }
            if (main_reaped) {
                int64_t left = drain_deadline - now;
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
                        capture_feed(&cap, buf, (size_t)k);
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
                    eof = true;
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
                drain_deadline = now_ms() + DRAIN_GRACE_MS;
            } else if (w < 0 && errno == ECHILD) {
                main_reaped = true;
                status = 0;
                drain_deadline = now_ms() + DRAIN_GRACE_MS;
            }
            if (!timed_out && now_ms() >= deadline) {
                timed_out = true;
                break;
            }
        }
        if (eof && main_reaped)
            break;
        if (main_reaped && now_ms() >= drain_deadline)
            break;
    }

    kill_tree(child, child, &status, &main_reaped);

    if (!eof) {
        int64_t drain_end = now_ms() + 1000;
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
                    capture_feed(&cap, buf, (size_t)k);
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

    emit_result(req->id, &cap, code, timed_out, now_ms() - task_start);
    (void)do_syncfs();
    emit_line("STANDBY_BYE id=%s", req->id);
    do_poweroff();
}

/* ------------------------------------------------------------------ */
/* PID 1 setup and standby loop                                        */
/* ------------------------------------------------------------------ */

static void setup_console(void)
{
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

    struct termios tio;
    if (tcgetattr(STDIN_FILENO, &tio) == 0) {
        tio.c_lflag &= (tcflag_t)~(ICANON | ECHO | ISIG | IEXTEN);
        tio.c_iflag &= (tcflag_t)~(ICRNL | INLCR | IGNCR | IXON | IXOFF | BRKINT | ISTRIP);
        tio.c_oflag &= (tcflag_t)~OPOST;
        tio.c_cc[VMIN] = 1;
        tio.c_cc[VTIME] = 0;
        (void)tcsetattr(STDIN_FILENO, TCSANOW, &tio);
    }
}

int main(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    if (getpid() != 1) {
        static const char usage[] =
            "standby-init: Chrix one-shot standby guest init (runs as PID 1 only)\n";
        (void)write_full(STDERR_FILENO, usage, sizeof usage - 1);
        return 2;
    }

    (void)signal(SIGPIPE, SIG_IGN);
    setup_console();
    g_port_fd = open("/dev/port", O_RDWR | O_CLOEXEC);

    (void)mkdir("/proc", 0555);
    (void)mkdir("/sys", 0555);
    (void)mkdir("/dev", 0755);
    (void)mkdir("/tmp", 01777);
    (void)mkdir(WORK_DIR, 0755);
    (void)mkdir("/task", 0755);
    (void)mount("proc", "/proc", "proc", 0, NULL);
    (void)mount("sysfs", "/sys", "sysfs", 0, NULL);
    (void)rmdir("/root"); /* kernel default initramfs dir; no account here */
    (void)prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);

    unsigned char raw[16];
    (void)fill_random(raw, sizeof raw);
    char boot[33];
    format_hex(raw, sizeof raw, boot);

    emit_line("STANDBY_READY boot=%s proto=%d", boot, PROTO_VERSION);

    char line[MAX_LINE_BYTES + 1];
    for (;;) {
        size_t len = 0;
        int r = read_line(line, sizeof line, &len);
        if (r == 0) {
            emit_line("STANDBY_CLOSED");
            do_poweroff();
        }
        if (r < 0) {
            emit_line("STANDBY_ERROR reason=%s", r == -1 ? "line_too_long" : "read_error");
            continue;
        }
        if (len == 0)
            continue;

        struct lease_req req;
        char work[MAX_LINE_BYTES + 1];
        memcpy(work, line, len + 1);
        const char *why = parse_lease(work, &req);
        if (why) {
            emit_line("STANDBY_ERROR reason=%s", why);
            continue;
        }
        char *argsv[MAX_ARGS + 4];
        int argc_final = 0;
        why = build_argv(&req, argsv, &argc_final);
        if (why) {
            emit_line("STANDBY_ERROR reason=%s", why);
            continue;
        }
        serve_once(&req, boot, argsv);
        /* serve_once always ends in do_poweroff(); unreachable. */
        do_poweroff();
    }
}
