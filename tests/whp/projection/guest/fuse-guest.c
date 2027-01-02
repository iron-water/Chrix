// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * tests/whp/projection/guest/fuse-guest.c
 *
 * Guest side of the WHP Linux FUSE + overlayfs end-to-end experiment.
 *
 * It is a static x86-64 program that runs as a task under guest/task's
 * task-init PID 1 inside a real WHP Linux VM.  It opens /dev/fuse directly
 * (no fuser / libfuse), mounts the Chrix read-only projection server on
 * /mnt/cas, mounts overlayfs (tmpfs upper) on /run/merged, and exercises the
 * kernel's FUSE client through ordinary VFS syscalls.
 *
 * Transport: the host C# harness (product/Tasks/Projection/ReadOnlyFuseProjection)
 * speaks the real Linux FUSE ABI.  Every FUSE request the kernel writes to
 * /dev/fuse is wrapped in a binary frame and sent to the host over COM1 (via
 * /dev/port polled writes, which are reliable for arbitrary sizes on this VMM);
 * the host calls ReadOnlyFuseProjection.Process() and sends the reply frame
 * back through the VMM's stdin -> COM1 RX, which the RX thread writes to
 * /dev/fuse.  The same serial link carries LOG / RESULT / CTRL frames.
 *
 * No result is fabricated: every RESULT frame describes a syscall return
 * value or errno observed inside the guest kernel.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#ifndef MODULE_INIT_COMPRESSED_FILE
#define MODULE_INIT_COMPRESSED_FILE 4
#endif

/* ---------------------------------------------------------------- framing */

static const unsigned char FP_MAGIC[4] = {0xC7, 'F', 'P', '1'};

enum {
    FP_HELLO = 0x01,      /* guest -> host: program is up */
    FP_FUSE_REQ = 0x02,   /* guest -> host: one raw fuse_in frame */
    FP_LOG = 0x03,        /* guest -> host: human readable log line */
    FP_RESULT = 0x04,     /* guest -> host: "name\tok\tdetail" */
    FP_CTRL = 0x05,       /* guest -> host: "<id> <command>" */
    FP_BYE = 0x06,        /* guest -> host: task finished */
    FP_FUSE_REPLY = 0x81, /* host -> guest: one raw fuse_out frame */
    FP_CTRL_RESP = 0x82,  /* host -> guest: "<id> <text>" */
    FP_HELLO_ACK = 0x83,  /* host -> guest: optional ack */
};

#define FP_HEADER_SIZE 12u
#define FP_MAX_PAYLOAD (1u << 20)

/* ------------------------------------------------------------ global state */

static int g_port_fd = -1;   /* /dev/port: polled COM1 writes (0x3F8) */
static int g_tty_fd = -1;    /* /dev/ttyS0: raw serial RX */
static int g_fuse_fd = -1;   /* /dev/fuse */

static volatile int g_stop = 0;
static volatile int g_pump_enabled = 1;
static int g_failures = 0;
static int g_results = 0;

static pthread_mutex_t g_tx_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_ctrl_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_ctrl_cv = PTHREAD_COND_INITIALIZER;
static uint32_t g_ctrl_next = 1;
static uint32_t g_ctrl_wait = 0;
static int g_ctrl_have = 0;
static char g_ctrl_resp[4096];

/* -------------------------------------------------------------- serial TX */

/* Writes to COM1 through /dev/port one byte at a time.  The VMM's 16550 TX
 * path delivers single outb writes immediately and avoids the tty write path
 * that stalls on larger writes in this VMM. */
static int port_putc(unsigned char b)
{
    for (;;) {
        ssize_t n = pwrite(g_port_fd, &b, 1, 0x3F8);
        if (n == 1) return 0;
        if (n < 0 && errno == EINTR) continue;
        return -1;
    }
}

static void tx_frame(uint8_t type, const void *payload, uint32_t len)
{
    if (g_port_fd < 0 || len > FP_MAX_PAYLOAD) return;
    unsigned char hdr[FP_HEADER_SIZE];
    memcpy(hdr, FP_MAGIC, 4);
    hdr[4] = type;
    hdr[5] = 0;
    hdr[6] = 0;
    hdr[7] = 0;
    hdr[8] = (unsigned char)(len & 0xff);
    hdr[9] = (unsigned char)((len >> 8) & 0xff);
    hdr[10] = (unsigned char)((len >> 16) & 0xff);
    hdr[11] = (unsigned char)((len >> 24) & 0xff);

    pthread_mutex_lock(&g_tx_mu);
    for (uint32_t i = 0; i < FP_HEADER_SIZE; i++) {
        if (port_putc(hdr[i]) != 0) goto out;
    }
    const unsigned char *p = (const unsigned char *)payload;
    for (uint32_t i = 0; i < len; i++) {
        if (port_putc(p[i]) != 0) goto out;
    }
    /* Older chrix-whp.exe builds buffer stdout with _IOFBF and flush only
     * when the UART transmits '\n' (their 64 KiB stdio buffer would hold
     * every binary frame until the next kernel log line or process exit).
     * The .work/whp-stream VMM flushes binary serial periodically, but a
     * trailing newline keeps the old builds working too; the host parser
     * treats it as ordinary serial text between frames. */
    (void)port_putc('\n');
out:
    pthread_mutex_unlock(&g_tx_mu);
}

static void log_line(const char *fmt, ...)
{
    char buf[900];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if ((size_t)n >= sizeof buf) n = (int)sizeof buf - 1;
    for (int i = 0; i < n; i++) {
        if (buf[i] == '\n' || buf[i] == '\r' || buf[i] == '\t') buf[i] = ' ';
    }
    tx_frame(FP_LOG, buf, (uint32_t)n);
}

static void result(const char *name, int ok, const char *fmt, ...)
{
    char detail[600];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(detail, sizeof detail, fmt, ap);
    va_end(ap);
    if (n < 0) detail[0] = 0;
    if ((size_t)n >= sizeof detail) n = (int)sizeof detail - 1;
    for (int i = 0; i < n; i++) {
        if (detail[i] == '\n' || detail[i] == '\r' || detail[i] == '\t') detail[i] = ' ';
    }
    char payload[800];
    snprintf(payload, sizeof payload, "%s\t%d\t%s", name, ok ? 1 : 0, detail);
    tx_frame(FP_RESULT, payload, (uint32_t)strlen(payload));
    g_results++;
    if (!ok) g_failures++;
    log_line("RESULT %s %s %s", name, ok ? "PASS" : "FAIL", detail);
}

/* --------------------------------------------------------- control channel */

static int ctrl_cmd(const char *cmd, char *resp, size_t cap)
{
    char payload[900];
    pthread_mutex_lock(&g_ctrl_mu);
    uint32_t id = g_ctrl_next++;
    g_ctrl_wait = id;
    g_ctrl_have = 0;
    pthread_mutex_unlock(&g_ctrl_mu);

    snprintf(payload, sizeof payload, "%u %s", id, cmd);
    tx_frame(FP_CTRL, payload, (uint32_t)strlen(payload));

    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += 30;

    pthread_mutex_lock(&g_ctrl_mu);
    while (!g_ctrl_have && !g_stop) {
        int rc = pthread_cond_timedwait(&g_ctrl_cv, &g_ctrl_mu, &ts);
        if (rc == ETIMEDOUT) break;
    }
    int ok = g_ctrl_have;
    if (ok) {
        size_t n = strlen(g_ctrl_resp);
        if (n >= cap) n = cap - 1;
        memcpy(resp, g_ctrl_resp, n);
        resp[n] = 0;
    }
    pthread_mutex_unlock(&g_ctrl_mu);
    return ok ? 0 : -1;
}

/* Reads "key=<int>" from a whitespace separated reply string. */
static int resp_get_int(const char *resp, const char *key, long *out)
{
    size_t klen = strlen(key);
    const char *p = resp;
    while (*p) {
        while (*p == ' ') p++;
        if (strncmp(p, key, klen) == 0 && p[klen] == '=') {
            char *end = NULL;
            long v = strtol(p + klen + 1, &end, 10);
            if (end == p + klen + 1) return -1;
            *out = v;
            return 0;
        }
        while (*p && *p != ' ') p++;
    }
    return -1;
}

/* --------------------------------------------------------- FUSE reply path */

static void fuse_write_reply(const unsigned char *payload, uint32_t len)
{
    uint32_t off = 0;
    while (off < len) {
        ssize_t n = write(g_fuse_fd, payload + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN) {
                struct pollfd p = {g_fuse_fd, POLLOUT, 0};
                poll(&p, 1, 200);
                continue;
            }
            log_line("fuse reply write failed errno=%d len=%u", errno, len);
            return;
        }
        if (n == 0) return;
        off += (uint32_t)n;
    }
}

/* -------------------------------------------------------------- RX thread */

static void dispatch_host_frame(uint8_t type, const unsigned char *payload, uint32_t len)
{
    if (type == FP_FUSE_REPLY) {
        fuse_write_reply(payload, len);
    } else if (type == FP_CTRL_RESP) {
        unsigned char copy[4096];
        uint32_t take = len < sizeof copy - 1 ? len : (uint32_t)(sizeof copy - 1);
        memcpy(copy, payload, take);
        copy[take] = 0;
        unsigned long id = strtoul((const char *)copy, NULL, 10);
        const char *sp = strchr((const char *)copy, ' ');
        const char *text = sp ? sp + 1 : "";
        pthread_mutex_lock(&g_ctrl_mu);
        if (id == g_ctrl_wait) {
            snprintf(g_ctrl_resp, sizeof g_ctrl_resp, "%s", text);
            g_ctrl_have = 1;
            pthread_cond_broadcast(&g_ctrl_cv);
        }
        pthread_mutex_unlock(&g_ctrl_mu);
    }
    /* FP_HELLO_ACK: nothing to do */
}

static void *rx_thread(void *arg)
{
    (void)arg;
    unsigned char *buf = malloc(1u << 20);
    size_t have = 0;
    if (!buf) return NULL;

    while (!g_stop) {
        struct pollfd p = {g_tty_fd, POLLIN, 0};
        int pr = poll(&p, 1, 100);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) continue;
        if (!(p.revents & POLLIN)) continue;
        ssize_t n = read(g_tty_fd, buf + have, (1u << 20) - have);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN) continue;
            break;
        }
        if (n == 0) continue;
        have += (size_t)n;

        size_t pos = 0;
        while (have - pos >= FP_HEADER_SIZE) {
            if (memcmp(buf + pos, FP_MAGIC, 4) != 0) {
                pos++;
                continue;
            }
            uint8_t type = buf[pos + 4];
            uint32_t len = (uint32_t)buf[pos + 8] | ((uint32_t)buf[pos + 9] << 8) |
                           ((uint32_t)buf[pos + 10] << 16) | ((uint32_t)buf[pos + 11] << 24);
            if (len > FP_MAX_PAYLOAD) {
                pos++;
                continue;
            }
            if (have - pos < FP_HEADER_SIZE + len) break;
            dispatch_host_frame(type, buf + pos + FP_HEADER_SIZE, len);
            pos += FP_HEADER_SIZE + len;
        }
        if (pos > 0) {
            memmove(buf, buf + pos, have - pos);
            have -= pos;
        }
    }
    free(buf);
    return NULL;
}

/* ------------------------------------------------------------ FUSE pump */

static void *fuse_pump_thread(void *arg)
{
    (void)arg;
    unsigned char *req = malloc(1u << 18); /* 256 KiB */
    if (!req) return NULL;
    while (!g_stop) {
        ssize_t n = read(g_fuse_fd, req, 1u << 18);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN) {
                struct pollfd p = {g_fuse_fd, POLLIN, 0};
                poll(&p, 1, 100);
                continue;
            }
            if (!g_stop) log_line("fuse request read failed errno=%d", errno);
            break;
        }
        if (n == 0) continue;
        if (g_pump_enabled) tx_frame(FP_FUSE_REQ, req, (uint32_t)n);
    }
    free(req);
    return NULL;
}

/* --------------------------------------------------------- small helpers */

static int ensure_node(const char *path, mode_t mode, dev_t dev)
{
    struct stat st;
    if (stat(path, &st) == 0) return 0;
    if (mknod(path, mode, dev) != 0 && errno != EEXIST) return -errno;
    return 0;
}

static int read_all(const char *path, char *buf, size_t cap, ssize_t *out_len)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    size_t used = 0;
    for (;;) {
        if (used + 1 >= cap) {
            close(fd);
            return -ENOSPC;
        }
        ssize_t n = read(fd, buf + used, cap - used - 1);
        if (n < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            close(fd);
            return -e;
        }
        if (n == 0) break;
        used += (size_t)n;
    }
    close(fd);
    buf[used] = 0;
    *out_len = (ssize_t)used;
    return 0;
}

static int read_fd_all(int fd, char *buf, size_t cap, ssize_t *out_len)
{
    if (lseek(fd, 0, SEEK_SET) < 0) return -errno;
    size_t used = 0;
    for (;;) {
        if (used + 1 >= cap) {
            *out_len = (ssize_t)used;
            return -ENOSPC;
        }
        ssize_t n = read(fd, buf + used, cap - used - 1);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (n == 0) break;
        used += (size_t)n;
    }
    buf[used] = 0;
    *out_len = (ssize_t)used;
    return 0;
}

static int read_expect(const char *path, const char *expect, char *detail, size_t dcap)
{
    char buf[4096];
    ssize_t len = 0;
    int rc = read_all(path, buf, sizeof buf, &len);
    if (rc != 0) {
        snprintf(detail, dcap, "read %s errno=%d", path, -rc);
        return 0;
    }
    size_t elen = strlen(expect);
    if ((size_t)len != elen || memcmp(buf, expect, elen) != 0) {
        snprintf(detail, dcap, "content mismatch len=%zd expected=%zu first=%.40s",
                 len, elen, buf);
        return 0;
    }
    snprintf(detail, dcap, "len=%zd", len);
    return 1;
}

static int fd_expect(int fd, const char *expect, char *detail, size_t dcap)
{
    char buf[4096];
    ssize_t len = 0;
    int rc = read_fd_all(fd, buf, sizeof buf, &len);
    if (rc != 0) {
        snprintf(detail, dcap, "fd read errno=%d", -rc);
        return 0;
    }
    size_t elen = strlen(expect);
    if ((size_t)len != elen || memcmp(buf, expect, elen) != 0) {
        snprintf(detail, dcap, "fd content mismatch len=%zd expected=%zu first=%.40s",
                 len, elen, buf);
        return 0;
    }
    snprintf(detail, dcap, "len=%zd", len);
    return 1;
}

#define MAX_NAMES 64
static int list_names(const char *path, char names[][128], int max_names)
{
    DIR *d = opendir(path);
    if (!d) return -errno;
    int count = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (count < max_names) {
            snprintf(names[count], 128, "%.127s", de->d_name);
            count++;
        }
    }
    closedir(d);
    return count;
}

static int names_have(char names[][128], int count, const char *want)
{
    for (int i = 0; i < count; i++) {
        if (strcmp(names[i], want) == 0) return 1;
    }
    return 0;
}

static void names_join(char names[][128], int count, char *out, size_t cap)
{
    size_t used = 0;
    out[0] = 0;
    for (int i = 0; i < count; i++) {
        int n = snprintf(out + used, cap - used, "%s%s", i ? "," : "", names[i]);
        if (n < 0 || (size_t)n >= cap - used) break;
        used += (size_t)n;
    }
}

static void data_pattern(char *out)
{
    for (int i = 0; i < 20; i++) memcpy(out + i * 16, "0123456789abcdef", 16);
    out[320] = 0;
}

/* --------------------------------------------------- fixture constants */

#define C_HELLO_A "hello from cas\n"
#define C_HELLO_B "hello from cas v2\n"
#define C_README "readme-v1\n"
#define C_NOTES "notes-a\n"
#define C_EXTRA "extra-b\n"
#define C_ONLY_A "A-only\n"
#define C_ONLY_B "B-only\n"
#define C_SHARED "same\n"
#define C_HOT "hot cache body\n"
#define C_LINK_TARGET "spec/readme.md"
#define C_OVERLAY_NEW "created in overlay\n"
#define C_OVERLAY_HELLO "overlay copy\n"
#define C_INNER "inner file\n"

/* -------------------------------------------------------------- setup */

static int open_fuse_and_mount(char *detail, size_t dcap)
{
    if (ensure_node("/dev/fuse", S_IFCHR | 0666, makedev(10, 229)) != 0) {
        snprintf(detail, dcap, "cannot create /dev/fuse");
        return -1;
    }
    g_fuse_fd = open("/dev/fuse", O_RDWR | O_CLOEXEC);
    if (g_fuse_fd < 0) {
        snprintf(detail, dcap, "open /dev/fuse errno=%d", errno);
        return -1;
    }
    mkdir("/mnt", 0755);
    mkdir("/mnt/cas", 0755);
    char opts[160];
    snprintf(opts, sizeof opts, "fd=%d,rootmode=40000,user_id=0,group_id=0", g_fuse_fd);
    int rc = mount("fuse", "/mnt/cas", "fuse", MS_NOSUID | MS_NODEV, opts);
    if (rc != 0) {
        snprintf(detail, dcap, "mount fuse errno=%d", errno);
        return -1;
    }
    return 0;
}

static int load_overlay_module(char *detail, size_t dcap)
{
    if (access("/sys/module/overlay", F_OK) == 0) {
        snprintf(detail, dcap, "overlay already loaded");
        return 0;
    }
    int fd = open("/task/overlay.ko", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        snprintf(detail, dcap, "open /task/overlay.ko errno=%d", errno);
        return -1;
    }
    int rc = (int)syscall(SYS_finit_module, fd, "", MODULE_INIT_COMPRESSED_FILE);
    int e = errno;
    close(fd);
    if (rc != 0 && e != EEXIST) {
        snprintf(detail, dcap, "finit_module errno=%d", e);
        return -1;
    }
    snprintf(detail, dcap, "loaded rc=%d errno=%d", rc, e);
    return 0;
}

static int mount_overlay(char *detail, size_t dcap)
{
    mkdir("/run", 0755);
    int rc = mount("tmpfs", "/run", "tmpfs", 0, "size=32m");
    if (rc != 0) {
        snprintf(detail, dcap, "tmpfs mount errno=%d", errno);
        return -1;
    }
    mkdir("/run/upper", 0755);
    mkdir("/run/work", 0755);
    mkdir("/run/merged", 0755);
    rc = mount("overlay", "/run/merged", "overlay", 0,
               "lowerdir=/mnt/cas,upperdir=/run/upper,workdir=/run/work");
    if (rc != 0) {
        snprintf(detail, dcap, "overlay mount errno=%d", errno);
        return -1;
    }
    return 0;
}

/* ------------------------------------------------------------ test phases */

#define LR_BASE "/mnt/cas"
#define OV_BASE "/run/merged"

static void phase_fuse_direct(void)
{
    char detail[600];
    char names[MAX_NAMES][128];
    int count;

    if (read_expect(LR_BASE "/hello.txt", C_HELLO_A, detail, sizeof detail))
        result("fuse.read.hello", 1, "%s", detail);
    else
        result("fuse.read.hello", 0, "%s", detail);

    {
        char pattern[400];
        data_pattern(pattern);
        result("fuse.read.nested", read_expect(LR_BASE "/spec/nested/data.bin", pattern,
                                                detail, sizeof detail), "%s", detail);
    }

    {
        struct stat st;
        if (stat(LR_BASE "/hello.txt", &st) == 0)
            result("fuse.stat.size", st.st_size == 15 && S_ISREG(st.st_mode),
                   "size=%lld mode=%o", (long long)st.st_size, (unsigned)st.st_mode);
        else
            result("fuse.stat.size", 0, "stat errno=%d", errno);
    }

    {
        char link[256];
        ssize_t n = readlink(LR_BASE "/link", link, sizeof link - 1);
        if (n < 0) {
            result("fuse.readlink", 0, "readlink errno=%d", errno);
        } else {
            link[n] = 0;
            result("fuse.readlink", strcmp(link, C_LINK_TARGET) == 0, "target=%s", link);
        }
    }

    count = list_names(LR_BASE, names, MAX_NAMES);
    if (count < 0) {
        result("fuse.list.root", 0, "opendir errno=%d", -count);
    } else {
        char joined[400];
        names_join(names, count, joined, sizeof joined);
        int ok = names_have(names, count, ".") && names_have(names, count, "..") &&
                 names_have(names, count, "spec") && names_have(names, count, "hello.txt") &&
                 names_have(names, count, "hot.txt") && names_have(names, count, "link") &&
                 names_have(names, count, "only-in-A.txt") &&
                 names_have(names, count, "shared.txt") &&
                 !names_have(names, count, "only-in-B.txt");
        result("fuse.list.root", ok, "n=%d names=%.300s", count, joined);
    }

    count = list_names(LR_BASE "/spec", names, MAX_NAMES);
    if (count < 0) {
        result("fuse.list.docs", 0, "opendir errno=%d", -count);
    } else {
        char joined[400];
        names_join(names, count, joined, sizeof joined);
        int ok = names_have(names, count, "notes.txt") &&
                 names_have(names, count, "readme.md") &&
                 names_have(names, count, "nested") &&
                 !names_have(names, count, "extra.txt");
        result("fuse.list.docs", ok, "n=%d names=%.300s", count, joined);
    }

    {
        struct stat st;
        errno = 0;
        int rc = stat(LR_BASE "/nope.txt", &st);
        int e = errno;
        errno = 0;
        int fd = open(LR_BASE "/nope.txt", O_RDONLY);
        int e2 = errno;
        if (fd >= 0) close(fd);
        result("fuse.negative.enoent",
               rc == -1 && e == ENOENT && fd == -1 && e2 == ENOENT,
               "stat_rc=%d stat_errno=%d open_fd=%d open_errno=%d", rc, e, fd, e2);
    }

    /* The kernel's own listxattr probe: size==0 asks for the list length.
     * Linux fuse_copy_out_args expects an 8-byte fuse_getxattr_out here; a
     * header-only reply is turned into EIO. */
    {
        errno = 0;
        ssize_t n0 = listxattr(LR_BASE "/hello.txt", NULL, 0);
        int e0 = errno;
        char xbuf[256];
        errno = 0;
        ssize_t n1 = listxattr(LR_BASE "/hello.txt", xbuf, sizeof xbuf);
        int e1 = errno;
        result("fuse.listxattr.probe", n0 == 0 && n1 == 0,
               "size0=%zd errno0=%d full=%zd errno1=%d", n0, e0, n1, e1);
    }

    {
        errno = 0;
        int fd = open(LR_BASE "/hello.txt", O_WRONLY);
        int e = errno;
        if (fd >= 0) close(fd);
        result("fuse.rofs.open_write", fd == -1 && e == EROFS, "fd=%d errno=%d", fd, e);
    }
    {
        errno = 0;
        int fd = open(LR_BASE "/created-via-fuse.txt", O_CREAT | O_WRONLY | O_TRUNC, 0644);
        int e = errno;
        if (fd >= 0) close(fd);
        result("fuse.rofs.create", fd == -1 && e == EROFS, "fd=%d errno=%d", fd, e);
    }
    {
        errno = 0;
        int rc = unlink(LR_BASE "/hello.txt");
        int e = errno;
        result("fuse.rofs.unlink", rc == -1 && e == EROFS, "rc=%d errno=%d", rc, e);
    }
    {
        errno = 0;
        int rc = mkdir(LR_BASE "/newdir", 0755);
        int e = errno;
        result("fuse.rofs.mkdir", rc == -1 && e == EROFS, "rc=%d errno=%d", rc, e);
    }
    {
        errno = 0;
        int rc = rename(LR_BASE "/shared.txt", LR_BASE "/renamed-direct.txt");
        int e = errno;
        result("fuse.rofs.rename", rc == -1 && e == EROFS, "rc=%d errno=%d", rc, e);
    }

    /* The lower tree must be unchanged after the rejected mutations. */
    result("fuse.rofs.untouched",
           read_expect(LR_BASE "/hello.txt", C_HELLO_A, detail, sizeof detail) &&
               access(LR_BASE "/shared.txt", F_OK) == 0,
           "%s", detail);
}

static void phase_overlay(void)
{
    char detail[600];
    char names[MAX_NAMES][128];
    int count;

    result("overlay.read.lower", read_expect(OV_BASE "/hello.txt", C_HELLO_A,
                                              detail, sizeof detail), "%s", detail);
    {
        char pattern[400];
        data_pattern(pattern);
        result("overlay.read.nested",
               read_expect(OV_BASE "/spec/nested/data.bin", pattern, detail, sizeof detail),
               "%s", detail);
    }
    {
        char link[256];
        ssize_t n = readlink(OV_BASE "/link", link, sizeof link - 1);
        if (n < 0) {
            result("overlay.readlink", 0, "readlink errno=%d", errno);
        } else {
            link[n] = 0;
            result("overlay.readlink", strcmp(link, C_LINK_TARGET) == 0, "target=%s", link);
        }
    }
    count = list_names(OV_BASE, names, MAX_NAMES);
    if (count < 0) {
        result("overlay.list.root", 0, "opendir errno=%d", -count);
    } else {
        char joined[400];
        names_join(names, count, joined, sizeof joined);
        int ok = names_have(names, count, "spec") && names_have(names, count, "hello.txt") &&
                 names_have(names, count, "link") && names_have(names, count, "only-in-A.txt") &&
                 names_have(names, count, "shared.txt");
        result("overlay.list.root", ok, "n=%d names=%.300s", count, joined);
    }
    count = list_names(OV_BASE "/spec", names, MAX_NAMES);
    if (count < 0) {
        result("overlay.list.docs", 0, "opendir errno=%d", -count);
    } else {
        char joined[400];
        names_join(names, count, joined, sizeof joined);
        int ok = names_have(names, count, "notes.txt") &&
                 names_have(names, count, "readme.md") &&
                 names_have(names, count, "nested");
        result("overlay.list.docs", ok, "n=%d names=%.300s", count, joined);
    }
    {
        struct stat st;
        errno = 0;
        int rc = stat(OV_BASE "/absent.txt", &st);
        int e = errno;
        result("overlay.negative.enoent", rc == -1 && e == ENOENT, "rc=%d errno=%d", rc, e);
    }

    /* write a new file through the overlay; it must land in the tmpfs upper */
    {
        int fd = open(OV_BASE "/created.txt", O_CREAT | O_WRONLY | O_TRUNC, 0644);
        int e = errno;
        if (fd < 0) {
            result("overlay.write.new", 0, "open errno=%d", e);
        } else {
            ssize_t w = write(fd, C_OVERLAY_NEW, strlen(C_OVERLAY_NEW));
            int we = errno;
            close(fd);
            int ok = w == (ssize_t)strlen(C_OVERLAY_NEW) &&
                     read_expect(OV_BASE "/created.txt", C_OVERLAY_NEW, detail, sizeof detail) &&
                     read_expect("/run/upper/created.txt", C_OVERLAY_NEW, detail, sizeof detail);
            result("overlay.write.new", ok, "write=%zd errno=%d %s", w, we, detail);
        }
    }

    /* mkdir + file inside + unlink + rmdir */
    {
        int rc = mkdir(OV_BASE "/newdir", 0755);
        int e1 = errno;
        int ok = rc == 0;
        int fd = ok ? open(OV_BASE "/newdir/inner.txt", O_CREAT | O_WRONLY | O_TRUNC, 0644) : -1;
        int e2 = errno;
        ssize_t w = -1;
        if (fd >= 0) {
            w = write(fd, C_INNER, strlen(C_INNER));
            close(fd);
        }
        int ok_inner = fd >= 0 && w == (ssize_t)strlen(C_INNER) &&
                       read_expect(OV_BASE "/newdir/inner.txt", C_INNER, detail, sizeof detail);
        int ur = unlink(OV_BASE "/newdir/inner.txt");
        int e3 = errno;
        int rr = rmdir(OV_BASE "/newdir");
        int e4 = errno;
        result("overlay.mkdir.rmdir", ok && ok_inner && ur == 0 && rr == 0,
               "mkdir=%d/%d inner_fd=%d/%d inner_write=%zd read=%d unlink=%d/%d rmdir=%d/%d",
               rc, e1, fd, e2, w, ok_inner, ur, e3, rr, e4);
    }

    /* overwrite a lower file: copy-up into tmpfs, lower unchanged */
    {
        char trace[2048];
        ctrl_cmd("mark ovlcopy", trace, sizeof trace);
        int fd = open(OV_BASE "/hello.txt", O_WRONLY | O_TRUNC);
        int e = errno;
        ctrl_cmd("since ovlcopy", trace, sizeof trace);
        log_line("copyup.open trace: %s", trace);
        int ok = 0;
        ssize_t w = -1;
        char detail_lower[300] = "";
        char detail_upper[300] = "";
        if (fd >= 0) {
            w = write(fd, C_OVERLAY_HELLO, strlen(C_OVERLAY_HELLO));
            close(fd);
            ok = w == (ssize_t)strlen(C_OVERLAY_HELLO) &&
                 read_expect(OV_BASE "/hello.txt", C_OVERLAY_HELLO, detail, sizeof detail) &&
                 read_expect("/run/upper/hello.txt", C_OVERLAY_HELLO, detail_upper,
                             sizeof detail_upper) &&
                 read_expect(LR_BASE "/hello.txt", C_HELLO_A, detail_lower,
                             sizeof detail_lower);
        }
        result("overlay.copyup", ok && fd >= 0,
               "open=%d/%d write=%zd lower=\"%s\" upper=\"%s\"", fd, e, w, detail_lower,
               detail_upper);
    }

    /* unlink a lower file: whiteout in upper, lower still readable */
    {
        char trace[2048];
        ctrl_cmd("mark ovlwhite", trace, sizeof trace);
        int rc = unlink(OV_BASE "/spec/readme.md");
        int e = errno;
        ctrl_cmd("since ovlwhite", trace, sizeof trace);
        log_line("whiteout.unlink trace: %s", trace);
        struct stat st;
        int ov_stat = stat(OV_BASE "/spec/readme.md", &st);
        int ov_errno = errno;
        struct stat wst;
        int wh = lstat("/run/upper/spec/readme.md", &wst);
        int wh_errno = errno;
        int lower_ok = read_expect(LR_BASE "/spec/readme.md", C_README, detail, sizeof detail);
        result("overlay.whiteout",
               rc == 0 && ov_stat == -1 && ov_errno == ENOENT && wh == 0 && lower_ok,
               "unlink=%d/%d overlay_stat=%d/%d whiteout_lstat=%d/%d errno=%d lower=%d",
               rc, e, ov_stat, ov_errno, wh, wh_errno, wh_errno, lower_ok);
    }

    /* rename a lower-only file inside the merged mount */
    {
        int rc = rename(OV_BASE "/shared.txt", OV_BASE "/renamed.txt");
        int e = errno;
        struct stat st;
        int old = stat(OV_BASE "/shared.txt", &st);
        int old_errno = errno;
        int ok_new = read_expect(OV_BASE "/renamed.txt", C_SHARED, detail, sizeof detail);
        int lower_ok = read_expect(LR_BASE "/shared.txt", C_SHARED, detail, sizeof detail);
        count = list_names(OV_BASE, names, MAX_NAMES);
        int listed = count >= 0 && names_have(names, count, "renamed.txt") &&
                     !names_have(names, count, "shared.txt");
        result("overlay.rename",
               rc == 0 && old == -1 && old_errno == ENOENT && ok_new && lower_ok && listed,
               "rename=%d/%d old_stat=%d/%d new=%d lower=%d listed=%d",
               rc, e, old, old_errno, ok_new, lower_ok, listed);
    }

    /* overlay docs listing after the whiteout */
    count = list_names(OV_BASE "/spec", names, MAX_NAMES);
    if (count < 0) {
        result("overlay.docs.after_whiteout", 0, "opendir errno=%d", -count);
    } else {
        char joined[400];
        names_join(names, count, joined, sizeof joined);
        int ok = !names_have(names, count, "readme.md") &&
                 names_have(names, count, "notes.txt") &&
                 names_have(names, count, "nested");
        result("overlay.docs.after_whiteout", ok, "n=%d names=%.300s", count, joined);
    }

    /* final merged listing */
    count = list_names(OV_BASE, names, MAX_NAMES);
    if (count >= 0) {
        char joined[400];
        names_join(names, count, joined, sizeof joined);
        int ok = names_have(names, count, "created.txt") &&
                 names_have(names, count, "renamed.txt") &&
                 names_have(names, count, "hello.txt") &&
                 !names_have(names, count, "shared.txt");
        result("overlay.list.final", ok, "n=%d names=%.300s", count, joined);
    }

    int urc = umount2(OV_BASE, 0);
    int ue = errno;
    result("overlay.umount", urc == 0, "rc=%d errno=%d", urc, ue);
}

static void phase_hot_cache(void)
{
    char resp[2048];
    char detail[600];

    /* 1) first read through a freshly opened fd: must hit FUSE READ */
    if (ctrl_cmd("mark hot1", resp, sizeof resp) != 0) {
        result("hot.mark", 0, "ctrl mark failed");
        return;
    }
    int fd = open(LR_BASE "/hot.txt", O_RDONLY | O_CLOEXEC);
    int e = errno;
    int ok_read = fd >= 0 && fd_expect(fd, C_HOT, detail, sizeof detail);
    int rc1 = ctrl_cmd("since hot1", resp, sizeof resp);
    long reads1 = -1;
    if (rc1 == 0) resp_get_int(resp, "read", &reads1);
    result("hot.first_read", fd >= 0 && ok_read && reads1 >= 1,
           "open=%d/%d content=%d reads=%ld since=\"%s\"", fd, e, ok_read, reads1,
           rc1 == 0 ? resp : "ctrl-failed");

    /* 2) second read on the same open fd: served from the page cache, so the
     *    kernel must not send another FUSE READ */
    if (fd >= 0) {
        if (ctrl_cmd("mark hot2", resp, sizeof resp) != 0) {
            result("hot.second_read_cached", 0, "ctrl mark failed");
        } else {
            int ok2 = fd_expect(fd, C_HOT, detail, sizeof detail);
            int rc2 = ctrl_cmd("since hot2", resp, sizeof resp);
            long reads2 = -1;
            if (rc2 == 0) resp_get_int(resp, "read", &reads2);
            result("hot.second_read_cached", ok2 && reads2 == 0,
                   "content=%d reads=%ld since=\"%s\"", ok2, reads2,
                   rc2 == 0 ? resp : "ctrl-failed");
        }
        close(fd);
    } else {
        result("hot.second_read_cached", 0, "no fd");
    }

    /* 3) closing and opening again invalidates the page cache (server returns
     *    open_flags=0, no FOPEN_KEEP_CACHE), so the kernel asks FUSE again */
    if (ctrl_cmd("mark hot3", resp, sizeof resp) != 0) {
        result("hot.reopen_rereads", 0, "ctrl mark failed");
    } else {
        int fd3 = open(LR_BASE "/hot.txt", O_RDONLY | O_CLOEXEC);
        int e3 = errno;
        int ok3 = fd3 >= 0 && fd_expect(fd3, C_HOT, detail, sizeof detail);
        if (fd3 >= 0) close(fd3);
        int rc3 = ctrl_cmd("since hot3", resp, sizeof resp);
        long reads3 = -1;
        if (rc3 == 0) resp_get_int(resp, "read", &reads3);
        result("hot.reopen_rereads", fd3 >= 0 && ok3 && reads3 >= 1,
               "open=%d/%d content=%d reads=%ld since=\"%s\"", fd3, e3, ok3, reads3,
               rc3 == 0 ? resp : "ctrl-failed");
    }
}

/* Reads "key=<token>" from a whitespace separated reply string. */
static int resp_get_str(const char *resp, const char *key, char *out, size_t cap)
{
    size_t klen = strlen(key);
    const char *p = resp;
    while (*p) {
        while (*p == ' ') p++;
        if (strncmp(p, key, klen) == 0 && p[klen] == '=') {
            const char *v = p + klen + 1;
            size_t n = 0;
            while (v[n] && v[n] != ' ' && n + 1 < cap) {
                out[n] = v[n];
                n++;
            }
            out[n] = 0;
            return 0;
        }
        while (*p && *p != ' ') p++;
    }
    return -1;
}

static int parse_ctrl_ok(const char *resp, const char *what, char *detail, size_t dcap)
{
    if (strncmp(resp, "ok", 2) != 0) {
        snprintf(detail, dcap, "%s ctrl failed: %.200s", what, resp);
        return 0;
    }
    return 1;
}

static void phase_aba(void)
{
    char resp[2048];
    char detail[600];
    char names[MAX_NAMES][128];
    int count;

    /* Initial generation info. */
    long gen_initial = -1;
    char digest_initial[128] = "";
    if (ctrl_cmd("info", resp, sizeof resp) != 0 ||
        !parse_ctrl_ok(resp, "info", detail, sizeof detail)) {
        result("aba.info", 0, "%s", resp[0] ? resp : "ctrl failed");
        return;
    }
    resp_get_int(resp, "gen", &gen_initial);
    resp_get_str(resp, "digest", digest_initial, sizeof digest_initial);
    result("aba.info", gen_initial > 0 && strlen(digest_initial) == 64,
           "gen=%ld digest=%.20s...", gen_initial, digest_initial);

    /* Open hello.txt in generation A and keep the fd for the whole phase. */
    int fd_old = open(LR_BASE "/hello.txt", O_RDONLY | O_CLOEXEC);
    int e_old = errno;
    int ok_open_a = fd_old >= 0 && fd_expect(fd_old, C_HELLO_A, detail, sizeof detail);
    result("aba.a.open", ok_open_a, "open=%d/%d %s", fd_old, e_old, detail);

    /* --- switch to generation B (hello.txt changed, files added/removed) --- */
    long gen_b = -1;
    char digest_b[128] = "";
    if (ctrl_cmd("switch genB", resp, sizeof resp) != 0 ||
        !parse_ctrl_ok(resp, "switch genB", detail, sizeof detail)) {
        result("aba.switch.genb", 0, "%s", resp[0] ? resp : "ctrl failed");
        return;
    }
    resp_get_int(resp, "gen", &gen_b);
    resp_get_str(resp, "digest", digest_b, sizeof digest_b);
    result("aba.switch.genb",
           gen_b > gen_initial && strcmp(digest_b, digest_initial) != 0 &&
               strlen(digest_b) == 64,
           "gen=%ld (was %ld) digest=%.20s...", gen_b, gen_initial, digest_b);

    /* New path opens resolve in generation B. */
    int fd_b = open(LR_BASE "/hello.txt", O_RDONLY | O_CLOEXEC);
    int e_b = errno;
    int ok_b = fd_b >= 0 && fd_expect(fd_b, C_HELLO_B, detail, sizeof detail);
    {
        struct stat st;
        int sz_ok = fd_b >= 0 && fstat(fd_b, &st) == 0 && st.st_size == 18;
        result("aba.genb.new_open", ok_b && sz_ok, "open=%d/%d %s size18=%d",
               fd_b, e_b, detail, sz_ok);
    }

    /* The old fd still reads generation A content and keeps its old size. */
    {
        int ok = fd_old >= 0 && fd_expect(fd_old, C_HELLO_A, detail, sizeof detail);
        struct stat st;
        int st_ok = fd_old >= 0 && fstat(fd_old, &st) == 0 && st.st_size == 15;
        result("aba.genb.old_fd_content", ok && st_ok, "%s old_size15=%d", detail, st_ok);
    }

    /* stat by path sees generation B. */
    {
        struct stat st;
        int rc = stat(LR_BASE "/hello.txt", &st);
        result("aba.genb.stat_path", rc == 0 && st.st_size == 18,
               "rc=%d size=%lld errno=%d", rc, (long long)st.st_size, errno);
    }

    /* Listing and negative lookups follow generation B. */
    count = list_names(LR_BASE, names, MAX_NAMES);
    if (count < 0) {
        result("aba.genb.listing", 0, "opendir errno=%d", -count);
    } else {
        char joined[400];
        names_join(names, count, joined, sizeof joined);
        int ok = names_have(names, count, "only-in-B.txt") &&
                 !names_have(names, count, "only-in-A.txt") &&
                 names_have(names, count, "hello.txt");
        result("aba.genb.listing", ok, "n=%d names=%.300s", count, joined);
    }
    result("aba.genb.only_b", read_expect(LR_BASE "/only-in-B.txt", C_ONLY_B,
                                           detail, sizeof detail), "%s", detail);
    {
        struct stat st;
        errno = 0;
        int rc = stat(LR_BASE "/only-in-A.txt", &st);
        int e = errno;
        result("aba.genb.only_a_gone", rc == -1 && e == ENOENT, "rc=%d errno=%d", rc, e);
    }
    {
        int ok = read_expect(LR_BASE "/spec/extra.txt", C_EXTRA, detail, sizeof detail);
        result("aba.genb.docs_extra", ok, "%s", detail);
    }

    /* --- ABA: publish a third generation whose manifest equals generation A --- */
    long gen_aba = -1;
    char digest_aba[128] = "";
    if (ctrl_cmd("switch genA2", resp, sizeof resp) != 0 ||
        !parse_ctrl_ok(resp, "switch genA2", detail, sizeof detail)) {
        result("aba.switch.gena2", 0, "%s", resp[0] ? resp : "ctrl failed");
        return;
    }
    resp_get_int(resp, "gen", &gen_aba);
    resp_get_str(resp, "digest", digest_aba, sizeof digest_aba);
    result("aba.switch.gena2.aba",
           gen_aba > gen_b && gen_aba != gen_initial &&
               strcmp(digest_aba, digest_initial) == 0,
           "gen=%ld digest=%.20s... same_digest_as_initial=%d", gen_aba, digest_aba,
           strcmp(digest_aba, digest_initial) == 0);

    /* New path open resolves through the new generation id (new node ids). */
    int fd_a2 = open(LR_BASE "/hello.txt", O_RDONLY | O_CLOEXEC);
    int e_a2 = errno;
    {
        int ok = fd_a2 >= 0 && fd_expect(fd_a2, C_HELLO_A, detail, sizeof detail);
        result("aba.aba.new_open", ok, "open=%d/%d %s", fd_a2, e_a2, detail);
    }

    /* Old handles keep their own generations across the ABA switch. */
    result("aba.aba.old_fd_b", fd_b >= 0 && fd_expect(fd_b, C_HELLO_B, detail, sizeof detail),
           "%s", detail);
    result("aba.aba.old_fd_a", fd_old >= 0 && fd_expect(fd_old, C_HELLO_A, detail, sizeof detail),
           "%s", detail);
    {
        struct stat st1, st2;
        int ok1 = fd_b >= 0 && fstat(fd_b, &st1) == 0 && st1.st_size == 18;
        int ok2 = fd_old >= 0 && fstat(fd_old, &st2) == 0 && st2.st_size == 15;
        result("aba.aba.old_fd_fstat", ok1 && ok2, "fd_b_size18=%d fd_old_size15=%d",
               ok1, ok2);
    }

    count = list_names(LR_BASE, names, MAX_NAMES);
    if (count < 0) {
        result("aba.aba.listing", 0, "opendir errno=%d", -count);
    } else {
        char joined[400];
        names_join(names, count, joined, sizeof joined);
        int ok = names_have(names, count, "only-in-A.txt") &&
                 !names_have(names, count, "only-in-B.txt");
        result("aba.aba.listing", ok, "n=%d names=%.300s", count, joined);
    }

    /* --- publish generation A again under yet another generation id --- */
    long gen_a3 = -1;
    char digest_a3[128] = "";
    if (ctrl_cmd("switch genA", resp, sizeof resp) != 0 ||
        !parse_ctrl_ok(resp, "switch genA", detail, sizeof detail)) {
        result("aba.switch.gena3", 0, "%s", resp[0] ? resp : "ctrl failed");
    } else {
        resp_get_int(resp, "gen", &gen_a3);
        resp_get_str(resp, "digest", digest_a3, sizeof digest_a3);
        result("aba.switch.gena3",
               gen_a3 > gen_aba && strcmp(digest_a3, digest_aba) == 0,
               "gen=%ld digest=%.20s...", gen_a3, digest_a3);
        int fd_a3 = open(LR_BASE "/hello.txt", O_RDONLY | O_CLOEXEC);
        int e_a3 = errno;
        int ok = fd_a3 >= 0 && fd_expect(fd_a3, C_HELLO_A, detail, sizeof detail);
        if (fd_a3 >= 0) {
            struct stat st;
            ok = ok && fstat(fd_a3, &st) == 0 && st.st_size == 15;
            close(fd_a3);
        }
        result("aba.gena3.new_open", ok, "open=%d/%d %s", fd_a3, e_a3, detail);
        /* Old handle from the ABA generation is now stale too. */
        struct stat st;
        int st_ok = fd_a2 >= 0 && fstat(fd_a2, &st) == 0 && st.st_size == 15;
        result("aba.gena3.old_fd_a2_fstat", st_ok, "size15=%d", st_ok);
    }

    if (fd_old >= 0) close(fd_old);
    if (fd_b >= 0) close(fd_b);
    if (fd_a2 >= 0) close(fd_a2);
}

int main(void)
{
    (void)signal(SIGPIPE, SIG_IGN);

    if (ensure_node("/dev/port", S_IFCHR | 0600, makedev(1, 4)) != 0) {
        return 2;
    }
    g_port_fd = open("/dev/port", O_RDWR | O_SYNC);
    if (g_port_fd < 0) return 2;

    g_tty_fd = open("/dev/ttyS0", O_RDWR | O_NOCTTY | O_NONBLOCK);
    if (g_tty_fd < 0) {
        log_line("open /dev/ttyS0 failed errno=%d", errno);
        return 2;
    }
    struct termios tio;
    if (tcgetattr(g_tty_fd, &tio) == 0) {
        cfmakeraw(&tio);
        tio.c_cc[VMIN] = 0;
        tio.c_cc[VTIME] = 0;
        tcsetattr(g_tty_fd, TCSANOW, &tio);
    }

    /* Let task-init's queued ttyS0 output ("CHRIX_READY") drain before we
     * write straight to the UART through /dev/port; otherwise the tty xmit
     * queue and our direct port writes can interleave and split the first
     * frame's magic bytes. */
    usleep(200 * 1000);

    const char *hello = "fuse-guest/1";
    tx_frame(FP_HELLO, hello, (uint32_t)strlen(hello));

    pthread_t rx;
    if (pthread_create(&rx, NULL, rx_thread, NULL) != 0) {
        log_line("cannot start rx thread");
        return 2;
    }

    char detail[600];

    /* --- FUSE mount --- */
    if (open_fuse_and_mount(detail, sizeof detail) != 0) {
        result("setup.fuse_mount", 0, "%s", detail);
        tx_frame(FP_BYE, "abort", 5);
        return 1;
    }
    result("setup.fuse_mount", 1, "fuse mounted at /mnt/cas fd=%d", g_fuse_fd);

    pthread_t pump;
    if (pthread_create(&pump, NULL, fuse_pump_thread, NULL) != 0) {
        result("setup.pump_thread", 0, "pthread_create failed");
        tx_frame(FP_BYE, "abort", 5);
        return 1;
    }
    result("setup.pump_thread", 1, "fuse pump started");

    /* --- FUSE direct phase --- */
    phase_fuse_direct();

    /* --- overlay module + mount + phase --- */
    if (load_overlay_module(detail, sizeof detail) != 0) {
        result("setup.overlay_module", 0, "%s", detail);
    } else {
        result("setup.overlay_module", 1, "%s", detail);
        if (mount_overlay(detail, sizeof detail) != 0) {
            result("setup.overlay_mount", 0, "%s", detail);
        } else {
            result("setup.overlay_mount", 1, "overlay mounted at /run/merged");
            phase_overlay();
        }
    }

    /* --- hot cache phase --- */
    phase_hot_cache();

    /* --- generation switch / ABA / old-handle phase --- */
    phase_aba();

    /* --- final teardown --- */
    int urc = umount2("/mnt/cas", 0);
    int ue = errno;
    result("fuse.umount", urc == 0, "rc=%d errno=%d", urc, ue);
    g_pump_enabled = 0;
    g_stop = 1;

    char bye[128];
    snprintf(bye, sizeof bye, "results=%d failed=%d", g_results, g_failures);
    tx_frame(FP_BYE, bye, (uint32_t)strlen(bye));

    usleep(200 * 1000);
    if (g_fuse_fd >= 0) close(g_fuse_fd);
    return g_failures == 0 ? 0 : 1;
}
