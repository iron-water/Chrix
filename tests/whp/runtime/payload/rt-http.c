// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * rt-http - tiny loopback HTTP/1.1 service for the Chrix WHP runtime test image.
 *
 * It is the in-guest "real service" that every runtime probe (dotnet, node,
 * python, bash) talks to over 127.0.0.1.  The service binds one fixed loopback
 * port per guest, reports real build/version/clock facts and keeps a small
 * in-memory ledger of the facts the runtimes POST back.
 *
 * Endpoints (all Connection: close):
 *   GET  /healthz        service/guest/token/nonce/port/clock snapshot
 *   GET  /version        plain text "rt-http <version> build=<build>"
 *   GET  /clock          CLOCK_MONOTONIC / CLOCK_BOOTTIME / CLOCK_REALTIME
 *   GET  /facts          JSON ledger of accepted facts
 *   POST /fact/<name>    body must name this guest's guest/token/nonce
 *
 * A POST whose body names a different guest/token/nonce is rejected with 409
 * ("cross-talk"): the ledger can never hold another guest's marker.
 *
 * Build:  cc -std=c17 -O2 -static -fno-pie -no-pie -Wl,--build-id=none \
 *             -DRT_HTTP_BUILD='"<marker>"' -o rt-http rt-http.c
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#ifndef RT_HTTP_VERSION
#define RT_HTTP_VERSION "1.0.0"
#endif
#ifndef RT_HTTP_BUILD
#define RT_HTTP_BUILD "dev"
#endif

#define REQ_MAX 16384
#define BODY_MAX 4096
#define FACT_MAX 24
#define FACT_BODY_MAX 2048
#define NAME_MAX_LEN 24
#define ID_MAX_LEN 80

struct fact {
    char name[NAME_MAX_LEN + 1];
    char body[FACT_BODY_MAX + 1];
    size_t len;
};

static char g_guest[ID_MAX_LEN + 1];
static char g_token[ID_MAX_LEN + 1];
static char g_nonce[ID_MAX_LEN + 1];
static int g_port;
static struct fact g_facts[FACT_MAX];
static int g_fact_count;

static uint64_t ts_to_ms(const struct timespec *ts)
{
    return (uint64_t)ts->tv_sec * 1000u + (uint64_t)ts->tv_nsec / 1000000u;
}

static uint64_t mono_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return ts_to_ms(&ts);
}

static uint64_t boot_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_BOOTTIME, &ts) != 0) return 0;
    return ts_to_ms(&ts);
}

static uint64_t real_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return 0;
    return ts_to_ms(&ts);
}

static uint64_t mono_res_ns(void)
{
    struct timespec ts;
    if (clock_getres(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}

/* Identifiers come from the kernel command line; accept a conservative set. */
static int valid_id(const char *s, size_t max_len)
{
    size_t n = 0;
    if (!s || !*s) return 0;
    for (const char *p = s; *p; p++, n++) {
        unsigned char c = (unsigned char)*p;
        if (n >= max_len) return 0;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'))
            return 0;
    }
    return 1;
}

static int valid_name(const char *s)
{
    size_t n = 0;
    if (!s || !*s) return 0;
    for (const char *p = s; *p; p++, n++) {
        unsigned char c = (unsigned char)*p;
        if (n >= NAME_MAX_LEN) return 0;
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-'))
            return 0;
    }
    return 1;
}

static size_t json_escape(const char *src, char *dst, size_t cap)
{
    size_t o = 0;
    for (const unsigned char *p = (const unsigned char *)src; *p; p++) {
        unsigned char c = *p;
        const char *esc = NULL;
        char tmp[8];
        if (c == '"') esc = "\\\"";
        else if (c == '\\') esc = "\\\\";
        else if (c == '\n') esc = "\\n";
        else if (c == '\r') esc = "\\r";
        else if (c == '\t') esc = "\\t";
        else if (c < 0x20) {
            snprintf(tmp, sizeof(tmp), "\\u%04x", (unsigned)c);
            esc = tmp;
        }
        if (esc) {
            size_t el = strlen(esc);
            if (o + el >= cap) break;
            memcpy(dst + o, esc, el);
            o += el;
        } else {
            if (o + 1 >= cap) break;
            dst[o++] = (char)c;
        }
    }
    dst[o] = '\0';
    return o;
}

static void send_all(int fd, const char *data, size_t len)
{
    size_t off = 0;
    while (off < len) {
        ssize_t n = send(fd, data + off, len - off, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return;
        }
        if (n == 0) return;
        off += (size_t)n;
    }
}

static void respond(int fd, int status, const char *reason, const char *ctype,
                    const char *body, size_t blen)
{
    char head[512];
    int n = snprintf(head, sizeof(head),
                     "HTTP/1.1 %d %s\r\n"
                     "Content-Type: %s\r\n"
                     "Content-Length: %zu\r\n"
                     "Cache-Control: no-store\r\n"
                     "Connection: close\r\n\r\n",
                     status, reason, ctype, blen);
    if (n <= 0 || (size_t)n >= sizeof(head)) return;
    send_all(fd, head, (size_t)n);
    if (blen > 0) send_all(fd, body, blen);
}

static void respond_json(int fd, int status, const char *reason, const char *body)
{
    respond(fd, status, reason, "application/json", body, strlen(body));
}

static int contains_quoted(const char *body, size_t body_len, const char *key,
                           const char *value)
{
    /* Search for "key":"value" inside a NUL-terminated body. */
    char needle[ID_MAX_LEN * 2 + 32];
    int n = snprintf(needle, sizeof(needle), "\"%s\":\"%s\"", key, value);
    if (n <= 0 || (size_t)n >= sizeof(needle)) return 0;
    if (body_len < (size_t)n) return 0;
    for (size_t i = 0; i + (size_t)n <= body_len; i++) {
        if (memcmp(body + i, needle, (size_t)n) == 0) return 1;
    }
    return 0;
}

static void handle_healthz(int fd)
{
    char esc_guest[ID_MAX_LEN * 2 + 1], esc_token[ID_MAX_LEN * 2 + 1],
        esc_nonce[ID_MAX_LEN * 2 + 1];
    char body[2048];
    uint64_t rms = real_ms();
    json_escape(g_guest, esc_guest, sizeof(esc_guest));
    json_escape(g_token, esc_token, sizeof(esc_token));
    json_escape(g_nonce, esc_nonce, sizeof(esc_nonce));
    snprintf(body, sizeof(body),
             "{\"ok\":true,\"service\":\"rt-http\",\"version\":\"%s\",\"build\":\"%s\","
             "\"guest\":\"%s\",\"token\":\"%s\",\"nonce\":\"%s\",\"pid\":%ld,"
             "\"port\":%d,\"addr\":\"127.0.0.1\",\"mono_ms\":%llu,\"boot_ms\":%llu,"
             "\"real_ms\":%llu,\"real_s\":%llu,\"mono_res_ns\":%llu}",
             RT_HTTP_VERSION, RT_HTTP_BUILD, esc_guest, esc_token, esc_nonce,
             (long)getpid(), g_port, (unsigned long long)mono_ms(),
             (unsigned long long)boot_ms(), (unsigned long long)rms,
             (unsigned long long)(rms / 1000u),
             (unsigned long long)mono_res_ns());
    respond_json(fd, 200, "OK", body);
}

static void handle_version(int fd)
{
    char body[256];
    int n = snprintf(body, sizeof(body), "rt-http %s build=%s\n",
                     RT_HTTP_VERSION, RT_HTTP_BUILD);
    if (n <= 0) return;
    respond(fd, 200, "OK", "text/plain; charset=utf-8", body, (size_t)n);
}

static void handle_clock(int fd)
{
    char body[512];
    uint64_t rms = real_ms();
    snprintf(body, sizeof(body),
             "{\"mono_ms\":%llu,\"boot_ms\":%llu,\"real_ms\":%llu,\"real_s\":%llu,"
             "\"mono_res_ns\":%llu}",
             (unsigned long long)mono_ms(), (unsigned long long)boot_ms(),
             (unsigned long long)rms, (unsigned long long)(rms / 1000u),
             (unsigned long long)mono_res_ns());
    respond_json(fd, 200, "OK", body);
}

static void handle_facts(int fd)
{
    size_t cap = 512 + (size_t)FACT_MAX * (FACT_BODY_MAX + NAME_MAX_LEN + 16);
    char *body = malloc(cap);
    if (!body) {
        respond_json(fd, 500, "Internal Server Error", "{\"error\":\"oom\"}");
        return;
    }
    size_t off = 0;
    int n = snprintf(body + off, cap - off,
                     "{\"guest\":\"%s\",\"token\":\"%s\",\"nonce\":\"%s\",\"port\":%d,"
                     "\"count\":%d,\"facts\":{",
                     g_guest, g_token, g_nonce, g_port, g_fact_count);
    if (n > 0) off += (size_t)n;
    for (int i = 0; i < g_fact_count && off < cap; i++) {
        n = snprintf(body + off, cap - off, "%s\"%s\":%s",
                     i ? "," : "", g_facts[i].name, g_facts[i].body);
        if (n > 0) off += (size_t)n;
    }
    n = snprintf(body + off, cap - off, "}}");
    if (n > 0) off += (size_t)n;
    respond_json(fd, 200, "OK", body);
    free(body);
}

static void handle_post_fact(int fd, const char *name, const char *body, size_t body_len)
{
    char out[512];
    if (!valid_name(name)) {
        respond_json(fd, 400, "Bad Request", "{\"accepted\":false,\"error\":\"bad-name\"}");
        return;
    }
    if (body_len < 2 || body[0] != '{' || body[body_len - 1] != '}') {
        respond_json(fd, 400, "Bad Request", "{\"accepted\":false,\"error\":\"not-object\"}");
        return;
    }
    if (!contains_quoted(body, body_len, "guest", g_guest) ||
        !contains_quoted(body, body_len, "token", g_token) ||
        !contains_quoted(body, body_len, "nonce", g_nonce)) {
        respond_json(fd, 409, "Conflict",
                     "{\"accepted\":false,\"error\":\"cross-talk\"}");
        return;
    }
    for (int i = 0; i < g_fact_count; i++) {
        if (strcmp(g_facts[i].name, name) == 0) {
            snprintf(out, sizeof(out),
                     "{\"accepted\":false,\"error\":\"duplicate\",\"component\":\"%s\"}",
                     name);
            respond_json(fd, 409, "Conflict", out);
            return;
        }
    }
    if (g_fact_count >= FACT_MAX) {
        respond_json(fd, 507, "Insufficient Storage",
                     "{\"accepted\":false,\"error\":\"ledger-full\"}");
        return;
    }
    struct fact *f = &g_facts[g_fact_count];
    memcpy(f->name, name, strlen(name) + 1);
    memcpy(f->body, body, body_len);
    f->body[body_len] = '\0';
    f->len = body_len;
    g_fact_count++;
    snprintf(out, sizeof(out),
             "{\"accepted\":true,\"component\":\"%s\",\"guest\":\"%s\",\"count\":%d}",
             name, g_guest, g_fact_count);
    respond_json(fd, 200, "OK", out);
}

static void handle_client(int fd)
{
    static char buf[REQ_MAX + 1];
    size_t len = 0;
    size_t header_len = 0;
    size_t content_len = 0;
    int have_header = 0;

    struct timeval tv;
    tv.tv_sec = 10;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    for (;;) {
        if (!have_header && len >= REQ_MAX) {
            respond_json(fd, 431, "Request Header Fields Too Large",
                         "{\"error\":\"request-too-large\"}");
            return;
        }
        ssize_t n = recv(fd, buf + len, REQ_MAX - len, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return;
        }
        if (n == 0) return; /* closed before a complete request */
        len += (size_t)n;
        buf[len] = '\0';
        if (!have_header) {
            char *end = memmem(buf, len, "\r\n\r\n", 4);
            if (!end) continue;
            header_len = (size_t)(end - buf) + 4;
            /* Locate Content-Length among the header lines. */
            content_len = 0;
            const char *line = buf;
            while (line < end) {
                /* end points at the CR of the terminating CRLFCRLF, so include
                 * those two bytes when looking for the last header line's CRLF. */
                const char *eol = memmem(line, (size_t)(end - line) + 2, "\r\n", 2);
                if (!eol) break;
                size_t ll = (size_t)(eol - line);
                if (ll > 15 && strncasecmp(line, "Content-Length:", 15) == 0) {
                    const char *v = line + 15;
                    while (v < eol && (*v == ' ' || *v == '\t')) v++;
                    long cl = 0;
                    while (v < eol && *v >= '0' && *v <= '9') {
                        cl = cl * 10 + (*v - '0');
                        if (cl > REQ_MAX) break;
                        v++;
                    }
                    if (cl < 0) cl = 0;
                    content_len = (size_t)cl;
                }
                line = eol + 2;
            }
            if (header_len + content_len > REQ_MAX) {
                respond_json(fd, 413, "Payload Too Large", "{\"error\":\"too-large\"}");
                return;
            }
            if (content_len > BODY_MAX) {
                respond_json(fd, 413, "Payload Too Large", "{\"error\":\"body-too-large\"}");
                return;
            }
            have_header = 1;
        }
        if (have_header && len >= header_len + content_len) break;
    }

    /* Request line: METHOD SP PATH SP VERSION */
    const char *eol = memmem(buf, header_len, "\r\n", 2);
    if (!eol) {
        respond_json(fd, 400, "Bad Request", "{\"error\":\"bad-request\"}");
        return;
    }
    size_t rl = (size_t)(eol - buf);
    const char *sp1 = memchr(buf, ' ', rl);
    if (!sp1) {
        respond_json(fd, 400, "Bad Request", "{\"error\":\"bad-request\"}");
        return;
    }
    size_t mlen = (size_t)(sp1 - buf);
    const char *p0 = sp1 + 1;
    const char *sp2 = memchr(p0, ' ', (size_t)(eol - p0));
    if (!sp2) {
        respond_json(fd, 400, "Bad Request", "{\"error\":\"bad-request\"}");
        return;
    }
    size_t plen = (size_t)(sp2 - p0);
    if (mlen == 0 || mlen >= 16 || plen == 0 || plen >= 256) {
        respond_json(fd, 400, "Bad Request", "{\"error\":\"bad-request\"}");
        return;
    }
    char method[16], path[256];
    memcpy(method, buf, mlen);
    method[mlen] = '\0';
    memcpy(path, p0, plen);
    path[plen] = '\0';
    char *q = strchr(path, '?');
    if (q) *q = '\0';

    char *body = buf + header_len;
    body[content_len] = '\0';

    if (strcmp(path, "/healthz") == 0 && strcmp(method, "GET") == 0) {
        handle_healthz(fd);
    } else if (strcmp(path, "/version") == 0 && strcmp(method, "GET") == 0) {
        handle_version(fd);
    } else if (strcmp(path, "/clock") == 0 && strcmp(method, "GET") == 0) {
        handle_clock(fd);
    } else if (strcmp(path, "/facts") == 0 && strcmp(method, "GET") == 0) {
        handle_facts(fd);
    } else if (strncmp(path, "/fact/", 6) == 0 && strcmp(method, "POST") == 0) {
        handle_post_fact(fd, path + 6, body, content_len);
    } else {
        respond_json(fd, 404, "Not Found", "{\"error\":\"not-found\"}");
    }
}

static int write_ready_file(const char *path)
{
    FILE *f = fopen(path, "w");
    if (!f) return -1;
    if (fprintf(f, "ready port=%d pid=%ld\n", g_port, (long)getpid()) < 0) {
        fclose(f);
        return -1;
    }
    return fclose(f);
}

/* The initramfs guest has no ip/ifconfig; bring the loopback device up here so
 * 127.0.0.1 is reachable for every probe. */
static int ensure_loopback_up(void)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "lo");
    if (ioctl(fd, SIOCGIFFLAGS, &ifr) != 0) {
        close(fd);
        return -1;
    }
    ifr.ifr_flags = (short)(ifr.ifr_flags | IFF_UP | IFF_RUNNING);
    int rc = ioctl(fd, SIOCSIFFLAGS, &ifr);
    close(fd);
    return rc;
}

static int parse_port(const char *text, int *out)
{
    if (!text || !*text) return 0;
    long v = 0;
    for (const char *p = text; *p; p++) {
        if (*p < '0' || *p > '9') return 0;
        v = v * 10 + (*p - '0');
        if (v > 65535) return 0;
    }
    if (v < 1) return 0;
    *out = (int)v;
    return 1;
}

static void usage(FILE *stream)
{
    fprintf(stream,
            "rt-http - loopback HTTP/1.1 service for the Chrix WHP runtime image\n"
            "usage: rt-http --port N --guest ID --token TOK --nonce NONCE "
            "[--ready-file PATH]\n"
            "       rt-http --version\n");
}

int main(int argc, char **argv)
{
    const char *port_text = NULL;
    const char *ready_file = NULL;
    int show_version = 0;
    int show_help = 0;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--version") == 0) {
            show_version = 1;
        } else if (strcmp(a, "--help") == 0 || strcmp(a, "-h") == 0) {
            show_help = 1;
        } else if (strcmp(a, "--port") == 0 && i + 1 < argc) {
            port_text = argv[++i];
        } else if (strcmp(a, "--guest") == 0 && i + 1 < argc) {
            if (!valid_id(argv[i + 1], ID_MAX_LEN)) {
                fprintf(stderr, "rt-http: invalid --guest\n");
                return 2;
            }
            snprintf(g_guest, sizeof(g_guest), "%s", argv[++i]);
        } else if (strcmp(a, "--token") == 0 && i + 1 < argc) {
            if (!valid_id(argv[i + 1], ID_MAX_LEN)) {
                fprintf(stderr, "rt-http: invalid --token\n");
                return 2;
            }
            snprintf(g_token, sizeof(g_token), "%s", argv[++i]);
        } else if (strcmp(a, "--nonce") == 0 && i + 1 < argc) {
            if (!valid_id(argv[i + 1], ID_MAX_LEN)) {
                fprintf(stderr, "rt-http: invalid --nonce\n");
                return 2;
            }
            snprintf(g_nonce, sizeof(g_nonce), "%s", argv[++i]);
        } else if (strcmp(a, "--ready-file") == 0 && i + 1 < argc) {
            ready_file = argv[++i];
        } else {
            fprintf(stderr, "rt-http: unknown or incomplete option: %s\n", a);
            usage(stderr);
            return 2;
        }
    }

    if (show_help) {
        usage(stdout);
        return 0;
    }
    if (show_version) {
        printf("rt-http %s build=%s\n", RT_HTTP_VERSION, RT_HTTP_BUILD);
        return 0;
    }
    if (!parse_port(port_text, &g_port) || !g_guest[0] || !g_token[0] || !g_nonce[0]) {
        fprintf(stderr, "rt-http: --port, --guest, --token and --nonce are required\n");
        usage(stderr);
        return 2;
    }

    signal(SIGPIPE, SIG_IGN);
    if (ensure_loopback_up() != 0)
        fprintf(stderr, "rt-http: warning: cannot bring up loopback: %s\n", strerror(errno));

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        fprintf(stderr, "rt-http: socket: %s\n", strerror(errno));
        return 3;
    }
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)g_port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        fprintf(stderr, "rt-http: bind 127.0.0.1:%d: %s\n", g_port, strerror(errno));
        close(fd);
        return 3;
    }
    if (listen(fd, 16) != 0) {
        fprintf(stderr, "rt-http: listen: %s\n", strerror(errno));
        close(fd);
        return 3;
    }
    socklen_t alen = sizeof(addr);
    if (getsockname(fd, (struct sockaddr *)&addr, &alen) == 0)
        g_port = (int)ntohs(addr.sin_port);

    if (ready_file && write_ready_file(ready_file) != 0) {
        fprintf(stderr, "rt-http: cannot write ready file %s: %s\n", ready_file,
                strerror(errno));
        close(fd);
        return 3;
    }

    for (;;) {
        struct sockaddr_in peer;
        socklen_t plen = sizeof(peer);
        int c = accept(fd, (struct sockaddr *)&peer, &plen);
        if (c < 0) {
            if (errno == EINTR) continue;
            if (errno == ECONNABORTED) continue;
            break;
        }
        handle_client(c);
        close(c);
    }
    close(fd);
    return 0;
}
