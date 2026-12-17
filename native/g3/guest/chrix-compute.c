/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Guest-side CLI and local loopback/Unix-socket relay for F3.4 Controlled Host Compute Bridge
 * (vsock port 4043) and high-speed binary ShmStore exchange (vsock port 4042 "CSHM").
 *
 * Subcommands:
 *   chrix-compute list
 *   chrix-compute relay --endpoint NAME [--listen 127.0.0.1:PORT] [--unix /run/chrix-compute/NAME.sock] [--timeout SEC] [--ready-file PATH]
 *   chrix-compute shm-invoke --endpoint NAME --path /v1/tensor --in-file IN --out-file OUT
 *                            [--method POST] [--in-region R] [--out-region R] [--out-max-bytes N]
 *                            [--content-type CT] [--meta M] [--timeout-ms MS]
 *   chrix-compute shm-put REGION FILE
 *   chrix-compute shm-get REGION OFFSET LEN FILE
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/vm_sockets.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#define SHM_PORT            4042U
#define COMPUTE_PORT        4043U
#define MAX_FRAME           (256 * 1024 - 8)
#define MAX_STREAM_CHUNK    49152U
#define MAX_SHM_BIN_CHUNK   (192U * 1024U)
#define MAX_SHM_REGION      (4U * 1024U * 1024U)
#define MAX_RELAY_CLIENTS   16

static volatile sig_atomic_t g_stop = 0;

static void on_sig(int sig) {
    (void)sig;
    g_stop = 1;
}

static uint32_t get_u32_le(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int32_t get_i32_le(const unsigned char *p) {
    return (int32_t)get_u32_le(p);
}

static int64_t get_i64_le(const unsigned char *p) {
    uint64_t lo = get_u32_le(p);
    uint64_t hi = get_u32_le(p + 4);
    return (int64_t)(lo | (hi << 32));
}

static void put_u32_le(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v & 0xffU);
    p[1] = (unsigned char)((v >> 8) & 0xffU);
    p[2] = (unsigned char)((v >> 16) & 0xffU);
    p[3] = (unsigned char)((v >> 24) & 0xffU);
}

static int rw_all(int fd, void *buf, size_t n, int wr) {
    unsigned char *p = (unsigned char *)buf;
    while (n > 0) {
        ssize_t k = wr ? write(fd, p, n) : read(fd, p, n);
        if (k < 0 && errno == EINTR) {
            if (g_stop) return -1;
            continue;
        }
        if (k <= 0) return -1;
        p += (size_t)k;
        n -= (size_t)k;
    }
    return 0;
}

static int vsock_connect_port(uint32_t port) {
    int s = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0) return -1;
    struct sockaddr_vm sa;
    memset(&sa, 0, sizeof(sa));
    sa.svm_family = AF_VSOCK;
    sa.svm_cid = VMADDR_CID_HOST;
    sa.svm_port = port;
    if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        int e = errno;
        close(s);
        errno = e;
        return -1;
    }
    return s;
}

static int vsock_rpc(int s, const void *req, uint32_t req_len, unsigned char *resp, uint32_t resp_cap, uint32_t *resp_len_out) {
    unsigned char hdr[4];
    put_u32_le(hdr, req_len);
    if (rw_all(s, hdr, 4, 1) != 0) return -1;
    if (req_len > 0 && rw_all(s, (void *)req, req_len, 1) != 0) return -1;
    if (rw_all(s, hdr, 4, 0) != 0) return -1;
    uint32_t rlen = get_u32_le(hdr);
    if (rlen == 0 || rlen > resp_cap) return -1;
    if (rw_all(s, resp, rlen, 0) != 0) return -1;
    *resp_len_out = rlen;
    return 0;
}

static int json_escape(const char *src, char *dst, size_t cap) {
    size_t o = 0;
    for (size_t i = 0; src && src[i]; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') {
            if (o + 2 >= cap) return -1;
            dst[o++] = '\\';
            dst[o++] = (char)c;
        } else if (c < 0x20U) {
            return -1;
        } else {
            if (o + 1 >= cap) return -1;
            dst[o++] = (char)c;
        }
    }
    dst[o] = 0;
    return 0;
}

static int json_find_str(const char *json, const char *key, char *out, size_t cap) {
    char pat[128];
    snprintf(pat, sizeof(pat), "\"%s\":\"", key);
    const char *p = strstr(json, pat);
    if (!p) return 0;
    p += strlen(pat);
    size_t o = 0;
    while (*p && *p != '"' && o + 1 < cap) {
        if (*p == '\\' && p[1]) p++;
        out[o++] = *p++;
    }
    out[o] = 0;
    return *p == '"';
}

static int json_find_i64(const char *json, const char *key, int64_t *val) {
    char pat[128];
    snprintf(pat, sizeof(pat), "\"%s\":", key);
    const char *p = strstr(json, pat);
    if (!p) return 0;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t') p++;
    char *end = NULL;
    long long v = strtoll(p, &end, 10);
    if (end == p) return 0;
    *val = (int64_t)v;
    return 1;
}

static int hex_to_bytes16(const char *hex, unsigned char out[16]) {
    if (!hex || strlen(hex) != 32) return -1;
    for (int i = 0; i < 16; i++) {
        int hi = hex[i * 2], lo = hex[i * 2 + 1];
        int a = (hi >= '0' && hi <= '9') ? hi - '0' : (hi >= 'a' && hi <= 'f') ? hi - 'a' + 10 : (hi >= 'A' && hi <= 'F') ? hi - 'A' + 10 : -1;
        int b = (lo >= '0' && lo <= '9') ? lo - '0' : (lo >= 'a' && lo <= 'f') ? lo - 'a' + 10 : (lo >= 'A' && lo <= 'F') ? lo - 'A' + 10 : -1;
        if (a < 0 || b < 0) return -1;
        out[i] = (unsigned char)((a << 4) | b);
    }
    return 0;
}

static int mkdir_parent(const char *path) {
    const char *slash = strrchr(path, '/');
    if (!slash || slash == path) return 0;
    char dir[256];
    size_t len = (size_t)(slash - path);
    if (len >= sizeof(dir)) return -1;
    memcpy(dir, path, len);
    dir[len] = 0;
    if (mkdir(dir, 0755) != 0 && errno != EEXIST) return -1;
    return 0;
}

/* ---------- Subcommand: list ---------- */
static int cmd_list(void) {
    static unsigned char resp[MAX_FRAME + 1];
    int s = vsock_connect_port(COMPUTE_PORT);
    if (s < 0) {
        fprintf(stderr, "chrix-compute: compute bridge unavailable (%s)\n", strerror(errno));
        return 13;
    }
    const char *req = "{\"Op\":\"list\"}";
    uint32_t rlen = 0;
    if (vsock_rpc(s, req, (uint32_t)strlen(req), resp, MAX_FRAME, &rlen) != 0) {
        fprintf(stderr, "chrix-compute: compute bridge closed or denied\n");
        close(s);
        return 13;
    }
    close(s);
    resp[rlen] = 0;
    if (!strstr((char *)resp, "\"ok\":true")) {
        fprintf(stderr, "%s\n", (char *)resp);
        int64_t ec = 13;
        (void)json_find_i64((char *)resp, "errno", &ec);
        return (int)ec;
    }
    printf("%s\n", (char *)resp);
    return 0;
}

/* ---------- Subcommand: relay ---------- */
struct relay_client {
    int fd;
    int active;
    int rd_closed_from_local;
    char handle_hex[33];
    unsigned char handle_bin[16];
};

static int set_nonblock(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0) return -1;
    return fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static int write_all_nonblock(int fd, const unsigned char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t k = send(fd, buf + off, len - off, MSG_NOSIGNAL);
        if (k > 0) {
            off += (size_t)k;
            continue;
        }
        if (k < 0 && errno == EINTR) {
            if (g_stop) return -1;
            continue;
        }
        if (k < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd pfd = { .fd = fd, .events = POLLOUT };
            int pr = poll(&pfd, 1, 1000);
            if (pr <= 0) return -1;
            continue;
        }
        return -1;
    }
    return 0;
}

static void relay_send_close(int vsock_fd, const char *handle_hex) {
    static unsigned char resp[4096];
    char req[160];
    snprintf(req, sizeof(req), "{\"Op\":\"close\",\"Handle\":\"%s\"}", handle_hex);
    uint32_t rlen = 0;
    (void)vsock_rpc(vsock_fd, req, (uint32_t)strlen(req), resp, sizeof(resp) - 1, &rlen);
}

static void close_client(struct relay_client *c, int vsock_fd, int notify_broker) {
    if (!c->active) return;
    if (notify_broker && vsock_fd >= 0 && c->handle_hex[0]) {
        relay_send_close(vsock_fd, c->handle_hex);
    }
    if (c->fd >= 0) close(c->fd);
    memset(c, 0, sizeof(*c));
    c->fd = -1;
}

static int bind_loopback_tcp(const char *spec) {
    const char *colon = strchr(spec, ':');
    if (!colon) return -1;
    size_t host_len = (size_t)(colon - spec);
    if (host_len != 9 || memcmp(spec, "127.0.0.1", 9) != 0) {
        fprintf(stderr, "chrix-compute relay: --listen must bind strictly to 127.0.0.1:PORT\n");
        return -1;
    }
    int port = atoi(colon + 1);
    if (port < 1 || port > 65535) return -1;
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, 16) != 0) {
        close(fd);
        return -1;
    }
    (void)set_nonblock(fd);
    return fd;
}

static int bind_unix_sock(const char *path) {
    if (!path || !path[0] || strlen(path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) return -1;
    if (mkdir_parent(path) != 0) return -1;
    (void)unlink(path);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, 16) != 0) {
        close(fd);
        return -1;
    }
    (void)chmod(path, 0666);
    (void)set_nonblock(fd);
    return fd;
}

static int cmd_relay(int argc, char **argv) {
    const char *endpoint = "default";
    const char *listen_spec = NULL;
    const char *unix_path = NULL;
    const char *ready_file = NULL;
    int timeout_sec = 0;

    for (int i = 2; i < argc; i++) {
        if (!strcmp(argv[i], "--endpoint") && i + 1 < argc) endpoint = argv[++i];
        else if (!strcmp(argv[i], "--listen") && i + 1 < argc) listen_spec = argv[++i];
        else if (!strcmp(argv[i], "--unix") && i + 1 < argc) unix_path = argv[++i];
        else if (!strcmp(argv[i], "--timeout") && i + 1 < argc) timeout_sec = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--ready-file") && i + 1 < argc) ready_file = argv[++i];
        else {
            fprintf(stderr, "chrix-compute relay: unknown option '%s'\n", argv[i]);
            return 2;
        }
    }
    if (!listen_spec && !unix_path) {
        fprintf(stderr, "chrix-compute relay: require --listen 127.0.0.1:PORT and/or --unix PATH\n");
        return 2;
    }

    char esc_ep[128];
    if (json_escape(endpoint, esc_ep, sizeof(esc_ep)) != 0) return 2;

    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, on_sig);
    signal(SIGINT, on_sig);

    int vsock_fd = vsock_connect_port(COMPUTE_PORT);
    if (vsock_fd < 0) {
        fprintf(stderr, "chrix-compute relay: compute bridge unavailable (%s)\n", strerror(errno));
        return 13;
    }

    static unsigned char tx_frame[32 + MAX_STREAM_CHUNK];
    static unsigned char rx_frame[MAX_FRAME + 1];
    uint32_t rlen = 0;
    const char *list_req = "{\"Op\":\"list\"}";
    if (vsock_rpc(vsock_fd, list_req, (uint32_t)strlen(list_req), rx_frame, MAX_FRAME, &rlen) != 0) {
        fprintf(stderr, "chrix-compute relay: broker rejected handshake\n");
        close(vsock_fd);
        return 13;
    }
    rx_frame[rlen] = 0;
    if (!strstr((char *)rx_frame, "\"ok\":true")) {
        fprintf(stderr, "chrix-compute relay: %s\n", (char *)rx_frame);
        close(vsock_fd);
        return 13;
    }

    int tcp_fd = -1, unix_fd = -1;
    if (listen_spec) {
        tcp_fd = bind_loopback_tcp(listen_spec);
        if (tcp_fd < 0) {
            fprintf(stderr, "chrix-compute relay: failed to bind %s (%s)\n", listen_spec, strerror(errno));
            close(vsock_fd);
            return 1;
        }
    }
    if (unix_path) {
        unix_fd = bind_unix_sock(unix_path);
        if (unix_fd < 0) {
            fprintf(stderr, "chrix-compute relay: failed to bind %s (%s)\n", unix_path, strerror(errno));
            if (tcp_fd >= 0) close(tcp_fd);
            close(vsock_fd);
            return 1;
        }
    }

    if (ready_file) {
        FILE *rf = fopen(ready_file, "w");
        if (rf) {
            fprintf(rf, "endpoint=%s\nlisten=%s\nunix=%s\npid=%d\n",
                    endpoint, listen_spec ? listen_spec : "", unix_path ? unix_path : "", (int)getpid());
            fclose(rf);
        }
    }
    fprintf(stderr, "CHRIX-COMPUTE-RELAY-READY endpoint=%s listen=%s unix=%s pid=%d\n",
            endpoint, listen_spec ? listen_spec : "none", unix_path ? unix_path : "none", (int)getpid());
    fflush(stderr);

    struct relay_client clients[MAX_RELAY_CLIENTS];
    for (int i = 0; i < MAX_RELAY_CLIENTS; i++) {
        memset(&clients[i], 0, sizeof(clients[i]));
        clients[i].fd = -1;
    }

    int vsock_dead = 0;
    while (!g_stop && !vsock_dead) {
        struct pollfd pfds[2 + MAX_RELAY_CLIENTS];
        int pmap[2 + MAX_RELAY_CLIENTS];
        int nfds = 0;
        int active_count = 0;

        if (tcp_fd >= 0) { pfds[nfds].fd = tcp_fd; pfds[nfds].events = POLLIN; pmap[nfds++] = -1; }
        if (unix_fd >= 0) { pfds[nfds].fd = unix_fd; pfds[nfds].events = POLLIN; pmap[nfds++] = -2; }
        for (int i = 0; i < MAX_RELAY_CLIENTS; i++) {
            if (clients[i].active) {
                active_count++;
                if (!clients[i].rd_closed_from_local) {
                    pfds[nfds].fd = clients[i].fd;
                    pfds[nfds].events = POLLIN;
                    pmap[nfds++] = i;
                }
            }
        }

        int poll_ms = active_count > 0 ? 1 : 50;
        int pr = poll(pfds, (nfds_t)nfds, poll_ms);
        if (pr < 0 && errno == EINTR) continue;

        /* Accept new local connections */
        for (int p = 0; p < nfds; p++) {
            if ((pmap[p] == -1 || pmap[p] == -2) && (pfds[p].revents & POLLIN)) {
                int lfd = pfds[p].fd;
                for (;;) {
                    int cfd = accept4(lfd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
                    if (cfd < 0) break;
                    if (pmap[p] == -1) {
                        int one = 1;
                        (void)setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
                    }
                    int slot = -1;
                    for (int i = 0; i < MAX_RELAY_CLIENTS; i++) {
                        if (!clients[i].active) { slot = i; break; }
                    }
                    if (slot < 0) { close(cfd); continue; }

                    char open_req[256];
                    if (timeout_sec > 0)
                        snprintf(open_req, sizeof(open_req), "{\"Op\":\"open\",\"Endpoint\":\"%s\",\"TimeoutSec\":%d}", esc_ep, timeout_sec);
                    else
                        snprintf(open_req, sizeof(open_req), "{\"Op\":\"open\",\"Endpoint\":\"%s\"}", esc_ep);

                    if (vsock_rpc(vsock_fd, open_req, (uint32_t)strlen(open_req), rx_frame, MAX_FRAME, &rlen) != 0) {
                        close(cfd);
                        vsock_dead = 1;
                        break;
                    }
                    rx_frame[rlen] = 0;
                    char hhex[64] = {0};
                    if (!strstr((char *)rx_frame, "\"ok\":true") || !json_find_str((char *)rx_frame, "handle", hhex, sizeof(hhex)) ||
                        hex_to_bytes16(hhex, clients[slot].handle_bin) != 0) {
                        fprintf(stderr, "chrix-compute relay: open denied: %s\n", (char *)rx_frame);
                        close(cfd);
                        if (strstr((char *)rx_frame, "revoked")) { vsock_dead = 1; break; }
                        continue;
                    }
                    clients[slot].fd = cfd;
                    clients[slot].active = 1;
                    clients[slot].rd_closed_from_local = 0;
                    memcpy(clients[slot].handle_hex, hhex, 33);
                    active_count++;
                }
            }
        }
        if (vsock_dead) break;

        /* Pump active streams via binary CBIO frames */
        for (int i = 0; i < MAX_RELAY_CLIENTS; i++) {
            if (!clients[i].active) continue;
            struct relay_client *c = &clients[i];

            uint32_t in_flags = 0;
            size_t tx_len = 0;
            if (!c->rd_closed_from_local) {
                ssize_t n = recv(c->fd, tx_frame + 32, MAX_STREAM_CHUNK, MSG_DONTWAIT);
                if (n > 0) {
                    tx_len = (size_t)n;
                } else if (n == 0) {
                    c->rd_closed_from_local = 1;
                    in_flags |= 1U;
                } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                    close_client(c, vsock_fd, 1);
                    continue;
                }
            }

            uint32_t wait_ms = (active_count == 1 && tx_len == 0) ? 5U : 0U;
            tx_frame[0] = 'C'; tx_frame[1] = 'B'; tx_frame[2] = 'I'; tx_frame[3] = 'O';
            memcpy(tx_frame + 4, c->handle_bin, 16);
            put_u32_le(tx_frame + 20, in_flags);
            put_u32_le(tx_frame + 24, wait_ms);
            put_u32_le(tx_frame + 28, MAX_STREAM_CHUNK);

            if (vsock_rpc(vsock_fd, tx_frame, (uint32_t)(32 + tx_len), rx_frame, MAX_FRAME, &rlen) != 0) {
                vsock_dead = 1;
                break;
            }
            if (rlen < 16 || memcmp(rx_frame, "CBIO", 4) != 0) {
                close_client(c, vsock_fd, 1);
                continue;
            }
            uint32_t out_flags = get_u32_le(rx_frame + 8);
            int32_t err_code = get_i32_le(rx_frame + 12);
            size_t rx_len = (size_t)(rlen - 16);

            if (rx_len > 0) {
                if (write_all_nonblock(c->fd, rx_frame + 16, rx_len) != 0) {
                    close_client(c, vsock_fd, 1);
                    continue;
                }
            }
            if (err_code != 0) {
                fprintf(stderr, "chrix-compute relay: stream closed errno=%d\n", (int)err_code);
                close_client(c, vsock_fd, 0);
                continue;
            }
            if ((out_flags & 1U) != 0) {
                /* Host closed response stream cleanly */
                close_client(c, vsock_fd, (out_flags & 2U) == 0);
            }
        }
    }

    for (int i = 0; i < MAX_RELAY_CLIENTS; i++) {
        close_client(&clients[i], vsock_dead ? -1 : vsock_fd, !vsock_dead);
    }
    if (tcp_fd >= 0) close(tcp_fd);
    if (unix_fd >= 0) close(unix_fd);
    if (unix_path) (void)unlink(unix_path);
    close(vsock_fd);
    return vsock_dead ? 13 : 0;
}

/* ---------- Binary ShmStore helpers (vsock 4042 "CSHM") ---------- */
static int shm_json_call(int shm_fd, const char *req, char *resp, size_t resp_cap) {
    uint32_t rlen = 0;
    if (vsock_rpc(shm_fd, req, (uint32_t)strlen(req), (unsigned char *)resp, (uint32_t)(resp_cap - 1), &rlen) != 0)
        return -1;
    resp[rlen] = 0;
    return 0;
}

static int shm_recreate_region(int shm_fd, const char *name, uint32_t size) {
    static char resp[4096];
    char esc[128], req[256];
    if (json_escape(name, esc, sizeof(esc)) != 0) return -1;
    snprintf(req, sizeof(req), "{\"Op\":\"unlink\",\"Name\":\"%s\"}", esc);
    (void)shm_json_call(shm_fd, req, resp, sizeof(resp));
    if (size < 4096U) size = 4096U;
    snprintf(req, sizeof(req), "{\"Op\":\"create\",\"Name\":\"%s\",\"Size\":%u}", esc, size);
    if (shm_json_call(shm_fd, req, resp, sizeof(resp)) != 0) return 13;
    if (!strstr(resp, "\"ok\":true")) {
        fprintf(stderr, "chrix-compute: shm create '%s' failed: %s\n", name, resp);
        int64_t ec = 13;
        (void)json_find_i64(resp, "errno", &ec);
        return (int)ec;
    }
    return 0;
}

static int shm_binary_write_all(int shm_fd, const char *name, uint32_t base_off, const unsigned char *data, uint32_t len, int64_t *gen_out) {
    static unsigned char tx[16 + 64 + MAX_SHM_BIN_CHUNK];
    static unsigned char rx[256];
    size_t nlen = strlen(name);
    if (nlen == 0 || nlen > 64) return 22;
    uint32_t off = 0;
    int64_t gen = 0;
    do {
        uint32_t chunk = len - off;
        if (chunk > MAX_SHM_BIN_CHUNK) chunk = MAX_SHM_BIN_CHUNK;
        tx[0] = 'C'; tx[1] = 'S'; tx[2] = 'H'; tx[3] = 'M';
        tx[4] = 2; /* binary write */
        tx[5] = (unsigned char)nlen;
        tx[6] = 0; tx[7] = 0;
        put_u32_le(tx + 8, base_off + off);
        put_u32_le(tx + 12, chunk);
        memcpy(tx + 16, name, nlen);
        if (chunk > 0) memcpy(tx + 16 + nlen, data + off, chunk);
        uint32_t rlen = 0;
        if (vsock_rpc(shm_fd, tx, (uint32_t)(16 + nlen + chunk), rx, sizeof(rx), &rlen) != 0) return 13;
        if (rlen < 20 || memcmp(rx, "CSHM", 4) != 0) return 5;
        int32_t ec = get_i32_le(rx + 4);
        if (ec != 0) return (int)ec;
        gen = get_i64_le(rx + 8);
        off += chunk;
    } while (off < len);
    if (gen_out) *gen_out = gen;
    return 0;
}

static int shm_binary_read_all(int shm_fd, const char *name, uint32_t base_off, unsigned char *out, uint32_t len, int64_t *gen_out) {
    static unsigned char tx[16 + 64];
    static unsigned char rx[20 + MAX_SHM_BIN_CHUNK];
    size_t nlen = strlen(name);
    if (nlen == 0 || nlen > 64) return 22;
    uint32_t off = 0;
    int64_t gen = 0;
    while (off < len) {
        uint32_t chunk = len - off;
        if (chunk > MAX_SHM_BIN_CHUNK) chunk = MAX_SHM_BIN_CHUNK;
        tx[0] = 'C'; tx[1] = 'S'; tx[2] = 'H'; tx[3] = 'M';
        tx[4] = 1; /* binary read */
        tx[5] = (unsigned char)nlen;
        tx[6] = 0; tx[7] = 0;
        put_u32_le(tx + 8, base_off + off);
        put_u32_le(tx + 12, chunk);
        memcpy(tx + 16, name, nlen);
        uint32_t rlen = 0;
        if (vsock_rpc(shm_fd, tx, (uint32_t)(16 + nlen), rx, sizeof(rx), &rlen) != 0) return 13;
        if (rlen < 20 || memcmp(rx, "CSHM", 4) != 0) return 5;
        int32_t ec = get_i32_le(rx + 4);
        if (ec != 0) return (int)ec;
        gen = get_i64_le(rx + 8);
        uint32_t got = get_u32_le(rx + 16);
        if (got != chunk || rlen != 20U + got) return 5;
        memcpy(out + off, rx + 20, got);
        off += got;
    }
    if (gen_out) *gen_out = gen;
    return 0;
}

static unsigned char *read_file_bounded(const char *path, uint32_t max_bytes, uint32_t *len_out) {
    FILE *fp = !strcmp(path, "-") ? stdin : fopen(path, "rb");
    if (!fp) return NULL;
    unsigned char *buf = (unsigned char *)malloc((size_t)max_bytes + 1);
    if (!buf) { if (fp != stdin) fclose(fp); return NULL; }
    size_t total = 0;
    while (total < max_bytes) {
        size_t k = fread(buf + total, 1, (size_t)max_bytes - total, fp);
        total += k;
        if (k == 0) break;
    }
    unsigned char extra = 0;
    if (fread(&extra, 1, 1, fp) == 1) {
        free(buf);
        if (fp != stdin) fclose(fp);
        errno = EMSGSIZE;
        return NULL;
    }
    if (fp != stdin) fclose(fp);
    *len_out = (uint32_t)total;
    return buf;
}

static int write_file_all(const char *path, const unsigned char *buf, uint32_t len) {
    FILE *fp = !strcmp(path, "-") ? stdout : fopen(path, "wb");
    if (!fp) return -1;
    size_t w = len > 0 ? fwrite(buf, 1, len, fp) : 0;
    int rc = (w == len && fflush(fp) == 0) ? 0 : -1;
    if (fp != stdout) fclose(fp);
    return rc;
}

/* ---------- Subcommand: shm-invoke ---------- */
static int cmd_shm_invoke(int argc, char **argv) {
    const char *endpoint = "default";
    const char *method = "POST";
    const char *path = "/";
    const char *in_file = NULL;
    const char *out_file = NULL;
    const char *in_region = "compute-in";
    const char *out_region = "compute-out";
    const char *content_type = "application/octet-stream";
    const char *meta = NULL;
    uint32_t out_max = MAX_SHM_REGION;
    int timeout_ms = 0;

    for (int i = 2; i < argc; i++) {
        if (!strcmp(argv[i], "--endpoint") && i + 1 < argc) endpoint = argv[++i];
        else if (!strcmp(argv[i], "--method") && i + 1 < argc) method = argv[++i];
        else if (!strcmp(argv[i], "--path") && i + 1 < argc) path = argv[++i];
        else if (!strcmp(argv[i], "--in-file") && i + 1 < argc) in_file = argv[++i];
        else if (!strcmp(argv[i], "--out-file") && i + 1 < argc) out_file = argv[++i];
        else if (!strcmp(argv[i], "--in-region") && i + 1 < argc) in_region = argv[++i];
        else if (!strcmp(argv[i], "--out-region") && i + 1 < argc) out_region = argv[++i];
        else if (!strcmp(argv[i], "--out-max-bytes") && i + 1 < argc) out_max = (uint32_t)strtoul(argv[++i], NULL, 10);
        else if (!strcmp(argv[i], "--content-type") && i + 1 < argc) content_type = argv[++i];
        else if (!strcmp(argv[i], "--meta") && i + 1 < argc) meta = argv[++i];
        else if (!strcmp(argv[i], "--timeout-ms") && i + 1 < argc) timeout_ms = atoi(argv[++i]);
        else {
            fprintf(stderr, "chrix-compute shm-invoke: unknown option '%s'\n", argv[i]);
            return 2;
        }
    }
    if (!in_file || !out_file) {
        fprintf(stderr, "chrix-compute shm-invoke: require --in-file and --out-file\n");
        return 2;
    }
    if (out_max == 0 || out_max > MAX_SHM_REGION) out_max = MAX_SHM_REGION;

    uint32_t in_len = 0;
    unsigned char *in_buf = read_file_bounded(in_file, MAX_SHM_REGION, &in_len);
    if (!in_buf) {
        fprintf(stderr, "chrix-compute shm-invoke: failed reading %s (%s)\n", in_file, strerror(errno));
        return errno == EMSGSIZE ? 90 : 2;
    }

    int shm_fd = vsock_connect_port(SHM_PORT);
    if (shm_fd < 0) {
        fprintf(stderr, "chrix-compute shm-invoke: ShmStore unavailable (%s)\n", strerror(errno));
        free(in_buf);
        return 13;
    }
    int rc = shm_recreate_region(shm_fd, in_region, in_len > 0 ? in_len : 4096U);
    if (rc == 0) rc = shm_recreate_region(shm_fd, out_region, out_max);
    int64_t in_gen = 0;
    if (rc == 0) rc = shm_binary_write_all(shm_fd, in_region, 0, in_buf, in_len, &in_gen);
    free(in_buf);
    if (rc != 0) {
        fprintf(stderr, "chrix-compute shm-invoke: shm stage failed errno=%d\n", rc);
        close(shm_fd);
        return rc;
    }

    int cmp_fd = vsock_connect_port(COMPUTE_PORT);
    if (cmp_fd < 0) {
        fprintf(stderr, "chrix-compute shm-invoke: compute bridge unavailable (%s)\n", strerror(errno));
        close(shm_fd);
        return 13;
    }

    char esc_ep[128], esc_m[32], esc_p[1024], esc_ct[256], esc_ir[128], esc_or[128], esc_meta[512];
    if (json_escape(endpoint, esc_ep, sizeof(esc_ep)) ||
        json_escape(method, esc_m, sizeof(esc_m)) ||
        json_escape(path, esc_p, sizeof(esc_p)) ||
        json_escape(content_type, esc_ct, sizeof(esc_ct)) ||
        json_escape(in_region, esc_ir, sizeof(esc_ir)) ||
        json_escape(out_region, esc_or, sizeof(esc_or)) ||
        (meta && json_escape(meta, esc_meta, sizeof(esc_meta)))) {
        close(cmp_fd); close(shm_fd); return 22;
    }

    static char req[4096];
    static unsigned char resp[8192];
    if (meta) {
        snprintf(req, sizeof(req),
                 "{\"Op\":\"shm-invoke\",\"Endpoint\":\"%s\",\"Method\":\"%s\",\"Path\":\"%s\","
                 "\"ContentType\":\"%s\",\"InRegion\":\"%s\",\"InOffset\":0,\"InLength\":%u,"
                 "\"OutRegion\":\"%s\",\"OutOffset\":0,\"OutMaxLength\":%u,\"TimeoutMs\":%d,\"Meta\":\"%s\"}",
                 esc_ep, esc_m, esc_p, esc_ct, esc_ir, in_len, esc_or, out_max, timeout_ms, esc_meta);
    } else {
        snprintf(req, sizeof(req),
                 "{\"Op\":\"shm-invoke\",\"Endpoint\":\"%s\",\"Method\":\"%s\",\"Path\":\"%s\","
                 "\"ContentType\":\"%s\",\"InRegion\":\"%s\",\"InOffset\":0,\"InLength\":%u,"
                 "\"OutRegion\":\"%s\",\"OutOffset\":0,\"OutMaxLength\":%u,\"TimeoutMs\":%d}",
                 esc_ep, esc_m, esc_p, esc_ct, esc_ir, in_len, esc_or, out_max, timeout_ms);
    }

    uint32_t rlen = 0;
    if (vsock_rpc(cmp_fd, req, (uint32_t)strlen(req), resp, sizeof(resp) - 1, &rlen) != 0) {
        fprintf(stderr, "chrix-compute shm-invoke: broker disconnected\n");
        close(cmp_fd); close(shm_fd); return 13;
    }
    resp[rlen] = 0;
    if (!strstr((char *)resp, "\"ok\":true")) {
        fprintf(stderr, "%s\n", (char *)resp);
        int64_t ec = 13;
        (void)json_find_i64((char *)resp, "errno", &ec);
        close(cmp_fd); close(shm_fd); return (int)ec;
    }

    char job_id[64] = {0};
    if (!json_find_str((char *)resp, "jobId", job_id, sizeof(job_id))) {
        close(cmp_fd); close(shm_fd); return 5;
    }

    char poll_req[160];
    snprintf(poll_req, sizeof(poll_req), "{\"Op\":\"shm-poll\",\"JobId\":\"%s\",\"WaitMs\":5}", job_id);
    for (;;) {
        if (vsock_rpc(cmp_fd, poll_req, (uint32_t)strlen(poll_req), resp, sizeof(resp) - 1, &rlen) != 0) {
            fprintf(stderr, "chrix-compute shm-invoke: revoked or disconnected during poll\n");
            close(cmp_fd); close(shm_fd); return 13;
        }
        resp[rlen] = 0;
        if (strstr((char *)resp, "\"done\":true")) break;
        if (!strstr((char *)resp, "\"ok\":true")) {
            fprintf(stderr, "%s\n", (char *)resp);
            int64_t ec = 13;
            (void)json_find_i64((char *)resp, "errno", &ec);
            close(cmp_fd); close(shm_fd); return (int)ec;
        }
    }
    close(cmp_fd);

    if (!strstr((char *)resp, "\"ok\":true")) {
        fprintf(stderr, "%s\n", (char *)resp);
        int64_t ec = 13;
        (void)json_find_i64((char *)resp, "errno", &ec);
        close(shm_fd); return (int)ec;
    }

    int64_t out_len_i = 0, out_gen_expected = 0;
    (void)json_find_i64((char *)resp, "outLength", &out_len_i);
    (void)json_find_i64((char *)resp, "outGeneration", &out_gen_expected);
    if (out_len_i < 0 || out_len_i > (int64_t)out_max) {
        close(shm_fd); return 90;
    }

    uint32_t out_len = (uint32_t)out_len_i;
    unsigned char *out_buf = (unsigned char *)malloc((size_t)out_len + 1);
    if (!out_buf) { close(shm_fd); return 12; }
    int64_t actual_gen = 0;
    rc = shm_binary_read_all(shm_fd, out_region, 0, out_buf, out_len, &actual_gen);
    close(shm_fd);
    if (rc != 0) {
        fprintf(stderr, "chrix-compute shm-invoke: failed reading output shm errno=%d\n", rc);
        free(out_buf);
        return rc;
    }
    if (out_gen_expected > 0 && actual_gen != out_gen_expected) {
        fprintf(stderr, "chrix-compute shm-invoke: generation mismatch expected=%lld actual=%lld\n",
                (long long)out_gen_expected, (long long)actual_gen);
        free(out_buf);
        return 5;
    }
    if (write_file_all(out_file, out_buf, out_len) != 0) {
        fprintf(stderr, "chrix-compute shm-invoke: failed writing %s (%s)\n", out_file, strerror(errno));
        free(out_buf);
        return 5;
    }
    free(out_buf);
    printf("%s\n", (char *)resp);
    return 0;
}

/* ---------- Subcommands: shm-put / shm-get ---------- */
static int cmd_shm_put(const char *region, const char *file) {
    uint32_t len = 0;
    unsigned char *buf = read_file_bounded(file, MAX_SHM_REGION, &len);
    if (!buf) { fprintf(stderr, "chrix-compute shm-put: %s\n", strerror(errno)); return 2; }
    int shm_fd = vsock_connect_port(SHM_PORT);
    if (shm_fd < 0) { free(buf); return 13; }
    int rc = shm_recreate_region(shm_fd, region, len > 0 ? len : 4096U);
    int64_t gen = 0;
    if (rc == 0) rc = shm_binary_write_all(shm_fd, region, 0, buf, len, &gen);
    free(buf);
    close(shm_fd);
    if (rc != 0) return rc;
    printf("{\"ok\":true,\"region\":\"%s\",\"bytes\":%u,\"generation\":%lld}\n", region, len, (long long)gen);
    return 0;
}

static int cmd_shm_get(const char *region, uint32_t offset, uint32_t len, const char *file) {
    if (len > MAX_SHM_REGION) return 22;
    unsigned char *buf = (unsigned char *)malloc((size_t)len + 1);
    if (!buf) return 12;
    int shm_fd = vsock_connect_port(SHM_PORT);
    if (shm_fd < 0) { free(buf); return 13; }
    int64_t gen = 0;
    int rc = shm_binary_read_all(shm_fd, region, offset, buf, len, &gen);
    close(shm_fd);
    if (rc != 0) { free(buf); return rc; }
    if (write_file_all(file, buf, len) != 0) { free(buf); return 5; }
    free(buf);
    printf("{\"ok\":true,\"region\":\"%s\",\"bytes\":%u,\"generation\":%lld}\n", region, len, (long long)gen);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: chrix-compute list | relay ... | shm-invoke ... | shm-put REGION FILE | shm-get REGION OFF LEN FILE\n");
        return 2;
    }
    if (!strcmp(argv[1], "list")) return cmd_list();
    if (!strcmp(argv[1], "relay")) return cmd_relay(argc, argv);
    if (!strcmp(argv[1], "shm-invoke")) return cmd_shm_invoke(argc, argv);
    if (!strcmp(argv[1], "shm-put") && argc == 4) return cmd_shm_put(argv[2], argv[3]);
    if (!strcmp(argv[1], "shm-get") && argc == 6) return cmd_shm_get(argv[2], (uint32_t)strtoul(argv[3], NULL, 10), (uint32_t)strtoul(argv[4], NULL, 10), argv[5]);
    fprintf(stderr, "chrix-compute: unknown subcommand '%s'\n", argv[1]);
    return 2;
}
