// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * chrix-audio: guest-side audio relay for Chrix P6.
 *
 * Bridges the guest PulseAudio server (pulseaudio, or pipewire-pulse) to the host
 * WASAPI bridge over a private virtio-vsock port (CID 2, 4046) using the audio-v1
 * wire protocol (api/audio-v1/).
 *
 * Guest playback (apps -> default sink) is captured from the sink monitor
 * (@DEFAULT_MONITOR@) and sent as `play` chunks. Host microphone PCM arrives as
 * `captureData` events and is played into the sink named by --capture-sink so its
 * monitor becomes the guest microphone source.
 *
 * Primary PulseAudio access is dlopen("libpulse-simple.so.0") so the relay links only
 * libc/libdl; when the library is missing it falls back to the standard
 * `parec`/`pacat` tools (pulseaudio-utils).
 *
 * Exit codes: 0 normal stop, 2 usage, 3 host reports no audio endpoint (unavailable),
 * 1 runtime failure.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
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
#include <stdatomic.h>

#include "audio-wire.h"

/* ------------------------------------------------------------------ timing */
static uint64_t now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000u + (uint64_t)t.tv_nsec / 1000000u;
}

static volatile sig_atomic_t stopping;

static void __attribute__((unused)) on_signal(int sig)
{
    (void)sig;
    stopping = 1;
}

/* ------------------------------------------------------------------ socket I/O */
static int wait_fd(int fd, short events, uint64_t due)
{
    for (;;) {
        int64_t left = (int64_t)due - (int64_t)now_ms();
        if (left < 0) return -1;
        struct pollfd p = { .fd = fd, .events = events, .revents = 0 };
        int n = poll(&p, 1, (int)left);
        if (n > 0) return (p.revents & (events | POLLERR | POLLHUP | POLLNVAL)) ? 0 : -1;
        if (n < 0 && errno == EINTR) { if (stopping) return -1; continue; }
        if (n == 0) return -1;
        return -1;
    }
}

/* Exact blocking I/O on a non-blocking stream, bounded by a deadline. */
static int exact_io(int fd, void *buf, size_t n, int wr, uint64_t due)
{
    uint8_t *b = buf;
    while (n) {
        ssize_t k = wr ? send(fd, b, n, MSG_NOSIGNAL) : recv(fd, b, n, 0);
        if (k > 0) { b += (size_t)k; n -= (size_t)k; continue; }
        if (k == 0) return -1;
        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) return -1;
        if (stopping || wait_fd(fd, wr ? POLLOUT : POLLIN, due)) return -1;
    }
    return 0;
}

static int __attribute__((unused)) connect_host(void)
{
#ifdef CHRIX_AUDIO_TEST_ENDPOINT
    /* Test-only build hook: AF_UNIX endpoint instead of vsock (never set in a guest). */
    const char *override = getenv("CHRIX_AUDIO_ENDPOINT");
    if (override && !strncmp(override, "unix:", 5)) {
        int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (fd < 0) return -1;
        struct sockaddr_un a;
        memset(&a, 0, sizeof a);
        a.sun_family = AF_UNIX;
        if (strlen(override + 5) >= sizeof a.sun_path) { close(fd); return -1; }
        snprintf(a.sun_path, sizeof a.sun_path, "%s", override + 5);
        if (connect(fd, (struct sockaddr *)&a, sizeof a) && errno != EINPROGRESS) { close(fd); return -1; }
        if (wait_fd(fd, POLLOUT, now_ms() + CA_TIMEOUT_MS)) { close(fd); return -1; }
        int err = 0; socklen_t len = sizeof err;
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) || err) { close(fd); return -1; }
        return fd;
    }
#endif
    int fd = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return -1;
    struct sockaddr_vm a;
    memset(&a, 0, sizeof a);
    a.svm_family = AF_VSOCK;
    a.svm_cid = CA_CID;
    a.svm_port = CA_PORT;
    if (connect(fd, (struct sockaddr *)&a, sizeof a)) {
        int err = 0; socklen_t len = sizeof err;
        if (errno != EINPROGRESS || wait_fd(fd, POLLOUT, now_ms() + CA_TIMEOUT_MS) ||
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) || err) {
            close(fd);
            return -1;
        }
    }
    return fd;
}

/* ------------------------------------------------------------------ PulseAudio backend */
struct pa_sample_spec { int format; uint32_t rate; uint8_t channels; };
#define PA_STREAM_PLAYBACK 1
#define PA_STREAM_RECORD 2
#define PA_SAMPLE_S16LE 3

struct audio_backend {
    int tried, available;
    void *lib;
    void *(*snew)(const char *, const char *, int, const char *, const char *,
                  const struct pa_sample_spec *, void *, void *, int *);
    int (*sread)(void *, void *, size_t, int *);
    int (*swrite)(void *, const void *, size_t, int *);
    int (*sdrain)(void *, int *);
    void (*sfree)(void *);
};
static struct audio_backend backend;

static int backend_load(void)
{
    if (backend.tried) return backend.available;
    backend.tried = 1;
    const char *forced = getenv("CHRIX_AUDIO_PA");
    if (forced && !strcmp(forced, "tools")) return 0; /* skip dlopen, use parec/pacat */
    const char *names[] = { "libpulse-simple.so.0", "libpulse-simple.so", NULL };
    for (int i = 0; names[i] && !backend.lib; i++) backend.lib = dlopen(names[i], RTLD_NOW | RTLD_LOCAL);
    if (!backend.lib) return 0;
    *(void **)(&backend.snew) = dlsym(backend.lib, "pa_simple_new");
    *(void **)(&backend.sread) = dlsym(backend.lib, "pa_simple_read");
    *(void **)(&backend.swrite) = dlsym(backend.lib, "pa_simple_write");
    *(void **)(&backend.sdrain) = dlsym(backend.lib, "pa_simple_drain");
    *(void **)(&backend.sfree) = dlsym(backend.lib, "pa_simple_free");
    if (!backend.snew || !backend.sread || !backend.swrite || !backend.sfree) {
        dlclose(backend.lib);
        backend.lib = NULL;
        return 0;
    }
    backend.available = 1;
    return 1;
}

/* Guest playback capture (monitor source). kind: 1 pulse-simple, 2 parec pipe, 3 test fd */
struct pcm_source {
    int kind;
    void *pa;
    int fd;
    pid_t pid;
    volatile int *cancel; /* optional abort flag observed between periods */
};

/* Host capture sink (played into the configured null sink). kind as above, 2 = pacat pipe. */
struct pcm_sink {
    int kind;
    void *pa;
    int fd;
    pid_t pid;
};

static int spawn_child(struct pcm_source *s, struct pcm_sink *k, char *const argv[], int child_reads)
{
    int fds[2];
    if (pipe2(fds, O_CLOEXEC)) return -1;
    pid_t pid = fork();
    if (pid < 0) { close(fds[0]); close(fds[1]); return -1; }
    if (pid == 0) {
        sigset_t empty;
        sigemptyset(&empty);
        sigprocmask(SIG_SETMASK, &empty, NULL);
        /* pacat consumes stdin on the read end. parec produces stdout on
           the write end. Also handle launchers with a closed stdin/stdout. */
        int from = fds[child_reads ? 0 : 1];
        int to = child_reads ? STDIN_FILENO : STDOUT_FILENO;
        close(fds[child_reads ? 1 : 0]);
        if (from == to) {
            if (fcntl(to, F_SETFD, 0) < 0) _exit(127);
        } else {
            if (dup2(from, to) < 0) _exit(127);
            close(from);
        }
        execvp(argv[0], argv);
        _exit(127);
    }
    if (child_reads) { close(fds[0]); if (s) s->fd = fds[1]; if (k) k->fd = fds[1]; }
    else { close(fds[1]); if (s) s->fd = fds[0]; if (k) k->fd = fds[0]; }
    if (s) { s->pid = pid; s->kind = 2; }
    if (k) { k->pid = pid; k->kind = 2; }
    return 0;
}

static int source_open(struct pcm_source *s, const char *device, uint32_t rate, uint16_t channels)
{
    memset(s, 0, sizeof *s);
    s->fd = -1;
    if (backend_load()) {
        struct pa_sample_spec ss = { PA_SAMPLE_S16LE, rate, (uint8_t)channels };
        int err = 0;
        void *pa = backend.snew(NULL, "chrix-audio", PA_STREAM_RECORD, device, "chrix audio out", &ss, NULL, NULL, &err);
        if (pa) { s->kind = 1; s->pa = pa; return 0; }
        fprintf(stderr, "chrix-audio: pulse record failed (err=%d), trying parec\n", err);
    }
    char r[32], c[32], dev[300];
    snprintf(r, sizeof r, "--rate=%u", rate);
    snprintf(c, sizeof c, "--channels=%u", channels);
    snprintf(dev, sizeof dev, "--device=%s", device ? device : "@DEFAULT_MONITOR@");
    char *argv[] = { "parec", "--raw", "--format=s16le", r, c, "--latency-msec=20", dev, NULL };
    return spawn_child(s, NULL, argv, 0);
}

static ssize_t source_read(struct pcm_source *s, void *buf, size_t n)
{
    if (s->kind == 1) {
        int err = 0;
        if (backend.sread(s->pa, buf, n, &err) != 0) return -1;
        return (ssize_t)n;
    }
    if (s->kind == 2 || s->kind == 3) {
        uint8_t *b = buf;
        size_t got = 0;
        while (got < n) {
            struct pollfd p = { .fd = s->fd, .events = POLLIN, .revents = 0 };
            int k = poll(&p, 1, 50);
            if (k == 0) {
                if (stopping || (s->cancel && *s->cancel)) return -1;
                continue;
            }
            if (k < 0) { if (errno == EINTR) continue; return -1; }
            ssize_t r = read(s->fd, b + got, n - got);
            if (r > 0) { got += (size_t)r; continue; }
            if (r < 0 && (errno == EINTR || errno == EAGAIN)) continue;
            return -1;
        }
        return (ssize_t)got;
    }
    return -1;
}

static void source_close(struct pcm_source *s)
{
    if (s->kind == 1 && s->pa) { if (backend.sfree) backend.sfree(s->pa); }
    else if (s->kind == 2 || s->kind == 3) {
        if (s->fd >= 0) close(s->fd);
        if (s->pid > 0) { kill(s->pid, SIGTERM); while (waitpid(s->pid, NULL, 0) < 0 && errno == EINTR) {} }
    }
    memset(s, 0, sizeof *s);
    s->fd = -1;
}

static int sink_open(struct pcm_sink *k, const char *device, uint32_t rate, uint16_t channels)
{
    memset(k, 0, sizeof *k);
    k->fd = -1;
    if (backend_load()) {
        struct pa_sample_spec ss = { PA_SAMPLE_S16LE, rate, (uint8_t)channels };
        int err = 0;
        void *pa = backend.snew(NULL, "chrix-audio", PA_STREAM_PLAYBACK, device, "chrix audio in", &ss, NULL, NULL, &err);
        if (pa) { k->kind = 1; k->pa = pa; return 0; }
        fprintf(stderr, "chrix-audio: pulse playback failed (err=%d), trying pacat\n", err);
    }
    char r[32], c[32], dev[300];
    snprintf(r, sizeof r, "--rate=%u", rate);
    snprintf(c, sizeof c, "--channels=%u", channels);
    snprintf(dev, sizeof dev, "--device=%s", device ? device : "@DEFAULT_SINK@");
    char *argv[] = { "pacat", "--raw", "--format=s16le", r, c, "--latency-msec=20", dev, NULL };
    return spawn_child(NULL, k, argv, 1);
}

static int sink_write(struct pcm_sink *k, const void *buf, size_t n)
{
    if (k->kind == 1) {
        int err = 0;
        return backend.swrite(k->pa, buf, n, &err) == 0 ? 0 : -1;
    }
    if (k->kind == 2 || k->kind == 3) {
        const uint8_t *b = buf;
        while (n) {
            ssize_t w = write(k->fd, b, n);
            if (w > 0) { b += (size_t)w; n -= (size_t)w; continue; }
            if (w < 0 && errno == EINTR) continue;
            return -1;
        }
        return 0;
    }
    return -1;
}

static void sink_close(struct pcm_sink *k)
{
    if (k->kind == 1 && k->pa) { if (backend.sdrain) { int e = 0; backend.sdrain(k->pa, &e); } if (backend.sfree) backend.sfree(k->pa); }
    else if (k->kind == 2 || k->kind == 3) {
        if (k->fd >= 0) close(k->fd);
        if (k->pid > 0) { kill(k->pid, SIGTERM); while (waitpid(k->pid, NULL, 0) < 0 && errno == EINTR) {} }
    }
    memset(k, 0, sizeof *k);
    k->fd = -1;
}

/* ------------------------------------------------------------------ bounded PCM ring */
struct pcm_ring {
    uint8_t *data;
    size_t capacity, head, length;
    pthread_mutex_t lock;
    pthread_cond_t ready, space;
    int closed;
};

static int ring_init(struct pcm_ring *r, size_t capacity)
{
    memset(r, 0, sizeof *r);
    r->data = malloc(capacity);
    if (!r->data) return -1;
    r->capacity = capacity;
    pthread_mutex_init(&r->lock, NULL);
    pthread_cond_init(&r->ready, NULL);
    pthread_cond_init(&r->space, NULL);
    return 0;
}

static void ring_destroy(struct pcm_ring *r)
{
    pthread_mutex_destroy(&r->lock);
    pthread_cond_destroy(&r->ready);
    pthread_cond_destroy(&r->space);
    free(r->data);
}

static void ring_close(struct pcm_ring *r)
{
    pthread_mutex_lock(&r->lock);
    r->closed = 1;
    pthread_cond_broadcast(&r->ready);
    pthread_cond_broadcast(&r->space);
    pthread_mutex_unlock(&r->lock);
}

static size_t ring_len(struct pcm_ring *r)
{
    pthread_mutex_lock(&r->lock);
    size_t n = r->length;
    pthread_mutex_unlock(&r->lock);
    return n;
}

static size_t ring_space(struct pcm_ring *r)
{
    pthread_mutex_lock(&r->lock);
    size_t n = r->capacity - r->length;
    pthread_mutex_unlock(&r->lock);
    return n;
}

static size_t ring_copy_in(struct pcm_ring *r, const uint8_t *src, size_t n)
{
    size_t tail = (r->head + r->length) % r->capacity;
    size_t first = n < r->capacity - tail ? n : r->capacity - tail;
    memcpy(r->data + tail, src, first);
    if (n > first) memcpy(r->data, src + first, n - first);
    r->length += n;
    return n;
}

static size_t ring_copy_out(struct pcm_ring *r, uint8_t *dst, size_t n)
{
    size_t first = n < r->capacity - r->head ? n : r->capacity - r->head;
    memcpy(dst, r->data + r->head, first);
    if (n > first) memcpy(dst + first, r->data, n - first);
    r->head = (r->head + n) % r->capacity;
    r->length -= n;
    return n;
}

/* Wait for room, then append (used by the record thread). Returns 0 when closed. */
static size_t ring_push_block(struct pcm_ring *r, const uint8_t *src, size_t n)
{
    pthread_mutex_lock(&r->lock);
    while (r->capacity - r->length < n && !r->closed) pthread_cond_wait(&r->space, &r->lock);
    if (r->closed && r->capacity - r->length < n) { pthread_mutex_unlock(&r->lock); return 0; }
    ring_copy_in(r, src, n);
    pthread_cond_signal(&r->ready);
    pthread_mutex_unlock(&r->lock);
    return n;
}

/* Append without blocking; drop the whole chunk when full (capture path). */
static size_t ring_push_drop(struct pcm_ring *r, const uint8_t *src, size_t n)
{
    pthread_mutex_lock(&r->lock);
    if (r->capacity - r->length < n || r->closed) { pthread_mutex_unlock(&r->lock); return 0; }
    ring_copy_in(r, src, n);
    pthread_cond_signal(&r->ready);
    pthread_mutex_unlock(&r->lock);
    return n;
}

static size_t ring_take_now(struct pcm_ring *r, uint8_t *dst, size_t n)
{
    pthread_mutex_lock(&r->lock);
    size_t k = n < r->length ? n : r->length;
    if (k) ring_copy_out(r, dst, k);
    pthread_cond_signal(&r->space);
    pthread_mutex_unlock(&r->lock);
    return k;
}

/* Wait for data, then copy up to n bytes (used by the playback writer thread). */
static size_t ring_take_block(struct pcm_ring *r, uint8_t *dst, size_t n)
{
    pthread_mutex_lock(&r->lock);
    while (r->length == 0 && !r->closed) pthread_cond_wait(&r->ready, &r->lock);
    if (r->length == 0) { pthread_mutex_unlock(&r->lock); return 0; }
    size_t k = n < r->length ? n : r->length;
    ring_copy_out(r, dst, k);
    pthread_cond_signal(&r->space);
    pthread_mutex_unlock(&r->lock);
    return k;
}

/* ------------------------------------------------------------------ wire protocol */
struct relay {
    int sock;
    uint32_t seq;
    uint64_t epoch;
    uint32_t requested, features;
    uint32_t rate;
    uint16_t channels;
    uint32_t chunk_frames, render_frames, capture_frames, free_frames;
    uint8_t *tx, *rx; /* 4-byte length prefix + frame */
};

/* Sends one request whose body is already staged at tx+4+CA_HEADER and reads the reply.
 * On success stores status/value and returns 0; any framing/stream error returns -1. */
static int exchange(struct relay *r, enum ca_request op, size_t body, uint16_t *status,
                    uint32_t *value, size_t *reply_len)
{
    if (r->seq == UINT32_MAX || body > CA_MAX - CA_HEADER) return -1;
    size_t bytes = CA_HEADER + body;
    uint8_t *h = r->tx + 4;
    ca_w32(r->tx, (uint32_t)bytes);
    ca_w32(h, CA_MAGIC);
    ca_w16(h + 4, CA_MAJOR);
    ca_w16(h + 6, (uint16_t)op);
    ca_w32(h + 8, ++r->seq);
    ca_w32(h + 12, 0);
    ca_w64(h + 16, r->epoch);
    uint64_t due = now_ms() + CA_TIMEOUT_MS;
    uint8_t prefix[4];
    if (exact_io(r->sock, r->tx, 4 + bytes, 1, due)) return -1;
    if (exact_io(r->sock, prefix, 4, 0, due)) return -1;
    uint32_t plen = ca_u32(prefix);
    if (plen < CA_HEADER + CA_REPLY_FIXED || plen > CA_MAX) return -1;
    if (exact_io(r->sock, r->rx, plen, 0, due)) return -1;
    uint8_t *p = r->rx;
    if (ca_u32(p) != CA_MAGIC || ca_u16(p + 4) != CA_MAJOR || ca_u16(p + 6) != CA_REPLY ||
        ca_u32(p + 8) != r->seq || ca_u32(p + 12) != 0) return -1;
    uint64_t epoch = ca_u64(p + 16);
    uint16_t st = ca_u16(p + 24), count = ca_u16(p + 26);
    uint32_t val = ca_u32(p + 28);
    if (st > CA_STOPPED || count > CA_EVENTS_PER_REPLY || (st != CA_OK && count)) return -1;
    if (value) *value = val;
    if (status) *status = st;
    if (reply_len) *reply_len = plen;
    if (op == CA_HELLO) {
        if (st == CA_OK) {
            if (!epoch || count || plen != CA_HEADER + CA_HELLO_REPLY) return -1;
            if (!(val & (CA_PLAYBACK | CA_CAPTURE)) || (val & ~r->requested)) return -1;
            uint32_t rate = ca_u32(p + 32);
            uint16_t ch = ca_u16(p + 36), fmt = ca_u16(p + 38);
            uint32_t chunk = ca_u32(p + 40), render = ca_u32(p + 44), capture = ca_u32(p + 48);
            if (rate < CA_RATE_MIN || rate > CA_RATE_MAX || ch < 1 || ch > CA_CHANNELS_MAX || fmt != CA_FORMAT_S16LE) return -1;
            if (chunk < CA_CHUNK_MIN || chunk > CA_CHUNK_MAX || render == 0 || render > 96000u) return -1;
            if (capture > 8192u || ((val & CA_CAPTURE) && !capture)) return -1;
            r->epoch = epoch;
            r->features = val;
            r->rate = rate;
            r->channels = ch;
            r->chunk_frames = chunk;
            r->render_frames = render;
            r->capture_frames = capture;
            r->free_frames = render;
        } else if (epoch) {
            return -1;
        }
    } else if (epoch != r->epoch) {
        return -1;
    }
    return 0;
}

/* ------------------------------------------------------------------ streaming session */
struct session_ctx {
    struct relay *r;
    struct pcm_source source;
    struct pcm_sink sink;
    struct pcm_ring rec, play;
    size_t frame_bytes;
    volatile int failed;
    volatile int abort;
    atomic_int rec_done, play_done;
};

static void *record_thread(void *arg)
{
    struct session_ctx *c = arg;
    c->source.cancel = &c->abort;
    size_t n = (size_t)c->r->chunk_frames * c->frame_bytes;
    uint8_t *buf = malloc(n);
    if (!buf) { c->failed = 1; return NULL; }
    while (!stopping && !c->failed) {
        if (ring_space(&c->rec) < n) { usleep(2000); continue; }
        if (source_read(&c->source, buf, n) != (ssize_t)n) { c->failed = 1; break; }
        if (!ring_push_block(&c->rec, buf, n)) break;
    }
    free(buf);
    atomic_store(&c->rec_done, 1);
    return NULL;
}

static void *play_thread(void *arg)
{
    struct session_ctx *c = arg;
    size_t unit = (size_t)c->r->capture_frames * c->frame_bytes;
    if (unit == 0) unit = (size_t)c->r->chunk_frames * c->frame_bytes;
    if (unit > CA_CAPTURE_MAX) unit = CA_CAPTURE_MAX;
    uint8_t *buf = malloc(unit);
    if (!buf) { c->failed = 1; return NULL; }
    while (!stopping && !c->failed) {
        size_t n = ring_take_block(&c->play, buf, unit);
        if (n == 0) break;
        if (sink_write(&c->sink, buf, n) != 0) { c->failed = 1; break; }
    }
    free(buf);
    atomic_store(&c->play_done, 1);
    return NULL;
}

/* Runs one established session until the host revokes/stops it, the link breaks or a
 * signal arrives. Returns the terminal status (0 when unknown) and whether it was a
 * protocol/transport failure. */
static int __attribute__((unused)) session_loop(struct session_ctx *c, int *failed_out)
{
    struct relay *r = c->r;
    int playback = (r->features & CA_PLAYBACK) != 0;
    int capture = (r->features & CA_CAPTURE) != 0;
    uint64_t chunk_bytes = (uint64_t)r->chunk_frames * c->frame_bytes;
    pthread_t rec_thread, play_thread_id;
    int rec_started = 0, play_started = 0;
    int result = 0;
    *failed_out = 0;

    atomic_store(&c->rec_done, 0);
    atomic_store(&c->play_done, 0);
    if (ring_init(&c->rec, (size_t)(chunk_bytes * 16))) { *failed_out = 1; return 0; }
    if (ring_init(&c->play, (size_t)((uint64_t)r->capture_frames * c->frame_bytes * 8 + 65536))) { *failed_out = 1; return 0; }
    if (playback) {
        /* A pre-set source (tests) is adopted as-is; production opens PulseAudio here. */
        if (c->source.kind == 0 && source_open(&c->source, NULL, r->rate, r->channels) != 0) {
            fprintf(stderr, "chrix-audio: cannot open guest audio capture (pulse/parec)\n");
            *failed_out = 1;
            goto out;
        }
        if (pthread_create(&rec_thread, NULL, record_thread, c) != 0) { source_close(&c->source); *failed_out = 1; goto out; }
        rec_started = 1;
    }
    if (capture) {
        if (c->sink.kind == 0) {
            const char *sink_device = getenv("CHRIX_AUDIO_INPUT_SINK");
            if (!sink_device || !*sink_device) {
                fprintf(stderr, "chrix-audio: capture negotiated but CHRIX_AUDIO_INPUT_SINK is unset\n");
                *failed_out = 1;
                goto out;
            }
            if (sink_open(&c->sink, sink_device, r->rate, r->channels) != 0) {
                fprintf(stderr, "chrix-audio: cannot open guest capture sink %s\n", sink_device);
                *failed_out = 1;
                goto out;
            }
        }
        if (pthread_create(&play_thread_id, NULL, play_thread, c) != 0) { sink_close(&c->sink); *failed_out = 1; goto out; }
        play_started = 1;
    }

    uint64_t next_poll = now_ms();
    while (!stopping && !c->failed) {
        if (playback && r->free_frames > 0 && ring_len(&c->rec) >= c->frame_bytes) {
            uint32_t want_frames = r->chunk_frames < r->free_frames ? r->chunk_frames : r->free_frames;
            size_t want = (size_t)want_frames * c->frame_bytes;
            if (want > CA_PLAY_MAX) want = CA_PLAY_MAX;
            size_t n = ring_take_now(&c->rec, r->tx + 4 + CA_HEADER, want);
            n -= n % c->frame_bytes;
            if (n) {
                /* A limit reply drops this chunk and adopts the host's current window. */
                uint16_t st = 0; uint32_t val = 0; size_t plen = 0;
                int rc = exchange(r, CA_PLAY, n, &st, &val, &plen);
                if (rc) { *failed_out = 1; break; }
                if (st == CA_OK) { r->free_frames = val; continue; }
                if (st == CA_LIMIT) { r->free_frames = val; continue; } /* drop the chunk, adopt window */
                result = st;
                break;
            }
        }
        if (now_ms() >= next_poll) {
            uint16_t st = 0; uint32_t val = 0; size_t plen = 0;
            if (exchange(r, CA_POLL, 0, &st, &val, &plen)) { *failed_out = 1; break; }
            if (st != CA_OK) { result = st; break; }
            r->free_frames = val; /* poll also reports the current render window */
            size_t at = CA_HEADER + CA_REPLY_FIXED;
            uint16_t count = ca_u16(r->rx + 26);
            int stopped_event = 0;
            for (uint16_t i = 0; i < count; i++) {
                if (at + CA_EVENT_HEADER > plen) { *failed_out = 1; break; }
                uint16_t kind = ca_u16(r->rx + at);
                uint32_t bytes = ca_u32(r->rx + at + 4);
                if (at + CA_EVENT_HEADER + bytes > plen) { *failed_out = 1; break; }
                const uint8_t *payload = r->rx + at + CA_EVENT_HEADER;
                at += CA_EVENT_HEADER + bytes;
                if (kind == CE_CAPTURE) {
                    if (capture && bytes) (void)ring_push_drop(&c->play, payload, bytes);
                } else if (kind == CE_STOPPED) {
                    if (bytes >= 2) result = ca_u16(payload);
                    stopped_event = 1;
                } else {
                    *failed_out = 1;
                }
            }
            if (*failed_out || stopped_event) break;
            next_poll = now_ms() + (capture ? 10u : 20u);
        }
        usleep(2000);
    }
out:
    c->abort = 1;
    ring_close(&c->rec);
    ring_close(&c->play);
    /* A blocked PulseAudio read may only return when the next period arrives; never
     * hang shutdown on it. When a thread does not finish within a second, leave it
     * detached (the process is exiting) and skip closing the handle it still owns. */
    if (rec_started) {
        for (int i = 0; i < 100 && !atomic_load(&c->rec_done); i++) usleep(10000);
        if (atomic_load(&c->rec_done)) { pthread_join(rec_thread, NULL); source_close(&c->source); }
        else pthread_detach(rec_thread);
        rec_started = 0;
    }
    if (play_started) {
        for (int i = 0; i < 100 && !atomic_load(&c->play_done); i++) usleep(10000);
        if (atomic_load(&c->play_done)) { pthread_join(play_thread_id, NULL); sink_close(&c->sink); }
        else pthread_detach(play_thread_id);
        play_started = 0;
    }
    ring_destroy(&c->rec);
    ring_destroy(&c->play);
    return result;
}

#ifndef CHRIX_AUDIO_UNIT
static void usage(void)
{
    fputs("usage: chrix-audio [--rate N] [--channels 1|2] [--chunk-frames N] [--input-sink NAME]\n", stderr);
}

int main(int argc, char **argv)
{
    uint32_t rate = 48000, chunk_hint = 2400;
    uint16_t channels = 2;
    int want_capture = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--rate") && i + 1 < argc) rate = (uint32_t)strtoul(argv[++i], NULL, 10);
        else if (!strcmp(argv[i], "--channels") && i + 1 < argc) channels = (uint16_t)strtoul(argv[++i], NULL, 10);
        else if (!strcmp(argv[i], "--chunk-frames") && i + 1 < argc) chunk_hint = (uint32_t)strtoul(argv[++i], NULL, 10);
        else if (!strcmp(argv[i], "--input-sink") && i + 1 < argc) { setenv("CHRIX_AUDIO_INPUT_SINK", argv[++i], 1); want_capture = 1; }
        else { usage(); return 2; }
    }
    if (rate < CA_RATE_MIN || rate > CA_RATE_MAX || channels < 1 || channels > CA_CHANNELS_MAX ||
        chunk_hint < CA_CHUNK_MIN || chunk_hint > CA_CHUNK_MAX) { usage(); return 2; }
    if (getenv("CHRIX_AUDIO_INPUT_SINK") && *getenv("CHRIX_AUDIO_INPUT_SINK")) want_capture = 1;

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    struct relay r;
    memset(&r, 0, sizeof r);
    r.sock = -1;
    r.requested = CA_PLAYBACK | (want_capture ? CA_CAPTURE : 0);
    r.tx = malloc(4 + CA_MAX);
    r.rx = malloc(4 + CA_MAX);
    if (!r.tx || !r.rx) return 1;

    unsigned backoff = 100;
    int exit_code = 0;
    while (!stopping) {
        r.sock = connect_host();
        if (r.sock >= 0) {
            r.seq = 0;
            r.epoch = 0;
            r.features = 0;
            uint8_t *b = r.tx + 4 + CA_HEADER;
            ca_w32(b, rate);
            ca_w16(b + 4, channels);
            ca_w16(b + 6, CA_FORMAT_S16LE);
            ca_w32(b + 8, r.requested);
            ca_w32(b + 12, chunk_hint);
            uint16_t st = CA_OK; uint32_t val = 0; size_t plen = 0;
            if (exchange(&r, CA_HELLO, 16, &st, &val, &plen) == 0) {
                if (st == CA_OK) {
                    backoff = 100;
                    fprintf(stderr, "chrix-audio: connected rate=%u channels=%u features=%u chunk=%u render=%u capture=%u\n",
                            r.rate, r.channels, r.features, r.chunk_frames, r.render_frames, r.capture_frames);
                    struct session_ctx ctx;
                    memset(&ctx, 0, sizeof ctx);
                    ctx.r = &r;
                    ctx.frame_bytes = (size_t)r.channels * 2;
                    int failed = 0;
                    int terminal = session_loop(&ctx, &failed);
                    if (terminal) fprintf(stderr, "chrix-audio: session ended by host status=%d\n", terminal);
                    else if (failed) fprintf(stderr, "chrix-audio: session transport error\n");
                } else if (st == CA_UNAVAILABLE) {
                    fprintf(stderr, "chrix-audio: unavailable: the host has no audio endpoint\n");
                    close(r.sock);
                    exit_code = 3;
                    break;
                } else {
                    fprintf(stderr, "chrix-audio: hello refused status=%u\n", st);
                }
            }
            close(r.sock);
            r.sock = -1;
        }
        uint64_t due = now_ms() + backoff;
        while (!stopping && now_ms() < due) usleep(20000);
        backoff = backoff >= 2500 ? 5000 : backoff * 2;
    }
    free(r.tx);
    free(r.rx);
    return exit_code;
}
#endif
