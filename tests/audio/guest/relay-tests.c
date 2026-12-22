/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Linux relay regression: wires the production chrix-audio.c to an in-process fake host
 * over a socketpair. No PulseAudio server and no vsock are required; source/sink are
 * plain pipe fds (kind 3). */
#define CHRIX_AUDIO_UNIT
#include "../../../native/g3/guest/chrix-audio.c"
#include <assert.h>

static void send_all(int fd, const void *buf, size_t n)
{
    const uint8_t *b = buf;
    while (n) {
        ssize_t k = send(fd, b, n, MSG_NOSIGNAL);
        assert(k > 0);
        b += (size_t)k;
        n -= (size_t)k;
    }
}

struct host {
    int fd;
    uint64_t epoch;
    uint32_t window, features;     /* free frames advertised on play replies; negotiated features */
    uint32_t chunk, render, capture;
    int hello_mode;      /* 0 ok, 1 unavailable, 2 versionMismatch, 3 bad magic */
    unsigned capture_at; /* poll index that returns a captureData event */
    unsigned stopped_at; /* poll index that returns stopped(revoked) */
    unsigned restore_at; /* poll index that restores the window (after Ok(0)) */
    unsigned plays, polls, limits, bad;
    size_t play_bytes;
    uint8_t play_head[64];
    unsigned plays_at_poll1, plays_at_restore;
    unsigned limit_play_at; /* play index answered with limit(0) instead of ok */
    uint32_t seq_expected;
    volatile int stop;
};

static void host_hello_reply(struct host *h, uint32_t seq, int status)
{
    uint8_t frame[4 + CA_HEADER + CA_HELLO_REPLY];
    uint8_t *p = frame + 4;
    memset(frame, 0, sizeof frame);
    ca_w32(frame, CA_HEADER + (status == CA_OK ? CA_HELLO_REPLY : CA_REPLY_FIXED));
    ca_w32(p, h->hello_mode == 3 ? 0xdeadbeefu : CA_MAGIC);
    ca_w16(p + 4, CA_MAJOR);
    ca_w16(p + 6, CA_REPLY);
    ca_w32(p + 8, seq);
    ca_w64(p + 16, status == CA_OK ? h->epoch : 0);
    ca_w16(p + 24, (uint16_t)status);
    if (status == CA_OK) {
        ca_w32(p + 28, h->features);
        ca_w32(p + 32, 48000);
        ca_w16(p + 36, 2);
        ca_w16(p + 38, CA_FORMAT_S16LE);
        ca_w32(p + 40, h->chunk);
        ca_w32(p + 44, h->render);
        ca_w32(p + 48, h->capture);
    }
    send_all(h->fd, frame, 4 + CA_HEADER + (status == CA_OK ? CA_HELLO_REPLY : CA_REPLY_FIXED));
}

static void host_simple_reply(struct host *h, uint32_t seq, uint16_t status, uint32_t value)
{
    uint8_t frame[4 + CA_HEADER + CA_REPLY_FIXED];
    uint8_t *p = frame + 4;
    memset(frame, 0, sizeof frame);
    ca_w32(frame, CA_HEADER + CA_REPLY_FIXED);
    ca_w32(p, CA_MAGIC);
    ca_w16(p + 4, CA_MAJOR);
    ca_w16(p + 6, CA_REPLY);
    ca_w32(p + 8, seq);
    ca_w64(p + 16, h->epoch);
    ca_w16(p + 24, status);
    ca_w16(p + 26, 0);
    ca_w32(p + 28, value);
    send_all(h->fd, frame, sizeof frame);
}

static void host_event_reply(struct host *h, uint32_t seq, uint32_t value, uint16_t kind, const uint8_t *payload, size_t n)
{
    size_t total = 4 + CA_HEADER + CA_REPLY_FIXED + CA_EVENT_HEADER + n;
    uint8_t *frame = calloc(1, total);
    assert(frame);
    uint8_t *p = frame + 4;
    ca_w32(frame, (uint32_t)(total - 4));
    ca_w32(p, CA_MAGIC);
    ca_w16(p + 4, CA_MAJOR);
    ca_w16(p + 6, CA_REPLY);
    ca_w32(p + 8, seq);
    ca_w64(p + 16, h->epoch);
    ca_w16(p + 24, CA_OK);
    ca_w16(p + 26, 1);
    ca_w32(p + 28, value);
    uint8_t *e = p + CA_HEADER + CA_REPLY_FIXED;
    ca_w16(e, kind);
    ca_w32(e + 4, (uint32_t)n);
    memcpy(e + CA_EVENT_HEADER, payload, n);
    send_all(h->fd, frame, total);
    free(frame);
}

static uint8_t capture_payload[512];

static void *host_thread(void *arg)
{
    struct host *h = arg;
    uint8_t *buf = malloc(CA_MAX);
    assert(buf);
    while (!h->stop) {
        uint8_t prefix[4];
        if (recv(h->fd, prefix, 4, MSG_WAITALL) != 4) break;
        uint32_t len = ca_u32(prefix);
        if (len < CA_HEADER || len > CA_MAX) { h->bad++; break; }
        if (recv(h->fd, buf, len, MSG_WAITALL) != (ssize_t)len) break;
        if (ca_u32(buf) != CA_MAGIC || ca_u16(buf + 4) != CA_MAJOR) { h->bad++; break; }
        uint16_t kind = ca_u16(buf + 6);
        uint32_t seq = ca_u32(buf + 8);
        uint64_t epoch = ca_u64(buf + 16);
        if (seq != ++h->seq_expected) { h->bad++; break; }
        switch (kind) {
        case CA_HELLO:
            assert(len == CA_HEADER + 16);
            assert(ca_u32(buf + 24) == 48000 && ca_u16(buf + 28) == 2 && ca_u16(buf + 30) == CA_FORMAT_S16LE);
            if (h->hello_mode == 0) host_hello_reply(h, seq, CA_OK);
            else if (h->hello_mode == 1) host_hello_reply(h, seq, CA_UNAVAILABLE);
            else if (h->hello_mode == 2) host_hello_reply(h, seq, CA_VERSION);
            else host_hello_reply(h, seq, CA_OK); /* bad magic: relay must reject the reply */
            break;
        case CA_PLAY: {
            assert(epoch == h->epoch);
            size_t bytes = len - CA_HEADER;
            assert(bytes > 0 && bytes % 4 == 0 && bytes <= CA_PLAY_MAX);
            if (h->plays == 0) memcpy(h->play_head, buf + CA_HEADER, bytes < 64 ? bytes : 64);
            h->plays++;
            h->play_bytes += bytes;
            if (h->limit_play_at && h->plays == h->limit_play_at) {
                h->limits++;
                host_simple_reply(h, seq, CA_LIMIT, 0);
            } else {
                host_simple_reply(h, seq, CA_OK, h->window);
            }
            break;
        }
        case CA_POLL: {
            assert(epoch == h->epoch);
            assert(len == CA_HEADER);
            h->polls++;
            if (h->polls == 1) h->plays_at_poll1 = h->plays;
            if (h->stopped_at && h->polls >= h->stopped_at) {
                uint8_t reason[4] = { 0, 0, 0, 0 };
                ca_w16(reason, CA_REVOKED);
                host_event_reply(h, seq, h->window, CE_STOPPED, reason, 4);
                break;
            }
            if (h->restore_at && h->polls == h->restore_at) {
                h->plays_at_restore = h->plays;
                h->window = 1024;
                host_simple_reply(h, seq, CA_OK, h->window);
                break;
            }
            if (h->capture_at && h->polls == h->capture_at) {
                host_event_reply(h, seq, h->window, CE_CAPTURE, capture_payload, sizeof capture_payload);
                break;
            }
            host_simple_reply(h, seq, CA_OK, h->window);
            break;
        }
        default:
            h->bad++;
            break;
        }
    }
    free(buf);
    return NULL;
}

struct relay_run {
    int sock;
    int source_fd, sink_fd;
    uint32_t requested;
    int hello_status, hello_rc;
    int terminal, failed;
    volatile int done;
    pthread_t thread;
};

static void *relay_thread(void *arg)
{
    struct relay_run *run = arg;
    struct relay r;
    memset(&r, 0, sizeof r);
    r.sock = run->sock;
    r.requested = run->requested;
    r.tx = malloc(4 + CA_MAX);
    r.rx = malloc(4 + CA_MAX);
    assert(r.tx && r.rx);
    uint8_t *b = r.tx + 4 + CA_HEADER;
    ca_w32(b, 48000);
    ca_w16(b + 4, 2);
    ca_w16(b + 6, CA_FORMAT_S16LE);
    ca_w32(b + 8, r.requested);
    ca_w32(b + 12, 2400);
    uint16_t st = 0;
    uint32_t val = 0;
    size_t plen = 0;
    run->hello_rc = exchange(&r, CA_HELLO, 16, &st, &val, &plen);
    run->hello_status = st;
    if (run->hello_rc == 0 && st == CA_OK) {
        struct session_ctx ctx;
        memset(&ctx, 0, sizeof ctx);
        ctx.r = &r;
        ctx.frame_bytes = (size_t)r.channels * 2;
        if (run->source_fd >= 0) { ctx.source.kind = 3; ctx.source.fd = run->source_fd; }
        if (run->sink_fd >= 0) { ctx.sink.kind = 3; ctx.sink.fd = run->sink_fd; }
        run->terminal = session_loop(&ctx, &run->failed);
    }
    free(r.tx);
    free(r.rx);
    run->done = 1;
    return NULL;
}

/* Feed the relay source pipe with a recognizable pattern. */
static void fill_source(int fd, unsigned chunks, size_t chunk_bytes)
{
    uint8_t *buf = malloc(chunk_bytes);
    for (unsigned c = 0; c < chunks; c++) {
        for (size_t i = 0; i < chunk_bytes; i++) buf[i] = (uint8_t)((c * 31 + i) & 0xFF);
        assert(write(fd, buf, chunk_bytes) == (ssize_t)chunk_bytes);
    }
    free(buf);
}

static void test_session_and_revoke(void)
{
    int v[2], sp[2], kp[2];
    assert(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, v));
    assert(!pipe(sp));
    assert(!pipe(kp));
    memset(capture_payload, 0, sizeof capture_payload);
    for (size_t i = 0; i < sizeof capture_payload; i++) capture_payload[i] = (uint8_t)(0xA0 + (i & 0x1F));

    struct host h;
    memset(&h, 0, sizeof h);
    h.fd = v[1];
    h.epoch = 0x0102030405060708ull;
    h.window = 1024;
    h.chunk = 256;
    h.render = 1024;
    h.capture = 128;
    h.features = CA_PLAYBACK | CA_CAPTURE;
    h.capture_at = 2;
    h.stopped_at = 6;
    fill_source(sp[1], 64, 256 * 4);

    struct relay_run run;
    memset(&run, 0, sizeof run);
    run.sock = v[0];
    run.source_fd = sp[0];
    run.sink_fd = kp[1];
    run.requested = CA_PLAYBACK | CA_CAPTURE;

    pthread_t host_id, relay_id;
    assert(!pthread_create(&host_id, NULL, host_thread, &h));
    assert(!pthread_create(&relay_id, NULL, relay_thread, &run));
    pthread_join(relay_id, NULL);
    h.stop = 1;
    shutdown(v[1], SHUT_RDWR);
    pthread_join(host_id, NULL);

    assert(run.hello_rc == 0 && run.hello_status == CA_OK);
    assert(!run.failed);
    assert(run.terminal == CA_REVOKED);
    assert(h.bad == 0);
    assert(h.plays > 0);
    assert(h.play_bytes == (size_t)h.plays * 256 * 4);
    /* The first play carries the start of the source pattern. */
    for (int i = 0; i < 64; i++) assert(h.play_head[i] == (uint8_t)(i & 0xFF));
    /* Host capture PCM reached the guest sink pipe. */
    uint8_t got[sizeof capture_payload];
    size_t want = sizeof capture_payload, have = 0;
    while (have < want) {
        ssize_t k = read(kp[0], got + have, want - have);
        if (k <= 0) break;
        have += (size_t)k;
    }
    assert(have == want && memcmp(got, capture_payload, want) == 0);
    close(v[0]); close(v[1]); close(sp[0]); close(sp[1]); close(kp[0]); close(kp[1]);
    printf("PASS session: plays=%u bytes=%zu polls=%u capture=%zu terminal=revoked\n",
           h.plays, h.play_bytes, h.polls, want);
}

static void test_window_and_limit(void)
{
    int v[2], sp[2], kp[2];
    assert(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, v));
    assert(!pipe(sp));
    assert(!pipe(kp));
    struct host h;
    memset(&h, 0, sizeof h);
    h.fd = v[1];
    h.epoch = 0x1111222233334444ull;
    h.window = 1024;
    h.chunk = 256;
    h.render = 1024;
    h.capture = 128;
    h.features = CA_PLAYBACK;
    h.limit_play_at = 2;   /* the second play is refused with limit(0) */
    h.stopped_at = 6;
    fill_source(sp[1], 64, 256 * 4);

    struct relay_run run;
    memset(&run, 0, sizeof run);
    run.sock = v[0];
    run.source_fd = sp[0];
    run.sink_fd = -1;      /* playback only */
    run.requested = CA_PLAYBACK;

    pthread_t host_id, relay_id;
    assert(!pthread_create(&host_id, NULL, host_thread, &h));
    assert(!pthread_create(&relay_id, NULL, relay_thread, &run));
    pthread_join(relay_id, NULL);
    h.stop = 1;
    shutdown(v[1], SHUT_RDWR);
    pthread_join(host_id, NULL);

    printf("  window test: plays=%u limits=%u polls=%u\n", h.plays, h.limits, h.polls);
    assert(run.hello_rc == 0 && run.hello_status == CA_OK);
    assert(!run.failed);
    assert(run.terminal == CA_REVOKED);
    /* The refused chunk is dropped, the window goes to 0 until poll reports a new value,
     * then the remaining 62 chunks flow (64 plays total: one chunk was dropped on limit). */
    assert(h.limits == 1);
    assert(h.plays == 64);
    assert(h.bad == 0);
    close(v[0]); close(v[1]); close(sp[0]); close(sp[1]); close(kp[0]); close(kp[1]);
    printf("PASS window: plays=%u limits=%u polls=%u\n", h.plays, h.limits, h.polls);
}

static void test_hello_refusals(void)
{
    const int modes[] = { 1, 2, 3 }; /* unavailable, versionMismatch, bad magic */
    const int expected[] = { CA_UNAVAILABLE, CA_VERSION, -1 };
    for (unsigned i = 0; i < 3; i++) {
        int v[2];
        assert(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, v));
        struct host h;
        memset(&h, 0, sizeof h);
        h.fd = v[1];
        h.hello_mode = modes[i];
        h.epoch = 0x5555;
        struct relay_run run;
        memset(&run, 0, sizeof run);
        run.sock = v[0];
        run.source_fd = -1;
        run.sink_fd = -1;
        run.requested = CA_PLAYBACK;
        pthread_t host_id, relay_id;
        assert(!pthread_create(&host_id, NULL, host_thread, &h));
        assert(!pthread_create(&relay_id, NULL, relay_thread, &run));
        pthread_join(relay_id, NULL);
        h.stop = 1;
        shutdown(v[1], SHUT_RDWR);
        pthread_join(host_id, NULL);
        if (expected[i] == -1) {
            assert(run.hello_rc == -1);
            printf("PASS hello bad-magic rejected by relay\n");
        } else {
            assert(run.hello_rc == 0 && run.hello_status == expected[i]);
            printf("PASS hello refusal status=%d\n", expected[i]);
        }
        close(v[0]); close(v[1]);
    }
}

static void test_ring_basics(void)
{
    struct pcm_ring r;
    assert(!ring_init(&r, 16));
    uint8_t in[16], out[16];
    for (int i = 0; i < 16; i++) in[i] = (uint8_t)(i + 1);
    assert(ring_push_drop(&r, in, 12) == 12);
    assert(ring_push_drop(&r, in, 8) == 0); /* full: chunk dropped whole */
    assert(ring_take_now(&r, out, 16) == 12);
    assert(memcmp(out, in, 12) == 0);
    assert(ring_len(&r) == 0);
    ring_close(&r);
    ring_destroy(&r);
    printf("PASS ring bounds\n");
}

static void test_tool_pipes(void)
{
    struct pcm_source input = {0};
    struct pcm_sink output = {0};
    char *producer[] = {"sh", "-c", "printf sample", NULL};
    char *consumer[] = {"sh", "-c", "read -r data && test \"$data\" = sample", NULL};
    char buf[7] = {0};
    int status;
    assert(spawn_child(&input, NULL, producer, 0) == 0);
    assert(read(input.fd, buf, 6) == 6 && strcmp(buf, "sample") == 0);
    close(input.fd);
    assert(waitpid(input.pid, &status, 0) == input.pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    assert(spawn_child(NULL, &output, consumer, 1) == 0);
    assert(write(output.fd, "sample\n", 7) == 7);
    close(output.fd);
    assert(waitpid(output.pid, &status, 0) == output.pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    puts("PASS playback tool stdout and capture tool stdin");
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    test_tool_pipes();
    test_ring_basics();
    test_hello_refusals();
    test_session_and_revoke();
    test_window_and_limit();
    puts("ALL PASS");
    return 0;
}
