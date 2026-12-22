// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Regression for native/g3/guest/chrix-virgl-relay.c.
 *
 * Everything here is local: socketpair() drives the raw byte pump, and AF_UNIX peers
 * drive the listener through the -DCHRIX_VIRGL_TEST_ENDPOINT hook. No AF_VSOCK and no
 * network are used, and no Mesa or GPU is involved.
 */
#define CHRIX_VIRGL_UNIT
#include "../../../native/g3/guest/chrix-virgl-relay.c"
#include <assert.h>
#include <pthread.h>
#include <sys/wait.h>

static uint64_t now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000u + (uint64_t)t.tv_nsec / 1000000u;
}

static void wfull(int fd, const void *buf, size_t n)
{
    const uint8_t *b = buf;
    while (n) {
        ssize_t k = write(fd, b, n);
        assert(k > 0);
        b += (size_t)k;
        n -= (size_t)k;
    }
}

static int rfull(int fd, void *buf, size_t n)
{
    uint8_t *b = buf;
    while (n) {
        ssize_t k = read(fd, b, n);
        if (k > 0) { b += (size_t)k; n -= (size_t)k; continue; }
        if (k < 0 && errno == EINTR) continue;
        return -1;
    }
    return 0;
}

/* 1 when fd became readable/HUP within ms, else 0 */
static int wait_readable(int fd, int ms)
{
    uint64_t due = now_ms() + (uint64_t)ms;
    for (;;) {
        int64_t left = (int64_t)(due - now_ms());
        if (left < 0) return 0;
        struct pollfd p = { .fd = fd, .events = POLLIN, .revents = 0 };
        int n = poll(&p, 1, (int)left);
        if (n > 0) return 1;
        if (n < 0 && errno != EINTR) return 0;
    }
}

/* True when the peer closed the connection (EOF, or reset after unread data). */
static int expect_closed(int fd, int ms)
{
    if (!wait_readable(fd, ms)) return 0;
    uint8_t tmp[64];
    ssize_t k = read(fd, tmp, sizeof tmp);
    return k == 0 || (k < 0 && (errno == ECONNRESET || errno == EPIPE));
}

static int wait_child(pid_t pid, int ms)
{
    uint64_t due = now_ms() + (uint64_t)ms;
    for (;;) {
        int status = 0;
        pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid) return status;
        if (r < 0) return -1;
        if ((int64_t)(due - now_ms()) < 0) { kill(pid, SIGKILL); waitpid(pid, &status, 0); return -1; }
        usleep(5000);
    }
}

static int connect_client(const char *path, int ms)
{
    uint64_t due = now_ms() + (uint64_t)ms;
    for (;;) {
        int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) return -1;
        struct sockaddr_un a;
        memset(&a, 0, sizeof a);
        a.sun_family = AF_UNIX;
        strcpy(a.sun_path, path);
        if (connect(fd, (struct sockaddr *)&a, sizeof a) == 0) return fd;
        close(fd);
        if ((int64_t)(due - now_ms()) < 0) return -1;
        usleep(10000);
    }
}

static void child_quiet(void)
{
    int dn = open("/dev/null", O_WRONLY);
    if (dn >= 0) { dup2(dn, 1); dup2(dn, 2); if (dn > 2) close(dn); }
}

static int listen_local(const char *path)
{
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    assert(fd >= 0);
    struct sockaddr_un a;
    memset(&a, 0, sizeof a);
    a.sun_family = AF_UNIX;
    strcpy(a.sun_path, path);
    assert(bind(fd, (struct sockaddr *)&a, sizeof a) == 0);
    assert(listen(fd, 4) == 0);
    return fd;
}

/* ------------------------------------------------------------------ pump over socketpair */

struct pump_run {
    int a, b;
    struct vr_stats st;
    int rc;
    volatile int done;
    pthread_t thread;
};

static void *pump_run_main(void *arg)
{
    struct pump_run *p = arg;
    p->rc = vr_pump(p->a, p->b, &p->st);
    p->done = 1;
    return NULL;
}

struct xfer {
    int fd;
    size_t bytes;
    uint8_t seed;
    pthread_t thread;
};

static void *xfer_writer(void *arg)
{
    struct xfer *x = arg;
    uint8_t buf[4096];
    size_t sent = 0;
    while (sent < x->bytes) {
        size_t n = x->bytes - sent < sizeof buf ? x->bytes - sent : sizeof buf;
        for (size_t i = 0; i < n; i++) buf[i] = (uint8_t)((sent + i) * 7u + x->seed);
        wfull(x->fd, buf, n);
        sent += n;
    }
    return NULL;
}

static void xfer_reader(int fd, size_t bytes, uint8_t seed)
{
    uint8_t buf[4096];
    size_t got = 0;
    while (got < bytes) {
        size_t n = bytes - got < sizeof buf ? bytes - got : sizeof buf;
        assert(rfull(fd, buf, n) == 0);
        for (size_t i = 0; i < n; i++)
            assert(buf[i] == (uint8_t)((got + i) * 7u + seed));
        got += n;
    }
}

static void test_pump_socketpair(void)
{
    int cs[2], hs[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, cs) == 0);
    assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, hs) == 0);
    vr_stop = 0;
    struct pump_run run;
    memset(&run, 0, sizeof run);
    run.a = cs[0]; /* relay-facing end of the "client" socketpair */
    run.b = hs[0]; /* relay-facing end of the "host" socketpair */
    assert(pthread_create(&run.thread, NULL, pump_run_main, &run) == 0);

    /* small ping in both directions: bytes arrive unchanged, in order */
    wfull(cs[1], "vtest0:ping", 11);
    char buf[64];
    assert(rfull(hs[1], buf, 11) == 0 && memcmp(buf, "vtest0:ping", 11) == 0);
    wfull(hs[1], "pong!", 5);
    assert(rfull(cs[1], buf, 5) == 0 && memcmp(buf, "pong!", 5) == 0);

    /* 1 MiB in each direction exercises partial reads/writes through the pump */
    struct xfer up = { .fd = cs[1], .bytes = 1u << 20, .seed = 0x21 };
    assert(pthread_create(&up.thread, NULL, xfer_writer, &up) == 0);
    xfer_reader(hs[1], up.bytes, 0x21);
    pthread_join(up.thread, NULL);
    struct xfer down = { .fd = hs[1], .bytes = 1u << 20, .seed = 0x5c };
    assert(pthread_create(&down.thread, NULL, xfer_writer, &down) == 0);
    xfer_reader(cs[1], down.bytes, 0x5c);
    pthread_join(down.thread, NULL);

    /* client EOF is forwarded as a half-close: the host reads EOF while the pump
     * still drains the other direction, then the host close ends the session. */
    close(cs[1]);
    if (!expect_closed(hs[1], 3000)) assert(0 && "host did not see the client EOF");
    close(hs[1]);
    assert(wait_readable(-1, 0) == 0);
    for (int i = 0; i < 1000 && !run.done; i++) usleep(5000);
    assert(run.done);
    pthread_join(run.thread, NULL);
    assert(run.rc == 0);
    assert(run.st.from_client == 11u + (1u << 20));
    assert(run.st.from_host == 5u + (1u << 20));
    close(cs[0]);
    close(hs[0]);
    printf("PASS pump socketpair: 2 MiB unchanged both ways, EOF half-close, stats %llu/%llu\n",
           run.st.from_client, run.st.from_host);
}

static void test_pump_host_first_close(void)
{
    int cs[2], hs[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, cs) == 0);
    assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, hs) == 0);
    vr_stop = 0;
    struct pump_run run;
    memset(&run, 0, sizeof run);
    run.a = cs[0];
    run.b = hs[0];
    assert(pthread_create(&run.thread, NULL, pump_run_main, &run) == 0);

    /* Host side vanishes first: the client must observe EOF, not a stall. */
    close(hs[1]);
    assert(expect_closed(cs[1], 3000));
    close(cs[1]);
    for (int i = 0; i < 1000 && !run.done; i++) usleep(5000);
    assert(run.done && run.rc == 0);
    pthread_join(run.thread, NULL);
    close(cs[0]);
    close(hs[0]);
    printf("PASS pump host-first close: client sees EOF and the pump ends cleanly\n");
}

/* ------------------------------------------------------------------ listener-level checks */

static void test_explicit_enable(void)
{
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        child_quiet();
        char *argv[] = { "chrix-virgl-relay", "--socket", "/tmp/vr-never/v.sock", NULL };
        _exit(vr_relay_main(3, argv));
    }
    int status = wait_child(pid, 5000);
    assert(status != -1 && WIFEXITED(status) && WEXITSTATUS(status) == 2);
    printf("PASS explicit enable: relay refuses to start without --enable (exit 2)\n");
}

static void test_private_dir(void)
{
    char dir[] = "/tmp/vr-notprivate-XXXXXX";
    assert(mkdtemp(dir) != NULL);
    assert(chmod(dir, 0755) == 0);
    char sock[160];
    snprintf(sock, sizeof sock, "%s/v.sock", dir);
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        child_quiet();
        char *argv[] = { "chrix-virgl-relay", "--enable", "--quiet", "--socket", sock, NULL };
        _exit(vr_relay_main(5, argv));
    }
    int status = wait_child(pid, 5000);
    assert(status != -1 && WIFEXITED(status) && WEXITSTATUS(status) == 3);
    struct stat st;
    assert(stat(sock, &st) != 0 && errno == ENOENT);
    rmdir(dir);
    printf("PASS private directory: shared 0755 dir is refused (exit 3), no socket created\n");
}

static void test_host_unavailable(void)
{
    char dir[] = "/tmp/vr-nohost-XXXXXX";
    assert(mkdtemp(dir) != NULL);
    char sock[160], missing[160], endpoint[200];
    snprintf(sock, sizeof sock, "%s/v.sock", dir);
    snprintf(missing, sizeof missing, "%s/missing.sock", dir);
    snprintf(endpoint, sizeof endpoint, "unix:%s", missing);
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        setenv("CHRIX_VIRGL_ENDPOINT", endpoint, 1);
        child_quiet();
        char *argv[] = { "chrix-virgl-relay", "--enable", "--quiet", "--socket", sock, NULL };
        _exit(vr_relay_main(5, argv));
    }
    int c = connect_client(sock, 5000);
    assert(c >= 0);
    /* No host peer and no network fallback: the relay just closes this client. */
    assert(expect_closed(c, 3000));
    close(c);
    /* The relay is still serving: a second client is accepted and closed the same way. */
    int c2 = connect_client(sock, 2000);
    assert(c2 >= 0);
    assert(expect_closed(c2, 3000));
    close(c2);
    kill(pid, SIGTERM);
    int status = wait_child(pid, 5000);
    assert(status != -1 && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    struct stat st;
    assert(stat(sock, &st) != 0 && errno == ENOENT);
    rmdir(dir);
    printf("PASS host unavailable: client closed without any network fallback, socket removed on SIGTERM\n");
}

static void test_listener_once(void)
{
    char dir[] = "/tmp/vr-once-XXXXXX";
    assert(mkdtemp(dir) != NULL);
    char sock[160], hostpath[160], endpoint[200];
    snprintf(sock, sizeof sock, "%s/v.sock", dir);
    snprintf(hostpath, sizeof hostpath, "%s/host.sock", dir);
    snprintf(endpoint, sizeof endpoint, "unix:%s", hostpath);
    int hl = listen_local(hostpath);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        setenv("CHRIX_VIRGL_ENDPOINT", endpoint, 1);
        child_quiet();
        char *argv[] = { "chrix-virgl-relay", "--enable", "--once", "--quiet", "--socket", sock, NULL };
        _exit(vr_relay_main(6, argv));
    }
    /* The relay accepts the client first and only then connects its vsock peer. */
    int c = connect_client(sock, 5000);
    assert(c >= 0);
    assert(wait_readable(hl, 5000));
    int hc = accept(hl, NULL, NULL);
    assert(hc >= 0);
    char buf[64];
    wfull(c, "vtest0", 6);
    assert(rfull(hc, buf, 6) == 0 && memcmp(buf, "vtest0", 6) == 0);
    wfull(hc, "reply!", 6);
    assert(rfull(c, buf, 6) == 0 && memcmp(buf, "reply!", 6) == 0);

    /* Single client: a second connection waits in the backlog and is never serviced. */
    int c2 = connect_client(sock, 1000);

    close(c);
    assert(expect_closed(hc, 3000));
    close(hc);
    close(hl);
    int status = wait_child(pid, 5000);
    assert(status != -1 && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    struct stat st;
    assert(stat(sock, &st) != 0 && errno == ENOENT);
    if (c2 >= 0) {
        /* --once exited instead of accepting the queued client. */
        assert(expect_closed(c2, 3000));
        close(c2);
    }
    rmdir(dir);
    printf("PASS listener --once: raw echo through the private UNIX socket, socket unlinked on exit\n");
}

static void test_listener_sequential(void)
{
    char dir[] = "/tmp/vr-seq-XXXXXX";
    assert(mkdtemp(dir) != NULL);
    char sock[160], hostpath[160], endpoint[200];
    snprintf(sock, sizeof sock, "%s/v.sock", dir);
    snprintf(hostpath, sizeof hostpath, "%s/host.sock", dir);
    snprintf(endpoint, sizeof endpoint, "unix:%s", hostpath);
    int hl = listen_local(hostpath);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        setenv("CHRIX_VIRGL_ENDPOINT", endpoint, 1);
        child_quiet();
        char *argv[] = { "chrix-virgl-relay", "--enable", "--quiet", "--socket", sock, NULL };
        _exit(vr_relay_main(5, argv));
    }
    char buf[64];
    for (int round = 0; round < 2; round++) {
        int c = connect_client(sock, 5000);
        assert(c >= 0);
        assert(wait_readable(hl, 5000));
        int hc = accept(hl, NULL, NULL);
        assert(hc >= 0);
        const char *q = round == 0 ? "one" : "two";
        wfull(c, q, 3);
        assert(rfull(hc, buf, 3) == 0 && memcmp(buf, q, 3) == 0);
        const char *a = round == 0 ? "uno" : "dos";
        wfull(hc, a, 3);
        assert(rfull(c, buf, 3) == 0 && memcmp(buf, a, 3) == 0);
        close(c);
        assert(expect_closed(hc, 3000));
        close(hc);
    }
    kill(pid, SIGTERM);
    int status = wait_child(pid, 5000);
    assert(status != -1 && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    struct stat st;
    assert(stat(sock, &st) != 0 && errno == ENOENT);
    close(hl);
    rmdir(dir);
    printf("PASS listener serve: two sequential single clients, SIGTERM cleans up the socket\n");
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    vr_stop = 0;
    test_pump_socketpair();
    test_pump_host_first_close();
    test_explicit_enable();
    test_private_dir();
    test_host_unavailable();
    test_listener_once();
    test_listener_sequential();
    puts("ALL PASS");
    return 0;
}
