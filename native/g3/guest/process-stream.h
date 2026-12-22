/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Private guest process channel. The tagged agent owns the socketpair's outer
 * end. A relay serves exactly one launch, pins its child PID through teardown,
 * and drops the process group on loss of the connection or lease. */
#include <sys/syscall.h>
#include <sys/time.h>

enum { PROC_CHUNK = 16384, PROC_SPEC = 24580, PROC_LEASE = 15 };
static int proc_recv(int fd, unsigned char *dst, unsigned max) {
    uint32_t n;
    if (stream(fd, &n, 4, 0) || n == 0 || n > max || stream(fd, dst, n, 0)) return -1;
    return (int)n;
}

static int proc_send(int fd, void *data, uint32_t len) {
    return stream(fd, &len, 4, 1) || stream(fd, data, len, 1);
}

#include "process-accounting.h"
static struct relay_slot { pid_t pid; int accounted; struct proc_account account; } relays[STREAM_SLOTS];

static void process_reap(void) {
    for (int i = 0; i < STREAM_SLOTS; ++i) {
        struct relay_slot *s = &relays[i];
        if (s->pid > 0) {
            pid_t rc = waitpid(s->pid, NULL, WNOHANG);
            if (rc == s->pid || (rc < 0 && errno == ECHILD)) s->pid = 0;
        }
        if (!s->pid && s->accounted && account_reap(&s->account)) s->accounted = 0;
    }
}

struct proc_job {
    pid_t pid;
    int tty, in, out, err, status, eof_left;
    long long deadline, kill_at;
    struct proc_account *account;
};

static void proc_close(struct proc_job *p) {
    if (p->account) (void)account_finish(p->account);
    if (p->pid > 0) {
        kill(-p->pid, SIGKILL);
        kill(p->pid, SIGKILL);
        while (waitpid(p->pid, NULL, 0) < 0 && errno == EINTR) {}
        p->pid = 0;
    }
    if (p->tty >= 0) close(p->tty);
    else { arg_close(&p->in); arg_close(&p->out); arg_close(&p->err); }
}

static void proc_failed(int fd, unsigned char status) {
    while (write(fd, &status, 1) < 0 && errno == EINTR) {}
    _exit(status);
}

static int proc_resize(int master, unsigned cols, unsigned rows) {
    if (!rows || !cols) return EINVAL;
    struct winsize size = {.ws_col = (unsigned short)cols, .ws_row = (unsigned short)rows};
    return ioctl(master, TIOCSWINSZ, &size) ? errno : 0;
}

static int proc_terminal(int master, unsigned cols, unsigned rows, int explicit_program) {
    char name[96];
    if (master < 0 || grantpt(master) || unlockpt(master) || ptsname_r(master, name, sizeof(name)) ||
        proc_resize(master, cols, rows)) return -1;
    int slave = open(name, O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (slave >= 0 && explicit_program) {
        struct termios t;
        if (tcgetattr(slave, &t)) { close(slave); return -1; }
        t.c_oflag &= ~ONLCR;
        t.c_lflag &= ~(ECHO | ECHONL);
        if (tcsetattr(slave, TCSANOW, &t)) { close(slave); return -1; }
    }
    return slave;
}

static void proc_tty_user(int error_fd, const char *cwd) {
    errno = 0;
    struct passwd *pw = getpwnam("mio");
    if (!pw && errno && errno != ENOENT) proc_failed(error_fd, 126);
    const char *home = pw ? pw->pw_dir : "/root";
    if (setenv("HOME", home, 1) || setenv("TERM", "xterm-256color", 1) || setenv("COLORTERM", "truecolor", 1))
        proc_failed(error_fd, 126);
    if (pw) {
        uid_t uid = pw->pw_uid;
        gid_t gid = pw->pw_gid;
        if (fchown(0, uid, gid) || fchmod(0, 0620) || setenv("USER", "mio", 1) || setenv("LOGNAME", "mio", 1) ||
            initgroups("mio", gid) || setgid(gid) || setuid(uid)) proc_failed(error_fd, 126);
    }
    if (chdir(*cwd ? cwd : getenv("HOME"))) proc_failed(error_fd, 126);
}

/* The first request is timeout_ms, EXE1, cols, rows, pipe flags, reserved,
 * argc, NUL-terminated cwd then exactly argc literal strings. Both ABIs are LE. */
static int proc_launch(struct proc_job *p, unsigned char *data, int size) {
    const char *tag = p->account ? "EXA1" : "EXE1";
    if (size < 17 || memcmp(data + 4, tag, 4) || data[13] || data[12] > 7) return -1;
    uint32_t timeout;
    memcpy(&timeout, data, 4);
    unsigned cols = arg_u16(data + 8), rows = arg_u16(data + 10), argc = arg_u16(data + 14);
    if (timeout > INT32_MAX || (!cols != !rows) || (!cols && !argc) || argc > (unsigned)size - 17) return -1;
    char **argv = calloc(argc + 3, sizeof(*argv));
    if (!argv) return -1;
    char *cwd = (char *)data + 16, *cursor = cwd, *end = (char *)data + size;
    for (unsigned i = 0; i <= argc; ++i) {
        if (i) argv[i - 1] = cursor;
        char *nul = memchr(cursor, 0, (size_t)(end - cursor));
        if (!nul) { free(argv); return -1; }
        cursor = nul + 1;
    }
    if (cursor != end || (argc && !argv[0][0]) || (*cwd != '/' && (*cwd || !cols))) { free(argv); return -1; }
    if (!argc) { argv[0] = access("/bin/bash", X_OK) ? "/bin/sh" : "/bin/bash"; argv[1] = "-i"; }
    int child[3] = {-1, -1, -1}, ack[2] = {-1, -1}, rc = -1;
    int *parent[3] = {&p->in, &p->out, &p->err};
    if (pipe2(ack, O_CLOEXEC)) goto done;
    if (cols) {
        p->tty = posix_openpt(O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
        child[0] = proc_terminal(p->tty, cols, rows, argc != 0);
        if (child[0] < 0) goto done;
        p->in = p->out = p->tty;
    } else {
        for (int i = 0; i < 3; i++) {
            if (data[12] & (1u << i)) {
                int pair[2];
                if (pipe2(pair, O_CLOEXEC)) goto done;
                child[i] = pair[i != 0];
                *parent[i] = pair[i == 0];
                if (arg_nonblock(*parent[i])) goto done;
            } else if ((child[i] = open("/dev/null", O_RDWR | O_CLOEXEC)) < 0) goto done;
        }
    }
    p->deadline = timeout ? clockms() + timeout : LLONG_MAX;
    pid_t relay = getpid();
    p->pid = p->account ? chrix_task_clone(&p->account->group) : fork();
    if (p->pid < 0) goto done;
    if (!p->pid) {
        signal(SIGPIPE, SIG_DFL);
        if (setsid() < 0 || (cols && ioctl(child[0], TIOCSCTTY, 0))) proc_failed(ack[1], 126);
        for (int i = 0; i < 3; ++i) if (dup2(child[cols ? 0 : i], i) < 0) proc_failed(ack[1], 126);
        if (p->account) {
            struct proc_account *a = p->account;
            if ((cols && (fchown(0, a->uid, a->gid) || fchmod(0, 0620) || setenv("TERM", "xterm-256color", 1))) ||
                setenv("HOME", "/nonexistent", 1) || setenv("USER", "nobody", 1) || setenv("LOGNAME", "nobody", 1) ||
                chrix_task_unprivileged(&a->group, a->uid, a->gid, relay) || chdir(*cwd ? cwd : "/")) proc_failed(ack[1], 126);
        } else if (cols) proc_tty_user(ack[1], cwd);
        else if (chdir(cwd)) proc_failed(ack[1], 126);
        execvp(argv[0], argv);
        proc_failed(ack[1], errno == ENOENT ? 127 : 126);
    }
    arg_close(&ack[1]);
    struct pollfd check = {ack[0], POLLIN, 0};
    int ready;
    do { ready = poll(&check, 1, 10000); } while (ready < 0 && errno == EINTR);
    if (ready > 0) {
        unsigned char status = 0;
        ssize_t read_ack;
        do { read_ack = read(ack[0], &status, 1); } while (read_ack < 0 && errno == EINTR);
        if (!read_ack) rc = 0;
        else if (read_ack == 1 && (status == 126 || status == 127)) rc = status;
    }
done:
    free(argv);
    for (int i = 0; i < 3; ++i) arg_close(&child[i]);
    arg_close(&ack[0]); arg_close(&ack[1]);
    return rc;
}

static int proc_output(int *fd, int tty, unsigned char *out, unsigned limit) {
    if (*fd < 0 || !limit) return 0;
    ssize_t n = read(*fd, out, limit);
    if (n > 0) return (int)n;
    if (n < 0 && (errno == EAGAIN || errno == EINTR)) return 0;
    if (n < 0 && !(tty && errno == EIO)) return -1;
    if (tty) *fd = -1;
    else arg_close(fd);
    return 0;
}

static int proc_input(struct proc_job *p, const unsigned char *data, size_t n, int eof) {
    if (p->in < 0) return 0;
    ssize_t sent = n ? write(p->in, data, n) : 0;
    if (sent < 0) {
        if (errno == EINTR || errno == EAGAIN) return 0;
        if (errno != EPIPE && !(p->tty >= 0 && errno == EIO)) return -1;
        if (p->tty >= 0) p->in = -1;
        else arg_close(&p->in);
        return 0;
    }
    if (!eof || (size_t)sent < n) return (int)sent;
    if (p->tty < 0) arg_close(&p->in);
    else {
        struct termios t;
        if (!tcgetattr(p->in, &t) && (t.c_lflag & ICANON) && t.c_cc[VEOF]) {
            unsigned char ends[2] = {t.c_cc[VEOF], t.c_cc[VEOF]};
            ssize_t k = write(p->in, ends, (size_t)p->eof_left);
            if (k > 0) p->eof_left -= (int)k;
            if (p->eof_left && (k > 0 || errno == EAGAIN || errno == EINTR)) return (int)sent;
        }
        p->in = -1;
    }
    return (int)sent;
}

static int proc_step(struct proc_job *p, unsigned char *frame_in, int n, int sock) {
    if (n < 10 || frame_in[0] > 5 || frame_in[1] > 1) return -1;
    unsigned action = frame_in[0], a = arg_u16(frame_in + 2), b = arg_u16(frame_in + 4);
    unsigned out = arg_u16(frame_in + 6), err = arg_u16(frame_in + 8);
    if (out > PROC_CHUNK || err > PROC_CHUNK || (action == 1 && (!a || a > 64))) return -1;
    if (p->pid > 0) {
        siginfo_t info = {0};
        if (waitid(P_PID, (id_t)p->pid, &info, WNOHANG | WNOWAIT | WEXITED) < 0 && errno != EINTR) return -1;
        if (info.si_pid == p->pid) {
            if (p->account) { if (account_finish(p->account)) return -1; }
            else kill(-p->pid, SIGKILL);
            int st;
            while (waitpid(p->pid, &st, 0) < 0) if (errno != EINTR) return -1;
            p->pid = 0;
            if (p->status < 0) p->status = WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
            if (p->tty >= 0) p->in = -1;
            else arg_close(&p->in);
        }
    }
    long long now = clockms();
    int ack = 0;
    if (action == 1 || action == 2) {
        if (!p->pid) ack = ESRCH;
        else if (kill(-p->pid, action == 1 ? (int)a : SIGTERM)) ack = errno;
        else if (action == 2 && p->kill_at == LLONG_MAX) p->kill_at = now + 250;
    } else if (action == 4) ack = p->tty < 0 ? ENOENT : proc_resize(p->tty, a, b);
    else if (action == 5) {
        if (p->tty < 0) ack = ENOENT;
        else {
            arg_close(&p->tty); p->in = p->out = -1;
            if (p->pid > 0) { kill(-p->pid, SIGHUP); p->kill_at = now + 250; }
        }
    }
    if (p->pid > 0 && (action == 3 || now >= p->deadline || now >= p->kill_at)) {
        if (action == 3 || now >= p->deadline) p->status = 124;
        if (p->account) { if (chrix_task_action(&p->account->group, 0, 1)) return -1; }
        else kill(-p->pid, SIGKILL);
        p->kill_at = p->deadline = LLONG_MAX;
    }
    int sent = proc_input(p, frame_in + 10, (size_t)(n - 10), frame_in[1]);
    int so = proc_output(&p->out, p->tty >= 0, result + 12, out);
    if (sent < 0 || so < 0) return -1;
    int se = proc_output(&p->err, 0, result + 12 + so, err);
    if (se < 0) return -1;
    int done = !p->pid && p->out < 0 && p->err < 0 ? p->status : -1;
    uint16_t h[6] = {(uint16_t)sent, (uint16_t)so, (uint16_t)se, (uint16_t)done, (uint16_t)ack, (uint16_t)(p->in < 0)};
    memcpy(result, h, sizeof(h));
    if (proc_send(sock, result, (uint32_t)(12 + so + se))) return -1;
    return done >= 0 && p->tty < 0 && !p->account;
}

static void proc_relay(int sock, struct proc_account *account) {
    struct timeval lease = {.tv_sec = PROC_LEASE};
    if (setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &lease, sizeof(lease)) ||
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &lease, sizeof(lease))) return;
    struct proc_job p = {.tty=-1, .in=-1, .out=-1, .err=-1, .status=-1, .eof_left=2, .kill_at=LLONG_MAX, .account=account};
    int n = proc_recv(sock, req, PROC_SPEC);
    if (account && n >= 0) {
        if (account_reply(account, req, n, 1, sock)) { proc_close(&p); return; }
        n = proc_recv(sock, req, PROC_SPEC);
        if (n == ACC_REQ && !memcmp(req, "EXA1", 4)) {
            if (req[4] == ACC_RETIRE) (void)account_reply(account, req, n, 0, sock);
            proc_close(&p); return;
        }
    }
    if (n < 0) { proc_close(&p); return; }
    int launched = proc_launch(&p, req, n);
    if (account && launched != 0) {
        // A failed exec writes 126/127 and then exits. Reap that child before
        // retiring its group, so cleanup cannot replace the exit with SIGKILL.
        if (launched > 0 && p.pid > 0) {
            int status;
            pid_t exited;
            do exited = waitpid(p.pid, &status, 0); while (exited < 0 && errno == EINTR);
            if (exited != p.pid) { proc_close(&p); return; }
            p.pid = 0;
            p.status = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
            if (p.tty >= 0) p.in = -1;
            else arg_close(&p.in);
        }
        if (launched < 0) launched = 126;
        if (!p.pid && p.status < 0) p.status = launched;
        if (account_finish(account)) { proc_close(&p); return; }
    }
    unsigned char status = (unsigned char)launched;
    if (launched >= 0 && !proc_send(sock, &status, 1)) {
        for (;;) {
            n = proc_recv(sock, req, 10 + PROC_CHUNK);
            if (account && n == ACC_REQ && !memcmp(req, "EXA1", 4)) {
                if (account_reply(account, req, n, 0, sock)) break;
            } else if (n < 0 || proc_step(&p, req, n, sock)) break;
        }
    }
    proc_close(&p);
}

static int process_open(const char *path, const unsigned char *data, size_t len, int *used) {
    if (strcmp(path, "EXE1")) return EINVAL;
    if (len == 4 && !memcmp(data, "EXA1", 4)) return account_capabilities(used, 0);
    if (len == 4 && !memcmp(data, "EXA2", 4)) return account_capabilities(used, 1);
    char id[33] = {0};
    if (len) {
        if (len != 32 || memchr(data, 0, len)) return EINVAL;
        memcpy(id, data, len);
        if (!chrix_task_id(id)) return EINVAL;
    }
    process_reap();
    int i, j;
    for (i = 0; i < STREAM_SLOTS && tcp_streams[i].active; ++i) {}
    for (j = 0; j < STREAM_SLOTS && (relays[j].pid || relays[j].accounted); ++j) {}
    if (i == STREAM_SLOTS || j == STREAM_SLOTS) return EBUSY;
    struct tcp_stream *s = &tcp_streams[i];
    if (getrandom(s->id, 16, 0) != 16) return EIO;
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair)) return errno;
    if (arg_nonblock(pair[0])) { int e=errno; close(pair[0]); close(pair[1]); return e; }
    struct relay_slot *slot = &relays[j];
    slot->account = (struct proc_account){.group={.parent=-1, .dir=-1}};
    if (len && account_open(id, &slot->account)) { close(pair[0]); close(pair[1]); return EOPNOTSUPP; }
    slot->accounted = len != 0;
    pid_t pid = fork();
    if (pid < 0) { int e=errno; process_reap(); close(pair[0]); close(pair[1]); return e; }
    if (!pid) {
        close(pair[0]);
        if (pair[1] != 3 && dup3(pair[1], 3, O_CLOEXEC) < 0) _exit(125);
        struct proc_account *a = slot->accounted ? &slot->account : NULL;
        if (a) {
            int parent = fcntl(a->group.parent, F_DUPFD_CLOEXEC, 6);
            int dir = fcntl(a->group.dir, F_DUPFD_CLOEXEC, 6);
            if (parent < 0 || dir < 0 || dup3(parent, 4, O_CLOEXEC) < 0 || dup3(dir, 5, O_CLOEXEC) < 0) _exit(125);
            a->group.parent = 4; a->group.dir = 5;
        }
        /* Only the new relay's socket and, if present, its two group FDs survive. */
        if (syscall(SYS_close_range, a ? 6u : 4u, ~0u, 0u)) _exit(125);
        proc_relay(3, a);
        _exit(0);
    }
    slot->pid = pid;
    close(pair[1]);
    s->fd = pair[0]; s->rd_eof = s->wr_closed = 0;
    s->expiry = clockms() + STREAM_LEASE_MS; s->active = 1;
    memcpy(result, s->id, 16); memcpy(result + 16, len ? "EXA1\0\0\0" : "EXE1\0\0\0", 8); *used = 24;
    return 0;
}
