/* SPDX-License-Identifier: GPL-2.0-or-later */
/* F2.4 live x86-64 guest probe: Landlock ABI v11 (FS + TCP/UDP + scope + multi-agent),
 * seccomp-BPF (strict + filter + user_notif), observable eBPF (maps + socket filter),
 * and controlled io_uring (ring I/O + O_* translation + boundary rejects + disable policy).
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <netinet/in.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (errno=%d %s)\n", \
                __FILE__, __LINE__, ##__VA_ARGS__, errno, strerror(errno)); \
        exit(1); \
    } \
} while (0)

/* ---- Exact Linux 7.3.4 x86-64 UAPI definitions (self-contained) ---- */
#ifndef __NR_seccomp
#define __NR_seccomp 317
#endif
#ifndef __NR_bpf
#define __NR_bpf 321
#endif
#ifndef __NR_io_uring_setup
#define __NR_io_uring_setup 425
#endif
#ifndef __NR_io_uring_enter
#define __NR_io_uring_enter 426
#endif
#ifndef __NR_io_uring_register
#define __NR_io_uring_register 427
#endif
#ifndef __NR_landlock_create_ruleset
#define __NR_landlock_create_ruleset 444
#endif
#ifndef __NR_landlock_add_rule
#define __NR_landlock_add_rule 445
#endif
#ifndef __NR_landlock_restrict_self
#define __NR_landlock_restrict_self 446
#endif

/* Landlock ABI v11 */
#define LL_CREATE_VERSION (1U << 0)
#define LL_RULE_PATH_BENEATH 1
#define LL_RULE_NET_PORT 2
#define LL_FS_EXECUTE     (1ULL << 0)
#define LL_FS_WRITE_FILE  (1ULL << 1)
#define LL_FS_READ_FILE   (1ULL << 2)
#define LL_FS_READ_DIR    (1ULL << 3)
#define LL_FS_REMOVE_DIR  (1ULL << 4)
#define LL_FS_REMOVE_FILE (1ULL << 5)
#define LL_FS_MAKE_DIR    (1ULL << 7)
#define LL_FS_MAKE_REG    (1ULL << 8)
#define LL_FS_TRUNCATE    (1ULL << 14)
#define LL_NET_BIND_TCP         (1ULL << 0)
#define LL_NET_CONNECT_TCP      (1ULL << 1)
#define LL_NET_BIND_UDP         (1ULL << 2)
#define LL_NET_CONNECT_SEND_UDP (1ULL << 3)
#define LL_SCOPE_ABSTRACT_UNIX  (1ULL << 0)
#define LL_SCOPE_SIGNAL         (1ULL << 1)

struct ll_ruleset_attr {
    uint64_t handled_access_fs;
    uint64_t handled_access_net;
    uint64_t scoped;
    uint64_t quiet_access_fs;
    uint64_t quiet_access_net;
    uint64_t quiet_scoped;
};
struct ll_path_beneath_attr {
    uint64_t allowed_access;
    int32_t parent_fd;
} __attribute__((packed));
struct ll_net_port_attr {
    uint64_t allowed_access;
    uint64_t port;
};

/* seccomp + user_notif */
#define SC_SET_MODE_STRICT 0
#define SC_SET_MODE_FILTER 1
#define SC_FILTER_FLAG_NEW_LISTENER (1UL << 3)
#define SC_RET_KILL_PROCESS 0x80000000U
#define SC_RET_ERRNO        0x00050000U
#define SC_RET_USER_NOTIF   0x7fc00000U
#define SC_RET_ALLOW        0x7fff0000U
#define SC_USER_NOTIF_FLAG_CONTINUE (1U << 0)

struct sc_data {
    int nr;
    uint32_t arch;
    uint64_t instruction_pointer;
    uint64_t args[6];
};
struct sc_notif {
    uint64_t id;
    uint32_t pid;
    uint32_t flags;
    struct sc_data data;
};
struct sc_notif_resp {
    uint64_t id;
    int64_t val;
    int32_t error;
    uint32_t flags;
};
#define SC_IOCTL_NOTIF_RECV     _IOWR('!', 0, struct sc_notif)
#define SC_IOCTL_NOTIF_SEND     _IOWR('!', 1, struct sc_notif_resp)
#define SC_IOCTL_NOTIF_ID_VALID _IOW('!', 2, uint64_t)

/* BPF */
#define MY_BPF_MAP_CREATE          0
#define MY_BPF_MAP_LOOKUP_ELEM     1
#define MY_BPF_MAP_UPDATE_ELEM     2
#define MY_BPF_PROG_LOAD           5
#define MY_BPF_OBJ_GET_INFO_BY_FD  15
#define MY_BPF_MAP_TYPE_ARRAY      2
#define MY_BPF_PROG_TYPE_SOCKET_FILTER 1
#ifndef SO_ATTACH_BPF
#define SO_ATTACH_BPF 50
#endif

struct my_bpf_insn {
    uint8_t code;
    uint8_t regs;
    int16_t off;
    int32_t imm;
};
union my_bpf_attr {
    struct {
        uint32_t map_type;
        uint32_t key_size;
        uint32_t value_size;
        uint32_t max_entries;
        uint32_t map_flags;
        uint32_t inner_map_fd;
        uint32_t numa_node;
        char map_name[16];
    } map_create;
    struct {
        uint32_t map_fd;
        uint32_t pad;
        uint64_t key;
        uint64_t value;
        uint64_t flags;
    } map_elem;
    struct {
        uint32_t prog_type;
        uint32_t insn_cnt;
        uint64_t insns;
        uint64_t license;
        uint32_t log_level;
        uint32_t log_size;
        uint64_t log_buf;
        uint32_t kern_version;
        uint32_t prog_flags;
        char prog_name[16];
    } prog_load;
    struct {
        uint32_t bpf_fd;
        uint32_t info_len;
        uint64_t info;
    } info;
    uint64_t raw[16];
};
struct my_bpf_map_info {
    uint32_t type;
    uint32_t id;
    uint32_t key_size;
    uint32_t value_size;
    uint32_t max_entries;
    uint32_t map_flags;
    char name[16];
    uint8_t rest[64];
};
struct my_bpf_prog_info {
    uint32_t type;
    uint32_t id;
    uint8_t tag[8];
    uint32_t jited_prog_len;
    uint32_t xlated_prog_len;
    uint64_t jited_prog_insns;
    uint64_t xlated_prog_insns;
    uint64_t load_time;
    uint32_t created_by_uid;
    uint32_t nr_map_ids;
    uint64_t map_ids;
    char name[16];
    uint8_t rest[128];
};

/* io_uring */
#define UR_SETUP_IOPOLL            (1U << 0)
#define UR_SETUP_SQPOLL            (1U << 1)
#define UR_SETUP_NO_MMAP           (1U << 14)
#define UR_SETUP_REGISTERED_FD_ONLY (1U << 15)
#define UR_ENTER_GETEVENTS         (1U << 0)
#define UR_ENTER_SQ_WAKEUP         (1U << 1)
#define UR_OFF_SQ_RING             0ULL
#define UR_OFF_CQ_RING             0x8000000ULL
#define UR_OFF_SQES                0x10000000ULL
#define UR_OP_NOP                  0
#define UR_OP_FSYNC                3
#define UR_OP_OPENAT               18
#define UR_OP_READ                 22
#define UR_OP_WRITE                23
#define UR_OP_PIPE                 62
#define UR_REG_PROBE               8
#define UR_REG_PBUF_RING           22
#define UR_REG_NAPI                27
#define UR_REG_ZCRX_IFQ            32
#define UR_REG_MEM_REGION          34

struct ur_sqring_offsets {
    uint32_t head, tail, ring_mask, ring_entries, flags, dropped, array, resv1;
    uint64_t user_addr;
};
struct ur_cqring_offsets {
    uint32_t head, tail, ring_mask, ring_entries, overflow, cqes, flags, resv1;
    uint64_t user_addr;
};
struct ur_params {
    uint32_t sq_entries, cq_entries, flags, sq_thread_cpu, sq_thread_idle, features, wq_fd;
    uint32_t resv[3];
    struct ur_sqring_offsets sq_off;
    struct ur_cqring_offsets cq_off;
};
struct ur_sqe {
    uint8_t opcode, flags;
    uint16_t ioprio;
    int32_t fd;
    uint64_t off;
    uint64_t addr;
    uint32_t len;
    uint32_t op_flags;
    uint64_t user_data;
    uint16_t buf_index;
    uint16_t personality;
    int32_t splice_fd_in;
    uint64_t addr3;
    uint64_t pad2;
};
struct ur_cqe {
    uint64_t user_data;
    int32_t res;
    uint32_t flags;
};
struct ur_probe_op {
    uint8_t op, resv;
    uint16_t flags;
    uint32_t resv2;
};
struct ur_probe {
    uint8_t last_op, ops_len;
    uint16_t resv;
    uint32_t resv2[3];
    struct ur_probe_op ops[64];
};

static int make_tcp_listener(uint16_t *port_out) {
    int s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(s >= 0, "tcp socket");
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = 0;
    CHECK(bind(s, (struct sockaddr *)&a, sizeof(a)) == 0, "tcp bind");
    CHECK(listen(s, 8) == 0, "tcp listen");
    socklen_t alen = sizeof(a);
    CHECK(getsockname(s, (struct sockaddr *)&a, &alen) == 0, "tcp getsockname");
    *port_out = ntohs(a.sin_port);
    return s;
}

static int make_udp_listener(uint16_t *port_out) {
    int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    CHECK(s >= 0, "udp socket");
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = 0;
    CHECK(bind(s, (struct sockaddr *)&a, sizeof(a)) == 0, "udp bind");
    socklen_t alen = sizeof(a);
    CHECK(getsockname(s, (struct sockaddr *)&a, &alen) == 0, "udp getsockname");
    *port_out = ntohs(a.sin_port);
    return s;
}

static int try_tcp_connect(uint16_t port) {
    int s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0) return -errno;
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(port);
    int rc = connect(s, (struct sockaddr *)&a, sizeof(a));
    int e = rc == 0 ? 0 : -errno;
    close(s);
    return e;
}

static int try_udp_send(uint16_t port) {
    int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (s < 0) return -errno;
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(port);
    int rc = connect(s, (struct sockaddr *)&a, sizeof(a));
    int e = 0;
    if (rc < 0) {
        e = -errno;
    } else {
        const char msg[] = "UDP!";
        ssize_t n = send(s, msg, 4, 0);
        if (n != 4) e = -errno;
    }
    close(s);
    return e;
}

static int try_bind_port(int socktype, uint16_t port) {
    int s = socket(AF_INET, socktype | SOCK_CLOEXEC, 0);
    if (s < 0) return -errno;
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(port);
    int rc = bind(s, (struct sockaddr *)&a, sizeof(a));
    int e = rc == 0 ? 0 : -errno;
    close(s);
    return e;
}

static void write_file_str(const char *path, const char *s) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    CHECK(fd >= 0, "open %s", path);
    CHECK(write(fd, s, strlen(s)) == (ssize_t)strlen(s), "write %s", path);
    close(fd);
}

static void run_landlock(void) {
    long abi = syscall(__NR_landlock_create_ruleset, NULL, 0, LL_CREATE_VERSION);
    CHECK(abi >= 6, "landlock ABI version expected >= 6, got %ld", abi);

    /* Unknown flags negative check */
    errno = 0;
    long bad = syscall(__NR_landlock_create_ruleset, NULL, 0, 0xdead0000U);
    CHECK(bad == -1 && errno == EINVAL, "landlock unknown flag expected -EINVAL, got %ld errno=%d", bad, errno);

    char root[] = "/tmp/f24-ll-XXXXXX";
    CHECK(mkdtemp(root) != NULL, "mkdtemp");
    char dirA[128], dirB[128], fA[256], fB[256];
    snprintf(dirA, sizeof(dirA), "%s/agentA", root);
    snprintf(dirB, sizeof(dirB), "%s/agentB", root);
    snprintf(fA, sizeof(fA), "%s/secret.txt", dirA);
    snprintf(fB, sizeof(fB), "%s/secret.txt", dirB);
    CHECK(mkdir(dirA, 0755) == 0 && mkdir(dirB, 0755) == 0, "mkdir agents");
    write_file_str(fA, "AGENT_A_SECRET");
    write_file_str(fB, "AGENT_B_SECRET");

    uint16_t tcpA = 0, tcpB = 0, udpA = 0, udpB = 0;
    int sTcpA = make_tcp_listener(&tcpA);
    int sTcpB = make_tcp_listener(&tcpB);
    int sUdpA = make_udp_listener(&udpA);
    int sUdpB = make_udp_listener(&udpB);
    uint16_t bindAllow = 47321, bindDeny = 47322;
    pid_t parent_pid = getpid();

    /* Parallel multi-agent micro-jail proof: Agent A and Agent B concurrently isolated */
    pid_t pids[2];
    for (int id = 0; id < 2; id++) {
        pid_t c = fork();
        CHECK(c >= 0, "fork agent %d", id);
        if (c == 0) {
            const char *myDir = id == 0 ? dirA : dirB;
            const char *myFile = id == 0 ? fA : fB;
            const char *otherFile = id == 0 ? fB : fA;
            uint16_t myTcp = id == 0 ? tcpA : tcpB;
            uint16_t otherTcp = id == 0 ? tcpB : tcpA;
            uint16_t myUdp = id == 0 ? udpA : udpB;
            uint16_t otherUdp = id == 0 ? udpB : udpA;

            struct ll_ruleset_attr attr = {0};
            attr.handled_access_fs = LL_FS_READ_FILE | LL_FS_WRITE_FILE | LL_FS_READ_DIR | LL_FS_MAKE_REG | LL_FS_TRUNCATE;
            attr.handled_access_net = LL_NET_BIND_TCP | LL_NET_CONNECT_TCP | LL_NET_BIND_UDP | LL_NET_CONNECT_SEND_UDP;
            attr.scoped = LL_SCOPE_SIGNAL | LL_SCOPE_ABSTRACT_UNIX;

            int rfd = (int)syscall(__NR_landlock_create_ruleset, &attr, 24, 0);
            CHECK(rfd >= 0, "agent %d create_ruleset", id);

            int dfd = open(myDir, O_PATH | O_CLOEXEC);
            CHECK(dfd >= 0, "agent %d open myDir", id);
            struct ll_path_beneath_attr pb = {
                .allowed_access = LL_FS_READ_FILE | LL_FS_WRITE_FILE | LL_FS_READ_DIR | LL_FS_MAKE_REG | LL_FS_TRUNCATE,
                .parent_fd = dfd,
            };
            CHECK(syscall(__NR_landlock_add_rule, rfd, LL_RULE_PATH_BENEATH, &pb, 0) == 0, "add path rule");
            close(dfd);

            /* Allow own TCP connect, own UDP send, ephemeral UDP bind (port 0), and bindAllow for agent 0 */
            struct ll_net_port_attr np_tcp = { .allowed_access = LL_NET_CONNECT_TCP, .port = myTcp };
            CHECK(syscall(__NR_landlock_add_rule, rfd, LL_RULE_NET_PORT, &np_tcp, 0) == 0, "add tcp rule");
            struct ll_net_port_attr np_udp = { .allowed_access = LL_NET_CONNECT_SEND_UDP, .port = myUdp };
            CHECK(syscall(__NR_landlock_add_rule, rfd, LL_RULE_NET_PORT, &np_udp, 0) == 0, "add udp rule");
            struct ll_net_port_attr np_udp_eph = { .allowed_access = LL_NET_BIND_UDP, .port = 0 };
            CHECK(syscall(__NR_landlock_add_rule, rfd, LL_RULE_NET_PORT, &np_udp_eph, 0) == 0, "add udp eph bind rule");
            if (id == 0) {
                struct ll_net_port_attr np_bind = { .allowed_access = LL_NET_BIND_TCP | LL_NET_BIND_UDP, .port = bindAllow };
                CHECK(syscall(__NR_landlock_add_rule, rfd, LL_RULE_NET_PORT, &np_bind, 0) == 0, "add bindAllow rule");
            }

            CHECK(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0, "no_new_privs");
            CHECK(syscall(__NR_landlock_restrict_self, rfd, 0) == 0, "restrict_self");
            close(rfd);

            /* Positive FS: own file readable + writable */
            int fd = open(myFile, O_RDONLY);
            CHECK(fd >= 0, "agent %d read own file", id);
            char buf[64] = {0};
            ssize_t n = read(fd, buf, sizeof(buf) - 1);
            close(fd);
            CHECK(n > 0 && strstr(buf, id == 0 ? "AGENT_A_SECRET" : "AGENT_B_SECRET") != NULL, "own content");
            char ownOut[256];
            snprintf(ownOut, sizeof(ownOut), "%s/written.txt", myDir);
            write_file_str(ownOut, "OK");

            /* Negative FS: other agent's file MUST fail with EACCES */
            errno = 0;
            int denied = open(otherFile, O_RDONLY);
            CHECK(denied < 0 && errno == EACCES, "agent %d other file expected EACCES, got fd=%d errno=%d", id, denied, errno);

            /* Positive TCP + UDP */
            CHECK(try_tcp_connect(myTcp) == 0, "agent %d tcp connect own port %u", id, myTcp);
            CHECK(try_udp_send(myUdp) == 0, "agent %d udp send own port %u", id, myUdp);

            /* Negative TCP + UDP */
            int rt = try_tcp_connect(otherTcp);
            CHECK(rt == -EACCES, "agent %d tcp connect other port expected -EACCES, got %d", id, rt);
            int ru = try_udp_send(otherUdp);
            CHECK(ru == -EACCES, "agent %d udp send other port expected -EACCES, got %d", id, ru);

            /* Positive + Negative TCP/UDP bind (agent 0) */
            if (id == 0) {
                CHECK(try_bind_port(SOCK_STREAM, bindAllow) == 0, "tcp bindAllow");
                CHECK(try_bind_port(SOCK_DGRAM, bindAllow) == 0, "udp bindAllow");
                CHECK(try_bind_port(SOCK_STREAM, bindDeny) == -EACCES, "tcp bindDeny expected -EACCES");
                CHECK(try_bind_port(SOCK_DGRAM, bindDeny) == -EACCES, "udp bindDeny expected -EACCES");
            }

            /* Scope isolation: signaling parent outside Landlock domain MUST fail with EPERM */
            errno = 0;
            int krc = kill(parent_pid, 0);
            CHECK(krc == -1 && errno == EPERM, "agent %d scope signal expected EPERM, got %d errno=%d", id, krc, errno);

            _exit(0);
        }
        pids[id] = c;
    }

    for (int id = 0; id < 2; id++) {
        int st = 0;
        CHECK(waitpid(pids[id], &st, 0) == pids[id], "wait agent %d", id);
        CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "agent %d failed status=0x%x", id, st);
    }

    close(sTcpA); close(sTcpB); close(sUdpA); close(sUdpB);
    printf("PASS landlock abi=%ld fs=ok tcp=ok udp=ok scope=ok parallel_agents=2\n", abi);
}

static void send_fd(int sock, int fd) {
    char dummy = 'F';
    struct iovec iov = { .iov_base = &dummy, .iov_len = 1 };
    union { char buf[CMSG_SPACE(sizeof(int))]; struct cmsghdr align; } u;
    memset(&u, 0, sizeof(u));
    struct msghdr msg = {0};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = u.buf;
    msg.msg_controllen = sizeof(u.buf);
    struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cm), &fd, sizeof(int));
    CHECK(sendmsg(sock, &msg, 0) == 1, "send_fd");
}

static int recv_fd(int sock) {
    char dummy = 0;
    struct iovec iov = { .iov_base = &dummy, .iov_len = 1 };
    union { char buf[CMSG_SPACE(sizeof(int))]; struct cmsghdr align; } u;
    memset(&u, 0, sizeof(u));
    struct msghdr msg = {0};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = u.buf;
    msg.msg_controllen = sizeof(u.buf);
    CHECK(recvmsg(sock, &msg, 0) == 1, "recv_fd");
    struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    CHECK(cm != NULL && cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS, "cmsg");
    int fd = -1;
    memcpy(&fd, CMSG_DATA(cm), sizeof(int));
    return fd;
}

static void run_seccomp(void) {
    /* 1. Unknown op/flags -> -EINVAL */
    errno = 0;
    CHECK(syscall(__NR_seccomp, 999U, 0U, NULL) == -1 && errno == EINVAL, "seccomp unknown op");
    errno = 0;
    CHECK(syscall(__NR_seccomp, SC_SET_MODE_FILTER, 0xdead0000U, NULL) == -1 && errno == EINVAL, "seccomp unknown flags");

    /* 2. SECCOMP_MODE_STRICT: x86-64 read(0)/write(1)/exit(60) allowed, getpid(39) killed */
    pid_t c1 = fork();
    CHECK(c1 >= 0, "fork strict ok");
    if (c1 == 0) {
        CHECK(syscall(__NR_seccomp, SC_SET_MODE_STRICT, 0, NULL) == 0, "strict enable");
        const char ok[] = "";
        (void)syscall(SYS_write, 1, ok, 0);
        syscall(SYS_exit, 0);
    }
    int st = 0;
    CHECK(waitpid(c1, &st, 0) == c1 && WIFEXITED(st) && WEXITSTATUS(st) == 0, "strict allow failed: 0x%x", st);

    pid_t c2 = fork();
    CHECK(c2 >= 0, "fork strict kill");
    if (c2 == 0) {
        CHECK(syscall(__NR_seccomp, SC_SET_MODE_STRICT, 0, NULL) == 0, "strict enable 2");
        (void)syscall(SYS_getpid);
        syscall(SYS_exit, 99);
    }
    CHECK(waitpid(c2, &st, 0) == c2 && WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL, "strict kill expected SIGKILL, got 0x%x", st);

    /* 3. SECCOMP_MODE_FILTER: verify AUDIT_ARCH_X86_64 and block SYS_mkdir with EPERM */
    pid_t c3 = fork();
    CHECK(c3 >= 0, "fork filter");
    if (c3 == 0) {
        struct sock_filter filt[] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct sc_data, arch)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
            BPF_STMT(BPF_RET | BPF_K, SC_RET_KILL_PROCESS),
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct sc_data, nr)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_mkdir, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SC_RET_ERRNO | EPERM),
            BPF_STMT(BPF_RET | BPF_K, SC_RET_ALLOW),
        };
        struct sock_fprog prog = { .len = (unsigned short)(sizeof(filt) / sizeof(filt[0])), .filter = filt };
        CHECK(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0, "nnp filter");
        CHECK(syscall(__NR_seccomp, SC_SET_MODE_FILTER, 0, &prog) == 0, "install filter");
        errno = 0;
        CHECK(mkdir("/tmp/f24-sc-blocked", 0755) == -1 && errno == EPERM, "filter mkdir expected EPERM");
        CHECK(getpid() > 0, "filter allow getpid");
        _exit(0);
    }
    CHECK(waitpid(c3, &st, 0) == c3 && WIFEXITED(st) && WEXITSTATUS(st) == 0, "seccomp filter failed: 0x%x", st);

    /* 4. SECCOMP_RET_USER_NOTIF: supervisor intercepts mkdir (1st deny -EACCES, 2nd CONTINUE allow) */
    int sp[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp) == 0, "socketpair");
    char dir1[128], dir2[128];
    snprintf(dir1, sizeof(dir1), "/tmp/f24-unotify-deny-%d", (int)getpid());
    snprintf(dir2, sizeof(dir2), "/tmp/f24-unotify-ok-%d", (int)getpid());
    rmdir(dir1); rmdir(dir2);

    pid_t c4 = fork();
    CHECK(c4 >= 0, "fork unotify");
    if (c4 == 0) {
        close(sp[0]);
        struct sock_filter filt[] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct sc_data, arch)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
            BPF_STMT(BPF_RET | BPF_K, SC_RET_KILL_PROCESS),
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct sc_data, nr)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_mkdir, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SC_RET_USER_NOTIF),
            BPF_STMT(BPF_RET | BPF_K, SC_RET_ALLOW),
        };
        struct sock_fprog prog = { .len = (unsigned short)(sizeof(filt) / sizeof(filt[0])), .filter = filt };
        CHECK(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0, "nnp unotify");
        int nfd = (int)syscall(__NR_seccomp, SC_SET_MODE_FILTER, SC_FILTER_FLAG_NEW_LISTENER, &prog);
        CHECK(nfd >= 0, "new_listener");
        send_fd(sp[1], nfd);
        close(nfd);
        close(sp[1]);

        errno = 0;
        CHECK(mkdir(dir1, 0755) == -1 && errno == EACCES, "unotify 1st mkdir expected EACCES, errno=%d", errno);
        CHECK(mkdir(dir2, 0755) == 0, "unotify 2nd mkdir expected CONTINUE success");
        _exit(0);
    }
    close(sp[1]);
    int nfd = recv_fd(sp[0]);
    close(sp[0]);

    for (int step = 0; step < 2; step++) {
        struct sc_notif req = {0};
        CHECK(ioctl(nfd, SC_IOCTL_NOTIF_RECV, &req) == 0, "notif recv %d", step);
        CHECK(req.data.arch == AUDIT_ARCH_X86_64 && req.data.nr == SYS_mkdir,
              "notif data mismatch arch=0x%x nr=%d", req.data.arch, req.data.nr);
        uint64_t id = req.id;
        CHECK(ioctl(nfd, SC_IOCTL_NOTIF_ID_VALID, &id) == 0, "notif id_valid %d", step);
        struct sc_notif_resp resp = { .id = req.id };
        if (step == 0) {
            resp.error = -EACCES;
        } else {
            resp.flags = SC_USER_NOTIF_FLAG_CONTINUE;
        }
        CHECK(ioctl(nfd, SC_IOCTL_NOTIF_SEND, &resp) == 0, "notif send %d", step);
    }
    close(nfd);
    CHECK(waitpid(c4, &st, 0) == c4 && WIFEXITED(st) && WEXITSTATUS(st) == 0, "unotify child failed: 0x%x", st);
    struct stat sb;
    CHECK(stat(dir1, &sb) != 0 && stat(dir2, &sb) == 0, "unotify dir effects mismatch");
    rmdir(dir2);

    printf("PASS seccomp strict=ok filter=ok unotify=ok arch=x86_64\n");
}

static void run_bpf_unpriv(void) {
    errno = 0;
    CHECK(syscall(__NR_bpf, 999, NULL, 0) == -1 && errno == EINVAL, "bpf unknown cmd");
    union my_bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_create.map_type = MY_BPF_MAP_TYPE_ARRAY;
    attr.map_create.key_size = 4;
    attr.map_create.value_size = 8;
    attr.map_create.max_entries = 4;
    errno = 0;
    long rc = syscall(__NR_bpf, MY_BPF_MAP_CREATE, &attr, sizeof(attr));
    CHECK(rc == -1 && errno == EPERM, "unpriv bpf expected -EPERM, got rc=%ld errno=%d", rc, errno);
    printf("PASS bpf-unpriv denied_eperm=ok\n");
}

static void run_bpf_root(void) {
    /* 1. Unknown cmd -> -EINVAL */
    errno = 0;
    CHECK(syscall(__NR_bpf, 999, NULL, 0) == -1 && errno == EINVAL, "bpf unknown cmd");

    /* 2. BPF_MAP_CREATE + UPDATE + LOOKUP + OBJ_GET_INFO_BY_FD */
    union my_bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_create.map_type = MY_BPF_MAP_TYPE_ARRAY;
    attr.map_create.key_size = 4;
    attr.map_create.value_size = 8;
    attr.map_create.max_entries = 16;
    snprintf(attr.map_create.map_name, sizeof(attr.map_create.map_name), "f24_arr");
    int mfd = (int)syscall(__NR_bpf, MY_BPF_MAP_CREATE, &attr, sizeof(attr));
    CHECK(mfd >= 0, "BPF_MAP_CREATE");

    uint32_t key = 7;
    uint64_t val = 0x1122334455667788ULL, out = 0;
    memset(&attr, 0, sizeof(attr));
    attr.map_elem.map_fd = (uint32_t)mfd;
    attr.map_elem.key = (uint64_t)(uintptr_t)&key;
    attr.map_elem.value = (uint64_t)(uintptr_t)&val;
    CHECK(syscall(__NR_bpf, MY_BPF_MAP_UPDATE_ELEM, &attr, sizeof(attr)) == 0, "BPF_MAP_UPDATE");

    memset(&attr, 0, sizeof(attr));
    attr.map_elem.map_fd = (uint32_t)mfd;
    attr.map_elem.key = (uint64_t)(uintptr_t)&key;
    attr.map_elem.value = (uint64_t)(uintptr_t)&out;
    CHECK(syscall(__NR_bpf, MY_BPF_MAP_LOOKUP_ELEM, &attr, sizeof(attr)) == 0 && out == val, "BPF_MAP_LOOKUP");

    struct my_bpf_map_info minfo = {0};
    memset(&attr, 0, sizeof(attr));
    attr.info.bpf_fd = (uint32_t)mfd;
    attr.info.info_len = sizeof(minfo);
    attr.info.info = (uint64_t)(uintptr_t)&minfo;
    CHECK(syscall(__NR_bpf, MY_BPF_OBJ_GET_INFO_BY_FD, &attr, sizeof(attr)) == 0, "BPF_MAP_INFO");
    CHECK(minfo.type == MY_BPF_MAP_TYPE_ARRAY && minfo.max_entries == 16 && strcmp(minfo.name, "f24_arr") == 0,
          "map_info mismatch type=%u max=%u name=%s", minfo.type, minfo.max_entries, minfo.name);

    /* 3. BPF_PROG_LOAD (SOCKET_FILTER): keep packet iff byte[0] == 0x42, drop otherwise */
    struct my_bpf_insn prog[] = {
        /* r6 = r1 (ctx) */
        { 0xbf, (6) | (1 << 4), 0, 0 },
        /* r0 = *(u8 *)skb[0] (LD_ABS | B, imm=0) */
        { 0x30, 0, 0, 0 },
        /* if r0 == 0x42 goto +2 */
        { 0x15, 0, 2, 0x42 },
        /* r0 = 0 (drop) */
        { 0xb7, 0, 0, 0 },
        /* exit */
        { 0x95, 0, 0, 0 },
        /* r0 = 64 (accept up to 64B) */
        { 0xb7, 0, 0, 64 },
        /* exit */
        { 0x95, 0, 0, 0 },
    };
    char logbuf[4096] = {0};
    const char lic[] = "GPL";
    memset(&attr, 0, sizeof(attr));
    attr.prog_load.prog_type = MY_BPF_PROG_TYPE_SOCKET_FILTER;
    attr.prog_load.insn_cnt = (uint32_t)(sizeof(prog) / sizeof(prog[0]));
    attr.prog_load.insns = (uint64_t)(uintptr_t)prog;
    attr.prog_load.license = (uint64_t)(uintptr_t)lic;
    attr.prog_load.log_level = 1;
    attr.prog_load.log_size = sizeof(logbuf);
    attr.prog_load.log_buf = (uint64_t)(uintptr_t)logbuf;
    snprintf(attr.prog_load.prog_name, sizeof(attr.prog_load.prog_name), "f24_sockf");
    int pfd = (int)syscall(__NR_bpf, MY_BPF_PROG_LOAD, &attr, sizeof(attr));
    CHECK(pfd >= 0, "BPF_PROG_LOAD failed: %s", logbuf);

    struct my_bpf_prog_info pinfo = {0};
    memset(&attr, 0, sizeof(attr));
    attr.info.bpf_fd = (uint32_t)pfd;
    attr.info.info_len = sizeof(pinfo);
    attr.info.info = (uint64_t)(uintptr_t)&pinfo;
    CHECK(syscall(__NR_bpf, MY_BPF_OBJ_GET_INFO_BY_FD, &attr, sizeof(attr)) == 0, "BPF_PROG_INFO");
    CHECK(pinfo.type == MY_BPF_PROG_TYPE_SOCKET_FILTER && strcmp(pinfo.name, "f24_sockf") == 0,
          "prog_info mismatch type=%u name=%s", pinfo.type, pinfo.name);

    int sp[2];
    CHECK(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sp) == 0, "bpf socketpair");
    CHECK(setsockopt(sp[0], SOL_SOCKET, SO_ATTACH_BPF, &pfd, sizeof(pfd)) == 0, "SO_ATTACH_BPF");

    const uint8_t pkt_drop[8] = { 0xDE, 1, 2, 3, 4, 5, 6, 7 };
    const uint8_t pkt_pass[8] = { 0x42, 9, 8, 7, 6, 5, 4, 3 };
    CHECK(send(sp[1], pkt_drop, sizeof(pkt_drop), 0) == 8, "send drop");
    CHECK(send(sp[1], pkt_pass, sizeof(pkt_pass), 0) == 8, "send pass");
    uint8_t rx[16] = {0};
    ssize_t rn = recv(sp[0], rx, sizeof(rx), 0);
    CHECK(rn == 8 && memcmp(rx, pkt_pass, 8) == 0, "eBPF filter did not drop 0xDE / pass 0x42 (rn=%zd first=0x%02x)", rn, rx[0]);
    errno = 0;
    CHECK(recv(sp[0], rx, sizeof(rx), 0) == -1 && (errno == EAGAIN || errno == EWOULDBLOCK), "unexpected extra packet");

    close(sp[0]); close(sp[1]); close(pfd); close(mfd);
    printf("PASS bpf-root map_id=%u prog_id=%u sock_filter=ok\n", minfo.id, pinfo.id);
}

static void submit_and_wait(int ring_fd, uint8_t *sq_ptr, uint8_t *cq_ptr,
                            struct ur_sqe *sqes, const struct ur_params *p,
                            const struct ur_sqe *item, struct ur_cqe *out_cqe) {
    uint32_t *sq_tail = (uint32_t *)(sq_ptr + p->sq_off.tail);
    uint32_t *sq_mask = (uint32_t *)(sq_ptr + p->sq_off.ring_mask);
    uint32_t *sq_array = (uint32_t *)(sq_ptr + p->sq_off.array);
    uint32_t *cq_head = (uint32_t *)(cq_ptr + p->cq_off.head);
    uint32_t *cq_tail = (uint32_t *)(cq_ptr + p->cq_off.tail);
    uint32_t *cq_mask = (uint32_t *)(cq_ptr + p->cq_off.ring_mask);
    struct ur_cqe *cqes = (struct ur_cqe *)(cq_ptr + p->cq_off.cqes);

    uint32_t tail = *sq_tail;
    uint32_t idx = tail & *sq_mask;
    sqes[idx] = *item;
    sq_array[idx] = idx;
    __atomic_store_n(sq_tail, tail + 1, __ATOMIC_RELEASE);

    long entered = syscall(__NR_io_uring_enter, ring_fd, 1U, 1U, UR_ENTER_GETEVENTS, NULL, 0);
    CHECK(entered == 1, "io_uring_enter submit+wait expected 1, got %ld", entered);

    uint32_t head = __atomic_load_n(cq_head, __ATOMIC_ACQUIRE);
    uint32_t ctail = __atomic_load_n(cq_tail, __ATOMIC_ACQUIRE);
    CHECK(head != ctail, "empty CQ after GETEVENTS");
    *out_cqe = cqes[head & *cq_mask];
    __atomic_store_n(cq_head, head + 1, __ATOMIC_RELEASE);
}

static void run_iouring(void) {
    /* 1. Boundary & unknown-bit negative tests on setup */
    struct ur_params p;
    memset(&p, 0, sizeof(p));
    p.flags = 1U << 31;
    errno = 0;
    CHECK(syscall(__NR_io_uring_setup, 16, &p) == -1 && errno == EINVAL, "setup unknown flag -> EINVAL");

    memset(&p, 0, sizeof(p));
    p.resv[0] = 1;
    errno = 0;
    CHECK(syscall(__NR_io_uring_setup, 16, &p) == -1 && errno == EINVAL, "setup nonzero resv -> EINVAL");

    uint32_t denied_flags[] = { UR_SETUP_SQPOLL, UR_SETUP_NO_MMAP, UR_SETUP_IOPOLL, UR_SETUP_REGISTERED_FD_ONLY };
    for (size_t i = 0; i < sizeof(denied_flags) / sizeof(denied_flags[0]); i++) {
        memset(&p, 0, sizeof(p));
        p.flags = denied_flags[i];
        errno = 0;
        CHECK(syscall(__NR_io_uring_setup, 16, &p) == -1 && errno == EOPNOTSUPP,
              "setup denied flag 0x%x expected EOPNOTSUPP, errno=%d", denied_flags[i], errno);
    }

    /* 2. Positive setup + mmap rings */
    memset(&p, 0, sizeof(p));
    int rfd = (int)syscall(__NR_io_uring_setup, 16, &p);
    CHECK(rfd >= 0, "io_uring_setup(16)");

    size_t sq_sz = p.sq_off.array + p.sq_entries * sizeof(uint32_t);
    size_t cq_sz = p.cq_off.cqes + p.cq_entries * sizeof(struct ur_cqe);
    uint8_t *sq_ptr = mmap(NULL, sq_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, rfd, UR_OFF_SQ_RING);
    CHECK(sq_ptr != MAP_FAILED, "mmap SQ");
    uint8_t *cq_ptr = mmap(NULL, cq_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, rfd, UR_OFF_CQ_RING);
    CHECK(cq_ptr != MAP_FAILED, "mmap CQ");
    struct ur_sqe *sqes = mmap(NULL, p.sq_entries * sizeof(struct ur_sqe), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, rfd, UR_OFF_SQES);
    CHECK(sqes != MAP_FAILED, "mmap SQEs");

    /* 3. Enter & Register negative boundary tests */
    errno = 0;
    CHECK(syscall(__NR_io_uring_enter, rfd, 0, 0, 1U << 31, NULL, 0) == -1 && errno == EINVAL, "enter unknown flag -> EINVAL");
    errno = 0;
    CHECK(syscall(__NR_io_uring_enter, rfd, 0, 0, UR_ENTER_SQ_WAKEUP, NULL, 0) == -1 && errno == EOPNOTSUPP, "enter SQ_WAKEUP -> EOPNOTSUPP");
    errno = 0;
    CHECK(syscall(__NR_io_uring_register, rfd, 999U, NULL, 0) == -1 && errno == EINVAL, "register unknown op -> EINVAL");
    uint32_t denied_regs[] = { UR_REG_PBUF_RING, UR_REG_MEM_REGION, UR_REG_ZCRX_IFQ, UR_REG_NAPI };
    for (size_t i = 0; i < sizeof(denied_regs) / sizeof(denied_regs[0]); i++) {
        errno = 0;
        CHECK(syscall(__NR_io_uring_register, rfd, denied_regs[i], NULL, 0) == -1 && errno == EOPNOTSUPP,
              "register denied op %u expected EOPNOTSUPP, errno=%d", denied_regs[i], errno);
    }

    /* 4. Register PROBE */
    struct ur_probe probe;
    memset(&probe, 0, sizeof(probe));
    CHECK(syscall(__NR_io_uring_register, rfd, UR_REG_PROBE, &probe, 64) == 0, "IORING_REGISTER_PROBE");
    CHECK(probe.last_op >= UR_OP_WRITE, "probe last_op=%u", probe.last_op);

    /* 5. NOP */
    struct ur_sqe sqe = {0};
    struct ur_cqe cqe = {0};
    sqe.opcode = UR_OP_NOP;
    sqe.user_data = 0xCAFEBABE12345678ULL;
    submit_and_wait(rfd, sq_ptr, cq_ptr, sqes, &p, &sqe, &cqe);
    CHECK(cqe.user_data == 0xCAFEBABE12345678ULL && cqe.res == 0, "NOP cqe mismatch");

    /* 6. WRITE + FSYNC + READ 64 KiB round-trip */
    const size_t N = 65536;
    uint8_t *wbuf = malloc(N), *rbuf = calloc(1, N);
    CHECK(wbuf && rbuf, "malloc");
    for (size_t i = 0; i < N; i++) wbuf[i] = (uint8_t)((i * 131 + 17) & 0xff);
    char tpath[] = "/tmp/f24-uring-XXXXXX";
    int fd = mkstemp(tpath);
    CHECK(fd >= 0, "mkstemp");

    memset(&sqe, 0, sizeof(sqe));
    sqe.opcode = UR_OP_WRITE;
    sqe.fd = fd;
    sqe.addr = (uint64_t)(uintptr_t)wbuf;
    sqe.len = (uint32_t)N;
    sqe.off = 0;
    sqe.user_data = 2;
    submit_and_wait(rfd, sq_ptr, cq_ptr, sqes, &p, &sqe, &cqe);
    CHECK(cqe.user_data == 2 && cqe.res == (int32_t)N, "WRITE cqe res=%d", cqe.res);

    memset(&sqe, 0, sizeof(sqe));
    sqe.opcode = UR_OP_FSYNC;
    sqe.fd = fd;
    sqe.user_data = 3;
    submit_and_wait(rfd, sq_ptr, cq_ptr, sqes, &p, &sqe, &cqe);
    CHECK(cqe.user_data == 3 && cqe.res == 0, "FSYNC cqe res=%d", cqe.res);

    memset(&sqe, 0, sizeof(sqe));
    sqe.opcode = UR_OP_READ;
    sqe.fd = fd;
    sqe.addr = (uint64_t)(uintptr_t)rbuf;
    sqe.len = (uint32_t)N;
    sqe.off = 0;
    sqe.user_data = 4;
    submit_and_wait(rfd, sq_ptr, cq_ptr, sqes, &p, &sqe, &cqe);
    CHECK(cqe.user_data == 4 && cqe.res == (int32_t)N, "READ cqe res=%d", cqe.res);
    CHECK(memcmp(wbuf, rbuf, N) == 0, "io_uring 64KiB read/write payload mismatch");

    /* 7. OPENAT O_DIRECTORY / O_NOFOLLOW x86-64 bit translation check */
    memset(&sqe, 0, sizeof(sqe));
    sqe.opcode = UR_OP_OPENAT;
    sqe.fd = AT_FDCWD;
    sqe.addr = (uint64_t)(uintptr_t)tpath;
    sqe.op_flags = O_RDONLY | O_DIRECTORY; /* regular file with O_DIRECTORY MUST return -ENOTDIR */
    sqe.user_data = 5;
    submit_and_wait(rfd, sq_ptr, cq_ptr, sqes, &p, &sqe, &cqe);
    CHECK(cqe.user_data == 5 && cqe.res == -ENOTDIR, "OPENAT O_DIRECTORY on regfile expected -ENOTDIR, got %d", cqe.res);

    char sym[128];
    snprintf(sym, sizeof(sym), "%s.sym", tpath);
    CHECK(symlink(tpath, sym) == 0, "symlink");
    memset(&sqe, 0, sizeof(sqe));
    sqe.opcode = UR_OP_OPENAT;
    sqe.fd = AT_FDCWD;
    sqe.addr = (uint64_t)(uintptr_t)sym;
    sqe.op_flags = O_RDONLY | O_NOFOLLOW; /* symlink with O_NOFOLLOW MUST return -ELOOP */
    sqe.user_data = 6;
    submit_and_wait(rfd, sq_ptr, cq_ptr, sqes, &p, &sqe, &cqe);
    CHECK(cqe.user_data == 6 && cqe.res == -ELOOP, "OPENAT O_NOFOLLOW on symlink expected -ELOOP, got %d", cqe.res);

    /* 8. PIPE via io_uring + unknown flag reject */
    int pfds[2] = {-1, -1};
    memset(&sqe, 0, sizeof(sqe));
    sqe.opcode = UR_OP_PIPE;
    sqe.addr = (uint64_t)(uintptr_t)pfds;
    sqe.op_flags = O_CLOEXEC | O_NONBLOCK;
    sqe.user_data = 7;
    submit_and_wait(rfd, sq_ptr, cq_ptr, sqes, &p, &sqe, &cqe);
    CHECK(cqe.user_data == 7 && cqe.res == 0 && pfds[0] >= 0 && pfds[1] >= 0, "IORING_OP_PIPE res=%d", cqe.res);
    close(pfds[0]); close(pfds[1]);

    memset(&sqe, 0, sizeof(sqe));
    sqe.opcode = UR_OP_PIPE;
    sqe.addr = (uint64_t)(uintptr_t)pfds;
    sqe.op_flags = 0x200000; /* invalid pipe flag bit */
    sqe.user_data = 8;
    submit_and_wait(rfd, sq_ptr, cq_ptr, sqes, &p, &sqe, &cqe);
    CHECK(cqe.user_data == 8 && cqe.res == -EINVAL, "IORING_OP_PIPE bad flag expected -EINVAL, got %d", cqe.res);

    unlink(sym); unlink(tpath); close(fd);
    free(wbuf); free(rbuf);
    munmap(sqes, p.sq_entries * sizeof(struct ur_sqe));
    munmap(cq_ptr, cq_sz);
    munmap(sq_ptr, sq_sz);
    close(rfd);
    printf("PASS iouring rw64k=ok fsync=ok openat_x64flags=ok pipe=ok boundary_rejects=ok probe_last=%u\n", probe.last_op);
}

static void run_iouring_disabled(void) {
    struct ur_params p;
    memset(&p, 0, sizeof(p));
    errno = 0;
    long rc = syscall(__NR_io_uring_setup, 16, &p);
    CHECK(rc == -1 && errno == EPERM, "iouring-disabled expected -EPERM, got rc=%ld errno=%d", rc, errno);
    printf("PASS iouring-disabled denied_eperm=ok\n");
}

static void run_unshare_neg(void) {
    errno = 0;
    CHECK(unshare((int)0xdeadbeefU) == -1 && errno == EINVAL, "unshare unknown flags -> EINVAL");
    printf("PASS unshare-neg einval=ok\n");
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <landlock|seccomp|bpf-unpriv|bpf-root|iouring|iouring-disabled|unshare-neg>\n", argv[0]);
        return 2;
    }
    if (!strcmp(argv[1], "landlock")) run_landlock();
    else if (!strcmp(argv[1], "seccomp")) run_seccomp();
    else if (!strcmp(argv[1], "bpf-unpriv")) run_bpf_unpriv();
    else if (!strcmp(argv[1], "bpf-root")) run_bpf_root();
    else if (!strcmp(argv[1], "iouring")) run_iouring();
    else if (!strcmp(argv[1], "iouring-disabled")) run_iouring_disabled();
    else if (!strcmp(argv[1], "unshare-neg")) run_unshare_neg();
    else { fprintf(stderr, "unknown mode: %s\n", argv[1]); return 2; }
    return 0;
}
