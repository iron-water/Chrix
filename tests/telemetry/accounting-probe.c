/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Static guest fixture for the real EXA1 cgroup checks. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/capability.h>
#include <linux/vm_sockets.h>
#include <poll.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define ROOT "/tmp/g8-accounting"
#define GROUPS "/sys/fs/cgroup/chrix-exe1"

static void label(char *out, size_t size, const char *name, const char *role, const char *suffix)
{
    int n = snprintf(out, size, ROOT "/%s-%s.%s", name, role, suffix);
    assert(n > 0 && (size_t)n < size);
}

static void workload(const char *name, int index)
{
    cpu_set_t all, selected;
    assert(!sched_getaffinity(0, sizeof(all), &all) && CPU_COUNT(&all) == 2);
    int cpu = -1;
    for (int i = 0; i < CPU_SETSIZE; ++i) {
        if (CPU_ISSET(i, &all) && index-- == 0) { cpu = i; break; }
    }
    assert(cpu >= 0);
    CPU_ZERO(&selected); CPU_SET(cpu, &selected);
    assert(!sched_setaffinity(0, sizeof(selected), &selected));
    pid_t child = fork();
    assert(child >= 0);
    const char *role = child ? "parent" : "child";
    if (!child) assert(setsid() >= 0);
    volatile unsigned char *memory = mmap(NULL, 4 * 1024 * 1024, PROT_READ | PROT_WRITE,
                                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(memory != MAP_FAILED);
    for (int i = 0; i < 4 * 1024 * 1024; i += 4096) memory[i] = 1;
    char path[160], staged[160];
    label(path, sizeof(path), name, role, "beat");
    int beat = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    assert(beat >= 0);
    label(path, sizeof(path), name, role, "txt");
    label(staged, sizeof(staged), name, role, "new");
    FILE *metadata = fopen(staged, "w");
    assert(metadata);
    assert(fprintf(metadata, "%d %d %u %d\n", getpid(), getsid(0), getuid(), cpu) > 0);
    assert(!fclose(metadata) && !rename(staged, path));
    volatile uint32_t accum = 0;
    for (;;) {
        if (access(ROOT "/start", F_OK)) { usleep(25000); continue; }
        for (unsigned j = 0; j < 100000; ++j) accum += j * j;
        assert(write(beat, "x", 1) == 1);
    }
}

static uint64_t field(int dir, const char *file, const char *key)
{
    int fd = openat(dir, file, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    assert(fd >= 0);
    FILE *stream = fdopen(fd, "r");
    assert(stream);
    char name[80];
    uint64_t value;
    if (!key) { assert(fscanf(stream, "%" SCNu64, &value) == 1); fclose(stream); return value; }
    while (fscanf(stream, "%79s %" SCNu64, name, &value) == 2) {
        if (!strcmp(name, key)) { fclose(stream); return value; }
    }
    abort();
}

static void inspect(const char *name, const char *identity)
{
    char path[160];
    assert(strspn(identity, "0123456789abcdef") == 32 && !identity[32]);
    printf("\"%s\":{\"processes\":[", name);
    int count = 0;
    const char *roles[] = {"parent", "child"};
    for (unsigned i = 0; i < 2; ++i) {
        label(path, sizeof(path), name, roles[i], "txt");
        FILE *metadata = fopen(path, "r");
        if (!metadata) { assert(errno == ENOENT); continue; }
        int pid, sid, cpu;
        unsigned uid;
        assert(fscanf(metadata, "%d %d %u %d", &pid, &sid, &uid, &cpu) == 4);
        fclose(metadata);
        label(path, sizeof(path), name, roles[i], "beat");
        struct stat st;
        assert(!stat(path, &st));
        printf("%s{\"pid\":%d,\"sid\":%d,\"uid\":%u,\"cpu\":%d,\"beat\":%lld,\"cgroup\":",
               count++ ? "," : "", pid, sid, uid, cpu, (long long)st.st_size);
        snprintf(path, sizeof(path), "/proc/%d/cgroup", pid);
        FILE *membership = fopen(path, "r");
        if (membership) {
            char group[256];
            if (fgets(group, sizeof(group), membership)) { group[strcspn(group, "\n")] = 0; printf("\"%s\"}", group); }
            else printf("null}");
            fclose(membership);
        } else { assert(errno == ENOENT || errno == ESRCH); printf("null}"); }
    }
    snprintf(path, sizeof(path), GROUPS "/%s", identity);
    int dir = open(path, O_DIRECTORY | O_CLOEXEC | O_RDONLY | O_NOFOLLOW);
    if (dir < 0) { assert(errno == ENOENT); printf("],\"groupExists\":false}"); return; }
    struct { unsigned size; int type; uint64_t id; } handle = {.size = 8};
    int mount;
    struct stat st;
    assert(!syscall(SYS_name_to_handle_at, dir, "", &handle, &mount, AT_EMPTY_PATH));
    assert(handle.size == 8 && handle.type == 0xfe && !fstat(dir, &st) && handle.id == st.st_ino);
    printf("],\"groupExists\":true,\"cgroupId\":\"%" PRIu64 "\",\"cpuTimeNs\":%" PRIu64 ",\"memoryBytes\":%" PRIu64,
           handle.id, 1000 * field(dir, "cpu.stat", "usage_usec"), field(dir, "memory.current", NULL));
    printf(",\"populated\":%" PRIu64 ",\"frozen\":%" PRIu64 ",\"members\":[",
           field(dir, "cgroup.events", "populated"), field(dir, "cgroup.events", "frozen"));
    FILE *procs = fdopen(openat(dir, "cgroup.procs", O_RDONLY | O_CLOEXEC | O_NOFOLLOW), "r");
    assert(procs);
    int pid;
    count = 0;
    while (fscanf(procs, "%d", &pid) == 1) printf("%s%d", count++ ? "," : "", pid);
    fclose(procs); close(dir);
    printf("]}");
}

static void curl_witness(void)
{
    int server = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0), output[2];
    struct sockaddr_in address = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t size = sizeof(address);
    assert(server >= 0 && !bind(server, (struct sockaddr *)&address, size) && !listen(server, 1));
    assert(!getsockname(server, (struct sockaddr *)&address, &size) && !pipe2(output, O_CLOEXEC));
    char url[96];
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/g8", ntohs(address.sin_port));
    pid_t pid = fork();
    assert(pid >= 0);
    if (!pid) {
        assert(dup2(output[1], STDOUT_FILENO) == STDOUT_FILENO);
        execl("/usr/bin/curl", "curl", "--noproxy", "*", "-fsS", "--max-time", "30", url, (char *)NULL);
        _exit(127);
    }
    close(output[1]);
    struct pollfd ready = {server, POLLIN, 0};
    assert(poll(&ready, 1, 30000) == 1 && (ready.revents & POLLIN));
    int peer = accept4(server, NULL, NULL, SOCK_CLOEXEC);
    assert(peer >= 0);
    char request[1024] = {0};
    size_t used = 0;
    while (used < sizeof(request) - 1 && !strstr(request, "\r\n\r\n")) {
        ssize_t n = read(peer, request + used, sizeof(request) - 1 - used);
        assert(n > 0); used += (size_t)n;
    }
    assert(!strncmp(request, "GET /g8 ", 8));
    static const char response[] = "HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\ng8";
    assert(write(peer, response, sizeof(response) - 1) == sizeof(response) - 1);
    close(peer); close(server);
    int status;
    assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    char body[3] = {0};
    assert(read(output[0], body, sizeof(body)) == 2 && !strcmp(body, "g8"));
    close(output[0]);
    printf("%d\n", pid);
}

static void credentials(void)
{
    struct __user_cap_header_struct header = {.version = _LINUX_CAPABILITY_VERSION_3};
    struct __user_cap_data_struct caps[2] = {0};
    assert(getuid() && getgid() && prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1 && !syscall(SYS_capget, &header, caps));
    for (unsigned i = 0; i < 2; ++i) assert(!caps[i].effective && !caps[i].permitted && !caps[i].inheritable);
    assert(access("/sys/fs/cgroup/cgroup.procs", W_OK) && errno == EACCES);
    int fd = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_vm address = {.svm_family = AF_VSOCK, .svm_cid = VMADDR_CID_HOST, .svm_port = 4040};
    assert(fd >= 0 && connect(fd, (struct sockaddr *)&address, sizeof(address)) < 0 && errno == EACCES);
    close(fd);
    printf("{\"uid\":%u,\"gid\":%u,\"noNewPrivs\":1,\"controlErrno\":%d}\n", getuid(), getgid(), EACCES);
}

int main(int argc, char **argv)
{
    assert(argc >= 2);
    if (!strcmp(argv[1], "work")) { assert(argc == 4); workload(argv[2], atoi(argv[3])); }
    else if (!strcmp(argv[1], "curl")) curl_witness();
    else if (!strcmp(argv[1], "credentials")) credentials();
    else if (!strcmp(argv[1], "inspect")) {
        assert(argc >= 4 && !(argc & 1));
        printf("{");
        for (int i = 2; i < argc; i += 2) { if (i > 2) printf(","); inspect(argv[i], argv[i + 1]); }
        puts("}");
    } else return 2;
    return 0;
}
