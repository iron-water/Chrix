/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef CHRIX_EVENT_TASK_H
#define CHRIX_EVENT_TASK_H
/* Optional trusted guest-relay backend. No PID/PGID inference; the process is
 * born in a private cgroup v2 via clone3(CLONE_INTO_CGROUP). Invoke only for a
 * non-root, no-new-privileges workload. The root relay retains the control FDs. */
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/capability.h>
#include <linux/magic.h>
#include <linux/sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <time.h>
#include <unistd.h>

struct chrix_task_group { int parent, dir; char id[33]; uint64_t kernel_id; };
struct chrix_task_sample { uint64_t cpu_ns, memory, retired; int has_memory, has_retired; };

static inline int chrix_task_id(const char *id)
{
    unsigned i, any = 0;
    if (!id || strlen(id) != 32) return 0;
    for (i = 0; i < 32; i++) {
        char c = id[i];
        if (!(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f')) return 0;
        any |= c != '0';
    }
    return any != 0;
}
static inline int chrix_task_read(int dir, const char *file, char *buf, size_t size)
{
    int fd = openat(dir, file, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -1;
    ssize_t n;
    size_t used = 0;
    do {
        do n = read(fd, buf + used, size - used); while (n < 0 && errno == EINTR);
        if (n > 0) used += (size_t)n;
    } while (n > 0 && used < size);
    close(fd);
    if (n < 0 || !used || used == size) return -1;
    buf[used] = 0;
    return 0;
}
static inline int chrix_task_num(const char *text, uint64_t *result)
{
    uint64_t n = 0;
    if (*text < '0' || *text > '9') return -1;
    while (*text >= '0' && *text <= '9') {
        unsigned digit = (unsigned)(*text++ - '0');
        if (n > (UINT64_MAX - digit) / 10) return -1;
        n = 10 * n + digit;
    }
    if (*text && *text != '\n') return -1;
    *result = n;
    return 0;
}
static inline int chrix_task_field(const char *buf, const char *field, uint64_t *value)
{
    size_t n = strlen(field);
    do {
        if (!strncmp(buf, field, n) && buf[n] == ' ') return chrix_task_num(buf + n + 1, value);
        buf = strchr(buf, '\n');
        if (!buf) return -1;
    } while (*++buf);
    return -1;
}
static inline int chrix_task_sample(const struct chrix_task_group *scope, struct chrix_task_sample *sample)
{
    char buf[2048];
    uint64_t usec;
    memset(sample, 0, sizeof(*sample));
    if (chrix_task_read(scope->dir, "cpu.stat", buf, sizeof(buf)) ||
        chrix_task_field(buf, "usage_usec", &usec) || usec > UINT64_MAX / 1000) return -1;
    sample->cpu_ns = usec * 1000;
    sample->has_memory = !chrix_task_read(scope->dir, "memory.current", buf, sizeof(buf)) && !chrix_task_num(buf, &sample->memory);
    return 0;
}
static inline void chrix_task_read_retired(const struct chrix_task_group *scope, struct chrix_task_sample *sample)
{
    char buf[32];
    sample->has_retired = !chrix_task_read(scope->dir, "chrix.retired", buf, sizeof(buf)) &&
        !chrix_task_num(buf, &sample->retired) && sample->retired != UINT64_MAX;
}
static inline int chrix_task_write(int dir, const char *file, const char *text)
{
    int fd = openat(dir, file, O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -1;
    size_t length = strlen(text);
    ssize_t n;
    do n = write(fd, text, length); while (n < 0 && errno == EINTR);
    int saved = errno;
    close(fd);
    if (n != (ssize_t)length) { errno = n < 0 ? saved : EIO; return -1; }
    return 0;
}
static inline int chrix_task_kernel_id(int fd, uint64_t *id)
{
    struct { unsigned size; int type; unsigned char bytes[8]; } handle = { .size = 8 };
    int mount;
    if (syscall(SYS_name_to_handle_at, fd, "", &handle, &mount, AT_EMPTY_PATH) || handle.size != 8 || handle.type != 0xfe)
        return -1;
    memcpy(id, handle.bytes, sizeof(*id));
    return *id ? 0 : -1;
}
static inline int chrix_task_flag(const struct chrix_task_group *scope, const char *field, uint64_t *value)
{
    char buf[256];
    if (chrix_task_read(scope->dir, "cgroup.events", buf, sizeof(buf))) return -1;
    return chrix_task_field(buf, field, value);
}
static inline int chrix_task_create(int parent, const char *id, struct chrix_task_group *scope)
{
    struct stat st;
    struct statfs fs;
    if (!chrix_task_id(id) || fstat(parent, &st) || !S_ISDIR(st.st_mode) || st.st_uid || (st.st_mode & 022) ||
        fstatfs(parent, &fs) || fs.f_type != CGROUP2_SUPER_MAGIC) return -1;
    scope->dir = -1;
    if (mkdirat(parent, id, 0700)) return -1;
    int fd = openat(parent, id, O_DIRECTORY | O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) { unlinkat(parent, id, AT_REMOVEDIR); return -1; }
    *scope = (struct chrix_task_group){ .parent = parent, .dir = fd };
    memcpy(scope->id, id, 33);
    struct chrix_task_sample initial;
    int freezer = openat(fd, "cgroup.freeze", O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
    int killer = openat(fd, "cgroup.kill", O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
    char type[64];
    int bad = freezer < 0 || killer < 0 || chrix_task_read(fd, "cgroup.type", type, sizeof(type)) ||
        strcmp(type, "domain\n") || chrix_task_kernel_id(fd, &scope->kernel_id) || chrix_task_sample(scope, &initial);
    if (freezer >= 0) close(freezer);
    if (killer >= 0) close(killer);
    if (bad) {
        close(fd); unlinkat(parent, id, AT_REMOVEDIR); scope->dir = -1; return -1;
    }
    return 0;
}
static inline pid_t chrix_task_clone(const struct chrix_task_group *scope)
{
    if (scope->dir < 0) { errno = EBADF; return -1; }
    struct clone_args args = { .flags = CLONE_INTO_CGROUP, .exit_signal = SIGCHLD, .cgroup = (uint64_t)scope->dir };
    return (pid_t)syscall(SYS_clone3, &args, sizeof(args));
}
static inline int chrix_task_unprivileged(const struct chrix_task_group *scope, uid_t uid, gid_t gid, pid_t parent)
{
    struct __user_cap_header_struct hdr = { .version = _LINUX_CAPABILITY_VERSION_3, .pid = 0 };
    struct __user_cap_data_struct caps[2] = {0};
    close(scope->dir); close(scope->parent);
    return !uid || !gid || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || setgroups(0, NULL) ||
        setresgid(gid, gid, gid) || setresuid(uid, uid, uid) || syscall(SYS_capset, &hdr, caps) ||
        prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) || getppid() != parent;
}
static inline int chrix_task_confirm(const struct chrix_task_group *scope, const char *field, unsigned want)
{
    struct timespec start, now, step = { .tv_nsec = 10000000 };
    if (clock_gettime(CLOCK_MONOTONIC, &start)) return -1;
    do {
        uint64_t measured;
        if (chrix_task_flag(scope, field, &measured)) return -1;
        if (measured == want) return 0;
        nanosleep(&step, NULL);
        if (clock_gettime(CLOCK_MONOTONIC, &now)) return -1;
    } while (now.tv_sec - start.tv_sec < 3);
    return -1;
}
static inline int chrix_task_action(const struct chrix_task_group *scope, int freeze, int terminate)
{
    if (chrix_task_write(scope->dir, terminate ? "cgroup.kill" : "cgroup.freeze", freeze || terminate ? "1" : "0")) return -1;
    return chrix_task_confirm(scope, terminate ? "populated" : "frozen", terminate ? 0 : !!freeze);
}
static inline int chrix_task_retire(struct chrix_task_group *scope)
{
    if (chrix_task_confirm(scope, "populated", 0)) return -1;
    if (unlinkat(scope->parent, scope->id, AT_REMOVEDIR)) return -1;
    close(scope->dir); scope->dir = -1;
    return 0;
}
#endif
