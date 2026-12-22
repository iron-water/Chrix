/* SPDX-License-Identifier: GPL-2.0-or-later */
/* EXA1 extends the existing private EXE1 socketpair. Only the trusted opener
 * can tick or act on the cgroup directory pinned at prepare time. */
#include "../event-task.h"

enum { ACC_PREPARE = 1, ACC_SAMPLE, ACC_PAUSE, ACC_RESUME, ACC_KILL, ACC_RETIRE };
enum { ACC_REQ = 56, ACC_REPLY = 80, ACC_EXT_REPLY = 88, ACC_EXT = 1, ACC_CPU = 1, ACC_MEMORY = 2,
       ACC_FROZEN = 4, ACC_POPULATED = 8, ACC_RETIRED = 16, ACC_INSTRUCTIONS = 32 };
struct proc_account {
    struct chrix_task_group group;
    struct chrix_task_sample initial, final;
    uid_t uid;
    gid_t gid;
    uint64_t seq;
    int retired, extended;
};

static void account_fds(struct proc_account *a)
{
    arg_close(&a->group.dir);
    arg_close(&a->group.parent);
}

static int account_parent(void)
{
    if (geteuid()) return -1;
    int root = open("/sys/fs/cgroup", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW), fd = -1;
    struct statfs fs;
    if (root < 0) return -1;
    if (!fstatfs(root, &fs) && fs.f_type == CGROUP2_SUPER_MAGIC &&
        (!mkdirat(root, "chrix-exe1", 0700) || errno == EEXIST)) {
        fd = openat(root, "chrix-exe1", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        struct stat st;
        if (fd >= 0 && (fstat(fd, &st) || st.st_uid || (st.st_mode & 077))) arg_close(&fd);
        if (fd >= 0) {
            /* CPU usage is a core cgroup stat. Delegate memory only when the
             * actual hierarchy permits it; late prepare revalidates the leaf. */
            (void)chrix_task_write(root, "cgroup.subtree_control", "+memory");
            (void)chrix_task_write(fd, "cgroup.subtree_control", "+memory");
        }
    }
    close(root);
    return fd;
}

static int account_finish(struct proc_account *a)
{
    if (a->retired) return 0;
    uint64_t populated;
    if (chrix_task_flag(&a->group, "populated", &populated) ||
        (populated && chrix_task_action(&a->group, 0, 1)) ||
        chrix_task_sample(&a->group, &a->final) || a->final.cpu_ns < a->initial.cpu_ns) return -1;
    if (a->initial.has_retired) chrix_task_read_retired(&a->group, &a->final);
    if (chrix_task_retire(&a->group)) return -1;
    a->retired = 1;
    return 0;
}

static int account_open(const char *id, struct proc_account *a)
{
    struct passwd *user = getpwnam("nobody");
    if (!user || !user->pw_uid || !user->pw_gid) return -1;
    a->uid = user->pw_uid;
    a->gid = user->pw_gid;
    a->group.parent = account_parent();
    if (a->group.parent < 0) return -1;
    if (!chrix_task_create(a->group.parent, id, &a->group) && !chrix_task_sample(&a->group, &a->initial)) return 0;
    if (a->group.dir >= 0) (void)chrix_task_retire(&a->group);
    account_fds(a);
    return -1;
}

/* The agent keeps the same directory FD until its relay exits. After an
 * unexpected relay exit it reaps that actual leaf without waiting in vsock. */
static int account_reap(struct proc_account *a)
{
    if (a->group.dir < 0) return 1;
    struct stat st;
    if (fstatat(a->group.parent, a->group.id, &st, AT_SYMLINK_NOFOLLOW) < 0) {
        if (errno != ENOENT) return 0;
    } else {
        if ((uint64_t)st.st_ino != a->group.kernel_id) { account_fds(a); return 1; }
        uint64_t populated;
        if (chrix_task_flag(&a->group, "populated", &populated)) return 0;
        if (populated) { (void)chrix_task_write(a->group.dir, "cgroup.kill", "1"); return 0; }
        if (unlinkat(a->group.parent, a->group.id, AT_REMOVEDIR) && errno != ENOENT) return 0;
    }
    account_fds(a);
    return 1;
}

static void account_enable_instructions(struct proc_account *a)
{
    if (!chrix_task_write(a->group.dir, "chrix.retired", "1"))
        chrix_task_read_retired(&a->group, &a->initial);
}

/* EXA2 confirms that a real cgroup can charge the probe child. An older
 * kernel or an uncalibrated shim still provides the baseline capabilities. */
static int account_capabilities(int *used, int extended)
{
    unsigned char random[16];
    if (getrandom(random, sizeof(random), 0) != sizeof(random)) return EIO;
    static const char hex[] = "0123456789abcdef";
    char id[33] = {0};
    for (size_t i = 0; i < sizeof(random); ++i) {
        id[2*i] = hex[random[i] >> 4];
        id[2*i+1] = hex[random[i] & 15];
    }
    struct proc_account a = {.group={.parent=-1, .dir=-1}};
    if (account_open(id, &a)) return EOPNOTSUPP;
    if (extended) account_enable_instructions(&a);
    pid_t probe = chrix_task_clone(&a.group);
    int status = 0;
    if (!probe) _exit(0);
    if (probe > 0) {
        pid_t done;
        do done = waitpid(probe, &status, 0); while (done < 0 && errno == EINTR);
        if (done != probe || !WIFEXITED(status) || WEXITSTATUS(status)) probe = -1;
    }
    int rc = account_finish(&a);
    account_fds(&a);
    if (rc) return EIO;
    if (probe < 0) return EOPNOTSUPP;
    unsigned char capability[8] = {'E', 'X', 'A', extended ? '2' : '1', ACC_CPU, 0, 0, 0};
    if (a.initial.has_memory) capability[4] |= ACC_MEMORY;
    if (extended && a.initial.has_retired && a.initial.retired == 0 && a.final.has_retired && a.final.retired > 0)
        capability[4] |= ACC_INSTRUCTIONS;
    memcpy(result, capability, sizeof(capability));
    *used = sizeof(capability);
    return 0;
}

static int account_reply(struct proc_account *a, const unsigned char *frame, int size, int preparing, int sock)
{
    uint64_t seq, cgroup;
    if (size != ACC_REQ || memcmp(frame, "EXA1", 4) || frame[5] > ACC_EXT || frame[6] || frame[7] ||
        memcmp(frame + 16, a->group.id, 32) || (!preparing && frame[5] != a->extended)) return -1;
    memcpy(&seq, frame + 8, 8);
    memcpy(&cgroup, frame + 48, 8);
    unsigned action = frame[4];
    if (!seq || seq != a->seq + 1 || (preparing ? (action != ACC_PREPARE || cgroup) :
        (action < ACC_SAMPLE || action > ACC_RETIRE || cgroup != a->group.kernel_id))) return -1;
    a->seq = seq;
    if (preparing) {
        a->extended = frame[5];
        if (a->extended) account_enable_instructions(a);
    }
    uint32_t status = 0, flags = 0;
    struct chrix_task_sample values = {0};
    uint64_t frozen = 0, populated = 0;
    if (action == ACC_RETIRE) {
        if (account_finish(a)) status = EIO;
    } else if (action >= ACC_PAUSE && action <= ACC_KILL) {
        if (a->retired) status = ESRCH;
        else if (chrix_task_action(&a->group, action == ACC_PAUSE, action == ACC_KILL)) status = EIO;
    }
    if (a->retired) { flags |= ACC_RETIRED; values = a->final; }
    else if (chrix_task_flag(&a->group, "frozen", &frozen) || chrix_task_flag(&a->group, "populated", &populated)) status = EIO;
    else if (chrix_task_sample(&a->group, &values)) {
        /* Keep a confirmed action distinct from a missing measurement. */
        if (action == ACC_PREPARE) status = EIO;
        memset(&values, 0, sizeof(values));
        goto pack;
    }
    if (values.cpu_ns >= a->initial.cpu_ns) { values.cpu_ns -= a->initial.cpu_ns; flags |= ACC_CPU; }
    else values.cpu_ns = 0;
    if (values.has_memory && a->initial.has_memory) flags |= ACC_MEMORY;
    if (!a->retired && a->initial.has_retired) chrix_task_read_retired(&a->group, &values);
    if (values.has_retired && a->initial.has_retired && values.retired >= a->initial.retired) {
        values.retired -= a->initial.retired;
        flags |= ACC_INSTRUCTIONS;
    }
pack:
    if (frozen) flags |= ACC_FROZEN;
    if (populated) flags |= ACC_POPULATED;
    unsigned char out[ACC_EXT_REPLY] = {0};
    memcpy(out, frame, ACC_REQ);
    memcpy(out + 48, &a->group.kernel_id, 8);
    memcpy(out + 56, &status, 4);
    memcpy(out + 60, &flags, 4);
    memcpy(out + 64, &values.cpu_ns, 8);
    if (flags & ACC_MEMORY) memcpy(out + 72, &values.memory, 8);
    if (flags & ACC_INSTRUCTIONS) memcpy(out + 80, &values.retired, 8);
    return proc_send(sock, out, a->extended ? ACC_EXT_REPLY : ACC_REPLY);
}
