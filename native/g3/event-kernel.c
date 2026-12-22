// SPDX-License-Identifier: GPL-2.0-only
/* Real Linux commit points installed by event-kernel.py. No syscall emulation. */
#include <linux/cgroup.h>
#include <linux/cpu.h>
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/hardirq.h>
#include <linux/init.h>
#include <linux/jiffies.h>
#include <linux/llist.h>
#include <linux/mm.h>
#include <linux/mmzone.h>
#include <linux/in.h>
#include <linux/limits.h>
#include <linux/nsproxy.h>
#include <linux/preempt.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/workqueue.h>
#include <net/ipv6.h>
#include <net/sock.h>
#include <net/tcp.h>
#include <asm/chrix_event_kernel.h>
#include <asm/chrix_event_wire.h>
#include "mount.h"

/* Optional MS ABI native leaf, installed from a checked PE RVA. NULL in older
 * shims and in the sealed kernel bank. It never enters CLR and accepts scalars. */
typedef unsigned long long (__attribute__((ms_abi)) *chrix_event_leaf)(unsigned int, unsigned long long, unsigned long long);
chrix_event_leaf chrix_event_hook;

static unsigned int origin_tgid(void)
{
    pid_t pid = in_task() && current->mm ? task_tgid_nr(current) : 0;
    return pid > 0 ? (unsigned int)pid : CHRIX_EVENT_UNKNOWN_TGID;
}

static void note(chrix_event_leaf leaf, unsigned int kind, unsigned int pid, u64 aux)
{
    leaf(CHRIX_EVENT_NOTE, ((u64)pid << 32) | kind, aux);
}

/* Called only with preemption/IRQs disabled; never keep the host leaf or
 * a host policy pointer across a kernel sleep or a live checkpoint. */
static noinline bool capture_writes(void)
{
    chrix_event_leaf leaf = READ_ONCE(chrix_event_hook);
    return leaf && leaf(CHRIX_EVENT_ACTIVE, 0, 0) >= 2;
}

void chrix_event_exec(void)
{
    chrix_event_leaf leaf;
    const struct chrix_event_policy *p;
    unsigned long flags;
    if (!READ_ONCE(chrix_event_hook))
        return;
    preempt_disable();
    local_irq_save(flags);
    leaf = READ_ONCE(chrix_event_hook);
    p = leaf ? (const void *)leaf(CHRIX_EVENT_ACQUIRE, 0, 0) : NULL;
    if (p) {
        note(leaf, CHRIX_EVENT_EXEC, origin_tgid(), 0);
        leaf(CHRIX_EVENT_RELEASE, 0, 0);
    }
    local_irq_restore(flags);
    preempt_enable();
}

void chrix_event_write(struct file *file, ssize_t written)
{
    chrix_event_leaf leaf;
    const struct chrix_event_policy *p;
    const struct path *path = &file->f_path;
    char *buf = NULL, *resolved = NULL;
    unsigned int len = 0;
    unsigned long flags;
    bool enabled;
    if (!READ_ONCE(chrix_event_hook) || written <= 0 || !S_ISREG(file_inode(file)->i_mode))
        return;
    preempt_disable();
    local_irq_save(flags);
    enabled = capture_writes();
    local_irq_restore(flags);
    preempt_enable();
    if (!enabled)
        return;
    /* A passed FD must itself be on an attached mount in the initial namespace.
     * Use the kernel's resolved absolute name, not the user-supplied pathname. */
    if (current->nsproxy && current->nsproxy->mnt_ns == READ_ONCE(init_nsproxy.mnt_ns) &&
        READ_ONCE(real_mount(path->mnt)->mnt_ns) == READ_ONCE(init_nsproxy.mnt_ns) &&
        !d_unlinked(path->dentry)) {
        buf = kmalloc(4097, GFP_KERNEL);
        if (buf) {
            resolved = d_absolute_path(path, buf, 4097);
            if (!IS_ERR_OR_NULL(resolved) && resolved[0] == '/' && !d_unlinked(path->dentry) &&
                READ_ONCE(real_mount(path->mnt)->mnt_ns) == READ_ONCE(init_nsproxy.mnt_ns))
                len = strlen(resolved);
        }
    }
    preempt_disable();
    local_irq_save(flags);
    leaf = READ_ONCE(chrix_event_hook);
    p = leaf ? (const void *)leaf(CHRIX_EVENT_ACQUIRE, 0, 0) : NULL;
    if (p) {
        if (p->prefixes) {
            int i = len ? chrix_event_match(p, (const unsigned char *)resolved, len) : -1;
            if (!len || written > 2147483647LL)
                note(leaf, CHRIX_EVENT_WRITE, CHRIX_EVENT_UNKNOWN_TGID, 0);
            else if (i >= 0)
                note(leaf, CHRIX_EVENT_WRITE, origin_tgid(), ((u64)i << 32) | (u32)written);
        }
        leaf(CHRIX_EVENT_RELEASE, 0, 0);
    }
    local_irq_restore(flags);
    preempt_enable();
    kfree_sensitive(buf);
}

static unsigned int v4_scope(__be32 addr)
{
    u32 ip = ntohl(addr);
    if ((ip >> 24) == 127) return 1;
    if ((ip >> 16) == 0xa9fe) return 2;
    if ((ip >> 24) == 10 || (ip >> 20) == 0xac1 || (ip >> 16) == 0xc0a8) return 3;
    return 4;
}

void chrix_event_connect_begin(struct sock *sk)
{
    /* tcp_connect runs on the active opener, also for deferred Fast Open.
     * A listener never executes this path; state changes can run in softirq. */
    WRITE_ONCE(tcp_sk(sk)->chrix_connect_tgid, origin_tgid());
}

void chrix_event_connect_state(struct sock *sk, int oldstate, int state)
{
    chrix_event_leaf leaf;
    const struct chrix_event_policy *p;
    unsigned int tgid, family = 0, scope = 0;
    unsigned long flags;
    if (state == TCP_CLOSE) {
        WRITE_ONCE(tcp_sk(sk)->chrix_connect_tgid, 0);
        return;
    }
    if (state != TCP_ESTABLISHED || (oldstate != TCP_SYN_SENT && oldstate != TCP_SYN_RECV))
        return;
    tgid = xchg(&tcp_sk(sk)->chrix_connect_tgid, 0);
    if (!tgid || !READ_ONCE(chrix_event_hook))
        return;
    if (sk->sk_family == AF_INET) {
        family = 4; scope = v4_scope(inet_sk(sk)->inet_daddr);
    }
#if IS_ENABLED(CONFIG_IPV6)
    else if (sk->sk_family == AF_INET6) {
        const struct in6_addr *ip = &sk->sk_v6_daddr;
        if (ipv6_addr_v4mapped(ip)) {
            family = 4; scope = v4_scope(ip->s6_addr32[3]);
        } else {
            family = 6;
            scope = ipv6_addr_loopback(ip) ? 1 : ip->s6_addr[0] == 0xfe &&
                (ip->s6_addr[1] & 0xc0) == 0x80 ? 2 : (ip->s6_addr[0] & 0xfe) == 0xfc ? 3 : 4;
        }
    }
#endif
    preempt_disable();
    local_irq_save(flags);
    leaf = READ_ONCE(chrix_event_hook);
    p = leaf ? (const void *)leaf(CHRIX_EVENT_ACQUIRE, 0, 0) : NULL;
    if (p) {
        note(leaf, CHRIX_EVENT_CONNECT, family ? tgid : CHRIX_EVENT_UNKNOWN_TGID, (scope << 8) | family);
        leaf(CHRIX_EVENT_RELEASE, 0, 0);
    }
    local_irq_restore(flags);
    preempt_enable();
}

static u64 account_leaf(unsigned int op, u64 value)
{
    chrix_event_leaf leaf;
    unsigned long flags;
    u64 result;

    preempt_disable();
    local_irq_save(flags);
    leaf = READ_ONCE(chrix_event_hook);
    result = leaf ? leaf(op, value, 0) : 0;
    local_irq_restore(flags);
    preempt_enable();
    return result;
}

#ifdef CONFIG_CGROUPS
static bool retired_enabled;

int chrix_retired_enable(struct cgroup *group)
{
    if (!(account_leaf(CHRIX_EVENT_ACCOUNT_FEATURES, 0) & CHRIX_EVENT_ACCOUNT_RETIRED))
        return -EOPNOTSUPP;
    WRITE_ONCE(group->chrix_retired_enabled, true);
    WRITE_ONCE(retired_enabled, true);
    return 0;
}

u64 chrix_retired_read(struct cgroup *group)
{
    if (!READ_ONCE(group->chrix_retired_enabled))
        return U64_MAX;
    return (u64)atomic64_read(&group->chrix_retired);
}

struct cgroup *chrix_retired_begin(void)
{
    struct cgroup *group;

    if (!READ_ONCE(retired_enabled))
        return NULL;
    rcu_read_lock();
    group = task_dfl_cgroup(current);
    if (!READ_ONCE(group->chrix_retired_enabled) || !cgroup_tryget(group))
        group = NULL;
    rcu_read_unlock();
    return group;
}

static void count_retired(struct cgroup *group, u64 delta)
{
    s64 old = atomic64_read(&group->chrix_retired), value;

    do {
        if ((u64)old == U64_MAX)
            return;
        value = delta >= U64_MAX - (u64)old ? -1 : (s64)((u64)old + delta);
    } while (!atomic64_try_cmpxchg(&group->chrix_retired, &old, value));
}

void chrix_retired_end(struct cgroup *group, u64 before, u64 after, u64 budget)
{
    struct cgroup *actual;

    if (!group)
        return;
    /* The admission keeps workloads in private leaves. Invalidate a sample
     * if a privileged migration raced the user slice or the CPU returned an
     * inconsistent commit count. No synthetic count survives either case. */
    rcu_read_lock();
    actual = task_dfl_cgroup(current);
    if (actual != group && READ_ONCE(actual->chrix_retired_enabled))
        atomic64_set(&actual->chrix_retired, -1);
    if (actual != group || after < before || after - before > budget)
        atomic64_set(&group->chrix_retired, -1);
    else if (after != before)
        count_retired(group, after - before);
    rcu_read_unlock();
    cgroup_put(group);
}
#else
struct cgroup *chrix_retired_begin(void) { return NULL; }
void chrix_retired_end(struct cgroup *group, u64 before, u64 after, u64 budget) { }
#endif

/* Chrix amd64 has one managed zone. Hold its PCP locks and buddy lock for a
 * coherent allocator snapshot including per-CPU and deferred free pages.
 * Managed pages still allocated to the guest include the page cache and slab. */
static int charged_memory(u64 *bytes)
{
    struct per_cpu_pages *held[CHRIX_EVENT_CPUS];
    struct zone *zone = NULL, *z;
    struct llist_node *node;
    unsigned long flags, held_count = 0, order, deferred = 0;
    u64 managed, free = 0;
    int cpu, error = -EAGAIN;

    if (IS_ENABLED(CONFIG_MEMORY_HOTPLUG) || num_possible_cpus() > ARRAY_SIZE(held))
        return -EOPNOTSUPP;
    for_each_populated_zone(z) {
        if (!zone_managed_pages(z))
            continue;
        if (zone)
            return -EOPNOTSUPP;
        zone = z;
    }
    if (!zone)
        return -EOPNOTSUPP;

    local_irq_save(flags);
    for_each_possible_cpu(cpu) {
        struct per_cpu_pages *pcp = per_cpu_ptr(zone->per_cpu_pageset, cpu);
        if (!spin_trylock(&pcp->lock))
            goto out;
        held[held_count++] = pcp;
        if (pcp->count < 0)
            goto out;
        free += (unsigned int)pcp->count;
    }
    if (!spin_trylock(&zone->lock))
        goto out;
    for (order = 0; order < NR_PAGE_ORDERS; ++order)
        free += (u64)zone->free_area[order].nr_free << order;
    /* A producer can prepend after this snapshot. Only the holder of the
     * zone lock removes nodes and can recycle their backing pages. */
    for (node = READ_ONCE(zone->trylock_free_pages.first); node; node = node->next) {
        struct page *page = llist_entry(node, struct page, pcp_llist);

        order = page->private;
        if (++deferred > 128 || order >= NR_PAGE_ORDERS)
            goto unlock_zone;
        free += 1ULL << order;
    }
    managed = zone_managed_pages(zone);
    if (managed >= free && managed - free <= (U64_MAX >> PAGE_SHIFT)) {
        *bytes = (managed - free) << PAGE_SHIFT;
        error = 0;
    }
unlock_zone:
    spin_unlock(&zone->lock);
out:
    while (held_count)
        spin_unlock(&held[--held_count]->lock);
    local_irq_restore(flags);
    return error;
}

static void refresh_charged_memory(struct work_struct *work)
{
    static unsigned int misses;
    u64 bytes;
    int error = charged_memory(&bytes);

    if (!error) {
        misses = 0;
        account_leaf(CHRIX_EVENT_MEMORY_BYTES, bytes);
    } else if (error != -EAGAIN || ++misses >= 5) {
        account_leaf(CHRIX_EVENT_MEMORY_BYTES, U64_MAX);
        if (error != -EAGAIN)
            return;
        misses = 0;
    }
    schedule_delayed_work(to_delayed_work(work), msecs_to_jiffies(200));
}

static DECLARE_DELAYED_WORK(charged_memory_work, refresh_charged_memory);

static int __init init_charged_memory(void)
{
    u64 bytes;

    if (account_leaf(CHRIX_EVENT_ACCOUNT_FEATURES, 0) & CHRIX_EVENT_ACCOUNT_MEMORY) {
        if (!charged_memory(&bytes))
            account_leaf(CHRIX_EVENT_MEMORY_BYTES, bytes);
        schedule_delayed_work(&charged_memory_work, msecs_to_jiffies(200));
    }
    return 0;
}
late_initcall(init_charged_memory);
