#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""W3 Native SMP + XFP4 TLS kernel overlay for Chrix (applied in the disposable build tree).

Replaces Wasm-specific globals (`current`, `kw_irq_flags`, `kw_irq_word`) and Wasm
`memory.atomic.wait32`/`notify` intrinsics with fast per-thread Win32 TLS + WaitOnAddress
host leaves in chrix-device-shim.dll. Works identically for both UP and CONFIG_SMP=y.
"""
from pathlib import Path
import re, subprocess, sys

k = Path(sys.argv[1]).resolve()


def orig(rel: str) -> str:
    return subprocess.check_output(["git", "-C", str(k), "show", "HEAD:" + rel]).decode()


def put(rel: str, text: str) -> None:
    p = k / rel
    b = text.encode("utf-8")
    if not p.exists() or p.read_bytes() != b:
        p.write_bytes(b)


def patch_current(rel: str, *pairs: tuple[str, str]) -> None:
    p = k / rel
    s = p.read_text(encoding="utf-8")
    for a, b in pairs:
        # Idempotent for rebuilds on a persistent builder tree: every replacement
        # text is distinctive, so its presence means this patch is already in.
        if b in s:
            continue
        assert a in s, f"missing anchor in {rel}: {a!r}"
        s = s.replace(a, b)
    put(rel, s)


# 1. Extend chrix_host.h with per-vCPU TLS struct + 6 native SMP/XFP4 host leaf ops
host_h = """/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef CHRIX_G1_HOST_H
#define CHRIX_G1_HOST_H
#include <asm/chrix_tls.h>
#ifdef _MSC_VER
#define G1_WIN
#else
#define G1_WIN __attribute__((ms_abi))
#endif
struct g1_host_ops {
    unsigned long long (G1_WIN *clock)(unsigned);
    void (G1_WIN *write)(const void *, unsigned);
    unsigned (G1_WIN *read)(void *, unsigned);
    void (G1_WIN *idle)(long long);
    void (G1_WIN *entropy)(void *, unsigned);
    void (G1_WIN *halt)(int);
    void *(G1_WIN *switch_to_task)(void *, void *, int, int, void *);
    int (G1_WIN *block)(unsigned, unsigned, unsigned long long, void *, unsigned);
    unsigned long long disk_sizes[2];
    unsigned long long image_reserved;
    unsigned long long ram_size;
    const char *cmdline;
    const void *cpio;
    unsigned long long cpio_size;
    unsigned long long heap_origin;
    struct chrix_vcpu_tls *(G1_WIN *vcpu_tls)(void);
    unsigned int (G1_WIN *cpu_count)(void);
    int (G1_WIN *cpu_start)(unsigned int cpu, void *idle_task, void *entry_fn);
    void (G1_WIN *stack_drop)(void *task);
    int (G1_WIN *atomic_wait32)(volatile unsigned int *addr, unsigned int expected, long long timeout_ns);
    unsigned int (G1_WIN *atomic_notify)(volatile unsigned int *addr, unsigned int count);
};
#endif
"""
put("arch/wasm/kernel/chrix_host.h", host_h)

# 2. Replace chrix_platform.c with SMP + XFP4 TLS-backed implementation (UP & SMP clean)
platform_c = r"""// SPDX-License-Identifier: GPL-2.0-only
#include <linux/init.h>
#include <linux/initrd.h>
#include <linux/kobject.h>
#include <linux/sysfs.h>
#include <linux/memblock.h>
#include <linux/sched/task.h>
#include <linux/random.h>
#include <linux/fs.h>
#include <linux/smp.h>
#include <crypto/sha2.h>
#include <linux/start_kernel.h>
#include <asm/park.h>
#include <asm/entry.h>
#include <asm/irq.h>
#include <asm/smp.h>
#include <asm/time.h>
#include <asm/wasm.h>
#include "chrix_host.h"

extern char chrix_image_start[];
static struct chrix_vcpu_tls boot_fallback_tls;
static const struct g1_host_ops *chrix_host;
unsigned long chrix_ram_base, chrix_image_base;
unsigned long chrix_reserved;
s64 chrix_fallback_timer_expiry = -1;

struct chrix_vcpu_tls *chrix_vcpu_tls(void)
{
    return chrix_host && chrix_host->vcpu_tls ? chrix_host->vcpu_tls() : &boot_fallback_tls;
}
EXPORT_SYMBOL(chrix_vcpu_tls);

void chrix_bind_ymmh(u64 *xcr0, u64 *ymmh)
{
    struct chrix_vcpu_tls *t = chrix_vcpu_tls();
    t->xcr0_ptr = (unsigned long long *)xcr0;
    t->ymmh_ptr = (unsigned long long *)ymmh;
}

void chrix_bind_timer(s64 *timer_ptr)
{
    chrix_vcpu_tls()->timer_expiry_ptr = (long long *)timer_ptr;
}

int chrix_atomic_wait32(volatile unsigned int *addr, unsigned int expected, long long timeout_ns)
{
    return chrix_host && chrix_host->atomic_wait32 ? chrix_host->atomic_wait32(addr, expected, timeout_ns) : 0;
}
EXPORT_SYMBOL(chrix_atomic_wait32);

unsigned int chrix_atomic_notify(volatile unsigned int *addr, unsigned int count)
{
    return chrix_host && chrix_host->atomic_notify ? chrix_host->atomic_notify(addr, count) : 0;
}
EXPORT_SYMBOL(chrix_atomic_notify);

void free_initmem(void) { }

__init G1_WIN void chrix_start(const struct g1_host_ops *ops)
{
    struct chrix_vcpu_tls *t;
    chrix_host = ops;
    t = chrix_vcpu_tls();
    t->current_task = &init_task;
    t->last_task = NULL;
    t->irq_word = &wasm_host_irqs;
    t->irq_flags = 0;
    t->cpu_id = 0;
    t->xcr0_ptr = NULL;
    t->ymmh_ptr = NULL;
    t->timer_expiry_ptr = &chrix_fallback_timer_expiry;
    t->mm_tlb_gen = 0ULL;
    t->global_tlb_epoch = 0ULL;
    chrix_image_base = (unsigned long)chrix_image_start;
    chrix_ram_base = ops->heap_origin;
    memory_start = 0;
    memory_end = ops->ram_size;
    chrix_reserved = ops->image_reserved;
    start_kernel();
}

unsigned long wasm_memory_size(void) { return memory_end >> 16; }
unsigned long wasm_memory_grow(unsigned long pages) { return -1UL; }
u64 wasm_cpu_clock_get_monotonic(void) { return chrix_host->clock(1); }
u64 wasm_clock_get_realtime(void) { return chrix_host->clock(0); }
void __noreturn wasm_halt(int code) { chrix_host->halt(code); __builtin_unreachable(); }
void __noreturn wasm_panic(const char *msg) { chrix_host->write(msg, strlen(msg)); chrix_host->write("\n", 1); wasm_halt(253); }
ssize_t wasm_console_write(const u8 *buf, size_t count) { chrix_host->write(buf, count); return count; }
ssize_t wasm_console_read(u8 *buf, size_t count) { return chrix_host->read(buf, count); }
void wasm_idle(long long ns) { chrix_host->idle(ns); }
void wasm_yield(void) { chrix_host->idle(0); }
u32 wasm_driver_console_size(void) { return (24U << 16) | 80; }
void wasm_dump_stacktrace(char *buf, unsigned long size) { if (size) buf[0] = 0; }
/* The host fills this leaf only for an explicitly live machine. */
int (G1_WIN *chrix_snapshot_hook)(int, const char *, const unsigned long *, unsigned long);
/* The parent resumes with a running CLOCK_MONOTONIC. Report time spent
 * inside the native checkpoint barrier to guest transports with active-time
 * deadlines. This is a cumulative duration, never a host timestamp or ID. */
#ifdef CONFIG_SYSFS
static atomic64_t chrix_snapshot_ns = ATOMIC64_INIT(0);
static ssize_t chrix_snapshot_ns_show(struct kobject *kobj,
                                     struct kobj_attribute *attr, char *buf)
{
    return sysfs_emit(buf, "%llu\n", (unsigned long long)atomic64_read(&chrix_snapshot_ns));
}
static struct kobj_attribute chrix_snapshot_attr = __ATTR_RO(chrix_snapshot_ns);
static int __init chrix_snapshot_clock_init(void)
{
    return sysfs_create_file(kernel_kobj, &chrix_snapshot_attr.attr);
}
late_initcall(chrix_snapshot_clock_init);
#endif
int wasm_snapshot_point(int r, const char *p, const unsigned long *m, unsigned long n)
{
#ifdef CONFIG_SYSFS
    u64 start, end;
    int rc;
#endif
    if (!chrix_snapshot_hook) return -EOPNOTSUPP;
    if (r) return chrix_snapshot_hook(r, p, m, n);
#ifdef CONFIG_SYSFS
    start = chrix_host->clock(1);
    rc = chrix_snapshot_hook(0, p, m, n);
    end = chrix_host->clock(1);
    /* An aborted disk copy also held the vCPUs. Failed rendezvous attempts
     * never reach the successful park callback above. */
    if (end > start) atomic64_add(end - start, &chrix_snapshot_ns);
    return rc;
#else
    return chrix_snapshot_hook(0, p, m, n);
#endif
}

#ifdef CONFIG_KW_PARK
/* Enter the saved idle context on a fresh Windows fiber. No pointers to the
 * old worker, its Fiber stacks, or its handles participate in the restart. */
void G1_WIN chrix_resume(const struct g1_host_ops *ops);
void G1_WIN chrix_resume(const struct g1_host_ops *ops)
{
    struct chrix_vcpu_tls *t;
    chrix_host = ops;
    t = chrix_vcpu_tls();
    t->current_task = &init_task;
    t->irq_word = &wasm_host_irqs;
    t->irq_flags = 0;
    t->cpu_id = 0;
    t->timer_expiry_ptr = &chrix_fallback_timer_expiry;
    WRITE_ONCE(wasm_host_irqs, 0);
    __kw_resume();
}
#endif
void __init wasm_setup_cmdline(void) { strscpy(boot_command_line, chrix_host->cmdline, COMMAND_LINE_SIZE); }

void __init wasm_load_initrd(void)
{
    if (!chrix_host->cpio_size) return;
    void *p = memblock_alloc(chrix_host->cpio_size, PAGE_SIZE);
    if (!p) panic("chrix: initramfs too large");
    memcpy(p, chrix_host->cpio, chrix_host->cpio_size);
    initrd_start = (unsigned long)p;
    initrd_end = initrd_start + chrix_host->cpio_size;
    initrd_below_start_ok = 1;
}

void __init setup_boot_rng(void)
{
    u8 seed[32];
    chrix_host->entropy(seed, sizeof(seed));
    add_bootloader_randomness(seed, sizeof(seed));
    memzero_explicit(seed, sizeof(seed));
}

int chrix_reseed(void *p, unsigned int n) { chrix_host->entropy(p, n); return 0; }

static void G1_WIN chrix_new_task(void *unused)
{
    __ret_from_fork((struct task_struct *)chrix_vcpu_tls()->last_task);
    wasm_panic("chrix: ret_from_fork returned");
}

struct task_struct *wasm_arch_switch(struct task_struct *prev, struct task_struct *next, int fresh, int dead)
{
    struct chrix_vcpu_tls *t = chrix_vcpu_tls();
    t->last_task = prev;
    t->current_task = next;
    chrix_host->switch_to_task(prev, next, fresh, dead, chrix_new_task);
    return (struct task_struct *)chrix_vcpu_tls()->last_task;
}

#ifdef CONFIG_SMP
static void G1_WIN chrix_secondary_trampoline(void *idle_ptr)
{
    struct task_struct *idle = (struct task_struct *)idle_ptr;
    struct chrix_vcpu_tls *t = chrix_vcpu_tls();
    t->current_task = idle;
    t->last_task = NULL;
    t->irq_word = kw_irq_word_of(idle->thread_info.cpu);
    t->irq_flags = 0;
    t->cpu_id = idle->thread_info.cpu;
    t->xcr0_ptr = NULL;
    t->ymmh_ptr = NULL;
    t->timer_expiry_ptr = &chrix_fallback_timer_expiry;
    t->mm_tlb_gen = 0ULL;
    t->global_tlb_epoch = 0ULL;
    kw_secondary_start();
}

unsigned long wasm_init_flag(void) { return 0; }

int wasm_cpu_count(void)
{
    unsigned int n = chrix_host && chrix_host->cpu_count ? chrix_host->cpu_count() : 1U;
    return n < 1U ? 1 : (int)n;
}

int wasm_cpu_start(int cpu, struct task_struct *idle)
{
    if (!chrix_host || !chrix_host->cpu_start)
        return -EOPNOTSUPP;
    return chrix_host->cpu_start((unsigned int)cpu, idle, chrix_secondary_trampoline);
}

#ifdef CONFIG_KW_PARK
extern void __noreturn kw_secondary_restart(void);
static void G1_WIN chrix_secondary_resume(void *idle_ptr)
{
    struct task_struct *idle = idle_ptr;
    struct chrix_vcpu_tls *t = chrix_vcpu_tls();
    t->current_task = idle;
    t->cpu_id = idle->thread_info.cpu;
    t->irq_flags = 0;
    t->irq_word = kw_irq_word_of(t->cpu_id);
    t->timer_expiry_ptr = &chrix_fallback_timer_expiry;
    kw_secondary_restart();
}
int chrix_cpu_restart(int cpu, struct task_struct *idle);
int chrix_cpu_restart(int cpu, struct task_struct *idle)
{
    return chrix_host->cpu_start(cpu, idle, chrix_secondary_resume);
}
#endif

void wasm_stack_drop(struct task_struct *task)
{
    if (chrix_host && chrix_host->stack_drop)
        chrix_host->stack_drop(task);
}
#endif

static int __init g1_sentinel(void)
{
    u8 buf[64], hash[SHA256_DIGEST_SIZE];
    loff_t pos = 0;
    struct file *f;
    ssize_t n;
    wait_for_initramfs();
    f = filp_open("/chrix-sentinel", O_RDONLY, 0);
    if (IS_ERR(f)) return 0;
    n = kernel_read(f, buf, sizeof(buf), &pos);
    filp_close(f, NULL);
    if (n <= 0 || n >= sizeof(buf)) panic("chrix: invalid sentinel");
    sha256(buf, n, hash);
    pr_notice("chrix: initramfs sentinel bytes=%zd sha256=%*phN\n", n, (int)sizeof(hash), hash);
    return 0;
}
late_initcall_sync(g1_sentinel);

struct kwblk_info { u64 size; u32 flags, block_size; } __packed;
struct kwblk_req { u32 dev, op; u64 sector, bytes; u32 nr_segs; s32 status; struct { u64 addr, len; } segs[128]; } __packed;
int wasm_driver_block_info(u32 dev, struct kwblk_info *info) { return -ENODEV; }
int wasm_driver_block_submit(struct kwblk_req *req) { return -ENODEV; }
struct kwblk_req *wasm_driver_block_reap(void) { return NULL; }
"""
put("arch/wasm/kernel/chrix_platform.c", platform_c)

# 2b. Self-contained zero-include TLS header (avoids bitops -> irqflags -> current -> page cycle)
put(
    "arch/wasm/include/asm/chrix_tls.h",
    """/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ASM_WASM_CHRIX_TLS_H
#define _ASM_WASM_CHRIX_TLS_H
#ifndef __ASSEMBLER__
struct task_struct;
struct chrix_vcpu_tls {
\tstruct task_struct *current_task;
\tvoid *last_task;
\tunsigned int *irq_word;
\tunsigned int irq_flags;
\tunsigned int cpu_id;
\tunsigned long long *xcr0_ptr;
\tunsigned long long *ymmh_ptr;
\tlong long *timer_expiry_ptr;
\tunsigned long long mm_tlb_gen;
\tunsigned long long global_tlb_epoch;
};
extern struct chrix_vcpu_tls *chrix_vcpu_tls(void);
#endif
#endif
""",
)

# 3. arch/wasm/include/asm/current.h: per-vCPU TLS current_task (offset 0)
current_h = orig("arch/wasm/include/asm/current.h")
lo = current_h.index("static __always_inline")
hi = current_h.index("#define current", lo)
put(
    "arch/wasm/include/asm/current.h",
    current_h[:lo]
    + """#include <asm/chrix_tls.h>
static __always_inline struct task_struct *get_current(void) { return chrix_vcpu_tls()->current_task; }

"""
    + current_h[hi:],
)

# 4. arch/wasm/include/asm/irqflags.h: TLS-backed irq_flags + irq_word under CONFIG_SMP
irqflags_h = orig("arch/wasm/include/asm/irqflags.h")
old_smp_block = """#include <asm/asm.h>

/*
 * SMP: the flag is a wasm global of the CPU's instance (entry.S), and so is
 * the address of the CPU's word of pending interrupts (asm/irq.h). Another
 * CPU waiting for an IPI to be handled (a TLB shootdown, a function call)
 * needs this CPU to poll, so enabling interrupts delivers what is pending,
 * as hardware would (kw_irq_enable_pending(), irq.c).
 */
__ASM_DECL(kw_irq_flags, "i32")
__ASM_DECL(kw_irq_word, iLONG)

#define arch_local_save_flags arch_local_save_flags
static __always_inline unsigned long arch_local_save_flags(void)
{
\tunsigned int flags;

\t__asm__ volatile("global.get kw_irq_flags\\n\\t"
\t\t\t "local.set %0" : "=r"(flags));
\treturn flags;
}

static __always_inline void kw_irq_flags_set(unsigned long flags)
{
\t__asm__ volatile("local.get %0\\n\\t"
\t\t\t "global.set kw_irq_flags" : : "r"((unsigned int)flags) : "memory");
}

/* This CPU's word of pending interrupts and IPIs (non-zero: something to take). */
static __always_inline unsigned int kw_irq_pending(void)
{
\tconst volatile unsigned int *word;

\t__asm__ volatile("global.get kw_irq_word\\n\\t"
\t\t\t "local.set %0" : "=r"(word));
\treturn *word;
}"""
new_smp_block = """#include <asm/chrix_tls.h>

#define arch_local_save_flags arch_local_save_flags
static __always_inline unsigned long arch_local_save_flags(void)
{
\treturn chrix_vcpu_tls()->irq_flags;
}

static __always_inline void kw_irq_flags_set(unsigned long flags)
{
\t*(volatile unsigned int *)&chrix_vcpu_tls()->irq_flags = (unsigned int)flags;
}

static __always_inline unsigned int kw_irq_pending(void)
{
\tconst volatile unsigned int *word = chrix_vcpu_tls()->irq_word;
\treturn word ? *word : 0U;
}"""
assert old_smp_block in irqflags_h, "irqflags.h SMP anchor mismatch"
put("arch/wasm/include/asm/irqflags.h", irqflags_h.replace(old_smp_block, new_smp_block))

# 5. arch/wasm/kernel/irq.c: TLS irq_word + host atomic wait/notify + CPU-0 device poll
patch_current(
    "arch/wasm/kernel/irq.c",
    (
        "#include <asm/wasm.h>",
        "#include <asm/wasm.h>\nextern int chrix_atomic_wait32(volatile unsigned int *, unsigned int, long long);\nextern unsigned int chrix_atomic_notify(volatile unsigned int *, unsigned int);",
    ),
    (
        "__builtin_wasm_memory_atomic_notify((int *)word, ~0U);",
        "chrix_atomic_notify((volatile unsigned int *)word, ~0U);",
    ),
    (
        """static u32 *kw_this_irq_word(void)
{
\tu32 *word;

\t__asm__ volatile("global.get kw_irq_word\\n\\t"
\t\t\t "local.set %0" : "=r"(word));
\treturn word;
}""",
        """static u32 *kw_this_irq_word(void)
{
\treturn (u32 *)chrix_vcpu_tls()->irq_word;
}""",
    ),
    (
        "\tchrix_device_poll();",
        "#ifdef CONFIG_SMP\n\tif (raw_smp_processor_id() == 0)\n#endif\n\t\tchrix_device_poll();",
    ),
)
irq_s = (k / "arch/wasm/kernel/irq.c").read_text(encoding="utf-8")
if "chrix_atomic_wait32((volatile unsigned int *)kw_this_irq_word()" not in irq_s:
    irq_s2, n_irq = re.subn(
        r"__builtin_wasm_memory_atomic_wait32\(\(int \*\)kw_this_irq_word\(\),\s*0,\s*timeout\);",
        "chrix_atomic_wait32((volatile unsigned int *)kw_this_irq_word(), 0U, timeout);",
        irq_s,
    )
    assert n_irq == 1, f"irq.c atomic_wait32 match={n_irq}"
    put("arch/wasm/kernel/irq.c", irq_s2)

# 6. arch/wasm/kernel/smp.c: TLS irq_word_set + atomic_wait32 + compact 4 KiB per-CPU adapter alloc
patch_current(
    "arch/wasm/kernel/smp.c",
    (
        "#include <asm/wasm.h>",
        "#include <asm/wasm.h>\nextern int chrix_atomic_wait32(volatile unsigned int *, unsigned int, long long);",
    ),
    (
        "kw_cpus[cpu] = memblock_alloc_raw(KW_CPU_SIZE, SMP_CACHE_BYTES);",
        "kw_cpus[cpu] = memblock_alloc_raw(4096, SMP_CACHE_BYTES);",
    ),
    (
        """static void kw_irq_word_set(u32 *word)
{
\t__asm__ volatile("local.get %0\\n\\t"
\t\t\t "global.set kw_irq_word" : : "r"(word) : "memory");
}""",
        """static void kw_irq_word_set(u32 *word)
{
\tchrix_vcpu_tls()->irq_word = word;
}""",
    ),
    (
        "__builtin_wasm_memory_atomic_wait32(&never, 0, -1);",
        "chrix_atomic_wait32((volatile unsigned int *)&never, 0U, -1LL);",
    ),
)

# 7. arch/wasm/kernel/wait.c: TLS kw_word + atomic_wait32
patch_current(
    "arch/wasm/kernel/wait.c",
    (
        "#include <asm/wasm.h>",
        "#include <asm/wasm.h>\nextern int chrix_atomic_wait32(volatile unsigned int *, unsigned int, long long);",
    ),
    (
        """static __always_inline u32 *kw_word(void)
{
\tu32 *word;

\t__asm__ volatile("global.get kw_irq_word\\n\\t"
\t\t\t "local.set %0" : "=r"(word));
\treturn word;
}""",
        """static __always_inline u32 *kw_word(void)
{
\treturn (u32 *)chrix_vcpu_tls()->irq_word;
}""",
    ),
)
wait_s = (k / "arch/wasm/kernel/wait.c").read_text(encoding="utf-8")
if "chrix_atomic_wait32((volatile unsigned int *)word, cur," not in wait_s:
    wait_s2, n_wait = re.subn(
        r"__builtin_wasm_memory_atomic_wait32\(\(int \*\)word,\s*\(int\)cur,\s*\(u64\)READ_ONCE\(kw_spin_sleep_us\)\s*\*\s*NSEC_PER_USEC\);",
        "chrix_atomic_wait32((volatile unsigned int *)word, cur, (long long)((u64)READ_ONCE(kw_spin_sleep_us) * NSEC_PER_USEC));",
        wait_s,
    )
    assert n_wait == 1, f"wait.c atomic_wait32 match={n_wait}"
    put("arch/wasm/kernel/wait.c", wait_s2)

# 8. arch/wasm/kernel/park.c: atomic_wait32
patch_current(
    "arch/wasm/kernel/park.c",
    (
        "#include <asm/wasm.h>",
        "#include <asm/wasm.h>\nextern int chrix_atomic_wait32(volatile unsigned int *, unsigned int, long long);",
    ),
    (
        "__builtin_wasm_memory_atomic_wait32((int *)word, (int)cur, wait);",
        "chrix_atomic_wait32((volatile unsigned int *)word, cur, wait);",
    ),
)

# 9. arch/wasm/kernel/traps.c: bind per-CPU timer pointer & publish per-MM TLB gen before every kw_run()
patch_current(
    "arch/wasm/kernel/traps.c",
    (
        "#include <asm/wasm.h>",
        "#include <asm/time.h>\n#include <asm/wasm.h>\nextern void chrix_bind_timer(s64 *);\nextern void chrix_bind_ymmh(u64 *, u64 *);\nextern void chrix_publish_tlb_gen(void);",
    ),
    (
        "ev = kw_run(cpu, &regs->user);",
        "chrix_bind_timer(&wasm_timer_expiry);\n\t\tchrix_publish_tlb_gen();\n\t\tev = kw_run(cpu, &regs->user);",
    ),
)

# 10. P5.4b: Per-MM atomic64_t chrix_tlb_gen for 100% coherent cross-process ASID reuse
mmu_h = orig("arch/wasm/include/asm/mmu.h")
assert "unsigned long sigpage;" in mmu_h, "mmu.h anchor mismatch"
put(
    "arch/wasm/include/asm/mmu.h",
    mmu_h.replace(
        "#define _ASM_WASM_MMU_H",
        "#define _ASM_WASM_MMU_H\n\n#include <linux/types.h>",
        1,
    ).replace(
        "\tunsigned long sigpage;\t/* user address of the rt_sigreturn trampoline */",
        "\tunsigned long sigpage;\t/* user address of the rt_sigreturn trampoline */\n\tatomic64_t chrix_tlb_gen;\t/* P5.4b: unique upper-32 mm id | lower-32 flush counter */",
        1,
    ),
)

mmu_ctx_h = orig("arch/wasm/include/asm/mmu_context.h")
assert "void kw_mm_release(struct mm_struct *mm);" in mmu_ctx_h, "mmu_context.h anchor mismatch"
put(
    "arch/wasm/include/asm/mmu_context.h",
    mmu_ctx_h.replace(
        "void kw_mm_release(struct mm_struct *mm);",
        """void kw_mm_init_context(struct mm_struct *mm);
void kw_mm_release(struct mm_struct *mm);

#define init_new_context init_new_context
static inline int init_new_context(struct task_struct *tsk, struct mm_struct *mm)
{
\tkw_mm_init_context(mm);
\treturn 0;
}""",
        1,
    ),
)

tlb_c = (k / "arch/wasm/mm/tlb.c").read_text(encoding="utf-8")
assert "cpu->phys_base = chrix_ram_base;" in tlb_c, "tlb.c missing prepare.py phys_base patch"
if "chrix_mm_id_seq" not in tlb_c:
    tlb_helpers = """#include <asm/chrix_tls.h>

static atomic64_t chrix_mm_id_seq = ATOMIC64_INIT(0);
static atomic64_t chrix_global_tlb_epoch = ATOMIC64_INIT(1);

void kw_mm_init_context(struct mm_struct *mm)
{
\tu64 id = (u64)atomic64_inc_return(&chrix_mm_id_seq);

\tatomic64_set(&mm->context.chrix_tlb_gen, (s64)((id << 32) | 1ULL));
}

static inline void chrix_bump_mm_tlb_gen(struct mm_struct *mm)
{
\tu64 nv;

\tif (!mm || mm == &init_mm)
\t\treturn;
\tnv = (u64)atomic64_inc_return(&mm->context.chrix_tlb_gen);
\tif (unlikely((nv & 0xFFFFFFFFULL) == 0ULL || (nv >> 32) == 0ULL)) {
\t\tu64 id = (u64)atomic64_inc_return(&chrix_mm_id_seq);

\t\tatomic64_set(&mm->context.chrix_tlb_gen, (s64)((id << 32) | 1ULL));
\t\tsmp_mb();
\t}
}

"""
    assert "static u64 kw_cpu_storage[" in tlb_c, "tlb.c header anchor mismatch"
    tlb_c = tlb_c.replace("static u64 kw_cpu_storage[", tlb_helpers + "static u64 kw_cpu_storage[", 1)

    # Dekker pairing in switch_mm: cpumask_set_cpu -> smp_mb() -> kw_set_pgd -> later chrix_publish_tlb_gen()
    old_sw = "\tcpumask_set_cpu(smp_processor_id(), mm_cpumask(next));\n\tkw_set_pgd(wasm_kw_cpu, __pa(next->pgd));"
    new_sw = "\tcpumask_set_cpu(smp_processor_id(), mm_cpumask(next));\n\tsmp_mb();\n\tkw_set_pgd(wasm_kw_cpu, __pa(next->pgd));"
    assert old_sw in tlb_c, "tlb.c switch_mm anchor mismatch"
    tlb_c = tlb_c.replace(old_sw, new_sw, 1)

    # SMP kw_flush_mm: atomic64_inc_return(chrix_tlb_gen) BEFORE reading mm_cpumask(mm)
    old_fmm = "static void kw_flush_mm(struct mm_struct *mm, unsigned long start,\n\t\t\tunsigned long end)\n{\n\tstruct kw_flush f = { .mm = mm, .start = start, .end = end };\n\n\tkw_flush_cpus(mm_cpumask(mm), &f);\n}"
    new_fmm = "static void kw_flush_mm(struct mm_struct *mm, unsigned long start,\n\t\t\tunsigned long end)\n{\n\tstruct kw_flush f = { .mm = mm, .start = start, .end = end };\n\n\tchrix_bump_mm_tlb_gen(mm);\n\tkw_flush_cpus(mm_cpumask(mm), &f);\n}"
    assert old_fmm in tlb_c, "tlb.c kw_flush_mm anchor mismatch"
    tlb_c = tlb_c.replace(old_fmm, new_fmm, 1)

    # SMP flush_tlb_all: bump global epoch BEFORE kw_flush_cpus
    old_fall_smp = "void flush_tlb_all(void)\n{\n\tstruct kw_flush f = { };\n\n\tkw_flush_cpus(NULL, &f);\n}"
    new_fall_smp = "void flush_tlb_all(void)\n{\n\tstruct kw_flush f = { };\n\n\tatomic64_inc_return(&chrix_global_tlb_epoch);\n\tkw_flush_cpus(NULL, &f);\n}"
    assert old_fall_smp in tlb_c, "tlb.c SMP flush_tlb_all anchor mismatch"
    tlb_c = tlb_c.replace(old_fall_smp, new_fall_smp, 1)

    # UP flush_tlb_all / mm / page / range
    old_up_flushes = """void flush_tlb_all(void)
{
\tkw_flush_tlb_all(wasm_kw_cpu);
}

void flush_tlb_mm(struct mm_struct *mm)
{
\tif (mm == kw_loaded_mm)
\t\tkw_flush_tlb_all(wasm_kw_cpu);
}

void flush_tlb_page(struct vm_area_struct *vma, unsigned long addr)
{
\tif (vma->vm_mm == kw_loaded_mm)
\t\tkw_flush_tlb_range(wasm_kw_cpu, addr & PAGE_MASK,
\t\t\t\t   (addr & PAGE_MASK) + PAGE_SIZE);
}

void flush_tlb_range(struct vm_area_struct *vma, unsigned long start,
\t\t     unsigned long end)
{
\tif (vma->vm_mm == kw_loaded_mm)
\t\tkw_flush_tlb_range(wasm_kw_cpu, start, end);
}"""
    new_up_flushes = """void flush_tlb_all(void)
{
\tatomic64_inc_return(&chrix_global_tlb_epoch);
\tkw_flush_tlb_all(wasm_kw_cpu);
}

void flush_tlb_mm(struct mm_struct *mm)
{
\tchrix_bump_mm_tlb_gen(mm);
\tif (mm == kw_loaded_mm)
\t\tkw_flush_tlb_all(wasm_kw_cpu);
}

void flush_tlb_page(struct vm_area_struct *vma, unsigned long addr)
{
\tchrix_bump_mm_tlb_gen(vma->vm_mm);
\tif (vma->vm_mm == kw_loaded_mm)
\t\tkw_flush_tlb_range(wasm_kw_cpu, addr & PAGE_MASK,
\t\t\t\t   (addr & PAGE_MASK) + PAGE_SIZE);
}

void flush_tlb_range(struct vm_area_struct *vma, unsigned long start,
\t\t     unsigned long end)
{
\tchrix_bump_mm_tlb_gen(vma->vm_mm);
\tif (vma->vm_mm == kw_loaded_mm)
\t\tkw_flush_tlb_range(wasm_kw_cpu, start, end);
}"""
    assert old_up_flushes in tlb_c, "tlb.c UP flush anchors mismatch"
    tlb_c = tlb_c.replace(old_up_flushes, new_up_flushes, 1)

    # kw_mm_release + chrix_publish_tlb_gen
    old_rel = "void kw_mm_release(struct mm_struct *mm)\n{\n"
    new_rel = "void kw_mm_release(struct mm_struct *mm)\n{\n\tchrix_bump_mm_tlb_gen(mm);\n"
    assert old_rel in tlb_c, "tlb.c kw_mm_release anchor mismatch"
    tlb_c = tlb_c.replace(old_rel, new_rel, 1)

    tlb_c += """
void chrix_publish_tlb_gen(void)
{
\tstruct chrix_vcpu_tls *t = chrix_vcpu_tls();
\tstruct mm_struct *mm = kw_loaded_mm;
\tu64 g = 0ULL;

\tif (mm && mm != &init_mm) {
\t\tg = (u64)atomic64_read(&mm->context.chrix_tlb_gen);
\t\tif (unlikely(g == 0ULL)) {
\t\t\tkw_mm_init_context(mm);
\t\t\tg = (u64)atomic64_read(&mm->context.chrix_tlb_gen);
\t\t}
\t}
\tt->mm_tlb_gen = g;
\tt->global_tlb_epoch = (u64)atomic64_read(&chrix_global_tlb_epoch);
}
"""
    put("arch/wasm/mm/tlb.c", tlb_c)

# 11. P5.4b: 9P large-chunk ITER_BVEC gathering + 256 KiB DEFAULT_MSIZE (exact order-6, zero extra RAM)
p9_cli_h = orig("include/net/9p/client.h")
old_msize = "#define DEFAULT_MSIZE ((128 * 1024) + P9_IOHDRSZ)"
new_msize = "#define DEFAULT_MSIZE (256 * 1024)"
assert old_msize in p9_cli_h, "include/net/9p/client.h DEFAULT_MSIZE anchor mismatch"
put("include/net/9p/client.h", p9_cli_h.replace(old_msize, new_msize, 1))

p9_tv_c = orig("net/9p/trans_virtio.c")
old_p9_inc = "#include <linux/scatterlist.h>"
new_p9_inc = "#include <linux/bvec.h>\n#include <linux/scatterlist.h>"
assert old_p9_inc in p9_tv_c, "trans_virtio.c include anchor mismatch"
p9_tv_c = p9_tv_c.replace(old_p9_inc, new_p9_inc, 1)

old_p9_map = """\tif (!iov_iter_is_kvec(data)) {
\t\tint n;
\t\t/*
\t\t * We allow only p9_max_pages pinned. We wait for the
\t\t * Other zc request to finish here
\t\t */
\t\tif (atomic_read(&vp_pinned) >= chan->p9_max_pages) {
\t\t\terr = io_wait_event_killable(vp_wq,
\t\t\t      (atomic_read(&vp_pinned) < chan->p9_max_pages));
\t\t\tif (err == -ERESTARTSYS)
\t\t\t\treturn err;
\t\t}
\t\tn = iov_iter_get_pages_alloc2(data, pages, count, offs);
\t\tif (n < 0)
\t\t\treturn n;
\t\t*need_drop = 1;
\t\tnr_pages = DIV_ROUND_UP(n + *offs, PAGE_SIZE);
\t\tatomic_add(nr_pages, &vp_pinned);
\t\treturn n;
\t} else {"""

new_p9_map = """\tif (!iov_iter_is_kvec(data)) {
\t\tint n;
\t\tint max_p = VIRTQUEUE_NUM - 4;
\t\t/*
\t\t * We allow only p9_max_pages pinned. We wait for the
\t\t * Other zc request to finish here
\t\t */
\t\tif (atomic_read(&vp_pinned) >= chan->p9_max_pages) {
\t\t\terr = io_wait_event_killable(vp_wq,
\t\t\t      (atomic_read(&vp_pinned) < chan->p9_max_pages));
\t\t\tif (err == -ERESTARTSYS)
\t\t\t\treturn err;
\t\t}
\t\tif (iov_iter_is_bvec(data)) {
\t\t\tstruct page **arr;
\t\t\tint nr = 0, total = 0;
\t\t\tsize_t first_off = 0;

\t\t\tarr = kvcalloc(max_p, sizeof(struct page *), GFP_NOFS);
\t\t\tif (!arr)
\t\t\t\treturn -ENOMEM;
\t\t\twhile (total < count && nr < max_p && iov_iter_count(data)) {
\t\t\t\tconst struct bio_vec *bv;
\t\t\t\tsize_t rem, off, seg_off, seg_want;
\t\t\t\tstruct page *pg;
\t\t\t\tint seg_np, k;

\t\t\t\twhile (data->nr_segs && data->bvec->bv_len == data->iov_offset) {
\t\t\t\t\tdata->iov_offset = 0;
\t\t\t\t\tdata->bvec++;
\t\t\t\t\tdata->nr_segs--;
\t\t\t\t}
\t\t\t\tif (!data->nr_segs)
\t\t\t\t\tbreak;
\t\t\t\tbv = data->bvec;
\t\t\t\trem = bv->bv_len - data->iov_offset;
\t\t\t\toff = bv->bv_offset + data->iov_offset;
\t\t\t\tpg = bv->bv_page + (off >> PAGE_SHIFT);
\t\t\t\tseg_off = off & ~PAGE_MASK;
\t\t\t\tif (nr == 0)
\t\t\t\t\tfirst_off = seg_off;
\t\t\t\telse if (seg_off != 0)
\t\t\t\t\tbreak;
\t\t\t\tseg_want = (size_t)(count - total);
\t\t\t\tif (rem > seg_want)
\t\t\t\t\trem = seg_want;
\t\t\t\tseg_np = DIV_ROUND_UP(rem + seg_off, PAGE_SIZE);
\t\t\t\tif (nr + seg_np > max_p) {
\t\t\t\t\tseg_np = max_p - nr;
\t\t\t\t\trem = (size_t)seg_np * PAGE_SIZE - seg_off;
\t\t\t\t\tif (!rem)
\t\t\t\t\t\tbreak;
\t\t\t\t}
\t\t\t\tfor (k = 0; k < seg_np; k++) {
\t\t\t\t\tstruct folio *folio = page_folio(pg + k);

\t\t\t\t\tarr[nr + k] = pg + k;
\t\t\t\t\tif (!folio_test_slab(folio))
\t\t\t\t\t\tfolio_get(folio);
\t\t\t\t}
\t\t\t\tnr += seg_np;
\t\t\t\ttotal += (int)rem;
\t\t\t\tdata->count -= rem;
\t\t\t\tdata->iov_offset += rem;
\t\t\t\tif (data->iov_offset == bv->bv_len) {
\t\t\t\t\tdata->iov_offset = 0;
\t\t\t\t\tdata->bvec++;
\t\t\t\t\tdata->nr_segs--;
\t\t\t\t}
\t\t\t\tif (((seg_off + rem) & ~PAGE_MASK) != 0)
\t\t\t\t\tbreak;
\t\t\t}
\t\t\tif (total == 0) {
\t\t\t\tkvfree(arr);
\t\t\t\treturn 0;
\t\t\t}
\t\t\t*pages = arr;
\t\t\t*offs = first_off;
\t\t\t*need_drop = 1;
\t\t\tatomic_add(nr, &vp_pinned);
\t\t\treturn total;
\t\t}
\t\tif (count > max_p * PAGE_SIZE)
\t\t\tcount = max_p * PAGE_SIZE;
\t\tn = iov_iter_get_pages_alloc2(data, pages, count, offs);
\t\tif (n < 0)
\t\t\treturn n;
\t\t*need_drop = 1;
\t\tnr_pages = DIV_ROUND_UP(n + *offs, PAGE_SIZE);
\t\tatomic_add(nr_pages, &vp_pinned);
\t\treturn n;
\t} else {"""
assert old_p9_map in p9_tv_c, "trans_virtio.c p9_get_mapped_pages anchor mismatch"
put("net/9p/trans_virtio.c", p9_tv_c.replace(old_p9_map, new_p9_map, 1))

# 12. W2: exec-permission hints for the native JIT from the real kernel's mmap(PROT_EXEC) / munmap /
#     mprotect. The record {mm_id, lo, hi, old_access, new_access} is appended synchronously to the
#     vCPU-private log in the CPU adapter (adapter.c chrix_hint_emit) and carried to the host in the
#     g2_packet tail. mm_id is the upper 32 bits of mm->context.chrix_tlb_gen (the published
#     mm_tlb_gen); access bits are Linux VM_READ=1, VM_WRITE=2, VM_EXEC=4. Advisory only: anything
#     uncertain is dropped, and correctness stays with the per-page frame_gen / SMC path.
put(
    "arch/wasm/include/asm/chrix_hint.h",
    r"""/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ASM_WASM_CHRIX_HINT_H
#define _ASM_WASM_CHRIX_HINT_H

#include <linux/types.h>

struct kw_cpu;
struct mm_struct;

/* W2: report a user mapping's access change to the vCPU-private hint log owned by
 * the native CPU adapter (chrix_hint_emit). mm_id is the high 32 bits of the mm's
 * chrix_tlb_gen (the published mm_tlb_gen); access bits are Linux VM_READ=1,
 * VM_WRITE=2, VM_EXEC=4. Only executable-mapping changes are reported. Delivery is
 * best effort (bounded log, dropped when full or uncertain): never load-bearing. */
void chrix_hint_emit(struct kw_cpu *cpu, u64 mm_id, u64 lo, u64 hi,
		     u32 old_access, u32 new_access);
void chrix_hint_mm(struct mm_struct *mm, unsigned long lo, unsigned long hi,
		   unsigned int old_access, unsigned int new_access);

#endif /* _ASM_WASM_CHRIX_HINT_H */
""",
)

put(
    "arch/wasm/mm/chrix_hint.c",
    r"""// SPDX-License-Identifier: GPL-2.0-only
/*
 * W2 kernel-side hints: report executable-mapping permission changes
 * (mmap(PROT_EXEC), munmap, mprotect) to the vCPU-private hint log owned by
 * the native CPU adapter (chrix_hint_emit). The record carries the mm's
 * chrix_tlb_gen upper-32 id (the same value published as mm_tlb_gen) and
 * Linux VM_READ/VM_WRITE/VM_EXEC access bits. The log is advisory: anything
 * uncertain is dropped, and correctness never depends on a hint arriving.
 */
#include <linux/atomic.h>
#include <linux/mm.h>
#include <linux/preempt.h>
#include <linux/sched.h>
#include <asm/chrix_hint.h>
#include <asm/kwcpu.h>
#include <asm/mmu.h>
#include <asm/processor.h>

void chrix_hint_mm(struct mm_struct *mm, unsigned long lo, unsigned long hi,
		   unsigned int old_access, unsigned int new_access)
{
	struct kw_cpu *cpu;
	u64 gen, mm_id;

	if (!mm || mm == &init_mm)
		return;
	old_access &= VM_ACCESS_FLAGS;
	new_access &= VM_ACCESS_FLAGS;
	if (old_access == new_access || !((old_access | new_access) & VM_EXEC))
		return;
	if ((lo | hi) & ~PAGE_MASK)
		return;
	if (hi <= lo || hi > TASK_SIZE)
		return;
	gen = (u64)atomic64_read(&mm->context.chrix_tlb_gen);
	mm_id = gen >> 32;
	if (!mm_id)
		return;
	preempt_disable();
	cpu = wasm_kw_cpu;
	if (cpu)
		chrix_hint_emit(cpu, mm_id, (u64)lo, (u64)hi,
				(u32)old_access, (u32)new_access);
	preempt_enable();
}
""",
)


def patch_orig(rel: str, *pairs: tuple[str, str]) -> None:
    s = orig(rel)
    for a, b in pairs:
        assert s.count(a) == 1, f"{rel}: expected one anchor, found {s.count(a)}: {a[:60]!r}"
        s = s.replace(a, b, 1)
    put(rel, s)


patch_orig(
    "arch/wasm/mm/Makefile",
    ("obj-y += tlb.o\n", "obj-y += tlb.o\nobj-y += chrix_hint.o\n"),
)

# do_mmap(): a successful mapping that ended up with VM_EXEC (PROT_EXEC, including
# the ELF loader's vm_mmap) reports 0 -> new_access for the mapped range.
patch_orig(
    "mm/mmap.c",
    (
        "#include <asm/mmu_context.h>\n",
        "#include <asm/mmu_context.h>\n#include <asm/chrix_hint.h>\n",
    ),
    (
        """\taddr = mmap_region(file, addr, len, vma_flags, pgoff, uf);
\tif (!IS_ERR_VALUE(addr) &&
\t    (vma_flags_test(&vma_flags, VMA_LOCKED_BIT) ||
\t     (flags & (MAP_POPULATE | MAP_NONBLOCK)) == MAP_POPULATE))
\t\t*populate = len;
\treturn addr;
""",
        """\taddr = mmap_region(file, addr, len, vma_flags, pgoff, uf);
\tif (!IS_ERR_VALUE(addr)) {
\t\tvm_flags_t chrix_access = vma_flags_to_legacy(vma_flags);

\t\tif (chrix_access & VM_EXEC)
\t\t\tchrix_hint_mm(mm, addr, addr + len, 0,
\t\t\t\t      chrix_access & VM_ACCESS_FLAGS);
\t}
\tif (!IS_ERR_VALUE(addr) &&
\t    (vma_flags_test(&vma_flags, VMA_LOCKED_BIT) ||
\t     (flags & (MAP_POPULATE | MAP_NONBLOCK)) == MAP_POPULATE))
\t\t*populate = len;
\treturn addr;
""",
    ),
)

# munmap: every VMA that is actually removed (point of no return already passed)
# reports old_access -> 0; chrix_hint_mm keeps only executable mappings.
patch_orig(
    "mm/vma.c",
    (
        '#include "vma.h"\n',
        '#include "vma.h"\n#include <asm/chrix_hint.h>\n',
    ),
    (
        """\t/* Remove and clean up vmas */
\tmas_set(mas_detach, 0);
\tmas_for_each(mas_detach, vma, ULONG_MAX)
\t\tremove_vma(vma);
""",
        """\t/* Remove and clean up vmas */
\tmas_set(mas_detach, 0);
\tmas_for_each(mas_detach, vma, ULONG_MAX)
\t\tchrix_hint_mm(mm, vma->vm_start, vma->vm_end,
\t\t\t      vma->vm_flags & VM_ACCESS_FLAGS, 0);
\tmas_set(mas_detach, 0);
\tmas_for_each(mas_detach, vma, ULONG_MAX)
\t\tremove_vma(vma);
""",
    ),
)

# mprotect: mprotect_fixup() reports old_access -> new_access after the flags and
# PTEs were changed for [start, end).
patch_orig(
    "mm/mprotect.c",
    (
        "#include <asm/mmu_context.h>\n",
        "#include <asm/mmu_context.h>\n#include <asm/chrix_hint.h>\n",
    ),
    (
        """\tvm_stat_account(mm, vma_flags_to_legacy(old_vma_flags), -nrpages);
\tnewflags = vma_flags_to_legacy(new_vma_flags);
\tvm_stat_account(mm, newflags, nrpages);
\tperf_event_mmap(vma);
\treturn 0;
""",
        """\tvm_stat_account(mm, vma_flags_to_legacy(old_vma_flags), -nrpages);
\tnewflags = vma_flags_to_legacy(new_vma_flags);
\tvm_stat_account(mm, newflags, nrpages);
\tchrix_hint_mm(mm, start, end,
\t\t      vma_flags_to_legacy(old_vma_flags) & VM_ACCESS_FLAGS,
\t\t      vma_flags_to_legacy(new_vma_flags) & VM_ACCESS_FLAGS);
\tperf_event_mmap(vma);
\treturn 0;
""",
    ),
)

# KWEMU= builds without the adapter: keep the kernel linkable, no hints recorded.
stub = orig("arch/wasm/kernel/kwemu_stub.c")
if "chrix_hint_emit" not in stub:
    put(
        "arch/wasm/kernel/kwemu_stub.c",
        stub
        + """
#include <asm/chrix_hint.h>

void chrix_hint_emit(struct kw_cpu *cpu, u64 mm_id, u64 lo, u64 hi,
\t\t     u32 old_access, u32 new_access)
{
\t(void)cpu; (void)mm_id; (void)lo; (void)hi;
\t(void)old_access; (void)new_access;
}
""",
    )

# 13. Once per restored guest, while kwparkd still owns the park barrier.
# No return-to-user callbacks and no additional vCPU synchronization are needed.
put(
    "arch/wasm/include/asm/chrix_restore.h",
    r"""/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ASM_WASM_CHRIX_RESTORE_H
#define _ASM_WASM_CHRIX_RESTORE_H
struct task_struct;
int chrix_cpu_restart(int cpu, struct task_struct *idle);
void chrix_restore_rebind(void);
/* drivers/char/random.c: replace /proc/sys/kernel/random/boot_id with a fresh UUID. */
void chrix_rotate_boot_id(void);

#endif /* _ASM_WASM_CHRIX_RESTORE_H */
""",
)

put(
    "arch/wasm/kernel/chrix_restore.c",
    r"""// SPDX-License-Identifier: GPL-2.0-only
/* kwparkd refreshes the boot ID and closes inherited streams before unpark. */
#include <linux/errno.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/random.h>
#include <linux/rtnetlink.h>
#include <linux/sched.h>
#include <linux/string.h>
#if IS_ENABLED(CONFIG_INET)
#include <net/inet_hashtables.h>
#include <net/net_namespace.h>
#include <net/tcp.h>
#endif
#include <asm/chrix_restore.h>
#if IS_ENABLED(CONFIG_INET)
extern struct inet_hashinfo tcp_hashinfo;
#endif

#define CHRIX_ABORT_BUCKET_GUARD (1u << 16)

#if IS_ENABLED(CONFIG_INET)
/* One non-listening TCP socket hashed in @hinfo (any netns), or NULL. Mirrors
 * __inet_lookup_established(): RCU walk, refcount_inc_not_zero, recheck under
 * the reference. Listeners live in lhash2 and are never returned. */
static struct sock *chrix_next_tcp_victim(struct inet_hashinfo *hinfo, unsigned int slot)
{
	struct hlist_nulls_node *node;
	struct sock *sk;

	rcu_read_lock();
restart:
	sk_nulls_for_each_rcu(sk, node, &hinfo->ehash[slot].chain) {
		int state = inet_sk_state_load(sk);

		if (state == TCP_LISTEN || state == TCP_CLOSE)
			continue;
		if (!refcount_inc_not_zero(&sk->sk_refcnt))
			continue;
		if (unlikely(hlist_nulls_unhashed_lockless(&sk->sk_nulls_node))) {
			sock_gen_put(sk);
			goto restart;
		}
		rcu_read_unlock();
		return sk;
	}
	if (get_nulls_value(node) != slot)
		goto restart;
	rcu_read_unlock();
	return NULL;
}

static void chrix_abort_tcp_hashinfo(struct inet_hashinfo *hinfo)
{
	unsigned int slot;

	if (!hinfo || !hinfo->ehash)
		return;
	for (slot = 0; slot <= hinfo->ehash_mask; slot++) {
		struct sock *sk;
		unsigned int guard = 0;

		if (hlist_nulls_empty(&hinfo->ehash[slot].chain))
			continue;
		while ((sk = chrix_next_tcp_victim(hinfo, slot))) {
			tcp_abort(sk, ECONNRESET);
			sock_gen_put(sk);
			if (++guard >= CHRIX_ABORT_BUCKET_GUARD)
				break;
			cond_resched();
		}
	}
}

static void chrix_restore_tcp(void)
{
	struct net *net;

	down_read(&net_rwsem);
	for_each_net(net) {
		struct inet_hashinfo *hinfo = net->ipv4.tcp_death_row.hashinfo;

		if (!hinfo || hinfo == &tcp_hashinfo)
			continue;
		chrix_abort_tcp_hashinfo(hinfo);
	}
	up_read(&net_rwsem);
	/* init_net and every netns that uses the global table. */
	chrix_abort_tcp_hashinfo(&tcp_hashinfo);
}
#else
static void chrix_restore_tcp(void) { }
#endif

void chrix_restore_rebind(void)
{
	chrix_rotate_boot_id();
	chrix_restore_tcp();
}
""",
)

# After the native CPU restart and the in-tree entropy reseed, before any user
# task can run. Only this path is reached by __kw_resume, never by the parent.
patch_current(
    "arch/wasm/kernel/park.c",
    ("#include <linux/kw_park.h>", "#include <linux/kw_park.h>\n#include <asm/chrix_restore.h>"),
    ("err = wasm_cpu_start(cpu, idle_task(cpu));", "err = chrix_cpu_restart(cpu, idle_task(cpu));"),
    ("blocking_notifier_call_chain(&kw_park_restore_chain, 0, NULL);",
     "chrix_restore_rebind();\n\tblocking_notifier_call_chain(&kw_park_restore_chain, 0, NULL);"),
)

# arch/wasm/kernel/Makefile was already rewritten by prepare.py and extended by build-linux.sh
# (chrix_mmio.o), so patch its current content, guarded for idempotence.
km = (k / "arch/wasm/kernel/Makefile").read_text(encoding="utf-8")
if "chrix_restore.o" not in km:
    km_anchor = "obj-y += chrix_mmio.o\n"
    if km_anchor in km:
        km = km.replace(km_anchor, km_anchor + "obj-y += chrix_restore.o\n", 1)
    else:
        km = km + "obj-y += chrix_restore.o\n"
    put("arch/wasm/kernel/Makefile", km)

# drivers/char/random.c: file-scope boot_id lock + a way to rotate boot_id for a restored child.
patch_orig(
    "drivers/char/random.c",
    (
        "#include <asm/archrandom.h>\n",
        "#include <asm/archrandom.h>\n#include <asm/chrix_restore.h>\n",
    ),
    (
        "static u8 sysctl_bootid[UUID_SIZE];\n",
        "static u8 sysctl_bootid[UUID_SIZE];\nstatic DEFINE_SPINLOCK(bootid_spinlock);\n",
    ),
    (
        """\t} else {
\t\tstatic DEFINE_SPINLOCK(bootid_spinlock);

\t\tspin_lock(&bootid_spinlock);
""",
        """\t} else {
\t\tspin_lock(&bootid_spinlock);
""",
    ),
    (
        "device_initcall(random_sysctls_init);\n#endif\n",
        """device_initcall(random_sysctls_init);

/* W5: a restored child machine gets a fresh boot_id before its first user
 * boundary (chrix_restore.c calls this in process context). */
void chrix_rotate_boot_id(void)
{
\tu8 uuid[UUID_SIZE];

\tgenerate_random_uuid(uuid);
\tspin_lock(&bootid_spinlock);
\tmemcpy(sysctl_bootid, uuid, UUID_SIZE);
\tspin_unlock(&bootid_spinlock);
\tmemzero_explicit(uuid, UUID_SIZE);
}
#else
void chrix_rotate_boot_id(void) { }
#endif
""",
    ),
)

print("[smp-kernel] applied native TLS + SMP + XFP4 + P5.4b per-MM tlb_gen + 9P bvec gather + W2 exec hints + W5 restore rebind cleanly")
