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
        if a not in s and b in s:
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
#include <linux/memblock.h>
#include <linux/sched/task.h>
#include <linux/random.h>
#include <linux/fs.h>
#include <linux/smp.h>
#include <crypto/sha2.h>
#include <linux/start_kernel.h>
#include <asm/entry.h>
#include <asm/irq.h>
#include <asm/smp.h>
#include <asm/time.h>
#include <asm/wasm.h>
#include "chrix_host.h"

extern char chrix_image_start[];
static struct chrix_vcpu_tls boot_fallback_tls;
static const struct g1_host_ops *host;
unsigned long chrix_ram_base, chrix_image_base;
unsigned long chrix_reserved;
s64 chrix_fallback_timer_expiry = -1;

struct chrix_vcpu_tls *chrix_vcpu_tls(void)
{
    return host && host->vcpu_tls ? host->vcpu_tls() : &boot_fallback_tls;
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
    return host && host->atomic_wait32 ? host->atomic_wait32(addr, expected, timeout_ns) : 0;
}
EXPORT_SYMBOL(chrix_atomic_wait32);

unsigned int chrix_atomic_notify(volatile unsigned int *addr, unsigned int count)
{
    return host && host->atomic_notify ? host->atomic_notify(addr, count) : 0;
}
EXPORT_SYMBOL(chrix_atomic_notify);

void free_initmem(void) { }

__init G1_WIN void chrix_start(const struct g1_host_ops *ops)
{
    struct chrix_vcpu_tls *t;
    host = ops;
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
u64 wasm_cpu_clock_get_monotonic(void) { return host->clock(1); }
u64 wasm_clock_get_realtime(void) { return host->clock(0); }
void __noreturn wasm_halt(int code) { host->halt(code); __builtin_unreachable(); }
void __noreturn wasm_panic(const char *msg) { host->write(msg, strlen(msg)); host->write("\n", 1); wasm_halt(253); }
ssize_t wasm_console_write(const u8 *buf, size_t count) { host->write(buf, count); return count; }
ssize_t wasm_console_read(u8 *buf, size_t count) { return host->read(buf, count); }
void wasm_idle(long long ns) { host->idle(ns); }
void wasm_yield(void) { host->idle(0); }
u32 wasm_driver_console_size(void) { return (24U << 16) | 80; }
void wasm_dump_stacktrace(char *buf, unsigned long size) { if (size) buf[0] = 0; }
int wasm_snapshot_point(int r, const char *p, const unsigned long *m, unsigned long n) { return -EOPNOTSUPP; }
void __init wasm_setup_cmdline(void) { strscpy(boot_command_line, host->cmdline, COMMAND_LINE_SIZE); }

void __init wasm_load_initrd(void)
{
    if (!host->cpio_size) return;
    void *p = memblock_alloc(host->cpio_size, PAGE_SIZE);
    if (!p) panic("chrix: initramfs too large");
    memcpy(p, host->cpio, host->cpio_size);
    initrd_start = (unsigned long)p;
    initrd_end = initrd_start + host->cpio_size;
    initrd_below_start_ok = 1;
}

void __init setup_boot_rng(void)
{
    u8 seed[32];
    host->entropy(seed, sizeof(seed));
    add_bootloader_randomness(seed, sizeof(seed));
    memzero_explicit(seed, sizeof(seed));
}

int chrix_reseed(void *p, unsigned int n) { host->entropy(p, n); return 0; }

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
    host->switch_to_task(prev, next, fresh, dead, chrix_new_task);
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
    unsigned int n = host && host->cpu_count ? host->cpu_count() : 1U;
    return n < 1U ? 1 : (int)n;
}

int wasm_cpu_start(int cpu, struct task_struct *idle)
{
    if (!host || !host->cpu_start)
        return -EOPNOTSUPP;
    return host->cpu_start((unsigned int)cpu, idle, chrix_secondary_trampoline);
}

void wasm_stack_drop(struct task_struct *task)
{
    if (host && host->stack_drop)
        host->stack_drop(task);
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

print("[smp-kernel] applied native TLS + SMP + XFP4 + P5.4b per-MM tlb_gen + 9P bvec gather cleanly")
