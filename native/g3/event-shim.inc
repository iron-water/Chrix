/* SPDX-License-Identifier: GPL-2.0-only */
/* Included in shim-device.c after the G3 vCPU TLS and image descriptor are known.
 * Only the owning vCPU appends/seals; native fast handoff has the same seal hook.
 * The CLR consumes copied, bounded bytes on its own normal stack. */
#include "event-wire.h"

#define P7_NATIVE_QUEUE 15u /* 15 native + 1 worker hop + 24 broker + 24 delivery */
typedef unsigned long long (G1_WIN *p7_leaf)(unsigned, unsigned long long, unsigned long long);
struct p7_cpu {
    uint64_t through, sent;
    unsigned n;
    uint8_t rows[CHRIX_EVENT_RECORDS][CHRIX_EVENT_RECORD];
};
struct p7_batch { unsigned len; uint8_t bytes[CHRIX_EVENT_BATCH]; };
static struct p7_cpu p7_cpus[CHRIX_EVENT_CPUS];
static struct p7_batch p7_batches[P7_NATIVE_QUEUE];
static unsigned p7_read, p7_count;
static SRWLOCK p7_policy_gate = SRWLOCK_INIT, p7_queue_gate = SRWLOCK_INIT;
static struct chrix_event_policy p7_policy;
static volatile LONG p7_active, p7_warnings, p7_task_retired_ready;
static volatile LONG64 p7_memory_bytes = -1;
static p7_leaf *p7_slot;
static __declspec(thread) int p7_locked;
_Static_assert(sizeof(struct chrix_event_policy) == CHRIX_EVENT_POLICY_BYTES, "P7 policy size");
_Static_assert(sizeof(p7_leaf) == 8, "P7 native host pointer size");

static void p7_u16(uint8_t *out, unsigned value) {
    out[0] = (uint8_t)value; out[1] = (uint8_t)(value >> 8);
}
static void p7_u32(uint8_t *out, uint32_t value) {
    for (unsigned i = 0; i < 4u; ++i) out[i] = (uint8_t)(value >> (i * 8u));
}
static void p7_u64(uint8_t *out, uint64_t value) {
    for (unsigned i = 0; i < 8u; ++i) out[i] = (uint8_t)(value >> (i * 8u));
}
static unsigned long long G1_WIN p7_host_event(unsigned op, unsigned long long event, unsigned long long aux) {
    unsigned cid = vcpu_tls.cpu_id;
    if (op == CHRIX_EVENT_ACTIVE) return (unsigned long long)(unsigned)p7_active;
    if (cid >= smp_cpus || cid >= CHRIX_EVENT_CPUS || tid != GetCurrentThreadId()) return 0;
    if (op == CHRIX_EVENT_ACCOUNT_FEATURES) {
        if (replay_mode) return 0;
        return CHRIX_EVENT_ACCOUNT_MEMORY |
            (InterlockedCompareExchange(&p7_task_retired_ready, 0, 0) ? CHRIX_EVENT_ACCOUNT_RETIRED : 0u);
    }
    if (op == CHRIX_EVENT_MEMORY_BYTES) {
        InterlockedExchange64(&p7_memory_bytes, (LONG64)event);
        return 1;
    }
    if (op == CHRIX_EVENT_ACQUIRE) {
        if (!p7_active || p7_locked) return 0;
        if (!TryAcquireSRWLockShared(&p7_policy_gate)) {
            InterlockedOr(&p7_warnings, 1L << cid); return 0;
        }
        if (!p7_policy.enabled) { ReleaseSRWLockShared(&p7_policy_gate); return 0; }
        p7_locked = 1;
        return (uintptr_t)&p7_policy;
    }
    if (!p7_locked) return 0;
    if (op == CHRIX_EVENT_RELEASE) {
        p7_locked = 0; ReleaseSRWLockShared(&p7_policy_gate); return 0;
    }
    if (op != CHRIX_EVENT_NOTE) return 0;
    struct p7_cpu *s = &p7_cpus[cid];
    if (s->through == UINT64_MAX) { InterlockedOr(&p7_warnings, 1L << cid); return 0; }
    uint64_t seq = ++s->through;
    unsigned kind = (unsigned)event, pid = (unsigned)(event >> 32);
    unsigned family = 0, scope = 0, index = 0, bytes = 0;
    if (!pid || pid == CHRIX_EVENT_UNKNOWN_TGID || s->n == CHRIX_EVENT_RECORDS) return 0;
    if (kind == CHRIX_EVENT_EXEC) { if (aux) return 0; }
    else if (kind == CHRIX_EVENT_WRITE) {
        index = (unsigned)(aux >> 32); bytes = (unsigned)aux;
        if (index >= p7_policy.prefixes || !bytes || bytes > 2147483647u) return 0;
    } else if (kind == CHRIX_EVENT_CONNECT) {
        family = (unsigned)aux & 255u; scope = (unsigned)(aux >> 8);
        if ((family != 4u && family != 6u) || scope < 1u || scope > 4u || aux > 0xffffu) return 0;
    } else return 0;
    uint8_t *row = s->rows[s->n++];
    memset(row, 0, CHRIX_EVENT_RECORD);
    p7_u64(row, seq); row[8] = (uint8_t)kind; row[9] = (uint8_t)family; row[10] = (uint8_t)scope;
    p7_u32(row + 12, pid); p7_u16(row + 16, index); p7_u64(row + 24, bytes);
    return 0;
}

static void p7_event_handoff(void) {
    unsigned cid = vcpu_tls.cpu_id;
    if (!p7_active || p7_locked || cid >= smp_cpus || cid >= CHRIX_EVENT_CPUS ||
        !TryAcquireSRWLockShared(&p7_policy_gate)) return;
    struct p7_cpu *s = &p7_cpus[cid];
    if (p7_policy.enabled && s->sent < s->through && TryAcquireSRWLockExclusive(&p7_queue_gate)) {
        if (p7_count < P7_NATIVE_QUEUE) {
            struct p7_batch *batch = &p7_batches[(p7_read + p7_count) % P7_NATIVE_QUEUE];
            uint8_t *b = batch->bytes;
            memcpy(b, CHRIX_EVENT_MAGIC, 8);
            p7_u16(b + 8, 1); p7_u16(b + 10, CHRIX_EVENT_HEADER); p7_u16(b + 12, CHRIX_EVENT_RECORD);
            p7_u16(b + 14, s->n); p7_u32(b + 16, cid); p7_u32(b + 20, 0);
            p7_u64(b + 24, p7_policy.revision); p7_u64(b + 32, s->sent + 1u); p7_u64(b + 40, s->through);
            memcpy(b + CHRIX_EVENT_HEADER, s->rows, s->n * CHRIX_EVENT_RECORD);
            batch->len = CHRIX_EVENT_HEADER + s->n * CHRIX_EVENT_RECORD;
            s->sent = s->through;
            ++p7_count;
        }
        /* On overflow retain the attempted watermark, not the disallowed records. */
        s->n = 0;
        ReleaseSRWLockExclusive(&p7_queue_gate);
    }
    ReleaseSRWLockShared(&p7_policy_gate);
}

/* Optional descriptor in the existing header padding; old images continue booting.
 * Install after live_image_data(1) on restore, and zero the copied slot on seal. */
static int p7_event_bind(HMODULE image, const struct image_desc *d) {
    uintptr_t base = (uintptr_t)image;
    /* The exact-address live remap may pass a stack-local copy of image_desc.
     * The optional P7 extension is an RVA in the installed PE descriptor. */
    if (base > UINTPTR_MAX - 4096u) return 0;
    uintptr_t hdr = base + 4096u;
    MEMORY_BASIC_INFORMATION m;
    if (hdr > d->end || CHRIX_EVENT_PE_OFFSET + 16u > d->end - hdr ||
        !VirtualQuery((const void *)hdr, &m, sizeof(m)) || m.AllocationBase != image || m.State != MEM_COMMIT ||
        (m.Protect != PAGE_READONLY && m.Protect != PAGE_EXECUTE_READ && m.Protect != PAGE_READWRITE && m.Protect != PAGE_WRITECOPY) ||
        (uintptr_t)m.BaseAddress + m.RegionSize - hdr < CHRIX_EVENT_PE_OFFSET + 16u) return 0;
    const uint8_t *tag = (const uint8_t *)hdr + CHRIX_EVENT_PE_OFFSET;
    if (memcmp(tag, CHRIX_EVENT_PE_MAGIC, 8) != 0) return 1;
    uint64_t rva;
    memcpy(&rva, tag + 8, 8);
    if (rva < 65536u || rva > d->end - base || sizeof(p7_leaf) > d->end - base - rva || (rva & 7u) ||
        !VirtualQuery((const void *)(base + rva), &m, sizeof(m)) || m.AllocationBase != image || m.State != MEM_COMMIT ||
        (m.Protect != PAGE_READWRITE && m.Protect != PAGE_WRITECOPY) ||
        (uintptr_t)m.BaseAddress + m.RegionSize - (base + rva) < sizeof(p7_leaf)) return 0;
    p7_leaf *slot = (p7_leaf *)(base + rva);
    if (*slot != NULL) return 0; /* Neither the PE nor a saved bank may supply a function pointer. */
    InterlockedExchange64(&p7_memory_bytes, -1);
    *slot = p7_host_event;
    p7_slot = slot;
    return 1;
}
static void p7_event_seal_scrub(void *copied_image, uintptr_t image_base) {
    if (p7_slot) memset((uint8_t *)copied_image + ((uintptr_t)p7_slot - image_base), 0, sizeof(p7_leaf));
}

__declspec(dllexport) int g3_events_present(void) { return p7_slot != NULL; }

/* Latest allocator sample from the bound Linux kernel. Older kernels never
 * publish it. This value lives in the shim and is outside the live bank. */
__declspec(dllexport) uint64_t g3_event_memory_bytes(void) {
    return (uint64_t)InterlockedCompareExchange64(&p7_memory_bytes, 0, 0);
}

/* Only a Worker with calibrated architecture-retirement semantics on every
 * enabled execution path may enable this optional task capability. */
__declspec(dllexport) int g3_event_enable_task_retired(void) {
    if (!p7_slot || !caller || vcpu_tls.cpu_id || tid != GetCurrentThreadId() ||
        GetCurrentFiber() != caller || replay_mode || chrix_is_halted()) return 0;
    InterlockedExchange(&p7_task_retired_ready, 1);
    return 1;
}

/* One normal-stack worker consumer. A configure ACK follows old-queue drain.
 * A race/uncertain native tail is returned as a bitmask, never as invented counts. */
__declspec(dllexport) int g3_event_configure(const uint8_t *bytes, unsigned length) {
    struct chrix_event_policy next;
    unsigned unknown = 0;
    if (!p7_slot || !bytes || length != CHRIX_EVENT_POLICY_BYTES) return -1;
    memcpy(&next, bytes, sizeof(next));
    if (!next.revision || next.enabled > 1u || next.prefixes > CHRIX_EVENT_PREFIXES) return -1;
    for (unsigned i = 0; i < sizeof(next.reserved); ++i) if (next.reserved[i]) return -1;
    for (unsigned i = 0; i < CHRIX_EVENT_PREFIXES; ++i) {
        unsigned n = next.write[i].length;
        if (i < next.prefixes ? !n || n > CHRIX_EVENT_PREFIX_BYTES || next.write[i].bytes[0] != '/' : n != 0) return -1;
    }
    AcquireSRWLockExclusive(&p7_policy_gate);
    if (next.revision <= p7_policy.revision) { ReleaseSRWLockExclusive(&p7_policy_gate); return -1; }
    AcquireSRWLockExclusive(&p7_queue_gate);
    unknown = (unsigned)InterlockedExchange(&p7_warnings, 0);
    for (unsigned cpu = 0; cpu < smp_cpus && cpu < CHRIX_EVENT_CPUS; ++cpu)
        if (p7_cpus[cpu].sent < p7_cpus[cpu].through) unknown |= 1u << cpu;
    for (unsigned i = 0; i < p7_count; ++i)
        unknown |= 1u << p7_batches[(p7_read + i) % P7_NATIVE_QUEUE].bytes[16];
    p7_count = p7_read = 0;
    memset(p7_cpus, 0, sizeof(p7_cpus));
    p7_policy = next;
    if (p7_active) {
        /* The short exclusive publication can overlap a native hook; its old tail is unknown. */
        unknown |= (1u << smp_cpus) - 1u;
    }
    InterlockedExchange(&p7_active, next.enabled ? 1L + next.prefixes : 0);
    ReleaseSRWLockExclusive(&p7_queue_gate);
    ReleaseSRWLockExclusive(&p7_policy_gate);
    return (int)unknown;
}

__declspec(dllexport) int g3_event_read(uint8_t *bytes, unsigned capacity) {
    unsigned len = 0;
    if (!p7_slot || !bytes || capacity != CHRIX_EVENT_BATCH) return -1;
    AcquireSRWLockExclusive(&p7_queue_gate);
    if (p7_count) {
        struct p7_batch *batch = &p7_batches[p7_read];
        len = batch->len;
        memcpy(bytes, batch->bytes, len);
        p7_read = (p7_read + 1u) % P7_NATIVE_QUEUE;
        --p7_count;
    }
    ReleaseSRWLockExclusive(&p7_queue_gate);
    return (int)len;
}
__declspec(dllexport) int g3_event_warnings(void) { return (int)InterlockedExchange(&p7_warnings, 0); }

/* Only after the owning vCPU threads have joined and the sealed queue has been
 * drained: scalar terminal watermarks, no out-of-context batch construction. */
__declspec(dllexport) int g3_event_terminal(uint64_t *words, unsigned count) {
    if (!p7_slot || !words || count != 1u + smp_cpus || smp_cpus > CHRIX_EVENT_CPUS) return 0;
    AcquireSRWLockShared(&p7_policy_gate);
    words[0] = p7_policy.revision;
    for (unsigned i = 0; i < smp_cpus; ++i) words[i + 1u] = p7_cpus[i].through;
    ReleaseSRWLockShared(&p7_policy_gate);
    return 1;
}

/* Run-time stop at native vCPU boundaries, independent of KW_PARK and live
 * mappings. No snapshot banks, thread suspension or reverse P/Invoke. The
 * shared snapshot phase excludes genuine checkpoints until explicit resume. */
__declspec(dllexport) int g3_event_pause(int suspend) {
    if (tid || chrix_is_halted() || (suspend != 0 && suspend != 1)) return 0;
    AcquireSRWLockExclusive(&g_snapshot_lock);
    const LONG expected = suspend ? SNAP_NONE : SNAP_BUDGET;
    if (g_snapshot_phase != expected || chrix_is_halted()) {
        ReleaseSRWLockExclusive(&g_snapshot_lock); return 0;
    }
    HANDLE ev = chrix_get_pause_ev();
    if (suspend) {
        if (!ev || !ResetEvent(ev)) { ReleaseSRWLockExclusive(&g_snapshot_lock); return 0; }
        LONG gen = InterlockedIncrement(&g_pause_generation);
        if (!gen) gen = InterlockedIncrement(&g_pause_generation);
        InterlockedExchange(&g_snapshot_phase, SNAP_BUDGET);
        InterlockedExchange(&g_pause_request, gen);
    } else {
        InterlockedExchange(&g_pause_request, 0);
        InterlockedExchange(&g_snapshot_phase, SNAP_NONE);
        if (ev) SetEvent(ev);
    }
    ReleaseSRWLockExclusive(&g_snapshot_lock);
    chrix_wake_all_vcpus();
    return 1;
}

__declspec(dllexport) uint32_t g3_event_parked_mask(void) {
    if (chrix_is_halted()) return UINT32_MAX;
    if (InterlockedCompareExchange(&g_snapshot_phase, 0, 0) != SNAP_BUDGET) return 0;
    LONG gen = InterlockedCompareExchange(&g_pause_request, 0, 0);
    if (!gen) return 0;
    uint32_t mask = 0;
    for (unsigned i = 0; i < smp_cpus; ++i)
        if (InterlockedCompareExchange(&g_vcpu_parked[i], 0, 0) == gen) mask |= 1u << i;
    return chrix_is_halted() ? UINT32_MAX : mask;
}

/* Budget checkpoints may occur before the CPU packet is materialized; preserve
 * the entire live Fiber frame. Hot capture continues to use KW_PARK instead. */
static void p7_event_boundary(void) {
    p7_event_handoff();
    if (g_snapshot_phase == SNAP_BUDGET && chrix_pause_requested()) {
        chrix_pause_gate(vcpu_tls.cpu_id);
        if (chrix_is_halted()) host_halt_smp(chrix_halt_code());
    }
}

/* Established on vCPU 0's original stack after boot reaches a native
 * rendezvous. Bound raw-address sleeps only for negotiated P7 sessions. */
__declspec(dllexport) int g3_event_runtime(void) {
    if (!caller || tid != GetCurrentThreadId() || GetCurrentFiber() != caller ||
        vcpu_tls.cpu_id || chrix_is_halted() || !chrix_get_pause_ev()) return 0;
    InterlockedExchange(&p7_wait_bound, 1);
    return 1;
}
