/* SPDX-License-Identifier: GPL-2.0-or-later
 * Chrix Checked Online Native x86-64 -> x86-64 DynJIT Engine (freestanding C17).
 *
 * Security & architecture invariants:
 *  - Single-process safe model; raw guest bytes never execute directly on the host CPU.
 *    Only W^X-protected translator output may execute as host instructions.
 *  - Strict W^X: committed code slabs are PAGE_READWRITE only during compilation
 *    and flipped to PAGE_EXECUTE_READ before any generated instruction executes.
 *    No PAGE_EXECUTE_READWRITE mapping is ever requested.
 *  - Every guest memory read/write emits the exact checked 1-branch Sv48 soft-TLB
 *    check strictly bounded within [ram_first, ram_end) (+ read-only zero page).
 *  - Every compiled guest 4 KiB page is marked in the shared g_is_code_frame[]
 *    registry. MARKCODE remains an ABI-compatible legacy exit but is not emitted
 *    by the current runtime. write_tlb NEVER caches code frames; any write
 *    to a code frame increments its physical generation and exits
 *    cleanly at the exact next RIP (AOT_EXIT_SMC).
 *  - Zero CRT dependencies, zero callbacks into C#, SMP-safe per-vCPU code caches.
 */
#ifndef CHRIX_AOT_DYNJIT_H
#define CHRIX_AOT_DYNJIT_H

#include <stdint.h>
#include <stddef.h>

#define DYN_RESERVE_BYTES      (512u * 1024u * 1024u)
#define DYN_MAX_USED_BYTES     (448u * 1024u * 1024u)
#define DYN_SLAB_BYTES         (128u * 1024u)
#define DYN_TAB_SETS           131072u
#define DYN_TAB_WAYS           8u
#define DYN_TAB_MASK           (DYN_TAB_SETS - 1u)
#define DYN_TAB_STRIPES        256u
#define DYN_TAB_STRIPE_MASK    (DYN_TAB_STRIPES - 1u)
#define DYN_INFLIGHT_SLOTS     256u
#define DYN_INFLIGHT_MASK      (DYN_INFLIGHT_SLOTS - 1u)
#define DYN_MAX_INSNS          128
#define DYN_MAX_BBS            24
#define DYN_MAX_COLD           512
#define DYN_MAX_LINKS          524288u
#define DYN_MAX_PARTIAL        128u
#define DYN_LINK_BATCH         512u

#ifndef CHRIX_RIP_TABLE
#define CHRIX_RIP_TABLE 1
#endif

/* Win32 VirtualAlloc/VirtualProtect/VirtualFree constants & signatures */
#define DYN_MEM_COMMIT         0x00001000u
#define DYN_MEM_RESERVE        0x00002000u
#define DYN_MEM_RELEASE        0x00008000u
#define DYN_PAGE_NOACCESS      0x01u
#define DYN_PAGE_READWRITE     0x04u
#define DYN_PAGE_EXECUTE_READ  0x20u

typedef void *(__stdcall *DynVAllocFn)(void *addr, size_t size, uint32_t alloc_type, uint32_t protect);
typedef int   (__stdcall *DynVProtectFn)(void *addr, size_t size, uint32_t new_protect, uint32_t *old_protect);
typedef int   (__stdcall *DynVFreeFn)(void *addr, size_t size, uint32_t free_type);
typedef int   (*DynEnterFn)(AotState *st, AotCtx *ctx, void *code_ptr);

/* Helper table indices stored in AotCtx::dyn_helpers[] */
enum {
    DYN_H_READ1_SLOW      = 0,
    DYN_H_READ2_SLOW      = 1,
    DYN_H_READ4_SLOW      = 2,
    DYN_H_READ8_SLOW      = 3,
    DYN_H_WRITE1_SLOW     = 4,
    DYN_H_WRITE2_SLOW     = 5,
    DYN_H_WRITE4_SLOW     = 6,
    DYN_H_WRITE8_SLOW     = 7,
    DYN_H_READ16_SLOW     = 8,
    DYN_H_WRITE16_SLOW    = 9,
    DYN_H_PROBE_WRITE     = 10,
    DYN_H_EXIT            = 11,
    DYN_H_DISPATCH        = 12,
    DYN_H_SHIFT           = 13,
    DYN_H_AUX             = 14,
    DYN_H_AUX2            = 15,
    DYN_H_CROSS_CHECK     = 16,
    DYN_H_STK_READ8_SLOW  = 17,
    DYN_H_STK_WRITE8_SLOW = 18,
    DYN_H_LINK_RESOLVE    = 19,
    DYN_H_DISPATCH_RES    = 20,
    DYN_H_READ32_SLOW     = 21,
    DYN_H_WRITE32_SLOW    = 22,
    DYN_H_LINK_RESOLVE_RO = 23,
    DYN_H_STK_READ4_SLOW  = 24,
    DYN_H_STK_WRITE4_SLOW = 25,
    DYN_H_IND_RESOLVE     = 26,
    DYN_H_LINKS           = 27,
    DYN_H_RULE_COUNTS     = 28,
    DYN_H_PAGE_EPOCH      = 29,
};

/* Aux opcodes for dyn_aux_helper(st, ctx, packed_op, arg) */
enum {
    DYN_AUX_IMUL_F    = 1,
    DYN_AUX_MULDIV    = 2,
    DYN_AUX_UCOMI_F64 = 3,
    DYN_AUX_UCOMI_F32 = 4,
    DYN_AUX_REP_MOVS  = 5,
    DYN_AUX_REP_STOS  = 6,
    DYN_AUX_LOCK_RMW  = 7,
    DYN_AUX_CMPXCHG   = 8,
    DYN_AUX_XADD      = 9,
    DYN_AUX_XCHG_MEM  = 10,
    DYN_AUX_SHLD_SHRD = 11,
    DYN_AUX_BSF_BSR   = 12,
    DYN_AUX_TZ_LZCNT  = 13,
    DYN_AUX_POPCNT    = 14,
    DYN_AUX_SHA       = 15,
    DYN_AUX_AES       = 16,
    DYN_AUX_BT_MEM    = 17,
    DYN_AUX_CPUID     = 18,
};

#include "aot_jitcache.h"

/* x64.incdec-reg.jcc.dead.v1. Only the offline builder can opt a verified
 * translation unit into this rule. No runtime solver or mutable flag. */
#ifndef CHRIX_INCDEC_JCC
#define CHRIX_INCDEC_JCC 0
#endif
#ifndef CHRIX_RULE_STATS
#define CHRIX_RULE_STATS 0
#endif
#ifndef CHRIX_ALU_JCC
#define CHRIX_ALU_JCC 0
#endif
#ifndef CHRIX_SINGLE_PAGE
#define CHRIX_SINGLE_PAGE 0
#endif
/* Rule enablement is decided by differential/oracle coverage. Z3 metadata is auxiliary and may be absent in a release build. Build identity remains part of the cache key when supplied, while an unproven development identity uses solver=0 and an all-zero digest. */
#ifndef CHRIX_RULE_SHA256
#define CHRIX_RULE_SHA256 {0}
#define CHRIX_RULE_SOLVER 0u
#endif
#ifndef CHRIX_RULE_BUILD_ID
#define CHRIX_RULE_BUILD_ID 0ULL
#endif
static const JitRuleIdentity g_rule_id = {
    CHRIX_RULE_ABI, CHRIX_INCDEC_JCC * JIT_RULE_INCDEC_JCC | CHRIX_RULE_STATS * JIT_RULE_STATS |
                    CHRIX_ALU_JCC * JIT_RULE_ALU_JCC | CHRIX_SINGLE_PAGE * JIT_RULE_SINGLE_PAGE,
    CHRIX_RULE_SOLVER, CHRIX_RULE_BUILD_ID, CHRIX_RULE_SHA256
};

/* Keep the solver-backed emitter on its original register mapping. */
#ifndef CHRIX_DYNAMIC_GPR
#define CHRIX_DYNAMIC_GPR 1
#endif
#define DYN_GPR_ENABLED (CHRIX_DYNAMIC_GPR && CHRIX_RULE_SOLVER == 0)

enum DynIncDecDecision {
    ID_NONE, ID_HIT, ID_DISABLED, ID_CARRY, ID_HIGH8, ID_MEMORY, ID_PAGE,
    ID_LIVE, ID_RESTART, ID_BUDGET, ID_COUNT
};

typedef struct DynLinkSlot {
    uint64_t exec_gen;
    void    *target;
    uint64_t tgt_page_va;
    uint32_t tgt_frame;   /* physical page number (frame >> 12): page numbers stay 32-bit */
    uint32_t tgt_fg;
} DynLinkSlot;
_Static_assert(sizeof(DynLinkSlot) == 32, "DynLinkSlot must be 32 bytes");

/* The last 16 MiB of the reservation belongs to vCPU 0's data pages only.
 * Code grows upwards below this boundary. All displacements are positive. */
#define DYN_LINK_BYTES         (DYN_MAX_LINKS * sizeof(DynLinkSlot))
#define DYN_RIP_TABLE_OFF      (DYN_RESERVE_BYTES - DYN_LINK_BYTES)
_Static_assert(DYN_LINK_BYTES + DYN_MAX_USED_BYTES <= DYN_RESERVE_BYTES &&
               DYN_RESERVE_BYTES <= INT32_MAX && (DYN_RIP_TABLE_OFF % 65536u) == 0u,
               "RIP link table must fit within disp32 and start on a commit boundary");

typedef struct DynBlockEnt {
    uint64_t pa;        /* frame | (pc & 4095) — ASLR-immune 64-bit physical byte address */
    uint32_t frame_gen; /* (g_frame_gen[pg] << 2) | ((v3_active & 1u) << 1) | (ro & 1u) */
    uint32_t pad;       /* keeps `code` 8-byte aligned behind the 64-bit pa */
    void    *code;
} DynBlockEnt;
_Static_assert(sizeof(DynBlockEnt) == 24, "DynBlockEnt must be 24 bytes");

typedef struct DynPartialEnt {
    uint64_t pa;
    uint32_t fg;
    uint32_t end_off;
    uint32_t pad;
    void    *code;
} DynPartialEnt;
_Static_assert(sizeof(DynPartialEnt) == 32, "DynPartialEnt must be 32 bytes");

typedef struct __attribute__((aligned(64))) DynTabStripe {
    volatile uint32_t lock;
    volatile uint32_t seq;
    uint8_t           rr_way;
} DynTabStripe;

typedef struct __attribute__((aligned(64))) DynInflightSlot {
    volatile uint32_t lock;
    volatile uint32_t busy;
    volatile uint32_t waiters;
    uint32_t          pad0;
    uint64_t          pa;
    uint32_t          fg;
} DynInflightSlot;

typedef struct __attribute__((aligned(128))) DynShared {
    /* Read-mostly after dyn_init_shared_locked */
    uint8_t          *base;
    DynBlockEnt      *tab;            /* shared PAGE_READWRITE 1M-entry 8-way block table (24 MiB) */
    uint8_t           inited;
    uint8_t           failed;
    uint8_t           pad8[2];
    DynEnterFn        enter_fn;
    void             *exit_stub;
    void             *budget_exit_stub;
    void             *dispatch_stub;
    void             *link_stub;
    void             *link_ro_stub;
    void             *ind_stub;
    void             *cold_rd_tramp[6];   /* 0=r1, 1=r2, 2=r4, 3=r8, 4=stk_r8, 5=stk_r4 */
    void             *cold_wr_tramp[6];   /* 0=w1, 1=w2, 2=w4, 3=w8, 4=stk_w8, 5=stk_w4 */
    void             *cold_rd16_tramp;
    void             *cold_wr16_tramp;
    void             *cold_rd32_tramp;
    void             *cold_wr32_tramp;
    void             *cold_probe_tramp;
    void             *cold_cross_tramp;
    void             *rep_movs_fast[4];  /* 0=b, 1=w, 2=d, 3=q checked page-chunked ERMS stubs */
    void             *rep_stos_fast[4];  /* 0=b, 1=w, 2=d, 3=q checked page-chunked ERMS stubs */
    /* Dedicated cache line: rarely written epoch & topology state (read on every entry) */
    __attribute__((aligned(64))) volatile uint32_t flush_requested;
    volatile uint32_t cache_epoch;
    volatile uint32_t n_vcpus_inited;
    /* Dedicated cache line: monotonic link-slot watermark */
    __attribute__((aligned(64))) volatile uint32_t link_pos;
    /* Dedicated cache line: slab allocator & flush lock */
    __attribute__((aligned(64))) volatile uint32_t compile_lock;
    uint32_t          next_slab_off;  /* monotonic slab cursor in [DYN_SLAB_BYTES, max_used] */
    uint32_t          committed_end;  /* committed bytes in base */
    uint32_t          max_used;       /* adaptive cap <= g_dyn_max_used */
    uint64_t          stat_blocks;
    uint64_t          stat_compiles;
    uint64_t          stat_flushes;
} DynShared;

typedef struct __attribute__((aligned(128))) DynVcpuState {
    volatile uint32_t active_exec;    /* per-vCPU active dyn_enter depth (zero cross-core sharing!) */
    volatile uint32_t active_compile; /* per-vCPU active compile depth (zero cross-core sharing!) */
    DynLinkSlot  *links;          /* per-vCPU lazily committed PAGE_READWRITE direct-chaining slots */
    uint32_t      links_committed;
    uint32_t      link_cur;
    uint32_t      link_end;
    uint32_t      slab_start;
    uint32_t      slab_rx_end;    /* high-water mark of RX-sealed pages in active slab (4 KiB aligned) */
    uint32_t      pos;
    uint32_t      rw_page_start;
    uint32_t      rw_page_len;
    uint32_t      seen_epoch;
    uint8_t       active_rx;
    uint8_t       inited;
    uint8_t       failed;
    uint8_t       pad;
    uint32_t      n_partial;
    uint32_t      par_burst;      /* >0 while parallel multi-vCPU compilation is detected */
    uint64_t      last_other_compiles;
    volatile uint32_t *inflight_waiters;
    DynPartialEnt partial[DYN_MAX_PARTIAL];
    uint64_t      stat_blocks;
    uint64_t      stat_compiles;
    uint64_t      stat_steps;
#if CHRIX_RULE_STATS
    uint64_t      rule_counts[ID_COUNT];
    uint32_t      rule_size;
    uint8_t       rule_bytes[32];
    uint64_t      rule_cache_hits;
#endif
    uint64_t     *frame_va;       /* per-vCPU dual-VA alias detector for sound 1-branch PIC DynLinkSlots (3 MiB) */
    void         *scratch;        /* per-vCPU 64 KiB compile scratch (keeps stack frame < 1 KiB with -mno-stack-arg-probe!) */
} DynVcpuState;

#ifdef CHRIX_AOT_DEFINE_RUNTIME

static DynVAllocFn   g_dyn_valloc   = NULL;
static DynVProtectFn g_dyn_vprotect = NULL;
static DynVFreeFn    g_dyn_vfree    = NULL;
typedef int (__stdcall *DynFlushFn)(void *, const void *, size_t);
static DynFlushFn g_dyn_flush_icache = NULL;
static uint32_t      g_dyn_enabled  = 0u;
static uint32_t      g_dyn_max_used = DYN_MAX_USED_BYTES;
static uint8_t       g_host_has_shani = 0u;
static uint8_t       g_host_has_f16c  = 0u;
static uint8_t       g_host_has_aes   = 0u;
static DynShared       g_dyn_shared;
static DynVcpuState    g_dyn_vcpus[AOT_MAX_VCPUS];
static DynTabStripe    g_dyn_tab_stripes[DYN_TAB_STRIPES];
static DynInflightSlot g_dyn_inflight[DYN_INFLIGHT_SLOTS];
/* Per-physical-page 2-bit-per-offset Bloom filter of compiled trace start offsets (eliminates ~95% of 16 MiB ds->tab DRAM misses). */
static uint64_t         *g_page_off_bloom;
static volatile uint32_t g_jitc_page_busy[256];
static __forceinline uint64_t dyn_bloom_mask(uint32_t off) {
    return (1ULL << (off & 63u)) | (1ULL << (((off * 0x9E3779B1u) >> 26) & 63u));
}
/* Set index of the 64-bit physical address `pa` in the shared block table. Both the
 * writer and the reader must use this one function: the high 32 address bits are
 * folded in, so RAM above 4 GiB never aliases the low 4 GiB. */
static __forceinline uint32_t dyn_tab_set(uint64_t pa) {
    uint64_t h = pa * 0x9E3779B97F4A7C15ULL;
    return (uint32_t)((h >> 32) ^ (h >> 15)) & DYN_TAB_MASK;
}
/* Same 64-bit fold for the SMP in-flight compile slot of a physical address. */
static __forceinline uint32_t dyn_inflight_set(uint64_t pa) {
    uint64_t h = pa * 0x9E3779B97F4A7C15ULL;
    return (uint32_t)((h >> 32) ^ (h >> 15)) & DYN_INFLIGHT_MASK;
}
static __forceinline void dyn_bloom_mark(uint64_t pa) {
    uint64_t pg64 = pa >> 12;
    if (__builtin_expect(pg64 < (uint64_t)g_registry_pages, 1)) {
        uint32_t pg = (uint32_t)pg64;
        uint64_t m = dyn_bloom_mask((uint32_t)pa & 4095u);
        if ((__atomic_load_n(&g_page_off_bloom[pg], __ATOMIC_RELAXED) & m) != m)
            __atomic_fetch_or(&g_page_off_bloom[pg], m, __ATOMIC_RELEASE);
    }
}

static const uint8_t *g_jitcache_ro = NULL;
static const uint8_t *g_jitcache_rx;
static uint64_t g_jitcache_rx_hits;
static uint32_t       g_jitcache_ro_bytes = 0u;
static uint64_t       g_jitcache_tag = 0u;
static uint64_t       g_jitcache_events[JITC_STATUS_COUNT];
static void jitc_event(unsigned status) {
    __atomic_fetch_add(&g_jitcache_events[status], 1ULL, __ATOMIC_RELAXED);
}
static JitMissHdr    *g_jitmiss_hdr = NULL;
static uint32_t       g_jitmiss_bytes = 0u;
static volatile uint32_t g_jitc_lock = 0u;
static uint8_t        g_jitc_tab_failed = 0u;
static uint32_t       g_jitc_arena_pages = 0u;
static uint32_t      *g_frame_sha_fg = NULL;
static uint8_t       *g_frame_sha_bytes = NULL;
static uint32_t      *g_frame_miss_fg = NULL;
static uint32_t      *g_frame_miss_pidx = NULL;
typedef struct JitMissShaEnt { uint64_t h0, h1; uint32_t page_idx; uint32_t valid; } JitMissShaEnt;
static JitMissShaEnt *g_miss_sha_tab = NULL; /* 4096-slot table matching (h0, h1) -> miss->pages idx */
static uint64_t      *g_miss_ent_tab = NULL; /* 65536-slot open-addressed dedup table for (pidx, off, kflags) */
#define JITMISS_SHA_SLOTS 4096u
#define JITMISS_ENT_SLOTS 65536u

static void dyn_lock(volatile uint32_t *lk);
static void dyn_unlock(volatile uint32_t *lk);
static int dynjit_compile_trace_impl(AotState *st, AotCtx *ctx, DynVcpuState *dv, const uint8_t *page_in,
                                     uint64_t start_pc, uint64_t frame, uint32_t fg, int allow_flush,
                                     uint8_t *tpl_out, uint32_t tpl_cap, uint32_t *tpl_bytes_out, void **code_out);

static __forceinline void dyn_lock(volatile uint32_t *lk) {
    uint32_t exp = 0u;
    while (!__atomic_compare_exchange_n(lk, &exp, 1u, 1, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        exp = 0u;
        while (__atomic_load_n(lk, __ATOMIC_RELAXED) != 0u) __builtin_ia32_pause();
    }
}

static __forceinline void dyn_unlock(volatile uint32_t *lk) {
    __atomic_store_n(lk, 0u, __ATOMIC_RELEASE);
}

static void dyn_sync_vcpu_on_entry(AotCtx *ctx);
#ifdef CHRIX_AOT_PROFILE
static void dyn_prof_start(DynShared *ds);
static void dyn_prof_register_vcpu(uint32_t vid);
#endif

/* ---------- Tiny x86-64 Host Machine-Code Emitter ---------- */

typedef struct EmitBuf {
    uint8_t *buf;
    uint32_t pos;
    uint32_t cap;
    int      oom;
    JitTplReloc *tpl_relocs;
    uint32_t     tpl_nrelocs;
    uint32_t     tpl_caprelocs;
    uint32_t     tpl_nlinks;
#if DYN_GPR_ENABLED
    uint8_t      gpr_guest; /* 0 outside an integer island, otherwise guest 8..15 in host R8 */
#endif
} EmitBuf;

static __forceinline void eb_u8(EmitBuf *e, uint8_t v) {
    if (__builtin_expect(e->pos < e->cap, 1)) e->buf[e->pos++] = v;
    else e->oom = 1;
}
static __forceinline void eb_u16(EmitBuf *e, uint16_t v) {
    eb_u8(e, (uint8_t)v); eb_u8(e, (uint8_t)(v >> 8));
}
static __forceinline void eb_u32(EmitBuf *e, uint32_t v) {
    if (__builtin_expect(e->pos + 4u <= e->cap, 1)) {
        __builtin_memcpy(e->buf + e->pos, &v, 4);
        e->pos += 4u;
    } else e->oom = 1;
}
static __forceinline void eb_u64(EmitBuf *e, uint64_t v) {
    if (__builtin_expect(e->pos + 8u <= e->cap, 1)) {
        __builtin_memcpy(e->buf + e->pos, &v, 8);
        e->pos += 8u;
    } else e->oom = 1;
}
static __forceinline void eb_patch32(EmitBuf *e, uint32_t at, int32_t rel) {
    if (at + 4u <= e->cap) __builtin_memcpy(e->buf + at, &rel, 4);
}
static __forceinline void eb_patch_rel_here(EmitBuf *e, uint32_t disp_off) {
    int32_t rel = (int32_t)(e->pos - (disp_off + 4u));
    eb_patch32(e, disp_off, rel);
}
static __forceinline void eb_patch_rel8_here(EmitBuf *e, uint32_t disp_off) {
    if (e->oom || disp_off >= e->cap) return;
    int32_t rel = (int32_t)(e->pos - (disp_off + 1u));
    if (rel < -128 || rel > 127) { e->oom = 1; return; }
    e->buf[disp_off] = (uint8_t)(int8_t)rel;
}

/* Host register IDs */
enum {
    HR_RAX = 0, HR_RCX = 1, HR_RDX = 2, HR_RBX = 3,
    HR_RSP = 4, HR_RBP = 5, HR_RSI = 6, HR_RDI = 7,
    HR_R8  = 8, HR_R9  = 9, HR_R10 = 10, HR_R11 = 11,
    HR_R12 = 12, HR_R13 = 13, HR_R14 = 14, HR_R15 = 15,
};

static __forceinline void em_rex(EmitBuf *e, int w, int r, int x, int b) {
    uint8_t v = 0x40u | (w ? 8u : 0u) | ((r & 8) ? 4u : 0u) | ((x & 8) ? 2u : 0u) | ((b & 8) ? 1u : 0u);
    if (v != 0x40u) eb_u8(e, v);
}
static __forceinline void em_rex_force(EmitBuf *e, int w, int r, int x, int b) {
    uint8_t v = 0x40u | (w ? 8u : 0u) | ((r & 8) ? 4u : 0u) | ((x & 8) ? 2u : 0u) | ((b & 8) ? 1u : 0u);
    eb_u8(e, v);
}
static __forceinline void em_endbr64(EmitBuf *e) {
    eb_u8(e, 0xF3); eb_u8(e, 0x0F); eb_u8(e, 0x1E); eb_u8(e, 0xFA);
}
static __forceinline void em_push(EmitBuf *e, int r) {
    if (r >= 8) eb_u8(e, 0x41);
    eb_u8(e, (uint8_t)(0x50 + (r & 7)));
}
static __forceinline void em_pop(EmitBuf *e, int r) {
    if (r >= 8) eb_u8(e, 0x41);
    eb_u8(e, (uint8_t)(0x58 + (r & 7)));
}
/* [base + disp32/disp8/0] ModRM(+SIB) helper; never uses RIP-rel */
static void em_mem_disp(EmitBuf *e, int reg_field, int base, int32_t disp) {
    int r = reg_field & 7, b = base & 7;
    if (disp == 0 && b != 5) {
        eb_u8(e, (uint8_t)((r << 3) | b));
        if (b == 4) eb_u8(e, 0x24);
    } else if (disp >= -128 && disp <= 127) {
        eb_u8(e, (uint8_t)(0x40 | (r << 3) | b));
        if (b == 4) eb_u8(e, 0x24);
        eb_u8(e, (uint8_t)(int8_t)disp);
    } else {
        eb_u8(e, (uint8_t)(0x80 | (r << 3) | b));
        if (b == 4) eb_u8(e, 0x24);
        eb_u32(e, (uint32_t)disp);
    }
}
/* [base + idx*scale + disp] (scale_pow: 0,1,2,3; idx != RSP) */
static void em_mem_sib(EmitBuf *e, int reg_field, int base, int idx, int scale_pow, int32_t disp) {
    int r = reg_field & 7, b = base & 7, ix = idx & 7;
    uint8_t sib = (uint8_t)((scale_pow << 6) | (ix << 3) | b);
    if (disp == 0 && b != 5) {
        eb_u8(e, (uint8_t)((r << 3) | 4));
        eb_u8(e, sib);
    } else if (disp >= -128 && disp <= 127) {
        eb_u8(e, (uint8_t)(0x40 | (r << 3) | 4));
        eb_u8(e, sib);
        eb_u8(e, (uint8_t)(int8_t)disp);
    } else {
        eb_u8(e, (uint8_t)(0x80 | (r << 3) | 4));
        eb_u8(e, sib);
        eb_u32(e, (uint32_t)disp);
    }
}

/* mov r64, r64 */
static void em_mov64_rr(EmitBuf *e, int dst, int src) {
    if (dst == src) return;
    em_rex(e, 1, src, 0, dst);
    eb_u8(e, 0x89);
    eb_u8(e, (uint8_t)(0xC0 | ((src & 7) << 3) | (dst & 7)));
}
/* mov r32, r32 (zero-extends to 64) */
static void em_mov32_rr(EmitBuf *e, int dst, int src) {
    em_rex(e, 0, src, 0, dst);
    eb_u8(e, 0x89);
    eb_u8(e, (uint8_t)(0xC0 | ((src & 7) << 3) | (dst & 7)));
}
/* mov r64, imm64 (compact: xor for 0, mov r32 for u32, movabs for full 64) */
static void em_mov_ri64(EmitBuf *e, int dst, uint64_t imm) {
    if (imm == 0) {
        em_rex(e, 0, dst, 0, dst);
        eb_u8(e, 0x31);
        eb_u8(e, (uint8_t)(0xC0 | ((dst & 7) << 3) | (dst & 7)));
    } else if (imm <= 0xFFFFFFFFULL) {
        em_rex(e, 0, 0, 0, dst);
        eb_u8(e, (uint8_t)(0xB8 + (dst & 7)));
        eb_u32(e, (uint32_t)imm);
    } else if ((int64_t)imm >= -0x80000000LL && (int64_t)imm <= 0x7FFFFFFFLL) {
        em_rex(e, 1, 0, 0, dst);
        eb_u8(e, 0xC7);
        eb_u8(e, (uint8_t)(0xC0 | (dst & 7)));
        eb_u32(e, (uint32_t)(int32_t)imm);
    } else {
        em_rex(e, 1, 0, 0, dst);
        eb_u8(e, (uint8_t)(0xB8 + (dst & 7)));
        eb_u64(e, imm);
    }
}
/* mov r32, imm32 */
static void em_mov_ri32(EmitBuf *e, int dst, uint32_t imm) {
    if (imm == 0) {
        em_rex(e, 0, dst, 0, dst);
        eb_u8(e, 0x31);
        eb_u8(e, (uint8_t)(0xC0 | ((dst & 7) << 3) | (dst & 7)));
    } else {
        em_rex(e, 0, 0, 0, dst);
        eb_u8(e, (uint8_t)(0xB8 + (dst & 7)));
        eb_u32(e, imm);
    }
}
/* Flag-neutral immediate loads (never emit xor dst, dst; preserve host RFLAGS) */
static void em_mov_ri32_nofl(EmitBuf *e, int dst, uint32_t imm) {
    em_rex(e, 0, 0, 0, dst);
    eb_u8(e, (uint8_t)(0xB8 + (dst & 7)));
    eb_u32(e, imm);
}
static void em_mov_ri64_nofl(EmitBuf *e, int dst, uint64_t imm) {
    if (imm <= 0xFFFFFFFFULL) { em_mov_ri32_nofl(e, dst, (uint32_t)imm); return; }
    em_rex(e, 1, 0, 0, dst);
    eb_u8(e, (uint8_t)(0xB8 + (dst & 7)));
    eb_u64(e, imm);
}
/* mov r64, [base + disp] */
static void em_ld64(EmitBuf *e, int dst, int base, int32_t disp) {
    em_rex(e, 1, dst, 0, base); eb_u8(e, 0x8B); em_mem_disp(e, dst, base, disp);
}
/* mov r32, [base + disp] (zero-extended) */
static void em_ld32(EmitBuf *e, int dst, int base, int32_t disp) {
    em_rex(e, 0, dst, 0, base); eb_u8(e, 0x8B); em_mem_disp(e, dst, base, disp);
}
/* movzx r32, word ptr [base + disp] */
static void em_ld16z(EmitBuf *e, int dst, int base, int32_t disp) {
    em_rex(e, 0, dst, 0, base); eb_u8(e, 0x0F); eb_u8(e, 0xB7); em_mem_disp(e, dst, base, disp);
}
/* movzx r32, byte ptr [base + disp] */
static void em_ld8z(EmitBuf *e, int dst, int base, int32_t disp) {
    em_rex(e, 0, dst, 0, base); eb_u8(e, 0x0F); eb_u8(e, 0xB6); em_mem_disp(e, dst, base, disp);
}
/* mov [base + disp], r64 */
static void em_st64(EmitBuf *e, int base, int32_t disp, int src) {
    em_rex(e, 1, src, 0, base); eb_u8(e, 0x89); em_mem_disp(e, src, base, disp);
}
/* mov [base + disp], r32 */
static void em_st32(EmitBuf *e, int base, int32_t disp, int src) {
    em_rex(e, 0, src, 0, base); eb_u8(e, 0x89); em_mem_disp(e, src, base, disp);
}
/* mov [base + disp], r16 */
static void em_st16(EmitBuf *e, int base, int32_t disp, int src) {
    eb_u8(e, 0x66); em_rex(e, 0, src, 0, base); eb_u8(e, 0x89); em_mem_disp(e, src, base, disp);
}
/* mov [base + disp], r8 */
static void em_st8(EmitBuf *e, int base, int32_t disp, int src) {
    if (src >= 4 || base >= 8) em_rex_force(e, 0, src, 0, base);
    eb_u8(e, 0x88); em_mem_disp(e, src, base, disp);
}
/* lea r64, [base + disp] */
static void em_lea64(EmitBuf *e, int dst, int base, int32_t disp) {
    em_rex(e, 1, dst, 0, base); eb_u8(e, 0x8D); em_mem_disp(e, dst, base, disp);
}
/* lea r64, [base + idx*scale + disp] */
static void em_lea64_sib(EmitBuf *e, int dst, int base, int idx, int scale_pow, int32_t disp) {
    em_rex(e, 1, dst, idx, base); eb_u8(e, 0x8D); em_mem_sib(e, dst, base, idx, scale_pow, disp);
}
/* ALU reg, imm32 (sub: 0=ADD,1=OR,2=ADC,3=SBB,4=AND,5=SUB,6=XOR,7=CMP) */
static void em_alu_ri(EmitBuf *e, int w64, int sub, int dst, int32_t imm) {
    em_rex(e, w64, 0, 0, dst);
    if (imm >= -128 && imm <= 127) {
        eb_u8(e, 0x83);
        eb_u8(e, (uint8_t)(0xC0 | (sub << 3) | (dst & 7)));
        eb_u8(e, (uint8_t)(int8_t)imm);
    } else {
        eb_u8(e, 0x81);
        eb_u8(e, (uint8_t)(0xC0 | (sub << 3) | (dst & 7)));
        eb_u32(e, (uint32_t)imm);
    }
}
/* ALU r, r (w=1,2,4,8; sub=0..7) */
static void em_alu_rr(EmitBuf *e, int w, int sub, int dst, int src) {
    uint8_t op = (uint8_t)((sub << 3) | (w == 1 ? 0 : 1));
    if (w == 2) eb_u8(e, 0x66);
    if (w == 1 && (dst >= 4 || src >= 4)) em_rex_force(e, 0, src, 0, dst);
    else em_rex(e, w == 8, src, 0, dst);
    eb_u8(e, op);
    eb_u8(e, (uint8_t)(0xC0 | ((src & 7) << 3) | (dst & 7)));
}
static __forceinline void em_cmovcc_rr(EmitBuf *e, int w, int cc, int dst, int src) {
    if (w == 2) eb_u8(e, 0x66);
    em_rex(e, w == 8, dst, 0, src);
    eb_u8(e, 0x0F); eb_u8(e, (uint8_t)(0x40 + (cc & 15)));
    eb_u8(e, (uint8_t)(0xC0 | ((dst & 7) << 3) | (src & 7)));
}
/* TEST r, r (w=1,2,4,8) */
static void em_test_rr(EmitBuf *e, int w, int a, int b) {
    if (w == 2) eb_u8(e, 0x66);
    if (w == 1 && (a >= 4 || b >= 4)) em_rex_force(e, 0, b, 0, a);
    else em_rex(e, w == 8, b, 0, a);
    eb_u8(e, w == 1 ? 0x84 : 0x85);
    eb_u8(e, (uint8_t)(0xC0 | ((b & 7) << 3) | (a & 7)));
}
/* TEST r32, imm32 */
static void em_test32_ri(EmitBuf *e, int r, uint32_t imm) {
    em_rex(e, 0, 0, 0, r);
    eb_u8(e, 0xF7);
    eb_u8(e, (uint8_t)(0xC0 | (r & 7)));
    eb_u32(e, imm);
}
/* SHIFT r64/r32 by imm8 (sub: 4=SHL, 5=SHR, 7=SAR) */
static void em_shift_ri(EmitBuf *e, int w64, int sub, int dst, uint8_t imm) {
    if (imm == 0) return;
    em_rex(e, w64, 0, 0, dst);
    if (imm == 1) {
        eb_u8(e, 0xD1);
        eb_u8(e, (uint8_t)(0xC0 | (sub << 3) | (dst & 7)));
    } else {
        eb_u8(e, 0xC1);
        eb_u8(e, (uint8_t)(0xC0 | (sub << 3) | (dst & 7)));
        eb_u8(e, imm);
    }
}
/* call qword ptr [base + disp] */
static void em_call_mem(EmitBuf *e, int base, int32_t disp) {
    em_rex(e, 0, 0, 0, base); eb_u8(e, 0xFF); em_mem_disp(e, 2, base, disp);
}
/* jmp qword ptr [base + disp] */
static void em_jmp_mem(EmitBuf *e, int base, int32_t disp) {
    em_rex(e, 0, 0, 0, base); eb_u8(e, 0xFF); em_mem_disp(e, 4, base, disp);
}
/* jmp rel32 (returns offset of disp32 for patching) */
static uint32_t em_jmp_rel32(EmitBuf *e) {
    eb_u8(e, 0xE9); uint32_t at = e->pos; eb_u32(e, 0); return at;
}
/* jcc rel32 (cc: 0..15, returns offset of disp32 for patching) */
static uint32_t em_jcc_rel32(EmitBuf *e, int cc) {
    eb_u8(e, 0x0F); eb_u8(e, (uint8_t)(0x80 + (cc & 15))); uint32_t at = e->pos; eb_u32(e, 0); return at;
}
/* jmp rel8 (returns offset of disp8) */
static uint32_t em_jmp_rel8(EmitBuf *e) {
    eb_u8(e, 0xEB); uint32_t at = e->pos; eb_u8(e, 0); return at;
}
/* jcc rel8 (returns offset of disp8) */
static uint32_t em_jcc_rel8(EmitBuf *e, int cc) {
    eb_u8(e, (uint8_t)(0x70 + (cc & 15))); uint32_t at = e->pos; eb_u8(e, 0); return at;
}
static uint16_t jitc_stub_id(const DynShared *ds, const void *target) {
    if (target == ds->exit_stub) return JSTUB_EXIT;
    if (target == ds->budget_exit_stub) return JSTUB_BUDGET_EXIT;
    if (target == ds->dispatch_stub) return JSTUB_DISPATCH;
    if (target == ds->link_stub) return JSTUB_LINK;
    if (target == ds->link_ro_stub) return JSTUB_LINK_RO;
    if (target == ds->ind_stub) return JSTUB_IND;
    if (target == ds->cold_rd16_tramp) return JSTUB_RD16;
    if (target == ds->cold_wr16_tramp) return JSTUB_WR16;
    if (target == ds->cold_rd32_tramp) return JSTUB_RD32;
    if (target == ds->cold_wr32_tramp) return JSTUB_WR32;
    if (target == ds->cold_probe_tramp) return JSTUB_PROBE;
    if (target == ds->cold_cross_tramp) return JSTUB_CROSS;
    for (uint16_t i = 0u; i < 6u; i++) {
        if (target == ds->cold_rd_tramp[i]) return (uint16_t)(JSTUB_RD_BASE + i);
        if (target == ds->cold_wr_tramp[i]) return (uint16_t)(JSTUB_WR_BASE + i);
    }
    for (uint16_t i = 0u; i < 4u; i++) {
        if (target == ds->rep_movs_fast[i]) return (uint16_t)(JSTUB_REP_MOVS_BASE + i);
        if (target == ds->rep_stos_fast[i]) return (uint16_t)(JSTUB_REP_STOS_BASE + i);
    }
    return 0u;
}
static const void *jitc_stub_ptr(const DynShared *ds, uint16_t id) {
    switch (id) {
        case JSTUB_EXIT: return ds->exit_stub;
        case JSTUB_BUDGET_EXIT: return ds->budget_exit_stub;
        case JSTUB_DISPATCH: return ds->dispatch_stub;
        case JSTUB_LINK: return ds->link_stub;
        case JSTUB_LINK_RO: return ds->link_ro_stub;
        case JSTUB_IND: return ds->ind_stub;
        case JSTUB_RD16: return ds->cold_rd16_tramp;
        case JSTUB_WR16: return ds->cold_wr16_tramp;
        case JSTUB_RD32: return ds->cold_rd32_tramp;
        case JSTUB_WR32: return ds->cold_wr32_tramp;
        case JSTUB_PROBE: return ds->cold_probe_tramp;
        case JSTUB_CROSS: return ds->cold_cross_tramp;
        default:
            if (id >= JSTUB_RD_BASE && id < JSTUB_RD_BASE + 6u) return ds->cold_rd_tramp[id - JSTUB_RD_BASE];
            if (id >= JSTUB_WR_BASE && id < JSTUB_WR_BASE + 6u) return ds->cold_wr_tramp[id - JSTUB_WR_BASE];
            if (id >= JSTUB_REP_MOVS_BASE && id < JSTUB_REP_MOVS_BASE + 4u) return ds->rep_movs_fast[id - JSTUB_REP_MOVS_BASE];
            if (id >= JSTUB_REP_STOS_BASE && id < JSTUB_REP_STOS_BASE + 4u) return ds->rep_stos_fast[id - JSTUB_REP_STOS_BASE];
            return NULL;
    }
}
/* An inherited immutable image need not be within rel32 of this process's
 * private helper slab. Address its jump vector through the biased context.
 * Local JIT code still uses the shorter direct branch. */
static void em_branch_slab0(EmitBuf *e, const void *target, int call) {
    if (e->tpl_relocs) {
        uint16_t sid = jitc_stub_id(&g_dyn_shared, target);
        if (!sid || sid >= sizeof(((AotCtx *)0)->pic_stubs) / sizeof(void *)) { e->oom = 1; return; }
        int32_t disp = (int32_t)offsetof(AotCtx, pic_stubs) - AOT_CTX_RBX_BIAS + sid * 8;
        if (call) em_call_mem(e, HR_RBX, disp);
        else em_jmp_mem(e, HR_RBX, disp);
        return;
    }
    eb_u8(e, call ? 0xE8 : 0xE9);
    int64_t diff = (intptr_t)target - (intptr_t)(e->buf + e->pos + 4u);
    eb_u32(e, (uint32_t)(int32_t)diff);
}
static void em_call_slab0(EmitBuf *e, const void *target) { em_branch_slab0(e, target, 1); }
static void em_jmp_slab0(EmitBuf *e, const void *target) { em_branch_slab0(e, target, 0); }
/* movdqu xmm, [base + disp] / [base + disp], xmm (supports xmm 0..15) */
static void em_movdqu_ld(EmitBuf *e, int xmm, int base, int32_t disp) {
    eb_u8(e, 0xF3); em_rex(e, 0, xmm, 0, base); eb_u8(e, 0x0F); eb_u8(e, 0x6F); em_mem_disp(e, xmm, base, disp);
}
static void em_movdqu_st(EmitBuf *e, int base, int32_t disp, int xmm) {
    eb_u8(e, 0xF3); em_rex(e, 0, xmm, 0, base); eb_u8(e, 0x0F); eb_u8(e, 0x7F); em_mem_disp(e, xmm, base, disp);
}
/* movaps xmm, [base + disp] / [base + disp], xmm (16B-aligned baseline SSE for Win64 XMM6-XMM15 prologue/epilogue) */
static void em_movaps_ld(EmitBuf *e, int xmm, int base, int32_t disp) {
    em_rex(e, 0, xmm, 0, base); eb_u8(e, 0x0F); eb_u8(e, 0x28); em_mem_disp(e, xmm, base, disp);
}
static void em_movaps_st(EmitBuf *e, int base, int32_t disp, int xmm) {
    em_rex(e, 0, xmm, 0, base); eb_u8(e, 0x0F); eb_u8(e, 0x29); em_mem_disp(e, xmm, base, disp);
}
/* Generic legacy SSE reg-reg encoder supporting host XMM0..XMM15 */
static void em_sse_rr(EmitBuf *e, uint8_t pfx, uint8_t map3, uint8_t op, int reg, int rm, int has_imm, uint8_t imm) {
    if (pfx) eb_u8(e, pfx);
    em_rex(e, 0, reg, 0, rm);
    eb_u8(e, 0x0F);
    if (map3) eb_u8(e, map3);
    eb_u8(e, op);
    eb_u8(e, (uint8_t)(0xC0u | ((reg & 7) << 3) | (rm & 7)));
    if (has_imm) eb_u8(e, imm);
}
/* Generic VEX 2-byte/3-byte reg-reg & reg-mem encoders supporting host XMM/YMM0..15 */
static void em_vex_rr(EmitBuf *e, uint32_t map, uint32_t pp, uint32_t L, uint32_t W,
                      uint8_t op, int reg, int vvvv, int rm) {
    if (map == 1u && W == 0u && rm < 8) {
        eb_u8(e, 0xC5);
        eb_u8(e, (uint8_t)((reg < 8 ? 0x80u : 0u) | (((~(uint32_t)vvvv) & 15u) << 3) | ((L & 1u) << 2) | (pp & 3u)));
    } else {
        uint8_t b1 = (uint8_t)((reg < 8 ? 0x80u : 0u) | 0x40u | (rm < 8 ? 0x20u : 0u) | (map & 31u));
        uint8_t b2 = (uint8_t)(((W & 1u) << 7) | (((~(uint32_t)vvvv) & 15u) << 3) | ((L & 1u) << 2) | (pp & 3u));
        eb_u8(e, 0xC4); eb_u8(e, b1); eb_u8(e, b2);
    }
    eb_u8(e, op);
    eb_u8(e, (uint8_t)(0xC0u | ((reg & 7) << 3) | (rm & 7)));
}
static void em_vex_mem(EmitBuf *e, uint32_t map, uint32_t pp, uint32_t L, uint32_t W,
                       uint8_t op, int reg, int vvvv, int base, int32_t disp) {
    if (map == 1u && W == 0u && base < 8) {
        eb_u8(e, 0xC5);
        eb_u8(e, (uint8_t)((reg < 8 ? 0x80u : 0u) | (((~(uint32_t)vvvv) & 15u) << 3) | ((L & 1u) << 2) | (pp & 3u)));
    } else {
        uint8_t b1 = (uint8_t)((reg < 8 ? 0x80u : 0u) | 0x40u | (base < 8 ? 0x20u : 0u) | (map & 31u));
        uint8_t b2 = (uint8_t)(((W & 1u) << 7) | (((~(uint32_t)vvvv) & 15u) << 3) | ((L & 1u) << 2) | (pp & 3u));
        eb_u8(e, 0xC4); eb_u8(e, b1); eb_u8(e, b2);
    }
    eb_u8(e, op);
    em_mem_disp(e, reg, base, disp);
}
/* DynJIT v4.1: 7 legacy x86-64 guest GPRs pinned in host registers; guest RBP lives in st->r[5] (it is the
 * least-referenced legacy GPR in sampled npm/python code) so that host R12 can hold the step budget `rem`
 * (sub r12, imm; jle macro-fuses and has no store->load chain through ctx memory).
 * Callee-saved (survive C calls): RAX(0)=R14, RBX(3)=R15, RSP(4)=R13, RSI(6)=RSI, RDI(7)=RDI, budget=R12.
 * Caller-saved (preserved in Slab-0 cold trampolines & em_flush_pinned): RCX(1)=R11, RDX(2)=R10.
 * Fixed runtime regs: RBP=st, RBX=&ctx->read_tlb[0], RSP=host stack; scratch={RAX,RCX,RDX,R8,R9}.
 * Guest rflags lives directly in [rbp + offsetof(AotState, rflags)] (dead at ~85% of ALU ops!). */
#define AOT_OFF_ST_RFLAGS ((int32_t)offsetof(AotState, rflags))
static __forceinline int dyn_pin_hr(int greg) {
    switch (greg) {
        case 0: return HR_R14; /* guest RAX */
        case 1: return HR_R11; /* guest RCX (volatile -> saved in Slab-0 trampolines) */
        case 2: return HR_R10; /* guest RDX (volatile -> saved in Slab-0 trampolines) */
        case 3: return HR_R15; /* guest RBX */
        case 4: return HR_R13; /* guest RSP */
        case 5: return -1;     /* guest RBP: memory (host R12 = budget) */
        case 6: return HR_RSI; /* guest RSI */
        case 7: return HR_RDI; /* guest RDI */
        default: return -1;
    }
}
static __forceinline int dyn_int_hr(const EmitBuf *e, int greg) {
#if DYN_GPR_ENABLED
    if (greg >= 8 && greg == e->gpr_guest) return HR_R8;
#else
    (void)e;
#endif
    return dyn_pin_hr(greg);
}
static void em_flush_pinned(EmitBuf *e) {
    em_st64(e, HR_RBP, 0 * 8, HR_R14);
    em_st64(e, HR_RBP, 1 * 8, HR_R11);
    em_st64(e, HR_RBP, 2 * 8, HR_R10);
    em_st64(e, HR_RBP, 3 * 8, HR_R15);
    em_st64(e, HR_RBP, 4 * 8, HR_R13);
    em_st64(e, HR_RBP, 6 * 8, HR_RSI);
    em_st64(e, HR_RBP, 7 * 8, HR_RDI);
}
static void em_reload_pinned(EmitBuf *e) {
    em_ld64(e, HR_R14, HR_RBP, 0 * 8);
    em_ld64(e, HR_R11, HR_RBP, 1 * 8);
    em_ld64(e, HR_R10, HR_RBP, 2 * 8);
    em_ld64(e, HR_R15, HR_RBP, 3 * 8);
    em_ld64(e, HR_R13, HR_RBP, 4 * 8);
    em_ld64(e, HR_RSI, HR_RBP, 6 * 8);
    em_ld64(e, HR_RDI, HR_RBP, 7 * 8);
}
static void em_save_vol_pinned(EmitBuf *e) {
    em_st64(e, HR_RBP, 1 * 8, HR_R11);
    em_st64(e, HR_RBP, 2 * 8, HR_R10);
}
static void em_load_vol_pinned(EmitBuf *e) {
    em_ld64(e, HR_R11, HR_RBP, 1 * 8);
    em_ld64(e, HR_R10, HR_RBP, 2 * 8);
}
/* Step budget lives in host R12 while JIT code runs (ctx->rem is only a spill slot written at entry).
 * sub r12, steps (sets SF/ZF/OF for an immediately following, macro-fused jle). */
#define HR_REM HR_R12
static void em_sub_rem(EmitBuf *e, int32_t steps) {
    if (steps <= 0) return;
    em_alu_ri(e, 1, 5, HR_REM, steps);
}
/* Call helper index in ctx->dyn_helpers[hi] */
static void em_call_helper(EmitBuf *e, int hi) {
    em_call_mem(e, HR_RBX, AOT_OFF_HELPERS_BASE + hi * 8);
}
/* Guest GPR load/store (transparently uses all 8 pinned host regs or [rbp + greg*8]) */
static void em_get_gr(EmitBuf *e, int hreg, int greg, int w, int is_hi8) {
    if (is_hi8) {
        /* AH(4)=gRAX(0=R14), CH(5)=gRCX(1=R11), DH(6)=gRDX(2=R10), BH(7)=gRBX(3=R15) — all 4 pinned! */
        int hp = dyn_pin_hr(greg - 4);
        em_mov32_rr(e, hreg, hp);
        em_shift_ri(e, 0, 5, hreg, 8);
        em_alu_ri(e, 0, 4, hreg, 0xFF);
        return;
    }
    int p = dyn_int_hr(e, greg);
    if (p >= 0) {
        if (w == 8) em_mov64_rr(e, hreg, p);
        else if (w == 4) em_mov32_rr(e, hreg, p);
        else if (w == 2) {
            em_rex(e, 0, hreg, 0, p); eb_u8(e, 0x0F); eb_u8(e, 0xB7);
            eb_u8(e, (uint8_t)(0xC0 | ((hreg & 7) << 3) | (p & 7)));
        } else {
            em_rex_force(e, 0, hreg, 0, p); eb_u8(e, 0x0F); eb_u8(e, 0xB6);
            eb_u8(e, (uint8_t)(0xC0 | ((hreg & 7) << 3) | (p & 7)));
        }
        return;
    }
    int32_t off = (int32_t)(greg * 8);
    if (w == 8) em_ld64(e, hreg, HR_RBP, off);
    else if (w == 4) em_ld32(e, hreg, HR_RBP, off);
    else if (w == 2) em_ld16z(e, hreg, HR_RBP, off);
    else em_ld8z(e, hreg, HR_RBP, off);
}
static void em_put_gr(EmitBuf *e, int greg, int hreg, int w, int is_hi8) {
    if (is_hi8) {
        /* AH(4)=R14, CH(5)=R11, DH(6)=R10, BH(7)=R15; clobbers tmp in {RCX, RAX} != hreg */
        int hp = dyn_pin_hr(greg - 4);
        int tmp = (hreg == HR_RCX) ? HR_RAX : HR_RCX;
        em_mov32_rr(e, tmp, hreg);
        em_alu_ri(e, 0, 4, tmp, 0xFF);
        em_shift_ri(e, 0, 4, tmp, 8);
        em_alu_ri(e, 1, 4, hp, ~(int32_t)0xFF00);
        em_alu_rr(e, 8, 1, hp, tmp);
        return;
    }
    int p = dyn_int_hr(e, greg);
    if (p >= 0) {
        if (w == 8) em_mov64_rr(e, p, hreg);
        else if (w == 4) em_mov32_rr(e, p, hreg);
        else if (w == 2) {
            if (p != hreg) {
                eb_u8(e, 0x66); em_rex(e, 0, hreg, 0, p); eb_u8(e, 0x89);
                eb_u8(e, (uint8_t)(0xC0 | ((hreg & 7) << 3) | (p & 7)));
            }
        } else {
            if (p != hreg) {
                em_rex_force(e, 0, hreg, 0, p); eb_u8(e, 0x88);
                eb_u8(e, (uint8_t)(0xC0 | ((hreg & 7) << 3) | (p & 7)));
            }
        }
        return;
    }
    int32_t off = (int32_t)(greg * 8);
    if (w == 8) em_st64(e, HR_RBP, off, hreg);
    else if (w == 4) { em_mov32_rr(e, hreg, hreg); em_st64(e, HR_RBP, off, hreg); }
    else if (w == 2) em_st16(e, HR_RBP, off, hreg);
    else em_st8(e, HR_RBP, off, hreg);
}

/* Per-executing-vCPU counters, including shared and rehydrated traces. Only
 * call before a producer or after consuming all of its hardware flags. */
enum DynRuleStat { RS_ALU_HIT, RS_ALU_LIVE, RS_ALU_REJECT, RS_LAHF, RS_SETO,
                   RS_UPDATE_FLAGS, RS_PAGE_READ, RS_PAGE_WRITE, RS_COUNT };
static void em_rule_stat(EmitBuf *e, unsigned index) {
#if CHRIX_RULE_STATS
    int32_t at = (int32_t)offsetof(AotCtx, rule_stats) - AOT_CTX_RBX_BIAS + (int32_t)index * 8;
    em_rex(e, 1, 0, 0, HR_RBX); eb_u8(e, 0xff); em_mem_disp(e, 0, HR_RBX, at);
#else
    (void)e; (void)index;
#endif
}
/* Update [rbp + AOT_OFF_ST_RFLAGS] = (old & ~clear_mask) | val_reg; clobbers tmp (in {RAX, RCX} != val_reg). */
static void em_update_rflags(EmitBuf *e, uint32_t clear_mask, int val_reg) {
    em_rule_stat(e, RS_UPDATE_FLAGS);
    int tmp = (val_reg == HR_RAX) ? HR_RCX : HR_RAX;
    em_ld32(e, tmp, HR_RBP, AOT_OFF_ST_RFLAGS);
    em_alu_ri(e, 0, 4, tmp, ~(int32_t)clear_mask);
    em_alu_rr(e, 4, 1, tmp, val_reg);
    em_st32(e, HR_RBP, AOT_OFF_ST_RFLAGS, tmp);
}
static void em_update_rflags_imm(EmitBuf *e, uint32_t clear_mask, uint32_t set_mask) {
    if (clear_mask == 0u && set_mask != 0u) {
        /* or dword ptr [rbp + AOT_OFF_ST_RFLAGS], imm32 (1 insn, 0 clobbered regs!) */
        eb_u8(e, 0x81); em_mem_disp(e, 1, HR_RBP, AOT_OFF_ST_RFLAGS); eb_u32(e, set_mask);
        return;
    }
    if (set_mask == 0u && clear_mask != 0u) {
        /* and dword ptr [rbp + AOT_OFF_ST_RFLAGS], ~imm32 (1 insn, 0 clobbered regs!) */
        eb_u8(e, 0x81); em_mem_disp(e, 4, HR_RBP, AOT_OFF_ST_RFLAGS); eb_u32(e, ~clear_mask);
        return;
    }
    em_ld32(e, HR_RAX, HR_RBP, AOT_OFF_ST_RFLAGS);
    if (clear_mask) em_alu_ri(e, 0, 4, HR_RAX, ~(int32_t)clear_mask);
    if (set_mask)   em_alu_ri(e, 0, 1, HR_RAX, (int32_t)set_mask);
    em_st32(e, HR_RBP, AOT_OFF_ST_RFLAGS, HR_RAX);
}
/* Load guest CF into host CF with ZERO clobbered registers: bt dword ptr [rbp + AOT_OFF_ST_RFLAGS], 0 */
static void em_bt_cf_rflags(EmitBuf *e) {
    eb_u8(e, 0x0F); eb_u8(e, 0xBA); em_mem_disp(e, 4, HR_RBP, AOT_OFF_ST_RFLAGS); eb_u8(e, 0);
}
/* Capture host hardware flags into [rbp + AOT_OFF_ST_RFLAGS] (clobbers rax, rcx) */
static void em_save_flags_arith(EmitBuf *e) {
    eb_u8(e, 0x9F);                                     /* lahf */
    eb_u8(e, 0x0F); eb_u8(e, 0x90); eb_u8(e, 0xC0);     /* seto al */
    eb_u8(e, 0x0F); eb_u8(e, 0xB6); eb_u8(e, 0xCC);     /* movzx ecx, ah */
    em_alu_ri(e, 0, 4, HR_RCX, 0xD5);                   /* and ecx, 0xd5 */
    em_alu_ri(e, 0, 4, HR_RAX, 1);                      /* and eax, 1 */
    em_shift_ri(e, 0, 4, HR_RAX, 11);                   /* shl eax, 11 */
    em_alu_rr(e, 4, 1, HR_RCX, HR_RAX);                 /* or ecx, eax */
    em_rule_stat(e, RS_LAHF); em_rule_stat(e, RS_SETO);
    em_update_rflags(e, 0x8D5u, HR_RCX);
}
static void em_save_flags_logic(EmitBuf *e) {
    eb_u8(e, 0x9F);                                     /* lahf */
    eb_u8(e, 0x0F); eb_u8(e, 0xB6); eb_u8(e, 0xCC);     /* movzx ecx, ah */
    em_alu_ri(e, 0, 4, HR_RCX, 0xC4);                   /* and ecx, 0xc4 */
    em_rule_stat(e, RS_LAHF);
    em_update_rflags(e, 0x8D5u, HR_RCX);
}
static void em_save_flags_incdec(EmitBuf *e) {
    /* preserves CF! mask = 0x8d4 */
    eb_u8(e, 0x9F);                                     /* lahf */
    eb_u8(e, 0x0F); eb_u8(e, 0x90); eb_u8(e, 0xC0);     /* seto al */
    eb_u8(e, 0x0F); eb_u8(e, 0xB6); eb_u8(e, 0xCC);     /* movzx ecx, ah */
    em_alu_ri(e, 0, 4, HR_RCX, 0xD4);                   /* and ecx, 0xd4 */
    em_alu_ri(e, 0, 4, HR_RAX, 1);                      /* and eax, 1 */
    em_shift_ri(e, 0, 4, HR_RAX, 11);                   /* shl eax, 11 */
    em_alu_rr(e, 4, 1, HR_RCX, HR_RAX);                 /* or ecx, eax */
    em_rule_stat(e, RS_LAHF); em_rule_stat(e, RS_SETO);
    em_update_rflags(e, 0x8D4u, HR_RCX);
}
static void em_save_flags_shift1(EmitBuf *e) {
    /* shift by 1: updates CF|PF|ZF|SF|OF (0x8c5), preserves AF */
    eb_u8(e, 0x9F);
    eb_u8(e, 0x0F); eb_u8(e, 0x90); eb_u8(e, 0xC0);
    eb_u8(e, 0x0F); eb_u8(e, 0xB6); eb_u8(e, 0xCC);
    em_alu_ri(e, 0, 4, HR_RCX, 0xC5);
    em_alu_ri(e, 0, 4, HR_RAX, 1);
    em_shift_ri(e, 0, 4, HR_RAX, 11);
    em_alu_rr(e, 4, 1, HR_RCX, HR_RAX);
    em_rule_stat(e, RS_LAHF); em_rule_stat(e, RS_SETO);
    em_update_rflags(e, 0x8C5u, HR_RCX);
}
static void em_save_flags_shiftN(EmitBuf *e) {
    /* shift by >1: updates CF|PF|ZF|SF (0x0c5), preserves OF & AF */
    eb_u8(e, 0x9F);
    eb_u8(e, 0x0F); eb_u8(e, 0xB6); eb_u8(e, 0xCC);
    em_alu_ri(e, 0, 4, HR_RCX, 0xC5);
    em_rule_stat(e, RS_LAHF);
    em_update_rflags(e, 0x0C5u, HR_RCX);
}

/* Test guest condition cc (0..15) in [rbp + AOT_OFF_ST_RFLAGS]; sets host ZF so that returning host_cc
 * (either 5=JNZ or 4=JZ) is TRUE iff guest condition cc is TRUE! Clobbers rax, rcx (for signed cc >= 12 only). */
static int em_test_cond_rflags(EmitBuf *e, int cc) {
    int inv = cc & 1;
    uint32_t mask = 0u;
    switch (cc >> 1) {
        case 0: mask = 0x800u; break; /* OF */
        case 1: mask = 0x001u; break; /* CF */
        case 2: mask = 0x040u; break; /* ZF */
        case 3: mask = 0x041u; break; /* CF|ZF */
        case 4: mask = 0x080u; break; /* SF */
        case 5: mask = 0x004u; break; /* PF */
        case 6: /* SF != OF: ((fl >> 4) ^ fl) & 0x80 */
            em_ld32(e, HR_RAX, HR_RBP, AOT_OFF_ST_RFLAGS);
            em_mov32_rr(e, HR_RCX, HR_RAX);
            em_shift_ri(e, 0, 5, HR_RCX, 4);
            em_alu_rr(e, 4, 6, HR_RAX, HR_RCX);
            em_test32_ri(e, HR_RAX, 0x080u);
            return inv ? 4 : 5;
        default: /* (SF != OF) | ZF: (((fl >> 4) ^ fl) & 0x80) | (fl & 0x40) */
            em_ld32(e, HR_RAX, HR_RBP, AOT_OFF_ST_RFLAGS);
            em_mov32_rr(e, HR_RCX, HR_RAX);
            em_shift_ri(e, 0, 5, HR_RAX, 4);
            em_alu_rr(e, 4, 6, HR_RAX, HR_RCX);
            em_alu_ri(e, 0, 4, HR_RAX, 0x080);
            em_alu_ri(e, 0, 4, HR_RCX, 0x040);
            em_alu_rr(e, 4, 1, HR_RAX, HR_RCX); /* sets ZF=0 iff true */
            return inv ? 4 : 5;
    }
    /* Single-instruction test dword ptr [rbp + AOT_OFF_ST_RFLAGS], mask (zero regs clobbered!) */
    eb_u8(e, 0xF7); em_mem_disp(e, 0, HR_RBP, AOT_OFF_ST_RFLAGS); eb_u32(e, mask);
    return inv ? 4 : 5; /* 4=JZ (E), 5=JNZ (NE) */
}

/* ---------- C Helpers Called from DynJIT Cold / Complex Paths ---------- */

static uint64_t dyn_shift_helper(AotState *st, uint64_t val, uint64_t packed, uint64_t cnt) {
    AOT_PROF_START(_t);
    /* packed: bits[0..7]=k (0=ROL,1=ROR,4=SHL,5=SHR,7=SAR), bits[8..15]=w (1,2,4,8) */
    int k = (int)(packed & 0xFFu);
    int w = (int)((packed >> 8) & 0xFFu);
    uint32_t fl = st->rflags;
    uint64_t res = aot_shift_f(k, w, val, (int)(cnt & 0xFFu), &fl);
    st->rflags = fl;
    AOT_PROF_END(_t, 8, 9);
    return res;
}

static int dyn_aux_helper_impl(AotState *st, AotCtx *ctx, uint64_t packed, uint64_t arg);
static int dyn_aux_helper(AotState *st, AotCtx *ctx, uint64_t packed, uint64_t arg) {
    AOT_PROF_START(_t);
    int _rc = dyn_aux_helper_impl(st, ctx, packed, arg);
    AOT_PROF_END(_t, 8, 9);
    return _rc;
}
static int dyn_aux_helper_impl(AotState *st, AotCtx *ctx, uint64_t packed, uint64_t arg) {
    /* packed: bits[0..7]=op, [8..15]=sub, [16..23]=w, [24..31]=dst, [32..39]=src, [40..47]=imm */
    uint32_t op  = (uint32_t)(packed & 0xFFu);
    int sub      = (int)((packed >> 8) & 0xFFu);
    int w        = (int)((packed >> 16) & 0xFFu);
    int dst      = (int)((packed >> 24) & 0xFFu);
    int src      = (int)((packed >> 32) & 0xFFu);
    uint32_t imm = (uint32_t)((packed >> 40) & 0xFFu);
    uint32_t fl  = st->rflags;
    switch (op) {
        case DYN_AUX_IMUL_F: {
            uint64_t res = aot_imul_f(w, st->r[src], arg, &fl);
            st->rflags = fl;
            if (w == 8) st->r[dst] = res;
            else if (w == 4) st->r[dst] = (uint32_t)res;
            else st->r[dst] = (st->r[dst] & ~0xFFFFULL) | (uint16_t)res;
            return AOT_CONT;
        }
        case DYN_AUX_MULDIV: {
            int err = aot_muldiv(sub, w, &st->r[0], &st->r[2], arg, &fl);
            st->rflags = fl;
            return err ? AOT_EXIT_DE : AOT_CONT;
        }
        case DYN_AUX_UCOMI_F64: {
            double a, b;
            __builtin_memcpy(&a, &st->xmm[dst][0], 8);
            __builtin_memcpy(&b, &arg, 8);
            int unmasked = 0;
            uint32_t mx = st->mxcsr;
            aot_ucomi_f64(a, b, sub, &fl, &mx, &unmasked);
            if (unmasked) return AOT_EXIT_FALLBACK;
            st->rflags = fl; st->mxcsr = mx;
            return AOT_CONT;
        }
        case DYN_AUX_UCOMI_F32: {
            float a, b;
            uint32_t a32 = (uint32_t)st->xmm[dst][0], b32 = (uint32_t)arg;
            __builtin_memcpy(&a, &a32, 4);
            __builtin_memcpy(&b, &b32, 4);
            int unmasked = 0;
            uint32_t mx = st->mxcsr;
            aot_ucomi_f32(a, b, sub, &fl, &mx, &unmasked);
            if (unmasked) return AOT_EXIT_FALLBACK;
            st->rflags = fl; st->mxcsr = mx;
            return AOT_CONT;
        }
        case DYN_AUX_REP_MOVS: {
            uint64_t done = 0;
            int rc = aot_rep_movs(st, ctx, w, &st->r[7], &st->r[6], &st->r[1], fl, arg, &done);
            ctx->slow_val = done;
            return rc;
        }
        case DYN_AUX_REP_STOS: {
            uint64_t done = 0;
            int rc = aot_rep_stos(st, ctx, w, &st->r[7], st->r[0], &st->r[1], fl, arg, &done);
            ctx->slow_val = done;
            return rc;
        }
        case DYN_AUX_LOCK_RMW: {
            uint64_t val = (dst == 255) ? ctx->slow_val : st->r[src];
            int wr = aot_lock_rmw_mem(st, ctx, arg, w, (uint32_t)sub, val, &fl);
            st->rflags = fl;
            return wr;
        }
        case DYN_AUX_CMPXCHG: {
            int wr = aot_cmpxchg_mem(st, ctx, arg, w, &st->r[0], st->r[src], &fl);
            st->rflags = fl;
            return wr;
        }
        case DYN_AUX_XADD: {
            int wr = aot_xadd_mem(st, ctx, arg, w, &st->r[src], &fl);
            st->rflags = fl;
            return wr;
        }
        case DYN_AUX_XCHG_MEM: {
            return aot_xchg_mem(st, ctx, arg, w, &st->r[src]);
        }
        case DYN_AUX_SHLD_SHRD: {
            int is_right = sub & 1;
            int cnt = (sub & 2) ? (int)(st->r[1] & 255u) : (int)imm;
            uint64_t res = aot_shld_shrd_f(is_right, w, st->r[dst], st->r[src], cnt, &fl);
            st->rflags = fl;
            if (w == 8) st->r[dst] = res;
            else if (w == 4) st->r[dst] = (uint32_t)res;
            else st->r[dst] = (st->r[dst] & ~0xFFFFULL) | (uint16_t)res;
            return AOT_CONT;
        }
        case DYN_AUX_BSF_BSR: {
            uint64_t mask = (w == 8) ? ~0ULL : (w == 4 ? 0xFFFFFFFFULL : 0xFFFFULL);
            uint64_t v = arg & mask;
            if (v == 0) { fl |= RFL_ZF; }
            else {
                fl &= ~RFL_ZF;
                uint64_t bit = sub ? (uint64_t)(63 - __builtin_clzll(v)) : (uint64_t)__builtin_ctzll(v);
                if (w == 8) st->r[dst] = bit;
                else if (w == 4) st->r[dst] = (uint32_t)bit;
                else st->r[dst] = (st->r[dst] & ~0xFFFFULL) | (uint16_t)bit;
            }
            st->rflags = fl;
            return AOT_CONT;
        }
        case DYN_AUX_TZ_LZCNT: {
            int bits = w * 8;
            uint64_t mask = (w == 8) ? ~0ULL : (w == 4 ? 0xFFFFFFFFULL : 0xFFFFULL);
            uint64_t v = arg & mask;
            if (st->v3_active) {
                uint64_t c = (v == 0) ? (uint64_t)bits : (sub ? (uint64_t)(__builtin_clzll(v) - (64 - bits)) : (uint64_t)__builtin_ctzll(v));
                if (w == 8) st->r[dst] = c;
                else if (w == 4) st->r[dst] = (uint32_t)c;
                else st->r[dst] = (st->r[dst] & ~0xFFFFULL) | (uint16_t)c;
                fl = (fl & ~RFL_ARITH) | (v == 0 ? RFL_CF : 0u) | (c == 0 ? RFL_ZF : 0u);
            } else {
                if (v == 0) fl |= RFL_ZF;
                else {
                    fl &= ~RFL_ZF;
                    uint64_t bit = sub ? (uint64_t)(63 - __builtin_clzll(v)) : (uint64_t)__builtin_ctzll(v);
                    if (w == 8) st->r[dst] = bit;
                    else if (w == 4) st->r[dst] = (uint32_t)bit;
                    else st->r[dst] = (st->r[dst] & ~0xFFFFULL) | (uint16_t)bit;
                }
            }
            st->rflags = fl;
            return AOT_CONT;
        }
        case DYN_AUX_POPCNT: {
            uint64_t mask = (w == 8) ? ~0ULL : (w == 4 ? 0xFFFFFFFFULL : 0xFFFFULL);
            uint64_t v = arg & mask;
            uint64_t c = (uint64_t)__builtin_popcountll(v);
            if (w == 8) st->r[dst] = c;
            else if (w == 4) st->r[dst] = (uint32_t)c;
            else st->r[dst] = (st->r[dst] & ~0xFFFFULL) | (uint16_t)c;
            st->rflags = (fl & ~RFL_ARITH) | (v == 0 ? RFL_ZF : 0u);
            return AOT_CONT;
        }
        case DYN_AUX_SHA:
            return aot_sha_op(st, ctx, sub, dst, src, (uint8_t)imm, arg, w);
        case DYN_AUX_AES:
            return aot_aes_op(st, ctx, sub, dst, src, (uint8_t)imm, arg, w);
        case DYN_AUX_BT_MEM: {
            int k = sub & 7;
            int is_imm = (sub >> 4) & 1;
            int is_lock = (sub >> 5) & 1;
            uint64_t idx_val = is_imm ? (uint64_t)imm : st->r[src];
            int bit = (int)(idx_val & (uint64_t)(w * 8 - 1));
            uint64_t ea = arg;
            if (!is_imm) {
                int64_t si = (w == 8) ? (int64_t)idx_val : (w == 4) ? (int64_t)(int32_t)idx_val : (int64_t)(int16_t)idx_val;
                int64_t word = si >> (w == 8 ? 6 : (w == 4 ? 5 : 4));
                ea += (uint64_t)(word * w);
            }
            if (k == 4) {
                uint64_t v = 0;
                if (!aot_read_slow(st, ctx, ea, w, &v)) return AOT_EXIT_FAULT;
                st->rflags = (fl & ~RFL_CF) | ((uint32_t)((v >> bit) & 1u));
                return AOT_CONT;
            }
            if (!aot_probe_write(st, ctx, ea, w)) return AOT_EXIT_FAULT;
            uint64_t mask = 1ULL << bit;
            if (is_lock) {
                uint32_t rop = (k == 5) ? 12u : (k == 6) ? 13u : 14u;
                int wr = aot_lock_rmw_mem(st, ctx, ea, w, rop, mask, &fl);
                if (wr == AOT_WR_FAULT) return AOT_EXIT_FAULT;
                st->rflags = fl;
                return (wr == AOT_WR_SMC) ? AOT_EXIT_SMC : AOT_CONT;
            }
            uint64_t v = 0;
            if (!aot_read_slow(st, ctx, ea, w, &v)) return AOT_EXIT_FAULT;
            uint64_t nv = (k == 5) ? (v | mask) : (k == 6) ? (v & ~mask) : (v ^ mask);
            st->rflags = (fl & ~RFL_CF) | ((uint32_t)((v >> bit) & 1u));
            int wr = aot_write_slow(st, ctx, ea, w, nv);
            return (wr == AOT_WR_OK) ? AOT_CONT : (wr == AOT_WR_FAULT) ? AOT_EXIT_FAULT : AOT_EXIT_SMC;
        }
        case DYN_AUX_CPUID: {
            uint32_t leaf = (uint32_t)st->r[0], subleaf = (uint32_t)st->r[1];
            uint32_t v3 = (st->v3_active != 0u) ? 1u : 0u;
            uint32_t tabi = st->trap_abi;
            int paired = (tabi == 0x58465032u || tabi == 0x58465033u || tabi == 0x58465034u);
            st->r[0] = 0; st->r[1] = 0; st->r[2] = 0; st->r[3] = 0;
            if (leaf == 0u) {
                st->r[0] = v3 ? 0x0Du : paired ? 7u : 1u;
                if (paired) {
                    uint32_t va = 0u, vb = 0u, vc = 0u, vd = 0u;
                    __asm__ volatile("cpuid" : "+a"(va), "=b"(vb), "=c"(vc), "=d"(vd));
                    st->r[3] = vb; st->r[2] = vd; st->r[1] = vc;
                } else {
                    st->r[3] = 0x69726843u; st->r[2] = 0x72695678u; st->r[1] = 0x55504374u;
                }
            } else if (leaf == 1u) {
                uint32_t ha = 1u, hb = 0u, hc = 0u, hd = 0u;
                if (paired) __asm__ volatile("cpuid" : "+a"(ha), "=b"(hb), "=c"(hc), "=d"(hd));
                st->r[0] = paired ? ha : 0x600u;
                if (v3) st->r[1] = (1u<<0)|(1u<<1)|(1u<<9)|(1u<<12)|(1u<<19)|(1u<<20)|(1u<<22)|(1u<<23)|(1u<<25)|(1u<<26)|(1u<<27)|(1u<<28)|(1u<<29)|(1u<<31);
                if (paired) {
                    st->r[2] = hd & 0x07808111u;
                } else {
                    st->r[2] = (1u<<4)|(1u<<8)|(1u<<15)|(1u<<24);
                }
            } else if (leaf == 7u && subleaf == 0u && paired) {
                st->r[3] = (1u<<29) | (v3 ? ((1u<<3)|(1u<<5)|(1u<<8)) : 0u);
            } else if (leaf == 0x0Du && v3) {
                if (subleaf == 0u) { st->r[0] = 7u; st->r[3] = 832u; st->r[1] = 832u; st->r[2] = 0u; }
                else if (subleaf == 1u) { st->r[0] = 1u; st->r[3] = 832u; st->r[1] = 0u; st->r[2] = 0u; }
                else if (subleaf == 2u) { st->r[0] = 256u; st->r[3] = 576u; st->r[1] = 0u; st->r[2] = 0u; }
            } else if (leaf == 0x40000000u && paired) {
                st->r[0] = 0x40000000u; st->r[3] = 0x69726843u; st->r[1] = 0x72695678u; st->r[2] = 0x55504374u;
            } else if (leaf == 0x80000000u) {
                st->r[0] = 0x80000001u;
            } else if (leaf == 0x80000001u) {
                st->r[2] = (1u<<29)|(1u<<11);
                if (v3) st->r[1] |= 1u<<5;
            }
            return AOT_CONT;
        }
        default: return AOT_EXIT_FALLBACK;
    }
}

/* Pack / unpack descriptor for dyn_vex_helper(st, ctx, desc, ea):
 *  bits  0..7  : vop      bits  8..9  : map (1=0F,2=0F38,3=0F3A)
 *  bits 10..11 : pp       bit  12     : L (0=128,1=256)
 *  bit  13     : W        bit  14     : is_mem
 *  bit  15     : has_imm  bits 16..19 : reg
 *  bits 20..23 : vvvv     bits 24..27 : rm
 *  bits 28..35 : imm8     bits 36..38 : sub3
 */
static __forceinline uint64_t dyn_pack_vex(uint8_t vop, uint8_t map, uint8_t pp, uint8_t L, uint8_t W,
                                           uint8_t is_mem, uint8_t has_imm, uint8_t reg, uint8_t vvvv,
                                           uint8_t rm, uint8_t imm8, uint8_t sub3) {
    return (uint64_t)vop | ((uint64_t)(map & 3u) << 8) | ((uint64_t)(pp & 3u) << 10) |
           ((uint64_t)(L & 1u) << 12) | ((uint64_t)(W & 1u) << 13) | ((uint64_t)(is_mem & 1u) << 14) |
           ((uint64_t)(has_imm & 1u) << 15) | ((uint64_t)(reg & 15u) << 16) |
           ((uint64_t)(vvvv & 15u) << 20) | ((uint64_t)(rm & 15u) << 24) |
           ((uint64_t)imm8 << 28) | ((uint64_t)(sub3 & 7u) << 36);
}

static __attribute__((noinline)) uint32_t aot_set_mxcsr_barrier(uint32_t new_mx) {
    uint32_t old_mx = 0;
    __asm__ volatile("stmxcsr %0; ldmxcsr %1" : "=m"(old_mx) : "m"(new_mx) : "memory");
    return old_mx;
}
static __attribute__((noinline)) uint32_t aot_restore_mxcsr_barrier(uint32_t old_mx) {
    uint32_t post_mx = 0;
    __asm__ volatile("stmxcsr %0; ldmxcsr %1" : "=m"(post_mx) : "m"(old_mx) : "memory");
    return post_mx;
}

static __attribute__((noinline)) int dyn_vex_helper_impl(AotState *st, AotCtx *ctx, uint64_t desc, uint64_t ea);
static __attribute__((noinline)) int dyn_vex_helper(AotState *st, AotCtx *ctx, uint64_t desc, uint64_t ea) {
    AOT_PROF_START(_t);
    int r = dyn_vex_helper_impl(st, ctx, desc, ea);
    AOT_PROF_END(_t, 6, 7);
    return r;
}
static __attribute__((noinline)) int dyn_vex_helper_impl(AotState *st, AotCtx *ctx, uint64_t desc, uint64_t ea) {
    if (__builtin_expect(!st->v3_active, 0)) return AOT_EXIT_FALLBACK;
    uint32_t vop    = (uint32_t)(desc & 0xFFu);
    uint32_t map    = (uint32_t)((desc >> 8) & 3u);
    uint32_t pp     = (uint32_t)((desc >> 10) & 3u);
    uint32_t L      = (uint32_t)((desc >> 12) & 1u);
    uint32_t W      = (uint32_t)((desc >> 13) & 1u);
    uint32_t is_mem = (uint32_t)((desc >> 14) & 1u);
    uint32_t reg    = (uint32_t)((desc >> 16) & 15u);
    uint32_t vvvv   = (uint32_t)((desc >> 20) & 15u);
    uint32_t rm     = (uint32_t)((desc >> 24) & 15u);
    uint32_t imm8   = (uint32_t)((desc >> 28) & 0xFFu);
    uint32_t sub3   = (uint32_t)((desc >> 36) & 7u);

    #define VEX_RD128(OUT) do { \
        if (is_mem) { if (!aot_read16v(st, ctx, ea, &(OUT))) return AOT_EXIT_FAULT; } \
        else (OUT) = aot_get_xmm(st, (int)rm); \
    } while(0)
    #define VEX_RD256(OUT) do { \
        if (is_mem) { if (!aot_read32v(st, ctx, ea, &(OUT))) return AOT_EXIT_FAULT; } \
        else (OUT) = aot_get_ymm(st, (int)rm); \
    } while(0)
    #define VEX_WR_CHECK(RC) do { \
        int _w = (RC); \
        if (__builtin_expect(_w != 0, 0)) return (_w == AOT_WR_FAULT) ? AOT_EXIT_FAULT : AOT_EXIT_SMC; \
    } while(0)
    #define VEX_MXCSR_OK() do { if (__builtin_expect((st->mxcsr & 0xFFC0u) != 0x1F80u, 0)) return AOT_EXIT_FALLBACK; } while(0)

    /* ---------- MAP 2 (0F 38): BMI1/BMI2 + AVX2 + FMA ---------- */
    if (map == 2u) {
        /* BMI1 / BMI2 (L=0) */
        if (!L && (vop == 0xF2u || vop == 0xF3u || vop == 0xF5u || vop == 0xF6u || vop == 0xF7u)) {
            int w = W ? 8 : 4;
            uint64_t sv = 0;
            if (is_mem) {
                if (w == 8) { if (!aot_read8(st, ctx, ea, &sv)) return AOT_EXIT_FAULT; }
                else { if (!aot_read4(st, ctx, ea, &sv)) return AOT_EXIT_FAULT; }
            } else {
                sv = st->r[rm];
            }
            if (vop == 0xF2u && pp == 0u) { /* ANDN */
                if (W) {
                    uint64_t res = (~st->r[vvvv]) & sv;
                    st->r[reg] = res;
                    st->rflags = (st->rflags & ~RFL_ARITH) | (res == 0 ? RFL_ZF : 0u) | ((res >> 63) ? RFL_SF : 0u);
                } else {
                    uint32_t res = (~(uint32_t)st->r[vvvv]) & (uint32_t)sv;
                    st->r[reg] = res;
                    st->rflags = (st->rflags & ~RFL_ARITH) | (res == 0 ? RFL_ZF : 0u) | ((res >> 31) ? RFL_SF : 0u);
                }
                return AOT_CONT;
            }
            if (vop == 0xF3u && pp == 0u && (sub3 >= 1u && sub3 <= 3u)) { /* BLSR / BLSMSK / BLSI */
                if (W) {
                    uint64_t a = sv;
                    uint64_t res = (sub3 == 1u) ? (a & (a - 1ULL)) : (sub3 == 2u) ? (a ^ (a - 1ULL)) : (a & (0ULL - a));
                    uint32_t cf = (sub3 == 3u) ? (a != 0 ? RFL_CF : 0u) : (a == 0 ? RFL_CF : 0u);
                    st->r[vvvv] = res;
                    st->rflags = (st->rflags & ~RFL_ARITH) | cf | (res == 0 ? RFL_ZF : 0u) | ((res >> 63) ? RFL_SF : 0u);
                } else {
                    uint32_t a = (uint32_t)sv;
                    uint32_t res = (sub3 == 1u) ? (a & (a - 1u)) : (sub3 == 2u) ? (a ^ (a - 1u)) : (a & (0u - a));
                    uint32_t cf = (sub3 == 3u) ? (a != 0 ? RFL_CF : 0u) : (a == 0 ? RFL_CF : 0u);
                    st->r[vvvv] = res;
                    st->rflags = (st->rflags & ~RFL_ARITH) | cf | (res == 0 ? RFL_ZF : 0u) | ((res >> 31) ? RFL_SF : 0u);
                }
                return AOT_CONT;
            }
            if (vop == 0xF5u) {
                if (pp == 0u) { /* BZHI */
                    unsigned ix = (unsigned)(st->r[vvvv] & 0xFFu);
                    if (W) {
                        uint64_t res = _bzhi_u64(sv, ix);
                        st->r[reg] = res;
                        st->rflags = (st->rflags & ~RFL_ARITH) | (ix >= 64u ? RFL_CF : 0u) | (res == 0 ? RFL_ZF : 0u) | ((res >> 63) ? RFL_SF : 0u);
                    } else {
                        uint32_t res = _bzhi_u32((uint32_t)sv, ix);
                        st->r[reg] = res;
                        st->rflags = (st->rflags & ~RFL_ARITH) | (ix >= 32u ? RFL_CF : 0u) | (res == 0 ? RFL_ZF : 0u) | ((res >> 31) ? RFL_SF : 0u);
                    }
                    return AOT_CONT;
                }
                if (pp == 2u) { /* PEXT */
                    if (W) st->r[reg] = _pext_u64(st->r[vvvv], sv);
                    else   st->r[reg] = _pext_u32((uint32_t)st->r[vvvv], (uint32_t)sv);
                    return AOT_CONT;
                }
                if (pp == 3u) { /* PDEP */
                    if (W) st->r[reg] = _pdep_u64(st->r[vvvv], sv);
                    else   st->r[reg] = _pdep_u32((uint32_t)st->r[vvvv], (uint32_t)sv);
                    return AOT_CONT;
                }
            }
            if (vop == 0xF6u && pp == 3u) { /* MULX */
                if (W) {
                    __uint128_t p = (__uint128_t)st->r[2] * (__uint128_t)sv;
                    st->r[vvvv] = (uint64_t)p;
                    st->r[reg]  = (uint64_t)(p >> 64);
                } else {
                    uint64_t p = (uint64_t)(uint32_t)st->r[2] * (uint64_t)(uint32_t)sv;
                    st->r[vvvv] = (uint32_t)p;
                    st->r[reg]  = (uint32_t)(p >> 32);
                }
                return AOT_CONT;
            }
            if (vop == 0xF7u) {
                if (pp == 0u) { /* BEXTR */
                    uint64_t c = st->r[vvvv];
                    if (W) {
                        uint64_t res = _bextr_u64(sv, (unsigned)(c & 0xFFu), (unsigned)((c >> 8) & 0xFFu));
                        st->r[reg] = res;
                        st->rflags = (st->rflags & ~RFL_ARITH) | (res == 0 ? RFL_ZF : 0u);
                    } else {
                        uint32_t res = _bextr_u32((uint32_t)sv, (unsigned)(c & 0xFFu), (unsigned)((c >> 8) & 0xFFu));
                        st->r[reg] = res;
                        st->rflags = (st->rflags & ~RFL_ARITH) | (res == 0 ? RFL_ZF : 0u);
                    }
                    return AOT_CONT;
                }
                if (pp == 1u) { /* SHLX */
                    if (W) st->r[reg] = sv << (st->r[vvvv] & 63u);
                    else   st->r[reg] = (uint32_t)((uint32_t)sv << (st->r[vvvv] & 31u));
                    return AOT_CONT;
                }
                if (pp == 2u) { /* SARX */
                    if (W) st->r[reg] = (uint64_t)((int64_t)sv >> (st->r[vvvv] & 63u));
                    else   st->r[reg] = (uint32_t)((int32_t)(uint32_t)sv >> (st->r[vvvv] & 31u));
                    return AOT_CONT;
                }
                if (pp == 3u) { /* SHRX */
                    if (W) st->r[reg] = sv >> (st->r[vvvv] & 63u);
                    else   st->r[reg] = (uint32_t)((uint32_t)sv >> (st->r[vvvv] & 31u));
                    return AOT_CONT;
                }
            }
            return AOT_EXIT_FALLBACK;
        }
        if (pp != 1u) return AOT_EXIT_FALLBACK;
        /* VPTEST / VTESTPS / VTESTPD */
        if (vop == 0x17u || vop == 0x0Eu || vop == 0x0Fu) {
            int tz, tc;
            if (L) {
                __m256i a = aot_get_ymm(st, (int)reg), b;
                VEX_RD256(b);
                if (vop == 0x17u) { tz = _mm256_testz_si256(a, b); tc = _mm256_testc_si256(a, b); }
                else if (vop == 0x0Eu) { tz = _mm256_testz_ps(_mm256_castsi256_ps(a), _mm256_castsi256_ps(b)); tc = _mm256_testc_ps(_mm256_castsi256_ps(a), _mm256_castsi256_ps(b)); }
                else { tz = _mm256_testz_pd(_mm256_castsi256_pd(a), _mm256_castsi256_pd(b)); tc = _mm256_testc_pd(_mm256_castsi256_pd(a), _mm256_castsi256_pd(b)); }
            } else {
                __m128i a = aot_get_xmm(st, (int)reg), b;
                VEX_RD128(b);
                if (vop == 0x17u) { tz = _mm_testz_si128(a, b); tc = _mm_testc_si128(a, b); }
                else if (vop == 0x0Eu) { tz = _mm_testz_ps(_mm_castsi128_ps(a), _mm_castsi128_ps(b)); tc = _mm_testc_ps(_mm_castsi128_ps(a), _mm_castsi128_ps(b)); }
                else { tz = _mm_testz_pd(_mm_castsi128_pd(a), _mm_castsi128_pd(b)); tc = _mm_testc_pd(_mm_castsi128_pd(a), _mm_castsi128_pd(b)); }
            }
            st->rflags = (st->rflags & ~RFL_ARITH) | (tz ? RFL_ZF : 0u) | (tc ? RFL_CF : 0u);
            return AOT_CONT;
        }
        /* Broadcasts: 0x18/0x58 (32b), 0x19/0x59 (64b), 0x78 (8b), 0x79 (16b), 0x1A/0x5A (128b->256b) */
        if (vop == 0x18u || vop == 0x58u) {
            uint64_t sv = 0;
            if (is_mem) { if (!aot_read4(st, ctx, ea, &sv)) return AOT_EXIT_FAULT; }
            else sv = (uint32_t)st->xmm[rm][0];
            if (L) aot_set_ymm(st, (int)reg, _mm256_set1_epi32((int)(uint32_t)sv));
            else   aot_set_xmm_vex(st, (int)reg, _mm_set1_epi32((int)(uint32_t)sv));
            return AOT_CONT;
        }
        if (vop == 0x19u || vop == 0x59u) {
            uint64_t sv = 0;
            if (is_mem) { if (!aot_read8(st, ctx, ea, &sv)) return AOT_EXIT_FAULT; }
            else sv = st->xmm[rm][0];
            if (L) aot_set_ymm(st, (int)reg, _mm256_set1_epi64x((long long)sv));
            else   aot_set_xmm_vex(st, (int)reg, _mm_set1_epi64x((long long)sv));
            return AOT_CONT;
        }
        if (vop == 0x78u) {
            uint64_t sv = 0;
            if (is_mem) { if (!aot_read1(st, ctx, ea, &sv)) return AOT_EXIT_FAULT; }
            else sv = (uint8_t)st->xmm[rm][0];
            if (L) aot_set_ymm(st, (int)reg, _mm256_set1_epi8((char)(uint8_t)sv));
            else   aot_set_xmm_vex(st, (int)reg, _mm_set1_epi8((char)(uint8_t)sv));
            return AOT_CONT;
        }
        if (vop == 0x79u) {
            uint64_t sv = 0;
            if (is_mem) { if (!aot_read2(st, ctx, ea, &sv)) return AOT_EXIT_FAULT; }
            else sv = (uint16_t)st->xmm[rm][0];
            if (L) aot_set_ymm(st, (int)reg, _mm256_set1_epi16((short)(uint16_t)sv));
            else   aot_set_xmm_vex(st, (int)reg, _mm_set1_epi16((short)(uint16_t)sv));
            return AOT_CONT;
        }
        if ((vop == 0x1Au || vop == 0x5Au) && L && is_mem) {
            __m128i v; if (!aot_read16v(st, ctx, ea, &v)) return AOT_EXIT_FAULT;
            aot_set_ymm(st, (int)reg, _mm256_broadcastsi128_si256(v));
            return AOT_CONT;
        }
        /* VPMOVSX / VPMOVZX (0x20..0x25, 0x30..0x35) */
        if ((vop >= 0x20u && vop <= 0x25u) || (vop >= 0x30u && vop <= 0x35u)) {
            uint32_t nb = (vop == 0x20u || vop == 0x30u || vop == 0x23u || vop == 0x33u || vop == 0x25u || vop == 0x35u) ? (L ? 16u : 8u)
                        : (vop == 0x21u || vop == 0x31u || vop == 0x24u || vop == 0x34u) ? (L ? 8u : 4u) : (L ? 4u : 2u);
            __m128i s;
            if (is_mem) {
                if (nb == 16u) { if (!aot_read16v(st, ctx, ea, &s)) return AOT_EXIT_FAULT; }
                else if (nb == 8u) { uint64_t t=0; if (!aot_read8(st, ctx, ea, &t)) return AOT_EXIT_FAULT; s = _mm_cvtsi64_si128((long long)t); }
                else if (nb == 4u) { uint64_t t=0; if (!aot_read4(st, ctx, ea, &t)) return AOT_EXIT_FAULT; s = _mm_cvtsi32_si128((int)(uint32_t)t); }
                else { uint64_t t=0; if (!aot_read2(st, ctx, ea, &t)) return AOT_EXIT_FAULT; s = _mm_cvtsi32_si128((int)(uint32_t)t); }
            } else s = aot_get_xmm(st, (int)rm);
            if (L) {
                __m256i r;
                switch (vop) {
                    case 0x20u: r = _mm256_cvtepi8_epi16(s); break; case 0x21u: r = _mm256_cvtepi8_epi32(s); break;
                    case 0x22u: r = _mm256_cvtepi8_epi64(s); break; case 0x23u: r = _mm256_cvtepi16_epi32(s); break;
                    case 0x24u: r = _mm256_cvtepi16_epi64(s); break; case 0x25u: r = _mm256_cvtepi32_epi64(s); break;
                    case 0x30u: r = _mm256_cvtepu8_epi16(s); break; case 0x31u: r = _mm256_cvtepu8_epi32(s); break;
                    case 0x32u: r = _mm256_cvtepu8_epi64(s); break; case 0x33u: r = _mm256_cvtepu16_epi32(s); break;
                    case 0x34u: r = _mm256_cvtepu16_epi64(s); break; default:    r = _mm256_cvtepu32_epi64(s); break;
                }
                aot_set_ymm(st, (int)reg, r);
            } else {
                __m128i r;
                switch (vop) {
                    case 0x20u: r = _mm_cvtepi8_epi16(s); break; case 0x21u: r = _mm_cvtepi8_epi32(s); break;
                    case 0x22u: r = _mm_cvtepi8_epi64(s); break; case 0x23u: r = _mm_cvtepi16_epi32(s); break;
                    case 0x24u: r = _mm_cvtepi16_epi64(s); break; case 0x25u: r = _mm_cvtepi32_epi64(s); break;
                    case 0x30u: r = _mm_cvtepu8_epi16(s); break; case 0x31u: r = _mm_cvtepu8_epi32(s); break;
                    case 0x32u: r = _mm_cvtepu8_epi64(s); break; case 0x33u: r = _mm_cvtepu16_epi32(s); break;
                    case 0x34u: r = _mm_cvtepu16_epi64(s); break; default:    r = _mm_cvtepu32_epi64(s); break;
                }
                aot_set_xmm_vex(st, (int)reg, r);
            }
            return AOT_CONT;
        }
        /* VGATHER* (0x90..0x93): rm=vindex, imm8=scale, ea=base+disp+seg */
        if (vop >= 0x90u && vop <= 0x93u) {
            uint32_t vindex = rm;
            uint32_t scale = imm8 & 3u;
            if (reg == vvvv || reg == vindex || vvvv == vindex) return AOT_EXIT_FALLBACK;
            int idx64 = (vop == 0x91u || vop == 0x93u);
            int val64 = (W != 0u);
            int lanes = (!idx64 && !val64) ? (L ? 8 : 4) : (L ? 4 : 2);
            uint8_t idx_b[32], mask_b[32], dst_b[32];
            __builtin_memcpy(idx_b, &st->xmm[vindex][0], 16);
            __builtin_memcpy(idx_b + 16, &st->ymmh[vindex][0], 16);
            __builtin_memcpy(mask_b, &st->xmm[vvvv][0], 16);
            __builtin_memcpy(mask_b + 16, &st->ymmh[vvvv][0], 16);
            __builtin_memcpy(dst_b, &st->xmm[reg][0], 16);
            __builtin_memcpy(dst_b + 16, &st->ymmh[reg][0], 16);
            uint64_t vals[8];
            uint8_t active[8];
            for (int i = 0; i < lanes; i++) {
                int on;
                if (val64) {
                    uint64_t mv; __builtin_memcpy(&mv, mask_b + i * 8, 8);
                    on = (mv >> 63) != 0u;
                } else {
                    uint32_t mv; __builtin_memcpy(&mv, mask_b + i * 4, 4);
                    on = (mv >> 31) != 0u;
                }
                active[i] = (uint8_t)on;
                if (!on) continue;
                int64_t ix;
                if (idx64) { __builtin_memcpy(&ix, idx_b + i * 8, 8); }
                else { int32_t ix32; __builtin_memcpy(&ix32, idx_b + i * 4, 4); ix = (int64_t)ix32; }
                uint64_t lane_ea = ea + (((uint64_t)ix) << scale);
                uint64_t v = 0;
                if (val64) { if (!aot_read8(st, ctx, lane_ea, &v)) return AOT_EXIT_FAULT; }
                else       { if (!aot_read4(st, ctx, lane_ea, &v)) return AOT_EXIT_FAULT; }
                vals[i] = v;
            }
            uint8_t out_b[32];
            __builtin_memset(out_b, 0, 32);
            if (val64) {
                for (int i = 0; i < lanes; i++) {
                    if (active[i]) __builtin_memcpy(out_b + i * 8, &vals[i], 8);
                    else           __builtin_memcpy(out_b + i * 8, dst_b + i * 8, 8);
                }
            } else {
                for (int i = 0; i < lanes; i++) {
                    if (active[i]) { uint32_t v32 = (uint32_t)vals[i]; __builtin_memcpy(out_b + i * 4, &v32, 4); }
                    else           __builtin_memcpy(out_b + i * 4, dst_b + i * 4, 4);
                }
            }
            __builtin_memcpy(&st->xmm[reg][0], out_b, 16);
            __builtin_memcpy(&st->ymmh[reg][0], out_b + 16, 16);
            st->xmm[vvvv][0] = 0; st->xmm[vvvv][1] = 0;
            st->ymmh[vvvv][0] = 0; st->ymmh[vvvv][1] = 0;
            st->xmm_dirty |= 3u;
            return AOT_CONT;
        }
        /* Packed FMA3 with non-default masked MXCSR (RC/FTZ/DAZ): 96..BE low nibble 6/7/8/A/C/E */
        if (vop >= 0x96u && vop <= 0xBEu &&
            ((vop & 0x0Fu) == 6u || (vop & 0x0Fu) == 7u || (vop & 0x0Fu) == 8u ||
             (vop & 0x0Fu) == 0xAu || (vop & 0x0Fu) == 0xCu || (vop & 0x0Fu) == 0xEu)) {
            if (__builtin_expect((st->mxcsr & 0x1F80u) != 0x1F80u, 0)) return AOT_EXIT_FALLBACK;
            uint32_t lon = vop & 0x0Fu;
            int ord = (vop <= 0x9Fu) ? 132 : (vop <= 0xAFu) ? 213 : 231;
            uint32_t g_mx = (st->mxcsr & 0xFFC0u) | 0x1F80u;
            if (L) {
                __m256i ca; VEX_RD256(ca);
                if (W) {
                    __m256d a = _mm256_castsi256_pd(aot_get_ymm(st, (int)reg));
                    __m256d b = _mm256_castsi256_pd(aot_get_ymm(st, (int)vvvv));
                    __m256d c = _mm256_castsi256_pd(ca);
                    __m256d x = (ord == 132) ? a : b, y = (ord == 213) ? a : c, z = (ord == 132) ? b : (ord == 213) ? c : a;
                    uint32_t old_mx = aot_set_mxcsr_barrier(g_mx);
                    __m256d r = (lon == 6u) ? _mm256_fmaddsub_pd(x, y, z) : (lon == 7u) ? _mm256_fmsubadd_pd(x, y, z)
                              : (lon == 8u) ? _mm256_fmadd_pd(x, y, z)    : (lon == 0xAu) ? _mm256_fmsub_pd(x, y, z)
                              : (lon == 0xCu) ? _mm256_fnmadd_pd(x, y, z) : _mm256_fnmsub_pd(x, y, z);
                    uint32_t post_mx = aot_restore_mxcsr_barrier(old_mx);
                    st->mxcsr |= (post_mx & 0x3Fu);
                    aot_set_ymm(st, (int)reg, _mm256_castpd_si256(r));
                } else {
                    __m256 a = _mm256_castsi256_ps(aot_get_ymm(st, (int)reg));
                    __m256 b = _mm256_castsi256_ps(aot_get_ymm(st, (int)vvvv));
                    __m256 c = _mm256_castsi256_ps(ca);
                    __m256 x = (ord == 132) ? a : b, y = (ord == 213) ? a : c, z = (ord == 132) ? b : (ord == 213) ? c : a;
                    uint32_t old_mx = aot_set_mxcsr_barrier(g_mx);
                    __m256 r = (lon == 6u) ? _mm256_fmaddsub_ps(x, y, z) : (lon == 7u) ? _mm256_fmsubadd_ps(x, y, z)
                             : (lon == 8u) ? _mm256_fmadd_ps(x, y, z)    : (lon == 0xAu) ? _mm256_fmsub_ps(x, y, z)
                             : (lon == 0xCu) ? _mm256_fnmadd_ps(x, y, z) : _mm256_fnmsub_ps(x, y, z);
                    uint32_t post_mx = aot_restore_mxcsr_barrier(old_mx);
                    st->mxcsr |= (post_mx & 0x3Fu);
                    aot_set_ymm(st, (int)reg, _mm256_castps_si256(r));
                }
            } else {
                __m128i ca; VEX_RD128(ca);
                if (W) {
                    __m128d a = _mm_castsi128_pd(aot_get_xmm(st, (int)reg));
                    __m128d b = _mm_castsi128_pd(aot_get_xmm(st, (int)vvvv));
                    __m128d c = _mm_castsi128_pd(ca);
                    __m128d x = (ord == 132) ? a : b, y = (ord == 213) ? a : c, z = (ord == 132) ? b : (ord == 213) ? c : a;
                    uint32_t old_mx = aot_set_mxcsr_barrier(g_mx);
                    __m128d r = (lon == 6u) ? _mm_fmaddsub_pd(x, y, z) : (lon == 7u) ? _mm_fmsubadd_pd(x, y, z)
                              : (lon == 8u) ? _mm_fmadd_pd(x, y, z)    : (lon == 0xAu) ? _mm_fmsub_pd(x, y, z)
                              : (lon == 0xCu) ? _mm_fnmadd_pd(x, y, z) : _mm_fnmsub_pd(x, y, z);
                    uint32_t post_mx = aot_restore_mxcsr_barrier(old_mx);
                    st->mxcsr |= (post_mx & 0x3Fu);
                    aot_set_xmm_vex(st, (int)reg, _mm_castpd_si128(r));
                } else {
                    __m128 a = _mm_castsi128_ps(aot_get_xmm(st, (int)reg));
                    __m128 b = _mm_castsi128_ps(aot_get_xmm(st, (int)vvvv));
                    __m128 c = _mm_castsi128_ps(ca);
                    __m128 x = (ord == 132) ? a : b, y = (ord == 213) ? a : c, z = (ord == 132) ? b : (ord == 213) ? c : a;
                    uint32_t old_mx = aot_set_mxcsr_barrier(g_mx);
                    __m128 r = (lon == 6u) ? _mm_fmaddsub_ps(x, y, z) : (lon == 7u) ? _mm_fmsubadd_ps(x, y, z)
                             : (lon == 8u) ? _mm_fmadd_ps(x, y, z)    : (lon == 0xAu) ? _mm_fmsub_ps(x, y, z)
                             : (lon == 0xCu) ? _mm_fnmadd_ps(x, y, z) : _mm_fnmsub_ps(x, y, z);
                    uint32_t post_mx = aot_restore_mxcsr_barrier(old_mx);
                    st->mxcsr |= (post_mx & 0x3Fu);
                    aot_set_xmm_vex(st, (int)reg, _mm_castps_si128(r));
                }
            }
            return AOT_CONT;
        }
        /* FMA3 scalar (L=0): 99/9B/9D/9F, A9/AB/AD/AF, B9/BB/BD/BF */
        if (!L && ((vop >= 0x99u && vop <= 0xBFu) && ((vop & 0x0Fu) == 9u || (vop & 0x0Fu) == 0xBu || (vop & 0x0Fu) == 0xDu || (vop & 0x0Fu) == 0xFu))) {
            VEX_MXCSR_OK();
            uint32_t lon = vop & 0x0Fu;
            int ord = (vop <= 0x9Fu) ? 132 : (vop <= 0xAFu) ? 213 : 231;
            if (W) {
                __m128d a = _mm_castsi128_pd(aot_get_xmm(st, (int)reg));
                __m128d b = _mm_castsi128_pd(aot_get_xmm(st, (int)vvvv));
                __m128d c;
                if (is_mem) { uint64_t t=0; if (!aot_read8(st, ctx, ea, &t)) return AOT_EXIT_FAULT; c = _mm_castsi128_pd(_mm_cvtsi64_si128((long long)t)); }
                else c = _mm_castsi128_pd(aot_get_xmm(st, (int)rm));
                __m128d x = (ord == 132) ? a : b, y = (ord == 213) ? a : c, z = (ord == 132) ? b : (ord == 213) ? c : a;
                __m128d r = (lon == 9u) ? _mm_fmadd_sd(x, y, z) : (lon == 0xBu) ? _mm_fmsub_sd(x, y, z) : (lon == 0xDu) ? _mm_fnmadd_sd(x, y, z) : _mm_fnmsub_sd(x, y, z);
                aot_set_xmm_vex(st, (int)reg, _mm_castpd_si128(_mm_move_sd(a, r)));
            } else {
                __m128 a = _mm_castsi128_ps(aot_get_xmm(st, (int)reg));
                __m128 b = _mm_castsi128_ps(aot_get_xmm(st, (int)vvvv));
                __m128 c;
                if (is_mem) { uint64_t t=0; if (!aot_read4(st, ctx, ea, &t)) return AOT_EXIT_FAULT; c = _mm_castsi128_ps(_mm_cvtsi32_si128((int)(uint32_t)t)); }
                else c = _mm_castsi128_ps(aot_get_xmm(st, (int)rm));
                __m128 x = (ord == 132) ? a : b, y = (ord == 213) ? a : c, z = (ord == 132) ? b : (ord == 213) ? c : a;
                __m128 r = (lon == 9u) ? _mm_fmadd_ss(x, y, z) : (lon == 0xBu) ? _mm_fmsub_ss(x, y, z) : (lon == 0xDu) ? _mm_fnmadd_ss(x, y, z) : _mm_fnmsub_ss(x, y, z);
                aot_set_xmm_vex(st, (int)reg, _mm_castps_si128(_mm_move_ss(a, r)));
            }
            return AOT_CONT;
        }
        /* AVX2 packed 0F38 ALU */
        if (L) {
            __m256i a = aot_get_ymm(st, (int)vvvv), b, r;
            VEX_RD256(b);
            switch (vop) {
                case 0x00u: r = _mm256_shuffle_epi8(a, b); break;
                case 0x29u: r = _mm256_cmpeq_epi64(a, b); break;
                case 0x37u: r = _mm256_cmpgt_epi64(a, b); break;
                case 0x38u: r = _mm256_min_epi8(a, b); break;
                case 0x39u: r = _mm256_min_epi32(a, b); break;
                case 0x3Au: r = _mm256_min_epu16(a, b); break;
                case 0x3Bu: r = _mm256_min_epu32(a, b); break;
                case 0x3Cu: r = _mm256_max_epi8(a, b); break;
                case 0x3Du: r = _mm256_max_epi32(a, b); break;
                case 0x3Eu: r = _mm256_max_epu16(a, b); break;
                case 0x3Fu: r = _mm256_max_epu32(a, b); break;
                case 0x40u: r = _mm256_mullo_epi32(a, b); break;
                case 0x45u: r = W ? _mm256_srlv_epi64(a, b) : _mm256_srlv_epi32(a, b); break;
                case 0x46u: r = _mm256_srav_epi32(a, b); break;
                case 0x47u: r = W ? _mm256_sllv_epi64(a, b) : _mm256_sllv_epi32(a, b); break;
                default: return AOT_EXIT_FALLBACK;
            }
            aot_set_ymm(st, (int)reg, r);
            return AOT_CONT;
        } else {
            __m128i a = aot_get_xmm(st, (int)vvvv), b, r;
            VEX_RD128(b);
            switch (vop) {
                case 0x00u: r = _mm_shuffle_epi8(a, b); break;
                case 0x29u: r = _mm_cmpeq_epi64(a, b); break;
                case 0x37u: r = _mm_cmpgt_epi64(a, b); break;
                case 0x38u: r = _mm_min_epi8(a, b); break;
                case 0x39u: r = _mm_min_epi32(a, b); break;
                case 0x3Au: r = _mm_min_epu16(a, b); break;
                case 0x3Bu: r = _mm_min_epu32(a, b); break;
                case 0x3Cu: r = _mm_max_epi8(a, b); break;
                case 0x3Du: r = _mm_max_epi32(a, b); break;
                case 0x3Eu: r = _mm_max_epu16(a, b); break;
                case 0x3Fu: r = _mm_max_epu32(a, b); break;
                case 0x40u: r = _mm_mullo_epi32(a, b); break;
                case 0x45u: r = W ? _mm_srlv_epi64(a, b) : _mm_srlv_epi32(a, b); break;
                case 0x46u: r = _mm_srav_epi32(a, b); break;
                case 0x47u: r = W ? _mm_sllv_epi64(a, b) : _mm_sllv_epi32(a, b); break;
                default: return AOT_EXIT_FALLBACK;
            }
            aot_set_xmm_vex(st, (int)reg, r);
            return AOT_CONT;
        }
    }

    /* ---------- MAP 3 (0F 3A): RORX + VROUNDSD/SS + VINSERT/EXTRACT + VPALIGNR + VPERMQ ---------- */
    if (map == 3u) {
        if (!L && pp == 3u && vop == 0xF0u) { /* RORX */
            uint64_t sv = 0;
            if (is_mem) {
                if (W) { if (!aot_read8(st, ctx, ea, &sv)) return AOT_EXIT_FAULT; }
                else { if (!aot_read4(st, ctx, ea, &sv)) return AOT_EXIT_FAULT; }
            } else sv = st->r[rm];
            if (W) {
                unsigned c = imm8 & 63u;
                st->r[reg] = c ? ((sv >> c) | (sv << (64u - c))) : sv;
            } else {
                uint32_t a = (uint32_t)sv; unsigned c = imm8 & 31u;
                st->r[reg] = c ? ((a >> c) | (a << (32u - c))) : a;
            }
            return AOT_CONT;
        }
        if (pp != 1u) return AOT_EXIT_FALLBACK;
        if (L && (vop == 0x18u || vop == 0x38u)) { /* VINSERTF128/I128 */
            __m128i b; VEX_RD128(b);
            __m256i a = aot_get_ymm(st, (int)vvvv);
            aot_set_ymm(st, (int)reg, (imm8 & 1u) ? _mm256_inserti128_si256(a, b, 1) : _mm256_inserti128_si256(a, b, 0));
            return AOT_CONT;
        }
        if (L && (vop == 0x19u || vop == 0x39u)) { /* VEXTRACTF128/I128 */
            __m256i a = aot_get_ymm(st, (int)reg);
            __m128i v = (imm8 & 1u) ? _mm256_extracti128_si256(a, 1) : _mm256_extracti128_si256(a, 0);
            if (is_mem) { VEX_WR_CHECK(aot_write16v(st, ctx, ea, v)); }
            else aot_set_xmm_vex(st, (int)rm, v);
            return AOT_CONT;
        }
        if (!L && (vop == 0x0Au || vop == 0x0Bu)) { /* VROUNDSS / VROUNDSD */
            VEX_MXCSR_OK();
            uint32_t mode = imm8 & 15u;
            if (vop == 0x0Bu) {
                __m128d a = _mm_castsi128_pd(aot_get_xmm(st, (int)vvvv)), b, r;
                if (is_mem) { uint64_t t=0; if (!aot_read8(st, ctx, ea, &t)) return AOT_EXIT_FAULT; b = _mm_castsi128_pd(_mm_cvtsi64_si128((long long)t)); }
                else b = _mm_castsi128_pd(aot_get_xmm(st, (int)rm));
                switch (mode) {
                    case 0: r = _mm_round_sd(a, b, 0); break; case 1: r = _mm_round_sd(a, b, 1); break;
                    case 2: r = _mm_round_sd(a, b, 2); break; case 3: r = _mm_round_sd(a, b, 3); break;
                    case 4: r = _mm_round_sd(a, b, 4); break; case 8: r = _mm_round_sd(a, b, 8); break;
                    case 9: r = _mm_round_sd(a, b, 9); break; case 10: r = _mm_round_sd(a, b, 10); break;
                    case 11: r = _mm_round_sd(a, b, 11); break; case 12: r = _mm_round_sd(a, b, 12); break;
                    default: return AOT_EXIT_FALLBACK;
                }
                aot_set_xmm_vex(st, (int)reg, _mm_castpd_si128(r));
            } else {
                __m128 a = _mm_castsi128_ps(aot_get_xmm(st, (int)vvvv)), b, r;
                if (is_mem) { uint64_t t=0; if (!aot_read4(st, ctx, ea, &t)) return AOT_EXIT_FAULT; b = _mm_castsi128_ps(_mm_cvtsi32_si128((int)(uint32_t)t)); }
                else b = _mm_castsi128_ps(aot_get_xmm(st, (int)rm));
                switch (mode) {
                    case 0: r = _mm_round_ss(a, b, 0); break; case 1: r = _mm_round_ss(a, b, 1); break;
                    case 2: r = _mm_round_ss(a, b, 2); break; case 3: r = _mm_round_ss(a, b, 3); break;
                    case 4: r = _mm_round_ss(a, b, 4); break; case 8: r = _mm_round_ss(a, b, 8); break;
                    case 9: r = _mm_round_ss(a, b, 9); break; case 10: r = _mm_round_ss(a, b, 10); break;
                    case 11: r = _mm_round_ss(a, b, 11); break; case 12: r = _mm_round_ss(a, b, 12); break;
                    default: return AOT_EXIT_FALLBACK;
                }
                aot_set_xmm_vex(st, (int)reg, _mm_castps_si128(r));
            }
            return AOT_CONT;
        }
        if (vop == 0x0Fu) { /* VPALIGNR */
            uint8_t s = (uint8_t)(imm8 & 255u);
            if (L) {
                __m256i a = aot_get_ymm(st, (int)vvvv), b; VEX_RD256(b);
                uint8_t ba[32], bb[32], out[32];
                _mm256_storeu_si256((__m256i *)ba, a); _mm256_storeu_si256((__m256i *)bb, b);
                for (int lane = 0; lane < 2; lane++) {
                    for (int i = 0; i < 16; i++) {
                        int k = i + (int)s;
                        out[lane * 16 + i] = (k < 16) ? bb[lane * 16 + k] : (k < 32) ? ba[lane * 16 + k - 16] : 0u;
                    }
                }
                aot_set_ymm(st, (int)reg, _mm256_loadu_si256((const __m256i *)out));
            } else {
                __m128i a = aot_get_xmm(st, (int)vvvv), b; VEX_RD128(b);
                uint8_t ba[16], bb[16], out[16];
                _mm_storeu_si128((__m128i *)ba, a); _mm_storeu_si128((__m128i *)bb, b);
                for (int i = 0; i < 16; i++) {
                    int k = i + (int)s;
                    out[i] = (k < 16) ? bb[k] : (k < 32) ? ba[k - 16] : 0u;
                }
                aot_set_xmm_vex(st, (int)reg, _mm_loadu_si128((const __m128i *)out));
            }
            return AOT_CONT;
        }
        if (L && W && (vop == 0x00u || vop == 0x01u)) { /* VPERMQ / VPERMPD */
            __m256i b; VEX_RD256(b);
            uint64_t q[4], o[4];
            _mm256_storeu_si256((__m256i *)q, b);
            for (int i = 0; i < 4; i++) o[i] = q[(imm8 >> (i * 2)) & 3u];
            aot_set_ymm(st, (int)reg, _mm256_loadu_si256((const __m256i *)o));
            return AOT_CONT;
        }
        if (!L && vop == 0x16u) { /* VPEXTRD / VPEXTRQ */
            uint64_t v = W ? st->xmm[reg][imm8 & 1u] : ((uint32_t *)(&st->xmm[reg][0]))[imm8 & 3u];
            if (is_mem) { VEX_WR_CHECK(W ? aot_write8(st, ctx, ea, v) : aot_write4(st, ctx, ea, (uint32_t)v)); }
            else st->r[rm] = W ? v : (uint32_t)v;
            return AOT_CONT;
        }
        if (!L && vop == 0x22u) { /* VPINSRD / VPINSRQ */
            uint64_t v = 0;
            if (is_mem) {
                if (W) { if (!aot_read8(st, ctx, ea, &v)) return AOT_EXIT_FAULT; }
                else { if (!aot_read4(st, ctx, ea, &v)) return AOT_EXIT_FAULT; }
            } else v = st->r[rm];
            uint64_t o[2] = { st->xmm[vvvv][0], st->xmm[vvvv][1] };
            if (W) o[imm8 & 1u] = v;
            else ((uint32_t *)o)[imm8 & 3u] = (uint32_t)v;
            aot_set_xmm_vex(st, (int)reg, _mm_loadu_si128((const __m128i *)o));
            return AOT_CONT;
        }
        if (!L && vop == 0x44u) { /* VPCLMULQDQ */
            __m128i a = aot_get_xmm(st, (int)vvvv), b, r;
            VEX_RD128(b);
            switch (imm8 & 0x11u) {
                case 0x00u: r = _mm_clmulepi64_si128(a, b, 0x00); break;
                case 0x01u: r = _mm_clmulepi64_si128(a, b, 0x01); break;
                case 0x10u: r = _mm_clmulepi64_si128(a, b, 0x10); break;
                default:    r = _mm_clmulepi64_si128(a, b, 0x11); break;
            }
            aot_set_xmm_vex(st, (int)reg, r);
            return AOT_CONT;
        }
        if (L && (vop == 0x46u || vop == 0x06u)) { /* VPERM2I128 / VPERM2F128 */
            __m256i a = aot_get_ymm(st, (int)vvvv), b;
            VEX_RD256(b);
            uint64_t sa[4], sb[4], so[4];
            _mm256_storeu_si256((__m256i *)sa, a);
            _mm256_storeu_si256((__m256i *)sb, b);
            for (int lane = 0; lane < 2; lane++) {
                uint8_t sel = (imm8 >> (lane * 4)) & 15u;
                if (sel & 8u) { so[lane * 2] = 0; so[lane * 2 + 1] = 0; }
                else {
                    const uint64_t *src = (sel & 2u) ? sb : sa;
                    int sl = (sel & 1u) * 2;
                    so[lane * 2] = src[sl]; so[lane * 2 + 1] = src[sl + 1];
                }
            }
            aot_set_ymm(st, (int)reg, _mm256_loadu_si256((const __m256i *)so));
            return AOT_CONT;
        }
        if (vop == 0x02u) { /* VPBLENDD */
            if (L) {
                __m256i a = aot_get_ymm(st, (int)vvvv), b; VEX_RD256(b);
                uint32_t da[8], db[8], out[8];
                _mm256_storeu_si256((__m256i *)da, a); _mm256_storeu_si256((__m256i *)db, b);
                for (int i = 0; i < 8; i++) out[i] = ((imm8 >> i) & 1u) ? db[i] : da[i];
                aot_set_ymm(st, (int)reg, _mm256_loadu_si256((const __m256i *)out));
            } else {
                __m128i a = aot_get_xmm(st, (int)vvvv), b; VEX_RD128(b);
                uint32_t da[4], db[4], out[4];
                _mm_storeu_si128((__m128i *)da, a); _mm_storeu_si128((__m128i *)db, b);
                for (int i = 0; i < 4; i++) out[i] = ((imm8 >> i) & 1u) ? db[i] : da[i];
                aot_set_xmm_vex(st, (int)reg, _mm_loadu_si128((const __m128i *)out));
            }
            return AOT_CONT;
        }
        if (vop == 0x0Eu) { /* VPBLENDW */
            if (L) {
                __m256i a = aot_get_ymm(st, (int)vvvv), b; VEX_RD256(b);
                uint16_t wa[16], wb[16], out[16];
                _mm256_storeu_si256((__m256i *)wa, a); _mm256_storeu_si256((__m256i *)wb, b);
                for (int i = 0; i < 16; i++) out[i] = ((imm8 >> (i & 7)) & 1u) ? wb[i] : wa[i];
                aot_set_ymm(st, (int)reg, _mm256_loadu_si256((const __m256i *)out));
            } else {
                __m128i a = aot_get_xmm(st, (int)vvvv), b; VEX_RD128(b);
                uint16_t wa[8], wb[8], out[8];
                _mm_storeu_si128((__m128i *)wa, a); _mm_storeu_si128((__m128i *)wb, b);
                for (int i = 0; i < 8; i++) out[i] = ((imm8 >> i) & 1u) ? wb[i] : wa[i];
                aot_set_xmm_vex(st, (int)reg, _mm_loadu_si128((const __m128i *)out));
            }
            return AOT_CONT;
        }
        if (!L && (vop == 0x14u || vop == 0x15u)) { /* VPEXTRB / VPEXTRW */
            if (vop == 0x14u) {
                uint8_t v = ((const uint8_t *)&st->xmm[reg][0])[imm8 & 15u];
                if (is_mem) { VEX_WR_CHECK(aot_write1(st, ctx, ea, v)); }
                else st->r[rm] = (uint64_t)v;
            } else {
                uint16_t v = ((const uint16_t *)&st->xmm[reg][0])[imm8 & 7u];
                if (is_mem) { VEX_WR_CHECK(aot_write2(st, ctx, ea, v)); }
                else st->r[rm] = (uint64_t)v;
            }
            return AOT_CONT;
        }
        if (!L && vop == 0x20u) { /* VPINSRB */
            uint64_t v = 0;
            if (is_mem) { if (!aot_read1(st, ctx, ea, &v)) return AOT_EXIT_FAULT; }
            else v = st->r[rm];
            uint8_t o[16]; __builtin_memcpy(o, &st->xmm[vvvv][0], 16);
            o[imm8 & 15u] = (uint8_t)v;
            aot_set_xmm_vex(st, (int)reg, _mm_loadu_si128((const __m128i *)o));
            return AOT_CONT;
        }
        return AOT_EXIT_FALLBACK;
    }

    /* ---------- MAP 1 (0F): VEX Moves, Scalar/Packed FP, AVX2 Packed Int ---------- */
    if (map != 1u) return AOT_EXIT_FALLBACK;

    /* VMOVUPS/UPD/APS/APD/DQA/DQU (0x10/11/28/29/6F/7F) */
    if (vop == 0x10u || vop == 0x11u || vop == 0x28u || vop == 0x29u || vop == 0x6Fu || vop == 0x7Fu) {
        int is_st = (vop == 0x11u || vop == 0x29u || vop == 0x7Fu);
        /* Scalar VMOVSS (pp=2) / VMOVSD (pp=3) on 0x10/0x11 with L=0 */
        if ((vop == 0x10u || vop == 0x11u) && (pp == 2u || pp == 3u) && !L) {
            int is_d = (pp == 3u);
            if (!is_st) {
                if (is_mem) {
                    if (is_d) { uint64_t t=0; if (!aot_read8(st, ctx, ea, &t)) return AOT_EXIT_FAULT; aot_set_xmm_vex(st, (int)reg, _mm_cvtsi64_si128((long long)t)); }
                    else      { uint64_t t=0; if (!aot_read4(st, ctx, ea, &t)) return AOT_EXIT_FAULT; aot_set_xmm_vex(st, (int)reg, _mm_cvtsi32_si128((int)(uint32_t)t)); }
                } else {
                    if (is_d) aot_set_xmm_vex(st, (int)reg, _mm_set_epi64x((long long)st->xmm[vvvv][1], (long long)st->xmm[rm][0]));
                    else      aot_set_xmm_vex(st, (int)reg, _mm_castps_si128(_mm_move_ss(_mm_castsi128_ps(aot_get_xmm(st, (int)vvvv)), _mm_castsi128_ps(aot_get_xmm(st, (int)rm)))));
                }
            } else {
                if (is_mem) {
                    if (is_d) { VEX_WR_CHECK(aot_write8(st, ctx, ea, st->xmm[reg][0])); }
                    else      { VEX_WR_CHECK(aot_write4(st, ctx, ea, (uint32_t)st->xmm[reg][0])); }
                } else {
                    if (is_d) aot_set_xmm_vex(st, (int)rm, _mm_set_epi64x((long long)st->xmm[vvvv][1], (long long)st->xmm[reg][0]));
                    else      aot_set_xmm_vex(st, (int)rm, _mm_castps_si128(_mm_move_ss(_mm_castsi128_ps(aot_get_xmm(st, (int)vvvv)), _mm_castsi128_ps(aot_get_xmm(st, (int)reg)))));
                }
            }
            return AOT_CONT;
        }
        /* Vector 128/256 move */
        int aligned = (vop == 0x28u || vop == 0x29u || ((vop == 0x6Fu || vop == 0x7Fu) && pp == 1u));
        if (is_mem && aligned && (ea & (L ? 31u : 15u)) != 0u) {
            st->fault_va = ea; st->fault_access = (uint32_t)is_st; st->misaligned = 1u;
            return AOT_EXIT_ALIGN;
        }
        if (!is_st) {
            if (L) { __m256i v; VEX_RD256(v); aot_set_ymm(st, (int)reg, v); }
            else   { __m128i v; VEX_RD128(v); aot_set_xmm_vex(st, (int)reg, v); }
        } else {
            if (is_mem) {
                if (L) { VEX_WR_CHECK(aot_write32v(st, ctx, ea, aot_get_ymm(st, (int)reg))); }
                else   { VEX_WR_CHECK(aot_write16v(st, ctx, ea, aot_get_xmm(st, (int)reg))); }
            } else {
                if (L) aot_set_ymm(st, (int)rm, aot_get_ymm(st, (int)reg));
                else   aot_set_xmm_vex(st, (int)rm, aot_get_xmm(st, (int)reg));
            }
        }
        return AOT_CONT;
    }

    /* VMOVD / VMOVQ (0x6E, 0x7E, 0xD6) */
    if (!L && vop == 0x6Eu && pp == 1u) {
        uint64_t v = 0;
        if (is_mem) {
            if (W) { if (!aot_read8(st, ctx, ea, &v)) return AOT_EXIT_FAULT; }
            else   { if (!aot_read4(st, ctx, ea, &v)) return AOT_EXIT_FAULT; }
        } else v = W ? st->r[rm] : (uint32_t)st->r[rm];
        aot_set_xmm_vex(st, (int)reg, _mm_cvtsi64_si128((long long)v));
        return AOT_CONT;
    }
    if (!L && vop == 0x7Eu && pp == 1u) {
        uint64_t v = W ? st->xmm[reg][0] : (uint32_t)st->xmm[reg][0];
        if (is_mem) { VEX_WR_CHECK(W ? aot_write8(st, ctx, ea, v) : aot_write4(st, ctx, ea, (uint32_t)v)); }
        else st->r[rm] = v;
        return AOT_CONT;
    }
    if (!L && vop == 0x7Eu && pp == 2u) { /* VMOVQ xmm, xmm/m64 */
        uint64_t v = 0;
        if (is_mem) { if (!aot_read8(st, ctx, ea, &v)) return AOT_EXIT_FAULT; }
        else v = st->xmm[rm][0];
        aot_set_xmm_vex(st, (int)reg, _mm_cvtsi64_si128((long long)v));
        return AOT_CONT;
    }
    if (!L && vop == 0xD6u && pp == 1u) { /* VMOVQ xmm/m64, xmm */
        uint64_t v = st->xmm[reg][0];
        if (is_mem) { VEX_WR_CHECK(aot_write8(st, ctx, ea, v)); }
        else aot_set_xmm_vex(st, (int)rm, _mm_cvtsi64_si128((long long)v));
        return AOT_CONT;
    }

    /* VMOVLPS/LPD/HLPS/HPS/HPD/LHPS/DDUP (0x12/13/16/17) */
    if (vop == 0x12u && pp == 3u) { /* VMOVDDUP */
        if (L) { __m256i v; VEX_RD256(v); aot_set_ymm(st, (int)reg, _mm256_castpd_si256(_mm256_movedup_pd(_mm256_castsi256_pd(v)))); }
        else {
            uint64_t t = 0;
            if (is_mem) { if (!aot_read8(st, ctx, ea, &t)) return AOT_EXIT_FAULT; }
            else t = st->xmm[rm][0];
            aot_set_xmm_vex(st, (int)reg, _mm_set1_epi64x((long long)t));
        }
        return AOT_CONT;
    }
    if (!L && (vop == 0x12u || vop == 0x13u || vop == 0x16u || vop == 0x17u) && (pp == 0u || pp == 1u)) {
        if (vop == 0x12u) {
            uint64_t lo = 0;
            if (is_mem) { if (!aot_read8(st, ctx, ea, &lo)) return AOT_EXIT_FAULT; }
            else lo = st->xmm[rm][1];
            aot_set_xmm_vex(st, (int)reg, _mm_set_epi64x((long long)st->xmm[vvvv][1], (long long)lo));
        } else if (vop == 0x13u && is_mem) {
            VEX_WR_CHECK(aot_write8(st, ctx, ea, st->xmm[reg][0]));
        } else if (vop == 0x16u) {
            uint64_t hi = 0;
            if (is_mem) { if (!aot_read8(st, ctx, ea, &hi)) return AOT_EXIT_FAULT; }
            else hi = st->xmm[rm][0];
            aot_set_xmm_vex(st, (int)reg, _mm_set_epi64x((long long)hi, (long long)st->xmm[vvvv][0]));
        } else if (vop == 0x17u && is_mem) {
            VEX_WR_CHECK(aot_write8(st, ctx, ea, st->xmm[reg][1]));
        } else return AOT_EXIT_FALLBACK;
        return AOT_CONT;
    }

    /* VUCOMIS/VCOMIS (0x2E/0x2F, L=0, pp=0/1) */
    if (!L && (vop == 0x2Eu || vop == 0x2Fu) && (pp == 0u || pp == 1u)) {
        int quiet = (vop == 0x2Eu), xm = 0;
        if (pp == 1u) {
            uint64_t bb = 0;
            if (is_mem) { if (!aot_read8(st, ctx, ea, &bb)) return AOT_EXIT_FAULT; }
            else bb = st->xmm[rm][0];
            double fa, fb; __builtin_memcpy(&fa, &st->xmm[reg][0], 8); __builtin_memcpy(&fb, &bb, 8);
            aot_ucomi_f64(fa, fb, quiet, &st->rflags, &st->mxcsr, &xm);
        } else {
            uint64_t bb64 = 0;
            if (is_mem) { if (!aot_read4(st, ctx, ea, &bb64)) return AOT_EXIT_FAULT; }
            else bb64 = (uint32_t)st->xmm[rm][0];
            float fa, fb; uint32_t ba = (uint32_t)st->xmm[reg][0], bb = (uint32_t)bb64;
            __builtin_memcpy(&fa, &ba, 4); __builtin_memcpy(&fb, &bb, 4);
            aot_ucomi_f32(fa, fb, quiet, &st->rflags, &st->mxcsr, &xm);
        }
        return xm ? AOT_EXIT_FALLBACK : AOT_CONT;
    }

    /* Scalar FP Arith & Convert (L=0, pp=2/3) */
    if (!L && (pp == 2u || pp == 3u) &&
        (vop == 0x51u || vop == 0x58u || vop == 0x59u || vop == 0x5Cu || vop == 0x5Du || vop == 0x5Eu || vop == 0x5Fu ||
         vop == 0x2Au || vop == 0x2Cu || vop == 0x2Du || vop == 0x5Au || vop == 0xC2u)) {
        VEX_MXCSR_OK();
        int is_d = (pp == 3u);
        if (vop == 0x2Au) { /* VCVTSI2SS/SD */
            uint64_t iv = 0;
            if (is_mem) {
                if (W) { if (!aot_read8(st, ctx, ea, &iv)) return AOT_EXIT_FAULT; }
                else   { if (!aot_read4(st, ctx, ea, &iv)) return AOT_EXIT_FAULT; }
            } else iv = st->r[rm];
            if (is_d) {
                __m128d a = _mm_castsi128_pd(aot_get_xmm(st, (int)vvvv));
                aot_set_xmm_vex(st, (int)reg, _mm_castpd_si128(W ? _mm_cvtsi64_sd(a, (long long)iv) : _mm_cvtsi32_sd(a, (int)(uint32_t)iv)));
            } else {
                __m128 a = _mm_castsi128_ps(aot_get_xmm(st, (int)vvvv));
                aot_set_xmm_vex(st, (int)reg, _mm_castps_si128(W ? _mm_cvtsi64_ss(a, (long long)iv) : _mm_cvtsi32_ss(a, (int)(uint32_t)iv)));
            }
            return AOT_CONT;
        }
        if (vop == 0x2Cu || vop == 0x2Du) { /* VCVTT/CVT SS/SD -> SI */
            int trunc = (vop == 0x2Cu);
            if (is_d) {
                __m128d s;
                if (is_mem) { uint64_t t=0; if (!aot_read8(st, ctx, ea, &t)) return AOT_EXIT_FAULT; s = _mm_castsi128_pd(_mm_cvtsi64_si128((long long)t)); }
                else s = _mm_castsi128_pd(aot_get_xmm(st, (int)rm));
                if (W) st->r[reg] = (uint64_t)(trunc ? _mm_cvttsd_si64(s) : _mm_cvtsd_si64(s));
                else   st->r[reg] = (uint32_t)(trunc ? _mm_cvttsd_si32(s) : _mm_cvtsd_si32(s));
            } else {
                __m128 s;
                if (is_mem) { uint64_t t=0; if (!aot_read4(st, ctx, ea, &t)) return AOT_EXIT_FAULT; s = _mm_castsi128_ps(_mm_cvtsi32_si128((int)(uint32_t)t)); }
                else s = _mm_castsi128_ps(aot_get_xmm(st, (int)rm));
                if (W) st->r[reg] = (uint64_t)(trunc ? _mm_cvttss_si64(s) : _mm_cvtss_si64(s));
                else   st->r[reg] = (uint32_t)(trunc ? _mm_cvttss_si32(s) : _mm_cvtss_si32(s));
            }
            return AOT_CONT;
        }
        if (vop == 0x5Au) { /* VCVTSD2SS / VCVTSS2SD */
            if (is_d) {
                __m128d s;
                if (is_mem) { uint64_t t=0; if (!aot_read8(st, ctx, ea, &t)) return AOT_EXIT_FAULT; s = _mm_castsi128_pd(_mm_cvtsi64_si128((long long)t)); }
                else s = _mm_castsi128_pd(aot_get_xmm(st, (int)rm));
                aot_set_xmm_vex(st, (int)reg, _mm_castps_si128(_mm_cvtsd_ss(_mm_castsi128_ps(aot_get_xmm(st, (int)vvvv)), s)));
            } else {
                __m128 s;
                if (is_mem) { uint64_t t=0; if (!aot_read4(st, ctx, ea, &t)) return AOT_EXIT_FAULT; s = _mm_castsi128_ps(_mm_cvtsi32_si128((int)(uint32_t)t)); }
                else s = _mm_castsi128_ps(aot_get_xmm(st, (int)rm));
                aot_set_xmm_vex(st, (int)reg, _mm_castpd_si128(_mm_cvtss_sd(_mm_castsi128_pd(aot_get_xmm(st, (int)vvvv)), s)));
            }
            return AOT_CONT;
        }
        if (is_d) {
            __m128d a = _mm_castsi128_pd(aot_get_xmm(st, (int)vvvv)), b, r;
            if (is_mem) { uint64_t t=0; if (!aot_read8(st, ctx, ea, &t)) return AOT_EXIT_FAULT; b = _mm_castsi128_pd(_mm_cvtsi64_si128((long long)t)); }
            else b = _mm_castsi128_pd(aot_get_xmm(st, (int)rm));
            switch (vop) {
                case 0x58u: r = _mm_add_sd(a, b); break; case 0x5Cu: r = _mm_sub_sd(a, b); break;
                case 0x59u: r = _mm_mul_sd(a, b); break; case 0x5Eu: r = _mm_div_sd(a, b); break;
                case 0x51u: r = _mm_sqrt_sd(a, b); break; case 0x5Du: r = _mm_min_sd(a, b); break;
                case 0x5Fu: r = _mm_max_sd(a, b); break;
                case 0xC2u: {
                    switch (imm8 & 31u) {
                        case 0: r = _mm_cmp_sd(a, b, 0); break; case 1: r = _mm_cmp_sd(a, b, 1); break;
                        case 2: r = _mm_cmp_sd(a, b, 2); break; case 3: r = _mm_cmp_sd(a, b, 3); break;
                        case 4: r = _mm_cmp_sd(a, b, 4); break; case 5: r = _mm_cmp_sd(a, b, 5); break;
                        case 6: r = _mm_cmp_sd(a, b, 6); break; case 7: r = _mm_cmp_sd(a, b, 7); break;
                        default: return AOT_EXIT_FALLBACK;
                    }
                    break;
                }
                default: return AOT_EXIT_FALLBACK;
            }
            aot_set_xmm_vex(st, (int)reg, _mm_castpd_si128(r));
        } else {
            __m128 a = _mm_castsi128_ps(aot_get_xmm(st, (int)vvvv)), b, r;
            if (is_mem) { uint64_t t=0; if (!aot_read4(st, ctx, ea, &t)) return AOT_EXIT_FAULT; b = _mm_castsi128_ps(_mm_cvtsi32_si128((int)(uint32_t)t)); }
            else b = _mm_castsi128_ps(aot_get_xmm(st, (int)rm));
            switch (vop) {
                case 0x58u: r = _mm_add_ss(a, b); break; case 0x5Cu: r = _mm_sub_ss(a, b); break;
                case 0x59u: r = _mm_mul_ss(a, b); break; case 0x5Eu: r = _mm_div_ss(a, b); break;
                case 0x51u: r = _mm_move_ss(a, _mm_sqrt_ss(b)); break; case 0x5Du: r = _mm_min_ss(a, b); break;
                case 0x5Fu: r = _mm_max_ss(a, b); break;
                case 0xC2u: {
                    switch (imm8 & 31u) {
                        case 0: r = _mm_cmp_ss(a, b, 0); break; case 1: r = _mm_cmp_ss(a, b, 1); break;
                        case 2: r = _mm_cmp_ss(a, b, 2); break; case 3: r = _mm_cmp_ss(a, b, 3); break;
                        case 4: r = _mm_cmp_ss(a, b, 4); break; case 5: r = _mm_cmp_ss(a, b, 5); break;
                        case 6: r = _mm_cmp_ss(a, b, 6); break; case 7: r = _mm_cmp_ss(a, b, 7); break;
                        default: return AOT_EXIT_FALLBACK;
                    }
                    break;
                }
                default: return AOT_EXIT_FALLBACK;
            }
            aot_set_xmm_vex(st, (int)reg, _mm_castps_si128(r));
        }
        return AOT_CONT;
    }

    /* VPMOVMSKB / VMOVMSKPS / VMOVMSKPD */
    if (vop == 0xD7u && pp == 1u && !is_mem) {
        st->r[reg] = (uint32_t)(L ? _mm256_movemask_epi8(aot_get_ymm(st, (int)rm)) : _mm_movemask_epi8(aot_get_xmm(st, (int)rm)));
        return AOT_CONT;
    }
    if (vop == 0x50u && (pp == 0u || pp == 1u) && !is_mem) {
        int m = (pp == 1u)
            ? (L ? _mm256_movemask_pd(_mm256_castsi256_pd(aot_get_ymm(st, (int)rm))) : _mm_movemask_pd(_mm_castsi128_pd(aot_get_xmm(st, (int)rm))))
            : (L ? _mm256_movemask_ps(_mm256_castsi256_ps(aot_get_ymm(st, (int)rm))) : _mm_movemask_ps(_mm_castsi128_ps(aot_get_xmm(st, (int)rm))));
        st->r[reg] = (uint32_t)m;
        return AOT_CONT;
    }

    /* VPSHUFD / VPSHUFLW / VPSHUFHW (0x70) */
    if (vop == 0x70u && (pp == 1u || pp == 2u || pp == 3u)) {
        if (L) {
            __m256i b; VEX_RD256(b);
            uint8_t src[32], dst[32]; _mm256_storeu_si256((__m256i *)src, b);
            for (int lane = 0; lane < 2; lane++) {
                if (pp == 1u) {
                    uint32_t *s32 = (uint32_t *)(src + lane * 16), *d32 = (uint32_t *)(dst + lane * 16);
                    for (int i = 0; i < 4; i++) d32[i] = s32[(imm8 >> (i * 2)) & 3u];
                } else if (pp == 3u) {
                    uint16_t *s16 = (uint16_t *)(src + lane * 16), *d16 = (uint16_t *)(dst + lane * 16);
                    for (int i = 0; i < 4; i++) d16[i] = s16[(imm8 >> (i * 2)) & 3u];
                    for (int i = 4; i < 8; i++) d16[i] = s16[i];
                } else {
                    uint16_t *s16 = (uint16_t *)(src + lane * 16), *d16 = (uint16_t *)(dst + lane * 16);
                    for (int i = 0; i < 4; i++) d16[i] = s16[i];
                    for (int i = 0; i < 4; i++) d16[4 + i] = s16[4 + ((imm8 >> (i * 2)) & 3u)];
                }
            }
            aot_set_ymm(st, (int)reg, _mm256_loadu_si256((const __m256i *)dst));
        } else {
            __m128i b; VEX_RD128(b);
            uint8_t src[16], dst[16]; _mm_storeu_si128((__m128i *)src, b);
            if (pp == 1u) {
                uint32_t *s32 = (uint32_t *)src, *d32 = (uint32_t *)dst;
                for (int i = 0; i < 4; i++) d32[i] = s32[(imm8 >> (i * 2)) & 3u];
            } else if (pp == 3u) {
                uint16_t *s16 = (uint16_t *)src, *d16 = (uint16_t *)dst;
                for (int i = 0; i < 4; i++) d16[i] = s16[(imm8 >> (i * 2)) & 3u];
                for (int i = 4; i < 8; i++) d16[i] = s16[i];
            } else {
                uint16_t *s16 = (uint16_t *)src, *d16 = (uint16_t *)dst;
                for (int i = 0; i < 4; i++) d16[i] = s16[i];
                for (int i = 0; i < 4; i++) d16[4 + i] = s16[4 + ((imm8 >> (i * 2)) & 3u)];
            }
            aot_set_xmm_vex(st, (int)reg, _mm_loadu_si128((const __m128i *)dst));
        }
        return AOT_CONT;
    }

    /* VEX shift-imm (0x71/0x72/0x73, pp=1, !is_mem, dst=vvvv, src=rm) */
    if ((vop == 0x71u || vop == 0x72u || vop == 0x73u) && pp == 1u && !is_mem) {
        if (L) {
            __m256i a = aot_get_ymm(st, (int)rm), r;
            if (vop == 0x73u && (sub3 == 3u || sub3 == 7u)) {
                uint8_t sa[32], out[32]; __builtin_memset(out, 0, 32);
                _mm256_storeu_si256((__m256i *)sa, a);
                if (imm8 < 16u) {
                    for (int lane = 0; lane < 2; lane++) {
                        if (sub3 == 3u) __builtin_memcpy(out + lane * 16, sa + lane * 16 + imm8, 16u - imm8);
                        else            __builtin_memcpy(out + lane * 16 + imm8, sa + lane * 16, 16u - imm8);
                    }
                }
                r = _mm256_loadu_si256((const __m256i *)out);
            } else {
                __m128i cnt = _mm_cvtsi32_si128((int)imm8);
                if (vop == 0x71u) r = (sub3 == 2u) ? _mm256_srl_epi16(a, cnt) : (sub3 == 4u) ? _mm256_sra_epi16(a, cnt) : _mm256_sll_epi16(a, cnt);
                else if (vop == 0x72u) r = (sub3 == 2u) ? _mm256_srl_epi32(a, cnt) : (sub3 == 4u) ? _mm256_sra_epi32(a, cnt) : _mm256_sll_epi32(a, cnt);
                else r = (sub3 == 2u) ? _mm256_srl_epi64(a, cnt) : _mm256_sll_epi64(a, cnt);
            }
            aot_set_ymm(st, (int)vvvv, r);
        } else {
            __m128i a = aot_get_xmm(st, (int)rm), r;
            if (vop == 0x73u && (sub3 == 3u || sub3 == 7u)) {
                uint8_t sa[16], out[16]; __builtin_memset(out, 0, 16);
                _mm_storeu_si128((__m128i *)sa, a);
                if (imm8 < 16u) {
                    if (sub3 == 3u) __builtin_memcpy(out, sa + imm8, 16u - imm8);
                    else            __builtin_memcpy(out + imm8, sa, 16u - imm8);
                }
                r = _mm_loadu_si128((const __m128i *)out);
            } else {
                __m128i cnt = _mm_cvtsi32_si128((int)imm8);
                if (vop == 0x71u) r = (sub3 == 2u) ? _mm_srl_epi16(a, cnt) : (sub3 == 4u) ? _mm_sra_epi16(a, cnt) : _mm_sll_epi16(a, cnt);
                else if (vop == 0x72u) r = (sub3 == 2u) ? _mm_srl_epi32(a, cnt) : (sub3 == 4u) ? _mm_sra_epi32(a, cnt) : _mm_sll_epi32(a, cnt);
                else r = (sub3 == 2u) ? _mm_srl_epi64(a, cnt) : _mm_sll_epi64(a, cnt);
            }
            aot_set_xmm_vex(st, (int)vvvv, r);
        }
        return AOT_CONT;
    }

    /* Vector 128/256 Logic + Packed FP + Packed Integer ALU */
    if ((pp == 0u || pp == 1u) && (vop == 0x51u || vop == 0x58u || vop == 0x59u || vop == 0x5Cu || vop == 0x5Du || vop == 0x5Eu || vop == 0x5Fu)) {
        VEX_MXCSR_OK();
    }
    if (L) {
        __m256i a = aot_get_ymm(st, (int)vvvv), b, r;
        VEX_RD256(b);
        if ((pp <= 1u && vop == 0x54u) || (pp == 1u && vop == 0xDBu)) r = _mm256_and_si256(a, b);
        else if ((pp <= 1u && vop == 0x55u) || (pp == 1u && vop == 0xDFu)) r = _mm256_andnot_si256(a, b);
        else if ((pp <= 1u && vop == 0x56u) || (pp == 1u && vop == 0xEBu)) r = _mm256_or_si256(a, b);
        else if ((pp <= 1u && vop == 0x57u) || (pp == 1u && vop == 0xEFu)) r = _mm256_xor_si256(a, b);
        else if (pp == 0u) {
            __m256 af = _mm256_castsi256_ps(a), bf = _mm256_castsi256_ps(b), rf;
            switch (vop) {
                case 0x51u: rf = _mm256_sqrt_ps(bf); break; case 0x58u: rf = _mm256_add_ps(af, bf); break;
                case 0x59u: rf = _mm256_mul_ps(af, bf); break; case 0x5Cu: rf = _mm256_sub_ps(af, bf); break;
                case 0x5Du: rf = _mm256_min_ps(af, bf); break; case 0x5Eu: rf = _mm256_div_ps(af, bf); break;
                case 0x5Fu: rf = _mm256_max_ps(af, bf); break; default: return AOT_EXIT_FALLBACK;
            }
            r = _mm256_castps_si256(rf);
        } else if (pp == 1u) {
            switch (vop) {
                case 0x51u: r = _mm256_castpd_si256(_mm256_sqrt_pd(_mm256_castsi256_pd(b))); break;
                case 0x58u: r = _mm256_castpd_si256(_mm256_add_pd(_mm256_castsi256_pd(a), _mm256_castsi256_pd(b))); break;
                case 0x59u: r = _mm256_castpd_si256(_mm256_mul_pd(_mm256_castsi256_pd(a), _mm256_castsi256_pd(b))); break;
                case 0x5Cu: r = _mm256_castpd_si256(_mm256_sub_pd(_mm256_castsi256_pd(a), _mm256_castsi256_pd(b))); break;
                case 0x5Du: r = _mm256_castpd_si256(_mm256_min_pd(_mm256_castsi256_pd(a), _mm256_castsi256_pd(b))); break;
                case 0x5Eu: r = _mm256_castpd_si256(_mm256_div_pd(_mm256_castsi256_pd(a), _mm256_castsi256_pd(b))); break;
                case 0x5Fu: r = _mm256_castpd_si256(_mm256_max_pd(_mm256_castsi256_pd(a), _mm256_castsi256_pd(b))); break;
                case 0x60u: r = _mm256_unpacklo_epi8(a, b); break;  case 0x61u: r = _mm256_unpacklo_epi16(a, b); break;
                case 0x62u: r = _mm256_unpacklo_epi32(a, b); break; case 0x63u: r = _mm256_packs_epi16(a, b); break;
                case 0x64u: r = _mm256_cmpgt_epi8(a, b); break;     case 0x65u: r = _mm256_cmpgt_epi16(a, b); break;
                case 0x66u: r = _mm256_cmpgt_epi32(a, b); break;    case 0x67u: r = _mm256_packus_epi16(a, b); break;
                case 0x68u: r = _mm256_unpackhi_epi8(a, b); break;  case 0x69u: r = _mm256_unpackhi_epi16(a, b); break;
                case 0x6Au: r = _mm256_unpackhi_epi32(a, b); break; case 0x6Bu: r = _mm256_packs_epi32(a, b); break;
                case 0x6Cu: r = _mm256_unpacklo_epi64(a, b); break; case 0x6Du: r = _mm256_unpackhi_epi64(a, b); break;
                case 0x74u: r = _mm256_cmpeq_epi8(a, b); break;     case 0x75u: r = _mm256_cmpeq_epi16(a, b); break;
                case 0x76u: r = _mm256_cmpeq_epi32(a, b); break;    case 0xD4u: r = _mm256_add_epi64(a, b); break;
                case 0xDAu: r = _mm256_min_epu8(a, b); break;       case 0xDEu: r = _mm256_max_epu8(a, b); break;
                case 0xEAu: r = _mm256_min_epi16(a, b); break;      case 0xEEu: r = _mm256_max_epi16(a, b); break;
                case 0xF8u: r = _mm256_sub_epi8(a, b); break;       case 0xF9u: r = _mm256_sub_epi16(a, b); break;
                case 0xFAu: r = _mm256_sub_epi32(a, b); break;      case 0xFBu: r = _mm256_sub_epi64(a, b); break;
                case 0xFCu: r = _mm256_add_epi8(a, b); break;       case 0xFDu: r = _mm256_add_epi16(a, b); break;
                case 0xFEu: r = _mm256_add_epi32(a, b); break;      default: return AOT_EXIT_FALLBACK;
            }
        } else return AOT_EXIT_FALLBACK;
        aot_set_ymm(st, (int)reg, r);
        return AOT_CONT;
    } else {
        __m128i a = aot_get_xmm(st, (int)vvvv), b, r;
        VEX_RD128(b);
        if ((pp <= 1u && vop == 0x54u) || (pp == 1u && vop == 0xDBu)) r = _mm_and_si128(a, b);
        else if ((pp <= 1u && vop == 0x55u) || (pp == 1u && vop == 0xDFu)) r = _mm_andnot_si128(a, b);
        else if ((pp <= 1u && vop == 0x56u) || (pp == 1u && vop == 0xEBu)) r = _mm_or_si128(a, b);
        else if ((pp <= 1u && vop == 0x57u) || (pp == 1u && vop == 0xEFu)) r = _mm_xor_si128(a, b);
        else if (pp == 0u) {
            __m128 af = _mm_castsi128_ps(a), bf = _mm_castsi128_ps(b), rf;
            switch (vop) {
                case 0x51u: rf = _mm_sqrt_ps(bf); break; case 0x58u: rf = _mm_add_ps(af, bf); break;
                case 0x59u: rf = _mm_mul_ps(af, bf); break; case 0x5Cu: rf = _mm_sub_ps(af, bf); break;
                case 0x5Du: rf = _mm_min_ps(af, bf); break; case 0x5Eu: rf = _mm_div_ps(af, bf); break;
                case 0x5Fu: rf = _mm_max_ps(af, bf); break; default: return AOT_EXIT_FALLBACK;
            }
            r = _mm_castps_si128(rf);
        } else if (pp == 1u) {
            switch (vop) {
                case 0x51u: r = _mm_castpd_si128(_mm_sqrt_pd(_mm_castsi128_pd(b))); break;
                case 0x58u: r = _mm_castpd_si128(_mm_add_pd(_mm_castsi128_pd(a), _mm_castsi128_pd(b))); break;
                case 0x59u: r = _mm_castpd_si128(_mm_mul_pd(_mm_castsi128_pd(a), _mm_castsi128_pd(b))); break;
                case 0x5Cu: r = _mm_castpd_si128(_mm_sub_pd(_mm_castsi128_pd(a), _mm_castsi128_pd(b))); break;
                case 0x5Du: r = _mm_castpd_si128(_mm_min_pd(_mm_castsi128_pd(a), _mm_castsi128_pd(b))); break;
                case 0x5Eu: r = _mm_castpd_si128(_mm_div_pd(_mm_castsi128_pd(a), _mm_castsi128_pd(b))); break;
                case 0x5Fu: r = _mm_castpd_si128(_mm_max_pd(_mm_castsi128_pd(a), _mm_castsi128_pd(b))); break;
                case 0x60u: r = _mm_unpacklo_epi8(a, b); break;  case 0x61u: r = _mm_unpacklo_epi16(a, b); break;
                case 0x62u: r = _mm_unpacklo_epi32(a, b); break; case 0x63u: r = _mm_packs_epi16(a, b); break;
                case 0x64u: r = _mm_cmpgt_epi8(a, b); break;     case 0x65u: r = _mm_cmpgt_epi16(a, b); break;
                case 0x66u: r = _mm_cmpgt_epi32(a, b); break;    case 0x67u: r = _mm_packus_epi16(a, b); break;
                case 0x68u: r = _mm_unpackhi_epi8(a, b); break;  case 0x69u: r = _mm_unpackhi_epi16(a, b); break;
                case 0x6Au: r = _mm_unpackhi_epi32(a, b); break; case 0x6Bu: r = _mm_packs_epi32(a, b); break;
                case 0x6Cu: r = _mm_unpacklo_epi64(a, b); break; case 0x6Du: r = _mm_unpackhi_epi64(a, b); break;
                case 0x74u: r = _mm_cmpeq_epi8(a, b); break;     case 0x75u: r = _mm_cmpeq_epi16(a, b); break;
                case 0x76u: r = _mm_cmpeq_epi32(a, b); break;    case 0xD4u: r = _mm_add_epi64(a, b); break;
                case 0xDAu: r = _mm_min_epu8(a, b); break;       case 0xDEu: r = _mm_max_epu8(a, b); break;
                case 0xEAu: r = _mm_min_epi16(a, b); break;      case 0xEEu: r = _mm_max_epi16(a, b); break;
                case 0xF8u: r = _mm_sub_epi8(a, b); break;       case 0xF9u: r = _mm_sub_epi16(a, b); break;
                case 0xFAu: r = _mm_sub_epi32(a, b); break;      case 0xFBu: r = _mm_sub_epi64(a, b); break;
                case 0xFCu: r = _mm_add_epi8(a, b); break;       case 0xFDu: r = _mm_add_epi16(a, b); break;
                case 0xFEu: r = _mm_add_epi32(a, b); break;      default: return AOT_EXIT_FALLBACK;
            }
        } else return AOT_EXIT_FALLBACK;
        aot_set_xmm_vex(st, (int)reg, r);
        return AOT_CONT;
    }
    #undef VEX_RD128
    #undef VEX_RD256
    #undef VEX_WR_CHECK
    #undef VEX_MXCSR_OK
}

/* ---------- Strict W^X Slab Allocator & Shared Stubs ---------- */

static void *aot_dynjit_get_or_compile_ex(AotState *st, AotCtx *ctx, uint64_t pc, uint64_t frame, int allow_flush);
static int aot_dynjit_run_trampoline(AotState *st, AotCtx *ctx, uint64_t code_addr, uint32_t entry_id);
static __forceinline void *dyn_tab_lookup(DynVcpuState *dv, uint64_t pa, uint32_t fg);
static __forceinline uint32_t dyn_make_fg(uint32_t pg, uint32_t v3, uint8_t ro) {
    return (__atomic_load_n(&g_frame_gen[pg], __ATOMIC_ACQUIRE) << 2) | ((v3 & 1u) << 1) | ((uint32_t)ro & 1u);
}

static __forceinline void dyn_tab_put_one(DynShared *ds, uint64_t pa, uint32_t fg, void *code) {
    if (!ds->tab) return;
    uint32_t s = dyn_tab_set(pa);
    DynBlockEnt *way = ds->tab + ((size_t)s * DYN_TAB_WAYS);
    DynTabStripe *ts = &g_dyn_tab_stripes[s & DYN_TAB_STRIPE_MASK];
    dyn_lock(&ts->lock);
    uint32_t seq = __atomic_load_n(&ts->seq, __ATOMIC_RELAXED);
    __atomic_store_n(&ts->seq, seq + 1u, __ATOMIC_RELEASE);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    int empty = -1, found = -1;
    for (uint32_t i = 0; i < DYN_TAB_WAYS; i++) {
        if (way[i].pa == pa && (way[i].frame_gen & 3u) == (fg & 3u)) {
            found = (int)i;
            break;
        }
        if (empty < 0) {
            if (way[i].code == NULL) empty = (int)i;
            else {
                uint64_t wpg64 = way[i].pa >> 12;
                if (wpg64 >= (uint64_t)g_registry_pages ||
                    (way[i].frame_gen >> 2) != __atomic_load_n(&g_frame_gen[(uint32_t)wpg64], __ATOMIC_RELAXED))
                    empty = (int)i;
            }
        }
    }
    uint32_t slot = (found >= 0) ? (uint32_t)found : ((empty >= 0) ? (uint32_t)empty : ((ts->rr_way++) & (DYN_TAB_WAYS - 1u)));
    __atomic_store_n(&way[slot].pa, pa, __ATOMIC_RELAXED);
    __atomic_store_n(&way[slot].frame_gen, fg, __ATOMIC_RELAXED);
    __atomic_store_n(&way[slot].code, code, __ATOMIC_RELAXED);
    dyn_bloom_mark(pa);
    __atomic_store_n(&ts->seq, seq + 2u, __ATOMIC_RELEASE);
    dyn_unlock(&ts->lock);
}

static void dyn_publish_partials(DynVcpuState *dv, uint32_t seal_limit) {
    if (dv->n_partial == 0u) return;
    DynShared *ds = &g_dyn_shared;
    if (!ds->tab) { dv->n_partial = 0u; return; }
    uint32_t keep = 0u;
    for (uint32_t i = 0u; i < dv->n_partial; i++) {
        DynPartialEnt pe = dv->partial[i];
        uint32_t pe_end_page = (pe.end_off + 4095u) & ~4095u;
        if (seal_limit == UINT32_MAX || pe_end_page <= seal_limit) {
            dyn_tab_put_one(ds, pe.pa, pe.fg, pe.code);
        } else {
            dv->partial[keep++] = pe;
        }
    }
    dv->n_partial = keep;
}

/* Publish permanently-RX pages immediately after sealing:
 * - Always publishes when tail page_rem < 2304u (zero extra RAM; dyn_ensure_slab_rw would skip it anyway).
 * - Under active multi-vCPU parallel compilation (or when another vCPU is waiting on this in-flight trace),
 *   advances dv->pos = dv->slab_rx_end (preventing any future RW reopen, preserving strict W^X) and publishes
 *   immediately to ds->tab so sibling vCPUs reuse the trace without duplicate compiles or RX->RW IPI shootdowns!
 * - Single-threaded workloads (1c or single-threaded 4c npm) retain tight page packing with zero bloat. */
static void dyn_publish_after_seal(DynVcpuState *dv, uint32_t new_pos) {
    DynShared *ds = &g_dyn_shared;
    uint32_t next_aligned = (new_pos + 15u) & ~15u;
    uint32_t page_rem = (next_aligned < dv->slab_rx_end) ? (dv->slab_rx_end - next_aligned) : 0u;
    int seal_tail_now = (page_rem < 2304u);
    if (!seal_tail_now && __atomic_load_n(&ds->n_vcpus_inited, __ATOMIC_RELAXED) > 1u) {
        if (dv->inflight_waiters && __atomic_load_n(dv->inflight_waiters, __ATOMIC_ACQUIRE) != 0u) {
            seal_tail_now = 1;
        } else if (dv->par_burst > 1u) {
            dv->par_burst--;
            seal_tail_now = 1;
        } else {
            uint64_t other_sum = 0ULL;
            uint32_t nv = __atomic_load_n(&ds->n_vcpus_inited, __ATOMIC_RELAXED);
            if (nv > AOT_MAX_VCPUS) nv = AOT_MAX_VCPUS;
            for (uint32_t i = 0u; i < nv; i++) {
                if (&g_dyn_vcpus[i] != dv)
                    other_sum += __atomic_load_n(&g_dyn_vcpus[i].stat_compiles, __ATOMIC_RELAXED);
            }
            if (other_sum != dv->last_other_compiles) {
                dv->last_other_compiles = other_sum;
                dv->par_burst = 32u;
                seal_tail_now = 1;
            } else {
                dv->par_burst = 0u;
            }
        }
    }
    if (seal_tail_now) {
        if (dv->pos < dv->slab_rx_end) dv->pos = dv->slab_rx_end;
        dyn_publish_partials(dv, dv->slab_rx_end);
    } else {
        dyn_publish_partials(dv, new_pos & ~4095u);
    }
}

static __attribute__((noinline)) int dyn_commit_vcpu_links_slow(DynVcpuState *dv, uint32_t need_bytes) {
    uint32_t max_bytes = DYN_MAX_LINKS * (uint32_t)sizeof(DynLinkSlot);
    if (need_bytes > max_bytes) need_bytes = max_bytes;
    if (need_bytes > dv->links_committed) {
        if (!g_dyn_valloc((uint8_t *)dv->links + dv->links_committed, need_bytes - dv->links_committed, DYN_MEM_COMMIT, DYN_PAGE_READWRITE))
            return 0;
        dv->links_committed = need_bytes;
    }
    return 1;
}

static __forceinline int dyn_ensure_vcpu_links(DynVcpuState *dv) {
    if (__builtin_expect(dv->links == NULL, 0)) return 0;
    uint32_t need_slots = __atomic_load_n(&g_dyn_shared.link_pos, __ATOMIC_ACQUIRE);
    if (need_slots > DYN_MAX_LINKS) need_slots = DYN_MAX_LINKS;
    uint32_t need_bytes = (need_slots * (uint32_t)sizeof(DynLinkSlot) + 65535u) & ~65535u;
    if (__builtin_expect(dv->links_committed >= need_bytes, 1)) return 1;
    return dyn_commit_vcpu_links_slow(dv, need_bytes);
}

static int dyn_alloc_link_slot(DynVcpuState *dv, uint32_t *out_idx) {
    if (!dv->links) return 0;
    if (dv->link_cur >= dv->link_end) {
        uint32_t base = __atomic_fetch_add(&g_dyn_shared.link_pos, DYN_LINK_BATCH, __ATOMIC_ACQ_REL);
        if (base >= DYN_MAX_LINKS) {
            __atomic_store_n(&g_dyn_shared.link_pos, DYN_MAX_LINKS, __ATOMIC_RELEASE);
            return 0;
        }
        uint32_t end = base + DYN_LINK_BATCH;
        if (end > DYN_MAX_LINKS) end = DYN_MAX_LINKS;
        if (!dyn_ensure_vcpu_links(dv)) return 0;
        dv->link_cur = base;
        dv->link_end = end;
    }
    *out_idx = dv->link_cur++;
    return 1;
}

static __attribute__((noinline)) void dyn_sync_vcpu_epoch(AotCtx *ctx, DynVcpuState *dv, uint32_t cur_ce) {
    dv->seen_epoch = cur_ce;
    ctx->last_dyn_epoch = cur_ce;
    dv->slab_start = 0u;
    dv->slab_rx_end = 0u;
    dv->pos = 0u;
    dv->rw_page_start = 0u;
    dv->rw_page_len = 0u;
    dv->n_partial = 0u;
    dv->par_burst = 0u;
    dv->link_cur = 0u;
    dv->link_end = 0u;
    dv->active_rx = 1u;
    if (dv->links && dv->links_committed) aot_zero_fast(dv->links, dv->links_committed);
    aot_zero_fast(ctx->pc_cache, sizeof(ctx->pc_cache));
    aot_bump_exec_gen(ctx);
    aot_bump_ro_gen(ctx);
}

static int dyn_any_vcpu_active(void) {
    for (uint32_t i = 0u; i < AOT_MAX_VCPUS; i++) {
        if (__atomic_load_n(&g_dyn_vcpus[i].active_exec, __ATOMIC_ACQUIRE) != 0u ||
            __atomic_load_n(&g_dyn_vcpus[i].active_compile, __ATOMIC_ACQUIRE) != 0u)
            return 1;
    }
    return 0;
}

static void dyn_try_quiescent_flush(void) {
    DynShared *ds = &g_dyn_shared;
    if (!ds->inited) return;
    if (dyn_any_vcpu_active()) return;
    dyn_lock(&ds->compile_lock);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (__atomic_load_n(&ds->flush_requested, __ATOMIC_ACQUIRE) != 0u && !dyn_any_vcpu_active()) {
        for (uint32_t i = 0u; i < DYN_TAB_STRIPES; i++) {
            dyn_lock(&g_dyn_tab_stripes[i].lock);
            uint32_t s = __atomic_load_n(&g_dyn_tab_stripes[i].seq, __ATOMIC_RELAXED);
            __atomic_store_n(&g_dyn_tab_stripes[i].seq, s + 1u, __ATOMIC_RELEASE);
        }
        __atomic_thread_fence(__ATOMIC_RELEASE);
        if (ds->tab) aot_zero_fast(ds->tab, (size_t)DYN_TAB_SETS * DYN_TAB_WAYS * sizeof(DynBlockEnt));
        if (g_page_off_bloom) aot_zero_fast(g_page_off_bloom, (size_t)g_registry_pages * sizeof(*g_page_off_bloom));
        for (uint32_t i = 0u; i < DYN_TAB_STRIPES; i++) {
            uint32_t s = __atomic_load_n(&g_dyn_tab_stripes[i].seq, __ATOMIC_RELAXED);
            __atomic_store_n(&g_dyn_tab_stripes[i].seq, s + 1u, __ATOMIC_RELEASE);
            dyn_unlock(&g_dyn_tab_stripes[i].lock);
        }
        ds->next_slab_off = DYN_SLAB_BYTES;
        __atomic_store_n(&ds->link_pos, 0u, __ATOMIC_RELEASE);
        ds->stat_flushes++;
        __atomic_add_fetch(&ds->cache_epoch, 1u, __ATOMIC_ACQ_REL);
        __atomic_store_n(&ds->flush_requested, 0u, __ATOMIC_RELEASE);
    }
    dyn_unlock(&ds->compile_lock);
}

static __forceinline void dyn_sync_vcpu_on_entry(AotCtx *ctx) {
    DynShared *ds = &g_dyn_shared;
    if (!ds->inited) return;
    if (__builtin_expect(__atomic_load_n(&ds->flush_requested, __ATOMIC_ACQUIRE) != 0u, 0))
        dyn_try_quiescent_flush();
    uint32_t cur_ce = __atomic_load_n(&ds->cache_epoch, __ATOMIC_ACQUIRE);
    if (__builtin_expect(ctx->last_dyn_epoch != cur_ce, 0)) {
        for (uint32_t i = 0u; i < AOT_MAX_VCPUS; i++) {
            if (g_dyn_vcpus[i].inited && g_ctxs + i == ctx) {
                dyn_sync_vcpu_epoch(ctx, &g_dyn_vcpus[i], cur_ce);
                return;
            }
        }
        ctx->last_dyn_epoch = cur_ce;
        aot_zero_fast(ctx->pc_cache, sizeof(ctx->pc_cache));
        aot_bump_exec_gen(ctx);
        aot_bump_ro_gen(ctx);
    }
}

static int dyn_verify_cross_page(AotState *st, AotCtx *ctx, uint64_t next_page_va, uint64_t exp_fg_pg) {
    /* exp_fg_pg packs ((uint64_t)fg << 32) | (frame >> 12): the page number, never the
     * 64-bit byte frame, so no address bit is lost in the cold-trampoline handoff. */
    uint32_t exp_pg = (uint32_t)exp_fg_pg;
    uint32_t exp_fg = (uint32_t)(exp_fg_pg >> 32);
    uint64_t nf = 0u;
    if (exp_pg < g_registry_pages &&
        aot_translate_exec(st, ctx, next_page_va, &nf) &&
        (nf >> 12) == (uint64_t)exp_pg &&
        aot_is_code_frame(nf) &&
        __atomic_load_n(&g_frame_gen[exp_pg], __ATOMIC_ACQUIRE) == exp_fg) {
        return 1;
    }
    /* Next page mapping/generation changed: invalidate current page's stale trace so it recompiles cleanly! */
    uint64_t cf = 0u;
    if (aot_translate_exec(st, ctx, next_page_va - 4096ULL, &cf) && cf != st->ram_zero &&
        (cf >> 12) < (uint64_t)g_registry_pages) {
        __atomic_fetch_add(&g_frame_gen[cf >> 12], 1u, __ATOMIC_RELEASE);
        __atomic_fetch_add(&g_page_write_epoch, 1ULL, __ATOMIC_RELEASE);
        aot_bump_exec_gen(ctx);
        aot_bump_ro_gen(ctx);
    }
    return 0;
}

static __forceinline int dyn_vprotect(void *addr, size_t sz, uint32_t prot, uint32_t *oldp) {
    AOT_PROF_START(_t);
    int r = g_dyn_vprotect(addr, sz, prot, oldp);
    /* Flush the exact sealed range before making any entry visible to a vCPU.
     * (HANDLE)-1 is the current process pseudo-handle on Windows. */
    if (r && prot == DYN_PAGE_EXECUTE_READ && g_dyn_flush_icache)
        r = g_dyn_flush_icache((void *)(intptr_t)-1, addr, sz);
    AOT_PROF_END(_t, 2, 3);
    return r;
}

/* Zero-alloc, zero-VirtualProtect lookup in dv->tab: populates pc_cache and chains directly without exiting dyn_enter! */
static void *dyn_dispatch_resolve_ex(AotState *st, AotCtx *ctx, uint64_t target_pc, uint8_t *out_ro, uint64_t *out_frame) {
    AOT_PROF_START(_t);
    uint64_t frame = 0u;
    uint8_t ro = 0u;
    if (!aot_translate_exec_ro(st, ctx, target_pc, &frame, &ro)) { AOT_PROF_END(_t, 10, 11); return NULL; }
    if (frame == st->ram_zero || (frame >> 12) >= (uint64_t)g_registry_pages) { AOT_PROF_END(_t, 10, 11); return NULL; }
    if (!aot_is_code_frame(frame)) { AOT_PROF_END(_t, 10, 11); return NULL; }
    if (g_aot_page_count != 0u) {
        int need_mark = 0;
        if (aot_verify_frame(st, frame, &need_mark) >= 0 || need_mark) { AOT_PROF_END(_t, 10, 11); return NULL; }
    }
    DynShared *ds = &g_dyn_shared;
    if (__builtin_expect(__atomic_load_n(&ds->flush_requested, __ATOMIC_ACQUIRE) != 0u, 0)) { AOT_PROF_END(_t, 10, 11); return NULL; }
    uint32_t vid = st->vcpu_id < AOT_MAX_VCPUS ? st->vcpu_id : 0u;
    DynVcpuState *dv = &g_dyn_vcpus[vid];
    if (__builtin_expect(!dv->inited || dv->seen_epoch != __atomic_load_n(&ds->cache_epoch, __ATOMIC_ACQUIRE), 0)) { AOT_PROF_END(_t, 10, 11); return NULL; }
    uint32_t pg = (uint32_t)(frame >> 12);
    uint32_t fg = dyn_make_fg(pg, st->v3_active, ro);
    /* AotPcCache.frame_fg packs ((uint64_t)fg << 32) | page number; the byte frame is 64-bit. */
    uint64_t ffg = ((uint64_t)fg << 32) | (uint64_t)pg;
    /* Fast path: pc_cache already holds this PC with exact matching (frame, fg) -> skip 16 MiB ds->tab DRAM lookup! */
    AotPcCache *pset = &ctx->pc_cache[aot_pc_set_idx(target_pc)];
    for (int w = 0; w < 2; w++) {
        if (pset[w].pc == target_pc && pset[w].entry_id >= AOT_DYNJIT_RO_ENTRY_ID &&
            pset[w].base_va != 0ULL && pset[w].frame_fg == ffg) {
            if (!dyn_ensure_vcpu_links(dv)) { AOT_PROF_END(_t, 10, 11); return NULL; }
            if (ro) {
                aot_set_ro_code_frame(frame);
                pset[w].entry_id = AOT_DYNJIT_RO_ENTRY_ID;
                pset[w].gen = (uint32_t)ctx->ro_gen;
            } else {
                pset[w].entry_id = AOT_DYNJIT_ENTRY_ID;
                pset[w].gen = (uint32_t)ctx->exec_gen;
            }
            if (out_ro) *out_ro = ro;
            if (out_frame) *out_frame = frame;
            AOT_PROF_END(_t, 10, 11);
            return (void *)(uintptr_t)pset[w].base_va;
        }
    }
    uint64_t pa = frame | (target_pc & 4095u);
    void *code = dyn_tab_lookup(dv, pa, fg);
    if (code == NULL || !dyn_ensure_vcpu_links(dv)) { AOT_PROF_END(_t, 10, 11); return NULL; }
    if (ro) aot_set_ro_code_frame(frame);
    aot_pc_put_dyn(ctx, target_pc, code, frame, fg, ro);
    if (out_ro) *out_ro = ro;
    if (out_frame) *out_frame = frame;
    AOT_PROF_END(_t, 10, 11);
    return code;
}

static void *dyn_dispatch_resolve(AotState *st, AotCtx *ctx, uint64_t target_pc) {
    return dyn_dispatch_resolve_ex(st, ctx, target_pc, NULL, NULL);
}

/* Lazy RW-slot direct-chaining resolver with zero-ds->tab fast re-validation! */
static void *dyn_link_resolve_common(AotState *st, AotCtx *ctx, DynLinkSlot *slot, uint64_t target_pc, int is_ro_site) {
    AOT_PROF_START(_t);
    DynShared *ds = &g_dyn_shared;
    if (__builtin_expect(__atomic_load_n(&ds->flush_requested, __ATOMIC_ACQUIRE) != 0u, 0)) { AOT_PROF_END(_t, 10, 11); return NULL; }
    uint32_t vid = st->vcpu_id < AOT_MAX_VCPUS ? st->vcpu_id : 0u;
    DynVcpuState *dv = &g_dyn_vcpus[vid];
    if (__builtin_expect(!dv->inited || dv->seen_epoch != __atomic_load_n(&ds->cache_epoch, __ATOMIC_ACQUIRE), 0)) { AOT_PROF_END(_t, 10, 11); return NULL; }
    uint64_t page_va = target_pc & ~4095ULL;
    /* Fast path: slot was previously resolved to this exact page_va -> verify PTE + frame_gen only (ZERO pc_cache / ds->tab!) */
    if (__builtin_expect(slot->target != NULL && slot->tgt_page_va == page_va, 1)) {
        uint64_t frame = 0u;
        uint8_t is_ro = 0u;
        if (aot_translate_exec_ro(st, ctx, target_pc, &frame, &is_ro) &&
            (frame >> 12) == (uint64_t)slot->tgt_frame &&
            (!is_ro_site || is_ro) &&
            aot_is_code_frame(frame) &&
            dyn_make_fg((uint32_t)(frame >> 12), st->v3_active, is_ro) == slot->tgt_fg) {
            if (!dyn_ensure_vcpu_links(dv)) { AOT_PROF_END(_t, 10, 11); return NULL; }
            if (!ctx->dual_va_alias) {
                if (is_ro_site) aot_set_ro_code_frame(frame);
                slot->exec_gen = is_ro_site ? ctx->ro_gen : ctx->exec_gen;
            }
            AOT_PROF_END(_t, 10, 11);
            return slot->target;
        }
        slot->target = NULL;
        slot->exec_gen = 0ULL;
    }
    AOT_PROF_END(_t, 10, 11);
    const AotPcCache *c = aot_pc_lookup(ctx, target_pc);
    void *code = NULL;
    uint64_t frame = 0u;
    uint8_t is_ro = 0u;
    if (__builtin_expect(c != NULL && c->base_va != 0ULL &&
        (is_ro_site ? (c->entry_id == AOT_DYNJIT_RO_ENTRY_ID)
                    : (c->entry_id == AOT_DYNJIT_ENTRY_ID || c->entry_id == AOT_DYNJIT_RO_ENTRY_ID)), 1)) {
        code = (void *)(uintptr_t)c->base_va;
        if (!dyn_ensure_vcpu_links(dv)) return NULL;
        if (!aot_translate_exec_ro(st, ctx, target_pc, &frame, &is_ro)) return code;
    } else {
        code = dyn_dispatch_resolve_ex(st, ctx, target_pc, &is_ro, &frame);
    }
    if (code == NULL) return NULL;
    if ((!is_ro_site || is_ro) && !ctx->dual_va_alias && frame != st->ram_zero &&
        (frame >> 12) < (uint64_t)g_registry_pages) {
        if (is_ro_site) aot_set_ro_code_frame(frame);
        slot->tgt_page_va = page_va;
        slot->tgt_frame   = (uint32_t)(frame >> 12);
        slot->tgt_fg      = dyn_make_fg((uint32_t)(frame >> 12), st->v3_active, is_ro);
        slot->target      = code;
        slot->exec_gen    = is_ro_site ? ctx->ro_gen : ctx->exec_gen;
    }
    return code;
}

static void *dyn_link_resolve(AotState *st, AotCtx *ctx, DynLinkSlot *slot, uint64_t target_pc) {
    return dyn_link_resolve_common(st, ctx, slot, target_pc, 0);
}

static void *dyn_link_resolve_ro(AotState *st, AotCtx *ctx, DynLinkSlot *slot, uint64_t target_pc) {
    return dyn_link_resolve_common(st, ctx, slot, target_pc, 1);
}

/* Per-site 1-entry RW indirect inline cache resolver (checks 2-way pc_cache FIRST before full lookup!) */
static void *dyn_ind_resolve(AotState *st, AotCtx *ctx, DynLinkSlot *slot, uint64_t target_pc) {
    DynShared *ds = &g_dyn_shared;
    if (__builtin_expect(__atomic_load_n(&ds->flush_requested, __ATOMIC_ACQUIRE) != 0u, 0)) return NULL;
    uint32_t vid = st->vcpu_id < AOT_MAX_VCPUS ? st->vcpu_id : 0u;
    DynVcpuState *dv = &g_dyn_vcpus[vid];
    if (__builtin_expect(!dv->inited || dv->seen_epoch != __atomic_load_n(&ds->cache_epoch, __ATOMIC_ACQUIRE), 0)) return NULL;
    const AotPcCache *c = aot_pc_lookup(ctx, target_pc);
    void *code = NULL;
    if (__builtin_expect(c != NULL, 1)) {
        if ((c->entry_id == AOT_DYNJIT_ENTRY_ID || c->entry_id == AOT_DYNJIT_RO_ENTRY_ID) && c->base_va != 0ULL) {
            if (!dyn_ensure_vcpu_links(dv)) return NULL;
            code = (void *)(uintptr_t)c->base_va;
        }
    } else {
        code = dyn_dispatch_resolve(st, ctx, target_pc);
    }
    if (code == NULL) return NULL;
    c = aot_pc_lookup(ctx, target_pc);
    if (!c || c->entry_id < AOT_DYNJIT_RO_ENTRY_ID || c->base_va != (uint64_t)(uintptr_t)code) return NULL;
    slot->tgt_frame = (uint32_t)c->frame_fg;
    slot->tgt_fg = (uint32_t)(c->frame_fg >> 32);
    slot->tgt_page_va = target_pc;
    slot->target      = code;
    slot->exec_gen    = ctx->exec_gen;
    return code;
}

static void dyn_init_helpers(AotCtx *ctx, DynShared *ds, DynVcpuState *dv) {
    ctx->dyn_helpers[DYN_H_READ1_SLOW]      = (const void *)(uintptr_t)&aot_read1_slow;
    ctx->dyn_helpers[DYN_H_READ2_SLOW]      = (const void *)(uintptr_t)&aot_read2_slow;
    ctx->dyn_helpers[DYN_H_READ4_SLOW]      = (const void *)(uintptr_t)&aot_read4_slow;
    ctx->dyn_helpers[DYN_H_READ8_SLOW]      = (const void *)(uintptr_t)&aot_read8_slow;
    ctx->dyn_helpers[DYN_H_WRITE1_SLOW]     = (const void *)(uintptr_t)&aot_write1_slow;
    ctx->dyn_helpers[DYN_H_WRITE2_SLOW]     = (const void *)(uintptr_t)&aot_write2_slow;
    ctx->dyn_helpers[DYN_H_WRITE4_SLOW]     = (const void *)(uintptr_t)&aot_write4_slow;
    ctx->dyn_helpers[DYN_H_WRITE8_SLOW]     = (const void *)(uintptr_t)&aot_write8_slow;
    ctx->dyn_helpers[DYN_H_READ16_SLOW]     = (const void *)(uintptr_t)&aot_read16_slow;
    ctx->dyn_helpers[DYN_H_WRITE16_SLOW]    = (const void *)(uintptr_t)&aot_write16_slow;
    ctx->dyn_helpers[DYN_H_PROBE_WRITE]     = (const void *)(uintptr_t)&aot_probe_write;
    ctx->dyn_helpers[DYN_H_EXIT]            = ds->exit_stub;
    ctx->dyn_helpers[DYN_H_DISPATCH]        = ds->dispatch_stub;
    ctx->dyn_helpers[DYN_H_SHIFT]           = (const void *)(uintptr_t)&dyn_shift_helper;
    ctx->dyn_helpers[DYN_H_AUX]             = (const void *)(uintptr_t)&dyn_aux_helper;
    ctx->dyn_helpers[DYN_H_AUX2]            = (const void *)(uintptr_t)&dyn_vex_helper;
    ctx->dyn_helpers[DYN_H_CROSS_CHECK]     = (const void *)(uintptr_t)&dyn_verify_cross_page;
    ctx->dyn_helpers[DYN_H_STK_READ8_SLOW]  = (const void *)(uintptr_t)&aot_stk_read8_slow;
    ctx->dyn_helpers[DYN_H_STK_WRITE8_SLOW] = (const void *)(uintptr_t)&aot_stk_write8_slow;
    ctx->dyn_helpers[DYN_H_LINK_RESOLVE]    = (const void *)(uintptr_t)&dyn_link_resolve;
    ctx->dyn_helpers[DYN_H_DISPATCH_RES]    = (const void *)(uintptr_t)&dyn_dispatch_resolve;
    ctx->dyn_helpers[DYN_H_READ32_SLOW]     = (const void *)(uintptr_t)&aot_read32_slow;
    ctx->dyn_helpers[DYN_H_WRITE32_SLOW]    = (const void *)(uintptr_t)&aot_write32_slow;
    ctx->dyn_helpers[DYN_H_LINK_RESOLVE_RO] = (const void *)(uintptr_t)&dyn_link_resolve_ro;
    ctx->dyn_helpers[DYN_H_STK_READ4_SLOW]  = (const void *)(uintptr_t)&aot_stk_read4_slow;
    ctx->dyn_helpers[DYN_H_STK_WRITE4_SLOW] = (const void *)(uintptr_t)&aot_stk_write4_slow;
    ctx->dyn_helpers[DYN_H_IND_RESOLVE]     = (const void *)(uintptr_t)&dyn_ind_resolve;
    ctx->dyn_helpers[DYN_H_LINKS]           = (const void *)dv->links;
    ctx->dyn_helpers[DYN_H_PAGE_EPOCH]      = (const void *)&g_page_write_epoch;
#if CHRIX_RULE_STATS
    ctx->dyn_helpers[DYN_H_RULE_COUNTS]     = dv->rule_counts;
#endif
    for (uint16_t id = 1; id <= JSTUB_REP_STOS_BASE + 3u; ++id)
        ctx->pic_stubs[id] = jitc_stub_ptr(ds, id);
    ctx->exit_stub_ptr                      = ds->exit_stub;
    ctx->dispatch_stub_ptr                  = ds->dispatch_stub;
    ctx->link_resolve_ptr                   = (void *)(uintptr_t)&dyn_link_resolve;
    ctx->dispatch_resolve_ptr               = (void *)(uintptr_t)&dyn_dispatch_resolve;
    ctx->link_stub_ptr                      = ds->link_stub;
    ctx->ind_stub_ptr                       = ds->ind_stub;
    ctx->ind_resolve_ptr                    = (void *)(uintptr_t)&dyn_ind_resolve;
    ctx->frame_exec_va                      = dv->frame_va;
    ctx->frame_gen_ptr                      = g_frame_gen;
}

/* Seal ONLY the 4 KiB pages covering [range_start, range_end) (plus any reopened RX pages) to PAGE_EXECUTE_READ. */
static int dyn_seal_range_rx(DynVcpuState *dv, uint32_t range_start, uint32_t range_end) {
    DynShared *ds = &g_dyn_shared;
    uint32_t p0 = range_start & ~4095u;
    uint32_t p1 = (range_end + 4095u) & ~4095u;
    if (p0 < dv->slab_rx_end && p1 < dv->slab_rx_end) p1 = dv->slab_rx_end;
    uint32_t slab_end = dv->slab_start + DYN_SLAB_BYTES;
    if (p1 > slab_end) p1 = slab_end;
    if (p1 > p0) {
        uint32_t oldp = 0;
        if (!dyn_vprotect(ds->base + p0, p1 - p0, DYN_PAGE_EXECUTE_READ, &oldp)) return 0;
        if (p1 > dv->slab_rx_end) dv->slab_rx_end = p1;
    }
    dv->rw_page_len = 0u;
    dv->active_rx = 1;
    return 1;
}

static int dyn_seal_slab_rx(DynVcpuState *dv) {
    if (!dv->active_rx && dv->rw_page_len > 0u) {
        uint32_t end = dv->slab_rx_end;
        if (end > dv->rw_page_start) {
            return dyn_seal_range_rx(dv, dv->rw_page_start, end);
        }
        dv->rw_page_len = 0u;
        dv->active_rx = 1;
    }
    return 1;
}

static int dyn_ensure_slab_rw(DynVcpuState *dv, uint32_t need, int allow_flush, uint32_t *out_code_start) {
    DynShared *ds = &g_dyn_shared;
    if (__atomic_load_n(&ds->flush_requested, __ATOMIC_ACQUIRE) != 0u ||
        dv->seen_epoch != __atomic_load_n(&ds->cache_epoch, __ATOMIC_ACQUIRE))
        return 0;

    if (dv->slab_start != 0u) {
        dyn_publish_partials(dv, dv->pos & ~4095u);
    }

    uint32_t aligned_pos = (dv->pos + 15u) & ~15u;
    uint32_t slab_end = dv->slab_start + DYN_SLAB_BYTES;
    if (dv->slab_start != 0u && aligned_pos < dv->slab_rx_end) {
        uint32_t page_rem = dv->slab_rx_end - aligned_pos;
        if (!allow_flush || dv->n_partial + DYN_MAX_BBS > DYN_MAX_PARTIAL || page_rem < 2304u || (need < 3584u && page_rem < need))
            aligned_pos = dv->slab_rx_end;
    }

    if (dv->slab_start == 0u || aligned_pos + need > slab_end) {
        if (dv->slab_start != 0u) {
            if (!dyn_seal_slab_rx(dv)) return 0;
            dyn_publish_partials(dv, UINT32_MAX);
        }
        dyn_lock(&ds->compile_lock);
        if (__atomic_load_n(&ds->flush_requested, __ATOMIC_ACQUIRE) != 0u ||
            dv->seen_epoch != __atomic_load_n(&ds->cache_epoch, __ATOMIC_ACQUIRE)) {
            dyn_unlock(&ds->compile_lock);
            return 0;
        }
        uint32_t next_slab = ds->next_slab_off;
        if (next_slab < DYN_SLAB_BYTES) next_slab = DYN_SLAB_BYTES;
        if (next_slab + DYN_SLAB_BYTES > ds->max_used) {
            __atomic_exchange_n(&ds->flush_requested, 1u, __ATOMIC_SEQ_CST);
            dyn_unlock(&ds->compile_lock);
            return 0;
        }
        uint32_t next_end = next_slab + DYN_SLAB_BYTES;
        if (next_end > ds->committed_end) {
            if (!g_dyn_valloc(ds->base + next_slab, DYN_SLAB_BYTES, DYN_MEM_COMMIT, DYN_PAGE_READWRITE)) {
                if (ds->committed_end >= DYN_SLAB_BYTES * 2u) ds->max_used = ds->committed_end;
                __atomic_exchange_n(&ds->flush_requested, 1u, __ATOMIC_SEQ_CST);
                dyn_unlock(&ds->compile_lock);
                return 0;
            }
            ds->committed_end = next_end;
        } else {
            uint32_t oldp = 0;
            if (!dyn_vprotect(ds->base + next_slab, DYN_SLAB_BYTES, DYN_PAGE_READWRITE, &oldp)) {
                dyn_unlock(&ds->compile_lock);
                return 0;
            }
        }
        ds->next_slab_off = next_end;
        dyn_unlock(&ds->compile_lock);

        dv->slab_start = next_slab;
        dv->slab_rx_end = next_slab;
        dv->pos = next_slab;
        dv->rw_page_start = next_slab;
        dv->rw_page_len = DYN_SLAB_BYTES;
        dv->active_rx = 0;
        *out_code_start = next_slab;
        return 1;
    }

    /* Fast path: aligned_pos >= dv->slab_rx_end -> ALREADY PAGE_READWRITE, ZERO VirtualProtect!! */
    if (aligned_pos >= dv->slab_rx_end) {
        dyn_publish_partials(dv, dv->slab_rx_end);
        dv->rw_page_start = aligned_pos & ~4095u;
        dv->rw_page_len = slab_end - dv->rw_page_start;
        dv->active_rx = 0;
        *out_code_start = aligned_pos;
        return 1;
    }

    /* Reopen ONLY this vCPU's private partial tail page (zero other vCPUs hold pointers into [p0, slab_rx_end)) */
    uint32_t p0 = aligned_pos & ~4095u;
    dyn_publish_partials(dv, p0);
    uint32_t p1 = dv->slab_rx_end;
    if (p1 > p0) {
        uint32_t oldp = 0;
        if (!dyn_vprotect(ds->base + p0, p1 - p0, DYN_PAGE_READWRITE, &oldp)) return 0;
    }
    dv->rw_page_start = p0;
    dv->rw_page_len = slab_end - p0;
    dv->active_rx = 0;
    *out_code_start = aligned_pos;
    return 1;
}

static int dyn_init_shared_locked(void) {
    DynShared *ds = &g_dyn_shared;
    if (ds->inited) return 1;
    if (ds->failed || !g_dyn_enabled || !g_dyn_valloc || !g_dyn_vprotect) return 0;
    {
        uint32_t ca = 0u, cb = 0u, cc = 0u, cd = 0u;
        __asm__ volatile("cpuid" : "+a"(ca), "=b"(cb), "=c"(cc), "=d"(cd));
        uint32_t max_leaf = ca;
        if (max_leaf >= 1u) {
            ca = 1u; cc = 0u;
            __asm__ volatile("cpuid" : "+a"(ca), "=b"(cb), "+c"(cc), "=d"(cd));
            g_host_has_aes  = (uint8_t)((cc >> 25) & 1u);
            g_host_has_f16c = (uint8_t)((cc >> 29) & 1u);
        }
        if (max_leaf >= 7u) {
            ca = 7u; cc = 0u;
            __asm__ volatile("cpuid" : "+a"(ca), "=b"(cb), "+c"(cc), "=d"(cd));
            g_host_has_shani = (uint8_t)((cb >> 29) & 1u);
        }
    }
    uint8_t *base = (uint8_t *)g_dyn_valloc(NULL, DYN_RESERVE_BYTES, DYN_MEM_RESERVE, DYN_PAGE_NOACCESS);
    if (!base) { ds->failed = 1; return 0; }
    /* Commit slab 0 for permanent shared stubs; subsequent slabs commit lazily */
    if (!g_dyn_valloc(base, DYN_SLAB_BYTES, DYN_MEM_COMMIT, DYN_PAGE_READWRITE)) {
        if (g_dyn_vfree) g_dyn_vfree(base, 0, DYN_MEM_RELEASE);
        ds->failed = 1;
        return 0;
    }
    ds->tab = (DynBlockEnt *)g_dyn_valloc(NULL, DYN_TAB_SETS * DYN_TAB_WAYS * sizeof(DynBlockEnt), DYN_MEM_COMMIT | DYN_MEM_RESERVE, DYN_PAGE_READWRITE);
    if (!ds->tab) {
        if (g_dyn_vfree) g_dyn_vfree(base, 0, DYN_MEM_RELEASE);
        ds->failed = 1;
        return 0;
    }
    ds->base = base;
    ds->committed_end = DYN_SLAB_BYTES;
    ds->next_slab_off = DYN_SLAB_BYTES;
    ds->max_used = g_dyn_max_used;
    if (CHRIX_RIP_TABLE && ds->max_used > DYN_RIP_TABLE_OFF) ds->max_used = (uint32_t)DYN_RIP_TABLE_OFF;
    __atomic_store_n(&ds->link_pos, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&ds->cache_epoch, 1u, __ATOMIC_RELEASE);
#ifdef CHRIX_AOT_PROFILE
    dyn_prof_start(ds);
#endif

    /* Emit permanent shared stubs into slab 0 (flipped RX once and NEVER writable again!) */
    EmitBuf eb = { base, 0, DYN_SLAB_BYTES, 0 };

    /* 1. dyn_enter(rcx=st, rdx=ctx, r8=code_ptr) */
    ds->enter_fn = (DynEnterFn)(uintptr_t)(eb.buf + eb.pos);
    em_endbr64(&eb);
    em_push(&eb, HR_RBX); em_push(&eb, HR_RBP); em_push(&eb, HR_RDI); em_push(&eb, HR_RSI);
    em_push(&eb, HR_R12); em_push(&eb, HR_R13); em_push(&eb, HR_R14); em_push(&eb, HR_R15);
    em_alu_ri(&eb, 1, 5, HR_RSP, 0x108); /* 16B aligned: [0x00..0x57]=shadow/scratch/links/rem, [0x60..0xFF]=Win64 callee-saved XMM6-XMM15 */
    for (int xr = 6; xr <= 15; xr++) em_movaps_st(&eb, HR_RSP, 0x60 + (xr - 6) * 16, xr);
    em_mov64_rr(&eb, HR_RBP, HR_RCX);   /* rbp = st */
    em_lea64(&eb, HR_RBX, HR_RDX, AOT_CTX_RBX_BIAS); /* rbx = &ctx->read_tlb[0] */
    em_ld64(&eb, HR_RAX, HR_RBX, AOT_OFF_HELPERS_BASE + DYN_H_LINKS * 8);
    em_st64(&eb, HR_RSP, 0x38, HR_RAX); /* save per-vCPU links base */
    em_ld64(&eb, HR_RAX, HR_RBP, (int32_t)offsetof(AotState, budget));
    em_ld64(&eb, HR_RCX, HR_RBP, (int32_t)offsetof(AotState, poll_at));
    em_alu_rr(&eb, 8, 5, HR_RAX, HR_RCX); /* rax = budget - poll_at */
    em_st64(&eb, HR_RSP, 0x40, HR_RAX);   /* save init_rem */
    em_st64(&eb, HR_RBX, AOT_OFF_REM, HR_RAX); /* ctx->rem (spill copy) */
    em_mov64_rr(&eb, HR_REM, HR_RAX);   /* live budget register */
    em_reload_pinned(&eb);              /* load ALL 8 legacy guest GPRs (RAX..RDI) */
    /* jmp r8 */
    eb_u8(&eb, 0x41); eb_u8(&eb, 0xFF); eb_u8(&eb, 0xE0);

    /* Align to 16B */
    while (eb.pos & 15u) eb_u8(&eb, 0x90);

    /* 2. dyn_exit_stub: eax=exit_rc, r8=exit_rip (st->rflags already live in [rbp+152]!) */
    ds->exit_stub = (void *)(eb.buf + eb.pos);
    em_endbr64(&eb);
    em_flush_pinned(&eb);               /* store ALL 8 pinned guest GPRs back to st->r[] */
    em_st64(&eb, HR_RBP, (int32_t)offsetof(AotState, rip), HR_R8);
    em_ld64(&eb, HR_RCX, HR_RSP, 0x40); /* init_rem */
    em_mov64_rr(&eb, HR_RDX, HR_REM);   /* live budget */
    em_st64(&eb, HR_RBX, AOT_OFF_REM, HR_REM);
    em_alu_rr(&eb, 8, 5, HR_RCX, HR_RDX); /* done = init_rem - rem */
    /* st->steps_done += done; st->budget -= done */
    em_ld64(&eb, HR_RDX, HR_RBP, (int32_t)offsetof(AotState, steps_done));
    em_alu_rr(&eb, 8, 0, HR_RDX, HR_RCX);
    em_st64(&eb, HR_RBP, (int32_t)offsetof(AotState, steps_done), HR_RDX);
    em_ld64(&eb, HR_RDX, HR_RBP, (int32_t)offsetof(AotState, budget));
    em_alu_rr(&eb, 8, 5, HR_RDX, HR_RCX);
    em_st64(&eb, HR_RBP, (int32_t)offsetof(AotState, budget), HR_RDX);
    for (int xr = 6; xr <= 15; xr++) em_movaps_ld(&eb, xr, HR_RSP, 0x60 + (xr - 6) * 16);
    em_alu_ri(&eb, 1, 0, HR_RSP, 0x108);
    em_pop(&eb, HR_R15); em_pop(&eb, HR_R14); em_pop(&eb, HR_R13); em_pop(&eb, HR_R12);
    em_pop(&eb, HR_RSI); em_pop(&eb, HR_RDI); em_pop(&eb, HR_RBP); em_pop(&eb, HR_RBX);
    eb_u8(&eb, 0xC3); /* ret */

    /* 2b. budget_exit_stub: r8=exit_rip -> eax=AOT_EXIT_BUDGET, jmp exit_stub (saves 5B/edge!) */
    while (eb.pos & 15u) eb_u8(&eb, 0x90);
    ds->budget_exit_stub = (void *)(eb.buf + eb.pos);
    em_endbr64(&eb);
    em_mov_ri32(&eb, HR_RAX, AOT_EXIT_BUDGET);
    em_jmp_slab0(&eb, ds->exit_stub);

    while (eb.pos & 15u) eb_u8(&eb, 0x90);

    /* 3. dyn_dispatch_stub: r8=target_pc, ctx->rem already updated (2-way L1/L2 cache-line pc_cache!) */
    ds->dispatch_stub = (void *)(eb.buf + eb.pos);
    em_endbr64(&eb);
    /* test r12, r12; jle budget_exit */
    em_test_rr(&eb, 8, HR_REM, HR_REM);
    uint32_t j_bud = em_jcc_rel32(&eb, 14); /* jle budget_exit */
    /* Update cur_page_va = target_pc & ~4095 for ASLR-immune PIC traces! */
    em_mov64_rr(&eb, HR_RDX, HR_R8);
    em_alu_ri(&eb, 1, 4, HR_RDX, -4096);
    em_st64(&eb, HR_RBX, AOT_OFF_CUR_PAGE_VA, HR_RDX);
    /* eax = (((uint32_t)(r8 * 0x9e3779b1u) >> 17) & AOT_PC_SET_MASK) << 6 (64B = 2 ways in 1 cache line) */
    eb_u8(&eb, 0x41); eb_u8(&eb, 0x69); eb_u8(&eb, 0xC0); eb_u32(&eb, 0x9E3779B1u); /* imul eax, r8d, 0x9e3779b1 */
    em_shift_ri(&eb, 0, 5, HR_RAX, 17);
    em_alu_ri(&eb, 0, 4, HR_RAX, (int32_t)AOT_PC_SET_MASK);
    em_shift_ri(&eb, 0, 4, HR_RAX, 6);
    em_lea64_sib(&eb, HR_RCX, HR_RBX, HR_RAX, 0, (int32_t)offsetof(AotCtx, pc_cache) - AOT_CTX_RBX_BIAS);
    /* Both ways converge on the existing exec-tag and physical generation
     * test. A hit in the vCPU-local mapping cache alone cannot validate code. */
    em_rex(&eb, 1, HR_R8, 0, HR_RCX); eb_u8(&eb, 0x39); em_mem_disp(&eb, HR_R8, HR_RCX, 0);
    uint32_t j_w0reval = em_jcc_rel8(&eb, 4);
    em_alu_ri(&eb, 1, 0, HR_RCX, 32);
    em_rex(&eb, 1, HR_R8, 0, HR_RCX); eb_u8(&eb, 0x39); em_mem_disp(&eb, HR_R8, HR_RCX, 0);
    uint32_t j_w1a = em_jcc_rel32(&eb, 5);
    eb_patch_rel8_here(&eb, j_w0reval);
    eb_u8(&eb, 0x81); em_mem_disp(&eb, 7, HR_RCX, 28); eb_u32(&eb, AOT_DYNJIT_RO_ENTRY_ID);
    uint32_t jr1 = em_jcc_rel32(&eb, 2); /* jb try_resolve */
    eb_u8(&eb, 0x48); eb_u8(&eb, 0x83); em_mem_disp(&eb, 7, HR_RCX, 8); eb_u8(&eb, 0);
    uint32_t jr2 = em_jcc_rel32(&eb, 4); /* jz try_resolve */
    em_mov64_rr(&eb, HR_RAX, HR_R8);
    em_shift_ri(&eb, 1, 5, HR_RAX, 12);
    em_mov32_rr(&eb, HR_RDX, HR_RAX);
    em_alu_ri(&eb, 0, 4, HR_RDX, (int32_t)AOT_TLB_MASK);
    em_rex(&eb, 1, HR_RAX, 0, HR_RBX); eb_u8(&eb, 0x0B); em_mem_disp(&eb, HR_RAX, HR_RBX, AOT_OFF_GEN_SHIFT);
    em_rex(&eb, 1, HR_RAX, HR_RDX, HR_RBX); eb_u8(&eb, 0x39);
    em_mem_sib(&eb, HR_RAX, HR_RBX, HR_RDX, 3, (int32_t)offsetof(AotCtx, exec_tag) - AOT_CTX_RBX_BIAS);
    uint32_t jr3 = em_jcc_rel32(&eb, 5); /* jne try_resolve */
    /* exec_frame[] is 64-bit: load the qword, fold it to its page number, then compare it with
     * the low dword of pc_cache.frame_fg == ((uint64_t)fg << 32) | (frame >> 12). */
    em_rex(&eb, 1, HR_RAX, HR_RDX, HR_RBX); eb_u8(&eb, 0x8B);
    em_mem_sib(&eb, HR_RAX, HR_RBX, HR_RDX, 3, (int32_t)offsetof(AotCtx, exec_frame) - AOT_CTX_RBX_BIAS);
    em_shift_ri(&eb, 1, 5, HR_RAX, 12);
    em_rex(&eb, 0, HR_RAX, 0, HR_RCX); eb_u8(&eb, 0x3B); em_mem_disp(&eb, HR_RAX, HR_RCX, 16);
    uint32_t jr4 = em_jcc_rel32(&eb, 5); /* jne try_resolve */
    em_rex(&eb, 0, HR_R9, HR_RDX, HR_RBX); eb_u8(&eb, 0x0F); eb_u8(&eb, 0xB6);
    em_mem_sib(&eb, HR_R9, HR_RBX, HR_RDX, 0, (int32_t)offsetof(AotCtx, exec_ro) - AOT_CTX_RBX_BIAS);
    em_ld64(&eb, HR_RDX, HR_RBX, AOT_OFF_FRAME_GEN_PTR);
    em_rex(&eb, 0, HR_RAX, HR_RAX, HR_RDX); eb_u8(&eb, 0x8B); em_mem_sib(&eb, HR_RAX, HR_RDX, HR_RAX, 2, 0);
    em_shift_ri(&eb, 0, 4, HR_RAX, 2);
    em_ld32(&eb, HR_RDX, HR_RBP, (int32_t)offsetof(AotState, v3_active));
    em_alu_ri(&eb, 0, 4, HR_RDX, 1);
    em_shift_ri(&eb, 0, 4, HR_RDX, 1);
    em_alu_rr(&eb, 4, 1, HR_RAX, HR_RDX);
    em_alu_rr(&eb, 4, 1, HR_RAX, HR_R9);
    em_rex(&eb, 0, HR_RAX, 0, HR_RCX); eb_u8(&eb, 0x3B); em_mem_disp(&eb, HR_RAX, HR_RCX, 20);
    uint32_t jr5 = em_jcc_rel32(&eb, 5); /* jne try_resolve */
    em_ld64(&eb, HR_RAX, HR_RBX, AOT_OFF_EXEC_GEN_TAG);
    em_ld64(&eb, HR_RDX, HR_RBX, AOT_OFF_RO_GEN_TAG);
    em_test_rr(&eb, 4, HR_R9, HR_R9);
    eb_u8(&eb, 0x48); eb_u8(&eb, 0x0F); eb_u8(&eb, 0x45); eb_u8(&eb, 0xC2); /* cmovnz rax, rdx */
    em_st64(&eb, HR_RCX, 24, HR_RAX);
    em_jmp_mem(&eb, HR_RCX, 8);
    /* try_resolve: save volatile pinned R10/R11, call dyn_dispatch_resolve(st=rcx, ctx=rdx, target_pc=r8)! */
    eb_patch_rel_here(&eb, j_w1a);
    eb_patch_rel_here(&eb, jr1); eb_patch_rel_here(&eb, jr2); eb_patch_rel_here(&eb, jr3);
    eb_patch_rel_here(&eb, jr4); eb_patch_rel_here(&eb, jr5);
    em_st64(&eb, HR_RSP, 0x30, HR_R8);
    em_st64(&eb, HR_RSP, 0x48, HR_R10);
    em_st64(&eb, HR_RSP, 0x50, HR_R11);
    em_mov64_rr(&eb, HR_RCX, HR_RBP);
    em_lea64(&eb, HR_RDX, HR_RBX, -AOT_CTX_RBX_BIAS);
    em_call_helper(&eb, DYN_H_DISPATCH_RES);
    em_ld64(&eb, HR_R10, HR_RSP, 0x48);
    em_ld64(&eb, HR_R11, HR_RSP, 0x50);
    em_test_rr(&eb, 8, HR_RAX, HR_RAX);
    uint32_t j_miss = em_jcc_rel8(&eb, 4); /* jz exit_cont */
    eb_u8(&eb, 0xFF); eb_u8(&eb, 0xE0);    /* jmp rax */
    eb_patch_rel8_here(&eb, j_miss);
    em_ld64(&eb, HR_R8, HR_RSP, 0x30);
    em_mov_ri32(&eb, HR_RAX, AOT_CONT);
    em_jmp_slab0(&eb, ds->exit_stub);
    /* budget_exit: */
    eb_patch_rel_here(&eb, j_bud);
    em_mov_ri32(&eb, HR_RAX, AOT_EXIT_BUDGET);
    em_jmp_slab0(&eb, ds->exit_stub);

    while (eb.pos & 15u) eb_u8(&eb, 0x90);

    /* 4 & 4b. dyn_link_stub & dyn_link_ro_stub (shared Slab-0 stubs): rax=slot, r9=target_pc.
     * Includes 12-cycle Slab-0 fast re-validation via exec_tag[] + g_frame_gen[] (ZERO C call, ZERO spill, ZERO ds->tab!) */
    for (int ro_stub = 0; ro_stub < 2; ro_stub++) {
        while (eb.pos & 15u) eb_u8(&eb, 0x90);
        if (ro_stub == 0) ds->link_stub = (void *)(eb.buf + eb.pos);
        else              ds->link_ro_stub = (void *)(eb.buf + eb.pos);
        em_endbr64(&eb);
        /* 1. slot->target != NULL */
        eb_u8(&eb, 0x48); eb_u8(&eb, 0x83); em_mem_disp(&eb, 7, HR_RAX, 8); eb_u8(&eb, 0);
        uint32_t j_s1 = em_jcc_rel32(&eb, 4); /* jz slow_c */
        /* 2. ctx->dual_va_alias == 0 */
        eb_u8(&eb, 0x48); eb_u8(&eb, 0x83); em_mem_disp(&eb, 7, HR_RBX, AOT_OFF_DUAL_VA_ALIAS); eb_u8(&eb, 0);
        uint32_t j_s2 = em_jcc_rel32(&eb, 5); /* jnz slow_c */
        /* 3. (r9 & ~4095) == slot->tgt_page_va */
        em_mov64_rr(&eb, HR_RDX, HR_R9);
        em_alu_ri(&eb, 1, 4, HR_RDX, -4096);
        em_rex(&eb, 1, HR_RDX, 0, HR_RAX); eb_u8(&eb, 0x3B); em_mem_disp(&eb, HR_RDX, HR_RAX, 16);
        uint32_t j_s3 = em_jcc_rel32(&eb, 5); /* jne slow_c */
        /* 4. exec_tag[(r9>>12)&MASK] == ((r9>>12) | gen_shift) */
        em_mov64_rr(&eb, HR_RCX, HR_R9);
        em_shift_ri(&eb, 1, 5, HR_RCX, 12);
        em_mov32_rr(&eb, HR_RDX, HR_RCX);
        em_alu_ri(&eb, 0, 4, HR_RDX, (int32_t)AOT_TLB_MASK);
        em_rex(&eb, 1, HR_RCX, 0, HR_RBX); eb_u8(&eb, 0x0B); em_mem_disp(&eb, HR_RCX, HR_RBX, AOT_OFF_GEN_SHIFT);
        em_rex(&eb, 1, HR_RCX, HR_RDX, HR_RBX); eb_u8(&eb, 0x39);
        em_mem_sib(&eb, HR_RCX, HR_RBX, HR_RDX, 3, (int32_t)offsetof(AotCtx, exec_tag) - AOT_CTX_RBX_BIAS);
        uint32_t j_s4 = em_jcc_rel32(&eb, 5); /* jne slow_c */
        /* 5. (exec_frame[idx] >> 12) == slot->tgt_frame (page number; the frame is 64-bit) */
        em_rex(&eb, 1, HR_RCX, HR_RDX, HR_RBX); eb_u8(&eb, 0x8B);
        em_mem_sib(&eb, HR_RCX, HR_RBX, HR_RDX, 3, (int32_t)offsetof(AotCtx, exec_frame) - AOT_CTX_RBX_BIAS);
        em_shift_ri(&eb, 1, 5, HR_RCX, 12);
        em_rex(&eb, 0, HR_RCX, 0, HR_RAX); eb_u8(&eb, 0x3B); em_mem_disp(&eb, HR_RCX, HR_RAX, 24);
        uint32_t j_s5 = em_jcc_rel32(&eb, 5); /* jne slow_c */
        /* 6. r8d = exec_ro[idx]; if (ro_stub && !r8d) goto slow_c */
        em_rex(&eb, 0, HR_R8, HR_RDX, HR_RBX); eb_u8(&eb, 0x0F); eb_u8(&eb, 0xB6);
        em_mem_sib(&eb, HR_R8, HR_RBX, HR_RDX, 0, (int32_t)offsetof(AotCtx, exec_ro) - AOT_CTX_RBX_BIAS);
        uint32_t j_s6 = 0u;
        if (ro_stub) {
            em_test_rr(&eb, 4, HR_R8, HR_R8);
            j_s6 = em_jcc_rel32(&eb, 4); /* jz slow_c */
        }
        /* 7. (g_frame_gen[pg] << 2) | ((st->v3_active & 1) << 1) | r8d == slot->tgt_fg */
        em_ld64(&eb, HR_RDX, HR_RBX, AOT_OFF_FRAME_GEN_PTR);
        em_rex(&eb, 0, HR_RCX, HR_RCX, HR_RDX); eb_u8(&eb, 0x8B); em_mem_sib(&eb, HR_RCX, HR_RDX, HR_RCX, 2, 0);
        em_shift_ri(&eb, 0, 4, HR_RCX, 2);
        em_ld32(&eb, HR_RDX, HR_RBP, (int32_t)offsetof(AotState, v3_active));
        em_alu_ri(&eb, 0, 4, HR_RDX, 1);
        em_shift_ri(&eb, 0, 4, HR_RDX, 1);
        em_alu_rr(&eb, 4, 1, HR_RCX, HR_RDX);
        em_alu_rr(&eb, 4, 1, HR_RCX, HR_R8);
        em_rex(&eb, 0, HR_RCX, 0, HR_RAX); eb_u8(&eb, 0x3B); em_mem_disp(&eb, HR_RCX, HR_RAX, 28);
        uint32_t j_s7 = em_jcc_rel32(&eb, 5); /* jne slow_c */
        /* HIT!! Re-stamp slot->exec_gen, update cur_page_va, jump directly to slot->target! */
        em_ld64(&eb, HR_RCX, HR_RBX, ro_stub ? AOT_OFF_RO_GEN : AOT_OFF_EXEC_GEN);
        em_st64(&eb, HR_RAX, 0, HR_RCX);
        em_ld64(&eb, HR_RDX, HR_RAX, 16);
        em_st64(&eb, HR_RBX, AOT_OFF_CUR_PAGE_VA, HR_RDX);
        em_jmp_mem(&eb, HR_RAX, 8);
        /* slow_c: */
        eb_patch_rel_here(&eb, j_s1); eb_patch_rel_here(&eb, j_s2); eb_patch_rel_here(&eb, j_s3);
        eb_patch_rel_here(&eb, j_s4); eb_patch_rel_here(&eb, j_s5);
        if (ro_stub) eb_patch_rel_here(&eb, j_s6);
        eb_patch_rel_here(&eb, j_s7);
        em_st64(&eb, HR_RSP, 0x30, HR_R9);
        em_st64(&eb, HR_RSP, 0x48, HR_R10);
        em_st64(&eb, HR_RSP, 0x50, HR_R11);
        em_mov64_rr(&eb, HR_R8, HR_RAX);
        em_mov64_rr(&eb, HR_RCX, HR_RBP);
        em_lea64(&eb, HR_RDX, HR_RBX, -AOT_CTX_RBX_BIAS);
        if (ro_stub == 0) em_call_mem(&eb, HR_RBX, AOT_OFF_LINK_RESOLVE);
        else              em_call_helper(&eb, DYN_H_LINK_RESOLVE_RO);
        em_ld64(&eb, HR_R10, HR_RSP, 0x48);
        em_ld64(&eb, HR_R11, HR_RSP, 0x50);
        em_test_rr(&eb, 8, HR_RAX, HR_RAX);
        uint32_t j_lfb = em_jcc_rel8(&eb, 4);
        em_ld64(&eb, HR_RDX, HR_RSP, 0x30);
        em_alu_ri(&eb, 1, 4, HR_RDX, -4096);
        em_st64(&eb, HR_RBX, AOT_OFF_CUR_PAGE_VA, HR_RDX);
        eb_u8(&eb, 0xFF); eb_u8(&eb, 0xE0);
        eb_patch_rel8_here(&eb, j_lfb);
        em_ld64(&eb, HR_R8, HR_RSP, 0x30);
        em_mov_ri32(&eb, HR_RAX, AOT_CONT);
        em_jmp_slab0(&eb, ds->exit_stub);
    }

    while (eb.pos & 15u) eb_u8(&eb, 0x90);

    /* 5. dyn_ind_stub (reserved Slab-0 indirect inline cache miss resolver): r8=ind_slot, r9=target_pc */
    ds->ind_stub = (void *)(eb.buf + eb.pos);
    em_endbr64(&eb);
    em_st64(&eb, HR_RSP, 0x30, HR_R9);
    em_st64(&eb, HR_RSP, 0x48, HR_R10);
    em_st64(&eb, HR_RSP, 0x50, HR_R11);
    em_mov64_rr(&eb, HR_RCX, HR_RBP);
    em_lea64(&eb, HR_RDX, HR_RBX, -AOT_CTX_RBX_BIAS);
    em_call_helper(&eb, DYN_H_IND_RESOLVE);
    em_ld64(&eb, HR_R10, HR_RSP, 0x48);
    em_ld64(&eb, HR_R11, HR_RSP, 0x50);
    em_test_rr(&eb, 8, HR_RAX, HR_RAX);
    uint32_t j_ifb = em_jcc_rel8(&eb, 4);
    em_ld64(&eb, HR_RDX, HR_RSP, 0x30);
    em_alu_ri(&eb, 1, 4, HR_RDX, -4096);
    em_st64(&eb, HR_RBX, AOT_OFF_CUR_PAGE_VA, HR_RDX);
    eb_u8(&eb, 0xFF); eb_u8(&eb, 0xE0);
    eb_patch_rel8_here(&eb, j_ifb);
    em_ld64(&eb, HR_R8, HR_RSP, 0x30);
    em_mov_ri32(&eb, HR_RAX, AOT_CONT);
    em_jmp_slab0(&eb, ds->exit_stub);

    /* 6. Shared Slab-0 Direct rel32 Cold Read/Write/Probe/Cross Trampolines!
     * Saves/restores volatile pinned R10(gRDX)/R11(gRCX) and shrinks every per-site cold stub by ~45-50%! */
    {
        static const int rd_his[6] = { DYN_H_READ1_SLOW, DYN_H_READ2_SLOW, DYN_H_READ4_SLOW, DYN_H_READ8_SLOW, DYN_H_STK_READ8_SLOW, DYN_H_STK_READ4_SLOW };
        static const int wr_his[6] = { DYN_H_WRITE1_SLOW, DYN_H_WRITE2_SLOW, DYN_H_WRITE4_SLOW, DYN_H_WRITE8_SLOW, DYN_H_STK_WRITE8_SLOW, DYN_H_STK_WRITE4_SLOW };
        for (int k = 0; k < 6; k++) {
            while (eb.pos & 15u) eb_u8(&eb, 0x90);
            ds->cold_rd_tramp[k] = (void *)(eb.buf + eb.pos);
            em_endbr64(&eb);
            em_alu_ri(&eb, 1, 5, HR_RSP, 0x38); /* 16B aligned after call's 8B push */
            em_st64(&eb, HR_RSP, 0x20, HR_R10);
            em_st64(&eb, HR_RSP, 0x28, HR_R11);
            em_mov64_rr(&eb, HR_RCX, HR_RBP);
            em_lea64(&eb, HR_RDX, HR_RBX, -AOT_CTX_RBX_BIAS);
            em_call_helper(&eb, rd_his[k]);
            em_ld64(&eb, HR_R10, HR_RSP, 0x20);
            em_ld64(&eb, HR_R11, HR_RSP, 0x28);
            em_alu_ri(&eb, 1, 0, HR_RSP, 0x38);
            em_test_rr(&eb, 4, HR_RAX, HR_RAX); /* ZF=1 iff fault */
            em_ld64(&eb, HR_RAX, HR_RBX, AOT_OFF_SLOW_VAL); /* pure MOV -> preserves ZF! */
            eb_u8(&eb, 0xC3);
        }
        for (int k = 0; k < 6; k++) {
            while (eb.pos & 15u) eb_u8(&eb, 0x90);
            ds->cold_wr_tramp[k] = (void *)(eb.buf + eb.pos);
            em_endbr64(&eb);
            /* k==4 (stk_w8) also preserves HR_R9 so DOP_CALL_REL/IND reuse r9 directly for RSB! */
            int32_t fsz = (k == 4) ? 0x48 : 0x38;
            em_alu_ri(&eb, 1, 5, HR_RSP, fsz);
            em_st64(&eb, HR_RSP, 0x20, HR_R10);
            em_st64(&eb, HR_RSP, 0x28, HR_R11);
            if (k == 4) em_st64(&eb, HR_RSP, 0x30, HR_R9);
            em_mov64_rr(&eb, HR_RCX, HR_RBP);
            em_lea64(&eb, HR_RDX, HR_RBX, -AOT_CTX_RBX_BIAS);
            em_call_helper(&eb, wr_his[k]);
            if (k == 4) em_ld64(&eb, HR_R9, HR_RSP, 0x30);
            em_ld64(&eb, HR_R10, HR_RSP, 0x20);
            em_ld64(&eb, HR_R11, HR_RSP, 0x28);
            em_alu_ri(&eb, 1, 0, HR_RSP, fsz);
            em_test_rr(&eb, 4, HR_RAX, HR_RAX); /* ZF=1 iff AOT_WR_OK */
            eb_u8(&eb, 0xC3);
        }
        /* cold_rd16_tramp: r8=ea -> loads xmm0, sets ZF=1 iff fault */
        while (eb.pos & 15u) eb_u8(&eb, 0x90);
        ds->cold_rd16_tramp = (void *)(eb.buf + eb.pos);
        em_endbr64(&eb);
        em_alu_ri(&eb, 1, 5, HR_RSP, 0x48); /* [0x20..0x2F]=buf16, [0x30]=r10, [0x38]=r11 */
        em_st64(&eb, HR_RSP, 0x30, HR_R10);
        em_st64(&eb, HR_RSP, 0x38, HR_R11);
        em_mov64_rr(&eb, HR_RCX, HR_RBP);
        em_lea64(&eb, HR_RDX, HR_RBX, -AOT_CTX_RBX_BIAS);
        em_lea64(&eb, HR_R9, HR_RSP, 0x20);
        em_call_helper(&eb, DYN_H_READ16_SLOW);
        em_movdqu_ld(&eb, 0, HR_RSP, 0x20);
        em_ld64(&eb, HR_R10, HR_RSP, 0x30);
        em_ld64(&eb, HR_R11, HR_RSP, 0x38);
        em_alu_ri(&eb, 1, 0, HR_RSP, 0x48);
        em_test_rr(&eb, 4, HR_RAX, HR_RAX);
        eb_u8(&eb, 0xC3);

        /* cold_wr16_tramp: r8=ea, xmm0=val */
        while (eb.pos & 15u) eb_u8(&eb, 0x90);
        ds->cold_wr16_tramp = (void *)(eb.buf + eb.pos);
        em_endbr64(&eb);
        em_alu_ri(&eb, 1, 5, HR_RSP, 0x48); /* [0x20..0x2F]=buf16, [0x30]=r10, [0x38]=r11 */
        em_movdqu_st(&eb, HR_RSP, 0x20, 0);
        em_st64(&eb, HR_RSP, 0x30, HR_R10);
        em_st64(&eb, HR_RSP, 0x38, HR_R11);
        em_mov64_rr(&eb, HR_RCX, HR_RBP);
        em_lea64(&eb, HR_RDX, HR_RBX, -AOT_CTX_RBX_BIAS);
        em_lea64(&eb, HR_R9, HR_RSP, 0x20);
        em_call_helper(&eb, DYN_H_WRITE16_SLOW);
        em_ld64(&eb, HR_R10, HR_RSP, 0x30);
        em_ld64(&eb, HR_R11, HR_RSP, 0x38);
        em_alu_ri(&eb, 1, 0, HR_RSP, 0x48);
        em_test_rr(&eb, 4, HR_RAX, HR_RAX);
        eb_u8(&eb, 0xC3);

        /* cold_rd32_tramp: r8=ea -> loads ymm0, sets ZF=1 iff fault */
        while (eb.pos & 15u) eb_u8(&eb, 0x90);
        ds->cold_rd32_tramp = (void *)(eb.buf + eb.pos);
        em_endbr64(&eb);
        em_alu_ri(&eb, 1, 5, HR_RSP, 0x58); /* [0x20..0x3F]=buf32, [0x40]=r10, [0x48]=r11 */
        em_st64(&eb, HR_RSP, 0x40, HR_R10);
        em_st64(&eb, HR_RSP, 0x48, HR_R11);
        em_mov64_rr(&eb, HR_RCX, HR_RBP);
        em_lea64(&eb, HR_RDX, HR_RBX, -AOT_CTX_RBX_BIAS);
        em_lea64(&eb, HR_R9, HR_RSP, 0x20);
        em_call_helper(&eb, DYN_H_READ32_SLOW);
        eb_u8(&eb, 0xC5); eb_u8(&eb, 0xFE); eb_u8(&eb, 0x6F); em_mem_disp(&eb, 0, HR_RSP, 0x20); /* vmovdqu ymm0, [rsp+0x20] */
        em_ld64(&eb, HR_R10, HR_RSP, 0x40);
        em_ld64(&eb, HR_R11, HR_RSP, 0x48);
        em_alu_ri(&eb, 1, 0, HR_RSP, 0x58);
        em_test_rr(&eb, 4, HR_RAX, HR_RAX);
        eb_u8(&eb, 0xC3);

        /* cold_wr32_tramp: r8=ea, ymm0=val */
        while (eb.pos & 15u) eb_u8(&eb, 0x90);
        ds->cold_wr32_tramp = (void *)(eb.buf + eb.pos);
        em_endbr64(&eb);
        em_alu_ri(&eb, 1, 5, HR_RSP, 0x58);
        eb_u8(&eb, 0xC5); eb_u8(&eb, 0xFE); eb_u8(&eb, 0x7F); em_mem_disp(&eb, 0, HR_RSP, 0x20); /* vmovdqu [rsp+0x20], ymm0 */
        eb_u8(&eb, 0xC5); eb_u8(&eb, 0xF8); eb_u8(&eb, 0x77); /* vzeroupper */
        em_st64(&eb, HR_RSP, 0x40, HR_R10);
        em_st64(&eb, HR_RSP, 0x48, HR_R11);
        em_mov64_rr(&eb, HR_RCX, HR_RBP);
        em_lea64(&eb, HR_RDX, HR_RBX, -AOT_CTX_RBX_BIAS);
        em_lea64(&eb, HR_R9, HR_RSP, 0x20);
        em_call_helper(&eb, DYN_H_WRITE32_SLOW);
        em_ld64(&eb, HR_R10, HR_RSP, 0x40);
        em_ld64(&eb, HR_R11, HR_RSP, 0x48);
        em_alu_ri(&eb, 1, 0, HR_RSP, 0x58);
        em_test_rr(&eb, 4, HR_RAX, HR_RAX);
        eb_u8(&eb, 0xC3);

        /* cold_probe_tramp: r8=ea, r9=w */
        while (eb.pos & 15u) eb_u8(&eb, 0x90);
        ds->cold_probe_tramp = (void *)(eb.buf + eb.pos);
        em_endbr64(&eb);
        em_alu_ri(&eb, 1, 5, HR_RSP, 0x38);
        em_st64(&eb, HR_RSP, 0x20, HR_R10);
        em_st64(&eb, HR_RSP, 0x28, HR_R11);
        em_mov64_rr(&eb, HR_RCX, HR_RBP);
        em_lea64(&eb, HR_RDX, HR_RBX, -AOT_CTX_RBX_BIAS);
        em_call_helper(&eb, DYN_H_PROBE_WRITE);
        em_ld64(&eb, HR_R10, HR_RSP, 0x20);
        em_ld64(&eb, HR_R11, HR_RSP, 0x28);
        em_alu_ri(&eb, 1, 0, HR_RSP, 0x38);
        em_test_rr(&eb, 4, HR_RAX, HR_RAX);
        eb_u8(&eb, 0xC3);

        /* cold_cross_tramp: r8=next_va, r9=smc_va */
        while (eb.pos & 15u) eb_u8(&eb, 0x90);
        ds->cold_cross_tramp = (void *)(eb.buf + eb.pos);
        em_endbr64(&eb);
        em_alu_ri(&eb, 1, 5, HR_RSP, 0x38);
        em_st64(&eb, HR_RSP, 0x20, HR_R10);
        em_st64(&eb, HR_RSP, 0x28, HR_R11);
        em_mov64_rr(&eb, HR_RCX, HR_RBP);
        em_lea64(&eb, HR_RDX, HR_RBX, -AOT_CTX_RBX_BIAS);
        em_call_helper(&eb, DYN_H_CROSS_CHECK);
        em_ld64(&eb, HR_R10, HR_RSP, 0x20);
        em_ld64(&eb, HR_R11, HR_RSP, 0x28);
        em_alu_ri(&eb, 1, 0, HR_RSP, 0x38);
        em_test_rr(&eb, 4, HR_RAX, HR_RAX);
        eb_u8(&eb, 0xC3);

        /* Checked page-chunked ERMS REP STOSB/W/D/Q fast stubs (k=0..3 -> w=1,2,4,8).
         * Preconditions: DF=0, r11(guest_rcx)>0, rax(avail_budget)>=1.
         * Returns: rdi=updated guest_rdi, r11=remaining guest_rcx, rax=done, rcx=rem_todo (0 iff budget slice completed cleanly).
         * Invariants: write_tlb strictly excludes code frames, RO pages, ram_zero & unmapped pages;
         * any TLB miss or page-straddling element exits immediately with exact rdi/r11/rax(done)/rcx(>0). */
        for (int k = 0; k < 4; k++) {
            while (eb.pos & 15u) eb_u8(&eb, 0x90);
            ds->rep_stos_fast[k] = (void *)(eb.buf + eb.pos);
            em_endbr64(&eb);
            em_alu_rr(&eb, 8, 7, HR_RAX, HR_R11); /* cmp avail, r11 */
            em_cmovcc_rr(&eb, 8, 7, HR_RAX, HR_R11); /* cmova rax, r11 -> rax = orig_todo = min(avail, r11) */
            em_alu_rr(&eb, 8, 5, HR_R11, HR_RAX); /* r11 = tail = orig_rcx - orig_todo */
            eb_u8(&eb, 0x41); eb_u8(&eb, 0x53);   /* push r11 (tail) */
            eb_u8(&eb, 0x50);                     /* push rax (orig_todo) */
            em_mov64_rr(&eb, HR_R11, HR_RAX);     /* r11 = rem_todo */
            em_mov64_rr(&eb, HR_R8, HR_RDI);      /* r8 = cur_dst_va */
            uint32_t loop_pos = eb.pos;
            em_mov64_rr(&eb, HR_RCX, HR_R8);
            em_mov32_rr(&eb, HR_RDX, HR_R8);
            em_shift_ri(&eb, 1, 5, HR_RCX, 12);
            em_shift_ri(&eb, 0, 5, HR_RDX, 8);
            em_rex(&eb, 1, HR_RCX, 0, HR_RBX); eb_u8(&eb, 0x0B); em_mem_disp(&eb, HR_RCX, HR_RBX, AOT_OFF_GEN_SHIFT);
            em_alu_ri(&eb, 0, 4, HR_RDX, (int32_t)(AOT_TLB_MASK << 4));
            em_rex(&eb, 1, HR_RCX, HR_RDX, HR_RBX); eb_u8(&eb, 0x39); em_mem_sib(&eb, HR_RCX, HR_RBX, HR_RDX, 0, AOT_OFF_WRITE_TLB);
            uint32_t j_miss = em_jcc_rel32(&eb, 5);
            em_rex(&eb, 1, HR_RDX, HR_RDX, HR_RBX); eb_u8(&eb, 0x8B); em_mem_sib(&eb, HR_RDX, HR_RBX, HR_RDX, 0, AOT_OFF_WRITE_TLB + 8);
            em_mov32_rr(&eb, HR_RAX, HR_R8);
            em_alu_ri(&eb, 0, 4, HR_RAX, 4095);
            em_mov_ri32(&eb, HR_RCX, 4096u);
            em_alu_rr(&eb, 4, 5, HR_RCX, HR_RAX); /* ecx = 4096 - (cur_dst_va & 4095), zero-extended u64 */
            uint32_t j_strad = 0u;
            if (k > 0) {
                em_shift_ri(&eb, 0, 5, HR_RCX, (uint8_t)k);
                em_test_rr(&eb, 4, HR_RCX, HR_RCX);
                j_strad = em_jcc_rel32(&eb, 4);
            }
            em_alu_rr(&eb, 8, 7, HR_R11, HR_RCX);
            em_cmovcc_rr(&eb, 8, 2, HR_RCX, HR_R11); /* rcx = min(r11, page_rem_elems) */
            em_alu_rr(&eb, 8, 5, HR_R11, HR_RCX);
            em_lea64_sib(&eb, HR_RDI, HR_RDX, HR_R8, 0, 0); /* host_dst = write_tlb.delta + cur_dst_va */
            em_mov64_rr(&eb, HR_RAX, HR_RCX);
            if (k > 0) em_shift_ri(&eb, 1, 4, HR_RAX, (uint8_t)k);
            em_alu_rr(&eb, 8, 0, HR_R8, HR_RAX);
            em_mov64_rr(&eb, HR_RAX, HR_R14);
            eb_u8(&eb, 0xF3);
            if (k == 0) { eb_u8(&eb, 0xAA); }
            else if (k == 1) { eb_u8(&eb, 0x66); eb_u8(&eb, 0xAB); }
            else if (k == 2) { eb_u8(&eb, 0xAB); }
            else { eb_u8(&eb, 0x48); eb_u8(&eb, 0xAB); }
            em_test_rr(&eb, 8, HR_R11, HR_R11);
            uint32_t j_back = em_jcc_rel32(&eb, 5);
            eb_patch32(&eb, j_back, (int32_t)loop_pos - (int32_t)(j_back + 4u));
            eb_patch32(&eb, j_miss, (int32_t)eb.pos - (int32_t)(j_miss + 4u));
            if (k > 0) eb_patch32(&eb, j_strad, (int32_t)eb.pos - (int32_t)(j_strad + 4u));
            em_mov64_rr(&eb, HR_RDI, HR_R8);
            em_mov64_rr(&eb, HR_RCX, HR_R11); /* rcx = rem_todo (0 iff budget slice completed cleanly) */
            eb_u8(&eb, 0x58);                 /* pop rax (orig_todo) */
            em_alu_rr(&eb, 8, 5, HR_RAX, HR_R11); /* rax = done */
            eb_u8(&eb, 0x5A);                 /* pop rdx (tail) */
            em_alu_rr(&eb, 8, 0, HR_R11, HR_RDX); /* r11 = rem_todo + tail */
            eb_u8(&eb, 0xC3);
        }

        /* Checked page-chunked ERMS REP MOVSB/W/D/Q fast stubs (k=0..3 -> w=1,2,4,8).
         * Preconditions: DF=0, r11(guest_rcx)>0, rax(avail_budget)>=1.
         * Host REP MOVSB/W/D/Q with DF=0 preserves exact architectural forward overlap semantics
         * even across aliased physical frames; any read/write TLB miss or page straddle falls back cleanly. */
        for (int k = 0; k < 4; k++) {
            while (eb.pos & 15u) eb_u8(&eb, 0x90);
            ds->rep_movs_fast[k] = (void *)(eb.buf + eb.pos);
            em_endbr64(&eb);
            em_alu_rr(&eb, 8, 7, HR_RAX, HR_R11); /* cmp avail, r11 */
            em_cmovcc_rr(&eb, 8, 7, HR_RAX, HR_R11); /* cmova rax, r11 -> rax = orig_todo = min(avail, r11) */
            em_alu_rr(&eb, 8, 5, HR_R11, HR_RAX); /* r11 = tail */
            eb_u8(&eb, 0x41); eb_u8(&eb, 0x53);   /* push r11 (tail) */
            eb_u8(&eb, 0x50);                     /* push rax (orig_todo) */
            em_mov64_rr(&eb, HR_R11, HR_RAX);     /* r11 = rem_todo */
            em_mov64_rr(&eb, HR_R8, HR_RDI);      /* r8 = cur_dst_va */
            em_mov64_rr(&eb, HR_R9, HR_RSI);      /* r9 = cur_src_va */
            uint32_t loop_pos = eb.pos;
            /* write_tlb check for r8 -> rdi = dst_delta */
            em_mov64_rr(&eb, HR_RCX, HR_R8);
            em_mov32_rr(&eb, HR_RDX, HR_R8);
            em_shift_ri(&eb, 1, 5, HR_RCX, 12);
            em_shift_ri(&eb, 0, 5, HR_RDX, 8);
            em_rex(&eb, 1, HR_RCX, 0, HR_RBX); eb_u8(&eb, 0x0B); em_mem_disp(&eb, HR_RCX, HR_RBX, AOT_OFF_GEN_SHIFT);
            em_alu_ri(&eb, 0, 4, HR_RDX, (int32_t)(AOT_TLB_MASK << 4));
            em_rex(&eb, 1, HR_RCX, HR_RDX, HR_RBX); eb_u8(&eb, 0x39); em_mem_sib(&eb, HR_RCX, HR_RBX, HR_RDX, 0, AOT_OFF_WRITE_TLB);
            uint32_t j_dmiss = em_jcc_rel32(&eb, 5);
            em_rex(&eb, 1, HR_RDI, HR_RDX, HR_RBX); eb_u8(&eb, 0x8B); em_mem_sib(&eb, HR_RDI, HR_RBX, HR_RDX, 0, AOT_OFF_WRITE_TLB + 8);
            /* read_tlb check for r9 -> rsi = src_delta */
            em_mov64_rr(&eb, HR_RCX, HR_R9);
            em_mov32_rr(&eb, HR_RDX, HR_R9);
            em_shift_ri(&eb, 1, 5, HR_RCX, 12);
            em_shift_ri(&eb, 0, 5, HR_RDX, 8);
            em_rex(&eb, 1, HR_RCX, 0, HR_RBX); eb_u8(&eb, 0x0B); em_mem_disp(&eb, HR_RCX, HR_RBX, AOT_OFF_GEN_SHIFT);
            em_alu_ri(&eb, 0, 4, HR_RDX, (int32_t)(AOT_TLB_MASK << 4));
            em_rex(&eb, 1, HR_RCX, HR_RDX, HR_RBX); eb_u8(&eb, 0x39); em_mem_sib(&eb, HR_RCX, HR_RBX, HR_RDX, 0, 0);
            uint32_t j_smiss = em_jcc_rel32(&eb, 5);
            em_rex(&eb, 1, HR_RSI, HR_RDX, HR_RBX); eb_u8(&eb, 0x8B); em_mem_sib(&eb, HR_RSI, HR_RBX, HR_RDX, 0, 8);
            /* chunk_elems = min(r11, (4096 - max(r8 & 4095, r9 & 4095)) >> k) */
            em_mov32_rr(&eb, HR_RAX, HR_R8);
            em_mov32_rr(&eb, HR_RDX, HR_R9);
            em_alu_ri(&eb, 0, 4, HR_RAX, 4095);
            em_alu_ri(&eb, 0, 4, HR_RDX, 4095);
            em_alu_rr(&eb, 4, 7, HR_RAX, HR_RDX);
            em_cmovcc_rr(&eb, 4, 2, HR_RAX, HR_RDX); /* eax = max(dst_off, src_off) */
            em_mov_ri32(&eb, HR_RCX, 4096u);
            em_alu_rr(&eb, 4, 5, HR_RCX, HR_RAX);
            uint32_t j_strad = 0u;
            if (k > 0) {
                em_shift_ri(&eb, 0, 5, HR_RCX, (uint8_t)k);
                em_test_rr(&eb, 4, HR_RCX, HR_RCX);
                j_strad = em_jcc_rel32(&eb, 4);
            }
            em_alu_rr(&eb, 8, 7, HR_R11, HR_RCX);
            em_cmovcc_rr(&eb, 8, 2, HR_RCX, HR_R11);
            em_alu_rr(&eb, 8, 5, HR_R11, HR_RCX);
            em_alu_rr(&eb, 8, 0, HR_RDI, HR_R8);
            em_alu_rr(&eb, 8, 0, HR_RSI, HR_R9);
            em_mov64_rr(&eb, HR_RAX, HR_RCX);
            if (k > 0) em_shift_ri(&eb, 1, 4, HR_RAX, (uint8_t)k);
            em_alu_rr(&eb, 8, 0, HR_R8, HR_RAX);
            em_alu_rr(&eb, 8, 0, HR_R9, HR_RAX);
            eb_u8(&eb, 0xF3);
            if (k == 0) { eb_u8(&eb, 0xA4); }
            else if (k == 1) { eb_u8(&eb, 0x66); eb_u8(&eb, 0xA5); }
            else if (k == 2) { eb_u8(&eb, 0xA5); }
            else { eb_u8(&eb, 0x48); eb_u8(&eb, 0xA5); }
            em_test_rr(&eb, 8, HR_R11, HR_R11);
            uint32_t j_back = em_jcc_rel32(&eb, 5);
            eb_patch32(&eb, j_back, (int32_t)loop_pos - (int32_t)(j_back + 4u));
            eb_patch32(&eb, j_dmiss, (int32_t)eb.pos - (int32_t)(j_dmiss + 4u));
            eb_patch32(&eb, j_smiss, (int32_t)eb.pos - (int32_t)(j_smiss + 4u));
            if (k > 0) eb_patch32(&eb, j_strad, (int32_t)eb.pos - (int32_t)(j_strad + 4u));
            em_mov64_rr(&eb, HR_RDI, HR_R8);
            em_mov64_rr(&eb, HR_RSI, HR_R9);
            em_mov64_rr(&eb, HR_RCX, HR_R11); /* rcx = rem_todo (0 iff budget slice completed cleanly) */
            eb_u8(&eb, 0x58);                 /* pop rax (orig_todo) */
            em_alu_rr(&eb, 8, 5, HR_RAX, HR_R11); /* rax = done */
            eb_u8(&eb, 0x5A);                 /* pop rdx (tail) */
            em_alu_rr(&eb, 8, 0, HR_R11, HR_RDX); /* r11 = rem_todo + tail */
            eb_u8(&eb, 0xC3);
        }
    }

    /* Seal slab 0 permanently as PAGE_EXECUTE_READ! */
    uint32_t oldp = 0;
    if (eb.oom || !dyn_vprotect(base, DYN_SLAB_BYTES, DYN_PAGE_EXECUTE_READ, &oldp)) {
        if (ds->tab && g_dyn_vfree) g_dyn_vfree(ds->tab, 0, DYN_MEM_RELEASE);
        if (g_dyn_vfree) g_dyn_vfree(base, 0, DYN_MEM_RELEASE);
        ds->tab = NULL;
        ds->base = NULL;
        ds->failed = 1;
        return 0;
    }
    ds->inited = 1;
    return 1;
}

static int dyn_init_vcpu(DynVcpuState *dv, AotCtx *ctx) {
    DynShared *ds = &g_dyn_shared;
    if (dv->inited) {
        if (ctx->dyn_helpers[DYN_H_EXIT] == NULL) dyn_init_helpers(ctx, ds, dv);
        return 1;
    }
    if (dv->failed || !g_dyn_enabled || !g_dyn_valloc || !g_dyn_vprotect) return 0;
    if (!ds->inited) {
        dyn_lock(&ds->compile_lock);
        int ok = dyn_init_shared_locked();
        dyn_unlock(&ds->compile_lock);
        if (!ok) { dv->failed = 1; return 0; }
    }
    /* Commit only RW data, never a code alias. An interior address of ds->base
     * must not be passed to MEM_RELEASE, even if a later allocation fails. */
    int near_links = CHRIX_RIP_TABLE && dv == &g_dyn_vcpus[0];
    dv->links = near_links ? (DynLinkSlot *)(ds->base + DYN_RIP_TABLE_OFF)
                           : (DynLinkSlot *)g_dyn_valloc(NULL, DYN_LINK_BYTES, DYN_MEM_RESERVE, DYN_PAGE_NOACCESS);
    if (!dv->links) { dv->failed = 1; return 0; }
    dv->frame_va = (uint64_t *)g_dyn_valloc(NULL, (size_t)g_registry_pages * sizeof(uint64_t), DYN_MEM_COMMIT | DYN_MEM_RESERVE, DYN_PAGE_READWRITE);
    dv->scratch  = g_dyn_valloc(NULL, 65536u, DYN_MEM_COMMIT | DYN_MEM_RESERVE, DYN_PAGE_READWRITE);
    if (!dv->frame_va || !dv->scratch || !g_dyn_valloc(dv->links, 65536u, DYN_MEM_COMMIT, DYN_PAGE_READWRITE)) {
        if (dv->scratch && g_dyn_vfree) g_dyn_vfree(dv->scratch, 0, DYN_MEM_RELEASE);
        if (dv->frame_va && g_dyn_vfree) g_dyn_vfree(dv->frame_va, 0, DYN_MEM_RELEASE);
        if (!near_links && g_dyn_vfree) g_dyn_vfree(dv->links, 0, DYN_MEM_RELEASE);
        dv->scratch = NULL; dv->frame_va = NULL; dv->links = NULL; dv->links_committed = 0u; dv->failed = 1; return 0;
    }
    dv->links_committed = 65536u;
    dv->active_exec = 0u;
    dv->active_compile = 0u;
    dv->link_cur = 0u;
    dv->link_end = 0u;
    dv->slab_start = 0u;
    dv->slab_rx_end = 0u;
    dv->pos = 0u;
    dv->rw_page_start = 0u;
    dv->rw_page_len = 0u;
    dv->n_partial = 0u;
    dv->par_burst = 0u;
    dv->last_other_compiles = 0ULL;
    dv->inflight_waiters = NULL;
    dv->active_rx = 1;
    dv->seen_epoch = __atomic_load_n(&ds->cache_epoch, __ATOMIC_ACQUIRE);
    ctx->last_dyn_epoch = dv->seen_epoch;
    dv->inited = 1;
    __atomic_fetch_add(&ds->n_vcpus_inited, 1u, __ATOMIC_RELEASE);
#ifdef CHRIX_AOT_PROFILE
    dyn_prof_register_vcpu((uint32_t)(ctx - g_ctxs));
#endif
    aot_zero_fast(ctx->exec_tag, sizeof(ctx->exec_tag));
    dyn_init_helpers(ctx, ds, dv);
    return 1;
}

/* ---------- Fast Guest x86-64 Instruction Decoder ---------- */

enum {
    DOP_FALLBACK = 0,
    DOP_NOP,
    DOP_MOV,          /* reg <- reg */
    DOP_IMM,          /* reg <- imm */
    DOP_LEA,          /* reg <- ea */
    DOP_LOAD,         /* reg <- [ea] */
    DOP_STORE,        /* [ea] <- reg */
    DOP_STORE_IMM,    /* [ea] <- imm */
    DOP_MOVZX,        /* reg <- zx(reg/[ea], sub=src_w) */
    DOP_MOVSX,        /* reg <- sx(reg/[ea], sub=src_w) */
    DOP_PUSH,         /* push reg */
    DOP_PUSH_IMM,     /* push imm */
    DOP_PUSH_MEM,     /* push [ea] */
    DOP_POP,          /* pop reg */
    DOP_POP_MEM,      /* pop [ea] */
    DOP_LEAVE,
    DOP_ALU_RR,       /* dst op= src (sub=0..7) */
    DOP_ALU_RI,       /* dst op= imm (sub=0..7) */
    DOP_ALU_RM,       /* dst op= [ea] (sub=0..7) */
    DOP_ALU_MR,       /* [ea] op= src (sub=0..7; sub=7 is CMP_MR) */
    DOP_ALU_MI,       /* [ea] op= imm (sub=0..7; sub=7 is CMP_MI) */
    DOP_TEST_RR,
    DOP_TEST_RI,
    DOP_TEST_MR,
    DOP_TEST_MI,
    DOP_INCDEC_R,     /* sub: 0=INC, 1=DEC */
    DOP_INCDEC_M,
    DOP_NOT_R,
    DOP_NEG_R,
    DOP_NOT_M,
    DOP_NEG_M,
    DOP_SHIFT_RI,     /* sub: 0,1,4,5,7 */
    DOP_SHIFT_CL,
    DOP_SHLD_SHRD,    /* sub: bit0=right, bit1=cl */
    DOP_IMUL_R,       /* dst = dst * (src/[ea]) */
    DOP_IMUL_I,       /* dst = (src/[ea]) * imm */
    DOP_MULDIV,       /* sub: 4=MUL,5=IMUL,6=DIV,7=IDIV */
    DOP_CMOV,         /* sub: cc 0..15 */
    DOP_SETCC,        /* sub: cc 0..15 */
    DOP_BSWAP,
    DOP_SIGNEXT,      /* sub: 0=CBW/CWDE/CDQE, 1=CWD/CDQ/CQO */
    DOP_XCHG_R,
    DOP_XCHG_M,
    DOP_CMPXCHG,
    DOP_XADD,
    DOP_LOCK_RMW,     /* sub: aot_lock_rmw_mem op */
    DOP_BT_R,         /* sub: low3=4..7, 0x80=imm */
    DOP_BSF_BSR,      /* sub: 0=BSF, 1=BSR */
    DOP_TZ_LZCNT,     /* sub: 0=TZCNT, 1=LZCNT */
    DOP_POPCNT,
    DOP_CRC32,
    DOP_REP_MOVS,
    DOP_REP_STOS,
    DOP_SSE_MOV,      /* sub: 0=MOVUPS/DQU ld, 1=st, 2=MOVAPS/DQA ld, 3=st, 4=MOVSD/Q ld, 5=MOVSD/Q st, 6=MOVSS ld, 7=st, 8=MOVD/Q x<-r/m, 9=MOVD/Q r/m<-x */
    DOP_SSE_LOGIC,    /* sub: 0=AND,1=ANDN,2=OR,3=XOR (128-bit) */
    DOP_SSE_SCALAR,   /* sub: bit8=is_sd(64)/ss(32), low8=0x58 ADD,0x59 MUL,0x5C SUB,0x5E DIV,0x51 SQRT,0x5D MIN,0x5F MAX */
    DOP_SSE_UCOMI,    /* sub: bit0=quiet(UCOMI), bit1=is_sd */
    DOP_SSE_CVT,      /* sub: 0=CVTSI2SD,1=CVTSI2SS,2=CVTTSD2SI,3=CVTTSS2SI,4=CVTSD2SS,5=CVTSS2SD */
    DOP_SSE_MOVMSK,   /* sub: 0=PMOVMSKB, 1=MOVMSKPS, 2=MOVMSKPD */
    DOP_SSE_PACKED,   /* sub: low8=op, bit8=is_0f38, bit9=has_imm(70), bit10=shift_imm(71..73), bits11..12=pfx(0=66,1=F2,2=F3), bits13..15=sub3 */
    DOP_SSE_HALF,     /* sub: 0=12(MOVLPS/LPD/HLPS), 1=13(MOVLPS/LPD st), 2=16(MOVHPS/HPD/LHPS), 3=17(MOVHPS/HPD st) */
    DOP_VZERO,        /* sub: 0=VZEROUPPER, 1=VZEROALL */
    DOP_VEX,          /* imm = dyn_pack_vex(...), sub = touches_flags */
    DOP_FLAGOP,       /* sub: 0=CLC, 1=STC, 2=CLD, 3=STD */
    DOP_SSE_PACKFP,   /* sub: low8=op(51/58/59/5C/5D/5E/5F/14/15/C6), bit8=is_pd(66), bit9=has_imm(C6) */
    DOP_FENCE,        /* sub: 0=LFENCE, 1=MFENCE, 2=SFENCE */
    DOP_SHIFT_MEM,    /* sub: low3=k(0,1,4,5,7), bit7=use_cl */
    DOP_SHA_AES,      /* sub: bit8=is_aes, low4=kind (0..6=SHA, 0x100..0x106=AES/PCLMUL/KEYGEN) */
    DOP_MOVBE,        /* sub: 0=load, 1=store; w=2,4,8 */
    DOP_SSE_PCMPSTR,  /* sub: 0=ESTRM, 1=ESTRI, 2=ISTRM, 3=ISTRI; w=4/8 for ESTR */
    DOP_MXCSR,        /* sub: 2=LDMXCSR, 3=STMXCSR */
    DOP_SSE_EXTR_INSR,/* sub: 0=PINSRW, 1=PEXTRW(C5), 2=PEXTRB, 3=PEXTRW(3A15), 4=PEXTRD/Q, 5=PINSRB, 6=PINSRD/Q */
    DOP_SSE_CMPFP,    /* sub: 0=PS, 1=PD, 2=SS, 3=SD */
    DOP_SSE_CVT2,     /* sub: 0=PS2PD, 1=PD2PS, 2=DQ2PS, 3=PS2DQ, 4=TTPS2DQ, 5=TTPD2DQ, 6=PD2DQ, 7=DQ2PD */
    DOP_SSE_ROUND,    /* sub: 0=PS, 1=PD, 2=SS, 3=SD */
    DOP_SSE_PMOVX,    /* sub: s3 (0x20..25 SX, 0x30..35 ZX) */
    DOP_SSE_BLENDV,   /* sub: s3 (0x10=PBLENDVB, 0x14=BLENDVPS, 0x15=BLENDVPD) */
    DOP_BT_M,         /* mem BT/BTS/BTR/BTC; sub: low3=4..7, 0x80=imm8 */
    DOP_CPUID,        /* CPUID */
    DOP_JMP,
    DOP_JCC,
    DOP_JRCXZ,
    DOP_CALL_REL,
    DOP_CALL_IND,
    DOP_JMP_IND,
    DOP_RET,
    DOP_SYSCALL,
};

typedef struct DynInsn {
    uint16_t off;       /* byte offset within 4 KiB page */
    uint16_t end;       /* end byte offset within 4 KiB page (<= 4096) */
    uint8_t  op;
    uint8_t  w;         /* 1, 2, 4, 8 */
    uint8_t  dst;       /* 0..15 */
    uint8_t  src;       /* 0..15 */
    uint16_t sub;
    int8_t   base;      /* -1 none, 0..15 */
    int8_t   index;     /* -1 none, 0..15 */
    uint8_t  scale;     /* 0,1,2,3 (power of 2) */
    uint8_t  seg;       /* 0 none, 1 FS, 2 GS */
    uint8_t  flags;     /* bit0=is_mem, bit1=rip_rel, bit2=addr32, bit3=dst_hi8, bit4=src_hi8, bit5=locked, bit6=dead_fl, bit7=skip_fused */
    uint8_t  pad;
    int64_t  disp;
    int64_t  imm;
} DynInsn;

#define DF_MEM     1u
#define DF_RIP     2u
#define DF_A32     4u
#define DF_DHI8    8u
#define DF_SHI8    16u
#define DF_LOCK    32u
#define DF_DEADFL  64u
#define DF_SKIP    128u

static __forceinline int dyn_is_term(uint8_t op) {
    return op == DOP_JMP || op == DOP_JCC || op == DOP_JRCXZ || op == DOP_CALL_REL || op == DOP_CALL_IND ||
           op == DOP_JMP_IND || op == DOP_RET || op == DOP_SYSCALL || op == DOP_FALLBACK;
}
static __forceinline int dyn_reads_fl(const DynInsn *d) {
    if (d->op == DOP_JCC || d->op == DOP_CMOV || d->op == DOP_SETCC || d->op == DOP_REP_MOVS || d->op == DOP_REP_STOS) return 1;
    if ((d->op >= DOP_ALU_RR && d->op <= DOP_ALU_MI) && (d->sub == 2 || d->sub == 3)) return 1;
    return 0;
}
static __forceinline int dyn_defines_all_fl(const DynInsn *d) {
    if (d->op >= DOP_ALU_RR && d->op <= DOP_TEST_MI) return !(d->sub == 2 || d->sub == 3);
    if (d->op == DOP_NEG_R || d->op == DOP_NEG_M || d->op == DOP_SSE_UCOMI || d->op == DOP_SSE_PCMPSTR) return 1;
    return 0;
}
static __forceinline int dyn_may_exit(const DynInsn *d) {
    if ((d->flags & DF_MEM) || (d->pad & 0x80u)) return 1;
    if (d->op == DOP_PUSH || d->op == DOP_PUSH_IMM || d->op == DOP_PUSH_MEM || d->op == DOP_POP ||
        d->op == DOP_POP_MEM || d->op == DOP_LEAVE || d->op == DOP_MULDIV || d->op == DOP_REP_MOVS ||
        d->op == DOP_REP_STOS || d->op == DOP_SSE_SCALAR || d->op == DOP_SSE_UCOMI || d->op == DOP_SSE_CVT ||
        d->op == DOP_SSE_PACKFP || d->op == DOP_VZERO || d->op == DOP_VEX ||
        d->op == DOP_MXCSR || d->op == DOP_SSE_CMPFP || d->op == DOP_SSE_CVT2 || d->op == DOP_SSE_ROUND)
        return 1;
    return dyn_is_term(d->op);
}
#if DYN_GPR_ENABLED
/* R8 is otherwise scratch. Only these straight-line emitters leave it free
 * (including their flags paths). Exclude every fusion/defer marker, bridge,
 * partial register and helper path. The caller also cuts before a Jcc pair. */
static int dyn_gpr_safe(const DynInsn *d) {
    if (d->pad || (d->flags & ~DF_DEADFL) || d->seg || d->end > 4096u ||
        (d->w != 4 && d->w != 8) || dyn_may_exit(d)) return 0;
    switch (d->op) {
        case DOP_MOV: case DOP_IMM: case DOP_TEST_RR:
        case DOP_INCDEC_R: case DOP_NOT_R: case DOP_NEG_R:
            return 1;
        case DOP_ALU_RR: case DOP_ALU_RI:
            return d->sub <= 7u && d->sub != 2u && d->sub != 3u;
        case DOP_SHIFT_RI:
            return (d->sub == 0 || d->sub == 1 || d->sub == 4 || d->sub == 5 || d->sub == 7) &&
                   (d->imm & (d->w == 8 ? 63 : 31)) != 0;
        default: return 0;
    }
}

typedef struct DynGprUse {
    uint16_t saved;
    uint8_t uses, load, dirty;
} DynGprUse;

typedef struct DynGprIsland {
    uint16_t end; /* exclusive, also skips rescanning unprofitable islands */
    uint8_t guest, load, dirty;
} DynGprIsland;

static __forceinline void dyn_gpr_note(DynGprUse *use, unsigned g, int read, int write, int saved) {
    if (g < 8u || g >= 16u) return;
    DynGprUse *u = &use[g - 8u];
    if (read && !u->dirty) u->load = 1;
    if (write) u->dirty = 1;
    u->uses++;
    u->saved = (uint16_t)(u->saved + saved);
}

/* Count a lower bound on removed host instructions, not just references.
 * In particular a 64-bit ALU immediate already folds the state slot into
 * one instruction. A full definition before the first read needs no load. */
static DynGprIsland dyn_plan_gpr(const DynInsn *bb, uint16_t start, uint16_t limit) {
    DynGprUse use[8] = {0};
    DynGprIsland plan = {0};
    uint16_t i = start;
    for (; i < limit && dyn_gpr_safe(&bb[i]); ++i) {
        const DynInsn *d = &bb[i];
        int write = d->sub != 7u;
        switch (d->op) {
            case DOP_IMM:
                dyn_gpr_note(use, d->dst, 0, 1, 0);
                break;
            case DOP_MOV:
                /* A 32-bit memory destination uses a temporary plus zero extension. */
                if (d->src != d->dst)
                    dyn_gpr_note(use, d->src, 1, 0, d->w == 8 && dyn_pin_hr(d->dst) < 0);
                dyn_gpr_note(use, d->dst, d->src == d->dst, 1,
                             d->w == 4 ? 2 : dyn_pin_hr(d->src) < 0);
                break;
            case DOP_ALU_RR:
                if (d->sub == 6u && d->dst == d->src) { /* xor reg,reg */
                    dyn_gpr_note(use, d->dst, 0, 1, 1);
                    break;
                }
                if (d->src != d->dst)
                    dyn_gpr_note(use, d->src, 1, 0, dyn_pin_hr(d->dst) >= 0);
                dyn_gpr_note(use, d->dst, 1, write, 1 + write);
                break;
            case DOP_ALU_RI:
                dyn_gpr_note(use, d->dst, 1, write, d->w == 4 ? 1 + write : 0);
                break;
            case DOP_TEST_RR:
                if (d->src != d->dst) dyn_gpr_note(use, d->src, 1, 0, 1);
                dyn_gpr_note(use, d->dst, 1, 0, 1);
                break;
            case DOP_INCDEC_R: case DOP_NOT_R: case DOP_NEG_R: case DOP_SHIFT_RI:
                dyn_gpr_note(use, d->dst, 1, 1, 2);
                break;
        }
    }
    plan.end = i;
    int best = 0, best_uses = 0;
    for (unsigned k = 0; k < 8; ++k) {
        const DynGprUse *u = &use[k];
        int net = u->saved - u->load - u->dirty;
        if (u->uses < 2 || net <= 0 || net < best || (net == best && u->uses <= best_uses)) continue;
        best = net;
        best_uses = u->uses;
        plan.guest = (uint8_t)(k + 8u);
        plan.load = u->load;
        plan.dirty = u->dirty;
    }
    return plan;
}
#endif

static __forceinline int dyn_is_pure_load(const DynInsn *d) {
    return (d->op == DOP_LOAD || d->op == DOP_MOVZX || d->op == DOP_MOVSX || d->op == DOP_POP) && !(d->pad & 0x80u);
}
static __forceinline int dyn_may_exit_nonload(const DynInsn *d) {
    if (dyn_is_pure_load(d)) return 0;
    return dyn_may_exit(d);
}
/* Flag-liveness view of exits: an exit that resumes at the SAME guest instruction on the SAME path
 * (demand-paging/COW fault, SMC re-entry at next RIP, TLB-miss cold replay) never lets a flag value
 * escape, because the analysed path still kills the flags before reading them. Pure loads already
 * used this rule; plain stores/pushes and memory-form CMP/TEST/ALU are the same case. Terminators,
 * fallbacks, cross-page bridges and FP-exception-capable ops keep forcing flags live. */
static __forceinline int dyn_exit_needs_fl(const DynInsn *d) {
    if (d->pad & 0x80u) return 1;
    switch (d->op) {
        case DOP_LOAD: case DOP_MOVZX: case DOP_MOVSX: case DOP_POP: case DOP_LEA:
        case DOP_STORE: case DOP_STORE_IMM: case DOP_PUSH: case DOP_PUSH_IMM:
        case DOP_MOVBE: case DOP_SSE_MOV:
        case DOP_ALU_RM: case DOP_ALU_MR: case DOP_ALU_MI:
        case DOP_TEST_MR: case DOP_TEST_MI:
            return 0;
        default:
            return dyn_may_exit(d);
    }
}

static int dyn_read_u_lim(const uint8_t *page, uint32_t lim, uint32_t *pos, uint32_t start, int n, uint64_t *out) {
    if (*pos + (uint32_t)n > lim || (*pos - start) + (uint32_t)n > 15u) return 0;
    uint64_t v = 0;
    __builtin_memcpy(&v, page + *pos, (size_t)n);
    *pos += (uint32_t)n;
    *out = v;
    return 1;
}
#define dyn_read_u(PAGE, POSP, START, N, OUTP) dyn_read_u_lim((PAGE), buf_lim, (POSP), (START), (N), (OUTP))
static __forceinline int64_t dyn_sext(uint64_t v, int bytes) {
    if (bytes == 1) return (int64_t)(int8_t)v;
    if (bytes == 2) return (int64_t)(int16_t)v;
    if (bytes == 4) return (int64_t)(int32_t)v;
    return (int64_t)v;
}

static int dyn_parse_ea_lim(const uint8_t *page, uint32_t buf_lim, uint32_t *pos, uint32_t start, uint8_t spec, uint8_t rex, DynInsn *di) {
    uint8_t mod = spec >> 6;
    uint8_t rm = (uint8_t)((spec & 7u) + ((rex & 1u) << 3));
    di->base = -1; di->index = -1; di->scale = 0; di->disp = 0;
    if (mod == 3u) {
        di->src = rm;
        return 1;
    }
    di->flags |= DF_MEM;
    if ((spec & 7u) == 4u) {
        uint64_t sb = 0;
        if (!dyn_read_u(page, pos, start, 1, &sb)) return 0;
        uint8_t sib = (uint8_t)sb;
        di->scale = sib >> 6;
        uint8_t ix = (uint8_t)(((sib >> 3) & 7u) + ((rex & 2u) << 2));
        uint8_t bs = (uint8_t)((sib & 7u) + ((rex & 1u) << 3));
        if (ix != 4u) di->index = (int8_t)ix;
        if (mod == 0u && (sib & 7u) == 5u) {
            uint64_t dv = 0;
            if (!dyn_read_u(page, pos, start, 4, &dv)) return 0;
            di->disp = dyn_sext(dv, 4);
            return 1;
        }
        di->base = (int8_t)bs;
    } else if (mod == 0u && (spec & 7u) == 5u) {
        uint64_t dv = 0;
        if (!dyn_read_u(page, pos, start, 4, &dv)) return 0;
        di->flags |= DF_RIP;
        di->disp = dyn_sext(dv, 4);
        return 1;
    } else {
        di->base = (int8_t)rm;
    }
    if (mod == 1u) {
        uint64_t dv = 0;
        if (!dyn_read_u(page, pos, start, 1, &dv)) return 0;
        di->disp = dyn_sext(dv, 1);
    } else if (mod == 2u) {
        uint64_t dv = 0;
        if (!dyn_read_u(page, pos, start, 4, &dv)) return 0;
        di->disp = dyn_sext(dv, 4);
    }
    return 1;
}
#define dyn_parse_ea(PAGE, POSP, START, SPEC, REX, DI) dyn_parse_ea_lim((PAGE), buf_lim, (POSP), (START), (SPEC), (REX), (DI))

static void dyn_decode_one_buf(const uint8_t *page, uint32_t buf_lim, uint32_t start, DynInsn *di) {
    __builtin_memset(di, 0, sizeof(*di));
    di->off = (uint16_t)start;
    di->end = (uint16_t)(start + 1u);
    di->op = DOP_FALLBACK;
    di->base = -1; di->index = -1;

    uint32_t pos = start;
    uint8_t rex = 0, has_rex = 0, p66 = 0, f2 = 0, f3 = 0, locked = 0, seg = 0, addr32 = 0;
    uint64_t tb = 0;
    if (!dyn_read_u(page, &pos, start, 1, &tb)) return;
    uint8_t b = (uint8_t)tb;
    for (;;) {
        if (b >= 0x40u && b <= 0x4Fu) {
            has_rex = 1; rex = (uint8_t)(b - 0x40u);
            if (!dyn_read_u(page, &pos, start, 1, &tb)) return;
            b = (uint8_t)tb; continue;
        }
        if (b == 0xF0u) locked = 1;
        else if (b == 0xF3u) { f3 = 1; f2 = 0; }
        else if (b == 0xF2u) { f2 = 1; f3 = 0; }
        else if (b == 0x67u) addr32 = 1;
        else if (b == 0x66u) p66 = 1;
        else if (b == 0x64u) seg = 1;
        else if (b == 0x65u) seg = 2;
        else if (b == 0x26u || b == 0x2Eu || b == 0x36u || b == 0x3Eu) { /* ignored seg hints */ }
        else break;
        has_rex = 0; rex = 0;
        if (!dyn_read_u(page, &pos, start, 1, &tb)) return;
        b = (uint8_t)tb;
    }

    uint8_t op = b;
    uint8_t w = (rex & 8u) ? 8u : (p66 ? 2u : 4u);
    di->seg = seg;
    if (addr32) di->flags |= DF_A32;
    if (locked) di->flags |= DF_LOCK;

    #define HI8(r) (!has_rex && (r) >= 4u && (r) <= 7u)
    #define FINISH(OPK) do { di->op = (OPK); di->end = (uint16_t)pos; return; } while(0)

    /* NOPs, PAUSE (F3 90), PREFETCH (0F 18), Fences (0F AE /5../7), & ENDBR64 */
    if (!locked && !f2) {
        if (op == 0x90u && (rex & 1u) == 0u) FINISH(DOP_NOP);
        if (op == 0x0Fu && f3 && !p66 && pos + 2u <= buf_lim && page[pos] == 0x1Eu) {
            uint8_t b3 = page[pos + 1u];
            if ((!has_rex && (b3 == 0xFAu || b3 == 0xFBu)) || (b3 & 0xF8u) == 0xC8u) {
                pos += 2u; if (pos - start <= 15u) FINISH(DOP_NOP);
                return;
            }
        }
        if (op == 0x0Fu && !f3 && pos < buf_lim && (page[pos] == 0x1Fu || page[pos] == 0x18u)) {
            pos++;
            uint64_t sp = 0;
            if (!dyn_read_u(page, &pos, start, 1, &sp)) return;
            if (!dyn_parse_ea(page, &pos, start, (uint8_t)sp, rex, di)) return;
            di->flags = 0; FINISH(DOP_NOP);
        }
        if (op == 0x0Fu && !f3 && !p66 && pos + 1u < buf_lim && page[pos] == 0xAEu &&
            (page[pos + 1u] >= 0xE8u && page[pos + 1u] <= 0xFFu)) {
            pos += 2u; if (pos - start <= 15u) FINISH(DOP_NOP);
            return;
        }
    }

    /* REP MOVS / STOS (exact architectural retirement under CHRIX_ARCHITECTURAL_STEPS:
       completes -> 1 step; partial/fault/partial-SMC -> 0 steps for this insn). */
    if (f3 && !locked && (op == 0xA4u || op == 0xA5u || op == 0xAAu || op == 0xABu) && !addr32 && seg == 0) {
        di->w = (op == 0xA4u || op == 0xAAu) ? 1u : w;
        FINISH((op == 0xA4u || op == 0xA5u) ? DOP_REP_MOVS : DOP_REP_STOS);
    }

    /* LOCK-prefixed atomic RMW */
    if (locked) {
        if (f2 || f3) return;
        if (op == 0x0Fu) {
            uint64_t s2 = 0, sp = 0;
            if (!dyn_read_u(page, &pos, start, 1, &s2) || !dyn_read_u(page, &pos, start, 1, &sp)) return;
            if (sp >= 0xC0u) return;
            if (!dyn_parse_ea(page, &pos, start, (uint8_t)sp, rex, di)) return;
            uint8_t rg = (uint8_t)(((sp >> 3) & 7u) + ((rex & 4u) << 1));
            if (s2 == 0xB0u || s2 == 0xB1u) {
                di->w = (s2 == 0xB0u) ? 1u : w;
                if (di->w == 1u && HI8(rg)) return;
                di->src = rg; FINISH(DOP_CMPXCHG);
            }
            if (s2 == 0xC0u || s2 == 0xC1u) {
                di->w = (s2 == 0xC0u) ? 1u : w;
                if (di->w == 1u && HI8(rg)) return;
                di->src = rg; FINISH(DOP_XADD);
            }
            if ((s2 == 0xABu || s2 == 0xB3u || s2 == 0xBBu) && !p66 && w >= 2u) {
                di->w = w; di->src = rg;
                di->sub = (s2 == 0xABu) ? 5u : (s2 == 0xB3u) ? 6u : 7u;
                FINISH(DOP_BT_M);
            }
            if (s2 == 0xBAu && ((sp >> 3) & 7u) >= 5u && !p66 && w >= 2u) {
                uint64_t iv = 0;
                if (!dyn_read_u(page, &pos, start, 1, &iv)) return;
                di->w = w; di->sub = (uint16_t)(((sp >> 3) & 7u) | 0x80u); di->imm = (int64_t)iv;
                FINISH(DOP_BT_M);
            }
            return;
        }
        if (op <= 0x3Du && (op & 7u) <= 1u) {
            uint8_t k = op >> 3;
            if (k != 0 && k != 1 && k != 4 && k != 5 && k != 6) return;
            uint64_t sp = 0;
            if (!dyn_read_u(page, &pos, start, 1, &sp) || sp >= 0xC0u) return;
            if (!dyn_parse_ea(page, &pos, start, (uint8_t)sp, rex, di)) return;
            uint8_t rg = (uint8_t)(((sp >> 3) & 7u) + ((rex & 4u) << 1));
            di->w = (op & 1u) ? w : 1u;
            if (di->w == 1u && HI8(rg)) return;
            di->sub = k; di->src = rg; di->dst = 0; FINISH(DOP_LOCK_RMW);
        }
        if (op == 0x80u || op == 0x81u || op == 0x83u) {
            uint64_t sp = 0, iv = 0;
            if (!dyn_read_u(page, &pos, start, 1, &sp) || sp >= 0xC0u) return;
            if (!dyn_parse_ea(page, &pos, start, (uint8_t)sp, rex, di)) return;
            uint8_t k = (uint8_t)((sp >> 3) & 7u);
            if (k != 0 && k != 1 && k != 4 && k != 5 && k != 6) return;
            uint8_t cw = (op == 0x80u) ? 1u : w;
            int ib = (op == 0x80u || op == 0x83u) ? 1 : (cw < 4 ? cw : 4);
            if (!dyn_read_u(page, &pos, start, ib, &iv)) return;
            di->w = cw; di->sub = k; di->dst = 255; /* imm marker */
            di->imm = (op == 0x80u) ? (int64_t)iv : dyn_sext(iv, ib);
            FINISH(DOP_LOCK_RMW);
        }
        if (op == 0xFEu || op == 0xFFu) {
            uint64_t sp = 0;
            if (!dyn_read_u(page, &pos, start, 1, &sp) || sp >= 0xC0u) return;
            if (!dyn_parse_ea(page, &pos, start, (uint8_t)sp, rex, di)) return;
            uint8_t sub2 = (uint8_t)((sp >> 3) & 7u);
            if (sub2 > 1u) return;
            di->w = (op == 0xFEu) ? 1u : w;
            di->sub = (uint16_t)(8u + sub2); di->dst = 255; di->imm = 1;
            FINISH(DOP_LOCK_RMW);
        }
        if (op == 0x86u || op == 0x87u) {
            uint64_t sp = 0;
            if (!dyn_read_u(page, &pos, start, 1, &sp) || sp >= 0xC0u) return;
            if (!dyn_parse_ea(page, &pos, start, (uint8_t)sp, rex, di)) return;
            uint8_t rg = (uint8_t)(((sp >> 3) & 7u) + ((rex & 4u) << 1));
            di->w = (op == 0x86u) ? 1u : w;
            if (di->w == 1u && HI8(rg)) return;
            di->src = rg; FINISH(DOP_XCHG_M);
        }
        return;
    }

    /* VEX 2-byte (C5) & 3-byte (C4) prefixes (AVX/AVX2/BMI1/BMI2/FMA) */
    if (!locked && !has_rex && !p66 && !f2 && !f3 && (op == 0xC5u || op == 0xC4u)) {
        uint8_t vR, vX = 0, vB = 0, vMap = 1, vW = 0, vVvvv, vL, vPp;
        if (op == 0xC5u) {
            uint64_t b1v = 0; if (!dyn_read_u(page, &pos, start, 1, &b1v)) return;
            uint8_t b1 = (uint8_t)b1v;
            vR = ((b1 >> 7) ^ 1u) & 1u;
            vVvvv = ((~b1) >> 3) & 15u;
            vL = (b1 >> 2) & 1u;
            vPp = b1 & 3u;
        } else {
            uint64_t b1v = 0, b2v = 0;
            if (!dyn_read_u(page, &pos, start, 1, &b1v) || !dyn_read_u(page, &pos, start, 1, &b2v)) return;
            uint8_t b1 = (uint8_t)b1v, b2 = (uint8_t)b2v;
            vR = ((b1 >> 7) ^ 1u) & 1u;
            vX = ((b1 >> 6) ^ 1u) & 1u;
            vB = ((b1 >> 5) ^ 1u) & 1u;
            vMap = b1 & 31u;
            if (vMap < 1u || vMap > 3u) return;
            vW = (b2 >> 7) & 1u;
            vVvvv = ((~b2) >> 3) & 15u;
            vL = (b2 >> 2) & 1u;
            vPp = b2 & 3u;
        }
        uint64_t vopv = 0; if (!dyn_read_u(page, &pos, start, 1, &vopv)) return;
        uint8_t vop = (uint8_t)vopv;
        /* VZEROUPPER / VZEROALL (no ModRM!) */
        if (vMap == 1u && vop == 0x77u && vPp == 0u && vVvvv == 0u) {
            di->sub = vL;
            FINISH(DOP_VZERO);
        }
        uint64_t spv = 0; if (!dyn_read_u(page, &pos, start, 1, &spv)) return;
        uint8_t sp = (uint8_t)spv;
        /* VGATHER* (0F 38 90..93): VSIB memory addressing (vindex=4 is valid xmm4/ymm4!) */
        if (vMap == 2u && vPp == 1u && vop >= 0x90u && vop <= 0x93u) {
            if (addr32) return; /* rare 67-prefix VSIB -> Engine.V3.cs */
            uint8_t mod = sp >> 6;
            if (mod == 3u || (sp & 7u) != 4u) return; /* #UD -> Engine.V3.cs */
            uint64_t sb = 0;
            if (!dyn_read_u(page, &pos, start, 1, &sb)) return;
            uint8_t sib = (uint8_t)sb;
            uint8_t vscale = sib >> 6;
            uint8_t vidx = (uint8_t)(((sib >> 3) & 7u) | (vX << 3));
            uint8_t bs = (uint8_t)((sib & 7u) | (vB << 3));
            uint8_t rg_g = (uint8_t)(((sp >> 3) & 7u) | (vR << 3));
            if (rg_g == vVvvv || rg_g == vidx || vVvvv == vidx) return; /* #UD aliasing -> Engine.V3.cs */
            di->flags |= DF_MEM;
            di->base = -1; di->index = -1; di->scale = 0; di->disp = 0;
            if (mod == 0u && (sib & 7u) == 5u) {
                uint64_t dv = 0; if (!dyn_read_u(page, &pos, start, 4, &dv)) return;
                di->disp = dyn_sext(dv, 4);
            } else {
                di->base = (int8_t)bs;
                if (mod == 1u) {
                    uint64_t dv = 0; if (!dyn_read_u(page, &pos, start, 1, &dv)) return;
                    di->disp = dyn_sext(dv, 1);
                } else if (mod == 2u) {
                    uint64_t dv = 0; if (!dyn_read_u(page, &pos, start, 4, &dv)) return;
                    di->disp = dyn_sext(dv, 4);
                }
            }
            di->sub = 0u;
            di->imm = (int64_t)dyn_pack_vex(vop, vMap, vPp, vL, vW, 1u, 0u, rg_g, vVvvv, vidx, vscale, 0u);
            FINISH(DOP_VEX);
        }
        uint8_t vrex = (uint8_t)((vW << 3) | (vR << 2) | (vX << 1) | vB);
        if (!dyn_parse_ea(page, &pos, start, sp, vrex, di)) return;
        uint8_t rg = (uint8_t)(((sp >> 3) & 7u) | (vR << 3));
        uint8_t sub3 = (sp >> 3) & 7u;
        uint8_t im = (di->flags & DF_MEM) ? 1u : 0u;
        /* VLDMXCSR (C5 F8 AE /2) & VSTMXCSR (C5 F8 AE /3) */
        if (vMap == 1u && !vL && vPp == 0u && vVvvv == 0u && vop == 0xAEu && im && (sub3 == 2u || sub3 == 3u)) {
            di->sub = sub3;
            FINISH(DOP_MXCSR);
        }
        uint8_t rm = im ? 0u : di->src;
        uint8_t has_imm = 0u, touches_fl = 0u, ok = 0u;

        if (vMap == 1u) {
            if (vop == 0x10u || vop == 0x11u) {
                if ((vPp <= 1u) || ((vPp == 2u || vPp == 3u) && !vL)) ok = 1u;
            } else if (vop == 0x28u || vop == 0x29u) {
                if (vPp <= 1u) ok = 1u;
            } else if (vop == 0x6Fu || vop == 0x7Fu) {
                if (vPp == 1u || vPp == 2u) ok = 1u;
            } else if (!vL && ((vop == 0x6Eu && vPp == 1u) || (vop == 0x7Eu && (vPp == 1u || vPp == 2u)) || (vop == 0xD6u && vPp == 1u))) {
                ok = 1u;
            } else if ((vop == 0x12u && vPp == 3u) || ((vop == 0x12u || vop == 0x16u) && vPp == 2u)) {
                ok = 1u;
            } else if (!vL && (vPp <= 1u) && (vop == 0x12u || vop == 0x16u || ((vop == 0x13u || vop == 0x17u) && im))) {
                ok = 1u;
            } else if (!vL && (vop == 0x2Eu || vop == 0x2Fu) && vPp <= 1u) {
                ok = 1u; touches_fl = 1u;
            } else if (!vL && (vPp == 2u || vPp == 3u) &&
                       (vop == 0x51u || vop == 0x58u || vop == 0x59u || vop == 0x5Cu || vop == 0x5Du || vop == 0x5Eu || vop == 0x5Fu ||
                        vop == 0x2Au || vop == 0x2Cu || vop == 0x2Du || vop == 0x5Au)) {
                ok = 1u;
            } else if (!vL && (vPp == 2u || vPp == 3u) && vop == 0xC2u) {
                ok = 1u; has_imm = 1u;
            } else if ((vPp <= 1u) && (vop == 0xC2u || vop == 0xC6u)) {
                ok = 1u; has_imm = 1u;
            } else if (!vL && vPp == 1u && (vop == 0xC4u || (vop == 0xC5u && !im))) {
                ok = 1u; has_imm = 1u;
            } else if ((vop == 0x14u || vop == 0x15u) && vPp <= 1u) {
                ok = 1u;
            } else if ((vop == 0x5Au && vPp <= 1u) || (vop == 0x5Bu && (vPp == 0u || vPp == 1u || vPp == 2u)) ||
                       (vop == 0xE6u && (vPp == 1u || vPp == 2u || vPp == 3u))) {
                ok = 1u;
            } else if (vop == 0xD7u && vPp == 1u && !im) {
                ok = 1u;
            } else if (vop == 0x50u && vPp <= 1u && !im) {
                ok = 1u;
            } else if (vop == 0x70u && vPp >= 1u) {
                ok = 1u; has_imm = 1u;
            } else if ((vop == 0x71u || vop == 0x72u || vop == 0x73u) && vPp == 1u && !im) {
                if (sub3 == 2u || sub3 == 6u || (vop != 0x73u && sub3 == 4u) || (vop == 0x73u && (sub3 == 3u || sub3 == 7u))) {
                    ok = 1u; has_imm = 1u;
                }
            } else if ((vPp <= 1u && (vop == 0x51u || (vop >= 0x54u && vop <= 0x59u) || (vop >= 0x5Cu && vop <= 0x5Fu))) ||
                       (vPp == 1u && (vop == 0xDBu || vop == 0xDFu || vop == 0xEBu || vop == 0xEFu ||
                        (vop >= 0x60u && vop <= 0x6Du) || vop == 0x74u || vop == 0x75u || vop == 0x76u ||
                        vop == 0xD1u || vop == 0xD2u || vop == 0xD3u || vop == 0xD4u || vop == 0xD5u ||
                        vop == 0xD8u || vop == 0xD9u || vop == 0xDAu || vop == 0xDCu || vop == 0xDDu || vop == 0xDEu ||
                        vop == 0xE0u || vop == 0xE1u || vop == 0xE2u || vop == 0xE3u || vop == 0xE4u || vop == 0xE5u ||
                        vop == 0xE8u || vop == 0xE9u || vop == 0xEAu || vop == 0xECu || vop == 0xEDu || vop == 0xEEu ||
                        vop == 0xF1u || vop == 0xF2u || vop == 0xF3u || vop == 0xF4u || vop == 0xF5u || vop == 0xF6u ||
                        (vop >= 0xF8u && vop <= 0xFEu)))) {
                ok = 1u;
            }
        } else if (vMap == 2u) {
            if (!vL && vop == 0xF2u && vPp == 0u) { ok = 1u; touches_fl = 1u; }
            else if (!vL && vop == 0xF3u && vPp == 0u && sub3 >= 1u && sub3 <= 3u) { ok = 1u; touches_fl = 1u; }
            else if (!vL && vop == 0xF5u && (vPp == 0u || vPp == 2u || vPp == 3u)) { ok = 1u; touches_fl = (vPp == 0u); }
            else if (!vL && vop == 0xF6u && vPp == 3u) { ok = 1u; }
            else if (!vL && vop == 0xF7u) { ok = 1u; touches_fl = (vPp == 0u); }
            else if (vPp == 1u) {
                if (vop == 0x17u || vop == 0x0Eu || vop == 0x0Fu) { ok = 1u; touches_fl = 1u; }
                else if (vop == 0x18u || vop == 0x58u || vop == 0x19u || vop == 0x59u || vop == 0x78u || vop == 0x79u ||
                         ((vop == 0x1Au || vop == 0x5Au) && vL && im) ||
                         (vop >= 0x20u && vop <= 0x25u) || (vop >= 0x30u && vop <= 0x35u) ||
                         (vop <= 0x0Du) || (vop >= 0x1Cu && vop <= 0x1Eu) || (vL && (vop == 0x16u || vop == 0x36u)) ||
                         vop == 0x28u || vop == 0x29u || vop == 0x2Bu || vop == 0x37u || (vop >= 0x38u && vop <= 0x40u) ||
                         vop == 0x45u || vop == 0x46u || vop == 0x47u ||
                         (vop == 0x13u && vW == 0u && vVvvv == 0u) ||
                         (!vL && ((vop == 0xDBu && vVvvv == 0u) || (vop >= 0xDCu && vop <= 0xDFu))) ||
                         (vop >= 0x96u && vop <= 0xBEu &&
                          ((vop & 0x0Fu) == 6u || (vop & 0x0Fu) == 7u || (vop & 0x0Fu) == 8u ||
                           (vop & 0x0Fu) == 0xAu || (vop & 0x0Fu) == 0xCu || (vop & 0x0Fu) == 0xEu)) ||
                         (!vL && vop >= 0x99u && vop <= 0xBFu && ((vop & 0x0Fu) == 9u || (vop & 0x0Fu) == 0xBu || (vop & 0x0Fu) == 0xDu || (vop & 0x0Fu) == 0xFu))) {
                    ok = 1u;
                }
            }
        } else if (vMap == 3u) {
            if (!vL && vPp == 3u && vop == 0xF0u) { ok = 1u; has_imm = 1u; }
            else if (vPp == 1u && ((vL && (vop == 0x18u || vop == 0x19u || vop == 0x38u || vop == 0x39u || vop == 0x06u || vop == 0x46u || (vW && vVvvv == 0u && (vop == 0x00u || vop == 0x01u)))) ||
                                   (!vL && (vop == 0x0Au || vop == 0x0Bu || vop == 0x14u || vop == 0x15u || vop == 0x16u || vop == 0x20u || vop == 0x22u || vop == 0x44u || (vop == 0xDFu && vVvvv == 0u))) ||
                                   (vop == 0x1Du && vW == 0u && vVvvv == 0u) ||
                                   ((vop == 0x04u || vop == 0x05u) && vW == 0u && vVvvv == 0u) ||
                                   ((vop == 0x4Au || vop == 0x4Bu || vop == 0x4Cu) && vW == 0u) ||
                                   vop == 0x02u || vop == 0x0Cu || vop == 0x0Du || vop == 0x0Eu || vop == 0x0Fu)) {
                ok = 1u; has_imm = 1u;
            }
        }
        if (!ok) return;
        uint64_t iv = 0;
        if (has_imm) {
            if (!dyn_read_u(page, &pos, start, 1, &iv)) return;
            /* Reject unsupported VROUNDSD/SS imm8 up front so fallback is immediate */
            if (vMap == 1u && vop == 0xC2u && (iv & 31u) > 31u) return;
            if (vMap == 3u && (vop == 0x0Au || vop == 0x0Bu) && ((iv & 15u) > 12u || ((iv & 15u) >= 5u && (iv & 15u) <= 7u))) return;
        }
        di->sub = touches_fl;
        di->imm = (int64_t)dyn_pack_vex(vop, vMap, vPp, vL, vW, im, has_imm, rg, vVvvv, rm, (uint8_t)iv, sub3);
        FINISH(DOP_VEX);
    }

    /* Two-byte 0F opcodes */
    if (op == 0x0Fu) {
        uint64_t s2v = 0;
        if (!dyn_read_u(page, &pos, start, 1, &s2v)) return;
        uint8_t s2 = (uint8_t)s2v;

        if (s2 == 0x05u && !p66 && !f2 && !f3) FINISH(DOP_SYSCALL);
        if (s2 == 0xA2u && !p66 && !f2 && !f3) FINISH(DOP_CPUID);

        /* Jcc rel32 */
        if (s2 >= 0x80u && s2 <= 0x8Fu && !p66 && !f2 && !f3) {
            uint64_t dv = 0;
            if (!dyn_read_u(page, &pos, start, 4, &dv)) return;
            di->sub = (uint16_t)(s2 - 0x80u);
            di->imm = dyn_sext(dv, 4);
            FINISH(DOP_JCC);
        }

        /* BSWAP r32/r64 */
        if (s2 >= 0xC8u && s2 <= 0xCFu && !p66 && !f2 && !f3) {
            di->w = (rex & 8u) ? 8u : 4u;
            di->dst = (uint8_t)((s2 - 0xC8u) + ((rex & 1u) << 3));
            FINISH(DOP_BSWAP);
        }

        /* CRC32 (F2 0F 38 F0/F1), SHA-NI (0F 38 C8..CD), AES-NI (66 0F 38 DB..DF), & SSSE3/SSE4.1 (66 0F 38 xx) */
        if (s2 == 0x38u && !f3) {
            uint64_t s3 = 0, sp = 0;
            if (!dyn_read_u(page, &pos, start, 1, &s3)) return;
            if (f2) {
                if (s3 != 0xF0u && s3 != 0xF1u) return;
                if (!dyn_read_u(page, &pos, start, 1, &sp)) return;
                if (!dyn_parse_ea(page, &pos, start, (uint8_t)sp, rex, di)) return;
                uint8_t rg = (uint8_t)(((sp >> 3) & 7u) + ((rex & 4u) << 1));
                uint8_t cw = (s3 == 0xF0u) ? 1u : w;
                if (cw == 1u && !(di->flags & DF_MEM) && HI8(di->src)) return;
                di->w = cw; di->dst = rg;
                FINISH(DOP_CRC32);
            }
            if (s3 == 0xF0u || s3 == 0xF1u) { /* MOVBE r, m / m, r */
                if (!dyn_read_u(page, &pos, start, 1, &sp)) return;
                if (!dyn_parse_ea(page, &pos, start, (uint8_t)sp, rex, di)) return;
                if (!(di->flags & DF_MEM)) return;
                uint8_t rg = (uint8_t)(((sp >> 3) & 7u) + ((rex & 4u) << 1));
                di->w = w;
                if (s3 == 0xF0u) { di->dst = rg; di->sub = 0u; }
                else             { di->src = rg; di->sub = 1u; }
                FINISH(DOP_MOVBE);
            }
            if (!p66 && s3 >= 0xC8u && s3 <= 0xCDu) { /* SHA-NI: SHA1NEXTE/MSG1/MSG2, SHA256RNDS2/MSG1/MSG2 */
                if (!dyn_read_u(page, &pos, start, 1, &sp)) return;
                if (!dyn_parse_ea(page, &pos, start, (uint8_t)sp, rex, di)) return;
                di->dst = (uint8_t)(((sp >> 3) & 7u) + ((rex & 4u) << 1));
                di->sub = (uint16_t)(s3 - 0xC8u);
                FINISH(DOP_SHA_AES);
            }
            if (p66 && s3 >= 0xDBu && s3 <= 0xDFu) { /* AES-NI: AESIMC/AESENC/AESENCLAST/AESDEC/AESDECLAST */
                if (!dyn_read_u(page, &pos, start, 1, &sp)) return;
                if (!dyn_parse_ea(page, &pos, start, (uint8_t)sp, rex, di)) return;
                di->dst = (uint8_t)(((sp >> 3) & 7u) + ((rex & 4u) << 1));
                di->sub = (uint16_t)(0x100u | (s3 - 0xDBu));
                FINISH(DOP_SHA_AES);
            }
            if (p66 && (s3 == 0x10u || s3 == 0x14u || s3 == 0x15u)) { /* PBLENDVB / BLENDVPS / BLENDVPD */
                if (!dyn_read_u(page, &pos, start, 1, &sp)) return;
                if (!dyn_parse_ea(page, &pos, start, (uint8_t)sp, rex, di)) return;
                di->dst = (uint8_t)(((sp >> 3) & 7u) + ((rex & 4u) << 1));
                di->sub = (uint16_t)s3;
                FINISH(DOP_SSE_BLENDV);
            }
            if (p66 && ((s3 >= 0x20u && s3 <= 0x25u) || (s3 >= 0x30u && s3 <= 0x35u))) { /* PMOVSX / PMOVZX */
                if (!dyn_read_u(page, &pos, start, 1, &sp)) return;
                if (!dyn_parse_ea(page, &pos, start, (uint8_t)sp, rex, di)) return;
                di->dst = (uint8_t)(((sp >> 3) & 7u) + ((rex & 4u) << 1));
                di->sub = (uint16_t)s3;
                FINISH(DOP_SSE_PMOVX);
            }
            if (p66 && (s3 == 0x00u || s3 == 0x17u || (s3 >= 0x1Cu && s3 <= 0x1Eu) ||
                        s3 == 0x28u || s3 == 0x29u || s3 == 0x2Bu || s3 == 0x37u || (s3 >= 0x38u && s3 <= 0x40u))) {
                if (!dyn_read_u(page, &pos, start, 1, &sp)) return;
                if (!dyn_parse_ea(page, &pos, start, (uint8_t)sp, rex, di)) return;
                di->dst = (uint8_t)(((sp >> 3) & 7u) + ((rex & 4u) << 1));
                di->sub = (uint16_t)(0x100u | (uint16_t)s3);
                FINISH(DOP_SSE_PACKED);
            }
            return;
        }
        /* Legacy 0F 3A: PCMPISTRI/M, PCMPESTRI/M, ROUND*, PEXTR*, PINSR*, PALIGNR, BLEND*, PCLMULQDQ, AESKEYGENASSIST, SHA1RNDS4 */
        if (s2 == 0x3Au && !f2 && !f3) {
            uint64_t s3 = 0, sp = 0, iv = 0;
            if (!dyn_read_u(page, &pos, start, 1, &s3)) return;
            if (!p66 && s3 == 0xCCu) { /* SHA1RNDS4 */
                if (!dyn_read_u(page, &pos, start, 1, &sp)) return;
                if (!dyn_parse_ea(page, &pos, start, (uint8_t)sp, rex, di)) return;
                if (!dyn_read_u(page, &pos, start, 1, &iv)) return;
                di->dst = (uint8_t)(((sp >> 3) & 7u) + ((rex & 4u) << 1));
                di->sub = 6u; di->imm = (int64_t)iv;
                FINISH(DOP_SHA_AES);
            }
            if (p66 && (s3 == 0x44u || s3 == 0xDFu)) { /* PCLMULQDQ / AESKEYGENASSIST */
                if (!dyn_read_u(page, &pos, start, 1, &sp)) return;
                if (!dyn_parse_ea(page, &pos, start, (uint8_t)sp, rex, di)) return;
                if (!dyn_read_u(page, &pos, start, 1, &iv)) return;
                di->dst = (uint8_t)(((sp >> 3) & 7u) + ((rex & 4u) << 1));
                di->sub = (s3 == 0x44u) ? 0x105u : 0x106u; di->imm = (int64_t)iv;
                FINISH(DOP_SHA_AES);
            }
            if (p66 && s3 >= 0x60u && s3 <= 0x63u) { /* PCMPESTRM/PCMPESTRI/PCMPISTRM/PCMPISTRI (SSE4.2!) */
                if (!dyn_read_u(page, &pos, start, 1, &sp)) return;
                if (!dyn_parse_ea(page, &pos, start, (uint8_t)sp, rex, di)) return;
                if (!dyn_read_u(page, &pos, start, 1, &iv)) return;
                di->dst = (uint8_t)(((sp >> 3) & 7u) + ((rex & 4u) << 1));
                di->w = (rex & 8u) ? 8u : 4u;
                di->sub = (uint16_t)(s3 - 0x60u);
                di->imm = (int64_t)iv;
                FINISH(DOP_SSE_PCMPSTR);
            }
            if (p66 && s3 >= 0x08u && s3 <= 0x0Bu) { /* ROUNDPS/PD/SS/SD */
                if (!dyn_read_u(page, &pos, start, 1, &sp)) return;
                if (!dyn_parse_ea(page, &pos, start, (uint8_t)sp, rex, di)) return;
                if (!dyn_read_u(page, &pos, start, 1, &iv)) return;
                di->dst = (uint8_t)(((sp >> 3) & 7u) + ((rex & 4u) << 1));
                di->sub = (uint16_t)(s3 - 0x08u);
                di->imm = (int64_t)iv;
                FINISH(DOP_SSE_ROUND);
            }
            if (p66 && (s3 == 0x14u || s3 == 0x15u || s3 == 0x16u || s3 == 0x20u || s3 == 0x22u)) { /* PEXTRB/W/D/Q & PINSRB/D/Q */
                if (!dyn_read_u(page, &pos, start, 1, &sp)) return;
                if (!dyn_parse_ea(page, &pos, start, (uint8_t)sp, rex, di)) return;
                if (!dyn_read_u(page, &pos, start, 1, &iv)) return;
                uint8_t rg = (uint8_t)(((sp >> 3) & 7u) + ((rex & 4u) << 1));
                di->w = (rex & 8u) ? 8u : 4u;
                di->imm = (int64_t)iv;
                if (s3 <= 0x16u) {
                    di->dst = di->src; di->src = rg;
                    di->sub = (s3 == 0x14u) ? 2u : (s3 == 0x15u) ? 3u : 4u;
                } else {
                    di->dst = rg;
                    di->sub = (s3 == 0x20u) ? 5u : 6u;
                }
                FINISH(DOP_SSE_EXTR_INSR);
            }
            if (p66 && (s3 == 0x0Cu || s3 == 0x0Du || s3 == 0x0Eu || s3 == 0x0Fu)) {
                if (!dyn_read_u(page, &pos, start, 1, &sp)) return;
                if (!dyn_parse_ea(page, &pos, start, (uint8_t)sp, rex, di)) return;
                if (!dyn_read_u(page, &pos, start, 1, &iv)) return;
                di->dst = (uint8_t)(((sp >> 3) & 7u) + ((rex & 4u) << 1));
                di->sub = (uint16_t)(0x800u | (uint16_t)s3);
                di->imm = (int64_t)iv;
                FINISH(DOP_SSE_PACKED);
            }
            return;
        }
        /* ENDBR64 (F3 0F 1E FA) / ENDBR32 / RDSSPD/Q -> NOP */
        if (s2 == 0x1Eu && f3 && !p66 && !f2) {
            uint64_t b3 = 0;
            if (!dyn_read_u(page, &pos, start, 1, &b3)) return;
            if ((!has_rex && (b3 == 0xFAu || b3 == 0xFBu)) || (b3 & 0xF8u) == 0xC8u) FINISH(DOP_NOP);
            return;
        }
        /* LFENCE/MFENCE/SFENCE (0F AE E8/F0/F8) + LDMXCSR (0F AE /2) + STMXCSR (0F AE /3) */
        if (s2 == 0xAEu && !p66 && !f2 && !f3) {
            uint64_t spf = 0;
            if (!dyn_read_u(page, &pos, start, 1, &spf)) return;
            if ((spf & 0xF8u) == 0xE8u || (spf & 0xF8u) == 0xF0u || (spf & 0xF8u) == 0xF8u) {
                di->sub = ((spf & 0xF8u) == 0xE8u) ? 0u : ((spf & 0xF8u) == 0xF0u) ? 1u : 2u;
                FINISH(DOP_FENCE);
            }
            if (spf < 0xC0u && (((spf >> 3) & 7u) == 2u || ((spf >> 3) & 7u) == 3u)) {
                if (!dyn_parse_ea(page, &pos, start, (uint8_t)spf, rex, di)) return;
                di->sub = (uint16_t)((spf >> 3) & 7u);
                FINISH(DOP_MXCSR);
            }
            return;
        }

        /* ModRM-based 0F instructions */
        uint64_t spv = 0;
        if (!dyn_read_u(page, &pos, start, 1, &spv)) return;
        uint8_t sp = (uint8_t)spv;
        if (!dyn_parse_ea(page, &pos, start, sp, rex, di)) return;
        uint8_t rg = (uint8_t)(((sp >> 3) & 7u) + ((rex & 4u) << 1));
        uint8_t sub3 = (sp >> 3) & 7u;

        /* Hot SSE2 scalar & 128-bit moves / logic / FP / ucomi / cvt / movmsk */
        if (s2 == 0x10u || s2 == 0x11u || s2 == 0x28u || s2 == 0x29u || s2 == 0x6Fu || s2 == 0x7Fu) {
            uint8_t is_st = (s2 == 0x11u || s2 == 0x29u || s2 == 0x7Fu);
            if (f2 && (s2 == 0x10u || s2 == 0x11u)) { /* MOVSD */
                di->dst = is_st ? di->src : rg; di->src = is_st ? rg : di->src;
                di->sub = is_st ? 5u : 4u; FINISH(DOP_SSE_MOV);
            }
            if (f3 && (s2 == 0x10u || s2 == 0x11u)) { /* MOVSS */
                di->dst = is_st ? di->src : rg; di->src = is_st ? rg : di->src;
                di->sub = is_st ? 7u : 6u; FINISH(DOP_SSE_MOV);
            }
            if ((s2 == 0x10u || s2 == 0x11u) && !f2 && !f3) { /* MOVUPS/MOVUPD */
                di->dst = is_st ? di->src : rg; di->src = is_st ? rg : di->src;
                di->sub = is_st ? 1u : 0u; FINISH(DOP_SSE_MOV);
            }
            if ((s2 == 0x28u || s2 == 0x29u) && !f2 && !f3) { /* MOVAPS/MOVAPD */
                di->dst = is_st ? di->src : rg; di->src = is_st ? rg : di->src;
                di->sub = is_st ? 3u : 2u; FINISH(DOP_SSE_MOV);
            }
            if ((s2 == 0x6Fu || s2 == 0x7Fu) && (p66 || f3) && !f2) { /* MOVDQA / MOVDQU */
                di->dst = is_st ? di->src : rg; di->src = is_st ? rg : di->src;
                if (f3) di->sub = is_st ? 1u : 0u;
                else    di->sub = is_st ? 3u : 2u;
                FINISH(DOP_SSE_MOV);
            }
            return;
        }
        if (s2 == 0x6Eu && p66 && !f2 && !f3) { /* MOVD/MOVQ xmm, r/m */
            di->w = (rex & 8u) ? 8u : 4u; di->dst = rg; di->sub = 8u; FINISH(DOP_SSE_MOV);
        }
        if (s2 == 0x7Eu && !f2) {
            if (p66 && !f3) { /* MOVD/MOVQ r/m, xmm */
                di->w = (rex & 8u) ? 8u : 4u; di->dst = di->src; di->src = rg; di->sub = 9u; FINISH(DOP_SSE_MOV);
            }
            if (f3) { /* MOVQ xmm, xmm/m64 (zeroes upper 64b even for reg-reg) */
                di->dst = rg; di->sub = 10u; FINISH(DOP_SSE_MOV);
            }
        }
        if (s2 == 0xD6u && p66 && !f2 && !f3) { /* MOVQ xmm/m64, xmm (zeroes upper 64b on reg-reg) */
            di->dst = di->src; di->src = rg; di->sub = 11u; FINISH(DOP_SSE_MOV);
        }
        if (!f2 && !f3 && (s2 == 0x54u || s2 == 0x55u || s2 == 0x56u || s2 == 0x57u)) { /* AND/ANDN/OR/XORPS/PD */
            di->dst = rg; di->sub = (uint16_t)(s2 - 0x54u); FINISH(DOP_SSE_LOGIC);
        }
        if (p66 && !f2 && !f3 && (s2 == 0xDBu || s2 == 0xDFu || s2 == 0xEBu || s2 == 0xEFu)) { /* PAND/PANDN/POR/PXOR */
            di->dst = rg;
            di->sub = (s2 == 0xDBu) ? 0u : (s2 == 0xDFu) ? 1u : (s2 == 0xEBu) ? 2u : 3u;
            FINISH(DOP_SSE_LOGIC);
        }
        if ((f2 || f3) && (s2 == 0x51u || s2 == 0x58u || s2 == 0x59u || s2 == 0x5Cu || s2 == 0x5Du || s2 == 0x5Eu || s2 == 0x5Fu)) {
            di->dst = rg; di->sub = (uint16_t)((f2 ? 0x100u : 0u) | s2); FINISH(DOP_SSE_SCALAR);
        }
        /* Legacy SSE/SSE2 packed FP ALU + UNPCKL/H + SHUFPS/PD */
        if (!f2 && !f3 && (s2 == 0x51u || s2 == 0x58u || s2 == 0x59u || s2 == 0x5Cu || s2 == 0x5Du || s2 == 0x5Eu || s2 == 0x5Fu || s2 == 0x14u || s2 == 0x15u || s2 == 0xC6u)) {
            if (s2 == 0xC6u) {
                uint64_t iv = 0; if (!dyn_read_u(page, &pos, start, 1, &iv)) return;
                di->imm = (int64_t)iv;
            }
            di->dst = rg; di->sub = (uint16_t)((p66 ? 0x100u : 0u) | (s2 == 0xC6u ? 0x200u : 0u) | s2);
            FINISH(DOP_SSE_PACKFP);
        }
        if ((s2 == 0x2Eu || s2 == 0x2Fu) && !f2 && !f3) { /* UCOMIS/COMIS */
            di->dst = rg; di->sub = (uint16_t)((s2 == 0x2Eu ? 1u : 0u) | (p66 ? 2u : 0u)); FINISH(DOP_SSE_UCOMI);
        }
        if ((s2 == 0x2Au || s2 == 0x2Cu || s2 == 0x2Du) && (f2 || f3)) { /* CVTSI2SD/SS, CVTTSD2SI/SS2SI, CVTSD2SI/SS2SI */
            di->w = (rex & 8u) ? 8u : 4u; di->dst = rg;
            di->sub = (s2 == 0x2Au) ? (f2 ? 0u : 1u) : (s2 == 0x2Cu) ? (f2 ? 2u : 3u) : (f2 ? 6u : 7u);
            FINISH(DOP_SSE_CVT);
        }
        if (s2 == 0x5Au && (f2 || f3)) { /* CVTSD2SS / CVTSS2SD */
            di->dst = rg; di->sub = f2 ? 4u : 5u; FINISH(DOP_SSE_CVT);
        }
        if (s2 == 0x5Au && !f2 && !f3) { /* CVTPS2PD (0F 5A) / CVTPD2PS (66 0F 5A) */
            di->dst = rg; di->sub = p66 ? 1u : 0u; FINISH(DOP_SSE_CVT2);
        }
        if (s2 == 0x5Bu && !f2) { /* CVTDQ2PS (0F 5B) / CVTPS2DQ (66 0F 5B) / CVTTPS2DQ (F3 0F 5B) */
            di->dst = rg; di->sub = f3 ? 4u : (p66 ? 3u : 2u); FINISH(DOP_SSE_CVT2);
        }
        if (s2 == 0xE6u && (p66 || f2 || f3)) { /* CVTTPD2DQ (66) / CVTPD2DQ (F2) / CVTDQ2PD (F3) */
            di->dst = rg; di->sub = f3 ? 7u : (f2 ? 6u : 5u); FINISH(DOP_SSE_CVT2);
        }
        if (s2 == 0xC2u) { /* CMPPS / CMPPD (66) / CMPSS (F3) / CMPSD (F2) imm8 */
            uint64_t iv = 0; if (!dyn_read_u(page, &pos, start, 1, &iv)) return;
            di->dst = rg; di->imm = (int64_t)iv;
            di->sub = f2 ? 3u : (f3 ? 2u : (p66 ? 1u : 0u));
            FINISH(DOP_SSE_CMPFP);
        }
        if (s2 == 0xC4u && p66 && !f2 && !f3) { /* PINSRW xmm, r32/m16, imm8 */
            uint64_t iv = 0; if (!dyn_read_u(page, &pos, start, 1, &iv)) return;
            di->dst = rg; di->sub = 0u; di->imm = (int64_t)iv;
            FINISH(DOP_SSE_EXTR_INSR);
        }
        if (s2 == 0xC5u && p66 && !f2 && !f3 && !(di->flags & DF_MEM)) { /* PEXTRW r32/r64, xmm, imm8 */
            uint64_t iv = 0; if (!dyn_read_u(page, &pos, start, 1, &iv)) return;
            di->dst = rg; di->sub = 1u; di->imm = (int64_t)iv;
            FINISH(DOP_SSE_EXTR_INSR);
        }
        if (s2 == 0xD7u && p66 && !f2 && !f3 && !(di->flags & DF_MEM)) { /* PMOVMSKB */
            di->dst = rg; di->sub = 0u; FINISH(DOP_SSE_MOVMSK);
        }
        if (s2 == 0x50u && !f2 && !f3 && !(di->flags & DF_MEM)) { /* MOVMSKPS/PD */
            di->dst = rg; di->sub = p66 ? 2u : 1u; FINISH(DOP_SSE_MOVMSK);
        }
        /* Legacy SSE 64-bit half-XMM moves: 0F 12/13/16/17 (MOVLPS/LPD/HLPS/HPS/HPD/LHPS) */
        if (!f2 && !f3 && (s2 == 0x12u || s2 == 0x13u || s2 == 0x16u || s2 == 0x17u)) {
            int im = (di->flags & DF_MEM) != 0;
            if (s2 == 0x12u && (im || !p66)) { di->dst = rg; di->sub = 0u; FINISH(DOP_SSE_HALF); }
            if (s2 == 0x13u && im)          { di->src = rg; di->sub = 1u; FINISH(DOP_SSE_HALF); }
            if (s2 == 0x16u && (im || !p66)) { di->dst = rg; di->sub = 2u; FINISH(DOP_SSE_HALF); }
            if (s2 == 0x17u && im)          { di->src = rg; di->sub = 3u; FINISH(DOP_SSE_HALF); }
            return;
        }
        /* MOVDDUP (F2 0F 12), MOVSLDUP (F3 0F 12), MOVSHDUP (F3 0F 16) */
        if (f2 && s2 == 0x12u) { di->dst = rg; di->sub = 4u; FINISH(DOP_SSE_HALF); }
        if (f3 && (s2 == 0x12u || s2 == 0x16u)) { di->dst = rg; di->sub = (s2 == 0x12u) ? 5u : 6u; FINISH(DOP_SSE_HALF); }
        /* Legacy SSE2 packed ALU / compare / unpack / pack / mul / sat-add / shift-reg (66 0F xx) */
        if (p66 && !f2 && !f3 &&
            ((s2 >= 0x60u && s2 <= 0x6Du) || s2 == 0x74u || s2 == 0x75u || s2 == 0x76u ||
             s2 == 0xD1u || s2 == 0xD2u || s2 == 0xD3u || s2 == 0xD4u || s2 == 0xD5u ||
             s2 == 0xD8u || s2 == 0xD9u || s2 == 0xDAu || s2 == 0xDCu || s2 == 0xDDu || s2 == 0xDEu ||
             s2 == 0xE0u || s2 == 0xE1u || s2 == 0xE2u || s2 == 0xE3u || s2 == 0xE4u || s2 == 0xE5u ||
             s2 == 0xE8u || s2 == 0xE9u || s2 == 0xEAu || s2 == 0xECu || s2 == 0xEDu || s2 == 0xEEu ||
             s2 == 0xF1u || s2 == 0xF2u || s2 == 0xF3u || s2 == 0xF4u || s2 == 0xF5u || s2 == 0xF6u ||
             (s2 >= 0xF8u && s2 <= 0xFEu))) {
            di->dst = rg; di->sub = s2; FINISH(DOP_SSE_PACKED);
        }
        /* PSHUFD / PSHUFLW / PSHUFHW (66/F2/F3 0F 70 imm8) */
        if (s2 == 0x70u && (p66 || f2 || f3)) {
            uint64_t iv = 0; if (!dyn_read_u(page, &pos, start, 1, &iv)) return;
            uint16_t pfx = f2 ? 1u : (f3 ? 2u : 0u);
            di->dst = rg; di->sub = (uint16_t)(0x200u | (pfx << 11) | 0x70u); di->imm = (int64_t)iv;
            FINISH(DOP_SSE_PACKED);
        }
        /* PSRL/PSRA/PSLL W/D/Q/DQ imm8 (66 0F 71/72/73 reg, imm8) */
        if (p66 && !f2 && !f3 && (s2 == 0x71u || s2 == 0x72u || s2 == 0x73u) && !(di->flags & DF_MEM)) {
            if (sub3 == 2u || sub3 == 6u || (s2 != 0x73u && sub3 == 4u) || (s2 == 0x73u && (sub3 == 3u || sub3 == 7u))) {
                uint64_t iv = 0; if (!dyn_read_u(page, &pos, start, 1, &iv)) return;
                di->dst = di->src; di->sub = (uint16_t)(0x400u | ((uint16_t)sub3 << 13) | s2); di->imm = (int64_t)iv;
                FINISH(DOP_SSE_PACKED);
            }
            return;
        }

        if (f3 && !f2 && (s2 == 0xBCu || s2 == 0xBDu || s2 == 0xB8u)) {
            di->w = w; di->dst = rg;
            if (s2 == 0xB8u) FINISH(DOP_POPCNT);
            di->sub = (s2 == 0xBDu) ? 1u : 0u;
            FINISH(DOP_TZ_LZCNT);
        }
        if (f2 || f3) return;

        /* CMOVcc */
        if (s2 >= 0x40u && s2 <= 0x4Fu) {
            di->w = w; di->dst = rg; di->sub = (uint16_t)(s2 - 0x40u);
            FINISH(DOP_CMOV);
        }
        /* SETcc */
        if (s2 >= 0x90u && s2 <= 0x9Fu) {
            di->w = 1; di->sub = (uint16_t)(s2 - 0x90u);
            if (!(di->flags & DF_MEM)) {
                di->dst = di->src;
                if (HI8(di->dst)) di->flags |= DF_DHI8;
            }
            FINISH(DOP_SETCC);
        }
        /* MOVZX / MOVSX */
        if (s2 == 0xB6u || s2 == 0xB7u || s2 == 0xBEu || s2 == 0xBFu) {
            uint8_t sw = (s2 == 0xB6u || s2 == 0xBEu) ? 1u : 2u;
            if (sw == 1u && !(di->flags & DF_MEM) && HI8(di->src)) di->flags |= DF_SHI8;
            di->w = w; di->dst = rg; di->sub = sw;
            FINISH((s2 == 0xB6u || s2 == 0xB7u) ? DOP_MOVZX : DOP_MOVSX);
        }
        /* IMUL r, r/m */
        if (s2 == 0xAFu) {
            di->w = w; di->dst = rg; FINISH(DOP_IMUL_R);
        }
        /* SHLD/SHRD */
        if ((s2 == 0xA4u || s2 == 0xA5u || s2 == 0xACu || s2 == 0xADu) && !(di->flags & DF_MEM)) {
            int uses_cl = (s2 == 0xA5u || s2 == 0xADu);
            uint64_t iv = 0;
            if (!uses_cl && !dyn_read_u(page, &pos, start, 1, &iv)) return;
            di->w = w; di->dst = di->src; di->src = rg;
            di->sub = (uint16_t)(((s2 >= 0xACu) ? 1u : 0u) | (uses_cl ? 2u : 0u));
            di->imm = (int64_t)iv;
            FINISH(DOP_SHLD_SHRD);
        }
        /* BT/BTS/BTR/BTC reg & mem */
        if ((s2 == 0xA3u || s2 == 0xABu || s2 == 0xB3u || s2 == 0xBBu) && w >= 2u) {
            di->w = w;
            di->sub = (s2 == 0xA3u) ? 4u : (s2 == 0xABu) ? 5u : (s2 == 0xB3u) ? 6u : 7u;
            if (!(di->flags & DF_MEM)) { di->dst = di->src; di->src = rg; FINISH(DOP_BT_R); }
            di->src = rg; FINISH(DOP_BT_M);
        }
        if (s2 == 0xBAu && sub3 >= 4u && w >= 2u) {
            uint64_t iv = 0;
            if (!dyn_read_u(page, &pos, start, 1, &iv)) return;
            di->w = w; di->imm = (int64_t)iv;
            if (!(di->flags & DF_MEM)) { di->dst = di->src; di->sub = (uint16_t)(sub3 | 0x80u); FINISH(DOP_BT_R); }
            di->sub = (uint16_t)(sub3 | 0x80u); FINISH(DOP_BT_M);
        }
        /* BSF / BSR */
        if (s2 == 0xBCu || s2 == 0xBDu) {
            di->w = w; di->dst = rg; di->sub = (s2 == 0xBDu) ? 1u : 0u;
            FINISH(DOP_BSF_BSR);
        }
        /* CMPXCHG / XADD without LOCK */
        if (s2 == 0xB0u || s2 == 0xB1u) {
            di->w = (s2 == 0xB0u) ? 1u : w;
            if (di->w == 1u && (HI8(rg) || (!(di->flags & DF_MEM) && HI8(di->src)))) return;
            if (!(di->flags & DF_MEM)) di->dst = di->src;
            di->src = rg; FINISH(DOP_CMPXCHG);
        }
        if (s2 == 0xC0u || s2 == 0xC1u) {
            di->w = (s2 == 0xC0u) ? 1u : w;
            if (di->w == 1u && (HI8(rg) || (!(di->flags & DF_MEM) && HI8(di->src)))) return;
            if (!(di->flags & DF_MEM)) di->dst = di->src;
            di->src = rg; FINISH(DOP_XADD);
        }
        /* MOVNTI m32/64, r32/64 (0F C3) -> regular store */
        if (s2 == 0xC3u && !p66 && (di->flags & DF_MEM)) {
            di->w = (rex & 8u) ? 8u : 4u; di->src = rg; FINISH(DOP_STORE);
        }
        return;
    }

    /* REPZ RET (F3 C3) — branch-predictor padding return used by glibc/GCC */
    if (f3 && !f2 && !p66 && op == 0xC3u) {
        di->imm = 0; FINISH(DOP_RET);
    }
    if (f2 || f3) return;

    /* 1-byte opcodes without ModRM */
    if (op >= 0x50u && op <= 0x57u && !p66) {
        di->w = 8; di->src = (uint8_t)((op - 0x50u) + ((rex & 1u) << 3)); FINISH(DOP_PUSH);
    }
    if (op >= 0x58u && op <= 0x5Fu && !p66) {
        di->w = 8; di->dst = (uint8_t)((op - 0x58u) + ((rex & 1u) << 3)); FINISH(DOP_POP);
    }
    if ((op == 0x68u || op == 0x6Au) && !p66) {
        uint64_t iv = 0; int ib = (op == 0x6Au) ? 1 : 4;
        if (!dyn_read_u(page, &pos, start, ib, &iv)) return;
        di->w = 8; di->imm = dyn_sext(iv, ib); FINISH(DOP_PUSH_IMM);
    }
    if (op >= 0xB0u && op <= 0xB7u) {
        uint64_t iv = 0; if (!dyn_read_u(page, &pos, start, 1, &iv)) return;
        uint8_t r = (uint8_t)((op - 0xB0u) + ((rex & 1u) << 3));
        di->w = 1; di->dst = r; if (HI8(r)) di->flags |= DF_DHI8;
        di->imm = (int64_t)iv; FINISH(DOP_IMM);
    }
    if (op >= 0xB8u && op <= 0xBFu) {
        uint64_t iv = 0; if (!dyn_read_u(page, &pos, start, w, &iv)) return;
        di->w = w; di->dst = (uint8_t)((op - 0xB8u) + ((rex & 1u) << 3));
        di->imm = (int64_t)iv; FINISH(DOP_IMM);
    }
    if (op >= 0x70u && op <= 0x7Fu && !p66) {
        uint64_t dv = 0; if (!dyn_read_u(page, &pos, start, 1, &dv)) return;
        di->sub = (uint16_t)(op - 0x70u); di->imm = dyn_sext(dv, 1); FINISH(DOP_JCC);
    }
    if (op == 0xE3u && !p66) {
        uint64_t dv = 0; if (!dyn_read_u(page, &pos, start, 1, &dv)) return;
        di->w = addr32 ? 4u : 8u; di->imm = dyn_sext(dv, 1); FINISH(DOP_JRCXZ);
    }
    if ((op == 0xEBu || op == 0xE9u) && !p66) {
        int ib = (op == 0xEBu) ? 1 : 4; uint64_t dv = 0;
        if (!dyn_read_u(page, &pos, start, ib, &dv)) return;
        di->imm = dyn_sext(dv, ib); FINISH(DOP_JMP);
    }
    if (op == 0xE8u && !p66) {
        uint64_t dv = 0; if (!dyn_read_u(page, &pos, start, 4, &dv)) return;
        di->imm = dyn_sext(dv, 4); FINISH(DOP_CALL_REL);
    }
    if ((op == 0xC3u || op == 0xC2u) && !p66) {
        uint64_t iv = 0;
        if (op == 0xC2u && !dyn_read_u(page, &pos, start, 2, &iv)) return;
        di->imm = (int64_t)iv; FINISH(DOP_RET);
    }
    if (op == 0xC9u && !p66) FINISH(DOP_LEAVE);
    if (op == 0xF8u || op == 0xF9u || op == 0xFCu || op == 0xFDu) {
        di->sub = (op == 0xF8u) ? 0u : (op == 0xF9u) ? 1u : (op == 0xFCu) ? 2u : 3u;
        FINISH(DOP_FLAGOP);
    }
    if (op == 0x98u || op == 0x99u) {
        di->w = w; di->sub = (op == 0x99u) ? 1u : 0u; FINISH(DOP_SIGNEXT);
    }
    if (op >= 0x91u && op <= 0x97u) {
        di->w = w; di->dst = 0; di->src = (uint8_t)((op - 0x90u) + ((rex & 1u) << 3)); FINISH(DOP_XCHG_R);
    }
    /* ALU AL/RAX, imm */
    if (op <= 0x3Du && ((op & 7u) == 4u || (op & 7u) == 5u)) {
        uint8_t k = op >> 3; uint8_t aw = (op & 1u) ? w : 1u;
        int ib = (aw == 1u) ? 1 : (aw == 2u ? 2 : 4);
        uint64_t iv = 0; if (!dyn_read_u(page, &pos, start, ib, &iv)) return;
        di->w = aw; di->dst = 0; di->sub = k;
        di->imm = (aw == 1u) ? (int64_t)iv : dyn_sext(iv, ib);
        FINISH(DOP_ALU_RI);
    }
    /* MOV AL/AX/EAX/RAX <-> moffs64/32 (A0..A3) — heavily used by V8 JIT! */
    if (op >= 0xA0u && op <= 0xA3u) {
        int ab = addr32 ? 4 : 8;
        uint64_t mv = 0; if (!dyn_read_u(page, &pos, start, ab, &mv)) return;
        di->w = (op & 1u) ? w : 1u;
        di->flags |= DF_MEM;
        di->disp = (int64_t)mv;
        if (op <= 0xA1u) { di->dst = 0; FINISH(DOP_LOAD); }
        di->src = 0; FINISH(DOP_STORE);
    }
    /* TEST AL/RAX, imm */
    if (op == 0xA8u || op == 0xA9u) {
        uint8_t aw = (op == 0xA8u) ? 1u : w;
        int ib = (aw == 1u) ? 1 : (aw == 2u ? 2 : 4);
        uint64_t iv = 0; if (!dyn_read_u(page, &pos, start, ib, &iv)) return;
        di->w = aw; di->dst = 0;
        di->imm = (aw == 1u) ? (int64_t)iv : dyn_sext(iv, ib);
        FINISH(DOP_TEST_RI);
    }

    /* ModRM-based 1-byte opcodes */
    uint64_t spv = 0;
    if (!dyn_read_u(page, &pos, start, 1, &spv)) return;
    uint8_t sp = (uint8_t)spv;
    if (!dyn_parse_ea(page, &pos, start, sp, rex, di)) return;
    uint8_t rg = (uint8_t)(((sp >> 3) & 7u) + ((rex & 4u) << 1));
    uint8_t sub3 = (sp >> 3) & 7u;
    int im = (di->flags & DF_MEM) != 0;

    /* MOV r/m, r and MOV r, r/m */
    if (op >= 0x88u && op <= 0x8Bu) {
        uint8_t mw = (op & 1u) ? w : 1u;
        int to_reg = (op & 2u) != 0;
        di->w = mw;
        if (!im) {
            di->dst = to_reg ? rg : di->src;
            di->src = to_reg ? di->src : rg;
            if (mw == 1u) {
                if (HI8(di->dst)) di->flags |= DF_DHI8;
                if (HI8(di->src)) di->flags |= DF_SHI8;
            }
            FINISH(DOP_MOV);
        }
        if (to_reg) {
            di->dst = rg;
            if (mw == 1u && HI8(rg)) di->flags |= DF_DHI8;
            FINISH(DOP_LOAD);
        }
        di->src = rg;
        if (mw == 1u && HI8(rg)) di->flags |= DF_SHI8;
        FINISH(DOP_STORE);
    }
    /* MOV r/m, imm */
    if ((op == 0xC6u || op == 0xC7u) && sub3 == 0u) {
        uint8_t mw = (op == 0xC6u) ? 1u : w;
        int ib = (mw == 1u) ? 1 : (mw == 2u ? 2 : 4);
        uint64_t iv = 0; if (!dyn_read_u(page, &pos, start, ib, &iv)) return;
        di->w = mw;
        di->imm = (mw == 1u) ? (int64_t)iv : dyn_sext(iv, ib);
        if (!im) {
            di->dst = di->src;
            if (mw == 1u && HI8(di->dst)) di->flags |= DF_DHI8;
            FINISH(DOP_IMM);
        }
        FINISH(DOP_STORE_IMM);
    }
    /* LEA */
    if (op == 0x8Du && im) {
        di->w = w; di->dst = rg; di->seg = 0; FINISH(DOP_LEA);
    }
    /* MOVSXD */
    if (op == 0x63u) {
        di->w = w; di->dst = rg; di->sub = 4; FINISH(DOP_MOVSX);
    }
    /* ALU 00..3B */
    if (op <= 0x3Bu && (op & 7u) <= 3u) {
        uint8_t k = op >> 3, aw = (op & 1u) ? w : 1u;
        int to_reg = (op & 2u) != 0;
        di->w = aw; di->sub = k;
        if (!im) {
            di->dst = to_reg ? rg : di->src;
            di->src = to_reg ? di->src : rg;
            if (aw == 1u) {
                if (HI8(di->dst)) di->flags |= DF_DHI8;
                if (HI8(di->src)) di->flags |= DF_SHI8;
            }
            FINISH(DOP_ALU_RR);
        }
        if (to_reg) {
            di->dst = rg;
            if (aw == 1u && HI8(rg)) di->flags |= DF_DHI8;
            FINISH(DOP_ALU_RM);
        }
        di->src = rg;
        if (aw == 1u && HI8(rg)) di->flags |= DF_SHI8;
        FINISH(DOP_ALU_MR);
    }
    /* ALU r/m, imm (80/81/83) */
    if (op == 0x80u || op == 0x81u || op == 0x83u) {
        uint8_t aw = (op == 0x80u) ? 1u : w;
        int ib = (op == 0x80u || op == 0x83u) ? 1 : (aw == 2u ? 2 : 4);
        uint64_t iv = 0; if (!dyn_read_u(page, &pos, start, ib, &iv)) return;
        di->w = aw; di->sub = sub3;
        di->imm = (op == 0x80u) ? (int64_t)iv : dyn_sext(iv, ib);
        if (!im) {
            di->dst = di->src;
            if (aw == 1u && HI8(di->dst)) di->flags |= DF_DHI8;
            FINISH(DOP_ALU_RI);
        }
        FINISH(DOP_ALU_MI);
    }
    /* TEST r/m, r */
    if (op == 0x84u || op == 0x85u) {
        uint8_t tw = (op == 0x84u) ? 1u : w;
        di->w = tw;
        if (!im) {
            di->dst = di->src; di->src = rg;
            if (tw == 1u) {
                if (HI8(di->dst)) di->flags |= DF_DHI8;
                if (HI8(di->src)) di->flags |= DF_SHI8;
            }
            FINISH(DOP_TEST_RR);
        }
        di->src = rg;
        if (tw == 1u && HI8(rg)) di->flags |= DF_SHI8;
        FINISH(DOP_TEST_MR);
    }
    /* Group 3: F6 / F7 (TEST imm, NOT, NEG, MUL, IMUL, DIV, IDIV) */
    if (op == 0xF6u || op == 0xF7u) {
        uint8_t tw = (op == 0xF6u) ? 1u : w;
        di->w = tw;
        if (sub3 == 0u || sub3 == 1u) {
            int ib = (tw == 1u) ? 1 : (tw == 2u ? 2 : 4);
            uint64_t iv = 0; if (!dyn_read_u(page, &pos, start, ib, &iv)) return;
            di->imm = (tw == 1u) ? (int64_t)iv : dyn_sext(iv, ib);
            if (!im) {
                di->dst = di->src;
                if (tw == 1u && HI8(di->dst)) di->flags |= DF_DHI8;
                FINISH(DOP_TEST_RI);
            }
            FINISH(DOP_TEST_MI);
        }
        if (sub3 == 2u || sub3 == 3u) {
            if (!im) {
                di->dst = di->src;
                if (tw == 1u && HI8(di->dst)) di->flags |= DF_DHI8;
                FINISH(sub3 == 2u ? DOP_NOT_R : DOP_NEG_R);
            }
            FINISH(sub3 == 2u ? DOP_NOT_M : DOP_NEG_M);
        }
        if (sub3 >= 4u && sub3 <= 7u) {
            if (!im && tw == 1u && HI8(di->src)) di->flags |= DF_SHI8;
            di->sub = sub3; FINISH(DOP_MULDIV);
        }
        return;
    }
    /* IMUL r, r/m, imm */
    if (op == 0x69u || op == 0x6Bu) {
        int ib = (op == 0x6Bu) ? 1 : (w == 2u ? 2 : 4);
        uint64_t iv = 0; if (!dyn_read_u(page, &pos, start, ib, &iv)) return;
        di->w = w; di->dst = rg; di->imm = dyn_sext(iv, ib); FINISH(DOP_IMUL_I);
    }
    /* Shifts C0/C1/D0/D1/D2/D3 (reg AND mem!) */
    if (op == 0xC0u || op == 0xC1u || op == 0xD0u || op == 0xD1u || op == 0xD2u || op == 0xD3u) {
        if (sub3 == 2u || sub3 == 3u || sub3 == 6u) return; /* RCL/RCR/undoc */
        uint8_t sw = (op == 0xC0u || op == 0xD0u || op == 0xD2u) ? 1u : w;
        if (!im) {
            if (sw == 1u && HI8(di->src)) return;
            di->w = sw; di->dst = di->src; di->sub = sub3;
            if (op == 0xD2u || op == 0xD3u) FINISH(DOP_SHIFT_CL);
            if (op == 0xD0u || op == 0xD1u) { di->imm = 1; FINISH(DOP_SHIFT_RI); }
            uint64_t iv = 0; if (!dyn_read_u(page, &pos, start, 1, &iv)) return;
            di->imm = (int64_t)iv; FINISH(DOP_SHIFT_RI);
        } else {
            di->w = sw;
            if (op == 0xD2u || op == 0xD3u) { di->sub = (uint16_t)(sub3 | 0x80u); FINISH(DOP_SHIFT_MEM); }
            if (op == 0xD0u || op == 0xD1u) { di->sub = sub3; di->imm = 1; FINISH(DOP_SHIFT_MEM); }
            uint64_t iv = 0; if (!dyn_read_u(page, &pos, start, 1, &iv)) return;
            di->sub = sub3; di->imm = (int64_t)iv; FINISH(DOP_SHIFT_MEM);
        }
    }
    /* XCHG r/m, r */
    if (op == 0x86u || op == 0x87u) {
        uint8_t xw = (op == 0x86u) ? 1u : w;
        di->w = xw;
        if (!im) {
            di->dst = di->src; di->src = rg;
            if (xw == 1u && (HI8(di->dst) || HI8(di->src))) return;
            FINISH(DOP_XCHG_R);
        }
        if (xw == 1u && HI8(rg)) return;
        di->src = rg; FINISH(DOP_XCHG_M);
    }
    /* POP [ea] */
    if (op == 0x8Fu && sub3 == 0u && im && !p66) {
        di->w = 8; FINISH(DOP_POP_MEM);
    }
    /* Group 4/5: FE/FF (INC, DEC, CALL ind, JMP ind, PUSH mem) */
    if (op == 0xFEu && sub3 <= 1u) {
        di->w = 1; di->sub = sub3;
        if (!im) {
            di->dst = di->src;
            if (HI8(di->dst)) di->flags |= DF_DHI8;
            FINISH(DOP_INCDEC_R);
        }
        FINISH(DOP_INCDEC_M);
    }
    if (op == 0xFFu) {
        if (sub3 <= 1u) {
            di->w = w; di->sub = sub3;
            if (!im) { di->dst = di->src; FINISH(DOP_INCDEC_R); }
            FINISH(DOP_INCDEC_M);
        }
        if (sub3 == 2u && !p66) { di->w = 8; FINISH(DOP_CALL_IND); }
        if (sub3 == 4u && !p66) { di->w = 8; FINISH(DOP_JMP_IND); }
        if (sub3 == 6u && im && !p66) { di->w = 8; FINISH(DOP_PUSH_MEM); }
    }

    #undef HI8
    #undef FINISH
}
#undef dyn_read_u
#undef dyn_parse_ea

static __forceinline void dyn_decode_one(const uint8_t *page, uint32_t start, DynInsn *di) {
    dyn_decode_one_buf(page, 4096u, start, di);
}

/* ---------- Trace Compiler (Intra-Page Superblock + Cold-Tail Slow Paths) ---------- */

#define DYN_VC_SLOTS   14
#define DYN_VC_BASE_HR 2 /* Host YMM2..YMM15 (YMM0..YMM1 reserved as scratch) */

typedef struct DynVcSnap {
    uint8_t slots[DYN_VC_SLOTS]; /* bit7=valid, bit6=width256, bits5..4=dirty(0=clean,1=xmm,2=ymm,3=vex128), bits3..0=greg */
    uint8_t flags;               /* bit0=any_state, bit1=vex256_dirty, bit2=v3_on, bit3=has_dirty */
    uint8_t pad;
} DynVcSnap;
_Static_assert(sizeof(DynVcSnap) == 16, "DynVcSnap must be 16 bytes");

typedef struct DynColdFixup {
    uint8_t  kind;      /* 0=read, 1=write, 2=read16, 3=write16, 4=exit, 5=align, 6=rmw_probe, 7=atomic, 8=vex, 9/10=cross, 11=link, 12=rsb_miss */
    uint8_t  w;         /* 1,2,4,8,16 or exit code */
    uint8_t  flags;     /* bit0=sub_r13_8_on_smc, bit1=smc_rip_in_rsp28, bit2=add_r13_8_on_smc/is_write_align, bit3=use_stk_slow */
    uint8_t  dst_reg;   /* target host reg (kind 0), src host reg (kind 1), or xmm index (kind 2/3) */
    uint16_t steps_pre;
    uint16_t steps_post;
    uint32_t jcc_off;   /* disp32 in hot code jumping to this cold stub */
    uint32_t resume_off;/* offset in hot code to jump back to */
    uint64_t ins_va;
    uint64_t next_va;
    uint64_t smc_va;
    DynVcSnap vc;       /* exact live vector cache state at cold branch site */
} DynColdFixup;

typedef struct DynBranchFixup {
    uint32_t disp_off;
    uint16_t target_bb;
} DynBranchFixup;

typedef struct DynRsbFixup {
    uint32_t disp_off; /* intra-trace LEA displacement, independent of load address */
    uint16_t ret_bb;
} DynRsbFixup;

typedef struct DynCompileScratch {
    DynInsn        insns[DYN_MAX_INSNS];
    DynColdFixup   colds[DYN_MAX_COLD];
    DynBranchFixup brfix[DYN_MAX_BBS * 2];
    DynRsbFixup    rsbfix[DYN_MAX_BBS];
} DynCompileScratch;
_Static_assert(sizeof(DynCompileScratch) <= 65536u, "DynCompileScratch must fit in 64 KiB");

static __forceinline int dyn_is_stack_ea(const DynInsn *di) {
    /* Strictly 8-byte aligned [rsp + 8*k] ONLY! */
    return !(di->flags & (DF_RIP | DF_A32)) && di->seg == 0 && di->base == 4 && di->index < 0 && (di->disp & 7) == 0;
}
static __forceinline int dyn_is_stack4_ea(const DynInsn *di) {
    /* Strictly 4-byte aligned [rsp + 4*k] ONLY! */
    return !(di->flags & (DF_RIP | DF_A32)) && di->seg == 0 && di->base == 4 && di->index < 0 && (di->disp & 3) == 0;
}

/* Compute cur_page_va + rel into host reg `dst` (100% VA-independent PIC; zero clobbers when rel fits int32!) */
static void em_load_cur_va(EmitBuf *e, int dst, int64_t rel) {
    em_ld64(e, dst, HR_RBX, AOT_OFF_CUR_PAGE_VA);
    if (rel != 0) {
        if (rel >= -0x80000000LL && rel <= 0x7FFFFFFFLL) {
            em_lea64(e, dst, dst, (int32_t)rel);
        } else {
            int tmp = (dst == HR_RCX) ? HR_RDX : HR_RCX;
            em_mov_ri64(e, tmp, (uint64_t)rel);
            em_alu_rr(e, 8, 0, dst, tmp);
        }
    }
}

/* Emit guest EA into host reg `out` (typically HR_R8); directly uses pinned GPRs! Clobbers HR_RCX if index/seg used. */
static void dyn_emit_ea(EmitBuf *e, const DynInsn *di, int out) {
    if (di->flags & DF_RIP) {
        em_load_cur_va(e, out, (int64_t)di->end + di->disp);
        if (di->flags & DF_A32) em_mov32_rr(e, out, out);
        if (di->seg != 0) {
            em_ld64(e, HR_RCX, HR_RBP, di->seg == 1 ? (int32_t)offsetof(AotState, fs) : (int32_t)offsetof(AotState, gs));
            em_alu_rr(e, 8, 0, out, HR_RCX);
        }
        return;
    }
    int has_b = di->base >= 0, has_i = di->index >= 0;
    if (!has_b && !has_i) {
        uint64_t ea = (di->flags & DF_A32) ? (uint32_t)di->disp : (uint64_t)di->disp;
        em_mov_ri64(e, out, ea);
        if (di->seg != 0) {
            em_ld64(e, HR_RCX, HR_RBP, di->seg == 1 ? (int32_t)offsetof(AotState, fs) : (int32_t)offsetof(AotState, gs));
            em_alu_rr(e, 8, 0, out, HR_RCX);
        }
        return;
    }
    int bh = has_b ? dyn_pin_hr(di->base) : -1;
    int ih = has_i ? dyn_pin_hr(di->index) : -1;
    int disp32_ok = (di->disp >= -0x80000000LL && di->disp <= 0x7FFFFFFFLL);
    /* Ultra-fast 1-instruction LEA path when base (and optional index) are pinned! */
    if (has_b && bh >= 0 && !has_i && disp32_ok && !(di->flags & DF_A32) && di->seg == 0) {
        if (di->disp == 0) em_mov64_rr(e, out, bh);
        else em_lea64(e, out, bh, (int32_t)di->disp);
        return;
    }
    if (has_b && bh >= 0 && has_i && ih >= 0 && ih != HR_RSP && disp32_ok && !(di->flags & DF_A32) && di->seg == 0) {
        em_lea64_sib(e, out, bh, ih, di->scale, (int32_t)di->disp);
        return;
    }
    if (has_b) {
        if (bh >= 0) em_mov64_rr(e, out, bh);
        else em_ld64(e, out, HR_RBP, di->base * 8);
    } else {
        em_mov_ri64(e, out, 0);
    }
    int disp_done = 0;
    if (has_i) {
        if (ih >= 0 && ih != HR_RSP && disp32_ok) {
            em_lea64_sib(e, out, out, ih, di->scale, (int32_t)di->disp);
            disp_done = 1;
        } else {
            if (ih >= 0) em_mov64_rr(e, HR_RCX, ih);
            else em_ld64(e, HR_RCX, HR_RBP, di->index * 8);
            if (disp32_ok) {
                em_lea64_sib(e, out, out, HR_RCX, di->scale, (int32_t)di->disp);
                disp_done = 1;
            } else {
                if (di->scale) em_shift_ri(e, 1, 4, HR_RCX, di->scale);
                em_alu_rr(e, 8, 0, out, HR_RCX);
            }
        }
    }
    if (di->disp != 0 && !disp_done) {
        if (disp32_ok) {
            em_lea64(e, out, out, (int32_t)di->disp);
        } else {
            em_mov_ri64(e, HR_RCX, (uint64_t)di->disp);
            em_alu_rr(e, 8, 0, out, HR_RCX);
        }
    }
    if (di->flags & DF_A32) em_mov32_rr(e, out, out);
    if (di->seg != 0) {
        em_ld64(e, HR_RCX, HR_RBP, di->seg == 1 ? (int32_t)offsetof(AotState, fs) : (int32_t)offsetof(AotState, gs));
        em_alu_rr(e, 8, 0, out, HR_RCX);
    }
}

/* Emit L0 stack-page 8B read (6 insns!): ea in HR_R8 -> value in dst_hreg (clobbers rcx, rdx).
 * Proof: ror64(va,3)&~511 has bits[8:0]==0 (never equals invalid 1ULL), bits[63:61]==va[2:0] (must be 0,
 * proving 8B-aligned & non-cross-page), bits[60:9]==va[63:12] (exact 4 KiB page match < 2^48). */
static int dyn_emit_stk_read8_to(EmitBuf *e, DynColdFixup *colds, int *ncold, uint64_t ins_va, uint16_t steps_pre, int dst_hreg) {
    if (*ncold >= DYN_MAX_COLD) return 0;
    em_mov64_rr(e, HR_RCX, HR_R8);
    em_rex(e, 1, 0, 0, HR_RCX); eb_u8(e, 0xC1); eb_u8(e, 0xC9); eb_u8(e, 3); /* ror rcx, 3 */
    em_alu_ri(e, 1, 4, HR_RCX, -512);                                       /* and rcx, -512 */
    em_rex(e, 1, HR_RCX, 0, HR_RBX); eb_u8(e, 0x3B); em_mem_disp(e, HR_RCX, HR_RBX, AOT_OFF_STK_R_TAG);
    uint32_t jmiss = em_jcc_rel32(e, 5);                                    /* jne cold_stk_read8 */
    em_ld64(e, HR_RDX, HR_RBX, AOT_OFF_STK_R_DELTA);
    em_rex(e, 1, dst_hreg, HR_R8, HR_RDX); eb_u8(e, 0x8B); em_mem_sib(e, dst_hreg, HR_RDX, HR_R8, 0, 0);
    DynColdFixup *cf = &colds[(*ncold)++];
    __builtin_memset(cf, 0, sizeof(*cf));
    cf->kind = 0; cf->w = 8; cf->flags = 8; cf->dst_reg = (uint8_t)dst_hreg;
    cf->steps_pre = steps_pre; cf->jcc_off = jmiss; cf->resume_off = e->pos; cf->ins_va = ins_va;
    return 1;
}

/* Emit L0 stack-page 8B write (6 insns!): ea in HR_R8, val in src_hreg (clobbers rcx, rdx). */
static int dyn_emit_stk_write8_from(EmitBuf *e, DynColdFixup *colds, int *ncold, uint64_t ins_va, uint64_t next_va,
                                    uint16_t steps_pre, uint8_t post_flags, uint64_t smc_va, int src_hreg) {
    if (*ncold >= DYN_MAX_COLD) return 0;
    em_mov64_rr(e, HR_RCX, HR_R8);
    em_rex(e, 1, 0, 0, HR_RCX); eb_u8(e, 0xC1); eb_u8(e, 0xC9); eb_u8(e, 3); /* ror rcx, 3 */
    em_alu_ri(e, 1, 4, HR_RCX, -512);                                       /* and rcx, -512 */
    em_rex(e, 1, HR_RCX, 0, HR_RBX); eb_u8(e, 0x3B); em_mem_disp(e, HR_RCX, HR_RBX, AOT_OFF_STK_W_TAG);
    uint32_t jmiss = em_jcc_rel32(e, 5);                                    /* jne cold_stk_write8 */
    em_ld64(e, HR_RDX, HR_RBX, AOT_OFF_STK_W_DELTA);
    em_rex(e, 1, src_hreg, HR_R8, HR_RDX); eb_u8(e, 0x89); em_mem_sib(e, src_hreg, HR_RDX, HR_R8, 0, 0);
    DynColdFixup *cf = &colds[(*ncold)++];
    __builtin_memset(cf, 0, sizeof(*cf));
    cf->kind = 1; cf->w = 8; cf->flags = (uint8_t)(post_flags | 8u); cf->dst_reg = (uint8_t)src_hreg;
    cf->steps_pre = steps_pre; cf->steps_post = (uint16_t)(steps_pre + 1u);
    cf->jcc_off = jmiss; cf->resume_off = e->pos;
    cf->ins_va = ins_va; cf->next_va = next_va; cf->smc_va = smc_va;
    return 1;
}

/* Emit L0 stack-page 4B read/write reusing stk_r_tag/stk_w_tag (ror 2; and -1024; shr 1 -> exact (va&~4095)>>3, 4B aligned, impossible sentinel 1ULL!) */
static int dyn_emit_stk_read4_to(EmitBuf *e, DynColdFixup *colds, int *ncold, uint64_t ins_va, uint16_t steps_pre, int dst_hreg) {
    if (*ncold >= DYN_MAX_COLD) return 0;
    em_mov64_rr(e, HR_RCX, HR_R8);
    em_rex(e, 1, 0, 0, HR_RCX); eb_u8(e, 0xC1); eb_u8(e, 0xC9); eb_u8(e, 2); /* ror rcx, 2 */
    em_alu_ri(e, 1, 4, HR_RCX, -1024);                                      /* and rcx, -1024 */
    em_shift_ri(e, 1, 5, HR_RCX, 1);                                        /* shr rcx, 1 */
    em_rex(e, 1, HR_RCX, 0, HR_RBX); eb_u8(e, 0x3B); em_mem_disp(e, HR_RCX, HR_RBX, AOT_OFF_STK_R_TAG);
    uint32_t jmiss = em_jcc_rel32(e, 5);
    em_ld64(e, HR_RDX, HR_RBX, AOT_OFF_STK_R_DELTA);
    em_rex(e, 0, dst_hreg, HR_R8, HR_RDX); eb_u8(e, 0x8B); em_mem_sib(e, dst_hreg, HR_RDX, HR_R8, 0, 0);
    DynColdFixup *cf = &colds[(*ncold)++];
    __builtin_memset(cf, 0, sizeof(*cf));
    cf->kind = 0; cf->w = 4; cf->flags = 16; cf->dst_reg = (uint8_t)dst_hreg;
    cf->steps_pre = steps_pre; cf->jcc_off = jmiss; cf->resume_off = e->pos; cf->ins_va = ins_va;
    return 1;
}
static int dyn_emit_stk_write4_from(EmitBuf *e, DynColdFixup *colds, int *ncold, uint64_t ins_va, uint64_t next_va,
                                    uint16_t steps_pre, uint8_t post_flags, uint64_t smc_va, int src_hreg) {
    if (*ncold >= DYN_MAX_COLD) return 0;
    em_mov64_rr(e, HR_RCX, HR_R8);
    em_rex(e, 1, 0, 0, HR_RCX); eb_u8(e, 0xC1); eb_u8(e, 0xC9); eb_u8(e, 2);
    em_alu_ri(e, 1, 4, HR_RCX, -1024);
    em_shift_ri(e, 1, 5, HR_RCX, 1);
    em_rex(e, 1, HR_RCX, 0, HR_RBX); eb_u8(e, 0x3B); em_mem_disp(e, HR_RCX, HR_RBX, AOT_OFF_STK_W_TAG);
    uint32_t jmiss = em_jcc_rel32(e, 5);
    em_ld64(e, HR_RDX, HR_RBX, AOT_OFF_STK_W_DELTA);
    em_rex(e, 0, src_hreg, HR_R8, HR_RDX); eb_u8(e, 0x89); em_mem_sib(e, src_hreg, HR_RDX, HR_R8, 0, 0);
    DynColdFixup *cf = &colds[(*ncold)++];
    __builtin_memset(cf, 0, sizeof(*cf));
    cf->kind = 1; cf->w = 4; cf->flags = (uint8_t)(post_flags | 16u); cf->dst_reg = (uint8_t)src_hreg;
    cf->steps_pre = steps_pre; cf->steps_post = (uint16_t)(steps_pre + 1u);
    cf->jcc_off = jmiss; cf->resume_off = e->pos;
    cf->ins_va = ins_va; cf->next_va = next_va; cf->smc_va = smc_va;
    return 1;
}

/* x64.memory.single-page.v1. Compare the entire page and the alignment bits
 * together. A naturally aligned power-of-two scalar cannot span two pages.
 * Route either a stale epoch or an address mismatch to the original slow
 * trampoline, with r8, the source value and the restart PC still intact. */
static uint32_t dyn_emit_data_page(EmitBuf *e, int w, unsigned wr) {
    int32_t offset = (int32_t)(offsetof(AotCtx, data_page) + wr * sizeof(AotDataPage)) - AOT_CTX_RBX_BIAS;
    em_ld64(e, HR_RDX, HR_RBX, AOT_OFF_HELPERS_BASE + DYN_H_PAGE_EPOCH * 8);
    em_mov64_rr(e, HR_RCX, HR_R8);
    em_alu_ri(e, 1, 4, HR_RCX, -4096 | (w - 1));
    em_ld64(e, HR_RDX, HR_RDX, 0);
    em_rex(e, 1, HR_RCX, 0, HR_RBX); eb_u8(e, 0x33); em_mem_disp(e, HR_RCX, HR_RBX, offset);
    em_rex(e, 1, HR_RDX, 0, HR_RBX); eb_u8(e, 0x33); em_mem_disp(e, HR_RDX, HR_RBX, offset + 16);
    em_alu_rr(e, 8, 1, HR_RCX, HR_RDX);
    uint32_t miss = em_jcc_rel32(e, 5);
    em_ld64(e, HR_RDX, HR_RBX, offset + 8);
    em_rule_stat(e, wr ? RS_PAGE_WRITE : RS_PAGE_READ);
    return miss;
}
/* Checked read, ea in r8, result in dst_hreg. */
static int dyn_emit_read_impl(EmitBuf *e, DynColdFixup *colds, int *ncold, int w, uint64_t ins_va, uint16_t steps_pre, int dst_hreg, int page) {
    if (*ncold >= DYN_MAX_COLD) return 0;
    uint32_t jmiss;
    if (page) jmiss = dyn_emit_data_page(e, w, 0);
    else {
    if (w == 1) em_mov64_rr(e, HR_RCX, HR_R8);
    else em_lea64(e, HR_RCX, HR_R8, w - 1);
    em_mov32_rr(e, HR_RDX, HR_R8);                                          /* mov edx, r8d */
    em_shift_ri(e, 1, 5, HR_RCX, 12);                                       /* shr rcx, 12 */
    em_shift_ri(e, 0, 5, HR_RDX, 8);                                        /* shr edx, 8 */
    em_rex(e, 1, HR_RCX, 0, HR_RBX); eb_u8(e, 0x0B); em_mem_disp(e, HR_RCX, HR_RBX, AOT_OFF_GEN_SHIFT);
    em_alu_ri(e, 0, 4, HR_RDX, (int32_t)(AOT_TLB_MASK << 4));               /* and edx, MASK*16 */
    /* cmp [rbx + rdx], rcx */
    em_rex(e, 1, HR_RCX, HR_RDX, HR_RBX); eb_u8(e, 0x39); em_mem_sib(e, HR_RCX, HR_RBX, HR_RDX, 0, 0);
    jmiss = em_jcc_rel32(e, 5);
    /* mov rdx, [rbx + rdx + 8] */
    em_rex(e, 1, HR_RDX, HR_RDX, HR_RBX); eb_u8(e, 0x8B); em_mem_sib(e, HR_RDX, HR_RBX, HR_RDX, 0, 8);
    }
    if (w == 8) {
        em_rex(e, 1, dst_hreg, HR_R8, HR_RDX); eb_u8(e, 0x8B); em_mem_sib(e, dst_hreg, HR_RDX, HR_R8, 0, 0);
    } else if (w == 4) {
        em_rex(e, 0, dst_hreg, HR_R8, HR_RDX); eb_u8(e, 0x8B); em_mem_sib(e, dst_hreg, HR_RDX, HR_R8, 0, 0);
    } else if (w == 2) {
        em_rex(e, 0, dst_hreg, HR_R8, HR_RDX); eb_u8(e, 0x0F); eb_u8(e, 0xB7); em_mem_sib(e, dst_hreg, HR_RDX, HR_R8, 0, 0);
    } else {
        em_rex(e, 0, dst_hreg, HR_R8, HR_RDX); eb_u8(e, 0x0F); eb_u8(e, 0xB6); em_mem_sib(e, dst_hreg, HR_RDX, HR_R8, 0, 0);
    }
    DynColdFixup *cf = &colds[(*ncold)++];
    __builtin_memset(cf, 0, sizeof(*cf));
    cf->kind = 0; cf->w = (uint8_t)w; cf->dst_reg = (uint8_t)dst_hreg; cf->steps_pre = steps_pre;
    cf->jcc_off = jmiss; cf->resume_off = e->pos; cf->ins_va = ins_va;
    return 1;
}
static __forceinline int dyn_emit_read_to(EmitBuf *e, DynColdFixup *colds, int *ncold, int w, uint64_t ins_va, uint16_t steps_pre, int dst_hreg) {
    return dyn_emit_read_impl(e, colds, ncold, w, ins_va, steps_pre, dst_hreg, 0);
}
static __forceinline int dyn_emit_read(EmitBuf *e, DynColdFixup *colds, int *ncold, int w, uint64_t ins_va, uint16_t steps_pre) {
    return dyn_emit_read_to(e, colds, ncold, w, ins_va, steps_pre, HR_RAX);
}
static __forceinline int dyn_emit_fast_read_to(EmitBuf *e, DynColdFixup *colds, int *ncold, const DynInsn *di, int w, uint64_t ins_va, uint16_t steps_pre, int dst_hreg) {
    if (w == 8 && dyn_is_stack_ea(di))  return dyn_emit_stk_read8_to(e, colds, ncold, ins_va, steps_pre, dst_hreg);
    if (w == 4 && dyn_is_stack4_ea(di)) return dyn_emit_stk_read4_to(e, colds, ncold, ins_va, steps_pre, dst_hreg);
    int page = CHRIX_SINGLE_PAGE && di->op == DOP_LOAD && !(di->pad & 0x80u) && jitc_identity_valid(&g_rule_id);
    return dyn_emit_read_impl(e, colds, ncold, w, ins_va, steps_pre, dst_hreg, page);
}

/* Emit checked 1-branch inline write: ea in HR_R8, val in src_hreg (clobbers rcx, rdx) */
static int dyn_emit_write_impl(EmitBuf *e, DynColdFixup *colds, int *ncold, int w, uint64_t ins_va, uint64_t next_va,
                               uint16_t steps_pre, uint8_t post_flags, uint64_t smc_va, int src_hreg, int page) {
    if (*ncold >= DYN_MAX_COLD) return 0;
    uint32_t jmiss;
    if (page) jmiss = dyn_emit_data_page(e, w, 1);
    else {
    if (w == 1) em_mov64_rr(e, HR_RCX, HR_R8);
    else em_lea64(e, HR_RCX, HR_R8, w - 1);
    em_mov32_rr(e, HR_RDX, HR_R8);
    em_shift_ri(e, 1, 5, HR_RCX, 12);
    em_shift_ri(e, 0, 5, HR_RDX, 8);
    em_rex(e, 1, HR_RCX, 0, HR_RBX); eb_u8(e, 0x0B); em_mem_disp(e, HR_RCX, HR_RBX, AOT_OFF_GEN_SHIFT);
    em_alu_ri(e, 0, 4, HR_RDX, (int32_t)(AOT_TLB_MASK << 4));
    em_rex(e, 1, HR_RCX, HR_RDX, HR_RBX); eb_u8(e, 0x39); em_mem_sib(e, HR_RCX, HR_RBX, HR_RDX, 0, AOT_OFF_WRITE_TLB);
    jmiss = em_jcc_rel32(e, 5);
    em_rex(e, 1, HR_RDX, HR_RDX, HR_RBX); eb_u8(e, 0x8B); em_mem_sib(e, HR_RDX, HR_RBX, HR_RDX, 0, AOT_OFF_WRITE_TLB + 8);
    }
    if (w == 8) {
        em_rex(e, 1, src_hreg, HR_R8, HR_RDX); eb_u8(e, 0x89); em_mem_sib(e, src_hreg, HR_RDX, HR_R8, 0, 0);
    } else if (w == 4) {
        em_rex(e, 0, src_hreg, HR_R8, HR_RDX); eb_u8(e, 0x89); em_mem_sib(e, src_hreg, HR_RDX, HR_R8, 0, 0);
    } else if (w == 2) {
        eb_u8(e, 0x66); em_rex(e, 0, src_hreg, HR_R8, HR_RDX); eb_u8(e, 0x89); em_mem_sib(e, src_hreg, HR_RDX, HR_R8, 0, 0);
    } else {
        em_rex_force(e, 0, src_hreg, HR_R8, HR_RDX); eb_u8(e, 0x88); em_mem_sib(e, src_hreg, HR_RDX, HR_R8, 0, 0);
    }
    DynColdFixup *cf = &colds[(*ncold)++];
    __builtin_memset(cf, 0, sizeof(*cf));
    cf->kind = 1; cf->w = (uint8_t)w; cf->flags = post_flags; cf->dst_reg = (uint8_t)src_hreg;
    cf->steps_pre = steps_pre; cf->steps_post = (uint16_t)(steps_pre + 1u);
    cf->jcc_off = jmiss; cf->resume_off = e->pos;
    cf->ins_va = ins_va; cf->next_va = next_va; cf->smc_va = smc_va;
    return 1;
}

static __forceinline int dyn_emit_write_from(EmitBuf *e, DynColdFixup *colds, int *ncold, int w, uint64_t ins_va, uint64_t next_va,
                                           uint16_t steps_pre, uint8_t post_flags, uint64_t smc_va, int src_hreg) {
    return dyn_emit_write_impl(e, colds, ncold, w, ins_va, next_va, steps_pre, post_flags, smc_va, src_hreg, 0);
}
static __forceinline int dyn_emit_write(EmitBuf *e, DynColdFixup *colds, int *ncold, int w, uint64_t ins_va, uint64_t next_va,
                                        uint16_t steps_pre, uint8_t post_flags, uint64_t smc_va) {
    return dyn_emit_write_from(e, colds, ncold, w, ins_va, next_va, steps_pre, post_flags, smc_va, HR_R9);
}
static __forceinline int dyn_emit_fast_write_from(EmitBuf *e, DynColdFixup *colds, int *ncold, const DynInsn *di, int w, uint64_t ins_va, uint64_t next_va,
                                                  uint16_t steps_pre, uint8_t post_flags, uint64_t smc_va, int src_hreg) {
    if (w == 8 && dyn_is_stack_ea(di)) return dyn_emit_stk_write8_from(e, colds, ncold, ins_va, next_va, steps_pre, post_flags, smc_va, src_hreg);
    if (w == 4 && dyn_is_stack4_ea(di)) return dyn_emit_stk_write4_from(e, colds, ncold, ins_va, next_va, steps_pre, post_flags, smc_va, src_hreg);
    int page = CHRIX_SINGLE_PAGE && (di->op == DOP_STORE || di->op == DOP_STORE_IMM) &&
        !post_flags && !(di->pad & 0x80u) && jitc_identity_valid(&g_rule_id);
    return dyn_emit_write_impl(e, colds, ncold, w, ins_va, next_va, steps_pre, post_flags, smc_va, src_hreg, page);
}

/* Emit checked 16B read: ea in HR_R8 -> xmm0 (use_vex=1 emits VEX vmovdqu to avoid AVX-SSE stall!) */
static int dyn_emit_read16_ex(EmitBuf *e, DynColdFixup *colds, int *ncold, uint64_t ins_va, uint16_t steps_pre, int aligned, int dst_xmm, int use_vex) {
    if (*ncold >= DYN_MAX_COLD) return 0;
    if (aligned) {
        em_test32_ri(e, HR_R8, 15u);
        uint32_t jbad = em_jcc_rel32(e, 5);
        DynColdFixup *af = &colds[(*ncold)++];
        __builtin_memset(af, 0, sizeof(*af));
        af->kind = 5; af->steps_pre = steps_pre; af->jcc_off = jbad; af->ins_va = ins_va;
        if (*ncold >= DYN_MAX_COLD) return 0;
    }
    em_lea64(e, HR_RCX, HR_R8, 15);
    em_mov32_rr(e, HR_RDX, HR_R8);
    em_shift_ri(e, 1, 5, HR_RCX, 12);
    em_shift_ri(e, 0, 5, HR_RDX, 8);
    em_rex(e, 1, HR_RCX, 0, HR_RBX); eb_u8(e, 0x0B); em_mem_disp(e, HR_RCX, HR_RBX, AOT_OFF_GEN_SHIFT);
    em_alu_ri(e, 0, 4, HR_RDX, (int32_t)(AOT_TLB_MASK << 4));
    em_rex(e, 1, HR_RCX, HR_RDX, HR_RBX); eb_u8(e, 0x39); em_mem_sib(e, HR_RCX, HR_RBX, HR_RDX, 0, 0);
    uint32_t jmiss = em_jcc_rel32(e, 5);
    em_rex(e, 1, HR_RDX, HR_RDX, HR_RBX); eb_u8(e, 0x8B); em_mem_sib(e, HR_RDX, HR_RBX, HR_RDX, 0, 8);
    if (use_vex) {
        /* vmovdqu xmm0, [rdx + r8] (VEX.128.F3.0F.WIG 6F /r; zero AVX-SSE transition stall!) */
        eb_u8(e, 0xC4); eb_u8(e, 0xA1); eb_u8(e, 0x7A); eb_u8(e, 0x6F); em_mem_sib(e, 0, HR_RDX, HR_R8, 0, 0);
    } else {
        /* movdqu xmm0, [rdx + r8] */
        eb_u8(e, 0xF3); em_rex(e, 0, 0, HR_R8, HR_RDX); eb_u8(e, 0x0F); eb_u8(e, 0x6F); em_mem_sib(e, 0, HR_RDX, HR_R8, 0, 0);
    }
    DynColdFixup *cf = &colds[(*ncold)++];
    __builtin_memset(cf, 0, sizeof(*cf));
    cf->kind = 2; cf->w = 16; cf->dst_reg = (uint8_t)dst_xmm; cf->steps_pre = steps_pre;
    cf->jcc_off = jmiss; cf->resume_off = e->pos; cf->ins_va = ins_va;
    return 1;
}
static __forceinline int dyn_emit_read16(EmitBuf *e, DynColdFixup *colds, int *ncold, uint64_t ins_va, uint16_t steps_pre, int aligned, int dst_xmm) {
    return dyn_emit_read16_ex(e, colds, ncold, ins_va, steps_pre, aligned, dst_xmm, 0);
}
static __forceinline int dyn_emit_vread16(EmitBuf *e, DynColdFixup *colds, int *ncold, uint64_t ins_va, uint16_t steps_pre, int aligned, int dst_xmm) {
    return dyn_emit_read16_ex(e, colds, ncold, ins_va, steps_pre, aligned, dst_xmm, 1);
}

/* Emit checked 16B write: ea in HR_R8, src in xmm0 (use_vex=1 emits VEX vmovdqu!) */
static int dyn_emit_write16_ex(EmitBuf *e, DynColdFixup *colds, int *ncold, uint64_t ins_va, uint64_t next_va, uint16_t steps_pre, int aligned, int src_xmm, int use_vex) {
    if (*ncold >= DYN_MAX_COLD) return 0;
    if (aligned) {
        em_test32_ri(e, HR_R8, 15u);
        uint32_t jbad = em_jcc_rel32(e, 5);
        DynColdFixup *af = &colds[(*ncold)++];
        __builtin_memset(af, 0, sizeof(*af));
        af->kind = 5; af->flags = 4; af->steps_pre = steps_pre; af->jcc_off = jbad; af->ins_va = ins_va;
        if (*ncold >= DYN_MAX_COLD) return 0;
    }
    em_lea64(e, HR_RCX, HR_R8, 15);
    em_mov32_rr(e, HR_RDX, HR_R8);
    em_shift_ri(e, 1, 5, HR_RCX, 12);
    em_shift_ri(e, 0, 5, HR_RDX, 8);
    em_rex(e, 1, HR_RCX, 0, HR_RBX); eb_u8(e, 0x0B); em_mem_disp(e, HR_RCX, HR_RBX, AOT_OFF_GEN_SHIFT);
    em_alu_ri(e, 0, 4, HR_RDX, (int32_t)(AOT_TLB_MASK << 4));
    em_rex(e, 1, HR_RCX, HR_RDX, HR_RBX); eb_u8(e, 0x39); em_mem_sib(e, HR_RCX, HR_RBX, HR_RDX, 0, AOT_OFF_WRITE_TLB);
    uint32_t jmiss = em_jcc_rel32(e, 5);
    em_rex(e, 1, HR_RDX, HR_RDX, HR_RBX); eb_u8(e, 0x8B); em_mem_sib(e, HR_RDX, HR_RBX, HR_RDX, 0, AOT_OFF_WRITE_TLB + 8);
    if (use_vex) {
        /* vmovdqu [rdx + r8], xmm0 */
        eb_u8(e, 0xC4); eb_u8(e, 0xA1); eb_u8(e, 0x7A); eb_u8(e, 0x7F); em_mem_sib(e, 0, HR_RDX, HR_R8, 0, 0);
    } else {
        /* movdqu [rdx + r8], xmm0 */
        eb_u8(e, 0xF3); em_rex(e, 0, 0, HR_R8, HR_RDX); eb_u8(e, 0x0F); eb_u8(e, 0x7F); em_mem_sib(e, 0, HR_RDX, HR_R8, 0, 0);
    }
    DynColdFixup *cf = &colds[(*ncold)++];
    __builtin_memset(cf, 0, sizeof(*cf));
    cf->kind = 3; cf->w = 16; cf->dst_reg = (uint8_t)src_xmm;
    cf->steps_pre = steps_pre; cf->steps_post = (uint16_t)(steps_pre + 1u);
    cf->jcc_off = jmiss; cf->resume_off = e->pos;
    cf->ins_va = ins_va; cf->next_va = next_va; cf->smc_va = next_va;
    return 1;
}
static __forceinline int dyn_emit_write16(EmitBuf *e, DynColdFixup *colds, int *ncold, uint64_t ins_va, uint64_t next_va, uint16_t steps_pre, int aligned, int src_xmm) {
    return dyn_emit_write16_ex(e, colds, ncold, ins_va, next_va, steps_pre, aligned, src_xmm, 0);
}
static __forceinline int dyn_emit_vwrite16(EmitBuf *e, DynColdFixup *colds, int *ncold, uint64_t ins_va, uint64_t next_va, uint16_t steps_pre, int aligned, int src_xmm) {
    return dyn_emit_write16_ex(e, colds, ncold, ins_va, next_va, steps_pre, aligned, src_xmm, 1);
}

/* AVX2 / YMM / VEX 128 & 256 emitters (only used when v3_on == 1) */
static void em_vzeroupper(EmitBuf *e) {
    eb_u8(e, 0xC5); eb_u8(e, 0xF8); eb_u8(e, 0x77);
}
static void dyn_emit_mark_ymm_dirty(EmitBuf *e) {
    eb_u8(e, 0x83); em_mem_disp(e, 1, HR_RBP, (int32_t)offsetof(AotState, xmm_dirty)); eb_u8(e, 3);
}
static void em_vmovdqu_ld256(EmitBuf *e, int yreg, int base, int32_t disp) {
    eb_u8(e, 0xC5); eb_u8(e, 0xFE); eb_u8(e, 0x6F); em_mem_disp(e, yreg, base, disp);
}
static void em_vmovdqu_st256(EmitBuf *e, int base, int32_t disp, int yreg) {
    eb_u8(e, 0xC5); eb_u8(e, 0xFE); eb_u8(e, 0x7F); em_mem_disp(e, yreg, base, disp);
}
static void em_vmovdqu_ld256_sib(EmitBuf *e, int yreg, int base, int idx) {
    uint8_t b1 = (uint8_t)(((yreg < 8) ? 0x80u : 0u) | ((idx < 8) ? 0x40u : 0u) | ((base < 8) ? 0x20u : 0u) | 1u);
    eb_u8(e, 0xC4); eb_u8(e, b1); eb_u8(e, 0x7E); eb_u8(e, 0x6F); em_mem_sib(e, yreg, base, idx, 0, 0);
}
static void em_vmovdqu_st256_sib(EmitBuf *e, int base, int idx, int yreg) {
    uint8_t b1 = (uint8_t)(((yreg < 8) ? 0x80u : 0u) | ((idx < 8) ? 0x40u : 0u) | ((base < 8) ? 0x20u : 0u) | 1u);
    eb_u8(e, 0xC4); eb_u8(e, b1); eb_u8(e, 0x7E); eb_u8(e, 0x7F); em_mem_sib(e, yreg, base, idx, 0, 0);
}
static void em_vmovdqu_ld128(EmitBuf *e, int xreg, int base, int32_t disp) {
    em_vex_mem(e, 1u, 2u, 0u, 0u, 0x6Fu, xreg, 0, base, disp);
}
static void em_vmovdqu_st128(EmitBuf *e, int base, int32_t disp, int xreg) {
    em_vex_mem(e, 1u, 2u, 0u, 0u, 0x7Fu, xreg, 0, base, disp);
}
static void em_ymm_ld_raw(EmitBuf *e, int yreg, int g_idx) {
    int32_t xoff = (int32_t)(offsetof(AotState, xmm)  + (size_t)g_idx * 16u);
    int32_t yoff = (int32_t)(offsetof(AotState, ymmh) + (size_t)g_idx * 16u);
    em_vmovdqu_ld128(e, yreg, HR_RBP, xoff);
    em_vex_mem(e, 3u, 1u, 1u, 0u, 0x38u, yreg, yreg, HR_RBP, yoff);
    eb_u8(e, 1);
}
static void em_ymm_st_raw(EmitBuf *e, int g_idx, int yreg) {
    int32_t xoff = (int32_t)(offsetof(AotState, xmm)  + (size_t)g_idx * 16u);
    int32_t yoff = (int32_t)(offsetof(AotState, ymmh) + (size_t)g_idx * 16u);
    em_vmovdqu_st128(e, HR_RBP, xoff, yreg);
    em_vex_mem(e, 3u, 1u, 1u, 0u, 0x39u, yreg, 0, HR_RBP, yoff);
    eb_u8(e, 1);
}
static void em_ymm_ld(EmitBuf *e, int yreg, int g_idx) {
    em_ymm_ld_raw(e, yreg, g_idx);
}
static void em_ymm_st(EmitBuf *e, int g_idx, int yreg) {
    em_ymm_st_raw(e, g_idx, yreg);
    dyn_emit_mark_ymm_dirty(e);
}
static void em_xmm_vex_st(EmitBuf *e, int g_idx, int xreg) {
    int32_t xoff = (int32_t)(offsetof(AotState, xmm)  + (size_t)g_idx * 16u);
    int32_t yoff = (int32_t)(offsetof(AotState, ymmh) + (size_t)g_idx * 16u);
    em_vmovdqu_st128(e, HR_RBP, xoff, xreg);
    em_vex_rr(e, 1u, 1u, 0u, 0u, 0xEFu, 1, 1, 1); /* vpxor xmm1, xmm1, xmm1 */
    em_vmovdqu_st128(e, HR_RBP, yoff, 1);
    dyn_emit_mark_ymm_dirty(e);
}

/* ---------- Per-BB & Self-Loop Vector Register Cache (Host YMM4..YMM15) ---------- */
typedef struct DynVecCache {
    int8_t   g2s[16];
    int8_t   s2g[DYN_VC_SLOTS];
    uint8_t  width[DYN_VC_SLOTS];  /* 1=XMM(128b valid), 2=YMM(256b valid) */
    uint8_t  dirty[DYN_VC_SLOTS];  /* 0=clean, 1=dirty_xmm, 2=dirty_ymm, 3=dirty_vex128 */
    uint8_t  last_use[DYN_VC_SLOTS];
    uint8_t  lru_tick;
    uint16_t inst_pin_mask;        /* guest regs pinned during current instruction */
    uint16_t loop_pin_mask;        /* guest regs pinned across self-loop iterations */
    uint8_t  vex256_dirty;         /* 1 iff host upper YMM halves may be non-zero */
    uint8_t  mxcsr_ok;             /* 1 iff default MXCSR (0x1F80) already verified in BB */
    uint8_t  v3_on;
} DynVecCache;

static void vc_init(DynVecCache *vc, int v3_on) {
    for (int i = 0; i < 16; i++) vc->g2s[i] = -1;
    for (int i = 0; i < DYN_VC_SLOTS; i++) { vc->s2g[i] = -1; vc->width[i] = 0; vc->dirty[i] = 0; vc->last_use[i] = 0; }
    vc->lru_tick = 0;
    vc->inst_pin_mask = 0u;
    vc->loop_pin_mask = 0u;
    vc->vex256_dirty = 0u;
    vc->mxcsr_ok = 0u;
    vc->v3_on = (uint8_t)(v3_on ? 1u : 0u);
}

static DynVcSnap vc_snapshot(const DynVecCache *vc) {
    DynVcSnap sn;
    __builtin_memset(&sn, 0, sizeof(sn));
    uint8_t any = vc->vex256_dirty ? 1u : 0u;
    uint8_t has_d = 0u;
    for (int s = 0; s < DYN_VC_SLOTS; s++) {
        if (vc->s2g[s] >= 0) {
            any = 1u;
            if (vc->dirty[s]) has_d = 1u;
            sn.slots[s] = (uint8_t)(0x80u | ((vc->width[s] == 2u) ? 0x40u : 0u) |
                                    ((vc->dirty[s] & 3u) << 4) | ((uint8_t)vc->s2g[s] & 15u));
        }
    }
    if (any) {
        sn.flags = (uint8_t)(1u | (vc->vex256_dirty ? 2u : 0u) | (vc->v3_on ? 4u : 0u) | (has_d ? 8u : 0u));
    }
    return sn;
}

/* Flush all dirty registers in snapshot (preserving RAX,RCX,RDX,R8,R9,R10..R15,YMM0,YMM1; may clobber XMM2 & RFLAGS). */
static void vc_emit_snap_flush(EmitBuf *e, const DynVcSnap *sn, int emit_vzu) {
    if (!(sn->flags & 1u)) return;
    int vzu = (sn->flags & 2u) != 0u;
    if (sn->flags & 8u) {
        int zeroed_xmm2 = 0;
        uint8_t dbits = 0u;
        for (int s = 0; s < DYN_VC_SLOTS; s++) {
            uint8_t ent = sn->slots[s];
            if (!(ent & 0x80u)) continue;
            uint8_t d = (ent >> 4) & 3u;
            if (!d) continue;
            int g = (int)(ent & 15u);
            int hr = DYN_VC_BASE_HR + s;
            int32_t xoff = (int32_t)(offsetof(AotState, xmm)  + (size_t)g * 16u);
            int32_t yoff = (int32_t)(offsetof(AotState, ymmh) + (size_t)g * 16u);
            if (d == 1u) {
                if (vzu) em_vmovdqu_st128(e, HR_RBP, xoff, hr);
                else     em_movdqu_st(e, HR_RBP, xoff, hr);
                dbits |= 1u;
            } else if (d == 2u) {
                em_ymm_st_raw(e, g, hr);
                dbits |= 3u;
            } else { /* d == 3u: 128-bit VEX write -> store low128 and zero ymmh */
                em_vmovdqu_st128(e, HR_RBP, xoff, hr);
                if (!zeroed_xmm2) { em_vex_rr(e, 1u, 1u, 0u, 0u, 0xEFu, 1, 1, 1); zeroed_xmm2 = 1; }
                em_vmovdqu_st128(e, HR_RBP, yoff, 1);
                dbits |= 3u;
            }
        }
        if (dbits) {
            eb_u8(e, 0x83); em_mem_disp(e, 1, HR_RBP, (int32_t)offsetof(AotState, xmm_dirty)); eb_u8(e, dbits);
        }
    }
    if (emit_vzu && vzu) em_vzeroupper(e);
}

/* Reload cached slots clobbered across a C call (preserves RAX,RCX,RDX,R8..R15,RFLAGS,YMM0). */
static void vc_emit_snap_reload(EmitBuf *e, const DynVcSnap *sn, int reload_all) {
    if (!(sn->flags & 1u)) return;
    int use_vex = (sn->flags & 2u) != 0u;
    for (int s = 0; s < DYN_VC_SLOTS; s++) {
        uint8_t ent = sn->slots[s];
        if (!(ent & 0x80u)) continue;
        int w256 = (ent & 0x40u) != 0u;
        if (!reload_all && (DYN_VC_BASE_HR + s) >= 6 && !w256) continue; /* Win64 ABI preserves lower 128b of XMM6..XMM15 */
        int g = (int)(ent & 15u);
        int hr = DYN_VC_BASE_HR + s;
        int32_t xoff = (int32_t)(offsetof(AotState, xmm) + (size_t)g * 16u);
        if (w256 && use_vex) em_ymm_ld_raw(e, hr, g);
        else if (w256 || use_vex) em_vmovdqu_ld128(e, hr, HR_RBP, xoff);
        else em_movdqu_ld(e, hr, HR_RBP, xoff);
    }
}

static void vc_flush_slot_only(EmitBuf *e, DynVecCache *vc, int s) {
    int g = vc->s2g[s];
    if (g < 0 || vc->dirty[s] == 0u) return;
    int hr = DYN_VC_BASE_HR + s;
    int32_t xoff = (int32_t)(offsetof(AotState, xmm)  + (size_t)g * 16u);
    int32_t yoff = (int32_t)(offsetof(AotState, ymmh) + (size_t)g * 16u);
    uint8_t d = vc->dirty[s];
    if (d == 1u) {
        if (vc->vex256_dirty) em_vmovdqu_st128(e, HR_RBP, xoff, hr);
        else                  em_movdqu_st(e, HR_RBP, xoff, hr);
        eb_u8(e, 0x83); em_mem_disp(e, 1, HR_RBP, (int32_t)offsetof(AotState, xmm_dirty)); eb_u8(e, 1u);
    } else if (d == 2u) {
        em_ymm_st_raw(e, g, hr);
        eb_u8(e, 0x83); em_mem_disp(e, 1, HR_RBP, (int32_t)offsetof(AotState, xmm_dirty)); eb_u8(e, 3u);
    } else {
        em_vmovdqu_st128(e, HR_RBP, xoff, hr);
        em_vex_rr(e, 1u, 1u, 0u, 0u, 0xEFu, 1, 1, 1);
        em_vmovdqu_st128(e, HR_RBP, yoff, 1);
        eb_u8(e, 0x83); em_mem_disp(e, 1, HR_RBP, (int32_t)offsetof(AotState, xmm_dirty)); eb_u8(e, 3u);
    }
    vc->dirty[s] = 0u;
}

static void vc_evict_slot(EmitBuf *e, DynVecCache *vc, int s) {
    int g = vc->s2g[s];
    if (g < 0) return;
    vc_flush_slot_only(e, vc, s);
    vc->g2s[g] = -1;
    vc->s2g[s] = -1;
    vc->width[s] = 0u;
    vc->dirty[s] = 0u;
}

static void vc_flush_reg(EmitBuf *e, DynVecCache *vc, int g) {
    int s = vc->g2s[g & 15];
    if (s >= 0) vc_flush_slot_only(e, vc, s);
}

static void vc_evict_reg(EmitBuf *e, DynVecCache *vc, int g) {
    int s = vc->g2s[g & 15];
    if (s >= 0) vc_evict_slot(e, vc, s);
}

static void vc_flush_nonpinned(EmitBuf *e, DynVecCache *vc) {
    int zeroed_xmm2 = 0;
    uint8_t dbits = 0u;
    for (int s = 0; s < DYN_VC_SLOTS; s++) {
        int g = vc->s2g[s];
        if (g < 0 || (vc->loop_pin_mask & (1u << g))) continue;
        uint8_t d = vc->dirty[s];
        if (d) {
            int hr = DYN_VC_BASE_HR + s;
            int32_t xoff = (int32_t)(offsetof(AotState, xmm)  + (size_t)g * 16u);
            int32_t yoff = (int32_t)(offsetof(AotState, ymmh) + (size_t)g * 16u);
            if (d == 1u) {
                if (vc->vex256_dirty) em_vmovdqu_st128(e, HR_RBP, xoff, hr);
                else                  em_movdqu_st(e, HR_RBP, xoff, hr);
                dbits |= 1u;
            } else if (d == 2u) {
                em_ymm_st_raw(e, g, hr);
                dbits |= 3u;
            } else {
                em_vmovdqu_st128(e, HR_RBP, xoff, hr);
                if (!zeroed_xmm2) { em_vex_rr(e, 1u, 1u, 0u, 0u, 0xEFu, 1, 1, 1); zeroed_xmm2 = 1; }
                em_vmovdqu_st128(e, HR_RBP, yoff, 1);
                dbits |= 3u;
            }
        }
        vc->g2s[g] = -1;
        vc->s2g[s] = -1;
        vc->width[s] = 0u;
        vc->dirty[s] = 0u;
    }
    if (dbits) {
        eb_u8(e, 0x83); em_mem_disp(e, 1, HR_RBP, (int32_t)offsetof(AotState, xmm_dirty)); eb_u8(e, dbits);
    }
}

static void vc_flush_all(EmitBuf *e, DynVecCache *vc) {
    DynVcSnap sn = vc_snapshot(vc);
    vc_emit_snap_flush(e, &sn, 1);
    for (int i = 0; i < 16; i++) vc->g2s[i] = -1;
    for (int s = 0; s < DYN_VC_SLOTS; s++) { vc->s2g[s] = -1; vc->width[s] = 0u; vc->dirty[s] = 0u; vc->last_use[s] = 0u; }
    vc->vex256_dirty = 0u;
    vc->loop_pin_mask = 0u;
    vc->inst_pin_mask = 0u;
}

static int vc_alloc_slot(EmitBuf *e, DynVecCache *vc, int g) {
    g &= 15;
    if (vc->g2s[g] >= 0) return vc->g2s[g];
    for (int s = 0; s < DYN_VC_SLOTS; s++) {
        if (vc->s2g[s] < 0) { vc->s2g[s] = (int8_t)g; vc->g2s[g] = (int8_t)s; vc->width[s] = 0u; vc->dirty[s] = 0u; return s; }
    }
    /* Prefer evicting a clean non-pinned slot, else LRU non-pinned slot */
    int vic = -1;
    uint8_t best_age = 0u;
    int vic_clean = 0;
    for (int s = 0; s < DYN_VC_SLOTS; s++) {
        int sg = vc->s2g[s];
        if ((vc->inst_pin_mask | vc->loop_pin_mask) & (1u << sg)) continue;
        int is_clean = (vc->dirty[s] == 0u);
        uint8_t age = (uint8_t)(vc->lru_tick - vc->last_use[s]);
        if (vic < 0 || (is_clean && !vic_clean) || (is_clean == vic_clean && age > best_age)) {
            vic = s; best_age = age; vic_clean = is_clean;
        }
    }
    if (vic < 0) { /* fallback: evict any non-inst-pinned slot */
        for (int s = 0; s < DYN_VC_SLOTS; s++) {
            int sg = vc->s2g[s];
            if (!(vc->inst_pin_mask & (1u << sg))) { vic = s; break; }
        }
    }
    if (vic < 0) vic = 0;
    vc_evict_slot(e, vc, vic);
    vc->s2g[vic] = (int8_t)g;
    vc->g2s[g] = (int8_t)vic;
    return vic;
}

static int vc_read_xmm(EmitBuf *e, DynVecCache *vc, int g, int is_vex) {
    g &= 15;
    vc->inst_pin_mask |= (uint16_t)(1u << g);
    int s = vc->g2s[g];
    if (s >= 0) {
        vc->last_use[s] = ++vc->lru_tick;
        return DYN_VC_BASE_HR + s;
    }
    s = vc_alloc_slot(e, vc, g);
    int hr = DYN_VC_BASE_HR + s;
    int32_t xoff = (int32_t)(offsetof(AotState, xmm) + (size_t)g * 16u);
    if (is_vex || vc->vex256_dirty) em_vmovdqu_ld128(e, hr, HR_RBP, xoff);
    else                            em_movdqu_ld(e, hr, HR_RBP, xoff);
    vc->width[s] = 1u;
    vc->dirty[s] = 0u;
    vc->last_use[s] = ++vc->lru_tick;
    return hr;
}

static int vc_read_ymm(EmitBuf *e, DynVecCache *vc, int g) {
    g &= 15;
    vc->inst_pin_mask |= (uint16_t)(1u << g);
    vc->vex256_dirty = 1u;
    int s = vc->g2s[g];
    if (s >= 0) {
        int hr = DYN_VC_BASE_HR + s;
        if (vc->width[s] < 2u) {
            int32_t yoff = (int32_t)(offsetof(AotState, ymmh) + (size_t)g * 16u);
            em_vex_mem(e, 3u, 1u, 1u, 0u, 0x38u, hr, hr, HR_RBP, yoff);
            eb_u8(e, 1);
            vc->width[s] = 2u;
        }
        vc->last_use[s] = ++vc->lru_tick;
        return hr;
    }
    s = vc_alloc_slot(e, vc, g);
    int hr = DYN_VC_BASE_HR + s;
    em_ymm_ld_raw(e, hr, g);
    vc->width[s] = 2u;
    vc->dirty[s] = 0u;
    vc->last_use[s] = ++vc->lru_tick;
    return hr;
}

static int vc_write_sse(EmitBuf *e, DynVecCache *vc, int g, int is_rmw) {
    g &= 15;
    vc->inst_pin_mask |= (uint16_t)(1u << g);
    if (is_rmw) (void)vc_read_xmm(e, vc, g, 0);
    int s = vc_alloc_slot(e, vc, g);
    /* If slot previously had pending VEX ymmh update, preserve exact ymmh before switching to DIRTY_XMM! */
    if (vc->dirty[s] == 2u || vc->dirty[s] == 3u) {
        int hr = DYN_VC_BASE_HR + s;
        int32_t yoff = (int32_t)(offsetof(AotState, ymmh) + (size_t)g * 16u);
        if (vc->dirty[s] == 2u) { em_vex_mem(e, 3u, 1u, 1u, 0u, 0x39u, hr, 0, HR_RBP, yoff); eb_u8(e, 1); }
        else { em_vex_rr(e, 1u, 1u, 0u, 0u, 0xEFu, 1, 1, 1); em_vmovdqu_st128(e, HR_RBP, yoff, 1); }
        eb_u8(e, 0x83); em_mem_disp(e, 1, HR_RBP, (int32_t)offsetof(AotState, xmm_dirty)); eb_u8(e, 3u);
    }
    vc->width[s] = 1u;
    vc->dirty[s] = 1u;
    vc->last_use[s] = ++vc->lru_tick;
    return DYN_VC_BASE_HR + s;
}

static int vc_write_vex128(EmitBuf *e, DynVecCache *vc, int g, int is_rmw) {
    g &= 15;
    vc->inst_pin_mask |= (uint16_t)(1u << g);
    if (is_rmw) (void)vc_read_xmm(e, vc, g, 1);
    int s = vc_alloc_slot(e, vc, g);
    vc->width[s] = 2u; /* Hardware 128-bit VEX destination zeroes upper 128 bits of host YMM! */
    if (!((vc->loop_pin_mask & (1u << g)) && vc->dirty[s] == 2u)) vc->dirty[s] = 3u;
    vc->last_use[s] = ++vc->lru_tick;
    return DYN_VC_BASE_HR + s;
}

static int vc_write_ymm(EmitBuf *e, DynVecCache *vc, int g, int is_rmw) {
    g &= 15;
    vc->inst_pin_mask |= (uint16_t)(1u << g);
    vc->vex256_dirty = 1u;
    if (is_rmw) (void)vc_read_ymm(e, vc, g);
    int s = vc_alloc_slot(e, vc, g);
    vc->width[s] = 2u;
    vc->dirty[s] = 2u;
    vc->last_use[s] = ++vc->lru_tick;
    return DYN_VC_BASE_HR + s;
}

/* Copy guest reg into scratch XMM/YMM (0..3) without evicting any cache slot (for stores / implicit XMM0). */
static void vc_copy_to_scratch_xmm(EmitBuf *e, const DynVecCache *vc, int g, int scratch_hr, int is_vex) {
    int s = vc->g2s[g & 15];
    if (s >= 0) {
        int hr = DYN_VC_BASE_HR + s;
        if (is_vex || vc->vex256_dirty) em_vex_rr(e, 1u, 1u, 0u, 0u, 0x6Fu, scratch_hr, 0, hr);
        else                            em_sse_rr(e, 0x66u, 0u, 0x6Fu, scratch_hr, hr, 0, 0);
    } else {
        int32_t xoff = (int32_t)(offsetof(AotState, xmm) + (size_t)(g & 15) * 16u);
        if (is_vex || vc->vex256_dirty) em_vmovdqu_ld128(e, scratch_hr, HR_RBP, xoff);
        else                            em_movdqu_ld(e, scratch_hr, HR_RBP, xoff);
    }
}

static void vc_copy_to_scratch_ymm(EmitBuf *e, DynVecCache *vc, int g, int scratch_hr) {
    vc->vex256_dirty = 1u;
    int s = vc->g2s[g & 15];
    if (s >= 0) {
        int hr = DYN_VC_BASE_HR + s;
        if (vc->width[s] == 2u) {
            em_vex_rr(e, 1u, 1u, 1u, 0u, 0x6Fu, scratch_hr, 0, hr);
        } else {
            int32_t yoff = (int32_t)(offsetof(AotState, ymmh) + (size_t)(g & 15) * 16u);
            em_vex_rr(e, 1u, 1u, 0u, 0u, 0x6Fu, scratch_hr, 0, hr);
            em_vex_mem(e, 3u, 1u, 1u, 0u, 0x38u, scratch_hr, scratch_hr, HR_RBP, yoff);
            eb_u8(e, 1);
        }
    } else {
        em_ymm_ld_raw(e, scratch_hr, g & 15);
    }
}

/* Single-BB self-loop vector register pinning analyzer (eliminates all YMM/XMM reloads across hot SIMD/crypto loops!) */
typedef struct DynVecLoopPlan {
    uint16_t pin_mask;
    uint16_t write_mask;
    uint8_t  load_mode[16];  /* 1=SSE128, 2=YMM256, 3=VEX128 */
    uint8_t  dirty_mode[16]; /* 0=clean(RO), 1=DIRTY_XMM, 2=DIRTY_YMM */
    uint8_t  has_vex256;
} DynVecLoopPlan;

static int dyn_analyze_vec_loop(const DynInsn *body, uint16_t n, int v3_on, DynVecLoopPlan *out) {
    __builtin_memset(out, 0, sizeof(*out));
    uint16_t used = 0u, live_in = 0u, written = 0u;
    uint8_t rmode[16] = {0}, wmode[16] = {0};
    int has_sse = 0, has_vex256 = 0;

    #define VLP_RD(R, M) do { \
        int _r = (int)((R) & 15); uint8_t _m = (uint8_t)(M); \
        if (!(written & (1u << _r))) live_in |= (uint16_t)(1u << _r); \
        used |= (uint16_t)(1u << _r); \
        if (rmode[_r] == 0u) rmode[_r] = _m; \
        else if ((rmode[_r] == 1u) != (_m == 1u)) return 0; \
        else if (_m == 2u) rmode[_r] = 2u; \
    } while (0)
    #define VLP_WR(R, M) do { \
        int _r = (int)((R) & 15); uint8_t _m = (uint8_t)(M); \
        used |= (uint16_t)(1u << _r); written |= (uint16_t)(1u << _r); \
        if (wmode[_r] == 0u) wmode[_r] = _m; \
        else if (wmode[_r] != _m) return 0; \
        if (rmode[_r] == 0u) rmode[_r] = _m; \
        else if ((rmode[_r] == 1u) != (_m == 1u)) return 0; \
        else if (_m == 2u) rmode[_r] = 2u; \
    } while (0)

    for (uint16_t i = 0; i < n; i++) {
        const DynInsn *di = &body[i];
        if (di->flags & DF_SKIP) continue;
        if (di->pad & 0x80u) return 0;
        int im = (di->flags & DF_MEM) != 0;
        switch (di->op) {
            case DOP_NOP: case DOP_FENCE: case DOP_FLAGOP:
            case DOP_MOV: case DOP_IMM: case DOP_LEA: case DOP_LOAD: case DOP_STORE: case DOP_STORE_IMM:
            case DOP_MOVZX: case DOP_MOVSX: case DOP_PUSH: case DOP_PUSH_IMM: case DOP_PUSH_MEM:
            case DOP_POP: case DOP_POP_MEM: case DOP_LEAVE:
            case DOP_ALU_RR: case DOP_ALU_RI: case DOP_ALU_RM: case DOP_ALU_MR: case DOP_ALU_MI:
            case DOP_TEST_RR: case DOP_TEST_RI: case DOP_TEST_MR: case DOP_TEST_MI:
            case DOP_INCDEC_R: case DOP_INCDEC_M: case DOP_NOT_R: case DOP_NEG_R: case DOP_NOT_M: case DOP_NEG_M:
            case DOP_IMUL_R: case DOP_IMUL_I: case DOP_CMOV: case DOP_SETCC:
            case DOP_BSWAP: case DOP_MOVBE: case DOP_SIGNEXT: case DOP_XCHG_R:
            case DOP_BT_R: case DOP_CRC32:
            case DOP_LOCK_RMW: case DOP_CMPXCHG: case DOP_XADD: case DOP_XCHG_M:
                break;
            case DOP_SHIFT_RI: {
                uint8_t sc = (uint8_t)(di->imm & (di->w == 8 ? 63 : 31));
                int rot_ok = (di->sub <= 1) && (di->w >= 4 || sc == 0u || (sc % (di->w * 8u)) != 0u);
                int sh_ok  = (di->sub == 4 || di->sub == 5 || di->sub == 7);
                if ((di->flags & DF_DHI8) || !(rot_ok || sh_ok)) return 0;
                break;
            }
            case DOP_SHIFT_CL:
                if ((di->flags & DF_DHI8) || !(di->sub == 0 || di->sub == 1 || di->sub == 4 || di->sub == 5 || di->sub == 7) ||
                    !(di->w == 8 || di->w == 4 || (di->sub >= 4 && (di->w == 2 || di->w == 1)))) return 0;
                break;
            case DOP_MULDIV:
                if (!((di->sub == 4 || di->sub == 5 || di->sub == 6) && (di->w == 4 || di->w == 8))) return 0;
                break;
            case DOP_BSF_BSR: case DOP_TZ_LZCNT: case DOP_POPCNT:
                if (di->w < 4) return 0;
                break;
            case DOP_BT_M:
                if ((di->flags & DF_LOCK) || (di->sub & 7) != 4 || !(di->sub & 0x80u)) return 0;
                break;
            case DOP_MXCSR:
                if (di->sub != 3u) return 0;
                break;
            case DOP_SSE_MOV:
                if (di->sub > 3u) return 0;
                has_sse = 1;
                if (di->sub == 0u || di->sub == 2u) {
                    if (!im) VLP_RD(di->src, 1u);
                    VLP_WR(di->dst, 1u);
                } else {
                    VLP_RD(di->src, 1u);
                    if (!im) VLP_WR(di->dst, 1u);
                }
                break;
            case DOP_SSE_LOGIC:
                has_sse = 1;
                if (!im && di->sub == 3u && di->dst == di->src) { VLP_WR(di->dst, 1u); }
                else { if (!im) VLP_RD(di->src, 1u); VLP_RD(di->dst, 1u); VLP_WR(di->dst, 1u); }
                break;
            case DOP_SHA_AES:
                has_sse = 1;
                if (di->sub & 0x100u) {
                    if (!g_host_has_aes) return 0;
                    uint32_t ak = di->sub & 0xFFu;
                    if (!im) VLP_RD(di->src, 1u);
                    if (ak != 0u && ak != 6u) VLP_RD(di->dst, 1u);
                    VLP_WR(di->dst, 1u);
                } else {
                    if (!g_host_has_shani) return 0;
                    if (!im) VLP_RD(di->src, 1u);
                    if (di->sub == 3u) VLP_RD(0u, 1u);
                    VLP_RD(di->dst, 1u); VLP_WR(di->dst, 1u);
                }
                break;
            case DOP_SSE_PACKED:
                has_sse = 1;
                if (di->sub & 0x400u) { VLP_RD(di->dst, 1u); VLP_WR(di->dst, 1u); }
                else if (di->sub & 0x200u) { if (!im) VLP_RD(di->src, 1u); VLP_WR(di->dst, 1u); }
                else if (di->sub == 0x117u) { if (!im) VLP_RD(di->src, 1u); VLP_RD(di->dst, 1u); }
                else {
                    if (!im) VLP_RD(di->src, 1u);
                    if (!(di->sub == 0x11Cu || di->sub == 0x11Du || di->sub == 0x11Eu)) VLP_RD(di->dst, 1u);
                    VLP_WR(di->dst, 1u);
                }
                break;
            case DOP_SSE_PACKFP: {
                has_sse = 1;
                uint8_t opb = (uint8_t)(di->sub & 0xFFu);
                if (!im) VLP_RD(di->src, 1u);
                if (opb != 0x51u && opb != 0x52u && opb != 0x53u) VLP_RD(di->dst, 1u);
                VLP_WR(di->dst, 1u);
                break;
            }
            case DOP_VEX: {
                if (!v3_on) return 0;
                uint64_t desc = (uint64_t)di->imm;
                uint32_t vop  = (uint32_t)(desc & 0xFFu);
                uint32_t map  = (uint32_t)((desc >> 8) & 3u);
                uint32_t pp   = (uint32_t)((desc >> 10) & 3u);
                uint32_t vL   = (uint32_t)((desc >> 12) & 1u);
                uint32_t vW   = (uint32_t)((desc >> 13) & 1u);
                uint32_t vreg = (uint32_t)((desc >> 16) & 15u);
                uint32_t vvvv = (uint32_t)((desc >> 20) & 15u);
                uint32_t vrm  = (uint32_t)((desc >> 24) & 15u);
                uint32_t vim8 = (uint32_t)((desc >> 28) & 0xFFu);
                uint32_t vsub3 = (uint32_t)((desc >> 36) & 7u);
                uint8_t vm = vL ? 2u : 3u;
                if (vL) has_vex256 = 1;
                /* Pure GPR BMI1/BMI2 */
                if (!vL && ((map == 2u && (vop == 0xF7u || (vop == 0xF3u && pp == 0u && vsub3 >= 1u && vsub3 <= 3u) ||
                    (vop == 0xF5u && (pp == 0u || pp == 2u || pp == 3u)) || (vop == 0xF6u && pp == 3u) || (vop == 0xF2u && pp == 0u))) ||
                    (map == 3u && pp == 3u && vop == 0xF0u))) break;
                if (map == 1u && (vop == 0x10u || vop == 0x11u || vop == 0x28u || vop == 0x29u || vop == 0x6Fu || vop == 0x7Fu)) {
                    if ((vop == 0x10u || vop == 0x11u) && (pp == 2u || pp == 3u) && !vL) return 0;
                    int is_st = (vop == 0x11u || vop == 0x29u || vop == 0x7Fu);
                    if (!is_st) { if (!im) VLP_RD(vrm, vm); VLP_WR(vreg, vm); }
                    else if (im) { VLP_RD(vreg, vm); }
                    else { VLP_RD(vreg, vm); VLP_WR(vrm, vm); }
                    break;
                }
                if (map == 1u && ((vop == 0x12u && pp == 3u) || ((vop == 0x12u || vop == 0x16u) && pp == 2u))) {
                    if (!im) VLP_RD(vrm, vm); VLP_WR(vreg, vm); break;
                }
                if (map == 1u && ((pp <= 1u && vop == 0x50u) || (pp == 1u && vop == 0xD7u)) && !im) {
                    VLP_RD(vrm, vm); break;
                }
                if (map == 1u && vop == 0x70u && pp >= 1u) {
                    if (!im) VLP_RD(vrm, vm); VLP_WR(vreg, vm); break;
                }
                if (map == 1u && pp == 1u && (vop == 0x71u || vop == 0x72u || vop == 0x73u) && !im) {
                    VLP_RD(vrm, vm); VLP_WR(vvvv, vm); break;
                }
                if (map == 1u && pp == 1u &&
                    (vop == 0xD1u || vop == 0xD2u || vop == 0xD3u || vop == 0xE1u || vop == 0xE2u || vop == 0xF1u || vop == 0xF2u || vop == 0xF3u)) {
                    if (!im) VLP_RD(vrm, 3u); VLP_RD(vvvv, vm); VLP_WR(vreg, vm); break;
                }
                if (map == 1u &&
                    ((pp <= 1u && (vop == 0x14u || vop == 0x15u || vop == 0x51u || (vop >= 0x54u && vop <= 0x59u) ||
                                   (vop >= 0x5Cu && vop <= 0x5Fu) || vop == 0xC2u || vop == 0xC6u)) ||
                     (pp == 1u && (vop == 0xDBu || vop == 0xDFu || vop == 0xEBu || vop == 0xEFu ||
                      (vop >= 0x60u && vop <= 0x6Du) || vop == 0x74u || vop == 0x75u || vop == 0x76u ||
                      vop == 0xD4u || vop == 0xD5u || vop == 0xD8u || vop == 0xD9u || vop == 0xDAu ||
                      vop == 0xDCu || vop == 0xDDu || vop == 0xDEu || vop == 0xE0u || vop == 0xE3u ||
                      vop == 0xE4u || vop == 0xE5u || vop == 0xE8u || vop == 0xE9u || vop == 0xEAu ||
                      vop == 0xECu || vop == 0xEDu || vop == 0xEEu || vop == 0xF4u || vop == 0xF5u || vop == 0xF6u ||
                      (vop >= 0xF8u && vop <= 0xFEu))))) {
                    if (!im && vvvv == vrm && (vop == 0xEFu || vop == 0x57u)) { VLP_WR(vreg, vm); break; }
                    if (!im) VLP_RD(vrm, vm);
                    if (vop != 0x51u) VLP_RD(vvvv, vm);
                    VLP_WR(vreg, vm);
                    break;
                }
                if (map == 2u && pp == 1u && vop >= 0x96u && vop <= 0xBEu &&
                    ((vop & 0x0Fu) == 6u || (vop & 0x0Fu) == 7u || (vop & 0x0Fu) == 8u ||
                     (vop & 0x0Fu) == 0xAu || (vop & 0x0Fu) == 0xCu || (vop & 0x0Fu) == 0xEu)) {
                    if (!im) VLP_RD(vrm, vm); VLP_RD(vvvv, vm); VLP_RD(vreg, vm); VLP_WR(vreg, vm); break;
                }
                if (map == 2u && pp == 1u && vW == 0u && vop == 0x13u && g_host_has_f16c) {
                    if (!im) VLP_RD(vrm, 3u); VLP_WR(vreg, vm); break;
                }
                if (map == 3u && pp == 1u && vW == 0u && vop == 0x1Du && g_host_has_f16c) {
                    VLP_RD(vreg, vm); if (!im) VLP_WR(vrm, 3u); break;
                }
                if (map == 2u && pp == 1u && ((vop >= 0x20u && vop <= 0x25u) || (vop >= 0x30u && vop <= 0x35u))) {
                    if (!im) VLP_RD(vrm, 3u); VLP_WR(vreg, vm); break;
                }
                if (map == 2u && pp == 1u && vop >= 0x1Cu && vop <= 0x1Eu) {
                    if (!im) VLP_RD(vrm, vm); VLP_WR(vreg, vm); break;
                }
                if (map == 2u && pp == 1u &&
                    ((vop >= 0x01u && vop <= 0x0Du) || (vL && (vop == 0x16u || vop == 0x36u)) ||
                     vop == 0x28u || vop == 0x29u || vop == 0x2Bu || vop == 0x37u || (vop >= 0x38u && vop <= 0x40u) ||
                     vop == 0x45u || vop == 0x46u || vop == 0x47u || vop == 0x00u)) {
                    if (!im) VLP_RD(vrm, vm); VLP_RD(vvvv, vm); VLP_WR(vreg, vm); break;
                }
                if (map == 2u && !vL && pp == 1u && vop >= 0xDBu && vop <= 0xDFu && g_host_has_aes) {
                    if (!im) VLP_RD(vrm, 3u); if (vop != 0xDBu) VLP_RD(vvvv, 3u); VLP_WR(vreg, 3u); break;
                }
                if (map == 3u && !vL && pp == 1u && vop == 0x44u) {
                    if (!im) VLP_RD(vrm, 3u); VLP_RD(vvvv, 3u); VLP_WR(vreg, 3u); break;
                }
                if (map == 3u && pp == 1u && vL && (vop == 0x18u || vop == 0x38u)) {
                    if (!im) VLP_RD(vrm, 3u); VLP_RD(vvvv, 2u); VLP_WR(vreg, 2u); break;
                }
                if (map == 3u && pp == 1u && vL && (vop == 0x19u || vop == 0x39u)) {
                    VLP_RD(vreg, 2u); if (!im) VLP_WR(vrm, 3u); break;
                }
                if (map == 3u && pp == 1u && vL && vW && (vop == 0x00u || vop == 0x01u)) {
                    if (!im) VLP_RD(vrm, 2u); VLP_WR(vreg, 2u); break;
                }
                if (map == 3u && pp == 1u && vW == 0u && (vop == 0x04u || vop == 0x05u)) {
                    if (!im) VLP_RD(vrm, vm); VLP_WR(vreg, vm); break;
                }
                if (map == 3u && pp == 1u && vW == 0u && (vop == 0x4Au || vop == 0x4Bu || vop == 0x4Cu)) {
                    if (!im) VLP_RD(vrm, vm); VLP_RD(vvvv, vm); VLP_RD((vim8 >> 4) & 15u, vm); VLP_WR(vreg, vm); break;
                }
                if (map == 2u && pp == 1u && vL && im && (vop == 0x1Au || vop == 0x5Au)) {
                    VLP_WR(vreg, 2u); break;
                }
                if (map == 2u && pp == 1u && (vop == 0x18u || vop == 0x58u || vop == 0x19u || vop == 0x59u || vop == 0x78u || vop == 0x79u)) {
                    if (!im) VLP_RD(vrm, 3u); VLP_WR(vreg, vm); break;
                }
                if (map == 2u && pp == 1u && (vop == 0x17u || vop == 0x0Eu || vop == 0x0Fu)) {
                    if (!im) VLP_RD(vrm, vm); VLP_RD(vreg, vm); break;
                }
                if (map == 3u && pp == 1u && (vop == 0x02u || vop == 0x0Cu || vop == 0x0Du || vop == 0x0Eu || vop == 0x0Fu ||
                    (vL && (vop == 0x06u || vop == 0x46u)))) {
                    if (!im) VLP_RD(vrm, vm); VLP_RD(vvvv, vm); VLP_WR(vreg, vm); break;
                }
                return 0;
            }
            default:
                return 0;
        }
    }
    #undef VLP_RD
    #undef VLP_WR

    if (!used || (has_sse && has_vex256)) return 0;
    int n_used = __builtin_popcount((unsigned)used);
    int n_live = __builtin_popcount((unsigned)live_in);
    uint16_t pin = (n_used <= DYN_VC_SLOTS) ? used : ((n_live > 0 && n_live <= 10) ? live_in : 0u);
    if (!pin) return 0;
    out->pin_mask = pin;
    out->write_mask = written & pin;
    out->has_vex256 = (uint8_t)has_vex256;
    for (int g = 0; g < 16; g++) {
        if (!(pin & (1u << g))) continue;
        if (wmode[g] == 3u) {
            /* VEX-128 written pinned reg: load full 256b + dirty=2 so pre-write fault preserves original ymmh! */
            out->load_mode[g] = 2u;
            out->dirty_mode[g] = 2u;
            out->has_vex256 = 1u;
        } else if (rmode[g] == 2u || wmode[g] == 2u) {
            out->load_mode[g] = 2u;
            out->dirty_mode[g] = (written & (1u << g)) ? 2u : 0u;
            out->has_vex256 = 1u;
        } else if (rmode[g] == 3u) {
            out->load_mode[g] = 3u;
            out->dirty_mode[g] = 0u;
        } else {
            out->load_mode[g] = 1u;
            out->dirty_mode[g] = (written & (1u << g)) ? 1u : 0u;
        }
    }
    return 1;
}

/* Emit checked 32B read: ea in HR_R8 -> ymm0 */
static int dyn_emit_read32(EmitBuf *e, DynColdFixup *colds, int *ncold, uint64_t ins_va, uint16_t steps_pre, int aligned) {
    if (*ncold + 2 > DYN_MAX_COLD) return 0;
    if (aligned) {
        em_test32_ri(e, HR_R8, 31u);
        uint32_t jbad = em_jcc_rel32(e, 5);
        DynColdFixup *af = &colds[(*ncold)++];
        __builtin_memset(af, 0, sizeof(*af));
        af->kind = 5; af->steps_pre = steps_pre; af->jcc_off = jbad; af->ins_va = ins_va;
    }
    em_lea64(e, HR_RCX, HR_R8, 31);
    em_mov32_rr(e, HR_RDX, HR_R8);
    em_shift_ri(e, 1, 5, HR_RCX, 12);
    em_shift_ri(e, 0, 5, HR_RDX, 8);
    em_rex(e, 1, HR_RCX, 0, HR_RBX); eb_u8(e, 0x0B); em_mem_disp(e, HR_RCX, HR_RBX, AOT_OFF_GEN_SHIFT);
    em_alu_ri(e, 0, 4, HR_RDX, (int32_t)(AOT_TLB_MASK << 4));
    em_rex(e, 1, HR_RCX, HR_RDX, HR_RBX); eb_u8(e, 0x39); em_mem_sib(e, HR_RCX, HR_RBX, HR_RDX, 0, 0);
    uint32_t jmiss = em_jcc_rel32(e, 5);
    em_rex(e, 1, HR_RDX, HR_RDX, HR_RBX); eb_u8(e, 0x8B); em_mem_sib(e, HR_RDX, HR_RBX, HR_RDX, 0, 8);
    em_vmovdqu_ld256_sib(e, 0, HR_RDX, HR_R8);
    DynColdFixup *cf = &colds[(*ncold)++];
    __builtin_memset(cf, 0, sizeof(*cf));
    cf->kind = 13; cf->w = 32; cf->steps_pre = steps_pre;
    cf->jcc_off = jmiss; cf->resume_off = e->pos; cf->ins_va = ins_va;
    return 1;
}

/* Emit checked 32B write: ea in HR_R8, src in ymm0 */
static int dyn_emit_write32(EmitBuf *e, DynColdFixup *colds, int *ncold, uint64_t ins_va, uint64_t next_va, uint16_t steps_pre, int aligned) {
    if (*ncold + 2 > DYN_MAX_COLD) return 0;
    if (aligned) {
        em_test32_ri(e, HR_R8, 31u);
        uint32_t jbad = em_jcc_rel32(e, 5);
        DynColdFixup *af = &colds[(*ncold)++];
        __builtin_memset(af, 0, sizeof(*af));
        af->kind = 5; af->flags = 4; af->steps_pre = steps_pre; af->jcc_off = jbad; af->ins_va = ins_va;
    }
    em_lea64(e, HR_RCX, HR_R8, 31);
    em_mov32_rr(e, HR_RDX, HR_R8);
    em_shift_ri(e, 1, 5, HR_RCX, 12);
    em_shift_ri(e, 0, 5, HR_RDX, 8);
    em_rex(e, 1, HR_RCX, 0, HR_RBX); eb_u8(e, 0x0B); em_mem_disp(e, HR_RCX, HR_RBX, AOT_OFF_GEN_SHIFT);
    em_alu_ri(e, 0, 4, HR_RDX, (int32_t)(AOT_TLB_MASK << 4));
    em_rex(e, 1, HR_RCX, HR_RDX, HR_RBX); eb_u8(e, 0x39); em_mem_sib(e, HR_RCX, HR_RBX, HR_RDX, 0, AOT_OFF_WRITE_TLB);
    uint32_t jmiss = em_jcc_rel32(e, 5);
    em_rex(e, 1, HR_RDX, HR_RDX, HR_RBX); eb_u8(e, 0x8B); em_mem_sib(e, HR_RDX, HR_RBX, HR_RDX, 0, AOT_OFF_WRITE_TLB + 8);
    em_vmovdqu_st256_sib(e, HR_RDX, HR_R8, 0);
    DynColdFixup *cf = &colds[(*ncold)++];
    __builtin_memset(cf, 0, sizeof(*cf));
    cf->kind = 14; cf->w = 32;
    cf->steps_pre = steps_pre; cf->steps_post = (uint16_t)(steps_pre + 1u);
    cf->jcc_off = jmiss; cf->resume_off = e->pos;
    cf->ins_va = ins_va; cf->next_va = next_va; cf->smc_va = next_va;
    return 1;
}

static void dyn_emit_exit_rel(EmitBuf *e, DynVcpuState *dv, int64_t rip_rel, uint16_t steps, uint32_t code) {
    (void)dv;
    if (steps) em_sub_rem(e, (int32_t)steps);
    em_load_cur_va(e, HR_R8, rip_rel);
    em_mov_ri32(e, HR_RAX, code);
    em_jmp_slab0(e, g_dyn_shared.exit_stub);
}

static void dyn_emit_trace_exit(EmitBuf *e, DynVcpuState *dv, int64_t rip_rel, uint16_t steps, uint32_t code,
                                uint32_t off_fault, uint32_t off_smc, uint32_t off_budget) {
    (void)dv;
    uint32_t tgt = (code == AOT_EXIT_FAULT) ? off_fault : (code == AOT_EXIT_SMC) ? off_smc : (code == AOT_EXIT_BUDGET) ? off_budget : 0u;
    if (tgt != 0u && rip_rel >= 0 && rip_rel < 65536LL) {
        em_mov_ri32(e, HR_R8, ((uint32_t)steps << 16) | (uint32_t)rip_rel);
        uint32_t at = em_jmp_rel32(e);
        eb_patch32(e, at, (int32_t)(tgt - (at + 4u)));
        return;
    }
    if (code == AOT_EXIT_BUDGET) {
        if (steps) em_sub_rem(e, (int32_t)steps);
        em_load_cur_va(e, HR_R8, rip_rel);
        em_jmp_slab0(e, g_dyn_shared.budget_exit_stub);
        return;
    }
    dyn_emit_exit_rel(e, dv, rip_rel, steps, code);
}

static void dyn_emit_dispatch_rel(EmitBuf *e, DynVcpuState *dv, int64_t tgt_rel, uint16_t steps) {
    (void)dv;
    if (steps) em_sub_rem(e, (int32_t)steps);
    em_load_cur_va(e, HR_R8, tgt_rel);
    em_jmp_slab0(e, g_dyn_shared.dispatch_stub);
}

static void dyn_emit_dispatch_r8(EmitBuf *e, DynVcpuState *dv, uint16_t steps) {
    (void)dv;
    if (steps) em_sub_rem(e, (int32_t)steps);
    em_jmp_slab0(e, g_dyn_shared.dispatch_stub);
}

/* Both the RIP-relative and [rsp+0x38] link paths leave the vCPU's slot in
 * RAX. Keep ZF clear on a mapping mismatch, otherwise
 * compare the generation bits of slot->tgt_fg with the current physical page.
 * The R8 indirect target and all pinned guest registers survive the guard. */
static void dyn_emit_slot_generation(EmitBuf *e) {
    uint32_t stale = em_jcc_rel8(e, 5);
    em_ld32(e, HR_RCX, HR_RAX, 24);
    em_ld64(e, HR_RDX, HR_RBX, AOT_OFF_FRAME_GEN_PTR);
    em_rex(e, 0, HR_RCX, HR_RCX, HR_RDX); eb_u8(e, 0x8B);
    em_mem_sib(e, HR_RCX, HR_RDX, HR_RCX, 2, 0);
    em_shift_ri(e, 0, 4, HR_RCX, 2);
    em_rex(e, 0, HR_RCX, 0, HR_RAX); eb_u8(e, 0x33); em_mem_disp(e, HR_RCX, HR_RAX, 28);
    em_alu_ri(e, 0, 4, HR_RCX, -4);
    eb_patch_rel8_here(e, stale);
}

/* Emit the displacement from the end of a private RIP-relative instruction.
 * Reject any address outside the forward disp32 range before narrowing. */
static void dyn_emit_link_disp32(EmitBuf *e, const void *field) {
    uintptr_t disp = (uintptr_t)field - ((uintptr_t)e->buf + e->pos + 4u);
    if (disp > INT32_MAX) { e->oom = 1; return; }
    eb_u32(e, (uint32_t)disp);
}

static int dyn_emit_link_chain(EmitBuf *e, DynVcpuState *dv, DynColdFixup *colds, int *ncold, int64_t tgt_rel, uint16_t steps, int is_ro_site) {
    uint32_t slot_idx = 0u;
    if (e->tpl_relocs) {
        /* Shared traces cannot embed a vCPU's allocator index. The existing
         * two-way dispatch cache performs the VA, generation and budget checks. */
        dyn_emit_dispatch_rel(e, dv, tgt_rel, steps);
        return 1;
    }
    if (*ncold + 2 <= DYN_MAX_COLD && dv && dyn_alloc_link_slot(dv, &slot_idx)) {
        DynLinkSlot *slot = &dv->links[slot_idx];
        slot->exec_gen = 0ULL;
        slot->target = NULL;
        slot->tgt_page_va = 0ULL;
        slot->tgt_frame = 0u;
        slot->tgt_fg = 0u;
        if (steps) em_sub_rem(e, (int32_t)steps); else em_test_rr(e, 8, HR_REM, HR_REM);
        uint32_t jb = em_jcc_rel32(e, 14); /* jle cold_budget */
        DynColdFixup *bf = &colds[(*ncold)++];
        __builtin_memset(bf, 0, sizeof(*bf));
        bf->kind = 4; bf->w = AOT_EXIT_BUDGET; bf->steps_pre = 0; bf->jcc_off = jb; bf->ins_va = (uint64_t)tgt_rel;
        int near_link = CHRIX_RIP_TABLE && dv == &g_dyn_vcpus[0] &&
                        __atomic_load_n(&g_dyn_shared.n_vcpus_inited, __ATOMIC_ACQUIRE) == 1u;
        uint32_t sibling = 0u;
        if (near_link) {
            /* Sealed traces may later be reached on another vCPU via the
             * shared block table or RSB. Check ownership before any slot load. */
            eb_u8(e, 0x83); em_mem_disp(e, 7, HR_RBP, (int32_t)offsetof(AotState, vcpu_id)); eb_u8(e, 0);
            sibling = em_jcc_rel8(e, 5); /* jne dispatch */
            eb_u8(e, 0x48); eb_u8(e, 0x8D); eb_u8(e, 0x05); /* lea rax, [rip+slot] */
            dyn_emit_link_disp32(e, slot);
        } else {
            em_ld64(e, HR_RAX, HR_RSP, 0x38);
            uint32_t slot_off = slot_idx * (uint32_t)sizeof(DynLinkSlot);
            if (slot_off != 0u) em_lea64(e, HR_RAX, HR_RAX, (int32_t)slot_off);
        }
        em_ld64(e, HR_RCX, HR_RBX, is_ro_site ? AOT_OFF_RO_GEN : AOT_OFF_EXEC_GEN);
        /* cmp [rax], rcx */
        em_rex(e, 1, HR_RCX, 0, HR_RAX); eb_u8(e, 0x39); em_mem_disp(e, HR_RCX, HR_RAX, 0);
        dyn_emit_slot_generation(e);
        uint32_t jres = em_jcc_rel32(e, 5); /* jne cold_link_resolve (rax STILL holds slot!) */
        if ((tgt_rel & ~4095LL) != 0) {
            em_ld64(e, HR_RCX, HR_RAX, 16);
            em_st64(e, HR_RBX, AOT_OFF_CUR_PAGE_VA, HR_RCX);
        }
        if (near_link) {
            eb_u8(e, 0xFF); eb_u8(e, 0x25); /* jmp qword ptr [rip+disp32] */
            dyn_emit_link_disp32(e, &slot->target);
            eb_patch_rel8_here(e, sibling);
            dyn_emit_dispatch_rel(e, dv, tgt_rel, 0u); /* budget already charged */
        } else {
            em_jmp_mem(e, HR_RAX, 8);
        }
        DynColdFixup *lf = &colds[(*ncold)++];
        __builtin_memset(lf, 0, sizeof(*lf));
        lf->kind = 11; lf->flags = (uint8_t)(is_ro_site ? 1u : 0u); lf->jcc_off = jres; lf->ins_va = (uint64_t)tgt_rel;
        return 1;
    }
    dyn_emit_dispatch_rel(e, dv, tgt_rel, steps);
    return 1;
}

/* Emit per-site per-vCPU-slot 1-entry RW indirect inline cache for DOP_CALL_IND / DOP_JMP_IND (target_pc in HR_R8) */
static int dyn_emit_ind_chain(EmitBuf *e, DynVcpuState *dv, DynColdFixup *colds, int *ncold, uint16_t steps) {
    uint32_t slot_idx = 0u;
    if (*ncold + 3 <= DYN_MAX_COLD && dyn_alloc_link_slot(dv, &slot_idx)) {
        DynLinkSlot *slot = &dv->links[slot_idx];
        slot->exec_gen = 0ULL; slot->target = NULL; slot->tgt_page_va = 0ULL;
        em_sub_rem(e, (int32_t)steps);
        uint32_t jb = em_jcc_rel32(e, 14); /* jle -> kind 12 (dispatch_stub handles budget) */
        em_ld64(e, HR_RAX, HR_RSP, 0x38);
        uint32_t slot_off = slot_idx * (uint32_t)sizeof(DynLinkSlot);
        if (slot_off != 0u) em_lea64(e, HR_RAX, HR_RAX, (int32_t)slot_off);
        /* cmp [rax + 16], r8 */
        em_rex(e, 1, HR_R8, 0, HR_RAX); eb_u8(e, 0x39); em_mem_disp(e, HR_R8, HR_RAX, 16);
        uint32_t jm1 = em_jcc_rel32(e, 5);
        em_ld64(e, HR_RCX, HR_RBX, AOT_OFF_EXEC_GEN);
        /* cmp [rax + 0], rcx */
        em_rex(e, 1, HR_RCX, 0, HR_RAX); eb_u8(e, 0x39); em_mem_disp(e, HR_RCX, HR_RAX, 0);
        dyn_emit_slot_generation(e);
        uint32_t jm2 = em_jcc_rel32(e, 5);
        em_mov64_rr(e, HR_RDX, HR_R8);
        em_alu_ri(e, 1, 4, HR_RDX, -4096);
        em_st64(e, HR_RBX, AOT_OFF_CUR_PAGE_VA, HR_RDX);
        em_jmp_mem(e, HR_RAX, 8);          /* dedicated per-site BTB/IBP entry! */
        DynColdFixup *bf = &colds[(*ncold)++]; __builtin_memset(bf, 0, sizeof(*bf));
        bf->kind = 12; bf->jcc_off = jb;
        DynColdFixup *m1 = &colds[(*ncold)++]; __builtin_memset(m1, 0, sizeof(*m1));
        m1->kind = 15; m1->jcc_off = jm1; m1->smc_va = (uint64_t)slot_off;
        DynColdFixup *m2 = &colds[(*ncold)++]; __builtin_memset(m2, 0, sizeof(*m2));
        m2->kind = 10; m2->jcc_off = jm2;
        return 1;
    }
    dyn_emit_dispatch_r8(e, dv, steps);
    return 1;
}

static void dyn_emit_mxcsr_guard(EmitBuf *e, DynColdFixup *colds, int *ncold, uint64_t ins_va, uint16_t steps_pre) {
    /* if ((st->mxcsr & 0xffc0) != 0x1f80) fallback */
    em_ld32(e, HR_RAX, HR_RBP, (int32_t)offsetof(AotState, mxcsr));
    em_alu_ri(e, 0, 4, HR_RAX, 0xFFC0);
    em_alu_ri(e, 0, 7, HR_RAX, 0x1F80);
    uint32_t jbad = em_jcc_rel32(e, 5);
    DynColdFixup *cf = &colds[(*ncold)++];
    __builtin_memset(cf, 0, sizeof(*cf));
    cf->kind = 4; cf->w = AOT_EXIT_FALLBACK; cf->steps_pre = steps_pre;
    cf->jcc_off = jbad; cf->ins_va = ins_va;
}

static void dyn_emit_mark_xmm_dirty(EmitBuf *e) {
    /* or dword ptr [rbp + offsetof(xmm_dirty)], 1 */
    eb_u8(e, 0x83); em_mem_disp(e, 1, HR_RBP, (int32_t)offsetof(AotState, xmm_dirty)); eb_u8(e, 1);
}

static __forceinline void *dyn_tab_lookup(DynVcpuState *dv, uint64_t pa, uint32_t fg) {
    if (!dv) return NULL;
    for (uint32_t i = dv->n_partial; i > 0u; i--) {
        const DynPartialEnt *pe = &dv->partial[i - 1u];
        if (pe->pa == pa && pe->fg == fg) return pe->code;
    }
    uint64_t bpg64 = pa >> 12;
    if (__builtin_expect(bpg64 < (uint64_t)g_registry_pages, 1)) {
        uint32_t bpg = (uint32_t)bpg64;
        uint64_t bm = dyn_bloom_mask((uint32_t)pa & 4095u);
        if ((__atomic_load_n(&g_page_off_bloom[bpg], __ATOMIC_ACQUIRE) & bm) != bm) return NULL;
    }
    DynShared *ds = &g_dyn_shared;
    if (!ds->tab) return NULL;
    uint32_t s = dyn_tab_set(pa);
    const DynBlockEnt *way = ds->tab + ((size_t)s * DYN_TAB_WAYS);
    const DynTabStripe *ts = &g_dyn_tab_stripes[s & DYN_TAB_STRIPE_MASK];
    for (;;) {
        uint32_t s0 = __atomic_load_n(&ts->seq, __ATOMIC_ACQUIRE);
        if (__builtin_expect(s0 & 1u, 0)) { __builtin_ia32_pause(); continue; }
        void *res = NULL;
        for (uint32_t i = 0; i < DYN_TAB_WAYS; i++) {
            uint64_t wpa = __atomic_load_n(&way[i].pa, __ATOMIC_RELAXED);
            uint32_t wfg = __atomic_load_n(&way[i].frame_gen, __ATOMIC_RELAXED);
            void    *wc  = __atomic_load_n(&way[i].code, __ATOMIC_RELAXED);
            if (wpa == pa && wfg == fg && wc != NULL) {
                res = wc;
                break;
            }
        }
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__builtin_expect(__atomic_load_n(&ts->seq, __ATOMIC_RELAXED) == s0, 1))
            return res;
    }
}

static __forceinline void dyn_tab_put(DynVcpuState *dv, uint64_t pa, uint32_t fg, void *code) {
    (void)dv;
    dyn_tab_put_one(&g_dyn_shared, pa, fg, code);
}

static int dyn_target_kills_fl(const uint8_t *page, uint32_t off) {
    DynInsn d;
    int jmps = 0;
    for (int k = 0; k < 12 && off < 4096u; k++) {
        dyn_decode_one(page, off, &d);
        if (d.op == DOP_JMP && jmps == 0) {
            int64_t t = (int64_t)d.end + d.imm;
            if (t >= 0 && t < 4096) { off = (uint32_t)t; jmps = 1; continue; }
            return 0;
        }
        if (d.op == DOP_FALLBACK || dyn_reads_fl(&d) || dyn_exit_needs_fl(&d)) return 0;
        if (dyn_defines_all_fl(&d)) return 1;
        off = d.end;
    }
    return 0;
}

/* x64.incdec-reg.jcc.dead.v1. The general liveness pass may look through
 * a load that is replayed on fault. This rule requires the very first op
 * on BOTH edges to overwrite flags without any observable exit in between. */
static int dyn_incdec_kill(const DynInsn *d) {
    return !dyn_may_exit(d) && !dyn_reads_fl(d) && dyn_defines_all_fl(d) &&
           (d->op == DOP_ALU_RR || d->op == DOP_ALU_RI || d->op == DOP_TEST_RR ||
            d->op == DOP_TEST_RI || d->op == DOP_NEG_R);
}

static uint8_t dyn_incdec_jcc(const DynInsn *p, const DynInsn *j, int live,
                              const DynInsn *taken, const DynInsn *fall) {
    if (!CHRIX_INCDEC_JCC || !jitc_identity_valid(&g_rule_id)) return ID_DISABLED;
    if (p->op != DOP_INCDEC_R || (p->flags & (DF_MEM | DF_LOCK))) return ID_MEMORY;
    if (p->flags & DF_DHI8) return ID_HIGH8;
    if (j->sub >= 16u || (j->sub >> 1) == 1u || (j->sub >> 1) == 3u) return ID_CARRY;
    if (((p->pad | j->pad) & 0x80u) || p->end != j->off || j->end >= 4096u ||
        (int64_t)j->end + j->imm < 0 || (int64_t)j->end + j->imm >= 4096) return ID_PAGE;
    if (live) return ID_LIVE;
    if (!taken || !fall || !dyn_incdec_kill(taken) || !dyn_incdec_kill(fall)) return ID_RESTART;
    return ID_HIT;
}

/* Counters belong to the executing vCPU even when code is shared or cached.
 * Only emit before the flag producer. This instruction modifies host flags. */
static void em_incdec_count(EmitBuf *e, uint8_t reason) {
#if CHRIX_RULE_STATS
    em_ld64(e, HR_RAX, HR_RBX, AOT_OFF_HELPERS_BASE + DYN_H_RULE_COUNTS * 8);
    em_rex(e, 1, 0, 0, HR_RAX); eb_u8(e, 0xFF); em_mem_disp(e, 0, HR_RAX, reason * 8);
#else
    (void)e; (void)reason;
#endif
}

enum DynAluDecision {
    ALU_NONE,
    ALU_HIT,
    ALU_LIVE,
    ALU_DISABLED,
    ALU_REJECT,
};

static int dyn_is_alu_jcc_producer(const DynInsn *d) {
    return d && (d->op == DOP_ALU_RR || d->op == DOP_ALU_RI ||
                 d->op == DOP_TEST_RR || d->op == DOP_TEST_RI ||
                 d->op == DOP_ALU_RM || d->op == DOP_ALU_MR ||
                 d->op == DOP_ALU_MI || d->op == DOP_TEST_MR ||
                 d->op == DOP_TEST_MI);
}

/* x64.alu-reg.jcc.v1 deliberately excludes memory producers, high-byte forms,
 * LOCK/ADC/SBB and page-crossing fragments when a formal solver proof claim is active.
 * In standard release builds (CHRIX_RULE_SOLVER == 0), the full proven emitter also
 * fuses memory CMP/TEST/ALU_RM and cross-page JCC targets cleanly. */
static uint8_t dyn_alu_jcc(const DynInsn *p, const DynInsn *j, int live) {
    if (!dyn_is_alu_jcc_producer(p) || !j || j->op != DOP_JCC) return ALU_NONE;
    if (!CHRIX_ALU_JCC || !jitc_identity_valid(&g_rule_id)) return ALU_DISABLED;
    if (p->flags & (DF_LOCK | DF_DHI8 | DF_SHI8)) return ALU_REJECT;
#if CHRIX_RULE_SOLVER != 0
    if (p->op == DOP_ALU_RM || p->op == DOP_ALU_MR || p->op == DOP_ALU_MI ||
        p->op == DOP_TEST_MR || p->op == DOP_TEST_MI || (p->flags & DF_MEM)) return ALU_REJECT;
    if (p->op == DOP_ALU_RR || p->op == DOP_ALU_RI) {
        if (p->sub == 2u || p->sub == 3u) return ALU_REJECT; /* ADC/SBB read CF */
    }
    if ((p->pad | j->pad) & 0x80u) return ALU_REJECT;
    if (p->end != j->off || j->end >= 4096u ||
        (int64_t)j->end + j->imm < 0 || (int64_t)j->end + j->imm >= 4096) return ALU_REJECT;
#else
    if (p->op == DOP_ALU_MR || p->op == DOP_ALU_MI) {
        if (p->sub != 7u) return ALU_REJECT; /* only read-only CMP [mem], r/i */
    } else if (p->op == DOP_ALU_RR || p->op == DOP_ALU_RI || p->op == DOP_ALU_RM) {
        if (p->sub == 2u || p->sub == 3u) return ALU_REJECT; /* ADC/SBB read CF */
    }
    if ((p->pad | j->pad) & 0x80u) return ALU_REJECT;
    if (p->end != j->off || j->end >= 4096u) return ALU_REJECT;
#endif
    return live ? ALU_LIVE : ALU_HIT;
}

/* Returns 1 iff emitting `d` (with pad|=0x10u flag-neutral mode) is non-exiting,
 * non-faulting, touches no vector cache, and strictly preserves host RFLAGS. */
static int dyn_preserves_host_flags(const DynInsn *d) {
    if (!d || (d->pad & 0x80u) || (d->flags & DF_SKIP)) return 0;
    switch (d->op) {
        case DOP_NOP: return 1;
        case DOP_MOV: return !(d->flags & (DF_DHI8 | DF_SHI8));
        case DOP_IMM: return !(d->flags & DF_DHI8);
        case DOP_LEA:
            return !(d->flags & (DF_A32 | DF_RIP)) && d->seg == 0 && d->base >= 0 &&
                   d->disp >= -0x80000000LL && d->disp <= 0x7FFFFFFFLL;
        case DOP_MOVZX:
        case DOP_MOVSX:
            return !(d->flags & (DF_MEM | DF_DHI8 | DF_SHI8));
        case DOP_SIGNEXT:
        case DOP_XCHG_R:
        case DOP_BSWAP:
            return 1;
        default: return 0;
    }
}

/* Returns deferred producer flag kind (1 = arith lahf+seto, 2 = logic lahf, 0 = ineligible). */
static uint8_t dyn_defer_fl_kind(const DynInsn *p) {
    if (!p || (p->pad & 0x80u) || (p->flags & (DF_SKIP | DF_LOCK | DF_DHI8 | DF_SHI8))) return 0u;
    if (p->op == DOP_ALU_RR || p->op == DOP_ALU_RI || p->op == DOP_ALU_RM) {
        if (p->sub == 0u || p->sub == 5u || p->sub == 7u) return 1u;
        if (p->sub == 1u || p->sub == 4u || p->sub == 6u) return 2u;
        return 0u;
    }
    if ((p->op == DOP_ALU_MR || p->op == DOP_ALU_MI) && p->sub == 7u) return 1u;
    if (p->op >= DOP_TEST_RR && p->op <= DOP_TEST_MI) return 2u;
    if (p->op == DOP_NEG_R) return 1u;
    return 0u;
}

static void em_alu_count(EmitBuf *e, uint8_t reason) {
    if (reason == ALU_HIT) em_rule_stat(e, RS_ALU_HIT);
    else if (reason == ALU_LIVE) em_rule_stat(e, RS_ALU_LIVE);
    else if (reason == ALU_REJECT) em_rule_stat(e, RS_ALU_REJECT);
}

/* Return the instruction offset for independent decoding of the sealed bytes. */
static uint32_t em_incdec_reg(EmitBuf *e, const DynInsn *d, int save) {
    int w = d->w, hi = (d->flags & DF_DHI8) != 0;
    int pin = !hi && w >= 4 ? dyn_int_hr(e, d->dst) : -1;
    int reg = pin >= 0 ? pin : HR_RDX;
    if (pin < 0) em_get_gr(e, reg, d->dst, w, hi);
    uint32_t start = e->pos;
    if (w == 2) eb_u8(e, 0x66);
    em_rex(e, w == 8, 0, 0, reg);
    eb_u8(e, w == 1 ? 0xFE : 0xFF);
    eb_u8(e, (uint8_t)(0xC0 | ((d->sub & 1u) << 3) | (reg & 7)));
    if (save) em_save_flags_incdec(e);
    if (pin < 0) em_put_gr(e, d->dst, reg, w, hi);
    return start;
}

/* When polling falls before the flag kill, retire only the available prefix
 * with precise guest flags, including the incoming carry, and the exact RIP. */
static void em_incdec_poll(EmitBuf *e, DynVcpuState *dv, const DynInsn *p, uint16_t pre) {
    const DynInsn *j = p + 1;
    em_incdec_count(e, ID_BUDGET);
    em_alu_ri(e, 1, 7, HR_REM, pre);
    uint32_t zero = em_jcc_rel32(e, 14);
    em_incdec_reg(e, p, 1);
    em_alu_ri(e, 1, 7, HR_REM, pre + 1);
    uint32_t one = em_jcc_rel32(e, 14);
    uint32_t take = em_jcc_rel32(e, em_test_cond_rflags(e, j->sub));
    dyn_emit_exit_rel(e, dv, j->end, pre + 2, AOT_EXIT_BUDGET);
    eb_patch_rel_here(e, take);
    dyn_emit_exit_rel(e, dv, (int64_t)j->end + j->imm, pre + 2, AOT_EXIT_BUDGET);
    eb_patch_rel_here(e, one);
    dyn_emit_exit_rel(e, dv, j->off, pre + 1, AOT_EXIT_BUDGET);
    eb_patch_rel_here(e, zero);
    dyn_emit_exit_rel(e, dv, p->off, pre, AOT_EXIT_BUDGET);
}

/* Emit a fused CMP/TEST directly onto host hardware flags (for SETcc / CMOVcc). Returns 1 on ok, 0 on OOM/cold cap. */
static int dyn_emit_fused_cmp_test(EmitBuf *e, DynColdFixup *colds, int *ncold, const DynInsn *pr, uint16_t pr_steps) {
    int pw = pr->w;
    int pdhi = (pr->flags & DF_DHI8) != 0, pshi = (pr->flags & DF_SHI8) != 0;
    uint64_t pr_va = (uint64_t)pr->off;
    if (pr->op >= DOP_ALU_RR && pr->op <= DOP_ALU_MI) {
        if (pr->op == DOP_ALU_MR || pr->op == DOP_ALU_MI) {
            dyn_emit_ea(e, pr, HR_R8);
            if (!dyn_emit_fast_read_to(e, colds, ncold, pr, pw, pr_va, pr_steps, HR_RAX)) return 0;
            if (pr->op == DOP_ALU_MR) em_get_gr(e, HR_R9, pr->src, pw, pshi);
            else em_mov_ri64(e, HR_R9, (uint64_t)pr->imm);
            em_alu_rr(e, pw, 7, HR_RAX, HR_R9);
        } else {
            int pdh = (!pdhi && (pw == 8 || pw == 4)) ? dyn_pin_hr(pr->dst) : -1;
            if (pdh >= 0 && pr->op == DOP_ALU_RI && pr->imm >= -0x80000000LL && pr->imm <= 0x7FFFFFFFLL) {
                em_alu_ri(e, pw == 8, 7, pdh, (int32_t)pr->imm);
            } else if (pdh >= 0 && pr->op == DOP_ALU_RR && !pshi && dyn_pin_hr(pr->src) >= 0) {
                em_alu_rr(e, pw, 7, pdh, dyn_pin_hr(pr->src));
            } else {
                if (pr->op == DOP_ALU_RM) {
                    dyn_emit_ea(e, pr, HR_R8);
                    if (!dyn_emit_fast_read_to(e, colds, ncold, pr, pw, pr_va, pr_steps, HR_R9)) return 0;
                } else if (pr->op == DOP_ALU_RR) {
                    em_get_gr(e, HR_R9, pr->src, pw, pshi);
                } else {
                    em_mov_ri64(e, HR_R9, (uint64_t)pr->imm);
                }
                int lhs = (pdh >= 0) ? pdh : HR_RDX;
                if (pdh < 0) em_get_gr(e, HR_RDX, pr->dst, pw, pdhi);
                em_alu_rr(e, pw, 7, lhs, HR_R9);
            }
        }
    } else {
        if (pr->op == DOP_TEST_MR || pr->op == DOP_TEST_MI) {
            dyn_emit_ea(e, pr, HR_R8);
            if (!dyn_emit_fast_read_to(e, colds, ncold, pr, pw, pr_va, pr_steps, HR_RAX)) return 0;
            if (pr->op == DOP_TEST_MR) em_get_gr(e, HR_R9, pr->src, pw, pshi);
            else em_mov_ri64(e, HR_R9, (uint64_t)pr->imm);
            em_test_rr(e, pw, HR_RAX, HR_R9);
        } else {
            int pdh = (!pdhi && (pw == 8 || pw == 4)) ? dyn_pin_hr(pr->dst) : -1;
            int lhs = (pdh >= 0) ? pdh : HR_RDX;
            if (pdh < 0) em_get_gr(e, HR_RDX, pr->dst, pw, pdhi);
            if (pr->op == DOP_TEST_RR) {
                int psh = (!pshi && (pw == 8 || pw == 4)) ? dyn_pin_hr(pr->src) : -1;
                if (psh >= 0) em_test_rr(e, pw, lhs, psh);
                else { em_get_gr(e, HR_R9, pr->src, pw, pshi); em_test_rr(e, pw, lhs, HR_R9); }
            } else {
                em_mov_ri64(e, HR_R9, (uint64_t)pr->imm);
                em_test_rr(e, pw, lhs, HR_R9);
            }
        }
    }
    return 1;
}

#ifdef CHRIX_AOT_PROFILE
/* ---------- Profile-build-only RIP sampler (never compiled into release DLLs) ----------
 * A sampler thread suspends the vCPU-0 thread every ~100 us, reads its RIP and attributes it to
 * compiled traces / guest instructions; chrix_aot_prof() dumps the hottest traces to stderr. */
typedef struct DynProfTrace { uint32_t code_start, code_len, main_len, ipos; uint64_t pc; uint64_t frame; uint16_t nins; uint16_t pad; uint64_t samples; } DynProfTrace;
typedef struct DynProfIns { uint16_t goff, gend; uint8_t op, w, flags, pad; uint32_t hoff; } DynProfIns;
#define DYN_PROF_MAX_TRACES  (1u << 18)
#define DYN_PROF_MAX_INS     (1u << 22)
#define DYN_PROF_MAX_SAMPLES (1u << 21) /* fits the Worker job commit cap with 4+ vCPUs */
typedef void *(*DynPfLoadLib)(const char *);
typedef void *(*DynPfGetProc)(void *, const char *);
typedef void *(*DynPfCreateThread)(void *, size_t, uint32_t (*)(void *), void *, uint32_t, uint32_t *);
typedef void *(*DynPfGetCur)(void);
typedef int   (*DynPfDup)(void *, void *, void *, void **, uint32_t, int, uint32_t);
typedef uint32_t (*DynPfSusp)(void *);
typedef int   (*DynPfGetCtx)(void *, void *);
typedef void *(*DynPfGetStd)(uint32_t);
typedef int   (*DynPfWrite)(void *, const void *, uint32_t, uint32_t *, void *);
typedef int   (*DynPfModFromAddr)(uint32_t, const void *, void **);
typedef uint32_t (*DynPfModName)(void *, char *, uint32_t);
static DynProfTrace *g_pt; static uint32_t g_pt_n;
static DynProfIns   *g_pi; static uint32_t g_pi_n; static uint32_t *g_pi_cnt;
static uint64_t     *g_ps; static volatile uint32_t g_ps_n; static volatile uint32_t g_ps_stop;
static uint32_t      g_ph_hoff[DYN_MAX_INSNS + 1];
static uint32_t      g_ph_main_end;
static const uint8_t *g_prof_ram;
static DynShared *g_prof_ds;
static void *g_prof_thread_h;
static DynPfSusp   g_pf_suspend, g_pf_resume;
static DynPfGetCtx g_pf_getctx;
static DynPfWrite  g_pf_write;
static void       *g_pf_stderr;
static DynPfModFromAddr g_pf_modaddr;
static DynPfModName     g_pf_modname;
static uint8_t     g_pf_ctxbuf[1232 + 64] __attribute__((aligned(64)));
/* All-vCPU wall-clock sampler: every registered vCPU thread is sampled each tick; key = vcpu<<56 | rip&~15. */
#define DYN_PV_MAX_SAMPLES (1u << 22)
typedef int (*DynPfRpm)(void *, const void *, void *, size_t, size_t *);
typedef void *(*DynPfGetMod)(const char *);
static DynPfRpm g_pf_rpm; static DynPfGetMod g_pf_getmod;
static uintptr_t g_pv_mlo[4], g_pv_mhi[4]; static volatile uint32_t g_pv_nmod;
static uint64_t g_pv_wait_lo, g_pv_wait_hi; /* ntdll ZwWaitForAlertByThreadId stub (16 B) */
static uint64_t g_pv_stk[512];
static void *volatile g_pv_th[AOT_MAX_VCPUS];
static uint64_t *g_pv; static volatile uint32_t g_pv_n;
static DynPfDup g_pf_dup; static DynPfGetCur g_pf_gcp, g_pf_gct;
extern const uint8_t __ImageBase[];

static int dyn_pf_streq(const char *a, const char *b) { while (*a && *a == *b) { a++; b++; } return *a == *b; }
static void *dyn_pe_find(const uint8_t *b, const char *nm) {
    uint32_t lf = *(const uint32_t *)(b + 0x3C);
    const uint8_t *nt = b + lf;
    uint32_t erva = *(const uint32_t *)(nt + 0x18 + 0x70), esz = *(const uint32_t *)(nt + 0x18 + 0x74);
    if (!erva) return NULL;
    const uint8_t *ed = b + erva;
    uint32_t nn = *(const uint32_t *)(ed + 0x18), fa = *(const uint32_t *)(ed + 0x1C), na = *(const uint32_t *)(ed + 0x20), oa = *(const uint32_t *)(ed + 0x24);
    for (uint32_t i = 0; i < nn; i++) {
        const char *s = (const char *)(b + ((const uint32_t *)(b + na))[i]);
        if (dyn_pf_streq(s, nm)) {
            uint16_t o = ((const uint16_t *)(b + oa))[i];
            uint32_t rva = ((const uint32_t *)(b + fa))[o];
            if (rva >= erva && rva < erva + esz) return NULL; /* forwarder */
            return (void *)(b + rva);
        }
    }
    return NULL;
}
static uint32_t dyn_prof_thread(void *arg) {
    void *h = arg;
    for (;;) {
        uint64_t t0 = __builtin_ia32_rdtsc();
        while (__builtin_ia32_rdtsc() - t0 < 250000ULL) __builtin_ia32_pause();
        if (g_ps_stop) return 0;
        if (g_pf_suspend(h) == UINT32_MAX) continue;
        uint8_t *cb = g_pf_ctxbuf;
        __builtin_memset(cb, 0, 1232);
        *(uint32_t *)(cb + 0x30) = 0x00100001u; /* CONTEXT_AMD64 | CONTEXT_CONTROL */
        if (g_pf_getctx(h, cb)) {
            uint32_t n = g_ps_n;
            if (n < DYN_PROF_MAX_SAMPLES) { g_ps[n] = *(const uint64_t *)(cb + 0xF8); g_ps_n = n + 1u; }
        }
        g_pf_resume(h);
        if (g_pv) for (uint32_t v = 0; v < AOT_MAX_VCPUS; v++) {
            void *vh = g_pv_th[v];
            if (!vh || g_pf_suspend(vh) == UINT32_MAX) continue;
            __builtin_memset(cb, 0, 1232);
            *(uint32_t *)(cb + 0x30) = 0x00100001u;
            if (g_pf_getctx(vh, cb)) {
                uint32_t n = g_pv_n;
                uint64_t rip = *(const uint64_t *)(cb + 0xF8), key = rip & 0x00FFFFFFFFFFFFF0ULL;
                if (g_pv_wait_lo && (rip & ~15ULL) == g_pv_wait_lo && g_pf_rpm) {
                    /* Blocked: attribute to the first return address on the stack inside our own modules. */
                    size_t got = 0; uint64_t rsp = *(const uint64_t *)(cb + 0x98);
                    if (!g_pf_rpm(g_pf_gcp(), (const void *)(uintptr_t)rsp, g_pv_stk, sizeof(g_pv_stk), &got) || got == 0)
                        g_pf_rpm(g_pf_gcp(), (const void *)(uintptr_t)rsp, g_pv_stk, 512u, &got);
                    for (size_t q = 0; q < got / 8u; q++) {
                        uint64_t a = g_pv_stk[q]; int hit = 0;
                        for (uint32_t m = 0; m < g_pv_nmod; m++) if (a >= g_pv_mlo[m] && a < g_pv_mhi[m]) { hit = 1; break; }
                        if (hit) { key = (1ULL << 55) | (a & 0x007FFFFFFFFFFFF0ULL); break; }
                    }
                }
                if (n < DYN_PV_MAX_SAMPLES) { g_pv[n] = ((uint64_t)v << 56) | key; g_pv_n = n + 1u; }
            }
            g_pf_resume(vh);
        }
    }
    return 0;
}
static void dyn_prof_add_mod(const char *nm) {
    if (!g_pf_getmod || g_pv_nmod >= 4u) return;
    const uint8_t *b = (const uint8_t *)g_pf_getmod(nm);
    if (!b) return;
    /* Executable sections only: stacks also hold data pointers into the image. */
    uint32_t lf = *(const uint32_t *)(b + 0x3C);
    uint16_t nsec = *(const uint16_t *)(b + lf + 6), opt = *(const uint16_t *)(b + lf + 20);
    const uint8_t *sh = b + lf + 24 + opt;
    uintptr_t lo = ~(uintptr_t)0, hi = 0;
    for (uint16_t i = 0; i < nsec; i++, sh += 40) {
        uint32_t vsz = *(const uint32_t *)(sh + 8), va = *(const uint32_t *)(sh + 12), ch = *(const uint32_t *)(sh + 36);
        if (!(ch & 0x20000000u)) continue; /* IMAGE_SCN_MEM_EXECUTE */
        if ((uintptr_t)b + va < lo) lo = (uintptr_t)b + va;
        if ((uintptr_t)b + va + vsz > hi) hi = (uintptr_t)b + va + vsz;
    }
    if (hi <= lo) return;
    for (uint32_t m = 0; m < g_pv_nmod; m++) if (g_pv_mlo[m] == lo) return;
    g_pv_mlo[g_pv_nmod] = lo; g_pv_mhi[g_pv_nmod] = hi; g_pv_nmod++;
}
static void dyn_prof_register_vcpu(uint32_t vid) {
    if (vid >= AOT_MAX_VCPUS || g_pv_th[vid] || !g_pf_dup || !g_pf_gcp || !g_pf_gct) return;
    if (g_pv_nmod < 4u) { dyn_prof_add_mod("chrix-device-shim.dll"); dyn_prof_add_mod("chrix-kernel.dll"); dyn_prof_add_mod("coreclr.dll"); dyn_prof_add_mod("chrix-aot.dll"); }
    void *th = NULL;
    if (g_pf_dup(g_pf_gcp(), g_pf_gct(), g_pf_gcp(), &th, 0u, 0, 2u)) g_pv_th[vid] = th;
}
static void dyn_prof_start(DynShared *ds) {
    if (g_prof_ds) return;
    g_prof_ds = ds;
    g_pt = (DynProfTrace *)g_dyn_valloc(NULL, DYN_PROF_MAX_TRACES * sizeof(DynProfTrace), DYN_MEM_COMMIT | DYN_MEM_RESERVE, DYN_PAGE_READWRITE);
    g_pi = (DynProfIns *)g_dyn_valloc(NULL, DYN_PROF_MAX_INS * sizeof(DynProfIns), DYN_MEM_COMMIT | DYN_MEM_RESERVE, DYN_PAGE_READWRITE);
    g_pi_cnt = (uint32_t *)g_dyn_valloc(NULL, DYN_PROF_MAX_INS * sizeof(uint32_t), DYN_MEM_COMMIT | DYN_MEM_RESERVE, DYN_PAGE_READWRITE);
    g_ps = (uint64_t *)g_dyn_valloc(NULL, DYN_PROF_MAX_SAMPLES * sizeof(uint64_t), DYN_MEM_COMMIT | DYN_MEM_RESERVE, DYN_PAGE_READWRITE);
    if (!g_pt || !g_pi || !g_pi_cnt || !g_ps) return;
    /* Locate the module that exports VirtualAlloc, then resolve LoadLibraryA/GetProcAddress from it. */
    uintptr_t p = (uintptr_t)g_dyn_valloc & ~(uintptr_t)0xFFFF;
    for (int i = 0; i < 4096; i++, p -= 0x10000) {
        const uint8_t *b = (const uint8_t *)p;
        if (*(const uint16_t *)b == 0x5A4D) {
            uint32_t lf = *(const uint32_t *)(b + 0x3C);
            if (lf < 4096u && *(const uint32_t *)(b + lf) == 0x4550u) break;
        }
    }
    DynPfLoadLib ll = (DynPfLoadLib)dyn_pe_find((const uint8_t *)p, "LoadLibraryA");
    DynPfGetProc gp = (DynPfGetProc)dyn_pe_find((const uint8_t *)p, "GetProcAddress");
    if (!ll || !gp) return;
    void *k = ll("kernel32.dll");
    if (!k) return;
    DynPfCreateThread ct = (DynPfCreateThread)gp(k, "CreateThread");
    DynPfGetCur gcp = (DynPfGetCur)gp(k, "GetCurrentProcess");
    DynPfGetCur gct = (DynPfGetCur)gp(k, "GetCurrentThread");
    DynPfDup dup = (DynPfDup)gp(k, "DuplicateHandle");
    DynPfGetStd gsh = (DynPfGetStd)gp(k, "GetStdHandle");
    g_pf_suspend = (DynPfSusp)gp(k, "SuspendThread");
    g_pf_resume = (DynPfSusp)gp(k, "ResumeThread");
    g_pf_getctx = (DynPfGetCtx)gp(k, "GetThreadContext");
    g_pf_write = (DynPfWrite)gp(k, "WriteFile");
    g_pf_modaddr = (DynPfModFromAddr)gp(k, "GetModuleHandleExA");
    g_pf_modname = (DynPfModName)gp(k, "GetModuleFileNameA");
    if (!ct || !gcp || !gct || !dup || !gsh || !g_pf_suspend || !g_pf_resume || !g_pf_getctx || !g_pf_write) return;
    g_pf_stderr = gsh((uint32_t)-12);
    g_pf_dup = dup; g_pf_gcp = gcp; g_pf_gct = gct;
    g_pf_rpm = (DynPfRpm)gp(k, "ReadProcessMemory");
    g_pf_getmod = (DynPfGetMod)gp(k, "GetModuleHandleA");
    {   void *nt = ll("ntdll.dll"); const uint8_t *w = nt ? (const uint8_t *)gp(nt, "ZwWaitForAlertByThreadId") : NULL;
        if (w) { g_pv_wait_lo = ((uint64_t)(uintptr_t)w + 0x10u) & ~15ULL; } }
    g_pv = (uint64_t *)g_dyn_valloc(NULL, DYN_PV_MAX_SAMPLES * sizeof(uint64_t), DYN_MEM_COMMIT | DYN_MEM_RESERVE, DYN_PAGE_READWRITE);
    void *th = NULL;
    if (!dup(gcp(), gct(), gcp(), &th, 0u, 0, 2u /* DUPLICATE_SAME_ACCESS */)) return;
    g_prof_thread_h = ct(NULL, 65536u, dyn_prof_thread, th, 0u, NULL);
}
static void dyn_prof_record(DynVcpuState *dv, AotState *st, uint32_t code_start, uint32_t main_len, uint64_t pc, uint64_t frame, const DynInsn *insns, int n_ins) {
    if (!g_pt || !g_prof_ds || st->vcpu_id != 0u || g_pt_n >= DYN_PROF_MAX_TRACES || g_pi_n + (uint32_t)n_ins > DYN_PROF_MAX_INS) return;
    g_prof_ram = (const uint8_t *)(uintptr_t)st->ram_origin;
    DynProfTrace *t = &g_pt[g_pt_n++];
    t->code_start = code_start; t->code_len = dv->pos - code_start; t->main_len = main_len;
    t->ipos = g_pi_n; t->pc = pc; t->frame = frame; t->samples = 0; t->nins = 0;
    for (int i = 0; i < n_ins; i++) {
        if (g_ph_hoff[i] == UINT32_MAX) continue;
        DynProfIns *pi = &g_pi[g_pi_n++];
        pi->goff = insns[i].off; pi->gend = insns[i].end; pi->op = insns[i].op; pi->w = insns[i].w;
        pi->flags = insns[i].flags; pi->pad = insns[i].pad; pi->hoff = g_ph_hoff[i];
        t->nins++;
    }
}
static char g_pf_out[1 << 16]; static uint32_t g_pf_pos;
static void dyn_pf_flush(void) { uint32_t wr = 0; if (g_pf_pos && g_pf_stderr) g_pf_write(g_pf_stderr, g_pf_out, g_pf_pos, &wr, NULL); g_pf_pos = 0; }
static void dyn_pf_s(const char *s) { while (*s) { if (g_pf_pos >= sizeof(g_pf_out) - 2) dyn_pf_flush(); g_pf_out[g_pf_pos++] = *s++; } }
static void dyn_pf_u(uint64_t v) { char b[24]; int n = 0; do { b[n++] = (char)('0' + v % 10u); v /= 10u; } while (v); while (n) { char c[2] = { b[--n], 0 }; dyn_pf_s(c); } }
static void dyn_pf_x(uint64_t v) { char b[20]; int n = 0; do { b[n++] = "0123456789abcdef"[v & 15u]; v >>= 4; } while (v); dyn_pf_s("0x"); while (n) { char c[2] = { b[--n], 0 }; dyn_pf_s(c); } }
static void dyn_pf_hex(const uint8_t *p, uint32_t n) { for (uint32_t i = 0; i < n; i++) { char c[3] = { "0123456789abcdef"[p[i] >> 4], "0123456789abcdef"[p[i] & 15u], 0 }; dyn_pf_s(c); } }
static void dyn_pf_sort_u64(uint64_t *a, int64_t lo, int64_t hi) { /* descending */
    while (lo < hi) {
        uint64_t pv = a[(lo + hi) >> 1]; int64_t i = lo, j = hi;
        while (i <= j) { while (a[i] > pv) i++; while (a[j] < pv) j--; if (i <= j) { uint64_t t = a[i]; a[i] = a[j]; a[j] = t; i++; j--; } }
        if (j - lo < hi - i) { dyn_pf_sort_u64(a, lo, j); lo = i; } else { dyn_pf_sort_u64(a, i, hi); hi = j; }
    }
}
static uint64_t g_jcp_hit, g_jcp_miss_ro, g_jcp_nonro, g_jcp_nosha, g_jcp_matfail;
#define JCP_INC(v) __atomic_fetch_add(&(v), 1u, __ATOMIC_RELAXED)
static void dyn_prof_dump(void) {
    DynShared *ds = g_prof_ds;
    if (!ds || !g_ps || !g_pf_write) return;
    g_ps_stop = 1u;
    for (volatile int spin = 0; spin < 2000000; spin++) {}
    uint32_t ns = g_ps_n;
    uint64_t n_jit = 0, n_stub = 0, n_cold = 0, n_dll = 0, n_other = 0;
    static uint64_t op_cnt[256];
    uintptr_t base = (uintptr_t)ds->base, dll = (uintptr_t)__ImageBase;
    /* reuse tail of the sample buffer region for dll/other keys */
    uint64_t *keys = (uint64_t *)g_dyn_valloc(NULL, (size_t)ns * 8u + 64u, DYN_MEM_COMMIT | DYN_MEM_RESERVE, DYN_PAGE_READWRITE);
    uint64_t *okeys = (uint64_t *)g_dyn_valloc(NULL, (size_t)ns * 8u + 64u, DYN_MEM_COMMIT | DYN_MEM_RESERVE, DYN_PAGE_READWRITE);
    uint32_t nk = 0, nok = 0;
    for (uint32_t s = 0; s < ns; s++) {
        uintptr_t rip = (uintptr_t)g_ps[s];
        if (rip >= base && rip < base + DYN_RESERVE_BYTES) {
            uint32_t off = (uint32_t)(rip - base);
            int64_t lo = 0, hi = (int64_t)g_pt_n - 1, f = -1;
            while (lo <= hi) { int64_t m = (lo + hi) >> 1; if (g_pt[m].code_start <= off) { f = m; lo = m + 1; } else hi = m - 1; }
            if (f < 0 || off >= g_pt[f].code_start + g_pt[f].code_len) { n_stub++; if (keys) keys[nk++] = ((uint64_t)1 << 63) | off; continue; }
            DynProfTrace *t = &g_pt[f];
            t->samples++;
            uint32_t ho = off - t->code_start;
            if (ho >= t->main_len) { n_cold++; continue; }
            n_jit++;
            int64_t a = 0, b = (int64_t)t->nins - 1, g = -1;
            while (a <= b) { int64_t m = (a + b) >> 1; if (g_pi[t->ipos + m].hoff <= ho) { g = m; a = m + 1; } else b = m - 1; }
            if (g >= 0) { g_pi_cnt[t->ipos + g]++; op_cnt[g_pi[t->ipos + g].op]++; }
        } else if (rip >= dll && rip < dll + 0x400000u) {
            n_dll++; if (keys) keys[nk++] = (uint64_t)(rip - dll);
        } else {
            n_other++; if (okeys) okeys[nok++] = (uint64_t)(rip & ~(uintptr_t)0xF); /* 16 B: names the Nt* syscall stub */
        }
    }
    dyn_pf_s("\n[asid] chg="); dyn_pf_u(g_ctxs[0].prof_sync_chg);
    dyn_pf_s(" hit="); dyn_pf_u(g_ctxs[0].prof_asid_hit);
    dyn_pf_s(" same_pgd="); dyn_pf_u(g_ctxs[0].prof_same_pgd_serial);
    dyn_pf_s(" diff_pgd="); dyn_pf_u(g_ctxs[0].prof_diff_pgd);
    dyn_pf_s(" range_ok="); dyn_pf_u(g_ctxs[0].prof_range_ok);
    dyn_pf_s(" range_pages="); dyn_pf_u(g_ctxs[0].prof_range_pages);
    dyn_pf_s(" range_nocode="); dyn_pf_u(g_prof_range_nocode);
    dyn_pf_s("\n[jcprof] hit="); dyn_pf_u(g_jcp_hit); dyn_pf_s(" miss_ro="); dyn_pf_u(g_jcp_miss_ro);
    dyn_pf_s(" nonro="); dyn_pf_u(g_jcp_nonro); dyn_pf_s(" nosha="); dyn_pf_u(g_jcp_nosha); dyn_pf_s(" matfail="); dyn_pf_u(g_jcp_matfail);
    if (g_pv && g_pv_n) {
        uint32_t nv = g_pv_n;
        dyn_pf_sort_u64(g_pv, 0, (int64_t)nv - 1);
        for (int v = AOT_MAX_VCPUS - 1; v >= 0; v--) {
            uint64_t tot = 0, jit = 0, dl = 0;
            for (uint32_t i = 0; i < nv; i++) {
                if ((g_pv[i] >> 56) != (uint64_t)v) continue;
                uint64_t r = g_pv[i] & 0x00FFFFFFFFFFFFFFULL; tot++;
                if (r >= base && r < base + DYN_RESERVE_BYTES) jit++; else if (r >= dll && r < dll + 0x400000u) dl++;
            }
            if (!tot) continue;
            dyn_pf_s("\n[pvcpu] v="); dyn_pf_u((uint64_t)v); dyn_pf_s(" samples="); dyn_pf_u(tot);
            dyn_pf_s(" jit="); dyn_pf_u(jit); dyn_pf_s(" aotdll="); dyn_pf_u(dl); dyn_pf_s(" top=");
            for (uint32_t i = 0; i < nv;) {
                uint32_t j = i; while (j < nv && g_pv[j] == g_pv[i]) j++;
                if ((g_pv[i] >> 56) == (uint64_t)v && (uint64_t)(j - i) * 200u >= tot) {
                    uint64_t r = g_pv[i] & 0x00FFFFFFFFFFFFFFULL;
                    if (!(r >= base && r < base + DYN_RESERVE_BYTES)) {
                        uint64_t ra = r & 0x007FFFFFFFFFFFFFULL; void *mh = NULL;
                        dyn_pf_s((r >> 55) & 1u ? " W:" : " R:");
                        if (g_pf_modaddr && g_pf_modname && g_pf_modaddr(0x6u, (const void *)(uintptr_t)ra, &mh) && mh) {
                            char nb[300]; uint32_t L = g_pf_modname(mh, nb, 299u); nb[L < 299u ? L : 299u] = 0;
                            const char *bn = nb; for (const char *c = nb; *c; c++) if (*c == '\\') bn = c + 1;
                            dyn_pf_s(bn); dyn_pf_s("+"); dyn_pf_x(ra - (uint64_t)(uintptr_t)mh);
                        } else dyn_pf_x(ra);
                        dyn_pf_s(":"); dyn_pf_u(j - i);
                    }
                }
                i = j;
            }
            if (g_pf_modaddr && g_pf_modname) {
                static void *pm[32]; static uint64_t pc[32]; uint32_t nm = 0;
                for (uint32_t i = 0; i < nv;) {
                    uint32_t j = i; while (j < nv && g_pv[j] == g_pv[i]) j++;
                    uint64_t r = g_pv[i] & 0x00FFFFFFFFFFFFFFULL; void *mh = NULL;
                    if ((g_pv[i] >> 56) == (uint64_t)v && !(r >= base && r < base + DYN_RESERVE_BYTES)) {
                        if (!g_pf_modaddr(0x6u, (const void *)(uintptr_t)r, &mh)) mh = NULL;
                        uint32_t q = 0; while (q < nm && pm[q] != mh) q++;
                        if (q == nm && nm < 32u) { pm[nm] = mh; pc[nm] = 0; nm++; }
                        if (q < nm) pc[q] += (uint64_t)(j - i);
                    }
                    i = j;
                }
                dyn_pf_s("\n[pvcpu-mods] v="); dyn_pf_u((uint64_t)v);
                for (uint32_t q = 0; q < nm; q++) {
                    char nb[300]; const char *bn = "anon";
                    if (pm[q]) { uint32_t L = g_pf_modname(pm[q], nb, 299u); nb[L < 299u ? L : 299u] = 0; bn = nb; for (const char *c = nb; *c; c++) if (*c == '\\') bn = c + 1; }
                    dyn_pf_s(" "); dyn_pf_s(bn); dyn_pf_s(":"); dyn_pf_u(pc[q]);
                }
            }
        }
    }
    dyn_pf_s("\n[dynprof] samples="); dyn_pf_u(ns); dyn_pf_s(" jit="); dyn_pf_u(n_jit); dyn_pf_s(" cold="); dyn_pf_u(n_cold);
    dyn_pf_s(" stub="); dyn_pf_u(n_stub); dyn_pf_s(" dll="); dyn_pf_u(n_dll); dyn_pf_s(" other="); dyn_pf_u(n_other);
    dyn_pf_s(" traces="); dyn_pf_u(g_pt_n); dyn_pf_s(" dllbase="); dyn_pf_x(dll); dyn_pf_s("\n[dynprof-ops]");
    for (int o = 0; o < 256; o++) if (op_cnt[o]) { dyn_pf_s(" "); dyn_pf_u((uint64_t)o); dyn_pf_s(":"); dyn_pf_u(op_cnt[o]); }
    dyn_pf_s("\n");
    /* DLL / stub RVAs: sort and run-length count */
    if (keys && nk) {
        dyn_pf_sort_u64(keys, 0, (int64_t)nk - 1);
        dyn_pf_s("[dynprof-dll]");
        for (uint32_t i = 0; i < nk;) { uint32_t j = i; while (j < nk && keys[j] == keys[i]) j++; if (j - i >= 3u) { dyn_pf_s(" "); dyn_pf_x(keys[i]); dyn_pf_s(":"); dyn_pf_u(j - i); } i = j; }
        dyn_pf_s("\n");
    }
    if (okeys && nok) {
        dyn_pf_sort_u64(okeys, 0, (int64_t)nok - 1);
        dyn_pf_s("[dynprof-other]");
        for (uint32_t i = 0; i < nok;) { uint32_t j = i; while (j < nok && okeys[j] == okeys[i]) j++; if (j - i >= 20u) { dyn_pf_s(" "); dyn_pf_x(okeys[i]); dyn_pf_s(":"); dyn_pf_u(j - i); } i = j; }
        dyn_pf_s("\n");
        /* Module attribution of "other" samples (FROM_ADDRESS | UNCHANGED_REFCOUNT) */
        if (g_pf_modaddr && g_pf_modname) {
            static void *mods[64]; static uint64_t mcnt[64]; uint32_t nm = 0; uint64_t unk = 0;
            for (uint32_t i = 0; i < nok;) {
                uint32_t j = i; while (j < nok && okeys[j] == okeys[i]) j++;
                void *mh = NULL;
                if (g_pf_modaddr(0x6u, (const void *)(uintptr_t)okeys[i], &mh) && mh) {
                    uint32_t q = 0; while (q < nm && mods[q] != mh) q++;
                    if (q == nm && nm < 64u) { mods[nm] = mh; mcnt[nm] = 0; nm++; }
                    if (q < nm) mcnt[q] += (uint64_t)(j - i);
                } else unk += (uint64_t)(j - i);
                i = j;
            }
            dyn_pf_s("[dynprof-mods] anon="); dyn_pf_u(unk);
            for (uint32_t q = 0; q < nm; q++) {
                char nmbuf[300]; uint32_t L = g_pf_modname(mods[q], nmbuf, 299u); nmbuf[L < 299u ? L : 299u] = 0;
                const char *bn = nmbuf; for (const char *c = nmbuf; *c; c++) if (*c == '\\') bn = c + 1;
                dyn_pf_s(" "); dyn_pf_s(bn); dyn_pf_s(":"); dyn_pf_u(mcnt[q]);
            }
            dyn_pf_s("\n");
        }
    }
    /* Per-host-offset histogram of JIT samples (for per-host-instruction attribution in top traces). */
    uint64_t *jo = (uint64_t *)g_dyn_valloc(NULL, (size_t)ns * 8u + 64u, DYN_MEM_COMMIT | DYN_MEM_RESERVE, DYN_PAGE_READWRITE);
    uint32_t njo = 0, nju = 0;
    if (jo) {
        for (uint32_t q = 0; q < ns; q++) { uintptr_t rip = (uintptr_t)g_ps[q]; if (rip >= base && rip < base + DYN_RESERVE_BYTES) jo[njo++] = (uint64_t)(rip - base); }
        if (njo) dyn_pf_sort_u64(jo, 0, (int64_t)njo - 1);
        for (uint32_t q = 0; q < njo;) { uint32_t w = q; while (w < njo && jo[w] == jo[q]) w++; jo[nju++] = (jo[q] << 24) | (uint64_t)((w - q) > 0xFFFFFFu ? 0xFFFFFFu : (w - q)); q = w; }
    }
    /* Top traces by samples: key = samples << 24 | trace index */
    uint64_t *tk = keys ? keys : okeys;
    uint32_t ntk = 0;
    if (tk) {
        for (uint32_t i = 0; i < g_pt_n && ntk < ns; i++) if (g_pt[i].samples >= 8u) tk[ntk++] = (g_pt[i].samples << 24) | i;
        if (ntk) dyn_pf_sort_u64(tk, 0, (int64_t)ntk - 1);
        for (uint32_t r = 0; r < ntk && r < 400u; r++) {
            DynProfTrace *t = &g_pt[tk[r] & 0xFFFFFFu];
            dyn_pf_s("[dynprof-T] rank="); dyn_pf_u(r); dyn_pf_s(" samples="); dyn_pf_u(t->samples); dyn_pf_s(" pc="); dyn_pf_x(t->pc);
            dyn_pf_s(" frame="); dyn_pf_x(t->frame); dyn_pf_s(" nins="); dyn_pf_u(t->nins); dyn_pf_s(" main="); dyn_pf_u(t->main_len); dyn_pf_s(" len="); dyn_pf_u(t->code_len);
            dyn_pf_s("\n[dynprof-I]");
            uint16_t gmin = 0xFFFF, gmax = 0;
            for (uint32_t k = 0; k < t->nins; k++) {
                const DynProfIns *pi = &g_pi[t->ipos + k];
                if (pi->goff < gmin) gmin = pi->goff;
                if (pi->gend > gmax) gmax = pi->gend;
                dyn_pf_s(" "); dyn_pf_u(pi->goff); dyn_pf_s(","); dyn_pf_u(pi->gend); dyn_pf_s(","); dyn_pf_u(pi->op); dyn_pf_s(","); dyn_pf_u(pi->w);
                dyn_pf_s(","); dyn_pf_u(pi->flags); dyn_pf_s(","); dyn_pf_u(pi->hoff); dyn_pf_s(","); dyn_pf_u(g_pi_cnt[t->ipos + k]);
            }
            if (r < 150u) {
                dyn_pf_s("\n[dynprof-H] ");
                dyn_pf_hex(ds->base + t->code_start, t->code_len > 6000u ? 6000u : t->code_len);
                if (jo && nju) {
                    dyn_pf_s("\n[dynprof-S]");
                    for (uint32_t q = 0; q < nju; q++) { uint64_t o = jo[q] >> 24; if (o >= t->code_start && o < (uint64_t)t->code_start + t->code_len) { dyn_pf_s(" "); dyn_pf_u(o - t->code_start); dyn_pf_s(":"); dyn_pf_u(jo[q] & 0xFFFFFFu); } }
                }
                if (g_prof_ram && gmax > gmin && gmax <= 4096u) { dyn_pf_s("\n[dynprof-G] "); dyn_pf_u(gmin); dyn_pf_s(" "); dyn_pf_hex(g_prof_ram + t->frame + gmin, (uint32_t)(gmax - gmin)); }
            }
            dyn_pf_s("\n");
        }
    }
    dyn_pf_s("[dynprof-end]\n");
    dyn_pf_flush();
    g_ps_n = 0;
    g_ps_stop = 0u;
}
#define DYN_PROF_INS(i, pos) (g_ph_hoff[(i)] = (pos))
#else
#define DYN_PROF_INS(i, pos) do {} while (0)
#endif

static uint8_t           g_aot_tpl_inited = 0u;
static DynCompileScratch g_tpl_scratch;
static uint8_t           g_tpl_code_buf[DYN_SLAB_BYTES];
static JitTplReloc       g_tpl_relocs[512];

static int jitc_ensure_tables(uint64_t ram_end) {
    if (__atomic_load_n(&g_frame_miss_pidx, __ATOMIC_ACQUIRE) != NULL) return 1;
    if (g_jitc_tab_failed || !g_dyn_valloc) return 0;
    dyn_lock(&g_jitc_lock);
    if (!g_frame_miss_pidx && !g_jitc_tab_failed) {
        uint64_t pages64 = (ram_end + 4095ULL) >> 12;
        if (pages64 > (uint64_t)AOT_MAX_PAGES) pages64 = (uint64_t)AOT_MAX_PAGES;
        uint32_t pages = (uint32_t)pages64;
        if (pages < 16384u) pages = 16384u;
        size_t sz_sha_fg = (size_t)pages * 4u;
        size_t sz_sha_by = (size_t)pages * 32u;
        size_t sz_mfg    = (size_t)pages * 4u;
        size_t sz_mpid   = (size_t)pages * 4u;
        size_t sz_mt     = (size_t)JITMISS_SHA_SLOTS * sizeof(JitMissShaEnt);
        size_t sz_met    = (size_t)JITMISS_ENT_SLOTS * sizeof(uint64_t);
        size_t total     = sz_sha_fg + sz_sha_by + sz_mfg + sz_mpid + sz_mt + sz_met;
        uint8_t *arena = (uint8_t *)g_dyn_valloc(NULL, total, DYN_MEM_COMMIT | DYN_MEM_RESERVE, DYN_PAGE_READWRITE);
        if (!arena) {
            g_jitc_tab_failed = 1u;
        } else {
            g_jitc_arena_pages = pages;
            g_frame_sha_fg    = (uint32_t *)(arena);
            g_frame_miss_fg   = (uint32_t *)(arena + sz_sha_fg);
            g_frame_miss_pidx = (uint32_t *)(arena + sz_sha_fg + sz_mfg);
            g_frame_sha_bytes = arena + sz_sha_fg + sz_mfg + sz_mpid;
            g_miss_sha_tab    = (JitMissShaEnt *)(arena + sz_sha_fg + sz_mfg + sz_mpid + sz_sha_by);
            g_miss_ent_tab    = (uint64_t *)(arena + sz_sha_fg + sz_mfg + sz_mpid + sz_sha_by + sz_mt);
        }
    }
    dyn_unlock(&g_jitc_lock);
    return __atomic_load_n(&g_frame_miss_pidx, __ATOMIC_ACQUIRE) != NULL;
}

static int jitc_get_ro_sha(uint64_t ram_end, uint64_t frame, const uint8_t *page, uint32_t fg, uint8_t sha_out[32]) {
    uint32_t pg = (uint32_t)(frame >> 12);
    if (!jitc_ensure_tables(ram_end) || pg >= g_jitc_arena_pages) { aot_sha256_4k(page, sha_out); return 1; }
    uint32_t tag = aot_hash_tag(fg & ~3u);
    if (__atomic_load_n(&g_frame_sha_fg[pg], __ATOMIC_ACQUIRE) == tag) {
        jitc_copy(sha_out, g_frame_sha_bytes + (size_t)pg * 32u, 32u);
        return 1;
    }
    aot_sha256_4k(page, sha_out);
    dyn_lock(&g_jitc_lock);
    if (g_frame_sha_fg[pg] != tag) {
        jitc_copy(g_frame_sha_bytes + (size_t)pg * 32u, sha_out, 32u);
        __atomic_store_n(&g_frame_sha_fg[pg], tag, __ATOMIC_RELEASE);
    }
    dyn_unlock(&g_jitc_lock);
    return 1;
}

static uint16_t jitc_isa_flags(uint32_t v3_on) {
    return (uint16_t)((v3_on ? 1u : 0u) | ((g_host_has_shani & 1u) << 1) |
                      ((g_host_has_f16c & 1u) << 2) | ((g_host_has_aes & 1u) << 3));
}
static int jitmiss_record_trace(uint64_t ram_end, const uint8_t *page, const uint8_t sha[32], uint16_t off, uint16_t kflags, uint64_t frame, uint32_t fg, int remember_frame) {
    int submitted = 0;
    JitMissHdr *mh = g_jitmiss_hdr;
    uint32_t pg = (uint32_t)(frame >> 12);
    if (!mh || mh->magic != CHRIX_JITMISS_MAGIC || mh->version != CHRIX_JITCACHE_VER || !jitc_ensure_tables(ram_end) || pg >= g_jitc_arena_pages) return 0;
    uint32_t tag = aot_hash_tag(fg & ~3u);
    uint64_t h0, h1;
    jitc_copy(&h0, sha, 8u);
    jitc_copy(&h1, sha + 8u, 8u);
    dyn_lock(&g_jitc_lock);
    uint32_t pidx = UINT32_MAX;
    if (remember_frame && g_frame_miss_fg[pg] == tag) {
        pidx = g_frame_miss_pidx[pg];
    } else {
        uint32_t slot = (uint32_t)(h0 ^ (h1 * 0x9E3779B97F4A7C15ULL)) & (JITMISS_SHA_SLOTS - 1u);
        for (uint32_t p = 0u; p < JITMISS_SHA_SLOTS; p++) {
            JitMissShaEnt *e = &g_miss_sha_tab[(slot + p) & (JITMISS_SHA_SLOTS - 1u)];
            if (!e->valid) {
                uint32_t cur_p = mh->n_pages;
                if (cur_p < mh->max_pages && cur_p < CHRIX_JITMISS_MAX_PAGES) {
                    jitc_copy(mh->pages[cur_p].sha256, sha, 32u);
                    jitc_copy(mh->pages[cur_p].bytes, page, 4096u);
                    __atomic_store_n(&mh->n_pages, cur_p + 1u, __ATOMIC_RELEASE);
                    e->h0 = h0; e->h1 = h1; e->page_idx = cur_p; e->valid = 1u;
                    pidx = cur_p;
                }
                break;
            }
            if (e->h0 == h0 && e->h1 == h1) { pidx = e->page_idx; break; }
        }
        if (pidx != UINT32_MAX) {
            if (remember_frame) g_frame_miss_pidx[pg] = pidx;
            if (remember_frame) __atomic_store_n(&g_frame_miss_fg[pg], tag, __ATOMIC_RELEASE);
        } else {
            mh->overflow = 1u;
        }
    }
    if (pidx != UINT32_MAX) {
        int dup = 0;
        if (g_miss_ent_tab) {
            uint64_t ekey = (((uint64_t)pidx + 1ULL) << 32) | ((uint64_t)off << 16) | (uint64_t)kflags;
            uint32_t eslot = (uint32_t)((ekey ^ (ekey >> 17)) * 0x9E3779B1u) & (JITMISS_ENT_SLOTS - 1u);
            for (uint32_t ep = 0u; ep < 64u; ep++) {
                uint64_t *ep_ptr = &g_miss_ent_tab[(eslot + ep) & (JITMISS_ENT_SLOTS - 1u)];
                if (*ep_ptr == ekey) { dup = 1; break; }
                if (*ep_ptr == 0ULL) { *ep_ptr = ekey; break; }
            }
        }
        if (!dup) {
            uint32_t cur_e = mh->n_entries;
            if (cur_e < mh->max_entries && cur_e < CHRIX_JITMISS_MAX_ENTRIES) {
                mh->entries[cur_e] = (JitMissEntry){ pidx, off, kflags };
                __atomic_store_n(&mh->n_entries, cur_e + 1u, __ATOMIC_RELEASE);
                submitted = 1;
            } else {
                mh->overflow = 1u;
            }
        }
    }
    dyn_unlock(&g_jitc_lock);
    return submitted;
}

static int dynjit_materialize_cached_trace(AotState *st, AotCtx *ctx, DynVcpuState *dv, uint64_t start_pc,
                                           uint64_t frame, uint32_t fg, const JitTplHdr *th, int allow_flush, void **out_ptr) {
    (void)st;
    *out_ptr = NULL;
    DynShared *ds = &g_dyn_shared;
    if (!th || !jitc_identity_equal(&th->identity, &g_rule_id) ||
        th->code_len == 0u || th->code_len >= DYN_SLAB_BYTES - 256u ||
        th->n_links > DYN_LINK_BATCH || th->n_entries == 0u || th->n_entries > DYN_MAX_BBS) return 0;

    uint32_t pg = (uint32_t)(frame >> 12);
    uint32_t start_off = (uint32_t)(start_pc & 4095u);
    /* jitcache_lookup_checked has already verified the page SHA, key, ISA,
     * record size, checksum and every ENDBR entry. The RX section has the
     * same offsets and lifetime as the authenticated RO index. No writable
     * code alias, per-hit copy, relocation, protection change or I-cache IPI. */
    if (g_jitcache_rx && !th->n_relocs && !th->n_links) {
        const JitTplEntry *entries = (const JitTplEntry *)(th + 1);
        const uint8_t *body = (const uint8_t *)(entries + th->n_entries);
        size_t offset = (size_t)(body - g_jitcache_ro);
        if (offset > g_jitcache_ro_bytes || th->code_len > g_jitcache_ro_bytes - offset ||
            entries[0].start_off != start_off || entries[0].code_off != 0u) return 0;
        const uint8_t *rx = g_jitcache_rx + offset;
        aot_set_ro_code_frame(frame);
        for (int i = (int)th->n_entries - 1; i >= 0; --i) {
            uint64_t pa = frame | entries[i].start_off;
            if (i && dyn_tab_lookup(dv, pa, fg)) continue;
            void *pc = (void *)(rx + entries[i].code_off);
            dyn_tab_put_one(ds, pa, fg, pc);
            aot_pc_put_dyn(ctx, (start_pc & ~4095ULL) + entries[i].start_off, pc, frame, fg, 1u);
            dv->stat_blocks++;
        }
        __atomic_fetch_add(&g_jitcache_rx_hits, 1u, __ATOMIC_RELAXED);
        *out_ptr = (void *)rx;
        return 1;
    }
    int claimed_page = 0;
    uint32_t page_slot = pg & 255u;
    uint32_t page_tok = pg + 1u;

    /* Whole-page warm jitcache-v2 batching: if this page has sibling cached traces linked via page_next_off,
     * coordinate per-page materialization so one vCPU copies/relocates up to 32 traces under 1 VirtualProtect(RW->RX). */
    const JitTplHdr *batch[32];
    uint32_t batch_off[32];
    uint32_t b_cnt = 1u;
    batch[0] = th;
    batch_off[0] = 0u;
    uint32_t total_code = th->code_len;
    uint32_t total_links = th->n_links;

    if (th->page_next_off != 0u && g_jitcache_ro != NULL && g_jitcache_ro_bytes >= (uint32_t)sizeof(JitCacheHdr) &&
        (uint64_t)pg < (uint64_t)g_registry_pages &&
        __atomic_load_n(&ds->n_vcpus_inited, __ATOMIC_RELAXED) > 1u) {
        uint32_t exp0 = 0u;
        if (__atomic_compare_exchange_n(&g_jitc_page_busy[page_slot], &exp0, page_tok, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            claimed_page = 1;
        } else if (exp0 == page_tok) {
            for (uint32_t sp = 0u; sp < 4096u; sp++) {
                if (__atomic_load_n(&g_jitc_page_busy[page_slot], __ATOMIC_ACQUIRE) != page_tok ||
                    __atomic_load_n(&ds->flush_requested, __ATOMIC_ACQUIRE) != 0u ||
                    dv->seen_epoch != __atomic_load_n(&ds->cache_epoch, __ATOMIC_ACQUIRE))
                    break;
                __builtin_ia32_pause();
            }
            if (__atomic_load_n(&ds->flush_requested, __ATOMIC_ACQUIRE) != 0u ||
                dv->seen_epoch != __atomic_load_n(&ds->cache_epoch, __ATOMIC_ACQUIRE))
                return 0;
            void *already = dyn_tab_lookup(dv, frame | start_off, fg);
            if (already != NULL) {
                aot_pc_put_dyn(ctx, start_pc, already, frame, fg, 1u);
                *out_ptr = already;
                return 1;
            }
        }

        if (claimed_page != 0) {
            JitCacheHdr hdr;
            jitc_copy(&hdr, g_jitcache_ro, sizeof(hdr));
            if (hdr.magic == CHRIX_JITCACHE_MAGIC && hdr.version == CHRIX_JITCACHE_VER &&
                hdr.total_bytes <= g_jitcache_ro_bytes && hdr.recs_off <= hdr.total_bytes) {
                uint32_t first_off = (uint32_t)((const uint8_t *)th - g_jitcache_ro);
                uint32_t cur_off = th->page_next_off;
                uint64_t pg_bloom = __atomic_load_n(&g_page_off_bloom[pg], __ATOMIC_ACQUIRE);
                uint32_t cur_pos = (th->code_len + 15u) & ~15u;
                for (uint32_t steps = 0u; steps < 256u && cur_off != 0u && cur_off != first_off && b_cnt < 32u; steps++) {
                    const JitTplHdr *nh = jitcache_validate_tpl(g_jitcache_ro, hdr.recs_off, hdr.total_bytes, cur_off);
                    if (!nh || !jitc_identity_equal(&nh->identity, &g_rule_id) ||
                        jitcache_lookup(g_jitcache_ro, g_jitcache_ro_bytes, g_jitcache_tag,
                            (const uint8_t *)th->page_sha, ((const JitTplEntry *)(nh + 1))->start_off,
                            th->key_flags) != nh) { jitc_event(JITC_RECORD); break; }
                    int seen = 0;
                    for (uint32_t k = 0; k < b_cnt; ++k) if (batch[k] == nh) seen = 1;
                    if (seen) break;
                    uint32_t nxt = nh->page_next_off;
                    if (nxt == cur_off) nxt = 0u;
                    cur_off = nxt;
                    if (nh->code_len == 0u || nh->code_len >= DYN_SLAB_BYTES - 4096u ||
                        nh->n_entries == 0u || nh->n_entries > DYN_MAX_BBS || nh->n_links > DYN_LINK_BATCH)
                        continue;
                    const JitTplEntry *nents = (const JitTplEntry *)((const uint8_t *)nh + sizeof(JitTplHdr));
                    uint16_t noff0 = nents[0].start_off;
                    if (noff0 < 4096u) {
                        uint64_t nm = dyn_bloom_mask(noff0);
                        if ((pg_bloom & nm) == nm && dyn_tab_lookup(dv, frame | (uint32_t)noff0, fg) != NULL)
                            continue;
                    }
                    if (cur_pos + nh->code_len > DYN_SLAB_BYTES - 4096u) break;
                    if (total_links + nh->n_links > DYN_LINK_BATCH) break;
                    batch[b_cnt] = nh;
                    batch_off[b_cnt] = cur_pos;
                    b_cnt++;
                    total_links += nh->n_links;
                    total_code = cur_pos + nh->code_len;
                    cur_pos = (total_code + 15u) & ~15u;
                }
            }
        }
    }

    uint32_t saved_link_pos = dv->link_cur, saved_link_end = dv->link_end;
    uint32_t base_link = 0u;
    if (total_links > 0u) {
        if (dv->link_end - dv->link_cur < total_links) {
            uint32_t base = __atomic_fetch_add(&ds->link_pos, DYN_LINK_BATCH, __ATOMIC_ACQ_REL);
            if (base >= DYN_MAX_LINKS) {
                __atomic_store_n(&ds->link_pos, DYN_MAX_LINKS, __ATOMIC_RELEASE);
                if (claimed_page == 1) __atomic_store_n(&g_jitc_page_busy[page_slot], 0u, __ATOMIC_RELEASE);
                return 0;
            }
            uint32_t end = base + DYN_LINK_BATCH;
            if (end > DYN_MAX_LINKS) end = DYN_MAX_LINKS;
            dv->link_cur = base;
            dv->link_end = end;
            saved_link_pos = base;
            saved_link_end = end;
            if (dv->link_end - dv->link_cur < total_links || !dyn_ensure_vcpu_links(dv)) {
                if (claimed_page == 1) __atomic_store_n(&g_jitc_page_busy[page_slot], 0u, __ATOMIC_RELEASE);
                return 0;
            }
        }
        base_link = dv->link_cur;
        dv->link_cur += total_links;
        aot_zero_fast(dv->links + base_link, (size_t)total_links * sizeof(DynLinkSlot));
    }
    uint32_t code_start = 0u;
    if (!dyn_ensure_slab_rw(dv, total_code, allow_flush, &code_start)) {
        if (dv->link_end == saved_link_end) dv->link_cur = saved_link_pos;
        if (claimed_page == 1) __atomic_store_n(&g_jitc_page_busy[page_slot], 0u, __ATOMIC_RELEASE);
        return 0;
    }
    uint32_t rw_end = dv->slab_start + DYN_SLAB_BYTES;
    if (code_start >= rw_end || code_start + total_code > rw_end) {
        if (dv->link_end == saved_link_end) dv->link_cur = saved_link_pos;
        (void)dyn_seal_slab_rx(dv);
        if (claimed_page == 1) __atomic_store_n(&g_jitc_page_busy[page_slot], 0u, __ATOMIC_RELEASE);
        return 0;
    }
    uint32_t cur_link_base = base_link;
    for (uint32_t k = 0u; k < b_cnt; k++) {
        const JitTplHdr *tk = batch[k];
        const uint8_t *tp = (const uint8_t *)tk;
        const JitTplEntry *ents = (const JitTplEntry *)(tp + sizeof(JitTplHdr));
        const JitTplReloc *rels = (const JitTplReloc *)(ents + tk->n_entries);
        const uint8_t *tpl_code = (const uint8_t *)(rels + tk->n_relocs);
        uint8_t *dst = ds->base + code_start + batch_off[k];
        jitc_copy(dst, tpl_code, tk->code_len);
        for (uint16_t i = 0u; i < tk->n_relocs; i++) {
            const JitTplReloc *r = &rels[i];
            if (r->kind == JIT_RELOC_SLAB0_REL32) {
                if (r->code_off + 4u > tk->code_len) goto bad_tpl;
                const void *tgt = jitc_stub_ptr(ds, r->arg16);
                if (!tgt) goto bad_tpl;
                int32_t rel = (int32_t)((intptr_t)tgt - (intptr_t)(dst + r->code_off + 4u));
                __builtin_memcpy(dst + r->code_off, &rel, 4);
            } else if (r->kind == JIT_RELOC_LINK_DISP32) {
                if (r->code_off + 4u > tk->code_len || r->arg16 >= tk->n_links) goto bad_tpl;
                int32_t disp = (int32_t)((cur_link_base + r->arg16) * (uint32_t)sizeof(DynLinkSlot));
                __builtin_memcpy(dst + r->code_off, &disp, 4);
            } else if (r->kind == JIT_RELOC_RSB_IMM64) {
                if (r->code_off + 8u > tk->code_len || r->arg32 >= tk->code_len) goto bad_tpl;
                uint64_t rc_ptr = (uint64_t)(uintptr_t)(dst + r->arg32);
                __builtin_memcpy(dst + r->code_off, &rc_ptr, 8);
            } else {
                goto bad_tpl;
            }
        }
        cur_link_base += tk->n_links;
    }
    uint32_t new_pos = code_start + total_code;
    if (!dyn_seal_range_rx(dv, code_start, new_pos)) goto bad_tpl;
    dv->pos = new_pos;
    dv->stat_compiles += b_cnt;
    aot_set_ro_code_frame(frame);
    uint64_t init_page_va = start_pc & ~4095ULL;
    if (b_cnt > 1u) {
        /* Whole-page batch: freeze tail page permanently RX and publish all materialized traces to ds->tab immediately! */
        if (dv->pos < dv->slab_rx_end) dv->pos = dv->slab_rx_end;
        dyn_publish_partials(dv, dv->slab_rx_end);
        for (uint32_t k = 0u; k < b_cnt; k++) {
            const JitTplHdr *tk = batch[k];
            const JitTplEntry *ents = (const JitTplEntry *)((const uint8_t *)tk + sizeof(JitTplHdr));
            uint8_t *dst = ds->base + code_start + batch_off[k];
            for (int bi = (int)tk->n_entries - 1; bi >= 0; bi--) {
                if (ents[bi].start_off < 4096u && ents[bi].code_off < tk->code_len) {
                    uint64_t bpa = frame | ents[bi].start_off;
                    if ((k > 0u || bi != 0) && dyn_tab_lookup(dv, bpa, fg) != NULL) continue;
                    void *bptr = (void *)(dst + ents[bi].code_off);
                    dyn_tab_put_one(ds, bpa, fg, bptr);
                    if (k == 0u) aot_pc_put_dyn(ctx, init_page_va + ents[bi].start_off, bptr, frame, fg, 1u);
                    dv->stat_blocks++;
                }
            }
        }
    } else {
        const JitTplEntry *ents = (const JitTplEntry *)((const uint8_t *)th + sizeof(JitTplHdr));
        uint8_t *dst = ds->base + code_start;
        for (int bi = (int)th->n_entries - 1; bi >= 0; bi--) {
            if (ents[bi].start_off < 4096u && ents[bi].code_off < th->code_len) {
                uint64_t bpa = frame | ents[bi].start_off;
                if (bi != 0 && dyn_tab_lookup(dv, bpa, fg) != NULL) continue;
                uint64_t bpc = init_page_va + ents[bi].start_off;
                void *bptr = (void *)(dst + ents[bi].code_off);
                if (dv->n_partial >= DYN_MAX_PARTIAL) dyn_publish_partials(dv, new_pos & ~4095u);
                if (dv->n_partial < DYN_MAX_PARTIAL) {
                    dv->partial[dv->n_partial++] = (DynPartialEnt){ bpa, fg, new_pos, 0u, bptr };
                    dyn_bloom_mark(bpa);
                }
                aot_pc_put_dyn(ctx, bpc, bptr, frame, fg, 1u);
                dv->stat_blocks++;
            }
        }
        dyn_publish_after_seal(dv, new_pos);
    }
    if (claimed_page == 1) __atomic_store_n(&g_jitc_page_busy[page_slot], 0u, __ATOMIC_RELEASE);
    *out_ptr = (void *)(ds->base + code_start);
    return 1;
bad_tpl:
    if (dv->link_end == saved_link_end) dv->link_cur = saved_link_pos;
    (void)dyn_seal_slab_rx(dv);
    if (claimed_page == 1) __atomic_store_n(&g_jitc_page_busy[page_slot], 0u, __ATOMIC_RELEASE);
    return 0;
}

#ifndef JCP_INC
#define JCP_INC(v) do {} while (0)
#endif
/* Compile an ASLR-immune PIC intra-page trace starting at `start_pc` on verified physical `frame`.
 * Returns executable code pointer (inside strict-W^X RX slab) or NULL if first insn is unsupported. */
static int dynjit_compile_trace_impl(AotState *st, AotCtx *ctx, DynVcpuState *dv, const uint8_t *page_in,
                                     uint64_t start_pc, uint64_t frame, uint32_t fg, int allow_flush,
                                     uint8_t *tpl_out, uint32_t tpl_cap, uint32_t *tpl_bytes_out, void **code_out) {
    if (code_out) *code_out = NULL;
    if (tpl_bytes_out) *tpl_bytes_out = 0u;
    const uint8_t *page = page_in ? page_in : (((const uint8_t *)(uintptr_t)st->ram_origin) + frame);
    uint64_t init_page_va = start_pc & ~4095ULL;
    uint32_t start_off = (uint32_t)(start_pc & 4095u);
    int v3_on = (fg & 2u) != 0u;
    int page_is_ro = (fg & 1u) != 0u;
    uint16_t kflags = jitc_isa_flags((uint32_t)v3_on);
    uint8_t ro_sha[32];
    int has_ro_sha = 0;
    if (page_is_ro && !tpl_out && (g_jitcache_ro != NULL || g_jitmiss_hdr != NULL)) {
        has_ro_sha = jitc_get_ro_sha(st->ram_end, frame, page, fg, ro_sha);
        if (has_ro_sha && g_jitcache_ro != NULL) {
            unsigned status;
            const JitTplHdr *th = jitcache_lookup_checked(g_jitcache_ro, g_jitcache_ro_bytes,
                g_jitcache_tag, ro_sha, (uint16_t)start_off, kflags, &status);
            void *mc = NULL;
            if (th && dynjit_materialize_cached_trace(st, ctx, dv, start_pc, frame, fg, th, allow_flush, &mc)) {
                if (code_out) *code_out = mc;
                JCP_INC(g_jcp_hit);
                jitc_event(JITC_HIT);
#if CHRIX_RULE_STATS
                dv->rule_size = 0u;
                dv->rule_cache_hits++;
#endif
                return 1;
            }
            jitc_event(th ? JITC_MATERIALIZE : status);
            if (th) JCP_INC(g_jcp_matfail); else JCP_INC(g_jcp_miss_ro);
        } else JCP_INC(g_jcp_nosha);
    } else if (!tpl_out) JCP_INC(g_jcp_nonro);
    #define DYN_IS_RO_TGT(TREL) (page_is_ro && ((TREL) > -(64LL << 20)) && ((TREL) < (64LL << 20)))

    /* Phase 1: Decode connected intra-page basic blocks (BFS up to DYN_MAX_BBS / DYN_MAX_INSNS) */
    DynCompileScratch *sc = tpl_out ? &g_tpl_scratch : (DynCompileScratch *)dv->scratch;
    if (!sc) return 0;
    uint16_t bb_off[DYN_MAX_BBS];
    uint16_t bb_start_i[DYN_MAX_BBS];
    uint16_t bb_len[DYN_MAX_BBS];
    int n_bb = 0, n_ins = 0;
    DynInsn *insns = sc->insns;
    uint64_t cross_next_frame = 0ULL;
    uint32_t cross_next_fg = 0u;
    int has_cross = 0;

    uint64_t pg_bloom = (!tpl_out && (frame >> 12) < (uint64_t)g_registry_pages) ? __atomic_load_n(&g_page_off_bloom[frame >> 12], __ATOMIC_ACQUIRE) : 0ULL;
    #define DYN_TAB_HAS(OFF_V) (!tpl_out && ((pg_bloom & dyn_bloom_mask((uint32_t)(OFF_V))) == dyn_bloom_mask((uint32_t)(OFF_V))) && dyn_tab_lookup(dv, frame | (uint32_t)(OFF_V), fg) != NULL)
    bb_off[n_bb++] = (uint16_t)start_off;
    for (int bi = 0; bi < n_bb; bi++) {
        uint32_t cur = bb_off[bi];
        bb_start_i[bi] = (uint16_t)n_ins;
        uint16_t cnt = 0;
        int ended_clean = 0;
        while (n_ins < DYN_MAX_INSNS && cur < 4096u) {
            /* Stop if we fell into an already-queued BB start or already-compiled block (zero duplication!) */
            if (cnt > 0) {
                int hit = 0;
                for (int k = 0; k < n_bb; k++) if (bb_off[k] == cur) { hit = 1; break; }
                if (hit || DYN_TAB_HAS(cur)) { ended_clean = 1; break; }
            }
            DynInsn *di = &insns[n_ins];
            dyn_decode_one(page, cur, di);
            /* Cross-page instruction bridge (straddling offset 4095 -> 4096) with airtight pgd+serial+fg guard */
            if (di->op == DOP_FALLBACK && cur >= 4081u) {
                uint64_t nf = 0u;
                if (st && aot_translate_exec(st, ctx, init_page_va + 4096ULL, &nf) &&
                    nf != st->ram_zero && (nf >> 12) < (uint64_t)g_registry_pages) {
                    if (!aot_is_code_frame(nf)) {
                        aot_set_code_frame(nf);
                        aot_record_code_frame_hash(st, nf);
                        aot_accept_code_mark(ctx);
                    }
                    uint32_t tail = 4096u - cur;
                    uint8_t xbuf[32];
                    __builtin_memcpy(xbuf, page + cur, tail);
                    __builtin_memcpy(xbuf + tail, ((const uint8_t *)(uintptr_t)st->ram_origin) + nf, 16u);
                    dyn_decode_one_buf(xbuf, tail + 16u, 0u, di);
                    if (di->op != DOP_FALLBACK && di->end > tail) {
                        di->off = (uint16_t)cur;
                        di->end = (uint16_t)(cur + di->end);
                        di->pad |= 0x80u;
                        cross_next_frame = nf;
                        cross_next_fg = __atomic_load_n(&g_frame_gen[nf >> 12], __ATOMIC_ACQUIRE);
                        if (__builtin_expect(__atomic_load_n(&g_frame_hash_fg[nf >> 12], __ATOMIC_ACQUIRE) != aot_hash_tag(cross_next_fg), 0))
                            aot_record_code_frame_hash(st, nf);
                        has_cross = 1;
                    } else {
                        di->op = DOP_FALLBACK;
                        di->off = (uint16_t)cur;
                        di->end = (uint16_t)(cur + 1u);
                    }
                } else {
                    /* Next page not demand-paged yet (or template compile): never bridge across pages! */
                    if (bi == 0 && cnt == 0) return 0;
                    ended_clean = 1;
                    break;
                }
            }
            if (di->op == DOP_FALLBACK) {
                if (bi == 0 && cnt == 0) return 0; /* First instruction unsupported -> clean fallback */
                /* Keep FALLBACK as block terminator so execution reaches it cleanly */
                n_ins++; cnt++;
                ended_clean = 1;
                break;
            }
            n_ins++; cnt++;
            cur = di->end;
            if (dyn_is_term(di->op)) {
                if ((di->op == DOP_JMP || di->op == DOP_JCC || di->op == DOP_JRCXZ) && n_bb < DYN_MAX_BBS) {
                    int64_t tgt = (int64_t)di->end + di->imm;
                    if (tgt >= 0 && tgt < 4096 && !DYN_TAB_HAS(tgt)) {
                        int dup = 0;
                        for (int k = 0; k < n_bb; k++) if (bb_off[k] == (uint16_t)tgt) { dup = 1; break; }
                        if (!dup && n_bb < DYN_MAX_BBS) bb_off[n_bb++] = (uint16_t)tgt;
                    }
                    if ((di->op == DOP_JCC || di->op == DOP_JRCXZ) && di->end < 4096u && n_bb < DYN_MAX_BBS &&
                        !DYN_TAB_HAS(di->end)) {
                        int dup = 0;
                        for (int k = 0; k < n_bb; k++) if (bb_off[k] == di->end) { dup = 1; break; }
                        if (!dup && n_bb < DYN_MAX_BBS) bb_off[n_bb++] = di->end;
                    }
                } else if ((di->op == DOP_CALL_REL || di->op == DOP_CALL_IND) && n_bb < DYN_MAX_BBS) {
                    /* Queue post-CALL continuation BB so whole functions compile in 1 trace & RSB gets compile-time ret_code! */
                    if (di->end < 4096u && !DYN_TAB_HAS(di->end)) {
                        int dup = 0;
                        for (int k = 0; k < n_bb; k++) if (bb_off[k] == di->end) { dup = 1; break; }
                        if (!dup && n_bb < DYN_MAX_BBS) bb_off[n_bb++] = di->end;
                    }
                    /* Also fold direct intra-page CALL_REL targets into the same trace (fewer compiles & VirtualProtect calls, zero slab bloat). */
                    if (di->op == DOP_CALL_REL && n_bb < DYN_MAX_BBS) {
                        int64_t ctgt = (int64_t)di->end + di->imm;
                        if (ctgt >= 0 && ctgt < 4096 && !DYN_TAB_HAS(ctgt)) {
                            int dup = 0;
                            for (int k = 0; k < n_bb; k++) if (bb_off[k] == (uint16_t)ctgt) { dup = 1; break; }
                            if (!dup && n_bb < DYN_MAX_BBS) bb_off[n_bb++] = (uint16_t)ctgt;
                        }
                    }
                }
                ended_clean = 1;
                break;
            }
        }
        if (cur >= 4096u) ended_clean = 1;
        if (bi > 0 && cnt > 0 && !ended_clean) {
            /* Hit DYN_MAX_INSNS mid-block: drop this truncated tail BB so its true entry compiles whole (preserves self-loops!) */
            n_ins = bb_start_i[bi];
            n_bb = bi;
            break;
        }
        bb_len[bi] = cnt;
    }
    /* Drop any queued BBs that hit DYN_MAX_INSNS before decoding any instruction
     * so FIND_BB() routes them cleanly through dyn_dispatch_stub instead of falling into cold stubs! */
    while (n_bb > 0 && bb_len[n_bb - 1] == 0) n_bb--;
    if (n_bb == 0 || bb_len[0] == 0) return 0;

    /* Helper to locate intra-trace non-empty BB index by page offset */
    #define FIND_BB(OFF_VAL) ({ int _r = -1; for (int _k = 0; _k < n_bb; _k++) if (bb_len[_k] > 0u && bb_off[_k] == (OFF_VAL)) { _r = _k; break; } _r; })

    /* Phase 2: Per-block backward dead-flags liveness & CMP/TEST + JCC hardware fusion */
    int8_t fused_jcc[DYN_MAX_BBS];
    uint8_t incdec_reason[DYN_MAX_BBS] = {0};
    uint8_t alu_reason[DYN_MAX_BBS] = {0};
    /* Live-flags fusion: bit0 = materialise guest flags on the taken edge, bit1 = on the fallthrough edge,
     * bits2..3 = producer kind (1 = arith via lahf+seto, 2 = logic via lahf). Zero = no edge materialisation. */
    uint8_t jcc_mat[DYN_MAX_BBS];
    for (int bi = 0; bi < n_bb; bi++) {
        fused_jcc[bi] = -1;
        jcc_mat[bi] = 0u;
    }

    /* Intra-trace backward flag liveness across up to DYN_MAX_BBS blocks. */
    uint8_t bb_gen[DYN_MAX_BBS], bb_kill[DYN_MAX_BBS], bb_live_in[DYN_MAX_BBS], bb_live_out[DYN_MAX_BBS];
    int8_t  bb_succ0[DYN_MAX_BBS], bb_succ1[DYN_MAX_BBS];
    for (int bi = 0; bi < n_bb; bi++) {
        bb_gen[bi] = 0; bb_kill[bi] = 0; bb_live_in[bi] = 1; bb_live_out[bi] = 1;
        bb_succ0[bi] = -1; bb_succ1[bi] = -1;
        uint16_t s = bb_start_i[bi], len = bb_len[bi];
        for (uint16_t i = 0; i < len; i++) {
            const DynInsn *d = &insns[s + i];
            if (dyn_reads_fl(d) || dyn_exit_needs_fl(d)) { bb_gen[bi] = 1; break; }
            if (dyn_defines_all_fl(d)) { bb_kill[bi] = 1; break; }
        }
        if (len > 0) {
            const DynInsn *last = &insns[s + len - 1u];
            if (last->op == DOP_JMP) {
                int64_t t = (int64_t)last->end + last->imm;
                if (t >= 0 && t < 4096) bb_succ0[bi] = (int8_t)FIND_BB((uint16_t)t);
            } else if (last->op == DOP_JCC || last->op == DOP_JRCXZ) {
                int64_t t = (int64_t)last->end + last->imm;
                if (t >= 0 && t < 4096) bb_succ0[bi] = (int8_t)FIND_BB((uint16_t)t);
                if (last->end < 4096u) bb_succ1[bi] = (int8_t)FIND_BB(last->end);
            } else if (!dyn_is_term(last->op) && last->end < 4096u) {
                bb_succ0[bi] = (int8_t)FIND_BB(last->end);
            }
        }
    }
    for (int iter = 0; iter < n_bb + 1; iter++) {
        int chg = 0;
        for (int bi = n_bb - 1; bi >= 0; bi--) {
            uint16_t s = bb_start_i[bi], len = bb_len[bi];
            uint8_t lo = 0;
            if (len == 0) lo = 1;
            else {
                const DynInsn *last = &insns[s + len - 1u];
                if (last->op == DOP_JMP) {
                    if (bb_succ0[bi] >= 0) lo = bb_live_in[bb_succ0[bi]];
                    else {
                        int64_t t = (int64_t)last->end + last->imm;
                        lo = (t >= 0 && t < 4096 && dyn_target_kills_fl(page, (uint32_t)t)) ? 0u : 1u;
                    }
                } else if (last->op == DOP_JCC || last->op == DOP_JRCXZ) {
                    uint8_t l0, l1;
                    if (bb_succ0[bi] >= 0) l0 = bb_live_in[bb_succ0[bi]];
                    else {
                        int64_t t = (int64_t)last->end + last->imm;
                        l0 = (t >= 0 && t < 4096 && dyn_target_kills_fl(page, (uint32_t)t)) ? 0u : 1u;
                    }
                    if (bb_succ1[bi] >= 0) l1 = bb_live_in[bb_succ1[bi]];
                    else l1 = (last->end < 4096u && dyn_target_kills_fl(page, last->end)) ? 0u : 1u;
                    lo = (uint8_t)(l0 | l1);
                } else if (!dyn_is_term(last->op)) {
                    if (bb_succ0[bi] >= 0) lo = bb_live_in[bb_succ0[bi]];
                    else lo = (last->end < 4096u && dyn_target_kills_fl(page, last->end)) ? 0u : 1u;
                } else lo = 1u;
            }
            uint8_t li = (uint8_t)(bb_gen[bi] | (lo & (uint8_t)(!bb_kill[bi])));
            if (lo != bb_live_out[bi] || li != bb_live_in[bi]) { bb_live_out[bi] = lo; bb_live_in[bi] = li; chg = 1; }
        }
        if (!chg) break;
    }

    for (int bi = 0; bi < n_bb; bi++) {
        uint16_t s = bb_start_i[bi], len = bb_len[bi];
        if (len == 0) continue;
        int live = bb_live_out[bi];
        int skip_i = -1;
        int defer_jcc_k = -1;
        if (len >= 2u && insns[s + len - 1u].op == DOP_JCC) {
            const DynInsn *p = &insns[s + len - 2u];
            if (p->op == DOP_INCDEC_R || p->op == DOP_INCDEC_M) {
                int t = bb_succ0[bi], f = bb_succ1[bi];
                incdec_reason[bi] = dyn_incdec_jcc(p, p + 1, live,
                    t > bi && bb_off[t] > bb_off[bi] ? &insns[bb_start_i[t]] : NULL,
                    f > bi ? &insns[bb_start_i[f]] : NULL);
            }
        }
        /* Live-flags fusion: when flags are live after the JCC, still branch on host flags and materialise
         * the exact guest flags (same lahf/seto sequence as the unfused path) only on the live edge(s). */
        if (live && len >= 2u && insns[s + len - 1u].op == DOP_JCC && !(insns[s + len - 1u].pad & 0x80u)) {
            const DynInsn *lj = &insns[s + len - 1u];
            DynInsn *prev = &insns[s + len - 2u];
            uint8_t kind = 0u;
            if (!(prev->pad & 0x80u) && !(prev->flags & DF_SKIP)) {
                if ((prev->op == DOP_ALU_RR || prev->op == DOP_ALU_RI || prev->op == DOP_ALU_RM ||
                     prev->op == DOP_ALU_MR || prev->op == DOP_ALU_MI) && prev->sub == 7u) kind = 1u;
                else if (prev->op >= DOP_TEST_RR && prev->op <= DOP_TEST_MI) kind = 2u;
                else if ((prev->op == DOP_ALU_RR || prev->op == DOP_ALU_RI || prev->op == DOP_ALU_RM) && !(prev->flags & DF_DHI8)) {
                    if (prev->sub == 0u || prev->sub == 5u) kind = 1u;
                    else if (prev->sub == 1u || prev->sub == 4u || prev->sub == 6u) kind = 2u;
                }
            }
            uint8_t decision = ALU_NONE;
            if (dyn_is_alu_jcc_producer(prev)) {
                decision = dyn_alu_jcc(prev, lj, 1);
            }
            if (kind != 0u && decision == ALU_LIVE) {
                    uint8_t l0, l1;
                    if (bb_succ0[bi] >= 0) l0 = bb_live_in[bb_succ0[bi]];
                    else {
                        int64_t t = (int64_t)lj->end + lj->imm;
                        l0 = (t >= 0 && t < 4096 && dyn_target_kills_fl(page, (uint32_t)t)) ? 0u : 1u;
                    }
                    if (bb_succ1[bi] >= 0) l1 = bb_live_in[bb_succ1[bi]];
                    else l1 = (lj->end < 4096u && dyn_target_kills_fl(page, lj->end)) ? 0u : 1u;
                    jcc_mat[bi] = (uint8_t)((l0 ? 1u : 0u) | (l1 ? 2u : 0u) | (kind << 2));
                    fused_jcc[bi] = (int8_t)(len - 2u);
                    alu_reason[bi] = decision;
                    prev->flags |= DF_SKIP;
                    skip_i = (int)(len - 2u);
                } else if (decision == ALU_REJECT) {
                    alu_reason[bi] = decision;
            }
        }
        /* Record rejected ALU/JCC shapes even when decoding marked a cross-page
         * fragment as ineligible for the fusion emitter. */
        if (len >= 2u && insns[s + len - 1u].op == DOP_JCC) {
            DynInsn *probe = &insns[s + len - 2u];
            if (dyn_is_alu_jcc_producer(probe) && ((probe->pad | insns[s + len - 1u].pad) & 0x80u)) {
                uint8_t decision = dyn_alu_jcc(probe, &insns[s + len - 1u], 0);
                if (decision == ALU_REJECT) alu_reason[bi] = decision;
            }
        }
        /* Fuse CMP/TEST/ALU/INCDEC + JCC directly to host hardware flags when flags are dead after JCC! */
        if (!live && len >= 2u && insns[s + len - 1u].op == DOP_JCC &&
            !(insns[s + len - 1u].pad & 0x80u) && !(insns[s + len - 2u].pad & 0x80u)) {
            DynInsn *prev = &insns[s + len - 2u];
            if (dyn_is_alu_jcc_producer(prev)) {
                uint8_t decision = dyn_alu_jcc(prev, prev + 1, 0);
                if (decision == ALU_HIT) {
                    fused_jcc[bi] = (int8_t)(len - 2u);
                    alu_reason[bi] = decision;
                    prev->flags |= DF_SKIP;
                    skip_i = (int)(len - 2u);
                } else if (decision == ALU_REJECT) {
                    alu_reason[bi] = decision;
                }
            } else if (incdec_reason[bi] == ID_HIT) {
                fused_jcc[bi] = (int8_t)(len - 2u);
                prev->flags |= DF_SKIP;
                skip_i = (int)(len - 2u);
            } else if (prev->op == DOP_SSE_PCMPSTR && (prev->sub & 1u) != 0u) {
                /* Fuse PCMPISTRI / PCMPESTRI + JCC directly to host SSE4.2 hardware flags! */
                fused_jcc[bi] = (int8_t)(len - 2u);
                prev->flags |= DF_SKIP;
                skip_i = (int)(len - 2u);
            }
        }
#if CHRIX_RULE_SOLVER == 0
        /* Cross-MOV/IMM/LEA/MOVZX/MOVSX deferred hardware RFLAGS fusion into JCC! */
        if (fused_jcc[bi] < 0 && CHRIX_ALU_JCC && jitc_identity_valid(&g_rule_id) &&
            len >= 3u && insns[s + len - 1u].op == DOP_JCC && !(insns[s + len - 1u].pad & 0x80u)) {
            int k = (int)len - 2;
            int k_min = (len > 6u) ? ((int)len - 6) : 0;
            while (k >= k_min && dyn_preserves_host_flags(&insns[s + k])) k--;
            if (k >= 0 && k < (int)len - 2) {
                DynInsn *pr = &insns[s + k];
                uint8_t kind = dyn_defer_fl_kind(pr);
                if (kind != 0u) {
                    if (live) {
                        const DynInsn *lj = &insns[s + len - 1u];
                        uint8_t l0, l1;
                        if (bb_succ0[bi] >= 0) l0 = bb_live_in[bb_succ0[bi]];
                        else {
                            int64_t t = (int64_t)lj->end + lj->imm;
                            l0 = (t >= 0 && t < 4096 && dyn_target_kills_fl(page, (uint32_t)t)) ? 0u : 1u;
                        }
                        if (bb_succ1[bi] >= 0) l1 = bb_live_in[bb_succ1[bi]];
                        else l1 = (lj->end < 4096u && dyn_target_kills_fl(page, lj->end)) ? 0u : 1u;
                        jcc_mat[bi] = (uint8_t)((l0 ? 1u : 0u) | (l1 ? 2u : 0u) | (kind << 2));
                    }
                    pr->pad |= 0x60u; /* 0x20u=deferred producer, 0x40u=JCC consumer (flush vc before producer) */
                    for (int m = k + 1; m < (int)len - 1; m++) insns[s + m].pad |= 0x10u;
                    insns[s + len - 1u].pad |= 0x08u;
                    defer_jcc_k = k;
                }
            }
        }
#endif
        for (int i = (int)len - 1; i >= 0; i--) {
            /* Polling before an INC/DEC pair or a faulting memory producer can expose previous flags. */
            if (i == skip_i) { live = (incdec_reason[bi] == ID_HIT || dyn_exit_needs_fl(&insns[s + i])) ? 1 : 0; continue; }
            if (defer_jcc_k >= 0 && i >= defer_jcc_k) {
                if (i == defer_jcc_k) live = dyn_exit_needs_fl(&insns[s + i]) ? 1 : 0;
                continue;
            }
            DynInsn *d = &insns[s + i];
            if (d->flags & DF_SKIP) { live = dyn_exit_needs_fl(d) ? 1 : 0; continue; }
            int reads = dyn_reads_fl(d);
            int exits = dyn_may_exit_nonload(d);
            int defs  = dyn_defines_all_fl(d);
            if (!live) {
                /* Fuse CMP/TEST + register-only SETcc/CMOVcc directly to host hardware flags! */
                if (i > 0 && (d->op == DOP_SETCC || d->op == DOP_CMOV) &&
                    !(d->flags & DF_MEM) && !(d->pad & 0x80u)) {
                    DynInsn *pr = &insns[s + i - 1];
                    if (!(pr->pad & 0x80u) && !(pr->flags & DF_SKIP) &&
                        (((pr->op >= DOP_ALU_RR && pr->op <= DOP_ALU_MI) && pr->sub == 7u) ||
                         (pr->op >= DOP_TEST_RR && pr->op <= DOP_TEST_MI))) {
                        pr->flags |= DF_SKIP;
                        d->pad |= 0x40u;
                        live = 0;
                        continue;
                    }
#if CHRIX_RULE_SOLVER == 0
                    if (CHRIX_ALU_JCC && jitc_identity_valid(&g_rule_id)) {
                        int k = i - 1;
                        int k_min = (i > 5) ? (i - 5) : 0;
                        while (k >= k_min && dyn_preserves_host_flags(&insns[s + k])) k--;
                        if (k >= 0) {
                            DynInsn *dpr = &insns[s + k];
                            if (dyn_defer_fl_kind(dpr) != 0u) {
                                dpr->pad |= 0x20u;
                                for (int m = k + 1; m < i; m++) insns[s + m].pad |= 0x10u;
                                d->pad |= 0x08u;
                                i = k;
                                live = dyn_exit_needs_fl(dpr) ? 1 : 0;
                                continue;
                            }
                        }
                    }
#endif
                }
                if (!exits) {
                    if ((d->op == DOP_ALU_RR || d->op == DOP_ALU_RI) && (d->sub == 0 || d->sub == 1 || d->sub == 4 || d->sub == 5 || d->sub == 6))
                        d->flags |= DF_DEADFL;
                    else if (d->op == DOP_INCDEC_R || d->op == DOP_NEG_R || d->op == DOP_IMUL_R || d->op == DOP_IMUL_I)
                        d->flags |= DF_DEADFL;
                    else if (d->op == DOP_SHIFT_RI && (d->flags & DF_DHI8) == 0 && (d->sub == 0 || d->sub == 1 || d->sub == 4 || d->sub == 5 || d->sub == 7))
                        d->flags |= DF_DEADFL;
                    else if (d->op == DOP_SHIFT_CL && d->w >= 4 && (d->sub == 4 || d->sub == 5 || d->sub == 7))
                        d->flags |= DF_DEADFL;
                } else if (d->op == DOP_ALU_RM && (d->sub == 0 || d->sub == 1 || d->sub == 4 || d->sub == 5 || d->sub == 6)) {
                    /* Memory load faults BEFORE ALU executes, leaving previous rflags intact on fault! */
                    d->flags |= DF_DEADFL;
                } else if (d->op == DOP_IMUL_R || d->op == DOP_IMUL_I || (d->op == DOP_MULDIV && (d->sub == 4u || d->sub == 5u) && d->w >= 4u)) {
                    d->flags |= DF_DEADFL;
                } else if (d->op == DOP_SSE_PCMPSTR) {
                    d->flags |= DF_DEADFL;
                }
            }
            if (reads || dyn_exit_needs_fl(d)) live = 1;
            else if (defs) live = 0;
        }
    }

    /* Phase 3: Reserve page-granular strict-W^X RW space (or scratch buffer for template compilation) */
    DynShared *ds = &g_dyn_shared;
    if (!tpl_out && dv->link_end - dv->link_cur < 260u) {
        uint32_t base = __atomic_fetch_add(&ds->link_pos, DYN_LINK_BATCH, __ATOMIC_ACQ_REL);
        if (base >= DYN_MAX_LINKS) {
            __atomic_store_n(&ds->link_pos, DYN_MAX_LINKS, __ATOMIC_RELEASE);
        } else {
            uint32_t end = base + DYN_LINK_BATCH;
            if (end > DYN_MAX_LINKS) end = DYN_MAX_LINKS;
            if (!dyn_ensure_vcpu_links(dv)) return 0;
            dv->link_cur = base;
            dv->link_end = end;
        }
    }
    uint32_t est_bytes = (uint32_t)n_ins * 72u + 512u;
    int emit_try = 0;
    uint32_t saved_link_pos = tpl_out ? 0u : dv->link_cur;
    uint32_t saved_link_end = tpl_out ? 0u : dv->link_end;
retry_emit:
    if (!tpl_out && dv->link_end == saved_link_end) dv->link_cur = saved_link_pos;
#ifdef CHRIX_AOT_PROFILE
    __builtin_memset(g_ph_hoff, 0xFF, sizeof(g_ph_hoff));
#endif
    if (est_bytes > DYN_SLAB_BYTES - 256u) est_bytes = DYN_SLAB_BYTES - 256u;
    uint32_t code_start = 0u;
    EmitBuf eb = {0};
    if (tpl_out) {
        eb.buf = g_tpl_code_buf;
        eb.pos = 0u;
        eb.cap = DYN_SLAB_BYTES - 256u;
        eb.oom = 0;
        eb.tpl_relocs = g_tpl_relocs;
        eb.tpl_nrelocs = 0u;
        eb.tpl_caprelocs = 512u;
        eb.tpl_nlinks = 0u;
    } else {
        if (!dyn_ensure_slab_rw(dv, est_bytes, allow_flush, &code_start)) { if (dv->link_end == saved_link_end) dv->link_cur = saved_link_pos; return 0; }
        uint32_t rw_end = dv->slab_start + DYN_SLAB_BYTES;
        if (code_start >= rw_end) { if (dv->link_end == saved_link_end) dv->link_cur = saved_link_pos; (void)dyn_seal_slab_rx(dv); return 0; }
        eb.buf = ds->base + code_start;
        eb.pos = 0u;
        eb.cap = rw_end - code_start;
        eb.oom = 0;
    }

    uint32_t bb_code_off[DYN_MAX_BBS];
#if CHRIX_RULE_STATS
    uint32_t rule_begin = 0u, rule_end = 0u;
#endif
    DynColdFixup *colds = sc->colds;
    int ncold = 0;
    DynBranchFixup *brfix = sc->brfix;
    int nbrfix = 0;
    DynRsbFixup *rsbfix = sc->rsbfix;
    int nrsbfix = 0;
    /* Out-of-line trace-exit edges: a JCC whose taken edge leaves the trace while the fallthrough stays branches to a
     * stub emitted after the main body, so the in-trace path is a not-taken branch with no inline link code. */
    struct { uint32_t jcc_off; int64_t rel_off; uint16_t steps; uint8_t mat; uint8_t ro; } defx[DYN_MAX_BBS];
    int ndefx = 0;
    (void)has_cross;

    #define STAMP_VC_COLDS() do { if (vc_pre.flags & 1u) { for (int _ci = ncold_before; _ci < ncold; _ci++) if (!(colds[_ci].vc.flags & 1u)) colds[_ci].vc = vc_pre; } } while (0)
    /* Stamp any cold fixups emitted under the prior snapshot before advancing ncold_before / vc_pre. */
    #define UPDATE_VC_PRE() do { STAMP_VC_COLDS(); ncold_before = ncold; vc_pre = vc_snapshot(&vc); } while (0)

    for (int bi = 0; bi < n_bb; bi++) {
        bb_code_off[bi] = eb.pos;
        uint16_t s = bb_start_i[bi], len = bb_len[bi];
        if (len == 0) continue;
        em_endbr64(&eb);
        DynVecCache vc;
        vc_init(&vc, v3_on);
        int vec_loop_active = 0;
        uint32_t loop_inner_off = eb.pos;
        {
            const DynInsn *last = &insns[s + len - 1u];
            if (len >= 3u && last->op == DOP_JCC && !(last->pad & 0x88u) &&
                !(fused_jcc[bi] >= 0 && insns[s + fused_jcc[bi]].op == DOP_SSE_PCMPSTR)) {
                int64_t t_rel = (int64_t)last->end + last->imm;
                int tbb_chk = (t_rel >= 0 && t_rel < 4096) ? FIND_BB((uint16_t)t_rel) : -1;
                int fbb_chk = (last->end < 4096u) ? FIND_BB(last->end) : -1;
                DynVecLoopPlan lp;
                if (tbb_chk == bi && fbb_chk != bi && dyn_analyze_vec_loop(&insns[s], (uint16_t)(len - 1u), v3_on, &lp)) {
                    vec_loop_active = 1;
                    vc.loop_pin_mask = lp.pin_mask;
                    vc.vex256_dirty = lp.has_vex256;
                    int slot = 0;
                    for (int g = 0; g < 16 && slot < DYN_VC_SLOTS; g++) {
                        if (!(lp.pin_mask & (1u << g))) continue;
                        int hr = DYN_VC_BASE_HR + slot;
                        int32_t xoff = (int32_t)(offsetof(AotState, xmm) + (size_t)g * 16u);
                        if (lp.load_mode[g] == 2u) {
                            em_ymm_ld_raw(&eb, hr, g);
                            vc.width[slot] = 2u;
                        } else if (lp.load_mode[g] == 3u) {
                            em_vmovdqu_ld128(&eb, hr, HR_RBP, xoff);
                            vc.width[slot] = 1u;
                        } else {
                            em_movdqu_ld(&eb, hr, HR_RBP, xoff);
                            vc.width[slot] = 1u;
                        }
                        vc.s2g[slot] = (int8_t)g;
                        vc.g2s[g] = (int8_t)slot;
                        vc.dirty[slot] = lp.dirty_mode[g];
                        slot++;
                    }
                    loop_inner_off = eb.pos;
                }
            }
        }
#if DYN_GPR_ENABLED
        DynGprIsland gpr = {0};
        /* Even an unfused INC/DEC + Jcc may poll before its producer. */
        uint16_t gpr_limit = len >= 2u && insns[s + len - 1u].op == DOP_JCC
                           ? (uint16_t)(len - 2u) : len;
#endif
        for (uint16_t idx = 0; idx < len; idx++) {
            const DynInsn *di = &insns[s + idx];
            /* Poll at the same point in both builds, before the producer is
             * either emitted here or deferred to the fused Jcc. A bridged
             * instruction must still execute its regular second-page guard. */
            if (idx + 2u == len) {
                if (alu_reason[bi] != ALU_NONE) em_alu_count(&eb, alu_reason[bi]);
                if (incdec_reason[bi] != ID_NONE) {
                    if (di->op == DOP_INCDEC_R && !((di->pad | di[1].pad) & 0x80u)) {
                        if (ncold >= DYN_MAX_COLD) goto fail_emit;
                        em_alu_ri(&eb, 1, 7, HR_REM, (int32_t)idx + 2);
                        colds[ncold++] = (DynColdFixup){ .kind = 23, .steps_pre = idx,
                            .steps_post = (uint16_t)(s + idx), .jcc_off = em_jcc_rel32(&eb, 14),
                            .vc = vc_snapshot(&vc) };
                    }
                    if (!(di->flags & DF_SKIP)) em_incdec_count(&eb, incdec_reason[bi]);
                }
            }
            if (di->flags & DF_SKIP) continue;
            DYN_PROF_INS(s + idx, eb.pos);
            vc.inst_pin_mask = 0u;
            int ncold_before = ncold;
            DynVcSnap vc_pre = vc_snapshot(&vc);
            uint64_t ins_va = (uint64_t)di->off;
            uint64_t next_va = (uint64_t)di->end;
            int w = di->w;
            int dhi = (di->flags & DF_DHI8) != 0;
            int shi = (di->flags & DF_SHI8) != 0;
            int dead = (di->flags & DF_DEADFL) != 0;

            /* Airtight PIC exec_tlb + frame_gen guard for cross-page instructions */
            if (di->pad & 0x80u) {
                if (ncold + 3 >= DYN_MAX_COLD) goto fail_emit;
                em_load_cur_va(&eb, HR_RAX, 4096);
                em_mov32_rr(&eb, HR_RCX, HR_RAX);
                em_shift_ri(&eb, 1, 5, HR_RAX, 12);
                em_shift_ri(&eb, 0, 5, HR_RCX, 12);
                em_alu_ri(&eb, 0, 4, HR_RCX, (int32_t)AOT_TLB_MASK);
                em_rex(&eb, 1, HR_RAX, 0, HR_RBX); eb_u8(&eb, 0x0B); em_mem_disp(&eb, HR_RAX, HR_RBX, AOT_OFF_GEN_SHIFT);
                em_rex(&eb, 1, HR_RAX, HR_RCX, HR_RBX); eb_u8(&eb, 0x39);
                em_mem_sib(&eb, HR_RAX, HR_RBX, HR_RCX, 3, (int32_t)offsetof(AotCtx, exec_tag) - AOT_CTX_RBX_BIAS);
                uint32_t j1 = em_jcc_rel32(&eb, 5);
                /* exec_frame[] is 64-bit: compare the full 64-bit frame, never an imm32. */
                em_mov_ri64(&eb, HR_RAX, cross_next_frame);
                em_rex(&eb, 1, HR_RAX, HR_RCX, HR_RBX); eb_u8(&eb, 0x39);
                em_mem_sib(&eb, HR_RAX, HR_RBX, HR_RCX, 3, (int32_t)offsetof(AotCtx, exec_frame) - AOT_CTX_RBX_BIAS);
                uint32_t j2 = em_jcc_rel32(&eb, 5);
                em_mov_ri64(&eb, HR_RAX, (uint64_t)(uintptr_t)&g_frame_gen[cross_next_frame >> 12]);
                eb_u8(&eb, 0x81); em_mem_disp(&eb, 7, HR_RAX, 0);
                eb_u32(&eb, cross_next_fg);
                uint32_t j3 = em_jcc_rel32(&eb, 5);
                uint32_t xres = eb.pos;
                DynColdFixup *c1 = &colds[ncold++]; __builtin_memset(c1, 0, sizeof(*c1));
                c1->kind = 9; c1->steps_pre = idx; c1->jcc_off = j1; c1->resume_off = xres;
                c1->ins_va = ins_va; c1->next_va = 4096ULL;
                c1->smc_va = ((uint64_t)cross_next_fg << 32) | (uint64_t)(cross_next_frame >> 12);
                DynColdFixup *c2 = &colds[ncold++]; __builtin_memset(c2, 0, sizeof(*c2));
                c2->kind = 10; c2->jcc_off = j2;
                DynColdFixup *c3 = &colds[ncold++]; __builtin_memset(c3, 0, sizeof(*c3));
                c3->kind = 10; c3->jcc_off = j3;
            }

            /* Wave B2: Checked Burst Soft-TLB Coalescing (2..8 consecutive PUSH / POP / same-base LOAD / STORE).
             * Single checked soft-TLB/stack-page span guard + k single-instruction memory ops; miss/page-cross
             * jumps to Phase 4 cold replay (kinds 17..20) with 100% exact per-op fault & SMC semantics! */
            if (!(di->pad & 0x80u)) {
                /* 1. Burst DOP_PUSH (2..8 consecutive, none pushing RSP) */
                if (di->op == DOP_PUSH && di->src != 4u && idx + 1u < len && ncold + 2 < DYN_MAX_COLD) {
                    uint8_t k = 1u;
                    while (k < 8u && (uint16_t)(idx + k) < len) {
                        const DynInsn *dn = &insns[s + idx + k];
                        if (dn->op != DOP_PUSH || dn->src == 4u || (dn->flags & DF_SKIP) || (dn->pad & 0x80u)) break;
                        k++;
                    }
                    if (k >= 2u) {
                        int32_t bytes = (int32_t)k * 8;
                        em_lea64(&eb, HR_R8, HR_R13, -bytes);
                        em_mov32_rr(&eb, HR_RCX, HR_R8);
                        em_alu_ri(&eb, 0, 4, HR_RCX, 4095);
                        em_alu_ri(&eb, 0, 7, HR_RCX, 4096 - bytes);
                        uint32_t j_cross = em_jcc_rel32(&eb, 7); /* ja cold_burst_push */
                        em_mov64_rr(&eb, HR_RCX, HR_R8);
                        em_rex(&eb, 1, 0, 0, HR_RCX); eb_u8(&eb, 0xC1); eb_u8(&eb, 0xC9); eb_u8(&eb, 3);
                        em_alu_ri(&eb, 1, 4, HR_RCX, -512);
                        em_rex(&eb, 1, HR_RCX, 0, HR_RBX); eb_u8(&eb, 0x3B); em_mem_disp(&eb, HR_RCX, HR_RBX, AOT_OFF_STK_W_TAG);
                        uint32_t j_miss = em_jcc_rel32(&eb, 5);  /* jne cold_burst_push */
                        em_ld64(&eb, HR_RDX, HR_RBX, AOT_OFF_STK_W_DELTA);
                        em_alu_rr(&eb, 8, 0, HR_RDX, HR_R8);
                        for (uint8_t j = 0; j < k; j++) {
                            const DynInsn *dj = &insns[s + idx + j];
                            int32_t off = (int32_t)(k - 1u - j) * 8;
                            int sh = dyn_pin_hr(dj->src);
                            if (sh >= 0) em_st64(&eb, HR_RDX, off, sh);
                            else { em_ld64(&eb, HR_R9, HR_RBP, dj->src * 8); em_st64(&eb, HR_RDX, off, HR_R9); }
                        }
                        em_alu_ri(&eb, 1, 5, HR_R13, bytes);
                        DynColdFixup *c1 = &colds[ncold++]; __builtin_memset(c1, 0, sizeof(*c1));
                        c1->kind = 17; c1->w = k; c1->steps_pre = idx; c1->steps_post = (uint16_t)(s + idx);
                        c1->jcc_off = j_cross; c1->resume_off = eb.pos;
                        DynColdFixup *c2 = &colds[ncold++]; __builtin_memset(c2, 0, sizeof(*c2));
                        c2->kind = 10; c2->jcc_off = j_miss;
                        STAMP_VC_COLDS();
                        idx = (uint16_t)(idx + k - 1u);
                        continue;
                    }
                }
                /* 2. Burst DOP_POP (2..8 consecutive, none popping RSP) */
                if (di->op == DOP_POP && di->dst != 4u && idx + 1u < len && ncold + 2 < DYN_MAX_COLD) {
                    uint8_t k = 1u;
                    while (k < 8u && (uint16_t)(idx + k) < len) {
                        const DynInsn *dn = &insns[s + idx + k];
                        if (dn->op != DOP_POP || dn->dst == 4u || (dn->flags & DF_SKIP) || (dn->pad & 0x80u)) break;
                        k++;
                    }
                    if (k >= 2u) {
                        int32_t bytes = (int32_t)k * 8;
                        em_mov64_rr(&eb, HR_R8, HR_R13);
                        em_mov32_rr(&eb, HR_RCX, HR_R8);
                        em_alu_ri(&eb, 0, 4, HR_RCX, 4095);
                        em_alu_ri(&eb, 0, 7, HR_RCX, 4096 - bytes);
                        uint32_t j_cross = em_jcc_rel32(&eb, 7); /* ja cold_burst_pop */
                        em_mov64_rr(&eb, HR_RCX, HR_R8);
                        em_rex(&eb, 1, 0, 0, HR_RCX); eb_u8(&eb, 0xC1); eb_u8(&eb, 0xC9); eb_u8(&eb, 3);
                        em_alu_ri(&eb, 1, 4, HR_RCX, -512);
                        em_rex(&eb, 1, HR_RCX, 0, HR_RBX); eb_u8(&eb, 0x3B); em_mem_disp(&eb, HR_RCX, HR_RBX, AOT_OFF_STK_R_TAG);
                        uint32_t j_miss = em_jcc_rel32(&eb, 5);  /* jne cold_burst_pop */
                        em_ld64(&eb, HR_RDX, HR_RBX, AOT_OFF_STK_R_DELTA);
                        em_alu_rr(&eb, 8, 0, HR_RDX, HR_R8);
                        for (uint8_t j = 0; j < k; j++) {
                            const DynInsn *dj = &insns[s + idx + j];
                            int32_t off = (int32_t)j * 8;
                            int dh = dyn_pin_hr(dj->dst);
                            if (dh >= 0) em_ld64(&eb, dh, HR_RDX, off);
                            else { em_ld64(&eb, HR_RAX, HR_RDX, off); em_st64(&eb, HR_RBP, dj->dst * 8, HR_RAX); }
                        }
                        em_alu_ri(&eb, 1, 0, HR_R13, bytes);
                        DynColdFixup *c1 = &colds[ncold++]; __builtin_memset(c1, 0, sizeof(*c1));
                        c1->kind = 18; c1->w = k; c1->steps_pre = idx; c1->steps_post = (uint16_t)(s + idx);
                        c1->jcc_off = j_cross; c1->resume_off = eb.pos;
                        DynColdFixup *c2 = &colds[ncold++]; __builtin_memset(c2, 0, sizeof(*c2));
                        c2->kind = 10; c2->jcc_off = j_miss;
                        STAMP_VC_COLDS();
                        idx = (uint16_t)(idx + k - 1u);
                        continue;
                    }
                }
                /* 3. Burst same-base pure DOP_LOAD / DOP_MOVZX(mem) / DOP_MOVSX(mem) (2..8 consecutive, 1-branch read_tlb span <= 512B!) */
                if (((di->op == DOP_LOAD) || ((di->op == DOP_MOVZX || di->op == DOP_MOVSX) && (di->flags & DF_MEM) && di->w >= 4u)) &&
                    di->base >= 0 && di->index < 0 && di->seg == 0 &&
                    !(di->flags & (DF_RIP | DF_A32 | DF_DHI8)) && idx + 1u < len && ncold + 1 < DYN_MAX_COLD &&
                    di->dst != (uint8_t)di->base) {
                    int8_t breg = di->base;
                    int64_t dw0 = (di->op == DOP_MOVZX || di->op == DOP_MOVSX) ? (int64_t)di->sub : (int64_t)di->w;
                    int64_t d_min = di->disp, end_max = di->disp + dw0;
                    uint8_t k = 1u;
                    while (k < 8u && (uint16_t)(idx + k) < len) {
                        const DynInsn *dn = &insns[s + idx + k];
                        int is_ld = (dn->op == DOP_LOAD) || ((dn->op == DOP_MOVZX || dn->op == DOP_MOVSX) && (dn->flags & DF_MEM) && dn->w >= 4u);
                        if (!is_ld || dn->base != breg || dn->index >= 0 || dn->seg != 0 ||
                            (dn->flags & (DF_RIP | DF_A32 | DF_DHI8 | DF_SKIP)) || (dn->pad & 0x80u)) break;
                        int64_t dwn = (dn->op == DOP_MOVZX || dn->op == DOP_MOVSX) ? (int64_t)dn->sub : (int64_t)dn->w;
                        int64_t nmin = (dn->disp < d_min) ? dn->disp : d_min;
                        int64_t nmax = (dn->disp + dwn > end_max) ? (dn->disp + dwn) : end_max;
                        if (nmax - nmin > 512 || nmin < -0x7FFFFFF0LL || nmax > 0x7FFFFFF0LL) break;
                        d_min = nmin; end_max = nmax;
                        k++;
                        if (dn->dst == (uint8_t)breg) break; /* overwriting base allowed ONLY on final load */
                    }
                    if (k >= 2u && d_min >= -0x7FFFFFF0LL && end_max <= 0x7FFFFFF0LL) {
                        int32_t span = (int32_t)(end_max - d_min);
                        int bh = dyn_pin_hr(breg);
                        if (bh >= 0) {
                            if (d_min == 0) em_mov64_rr(&eb, HR_R8, bh);
                            else em_lea64(&eb, HR_R8, bh, (int32_t)d_min);
                        } else {
                            em_ld64(&eb, HR_R8, HR_RBP, breg * 8);
                            if (d_min != 0) em_lea64(&eb, HR_R8, HR_R8, (int32_t)d_min);
                        }
                        if (span == 1) em_mov64_rr(&eb, HR_RCX, HR_R8);
                        else em_lea64(&eb, HR_RCX, HR_R8, span - 1);
                        em_mov32_rr(&eb, HR_RDX, HR_R8);
                        em_shift_ri(&eb, 1, 5, HR_RCX, 12);
                        em_shift_ri(&eb, 0, 5, HR_RDX, 8);
                        em_rex(&eb, 1, HR_RCX, 0, HR_RBX); eb_u8(&eb, 0x0B); em_mem_disp(&eb, HR_RCX, HR_RBX, AOT_OFF_GEN_SHIFT);
                        em_alu_ri(&eb, 0, 4, HR_RDX, (int32_t)(AOT_TLB_MASK << 4));
                        em_rex(&eb, 1, HR_RCX, HR_RDX, HR_RBX); eb_u8(&eb, 0x39); em_mem_sib(&eb, HR_RCX, HR_RBX, HR_RDX, 0, 0);
                        uint32_t j_miss = em_jcc_rel32(&eb, 5);
                        em_rex(&eb, 1, HR_RDX, HR_RDX, HR_RBX); eb_u8(&eb, 0x8B); em_mem_sib(&eb, HR_RDX, HR_RBX, HR_RDX, 0, 8);
                        em_alu_rr(&eb, 8, 0, HR_RDX, HR_R8);
                        for (uint8_t j = 0; j < k; j++) {
                            const DynInsn *dj = &insns[s + idx + j];
                            int32_t off = (int32_t)(dj->disp - d_min);
                            int rw = (dj->op == DOP_MOVZX || dj->op == DOP_MOVSX) ? (int)dj->sub : (int)dj->w;
                            int dw = (int)dj->w;
                            if (dj->op == DOP_MOVSX) {
                                if (rw == 4) em_ld32(&eb, HR_RAX, HR_RDX, off);
                                else if (rw == 2) em_ld16z(&eb, HR_RAX, HR_RDX, off);
                                else em_ld8z(&eb, HR_RAX, HR_RDX, off);
                                if (rw == 1) { eb_u8(&eb, 0x48); eb_u8(&eb, 0x0F); eb_u8(&eb, 0xBE); eb_u8(&eb, 0xC0); }
                                else if (rw == 2) { eb_u8(&eb, 0x48); eb_u8(&eb, 0x0F); eb_u8(&eb, 0xBF); eb_u8(&eb, 0xC0); }
                                else { eb_u8(&eb, 0x48); eb_u8(&eb, 0x63); eb_u8(&eb, 0xC0); }
                                em_put_gr(&eb, dj->dst, HR_RAX, dw, 0);
                            } else {
                                int dh = (dw == 8 || dw == 4) ? dyn_pin_hr(dj->dst) : -1;
                                int dst_hr = (dh >= 0) ? dh : HR_RAX;
                                if (rw == 8) em_ld64(&eb, dst_hr, HR_RDX, off);
                                else if (rw == 4) em_ld32(&eb, dst_hr, HR_RDX, off);
                                else if (rw == 2) em_ld16z(&eb, dst_hr, HR_RDX, off);
                                else em_ld8z(&eb, dst_hr, HR_RDX, off);
                                if (dh < 0) em_put_gr(&eb, dj->dst, HR_RAX, dw, 0);
                            }
                        }
                        DynColdFixup *cf = &colds[ncold++]; __builtin_memset(cf, 0, sizeof(*cf));
                        cf->kind = 19; cf->w = k; cf->steps_pre = idx; cf->steps_post = (uint16_t)(s + idx);
                        cf->jcc_off = j_miss; cf->resume_off = eb.pos;
                        STAMP_VC_COLDS();
                        idx = (uint16_t)(idx + k - 1u);
                        continue;
                    }
                }
                /* 4. Burst same-base pure DOP_STORE / DOP_STORE_IMM (2..8 consecutive, 1-branch write_tlb span <= 512B!) */
                if ((di->op == DOP_STORE || di->op == DOP_STORE_IMM) && di->base >= 0 && di->index < 0 && di->seg == 0 &&
                    !(di->flags & (DF_RIP | DF_A32 | DF_SHI8)) && idx + 1u < len && ncold + 1 < DYN_MAX_COLD) {
                    int8_t breg = di->base;
                    int64_t d_min = di->disp, end_max = di->disp + (int64_t)di->w;
                    uint8_t k = 1u;
                    while (k < 8u && (uint16_t)(idx + k) < len) {
                        const DynInsn *dn = &insns[s + idx + k];
                        if ((dn->op != DOP_STORE && dn->op != DOP_STORE_IMM) || dn->base != breg || dn->index >= 0 || dn->seg != 0 ||
                            (dn->flags & (DF_RIP | DF_A32 | DF_SHI8 | DF_SKIP)) || (dn->pad & 0x80u)) break;
                        int64_t nmin = (dn->disp < d_min) ? dn->disp : d_min;
                        int64_t nmax = (dn->disp + (int64_t)dn->w > end_max) ? (dn->disp + (int64_t)dn->w) : end_max;
                        if (nmax - nmin > 512 || nmin < -0x7FFFFFF0LL || nmax > 0x7FFFFFF0LL) break;
                        d_min = nmin; end_max = nmax;
                        k++;
                    }
                    if (k >= 2u && d_min >= -0x7FFFFFF0LL && end_max <= 0x7FFFFFF0LL) {
                        int32_t span = (int32_t)(end_max - d_min);
                        int bh = dyn_pin_hr(breg);
                        if (bh >= 0) {
                            if (d_min == 0) em_mov64_rr(&eb, HR_R8, bh);
                            else em_lea64(&eb, HR_R8, bh, (int32_t)d_min);
                        } else {
                            em_ld64(&eb, HR_R8, HR_RBP, breg * 8);
                            if (d_min != 0) em_lea64(&eb, HR_R8, HR_R8, (int32_t)d_min);
                        }
                        if (span == 1) em_mov64_rr(&eb, HR_RCX, HR_R8);
                        else em_lea64(&eb, HR_RCX, HR_R8, span - 1);
                        em_mov32_rr(&eb, HR_RDX, HR_R8);
                        em_shift_ri(&eb, 1, 5, HR_RCX, 12);
                        em_shift_ri(&eb, 0, 5, HR_RDX, 8);
                        em_rex(&eb, 1, HR_RCX, 0, HR_RBX); eb_u8(&eb, 0x0B); em_mem_disp(&eb, HR_RCX, HR_RBX, AOT_OFF_GEN_SHIFT);
                        em_alu_ri(&eb, 0, 4, HR_RDX, (int32_t)(AOT_TLB_MASK << 4));
                        em_rex(&eb, 1, HR_RCX, HR_RDX, HR_RBX); eb_u8(&eb, 0x39); em_mem_sib(&eb, HR_RCX, HR_RBX, HR_RDX, 0, AOT_OFF_WRITE_TLB);
                        uint32_t j_miss = em_jcc_rel32(&eb, 5);
                        em_rex(&eb, 1, HR_RDX, HR_RDX, HR_RBX); eb_u8(&eb, 0x8B); em_mem_sib(&eb, HR_RDX, HR_RBX, HR_RDX, 0, AOT_OFF_WRITE_TLB + 8);
                        em_alu_rr(&eb, 8, 0, HR_RDX, HR_R8);
                        for (uint8_t j = 0; j < k; j++) {
                            const DynInsn *dj = &insns[s + idx + j];
                            int32_t off = (int32_t)(dj->disp - d_min);
                            int dw = dj->w;
                            int src_hr = HR_R9;
                            if (dj->op == DOP_STORE) {
                                int sh = dyn_pin_hr(dj->src);
                                if (sh >= 0) src_hr = sh;
                                else em_get_gr(&eb, HR_R9, dj->src, dw, 0);
                            } else {
                                em_mov_ri64(&eb, HR_R9, (uint64_t)dj->imm);
                            }
                            if (dw == 8) em_st64(&eb, HR_RDX, off, src_hr);
                            else if (dw == 4) em_st32(&eb, HR_RDX, off, src_hr);
                            else if (dw == 2) em_st16(&eb, HR_RDX, off, src_hr);
                            else em_st8(&eb, HR_RDX, off, src_hr);
                        }
                        DynColdFixup *cf = &colds[ncold++]; __builtin_memset(cf, 0, sizeof(*cf));
                        cf->kind = 20; cf->w = k; cf->steps_pre = idx; cf->steps_post = (uint16_t)(s + idx);
                        cf->jcc_off = j_miss; cf->resume_off = eb.pos;
                        STAMP_VC_COLDS();
                        idx = (uint16_t)(idx + k - 1u);
                        continue;
                    }
                }
            }

            STAMP_VC_COLDS();
            ncold_before = ncold;
            if ((di->pad & 0x60u) == 0x60u) {
                if (vec_loop_active) { vc_flush_nonpinned(&eb, &vc); UPDATE_VC_PRE(); }
                else                 { vc_flush_all(&eb, &vc);       UPDATE_VC_PRE(); }
            }
#if DYN_GPR_ENABLED
            if (idx >= gpr.end && idx + 1u < gpr_limit && dyn_gpr_safe(di) && dyn_gpr_safe(di + 1)) {
                gpr = dyn_plan_gpr(&insns[s], idx, gpr_limit);
                eb.gpr_guest = gpr.guest;
                if (gpr.load) em_ld64(&eb, HR_R8, HR_RBP, gpr.guest * 8);
            }
#endif
            int defer_prod = (di->pad & 0x20u) != 0;
            switch (di->op) {
                case DOP_NOP:
                    break;
                case DOP_FENCE:
                    eb_u8(&eb, 0x0F); eb_u8(&eb, 0xAE);
                    eb_u8(&eb, di->sub == 0u ? 0xE8u : (di->sub == 1u ? 0xF0u : 0xF8u));
                    break;
                case DOP_FLAGOP:
                    if (di->sub == 0u) em_update_rflags_imm(&eb, RFL_CF, 0u);
                    else if (di->sub == 1u) em_update_rflags_imm(&eb, 0u, RFL_CF);
                    else if (di->sub == 2u) em_update_rflags_imm(&eb, RFL_DF, 0u);
                    else em_update_rflags_imm(&eb, 0u, RFL_DF);
                    break;
                case DOP_MOV: {
                    int dh = (!dhi) ? dyn_int_hr(&eb, di->dst) : -1;
                    int sh = (!shi) ? dyn_int_hr(&eb, di->src) : -1;
                    if (dh >= 0 && (w == 8 || w == 4)) {
                        if (sh >= 0) { if (w == 8) em_mov64_rr(&eb, dh, sh); else em_mov32_rr(&eb, dh, sh); }
                        else em_get_gr(&eb, dh, di->src, w, shi);
                    } else if (sh >= 0 && !dhi && (w == 8 || w == 2 || w == 1)) {
                        em_put_gr(&eb, di->dst, sh, w, 0);
                    } else {
                        em_get_gr(&eb, HR_RAX, di->src, w, shi);
                        em_put_gr(&eb, di->dst, HR_RAX, w, dhi);
                    }
                    break;
                }
                case DOP_IMM: {
                    int nofl = (di->pad & 0x10u) != 0;
                    int dh = (!dhi) ? dyn_int_hr(&eb, di->dst) : -1;
                    if (dh >= 0 && w == 8) { if (nofl) em_mov_ri64_nofl(&eb, dh, (uint64_t)di->imm); else em_mov_ri64(&eb, dh, (uint64_t)di->imm); }
                    else if (dh >= 0 && w == 4) { if (nofl) em_mov_ri32_nofl(&eb, dh, (uint32_t)di->imm); else em_mov_ri32(&eb, dh, (uint32_t)di->imm); }
                    else if (dh < 0 && !dhi && w == 8 && di->imm >= -0x80000000LL && di->imm <= 0x7FFFFFFFLL) {
                        eb_u8(&eb, 0x48); eb_u8(&eb, 0xC7); em_mem_disp(&eb, 0, HR_RBP, di->dst * 8); eb_u32(&eb, (uint32_t)(int32_t)di->imm);
                    } else if (dh < 0 && !dhi && w == 4) {
                        uint32_t u32 = (uint32_t)di->imm;
                        if (u32 <= 0x7FFFFFFFu) {
                            eb_u8(&eb, 0x48); eb_u8(&eb, 0xC7); em_mem_disp(&eb, 0, HR_RBP, di->dst * 8); eb_u32(&eb, u32);
                        } else {
                            if (nofl) em_mov_ri32_nofl(&eb, HR_RAX, u32); else em_mov_ri32(&eb, HR_RAX, u32);
                            em_st64(&eb, HR_RBP, di->dst * 8, HR_RAX);
                        }
                    } else {
                        if (nofl) em_mov_ri64_nofl(&eb, HR_RAX, (uint64_t)di->imm); else em_mov_ri64(&eb, HR_RAX, (uint64_t)di->imm);
                        em_put_gr(&eb, di->dst, HR_RAX, w, dhi);
                    }
                    break;
                }
                case DOP_LEA: {
                    int dh = dyn_pin_hr(di->dst);
                    int idx_alias = (dh >= 0 && di->index >= 0 && dyn_pin_hr(di->index) == dh);
                    if (dh >= 0 && !idx_alias && w == 8) { dyn_emit_ea(&eb, di, dh); }
                    else if (dh >= 0 && !idx_alias && w == 4) { dyn_emit_ea(&eb, di, dh); em_mov32_rr(&eb, dh, dh); }
                    else { dyn_emit_ea(&eb, di, HR_RAX); em_put_gr(&eb, di->dst, HR_RAX, w, 0); }
                    break;
                }
                case DOP_LOAD: {
                    dyn_emit_ea(&eb, di, HR_R8);
                    int dh = (!dhi && (w == 8 || w == 4)) ? dyn_pin_hr(di->dst) : -1;
                    int dst_hr = (dh >= 0) ? dh : HR_RAX;
                    if (!dyn_emit_fast_read_to(&eb, colds, &ncold, di, w, ins_va, idx, dst_hr)) goto fail_emit;
                    if (dh < 0) em_put_gr(&eb, di->dst, HR_RAX, w, dhi);
                    break;
                }
                case DOP_STORE: {
                    dyn_emit_ea(&eb, di, HR_R8);
                    int sh = (!shi) ? dyn_pin_hr(di->src) : -1;
                    int src_hr = (sh >= 0) ? sh : HR_R9;
                    if (sh < 0) em_get_gr(&eb, HR_R9, di->src, w, shi);
                    if (!dyn_emit_fast_write_from(&eb, colds, &ncold, di, w, ins_va, next_va, idx, 0, next_va, src_hr)) goto fail_emit;
                    break;
                }
                case DOP_STORE_IMM:
                    dyn_emit_ea(&eb, di, HR_R8);
                    em_mov_ri64(&eb, HR_R9, (uint64_t)di->imm);
                    if (!dyn_emit_fast_write_from(&eb, colds, &ncold, di, w, ins_va, next_va, idx, 0, next_va, HR_R9)) goto fail_emit;
                    break;
                case DOP_MOVZX: {
                    int dh = (w == 8 || w == 4) ? dyn_pin_hr(di->dst) : -1;
                    int dst_hr = (dh >= 0) ? dh : HR_RAX;
                    if (di->flags & DF_MEM) {
                        dyn_emit_ea(&eb, di, HR_R8);
                        if (!dyn_emit_fast_read_to(&eb, colds, &ncold, di, di->sub, ins_va, idx, dst_hr)) goto fail_emit;
                    } else {
                        em_get_gr(&eb, dst_hr, di->src, di->sub, shi);
                    }
                    if (dh < 0) em_put_gr(&eb, di->dst, HR_RAX, w, 0);
                    break;
                }
                case DOP_MOVSX:
                    if (di->flags & DF_MEM) {
                        dyn_emit_ea(&eb, di, HR_R8);
                        if (!dyn_emit_fast_read_to(&eb, colds, &ncold, di, di->sub, ins_va, idx, HR_RAX)) goto fail_emit;
                    } else {
                        em_get_gr(&eb, HR_RAX, di->src, di->sub, shi);
                    }
                    if (di->sub == 1) { eb_u8(&eb, 0x48); eb_u8(&eb, 0x0F); eb_u8(&eb, 0xBE); eb_u8(&eb, 0xC0); }
                    else if (di->sub == 2) { eb_u8(&eb, 0x48); eb_u8(&eb, 0x0F); eb_u8(&eb, 0xBF); eb_u8(&eb, 0xC0); }
                    else { eb_u8(&eb, 0x48); eb_u8(&eb, 0x63); eb_u8(&eb, 0xC0); }
                    em_put_gr(&eb, di->dst, HR_RAX, w, 0);
                    break;
                case DOP_PUSH: {
                    int sh = dyn_pin_hr(di->src);
                    int src_hr = (sh >= 0) ? sh : HR_R9;
                    if (sh < 0) em_ld64(&eb, HR_R9, HR_RBP, di->src * 8);
                    em_lea64(&eb, HR_R8, HR_R13, -8);
                    if (!dyn_emit_stk_write8_from(&eb, colds, &ncold, ins_va, next_va, idx, 1, next_va, src_hr)) goto fail_emit;
                    em_alu_ri(&eb, 1, 5, HR_R13, 8);
                    break;
                }
                case DOP_PUSH_IMM:
                    em_mov_ri64(&eb, HR_R9, (uint64_t)di->imm);
                    em_lea64(&eb, HR_R8, HR_R13, -8);
                    if (!dyn_emit_stk_write8_from(&eb, colds, &ncold, ins_va, next_va, idx, 1, next_va, HR_R9)) goto fail_emit;
                    em_alu_ri(&eb, 1, 5, HR_R13, 8);
                    break;
                case DOP_PUSH_MEM:
                    dyn_emit_ea(&eb, di, HR_R8);
                    if (!dyn_emit_read(&eb, colds, &ncold, 8, ins_va, idx)) goto fail_emit;
                    em_mov64_rr(&eb, HR_R9, HR_RAX);
                    em_lea64(&eb, HR_R8, HR_R13, -8);
                    if (!dyn_emit_stk_write8_from(&eb, colds, &ncold, ins_va, next_va, idx, 1, next_va, HR_R9)) goto fail_emit;
                    em_alu_ri(&eb, 1, 5, HR_R13, 8);
                    break;
                case DOP_POP: {
                    em_mov64_rr(&eb, HR_R8, HR_R13);
                    if (di->dst == 4) {
                        if (!dyn_emit_stk_read8_to(&eb, colds, &ncold, ins_va, idx, HR_R13)) goto fail_emit;
                    } else {
                        int dh = dyn_pin_hr(di->dst);
                        int dst_hr = (dh >= 0) ? dh : HR_RAX;
                        if (!dyn_emit_stk_read8_to(&eb, colds, &ncold, ins_va, idx, dst_hr)) goto fail_emit;
                        em_alu_ri(&eb, 1, 0, HR_R13, 8);
                        if (dh < 0) em_st64(&eb, HR_RBP, di->dst * 8, HR_RAX);
                    }
                    break;
                }
                case DOP_POP_MEM:
                    em_mov64_rr(&eb, HR_R8, HR_R13);
                    if (!dyn_emit_stk_read8_to(&eb, colds, &ncold, ins_va, idx, HR_RAX)) goto fail_emit;
                    em_st64(&eb, HR_RSP, 0x20, HR_RAX);      /* popped val */
                    em_alu_ri(&eb, 1, 0, HR_R13, 8);         /* speculatively advance RSP for EA calc */
                    dyn_emit_ea(&eb, di, HR_R8);
                    em_alu_ri(&eb, 1, 5, HR_R13, 8);         /* restore old RSP before faultable write */
                    em_ld64(&eb, HR_R9, HR_RSP, 0x20);
                    if (!dyn_emit_write(&eb, colds, &ncold, 8, ins_va, next_va, idx, 4 /* add r13, 8 on SMC */, next_va)) goto fail_emit;
                    em_alu_ri(&eb, 1, 0, HR_R13, 8);
                    break;
                case DOP_LEAVE: /* rsp = rbp + 8; rbp = [rbp] (guest RBP in st->r[5]) */
                    em_ld64(&eb, HR_R8, HR_RBP, 5 * 8);
                    if (!dyn_emit_stk_read8_to(&eb, colds, &ncold, ins_va, idx, HR_RAX)) goto fail_emit;
                    em_ld64(&eb, HR_R13, HR_RBP, 5 * 8);
                    em_alu_ri(&eb, 1, 0, HR_R13, 8);
                    em_st64(&eb, HR_RBP, 5 * 8, HR_RAX);
                    break;
                case DOP_ALU_RR:
                case DOP_ALU_RI:
                case DOP_ALU_RM: {
                    int sub = di->sub;
                    int dh = (!dhi && (w == 8 || w == 4)) ? dyn_int_hr(&eb, di->dst) : -1;
                    /* Zeroing idiom: xor r, r (w=4/8) avoids loading dst/src and lahf! */
                    if (di->op == DOP_ALU_RR && sub == 6 && di->dst == di->src && !dhi && !shi && (w == 4 || w == 8)) {
                        if (dh >= 0) em_mov_ri32(&eb, dh, 0u);
                        else { em_mov_ri32(&eb, HR_RAX, 0u); em_st64(&eb, HR_RBP, di->dst * 8, HR_RAX); }
                        if (!dead && !defer_prod) em_update_rflags_imm(&eb, 0x8D5u, 0x44u); /* ZF | PF */
                        break;
                    }
                    if (dh >= 0 && di->op == DOP_ALU_RI && di->imm >= -0x80000000LL && di->imm <= 0x7FFFFFFFLL) {
                        if (sub == 2 || sub == 3) em_bt_cf_rflags(&eb);
                        em_alu_ri(&eb, w == 8, sub, dh, (int32_t)di->imm);
                        if (!dead && !defer_prod) {
                            if (sub == 1 || sub == 4 || sub == 6) em_save_flags_logic(&eb);
                            else em_save_flags_arith(&eb);
                        }
                        break;
                    }
                    if (dh >= 0 && di->op == DOP_ALU_RR && !shi) {
                        int sh = dyn_int_hr(&eb, di->src);
                        if (sh >= 0) {
                            if (sub == 2 || sub == 3) em_bt_cf_rflags(&eb);
                            em_alu_rr(&eb, w, sub, dh, sh);
                            if (!dead && !defer_prod) {
                                if (sub == 1 || sub == 4 || sub == 6) em_save_flags_logic(&eb);
                                else em_save_flags_arith(&eb);
                            }
                            break;
                        }
                    }
                    /* Unpinned guest GPR (R8..R15) op imm32: operate on its st->r[] slot directly
                     * (identical host flags; w=4 keeps the architectural zero-extension via a 64-bit store). */
                    if (dh < 0 && !dhi && (w == 8 || w == 4) && di->op == DOP_ALU_RI &&
                        di->imm >= -0x80000000LL && di->imm <= 0x7FFFFFFFLL) {
                        int32_t goff = (int32_t)(di->dst * 8);
                        int32_t imm = (int32_t)di->imm;
                        if (sub == 2 || sub == 3) em_bt_cf_rflags(&eb);
                        if (w == 8) {
                            eb_u8(&eb, 0x48);
                            if (imm >= -128 && imm <= 127) { eb_u8(&eb, 0x83); em_mem_disp(&eb, sub, HR_RBP, goff); eb_u8(&eb, (uint8_t)imm); }
                            else { eb_u8(&eb, 0x81); em_mem_disp(&eb, sub, HR_RBP, goff); eb_u32(&eb, (uint32_t)imm); }
                        } else {
                            em_ld32(&eb, HR_RDX, HR_RBP, goff);
                            em_alu_ri(&eb, 0, sub, HR_RDX, imm);
                            if (sub != 7) em_st64(&eb, HR_RBP, goff, HR_RDX);
                        }
                        if (!dead && !defer_prod) {
                            if (sub == 1 || sub == 4 || sub == 6) em_save_flags_logic(&eb);
                            else em_save_flags_arith(&eb);
                        }
                        break;
                    }
                    if (di->op == DOP_ALU_RM) {
                        dyn_emit_ea(&eb, di, HR_R8);
                        if (!dyn_emit_fast_read_to(&eb, colds, &ncold, di, w, ins_va, idx, HR_R9)) goto fail_emit;
                    } else if (di->op == DOP_ALU_RR) {
                        em_get_gr(&eb, HR_R9, di->src, w, shi);
                    } else {
                        em_mov_ri64(&eb, HR_R9, (uint64_t)di->imm);
                    }
                    int lhs = (dh >= 0) ? dh : HR_RDX;
                    if (dh < 0) em_get_gr(&eb, HR_RDX, di->dst, w, dhi);
                    if (sub == 2 || sub == 3) em_bt_cf_rflags(&eb);
                    em_alu_rr(&eb, w, sub, lhs, HR_R9);
                    if (!dead && !defer_prod) {
                        if (sub == 1 || sub == 4 || sub == 6) em_save_flags_logic(&eb);
                        else em_save_flags_arith(&eb);
                    }
                    if (sub != 7 && dh < 0) em_put_gr(&eb, di->dst, HR_RDX, w, dhi);
                    break;
                }
                case DOP_ALU_MR:
                case DOP_ALU_MI: {
                    int sub = di->sub;
                    dyn_emit_ea(&eb, di, HR_R8);
                    if (sub == 7) {
                        if (!dyn_emit_fast_read_to(&eb, colds, &ncold, di, w, ins_va, idx, HR_RAX)) goto fail_emit;
                        if (di->op == DOP_ALU_MR) em_get_gr(&eb, HR_R9, di->src, w, shi);
                        else em_mov_ri64(&eb, HR_R9, (uint64_t)di->imm);
                        em_alu_rr(&eb, w, 7, HR_RAX, HR_R9);
                        if (!defer_prod) em_save_flags_arith(&eb);
                    } else {
                        /* RMW memory op: save ea in [rsp+0x28], probe write if write_tlb misses! */
                        em_st64(&eb, HR_RSP, 0x28, HR_R8);
                        if (w == 1) em_mov64_rr(&eb, HR_RCX, HR_R8);
                        else em_lea64(&eb, HR_RCX, HR_R8, w - 1);
                        em_mov32_rr(&eb, HR_RDX, HR_R8);
                        em_shift_ri(&eb, 1, 5, HR_RCX, 12);
                        em_shift_ri(&eb, 0, 5, HR_RDX, 8);
                        em_rex(&eb, 1, HR_RCX, 0, HR_RBX); eb_u8(&eb, 0x0B); em_mem_disp(&eb, HR_RCX, HR_RBX, AOT_OFF_GEN_SHIFT);
                        em_alu_ri(&eb, 0, 4, HR_RDX, (int32_t)(AOT_TLB_MASK << 4));
                        em_rex(&eb, 1, HR_RCX, HR_RDX, HR_RBX); eb_u8(&eb, 0x39); em_mem_sib(&eb, HR_RCX, HR_RBX, HR_RDX, 0, AOT_OFF_WRITE_TLB);
                        uint32_t j_p = em_jcc_rel32(&eb, 5);
                        if (ncold >= DYN_MAX_COLD) goto fail_emit;
                        DynColdFixup *pf = &colds[ncold++];
                        __builtin_memset(pf, 0, sizeof(*pf));
                        pf->kind = 6; pf->w = (uint8_t)w; pf->steps_pre = idx;
                        pf->jcc_off = j_p; pf->resume_off = eb.pos; pf->ins_va = ins_va;
                        em_ld64(&eb, HR_R8, HR_RSP, 0x28);
                        if (!dyn_emit_read(&eb, colds, &ncold, w, ins_va, idx)) goto fail_emit;
                        em_mov64_rr(&eb, HR_RDX, HR_RAX);
                        if (di->op == DOP_ALU_MR) em_get_gr(&eb, HR_R9, di->src, w, shi);
                        else em_mov_ri64(&eb, HR_R9, (uint64_t)di->imm);
                        if (sub == 2 || sub == 3) em_bt_cf_rflags(&eb);
                        em_alu_rr(&eb, w, sub, HR_RDX, HR_R9);
                        if (sub == 1 || sub == 4 || sub == 6) em_save_flags_logic(&eb);
                        else em_save_flags_arith(&eb);
                        em_mov64_rr(&eb, HR_R9, HR_RDX);
                        em_ld64(&eb, HR_R8, HR_RSP, 0x28);
                        if (!dyn_emit_write(&eb, colds, &ncold, w, ins_va, next_va, idx, 0, next_va)) goto fail_emit;
                    }
                    break;
                }
                case DOP_TEST_RR:
                case DOP_TEST_RI: {
                    int dh = (!dhi && (w == 8 || w == 4)) ? dyn_int_hr(&eb, di->dst) : -1;
                    if (di->op == DOP_TEST_RI && dh < 0 && !dhi &&
                        (w == 4 || (w == 8 && di->imm >= -0x80000000LL && di->imm <= 0x7FFFFFFFLL))) {
                        em_rex(&eb, w == 8, 0, 0, HR_RBP); eb_u8(&eb, 0xF7);
                        em_mem_disp(&eb, 0, HR_RBP, di->dst * 8); eb_u32(&eb, (uint32_t)(int32_t)di->imm);
                    } else {
                        int lhs = (dh >= 0) ? dh : HR_RDX;
                        if (dh < 0) em_get_gr(&eb, HR_RDX, di->dst, w, dhi);
                        if (di->op == DOP_TEST_RR) {
                            if (di->dst == di->src && dhi == shi && dh < 0) {
                                em_test_rr(&eb, w, HR_RDX, HR_RDX);
                            } else {
                                int sh = (!shi && (w == 8 || w == 4)) ? dyn_int_hr(&eb, di->src) : -1;
                                if (sh >= 0) em_test_rr(&eb, w, lhs, sh);
                                else { em_get_gr(&eb, HR_R9, di->src, w, shi); em_test_rr(&eb, w, lhs, HR_R9); }
                            }
                        } else {
                            em_mov_ri64(&eb, HR_R9, (uint64_t)di->imm);
                            em_test_rr(&eb, w, lhs, HR_R9);
                        }
                    }
                    if (!defer_prod) em_save_flags_logic(&eb);
                    break;
                }
                case DOP_TEST_MR:
                case DOP_TEST_MI:
                    dyn_emit_ea(&eb, di, HR_R8);
                    if (!dyn_emit_fast_read_to(&eb, colds, &ncold, di, w, ins_va, idx, HR_RAX)) goto fail_emit;
                    if (di->op == DOP_TEST_MR) em_get_gr(&eb, HR_R9, di->src, w, shi);
                    else em_mov_ri64(&eb, HR_R9, (uint64_t)di->imm);
                    em_test_rr(&eb, w, HR_RAX, HR_R9);
                    if (!defer_prod) em_save_flags_logic(&eb);
                    break;
                case DOP_INCDEC_R:
                    em_incdec_reg(&eb, di, !dead);
                    break;
                case DOP_INCDEC_M: {
                    dyn_emit_ea(&eb, di, HR_R8);
                    em_st64(&eb, HR_RSP, 0x28, HR_R8);
                    if (w == 1) em_mov64_rr(&eb, HR_RCX, HR_R8);
                    else em_lea64(&eb, HR_RCX, HR_R8, w - 1);
                    em_mov32_rr(&eb, HR_RDX, HR_R8);
                    em_shift_ri(&eb, 1, 5, HR_RCX, 12);
                    em_shift_ri(&eb, 0, 5, HR_RDX, 8);
                    em_rex(&eb, 1, HR_RCX, 0, HR_RBX); eb_u8(&eb, 0x0B); em_mem_disp(&eb, HR_RCX, HR_RBX, AOT_OFF_GEN_SHIFT);
                    em_alu_ri(&eb, 0, 4, HR_RDX, (int32_t)(AOT_TLB_MASK << 4));
                    em_rex(&eb, 1, HR_RCX, HR_RDX, HR_RBX); eb_u8(&eb, 0x39); em_mem_sib(&eb, HR_RCX, HR_RBX, HR_RDX, 0, AOT_OFF_WRITE_TLB);
                    uint32_t j_p = em_jcc_rel32(&eb, 5);
                    if (ncold >= DYN_MAX_COLD) goto fail_emit;
                    DynColdFixup *pf = &colds[ncold++];
                    __builtin_memset(pf, 0, sizeof(*pf));
                    pf->kind = 6; pf->w = (uint8_t)w; pf->steps_pre = idx;
                    pf->jcc_off = j_p; pf->resume_off = eb.pos; pf->ins_va = ins_va;
                    em_ld64(&eb, HR_R8, HR_RSP, 0x28);
                    if (!dyn_emit_read(&eb, colds, &ncold, w, ins_va, idx)) goto fail_emit;
                    em_mov64_rr(&eb, HR_R9, HR_RAX);
                    if (w == 2) eb_u8(&eb, 0x66);
                    em_rex(&eb, w == 8, 0, 0, HR_R9);
                    eb_u8(&eb, w == 1 ? 0xFE : 0xFF);
                    eb_u8(&eb, (uint8_t)(0xC0 | ((di->sub & 1u) << 3) | (HR_R9 & 7)));
                    em_save_flags_incdec(&eb);
                    em_ld64(&eb, HR_R8, HR_RSP, 0x28);
                    if (!dyn_emit_write(&eb, colds, &ncold, w, ins_va, next_va, idx, 0, next_va)) goto fail_emit;
                    break;
                }
                case DOP_NOT_R: {
                    int dh = (!dhi && (w == 8 || w == 4)) ? dyn_int_hr(&eb, di->dst) : -1;
                    int reg = (dh >= 0) ? dh : HR_RDX;
                    if (dh < 0) em_get_gr(&eb, HR_RDX, di->dst, w, dhi);
                    if (w == 2) eb_u8(&eb, 0x66);
                    em_rex(&eb, w == 8, 0, 0, reg);
                    eb_u8(&eb, w == 1 ? 0xF6 : 0xF7);
                    eb_u8(&eb, (uint8_t)(0xD0 | (reg & 7)));
                    if (dh < 0) em_put_gr(&eb, di->dst, HR_RDX, w, dhi);
                    break;
                }
                case DOP_NEG_R: {
                    int dh = (!dhi && (w == 8 || w == 4)) ? dyn_int_hr(&eb, di->dst) : -1;
                    int reg = (dh >= 0) ? dh : HR_RDX;
                    if (dh < 0) em_get_gr(&eb, HR_RDX, di->dst, w, dhi);
                    if (w == 2) eb_u8(&eb, 0x66);
                    em_rex(&eb, w == 8, 0, 0, reg);
                    eb_u8(&eb, w == 1 ? 0xF6 : 0xF7);
                    eb_u8(&eb, (uint8_t)(0xD8 | (reg & 7)));
                    if (!dead && !defer_prod) em_save_flags_arith(&eb);
                    if (dh < 0) em_put_gr(&eb, di->dst, HR_RDX, w, dhi);
                    break;
                }
                case DOP_NOT_M:
                case DOP_NEG_M: {
                    dyn_emit_ea(&eb, di, HR_R8);
                    em_st64(&eb, HR_RSP, 0x28, HR_R8);
                    if (w == 1) em_mov64_rr(&eb, HR_RCX, HR_R8);
                    else em_lea64(&eb, HR_RCX, HR_R8, w - 1);
                    em_mov32_rr(&eb, HR_RDX, HR_R8);
                    em_shift_ri(&eb, 1, 5, HR_RCX, 12);
                    em_shift_ri(&eb, 0, 5, HR_RDX, 8);
                    em_rex(&eb, 1, HR_RCX, 0, HR_RBX); eb_u8(&eb, 0x0B); em_mem_disp(&eb, HR_RCX, HR_RBX, AOT_OFF_GEN_SHIFT);
                    em_alu_ri(&eb, 0, 4, HR_RDX, (int32_t)(AOT_TLB_MASK << 4));
                    em_rex(&eb, 1, HR_RCX, HR_RDX, HR_RBX); eb_u8(&eb, 0x39); em_mem_sib(&eb, HR_RCX, HR_RBX, HR_RDX, 0, AOT_OFF_WRITE_TLB);
                    uint32_t j_p = em_jcc_rel32(&eb, 5);
                    if (ncold >= DYN_MAX_COLD) goto fail_emit;
                    DynColdFixup *pf = &colds[ncold++];
                    __builtin_memset(pf, 0, sizeof(*pf));
                    pf->kind = 6; pf->w = (uint8_t)w; pf->steps_pre = idx;
                    pf->jcc_off = j_p; pf->resume_off = eb.pos; pf->ins_va = ins_va;
                    em_ld64(&eb, HR_R8, HR_RSP, 0x28);
                    if (!dyn_emit_read(&eb, colds, &ncold, w, ins_va, idx)) goto fail_emit;
                    em_mov64_rr(&eb, HR_R9, HR_RAX);
                    if (w == 2) eb_u8(&eb, 0x66);
                    em_rex(&eb, w == 8, 0, 0, HR_R9);
                    eb_u8(&eb, w == 1 ? 0xF6 : 0xF7);
                    eb_u8(&eb, (uint8_t)((di->op == DOP_NOT_M ? 0xD0 : 0xD8) | (HR_R9 & 7)));
                    if (di->op == DOP_NEG_M) em_save_flags_arith(&eb);
                    em_ld64(&eb, HR_R8, HR_RSP, 0x28);
                    if (!dyn_emit_write(&eb, colds, &ncold, w, ins_va, next_va, idx, 0, next_va)) goto fail_emit;
                    break;
                }
                case DOP_SHIFT_RI:
                    if (!dhi && ((di->sub == 4 || di->sub == 5 || di->sub == 7) ||
                        ((di->sub == 0 || di->sub == 1) &&
                         (w == 8 || w == 4 || ((uint32_t)di->imm & 31u) == 0u || (((uint32_t)di->imm & 31u) % (uint32_t)(w * 8)) != 0u)))) {
                        uint8_t cnt = (uint8_t)(di->imm & (w == 8 ? 63 : 31));
                        int dh = dyn_int_hr(&eb, di->dst);
                        int reg = (dh >= 0) ? dh : HR_RDX;
                        if (cnt == 0u) {
                            if (w == 4 && dh >= 0) em_mov32_rr(&eb, dh, dh);
                            else if (w == 4) { em_ld32(&eb, HR_RAX, HR_RBP, di->dst * 8); em_st64(&eb, HR_RBP, di->dst * 8, HR_RAX); }
                            break;
                        }
                        if (dh < 0) em_get_gr(&eb, HR_RDX, di->dst, w, 0);
                        if (w == 1) {
                            em_rex_force(&eb, 0, 0, 0, reg);
                            eb_u8(&eb, cnt == 1u ? 0xD0u : 0xC0u);
                            eb_u8(&eb, (uint8_t)(0xC0 | ((di->sub & 7u) << 3) | (reg & 7)));
                            if (cnt != 1u) eb_u8(&eb, cnt);
                        } else if (w == 2) {
                            eb_u8(&eb, 0x66);
                            em_shift_ri(&eb, 0, di->sub, reg, cnt);
                        } else {
                            em_shift_ri(&eb, w == 8, di->sub, reg, cnt);
                        }
                        if (!dead) {
                            if (di->sub <= 1) { /* ROL/ROR: CF always, OF iff cnt==1 */
                                eb_u8(&eb, 0x0F); eb_u8(&eb, 0x92); eb_u8(&eb, 0xC0); /* setc al */
                                if (cnt == 1u) {
                                    eb_u8(&eb, 0x0F); eb_u8(&eb, 0x90); eb_u8(&eb, 0xC1); /* seto cl */
                                    eb_u8(&eb, 0x0F); eb_u8(&eb, 0xB6); eb_u8(&eb, 0xC0); /* movzx eax, al */
                                    eb_u8(&eb, 0x0F); eb_u8(&eb, 0xB6); eb_u8(&eb, 0xC9); /* movzx ecx, cl */
                                    em_shift_ri(&eb, 0, 4, HR_RCX, 11);
                                    em_alu_rr(&eb, 4, 1, HR_RAX, HR_RCX);
                                    em_update_rflags(&eb, 0x801u, HR_RAX);
                                } else {
                                    eb_u8(&eb, 0x0F); eb_u8(&eb, 0xB6); eb_u8(&eb, 0xC0);
                                    em_update_rflags(&eb, 0x001u, HR_RAX);
                                }
                            } else {
                                if (cnt == 1u) em_save_flags_shift1(&eb);
                                else em_save_flags_shiftN(&eb);
                            }
                        }
                        if (dh < 0) em_put_gr(&eb, di->dst, HR_RDX, w, 0);
                        break;
                    }
                    /* fall through to exact shift helper */
                case DOP_SHIFT_CL: {
                    if (di->op == DOP_SHIFT_CL && !dhi &&
                        (di->sub == 0 || di->sub == 1 || di->sub == 4 || di->sub == 5 || di->sub == 7) &&
                        (w == 8 || w == 4 || (di->sub >= 4 && (w == 2 || w == 1)))) {
                        int dh = dyn_pin_hr(di->dst);
                        int reg = (dh >= 0) ? dh : HR_RDX;
                        if (dh < 0) em_get_gr(&eb, HR_RDX, di->dst, w, 0);
                        em_mov32_rr(&eb, HR_RCX, HR_R11); /* guest CL pinned in HR_R11 */
                        if (dead) {
                            if (w == 1) {
                                em_rex_force(&eb, 0, 0, 0, reg); eb_u8(&eb, 0xD2);
                            } else {
                                if (w == 2) eb_u8(&eb, 0x66);
                                em_rex(&eb, w == 8, 0, 0, reg); eb_u8(&eb, 0xD3);
                            }
                            eb_u8(&eb, (uint8_t)(0xC0 | ((di->sub & 7u) << 3) | (reg & 7)));
                        } else {
                            em_alu_ri(&eb, 0, 4, HR_RCX, w == 8 ? 63 : 31);
                            uint32_t jz_skip = em_jcc_rel8(&eb, 4); /* jz cnt==0 */
                            if (w == 1) {
                                em_rex_force(&eb, 0, 0, 0, reg); eb_u8(&eb, 0xD2);
                            } else {
                                if (w == 2) eb_u8(&eb, 0x66);
                                em_rex(&eb, w == 8, 0, 0, reg); eb_u8(&eb, 0xD3);
                            }
                            eb_u8(&eb, (uint8_t)(0xC0 | ((di->sub & 7u) << 3) | (reg & 7)));
                            em_mov32_rr(&eb, HR_R8, HR_RCX); /* preserve cnt across ah extraction */
                            if (di->sub <= 1) { /* ROL/ROR by CL (w=4/8) */
                                eb_u8(&eb, 0x0F); eb_u8(&eb, 0x92); eb_u8(&eb, 0xC0); /* setc al */
                                eb_u8(&eb, 0x0F); eb_u8(&eb, 0x90); eb_u8(&eb, 0xC1); /* seto cl */
                                eb_u8(&eb, 0x0F); eb_u8(&eb, 0xB6); eb_u8(&eb, 0xC0); /* movzx eax, al */
                                em_alu_ri(&eb, 0, 7, HR_R8, 1);
                                uint32_t jne_of = em_jcc_rel8(&eb, 5);
                                eb_u8(&eb, 0x0F); eb_u8(&eb, 0xB6); eb_u8(&eb, 0xC9); /* movzx ecx, cl */
                                em_shift_ri(&eb, 0, 4, HR_RCX, 11);
                                em_alu_rr(&eb, 4, 1, HR_RAX, HR_RCX);
                                em_update_rflags(&eb, 0x801u, HR_RAX);
                                uint32_t j_fl_done = em_jmp_rel8(&eb);
                                eb_patch_rel8_here(&eb, jne_of);
                                em_update_rflags(&eb, 0x001u, HR_RAX);
                                eb_patch_rel8_here(&eb, j_fl_done);
                            } else {
                                eb_u8(&eb, 0x9F);                                     /* lahf */
                                eb_u8(&eb, 0x0F); eb_u8(&eb, 0x90); eb_u8(&eb, 0xC0); /* seto al */
                                eb_u8(&eb, 0x0F); eb_u8(&eb, 0xB6); eb_u8(&eb, 0xCC); /* movzx ecx, ah */
                                em_alu_ri(&eb, 0, 4, HR_RCX, 0xC5);
                                em_alu_ri(&eb, 0, 7, HR_R8, 1);
                                uint32_t jne_of = em_jcc_rel8(&eb, 5);
                                em_alu_ri(&eb, 0, 4, HR_RAX, 1);
                                em_shift_ri(&eb, 0, 4, HR_RAX, 11);
                                em_alu_rr(&eb, 4, 1, HR_RCX, HR_RAX);
                                em_update_rflags(&eb, 0x8C5u, HR_RCX);
                                uint32_t j_fl_done = em_jmp_rel8(&eb);
                                eb_patch_rel8_here(&eb, jne_of);
                                em_update_rflags(&eb, 0x0C5u, HR_RCX);
                                eb_patch_rel8_here(&eb, j_fl_done);
                            }
                            eb_patch_rel8_here(&eb, jz_skip);
                            if (w == 4 && dh >= 0) em_mov32_rr(&eb, dh, dh);
                        }
                        if (dh < 0) em_put_gr(&eb, di->dst, HR_RDX, w, 0);
                        break;
                    }
                    vc_flush_all(&eb, &vc); vc.mxcsr_ok = 0u; UPDATE_VC_PRE();
                    em_mov64_rr(&eb, HR_RCX, HR_RBP);
                    em_get_gr(&eb, HR_RDX, di->dst, w, 0);
                    em_mov_ri64(&eb, HR_R8, (uint64_t)((uint32_t)di->sub | ((uint32_t)w << 8)));
                    if (di->op == DOP_SHIFT_CL) em_get_gr(&eb, HR_R9, 1, 1, 0);
                    else em_mov_ri32(&eb, HR_R9, (uint32_t)(di->imm & 255));
                    em_save_vol_pinned(&eb);
                    em_call_helper(&eb, DYN_H_SHIFT);
                    em_load_vol_pinned(&eb);
                    em_put_gr(&eb, di->dst, HR_RAX, w, 0);
                    break;
                }
                case DOP_SHIFT_MEM: {
                    vc_flush_all(&eb, &vc); vc.mxcsr_ok = 0u; UPDATE_VC_PRE();
                    dyn_emit_ea(&eb, di, HR_R8);
                    em_st64(&eb, HR_RSP, 0x28, HR_R8);
                    if (w == 1) em_mov64_rr(&eb, HR_RCX, HR_R8);
                    else em_lea64(&eb, HR_RCX, HR_R8, w - 1);
                    em_mov32_rr(&eb, HR_RDX, HR_R8);
                    em_shift_ri(&eb, 1, 5, HR_RCX, 12);
                    em_shift_ri(&eb, 0, 5, HR_RDX, 8);
                    em_rex(&eb, 1, HR_RCX, 0, HR_RBX); eb_u8(&eb, 0x0B); em_mem_disp(&eb, HR_RCX, HR_RBX, AOT_OFF_GEN_SHIFT);
                    em_alu_ri(&eb, 0, 4, HR_RDX, (int32_t)(AOT_TLB_MASK << 4));
                    em_rex(&eb, 1, HR_RCX, HR_RDX, HR_RBX); eb_u8(&eb, 0x39); em_mem_sib(&eb, HR_RCX, HR_RBX, HR_RDX, 0, AOT_OFF_WRITE_TLB);
                    uint32_t j_p = em_jcc_rel32(&eb, 5);
                    if (ncold >= DYN_MAX_COLD) goto fail_emit;
                    DynColdFixup *pf = &colds[ncold++];
                    __builtin_memset(pf, 0, sizeof(*pf));
                    pf->kind = 6; pf->w = (uint8_t)w; pf->steps_pre = idx;
                    pf->jcc_off = j_p; pf->resume_off = eb.pos; pf->ins_va = ins_va;
                    em_ld64(&eb, HR_R8, HR_RSP, 0x28);
                    if (!dyn_emit_read(&eb, colds, &ncold, w, ins_va, idx)) goto fail_emit;
                    em_mov64_rr(&eb, HR_RDX, HR_RAX);
                    em_mov64_rr(&eb, HR_RCX, HR_RBP);
                    em_mov_ri64(&eb, HR_R8, (uint64_t)(((uint32_t)di->sub & 7u) | ((uint32_t)w << 8)));
                    if (di->sub & 0x80u) em_get_gr(&eb, HR_R9, 1, 1, 0);
                    else em_mov_ri32(&eb, HR_R9, (uint32_t)(di->imm & 255));
                    em_save_vol_pinned(&eb);
                    em_call_helper(&eb, DYN_H_SHIFT);
                    em_load_vol_pinned(&eb);
                    em_mov64_rr(&eb, HR_R9, HR_RAX);
                    em_ld64(&eb, HR_R8, HR_RSP, 0x28);
                    if (!dyn_emit_write(&eb, colds, &ncold, w, ins_va, next_va, idx, 0, next_va)) goto fail_emit;
                    break;
                }
                case DOP_IMUL_R:
                case DOP_IMUL_I: {
                    if (di->flags & DF_MEM) {
                        dyn_emit_ea(&eb, di, HR_R8);
                        if (!dyn_emit_read(&eb, colds, &ncold, w, ins_va, idx)) goto fail_emit;
                        em_mov64_rr(&eb, HR_R9, HR_RAX);
                    } else {
                        em_get_gr(&eb, HR_R9, di->src, w, 0);
                    }
                    if (di->op == DOP_IMUL_I) {
                        em_mov_ri64(&eb, HR_RDX, (uint64_t)di->imm);
                    } else {
                        em_get_gr(&eb, HR_RDX, di->dst, w, 0);
                    }
                    if (w == 2) eb_u8(&eb, 0x66);
                    em_rex(&eb, w == 8, HR_RDX, 0, HR_R9);
                    eb_u8(&eb, 0x0F); eb_u8(&eb, 0xAF);
                    eb_u8(&eb, (uint8_t)(0xC0 | ((HR_RDX & 7) << 3) | (HR_R9 & 7)));
                    if (!dead) {
                        eb_u8(&eb, 0x0F); eb_u8(&eb, 0x90); eb_u8(&eb, 0xC0);
                        eb_u8(&eb, 0x0F); eb_u8(&eb, 0xB6); eb_u8(&eb, 0xC0);
                        eb_u8(&eb, 0x69); eb_u8(&eb, 0xC0); eb_u32(&eb, 0x801u);
                        em_update_rflags(&eb, 0x801u, HR_RAX);
                    }
                    em_put_gr(&eb, di->dst, HR_RDX, w, 0);
                    break;
                }
                case DOP_MULDIV: {
                    if (!((di->sub == 4 || di->sub == 5 || di->sub == 6) && (w == 4 || w == 8))) {
                        vc_flush_all(&eb, &vc); vc.mxcsr_ok = 0u; UPDATE_VC_PRE();
                    }
                    if (di->flags & DF_MEM) {
                        dyn_emit_ea(&eb, di, HR_R8);
                        if (!dyn_emit_read(&eb, colds, &ncold, w, ins_va, idx)) goto fail_emit;
                        em_mov64_rr(&eb, HR_R9, HR_RAX);
                    } else {
                        em_get_gr(&eb, HR_R9, di->src, w, shi);
                    }
                    if ((di->sub == 4 || di->sub == 5) && (w == 4 || w == 8)) {
                        /* Fast inline MUL/IMUL (never raises #DE; zero C call, zero pin flush!) */
                        if (w == 8) em_mov64_rr(&eb, HR_RAX, HR_R14);
                        else em_mov32_rr(&eb, HR_RAX, HR_R14);
                        em_rex(&eb, w == 8, 0, 0, HR_R9); eb_u8(&eb, 0xF7);
                        eb_u8(&eb, (uint8_t)(0xC0 | ((di->sub & 7u) << 3) | (HR_R9 & 7)));
                        em_mov64_rr(&eb, HR_R14, HR_RAX);
                        em_mov64_rr(&eb, HR_R10, HR_RDX);
                        if (!dead) {
                            eb_u8(&eb, 0x0F); eb_u8(&eb, 0x90); eb_u8(&eb, 0xC0); /* seto al */
                            eb_u8(&eb, 0x0F); eb_u8(&eb, 0xB6); eb_u8(&eb, 0xC0); /* movzx eax, al */
                            eb_u8(&eb, 0x69); eb_u8(&eb, 0xC0); eb_u32(&eb, 0x801u);
                            em_update_rflags(&eb, 0x801u, HR_RAX);
                        }
                        break;
                    }
                    if (di->sub == 6 && (w == 4 || w == 8)) {
                        /* Fast inline unsigned DIV (32/64-bit): cmp rdx, r9; jae cold_de catches BOTH d==0 AND overflow! */
                        if (ncold >= DYN_MAX_COLD) goto fail_emit;
                        if (w == 8) { em_mov64_rr(&eb, HR_RAX, HR_R14); em_mov64_rr(&eb, HR_RDX, HR_R10); }
                        else { em_mov32_rr(&eb, HR_RAX, HR_R14); em_mov32_rr(&eb, HR_RDX, HR_R10); em_mov32_rr(&eb, HR_R9, HR_R9); }
                        em_alu_rr(&eb, w, 7, HR_RDX, HR_R9);
                        uint32_t jde = em_jcc_rel32(&eb, 3); /* jae cold_de */
                        em_rex(&eb, w == 8, 0, 0, HR_R9); eb_u8(&eb, 0xF7); eb_u8(&eb, 0xF1); /* div r9/r9d */
                        em_mov64_rr(&eb, HR_R14, HR_RAX);
                        em_mov64_rr(&eb, HR_R10, HR_RDX);
                        DynColdFixup *df = &colds[ncold++];
                        __builtin_memset(df, 0, sizeof(*df));
                        df->kind = 4; df->w = AOT_EXIT_DE; df->steps_pre = idx; df->jcc_off = jde; df->ins_va = ins_va;
                        break;
                    }
                    if (di->sub == 7 && (w == 4 || w == 8)) {
                        /* Fast inline signed IDIV (32/64-bit) for common cdq/cqo sign-extended dividends; fallback to helper on edge cases */
                        if (w == 8) { em_mov64_rr(&eb, HR_RAX, HR_R14); em_mov64_rr(&eb, HR_RDX, HR_R10); }
                        else { em_mov32_rr(&eb, HR_RAX, HR_R14); em_mov32_rr(&eb, HR_RDX, HR_R10); }
                        em_test_rr(&eb, w, HR_R9, HR_R9);
                        uint32_t j_s1 = em_jcc_rel8(&eb, 4); /* jz slow */
                        if (w == 8) { em_mov64_rr(&eb, HR_RCX, HR_RAX); em_shift_ri(&eb, 1, 7, HR_RCX, 63); }
                        else { em_mov32_rr(&eb, HR_RCX, HR_RAX); em_shift_ri(&eb, 0, 7, HR_RCX, 31); }
                        em_alu_rr(&eb, w, 7, HR_RCX, HR_RDX);
                        uint32_t j_s2 = em_jcc_rel8(&eb, 5); /* jne slow (non-sign-extended dividend) */
                        em_alu_ri(&eb, w == 8, 7, HR_R9, -1);
                        uint32_t j_ok = em_jcc_rel8(&eb, 5); /* jne do_idiv */
                        if (w == 8) { em_mov_ri64(&eb, HR_RCX, 0x8000000000000000ULL); em_alu_rr(&eb, 8, 7, HR_RAX, HR_RCX); }
                        else { em_alu_ri(&eb, 0, 7, HR_RAX, (int32_t)0x80000000u); }
                        uint32_t j_s3 = em_jcc_rel8(&eb, 4); /* je slow (INT_MIN / -1 -> #DE) */
                        eb_patch_rel8_here(&eb, j_ok);
                        em_rex(&eb, w == 8, 0, 0, HR_R9); eb_u8(&eb, 0xF7); eb_u8(&eb, 0xF9); /* idiv r9/r9d */
                        em_mov64_rr(&eb, HR_R14, HR_RAX);
                        em_mov64_rr(&eb, HR_R10, HR_RDX);
                        uint32_t j_done = em_jmp_rel32(&eb);
                        eb_patch_rel8_here(&eb, j_s1);
                        eb_patch_rel8_here(&eb, j_s2);
                        eb_patch_rel8_here(&eb, j_s3);
                        em_flush_pinned(&eb);
                        em_mov64_rr(&eb, HR_RCX, HR_RBP);
                        em_lea64(&eb, HR_RDX, HR_RBX, -AOT_CTX_RBX_BIAS);
                        uint64_t pk = (uint64_t)DYN_AUX_MULDIV | ((uint64_t)di->sub << 8) | ((uint64_t)w << 16);
                        em_mov_ri64(&eb, HR_R8, pk);
                        em_call_helper(&eb, DYN_H_AUX);
                        em_reload_pinned(&eb);
                        em_test_rr(&eb, 4, HR_RAX, HR_RAX);
                        uint32_t jde = em_jcc_rel32(&eb, 5);
                        if (ncold >= DYN_MAX_COLD) goto fail_emit;
                        DynColdFixup *df = &colds[ncold++];
                        __builtin_memset(df, 0, sizeof(*df));
                        df->kind = 4; df->w = AOT_EXIT_DE; df->steps_pre = idx; df->jcc_off = jde; df->ins_va = ins_va;
                        eb_patch_rel_here(&eb, j_done);
                        break;
                    }
                    em_flush_pinned(&eb);
                    em_mov64_rr(&eb, HR_RCX, HR_RBP);
                    em_lea64(&eb, HR_RDX, HR_RBX, -AOT_CTX_RBX_BIAS);
                    uint64_t pk = (uint64_t)DYN_AUX_MULDIV | ((uint64_t)di->sub << 8) | ((uint64_t)w << 16);
                    em_mov_ri64(&eb, HR_R8, pk);
                    em_call_helper(&eb, DYN_H_AUX);
                    em_reload_pinned(&eb);
                    em_test_rr(&eb, 4, HR_RAX, HR_RAX);
                    uint32_t jde = em_jcc_rel32(&eb, 5);
                    if (ncold >= DYN_MAX_COLD) goto fail_emit;
                    DynColdFixup *df = &colds[ncold++];
                    __builtin_memset(df, 0, sizeof(*df));
                    df->kind = 4; df->w = AOT_EXIT_DE; df->steps_pre = idx; df->jcc_off = jde; df->ins_va = ins_va;
                    break;
                }
                case DOP_CMOV: {
                    int hcc;
                    if (di->pad & 0x08u) {
                        hcc = (int)di->sub; /* Deferred producer left host hardware flags live! */
                    } else if (di->pad & 0x40u) {
                        /* Fused CMP/TEST + register-only CMOVcc directly on host hardware flags! */
                        const DynInsn *pr = &insns[s + idx - 1u];
                        if (!dyn_emit_fused_cmp_test(&eb, colds, &ncold, pr, (uint16_t)(idx - 1u))) goto fail_emit;
                        hcc = (int)di->sub;
                    } else {
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, HR_R8);
                            if (!dyn_emit_read(&eb, colds, &ncold, w, ins_va, idx)) goto fail_emit;
                            em_mov64_rr(&eb, HR_R9, HR_RAX);
                        }
                        hcc = em_test_cond_rflags(&eb, di->sub);
                    }
                    /* 100% branchless hardware CMOVcc (zero branch mispredicts, exact 32-bit zero-extend!) */
                    int src_hr;
                    if (di->flags & DF_MEM) {
                        src_hr = HR_R9;
                    } else {
                        int sh = dyn_pin_hr(di->src);
                        if (sh >= 0) {
                            src_hr = sh;
                        } else {
                            em_get_gr(&eb, HR_R9, di->src, w, 0); /* pure MOV/MOVZX -> preserves host flags! */
                            src_hr = HR_R9;
                        }
                    }
                    int dh = dyn_pin_hr(di->dst);
                    if (dh >= 0) {
                        em_cmovcc_rr(&eb, w, hcc, dh, src_hr);
                    } else {
                        em_get_gr(&eb, HR_RDX, di->dst, w, 0); /* pure MOV/MOVZX -> preserves host flags! */
                        em_cmovcc_rr(&eb, w, hcc, HR_RDX, src_hr);
                        if (w == 2) em_st16(&eb, HR_RBP, di->dst * 8, HR_RDX);
                        else em_st64(&eb, HR_RBP, di->dst * 8, HR_RDX);
                    }
                    break;
                }
                case DOP_SETCC: {
                    int hcc;
                    if (di->pad & 0x08u) {
                        hcc = (int)di->sub; /* Deferred producer left host hardware flags live! */
                    } else if (di->pad & 0x40u) {
                        const DynInsn *pr = &insns[s + idx - 1u];
                        if (!dyn_emit_fused_cmp_test(&eb, colds, &ncold, pr, (uint16_t)(idx - 1u))) goto fail_emit;
                        hcc = (int)di->sub;
                    } else {
                        hcc = em_test_cond_rflags(&eb, di->sub);
                    }
                    eb_u8(&eb, 0x0F); eb_u8(&eb, (uint8_t)(0x90 + (hcc & 15))); eb_u8(&eb, 0xC0);
                    eb_u8(&eb, 0x0F); eb_u8(&eb, 0xB6); eb_u8(&eb, 0xC0);
                    if (di->flags & DF_MEM) {
                        em_mov64_rr(&eb, HR_R9, HR_RAX);
                        dyn_emit_ea(&eb, di, HR_R8);
                        if (!dyn_emit_write(&eb, colds, &ncold, 1, ins_va, next_va, idx, 0, next_va)) goto fail_emit;
                    } else {
                        em_put_gr(&eb, di->dst, HR_RAX, 1, dhi);
                    }
                    break;
                }
                case DOP_BSWAP: {
                    int dh = dyn_pin_hr(di->dst);
                    int reg = (dh >= 0) ? dh : HR_RAX;
                    if (dh < 0) em_get_gr(&eb, HR_RAX, di->dst, w, 0);
                    em_rex(&eb, w == 8, 0, 0, reg); eb_u8(&eb, 0x0F); eb_u8(&eb, (uint8_t)(0xC8 + (reg & 7)));
                    if (dh < 0) em_put_gr(&eb, di->dst, HR_RAX, w, 0);
                    break;
                }
                case DOP_MOVBE: {
                    dyn_emit_ea(&eb, di, HR_R8);
                    if (di->sub == 0u) {
                        if (!dyn_emit_read(&eb, colds, &ncold, w, ins_va, idx)) goto fail_emit;
                        if (w == 2) { eb_u8(&eb, 0x66); eb_u8(&eb, 0xC1); eb_u8(&eb, 0xC0); eb_u8(&eb, 0x08); }
                        else { em_rex(&eb, w == 8, 0, 0, HR_RAX); eb_u8(&eb, 0x0F); eb_u8(&eb, 0xC8); }
                        em_put_gr(&eb, di->dst, HR_RAX, w, 0);
                    } else {
                        em_get_gr(&eb, HR_R9, di->src, w, 0);
                        if (w == 2) { eb_u8(&eb, 0x66); eb_u8(&eb, 0x41); eb_u8(&eb, 0xC1); eb_u8(&eb, 0xC1); eb_u8(&eb, 0x08); }
                        else { em_rex(&eb, w == 8, 0, 0, HR_R9); eb_u8(&eb, 0x0F); eb_u8(&eb, 0xC9); }
                        if (!dyn_emit_write(&eb, colds, &ncold, w, ins_va, next_va, idx, 0, next_va)) goto fail_emit;
                    }
                    break;
                }
                case DOP_SIGNEXT:
                    em_get_gr(&eb, HR_RAX, 0, 8, 0);
                    if (di->sub == 0) {
                        if (w == 2) { eb_u8(&eb, 0x66); eb_u8(&eb, 0x98); }
                        else if (w == 4) { eb_u8(&eb, 0x98); }
                        else { eb_u8(&eb, 0x48); eb_u8(&eb, 0x98); }
                        em_put_gr(&eb, 0, HR_RAX, w, 0);
                    } else {
                        if (w == 2) { eb_u8(&eb, 0x66); eb_u8(&eb, 0x99); }
                        else if (w == 4) { eb_u8(&eb, 0x99); }
                        else { eb_u8(&eb, 0x48); eb_u8(&eb, 0x99); }
                        em_put_gr(&eb, 2, HR_RDX, w, 0);
                    }
                    break;
                case DOP_XCHG_R:
                    em_get_gr(&eb, HR_RAX, di->dst, w, 0);
                    em_get_gr(&eb, HR_RCX, di->src, w, 0);
                    em_put_gr(&eb, di->dst, HR_RCX, w, 0);
                    em_put_gr(&eb, di->src, HR_RAX, w, 0);
                    break;
                case DOP_BT_R: {
                    int k = di->sub & 7;
                    uint8_t bmask = (uint8_t)(w * 8 - 1);
                    em_get_gr(&eb, HR_RDX, di->dst, w, 0);
                    if (di->sub & 0x80u) em_mov_ri32(&eb, HR_RCX, (uint32_t)(di->imm & bmask));
                    else { em_get_gr(&eb, HR_RCX, di->src, 4, 0); em_alu_ri(&eb, 0, 4, HR_RCX, bmask); }
                    uint8_t btop = (k == 4) ? 0xA3u : (k == 5) ? 0xABu : (k == 6) ? 0xB3u : 0xBBu;
                    em_rex(&eb, 1, HR_RCX, 0, HR_RDX); eb_u8(&eb, 0x0F); eb_u8(&eb, btop);
                    eb_u8(&eb, (uint8_t)(0xC0 | ((HR_RCX & 7) << 3) | HR_RDX));
                    eb_u8(&eb, 0x0F); eb_u8(&eb, 0x92); eb_u8(&eb, 0xC0);
                    eb_u8(&eb, 0x0F); eb_u8(&eb, 0xB6); eb_u8(&eb, 0xC0);
                    em_update_rflags(&eb, 1u, HR_RAX);
                    if (k != 4) em_put_gr(&eb, di->dst, HR_RDX, w, 0);
                    break;
                }
                case DOP_BT_M: {
                    int k = di->sub & 7;
                    if (!(di->flags & DF_LOCK) && k == 4 && (di->sub & 0x80u)) {
                        dyn_emit_ea(&eb, di, HR_R8);
                        if (!dyn_emit_read(&eb, colds, &ncold, w, ins_va, idx)) goto fail_emit;
                        em_rex(&eb, w == 8, 0, 0, HR_RAX);
                        eb_u8(&eb, 0x0F); eb_u8(&eb, 0xBA); eb_u8(&eb, 0xE0);
                        eb_u8(&eb, (uint8_t)(di->imm & (w * 8 - 1)));
                        eb_u8(&eb, 0x0F); eb_u8(&eb, 0x92); eb_u8(&eb, 0xC0);
                        eb_u8(&eb, 0x0F); eb_u8(&eb, 0xB6); eb_u8(&eb, 0xC0);
                        em_update_rflags(&eb, 1u, HR_RAX);
                        break;
                    }
                    vc_flush_all(&eb, &vc); vc.mxcsr_ok = 0u; UPDATE_VC_PRE();
                    uint32_t bsub = (uint32_t)((di->flags & DF_LOCK ? 32u : 0u) | ((di->sub & 0x80u) ? 16u : 0u) | (uint32_t)k);
                    dyn_emit_ea(&eb, di, HR_R9);
                    em_flush_pinned(&eb);
                    em_mov64_rr(&eb, HR_RCX, HR_RBP);
                    em_lea64(&eb, HR_RDX, HR_RBX, -AOT_CTX_RBX_BIAS);
                    uint64_t pck = (uint64_t)DYN_AUX_BT_MEM | ((uint64_t)bsub << 8) |
                                   ((uint64_t)w << 16) | ((uint64_t)(di->src & 15u) << 32) |
                                   ((uint64_t)((uint8_t)di->imm) << 40);
                    em_mov_ri64(&eb, HR_R8, pck);
                    em_call_helper(&eb, DYN_H_AUX);
                    em_reload_pinned(&eb);
                    em_test_rr(&eb, 4, HR_RAX, HR_RAX);
                    uint32_t jbtm = em_jcc_rel32(&eb, 5);
                    if (ncold >= DYN_MAX_COLD) goto fail_emit;
                    DynColdFixup *bmf = &colds[ncold++];
                    __builtin_memset(bmf, 0, sizeof(*bmf));
                    bmf->kind = 8; bmf->steps_pre = idx; bmf->steps_post = (uint16_t)(idx + 1u);
                    bmf->jcc_off = jbtm; bmf->ins_va = ins_va; bmf->smc_va = next_va;
                    break;
                }
                case DOP_CPUID: {
                    vc_flush_all(&eb, &vc); vc.mxcsr_ok = 0u; UPDATE_VC_PRE();
                    em_flush_pinned(&eb);
                    em_mov64_rr(&eb, HR_RCX, HR_RBP);
                    em_lea64(&eb, HR_RDX, HR_RBX, -AOT_CTX_RBX_BIAS);
                    em_mov_ri64(&eb, HR_R8, (uint64_t)DYN_AUX_CPUID);
                    em_mov_ri32(&eb, HR_R9, 0u);
                    em_call_helper(&eb, DYN_H_AUX);
                    em_reload_pinned(&eb);
                    break;
                }
                case DOP_CRC32: {
                    if (di->flags & DF_MEM) {
                        dyn_emit_ea(&eb, di, HR_R8);
                        if (!dyn_emit_read(&eb, colds, &ncold, w, ins_va, idx)) goto fail_emit;
                        em_mov64_rr(&eb, HR_RCX, HR_RAX);
                    } else {
                        em_get_gr(&eb, HR_RCX, di->src, w, 0);
                    }
                    em_get_gr(&eb, HR_RAX, di->dst, w == 8 ? 8 : 4, 0);
                    eb_u8(&eb, 0xF2);
                    if (w == 2) eb_u8(&eb, 0x66);
                    em_rex(&eb, w == 8, HR_RAX, 0, HR_RCX);
                    eb_u8(&eb, 0x0F); eb_u8(&eb, 0x38); eb_u8(&eb, w == 1 ? 0xF0 : 0xF1);
                    eb_u8(&eb, (uint8_t)(0xC0 | ((HR_RAX & 7) << 3) | HR_RCX));
                    em_put_gr(&eb, di->dst, HR_RAX, w == 8 ? 8 : 4, 0);
                    break;
                }
                case DOP_BSF_BSR:
                case DOP_TZ_LZCNT:
                case DOP_POPCNT: {
                    /* Inline hardware POPCNT / TZCNT / LZCNT / BSF / BSR for 32/64-bit (zero C call!) */
                    if (w >= 4) {
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, HR_R8);
                            if (!dyn_emit_read(&eb, colds, &ncold, w, ins_va, idx)) goto fail_emit;
                            em_mov64_rr(&eb, HR_RCX, HR_RAX);
                        } else {
                            em_get_gr(&eb, HR_RCX, di->src, w, 0);
                        }
                        if (di->op == DOP_POPCNT) {
                            /* F3 [48] 0F B8 D1 -> popcnt rdx/edx, rcx/ecx */
                            eb_u8(&eb, 0xF3); em_rex(&eb, w == 8, HR_RDX, 0, HR_RCX);
                            eb_u8(&eb, 0x0F); eb_u8(&eb, 0xB8); eb_u8(&eb, 0xD1);
                            eb_u8(&eb, 0x0F); eb_u8(&eb, 0x94); eb_u8(&eb, 0xC0); /* setz al */
                            eb_u8(&eb, 0x0F); eb_u8(&eb, 0xB6); eb_u8(&eb, 0xC0);
                            em_shift_ri(&eb, 0, 4, HR_RAX, 6); /* ZF = bit 6 */
                            em_update_rflags(&eb, 0x8D5u, HR_RAX);
                            em_put_gr(&eb, di->dst, HR_RDX, w, 0);
                            break;
                        }
                        if (di->op == DOP_TZ_LZCNT && v3_on) {
                            /* F3 [48] 0F BC/BD D1 -> tzcnt/lzcnt rdx/edx, rcx/ecx (exact CF & ZF!) */
                            eb_u8(&eb, 0xF3); em_rex(&eb, w == 8, HR_RDX, 0, HR_RCX);
                            eb_u8(&eb, 0x0F); eb_u8(&eb, di->sub ? 0xBDu : 0xBCu); eb_u8(&eb, 0xD1);
                            eb_u8(&eb, 0x0F); eb_u8(&eb, 0x92); eb_u8(&eb, 0xC0); /* setc al */
                            eb_u8(&eb, 0x0F); eb_u8(&eb, 0x94); eb_u8(&eb, 0xC4); /* setz ah */
                            eb_u8(&eb, 0x0F); eb_u8(&eb, 0xB6); eb_u8(&eb, 0xCC); /* movzx ecx, ah */
                            em_alu_ri(&eb, 0, 4, HR_RAX, 1);
                            em_shift_ri(&eb, 0, 4, HR_RCX, 6);
                            em_alu_rr(&eb, 4, 1, HR_RAX, HR_RCX);
                            em_update_rflags(&eb, 0x8D5u, HR_RAX);
                            em_put_gr(&eb, di->dst, HR_RDX, w, 0);
                            break;
                        }
                        /* BSF / BSR (or TZCNT/LZCNT when v3_active==0): if src==0 -> ZF=1 & dst untouched */
                        em_test_rr(&eb, w, HR_RCX, HR_RCX);
                        uint32_t jz = em_jcc_rel8(&eb, 4);
                        em_rex(&eb, w == 8, HR_RDX, 0, HR_RCX);
                        eb_u8(&eb, 0x0F); eb_u8(&eb, di->sub ? 0xBDu : 0xBCu); eb_u8(&eb, 0xD1);
                        em_update_rflags_imm(&eb, RFL_ZF, 0u);
                        em_put_gr(&eb, di->dst, HR_RDX, w, 0);
                        uint32_t jdone = em_jmp_rel8(&eb);
                        eb_patch_rel8_here(&eb, jz);
                        em_update_rflags_imm(&eb, 0u, RFL_ZF);
                        eb_patch_rel8_here(&eb, jdone);
                        break;
                    }
                    /* fall through for 16-bit */
                }
                case DOP_SHLD_SHRD: {
                    vc_flush_all(&eb, &vc); vc.mxcsr_ok = 0u; UPDATE_VC_PRE();
                    uint8_t aop = (di->op == DOP_SHLD_SHRD) ? DYN_AUX_SHLD_SHRD
                                : (di->op == DOP_BSF_BSR)   ? DYN_AUX_BSF_BSR
                                : (di->op == DOP_TZ_LZCNT)  ? DYN_AUX_TZ_LZCNT : DYN_AUX_POPCNT;
                    if (di->op != DOP_SHLD_SHRD) {
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, HR_R8);
                            if (!dyn_emit_read(&eb, colds, &ncold, w, ins_va, idx)) goto fail_emit;
                            em_mov64_rr(&eb, HR_R9, HR_RAX);
                        } else {
                            em_get_gr(&eb, HR_R9, di->src, w, 0);
                        }
                    } else {
                        em_mov_ri64(&eb, HR_R9, 0);
                    }
                    em_flush_pinned(&eb);
                    em_mov64_rr(&eb, HR_RCX, HR_RBP);
                    em_lea64(&eb, HR_RDX, HR_RBX, -AOT_CTX_RBX_BIAS);
                    uint64_t pk = (uint64_t)aop | ((uint64_t)di->sub << 8) | ((uint64_t)w << 16) |
                                  ((uint64_t)di->dst << 24) | ((uint64_t)di->src << 32) | (((uint64_t)di->imm & 0xFFu) << 40);
                    em_mov_ri64(&eb, HR_R8, pk);
                    em_call_helper(&eb, DYN_H_AUX);
                    em_reload_pinned(&eb);
                    break;
                }
                case DOP_LOCK_RMW:
                case DOP_CMPXCHG:
                case DOP_XADD:
                case DOP_XCHG_M: {
                    if (di->flags & DF_MEM) {
                        if (ncold + 2 >= DYN_MAX_COLD) goto fail_emit;
                        dyn_emit_ea(&eb, di, HR_R8);
                        /* Fast inline aligned write_tlb-hit atomic path; cold fallback out-of-line in Phase 4 (kind 16)! */
                        uint32_t j_una = 0u;
                        int has_una = (w >= 2);
                        if (has_una) {
                            em_test32_ri(&eb, HR_R8, (uint32_t)(w - 1));
                            j_una = em_jcc_rel32(&eb, 5); /* jnz cold_atomic */
                        }
                        em_mov64_rr(&eb, HR_RCX, HR_R8);
                        em_mov32_rr(&eb, HR_RDX, HR_R8);
                        em_shift_ri(&eb, 1, 5, HR_RCX, 12);
                        em_shift_ri(&eb, 0, 5, HR_RDX, 8);
                        em_rex(&eb, 1, HR_RCX, 0, HR_RBX); eb_u8(&eb, 0x0B); em_mem_disp(&eb, HR_RCX, HR_RBX, AOT_OFF_GEN_SHIFT);
                        em_alu_ri(&eb, 0, 4, HR_RDX, (int32_t)(AOT_TLB_MASK << 4));
                        em_rex(&eb, 1, HR_RCX, HR_RDX, HR_RBX); eb_u8(&eb, 0x39); em_mem_sib(&eb, HR_RCX, HR_RBX, HR_RDX, 0, AOT_OFF_WRITE_TLB);
                        uint32_t j_miss = em_jcc_rel32(&eb, 5); /* jne cold_atomic */
                        em_rex(&eb, 1, HR_RDX, HR_RDX, HR_RBX); eb_u8(&eb, 0x8B); em_mem_sib(&eb, HR_RDX, HR_RBX, HR_RDX, 0, AOT_OFF_WRITE_TLB + 8);
                        if (di->op == DOP_CMPXCHG) {
                            em_get_gr(&eb, HR_RAX, 0, w, 0);
                            em_get_gr(&eb, HR_R9, di->src, w, 0);
                            if (di->flags & DF_LOCK) eb_u8(&eb, 0xF0);
                            if (w == 2) eb_u8(&eb, 0x66);
                            em_rex(&eb, w == 8, HR_R9, HR_R8, HR_RDX);
                            eb_u8(&eb, 0x0F); eb_u8(&eb, w == 1 ? 0xB0 : 0xB1);
                            em_mem_sib(&eb, HR_R9, HR_RDX, HR_R8, 0, 0);
                            uint32_t j_eq = em_jcc_rel8(&eb, 4); /* jz eq (RAX unchanged on match!) */
                            em_put_gr(&eb, 0, HR_RAX, w, 0);     /* pure MOV: preserves host flags! */
                            eb_patch_rel8_here(&eb, j_eq);
                            em_save_flags_arith(&eb);
                        } else if (di->op == DOP_XADD) {
                            em_get_gr(&eb, HR_R9, di->src, w, 0);
                            if (di->flags & DF_LOCK) eb_u8(&eb, 0xF0);
                            if (w == 2) eb_u8(&eb, 0x66);
                            em_rex(&eb, w == 8, HR_R9, HR_R8, HR_RDX);
                            eb_u8(&eb, 0x0F); eb_u8(&eb, w == 1 ? 0xC0 : 0xC1);
                            em_mem_sib(&eb, HR_R9, HR_RDX, HR_R8, 0, 0);
                            em_save_flags_arith(&eb);
                            em_put_gr(&eb, di->src, HR_R9, w, 0);
                        } else if (di->op == DOP_XCHG_M) {
                            em_get_gr(&eb, HR_R9, di->src, w, 0);
                            if (w == 2) eb_u8(&eb, 0x66);
                            em_rex(&eb, w == 8, HR_R9, HR_R8, HR_RDX);
                            eb_u8(&eb, w == 1 ? 0x86 : 0x87);
                            em_mem_sib(&eb, HR_R9, HR_RDX, HR_R8, 0, 0);
                            em_put_gr(&eb, di->src, HR_R9, w, 0);
                        } else { /* DOP_LOCK_RMW: sub 0,1,4,5,6 or 8(INC),9(DEC) */
                            if (di->sub == 8u || di->sub == 9u) {
                                eb_u8(&eb, 0xF0);
                                if (w == 2) eb_u8(&eb, 0x66);
                                em_rex(&eb, w == 8, 0, HR_R8, HR_RDX);
                                eb_u8(&eb, w == 1 ? 0xFE : 0xFF);
                                em_mem_sib(&eb, (int)(di->sub - 8u), HR_RDX, HR_R8, 0, 0);
                                em_save_flags_incdec(&eb);
                            } else {
                                if (di->dst == 255) em_mov_ri64(&eb, HR_R9, (uint64_t)di->imm);
                                else em_get_gr(&eb, HR_R9, di->src, w, 0);
                                eb_u8(&eb, 0xF0);
                                if (w == 2) eb_u8(&eb, 0x66);
                                em_rex(&eb, w == 8, HR_R9, HR_R8, HR_RDX);
                                eb_u8(&eb, (uint8_t)((di->sub << 3) | (w == 1 ? 0 : 1)));
                                em_mem_sib(&eb, HR_R9, HR_RDX, HR_R8, 0, 0);
                                if (di->sub == 1u || di->sub == 4u || di->sub == 6u) em_save_flags_logic(&eb);
                                else em_save_flags_arith(&eb);
                            }
                        }
                        uint8_t aop = (di->op == DOP_LOCK_RMW) ? DYN_AUX_LOCK_RMW
                                    : (di->op == DOP_CMPXCHG)  ? DYN_AUX_CMPXCHG
                                    : (di->op == DOP_XADD)     ? DYN_AUX_XADD : DYN_AUX_XCHG_MEM;
                        DynColdFixup *af = &colds[ncold++];
                        __builtin_memset(af, 0, sizeof(*af));
                        af->kind = 16; af->w = (uint8_t)w;
                        af->flags = (uint8_t)(aop | ((di->op == DOP_LOCK_RMW && di->dst == 255) ? 0x80u : 0u));
                        af->dst_reg = (uint8_t)((di->sub & 15u) | ((di->src & 15u) << 4));
                        af->steps_pre = idx; af->steps_post = (uint16_t)(idx + 1u);
                        af->jcc_off = j_miss; af->resume_off = eb.pos;
                        af->ins_va = ins_va; af->next_va = next_va; af->smc_va = (uint64_t)di->imm;
                        if (has_una) {
                            DynColdFixup *uf = &colds[ncold++];
                            __builtin_memset(uf, 0, sizeof(*uf));
                            uf->kind = 10; uf->jcc_off = j_una;
                        }
                    } else if (di->op == DOP_CMPXCHG) {
                        em_get_gr(&eb, HR_RAX, 0, w, 0);
                        em_get_gr(&eb, HR_RDX, di->dst, w, 0);
                        em_alu_rr(&eb, w, 7, HR_RAX, HR_RDX);
                        em_save_flags_arith(&eb);
                        eb_u8(&eb, 0xF7); em_mem_disp(&eb, 0, HR_RBP, AOT_OFF_ST_RFLAGS); eb_u32(&eb, RFL_ZF);
                        uint32_t jne = em_jcc_rel8(&eb, 4);
                        em_get_gr(&eb, HR_RCX, di->src, w, 0);
                        em_put_gr(&eb, di->dst, HR_RCX, w, 0);
                        uint32_t je = em_jmp_rel8(&eb);
                        eb_patch_rel8_here(&eb, jne);
                        em_put_gr(&eb, 0, HR_RDX, w, 0);
                        eb_patch_rel8_here(&eb, je);
                    } else {
                        em_get_gr(&eb, HR_RDX, di->dst, w, 0);
                        em_get_gr(&eb, HR_R9, di->src, w, 0);
                        em_mov64_rr(&eb, HR_R8, HR_RDX);
                        em_alu_rr(&eb, w, 0, HR_RDX, HR_R9);
                        em_save_flags_arith(&eb);
                        em_put_gr(&eb, di->dst, HR_RDX, w, 0);
                        if (di->dst != di->src) em_put_gr(&eb, di->src, HR_R8, w, 0);
                    }
                    break;
                }
                case DOP_REP_MOVS:
                case DOP_REP_STOS: {
                    vc_flush_all(&eb, &vc); UPDATE_VC_PRE();
                    /* Strictly checked fast path: zero-count skip + DF=0 + bounded Slab-0 page-chunked
                     * write_tlb/read_tlb ERMS stub (handles arbitrarily large RCX across slices with zero C calls!);
                     * DF=1, TLB miss, code-page write (SMC), or page-straddling element fall back cleanly to
                     * out-of-line DYN_H_AUX (Phase 4 kind 22). */
                    if (ncold + 3 >= DYN_MAX_COLD) goto fail_emit;
                    em_test_rr(&eb, 8, HR_R11, HR_R11);
                    uint32_t j_zero = em_jcc_rel8(&eb, 4); /* jz rep_done */
                    eb_u8(&eb, 0xF7); em_mem_disp(&eb, 0, HR_RBP, AOT_OFF_ST_RFLAGS); eb_u32(&eb, RFL_DF);
                    uint32_t j_df = em_jcc_rel32(&eb, 5); /* jnz cold_rep_0 */
#if defined(CHRIX_ARCHITECTURAL_STEPS) && CHRIX_ARCHITECTURAL_STEPS
                    /* Architectural retirement: REP retires as 1 instruction ONLY upon RCX==0.
                     * Bound each ERMS burst to 65536 elements (~3 us on host) so timer/IRQ/pause
                     * preemption stays responsive without charging iteration fuel as steps. */
                    em_mov_ri32(&eb, HR_RAX, 65536u);
                    int wk = (w == 1) ? 0 : (w == 2) ? 1 : (w == 4) ? 2 : 3;
                    em_call_slab0(&eb, (di->op == DOP_REP_MOVS) ? ds->rep_movs_fast[wk] : ds->rep_stos_fast[wk]);
                    em_test_rr(&eb, 8, HR_R11, HR_R11);
                    uint32_t j_part = em_jcc_rel32(&eb, 5);  /* jnz cold_rep_not_done */
                    /* Completed (RCX==0): trace charges exactly 1 architectural step for this insn! */
                    eb_patch_rel8_here(&eb, j_zero);
                    uint8_t aop = (di->op == DOP_REP_MOVS) ? DYN_AUX_REP_MOVS : DYN_AUX_REP_STOS;
                    DynColdFixup *rf = &colds[ncold++];
                    __builtin_memset(rf, 0, sizeof(*rf));
                    rf->kind = 22; rf->w = (uint8_t)w; rf->flags = aop;
                    rf->steps_pre = idx; rf->jcc_off = j_part; rf->resume_off = eb.pos;
                    rf->ins_va = (uint64_t)di->off; rf->next_va = (uint64_t)di->end;
                    DynColdFixup *jf = &colds[ncold++];
                    __builtin_memset(jf, 0, sizeof(*jf));
                    jf->kind = 10; jf->jcc_off = j_df;
#else
                    em_mov64_rr(&eb, HR_RAX, HR_REM);
                    if (idx) em_alu_ri(&eb, 1, 5, HR_RAX, (int32_t)idx);
                    em_test_rr(&eb, 8, HR_RAX, HR_RAX);
                    uint32_t j_bud1 = em_jcc_rel32(&eb, 14); /* jle cold_rep_0 */
                    int wk = (w == 1) ? 0 : (w == 2) ? 1 : (w == 4) ? 2 : 3;
                    em_call_slab0(&eb, (di->op == DOP_REP_MOVS) ? ds->rep_movs_fast[wk] : ds->rep_stos_fast[wk]);
                    em_test_rr(&eb, 8, HR_R11, HR_R11);
                    uint32_t j_part = em_jcc_rel32(&eb, 5);  /* jnz cold_rep_not_done */
                    /* All orig_cnt >= 1 iterations finished cleanly: charge (done - 1) extra steps */
                    em_alu_ri(&eb, 1, 5, HR_RAX, 1);
                    em_alu_rr(&eb, 8, 5, HR_REM, HR_RAX);
                    eb_patch_rel8_here(&eb, j_zero);
                    uint8_t aop = (di->op == DOP_REP_MOVS) ? DYN_AUX_REP_MOVS : DYN_AUX_REP_STOS;
                    DynColdFixup *rf = &colds[ncold++];
                    __builtin_memset(rf, 0, sizeof(*rf));
                    rf->kind = 22; rf->w = (uint8_t)w; rf->flags = aop;
                    rf->steps_pre = idx; rf->jcc_off = j_part; rf->resume_off = eb.pos;
                    rf->ins_va = (uint64_t)di->off; rf->next_va = (uint64_t)di->end;
                    uint32_t j0s[2] = { j_df, j_bud1 };
                    for (int ji = 0; ji < 2; ji++) {
                        DynColdFixup *jf = &colds[ncold++];
                        __builtin_memset(jf, 0, sizeof(*jf));
                        jf->kind = 10; jf->jcc_off = j0s[ji];
                    }
#endif
                    break;
                }
                case DOP_SSE_MOV: {
                    if (vc.vex256_dirty) { vc_flush_all(&eb, &vc); UPDATE_VC_PRE(); }
                    int sk = di->sub;
                    int32_t xoff_d = (int32_t)(offsetof(AotState, xmm) + (size_t)di->dst * 16u);
                    int32_t xoff_s = (int32_t)(offsetof(AotState, xmm) + (size_t)di->src * 16u);
                    if (sk == 0 || sk == 2) { /* 16B load */
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, HR_R8);
                            if (!dyn_emit_read16(&eb, colds, &ncold, ins_va, idx, sk == 2, di->dst)) goto fail_emit;
                            int hd = vc_write_sse(&eb, &vc, di->dst, 0);
                            em_sse_rr(&eb, 0x66u, 0u, 0x6Fu, hd, 0, 0, 0);
                        } else {
                            int hs = vc_read_xmm(&eb, &vc, di->src, 0);
                            int hd = vc_write_sse(&eb, &vc, di->dst, 0);
                            if (hd != hs) em_sse_rr(&eb, 0x66u, 0u, 0x6Fu, hd, hs, 0, 0);
                        }
                    } else if (sk == 1 || sk == 3) { /* 16B store */
                        if (di->flags & DF_MEM) {
                            vc_copy_to_scratch_xmm(&eb, &vc, di->src, 0, 0);
                            dyn_emit_ea(&eb, di, HR_R8);
                            if (!dyn_emit_write16(&eb, colds, &ncold, ins_va, next_va, idx, sk == 3, di->src)) goto fail_emit;
                        } else {
                            int hs = vc_read_xmm(&eb, &vc, di->src, 0);
                            int hd = vc_write_sse(&eb, &vc, di->dst, 0);
                            if (hd != hs) em_sse_rr(&eb, 0x66u, 0u, 0x6Fu, hd, hs, 0, 0);
                        }
                    } else if (sk == 4 || sk == 10) { /* 4=MOVSD ld, 10=MOVQ ld (zeroes hi64 on reg-reg too) */
                        if (!(di->flags & DF_MEM)) vc_flush_reg(&eb, &vc, di->src);
                        vc_evict_reg(&eb, &vc, di->dst);
                        UPDATE_VC_PRE();
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, HR_R8);
                            if (!dyn_emit_read(&eb, colds, &ncold, 8, ins_va, idx)) goto fail_emit;
                            em_st64(&eb, HR_RBP, xoff_d, HR_RAX);
                            em_mov_ri64(&eb, HR_RCX, 0);
                            em_st64(&eb, HR_RBP, xoff_d + 8, HR_RCX);
                        } else {
                            em_ld64(&eb, HR_RAX, HR_RBP, xoff_s);
                            em_st64(&eb, HR_RBP, xoff_d, HR_RAX);
                            if (sk == 10) { em_mov_ri64(&eb, HR_RCX, 0); em_st64(&eb, HR_RBP, xoff_d + 8, HR_RCX); }
                        }
                        dyn_emit_mark_xmm_dirty(&eb);
                    } else if (sk == 5 || sk == 11) { /* 5=MOVSD st, 11=MOVQ st (zeroes hi64 on reg-reg too) */
                        vc_flush_reg(&eb, &vc, di->src);
                        if (!(di->flags & DF_MEM)) vc_evict_reg(&eb, &vc, di->dst);
                        UPDATE_VC_PRE();
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, HR_R8);
                            em_ld64(&eb, HR_R9, HR_RBP, xoff_s);
                            if (!dyn_emit_write(&eb, colds, &ncold, 8, ins_va, next_va, idx, 0, next_va)) goto fail_emit;
                        } else {
                            em_ld64(&eb, HR_RAX, HR_RBP, xoff_s);
                            em_st64(&eb, HR_RBP, xoff_d, HR_RAX);
                            if (sk == 11) { em_mov_ri64(&eb, HR_RCX, 0); em_st64(&eb, HR_RBP, xoff_d + 8, HR_RCX); }
                            dyn_emit_mark_xmm_dirty(&eb);
                        }
                    } else if (sk == 6) { /* MOVSS ld */
                        if (!(di->flags & DF_MEM)) vc_flush_reg(&eb, &vc, di->src);
                        vc_evict_reg(&eb, &vc, di->dst);
                        UPDATE_VC_PRE();
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, HR_R8);
                            if (!dyn_emit_read(&eb, colds, &ncold, 4, ins_va, idx)) goto fail_emit;
                            em_st64(&eb, HR_RBP, xoff_d, HR_RAX);
                            em_mov_ri64(&eb, HR_RCX, 0);
                            em_st64(&eb, HR_RBP, xoff_d + 8, HR_RCX);
                        } else {
                            em_ld32(&eb, HR_RAX, HR_RBP, xoff_s);
                            em_st32(&eb, HR_RBP, xoff_d, HR_RAX);
                        }
                        dyn_emit_mark_xmm_dirty(&eb);
                    } else if (sk == 7) { /* MOVSS st */
                        vc_flush_reg(&eb, &vc, di->src);
                        if (!(di->flags & DF_MEM)) vc_evict_reg(&eb, &vc, di->dst);
                        UPDATE_VC_PRE();
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, HR_R8);
                            em_ld32(&eb, HR_R9, HR_RBP, xoff_s);
                            if (!dyn_emit_write(&eb, colds, &ncold, 4, ins_va, next_va, idx, 0, next_va)) goto fail_emit;
                        } else {
                            em_ld32(&eb, HR_RAX, HR_RBP, xoff_s);
                            em_st32(&eb, HR_RBP, xoff_d, HR_RAX);
                            dyn_emit_mark_xmm_dirty(&eb);
                        }
                    } else if (sk == 8) { /* MOVD/Q xmm, r/m */
                        vc_evict_reg(&eb, &vc, di->dst);
                        UPDATE_VC_PRE();
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, HR_R8);
                            if (!dyn_emit_read(&eb, colds, &ncold, w, ins_va, idx)) goto fail_emit;
                        } else {
                            em_get_gr(&eb, HR_RAX, di->src, w, 0);
                        }
                        em_st64(&eb, HR_RBP, xoff_d, HR_RAX);
                        em_mov_ri64(&eb, HR_RCX, 0);
                        em_st64(&eb, HR_RBP, xoff_d + 8, HR_RCX);
                        dyn_emit_mark_xmm_dirty(&eb);
                    } else { /* sk == 9: MOVD/Q r/m, xmm */
                        vc_flush_reg(&eb, &vc, di->src);
                        UPDATE_VC_PRE();
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, HR_R8);
                            if (w == 8) em_ld64(&eb, HR_R9, HR_RBP, xoff_s);
                            else em_ld32(&eb, HR_R9, HR_RBP, xoff_s);
                            if (!dyn_emit_write(&eb, colds, &ncold, w, ins_va, next_va, idx, 0, next_va)) goto fail_emit;
                        } else {
                            if (w == 8) em_ld64(&eb, HR_RAX, HR_RBP, xoff_s);
                            else em_ld32(&eb, HR_RAX, HR_RBP, xoff_s);
                            em_put_gr(&eb, di->dst, HR_RAX, w, 0);
                        }
                    }
                    break;
                }
                case DOP_SSE_LOGIC: {
                    if (vc.vex256_dirty) { vc_flush_all(&eb, &vc); UPDATE_VC_PRE(); }
                    uint8_t lop = (di->sub == 0) ? 0xDBu : (di->sub == 1) ? 0xDFu : (di->sub == 2) ? 0xEBu : 0xEFu;
                    if (!(di->flags & DF_MEM) && di->sub == 3u && di->dst == di->src) {
                        int hd = vc_write_sse(&eb, &vc, di->dst, 0);
                        em_sse_rr(&eb, 0x66u, 0u, 0xEFu, hd, hd, 0, 0);
                    } else {
                        int hs;
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, HR_R8);
                            if (!dyn_emit_read16(&eb, colds, &ncold, ins_va, idx, 1, di->src)) goto fail_emit;
                            hs = 0;
                        } else {
                            hs = vc_read_xmm(&eb, &vc, di->src, 0);
                        }
                        int hd = vc_write_sse(&eb, &vc, di->dst, 1);
                        em_sse_rr(&eb, 0x66u, 0u, lop, hd, hs, 0, 0);
                    }
                    break;
                }
                case DOP_SSE_SCALAR: {
                    vc_flush_all(&eb, &vc); UPDATE_VC_PRE();
                    if (ncold + 2 >= DYN_MAX_COLD) goto fail_emit;
                    dyn_emit_mxcsr_guard(&eb, colds, &ncold, ins_va, idx);
                    int is_sd = (di->sub & 0x100u) != 0;
                    uint8_t fop = (uint8_t)(di->sub & 0xFFu);
                    int32_t xoff_d = (int32_t)(offsetof(AotState, xmm) + (size_t)di->dst * 16u);
                    if (di->flags & DF_MEM) {
                        dyn_emit_ea(&eb, di, HR_R8);
                        if (!dyn_emit_read(&eb, colds, &ncold, is_sd ? 8 : 4, ins_va, idx)) goto fail_emit;
                        /* movq xmm0, rax */
                        eb_u8(&eb, 0x66); eb_u8(&eb, 0x48); eb_u8(&eb, 0x0F); eb_u8(&eb, 0x6E); eb_u8(&eb, 0xC0);
                    } else {
                        int32_t xoff_s = (int32_t)(offsetof(AotState, xmm) + (size_t)di->src * 16u);
                        em_movdqu_ld(&eb, 0, HR_RBP, xoff_s);
                    }
                    em_movdqu_ld(&eb, 1, HR_RBP, xoff_d);
                    /* F2/F3 0F fop C8 -> op xmm1, xmm0 */
                    eb_u8(&eb, is_sd ? 0xF2u : 0xF3u); eb_u8(&eb, 0x0F); eb_u8(&eb, fop); eb_u8(&eb, 0xC8);
                    if (is_sd) {
                        /* movq rax, xmm1; mov [rbp+xoff_d], rax (preserves upper 64 bits!) */
                        eb_u8(&eb, 0x66); eb_u8(&eb, 0x48); eb_u8(&eb, 0x0F); eb_u8(&eb, 0x7E); eb_u8(&eb, 0xC8);
                        em_st64(&eb, HR_RBP, xoff_d, HR_RAX);
                    } else {
                        /* movd eax, xmm1; mov [rbp+xoff_d], eax (preserves upper 96 bits!) */
                        eb_u8(&eb, 0x66); eb_u8(&eb, 0x0F); eb_u8(&eb, 0x7E); eb_u8(&eb, 0xC8);
                        em_st32(&eb, HR_RBP, xoff_d, HR_RAX);
                    }
                    dyn_emit_mark_xmm_dirty(&eb);
                    break;
                }
                case DOP_SSE_UCOMI: {
                    vc_flush_all(&eb, &vc); UPDATE_VC_PRE();
                    if (ncold + 3 >= DYN_MAX_COLD) goto fail_emit;
                    dyn_emit_mxcsr_guard(&eb, colds, &ncold, ins_va, idx);
                    int is_sd = (di->sub & 2u) != 0;
                    int32_t xoff_d = (int32_t)(offsetof(AotState, xmm) + (size_t)di->dst * 16u);
                    if (di->flags & DF_MEM) {
                        dyn_emit_ea(&eb, di, HR_R8);
                        if (!dyn_emit_read(&eb, colds, &ncold, is_sd ? 8 : 4, ins_va, idx)) goto fail_emit;
                        eb_u8(&eb, 0x66); eb_u8(&eb, 0x48); eb_u8(&eb, 0x0F); eb_u8(&eb, 0x6E); eb_u8(&eb, 0xC0); /* movq xmm0, rax */
                    } else {
                        int32_t xoff_s = (int32_t)(offsetof(AotState, xmm) + (size_t)di->src * 16u);
                        em_movdqu_ld(&eb, 0, HR_RBP, xoff_s);
                    }
                    em_movdqu_ld(&eb, 1, HR_RBP, xoff_d);
                    if (is_sd) eb_u8(&eb, 0x66);
                    eb_u8(&eb, 0x0F); eb_u8(&eb, 0x2E); eb_u8(&eb, 0xC8); /* ucomisd/ss xmm1, xmm0 */
                    eb_u8(&eb, 0x9F);                                     /* lahf */
                    eb_u8(&eb, 0x0F); eb_u8(&eb, 0xB6); eb_u8(&eb, 0xC4); /* movzx eax, ah */
                    em_alu_ri(&eb, 0, 4, HR_RAX, 0x45);                   /* ZF | PF | CF */
                    em_update_rflags(&eb, 0x8D5u, HR_RAX);
                    break;
                }
                case DOP_SSE_CVT: {
                    vc_flush_all(&eb, &vc); UPDATE_VC_PRE();
                    if (ncold + 2 >= DYN_MAX_COLD) goto fail_emit;
                    dyn_emit_mxcsr_guard(&eb, colds, &ncold, ins_va, idx);
                    int sk = di->sub;
                    if (sk == 0 || sk == 1) { /* CVTSI2SD / CVTSI2SS */
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, HR_R8);
                            if (!dyn_emit_read(&eb, colds, &ncold, w, ins_va, idx)) goto fail_emit;
                        } else {
                            em_get_gr(&eb, HR_RAX, di->src, w, 0);
                        }
                        int32_t xoff_d = (int32_t)(offsetof(AotState, xmm) + (size_t)di->dst * 16u);
                        /* F2/F3 [48] 0F 2A C0 -> cvtsi2sd/ss xmm0, rax/eax */
                        eb_u8(&eb, sk == 0 ? 0xF2u : 0xF3u);
                        if (w == 8) eb_u8(&eb, 0x48);
                        eb_u8(&eb, 0x0F); eb_u8(&eb, 0x2A); eb_u8(&eb, 0xC0);
                        if (sk == 0) {
                            eb_u8(&eb, 0x66); eb_u8(&eb, 0x48); eb_u8(&eb, 0x0F); eb_u8(&eb, 0x7E); eb_u8(&eb, 0xC0);
                            em_st64(&eb, HR_RBP, xoff_d, HR_RAX);
                        } else {
                            eb_u8(&eb, 0x66); eb_u8(&eb, 0x0F); eb_u8(&eb, 0x7E); eb_u8(&eb, 0xC0);
                            em_st32(&eb, HR_RBP, xoff_d, HR_RAX);
                        }
                        dyn_emit_mark_xmm_dirty(&eb);
                    } else if (sk == 2 || sk == 3 || sk == 6 || sk == 7) { /* CVTT/CVT SD/SS -> SI */
                        int is_sd = (sk == 2 || sk == 6);
                        uint8_t cop = (sk == 2 || sk == 3) ? 0x2Cu : 0x2Du;
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, HR_R8);
                            if (!dyn_emit_read(&eb, colds, &ncold, is_sd ? 8 : 4, ins_va, idx)) goto fail_emit;
                            eb_u8(&eb, 0x66); eb_u8(&eb, 0x48); eb_u8(&eb, 0x0F); eb_u8(&eb, 0x6E); eb_u8(&eb, 0xC0);
                        } else {
                            int32_t xoff_s = (int32_t)(offsetof(AotState, xmm) + (size_t)di->src * 16u);
                            em_movdqu_ld(&eb, 0, HR_RBP, xoff_s);
                        }
                        eb_u8(&eb, is_sd ? 0xF2u : 0xF3u);
                        if (w == 8) eb_u8(&eb, 0x48);
                        eb_u8(&eb, 0x0F); eb_u8(&eb, cop); eb_u8(&eb, 0xC0); /* cvtt/cvt sd/ss2si rax/eax, xmm0 */
                        em_put_gr(&eb, di->dst, HR_RAX, w, 0);
                    } else { /* sk==4 CVTSD2SS, sk==5 CVTSS2SD */
                        int sd2ss = (sk == 4);
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, HR_R8);
                            if (!dyn_emit_read(&eb, colds, &ncold, sd2ss ? 8 : 4, ins_va, idx)) goto fail_emit;
                            eb_u8(&eb, 0x66); eb_u8(&eb, 0x48); eb_u8(&eb, 0x0F); eb_u8(&eb, 0x6E); eb_u8(&eb, 0xC0);
                        } else {
                            int32_t xoff_s = (int32_t)(offsetof(AotState, xmm) + (size_t)di->src * 16u);
                            em_movdqu_ld(&eb, 0, HR_RBP, xoff_s);
                        }
                        int32_t xoff_d = (int32_t)(offsetof(AotState, xmm) + (size_t)di->dst * 16u);
                        eb_u8(&eb, sd2ss ? 0xF2u : 0xF3u); eb_u8(&eb, 0x0F); eb_u8(&eb, 0x5A); eb_u8(&eb, 0xC0);
                        if (sd2ss) {
                            eb_u8(&eb, 0x66); eb_u8(&eb, 0x0F); eb_u8(&eb, 0x7E); eb_u8(&eb, 0xC0);
                            em_st32(&eb, HR_RBP, xoff_d, HR_RAX);
                        } else {
                            eb_u8(&eb, 0x66); eb_u8(&eb, 0x48); eb_u8(&eb, 0x0F); eb_u8(&eb, 0x7E); eb_u8(&eb, 0xC0);
                            em_st64(&eb, HR_RBP, xoff_d, HR_RAX);
                        }
                        dyn_emit_mark_xmm_dirty(&eb);
                    }
                    break;
                }
                case DOP_SSE_MOVMSK: {
                    vc_flush_all(&eb, &vc); UPDATE_VC_PRE();
                    int32_t xoff_s = (int32_t)(offsetof(AotState, xmm) + (size_t)di->src * 16u);
                    em_movdqu_ld(&eb, 0, HR_RBP, xoff_s);
                    if (di->sub == 0) { eb_u8(&eb, 0x66); eb_u8(&eb, 0x0F); eb_u8(&eb, 0xD7); eb_u8(&eb, 0xC0); }
                    else if (di->sub == 1) { eb_u8(&eb, 0x0F); eb_u8(&eb, 0x50); eb_u8(&eb, 0xC0); }
                    else { eb_u8(&eb, 0x66); eb_u8(&eb, 0x0F); eb_u8(&eb, 0x50); eb_u8(&eb, 0xC0); }
                    em_put_gr(&eb, di->dst, HR_RAX, 4, 0);
                    break;
                }
                case DOP_SSE_HALF: {
                    vc_flush_all(&eb, &vc); UPDATE_VC_PRE();
                    int32_t xoff_d = (int32_t)(offsetof(AotState, xmm) + (size_t)di->dst * 16u);
                    int32_t xoff_s = (int32_t)(offsetof(AotState, xmm) + (size_t)di->src * 16u);
                    if (di->sub == 0u) { /* 0F 12: MOVLPS/LPD ld or MOVHLPS reg */
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, HR_R8);
                            if (!dyn_emit_read(&eb, colds, &ncold, 8, ins_va, idx)) goto fail_emit;
                            em_st64(&eb, HR_RBP, xoff_d, HR_RAX);
                        } else {
                            em_ld64(&eb, HR_RAX, HR_RBP, xoff_s + 8);
                            em_st64(&eb, HR_RBP, xoff_d, HR_RAX);
                        }
                        dyn_emit_mark_xmm_dirty(&eb);
                    } else if (di->sub == 1u) { /* 0F 13: MOVLPS/LPD st */
                        dyn_emit_ea(&eb, di, HR_R8);
                        em_ld64(&eb, HR_R9, HR_RBP, xoff_s);
                        if (!dyn_emit_write(&eb, colds, &ncold, 8, ins_va, next_va, idx, 0, next_va)) goto fail_emit;
                    } else if (di->sub == 2u) { /* 0F 16: MOVHPS/HPD ld or MOVLHPS reg */
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, HR_R8);
                            if (!dyn_emit_read(&eb, colds, &ncold, 8, ins_va, idx)) goto fail_emit;
                            em_st64(&eb, HR_RBP, xoff_d + 8, HR_RAX);
                        } else {
                            em_ld64(&eb, HR_RAX, HR_RBP, xoff_s);
                            em_st64(&eb, HR_RBP, xoff_d + 8, HR_RAX);
                        }
                        dyn_emit_mark_xmm_dirty(&eb);
                    } else if (di->sub == 3u) { /* 0F 17: MOVHPS/HPD st */
                        dyn_emit_ea(&eb, di, HR_R8);
                        em_ld64(&eb, HR_R9, HR_RBP, xoff_s + 8);
                        if (!dyn_emit_write(&eb, colds, &ncold, 8, ins_va, next_va, idx, 0, next_va)) goto fail_emit;
                    } else if (di->sub == 4u) { /* F2 0F 12: MOVDDUP xmm, xmm/m64 */
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, HR_R8);
                            if (!dyn_emit_read(&eb, colds, &ncold, 8, ins_va, idx)) goto fail_emit;
                        } else {
                            em_ld64(&eb, HR_RAX, HR_RBP, xoff_s);
                        }
                        em_st64(&eb, HR_RBP, xoff_d, HR_RAX);
                        em_st64(&eb, HR_RBP, xoff_d + 8, HR_RAX);
                        dyn_emit_mark_xmm_dirty(&eb);
                    } else { /* sub 5=MOVSLDUP (F3 0F 12), sub 6=MOVSHDUP (F3 0F 16) */
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, HR_R8);
                            if (!dyn_emit_read16(&eb, colds, &ncold, ins_va, idx, 0, di->dst)) goto fail_emit;
                        } else {
                            em_movdqu_ld(&eb, 0, HR_RBP, xoff_s);
                        }
                        eb_u8(&eb, 0xF3); eb_u8(&eb, 0x0F); eb_u8(&eb, di->sub == 5u ? 0x12u : 0x16u); eb_u8(&eb, 0xC0);
                        em_movdqu_st(&eb, HR_RBP, xoff_d, 0);
                        dyn_emit_mark_xmm_dirty(&eb);
                    }
                    break;
                }
                case DOP_SHA_AES: {
                    if (vc.vex256_dirty) { vc_flush_all(&eb, &vc); UPDATE_VC_PRE(); }
                    int is_mem = (di->flags & DF_MEM) != 0;
                    if (di->sub & 0x100u) {
                        /* Fast inline cached hardware AES-NI, PCLMULQDQ & AESKEYGENASSIST (zero C call!) */
                        uint32_t ak = di->sub & 0xFFu;
                        int hs;
                        if (is_mem) {
                            dyn_emit_ea(&eb, di, HR_R8);
                            if (!dyn_emit_read16(&eb, colds, &ncold, ins_va, idx, 1, di->dst)) goto fail_emit;
                            hs = 0;
                        } else {
                            hs = vc_read_xmm(&eb, &vc, di->src, 0);
                        }
                        if (ak == 6u) { /* AESKEYGENASSIST (66 0F 3A DF /r imm8) */
                            int hd = vc_write_sse(&eb, &vc, di->dst, 0);
                            em_sse_rr(&eb, 0x66u, 0x3Au, 0xDFu, hd, hs, 1, (uint8_t)di->imm);
                        } else {
                            int hd = vc_write_sse(&eb, &vc, di->dst, ak != 0u);
                            if (ak == 5u) { /* PCLMULQDQ (66 0F 3A 44 /r imm8) */
                                em_sse_rr(&eb, 0x66u, 0x3Au, 0x44u, hd, hs, 1, (uint8_t)di->imm);
                            } else { /* AESIMC/AESENC/AESENCLAST/AESDEC/AESDECLAST (66 0F 38 DB..DF /r) */
                                em_sse_rr(&eb, 0x66u, 0x38u, (uint8_t)(0xDBu + ak), hd, hs, 0, 0);
                            }
                        }
                        break;
                    }
                    if (g_host_has_shani) {
                        /* Fast inline cached hardware SHA-NI (zero memory round-trip, zero xmm_dirty spam!) */
                        int hs, hd;
                        if (is_mem) {
                            dyn_emit_ea(&eb, di, HR_R8);
                            if (!dyn_emit_read16(&eb, colds, &ncold, ins_va, idx, 1, di->dst)) goto fail_emit;
                            hd = vc_write_sse(&eb, &vc, di->dst, 1); /* preserves xmm0 even on dirty==3 eviction! */
                            if (di->sub == 3u) { em_sse_rr(&eb, 0x66u, 0u, 0x6Fu, 1, 0, 0, 0); hs = 1; }
                            else hs = 0;
                        } else {
                            hs = vc_read_xmm(&eb, &vc, di->src, 0);
                            hd = vc_write_sse(&eb, &vc, di->dst, 1);
                        }
                        if (di->sub == 3u) vc_copy_to_scratch_xmm(&eb, &vc, 0, 0, 0); /* implicit XMM0 for SHA256RNDS2 */
                        if (di->sub == 6u) { /* SHA1RNDS4 (0F 3A CC /r imm8) */
                            em_sse_rr(&eb, 0u, 0x3Au, 0xCCu, hd, hs, 1, (uint8_t)di->imm);
                        } else { /* 0F 38 C8..CD /r */
                            em_sse_rr(&eb, 0u, 0x38u, (uint8_t)(0xC8u + di->sub), hd, hs, 0, 0);
                        }
                        break;
                    }
                    vc_flush_all(&eb, &vc); vc.mxcsr_ok = 0u; UPDATE_VC_PRE();
                    if (is_mem) dyn_emit_ea(&eb, di, HR_R9);
                    else em_mov_ri32(&eb, HR_R9, 0u);
                    em_mov64_rr(&eb, HR_RCX, HR_RBP);
                    em_lea64(&eb, HR_RDX, HR_RBX, -AOT_CTX_RBX_BIAS);
                    uint64_t pk = (uint64_t)DYN_AUX_SHA | (((uint64_t)di->sub & 0xFFu) << 8) | ((uint64_t)is_mem << 16) |
                                  ((uint64_t)di->dst << 24) | ((uint64_t)di->src << 32) | (((uint64_t)di->imm & 0xFFu) << 40);
                    em_mov_ri64(&eb, HR_R8, pk);
                    em_save_vol_pinned(&eb);
                    em_call_helper(&eb, DYN_H_AUX);
                    em_load_vol_pinned(&eb);
                    em_test_rr(&eb, 4, HR_RAX, HR_RAX);
                    uint32_t jerr = em_jcc_rel32(&eb, 5);
                    if (ncold >= DYN_MAX_COLD) goto fail_emit;
                    DynColdFixup *sf = &colds[ncold++];
                    __builtin_memset(sf, 0, sizeof(*sf));
                    sf->kind = 8; sf->steps_pre = idx; sf->steps_post = (uint16_t)(idx + 1u);
                    sf->jcc_off = jerr; sf->ins_va = ins_va; sf->smc_va = next_va;
                    break;
                }
                case DOP_SSE_PCMPSTR: {
                    vc_flush_all(&eb, &vc); UPDATE_VC_PRE();
                    /* SSE4.2 string compares permit unaligned m128, including the
                     * last search window at end-16. Keep split-page fault probing. */
                    if (di->flags & DF_MEM) {
                        dyn_emit_ea(&eb, di, HR_R8);
                        if (!dyn_emit_read16(&eb, colds, &ncold, ins_va, idx, 0, di->dst)) goto fail_emit;
                    } else {
                        em_movdqu_ld(&eb, 0, HR_RBP, (int32_t)(offsetof(AotState, xmm) + (size_t)di->src * 16u));
                    }
                    em_movdqu_ld(&eb, 1, HR_RBP, (int32_t)(offsetof(AotState, xmm) + (size_t)di->dst * 16u));
                    if (di->sub <= 1u) {
                        em_get_gr(&eb, HR_RAX, 0, w, 0);
                        em_get_gr(&eb, HR_RDX, 2, w, 0);
                    }
                    eb_u8(&eb, 0x66);
                    if (di->sub <= 1u && w == 8) eb_u8(&eb, 0x48);
                    eb_u8(&eb, 0x0F); eb_u8(&eb, 0x3A); eb_u8(&eb, (uint8_t)(0x60u + di->sub)); eb_u8(&eb, 0xC8); eb_u8(&eb, (uint8_t)di->imm);
                    if (di->sub & 1u) {
                        /* PCMP*STRI writes ECX (zero-extended 64b); em_put_gr emits pure MOV -> preserves flags! */
                        em_put_gr(&eb, 1, HR_RCX, 8, 0);
                        if (!dead) em_save_flags_arith(&eb);
                    } else {
                        /* PCMP*STRM writes XMM0; movdqu preserves flags; save flags BEFORE mark_xmm_dirty! */
                        em_movdqu_st(&eb, HR_RBP, (int32_t)offsetof(AotState, xmm), 0);
                        if (!dead) em_save_flags_arith(&eb);
                        dyn_emit_mark_xmm_dirty(&eb);
                    }
                    break;
                }
                case DOP_MXCSR: {
                    dyn_emit_ea(&eb, di, HR_R8);
                    if (di->sub == 3u) { /* STMXCSR m32 */
                        em_ld32(&eb, HR_R9, HR_RBP, (int32_t)offsetof(AotState, mxcsr));
                        if (!dyn_emit_write(&eb, colds, &ncold, 4, ins_va, next_va, idx, 0, next_va)) goto fail_emit;
                    } else { /* LDMXCSR m32: check reserved bits (~0xFFFF) -> exact #GP via C# fallback */
                        if (!dyn_emit_read(&eb, colds, &ncold, 4, ins_va, idx)) goto fail_emit;
                        em_test32_ri(&eb, HR_RAX, ~0xFFFFu);
                        uint32_t jbad = em_jcc_rel32(&eb, 5);
                        if (ncold >= DYN_MAX_COLD) goto fail_emit;
                        DynColdFixup *mf = &colds[ncold++];
                        __builtin_memset(mf, 0, sizeof(*mf));
                        mf->kind = 4; mf->w = AOT_EXIT_FALLBACK; mf->steps_pre = idx; mf->jcc_off = jbad; mf->ins_va = ins_va;
                        em_st32(&eb, HR_RBP, (int32_t)offsetof(AotState, mxcsr), HR_RAX);
                        vc.mxcsr_ok = 0u;
                    }
                    break;
                }
                case DOP_SSE_EXTR_INSR: {
                    vc_flush_all(&eb, &vc); UPDATE_VC_PRE();
                    int is_mem = (di->flags & DF_MEM) != 0;
                    if (di->sub == 0u || di->sub == 5u || di->sub == 6u) { /* PINSRW / PINSRB / PINSRD/Q */
                        int rw = (di->sub == 0u) ? (is_mem ? 2 : 4) : (di->sub == 5u) ? (is_mem ? 1 : 4) : w;
                        if (is_mem) { dyn_emit_ea(&eb, di, HR_R8); if (!dyn_emit_read(&eb, colds, &ncold, rw, ins_va, idx)) goto fail_emit; }
                        else em_get_gr(&eb, HR_RAX, di->src, rw, 0);
                        int32_t xoff_d = (int32_t)(offsetof(AotState, xmm) + (size_t)di->dst * 16u);
                        em_movdqu_ld(&eb, 0, HR_RBP, xoff_d);
                        eb_u8(&eb, 0x66);
                        if (di->sub == 6u && w == 8) eb_u8(&eb, 0x48);
                        eb_u8(&eb, 0x0F);
                        if (di->sub == 0u) { eb_u8(&eb, 0xC4); }
                        else { eb_u8(&eb, 0x3A); eb_u8(&eb, di->sub == 5u ? 0x20u : 0x22u); }
                        eb_u8(&eb, 0xC0); eb_u8(&eb, (uint8_t)di->imm);
                        em_movdqu_st(&eb, HR_RBP, xoff_d, 0);
                        dyn_emit_mark_xmm_dirty(&eb);
                    } else { /* PEXTRW(C5), PEXTRB(3A14), PEXTRW(3A15), PEXTRD/Q(3A16) */
                        int32_t xoff_s = (int32_t)(offsetof(AotState, xmm) + (size_t)di->src * 16u);
                        em_movdqu_ld(&eb, 0, HR_RBP, xoff_s);
                        eb_u8(&eb, 0x66);
                        if (di->sub == 4u && w == 8) eb_u8(&eb, 0x48);
                        eb_u8(&eb, 0x0F);
                        if (di->sub == 1u) { eb_u8(&eb, 0xC5); }
                        else { eb_u8(&eb, 0x3A); eb_u8(&eb, di->sub == 2u ? 0x14u : (di->sub == 3u ? 0x15u : 0x16u)); }
                        eb_u8(&eb, 0xC0); eb_u8(&eb, (uint8_t)di->imm);
                        if (is_mem) {
                            int ww = (di->sub == 2u) ? 1 : (di->sub == 3u) ? 2 : w;
                            em_mov64_rr(&eb, HR_R9, HR_RAX);
                            dyn_emit_ea(&eb, di, HR_R8);
                            if (!dyn_emit_write(&eb, colds, &ncold, ww, ins_va, next_va, idx, 0, next_va)) goto fail_emit;
                        } else {
                            int gw = (di->sub == 4u) ? w : 8;
                            em_put_gr(&eb, di->dst, HR_RAX, gw, 0);
                        }
                    }
                    break;
                }
                case DOP_SSE_CMPFP: {
                    vc_flush_all(&eb, &vc); UPDATE_VC_PRE();
                    if (ncold + 3 >= DYN_MAX_COLD) goto fail_emit;
                    dyn_emit_mxcsr_guard(&eb, colds, &ncold, ins_va, idx);
                    int32_t xoff_d = (int32_t)(offsetof(AotState, xmm) + (size_t)di->dst * 16u);
                    if (di->flags & DF_MEM) {
                        dyn_emit_ea(&eb, di, HR_R8);
                        if (di->sub <= 1u) {
                            if (!dyn_emit_read16(&eb, colds, &ncold, ins_va, idx, 1, di->dst)) goto fail_emit;
                        } else {
                            if (!dyn_emit_read(&eb, colds, &ncold, di->sub == 3u ? 8 : 4, ins_va, idx)) goto fail_emit;
                            eb_u8(&eb, 0x66); eb_u8(&eb, 0x48); eb_u8(&eb, 0x0F); eb_u8(&eb, 0x6E); eb_u8(&eb, 0xC0);
                        }
                    } else {
                        em_movdqu_ld(&eb, 0, HR_RBP, (int32_t)(offsetof(AotState, xmm) + (size_t)di->src * 16u));
                    }
                    em_movdqu_ld(&eb, 1, HR_RBP, xoff_d);
                    if (di->sub == 1u) eb_u8(&eb, 0x66);
                    else if (di->sub == 2u) eb_u8(&eb, 0xF3);
                    else if (di->sub == 3u) eb_u8(&eb, 0xF2);
                    eb_u8(&eb, 0x0F); eb_u8(&eb, 0xC2); eb_u8(&eb, 0xC8); eb_u8(&eb, (uint8_t)di->imm);
                    em_movdqu_st(&eb, HR_RBP, xoff_d, 1);
                    dyn_emit_mark_xmm_dirty(&eb);
                    break;
                }
                case DOP_SSE_CVT2: {
                    vc_flush_all(&eb, &vc); UPDATE_VC_PRE();
                    if (ncold + 3 >= DYN_MAX_COLD) goto fail_emit;
                    dyn_emit_mxcsr_guard(&eb, colds, &ncold, ins_va, idx);
                    int32_t xoff_d = (int32_t)(offsetof(AotState, xmm) + (size_t)di->dst * 16u);
                    int is_m8 = (di->sub == 0u || di->sub == 7u);
                    if (di->flags & DF_MEM) {
                        dyn_emit_ea(&eb, di, HR_R8);
                        if (is_m8) {
                            if (!dyn_emit_read(&eb, colds, &ncold, 8, ins_va, idx)) goto fail_emit;
                            eb_u8(&eb, 0x66); eb_u8(&eb, 0x48); eb_u8(&eb, 0x0F); eb_u8(&eb, 0x6E); eb_u8(&eb, 0xC0);
                        } else {
                            if (!dyn_emit_read16(&eb, colds, &ncold, ins_va, idx, 1, di->dst)) goto fail_emit;
                        }
                    } else {
                        em_movdqu_ld(&eb, 0, HR_RBP, (int32_t)(offsetof(AotState, xmm) + (size_t)di->src * 16u));
                    }
                    if (di->sub == 1u || di->sub == 3u || di->sub == 5u) eb_u8(&eb, 0x66);
                    else if (di->sub == 4u || di->sub == 7u) eb_u8(&eb, 0xF3);
                    else if (di->sub == 6u) eb_u8(&eb, 0xF2);
                    eb_u8(&eb, 0x0F);
                    eb_u8(&eb, (di->sub <= 1u) ? 0x5Au : (di->sub <= 4u) ? 0x5Bu : 0xE6u);
                    eb_u8(&eb, 0xC0);
                    em_movdqu_st(&eb, HR_RBP, xoff_d, 0);
                    dyn_emit_mark_xmm_dirty(&eb);
                    break;
                }
                case DOP_SSE_ROUND: {
                    vc_flush_all(&eb, &vc); UPDATE_VC_PRE();
                    if (ncold + 3 >= DYN_MAX_COLD) goto fail_emit;
                    dyn_emit_mxcsr_guard(&eb, colds, &ncold, ins_va, idx);
                    int32_t xoff_d = (int32_t)(offsetof(AotState, xmm) + (size_t)di->dst * 16u);
                    if (di->flags & DF_MEM) {
                        dyn_emit_ea(&eb, di, HR_R8);
                        if (di->sub <= 1u) {
                            if (!dyn_emit_read16(&eb, colds, &ncold, ins_va, idx, 1, di->dst)) goto fail_emit;
                        } else {
                            if (!dyn_emit_read(&eb, colds, &ncold, di->sub == 3u ? 8 : 4, ins_va, idx)) goto fail_emit;
                            eb_u8(&eb, 0x66); eb_u8(&eb, 0x48); eb_u8(&eb, 0x0F); eb_u8(&eb, 0x6E); eb_u8(&eb, 0xC0);
                        }
                    } else {
                        em_movdqu_ld(&eb, 0, HR_RBP, (int32_t)(offsetof(AotState, xmm) + (size_t)di->src * 16u));
                    }
                    em_movdqu_ld(&eb, 1, HR_RBP, xoff_d);
                    eb_u8(&eb, 0x66); eb_u8(&eb, 0x0F); eb_u8(&eb, 0x3A); eb_u8(&eb, (uint8_t)(0x08u + di->sub)); eb_u8(&eb, 0xC8); eb_u8(&eb, (uint8_t)di->imm);
                    em_movdqu_st(&eb, HR_RBP, xoff_d, 1);
                    dyn_emit_mark_xmm_dirty(&eb);
                    break;
                }
                case DOP_SSE_PMOVX: {
                    vc_flush_all(&eb, &vc); UPDATE_VC_PRE();
                    int32_t xoff_d = (int32_t)(offsetof(AotState, xmm) + (size_t)di->dst * 16u);
                    uint8_t s3 = (uint8_t)di->sub;
                    int nb = (s3 == 0x20u || s3 == 0x30u || s3 == 0x23u || s3 == 0x33u || s3 == 0x25u || s3 == 0x35u) ? 8
                           : (s3 == 0x21u || s3 == 0x31u || s3 == 0x24u || s3 == 0x34u) ? 4 : 2;
                    if (di->flags & DF_MEM) {
                        dyn_emit_ea(&eb, di, HR_R8);
                        if (!dyn_emit_read(&eb, colds, &ncold, nb, ins_va, idx)) goto fail_emit;
                        eb_u8(&eb, 0x66); eb_u8(&eb, 0x48); eb_u8(&eb, 0x0F); eb_u8(&eb, 0x6E); eb_u8(&eb, 0xC0);
                    } else {
                        em_movdqu_ld(&eb, 0, HR_RBP, (int32_t)(offsetof(AotState, xmm) + (size_t)di->src * 16u));
                    }
                    eb_u8(&eb, 0x66); eb_u8(&eb, 0x0F); eb_u8(&eb, 0x38); eb_u8(&eb, s3); eb_u8(&eb, 0xC0);
                    em_movdqu_st(&eb, HR_RBP, xoff_d, 0);
                    dyn_emit_mark_xmm_dirty(&eb);
                    break;
                }
                case DOP_SSE_BLENDV: {
                    vc_flush_all(&eb, &vc); UPDATE_VC_PRE();
                    int32_t xoff_d = (int32_t)(offsetof(AotState, xmm) + (size_t)di->dst * 16u);
                    if (di->flags & DF_MEM) {
                        dyn_emit_ea(&eb, di, HR_R8);
                        if (!dyn_emit_read16(&eb, colds, &ncold, ins_va, idx, 1, di->dst)) goto fail_emit;
                        eb_u8(&eb, 0x66); eb_u8(&eb, 0x0F); eb_u8(&eb, 0x6F); eb_u8(&eb, 0xD0); /* movdqa xmm2, xmm0 */
                    } else {
                        em_movdqu_ld(&eb, 2, HR_RBP, (int32_t)(offsetof(AotState, xmm) + (size_t)di->src * 16u));
                    }
                    em_movdqu_ld(&eb, 0, HR_RBP, (int32_t)offsetof(AotState, xmm));
                    em_movdqu_ld(&eb, 1, HR_RBP, xoff_d);
                    eb_u8(&eb, 0x66); eb_u8(&eb, 0x0F); eb_u8(&eb, 0x38); eb_u8(&eb, (uint8_t)di->sub); eb_u8(&eb, 0xCA);
                    em_movdqu_st(&eb, HR_RBP, xoff_d, 1);
                    dyn_emit_mark_xmm_dirty(&eb);
                    break;
                }
                case DOP_SSE_PACKED: {
                    if (vc.vex256_dirty) { vc_flush_all(&eb, &vc); UPDATE_VC_PRE(); }
                    uint8_t opb = (uint8_t)(di->sub & 0xFFu);
                    if (di->sub & 0x400u) { /* 66 0F 71/72/73 reg, imm8 */
                        uint8_t s3 = (uint8_t)((di->sub >> 13) & 7u);
                        int hd = vc_write_sse(&eb, &vc, di->dst, 1);
                        eb_u8(&eb, 0x66); em_rex(&eb, 0, 0, 0, hd); eb_u8(&eb, 0x0F); eb_u8(&eb, opb);
                        eb_u8(&eb, (uint8_t)(0xC0u | (s3 << 3) | (hd & 7)));
                        eb_u8(&eb, (uint8_t)(di->imm & 0xFF));
                    } else if (di->sub & 0x200u) { /* 66/F2/F3 0F 70 xmm, xmm/m128, imm8 */
                        int hs;
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, HR_R8);
                            if (!dyn_emit_read16(&eb, colds, &ncold, ins_va, idx, 1, di->dst)) goto fail_emit;
                            hs = 0;
                        } else {
                            hs = vc_read_xmm(&eb, &vc, di->src, 0);
                        }
                        int hd = vc_write_sse(&eb, &vc, di->dst, 0);
                        uint8_t pfx = (uint8_t)((di->sub >> 11) & 3u);
                        em_sse_rr(&eb, pfx == 1u ? 0xF2u : (pfx == 2u ? 0xF3u : 0x66u), 0u, 0x70u, hd, hs, 1, (uint8_t)(di->imm & 0xFF));
                    } else {
                        int hs;
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, HR_R8);
                            if (!dyn_emit_read16(&eb, colds, &ncold, ins_va, idx, 1, di->src)) goto fail_emit;
                            hs = 0;
                        } else {
                            hs = vc_read_xmm(&eb, &vc, di->src, 0);
                        }
                        if (di->sub == 0x117u) { /* PTEST sets ZF/CF, clears OF/SF/AF/PF (read-only!) */
                            int hd = vc_read_xmm(&eb, &vc, di->dst, 0);
                            em_sse_rr(&eb, 0x66u, 0x38u, 0x17u, hd, hs, 0, 0);
                            em_save_flags_arith(&eb);
                        } else {
                            int is_u = (di->sub == 0x11Cu || di->sub == 0x11Du || di->sub == 0x11Eu);
                            int hd = vc_write_sse(&eb, &vc, di->dst, !is_u);
                            uint8_t m3 = (di->sub & 0x800u) ? 0x3Au : ((di->sub & 0x100u) ? 0x38u : 0u);
                            em_sse_rr(&eb, 0x66u, m3, opb, hd, hs, (di->sub & 0x800u) != 0, (uint8_t)(di->imm & 0xFF));
                        }
                    }
                    break;
                }
                case DOP_SSE_PACKFP: {
                    if (vc.vex256_dirty) { vc_flush_all(&eb, &vc); UPDATE_VC_PRE(); }
                    uint8_t opb = (uint8_t)(di->sub & 0xFFu);
                    int is_pd = (di->sub & 0x100u) != 0;
                    int is_shuf = (di->sub & 0x200u) != 0;
                    int need_mx = (opb != 0x14u && opb != 0x15u && opb != 0xC6u);
                    if (need_mx && !vc.mxcsr_ok) {
                        if (ncold + 3 >= DYN_MAX_COLD) goto fail_emit;
                        dyn_emit_mxcsr_guard(&eb, colds, &ncold, ins_va, idx);
                        vc.mxcsr_ok = 1u;
                    }
                    int hs;
                    if (di->flags & DF_MEM) {
                        dyn_emit_ea(&eb, di, HR_R8);
                        if (!dyn_emit_read16(&eb, colds, &ncold, ins_va, idx, 1, di->src)) goto fail_emit;
                        hs = 0;
                    } else {
                        hs = vc_read_xmm(&eb, &vc, di->src, 0);
                    }
                    int is_u = (opb == 0x51u || opb == 0x52u || opb == 0x53u);
                    int hd = vc_write_sse(&eb, &vc, di->dst, !is_u);
                    em_sse_rr(&eb, is_pd ? 0x66u : 0u, 0u, opb, hd, hs, is_shuf, (uint8_t)(di->imm & 0xFF));
                    break;
                }
                case DOP_VZERO: {
                    vc_flush_all(&eb, &vc); UPDATE_VC_PRE();
                    if (!v3_on) {
                        dyn_emit_exit_rel(&eb, dv, (int64_t)ins_va, idx, AOT_EXIT_FALLBACK);
                        break;
                    }
                    /* Zero ymmh (256B = 8 ymm) and optionally xmm (256B = 8 ymm) via AVX2 (preserves pinned HR_RDI!) */
                    eb_u8(&eb, 0xC5); eb_u8(&eb, 0xF9); eb_u8(&eb, 0xEF); eb_u8(&eb, 0xC0); /* vpxor xmm0, xmm0, xmm0 */
                    for (int off = 0; off < 256; off += 32) {
                        eb_u8(&eb, 0xC5); eb_u8(&eb, 0xFE); eb_u8(&eb, 0x7F);
                        em_mem_disp(&eb, 0, HR_RBP, (int32_t)offsetof(AotState, ymmh) + off);
                    }
                    if (di->sub) {
                        for (int off = 0; off < 256; off += 32) {
                            eb_u8(&eb, 0xC5); eb_u8(&eb, 0xFE); eb_u8(&eb, 0x7F);
                            em_mem_disp(&eb, 0, HR_RBP, (int32_t)offsetof(AotState, xmm) + off);
                        }
                    }
                    eb_u8(&eb, 0xC5); eb_u8(&eb, 0xF8); eb_u8(&eb, 0x77); /* vzeroupper */
                    eb_u8(&eb, 0x83); em_mem_disp(&eb, 1, HR_RBP, (int32_t)offsetof(AotState, xmm_dirty));
                    eb_u8(&eb, di->sub ? 3u : 2u);
                    break;
                }
                case DOP_VEX: {
                    if (!v3_on) {
                        vc_flush_all(&eb, &vc);
                        dyn_emit_exit_rel(&eb, dv, (int64_t)ins_va, idx, AOT_EXIT_FALLBACK);
                        break;
                    }
                    uint64_t desc = (uint64_t)di->imm;
                    uint32_t vop  = (uint32_t)(desc & 0xFFu);
                    uint32_t map  = (uint32_t)((desc >> 8) & 3u);
                    uint32_t pp   = (uint32_t)((desc >> 10) & 3u);
                    uint32_t vL   = (uint32_t)((desc >> 12) & 1u);
                    uint32_t vW   = (uint32_t)((desc >> 13) & 1u);
                    uint32_t vreg = (uint32_t)((desc >> 16) & 15u);
                    uint32_t vvvv = (uint32_t)((desc >> 20) & 15u);
                    uint32_t vrm  = (uint32_t)((desc >> 24) & 15u);
                    uint32_t vim8 = (uint32_t)((desc >> 28) & 0xFFu);
                    /* Fast inline BMI1/BMI2: SHLX/SARX/SHRX, RORX, ANDN, BLSR/BLSMSK/BLSI, BZHI/PEXT/PDEP, MULX, BEXTR (zero C call!) */
                    uint32_t vsub3 = (uint32_t)((desc >> 36) & 7u);
                    if (!vL && map == 2u && vop == 0xF7u && (pp == 1u || pp == 2u || pp == 3u)) {
                        int bw = vW ? 8 : 4;
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, HR_R8);
                            if (!dyn_emit_read_to(&eb, colds, &ncold, bw, ins_va, idx, HR_R9)) goto fail_emit;
                        } else {
                            em_get_gr(&eb, HR_R9, (int)vrm, bw, 0);
                        }
                        em_get_gr(&eb, HR_RCX, (int)vvvv, bw, 0);
                        /* VEX.LZ.pp.0F38.W F7 /r -> shlx/sarx/shrx rdx/edx, r9/r9d, rcx/ecx */
                        eb_u8(&eb, 0xC4); eb_u8(&eb, 0xC2);
                        eb_u8(&eb, (uint8_t)((vW << 7) | 0x70u | pp));
                        eb_u8(&eb, 0xF7); eb_u8(&eb, 0xD1);
                        em_put_gr(&eb, (int)vreg, HR_RDX, bw, 0);
                        break;
                    }
                    if (!vL && map == 2u && vop == 0xF7u && pp == 0u) { /* BMI1 BEXTR */
                        int bw = vW ? 8 : 4;
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, HR_R8);
                            if (!dyn_emit_read_to(&eb, colds, &ncold, bw, ins_va, idx, HR_R9)) goto fail_emit;
                        } else {
                            em_get_gr(&eb, HR_R9, (int)vrm, bw, 0);
                        }
                        em_get_gr(&eb, HR_RCX, (int)vvvv, bw, 0);
                        eb_u8(&eb, 0xC4); eb_u8(&eb, 0xC2);
                        eb_u8(&eb, (uint8_t)((vW << 7) | 0x70u));
                        eb_u8(&eb, 0xF7); eb_u8(&eb, 0xD1);
                        eb_u8(&eb, 0x0F); eb_u8(&eb, 0x94); eb_u8(&eb, 0xC0); /* setz al */
                        eb_u8(&eb, 0x0F); eb_u8(&eb, 0xB6); eb_u8(&eb, 0xC0);
                        em_shift_ri(&eb, 0, 4, HR_RAX, 6);
                        em_update_rflags(&eb, 0x8D5u, HR_RAX);
                        em_put_gr(&eb, (int)vreg, HR_RDX, bw, 0);
                        break;
                    }
                    if (!vL && map == 2u && vop == 0xF3u && pp == 0u && vsub3 >= 1u && vsub3 <= 3u) { /* BMI1 BLSR/BLSMSK/BLSI */
                        int bw = vW ? 8 : 4;
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, HR_R8);
                            if (!dyn_emit_read_to(&eb, colds, &ncold, bw, ins_va, idx, HR_R9)) goto fail_emit;
                        } else {
                            em_get_gr(&eb, HR_R9, (int)vrm, bw, 0);
                        }
                        /* VEX.LZ.0F38.W F3 /sub3 -> blsr/blsmsk/blsi rdx/edx, r9/r9d (vvvv=rdx=2 -> ~2=1101 -> 0x68) */
                        eb_u8(&eb, 0xC4); eb_u8(&eb, 0xC2);
                        eb_u8(&eb, (uint8_t)((vW << 7) | 0x68u));
                        eb_u8(&eb, 0xF3); eb_u8(&eb, (uint8_t)(0xC1u | (vsub3 << 3)));
                        eb_u8(&eb, 0x9F); /* lahf -> captures SF|ZF|CF! */
                        eb_u8(&eb, 0x0F); eb_u8(&eb, 0xB6); eb_u8(&eb, 0xCC);
                        em_alu_ri(&eb, 0, 4, HR_RCX, 0xC1); /* SF|ZF|CF (clears OF/AF/PF) */
                        em_update_rflags(&eb, 0x8D5u, HR_RCX);
                        em_put_gr(&eb, (int)vvvv, HR_RDX, bw, 0);
                        break;
                    }
                    if (!vL && map == 2u && vop == 0xF5u && (pp == 0u || pp == 2u || pp == 3u)) { /* BMI2 BZHI / PEXT / PDEP */
                        int bw = vW ? 8 : 4;
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, HR_R8);
                            if (!dyn_emit_read_to(&eb, colds, &ncold, bw, ins_va, idx, HR_R9)) goto fail_emit;
                        } else {
                            em_get_gr(&eb, HR_R9, (int)vrm, bw, 0);
                        }
                        em_get_gr(&eb, HR_RCX, (int)vvvv, bw, 0);
                        eb_u8(&eb, 0xC4); eb_u8(&eb, 0xC2);
                        eb_u8(&eb, (uint8_t)((vW << 7) | 0x70u | pp));
                        eb_u8(&eb, 0xF5); eb_u8(&eb, 0xD1);
                        if (pp == 0u) {
                            eb_u8(&eb, 0x9F);
                            eb_u8(&eb, 0x0F); eb_u8(&eb, 0xB6); eb_u8(&eb, 0xCC);
                            em_alu_ri(&eb, 0, 4, HR_RCX, 0xC1);
                            em_update_rflags(&eb, 0x8D5u, HR_RCX);
                        }
                        em_put_gr(&eb, (int)vreg, HR_RDX, bw, 0);
                        break;
                    }
                    if (!vL && map == 2u && vop == 0xF6u && pp == 3u) { /* BMI2 MULX */
                        int bw = vW ? 8 : 4;
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, HR_R8);
                            if (!dyn_emit_read_to(&eb, colds, &ncold, bw, ins_va, idx, HR_R9)) goto fail_emit;
                        } else {
                            em_get_gr(&eb, HR_R9, (int)vrm, bw, 0);
                        }
                        em_get_gr(&eb, HR_RDX, 2, bw, 0);
                        /* mulx rax/eax, rcx/ecx, r9/r9d (reg=rax=0, vvvv=rcx=1 -> ~1=1110 -> 0x70|3=0x73) */
                        eb_u8(&eb, 0xC4); eb_u8(&eb, 0xC2);
                        eb_u8(&eb, (uint8_t)((vW << 7) | 0x73u));
                        eb_u8(&eb, 0xF6); eb_u8(&eb, 0xC1);
                        em_put_gr(&eb, (int)vvvv, HR_RCX, bw, 0);
                        em_put_gr(&eb, (int)vreg, HR_RAX, bw, 0);
                        break;
                    }
                    if (!vL && map == 3u && pp == 3u && vop == 0xF0u) { /* BMI2 RORX */
                        int bw = vW ? 8 : 4;
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, HR_R8);
                            if (!dyn_emit_read_to(&eb, colds, &ncold, bw, ins_va, idx, HR_R9)) goto fail_emit;
                        } else {
                            em_get_gr(&eb, HR_R9, (int)vrm, bw, 0);
                        }
                        /* VEX.LZ.F2.0F3A.W F0 /r ib -> rorx rdx/edx, r9/r9d, imm8 */
                        eb_u8(&eb, 0xC4); eb_u8(&eb, 0xC3);
                        eb_u8(&eb, (uint8_t)((vW << 7) | 0x7Bu));
                        eb_u8(&eb, 0xF0); eb_u8(&eb, 0xD1); eb_u8(&eb, (uint8_t)vim8);
                        em_put_gr(&eb, (int)vreg, HR_RDX, bw, 0);
                        break;
                    }
                    if (!vL && map == 2u && pp == 0u && vop == 0xF2u) { /* BMI1 ANDN */
                        int bw = vW ? 8 : 4;
                        if (di->flags & DF_MEM) {
                            dyn_emit_ea(&eb, di, HR_R8);
                            if (!dyn_emit_read_to(&eb, colds, &ncold, bw, ins_va, idx, HR_R9)) goto fail_emit;
                        } else {
                            em_get_gr(&eb, HR_R9, (int)vrm, bw, 0);
                        }
                        em_get_gr(&eb, HR_RCX, (int)vvvv, bw, 0);
                        /* VEX.LZ.0F38.W F2 /r -> andn rdx/edx, rcx/ecx, r9/r9d */
                        eb_u8(&eb, 0xC4); eb_u8(&eb, 0xC2);
                        eb_u8(&eb, (uint8_t)((vW << 7) | 0x70u));
                        eb_u8(&eb, 0xF2); eb_u8(&eb, 0xD1);
                        /* Exact SF|ZF (clears CF/PF/AF/OF matching dyn_vex_helper) */
                        eb_u8(&eb, 0x0F); eb_u8(&eb, 0x98); eb_u8(&eb, 0xC0); /* sets al */
                        eb_u8(&eb, 0x0F); eb_u8(&eb, 0x94); eb_u8(&eb, 0xC4); /* setz ah */
                        eb_u8(&eb, 0x0F); eb_u8(&eb, 0xB6); eb_u8(&eb, 0xCC); /* movzx ecx, ah */
                        em_alu_ri(&eb, 0, 4, HR_RAX, 1);
                        em_shift_ri(&eb, 0, 4, HR_RAX, 7);
                        em_shift_ri(&eb, 0, 4, HR_RCX, 6);
                        em_alu_rr(&eb, 4, 1, HR_RAX, HR_RCX);
                        em_update_rflags(&eb, 0x8D5u, HR_RAX);
                        em_put_gr(&eb, (int)vreg, HR_RDX, bw, 0);
                        break;
                    }
                    /* Fast inline cached AVX2/VEX moves, comparisons, logic, broadcasts, FMA3, F16C, VAES, VPCLMULQDQ */
                    int is_vmem = (di->flags & DF_MEM) != 0;
                    if (map == 1u && (vop == 0x10u || vop == 0x11u || vop == 0x28u || vop == 0x29u || vop == 0x6Fu || vop == 0x7Fu)) {
                        int is_st = (vop == 0x11u || vop == 0x29u || vop == 0x7Fu);
                        if ((vop == 0x10u || vop == 0x11u) && (pp == 2u || pp == 3u) && !vL) {
                            /* Scalar VMOVSS (pp=2) / VMOVSD (pp=3): per-reg flush/evict keeps other cached regs hot! */
                            int is_d = (pp == 3u);
                            int32_t xoff_reg = (int32_t)(offsetof(AotState, xmm)  + (size_t)vreg * 16u);
                            int32_t yoff_reg = (int32_t)(offsetof(AotState, ymmh) + (size_t)vreg * 16u);
                            if (!is_st && is_vmem) {
                                vc_evict_reg(&eb, &vc, (int)vreg); UPDATE_VC_PRE();
                                dyn_emit_ea(&eb, di, HR_R8);
                                if (!dyn_emit_read(&eb, colds, &ncold, is_d ? 8 : 4, ins_va, idx)) goto fail_emit;
                                em_st64(&eb, HR_RBP, xoff_reg, HR_RAX);
                                em_mov_ri32(&eb, HR_RCX, 0u);
                                em_st64(&eb, HR_RBP, xoff_reg + 8, HR_RCX);
                                em_st64(&eb, HR_RBP, yoff_reg, HR_RCX);
                                em_st64(&eb, HR_RBP, yoff_reg + 8, HR_RCX);
                                dyn_emit_mark_ymm_dirty(&eb);
                            } else if (is_st && is_vmem) {
                                vc_flush_reg(&eb, &vc, (int)vreg); UPDATE_VC_PRE();
                                dyn_emit_ea(&eb, di, HR_R8);
                                if (is_d) em_ld64(&eb, HR_R9, HR_RBP, xoff_reg);
                                else      em_ld32(&eb, HR_R9, HR_RBP, xoff_reg);
                                if (!dyn_emit_write(&eb, colds, &ncold, is_d ? 8 : 4, ins_va, next_va, idx, 0, next_va)) goto fail_emit;
                            } else {
                                int dst_r = is_st ? (int)vrm : (int)vreg;
                                int src_r = is_st ? (int)vreg : (int)vrm;
                                int hs = vc_read_xmm(&eb, &vc, src_r, 1);
                                int hv = vc_read_xmm(&eb, &vc, (int)vvvv, 1);
                                int hd = vc_write_vex128(&eb, &vc, dst_r, 0);
                                em_vex_rr(&eb, 1u, pp, 0u, 0u, 0x10u, hd, hv, hs);
                            }
                            break;
                        }
                        int aligned = (vop == 0x28u || vop == 0x29u || ((vop == 0x6Fu || vop == 0x7Fu) && pp == 1u));
                        if (!is_st) {
                            if (vL) {
                                int hs;
                                if (is_vmem) {
                                    dyn_emit_ea(&eb, di, HR_R8);
                                    if (!dyn_emit_read32(&eb, colds, &ncold, ins_va, idx, aligned)) goto fail_emit;
                                    hs = 0;
                                } else {
                                    hs = vc_read_ymm(&eb, &vc, (int)vrm);
                                }
                                int hd = vc_write_ymm(&eb, &vc, (int)vreg, 0);
                                if (hd != hs) em_vex_rr(&eb, 1u, 1u, 1u, 0u, 0x6Fu, hd, 0, hs);
                            } else {
                                int hs;
                                if (is_vmem) {
                                    dyn_emit_ea(&eb, di, HR_R8);
                                    if (!dyn_emit_vread16(&eb, colds, &ncold, ins_va, idx, aligned, (int)vreg)) goto fail_emit;
                                    hs = 0;
                                } else {
                                    hs = vc_read_xmm(&eb, &vc, (int)vrm, 1);
                                }
                                int hd = vc_write_vex128(&eb, &vc, (int)vreg, 0);
                                em_vex_rr(&eb, 1u, 1u, 0u, 0u, 0x6Fu, hd, 0, hs);
                            }
                        } else if (is_vmem) {
                            if (vL) {
                                vc_copy_to_scratch_ymm(&eb, &vc, (int)vreg, 0);
                                UPDATE_VC_PRE();
                                dyn_emit_ea(&eb, di, HR_R8);
                                if (!dyn_emit_write32(&eb, colds, &ncold, ins_va, next_va, idx, aligned)) goto fail_emit;
                            } else {
                                vc_copy_to_scratch_xmm(&eb, &vc, (int)vreg, 0, 1);
                                dyn_emit_ea(&eb, di, HR_R8);
                                if (!dyn_emit_vwrite16(&eb, colds, &ncold, ins_va, next_va, idx, aligned, (int)vreg)) goto fail_emit;
                            }
                        } else {
                            if (vL) {
                                int hs = vc_read_ymm(&eb, &vc, (int)vreg);
                                int hd = vc_write_ymm(&eb, &vc, (int)vrm, 0);
                                if (hd != hs) em_vex_rr(&eb, 1u, 1u, 1u, 0u, 0x6Fu, hd, 0, hs);
                            } else {
                                int hs = vc_read_xmm(&eb, &vc, (int)vreg, 1);
                                int hd = vc_write_vex128(&eb, &vc, (int)vrm, 0);
                                em_vex_rr(&eb, 1u, 1u, 0u, 0u, 0x6Fu, hd, 0, hs);
                            }
                        }
                        break;
                    }
                    if (map == 1u && !vL && ((vop == 0x6Eu && pp == 1u) || (vop == 0x7Eu && (pp == 1u || pp == 2u)) || (vop == 0xD6u && pp == 1u))) {
                        /* VMOVD / VMOVQ: per-reg flush/evict keeps other cached regs hot! */
                        int32_t xoff_reg = (int32_t)(offsetof(AotState, xmm)  + (size_t)vreg * 16u);
                        int32_t yoff_reg = (int32_t)(offsetof(AotState, ymmh) + (size_t)vreg * 16u);
                        if (vop == 0x6Eu) {
                            vc_evict_reg(&eb, &vc, (int)vreg); UPDATE_VC_PRE();
                            int bw = vW ? 8 : 4;
                            if (is_vmem) { dyn_emit_ea(&eb, di, HR_R8); if (!dyn_emit_read(&eb, colds, &ncold, bw, ins_va, idx)) goto fail_emit; }
                            else em_get_gr(&eb, HR_RAX, (int)vrm, bw, 0);
                            em_st64(&eb, HR_RBP, xoff_reg, HR_RAX);
                            em_mov_ri32(&eb, HR_RCX, 0u);
                            em_st64(&eb, HR_RBP, xoff_reg + 8, HR_RCX);
                            em_st64(&eb, HR_RBP, yoff_reg, HR_RCX);
                            em_st64(&eb, HR_RBP, yoff_reg + 8, HR_RCX);
                            dyn_emit_mark_ymm_dirty(&eb);
                        } else if (vop == 0x7Eu && pp == 1u) {
                            vc_flush_reg(&eb, &vc, (int)vreg); UPDATE_VC_PRE();
                            int bw = vW ? 8 : 4;
                            if (is_vmem) {
                                dyn_emit_ea(&eb, di, HR_R8);
                                if (bw == 8) em_ld64(&eb, HR_R9, HR_RBP, xoff_reg); else em_ld32(&eb, HR_R9, HR_RBP, xoff_reg);
                                if (!dyn_emit_write(&eb, colds, &ncold, bw, ins_va, next_va, idx, 0, next_va)) goto fail_emit;
                            } else {
                                if (bw == 8) em_ld64(&eb, HR_RAX, HR_RBP, xoff_reg); else em_ld32(&eb, HR_RAX, HR_RBP, xoff_reg);
                                em_put_gr(&eb, (int)vrm, HR_RAX, bw, 0);
                            }
                        } else if (vop == 0x7Eu && pp == 2u) {
                            if (!is_vmem) vc_flush_reg(&eb, &vc, (int)vrm);
                            vc_evict_reg(&eb, &vc, (int)vreg); UPDATE_VC_PRE();
                            if (is_vmem) { dyn_emit_ea(&eb, di, HR_R8); if (!dyn_emit_read(&eb, colds, &ncold, 8, ins_va, idx)) goto fail_emit; }
                            else em_ld64(&eb, HR_RAX, HR_RBP, (int32_t)(offsetof(AotState, xmm) + (size_t)vrm * 16u));
                            em_st64(&eb, HR_RBP, xoff_reg, HR_RAX);
                            em_mov_ri32(&eb, HR_RCX, 0u);
                            em_st64(&eb, HR_RBP, xoff_reg + 8, HR_RCX);
                            em_st64(&eb, HR_RBP, yoff_reg, HR_RCX);
                            em_st64(&eb, HR_RBP, yoff_reg + 8, HR_RCX);
                            dyn_emit_mark_ymm_dirty(&eb);
                        } else { /* 0xD6 pp=1 */
                            vc_flush_reg(&eb, &vc, (int)vreg);
                            if (!is_vmem) vc_evict_reg(&eb, &vc, (int)vrm);
                            UPDATE_VC_PRE();
                            if (is_vmem) {
                                dyn_emit_ea(&eb, di, HR_R8);
                                em_ld64(&eb, HR_R9, HR_RBP, xoff_reg);
                                if (!dyn_emit_write(&eb, colds, &ncold, 8, ins_va, next_va, idx, 0, next_va)) goto fail_emit;
                            } else {
                                int32_t xoff_rm = (int32_t)(offsetof(AotState, xmm)  + (size_t)vrm * 16u);
                                int32_t yoff_rm = (int32_t)(offsetof(AotState, ymmh) + (size_t)vrm * 16u);
                                em_ld64(&eb, HR_RAX, HR_RBP, xoff_reg);
                                em_st64(&eb, HR_RBP, xoff_rm, HR_RAX);
                                em_mov_ri32(&eb, HR_RCX, 0u);
                                em_st64(&eb, HR_RBP, xoff_rm + 8, HR_RCX);
                                em_st64(&eb, HR_RBP, yoff_rm, HR_RCX);
                                em_st64(&eb, HR_RBP, yoff_rm + 8, HR_RCX);
                                dyn_emit_mark_ymm_dirty(&eb);
                            }
                        }
                        break;
                    }
                    if (map == 1u && ((vop == 0x12u && pp == 3u) || ((vop == 0x12u || vop == 0x16u) && pp == 2u))) { /* VMOVDDUP / VMOVSLDUP / VMOVSHDUP */
                        if (vop == 0x12u && pp == 3u && !vL) {
                            int hs;
                            if (is_vmem) {
                                dyn_emit_ea(&eb, di, HR_R8);
                                if (!dyn_emit_read(&eb, colds, &ncold, 8, ins_va, idx)) goto fail_emit;
                                eb_u8(&eb, 0xC4); eb_u8(&eb, 0xE1); eb_u8(&eb, 0xF9); eb_u8(&eb, 0x6E); eb_u8(&eb, 0xC0); /* vmovq xmm0, rax */
                                hs = 0;
                            } else {
                                hs = vc_read_xmm(&eb, &vc, (int)vrm, 1);
                            }
                            int hd = vc_write_vex128(&eb, &vc, (int)vreg, 0);
                            em_vex_rr(&eb, 1u, 3u, 0u, 0u, 0x12u, hd, 0, hs);
                        } else if (vL) {
                            int hs;
                            if (is_vmem) { dyn_emit_ea(&eb, di, HR_R8); if (!dyn_emit_read32(&eb, colds, &ncold, ins_va, idx, 0)) goto fail_emit; hs = 0; }
                            else hs = vc_read_ymm(&eb, &vc, (int)vrm);
                            int hd = vc_write_ymm(&eb, &vc, (int)vreg, 0);
                            em_vex_rr(&eb, 1u, pp, 1u, 0u, (uint8_t)vop, hd, 0, hs);
                        } else {
                            int hs;
                            if (is_vmem) { dyn_emit_ea(&eb, di, HR_R8); if (!dyn_emit_vread16(&eb, colds, &ncold, ins_va, idx, 0, (int)vreg)) goto fail_emit; hs = 0; }
                            else hs = vc_read_xmm(&eb, &vc, (int)vrm, 1);
                            int hd = vc_write_vex128(&eb, &vc, (int)vreg, 0);
                            em_vex_rr(&eb, 1u, pp, 0u, 0u, (uint8_t)vop, hd, 0, hs);
                        }
                        break;
                    }
                    if (map == 1u && !vL && pp <= 1u && (vop == 0x12u || vop == 0x13u || vop == 0x16u || vop == 0x17u)) {
                        /* VMOVLPS / VMOVLPD / VMOVHLPS / VMOVHPS / VMOVHPD / VMOVLHPS */
                        int32_t xoff_reg = (int32_t)(offsetof(AotState, xmm)  + (size_t)vreg * 16u);
                        int32_t yoff_reg = (int32_t)(offsetof(AotState, ymmh) + (size_t)vreg * 16u);
                        if (vop == 0x12u || vop == 0x16u) {
                            if (!is_vmem) vc_flush_reg(&eb, &vc, (int)vrm);
                            vc_flush_reg(&eb, &vc, (int)vvvv);
                            vc_evict_reg(&eb, &vc, (int)vreg);
                            UPDATE_VC_PRE();
                        } else {
                            vc_flush_reg(&eb, &vc, (int)vreg);
                            UPDATE_VC_PRE();
                        }
                        if (vop == 0x12u) {
                            if (is_vmem) { dyn_emit_ea(&eb, di, HR_R8); if (!dyn_emit_read(&eb, colds, &ncold, 8, ins_va, idx)) goto fail_emit; }
                            else em_ld64(&eb, HR_RAX, HR_RBP, (int32_t)(offsetof(AotState, xmm) + (size_t)vrm * 16u) + 8);
                            em_ld64(&eb, HR_RCX, HR_RBP, (int32_t)(offsetof(AotState, xmm) + (size_t)vvvv * 16u) + 8);
                            em_st64(&eb, HR_RBP, xoff_reg, HR_RAX);
                            em_st64(&eb, HR_RBP, xoff_reg + 8, HR_RCX);
                            em_mov_ri32(&eb, HR_RCX, 0u);
                            em_st64(&eb, HR_RBP, yoff_reg, HR_RCX);
                            em_st64(&eb, HR_RBP, yoff_reg + 8, HR_RCX);
                            dyn_emit_mark_ymm_dirty(&eb);
                        } else if (vop == 0x13u && is_vmem) {
                            dyn_emit_ea(&eb, di, HR_R8);
                            em_ld64(&eb, HR_R9, HR_RBP, xoff_reg);
                            if (!dyn_emit_write(&eb, colds, &ncold, 8, ins_va, next_va, idx, 0, next_va)) goto fail_emit;
                        } else if (vop == 0x16u) {
                            if (is_vmem) { dyn_emit_ea(&eb, di, HR_R8); if (!dyn_emit_read(&eb, colds, &ncold, 8, ins_va, idx)) goto fail_emit; }
                            else em_ld64(&eb, HR_RAX, HR_RBP, (int32_t)(offsetof(AotState, xmm) + (size_t)vrm * 16u));
                            em_ld64(&eb, HR_RCX, HR_RBP, (int32_t)(offsetof(AotState, xmm) + (size_t)vvvv * 16u));
                            em_st64(&eb, HR_RBP, xoff_reg, HR_RCX);
                            em_st64(&eb, HR_RBP, xoff_reg + 8, HR_RAX);
                            em_mov_ri32(&eb, HR_RCX, 0u);
                            em_st64(&eb, HR_RBP, yoff_reg, HR_RCX);
                            em_st64(&eb, HR_RBP, yoff_reg + 8, HR_RCX);
                            dyn_emit_mark_ymm_dirty(&eb);
                        } else if (vop == 0x17u && is_vmem) {
                            dyn_emit_ea(&eb, di, HR_R8);
                            em_ld64(&eb, HR_R9, HR_RBP, xoff_reg + 8);
                            if (!dyn_emit_write(&eb, colds, &ncold, 8, ins_va, next_va, idx, 0, next_va)) goto fail_emit;
                        }
                        break;
                    }
                    if (map == 1u && pp <= 1u && vop == 0x50u && !is_vmem) { /* VMOVMSKPS / VMOVMSKPD */
                        int hs = vL ? vc_read_ymm(&eb, &vc, (int)vrm) : vc_read_xmm(&eb, &vc, (int)vrm, 1);
                        em_vex_rr(&eb, 1u, pp, vL, 0u, 0x50u, HR_RAX, 0, hs);
                        em_put_gr(&eb, (int)vreg, HR_RAX, 4, 0);
                        break;
                    }
                    if (map == 1u && pp == 1u && vop == 0xD7u && !is_vmem) { /* VPMOVMSKB */
                        int hs = vL ? vc_read_ymm(&eb, &vc, (int)vrm) : vc_read_xmm(&eb, &vc, (int)vrm, 1);
                        em_vex_rr(&eb, 1u, 1u, vL, 0u, 0xD7u, HR_RAX, 0, hs);
                        em_put_gr(&eb, (int)vreg, HR_RAX, 4, 0);
                        break;
                    }
                    if (map == 1u && !vL && pp <= 1u && (vop == 0x2Eu || vop == 0x2Fu)) { /* VUCOMIS/VCOMIS */
                        if (!vc.mxcsr_ok) {
                            if (ncold + 3 >= DYN_MAX_COLD) goto fail_emit;
                            dyn_emit_mxcsr_guard(&eb, colds, &ncold, ins_va, idx);
                            vc.mxcsr_ok = 1u;
                        }
                        int is_sd = (pp == 1u);
                        int hs;
                        if (is_vmem) {
                            dyn_emit_ea(&eb, di, HR_R8);
                            if (!dyn_emit_read(&eb, colds, &ncold, is_sd ? 8 : 4, ins_va, idx)) goto fail_emit;
                            eb_u8(&eb, 0xC4); eb_u8(&eb, 0xE1); eb_u8(&eb, 0xF9); eb_u8(&eb, 0x6E); eb_u8(&eb, 0xC0); /* vmovq xmm0, rax */
                            hs = 0;
                        } else {
                            hs = vc_read_xmm(&eb, &vc, (int)vrm, 1);
                        }
                        int hd = vc_read_xmm(&eb, &vc, (int)vreg, 1);
                        em_vex_rr(&eb, 1u, pp, 0u, 0u, 0x2Eu, hd, 0, hs); /* vucomisd/ss (pure VEX -> 0 AVX-SSE stall!) */
                        eb_u8(&eb, 0x9F);
                        eb_u8(&eb, 0x0F); eb_u8(&eb, 0xB6); eb_u8(&eb, 0xC4);
                        em_alu_ri(&eb, 0, 4, HR_RAX, 0x45);
                        em_update_rflags(&eb, 0x8D5u, HR_RAX);
                        break;
                    }
                    if (map == 1u && !vL && (pp == 2u || pp == 3u) &&
                        (vop == 0x51u || vop == 0x58u || vop == 0x59u || vop == 0x5Cu || vop == 0x5Du || vop == 0x5Eu || vop == 0x5Fu ||
                         vop == 0x2Au || vop == 0x2Cu || vop == 0x2Du || vop == 0x5Au || vop == 0xC2u)) {
                        /* Fast inline cached VEX Scalar FP & Converts */
                        if (!vc.mxcsr_ok) {
                            if (ncold + 3 >= DYN_MAX_COLD) goto fail_emit;
                            dyn_emit_mxcsr_guard(&eb, colds, &ncold, ins_va, idx);
                            vc.mxcsr_ok = 1u;
                        }
                        int is_d = (pp == 3u);
                        if (vop == 0x2Au) { /* VCVTSI2SS/SD */
                            int bw = vW ? 8 : 4;
                            if (is_vmem) { dyn_emit_ea(&eb, di, HR_R8); if (!dyn_emit_read(&eb, colds, &ncold, bw, ins_va, idx)) goto fail_emit; }
                            else em_get_gr(&eb, HR_RAX, (int)vrm, bw, 0);
                            int hv = vc_read_xmm(&eb, &vc, (int)vvvv, 1);
                            int hd = vc_write_vex128(&eb, &vc, (int)vreg, 0);
                            em_vex_rr(&eb, 1u, pp, 0u, vW, 0x2Au, hd, hv, HR_RAX);
                        } else if (vop == 0x2Cu || vop == 0x2Du) { /* VCVTT/CVT SS/SD -> SI */
                            int bw = vW ? 8 : 4;
                            int hs;
                            if (is_vmem) {
                                dyn_emit_ea(&eb, di, HR_R8);
                                if (!dyn_emit_read(&eb, colds, &ncold, is_d ? 8 : 4, ins_va, idx)) goto fail_emit;
                                eb_u8(&eb, 0xC4); eb_u8(&eb, 0xE1); eb_u8(&eb, 0xF9); eb_u8(&eb, 0x6E); eb_u8(&eb, 0xC0);
                                hs = 0;
                            } else {
                                hs = vc_read_xmm(&eb, &vc, (int)vrm, 1);
                            }
                            em_vex_rr(&eb, 1u, pp, 0u, vW, (uint8_t)vop, HR_RAX, 0, hs);
                            em_put_gr(&eb, (int)vreg, HR_RAX, bw, 0);
                        } else { /* 51/58/59/5C/5D/5E/5F/5A/C2 */
                            int hs;
                            if (is_vmem) {
                                dyn_emit_ea(&eb, di, HR_R8);
                                if (!dyn_emit_read(&eb, colds, &ncold, is_d ? 8 : 4, ins_va, idx)) goto fail_emit;
                                eb_u8(&eb, 0xC4); eb_u8(&eb, 0xE1); eb_u8(&eb, 0xF9); eb_u8(&eb, 0x6E); eb_u8(&eb, 0xC0);
                                hs = 0;
                            } else {
                                hs = vc_read_xmm(&eb, &vc, (int)vrm, 1);
                            }
                            int hv = vc_read_xmm(&eb, &vc, (int)vvvv, 1);
                            int hd = vc_write_vex128(&eb, &vc, (int)vreg, 0);
                            em_vex_rr(&eb, 1u, pp, 0u, 0u, (uint8_t)vop, hd, hv, hs);
                            if (vop == 0xC2u) eb_u8(&eb, (uint8_t)vim8);
                        }
                        break;
                    }
                    if (map == 1u && !vL && pp == 1u && (vop == 0xC4u || (vop == 0xC5u && !is_vmem))) { /* VPINSRW / VPEXTRW */
                        if (vop == 0xC4u) {
                            if (is_vmem) { dyn_emit_ea(&eb, di, HR_R8); if (!dyn_emit_read(&eb, colds, &ncold, 2, ins_va, idx)) goto fail_emit; }
                            else em_get_gr(&eb, HR_RAX, (int)vrm, 4, 0);
                            int hv = vc_read_xmm(&eb, &vc, (int)vvvv, 1);
                            int hd = vc_write_vex128(&eb, &vc, (int)vreg, 0);
                            em_vex_rr(&eb, 1u, 1u, 0u, 0u, 0xC4u, hd, hv, HR_RAX);
                            eb_u8(&eb, (uint8_t)vim8);
                        } else {
                            int hs = vc_read_xmm(&eb, &vc, (int)vrm, 1);
                            em_vex_rr(&eb, 1u, 1u, 0u, 0u, 0xC5u, HR_RAX, 0, hs);
                            eb_u8(&eb, (uint8_t)vim8);
                            em_put_gr(&eb, (int)vreg, HR_RAX, 8, 0);
                        }
                        break;
                    }
                    if (map == 1u && ((vop == 0x5Au && pp <= 1u) || (vop == 0x5Bu && pp <= 2u) || (vop == 0xE6u && pp >= 1u))) {
                        /* Fast inline cached VEX packed/half FP<->INT converts */
                        if (!vc.mxcsr_ok) {
                            if (ncold + 3 >= DYN_MAX_COLD) goto fail_emit;
                            dyn_emit_mxcsr_guard(&eb, colds, &ncold, ins_va, idx);
                            vc.mxcsr_ok = 1u;
                        }
                        int half_in = (vop == 0x5Au && pp == 0u) || (vop == 0xE6u && pp == 2u);
                        int xmm_out = !vL || (vop == 0x5Au && pp == 1u) || (vop == 0xE6u && (pp == 1u || pp == 3u));
                        int hs;
                        if (half_in) {
                            if (vL) {
                                if (is_vmem) { dyn_emit_ea(&eb, di, HR_R8); if (!dyn_emit_vread16(&eb, colds, &ncold, ins_va, idx, 0, (int)vreg)) goto fail_emit; hs = 0; }
                                else hs = vc_read_xmm(&eb, &vc, (int)vrm, 1);
                            } else {
                                if (is_vmem) {
                                    dyn_emit_ea(&eb, di, HR_R8);
                                    if (!dyn_emit_read(&eb, colds, &ncold, 8, ins_va, idx)) goto fail_emit;
                                    eb_u8(&eb, 0xC4); eb_u8(&eb, 0xE1); eb_u8(&eb, 0xF9); eb_u8(&eb, 0x6E); eb_u8(&eb, 0xC0);
                                    hs = 0;
                                } else hs = vc_read_xmm(&eb, &vc, (int)vrm, 1);
                            }
                        } else if (vL) {
                            if (is_vmem) { dyn_emit_ea(&eb, di, HR_R8); if (!dyn_emit_read32(&eb, colds, &ncold, ins_va, idx, 0)) goto fail_emit; hs = 0; }
                            else hs = vc_read_ymm(&eb, &vc, (int)vrm);
                        } else {
                            if (is_vmem) { dyn_emit_ea(&eb, di, HR_R8); if (!dyn_emit_vread16(&eb, colds, &ncold, ins_va, idx, 0, (int)vreg)) goto fail_emit; hs = 0; }
                            else hs = vc_read_xmm(&eb, &vc, (int)vrm, 1);
                        }
                        if (vL) vc.vex256_dirty = 1u;
                        int hd = xmm_out ? vc_write_vex128(&eb, &vc, (int)vreg, 0) : vc_write_ymm(&eb, &vc, (int)vreg, 0);
                        em_vex_rr(&eb, 1u, pp, vL, 0u, (uint8_t)vop, hd, 0, hs);
                        break;
                    }
                    if (map == 1u && vop == 0x70u && pp >= 1u) { /* VPSHUFD / VPSHUFLW / VPSHUFHW */
                        int hs;
                        if (vL) {
                            if (is_vmem) { dyn_emit_ea(&eb, di, HR_R8); if (!dyn_emit_read32(&eb, colds, &ncold, ins_va, idx, 0)) goto fail_emit; hs = 0; }
                            else hs = vc_read_ymm(&eb, &vc, (int)vrm);
                            int hd = vc_write_ymm(&eb, &vc, (int)vreg, 0);
                            em_vex_rr(&eb, 1u, pp, 1u, 0u, 0x70u, hd, 0, hs);
                            eb_u8(&eb, (uint8_t)vim8);
                        } else {
                            if (is_vmem) { dyn_emit_ea(&eb, di, HR_R8); if (!dyn_emit_vread16(&eb, colds, &ncold, ins_va, idx, 0, (int)vreg)) goto fail_emit; hs = 0; }
                            else hs = vc_read_xmm(&eb, &vc, (int)vrm, 1);
                            int hd = vc_write_vex128(&eb, &vc, (int)vreg, 0);
                            em_vex_rr(&eb, 1u, pp, 0u, 0u, 0x70u, hd, 0, hs);
                            eb_u8(&eb, (uint8_t)vim8);
                        }
                        break;
                    }
                    if (map == 1u && pp == 1u && (vop == 0x71u || vop == 0x72u || vop == 0x73u) && !is_vmem) { /* VPSRL/A/L imm8 */
                        if (vL) {
                            int hs = vc_read_ymm(&eb, &vc, (int)vrm);
                            int hd = vc_write_ymm(&eb, &vc, (int)vvvv, 0);
                            em_vex_rr(&eb, 1u, 1u, 1u, 0u, (uint8_t)vop, (int)vsub3, hd, hs);
                            eb_u8(&eb, (uint8_t)vim8);
                        } else {
                            int hs = vc_read_xmm(&eb, &vc, (int)vrm, 1);
                            int hd = vc_write_vex128(&eb, &vc, (int)vvvv, 0);
                            em_vex_rr(&eb, 1u, 1u, 0u, 0u, (uint8_t)vop, (int)vsub3, hd, hs);
                            eb_u8(&eb, (uint8_t)vim8);
                        }
                        break;
                    }
                    if (map == 1u && pp == 1u &&
                        (vop == 0xD1u || vop == 0xD2u || vop == 0xD3u || vop == 0xE1u || vop == 0xE2u ||
                         vop == 0xF1u || vop == 0xF2u || vop == 0xF3u)) {
                        /* AVX2 vector shift by 128-bit reg/mem: VPSRL/SRA/SLL W/D/Q */
                        int hs;
                        if (is_vmem) { dyn_emit_ea(&eb, di, HR_R8); if (!dyn_emit_vread16(&eb, colds, &ncold, ins_va, idx, 0, (int)vreg)) goto fail_emit; hs = 0; }
                        else hs = vc_read_xmm(&eb, &vc, (int)vrm, 1);
                        if (vL) {
                            int hv = vc_read_ymm(&eb, &vc, (int)vvvv);
                            int hd = vc_write_ymm(&eb, &vc, (int)vreg, 0);
                            em_vex_rr(&eb, 1u, 1u, 1u, 0u, (uint8_t)vop, hd, hv, hs);
                        } else {
                            int hv = vc_read_xmm(&eb, &vc, (int)vvvv, 1);
                            int hd = vc_write_vex128(&eb, &vc, (int)vreg, 0);
                            em_vex_rr(&eb, 1u, 1u, 0u, 0u, (uint8_t)vop, hd, hv, hs);
                        }
                        break;
                    }
                    if (map == 1u &&
                        ((pp <= 1u && (vop == 0x14u || vop == 0x15u || vop == 0x51u || (vop >= 0x54u && vop <= 0x59u) ||
                                       (vop >= 0x5Cu && vop <= 0x5Fu) || vop == 0xC2u || vop == 0xC6u)) ||
                         (pp == 1u && (vop == 0xDBu || vop == 0xDFu || vop == 0xEBu || vop == 0xEFu ||
                          (vop >= 0x60u && vop <= 0x6Du) || vop == 0x74u || vop == 0x75u || vop == 0x76u ||
                          vop == 0xD4u || vop == 0xD5u || vop == 0xD8u || vop == 0xD9u || vop == 0xDAu ||
                          vop == 0xDCu || vop == 0xDDu || vop == 0xDEu || vop == 0xE0u || vop == 0xE3u ||
                          vop == 0xE4u || vop == 0xE5u || vop == 0xE8u || vop == 0xE9u || vop == 0xEAu ||
                          vop == 0xECu || vop == 0xEDu || vop == 0xEEu || vop == 0xF4u || vop == 0xF5u || vop == 0xF6u ||
                          (vop >= 0xF8u && vop <= 0xFEu))))) {
                        /* Zeroing idiom: vpxor/vxorps/vxorpd reg, r, r */
                        if (!is_vmem && vvvv == vrm && (vop == 0xEFu || vop == 0x57u)) {
                            int hd = vL ? vc_write_ymm(&eb, &vc, (int)vreg, 0) : vc_write_vex128(&eb, &vc, (int)vreg, 0);
                            em_vex_rr(&eb, 1u, 1u, 0u, 0u, 0xEFu, hd, hd, hd); /* 0-cycle zero of full 256-bit YMM! */
                            break;
                        }
                        int need_mx = (pp <= 1u) && (vop == 0x51u || vop == 0x58u || vop == 0x59u || vop == 0x5Cu || vop == 0x5Du || vop == 0x5Eu || vop == 0x5Fu || vop == 0xC2u);
                        if (need_mx && !vc.mxcsr_ok) {
                            if (ncold + 3 >= DYN_MAX_COLD) goto fail_emit;
                            dyn_emit_mxcsr_guard(&eb, colds, &ncold, ins_va, idx);
                            vc.mxcsr_ok = 1u;
                        }
                        int is_unary = (vop == 0x51u);
                        int has_vi = (vop == 0xC2u || vop == 0xC6u);
                        if (vL) {
                            int hs;
                            if (is_vmem) {
                                dyn_emit_ea(&eb, di, HR_R8);
                                if (!dyn_emit_read32(&eb, colds, &ncold, ins_va, idx, 0)) goto fail_emit;
                                hs = 0;
                            } else {
                                hs = vc_read_ymm(&eb, &vc, (int)vrm);
                            }
                            int hv = is_unary ? 0 : vc_read_ymm(&eb, &vc, (int)vvvv);
                            int hd = vc_write_ymm(&eb, &vc, (int)vreg, 0);
                            em_vex_rr(&eb, 1u, pp, 1u, 0u, (uint8_t)vop, hd, hv, hs);
                            if (has_vi) eb_u8(&eb, (uint8_t)vim8);
                        } else {
                            int hs;
                            if (is_vmem) {
                                dyn_emit_ea(&eb, di, HR_R8);
                                if (!dyn_emit_vread16(&eb, colds, &ncold, ins_va, idx, 0, (int)vreg)) goto fail_emit;
                                hs = 0;
                            } else {
                                hs = vc_read_xmm(&eb, &vc, (int)vrm, 1);
                            }
                            int hv = is_unary ? 0 : vc_read_xmm(&eb, &vc, (int)vvvv, 1);
                            int hd = vc_write_vex128(&eb, &vc, (int)vreg, 0);
                            em_vex_rr(&eb, 1u, pp, 0u, 0u, (uint8_t)vop, hd, hv, hs);
                            if (has_vi) eb_u8(&eb, (uint8_t)vim8);
                        }
                        break;
                    }
                    if (map == 2u && pp == 1u && vop >= 0x90u && vop <= 0x93u) {
                        /* VGATHER*: checked per-lane soft-MMU via C helper */
                        vc_flush_all(&eb, &vc); vc.mxcsr_ok = 0u; UPDATE_VC_PRE();
                        dyn_emit_ea(&eb, di, HR_R9);
                        em_mov64_rr(&eb, HR_RCX, HR_RBP);
                        em_lea64(&eb, HR_RDX, HR_RBX, -AOT_CTX_RBX_BIAS);
                        em_mov_ri64(&eb, HR_R8, (uint64_t)di->imm);
                        em_save_vol_pinned(&eb);
                        em_call_helper(&eb, DYN_H_AUX2);
                        em_load_vol_pinned(&eb);
                        em_test_rr(&eb, 4, HR_RAX, HR_RAX);
                        uint32_t jvex = em_jcc_rel32(&eb, 5);
                        if (ncold >= DYN_MAX_COLD) goto fail_emit;
                        DynColdFixup *vx = &colds[ncold++];
                        __builtin_memset(vx, 0, sizeof(*vx));
                        vx->kind = 8; vx->steps_pre = idx; vx->steps_post = (uint16_t)(idx + 1u);
                        vx->jcc_off = jvex; vx->ins_va = ins_va; vx->smc_va = next_va;
                        break;
                    }
                    if (map == 2u && pp == 1u && vop >= 0x96u && vop <= 0xBEu &&
                        ((vop & 0x0Fu) == 6u || (vop & 0x0Fu) == 7u || (vop & 0x0Fu) == 8u ||
                         (vop & 0x0Fu) == 0xAu || (vop & 0x0Fu) == 0xCu || (vop & 0x0Fu) == 0xEu)) {
                        /* Fast inline cached Packed FMA3 (128/256-bit PS/PD, hoisted MXCSR guard, zero vzeroupper!) */
                        if (!vc.mxcsr_ok) {
                            if (ncold + 3 >= DYN_MAX_COLD) goto fail_emit;
                            em_ld32(&eb, HR_RAX, HR_RBP, (int32_t)offsetof(AotState, mxcsr));
                            em_alu_ri(&eb, 0, 4, HR_RAX, 0xFFC0);
                            em_alu_ri(&eb, 0, 7, HR_RAX, 0x1F80);
                            uint32_t jmx = em_jcc_rel32(&eb, 5);
                            DynColdFixup *mxf = &colds[ncold++];
                            __builtin_memset(mxf, 0, sizeof(*mxf));
                            mxf->kind = 21; mxf->flags = 1u; mxf->steps_pre = idx; mxf->steps_post = (uint16_t)(s + idx);
                            mxf->jcc_off = jmx; mxf->ins_va = ins_va; mxf->next_va = next_va;
                            vc.mxcsr_ok = 1u;
                        }
                        if (vL) {
                            int hs;
                            if (is_vmem) { dyn_emit_ea(&eb, di, HR_R8); if (!dyn_emit_read32(&eb, colds, &ncold, ins_va, idx, 0)) goto fail_emit; hs = 0; }
                            else hs = vc_read_ymm(&eb, &vc, (int)vrm);
                            int hv = vc_read_ymm(&eb, &vc, (int)vvvv);
                            int hd = vc_write_ymm(&eb, &vc, (int)vreg, 1);
                            em_vex_rr(&eb, 2u, 1u, 1u, vW, (uint8_t)vop, hd, hv, hs);
                        } else {
                            int hs;
                            if (is_vmem) { dyn_emit_ea(&eb, di, HR_R8); if (!dyn_emit_vread16(&eb, colds, &ncold, ins_va, idx, 0, (int)vreg)) goto fail_emit; hs = 0; }
                            else hs = vc_read_xmm(&eb, &vc, (int)vrm, 1);
                            int hv = vc_read_xmm(&eb, &vc, (int)vvvv, 1);
                            int hd = vc_write_vex128(&eb, &vc, (int)vreg, 1);
                            em_vex_rr(&eb, 2u, 1u, 0u, vW, (uint8_t)vop, hd, hv, hs);
                        }
                        break;
                    }
                    if (map == 2u && pp == 1u && vW == 0u && vop == 0x13u) { /* F16C VCVTPH2PS */
                        if (!g_host_has_f16c) {
                            vc_flush_all(&eb, &vc);
                            dyn_emit_exit_rel(&eb, dv, (int64_t)ins_va, idx, AOT_EXIT_FALLBACK);
                            break;
                        }
                        if (!vc.mxcsr_ok) {
                            if (ncold + 3 >= DYN_MAX_COLD) goto fail_emit;
                            dyn_emit_mxcsr_guard(&eb, colds, &ncold, ins_va, idx);
                            vc.mxcsr_ok = 1u;
                        }
                        if (vL) {
                            int hs;
                            if (is_vmem) { dyn_emit_ea(&eb, di, HR_R8); if (!dyn_emit_vread16(&eb, colds, &ncold, ins_va, idx, 0, (int)vreg)) goto fail_emit; hs = 0; }
                            else hs = vc_read_xmm(&eb, &vc, (int)vrm, 1);
                            int hd = vc_write_ymm(&eb, &vc, (int)vreg, 0);
                            em_vex_rr(&eb, 2u, 1u, 1u, 0u, 0x13u, hd, 0, hs);
                        } else {
                            int hs;
                            if (is_vmem) {
                                dyn_emit_ea(&eb, di, HR_R8);
                                if (!dyn_emit_read(&eb, colds, &ncold, 8, ins_va, idx)) goto fail_emit;
                                eb_u8(&eb, 0xC4); eb_u8(&eb, 0xE1); eb_u8(&eb, 0xF9); eb_u8(&eb, 0x6E); eb_u8(&eb, 0xC0);
                                hs = 0;
                            } else {
                                hs = vc_read_xmm(&eb, &vc, (int)vrm, 1);
                            }
                            int hd = vc_write_vex128(&eb, &vc, (int)vreg, 0);
                            em_vex_rr(&eb, 2u, 1u, 0u, 0u, 0x13u, hd, 0, hs);
                        }
                        break;
                    }
                    if (map == 3u && pp == 1u && vW == 0u && vop == 0x1Du) { /* F16C VCVTPS2PH (src=vreg, dst=vrm/mem) */
                        if (!g_host_has_f16c) {
                            vc_flush_all(&eb, &vc);
                            dyn_emit_exit_rel(&eb, dv, (int64_t)ins_va, idx, AOT_EXIT_FALLBACK);
                            break;
                        }
                        if (!vc.mxcsr_ok) {
                            if (ncold + 3 >= DYN_MAX_COLD) goto fail_emit;
                            dyn_emit_mxcsr_guard(&eb, colds, &ncold, ins_va, idx);
                            vc.mxcsr_ok = 1u;
                        }
                        if (vL) {
                            if (is_vmem) {
                                int hs = (vc.g2s[vreg] >= 0 && vc.width[vc.g2s[vreg]] == 2u)
                                       ? vc_read_ymm(&eb, &vc, (int)vreg)
                                       : (vc_copy_to_scratch_ymm(&eb, &vc, (int)vreg, 1), 1);
                                em_vex_rr(&eb, 3u, 1u, 1u, 0u, 0x1Du, hs, 0, 0);
                                eb_u8(&eb, (uint8_t)vim8);
                                UPDATE_VC_PRE();
                                dyn_emit_ea(&eb, di, HR_R8);
                                if (!dyn_emit_vwrite16(&eb, colds, &ncold, ins_va, next_va, idx, 0, 0)) goto fail_emit;
                            } else {
                                int hs = vc_read_ymm(&eb, &vc, (int)vreg);
                                int hd = vc_write_vex128(&eb, &vc, (int)vrm, 0);
                                em_vex_rr(&eb, 3u, 1u, 1u, 0u, 0x1Du, hs, 0, hd);
                                eb_u8(&eb, (uint8_t)vim8);
                            }
                        } else {
                            if (is_vmem) {
                                int hs = (vc.g2s[vreg] >= 0) ? vc_read_xmm(&eb, &vc, (int)vreg, 1)
                                                             : (vc_copy_to_scratch_xmm(&eb, &vc, (int)vreg, 1, 1), 1);
                                em_vex_rr(&eb, 3u, 1u, 0u, 0u, 0x1Du, hs, 0, 0);
                                eb_u8(&eb, (uint8_t)vim8);
                                UPDATE_VC_PRE();
                                dyn_emit_ea(&eb, di, HR_R8);
                                eb_u8(&eb, 0xC4); eb_u8(&eb, 0xC1); eb_u8(&eb, 0xF9); eb_u8(&eb, 0x7E); eb_u8(&eb, 0xC1); /* vmovq r9, xmm0 */
                                if (!dyn_emit_write(&eb, colds, &ncold, 8, ins_va, next_va, idx, 0, next_va)) goto fail_emit;
                            } else {
                                int hs = vc_read_xmm(&eb, &vc, (int)vreg, 1);
                                int hd = vc_write_vex128(&eb, &vc, (int)vrm, 0);
                                em_vex_rr(&eb, 3u, 1u, 0u, 0u, 0x1Du, hs, 0, hd);
                                eb_u8(&eb, (uint8_t)vim8);
                            }
                        }
                        break;
                    }
                    if (map == 2u && !vL && pp == 1u && vop >= 0x99u && vop <= 0xBFu &&
                        ((vop & 0x0Fu) == 9u || (vop & 0x0Fu) == 0xBu || (vop & 0x0Fu) == 0xDu || (vop & 0x0Fu) == 0xFu)) {
                        /* Fast inline cached Scalar FMA3 */
                        if (!vc.mxcsr_ok) {
                            if (ncold + 3 >= DYN_MAX_COLD) goto fail_emit;
                            dyn_emit_mxcsr_guard(&eb, colds, &ncold, ins_va, idx);
                            vc.mxcsr_ok = 1u;
                        }
                        int hs;
                        if (is_vmem) {
                            dyn_emit_ea(&eb, di, HR_R8);
                            if (!dyn_emit_read(&eb, colds, &ncold, vW ? 8 : 4, ins_va, idx)) goto fail_emit;
                            eb_u8(&eb, 0xC4); eb_u8(&eb, 0xE1); eb_u8(&eb, 0xF9); eb_u8(&eb, 0x6E); eb_u8(&eb, 0xC0);
                            hs = 0;
                        } else {
                            hs = vc_read_xmm(&eb, &vc, (int)vrm, 1);
                        }
                        int hv = vc_read_xmm(&eb, &vc, (int)vvvv, 1);
                        int hd = vc_write_vex128(&eb, &vc, (int)vreg, 1);
                        em_vex_rr(&eb, 2u, 1u, 0u, vW, (uint8_t)vop, hd, hv, hs);
                        break;
                    }
                    if (map == 2u && pp == 1u && ((vop >= 0x20u && vop <= 0x25u) || (vop >= 0x30u && vop <= 0x35u))) { /* VPMOVSX/ZX */
                        uint32_t nb = (vop == 0x20u || vop == 0x30u || vop == 0x23u || vop == 0x33u || vop == 0x25u || vop == 0x35u) ? (vL ? 16u : 8u)
                                    : (vop == 0x21u || vop == 0x31u || vop == 0x24u || vop == 0x34u) ? (vL ? 8u : 4u) : (vL ? 4u : 2u);
                        int hs;
                        if (is_vmem) {
                            dyn_emit_ea(&eb, di, HR_R8);
                            if (nb == 16u) {
                                if (!dyn_emit_vread16(&eb, colds, &ncold, ins_va, idx, 0, (int)vreg)) goto fail_emit;
                            } else {
                                if (!dyn_emit_read(&eb, colds, &ncold, (int)nb, ins_va, idx)) goto fail_emit;
                                eb_u8(&eb, 0xC4); eb_u8(&eb, 0xE1); eb_u8(&eb, 0xF9); eb_u8(&eb, 0x6E); eb_u8(&eb, 0xC0);
                            }
                            hs = 0;
                        } else {
                            hs = vc_read_xmm(&eb, &vc, (int)vrm, 1);
                        }
                        int hd = vL ? vc_write_ymm(&eb, &vc, (int)vreg, 0) : vc_write_vex128(&eb, &vc, (int)vreg, 0);
                        em_vex_rr(&eb, 2u, 1u, vL, 0u, (uint8_t)vop, hd, 0, hs);
                        break;
                    }
                    if (map == 2u && pp == 1u && vop >= 0x1Cu && vop <= 0x1Eu) { /* VPABSB/W/D unary */
                        if (vL) {
                            int hs;
                            if (is_vmem) { dyn_emit_ea(&eb, di, HR_R8); if (!dyn_emit_read32(&eb, colds, &ncold, ins_va, idx, 0)) goto fail_emit; hs = 0; }
                            else hs = vc_read_ymm(&eb, &vc, (int)vrm);
                            int hd = vc_write_ymm(&eb, &vc, (int)vreg, 0);
                            em_vex_rr(&eb, 2u, 1u, 1u, 0u, (uint8_t)vop, hd, 0, hs);
                        } else {
                            int hs;
                            if (is_vmem) { dyn_emit_ea(&eb, di, HR_R8); if (!dyn_emit_vread16(&eb, colds, &ncold, ins_va, idx, 0, (int)vreg)) goto fail_emit; hs = 0; }
                            else hs = vc_read_xmm(&eb, &vc, (int)vrm, 1);
                            int hd = vc_write_vex128(&eb, &vc, (int)vreg, 0);
                            em_vex_rr(&eb, 2u, 1u, 0u, 0u, (uint8_t)vop, hd, 0, hs);
                        }
                        break;
                    }
                    if (map == 2u && pp == 1u &&
                        ((vop >= 0x01u && vop <= 0x0Du) || (vL && (vop == 0x16u || vop == 0x36u)) ||
                         vop == 0x28u || vop == 0x29u || vop == 0x2Bu || vop == 0x37u || (vop >= 0x38u && vop <= 0x40u) ||
                         vop == 0x45u || vop == 0x46u || vop == 0x47u)) {
                        /* Fast inline cached AVX2 0F38 packed integer ALU */
                        uint32_t wbit = (vop >= 0x45u && vop <= 0x47u) ? vW : 0u;
                        if (vL) {
                            int hs;
                            if (is_vmem) { dyn_emit_ea(&eb, di, HR_R8); if (!dyn_emit_read32(&eb, colds, &ncold, ins_va, idx, 0)) goto fail_emit; hs = 0; }
                            else hs = vc_read_ymm(&eb, &vc, (int)vrm);
                            int hv = vc_read_ymm(&eb, &vc, (int)vvvv);
                            int hd = vc_write_ymm(&eb, &vc, (int)vreg, 0);
                            em_vex_rr(&eb, 2u, 1u, 1u, wbit, (uint8_t)vop, hd, hv, hs);
                        } else {
                            int hs;
                            if (is_vmem) { dyn_emit_ea(&eb, di, HR_R8); if (!dyn_emit_vread16(&eb, colds, &ncold, ins_va, idx, 0, (int)vreg)) goto fail_emit; hs = 0; }
                            else hs = vc_read_xmm(&eb, &vc, (int)vrm, 1);
                            int hv = vc_read_xmm(&eb, &vc, (int)vvvv, 1);
                            int hd = vc_write_vex128(&eb, &vc, (int)vreg, 0);
                            em_vex_rr(&eb, 2u, 1u, 0u, wbit, (uint8_t)vop, hd, hv, hs);
                        }
                        break;
                    }
                    if (map == 2u && !vL && pp == 1u && vop >= 0xDBu && vop <= 0xDFu) { /* VEX AES-NI: VAES* */
                        if (!g_host_has_aes) {
                            vc_flush_all(&eb, &vc);
                            dyn_emit_exit_rel(&eb, dv, (int64_t)ins_va, idx, AOT_EXIT_FALLBACK);
                            break;
                        }
                        int hs;
                        if (is_vmem) { dyn_emit_ea(&eb, di, HR_R8); if (!dyn_emit_vread16(&eb, colds, &ncold, ins_va, idx, 0, (int)vreg)) goto fail_emit; hs = 0; }
                        else hs = vc_read_xmm(&eb, &vc, (int)vrm, 1);
                        if (vop == 0xDBu) {
                            int hd = vc_write_vex128(&eb, &vc, (int)vreg, 0);
                            em_vex_rr(&eb, 2u, 1u, 0u, 0u, 0xDBu, hd, 0, hs);
                        } else {
                            int hv = vc_read_xmm(&eb, &vc, (int)vvvv, 1);
                            int hd = vc_write_vex128(&eb, &vc, (int)vreg, 0);
                            em_vex_rr(&eb, 2u, 1u, 0u, 0u, (uint8_t)vop, hd, hv, hs);
                        }
                        break;
                    }
                    if (map == 3u && !vL && pp == 1u && vop == 0xDFu) { /* VAESKEYGENASSIST */
                        if (!g_host_has_aes) {
                            vc_flush_all(&eb, &vc);
                            dyn_emit_exit_rel(&eb, dv, (int64_t)ins_va, idx, AOT_EXIT_FALLBACK);
                            break;
                        }
                        int hs;
                        if (is_vmem) { dyn_emit_ea(&eb, di, HR_R8); if (!dyn_emit_vread16(&eb, colds, &ncold, ins_va, idx, 0, (int)vreg)) goto fail_emit; hs = 0; }
                        else hs = vc_read_xmm(&eb, &vc, (int)vrm, 1);
                        int hd = vc_write_vex128(&eb, &vc, (int)vreg, 0);
                        em_vex_rr(&eb, 3u, 1u, 0u, 0u, 0xDFu, hd, 0, hs);
                        eb_u8(&eb, (uint8_t)vim8);
                        break;
                    }
                    if (map == 3u && pp == 1u && !vL && (vop == 0x14u || vop == 0x15u || vop == 0x16u || vop == 0x20u || vop == 0x22u || vop == 0x44u || vop == 0x0Au || vop == 0x0Bu)) {
                        if (vop == 0x14u || vop == 0x15u || vop == 0x16u) { /* VPEXTRB/W/D/Q */
                            uint32_t wb = (vop == 0x16u && vW) ? 1u : 0u;
                            if (is_vmem) {
                                int hs = (vc.g2s[vreg] >= 0) ? vc_read_xmm(&eb, &vc, (int)vreg, 1)
                                                             : (vc_copy_to_scratch_xmm(&eb, &vc, (int)vreg, 1, 1), 1);
                                em_vex_rr(&eb, 3u, 1u, 0u, wb, (uint8_t)vop, hs, 0, HR_RAX);
                                eb_u8(&eb, (uint8_t)vim8);
                                int ww = (vop == 0x14u) ? 1 : (vop == 0x15u) ? 2 : (vW ? 8 : 4);
                                em_mov64_rr(&eb, HR_R9, HR_RAX);
                                dyn_emit_ea(&eb, di, HR_R8);
                                if (!dyn_emit_write(&eb, colds, &ncold, ww, ins_va, next_va, idx, 0, next_va)) goto fail_emit;
                            } else {
                                int hs = vc_read_xmm(&eb, &vc, (int)vreg, 1);
                                em_vex_rr(&eb, 3u, 1u, 0u, wb, (uint8_t)vop, hs, 0, HR_RAX);
                                eb_u8(&eb, (uint8_t)vim8);
                                int gw = (vop == 0x16u) ? (vW ? 8 : 4) : 8;
                                em_put_gr(&eb, (int)vrm, HR_RAX, gw, 0);
                            }
                        } else if (vop == 0x20u || vop == 0x22u) { /* VPINSRB/D/Q */
                            int rw = (vop == 0x20u) ? (is_vmem ? 1 : 4) : (vW ? 8 : 4);
                            if (is_vmem) { dyn_emit_ea(&eb, di, HR_R8); if (!dyn_emit_read(&eb, colds, &ncold, rw, ins_va, idx)) goto fail_emit; }
                            else em_get_gr(&eb, HR_RAX, (int)vrm, rw, 0);
                            int hv = vc_read_xmm(&eb, &vc, (int)vvvv, 1);
                            int hd = vc_write_vex128(&eb, &vc, (int)vreg, 0);
                            em_vex_rr(&eb, 3u, 1u, 0u, (vop == 0x22u && vW) ? 1u : 0u, (uint8_t)vop, hd, hv, HR_RAX);
                            eb_u8(&eb, (uint8_t)vim8);
                        } else if (vop == 0x44u) { /* VPCLMULQDQ */
                            int hs;
                            if (is_vmem) { dyn_emit_ea(&eb, di, HR_R8); if (!dyn_emit_vread16(&eb, colds, &ncold, ins_va, idx, 0, (int)vreg)) goto fail_emit; hs = 0; }
                            else hs = vc_read_xmm(&eb, &vc, (int)vrm, 1);
                            int hv = vc_read_xmm(&eb, &vc, (int)vvvv, 1);
                            int hd = vc_write_vex128(&eb, &vc, (int)vreg, 0);
                            em_vex_rr(&eb, 3u, 1u, 0u, 0u, 0x44u, hd, hv, hs);
                            eb_u8(&eb, (uint8_t)vim8);
                        } else { /* VROUNDSS / VROUNDSD */
                            if (!vc.mxcsr_ok) {
                                if (ncold + 3 >= DYN_MAX_COLD) goto fail_emit;
                                dyn_emit_mxcsr_guard(&eb, colds, &ncold, ins_va, idx);
                                vc.mxcsr_ok = 1u;
                            }
                            int hs;
                            if (is_vmem) {
                                dyn_emit_ea(&eb, di, HR_R8);
                                if (!dyn_emit_read(&eb, colds, &ncold, vop == 0x0Bu ? 8 : 4, ins_va, idx)) goto fail_emit;
                                eb_u8(&eb, 0xC4); eb_u8(&eb, 0xE1); eb_u8(&eb, 0xF9); eb_u8(&eb, 0x6E); eb_u8(&eb, 0xC0);
                                hs = 0;
                            } else hs = vc_read_xmm(&eb, &vc, (int)vrm, 1);
                            int hv = vc_read_xmm(&eb, &vc, (int)vvvv, 1);
                            int hd = vc_write_vex128(&eb, &vc, (int)vreg, 0);
                            em_vex_rr(&eb, 3u, 1u, 0u, 0u, (uint8_t)vop, hd, hv, hs);
                            eb_u8(&eb, (uint8_t)vim8);
                        }
                        break;
                    }
                    if (map == 3u && pp == 1u && vL && (vop == 0x18u || vop == 0x38u)) { /* VINSERTF128/I128 */
                        int hs;
                        if (is_vmem) { dyn_emit_ea(&eb, di, HR_R8); if (!dyn_emit_vread16(&eb, colds, &ncold, ins_va, idx, 0, (int)vreg)) goto fail_emit; hs = 0; }
                        else hs = vc_read_xmm(&eb, &vc, (int)vrm, 1);
                        int hv = vc_read_ymm(&eb, &vc, (int)vvvv);
                        int hd = vc_write_ymm(&eb, &vc, (int)vreg, 0);
                        em_vex_rr(&eb, 3u, 1u, 1u, 0u, (uint8_t)vop, hd, hv, hs);
                        eb_u8(&eb, (uint8_t)(vim8 & 1u));
                        break;
                    }
                    if (map == 3u && pp == 1u && vL && (vop == 0x19u || vop == 0x39u)) { /* VEXTRACTF128/I128 (both lanes, reg & mem) */
                        if (is_vmem) {
                            int hs = (vc.g2s[vreg] >= 0 && vc.width[vc.g2s[vreg]] == 2u)
                                   ? vc_read_ymm(&eb, &vc, (int)vreg)
                                   : (vc_copy_to_scratch_ymm(&eb, &vc, (int)vreg, 1), 1);
                            em_vex_rr(&eb, 3u, 1u, 1u, 0u, (uint8_t)vop, hs, 0, 0);
                            eb_u8(&eb, (uint8_t)(vim8 & 1u));
                            UPDATE_VC_PRE();
                            dyn_emit_ea(&eb, di, HR_R8);
                            if (!dyn_emit_vwrite16(&eb, colds, &ncold, ins_va, next_va, idx, 0, (int)vreg)) goto fail_emit;
                        } else {
                            int hs = vc_read_ymm(&eb, &vc, (int)vreg);
                            int hd = vc_write_vex128(&eb, &vc, (int)vrm, 0);
                            em_vex_rr(&eb, 3u, 1u, 1u, 0u, (uint8_t)vop, hs, 0, hd);
                            eb_u8(&eb, (uint8_t)(vim8 & 1u));
                        }
                        break;
                    }
                    if (map == 3u && pp == 1u && vL && vW && (vop == 0x00u || vop == 0x01u)) { /* VPERMQ / VPERMPD */
                        int hs;
                        if (is_vmem) { dyn_emit_ea(&eb, di, HR_R8); if (!dyn_emit_read32(&eb, colds, &ncold, ins_va, idx, 0)) goto fail_emit; hs = 0; }
                        else hs = vc_read_ymm(&eb, &vc, (int)vrm);
                        int hd = vc_write_ymm(&eb, &vc, (int)vreg, 0);
                        em_vex_rr(&eb, 3u, 1u, 1u, 1u, (uint8_t)vop, hd, 0, hs);
                        eb_u8(&eb, (uint8_t)vim8);
                        break;
                    }
                    if (map == 3u && pp == 1u && vW == 0u && (vop == 0x04u || vop == 0x05u)) { /* VPERMILPS / VPERMILPD imm8 */
                        if (vL) {
                            int hs;
                            if (is_vmem) { dyn_emit_ea(&eb, di, HR_R8); if (!dyn_emit_read32(&eb, colds, &ncold, ins_va, idx, 0)) goto fail_emit; hs = 0; }
                            else hs = vc_read_ymm(&eb, &vc, (int)vrm);
                            int hd = vc_write_ymm(&eb, &vc, (int)vreg, 0);
                            em_vex_rr(&eb, 3u, 1u, 1u, 0u, (uint8_t)vop, hd, 0, hs);
                            eb_u8(&eb, (uint8_t)vim8);
                        } else {
                            int hs;
                            if (is_vmem) { dyn_emit_ea(&eb, di, HR_R8); if (!dyn_emit_vread16(&eb, colds, &ncold, ins_va, idx, 0, (int)vreg)) goto fail_emit; hs = 0; }
                            else hs = vc_read_xmm(&eb, &vc, (int)vrm, 1);
                            int hd = vc_write_vex128(&eb, &vc, (int)vreg, 0);
                            em_vex_rr(&eb, 3u, 1u, 0u, 0u, (uint8_t)vop, hd, 0, hs);
                            eb_u8(&eb, (uint8_t)vim8);
                        }
                        break;
                    }
                    if (map == 3u && pp == 1u && vW == 0u && (vop == 0x4Au || vop == 0x4Bu || vop == 0x4Cu)) { /* VBLENDVPS / VBLENDVPD / VPBLENDVB */
                        uint32_t mreg = (vim8 >> 4) & 15u;
                        if (vL) {
                            int hs;
                            if (is_vmem) { dyn_emit_ea(&eb, di, HR_R8); if (!dyn_emit_read32(&eb, colds, &ncold, ins_va, idx, 0)) goto fail_emit; hs = 0; }
                            else hs = vc_read_ymm(&eb, &vc, (int)vrm);
                            int hv = vc_read_ymm(&eb, &vc, (int)vvvv);
                            int hm = vc_read_ymm(&eb, &vc, (int)mreg);
                            int hd = vc_write_ymm(&eb, &vc, (int)vreg, 0);
                            em_vex_rr(&eb, 3u, 1u, 1u, 0u, (uint8_t)vop, hd, hv, hs);
                            eb_u8(&eb, (uint8_t)((hm & 15) << 4));
                        } else {
                            int hs;
                            if (is_vmem) { dyn_emit_ea(&eb, di, HR_R8); if (!dyn_emit_vread16(&eb, colds, &ncold, ins_va, idx, 0, (int)vreg)) goto fail_emit; hs = 0; }
                            else hs = vc_read_xmm(&eb, &vc, (int)vrm, 1);
                            int hv = vc_read_xmm(&eb, &vc, (int)vvvv, 1);
                            int hm = vc_read_xmm(&eb, &vc, (int)mreg, 1);
                            int hd = vc_write_vex128(&eb, &vc, (int)vreg, 0);
                            em_vex_rr(&eb, 3u, 1u, 0u, 0u, (uint8_t)vop, hd, hv, hs);
                            eb_u8(&eb, (uint8_t)((hm & 15) << 4));
                        }
                        break;
                    }
                    if (map == 2u && pp == 1u && vL && is_vmem && (vop == 0x1Au || vop == 0x5Au)) { /* VBROADCASTF128/I128 */
                        dyn_emit_ea(&eb, di, HR_R8);
                        if (!dyn_emit_vread16(&eb, colds, &ncold, ins_va, idx, 0, (int)vreg)) goto fail_emit;
                        int hd = vc_write_ymm(&eb, &vc, (int)vreg, 0);
                        em_vex_rr(&eb, 3u, 1u, 1u, 0u, 0x38u, hd, 0, 0);
                        eb_u8(&eb, 0x01);
                        break;
                    }
                    if (map == 2u && pp == 1u && (vop == 0x18u || vop == 0x58u || vop == 0x19u || vop == 0x59u || vop == 0x78u || vop == 0x79u)) {
                        /* VPBROADCAST B/W/D/Q + VBROADCASTSS/SD */
                        int bsz = (vop == 0x78u) ? 1 : (vop == 0x79u) ? 2 : (vop == 0x18u || vop == 0x58u) ? 4 : 8;
                        uint8_t bop = (vop == 0x78u) ? 0x78u : (vop == 0x79u) ? 0x79u : (vop == 0x18u || vop == 0x58u) ? 0x58u : 0x59u;
                        int hs;
                        if (is_vmem) {
                            dyn_emit_ea(&eb, di, HR_R8);
                            if (!dyn_emit_read(&eb, colds, &ncold, bsz, ins_va, idx)) goto fail_emit;
                            eb_u8(&eb, 0xC4); eb_u8(&eb, 0xE1); eb_u8(&eb, 0xF9); eb_u8(&eb, 0x6E); eb_u8(&eb, 0xC0); /* vmovq xmm0, rax */
                            hs = 0;
                        } else {
                            hs = vc_read_xmm(&eb, &vc, (int)vrm, 1);
                        }
                        int hd = vL ? vc_write_ymm(&eb, &vc, (int)vreg, 0) : vc_write_vex128(&eb, &vc, (int)vreg, 0);
                        em_vex_rr(&eb, 2u, 1u, vL, 0u, bop, hd, 0, hs);
                        break;
                    }
                    if (map == 2u && pp == 1u && (vop == 0x17u || vop == 0x0Eu || vop == 0x0Fu)) { /* VPTEST / VTESTPS / VTESTPD */
                        if (vL) {
                            int hs;
                            if (is_vmem) {
                                dyn_emit_ea(&eb, di, HR_R8);
                                if (!dyn_emit_read32(&eb, colds, &ncold, ins_va, idx, 0)) goto fail_emit;
                                hs = 0;
                            } else hs = vc_read_ymm(&eb, &vc, (int)vrm);
                            int hd = vc_read_ymm(&eb, &vc, (int)vreg);
                            em_vex_rr(&eb, 2u, 1u, 1u, 0u, (uint8_t)vop, hd, 0, hs);
                        } else {
                            int hs;
                            if (is_vmem) {
                                dyn_emit_ea(&eb, di, HR_R8);
                                if (!dyn_emit_vread16(&eb, colds, &ncold, ins_va, idx, 0, (int)vreg)) goto fail_emit;
                                hs = 0;
                            } else hs = vc_read_xmm(&eb, &vc, (int)vrm, 1);
                            int hd = vc_read_xmm(&eb, &vc, (int)vreg, 1);
                            em_vex_rr(&eb, 2u, 1u, 0u, 0u, (uint8_t)vop, hd, 0, hs);
                        }
                        eb_u8(&eb, 0x9F);
                        eb_u8(&eb, 0x0F); eb_u8(&eb, 0xB6); eb_u8(&eb, 0xC4);
                        em_alu_ri(&eb, 0, 4, HR_RAX, 0x41); /* ZF | CF */
                        em_update_rflags(&eb, 0x8D5u, HR_RAX);
                        break;
                    }
                    if (map == 2u && pp == 1u && vop == 0x00u) { /* VPSHUFB */
                        if (vL) {
                            int hs;
                            if (is_vmem) { dyn_emit_ea(&eb, di, HR_R8); if (!dyn_emit_read32(&eb, colds, &ncold, ins_va, idx, 0)) goto fail_emit; hs = 0; }
                            else hs = vc_read_ymm(&eb, &vc, (int)vrm);
                            int hv = vc_read_ymm(&eb, &vc, (int)vvvv);
                            int hd = vc_write_ymm(&eb, &vc, (int)vreg, 0);
                            em_vex_rr(&eb, 2u, 1u, 1u, 0u, 0x00u, hd, hv, hs);
                        } else {
                            int hs;
                            if (is_vmem) { dyn_emit_ea(&eb, di, HR_R8); if (!dyn_emit_vread16(&eb, colds, &ncold, ins_va, idx, 0, (int)vreg)) goto fail_emit; hs = 0; }
                            else hs = vc_read_xmm(&eb, &vc, (int)vrm, 1);
                            int hv = vc_read_xmm(&eb, &vc, (int)vvvv, 1);
                            int hd = vc_write_vex128(&eb, &vc, (int)vreg, 0);
                            em_vex_rr(&eb, 2u, 1u, 0u, 0u, 0x00u, hd, hv, hs);
                        }
                        break;
                    }
                    if (map == 3u && pp == 1u &&
                        (vop == 0x02u || vop == 0x0Cu || vop == 0x0Du || vop == 0x0Eu || vop == 0x0Fu ||
                         (vL && (vop == 0x06u || vop == 0x46u)))) {
                        /* VPBLENDD / VBLENDPS / VBLENDPD / VPBLENDW / VPALIGNR / VPERM2F128 / VPERM2I128 */
                        if (vL) {
                            int hs;
                            if (is_vmem) { dyn_emit_ea(&eb, di, HR_R8); if (!dyn_emit_read32(&eb, colds, &ncold, ins_va, idx, 0)) goto fail_emit; hs = 0; }
                            else hs = vc_read_ymm(&eb, &vc, (int)vrm);
                            int hv = vc_read_ymm(&eb, &vc, (int)vvvv);
                            int hd = vc_write_ymm(&eb, &vc, (int)vreg, 0);
                            em_vex_rr(&eb, 3u, 1u, 1u, 0u, (uint8_t)vop, hd, hv, hs);
                            eb_u8(&eb, (uint8_t)vim8);
                        } else {
                            int hs;
                            if (is_vmem) { dyn_emit_ea(&eb, di, HR_R8); if (!dyn_emit_vread16(&eb, colds, &ncold, ins_va, idx, 0, (int)vreg)) goto fail_emit; hs = 0; }
                            else hs = vc_read_xmm(&eb, &vc, (int)vrm, 1);
                            int hv = vc_read_xmm(&eb, &vc, (int)vvvv, 1);
                            int hd = vc_write_vex128(&eb, &vc, (int)vreg, 0);
                            em_vex_rr(&eb, 3u, 1u, 0u, 0u, (uint8_t)vop, hd, hv, hs);
                            eb_u8(&eb, (uint8_t)vim8);
                        }
                        break;
                    }
                    vc_flush_all(&eb, &vc); vc.mxcsr_ok = 0u; UPDATE_VC_PRE();
                    if (di->flags & DF_MEM) dyn_emit_ea(&eb, di, HR_R9);
                    else em_mov_ri32(&eb, HR_R9, 0u);
                    em_flush_pinned(&eb);
                    em_mov64_rr(&eb, HR_RCX, HR_RBP);
                    em_lea64(&eb, HR_RDX, HR_RBX, -AOT_CTX_RBX_BIAS);
                    em_mov_ri64(&eb, HR_R8, (uint64_t)di->imm);
                    em_call_helper(&eb, DYN_H_AUX2);
                    em_reload_pinned(&eb);
                    em_test_rr(&eb, 4, HR_RAX, HR_RAX);
                    uint32_t jvex = em_jcc_rel32(&eb, 5); /* jne cold_vex_exit */
                    if (ncold >= DYN_MAX_COLD) goto fail_emit;
                    DynColdFixup *vx = &colds[ncold++];
                    __builtin_memset(vx, 0, sizeof(*vx));
                    vx->kind = 8; vx->steps_pre = idx; vx->steps_post = (uint16_t)(idx + 1u);
                    vx->jcc_off = jvex; vx->ins_va = ins_va; vx->smc_va = next_va;
                    break;
                }

                /* ---------- Control Flow ---------- */
                case DOP_JMP: {
                    vc_flush_all(&eb, &vc); UPDATE_VC_PRE();
                    int64_t rel_off = (int64_t)di->end + di->imm;
                    int tbb = (rel_off >= 0 && rel_off < 4096) ? FIND_BB((uint16_t)rel_off) : -1;
                    if (tbb >= 0) {
                        em_sub_rem(&eb, (int32_t)(idx + 1u));
                        if (tbb <= bi || rel_off <= (int64_t)bb_off[bi]) {
                            uint32_t jb = em_jcc_rel32(&eb, 14); /* jle budget */
                            if (ncold >= DYN_MAX_COLD) goto fail_emit;
                            DynColdFixup *bf = &colds[ncold++];
                            __builtin_memset(bf, 0, sizeof(*bf));
                            bf->kind = 4; bf->w = AOT_EXIT_BUDGET; bf->steps_pre = 0; bf->jcc_off = jb; bf->ins_va = (uint64_t)rel_off;
                        }
                        if (tbb <= bi) {
                            uint32_t at = em_jmp_rel32(&eb);
                            eb_patch32(&eb, at, (int32_t)(bb_code_off[tbb] - (at + 4u)));
                        } else {
                            brfix[nbrfix++] = (DynBranchFixup){ em_jmp_rel32(&eb), (uint16_t)tbb };
                        }
                    } else {
                        if (!dyn_emit_link_chain(&eb, dv, colds, &ncold, rel_off, (uint16_t)(idx + 1u), DYN_IS_RO_TGT(rel_off))) goto fail_emit;
                    }
                    break;
                }
                case DOP_JRCXZ:
                case DOP_JCC: {
                    if (di->pad & 0x08u) { /* vc already flushed right before deferred flag producer */ }
                    else if (vec_loop_active) { vc_flush_nonpinned(&eb, &vc); UPDATE_VC_PRE(); }
                    else                      { vc_flush_all(&eb, &vc);       UPDATE_VC_PRE(); }
                    int64_t rel_off = (int64_t)di->end + di->imm;
                    int tbb = (rel_off >= 0 && rel_off < 4096) ? FIND_BB((uint16_t)rel_off) : -1;
                    int fbb = (di->end < 4096u) ? FIND_BB(di->end) : -1;
                    int hcc;
                    if (di->op == DOP_JRCXZ) {
                        em_get_gr(&eb, HR_RAX, 1, di->w, 0);
                        em_test_rr(&eb, di->w, HR_RAX, HR_RAX);
                        hcc = 4; /* JE (ZF=1 iff RCX/ECX == 0); guest st->rflags untouched */
                    } else if (di->pad & 0x08u) {
                        hcc = (int)di->sub; /* Deferred producer left host hardware flags live! */
                    } else if (fused_jcc[bi] >= 0) {
                        const DynInsn *pr = &insns[s + fused_jcc[bi]];
                        int pw = pr->w;
                        int pdhi = (pr->flags & DF_DHI8) != 0, pshi = (pr->flags & DF_SHI8) != 0;
                        uint64_t pr_va = (uint64_t)pr->off;
                        if (pr->op >= DOP_ALU_RR && pr->op <= DOP_ALU_MI) {
                            int psub = pr->sub;
                            if (pr->op == DOP_ALU_MR || pr->op == DOP_ALU_MI) {
                                /* CMP [mem], reg/imm */
                                dyn_emit_ea(&eb, pr, HR_R8);
                                if (!dyn_emit_fast_read_to(&eb, colds, &ncold, pr, pw, pr_va, (uint16_t)(idx - 1u), HR_RAX)) goto fail_emit;
                                if (pr->op == DOP_ALU_MR) em_get_gr(&eb, HR_R9, pr->src, pw, pshi);
                                else em_mov_ri64(&eb, HR_R9, (uint64_t)pr->imm);
                                em_alu_rr(&eb, pw, 7, HR_RAX, HR_R9);
                            } else {
                                /* CMP or ADD/OR/AND/SUB/XOR reg, reg/imm/mem */
                                int pdh = (!pdhi && (pw == 8 || pw == 4)) ? dyn_pin_hr(pr->dst) : -1;
                                if (pdh >= 0 && pr->op == DOP_ALU_RI && pr->imm >= -0x80000000LL && pr->imm <= 0x7FFFFFFFLL) {
                                    em_alu_ri(&eb, pw == 8, psub, pdh, (int32_t)pr->imm);
                                } else if (pdh >= 0 && pr->op == DOP_ALU_RR && !pshi && dyn_pin_hr(pr->src) >= 0) {
                                    em_alu_rr(&eb, pw, psub, pdh, dyn_pin_hr(pr->src));
                                } else {
                                    if (pr->op == DOP_ALU_RM) {
                                        dyn_emit_ea(&eb, pr, HR_R8);
                                        if (!dyn_emit_fast_read_to(&eb, colds, &ncold, pr, pw, pr_va, (uint16_t)(idx - 1u), HR_R9)) goto fail_emit;
                                    } else if (pr->op == DOP_ALU_RR) {
                                        em_get_gr(&eb, HR_R9, pr->src, pw, pshi);
                                    } else {
                                        em_mov_ri64(&eb, HR_R9, (uint64_t)pr->imm);
                                    }
                                    int lhs = (pdh >= 0) ? pdh : HR_RDX;
                                    if (pdh < 0) em_get_gr(&eb, HR_RDX, pr->dst, pw, pdhi);
                                    em_alu_rr(&eb, pw, psub, lhs, HR_R9);
                                    /* em_put_gr with is_hi8==0 emits ONLY mov instructions (preserves hardware flags!) */
                                    if (psub != 7 && pdh < 0) em_put_gr(&eb, pr->dst, HR_RDX, pw, 0);
                                }
                            }
                        } else if (pr->op == DOP_INCDEC_R) {
                            if (incdec_reason[bi] != ID_HIT) goto fail_emit;
                            em_incdec_count(&eb, ID_HIT);
#if CHRIX_RULE_STATS
                            rule_begin = em_incdec_reg(&eb, pr, 0);
#else
                            em_incdec_reg(&eb, pr, 0);
#endif
                        } else if (pr->op == DOP_SSE_PCMPSTR) {
                            if (pr->flags & DF_MEM) {
                                dyn_emit_ea(&eb, pr, HR_R8);
                                if (!dyn_emit_read16(&eb, colds, &ncold, pr_va, (uint16_t)(idx - 1u), 1, pr->dst)) goto fail_emit;
                            } else {
                                em_movdqu_ld(&eb, 0, HR_RBP, (int32_t)(offsetof(AotState, xmm) + (size_t)pr->src * 16u));
                            }
                            em_movdqu_ld(&eb, 1, HR_RBP, (int32_t)(offsetof(AotState, xmm) + (size_t)pr->dst * 16u));
                            if (pr->sub <= 1u) {
                                em_get_gr(&eb, HR_RAX, 0, pw, 0);
                                em_get_gr(&eb, HR_RDX, 2, pw, 0);
                            }
                            eb_u8(&eb, 0x66);
                            if (pr->sub <= 1u && pw == 8) eb_u8(&eb, 0x48);
                            eb_u8(&eb, 0x0F); eb_u8(&eb, 0x3A); eb_u8(&eb, (uint8_t)(0x60u + pr->sub)); eb_u8(&eb, 0xC8); eb_u8(&eb, (uint8_t)pr->imm);
                            /* em_put_gr emits pure MOV -> preserves hardware SSE4.2 flags directly for Jcc! */
                            em_put_gr(&eb, 1, HR_RCX, 8, 0);
                        } else {
                            /* TEST */
                            if (pr->op == DOP_TEST_MR || pr->op == DOP_TEST_MI) {
                                dyn_emit_ea(&eb, pr, HR_R8);
                                if (!dyn_emit_fast_read_to(&eb, colds, &ncold, pr, pw, pr_va, (uint16_t)(idx - 1u), HR_RAX)) goto fail_emit;
                                if (pr->op == DOP_TEST_MR) em_get_gr(&eb, HR_R9, pr->src, pw, pshi);
                                else em_mov_ri64(&eb, HR_R9, (uint64_t)pr->imm);
                                em_test_rr(&eb, pw, HR_RAX, HR_R9);
                            } else {
                                int pdh = (!pdhi && (pw == 8 || pw == 4)) ? dyn_pin_hr(pr->dst) : -1;
                                if (pr->op == DOP_TEST_RI && pdh < 0 && !pdhi &&
                                    (pw == 4 || (pw == 8 && pr->imm >= -0x80000000LL && pr->imm <= 0x7FFFFFFFLL))) {
                                    em_rex(&eb, pw == 8, 0, 0, HR_RBP); eb_u8(&eb, 0xF7);
                                    em_mem_disp(&eb, 0, HR_RBP, pr->dst * 8); eb_u32(&eb, (uint32_t)(int32_t)pr->imm);
                                } else {
                                    int lhs = (pdh >= 0) ? pdh : HR_RDX;
                                    if (pdh < 0) em_get_gr(&eb, HR_RDX, pr->dst, pw, pdhi);
                                    if (pr->op == DOP_TEST_RR) {
                                        if (pr->dst == pr->src && pdhi == pshi && pdh < 0) {
                                            em_test_rr(&eb, pw, HR_RDX, HR_RDX);
                                        } else {
                                            int psh = (!pshi && (pw == 8 || pw == 4)) ? dyn_pin_hr(pr->src) : -1;
                                            if (psh >= 0) em_test_rr(&eb, pw, lhs, psh);
                                            else { em_get_gr(&eb, HR_R9, pr->src, pw, pshi); em_test_rr(&eb, pw, lhs, HR_R9); }
                                        }
                                    } else {
                                        em_mov_ri64(&eb, HR_R9, (uint64_t)pr->imm);
                                        em_test_rr(&eb, pw, lhs, HR_R9);
                                    }
                                }
                            }
                        }
                        hcc = (int)di->sub; /* Native hardware host Jcc directly! */
                    } else {
                        hcc = em_test_cond_rflags(&eb, di->sub);
                    }
                    /* Both edges forward inside this trace and no flag materialisation on the taken edge: charge the
                     * block once with flag-neutral lea r12 (after the compare's faultable read, so cold paths still
                     * see the pre-block budget) and branch straight to the target block - no per-edge stub/jmp. */
                    if (tbb > bi && rel_off > (int64_t)bb_off[bi] && (fbb > bi || fbb < 0) && !(jcc_mat[bi] & 1u) && nbrfix + 2 <= DYN_MAX_BBS * 2) {
                        em_lea64(&eb, HR_REM, HR_REM, -(int32_t)(idx + 1u));
                        brfix[nbrfix++] = (DynBranchFixup){ em_jcc_rel32(&eb, hcc), (uint16_t)tbb };
#if CHRIX_RULE_STATS
                        if (incdec_reason[bi] == ID_HIT) rule_end = eb.pos;
#endif
                        if (jcc_mat[bi] & 2u) {
                            if ((jcc_mat[bi] >> 2) == 1u) em_save_flags_arith(&eb); else em_save_flags_logic(&eb);
                        }
                        if (fbb < 0) {
                            /* Fallthrough leaves the trace: budget already charged, link chain only re-tests it. */
                            if (!dyn_emit_link_chain(&eb, dv, colds, &ncold, (int64_t)di->end, 0u, DYN_IS_RO_TGT((int64_t)di->end))) goto fail_emit;
                        } else if (fbb != bi + 1) {
                            brfix[nbrfix++] = (DynBranchFixup){ em_jmp_rel32(&eb), (uint16_t)fbb };
                        }
                        break;
                    }
                    if (tbb < 0 && fbb > bi && ndefx < DYN_MAX_BBS) {
                        defx[ndefx].jcc_off = em_jcc_rel32(&eb, hcc);
                        defx[ndefx].rel_off = rel_off;
                        defx[ndefx].steps = (uint16_t)(idx + 1u);
                        defx[ndefx].mat = (uint8_t)((jcc_mat[bi] & 1u) ? (((jcc_mat[bi] >> 2) == 1u) ? 1u : 2u) : 0u);
                        defx[ndefx].ro = (uint8_t)(DYN_IS_RO_TGT(rel_off) ? 1u : 0u);
                        ndefx++;
                        if (jcc_mat[bi] & 2u) {
                            if ((jcc_mat[bi] >> 2) == 1u) em_save_flags_arith(&eb); else em_save_flags_logic(&eb);
                        }
                        em_sub_rem(&eb, (int32_t)(idx + 1u));
                        if (fbb != bi + 1) brfix[nbrfix++] = (DynBranchFixup){ em_jmp_rel32(&eb), (uint16_t)fbb };
                        break;
                    }
                    uint32_t jnot = em_jcc_rel32(&eb, hcc ^ 1);
                    /* Taken path */
                    if (jcc_mat[bi] & 1u) {
                        if ((jcc_mat[bi] >> 2) == 1u) em_save_flags_arith(&eb); else em_save_flags_logic(&eb);
                    }
                    if (tbb >= 0) {
                        em_sub_rem(&eb, (int32_t)(idx + 1u));
                        if (tbb <= bi || rel_off <= (int64_t)bb_off[bi]) {
                            uint32_t jb = em_jcc_rel32(&eb, 14);
                            if (ncold >= DYN_MAX_COLD) goto fail_emit;
                            DynColdFixup *bf = &colds[ncold++];
                            __builtin_memset(bf, 0, sizeof(*bf));
                            bf->kind = 4; bf->w = AOT_EXIT_BUDGET; bf->steps_pre = 0; bf->jcc_off = jb; bf->ins_va = (uint64_t)rel_off;
                        }
                        if (tbb <= bi) {
                            uint32_t at = em_jmp_rel32(&eb);
                            uint32_t btgt = (vec_loop_active && tbb == bi) ? loop_inner_off : bb_code_off[tbb];
                            eb_patch32(&eb, at, (int32_t)(btgt - (at + 4u)));
                        } else {
                            brfix[nbrfix++] = (DynBranchFixup){ em_jmp_rel32(&eb), (uint16_t)tbb };
                        }
                    } else {
                        if (!dyn_emit_link_chain(&eb, dv, colds, &ncold, rel_off, (uint16_t)(idx + 1u), DYN_IS_RO_TGT(rel_off))) goto fail_emit;
                    }
                    /* Fallthrough path */
                    eb_patch_rel_here(&eb, jnot);
                    if (jcc_mat[bi] & 2u) {
                        if ((jcc_mat[bi] >> 2) == 1u) em_save_flags_arith(&eb); else em_save_flags_logic(&eb);
                    }
                    if (vec_loop_active) {
                        STAMP_VC_COLDS();
                        vc_flush_all(&eb, &vc);
                        UPDATE_VC_PRE();
                        ncold_before = ncold;
                    }
                    if (fbb >= 0) {
                        em_sub_rem(&eb, (int32_t)(idx + 1u));
                        if (fbb <= bi) {
                            uint32_t jb = em_jcc_rel32(&eb, 14);
                            if (ncold >= DYN_MAX_COLD) goto fail_emit;
                            DynColdFixup *bf = &colds[ncold++];
                            __builtin_memset(bf, 0, sizeof(*bf));
                            bf->kind = 4; bf->w = AOT_EXIT_BUDGET; bf->steps_pre = 0; bf->jcc_off = jb; bf->ins_va = next_va;
                            uint32_t at = em_jmp_rel32(&eb);
                            eb_patch32(&eb, at, (int32_t)(bb_code_off[fbb] - (at + 4u)));
                        } else if (fbb != bi + 1) {
                            brfix[nbrfix++] = (DynBranchFixup){ em_jmp_rel32(&eb), (uint16_t)fbb };
                        }
                    } else {
                        if (!dyn_emit_link_chain(&eb, dv, colds, &ncold, (int64_t)di->end, (uint16_t)(idx + 1u), DYN_IS_RO_TGT((int64_t)di->end))) goto fail_emit;
                    }
                    break;
                }
                case DOP_CALL_REL: {
                    vc_flush_all(&eb, &vc); UPDATE_VC_PRE();
                    int64_t rel_off = (int64_t)di->end + di->imm;
                    em_load_cur_va(&eb, HR_R9, (int64_t)di->end);
                    em_lea64(&eb, HR_R8, HR_R13, -8);
                    if (!dyn_emit_stk_write8_from(&eb, colds, &ncold, ins_va, next_va, idx, 1, (uint64_t)rel_off, HR_R9)) goto fail_emit;
                    em_alu_ri(&eb, 1, 5, HR_R13, 8);
                    /* Push {cur_page_va + di->end, ret_code} to L1d 64-entry CET-safe software RSB */
                    int ret_bb = (di->end < 4096u) ? FIND_BB(di->end) : -1;
                    void *ret_code = (!tpl_out && ret_bb < 0 && di->end < 4096u) ? dyn_tab_lookup(dv, frame | (uint32_t)di->end, fg) : NULL;
                    if (ret_bb >= 0 || ret_code != NULL) {
                        /* Pre-scaled rsb_idx (0..1008, step 16) + r9 ALREADY holds cur_page_va + di->end! */
                        em_ld32(&eb, HR_RCX, HR_RBX, AOT_OFF_RSB_IDX);
                        em_lea64(&eb, HR_RAX, HR_RCX, 16);
                        em_alu_ri(&eb, 0, 4, HR_RAX, (int32_t)(AOT_RSB_MASK << 4));
                        em_st32(&eb, HR_RBX, AOT_OFF_RSB_IDX, HR_RAX);
                        em_rex(&eb, 1, HR_R9, HR_RCX, HR_RBX); eb_u8(&eb, 0x89); em_mem_sib(&eb, HR_R9, HR_RBX, HR_RCX, 0, AOT_OFF_RSB_BASE);
                        if (ret_bb >= 0) {
                            if (nrsbfix == DYN_MAX_BBS) goto fail_emit;
                            eb_u8(&eb, 0x48); eb_u8(&eb, 0x8D); eb_u8(&eb, 0x15); /* lea rdx,[rip+disp32] */
                            rsbfix[nrsbfix++] = (DynRsbFixup){ eb.pos, (uint16_t)ret_bb };
                            eb_u32(&eb, 0u);
                        } else em_mov_ri64(&eb, HR_RDX, (uint64_t)(uintptr_t)ret_code);
                        em_rex(&eb, 1, HR_RDX, HR_RCX, HR_RBX); eb_u8(&eb, 0x89); em_mem_sib(&eb, HR_RDX, HR_RBX, HR_RCX, 0, AOT_OFF_RSB_BASE + 8);
                    }
                    int tbb = (rel_off >= 0 && rel_off < 4096) ? FIND_BB((uint16_t)rel_off) : -1;
                    if (tbb >= 0) {
                        em_sub_rem(&eb, (int32_t)(idx + 1u));
                        uint32_t jb = em_jcc_rel32(&eb, 14);
                        if (ncold >= DYN_MAX_COLD) goto fail_emit;
                        DynColdFixup *bf = &colds[ncold++];
                        __builtin_memset(bf, 0, sizeof(*bf));
                        bf->kind = 4; bf->w = AOT_EXIT_BUDGET; bf->steps_pre = 0; bf->jcc_off = jb; bf->ins_va = (uint64_t)rel_off;
                        if (tbb <= bi) {
                            uint32_t at = em_jmp_rel32(&eb);
                            eb_patch32(&eb, at, (int32_t)(bb_code_off[tbb] - (at + 4u)));
                        } else {
                            brfix[nbrfix++] = (DynBranchFixup){ em_jmp_rel32(&eb), (uint16_t)tbb };
                        }
                    } else {
                        if (!dyn_emit_link_chain(&eb, dv, colds, &ncold, rel_off, (uint16_t)(idx + 1u), DYN_IS_RO_TGT(rel_off))) goto fail_emit;
                    }
                    break;
                }
                case DOP_CALL_IND: {
                    vc_flush_all(&eb, &vc); UPDATE_VC_PRE();
                    if (di->flags & DF_MEM) {
                        dyn_emit_ea(&eb, di, HR_R8);
                        if (!dyn_emit_read_to(&eb, colds, &ncold, 8, ins_va, idx, HR_R8)) goto fail_emit;
                    } else {
                        em_get_gr(&eb, HR_R8, di->src, 8, 0);
                    }
                    em_st64(&eb, HR_RSP, 0x28, HR_R8); /* preserve call target across cold stk_write8_slow */
                    em_load_cur_va(&eb, HR_R9, (int64_t)di->end);
                    em_lea64(&eb, HR_R8, HR_R13, -8);
                    if (!dyn_emit_stk_write8_from(&eb, colds, &ncold, ins_va, next_va, idx, 3 /* sub_r13 + smc_rip_in_rsp28 */, 0, HR_R9)) goto fail_emit;
                    em_alu_ri(&eb, 1, 5, HR_R13, 8);
                    int ret_bb = (di->end < 4096u) ? FIND_BB(di->end) : -1;
                    void *ret_code = (!tpl_out && ret_bb < 0 && di->end < 4096u) ? dyn_tab_lookup(dv, frame | (uint32_t)di->end, fg) : NULL;
                    if (ret_bb >= 0 || ret_code != NULL) {
                        em_ld32(&eb, HR_RCX, HR_RBX, AOT_OFF_RSB_IDX);
                        em_lea64(&eb, HR_RAX, HR_RCX, 16);
                        em_alu_ri(&eb, 0, 4, HR_RAX, (int32_t)(AOT_RSB_MASK << 4));
                        em_st32(&eb, HR_RBX, AOT_OFF_RSB_IDX, HR_RAX);
                        em_rex(&eb, 1, HR_R9, HR_RCX, HR_RBX); eb_u8(&eb, 0x89); em_mem_sib(&eb, HR_R9, HR_RBX, HR_RCX, 0, AOT_OFF_RSB_BASE);
                        if (ret_bb >= 0) {
                            if (nrsbfix == DYN_MAX_BBS) goto fail_emit;
                            eb_u8(&eb, 0x48); eb_u8(&eb, 0x8D); eb_u8(&eb, 0x15); /* lea rdx,[rip+disp32] */
                            rsbfix[nrsbfix++] = (DynRsbFixup){ eb.pos, (uint16_t)ret_bb };
                            eb_u32(&eb, 0u);
                        } else em_mov_ri64(&eb, HR_RDX, (uint64_t)(uintptr_t)ret_code);
                        em_rex(&eb, 1, HR_RDX, HR_RCX, HR_RBX); eb_u8(&eb, 0x89); em_mem_sib(&eb, HR_RDX, HR_RBX, HR_RCX, 0, AOT_OFF_RSB_BASE + 8);
                    }
                    em_ld64(&eb, HR_R8, HR_RSP, 0x28);
                    dyn_emit_dispatch_r8(&eb, dv, (uint16_t)(idx + 1u));
                    break;
                }
                case DOP_JMP_IND: {
                    vc_flush_all(&eb, &vc); UPDATE_VC_PRE();
                    if (di->flags & DF_MEM) {
                        dyn_emit_ea(&eb, di, HR_R8);
                        if (!dyn_emit_read_to(&eb, colds, &ncold, 8, ins_va, idx, HR_R8)) goto fail_emit;
                    } else {
                        em_get_gr(&eb, HR_R8, di->src, 8, 0);
                    }
                    dyn_emit_dispatch_r8(&eb, dv, (uint16_t)(idx + 1u));
                    break;
                }
                case DOP_RET: {
                    vc_flush_all(&eb, &vc); UPDATE_VC_PRE();
                    if (ncold + 3 >= DYN_MAX_COLD) goto fail_emit;
                    em_mov64_rr(&eb, HR_R8, HR_R13);
                    if (!dyn_emit_stk_read8_to(&eb, colds, &ncold, ins_va, idx, HR_R8)) goto fail_emit;
                    em_alu_ri(&eb, 1, 0, HR_R13, (int32_t)(8 + di->imm));
                    em_sub_rem(&eb, (int32_t)(idx + 1u));
                    uint32_t jbud = em_jcc_rel32(&eb, 14); /* jle -> dispatch_stub handles budget! */
                    /* 64-entry L1d software RSB check (pre-scaled rsb_idx, 100% CET-safe flat jump!) */
                    em_ld32(&eb, HR_RCX, HR_RBX, AOT_OFF_RSB_IDX);
                    em_alu_ri(&eb, 0, 5, HR_RCX, 16);
                    em_alu_ri(&eb, 0, 4, HR_RCX, (int32_t)(AOT_RSB_MASK << 4));
                    /* cmp [rbx + rcx + AOT_OFF_RSB_BASE], r8 */
                    em_rex(&eb, 1, HR_R8, HR_RCX, HR_RBX); eb_u8(&eb, 0x39); em_mem_sib(&eb, HR_R8, HR_RBX, HR_RCX, 0, AOT_OFF_RSB_BASE);
                    uint32_t jmiss = em_jcc_rel32(&eb, 5); /* jne cold_rsb_miss */
                    em_st32(&eb, HR_RBX, AOT_OFF_RSB_IDX, HR_RCX);
                    /* Update cur_page_va = r8 & ~4095 for ASLR-immune PIC target! */
                    em_mov64_rr(&eb, HR_RDX, HR_R8);
                    em_alu_ri(&eb, 1, 4, HR_RDX, -4096);
                    em_st64(&eb, HR_RBX, AOT_OFF_CUR_PAGE_VA, HR_RDX);
                    /* jmp qword ptr [rbx + rcx + AOT_OFF_RSB_BASE + 8] */
                    em_rex(&eb, 0, 0, HR_RCX, HR_RBX); eb_u8(&eb, 0xFF); em_mem_sib(&eb, 4, HR_RBX, HR_RCX, 0, AOT_OFF_RSB_BASE + 8);
                    DynColdFixup *rf1 = &colds[ncold++]; __builtin_memset(rf1, 0, sizeof(*rf1));
                    rf1->kind = 12; rf1->jcc_off = jbud;
                    DynColdFixup *rf2 = &colds[ncold++]; __builtin_memset(rf2, 0, sizeof(*rf2));
                    rf2->kind = 12; rf2->jcc_off = jmiss;
                    break;
                }
                case DOP_SYSCALL:
                    vc_flush_all(&eb, &vc); UPDATE_VC_PRE();
                    em_load_cur_va(&eb, HR_R11, (int64_t)di->end); /* guest RCX (pinned R11) = cur_page_va + di->end */
                    em_ld32(&eb, HR_RAX, HR_RBP, AOT_OFF_ST_RFLAGS);
                    em_st64(&eb, HR_RBP, 11 * 8, HR_RAX);          /* guest R11 = rflags */
                    em_sub_rem(&eb, (int32_t)(idx + 1u));
                    em_mov64_rr(&eb, HR_R8, HR_R11);
                    em_mov_ri32(&eb, HR_RAX, AOT_EXIT_SYSCALL);
                    em_jmp_slab0(&eb, ds->exit_stub);
                    break;
                default: {
                    vc_flush_all(&eb, &vc); UPDATE_VC_PRE();
                    /* A pending poll wins over attempting the next unsupported
                     * instruction. Do not charge the fallback instruction. */
                    if (idx) em_sub_rem(&eb, idx);
                    em_load_cur_va(&eb, HR_R8, (int64_t)ins_va);
                    em_mov_ri32(&eb, HR_RAX, AOT_EXIT_BUDGET);
                    em_test_rr(&eb, 8, HR_REM, HR_REM);
                    uint32_t expired = em_jcc_rel8(&eb, 14);
                    em_mov_ri32(&eb, HR_RAX, AOT_EXIT_FALLBACK);
                    eb_patch_rel8_here(&eb, expired);
                    em_jmp_slab0(&eb, ds->exit_stub);
                    break;
                }
            }
#if DYN_GPR_ENABLED
            /* Commit before the next instruction's poll, guard or cold fixup,
             * and before implicit fallthrough at the end of the BB. */
            if (eb.gpr_guest && idx + 1u == gpr.end) {
                if (gpr.dirty) em_st64(&eb, HR_RBP, gpr.guest * 8, HR_R8);
                eb.gpr_guest = 0;
            }
#endif
            STAMP_VC_COLDS();
        }
        /* Fallthrough if last instruction in BB wasn't a terminator */
        if (len > 0 && !dyn_is_term(insns[s + len - 1u].op)) {
            vc_flush_all(&eb, &vc);
            uint16_t end_off = insns[s + len - 1u].end;
            int fbb = (end_off < 4096u) ? FIND_BB(end_off) : -1;
            if (fbb >= 0) {
                em_sub_rem(&eb, (int32_t)len);
                if (fbb <= bi) {
                    uint32_t jb = em_jcc_rel32(&eb, 14);
                    if (ncold >= DYN_MAX_COLD) goto fail_emit;
                    DynColdFixup *bf = &colds[ncold++];
                    __builtin_memset(bf, 0, sizeof(*bf));
                    bf->kind = 4; bf->w = AOT_EXIT_BUDGET; bf->steps_pre = 0; bf->jcc_off = jb; bf->ins_va = (uint64_t)end_off;
                    uint32_t at = em_jmp_rel32(&eb);
                    eb_patch32(&eb, at, (int32_t)(bb_code_off[fbb] - (at + 4u)));
                } else if (fbb != bi + 1) {
                    brfix[nbrfix++] = (DynBranchFixup){ em_jmp_rel32(&eb), (uint16_t)fbb };
                }
            } else {
                if (!dyn_emit_link_chain(&eb, dv, colds, &ncold, (int64_t)end_off, len, DYN_IS_RO_TGT((int64_t)end_off))) goto fail_emit;
            }
        }
    }
    #undef STAMP_VC_COLDS
    #undef UPDATE_VC_PRE

#ifdef CHRIX_AOT_PROFILE
    g_ph_main_end = eb.pos;
#endif
    /* Out-of-line taken trace exits (host flags still hold the JCC's compare on entry) */
    for (int i = 0; i < ndefx; i++) {
        eb_patch_rel_here(&eb, defx[i].jcc_off);
        if (defx[i].mat == 1u) em_save_flags_arith(&eb);
        else if (defx[i].mat == 2u) em_save_flags_logic(&eb);
        if (!dyn_emit_link_chain(&eb, dv, colds, &ncold, defx[i].rel_off, defx[i].steps, defx[i].ro)) goto fail_emit;
    }
    /* Patch forward intra-trace branches & RSB post-CALL return pointers */
    for (int i = 0; i < nbrfix; i++) {
        uint32_t tgt = bb_code_off[brfix[i].target_bb];
        eb_patch32(&eb, brfix[i].disp_off, (int32_t)(tgt - (brfix[i].disp_off + 4u)));
    }
    for (int i = 0; i < nrsbfix && !eb.oom; i++) {
        uint32_t off = rsbfix[i].disp_off;
        eb_patch32(&eb, off, (int32_t)(bb_code_off[rsbfix[i].ret_bb] - (off + 4u)));
    }

    /* Phase 4: Shared per-trace exit tail + Ultra-Compact Slab-0 Cold Slow-Path Tail Stubs! */
    uint32_t off_exit_fault = 0u, off_exit_smc = 0u, off_exit_budget = 0u;
    uint32_t off_exit_wr_err = 0u, off_exit_push_wr_err = 0u;
    if (ncold > 0 && !eb.oom) {
        off_exit_fault = eb.pos;
        em_mov_ri32(&eb, HR_RAX, AOT_EXIT_FAULT);
        uint32_t j_ef = em_jmp_rel8(&eb);
        off_exit_smc = eb.pos;
        em_mov_ri32(&eb, HR_RAX, AOT_EXIT_SMC);
        uint32_t j_es = em_jmp_rel8(&eb);
        off_exit_budget = eb.pos;
        em_mov_ri32(&eb, HR_RAX, AOT_EXIT_BUDGET);
        eb_patch_rel8_here(&eb, j_ef);
        eb_patch_rel8_here(&eb, j_es);
        em_mov32_rr(&eb, HR_RCX, HR_R8);
        em_shift_ri(&eb, 0, 5, HR_RCX, 16);
        em_alu_rr(&eb, 8, 5, HR_REM, HR_RCX);
        em_alu_ri(&eb, 0, 4, HR_R8, 0xFFFF);
        /* add r8, qword ptr [rbx + AOT_OFF_CUR_PAGE_VA] (4B PIC VA reconstruction!) */
        em_rex(&eb, 1, HR_R8, 0, HR_RBX); eb_u8(&eb, 0x03); em_mem_disp(&eb, HR_R8, HR_RBX, AOT_OFF_CUR_PAGE_VA);
        em_jmp_slab0(&eb, ds->exit_stub);

        /* Shared write-error exit tail: eax = AOT_WR_FAULT(2) or AOT_WR_SMC(1),
         * r8d = (steps_pre << 16) | (ins_len << 12) | ins_off. Saves ~22B on EVERY write stub! */
        off_exit_push_wr_err = eb.pos;
        em_alu_ri(&eb, 0, 7, HR_RAX, AOT_WR_FAULT);
        uint32_t j_pf = em_jcc_rel8(&eb, 4); /* je wr_fault */
        em_alu_ri(&eb, 1, 5, HR_R13, 8);     /* commit PUSH RSP-=8 on SMC */
        uint32_t j_ps = em_jmp_rel8(&eb);    /* jmp wr_smc */
        off_exit_wr_err = eb.pos;
        em_alu_ri(&eb, 0, 7, HR_RAX, AOT_WR_FAULT);
        uint32_t j_wf = em_jcc_rel8(&eb, 5); /* jne wr_smc */
        eb_patch_rel8_here(&eb, j_pf);
        em_alu_ri(&eb, 0, 4, HR_R8, (int32_t)0xFFFF0FFFu);
        uint32_t j_to_flt = em_jmp_rel32(&eb);
        eb_patch32(&eb, j_to_flt, (int32_t)(off_exit_fault - (j_to_flt + 4u)));
        eb_patch_rel8_here(&eb, j_ps);
        eb_patch_rel8_here(&eb, j_wf);
        em_mov32_rr(&eb, HR_RCX, HR_R8);
        em_shift_ri(&eb, 0, 5, HR_RCX, 12);
        em_alu_ri(&eb, 0, 4, HR_RCX, 15);
        em_alu_ri(&eb, 0, 4, HR_R8, (int32_t)0xFFFF0FFFu);
        em_alu_rr(&eb, 4, 0, HR_R8, HR_RCX);
        em_alu_ri(&eb, 0, 0, HR_R8, 0x10000);
        uint32_t j_to_smc = em_jmp_rel32(&eb);
        eb_patch32(&eb, j_to_smc, (int32_t)(off_exit_smc - (j_to_smc + 4u)));
    }
    uint32_t last_cross_stub = 0u;
    for (int i = 0; i < ncold && !eb.oom; i++) {
        const DynColdFixup *cf = &colds[i];
        if (cf->kind == 10) {
            eb_patch32(&eb, cf->jcc_off, (int32_t)(last_cross_stub - (cf->jcc_off + 4u)));
            continue;
        }
        eb_patch_rel_here(&eb, cf->jcc_off);
        if (cf->kind == 0) {
            /* Cold read1/2/4/8, stk_read8, or bp_read8 via 5B Slab-0 trampoline: r8=ea -> rax=val, ZF=1 iff fault */
            vc_emit_snap_flush(&eb, &cf->vc, 1);
            int tk = (cf->flags & 16u) ? 5 : (cf->flags & 8u) ? 4 : (cf->w == 1) ? 0 : (cf->w == 2) ? 1 : (cf->w == 4) ? 2 : 3;
            em_call_slab0(&eb, ds->cold_rd_tramp[tk]);
            uint32_t jflt = (cf->vc.flags & 1u) ? em_jcc_rel32(&eb, 4) : em_jcc_rel8(&eb, 4); /* jz fault */
            if (cf->dst_reg != HR_RAX) em_mov64_rr(&eb, (int)cf->dst_reg, HR_RAX);
            vc_emit_snap_reload(&eb, &cf->vc, 0);
            uint32_t jres = em_jmp_rel32(&eb);
            eb_patch32(&eb, jres, (int32_t)(cf->resume_off - (jres + 4u)));
            if (cf->vc.flags & 1u) eb_patch_rel_here(&eb, jflt); else eb_patch_rel8_here(&eb, jflt);
            dyn_emit_trace_exit(&eb, dv, (int64_t)cf->ins_va, cf->steps_pre, AOT_EXIT_FAULT, off_exit_fault, off_exit_smc, off_exit_budget);
        } else if (cf->kind == 1) {
            /* Cold write1/2/4/8, stk_write8, or bp_write8 via 5B Slab-0 trampoline: r8=ea, r9=val -> ZF=1 iff OK */
            if (cf->dst_reg != HR_R9) em_mov64_rr(&eb, HR_R9, (int)cf->dst_reg);
            vc_emit_snap_flush(&eb, &cf->vc, 1);
            int tk = (cf->flags & 16u) ? 5 : (cf->flags & 8u) ? 4 : (cf->w == 1) ? 0 : (cf->w == 2) ? 1 : (cf->w == 4) ? 2 : 3;
            em_call_slab0(&eb, ds->cold_wr_tramp[tk]);
            if (cf->vc.flags & 1u) {
                uint32_t jerr = em_jcc_rel32(&eb, 5); /* jnz err */
                vc_emit_snap_reload(&eb, &cf->vc, 0);
                uint32_t jres = em_jmp_rel32(&eb);
                eb_patch32(&eb, jres, (int32_t)(cf->resume_off - (jres + 4u)));
                eb_patch_rel_here(&eb, jerr);
            } else {
                uint32_t jok = em_jcc_rel32(&eb, 4);
                eb_patch32(&eb, jok, (int32_t)(cf->resume_off - (jok + 4u)));
            }
            uint8_t pf = cf->flags & 7u;
            if ((pf == 0u || pf == 1u) && cf->smc_va == cf->next_va &&
                cf->ins_va < 4096ULL && cf->next_va > cf->ins_va && cf->next_va - cf->ins_va <= 15ULL) {
                uint32_t ins_off = (uint32_t)cf->ins_va;
                uint32_t ins_len = (uint32_t)(cf->next_va - cf->ins_va);
                em_mov_ri32(&eb, HR_R8, ((uint32_t)cf->steps_pre << 16) | (ins_len << 12) | ins_off);
                uint32_t jwe = em_jmp_rel32(&eb);
                eb_patch32(&eb, jwe, (int32_t)(((pf == 1u) ? off_exit_push_wr_err : off_exit_wr_err) - (jwe + 4u)));
            } else {
                em_alu_ri(&eb, 0, 7, HR_RAX, AOT_WR_FAULT);
                uint32_t jsmc = em_jcc_rel8(&eb, 5);
                dyn_emit_trace_exit(&eb, dv, (int64_t)cf->ins_va, cf->steps_pre, AOT_EXIT_FAULT, off_exit_fault, off_exit_smc, off_exit_budget);
                eb_patch_rel8_here(&eb, jsmc);
                if (cf->flags & 1u) em_alu_ri(&eb, 1, 5, HR_R13, 8); /* commit PUSH/CALL RSP-=8 */
                if (cf->flags & 4u) em_alu_ri(&eb, 1, 0, HR_R13, 8); /* commit POP_MEM RSP+=8 */
                if (cf->flags & 2u) {
                    if (cf->steps_post) em_sub_rem(&eb, (int32_t)cf->steps_post);
                    em_ld64(&eb, HR_R8, HR_RSP, 0x28);
                    em_mov_ri32(&eb, HR_RAX, AOT_EXIT_SMC);
                    em_jmp_slab0(&eb, ds->exit_stub);
                } else {
                    dyn_emit_trace_exit(&eb, dv, (int64_t)cf->smc_va, cf->steps_post, AOT_EXIT_SMC, off_exit_fault, off_exit_smc, off_exit_budget);
                }
            }
        } else if (cf->kind == 2) {
            /* Cold read16 via 5B Slab-0 trampoline: r8=ea -> xmm0 loaded, ZF=1 iff fault */
            vc_emit_snap_flush(&eb, &cf->vc, 1);
            em_call_slab0(&eb, ds->cold_rd16_tramp);
            uint32_t jflt = (cf->vc.flags & 1u) ? em_jcc_rel32(&eb, 4) : em_jcc_rel8(&eb, 4);
            vc_emit_snap_reload(&eb, &cf->vc, 0);
            uint32_t jres = em_jmp_rel32(&eb);
            eb_patch32(&eb, jres, (int32_t)(cf->resume_off - (jres + 4u)));
            if (cf->vc.flags & 1u) eb_patch_rel_here(&eb, jflt); else eb_patch_rel8_here(&eb, jflt);
            dyn_emit_trace_exit(&eb, dv, (int64_t)cf->ins_va, cf->steps_pre, AOT_EXIT_FAULT, off_exit_fault, off_exit_smc, off_exit_budget);
        } else if (cf->kind == 3) {
            /* Cold write16 via 5B Slab-0 trampoline: r8=ea, xmm0=val */
            vc_emit_snap_flush(&eb, &cf->vc, 1);
            em_call_slab0(&eb, ds->cold_wr16_tramp);
            if (cf->vc.flags & 1u) {
                uint32_t jerr = em_jcc_rel32(&eb, 5);
                vc_emit_snap_reload(&eb, &cf->vc, 0);
                uint32_t jres = em_jmp_rel32(&eb);
                eb_patch32(&eb, jres, (int32_t)(cf->resume_off - (jres + 4u)));
                eb_patch_rel_here(&eb, jerr);
            } else {
                uint32_t jok = em_jcc_rel32(&eb, 4);
                eb_patch32(&eb, jok, (int32_t)(cf->resume_off - (jok + 4u)));
            }
            if (cf->ins_va < 4096ULL && cf->next_va > cf->ins_va && cf->next_va - cf->ins_va <= 15ULL) {
                uint32_t ins_off = (uint32_t)cf->ins_va;
                uint32_t ins_len = (uint32_t)(cf->next_va - cf->ins_va);
                em_mov_ri32(&eb, HR_R8, ((uint32_t)cf->steps_pre << 16) | (ins_len << 12) | ins_off);
                uint32_t jwe = em_jmp_rel32(&eb);
                eb_patch32(&eb, jwe, (int32_t)(off_exit_wr_err - (jwe + 4u)));
            } else {
                em_alu_ri(&eb, 0, 7, HR_RAX, AOT_WR_FAULT);
                uint32_t jsmc = em_jcc_rel8(&eb, 5);
                dyn_emit_trace_exit(&eb, dv, (int64_t)cf->ins_va, cf->steps_pre, AOT_EXIT_FAULT, off_exit_fault, off_exit_smc, off_exit_budget);
                eb_patch_rel8_here(&eb, jsmc);
                dyn_emit_trace_exit(&eb, dv, (int64_t)cf->smc_va, cf->steps_post, AOT_EXIT_SMC, off_exit_fault, off_exit_smc, off_exit_budget);
            }
        } else if (cf->kind == 4) {
            /* Direct exit with code = cf->w */
            vc_emit_snap_flush(&eb, &cf->vc, 1);
            dyn_emit_trace_exit(&eb, dv, (int64_t)cf->ins_va, cf->steps_pre, cf->w, off_exit_fault, off_exit_smc, off_exit_budget);
        } else if (cf->kind == 5) {
            /* Alignment fault (#GP): st->fault_va = r8, fault_access = (flags&4)?1:0, misaligned = 1 */
            vc_emit_snap_flush(&eb, &cf->vc, 1);
            em_st64(&eb, HR_RBP, (int32_t)offsetof(AotState, fault_va), HR_R8);
            em_mov_ri32(&eb, HR_RAX, (cf->flags & 4u) ? 1u : 0u);
            em_st32(&eb, HR_RBP, (int32_t)offsetof(AotState, fault_access), HR_RAX);
            em_mov_ri32(&eb, HR_RAX, 1u);
            em_st32(&eb, HR_RBP, (int32_t)offsetof(AotState, misaligned), HR_RAX);
            dyn_emit_exit_rel(&eb, dv, (int64_t)cf->ins_va, cf->steps_pre, AOT_EXIT_ALIGN);
        } else if (cf->kind == 6) {
            /* Cold probe_write(st, ctx, [rsp+0x28], w) via 5B Slab-0 trampoline */
            vc_emit_snap_flush(&eb, &cf->vc, 1);
            em_ld64(&eb, HR_R8, HR_RSP, 0x28);
            em_mov_ri32(&eb, HR_R9, cf->w);
            em_call_slab0(&eb, ds->cold_probe_tramp);
            uint32_t jflt = (cf->vc.flags & 1u) ? em_jcc_rel32(&eb, 4) : em_jcc_rel8(&eb, 4);
            vc_emit_snap_reload(&eb, &cf->vc, 0);
            uint32_t jres = em_jmp_rel32(&eb);
            eb_patch32(&eb, jres, (int32_t)(cf->resume_off - (jres + 4u)));
            if (cf->vc.flags & 1u) eb_patch_rel_here(&eb, jflt); else eb_patch_rel8_here(&eb, jflt);
            dyn_emit_trace_exit(&eb, dv, (int64_t)cf->ins_va, cf->steps_pre, AOT_EXIT_FAULT, off_exit_fault, off_exit_smc, off_exit_budget);
        } else if (cf->kind == 7) {
            /* Atomic helper non-zero write return: eax == AOT_WR_FAULT or AOT_WR_SMC */
            vc_emit_snap_flush(&eb, &cf->vc, 1);
            em_alu_ri(&eb, 0, 7, HR_RAX, AOT_WR_FAULT);
            uint32_t jsmc = em_jcc_rel8(&eb, 5);
            dyn_emit_trace_exit(&eb, dv, (int64_t)cf->ins_va, cf->steps_pre, AOT_EXIT_FAULT, off_exit_fault, off_exit_smc, off_exit_budget);
            eb_patch_rel8_here(&eb, jsmc);
            dyn_emit_trace_exit(&eb, dv, (int64_t)cf->smc_va, cf->steps_post, AOT_EXIT_SMC, off_exit_fault, off_exit_smc, off_exit_budget);
        } else if (cf->kind == 8) {
            /* VEX/SHA helper non-zero exit: eax = FAULT/ALIGN/FALLBACK (ins_va, steps_pre) or SMC (smc_va, steps_post) */
            vc_emit_snap_flush(&eb, &cf->vc, 1);
            em_alu_ri(&eb, 0, 7, HR_RAX, AOT_EXIT_SMC);
            uint32_t jsmc = em_jcc_rel8(&eb, 4); /* je smc */
            if (cf->steps_pre) em_sub_rem(&eb, (int32_t)cf->steps_pre);
            em_load_cur_va(&eb, HR_R8, (int64_t)cf->ins_va);
            em_jmp_slab0(&eb, ds->exit_stub);
            eb_patch_rel8_here(&eb, jsmc);
            dyn_emit_trace_exit(&eb, dv, (int64_t)cf->smc_va, cf->steps_post, AOT_EXIT_SMC, off_exit_fault, off_exit_smc, off_exit_budget);
        } else if (cf->kind == 9) {
            /* Cross-page exec_tlb miss slow verify via 5B Slab-0 trampoline */
            last_cross_stub = eb.pos;
            vc_emit_snap_flush(&eb, &cf->vc, 1);
            em_load_cur_va(&eb, HR_R8, 4096);
            em_mov_ri64(&eb, HR_R9, cf->smc_va);
            em_call_slab0(&eb, ds->cold_cross_tramp);
            uint32_t jfail = (cf->vc.flags & 1u) ? em_jcc_rel32(&eb, 4) : em_jcc_rel8(&eb, 4); /* jz fallback */
            vc_emit_snap_reload(&eb, &cf->vc, 0);
            uint32_t jres = em_jmp_rel32(&eb);
            eb_patch32(&eb, jres, (int32_t)(cf->resume_off - (jres + 4u)));
            if (cf->vc.flags & 1u) eb_patch_rel_here(&eb, jfail); else eb_patch_rel8_here(&eb, jfail);
            dyn_emit_exit_rel(&eb, dv, (int64_t)cf->ins_va, cf->steps_pre, AOT_EXIT_FALLBACK);
        } else if (cf->kind == 11) {
            /* Shared Slab-0 lazy RW-slot direct-chaining resolver: rax ALREADY holds slot! */
            last_cross_stub = eb.pos;
            em_load_cur_va(&eb, HR_R9, (int64_t)cf->ins_va);  /* target_pc = cur_page_va + tgt_rel */
            em_jmp_slab0(&eb, (cf->flags & 1u) ? ds->link_ro_stub : ds->link_stub);
        } else if (cf->kind == 12) {
            /* RSB miss or budget <= 0 on RET: r8 already holds return VA, ctx->rem already updated */
            em_jmp_slab0(&eb, ds->dispatch_stub);
        } else if (cf->kind == 13) {
            /* Cold read32 via 5B Slab-0 trampoline: r8=ea -> ymm0 loaded, ZF=1 iff fault */
            vc_emit_snap_flush(&eb, &cf->vc, 1);
            em_call_slab0(&eb, ds->cold_rd32_tramp);
            uint32_t jflt = (cf->vc.flags & 1u) ? em_jcc_rel32(&eb, 4) : em_jcc_rel8(&eb, 4);
            vc_emit_snap_reload(&eb, &cf->vc, 0);
            uint32_t jres = em_jmp_rel32(&eb);
            eb_patch32(&eb, jres, (int32_t)(cf->resume_off - (jres + 4u)));
            if (cf->vc.flags & 1u) eb_patch_rel_here(&eb, jflt); else eb_patch_rel8_here(&eb, jflt);
            em_vzeroupper(&eb); /* cold_rd32_tramp loaded ymm0 before checking fault */
            dyn_emit_trace_exit(&eb, dv, (int64_t)cf->ins_va, cf->steps_pre, AOT_EXIT_FAULT, off_exit_fault, off_exit_smc, off_exit_budget);
        } else if (cf->kind == 14) {
            /* Cold write32 via 5B Slab-0 trampoline: r8=ea, ymm0=val -> ZF=1 iff OK */
            vc_emit_snap_flush(&eb, &cf->vc, 0); /* emit_vzu=0: preserve ymm0; cold_wr32_tramp saves ymm0 & emits vzeroupper! */
            em_call_slab0(&eb, ds->cold_wr32_tramp);
            if (cf->vc.flags & 1u) {
                uint32_t jerr = em_jcc_rel32(&eb, 5);
                vc_emit_snap_reload(&eb, &cf->vc, 0);
                uint32_t jres = em_jmp_rel32(&eb);
                eb_patch32(&eb, jres, (int32_t)(cf->resume_off - (jres + 4u)));
                eb_patch_rel_here(&eb, jerr);
            } else {
                uint32_t jok = em_jcc_rel32(&eb, 4);
                eb_patch32(&eb, jok, (int32_t)(cf->resume_off - (jok + 4u)));
            }
            if (cf->ins_va < 4096ULL && cf->next_va > cf->ins_va && cf->next_va - cf->ins_va <= 15ULL) {
                uint32_t ins_off = (uint32_t)cf->ins_va;
                uint32_t ins_len = (uint32_t)(cf->next_va - cf->ins_va);
                em_mov_ri32(&eb, HR_R8, ((uint32_t)cf->steps_pre << 16) | (ins_len << 12) | ins_off);
                uint32_t jwe = em_jmp_rel32(&eb);
                eb_patch32(&eb, jwe, (int32_t)(off_exit_wr_err - (jwe + 4u)));
            } else {
                em_alu_ri(&eb, 0, 7, HR_RAX, AOT_WR_FAULT);
                uint32_t jsmc = em_jcc_rel8(&eb, 5);
                dyn_emit_trace_exit(&eb, dv, (int64_t)cf->ins_va, cf->steps_pre, AOT_EXIT_FAULT, off_exit_fault, off_exit_smc, off_exit_budget);
                eb_patch_rel8_here(&eb, jsmc);
                dyn_emit_trace_exit(&eb, dv, (int64_t)cf->smc_va, cf->steps_post, AOT_EXIT_SMC, off_exit_fault, off_exit_smc, off_exit_budget);
            }
        } else if (cf->kind == 15) {
            /* Shared Slab-0 per-site RW indirect inline cache miss resolver: r8=slot, r9=target_pc */
            last_cross_stub = eb.pos;
            em_mov64_rr(&eb, HR_R9, HR_R8);
            em_ld64(&eb, HR_R8, HR_RSP, 0x38);
            if (cf->smc_va != 0ULL) em_lea64(&eb, HR_R8, HR_R8, (int32_t)cf->smc_va);
            em_jmp_slab0(&eb, ds->ind_stub);
        } else if (cf->kind == 16) {
            /* Cold atomic slow path (out-of-line from hot L1i!): r8=ea */
            last_cross_stub = eb.pos;
            vc_emit_snap_flush(&eb, &cf->vc, 1);
            uint8_t aop = cf->flags & 0x7Fu;
            uint8_t is_imm = (cf->flags & 0x80u) ? 255u : 0u;
            uint8_t asub = cf->dst_reg & 15u;
            uint8_t asrc = (cf->dst_reg >> 4) & 15u;
            em_mov64_rr(&eb, HR_R9, HR_R8);
            if (aop == DYN_AUX_LOCK_RMW && is_imm) {
                em_mov_ri64(&eb, HR_RAX, cf->smc_va);
                em_st64(&eb, HR_RBX, AOT_OFF_SLOW_VAL, HR_RAX);
            }
            em_flush_pinned(&eb);
            em_mov64_rr(&eb, HR_RCX, HR_RBP);
            em_lea64(&eb, HR_RDX, HR_RBX, -AOT_CTX_RBX_BIAS);
            uint64_t pk = (uint64_t)aop | ((uint64_t)asub << 8) | ((uint64_t)cf->w << 16) |
                          ((uint64_t)is_imm << 24) | ((uint64_t)asrc << 32);
            em_mov_ri64(&eb, HR_R8, pk);
            em_call_helper(&eb, DYN_H_AUX);
            em_reload_pinned(&eb);
            em_test_rr(&eb, 4, HR_RAX, HR_RAX);
            if (cf->vc.flags & 1u) {
                uint32_t jerr = em_jcc_rel32(&eb, 5);
                vc_emit_snap_reload(&eb, &cf->vc, 0);
                uint32_t jres = em_jmp_rel32(&eb);
                eb_patch32(&eb, jres, (int32_t)(cf->resume_off - (jres + 4u)));
                eb_patch_rel_here(&eb, jerr);
            } else {
                uint32_t jok = em_jcc_rel32(&eb, 4);
                eb_patch32(&eb, jok, (int32_t)(cf->resume_off - (jok + 4u)));
            }
            em_alu_ri(&eb, 0, 7, HR_RAX, AOT_WR_FAULT);
            uint32_t jsmc = em_jcc_rel8(&eb, 5);
            dyn_emit_trace_exit(&eb, dv, (int64_t)cf->ins_va, cf->steps_pre, AOT_EXIT_FAULT, off_exit_fault, off_exit_smc, off_exit_budget);
            eb_patch_rel8_here(&eb, jsmc);
            dyn_emit_trace_exit(&eb, dv, (int64_t)cf->next_va, cf->steps_post, AOT_EXIT_SMC, off_exit_fault, off_exit_smc, off_exit_budget);
        } else if (cf->kind == 17) {
            /* Cold burst DOP_PUSH replay (exact per-op fault & SMC semantics!) */
            last_cross_stub = eb.pos;
            vc_emit_snap_flush(&eb, &cf->vc, 1);
            for (uint8_t j = 0; j < cf->w; j++) {
                const DynInsn *dj = &insns[cf->steps_post + j];
                int sh = dyn_pin_hr(dj->src);
                if (sh >= 0) em_mov64_rr(&eb, HR_R9, sh);
                else em_ld64(&eb, HR_R9, HR_RBP, dj->src * 8);
                em_lea64(&eb, HR_R8, HR_R13, -8);
                em_call_slab0(&eb, ds->cold_wr_tramp[4]);
                uint32_t jok = em_jcc_rel8(&eb, 4); /* jz ok */
                uint32_t ins_len = (uint32_t)(dj->end - dj->off);
                em_mov_ri32(&eb, HR_R8, (((uint32_t)(cf->steps_pre + j)) << 16) | (ins_len << 12) | (uint32_t)dj->off);
                uint32_t jwe = em_jmp_rel32(&eb);
                eb_patch32(&eb, jwe, (int32_t)(off_exit_push_wr_err - (jwe + 4u)));
                eb_patch_rel8_here(&eb, jok);
                em_alu_ri(&eb, 1, 5, HR_R13, 8);
            }
            vc_emit_snap_reload(&eb, &cf->vc, 0);
            uint32_t jres = em_jmp_rel32(&eb);
            eb_patch32(&eb, jres, (int32_t)(cf->resume_off - (jres + 4u)));
        } else if (cf->kind == 18) {
            /* Cold burst DOP_POP replay (exact per-op fault semantics!) */
            last_cross_stub = eb.pos;
            vc_emit_snap_flush(&eb, &cf->vc, 1);
            for (uint8_t j = 0; j < cf->w; j++) {
                const DynInsn *dj = &insns[cf->steps_post + j];
                em_mov64_rr(&eb, HR_R8, HR_R13);
                em_call_slab0(&eb, ds->cold_rd_tramp[4]);
                uint32_t jok = em_jcc_rel8(&eb, 5); /* jnz ok */
                dyn_emit_trace_exit(&eb, dv, (int64_t)dj->off, (uint16_t)(cf->steps_pre + j), AOT_EXIT_FAULT, off_exit_fault, off_exit_smc, off_exit_budget);
                eb_patch_rel8_here(&eb, jok);
                em_alu_ri(&eb, 1, 0, HR_R13, 8);
                em_put_gr(&eb, dj->dst, HR_RAX, 8, 0);
            }
            vc_emit_snap_reload(&eb, &cf->vc, 0);
            uint32_t jres = em_jmp_rel32(&eb);
            eb_patch32(&eb, jres, (int32_t)(cf->resume_off - (jres + 4u)));
        } else if (cf->kind == 19) {
            /* Cold burst DOP_LOAD / DOP_MOVZX / DOP_MOVSX replay (exact per-op fault semantics!) */
            vc_emit_snap_flush(&eb, &cf->vc, 1);
            for (uint8_t j = 0; j < cf->w; j++) {
                const DynInsn *dj = &insns[cf->steps_post + j];
                int rw = (dj->op == DOP_MOVZX || dj->op == DOP_MOVSX) ? (int)dj->sub : (int)dj->w;
                dyn_emit_ea(&eb, dj, HR_R8);
                int tk = (rw == 1) ? 0 : (rw == 2) ? 1 : (rw == 4) ? 2 : 3;
                em_call_slab0(&eb, ds->cold_rd_tramp[tk]);
                uint32_t jok = em_jcc_rel8(&eb, 5); /* jnz ok */
                dyn_emit_trace_exit(&eb, dv, (int64_t)dj->off, (uint16_t)(cf->steps_pre + j), AOT_EXIT_FAULT, off_exit_fault, off_exit_smc, off_exit_budget);
                eb_patch_rel8_here(&eb, jok);
                if (dj->op == DOP_MOVSX) {
                    if (rw == 1) { eb_u8(&eb, 0x48); eb_u8(&eb, 0x0F); eb_u8(&eb, 0xBE); eb_u8(&eb, 0xC0); }
                    else if (rw == 2) { eb_u8(&eb, 0x48); eb_u8(&eb, 0x0F); eb_u8(&eb, 0xBF); eb_u8(&eb, 0xC0); }
                    else { eb_u8(&eb, 0x48); eb_u8(&eb, 0x63); eb_u8(&eb, 0xC0); }
                }
                em_put_gr(&eb, dj->dst, HR_RAX, dj->w, 0);
            }
            vc_emit_snap_reload(&eb, &cf->vc, 0);
            uint32_t jres = em_jmp_rel32(&eb);
            eb_patch32(&eb, jres, (int32_t)(cf->resume_off - (jres + 4u)));
        } else if (cf->kind == 20) {
            /* Cold burst DOP_STORE / DOP_STORE_IMM replay (exact per-op fault & SMC semantics!) */
            vc_emit_snap_flush(&eb, &cf->vc, 1);
            for (uint8_t j = 0; j < cf->w; j++) {
                const DynInsn *dj = &insns[cf->steps_post + j];
                dyn_emit_ea(&eb, dj, HR_R8);
                if (dj->op == DOP_STORE) em_get_gr(&eb, HR_R9, dj->src, dj->w, 0);
                else em_mov_ri64(&eb, HR_R9, (uint64_t)dj->imm);
                int tk = (dj->w == 1) ? 0 : (dj->w == 2) ? 1 : (dj->w == 4) ? 2 : 3;
                em_call_slab0(&eb, ds->cold_wr_tramp[tk]);
                uint32_t jok = em_jcc_rel8(&eb, 4); /* jz ok */
                uint32_t ins_len = (uint32_t)(dj->end - dj->off);
                em_mov_ri32(&eb, HR_R8, (((uint32_t)(cf->steps_pre + j)) << 16) | (ins_len << 12) | (uint32_t)dj->off);
                uint32_t jwe = em_jmp_rel32(&eb);
                eb_patch32(&eb, jwe, (int32_t)(off_exit_wr_err - (jwe + 4u)));
                eb_patch_rel8_here(&eb, jok);
            }
            vc_emit_snap_reload(&eb, &cf->vc, 0);
            uint32_t jres = em_jmp_rel32(&eb);
            eb_patch32(&eb, jres, (int32_t)(cf->resume_off - (jres + 4u)));
        } else if (cf->kind == 21) {
            /* Cold VEX helper replay for non-default masked MXCSR (e.g., fesetround on packed FMA3) */
            vc_emit_snap_flush(&eb, &cf->vc, 1);
            const DynInsn *dj = &insns[cf->steps_post];
            if (dj->flags & DF_MEM) dyn_emit_ea(&eb, dj, HR_R9);
            else em_mov_ri32(&eb, HR_R9, 0u);
            em_mov64_rr(&eb, HR_RCX, HR_RBP);
            em_lea64(&eb, HR_RDX, HR_RBX, -AOT_CTX_RBX_BIAS);
            em_mov_ri64(&eb, HR_R8, (uint64_t)dj->imm);
            em_save_vol_pinned(&eb);
            em_call_helper(&eb, DYN_H_AUX2);
            em_load_vol_pinned(&eb);
            em_test_rr(&eb, 4, HR_RAX, HR_RAX);
            uint32_t jerr = em_jcc_rel8(&eb, 5); /* jnz err */
            /* Re-dispatch to next_va inside DynJIT (aotFb==0, fresh mxcsr_ok=0 for subsequent FMA3s!) */
            dyn_emit_dispatch_rel(&eb, dv, (int64_t)cf->next_va, (uint16_t)(cf->steps_pre + 1u));
            eb_patch_rel8_here(&eb, jerr);
            em_alu_ri(&eb, 0, 7, HR_RAX, AOT_EXIT_SMC);
            uint32_t jsmc = em_jcc_rel8(&eb, 4);
            if (cf->steps_pre) em_sub_rem(&eb, (int32_t)cf->steps_pre);
            em_load_cur_va(&eb, HR_R8, (int64_t)cf->ins_va);
            em_jmp_slab0(&eb, ds->exit_stub);
            eb_patch_rel8_here(&eb, jsmc);
            dyn_emit_trace_exit(&eb, dv, (int64_t)cf->next_va, (uint16_t)(cf->steps_pre + 1u), AOT_EXIT_SMC, off_exit_fault, off_exit_smc, off_exit_budget);
        } else if (cf->kind == 23) {
            vc_emit_snap_flush(&eb, &cf->vc, 1);
            em_incdec_poll(&eb, dv, &insns[cf->steps_post], cf->steps_pre);
        } else if (cf->kind == 22) {
#if defined(CHRIX_ARCHITECTURAL_STEPS) && CHRIX_ARCHITECTURAL_STEPS
            /* Architectural retirement cold REP MOVS / REP STOS handler:
             * Entry from j_part: r11 > 0, rcx = rem_todo (0 iff 65536-elem burst completed cleanly,
             * >0 iff TLB miss/SMC/straddle). Entry from j_df jumps directly to last_cross_stub.
             * Iteration counts are NEVER deducted from HR_REM; REP retires as 1 step iff RCX==0. */
            em_test_rr(&eb, 8, HR_RCX, HR_RCX);
            uint32_t j_aux = em_jcc_rel8(&eb, 5); /* jnz cold_rep_aux */
            if (cf->steps_pre) em_sub_rem(&eb, (int32_t)cf->steps_pre);
            em_load_cur_va(&eb, HR_R8, (int64_t)cf->ins_va);
            em_jmp_slab0(&eb, ds->budget_exit_stub);
            eb_patch_rel8_here(&eb, j_aux);
            last_cross_stub = eb.pos;
            em_mov_ri32(&eb, HR_R9, 65536u);
            em_flush_pinned(&eb);
            em_mov64_rr(&eb, HR_RCX, HR_RBP);
            em_lea64(&eb, HR_RDX, HR_RBX, -AOT_CTX_RBX_BIAS);
            em_mov_ri64(&eb, HR_R8, (uint64_t)cf->flags | ((uint64_t)cf->w << 16));
            em_call_helper(&eb, DYN_H_AUX);
            em_reload_pinned(&eb);
            em_test_rr(&eb, 4, HR_RAX, HR_RAX);
            uint32_t j_done = em_jcc_rel8(&eb, 4); /* jz ok -> completed (RCX==0) */
            if (cf->steps_pre) em_sub_rem(&eb, (int32_t)cf->steps_pre);
            em_load_cur_va(&eb, HR_R8, (int64_t)cf->ins_va);
            em_alu_ri(&eb, 0, 7, HR_RAX, AOT_EXIT_SMC);
            uint32_t j_nsmc = em_jcc_rel8(&eb, 5);
            em_test_rr(&eb, 8, HR_R11, HR_R11);
            uint32_t j_nz = em_jcc_rel8(&eb, 5);
            /* Final iteration wrote to a code page (RCX==0 && AOT_EXIT_SMC): REP retired! */
            em_sub_rem(&eb, 1);
            em_load_cur_va(&eb, HR_R8, (int64_t)cf->next_va);
            eb_patch_rel8_here(&eb, j_nsmc);
            eb_patch_rel8_here(&eb, j_nz);
            em_jmp_slab0(&eb, ds->exit_stub);
            eb_patch_rel8_here(&eb, j_done);
            uint32_t jres = em_jmp_rel32(&eb);
            eb_patch32(&eb, jres, (int32_t)(cf->resume_off - (jres + 4u)));
#else
            /* Cold REP MOVS / REP STOS handler:
             * Entry from j_part: rax = done, rcx = rem_todo (0 iff budget slice completed cleanly, >0 iff TLB miss/SMC/straddle).
             * Entry from j_df / j_bud1 jumps directly to last_cross_stub (DYN_H_AUX). */
            em_alu_rr(&eb, 8, 5, HR_REM, HR_RAX);
            em_test_rr(&eb, 8, HR_RCX, HR_RCX);
            uint32_t j_aux = em_jcc_rel8(&eb, 5); /* jnz cold_rep_aux */
            if (cf->steps_pre) em_sub_rem(&eb, (int32_t)cf->steps_pre);
            em_load_cur_va(&eb, HR_R8, (int64_t)cf->ins_va);
            em_jmp_slab0(&eb, ds->budget_exit_stub);
            eb_patch_rel8_here(&eb, j_aux);
            last_cross_stub = eb.pos;
            em_mov64_rr(&eb, HR_R9, HR_REM);
            if (cf->steps_pre) em_alu_ri(&eb, 1, 5, HR_R9, (int32_t)cf->steps_pre);
            em_alu_ri(&eb, 1, 7, HR_R9, 1);
            uint32_t jge = em_jcc_rel8(&eb, 13);
            em_mov_ri32(&eb, HR_R9, 1);
            eb_patch_rel8_here(&eb, jge);
            em_flush_pinned(&eb);
            em_mov64_rr(&eb, HR_RCX, HR_RBP);
            em_lea64(&eb, HR_RDX, HR_RBX, -AOT_CTX_RBX_BIAS);
            em_mov_ri64(&eb, HR_R8, (uint64_t)cf->flags | ((uint64_t)cf->w << 16));
            em_call_helper(&eb, DYN_H_AUX);
            em_reload_pinned(&eb);
            em_ld64(&eb, HR_RCX, HR_RBX, AOT_OFF_SLOW_VAL);
            em_test_rr(&eb, 4, HR_RAX, HR_RAX);
            uint32_t j_done = em_jcc_rel8(&eb, 4); /* jz ok */
            if (cf->steps_pre) em_sub_rem(&eb, (int32_t)cf->steps_pre);
            em_alu_rr(&eb, 8, 5, HR_REM, HR_RCX);
            em_load_cur_va(&eb, HR_R8, (int64_t)cf->ins_va);
            em_alu_ri(&eb, 0, 7, HR_RAX, AOT_EXIT_SMC);
            uint32_t j_nsmc = em_jcc_rel8(&eb, 5);
            em_test_rr(&eb, 8, HR_R11, HR_R11);
            uint32_t j_nz = em_jcc_rel8(&eb, 5);
            em_load_cur_va(&eb, HR_R8, (int64_t)cf->next_va);
            eb_patch_rel8_here(&eb, j_nsmc);
            eb_patch_rel8_here(&eb, j_nz);
            em_jmp_slab0(&eb, ds->exit_stub);
            eb_patch_rel8_here(&eb, j_done);
            em_alu_ri(&eb, 1, 7, HR_RCX, 1);
            uint32_t j_le1 = em_jcc_rel8(&eb, 6);
            em_alu_ri(&eb, 1, 5, HR_RCX, 1);
            em_alu_rr(&eb, 8, 5, HR_REM, HR_RCX);
            eb_patch_rel8_here(&eb, j_le1);
            uint32_t jres = em_jmp_rel32(&eb);
            eb_patch32(&eb, jres, (int32_t)(cf->resume_off - (jres + 4u)));
#endif
        }
    }

    if (eb.oom) {
        if (!tpl_out && emit_try == 0) {
            emit_try = 1;
            est_bytes = (uint32_t)n_ins * 220u + 4096u;
            goto retry_emit;
        }
        goto fail_emit;
    }
    if (tpl_out) {
        if (has_cross || n_bb <= 0 || eb.pos == 0u || eb.tpl_nlinks > DYN_LINK_BATCH) goto fail_emit;
        uint16_t n_ent = 0u;
        for (int bi = 0; bi < n_bb; bi++) if (bb_len[bi] > 0u) n_ent++;
        if (n_ent == 0u) goto fail_emit;
        uint32_t raw_sz = (uint32_t)sizeof(JitTplHdr) + (uint32_t)n_ent * (uint32_t)sizeof(JitTplEntry) +
                          eb.tpl_nrelocs * (uint32_t)sizeof(JitTplReloc) + eb.pos;
        uint32_t aligned_sz = (raw_sz + 7u) & ~7u;
        if (aligned_sz > tpl_cap) goto fail_emit;
        JitTplHdr th;
        __builtin_memset(&th, 0, sizeof(th));
        th.rec_bytes = aligned_sz;
        th.code_len  = eb.pos;
        th.main_len  = eb.pos;
        th.n_entries = n_ent;
        th.n_relocs  = (uint16_t)eb.tpl_nrelocs;
        th.n_links   = (uint16_t)eb.tpl_nlinks;
        th.identity  = g_rule_id;
        th.key_flags = kflags;
        aot_sha256_4k(page, (uint8_t *)th.page_sha);
        __builtin_memset(tpl_out, 0, aligned_sz);
        jitc_copy(tpl_out, &th, sizeof(th));
        uint32_t wo = (uint32_t)sizeof(JitTplHdr);
        for (int bi = 0; bi < n_bb; bi++) {
            if (bb_len[bi] > 0u) {
                JitTplEntry te = { bb_off[bi], 0u, bb_code_off[bi] };
                jitc_copy(tpl_out + wo, &te, sizeof(te));
                wo += (uint32_t)sizeof(JitTplEntry);
            }
        }
        if (eb.tpl_nrelocs > 0u) {
            uint32_t rsz = eb.tpl_nrelocs * (uint32_t)sizeof(JitTplReloc);
            jitc_copy(tpl_out + wo, eb.tpl_relocs, rsz);
            wo += rsz;
        }
        jitc_copy(tpl_out + wo, eb.buf, eb.pos);
        ((JitTplHdr *)tpl_out)->checksum = jitc_checksum((const JitTplHdr *)tpl_out);
        if (tpl_bytes_out) *tpl_bytes_out = aligned_sz;
        #undef DYN_TAB_HAS
        #undef FIND_BB
        #undef DYN_IS_RO_TGT
        return 1;
    }
    uint32_t new_pos = code_start + eb.pos;
    if (!dyn_seal_range_rx(dv, code_start, new_pos)) {
        if (dv->link_end == saved_link_end) dv->link_cur = saved_link_pos;
        return 0;
    }
    dv->pos = new_pos;
    dv->stat_compiles++;
#if CHRIX_RULE_STATS
    dv->rule_size = rule_end > rule_begin && rule_end - rule_begin <= sizeof(dv->rule_bytes) ? rule_end - rule_begin : 0u;
    jitc_copy(dv->rule_bytes, eb.buf + rule_begin, dv->rule_size);
#endif
#ifdef CHRIX_AOT_PROFILE
    dyn_prof_record(dv, st, code_start, g_ph_main_end, start_pc, frame, insns, n_ins);
#endif
    if (page_is_ro) {
        aot_set_ro_code_frame(frame);
        if (!has_cross && has_ro_sha && g_jitmiss_hdr != NULL) {
            jitmiss_record_trace(st->ram_end, page, ro_sha, (uint16_t)start_off, kflags, frame, fg, 1);
        }
    }
    /* Register blocks into 2-way private ctx->pc_cache and private partial list (flushed to shared ds->tab as pages become permanently RX)! */
    for (int bi = n_bb - 1; bi >= 0; bi--) {
        if (bb_len[bi] > 0u) {
            uint64_t bpa = frame | bb_off[bi];
            uint64_t bpc = init_page_va + bb_off[bi];
            void *bptr = (void *)(ds->base + code_start + bb_code_off[bi]);
            if (dv->n_partial < DYN_MAX_PARTIAL) {
                dv->partial[dv->n_partial++] = (DynPartialEnt){ bpa, fg, new_pos, 0u, bptr };
                dyn_bloom_mark(bpa);
            }
            aot_pc_put_dyn(ctx, bpc, bptr, frame, fg, page_is_ro);
            dv->stat_blocks++;
        }
    }
    dyn_publish_after_seal(dv, new_pos);
    #undef DYN_TAB_HAS
    #undef FIND_BB
    #undef DYN_IS_RO_TGT
    if (code_out) *code_out = (void *)(ds->base + code_start);
    return 1;

fail_emit:
    if (!tpl_out) {
        if (dv->link_end == saved_link_end) dv->link_cur = saved_link_pos;
        (void)dyn_seal_slab_rx(dv);
    }
    return 0;
}

static void *dynjit_compile_trace(AotState *st, AotCtx *ctx, DynVcpuState *dv, uint64_t start_pc, uint64_t frame, uint32_t fg, int allow_flush) {
    void *res = NULL;
    if (!dynjit_compile_trace_impl(st, ctx, dv, NULL, start_pc, frame, fg, allow_flush, NULL, 0u, NULL, &res)) return NULL;
    return res;
}

/* Standard AotFunc-compatible trampoline so Offline AOT & chrix_aot_run call DynJIT seamlessly! */
static int aot_dynjit_run_trampoline(AotState *st, AotCtx *ctx, uint64_t code_addr, uint32_t entry_id) {
    (void)entry_id;
    DynShared *ds = &g_dyn_shared;
    uint32_t vid = st->vcpu_id < AOT_MAX_VCPUS ? st->vcpu_id : 0u;
    DynVcpuState *dv = &g_dyn_vcpus[vid];
    if (__builtin_expect(!ds->inited || !dv->inited || code_addr == 0, 0)) return AOT_EXIT_FALLBACK;
    if (__builtin_expect(__atomic_load_n(&ds->flush_requested, __ATOMIC_ACQUIRE) != 0u, 0)) {
        dyn_try_quiescent_flush();
        if (__atomic_load_n(&ds->flush_requested, __ATOMIC_ACQUIRE) != 0u) return AOT_EXIT_FALLBACK;
    }
    uint32_t prev_exec = dv->active_exec;
    int is_up = (__atomic_load_n(&ds->n_vcpus_inited, __ATOMIC_RELAXED) <= 1u);
    if (__builtin_expect(is_up, 1)) {
        dv->active_exec = prev_exec + 1u;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
    } else {
        __atomic_exchange_n(&dv->active_exec, prev_exec + 1u, __ATOMIC_SEQ_CST);
    }
    uint32_t cur_ce = __atomic_load_n(&ds->cache_epoch, __ATOMIC_ACQUIRE);
    if (__builtin_expect(ctx->last_dyn_epoch != cur_ce || __atomic_load_n(&ds->flush_requested, __ATOMIC_ACQUIRE) != 0u || !dyn_ensure_vcpu_links(dv), 0)) {
        __atomic_store_n(&dv->active_exec, prev_exec, __ATOMIC_RELEASE);
        if (ctx->last_dyn_epoch != cur_ce) dyn_sync_vcpu_epoch(ctx, dv, cur_ce);
        return AOT_EXIT_FALLBACK;
    }
    ctx->cur_page_va = st->rip & ~4095ULL;
    uint64_t before = st->steps_done;
    int rc = ds->enter_fn(st, ctx, (void *)(uintptr_t)code_addr);
    if (__builtin_expect(is_up, 1)) {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        dv->active_exec = prev_exec;
    } else {
        __atomic_store_n(&dv->active_exec, prev_exec, __ATOMIC_RELEASE);
    }
    dv->stat_steps += (st->steps_done - before);
    return rc;
}

/* Lookup or compile checked native trace for (pc, verified frame) on this vCPU */
static void *aot_dynjit_get_or_compile_ex(AotState *st, AotCtx *ctx, uint64_t pc, uint64_t frame, int allow_flush) {
    if (!g_dyn_enabled) return NULL;
    DynShared *ds = &g_dyn_shared;
    uint32_t vid = st->vcpu_id < AOT_MAX_VCPUS ? st->vcpu_id : 0u;
    DynVcpuState *dv = &g_dyn_vcpus[vid];
    if (__builtin_expect(!dv->inited, 0)) {
        if (!dyn_init_vcpu(dv, ctx)) return NULL;
    } else if (__builtin_expect(ctx->dyn_helpers[DYN_H_EXIT] == NULL, 0)) {
        dyn_init_helpers(ctx, ds, dv);
    }
    dyn_sync_vcpu_on_entry(ctx);
    if (__builtin_expect(__atomic_load_n(&ds->flush_requested, __ATOMIC_ACQUIRE) != 0u, 0)) return NULL;
    if (__builtin_expect(!dyn_ensure_vcpu_links(dv), 0)) return NULL;
    uint64_t pg64 = frame >> 12;
    if (pg64 >= (uint64_t)g_registry_pages) return NULL;
    uint32_t pg = (uint32_t)pg64;
    uint32_t tidx = (uint32_t)((pc >> 12) & AOT_TLB_MASK);
    uint8_t ro = 0u;
    if (ctx->exec_tag[tidx] == ((pc >> 12) | ctx->gen_shift)) {
        ro = ctx->exec_ro[tidx];
    } else {
        uint64_t ftmp = 0u;
        if (aot_translate_exec_ro(st, ctx, pc, &ftmp, &ro) && ftmp != frame) ro = 0u;
    }
    uint32_t fg = dyn_make_fg(pg, st->v3_active, ro);
    uint64_t pa = frame | (pc & 4095u);

    void *hit = dyn_tab_lookup(dv, pa, fg);
    if (hit != NULL) return hit;
    if (__builtin_expect(__atomic_load_n(&g_frame_hash_fg[pg], __ATOMIC_ACQUIRE) != aot_hash_tag(fg >> 2), 0))
        aot_record_code_frame_hash(st, frame);

    /* SMP in-flight (pa, fg) compile deduplication:
     * Waiters never hold dv->active_compile or any lock, and check flush_requested, making deadlock impossible. */
    DynInflightSlot *claimed_isl = NULL;
    if (__atomic_load_n(&ds->n_vcpus_inited, __ATOMIC_RELAXED) > 1u) {
        uint32_t ih = dyn_inflight_set(pa);
        DynInflightSlot *isl = &g_dyn_inflight[ih];
        for (int attempt = 0; attempt < 2; attempt++) {
            dyn_lock(&isl->lock);
            if (isl->busy && isl->pa == pa && isl->fg == fg) {
                __atomic_store_n(&isl->waiters, 1u, __ATOMIC_RELEASE);
                dyn_unlock(&isl->lock);
                for (uint32_t sp = 0u; sp < 16384u; sp++) {
                    if (!__atomic_load_n(&isl->busy, __ATOMIC_ACQUIRE) ||
                        __atomic_load_n(&ds->flush_requested, __ATOMIC_ACQUIRE) != 0u ||
                        dv->seen_epoch != __atomic_load_n(&ds->cache_epoch, __ATOMIC_ACQUIRE))
                        break;
                    __builtin_ia32_pause();
                }
                if (__atomic_load_n(&ds->flush_requested, __ATOMIC_ACQUIRE) != 0u ||
                    dv->seen_epoch != __atomic_load_n(&ds->cache_epoch, __ATOMIC_ACQUIRE)) return NULL;
                hit = dyn_tab_lookup(dv, pa, fg);
                if (hit != NULL) return dyn_ensure_vcpu_links(dv) ? hit : NULL;
                continue;
            }
            if (!isl->busy) {
                isl->pa = pa;
                isl->fg = fg;
                __atomic_store_n(&isl->waiters, 0u, __ATOMIC_RELAXED);
                __atomic_store_n(&isl->busy, 1u, __ATOMIC_RELEASE);
                claimed_isl = isl;
            }
            dyn_unlock(&isl->lock);
            break;
        }
        if (claimed_isl != NULL) {
            hit = dyn_tab_lookup(dv, pa, fg);
            if (hit != NULL) {
                dyn_lock(&claimed_isl->lock);
                __atomic_store_n(&claimed_isl->busy, 0u, __ATOMIC_RELEASE);
                dyn_unlock(&claimed_isl->lock);
                return hit;
            }
        }
    }

    uint32_t prev_comp = dv->active_compile;
    __atomic_exchange_n(&dv->active_compile, prev_comp + 1u, __ATOMIC_SEQ_CST);
    void *res = NULL;
    if (__atomic_load_n(&ds->flush_requested, __ATOMIC_ACQUIRE) == 0u &&
        dv->seen_epoch == __atomic_load_n(&ds->cache_epoch, __ATOMIC_ACQUIRE)) {
        dv->inflight_waiters = claimed_isl ? &claimed_isl->waiters : NULL;
        AOT_PROF_START(_ct);
        res = dynjit_compile_trace(st, ctx, dv, pc, frame, fg, allow_flush);
        AOT_PROF_END(_ct, 1, -1);
        dv->inflight_waiters = NULL;
    }
    __atomic_store_n(&dv->active_compile, prev_comp, __ATOMIC_RELEASE);
    if (claimed_isl != NULL) {
        dyn_lock(&claimed_isl->lock);
        __atomic_store_n(&claimed_isl->busy, 0u, __ATOMIC_RELEASE);
        dyn_unlock(&claimed_isl->lock);
    }
    if (__builtin_expect(__atomic_load_n(&ds->flush_requested, __ATOMIC_ACQUIRE) != 0u, 0))
        dyn_try_quiescent_flush();
    return res;
}

static void *aot_dynjit_get_or_compile(AotState *st, AotCtx *ctx, uint64_t pc, uint64_t frame) {
    return aot_dynjit_get_or_compile_ex(st, ctx, pc, frame, 1);
}

__declspec(dllexport) int chrix_aot_rule_identity(JitRuleIdentity *out) {
    if (!out || !jitc_identity_valid(&g_rule_id)) return 0;
    *out = g_rule_id;
    return 1;
}

#if CHRIX_RULE_STATS
_Static_assert(sizeof(((AotCtx *)0)->rule_stats) == RS_COUNT * sizeof(uint64_t), "rule statistics ABI");
__declspec(dllexport) unsigned chrix_aot_rule_stats(uint32_t vid, uint64_t *counts, unsigned n) {
    if (vid >= AOT_MAX_VCPUS || !counts || n < RS_COUNT) return 0;
    jitc_copy(counts, g_ctxs[vid].rule_stats, sizeof(g_ctxs[vid].rule_stats));
    return RS_COUNT;
}
/* Read after a slice on this vCPU. Keep the diagnostics out of release code. */
__declspec(dllexport) int chrix_aot_incdec_stats(uint32_t vid, uint64_t *counts, uint8_t *bytes) {
    if (vid >= AOT_MAX_VCPUS || !counts || !bytes) return -1;
    const DynVcpuState *dv = &g_dyn_vcpus[vid];
    jitc_copy(counts, dv->rule_counts, sizeof(dv->rule_counts));
    counts[0] = dv->rule_cache_hits;
    jitc_copy(bytes, dv->rule_bytes, dv->rule_size);
    return (int)dv->rule_size;
}
#endif

/* Optional DLL exports for enabling & inspecting the strict-W^X DynJIT engine */
__declspec(dllexport) int chrix_aot_enable_dynjit(void *valloc, void *vprotect, void *vfree, uint32_t max_mib) {
    if (!valloc || !vprotect) return 0;
    g_dyn_valloc   = (DynVAllocFn)(uintptr_t)valloc;
    g_dyn_vprotect = (DynVProtectFn)(uintptr_t)vprotect;
    g_dyn_vfree    = (DynVFreeFn)(uintptr_t)vfree;
    if (max_mib >= 2u && max_mib <= 480u) g_dyn_max_used = max_mib * 1024u * 1024u;
    else g_dyn_max_used = DYN_MAX_USED_BYTES;
    g_dyn_enabled = 1u;
    return 1;
}

__declspec(dllexport) int chrix_aot_enable_dynjit_ex(void *va, void *vp, void *vf, uint32_t max_mib, void *flush) {
    if (!va || !vp || !vf || !flush) return 0;
    g_dyn_flush_icache = (DynFlushFn)(uintptr_t)flush;
    return chrix_aot_enable_dynjit(va, vp, vf, max_mib);
}

__declspec(dllexport) void chrix_aot_dynjit_stats(uint32_t vcpu_id, uint64_t *out_compiles, uint64_t *out_steps, uint64_t *out_bytes, uint64_t *out_flushes) {
    uint32_t vid = vcpu_id < AOT_MAX_VCPUS ? vcpu_id : 0u;
    const DynVcpuState *dv = &g_dyn_vcpus[vid];
    const DynShared *ds = &g_dyn_shared;
    if (out_compiles) *out_compiles = dv->stat_compiles;
    if (out_steps)    *out_steps    = dv->stat_steps;
    if (out_bytes)    *out_bytes    = (uint64_t)ds->next_slab_off;
    if (out_flushes)  *out_flushes  = ds->stat_flushes;
}

/* Called at startup. The expected DLL tag comes from the broker, never from
 * the file being checked. Rejection leaves cold compilation available. */
__declspec(dllexport) unsigned chrix_aot_set_jitcache_v2(const void *ro_view, uint32_t ro_bytes,
                                                         void *miss_view, uint32_t miss_bytes, uint64_t tag) {
    const JitCacheHdr *h = (const JitCacheHdr *)ro_view;
    unsigned rc = JITC_OK;
    if (h) {
        rc = ((uintptr_t)h & 7u) ? JITC_LAYOUT : jitc_check_header(h, ro_bytes, tag);
        if (!rc && !jitc_identity_equal(&h->identity, &g_rule_id)) rc = JITC_IDENTITY;
        if (rc) { jitc_event(rc); ro_view = NULL; }
    }
    g_jitcache_rx = NULL;
    g_jitcache_tag = ro_view ? tag : 0u;
    g_jitcache_ro = (const uint8_t *)ro_view;
    g_jitcache_ro_bytes = ro_view ? ro_bytes : 0u;
    g_jitmiss_hdr = (miss_view && !((uintptr_t)miss_view & 7u) && miss_bytes >= sizeof(JitMissHdr)) ? (JitMissHdr *)miss_view : NULL;
    g_jitmiss_bytes = g_jitmiss_hdr ? miss_bytes : 0u;
    return rc;
}

/* Only the trusted shim binds a Broker-supplied RX mapping at startup,
 * after accepting the non-executable index from that same cache generation. */
__declspec(dllexport) int chrix_aot_bind_pic(const void *ro, const void *rx, uint32_t bytes, uint64_t tag) {
    if (!rx || !ro || ro != g_jitcache_ro || rx == ro || g_jitcache_rx ||
        ((uintptr_t)rx & 65535u) || g_jitcache_ro_bytes != bytes || tag != g_jitcache_tag || !tag) return 0;
    g_jitcache_rx = (const uint8_t *)rx;
    return 1;
}
__declspec(dllexport) uint64_t chrix_aot_pic_hits(void) {
    return __atomic_load_n(&g_jitcache_rx_hits, __ATOMIC_RELAXED);
}

__declspec(dllexport) void chrix_aot_set_jitcache(const void *ro, uint32_t n, void *miss, uint32_t cap) {
    /* A legacy caller has no independent build tag. Only collect misses. */
    chrix_aot_set_jitcache_v2(ro, n, miss, cap, 0u);
}

__declspec(dllexport) unsigned chrix_aot_jitcache_stats(uint64_t *out, uint32_t count) {
    if (out && count >= JITC_STATUS_COUNT)
        for (unsigned i = 0; i < JITC_STATUS_COUNT; ++i)
            out[i] = __atomic_load_n(&g_jitcache_events[i], __ATOMIC_RELAXED);
    return JITC_STATUS_COUNT;
}

__declspec(dllexport) int chrix_aot_jitcache_compile_trace(const uint8_t *page4096, uint16_t off, uint16_t key_flags,
                                                             uint8_t *out_buf, uint32_t out_cap, uint32_t *out_bytes) {
    if (out_bytes) *out_bytes = 0u;
    if (!page4096 || off >= 4096u || key_flags > 15u || !out_buf || ((uintptr_t)out_buf & 7u) ||
        out_cap < (uint32_t)sizeof(JitTplHdr) || !jitc_identity_valid(&g_rule_id)) return 0;
    dyn_lock(&g_jitc_lock);
    if (!g_dyn_shared.inited && !g_aot_tpl_inited) {
        g_dyn_shared.exit_stub        = (void *)(uintptr_t)JSTUB_EXIT;
        g_dyn_shared.budget_exit_stub = (void *)(uintptr_t)JSTUB_BUDGET_EXIT;
        g_dyn_shared.dispatch_stub    = (void *)(uintptr_t)JSTUB_DISPATCH;
        g_dyn_shared.link_stub        = (void *)(uintptr_t)JSTUB_LINK;
        g_dyn_shared.link_ro_stub     = (void *)(uintptr_t)JSTUB_LINK_RO;
        g_dyn_shared.ind_stub         = (void *)(uintptr_t)JSTUB_IND;
        g_dyn_shared.cold_rd16_tramp  = (void *)(uintptr_t)JSTUB_RD16;
        g_dyn_shared.cold_wr16_tramp  = (void *)(uintptr_t)JSTUB_WR16;
        g_dyn_shared.cold_rd32_tramp  = (void *)(uintptr_t)JSTUB_RD32;
        g_dyn_shared.cold_wr32_tramp  = (void *)(uintptr_t)JSTUB_WR32;
        g_dyn_shared.cold_probe_tramp = (void *)(uintptr_t)JSTUB_PROBE;
        g_dyn_shared.cold_cross_tramp = (void *)(uintptr_t)JSTUB_CROSS;
        for (uint32_t i = 0u; i < 6u; i++) {
            g_dyn_shared.cold_rd_tramp[i] = (void *)(uintptr_t)(JSTUB_RD_BASE + i);
            g_dyn_shared.cold_wr_tramp[i] = (void *)(uintptr_t)(JSTUB_WR_BASE + i);
        }
        for (uint32_t i = 0u; i < 4u; i++) {
            g_dyn_shared.rep_movs_fast[i] = (void *)(uintptr_t)(JSTUB_REP_MOVS_BASE + i);
            g_dyn_shared.rep_stos_fast[i] = (void *)(uintptr_t)(JSTUB_REP_STOS_BASE + i);
        }
        g_aot_tpl_inited = 1u;
    }
    uint8_t saved_shani = g_host_has_shani;
    uint8_t saved_f16c  = g_host_has_f16c;
    uint8_t saved_aes   = g_host_has_aes;
    g_host_has_shani = (uint8_t)((key_flags >> 1) & 1u);
    g_host_has_f16c  = (uint8_t)((key_flags >> 2) & 1u);
    g_host_has_aes   = (uint8_t)((key_flags >> 3) & 1u);
    uint32_t fg = ((key_flags & 1u) << 1) | 1u; /* ro=1, v3_active=key_flags&1 */
    int ok = dynjit_compile_trace_impl(NULL, NULL, NULL, page4096, (uint64_t)off, 0u, fg, 0, out_buf, out_cap, out_bytes, NULL);
    g_host_has_shani = saved_shani;
    g_host_has_f16c  = saved_f16c;
    g_host_has_aes   = saved_aes;
    dyn_unlock(&g_jitc_lock);
    return ok;
}

#endif /* CHRIX_AOT_DEFINE_RUNTIME */
#endif /* CHRIX_AOT_DYNJIT_H */
