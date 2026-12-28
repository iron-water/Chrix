/* SPDX-License-Identifier: GPL-2.0-or-later
 * Chrix W1.3 Offline AOT Native Runtime v5 (freestanding C17, Clang 22 Win64 DLL).
 *
 * Security & architecture invariants:
 *  - Guest original bytes never execute directly. Translated guest code may execute
 *    on the host CPU through the checked AOT/DynJIT path, with W^X code buffers.
 *  - Every guest memory read/write goes through checked Sv48 soft-MMU translation
 *    strictly bounded within [ram_first, ram_end) (+ read-only ram_zero page).
 *  - Every AOT-compiled 4 KiB code page is cryptographically verified by SHA-256
 *    against the physical frame before execution and tracked in is_code_frame[].
 *  - Write TLB NEVER caches a code page; any write to a code page exits cleanly
 *    at the exact next RIP (AOT_EXIT_SMC) so self-modifying code is 100% exact.
 *  - Direct intra-module calls & musttail jumps check per-vCPU epoch-tagged
 *    page_ok_gen[] + mod_base[] (cleared on PGD/serial/SMC change).
 *  - Zero callbacks into C#, zero CRT dependencies, single-process safe model.
 */
#ifndef CHRIX_AOT_RUNTIME_H
#define CHRIX_AOT_RUNTIME_H

#include <stdint.h>
#include <stddef.h>
#if defined(__SSE2__)
#include <immintrin.h>
#endif

#define AOT_ABI_VERSION        2u
#define AOT_DYNJIT_ENTRY_ID    UINT32_MAX
#define AOT_DYNJIT_RO_ENTRY_ID 0xFFFFFFFEu
#define AOT_MAX_VCPUS          16u
#ifndef AOT_TLB_SIZE
#define AOT_TLB_SIZE           16384u
#endif
#define AOT_TLB_MASK           (AOT_TLB_SIZE - 1u)
#define AOT_PMD_SIZE           1024u
#define AOT_PMD_MASK           (AOT_PMD_SIZE - 1u)
#ifndef CHRIX_PMD_TLB
#define CHRIX_PMD_TLB 1
#endif
#define AOT_PC_CACHE_SZ        65536u
#define AOT_PC_CACHE_MK        (AOT_PC_CACHE_SZ - 1u)
#define AOT_PC_SET_MASK        ((AOT_PC_CACHE_SZ >> 1) - 1u)
#define AOT_RSB_SIZE           64u
#define AOT_RSB_MASK           (AOT_RSB_SIZE - 1u)
#define AOT_MAX_PAGES          (8192u * 256u) /* aperture ceiling. Allocate only registered frames. */
#define AOT_MAX_COMPILED_PAGES 16384u
#define AOT_MAX_MODS           32u
#define AOT_MAX_CALL_DEPTH     24u

#if defined(__clang__) && defined(__x86_64__)
#define AOT_COLD_SLOW __attribute__((noinline, cold, preserve_most))
#define AOT_MUSTTAIL  __attribute__((musttail))
#else
#define AOT_COLD_SLOW __attribute__((noinline))
#define AOT_MUSTTAIL
#endif

/* Return codes from AOT functions and aot_run_slice() */
enum {
    AOT_CONT          = 0,  /* stay inside aot_run_slice loop (rip updated) */
    AOT_EXIT_BUDGET   = 1,  /* budget <= poll_at */
    AOT_EXIT_FALLBACK = 2,  /* uncompiled PC or instruction; run in C# */
    AOT_EXIT_FAULT    = 3,  /* guest page fault (fault_va, fault_access) */
    AOT_EXIT_SMC      = 4,  /* write hit a code page (rip = next_rip, fault_va = paddr) */
    AOT_EXIT_SYSCALL  = 5,  /* guest SYSCALL instruction */
    AOT_EXIT_DE       = 6,  /* divide error (#DE) */
    AOT_EXIT_ALIGN    = 7,  /* SIMD/stack alignment (#GP/#SS) */
    AOT_EXIT_MARKCODE = 8,  /* reserved for ABI v1 DLLs with independent registries */
};

/* Write result codes */
enum {
    AOT_WR_OK    = 0,
    AOT_WR_SMC   = 1,
    AOT_WR_FAULT = 2,
};

/* RFLAGS bits */
#define RFL_CF 1u
#define RFL_PF 4u
#define RFL_AF 16u
#define RFL_ZF 64u
#define RFL_SF 128u
#define RFL_DF 1024u
#define RFL_OF 2048u
#define RFL_ARITH (RFL_CF | RFL_PF | RFL_AF | RFL_ZF | RFL_SF | RFL_OF)

typedef struct AotState {
    uint64_t r[16];
    uint64_t rip;
    uint64_t fs;
    uint64_t gs;
    uint32_t rflags;
    uint32_t mxcsr;
    uint32_t trap_abi;
    uint32_t exit_code;
    uint64_t xmm[16][2];
    uint64_t ymmh[16][2];
    uint64_t budget;
    uint64_t poll_at;
    uint64_t steps_done;
    uint64_t fault_va;
    uint32_t fault_access;
    uint32_t misaligned;
    uint64_t pgd;
    uint64_t serial;
    uint64_t ram_origin;
    uint32_t legacy_first, legacy_end, legacy_zero; /* ABI 1 prefix, ignored by ABI 2 */
    uint32_t smc_count;
    uint32_t new_code_frame;
    uint32_t v3_active;
    uint32_t xmm_dirty; /* bit 0 = xmm dirty, bit 1 = ymmh dirty */
    uint32_t vcpu_id;
    uint64_t aot_hits;
    uint64_t aot_entries;
    uint64_t aot_fallbacks;
    uint64_t tlb_walks;
    uint64_t ram_first, ram_end, ram_zero;
} AotState;
_Static_assert(sizeof(AotState) == 832 && offsetof(AotState, ram_first) == 808 && offsetof(AotState, ram_end) == 816 && offsetof(AotState, ram_zero) == 824 && offsetof(AotState, xmm) == 168 && offsetof(AotState, ymmh) == 424 && offsetof(AotState, budget) == 680 && offsetof(AotState, pgd) == 720 && offsetof(AotState, aot_hits) == 776 && offsetof(AotState, tlb_walks) == 800, "AotState ABI layout");
_Static_assert(offsetof(AotState, vcpu_id) == 772, "vcpu_id offset is read by native/g3/shim-device.c g3_aot_run");

typedef struct AotCtx AotCtx;
typedef int (*AotFunc)(AotState *st, AotCtx *ctx, uint64_t base_va, uint32_t entry_id);

typedef struct AotPageDesc {
    uint8_t  sha256[32];
    uint32_t mod_id;
    uint32_t page_vaddr_off; /* page VA offset relative to module load base (4 KiB aligned) */
    uint32_t entry_start;    /* index into g_aot_entries[] */
    uint32_t entry_count;
} AotPageDesc;

typedef struct AotEntryDesc {
    uint32_t func_off;       /* byte offset within module from module load base */
    uint32_t page_span_lo;   /* first required page index in g_aot_pages[] */
    uint32_t page_span_hi;   /* last required page index in g_aot_pages[] (inclusive) */
    uint32_t entry_id;       /* internal label switch id inside fn */
    AotFunc  fn;
} AotEntryDesc;

/* Generated tables provided by the compiled AOT image */
extern const AotPageDesc  g_aot_pages[];
extern const uint32_t     g_aot_page_count;
extern const uint32_t     g_aot_page_hash_buckets[];
extern const uint32_t     g_aot_page_hash_mask;
extern const AotEntryDesc g_aot_entries[];
extern const uint32_t     g_aot_entry_count;
extern const uint32_t     g_aot_module_count;
extern const char         g_aot_build_id[];

typedef struct AotTlbSlot {
    uint64_t  tag;
    uintptr_t delta;
} AotTlbSlot;

typedef struct AotPcCache {
    uint64_t pc;       /* +0 */
    uint64_t base_va;  /* +8 (raw code ptr when entry_id >= AOT_DYNJIT_RO_ENTRY_ID) */
    union {
        AotFunc  fn;       /* +16: offline AOT fn (entry_id < AOT_DYNJIT_RO_ENTRY_ID) */
        uint64_t frame_fg; /* +16: ((uint64_t)fg << 32) | (frame >> 12) (entry_id >= AOT_DYNJIT_RO_ENTRY_ID) */
    };
    uint32_t gen;      /* +24 */
    uint32_t entry_id; /* +28 */
} AotPcCache;
_Static_assert(sizeof(AotPcCache) == 32, "AotPcCache must be 32 bytes for power-of-2 indexing");

typedef struct AotRsbEnt {
    uint64_t ret_pc;   /* +0: guest return VA (0 when invalid) */
    void    *ret_code; /* +8: RX DynJIT code pointer for ret_pc */
} AotRsbEnt;
_Static_assert(sizeof(AotRsbEnt) == 16, "AotRsbEnt must be 16 bytes");

#define AOT_ASID_CAP 16u
typedef struct {
    uint64_t pgd;
    uint64_t serial;
    uint64_t mm_tlb_gen;
    uint64_t exec_gen;
    uint64_t ro_gen;
    uint32_t lru;
    uint32_t last_smc;
    uint32_t last_gsmc;
    uint32_t last_ro_smc;
    uint32_t last_code_mark;
    uint32_t last_force_recheck;
    uint32_t last_dyn_epoch;
    uint32_t asid_epoch;
    uint16_t gen;
    uint16_t valid;
} AotAsid;

/* A one-page translation is local to a vCPU, guest address space and access
 * direction. Bit 11 can never be part of an aligned page key. */
#define AOT_PAGE_INVALID 0x800ULL
typedef struct AotDataPage {
    uint64_t tag, delta, write_epoch;
} AotDataPage;

typedef struct __attribute__((aligned(128))) AotCtx {
    /* Cold-ish DynJIT helper jump table & 64-entry L1d RSB immediately before hot prefix */
    const void *dyn_helpers[32];         /* 256 B */
    AotRsbEnt   rsb[AOT_RSB_SIZE];       /* 1024 B (offset from read_tlb = -1152) */
    /* 128-byte hot prefix directly before read_tlb: EVERY field accessed via [rbx - disp8]! */
    uint64_t    dual_va_alias;           /* [rbx - 128] (0 = unique VA per frame this epoch) */
    uint64_t    exec_gen_tag;            /* [rbx - 120] ((AOT_DYNJIT_ENTRY_ID << 32) | (u32)exec_gen) */
    uint64_t    ro_gen_tag;              /* [rbx - 112] ((AOT_DYNJIT_RO_ENTRY_ID << 32) | (u32)ro_gen) */
    const volatile uint32_t *frame_gen_ptr; /* [rbx - 104] (&g_frame_gen[0] for Slab-0 fast link re-val) */
    uint64_t    ro_gen;                  /* [rbx - 96] (RO-code link epoch; survives RWX SMC!) */
    uint64_t    cur_page_va;             /* [rbx - 88] (current 4 KiB page VA for ASLR-immune PIC traces!) */
    void       *link_resolve_ptr;        /* [rbx - 80] */
    uint64_t    slow_val;                /* [rbx - 72] */
    uint64_t    rsb_idx;                 /* [rbx - 64] */
    uint64_t    exec_gen;                /* [rbx - 56] (64-bit, never wraps) */
    int64_t     rem;                     /* [rbx - 48] (budget - poll_at) */
    uintptr_t   stk_w_delta;             /* [rbx - 40] */
    uint64_t    stk_w_tag;               /* [rbx - 32] (1ULL = invalid) */
    uintptr_t   stk_r_delta;             /* [rbx - 24] */
    uint64_t    stk_r_tag;               /* [rbx - 16] (1ULL = invalid) */
    uint64_t    gen_shift;               /* [rbx - 8] */
    /* DynJIT RBX points HERE (&ctx->read_tlb[0]) so read_tlb is [rbx + rdx]! */
    AotTlbSlot  read_tlb[AOT_TLB_SIZE];
    AotTlbSlot  write_tlb[AOT_TLB_SIZE];
    /* Compatibility & L1d PMD cache */
    void       *exit_stub_ptr;
    void       *dispatch_stub_ptr;
    void       *link_stub_ptr;
    void       *ind_stub_ptr;
    void       *ind_resolve_ptr;
    void       *dispatch_resolve_ptr;
    uint64_t    write_gen_shift;
    uint32_t    call_depth;
    uint16_t    exec_gen16;
    uint16_t    pad16;
    /* Each of the 1024 PMD slots names an L0 table of 512 ordinary 4 KiB leaves. */
    uint64_t    pmd_tag[AOT_PMD_SIZE];
    uint64_t    pmd_page[AOT_PMD_SIZE];
    /* Verified module base & page epochs for direct intra-module calls */
    uint64_t    mod_base[AOT_MAX_MODS];
    uint16_t    mod_gen[AOT_MAX_MODS];
    uint16_t    page_ok_gen[AOT_MAX_COMPILED_PAGES]; /* 32 KiB */
    /* Cold slow-path & dispatch tables */
    uint64_t   *frame_exec_va;
    uint64_t    pgd;
    uint64_t    serial;
    uint32_t    last_smc;
    uint32_t    last_ro_smc;
    uint32_t    gen;
    uint32_t    write_gen;
    uint32_t    last_gsmc;
    uint32_t    last_code_mark;
    uint32_t    last_force_recheck;
    uint32_t    last_dyn_epoch;
    uint64_t    read_frame[AOT_TLB_SIZE];
    uint64_t    write_frame[AOT_TLB_SIZE];
    uint64_t    exec_tag[AOT_TLB_SIZE];
    uint64_t    exec_frame[AOT_TLB_SIZE];
    uint8_t     exec_ro[AOT_TLB_SIZE];
    AotPcCache  pc_cache[AOT_PC_CACHE_SZ];
    AotAsid     asids[AOT_ASID_CAP];
    uint32_t    next_gen;
    uint32_t    asid_clock;
    uint32_t    asid_epoch;
    uint32_t    asid_active;
    uint64_t    next_exec_gen;
    uint64_t    next_ro_gen;
    uint64_t    prof_sync_chg;
    uint64_t    prof_asid_hit;
    uint64_t    prof_same_pgd_serial;
    uint64_t    prof_diff_pgd;
    /* Kernel flushed-range log (shim g2_packet tail, bound per vCPU thread by chrix_aot_bind_tlb_log):
     * magic, base serial, n (>8 = full), lo[8], hi[8]. NULL = always take the full re-tag path. */
    const volatile uint64_t *tlb_log;
    /* Per-vCPU pointer to [mm_tlb_gen, global_tlb_epoch] in shim chrix_vcpu_tls (0 = old kernel, fallback to serial). */
    const volatile uint64_t *mm_gen_ptr;
    uint64_t    mm_tlb_gen;
    uint64_t    last_global_tlb_epoch;
    uint64_t    prof_range_ok;
    uint64_t    prof_range_pages;
    /* Identical layout in all offline translation units, even without diagnostics. */
    AotDataPage data_page[2];
    uint64_t    rule_stats[8];
    /* Slot 0 counts context synchronizations. Slots 1..8 use the exit ABI. */
    uint64_t    execution_stats[9];
    uint32_t    track_execution;
    const volatile uint64_t *hint_log;
    uint64_t hint_seq, hint_dropped, hint_stats[5];
    uint64_t rsb_epoch;
    /* Immutable after initialising this vCPU. Shared code never contains a
     * process address, including addresses of the private Slab-0 helpers. */
    const void *pic_stubs[36];
    /* Shared validity with pmd_tag, including precise flushes and ASID rollover.
     * UINT64_MAX = untested, 0 = ineligible, otherwise the first raw leaf PTE. */
    uint64_t pmd_leaf0[AOT_PMD_SIZE];
} AotCtx;

#define AOT_CTX_RBX_BIAS      ((int32_t)offsetof(AotCtx, read_tlb))
#define AOT_OFF_GEN_SHIFT     (-8)
#define AOT_OFF_STK_R_TAG     (-16)
#define AOT_OFF_STK_R_DELTA   (-24)
#define AOT_OFF_STK_W_TAG     (-32)
#define AOT_OFF_STK_W_DELTA   (-40)
#define AOT_OFF_REM           (-48)
#define AOT_OFF_EXEC_GEN      (-56)
#define AOT_OFF_RSB_IDX       (-64)
#define AOT_OFF_SLOW_VAL      (-72)
#define AOT_OFF_LINK_RESOLVE  (-80)
#define AOT_OFF_CUR_PAGE_VA   (-88)
#define AOT_OFF_RO_GEN        (-96)
#define AOT_OFF_FRAME_GEN_PTR (-104)
#define AOT_OFF_RO_GEN_TAG    (-112)
#define AOT_OFF_EXEC_GEN_TAG  (-120)
#define AOT_OFF_DUAL_VA_ALIAS (-128)
#define AOT_OFF_RSB_BASE      (-1152)
#define AOT_OFF_HELPERS_BASE  (-1408)
#define AOT_OFF_WRITE_TLB     ((int32_t)(AOT_TLB_SIZE * sizeof(AotTlbSlot)))

_Static_assert(offsetof(AotCtx, read_tlb) == 1408, "AotCtx RBX bias");
_Static_assert(offsetof(AotCtx, read_tlb) - offsetof(AotCtx, gen_shift) == 8, "gen_shift disp8");
_Static_assert(offsetof(AotCtx, read_tlb) - offsetof(AotCtx, stk_r_tag) == 16, "stk_r_tag disp8");
_Static_assert(offsetof(AotCtx, read_tlb) - offsetof(AotCtx, stk_r_delta) == 24, "stk_r_delta disp8");
_Static_assert(offsetof(AotCtx, read_tlb) - offsetof(AotCtx, stk_w_tag) == 32, "stk_w_tag disp8");
_Static_assert(offsetof(AotCtx, read_tlb) - offsetof(AotCtx, stk_w_delta) == 40, "stk_w_delta disp8");
_Static_assert(offsetof(AotCtx, read_tlb) - offsetof(AotCtx, rem) == 48, "rem disp8");
_Static_assert(offsetof(AotCtx, read_tlb) - offsetof(AotCtx, exec_gen) == 56, "exec_gen disp8");
_Static_assert(offsetof(AotCtx, read_tlb) - offsetof(AotCtx, rsb_idx) == 64, "rsb_idx disp8");
_Static_assert(offsetof(AotCtx, read_tlb) - offsetof(AotCtx, slow_val) == 72, "slow_val disp8");
_Static_assert(offsetof(AotCtx, read_tlb) - offsetof(AotCtx, link_resolve_ptr) == 80, "link_resolve disp8");
_Static_assert(offsetof(AotCtx, read_tlb) - offsetof(AotCtx, cur_page_va) == 88, "cur_page_va disp8");
_Static_assert(offsetof(AotCtx, read_tlb) - offsetof(AotCtx, ro_gen) == 96, "ro_gen disp8");
_Static_assert(offsetof(AotCtx, read_tlb) - offsetof(AotCtx, frame_gen_ptr) == 104, "frame_gen_ptr disp8");
_Static_assert(offsetof(AotCtx, read_tlb) - offsetof(AotCtx, ro_gen_tag) == 112, "ro_gen_tag disp8");
_Static_assert(offsetof(AotCtx, read_tlb) - offsetof(AotCtx, exec_gen_tag) == 120, "exec_gen_tag disp8");
_Static_assert(offsetof(AotCtx, read_tlb) - offsetof(AotCtx, dual_va_alias) == 128, "dual_va_alias disp8");
_Static_assert(offsetof(AotCtx, read_tlb) - offsetof(AotCtx, rsb) == 1152, "rsb offset");
_Static_assert(offsetof(AotCtx, read_tlb) - offsetof(AotCtx, dyn_helpers) == 1408, "dyn_helpers offset");
_Static_assert(offsetof(AotCtx, write_tlb) - offsetof(AotCtx, read_tlb) == AOT_TLB_SIZE * 16, "write_tlb offset");

/* Shared across vCPUs: physical frame code bitmap, verified AOT page cache & read-only zero page. */
#ifdef CHRIX_AOT_DEFINE_RUNTIME
const uint8_t     g_aot_zero_page[4096];
volatile uint64_t *g_is_code_frame, *g_ro_code_frame;
volatile uint32_t *g_frame_gen, *g_frame_page_gen, *g_frame_hash_fg, *g_frame_verified_epoch;
volatile int32_t *g_frame_page_id;
volatile uint64_t g_page_write_epoch;
static volatile uint32_t g_default_frame_epochs[2];
volatile uint32_t *g_frame_epochs = g_default_frame_epochs;
static uint32_t g_registry_state;
uint32_t g_registry_pages;
volatile uint32_t g_global_ro_smc_epoch;
volatile uint32_t g_global_force_recheck_epoch;
volatile uint32_t g_kernel_epoch = 1u;
uint64_t *g_frame_hash_lo, *g_frame_hash_hi;
AotCtx g_ctxs[AOT_MAX_VCPUS];
static uint64_t *g_smc_pages;
#else
extern const uint8_t     g_aot_zero_page[4096];
extern volatile uint64_t *g_is_code_frame;
extern volatile uint64_t *g_ro_code_frame;
extern volatile uint32_t *g_frame_gen;
extern volatile uint64_t g_page_write_epoch;
extern volatile int32_t *g_frame_page_id;
extern volatile uint32_t *g_frame_page_gen;
extern volatile uint32_t *g_frame_epochs;
extern uint32_t g_registry_pages;
extern volatile uint32_t g_global_ro_smc_epoch;
extern volatile uint32_t g_global_force_recheck_epoch;
extern volatile uint32_t g_kernel_epoch;
extern volatile uint32_t *g_frame_hash_fg;
extern volatile uint32_t *g_frame_verified_epoch;
extern uint64_t *g_frame_hash_lo;
extern uint64_t *g_frame_hash_hi;
extern AotCtx            g_ctxs[AOT_MAX_VCPUS];
#endif

static __forceinline AotCtx *aot_ctx(const AotState *st) {
    uint32_t id = st->vcpu_id < AOT_MAX_VCPUS ? st->vcpu_id : 0u;
    return &g_ctxs[id];
}

#define g_global_smc_epoch       (g_frame_epochs[0])
#define g_global_code_mark_epoch (g_frame_epochs[1])

static __forceinline int aot_is_code_frame(uint64_t frame) {
    uint64_t pg = frame >> 12;
    if (pg >= g_registry_pages) return 0;
    return (int)((__atomic_load_n(&g_is_code_frame[pg >> 6], __ATOMIC_ACQUIRE) >> (pg & 63u)) & 1ull);
}

static __forceinline void aot_set_code_frame(uint64_t frame) {
    uint64_t pg = frame >> 12;
    if (pg >= g_registry_pages) return;
    uint64_t bit = 1ull << (pg & 63u);
    uint64_t prev = __atomic_fetch_or(&g_is_code_frame[pg >> 6], bit, __ATOMIC_ACQ_REL);
    if ((prev & bit) == 0ull) {
        __atomic_fetch_add(&g_page_write_epoch, 1ULL, __ATOMIC_RELEASE);
        __atomic_fetch_add(&g_global_code_mark_epoch, 1u, __ATOMIC_RELEASE);
    }
}

static __forceinline void aot_set_ro_code_frame(uint64_t frame) {
    uint64_t pg = frame >> 12;
    if (pg >= g_registry_pages) return;
    __atomic_fetch_or(&g_ro_code_frame[pg >> 6], 1ull << (pg & 63u), __ATOMIC_RELEASE);
}

/* Returns 0=not code, 1=RWX code invalidated, 2=RO-linked code invalidated */
static __forceinline int aot_clear_code_frame_on_write(uint64_t frame) {
    uint64_t pg = frame >> 12;
    if (pg >= g_registry_pages) return 0;
    uint64_t bit = 1ull << (pg & 63u);
    uint64_t prev = __atomic_fetch_and(&g_is_code_frame[pg >> 6], ~bit, __ATOMIC_ACQ_REL);
    uint64_t prev_ro = __atomic_fetch_and(&g_ro_code_frame[pg >> 6], ~bit, __ATOMIC_ACQ_REL);
    if ((prev & bit) || (prev_ro & bit)) {
        __atomic_fetch_add(&g_frame_gen[pg], 1u, __ATOMIC_RELEASE);
        __atomic_fetch_add(&g_page_write_epoch, 1ULL, __ATOMIC_RELEASE);
        __atomic_store_n(&g_frame_page_id[pg], 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_frame_hash_fg[pg], 0u, __ATOMIC_RELEASE);
        /* Offline multi-page functions retain their conservative invalidation.
         * DynJIT links and PC hits are keyed by the target physical page. */
        if (g_aot_page_count != 0u) {
            __atomic_fetch_add(&g_global_smc_epoch, 1u, __ATOMIC_RELEASE);
            if (prev_ro & bit) __atomic_fetch_add(&g_global_ro_smc_epoch, 1u, __ATOMIC_RELEASE);
        }
        return (prev_ro & bit) ? 2 : 1;
    }
    return 0;
}

static __forceinline void aot_bump_exec_gen16(AotCtx *ctx) {
    if (++ctx->exec_gen16 == 0) {
        __builtin_memset(ctx->page_ok_gen, 0, sizeof(ctx->page_ok_gen));
        __builtin_memset(ctx->mod_gen, 0, sizeof(ctx->mod_gen));
        ctx->exec_gen16 = 1;
    }
}

static void aot_zero_fast(void *ptr, size_t bytes) {
    uint8_t *p = (uint8_t *)ptr;
#if defined(__AVX2__)
    __m256i z = _mm256_setzero_si256();
    while (bytes >= 128u) {
        _mm256_storeu_si256((__m256i *)(p + 0), z);
        _mm256_storeu_si256((__m256i *)(p + 32), z);
        _mm256_storeu_si256((__m256i *)(p + 64), z);
        _mm256_storeu_si256((__m256i *)(p + 96), z);
        p += 128; bytes -= 128u;
    }
    while (bytes >= 32u) {
        _mm256_storeu_si256((__m256i *)p, z);
        p += 32; bytes -= 32u;
    }
#endif
    while (bytes >= 8u) {
        uint64_t z64 = 0; __builtin_memcpy(p, &z64, 8);
        p += 8; bytes -= 8u;
    }
    while (bytes--) *p++ = 0;
}

/* Fill TLB arrays with 0xFF (~0ULL): top 12 bits are 0xFFF, which can NEVER match any (va + w - 1) >> 12!
 * Eliminates the per-access `or rcx, [rbx + gen_shift]` from EVERY memory read/write in DynJIT! */
static void aot_fill_ff_fast(void *ptr, size_t bytes) {
    uint8_t *p = (uint8_t *)ptr;
#if defined(__AVX2__)
    __m256i f = _mm256_set1_epi8(-1);
    while (bytes >= 128u) {
        _mm256_storeu_si256((__m256i *)(p + 0), f);
        _mm256_storeu_si256((__m256i *)(p + 32), f);
        _mm256_storeu_si256((__m256i *)(p + 64), f);
        _mm256_storeu_si256((__m256i *)(p + 96), f);
        p += 128; bytes -= 128u;
    }
    while (bytes >= 32u) {
        _mm256_storeu_si256((__m256i *)p, f);
        p += 32; bytes -= 32u;
    }
#endif
    while (bytes >= 8u) {
        uint64_t f64 = ~0ULL; __builtin_memcpy(p, &f64, 8);
        p += 8; bytes -= 8u;
    }
    while (bytes--) *p++ = 0xFFu;
}

static void aot_invalidate_write_tlb(AotCtx *ctx) {
    ctx->data_page[1].tag = AOT_PAGE_INVALID;
    aot_zero_fast(ctx->write_tlb, sizeof(ctx->write_tlb));
    ctx->stk_w_tag = 1ULL;
    ctx->write_gen_shift = ctx->gen_shift;
}

/* A mark no longer leaves the DLL. Sample BEFORE clearing the local write
 * cache so a racing mark remains visible at the next dispatch. */
static __forceinline void aot_accept_code_mark(AotCtx *ctx) {
    ctx->last_code_mark = __atomic_load_n(&g_global_code_mark_epoch, __ATOMIC_ACQUIRE);
    aot_invalidate_write_tlb(ctx);
}

static void aot_bump_exec_gen(AotCtx *ctx) {
    uint64_t g = ++ctx->next_exec_gen;
    if ((uint32_t)g == 0u) {
        aot_zero_fast(ctx->pc_cache, sizeof(ctx->pc_cache));
        ctx->asid_epoch++;
        g = ++ctx->next_exec_gen;
    }
    ctx->exec_gen = g;
    ctx->exec_gen_tag = ((uint64_t)AOT_DYNJIT_ENTRY_ID << 32) | (uint32_t)g;
    aot_zero_fast(ctx->rsb, sizeof(ctx->rsb));
    ctx->rsb_idx = 0ULL;
    aot_bump_exec_gen16(ctx);
}

static void aot_bump_ro_gen(AotCtx *ctx) {
    uint64_t g = ++ctx->next_ro_gen;
    if ((uint32_t)g == 0u) {
        aot_zero_fast(ctx->pc_cache, sizeof(ctx->pc_cache));
        ctx->asid_epoch++;
        g = ++ctx->next_ro_gen;
    }
    ctx->ro_gen = g;
    ctx->ro_gen_tag = ((uint64_t)AOT_DYNJIT_RO_ENTRY_ID << 32) | (uint32_t)g;
}

static __forceinline uint32_t aot_hash_tag(uint32_t fg) {
    uint32_t t = fg + 1u;
    return t ? t : 1u;
}

typedef struct { uint64_t lo, hi; } AotHash128;

static __forceinline AotHash128 aot_hash_page_128(const uint8_t *p) {
    AotHash128 out;
#if defined(__AES__) && defined(__SSE2__)
    __m128i s0 = _mm_set_epi64x((long long)0x243f6a8885a308d3ULL, (long long)0x13198a2e03707344ULL);
    __m128i s1 = _mm_set_epi64x((long long)0xa4093822299f31d0ULL, (long long)0x082efa98ec4e6c89ULL);
    __m128i s2 = _mm_set_epi64x((long long)0x452821e638d01377ULL, (long long)0xbe5466cf34e90c6cULL);
    __m128i s3 = _mm_set_epi64x((long long)0xc0ac29b7c97c50ddULL, (long long)0x3f84d5b5b5470917ULL);
    for (uint32_t off = 0u; off < 4096u; off += 64u) {
        s0 = _mm_aesenc_si128(s0, _mm_loadu_si128((const __m128i *)(p + off + 0u)));
        s1 = _mm_aesenc_si128(s1, _mm_loadu_si128((const __m128i *)(p + off + 16u)));
        s2 = _mm_aesenc_si128(s2, _mm_loadu_si128((const __m128i *)(p + off + 32u)));
        s3 = _mm_aesenc_si128(s3, _mm_loadu_si128((const __m128i *)(p + off + 48u)));
    }
    s0 = _mm_aesenc_si128(s0, s1);
    s2 = _mm_aesenc_si128(s2, s3);
    s0 = _mm_aesenc_si128(s0, s2);
    s0 = _mm_aesenc_si128(s0, _mm_set_epi64x((long long)0x9e3779b97f4a7c15ULL, (long long)0xbf58476d1ce4e5b9ULL));
    out.lo = (uint64_t)_mm_cvtsi128_si64(s0);
    out.hi = (uint64_t)_mm_cvtsi128_si64(_mm_srli_si128(s0, 8));
#else
    uint64_t h0 = 0x243f6a8885a308d3ULL, h1 = 0x13198a2e03707344ULL;
    for (uint32_t off = 0u; off < 4096u; off += 16u) {
        uint64_t w0, w1;
        __builtin_memcpy(&w0, p + off, 8);
        __builtin_memcpy(&w1, p + off + 8u, 8);
        h0 = (h0 ^ w0) * 0x9e3779b97f4a7c15ULL;
        h1 = (h1 ^ w1) * 0xbf58476d1ce4e5b9ULL;
    }
    out.lo = h0 ^ (h1 >> 29); out.hi = h1 ^ (h0 >> 31);
#endif
    return out;
}

static __attribute__((noinline)) void aot_record_code_frame_hash(const AotState *st, uint64_t frame) {
    uint64_t pg = frame >> 12;
    if (pg >= g_registry_pages || frame == st->ram_zero || frame < st->ram_first || (uint64_t)frame + 4096ULL > st->ram_end) return;
    uint32_t cur_ke = __atomic_load_n(&g_kernel_epoch, __ATOMIC_ACQUIRE);
    uint32_t fg = __atomic_load_n(&g_frame_gen[pg], __ATOMIC_ACQUIRE);
    AotHash128 h = aot_hash_page_128((const uint8_t *)(uintptr_t)st->ram_origin + frame);
    if (__atomic_load_n(&g_frame_gen[pg], __ATOMIC_ACQUIRE) != fg) return;
    g_frame_hash_lo[pg] = h.lo;
    g_frame_hash_hi[pg] = h.hi;
    __atomic_store_n(&g_frame_verified_epoch[pg], cur_ke, __ATOMIC_RELEASE);
    __atomic_store_n(&g_frame_hash_fg[pg], aot_hash_tag(fg), __ATOMIC_RELEASE);
}

static __attribute__((noinline)) void aot_check_code_frame_fresh_slow(const AotState *st, AotCtx *ctx, uint64_t frame, uint32_t pg, uint32_t cur_ke) {
    if (frame == st->ram_zero || frame < st->ram_first || (uint64_t)frame + 4096ULL > st->ram_end) return;
    uint32_t fg = __atomic_load_n(&g_frame_gen[pg], __ATOMIC_ACQUIRE);
    if (__atomic_load_n(&g_frame_hash_fg[pg], __ATOMIC_ACQUIRE) != aot_hash_tag(fg)) return;
    AotHash128 h = aot_hash_page_128((const uint8_t *)(uintptr_t)st->ram_origin + frame);
    if (__atomic_load_n(&g_frame_gen[pg], __ATOMIC_ACQUIRE) != fg) return;
    if (__builtin_expect(h.lo == g_frame_hash_lo[pg] && h.hi == g_frame_hash_hi[pg], 1)) {
        __atomic_store_n(&g_frame_verified_epoch[pg], cur_ke, __ATOMIC_RELEASE);
        return;
    }
    int inv = aot_clear_code_frame_on_write(frame);
    if (inv) {
        aot_invalidate_write_tlb(ctx);
        aot_bump_exec_gen(ctx);
        if (inv == 2) aot_bump_ro_gen(ctx);
    }
}

static __forceinline void aot_check_code_frame_fresh(const AotState *st, AotCtx *ctx, uint64_t frame) {
    uint64_t pg = frame >> 12;
    if (__builtin_expect(pg >= g_registry_pages, 0)) return;
    if (!aot_is_code_frame(frame)) return;
    uint32_t cur_ke = __atomic_load_n(&g_kernel_epoch, __ATOMIC_RELAXED);
    if (__builtin_expect(__atomic_load_n(&g_frame_verified_epoch[pg], __ATOMIC_ACQUIRE) == cur_ke, 1)) return;
    aot_check_code_frame_fresh_slow(st, ctx, frame, (uint32_t)pg, cur_ke);
}

#define AOT_TLB_LOG_MAGIC 0x31424C5458524843ULL /* "CHRXTLB1", native/g2/bridge/adapter.c */
#define AOT_TLB_LOG_MAX   8u
#define AOT_VPN_MASK      ((1ULL << 52) - 1ULL)
static __forceinline void aot_drop_vpn(AotCtx *ctx, uint64_t vpn) {
    uint32_t i = (uint32_t)vpn & AOT_TLB_MASK;
    if ((ctx->read_tlb[i].tag & AOT_VPN_MASK) == vpn) ctx->read_tlb[i].tag = 0;
    if ((ctx->write_tlb[i].tag & AOT_VPN_MASK) == vpn) ctx->write_tlb[i].tag = 0;
    if ((ctx->exec_tag[i] & AOT_VPN_MASK) == vpn) ctx->exec_tag[i] = 0;
}
static __forceinline int aot_slot_in(uint64_t tag, const uint64_t *lo, const uint64_t *hi, uint32_t n) {
    uint64_t vpn = tag & AOT_VPN_MASK;
    for (uint32_t k = 0; k < n; k++) if (vpn >= lo[k] && vpn < hi[k]) return 1;
    return 0;
}
/* Per-vCPU superset of the 2 MiB VA regions any code translation was ever cached from (exec TLB fills, which
 * every link slot / pc_cache / RSB / page_ok entry derives from). Bits are only ever set, never cleared, so a
 * clear bit proves no exec_gen/ro_gen-keyed cache can refer to that region in any address space. */
#define AOT_CODE_RGN_BITS 16u
static uint64_t g_prof_range_nocode;
static uint64_t g_code_rgn[AOT_MAX_VCPUS][(1u << AOT_CODE_RGN_BITS) / 64u];
static __forceinline uint32_t aot_code_rgn_bit(uint64_t rgn) { return (uint32_t)((rgn * 0x9E3779B97F4A7C15ULL) >> (64u - AOT_CODE_RGN_BITS)); }
static __forceinline uint64_t *aot_code_rgn_of(const AotCtx *ctx) { return g_code_rgn[(uint32_t)(ctx - g_ctxs) & (AOT_MAX_VCPUS - 1u)]; }
static __forceinline void aot_code_rgn_mark(AotCtx *ctx, uint64_t va) {
    uint32_t b = aot_code_rgn_bit(va >> 21); aot_code_rgn_of(ctx)[b >> 6] |= 1ULL << (b & 63u);
}
/* 1 if a flushed page range [lo_vpn, hi_vpn) may overlap a region code was ever translated from. */
static int aot_code_rgn_hit(const AotCtx *ctx, uint64_t lo_vpn, uint64_t hi_vpn) {
    uint64_t r0 = lo_vpn >> 9, r1 = (hi_vpn + 511u) >> 9;
    if (r1 - r0 > 4096u) return 1;
    const uint64_t *bm = aot_code_rgn_of(ctx);
    for (uint64_t r = r0; r < r1; r++) { uint32_t b = aot_code_rgn_bit(r); if (bm[b >> 6] & (1ULL << (b & 63u))) return 1; }
    return 0;
}

/* Same pgd, serial advanced only by logged kw_flush_tlb_range calls: drop exactly the flushed pages from
 * the soft TLBs and keep the generation, instead of re-tagging (and later re-walking) every entry.
 * Everything keyed on exec_gen/ro_gen (link slots, pc_cache, RSB, page_ok) is still bumped. */
static int aot_try_range_flush(AotState *st, AotCtx *ctx) {
    const volatile uint64_t *log = ctx->tlb_log;
    if (!log || log[0] != AOT_TLB_LOG_MAGIC) return 0;
    uint64_t base = log[1], n = log[2];
    if (!n || n > AOT_TLB_LOG_MAX || base != ctx->serial || (uint32_t)(base + n) != (uint32_t)st->serial) return 0;
    if (ctx->mm_gen_ptr && (ctx->mm_gen_ptr[0] >> 32) != (ctx->mm_tlb_gen >> 32)) return 0;
    uint64_t lo[AOT_TLB_LOG_MAX], hi[AOT_TLB_LOG_MAX], pages = 0;
    for (uint32_t k = 0; k < (uint32_t)n; k++) {
        uint64_t a = log[3 + k], b = log[3 + AOT_TLB_LOG_MAX + k];
        if (a >= b || (a >> 48) != 0 || (b >> 48) > 1) return 0; /* user half only */
        lo[k] = a >> 12; hi[k] = (b + 4095u) >> 12; pages += hi[k] - lo[k];
    }
    int code_hit = 0;
    for (uint32_t k = 0; k < (uint32_t)n && !code_hit; k++) code_hit = aot_code_rgn_hit(ctx, lo[k], hi[k]);
    if (pages <= AOT_TLB_SIZE) {
        if (code_hit) {
            for (uint32_t k = 0; k < (uint32_t)n; k++)
                for (uint64_t v = lo[k]; v < hi[k]; v++) aot_drop_vpn(ctx, v);
        } else {
            for (uint32_t k = 0; k < (uint32_t)n; k++) {
                for (uint64_t v = lo[k]; v < hi[k]; v++) {
                    uint32_t idx = (uint32_t)(v & AOT_TLB_MASK);
                    if ((ctx->read_tlb[idx].tag & 0x000FFFFFFFFFFFFFULL) == v) ctx->read_tlb[idx].tag = 0;
                    if ((ctx->write_tlb[idx].tag & 0x000FFFFFFFFFFFFFULL) == v) ctx->write_tlb[idx].tag = 0;
                }
            }
        }
    } else {
        for (uint32_t i = 0; i < AOT_TLB_SIZE; i++) {
            if (aot_slot_in(ctx->read_tlb[i].tag, lo, hi, (uint32_t)n)) ctx->read_tlb[i].tag = 0;
            if (aot_slot_in(ctx->write_tlb[i].tag, lo, hi, (uint32_t)n)) ctx->write_tlb[i].tag = 0;
            if (code_hit && aot_slot_in(ctx->exec_tag[i], lo, hi, (uint32_t)n)) ctx->exec_tag[i] = 0;
        }
    }
    if (pages <= 64u) {
        for (uint32_t k = 0; k < (uint32_t)n; k++) {
            uint64_t p0 = lo[k] >> 9, p1 = (hi[k] - 1u) >> 9;
            for (uint64_t p = p0; p <= p1; p++) ctx->pmd_tag[p & AOT_PMD_MASK] = 0;
        }
    } else {
        aot_zero_fast(ctx->pmd_tag, sizeof(ctx->pmd_tag));
    }
    ctx->stk_r_tag = 1ULL;
    ctx->stk_w_tag = 1ULL;
    if (code_hit) {
        ctx->dual_va_alias = 0ULL;
        aot_bump_exec_gen(ctx);
        aot_bump_ro_gen(ctx);
    } else {
        g_prof_range_nocode++;
    }
    ctx->serial = st->serial;
    if (ctx->mm_gen_ptr) ctx->mm_tlb_gen = ctx->mm_gen_ptr[0];
    if (ctx->asid_active < AOT_ASID_CAP && ctx->asids[ctx->asid_active].valid) {
        ctx->asids[ctx->asid_active].serial = st->serial;
        ctx->asids[ctx->asid_active].mm_tlb_gen = ctx->mm_tlb_gen;
    }
    ctx->prof_range_ok++;
    ctx->prof_range_pages += pages;
    return 1;
}

static void aot_sync_context(AotState *st, AotCtx *ctx, int force_recheck) {
    if (__builtin_expect(ctx->track_execution, 0)) ctx->execution_stats[0]++;
    /* Includes ASID reuse, serial/range invalidation, mark, DMA and SMC re-entry. */
    ctx->data_page[0].tag = ctx->data_page[1].tag = AOT_PAGE_INVALID;
    uint32_t gsmc = __atomic_load_n(&g_global_smc_epoch, __ATOMIC_ACQUIRE);
    uint32_t gro_smc = __atomic_load_n(&g_global_ro_smc_epoch, __ATOMIC_ACQUIRE);
    uint32_t gmark = __atomic_load_n(&g_global_code_mark_epoch, __ATOMIC_ACQUIRE);
    uint32_t grecheck = __atomic_load_n(&g_global_force_recheck_epoch, __ATOMIC_ACQUIRE);
    uint64_t cur_mm_gen = ctx->mm_gen_ptr ? ctx->mm_gen_ptr[0] : 0ULL;
    uint64_t cur_g_epoch = ctx->mm_gen_ptr ? ctx->mm_gen_ptr[1] : 0ULL;
    int global_changed = ctx->gen != 0u && cur_g_epoch != ctx->last_global_tlb_epoch;
    if (global_changed) {
        ctx->asid_epoch++;
        ctx->last_global_tlb_epoch = cur_g_epoch;
    }
    if (ctx->gen == 0u) {
        aot_zero_fast(ctx->read_tlb, sizeof(ctx->read_tlb));
        aot_zero_fast(ctx->write_tlb, sizeof(ctx->write_tlb));
        aot_zero_fast(ctx->exec_tag, sizeof(ctx->exec_tag));
        aot_zero_fast(ctx->pmd_tag, sizeof(ctx->pmd_tag));
        if (ctx->frame_exec_va) aot_zero_fast(ctx->frame_exec_va, (size_t)g_registry_pages * sizeof(uint64_t));
        __builtin_memset(ctx->asids, 0, sizeof(ctx->asids));
        ctx->next_gen = 1u;
        ctx->gen = 1u;
        ctx->asid_active = 0u;
        ctx->pgd = st->pgd;
        ctx->serial = st->serial;
        ctx->mm_tlb_gen = cur_mm_gen;
        ctx->last_global_tlb_epoch = cur_g_epoch;
        ctx->last_smc = st->smc_count;
        ctx->last_gsmc = gsmc;
        ctx->last_ro_smc = gro_smc;
        ctx->last_code_mark = gmark;
        ctx->last_force_recheck = grecheck;
        ctx->gen_shift = (uint64_t)ctx->gen << 52;
        ctx->write_gen_shift = ctx->gen_shift;
        ctx->stk_r_tag = 1ULL;
        ctx->stk_w_tag = 1ULL;
        ctx->dual_va_alias = 0ULL;
        aot_bump_exec_gen(ctx);
        aot_bump_ro_gen(ctx);
        AotAsid *a0 = &ctx->asids[0];
        a0->pgd = st->pgd; a0->serial = st->serial; a0->mm_tlb_gen = cur_mm_gen;
        a0->exec_gen = ctx->exec_gen; a0->ro_gen = ctx->ro_gen;
        a0->lru = ++ctx->asid_clock;
        a0->last_smc = ctx->last_smc; a0->last_gsmc = gsmc; a0->last_ro_smc = gro_smc;
        a0->last_code_mark = gmark; a0->last_force_recheck = grecheck;
        a0->last_dyn_epoch = ctx->last_dyn_epoch; a0->asid_epoch = ctx->asid_epoch;
        a0->gen = 1u; a0->valid = 1u;
    } else if (global_changed || ((st->pgd != ctx->pgd || st->serial != ctx->serial || cur_mm_gen != ctx->mm_tlb_gen) &&
               !(st->pgd == ctx->pgd && aot_try_range_flush(st, ctx)))) {
        uint64_t old_pgd = ctx->pgd;
        ctx->prof_sync_chg++;
        if (st->pgd == old_pgd) ctx->prof_same_pgd_serial++;
        else ctx->prof_diff_pgd++;
        if (ctx->asid_active < AOT_ASID_CAP && ctx->asids[ctx->asid_active].valid) {
            AotAsid *cur = &ctx->asids[ctx->asid_active];
            if (st->pgd == old_pgd || global_changed) {
                /* Never re-stamp the outgoing ASID with a new global epoch, even
                 * when the shootdown coincides with switching to another PGD. */
                cur->valid = 0u;
            } else {
                cur->exec_gen = ctx->exec_gen;
                cur->ro_gen = ctx->ro_gen;
                cur->last_smc = ctx->last_smc;
                cur->last_gsmc = ctx->last_gsmc;
                cur->last_ro_smc = ctx->last_ro_smc;
                cur->last_code_mark = ctx->last_code_mark;
                cur->last_force_recheck = ctx->last_force_recheck;
                cur->last_dyn_epoch = ctx->last_dyn_epoch;
                cur->asid_epoch = ctx->asid_epoch;
                cur->lru = ++ctx->asid_clock;
            }
        }
        int hit = -1;
        int free_slot = -1;
        uint32_t best_lru = 0xFFFFFFFFu;
        int victim = 0;
        for (int i = 0; i < (int)AOT_ASID_CAP; i++) {
            AotAsid *a = &ctx->asids[i];
            if (!a->valid || a->asid_epoch != ctx->asid_epoch) {
                if (free_slot < 0) free_slot = i;
                continue;
            }
            int match = (a->pgd == st->pgd) &&
                        ((cur_mm_gen != 0ULL) ? (a->mm_tlb_gen == cur_mm_gen) : (a->serial == st->serial));
            if (match) { hit = i; break; }
            if (a->lru < best_lru) { best_lru = a->lru; victim = i; }
        }
        if (free_slot >= 0) victim = free_slot;
        ctx->pgd = st->pgd;
        ctx->serial = st->serial;
        ctx->mm_tlb_gen = cur_mm_gen;
        ctx->stk_r_tag = 1ULL;
        ctx->stk_w_tag = 1ULL;
        ctx->dual_va_alias = 0ULL;
        if (hit >= 0) {
            ctx->prof_asid_hit++;
            AotAsid *a = &ctx->asids[hit];
            a->lru = ++ctx->asid_clock;
            a->serial = st->serial;
            ctx->asid_active = (uint32_t)hit;
            ctx->gen = a->gen;
            ctx->gen_shift = (uint64_t)a->gen << 52;
            ctx->write_gen_shift = ctx->gen_shift;
            int need_wr = (a->last_code_mark != gmark || a->last_gsmc != gsmc || a->last_smc != st->smc_count);
            if (need_wr) aot_invalidate_write_tlb(ctx);
            if (force_recheck || a->last_force_recheck != grecheck) {
                aot_zero_fast(ctx->exec_tag, sizeof(ctx->exec_tag));
                aot_bump_exec_gen(ctx);
                aot_bump_ro_gen(ctx);
            } else if (a->last_dyn_epoch != ctx->last_dyn_epoch) {
                aot_bump_exec_gen(ctx);
                aot_bump_ro_gen(ctx);
            } else {
                if (a->last_gsmc != gsmc || a->last_smc != st->smc_count) {
                    aot_bump_exec_gen(ctx);
                } else {
                    ctx->exec_gen = a->exec_gen;
                    ctx->exec_gen_tag = ((uint64_t)AOT_DYNJIT_ENTRY_ID << 32) | (uint32_t)ctx->exec_gen;
                    aot_zero_fast(ctx->rsb, sizeof(ctx->rsb));
                    ctx->rsb_idx = 0ULL;
                    aot_bump_exec_gen16(ctx);
                }
                if (a->last_ro_smc != gro_smc) {
                    aot_bump_ro_gen(ctx);
                } else {
                    ctx->ro_gen = a->ro_gen;
                    ctx->ro_gen_tag = ((uint64_t)AOT_DYNJIT_RO_ENTRY_ID << 32) | (uint32_t)ctx->ro_gen;
                }
            }
            ctx->last_smc = st->smc_count;
            ctx->last_gsmc = gsmc;
            ctx->last_ro_smc = gro_smc;
            ctx->last_code_mark = gmark;
            ctx->last_force_recheck = grecheck;
            a->last_smc = st->smc_count;
            a->last_gsmc = gsmc;
            a->last_ro_smc = gro_smc;
            a->last_code_mark = gmark;
            a->last_force_recheck = grecheck;
            a->last_dyn_epoch = ctx->last_dyn_epoch;
            a->exec_gen = ctx->exec_gen;
            a->ro_gen = ctx->ro_gen;
        } else {
            if (++ctx->next_gen >= 4095u) {
                aot_zero_fast(ctx->read_tlb, sizeof(ctx->read_tlb));
                aot_zero_fast(ctx->write_tlb, sizeof(ctx->write_tlb));
                aot_zero_fast(ctx->exec_tag, sizeof(ctx->exec_tag));
                aot_zero_fast(ctx->pmd_tag, sizeof(ctx->pmd_tag));
                if (ctx->frame_exec_va) aot_zero_fast(ctx->frame_exec_va, (size_t)g_registry_pages * sizeof(uint64_t));
                __builtin_memset(ctx->asids, 0, sizeof(ctx->asids));
                ctx->next_gen = 1u;
                victim = 0;
            }
            ctx->gen = ctx->next_gen;
            ctx->gen_shift = (uint64_t)ctx->gen << 52;
            ctx->write_gen_shift = ctx->gen_shift;
            ctx->last_smc = st->smc_count;
            ctx->last_gsmc = gsmc;
            ctx->last_ro_smc = gro_smc;
            ctx->last_code_mark = gmark;
            ctx->last_force_recheck = grecheck;
            aot_bump_exec_gen(ctx);
            aot_bump_ro_gen(ctx);
            ctx->asid_active = (uint32_t)victim;
            AotAsid *nv = &ctx->asids[victim];
            nv->pgd = st->pgd; nv->serial = st->serial; nv->mm_tlb_gen = cur_mm_gen;
            nv->exec_gen = ctx->exec_gen; nv->ro_gen = ctx->ro_gen;
            nv->lru = ++ctx->asid_clock;
            nv->last_smc = st->smc_count; nv->last_gsmc = gsmc; nv->last_ro_smc = gro_smc;
            nv->last_code_mark = gmark; nv->last_force_recheck = grecheck;
            nv->last_dyn_epoch = ctx->last_dyn_epoch; nv->asid_epoch = ctx->asid_epoch;
            nv->gen = (uint16_t)ctx->gen; nv->valid = 1u;
        }
    } else {
        int did_recheck = 0;
        if (force_recheck || grecheck != ctx->last_force_recheck) {
            ctx->last_force_recheck = grecheck;
            aot_zero_fast(ctx->exec_tag, sizeof(ctx->exec_tag));
            aot_bump_exec_gen(ctx);
            aot_bump_ro_gen(ctx);
            did_recheck = 1;
        }
        int need_wr_inv = (gmark != ctx->last_code_mark);
        if (st->smc_count != ctx->last_smc || gsmc != ctx->last_gsmc || gro_smc != ctx->last_ro_smc) {
            /* SMC-only change: keep read_tlb, exec_tag, stk_r_tag, pmd_tag, AND RO DynLinkSlots/pc_cache warm! */
            ctx->last_smc = st->smc_count;
            ctx->last_gsmc = gsmc;
            ctx->last_code_mark = gmark;
            aot_invalidate_write_tlb(ctx);
            if (!did_recheck) aot_bump_exec_gen(ctx);
            if (gro_smc != ctx->last_ro_smc) {
                ctx->last_ro_smc = gro_smc;
                if (!did_recheck) aot_bump_ro_gen(ctx);
            }
        } else if (need_wr_inv) {
            ctx->last_code_mark = gmark;
            aot_invalidate_write_tlb(ctx);
        }
    }
}

/* Fast L1d direct-call verification checks */
static __forceinline int aot_pages_ok1(const AotCtx *ctx, uint32_t mod_id, uint64_t base_va, uint32_t p0) {
    uint16_t g = ctx->exec_gen16;
    return ctx->page_ok_gen[p0] == g && ctx->mod_gen[mod_id] == g && ctx->mod_base[mod_id] == base_va;
}
static __forceinline int aot_pages_ok2(const AotCtx *ctx, uint32_t mod_id, uint64_t base_va, uint32_t p0, uint32_t p1) {
    uint16_t g = ctx->exec_gen16;
    return ctx->page_ok_gen[p0] == g && ctx->page_ok_gen[p1] == g && ctx->mod_gen[mod_id] == g && ctx->mod_base[mod_id] == base_va;
}
static __forceinline int aot_pages_ok3(const AotCtx *ctx, uint32_t mod_id, uint64_t base_va, uint32_t p0, uint32_t p1, uint32_t p2) {
    uint16_t g = ctx->exec_gen16;
    return ctx->page_ok_gen[p0] == g && ctx->page_ok_gen[p1] == g && ctx->page_ok_gen[p2] == g && ctx->mod_gen[mod_id] == g && ctx->mod_base[mod_id] == base_va;
}

/* Cold preserve_most slow-path helpers (3/4 register args only -> zero stack args, zero tmp spills!) */
int aot_walk_fast(AotState *st, AotCtx *ctx, uint64_t va, uint32_t access, uint64_t *out_frame);
AOT_COLD_SLOW int aot_read1_slow(AotState *st, AotCtx *ctx, uint64_t va);
AOT_COLD_SLOW int aot_read2_slow(AotState *st, AotCtx *ctx, uint64_t va);
AOT_COLD_SLOW int aot_read4_slow(AotState *st, AotCtx *ctx, uint64_t va);
AOT_COLD_SLOW int aot_read8_slow(AotState *st, AotCtx *ctx, uint64_t va);
AOT_COLD_SLOW int aot_stk_read8_slow(AotState *st, AotCtx *ctx, uint64_t va);
AOT_COLD_SLOW int aot_bp_read8_slow(AotState *st, AotCtx *ctx, uint64_t va);
AOT_COLD_SLOW int aot_write1_slow(AotState *st, AotCtx *ctx, uint64_t va, uint64_t v);
AOT_COLD_SLOW int aot_write2_slow(AotState *st, AotCtx *ctx, uint64_t va, uint64_t v);
AOT_COLD_SLOW int aot_write4_slow(AotState *st, AotCtx *ctx, uint64_t va, uint64_t v);
AOT_COLD_SLOW int aot_write8_slow(AotState *st, AotCtx *ctx, uint64_t va, uint64_t v);
AOT_COLD_SLOW int aot_stk_write8_slow(AotState *st, AotCtx *ctx, uint64_t va, uint64_t v);
AOT_COLD_SLOW int aot_bp_write8_slow(AotState *st, AotCtx *ctx, uint64_t va, uint64_t v);
AOT_COLD_SLOW int aot_read16_slow(AotState *st, AotCtx *ctx, uint64_t va, void *out16);
AOT_COLD_SLOW int aot_write16_slow(AotState *st, AotCtx *ctx, uint64_t va, const void *in16);
AOT_COLD_SLOW int aot_read32_slow(AotState *st, AotCtx *ctx, uint64_t va, void *out32);
AOT_COLD_SLOW int aot_write32_slow(AotState *st, AotCtx *ctx, uint64_t va, const void *in32);
AOT_COLD_SLOW int aot_probe_write(AotState *st, AotCtx *ctx, uint64_t va, int n);
int aot_translate_write(AotState *st, AotCtx *ctx, uint64_t va, uint64_t *out_paddr);
/* Shared L1i-hot indirect call & musttail jump dispatchers (eliminates ~100 MiB inline pc_cache bloat) */
int aot_call_ind_dispatch(AotState *st, AotCtx *ctx, uint64_t target_pc, uint32_t unused);
int aot_jmp_ind_dispatch(AotState *st, AotCtx *ctx, uint64_t target_pc, uint32_t unused);

/* Checked hardware-atomic RMW, REP string, crypto & mul/div/ucomi helpers */
int aot_cmpxchg_mem(AotState *st, AotCtx *ctx, uint64_t va, int w, uint64_t *rax_io, uint64_t src, uint32_t *fl);
int aot_xadd_mem(AotState *st, AotCtx *ctx, uint64_t va, int w, uint64_t *src_io, uint32_t *fl);
int aot_xchg_mem(AotState *st, AotCtx *ctx, uint64_t va, int w, uint64_t *reg_io);
int aot_lock_rmw_mem(AotState *st, AotCtx *ctx, uint64_t va, int w, uint32_t op, uint64_t arg, uint32_t *fl);
int aot_rep_movs(AotState *st, AotCtx *ctx, int w, uint64_t *rdi, uint64_t *rsi, uint64_t *rcx, uint32_t fl, uint64_t max_steps, uint64_t *done_out);
int aot_rep_stos(AotState *st, AotCtx *ctx, int w, uint64_t *rdi, uint64_t rax, uint64_t *rcx, uint32_t fl, uint64_t max_steps, uint64_t *done_out);
int aot_sha_op(AotState *st, AotCtx *ctx, int kind, int dst, int src, uint8_t imm, uint64_t ea, int is_mem);
int aot_aes_op(AotState *st, AotCtx *ctx, int kind, int dst, int src, uint8_t imm, uint64_t ea, int is_mem);
int aot_muldiv(int sub, int w, uint64_t *rax, uint64_t *rdx, uint64_t op, uint32_t *fl);
void aot_ucomi_f64(double a, double b, int quiet, uint32_t *fl, uint32_t *mxcsr, int *unmasked_xm);
void aot_ucomi_f32(float a, float b, int quiet, uint32_t *fl, uint32_t *mxcsr, int *unmasked_xm);

/* Inline 1-branch L1d-resident soft-TLB loads/stores with hoisted rgen/wgen.
 * Proof: slot idx=(va>>12)&MASK only stores tags with (tag&MASK)==idx. If va+(n-1) crosses a 4 KiB
 * boundary, ((va+(n-1))>>12)&MASK == (idx+1)&MASK != idx, so s->tag == key is mathematically false! */
static __forceinline int aot_read1_g(AotState *st, AotCtx *ctx, uint64_t rgen, uint64_t va, uint64_t *out) {
    uint32_t idx = (uint32_t)(va >> 12) & AOT_TLB_MASK;
    uint64_t key = (va >> 12) | rgen;
    if (__builtin_expect(ctx->read_tlb[idx].tag == key, 1)) {
        *out = *(const uint8_t *)(ctx->read_tlb[idx].delta + (uintptr_t)va);
        return 1;
    }
    if (__builtin_expect(!aot_read1_slow(st, ctx, va), 0)) return 0;
    *out = ctx->slow_val;
    return 1;
}
static __forceinline int aot_read2_g(AotState *st, AotCtx *ctx, uint64_t rgen, uint64_t va, uint64_t *out) {
    uint32_t idx = (uint32_t)(va >> 12) & AOT_TLB_MASK;
    uint64_t key = ((va + 1ULL) >> 12) | rgen;
    if (__builtin_expect(ctx->read_tlb[idx].tag == key, 1)) {
        uint16_t v;
        __builtin_memcpy(&v, (const void *)(ctx->read_tlb[idx].delta + (uintptr_t)va), 2);
        *out = v;
        return 1;
    }
    if (__builtin_expect(!aot_read2_slow(st, ctx, va), 0)) return 0;
    *out = ctx->slow_val;
    return 1;
}
static __forceinline int aot_read4_g(AotState *st, AotCtx *ctx, uint64_t rgen, uint64_t va, uint64_t *out) {
    uint32_t idx = (uint32_t)(va >> 12) & AOT_TLB_MASK;
    uint64_t key = ((va + 3ULL) >> 12) | rgen;
    if (__builtin_expect(ctx->read_tlb[idx].tag == key, 1)) {
        uint32_t v;
        __builtin_memcpy(&v, (const void *)(ctx->read_tlb[idx].delta + (uintptr_t)va), 4);
        *out = v;
        return 1;
    }
    if (__builtin_expect(!aot_read4_slow(st, ctx, va), 0)) return 0;
    *out = ctx->slow_val;
    return 1;
}
static __forceinline int aot_read8_g(AotState *st, AotCtx *ctx, uint64_t rgen, uint64_t va, uint64_t *out) {
    uint32_t idx = (uint32_t)(va >> 12) & AOT_TLB_MASK;
    uint64_t key = ((va + 7ULL) >> 12) | rgen;
    if (__builtin_expect(ctx->read_tlb[idx].tag == key, 1)) {
        uint64_t v;
        __builtin_memcpy(&v, (const void *)(ctx->read_tlb[idx].delta + (uintptr_t)va), 8);
        *out = v;
        return 1;
    }
    if (__builtin_expect(!aot_read8_slow(st, ctx, va), 0)) return 0;
    *out = ctx->slow_val;
    return 1;
}
static __forceinline int aot_write1_g(AotState *st, AotCtx *ctx, uint64_t wgen, uint64_t va, uint64_t v) {
    uint32_t idx = (uint32_t)(va >> 12) & AOT_TLB_MASK;
    uint64_t key = (va >> 12) | wgen;
    if (__builtin_expect(ctx->write_tlb[idx].tag == key, 1)) {
        *(uint8_t *)(ctx->write_tlb[idx].delta + (uintptr_t)va) = (uint8_t)v;
        return AOT_WR_OK;
    }
    return aot_write1_slow(st, ctx, va, v);
}
static __forceinline int aot_write2_g(AotState *st, AotCtx *ctx, uint64_t wgen, uint64_t va, uint64_t v) {
    uint32_t idx = (uint32_t)(va >> 12) & AOT_TLB_MASK;
    uint64_t key = ((va + 1ULL) >> 12) | wgen;
    if (__builtin_expect(ctx->write_tlb[idx].tag == key, 1)) {
        uint16_t u = (uint16_t)v;
        __builtin_memcpy((void *)(ctx->write_tlb[idx].delta + (uintptr_t)va), &u, 2);
        return AOT_WR_OK;
    }
    return aot_write2_slow(st, ctx, va, v);
}
static __forceinline int aot_write4_g(AotState *st, AotCtx *ctx, uint64_t wgen, uint64_t va, uint64_t v) {
    uint32_t idx = (uint32_t)(va >> 12) & AOT_TLB_MASK;
    uint64_t key = ((va + 3ULL) >> 12) | wgen;
    if (__builtin_expect(ctx->write_tlb[idx].tag == key, 1)) {
        uint32_t u = (uint32_t)v;
        __builtin_memcpy((void *)(ctx->write_tlb[idx].delta + (uintptr_t)va), &u, 4);
        return AOT_WR_OK;
    }
    return aot_write4_slow(st, ctx, va, v);
}
static __forceinline int aot_write8_g(AotState *st, AotCtx *ctx, uint64_t wgen, uint64_t va, uint64_t v) {
    uint32_t idx = (uint32_t)(va >> 12) & AOT_TLB_MASK;
    uint64_t key = ((va + 7ULL) >> 12) | wgen;
    if (__builtin_expect(ctx->write_tlb[idx].tag == key, 1)) {
        __builtin_memcpy((void *)(ctx->write_tlb[idx].delta + (uintptr_t)va), &v, 8);
        return AOT_WR_OK;
    }
    return aot_write8_slow(st, ctx, va, v);
}

static __forceinline int aot_read1(AotState *st, AotCtx *ctx, uint64_t va, uint64_t *out) { return aot_read1_g(st, ctx, ctx->gen_shift, va, out); }
static __forceinline int aot_read2(AotState *st, AotCtx *ctx, uint64_t va, uint64_t *out) { return aot_read2_g(st, ctx, ctx->gen_shift, va, out); }
static __forceinline int aot_read4(AotState *st, AotCtx *ctx, uint64_t va, uint64_t *out) { return aot_read4_g(st, ctx, ctx->gen_shift, va, out); }
static __forceinline int aot_read8(AotState *st, AotCtx *ctx, uint64_t va, uint64_t *out) { return aot_read8_g(st, ctx, ctx->gen_shift, va, out); }
static __forceinline int aot_write1(AotState *st, AotCtx *ctx, uint64_t va, uint64_t v) { return aot_write1_g(st, ctx, ctx->write_gen_shift, va, v); }
static __forceinline int aot_write2(AotState *st, AotCtx *ctx, uint64_t va, uint64_t v) { return aot_write2_g(st, ctx, ctx->write_gen_shift, va, v); }
static __forceinline int aot_write4(AotState *st, AotCtx *ctx, uint64_t va, uint64_t v) { return aot_write4_g(st, ctx, ctx->write_gen_shift, va, v); }
static __forceinline int aot_write8(AotState *st, AotCtx *ctx, uint64_t va, uint64_t v) { return aot_write8_g(st, ctx, ctx->write_gen_shift, va, v); }

static __forceinline int aot_read16v(AotState *st, AotCtx *ctx, uint64_t va, __m128i *out) {
    uint32_t idx = (uint32_t)(va >> 12) & AOT_TLB_MASK;
    uint64_t key = ((va + 15ULL) >> 12) | ctx->gen_shift;
    const AotTlbSlot *s = &ctx->read_tlb[idx];
    if (__builtin_expect(s->tag == key, 1)) {
        *out = _mm_loadu_si128((const __m128i *)(s->delta + (uintptr_t)va));
        return 1;
    }
    return aot_read16_slow(st, ctx, va, out);
}

static __forceinline int aot_write16v(AotState *st, AotCtx *ctx, uint64_t va, __m128i v) {
    uint32_t idx = (uint32_t)(va >> 12) & AOT_TLB_MASK;
    uint64_t key = ((va + 15ULL) >> 12) | ctx->write_gen_shift;
    const AotTlbSlot *s = &ctx->write_tlb[idx];
    if (__builtin_expect(s->tag == key, 1)) {
        _mm_storeu_si128((__m128i *)(s->delta + (uintptr_t)va), v);
        return AOT_WR_OK;
    }
    return aot_write16_slow(st, ctx, va, &v);
}

static __forceinline int aot_read32v(AotState *st, AotCtx *ctx, uint64_t va, __m256i *out) {
    uint32_t idx = (uint32_t)(va >> 12) & AOT_TLB_MASK;
    uint64_t key = ((va + 31ULL) >> 12) | ctx->gen_shift;
    const AotTlbSlot *s = &ctx->read_tlb[idx];
    if (__builtin_expect(s->tag == key, 1)) {
        *out = _mm256_loadu_si256((const __m256i *)(s->delta + (uintptr_t)va));
        return 1;
    }
    return aot_read32_slow(st, ctx, va, out);
}

static __forceinline int aot_write32v(AotState *st, AotCtx *ctx, uint64_t va, __m256i v) {
    uint32_t idx = (uint32_t)(va >> 12) & AOT_TLB_MASK;
    uint64_t key = ((va + 31ULL) >> 12) | ctx->write_gen_shift;
    const AotTlbSlot *s = &ctx->write_tlb[idx];
    if (__builtin_expect(s->tag == key, 1)) {
        _mm256_storeu_si256((__m256i *)(s->delta + (uintptr_t)va), v);
        return AOT_WR_OK;
    }
    return aot_write32_slow(st, ctx, va, &v);
}

/* XMM/YMM register accessors maintaining exact legacy-SSE vs VEX upper-128 semantics */
static __forceinline __m128i aot_get_xmm(const AotState *st, int idx) {
    return _mm_loadu_si128((const __m128i *)&st->xmm[idx][0]);
}
static __forceinline void aot_set_xmm_sse(AotState *st, int idx, __m128i v) {
    _mm_storeu_si128((__m128i *)&st->xmm[idx][0], v);
    st->xmm_dirty |= 1u;
}
static __forceinline __m256i aot_get_ymm(const AotState *st, int idx) {
    __m128i lo = _mm_loadu_si128((const __m128i *)&st->xmm[idx][0]);
    __m128i hi = _mm_loadu_si128((const __m128i *)&st->ymmh[idx][0]);
    return _mm256_inserti128_si256(_mm256_castsi128_si256(lo), hi, 1);
}
static __forceinline void aot_set_ymm(AotState *st, int idx, __m256i v) {
    _mm_storeu_si128((__m128i *)&st->xmm[idx][0], _mm256_castsi256_si128(v));
    _mm_storeu_si128((__m128i *)&st->ymmh[idx][0], _mm256_extracti128_si256(v, 1));
    st->xmm_dirty |= 3u;
}
static __forceinline void aot_set_xmm_vex(AotState *st, int idx, __m128i v) {
    _mm_storeu_si128((__m128i *)&st->xmm[idx][0], v);
    st->ymmh[idx][0] = 0ULL;
    st->ymmh[idx][1] = 0ULL;
    st->xmm_dirty |= 3u;
}

/* Exact RFLAGS helpers — hardware lahf+seto on x86-64 (5 insns vs 27 insns, 5x smaller & zero spills!) */
static __forceinline uint32_t aot_pf(uint8_t v) {
    return ((__builtin_popcount((unsigned)v) & 1) == 0) ? RFL_PF : 0u;
}
static __forceinline uint32_t aot_flags8(uint8_t v) {
    return (v == 0 ? RFL_ZF : 0u) | ((v & 0x80u) ? RFL_SF : 0u) | aot_pf(v);
}
static __forceinline uint32_t aot_flags16(uint16_t v) {
    return (v == 0 ? RFL_ZF : 0u) | ((v & 0x8000u) ? RFL_SF : 0u) | aot_pf((uint8_t)v);
}
static __forceinline uint32_t aot_flags32(uint32_t v) {
    return (v == 0 ? RFL_ZF : 0u) | ((v & 0x80000000u) ? RFL_SF : 0u) | aot_pf((uint8_t)v);
}
static __forceinline uint32_t aot_flags64(uint64_t v) {
    return (v == 0 ? RFL_ZF : 0u) | ((v >> 63) ? RFL_SF : 0u) | aot_pf((uint8_t)v);
}

#if defined(__x86_64__) && defined(__clang__)
static __forceinline uint64_t aot_add64_f(uint64_t a, uint64_t b, uint32_t *fl) {
    uint32_t f;
    __asm__("addq %[b], %[a]; lahf; seto %%al" : [a] "+r" (a), "=&a" (f) : [b] "rme" (b) : "cc");
    *fl = (*fl & ~RFL_ARITH) | ((f >> 8) & 0xd5u) | ((f & 1u) << 11); return a;
}
static __forceinline uint32_t aot_add32_f(uint32_t a, uint32_t b, uint32_t *fl) {
    uint32_t f;
    __asm__("addl %[b], %[a]; lahf; seto %%al" : [a] "+r" (a), "=&a" (f) : [b] "rmi" (b) : "cc");
    *fl = (*fl & ~RFL_ARITH) | ((f >> 8) & 0xd5u) | ((f & 1u) << 11); return a;
}
static __forceinline uint16_t aot_add16_f(uint16_t a, uint16_t b, uint32_t *fl) {
    uint32_t f;
    __asm__("addw %[b], %[a]; lahf; seto %%al" : [a] "+r" (a), "=&a" (f) : [b] "rmi" (b) : "cc");
    *fl = (*fl & ~RFL_ARITH) | ((f >> 8) & 0xd5u) | ((f & 1u) << 11); return a;
}
static __forceinline uint8_t aot_add8_f(uint8_t a, uint8_t b, uint32_t *fl) {
    uint32_t f;
    __asm__("addb %[b], %[a]; lahf; seto %%al" : [a] "+q" (a), "=&a" (f) : [b] "qmi" (b) : "cc");
    *fl = (*fl & ~RFL_ARITH) | ((f >> 8) & 0xd5u) | ((f & 1u) << 11); return a;
}
static __forceinline uint64_t aot_sub64_f(uint64_t a, uint64_t b, uint32_t *fl) {
    uint32_t f;
    __asm__("subq %[b], %[a]; lahf; seto %%al" : [a] "+r" (a), "=&a" (f) : [b] "rme" (b) : "cc");
    *fl = (*fl & ~RFL_ARITH) | ((f >> 8) & 0xd5u) | ((f & 1u) << 11); return a;
}
static __forceinline uint32_t aot_sub32_f(uint32_t a, uint32_t b, uint32_t *fl) {
    uint32_t f;
    __asm__("subl %[b], %[a]; lahf; seto %%al" : [a] "+r" (a), "=&a" (f) : [b] "rmi" (b) : "cc");
    *fl = (*fl & ~RFL_ARITH) | ((f >> 8) & 0xd5u) | ((f & 1u) << 11); return a;
}
static __forceinline uint16_t aot_sub16_f(uint16_t a, uint16_t b, uint32_t *fl) {
    uint32_t f;
    __asm__("subw %[b], %[a]; lahf; seto %%al" : [a] "+r" (a), "=&a" (f) : [b] "rmi" (b) : "cc");
    *fl = (*fl & ~RFL_ARITH) | ((f >> 8) & 0xd5u) | ((f & 1u) << 11); return a;
}
static __forceinline uint8_t aot_sub8_f(uint8_t a, uint8_t b, uint32_t *fl) {
    uint32_t f;
    __asm__("subb %[b], %[a]; lahf; seto %%al" : [a] "+q" (a), "=&a" (f) : [b] "qmi" (b) : "cc");
    *fl = (*fl & ~RFL_ARITH) | ((f >> 8) & 0xd5u) | ((f & 1u) << 11); return a;
}
static __forceinline uint64_t aot_adc64_f(uint64_t a, uint64_t b, uint32_t *fl) {
    uint32_t f, old = *fl;
    __asm__("btl $0, %[old]; adcq %[b], %[a]; lahf; seto %%al" : [a] "+r" (a), "=&a" (f) : [b] "rme" (b), [old] "r" (old) : "cc");
    *fl = (old & ~RFL_ARITH) | ((f >> 8) & 0xd5u) | ((f & 1u) << 11); return a;
}
static __forceinline uint32_t aot_adc32_f(uint32_t a, uint32_t b, uint32_t *fl) {
    uint32_t f, old = *fl;
    __asm__("btl $0, %[old]; adcl %[b], %[a]; lahf; seto %%al" : [a] "+r" (a), "=&a" (f) : [b] "rmi" (b), [old] "r" (old) : "cc");
    *fl = (old & ~RFL_ARITH) | ((f >> 8) & 0xd5u) | ((f & 1u) << 11); return a;
}
static __forceinline uint64_t aot_sbb64_f(uint64_t a, uint64_t b, uint32_t *fl) {
    uint32_t f, old = *fl;
    __asm__("btl $0, %[old]; sbbq %[b], %[a]; lahf; seto %%al" : [a] "+r" (a), "=&a" (f) : [b] "rme" (b), [old] "r" (old) : "cc");
    *fl = (old & ~RFL_ARITH) | ((f >> 8) & 0xd5u) | ((f & 1u) << 11); return a;
}
static __forceinline uint32_t aot_sbb32_f(uint32_t a, uint32_t b, uint32_t *fl) {
    uint32_t f, old = *fl;
    __asm__("btl $0, %[old]; sbbl %[b], %[a]; lahf; seto %%al" : [a] "+r" (a), "=&a" (f) : [b] "rmi" (b), [old] "r" (old) : "cc");
    *fl = (old & ~RFL_ARITH) | ((f >> 8) & 0xd5u) | ((f & 1u) << 11); return a;
}
static __forceinline uint64_t aot_logic64_f(uint64_t v, uint32_t *fl) {
    uint32_t f;
    __asm__("testq %[v], %[v]; lahf" : "=a" (f) : [v] "r" (v) : "cc");
    *fl = (*fl & ~RFL_ARITH) | ((f >> 8) & 0xc4u); return v;
}
static __forceinline uint32_t aot_logic32_f(uint32_t v, uint32_t *fl) {
    uint32_t f;
    __asm__("testl %[v], %[v]; lahf" : "=a" (f) : [v] "r" (v) : "cc");
    *fl = (*fl & ~RFL_ARITH) | ((f >> 8) & 0xc4u); return v;
}
static __forceinline uint16_t aot_logic16_f(uint16_t v, uint32_t *fl) {
    uint32_t f;
    __asm__("testw %[v], %[v]; lahf" : "=a" (f) : [v] "r" (v) : "cc");
    *fl = (*fl & ~RFL_ARITH) | ((f >> 8) & 0xc4u); return v;
}
static __forceinline uint8_t aot_logic8_f(uint8_t v, uint32_t *fl) {
    uint32_t f;
    __asm__("testb %[v], %[v]; lahf" : "=a" (f) : [v] "q" (v) : "cc");
    *fl = (*fl & ~RFL_ARITH) | ((f >> 8) & 0xc4u); return v;
}
static __forceinline uint64_t aot_incdec_f(int is_dec, int w, uint64_t a, uint32_t *fl) {
    uint32_t f;
    const uint32_t mask = (RFL_PF | RFL_AF | RFL_ZF | RFL_SF | RFL_OF);
    if (w == 8) {
        uint64_t v = a;
        if (is_dec) __asm__("decq %[v]; lahf; seto %%al" : [v] "+r" (v), "=&a" (f) :: "cc");
        else        __asm__("incq %[v]; lahf; seto %%al" : [v] "+r" (v), "=&a" (f) :: "cc");
        *fl = (*fl & ~mask) | ((f >> 8) & 0xd4u) | ((f & 1u) << 11); return v;
    } else if (w == 4) {
        uint32_t v = (uint32_t)a;
        if (is_dec) __asm__("decl %[v]; lahf; seto %%al" : [v] "+r" (v), "=&a" (f) :: "cc");
        else        __asm__("incl %[v]; lahf; seto %%al" : [v] "+r" (v), "=&a" (f) :: "cc");
        *fl = (*fl & ~mask) | ((f >> 8) & 0xd4u) | ((f & 1u) << 11); return v;
    } else if (w == 2) {
        uint16_t v = (uint16_t)a;
        if (is_dec) __asm__("decw %[v]; lahf; seto %%al" : [v] "+r" (v), "=&a" (f) :: "cc");
        else        __asm__("incw %[v]; lahf; seto %%al" : [v] "+r" (v), "=&a" (f) :: "cc");
        *fl = (*fl & ~mask) | ((f >> 8) & 0xd4u) | ((f & 1u) << 11); return v;
    } else {
        uint8_t v = (uint8_t)a;
        if (is_dec) __asm__("decb %[v]; lahf; seto %%al" : [v] "+q" (v), "=&a" (f) :: "cc");
        else        __asm__("incb %[v]; lahf; seto %%al" : [v] "+q" (v), "=&a" (f) :: "cc");
        *fl = (*fl & ~mask) | ((f >> 8) & 0xd4u) | ((f & 1u) << 11); return v;
    }
}
#else
static __forceinline uint64_t aot_add64_f(uint64_t a, uint64_t b, uint32_t *fl) {
    uint64_t v = a + b;
    uint32_t f = aot_flags64(v) | (v < a ? RFL_CF : 0u) | (((a ^ b ^ v) & 16u) ? RFL_AF : 0u) | (((~(a ^ b) & (a ^ v)) >> 63) ? RFL_OF : 0u);
    *fl = (*fl & ~RFL_ARITH) | f; return v;
}
static __forceinline uint32_t aot_add32_f(uint32_t a, uint32_t b, uint32_t *fl) {
    uint32_t v = a + b;
    uint32_t f = aot_flags32(v) | (v < a ? RFL_CF : 0u) | (((a ^ b ^ v) & 16u) ? RFL_AF : 0u) | (((~(a ^ b) & (a ^ v)) >> 31) ? RFL_OF : 0u);
    *fl = (*fl & ~RFL_ARITH) | f; return v;
}
static __forceinline uint16_t aot_add16_f(uint16_t a, uint16_t b, uint32_t *fl) {
    uint32_t s = (uint32_t)a + b; uint16_t v = (uint16_t)s;
    uint32_t f = aot_flags16(v) | (s > 0xffffu ? RFL_CF : 0u) | (((a ^ b ^ v) & 16u) ? RFL_AF : 0u) | (((~(a ^ b) & (a ^ v)) & 0x8000u) ? RFL_OF : 0u);
    *fl = (*fl & ~RFL_ARITH) | f; return v;
}
static __forceinline uint8_t aot_add8_f(uint8_t a, uint8_t b, uint32_t *fl) {
    uint32_t s = (uint32_t)a + b; uint8_t v = (uint8_t)s;
    uint32_t f = aot_flags8(v) | (s > 0xffu ? RFL_CF : 0u) | (((a ^ b ^ v) & 16u) ? RFL_AF : 0u) | (((~(a ^ b) & (a ^ v)) & 0x80u) ? RFL_OF : 0u);
    *fl = (*fl & ~RFL_ARITH) | f; return v;
}
static __forceinline uint64_t aot_sub64_f(uint64_t a, uint64_t b, uint32_t *fl) {
    uint64_t v = a - b;
    uint32_t f = aot_flags64(v) | (a < b ? RFL_CF : 0u) | (((a ^ b ^ v) & 16u) ? RFL_AF : 0u) | ((((a ^ b) & (a ^ v)) >> 63) ? RFL_OF : 0u);
    *fl = (*fl & ~RFL_ARITH) | f; return v;
}
static __forceinline uint32_t aot_sub32_f(uint32_t a, uint32_t b, uint32_t *fl) {
    uint32_t v = a - b;
    uint32_t f = aot_flags32(v) | (a < b ? RFL_CF : 0u) | (((a ^ b ^ v) & 16u) ? RFL_AF : 0u) | ((((a ^ b) & (a ^ v)) >> 31) ? RFL_OF : 0u);
    *fl = (*fl & ~RFL_ARITH) | f; return v;
}
static __forceinline uint16_t aot_sub16_f(uint16_t a, uint16_t b, uint32_t *fl) {
    uint16_t v = (uint16_t)(a - b);
    uint32_t f = aot_flags16(v) | (a < b ? RFL_CF : 0u) | (((a ^ b ^ v) & 16u) ? RFL_AF : 0u) | ((((a ^ b) & (a ^ v)) & 0x8000u) ? RFL_OF : 0u);
    *fl = (*fl & ~RFL_ARITH) | f; return v;
}
static __forceinline uint8_t aot_sub8_f(uint8_t a, uint8_t b, uint32_t *fl) {
    uint8_t v = (uint8_t)(a - b);
    uint32_t f = aot_flags8(v) | (a < b ? RFL_CF : 0u) | (((a ^ b ^ v) & 16u) ? RFL_AF : 0u) | ((((a ^ b) & (a ^ v)) & 0x80u) ? RFL_OF : 0u);
    *fl = (*fl & ~RFL_ARITH) | f; return v;
}
static __forceinline uint64_t aot_adc64_f(uint64_t a, uint64_t b, uint32_t *fl) {
    uint64_t c = (*fl & RFL_CF); uint64_t v = a + b + c;
    uint32_t cf = (v < a || (c && v == a)) ? RFL_CF : 0u;
    uint32_t f = aot_flags64(v) | cf | (((a ^ b ^ v) & 16u) ? RFL_AF : 0u) | (((~(a ^ b) & (a ^ v)) >> 63) ? RFL_OF : 0u);
    *fl = (*fl & ~RFL_ARITH) | f; return v;
}
static __forceinline uint32_t aot_adc32_f(uint32_t a, uint32_t b, uint32_t *fl) {
    uint32_t c = (*fl & RFL_CF); uint32_t v = a + b + c;
    uint32_t cf = (v < a || (c && v == a)) ? RFL_CF : 0u;
    uint32_t f = aot_flags32(v) | cf | (((a ^ b ^ v) & 16u) ? RFL_AF : 0u) | (((~(a ^ b) & (a ^ v)) >> 31) ? RFL_OF : 0u);
    *fl = (*fl & ~RFL_ARITH) | f; return v;
}
static __forceinline uint64_t aot_sbb64_f(uint64_t a, uint64_t b, uint32_t *fl) {
    uint64_t c = (*fl & RFL_CF); uint64_t v = a - b - c;
    uint32_t cf = (a < b || (c && a == b)) ? RFL_CF : 0u;
    uint32_t f = aot_flags64(v) | cf | (((a ^ b ^ v) & 16u) ? RFL_AF : 0u) | ((((a ^ b) & (a ^ v)) >> 63) ? RFL_OF : 0u);
    *fl = (*fl & ~RFL_ARITH) | f; return v;
}
static __forceinline uint32_t aot_sbb32_f(uint32_t a, uint32_t b, uint32_t *fl) {
    uint32_t c = (*fl & RFL_CF); uint32_t v = a - b - c;
    uint32_t cf = (a < b || (c && a == b)) ? RFL_CF : 0u;
    uint32_t f = aot_flags32(v) | cf | (((a ^ b ^ v) & 16u) ? RFL_AF : 0u) | ((((a ^ b) & (a ^ v)) >> 31) ? RFL_OF : 0u);
    *fl = (*fl & ~RFL_ARITH) | f; return v;
}
static __forceinline uint64_t aot_logic64_f(uint64_t v, uint32_t *fl) { *fl = (*fl & ~RFL_ARITH) | aot_flags64(v); return v; }
static __forceinline uint32_t aot_logic32_f(uint32_t v, uint32_t *fl) { *fl = (*fl & ~RFL_ARITH) | aot_flags32(v); return v; }
static __forceinline uint16_t aot_logic16_f(uint16_t v, uint32_t *fl) { *fl = (*fl & ~RFL_ARITH) | aot_flags16(v); return v; }
static __forceinline uint8_t  aot_logic8_f(uint8_t v, uint32_t *fl)   { *fl = (*fl & ~RFL_ARITH) | aot_flags8(v); return v; }

static __forceinline uint64_t aot_incdec_f(int is_dec, int w, uint64_t a, uint32_t *fl) {
    uint32_t mask = (RFL_PF | RFL_AF | RFL_ZF | RFL_SF | RFL_OF);
    if (w == 8) {
        uint64_t v = is_dec ? a - 1 : a + 1;
        uint32_t f = aot_flags64(v) | (((a ^ 1ULL ^ v) & 16u) ? RFL_AF : 0u) | (v == (is_dec ? 0x7fffffffffffffffULL : 0x8000000000000000ULL) ? RFL_OF : 0u);
        *fl = (*fl & ~mask) | f; return v;
    } else if (w == 4) {
        uint32_t x = (uint32_t)a, v = is_dec ? x - 1u : x + 1u;
        uint32_t f = aot_flags32(v) | (((x ^ 1u ^ v) & 16u) ? RFL_AF : 0u) | (v == (is_dec ? 0x7fffffffu : 0x80000000u) ? RFL_OF : 0u);
        *fl = (*fl & ~mask) | f; return v;
    } else if (w == 2) {
        uint16_t x = (uint16_t)a, v = (uint16_t)(is_dec ? x - 1u : x + 1u);
        uint32_t f = aot_flags16(v) | (((x ^ 1u ^ v) & 16u) ? RFL_AF : 0u) | (v == (is_dec ? 0x7fffu : 0x8000u) ? RFL_OF : 0u);
        *fl = (*fl & ~mask) | f; return v;
    } else {
        uint8_t x = (uint8_t)a, v = (uint8_t)(is_dec ? x - 1u : x + 1u);
        uint32_t f = aot_flags8(v) | (((x ^ 1u ^ v) & 16u) ? RFL_AF : 0u) | (v == (is_dec ? 0x7fu : 0x80u) ? RFL_OF : 0u);
        *fl = (*fl & ~mask) | f; return v;
    }
}
#endif

static __forceinline uint64_t aot_shld_shrd_f(int is_right, int w, uint64_t dst, uint64_t src, int cnt, uint32_t *fl) {
    int bits = w * 8;
    int n = cnt & (bits == 64 ? 63 : 31);
    uint64_t mask = (w == 8) ? ~0ULL : ((1ULL << bits) - 1ULL);
    dst &= mask; src &= mask;
    if (n == 0) return dst;
    int eff = (w == 2) ? (n % 16) : n;
    uint64_t res;
    uint32_t cf;
    if (w == 2 && n >= 16) {
        if (n == 16) { res = src; cf = is_right ? (uint32_t)((dst >> 15) & 1ULL) : (uint32_t)(dst & 1ULL); }
        else { res = is_right ? (src >> (n - 16)) : ((src << (n - 16)) & mask); cf = is_right ? (uint32_t)((src >> (n - 17)) & 1ULL) : (uint32_t)((src >> (32 - n)) & 1ULL); }
    } else if (!is_right) {
        res = ((dst << eff) | (src >> (bits - eff))) & mask;
        cf = (uint32_t)((dst >> (bits - eff)) & 1ULL);
    } else {
        res = ((dst >> eff) | (src << (bits - eff))) & mask;
        cf = (uint32_t)((dst >> (eff - 1)) & 1ULL);
    }
    uint64_t sign = 1ULL << (bits - 1);
    uint32_t f = ((w == 8) ? aot_flags64(res) : (w == 4) ? aot_flags32((uint32_t)res) : aot_flags16((uint16_t)res)) | (cf ? RFL_CF : 0u);
    if (n == 1 && (((res ^ dst) & sign) != 0)) f |= RFL_OF;
    uint32_t clr = RFL_CF | RFL_PF | RFL_ZF | RFL_SF | (n == 1 ? RFL_OF : 0u);
    *fl = (*fl & ~clr) | f;
    return res;
}

static __forceinline uint64_t aot_shift_f(int k, int w, uint64_t v, int n, uint32_t *fl) {
    int bits = w * 8;
    n &= (bits == 64 ? 63 : 31);
    uint64_t mask = (w == 8) ? ~0ULL : ((1ULL << bits) - 1ULL);
    v &= mask;
    if (n == 0) return v;
    uint64_t sign = 1ULL << (bits - 1);
    if (k <= 1) { /* ROL=0, ROR=1 */
        int c = n % bits;
        uint64_t z = (c == 0) ? v : ((k == 0) ? ((v << c) | (v >> (bits - c))) : ((v >> c) | (v << (bits - c)))) & mask;
        uint32_t cf = (z & (k == 0 ? 1ULL : sign)) ? 1u : 0u;
        *fl = (*fl & ~RFL_CF) | cf;
        if (n == 1) {
            uint32_t of = (((z & sign) != 0) ^ (k == 0 ? cf : ((z & (sign >> 1)) != 0))) ? RFL_OF : 0u;
            *fl = (*fl & ~RFL_OF) | of;
        }
        return z;
    }
    uint64_t sv = (v & sign) ? (v | ~mask) : v;
    uint64_t z = (k == 4 ? (v << n) : k == 5 ? (v >> n) : (uint64_t)((int64_t)sv >> n)) & mask;
    uint32_t f = (w == 8) ? aot_flags64(z) : (w == 4) ? aot_flags32((uint32_t)z) : (w == 2) ? aot_flags16((uint16_t)z) : aot_flags8((uint8_t)z);
    if (n <= bits && (((k == 4 ? (v >> (bits - n)) : (v >> (n - 1))) & 1ULL) != 0)) f |= RFL_CF;
    if (n == 1 && (k == 4 ? (((z & sign) != 0) != ((f & RFL_CF) != 0)) : (k == 5 && (v & sign) != 0))) f |= RFL_OF;
    uint32_t clr = RFL_CF | RFL_PF | RFL_ZF | RFL_SF | (n == 1 ? RFL_OF : 0u);
    *fl = (*fl & ~clr) | f;
    return z;
}

static __forceinline uint64_t aot_imul_f(int w, uint64_t a, uint64_t b, uint32_t *fl) {
    if (w == 8) {
        __int128 prod = (__int128)(int64_t)a * (__int128)(int64_t)b;
        int64_t lo = (int64_t)prod;
        uint32_t ov = ((__int128)lo != prod) ? (RFL_CF | RFL_OF) : 0u;
        *fl = (*fl & ~(RFL_CF | RFL_OF)) | ov;
        return (uint64_t)lo;
    } else if (w == 4) {
        int64_t prod = (int64_t)(int32_t)a * (int64_t)(int32_t)b;
        int32_t lo = (int32_t)prod;
        uint32_t ov = ((int64_t)lo != prod) ? (RFL_CF | RFL_OF) : 0u;
        *fl = (*fl & ~(RFL_CF | RFL_OF)) | ov;
        return (uint32_t)lo;
    } else {
        int32_t prod = (int32_t)(int16_t)a * (int32_t)(int16_t)b;
        int16_t lo = (int16_t)prod;
        uint32_t ov = ((int32_t)lo != prod) ? (RFL_CF | RFL_OF) : 0u;
        *fl = (*fl & ~(RFL_CF | RFL_OF)) | ov;
        return (uint16_t)lo;
    }
}

static __forceinline int aot_cond(uint32_t fl, int c) {
    int s = (fl & RFL_SF) != 0, o = (fl & RFL_OF) != 0, z = (fl & RFL_ZF) != 0, cf = (fl & RFL_CF) != 0;
    int yes;
    switch (c >> 1) {
        case 0: yes = o; break;
        case 1: yes = cf; break;
        case 2: yes = z; break;
        case 3: yes = cf | z; break;
        case 4: yes = s; break;
        case 5: yes = (fl & RFL_PF) != 0; break;
        case 6: yes = s != o; break;
        default: yes = (s != o) | z; break;
    }
    return (c & 1) ? !yes : yes;
}

#ifdef CHRIX_AOT_DEFINE_RUNTIME
int _fltused = 0;
typedef uint64_t __attribute__((__may_alias__, __aligned__(1))) aot_u64_ua;
void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst; const uint8_t *s = (const uint8_t *)src;
    while (n >= 32u) {
        ((aot_u64_ua *)d)[0] = ((const aot_u64_ua *)s)[0];
        ((aot_u64_ua *)d)[1] = ((const aot_u64_ua *)s)[1];
        ((aot_u64_ua *)d)[2] = ((const aot_u64_ua *)s)[2];
        ((aot_u64_ua *)d)[3] = ((const aot_u64_ua *)s)[3];
        d += 32u; s += 32u; n -= 32u;
    }
    while (n >= 8u) { *(aot_u64_ua *)d = *(const aot_u64_ua *)s; d += 8u; s += 8u; n -= 8u; }
    while (n--) *d++ = *s++;
    return dst;
}
void *memset(void *dst, int c, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    for (size_t i = 0; i < n; i++) d[i] = (uint8_t)c;
    return dst;
}

/* Checked Sv48 page table walk. Like Mmu.TryWalk, reject all leaves above L0. */
static __forceinline int aot_walk_inline_ex(AotState *st, AotCtx *ctx, uint64_t va, uint32_t access, uint64_t *out_frame, uint8_t *out_ro, uint64_t *out_pte) {
    st->tlb_walks++;
    const uint8_t *ram = (const uint8_t *)(uintptr_t)st->ram_origin;
    uint64_t first = st->ram_first, end = st->ram_end, zero = st->ram_zero;
    if (__builtin_expect((va >> 48) == 0, 1)) {
        uint64_t need = (access == 0u) ? 0x52ULL : (access == 1u) ? 0xd4ULL : 0x58ULL;
        uint64_t pmd_key = (va >> 21) | ctx->gen_shift;
        uint32_t pmd_idx = (uint32_t)(va >> 21) & AOT_PMD_MASK;
        if (__builtin_expect(ctx->pmd_tag[pmd_idx] == pmd_key, 1)) {
            uint64_t e;
            __builtin_memcpy(&e, ram + ctx->pmd_page[pmd_idx] + ((va >> 12) & 511u) * 8u, 8);
            uint64_t p = ((e >> 10) & 0xfffffffffffULL) << 12;
            int valid_page = (p >= first && p + 4096u <= end && (p & 4095u) == 0);
            if (__builtin_expect((e & 1u) != 0 && (e & 14u) != 0 && (e & need) == need && (e & 6u) != 4u &&
                (valid_page || (p == zero && access != 1u)), 1)) {
                *out_frame = p;
                if (out_ro) *out_ro = ((e & 4u) == 0u) ? 1u : 0u;
                if (out_pte) *out_pte = e;
                return 1;
            }
        }
        uint64_t p = st->pgd;
        for (int shift = 39; shift >= 12; shift -= 9) {
            if (p < first || p > end - 4096u || (p & 4095u) != 0) break;
            uint64_t e;
            __builtin_memcpy(&e, ram + p + ((va >> shift) & 511u) * 8u, 8);
            p = ((e >> 10) & 0xfffffffffffULL) << 12;
            if ((e & 1u) == 0) break;
            if ((e & 14u) == 0) {
                if (shift == 12) break;
                if (shift == 21 && p >= first && p + 4096u <= end && (p & 4095u) == 0) {
                    ctx->pmd_page[pmd_idx] = p;
#if CHRIX_PMD_TLB
                    ctx->pmd_leaf0[pmd_idx] = UINT64_MAX;
#endif
                    ctx->pmd_tag[pmd_idx] = pmd_key;
                }
                continue;
            }
            int valid_page = (p >= first && p + 4096u <= end && (p & 4095u) == 0);
            if (shift != 12 || (e & need) != need || (e & 6u) == 4u ||
                (!valid_page && !(p == zero && access != 1u))) break;
            *out_frame = p;
            if (out_ro) *out_ro = ((e & 4u) == 0u) ? 1u : 0u;
            if (out_pte) *out_pte = e;
            return 1;
        }
    }
    st->fault_va = va;
    st->fault_access = access;
    *out_frame = 0;
    if (out_ro) *out_ro = 0u;
    if (out_pte) *out_pte = 0ULL;
    return 0;
}

static __forceinline int aot_walk_inline(AotState *st, AotCtx *ctx, uint64_t va, uint32_t access, uint64_t *out_frame) {
    return aot_walk_inline_ex(st, ctx, va, access, out_frame, NULL, NULL);
}

int aot_walk_fast(AotState *st, AotCtx *ctx, uint64_t va, uint32_t access, uint64_t *out_frame) {
    return aot_walk_inline(st, ctx, va, access, out_frame);
}

#if CHRIX_PMD_TLB
/* Probe only on reuse of an L0 table. Reject sparse runs at the endpoints
 * before scanning the interior. The PFNs need not start on a 2 MiB boundary.
 * Exact equality also requires identical flags, including V/R/U/A, W and D. */
static __attribute__((noinline)) uint64_t aot_pmd_scan(const AotState *st, const uint64_t *table) {
    uint64_t e0 = __atomic_load_n(table, __ATOMIC_ACQUIRE);
    uint64_t base = ((e0 >> 10) & 0xfffffffffffULL) << 12;
    if ((e0 & 0x53u) != 0x53u || base < st->ram_first || base + (1u << 21) > st->ram_end ||
        st->ram_zero - base < (1u << 21) ||
        __atomic_load_n(table + 511, __ATOMIC_ACQUIRE) != e0 + (511u << 10)) return 0;
    for (uint32_t i = 1; i < 511u; ++i)
        if (__atomic_load_n(table + i, __ATOMIC_ACQUIRE) != e0 + (i << 10)) return 0;
    return e0;
}
#endif

/* A 4 KiB data TLB miss can reuse the run's checked translation. A scan is
 * not an atomic SMP snapshot, so compare the demanded leaf again before use.
 * Only the caller fills the individual 4 KiB slot, with its normal code-frame
 * check. No executable, code-generation or writable-frame decision is cached
 * here. tlb_walks counts entries into the regular walker, excluding run hits. */
static __forceinline int aot_data_leaf(AotState *st, AotCtx *ctx, uint64_t va, uint32_t wr,
                                        uint64_t *frame, uint64_t *pte) {
#if CHRIX_PMD_TLB
    uint32_t idx = (uint32_t)(va >> 21) & AOT_PMD_MASK;
    uint64_t e0 = ctx->pmd_leaf0[idx];
    if (e0 && ctx->pmd_tag[idx] == ((va >> 21) | ctx->gen_shift) &&
        !(va >> 48) && !(st->ram_origin & 7u)) {
        const uint64_t *table = (const uint64_t *)(uintptr_t)(st->ram_origin + ctx->pmd_page[idx]);
        if (__builtin_expect(e0 == UINT64_MAX, 0))
            ctx->pmd_leaf0[idx] = e0 = aot_pmd_scan(st, table);
        uint32_t i = (uint32_t)(va >> 12) & 511u;
        uint64_t e = e0 + (i << 10);
        uint64_t p = ((e >> 10) & 0xfffffffffffULL) << 12;
        if (e0 && (!wr || (e0 & 0x84u) == 0x84u) && p >= st->ram_first && p + 4096 <= st->ram_end &&
            __atomic_load_n(table + i, __ATOMIC_ACQUIRE) == e) {
            *frame = p;
            *pte = e;
            return 1;
        }
    }
#endif
    return aot_walk_inline_ex(st, ctx, va, wr, frame, NULL, pte);
}

static __forceinline int aot_translate_read(AotState *st, AotCtx *ctx, uint64_t va, uint64_t *out_paddr) {
    uint64_t key = (va >> 12) | ctx->gen_shift;
    uint32_t idx = (uint32_t)key & AOT_TLB_MASK;
    if (__builtin_expect(ctx->read_tlb[idx].tag == key, 1)) {
        *out_paddr = ctx->read_frame[idx] + (uint32_t)(va & 4095u);
        return 1;
    }
    uint64_t f;
    uint64_t pte = 0ULL;
    if (!aot_data_leaf(st, ctx, va, 0u, &f, &pte)) return 0;
    const uint8_t *pg_ptr = (f == st->ram_zero) ? g_aot_zero_page : (((const uint8_t *)(uintptr_t)st->ram_origin) + f);
    uintptr_t delta = (uintptr_t)pg_ptr - (uintptr_t)(va & ~4095ULL);
    ctx->read_tlb[idx].tag = key;
    ctx->read_tlb[idx].delta = delta;
    ctx->read_frame[idx] = f;
    /* Co-populate write_tlb from the exact same verified leaf PTE when W+D+A+U & non-code! */
    if (f != st->ram_zero && (pte & 0xD4ULL) == 0xD4ULL && !aot_is_code_frame(f)) {
        ctx->write_tlb[idx].tag = key;
        ctx->write_tlb[idx].delta = delta;
        ctx->write_frame[idx] = f;
    }
    *out_paddr = f + (uint32_t)(va & 4095u);
    return 1;
}

int aot_translate_write(AotState *st, AotCtx *ctx, uint64_t va, uint64_t *out_paddr) {
    uint64_t key = (va >> 12) | ctx->gen_shift;
    uint32_t idx = (uint32_t)key & AOT_TLB_MASK;
    if (__builtin_expect(ctx->write_tlb[idx].tag == key, 1)) {
        *out_paddr = ctx->write_frame[idx] + (uint32_t)(va & 4095u);
        return 1;
    }
    uint64_t f;
    uint64_t pte = 0ULL;
    if (!aot_data_leaf(st, ctx, va, 1u, &f, &pte)) return 0;
    uintptr_t delta = (uintptr_t)(((uint8_t *)(uintptr_t)st->ram_origin) + f) - (uintptr_t)(va & ~4095ULL);
    /* Co-populate read_tlb from the exact same verified leaf PTE when R+A+U! */
    if ((pte & 0x52ULL) == 0x52ULL) {
        ctx->read_tlb[idx].tag = key;
        ctx->read_tlb[idx].delta = delta;
        ctx->read_frame[idx] = f;
    }
    if (!aot_is_code_frame(f)) {
        ctx->write_tlb[idx].tag = key;
        ctx->write_tlb[idx].delta = delta;
        ctx->write_frame[idx] = f;
    }
    *out_paddr = f + (uint32_t)(va & 4095u);
    return 1;
}

static __forceinline int aot_translate_exec_ro(AotState *st, AotCtx *ctx, uint64_t va, uint64_t *out_frame, uint8_t *out_ro) {
    uint64_t key = (va >> 12) | ctx->gen_shift;
    uint32_t idx = (uint32_t)key & AOT_TLB_MASK;
    if (__builtin_expect(ctx->exec_tag[idx] == key, 1)) {
        *out_frame = ctx->exec_frame[idx];
        if (out_ro) *out_ro = ctx->exec_ro[idx];
        return 1;
    }
    uint64_t f;
    uint8_t ro = 0u;
    uint64_t pte = 0ULL;
    if (!aot_walk_inline_ex(st, ctx, va, 2u, &f, &ro, &pte)) return 0;
    aot_code_rgn_mark(ctx, va);
    aot_check_code_frame_fresh(st, ctx, f);
    ctx->exec_tag[idx] = key;
    ctx->exec_frame[idx] = f;
    ctx->exec_ro[idx] = ro;
    if ((pte & 0x52ULL) == 0x52ULL) {
        const uint8_t *pg_ptr = (f == st->ram_zero) ? g_aot_zero_page : (((const uint8_t *)(uintptr_t)st->ram_origin) + f);
        ctx->read_tlb[idx].tag = key;
        ctx->read_tlb[idx].delta = (uintptr_t)pg_ptr - (uintptr_t)(va & ~4095ULL);
        ctx->read_frame[idx] = f;
    }
    if (ctx->frame_exec_va != NULL && (f >> 12) < g_registry_pages) {
        uint32_t fpg = (uint32_t)(f >> 12);
        uint64_t cur_tag = ((uint64_t)ctx->gen << 36) | ((va >> 12) & 0xFFFFFFFFFULL);
        uint64_t prev_tag = ctx->frame_exec_va[fpg];
        if ((prev_tag >> 36) == (uint64_t)ctx->gen && prev_tag != cur_tag) {
            ctx->dual_va_alias = 1ULL;
            aot_bump_exec_gen(ctx);
            aot_bump_ro_gen(ctx);
        }
        ctx->frame_exec_va[fpg] = cur_tag;
    }
    *out_frame = f;
    if (out_ro) *out_ro = ro;
    return 1;
}

static __forceinline int aot_translate_exec(AotState *st, AotCtx *ctx, uint64_t va, uint64_t *out_frame) {
    return aot_translate_exec_ro(st, ctx, va, out_frame, NULL);
}

#ifdef CHRIX_AOT_PROFILE
static uint64_t g_prof[12];
/* 0=total_tsc, 1=compile_tsc, 2=vprot_tsc, 3=vprot_cnt, 4=slow_mem_tsc, 5=slow_mem_cnt,
 * 6=vex_tsc, 7=vex_cnt, 8=aux_tsc, 9=aux_cnt, 10=disp_tsc, 11=disp_cnt */
static __forceinline uint64_t aot_rdtsc(void) { return __builtin_ia32_rdtsc(); }
#define AOT_PROF_START(var) uint64_t var = aot_rdtsc()
#define AOT_PROF_END(var, idx, cidx) do { g_prof[idx] += (aot_rdtsc() - (var)); if ((cidx) >= 0) g_prof[cidx]++; } while (0)
static void dyn_prof_dump(void);
__declspec(dllexport) void chrix_aot_prof(uint64_t *out12) {
    if (out12) __builtin_memcpy(out12, g_prof, sizeof(g_prof));
    dyn_prof_dump();
}
#else
#define AOT_PROF_START(var) do {} while (0)
#define AOT_PROF_END(var, idx, cidx) do {} while (0)
#endif

/* x64.memory.single-page.v1. A successful walk (or checked soft TLB hit)
 * supplies permission and the exact physical frame. Never carry translations
 * across a context sync. Every frame generation change also bumps the epoch. */
#if CHRIX_SINGLE_PAGE
static __forceinline void aot_data_fill(AotState *st, AotCtx *ctx, uint64_t va,
                                         uint64_t pa, unsigned wr, uint64_t epoch) {
    uint64_t frame = pa & ~4095ULL;
    uint32_t pg = (uint32_t)(frame >> 12);
    if (pg >= g_registry_pages || frame == st->ram_zero || frame < st->ram_first ||
        (uint64_t)frame + 4096u > st->ram_end) return;
    uint32_t gen = __atomic_load_n(&g_frame_gen[pg], __ATOMIC_ACQUIRE);
    if (aot_is_code_frame(frame)) return;
    uint32_t ix = (uint32_t)(va >> 12) & AOT_TLB_MASK;
    const AotTlbSlot *slot = wr ? &ctx->write_tlb[ix] : &ctx->read_tlb[ix];
    uint64_t delta = st->ram_origin + frame - (va & ~4095ULL);
    if (slot->tag != ((va >> 12) | ctx->gen_shift) || slot->delta != delta ||
        __atomic_load_n(&g_frame_gen[pg], __ATOMIC_ACQUIRE) != gen ||
        __atomic_load_n(&g_page_write_epoch, __ATOMIC_ACQUIRE) != epoch) return;
    ctx->data_page[wr] = (AotDataPage){ va & ~4095ULL, delta, epoch };
}
#endif

static __forceinline int aot_read_slow_core(AotState *st, AotCtx *ctx, uint64_t va, int n, uint64_t *out) {
    const uint8_t *ram = (const uint8_t *)(uintptr_t)st->ram_origin;
    uint64_t zero = st->ram_zero;
    if (n == 1 || (int)(va & 4095u) + n <= 4096) {
        uint64_t p;
#if CHRIX_SINGLE_PAGE
        uint64_t epoch = __atomic_load_n(&g_page_write_epoch, __ATOMIC_ACQUIRE);
#endif
        if (!aot_translate_read(st, ctx, va, &p)) return 0;
#if CHRIX_SINGLE_PAGE
        if ((va & (uint64_t)(n - 1)) == 0) aot_data_fill(st, ctx, va, p, 0, epoch);
#endif
        if ((p & ~4095ULL) == zero) { *out = 0; return 1; }
        uint64_t v = 0;
        __builtin_memcpy(&v, ram + p, (size_t)n);
        *out = v;
        return 1;
    }
    uint64_t v = 0;
    for (int i = 0; i < n; i++) {
        uint64_t pi;
        if (!aot_translate_read(st, ctx, va + (uint64_t)i, &pi)) return 0;
        uint8_t b = ((pi & ~4095ULL) == zero) ? 0u : ram[pi];
        v |= (uint64_t)b << (i * 8);
    }
    *out = v;
    return 1;
}

static int aot_read_slow(AotState *st, AotCtx *ctx, uint64_t va, int n, uint64_t *out) {
    return aot_read_slow_core(st, ctx, va, n, out);
}

AOT_COLD_SLOW int aot_read1_slow(AotState *st, AotCtx *ctx, uint64_t va) { AOT_PROF_START(_t); int r = aot_read_slow_core(st, ctx, va, 1, &ctx->slow_val); AOT_PROF_END(_t, 4, 5); return r; }
AOT_COLD_SLOW int aot_read2_slow(AotState *st, AotCtx *ctx, uint64_t va) { AOT_PROF_START(_t); int r = aot_read_slow_core(st, ctx, va, 2, &ctx->slow_val); AOT_PROF_END(_t, 4, 5); return r; }
AOT_COLD_SLOW int aot_read4_slow(AotState *st, AotCtx *ctx, uint64_t va) { AOT_PROF_START(_t); int r = aot_read_slow_core(st, ctx, va, 4, &ctx->slow_val); AOT_PROF_END(_t, 4, 5); return r; }
AOT_COLD_SLOW int aot_read8_slow(AotState *st, AotCtx *ctx, uint64_t va) { AOT_PROF_START(_t); int r = aot_read_slow_core(st, ctx, va, 8, &ctx->slow_val); AOT_PROF_END(_t, 4, 5); return r; }
AOT_COLD_SLOW int aot_stk_read8_slow(AotState *st, AotCtx *ctx, uint64_t va) {
    AOT_PROF_START(_t);
    if ((va & 7u) == 0u && (va >> 48) == 0u) {
        uint32_t idx = (uint32_t)(va >> 12) & AOT_TLB_MASK;
        uint64_t key = (va >> 12) | ctx->gen_shift;
        if (ctx->read_tlb[idx].tag == key) {
            uintptr_t d = ctx->read_tlb[idx].delta;
            uint64_t stag = (va & ~4095ULL) >> 3;
            ctx->stk_r_tag = stag;
            ctx->stk_r_delta = d;
            if (ctx->write_tlb[idx].tag == key) {
                ctx->stk_w_tag = stag;
                ctx->stk_w_delta = ctx->write_tlb[idx].delta;
            }
            __builtin_memcpy(&ctx->slow_val, (const void *)(d + (uintptr_t)va), 8);
            AOT_PROF_END(_t, 4, 5);
            return 1;
        }
    }
    if (!aot_read_slow_core(st, ctx, va, 8, &ctx->slow_val)) { AOT_PROF_END(_t, 4, 5); return 0; }
    if ((va & 7u) == 0u && (va >> 48) == 0u) {
        uint32_t idx = (uint32_t)(va >> 12) & AOT_TLB_MASK;
        uint64_t key = (va >> 12) | ctx->gen_shift;
        if (ctx->read_tlb[idx].tag == key) {
            uint64_t stag = (va & ~4095ULL) >> 3;
            ctx->stk_r_tag = stag;
            ctx->stk_r_delta = ctx->read_tlb[idx].delta;
            if (ctx->write_tlb[idx].tag == key) {
                ctx->stk_w_tag = stag;
                ctx->stk_w_delta = ctx->write_tlb[idx].delta;
            }
        }
    }
    AOT_PROF_END(_t, 4, 5);
    return 1;
}
AOT_COLD_SLOW int aot_stk_read4_slow(AotState *st, AotCtx *ctx, uint64_t va) {
    AOT_PROF_START(_t);
    if ((va & 3u) == 0u && (va >> 48) == 0u) {
        uint32_t idx = (uint32_t)(va >> 12) & AOT_TLB_MASK;
        uint64_t key = (va >> 12) | ctx->gen_shift;
        if (ctx->read_tlb[idx].tag == key) {
            uintptr_t d = ctx->read_tlb[idx].delta;
            uint64_t stag = (va & ~4095ULL) >> 3;
            ctx->stk_r_tag = stag;
            ctx->stk_r_delta = d;
            if (ctx->write_tlb[idx].tag == key) {
                ctx->stk_w_tag = stag;
                ctx->stk_w_delta = ctx->write_tlb[idx].delta;
            }
            uint32_t v32 = 0u;
            __builtin_memcpy(&v32, (const void *)(d + (uintptr_t)va), 4);
            ctx->slow_val = (uint64_t)v32;
            AOT_PROF_END(_t, 4, 5);
            return 1;
        }
    }
    if (!aot_read_slow_core(st, ctx, va, 4, &ctx->slow_val)) { AOT_PROF_END(_t, 4, 5); return 0; }
    if ((va & 3u) == 0u && (va >> 48) == 0u) {
        uint32_t idx = (uint32_t)(va >> 12) & AOT_TLB_MASK;
        uint64_t key = (va >> 12) | ctx->gen_shift;
        if (ctx->read_tlb[idx].tag == key) {
            uint64_t stag = (va & ~4095ULL) >> 3;
            ctx->stk_r_tag = stag;
            ctx->stk_r_delta = ctx->read_tlb[idx].delta;
            if (ctx->write_tlb[idx].tag == key) {
                ctx->stk_w_tag = stag;
                ctx->stk_w_delta = ctx->write_tlb[idx].delta;
            }
        }
    }
    AOT_PROF_END(_t, 4, 5);
    return 1;
}

static int aot_write_commit_smc(AotState *st, AotCtx *ctx, uint64_t frame) {
    int smc_kind = aot_clear_code_frame_on_write(frame);
    if (__builtin_expect(smc_kind != 0, 0)) {
        st->smc_count++;
        if (g_aot_page_count == 0u) ctx->last_smc = st->smc_count;
        if (__builtin_expect(ctx->track_execution, 0))
            __atomic_fetch_add(&g_smc_pages[frame >> 12], 1ULL, __ATOMIC_RELAXED);
        st->fault_va = frame;
        aot_invalidate_write_tlb(ctx);
        aot_bump_exec_gen(ctx);
        if (smc_kind == 2) aot_bump_ro_gen(ctx);
        return AOT_WR_SMC;
    }
    return AOT_WR_OK;
}

static __forceinline int aot_write_slow_core(AotState *st, AotCtx *ctx, uint64_t va, int n, uint64_t v) {
    uint8_t *ram = (uint8_t *)(uintptr_t)st->ram_origin;
    if (n == 1 || (int)(va & 4095u) + n <= 4096) {
        uint64_t p;
#if CHRIX_SINGLE_PAGE
        uint64_t epoch = __atomic_load_n(&g_page_write_epoch, __ATOMIC_ACQUIRE);
        if (ctx->last_code_mark != __atomic_load_n(&g_global_code_mark_epoch, __ATOMIC_ACQUIRE))
            aot_invalidate_write_tlb(ctx);
#endif
        if (!aot_translate_write(st, ctx, va, &p)) return AOT_WR_FAULT;
#if CHRIX_SINGLE_PAGE
        if ((va & (uint64_t)(n - 1)) == 0) aot_data_fill(st, ctx, va, p, 1, epoch);
#endif
        __builtin_memcpy(ram + p, &v, (size_t)n);
        return aot_write_commit_smc(st, ctx, p & ~4095ULL);
    }
    uint64_t p1, p2;
    if (!aot_translate_write(st, ctx, va, &p1) ||
        !aot_translate_write(st, ctx, (va | 4095ULL) + 1ULL, &p2))
        return AOT_WR_FAULT;
    for (int i = 0; i < n; i++) {
        uint64_t pi;
        aot_translate_write(st, ctx, va + (uint64_t)i, &pi);
        ram[pi] = (uint8_t)(v >> (i * 8));
    }
    int s1 = aot_write_commit_smc(st, ctx, p1 & ~4095ULL);
    int s2 = aot_write_commit_smc(st, ctx, p2 & ~4095ULL);
    return (s1 == AOT_WR_SMC || s2 == AOT_WR_SMC) ? AOT_WR_SMC : AOT_WR_OK;
}

static int aot_write_slow(AotState *st, AotCtx *ctx, uint64_t va, int n, uint64_t v) {
    return aot_write_slow_core(st, ctx, va, n, v);
}

AOT_COLD_SLOW int aot_write1_slow(AotState *st, AotCtx *ctx, uint64_t va, uint64_t v) { AOT_PROF_START(_t); int r = aot_write_slow_core(st, ctx, va, 1, v); AOT_PROF_END(_t, 4, 5); return r; }
AOT_COLD_SLOW int aot_write2_slow(AotState *st, AotCtx *ctx, uint64_t va, uint64_t v) { AOT_PROF_START(_t); int r = aot_write_slow_core(st, ctx, va, 2, v); AOT_PROF_END(_t, 4, 5); return r; }
AOT_COLD_SLOW int aot_write4_slow(AotState *st, AotCtx *ctx, uint64_t va, uint64_t v) { AOT_PROF_START(_t); int r = aot_write_slow_core(st, ctx, va, 4, v); AOT_PROF_END(_t, 4, 5); return r; }
AOT_COLD_SLOW int aot_write8_slow(AotState *st, AotCtx *ctx, uint64_t va, uint64_t v) { AOT_PROF_START(_t); int r = aot_write_slow_core(st, ctx, va, 8, v); AOT_PROF_END(_t, 4, 5); return r; }
AOT_COLD_SLOW int aot_stk_write8_slow(AotState *st, AotCtx *ctx, uint64_t va, uint64_t v) {
    AOT_PROF_START(_t);
    if ((va & 7u) == 0u && (va >> 48) == 0u) {
        uint32_t idx = (uint32_t)(va >> 12) & AOT_TLB_MASK;
        uint64_t key = (va >> 12) | ctx->gen_shift;
        if (ctx->write_tlb[idx].tag == key) {
            uintptr_t d = ctx->write_tlb[idx].delta;
            uint64_t stag = (va & ~4095ULL) >> 3;
            ctx->stk_w_tag = stag;
            ctx->stk_w_delta = d;
            if (ctx->read_tlb[idx].tag == key) {
                ctx->stk_r_tag = stag;
                ctx->stk_r_delta = ctx->read_tlb[idx].delta;
            }
            __builtin_memcpy((void *)(d + (uintptr_t)va), &v, 8);
            AOT_PROF_END(_t, 4, 5);
            return AOT_WR_OK;
        }
    }
    int wr = aot_write_slow_core(st, ctx, va, 8, v);
    if (wr == AOT_WR_OK && (va & 7u) == 0u && (va >> 48) == 0u) {
        uint32_t idx = (uint32_t)(va >> 12) & AOT_TLB_MASK;
        uint64_t key = (va >> 12) | ctx->gen_shift;
        if (ctx->write_tlb[idx].tag == key) {
            uint64_t stag = (va & ~4095ULL) >> 3;
            ctx->stk_w_tag = stag;
            ctx->stk_w_delta = ctx->write_tlb[idx].delta;
            if (ctx->read_tlb[idx].tag == key) {
                ctx->stk_r_tag = stag;
                ctx->stk_r_delta = ctx->read_tlb[idx].delta;
            }
        }
    }
    AOT_PROF_END(_t, 4, 5);
    return wr;
}
AOT_COLD_SLOW int aot_stk_write4_slow(AotState *st, AotCtx *ctx, uint64_t va, uint64_t v) {
    AOT_PROF_START(_t);
    if ((va & 3u) == 0u && (va >> 48) == 0u) {
        uint32_t idx = (uint32_t)(va >> 12) & AOT_TLB_MASK;
        uint64_t key = (va >> 12) | ctx->gen_shift;
        if (ctx->write_tlb[idx].tag == key) {
            uintptr_t d = ctx->write_tlb[idx].delta;
            uint64_t stag = (va & ~4095ULL) >> 3;
            ctx->stk_w_tag = stag;
            ctx->stk_w_delta = d;
            if (ctx->read_tlb[idx].tag == key) {
                ctx->stk_r_tag = stag;
                ctx->stk_r_delta = ctx->read_tlb[idx].delta;
            }
            uint32_t v32 = (uint32_t)v;
            __builtin_memcpy((void *)(d + (uintptr_t)va), &v32, 4);
            AOT_PROF_END(_t, 4, 5);
            return AOT_WR_OK;
        }
    }
    int wr = aot_write_slow_core(st, ctx, va, 4, v);
    if (wr == AOT_WR_OK && (va & 3u) == 0u && (va >> 48) == 0u) {
        uint32_t idx = (uint32_t)(va >> 12) & AOT_TLB_MASK;
        uint64_t key = (va >> 12) | ctx->gen_shift;
        if (ctx->write_tlb[idx].tag == key) {
            uint64_t stag = (va & ~4095ULL) >> 3;
            ctx->stk_w_tag = stag;
            ctx->stk_w_delta = ctx->write_tlb[idx].delta;
            if (ctx->read_tlb[idx].tag == key) {
                ctx->stk_r_tag = stag;
                ctx->stk_r_delta = ctx->read_tlb[idx].delta;
            }
        }
    }
    AOT_PROF_END(_t, 4, 5);
    return wr;
}

AOT_COLD_SLOW int aot_read16_slow(AotState *st, AotCtx *ctx, uint64_t va, void *out16) {
    uint64_t a = 0, b = 0;
    if (!aot_read_slow(st, ctx, va, 8, &a) || !aot_read_slow(st, ctx, va + 8ULL, 8, &b)) return 0;
    uint8_t *d = (uint8_t *)out16;
    __builtin_memcpy(d, &a, 8);
    __builtin_memcpy(d + 8, &b, 8);
    return 1;
}

AOT_COLD_SLOW int aot_write16_slow(AotState *st, AotCtx *ctx, uint64_t va, const void *in16) {
    uint64_t p1, p2;
    if (!aot_translate_write(st, ctx, va, &p1)) return AOT_WR_FAULT;
    if ((va & 4095u) > 4080u && !aot_translate_write(st, ctx, (va | 4095ULL) + 1ULL, &p2)) return AOT_WR_FAULT;
    uint64_t a, b;
    __builtin_memcpy(&a, (const uint8_t *)in16, 8);
    __builtin_memcpy(&b, (const uint8_t *)in16 + 8, 8);
    int s1 = aot_write_slow(st, ctx, va, 8, a);
    if (s1 == AOT_WR_FAULT) return AOT_WR_FAULT;
    int s2 = aot_write_slow(st, ctx, va + 8ULL, 8, b);
    return (s2 == AOT_WR_FAULT) ? AOT_WR_FAULT : (s1 | s2);
}

AOT_COLD_SLOW int aot_read32_slow(AotState *st, AotCtx *ctx, uint64_t va, void *out32) {
    uint64_t q[4] = {0, 0, 0, 0};
    for (int i = 0; i < 4; i++) {
        if (!aot_read_slow(st, ctx, va + (uint64_t)(i * 8), 8, &q[i])) return 0;
    }
    __builtin_memcpy(out32, q, 32);
    return 1;
}

AOT_COLD_SLOW int aot_write32_slow(AotState *st, AotCtx *ctx, uint64_t va, const void *in32) {
    uint64_t p1, p2;
    if (!aot_translate_write(st, ctx, va, &p1)) return AOT_WR_FAULT;
    if ((va & 4095u) > 4064u && !aot_translate_write(st, ctx, (va | 4095ULL) + 1ULL, &p2)) return AOT_WR_FAULT;
    uint64_t q[4];
    __builtin_memcpy(q, in32, 32);
    int s = AOT_WR_OK;
    for (int i = 0; i < 4; i++) {
        int r = aot_write_slow(st, ctx, va + (uint64_t)(i * 8), 8, q[i]);
        if (r == AOT_WR_FAULT) return AOT_WR_FAULT;
        s |= r;
    }
    return s;
}

AOT_COLD_SLOW int aot_probe_write(AotState *st, AotCtx *ctx, uint64_t va, int n) {
    uint64_t p;
    if (!aot_translate_write(st, ctx, va, &p)) return 0;
    if ((int)(va & 4095u) + n > 4096 && !aot_translate_write(st, ctx, (va | 4095ULL) + 1ULL, &p)) return 0;
    return 1;
}

/* Compact freestanding SHA-256 for 4 KiB code page cryptographic verification */
static const uint32_t g_sha256_k[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

static inline uint32_t aot_rotr32(uint32_t x, unsigned n) { return (x >> n) | (x << (32u - n)); }
static inline uint32_t aot_rotl32(uint32_t x, unsigned n) { return (x << n) | (x >> (32u - n)); }

static void aot_sha256_block(uint32_t h[8], const uint8_t b[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)b[i*4]<<24)|((uint32_t)b[i*4+1]<<16)|((uint32_t)b[i*4+2]<<8)|b[i*4+3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = aot_rotr32(w[i-15],7)^aot_rotr32(w[i-15],18)^(w[i-15]>>3);
        uint32_t s1 = aot_rotr32(w[i-2],17)^aot_rotr32(w[i-2],19)^(w[i-2]>>10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=h[0],bb=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = aot_rotr32(e,6)^aot_rotr32(e,11)^aot_rotr32(e,25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = hh + S1 + ch + g_sha256_k[i] + w[i];
        uint32_t S0 = aot_rotr32(a,2)^aot_rotr32(a,13)^aot_rotr32(a,22);
        uint32_t maj = (a & bb) ^ (a & c) ^ (bb & c);
        uint32_t t2 = S0 + maj;
        hh=g; g=f; f=e; e=d+t1; d=c; c=bb; bb=a; a=t1+t2;
    }
    h[0]+=a; h[1]+=bb; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
}

static void aot_sha256_4k(const uint8_t *page, uint8_t out[32]) {
    uint32_t h[8] = {0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u};
    for (int off = 0; off < 4096; off += 64) aot_sha256_block(h, page + off);
    uint8_t pad[64];
    __builtin_memset(pad, 0, sizeof(pad));
    pad[0] = 0x80u;
    pad[62] = 0x80u;
    aot_sha256_block(h, pad);
    for (int i = 0; i < 8; i++) {
        out[i*4+0]=(uint8_t)(h[i]>>24); out[i*4+1]=(uint8_t)(h[i]>>16);
        out[i*4+2]=(uint8_t)(h[i]>>8);  out[i*4+3]=(uint8_t)h[i];
    }
}

static int32_t aot_lookup_page_sha(const uint8_t sha[32]) {
    if (g_aot_page_count == 0) return -1;
    uint32_t h;
    __builtin_memcpy(&h, sha, 4);
    uint32_t mask = g_aot_page_hash_mask;
    uint32_t slot = h & mask;
    for (;;) {
        uint32_t val = g_aot_page_hash_buckets[slot];
        if (val == 0) return -1;
        uint32_t idx = val - 1u;
        const uint8_t *cand = g_aot_pages[idx].sha256;
        uint64_t a0,a1,a2,a3,b0,b1,b2,b3;
        __builtin_memcpy(&a0, sha+0, 8);  __builtin_memcpy(&b0, cand+0, 8);
        __builtin_memcpy(&a1, sha+8, 8);  __builtin_memcpy(&b1, cand+8, 8);
        __builtin_memcpy(&a2, sha+16, 8); __builtin_memcpy(&b2, cand+16, 8);
        __builtin_memcpy(&a3, sha+24, 8); __builtin_memcpy(&b3, cand+24, 8);
        if (((a0^b0)|(a1^b1)|(a2^b2)|(a3^b3)) == 0) return (int32_t)idx;
        slot = (slot + 1u) & mask;
    }
}

static int32_t aot_verify_frame(AotState *st, uint64_t frame, int *needs_mark_code) {
    uint64_t pg = frame >> 12;
    if (pg >= g_registry_pages || frame == st->ram_zero) return -1;
    uint32_t fg = __atomic_load_n(&g_frame_gen[pg], __ATOMIC_ACQUIRE);
    int32_t cached = __atomic_load_n(&g_frame_page_id[pg], __ATOMIC_ACQUIRE);
    if (cached != 0 && __atomic_load_n(&g_frame_page_gen[pg], __ATOMIC_ACQUIRE) == fg) {
        if (cached > 0 && !aot_is_code_frame(frame)) {
            aot_set_code_frame(frame);
            aot_record_code_frame_hash(st, frame);
            *needs_mark_code = 1;
        }
        return (cached > 0) ? (cached - 1) : -1;
    }
    uint8_t sha[32];
    aot_sha256_4k(((const uint8_t *)(uintptr_t)st->ram_origin) + frame, sha);
    int32_t idx = aot_lookup_page_sha(sha);
    __atomic_store_n(&g_frame_page_gen[pg], fg, __ATOMIC_RELEASE);
    __atomic_store_n(&g_frame_page_id[pg], (idx >= 0) ? (idx + 1) : -1, __ATOMIC_RELEASE);
    if (idx >= 0) {
        if (!aot_is_code_frame(frame)) {
            aot_set_code_frame(frame);
            aot_record_code_frame_hash(st, frame);
            *needs_mark_code = 1;
        }
        return idx;
    }
    return -1;
}

/* 2-way set-associative pc_cache helpers (both 32B ways fit in ONE 64B cache line!) */
static __forceinline uint32_t aot_pc_set_idx(uint64_t pc) {
    return ((((uint32_t)pc * 0x9e3779b1u) >> 17) & AOT_PC_SET_MASK) << 1;
}
static __forceinline int aot_pc_generation_matches(const AotPcCache *e) {
    if (e->entry_id < AOT_DYNJIT_RO_ENTRY_ID) return 1;
    uint32_t page = (uint32_t)e->frame_fg;
    return page < g_registry_pages &&
        (__atomic_load_n(&g_frame_gen[page], __ATOMIC_ACQUIRE) << 2) == ((uint32_t)(e->frame_fg >> 32) & ~3u);
}
static __forceinline const AotPcCache *aot_pc_lookup(const AotCtx *ctx, uint64_t pc) {
    uint32_t ge = (uint32_t)ctx->exec_gen;
    uint32_t gr = (uint32_t)ctx->ro_gen;
    const AotPcCache *c = &ctx->pc_cache[aot_pc_set_idx(pc)];
    if (__builtin_expect(c[0].pc == pc && (c[0].entry_id == AOT_DYNJIT_RO_ENTRY_ID ? c[0].gen == gr : c[0].gen == ge) && aot_pc_generation_matches(&c[0]), 1)) return &c[0];
    if (__builtin_expect(c[1].pc == pc && (c[1].entry_id == AOT_DYNJIT_RO_ENTRY_ID ? c[1].gen == gr : c[1].gen == ge) && aot_pc_generation_matches(&c[1]), 1)) return &c[1];
    return NULL;
}
static __forceinline int aot_pc_ent_valid(const AotPcCache *e, uint32_t ge, uint32_t gr) {
    return (e->entry_id == AOT_DYNJIT_RO_ENTRY_ID) ? (e->gen == gr) : (e->gen == ge);
}
static __forceinline void aot_pc_put_ex(AotCtx *ctx, uint64_t pc, uint64_t base_va, AotFunc fn, uint32_t entry_id, uint32_t g) {
    uint32_t ge = (uint32_t)ctx->exec_gen, gr = (uint32_t)ctx->ro_gen;
    AotPcCache *c = &ctx->pc_cache[aot_pc_set_idx(pc)];
    if (c[0].pc == pc || !aot_pc_ent_valid(&c[0], ge, gr)) {
        c[0].pc = pc; c[0].base_va = base_va; c[0].fn = fn; c[0].gen = g; c[0].entry_id = entry_id;
    } else if (c[1].pc == pc || !aot_pc_ent_valid(&c[1], ge, gr)) {
        c[1].pc = pc; c[1].base_va = base_va; c[1].fn = fn; c[1].gen = g; c[1].entry_id = entry_id;
    } else {
        c[1] = c[0];
        c[0].pc = pc; c[0].base_va = base_va; c[0].fn = fn; c[0].gen = g; c[0].entry_id = entry_id;
    }
}
static __forceinline void aot_pc_put(AotCtx *ctx, uint64_t pc, uint64_t base_va, AotFunc fn, uint32_t entry_id) {
    aot_pc_put_ex(ctx, pc, base_va, fn, entry_id, (uint32_t)ctx->exec_gen);
}
static __forceinline void aot_pc_put_dyn(AotCtx *ctx, uint64_t pc, void *code, uint64_t frame, uint32_t fg, uint8_t ro) {
    uint32_t ge = (uint32_t)ctx->exec_gen, gr = (uint32_t)ctx->ro_gen;
    uint32_t eid = ro ? AOT_DYNJIT_RO_ENTRY_ID : AOT_DYNJIT_ENTRY_ID;
    uint32_t g = ro ? gr : ge;
    uint64_t ffg = ((uint64_t)fg << 32) | (frame >> 12);
    uint64_t bva = (uint64_t)(uintptr_t)code;
    AotPcCache *c = &ctx->pc_cache[aot_pc_set_idx(pc)];
    if (c[0].pc == pc || !aot_pc_ent_valid(&c[0], ge, gr)) {
        c[0].pc = pc; c[0].base_va = bva; c[0].frame_fg = ffg; c[0].gen = g; c[0].entry_id = eid;
    } else if (c[1].pc == pc || !aot_pc_ent_valid(&c[1], ge, gr)) {
        c[1].pc = pc; c[1].base_va = bva; c[1].frame_fg = ffg; c[1].gen = g; c[1].entry_id = eid;
    } else {
        c[1] = c[0];
        c[0].pc = pc; c[0].base_va = bva; c[0].frame_fg = ffg; c[0].gen = g; c[0].entry_id = eid;
    }
}

/* Checked online native x86-64 DynJIT engine (handles V8 RWX JS & uncovered pages!) */
#include "aot_dynjit.h"
#include "aot_exec_hints.h"

static __forceinline AotFunc aot_pc_fn(const AotPcCache *c) {
    if (c->entry_id >= AOT_DYNJIT_RO_ENTRY_ID)
        return (c->base_va != 0ULL) ? aot_dynjit_run_trampoline : NULL;
    return c->fn;
}

static __attribute__((noinline)) int aot_dispatch_dynjit_or_fb(AotState *st, AotCtx *ctx, uint64_t pc, uint32_t page) {
    uint64_t frame = (uint64_t)page << 12;
    if (g_dyn_enabled && frame != st->ram_zero) {
        if (!aot_is_code_frame(frame)) {
            aot_set_code_frame(frame);
            aot_record_code_frame_hash(st, frame);
            aot_accept_code_mark(ctx);
        }
        void *code = aot_dynjit_get_or_compile(st, ctx, pc, frame);
        if (code != NULL) {
            uint32_t tidx = (uint32_t)((pc >> 12) & AOT_TLB_MASK);
            uint8_t is_ro = (ctx->exec_tag[tidx] == ((pc >> 12) | ctx->gen_shift) && ctx->exec_ro[tidx] != 0u) ? 1u : 0u;
            if (is_ro) aot_set_ro_code_frame(frame);
            uint32_t fg = dyn_make_fg((uint32_t)(frame >> 12), st->v3_active, is_ro);
            aot_pc_put_dyn(ctx, pc, code, frame, fg, is_ro);
            st->aot_entries++;
            AOT_MUSTTAIL return aot_dynjit_run_trampoline(st, ctx, (uint64_t)(uintptr_t)code, is_ro ? AOT_DYNJIT_RO_ENTRY_ID : AOT_DYNJIT_ENTRY_ID);
        }
    }
    aot_pc_put(ctx, pc, 0ULL, NULL, 0u);
    st->aot_fallbacks++;
    st->exit_code = AOT_EXIT_FALLBACK;
    return AOT_EXIT_FALLBACK;
}

static __attribute__((noinline)) int aot_dispatch_slow_tail(AotState *st, AotCtx *ctx, uint64_t pc, uint32_t unused) {
    (void)unused;
    st->rip = pc;
    uint64_t frame;
    if (!aot_translate_exec(st, ctx, pc, &frame)) {
        st->exit_code = AOT_EXIT_FAULT;
        return AOT_EXIT_FAULT;
    }
    if (g_aot_page_count == 0u) {
        AOT_MUSTTAIL return aot_dispatch_dynjit_or_fb(st, ctx, pc, (uint32_t)(frame >> 12));
    }
    int need_mark = 0;
    int32_t pidx = aot_verify_frame(st, frame, &need_mark);
    if (need_mark) aot_accept_code_mark(ctx);
    if (pidx < 0) {
        AOT_MUSTTAIL return aot_dispatch_dynjit_or_fb(st, ctx, pc, (uint32_t)(frame >> 12));
    }
    const AotPageDesc *pd = &g_aot_pages[pidx];
    uint64_t base_va = (pc & ~4095ULL) - (uint64_t)pd->page_vaddr_off;
    uint32_t mod_off = (uint32_t)(pc - base_va);

    /* Record this verified page for direct intra-module calls */
    uint32_t mid = pd->mod_id;
    if (mid < AOT_MAX_MODS) {
        if (ctx->mod_gen[mid] != ctx->exec_gen16) {
            ctx->mod_base[mid] = base_va;
            ctx->mod_gen[mid] = ctx->exec_gen16;
        }
        if (ctx->mod_base[mid] == base_va && (uint32_t)pidx < AOT_MAX_COMPILED_PAGES)
            ctx->page_ok_gen[pidx] = ctx->exec_gen16;
    }

    uint32_t lo = pd->entry_start, hi = pd->entry_start + pd->entry_count;
    const AotEntryDesc *found = NULL;
    while (lo < hi) {
        uint32_t mid_i = lo + ((hi - lo) >> 1);
        uint32_t fo = g_aot_entries[mid_i].func_off;
        if (fo == mod_off) { found = &g_aot_entries[mid_i]; break; }
        if (fo < mod_off) lo = mid_i + 1u; else hi = mid_i;
    }
    if (!found) {
        AOT_MUSTTAIL return aot_dispatch_dynjit_or_fb(st, ctx, pc, (uint32_t)(frame >> 12));
    }
    for (uint32_t sp = found->page_span_lo; sp <= found->page_span_hi; sp++) {
        if ((int32_t)sp == pidx) continue;
        uint64_t sp_va = base_va + (uint64_t)g_aot_pages[sp].page_vaddr_off;
        uint64_t sp_frame;
        if (!aot_translate_exec(st, ctx, sp_va, &sp_frame)) {
            st->aot_fallbacks++;
            st->exit_code = AOT_EXIT_FALLBACK;
            return AOT_EXIT_FALLBACK;
        }
        int sp_mark = 0;
        int32_t sp_idx = aot_verify_frame(st, sp_frame, &sp_mark);
        if (sp_mark) aot_accept_code_mark(ctx);
        if ((uint32_t)sp_idx != sp) {
            st->aot_fallbacks++;
            st->exit_code = AOT_EXIT_FALLBACK;
            return AOT_EXIT_FALLBACK;
        }
        if (mid < AOT_MAX_MODS && ctx->mod_base[mid] == base_va && sp < AOT_MAX_COMPILED_PAGES)
            ctx->page_ok_gen[sp] = ctx->exec_gen16;
    }
    aot_pc_put(ctx, pc, base_va, found->fn, found->entry_id);
    st->aot_entries++;
    AOT_MUSTTAIL return found->fn(st, ctx, base_va, found->entry_id);
}

int aot_call_ind_dispatch(AotState *st, AotCtx *ctx, uint64_t target_pc, uint32_t unused) {
    (void)unused;
    const AotPcCache *c = aot_pc_lookup(ctx, target_pc);
    if (__builtin_expect(c != NULL, 1)) {
        AotFunc fn = aot_pc_fn(c);
        if (__builtin_expect(fn != NULL, 1)) {
            if (__builtin_expect(ctx->call_depth < AOT_MAX_CALL_DEPTH, 1)) {
                uint64_t bv = c->base_va;
                uint32_t eid = c->entry_id;
                st->rip = target_pc;
                st->aot_entries++;
                ctx->call_depth++;
                int rc = fn(st, ctx, bv, eid);
                ctx->call_depth--;
                return rc;
            }
            st->rip = target_pc;
            return AOT_CONT;
        }
        st->rip = target_pc;
        st->aot_fallbacks++;
        return AOT_EXIT_FALLBACK;
    }
    if (__builtin_expect(ctx->call_depth < AOT_MAX_CALL_DEPTH, 1)) {
        ctx->call_depth++;
        int rc = aot_dispatch_slow_tail(st, ctx, target_pc, 0u);
        ctx->call_depth--;
        return rc;
    }
    st->rip = target_pc;
    return AOT_CONT;
}

int aot_jmp_ind_dispatch(AotState *st, AotCtx *ctx, uint64_t target_pc, uint32_t unused) {
    (void)unused;
    const AotPcCache *c = aot_pc_lookup(ctx, target_pc);
    if (__builtin_expect(c != NULL, 1)) {
        AotFunc fn = aot_pc_fn(c);
        if (__builtin_expect(fn != NULL, 1)) {
            st->rip = target_pc;
            st->aot_entries++;
            AOT_MUSTTAIL return fn(st, ctx, c->base_va, c->entry_id);
        }
        st->rip = target_pc;
        st->aot_fallbacks++;
        return AOT_EXIT_FALLBACK;
    }
    AOT_MUSTTAIL return aot_dispatch_slow_tail(st, ctx, target_pc, 0u);
}

/* Checked hardware-atomic RMW helpers (SMP-safe with Linux kernel futexes) */
int aot_cmpxchg_mem(AotState *st, AotCtx *ctx, uint64_t va, int w, uint64_t *rax_io, uint64_t src, uint32_t *fl) {
    if (!aot_probe_write(st, ctx, va, w)) return AOT_WR_FAULT;
    uint64_t old = 0;
    if ((va & 4095u) + (uint32_t)w <= 4096u) {
        uint64_t p;
        if (!aot_translate_write(st, ctx, va, &p)) return AOT_WR_FAULT;
        uint8_t *ptr = ((uint8_t *)(uintptr_t)st->ram_origin) + p;
        if (w == 8 && (p & 7u) == 0) {
            uint64_t exp = *rax_io;
            int eq = __atomic_compare_exchange_n((uint64_t *)ptr, &exp, src, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
            old = exp; aot_sub64_f(*rax_io, old, fl); if (!eq) *rax_io = old;
        } else if (w == 4 && (p & 3u) == 0) {
            uint32_t exp = (uint32_t)*rax_io;
            int eq = __atomic_compare_exchange_n((uint32_t *)ptr, &exp, (uint32_t)src, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
            old = exp; aot_sub32_f((uint32_t)*rax_io, (uint32_t)old, fl); if (!eq) *rax_io = (uint32_t)old;
        } else if (w == 2 && (p & 1u) == 0) {
            uint16_t exp = (uint16_t)*rax_io;
            int eq = __atomic_compare_exchange_n((uint16_t *)ptr, &exp, (uint16_t)src, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
            old = exp; aot_sub16_f((uint16_t)*rax_io, (uint16_t)old, fl); if (!eq) *rax_io = (*rax_io & ~0xffffULL) | (uint16_t)old;
        } else if (w == 1) {
            uint8_t exp = (uint8_t)*rax_io;
            int eq = __atomic_compare_exchange_n((uint8_t *)ptr, &exp, (uint8_t)src, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
            old = exp; aot_sub8_f((uint8_t)*rax_io, (uint8_t)old, fl); if (!eq) *rax_io = (*rax_io & ~0xffULL) | (uint8_t)old;
        } else goto slow_cx;
        return aot_write_commit_smc(st, ctx, p & ~4095ULL);
    }
slow_cx:
    if (!aot_read_slow(st, ctx, va, w, &old)) return AOT_WR_FAULT;
    uint64_t mask = (w == 8) ? ~0ULL : ((1ULL << (w * 8)) - 1ULL);
    uint64_t a = *rax_io & mask;
    if (w == 8) aot_sub64_f(a, old, fl);
    else if (w == 4) aot_sub32_f((uint32_t)a, (uint32_t)old, fl);
    else if (w == 2) aot_sub16_f((uint16_t)a, (uint16_t)old, fl);
    else aot_sub8_f((uint8_t)a, (uint8_t)old, fl);
    if (a == old) return aot_write_slow(st, ctx, va, w, src);
    int stw = aot_write_slow(st, ctx, va, w, old);
    if (w == 4) *rax_io = (uint32_t)old;
    else if (w < 4) *rax_io = (*rax_io & ~mask) | old;
    else *rax_io = old;
    return stw;
}

int aot_xadd_mem(AotState *st, AotCtx *ctx, uint64_t va, int w, uint64_t *src_io, uint32_t *fl) {
    if (!aot_probe_write(st, ctx, va, w)) return AOT_WR_FAULT;
    uint64_t add = *src_io, old = 0;
    if ((va & 4095u) + (uint32_t)w <= 4096u) {
        uint64_t p;
        if (!aot_translate_write(st, ctx, va, &p)) return AOT_WR_FAULT;
        uint8_t *ptr = ((uint8_t *)(uintptr_t)st->ram_origin) + p;
        if (w == 8 && (p & 7u) == 0) { old = __atomic_fetch_add((uint64_t *)ptr, add, __ATOMIC_SEQ_CST); aot_add64_f(old, add, fl); *src_io = old; }
        else if (w == 4 && (p & 3u) == 0) { old = __atomic_fetch_add((uint32_t *)ptr, (uint32_t)add, __ATOMIC_SEQ_CST); aot_add32_f((uint32_t)old, (uint32_t)add, fl); *src_io = (uint32_t)old; }
        else if (w == 2 && (p & 1u) == 0) { old = __atomic_fetch_add((uint16_t *)ptr, (uint16_t)add, __ATOMIC_SEQ_CST); aot_add16_f((uint16_t)old, (uint16_t)add, fl); *src_io = (*src_io & ~0xffffULL) | (uint16_t)old; }
        else if (w == 1) { old = __atomic_fetch_add((uint8_t *)ptr, (uint8_t)add, __ATOMIC_SEQ_CST); aot_add8_f((uint8_t)old, (uint8_t)add, fl); *src_io = (*src_io & ~0xffULL) | (uint8_t)old; }
        else goto fallback_xadd;
        return aot_write_commit_smc(st, ctx, p & ~4095ULL);
    }
fallback_xadd:
    if (!aot_read_slow(st, ctx, va, w, &old)) return AOT_WR_FAULT;
    uint64_t res = (w == 8) ? aot_add64_f(old, add, fl) : (w == 4) ? aot_add32_f((uint32_t)old, (uint32_t)add, fl) : (w == 2) ? aot_add16_f((uint16_t)old, (uint16_t)add, fl) : aot_add8_f((uint8_t)old, (uint8_t)add, fl);
    int stw = aot_write_slow(st, ctx, va, w, res);
    if (stw == AOT_WR_FAULT) return AOT_WR_FAULT;
    if (w == 8) *src_io = old;
    else if (w == 4) *src_io = (uint32_t)old;
    else if (w == 2) *src_io = (*src_io & ~0xffffULL) | (uint16_t)old;
    else *src_io = (*src_io & ~0xffULL) | (uint8_t)old;
    return stw;
}

int aot_xchg_mem(AotState *st, AotCtx *ctx, uint64_t va, int w, uint64_t *reg_io) {
    if (!aot_probe_write(st, ctx, va, w)) return AOT_WR_FAULT;
    uint64_t val = *reg_io, old = 0;
    if ((va & 4095u) + (uint32_t)w <= 4096u) {
        uint64_t p;
        if (!aot_translate_write(st, ctx, va, &p)) return AOT_WR_FAULT;
        uint8_t *ptr = ((uint8_t *)(uintptr_t)st->ram_origin) + p;
        if (w == 8 && (p & 7u) == 0) { old = __atomic_exchange_n((uint64_t *)ptr, val, __ATOMIC_SEQ_CST); *reg_io = old; }
        else if (w == 4 && (p & 3u) == 0) { old = __atomic_exchange_n((uint32_t *)ptr, (uint32_t)val, __ATOMIC_SEQ_CST); *reg_io = (uint32_t)old; }
        else if (w == 2 && (p & 1u) == 0) { old = __atomic_exchange_n((uint16_t *)ptr, (uint16_t)val, __ATOMIC_SEQ_CST); *reg_io = (*reg_io & ~0xffffULL) | (uint16_t)old; }
        else if (w == 1) { old = __atomic_exchange_n((uint8_t *)ptr, (uint8_t)val, __ATOMIC_SEQ_CST); *reg_io = (*reg_io & ~0xffULL) | (uint8_t)old; }
        else goto fallback_xchg;
        return aot_write_commit_smc(st, ctx, p & ~4095ULL);
    }
fallback_xchg:
    if (!aot_read_slow(st, ctx, va, w, &old)) return AOT_WR_FAULT;
    int stw = aot_write_slow(st, ctx, va, w, val);
    if (stw == AOT_WR_FAULT) return AOT_WR_FAULT;
    if (w == 8) *reg_io = old;
    else if (w == 4) *reg_io = (uint32_t)old;
    else if (w == 2) *reg_io = (*reg_io & ~0xffffULL) | (uint16_t)old;
    else *reg_io = (*reg_io & ~0xffULL) | (uint8_t)old;
    return stw;
}

/* op: 0=ADD,1=OR,4=AND,5=SUB,6=XOR,8=INC,9=DEC,12=BTS,13=BTR,14=BTC */
static inline uint64_t aot_rmw_apply(uint32_t op, uint64_t cur, uint64_t arg) {
    switch (op) {
        case 0u: return cur + arg; case 1u: return cur | arg; case 4u: return cur & arg;
        case 5u: return cur - arg; case 6u: return cur ^ arg;
        case 8u: return cur + 1ULL; case 9u: return cur - 1ULL;
        case 12u: return cur | arg; case 13u: return cur & ~arg; case 14u: return cur ^ arg;
        default: return cur;
    }
}

static void aot_rmw_flags(uint32_t op, int w, uint64_t old, uint64_t arg, uint32_t *fl) {
    if (op >= 12u) {
        uint32_t bit = (uint32_t)__builtin_ctzll(arg);
        *fl = (*fl & ~RFL_CF) | (uint32_t)((old >> bit) & 1ULL);
        return;
    }
    if (op == 8u || op == 9u) { (void)aot_incdec_f(op == 9u, w, old, fl); return; }
    if (op == 0u) {
        if (w == 8) aot_add64_f(old, arg, fl); else if (w == 4) aot_add32_f((uint32_t)old, (uint32_t)arg, fl);
        else if (w == 2) aot_add16_f((uint16_t)old, (uint16_t)arg, fl); else aot_add8_f((uint8_t)old, (uint8_t)arg, fl);
    } else if (op == 5u) {
        if (w == 8) aot_sub64_f(old, arg, fl); else if (w == 4) aot_sub32_f((uint32_t)old, (uint32_t)arg, fl);
        else if (w == 2) aot_sub16_f((uint16_t)old, (uint16_t)arg, fl); else aot_sub8_f((uint8_t)old, (uint8_t)arg, fl);
    } else {
        uint64_t r = aot_rmw_apply(op, old, arg);
        if (w == 8) aot_logic64_f(r, fl); else if (w == 4) aot_logic32_f((uint32_t)r, fl);
        else if (w == 2) aot_logic16_f((uint16_t)r, fl); else aot_logic8_f((uint8_t)r, fl);
    }
}

int aot_lock_rmw_mem(AotState *st, AotCtx *ctx, uint64_t va, int w, uint32_t op, uint64_t arg, uint32_t *fl) {
    if (!aot_probe_write(st, ctx, va, w)) return AOT_WR_FAULT;
    uint64_t old = 0;
    if ((va & 4095u) + (uint32_t)w <= 4096u) {
        uint64_t p;
        if (!aot_translate_write(st, ctx, va, &p)) return AOT_WR_FAULT;
        uint8_t *ptr = ((uint8_t *)(uintptr_t)st->ram_origin) + p;
        if (w == 8 && (p & 7u) == 0) {
            uint64_t cur = __atomic_load_n((uint64_t *)ptr, __ATOMIC_RELAXED);
            while (!__atomic_compare_exchange_n((uint64_t *)ptr, &cur, aot_rmw_apply(op, cur, arg), 1, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED)) {}
            old = cur;
        } else if (w == 4 && (p & 3u) == 0) {
            uint32_t cur = __atomic_load_n((uint32_t *)ptr, __ATOMIC_RELAXED);
            while (!__atomic_compare_exchange_n((uint32_t *)ptr, &cur, (uint32_t)aot_rmw_apply(op, cur, arg), 1, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED)) {}
            old = cur;
        } else if (w == 2 && (p & 1u) == 0) {
            uint16_t cur = __atomic_load_n((uint16_t *)ptr, __ATOMIC_RELAXED);
            while (!__atomic_compare_exchange_n((uint16_t *)ptr, &cur, (uint16_t)aot_rmw_apply(op, cur, arg), 1, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED)) {}
            old = cur;
        } else if (w == 1) {
            uint8_t cur = __atomic_load_n((uint8_t *)ptr, __ATOMIC_RELAXED);
            while (!__atomic_compare_exchange_n((uint8_t *)ptr, &cur, (uint8_t)aot_rmw_apply(op, cur, arg), 1, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED)) {}
            old = cur;
        } else goto slow_rmw;
        aot_rmw_flags(op, w, old, arg, fl);
        return aot_write_commit_smc(st, ctx, p & ~4095ULL);
    }
slow_rmw:
    if (!aot_read_slow(st, ctx, va, w, &old)) return AOT_WR_FAULT;
    uint64_t nv = aot_rmw_apply(op, old, arg);
    aot_rmw_flags(op, w, old, arg, fl);
    return aot_write_slow(st, ctx, va, w, nv);
}

static inline void aot_fast_memcpy(uint8_t *dst, const uint8_t *src, size_t n) {
#if defined(__AVX2__)
    while (n >= 32u) {
        _mm256_storeu_si256((__m256i *)dst, _mm256_loadu_si256((const __m256i *)src));
        dst += 32; src += 32; n -= 32;
    }
#endif
    while (n >= 8u) {
        uint64_t v; __builtin_memcpy(&v, src, 8); __builtin_memcpy(dst, &v, 8);
        dst += 8; src += 8; n -= 8;
    }
    while (n--) *dst++ = *src++;
}

static inline void aot_fast_memset(uint8_t *dst, uint8_t val, size_t n) {
#if defined(__AVX2__)
    if (n >= 32u) {
        __m256i v = _mm256_set1_epi8((char)val);
        while (n >= 32u) { _mm256_storeu_si256((__m256i *)dst, v); dst += 32; n -= 32; }
    }
#endif
    if (n >= 8u) {
        uint64_t q = (uint64_t)val * 0x0101010101010101ULL;
        while (n >= 8u) { __builtin_memcpy(dst, &q, 8); dst += 8; n -= 8; }
    }
    while (n--) *dst++ = val;
}

/* Fast page-chunked checked REP MOVS / REP STOS (all widths w=1/2/4/8; matches Engine.cs StringMove) */
int aot_rep_movs(AotState *st, AotCtx *ctx, int w, uint64_t *rdi, uint64_t *rsi, uint64_t *rcx, uint32_t fl, uint64_t max_steps, uint64_t *done_out) {
    uint64_t cnt = *rcx;
    *done_out = 0;
    if (cnt == 0) return AOT_CONT;
    int df = (fl & RFL_DF) != 0;
    uint64_t step = df ? (0ULL - (uint64_t)w) : (uint64_t)w;
    uint64_t done = 0;
    uint64_t lim = max_steps > 0 ? max_steps : 1ULL;
    if (!df) {
        while (cnt > 0 && done < lim) {
            uint64_t s = *rsi, d = *rdi;
            uint32_t s_rem = 4096u - (uint32_t)(s & 4095u);
            uint32_t d_rem = 4096u - (uint32_t)(d & 4095u);
            uint32_t rem_b = (s_rem < d_rem) ? s_rem : d_rem;
            uint64_t chunk = (w == 1) ? (uint64_t)rem_b : (uint64_t)(rem_b / (uint32_t)w);
            if (chunk == 0) {
                uint64_t v = 0;
                if (!aot_read_slow(st, ctx, s, w, &v)) { *done_out = done; return AOT_EXIT_FAULT; }
                int wr = aot_write_slow(st, ctx, d, w, v);
                if (wr == AOT_WR_FAULT) { *done_out = done; return AOT_EXIT_FAULT; }
                *rsi = s + (uint64_t)w; *rdi = d + (uint64_t)w; cnt--; *rcx = cnt; done++;
                if (wr == AOT_WR_SMC) { *done_out = done; return AOT_EXIT_SMC; }
                continue;
            }
            if (chunk > cnt) chunk = cnt;
            uint64_t b_rem = lim - done;
            if (chunk > b_rem) chunk = b_rem;
            uint64_t sp, dp;
            if (!aot_translate_read(st, ctx, s, &sp)) { *done_out = done; return AOT_EXIT_FAULT; }
            if (!aot_translate_write(st, ctx, d, &dp)) { *done_out = done; return AOT_EXIT_FAULT; }
            uint8_t *ram = (uint8_t *)(uintptr_t)st->ram_origin;
            const uint8_t *src_p = ((sp & ~4095ULL) == st->ram_zero) ? (g_aot_zero_page + (sp & 4095u)) : (ram + sp);
            uint8_t *dst_p = ram + dp;
            size_t bytes = (size_t)(chunk * (uint64_t)w);
            if (src_p < dst_p && (size_t)(dst_p - src_p) < bytes) {
                if (w == 1) {
                    for (uint64_t i = 0; i < chunk; i++) {
                        dst_p[i] = src_p[i];
                        __asm__ volatile("" ::: "memory");
                    }
                } else if (w == 2) {
                    for (uint64_t i = 0; i < chunk; i++) {
                        uint16_t tmp;
                        __builtin_memcpy(&tmp, src_p + i * 2u, 2);
                        __builtin_memcpy(dst_p + i * 2u, &tmp, 2);
                        __asm__ volatile("" ::: "memory");
                    }
                } else if (w == 4) {
                    for (uint64_t i = 0; i < chunk; i++) {
                        uint32_t tmp;
                        __builtin_memcpy(&tmp, src_p + i * 4u, 4);
                        __builtin_memcpy(dst_p + i * 4u, &tmp, 4);
                        __asm__ volatile("" ::: "memory");
                    }
                } else {
                    for (uint64_t i = 0; i < chunk; i++) {
                        uint64_t tmp;
                        __builtin_memcpy(&tmp, src_p + i * 8u, 8);
                        __builtin_memcpy(dst_p + i * 8u, &tmp, 8);
                        __asm__ volatile("" ::: "memory");
                    }
                }
            } else {
                aot_fast_memcpy(dst_p, src_p, bytes);
            }
            *rsi = s + (uint64_t)bytes; *rdi = d + (uint64_t)bytes; cnt -= chunk; *rcx = cnt; done += chunk;
            if (aot_write_commit_smc(st, ctx, dp & ~4095ULL) == AOT_WR_SMC) {
                *done_out = done;
                return AOT_EXIT_SMC;
            }
        }
        *done_out = done;
        return (cnt == 0) ? AOT_CONT : AOT_EXIT_BUDGET;
    }
    while (cnt > 0 && done < lim) {
        uint64_t v = 0;
        if (!aot_read_slow(st, ctx, *rsi, w, &v)) { *done_out = done; return AOT_EXIT_FAULT; }
        int wr = aot_write_slow(st, ctx, *rdi, w, v);
        if (wr == AOT_WR_FAULT) { *done_out = done; return AOT_EXIT_FAULT; }
        *rsi += step; *rdi += step; cnt--; *rcx = cnt; done++;
        if (wr == AOT_WR_SMC) { *done_out = done; return AOT_EXIT_SMC; }
    }
    *done_out = done;
    return (cnt == 0) ? AOT_CONT : AOT_EXIT_BUDGET;
}

int aot_rep_stos(AotState *st, AotCtx *ctx, int w, uint64_t *rdi, uint64_t rax, uint64_t *rcx, uint32_t fl, uint64_t max_steps, uint64_t *done_out) {
    uint64_t cnt = *rcx;
    *done_out = 0;
    if (cnt == 0) return AOT_CONT;
    int df = (fl & RFL_DF) != 0;
    uint64_t step = df ? (0ULL - (uint64_t)w) : (uint64_t)w;
    uint64_t done = 0;
    uint64_t lim = max_steps > 0 ? max_steps : 1ULL;
    if (!df) {
        while (cnt > 0 && done < lim) {
            uint64_t d = *rdi;
            uint32_t d_rem = 4096u - (uint32_t)(d & 4095u);
            uint64_t chunk = (w == 1) ? (uint64_t)d_rem : (uint64_t)(d_rem / (uint32_t)w);
            if (chunk == 0) {
                int wr = aot_write_slow(st, ctx, d, w, rax);
                if (wr == AOT_WR_FAULT) { *done_out = done; return AOT_EXIT_FAULT; }
                *rdi = d + (uint64_t)w; cnt--; *rcx = cnt; done++;
                if (wr == AOT_WR_SMC) { *done_out = done; return AOT_EXIT_SMC; }
                continue;
            }
            if (chunk > cnt) chunk = cnt;
            uint64_t b_rem = lim - done;
            if (chunk > b_rem) chunk = b_rem;
            uint64_t dp;
            if (!aot_translate_write(st, ctx, d, &dp)) { *done_out = done; return AOT_EXIT_FAULT; }
            uint8_t *dst_p = ((uint8_t *)(uintptr_t)st->ram_origin) + dp;
            if (w == 1) {
                aot_fast_memset(dst_p, (uint8_t)rax, (size_t)chunk);
            } else if (w == 8) {
                size_t rem = (size_t)chunk;
#if defined(__AVX2__)
                if (rem >= 4u) {
                    __m256i v = _mm256_set1_epi64x((long long)rax);
                    while (rem >= 4u) { _mm256_storeu_si256((__m256i *)dst_p, v); dst_p += 32; rem -= 4u; }
                }
#endif
                while (rem--) { __builtin_memcpy(dst_p, &rax, 8); dst_p += 8; }
            } else if (w == 4) {
                uint32_t v32 = (uint32_t)rax;
                size_t rem = (size_t)chunk;
#if defined(__AVX2__)
                if (rem >= 8u) {
                    __m256i v = _mm256_set1_epi32((int)v32);
                    while (rem >= 8u) { _mm256_storeu_si256((__m256i *)dst_p, v); dst_p += 32; rem -= 8u; }
                }
#endif
                while (rem--) { __builtin_memcpy(dst_p, &v32, 4); dst_p += 4; }
            } else {
                uint16_t v16 = (uint16_t)rax;
                for (uint64_t i = 0; i < chunk; i++) __builtin_memcpy(dst_p + i * 2u, &v16, 2);
            }
            *rdi = d + chunk * (uint64_t)w; cnt -= chunk; *rcx = cnt; done += chunk;
            if (aot_write_commit_smc(st, ctx, dp & ~4095ULL) == AOT_WR_SMC) {
                *done_out = done;
                return AOT_EXIT_SMC;
            }
        }
        *done_out = done;
        return (cnt == 0) ? AOT_CONT : AOT_EXIT_BUDGET;
    }
    while (cnt > 0 && done < lim) {
        int wr = aot_write_slow(st, ctx, *rdi, w, rax);
        if (wr == AOT_WR_FAULT) { *done_out = done; return AOT_EXIT_FAULT; }
        *rdi += step; cnt--; *rcx = cnt; done++;
        if (wr == AOT_WR_SMC) { *done_out = done; return AOT_EXIT_SMC; }
    }
    *done_out = done;
    return (cnt == 0) ? AOT_CONT : AOT_EXIT_BUDGET;
}

/* Exact SHA-NI architectural implementation (0=SHA1NEXTE,1=SHA1MSG1,2=SHA1MSG2,3=SHA256RNDS2,4=SHA256MSG1,5=SHA256MSG2,6=SHA1RNDS4) */
int aot_sha_op(AotState *st, AotCtx *ctx, int kind, int dst, int src, uint8_t imm, uint64_t ea, int is_mem) {
    uint32_t d[4], s[4], res[4];
    __builtin_memcpy(d, &st->xmm[dst][0], 16);
    if (is_mem) {
        if ((ea & 15u) != 0) { st->fault_va = ea; st->fault_access = 0; st->misaligned = 1; return AOT_EXIT_ALIGN; }
        __m128i mv;
        if (!aot_read16v(st, ctx, ea, &mv)) return AOT_EXIT_FAULT;
        __builtin_memcpy(s, &mv, 16);
    } else {
        __builtin_memcpy(s, &st->xmm[src][0], 16);
    }
    switch (kind) {
        case 0: { /* SHA1NEXTE */
            uint32_t e = aot_rotl32(d[3], 30);
            res[0] = s[0]; res[1] = s[1]; res[2] = s[2]; res[3] = s[3] + e;
            break;
        }
        case 1: { /* SHA1MSG1 */
            res[0] = d[0] ^ s[2]; res[1] = d[1] ^ s[3]; res[2] = d[2] ^ d[0]; res[3] = d[3] ^ d[1];
            break;
        }
        case 2: { /* SHA1MSG2 */
            uint32_t w16 = aot_rotl32(d[3] ^ s[2], 1);
            uint32_t w17 = aot_rotl32(d[2] ^ s[1], 1);
            uint32_t w18 = aot_rotl32(d[1] ^ s[0], 1);
            uint32_t w19 = aot_rotl32(d[0] ^ w16, 1);
            res[0] = w19; res[1] = w18; res[2] = w17; res[3] = w16;
            break;
        }
        case 3: { /* SHA256RNDS2 (implicit XMM0[63:0]) */
            uint32_t x0[4]; __builtin_memcpy(x0, &st->xmm[0][0], 16);
            uint32_t wk0 = x0[0], wk1 = x0[1];
            uint32_t a0=s[3], b0=s[2], e0=s[1], f0=s[0], c0=d[3], dd0=d[2], g0=d[1], h0=d[0];
            uint32_t s1_0 = aot_rotr32(e0,6)^aot_rotr32(e0,11)^aot_rotr32(e0,25);
            uint32_t s0_0 = aot_rotr32(a0,2)^aot_rotr32(a0,13)^aot_rotr32(a0,22);
            uint32_t t1 = ((e0 & f0) ^ (~e0 & g0)) + s1_0 + wk0 + h0;
            uint32_t a1 = t1 + ((a0 & b0) ^ (a0 & c0) ^ (b0 & c0)) + s0_0;
            uint32_t b1 = a0, c1 = b0, d1 = c0, e1 = t1 + dd0, f1 = e0, g1 = f0, h1 = g0;
            uint32_t s1_1 = aot_rotr32(e1,6)^aot_rotr32(e1,11)^aot_rotr32(e1,25);
            uint32_t s0_1 = aot_rotr32(a1,2)^aot_rotr32(a1,13)^aot_rotr32(a1,22);
            uint32_t t2 = ((e1 & f1) ^ (~e1 & g1)) + s1_1 + wk1 + h1;
            uint32_t a2 = t2 + ((a1 & b1) ^ (a1 & c1) ^ (b1 & c1)) + s0_1;
            uint32_t b2 = a1, e2 = t2 + d1, f2 = e1;
            res[0] = f2; res[1] = e2; res[2] = b2; res[3] = a2;
            break;
        }
        case 4: { /* SHA256MSG1 */
            uint32_t sm0_1 = aot_rotr32(d[1],7)^aot_rotr32(d[1],18)^(d[1]>>3);
            uint32_t sm0_2 = aot_rotr32(d[2],7)^aot_rotr32(d[2],18)^(d[2]>>3);
            uint32_t sm0_3 = aot_rotr32(d[3],7)^aot_rotr32(d[3],18)^(d[3]>>3);
            uint32_t sm0_4 = aot_rotr32(s[0],7)^aot_rotr32(s[0],18)^(s[0]>>3);
            res[0] = d[0] + sm0_1; res[1] = d[1] + sm0_2; res[2] = d[2] + sm0_3; res[3] = d[3] + sm0_4;
            break;
        }
        case 5: { /* SHA256MSG2 */
            uint32_t w14 = s[2], w15 = s[3];
            uint32_t sm1_14 = aot_rotr32(w14,17)^aot_rotr32(w14,19)^(w14>>10);
            uint32_t sm1_15 = aot_rotr32(w15,17)^aot_rotr32(w15,19)^(w15>>10);
            uint32_t w16 = d[0] + sm1_14;
            uint32_t w17 = d[1] + sm1_15;
            uint32_t sm1_16 = aot_rotr32(w16,17)^aot_rotr32(w16,19)^(w16>>10);
            uint32_t sm1_17 = aot_rotr32(w17,17)^aot_rotr32(w17,19)^(w17>>10);
            uint32_t w18 = d[2] + sm1_16;
            uint32_t w19 = d[3] + sm1_17;
            res[0] = w16; res[1] = w17; res[2] = w18; res[3] = w19;
            break;
        }
        default: { /* 6: SHA1RNDS4 */
            int fn = imm & 3;
            uint32_t k = (fn == 0) ? 0x5A827999u : (fn == 1) ? 0x6ED9EBA1u : (fn == 2) ? 0x8F1BBCDCu : 0xCA62C1D6u;
            uint32_t a=d[3], bb=d[2], c=d[1], dd=d[0], e=0;
            for (int r = 0; r < 4; r++) {
                uint32_t f = (fn == 0) ? ((bb & c) ^ (~bb & dd)) : (fn == 2) ? ((bb & c) ^ (bb & dd) ^ (c & dd)) : (bb ^ c ^ dd);
                uint32_t na = f + aot_rotl32(a, 5) + s[3 - r] + k + e;
                e = dd; dd = c; c = aot_rotl32(bb, 30); bb = a; a = na;
            }
            res[0] = dd; res[1] = c; res[2] = bb; res[3] = a;
            break;
        }
    }
    __builtin_memcpy(&st->xmm[dst][0], res, 16);
    st->xmm_dirty |= 1u;
    return AOT_CONT;
}

/* Hardware AES-NI + PCLMULQDQ helper (0=AESIMC,1=AESENC,2=AESENCLAST,3=AESDEC,4=AESDECLAST,5=PCLMULQDQ) */
int aot_aes_op(AotState *st, AotCtx *ctx, int kind, int dst, int src, uint8_t imm, uint64_t ea, int is_mem) {
    __m128i a = aot_get_xmm(st, dst), b;
    if (is_mem) {
        if ((ea & 15u) != 0) { st->fault_va = ea; st->fault_access = 0; st->misaligned = 1; return AOT_EXIT_ALIGN; }
        if (!aot_read16v(st, ctx, ea, &b)) return AOT_EXIT_FAULT;
    } else {
        b = aot_get_xmm(st, src);
    }
    __m128i r;
    switch (kind) {
        case 0: r = _mm_aesimc_si128(b); break;
        case 1: r = _mm_aesenc_si128(a, b); break;
        case 2: r = _mm_aesenclast_si128(a, b); break;
        case 3: r = _mm_aesdec_si128(a, b); break;
        case 4: r = _mm_aesdeclast_si128(a, b); break;
        default: {
            int sel = (imm & 1) | ((imm >> 3) & 2);
            r = (sel == 0) ? _mm_clmulepi64_si128(a, b, 0x00)
              : (sel == 1) ? _mm_clmulepi64_si128(a, b, 0x01)
              : (sel == 2) ? _mm_clmulepi64_si128(a, b, 0x10)
                           : _mm_clmulepi64_si128(a, b, 0x11);
            break;
        }
    }
    aot_set_xmm_sse(st, dst, r);
    return AOT_CONT;
}

/* Freestanding 128-by-64 unsigned division (zero __udivti3/__divti3 CRT dependency) */
static int aot_udiv128_64(uint64_t hi, uint64_t lo, uint64_t d, uint64_t *q_out, uint64_t *r_out) {
    if (d == 0 || hi >= d) return 1;
    uint64_t q = 0, rem = hi;
    for (int i = 63; i >= 0; i--) {
        uint64_t carry = rem >> 63;
        rem = (rem << 1) | ((lo >> i) & 1ULL);
        if (carry || rem >= d) { rem -= d; q |= (1ULL << i); }
    }
    *q_out = q; *r_out = rem;
    return 0;
}

int aot_muldiv(int sub, int w, uint64_t *rax, uint64_t *rdx, uint64_t op, uint32_t *fl) {
    if (sub <= 5) {
        int sg = (sub == 5);
        int bits = w * 8;
        uint64_t mask = (w == 8) ? ~0ULL : ((1ULL << bits) - 1ULL);
        uint64_t a = *rax & mask, b = op & mask;
        __uint128_t prod;
        int ov;
        if (sg) {
            int64_t sa = (w == 8) ? (int64_t)a : (w == 4) ? (int64_t)(int32_t)a : (w == 2) ? (int64_t)(int16_t)a : (int64_t)(int8_t)a;
            int64_t sb = (w == 8) ? (int64_t)b : (w == 4) ? (int64_t)(int32_t)b : (w == 2) ? (int64_t)(int16_t)b : (int64_t)(int8_t)b;
            __int128 sp = (__int128)sa * (__int128)sb;
            prod = (__uint128_t)sp;
            uint64_t lo = (uint64_t)prod & mask;
            int64_t slo = (w == 8) ? (int64_t)lo : (w == 4) ? (int64_t)(int32_t)lo : (w == 2) ? (int64_t)(int16_t)lo : (int64_t)(int8_t)lo;
            ov = (sp != (__int128)slo);
        } else {
            prod = (__uint128_t)a * (__uint128_t)b;
            ov = ((uint64_t)(prod >> bits) & mask) != 0;
        }
        uint64_t lo = (uint64_t)prod & mask, hi = (uint64_t)(prod >> bits) & mask;
        if (w == 1) *rax = (*rax & ~0xffffULL) | (uint16_t)prod;
        else if (w == 2) { *rax = (*rax & ~0xffffULL) | lo; *rdx = (*rdx & ~0xffffULL) | hi; }
        else if (w == 4) { *rax = (uint32_t)lo; *rdx = (uint32_t)hi; }
        else { *rax = lo; *rdx = hi; }
        *fl = (*fl & ~(RFL_CF | RFL_OF)) | (ov ? (RFL_CF | RFL_OF) : 0u);
        return 0;
    }
    int sg = (sub == 7);
    int bits = w * 8;
    uint64_t mask = (w == 8) ? ~0ULL : ((1ULL << bits) - 1ULL);
    uint64_t d = op & mask;
    if (d == 0) return 1;
    uint64_t q = 0, rem = 0;
    if (w < 8) {
        uint64_t raw = (w == 1) ? (uint16_t)*rax : (((*rdx & mask) << bits) | (*rax & mask));
        if (sg) {
            int sh = 64 - 2 * bits;
            int64_t a = ((int64_t)(raw << sh)) >> sh;
            int64_t b = (w == 4) ? (int64_t)(int32_t)d : (w == 2) ? (int64_t)(int16_t)d : (int64_t)(int8_t)d;
            if (a == (-9223372036854775807LL - 1LL) && b == -1) return 1;
            int64_t v = a / b;
            int64_t bound = 1LL << (bits - 1);
            if (v < -bound || v >= bound) return 1;
            q = (uint64_t)v & mask;
            rem = (uint64_t)(a % b) & mask;
        } else {
            uint64_t v = raw / d;
            if (v > mask) return 1;
            q = v; rem = raw % d;
        }
    } else if (!sg) {
        if (aot_udiv128_64(*rdx, *rax, d, &q, &rem)) return 1;
    } else {
        uint64_t hi = *rdx, lo = *rax;
        int neg_a = (int)(hi >> 63), neg_b = (int)(d >> 63);
        if (neg_a) { lo = ~lo + 1ULL; hi = ~hi + (lo == 0 ? 1ULL : 0ULL); }
        uint64_t ud = neg_b ? (0ULL - d) : d;
        uint64_t uq = 0, ur = 0;
        if (aot_udiv128_64(hi, lo, ud, &uq, &ur)) return 1;
        int neg_q = neg_a ^ neg_b;
        if (neg_q) { if (uq > 0x8000000000000000ULL) return 1; q = 0ULL - uq; }
        else { if (uq >= 0x8000000000000000ULL) return 1; q = uq; }
        rem = neg_a ? (0ULL - ur) : ur;
    }
    if (w == 1) *rax = (*rax & ~0xffffULL) | (rem << 8) | q;
    else if (w == 2) { *rax = (*rax & ~0xffffULL) | q; *rdx = (*rdx & ~0xffffULL) | rem; }
    else if (w == 4) { *rax = (uint32_t)q; *rdx = (uint32_t)rem; }
    else { *rax = q; *rdx = rem; }
    return 0;
}

void aot_ucomi_f64(double a, double b, int quiet, uint32_t *fl, uint32_t *mxcsr, int *unmasked_xm) {
    uint64_t ba, bb; __builtin_memcpy(&ba, &a, 8); __builtin_memcpy(&bb, &b, 8);
    int nan_a = ((ba & 0x7ff0000000000000ULL) == 0x7ff0000000000000ULL) && ((ba & 0x000fffffffffffffULL) != 0);
    int nan_b = ((bb & 0x7ff0000000000000ULL) == 0x7ff0000000000000ULL) && ((bb & 0x000fffffffffffffULL) != 0);
    int snan = (nan_a && !(ba & 0x0008000000000000ULL)) || (nan_b && !(bb & 0x0008000000000000ULL));
    uint32_t exc = 0;
    if (nan_a || nan_b) { if (!quiet || snan) exc |= 1u; }
    else {
        int den_a = ((ba & 0x7ff0000000000000ULL) == 0) && ((ba & 0x000fffffffffffffULL) != 0);
        int den_b = ((bb & 0x7ff0000000000000ULL) == 0) && ((bb & 0x000fffffffffffffULL) != 0);
        if (den_a || den_b) exc |= 2u;
    }
    if (exc) {
        *mxcsr |= exc;
        if (exc & ~((*mxcsr >> 7) & 63u)) { *unmasked_xm = 1; return; }
    }
    uint32_t f = (nan_a || nan_b) ? (RFL_ZF | RFL_PF | RFL_CF) : (a == b) ? RFL_ZF : (a < b) ? RFL_CF : 0u;
    *fl = (*fl & ~RFL_ARITH) | f;
}

void aot_ucomi_f32(float a, float b, int quiet, uint32_t *fl, uint32_t *mxcsr, int *unmasked_xm) {
    uint32_t ba, bb; __builtin_memcpy(&ba, &a, 4); __builtin_memcpy(&bb, &b, 4);
    int nan_a = ((ba & 0x7f800000u) == 0x7f800000u) && ((ba & 0x007fffffu) != 0);
    int nan_b = ((bb & 0x7f800000u) == 0x7f800000u) && ((bb & 0x007fffffu) != 0);
    int snan = (nan_a && !(ba & 0x00400000u)) || (nan_b && !(bb & 0x00400000u));
    uint32_t exc = 0;
    if (nan_a || nan_b) { if (!quiet || snan) exc |= 1u; }
    else {
        int den_a = ((ba & 0x7f800000u) == 0) && ((ba & 0x007fffffu) != 0);
        int den_b = ((bb & 0x7f800000u) == 0) && ((bb & 0x007fffffu) != 0);
        if (den_a || den_b) exc |= 2u;
    }
    if (exc) {
        *mxcsr |= exc;
        if (exc & ~((*mxcsr >> 7) & 63u)) { *unmasked_xm = 1; return; }
    }
    uint32_t f = (nan_a || nan_b) ? (RFL_ZF | RFL_PF | RFL_CF) : (a == b) ? RFL_ZF : (a < b) ? RFL_CF : 0u;
    *fl = (*fl & ~RFL_ARITH) | f;
}

static int aot_peek_walk_frame(const AotState *st, const AotCtx *ctx, uint64_t va, uint64_t *out_frame) {
    const uint8_t *ram = (const uint8_t *)(uintptr_t)st->ram_origin;
    uint64_t first = st->ram_first, end = st->ram_end, zero = st->ram_zero;
    if ((va >> 48) != 0) return 0;
    uint64_t pmd_key = (va >> 21) | ctx->gen_shift;
    uint32_t pmd_idx = (uint32_t)(va >> 21) & AOT_PMD_MASK;
    if (__builtin_expect(ctx->pmd_tag[pmd_idx] == pmd_key, 1)) {
        uint64_t e;
        __builtin_memcpy(&e, ram + ctx->pmd_page[pmd_idx] + ((va >> 12) & 511u) * 8u, 8);
        if ((e & 1u) != 0 && (e & 14u) != 0) {
            uint64_t p = ((e >> 10) & 0xfffffffffffULL) << 12;
            if ((p >= first && p + 4096u <= end && (p & 4095u) == 0) || p == zero) {
                *out_frame = p;
                return 1;
            }
        }
        return 0;
    }
    uint64_t p = st->pgd;
    for (int shift = 39; shift >= 12; shift -= 9) {
        if (p < first || p > end - 4096u || (p & 4095u) != 0) return 0;
        uint64_t e;
        __builtin_memcpy(&e, ram + p + ((va >> shift) & 511u) * 8u, 8);
        if ((e & 1u) == 0) return 0;
        p = ((e >> 10) & 0xfffffffffffULL) << 12;
        if ((e & 14u) == 0) {
            if (shift == 12) return 0;
            continue;
        }
        if (shift != 12) return 0;
        if ((p >= first && p + 4096u <= end && (p & 4095u) == 0) || p == zero) {
            *out_frame = p;
            return 1;
        }
        return 0;
    }
    return 0;
}

/* Read-only code-frame overlap check for native fast-syscall bridge (zero fault side-effects). */
__declspec(dllexport) int chrix_aot_range_touches_code(AotState *st, uint64_t va, uint64_t len, int strict) {
    if (len == 0) return 0;
    if (len > 65536ULL || va > ~0ULL - len) return 1;
    AotCtx *ctx = aot_ctx(st);
    uint64_t end = (va + len - 1ULL) & ~4095ULL;
    for (uint64_t p = va & ~4095ULL; ; p += 4096ULL) {
        uint64_t pg = p >> 12;
        uint32_t idx = (uint32_t)pg & AOT_TLB_MASK;
        if (__builtin_expect(ctx->write_tlb[idx].tag == (pg | ctx->write_gen_shift), 1)) {
            if (p >= end) break;
            continue;
        }
        uint64_t frame = 0;
        if (ctx->read_tlb[idx].tag == (pg | ctx->gen_shift)) {
            frame = ctx->read_frame[idx];
        } else if (!aot_peek_walk_frame(st, ctx, p, &frame)) {
            if (strict) return 1;
            if (p >= end) break;
            continue;
        }
        if (aot_is_code_frame(frame)) return 1;
        if (p >= end) break;
    }
    return 0;
}

/* Exported DLL entrypoints called via normal P/Invoke from native/x64/Engine.Aot.cs */
__declspec(dllexport) uint32_t chrix_aot_abi_version(void) { return AOT_ABI_VERSION; }
__declspec(dllexport) uint32_t chrix_aot_page_count(void)  { return g_aot_page_count; }
__declspec(dllexport) uint32_t chrix_aot_entry_count(void) { return g_aot_entry_count; }
/* A standalone offline translator may run without enabling DynJIT. The
 * shim supplies the same Windows allocator in that configuration. */
static DynVAllocFn g_registry_alloc;
__declspec(dllexport) int chrix_aot_registry_allocator_v2(void *fn) {
    if (!fn || __atomic_load_n(&g_registry_state, __ATOMIC_ACQUIRE) != 0u) return 0;
    g_registry_alloc = (DynVAllocFn)(uintptr_t)fn;
    return 1;
}

/* One allocation per module. The worker owns the two pinned arrays it binds.
 * Standalone runners also get their bitmap and generations from this arena. */
static int aot_alloc_registry(uint32_t pages, int standalone) {
    DynVAllocFn alloc = g_registry_alloc ? g_registry_alloc : g_dyn_valloc;
    if (!alloc || !pages || pages > AOT_MAX_PAGES) return 0;
    const size_t n = (pages + 1u) & ~(size_t)1u;
    const size_t bitmap = ((n + 63u) / 64u) * sizeof(uint64_t);
    const size_t bytes = bitmap + n * (4u * sizeof(uint32_t) + 4u * sizeof(uint64_t))
                       + (standalone ? bitmap + n * sizeof(uint32_t) : 0u);
    uint8_t *p = (uint8_t *)alloc(NULL, bytes, DYN_MEM_COMMIT | DYN_MEM_RESERVE, DYN_PAGE_READWRITE);
    if (!p) return 0;
    g_ro_code_frame = (uint64_t *)p; p += bitmap;
    g_frame_hash_lo = (uint64_t *)p; p += 8u*n;
    g_frame_hash_hi = (uint64_t *)p; p += 8u*n;
    g_smc_pages = (uint64_t *)p; p += 8u*n;
    g_page_off_bloom = (uint64_t *)p; p += 8u*n;
    g_frame_page_id = (int32_t *)p; p += 4u*n;
    g_frame_page_gen = (uint32_t *)p; p += 4u*n;
    g_frame_hash_fg = (uint32_t *)p; p += 4u*n;
    g_frame_verified_epoch = (uint32_t *)p; p += 4u*n;
    if (standalone) {
        g_is_code_frame = (uint64_t *)p; p += bitmap;
        g_frame_gen = (uint32_t *)p;
    }
    g_registry_pages = pages;
    return 1;
}

/* One registry for the lifetime of a worker DLL. Native traces capture frame_gen
 * addresses. Never rebind them after the first walk, compile or execution. */
__declspec(dllexport) int chrix_aot_bind_frame_registry_v1(volatile uint64_t *bits,
        volatile uint32_t *generations, volatile uint32_t *epochs, uint32_t pages) {
    if (!bits || !generations || !epochs || !pages || pages > AOT_MAX_PAGES ||
        ((uintptr_t)bits & 7u) || ((uintptr_t)generations & 3u) || ((uintptr_t)epochs & 3u)) return 0;
    uint32_t state = 0u;
    if (!__atomic_compare_exchange_n(&g_registry_state, &state, 1u, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return state == 2u && bits == g_is_code_frame && generations == g_frame_gen &&
               epochs == g_frame_epochs && pages == g_registry_pages;
    if (!aot_alloc_registry(pages, 0)) {
        __atomic_store_n(&g_registry_state, 0u, __ATOMIC_RELEASE);
        return 0;
    }
    g_is_code_frame = bits;
    g_frame_gen = generations;
    g_frame_epochs = epochs;
    __atomic_store_n(&g_registry_state, 2u, __ATOMIC_RELEASE);
    return 1;
}

/* Standalone reference runners use the DLL's default arrays. A first use of
 * those arrays prevents a later bind from changing a compiled trace's base. */
static __forceinline int aot_registry_ready(void) {
    uint32_t state = __atomic_load_n(&g_registry_state, __ATOMIC_ACQUIRE);
    if (__builtin_expect(state == 0u, 0) &&
        __atomic_compare_exchange_n(&g_registry_state, &state, 1u, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        int ok = aot_alloc_registry(1536u * 256u, 1);
        __atomic_store_n(&g_registry_state, ok ? 3u : 0u, __ATOMIC_RELEASE);
        return ok;
    }
    return state >= 2u;
}

static __forceinline int aot_state_valid(const AotState *st) {
    return st && st->vcpu_id < AOT_MAX_VCPUS && st->ram_origin && aot_registry_ready() &&
           st->ram_zero < st->ram_first && st->ram_first < st->ram_end && st->ram_end <= ((uint64_t)g_registry_pages << 12) &&
           ((st->ram_first | st->ram_end | st->ram_zero) & 4095u) == 0u;
}

__declspec(dllexport) void chrix_aot_mark_code_frame(uint32_t vcpu_id, uint64_t frame) {
    if (vcpu_id >= AOT_MAX_VCPUS || !aot_registry_ready() || (frame >> 12) >= g_registry_pages || (frame & 4095u)) return;
    aot_set_code_frame(frame);
    aot_accept_code_mark(&g_ctxs[vcpu_id]);
}
/* Optional: the shim binds its thread-local packet's TLB log once per vCPU thread (read-only here). */
__declspec(dllexport) void chrix_aot_bind_tlb_log(uint32_t vcpu_id, const volatile uint64_t *log) {
    if (vcpu_id < AOT_MAX_VCPUS) g_ctxs[vcpu_id].tlb_log = log;
}
__declspec(dllexport) void chrix_aot_bind_mm_gen(uint32_t vcpu_id, const volatile uint64_t *ptr) {
    if (vcpu_id < AOT_MAX_VCPUS) g_ctxs[vcpu_id].mm_gen_ptr = ptr;
}
__declspec(dllexport) void chrix_aot_invalidate_frame(uint64_t frame) {
    if (!aot_registry_ready() || (frame >> 12) >= g_registry_pages || (frame & 4095u)) return;
    if (!aot_clear_code_frame_on_write(frame))
        __atomic_fetch_add(&g_page_write_epoch, 1ULL, __ATOMIC_RELEASE);
}
__declspec(dllexport) void chrix_aot_sha256_4k(const uint8_t *page4096, uint8_t out[32]) {
    if (page4096 && out) aot_sha256_4k(page4096, out);
}
/* Arm on the vCPU thread before first entry. Read only after all vCPUs have joined.
 * SMC counts are global per physical frame, including both halves of split writes. */
__declspec(dllexport) int chrix_aot_execution_stats(uint32_t id, uint64_t *counters, uint32_t slots,
                                                   uint64_t *pages, uint32_t page_count) {
    if (id >= AOT_MAX_VCPUS || page_count > g_registry_pages || (!pages && page_count)) return 0;
    AotCtx *ctx = &g_ctxs[id];
    if (!counters && !slots && !pages) { ctx->track_execution = 1; return 1; }
    if (!ctx->track_execution || !counters || slots != 9u) return 0;
    __builtin_memcpy(counters, ctx->execution_stats, sizeof(ctx->execution_stats));
    for (uint32_t i = 0; i < page_count; ++i) pages[i] = __atomic_load_n(&g_smc_pages[i], __ATOMIC_RELAXED);
    return 1;
}

/* kw_clear_reservation advances the upper serial word without changing the
 * address space. Require a contiguous kernel log and a stable mm identity.
 * Standalone runners retain full serial invalidation. */
static __forceinline int aot_context_current(AotState *st, AotCtx *ctx) {
    if (!ctx->gen || st->pgd != ctx->pgd) return 0;
    const volatile uint64_t *mm = ctx->mm_gen_ptr;
    if (mm && mm[1] != ctx->last_global_tlb_epoch) return 0;
    if (ctx->serial == st->serial) return !mm || mm[0] == ctx->mm_tlb_gen;
    const volatile uint64_t *log = ctx->tlb_log;
    if (!mm || !mm[0] || !log || log[0] != AOT_TLB_LOG_MAGIC || log[1] != ctx->serial) return 0;
    if (log[2] != 0u) {
        if (!aot_try_range_flush(st, ctx)) return 0;
        ctx->data_page[0].tag = ctx->data_page[1].tag = AOT_PAGE_INVALID;
        return 1;
    }
    if (mm[0] != ctx->mm_tlb_gen || (uint32_t)ctx->serial != (uint32_t)st->serial) return 0;
    ctx->serial = st->serial;
    ctx->asids[ctx->asid_active].serial = st->serial;
    return 1;
}

/* A code mark alone only revokes the writable translations. Full context
 * synchronization is still required for changed address spaces, kernel-wide
 * invalidation and offline multi-page code. */
static __forceinline void aot_prepare_slice(AotState *st, AotCtx *ctx, int force) {
    if (__builtin_expect(!force && aot_context_current(st, ctx), 1)) {
        uint32_t dirty =
            (__atomic_load_n(&g_global_smc_epoch, __ATOMIC_ACQUIRE) ^ ctx->last_gsmc) |
            (__atomic_load_n(&g_global_ro_smc_epoch, __ATOMIC_ACQUIRE) ^ ctx->last_ro_smc) |
            (__atomic_load_n(&g_global_force_recheck_epoch, __ATOMIC_ACQUIRE) ^ ctx->last_force_recheck) |
            (st->smc_count ^ ctx->last_smc);
        if (__builtin_expect(!dirty, 1)) {
            if (__atomic_load_n(&g_global_code_mark_epoch, __ATOMIC_ACQUIRE) != ctx->last_code_mark)
                aot_accept_code_mark(ctx);
            return;
        }
    }
    aot_sync_context(st, ctx, force);
}

static __forceinline int aot_run_slice(AotState *st, const volatile uint32_t *irq) {
    AOT_PROF_START(_tot);
    AotCtx *ctx = aot_ctx(st);
    uint32_t entry_flags = st->new_code_frame;
    st->new_code_frame = 0u;
    if (__builtin_expect(entry_flags != 1u, 0)) {
        if ((entry_flags & 1u) == 0u) {
            uint32_t ke = __atomic_add_fetch(&g_kernel_epoch, 1u, __ATOMIC_ACQ_REL);
            if (__builtin_expect(ke == 0u, 0)) {
                aot_zero_fast((void *)g_frame_verified_epoch, (size_t)g_registry_pages * sizeof(*g_frame_verified_epoch));
                __atomic_store_n(&g_kernel_epoch, 1u, __ATOMIC_RELEASE);
            }
        }
        if ((entry_flags & 2u) != 0u) {
            __atomic_add_fetch(&g_global_force_recheck_epoch, 1u, __ATOMIC_ACQ_REL);
        }
    }
    st->steps_done = 0;
    uint64_t dispatch_budget = st->budget;
redispatch:
    aot_prepare_slice(st, ctx, (entry_flags & 2u) != 0u);
    dyn_sync_vcpu_on_entry(ctx);
    ctx->call_depth = 0u;
    if (ctx->hint_log && (ctx->hint_seq != ctx->hint_log[1] || ctx->hint_dropped != ctx->hint_log[3]))
        aot_consume_exec_hints(st, ctx);
    /* The RSB contains return pointers without a physical page key. Discard
     * only this prediction structure after external code registration/writes. */
    uint64_t write_seq = __atomic_load_n(&g_page_write_epoch, __ATOMIC_ACQUIRE);
    if (__builtin_expect(write_seq != ctx->rsb_epoch, 0)) {
        aot_zero_fast(ctx->rsb, sizeof(ctx->rsb));
        ctx->rsb_idx = 0;
        ctx->rsb_epoch = write_seq;
    }
    st->exit_code = AOT_EXIT_BUDGET;
    uint64_t min_bud = (g_aot_page_count == 0u) ? 128ULL : 512ULL;
    while (st->budget > st->poll_at && st->budget >= min_bud) {
        uint64_t pc = st->rip;
        const AotPcCache *c = aot_pc_lookup(ctx, pc);
        int rc;
        if (__builtin_expect(c != NULL, 1)) {
            AotFunc fn = aot_pc_fn(c);
            if (__builtin_expect(fn != NULL, 1)) {
                st->aot_entries++;
                rc = fn(st, ctx, c->base_va, c->entry_id);
            } else {
                st->aot_fallbacks++;
                st->exit_code = AOT_EXIT_FALLBACK;
                AOT_PROF_END(_tot, 0, -1);
                return AOT_EXIT_FALLBACK;
            }
        } else {
            rc = aot_dispatch_slow_tail(st, ctx, pc, 0u);
        }
        if (__builtin_expect(rc == AOT_CONT, 1)) continue;
        /* Every SMC store has already committed at the exact next RIP. Never
         * fall through into the old trace. Re-enter the dispatcher locally,
         * including the generation, link, RSB and MM checks above. Retain the
         * per-frame event counter and the standalone oracle's precise exit. */
        if (rc == AOT_EXIT_SMC && irq && !g_aot_page_count && st->budget < dispatch_budget &&
            st->budget > st->poll_at && st->budget >= min_bud && !__atomic_load_n(irq, __ATOMIC_ACQUIRE)) {
            entry_flags = 1u;
            dispatch_budget = st->budget;
            goto redispatch;
        }
        st->exit_code = (uint32_t)rc;
        AOT_PROF_END(_tot, 0, -1);
        return rc;
    }
    st->exit_code = AOT_EXIT_BUDGET;
    AOT_PROF_END(_tot, 0, -1);
    return AOT_EXIT_BUDGET;
}

/* Managed cold accesses use the same translation and generation as the JIT.
 * 3 is an exec-cache-only lookup. It never walks, changes a PTE or raises a fault. */
__declspec(dllexport) int chrix_aot_translate_v2(AotState *st, uint64_t va, uint32_t access,
                                                  uint64_t *out_frame, uint8_t *out_writable) {
    if (!out_frame || !out_writable) return 0;
    *out_frame = 0u;
    *out_writable = 0u;
    if (access > 3u || (va >> 48) != 0u || !aot_state_valid(st)) return 0;
    AotCtx *ctx = aot_ctx(st);
    if (!aot_context_current(st, ctx)) aot_sync_context(st, ctx, 0);
    if (__atomic_load_n(&g_global_code_mark_epoch, __ATOMIC_ACQUIRE) != ctx->last_code_mark)
        aot_accept_code_mark(ctx);
    if (access == 3u) {
        uint32_t i = (uint32_t)(va >> 12) & AOT_TLB_MASK;
        if (ctx->exec_tag[i] != ((va >> 12) | ctx->gen_shift)) return 0;
        *out_frame = ctx->exec_frame[i];
        *out_writable = !ctx->exec_ro[i];
        return 1;
    }
    /* Probes and diagnostics must preserve a pending architectural fault. */
    uint64_t saved_va = st->fault_va;
    uint32_t saved_access = st->fault_access;
    int ok;
    if (access == 2u) {
        uint8_t ro = 0u;
        ok = aot_translate_exec_ro(st, ctx, va, out_frame, &ro);
        *out_writable = (uint8_t)(ok && !ro);
    } else {
        uint64_t pa;
        ok = access == 0u ? aot_translate_read(st, ctx, va, &pa) : aot_translate_write(st, ctx, va, &pa);
        if (ok) {
            *out_frame = pa & ~4095ULL;
            *out_writable = access == 1u;
        }
    }
    st->fault_va = saved_va;
    st->fault_access = saved_access;
    return ok;
}

__declspec(dllexport) int chrix_aot_run_native_v2(AotState *st, const volatile uint32_t *irq) {
    if (__builtin_expect(!aot_state_valid(st), 0)) {
        if (st) { st->steps_done = 0; st->exit_code = AOT_EXIT_FALLBACK; }
        return AOT_EXIT_FALLBACK;
    }
    int rc = aot_run_slice(st, irq);
    AotCtx *ctx = aot_ctx(st);
    if (__builtin_expect(ctx->track_execution, 0) && (unsigned)(rc - 1) < 8u)
        ctx->execution_stats[rc]++;
    return rc;
}
__declspec(dllexport) int chrix_aot_run(AotState *st) {
    return chrix_aot_run_native_v2(st, NULL);
}
#endif /* CHRIX_AOT_DEFINE_RUNTIME */

#endif /* CHRIX_AOT_RUNTIME_H */
