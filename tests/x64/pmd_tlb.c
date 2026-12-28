/* SPDX-License-Identifier: GPL-2.0-or-later
 * Deterministic soft-MMU checks for pmd_tlb_test.py. Each DLL runs once. */
#define CHRIX_AOT_DEFINE_RUNTIME
#define CHRIX_SINGLE_PAGE 1
#include "aot_runtime.h"

const AotPageDesc g_aot_pages[1] = {0};
const AotEntryDesc g_aot_entries[1] = {0};
const uint32_t g_aot_page_count, g_aot_entry_count, g_aot_module_count;
const uint32_t g_aot_page_hash_buckets[1] = {0}, g_aot_page_hash_mask;
const char g_aot_build_id[] = "pmd-test";

#define CHECK(expr) do { if (!(expr)) return __LINE__; } while (0)
#define PAGE(n) ((n) * 4096ULL)
#define PTE(frame, flags) (((frame) >> 2) | (flags))
#define VA(i) (PAGE(512) + PAGE(i))
/* Deliberately unaligned to 2 MiB. The final frame of B ends exactly at ram_end. */
#define A PAGE(17)
#define B (A + PAGE(512))
enum { RW = 0xd7, RO = 0x53, PAGES = 17 + 1024 };
static _Alignas(4096) uint64_t ram[PAGES * 512];
static uint64_t arena[PAGES * 8], code[(PAGES + 63) / 64], mm[2] = {1ULL << 32, 1};
static uint32_t fg[PAGES], epochs[2];
static uint64_t log_words[3 + 2 * AOT_TLB_LOG_MAX] = {AOT_TLB_LOG_MAGIC};
static AotState st;
static AotCtx *const ctx = g_ctxs;

static void *__stdcall alloc(void *p, size_t bytes, uint32_t type, uint32_t prot) {
    return bytes <= sizeof(arena) ? arena : NULL;
}

static uint64_t *table(unsigned page) { return ram + page * 512; }

static void map(unsigned root, uint64_t base, unsigned flags) {
    table(root)[0] = PTE(PAGE(root + 1), 1);
    table(root + 1)[0] = PTE(PAGE(root + 2), 1);
    table(root + 2)[1] = PTE(PAGE(root + 3), 1);
    for (unsigned i = 0; i < 512; ++i) table(root + 3)[i] = PTE(base + PAGE(i), flags);
}

static void reset(unsigned flags) {
    map(1, A, flags);
    st.pgd = PAGE(1);
    ++st.serial;
    ++mm[0];
    log_words[2] = 0;
    aot_prepare_slice(&st, ctx, 0);
}

static int stream(uint64_t *walks) {
    reset(RW);
    uint64_t before = st.tlb_walks;
    for (unsigned i = 0; i < 512; ++i) {
        uint64_t va = VA(i) + 19, pa, value;
        int ok = (i & 1u) ? aot_translate_write(&st, ctx, va, &pa) : aot_translate_read(&st, ctx, va, &pa);
        CHECK(ok && pa == A + PAGE(i) + 19);
        /* Both directions must now hit the 4 KiB slots, regardless of which filled first. */
        CHECK(aot_write8(&st, ctx, va, i + 7) == AOT_WR_OK);
        CHECK(aot_read8(&st, ctx, va, &value) && value == i + 7);
    }
    *walks = st.tlb_walks - before;
    uint64_t frame;
    CHECK(!aot_translate_exec(&st, ctx, VA(2), &frame) && st.fault_access == 2);
    CHECK(!aot_translate_read(&st, ctx, VA(1) | (1ULL << 48), &frame));
    return 0;
}

static int permissions(void) {
    /* V/R/U/A required, W without R reserved, W+D needed even after a read. */
    static const unsigned flags[] = {RO, RW & ~0x80u, RW & ~1u, RW & ~2u,
                                     RW & ~0x10u, RW & ~0x40u, 0x59};
    uint64_t pa, value;
    for (unsigned i = 0; i < sizeof(flags) / sizeof(flags[0]); ++i) {
        reset(flags[i]);
        for (unsigned j = 0; j < 3; ++j)
            CHECK(aot_translate_read(&st, ctx, VA(j), &pa) == (i < 2));
        CHECK(!aot_translate_write(&st, ctx, VA(2), &pa));
        CHECK(st.fault_access == 1 && st.fault_va == VA(2));
    }
    CHECK(aot_translate_exec(&st, ctx, VA(2), &pa) && pa == A + PAGE(2));
    reset(RW);
    table(3)[1] = PTE(PAGE(512), RW); /* a true large leaf remains unsupported */
    CHECK(!aot_translate_read(&st, ctx, VA(1), &pa));
    CHECK(!aot_translate_write(&st, ctx, VA(1), &pa));
    /* A single interior hole, changed permission, zero, discontinuity or invalid
     * PFN makes the entire run ineligible, even with matching endpoints. */
    const uint64_t bad[] = {0, PTE(A + PAGE(257), RO), PTE(0, RW), PTE(B, RW), PTE(sizeof(ram), RW)};
    for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
        reset(RW);
        table(4)[257] = bad[i];
        uint64_t before = st.tlb_walks;
        CHECK(aot_translate_read(&st, ctx, VA(0), &pa));
        CHECK(aot_translate_read(&st, ctx, VA(511), &pa));
        CHECK(st.tlb_walks == before + 2);
        CHECK(aot_translate_write(&st, ctx, VA(257), &pa) == (i == 3));
        if (i == 3) CHECK(pa == B);
        if (i == 2) CHECK(aot_read8(&st, ctx, VA(257), &value) && !value);
    }
    /* A warm run must still respect the current RAM aperture on a cold page. */
    reset(RW);
    CHECK(aot_translate_read(&st, ctx, VA(0), &pa));
    CHECK(aot_translate_read(&st, ctx, VA(1), &pa));
    st.ram_end = A + PAGE(511);
    CHECK(!aot_translate_read(&st, ctx, VA(511), &pa));
    CHECK(!aot_translate_write(&st, ctx, VA(511), &pa));
    st.ram_end = sizeof(ram);
    reset(RW);
    map(1, B + PAGE(1), RW);
    CHECK(aot_translate_read(&st, ctx, VA(0), &pa));
    CHECK(!aot_translate_read(&st, ctx, VA(511), &pa));
    return 0;
}

static int split(void) {
    reset(RW);
    uint64_t v, end = VA(512), edge = end - 1;
    __m128i x = _mm_set1_epi8(2);
    __m256i y = _mm256_set1_epi8(3);
    CHECK(aot_read1(&st, ctx, VA(0), &v));
    CHECK(aot_write1(&st, ctx, edge, 0x7a) == AOT_WR_OK);
    CHECK(!aot_read2(&st, ctx, edge, &v) && !aot_read4(&st, ctx, edge, &v));
    CHECK(!aot_read8(&st, ctx, edge, &v) && !aot_read16v(&st, ctx, edge, &x));
    CHECK(!aot_read32v(&st, ctx, edge, &y) && st.fault_va == end && !st.fault_access);
    CHECK(aot_write2(&st, ctx, edge, 1) == AOT_WR_FAULT);
    CHECK(aot_write4(&st, ctx, edge, 1) == AOT_WR_FAULT);
    CHECK(aot_write8(&st, ctx, edge, 1) == AOT_WR_FAULT);
    CHECK(aot_write16v(&st, ctx, edge, x) == AOT_WR_FAULT);
    CHECK(aot_write32v(&st, ctx, edge, y) == AOT_WR_FAULT);
    CHECK(st.fault_va == end && st.fault_access == 1 && ((uint8_t *)ram)[B - 1] == 0x7a);
    /* Simulate PTE edits after scanning but before touching these 4 KiB slots. */
    table(4)[8] = PTE(A + PAGE(8), RO);
    CHECK(aot_write8(&st, ctx, VA(8) - 3, 0xff) == AOT_WR_FAULT);
    CHECK(st.fault_va == VA(8) && !((uint8_t *)ram)[A + PAGE(8) - 3]);
    table(4)[9] = PTE(B, RW);
    CHECK(aot_translate_read(&st, ctx, VA(9), &v) && v == B);
    table(4)[10] = PTE(0, RW);
    CHECK(!aot_translate_write(&st, ctx, VA(10), &v));
    CHECK(aot_write8(&st, ctx, VA(11) + 4093, 0x12345678) == AOT_WR_OK);
    CHECK(aot_read8(&st, ctx, VA(11) + 4093, &v) && v == 0x12345678);
    return 0;
}

static int code_mark(void) {
    reset(RW);
    AotState other = st;
    other.vcpu_id = 1;
    AotCtx *peer = aot_ctx(&other);
    aot_prepare_slice(&other, peer, 0);
    uint64_t pa, frame = A + PAGE(68), va = VA(68);
    uint32_t pg = (uint32_t)(frame >> 12);
    uint32_t ix = (uint32_t)(va >> 12) & AOT_TLB_MASK;
    CHECK(aot_translate_read(&st, ctx, VA(0), &pa));
    CHECK(aot_translate_write(&st, ctx, va, &pa) && pa == frame);
    CHECK(aot_translate_read(&other, peer, VA(0), &pa));
    CHECK(aot_translate_read(&other, peer, va, &pa) && pa == frame);
    chrix_aot_mark_code_frame(1, frame);
    aot_set_ro_code_frame(frame);
    aot_prepare_slice(&st, ctx, 0);
    CHECK(ctx->write_tlb[ix].tag == 0 && peer->write_tlb[ix].tag == 0);
    uint64_t ro = ctx->ro_gen;
    CHECK(aot_translate_write(&st, ctx, va, &pa) && !ctx->write_tlb[ix].tag);
    CHECK(aot_write8(&st, ctx, va, 0x123) == AOT_WR_SMC);
    CHECK(st.fault_va == frame && fg[pg] == 1 && ctx->ro_gen != ro && st.smc_count == 1);
    CHECK(!aot_is_code_frame(frame) && ram[frame / 8] == 0x123);
    chrix_aot_mark_code_frame(0, frame);
    aot_prepare_slice(&other, peer, 0);
    CHECK(aot_write8(&other, peer, va - 4, 0x778899aabbccddeeULL) == AOT_WR_SMC);
    CHECK(other.fault_va == frame && fg[pg] == 2 && other.smc_count == 1);
    CHECK(ram[frame / 8] == 0x778899aa && !peer->write_tlb[ix].tag);
    return 0;
}

static int shootdown(void) {
    reset(RW);
    uint64_t pa, va = VA(177), base = ctx->gen_shift;
    CHECK(aot_translate_read(&st, ctx, VA(0), &pa));
    CHECK(aot_translate_write(&st, ctx, va, &pa));
    uint64_t before = st.tlb_walks;
    table(4)[177] = PTE(B, RO);
    log_words[1] = st.serial++;
    log_words[2] = 1;
    log_words[3] = va;
    log_words[3 + AOT_TLB_LOG_MAX] = va + 4096;
    ++mm[0];
    aot_prepare_slice(&st, ctx, 0);
    CHECK(ctx->gen_shift == base && ctx->prof_range_pages == 1 && !ctx->pmd_tag[1]);
    CHECK(aot_translate_read(&st, ctx, VA(0), &pa) && st.tlb_walks == before);
    CHECK(aot_translate_read(&st, ctx, va, &pa) && pa == B && st.tlb_walks == before + 1);
    CHECK(!aot_translate_write(&st, ctx, va, &pa));
    /* COW resolves into a writable private page. A larger range clears all PMD tags. */
    table(4)[177] = PTE(B + PAGE(1), RW);
    log_words[1] = st.serial++;
    log_words[3 + AOT_TLB_LOG_MAX] = va + PAGE(65);
    ++mm[0];
    aot_prepare_slice(&st, ctx, 0);
    CHECK(!ctx->pmd_tag[1] && ctx->gen_shift == base);
    CHECK(aot_translate_write(&st, ctx, va, &pa) && pa == B + PAGE(1));
    reset(RW);
    uint64_t id = mm[0];
    base = ctx->gen_shift;
    CHECK(aot_translate_read(&st, ctx, VA(0), &pa));
    CHECK(aot_translate_read(&st, ctx, va, &pa) && pa == A + PAGE(177));
    map(5, B, RW);
    st.pgd = PAGE(5); mm[0] = 2ULL << 32;
    aot_prepare_slice(&st, ctx, 0);
    CHECK(ctx->gen_shift != base && aot_translate_write(&st, ctx, va, &pa) && pa == B + PAGE(177));
    CHECK(aot_translate_read(&st, ctx, VA(511), &pa) && pa == sizeof(ram) - 4096);
    st.pgd = PAGE(1); mm[0] = id;
    aot_prepare_slice(&st, ctx, 0);
    CHECK(ctx->gen_shift == base && ctx->prof_asid_hit && aot_translate_read(&st, ctx, va, &pa));
    CHECK(pa == A + PAGE(177));
    /* Simultaneous global flush and PGD switch must not revive the outgoing ASID. */
    map(1, B, RW);
    st.pgd = PAGE(5); mm[0] = 2ULL << 32; ++mm[1];
    aot_prepare_slice(&st, ctx, 0);
    st.pgd = PAGE(1); mm[0] = id;
    aot_prepare_slice(&st, ctx, 0);
    CHECK(ctx->gen_shift != base && aot_translate_read(&st, ctx, va, &pa) && pa == B + PAGE(177));
    /* Force two recycles of generation 1 at the same PGD and same VA. */
    for (unsigned i = 0; i < 2; ++i) {
        ctx->next_gen = 4094;
        reset(RW);
        if (i) map(1, B, RO);
        CHECK(ctx->gen == 1 && !ctx->pmd_tag[1]);
        CHECK(aot_translate_read(&st, ctx, VA(0), &pa) && pa == (i ? B : A));
        CHECK(aot_translate_write(&st, ctx, va, &pa) == !i);
    }
    return 0;
}

__declspec(dllexport) int pmd_test(uint64_t *walks) {
    CHECK(chrix_aot_registry_allocator_v2((void *)alloc));
    CHECK(chrix_aot_bind_frame_registry_v1(code, fg, epochs, PAGES));
    st.ram_origin = (uintptr_t)ram;
    st.ram_first = PAGE(1);
    st.ram_end = sizeof(ram);
    CHECK(aot_state_valid(&st));
    chrix_aot_bind_mm_gen(0, mm);
    chrix_aot_bind_tlb_log(0, log_words);
    int rc;
    if ((rc = stream(walks)) || (rc = permissions()) || (rc = split()) || (rc = code_mark())) return rc;
    return shootdown();
}
