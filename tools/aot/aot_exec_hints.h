/* SPDX-License-Identifier: GPL-2.0-or-later
 * Included once in the runtime translation unit, after aot_dynjit.h.
 * Only the local vCPU writes this log at a synchronous kernel handoff.
 * A hint never grants access or supplies a physical address. */
#ifndef CHRIX_AOT_EXEC_HINTS_H
#define CHRIX_AOT_EXEC_HINTS_H
#define AOT_HINT_MAGIC 0x32544E4858524843ULL
#define AOT_HINT_COUNT 8u
/* Broker polls this only as a scheduling hint. It still revalidates all data. */
__declspec(dllexport) void chrix_aot_miss_finish_v1(void) {
    if (g_jitmiss_hdr) __atomic_fetch_or(&g_jitmiss_hdr->lock, 1u, __ATOMIC_RELEASE);
}
#define AOT_HINT_WRITE 2u
#define AOT_HINT_EXEC 4u

__declspec(dllexport) void chrix_aot_bind_exec_hints_v1(uint32_t vid, const volatile uint64_t *log) {
    if (vid >= AOT_MAX_VCPUS) return;
    AotCtx *ctx = &g_ctxs[vid];
    if (ctx->hint_log != log) {
        ctx->hint_log = log;
        ctx->hint_seq = ctx->hint_dropped = 0;
    }
}

__declspec(dllexport) int chrix_aot_exec_hint_stats_v1(uint32_t vid, uint64_t *out, uint32_t count) {
    if (vid >= AOT_MAX_VCPUS || !out || count < 5u) return 0;
    for (uint32_t i = 0; i < 5u; i++) out[i] = g_ctxs[vid].hint_stats[i];
    return 1;
}

/* Snapshot the raw page under the same identity as demand compilation. The
 * broker validates the copied page and independently decodes it before use. */
static int aot_hint_enqueue(AotState *st, uint64_t frame) {
    if (!g_jitmiss_hdr || !g_dyn_enabled || !g_dyn_valloc || frame == st->ram_zero) return 0;
    const uint8_t *page = (const uint8_t *)(uintptr_t)st->ram_origin + frame;
    const uint32_t pg = (uint32_t)(frame >> 12);
    uint32_t fg = dyn_make_fg(pg, st->v3_active, 1u);
    uint8_t sha[32];
    aot_sha256_4k(page, sha);
    if (fg != dyn_make_fg(pg, st->v3_active, 1u)) return 0;
    /* Untranslated pages have no generation subscription yet. Never cache
     * their hash by PFN. Deduplicate solely by content and entry offset. */
    return jitmiss_record_trace(st->ram_end, page, sha, 0, jitc_isa_flags(st->v3_active), frame, fg, 0);
}

static void aot_hint_fallback(AotCtx *ctx) {
    ctx->hint_stats[4]++;
    aot_bump_exec_gen(ctx);
    aot_bump_ro_gen(ctx);
    aot_invalidate_write_tlb(ctx);
    aot_zero_fast(ctx->exec_tag, sizeof(ctx->exec_tag));
    aot_zero_fast(ctx->pmd_tag, sizeof(ctx->pmd_tag));
}

static __attribute__((noinline)) void aot_consume_exec_hints(AotState *st, AotCtx *ctx) {
    const volatile uint64_t *log = ctx->hint_log;
    if (!log || log[0] != AOT_HINT_MAGIC || !ctx->mm_gen_ptr) return;
    const uint64_t seq = log[1], n = log[2], dropped = log[3];
    if (seq == ctx->hint_seq && dropped == ctx->hint_dropped) return;
    const int gap = dropped != ctx->hint_dropped || n > AOT_HINT_COUNT ||
                    seq < n || seq - n != ctx->hint_seq;
    ctx->hint_seq = seq;
    ctx->hint_dropped = dropped;
    if (gap) { aot_hint_fallback(ctx); return; }
    const uint64_t mm = ctx->mm_gen_ptr[0] >> 32;
    uint32_t queued = 0, invalidate = 0;
    const uint64_t saved_va = st->fault_va;
    const uint32_t saved_access = st->fault_access;
    for (uint32_t i = 0; i < (uint32_t)n; i++) {
        const volatile uint64_t *v = log + 4u + 4u*i;
        uint64_t lo = v[1], hi = v[2], prot = v[3];
        uint32_t old = (uint32_t)prot, next = (uint32_t)(prot >> 32);
        if (!mm || v[0] != mm || lo >= hi || (lo & 4095u) || (hi & 4095u) ||
            hi > (1ULL << 48) || ((old | next) & ~7u) || !((old | next) & AOT_HINT_EXEC) || old == next) {
            ctx->hint_stats[3]++;
            continue;
        }
        ctx->hint_stats[0]++;
        /* Large holes or a missing mapping use the existing range log. Walk
         * at most 512 PTEs per event and enqueue at most eight pages per slice. */
        if (hi - lo > 512u * 4096u) { aot_hint_fallback(ctx); continue; }
        const int entering = (next & (AOT_HINT_WRITE | AOT_HINT_EXEC)) == AOT_HINT_EXEC;
        const int leaving = (old & AOT_HINT_EXEC) && !(next & AOT_HINT_EXEC);
        if (!entering && !leaving) continue; /* RWX retains precise write traps */
        for (uint64_t va = lo; va < hi; va += 4096u) {
            uint64_t frame, pte;
            uint64_t vpn = va >> 12;
            uint32_t slot = (uint32_t)vpn & AOT_TLB_MASK;
            uint64_t prior = ctx->exec_tag[slot] == (vpn | ctx->gen_shift) ? ctx->exec_frame[slot] : UINT64_MAX;
            aot_drop_vpn(ctx, vpn);
            ctx->pmd_tag[(va >> 21) & AOT_PMD_MASK] = 0;
            invalidate = 1;
            if (leaving && prior != UINT64_MAX && prior != st->ram_zero && aot_clear_code_frame_on_write(prior))
                ctx->hint_stats[1]++;
            if (!next || (entering && queued >= 8u && !(old & AOT_HINT_WRITE))) continue;
            if (!aot_walk_inline_ex(st, ctx, va, entering ? 2u : 0u, &frame, NULL, &pte) ||
                frame == st->ram_zero || (frame >> 12) >= g_registry_pages) continue;
            if (leaving && !(pte & 8u) && frame != prior && aot_clear_code_frame_on_write(frame)) ctx->hint_stats[1]++;
            if (entering && !(pte & 4u)) {
                if ((old & AOT_HINT_WRITE) && aot_clear_code_frame_on_write(frame)) ctx->hint_stats[1]++;
                if (queued < 8u && g_jitmiss_hdr) {
                    queued++;
                    ctx->hint_stats[2] += (uint64_t)aot_hint_enqueue(st, frame);
                }
            }
        }
    }
    st->fault_va = saved_va;
    st->fault_access = saved_access;
    if (invalidate) {
        aot_bump_exec_gen(ctx);
        aot_bump_ro_gen(ctx);
        ctx->data_page[0].tag = ctx->data_page[1].tag = AOT_PAGE_INVALID;
    }
}
#endif
