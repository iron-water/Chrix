/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef AOT_JITCACHE_H
#define AOT_JITCACHE_H

#include <stdint.h>
#include <stddef.h>

/*
 * chrix-jitcache-v2: Broker-compiled persistent RO guest trace cache.
 *
 * Security invariants:
 * - Only the trusted Broker reads/writes the persistent cache file and compiles traces
 *   via chrix-aot.dll from raw 4 KiB guest page bytes.
 * - The AppContainer Worker only receives a SECTION_MAP_READ view of verified cache blobs
 *   and copies/relocates trace bytes into PAGE_READWRITE slabs before sealing PAGE_EXECUTE_READ (W^X).
 * - Worker never supplies native host machine code back to Broker; miss section carries
 *   only raw 4 KiB guest bytes + guest offset + ISA capability flags (v3/shani/f16c/aes), re-hashed and recompiled by Broker.
 */

#define CHRIX_JITCACHE_MAGIC       0x4A434843u /* 'CHCJ' */
#define CHRIX_JITCACHE_VER         2u
#define CHRIX_RULE_ABI             1u
#define JIT_RULE_INCDEC_JCC        1u
#define JIT_RULE_STATS             2u
#define JIT_RULE_ALU_JCC           4u
#define JIT_RULE_SINGLE_PAGE       8u
/* Rule feature bits. They select which compiled rules a DLL may use; a replayed
 * proof digest is optional metadata, so these bits do not require one. */
#define JIT_PROOF_FEATURES         (JIT_RULE_INCDEC_JCC | JIT_RULE_ALU_JCC | JIT_RULE_SINGLE_PAGE)
#define CHRIX_JITMISS_MAGIC        0x4D434843u /* 'CHCM' */
#define CHRIX_JITCACHE_MAX_BYTES   (192u * 1024u * 1024u)
#define CHRIX_JITMISS_SEC_BYTES    (16u * 1024u * 1024u)
#define CHRIX_JITMISS_MAX_PAGES    3600u
#define CHRIX_JITMISS_MAX_ENTRIES  32768u

#if defined(__cplusplus)
#define JITC_STATIC_ASSERT(cond, msg) static_assert((cond), msg)
#else
#define JITC_STATIC_ASSERT(cond, msg) _Static_assert((cond), msg)
#endif

/* Exact rule and build identity. Solver version is packed as major/minor/patch.
 * Zero solver version with an all-zero digest identifies an unproven build: rule
 * enablement is gated by differential/oracle coverage, so a rule may be enabled
 * without a replayed proof and Z3 metadata stays auxiliary. */
typedef struct JitRuleIdentity {
    uint16_t rule_abi;
    uint16_t features;
    uint32_t solver_version;
    uint64_t build_id;
    uint8_t  manifest[32];
} JitRuleIdentity;
JITC_STATIC_ASSERT(sizeof(JitRuleIdentity) == 48, "JitRuleIdentity size");

static inline int jitc_identity_valid(const JitRuleIdentity *id) {
    if (!id || id->rule_abi != CHRIX_RULE_ABI || !id->build_id ||
        (id->features & ~(JIT_PROOF_FEATURES | JIT_RULE_STATS))) return 0;
    uint32_t nonzero = 0;
    for (unsigned i = 0; i < 32u; ++i) nonzero |= id->manifest[i];
    /* A solver version and a manifest digest are one proof claim: both present, or
     * neither. A rules-enabled build without a replayed proof keeps solver_version == 0
     * and an all-zero digest, which is a legal cache identity and can never compare
     * equal to a proof-bearing one. An explicit proof still requires both. */
    return (id->solver_version != 0u) == (nonzero != 0u);
}

static inline int jitc_identity_equal(const JitRuleIdentity *a, const JitRuleIdentity *b) {
    if (a->build_id != b->build_id || a->rule_abi != b->rule_abi ||
        a->features != b->features || a->solver_version != b->solver_version) return 0;
    for (unsigned i = 0; i < 32u; ++i) if (a->manifest[i] != b->manifest[i]) return 0;
    return 1;
}

typedef struct JitCacheHdr {
    uint32_t magic;       /* CHRIX_JITCACHE_MAGIC */
    uint32_t version;     /* CHRIX_JITCACHE_VER */
    uint64_t build_tag;   /* chrix_aot_build_tag() */
    uint32_t total_bytes; /* valid serialized byte count */
    uint32_t n_slots;     /* power of 2 open-address slot count */
    uint32_t n_records;   /* number of JitTplHdr records packed after hash table */
    uint32_t recs_off;    /* byte offset of first JitTplHdr record (8B aligned) */
    JitRuleIdentity identity;
} JitCacheHdr;
JITC_STATIC_ASSERT(sizeof(JitCacheHdr) == 80, "JitCacheHdr size");

typedef struct JitCacheSlot {
    uint64_t h[4];        /* 32-byte SHA-256 of the 4 KiB RO guest code page */
    uint16_t off;         /* guest page offset [0..4095] */
    uint16_t flags;       /* bit 0: v3_active, bit 1: shani, bit 2: f16c, bit 3: aes */
    uint32_t rec_off;     /* byte offset from cache base to JitTplHdr (0 = empty) */
} JitCacheSlot;
JITC_STATIC_ASSERT(sizeof(JitCacheSlot) == 40, "JitCacheSlot size");

typedef struct JitTplEntry {
    uint16_t start_off;   /* guest entry offset within 4 KiB page [0..4095] */
    uint16_t pad16;
    uint32_t code_off;    /* offset into code bytes [0..code_len) */
} JitTplEntry;
JITC_STATIC_ASSERT(sizeof(JitTplEntry) == 8, "JitTplEntry size");

enum JitRelocKind {
    JIT_RELOC_SLAB0_REL32 = 1, /* patch int32 rel32 to Slab-0 stub (arg16 = stub_id) */
    JIT_RELOC_LINK_DISP32 = 2, /* patch int32 disp32 at lea rax, [rax + disp32] (arg16 = local slot idx) */
    JIT_RELOC_RSB_IMM64   = 3, /* patch uint64 imm64 to (dst_base + arg32) */
};

enum JitStubId {
    JSTUB_EXIT = 1,
    JSTUB_BUDGET_EXIT = 2,
    JSTUB_DISPATCH = 3,
    JSTUB_LINK = 4,
    JSTUB_LINK_RO = 5,
    JSTUB_IND = 6,
    JSTUB_RD16 = 7,
    JSTUB_WR16 = 8,
    JSTUB_RD32 = 9,
    JSTUB_WR32 = 10,
    JSTUB_PROBE = 11,
    JSTUB_CROSS = 12,
    JSTUB_RD_BASE = 16, /* + 0..5 = cold_rd_tramp[0..5] */
    JSTUB_WR_BASE = 22, /* + 0..5 = cold_wr_tramp[0..5] */
    JSTUB_REP_MOVS_BASE = 28, /* + 0..3 = rep_movs_fast[0..3] (w=1,2,4,8) */
    JSTUB_REP_STOS_BASE = 32, /* + 0..3 = rep_stos_fast[0..3] (w=1,2,4,8) */
};

typedef struct JitTplReloc {
    uint32_t code_off;    /* offset into trace code bytes where immediate/disp sits */
    uint16_t kind;        /* enum JitRelocKind */
    uint16_t arg16;       /* stub_id or local link slot index */
    uint32_t arg32;       /* target code offset for JIT_RELOC_RSB_IMM64 */
} JitTplReloc;
JITC_STATIC_ASSERT(sizeof(JitTplReloc) == 12, "JitTplReloc size");

typedef struct JitTplHdr {
    uint32_t rec_bytes;   /* 8B-aligned total record byte size including payload */
    uint32_t code_len;    /* raw native x86-64 code bytes */
    uint32_t main_len;    /* main body length before cold tail */
    uint16_t n_entries;   /* entry BB descriptors */
    uint16_t n_relocs;    /* relocations */
    uint16_t n_links;     /* per-vCPU DynLinkSlots consumed */
    uint16_t key_flags;
    uint32_t page_next_off; /* 0 = single record on page; else circular ring byte offset in blob to next JitTplHdr sharing (sha256, flags) */
    JitRuleIdentity identity;
    uint64_t page_sha[4];
    uint64_t checksum;
} JitTplHdr;
JITC_STATIC_ASSERT(sizeof(JitTplHdr) == 112, "JitTplHdr size");

/* Detect accidental corruption of keys, offsets, relocations and code. The
 * broker rewrites page_next_off at merge time. Each sibling is checked anew.
 * This checksum does not authenticate the source of a cache file. */
static inline uint64_t jitc_checksum(const JitTplHdr *th) {
    const uint8_t *p = (const uint8_t *)th;
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < offsetof(JitTplHdr, page_next_off); ++i) h = (h ^ p[i]) * 0x100000001b3ULL;
    for (size_t i = offsetof(JitTplHdr, identity); i < offsetof(JitTplHdr, checksum); ++i) h = (h ^ p[i]) * 0x100000001b3ULL;
    for (size_t i = sizeof(*th); i < th->rec_bytes; ++i) h = (h ^ p[i]) * 0x100000001b3ULL;
    return h;
}

/* Call only on a validated record (at least one entry). */
static inline int jitc_matches_key(const JitTplHdr *th, const uint64_t *sha, uint16_t off, uint16_t flags) {
    const JitTplEntry *first = (const JitTplEntry *)(th + 1);
    return first->start_off == off && th->key_flags == flags &&
           th->page_sha[0] == sha[0] && th->page_sha[1] == sha[1] &&
           th->page_sha[2] == sha[2] && th->page_sha[3] == sha[3];
}

typedef struct JitMissPage {
    uint8_t sha256[32];
    uint8_t bytes[4096];
} JitMissPage;
JITC_STATIC_ASSERT(sizeof(JitMissPage) == 4128, "JitMissPage size");

typedef struct JitMissEntry {
    uint32_t page_idx;
    uint16_t off;
    uint16_t flags;
} JitMissEntry;
JITC_STATIC_ASSERT(sizeof(JitMissEntry) == 8, "JitMissEntry size");

typedef struct JitMissHdr {
    uint32_t magic;       /* CHRIX_JITMISS_MAGIC */
    uint32_t version;     /* CHRIX_JITCACHE_VER */
    volatile uint32_t lock;
    uint32_t max_pages;
    uint32_t max_entries;
    volatile uint32_t n_pages;
    volatile uint32_t n_entries;
    uint32_t overflow;
    JitMissPage pages[CHRIX_JITMISS_MAX_PAGES];
    JitMissEntry entries[CHRIX_JITMISS_MAX_ENTRIES];
} JitMissHdr;
JITC_STATIC_ASSERT(sizeof(JitMissHdr) <= CHRIX_JITMISS_SEC_BYTES, "JitMissHdr must fit in 8 MiB miss section");

static inline void jitc_copy(void *dst, const void *src, size_t n) {
    /* Relocation payloads and captured instruction bytes may be unaligned. */
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n--) *d++ = *s++;
}

enum JitCacheStatus {
    JITC_OK, JITC_SIZE, JITC_VERSION, JITC_BUILD, JITC_IDENTITY, JITC_LAYOUT,
    JITC_KEY_MISS, JITC_RECORD, JITC_MATERIALIZE, JITC_HIT, JITC_STATUS_COUNT
};

static inline unsigned jitc_check_header(const JitCacheHdr *h, uint64_t bytes, uint64_t tag) {
    if (!h || bytes < sizeof(*h) || bytes > CHRIX_JITCACHE_MAX_BYTES || h->total_bytes != bytes) return JITC_SIZE;
    if (h->magic != CHRIX_JITCACHE_MAGIC || h->version != CHRIX_JITCACHE_VER) return JITC_VERSION;
    if (!tag || h->build_tag != tag) return JITC_BUILD;
    if (!jitc_identity_valid(&h->identity)) return JITC_IDENTITY;
    if (!h->n_slots || h->n_slots > (1u << 22) || (h->n_slots & (h->n_slots - 1u)) ||
        !h->n_records || h->n_records >= h->n_slots || (h->recs_off & 7u) ||
        sizeof(*h) + (uint64_t)h->n_slots * sizeof(JitCacheSlot) > h->recs_off ||
        h->recs_off + (uint64_t)h->n_records * sizeof(JitTplHdr) > bytes) return JITC_LAYOUT;
    return JITC_OK;
}

static inline uint64_t jitc_slot_hash(const uint64_t h[4], uint16_t off, uint16_t flags) {
    uint64_t x = h[0] ^ (h[1] * 0x9E3779B97F4A7C15ULL) ^ ((uint64_t)off << 32) ^ ((uint64_t)flags * 0xBF58476D1CE4E5B9ULL);
    x ^= x >> 30;
    x *= 0xBF58476D1CE4E5B9ULL;
    x ^= x >> 27;
    x *= 0x94D049BB133111EBULL;
    x ^= x >> 31;
    return x;
}

static inline const JitTplHdr *jitcache_validate_tpl(
    const uint8_t *base, uint32_t recs_off, uint32_t total_bytes, uint32_t ro)
{
    if (!base || (ro & 7u) || ro < recs_off || (uint64_t)ro + sizeof(JitTplHdr) > total_bytes) return NULL;
    const JitTplHdr *th = (const JitTplHdr *)(base + ro);
    uint64_t need = (uint64_t)sizeof(JitTplHdr) +
        (uint64_t)th->n_entries * sizeof(JitTplEntry) +
        (uint64_t)th->n_relocs * sizeof(JitTplReloc) +
        (uint64_t)th->code_len;
    if (th->rec_bytes != ((need + 7u) & ~7ULL) || (uint64_t)ro + th->rec_bytes > total_bytes ||
        th->rec_bytes > 65536u || !th->n_entries || th->n_entries > 24u || th->n_relocs > 512u ||
        th->n_links > 512u || th->code_len < 4u || th->main_len > th->code_len || th->key_flags > 15u ||
        !jitc_identity_valid(&th->identity) || jitc_checksum(th) != th->checksum) return NULL;
    const JitTplEntry *ents = (const JitTplEntry *)(th + 1);
    const JitTplReloc *rels = (const JitTplReloc *)(ents + th->n_entries);
    const uint8_t *code = (const uint8_t *)(rels + th->n_relocs);
    if (ents[0].code_off != 0u) return NULL;
    for (uint32_t i = 0; i < th->n_entries; ++i) {
        if (ents[i].start_off >= 4096u || ents[i].code_off > th->code_len - 4u) return NULL;
        const uint8_t *at = code + ents[i].code_off;
        if (at[0] != 0xf3 || at[1] != 0x0f || at[2] != 0x1e || at[3] != 0xfa) return NULL;
    }
    for (uint32_t i = 0; i < th->n_relocs; ++i) {
        const JitTplReloc *r = rels + i;
        if ((uint64_t)r->code_off + (r->kind == JIT_RELOC_RSB_IMM64 ? 8u : 4u) > th->code_len) return NULL;
        if (r->kind == JIT_RELOC_SLAB0_REL32) {
            if (!(r->arg16 >= JSTUB_EXIT && r->arg16 <= JSTUB_CROSS) &&
                !(r->arg16 >= JSTUB_RD_BASE && r->arg16 < JSTUB_REP_STOS_BASE + 4u)) return NULL;
        } else if (r->kind == JIT_RELOC_LINK_DISP32) {
            if (r->arg16 >= th->n_links) return NULL;
        } else if (r->kind == JIT_RELOC_RSB_IMM64) {
            if (r->arg32 >= th->code_len) return NULL;
        } else return NULL;
    }
    return th;
}

static inline const JitTplHdr *jitcache_lookup_checked(
    const uint8_t *base, uint32_t bytes, uint64_t expected_build_tag,
    const uint8_t sha[32], uint16_t off, uint16_t flags, unsigned *status)
{
    if (status) *status = JITC_KEY_MISS;
    if (!base || ((uintptr_t)base & 7u) || !sha || off >= 4096u || flags > 15u) return NULL;
    const JitCacheHdr *h = (const JitCacheHdr *)base;
    unsigned rc = jitc_check_header(h, bytes, expected_build_tag);
    if (rc) { if (status) *status = rc; return NULL; }
    const JitCacheHdr hdr = *h;

    uint64_t kh[4];
    jitc_copy(kh, sha, 32u);
    const JitCacheSlot *slots = (const JitCacheSlot *)(base + sizeof(JitCacheHdr));
    uint32_t mask = hdr.n_slots - 1u;
    uint32_t idx = (uint32_t)jitc_slot_hash(kh, off, flags) & mask;
    uint32_t max_probes = hdr.n_slots < 256u ? hdr.n_slots : 256u;
    for (uint32_t p = 0u; p < max_probes; p++) {
        const JitCacheSlot *sl = &slots[(idx + p) & mask];
        uint32_t ro = sl->rec_off;
        if (ro == 0u) return NULL;
        if (sl->off == off && sl->flags == flags &&
            sl->h[0] == kh[0] && sl->h[1] == kh[1] && sl->h[2] == kh[2] && sl->h[3] == kh[3]) {
            const JitTplHdr *th = jitcache_validate_tpl(base, hdr.recs_off, hdr.total_bytes, ro);
            if (!th || !jitc_identity_equal(&th->identity, &hdr.identity) || !jitc_matches_key(th, kh, off, flags)) {
                if (status) *status = JITC_RECORD;
                return NULL;
            }
            if (status) *status = JITC_OK;
            return th;
        }
    }
    return NULL;
}

static inline const JitTplHdr *jitcache_lookup(const uint8_t *base, uint32_t bytes, uint64_t tag,
                                              const uint8_t sha[32], uint16_t off, uint16_t flags) {
    return jitcache_lookup_checked(base, bytes, tag, sha, off, flags, NULL);
}

#endif /* AOT_JITCACHE_H */
