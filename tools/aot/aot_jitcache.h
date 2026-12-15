/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef AOT_JITCACHE_H
#define AOT_JITCACHE_H

#include <stdint.h>
#include <stddef.h>

/*
 * chrix-jitcache-v1: Broker-compiled persistent RO guest trace cache.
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
#define CHRIX_JITCACHE_VER         1u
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

typedef struct JitCacheHdr {
    uint32_t magic;       /* CHRIX_JITCACHE_MAGIC */
    uint32_t version;     /* CHRIX_JITCACHE_VER */
    uint64_t build_tag;   /* chrix_aot_build_tag() */
    uint32_t total_bytes; /* valid serialized byte count */
    uint32_t n_slots;     /* power of 2 open-address slot count */
    uint32_t n_records;   /* number of JitTplHdr records packed after hash table */
    uint32_t recs_off;    /* byte offset of first JitTplHdr record (8B aligned) */
} JitCacheHdr;
JITC_STATIC_ASSERT(sizeof(JitCacheHdr) == 32, "JitCacheHdr size");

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
    uint16_t pad16;
    uint32_t page_next_off; /* 0 = single record on page; else circular ring byte offset in blob to next JitTplHdr sharing (sha256, flags) */
} JitTplHdr;
JITC_STATIC_ASSERT(sizeof(JitTplHdr) == 24, "JitTplHdr size");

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
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n >= 8u) {
        uint64_t v = *(const uint64_t *)s;
        *(uint64_t *)d = v;
        d += 8u; s += 8u; n -= 8u;
    }
    while (n--) *d++ = *s++;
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
    if (ro < recs_off || (uint64_t)ro + sizeof(JitTplHdr) > total_bytes) return NULL;
    const JitTplHdr *th = (const JitTplHdr *)(base + ro);
    uint64_t need = (uint64_t)sizeof(JitTplHdr) +
        (uint64_t)th->n_entries * sizeof(JitTplEntry) +
        (uint64_t)th->n_relocs * sizeof(JitTplReloc) +
        (uint64_t)th->code_len;
    if (th->rec_bytes < need || (uint64_t)ro + th->rec_bytes > total_bytes) return NULL;
    if (th->n_entries == 0u || th->code_len == 0u) return NULL;
    return th;
}

static inline const JitTplHdr *jitcache_lookup(
    const uint8_t *base, uint32_t bytes, uint64_t expected_build_tag,
    const uint8_t sha[32], uint16_t off, uint16_t flags)
{
    if (!base || bytes < (uint32_t)sizeof(JitCacheHdr) || off >= 4096u) return NULL;
    JitCacheHdr hdr;
    jitc_copy(&hdr, base, sizeof(hdr));
    if (hdr.magic != CHRIX_JITCACHE_MAGIC || hdr.version != CHRIX_JITCACHE_VER) return NULL;
    if (expected_build_tag != 0ULL && hdr.build_tag != expected_build_tag) return NULL;
    if (hdr.total_bytes > bytes || hdr.total_bytes < (uint32_t)sizeof(JitCacheHdr)) return NULL;
    if (hdr.n_slots == 0u || (hdr.n_slots & (hdr.n_slots - 1u)) != 0u) return NULL;
    uint64_t tab_bytes = (uint64_t)hdr.n_slots * sizeof(JitCacheSlot);
    if ((uint64_t)sizeof(JitCacheHdr) + tab_bytes > hdr.recs_off || hdr.recs_off > hdr.total_bytes) return NULL;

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
            return jitcache_validate_tpl(base, hdr.recs_off, hdr.total_bytes, ro);
        }
    }
    return NULL;
}

#endif /* AOT_JITCACHE_H */
