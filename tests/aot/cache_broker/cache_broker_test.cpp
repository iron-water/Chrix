// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Windows MSVC C++20 integration test for native/g3/jitcache-broker.hpp.
 *
 * Uses the real chrix-aot.dll template compiler (both the dynjit-on and dynjit-off
 * builds under .work/p60) and drives chrix_jc::prepare()/commit() directly, verifying:
 *
 *   S1 normal merge      : prepare -> miss -> commit writes <tag>-1.bin with a real compiled record.
 *   S2 second merge      : prepare exposes -1.bin as an inherited RO section; commit carries the old
 *                          record over, appends new ones into -2.bin, links same-page records into a
 *                          circular page ring, GCs the old seq, and a zero-miss commit is a no-op.
 *   S3 different identity: on/off DLL build tags stay isolated; blobs or records carrying a foreign
 *                          JitRuleIdentity are never carried over even under a matching build tag.
 *   S4 old version       : a version=1 cache header is rejected by prepare and never carried over.
 *   S5 truncated         : <header, header-size-mismatch and header-consistent-cut-record blobs are
 *                          never reused.
 *   S6 bad records       : bad checksum, page_sha / start_off / key_flags / identity mismatches,
 *                          misaligned or out-of-range slot rec_off, and forged header counts are
 *                          never reused.
 *   S10 optional proof    : a rules-enabled build without a replayed proof keeps a legal cache
 *                          identity (solver_version 0 with an all-zero digest), while a solver
 *                          version and a manifest digest stay a strict pair and an unproven
 *                          header can never adopt a proof-bearing record.
 *
 * Each scenario uses its own cache directory under <exeDir>. The Broker also uses
 * its per-user, integrity-specific DPAPI entropy file in LocalAppData.
 */

#define NOMINMAX
#include <windows.h>

#include "../../../native/g3/jitcache-broker.hpp"

#include <cstddef>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <functional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace fs = std::filesystem;

// ---------------------------------------------------------------- check harness

static int g_pass = 0;
static int g_fail = 0;

static void check(bool ok, const std::string &what) {
    if (ok) {
        ++g_pass;
        std::printf("[PASS] %s\n", what.c_str());
    } else {
        ++g_fail;
        std::printf("[FAIL] %s\n", what.c_str());
    }
}

static void section(const char *name) {
    std::printf("\n=== %s ===\n", name);
    std::fflush(stdout);
}

// ---------------------------------------------------------------- small file helpers

static bool read_all(const fs::path &p, std::vector<uint8_t> &out) {
    out.clear();
    HANDLE h = CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    bool ok = GetFileSizeEx(h, &sz) && sz.QuadPart >= 0 &&
              sz.QuadPart <= static_cast<LONGLONG>(CHRIX_JITCACHE_MAX_BYTES);
    if (ok) {
        out.resize(static_cast<size_t>(sz.QuadPart));
        size_t off = 0;
        while (off < out.size()) {
            DWORD want = static_cast<DWORD>((std::min<size_t>)(1u << 20, out.size() - off));
            DWORD got = 0;
            if (!ReadFile(h, out.data() + off, want, &got, nullptr) || got == 0) {
                ok = false;
                break;
            }
            off += got;
        }
        if (off != out.size()) ok = false;
    }
    CloseHandle(h);
    if (!ok) out.clear();
    return ok;
}

static bool write_all(const fs::path &p, const uint8_t *data, size_t len) {
    HANDLE h = CreateFileW(p.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    size_t off = 0;
    bool ok = true;
    while (off < len) {
        DWORD chunk = static_cast<DWORD>((std::min<size_t>)(1u << 20, len - off));
        DWORD written = 0;
        if (!WriteFile(h, data + off, chunk, &written, nullptr) || written != chunk) {
            ok = false;
            break;
        }
        off += written;
    }
    CloseHandle(h);
    if (!ok) DeleteFileW(p.c_str());
    return ok;
}

static bool fresh_dir(const fs::path &dir) {
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);
    return fs::is_directory(dir, ec);
}

static std::vector<std::wstring> list_names(const fs::path &dir) {
    std::vector<std::wstring> names;
    std::error_code ec;
    for (const auto &ent : fs::directory_iterator(dir, ec)) {
        if (ent.is_regular_file(ec)) names.push_back(ent.path().filename().wstring());
    }
    std::sort(names.begin(), names.end());
    return names;
}

static bool has_name(const std::vector<std::wstring> &names, const std::wstring &want) {
    return std::find(names.begin(), names.end(), want) != names.end();
}

static std::wstring cache_name(uint64_t tag, uint64_t seq) {
    return chrix_jc::hex64(tag) + L"-" + std::to_wstring(seq) + L".bin";
}

static void set_cache_dir(const fs::path &dir) {
    SetEnvironmentVariableW(L"CHRIX_NO_JITCACHE", nullptr);
    SetEnvironmentVariableW(L"CHRIX_JITCACHE_VCPUS", nullptr);
    SetEnvironmentVariableW(L"CHRIX_JITCACHE_DIR", dir.c_str());
}

// ---------------------------------------------------------------- broker telemetry helpers

static uint64_t jc_reason_count(uint32_t reason) {
    return chrix_jc::jitc_reason_count(reason);
}

struct TeleSnap {
    uint64_t c[chrix_jc::JITC_R_COUNT]{};
};

static TeleSnap tele_snap() {
    TeleSnap s;
    for (uint32_t i = 0; i < chrix_jc::JITC_R_COUNT; ++i) s.c[i] = jc_reason_count(i);
    return s;
}

static uint64_t tele_delta(const TeleSnap &a, const TeleSnap &b, uint32_t reason) {
    if (reason >= chrix_jc::JITC_R_COUNT || b.c[reason] < a.c[reason]) return 0;
    return b.c[reason] - a.c[reason];
}

// Minimal JSON boolean lookup for the chrix-aot.json build metadata next to each DLL.
static bool json_flag(const fs::path &jsonPath, const char *key, bool &found, bool &value) {
    found = false;
    value = false;
    std::vector<uint8_t> buf;
    if (!read_all(jsonPath, buf) || buf.empty()) return false;
    std::string text(buf.begin(), buf.end());
    std::string needle = std::string("\"") + key + "\"";
    size_t pos = 0;
    while ((pos = text.find(needle, pos)) != std::string::npos) {
        size_t p = pos + needle.size();
        while (p < text.size() && (text[p] == ' ' || text[p] == '\t' || text[p] == '\r' || text[p] == '\n')) ++p;
        if (p < text.size() && text[p] == ':') {
            ++p;
            while (p < text.size() && (text[p] == ' ' || text[p] == '\t' || text[p] == '\r' || text[p] == '\n')) ++p;
            if (text.compare(p, 4, "true") == 0) { found = true; value = true; return true; }
            if (text.compare(p, 5, "false") == 0) { found = true; value = false; return true; }
            return false;
        }
        pos += needle.size();
    }
    return false;
}

// ---------------------------------------------------------------- chrix-aot.dll direct API

struct AotApi {
    using ShaFn = void (*)(const uint8_t *, uint8_t *);
    using CompileFn = int (*)(const uint8_t *, uint16_t, uint16_t, uint8_t *, uint32_t, uint32_t *);
    using RuleIdFn = int (*)(JitRuleIdentity *);

    HMODULE mod = nullptr;
    ShaFn sha256_4k = nullptr;
    CompileFn compile_trace = nullptr;
    RuleIdFn rule_identity = nullptr;

    bool load(const fs::path &p) {
        mod = LoadLibraryExW(p.c_str(), nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
        if (!mod) return false;
        sha256_4k = reinterpret_cast<ShaFn>(reinterpret_cast<void *>(GetProcAddress(mod, "chrix_aot_sha256_4k")));
        compile_trace = reinterpret_cast<CompileFn>(
            reinterpret_cast<void *>(GetProcAddress(mod, "chrix_aot_jitcache_compile_trace")));
        rule_identity = reinterpret_cast<RuleIdFn>(
            reinterpret_cast<void *>(GetProcAddress(mod, "chrix_aot_rule_identity")));
        return ok();
    }
    bool ok() const {
        return mod != nullptr && sha256_4k != nullptr && compile_trace != nullptr && rule_identity != nullptr;
    }
    ~AotApi() {
        if (mod) FreeLibrary(mod);
    }
    AotApi() = default;
    AotApi(const AotApi &) = delete;
    AotApi &operator=(const AotApi &) = delete;
};

// ---------------------------------------------------------------- guest code pages

struct GuestPage {
    uint8_t b[4096];
    GuestPage() { std::memset(b, 0, sizeof(b)); }
};

// Page A: two compile-able entry points (offset 0 and offset 16).
static GuestPage make_page_a() {
    GuestPage p;
    // off 0: mov eax, 0x1234 ; add eax, 1 ; ret
    const uint8_t o0[] = {0xB8, 0x34, 0x12, 0x00, 0x00, 0x83, 0xC0, 0x01, 0xC3};
    std::memcpy(p.b + 0, o0, sizeof(o0));
    // off 16: inc eax ; jnz +1 (target 21) ; ret ; nop ; ret
    const uint8_t o16[] = {0xFF, 0xC0, 0x75, 0x01, 0xC3, 0x90, 0xC3};
    std::memcpy(p.b + 16, o16, sizeof(o16));
    return p;
}

// Page B: a distinct page with one entry point at offset 0.
static GuestPage make_page_b() {
    GuestPage p;
    // off 0: mov ecx, 7 ; inc ecx ; ret
    const uint8_t o0[] = {0xB9, 0x07, 0x00, 0x00, 0x00, 0xFF, 0xC1, 0xC3};
    std::memcpy(p.b + 0, o0, sizeof(o0));
    // off 64: xor eax, eax ; inc eax ; ret
    const uint8_t o64[] = {0x31, 0xC0, 0xFF, 0xC0, 0xC3};
    std::memcpy(p.b + 64, o64, sizeof(o64));
    return p;
}

// ---------------------------------------------------------------- record / blob helpers

static bool compile_direct(const AotApi &api, const GuestPage &pg, uint16_t off, uint16_t flags,
                           const JitRuleIdentity &wantId, std::vector<uint8_t> &recOut,
                           uint32_t *recBytesOut, uint16_t *nEntriesOut) {
    recOut.clear();
    if (recBytesOut) *recBytesOut = 0;
    if (nEntriesOut) *nEntriesOut = 0;
    if (!api.ok()) return false;
    uint8_t sha[32];
    uint64_t h[4];
    api.sha256_4k(pg.b, sha);
    std::memcpy(h, sha, 32);
    std::vector<uint8_t> out(65536u);
    uint32_t rb = 0;
    int rc = api.compile_trace(pg.b, off, flags, out.data(), static_cast<uint32_t>(out.size()), &rb);
    if (rc != 1 || rb < sizeof(JitTplHdr) || rb > out.size()) return false;
    out.resize(rb);
    const JitTplHdr *th = jitcache_validate_tpl(out.data(), 0u, rb, 0u);
    if (!th) return false;
    if (!jitc_identity_equal(&th->identity, &wantId)) return false;
    if (!jitc_matches_key(th, h, off, flags)) return false;
    if (th->key_flags != flags || th->n_entries == 0u) return false;
    if (jitc_checksum(th) != th->checksum) return false;
    if (recBytesOut) *recBytesOut = rb;
    if (nEntriesOut) *nEntriesOut = th->n_entries;
    recOut = std::move(out);
    return true;
}

struct RecSpec {
    uint64_t h[4];
    uint16_t off;
    uint16_t flags;
    std::vector<uint8_t> rec;
};

// Builds a cache blob with the same layout invariants the broker writes (open-addressing slots,
// 8-byte aligned recs_off, page ring linking for records sharing (page sha, flags)).
static std::vector<uint8_t> build_blob(uint64_t tag, const JitRuleIdentity &id,
                                       const std::vector<RecSpec> &recs, uint32_t version) {
    uint32_t nSlots = 256u;
    while (static_cast<uint64_t>(nSlots) < static_cast<uint64_t>(recs.size()) * 2u + 16u) nSlots <<= 1u;
    uint64_t recsOff = (sizeof(JitCacheHdr) + static_cast<uint64_t>(nSlots) * sizeof(JitCacheSlot) + 7ULL) & ~7ULL;
    uint64_t total = recsOff;
    for (const RecSpec &r : recs) total += static_cast<uint64_t>(r.rec.size());
    std::vector<uint8_t> blob(static_cast<size_t>(total), 0);

    auto *hdr = reinterpret_cast<JitCacheHdr *>(blob.data());
    hdr->magic = CHRIX_JITCACHE_MAGIC;
    hdr->version = version;
    hdr->build_tag = tag;
    hdr->total_bytes = static_cast<uint32_t>(total);
    hdr->n_slots = nSlots;
    hdr->n_records = static_cast<uint32_t>(recs.size());
    hdr->recs_off = static_cast<uint32_t>(recsOff);
    hdr->identity = id;

    auto *slots = reinterpret_cast<JitCacheSlot *>(blob.data() + sizeof(JitCacheHdr));
    uint32_t mask = nSlots - 1u;
    uint32_t rel = 0;
    std::vector<uint32_t> absOff(recs.size(), 0u);
    for (size_t i = 0; i < recs.size(); ++i) {
        const RecSpec &r = recs[i];
        uint32_t idx = static_cast<uint32_t>(jitc_slot_hash(r.h, r.off, r.flags)) & mask;
        while (slots[idx].rec_off != 0) idx = (idx + 1u) & mask;
        std::memcpy(slots[idx].h, r.h, 32u);
        slots[idx].off = r.off;
        slots[idx].flags = r.flags;
        slots[idx].rec_off = static_cast<uint32_t>(recsOff) + rel;
        absOff[i] = slots[idx].rec_off;
        std::memcpy(blob.data() + static_cast<size_t>(recsOff) + rel, r.rec.data(), r.rec.size());
        rel += static_cast<uint32_t>(r.rec.size());
    }

    for (size_t i = 0; i < recs.size(); ++i)
        reinterpret_cast<JitTplHdr *>(blob.data() + absOff[i])->page_next_off = 0u;
    std::vector<bool> done(recs.size(), false);
    for (size_t i = 0; i < recs.size(); ++i) {
        if (done[i]) continue;
        std::vector<std::pair<uint16_t, uint32_t>> grp;
        for (size_t j = i; j < recs.size(); ++j) {
            if (!done[j] && recs[j].flags == recs[i].flags && std::memcmp(recs[j].h, recs[i].h, 32) == 0) {
                grp.emplace_back(recs[j].off, absOff[j]);
                done[j] = true;
            }
        }
        if (grp.size() < 2) continue;
        std::sort(grp.begin(), grp.end());
        for (size_t k = 0; k < grp.size(); ++k) {
            uint32_t cur = grp[k].second;
            uint32_t nxt = grp[(k + 1) % grp.size()].second;
            reinterpret_cast<JitTplHdr *>(blob.data() + cur)->page_next_off = nxt;
        }
    }
    return blob;
}

static int find_slot_index(const std::vector<uint8_t> &blob, const uint64_t h[4], uint16_t off, uint16_t flags) {
    JitCacheHdr hdr{};
    std::memcpy(&hdr, blob.data(), sizeof(hdr));
    const auto *slots = reinterpret_cast<const JitCacheSlot *>(blob.data() + sizeof(JitCacheHdr));
    for (uint32_t i = 0; i < hdr.n_slots; ++i) {
        if (slots[i].rec_off != 0 && slots[i].off == off && slots[i].flags == flags &&
            std::memcmp(slots[i].h, h, 32) == 0)
            return static_cast<int>(i);
    }
    return -1;
}

static uint32_t find_slot_rec_off(const std::vector<uint8_t> &blob, const uint64_t h[4], uint16_t off, uint16_t flags) {
    int idx = find_slot_index(blob, h, off, flags);
    if (idx < 0) return 0;
    const auto *slots = reinterpret_cast<const JitCacheSlot *>(blob.data() + sizeof(JitCacheHdr));
    return slots[idx].rec_off;
}

static uint32_t count_slots_with_sha(const std::vector<uint8_t> &blob, const uint64_t h[4]) {
    JitCacheHdr hdr{};
    std::memcpy(&hdr, blob.data(), sizeof(hdr));
    const auto *slots = reinterpret_cast<const JitCacheSlot *>(blob.data() + sizeof(JitCacheHdr));
    uint32_t n = 0;
    for (uint32_t i = 0; i < hdr.n_slots; ++i) {
        if (slots[i].rec_off != 0 && std::memcmp(slots[i].h, h, 32) == 0) ++n;
    }
    return n;
}

// ---------------------------------------------------------------- miss section filling

struct MissEntrySpec {
    uint32_t page_idx;
    uint16_t off;
    uint16_t flags;
};

static bool fill_miss(chrix_jc::PreparedCache &pc, const std::vector<GuestPage> &pages,
                      const std::vector<MissEntrySpec> &entries) {
    if (!pc.missView) return false;
    auto *mh = static_cast<JitMissHdr *>(pc.missView);
    if (mh->magic != CHRIX_JITMISS_MAGIC || mh->version != CHRIX_JITCACHE_VER) return false;
    if (pages.size() > CHRIX_JITMISS_MAX_PAGES || entries.size() > CHRIX_JITMISS_MAX_ENTRIES) return false;
    mh->n_pages = 0u;
    mh->n_entries = 0u;
    MemoryBarrier();
    for (size_t i = 0; i < pages.size(); ++i) {
        std::memcpy(mh->pages[i].bytes, pages[i].b, 4096u);
        std::memset(mh->pages[i].sha256, 0, sizeof(mh->pages[i].sha256)); // broker recomputes SHA-256 itself
    }
    for (size_t i = 0; i < entries.size(); ++i) {
        mh->entries[i].page_idx = entries[i].page_idx;
        mh->entries[i].off = entries[i].off;
        mh->entries[i].flags = entries[i].flags;
    }
    MemoryBarrier();
    mh->n_pages = static_cast<uint32_t>(pages.size());
    mh->n_entries = static_cast<uint32_t>(entries.size());
    return true;
}

// ---------------------------------------------------------------- shared test context

struct Ctx {
    fs::path root, rundir, exe, onDll, offDll;
    uint64_t onTag = 0, offTag = 0;
    JitRuleIdentity onId{}, offId{};
    GuestPage pageA{}, pageB{};
    uint8_t shaA[32]{}, shaB[32]{};
    std::vector<uint8_t> recA0, recA16, recB0, recOffA0;
};

static void check_identity_features(const fs::path &dllPath, const JitRuleIdentity &id, const char *label) {
    fs::path jsonPath = fs::path(dllPath).replace_extension(L".json");
    bool found = false, val = false;
    if (!json_flag(jsonPath, "ruleStats", found, val) || !found) {
        std::printf("       (%s: no chrix-aot.json ruleStats metadata; feature-bit check skipped)\n", label);
        return;
    }
    uint16_t exp = 0;
    if (val) exp = static_cast<uint16_t>(JIT_RULE_STATS);
    if (json_flag(jsonPath, "incdecJcc", found, val) && found && val) exp |= static_cast<uint16_t>(JIT_RULE_INCDEC_JCC);
    // JIT_RULE_ALU_JCC=4 and JIT_RULE_SINGLE_PAGE=8 are fixed by tools/aot/aot_jitcache.h.
    if (json_flag(jsonPath, "aluJcc", found, val) && found && val) exp |= static_cast<uint16_t>(4u);
    if (json_flag(jsonPath, "singlePage", found, val) && found && val) exp |= static_cast<uint16_t>(8u);
    check(id.features == exp, std::string(label) + ": identity features match build metadata (ruleStats/incdec/alu/singlePage)");
}

static void section_preconditions(Ctx &c) {
    section("S0 preconditions: DLL rule identities + direct template compilation");
    AotApi on, off;
    check(on.load(c.onDll), "load on chrix-aot.dll");
    check(off.load(c.offDll), "load off chrix-aot.dll");
    if (!on.ok() || !off.ok()) return;

    check(on.rule_identity(&c.onId) == 1 && jitc_identity_valid(&c.onId), "on DLL exports valid rule identity");
    check(off.rule_identity(&c.offId) == 1 && jitc_identity_valid(&c.offId), "off DLL exports valid rule identity");
    check(!jitc_identity_equal(&c.onId, &c.offId), "on/off rule identities differ");
    check((c.onId.features & JIT_RULE_INCDEC_JCC) != 0 && (c.offId.features & JIT_RULE_INCDEC_JCC) == 0,
          "incdec_jcc feature bit set only in on DLL");
    check_identity_features(c.onDll, c.onId, "on DLL");
    check_identity_features(c.offDll, c.offId, "off DLL");

    c.onTag = chrix_jc::compute_aot_build_tag(c.onDll);
    c.offTag = chrix_jc::compute_aot_build_tag(c.offDll);
    check(c.onTag != 0 && c.offTag != 0 && c.onTag != c.offTag, "on/off DLL build tags nonzero and distinct");

    on.sha256_4k(c.pageA.b, c.shaA);
    on.sha256_4k(c.pageB.b, c.shaB);
    check(std::memcmp(c.shaA, c.shaB, 32) != 0, "pageA/pageB sha256 differ");

    uint32_t rb = 0;
    uint16_t ne = 0;
    check(compile_direct(on, c.pageA, 0, 0, c.onId, c.recA0, &rb, &ne), "direct compile on: pageA off0 -> valid record");
    std::printf("       on  pageA off0 : rec_bytes=%u n_entries=%u\n", static_cast<unsigned>(rb), static_cast<unsigned>(ne));
    check(compile_direct(on, c.pageA, 16, 0, c.onId, c.recA16, &rb, &ne), "direct compile on: pageA off16 -> valid record");
    std::printf("       on  pageA off16: rec_bytes=%u n_entries=%u\n", static_cast<unsigned>(rb), static_cast<unsigned>(ne));
    check(compile_direct(on, c.pageB, 0, 0, c.onId, c.recB0, &rb, &ne), "direct compile on: pageB off0 -> valid record");
    std::printf("       on  pageB off0 : rec_bytes=%u n_entries=%u\n", static_cast<unsigned>(rb), static_cast<unsigned>(ne));
    check(compile_direct(off, c.pageA, 0, 0, c.offId, c.recOffA0, &rb, &ne), "direct compile off: pageA off0 -> valid record");
    std::printf("       off pageA off0 : rec_bytes=%u n_entries=%u\n", static_cast<unsigned>(rb), static_cast<unsigned>(ne));
    check(!c.recA0.empty() && !c.recOffA0.empty() && c.recA0 != c.recOffA0,
          "on/off compiled records differ (embedded rule identity)");
}

// ---------------------------------------------------------------- S1 normal merge

static void scenario1_normal(Ctx &c) {
    section("S1 normal merge (prepare -> miss -> commit -> <tag>-1.bin)");
    fs::path dir = c.rundir / L"s1_normal";
    check(fresh_dir(dir), "fresh cache dir");
    set_cache_dir(dir);

    chrix_jc::PreparedCache pc{};
    chrix_jc::prepare(c.exe, c.onDll, pc);
    check(pc.buildTag == c.onTag, "prepare: buildTag == compute_aot_build_tag(on DLL)");
    check(pc.aotPath == c.onDll.wstring(), "prepare: aotPath == explicit on DLL");
    check(pc.cacheDir == dir.wstring(), "prepare: cacheDir == CHRIX_JITCACHE_DIR");
    check(pc.seq == 0 && pc.cachePath.empty(), "prepare: empty cache dir -> seq 0 and no cachePath");
    check(pc.roChildSec == nullptr && pc.roBytes == 0, "prepare: no RO cache section without existing blob");
    check(pc.missSec != nullptr && pc.missView != nullptr, "prepare: miss section created and mapped RW");
    DWORD hi = 0;
    check(pc.missSec != nullptr && GetHandleInformation(pc.missSec, &hi) && (hi & HANDLE_FLAG_INHERIT) != 0,
          "prepare: missSec handle is inheritable");
    if (pc.missView) {
        const auto *mh = static_cast<const JitMissHdr *>(pc.missView);
        check(mh->magic == CHRIX_JITMISS_MAGIC && mh->version == CHRIX_JITCACHE_VER,
              "prepare: miss header magic/version initialized");
        check(mh->max_pages == CHRIX_JITMISS_MAX_PAGES && mh->max_entries == CHRIX_JITMISS_MAX_ENTRIES,
              "prepare: miss header caps initialized");
        check(mh->n_pages == 0 && mh->n_entries == 0, "prepare: miss counters start at zero");
    }

    check(fill_miss(pc, {c.pageA}, {{0u, 0u, 0u}}), "miss filled (pageA, off 0, flags 0)");
    chrix_jc::commit(pc);
    check(pc.missView == nullptr && pc.missSec == nullptr && pc.roChildSec == nullptr && pc.roBytes == 0,
          "commit: all handles released");

    auto names = list_names(dir);
    check(names.size() == 1 && names[0] == cache_name(c.onTag, 1), "commit: wrote exactly <tag>-1.bin");

    std::vector<uint8_t> blob;
    check(read_all(dir / cache_name(c.onTag, 1), blob), "read <tag>-1.bin");
    JitCacheHdr hdr{};
    bool hdrOk = !blob.empty() && chrix_jc::is_valid_cache_blob(blob, c.onTag, hdr);
    check(hdrOk, "S1 blob passes is_valid_cache_blob");
    if (hdrOk) {
        check(hdr.magic == CHRIX_JITCACHE_MAGIC && hdr.version == CHRIX_JITCACHE_VER, "S1 header magic/version");
        check(hdr.build_tag == c.onTag && hdr.total_bytes == static_cast<uint32_t>(blob.size()),
              "S1 header build_tag/total_bytes");
        check(hdr.n_records == 1 && hdr.n_slots >= 256 && (hdr.n_slots & (hdr.n_slots - 1)) == 0,
              "S1 header record/slot accounting");
        check(jitc_identity_equal(&hdr.identity, &c.onId), "S1 header identity == on DLL identity");
    }
    const JitTplHdr *th = jitcache_lookup(blob.data(), static_cast<uint32_t>(blob.size()), c.onTag, c.shaA, 0, 0);
    check(th != nullptr, "S1 lookup(pageA,0,flags0) hits the merged record");
    if (th) {
        check(th->n_entries >= 1u && reinterpret_cast<const JitTplEntry *>(th + 1)->start_off == 0,
              "S1 record entry starts at off 0");
        check(th->key_flags == 0 && th->page_next_off == 0, "S1 single record: key_flags 0, page_next_off 0");
        check(jitc_checksum(th) == th->checksum, "S1 record checksum valid");
        check(jitc_identity_equal(&th->identity, &c.onId), "S1 record identity == on DLL identity");
        uint64_t hA[4];
        std::memcpy(hA, c.shaA, 32);
        check(jitc_matches_key(th, hA, 0, 0), "S1 record key matches (shaA,0,0)");
        bool same = static_cast<size_t>(th->rec_bytes) == c.recA0.size() &&
                    std::memcmp(th, c.recA0.data(), c.recA0.size()) == 0;
        check(same, "S1 merged record bytes == direct compiled template bytes");
        check(count_slots_with_sha(blob, hA) == 1, "S1 exactly one slot for pageA");
    }
    check(jitcache_lookup(blob.data(), static_cast<uint32_t>(blob.size()), c.onTag, c.shaA, 0, 1) == nullptr,
          "S1 lookup with different flags misses");
    check(jitcache_lookup(blob.data(), static_cast<uint32_t>(blob.size()), c.onTag, c.shaB, 0, 0) == nullptr,
          "S1 lookup with different page sha misses");
    check(jitcache_lookup(blob.data(), static_cast<uint32_t>(blob.size()), c.onTag + 1, c.shaA, 0, 0) == nullptr,
          "S1 lookup with wrong build tag misses");

    // CHRIX_NO_JITCACHE=1 must disable the whole path
    SetEnvironmentVariableW(L"CHRIX_NO_JITCACHE", L"1");
    chrix_jc::PreparedCache pc2{};
    chrix_jc::prepare(c.exe, c.onDll, pc2);
    check(pc2.missSec == nullptr && pc2.missView == nullptr && pc2.roChildSec == nullptr &&
              pc2.buildTag == 0 && pc2.cacheDir.empty(),
          "CHRIX_NO_JITCACHE=1 disables prepare");
    chrix_jc::commit(pc2);
    names = list_names(dir);
    check(names.size() == 1 && names[0] == cache_name(c.onTag, 1), "CHRIX_NO_JITCACHE=1 commit leaves cache untouched");
    SetEnvironmentVariableW(L"CHRIX_NO_JITCACHE", nullptr);
}

// ---------------------------------------------------------------- S2 second merge

static void scenario2_second(Ctx &c) {
    section("S2 second merge (carry-over + new records + page ring + GC + no-miss no-op)");
    fs::path dir = c.rundir / L"s2_second";
    check(fresh_dir(dir), "fresh cache dir");
    set_cache_dir(dir);
    uint64_t hA[4];
    std::memcpy(hA, c.shaA, 32);

    // First commit: pageA off 0
    chrix_jc::PreparedCache pc{};
    chrix_jc::prepare(c.exe, c.onDll, pc);
    check(fill_miss(pc, {c.pageA}, {{0u, 0u, 0u}}), "first miss filled (pageA, off 0, flags 0)");
    chrix_jc::commit(pc);

    std::vector<uint8_t> blob1;
    check(read_all(dir / cache_name(c.onTag, 1), blob1), "first commit wrote <tag>-1.bin");
    JitCacheHdr hdr1{};
    check(chrix_jc::is_valid_cache_blob(blob1, c.onTag, hdr1) && hdr1.n_records == 1,
          "first blob valid with 1 record");
    const JitTplHdr *oldTh = jitcache_lookup(blob1.data(), static_cast<uint32_t>(blob1.size()), c.onTag, c.shaA, 0, 0);
    check(oldTh != nullptr, "first blob lookup(pageA,0) hits");
    std::vector<uint8_t> oldRec;
    if (oldTh) oldRec.assign(reinterpret_cast<const uint8_t *>(oldTh),
                             reinterpret_cast<const uint8_t *>(oldTh) + oldTh->rec_bytes);

    // Second prepare must expose -1.bin as an inherited RO section and reset miss counters
    chrix_jc::PreparedCache pc2{};
    chrix_jc::prepare(c.exe, c.onDll, pc2);
    check(pc2.seq == 1 && pc2.cachePath == (dir / cache_name(c.onTag, 1)).wstring(),
          "second prepare: seq 1 and cachePath == <tag>-1.bin");
    check(pc2.roChildSec != nullptr && pc2.roBytes == static_cast<uint32_t>(blob1.size()),
          "second prepare: RO section handle for -1.bin with full size");
    DWORD hi = 0;
    check(pc2.roChildSec != nullptr && GetHandleInformation(pc2.roChildSec, &hi) && (hi & HANDLE_FLAG_INHERIT) != 0,
          "second prepare: RO child section is inheritable");
    if (pc2.roChildSec) {
        void *mv = MapViewOfFile(pc2.roChildSec, FILE_MAP_READ, 0, 0, 0);
        bool match = false;
        if (mv) {
            match = std::memcmp(mv, blob1.data(), sizeof(JitCacheHdr)) == 0;
            UnmapViewOfFile(mv);
        }
        check(match, "second prepare: RO section header matches -1.bin");
    }
    if (pc2.missView) {
        const auto *mh2 = static_cast<const JitMissHdr *>(pc2.missView);
        check(mh2->magic == CHRIX_JITMISS_MAGIC && mh2->n_pages == 0 && mh2->n_entries == 0,
              "second prepare: fresh miss header counters");
    }
    check(fill_miss(pc2, {c.pageA, c.pageB}, {{0u, 16u, 0u}, {1u, 0u, 0u}}),
          "second miss filled (pageA off16 + pageB off0)");
    TeleSnap cSnap0 = tele_snap();
    chrix_jc::commit(pc2);
    TeleSnap cSnap1 = tele_snap();
    check(pc2.missView == nullptr && pc2.missSec == nullptr && pc2.roChildSec == nullptr,
          "second commit released all handles");
    check(tele_delta(cSnap0, cSnap1, chrix_jc::JITC_R_CARRY_RECORD) == 1 &&
              tele_delta(cSnap0, cSnap1, chrix_jc::JITC_R_COLD_COMPILE) == 2 &&
              tele_delta(cSnap0, cSnap1, chrix_jc::JITC_R_WRITE_OK) == 1,
          "second commit telemetry: 1 carry + 2 cold_compile + write_ok");
    check(pc2.carried == 1 && pc2.compiled == 2 && pc2.compiledRejected == 0 && pc2.discarded == 0 &&
              pc2.commitReason == chrix_jc::JITC_R_WRITE_OK,
          "second commit session summary: carried=1 compiled=2 discarded=0 write_ok");

    auto names = list_names(dir);
    check(names.size() == 1 && names[0] == cache_name(c.onTag, 2),
          "second commit: only <tag>-2.bin remains (old seq GC'd)");
    std::vector<uint8_t> blob2;
    check(read_all(dir / cache_name(c.onTag, 2), blob2), "read <tag>-2.bin");
    JitCacheHdr hdr2{};
    bool hdr2Ok = chrix_jc::is_valid_cache_blob(blob2, c.onTag, hdr2);
    check(hdr2Ok && hdr2.n_records == 3, "second blob valid and merged 3 records (1 carried over + 2 new)");

    const JitTplHdr *t0 = jitcache_lookup(blob2.data(), static_cast<uint32_t>(blob2.size()), c.onTag, c.shaA, 0, 0);
    const JitTplHdr *t16 = jitcache_lookup(blob2.data(), static_cast<uint32_t>(blob2.size()), c.onTag, c.shaA, 16, 0);
    const JitTplHdr *tb = jitcache_lookup(blob2.data(), static_cast<uint32_t>(blob2.size()), c.onTag, c.shaB, 0, 0);
    check(t0 != nullptr && t16 != nullptr && tb != nullptr, "second blob lookups (A,0) (A,16) (B,0) all hit");
    if (t0 && oldRec.size() >= sizeof(JitTplHdr)) {
        bool same = static_cast<size_t>(t0->rec_bytes) == oldRec.size();
        if (same) {
            // carried-over record must be byte-identical except the broker-rewritten page_next_off
            const size_t pno = offsetof(JitTplHdr, page_next_off);
            same = std::memcmp(t0, oldRec.data(), pno) == 0 &&
                   std::memcmp(reinterpret_cast<const uint8_t *>(t0) + pno + sizeof(uint32_t),
                               oldRec.data() + pno + sizeof(uint32_t),
                               oldRec.size() - pno - sizeof(uint32_t)) == 0;
        }
        check(same, "carried-over record identical to -1.bin record except page_next_off");
    }
    if (t0 && t16) {
        uint32_t o0 = find_slot_rec_off(blob2, hA, 0, 0);
        uint32_t o16 = find_slot_rec_off(blob2, hA, 16, 0);
        check(o0 != 0 && o16 != 0 && o0 != o16, "slot rec_off for both pageA records located");
        check(t0->page_next_off == o16 && t16->page_next_off == o0,
              "pageA ring: two records linked circularly via page_next_off");
        check(t16->key_flags == 0 && reinterpret_cast<const JitTplEntry *>(t16 + 1)->start_off == 16,
              "pageA off16 record key/entry binding");
    }
    if (tb) check(tb->page_next_off == 0, "pageB single record keeps page_next_off == 0");

    // Third prepare+commit with zero miss entries must not rewrite anything
    chrix_jc::PreparedCache pc3{};
    chrix_jc::prepare(c.exe, c.onDll, pc3);
    check(pc3.seq == 2 && pc3.roChildSec != nullptr, "third prepare: sees -2.bin as RO section");
    chrix_jc::commit(pc3);
    check(pc3.roChildSec == nullptr && pc3.missSec == nullptr, "third commit released all handles");
    names = list_names(dir);
    check(names.size() == 1 && names[0] == cache_name(c.onTag, 2),
          "empty-miss commit: no new cache file, <tag>-2.bin untouched");
}

// ---------------------------------------------------------------- S3 different identity

static void scenario3_identity(Ctx &c) {
    section("S3 different rule identity cannot reuse foreign records");
    uint64_t hA[4];
    std::memcpy(hA, c.shaA, 32);

    // 3a: off DLL produces its own cache file under its own build tag
    fs::path dirOff = c.rundir / L"s3_off";
    check(fresh_dir(dirOff), "3a fresh off-DLL cache dir");
    set_cache_dir(dirOff);
    chrix_jc::PreparedCache po{};
    chrix_jc::prepare(c.exe, c.offDll, po);
    check(po.buildTag == c.offTag && po.buildTag != c.onTag, "3a off prepare: buildTag == off DLL tag (!= on tag)");
    check(fill_miss(po, {c.pageA}, {{0u, 0u, 0u}}), "3a off miss filled (pageA, off 0)");
    chrix_jc::commit(po);
    auto names = list_names(dirOff);
    check(names.size() == 1 && names[0] == cache_name(c.offTag, 1), "3a off commit wrote <offTag>-1.bin");
    std::vector<uint8_t> offBlob;
    check(read_all(dirOff / cache_name(c.offTag, 1), offBlob), "3a read <offTag>-1.bin");
    JitCacheHdr offHdr{};
    bool offHdrOk = chrix_jc::is_valid_cache_blob(offBlob, c.offTag, offHdr);
    check(offHdrOk, "3a off blob valid under off tag");
    if (offHdrOk) {
        check(jitc_identity_equal(&offHdr.identity, &c.offId) && !jitc_identity_equal(&offHdr.identity, &c.onId),
              "3a off blob carries off identity only");
        check(offBlob.size() == static_cast<size_t>(offHdr.recs_off) + c.recOffA0.size(),
              "3a off blob record payload size == direct off compile");
    }
    const JitTplHdr *offTh = jitcache_lookup(offBlob.data(), static_cast<uint32_t>(offBlob.size()), c.offTag, c.shaA, 0, 0);
    check(offTh != nullptr && jitc_identity_equal(&offTh->identity, &c.offId),
          "3a off blob lookup(pageA,0) hits with off identity");
    check(jitcache_lookup(offBlob.data(), static_cast<uint32_t>(offBlob.size()), c.onTag, c.shaA, 0, 0) == nullptr,
          "3a off blob rejected under the on build tag");

    // 3b: self-consistent foreign-identity blob planted under the on build tag filename
    fs::path dirPlant = c.rundir / L"s3_plant";
    check(fresh_dir(dirPlant), "3b fresh planted cache dir");
    std::vector<uint8_t> foreign;
    {
        RecSpec rsOff{};
        std::memcpy(rsOff.h, hA, 32);
        rsOff.off = 0;
        rsOff.flags = 0;
        rsOff.rec = c.recOffA0;
        foreign = build_blob(c.onTag, c.offId, std::vector<RecSpec>{rsOff}, CHRIX_JITCACHE_VER);
        JitCacheHdr fh{};
        check(chrix_jc::is_valid_cache_blob(foreign, c.onTag, fh), "3b foreign-identity blob structurally valid under on tag");
        check(jitc_identity_equal(&fh.identity, &c.offId), "3b foreign-identity blob header identity == off identity");
        check(jitcache_lookup(foreign.data(), static_cast<uint32_t>(foreign.size()), c.onTag, c.shaA, 0, 0) != nullptr,
              "3b foreign-identity blob lookup(pageA) succeeds under its own identity");
    }
    check(write_all(dirPlant / cache_name(c.onTag, 1), foreign.data(), foreign.size()),
          "3b plant foreign-identity blob as <onTag>-1.bin");
    set_cache_dir(dirPlant);
    chrix_jc::PreparedCache pp{};
    chrix_jc::prepare(c.exe, c.onDll, pp);
    check(pp.seq == 1 && !pp.roChildSec && !pp.picChildSec && !pp.roBytes &&
              pp.prepareReason == chrix_jc::JITC_R_DISCARD_SEAL,
          "3b structurally valid foreign-identity blob lacks provenance");
    check(fill_miss(pp, {c.pageB}, {{0u, 0u, 0u}}), "3b miss filled (pageB, off 0)");
    TeleSnap idSnap0 = tele_snap();
    chrix_jc::commit(pp);
    TeleSnap idSnap1 = tele_snap();
    check(tele_delta(idSnap0, idSnap1, chrix_jc::JITC_R_DISCARD_SEAL) == 1 && pp.carried == 0,
          "3b merge rejects unsealed foreign header before using its identity");
    names = list_names(dirPlant);
    check(names.size() == 1 && names[0] == cache_name(c.onTag, 2), "3b commit wrote <onTag>-2.bin and GC'd planted -1.bin");
    std::vector<uint8_t> merged;
    check(read_all(dirPlant / cache_name(c.onTag, 2), merged), "3b read merged blob");
    JitCacheHdr mh{};
    bool mhOk = chrix_jc::is_valid_cache_blob(merged, c.onTag, mh);
    check(mhOk, "3b merged blob valid under on tag");
    if (mhOk) {
        check(jitc_identity_equal(&mh.identity, &c.onId), "3b merged header identity == on identity");
        check(mh.n_records == 1, "3b merged blob has only the fresh record (foreign identity dropped)");
    }
    check(jitcache_lookup(merged.data(), static_cast<uint32_t>(merged.size()), c.onTag, c.shaB, 0, 0) != nullptr,
          "3b fresh pageB record present");
    check(jitcache_lookup(merged.data(), static_cast<uint32_t>(merged.size()), c.onTag, c.shaA, 0, 0) == nullptr,
          "3b foreign pageA record NOT carried over");
    check(count_slots_with_sha(merged, hA) == 0, "3b no slot references pageA");

    // 3c: same-tag blob with on header identity but a record carrying the foreign identity
    fs::path dirRec = c.rundir / L"s3_recid";
    check(fresh_dir(dirRec), "3c fresh record-identity dir");
    {
        RecSpec rs{};
        std::memcpy(rs.h, hA, 32);
        rs.off = 0;
        rs.flags = 0;
        rs.rec = c.recA0;
        auto *rth = reinterpret_cast<JitTplHdr *>(rs.rec.data());
        rth->identity = c.offId;            // foreign identity inside the record
        rth->checksum = jitc_checksum(rth); // keep the record checksum self-consistent
        std::vector<uint8_t> crafted = build_blob(c.onTag, c.onId, std::vector<RecSpec>{rs}, CHRIX_JITCACHE_VER);
        JitCacheHdr ch{};
        check(chrix_jc::is_valid_cache_blob(crafted, c.onTag, ch), "3c crafted blob header valid");
        check(jitcache_lookup(crafted.data(), static_cast<uint32_t>(crafted.size()), c.onTag, c.shaA, 0, 0) == nullptr,
              "3c crafted blob lookup rejects foreign-identity record");
        check(write_all(dirRec / cache_name(c.onTag, 1), crafted.data(), crafted.size()),
              "3c write crafted <onTag>-1.bin");
    }
    set_cache_dir(dirRec);
    chrix_jc::PreparedCache pr{};
    chrix_jc::prepare(c.exe, c.onDll, pr);
    check(!pr.roChildSec && !pr.picChildSec && pr.prepareReason == chrix_jc::JITC_R_DISCARD_SEAL,
          "3c no section for unsealed foreign record");
    check(fill_miss(pr, {c.pageB}, {{0u, 0u, 0u}}), "3c miss filled (pageB, off 0)");
    chrix_jc::commit(pr);
    std::vector<uint8_t> blob3c;
    check(read_all(dirRec / cache_name(c.onTag, 2), blob3c), "3c commit wrote <onTag>-2.bin");
    JitCacheHdr h3c{};
    bool h3cOk = chrix_jc::is_valid_cache_blob(blob3c, c.onTag, h3c);
    check(h3cOk && h3c.n_records == 1, "3c merged blob valid with only fresh record");
    check(jitcache_lookup(blob3c.data(), static_cast<uint32_t>(blob3c.size()), c.onTag, c.shaB, 0, 0) != nullptr,
          "3c fresh pageB record present");
    check(jitcache_lookup(blob3c.data(), static_cast<uint32_t>(blob3c.size()), c.onTag, c.shaA, 0, 0) == nullptr,
          "3c foreign-identity record not reused");
    check(count_slots_with_sha(blob3c, hA) == 0, "3c no pageA slot in merged blob");

    // 3d: an off-tag cache file is invisible to the on DLL prepare/commit
    fs::path dirIso = c.rundir / L"s3_iso";
    check(fresh_dir(dirIso), "3d fresh isolation dir");
    check(write_all(dirIso / cache_name(c.offTag, 1), offBlob.data(), offBlob.size()), "3d write only <offTag>-1.bin");
    set_cache_dir(dirIso);
    chrix_jc::PreparedCache pi{};
    chrix_jc::prepare(c.exe, c.onDll, pi);
    check(pi.seq == 0 && pi.cachePath.empty() && pi.roChildSec == nullptr, "3d on prepare ignores off-tag cache file");
    check(fill_miss(pi, {c.pageB}, {{0u, 0u, 0u}}), "3d miss filled (pageB, off 0)");
    chrix_jc::commit(pi);
    names = list_names(dirIso);
    check(names.size() == 2 && has_name(names, cache_name(c.onTag, 1)) && has_name(names, cache_name(c.offTag, 1)),
          "3d commit adds <onTag>-1.bin without touching <offTag>-1.bin");
    std::vector<uint8_t> isoOn;
    check(read_all(dirIso / cache_name(c.onTag, 1), isoOn), "3d read <onTag>-1.bin");
    JitCacheHdr hIso{};
    check(chrix_jc::is_valid_cache_blob(isoOn, c.onTag, hIso) && hIso.n_records == 1, "3d on blob valid with 1 record");
    check(jitcache_lookup(isoOn.data(), static_cast<uint32_t>(isoOn.size()), c.onTag, c.shaB, 0, 0) != nullptr,
          "3d on blob has pageB record");
    std::vector<uint8_t> isoOff;
    check(read_all(dirIso / cache_name(c.offTag, 1), isoOff) && isoOff == offBlob,
          "3d <offTag>-1.bin bytes unchanged");
}

// ---------------------------------------------------------------- S4 old version

static void scenario4_old_version(Ctx &c) {
    section("S4 old-version cache blob cannot be reused");
    uint64_t hA[4];
    std::memcpy(hA, c.shaA, 32);
    fs::path dir = c.rundir / L"s4_oldver";
    check(fresh_dir(dir), "fresh dir");

    RecSpec rs{};
    std::memcpy(rs.h, hA, 32);
    rs.off = 0;
    rs.flags = 0;
    rs.rec = c.recA0;
    std::vector<uint8_t> crafted = build_blob(c.onTag, c.onId, std::vector<RecSpec>{rs}, 1u); // version = 1
    {
        JitCacheHdr hv1{};
        std::memcpy(&hv1, crafted.data(), sizeof(hv1));
        check(hv1.version == 1u && hv1.magic == CHRIX_JITCACHE_MAGIC && hv1.n_records == 1u, "crafted v1 blob header");
        JitCacheHdr hv2 = hv1;
        hv2.version = CHRIX_JITCACHE_VER;
        check(chrix_jc::is_valid_cache_hdr(hv2, crafted.size(), c.onTag),
              "same blob with current version would validate (only version differs)");
    }
    check(write_all(dir / cache_name(c.onTag, 1), crafted.data(), crafted.size()), "write v1 <onTag>-1.bin");
    set_cache_dir(dir);

    chrix_jc::PreparedCache pc{};
    TeleSnap vSnap0 = tele_snap();
    chrix_jc::prepare(c.exe, c.onDll, pc);
    TeleSnap vSnap1 = tele_snap();
    check(pc.seq == 1, "prepare sees v1 file as latest seq 1");
    check(pc.roChildSec == nullptr && pc.roBytes == 0, "prepare rejects v1 header (no RO section)");
    check(pc.prepareReason == chrix_jc::JITC_R_DISCARD_VERSION &&
              tele_delta(vSnap0, vSnap1, chrix_jc::JITC_R_DISCARD_VERSION) == 1,
          "prepare telemetry: v1 header recorded discard_version");
    check(fill_miss(pc, {c.pageB}, {{0u, 0u, 0u}}), "miss filled (pageB, off 0)");
    chrix_jc::commit(pc);

    auto names = list_names(dir);
    check(names.size() == 1 && names[0] == cache_name(c.onTag, 2), "commit wrote <onTag>-2.bin and GC'd v1 file");
    std::vector<uint8_t> merged;
    check(read_all(dir / cache_name(c.onTag, 2), merged), "read merged blob");
    JitCacheHdr mh{};
    bool ok = chrix_jc::is_valid_cache_blob(merged, c.onTag, mh);
    check(ok && mh.n_records == 1, "merged blob valid with 1 record");
    check(jitcache_lookup(merged.data(), static_cast<uint32_t>(merged.size()), c.onTag, c.shaB, 0, 0) != nullptr,
          "fresh pageB record present");
    check(jitcache_lookup(merged.data(), static_cast<uint32_t>(merged.size()), c.onTag, c.shaA, 0, 0) == nullptr,
          "v1 pageA record not reused");
    check(count_slots_with_sha(merged, hA) == 0, "no pageA slot in merged blob");
}

// ---------------------------------------------------------------- S5 truncated blobs

static void scenario5_truncated(Ctx &c) {
    section("S5 truncated cache blobs cannot be reused");
    uint64_t hA[4];
    std::memcpy(hA, c.shaA, 32);
    RecSpec rs{};
    std::memcpy(rs.h, hA, 32);
    rs.off = 0;
    rs.flags = 0;
    rs.rec = c.recA0;
    std::vector<uint8_t> valid = build_blob(c.onTag, c.onId, std::vector<RecSpec>{rs}, CHRIX_JITCACHE_VER);
    {
        JitCacheHdr vh{};
        check(chrix_jc::is_valid_cache_blob(valid, c.onTag, vh) && vh.n_records == 1, "S5 base blob valid");
    }

    auto run_case = [&](const wchar_t *sub, const char *label, const std::vector<uint8_t> &planted,
                        uint32_t expectedReason) {
        fs::path dir = c.rundir / sub;
        check(fresh_dir(dir), std::string("5 ") + label + ": fresh dir");
        check(write_all(dir / cache_name(c.onTag, 1), planted.data(), planted.size()),
              std::string("5 ") + label + ": plant <onTag>-1.bin");
        set_cache_dir(dir);
        chrix_jc::PreparedCache pc{};
        chrix_jc::prepare(c.exe, c.onDll, pc);
        check(!pc.roChildSec && !pc.picChildSec && pc.roBytes == 0, std::string("5 ") + label + ": no cache sections");
        check(pc.prepareReason == expectedReason, std::string("5 ") + label + ": discard reason");
        check(fill_miss(pc, {c.pageB}, {{0u, 0u, 0u}}), std::string("5 ") + label + ": miss filled");
        chrix_jc::commit(pc);
        auto names = list_names(dir);
        check(names.size() == 1 && names[0] == cache_name(c.onTag, 2),
              std::string("5 ") + label + ": wrote <onTag>-2.bin and GC'd -1.bin");
        std::vector<uint8_t> merged;
        bool rd = read_all(dir / cache_name(c.onTag, 2), merged);
        JitCacheHdr mh{};
        bool ok = rd && chrix_jc::is_valid_cache_blob(merged, c.onTag, mh);
        check(ok && mh.n_records == 1, std::string("5 ") + label + ": merged blob valid with only the fresh record");
        check(ok && jitcache_lookup(merged.data(), static_cast<uint32_t>(merged.size()), c.onTag, c.shaB, 0, 0) != nullptr,
              std::string("5 ") + label + ": fresh pageB record present");
        check(ok && jitcache_lookup(merged.data(), static_cast<uint32_t>(merged.size()), c.onTag, c.shaA, 0, 0) == nullptr,
              std::string("5 ") + label + ": truncated pageA record not reused");
        check(ok && count_slots_with_sha(merged, hA) == 0,
              std::string("5 ") + label + ": no pageA slot in merged blob");
    };

    // 5a: shorter than JitCacheHdr
    std::vector<uint8_t> t1(valid.begin(), valid.begin() + 40);
    run_case(L"s5a_hdr_short", "5a <header", t1, chrix_jc::JITC_R_DISCARD_SIZE);

    // 5b: truncated in record area, header total_bytes still claims the original size
    std::vector<uint8_t> t2(valid.begin(), valid.end() - 64);
    {
        JitCacheHdr h2{};
        std::memcpy(&h2, t2.data(), sizeof(h2));
        check(h2.total_bytes != static_cast<uint32_t>(t2.size()), "5b header total_bytes still claims full size");
        check(!chrix_jc::is_valid_cache_blob(t2, c.onTag, h2), "5b header/file-size mismatch rejected by validator");
    }
    run_case(L"s5b_total_mismatch", "5b header total mismatch", t2, chrix_jc::JITC_R_DISCARD_SIZE);

    // 5c: record cut, header total_bytes patched to be self-consistent
    std::vector<uint8_t> t3(valid.begin(), valid.end() - 8);
    {
        JitCacheHdr h3{};
        std::memcpy(&h3, t3.data(), sizeof(h3));
        h3.total_bytes = static_cast<uint32_t>(t3.size());
        std::memcpy(t3.data(), &h3, sizeof(h3));
        check(chrix_jc::is_valid_cache_hdr(h3, t3.size(), c.onTag),
              "5c patched header self-consistent (accepted by header validator)");
        uint32_t recOff = find_slot_rec_off(t3, hA, 0, 0);
        check(recOff != 0 && jitcache_validate_tpl(t3.data(), h3.recs_off, h3.total_bytes, recOff) == nullptr,
              "5c cut record rejected by jitcache_validate_tpl");
    }
    run_case(L"s5c_cut_record", "5c cut record", t3, chrix_jc::JITC_R_DISCARD_SEAL);
}

// ---------------------------------------------------------------- S6 corrupted records

static void scenario6_bad_records(Ctx &c) {
    section("S6 corrupted records cannot be reused");
    uint64_t hA[4];
    std::memcpy(hA, c.shaA, 32);

    auto run_mutation = [&](const wchar_t *sub, const char *label, bool expectHeaderValid,
                            const std::function<void(std::vector<uint8_t> &, uint32_t, int)> &mutate) {
        fs::path dir = c.rundir / sub;
        check(fresh_dir(dir), std::string("6 ") + label + ": fresh dir");
        RecSpec rs{};
        std::memcpy(rs.h, hA, 32);
        rs.off = 0;
        rs.flags = 0;
        rs.rec = c.recA0;
        std::vector<uint8_t> blob = build_blob(c.onTag, c.onId, std::vector<RecSpec>{rs}, CHRIX_JITCACHE_VER);
        uint32_t recOff = find_slot_rec_off(blob, hA, 0, 0);
        int slotIdx = find_slot_index(blob, hA, 0, 0);
        check(recOff != 0 && slotIdx >= 0, std::string("6 ") + label + ": base blob slot located");
        if (recOff == 0 || slotIdx < 0) return;
        mutate(blob, recOff, slotIdx);
        {
            JitCacheHdr h{};
            bool hv = chrix_jc::is_valid_cache_blob(blob, c.onTag, h);
            check(hv == expectHeaderValid, std::string("6 ") + label + ": crafted header validity expectation");
            if (hv) {
                check(jitcache_lookup(blob.data(), static_cast<uint32_t>(blob.size()), c.onTag, c.shaA, 0, 0) == nullptr,
                      std::string("6 ") + label + ": crafted record rejected by jitcache_lookup");
            }
        }
        check(write_all(dir / cache_name(c.onTag, 1), blob.data(), blob.size()),
              std::string("6 ") + label + ": plant <onTag>-1.bin");
        set_cache_dir(dir);
        chrix_jc::PreparedCache pc{};
        chrix_jc::prepare(c.exe, c.onDll, pc);
        check(!pc.roChildSec && !pc.picChildSec && !pc.roBytes &&
                  pc.prepareReason == (expectHeaderValid ? chrix_jc::JITC_R_DISCARD_SEAL : chrix_jc::JITC_R_DISCARD_LAYOUT),
              std::string("6 ") + label + ": no sections and specific discard reason");
        check(fill_miss(pc, {c.pageB}, {{0u, 0u, 0u}}), std::string("6 ") + label + ": miss filled");
        chrix_jc::commit(pc);
        auto names = list_names(dir);
        check(names.size() == 1 && names[0] == cache_name(c.onTag, 2),
              std::string("6 ") + label + ": wrote <onTag>-2.bin and GC'd -1.bin");
        std::vector<uint8_t> merged;
        bool rd = read_all(dir / cache_name(c.onTag, 2), merged);
        JitCacheHdr mh{};
        bool ok = rd && chrix_jc::is_valid_cache_blob(merged, c.onTag, mh);
        check(ok && mh.n_records == 1, std::string("6 ") + label + ": merged blob valid with only fresh record");
        check(ok && jitcache_lookup(merged.data(), static_cast<uint32_t>(merged.size()), c.onTag, c.shaB, 0, 0) != nullptr,
              std::string("6 ") + label + ": fresh pageB record present");
        check(ok && jitcache_lookup(merged.data(), static_cast<uint32_t>(merged.size()), c.onTag, c.shaA, 0, 0) == nullptr,
              std::string("6 ") + label + ": corrupted pageA record not reused");
        check(ok && count_slots_with_sha(merged, hA) == 0,
              std::string("6 ") + label + ": no pageA slot in merged blob");
    };

    // 6a: stale checksum after a payload byte flip (inside the record, after JitTplHdr)
    run_mutation(L"s6a_bad_checksum", "6a bad checksum", true,
                 [](std::vector<uint8_t> &b, uint32_t recOff, int) {
                     b[recOff + static_cast<uint32_t>(sizeof(JitTplHdr))] ^= 0xFFu;
                 });

    // 6b: record page_sha does not match the slot key (checksum recomputed)
    run_mutation(L"s6b_key_sha", "6b page_sha mismatch", true,
                 [](std::vector<uint8_t> &b, uint32_t recOff, int) {
                     auto *th = reinterpret_cast<JitTplHdr *>(b.data() + recOff);
                     th->page_sha[0] ^= 1ULL;
                     th->checksum = jitc_checksum(th);
                 });

    // 6c: first entry start_off does not match the slot offset (checksum recomputed)
    run_mutation(L"s6c_entry_off", "6c entry start_off mismatch", true,
                 [](std::vector<uint8_t> &b, uint32_t recOff, int) {
                     auto *th = reinterpret_cast<JitTplHdr *>(b.data() + recOff);
                     auto *ents = reinterpret_cast<JitTplEntry *>(th + 1);
                     ents[0].start_off = 5;
                     th->checksum = jitc_checksum(th);
                 });

    // 6d: record key_flags does not match the slot flags (checksum recomputed)
    run_mutation(L"s6d_key_flags", "6d key_flags mismatch", true,
                 [](std::vector<uint8_t> &b, uint32_t recOff, int) {
                     auto *th = reinterpret_cast<JitTplHdr *>(b.data() + recOff);
                     th->key_flags = 1;
                     th->checksum = jitc_checksum(th);
                 });

    // 6e: record carries a foreign rule identity (checksum recomputed)
    run_mutation(L"s6e_rec_identity", "6e record identity mismatch", true,
                 [&c](std::vector<uint8_t> &b, uint32_t recOff, int) {
                     auto *th = reinterpret_cast<JitTplHdr *>(b.data() + recOff);
                     th->identity = c.offId;
                     th->checksum = jitc_checksum(th);
                 });

    // 6f: slot rec_off misaligned
    run_mutation(L"s6f_slot_misaligned", "6f slot rec_off misaligned", true,
                 [](std::vector<uint8_t> &b, uint32_t, int slotIdx) {
                     auto *slots = reinterpret_cast<JitCacheSlot *>(b.data() + sizeof(JitCacheHdr));
                     slots[slotIdx].rec_off += 4u;
                 });

    // 6g: slot rec_off out of range
    run_mutation(L"s6g_slot_oob", "6g slot rec_off out of range", true,
                 [](std::vector<uint8_t> &b, uint32_t, int slotIdx) {
                     JitCacheHdr h{};
                     std::memcpy(&h, b.data(), sizeof(h));
                     auto *slots = reinterpret_cast<JitCacheSlot *>(b.data() + sizeof(JitCacheHdr));
                     slots[slotIdx].rec_off = h.total_bytes;
                 });

    // 6h: forged header n_records > n_slots
    run_mutation(L"s6h_hdr_nrecords", "6h forged header n_records", false,
                 [](std::vector<uint8_t> &b, uint32_t, int) {
                     auto *hdr = reinterpret_cast<JitCacheHdr *>(b.data());
                     hdr->n_records = hdr->n_slots + 1u;
                 });

    // 6i: forged header recs_off unaligned
    run_mutation(L"s6i_hdr_recs_off", "6i forged header recs_off", false,
                 [](std::vector<uint8_t> &b, uint32_t, int) {
                     auto *hdr = reinterpret_cast<JitCacheHdr *>(b.data());
                     hdr->recs_off += 4u;
                 });

    // 6j: slot flags carry unknown ISA capability bits
    run_mutation(L"s6j_slot_flags", "6j slot flags out of range", true,
                 [](std::vector<uint8_t> &b, uint32_t, int slotIdx) {
                     auto *slots = reinterpret_cast<JitCacheSlot *>(b.data() + sizeof(JitCacheHdr));
                     slots[slotIdx].flags = 0x10;
                 });
}

// ---------------------------------------------------------------- S7 vCPU isolation + telemetry

static void scenario7_vcpu(Ctx &c) {
    section("S7 vCPU count in expected build tag, trusted config and cache isolation");
    check(chrix_jc::compute_vcpu_build_tag(c.onTag, 1) == c.onTag,
          "vcpu=1 keeps historical tag (existing jitcache-v2 path stays valid)");
    uint64_t tags[9]{};
    bool nonzero = true, distinct = true;
    for (uint32_t v = 1; v <= 8; ++v) {
        tags[v] = chrix_jc::compute_vcpu_build_tag(c.onTag, v);
        if (tags[v] == 0) nonzero = false;
        for (uint32_t u = 1; u < v; ++u) if (tags[u] == tags[v]) distinct = false;
    }
    check(nonzero && distinct, "vcpu 1..8 build tags nonzero and pairwise distinct");
    check(tags[2] != c.onTag, "vcpu=2 tag differs from the 1-vCPU tag");
    check(chrix_jc::compute_vcpu_build_tag(c.onTag, 0) == 0 && chrix_jc::compute_vcpu_build_tag(c.onTag, 9) == 0,
          "vcpu 0 and 9 yield no expected tag");
    check(chrix_jc::compute_vcpu_build_tag(0, 2) == 0, "zero AOT tag stays zero under vCPU mixing");
    check(chrix_jc::compute_expected_build_tag(c.onDll, 1) == c.onTag &&
              chrix_jc::compute_expected_build_tag(c.onDll, 2) == tags[2],
          "compute_expected_build_tag(aot, vcpus) matches tag derivation");
    check(chrix_jc::compute_expected_build_tag(c.offDll, 2) == chrix_jc::compute_vcpu_build_tag(c.offTag, 2) &&
              chrix_jc::compute_expected_build_tag(c.offDll, 2) != tags[2],
          "same vCPU count still separates different AOT DLLs");

    // Trusted config source: broker process environment (unset -> 1 vCPU) + explicit trusted param.
    fs::path dir = c.rundir / L"s7_vcpu";
    check(fresh_dir(dir), "7 fresh cache dir");
    set_cache_dir(dir);
    TeleSnap s0 = tele_snap();
    chrix_jc::PreparedCache p1{};
    chrix_jc::prepare(c.exe, c.onDll, p1);
    TeleSnap s1 = tele_snap();
    check(p1.vcpus == 1 && p1.buildTag == c.onTag && p1.aotTag == c.onTag,
          "unset trusted config -> vcpu=1 and historical tag");
    check(p1.prepareReason == chrix_jc::JITC_R_COLD_NO_CACHE &&
              tele_delta(s0, s1, chrix_jc::JITC_R_COLD_NO_CACHE) == 1,
          "fresh dir: prepare reason cold_no_cache recorded");
    check(fill_miss(p1, {c.pageA}, {{0u, 0u, 0u}}), "7 1-vCPU miss filled");
    TeleSnap s2 = tele_snap();
    chrix_jc::commit(p1);
    TeleSnap s3 = tele_snap();
    check(tele_delta(s2, s3, chrix_jc::JITC_R_COLD_COMPILE) == 1 &&
              tele_delta(s2, s3, chrix_jc::JITC_R_WRITE_OK) == 1,
          "commit telemetry: cold_compile + write_ok recorded");
    check(p1.compiled == 1 && p1.carried == 0 && p1.commitReason == chrix_jc::JITC_R_WRITE_OK,
          "commit session summary: 1 compiled, 0 carried, write_ok");
    auto names = list_names(dir);
    check(names.size() == 1 && names[0] == cache_name(c.onTag, 1), "1-vCPU commit wrote historical <tag>-1.bin");

    // Same dir with vCPU=2 env config: isolated tag, ignores 1-vCPU blob, writes its own file.
    SetEnvironmentVariableW(L"CHRIX_JITCACHE_VCPUS", L"2");
    TeleSnap s4 = tele_snap();
    chrix_jc::PreparedCache p2{};
    chrix_jc::prepare(c.exe, c.onDll, p2);
    TeleSnap s5 = tele_snap();
    check(p2.vcpus == 2 && p2.buildTag == tags[2] && p2.buildTag != c.onTag,
          "CHRIX_JITCACHE_VCPUS=2 selects the isolated expected tag");
    check(p2.seq == 0 && p2.cachePath.empty() && p2.roChildSec == nullptr && p2.roBytes == 0,
          "2-vCPU prepare ignores the 1-vCPU cache blob");
    check(p2.prepareReason == chrix_jc::JITC_R_COLD_NO_CACHE &&
              tele_delta(s4, s5, chrix_jc::JITC_R_COLD_NO_CACHE) == 1 &&
              tele_delta(s4, s5, chrix_jc::JITC_R_HIT_CACHE) == 0,
          "2-vCPU prepare records cold_no_cache, not a hit");
    check(fill_miss(p2, {c.pageB}, {{0u, 0u, 0u}}), "7 2-vCPU miss filled");
    chrix_jc::commit(p2);
    names = list_names(dir);
    check(names.size() == 2 && has_name(names, cache_name(c.onTag, 1)) && has_name(names, cache_name(tags[2], 1)),
          "2-vCPU commit writes separate <tag2>-1.bin; 1-vCPU file untouched");
    std::vector<uint8_t> blob1, blob2;
    check(read_all(dir / cache_name(c.onTag, 1), blob1) && read_all(dir / cache_name(tags[2], 1), blob2),
          "7 read both isolated blobs");
    JitCacheHdr h1{}, h2{};
    check(chrix_jc::is_valid_cache_blob(blob2, tags[2], h2) && h2.build_tag == tags[2],
          "2-vCPU blob header carries the vCPU-mixed build_tag");
    check(!chrix_jc::is_valid_cache_blob(blob2, c.onTag, h1),
          "2-vCPU blob rejected under the 1-vCPU expected tag");
    check(jitcache_lookup(blob2.data(), static_cast<uint32_t>(blob2.size()), tags[2], c.shaB, 0, 0) != nullptr &&
              jitcache_lookup(blob2.data(), static_cast<uint32_t>(blob2.size()), c.onTag, c.shaB, 0, 0) == nullptr,
          "2-vCPU blob only resolves under its own tag");

    // A dir holding only the 2-vCPU blob is invisible to a 1-vCPU prepare (and vice versa).
    fs::path dir2 = c.rundir / L"s7_vcpu_only2";
    check(fresh_dir(dir2), "7b fresh dir with only 2-vCPU blob");
    check(write_all(dir2 / cache_name(tags[2], 1), blob2.data(), blob2.size()), "7b plant <tag2>-1.bin");
    set_cache_dir(dir2); // clears CHRIX_JITCACHE_VCPUS -> default 1 vCPU
    TeleSnap s6 = tele_snap();
    chrix_jc::PreparedCache p3{};
    chrix_jc::prepare(c.exe, c.onDll, p3);
    TeleSnap s7 = tele_snap();
    check(p3.vcpus == 1 && p3.seq == 0 && p3.cachePath.empty() && p3.roChildSec == nullptr,
          "1-vCPU prepare ignores the 2-vCPU cache blob");
    check(tele_delta(s6, s7, chrix_jc::JITC_R_COLD_NO_CACHE) == 1 &&
              tele_delta(s6, s7, chrix_jc::JITC_R_HIT_CACHE) == 0,
          "1-vCPU prepare records cold_no_cache for foreign-vCPU dir");
    SetEnvironmentVariableW(L"CHRIX_JITCACHE_VCPUS", L"2");
    chrix_jc::PreparedCache incomplete{};
    chrix_jc::prepare(c.exe, c.onDll, incomplete);
    check(!incomplete.roChildSec && !incomplete.picChildSec && incomplete.prepareReason == chrix_jc::JITC_R_DISCARD_SEAL,
          "7b matching vCPU and bin alone cannot establish provenance");
    chrix_jc::commit(incomplete);
    const chrix_jc::Sidecars src(dir / cache_name(tags[2], 1)), dst(dir2 / cache_name(tags[2], 1));
    check(fs::create_directory(dst.dir) && fs::copy_file(src.seal, dst.seal) &&
              (!fs::exists(src.pic) || fs::copy_file(src.pic, dst.pic)), "7b transfer authenticated generation");
    TeleSnap s8 = tele_snap();
    chrix_jc::PreparedCache p4{};
    chrix_jc::prepare(c.exe, c.onDll, p4);
    TeleSnap s9 = tele_snap();
    check(p4.vcpus == 2 && p4.seq == 1 && p4.roChildSec != nullptr &&
              p4.roBytes == static_cast<uint32_t>(blob2.size()),
          "2-vCPU prepare exposes its own blob as RO section");
    check(p4.prepareReason == chrix_jc::JITC_R_HIT_CACHE &&
              tele_delta(s8, s9, chrix_jc::JITC_R_HIT_CACHE) == 1,
          "2-vCPU prepare records hit_cache");
    chrix_jc::commit(p4);
    check(p4.commitReason == chrix_jc::JITC_R_NO_MISS, "zero-miss 2-vCPU commit records no_miss");

    // Forged build tag: valid blob for the 1-vCPU tag planted under the 2-vCPU filename.
    fs::path dirF = c.rundir / L"s7_forged_tag";
    check(fresh_dir(dirF), "7c fresh forged-tag dir");
    RecSpec forged{};
    std::memcpy(forged.h, c.shaA, 32);
    forged.off = 0;
    forged.flags = 0;
    forged.rec = c.recA0;
    std::vector<uint8_t> forgedBlob = build_blob(c.onTag, c.onId, std::vector<RecSpec>{forged}, CHRIX_JITCACHE_VER);
    {
        JitCacheHdr fh{};
        check(chrix_jc::is_valid_cache_blob(forgedBlob, c.onTag, fh), "7c forged blob valid under its own 1-vCPU tag");
    }
    check(write_all(dirF / cache_name(tags[2], 1), forgedBlob.data(), forgedBlob.size()),
          "7c plant 1-vCPU blob as <tag2>-1.bin");
    SetEnvironmentVariableW(L"CHRIX_JITCACHE_DIR", dirF.c_str());
    SetEnvironmentVariableW(L"CHRIX_NO_JITCACHE", nullptr);
    SetEnvironmentVariableW(L"CHRIX_JITCACHE_VCPUS", L"2");
    TeleSnap s10 = tele_snap();
    chrix_jc::PreparedCache pf{};
    chrix_jc::prepare(c.exe, c.onDll, pf);
    TeleSnap s11 = tele_snap();
    check(pf.seq == 1 && pf.cachePath == (dirF / cache_name(tags[2], 1)).wstring(),
          "7c prepare sees forged <tag2>-1.bin as latest seq 1");
    check(pf.roChildSec == nullptr && pf.roBytes == 0, "7c forged build_tag blob rejected (no RO section)");
    check(pf.prepareReason == chrix_jc::JITC_R_DISCARD_BUILD_TAG &&
              tele_delta(s10, s11, chrix_jc::JITC_R_DISCARD_BUILD_TAG) == 1,
          "7c prepare reason discard_build_tag recorded");
    check(fill_miss(pf, {c.pageB}, {{0u, 0u, 0u}}), "7c miss filled");
    chrix_jc::commit(pf);
    names = list_names(dirF);
    check(names.size() == 1 && names[0] == cache_name(tags[2], 2), "7c commit writes <tag2>-2.bin and GCs forged file");
    std::vector<uint8_t> mergedF;
    check(read_all(dirF / cache_name(tags[2], 2), mergedF), "7c read merged blob");
    JitCacheHdr mhF{};
    check(chrix_jc::is_valid_cache_blob(mergedF, tags[2], mhF) && mhF.n_records == 1 &&
              jitcache_lookup(mergedF.data(), static_cast<uint32_t>(mergedF.size()), tags[2], c.shaB, 0, 0) != nullptr &&
              jitcache_lookup(mergedF.data(), static_cast<uint32_t>(mergedF.size()), tags[2], c.shaA, 0, 0) == nullptr,
          "7c merged blob only carries the fresh 2-vCPU record");

    // Invalid trusted vCPU config fails closed (cache disabled, no tag/handles).
    const wchar_t *badVcpus[] = {L"0", L"9", L"abc", L"3x", L"-1", L" 2", L"2 ", L"0000000002"};
    int badIdx = 0;
    for (const wchar_t *bad : badVcpus) {
        SetEnvironmentVariableW(L"CHRIX_JITCACHE_VCPUS", bad);
        TeleSnap sa = tele_snap();
        chrix_jc::PreparedCache pb{};
        chrix_jc::prepare(c.exe, c.onDll, pb);
        TeleSnap sb = tele_snap();
        bool disabled = pb.vcpus == 0 && pb.buildTag == 0 && pb.cacheDir.empty() && pb.roChildSec == nullptr &&
                        pb.missSec == nullptr && pb.missView == nullptr;
        check(disabled && pb.prepareReason == chrix_jc::JITC_R_DISCARD_CONFIG &&
                  tele_delta(sa, sb, chrix_jc::JITC_R_DISCARD_CONFIG) == 1,
              "invalid CHRIX_JITCACHE_VCPUS[" + std::to_string(badIdx) + "] rejected (fail closed)");
        chrix_jc::commit(pb);
        names = list_names(dirF);
        check(names.size() == 1 && names[0] == cache_name(tags[2], 2), "invalid vCPU config commit leaves cache untouched");
        ++badIdx;
    }

    // Explicit trusted parameter (broker staged config path) and its invalid case.
    SetEnvironmentVariableW(L"CHRIX_JITCACHE_VCPUS", nullptr);
    chrix_jc::PreparedCache pe{};
    chrix_jc::prepare(c.exe, c.onDll, pe, 4);
    check(pe.vcpus == 4 && pe.buildTag == tags[4], "explicit trusted vcpu=4 selects tag for 4 vCPUs");
    check(pe.prepareReason == chrix_jc::JITC_R_COLD_NO_CACHE, "explicit vcpu=4 prepare reason cold_no_cache");
    chrix_jc::commit(pe);
    chrix_jc::PreparedCache px{};
    chrix_jc::prepare(c.exe, c.onDll, px, 9);
    check(px.vcpus == 0 && px.buildTag == 0 && px.missSec == nullptr &&
              px.prepareReason == chrix_jc::JITC_R_DISCARD_CONFIG,
          "explicit invalid vcpu=9 disables jitcache");

    // CHRIX_NO_JITCACHE=1 telemetry reason.
    SetEnvironmentVariableW(L"CHRIX_NO_JITCACHE", L"1");
    TeleSnap sd0 = tele_snap();
    chrix_jc::PreparedCache pd{};
    chrix_jc::prepare(c.exe, c.onDll, pd);
    TeleSnap sd1 = tele_snap();
    check(pd.prepareReason == chrix_jc::JITC_R_DISCARD_DISABLED &&
              tele_delta(sd0, sd1, chrix_jc::JITC_R_DISCARD_DISABLED) == 1,
          "CHRIX_NO_JITCACHE=1 records discard_disabled");
    SetEnvironmentVariableW(L"CHRIX_NO_JITCACHE", nullptr);
}

// ---------------------------------------------------------------- S8 ISA flags isolation

static void scenario8_flags(Ctx &c) {
    section("S8 ISA capability flags isolation and unknown flag rejection");
    uint64_t hA[4];
    std::memcpy(hA, c.shaA, 32);
    fs::path dir = c.rundir / L"s8_flags";
    check(fresh_dir(dir), "8 fresh cache dir");
    set_cache_dir(dir);

    chrix_jc::PreparedCache p{};
    chrix_jc::prepare(c.exe, c.onDll, p);
    check(p.vcpus == 1 && p.buildTag == c.onTag, "8 prepare default 1-vCPU tag");
    check(fill_miss(p, {c.pageA}, {{0u, 0u, 0u}, {0u, 0u, 1u}}), "8 miss filled (same page/off, flags 0 and 1)");
    chrix_jc::commit(p);
    auto names = list_names(dir);
    check(names.size() == 1 && names[0] == cache_name(c.onTag, 1), "8 commit wrote <tag>-1.bin");
    std::vector<uint8_t> blob;
    check(read_all(dir / cache_name(c.onTag, 1), blob), "8 read blob");
    JitCacheHdr hdr{};
    check(chrix_jc::is_valid_cache_blob(blob, c.onTag, hdr) && hdr.n_records == 2,
          "8 same (page,off) with different ISA flags stored as two records");
    const JitTplHdr *f0 = jitcache_lookup(blob.data(), static_cast<uint32_t>(blob.size()), c.onTag, c.shaA, 0, 0);
    const JitTplHdr *f1 = jitcache_lookup(blob.data(), static_cast<uint32_t>(blob.size()), c.onTag, c.shaA, 0, 1);
    check(f0 != nullptr && f0->key_flags == 0 && jitc_matches_key(f0, hA, 0, 0), "8 flags=0 record resolves with key_flags=0");
    check(f1 != nullptr && f1->key_flags == 1 && jitc_matches_key(f1, hA, 0, 1),
          "8 flags=1 (v3_active) record resolves with key_flags=1");
    check(jitcache_lookup(blob.data(), static_cast<uint32_t>(blob.size()), c.onTag, c.shaA, 0, 2) == nullptr &&
              jitcache_lookup(blob.data(), static_cast<uint32_t>(blob.size()), c.onTag, c.shaA, 0, 15) == nullptr,
          "8 uncached ISA flag combinations miss");
    check(count_slots_with_sha(blob, hA) == 2, "8 two slots for pageA (one per ISA flag key)");

    // Unknown ISA flag bits in a miss entry are discarded, never masked onto flags=0.
    chrix_jc::PreparedCache q{};
    chrix_jc::prepare(c.exe, c.onDll, q);
    check(q.seq == 1 && q.roChildSec != nullptr, "8 second prepare exposes -1.bin as RO");
    check(fill_miss(q, {c.pageB}, {{0u, 0u, 0x10u}}), "8 miss filled with unknown flag bit 0x10");
    TeleSnap a = tele_snap();
    chrix_jc::commit(q);
    TeleSnap b = tele_snap();
    check(tele_delta(a, b, chrix_jc::JITC_R_DISCARD_FLAGS) == 1,
          "8 miss entry with unknown ISA flag bits recorded discard_flags");
    check(q.commitReason == chrix_jc::JITC_R_NO_CHANGE && q.compiled == 0 && q.discarded == 1,
          "8 unknown-flag entry yields no_change with 1 discarded, 0 compiled");
    names = list_names(dir);
    check(names.size() == 1 && names[0] == cache_name(c.onTag, 1), "8 no new cache written for rejected flag entry");
    check(jitcache_lookup(blob.data(), static_cast<uint32_t>(blob.size()), c.onTag, c.shaB, 0, 0) == nullptr,
          "8 pageB was not compiled under a masked flags=0 key");
}

// ---------------------------------------------------------------- S9 rejection reasons + lookup status

static void scenario9_reasons(Ctx &c) {
    section("S9 rejection reasons, miss-entry fallback and lookup status codes");
    uint64_t hA[4];
    std::memcpy(hA, c.shaA, 32);

    // 9a: test the broken slot directly, then require rejection before merge.
    {
        fs::path dir = c.rundir / L"s9a_slot_off";
        check(fresh_dir(dir), "9a fresh dir");
        RecSpec rs{};
        std::memcpy(rs.h, hA, 32);
        rs.off = 0;
        rs.flags = 0;
        rs.rec = c.recA0;
        std::vector<uint8_t> blob = build_blob(c.onTag, c.onId, std::vector<RecSpec>{rs}, CHRIX_JITCACHE_VER);
        int slotIdx = find_slot_index(blob, hA, 0, 0);
        check(slotIdx >= 0, "9a base blob slot located");
        if (slotIdx >= 0) {
            auto *slots = reinterpret_cast<JitCacheSlot *>(blob.data() + sizeof(JitCacheHdr));
            slots[slotIdx].off = static_cast<uint16_t>(4096u);
            check(write_all(dir / cache_name(c.onTag, 1), blob.data(), blob.size()), "9a plant <onTag>-1.bin");
            set_cache_dir(dir);
            chrix_jc::PreparedCache pc{};
            chrix_jc::prepare(c.exe, c.onDll, pc);
            unsigned status = JITC_OK;
            check(!jitcache_lookup_checked(blob.data(), static_cast<uint32_t>(blob.size()), c.onTag, c.shaA, 0, 0, &status) &&
                      status == JITC_KEY_MISS, "9a out-of-range slot cannot match the original key");
            check(!pc.roChildSec && !pc.picChildSec && pc.prepareReason == chrix_jc::JITC_R_DISCARD_SEAL,
                  "9a unsealed slot table rejected");
            check(fill_miss(pc, {c.pageB}, {{0u, 0u, 0u}}), "9a miss filled (pageB, off 0)");
            TeleSnap t0 = tele_snap();
            chrix_jc::commit(pc);
            TeleSnap t1 = tele_snap();
            check(tele_delta(t0, t1, chrix_jc::JITC_R_DISCARD_SEAL) == 1 &&
                      tele_delta(t0, t1, chrix_jc::JITC_R_DISCARD_SLOT) == 0,
                  "9a merge rejects the seal before scanning slots");
            check(pc.discarded == 0 && pc.compiled == 1 && pc.carried == 0,
                  "9a untrusted slots never enter record counters");
            std::vector<uint8_t> merged;
            check(read_all(dir / cache_name(c.onTag, 2), merged), "9a merged blob written as <onTag>-2.bin");
            JitCacheHdr mh{};
            check(chrix_jc::is_valid_cache_blob(merged, c.onTag, mh) && mh.n_records == 1 &&
                      jitcache_lookup(merged.data(), static_cast<uint32_t>(merged.size()), c.onTag, c.shaB, 0, 0) != nullptr &&
                      count_slots_with_sha(merged, hA) == 0,
                  "9a merged blob keeps only the fresh record");
        }
    }

    // 9b: miss entry referencing a page outside n_pages is discarded with discard_entry
    {
        fs::path dir = c.rundir / L"s9b_entry";
        check(fresh_dir(dir), "9b fresh dir");
        set_cache_dir(dir);
        chrix_jc::PreparedCache pc{};
        chrix_jc::prepare(c.exe, c.onDll, pc);
        check(fill_miss(pc, {c.pageA}, {{1u, 0u, 0u}}), "9b miss filled with page_idx out of range");
        TeleSnap t0 = tele_snap();
        chrix_jc::commit(pc);
        TeleSnap t1 = tele_snap();
        check(tele_delta(t0, t1, chrix_jc::JITC_R_DISCARD_ENTRY) == 1,
              "9b telemetry: discard_entry recorded");
        check(pc.commitReason == chrix_jc::JITC_R_NO_CHANGE && pc.discarded == 1 && pc.compiled == 0,
              "9b out-of-range entry yields no_change");
        check(list_names(dir).empty(), "9b no cache file written");
    }

    // 9c: uncompilable page bytes are rejected with compile_rejected (no record, no file)
    {
        fs::path dir = c.rundir / L"s9c_compile";
        check(fresh_dir(dir), "9c fresh dir");
        set_cache_dir(dir);
        GuestPage bad;
        bad.b[0] = 0x62; // BOUND/EVEX opcode is not decoded -> DOP_FALLBACK at entry
        chrix_jc::PreparedCache pc{};
        chrix_jc::prepare(c.exe, c.onDll, pc);
        check(fill_miss(pc, {bad}, {{0u, 0u, 0u}}), "9c miss filled with undecodable page");
        TeleSnap t0 = tele_snap();
        chrix_jc::commit(pc);
        TeleSnap t1 = tele_snap();
        check(tele_delta(t0, t1, chrix_jc::JITC_R_COMPILE_REJECTED) == 1,
              "9c telemetry: compile_rejected recorded");
        check(pc.commitReason == chrix_jc::JITC_R_NO_CHANGE && pc.compiledRejected == 1 && pc.compiled == 0,
              "9c uncompilable page yields no_change and 1 rejected compile");
        check(list_names(dir).empty(), "9c no cache file written");
    }

    // 9d: duplicate miss entries compile once, the duplicate is discarded
    {
        fs::path dir = c.rundir / L"s9d_dup";
        check(fresh_dir(dir), "9d fresh dir");
        set_cache_dir(dir);
        chrix_jc::PreparedCache pc{};
        chrix_jc::prepare(c.exe, c.onDll, pc);
        check(fill_miss(pc, {c.pageA}, {{0u, 0u, 0u}, {0u, 0u, 0u}}), "9d miss filled with duplicate entry");
        TeleSnap t0 = tele_snap();
        chrix_jc::commit(pc);
        TeleSnap t1 = tele_snap();
        check(tele_delta(t0, t1, chrix_jc::JITC_R_COLD_COMPILE) == 1 &&
                  tele_delta(t0, t1, chrix_jc::JITC_R_DISCARD_DUPLICATE) == 1,
              "9d telemetry: duplicate entry discarded, one record compiled");
        std::vector<uint8_t> blob;
        check(read_all(dir / cache_name(c.onTag, 1), blob), "9d <onTag>-1.bin written");
        JitCacheHdr mh{};
        check(chrix_jc::is_valid_cache_blob(blob, c.onTag, mh) && mh.n_records == 1 &&
                  count_slots_with_sha(blob, hA) == 1,
              "9d merged blob holds exactly one record for the duplicated key");
    }

    // 9e: validate a key mismatch separately from the Broker provenance gate.
    {
        fs::path dir = c.rundir / L"s9e_rec_key";
        check(fresh_dir(dir), "9e fresh dir");
        RecSpec rs{};
        std::memcpy(rs.h, hA, 32);
        rs.off = 0;
        rs.flags = 0;
        rs.rec = c.recA0;
        auto *th = reinterpret_cast<JitTplHdr *>(rs.rec.data());
        th->page_sha[0] ^= 1ULL;
        th->checksum = jitc_checksum(th);
        std::vector<uint8_t> blob = build_blob(c.onTag, c.onId, std::vector<RecSpec>{rs}, CHRIX_JITCACHE_VER);
        unsigned status = JITC_OK;
        check(!jitcache_lookup_checked(blob.data(), static_cast<uint32_t>(blob.size()), c.onTag, c.shaA, 0, 0, &status) &&
                  status == JITC_RECORD, "9e valid checksum cannot hide a record key mismatch");
        check(write_all(dir / cache_name(c.onTag, 1), blob.data(), blob.size()), "9e plant <onTag>-1.bin");
        set_cache_dir(dir);
        chrix_jc::PreparedCache pc{};
        chrix_jc::prepare(c.exe, c.onDll, pc);
        check(!pc.roChildSec && !pc.picChildSec && pc.prepareReason == chrix_jc::JITC_R_DISCARD_SEAL,
              "9e unsealed key mismatch rejected");
        check(fill_miss(pc, {c.pageB}, {{0u, 0u, 0u}}), "9e miss filled (pageB, off 0)");
        TeleSnap t0 = tele_snap();
        chrix_jc::commit(pc);
        TeleSnap t1 = tele_snap();
        check(tele_delta(t0, t1, chrix_jc::JITC_R_DISCARD_SEAL) == 1 &&
                  tele_delta(t0, t1, chrix_jc::JITC_R_DISCARD_RECORD_KEY) == 0 && !pc.carried,
              "9e merge rejects unsealed bytes before record key checks");
        std::vector<uint8_t> merged;
        check(read_all(dir / cache_name(c.onTag, 2), merged), "9e merged blob written");
        JitCacheHdr mh{};
        check(chrix_jc::is_valid_cache_blob(merged, c.onTag, mh) && mh.n_records == 1 &&
                  count_slots_with_sha(merged, hA) == 0 &&
                  jitcache_lookup(merged.data(), static_cast<uint32_t>(merged.size()), c.onTag, c.shaB, 0, 0) != nullptr,
              "9e key-mismatched record not carried over");
    }

    // 9f: shared lookup validator status codes (same enum the Worker reports)
    {
        RecSpec rs{};
        std::memcpy(rs.h, hA, 32);
        rs.off = 0;
        rs.flags = 0;
        rs.rec = c.recA0;
        std::vector<uint8_t> base = build_blob(c.onTag, c.onId, std::vector<RecSpec>{rs}, CHRIX_JITCACHE_VER);
        unsigned st = 99;
        check(jitcache_lookup_checked(base.data(), static_cast<uint32_t>(base.size()), c.onTag, c.shaA, 0, 0, &st) != nullptr &&
                  st == JITC_OK,
              "9f lookup_checked: valid blob -> JITC_OK");
        jitcache_lookup_checked(base.data(), static_cast<uint32_t>(base.size()), c.onTag + 1, c.shaA, 0, 0, &st);
        check(st == JITC_BUILD, "9f lookup_checked: wrong build tag -> JITC_BUILD");
        jitcache_lookup_checked(base.data(), static_cast<uint32_t>(base.size() - 1), c.onTag, c.shaA, 0, 0, &st);
        check(st == JITC_SIZE, "9f lookup_checked: size mismatch -> JITC_SIZE");
        {
            std::vector<uint8_t> v = base;
            reinterpret_cast<JitCacheHdr *>(v.data())->version = 1u;
            jitcache_lookup_checked(v.data(), static_cast<uint32_t>(v.size()), c.onTag, c.shaA, 0, 0, &st);
            check(st == JITC_VERSION, "9f lookup_checked: old version -> JITC_VERSION");
        }
        {
            std::vector<uint8_t> v = base;
            reinterpret_cast<JitCacheHdr *>(v.data())->identity.features =
                static_cast<uint16_t>(reinterpret_cast<JitCacheHdr *>(v.data())->identity.features | 0x40u);
            jitcache_lookup_checked(v.data(), static_cast<uint32_t>(v.size()), c.onTag, c.shaA, 0, 0, &st);
            check(st == JITC_IDENTITY, "9f lookup_checked: invalid identity -> JITC_IDENTITY");
        }
        {
            std::vector<uint8_t> v = base;
            reinterpret_cast<JitCacheHdr *>(v.data())->n_slots = 300u;
            jitcache_lookup_checked(v.data(), static_cast<uint32_t>(v.size()), c.onTag, c.shaA, 0, 0, &st);
            check(st == JITC_LAYOUT, "9f lookup_checked: non-power-of-two slots -> JITC_LAYOUT");
        }
        {
            std::vector<uint8_t> v = base;
            uint32_t recOff = find_slot_rec_off(v, hA, 0, 0);
            check(recOff != 0, "9f base record offset located");
            if (recOff != 0) {
                v[recOff + static_cast<uint32_t>(sizeof(JitTplHdr))] ^= 0xFFu;
                jitcache_lookup_checked(v.data(), static_cast<uint32_t>(v.size()), c.onTag, c.shaA, 0, 0, &st);
                check(st == JITC_RECORD, "9f lookup_checked: corrupted record -> JITC_RECORD");
            }
        }
        jitcache_lookup_checked(base.data(), static_cast<uint32_t>(base.size()), c.onTag, c.shaB, 0, 0, &st);
        check(st == JITC_KEY_MISS, "9f lookup_checked: unknown key -> JITC_KEY_MISS");
        jitcache_lookup_checked(nullptr, 0u, c.onTag, c.shaA, 0, 0, &st);
        check(st == JITC_KEY_MISS, "9f lookup_checked: null base -> JITC_KEY_MISS");
    }
}

// ---------------------------------------------------------------- S10 optional proof identity

// Header-only blob carrying the exact layout invariants the broker writes, so the shared
// validators can be driven with a synthetic JitRuleIdentity without compiling a record.
static std::vector<uint8_t> build_header_blob(uint64_t tag, const JitRuleIdentity &id, uint32_t nRecords) {
    const uint32_t nSlots = 256u;
    uint64_t recsOff = (sizeof(JitCacheHdr) + static_cast<uint64_t>(nSlots) * sizeof(JitCacheSlot) + 7ULL) & ~7ULL;
    uint64_t total = recsOff + static_cast<uint64_t>(nRecords) * sizeof(JitTplHdr);
    std::vector<uint8_t> blob(static_cast<size_t>(total), 0);
    auto *hdr = reinterpret_cast<JitCacheHdr *>(blob.data());
    hdr->magic = CHRIX_JITCACHE_MAGIC;
    hdr->version = CHRIX_JITCACHE_VER;
    hdr->build_tag = tag;
    hdr->total_bytes = static_cast<uint32_t>(total);
    hdr->n_slots = nSlots;
    hdr->n_records = nRecords;
    hdr->recs_off = static_cast<uint32_t>(recsOff);
    hdr->identity = id;
    return blob;
}

// Minimal template record that satisfies jitcache_validate_tpl on its own: one entry at
// `off` whose 4-byte body starts with the ENDBR64 prologue the validator requires.
static std::vector<uint8_t> build_synthetic_record(const JitRuleIdentity &id, const uint64_t h[4],
                                                   uint16_t off, uint16_t flags) {
    const uint32_t codeLen = 4u;
    uint64_t need = sizeof(JitTplHdr) + sizeof(JitTplEntry) + codeLen;
    uint32_t recBytes = static_cast<uint32_t>((need + 7u) & ~7ULL);
    std::vector<uint8_t> rec(recBytes, 0);
    auto *th = reinterpret_cast<JitTplHdr *>(rec.data());
    th->rec_bytes = recBytes;
    th->code_len = codeLen;
    th->main_len = codeLen;
    th->n_entries = 1u;
    th->n_relocs = 0u;
    th->n_links = 0u;
    th->key_flags = flags;
    th->page_next_off = 0u;
    th->identity = id;
    std::memcpy(th->page_sha, h, 32u);
    auto *ents = reinterpret_cast<JitTplEntry *>(th + 1);
    ents[0].start_off = off;
    ents[0].pad16 = 0u;
    ents[0].code_off = 0u;
    uint8_t *code = reinterpret_cast<uint8_t *>(ents + 1);
    code[0] = 0xF3u; code[1] = 0x0Fu; code[2] = 0x1Eu; code[3] = 0xFAu;
    th->checksum = jitc_checksum(th);
    return rec;
}

// The identity matrix needs no DLL: the same header the Broker and the Worker share is
// driven directly, so optional-proof behaviour is checked on every test run.
static void scenario10_proof_identity() {
    section("S10 optional proof: cache identity legality matrix");
    const uint64_t tag = 0x0A0B0C0D0E0F1011ULL;
    uint8_t sha[32];
    uint64_t h[4];
    for (unsigned i = 0; i < 32u; ++i) sha[i] = static_cast<uint8_t>(i * 7u + 1u);
    std::memcpy(h, sha, 32u);
    const uint32_t solver550 = (5u << 16) | (5u << 8); // packed 5.5.0, same layout as CHRIX_RULE_SOLVER
    const uint16_t allRuleBits = static_cast<uint16_t>(JIT_RULE_INCDEC_JCC | JIT_RULE_ALU_JCC | JIT_RULE_SINGLE_PAGE);
    auto ident = [](uint16_t features, uint32_t solverVersion, bool digest) {
        JitRuleIdentity id{};
        id.rule_abi = static_cast<uint16_t>(CHRIX_RULE_ABI);
        id.features = features;
        id.solver_version = solverVersion;
        id.build_id = 0x0123456789ABCDEFULL;
        if (digest) for (unsigned i = 0; i < 32u; ++i) id.manifest[i] = static_cast<uint8_t>(0xA5u + i);
        return id;
    };

    // Unproven builds: solver=0 with an all-zero digest stays a legal identity for every
    // rule feature set, because rule enablement is gated by differential/oracle coverage.
    JitRuleIdentity unprovenIdle = ident(0u, 0u, false);
    JitRuleIdentity unprovenStats = ident(static_cast<uint16_t>(JIT_RULE_STATS), 0u, false);
    JitRuleIdentity unprovenIncDec = ident(static_cast<uint16_t>(JIT_RULE_INCDEC_JCC), 0u, false);
    JitRuleIdentity unprovenAlu = ident(static_cast<uint16_t>(JIT_RULE_ALU_JCC), 0u, false);
    JitRuleIdentity unprovenSingle = ident(static_cast<uint16_t>(JIT_RULE_SINGLE_PAGE), 0u, false);
    JitRuleIdentity unprovenAll = ident(static_cast<uint16_t>(allRuleBits | JIT_RULE_STATS), 0u, false);
    check(jitc_identity_valid(&unprovenIdle), "10a unproven identity without rule bits is valid");
    check(jitc_identity_valid(&unprovenStats), "10a unproven identity with ruleStats only is valid");
    check(jitc_identity_valid(&unprovenIncDec), "10a unproven identity with incdec_jcc is valid");
    check(jitc_identity_valid(&unprovenAlu), "10a unproven identity with alu_jcc is valid");
    check(jitc_identity_valid(&unprovenSingle), "10a unproven identity with single_page is valid");
    check(jitc_identity_valid(&unprovenAll), "10a unproven identity with every rule bit is valid");

    // Explicit proof: solver version and manifest digest are one claim and stay a strict pair.
    JitRuleIdentity provenAll = ident(static_cast<uint16_t>(allRuleBits | JIT_RULE_STATS), solver550, true);
    JitRuleIdentity provenNoRule = ident(0u, solver550, true);
    JitRuleIdentity solverOnly = ident(static_cast<uint16_t>(JIT_RULE_INCDEC_JCC), solver550, false);
    JitRuleIdentity digestOnly = ident(static_cast<uint16_t>(JIT_RULE_INCDEC_JCC), 0u, true);
    check(jitc_identity_valid(&provenAll), "10b proof identity with solver version and digest is valid");
    check(jitc_identity_valid(&provenNoRule), "10b proof identity without rule bits is valid");
    check(!jitc_identity_valid(&solverOnly), "10b solver version without a proof digest is rejected");
    check(!jitc_identity_valid(&digestOnly), "10b proof digest without a solver version is rejected");

    // Structural invariants are unchanged by the optional proof.
    JitRuleIdentity wrongAbi = ident(0u, 0u, false);
    wrongAbi.rule_abi = static_cast<uint16_t>(CHRIX_RULE_ABI + 1u);
    JitRuleIdentity zeroAbi = ident(0u, 0u, false);
    zeroAbi.rule_abi = 0u;
    JitRuleIdentity zeroBuild = ident(0u, 0u, false);
    zeroBuild.build_id = 0;
    JitRuleIdentity unknownLow = ident(0x10u, 0u, false);
    JitRuleIdentity unknownHigh = ident(static_cast<uint16_t>(JIT_RULE_INCDEC_JCC | 0x8000u), 0u, false);
    check(!jitc_identity_valid(&wrongAbi), "10c rule_abi mismatch is rejected");
    check(!jitc_identity_valid(&zeroAbi), "10c zero rule_abi is rejected");
    check(!jitc_identity_valid(&zeroBuild), "10c zero build_id is rejected");
    check(!jitc_identity_valid(&unknownLow), "10c unknown feature bit 0x10 is rejected");
    check(!jitc_identity_valid(&unknownHigh), "10c unknown feature bit 0x8000 is rejected");
    check(!jitc_identity_valid(nullptr), "10c null identity is rejected");

    // Proof state is part of identity equality, so proven and unproven caches never alias.
    check(jitc_identity_equal(&unprovenAll, &unprovenAll) && jitc_identity_equal(&provenAll, &provenAll),
          "10d identical identities compare equal");
    check(!jitc_identity_equal(&unprovenAll, &provenAll),
          "10d unproven and proof-bearing identities with the same features never compare equal");
    check(!jitc_identity_equal(&unprovenAll, &unprovenIdle),
          "10d differing rule feature bits never compare equal");

    // The shared header validator accepts a rules-enabled unproven identity and still reports
    // the strict proof-pair and unknown-feature violations as JITC_IDENTITY.
    {
        std::vector<uint8_t> ok = build_header_blob(tag, unprovenAll, 1u);
        check(jitc_check_header(reinterpret_cast<const JitCacheHdr *>(ok.data()), ok.size(), tag) == JITC_OK,
              "10e header with a rules-enabled unproven identity passes jitc_check_header");
        unsigned st = 99;
        jitcache_lookup_checked(ok.data(), static_cast<uint32_t>(ok.size()), tag, sha, 0, 0, &st);
        check(st == JITC_KEY_MISS, "10e unproven-identity blob with no matching slot reports JITC_KEY_MISS");
    }
    for (const auto &bad : {std::pair<const JitRuleIdentity *, const char *>{&solverOnly, "solver version without a digest"},
                            std::pair<const JitRuleIdentity *, const char *>{&digestOnly, "digest without a solver version"},
                            std::pair<const JitRuleIdentity *, const char *>{&wrongAbi, "rule_abi mismatch"},
                            std::pair<const JitRuleIdentity *, const char *>{&unknownLow, "unknown feature bit"}}) {
        std::vector<uint8_t> v = build_header_blob(tag, *bad.first, 1u);
        check(jitc_check_header(reinterpret_cast<const JitCacheHdr *>(v.data()), v.size(), tag) == JITC_IDENTITY,
              std::string("10e header with ") + bad.second + " reports JITC_IDENTITY");
    }

    // A blob claiming a legal unproven identity cannot adopt a proof-bearing record: the
    // header/record identity binding is enforced independently of the proof state.
    {
        RecSpec rs{};
        std::memcpy(rs.h, h, 32);
        rs.off = 0;
        rs.flags = 0;
        rs.rec = build_synthetic_record(provenAll, h, 0u, 0u);
        check(jitcache_validate_tpl(rs.rec.data(), 0u, static_cast<uint32_t>(rs.rec.size()), 0u) != nullptr,
              "10f synthetic proof-bearing record validates on its own");
        std::vector<uint8_t> own = build_blob(tag, provenAll, std::vector<RecSpec>{rs}, CHRIX_JITCACHE_VER);
        unsigned st = 99;
        check(jitcache_lookup_checked(own.data(), static_cast<uint32_t>(own.size()), tag, sha, 0, 0, &st) != nullptr &&
                  st == JITC_OK,
              "10f proven header resolves the proven record");
        std::vector<uint8_t> forged = build_blob(tag, unprovenAll, std::vector<RecSpec>{rs}, CHRIX_JITCACHE_VER);
        jitcache_lookup_checked(forged.data(), static_cast<uint32_t>(forged.size()), tag, sha, 0, 0, &st);
        check(st == JITC_RECORD, "10f proof-bearing record under an unproven header identity reports JITC_RECORD");
        check(jitcache_lookup(forged.data(), static_cast<uint32_t>(forged.size()), tag, sha, 0, 0) == nullptr,
              "10f proof-bearing record under an unproven header identity is never returned");
    }
}

// ---------------------------------------------------------------- S11 background compile + persist

// Emulate the Worker publish protocol on the shared miss section: write the payload first,
// then release-publish the completion counter (or the optional publish-done bit in lock).
static void worker_publish_page(JitMissHdr *mh, uint32_t idx, const GuestPage &pg) {
    std::memcpy(mh->pages[idx].bytes, pg.b, 4096u);
    std::memset(mh->pages[idx].sha256, 0xA5, sizeof(mh->pages[idx].sha256)); // untrusted junk
    MemoryBarrier();
    InterlockedExchange(reinterpret_cast<volatile LONG *>(&mh->n_pages), static_cast<LONG>(idx + 1u));
}

static void worker_publish_entry(JitMissHdr *mh, uint32_t idx, uint32_t pageIdx, uint16_t off, uint16_t flags) {
    mh->entries[idx].page_idx = pageIdx;
    mh->entries[idx].off = off;
    mh->entries[idx].flags = flags;
    MemoryBarrier();
    InterlockedExchange(reinterpret_cast<volatile LONG *>(&mh->n_entries), static_cast<LONG>(idx + 1u));
}

static void worker_publish_done(JitMissHdr *mh) {
    MemoryBarrier();
    InterlockedExchange(reinterpret_cast<volatile LONG *>(&mh->lock),
                        static_cast<LONG>(chrix_jc::JITMISS_LOCK_PUBLISH_DONE));
}

static void scenario11_background(Ctx &c) {
    section("S11 background jitcache compile + persist while Worker runs, drain at exit");
    uint64_t hA[4];
    std::memcpy(hA, c.shaA, 32);

    // 11a: incremental publish -> background pass persists before commit, handles stay open
    {
        fs::path dir = c.rundir / L"s11a_bg";
        check(fresh_dir(dir), "11a fresh cache dir");
        set_cache_dir(dir);
        chrix_jc::PreparedCache pc{};
        chrix_jc::prepare(c.exe, c.onDll, pc);
        chrix_jc::BackgroundState bg{};
        JitMissHdr *mh = static_cast<JitMissHdr *>(pc.missView);
        check(mh != nullptr && mh->magic == CHRIX_JITMISS_MAGIC && mh->lock == 0u,
              "11a prepare miss section with lock completion bit clear");
        check(chrix_jc::background_pending(pc, bg) == 0u && !chrix_jc::background_publish_done(pc),
              "11a pending/publish_done start at zero/false");
        TeleSnap t0 = tele_snap();
        worker_publish_page(mh, 0, c.pageA);
        worker_publish_entry(mh, 0, 0, 0, 0);
        check(chrix_jc::background_pending(pc, bg) == 1u, "11a pending sees one published entry");
        bool ran = chrix_jc::background_pass(pc, bg, 8u);
        TeleSnap t1 = tele_snap();
        check(ran && bg.entriesConsumed == 1u && bg.pagesHashed == 1u && !bg.disabled,
              "11a background pass consumed published miss");
        check(pc.missView != nullptr && pc.missSec != nullptr && pc.roChildSec == nullptr,
              "11a background pass keeps session handles open");
        auto names = list_names(dir);
        check(names.size() == 1 && names[0] == cache_name(c.onTag, 1),
              "11a background pass persisted <tag>-1.bin before commit");
        check(tele_delta(t0, t1, chrix_jc::JITC_R_COLD_COMPILE) == 1 &&
                  tele_delta(t0, t1, chrix_jc::JITC_R_WRITE_OK) == 1,
              "11a background telemetry: cold_compile + write_ok");
        std::vector<uint8_t> blob1;
        check(read_all(dir / cache_name(c.onTag, 1), blob1), "11a read <tag>-1.bin");
        const JitTplHdr *tA0 = jitcache_lookup(blob1.data(), static_cast<uint32_t>(blob1.size()),
                                              c.onTag, c.shaA, 0, 0);
        check(tA0 != nullptr && static_cast<size_t>(tA0->rec_bytes) == c.recA0.size() &&
                  std::memcmp(tA0, c.recA0.data(), c.recA0.size()) == 0,
              "11a record compiled from raw guest bytes (forged shared sha256 ignored)");

        // Worker still running: publish a second miss and let another pass merge it.
        worker_publish_entry(mh, 1, 0, 16, 0);
        TeleSnap t2 = tele_snap();
        check(chrix_jc::background_pass(pc, bg, 8u) && bg.entriesConsumed == 2u && bg.pagesHashed == 1u,
              "11a second background pass consumed one more entry");
        TeleSnap t3 = tele_snap();
        names = list_names(dir);
        check(names.size() == 1 && names[0] == cache_name(c.onTag, 2),
              "11a second pass wrote <tag>-2.bin and GC'd -1.bin");
        check(tele_delta(t2, t3, chrix_jc::JITC_R_CARRY_RECORD) == 1 &&
                  tele_delta(t2, t3, chrix_jc::JITC_R_COLD_COMPILE) == 1 &&
                  tele_delta(t2, t3, chrix_jc::JITC_R_WRITE_OK) == 1,
              "11a second pass telemetry: carry 1 + cold_compile 1 + write_ok 1");
        std::vector<uint8_t> blob2;
        check(read_all(dir / cache_name(c.onTag, 2), blob2), "11a read <tag>-2.bin");
        const JitTplHdr *b2A0 = jitcache_lookup(blob2.data(), static_cast<uint32_t>(blob2.size()),
                                               c.onTag, c.shaA, 0, 0);
        const JitTplHdr *b2A16 = jitcache_lookup(blob2.data(), static_cast<uint32_t>(blob2.size()),
                                                c.onTag, c.shaA, 16, 0);
        check(b2A0 != nullptr && b2A16 != nullptr, "11a second blob resolves pageA off0 and off16");
        if (b2A0 && b2A16) {
            uint32_t o0 = find_slot_rec_off(blob2, hA, 0, 0);
            uint32_t o16 = find_slot_rec_off(blob2, hA, 16, 0);
            check(b2A0->page_next_off == o16 && b2A16->page_next_off == o0,
                  "11a pageA ring relinked after background merge");
        }

        // Worker publishes one last miss and exits: final drain persists it and releases handles.
        worker_publish_page(mh, 1, c.pageB);
        worker_publish_entry(mh, 2, 1, 0, 0);
        TeleSnap t4 = tele_snap();
        chrix_jc::commit_with_state(pc, bg);
        TeleSnap t5 = tele_snap();
        check(pc.missView == nullptr && pc.missSec == nullptr && pc.roChildSec == nullptr && pc.roBytes == 0u,
              "11a drain released all session handles");
        check(bg.entriesConsumed == 3u && pc.compiled == 3u &&
                  pc.commitReason == chrix_jc::JITC_R_WRITE_OK,
              "11a drain consumed remaining miss and reported write_ok");
        check(tele_delta(t4, t5, chrix_jc::JITC_R_CARRY_RECORD) == 2 &&
                  tele_delta(t4, t5, chrix_jc::JITC_R_COLD_COMPILE) == 1 &&
                  tele_delta(t4, t5, chrix_jc::JITC_R_WRITE_OK) == 1,
              "11a drain telemetry: carry 2 + cold_compile 1 + write_ok 1");
        names = list_names(dir);
        check(names.size() == 1 && names[0] == cache_name(c.onTag, 3), "11a drain wrote <tag>-3.bin");
        std::vector<uint8_t> blob3;
        check(read_all(dir / cache_name(c.onTag, 3), blob3), "11a read <tag>-3.bin");
        check(jitcache_lookup(blob3.data(), static_cast<uint32_t>(blob3.size()), c.onTag, c.shaA, 0, 0) != nullptr &&
                  jitcache_lookup(blob3.data(), static_cast<uint32_t>(blob3.size()), c.onTag, c.shaA, 16, 0) != nullptr &&
                  jitcache_lookup(blob3.data(), static_cast<uint32_t>(blob3.size()), c.onTag, c.shaB, 0, 0) != nullptr,
              "11a drained blob resolves A0/A16/B0");
    }

    // 11b: drain with nothing new does not rewrite or emit no_change/no_miss
    {
        fs::path dir = c.rundir / L"s11b_drain_noop";
        check(fresh_dir(dir), "11b fresh cache dir");
        set_cache_dir(dir);
        chrix_jc::PreparedCache pc{};
        chrix_jc::prepare(c.exe, c.onDll, pc);
        chrix_jc::BackgroundState bg{};
        JitMissHdr *mh = static_cast<JitMissHdr *>(pc.missView);
        check(mh != nullptr, "11b prepare miss section");
        worker_publish_page(mh, 0, c.pageA);
        worker_publish_entry(mh, 0, 0, 0, 0);
        check(chrix_jc::background_pass(pc, bg, 8u), "11b background pass persisted the miss");
        TeleSnap t0 = tele_snap();
        chrix_jc::commit_with_state(pc, bg);
        TeleSnap t1 = tele_snap();
        check(pc.missView == nullptr && pc.missSec == nullptr, "11b drain released handles");
        check(pc.commitReason == chrix_jc::JITC_R_WRITE_OK, "11b drain keeps background write_ok reason");
        check(tele_delta(t0, t1, chrix_jc::JITC_R_WRITE_OK) == 0 &&
                  tele_delta(t0, t1, chrix_jc::JITC_R_NO_CHANGE) == 0 &&
                  tele_delta(t0, t1, chrix_jc::JITC_R_NO_MISS) == 0,
              "11b drain with no remaining misses emits no write/no_change/no_miss");
        auto names = list_names(dir);
        check(names.size() == 1 && names[0] == cache_name(c.onTag, 1), "11b cache file untouched by no-op drain");
    }

    // 11c: publish-done bit in the existing lock field is only a hint; counters stay authoritative
    {
        fs::path dir = c.rundir / L"s11c_done_bit";
        check(fresh_dir(dir), "11c fresh cache dir");
        set_cache_dir(dir);
        chrix_jc::PreparedCache pc{};
        chrix_jc::prepare(c.exe, c.onDll, pc);
        chrix_jc::BackgroundState bg{};
        JitMissHdr *mh = static_cast<JitMissHdr *>(pc.missView);
        check(mh != nullptr && !chrix_jc::background_publish_done(pc), "11c publish_done starts false");
        worker_publish_done(mh);
        check(chrix_jc::background_publish_done(pc), "11c publish_done observed from lock bit 0");
        check(chrix_jc::background_pending(pc, bg) == 0u && !chrix_jc::background_pass(pc, bg, 8u),
              "11c publish_done with no published entries does no work");
        worker_publish_page(mh, 0, c.pageA);
        worker_publish_entry(mh, 0, 0, 0, 0);
        check(chrix_jc::background_pass(pc, bg, 8u) && bg.publishDone && bg.entriesConsumed == 1u,
              "11c pass runs after entries published and latches publish_done");
        std::vector<uint8_t> blob;
        check(read_all(dir / cache_name(c.onTag, 1), blob) &&
                  jitcache_lookup(blob.data(), static_cast<uint32_t>(blob.size()), c.onTag, c.shaA, 0, 0) != nullptr,
              "11c record persisted under publish_done hint");
        chrix_jc::commit_with_state(pc, bg);
        check(pc.missView == nullptr && pc.missSec == nullptr, "11c drain released handles");
    }

    // 11d: untrusted miss entries in the background path are validated/discarded like commit
    {
        fs::path dir = c.rundir / L"s11d_untrusted";
        check(fresh_dir(dir), "11d fresh cache dir");
        set_cache_dir(dir);
        chrix_jc::PreparedCache pc{};
        chrix_jc::prepare(c.exe, c.onDll, pc);
        chrix_jc::BackgroundState bg{};
        JitMissHdr *mh = static_cast<JitMissHdr *>(pc.missView);
        check(mh != nullptr, "11d prepare miss section");
        worker_publish_page(mh, 0, c.pageA);
        worker_publish_page(mh, 1, c.pageB);
        worker_publish_entry(mh, 0, 0, 4096, 0);                          // off out of range
        worker_publish_entry(mh, 1, 0, 0, 0x10);                          // unknown ISA flag bit
        worker_publish_entry(mh, 2, CHRIX_JITMISS_MAX_PAGES, 0, 0);       // page_idx impossible
        worker_publish_entry(mh, 3, 0, 0, 0);                             // valid
        worker_publish_entry(mh, 4, 0, 0, 0);                             // duplicate of 3
        TeleSnap t0 = tele_snap();
        check(chrix_jc::background_pass(pc, bg, 16u) && bg.entriesConsumed == 5u && !bg.disabled,
              "11d background pass consumed all five entries");
        TeleSnap t1 = tele_snap();
        check(tele_delta(t0, t1, chrix_jc::JITC_R_DISCARD_ENTRY) == 2 &&
                  tele_delta(t0, t1, chrix_jc::JITC_R_DISCARD_FLAGS) == 1 &&
                  tele_delta(t0, t1, chrix_jc::JITC_R_DISCARD_DUPLICATE) == 1 &&
                  tele_delta(t0, t1, chrix_jc::JITC_R_COLD_COMPILE) == 1 &&
                  tele_delta(t0, t1, chrix_jc::JITC_R_WRITE_OK) == 1,
              "11d telemetry: 2 discard_entry + discard_flags + discard_duplicate + cold_compile + write_ok");
        check(pc.discarded == 4u && pc.compiled == 1u, "11d session counters: 4 discarded, 1 compiled");
        std::vector<uint8_t> blob;
        check(read_all(dir / cache_name(c.onTag, 1), blob), "11d read <tag>-1.bin");
        JitCacheHdr hdr{};
        check(chrix_jc::is_valid_cache_blob(blob, c.onTag, hdr) && hdr.n_records == 1u &&
                  jitcache_lookup(blob.data(), static_cast<uint32_t>(blob.size()), c.onTag, c.shaA, 0, 0) != nullptr,
              "11d only the valid entry was compiled and persisted");

        // Undecodable page bytes are rejected in the background path too.
        GuestPage bad;
        bad.b[0] = 0x62;
        worker_publish_page(mh, 2, bad);
        worker_publish_entry(mh, 5, 2, 0, 0);
        TeleSnap t2 = tele_snap();
        check(chrix_jc::background_pass(pc, bg, 16u) && bg.entriesConsumed == 6u,
              "11d background pass consumed undecodable entry");
        TeleSnap t3 = tele_snap();
        check(tele_delta(t2, t3, chrix_jc::JITC_R_COMPILE_REJECTED) == 1 &&
                  tele_delta(t2, t3, chrix_jc::JITC_R_WRITE_OK) == 0,
              "11d undecodable page: compile_rejected, no cache write");
        check(pc.compiledRejected == 1u && list_names(dir).size() == 1u,
              "11d rejected compile counted, cache file unchanged");
        chrix_jc::commit_with_state(pc, bg);
        check(pc.missView == nullptr && pc.missSec == nullptr, "11d drain released handles");
    }

    // 11e: background waits for a referenced page; final drain discards an unpublished page ref
    {
        fs::path dir = c.rundir / L"s11e_page_wait";
        check(fresh_dir(dir), "11e fresh cache dir");
        set_cache_dir(dir);
        chrix_jc::PreparedCache pc{};
        chrix_jc::prepare(c.exe, c.onDll, pc);
        chrix_jc::BackgroundState bg{};
        JitMissHdr *mh = static_cast<JitMissHdr *>(pc.missView);
        check(mh != nullptr, "11e prepare miss section");
        worker_publish_page(mh, 0, c.pageA);
        worker_publish_entry(mh, 0, 1, 0, 0); // page 1 not published yet
        check(!chrix_jc::background_pass(pc, bg, 8u) && bg.entriesConsumed == 0u && !bg.disabled,
              "11e pass leaves entry whose page is not published yet");
        check(list_names(dir).empty(), "11e no cache file written for unpublished page");
        worker_publish_page(mh, 1, c.pageB);
        check(chrix_jc::background_pass(pc, bg, 8u) && bg.entriesConsumed == 1u,
              "11e pass consumes entry once page is published");
        std::vector<uint8_t> blob;
        check(read_all(dir / cache_name(c.onTag, 1), blob) &&
                  jitcache_lookup(blob.data(), static_cast<uint32_t>(blob.size()), c.onTag, c.shaB, 0, 0) != nullptr,
              "11e published pageB record persisted");
        worker_publish_entry(mh, 1, 2, 0, 0); // page 2 never published
        TeleSnap t0 = tele_snap();
        chrix_jc::commit_with_state(pc, bg);
        TeleSnap t1 = tele_snap();
        check(bg.entriesConsumed == 2u && tele_delta(t0, t1, chrix_jc::JITC_R_DISCARD_ENTRY) == 1,
              "11e final drain discards entry referencing an unpublished page");
        check(pc.missView == nullptr && pc.missSec == nullptr, "11e drain released handles");
    }

    // 11f: two broker sessions sharing a tag merge under the per-tag mutex
    {
        fs::path dir = c.rundir / L"s11f_merge";
        check(fresh_dir(dir), "11f fresh cache dir");
        set_cache_dir(dir);
        chrix_jc::PreparedCache pa{}, pb{};
        chrix_jc::prepare(c.exe, c.onDll, pa);
        chrix_jc::prepare(c.exe, c.onDll, pb);
        chrix_jc::BackgroundState bga{}, bgb{};
        JitMissHdr *mha = static_cast<JitMissHdr *>(pa.missView);
        JitMissHdr *mhb = static_cast<JitMissHdr *>(pb.missView);
        check(mha != nullptr && mhb != nullptr && pa.buildTag == pb.buildTag, "11f two sessions share the tag");
        worker_publish_page(mha, 0, c.pageA);
        worker_publish_entry(mha, 0, 0, 0, 0);
        check(chrix_jc::background_pass(pa, bga, 8u), "11f session A background pass wrote <tag>-1.bin");
        check(list_names(dir).size() == 1u && has_name(list_names(dir), cache_name(c.onTag, 1)),
              "11f session A produced seq 1");
        worker_publish_page(mhb, 0, c.pageB);
        worker_publish_entry(mhb, 0, 0, 0, 0);
        TeleSnap t0 = tele_snap();
        check(chrix_jc::background_pass(pb, bgb, 8u), "11f session B background pass merged concurrently");
        TeleSnap t1 = tele_snap();
        check(tele_delta(t0, t1, chrix_jc::JITC_R_CARRY_RECORD) == 1 &&
                  tele_delta(t0, t1, chrix_jc::JITC_R_COLD_COMPILE) == 1 &&
                  tele_delta(t0, t1, chrix_jc::JITC_R_WRITE_OK) == 1,
              "11f session B telemetry: carried A record + compiled B + write_ok");
        auto names = list_names(dir);
        check(names.size() == 1u && names[0] == cache_name(c.onTag, 2), "11f session B wrote seq 2");
        std::vector<uint8_t> blob2;
        check(read_all(dir / cache_name(c.onTag, 2), blob2), "11f read merged seq 2");
        JitCacheHdr hdr2{};
        check(chrix_jc::is_valid_cache_blob(blob2, c.onTag, hdr2) && hdr2.n_records == 2u,
              "11f merged blob holds records from both sessions");
        const JitTplHdr *mA0 = jitcache_lookup(blob2.data(), static_cast<uint32_t>(blob2.size()), c.onTag, c.shaA, 0, 0);
        const JitTplHdr *mB0 = jitcache_lookup(blob2.data(), static_cast<uint32_t>(blob2.size()), c.onTag, c.shaB, 0, 0);
        check(mA0 != nullptr && mB0 != nullptr, "11f merged blob resolves A0 and B0");
        if (mA0) {
            check(static_cast<size_t>(mA0->rec_bytes) == c.recA0.size() &&
                      std::memcmp(mA0, c.recA0.data(), c.recA0.size()) == 0,
                  "11f session A record carried byte-identically");
        }
        chrix_jc::commit_with_state(pa, bga);
        chrix_jc::commit_with_state(pb, bgb);
        check(pa.missView == nullptr && pb.missView == nullptr && list_names(dir).size() == 1u &&
                  has_name(list_names(dir), cache_name(c.onTag, 2)),
              "11f no-op drains leave merged seq 2 untouched");
    }

    // 11g: busy per-tag mutex makes the background pass back off without losing misses
    {
        fs::path dir = c.rundir / L"s11g_mutex_busy";
        check(fresh_dir(dir), "11g fresh cache dir");
        set_cache_dir(dir);
        chrix_jc::PreparedCache pc{};
        chrix_jc::prepare(c.exe, c.onDll, pc);
        chrix_jc::BackgroundState bg{};
        JitMissHdr *mh = static_cast<JitMissHdr *>(pc.missView);
        check(mh != nullptr, "11g prepare miss section");
        worker_publish_page(mh, 0, c.pageA);
        worker_publish_entry(mh, 0, 0, 0, 0);
        std::wstring mtxName = L"Local\\ChrixJitCache-" + chrix_jc::hex64(pc.buildTag);
        HANDLE readyEv = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        HANDLE releaseEv = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        check(readyEv != nullptr && releaseEv != nullptr, "11g create holder events");
        std::thread holderThread([&]() {
            HANDLE h = CreateMutexW(nullptr, FALSE, mtxName.c_str());
            if (h) {
                DWORD w = WaitForSingleObject(h, 2000u);
                bool held = (w == WAIT_OBJECT_0 || w == WAIT_ABANDONED);
                if (held) SetEvent(readyEv);
                WaitForSingleObject(releaseEv, 5000u);
                if (held) ReleaseMutex(h);
                CloseHandle(h);
            }
        });
        check(WaitForSingleObject(readyEv, 2000u) == WAIT_OBJECT_0,
              "11g hold per-tag mutex on another thread (another broker)");
        ULONGLONG start = GetTickCount64();
        bool ran = chrix_jc::background_pass(pc, bg, 8u);
        ULONGLONG elapsed = GetTickCount64() - start;
        check(!ran && bg.entriesConsumed == 0u && !bg.disabled && list_names(dir).empty(),
              "11g busy mutex: pass backs off, cursor kept, background not disabled");
        check(elapsed < 2000u, "11g busy mutex wait is bounded (closable)");
        SetEvent(releaseEv);
        holderThread.join();
        CloseHandle(releaseEv);
        CloseHandle(readyEv);
        check(chrix_jc::background_pass(pc, bg, 8u) && bg.entriesConsumed == 1u,
              "11g retry after mutex release consumes the miss");
        std::vector<uint8_t> blob;
        check(read_all(dir / cache_name(c.onTag, 1), blob) &&
                  jitcache_lookup(blob.data(), static_cast<uint32_t>(blob.size()), c.onTag, c.shaA, 0, 0) != nullptr,
              "11g retried pass persisted the record");
        chrix_jc::commit_with_state(pc, bg);
        check(pc.missView == nullptr && pc.missSec == nullptr, "11g drain released handles");
    }

    // 11h: AOT DLL disappearing mid-session disables background, final drain fails closed
    {
        fs::path dir = c.rundir / L"s11h_aot_gone";
        check(fresh_dir(dir), "11h fresh temp dir");
        fs::path dllCopy = dir / L"chrix-aot.dll";
        std::vector<uint8_t> dllBytes;
        check(read_all(c.onDll, dllBytes) && write_all(dllCopy, dllBytes.data(), dllBytes.size()),
              "11h copy on DLL to temp path");
        fs::path cdir = dir / L"cache";
        std::error_code ec;
        fs::create_directories(cdir, ec);
        set_cache_dir(cdir);
        chrix_jc::PreparedCache pc{};
        chrix_jc::prepare(c.exe, dllCopy, pc);
        chrix_jc::BackgroundState bg{};
        JitMissHdr *mh = static_cast<JitMissHdr *>(pc.missView);
        check(pc.buildTag == c.onTag && mh != nullptr, "11h prepare with copied DLL");
        worker_publish_page(mh, 0, c.pageA);
        worker_publish_entry(mh, 0, 0, 0, 0);
        check(fs::remove(dllCopy, ec), "11h remove DLL before background pass");
        TeleSnap t0 = tele_snap();
        bool ran = chrix_jc::background_pass(pc, bg, 8u);
        TeleSnap t1 = tele_snap();
        check(!ran && bg.disabled && bg.entriesConsumed == 0u,
              "11h missing AOT disables background state without consuming");
        check(tele_delta(t0, t1, chrix_jc::JITC_R_DISCARD_AOT) == 1,
              "11h background records discard_aot");
        check(list_names(cdir).empty() && pc.missView != nullptr,
              "11h no cache written, handles kept for the final drain");
        check(!chrix_jc::background_pass(pc, bg, 8u), "11h disabled background refuses further passes");
        chrix_jc::commit_with_state(pc, bg);
        check(pc.missView == nullptr && pc.missSec == nullptr && pc.roChildSec == nullptr &&
                  pc.commitReason == chrix_jc::JITC_R_DISCARD_AOT,
              "11h final drain fails closed with discard_aot and releases handles");
        check(list_names(cdir).empty(), "11h no cache file written after AOT loss");
    }

    // 11i: cache write failure disables background, final drain fails closed
    {
        fs::path dir = c.rundir / L"s11i_write_fail";
        check(fresh_dir(dir), "11i fresh cache dir");
        set_cache_dir(dir);
        chrix_jc::PreparedCache pc{};
        chrix_jc::prepare(c.exe, c.onDll, pc);
        chrix_jc::BackgroundState bg{};
        JitMissHdr *mh = static_cast<JitMissHdr *>(pc.missView);
        check(mh != nullptr, "11i prepare miss section");
        worker_publish_page(mh, 0, c.pageA);
        worker_publish_entry(mh, 0, 0, 0, 0);
        std::error_code ec;
        fs::remove_all(dir, ec);
        TeleSnap t0 = tele_snap();
        bool ran = chrix_jc::background_pass(pc, bg, 8u);
        TeleSnap t1 = tele_snap();
        check(!ran && bg.disabled && bg.entriesConsumed == 0u,
              "11i write failure disables background and keeps the cursor");
        check(tele_delta(t0, t1, chrix_jc::JITC_R_WRITE_FAILED) == 1,
              "11i background records write_failed");
        chrix_jc::commit_with_state(pc, bg);
        check(pc.missView == nullptr && pc.missSec == nullptr &&
                  pc.commitReason == chrix_jc::JITC_R_WRITE_FAILED,
              "11i final drain fails closed with write_failed and releases handles");
    }

    // 11j: bounded background batches keep each pass short; the rest drains at exit
    {
        fs::path dir = c.rundir / L"s11j_bounded";
        check(fresh_dir(dir), "11j fresh cache dir");
        set_cache_dir(dir);
        chrix_jc::PreparedCache pc{};
        chrix_jc::prepare(c.exe, c.onDll, pc);
        chrix_jc::BackgroundState bg{};
        JitMissHdr *mh = static_cast<JitMissHdr *>(pc.missView);
        check(mh != nullptr, "11j prepare miss section");
        worker_publish_page(mh, 0, c.pageA);
        worker_publish_page(mh, 1, c.pageB);
        worker_publish_entry(mh, 0, 0, 0, 0);
        worker_publish_entry(mh, 1, 0, 16, 0);
        worker_publish_entry(mh, 2, 1, 0, 0);
        worker_publish_entry(mh, 3, 0, 0, 1);
        check(chrix_jc::background_pass(pc, bg, 2u) && bg.entriesConsumed == 2u,
              "11j first bounded pass consumed exactly 2 entries");
        auto names = list_names(dir);
        check(names.size() == 1u && names[0] == cache_name(c.onTag, 1), "11j first pass wrote seq 1");
        std::vector<uint8_t> blob1;
        check(read_all(dir / cache_name(c.onTag, 1), blob1), "11j read seq 1");
        JitCacheHdr hdr1{};
        check(chrix_jc::is_valid_cache_blob(blob1, c.onTag, hdr1) && hdr1.n_records == 2u,
              "11j seq 1 holds the first batch only");
        check(chrix_jc::background_pass(pc, bg, 2u) && bg.entriesConsumed == 4u,
              "11j second bounded pass consumed the remaining 2 entries");
        names = list_names(dir);
        check(names.size() == 1u && names[0] == cache_name(c.onTag, 2), "11j second pass wrote seq 2");
        std::vector<uint8_t> blob2;
        check(read_all(dir / cache_name(c.onTag, 2), blob2), "11j read seq 2");
        JitCacheHdr hdr2{};
        check(chrix_jc::is_valid_cache_blob(blob2, c.onTag, hdr2) && hdr2.n_records == 4u,
              "11j seq 2 merged all 4 records");
        chrix_jc::commit_with_state(pc, bg);
        check(pc.missView == nullptr && pc.missSec == nullptr && list_names(dir).size() == 1u &&
                  has_name(list_names(dir), cache_name(c.onTag, 2)),
              "11j drain with nothing new keeps seq 2 and releases handles");
    }

    // 11k: live concurrent publisher thread while the broker consumes in background
    {
        fs::path dir = c.rundir / L"s11k_concurrent";
        check(fresh_dir(dir), "11k fresh cache dir");
        set_cache_dir(dir);
        chrix_jc::PreparedCache pc{};
        chrix_jc::prepare(c.exe, c.onDll, pc);
        chrix_jc::BackgroundState bg{};
        JitMissHdr *mh = static_cast<JitMissHdr *>(pc.missView);
        check(mh != nullptr, "11k prepare miss section");
        const uint32_t nPublish = 8u;
        std::thread publisher([mh, &c]() {
            worker_publish_page(mh, 0, c.pageA);
            for (uint32_t i = 0; i < 8u; ++i) {
                uint16_t off = (i < 4u) ? 0u : 16u;
                uint16_t flags = static_cast<uint16_t>(i & 3u);
                worker_publish_entry(mh, i, 0, off, flags);
            }
        });
        bool allConsumed = false;
        for (unsigned spin = 0; spin < 20000u; ++spin) {
            if (chrix_jc::background_pending(pc, bg) > 0u) chrix_jc::background_pass(pc, bg, 4u);
            if (bg.entriesConsumed >= nPublish) { allConsumed = true; break; }
            Sleep(1);
        }
        publisher.join();
        check(allConsumed && bg.entriesConsumed == nPublish && !bg.disabled,
              "11k background consumed all concurrently published entries");
        chrix_jc::commit_with_state(pc, bg);
        check(pc.missView == nullptr && pc.missSec == nullptr, "11k drain released handles");
        auto names = list_names(dir);
        check(names.size() == 1u && names[0].rfind(chrix_jc::hex64(c.onTag) + L"-", 0) == 0 &&
                  names[0].compare(names[0].size() - 4, 4, L".bin") == 0,
              "11k final cache file has the tag prefix and .bin suffix");
        std::vector<uint8_t> blob;
        check(read_all(dir / names.back(), blob), "11k read final blob");
        JitCacheHdr hdr{};
        check(chrix_jc::is_valid_cache_blob(blob, c.onTag, hdr) && hdr.n_records == nPublish,
              "11k final blob holds all 8 concurrently published records");
        bool allHit = true;
        for (uint32_t i = 0; i < nPublish; ++i) {
            uint16_t off = (i < 4u) ? 0u : 16u;
            uint16_t flags = static_cast<uint16_t>(i & 3u);
            if (jitcache_lookup(blob.data(), static_cast<uint32_t>(blob.size()), c.onTag, c.shaA, off, flags) == nullptr)
                allHit = false;
        }
        check(allHit, "11k every concurrently published key resolves in the final blob");
    }
}

// ---------------------------------------------------------------- entry point

int wmain(int argc, wchar_t **argv) {
    wchar_t exeBuf[32768];
    DWORD exeLen = GetModuleFileNameW(nullptr, exeBuf, 32768u);
    if (exeLen == 0 || exeLen >= 32768u) {
        std::printf("FATAL: GetModuleFileNameW failed\n");
        return 2;
    }

    Ctx c;
    c.exe = fs::path(exeBuf);
    c.rundir = c.exe.parent_path();
    if (argc >= 2 && argv[1][0]) c.root = fs::path(argv[1]);
    else c.root = c.rundir.parent_path().parent_path().parent_path();
    std::error_code ec;
    c.root = fs::weakly_canonical(c.root, ec);
    // Parameterized entry: default on/off DLLs come from .work/p60/run-on and .work/p60/run-off;
    // argv[2]/argv[3] may override each with either a directory or a direct .dll path.
    fs::path onArg = (argc >= 3 && argv[2][0]) ? fs::path(argv[2]) : c.root / L".work" / L"p60" / L"run-on";
    fs::path offArg = (argc >= 4 && argv[3][0]) ? fs::path(argv[3]) : c.root / L".work" / L"p60" / L"run-off";
    auto dll_in = [](const fs::path &p) {
        return p.extension() == L".dll" ? p : p / L"chrix-aot.dll";
    };
    c.onDll = dll_in(onArg);
    c.offDll = dll_in(offArg);
    c.pageA = make_page_a();
    c.pageB = make_page_b();

    std::printf("repo root : %s\n", c.root.string().c_str());
    std::printf("run dir   : %s\n", c.rundir.string().c_str());
    std::printf("on DLL    : %s\n", c.onDll.string().c_str());
    std::printf("off DLL   : %s\n", c.offDll.string().c_str());
    if (!fs::exists(c.onDll) || !fs::exists(c.offDll)) {
        std::printf("FATAL: missing on/off chrix-aot.dll (default .work/p60/run-on and .work/p60/run-off)\n");
        return 2;
    }
    std::error_code dirEc;
    fs::create_directories(c.rundir, dirEc);

    try {
        section_preconditions(c);
        if (g_fail > 0) {
            std::printf("\nABORT: preconditions failed (%d failures)\n", g_fail);
            return 1;
        }
        scenario1_normal(c);
        scenario2_second(c);
        scenario3_identity(c);
        scenario4_old_version(c);
        scenario5_truncated(c);
        scenario6_bad_records(c);
        scenario7_vcpu(c);
        scenario8_flags(c);
        scenario9_reasons(c);
        scenario10_proof_identity();
        scenario11_background(c);
    } catch (const std::exception &e) {
        std::printf("FATAL: unhandled exception: %s\n", e.what());
        return 2;
    }

    std::printf("\nSUMMARY: %d checks passed, %d failed\n", g_pass, g_fail);
    std::printf("RESULT: %s\n", g_fail == 0 ? "PASS" : "FAIL");
    return g_fail == 0 ? 0 : 1;
}
