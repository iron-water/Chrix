/* SPDX-License-Identifier: GPL-2.0-or-later */
#pragma once

#include <windows.h>
#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <string>
#include <unordered_map>
#include <vector>

#include "aot_jitcache.h"

namespace chrix_jc {

/* Guest vCPU count ceiling used to domain-separate cache identity. Matches
 * CHRIX_MAX_CPUS in native/g3/shim-device.c and the 1..8 clamp in Chrix.Worker Program.cs. */
static constexpr uint32_t CHRIX_JITCACHE_MAX_VCPUS = 8u;

/* Sentinel for a trusted vCPU configuration that was staged but is invalid: prepare()
 * treats any out-of-range count as fail-closed instead of silently using a weaker identity. */
static constexpr uint32_t invalid_vcpus = ~0u;

/* Broker-side decision reasons for cache hit / discard / cold compile. Process-local
 * telemetry only: never persisted into cache blobs and never trusted as input. */
enum JitcReason : uint32_t {
    JITC_R_NONE = 0,
    JITC_R_HIT_CACHE,           /* prepare: existing blob validated and exposed RO */
    JITC_R_COLD_NO_CACHE,       /* prepare: no candidate blob for this (AOT, vCPU) tag */
    JITC_R_DISCARD_DISABLED,    /* prepare: CHRIX_NO_JITCACHE=1 */
    JITC_R_DISCARD_CONFIG,      /* prepare: invalid trusted vCPU configuration */
    JITC_R_DISCARD_AOT,         /* prepare/commit: AOT DLL missing, unreadable or exportless */
    JITC_R_DISCARD_IO,          /* candidate blob unreadable or unmappable */
    JITC_R_DISCARD_SIZE,        /* header/file size invariant broken */
    JITC_R_DISCARD_VERSION,     /* header cache version mismatch */
    JITC_R_DISCARD_BUILD_TAG,   /* header build_tag != expected tag (forged/misplaced) */
    JITC_R_DISCARD_IDENTITY,    /* identity illegal (abi/build_id/feature bits, proof pair) or foreign */
    JITC_R_DISCARD_LAYOUT,      /* header layout invariant broken */
    JITC_R_DISCARD_SLOT,        /* slot out of range or unknown flag bits */
    JITC_R_DISCARD_ENTRY,       /* miss entry out of range */
    JITC_R_DISCARD_FLAGS,       /* miss entry carried unknown ISA flag bits */
    JITC_R_DISCARD_DUPLICATE,   /* duplicate key skipped */
    JITC_R_DISCARD_RECORD,      /* record failed structure/checksum validation */
    JITC_R_DISCARD_RECORD_KEY,  /* record key (sha256, off, flags) mismatch */
    JITC_R_DISCARD_CAP,         /* size/slot/record cap reached */
    JITC_R_COMPILE_REJECTED,    /* compiler failed or returned unusable bytes */
    JITC_R_CARRY_RECORD,        /* commit: old record carried into merged blob */
    JITC_R_COLD_COMPILE,        /* commit: new record compiled from raw page bytes */
    JITC_R_NO_MISS,             /* commit: zero miss entries (no-op) */
    JITC_R_NO_CHANGE,           /* commit: miss entries yielded no new record */
    JITC_R_WRITE_OK,            /* commit: merged blob written and old seq GC'd */
    JITC_R_WRITE_FAILED,        /* commit: mutex/write/rename failed */
    JITC_R_COUNT
};

static inline const char *jitc_reason_name(uint32_t reason) {
    switch (reason) {
        case JITC_R_HIT_CACHE: return "hit_cache";
        case JITC_R_COLD_NO_CACHE: return "cold_no_cache";
        case JITC_R_DISCARD_DISABLED: return "discard_disabled";
        case JITC_R_DISCARD_CONFIG: return "discard_config";
        case JITC_R_DISCARD_AOT: return "discard_aot";
        case JITC_R_DISCARD_IO: return "discard_io";
        case JITC_R_DISCARD_SIZE: return "discard_size";
        case JITC_R_DISCARD_VERSION: return "discard_version";
        case JITC_R_DISCARD_BUILD_TAG: return "discard_build_tag";
        case JITC_R_DISCARD_IDENTITY: return "discard_identity";
        case JITC_R_DISCARD_LAYOUT: return "discard_layout";
        case JITC_R_DISCARD_SLOT: return "discard_slot";
        case JITC_R_DISCARD_ENTRY: return "discard_entry";
        case JITC_R_DISCARD_FLAGS: return "discard_flags";
        case JITC_R_DISCARD_DUPLICATE: return "discard_duplicate";
        case JITC_R_DISCARD_RECORD: return "discard_record";
        case JITC_R_DISCARD_RECORD_KEY: return "discard_record_key";
        case JITC_R_DISCARD_CAP: return "discard_cap";
        case JITC_R_COMPILE_REJECTED: return "compile_rejected";
        case JITC_R_CARRY_RECORD: return "carry_record";
        case JITC_R_COLD_COMPILE: return "cold_compile";
        case JITC_R_NO_MISS: return "no_miss";
        case JITC_R_NO_CHANGE: return "no_change";
        case JITC_R_WRITE_OK: return "write_ok";
        case JITC_R_WRITE_FAILED: return "write_failed";
        default: return "none";
    }
}

/* Map the shared header status enum onto broker decision reasons. */
static inline uint32_t jitc_reason_for_status(unsigned status) {
    switch (status) {
        case JITC_OK: return JITC_R_HIT_CACHE;
        case JITC_SIZE: return JITC_R_DISCARD_SIZE;
        case JITC_VERSION: return JITC_R_DISCARD_VERSION;
        case JITC_BUILD: return JITC_R_DISCARD_BUILD_TAG;
        case JITC_IDENTITY: return JITC_R_DISCARD_IDENTITY;
        case JITC_LAYOUT: return JITC_R_DISCARD_LAYOUT;
        case JITC_KEY_MISS: return JITC_R_COLD_NO_CACHE;
        case JITC_RECORD: return JITC_R_DISCARD_RECORD;
        case JITC_MATERIALIZE: return JITC_R_DISCARD_RECORD;
        case JITC_HIT: return JITC_R_HIT_CACHE;
        default: return JITC_R_DISCARD_RECORD;
    }
}

struct JitcTelemetry {
    std::atomic<uint64_t> count[JITC_R_COUNT];
    std::atomic<uint32_t> last;
    JitcTelemetry() : last(0) {
        for (auto &c : count) c.store(0, std::memory_order_relaxed);
    }
};
static inline JitcTelemetry &jitc_telemetry() { static JitcTelemetry t; return t; }
static inline void jitc_note(uint32_t reason) {
    if (reason == JITC_R_NONE || reason >= JITC_R_COUNT) return;
    jitc_telemetry().count[reason].fetch_add(1, std::memory_order_relaxed);
    jitc_telemetry().last.store(reason, std::memory_order_relaxed);
}
static inline uint64_t jitc_reason_count(uint32_t reason) {
    return (reason > JITC_R_NONE && reason < JITC_R_COUNT)
        ? jitc_telemetry().count[reason].load(std::memory_order_relaxed) : 0ULL;
}
static inline uint32_t jitc_last_reason() {
    return jitc_telemetry().last.load(std::memory_order_relaxed);
}

struct Key {
    uint64_t h[4];
    uint16_t off;
    uint16_t flags;
    bool operator==(const Key &o) const noexcept {
        return off == o.off && flags == o.flags &&
               h[0] == o.h[0] && h[1] == o.h[1] && h[2] == o.h[2] && h[3] == o.h[3];
    }
};

struct KeyHash {
    size_t operator()(const Key &k) const noexcept {
        return static_cast<size_t>(jitc_slot_hash(k.h, k.off, k.flags));
    }
};

struct PreparedCache {
    HANDLE roChildSec = nullptr; /* inherited SECTION_MAP_READ only */
    uint32_t roBytes  = 0;
    HANDLE missSec    = nullptr; /* inherited RW miss buffer */
    void  *missView   = nullptr; /* Broker RW view of missSec */
    uint64_t buildTag = 0;       /* expected tag = f(AOT bytes, trusted vCPU count) */
    uint64_t seq      = 0;
    std::wstring cacheDir;
    std::wstring cachePath;
    std::wstring aotPath;
    /* vCPU isolation + per-session decision telemetry (never part of the cache ABI). */
    uint32_t vcpus = 0;
    uint64_t aotTag = 0;
    uint32_t prepareReason = JITC_R_NONE;
    uint32_t commitReason = JITC_R_NONE;
    uint64_t carried = 0;
    uint64_t compiled = 0;
    uint64_t compiledRejected = 0;
    uint64_t discarded = 0;
};

static inline std::wstring hex64(uint64_t v) {
    static const wchar_t *dig = L"0123456789abcdef";
    std::wstring s(16, L'0');
    for (int i = 15; i >= 0; --i) { s[static_cast<size_t>(i)] = dig[v & 0xFu]; v >>= 4; }
    return s;
}

static inline uint64_t compute_aot_build_tag(const std::filesystem::path &aotPath) {
    HANDLE h = CreateFileW(aotPath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) return 0;
    uint64_t fnv = 0xCBF29CE484222325ULL ^ static_cast<uint64_t>(CHRIX_JITCACHE_VER);
    std::vector<uint8_t> buf(65536);
    DWORD got = 0;
    while (ReadFile(h, buf.data(), static_cast<DWORD>(buf.size()), &got, nullptr) && got > 0) {
        const uint8_t *p = buf.data();
        for (DWORD i = 0; i < got; ++i) {
            fnv ^= p[i];
            fnv *= 0x100000001B3ULL;
        }
    }
    CloseHandle(h);
    return fnv ? fnv : 1ULL;
}

/* Strict 1..8 parse of a trusted decimal vCPU count (no sign, spaces or suffix). */
static inline bool jitcache_parse_vcpus(const wchar_t *text, size_t len, uint32_t &out) {
    out = 0;
    if (!text || len == 0 || len > 8) return false;
    uint32_t v = 0;
    for (size_t i = 0; i < len; ++i) {
        if (text[i] < L'0' || text[i] > L'9') return false;
        v = v * 10u + static_cast<uint32_t>(text[i] - L'0');
        if (v > CHRIX_JITCACHE_MAX_VCPUS) return false;
    }
    if (v < 1u) return false;
    out = v;
    return true;
}

/* Trusted broker-side vCPU configuration for cache isolation. Only the broker process
 * environment is consulted: the AppContainer worker never receives CHRIX_JITCACHE_VCPUS
 * and cannot mutate its parent's environment or cache identity. Unset keeps the
 * historical 1-vCPU path so existing jitcache-v2 directories stay valid; a present but
 * empty or malformed value is invalid configuration and fails closed. */
static inline uint32_t resolve_trusted_jitcache_vcpus(bool *invalid = nullptr) {
    if (invalid) *invalid = false;
    wchar_t buf[32];
    SetLastError(ERROR_SUCCESS);
    DWORD n = GetEnvironmentVariableW(L"CHRIX_JITCACHE_VCPUS", buf, 32);
    if (n == 0) {
        if (GetLastError() == ERROR_ENVVAR_NOT_FOUND) return 1u;
        if (invalid) *invalid = true;
        return 0u;
    }
    uint32_t v = 0;
    if (n >= 32 || !jitcache_parse_vcpus(buf, static_cast<size_t>(n), v)) {
        if (invalid) *invalid = true;
        return 0u;
    }
    return v;
}

/* Domain-separated expected build tag. vCPU=1 returns the historical tag byte-for-byte
 * so existing jitcache-v2 files stay valid; vCPU 2..8 mix a fixed domain constant so
 * filenames, header build_tag and mutex names never alias another vCPU count. */
static inline uint64_t compute_vcpu_build_tag(uint64_t aotTag, uint32_t vcpus) {
    if (aotTag == 0 || vcpus < 1u || vcpus > CHRIX_JITCACHE_MAX_VCPUS) return 0;
    if (vcpus == 1u) return aotTag;
    uint64_t x = aotTag ^ (0x9E3779B97F4A7C15ULL * static_cast<uint64_t>(vcpus)) ^ 0xD1B54A32D192ED03ULL;
    x ^= x >> 30; x *= 0xBF58476D1CE4E5B9ULL;
    x ^= x >> 27; x *= 0x94D049BB133111EBULL;
    x ^= x >> 31;
    return x ? x : 1ULL;
}

static inline uint64_t compute_expected_build_tag(const std::filesystem::path &aotPath, uint32_t vcpus) {
    return compute_vcpu_build_tag(compute_aot_build_tag(aotPath), vcpus);
}

static inline std::filesystem::path resolve_jitcache_dir() {
    wchar_t envBuf[2048];
    DWORD n = GetEnvironmentVariableW(L"CHRIX_JITCACHE_DIR", envBuf, 2048);
    if (n > 0 && n < 2048) return std::filesystem::path(envBuf);
    n = GetEnvironmentVariableW(L"LOCALAPPDATA", envBuf, 2048);
    if (n > 0 && n < 2048) return std::filesystem::path(envBuf) / L"Chrix" / L"jitcache-v2";
    n = GetEnvironmentVariableW(L"TEMP", envBuf, 2048);
    if (n > 0 && n < 2048) return std::filesystem::path(envBuf) / L"Chrix-jitcache-v2";
    return {};
}

static inline bool read_file_bounded(const std::wstring &path, std::vector<uint8_t> &out, uint32_t maxBytes) {
    out.clear();
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    bool ok = GetFileSizeEx(h, &sz) && sz.QuadPart >= static_cast<LONGLONG>(sizeof(JitCacheHdr)) &&
              sz.QuadPart <= static_cast<LONGLONG>(maxBytes);
    if (ok) {
        out.resize(static_cast<size_t>(sz.QuadPart));
        size_t off = 0;
        while (off < out.size()) {
            DWORD want = static_cast<DWORD>((std::min<size_t>)(1u << 20, out.size() - off));
            DWORD got = 0;
            if (!ReadFile(h, out.data() + off, want, &got, nullptr) || got == 0) { ok = false; break; }
            off += got;
        }
        if (off != out.size()) ok = false;
    }
    CloseHandle(h);
    if (!ok) out.clear();
    return ok;
}

static inline bool is_valid_cache_hdr(const JitCacheHdr &hdr, uint64_t fileSize, uint64_t expectedTag) {
    return jitc_check_header(&hdr, fileSize, expectedTag) == JITC_OK;
}

static inline bool is_valid_cache_blob(const std::vector<uint8_t> &buf, uint64_t expectedTag, JitCacheHdr &hdrOut) {
    if (buf.size() < sizeof(JitCacheHdr)) return false;
    std::memcpy(&hdrOut, buf.data(), sizeof(hdrOut));
    return is_valid_cache_hdr(hdrOut, buf.size(), expectedTag);
}

/* Strict cache sequence suffix parser: ASCII digits only (no sign, spaces, leading zeros or
 * overflow), 1..19 digits. A file name that does not match exactly is not a broker cache
 * file and is never selected or GC'd, so planted odd names cannot poison the sequence. */
static inline bool jitcache_parse_seq(const std::wstring &s, uint64_t &out) {
    out = 0;
    if (s.empty() || s.size() > 19) return false;
    if (s.size() > 1 && s[0] == L'0') return false;
    uint64_t v = 0;
    for (wchar_t c : s) {
        if (c < L'0' || c > L'9') return false;
        v = v * 10ULL + static_cast<uint64_t>(c - L'0');
    }
    if (v == 0) return false;
    out = v;
    return true;
}

static inline void find_latest_cache(const std::filesystem::path &dir, uint64_t tag, std::wstring &bestPath, uint64_t &bestSeq) {
    bestPath.clear();
    bestSeq = 0;
    std::wstring prefix = hex64(tag) + L"-";
    std::error_code ec;
    for (const auto &ent : std::filesystem::directory_iterator(dir, ec)) {
        if (!ent.is_regular_file(ec)) continue;
        std::wstring fn = ent.path().filename().wstring();
        if (fn.size() <= prefix.size() + 4) continue;
        if (fn.compare(0, prefix.size(), prefix) != 0) continue;
        if (fn.compare(fn.size() - 4, 4, L".bin") != 0) continue;
        std::wstring numStr = fn.substr(prefix.size(), fn.size() - prefix.size() - 4);
        uint64_t seq = 0;
        if (!jitcache_parse_seq(numStr, seq)) continue;
        if (seq > bestSeq) {
            bestSeq = seq;
            bestPath = ent.path().wstring();
        }
    }
}

static inline void gc_old_caches(const std::filesystem::path &dir, uint64_t tag, uint64_t keepSeq) {
    std::wstring prefix = hex64(tag) + L"-";
    std::error_code ec;
    for (const auto &ent : std::filesystem::directory_iterator(dir, ec)) {
        if (!ent.is_regular_file(ec)) continue;
        std::wstring fn = ent.path().filename().wstring();
        if (fn.size() <= prefix.size() + 4) continue;
        if (fn.compare(0, prefix.size(), prefix) != 0) continue;
        if (fn.compare(fn.size() - 4, 4, L".bin") != 0) continue;
        std::wstring numStr = fn.substr(prefix.size(), fn.size() - prefix.size() - 4);
        uint64_t seq = 0;
        if (!jitcache_parse_seq(numStr, seq) || seq == keepSeq) continue;
        DeleteFileW(ent.path().c_str()); /* Fails harmlessly if still file-mapped by an active VM. */
    }
}

/* vcpus == 0 resolves the trusted broker configuration (CHRIX_JITCACHE_VCPUS, default 1);
 * an explicit 1..8 is trusted caller input; anything else disables the cache (fail closed). */
static inline void prepare(const std::filesystem::path &workerExe, const std::filesystem::path &explicitAot, PreparedCache &out, uint32_t vcpus = 0) {
    out = {};
    if (vcpus == 0) {
        bool bad = false;
        vcpus = resolve_trusted_jitcache_vcpus(&bad);
        if (bad) {
            out.prepareReason = JITC_R_DISCARD_CONFIG;
            jitc_note(JITC_R_DISCARD_CONFIG);
            return;
        }
    }
    if (vcpus < 1u || vcpus > CHRIX_JITCACHE_MAX_VCPUS) {
        out.prepareReason = JITC_R_DISCARD_CONFIG;
        jitc_note(JITC_R_DISCARD_CONFIG);
        return;
    }
    out.vcpus = vcpus;
    wchar_t dis[16];
    DWORD dn = GetEnvironmentVariableW(L"CHRIX_NO_JITCACHE", dis, 16);
    if (dn == 1 && dis[0] == L'1') {
        out.prepareReason = JITC_R_DISCARD_DISABLED;
        jitc_note(JITC_R_DISCARD_DISABLED);
        return;
    }

    std::error_code ec;
    std::filesystem::path aot = explicitAot;
    if (aot.empty() || !std::filesystem::exists(aot, ec)) aot = workerExe.parent_path() / L"chrix-aot.dll";
    if (!std::filesystem::exists(aot, ec)) aot = workerExe.parent_path().parent_path() / L"x64" / L"chrix-aot.dll";
    if (!std::filesystem::exists(aot, ec)) {
        out.prepareReason = JITC_R_DISCARD_AOT;
        jitc_note(JITC_R_DISCARD_AOT);
        return;
    }
    uint64_t aotTag = compute_aot_build_tag(aot);
    if (aotTag == 0) {
        out.prepareReason = JITC_R_DISCARD_AOT;
        jitc_note(JITC_R_DISCARD_AOT);
        return;
    }
    uint64_t tag = compute_vcpu_build_tag(aotTag, vcpus);
    if (tag == 0) {
        out.prepareReason = JITC_R_DISCARD_CONFIG;
        jitc_note(JITC_R_DISCARD_CONFIG);
        return;
    }
    out.aotTag = aotTag;

    std::filesystem::path dir = resolve_jitcache_dir();
    if (dir.empty()) {
        out.prepareReason = JITC_R_DISCARD_IO;
        jitc_note(JITC_R_DISCARD_IO);
        return;
    }
    std::filesystem::create_directories(dir, ec);

    out.buildTag = tag;
    out.cacheDir = dir.wstring();
    out.aotPath = aot.wstring();
    find_latest_cache(dir, tag, out.cachePath, out.seq);

    /* Zero-copy PAGE_READONLY file section (demand-paged directly from Windows page cache, duplicated SECTION_MAP_READ for Worker). */
    if (out.cachePath.empty()) {
        out.prepareReason = JITC_R_COLD_NO_CACHE;
        jitc_note(JITC_R_COLD_NO_CACHE);
    } else {
        bool accepted = false;
        uint32_t discardReason = JITC_R_DISCARD_IO;
        HANDLE hf = CreateFileW(out.cachePath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
                                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hf != INVALID_HANDLE_VALUE) {
            LARGE_INTEGER sz{};
            JitCacheHdr hdr{};
            DWORD got = 0;
            if (!GetFileSizeEx(hf, &sz)) {
                discardReason = JITC_R_DISCARD_IO;
            } else if (sz.QuadPart < static_cast<LONGLONG>(sizeof(JitCacheHdr)) ||
                       sz.QuadPart > static_cast<LONGLONG>(CHRIX_JITCACHE_MAX_BYTES)) {
                discardReason = JITC_R_DISCARD_SIZE;
            } else if (!ReadFile(hf, &hdr, sizeof(hdr), &got, nullptr) || got != sizeof(hdr)) {
                discardReason = JITC_R_DISCARD_IO;
            } else {
                unsigned rc = jitc_check_header(&hdr, static_cast<uint64_t>(sz.QuadPart), tag);
                if (rc != JITC_OK) {
                    discardReason = jitc_reason_for_status(rc);
                } else if (!jitc_identity_valid(&hdr.identity)) {
                    discardReason = JITC_R_DISCARD_IDENTITY;
                } else {
                    HANDLE hMap = CreateFileMappingW(hf, nullptr, PAGE_READONLY, 0, 0, nullptr);
                    if (hMap) {
                        HANDLE hRoChild = nullptr;
                        if (DuplicateHandle(GetCurrentProcess(), hMap, GetCurrentProcess(), &hRoChild,
                                            SECTION_MAP_READ | SECTION_QUERY, TRUE, 0)) {
                            out.roChildSec = hRoChild;
                            out.roBytes = static_cast<uint32_t>(sz.QuadPart);
                            accepted = true;
                        }
                        CloseHandle(hMap);
                    }
                }
            }
            CloseHandle(hf);
        }
        if (accepted) {
            out.prepareReason = JITC_R_HIT_CACHE;
            jitc_note(JITC_R_HIT_CACHE);
        } else {
            out.prepareReason = discardReason;
            jitc_note(discardReason);
        }
    }

    /* Create inheritable 16 MiB miss feedback section mapped RW in Broker + Worker. */
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE hMiss = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, CHRIX_JITMISS_SEC_BYTES, nullptr);
    if (hMiss) {
        void *mv = MapViewOfFile(hMiss, FILE_MAP_WRITE, 0, 0, CHRIX_JITMISS_SEC_BYTES);
        if (mv) {
            auto *mh = static_cast<JitMissHdr *>(mv);
            std::memset(mh, 0, offsetof(JitMissHdr, pages));
            mh->magic = CHRIX_JITMISS_MAGIC;
            mh->version = CHRIX_JITCACHE_VER;
            mh->max_pages = CHRIX_JITMISS_MAX_PAGES;
            mh->max_entries = CHRIX_JITMISS_MAX_ENTRIES;
            out.missSec = hMiss;
            out.missView = mv;
        } else {
            CloseHandle(hMiss);
        }
    }
}

static inline void cleanup_handles(PreparedCache &jc) {
    if (jc.missView) { UnmapViewOfFile(jc.missView); jc.missView = nullptr; }
    if (jc.missSec) { CloseHandle(jc.missSec); jc.missSec = nullptr; }
    if (jc.roChildSec) { CloseHandle(jc.roChildSec); jc.roChildSec = nullptr; }
    jc.roBytes = 0;
}

/* ---------------------------------------------------------------------------------------
 * W3 background compile/persist state and helpers.
 *
 * The Worker and Broker share only the miss section (JitMissHdr); its layout is frozen.
 * Completion markers are the existing fields (no shared header change):
 *   - n_pages   : page p is complete and immutable once an acquire load sees n_pages > p.
 *                 The Worker must write pages[p].bytes (and any optional sha256) first, then
 *                 release-store n_pages = p + 1.
 *   - n_entries : entry e is complete once an acquire load sees n_entries > e, and the
 *                 referenced page_idx must already be published (page release precedes the
 *                 entry release). The Worker writes entries[e] first, then release-stores
 *                 n_entries = e + 1, and never mutates a published page/entry afterwards.
 *   - lock      : bit 0 (JITMISS_LOCK_PUBLISH_DONE) is the optional Worker publish-done bit,
 *                 set with a release store after the last n_pages/n_entries publication when
 *                 the Worker will publish no more misses. The Broker reads it with acquire as
 *                 an early-drain hint only; correctness never depends on it (the Broker also
 *                 drains on worker exit/close when the bit is never set).
 * Nothing read from the shared miss section is trusted: every pass re-snapshots the raw
 * 4 KiB guest page bytes into Broker memory, recomputes SHA-256 itself, re-validates every
 * miss entry and every compiled record against the loaded chrix-aot.dll identity/key, and
 * merges with the latest cache blob under the per-tag mutex (concurrent merge). W^X is
 * unchanged: the Broker only writes the regular cache file and never maps or executes the
 * compiled bytes. A fatal background error disables the background state; the synchronous
 * drain at worker exit/close still runs the same validated path and fails closed.
 * ------------------------------------------------------------------------------------- */
static constexpr uint32_t JITMISS_LOCK_PUBLISH_DONE = 1u;

struct BackgroundState {
    uint32_t pagesHashed = 0;       /* pages [0, pagesHashed) snapshotted + SHA-256'd by Broker */
    uint32_t entriesConsumed = 0;   /* entries [0, entriesConsumed) already handled */
    std::vector<uint64_t> pageSha;  /* trusted digests: 4 x uint64 per page */
    std::vector<uint8_t> pageBytes; /* trusted 4096-byte snapshot of raw guest bytes per page */
    uint64_t passes = 0;            /* background passes attempted */
    uint32_t lastReason = JITC_R_NONE;
    bool publishDone = false;       /* observed Worker publish-done hint */
    bool disabled = false;          /* fatal background error: stop background, final drain runs */
};

/* Acquire load for the Worker-published volatile counters/bit (MSVC: fence + volatile read). */
static inline uint32_t jitmiss_load_acquire(const volatile uint32_t *p) {
    MemoryBarrier();
    uint32_t v = *p;
    MemoryBarrier();
    return v;
}

static inline bool jitmiss_publish_done(const JitMissHdr *mh) {
    return mh && (jitmiss_load_acquire(&mh->lock) & JITMISS_LOCK_PUBLISH_DONE) != 0u;
}

static inline bool background_publish_done(const PreparedCache &jc) {
    if (!jc.missView || jc.buildTag == 0) return false;
    const auto *mh = static_cast<const JitMissHdr *>(jc.missView);
    if (mh->magic != CHRIX_JITMISS_MAGIC || mh->version != CHRIX_JITCACHE_VER) return false;
    return jitmiss_publish_done(mh);
}

/* Number of published-but-not-yet-consumed miss entries (acquire on the completion counter). */
static inline uint32_t background_pending(const PreparedCache &jc, const BackgroundState &bg) {
    if (!jc.missView || jc.buildTag == 0) return 0;
    const auto *mh = static_cast<const JitMissHdr *>(jc.missView);
    if (mh->magic != CHRIX_JITMISS_MAGIC || mh->version != CHRIX_JITCACHE_VER) return 0;
    uint32_t nEntries = jitmiss_load_acquire(&mh->n_entries);
    if (nEntries > CHRIX_JITMISS_MAX_ENTRIES) nEntries = CHRIX_JITMISS_MAX_ENTRIES;
    return nEntries > bg.entriesConsumed ? nEntries - bg.entriesConsumed : 0u;
}

/* Shared consume/merge/persist routine.
 * final == false: bounded background pass (<= maxEntries new entries), never cleans session
 *                 handles, backs off on transient mutex contention and disables itself on a
 *                 fatal error so the remaining misses stay for the final drain.
 * final == true : legacy commit() semantics (unbounded drain, 5 s mutex wait, cleanup handles,
 *                 commitReason/telemetry identical to before when no background pass ran). */
static inline bool consume_misses(PreparedCache &jc, BackgroundState &bg, bool final, uint32_t maxEntries) {
    if (!jc.missView || jc.cacheDir.empty() || jc.aotPath.empty() || jc.buildTag == 0) {
        if (final) cleanup_handles(jc);
        return false;
    }
    auto *mh = static_cast<JitMissHdr *>(jc.missView);
    if (mh->magic != CHRIX_JITMISS_MAGIC || mh->version != CHRIX_JITCACHE_VER) {
        if (final) {
            jc.commitReason = JITC_R_DISCARD_LAYOUT;
            jitc_note(JITC_R_DISCARD_LAYOUT);
            cleanup_handles(jc);
        } else {
            bg.disabled = true;
        }
        return false;
    }
    /* Completion markers: n_entries first, then n_pages, both acquire. The Worker publishes a
     * page (release n_pages) before any entry referencing it (release n_entries), so the
     * n_pages snapshot covers every entry observed through n_entries. Clamp to Broker-owned
     * compile-time caps; never trust Worker-writable max_pages/max_entries or payload sha256. */
    uint32_t nEntries = jitmiss_load_acquire(&mh->n_entries);
    uint32_t nPages = jitmiss_load_acquire(&mh->n_pages);
    if (nEntries > CHRIX_JITMISS_MAX_ENTRIES) nEntries = CHRIX_JITMISS_MAX_ENTRIES;
    if (nPages > CHRIX_JITMISS_MAX_PAGES) nPages = CHRIX_JITMISS_MAX_PAGES;
    if (!bg.publishDone && jitmiss_publish_done(mh)) bg.publishDone = true;
    if (bg.entriesConsumed > nEntries) bg.entriesConsumed = nEntries;
    if (nPages == 0 || nEntries == 0) {
        if (final) {
            if (jc.commitReason == JITC_R_NONE) {
                jc.commitReason = JITC_R_NO_MISS;
                jitc_note(JITC_R_NO_MISS);
            }
            cleanup_handles(jc);
        }
        return false;
    }
    const uint32_t pagesAvail = nPages > bg.pagesHashed ? nPages : bg.pagesHashed;
    if (bg.entriesConsumed >= nEntries) {
        if (final) {
            if (jc.commitReason == JITC_R_NONE) {
                jc.commitReason = JITC_R_NO_CHANGE;
                jitc_note(JITC_R_NO_CHANGE);
            }
            cleanup_handles(jc);
        }
        return false;
    }

    const uint32_t startConsumed = bg.entriesConsumed;
    std::wstring mtxName = L"Local\\ChrixJitCache-" + hex64(jc.buildTag);
    HANDLE hMtx = CreateMutexW(nullptr, FALSE, mtxName.c_str());
    if (!hMtx) {
        /* Fail closed: merging without the per-tag mutex could interleave two writers. */
        if (final) {
            jc.commitReason = JITC_R_WRITE_FAILED;
            jitc_note(JITC_R_WRITE_FAILED);
            cleanup_handles(jc);
        } else {
            bg.disabled = true;
        }
        return false;
    }
    {
        DWORD wr = WaitForSingleObject(hMtx, final ? 5000u : 250u);
        if (wr != WAIT_OBJECT_0 && wr != WAIT_ABANDONED) {
            if (final) {
                jc.commitReason = JITC_R_WRITE_FAILED;
                jitc_note(JITC_R_WRITE_FAILED);
                CloseHandle(hMtx);
                cleanup_handles(jc);
            } else {
                CloseHandle(hMtx); /* another writer holds the tag mutex; retry on the next poll */
            }
            return false;
        }
    }

    bool progressed = false;
    HMODULE hAot = LoadLibraryExW(jc.aotPath.c_str(), nullptr,
                                  LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
    if (!hAot) {
        jc.commitReason = JITC_R_DISCARD_AOT;
        jitc_note(JITC_R_DISCARD_AOT);
        if (!final) bg.disabled = true;
    }
    if (hAot) {
        /* Re-hash the image we actually mapped (not just the path prepared earlier): the cache is keyed
         * by DLL content, so a file swapped between prepare and commit must never contribute records. */
        bool tagOk = false;
        {
            std::vector<wchar_t> modPath(32768u);
            DWORD mn = GetModuleFileNameW(hAot, modPath.data(), static_cast<DWORD>(modPath.size()));
            if (mn > 0 && mn < static_cast<DWORD>(modPath.size())) {
                std::error_code tec;
                std::filesystem::path mp(modPath.data());
                if (std::filesystem::exists(mp, tec) &&
                    compute_expected_build_tag(mp, jc.vcpus) == jc.buildTag) tagOk = true;
            }
        }
        using pfn_sha256_4k = void (*)(const uint8_t *, uint8_t *);
        using pfn_compile_tpl = int (*)(const uint8_t *, uint16_t, uint16_t, uint8_t *, uint32_t, uint32_t *);
        using pfn_rule_identity = int (*)(JitRuleIdentity *);
        auto pSha = reinterpret_cast<pfn_sha256_4k>(reinterpret_cast<void *>(GetProcAddress(hAot, "chrix_aot_sha256_4k")));
        auto pCompile = reinterpret_cast<pfn_compile_tpl>(reinterpret_cast<void *>(GetProcAddress(hAot, "chrix_aot_jitcache_compile_trace")));
        auto pRuleId = reinterpret_cast<pfn_rule_identity>(reinterpret_cast<void *>(GetProcAddress(hAot, "chrix_aot_rule_identity")));
        /* A DLL without the rule-identity export is a pre-v2 DLL: refuse to compile or merge anything
         * with it instead of treating it as the new DLL. A rules-enabled DLL built without a replayed
         * proof exports solver_version=0 with an all-zero digest; that identity is legal, and it still
         * differs from every proof-bearing identity, so the two caches can never mix. */
        JitRuleIdentity curIdentity{};
        bool idOk = false;
        if (!tagOk) {
            jc.commitReason = JITC_R_DISCARD_BUILD_TAG;
            jitc_note(JITC_R_DISCARD_BUILD_TAG);
        } else if (!pSha || !pCompile || !pRuleId) {
            jc.commitReason = JITC_R_DISCARD_AOT;
            jitc_note(JITC_R_DISCARD_AOT);
        } else {
            curIdentity = JitRuleIdentity{};
            if (pRuleId(&curIdentity) != 0 && jitc_identity_valid(&curIdentity)) idOk = true;
            if (!idOk) {
                jc.commitReason = JITC_R_DISCARD_IDENTITY;
                jitc_note(JITC_R_DISCARD_IDENTITY);
            }
        }
        if (!idOk && !final) bg.disabled = true;
        if (idOk) {
            std::filesystem::path dirPath(jc.cacheDir);
            std::wstring curLatest;
            uint64_t curSeq = 0;
            find_latest_cache(dirPath, jc.buildTag, curLatest, curSeq);

            /* Map the existing cache blob read-only instead of copying up to 192 MiB into private heap. */
            struct MappedRo {
                HANDLE hf = INVALID_HANDLE_VALUE;
                HANDLE hm = nullptr;
                const uint8_t *view = nullptr;
                size_t size = 0;
                void close() {
                    if (view) { UnmapViewOfFile(view); view = nullptr; }
                    if (hm) { CloseHandle(hm); hm = nullptr; }
                    if (hf != INVALID_HANDLE_VALUE) { CloseHandle(hf); hf = INVALID_HANDLE_VALUE; }
                    size = 0;
                }
                ~MappedRo() { close(); }
                bool open(const std::wstring &p, uint32_t maxBytes) {
                    hf = CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                     nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
                    if (hf == INVALID_HANDLE_VALUE) return false;
                    LARGE_INTEGER sz{};
                    if (!GetFileSizeEx(hf, &sz) || sz.QuadPart < static_cast<LONGLONG>(sizeof(JitCacheHdr)) ||
                        sz.QuadPart > static_cast<LONGLONG>(maxBytes)) return false;
                    hm = CreateFileMappingW(hf, nullptr, PAGE_READONLY, 0, 0, nullptr);
                    if (!hm) return false;
                    view = static_cast<const uint8_t *>(MapViewOfFile(hm, FILE_MAP_READ, 0, 0, static_cast<SIZE_T>(sz.QuadPart)));
                    if (!view) return false;
                    size = static_cast<size_t>(sz.QuadPart);
                    return true;
                }
            } oldMap;

            JitCacheHdr oldHdr{};
            bool oldOk = false;
            if (!curLatest.empty()) {
                if (!oldMap.open(curLatest, CHRIX_JITCACHE_MAX_BYTES)) {
                    jitc_note(JITC_R_DISCARD_IO);
                } else {
                    unsigned orc = JITC_SIZE;
                    if (oldMap.size >= sizeof(JitCacheHdr)) {
                        std::memcpy(&oldHdr, oldMap.view, sizeof(oldHdr));
                        orc = jitc_check_header(&oldHdr, oldMap.size, jc.buildTag);
                    }
                    if (orc != JITC_OK) {
                        jitc_note(jitc_reason_for_status(orc));
                    } else if (!jitc_identity_valid(&oldHdr.identity) ||
                               !jitc_identity_equal(&oldHdr.identity, &curIdentity)) {
                        jitc_note(JITC_R_DISCARD_IDENTITY);
                    } else {
                        oldOk = true;
                    }
                }
            }

            /* Snapshot the raw 4 KiB guest page bytes once into trusted Broker memory and
             * recompute SHA-256 over the snapshot. pages[].sha256 in shared memory is never
             * trusted, and compiling from the snapshot removes any shared-memory TOCTOU. */
            if (pagesAvail > bg.pagesHashed) {
                const size_t needSha = static_cast<size_t>(pagesAvail) * 4u;
                const size_t needBytes = static_cast<size_t>(pagesAvail) * 4096u;
                if (bg.pageSha.capacity() < needSha) {
                    size_t cap = bg.pageSha.capacity() ? bg.pageSha.capacity() * 2u : 256u;
                    if (cap < needSha) cap = needSha;
                    bg.pageSha.reserve(cap);
                }
                if (bg.pageBytes.capacity() < needBytes) {
                    size_t cap = bg.pageBytes.capacity() ? bg.pageBytes.capacity() * 2u : 4096u;
                    if (cap < needBytes) cap = needBytes;
                    bg.pageBytes.reserve(cap);
                }
                bg.pageSha.resize(needSha);
                bg.pageBytes.resize(needBytes);
                for (uint32_t p = bg.pagesHashed; p < pagesAvail; ++p) {
                    uint8_t digest[32];
                    uint8_t *dst = bg.pageBytes.data() + static_cast<size_t>(p) * 4096u;
                    std::memcpy(dst, mh->pages[p].bytes, 4096u);
                    pSha(dst, digest);
                    std::memcpy(bg.pageSha.data() + static_cast<size_t>(p) * 4u, digest, 32u);
                }
                bg.pagesHashed = pagesAvail;
            }

            uint32_t consumed = bg.entriesConsumed;
            uint32_t limit = nEntries;
            if (!final) {
                uint64_t capLimit = static_cast<uint64_t>(consumed) + static_cast<uint64_t>(maxEntries ? maxEntries : 1u);
                if (capLimit < static_cast<uint64_t>(limit)) limit = static_cast<uint32_t>(capLimit);
            }

            /* O(1) read-only pre-scan before carrying 192 MiB of old records into heap:
             * if every pending miss is already validly present in oldMap (or oldMap is
             * already at the 192 MiB ceiling), avoid 300-550 MiB of pointless Broker heap
             * allocation and multi-second full-blob re-validation. */
            bool skipMerge = false;
            if (oldOk) {
                const auto *oldSlots = reinterpret_cast<const JitCacheSlot *>(oldMap.view + sizeof(JitCacheHdr));
                const uint32_t slotMask = oldHdr.n_slots - 1u;
                auto hasValidSlot = [&](const uint64_t sh[4], uint16_t off, uint16_t flags) -> bool {
                    uint32_t idx = static_cast<uint32_t>(jitc_slot_hash(sh, off, flags)) & slotMask;
                    for (uint32_t probe = 0; probe < oldHdr.n_slots; ++probe) {
                        const JitCacheSlot &sl = oldSlots[idx];
                        if (sl.rec_off == 0) return false;
                        if (sl.off == off && sl.flags == flags && std::memcmp(sl.h, sh, 32u) == 0) {
                            const JitTplHdr *th = jitcache_validate_tpl(oldMap.view, oldHdr.recs_off, oldHdr.total_bytes, sl.rec_off);
                            return th != nullptr && th->rec_bytes >= sizeof(JitTplHdr) && (th->rec_bytes & 7u) == 0u &&
                                   jitc_identity_valid(&th->identity) && jitc_identity_equal(&th->identity, &curIdentity) &&
                                   jitc_matches_key(th, sl.h, sl.off, sl.flags);
                        }
                        idx = (idx + 1u) & slotMask;
                    }
                    return false;
                };
                bool hasNewMiss = false;
                uint32_t scanned = consumed;
                for (uint32_t ei = consumed; ei < limit; ++ei) {
                    JitMissEntry me;
                    std::memcpy(&me, &mh->entries[ei], sizeof(me));
                    if (me.page_idx >= pagesAvail) {
                        if (!final && me.page_idx < CHRIX_JITMISS_MAX_PAGES) break;
                        scanned = ei + 1u;
                        continue;
                    }
                    if (me.off >= 4096u || (me.flags & ~15u) != 0u) {
                        scanned = ei + 1u;
                        continue;
                    }
                    const uint64_t *sh = &bg.pageSha[static_cast<size_t>(me.page_idx) * 4u];
                    if (!hasValidSlot(sh, me.off, me.flags)) {
                        hasNewMiss = true;
                        break;
                    }
                    scanned = ei + 1u;
                }
                if (!hasNewMiss) {
                    for (uint32_t ei = consumed; ei < scanned; ++ei) {
                        JitMissEntry me;
                        std::memcpy(&me, &mh->entries[ei], sizeof(me));
                        jc.discarded++;
                        if (me.page_idx >= pagesAvail || me.off >= 4096u) jitc_note(JITC_R_DISCARD_ENTRY);
                        else if ((me.flags & ~15u) != 0u) jitc_note(JITC_R_DISCARD_FLAGS);
                        else jitc_note(JITC_R_DISCARD_DUPLICATE);
                    }
                    consumed = scanned;
                    bg.entriesConsumed = consumed;
                    if (final && jc.commitReason == JITC_R_NONE) {
                        jc.commitReason = JITC_R_NO_CHANGE;
                        jitc_note(JITC_R_NO_CHANGE);
                    }
                    if (bg.entriesConsumed > startConsumed) {
                        bg.lastReason = JITC_R_NO_CHANGE;
                        progressed = true;
                    }
                    skipMerge = true;
                } else if (static_cast<uint64_t>(oldHdr.total_bytes) + 65536u > CHRIX_JITCACHE_MAX_BYTES) {
                    jitc_note(JITC_R_DISCARD_CAP);
                    if (!final) bg.disabled = true;
                    else if (jc.commitReason == JITC_R_NONE) {
                        jc.commitReason = JITC_R_NO_CHANGE;
                        jitc_note(JITC_R_NO_CHANGE);
                    }
                    skipMerge = true;
                }
            }

            if (!skipMerge) {
            std::unordered_map<Key, uint32_t, KeyHash> keyToRecOff;
            std::vector<Key> keysOrdered;
            std::vector<uint8_t> recStream;
            recStream.reserve(4u * 1024u * 1024u);

            if (oldOk) {
                const auto *oldSlots = reinterpret_cast<const JitCacheSlot *>(oldMap.view + sizeof(JitCacheHdr));
                uint64_t maxOldKeys = (std::min<uint64_t>)(oldHdr.n_records, oldHdr.n_slots);
                keyToRecOff.reserve(static_cast<size_t>((std::min<uint64_t>)(maxOldKeys * 2u + nEntries + 64u, 1u << 20)));
                for (uint32_t s = 0; s < oldHdr.n_slots; ++s) {
                    const JitCacheSlot &sl = oldSlots[s];
                    if (sl.rec_off == 0) continue;
                    if (sl.off >= 4096u || (sl.flags & ~15u) != 0u) {
                        jc.discarded++;
                        jitc_note(JITC_R_DISCARD_SLOT);
                        continue;
                    }
                    /* Structural + checksum validation of the old record, then identity and key binding:
                     * only records that provably belong to this DLL and this slot key are carried over. */
                    const JitTplHdr *th = jitcache_validate_tpl(oldMap.view, oldHdr.recs_off, oldHdr.total_bytes, sl.rec_off);
                    if (!th) {
                        jc.discarded++;
                        jitc_note(JITC_R_DISCARD_RECORD);
                        continue;
                    }
                    if (th->rec_bytes < sizeof(JitTplHdr) || (th->rec_bytes & 7u) != 0u) {
                        jc.discarded++;
                        jitc_note(JITC_R_DISCARD_RECORD);
                        continue;
                    }
                    if (!jitc_identity_valid(&th->identity) || !jitc_identity_equal(&th->identity, &curIdentity)) {
                        jc.discarded++;
                        jitc_note(JITC_R_DISCARD_IDENTITY);
                        continue;
                    }
                    if (!jitc_matches_key(th, sl.h, sl.off, sl.flags)) {
                        jc.discarded++;
                        jitc_note(JITC_R_DISCARD_RECORD_KEY);
                        continue;
                    }
                    if (static_cast<uint64_t>(recStream.size()) + th->rec_bytes > CHRIX_JITCACHE_MAX_BYTES) {
                        jc.discarded++;
                        jitc_note(JITC_R_DISCARD_CAP);
                        continue;
                    }
                    Key k{{sl.h[0], sl.h[1], sl.h[2], sl.h[3]}, sl.off, sl.flags};
                    if (keyToRecOff.find(k) == keyToRecOff.end()) {
                        uint32_t dstOff = static_cast<uint32_t>(recStream.size());
                        recStream.insert(recStream.end(), oldMap.view + sl.rec_off, oldMap.view + sl.rec_off + th->rec_bytes);
                        keyToRecOff.emplace(k, dstOff);
                        keysOrdered.push_back(k);
                        jc.carried++;
                        jitc_note(JITC_R_CARRY_RECORD);
                    } else {
                        jc.discarded++;
                        jitc_note(JITC_R_DISCARD_DUPLICATE);
                    }
                }
            } else {
                keyToRecOff.reserve(nEntries * 2u + 64u);
            }
            oldMap.close();

            std::vector<uint8_t> tplScratch(65536u);
            uint32_t added = 0;
            bool capHit = false;
            for (uint32_t ei = consumed; ei < limit; ++ei) {
                JitMissEntry me;
                std::memcpy(&me, &mh->entries[ei], sizeof(me));
                if (me.page_idx >= pagesAvail) {
                    if (!final && me.page_idx < CHRIX_JITMISS_MAX_PAGES) {
                        /* Referenced page is not published yet: leave this entry and everything
                         * after it for the next pass / final drain (no telemetry noise). */
                        break;
                    }
                    jc.discarded++;
                    jitc_note(JITC_R_DISCARD_ENTRY);
                    consumed = ei + 1u;
                    continue;
                }
                if (me.off >= 4096u) {
                    jc.discarded++;
                    jitc_note(JITC_R_DISCARD_ENTRY);
                    consumed = ei + 1u;
                    continue;
                }
                if ((me.flags & ~15u) != 0u) {
                    /* Unknown ISA capability bits are discarded, never masked onto a valid key. */
                    jc.discarded++;
                    jitc_note(JITC_R_DISCARD_FLAGS);
                    consumed = ei + 1u;
                    continue;
                }
                uint16_t cleanFlags = me.flags;
                const uint64_t *sh = &bg.pageSha[static_cast<size_t>(me.page_idx) * 4u];
                Key k{{sh[0], sh[1], sh[2], sh[3]}, me.off, cleanFlags};
                if (keyToRecOff.find(k) != keyToRecOff.end()) {
                    jc.discarded++;
                    jitc_note(JITC_R_DISCARD_DUPLICATE);
                    consumed = ei + 1u;
                    continue;
                }
                /* Reserve room for the slot table the merged blob will need, or the final total64 check
                 * below rejects the whole write and the cache silently stops growing. */
                uint64_t projSlots = 256u;
                while (projSlots < (static_cast<uint64_t>(keysOrdered.size()) + 1u) * 2u + 16u && projSlots < (1u << 22)) projSlots <<= 1u;
                if (sizeof(JitCacheHdr) + projSlots * sizeof(JitCacheSlot) + 8u + recStream.size() + 65536u > CHRIX_JITCACHE_MAX_BYTES) {
                    jitc_note(JITC_R_DISCARD_CAP);
                    capHit = true;
                    break;
                }

                uint32_t recBytes = 0;
                if (!(pCompile(bg.pageBytes.data() + static_cast<size_t>(me.page_idx) * 4096u, me.off, cleanFlags,
                               tplScratch.data(), static_cast<uint32_t>(tplScratch.size()), &recBytes) &&
                      recBytes >= sizeof(JitTplHdr) && recBytes <= tplScratch.size())) {
                    jc.discarded++;
                    jc.compiledRejected++;
                    jitc_note(JITC_R_COMPILE_REJECTED);
                    consumed = ei + 1u;
                    continue;
                }
                /* Validate the freshly compiled record exactly like a cached one: structure + checksum
                 * via jitcache_validate_tpl, rule identity must equal the loaded DLL's identity, and the
                 * key must match the (page sha256, off, flags) this miss entry claimed. */
                const JitTplHdr *nth = jitcache_validate_tpl(tplScratch.data(), 0u, recBytes, 0u);
                if (!nth || nth->rec_bytes < sizeof(JitTplHdr) || nth->rec_bytes > recBytes) {
                    jc.discarded++;
                    jc.compiledRejected++;
                    jitc_note(JITC_R_DISCARD_RECORD);
                    consumed = ei + 1u;
                    continue;
                }
                if (!jitc_identity_valid(&nth->identity) || !jitc_identity_equal(&nth->identity, &curIdentity)) {
                    jc.discarded++;
                    jc.compiledRejected++;
                    jitc_note(JITC_R_DISCARD_IDENTITY);
                    consumed = ei + 1u;
                    continue;
                }
                if (!jitc_matches_key(nth, sh, me.off, cleanFlags)) {
                    jc.discarded++;
                    jc.compiledRejected++;
                    jitc_note(JITC_R_DISCARD_RECORD_KEY);
                    consumed = ei + 1u;
                    continue;
                }
                if (static_cast<uint64_t>(recStream.size()) + nth->rec_bytes > CHRIX_JITCACHE_MAX_BYTES) {
                    jc.discarded++;
                    jc.compiledRejected++;
                    jitc_note(JITC_R_DISCARD_CAP);
                    consumed = ei + 1u;
                    continue;
                }
                uint32_t dstOff = static_cast<uint32_t>(recStream.size());
                recStream.insert(recStream.end(), tplScratch.data(), tplScratch.data() + nth->rec_bytes);
                keyToRecOff.emplace(k, dstOff);
                keysOrdered.push_back(k);
                added++;
                jc.compiled++;
                jitc_note(JITC_R_COLD_COMPILE);
                consumed = ei + 1u;
            }
            if (capHit && !final) bg.disabled = true;

            bool attemptedWrite = false;
            bool wroteOk = false;
            if (added > 0 && !keysOrdered.empty()) {
                attemptedWrite = true;
                uint32_t nSlots = 256u;
                uint64_t minSlots = static_cast<uint64_t>(keysOrdered.size()) * 2u + 16u;
                while (nSlots < minSlots && nSlots < (1u << 22)) nSlots <<= 1u;
                uint64_t tabBytes = static_cast<uint64_t>(nSlots) * sizeof(JitCacheSlot);
                uint64_t recsOff64 = (sizeof(JitCacheHdr) + tabBytes + 7ULL) & ~7ULL;
                uint64_t total64 = recsOff64 + recStream.size();
                /* Open addressing needs at least one empty slot (n_records < n_slots) or insertion would loop
                 * forever; mirror the header invariants checked on load for the blob we are about to write,
                 * and self-check the merged header with the same validator the Worker/next Broker run uses. */
                JitCacheHdr probe{};
                probe.magic = CHRIX_JITCACHE_MAGIC;
                probe.version = CHRIX_JITCACHE_VER;
                probe.build_tag = jc.buildTag;
                probe.total_bytes = static_cast<uint32_t>(total64);
                probe.n_slots = nSlots;
                probe.n_records = static_cast<uint32_t>(keysOrdered.size());
                probe.recs_off = static_cast<uint32_t>(recsOff64);
                probe.identity = curIdentity;
                if (keysOrdered.size() < nSlots && total64 <= CHRIX_JITCACHE_MAX_BYTES &&
                    recsOff64 >= sizeof(JitCacheHdr) + tabBytes && (recsOff64 & 7ULL) == 0ULL &&
                    jitc_check_header(&probe, total64, jc.buildTag) == JITC_OK) {
                    std::vector<uint8_t> outBlob(static_cast<size_t>(total64), 0);
                    auto *hdr = reinterpret_cast<JitCacheHdr *>(outBlob.data());
                    *hdr = probe;
                    auto *slots = reinterpret_cast<JitCacheSlot *>(outBlob.data() + sizeof(JitCacheHdr));
                    uint32_t mask = nSlots - 1u;
                    for (const Key &k : keysOrdered) {
                        uint32_t relRecOff = keyToRecOff[k];
                        uint32_t idx = static_cast<uint32_t>(jitc_slot_hash(k.h, k.off, k.flags)) & mask;
                        while (slots[idx].rec_off != 0) idx = (idx + 1u) & mask;
                        std::memcpy(slots[idx].h, k.h, 32u);
                        slots[idx].off = k.off;
                        slots[idx].flags = k.flags;
                        slots[idx].rec_off = static_cast<uint32_t>(recsOff64) + relRecOff;
                    }
                    std::memcpy(outBlob.data() + recsOff64, recStream.data(), recStream.size());
                    /* Link all records sharing (page sha256, flags) into a circular ring via JitTplHdr::page_next_off
                     * so Worker can materialize an entire 4 KiB page of cached traces under 1 VirtualProtect(RW->RX). */
                    {
                        struct PageKey {
                            uint64_t h[4];
                            uint16_t flags;
                            bool operator==(const PageKey &o) const noexcept {
                                return flags == o.flags && h[0] == o.h[0] && h[1] == o.h[1] && h[2] == o.h[2] && h[3] == o.h[3];
                            }
                        };
                        struct PageKeyHash {
                            size_t operator()(const PageKey &pk) const noexcept {
                                return static_cast<size_t>(jitc_slot_hash(pk.h, 0u, pk.flags));
                            }
                        };
                        std::unordered_map<PageKey, std::vector<std::pair<uint16_t, uint32_t>>, PageKeyHash> byPage;
                        byPage.reserve(keysOrdered.size() / 4u + 16u);
                        for (const Key &k : keysOrdered) {
                            uint32_t absOff = static_cast<uint32_t>(recsOff64) + keyToRecOff[k];
                            reinterpret_cast<JitTplHdr *>(outBlob.data() + absOff)->page_next_off = 0u;
                            PageKey pk{{k.h[0], k.h[1], k.h[2], k.h[3]}, k.flags};
                            byPage[pk].emplace_back(k.off, absOff);
                        }
                        for (auto &kv : byPage) {
                            auto &vec = kv.second;
                            if (vec.size() < 2u) continue;
                            std::sort(vec.begin(), vec.end());
                            for (size_t i = 0; i < vec.size(); ++i) {
                                uint32_t curOff = vec[i].second;
                                uint32_t nxtOff = vec[(i + 1u) % vec.size()].second;
                                reinterpret_cast<JitTplHdr *>(outBlob.data() + curOff)->page_next_off = nxtOff;
                            }
                        }
                    }

                    uint64_t nextSeq = curSeq + 1ULL;
                    std::wstring nextPath = (dirPath / (hex64(jc.buildTag) + L"-" + std::to_wstring(nextSeq) + L".bin")).wstring();
                    std::wstring tmpPath = nextPath + L".tmp." + std::to_wstring(GetCurrentProcessId());
                    HANDLE hw = CreateFileW(tmpPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
                    if (hw != INVALID_HANDLE_VALUE) {
                        size_t off = 0;
                        bool wok = true;
                        while (off < outBlob.size()) {
                            DWORD chunk = static_cast<DWORD>((std::min<size_t>)(1u << 20, outBlob.size() - off));
                            DWORD written = 0;
                            if (!WriteFile(hw, outBlob.data() + off, chunk, &written, nullptr) || written != chunk) {
                                wok = false; break;
                            }
                            off += written;
                        }
                        CloseHandle(hw);
                        if (wok && MoveFileExW(tmpPath.c_str(), nextPath.c_str(), MOVEFILE_REPLACE_EXISTING)) {
                            gc_old_caches(dirPath, jc.buildTag, nextSeq);
                            wroteOk = true;
                        } else {
                            DeleteFileW(tmpPath.c_str());
                        }
                    }
                    if (wroteOk) {
                        jc.commitReason = JITC_R_WRITE_OK;
                        jitc_note(JITC_R_WRITE_OK);
                    } else {
                        jc.commitReason = JITC_R_WRITE_FAILED;
                        jitc_note(JITC_R_WRITE_FAILED);
                    }
                } else {
                    jc.commitReason = JITC_R_WRITE_FAILED;
                    jitc_note(JITC_R_WRITE_FAILED);
                }
            } else if (final && jc.commitReason == JITC_R_NONE) {
                jc.commitReason = JITC_R_NO_CHANGE;
                jitc_note(JITC_R_NO_CHANGE);
            }
            /* Only advance the Broker-local cursor once the compiled records are on disk (or
             * when nothing needed writing). A failed write leaves the cursor untouched and
             * disables background work so the final drain retries / fails closed. */
            if (attemptedWrite && !wroteOk) {
                if (!final) bg.disabled = true;
            } else {
                bg.entriesConsumed = consumed;
            }
            if (wroteOk) bg.lastReason = JITC_R_WRITE_OK;
            else if (attemptedWrite) bg.lastReason = JITC_R_WRITE_FAILED;
            else if (consumed > startConsumed) bg.lastReason = JITC_R_NO_CHANGE;
            if (bg.entriesConsumed > startConsumed || wroteOk) progressed = true;
            }
        }
        FreeLibrary(hAot);
    }

    ReleaseMutex(hMtx);
    CloseHandle(hMtx);
    if (final) cleanup_handles(jc);
    return progressed;
}

/* One bounded background pass: consumes newly published miss entries (<= maxEntries),
 * re-validates/re-hashes/recompiles them and persists a merged blob. Returns true when the
 * pass consumed entries or wrote a blob; false when idle, backed off on mutex contention, or
 * disabled. Never cleans session handles. */
static inline bool background_pass(PreparedCache &jc, BackgroundState &bg, uint32_t maxEntries = 64u) {
    if (bg.disabled || !jc.missView || jc.buildTag == 0) return false;
    if (!bg.publishDone && background_publish_done(jc)) bg.publishDone = true;
    if (background_pending(jc, bg) == 0) return false;
    bg.passes++;
    return consume_misses(jc, bg, false, maxEntries);
}

/* Final synchronous drain at worker exit / session close: consumes every remaining published
 * miss entry, persists the merged blob and releases all session handles. */
static inline void commit_with_state(PreparedCache &jc, BackgroundState &bg) {
    consume_misses(jc, bg, true, UINT32_MAX);
}

/* Legacy synchronous entry point (fresh cursor: identical behavior to the previous commit()). */
static inline void commit(PreparedCache &jc) {
    BackgroundState bg;
    consume_misses(jc, bg, true, UINT32_MAX);
}

} // namespace chrix_jc
