/* SPDX-License-Identifier: GPL-2.0-or-later */
#pragma once

#include <windows.h>
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <string>
#include <unordered_map>
#include <vector>

#include "aot_jitcache.h"

namespace chrix_jc {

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
    uint64_t buildTag = 0;
    uint64_t seq      = 0;
    std::wstring cacheDir;
    std::wstring cachePath;
    std::wstring aotPath;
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

static inline std::filesystem::path resolve_jitcache_dir() {
    wchar_t envBuf[2048];
    DWORD n = GetEnvironmentVariableW(L"CHRIX_JITCACHE_DIR", envBuf, 2048);
    if (n > 0 && n < 2048) return std::filesystem::path(envBuf);
    n = GetEnvironmentVariableW(L"LOCALAPPDATA", envBuf, 2048);
    if (n > 0 && n < 2048) return std::filesystem::path(envBuf) / L"Chrix" / L"jitcache-v1";
    n = GetEnvironmentVariableW(L"TEMP", envBuf, 2048);
    if (n > 0 && n < 2048) return std::filesystem::path(envBuf) / L"Chrix-jitcache-v1";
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
    if (fileSize < sizeof(JitCacheHdr) || fileSize > CHRIX_JITCACHE_MAX_BYTES) return false;
    if (hdr.magic != CHRIX_JITCACHE_MAGIC || hdr.version != CHRIX_JITCACHE_VER) return false;
    if (hdr.build_tag != expectedTag || hdr.total_bytes != fileSize) return false;
    if (hdr.n_slots == 0 || (hdr.n_slots & (hdr.n_slots - 1)) != 0) return false;
    uint64_t tabEnd = static_cast<uint64_t>(sizeof(JitCacheHdr)) + static_cast<uint64_t>(hdr.n_slots) * sizeof(JitCacheSlot);
    if (tabEnd > hdr.recs_off || hdr.recs_off > hdr.total_bytes) return false;
    return true;
}

static inline bool is_valid_cache_blob(const std::vector<uint8_t> &buf, uint64_t expectedTag, JitCacheHdr &hdrOut) {
    if (buf.size() < sizeof(JitCacheHdr)) return false;
    std::memcpy(&hdrOut, buf.data(), sizeof(hdrOut));
    return is_valid_cache_hdr(hdrOut, buf.size(), expectedTag);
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
        wchar_t *end = nullptr;
        unsigned long long seq = wcstoull(numStr.c_str(), &end, 10);
        if (!end || *end != L'\0' || seq == 0ULL) continue;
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
        wchar_t *end = nullptr;
        unsigned long long seq = wcstoull(numStr.c_str(), &end, 10);
        if (!end || *end != L'\0' || seq == 0ULL || seq == keepSeq) continue;
        DeleteFileW(ent.path().c_str()); /* Fails harmlessly if still file-mapped by an active VM. */
    }
}

static inline void prepare(const std::filesystem::path &workerExe, const std::filesystem::path &explicitAot, PreparedCache &out) {
    out = {};
    wchar_t dis[16];
    DWORD dn = GetEnvironmentVariableW(L"CHRIX_NO_JITCACHE", dis, 16);
    if (dn == 1 && dis[0] == L'1') return;

    std::error_code ec;
    std::filesystem::path aot = explicitAot;
    if (aot.empty() || !std::filesystem::exists(aot, ec)) aot = workerExe.parent_path() / L"chrix-aot.dll";
    if (!std::filesystem::exists(aot, ec)) aot = workerExe.parent_path().parent_path() / L"x64" / L"chrix-aot.dll";
    if (!std::filesystem::exists(aot, ec)) return;
    uint64_t tag = compute_aot_build_tag(aot);
    if (tag == 0) return;

    std::filesystem::path dir = resolve_jitcache_dir();
    if (dir.empty()) return;
    std::filesystem::create_directories(dir, ec);

    out.buildTag = tag;
    out.cacheDir = dir.wstring();
    out.aotPath = aot.wstring();
    find_latest_cache(dir, tag, out.cachePath, out.seq);

    /* Zero-copy PAGE_READONLY file section (demand-paged directly from Windows page cache, duplicated SECTION_MAP_READ for Worker). */
    if (!out.cachePath.empty()) {
        HANDLE hf = CreateFileW(out.cachePath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
                                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hf != INVALID_HANDLE_VALUE) {
            LARGE_INTEGER sz{};
            JitCacheHdr hdr{};
            DWORD got = 0;
            if (GetFileSizeEx(hf, &sz) && sz.QuadPart >= static_cast<LONGLONG>(sizeof(JitCacheHdr)) &&
                sz.QuadPart <= static_cast<LONGLONG>(CHRIX_JITCACHE_MAX_BYTES) &&
                ReadFile(hf, &hdr, sizeof(hdr), &got, nullptr) && got == sizeof(hdr) &&
                is_valid_cache_hdr(hdr, static_cast<uint64_t>(sz.QuadPart), tag)) {
                HANDLE hMap = CreateFileMappingW(hf, nullptr, PAGE_READONLY, 0, 0, nullptr);
                if (hMap) {
                    HANDLE hRoChild = nullptr;
                    if (DuplicateHandle(GetCurrentProcess(), hMap, GetCurrentProcess(), &hRoChild,
                                        SECTION_MAP_READ | SECTION_QUERY, TRUE, 0)) {
                        out.roChildSec = hRoChild;
                        out.roBytes = static_cast<uint32_t>(sz.QuadPart);
                    }
                    CloseHandle(hMap);
                }
            }
            CloseHandle(hf);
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

static inline void commit(PreparedCache &jc) {
    if (!jc.missView || jc.cacheDir.empty() || jc.aotPath.empty() || jc.buildTag == 0) {
        cleanup_handles(jc);
        return;
    }
    const auto *mh = static_cast<const JitMissHdr *>(jc.missView);
    if (mh->magic != CHRIX_JITMISS_MAGIC || mh->version != CHRIX_JITCACHE_VER) {
        cleanup_handles(jc);
        return;
    }
    uint32_t nPages = mh->n_pages;
    uint32_t nEntries = mh->n_entries;
    MemoryBarrier();
    if (nPages > CHRIX_JITMISS_MAX_PAGES) nPages = CHRIX_JITMISS_MAX_PAGES;
    if (nEntries > CHRIX_JITMISS_MAX_ENTRIES) nEntries = CHRIX_JITMISS_MAX_ENTRIES;
    if (nPages == 0 || nEntries == 0) {
        cleanup_handles(jc);
        return;
    }

    std::wstring mtxName = L"Local\\ChrixJitCache-" + hex64(jc.buildTag);
    HANDLE hMtx = CreateMutexW(nullptr, FALSE, mtxName.c_str());
    if (hMtx) {
        DWORD wr = WaitForSingleObject(hMtx, 5000);
        if (wr != WAIT_OBJECT_0 && wr != WAIT_ABANDONED) {
            CloseHandle(hMtx);
            cleanup_handles(jc);
            return;
        }
    }

    HMODULE hAot = LoadLibraryExW(jc.aotPath.c_str(), nullptr,
                                  LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
    if (hAot) {
        using pfn_sha256_4k = void (*)(const uint8_t *, uint8_t *);
        using pfn_compile_tpl = int (*)(const uint8_t *, uint16_t, uint16_t, uint8_t *, uint32_t, uint32_t *);
        auto pSha = reinterpret_cast<pfn_sha256_4k>(reinterpret_cast<void *>(GetProcAddress(hAot, "chrix_aot_sha256_4k")));
        auto pCompile = reinterpret_cast<pfn_compile_tpl>(reinterpret_cast<void *>(GetProcAddress(hAot, "chrix_aot_jitcache_compile_trace")));
        if (pSha && pCompile) {
            std::unordered_map<Key, uint32_t, KeyHash> keyToRecOff;
            std::vector<Key> keysOrdered;
            std::vector<uint8_t> recStream;
            recStream.reserve(4u * 1024u * 1024u);

            std::filesystem::path dirPath(jc.cacheDir);
            std::wstring curLatest;
            uint64_t curSeq = 0;
            find_latest_cache(dirPath, jc.buildTag, curLatest, curSeq);

            std::vector<uint8_t> oldBlob;
            JitCacheHdr oldHdr{};
            if (!curLatest.empty() && read_file_bounded(curLatest, oldBlob, CHRIX_JITCACHE_MAX_BYTES) &&
                is_valid_cache_blob(oldBlob, jc.buildTag, oldHdr)) {
                const auto *oldSlots = reinterpret_cast<const JitCacheSlot *>(oldBlob.data() + sizeof(JitCacheHdr));
                keyToRecOff.reserve(oldHdr.n_records * 2u + nEntries + 64u);
                for (uint32_t s = 0; s < oldHdr.n_slots; ++s) {
                    const JitCacheSlot &sl = oldSlots[s];
                    if (sl.rec_off == 0) continue;
                    if (sl.rec_off < oldHdr.recs_off || static_cast<uint64_t>(sl.rec_off) + sizeof(JitTplHdr) > oldHdr.total_bytes) continue;
                    JitTplHdr th{};
                    std::memcpy(&th, oldBlob.data() + sl.rec_off, sizeof(th));
                    if (th.rec_bytes < sizeof(JitTplHdr) || static_cast<uint64_t>(sl.rec_off) + th.rec_bytes > oldHdr.total_bytes) continue;
                    Key k{{sl.h[0], sl.h[1], sl.h[2], sl.h[3]}, sl.off, sl.flags};
                    if (keyToRecOff.find(k) == keyToRecOff.end()) {
                        uint32_t dstOff = static_cast<uint32_t>(recStream.size());
                        recStream.insert(recStream.end(), oldBlob.data() + sl.rec_off, oldBlob.data() + sl.rec_off + th.rec_bytes);
                        keyToRecOff.emplace(k, dstOff);
                        keysOrdered.push_back(k);
                    }
                }
            } else {
                keyToRecOff.reserve(nEntries * 2u + 64u);
            }

            /* Recompute cryptographic SHA-256 over every missed 4 KiB page inside trusted Broker. */
            std::vector<uint64_t> pageShas(static_cast<size_t>(nPages) * 4u, 0ULL);
            for (uint32_t p = 0; p < nPages; ++p) {
                uint8_t digest[32];
                pSha(mh->pages[p].bytes, digest);
                std::memcpy(&pageShas[static_cast<size_t>(p) * 4u], digest, 32u);
            }

            std::vector<uint8_t> tplScratch(65536u);
            uint32_t added = 0;
            for (uint32_t ei = 0; ei < nEntries; ++ei) {
                JitMissEntry me = mh->entries[ei];
                if (me.page_idx >= nPages || me.off >= 4096u) continue;
                uint16_t cleanFlags = me.flags & 15u;
                const uint64_t *sh = &pageShas[static_cast<size_t>(me.page_idx) * 4u];
                Key k{{sh[0], sh[1], sh[2], sh[3]}, me.off, cleanFlags};
                if (keyToRecOff.find(k) != keyToRecOff.end()) continue;
                /* Reserve room for the slot table the merged blob will need, or the final total64 check
                 * below rejects the whole write and the cache silently stops growing. */
                uint64_t projSlots = 256u;
                while (projSlots < (static_cast<uint64_t>(keysOrdered.size()) + 1u) * 2u + 16u && projSlots < (1u << 22)) projSlots <<= 1u;
                if (sizeof(JitCacheHdr) + projSlots * sizeof(JitCacheSlot) + 8u + recStream.size() + 65536u > CHRIX_JITCACHE_MAX_BYTES) break;

                uint32_t recBytes = 0;
                if (pCompile(mh->pages[me.page_idx].bytes, me.off, cleanFlags,
                             tplScratch.data(), static_cast<uint32_t>(tplScratch.size()), &recBytes) &&
                    recBytes >= sizeof(JitTplHdr) && recBytes <= tplScratch.size()) {
                    uint32_t dstOff = static_cast<uint32_t>(recStream.size());
                    recStream.insert(recStream.end(), tplScratch.data(), tplScratch.data() + recBytes);
                    keyToRecOff.emplace(k, dstOff);
                    keysOrdered.push_back(k);
                    added++;
                }
            }

            if (added > 0 && !keysOrdered.empty()) {
                uint32_t nSlots = 256u;
                uint64_t minSlots = static_cast<uint64_t>(keysOrdered.size()) * 2u + 16u;
                while (nSlots < minSlots && nSlots < (1u << 22)) nSlots <<= 1u;
                uint64_t tabBytes = static_cast<uint64_t>(nSlots) * sizeof(JitCacheSlot);
                uint64_t recsOff64 = (sizeof(JitCacheHdr) + tabBytes + 7ULL) & ~7ULL;
                uint64_t total64 = recsOff64 + recStream.size();
                if (total64 <= CHRIX_JITCACHE_MAX_BYTES) {
                    std::vector<uint8_t> outBlob(static_cast<size_t>(total64), 0);
                    auto *hdr = reinterpret_cast<JitCacheHdr *>(outBlob.data());
                    hdr->magic = CHRIX_JITCACHE_MAGIC;
                    hdr->version = CHRIX_JITCACHE_VER;
                    hdr->build_tag = jc.buildTag;
                    hdr->total_bytes = static_cast<uint32_t>(total64);
                    hdr->n_slots = nSlots;
                    hdr->n_records = static_cast<uint32_t>(keysOrdered.size());
                    hdr->recs_off = static_cast<uint32_t>(recsOff64);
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
                        } else {
                            DeleteFileW(tmpPath.c_str());
                        }
                    }
                }
            }
        }
        FreeLibrary(hAot);
    }

    if (hMtx) { ReleaseMutex(hMtx); CloseHandle(hMtx); }
    cleanup_handles(jc);
}

} // namespace chrix_jc
