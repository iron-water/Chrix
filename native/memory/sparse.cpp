// SPDX-License-Identifier: GPL-2.0-or-later
#include "sparse.hpp"

#include <algorithm>
#include <cstdio>

#include "metrics.hpp"

namespace chrix::memory {

ChunkBitmap::ChunkBitmap(uint32_t chunks) : chunkCount(chunks), words((chunks + 63u) / 64u, 0) {}

bool ChunkBitmap::test(uint32_t index) const {
    if (index >= chunkCount) return false;
    return (words[index >> 6] & (1ULL << (index & 63u))) != 0ULL;
}

void ChunkBitmap::set(uint32_t index) {
    if (index >= chunkCount) return;
    words[index >> 6] |= 1ULL << (index & 63u);
}

uint32_t ChunkBitmap::count() const {
    uint32_t n = 0;
    for (uint64_t w : words) {
        while (w) {
            w &= w - 1;
            ++n;
        }
    }
    return n;
}

ChunkBitmap MakeRandomBitmap(uint32_t chunkCount, double percent, uint32_t seed) {
    ChunkBitmap bm(chunkCount);
    if (chunkCount == 0) return bm;
    double clamped = percent;
    if (!(clamped > 0.0)) clamped = 0.0;
    if (clamped > 100.0) clamped = 100.0;
    const uint32_t target =
        static_cast<uint32_t>(static_cast<double>(chunkCount) * clamped / 100.0 + 0.5);
    if (target == 0) return bm;
    // Deterministic Fisher-Yates over chunk indices with xorshift64*.
    std::vector<uint32_t> indices(chunkCount);
    for (uint32_t i = 0; i < chunkCount; ++i) indices[i] = i;
    uint64_t s = (static_cast<uint64_t>(seed) << 1) | 1ULL;
    auto next = [&s]() {
        s ^= s >> 12;
        s ^= s << 25;
        s ^= s >> 27;
        return s * 0x2545F4914F6CDD1DULL;
    };
    for (uint32_t i = 0; i < target; ++i) {
        uint32_t j = i + static_cast<uint32_t>(next() % static_cast<uint64_t>(chunkCount - i));
        std::swap(indices[i], indices[j]);
        bm.set(indices[i]);
    }
    return bm;
}

namespace {

// Free every region inside [base, base + bytes): mapped views are unmapped,
// reserved holes/placeholders are released. Mirrors live_cleanup_sparse().
void CleanupRange(uintptr_t base, uint64_t bytes) {
    const uintptr_t end = base + static_cast<uintptr_t>(bytes);
    uintptr_t cur = base;
    while (cur < end) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(reinterpret_cast<const void*>(cur), &mbi, sizeof(mbi)) != sizeof(mbi)) break;
        if (mbi.RegionSize == 0) break;
        const uintptr_t regionBase = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        const uintptr_t next = regionBase + mbi.RegionSize;
        if (mbi.State != MEM_FREE) {
            if (mbi.Type == MEM_MAPPED) {
                UnmapViewOfFile(reinterpret_cast<LPCVOID>(regionBase));
            } else {
                VirtualFree(reinterpret_cast<void*>(regionBase), 0, MEM_RELEASE);
            }
        }
        if (next <= cur) break;
        cur = next;
    }
}

}  // namespace

bool MapSparseRuns(HANDLE const* sections, size_t sectionCount, uint64_t bytes,
                   const std::vector<SparseRunSpec>& specs, SparseView& view) {
    view = SparseView{};
    view.bytes = bytes;
    const int64_t t0 = QpcNow();
    if (bytes == 0 || (bytes % kChunkBytes) != 0) {
        view.error = "invalid size (must be a non-zero multiple of 1 MiB)";
        return false;
    }
    uint64_t cursor = 0;
    for (const SparseRunSpec& s : specs) {
        if (s.offset != cursor || s.length == 0 || (s.length % kChunkBytes) != 0 || s.length > bytes - cursor ||
            (s.sectionOffset != UINT64_MAX && ((s.sectionOffset % kChunkBytes) != 0 || s.sectionOffset > bytes - s.length))) {
            view.error = "run specs are not a contiguous 1 MiB-aligned cover of the range";
            return false;
        }
        if (s.owner >= 0 && static_cast<size_t>(s.owner) >= sectionCount) {
            view.error = "run owner index out of range";
            return false;
        }
        if (s.owner >= 0 && !sections) {
            view.error = "missing section table";
            return false;
        }
        cursor += s.length;
    }
    if (cursor != bytes) {
        view.error = "run specs do not cover the whole range";
        return false;
    }

    const int64_t tReserve = QpcNow();
    void* hold = VirtualAlloc2(GetCurrentProcess(), nullptr, static_cast<SIZE_T>(bytes),
                               MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, PAGE_NOACCESS, nullptr, 0);
    view.reserveMs = QpcSinceMs(tReserve);
    if (!hold) {
        view.lastError = GetLastError();
        char buf[96];
        std::snprintf(buf, sizeof(buf), "VirtualAlloc2 placeholder failed (%lu)", view.lastError);
        view.error = buf;
        return false;
    }
    view.reserveCalls = 1;
    view.base = reinterpret_cast<uintptr_t>(hold);

    for (size_t i = 0; i < specs.size(); ++i) {
        const SparseRunSpec& s = specs[i];
        const bool alloc = s.owner >= 0;
        const uint64_t off = s.offset;
        const uint64_t runLen = s.length;
        const uint64_t runEnd = off + runLen;
        void* addr = reinterpret_cast<void*>(view.base + static_cast<uintptr_t>(off));
        const bool lastRun = runEnd == bytes;

        if (!lastRun) {
            const int64_t tSplit = QpcNow();
            const BOOL ok = VirtualFree(addr, static_cast<SIZE_T>(runLen), MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER);
            view.splitMs += QpcSinceMs(tSplit);
            ++view.splitCalls;
            if (!ok) {
                view.lastError = GetLastError();
                char buf[96];
                std::snprintf(buf, sizeof(buf), "split placeholder at 0x%llx failed (%lu)",
                              static_cast<unsigned long long>(off), view.lastError);
                view.error = buf;
                CleanupRange(view.base, view.bytes);
                view.base = 0;
                view.runs.clear();
                return false;
            }
        }

        void* mapped = nullptr;
        const int64_t tMap = QpcNow();
        if (alloc) {
            HANDLE section = sections[s.owner];
            if (!section) {
                view.error = "null section handle for mapped run";
                CleanupRange(view.base, view.bytes);
                view.base = 0;
                view.runs.clear();
                return false;
            }
            const uint64_t backing = s.sectionOffset == UINT64_MAX ? off : s.sectionOffset;
            mapped = MapViewOfFile3(section, GetCurrentProcess(), addr, backing, static_cast<SIZE_T>(runLen),
                                    MEM_REPLACE_PLACEHOLDER, PAGE_WRITECOPY, nullptr, 0);
            view.mapViewMs += QpcSinceMs(tMap);
            ++view.mapViewCalls;
            if (mapped != addr) {
                view.lastError = GetLastError();
                char buf[128];
                std::snprintf(buf, sizeof(buf),
                              "MapViewOfFile3(PAGE_WRITECOPY) at 0x%llx len 0x%llx failed (%lu)",
                              static_cast<unsigned long long>(off), static_cast<unsigned long long>(runLen),
                              view.lastError);
                view.error = buf;
                CleanupRange(view.base, view.bytes);
                view.base = 0;
                view.runs.clear();
                return false;
            }
        } else {
            mapped = VirtualAlloc2(GetCurrentProcess(), addr, static_cast<SIZE_T>(runLen),
                                   MEM_RESERVE | MEM_REPLACE_PLACEHOLDER, PAGE_NOACCESS, nullptr, 0);
            view.holeMs += QpcSinceMs(tMap);
            ++view.holeCalls;
            if (mapped != addr) {
                view.lastError = GetLastError();
                char buf[128];
                std::snprintf(buf, sizeof(buf), "hole placeholder at 0x%llx len 0x%llx failed (%lu)",
                              static_cast<unsigned long long>(off), static_cast<unsigned long long>(runLen),
                              view.lastError);
                view.error = buf;
                CleanupRange(view.base, view.bytes);
                view.base = 0;
                view.runs.clear();
                return false;
            }
        }

        SparseRun run;
        run.address = view.base + static_cast<uintptr_t>(off);
        run.offset = off;
        run.length = runLen;
        run.mapped = alloc;
        view.runs.push_back(run);
        if (alloc) {
            ++view.mappedRuns;
            view.mappedBytes += runLen;
        } else {
            ++view.holeRuns;
            view.holeBytes += runLen;
        }
    }
    view.totalMs = QpcSinceMs(t0);
    return true;
}

bool MapSparseView(HANDLE section, uint64_t bytes, const ChunkBitmap& bitmap, SparseView& view) {
    view = SparseView{};
    if (!section || bytes == 0 || (bytes % kChunkBytes) != 0) {
        view.error = "invalid section or size (must be a non-zero multiple of 1 MiB)";
        return false;
    }
    const uint32_t chunks = static_cast<uint32_t>(bytes / kChunkBytes);
    if (bitmap.chunkCount < chunks) {
        view.error = "bitmap smaller than the mapped range";
        return false;
    }
    std::vector<SparseRunSpec> specs;
    specs.reserve(chunks);
    for (uint32_t c = 0; c < chunks;) {
        const bool alloc = bitmap.test(c);
        uint32_t cEnd = c + 1;
        while (cEnd < chunks && bitmap.test(cEnd) == alloc) ++cEnd;
        SparseRunSpec s;
        s.offset = static_cast<uint64_t>(c) * kChunkBytes;
        s.length = static_cast<uint64_t>(cEnd - c) * kChunkBytes;
        s.owner = alloc ? 0 : -1;
        specs.push_back(s);
        c = cEnd;
    }
    return MapSparseRuns(&section, 1, bytes, specs, view);
}

bool MapSparseOwners(HANDLE const* sections, size_t sectionCount, uint64_t bytes,
                     const std::vector<int32_t>& owners, SparseView& view) {
    view = SparseView{};
    if (bytes == 0 || (bytes % kChunkBytes) != 0) {
        view.error = "invalid size (must be a non-zero multiple of 1 MiB)";
        return false;
    }
    const uint32_t chunks = static_cast<uint32_t>(bytes / kChunkBytes);
    if (owners.size() < chunks) {
        view.error = "owner array smaller than the mapped range";
        return false;
    }
    std::vector<SparseRunSpec> specs;
    specs.reserve(chunks);
    for (uint32_t c = 0; c < chunks;) {
        const int32_t owner = owners[c];
        uint32_t cEnd = c + 1;
        while (cEnd < chunks && owners[cEnd] == owner) ++cEnd;
        SparseRunSpec s;
        s.offset = static_cast<uint64_t>(c) * kChunkBytes;
        s.length = static_cast<uint64_t>(cEnd - c) * kChunkBytes;
        s.owner = owner;
        specs.push_back(s);
        c = cEnd;
    }
    return MapSparseRuns(sections, sectionCount, bytes, specs, view);
}

void ReleaseSparseView(SparseView& view) {
    if (view.base) {
        for (const SparseRun& run : view.runs) {
            void* addr = reinterpret_cast<void*>(run.address);
            if (run.mapped) {
                UnmapViewOfFile(reinterpret_cast<LPCVOID>(addr));
            } else {
                VirtualFree(addr, 0, MEM_RELEASE);
            }
        }
        view.runs.clear();
    }
    view.base = 0;
}

void* CommitHoleChunk(uintptr_t address, size_t bytes, std::string* error) {
    if (bytes == 0 || (bytes % kPageBytes) != 0) {
        if (error) *error = "hole commit size must be a non-zero multiple of 4 KiB";
        return nullptr;
    }
    void* p = VirtualAlloc(reinterpret_cast<void*>(address), bytes, MEM_COMMIT, PAGE_READWRITE);
    if (!p && error) {
        char buf[96];
        std::snprintf(buf, sizeof(buf), "VirtualAlloc(MEM_COMMIT) at 0x%llx failed (%lu)",
                      static_cast<unsigned long long>(address), GetLastError());
        *error = buf;
    }
    return p;
}

}  // namespace chrix::memory
