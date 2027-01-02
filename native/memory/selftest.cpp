// SPDX-License-Identifier: GPL-2.0-or-later
// Deterministic low-memory self-tests and the WHP-independent host-only check.
#include "experiments.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace chrix::memory {

namespace {

inline constexpr double kMiB = 1024.0 * 1024.0;

struct CheckList {
    Json items = Json::array();
    bool allOk = true;

    void add(const char* name, bool ok, const std::string& detail) {
        Json c = Json::object();
        c.set("name", name);
        c.set("ok", ok);
        if (!detail.empty()) c.set("detail", detail);
        items.push(std::move(c));
        if (!ok) allOk = false;
    }
};

std::string Fmt(const char* fmt, long long a = 0, long long b = 0) {
    char buf[256];
    std::snprintf(buf, sizeof(buf), fmt, a, b);
    return std::string(buf);
}

bool WaitForStableCommit(uint64_t* outPrivate) {
    // PrivateUsage is an immediate per-process counter; one read is enough, but
    // read twice to keep the helper honest about "stable".
    const uint64_t a = ReadProcessMemory().privateUsageBytes;
    const uint64_t b = ReadProcessMemory().privateUsageBytes;
    if (outPrivate) *outPrivate = b;
    return a == b;
}

}  // namespace

Json RunSelfTest(const Config& cfg) {
    CheckList checks;

    // 1. Deterministic bitmap generation.
    {
        const ChunkBitmap a = MakeRandomBitmap(64, 25.0, 0x1234u);
        const ChunkBitmap b = MakeRandomBitmap(64, 25.0, 0x1234u);
        const ChunkBitmap c = MakeRandomBitmap(64, 25.0, 0x1235u);
        const bool same = a.words == b.words;
        const bool diff = a.words != c.words;
        const bool countOk = a.count() == 16;
        checks.add("bitmap_deterministic", same && diff && countOk,
                   "count=" + std::to_string(a.count()) + " sameSeedEqual=" + (same ? "1" : "0") +
                       " otherSeedDiffers=" + (diff ? "1" : "0"));
    }

    // 2. Sparse placeholder mapping + content + CoW isolation + hole commit + release.
    {
        const uint64_t bytes = 64ULL << 20;  // 64 MiB = 64 chunks
        const uint32_t chunks = static_cast<uint32_t>(bytes / kChunkBytes);
        const ChunkBitmap bm = MakeRandomBitmap(chunks, 25.0, 0x77u);
        HANDLE section = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0,
                                            static_cast<DWORD>(bytes), nullptr);
        bool ok = section != nullptr;
        // Baseline page in chunk 0 (make sure chunk 0 is allocated in this bitmap).
        ChunkBitmap forced = bm;
        forced.set(0);
        BYTE* rw = ok ? static_cast<BYTE*>(MapViewOfFile(section, FILE_MAP_WRITE, 0, 0, static_cast<SIZE_T>(bytes)))
                      : nullptr;
        if (ok && rw) {
            std::memset(rw, 0x5A, 4096);
            UnmapViewOfFile(rw);
        } else {
            ok = false;
        }
        BYTE* ro = ok ? static_cast<BYTE*>(MapViewOfFile(section, FILE_MAP_READ, 0, 0, static_cast<SIZE_T>(bytes)))
                      : nullptr;
        SparseView view;
        if (ok && ro) ok = MapSparseView(section, bytes, forced, view);
        if (!ok) {
            checks.add("sparse_map", false, view.error);
        } else {
            const RangeQuerySummary qBefore = SummarizeRange(reinterpret_cast<const void*>(view.base), view.bytes);
            const bool geometryOk = (view.mappedBytes == static_cast<uint64_t>(forced.count()) * kChunkBytes) &&
                                    (view.holeBytes + view.mappedBytes == bytes) &&
                                    (view.mappedRuns == view.mapViewCalls) &&
                                    (view.runs.size() == view.mappedRuns + view.holeRuns);
            const BYTE* cow = reinterpret_cast<const BYTE*>(view.base);
            const bool readBaseline = cow[0] == 0x5A && cow[4095] == 0x5A;
            const uint64_t privBefore = ReadProcessMemory().privateUsageBytes;
            const int64_t tw = QpcNow();
            reinterpret_cast<volatile BYTE*>(view.base)[0] = 0x77;
            const double writeMs = QpcSinceMs(tw);
            const uint64_t privAfter = ReadProcessMemory().privateUsageBytes;
            const bool cowVisible = cow[0] == 0x77;
            const bool baselineIntact = ro[0] == 0x5A;
            checks.add("sparse_map_geometry", geometryOk,
                       "mappedBytes=" + std::to_string(view.mappedBytes) +
                           " holeBytes=" + std::to_string(view.holeBytes) +
                           " mapCalls=" + std::to_string(view.mapViewCalls) +
                           " holeCalls=" + std::to_string(view.holeCalls) +
                           " mappedRuns=" + std::to_string(view.mappedRuns));
            checks.add("cow_write_isolated", readBaseline && cowVisible && baselineIntact,
                       "readBaseline=" + std::string(readBaseline ? "1" : "0") +
                           " cowVisible=" + std::string(cowVisible ? "1" : "0") +
                           " baselineIntact=" + std::string(baselineIntact ? "1" : "0") +
                           " writeMs=" + std::to_string(writeMs) +
                           " privateDeltaAfterWrite=" + std::to_string(privAfter - privBefore));
            checks.add("cow_write_private_delta_small", privAfter >= privBefore && privAfter - privBefore < (1u << 20),
                       "privateDelta=" + std::to_string(privAfter - privBefore));

            // Commit one 64 KiB hole chunk and write it.
            uintptr_t holeAddr = 0;
            for (const SparseRun& run : view.runs) {
                if (!run.mapped) {
                    holeAddr = run.address;
                    break;
                }
            }
            std::string herr;
            void* hole = holeAddr ? CommitHoleChunk(holeAddr, static_cast<size_t>(kHoleCommitBytes), &herr) : nullptr;
            bool holeOk = hole != nullptr;
            if (holeOk) {
                *reinterpret_cast<volatile uint64_t*>(hole) = 0x1122334455667788ULL;
                holeOk = *reinterpret_cast<volatile uint64_t*>(hole) == 0x1122334455667788ULL;
            }
            checks.add("hole_commit_64k", holeOk, holeOk ? "committed and wrote 64 KiB hole chunk" : herr);

            const RangeQuerySummary qAfter = SummarizeRange(reinterpret_cast<const void*>(view.base), view.bytes);
            const bool rangeOk = qBefore.copyOnWriteBytes == view.mappedBytes &&
                                 qBefore.reserveBytes == view.holeBytes &&
                                 qAfter.reserveBytes + kHoleCommitBytes == view.holeBytes &&
                                 qAfter.copyOnWriteBytes + kPageBytes == qBefore.copyOnWriteBytes;
            checks.add("range_query", rangeOk,
                       "regions=" + std::to_string(qBefore.regionCount) +
                           " cowBytesBefore=" + std::to_string(qBefore.copyOnWriteBytes) +
                           " reserveBytesBefore=" + std::to_string(qBefore.reserveBytes) +
                           " cowBytesAfter=" + std::to_string(qAfter.copyOnWriteBytes) +
                           " reserveBytesAfter=" + std::to_string(qAfter.reserveBytes));

            const uintptr_t base = view.base;
            ReleaseSparseView(view);
            MEMORY_BASIC_INFORMATION mbi{};
            const bool freed = VirtualQuery(reinterpret_cast<const void*>(base), &mbi, sizeof(mbi)) == sizeof(mbi) &&
                               mbi.State == MEM_FREE;
            checks.add("release_frees_address_space", freed,
                       std::string("state=") + (freed ? "MEM_FREE" : std::to_string(mbi.State)));
        }
        if (ro) UnmapViewOfFile(ro);
        if (section) CloseHandle(section);
    }

    // 3. Repeated map/release leaves no growing process commit.
    {
        HANDLE section = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0, 32u << 20, nullptr);
        const ChunkBitmap bm = MakeRandomBitmap(32, 25.0, 0x99u);
        const uint64_t before = ReadProcessMemory().privateUsageBytes;
        std::vector<uint64_t> afterEach;
        bool allOk = section != nullptr;
        for (int i = 0; i < 5 && allOk; ++i) {
            SparseView view;
            if (!MapSparseView(section, 32ULL << 20, bm, view)) {
                allOk = false;
                break;
            }
            ReleaseSparseView(view);
            uint64_t p = 0;
            WaitForStableCommit(&p);
            afterEach.push_back(p);
        }
        if (section) CloseHandle(section);
        const uint64_t residual = afterEach.empty() ? 0 : afterEach.back() - before;
        const bool growthOk = allOk && afterEach.size() == 5 &&
                              (afterEach.back() <= afterEach.front() + (256u << 10)) && residual <= (512u << 10);
        checks.add("repeat_map_release_no_growth", growthOk,
                   "firstResidual=" + std::to_string(afterEach.empty() ? 0 : static_cast<long long>(afterEach.front() - before)) +
                       " lastResidual=" + std::to_string(static_cast<long long>(residual)));
    }

    // 4. CoW view commit charge (documented OS behaviour used by the E3 model).
    {
        HANDLE section = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0, 4u << 20, nullptr);
        bool ok = section != nullptr;
        uint64_t delta = 0;
        if (ok) {
            const uint64_t before = ReadProcessMemory().privateUsageBytes;
            BYTE* view = static_cast<BYTE*>(MapViewOfFile3(section, GetCurrentProcess(), nullptr, 0, 4u << 20, 0,
                                                           PAGE_WRITECOPY, nullptr, 0));
            if (!view) {
                ok = false;
            } else {
                const uint64_t afterMap = ReadProcessMemory().privateUsageBytes;
                reinterpret_cast<volatile BYTE*>(view)[0] = 0x11;
                const uint64_t afterWrite = ReadProcessMemory().privateUsageBytes;
                delta = afterMap - before;
                const uint64_t writeDelta = afterWrite - afterMap;
                checks.add("cow_view_commit_charge", delta >= (4u << 20) && delta < (5u << 20) && writeDelta < (64u << 10),
                           "mapDelta=" + std::to_string(delta) + " writeDelta=" + std::to_string(writeDelta));
                UnmapViewOfFile(view);
            }
            CloseHandle(section);
        }
        if (!ok) checks.add("cow_view_commit_charge", false, "section or view creation failed");
    }

    // 5. Multi-generation owner coalescing and content selection.
    {
        const uint64_t bytes = 16ULL << 20;  // 16 chunks
        const ChunkBitmap b0 = MakeRandomBitmap(16, 25.0, 0x10u);   // 4 chunks
        const ChunkBitmap b1 = MakeRandomBitmap(16, 25.0, 0x11u);   // 4 chunks
        const ChunkBitmap b2 = MakeRandomBitmap(16, 25.0, 0x12u);   // 4 chunks
        std::vector<int32_t> owners(16, -1);
        for (uint32_t c = 0; c < 16; ++c) {
            if (b0.test(c)) owners[c] = 0;
            if (b1.test(c)) owners[c] = 1;
            if (b2.test(c)) owners[c] = 2;
        }
        HANDLE handles[3] = {nullptr, nullptr, nullptr};
        bool ok = true;
        for (int g = 0; g < 3 && ok; ++g) {
            handles[g] = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0,
                                            static_cast<DWORD>(bytes), nullptr);
            if (!handles[g]) {
                ok = false;
                break;
            }
            BYTE* v = static_cast<BYTE*>(MapViewOfFile(handles[g], FILE_MAP_WRITE, 0, 0, static_cast<SIZE_T>(bytes)));
            if (!v) {
                ok = false;
                break;
            }
            for (uint32_t c = 0; c < 16; ++c) {
                const bool mine = (g == 0 ? b0.test(c) : (g == 1 ? b1.test(c) : b2.test(c)));
                if (mine) *reinterpret_cast<volatile uint64_t*>(v + c * kChunkBytes) = 0xAB000000ULL | (g << 16) | c;
            }
            UnmapViewOfFile(v);
        }
        uint32_t expectedRuns = 0;
        {
            for (uint32_t c = 0; c < 16;) {
                int32_t o = owners[c];
                uint32_t e = c + 1;
                while (e < 16 && owners[e] == o) ++e;
                ++expectedRuns;
                c = e;
            }
        }
        SparseView view;
        if (ok) ok = MapSparseOwners(handles, 3, bytes, owners, view);
        if (ok) {
            bool contentOk = true;
            for (uint32_t c = 0; c < 16; ++c) {
                if (owners[c] < 0) continue;
                uint64_t value = 0;
                std::memcpy(&value, reinterpret_cast<const BYTE*>(view.base) + c * kChunkBytes, 8);
                const uint64_t expected = 0xAB000000ULL | (static_cast<uint64_t>(owners[c]) << 16) | c;
                if (value != expected) contentOk = false;
            }
            const bool runsOk = view.runs.size() == expectedRuns;
            checks.add("generation_owner_coalescing", contentOk && runsOk,
                       "runs=" + std::to_string(view.runs.size()) + " expectedRuns=" + std::to_string(expectedRuns));
            ReleaseSparseView(view);
        } else {
            checks.add("generation_owner_coalescing", false, view.error.empty() ? "section setup failed" : view.error);
        }
        for (int g = 0; g < 3; ++g) {
            if (handles[g]) CloseHandle(handles[g]);
        }
    }

    // 6. JSON escaping and number formatting.
    {
        Json o = Json::object();
        o.set("s", std::string("a\"b\\c\nd\te\x01"));
        o.set("i", 42);
        o.set("u", 18446744073709551615ULL);
        o.set("d", 0.25);
        o.set("b", true);
        o.set("n", nullptr);
        Json a = Json::array();
        a.push(1);
        a.push("x");
        o.set("a", std::move(a));
        const std::string text = o.compact();
        const bool ok = text.find("a\\\"b\\\\c\\nd\\te\\u0001") != std::string::npos &&
                        text.find("\"i\":42") != std::string::npos &&
                        text.find("\"u\":18446744073709551615") != std::string::npos &&
                        text.find("\"d\":0.25") != std::string::npos && text.find("\"b\":true") != std::string::npos &&
                        text.find("\"n\":null") != std::string::npos;
        checks.add("json_escaping", ok, text.substr(0, 120));
    }

    // 7. Stop-loss policy decisions with synthetic snapshots.
    {
        Config c = cfg;
        c.minFreeCommitMiB = 1024.0;
        c.maxProcessPrivateMiB = 4096.0;
        MemorySnapshot s{};
        s.system.commitAvailableBytes = 2048ULL << 20;  // 2 GiB free
        s.process.privateUsageBytes = 512ULL << 20;     // 512 MiB private
        const HeadroomDecision okStep = CheckHeadroom(c, s, 900ULL << 20);      // 1 GiB left after -> allowed
        const HeadroomDecision blocked = CheckHeadroom(c, s, 1200ULL << 20);    // would eat into 1 GiB reserve
        const HeadroomDecision below = CheckHeadroom(c, s, 0);                  // fine
        MemorySnapshot s2 = s;
        s2.process.privateUsageBytes = 4000ULL << 20;                           // just under the 4 GiB ceiling
        const HeadroomDecision priv = CheckHeadroom(c, s2, 128ULL << 20);       // exceeds process ceiling
        const bool ok = okStep.allowed && !blocked.allowed && blocked.reason == StopReason::CommitReserve &&
                        below.allowed && !priv.allowed && priv.reason == StopReason::ProcessPrivateLimit;
        checks.add("stop_loss_policy", ok,
                   std::string("okStep=") + (okStep.allowed ? "1" : "0") +
                       " blocked=" + (blocked.allowed ? "1" : "0") +
                       " blockedReason=" + StopReasonName(blocked.reason) +
                       " privAllowed=" + (priv.allowed ? "1" : "0"));
    }

    // 8. Latency statistics.
    {
        const LatencyStats ls = SummarizeLatencies({1.0, 2.0, 3.0, 4.0, 100.0});
        const bool ok = ls.count == 5 && ls.minMs == 1.0 && ls.maxMs == 100.0 && ls.p50Ms == 3.0 &&
                        ls.totalMs == 110.0 && ls.meanMs == 22.0;
        checks.add("latency_stats", ok, "p50=" + std::to_string(ls.p50Ms) + " p95=" + std::to_string(ls.p95Ms));
    }

    Json out = Json::object();
    out.set("ran", true);
    out.set("passed", checks.allOk);
    out.set("checks", std::move(checks.items));
    return out;
}

Json RunHostOnlyCheck(const Config& cfg) {
    (void)cfg;
    Json out = Json::object();
    out.set("ran", true);
    bool ok = true;
    std::string error;

    const uint64_t bytes = 64ULL << 20;  // 64 MiB, 64 chunks
    const uint32_t chunks = 64;
    ChunkBitmap bitmap = MakeRandomBitmap(chunks, 25.0, 0x0a11ceu);
    bitmap.set(0);  // make sure chunk 0 is mapped so the baseline page can be read

    const MemorySnapshot before = SnapshotMemory();
    HANDLE section = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0, static_cast<DWORD>(bytes),
                                        nullptr);
    if (!section) {
        ok = false;
        error = "CreateFileMappingW failed";
    }
    BYTE* baselineView = nullptr;
    if (ok) {
        baselineView =
            static_cast<BYTE*>(MapViewOfFile(section, FILE_MAP_WRITE, 0, 0, static_cast<SIZE_T>(bytes)));
        if (!baselineView) {
            ok = false;
            error = "MapViewOfFile(FILE_MAP_WRITE) failed";
        }
    }
    if (ok) {
        std::memset(baselineView, 0xC3, 4096);
        UnmapViewOfFile(baselineView);
        baselineView = nullptr;
    }
    BYTE* ro = nullptr;
    if (ok) {
        ro = static_cast<BYTE*>(MapViewOfFile(section, FILE_MAP_READ, 0, 0, static_cast<SIZE_T>(bytes)));
        if (!ro) {
            ok = false;
            error = "MapViewOfFile(FILE_MAP_READ) failed";
        }
    }

    SparseView view;
    if (ok && !MapSparseView(section, bytes, bitmap, view)) {
        ok = false;
        error = view.error;
    }

    bool baselineIsolated = false;
    bool cowVisible = false;
    double cowWriteMs = 0;
    uint64_t holeCommitBytes = 0;
    RangeQuerySummary q{};
    if (ok) {
        const BYTE* cow = reinterpret_cast<const BYTE*>(view.base);
        const bool readOk = cow[0] == 0xC3;
        const int64_t tw = QpcNow();
        reinterpret_cast<volatile BYTE*>(view.base)[0] = 0x3C;
        cowWriteMs = QpcSinceMs(tw);
        cowVisible = cow[0] == 0x3C;
        baselineIsolated = readOk && cowVisible && ro[0] == 0xC3;

        uintptr_t holeAddr = 0;
        for (const SparseRun& run : view.runs) {
            if (!run.mapped) {
                holeAddr = run.address;
                break;
            }
        }
        if (holeAddr) {
            std::string herr;
            void* hole = CommitHoleChunk(holeAddr, static_cast<size_t>(kHoleCommitBytes), &herr);
            if (hole) {
                *reinterpret_cast<volatile uint64_t*>(hole) = 0x55AA55AA55AA55AAULL;
                holeCommitBytes = kHoleCommitBytes;
            } else {
                ok = false;
                error = herr;
            }
        }
        q = SummarizeRange(reinterpret_cast<const void*>(view.base), view.bytes);
        const uintptr_t base = view.base;
        ReleaseSparseView(view);
        MEMORY_BASIC_INFORMATION mbi{};
        const bool freed = VirtualQuery(reinterpret_cast<const void*>(base), &mbi, sizeof(mbi)) == sizeof(mbi) &&
                           mbi.State == MEM_FREE;
        if (!freed) {
            ok = false;
            error = "address range not freed after release";
        }
    }
    if (ro) UnmapViewOfFile(ro);
    if (section) CloseHandle(section);
    const MemorySnapshot after = SnapshotMemory();

    out.set("ok", ok && baselineIsolated);
    if (!error.empty()) out.set("error", error);
    out.set("bytes", bytes);
    out.set("mappedBytes", view.mappedBytes);
    out.set("mappedRuns", view.mappedRuns);
    out.set("holeRuns", view.holeRuns);
    out.set("mapMs", view.totalMs);
    out.set("mapViewCalls", view.mapViewCalls);
    out.set("holeCalls", view.holeCalls);
    out.set("cowWriteMs", cowWriteMs);
    out.set("cowVisible", cowVisible);
    out.set("baselineIsolated", baselineIsolated);
    out.set("holeCommitBytes", holeCommitBytes);
    Json vq = Json::object();
    vq.set("regions", q.regionCount);
    vq.set("copyOnWriteBytes", q.copyOnWriteBytes);
    vq.set("reserveBytes", q.reserveBytes);
    out.set("virtualQuery", std::move(vq));
    out.set("processPrivateDeltaBytes",
            static_cast<int64_t>(after.process.privateUsageBytes) - static_cast<int64_t>(before.process.privateUsageBytes));
    out.set("systemCommitDeltaBytes",
            static_cast<int64_t>(after.system.commitTotalBytes) - static_cast<int64_t>(before.system.commitTotalBytes));
    out.set("handlesBefore", before.process.handleCount);
    out.set("handlesAfter", after.process.handleCount);
    return out;
}

}  // namespace chrix::memory
