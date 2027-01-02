// SPDX-License-Identifier: GPL-2.0-or-later
// P3-03 / E3': 1 / 3 / 5 generation patchwork mapping and flatten cost comparison.
// A generation stores its chunks densely in GPA order in one pagefile-backed
// section. Newer generations own only dirty 1 MiB chunks. The newest composite
// view maps every live chunk from its newest owner (PAGE_WRITECOPY); flattening
// copies all live chunks into a fresh single section.
#include "experiments.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace chrix::memory {

namespace {

inline constexpr double kMiB = 1024.0 * 1024.0;

uint64_t CountBits(const uint64_t* words, uint32_t wordCount) {
    uint64_t n = 0;
    for (uint32_t i = 0; i < wordCount; ++i) {
        uint64_t w = words[i];
        while (w) {
            w &= w - 1;
            ++n;
        }
    }
    return n;
}

uint64_t GenPattern(int32_t generation, uint32_t chunk) {
    return 0x6B00000000000000ULL | (static_cast<uint64_t>(static_cast<uint32_t>(generation)) << 32) |
           static_cast<uint64_t>(chunk);
}

struct GenSection {
    HANDLE handle = nullptr;
    uint32_t chunks = 0;
    double createMs = 0;
    double populateMs = 0;
    uint64_t populatedBytes = 0;
};

}  // namespace

ExperimentOutcome RunE3Prime(const Config& cfg, WhpApi& api, bool useWhp, const std::string& fallbackReason) {
    ExperimentOutcome outcome;
    Json root = Json::object();
    const std::string backend = useWhp ? "whp" : "host-only";
    root.set("backend", backend);
    if (!fallbackReason.empty()) root.set("fallbackReason", fallbackReason);

    const double gib = cfg.e3pGib > 0.0 ? cfg.e3pGib : cfg.gibPerVm;
    const uint64_t vmMiB = static_cast<uint64_t>(gib * 1024.0 + 0.5);
    const uint64_t vmBytes = vmMiB * kChunkBytes;
    const uint32_t chunkCount = static_cast<uint32_t>(vmBytes / kChunkBytes);
    root.set("gib", static_cast<double>(vmBytes) / (1024.0 * 1024.0 * 1024.0));
    root.set("vmBytes", vmBytes);

    const StopLossPolicy policy = MakePolicy(cfg);
    const MemorySnapshot startSnap = SnapshotMemory();
    const ChunkBitmap baseline = MakeRandomBitmap(chunkCount, cfg.allocatedPercent, cfg.seed);

    Json stopLoss = Json::object();
    Json checkpoints = Json::array();
    bool stopTriggered = false;
    uint32_t stopAtDepth = 0;
    StopReason stopReason = StopReason::None;
    std::string stopDetail;

    Json depths = Json::array();
    for (uint32_t depth : cfg.e3pGenerations) {
        if (depth == 0) continue;
        Json d = Json::object();
        d.set("generations", depth);
        d.set("backend", backend);

        if (stopTriggered) {
            d.set("status", "skipped");
            d.set("reason", "stop_loss");
            depths.push(std::move(d));
            continue;
        }

        // ---- generation bitmaps and ownership ----------------------------
        std::vector<ChunkBitmap> genBitmaps;
        genBitmaps.reserve(depth);
        genBitmaps.push_back(baseline);
        for (uint32_t g = 1; g < depth; ++g) {
            genBitmaps.push_back(MakeRandomBitmap(chunkCount, cfg.e3pGenDirtyPercent, cfg.e3pSeed + g));
        }
        std::vector<int32_t> owners(chunkCount, -1);
        for (uint32_t g = 0; g < depth; ++g) {
            for (uint32_t c = 0; c < chunkCount; ++c) {
                if (genBitmaps[g].test(c)) owners[c] = static_cast<int32_t>(g);
            }
        }
        uint32_t liveChunks = 0;
        uint32_t ownedByGeneration[64] = {0};
        for (uint32_t c = 0; c < chunkCount; ++c) {
            if (owners[c] >= 0) {
                ++liveChunks;
                if (owners[c] < 64) ++ownedByGeneration[owners[c]];
            }
        }
        const uint64_t liveBytes = static_cast<uint64_t>(liveChunks) * kChunkBytes;
        d.set("liveChunks", liveChunks);
        d.set("liveBytes", liveBytes);
        Json owned = Json::array();
        for (uint32_t g = 0; g < depth && g < 64; ++g) owned.push(ownedByGeneration[g]);
        d.set("ownedChunksByGeneration", std::move(owned));

        // A full-sized pagefile section commits even the holes. Store generations compactly,
        // but keep the flattened destination full-sized and charge its entire commit up front.
        uint64_t backingBytes = 0;
        for (const auto& bitmap : genBitmaps) backingBytes += bitmap.count() * kChunkBytes;
        const uint64_t required = backingBytes + (cfg.e3pFlatten ? vmBytes : 0ULL) +
                                  liveBytes + policy.overheadBytesPerVm;
        d.set("packedGenerationBytes", backingBytes);
        d.set("unpackedGenerationBytes", vmBytes * depth);
        d.set("flattenSectionBytes", cfg.e3pFlatten ? vmBytes : uint64_t(0));
        const MemorySnapshot before = SnapshotMemory();
        const HeadroomDecision pre = CheckHeadroom(cfg, before, required);
        {
            Json cp = Json::object();
            cp.set("phase", "depth-precheck");
            cp.set("generations", depth);
            cp.set("allowed", pre.allowed);
            cp.set("reason", StopReasonName(pre.reason));
            cp.set("freeCommitBytes", before.system.commitAvailableBytes);
            cp.set("reserveBytes", pre.commitReserveBytes);
            cp.set("requiredBytes", pre.requiredBytes);
            cp.set("processPrivateBytes", before.process.privateUsageBytes);
            if (!pre.allowed && !pre.detail.empty()) cp.set("detail", pre.detail);
            checkpoints.push(std::move(cp));
        }
        if (!pre.allowed) {
            stopTriggered = true;
            stopAtDepth = depth;
            stopReason = pre.reason;
            stopDetail = pre.detail;
            d.set("status", "stopped");
            d.set("stopReason", StopReasonName(pre.reason));
            d.set("stopDetail", pre.detail);
            depths.push(std::move(d));
            continue;
        }

        // ---- generation sections -----------------------------------------
        std::vector<GenSection> sections(depth);
        std::vector<uint64_t> backingOffset(chunkCount, UINT64_MAX);
        bool sectionOk = true;
        std::string sectionError;
        double createMsTotal = 0;
        double populateMsTotal = 0;
        uint64_t populatedBytesTotal = 0;
        for (uint32_t g = 0; g < depth; ++g) {
            GenSection& gs = sections[g];
            const uint64_t sectionBytes = genBitmaps[g].count() * kChunkBytes;
            if (sectionBytes == 0) continue;
            const int64_t tc = QpcNow();
            gs.handle = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE,
                                           static_cast<DWORD>(sectionBytes >> 32),
                                           static_cast<DWORD>(sectionBytes & 0xFFFFFFFFULL), nullptr);
            gs.createMs = QpcSinceMs(tc);
            createMsTotal += gs.createMs;
            if (!gs.handle) {
                sectionOk = false;
                sectionError = "CreateFileMappingW failed for generation " + std::to_string(g);
                break;
            }
            const int64_t tp = QpcNow();
            BYTE* view = static_cast<BYTE*>(MapViewOfFile(gs.handle, FILE_MAP_WRITE, 0, 0, static_cast<SIZE_T>(sectionBytes)));
            if (!view) {
                sectionOk = false;
                sectionError = "MapViewOfFile(FILE_MAP_WRITE) failed for generation " + std::to_string(g);
                break;
            }
            uint64_t bytes = 0;
            for (uint32_t c = 0; c < chunkCount; ++c) {
                if (!genBitmaps[g].test(c)) continue;
                const uint64_t slot = static_cast<uint64_t>(gs.chunks) * kChunkBytes;
                if (owners[c] == static_cast<int32_t>(g)) backingOffset[c] = slot;
                *reinterpret_cast<volatile uint64_t*>(view + slot) =
                    GenPattern(static_cast<int32_t>(g), c);
                bytes += kPageBytes;
                ++gs.chunks;
            }
            UnmapViewOfFile(view);
            gs.populateMs = QpcSinceMs(tp);
            gs.populatedBytes = bytes;
            populateMsTotal += gs.populateMs;
            populatedBytesTotal += bytes;
        }
        {
            Json sec = Json::object();
            sec.set("count", depth);
            sec.set("createMs", createMsTotal);
            sec.set("populateMs", populateMsTotal);
            sec.set("populatedBytes", populatedBytesTotal);
            sec.set("ok", sectionOk);
            if (!sectionOk) sec.set("error", sectionError);
            d.set("sections", std::move(sec));
        }

        SparseView view;
        bool mapped = false;
        if (sectionOk) {
            std::vector<HANDLE> handles;
            handles.reserve(depth);
            for (const GenSection& gs : sections) handles.push_back(gs.handle);
            std::vector<SparseRunSpec> specs;
            for (uint32_t c = 0; c < chunkCount;) {
                uint32_t end = c + 1;
                while (end < chunkCount && owners[end] == owners[c] &&
                       (owners[c] < 0 || backingOffset[end] == backingOffset[c] + (end - c) * kChunkBytes)) ++end;
                specs.push_back({c * kChunkBytes, (end - c) * kChunkBytes, owners[c], backingOffset[c]});
                c = end;
            }
            mapped = MapSparseRuns(handles.data(), handles.size(), vmBytes, specs, view);
            if (!mapped) sectionError = view.error;
        }

        if (!sectionOk || !mapped) {
            stopTriggered = true;
            stopAtDepth = depth;
            stopReason = StopReason::MapFailure;
            stopDetail = sectionError;
            d.set("status", "failed");
            d.set("error", sectionError);
            for (GenSection& gs : sections) {
                if (gs.handle) CloseHandle(gs.handle);
            }
            ReleaseSparseView(view);
            depths.push(std::move(d));
            continue;
        }

        // ---- composite mapping stats -------------------------------------
        {
            Json map = Json::object();
            map.set("runs", view.runs.size());
            map.set("mappedRuns", view.mappedRuns);
            map.set("holeRuns", view.holeRuns);
            map.set("mappedBytes", view.mappedBytes);
            map.set("holeBytes", view.holeBytes);
            map.set("reserveCalls", view.reserveCalls);
            map.set("splitCalls", view.splitCalls);
            map.set("mapViewCalls", view.mapViewCalls);
            map.set("holeCalls", view.holeCalls);
            map.set("reserveMs", view.reserveMs);
            map.set("splitMs", view.splitMs);
            map.set("mapViewMs", view.mapViewMs);
            map.set("holeMs", view.holeMs);
            map.set("totalMs", view.totalMs);
            map.set("avgMapViewCallUs", view.mapViewCalls ? view.mapViewMs * 1000.0 / view.mapViewCalls : 0.0);
            d.set("map", std::move(map));
        }
        const MemorySnapshot afterMap = SnapshotMemory();

        // ---- real WHP GPA mapping of the composite view -------------------
        WhpPartition partition;
        bool partitionReady = false;
        uint32_t whpMapCalls = 0;
        uint32_t whpMapFailures = 0;
        HRESULT whpFirstFailure = S_OK;
        double whpMapMs = 0;
        double whpUnmapMs = 0;
        uint32_t whpUnmapCalls = 0;
        WHV_PARTITION_MEMORY_COUNTERS counters{};
        HRESULT countersHr = S_OK;
        HRESULT dirtyHr = S_OK;
        uint64_t dirtyPages = 0;
        double dirtyQueryMs = 0;
        double partitionCreateMs = 0;
        if (useWhp) {
            std::string perr;
            const int64_t tp = QpcNow();
            if (partition.Create(api, 1, &perr)) {
                partitionReady = true;
                partitionCreateMs = QpcSinceMs(tp);
                const int64_t tm = QpcNow();
                for (const SparseRun& run : view.runs) {
                    if (!run.mapped) continue;
                    const HRESULT hr = partition.MapGpa(
                        reinterpret_cast<void*>(run.address), run.offset, run.length,
                        WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagWrite | WHvMapGpaRangeFlagTrackDirtyPages);
                    ++whpMapCalls;
                    if (FAILED(hr)) {
                        ++whpMapFailures;
                        if (SUCCEEDED(whpFirstFailure)) whpFirstFailure = hr;
                        break;
                    }
                }
                whpMapMs = QpcSinceMs(tm);
                countersHr = partition.MemoryCounters(&counters);
                // Dirty bitmap over every mapped run (fresh partition: expect zero before writes).
                std::vector<uint64_t> bitmapBuffer(static_cast<size_t>(vmBytes / kPageBytes / 8 / 8 + 2), 0);
                const int64_t tq = QpcNow();
                for (const SparseRun& run : view.runs) {
                    if (!run.mapped) continue;
                    const uint32_t bytes = static_cast<uint32_t>(run.length / kPageBytes / 8);
                    const uint32_t words = (bytes + 7) / 8;
                    std::fill(bitmapBuffer.begin(), bitmapBuffer.begin() + words, 0ULL);
                    const HRESULT hr =
                        partition.QueryDirtyBitmap(run.offset, run.length, bitmapBuffer.data(), bytes);
                    if (FAILED(hr) && SUCCEEDED(dirtyHr)) dirtyHr = hr;
                    if (SUCCEEDED(hr)) dirtyPages += CountBits(bitmapBuffer.data(), words);
                }
                dirtyQueryMs = QpcSinceMs(tq);
            } else {
                whpFirstFailure = partition.lastHr();
                whpMapFailures = 1;
            }
        }
        Json whpJson = Json::object();
        {
            whpJson.set("partitionCreated", partitionReady);
            whpJson.set("partitionCreateMs", partitionCreateMs);
            whpJson.set("mapCalls", whpMapCalls);
            whpJson.set("mapFailures", whpMapFailures);
            whpJson.set("mapHr", HrText(whpFirstFailure));
            whpJson.set("mapHrName", HrName(whpFirstFailure));
            whpJson.set("mapMs", whpMapMs);
            whpJson.set("avgMapCallUs", whpMapCalls ? whpMapMs * 1000.0 / whpMapCalls : 0.0);
            Json cnt = Json::object();
            cnt.set("hr", HrText(countersHr));
            cnt.set("mapped4KPages", counters.Mapped4KPageCount);
            cnt.set("mapped2MPages", counters.Mapped2MPageCount);
            cnt.set("mapped1GPages", counters.Mapped1GPageCount);
            whpJson.set("memoryCounters", std::move(cnt));
            Json dirty = Json::object();
            dirty.set("hr", HrText(dirtyHr));
            dirty.set("dirtyPages", dirtyPages);
            dirty.set("queryMs", dirtyQueryMs);
            whpJson.set("dirtyBitmap", std::move(dirty));
        }

        // ---- flatten ------------------------------------------------------
        Json flatten = Json::object();
        flatten.set("ran", false);
        bool flattenStopped = false;
        MemorySnapshot afterFlatten = afterMap;
        if (whpMapFailures > 0) {
            stopTriggered = true;
            stopAtDepth = depth;
            stopReason = StopReason::MapFailure;
            stopDetail = "WHP GPA mapping failed for E3' depth " + std::to_string(depth) + " (" +
                         HrText(whpFirstFailure) + " " + HrName(whpFirstFailure) + ")";
            d.set("status", "failed");
            d.set("error", stopDetail);
        } else if (cfg.e3pFlatten) {
            const MemorySnapshot preFlatten = SnapshotMemory();
            const HeadroomDecision fd = CheckHeadroom(cfg, preFlatten, vmBytes);
            {
                Json cp = Json::object();
                cp.set("phase", "flatten-precheck");
                cp.set("generations", depth);
                cp.set("allowed", fd.allowed);
                cp.set("reason", StopReasonName(fd.reason));
                cp.set("freeCommitBytes", preFlatten.system.commitAvailableBytes);
                cp.set("reserveBytes", fd.commitReserveBytes);
                cp.set("requiredBytes", fd.requiredBytes);
                cp.set("processPrivateBytes", preFlatten.process.privateUsageBytes);
                if (!fd.allowed && !fd.detail.empty()) cp.set("detail", fd.detail);
                checkpoints.push(std::move(cp));
            }
            if (!fd.allowed) {
                flattenStopped = true;
                stopTriggered = true;
                stopAtDepth = depth;
                stopReason = fd.reason;
                stopDetail = fd.detail;
            } else {
                HANDLE flatSection = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE,
                                                        static_cast<DWORD>(vmBytes >> 32),
                                                        static_cast<DWORD>(vmBytes & 0xFFFFFFFFULL), nullptr);
                if (!flatSection) {
                    flatten.set("error", "CreateFileMappingW failed for flat section");
                } else {
                    const int64_t tv = QpcNow();
                    BYTE* flat = static_cast<BYTE*>(
                        MapViewOfFile(flatSection, FILE_MAP_WRITE, 0, 0, static_cast<SIZE_T>(vmBytes)));
                    const double viewMapMs = QpcSinceMs(tv);
                    if (!flat) {
                        flatten.set("error", "MapViewOfFile(FILE_MAP_WRITE) failed for flat section");
                    } else {
                        uint64_t chunksCopied = 0;
                        uint64_t bytesCopied = 0;
                        const int64_t tcopy = QpcNow();
                        for (const SparseRun& run : view.runs) {
                            if (!run.mapped) continue;
                            const BYTE* src = reinterpret_cast<const BYTE*>(run.address);
                            BYTE* dst = flat + run.offset;
                            for (uint64_t off = 0; off + kChunkBytes <= run.length; off += kChunkBytes) {
                                std::memcpy(dst + off, src + off, static_cast<size_t>(kChunkBytes));
                                ++chunksCopied;
                                bytesCopied += kChunkBytes;
                            }
                        }
                        const double copyMs = QpcSinceMs(tcopy);

                        // A single misplaced compact offset is a corrupt snapshot. Check every live chunk.
                        uint32_t checkedChunks = 0;
                        uint32_t patternMismatches = 0;
                        uint32_t pageMismatches = 0;
                        const BYTE* comp = reinterpret_cast<const BYTE*>(view.base);
                        for (uint32_t chunk = 0; chunk < chunkCount; ++chunk) {
                            if (owners[chunk] < 0) continue;
                            const uint64_t off = static_cast<uint64_t>(chunk) * kChunkBytes;
                            uint64_t value = 0;
                            std::memcpy(&value, flat + off, sizeof(value));
                            const uint64_t expected = GenPattern(owners[chunk], chunk);
                            if (value != expected) ++patternMismatches;
                            const int cmp = std::memcmp(flat + off, comp + off, static_cast<size_t>(kChunkBytes));
                            if (cmp != 0) ++pageMismatches;
                            ++checkedChunks;
                        }
                        flatten.set("ran", true);
                        flatten.set("viewMapMs", viewMapMs);
                        flatten.set("chunksCopied", chunksCopied);
                        flatten.set("bytesCopied", bytesCopied);
                        flatten.set("copyMs", copyMs);
                        flatten.set("flattenMiBps", copyMs > 0.0
                                                        ? (static_cast<double>(bytesCopied) / kMiB) / (copyMs / 1000.0)
                                                        : 0.0);
                        flatten.set("verifyChunks", checkedChunks);
                        flatten.set("verifyPatternMismatches", patternMismatches);
                        flatten.set("verifyPageMismatches", pageMismatches);
                        afterFlatten = SnapshotMemory();
                        flatten.set("processPrivateDeltaBytes",
                                    static_cast<int64_t>(afterFlatten.process.privateUsageBytes) -
                                        static_cast<int64_t>(afterMap.process.privateUsageBytes));
                        flatten.set("systemCommitDeltaBytes",
                                    static_cast<int64_t>(afterFlatten.system.commitTotalBytes) -
                                        static_cast<int64_t>(afterMap.system.commitTotalBytes));
                        UnmapViewOfFile(flat);
                    }
                    CloseHandle(flatSection);
                }
            }
        }
        d.set("flatten", std::move(flatten));

        // ---- reclaim ------------------------------------------------------
        const int64_t tr = QpcNow();
        if (partitionReady) {
            for (const SparseRun& run : view.runs) {
                if (!run.mapped) continue;
                partition.UnmapGpa(run.offset, run.length);
                ++whpUnmapCalls;
            }
            whpUnmapMs = QpcSinceMs(tr);
            partition.Close();
            partitionReady = false;
        }
        ReleaseSparseView(view);
        for (GenSection& gs : sections) {
            if (gs.handle) CloseHandle(gs.handle);
        }
        const double reclaimMs = QpcSinceMs(tr);
        const MemorySnapshot afterReclaim = SnapshotMemory();
        whpJson.set("unmapCalls", whpUnmapCalls);
        whpJson.set("unmapMs", whpUnmapMs);
        d.set("whp", std::move(whpJson));

        {
            Json mem = Json::object();
            mem.set("before", SnapshotJson(before));
            mem.set("afterMap", SnapshotJson(afterMap));
            mem.set("afterFlatten", SnapshotJson(afterFlatten));
            mem.set("afterReclaim", SnapshotJson(afterReclaim));
            mem.set("processPrivateDeltaMapBytes",
                    static_cast<int64_t>(afterMap.process.privateUsageBytes) -
                        static_cast<int64_t>(before.process.privateUsageBytes));
            mem.set("processPrivateDeltaFlattenBytes",
                    static_cast<int64_t>(afterFlatten.process.privateUsageBytes) -
                        static_cast<int64_t>(afterMap.process.privateUsageBytes));
            mem.set("processPrivateResidualAfterReclaimBytes",
                    static_cast<int64_t>(afterReclaim.process.privateUsageBytes) -
                        static_cast<int64_t>(before.process.privateUsageBytes));
            mem.set("systemCommitDeltaMapBytes",
                    static_cast<int64_t>(afterMap.system.commitTotalBytes) -
                        static_cast<int64_t>(before.system.commitTotalBytes));
            mem.set("systemCommitDeltaFlattenBytes",
                    static_cast<int64_t>(afterFlatten.system.commitTotalBytes) -
                        static_cast<int64_t>(afterMap.system.commitTotalBytes));
            mem.set("systemCommitResidualAfterReclaimBytes",
                    static_cast<int64_t>(afterReclaim.system.commitTotalBytes) -
                        static_cast<int64_t>(before.system.commitTotalBytes));
            d.set("memory", std::move(mem));
        }
        {
            Json rec = Json::object();
            rec.set("whpUnmapCalls", whpUnmapCalls);
            rec.set("whpUnmapMs", whpUnmapMs);
            rec.set("reclaimMs", reclaimMs);
            rec.set("handlesBefore", before.process.handleCount);
            rec.set("handlesAfter", afterReclaim.process.handleCount);
            d.set("reclaim", std::move(rec));
        }

        if (!d.find("status")) {
            if (flattenStopped) {
                d.set("status", "stopped");
                d.set("stopReason", StopReasonName(stopReason));
                d.set("stopDetail", stopDetail);
            } else {
                d.set("status", "completed");
            }
        }
        depths.push(std::move(d));
    }

    root.set("depths", std::move(depths));

    Json sl = Json::object();
    sl.set("triggered", stopTriggered);
    if (stopTriggered) {
        sl.set("atGenerations", stopAtDepth);
        sl.set("reason", StopReasonName(stopReason));
        sl.set("detail", stopDetail);
    } else {
        sl.set("atGenerations", nullptr);
        sl.set("reason", "none");
        sl.set("detail", "");
    }
    Json pj = Json::object();
    pj.set("minFreeCommitBytes", policy.minFreeCommitBytes);
    pj.set("maxProcessPrivateBytes", policy.maxProcessPrivateBytes);
    pj.set("overheadBytesPerVm", policy.overheadBytesPerVm);
    sl.set("policy", std::move(pj));
    sl.set("checkpoints", std::move(checkpoints));
    root.set("stopLoss", std::move(sl));
    root.set("startCommitAvailableBytes", startSnap.system.commitAvailableBytes);

    if (stopTriggered && stopReason == StopReason::MapFailure) outcome.ok = false;
    outcome.stopLossTriggered = stopTriggered;
    outcome.json = std::move(root);
    return outcome;
}

}  // namespace chrix::memory
