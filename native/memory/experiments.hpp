// SPDX-License-Identifier: GPL-2.0-or-later
// Shared contract for the P0-07 (E3) and P3-03 (E3') memory experiments and
// the host-only fallback check.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "json.hpp"
#include "metrics.hpp"
#include "sparse.hpp"
#include "whp.hpp"

namespace chrix::memory {

struct Config {
    std::string suite = "all";  // all | e3 | e3prime | selftest | capabilities
    std::string mode = "auto";  // auto | whp | host-only
    bool pretty = true;
    std::string outPath;

    // E3: N machines x gibPerVm, mapped as 1 MiB sparse PAGE_WRITECOPY views.
    double gibPerVm = 4.0;
    std::vector<uint32_t> levels{1, 4, 8, 16};
    double allocatedPercent = 6.25;  // share of 1 MiB chunks backed by the baseline section
    std::string baselineFill = "sample";  // sample = 1 page per chunk | full = whole chunk
    double writeMiBPerVm = 16.0;          // distributed round-robin across mapped chunks
    bool writeFull = false;               // write every mapped chunk instead of writeMiBPerVm
    uint32_t holePagesPerVm = 8;          // 64 KiB hole chunks committed+written per VM
    uint32_t seed = 0x5eed1234u;

    // E3': 1/3/5 generation mapping + flatten comparison.
    double e3pGib = 0.0;  // 0 => same as gibPerVm
    std::vector<uint32_t> e3pGenerations{1, 3, 5};
    double e3pGenDirtyPercent = 1.5625;  // per incremental generation
    bool e3pFlatten = true;
    uint32_t e3pSeed = 0x0e3b1234u;

    // Conservative stop-loss policy.
    double minFreeCommitMiB = 1024.0;       // never let system commit headroom drop below this
    double maxProcessPrivateMiB = 4096.0;   // never let this process commit exceed this
    double projectionOverheadMiBPerVm = 16.0;  // page-table/EPT allowance per 4 GiB VM
};

struct StopLossPolicy {
    uint64_t minFreeCommitBytes = 0;
    uint64_t maxProcessPrivateBytes = 0;
    uint64_t overheadBytesPerVm = 0;
};

StopLossPolicy MakePolicy(const Config& cfg);

enum class StopReason { None, CommitReserve, ProcessPrivateLimit, CommitmentLimitError, MapFailure };

const char* StopReasonName(StopReason reason);
StopReason StopReasonFromName(const std::string& name);

struct HeadroomDecision {
    bool allowed = true;
    StopReason reason = StopReason::None;
    uint64_t freeCommitBytes = 0;
    uint64_t requiredBytes = 0;
    uint64_t commitReserveBytes = 0;
    std::string detail;
};

// Conservative check: the step is allowed only if, after charging `requiredBytes`,
// both the free commit reserve and the per-process commit ceiling stay intact.
HeadroomDecision CheckHeadroom(const Config& cfg, const MemorySnapshot& snap, uint64_t requiredBytes);

Json BuildHostJson();
Json SnapshotJson(const MemorySnapshot& snap);
Json LatencyJson(const LatencyStats& stats);

// Fills the `whp` report object and collects human-readable `missing` entries.
Json BuildWhpCapabilitiesJson(WhpApi& api, const WhpCapabilities& caps,
                              const std::vector<WhpMapVariantResult>& variants,
                              const GuestWriteProbe& probe, Json* missing);

Json RunHostOnlyCheck(const Config& cfg);
Json RunSelfTest(const Config& cfg);

struct ExperimentOutcome {
    Json json;
    bool stopLossTriggered = false;
    bool ok = true;
};

ExperimentOutcome RunE3(const Config& cfg, WhpApi& api, bool useWhp, const std::string& fallbackReason);
ExperimentOutcome RunE3Prime(const Config& cfg, WhpApi& api, bool useWhp, const std::string& fallbackReason);

// Worker entry used by the WHP E3 driver (spawned with --worker-e3; the baseline
// section handle is inherited from the parent). Speaks the line protocol on
// stdin/stdout. Returns the process exit code.
int RunE3WorkerMode(const Config& cfg, uintptr_t sectionHandle);

}  // namespace chrix::memory
