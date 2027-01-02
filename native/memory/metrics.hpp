// SPDX-License-Identifier: GPL-2.0-or-later
// Timing, system commit accounting and address-range inspection for the
// native/memory experiments. All values are raw OS counters; no heuristics.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

namespace chrix::memory {

int64_t QpcNow();
double QpcToMs(int64_t ticks);
double QpcSinceMs(int64_t startTicks);

struct SystemMemory {
    uint64_t commitLimitBytes = 0;      // physical + pagefile commit limit
    uint64_t commitTotalBytes = 0;      // system-wide committed charge
    uint64_t commitAvailableBytes = 0;  // commitLimit - commitTotal
    uint64_t commitPeakBytes = 0;
    uint64_t physicalTotalBytes = 0;
    uint64_t physicalAvailableBytes = 0;
    uint64_t systemCacheBytes = 0;
    uint64_t pageSize = 0;
    uint32_t processCount = 0;
    uint32_t threadCount = 0;
    uint32_t handleCount = 0;
};
SystemMemory ReadSystemMemory();

struct ProcessMemory {
    uint64_t privateUsageBytes = 0;   // commit charged to this process
    uint64_t workingSetBytes = 0;
    uint64_t pagefileUsageBytes = 0;
    uint64_t peakWorkingSetBytes = 0;
    uint64_t peakPagefileUsageBytes = 0;
    uint64_t pageFaultCount = 0;
    uint32_t handleCount = 0;
};
ProcessMemory ReadProcessMemory();

struct MemorySnapshot {
    SystemMemory system;
    ProcessMemory process;
};
MemorySnapshot SnapshotMemory();

// Raw VirtualQuery() totals over [base, base + bytes). Categories are what the
// OS reports (State/Type/Protect); the probe never infers something else.
struct RangeQuerySummary {
    uint64_t regionCount = 0;
    uint64_t freeBytes = 0;
    uint64_t reserveBytes = 0;
    uint64_t commitBytes = 0;
    uint64_t mappedBytes = 0;          // Type == MEM_MAPPED
    uint64_t privateCommitBytes = 0;   // State == MEM_COMMIT && Type == MEM_PRIVATE
    uint64_t imageBytes = 0;           // Type == MEM_IMAGE
    uint64_t copyOnWriteBytes = 0;     // Protect == PAGE_WRITECOPY
    uint64_t pageNoAccessBytes = 0;    // Protect == PAGE_NOACCESS
    uint64_t largestRegionBytes = 0;
};
RangeQuerySummary SummarizeRange(const void* base, uint64_t bytes);

struct LatencyStats {
    uint64_t count = 0;
    double minMs = 0;
    double p50Ms = 0;
    double p95Ms = 0;
    double maxMs = 0;
    double meanMs = 0;
    double totalMs = 0;
};
// Sorts a copy of `samplesMs` (already in milliseconds).
LatencyStats SummarizeLatencies(std::vector<double> samplesMs);

std::string FormatIsoUtcNow();

}  // namespace chrix::memory
