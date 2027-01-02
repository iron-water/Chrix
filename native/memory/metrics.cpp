// SPDX-License-Identifier: GPL-2.0-or-later
#include "metrics.hpp"

#include <algorithm>
#include <cstdio>
#include <ctime>
#include <numeric>

#include <psapi.h>

namespace chrix::memory {

int64_t QpcNow() {
    LARGE_INTEGER v{};
    QueryPerformanceCounter(&v);
    return v.QuadPart;
}

double QpcToMs(int64_t ticks) {
    static const int64_t freq = [] {
        LARGE_INTEGER f{};
        QueryPerformanceFrequency(&f);
        return f.QuadPart > 0 ? f.QuadPart : 1;
    }();
    return static_cast<double>(ticks) * 1000.0 / static_cast<double>(freq);
}

double QpcSinceMs(int64_t startTicks) {
    return QpcToMs(QpcNow() - startTicks);
}

SystemMemory ReadSystemMemory() {
    SystemMemory out;
    PERFORMANCE_INFORMATION pi{};
    if (GetPerformanceInfo(&pi, sizeof(pi))) {
        const uint64_t page = static_cast<uint64_t>(pi.PageSize);
        out.pageSize = page;
        out.commitTotalBytes = static_cast<uint64_t>(pi.CommitTotal) * page;
        out.commitLimitBytes = static_cast<uint64_t>(pi.CommitLimit) * page;
        out.commitPeakBytes = static_cast<uint64_t>(pi.CommitPeak) * page;
        out.commitAvailableBytes =
            out.commitLimitBytes > out.commitTotalBytes ? out.commitLimitBytes - out.commitTotalBytes : 0;
        out.physicalTotalBytes = static_cast<uint64_t>(pi.PhysicalTotal) * page;
        out.physicalAvailableBytes = static_cast<uint64_t>(pi.PhysicalAvailable) * page;
        out.systemCacheBytes = static_cast<uint64_t>(pi.SystemCache) * page;
        out.processCount = pi.ProcessCount;
        out.threadCount = pi.ThreadCount;
        out.handleCount = pi.HandleCount;
    }
    return out;
}

ProcessMemory ReadProcessMemory() {
    ProcessMemory out;
    PROCESS_MEMORY_COUNTERS_EX pmc{};
    if (GetProcessMemoryInfo(GetCurrentProcess(), reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&pmc), sizeof(pmc))) {
        out.privateUsageBytes = static_cast<uint64_t>(pmc.PrivateUsage);
        out.workingSetBytes = static_cast<uint64_t>(pmc.WorkingSetSize);
        out.pagefileUsageBytes = static_cast<uint64_t>(pmc.PagefileUsage);
        out.peakWorkingSetBytes = static_cast<uint64_t>(pmc.PeakWorkingSetSize);
        out.peakPagefileUsageBytes = static_cast<uint64_t>(pmc.PeakPagefileUsage);
        out.pageFaultCount = static_cast<uint64_t>(pmc.PageFaultCount);
    }
    DWORD handles = 0;
    if (GetProcessHandleCount(GetCurrentProcess(), &handles)) out.handleCount = handles;
    return out;
}

MemorySnapshot SnapshotMemory() {
    MemorySnapshot snap;
    snap.system = ReadSystemMemory();
    snap.process = ReadProcessMemory();
    return snap;
}

RangeQuerySummary SummarizeRange(const void* base, uint64_t bytes) {
    RangeQuerySummary out;
    const uintptr_t start = reinterpret_cast<uintptr_t>(base);
    const uintptr_t end = start + static_cast<uintptr_t>(bytes);
    uintptr_t cur = start;
    while (cur < end) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(reinterpret_cast<const void*>(cur), &mbi, sizeof(mbi)) != sizeof(mbi)) break;
        if (mbi.RegionSize == 0) break;
        uintptr_t regionEnd = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        if (regionEnd <= cur) break;
        const uintptr_t clippedEnd = regionEnd < end ? regionEnd : end;
        const uint64_t len = static_cast<uint64_t>(clippedEnd - cur);
        ++out.regionCount;
        if (len > out.largestRegionBytes) out.largestRegionBytes = len;
        switch (mbi.State) {
            case MEM_FREE: out.freeBytes += len; break;
            case MEM_RESERVE: out.reserveBytes += len; break;
            case MEM_COMMIT: out.commitBytes += len; break;
            default: break;
        }
        if (mbi.Type == MEM_MAPPED) out.mappedBytes += len;
        if (mbi.Type == MEM_IMAGE) out.imageBytes += len;
        if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE) out.privateCommitBytes += len;
        if (mbi.Protect == PAGE_WRITECOPY) out.copyOnWriteBytes += len;
        if (mbi.Protect == PAGE_NOACCESS) out.pageNoAccessBytes += len;
        cur = regionEnd;
    }
    return out;
}

LatencyStats SummarizeLatencies(std::vector<double> samplesMs) {
    LatencyStats out;
    if (samplesMs.empty()) return out;
    std::sort(samplesMs.begin(), samplesMs.end());
    out.count = samplesMs.size();
    out.minMs = samplesMs.front();
    out.maxMs = samplesMs.back();
    const double sum = std::accumulate(samplesMs.begin(), samplesMs.end(), 0.0);
    out.totalMs = sum;
    out.meanMs = sum / static_cast<double>(samplesMs.size());
    const size_t n = samplesMs.size();
    auto pick = [&](double q) {
        if (n == 1) return samplesMs[0];
        const double pos = q * static_cast<double>(n - 1);
        const size_t lo = static_cast<size_t>(pos);
        const size_t hi = lo + 1 < n ? lo + 1 : lo;
        const double frac = pos - static_cast<double>(lo);
        return samplesMs[lo] * (1.0 - frac) + samplesMs[hi] * frac;
    };
    out.p50Ms = pick(0.50);
    out.p95Ms = pick(0.95);
    return out;
}

std::string FormatIsoUtcNow() {
    SYSTEMTIME st{};
    GetSystemTime(&st);
    char buf[40];
    std::snprintf(buf, sizeof(buf), "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ", st.wYear, st.wMonth, st.wDay, st.wHour,
                  st.wMinute, st.wSecond, st.wMilliseconds);
    return std::string(buf);
}

}  // namespace chrix::memory
