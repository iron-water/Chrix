// SPDX-License-Identifier: GPL-2.0-or-later
// P0-07 / E3: 1/4/8/16 machines x 4 GiB, 1 MiB sparse MapViewOfFile3(PAGE_WRITECOPY)
// sections mapped into real WHP GPA space, with writes, queries, reclaim and a
// conservative commit-reserve stop-loss.
//
// Host-only backend: all N sparse views live in this process.
// WHP backend: this Windows build rejects WHvMapGpaRange on a second live
// partition in the same process (HRESULT 0xC0370008), so each machine runs in
// its own worker process with one partition - the same layout Chrix uses for
// per-machine Workers. The worker inherits the baseline section handle and is
// driven over pipes (mapped -> write -> query -> release).
#include "experiments.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

namespace chrix::memory {

namespace {

inline constexpr double kMiB = 1024.0 * 1024.0;
inline constexpr size_t kFaultSampleCap = 500000;
inline constexpr DWORD kEventTimeoutMs = 300000;

struct StopState {
    bool triggered = false;
    uint32_t atMachines = 0;
    StopReason reason = StopReason::None;
    std::string detail;
    Json checkpoints = Json::array();
};

bool CommitLimitFailure(DWORD err) {
    return err == ERROR_COMMITMENT_LIMIT || err == ERROR_NOT_ENOUGH_MEMORY || err == ERROR_NO_SYSTEM_RESOURCES;
}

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

void PushCheckpoint(StopState& stop, const char* phase, uint32_t machines, int vmIndex, const HeadroomDecision& d,
                    const MemorySnapshot& snap, bool allowed) {
    Json cp = Json::object();
    cp.set("phase", phase);
    cp.set("machines", machines);
    if (vmIndex >= 0) cp.set("vmIndex", static_cast<uint32_t>(vmIndex));
    cp.set("allowed", allowed);
    cp.set("reason", StopReasonName(d.reason));
    cp.set("freeCommitBytes", snap.system.commitAvailableBytes);
    cp.set("reserveBytes", d.commitReserveBytes);
    cp.set("requiredBytes", d.requiredBytes);
    cp.set("processPrivateBytes", snap.process.privateUsageBytes);
    if (!allowed && !d.detail.empty()) cp.set("detail", d.detail);
    stop.checkpoints.push(std::move(cp));
}

void Fail(StopState& stop, StopReason reason, uint32_t machines, const std::string& detail) {
    if (stop.triggered) return;
    stop.triggered = true;
    stop.reason = reason;
    stop.atMachines = machines;
    stop.detail = detail;
}

// ---------------------------------------------------------------------------
// Shared write / query plans (host-only in-process VMs and WHP workers).
// ---------------------------------------------------------------------------

struct WritePlanResult {
    bool stopped = false;
    StopReason reason = StopReason::None;
    std::string detail;
    uint64_t pagesTouched = 0;
    uint64_t bytesDirtied = 0;
    double writeMs = 0;
    uint32_t holePagesCommitted = 0;
    uint64_t holeCommitBytes = 0;
    double holeCommitMs = 0;
    double holeWriteMs = 0;
};

WritePlanResult RunWritePlan(const Config& cfg, const SparseView& view, std::vector<double>& faultSamples) {
    WritePlanResult res;
    std::vector<uintptr_t> chunkAddrs;
    chunkAddrs.reserve(static_cast<size_t>(view.mappedBytes / kChunkBytes));
    for (const SparseRun& run : view.runs) {
        if (!run.mapped) continue;
        for (uint64_t off = 0; off + kChunkBytes <= run.length; off += kChunkBytes) {
            chunkAddrs.push_back(run.address + static_cast<uintptr_t>(off));
        }
    }
    if (chunkAddrs.empty()) return res;

    uint64_t planned = cfg.writeFull ? view.mappedBytes : static_cast<uint64_t>(cfg.writeMiBPerVm * kMiB);
    if (planned > view.mappedBytes) planned = view.mappedBytes;
    planned &= ~(kPageBytes - 1);
    uint64_t pages = planned / kPageBytes;
    const uint64_t maxPages = static_cast<uint64_t>(chunkAddrs.size()) * (kChunkBytes / kPageBytes);
    if (pages > maxPages) pages = maxPages;

    const int64_t t0 = QpcNow();
    const size_t chunkCount = chunkAddrs.size();
    for (uint64_t p = 0; p < pages; ++p) {
        if ((p & 255u) == 0) {
            const HeadroomDecision d = CheckHeadroom(cfg, SnapshotMemory(), kChunkBytes);
            if (!d.allowed) {
                res.stopped = true;
                res.reason = d.reason;
                res.detail = d.detail;
                break;
            }
        }
        const size_t chunkIdx = static_cast<size_t>(p % chunkCount);
        const uint64_t pageSlot = p / chunkCount;
        if (pageSlot >= kChunkBytes / kPageBytes) break;
        const uintptr_t addr = chunkAddrs[chunkIdx] + static_cast<uintptr_t>(pageSlot * kPageBytes);
        const uint64_t pattern = 0x9E3779B97F4A7C15ULL * (p + 1u);
        const int64_t tw = QpcNow();
        *reinterpret_cast<volatile uint64_t*>(addr) = pattern;
        const double dt = QpcSinceMs(tw);
        if (faultSamples.size() < kFaultSampleCap) faultSamples.push_back(dt);
        ++res.pagesTouched;
        res.bytesDirtied += kPageBytes;
    }
    res.writeMs = QpcSinceMs(t0);

    if (!res.stopped && cfg.holePagesPerVm > 0) {
        std::vector<uintptr_t> holeChunks;
        for (const SparseRun& run : view.runs) {
            if (run.mapped) continue;
            for (uint64_t off = 0; off + kHoleCommitBytes <= run.length; off += kHoleCommitBytes) {
                holeChunks.push_back(run.address + static_cast<uintptr_t>(off));
            }
        }
        const uint32_t want = std::min<uint32_t>(cfg.holePagesPerVm, static_cast<uint32_t>(holeChunks.size()));
        for (uint32_t h = 0; h < want; ++h) {
            const HeadroomDecision d = CheckHeadroom(cfg, SnapshotMemory(), kHoleCommitBytes);
            if (!d.allowed) {
                res.stopped = true;
                res.reason = d.reason;
                res.detail = d.detail;
                break;
            }
            const size_t idx = static_cast<size_t>((static_cast<uint64_t>(h) * holeChunks.size()) / want);
            const uintptr_t addr = holeChunks[idx];
            std::string err;
            const int64_t tc = QpcNow();
            void* mem = CommitHoleChunk(addr, static_cast<size_t>(kHoleCommitBytes), &err);
            res.holeCommitMs += QpcSinceMs(tc);
            if (!mem) {
                res.stopped = true;
                res.reason = StopReason::CommitmentLimitError;
                res.detail = err;
                break;
            }
            const int64_t tw = QpcNow();
            *reinterpret_cast<volatile uint64_t*>(mem) = 0xC0DE0000ULL + h;
            res.holeWriteMs += QpcSinceMs(tw);
            ++res.holePagesCommitted;
            res.holeCommitBytes += kHoleCommitBytes;
        }
    }
    return res;
}

struct QueryOutcome {
    HRESULT dirtyHr = S_OK;
    HRESULT dirtyFullHr = S_OK;
    HRESULT countersHr = S_OK;
    uint64_t dirtyPages = 0;
    uint64_t dirtyPagesSecond = 0;
    uint64_t dirtyFullPages = 0;
    double queryMs = 0;
    WHV_PARTITION_MEMORY_COUNTERS counters{};
};

QueryOutcome RunQuery(WhpPartition& partition, const SparseView& view, uint64_t vmBytes,
                      std::vector<uint64_t>& bitmapBuffer) {
    QueryOutcome out;
    const uint64_t bitmapBytes = vmBytes / kPageBytes / 8;
    const uint32_t wordCount = static_cast<uint32_t>((bitmapBytes + 7) / 8);
    if (bitmapBuffer.size() < wordCount) bitmapBuffer.resize(wordCount);

    std::fill(bitmapBuffer.begin(), bitmapBuffer.begin() + wordCount, 0ULL);
    const int64_t tFull = QpcNow();
    out.dirtyFullHr =
        partition.QueryDirtyBitmap(0, vmBytes, bitmapBuffer.data(), static_cast<uint32_t>(bitmapBytes));
    const double fullMs = QpcSinceMs(tFull);
    if (SUCCEEDED(out.dirtyFullHr)) out.dirtyFullPages = CountBits(bitmapBuffer.data(), wordCount);

    uint64_t firstPass = 0;
    uint64_t secondPass = 0;
    double queryMs = 0;
    for (int pass = 0; pass < 2; ++pass) {
        for (const SparseRun& run : view.runs) {
            if (!run.mapped) continue;
            const uint32_t bytes = static_cast<uint32_t>(run.length / kPageBytes / 8);
            const uint32_t words = (bytes + 7) / 8;
            std::fill(bitmapBuffer.begin(), bitmapBuffer.begin() + words, 0ULL);
            const int64_t t = QpcNow();
            const HRESULT hr = partition.QueryDirtyBitmap(run.offset, run.length, bitmapBuffer.data(), bytes);
            queryMs += QpcSinceMs(t);
            if (pass == 0 && FAILED(hr) && SUCCEEDED(out.dirtyHr)) out.dirtyHr = hr;
            if (SUCCEEDED(hr)) {
                const uint64_t pages = CountBits(bitmapBuffer.data(), words);
                if (pass == 0) firstPass += pages; else secondPass += pages;
            }
        }
    }
    out.dirtyPages = firstPass;
    out.dirtyPagesSecond = secondPass;
    out.queryMs = queryMs + fullMs;
    out.countersHr = partition.MemoryCounters(&out.counters);
    return out;
}

// ---------------------------------------------------------------------------
// Worker protocol helpers (text lines of `event key=value ...`).
// ---------------------------------------------------------------------------

class EventLine {
public:
    explicit EventLine(const char* name) : text_(name) {}
    EventLine& u64(const char* key, uint64_t v) {
        text_ += ' ';
        text_ += key;
        text_ += '=';
        text_ += std::to_string(v);
        return *this;
    }
    EventLine& dbl(const char* key, double v) {
        char buf[48];
        std::snprintf(buf, sizeof(buf), "%.9g", v);
        text_ += ' ';
        text_ += key;
        text_ += '=';
        text_ += buf;
        return *this;
    }
    EventLine& str(const char* key, const std::string& v) {
        text_ += ' ';
        text_ += key;
        text_ += '=';
        text_ += v;
        return *this;
    }
    const std::string& text() const { return text_; }

private:
    std::string text_;
};

void EmitEvent(const EventLine& line) {
    std::fputs(line.text().c_str(), stdout);
    std::fputc('\n', stdout);
    std::fflush(stdout);
}

struct Event {
    std::string name;
    std::vector<std::pair<std::string, std::string>> fields;

    const std::string* find(const char* key) const {
        for (const auto& kv : fields) {
            if (kv.first == key) return &kv.second;
        }
        return nullptr;
    }
    uint64_t getU64(const char* key, uint64_t fallback = 0) const {
        const std::string* v = find(key);
        if (!v) return fallback;
        return _strtoui64(v->c_str(), nullptr, 10);
    }
    double getDouble(const char* key, double fallback = 0.0) const {
        const std::string* v = find(key);
        if (!v) return fallback;
        return std::strtod(v->c_str(), nullptr);
    }
    std::string getStr(const char* key, const char* fallback = "") const {
        const std::string* v = find(key);
        return v ? *v : std::string(fallback);
    }
};

bool ParseEvent(const std::string& line, Event& ev) {
    ev = Event{};
    size_t i = 0;
    while (i < line.size()) {
        while (i < line.size() && (line[i] == ' ' || line[i] == '\r' || line[i] == '\n')) ++i;
        size_t start = i;
        while (i < line.size() && line[i] != ' ' && line[i] != '\r' && line[i] != '\n') ++i;
        if (i == start) break;
        std::string token = line.substr(start, i - start);
        if (ev.name.empty()) {
            ev.name = token;
        } else {
            const size_t eq = token.find('=');
            if (eq == std::string::npos) {
                ev.fields.emplace_back(token, std::string());
            } else {
                ev.fields.emplace_back(token.substr(0, eq), token.substr(eq + 1));
            }
        }
    }
    return !ev.name.empty();
}

bool WriteLine(HANDLE pipe, const char* text) {
    const size_t len = std::strlen(text);
    DWORD written = 0;
    return WriteFile(pipe, text, static_cast<DWORD>(len), &written, nullptr) && written == len;
}

bool ReadLineTimeout(HANDLE pipe, std::string& line, DWORD timeoutMs) {
    line.clear();
    const ULONGLONG deadline = GetTickCount64() + timeoutMs;
    std::string buffer;
    while (true) {
        DWORD avail = 0;
        if (!PeekNamedPipe(pipe, nullptr, 0, nullptr, &avail, nullptr)) return false;
        if (avail > 0) {
            char chunk[512];
            DWORD got = 0;
            const DWORD want = avail < sizeof(chunk) ? avail : static_cast<DWORD>(sizeof(chunk));
            if (!ReadFile(pipe, chunk, want, &got, nullptr) || got == 0) return false;
            buffer.append(chunk, got);
            const size_t nl = buffer.find('\n');
            if (nl != std::string::npos) {
                line = buffer.substr(0, nl);
                return true;
            }
            continue;
        }
        if (GetTickCount64() >= deadline) return false;
        if (WaitForSingleObject(pipe, 2) == WAIT_FAILED) {
            // A pipe handle is not waitable; fall back to a short sleep poll.
            Sleep(1);
        }
    }
}

struct ChildProc {
    HANDLE process = nullptr;
    HANDLE inWrite = nullptr;
    HANDLE outRead = nullptr;
    DWORD pid = 0;

    ChildProc() = default;
    ChildProc(const ChildProc&) = delete;
    ChildProc& operator=(const ChildProc&) = delete;

    void Close() {
        if (inWrite) {
            CloseHandle(inWrite);
            inWrite = nullptr;
        }
        if (outRead) {
            CloseHandle(outRead);
            outRead = nullptr;
        }
        if (process) {
            if (WaitForSingleObject(process, 10000) == WAIT_TIMEOUT) {
                TerminateProcess(process, 1);
                WaitForSingleObject(process, 5000);
            }
            CloseHandle(process);
            process = nullptr;
        }
    }
    ~ChildProc() { Close(); }
};

std::wstring WidenAscii(const std::string& s) {
    std::wstring w;
    w.reserve(s.size());
    for (char c : s) w.push_back(static_cast<wchar_t>(static_cast<unsigned char>(c)));
    return w;
}

bool SpawnWorkerProcess(HANDLE sectionHandle, const Config& cfg, ChildProc& child, std::string* error) {
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE inRead = nullptr, inWrite = nullptr, outRead = nullptr, outWrite = nullptr;
    if (!CreatePipe(&inRead, &inWrite, &sa, 0) || !CreatePipe(&outRead, &outWrite, &sa, 0)) {
        *error = "CreatePipe failed";
        if (inRead) CloseHandle(inRead);
        if (inWrite) CloseHandle(inWrite);
        if (outRead) CloseHandle(outRead);
        if (outWrite) CloseHandle(outWrite);
        return false;
    }
    SetHandleInformation(inWrite, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(outRead, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(sectionHandle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    HANDLE nulDev = CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING,
                                FILE_ATTRIBUTE_NORMAL, nullptr);
    if (!nulDev) {
        *error = "CreateFileW(NUL) failed";
        CloseHandle(inRead); CloseHandle(inWrite); CloseHandle(outRead); CloseHandle(outWrite);
        return false;
    }
    HANDLE inherit[4] = {inRead, outWrite, sectionHandle, nulDev};
    const DWORD inheritCount = 4;

    wchar_t exePath[MAX_PATH];
    const DWORD exeLen = GetModuleFileNameW(nullptr, exePath, MAX_PATH);
    if (exeLen == 0 || exeLen >= MAX_PATH) {
        *error = "GetModuleFileNameW failed";
        CloseHandle(inRead); CloseHandle(inWrite); CloseHandle(outRead); CloseHandle(outWrite);
        return false;
    }
    char handleText[32];
    std::snprintf(handleText, sizeof(handleText), "%llu",
                  static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(sectionHandle)));
    char num[64];
    std::string args = "--worker-e3 --section-handle ";
    args += handleText;
    std::snprintf(num, sizeof(num), " --gib %.9g", cfg.gibPerVm);
    args += num;
    std::snprintf(num, sizeof(num), " --allocated-percent %.9g", cfg.allocatedPercent);
    args += num;
    std::snprintf(num, sizeof(num), " --seed %u", cfg.seed);
    args += num;
    std::snprintf(num, sizeof(num), " --write-mib %.9g", cfg.writeMiBPerVm);
    args += num;
    if (cfg.writeFull) args += " --write-full";
    std::snprintf(num, sizeof(num), " --hole-pages %u", cfg.holePagesPerVm);
    args += num;
    std::snprintf(num, sizeof(num), " --min-free-commit-mib %.9g", cfg.minFreeCommitMiB);
    args += num;
    std::snprintf(num, sizeof(num), " --max-process-private-mib %.9g", cfg.maxProcessPrivateMiB);
    args += num;
    std::snprintf(num, sizeof(num), " --projection-overhead-mib %.9g", cfg.projectionOverheadMiBPerVm);
    args += num;

    std::wstring exeW(exePath, exeLen);
    std::wstring cmdW = L"\"" + exeW + L"\" " + WidenAscii(args);
    std::vector<wchar_t> cmd(cmdW.begin(), cmdW.end());
    cmd.push_back(L'\0');

    SIZE_T attrSize = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &attrSize);
    std::vector<BYTE> attrStorage(attrSize);
    LPPROC_THREAD_ATTRIBUTE_LIST attrs = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attrStorage.data());
    bool attrOk = InitializeProcThreadAttributeList(attrs, 1, 0, &attrSize) != FALSE;
    if (attrOk) {
        attrOk = UpdateProcThreadAttribute(attrs, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherit,
                                           sizeof(HANDLE) * inheritCount, nullptr, nullptr) != FALSE;
    }

    STARTUPINFOEXW si{};
    si.StartupInfo.cb = sizeof(si);
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.StartupInfo.wShowWindow = SW_HIDE;
    si.StartupInfo.hStdInput = inRead;
    si.StartupInfo.hStdOutput = outWrite;
    si.StartupInfo.hStdError = nulDev;
    si.lpAttributeList = attrOk ? attrs : nullptr;
    PROCESS_INFORMATION pi{};
    const DWORD flags = (attrOk ? EXTENDED_STARTUPINFO_PRESENT : 0) | CREATE_NO_WINDOW;
    const BOOL ok = CreateProcessW(exePath, cmd.data(), nullptr, nullptr, TRUE, flags, nullptr, nullptr, &si.StartupInfo,
                                   &pi);
    if (attrOk) DeleteProcThreadAttributeList(attrs);
    CloseHandle(inRead);
    CloseHandle(outWrite);
    CloseHandle(nulDev);
    if (!ok) {
        char buf[96];
        std::snprintf(buf, sizeof(buf), "CreateProcessW failed (%lu)", GetLastError());
        *error = buf;
        CloseHandle(inWrite);
        CloseHandle(outRead);
        return false;
    }
    CloseHandle(pi.hThread);
    child.process = pi.hProcess;
    child.pid = pi.dwProcessId;
    child.inWrite = inWrite;
    child.outRead = outRead;
    return true;
}

// Reads the next event from a worker; on `error` fills `errorText`.
bool NextEvent(ChildProc& child, Event& ev, std::string* errorText) {
    std::string line;
    if (!ReadLineTimeout(child.outRead, line, kEventTimeoutMs)) {
        *errorText = "worker event timeout or closed pipe";
        return false;
    }
    if (!ParseEvent(line, ev)) {
        *errorText = "unparsable worker event: " + line.substr(0, 120);
        return false;
    }
    if (ev.name == "error") {
        *errorText = ev.getStr("stage", "?") + ": " + ev.getStr("message", "worker error");
        return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Per-level aggregation helpers.
// ---------------------------------------------------------------------------

struct MapTotals {
    uint64_t reserveCalls = 0, splitCalls = 0, mapViewCalls = 0, holeCalls = 0;
    uint64_t mappedRuns = 0, holeRuns = 0, mappedBytes = 0, holeBytes = 0;
    double reserveMs = 0, splitMs = 0, mapViewMs = 0, holeMs = 0, sparseMapMs = 0;
    double partitionCreateMs = 0;
    uint64_t whpMapCalls = 0;
    double whpMapMs = 0;
    uint64_t whpUnmapCalls = 0;
    double whpUnmapMs = 0;
};

Json MapTotalsJson(const MapTotals& t, uint32_t created, bool perVm) {
    const double d = created > 0 ? static_cast<double>(created) : 1.0;
    Json o = Json::object();
    auto num = [&](const char* key, uint64_t v) { o.set(key, perVm ? Json(static_cast<double>(v) / d) : Json(v)); };
    auto ms = [&](const char* key, double v) { o.set(key, perVm ? v / d : v); };
    num("reserveCalls", t.reserveCalls);
    num("splitCalls", t.splitCalls);
    num("mapViewCalls", t.mapViewCalls);
    num("holeCalls", t.holeCalls);
    num("mappedRuns", t.mappedRuns);
    num("holeRuns", t.holeRuns);
    num("mappedBytes", t.mappedBytes);
    num("holeBytes", t.holeBytes);
    ms("reserveMs", t.reserveMs);
    ms("splitMs", t.splitMs);
    ms("mapViewMs", t.mapViewMs);
    ms("holeMs", t.holeMs);
    ms("sparseMapMs", t.sparseMapMs);
    ms("partitionCreateMs", t.partitionCreateMs);
    num("whpMapCalls", t.whpMapCalls);
    ms("whpMapMs", t.whpMapMs);
    if (!perVm) {
        o.set("whpUnmapCalls", t.whpUnmapCalls);
        o.set("whpUnmapMs", t.whpUnmapMs);
    }
    return o;
}

void AddViewToTotals(const SparseView& view, MapTotals& t) {
    t.reserveCalls += view.reserveCalls;
    t.splitCalls += view.splitCalls;
    t.mapViewCalls += view.mapViewCalls;
    t.holeCalls += view.holeCalls;
    t.mappedRuns += view.mappedRuns;
    t.holeRuns += view.holeRuns;
    t.mappedBytes += view.mappedBytes;
    t.holeBytes += view.holeBytes;
    t.reserveMs += view.reserveMs;
    t.splitMs += view.splitMs;
    t.mapViewMs += view.mapViewMs;
    t.holeMs += view.holeMs;
    t.sparseMapMs += view.totalMs;
}

void AddWhpUnmap(const struct WorkerSlot& w, MapTotals& t);

// ---------------------------------------------------------------------------
// Host-only in-process VM slot.
// ---------------------------------------------------------------------------

struct HostVm {
    SparseView view;
};

void DestroyHostVm(HostVm& vm) {
    ReleaseSparseView(vm.view);
}

// ---------------------------------------------------------------------------
// WHP worker result (parsed from the child's events).
// ---------------------------------------------------------------------------

struct WorkerSlot {
    ChildProc proc;
    bool spawned = false;
    bool mapped = false;
    bool written = false;
    bool queried = false;
    bool reclaimed = false;
    bool failed = false;
    std::string error;

    // memory (absolute private commit reported by the worker)
    uint64_t basePrivate = 0;
    uint64_t afterMapPrivate = 0;
    uint64_t afterWritePrivate = 0;
    uint64_t afterQueryPrivate = 0;
    uint64_t afterReclaimPrivate = 0;
    // map
    SparseView view;          // only counts/timings are populated by the parent
    double partitionCreateMs = 0;
    uint64_t whpMapCalls = 0;
    double whpMapMs = 0;
    // write
    uint64_t pagesTouched = 0;
    uint64_t bytesDirtied = 0;
    double writeMs = 0;
    uint32_t holePagesCommitted = 0;
    uint64_t holeCommitBytes = 0;
    double holeCommitMs = 0;
    double holeWriteMs = 0;
    LatencyStats fault;
    bool writeStopped = false;
    std::string writeStopReason;
    // query
    QueryOutcome query;
    // reclaim
    uint64_t whpUnmapCalls = 0;
    double whpUnmapMs = 0;
};

void ParseMappedEvent(const Event& ev, WorkerSlot& w) {
    w.basePrivate = ev.getU64("base");
    w.afterMapPrivate = ev.getU64("private");
    w.view.totalMs = ev.getDouble("sparseMs");
    w.view.reserveCalls = static_cast<uint32_t>(ev.getU64("reserveCalls"));
    w.view.splitCalls = static_cast<uint32_t>(ev.getU64("splitCalls"));
    w.view.mapViewCalls = static_cast<uint32_t>(ev.getU64("mapViewCalls"));
    w.view.holeCalls = static_cast<uint32_t>(ev.getU64("holeCalls"));
    w.view.mappedRuns = static_cast<uint32_t>(ev.getU64("mappedRuns"));
    w.view.holeRuns = static_cast<uint32_t>(ev.getU64("holeRuns"));
    w.view.mappedBytes = ev.getU64("mappedBytes");
    w.view.holeBytes = ev.getU64("holeBytes");
    w.view.reserveMs = ev.getDouble("reserveMs");
    w.view.splitMs = ev.getDouble("splitMs");
    w.view.mapViewMs = ev.getDouble("mapViewMs");
    w.view.holeMs = ev.getDouble("holeMs");
    w.partitionCreateMs = ev.getDouble("partitionMs");
    w.whpMapCalls = ev.getU64("whpMapCalls");
    w.whpMapMs = ev.getDouble("whpMapMs");
    w.mapped = true;
}

void ParseWrittenEvent(const Event& ev, WorkerSlot& w) {
    w.afterWritePrivate = ev.getU64("private");
    w.pagesTouched = ev.getU64("pages");
    w.bytesDirtied = ev.getU64("bytes");
    w.writeMs = ev.getDouble("writeMs");
    w.holePagesCommitted = static_cast<uint32_t>(ev.getU64("holePages"));
    w.holeCommitBytes = ev.getU64("holeCommitBytes");
    w.holeCommitMs = ev.getDouble("holeCommitMs");
    w.holeWriteMs = ev.getDouble("holeWriteMs");
    w.fault.count = ev.getU64("faultCount");
    w.fault.totalMs = ev.getDouble("faultTotalMs");
    w.fault.minMs = ev.getDouble("faultMinMs");
    w.fault.p50Ms = ev.getDouble("faultP50Ms");
    w.fault.p95Ms = ev.getDouble("faultP95Ms");
    w.fault.maxMs = ev.getDouble("faultMaxMs");
    w.fault.meanMs = ev.getDouble("faultMeanMs");
    w.writeStopped = ev.getU64("stopped") != 0;
    w.writeStopReason = ev.getStr("stopReason", "none");
    w.written = true;
}

void ParseQueriedEvent(const Event& ev, WorkerSlot& w) {
    w.afterQueryPrivate = ev.getU64("private");
    w.query.dirtyPages = ev.getU64("dirty");
    w.query.dirtyPagesSecond = ev.getU64("dirtySecond");
    w.query.dirtyFullPages = ev.getU64("dirtyFull");
    w.query.queryMs = ev.getDouble("dirtyMs");
    auto toHr = [](const std::string& s) -> HRESULT {
        return static_cast<HRESULT>(std::strtoul(s.c_str(), nullptr, 0));
    };
    w.query.dirtyHr = toHr(ev.getStr("firstHr", "0x00000000"));
    w.query.dirtyFullHr = toHr(ev.getStr("fullHr", "0x00000000"));
    w.query.countersHr = toHr(ev.getStr("countersHr", "0x00000000"));
    w.query.counters.Mapped4KPageCount = ev.getU64("mapped4K");
    w.query.counters.Mapped2MPageCount = ev.getU64("mapped2M");
    w.query.counters.Mapped1GPageCount = ev.getU64("mapped1G");
    w.queried = true;
}

void ParseReclaimedEvent(const Event& ev, WorkerSlot& w) {
    w.afterReclaimPrivate = ev.getU64("private");
    w.whpUnmapCalls = ev.getU64("unmapCalls");
    w.whpUnmapMs = ev.getDouble("unmapMs");
    w.reclaimed = true;
}

// Sends "release" and waits for the "reclaimed" event, then waits for exit.
void ReleaseWorker(WorkerSlot& w) {
    if (!w.spawned) return;
    if (!w.reclaimed) {
        if (WriteLine(w.proc.inWrite, "release\n")) {
            Event ev;
            std::string err;
            if (NextEvent(w.proc, ev, &err)) {
                if (ev.name == "reclaimed") ParseReclaimedEvent(ev, w);
            }
        }
    }
    w.proc.Close();
}

void AddWhpUnmap(const WorkerSlot& w, MapTotals& t) {
    t.whpUnmapCalls += w.whpUnmapCalls;
    t.whpUnmapMs += w.whpUnmapMs;
}

}  // namespace

// ---------------------------------------------------------------------------
// Worker process entry point (--worker-e3).
// ---------------------------------------------------------------------------

int RunE3WorkerMode(const Config& cfg, uintptr_t sectionHandle) {
    const uint64_t vmMiB = static_cast<uint64_t>(cfg.gibPerVm * 1024.0 + 0.5);
    const uint64_t vmBytes = vmMiB * kChunkBytes;
    const uint32_t chunkCount = static_cast<uint32_t>(vmBytes / kChunkBytes);

    auto fail = [](const char* stage, const std::string& message, HRESULT hr) {
        EventLine e("error");
        e.str("stage", stage).str("message", message.empty() ? "error" : message).str("hr", HrText(hr));
        EmitEvent(e);
        return 1;
    };

    WhpApi api;
    const WhpCapabilities caps = ProbeWhp(api);
    if (!caps.available()) return fail("init", "Windows Hypervisor Platform unavailable in worker", E_FAIL);
    const uint64_t basePrivate = ReadProcessMemory().privateUsageBytes;

    const int64_t tPart = QpcNow();
    WhpPartition partition;
    std::string perr;
    if (!partition.Create(api, 1, &perr)) return fail("partition", perr, partition.lastHr());
    const double partitionMs = QpcSinceMs(tPart);

    SparseView view;
    const ChunkBitmap bitmap = MakeRandomBitmap(chunkCount, cfg.allocatedPercent, cfg.seed);
    if (!MapSparseView(reinterpret_cast<HANDLE>(sectionHandle), vmBytes, bitmap, view)) {
        return fail("sparse_map", view.error, E_FAIL);
    }

    const int64_t tMap = QpcNow();
    uint32_t whpMapCalls = 0;
    for (const SparseRun& run : view.runs) {
        if (!run.mapped) continue;
        const HRESULT hr = partition.MapGpa(reinterpret_cast<void*>(run.address), run.offset, run.length,
                                            WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagWrite |
                                                WHvMapGpaRangeFlagTrackDirtyPages);
        ++whpMapCalls;
        if (FAILED(hr)) {
            char buf[160];
            std::snprintf(buf, sizeof(buf), "WHvMapGpaRange(gpa=0x%llx len=0x%llx) %s %s",
                          static_cast<unsigned long long>(run.offset), static_cast<unsigned long long>(run.length),
                          HrText(hr).c_str(), HrName(hr).c_str());
            return fail("gpa_map", buf, hr);
        }
    }
    const double whpMapMs = QpcSinceMs(tMap);

    {
        EventLine e("mapped");
        e.u64("base", basePrivate).u64("private", ReadProcessMemory().privateUsageBytes);
        e.dbl("sparseMs", view.totalMs).dbl("reserveMs", view.reserveMs).dbl("splitMs", view.splitMs);
        e.dbl("mapViewMs", view.mapViewMs).dbl("holeMs", view.holeMs);
        e.u64("reserveCalls", view.reserveCalls).u64("splitCalls", view.splitCalls);
        e.u64("mapViewCalls", view.mapViewCalls).u64("holeCalls", view.holeCalls);
        e.u64("mappedRuns", view.mappedRuns).u64("holeRuns", view.holeRuns);
        e.u64("mappedBytes", view.mappedBytes).u64("holeBytes", view.holeBytes);
        e.dbl("partitionMs", partitionMs).u64("whpMapCalls", whpMapCalls).dbl("whpMapMs", whpMapMs);
        EmitEvent(e);
    }

    char command[64];
    while (std::fgets(command, sizeof(command), stdin)) {
        if (std::strncmp(command, "write", 5) == 0) {
            std::vector<double> samples;
            const WritePlanResult r = RunWritePlan(cfg, view, samples);
            const LatencyStats ls = SummarizeLatencies(std::move(samples));
            EventLine e("written");
            e.u64("private", ReadProcessMemory().privateUsageBytes);
            e.u64("pages", r.pagesTouched).u64("bytes", r.bytesDirtied).dbl("writeMs", r.writeMs);
            e.u64("holePages", r.holePagesCommitted).u64("holeCommitBytes", r.holeCommitBytes);
            e.dbl("holeCommitMs", r.holeCommitMs).dbl("holeWriteMs", r.holeWriteMs);
            e.u64("faultCount", ls.count).dbl("faultTotalMs", ls.totalMs).dbl("faultMinMs", ls.minMs);
            e.dbl("faultP50Ms", ls.p50Ms).dbl("faultP95Ms", ls.p95Ms).dbl("faultMaxMs", ls.maxMs);
            e.dbl("faultMeanMs", ls.meanMs);
            e.u64("stopped", r.stopped ? 1 : 0).str("stopReason", StopReasonName(r.reason));
            EmitEvent(e);
            if (r.stopped) continue;
        } else if (std::strncmp(command, "query", 5) == 0) {
            std::vector<uint64_t> buffer;
            const QueryOutcome q = RunQuery(partition, view, vmBytes, buffer);
            EventLine e("queried");
            e.u64("private", ReadProcessMemory().privateUsageBytes);
            e.u64("dirty", q.dirtyPages).u64("dirtySecond", q.dirtyPagesSecond).u64("dirtyFull", q.dirtyFullPages);
            e.dbl("dirtyMs", q.queryMs);
            e.str("firstHr", HrText(q.dirtyHr)).str("fullHr", HrText(q.dirtyFullHr)).str("countersHr", HrText(q.countersHr));
            e.u64("mapped4K", q.counters.Mapped4KPageCount).u64("mapped2M", q.counters.Mapped2MPageCount);
            e.u64("mapped1G", q.counters.Mapped1GPageCount);
            EmitEvent(e);
        } else if (std::strncmp(command, "release", 7) == 0 || std::strncmp(command, "exit", 4) == 0) {
            const int64_t tr = QpcNow();
            uint64_t unmapCalls = 0;
            for (const SparseRun& run : view.runs) {
                if (!run.mapped) continue;
                partition.UnmapGpa(run.offset, run.length);
                ++unmapCalls;
            }
            const double unmapMs = QpcSinceMs(tr);
            partition.Close();
            ReleaseSparseView(view);
            EventLine e("reclaimed");
            e.u64("private", ReadProcessMemory().privateUsageBytes).u64("unmapCalls", unmapCalls).dbl("unmapMs", unmapMs);
            EmitEvent(e);
            return 0;
        }
    }
    // stdin closed: still reclaim cleanly.
    partition.Close();
    ReleaseSparseView(view);
    return 0;
}

// ---------------------------------------------------------------------------
// E3 driver (host-only in-process or WHP per-VM worker processes).
// ---------------------------------------------------------------------------

ExperimentOutcome RunE3(const Config& cfg, WhpApi& api, bool useWhp, const std::string& fallbackReason) {
    (void)api;
    ExperimentOutcome outcome;
    Json root = Json::object();
    const std::string backend = useWhp ? "whp" : "host-only";
    root.set("backend", backend);
    if (!fallbackReason.empty()) root.set("fallbackReason", fallbackReason);

    const uint64_t vmMiB = static_cast<uint64_t>(cfg.gibPerVm * 1024.0 + 0.5);
    const uint64_t vmBytes = vmMiB * kChunkBytes;
    const uint32_t chunkCount = static_cast<uint32_t>(vmBytes / kChunkBytes);
    root.set("gibPerVm", static_cast<double>(vmBytes) / (1024.0 * 1024.0 * 1024.0));
    root.set("vmBytes", vmBytes);
    root.set("execution", useWhp ? "per-vm-worker-processes" : "single-process-host-only");

    const StopLossPolicy policy = MakePolicy(cfg);
    const MemorySnapshot startSnap = SnapshotMemory();
    const ChunkBitmap bitmap = MakeRandomBitmap(chunkCount, cfg.allocatedPercent, cfg.seed);

    StopState stop;

    // ---- baseline section -------------------------------------------------
    Json baseline = Json::object();
    baseline.set("sectionBytes", vmBytes);
    baseline.set("allocatedPercent", cfg.allocatedPercent);
    baseline.set("allocatedChunks", bitmap.count());
    baseline.set("allocatedBytes", bitmap.bytes());
    baseline.set("fillMode", cfg.baselineFill);
    baseline.set("seed", cfg.seed);

    bool baselineOk = true;
    const int64_t tSection = QpcNow();
    // Pagefile-backed PAGE_READWRITE reserves commit for the whole section.
    const auto baselineRoom = CheckHeadroom(cfg, startSnap, vmBytes);
    PushCheckpoint(stop, "baseline-precheck", 0, -1, baselineRoom, startSnap, baselineRoom.allowed);
    HANDLE section = baselineRoom.allowed ? CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE,
                                        static_cast<DWORD>(vmBytes >> 32),
                                        static_cast<DWORD>(vmBytes & 0xFFFFFFFFULL), nullptr) : nullptr;
    baseline.set("sectionCreateMs", QpcSinceMs(tSection));
    double fillMs = 0;
    uint64_t filledBytes = 0;
    if (!baselineRoom.allowed) {
        Fail(stop, baselineRoom.reason, 0, baselineRoom.detail);
        baseline.set("error", baselineRoom.detail);
        baselineOk = false;
    } else if (!section) {
        baseline.set("error", "CreateFileMappingW failed");
        baselineOk = false;
    } else {
        const bool full = cfg.baselineFill == "full";
        const int64_t tFill = QpcNow();
        BYTE* base = static_cast<BYTE*>(MapViewOfFile(section, FILE_MAP_WRITE, 0, 0, static_cast<SIZE_T>(vmBytes)));
        if (!base) {
            baseline.set("error", "MapViewOfFile(FILE_MAP_WRITE) failed");
            baselineOk = false;
        } else {
            for (uint32_t c = 0; c < chunkCount; ++c) {
                if (!bitmap.test(c)) continue;
                BYTE* p = base + static_cast<uint64_t>(c) * kChunkBytes;
                if (full) {
                    std::memset(p, static_cast<int>(0xA0u + (c & 0x0Fu)), static_cast<size_t>(kChunkBytes));
                    filledBytes += kChunkBytes;
                } else {
                    *reinterpret_cast<volatile uint64_t*>(p) = 0xBABE000000000000ULL | c;
                    filledBytes += kPageBytes;
                }
            }
            UnmapViewOfFile(base);
            fillMs = QpcSinceMs(tFill);
        }
    }
    baseline.set("fillMs", fillMs);
    baseline.set("filledBytes", filledBytes);
    baseline.set("ok", baselineOk);
    root.set("baseline", std::move(baseline));

    const uint32_t holeChunksPerVm = std::min<uint32_t>(
        cfg.holePagesPerVm, static_cast<uint32_t>((vmBytes - bitmap.bytes()) / kHoleCommitBytes));
    const uint64_t expectedPerVm = bitmap.bytes() + static_cast<uint64_t>(holeChunksPerVm) * kHoleCommitBytes +
                                   policy.overheadBytesPerVm;

    Json levelsJson = Json::array();
    if (!baselineOk && baselineRoom.allowed) {
        Fail(stop, StopReason::MapFailure, 0, "baseline section setup failed");
        outcome.ok = false;
    } else {
        for (uint32_t machines : cfg.levels) {
            if (machines == 0) continue;
            Json level = Json::object();
            level.set("machines", machines);
            level.set("backend", backend);

            if (stop.triggered) {
                level.set("status", "skipped");
                level.set("reason", "stop_loss");
                level.set("created", 0);
                levelsJson.push(std::move(level));
                continue;
            }

            const MemorySnapshot before = SnapshotMemory();
            const HeadroomDecision pre = CheckHeadroom(cfg, before, expectedPerVm * machines);
            PushCheckpoint(stop, "level-precheck", machines, -1, pre, before, pre.allowed);
            if (!pre.allowed) {
                Fail(stop, pre.reason, machines, pre.detail);
                level.set("status", "stopped");
                level.set("stopReason", StopReasonName(pre.reason));
                level.set("stopDetail", pre.detail);
                level.set("created", 0);
                levelsJson.push(std::move(level));
                continue;
            }

            uint32_t created = 0;
            std::string levelError;
            StopReason levelStopReason = StopReason::None;
            MapTotals totals;
            MemorySnapshot afterMap{}, afterWrite{}, afterQuery{};
            double mapPhaseMs = 0, writePhaseMs = 0, queryPhaseMs = 0, reclaimPhaseMs = 0;
            uint64_t pagesTouched = 0, bytesDirtied = 0, holeCommitBytes = 0;
            uint32_t holePagesCommitted = 0;
            double holeCommitMs = 0, holeWriteMs = 0;
            LatencyStats fault{};
            uint64_t dirtyPagesTotal = 0, dirtyPagesSecondTotal = 0, dirtyFullPagesTotal = 0;
            HRESULT dirtyHrFirst = S_OK, dirtyFullHrFirst = S_OK, countersHrFirst = S_OK;
            uint64_t mapped4K = 0, mapped2M = 0, mapped1G = 0;
            double dirtyQueryMs = 0;
            RangeQuerySummary rangeSummary{};
            bool haveRangeSummary = false;
            uint64_t workersBasePrivate = 0, workersAfterMap = 0, workersAfterWrite = 0, workersAfterQuery = 0,
                     workersAfterReclaim = 0;
            uint32_t workerProcesses = 0;

            const int64_t tMapPhase = QpcNow();
            if (useWhp) {
                std::vector<WorkerSlot> workers(machines);
                for (uint32_t i = 0; i < machines; ++i) {
                    const MemorySnapshot snap = SnapshotMemory();
                    const HeadroomDecision d = CheckHeadroom(cfg, snap, expectedPerVm);
                    PushCheckpoint(stop, "vm-map", machines, static_cast<int>(i), d, snap, d.allowed);
                    if (!d.allowed) {
                        Fail(stop, d.reason, machines, d.detail);
                        levelStopReason = d.reason;
                        break;
                    }
                    WorkerSlot& w = workers[i];
                    std::string serr;
                    if (!SpawnWorkerProcess(section, cfg, w.proc, &serr)) {
                        w.failed = true;
                        w.error = "spawn: " + serr;
                    } else {
                        w.spawned = true;
                        ++workerProcesses;
                    }
                    Event ev;
                    if (!w.failed && !NextEvent(w.proc, ev, &serr)) {
                        w.failed = true;
                        w.error = serr;
                    }
                    if (!w.failed && ev.name == "mapped") {
                        ParseMappedEvent(ev, w);
                        ++created;
                    } else {
                        if (!w.failed) {
                            w.failed = true;
                            w.error = "unexpected worker event: " + ev.name;
                        }
                        if (!w.error.empty()) {
                            if (w.error.find("sparse_map") != std::string::npos ||
                                w.error.find("commit") != std::string::npos) {
                                Fail(stop, StopReason::CommitmentLimitError, machines, w.error);
                                levelStopReason = StopReason::CommitmentLimitError;
                            } else {
                                Fail(stop, StopReason::MapFailure, machines, w.error);
                                levelStopReason = StopReason::MapFailure;
                            }
                            levelError = w.error;
                        }
                        break;
                    }
                }
                mapPhaseMs = QpcSinceMs(tMapPhase);
                afterMap = SnapshotMemory();

                if (created > 0) {
                    // write phase
                    const int64_t tW = QpcNow();
                    for (uint32_t i = 0; i < created; ++i) {
                        WorkerSlot& w = workers[i];
                        if (!WriteLine(w.proc.inWrite, "write\n")) {
                            w.failed = true;
                            w.error = "write command failed";
                            Fail(stop, StopReason::MapFailure, machines, w.error);
                            levelStopReason = stop.reason;
                            break;
                        }
                        Event ev;
                        std::string werr;
                        if (!NextEvent(w.proc, ev, &werr) || ev.name != "written") {
                            w.failed = true;
                            w.error = werr.empty() ? "write event failed" : werr;
                            Fail(stop, StopReason::MapFailure, machines, w.error);
                            levelStopReason = stop.reason;
                            break;
                        }
                        ParseWrittenEvent(ev, w);
                        if (w.writeStopped) {
                            // Child-side stop-loss check fired (e.g. reserve dipped mid-write).
                            StopReason ws = StopReasonFromName(w.writeStopReason);
                            if (ws == StopReason::None) ws = StopReason::CommitReserve;
                            Fail(stop, ws, machines, "worker write stopped: " + w.writeStopReason);
                            levelStopReason = stop.reason;
                            break;
                        }
                    }
                    writePhaseMs = QpcSinceMs(tW);
                    afterWrite = SnapshotMemory();

                    // query phase
                    const int64_t tQ = QpcNow();
                    for (uint32_t i = 0; i < created; ++i) {
                        WorkerSlot& w = workers[i];
                        if (w.failed) continue;
                        if (!WriteLine(w.proc.inWrite, "query\n")) {
                            w.error = "query command failed";
                            continue;
                        }
                        Event ev;
                        std::string qerr;
                        if (NextEvent(w.proc, ev, &qerr) && ev.name == "queried") ParseQueriedEvent(ev, w);
                    }
                    queryPhaseMs = QpcSinceMs(tQ);
                    afterQuery = SnapshotMemory();
                }
                for (uint32_t i = 0; i < created; ++i) {
                    WorkerSlot& w = workers[i];
                    if (w.mapped) {
                        AddViewToTotals(w.view, totals);
                        totals.partitionCreateMs += w.partitionCreateMs;
                        totals.whpMapCalls += w.whpMapCalls;
                        totals.whpMapMs += w.whpMapMs;
                    }
                    if (w.written) {
                        pagesTouched += w.pagesTouched;
                        bytesDirtied += w.bytesDirtied;
                        holePagesCommitted += w.holePagesCommitted;
                        holeCommitBytes += w.holeCommitBytes;
                        holeCommitMs += w.holeCommitMs;
                        holeWriteMs += w.holeWriteMs;
                    }
                }
                // Combine fault latency summaries (percentiles weighted by sample count).
                {
                    uint64_t totalCount = 0;
                    double weightedP50 = 0, weightedP95 = 0, minV = 0, maxV = 0;
                    bool any = false;
                    for (uint32_t i = 0; i < created; ++i) {
                        const LatencyStats& f = workers[i].fault;
                        if (f.count == 0) continue;
                        totalCount += f.count;
                        weightedP50 += f.p50Ms * static_cast<double>(f.count);
                        weightedP95 += f.p95Ms * static_cast<double>(f.count);
                        if (!any || f.minMs < minV) minV = f.minMs;
                        if (!any || f.maxMs > maxV) maxV = f.maxMs;
                        fault.totalMs += f.totalMs;
                        any = true;
                    }
                    fault.count = totalCount;
                    if (totalCount > 0) {
                        fault.p50Ms = weightedP50 / static_cast<double>(totalCount);
                        fault.p95Ms = weightedP95 / static_cast<double>(totalCount);
                        fault.minMs = minV;
                        fault.maxMs = maxV;
                        fault.meanMs = fault.totalMs / static_cast<double>(totalCount);
                    }
                }
                if (created > 0) {
                    for (uint32_t i = 0; i < created; ++i) {
                        const WorkerSlot& w = workers[i];
                        workersBasePrivate += w.basePrivate;
                        workersAfterMap += w.afterMapPrivate;
                        if (w.written) workersAfterWrite += w.afterWritePrivate;
                        if (w.queried) workersAfterQuery += w.afterQueryPrivate;
                        dirtyPagesTotal += w.query.dirtyPages;
                        dirtyPagesSecondTotal += w.query.dirtyPagesSecond;
                        dirtyFullPagesTotal += w.query.dirtyFullPages;
                        dirtyQueryMs += w.query.queryMs;
                        if (FAILED(w.query.dirtyHr) && SUCCEEDED(dirtyHrFirst)) dirtyHrFirst = w.query.dirtyHr;
                        if (FAILED(w.query.dirtyFullHr) && SUCCEEDED(dirtyFullHrFirst)) dirtyFullHrFirst = w.query.dirtyFullHr;
                        if (FAILED(w.query.countersHr) && SUCCEEDED(countersHrFirst)) countersHrFirst = w.query.countersHr;
                        mapped4K += w.query.counters.Mapped4KPageCount;
                        mapped2M += w.query.counters.Mapped2MPageCount;
                        mapped1G += w.query.counters.Mapped1GPageCount;
                    }
                }

                const int64_t tR = QpcNow();
                for (uint32_t i = 0; i < created; ++i) {
                    WorkerSlot& w = workers[i];
                    ReleaseWorker(w);
                    if (w.mapped) AddWhpUnmap(w, totals);
                    workersAfterReclaim += w.afterReclaimPrivate;
                }
                // Any workers spawned after the failed one also need a clean exit.
                for (uint32_t i = created; i < machines; ++i) {
                    if (workers[i].spawned) ReleaseWorker(workers[i]);
                }
                reclaimPhaseMs = QpcSinceMs(tR);
                // (afterReclaim snapshot is taken by the shared tail below)
            } else {
                // ---------------- host-only in-process path ------------------
                std::vector<HostVm> vms(machines);
                for (uint32_t i = 0; i < machines; ++i) {
                    const MemorySnapshot snap = SnapshotMemory();
                    const HeadroomDecision d = CheckHeadroom(cfg, snap, expectedPerVm);
                    PushCheckpoint(stop, "vm-map", machines, static_cast<int>(i), d, snap, d.allowed);
                    if (!d.allowed) {
                        Fail(stop, d.reason, machines, d.detail);
                        levelStopReason = d.reason;
                        break;
                    }
                    HostVm& vm = vms[i];
                    if (!MapSparseView(section, vmBytes, bitmap, vm.view)) {
                        if (CommitLimitFailure(vm.view.lastError)) {
                            Fail(stop, StopReason::CommitmentLimitError, machines, vm.view.error);
                        } else {
                            Fail(stop, StopReason::MapFailure, machines, vm.view.error);
                        }
                        levelError = vm.view.error;
                        levelStopReason = stop.reason;
                        break;
                    }
                    ++created;
                }
                mapPhaseMs = QpcSinceMs(tMapPhase);
                afterMap = SnapshotMemory();

                if (created > 0) {
                    std::vector<double> samples;
                    const int64_t tW = QpcNow();
                    for (uint32_t i = 0; i < created; ++i) {
                        const WritePlanResult r = RunWritePlan(cfg, vms[i].view, samples);
                        pagesTouched += r.pagesTouched;
                        bytesDirtied += r.bytesDirtied;
                        holePagesCommitted += r.holePagesCommitted;
                        holeCommitBytes += r.holeCommitBytes;
                        holeCommitMs += r.holeCommitMs;
                        holeWriteMs += r.holeWriteMs;
                        if (r.stopped) {
                            Fail(stop, r.reason, machines, r.detail);
                            levelStopReason = r.reason;
                            break;
                        }
                    }
                    writePhaseMs = QpcSinceMs(tW);
                    fault = SummarizeLatencies(samples);
                    afterWrite = SnapshotMemory();

                    const int64_t tQ = QpcNow();
                    if (vms[0].view.base != 0) {
                        rangeSummary = SummarizeRange(reinterpret_cast<const void*>(vms[0].view.base), vmBytes);
                        haveRangeSummary = true;
                    }
                    queryPhaseMs = QpcSinceMs(tQ);
                    afterQuery = SnapshotMemory();
                    for (uint32_t i = 0; i < created; ++i) AddViewToTotals(vms[i].view, totals);
                }
                const int64_t tR = QpcNow();
                for (uint32_t i = 0; i < created; ++i) DestroyHostVm(vms[i]);
                reclaimPhaseMs = QpcSinceMs(tR);
            }

            const MemorySnapshot afterReclaim = SnapshotMemory();

            // ---- aggregate memory accounting ---------------------------------
            const int64_t parentMapDelta = static_cast<int64_t>(afterMap.process.privateUsageBytes) -
                                           static_cast<int64_t>(before.process.privateUsageBytes);
            const int64_t parentWriteDelta = static_cast<int64_t>(afterWrite.process.privateUsageBytes) -
                                             static_cast<int64_t>(afterMap.process.privateUsageBytes);
            int64_t workersMapDelta = 0, workersWriteDelta = 0, workersPeakDelta = 0, workersResidual = 0;
            if (useWhp && created > 0) {
                workersMapDelta = static_cast<int64_t>(workersAfterMap) - static_cast<int64_t>(workersBasePrivate);
                workersWriteDelta = static_cast<int64_t>(workersAfterWrite) - static_cast<int64_t>(workersAfterMap);
                workersResidual = static_cast<int64_t>(workersAfterReclaim) - static_cast<int64_t>(workersBasePrivate);
                const int64_t wPeak = static_cast<int64_t>(std::max({workersAfterMap, workersAfterWrite, workersAfterQuery})) -
                                      static_cast<int64_t>(workersBasePrivate);
                workersPeakDelta = wPeak;
            }
            const uint64_t peakPrivate =
                std::max({before.process.privateUsageBytes, afterMap.process.privateUsageBytes,
                          afterWrite.process.privateUsageBytes, afterQuery.process.privateUsageBytes});
            const uint64_t peakCommit = std::max({before.system.commitTotalBytes, afterMap.system.commitTotalBytes,
                                                  afterWrite.system.commitTotalBytes, afterQuery.system.commitTotalBytes});
            const uint64_t minAvail = std::min({before.system.commitAvailableBytes, afterMap.system.commitAvailableBytes,
                                                afterWrite.system.commitAvailableBytes, afterQuery.system.commitAvailableBytes});

            std::string status = "completed";
            if (stop.triggered && stop.atMachines == machines) {
                status = (stop.reason == StopReason::MapFailure) ? "failed" : "stopped";
            } else if (!levelError.empty()) {
                status = "failed";
            }
            level.set("status", status);
            level.set("created", created);
            if (useWhp) level.set("workerProcesses", workerProcesses);
            if (status != "completed") {
                level.set("stopReason", StopReasonName(levelStopReason));
                if (!levelError.empty()) level.set("error", levelError);
                if (stop.atMachines == machines && !stop.detail.empty()) level.set("stopDetail", stop.detail);
            }

            Json timing = Json::object();
            timing.set("mapPhaseMs", mapPhaseMs);
            timing.set("writePhaseMs", writePhaseMs);
            timing.set("queryPhaseMs", queryPhaseMs);
            timing.set("reclaimPhaseMs", reclaimPhaseMs);
            timing.set("sparseMapAvgMs", created ? totals.sparseMapMs / created : 0.0);
            timing.set("partitionCreateAvgMs", created ? totals.partitionCreateMs / created : 0.0);
            timing.set("whpMapAvgMs", created ? totals.whpMapMs / created : 0.0);
            timing.set("whpUnmapAvgMs", created ? totals.whpUnmapMs / created : 0.0);
            level.set("timing", std::move(timing));

            Json map = Json::object();
            map.set("perVm", MapTotalsJson(totals, created, true));
            map.set("totals", MapTotalsJson(totals, created, false));
            map.set("whpMapFailures", 0u);
            level.set("map", std::move(map));

            Json memory = Json::object();
            memory.set("before", SnapshotJson(before));
            memory.set("afterMap", SnapshotJson(afterMap));
            memory.set("afterWrite", SnapshotJson(afterWrite));
            memory.set("afterQuery", SnapshotJson(afterQuery));
            memory.set("afterReclaim", SnapshotJson(afterReclaim));
            memory.set("parentProcessPrivateDeltaMapBytes", parentMapDelta);
            memory.set("parentProcessPrivateDeltaWriteBytes", parentWriteDelta);
            if (useWhp) {
                Json wj = Json::object();
                wj.set("count", created);
                wj.set("basePrivateBytes", workersBasePrivate);
                wj.set("afterMapPrivateBytes", workersAfterMap);
                wj.set("afterWritePrivateBytes", workersAfterWrite);
                wj.set("afterQueryPrivateBytes", workersAfterQuery);
                wj.set("afterReclaimPrivateBytes", workersAfterReclaim);
                wj.set("processPrivateDeltaMapBytes", workersMapDelta);
                wj.set("processPrivateDeltaWriteBytes", workersWriteDelta);
                wj.set("processPrivateDeltaPeakBytes", workersPeakDelta);
                wj.set("processPrivateResidualAfterReclaimBytes", workersResidual);
                memory.set("workers", std::move(wj));
            }
            memory.set("processPrivateDeltaMapBytes",
                       parentMapDelta + workersMapDelta);
            memory.set("processPrivateDeltaWriteBytes",
                       parentWriteDelta + workersWriteDelta);
            memory.set("processPrivateDeltaPeakBytes",
                       static_cast<int64_t>(peakPrivate) - static_cast<int64_t>(before.process.privateUsageBytes) +
                           workersPeakDelta);
            memory.set("processPrivateResidualAfterReclaimBytes",
                       static_cast<int64_t>(afterReclaim.process.privateUsageBytes) -
                           static_cast<int64_t>(before.process.privateUsageBytes) + workersResidual);
            memory.set("systemCommitDeltaMapBytes",
                       static_cast<int64_t>(afterMap.system.commitTotalBytes) -
                           static_cast<int64_t>(before.system.commitTotalBytes));
            memory.set("systemCommitDeltaWriteBytes",
                       static_cast<int64_t>(afterWrite.system.commitTotalBytes) -
                           static_cast<int64_t>(afterMap.system.commitTotalBytes));
            memory.set("systemCommitDeltaPeakBytes",
                       static_cast<int64_t>(peakCommit) - static_cast<int64_t>(before.system.commitTotalBytes));
            memory.set("systemCommitResidualAfterReclaimBytes",
                       static_cast<int64_t>(afterReclaim.system.commitTotalBytes) -
                           static_cast<int64_t>(before.system.commitTotalBytes));
            memory.set("commitAvailableBeforeBytes", before.system.commitAvailableBytes);
            memory.set("commitAvailableMinBytes", minAvail);
            level.set("memory", std::move(memory));

            Json write = Json::object();
            write.set("pagesTouched", pagesTouched);
            write.set("dirtiedBytes", bytesDirtied);
            write.set("faultMs", LatencyJson(fault));
            write.set("writeMiBps",
                      writePhaseMs > 0.0 ? (static_cast<double>(bytesDirtied) / kMiB) / (writePhaseMs / 1000.0) : 0.0);
            write.set("holePagesCommitted", holePagesCommitted);
            write.set("holeCommitBytes", holeCommitBytes);
            write.set("holeCommitMs", holeCommitMs);
            write.set("holeWriteMs", holeWriteMs);
            write.set("writePhaseMs", writePhaseMs);
            level.set("write", std::move(write));

            Json query = Json::object();
            if (useWhp) {
                Json dirty = Json::object();
                dirty.set("firstPassDirtyPages", dirtyPagesTotal);
                dirty.set("secondPassDirtyPages", dirtyPagesSecondTotal);
                dirty.set("fullRangeDirtyPages", dirtyFullPagesTotal);
                dirty.set("firstPassHr", HrText(dirtyHrFirst));
                dirty.set("firstPassHrName", HrName(dirtyHrFirst));
                dirty.set("fullRangeHr", HrText(dirtyFullHrFirst));
                dirty.set("fullRangeHrName", HrName(dirtyFullHrFirst));
                dirty.set("queryMs", dirtyQueryMs);
                query.set("dirtyBitmap", std::move(dirty));
                query.set("whpMemoryCountersHr", HrText(countersHrFirst));
                Json counters = Json::object();
                counters.set("mapped4KPages", mapped4K);
                counters.set("mapped2MPages", mapped2M);
                counters.set("mapped1GPages", mapped1G);
                query.set("whpMemoryCounters", std::move(counters));
            }
            if (haveRangeSummary) {
                Json vq = Json::object();
                vq.set("regions", rangeSummary.regionCount);
                vq.set("freeBytes", rangeSummary.freeBytes);
                vq.set("reserveBytes", rangeSummary.reserveBytes);
                vq.set("commitBytes", rangeSummary.commitBytes);
                vq.set("mappedBytes", rangeSummary.mappedBytes);
                vq.set("privateCommitBytes", rangeSummary.privateCommitBytes);
                vq.set("copyOnWriteBytes", rangeSummary.copyOnWriteBytes);
                vq.set("pageNoAccessBytes", rangeSummary.pageNoAccessBytes);
                query.set("virtualQueryFirstVm", std::move(vq));
            }
            level.set("query", std::move(query));

            Json reclaim = Json::object();
            reclaim.set("whpUnmapCalls", totals.whpUnmapCalls);
            reclaim.set("whpUnmapMs", totals.whpUnmapMs);
            reclaim.set("handlesBefore", before.process.handleCount);
            reclaim.set("handlesAfter", afterReclaim.process.handleCount);
            reclaim.set("processPrivateResidualBytes",
                        static_cast<int64_t>(afterReclaim.process.privateUsageBytes) -
                            static_cast<int64_t>(before.process.privateUsageBytes) + workersResidual);
            reclaim.set("systemCommitResidualBytes",
                        static_cast<int64_t>(afterReclaim.system.commitTotalBytes) -
                            static_cast<int64_t>(before.system.commitTotalBytes));
            level.set("reclaim", std::move(reclaim));

            levelsJson.push(std::move(level));
        }
    }
    if (section) CloseHandle(section);
    root.set("levels", std::move(levelsJson));

    // ---- stop-loss report ------------------------------------------------
    Json stopLoss = Json::object();
    stopLoss.set("triggered", stop.triggered);
    if (stop.triggered) {
        stopLoss.set("atMachines", stop.atMachines);
        stopLoss.set("reason", StopReasonName(stop.reason));
        stopLoss.set("detail", stop.detail);
    } else {
        stopLoss.set("atMachines", nullptr);
        stopLoss.set("reason", "none");
        stopLoss.set("detail", "");
    }
    Json policyJson = Json::object();
    policyJson.set("minFreeCommitBytes", policy.minFreeCommitBytes);
    policyJson.set("maxProcessPrivateBytes", policy.maxProcessPrivateBytes);
    policyJson.set("overheadBytesPerVm", policy.overheadBytesPerVm);
    policyJson.set("writeHeadroomCheckPages", 256u);
    stopLoss.set("policy", std::move(policyJson));
    stopLoss.set("checkpoints", std::move(stop.checkpoints));

    const uint64_t budget = startSnap.system.commitAvailableBytes > policy.minFreeCommitBytes
                                ? startSnap.system.commitAvailableBytes - policy.minFreeCommitBytes
                                : 0;
    Json projection = Json::array();
    for (uint32_t projectedMachines : cfg.levels) {
        Json p = Json::object();
        p.set("machines", projectedMachines);
        const uint64_t fullBytes = static_cast<uint64_t>(projectedMachines) * vmBytes;
        const uint64_t densityBytes = static_cast<uint64_t>(projectedMachines) * expectedPerVm;
        p.set("fullWriteBytes", fullBytes);
        p.set("measuredDensityBytes", densityBytes);
        p.set("fitsFullWriteWithinPolicy", fullBytes <= budget);
        p.set("fitsMeasuredDensityWithinPolicy", densityBytes <= budget);
        projection.push(std::move(p));
    }
    stopLoss.set("budgetBytes", budget);
    stopLoss.set("projection", std::move(projection));
    stopLoss.set("maxFullDensityMachines", (vmBytes + policy.overheadBytesPerVm) > 0
                                               ? budget / (vmBytes + policy.overheadBytesPerVm)
                                               : 0);
    root.set("stopLoss", std::move(stopLoss));

    if (outcome.ok && stop.triggered && stop.reason == StopReason::MapFailure) outcome.ok = false;
    outcome.stopLossTriggered = stop.triggered;
    outcome.json = std::move(root);
    return outcome;
}

}  // namespace chrix::memory
