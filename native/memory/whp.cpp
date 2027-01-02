// SPDX-License-Identifier: GPL-2.0-or-later
#include "whp.hpp"

#include <cstdio>
#include <cstring>

#include "metrics.hpp"
#include "sparse.hpp"

namespace chrix::memory {

std::string HrText(HRESULT hr) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "0x%08X", static_cast<unsigned>(hr));
    return std::string(buf);
}

std::string HrName(HRESULT hr) {
    const unsigned long v = static_cast<unsigned long>(hr);
    if (v == 0UL) return "S_OK";
    if (v == 0x80070005UL) return "E_ACCESSDENIED";
    if (v == 0x8007000EUL) return "E_OUTOFMEMORY";
    if (v == 0x80070032UL) return "HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED)";
    if (v == 0x80004001UL) return "E_NOTIMPL";
    if (v == 0x80004005UL) return "E_FAIL";
    if (v == 0x80070057UL) return "E_INVALIDARG";
    if (v == 0x80370300UL) return "WHV_E_UNKNOWN_CAPABILITY";
    if (v == 0x80370301UL) return "WHV_E_INSUFFICIENT_BUFFER";
    if (v == 0x80370302UL) return "WHV_E_UNKNOWN_PROPERTY";
    if (v == 0x80370303UL) return "WHV_E_UNSUPPORTED_HYPERVISOR_CONFIG";
    if (v == 0x80370304UL) return "WHV_E_INVALID_PARTITION_CONFIG";
    if (v == 0x80370305UL) return "WHV_E_GPA_RANGE_NOT_FOUND";
    if (v == 0x80370306UL) return "WHV_E_VP_ALREADY_EXISTS";
    if (v == 0x80370307UL) return "WHV_E_VP_DOES_NOT_EXIST";
    if (v == 0x80370308UL) return "WHV_E_INVALID_VP_STATE";
    if (v == 0x80370309UL) return "WHV_E_INVALID_VP_REGISTER_NAME";
    if (v == 0x80370310UL) return "WHV_E_UNSUPPORTED_PROCESSOR_CONFIG";
    if (v == 0xC0370008UL) return "STATUS_VID_PARTITION_ALREADY_EXISTS";
    if (v == 0xC0350008UL) return "STATUS_HV_OPERATION_DENIED";
    return "";
}

template <typename Fn>
static void ResolveProc(HMODULE dll, Fn& fn, const char* name, std::vector<std::string>& missing) {
    FARPROC proc = GetProcAddress(dll, name);
    if (!proc) {
        missing.push_back(name);
        fn = nullptr;
        return;
    }
    fn = reinterpret_cast<Fn>(proc);
}

bool WhpApi::Load() {
    if (dll) return true;
    missingApis.clear();
    loadError = 0;
    dll = LoadLibraryExW(L"WinHvPlatform.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!dll) {
        loadError = GetLastError();
        return false;
    }
    ResolveProc(dll, GetCapability, "WHvGetCapability", missingApis);
    ResolveProc(dll, CreatePartition, "WHvCreatePartition", missingApis);
    ResolveProc(dll, SetupPartition, "WHvSetupPartition", missingApis);
    ResolveProc(dll, DeletePartition, "WHvDeletePartition", missingApis);
    ResolveProc(dll, SetPartitionProperty, "WHvSetPartitionProperty", missingApis);
    ResolveProc(dll, MapGpaRange, "WHvMapGpaRange", missingApis);
    ResolveProc(dll, UnmapGpaRange, "WHvUnmapGpaRange", missingApis);
    ResolveProc(dll, QueryGpaRangeDirtyBitmap, "WHvQueryGpaRangeDirtyBitmap", missingApis);
    ResolveProc(dll, GetPartitionCounters, "WHvGetPartitionCounters", missingApis);
    ResolveProc(dll, CreateVirtualProcessor, "WHvCreateVirtualProcessor", missingApis);
    ResolveProc(dll, DeleteVirtualProcessor, "WHvDeleteVirtualProcessor", missingApis);
    ResolveProc(dll, RunVirtualProcessor, "WHvRunVirtualProcessor", missingApis);
    ResolveProc(dll, SetVirtualProcessorRegisters, "WHvSetVirtualProcessorRegisters", missingApis);
    ResolveProc(dll, CancelRunVirtualProcessor, "WHvCancelRunVirtualProcessor", missingApis);
    return true;
}

void WhpApi::Unload() {
    if (dll) {
        FreeLibrary(dll);
        dll = nullptr;
    }
}

WhpCapabilities ProbeWhp(WhpApi& api) {
    WhpCapabilities caps;
    caps.dllLoaded = api.Load();
    caps.loadError = api.loadError;
    if (!caps.dllLoaded) return caps;
    caps.missingApis = api.missingApis;
    caps.apiComplete = api.missingApis.empty();
    if (api.GetCapability) {
        WHV_CAPABILITY cap{};
        UINT32 written = 0;
        caps.hypervisorHr =
            api.GetCapability(WHvCapabilityCodeHypervisorPresent, &cap, sizeof(cap), &written);
        if (SUCCEEDED(caps.hypervisorHr)) caps.hypervisorPresent = cap.HypervisorPresent != FALSE;

        WHV_CAPABILITY width{};
        written = 0;
        caps.physicalAddressWidthHr =
            api.GetCapability(WHvCapabilityCodePhysicalAddressWidth, &width, sizeof(UINT32), &written);
        if (SUCCEEDED(caps.physicalAddressWidthHr)) {
            caps.physicalAddressWidthKnown = true;
            caps.physicalAddressWidth = width.PhysicalAddressWidth;
        }
    }
    return caps;
}

bool WhpPartition::Create(WhpApi& api, uint32_t processorCount, std::string* error) {
    Close();
    api_ = &api;
    if (!api.complete()) {
        if (error) *error = "WinHvPlatform API incomplete";
        return false;
    }
    WHV_PARTITION_HANDLE handle = nullptr;
    HRESULT hr = api.CreatePartition(&handle);
    lastHr_ = hr;
    if (FAILED(hr) || !handle) {
        if (error) *error = "WHvCreatePartition " + HrText(hr) + " " + HrName(hr);
        return false;
    }
    handle_ = handle;
    UINT32 count = processorCount;
    hr = api.SetPartitionProperty(handle_, WHvPartitionPropertyCodeProcessorCount, &count, sizeof(count));
    lastHr_ = hr;
    if (FAILED(hr)) {
        if (error) *error = "WHvSetPartitionProperty(ProcessorCount) " + HrText(hr) + " " + HrName(hr);
        Close();
        return false;
    }
    hr = api.SetupPartition(handle_);
    lastHr_ = hr;
    if (FAILED(hr)) {
        if (error) *error = "WHvSetupPartition " + HrText(hr) + " " + HrName(hr);
        Close();
        return false;
    }
    return true;
}

void WhpPartition::Close() {
    if (handle_ && api_ && api_->DeletePartition) {
        api_->DeletePartition(handle_);
    }
    handle_ = nullptr;
}

HRESULT WhpPartition::MapGpa(void* host, uint64_t gpa, uint64_t bytes, WHV_MAP_GPA_RANGE_FLAGS flags) {
    if (!handle_ || !api_ || !api_->MapGpaRange) return E_FAIL;
    lastHr_ = api_->MapGpaRange(handle_, host, gpa, bytes, flags);
    return lastHr_;
}

HRESULT WhpPartition::UnmapGpa(uint64_t gpa, uint64_t bytes) {
    if (!handle_ || !api_ || !api_->UnmapGpaRange) return E_FAIL;
    lastHr_ = api_->UnmapGpaRange(handle_, gpa, bytes);
    return lastHr_;
}

HRESULT WhpPartition::QueryDirtyBitmap(uint64_t gpa, uint64_t bytes, uint64_t* bitmap, uint32_t bitmapBytes) {
    if (!handle_ || !api_ || !api_->QueryGpaRangeDirtyBitmap) return E_FAIL;
    lastHr_ = api_->QueryGpaRangeDirtyBitmap(handle_, gpa, bytes, bitmap, bitmapBytes);
    return lastHr_;
}

HRESULT WhpPartition::MemoryCounters(WHV_PARTITION_MEMORY_COUNTERS* out) {
    if (!handle_ || !api_ || !api_->GetPartitionCounters || !out) return E_FAIL;
    WHV_PARTITION_MEMORY_COUNTERS counters{};
    UINT32 written = 0;
    lastHr_ = api_->GetPartitionCounters(handle_, WHvPartitionCounterSetMemory, &counters, sizeof(counters), &written);
    if (SUCCEEDED(lastHr_)) *out = counters;
    return lastHr_;
}

namespace {

constexpr uint64_t kProbeKb = 64 * 1024;
constexpr uint64_t kProbeGpa = 0x100000;

HANDLE MakeProbeSection() {
    return CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0,
                              static_cast<DWORD>(kProbeKb), nullptr);
}

}  // namespace

std::vector<WhpMapVariantResult> ProbeMapVariants(WhpApi& api) {
    std::vector<WhpMapVariantResult> results;
    if (!api.complete()) return results;

    HANDLE section = MakeProbeSection();
    if (!section) return results;
    void* baselineView = MapViewOfFile(section, FILE_MAP_WRITE, 0, 0, static_cast<SIZE_T>(kProbeKb));
    if (baselineView) {
        std::memset(baselineView, 0xAA, static_cast<size_t>(kProbeKb));
        UnmapViewOfFile(baselineView);
    }
    void* cowView = MapViewOfFile(section, FILE_MAP_COPY, 0, 0, static_cast<SIZE_T>(kProbeKb));
    void* roView = MapViewOfFile(section, FILE_MAP_READ, 0, 0, static_cast<SIZE_T>(kProbeKb));
    void* privatePage = VirtualAlloc(nullptr, static_cast<SIZE_T>(kProbeKb), MEM_COMMIT | MEM_RESERVE,
                                     PAGE_READWRITE);
    if (privatePage) std::memset(privatePage, 0x55, static_cast<size_t>(kProbeKb));

    std::string error;
    WhpPartition partition;
    if (partition.Create(api, 1, &error)) {
        struct Variant {
            const char* name;
            void* host;
            WHV_MAP_GPA_RANGE_FLAGS flags;
            const char* detail;
        };
        const Variant variants[] = {
            {"cow_view_read_write_track", cowView,
             WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagWrite | WHvMapGpaRangeFlagTrackDirtyPages,
             "PAGE_WRITECOPY section view mapped Read|Write|TrackDirtyPages"},
            {"cow_view_read_track", cowView, WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagTrackDirtyPages,
             "PAGE_WRITECOPY section view mapped Read|TrackDirtyPages"},
            {"cow_view_read_execute", cowView, WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagExecute,
             "PAGE_WRITECOPY section view mapped Read|Execute"},
            {"readonly_view_read", roView, WHvMapGpaRangeFlagRead, "PAGE_READONLY section view mapped Read"},
            {"private_page_read_write_track", privatePage,
             WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagWrite | WHvMapGpaRangeFlagTrackDirtyPages,
             "VirtualAlloc private PAGE_READWRITE page mapped Read|Write|TrackDirtyPages"},
        };
        for (const Variant& v : variants) {
            WhpMapVariantResult r;
            r.name = v.name;
            r.detail = v.detail;
            if (!v.host) {
                r.hr = E_HANDLE;
                r.ok = false;
                r.detail += " (host view unavailable)";
                results.push_back(r);
                continue;
            }
            const int64_t t0 = QpcNow();
            r.hr = partition.MapGpa(v.host, kProbeGpa, kProbeKb, v.flags);
            r.mapMs = QpcSinceMs(t0);
            r.ok = SUCCEEDED(r.hr);
            if (r.ok) partition.UnmapGpa(kProbeGpa, kProbeKb);
            results.push_back(r);
        }
    } else {
        WhpMapVariantResult r;
        r.name = "partition_create";
        r.hr = partition.lastHr();
        r.detail = error;
        results.push_back(r);
    }

    if (cowView) UnmapViewOfFile(cowView);
    if (roView) UnmapViewOfFile(roView);
    if (privatePage) VirtualFree(privatePage, 0, MEM_RELEASE);
    CloseHandle(section);
    return results;
}

namespace {

BYTE* MakeProbeCodePage() {
    BYTE* code = static_cast<BYTE*>(VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (!code) return nullptr;
    // 16-bit real mode: mov dword ptr [0x2000], 0x12345678 ; hlt
    static const BYTE program[] = {0x66, 0xC7, 0x06, 0x00, 0x20, 0x78, 0x56, 0x34, 0x12, 0xF4};
    std::memcpy(code, program, sizeof(program));
    return code;
}

HRESULT ConfigureRealMode(WhpApi& api, WHV_PARTITION_HANDLE handle, uint64_t codeGpa) {
    const WHV_REGISTER_NAME names[] = {
        WHvX64RegisterRip,   WHvX64RegisterRflags, WHvX64RegisterCs, WHvX64RegisterDs,
        WHvX64RegisterEs,    WHvX64RegisterSs,     WHvX64RegisterFs, WHvX64RegisterGs,
    };
    WHV_REGISTER_VALUE values[8]{};
    values[0].Reg64 = codeGpa;
    values[1].Reg64 = 0x2ULL;
    for (int i = 2; i < 8; ++i) {
        values[i].Segment.Base = 0;
        values[i].Segment.Limit = 0xFFFF;
        values[i].Segment.Selector = 0;
        values[i].Segment.Attributes = static_cast<UINT16>(i == 2 ? 0x9B : 0x93);
    }
    return api.SetVirtualProcessorRegisters(handle, 0, names, 8, values);
}

struct VcpuRunResult {
    HRESULT hr = S_OK;
    bool halted = false;
    uint32_t exitReason = 0;
    std::string detail;
};

VcpuRunResult RunProbeVcpu(WhpApi& api, WHV_PARTITION_HANDLE handle) {
    VcpuRunResult out;
    out.hr = api.CreateVirtualProcessor(handle, 0, 0);
    if (FAILED(out.hr)) {
        out.detail = "WHvCreateVirtualProcessor " + HrText(out.hr) + " " + HrName(out.hr);
        return out;
    }
    out.hr = ConfigureRealMode(api, handle, 0x1000);
    if (FAILED(out.hr)) {
        out.detail = "WHvSetVirtualProcessorRegisters " + HrText(out.hr) + " " + HrName(out.hr);
        api.DeleteVirtualProcessor(handle, 0);
        return out;
    }
    alignas(64) WHV_RUN_VP_EXIT_CONTEXT exitCtx{};
    out.hr = api.RunVirtualProcessor(handle, 0, &exitCtx, sizeof(exitCtx));
    if (FAILED(out.hr)) {
        out.detail = "WHvRunVirtualProcessor " + HrText(out.hr) + " " + HrName(out.hr);
    } else {
        out.exitReason = static_cast<uint32_t>(exitCtx.ExitReason);
        out.halted = exitCtx.ExitReason == WHvRunVpExitReasonX64Halt;
        if (!out.halted) {
            char buf[96];
            std::snprintf(buf, sizeof(buf), "unexpected exit reason 0x%08X (rip=0x%llX)",
                          out.exitReason, static_cast<unsigned long long>(exitCtx.VpContext.Rip));
            out.detail = buf;
        }
    }
    api.DeleteVirtualProcessor(handle, 0);
    return out;
}

}  // namespace

MultiPartitionProbe ProbeMultiPartitionLimit(WhpApi& api) {
    MultiPartitionProbe out;
    out.attempted = true;
    if (!api.complete()) {
        out.detail = "WinHvPlatform API incomplete";
        return out;
    }
    HANDLE section = MakeProbeSection();
    if (!section) {
        out.detail = "CreateFileMappingW failed";
        return out;
    }
    void* view1 = MapViewOfFile(section, FILE_MAP_COPY, 0, 0, static_cast<SIZE_T>(kProbeKb));
    void* view2 = MapViewOfFile(section, FILE_MAP_COPY, 0, 0, static_cast<SIZE_T>(kProbeKb));
    std::string error;
    WhpPartition p1, p2;
    if (!view1 || !view2 || !p1.Create(api, 1, &error) || !p2.Create(api, 1, &error)) {
        out.detail = error.empty() ? "probe setup failed" : error;
    } else {
        const auto flags = WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagWrite | WHvMapGpaRangeFlagTrackDirtyPages;
        out.firstMapHr = p1.MapGpa(view1, kProbeGpa, kProbeKb, flags);
        out.secondMapHr = p2.MapGpa(view2, kProbeGpa, kProbeKb, flags);
        out.supported = SUCCEEDED(out.firstMapHr) && SUCCEEDED(out.secondMapHr);
        if (!out.supported) {
            out.detail = "second live partition in one process: map " + HrText(out.secondMapHr) + " " +
                         HrName(out.secondMapHr);
        }
    }
    p1.Close();
    p2.Close();
    if (view1) UnmapViewOfFile(view1);
    if (view2) UnmapViewOfFile(view2);
    CloseHandle(section);
    return out;
}

GuestWriteProbe RunGuestWriteProbe(WhpApi& api) {
    GuestWriteProbe out;
    out.attempted = true;
    if (!api.complete()) {
        out.stage = "api";
        out.detail = "WinHvPlatform API incomplete";
        return out;
    }
    out.stage = "prepare";

    BYTE* code = MakeProbeCodePage();
    if (!code) {
        out.detail = "VirtualAlloc code page failed";
        return out;
    }
    constexpr uint32_t kProbeValue = 0x12345678u;

    // ---- Control: private PAGE_READWRITE data page -------------------------
    {
        BYTE* data = static_cast<BYTE*>(VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
        if (!data) {
            VirtualFree(code, 0, MEM_RELEASE);
            out.detail = "VirtualAlloc private data page failed";
            return out;
        }
        *reinterpret_cast<volatile uint32_t*>(data) = 0;
        std::string error;
        WhpPartition partition;
        if (!partition.Create(api, 1, &error)) {
            out.stage = "private_partition";
            out.detail = error;
            VirtualFree(data, 0, MEM_RELEASE);
            VirtualFree(code, 0, MEM_RELEASE);
            return out;
        }
        HRESULT hr = partition.MapGpa(code, 0x1000, 4096, WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagExecute);
        if (SUCCEEDED(hr)) {
            hr = partition.MapGpa(data, 0x2000, 4096,
                                  WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagWrite |
                                      WHvMapGpaRangeFlagTrackDirtyPages);
        }
        if (FAILED(hr)) {
            out.stage = "private_map";
            out.hr = hr;
            out.detail = "map private control pages " + HrText(hr) + " " + HrName(hr);
            VirtualFree(data, 0, MEM_RELEASE);
            VirtualFree(code, 0, MEM_RELEASE);
            return out;
        }
        VcpuRunResult run = RunProbeVcpu(api, partition.handle());
        if (FAILED(run.hr) || !run.halted) {
            out.stage = "private_run";
            out.hr = run.hr;
            out.detail = run.detail;
            VirtualFree(data, 0, MEM_RELEASE);
            VirtualFree(code, 0, MEM_RELEASE);
            return out;
        }
        out.ran = true;
        out.privateWriteVisible = *reinterpret_cast<volatile uint32_t*>(data) == kProbeValue;

        uint64_t bitmap = 0;
        out.dirtyQueryHr = partition.QueryDirtyBitmap(0x2000, 4096, &bitmap, sizeof(bitmap));
        if (SUCCEEDED(out.dirtyQueryHr)) {
            out.privateDirtyBit = (bitmap & 1ULL) != 0ULL;
            uint64_t again = 0;
            HRESULT hr2 = partition.QueryDirtyBitmap(0x2000, 4096, &again, sizeof(again));
            if (SUCCEEDED(hr2)) out.dirtyBitPersistsAfterQuery = (again & 1ULL) != 0ULL;
            HRESULT hrClear = partition.QueryDirtyBitmap(0x2000, 4096, nullptr, 0);
            uint64_t after = 0;
            HRESULT hr3 = partition.QueryDirtyBitmap(0x2000, 4096, &after, sizeof(after));
            out.dirtyClearWorks = SUCCEEDED(hrClear) && SUCCEEDED(hr3) && after == 0;
        }
        VirtualFree(data, 0, MEM_RELEASE);
    }

    // ---- CoW: PAGE_WRITECOPY view mapped into a GPA ------------------------
    {
        out.stage = "cow_prepare";
        HANDLE section = MakeProbeSection();
        if (!section) {
            out.detail = "CreateFileMappingW probe section failed";
            VirtualFree(code, 0, MEM_RELEASE);
            return out;
        }
        BYTE* rw = static_cast<BYTE*>(MapViewOfFile(section, FILE_MAP_WRITE, 0, 0, static_cast<SIZE_T>(kProbeKb)));
        if (!rw) {
            CloseHandle(section);
            VirtualFree(code, 0, MEM_RELEASE);
            out.detail = "MapViewOfFile(FILE_MAP_WRITE) failed";
            return out;
        }
        std::memset(rw, 0xAA, static_cast<size_t>(kProbeKb));
        UnmapViewOfFile(rw);

        BYTE* cow = static_cast<BYTE*>(MapViewOfFile(section, FILE_MAP_COPY, 0, 0, static_cast<SIZE_T>(kProbeKb)));
        BYTE* baseline = static_cast<BYTE*>(MapViewOfFile(section, FILE_MAP_READ, 0, 0, static_cast<SIZE_T>(kProbeKb)));
        if (!cow || !baseline) {
            if (cow) UnmapViewOfFile(cow);
            if (baseline) UnmapViewOfFile(baseline);
            CloseHandle(section);
            VirtualFree(code, 0, MEM_RELEASE);
            out.detail = "MapViewOfFile(FILE_MAP_COPY/READ) failed";
            return out;
        }

        const ProcessMemory beforeCommit = ReadProcessMemory();
        std::string error;
        WhpPartition partition;
        if (!partition.Create(api, 1, &error)) {
            out.stage = "cow_partition";
            out.detail = error;
        } else {
            HRESULT hr = partition.MapGpa(code, 0x1000, 4096, WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagExecute);
            if (SUCCEEDED(hr)) {
                out.cowMapHr = partition.MapGpa(cow, 0x2000, 4096,
                                                WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagWrite |
                                                    WHvMapGpaRangeFlagTrackDirtyPages);
            } else {
                out.cowMapHr = hr;
            }
            out.cowMapAccepted = SUCCEEDED(out.cowMapHr);
            if (out.cowMapAccepted) {
                out.stage = "cow_run";
                VcpuRunResult run = RunProbeVcpu(api, partition.handle());
                if (SUCCEEDED(run.hr) && run.halted) {
                    out.ran = true;
                    out.cowGuestWriteVisible = *reinterpret_cast<volatile uint32_t*>(cow) == kProbeValue;
                    out.cowBaselineIntact = *reinterpret_cast<volatile uint32_t*>(baseline) == 0xAAAAAAAAu;
                    uint64_t bitmap = 0;
                    HRESULT hrd = partition.QueryDirtyBitmap(0x2000, 4096, &bitmap, sizeof(bitmap));
                    if (SUCCEEDED(hrd)) out.cowDirtyBit = (bitmap & 1ULL) != 0ULL;
                } else {
                    out.hr = run.hr;
                    out.detail = run.detail;
                }
            } else {
                out.hr = out.cowMapHr;
                out.detail = "WHvMapGpaRange(PAGE_WRITECOPY view, Read|Write|TrackDirtyPages) " + HrText(out.cowMapHr) +
                             " " + HrName(out.cowMapHr);
            }
        }
        const ProcessMemory afterCommit = ReadProcessMemory();
        out.cowCommitDeltaBytes = static_cast<int64_t>(afterCommit.privateUsageBytes) -
                                  static_cast<int64_t>(beforeCommit.privateUsageBytes);
        UnmapViewOfFile(cow);
        UnmapViewOfFile(baseline);
        CloseHandle(section);
    }

    VirtualFree(code, 0, MEM_RELEASE);
    if (out.stage != "cow_run") {
        out.stage = out.detail.empty() ? "done" : out.stage;
    }
    return out;
}

}  // namespace chrix::memory
