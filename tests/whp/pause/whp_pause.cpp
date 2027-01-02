// SPDX-License-Identifier: GPL-2.0-or-later
// tests/whp/pause/whp_pause.cpp
//
// Minimal standalone Windows Hypervisor Platform (WHP) sample for the P2-04 /
// P3-01 pause contract:
//
//   * a real WHP partition A runs a tiny 64-bit guest whose code is
//     rdtsc -> store guest-visible TSC to GPA 0x9000 -> out 0x80 (exit).
//     RDTSC is executed natively by WHP, so the stored value is what the guest sees;
//   * the partition's reference time counter is read on the host through
//     WHvGetPartitionProperty(WHvPartitionPropertyCodeReferenceTime) (100 ns units);
//   * window 1 (control): virtual time (TSC + reference time) tracks host time;
//   * window 2 (pause):   while partition A is suspended, no vCPU runs until the
//                         window ends; the reference time must stay flat. Per WHP docs,
//                         "time will resume when WHvResumePartitionTime or
//                         WHvRunVirtualProcessor is called", so the first run after the
//                         window resumes time without a catch-up jump;
//   * window 3 (resume):  virtual time tracks host time again;
//   * the independent task is a second real WHP partition hosted by a child process
//     (this WHP build only allows one set-up partition per process: a second
//     WHvMapGpaRange returns 0xC0370008) plus a host-side ticker thread; both must keep
//     making progress while A is suspended.
//
// --pause-ms accepts a short window by default; 60000 (60 s) requires --long.
//
// This file does not touch any Linux VM production path; it is a standalone test
// sample. It depends only on the Windows SDK headers and WinHvPlatform.dll (loaded at
// run time, like native/whp/probe).
//
// Exit codes: 0 ok, 1 usage, 2 WHP/setup failure, 3 measurement checks failed.

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <WinHvPlatformDefs.h>
#include <timeapi.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <string>
#include <thread>
#include <vector>

namespace {

using Clock = std::chrono::steady_clock;

int64_t NowUs() {
    return std::chrono::duration_cast<std::chrono::microseconds>(Clock::now().time_since_epoch()).count();
}

std::string UtcNowIso() {
    SYSTEMTIME utc{};
    GetSystemTime(&utc);
    char buffer[40];
    std::snprintf(buffer, sizeof(buffer), "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ",
                  static_cast<unsigned>(utc.wYear), static_cast<unsigned>(utc.wMonth),
                  static_cast<unsigned>(utc.wDay), static_cast<unsigned>(utc.wHour),
                  static_cast<unsigned>(utc.wMinute), static_cast<unsigned>(utc.wSecond),
                  static_cast<unsigned>(utc.wMilliseconds));
    return buffer;
}

void SleepMs(int64_t milliseconds) {
    if (milliseconds <= 0) return;
    const int64_t deadline = NowUs() + milliseconds * 1000;
    for (;;) {
        const int64_t remainingUs = deadline - NowUs();
        if (remainingUs <= 0) break;
        const int64_t remainingMs = (remainingUs + 999) / 1000;
        Sleep(static_cast<DWORD>(std::min<int64_t>(remainingMs, 1000)));
    }
}

// ---------------------------------------------------------------------------------------------
// Tiny JSON writer (single line, no external dependency).
// ---------------------------------------------------------------------------------------------

class JsonOut {
public:
    void BeginObject() { Prefix(); out_ += '{'; stack_.push_back({true, true}); }
    void EndObject() { stack_.pop_back(); out_ += '}'; }
    void BeginArray() { Prefix(); out_ += '['; stack_.push_back({false, true}); }
    void EndArray() { stack_.pop_back(); out_ += ']'; }

    void Key(const char* name) {
        if (!stack_.empty()) {
            Frame& top = stack_.back();
            if (!top.first) out_ += ',';
            top.first = false;
        }
        out_ += '"';
        Escape(name);
        out_ += "\":";
        pendingKey_ = true;
    }

    void String(const std::string& value) { Prefix(); out_ += '"'; Escape(value); out_ += '"'; }
    void Bool(bool value) { Prefix(); out_ += value ? "true" : "false"; }
    void Null() { Prefix(); out_ += "null"; }
    void U64(uint64_t value) {
        Prefix();
        char buffer[32];
        std::snprintf(buffer, sizeof(buffer), "%llu", static_cast<unsigned long long>(value));
        out_ += buffer;
    }
    void I64(int64_t value) {
        Prefix();
        char buffer[32];
        std::snprintf(buffer, sizeof(buffer), "%lld", static_cast<long long>(value));
        out_ += buffer;
    }
    void Number(double value) {
        Prefix();
        if (!(value == value)) { out_ += "null"; return; }
        char buffer[64];
        std::snprintf(buffer, sizeof(buffer), "%.3f", value);
        out_ += buffer;
    }

    const std::string& Text() const { return out_; }

private:
    struct Frame {
        bool object;
        bool first;
    };

    void Prefix() {
        if (pendingKey_) { pendingKey_ = false; return; }
        if (stack_.empty()) return;
        Frame& top = stack_.back();
        if (!top.first) out_ += ',';
        top.first = false;
    }

    void Escape(const char* text) {
        for (const char* p = text; *p != '\0'; ++p) {
            const unsigned char ch = static_cast<unsigned char>(*p);
            switch (ch) {
            case '"': out_ += "\\\""; break;
            case '\\': out_ += "\\\\"; break;
            case '\b': out_ += "\\b"; break;
            case '\f': out_ += "\\f"; break;
            case '\n': out_ += "\\n"; break;
            case '\r': out_ += "\\r"; break;
            case '\t': out_ += "\\t"; break;
            default:
                if (ch < 0x20) {
                    char esc[8];
                    std::snprintf(esc, sizeof(esc), "\\u%04x", static_cast<unsigned>(ch));
                    out_ += esc;
                } else {
                    out_ += static_cast<char>(ch);
                }
            }
        }
    }
    void Escape(const std::string& text) { Escape(text.c_str()); }

    std::string out_;
    std::vector<Frame> stack_;
    bool pendingKey_ = false;
};

std::string Hex32(uint32_t value) {
    char buffer[16];
    std::snprintf(buffer, sizeof(buffer), "0x%08X", value);
    return buffer;
}

std::string Format(const char* fmt, ...) {
    char buffer[512];
    va_list args;
    va_start(args, fmt);
    std::vsnprintf(buffer, sizeof(buffer), fmt, args);
    va_end(args);
    return buffer;
}

// ---------------------------------------------------------------------------------------------
// WinHvPlatform.dll dynamic bindings.
// ---------------------------------------------------------------------------------------------

template <typename T>
T LoadSymbol(HMODULE module, const char* name) {
#pragma warning(push)
#pragma warning(disable : 4191)
    return reinterpret_cast<T>(GetProcAddress(module, name));
#pragma warning(pop)
}

using pfn_WHvGetCapability = HRESULT(WINAPI*)(WHV_CAPABILITY_CODE, VOID*, UINT32, UINT32*);
using pfn_WHvCreatePartition = HRESULT(WINAPI*)(WHV_PARTITION_HANDLE*);
using pfn_WHvSetupPartition = HRESULT(WINAPI*)(WHV_PARTITION_HANDLE);
using pfn_WHvDeletePartition = HRESULT(WINAPI*)(WHV_PARTITION_HANDLE);
using pfn_WHvSetPartitionProperty = HRESULT(WINAPI*)(WHV_PARTITION_HANDLE, WHV_PARTITION_PROPERTY_CODE, const VOID*, UINT32);
using pfn_WHvGetPartitionProperty = HRESULT(WINAPI*)(WHV_PARTITION_HANDLE, WHV_PARTITION_PROPERTY_CODE, VOID*, UINT32, UINT32*);
using pfn_WHvMapGpaRange = HRESULT(WINAPI*)(WHV_PARTITION_HANDLE, VOID*, WHV_GUEST_PHYSICAL_ADDRESS, UINT64, WHV_MAP_GPA_RANGE_FLAGS);
using pfn_WHvCreateVirtualProcessor = HRESULT(WINAPI*)(WHV_PARTITION_HANDLE, UINT32, UINT32);
using pfn_WHvDeleteVirtualProcessor = HRESULT(WINAPI*)(WHV_PARTITION_HANDLE, UINT32);
using pfn_WHvRunVirtualProcessor = HRESULT(WINAPI*)(WHV_PARTITION_HANDLE, UINT32, VOID*, UINT32);
using pfn_WHvSetVirtualProcessorRegisters = HRESULT(WINAPI*)(WHV_PARTITION_HANDLE, UINT32, const WHV_REGISTER_NAME*, UINT32, const WHV_REGISTER_VALUE*);
using pfn_WHvSuspendPartitionTime = HRESULT(WINAPI*)(WHV_PARTITION_HANDLE);
using pfn_WHvResumePartitionTime = HRESULT(WINAPI*)(WHV_PARTITION_HANDLE);

struct Api {
    HMODULE module = nullptr;
    DWORD loadError = 0;
    pfn_WHvGetCapability getCapability = nullptr;
    pfn_WHvCreatePartition createPartition = nullptr;
    pfn_WHvSetupPartition setupPartition = nullptr;
    pfn_WHvDeletePartition deletePartition = nullptr;
    pfn_WHvSetPartitionProperty setPartitionProperty = nullptr;
    pfn_WHvGetPartitionProperty getPartitionProperty = nullptr;
    pfn_WHvMapGpaRange mapGpaRange = nullptr;
    pfn_WHvCreateVirtualProcessor createVirtualProcessor = nullptr;
    pfn_WHvDeleteVirtualProcessor deleteVirtualProcessor = nullptr;
    pfn_WHvRunVirtualProcessor runVirtualProcessor = nullptr;
    pfn_WHvSetVirtualProcessorRegisters setRegisters = nullptr;
    pfn_WHvSuspendPartitionTime suspendPartitionTime = nullptr;
    pfn_WHvResumePartitionTime resumePartitionTime = nullptr;

    void Load() {
        module = LoadLibraryExW(L"WinHvPlatform.dll", nullptr, 0);
        if (!module) {
            loadError = GetLastError();
            return;
        }
        getCapability = LoadSymbol<pfn_WHvGetCapability>(module, "WHvGetCapability");
        createPartition = LoadSymbol<pfn_WHvCreatePartition>(module, "WHvCreatePartition");
        setupPartition = LoadSymbol<pfn_WHvSetupPartition>(module, "WHvSetupPartition");
        deletePartition = LoadSymbol<pfn_WHvDeletePartition>(module, "WHvDeletePartition");
        setPartitionProperty = LoadSymbol<pfn_WHvSetPartitionProperty>(module, "WHvSetPartitionProperty");
        getPartitionProperty = LoadSymbol<pfn_WHvGetPartitionProperty>(module, "WHvGetPartitionProperty");
        mapGpaRange = LoadSymbol<pfn_WHvMapGpaRange>(module, "WHvMapGpaRange");
        createVirtualProcessor = LoadSymbol<pfn_WHvCreateVirtualProcessor>(module, "WHvCreateVirtualProcessor");
        deleteVirtualProcessor = LoadSymbol<pfn_WHvDeleteVirtualProcessor>(module, "WHvDeleteVirtualProcessor");
        runVirtualProcessor = LoadSymbol<pfn_WHvRunVirtualProcessor>(module, "WHvRunVirtualProcessor");
        setRegisters = LoadSymbol<pfn_WHvSetVirtualProcessorRegisters>(module, "WHvSetVirtualProcessorRegisters");
        suspendPartitionTime = LoadSymbol<pfn_WHvSuspendPartitionTime>(module, "WHvSuspendPartitionTime");
        resumePartitionTime = LoadSymbol<pfn_WHvResumePartitionTime>(module, "WHvResumePartitionTime");
    }

    bool HasCoreExports() const {
        return createPartition && setupPartition && deletePartition && setPartitionProperty && mapGpaRange &&
               createVirtualProcessor && deleteVirtualProcessor && runVirtualProcessor && setRegisters &&
               suspendPartitionTime && resumePartitionTime;
    }
};

struct HrStep {
    bool called = false;
    HRESULT hr = E_FAIL;
    bool ok() const { return called && SUCCEEDED(hr); }

    void Set(HRESULT value) {
        called = true;
        hr = value;
    }
};

void WriteStep(JsonOut& json, const HrStep& step) {
    json.BeginObject();
    json.Key("called"); json.Bool(step.called);
    if (step.called) {
        json.Key("hr"); json.String(Hex32(static_cast<uint32_t>(step.hr)));
        json.Key("ok"); json.Bool(SUCCEEDED(step.hr));
    }
    json.EndObject();
}

const char* ExitReasonName(WHV_RUN_VP_EXIT_REASON reason) {
    switch (reason) {
    case WHvRunVpExitReasonNone: return "None";
    case WHvRunVpExitReasonMemoryAccess: return "MemoryAccess";
    case WHvRunVpExitReasonX64IoPortAccess: return "IoPortAccess";
    case WHvRunVpExitReasonUnrecoverableException: return "UnrecoverableException";
    case WHvRunVpExitReasonInvalidVpRegisterValue: return "InvalidVpRegisterValue";
    case WHvRunVpExitReasonUnsupportedFeature: return "UnsupportedFeature";
    case WHvRunVpExitReasonX64InterruptWindow: return "InterruptWindow";
    case WHvRunVpExitReasonX64Halt: return "Halt";
    case WHvRunVpExitReasonX64ApicEoi: return "ApicEoi";
    case WHvRunVpExitReasonSynicSintDeliverable: return "SynicSintDeliverable";
    case WHvRunVpExitReasonX64MsrAccess: return "MsrAccess";
    case WHvRunVpExitReasonX64Cpuid: return "Cpuid";
    case WHvRunVpExitReasonException: return "Exception";
    case WHvRunVpExitReasonX64Rdtsc: return "Rdtsc";
    case WHvRunVpExitReasonX64ApicSmiTrap: return "ApicSmiTrap";
    case WHvRunVpExitReasonHypercall: return "Hypercall";
    case WHvRunVpExitReasonX64ApicInitSipiTrap: return "ApicInitSipiTrap";
    case WHvRunVpExitReasonX64ApicWriteTrap: return "ApicWriteTrap";
    case WHvRunVpExitReasonCanceled: return "Canceled";
    default: return "Unknown";
    }
}

// ---------------------------------------------------------------------------------------------
// Minimal 64-bit guest fixture: identity-mapped 2 MiB RAM, code at 0x1000 is
//     rdtsc ; hlt
// Every reading runs exactly one instruction (RDTSC) and exits.
// ---------------------------------------------------------------------------------------------

constexpr uint64_t kRamBytes = 2ull << 20;
constexpr uint64_t kProbeRip = 0x1000;
constexpr uint64_t kTscGpa = 0x9000;
constexpr uint16_t kProbeIoPort = 0x80;

// Guest program at 0x1000 (identity mapped, 64-bit long mode):
//   rdtsc                      0F 31
//   shl rdx, 32                48 C1 E2 20
//   or rax, rdx                48 09 D0
//   mov rbx, 0x9000            48 BB 00 90 00 00 00 00 00 00
//   mov [rbx], rax             48 89 03          ; guest-visible TSC -> GPA 0x9000
//   xor eax, eax               31 C0
//   mov edx, 0x80              BA 80 00 00 00
//   out dx, eax                EF                 ; exit to the host
//   hlt                        F4
// RDTSC is executed natively by WHP (no X64RdtscExit), so the stored value is
// exactly what the guest sees.
void BuildFixture(uint8_t* ram) {
    static const uint8_t kCode[] = {
        0x0F, 0x31,
        0x48, 0xC1, 0xE2, 0x20,
        0x48, 0x09, 0xD0,
        0x48, 0xBB, 0x00, 0x90, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x48, 0x89, 0x03,
        0x31, 0xC0,
        0xBA, 0x80, 0x00, 0x00, 0x00,
        0xEF,
        0xF4
    };
    std::memcpy(ram + kProbeRip, kCode, sizeof(kCode));

    // Page tables at 0x2000..0x7FFF: 2 MiB identity pages covering 0..4 GiB.
    auto* pml4 = reinterpret_cast<uint64_t*>(ram + 0x2000);
    auto* pdpt = reinterpret_cast<uint64_t*>(ram + 0x3000);
    pml4[0] = 0x3000ull | 0x3ull;
    for (int i = 0; i < 4; ++i) {
        const uint64_t pdGpa = 0x4000ull + static_cast<uint64_t>(i) * 0x1000ull;
        pdpt[i] = pdGpa | 0x3ull;
        auto* pd = reinterpret_cast<uint64_t*>(ram + pdGpa);
        for (int j = 0; j < 512; ++j) {
            pd[j] = (static_cast<uint64_t>(i) * 0x40000000ull + static_cast<uint64_t>(j) * 0x200000ull) | 0x83ull;
        }
    }
}

bool SetRip(const Api& api, WHV_PARTITION_HANDLE partition, uint64_t rip, HrStep& step) {
    WHV_REGISTER_NAME name = WHvX64RegisterRip;
    WHV_REGISTER_VALUE value{};
    value.Reg64 = rip;
    step.Set(api.setRegisters(partition, 0, &name, 1, &value));
    return step.ok();
}

bool ConfigureLongMode(const Api& api, WHV_PARTITION_HANDLE partition, HrStep& step) {
    auto codeSegment = [](uint16_t selector) {
        WHV_REGISTER_VALUE value{};
        value.Segment.Base = 0;
        value.Segment.Limit = 0xFFFFFFFF;
        value.Segment.Selector = selector;
        value.Segment.SegmentType = 0xB;  // execute/read, accessed
        value.Segment.NonSystemSegment = 1;
        value.Segment.Present = 1;
        value.Segment.Long = 1;
        value.Segment.Granularity = 1;
        return value;
    };
    auto dataSegment = [](uint16_t selector) {
        WHV_REGISTER_VALUE value{};
        value.Segment.Base = 0;
        value.Segment.Limit = 0xFFFFFFFF;
        value.Segment.Selector = selector;
        value.Segment.SegmentType = 0x3;  // read/write, accessed
        value.Segment.NonSystemSegment = 1;
        value.Segment.Present = 1;
        value.Segment.Default = 1;
        value.Segment.Granularity = 1;
        return value;
    };

    const WHV_REGISTER_NAME names[] = {
        WHvX64RegisterRip, WHvX64RegisterRsp, WHvX64RegisterRflags, WHvX64RegisterCs,
        WHvX64RegisterDs, WHvX64RegisterEs, WHvX64RegisterSs,
        WHvX64RegisterCr0, WHvX64RegisterCr3, WHvX64RegisterCr4, WHvX64RegisterEfer
    };
    WHV_REGISTER_VALUE values[11]{};
    values[0].Reg64 = kProbeRip;
    values[1].Reg64 = 0x8000;  // valid mapped stack top
    values[2].Reg64 = 0x2;
    values[3] = codeSegment(0x8);
    values[4] = dataSegment(0x10);
    values[5] = dataSegment(0x10);
    values[6] = dataSegment(0x10);
    values[7].Reg64 = 0x80050033ull;  // PE | MP | ET | NE | WP | AM | PG
    values[8].Reg64 = 0x2000;         // PML4 GPA
    values[9].Reg64 = 0x20;           // CR4.PAE
    // EFER: LME (0x100) | LMA (0x400) | NXE (0x800); WHP requires LMA alongside LME.
    values[10].Reg64 = 0xD00;

    step.Set(api.setRegisters(partition, 0, names, 11, values));
    return step.ok();
}

// ---------------------------------------------------------------------------------------------
// Partition fixture.
// ---------------------------------------------------------------------------------------------

struct Partition {
    const char* name = "";
    WHV_PARTITION_HANDLE handle = nullptr;
    void* ram = nullptr;
    bool vpCreated = false;
    HrStep create, setCount, setExits, setup, map, createVp, setRegisters;
    HrStep deleteVp, deletePartition;

    bool Ready() const {
        return create.ok() && setCount.ok() && setExits.ok() && setup.ok() && map.ok() && createVp.ok() && setRegisters.ok();
    }
};

bool SetupPartition(const Api& api, Partition& part) {
    part.create.Set(api.createPartition(&part.handle));
    if (!part.create.ok()) return false;

    UINT32 count = 1;
    part.setCount.Set(api.setPartitionProperty(part.handle, WHvPartitionPropertyCodeProcessorCount, &count, sizeof(count)));
    if (!part.setCount.ok()) return false;

    // RDTSC is left to WHP itself; enabling X64RdtscExit would turn RDTSC into an exit
    // whose context reports host-side fields instead of letting the guest execute it.
    WHV_EXTENDED_VM_EXITS exits{};
    exits.X64RdtscExit = 0;
    part.setExits.Set(api.setPartitionProperty(part.handle, WHvPartitionPropertyCodeExtendedVmExits, &exits, sizeof(exits)));
    if (!part.setExits.ok()) return false;

    part.setup.Set(api.setupPartition(part.handle));
    if (!part.setup.ok()) return false;

    part.ram = VirtualAlloc(nullptr, kRamBytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!part.ram) return false;
    std::memset(part.ram, 0, kRamBytes);
    BuildFixture(static_cast<uint8_t*>(part.ram));

    part.map.Set(api.mapGpaRange(part.handle, part.ram, 0, kRamBytes,
                                 static_cast<WHV_MAP_GPA_RANGE_FLAGS>(WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagWrite |
                                                                      WHvMapGpaRangeFlagExecute)));
    if (!part.map.ok()) return false;

    part.createVp.Set(api.createVirtualProcessor(part.handle, 0, 0));
    part.vpCreated = part.createVp.ok();
    if (!part.createVp.ok()) return false;

    return ConfigureLongMode(api, part.handle, part.setRegisters);
}

void DeletePartition(const Api& api, Partition& part) {
    if (part.vpCreated && part.handle) {
        part.deleteVp.Set(api.deleteVirtualProcessor(part.handle, 0));
        part.vpCreated = false;
    }
    if (part.handle) {
        part.deletePartition.Set(api.deletePartition(part.handle));
        part.handle = nullptr;
    }
    if (part.ram) {
        VirtualFree(part.ram, 0, MEM_RELEASE);
        part.ram = nullptr;
    }
}

// ---------------------------------------------------------------------------------------------
// TSC / reference time readings.
// ---------------------------------------------------------------------------------------------

struct Sample {
    const char* kind = "tsc";
    bool ok = false;
    bool referenceOk = false;
    HRESULT hr = E_FAIL;
    HRESULT referenceHr = E_NOTIMPL;
    uint32_t reason = 0;
    uint64_t tsc = 0;
    uint64_t referenceTime = 0;
    uint64_t rip = 0;
    int64_t hostUs = 0;
};

// Host-side reference time reading. It does NOT run a vCPU; per WHP documentation time resumes
// when WHvResumePartitionTime or WHvRunVirtualProcessor is called, so a property read is the
// only way to observe a suspended partition without resuming it.
Sample ReadPropertyRef(const Api& api, const Partition& part) {
    Sample s;
    s.kind = "property";
    s.hostUs = NowUs();
    if (api.getPartitionProperty) {
        uint64_t referenceTime = 0;
        UINT32 written = 0;
        s.referenceHr = api.getPartitionProperty(part.handle, WHvPartitionPropertyCodeReferenceTime, &referenceTime,
                                                  static_cast<UINT32>(sizeof(referenceTime)), &written);
        if (SUCCEEDED(s.referenceHr)) {
            s.referenceTime = referenceTime;
            s.referenceOk = true;
            s.ok = true;
        }
    }
    return s;
}

// One reading = run the tiny guest once (rdtsc -> store -> out) and read the guest-visible
// TSC back from GPA 0x9000. The partition's reference time counter is read separately via
// WHvGetPartitionProperty(WHvPartitionPropertyCodeReferenceTime) when the export/ property is supported.
Sample ReadTsc(const Api& api, const Partition& part) {
    Sample s;
    HrStep setRip;
    if (!SetRip(api, part.handle, kProbeRip, setRip)) {
        s.hr = setRip.hr;
        s.hostUs = NowUs();
        return s;
    }
    WHV_RUN_VP_EXIT_CONTEXT exit{};
    const HRESULT hr = api.runVirtualProcessor(part.handle, 0, &exit, static_cast<UINT32>(sizeof(exit)));
    s.hostUs = NowUs();
    s.hr = hr;
    s.reason = static_cast<uint32_t>(exit.ExitReason);
    s.rip = exit.VpContext.Rip;
    const bool ioExit = SUCCEEDED(hr) && exit.ExitReason == WHvRunVpExitReasonX64IoPortAccess &&
                        exit.IoPortAccess.PortNumber == kProbeIoPort && exit.IoPortAccess.AccessInfo.IsWrite != 0;
    if (ioExit) {
        uint64_t observed = 0;
        std::memcpy(&observed, static_cast<const uint8_t*>(part.ram) + kTscGpa, sizeof(observed));
        s.tsc = observed;
        s.ok = true;
        s.referenceOk = false;
        s.referenceHr = E_NOTIMPL;
        if (api.getPartitionProperty) {
            uint64_t referenceTime = 0;
            UINT32 written = 0;
            s.referenceHr = api.getPartitionProperty(part.handle, WHvPartitionPropertyCodeReferenceTime, &referenceTime,
                                                      static_cast<UINT32>(sizeof(referenceTime)), &written);
            if (SUCCEEDED(s.referenceHr)) {
                s.referenceTime = referenceTime;
                s.referenceOk = true;
            }
        }
    }
    return s;
}

void WriteSample(JsonOut& json, const Sample& s) {
    json.BeginObject();
    json.Key("kind"); json.String(s.kind);
    json.Key("ok"); json.Bool(s.ok);
    json.Key("hostMonoUs"); json.I64(s.hostUs);
    if (std::strcmp(s.kind, "tsc") == 0) {
        json.Key("hr"); json.String(Hex32(static_cast<uint32_t>(s.hr)));
        json.Key("exitReason"); json.U64(s.reason);
        json.Key("exitReasonName"); json.String(ExitReasonName(static_cast<WHV_RUN_VP_EXIT_REASON>(s.reason)));
    }
    if (s.ok && std::strcmp(s.kind, "tsc") == 0) {
        json.Key("tsc"); json.U64(s.tsc);
        json.Key("rip"); json.String(Hex32(static_cast<uint32_t>(s.rip)));
    }
    json.Key("referenceOk"); json.Bool(s.referenceOk);
    if (s.referenceOk) {
        json.Key("referenceTime"); json.U64(s.referenceTime);
    } else {
        json.Key("referenceHr"); json.String(Hex32(static_cast<uint32_t>(s.referenceHr)));
    }
    json.EndObject();
}

// ---------------------------------------------------------------------------------------------
// Independent partition in a child process.
//
// On this WHP build a single process can only hold one set-up partition: a second
// WHvMapGpaRange in the same process fails with 0xC0370008 (STATUS_VID_PARTITION_ALREADY_EXISTS)
// regardless of create/setup/map ordering (measured by this sample). The independent task is
// therefore hosted by a second whp_pause.exe process (`--child`) that owns its own partition and
// answers `read` requests over pipes.
// ---------------------------------------------------------------------------------------------

bool WriteAll(HANDLE handle, const char* data, size_t size) {
    size_t offset = 0;
    while (offset < size) {
        DWORD written = 0;
        if (!WriteFile(handle, data + offset, static_cast<DWORD>(size - offset), &written, nullptr) || written == 0)
            return false;
        offset += written;
    }
    return true;
}

std::wstring ModulePath() {
    wchar_t buffer[32768];
    const DWORD length = GetModuleFileNameW(nullptr, buffer, 32768);
    return std::wstring(buffer, length);
}

struct ChildPartition {
    HANDLE process = nullptr;
    HANDLE thread = nullptr;
    HANDLE toChild = nullptr;
    HANDLE fromChild = nullptr;
    std::string rx;
    bool ready = false;
    bool stopped = false;
    DWORD pid = 0;
    std::string detail;

    bool Send(const char* line) {
        if (!toChild) return false;
        const size_t length = std::strlen(line);
        return WriteAll(toChild, line, length) && WriteAll(toChild, "\n", 1);
    }

    bool ReadLine(std::string& line, int timeoutMs) {
        const int64_t deadline = NowUs() + static_cast<int64_t>(timeoutMs) * 1000;
        int spin = 0;
        for (;;) {
            const size_t newline = rx.find('\n');
            if (newline != std::string::npos) {
                line = rx.substr(0, newline);
                rx.erase(0, newline + 1);
                if (!line.empty() && line.back() == '\r') line.pop_back();
                return true;
            }
            DWORD available = 0;
            if (!PeekNamedPipe(fromChild, nullptr, 0, nullptr, &available, nullptr)) return false;
            if (available > 0) {
                char chunk[256];
                DWORD got = 0;
                const DWORD want = std::min<DWORD>(available, static_cast<DWORD>(sizeof(chunk)));
                if (!ReadFile(fromChild, chunk, want, &got, nullptr) || got == 0) return false;
                rx.append(chunk, got);
                continue;
            }
            if (NowUs() >= deadline) return false;
            if (spin++ < 64) SwitchToThread(); else Sleep(1);
        }
    }

    bool Start(const std::wstring& exe) {
        SECURITY_ATTRIBUTES sa{};
        sa.nLength = sizeof(sa);
        sa.bInheritHandle = TRUE;
        HANDLE inRead = nullptr, inWrite = nullptr, outRead = nullptr, outWrite = nullptr;
        if (!CreatePipe(&inRead, &inWrite, &sa, 0)) {
            detail = Format("CreatePipe(stdin) failed %lu", GetLastError());
            return false;
        }
        if (!SetHandleInformation(inWrite, HANDLE_FLAG_INHERIT, 0)) {
            detail = "SetHandleInformation(stdin) failed";
            CloseHandle(inRead); CloseHandle(inWrite);
            return false;
        }
        if (!CreatePipe(&outRead, &outWrite, &sa, 0)) {
            detail = Format("CreatePipe(stdout) failed %lu", GetLastError());
            CloseHandle(inRead); CloseHandle(inWrite);
            return false;
        }
        if (!SetHandleInformation(outRead, HANDLE_FLAG_INHERIT, 0)) {
            detail = "SetHandleInformation(stdout) failed";
            CloseHandle(inRead); CloseHandle(inWrite); CloseHandle(outRead); CloseHandle(outWrite);
            return false;
        }
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = inRead;
        si.hStdOutput = outWrite;
        si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
        std::wstring cmd = L"\"" + exe + L"\" --child";
        std::vector<wchar_t> mutableCmd(cmd.begin(), cmd.end());
        mutableCmd.push_back(L'\0');
        PROCESS_INFORMATION pi{};
        const BOOL ok = CreateProcessW(exe.c_str(), mutableCmd.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW,
                                       nullptr, nullptr, &si, &pi);
        const DWORD launchError = GetLastError();
        CloseHandle(inRead);
        CloseHandle(outWrite);
        if (!ok) {
            detail = Format("CreateProcess failed %lu", launchError);
            CloseHandle(inWrite);
            CloseHandle(outRead);
            return false;
        }
        process = pi.hProcess;
        thread = pi.hThread;
        toChild = inWrite;
        fromChild = outRead;
        pid = pi.dwProcessId;
        std::string line;
        if (!ReadLine(line, 15000)) {
            detail = "child did not answer ready";
            return false;
        }
        if (line == "ready") {
            ready = true;
            return true;
        }
        detail = line;
        return false;
    }

    bool TakeSample(Sample& out) {
        out = Sample{};
        if (!ready) return false;
        if (!Send("read")) return false;
        std::string line;
        if (!ReadLine(line, 5000)) return false;
        unsigned okFlag = 0, refOkFlag = 0, reason = 0, hr = 0, refHr = 0;
        unsigned long long tsc = 0, referenceTime = 0;
        long long hostUs = 0;
        if (sscanf_s(line.c_str(), "sample %u %u %llu %llu %lld %u %x %x", &okFlag, &refOkFlag, &tsc, &referenceTime,
                     &hostUs, &reason, &hr, &refHr) != 8)
            return false;
        out.ok = okFlag != 0;
        out.referenceOk = refOkFlag != 0;
        out.tsc = tsc;
        out.referenceTime = referenceTime;
        out.hostUs = hostUs;
        out.reason = reason;
        out.hr = static_cast<HRESULT>(static_cast<uint32_t>(hr));
        out.referenceHr = static_cast<HRESULT>(static_cast<uint32_t>(refHr));
        return true;
    }

    void Stop() {
        if (stopped) return;
        stopped = true;
        if (toChild && ready) Send("quit");
        if (process) {
            if (WaitForSingleObject(process, 5000) != WAIT_OBJECT_0) TerminateProcess(process, 1);
            WaitForSingleObject(process, 1000);
        }
        if (toChild) { CloseHandle(toChild); toChild = nullptr; }
        if (fromChild) { CloseHandle(fromChild); fromChild = nullptr; }
        if (thread) { CloseHandle(thread); thread = nullptr; }
        if (process) { CloseHandle(process); process = nullptr; }
        ready = false;
    }
};

int RunChild() {
    Api api;
    api.Load();
    Partition part;
    part.name = "independent";
    const bool ok = api.HasCoreExports() && SetupPartition(api, part) && part.Ready();
    if (!ok) {
        const std::string line = Format("failed create=%08X count=%08X exits=%08X setup=%08X map=%08X vp=%08X regs=%08X\n",
            static_cast<unsigned>(part.create.hr), static_cast<unsigned>(part.setCount.hr),
            static_cast<unsigned>(part.setExits.hr), static_cast<unsigned>(part.setup.hr),
            static_cast<unsigned>(part.map.hr), static_cast<unsigned>(part.createVp.hr),
            static_cast<unsigned>(part.setRegisters.hr));
        WriteAll(GetStdHandle(STD_OUTPUT_HANDLE), line.data(), line.size());
        DeletePartition(api, part);
        if (api.module) FreeLibrary(api.module);
        return 2;
    }
    WriteAll(GetStdHandle(STD_OUTPUT_HANDLE), "ready\n", 6);
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
    std::string rx;
    for (;;) {
        std::string line;
        bool haveLine = false;
        while (!haveLine) {
            const size_t newline = rx.find('\n');
            if (newline != std::string::npos) {
                line = rx.substr(0, newline);
                rx.erase(0, newline + 1);
                haveLine = true;
                break;
            }
            char chunk[128];
            DWORD got = 0;
            if (!ReadFile(in, chunk, static_cast<DWORD>(sizeof(chunk)), &got, nullptr) || got == 0) break;
            rx.append(chunk, got);
        }
        if (!haveLine) break;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line == "quit") break;
        if (line == "read") {
            const Sample s = ReadTsc(api, part);
            const std::string reply = Format("sample %u %u %llu %llu %lld %u %08X %08X\n", s.ok ? 1u : 0u,
                s.referenceOk ? 1u : 0u, static_cast<unsigned long long>(s.tsc),
                static_cast<unsigned long long>(s.referenceTime), static_cast<long long>(s.hostUs), s.reason,
                static_cast<unsigned>(s.hr), static_cast<unsigned>(s.referenceHr));
            WriteAll(GetStdHandle(STD_OUTPUT_HANDLE), reply.data(), reply.size());
        }
    }
    DeletePartition(api, part);
    if (api.module) FreeLibrary(api.module);
    return 0;
}

// ---------------------------------------------------------------------------------------------
// Measurement result.
// ---------------------------------------------------------------------------------------------

struct Check {
    std::string id;
    bool ok = false;
    std::string detail;
};

struct Measurement {
    Sample aWarm, a0, a1, p0, p1, aEnd, a4, a5;
    Sample bWarm, b0, b1, b2, b3, b4, b5;
    HrStep suspend;
    HrStep resume;
    int64_t tickerStartedUs = 0;
    int64_t tickerStoppedUs = 0;
    uint64_t tickerTicks = 0;
    double hostTscHz = 0.0;
    double controlHostMs = 0.0;
    double controlPausedRefMs = 0.0;
    double controlPausedTscMs = 0.0;
    double controlIndependentRefMs = 0.0;
    double calibTscPerMs = 0.0;
    double pausePropertyHostMs = 0.0;
    double pausePropertyRefMs = 0.0;
    double guestTscAfterPauseMs = 0.0;
    double guestRefAfterPauseMs = 0.0;
    double propertyToRunRefMs = 0.0;
    double pauseHostMs = 0.0;
    double independentHostMs = 0.0;
    double independentRefMs = 0.0;
    double independentTscMs = 0.0;
    double resumeHostMs = 0.0;
    double resumePausedRefMs = 0.0;
    double resumePausedTscMs = 0.0;
    double resumedGapRefMs = 0.0;
    bool computed = false;
};

// WHP reference time is documented in 100 ns units (10,000 ticks per ms).
constexpr double kReferenceTicksPerMs = 10000.0;

double RefMs(uint64_t from, uint64_t to) {
    if (to < from) return -1.0;
    return static_cast<double>(to - from) / kReferenceTicksPerMs;
}

double TscMs(uint64_t from, uint64_t to, double tscPerMs) {
    if (to < from || tscPerMs <= 0.0) return -1.0;
    return static_cast<double>(to - from) / tscPerMs;
}

double HostMs(int64_t fromUs, int64_t toUs) {
    return static_cast<double>(toUs - fromUs) / 1000.0;
}

double CalibrateHostTscHz() {
    // Best-effort host TSC frequency reading for cross-checking the partition TSC scale.
    const int64_t startUs = NowUs();
    const uint64_t startTsc = __rdtsc();
    SleepMs(60);
    const uint64_t endTsc = __rdtsc();
    const int64_t endUs = NowUs();
    const double elapsedMs = HostMs(startUs, endUs);
    if (elapsedMs <= 0.0 || endTsc <= startTsc) return 0.0;
    return static_cast<double>(endTsc - startTsc) / (elapsedMs / 1000.0);
}

struct Options {
    int64_t pauseMs = 400;
    int64_t controlMs = 150;
    int64_t resumeMs = 150;
    int64_t tickMs = 5;
    bool allowLong = false;
    bool printJson = false;
    std::wstring outPath;
};

void PrintUsage() {
    std::fwprintf(stderr,
                  L"usage: whp_pause.exe [--pause-ms N] [--control-ms N] [--resume-ms N] [--tick-ms N]\n"
                  L"                    [--long] [--out PATH] [--json]\n"
                  L"  --pause-ms N   partition-time suspension window in milliseconds (default 400)\n"
                  L"                 values above 5000 require --long (e.g. --pause-ms 60000 --long)\n"
                  L"  --long         allow a pause window above 5000 ms\n"
                  L"  --out PATH     write the JSON report to PATH\n"
                  L"  --json         also print the JSON report to stdout\n"
                  L"  --child        internal: host the independent partition for the parent process\n");
}

bool ParseLong(const wchar_t* text, int64_t& value) {
    if (!text || *text == L'\0') return false;
    wchar_t* end = nullptr;
    const long long parsed = std::wcstoll(text, &end, 10);
    if (end == text || *end != L'\0') return false;
    value = static_cast<int64_t>(parsed);
    return true;
}

bool ParseOptions(int argc, wchar_t** argv, Options& opts, std::wstring& error) {
    for (int i = 1; i < argc; ++i) {
        const std::wstring arg = argv[i];
        auto nextValue = [&](int64_t& target) {
            if (i + 1 >= argc) { error = L"missing value after " + arg; return false; }
            if (!ParseLong(argv[++i], target)) { error = L"invalid integer for " + arg; return false; }
            return true;
        };
        if (arg == L"--pause-ms") { if (!nextValue(opts.pauseMs)) return false; }
        else if (arg == L"--control-ms") { if (!nextValue(opts.controlMs)) return false; }
        else if (arg == L"--resume-ms") { if (!nextValue(opts.resumeMs)) return false; }
        else if (arg == L"--tick-ms") { if (!nextValue(opts.tickMs)) return false; }
        else if (arg == L"--long") { opts.allowLong = true; }
        else if (arg == L"--json") { opts.printJson = true; }
        else if (arg == L"--out") {
            if (i + 1 >= argc) { error = L"missing value after --out"; return false; }
            opts.outPath = argv[++i];
        } else if (arg == L"--help" || arg == L"-h") {
            PrintUsage();
            error = L"help";
            return false;
        } else {
            error = L"unknown argument: " + arg;
            return false;
        }
    }
    if (opts.pauseMs < 10) { error = L"--pause-ms must be at least 10"; return false; }
    if (opts.controlMs < 20) { error = L"--control-ms must be at least 20"; return false; }
    if (opts.resumeMs < 20) { error = L"--resume-ms must be at least 20"; return false; }
    if (opts.tickMs < 1 || opts.tickMs > 1000) { error = L"--tick-ms must be 1..1000"; return false; }
    if (opts.pauseMs > 5000 && !opts.allowLong) {
        error = L"--pause-ms above 5000 requires --long";
        return false;
    }
    if (opts.pauseMs > 600000) { error = L"--pause-ms above 600000 is not supported"; return false; }
    return true;
}

bool WriteTextFile(const std::wstring& path, const std::string& text) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    const BOOL ok = text.empty() ? TRUE : WriteFile(file, text.data(), static_cast<DWORD>(text.size()), &written, nullptr);
    CloseHandle(file);
    return ok != FALSE && written == static_cast<DWORD>(text.size());
}

void WriteChecks(JsonOut& json, const std::vector<Check>& checks) {
    json.Key("checks");
    json.BeginArray();
    for (const Check& check : checks) {
        json.BeginObject();
        json.Key("id"); json.String(check.id);
        json.Key("ok"); json.Bool(check.ok);
        json.Key("detail"); json.String(check.detail);
        json.EndObject();
    }
    json.EndArray();
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc > 1 && std::wcscmp(argv[1], L"--child") == 0) return RunChild();

    // 1 ms timer resolution keeps SleepMs and the pipe poll loop close to their requested times.
    timeBeginPeriod(1);
    struct TimerGuard {
        ~TimerGuard() { timeEndPeriod(1); }
    } timerGuard;

    Options opts;
    std::wstring optionError;
    if (!ParseOptions(argc, argv, opts, optionError)) {
        if (optionError != L"help") std::fwprintf(stderr, L"whp_pause: %ls\n", optionError.c_str());
        PrintUsage();
        return 1;
    }

    Api api;
    api.Load();

    bool hypervisorPresent = false;
    HrStep hypervisorCall;
    if (api.getCapability) {
        WHV_CAPABILITY capability{};
        UINT32 written = 0;
        hypervisorCall.Set(api.getCapability(WHvCapabilityCodeHypervisorPresent, &capability,
                                            static_cast<UINT32>(sizeof(capability)), &written));
        hypervisorPresent = hypervisorCall.ok() && capability.HypervisorPresent != FALSE;
    }

    Partition pausedPart;
    pausedPart.name = "paused";
    ChildPartition child;

    const bool apiLoaded = api.module != nullptr;
    const bool exportsReady = apiLoaded && api.HasCoreExports();

    Measurement m;
    bool setupAttempted = false;
    bool pausedReady = false;
    bool independentReady = false;

    if (exportsReady) {
        setupAttempted = true;
        pausedReady = SetupPartition(api, pausedPart);
        if (pausedReady) m.hostTscHz = CalibrateHostTscHz();
        if (pausedReady) independentReady = child.Start(ModulePath());

        if (pausedReady && independentReady) {
            auto readIndependent = [&]() {
                Sample s;
                child.TakeSample(s);
                return s;
            };
            // Warm-up read: the first WHvRunVirtualProcessor may populate the first page.
            m.aWarm = ReadTsc(api, pausedPart);
            m.bWarm = readIndependent();

            // ---- control window: both partitions keep running.
            m.a0 = ReadTsc(api, pausedPart);
            m.b0 = readIndependent();
            SleepMs(opts.controlMs);
            m.a1 = ReadTsc(api, pausedPart);
            m.b1 = readIndependent();

            // ---- pause window: partition A's time is suspended; B and a host ticker keep going.
            // WHP documentation: "Time will resume when WHvResumePartitionTime or
            // WHvRunVirtualProcessor is called." Therefore the suspended window is sampled with
            // WHvGetPartitionProperty(ReferenceTime) only; no vCPU runs until m.aEnd.
            m.b2 = readIndependent();
            m.suspend.Set(api.suspendPartitionTime(pausedPart.handle));
            m.p0 = ReadPropertyRef(api, pausedPart);

            std::atomic<bool> tickerStop{false};
            std::atomic<uint64_t> tickerTicks{0};
            int64_t tickerStartUs = 0;
            std::thread ticker([&]() {
                tickerStartUs = NowUs();
                while (!tickerStop.load(std::memory_order_relaxed)) {
                    tickerTicks.fetch_add(1, std::memory_order_relaxed);
                    std::this_thread::sleep_for(std::chrono::milliseconds(static_cast<long long>(opts.tickMs)));
                }
            });

            SleepMs(opts.pauseMs);

            m.p1 = ReadPropertyRef(api, pausedPart);  // still suspended: no vCPU ran
            m.aEnd = ReadTsc(api, pausedPart);        // running the vCPU implicitly resumes partition time
            m.b3 = readIndependent();
            tickerStop.store(true);
            ticker.join();
            m.tickerStartedUs = tickerStartUs;
            m.tickerStoppedUs = NowUs();
            m.tickerTicks = tickerTicks.load();

            // ---- resume window: partition A's virtual time must run again.
            m.resume.Set(api.resumePartitionTime(pausedPart.handle));
            m.a4 = ReadTsc(api, pausedPart);
            m.b4 = readIndependent();
            SleepMs(opts.resumeMs);
            m.a5 = ReadTsc(api, pausedPart);
            m.b5 = readIndependent();

            // ---- derived numbers.
            const bool samplesOk = m.a0.ok && m.a1.ok && m.aEnd.ok && m.a4.ok && m.a5.ok && m.p0.ok && m.p1.ok &&
                                   m.b0.ok && m.b1.ok && m.b2.ok && m.b3.ok && m.b4.ok && m.b5.ok &&
                                   m.a0.referenceOk && m.a1.referenceOk && m.a5.referenceOk &&
                                   m.p0.referenceOk && m.p1.referenceOk && m.b0.referenceOk && m.b1.referenceOk &&
                                   m.b2.referenceOk && m.b3.referenceOk && m.b4.referenceOk && m.b5.referenceOk;
            if (samplesOk) {
                m.computed = true;
                m.controlHostMs = HostMs(m.a0.hostUs, m.a1.hostUs);
                m.controlPausedRefMs = RefMs(m.a0.referenceTime, m.a1.referenceTime);
                m.controlIndependentRefMs = RefMs(m.b0.referenceTime, m.b1.referenceTime);
                m.calibTscPerMs = m.controlHostMs > 0.0
                                      ? static_cast<double>(m.a1.tsc - m.a0.tsc) / m.controlHostMs
                                      : 0.0;
                m.controlPausedTscMs = TscMs(m.a0.tsc, m.a1.tsc, m.calibTscPerMs);

                m.pausePropertyHostMs = HostMs(m.p0.hostUs, m.p1.hostUs);
                m.pausePropertyRefMs = RefMs(m.p0.referenceTime, m.p1.referenceTime);
                m.pauseHostMs = HostMs(m.a1.hostUs, m.aEnd.hostUs);
                m.guestTscAfterPauseMs = TscMs(m.a1.tsc, m.aEnd.tsc, m.calibTscPerMs);
                m.guestRefAfterPauseMs = RefMs(m.a1.referenceTime, m.aEnd.referenceTime);
                m.propertyToRunRefMs = RefMs(m.p1.referenceTime, m.aEnd.referenceTime);
                m.independentHostMs = HostMs(m.b2.hostUs, m.b3.hostUs);
                m.independentRefMs = RefMs(m.b2.referenceTime, m.b3.referenceTime);
                m.independentTscMs = TscMs(m.b2.tsc, m.b3.tsc, m.calibTscPerMs);

                m.resumeHostMs = HostMs(m.a4.hostUs, m.a5.hostUs);
                m.resumePausedRefMs = RefMs(m.a4.referenceTime, m.a5.referenceTime);
                m.resumePausedTscMs = TscMs(m.a4.tsc, m.a5.tsc, m.calibTscPerMs);
                m.resumedGapRefMs = RefMs(m.aEnd.referenceTime, m.a4.referenceTime);
            }
        }
    }
    child.Stop();

    // -----------------------------------------------------------------------------------------
    // Checks.
    // -----------------------------------------------------------------------------------------

    std::vector<Check> checks;
    auto add = [&](const char* id, bool ok, const std::string& detail) {
        checks.push_back(Check{id, ok, detail});
    };

    add("whp-available", apiLoaded && exportsReady && hypervisorPresent,
        Format("dllLoaded=%s exports=%s hypervisorPresent=%s hypervisorHr=%s",
               apiLoaded ? "true" : "false", exportsReady ? "true" : "false",
               hypervisorPresent ? "true" : "false",
               hypervisorCall.called ? Hex32(static_cast<uint32_t>(hypervisorCall.hr)).c_str() : "not-called"));
    add("setup-paused-partition", pausedReady, pausedReady ? "partition A setup ok" : "partition A setup failed");
    add("setup-independent-partition", independentReady,
        independentReady ? Format("partition B setup ok in child process pid=%lu", child.pid)
                         : "partition B setup failed: " + (child.detail.empty() ? std::string("not started") : child.detail));

    if (pausedReady && independentReady) {
        auto reasonText = [&](const Sample& s) {
            return Format("ok=%s reason=%s(%u) hr=%s", s.ok ? "true" : "false",
                          ExitReasonName(static_cast<WHV_RUN_VP_EXIT_REASON>(s.reason)), s.reason,
                          Hex32(static_cast<uint32_t>(s.hr)).c_str());
        };
        const bool allSamples = m.computed;
        add("tsc-read-samples", allSamples,
            allSamples ? Format("a0=%s a1=%s aEnd=%s a5=%s b0=%s", reasonText(m.a0).c_str(), reasonText(m.a1).c_str(),
                                reasonText(m.aEnd).c_str(), reasonText(m.a5).c_str(), reasonText(m.b0).c_str())
                       : Format("a0=%s a1=%s aEnd=%s a5=%s", reasonText(m.a0).c_str(), reasonText(m.a1).c_str(),
                                reasonText(m.aEnd).c_str(), reasonText(m.a5).c_str()));
        add("suspend-resume-hresult", m.suspend.ok() && m.resume.ok(),
            Format("suspendHr=%s resumeHr=%s",
                   m.suspend.called ? Hex32(static_cast<uint32_t>(m.suspend.hr)).c_str() : "not-called",
                   m.resume.called ? Hex32(static_cast<uint32_t>(m.resume.hr)).c_str() : "not-called"));

        if (allSamples) {
            const double controlTol = std::max(5.0, 0.10 * m.controlHostMs);
            add("control-tracks-host",
                std::fabs(m.controlPausedRefMs - m.controlHostMs) <= controlTol &&
                    std::fabs(m.controlIndependentRefMs - m.controlHostMs) <= controlTol,
                Format("hostMs=%.3f pausedRefMs=%.3f independentRefMs=%.3f tolMs=%.3f",
                       m.controlHostMs, m.controlPausedRefMs, m.controlIndependentRefMs, controlTol));

            const double hostTscPerMs = m.hostTscHz > 0.0 ? m.hostTscHz / 1000.0 : 0.0;
            const bool calibOk = m.calibTscPerMs > 0.0 && hostTscPerMs > 0.0 &&
                                 std::fabs(m.calibTscPerMs - hostTscPerMs) / hostTscPerMs <= 0.15;
            add("tsc-calibration", calibOk,
                Format("partitionTscPerMs=%.3f hostTscPerMs=%.3f", m.calibTscPerMs, hostTscPerMs));

            const double pauseTol = std::max(50.0, 0.05 * static_cast<double>(opts.pauseMs));
            add("pause-host-window",
                std::fabs(m.pausePropertyHostMs - static_cast<double>(opts.pauseMs)) <= pauseTol,
                Format("requestedMs=%lld propertyHostMs=%.3f a1ToEndHostMs=%.3f tolMs=%.3f",
                       static_cast<long long>(opts.pauseMs), m.pausePropertyHostMs, m.pauseHostMs, pauseTol));

            // While suspended (no vCPU ran between p0 and p1) the partition reference time must stay
            // flat. WHvRunVirtualProcessor / WHvResumePartitionTime resume time, so the TSC sample is
            // taken only after the window.
            const double frozenTol = std::max(1.5, 0.0005 * static_cast<double>(opts.pauseMs));
            const bool frozenOk = m.pausePropertyRefMs >= 0.0 && m.pausePropertyRefMs <= frozenTol &&
                                  (m.pausePropertyHostMs <= 0.0 || m.pausePropertyRefMs <= 0.01 * m.pausePropertyHostMs);
            add("pause-property-frozen", frozenOk,
                Format("propertyHostMs=%.3f propertyRefMs=%.3f tolMs=%.3f ratio=%.6f",
                       m.pausePropertyHostMs, m.pausePropertyRefMs, frozenTol,
                       m.pausePropertyHostMs > 0.0 ? m.pausePropertyRefMs / m.pausePropertyHostMs : -1.0));

            const bool guestOk = m.guestTscAfterPauseMs >= 0.0 && m.guestTscAfterPauseMs <= frozenTol &&
                                 m.guestRefAfterPauseMs >= 0.0 && m.guestRefAfterPauseMs <= frozenTol &&
                                 m.propertyToRunRefMs >= 0.0 && m.propertyToRunRefMs <= 2.0;
            add("pause-guest-tsc-after-window", guestOk,
                Format("guestTscFromControlEndMs=%.3f guestRefFromControlEndMs=%.3f propertyEndToRunRefMs=%.3f tolMs=%.3f",
                       m.guestTscAfterPauseMs, m.guestRefAfterPauseMs, m.propertyToRunRefMs, frozenTol));

            const double indepTol = std::max(5.0, 0.10 * m.independentHostMs);
            const bool indepOk = m.independentHostMs > 0.0 &&
                                 std::fabs(m.independentHostMs - m.pauseHostMs) <= std::max(5.0, 0.05 * m.pauseHostMs) &&
                                 std::fabs(m.independentRefMs - m.independentHostMs) <= indepTol &&
                                 std::fabs(m.independentTscMs - m.independentHostMs) <= indepTol &&
                                 m.independentRefMs > 0.5 * m.independentHostMs;
            add("independent-partition-progress", indepOk,
                Format("independentHostMs=%.3f independentRefMs=%.3f independentTscMs=%.3f pauseHostMs=%.3f",
                       m.independentHostMs, m.independentRefMs, m.independentTscMs, m.pauseHostMs));

            const double tickerElapsedMs = HostMs(m.tickerStartedUs, m.tickerStoppedUs);
            const uint64_t minTicks = std::max<uint64_t>(3, static_cast<uint64_t>(m.pauseHostMs / 100.0));
            const bool tickerOk = m.tickerTicks >= minTicks &&
                                  std::fabs(tickerElapsedMs - m.pauseHostMs) <= std::max(30.0, 0.05 * m.pauseHostMs);
            add("host-independent-task-progress", tickerOk,
                Format("ticks=%llu minTicks=%llu tickerElapsedMs=%.3f pauseHostMs=%.3f tickMs=%lld",
                       static_cast<unsigned long long>(m.tickerTicks), static_cast<unsigned long long>(minTicks),
                       tickerElapsedMs, m.pauseHostMs, static_cast<long long>(opts.tickMs)));

            const double resumeTol = std::max(5.0, 0.10 * m.resumeHostMs);
            const bool resumeOk = m.resumeHostMs > 0.0 &&
                                  std::fabs(m.resumePausedRefMs - m.resumeHostMs) <= resumeTol &&
                                  std::fabs(m.resumePausedTscMs - m.resumeHostMs) <= resumeTol &&
                                  m.resumedGapRefMs >= 0.0 && m.resumedGapRefMs <= std::max(20.0, 0.05 * m.resumeHostMs);
            add("resume-tracks-host", resumeOk,
                Format("resumeHostMs=%.3f pausedRefMs=%.3f pausedTscMs=%.3f gapAfterResumeRefMs=%.3f tolMs=%.3f",
                       m.resumeHostMs, m.resumePausedRefMs, m.resumePausedTscMs, m.resumedGapRefMs, resumeTol));
        }
    }

    // Cleanup first so the report records the real deleteVirtualProcessor/deletePartition results.
    if (pausedPart.handle != nullptr || pausedPart.ram != nullptr) DeletePartition(api, pausedPart);
    if (api.module) FreeLibrary(api.module);

    bool allOk = true;
    for (const Check& check : checks) allOk = allOk && check.ok;

    // -----------------------------------------------------------------------------------------
    // Report.
    // -----------------------------------------------------------------------------------------

    JsonOut json;
    json.BeginObject();
    json.Key("schema"); json.String("chrix.whp-pause/1");
    json.Key("ok"); json.Bool(allOk);
    json.Key("generatedAt"); json.String(UtcNowIso());
    json.Key("host");
    json.BeginObject();
    json.Key("pauseRequestedMs"); json.I64(opts.pauseMs);
    json.Key("controlMs"); json.I64(opts.controlMs);
    json.Key("resumeMs"); json.I64(opts.resumeMs);
    json.Key("tickMs"); json.I64(opts.tickMs);
    json.Key("longAllowed"); json.Bool(opts.allowLong);
    json.Key("hostTscHz"); json.Number(m.hostTscHz);
    json.EndObject();

    json.Key("api");
    json.BeginObject();
    json.Key("loaded"); json.Bool(apiLoaded);
    json.Key("loadError"); json.U64(static_cast<uint64_t>(api.loadError));
    json.Key("exports");
    json.BeginObject();
    json.Key("WHvCreatePartition"); json.Bool(api.createPartition != nullptr);
    json.Key("WHvSetupPartition"); json.Bool(api.setupPartition != nullptr);
    json.Key("WHvDeletePartition"); json.Bool(api.deletePartition != nullptr);
    json.Key("WHvSetPartitionProperty"); json.Bool(api.setPartitionProperty != nullptr);
    json.Key("WHvGetPartitionProperty"); json.Bool(api.getPartitionProperty != nullptr);
    json.Key("WHvMapGpaRange"); json.Bool(api.mapGpaRange != nullptr);
    json.Key("WHvCreateVirtualProcessor"); json.Bool(api.createVirtualProcessor != nullptr);
    json.Key("WHvDeleteVirtualProcessor"); json.Bool(api.deleteVirtualProcessor != nullptr);
    json.Key("WHvRunVirtualProcessor"); json.Bool(api.runVirtualProcessor != nullptr);
    json.Key("WHvSetVirtualProcessorRegisters"); json.Bool(api.setRegisters != nullptr);
    json.Key("WHvSuspendPartitionTime"); json.Bool(api.suspendPartitionTime != nullptr);
    json.Key("WHvResumePartitionTime"); json.Bool(api.resumePartitionTime != nullptr);
    json.EndObject();
    json.Key("hypervisorPresent"); json.Bool(hypervisorPresent);
    json.Key("hypervisorHr"); json.String(hypervisorCall.called ? Hex32(static_cast<uint32_t>(hypervisorCall.hr)) : "not-called");
    json.EndObject();

    json.Key("partitions");
    json.BeginObject();
    json.Key("paused");
    json.BeginObject();
    json.Key("mode"); json.String("in-process");
    json.Key("ready"); json.Bool(pausedPart.Ready());
    json.Key("steps");
    json.BeginObject();
    json.Key("createPartition"); WriteStep(json, pausedPart.create);
    json.Key("setProcessorCount"); WriteStep(json, pausedPart.setCount);
    json.Key("setExtendedVmExits"); WriteStep(json, pausedPart.setExits);
    json.Key("setupPartition"); WriteStep(json, pausedPart.setup);
    json.Key("mapGpaRange"); WriteStep(json, pausedPart.map);
    json.Key("createVirtualProcessor"); WriteStep(json, pausedPart.createVp);
    json.Key("setRegisters"); WriteStep(json, pausedPart.setRegisters);
    json.EndObject();
    json.Key("cleanup");
    json.BeginObject();
    json.Key("deleteVirtualProcessor"); WriteStep(json, pausedPart.deleteVp);
    json.Key("deletePartition"); WriteStep(json, pausedPart.deletePartition);
    json.EndObject();
    json.EndObject();
    json.Key("independent");
    json.BeginObject();
    json.Key("mode"); json.String("child-process");
    json.Key("pid"); json.U64(child.pid);
    json.Key("ready"); json.Bool(independentReady);
    json.Key("detail"); json.String(child.detail);
    json.EndObject();
    json.EndObject();

    json.Key("samples");
    json.BeginObject();
    json.Key("paused");
    json.BeginObject();
    json.Key("warm"); WriteSample(json, m.aWarm);
    json.Key("controlStart"); WriteSample(json, m.a0);
    json.Key("controlEnd"); WriteSample(json, m.a1);
    json.Key("suspendPropertyStart"); WriteSample(json, m.p0);
    json.Key("suspendPropertyEnd"); WriteSample(json, m.p1);
    json.Key("firstRunAfterSuspend"); WriteSample(json, m.aEnd);
    json.Key("resumeStart"); WriteSample(json, m.a4);
    json.Key("resumeEnd"); WriteSample(json, m.a5);
    json.EndObject();
    json.Key("independent");
    json.BeginObject();
    json.Key("warm"); WriteSample(json, m.bWarm);
    json.Key("controlStart"); WriteSample(json, m.b0);
    json.Key("controlEnd"); WriteSample(json, m.b1);
    json.Key("pauseStart"); WriteSample(json, m.b2);
    json.Key("pauseEnd"); WriteSample(json, m.b3);
    json.Key("resumeStart"); WriteSample(json, m.b4);
    json.Key("resumeEnd"); WriteSample(json, m.b5);
    json.EndObject();
    json.EndObject();

    const double tickerElapsedMs = m.tickerStoppedUs > m.tickerStartedUs
                                       ? HostMs(m.tickerStartedUs, m.tickerStoppedUs)
                                       : 0.0;
    json.Key("windows");
    json.BeginObject();
    json.Key("control");
    json.BeginObject();
    json.Key("hostMs"); json.Number(m.controlHostMs);
    json.Key("pausedRefMs"); json.Number(m.controlPausedRefMs);
    json.Key("pausedTscMs"); json.Number(m.controlPausedTscMs);
    json.Key("independentRefMs"); json.Number(m.controlIndependentRefMs);
    json.Key("tscCalibrationTicksPerMs"); json.Number(m.calibTscPerMs);
    json.EndObject();
    json.Key("pause");
    json.BeginObject();
    json.Key("requestedMs"); json.I64(opts.pauseMs);
    json.Key("propertyHostMs"); json.Number(m.pausePropertyHostMs);
    json.Key("propertyRefMs"); json.Number(m.pausePropertyRefMs);
    json.Key("hostMs"); json.Number(m.pauseHostMs);
    json.Key("guestTscAfterPauseMs"); json.Number(m.guestTscAfterPauseMs);
    json.Key("guestRefAfterPauseMs"); json.Number(m.guestRefAfterPauseMs);
    json.Key("propertyToRunRefMs"); json.Number(m.propertyToRunRefMs);
    json.Key("independentHostMs"); json.Number(m.independentHostMs);
    json.Key("independentRefMs"); json.Number(m.independentRefMs);
    json.Key("independentTscMs"); json.Number(m.independentTscMs);
    json.Key("tickerTicks"); json.U64(m.tickerTicks);
    json.Key("tickerElapsedMs"); json.Number(tickerElapsedMs);
    json.Key("suspendHr"); json.String(m.suspend.called ? Hex32(static_cast<uint32_t>(m.suspend.hr)) : "not-called");
    json.Key("resumeHr"); json.String(m.resume.called ? Hex32(static_cast<uint32_t>(m.resume.hr)) : "not-called");
    json.EndObject();
    json.Key("resume");
    json.BeginObject();
    json.Key("hostMs"); json.Number(m.resumeHostMs);
    json.Key("pausedRefMs"); json.Number(m.resumePausedRefMs);
    json.Key("pausedTscMs"); json.Number(m.resumePausedTscMs);
    json.Key("gapAfterResumeRefMs"); json.Number(m.resumedGapRefMs);
    json.EndObject();
    json.EndObject();

    WriteChecks(json, checks);
    json.EndObject();

    const std::string report = json.Text();
    bool fileOk = true;
    if (!opts.outPath.empty()) fileOk = WriteTextFile(opts.outPath, report + "\n");
    if (opts.printJson) std::fwrite((report + "\n").c_str(), 1, report.size() + 1, stdout);

    std::printf("whp-pause: ok=%s pauseMs=%lld propertyHostMs=%.3f propertyRefMs=%.3f guestTscAfterPauseMs=%.3f "
                "independentRefMs=%.3f ticks=%llu\n",
                allOk ? "true" : "false", static_cast<long long>(opts.pauseMs), m.pausePropertyHostMs,
                m.pausePropertyRefMs, m.guestTscAfterPauseMs, m.independentRefMs,
                static_cast<unsigned long long>(m.tickerTicks));
    for (const Check& check : checks) {
        if (!check.ok) std::printf("  FAIL %s: %s\n", check.id.c_str(), check.detail.c_str());
    }
    if (!fileOk) {
        std::printf("  FAIL report write: could not write %ls\n", opts.outPath.c_str());
        return 2;
    }
    if (!exportsReady || !hypervisorPresent || (setupAttempted && (!pausedReady || !independentReady))) return 2;
    return allOk ? 0 : 3;
}
