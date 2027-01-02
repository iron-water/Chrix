// SPDX-License-Identifier: GPL-2.0-or-later
// Standalone Windows Hypervisor Platform (WHP) probe checks.
//
// Every WHP API call records the real HRESULT. When the caller lacks the privilege required
// for an operation (for example a zero-capability AppContainer), the probe reports that
// HRESULT and marks the dependent checks as skipped or failed - it never substitutes S_OK.
#include "whp_checks.hpp"

#include "json.hpp"
#include "win_context.hpp"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <WinHvPlatformDefs.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <string>
#include <thread>
#include <vector>

namespace whp_probe {

namespace {

using Clock = std::chrono::steady_clock;

int64_t MicrosecondsSince(Clock::time_point start) {
    return std::chrono::duration_cast<std::chrono::microseconds>(Clock::now() - start).count();
}

std::string UtcNowIso() {
    SYSTEMTIME utc{};
    GetSystemTime(&utc);
    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "%04u-%02u-%02uT%02u:%02u:%02uZ",
                  static_cast<unsigned>(utc.wYear), static_cast<unsigned>(utc.wMonth),
                  static_cast<unsigned>(utc.wDay), static_cast<unsigned>(utc.wHour),
                  static_cast<unsigned>(utc.wMinute), static_cast<unsigned>(utc.wSecond));
    return buffer;
}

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
using pfn_WHvMapGpaRange = HRESULT(WINAPI*)(WHV_PARTITION_HANDLE, VOID*, WHV_GUEST_PHYSICAL_ADDRESS, UINT64, WHV_MAP_GPA_RANGE_FLAGS);
using pfn_WHvUnmapGpaRange = HRESULT(WINAPI*)(WHV_PARTITION_HANDLE, WHV_GUEST_PHYSICAL_ADDRESS, UINT64);
using pfn_WHvCreateVirtualProcessor = HRESULT(WINAPI*)(WHV_PARTITION_HANDLE, UINT32, UINT32);
using pfn_WHvDeleteVirtualProcessor = HRESULT(WINAPI*)(WHV_PARTITION_HANDLE, UINT32);
using pfn_WHvRunVirtualProcessor = HRESULT(WINAPI*)(WHV_PARTITION_HANDLE, UINT32, VOID*, UINT32);
using pfn_WHvCancelRunVirtualProcessor = HRESULT(WINAPI*)(WHV_PARTITION_HANDLE, UINT32, UINT32);
using pfn_WHvSetVirtualProcessorRegisters = HRESULT(WINAPI*)(WHV_PARTITION_HANDLE, UINT32, const WHV_REGISTER_NAME*, UINT32, const WHV_REGISTER_VALUE*);
using pfn_WHvGetVirtualProcessorRegisters = HRESULT(WINAPI*)(WHV_PARTITION_HANDLE, UINT32, const WHV_REGISTER_NAME*, UINT32, WHV_REGISTER_VALUE*);
using pfn_WHvCreateNotificationPort = HRESULT(WINAPI*)(WHV_PARTITION_HANDLE, const WHV_NOTIFICATION_PORT_PARAMETERS*, HANDLE, WHV_NOTIFICATION_PORT_HANDLE*);
using pfn_WHvDeleteNotificationPort = HRESULT(WINAPI*)(WHV_PARTITION_HANDLE, WHV_NOTIFICATION_PORT_HANDLE);

struct Api {
    HMODULE module = nullptr;
    DWORD loadError = 0;
    pfn_WHvGetCapability getCapability = nullptr;
    pfn_WHvCreatePartition createPartition = nullptr;
    pfn_WHvSetupPartition setupPartition = nullptr;
    pfn_WHvDeletePartition deletePartition = nullptr;
    pfn_WHvSetPartitionProperty setPartitionProperty = nullptr;
    pfn_WHvMapGpaRange mapGpaRange = nullptr;
    pfn_WHvUnmapGpaRange unmapGpaRange = nullptr;
    pfn_WHvCreateVirtualProcessor createVirtualProcessor = nullptr;
    pfn_WHvDeleteVirtualProcessor deleteVirtualProcessor = nullptr;
    pfn_WHvRunVirtualProcessor runVirtualProcessor = nullptr;
    pfn_WHvCancelRunVirtualProcessor cancelRunVirtualProcessor = nullptr;
    pfn_WHvSetVirtualProcessorRegisters setRegisters = nullptr;
    pfn_WHvGetVirtualProcessorRegisters getRegisters = nullptr;
    pfn_WHvCreateNotificationPort createNotificationPort = nullptr;
    pfn_WHvDeleteNotificationPort deleteNotificationPort = nullptr;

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
        mapGpaRange = LoadSymbol<pfn_WHvMapGpaRange>(module, "WHvMapGpaRange");
        unmapGpaRange = LoadSymbol<pfn_WHvUnmapGpaRange>(module, "WHvUnmapGpaRange");
        createVirtualProcessor = LoadSymbol<pfn_WHvCreateVirtualProcessor>(module, "WHvCreateVirtualProcessor");
        deleteVirtualProcessor = LoadSymbol<pfn_WHvDeleteVirtualProcessor>(module, "WHvDeleteVirtualProcessor");
        runVirtualProcessor = LoadSymbol<pfn_WHvRunVirtualProcessor>(module, "WHvRunVirtualProcessor");
        cancelRunVirtualProcessor = LoadSymbol<pfn_WHvCancelRunVirtualProcessor>(module, "WHvCancelRunVirtualProcessor");
        setRegisters = LoadSymbol<pfn_WHvSetVirtualProcessorRegisters>(module, "WHvSetVirtualProcessorRegisters");
        getRegisters = LoadSymbol<pfn_WHvGetVirtualProcessorRegisters>(module, "WHvGetVirtualProcessorRegisters");
        createNotificationPort = LoadSymbol<pfn_WHvCreateNotificationPort>(module, "WHvCreateNotificationPort");
        deleteNotificationPort = LoadSymbol<pfn_WHvDeleteNotificationPort>(module, "WHvDeleteNotificationPort");
    }
};

struct HrCall {
    HRESULT hr = E_FAIL;
    bool called = false;
    bool ok() const { return called && SUCCEEDED(hr); }
};

void WriteHrObject(JsonWriter& json, const HrCall& call) {
    json.beginObject();
    json.key("called"); json.boolean(call.called);
    if (call.called) {
        json.key("hr"); json.string(Hex32(static_cast<uint32_t>(call.hr)));
        json.key("ok"); json.boolean(SUCCEEDED(call.hr));
    }
    json.endObject();
}

void WriteSkipped(JsonWriter& json, const char* reason) {
    json.beginObject();
    json.key("skipped"); json.boolean(true);
    json.key("reason"); json.string(reason);
    json.endObject();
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

const char* ProcessorVendorName(WHV_PROCESSOR_VENDOR vendor) {
    switch (vendor) {
    case WHvProcessorVendorAmd: return "amd";
    case WHvProcessorVendorIntel: return "intel";
    case WHvProcessorVendorHygon: return "hygon";
    default: return "unknown";
    }
}

// ---------------------------------------------------------------------------------------------
// Guest fixtures. The probe runs a single vCPU in 64-bit long mode with identity-mapped RAM.
// ---------------------------------------------------------------------------------------------

constexpr uint64_t kRamBytes = 2ull << 20;
constexpr uint64_t kMinimalRip = 0x1000;
constexpr uint64_t kMinimalHltRip = 0x1022;
constexpr uint64_t kMinimalMemGpa = 0x9000;
constexpr uint64_t kMagic = 0x1122334455667788ull;
constexpr uint16_t kMinimalIoPort = 0x80;
constexpr uint32_t kMinimalIoValue = 0x12345678u;
constexpr uint64_t kMmioGpa = 0xE0000000ull;
constexpr uint64_t kDoorbellGpa = 0xE0001000ull;
constexpr uint64_t kSpinRip = 0x1300;
constexpr uint64_t kResumeRip = 0x1400;
constexpr uint64_t kMmioLoopRip = 0x1600;
constexpr uint64_t kDoorbellLoopRip = 0x1700;
constexpr uint64_t kMismatchLoopRip = 0x1800;
constexpr uint8_t kLoopWrites = 16;
constexpr size_t kLoopStoreBytes = 3;  // "mov [rbx], rax" = 48 89 03

void PutU64(uint8_t* dst, uint64_t value) {
    std::memcpy(dst, &value, sizeof(value));
}

// Layout (page tables at 0x2000..0x7FFF, 2 MiB identity pages covering 0..4 GiB):
//   0x1000 mov rax, 0x1122334455667788
//   0x100A mov rbx, 0x9000
//   0x1014 mov [rbx], rax
//   0x1017 mov eax, 0x12345678
//   0x101C mov edx, 0x80
//   0x1021 out dx, eax
//   0x1022 hlt
void BuildMinimalGuest(uint8_t* ram) {
    static const uint8_t kCode[] = {
        0x48, 0xB8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11,  // mov rax, MAGIC
        0x48, 0xBB, 0x00, 0x90, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,  // mov rbx, 0x9000
        0x48, 0x89, 0x03,                                            // mov [rbx], rax
        0xB8, 0x78, 0x56, 0x34, 0x12,                                // mov eax, 0x12345678
        0xBA, 0x80, 0x00, 0x00, 0x00,                                // mov edx, 0x80
        0xEF,                                                        // out dx, eax
        0xF4                                                         // hlt
    };
    std::memcpy(ram + kMinimalRip, kCode, sizeof(kCode));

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

//   mov rbx, gpa; mov ecx, count; mov rax, value;
// loop: mov [rbx], rax; dec rcx; jnz loop; hlt
void BuildLoopGuest(uint8_t* dst, uint64_t gpa, uint64_t value, uint8_t count) {
    uint8_t code[] = {
        0x48, 0xBB, 0, 0, 0, 0, 0, 0, 0, 0,
        0xB9, 0, 0, 0, 0,
        0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0,
        0x48, 0x89, 0x03,
        0x48, 0xFF, 0xC9,
        0x75, 0xF8,
        0xF4
    };
    PutU64(code + 2, gpa);
    code[11] = count;
    PutU64(code + 17, value);
    std::memcpy(dst, code, sizeof(code));
}

//   mov eax, 0xCAFEBABE; mov edx, 0x81; out dx, eax; hlt
void BuildResumeGuest(uint8_t* dst) {
    static const uint8_t kCode[] = {
        0xB8, 0xBE, 0xBA, 0xFE, 0xCA,
        0xBA, 0x81, 0x00, 0x00, 0x00,
        0xEF,
        0xF4
    };
    std::memcpy(dst, kCode, sizeof(kCode));
}

bool SetRip(const Api& api, WHV_PARTITION_HANDLE partition, uint64_t rip, HrCall& call) {
    WHV_REGISTER_NAME name = WHvX64RegisterRip;
    WHV_REGISTER_VALUE value{};
    value.Reg64 = rip;
    call.called = true;
    call.hr = api.setRegisters(partition, 0, &name, 1, &value);
    return SUCCEEDED(call.hr);
}

bool ConfigureLongMode(const Api& api, WHV_PARTITION_HANDLE partition, HrCall& call) {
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
    values[0].Reg64 = kMinimalRip;
    values[1].Reg64 = 0x8000;  // valid mapped stack top
    values[2].Reg64 = 0x2;
    values[3] = codeSegment(0x8);
    values[4] = dataSegment(0x10);
    values[5] = dataSegment(0x10);
    values[6] = dataSegment(0x10);
    values[7].Reg64 = 0x80050033ull;  // PE | MP | ET | NE | WP | AM | PG
    values[8].Reg64 = 0x2000;         // PML4 GPA
    values[9].Reg64 = 0x20;           // CR4.PAE
    // EFER: LME (0x100) | LMA (0x400) | NXE (0x800). With CR0.PG = 1 this WHP build requires
    // LMA to be written alongside LME (writing LME alone returns 0xC0350005).
    values[10].Reg64 = 0xD00;

    call.called = true;
    call.hr = api.setRegisters(partition, 0, names, 11, values);
    return SUCCEEDED(call.hr);
}

// ---------------------------------------------------------------------------------------------
// Capability query results
// ---------------------------------------------------------------------------------------------

struct CapabilityProbe {
    bool hypervisorPresent = false;
    HrCall hypervisorCall;
    bool hypervisorValue = false;
};

CapabilityProbe RunCapabilities(const Api& api, JsonWriter& json) {
    CapabilityProbe result;
    json.beginObject();

    auto query = [&](WHV_CAPABILITY_CODE code, WHV_CAPABILITY& capability, UINT32& written) {
        capability = WHV_CAPABILITY{};
        written = 0;
        HrCall call;
        if (!api.getCapability) return call;
        call.called = true;
        call.hr = api.getCapability(code, &capability, static_cast<UINT32>(sizeof(capability)), &written);
        return call;
    };
    auto beginEntry = [&](const char* key, const HrCall& call) -> bool {
        json.key(key);
        if (!call.called) {
            WriteSkipped(json, "WHvGetCapability export missing");
            return false;
        }
        json.beginObject();
        json.key("hr"); json.string(Hex32(static_cast<uint32_t>(call.hr)));
        json.key("ok"); json.boolean(SUCCEEDED(call.hr));
        return true;
    };
    auto endEntry = [&]() { json.endObject(); };

    {
        WHV_CAPABILITY capability{};
        UINT32 written = 0;
        const HrCall call = query(WHvCapabilityCodeHypervisorPresent, capability, written);
        result.hypervisorCall = call;
        result.hypervisorValue = call.ok() && capability.HypervisorPresent != FALSE;
        result.hypervisorPresent = result.hypervisorValue;
        if (beginEntry("hypervisorPresent", call)) {
            if (call.ok()) {
                json.key("value"); json.boolean(capability.HypervisorPresent != FALSE);
                json.key("writtenBytes"); json.number(static_cast<uint64_t>(written));
            }
            endEntry();
        }
    }
    {
        WHV_CAPABILITY capability{};
        UINT32 written = 0;
        const HrCall call = query(WHvCapabilityCodeFeatures, capability, written);
        if (beginEntry("features", call)) {
            if (call.ok()) {
                const auto& features = capability.Features;
                json.key("raw"); json.string(Hex64(features.AsUINT64));
                json.key("partialUnmap"); json.boolean(features.PartialUnmap != 0);
                json.key("localApicEmulation"); json.boolean(features.LocalApicEmulation != 0);
                json.key("xsave"); json.boolean(features.Xsave != 0);
                json.key("dirtyPageTracking"); json.boolean(features.DirtyPageTracking != 0);
                json.key("speculationControl"); json.boolean(features.SpeculationControl != 0);
                json.key("apicRemoteRead"); json.boolean(features.ApicRemoteRead != 0);
                json.key("idleSuspend"); json.boolean(features.IdleSuspend != 0);
                json.key("virtualPciDeviceSupport"); json.boolean(features.VirtualPciDeviceSupport != 0);
                json.key("iommuSupport"); json.boolean(features.IommuSupport != 0);
                json.key("vpHotAddRemove"); json.boolean(features.VpHotAddRemove != 0);
                json.key("deviceAccessTracking"); json.boolean(features.DeviceAccessTracking != 0);
            }
            endEntry();
        }
    }
    {
        WHV_CAPABILITY capability{};
        UINT32 written = 0;
        const HrCall call = query(WHvCapabilityCodeProcessorVendor, capability, written);
        if (beginEntry("processorVendor", call)) {
            if (call.ok()) {
                json.key("value"); json.number(static_cast<uint64_t>(capability.ProcessorVendor));
                json.key("name"); json.string(ProcessorVendorName(capability.ProcessorVendor));
            }
            endEntry();
        }
    }
    {
        WHV_CAPABILITY capability{};
        UINT32 written = 0;
        const HrCall call = query(WHvCapabilityCodeProcessorFeatures, capability, written);
        if (beginEntry("processorFeatures", call)) {
            if (call.ok()) { json.key("raw"); json.string(Hex64(capability.ProcessorFeatures.AsUINT64)); }
            endEntry();
        }
    }
    {
        WHV_CAPABILITY capability{};
        UINT32 written = 0;
        const HrCall call = query(WHvCapabilityCodeProcessorClFlushSize, capability, written);
        if (beginEntry("processorClFlushSize", call)) {
            if (call.ok()) { json.key("value"); json.number(static_cast<uint64_t>(capability.ProcessorClFlushSize)); }
            endEntry();
        }
    }
    {
        WHV_CAPABILITY capability{};
        UINT32 written = 0;
        const HrCall call = query(WHvCapabilityCodeProcessorClockFrequency, capability, written);
        if (beginEntry("processorClockFrequency", call)) {
            if (call.ok()) { json.key("value"); json.number(capability.ProcessorClockFrequency); }
            endEntry();
        }
    }
    {
        WHV_CAPABILITY capability{};
        UINT32 written = 0;
        const HrCall call = query(WHvCapabilityCodeInterruptClockFrequency, capability, written);
        if (beginEntry("interruptClockFrequency", call)) {
            if (call.ok()) { json.key("value"); json.number(capability.InterruptClockFrequency); }
            endEntry();
        }
    }
    {
        WHV_CAPABILITY capability{};
        UINT32 written = 0;
        const HrCall call = query(WHvCapabilityCodePhysicalAddressWidth, capability, written);
        if (beginEntry("physicalAddressWidth", call)) {
            if (call.ok()) { json.key("value"); json.number(static_cast<uint64_t>(capability.PhysicalAddressWidth)); }
            endEntry();
        }
    }
    {
        WHV_CAPABILITY capability{};
        UINT32 written = 0;
        const HrCall call = query(WHvCapabilityCodeProcessorXsaveFeatures, capability, written);
        if (beginEntry("processorXsaveFeatures", call)) {
            if (call.ok()) { json.key("raw"); json.string(Hex64(capability.ProcessorXsaveFeatures.AsUINT64)); }
            endEntry();
        }
    }
    json.endObject();
    return result;
}

// ---------------------------------------------------------------------------------------------// Minimal vCPU execution
// ---------------------------------------------------------------------------------------------

struct MinimalExecution {
    std::string status = "skipped";
    std::string reason;
    HrCall createPartition;
    HrCall setProcessorCount;
    HrCall setupPartition;
    HrCall mapGpaRange;
    HrCall createVirtualProcessor;
    HrCall setRegisters;
    HrCall runToIoPort;
    HrCall getRegisters;
    HrCall setRipToHalt;
    HrCall runHalt;
    WHV_RUN_VP_EXIT_CONTEXT ioExit{};
    WHV_RUN_VP_EXIT_CONTEXT haltExit{};
    bool ramAllocated = false;
    DWORD ramError = 0;
    bool ioPortMatched = false;
    bool guestMemoryChecked = false;
    bool guestMemoryMatched = false;
    bool raxMatched = false;
    bool haltMatched = false;
    uint64_t guestExpected = kMagic;
    uint64_t guestObserved = 0;
    uint64_t raxObserved = 0;
    uint64_t ripObserved = 0;
    int64_t elapsedUs = 0;
    bool partitionReady = false;
    bool ok = false;
};

void WriteMinimalExecution(JsonWriter& json, const MinimalExecution& exec) {
    json.beginObject();
    json.key("status"); json.string(exec.status);
    if (!exec.reason.empty()) {
        json.key("reason"); json.string(exec.reason);
    }
    json.key("steps");
    json.beginObject();
    json.key("createPartition"); WriteHrObject(json, exec.createPartition);
    json.key("setProcessorCount"); WriteHrObject(json, exec.setProcessorCount);
    json.key("setupPartition"); WriteHrObject(json, exec.setupPartition);
    json.key("mapGpaRange"); WriteHrObject(json, exec.mapGpaRange);
    json.key("createVirtualProcessor"); WriteHrObject(json, exec.createVirtualProcessor);
    json.key("setRegisters"); WriteHrObject(json, exec.setRegisters);
    json.key("runToIoPort"); WriteHrObject(json, exec.runToIoPort);
    json.key("getRegisters"); WriteHrObject(json, exec.getRegisters);
    json.key("setRipToHalt"); WriteHrObject(json, exec.setRipToHalt);
    json.key("runHalt"); WriteHrObject(json, exec.runHalt);
    json.endObject();
    json.key("ramAllocated"); json.boolean(exec.ramAllocated);
    json.key("ramError"); json.number(static_cast<uint64_t>(exec.ramError));
    if (exec.runToIoPort.called) {
        json.key("ioExit");
        json.beginObject();
        json.key("reason"); json.string(Hex32(static_cast<uint32_t>(exec.ioExit.ExitReason)));
        json.key("reasonName"); json.string(ExitReasonName(exec.ioExit.ExitReason));
        json.key("rip"); json.string(Hex64(exec.ioExit.VpContext.Rip));
        json.key("port"); json.number(static_cast<uint64_t>(exec.ioExit.IoPortAccess.PortNumber));
        json.key("accessSize"); json.number(static_cast<uint64_t>(exec.ioExit.IoPortAccess.AccessInfo.AccessSize));
        json.key("isWrite"); json.boolean(exec.ioExit.IoPortAccess.AccessInfo.IsWrite != 0);
        json.key("rax"); json.string(Hex64(exec.ioExit.IoPortAccess.Rax));
        json.endObject();
        json.key("ioPortMatched"); json.boolean(exec.ioPortMatched);
    }
    if (exec.guestMemoryChecked) {
        json.key("guestMemoryWrite");
        json.beginObject();
        json.key("gpa"); json.string(Hex64(kMinimalMemGpa));
        json.key("expected"); json.string(Hex64(exec.guestExpected));
        json.key("observed"); json.string(Hex64(exec.guestObserved));
        json.key("ok"); json.boolean(exec.guestMemoryMatched);
        json.endObject();
    }
    if (exec.getRegisters.called) {
        json.key("registerRead");
        json.beginObject();
        json.key("rax"); json.string(Hex64(exec.raxObserved));
        json.key("rip"); json.string(Hex64(exec.ripObserved));
        json.key("raxMatched"); json.boolean(exec.raxMatched);
        json.endObject();
    }
    if (exec.runHalt.called) {
        json.key("haltExit");
        json.beginObject();
        json.key("reason"); json.string(Hex32(static_cast<uint32_t>(exec.haltExit.ExitReason)));
        json.key("reasonName"); json.string(ExitReasonName(exec.haltExit.ExitReason));
        json.key("rip"); json.string(Hex64(exec.haltExit.VpContext.Rip));
        json.endObject();
        json.key("haltMatched"); json.boolean(exec.haltMatched);
    }
    json.key("elapsedUs"); json.number(exec.elapsedUs);
    json.key("ok"); json.boolean(exec.ok);
    json.endObject();
}

// ---------------------------------------------------------------------------------------------
// Cancellation
// ---------------------------------------------------------------------------------------------

struct CancellationResult {
    std::string status = "skipped";
    std::string reason;
    HrCall setRipToSpin;
    HrCall cancel;
    HRESULT runHr = E_FAIL;
    bool runCalled = false;
    bool canceled = false;
    bool timedOut = false;
    uint32_t cancelReason = 0xFFFFFFFFu;
    int64_t latencyUs = 0;
    HrCall resumeSetRip;
    HrCall resumeRun;
    WHV_RUN_VP_EXIT_CONTEXT resumeExit{};
    bool resumeMatched = false;
    bool ok = false;
};

void WriteCancellation(JsonWriter& json, const CancellationResult& result) {
    json.beginObject();
    json.key("status"); json.string(result.status);
    if (!result.reason.empty()) {
        json.key("reason"); json.string(result.reason);
    }
    if (result.status != "skipped") {
        json.key("setRipToSpin"); WriteHrObject(json, result.setRipToSpin);
        json.key("cancelCall"); WriteHrObject(json, result.cancel);
        json.key("run");
        json.beginObject();
        json.key("hr"); json.string(Hex32(static_cast<uint32_t>(result.runHr)));
        json.key("called"); json.boolean(result.runCalled);
        json.key("ok"); json.boolean(result.runCalled && SUCCEEDED(result.runHr));
        json.key("canceled"); json.boolean(result.canceled);
        json.key("timedOut"); json.boolean(result.timedOut);
        json.key("cancelReason"); json.number(static_cast<uint64_t>(result.cancelReason));
        json.key("latencyUs"); json.number(result.latencyUs);
        json.endObject();
    }
    json.key("resumeAfterCancel");
    if (result.status == "skipped") {
        WriteSkipped(json, "cancellation not run");
    } else {
        json.beginObject();
        json.key("setRip"); WriteHrObject(json, result.resumeSetRip);
        json.key("run"); WriteHrObject(json, result.resumeRun);
        json.key("exitReason"); json.string(Hex32(static_cast<uint32_t>(result.resumeExit.ExitReason)));
        json.key("exitReasonName"); json.string(ExitReasonName(result.resumeExit.ExitReason));
        json.key("port"); json.number(static_cast<uint64_t>(result.resumeExit.IoPortAccess.PortNumber));
        json.key("rax"); json.string(Hex64(result.resumeExit.IoPortAccess.Rax));
        json.key("ok"); json.boolean(result.resumeMatched);
        json.endObject();
    }
    json.key("ok"); json.boolean(result.ok);
    json.endObject();
}

// ---------------------------------------------------------------------------------------------
// Doorbell comparison
// ---------------------------------------------------------------------------------------------

struct DoorbellResult {
    std::string status = "skipped";
    std::string reason;
    // Path A: write to unmapped GPA without a notification port (MMIO exit per write).
    HrCall mmioSetRip;
    int mmioMemoryAccessExits = 0;
    int mmioHaltExits = 0;
    int mmioOtherExits = 0;
    int mmioGuardExceeded = false;
    bool mmioGpaMatched = true;
    bool mmioUnmappedMatched = true;
    bool mmioWriteMatched = true;
    int mmioReportedInstructionLength = -1;
    int64_t mmioElapsedUs = 0;
    // Path B: doorbell notification port with matching value.
    HrCall createPort;
    bool portCreated = false;
    bool eventClearBeforeMatch = false;
    bool eventSignaled = false;
    HrCall doorbellSetRip;
    int doorbellMemoryAccessExits = 0;
    int doorbellHaltExits = 0;
    int doorbellOtherExits = 0;
    bool doorbellGuardExceeded = false;
    int64_t doorbellElapsedUs = 0;
    // Non-matching value must still exit and must not signal the event.
    bool eventClearBeforeMismatch = false;
    bool mismatchEventSignaled = false;
    HrCall mismatchSetRip;
    int mismatchMemoryAccessExits = 0;
    int mismatchHaltExits = 0;
    int mismatchOtherExits = 0;
    bool mismatchGuardExceeded = false;
    HrCall deletePort;
    bool comparisonOk = false;
    bool ok = false;
};

void WriteDoorbell(JsonWriter& json, const DoorbellResult& result) {
    json.beginObject();
    json.key("status"); json.string(result.status);
    if (!result.reason.empty()) {
        json.key("reason"); json.string(result.reason);
    }
    json.key("writesPerLoop"); json.number(static_cast<uint64_t>(kLoopWrites));
    json.key("mmio");
    if (result.status == "skipped") {
        WriteSkipped(json, "doorbell checks not run");
    } else {
        json.beginObject();
        json.key("setRip"); WriteHrObject(json, result.mmioSetRip);
        json.key("gpa"); json.string(Hex64(kMmioGpa));
        json.key("memoryAccessExits"); json.number(static_cast<uint64_t>(result.mmioMemoryAccessExits));
        json.key("haltExits"); json.number(static_cast<uint64_t>(result.mmioHaltExits));
        json.key("otherExits"); json.number(static_cast<uint64_t>(result.mmioOtherExits));
        json.key("guardExceeded"); json.boolean(result.mmioGuardExceeded);
        json.key("gpaMatched"); json.boolean(result.mmioGpaMatched);
        json.key("unmappedMatched"); json.boolean(result.mmioUnmappedMatched);
        json.key("writeMatched"); json.boolean(result.mmioWriteMatched);
        json.key("reportedInstructionLength"); json.number(static_cast<int64_t>(result.mmioReportedInstructionLength));
        json.key("ripAdvanceBytes"); json.number(static_cast<uint64_t>(kLoopStoreBytes));
        json.key("elapsedUs"); json.number(result.mmioElapsedUs);
        json.endObject();
    }
    json.key("notificationPort");
    if (result.status == "skipped") {
        WriteSkipped(json, "doorbell checks not run");
    } else {
        json.beginObject();
        json.key("createPort"); WriteHrObject(json, result.createPort);
        json.key("portCreated"); json.boolean(result.portCreated);
        json.key("doorbellGpa"); json.string(Hex64(kDoorbellGpa));
        json.key("matchValue"); json.string(Hex64(kMagic));
        json.key("matchLength"); json.number(8);
        json.key("eventClearBeforeMatch"); json.boolean(result.eventClearBeforeMatch);
        json.key("eventSignaled"); json.boolean(result.eventSignaled);
        json.key("setRip"); WriteHrObject(json, result.doorbellSetRip);
        json.key("memoryAccessExits"); json.number(static_cast<uint64_t>(result.doorbellMemoryAccessExits));
        json.key("haltExits"); json.number(static_cast<uint64_t>(result.doorbellHaltExits));
        json.key("otherExits"); json.number(static_cast<uint64_t>(result.doorbellOtherExits));
        json.key("guardExceeded"); json.boolean(result.doorbellGuardExceeded);
        json.key("elapsedUs"); json.number(result.doorbellElapsedUs);
        json.key("deletePort"); WriteHrObject(json, result.deletePort);
        json.endObject();
    }
    json.key("mismatchWrite");
    if (result.status == "skipped" || !result.portCreated) {
        WriteSkipped(json, "doorbell port not created");
    } else {
        json.beginObject();
        json.key("value"); json.string("0x0000000000000001");
        json.key("eventClearBeforeMismatch"); json.boolean(result.eventClearBeforeMismatch);
        json.key("eventSignaled"); json.boolean(result.mismatchEventSignaled);
        json.key("setRip"); WriteHrObject(json, result.mismatchSetRip);
        json.key("memoryAccessExits"); json.number(static_cast<uint64_t>(result.mismatchMemoryAccessExits));
        json.key("haltExits"); json.number(static_cast<uint64_t>(result.mismatchHaltExits));
        json.key("otherExits"); json.number(static_cast<uint64_t>(result.mismatchOtherExits));
        json.key("guardExceeded"); json.boolean(result.mismatchGuardExceeded);
        json.endObject();
    }
    json.key("comparison");
    json.beginObject();
    json.key("mmioExitsForWrites"); json.number(static_cast<uint64_t>(result.mmioMemoryAccessExits));
    json.key("doorbellExitsForWrites"); json.number(static_cast<uint64_t>(result.doorbellMemoryAccessExits));
    json.key("exitsAvoided");
    json.number(static_cast<int64_t>(result.mmioMemoryAccessExits) - static_cast<int64_t>(result.doorbellMemoryAccessExits));
    json.key("ok"); json.boolean(result.comparisonOk);
    json.endObject();
    json.key("ok"); json.boolean(result.ok);
    json.endObject();
}

// ---------------------------------------------------------------------------------------------
// Handle reclaim
// ---------------------------------------------------------------------------------------------

struct ReclaimResult {
    bool ran = false;
    std::string skipReason;
    int iterations = 0;
    int warmupIterations = 2;
    DWORD before = 0;
    DWORD after = 0;
    int64_t delta = 0;
    bool allStepsOk = true;
    int failedIteration = -1;
    std::string failedStep;
    std::string failedHr;
    bool leaked = false;
    int64_t elapsedMs = 0;
    DWORD probeStartHandles = 0;
    DWORD handlesAfterMainProbe = 0;
    DWORD handlesFinal = 0;
};

void WriteReclaim(JsonWriter& json, const ReclaimResult& result) {
    json.beginObject();
    if (!result.ran) {
        json.key("skipped"); json.boolean(true);
        json.key("reason"); json.string(result.skipReason);
        json.endObject();
        return;
    }
    json.key("iterations"); json.number(static_cast<uint64_t>(result.iterations));
    json.key("warmupIterations"); json.number(static_cast<uint64_t>(result.warmupIterations));
    json.key("before"); json.number(static_cast<uint64_t>(result.before));
    json.key("after"); json.number(static_cast<uint64_t>(result.after));
    json.key("delta"); json.number(result.delta);
    json.key("leaked"); json.boolean(result.leaked);
    json.key("allStepsOk"); json.boolean(result.allStepsOk);
    json.key("failedIteration"); json.number(static_cast<int64_t>(result.failedIteration));
    if (!result.failedStep.empty()) {
        json.key("failedStep"); json.string(result.failedStep);
        json.key("failedHr"); json.string(result.failedHr);
    }
    json.key("elapsedMs"); json.number(result.elapsedMs);
    json.key("probeStartHandles"); json.number(static_cast<uint64_t>(result.probeStartHandles));
    json.key("handlesAfterMainProbe"); json.number(static_cast<uint64_t>(result.handlesAfterMainProbe));
    json.key("handlesFinal"); json.number(static_cast<uint64_t>(result.handlesFinal));
    json.endObject();
}

// ---------------------------------------------------------------------------------------------
// Probe orchestration
// ---------------------------------------------------------------------------------------------

struct CleanupResult {
    HrCall deleteNotificationPort;
    HrCall deleteVirtualProcessor;
    HrCall unmapGpaRange;
    HrCall deletePartition;
    bool allReleased = true;
};

void WriteApi(JsonWriter& json, const Api& api) {
    json.beginObject();
    json.key("loaded"); json.boolean(api.module != nullptr);
    json.key("loadError"); json.number(static_cast<uint64_t>(api.loadError));
    json.key("loadErrorHex"); json.string(Hex32(api.loadError));
    std::wstring path;
    if (api.module) {
        wchar_t buffer[32768];
        const DWORD length = GetModuleFileNameW(api.module, buffer, 32768);
        if (length > 0) path.assign(buffer, length);
    }
    json.key("path"); json.string(Utf8(path));
    json.key("exports");
    json.beginObject();
    struct Entry { const char* name; bool present; };
    const Entry entries[] = {
        {"WHvGetCapability", api.getCapability != nullptr},
        {"WHvCreatePartition", api.createPartition != nullptr},
        {"WHvSetupPartition", api.setupPartition != nullptr},
        {"WHvDeletePartition", api.deletePartition != nullptr},
        {"WHvSetPartitionProperty", api.setPartitionProperty != nullptr},
        {"WHvMapGpaRange", api.mapGpaRange != nullptr},
        {"WHvUnmapGpaRange", api.unmapGpaRange != nullptr},
        {"WHvCreateVirtualProcessor", api.createVirtualProcessor != nullptr},
        {"WHvDeleteVirtualProcessor", api.deleteVirtualProcessor != nullptr},
        {"WHvRunVirtualProcessor", api.runVirtualProcessor != nullptr},
        {"WHvCancelRunVirtualProcessor", api.cancelRunVirtualProcessor != nullptr},
        {"WHvSetVirtualProcessorRegisters", api.setRegisters != nullptr},
        {"WHvGetVirtualProcessorRegisters", api.getRegisters != nullptr},
        {"WHvCreateNotificationPort", api.createNotificationPort != nullptr},
        {"WHvDeleteNotificationPort", api.deleteNotificationPort != nullptr},
    };
    for (const auto& entry : entries) {
        json.key(entry.name);
        json.boolean(entry.present);
    }
    json.endObject();
    json.endObject();
}

bool RunCancellationProbe(const Api& api, WHV_PARTITION_HANDLE partition, void* ram,
                          CancellationResult& result) {
    result.status = "failed";
    std::memcpy(static_cast<uint8_t*>(ram) + kSpinRip, "\xEB\xFE", 2);  // jmp $
    if (!SetRip(api, partition, kSpinRip, result.setRipToSpin)) {
        result.reason = "WHvSetVirtualProcessorRegisters(RIP) failed";
        return false;
    }
    std::atomic<bool> entered{false};
    std::atomic<bool> done{false};
    WHV_RUN_VP_EXIT_CONTEXT exit{};
    HRESULT runHr = E_FAIL;
    std::thread runner([&]() {
        entered.store(true);
        runHr = api.runVirtualProcessor(partition, 0, &exit, static_cast<UINT32>(sizeof(exit)));
        done.store(true);
    });
    while (!entered.load()) std::this_thread::yield();
    Sleep(50);  // let the vCPU spin inside the guest

    const auto cancelStart = Clock::now();
    result.cancel.called = true;
    result.cancel.hr = api.cancelRunVirtualProcessor(partition, 0, 0);
    int spins = 0;
    while (!done.load()) {
        if (MicrosecondsSince(cancelStart) > 3000000) break;
        std::this_thread::yield();
        ++spins;
        if (spins % 2000000 == 0) api.cancelRunVirtualProcessor(partition, 0, 0);
    }
    result.latencyUs = MicrosecondsSince(cancelStart);
    result.runCalled = true;
    result.runHr = runHr;
    if (done.load()) {
        runner.join();
    } else {
        result.timedOut = true;
        runner.detach();
        result.reason = "vCPU run did not return after cancellation";
        return false;
    }
    result.canceled = exit.ExitReason == WHvRunVpExitReasonCanceled;
    result.cancelReason = exit.CancelReason.CancelReason;

    BuildResumeGuest(static_cast<uint8_t*>(ram) + kResumeRip);
    if (SetRip(api, partition, kResumeRip, result.resumeSetRip)) {
        result.resumeRun.called = true;
        result.resumeRun.hr = api.runVirtualProcessor(partition, 0, &result.resumeExit, static_cast<UINT32>(sizeof(result.resumeExit)));
        result.resumeMatched = result.resumeRun.ok() &&
            result.resumeExit.ExitReason == WHvRunVpExitReasonX64IoPortAccess &&
            result.resumeExit.IoPortAccess.PortNumber == 0x81 &&
            result.resumeExit.IoPortAccess.Rax == 0xCAFEBABEull;
    }
    result.ok = result.cancel.ok() && result.canceled && result.cancelReason == WHvRunVpCancelReasonUser &&
                result.resumeMatched && !result.timedOut;
    result.status = result.ok ? "ok" : "failed";
    if (!result.ok && result.reason.empty()) result.reason = "cancellation or resume check failed";
    return result.ok;
}

// Advances through the probe's own loop fixture. Our store instruction is always 3 bytes; WHP's
// MemoryAccess exit context reports VpContext.InstructionLength = 0 and
// MemoryAccess.InstructionByteCount = 16 (captured instruction bytes), so the fixture length is
// applied directly.
struct LoopRun {
    HRESULT lastHr = E_FAIL;
    bool called = false;
    int memoryAccessExits = 0;
    int haltExits = 0;
    int otherExits = 0;
    bool guardExceeded = false;
    bool gpaMatched = true;
    bool unmappedMatched = true;
    bool writeMatched = true;
    int reportedInstructionLength = -1;
};

LoopRun ExecuteLoop(const Api& api, WHV_PARTITION_HANDLE partition, uint64_t expectedGpa) {
    LoopRun run;
    for (int guard = 0; guard < 128; ++guard) {
        WHV_RUN_VP_EXIT_CONTEXT exit{};
        run.called = true;
        run.lastHr = api.runVirtualProcessor(partition, 0, &exit, static_cast<UINT32>(sizeof(exit)));
        if (FAILED(run.lastHr)) break;
        if (exit.ExitReason == WHvRunVpExitReasonMemoryAccess) {
            ++run.memoryAccessExits;
            if (run.reportedInstructionLength < 0) run.reportedInstructionLength = exit.VpContext.InstructionLength;
            if (exit.MemoryAccess.Gpa != expectedGpa) run.gpaMatched = false;
            if (exit.MemoryAccess.AccessInfo.GpaUnmapped == 0) run.unmappedMatched = false;
            if (exit.MemoryAccess.AccessInfo.AccessType != 1) run.writeMatched = false;  // 1 = write
            WHV_REGISTER_NAME name = WHvX64RegisterRip;
            WHV_REGISTER_VALUE value{};
            value.Reg64 = exit.VpContext.Rip + kLoopStoreBytes;
            const HRESULT advanceHr = api.setRegisters(partition, 0, &name, 1, &value);
            if (FAILED(advanceHr)) {
                ++run.otherExits;
                break;
            }
        } else if (exit.ExitReason == WHvRunVpExitReasonX64Halt) {
            ++run.haltExits;
            break;
        } else {
            ++run.otherExits;
            break;
        }
        if (guard == 127) run.guardExceeded = true;
    }
    return run;
}

}  // namespace

// ---------------------------------------------------------------------------------------------
// Public entry points
// ---------------------------------------------------------------------------------------------

WhpModuleInfo QueryWhpModuleInfo() {
    WhpModuleInfo info;
    HMODULE module = LoadLibraryExW(L"WinHvPlatform.dll", nullptr, 0);
    if (!module) {
        info.loadError = GetLastError();
        return info;
    }
    info.loaded = true;
    wchar_t path[32768];
    const DWORD pathLength = GetModuleFileNameW(module, path, 32768);
    if (pathLength > 0) info.path = Utf8(std::wstring(path, pathLength));

    DWORD ignored = 0;
    const DWORD versionSize = GetFileVersionInfoSizeW(path, &ignored);
    if (versionSize > 0) {
        std::vector<BYTE> version(versionSize);
        if (GetFileVersionInfoW(path, 0, versionSize, version.data())) {
            struct Translation {
                WORD language;
                WORD codePage;
            };
            const Translation* translation = nullptr;
            UINT translationBytes = 0;
            if (VerQueryValueW(version.data(), L"\\VarFileInfo\\Translation",
                               reinterpret_cast<void**>(const_cast<Translation**>(&translation)), &translationBytes) &&
                translation && translationBytes >= sizeof(Translation)) {
                wchar_t key[128];
                std::swprintf(key, 128, L"\\StringFileInfo\\%04x%04x\\FileVersion",
                              static_cast<unsigned>(translation[0].language),
                              static_cast<unsigned>(translation[0].codePage));
                wchar_t* text = nullptr;
                UINT textChars = 0;
                if (VerQueryValueW(version.data(), key, reinterpret_cast<void**>(&text), &textChars) && text && textChars > 0) {
                    size_t length = 0;
                    while (length < textChars && text[length] != L'\0') ++length;
                    std::wstring textValue(text, length);
                    const size_t space = textValue.find(L' ');
                    if (space != std::wstring::npos) textValue.resize(space);
                    info.version = Utf8(textValue);
                }
            }
            if (info.version.empty()) {
                VS_FIXEDFILEINFO* fixed = nullptr;
                UINT fixedSize = 0;
                if (VerQueryValueW(version.data(), L"\\", reinterpret_cast<void**>(&fixed), &fixedSize) && fixed) {
                    char text[128];
                    std::snprintf(text, sizeof(text), "%u.%u.%u.%u",
                                  static_cast<unsigned>(HIWORD(fixed->dwFileVersionMS)),
                                  static_cast<unsigned>(LOWORD(fixed->dwFileVersionMS)),
                                  static_cast<unsigned>(HIWORD(fixed->dwFileVersionLS)),
                                  static_cast<unsigned>(LOWORD(fixed->dwFileVersionLS)));
                    info.version = text;
                }
            }
        }
    }
    FreeLibrary(module);
    return info;
}

void WriteHostFacts(JsonWriter& json) {
    json.beginObject();
    OSVERSIONINFOEXW version{};
    version.dwOSVersionInfoSize = sizeof(version);
    using RtlGetVersionFn = LONG(WINAPI*)(PRTL_OSVERSIONINFOW);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    RtlGetVersionFn rtlGetVersion = ntdll ? LoadSymbol<RtlGetVersionFn>(ntdll, "RtlGetVersion") : nullptr;
    if (rtlGetVersion) {
        RTL_OSVERSIONINFOW raw{};
        raw.dwOSVersionInfoSize = sizeof(raw);
        if (rtlGetVersion(&raw) == 0) {
            version.dwMajorVersion = raw.dwMajorVersion;
            version.dwMinorVersion = raw.dwMinorVersion;
            version.dwBuildNumber = raw.dwBuildNumber;
        }
    }
    char osText[64];
    std::snprintf(osText, sizeof(osText), "%lu.%lu.%lu",
                  static_cast<unsigned long>(version.dwMajorVersion),
                  static_cast<unsigned long>(version.dwMinorVersion),
                  static_cast<unsigned long>(version.dwBuildNumber));
    json.key("osVersion"); json.string(osText);
    json.key("build"); json.number(static_cast<uint64_t>(version.dwBuildNumber));
    json.key("architecture"); json.string("x64");
    json.key("logicalProcessors"); json.number(static_cast<uint64_t>(GetActiveProcessorCount(ALL_PROCESSOR_GROUPS)));
    const WhpModuleInfo module = QueryWhpModuleInfo();
    json.key("winhv");
    json.beginObject();
    json.key("loaded"); json.boolean(module.loaded);
    json.key("loadError"); json.number(static_cast<uint64_t>(module.loadError));
    json.key("path"); json.string(module.path);
    json.key("version"); json.string(module.version);
    json.endObject();
    json.endObject();
}

std::string RunSelfProbeJson(int iterations) {
    DWORD handlesAtStart = 0;
    GetProcessHandleCount(GetCurrentProcess(), &handlesAtStart);

    Api api;
    api.Load();

    JsonWriter capabilityJson;
    const CapabilityProbe caps = RunCapabilities(api, capabilityJson);

    MinimalExecution minimal;
    CancellationResult cancellation;
    DoorbellResult doorbell;
    CleanupResult cleanup;
    ReclaimResult reclaim;

    WHV_PARTITION_HANDLE partition = nullptr;
    void* ram = nullptr;
    bool ramMapped = false;
    bool vpCreated = false;

    const auto execStart = Clock::now();
    if (!api.module) {
        minimal.reason = "WinHvPlatform.dll not loaded";
    } else if (!api.createPartition) {
        minimal.reason = "WHvCreatePartition export missing";
    } else {
        minimal.status = "failed";
        minimal.createPartition.called = true;
        minimal.createPartition.hr = api.createPartition(&partition);
        if (minimal.createPartition.ok()) {
            UINT32 processorCount = 1;
            minimal.setProcessorCount.called = true;
            minimal.setProcessorCount.hr = api.setPartitionProperty(
                partition, WHvPartitionPropertyCodeProcessorCount, &processorCount, sizeof(processorCount));
            if (minimal.setProcessorCount.ok()) {
                minimal.setupPartition.called = true;
                minimal.setupPartition.hr = api.setupPartition(partition);
            }
            if (minimal.setupPartition.ok()) {
                ram = VirtualAlloc(nullptr, kRamBytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (ram) {
                    std::memset(ram, 0, kRamBytes);
                    minimal.ramAllocated = true;
                    BuildMinimalGuest(static_cast<uint8_t*>(ram));
                    minimal.mapGpaRange.called = true;
                    minimal.mapGpaRange.hr = api.mapGpaRange(
                        partition, ram, 0, kRamBytes,
                        static_cast<WHV_MAP_GPA_RANGE_FLAGS>(WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagWrite | WHvMapGpaRangeFlagExecute));
                    ramMapped = minimal.mapGpaRange.ok();
                } else {
                    minimal.ramError = GetLastError();
                }
            }
            if (minimal.mapGpaRange.ok()) {
                minimal.createVirtualProcessor.called = true;
                minimal.createVirtualProcessor.hr = api.createVirtualProcessor(partition, 0, 0);
                vpCreated = minimal.createVirtualProcessor.ok();
            }
            if (minimal.createVirtualProcessor.ok()) {
                ConfigureLongMode(api, partition, minimal.setRegisters);
            }
            minimal.partitionReady = minimal.createPartition.ok() && minimal.setProcessorCount.ok() &&
                minimal.setupPartition.ok() && minimal.ramAllocated && minimal.mapGpaRange.ok() &&
                minimal.createVirtualProcessor.ok() && minimal.setRegisters.ok();

            if (minimal.partitionReady) {
                minimal.runToIoPort.called = true;
                minimal.runToIoPort.hr = api.runVirtualProcessor(
                    partition, 0, &minimal.ioExit, static_cast<UINT32>(sizeof(minimal.ioExit)));
                minimal.ioPortMatched = minimal.runToIoPort.ok() &&
                    minimal.ioExit.ExitReason == WHvRunVpExitReasonX64IoPortAccess &&
                    minimal.ioExit.IoPortAccess.PortNumber == kMinimalIoPort &&
                    minimal.ioExit.IoPortAccess.AccessInfo.AccessSize == 4 &&
                    minimal.ioExit.IoPortAccess.AccessInfo.IsWrite != 0 &&
                    minimal.ioExit.IoPortAccess.Rax == kMinimalIoValue;

                minimal.guestObserved = 0;
                std::memcpy(&minimal.guestObserved, static_cast<uint8_t*>(ram) + kMinimalMemGpa, sizeof(uint64_t));
                minimal.guestMemoryChecked = true;
                minimal.guestMemoryMatched = minimal.guestObserved == minimal.guestExpected;

                const WHV_REGISTER_NAME readNames[] = {WHvX64RegisterRax, WHvX64RegisterRip};
                WHV_REGISTER_VALUE readValues[2]{};
                minimal.getRegisters.called = true;
                minimal.getRegisters.hr = api.getRegisters(partition, 0, readNames, 2, readValues);
                minimal.raxObserved = readValues[0].Reg64;
                minimal.ripObserved = readValues[1].Reg64;
                minimal.raxMatched = minimal.getRegisters.ok() && minimal.raxObserved == kMinimalIoValue;

                SetRip(api, partition, kMinimalHltRip, minimal.setRipToHalt);
                if (minimal.setRipToHalt.ok()) {
                    minimal.runHalt.called = true;
                    minimal.runHalt.hr = api.runVirtualProcessor(
                        partition, 0, &minimal.haltExit, static_cast<UINT32>(sizeof(minimal.haltExit)));
                    minimal.haltMatched = minimal.runHalt.ok() &&
                        minimal.haltExit.ExitReason == WHvRunVpExitReasonX64Halt;
                }
                minimal.ok = minimal.ioPortMatched && minimal.guestMemoryMatched && minimal.raxMatched && minimal.haltMatched;
                minimal.status = minimal.ok ? "ok" : "failed";
                if (!minimal.ok) minimal.reason = "minimal vCPU checks did not all match";
            } else if (minimal.createPartition.ok()) {
                if (!minimal.setProcessorCount.ok()) minimal.reason = "WHvSetPartitionProperty(ProcessorCount) failed";
                else if (!minimal.setupPartition.ok()) minimal.reason = "WHvSetupPartition failed";
                else if (!minimal.ramAllocated) minimal.reason = "VirtualAlloc guest RAM failed";
                else if (!minimal.mapGpaRange.ok()) minimal.reason = "WHvMapGpaRange failed";
                else if (!minimal.createVirtualProcessor.ok()) minimal.reason = "WHvCreateVirtualProcessor failed";
                else if (!minimal.setRegisters.ok()) minimal.reason = "WHvSetVirtualProcessorRegisters failed";
            } else {
                minimal.reason = "WHvCreatePartition failed";
            }
        } else {
            minimal.reason = "WHvCreatePartition failed";
        }
    }
    minimal.elapsedUs = MicrosecondsSince(execStart);

    const bool ready = minimal.partitionReady && partition != nullptr && ram != nullptr;
    if (!ready) {
        const char* why = minimal.createPartition.called && !minimal.createPartition.ok()
            ? "WHvCreatePartition failed"
            : "partition/vCPU not ready";
        cancellation.status = "skipped";
        cancellation.reason = why;
        doorbell.status = "skipped";
        doorbell.reason = why;
    } else {
        RunCancellationProbe(api, partition, ram, cancellation);

        // ---- Doorbell comparison
        doorbell.status = "failed";
        BuildLoopGuest(static_cast<uint8_t*>(ram) + kMmioLoopRip, kMmioGpa, kMagic, kLoopWrites);
        SetRip(api, partition, kMmioLoopRip, doorbell.mmioSetRip);
        if (doorbell.mmioSetRip.ok()) {
            const auto start = Clock::now();
            const LoopRun run = ExecuteLoop(api, partition, kMmioGpa);
            doorbell.mmioElapsedUs = MicrosecondsSince(start);
            doorbell.mmioMemoryAccessExits = run.memoryAccessExits;
            doorbell.mmioHaltExits = run.haltExits;
            doorbell.mmioOtherExits = run.otherExits;
            doorbell.mmioGuardExceeded = run.guardExceeded;
            doorbell.mmioGpaMatched = run.gpaMatched;
            doorbell.mmioUnmappedMatched = run.unmappedMatched;
            doorbell.mmioWriteMatched = run.writeMatched;
            doorbell.mmioReportedInstructionLength = run.reportedInstructionLength;
        }

        HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        WHV_NOTIFICATION_PORT_PARAMETERS parameters{};
        parameters.NotificationPortType = WHvNotificationPortTypeDoorbell;
        parameters.Doorbell.GuestAddress = kDoorbellGpa;
        parameters.Doorbell.Value = kMagic;
        parameters.Doorbell.Length = 8;
        parameters.Doorbell.MatchOnValue = 1;
        parameters.Doorbell.MatchOnLength = 1;
        WHV_NOTIFICATION_PORT_HANDLE port = nullptr;
        if (event && api.createNotificationPort) {
            doorbell.createPort.called = true;
            doorbell.createPort.hr = api.createNotificationPort(partition, &parameters, event, &port);
            doorbell.portCreated = doorbell.createPort.ok() && port != nullptr;
        }
        if (doorbell.portCreated) {
            // Run the non-matching write first. On this host, doorbell notifications from a
            // burst of matching writes can still arrive shortly after WHvRunVirtualProcessor
            // returns; testing the mismatch on a port that has never matched removes that
            // late-delivery ambiguity.
            ResetEvent(event);
            doorbell.eventClearBeforeMismatch = WaitForSingleObject(event, 0) == WAIT_TIMEOUT;
            BuildLoopGuest(static_cast<uint8_t*>(ram) + kMismatchLoopRip, kDoorbellGpa, 1ull, kLoopWrites);
            SetRip(api, partition, kMismatchLoopRip, doorbell.mismatchSetRip);
            if (doorbell.mismatchSetRip.ok()) {
                const LoopRun run = ExecuteLoop(api, partition, kDoorbellGpa);
                doorbell.mismatchMemoryAccessExits = run.memoryAccessExits;
                doorbell.mismatchHaltExits = run.haltExits;
                doorbell.mismatchOtherExits = run.otherExits;
                doorbell.mismatchGuardExceeded = run.guardExceeded;
                doorbell.mismatchEventSignaled = WaitForSingleObject(event, 0) == WAIT_OBJECT_0;
            }

            ResetEvent(event);
            doorbell.eventClearBeforeMatch = WaitForSingleObject(event, 0) == WAIT_TIMEOUT;
            BuildLoopGuest(static_cast<uint8_t*>(ram) + kDoorbellLoopRip, kDoorbellGpa, kMagic, kLoopWrites);
            SetRip(api, partition, kDoorbellLoopRip, doorbell.doorbellSetRip);
            if (doorbell.doorbellSetRip.ok()) {
                const auto start = Clock::now();
                const LoopRun run = ExecuteLoop(api, partition, kDoorbellGpa);
                doorbell.doorbellElapsedUs = MicrosecondsSince(start);
                doorbell.doorbellMemoryAccessExits = run.memoryAccessExits;
                doorbell.doorbellHaltExits = run.haltExits;
                doorbell.doorbellOtherExits = run.otherExits;
                doorbell.doorbellGuardExceeded = run.guardExceeded;
                doorbell.eventSignaled = WaitForSingleObject(event, 0) == WAIT_OBJECT_0;
            }

            doorbell.deletePort.called = true;
            doorbell.deletePort.hr = api.deleteNotificationPort(partition, port);
            cleanup.deleteNotificationPort = doorbell.deletePort;
        }
        if (event) CloseHandle(event);

        doorbell.comparisonOk =
            doorbell.mmioSetRip.ok() && doorbell.mmioMemoryAccessExits == kLoopWrites &&
            doorbell.mmioHaltExits == 1 && doorbell.mmioOtherExits == 0 && !doorbell.mmioGuardExceeded &&
            doorbell.mmioGpaMatched && doorbell.mmioUnmappedMatched && doorbell.mmioWriteMatched &&
            doorbell.portCreated && doorbell.eventClearBeforeMatch && doorbell.eventSignaled &&
            doorbell.doorbellSetRip.ok() && doorbell.doorbellMemoryAccessExits == 0 &&
            doorbell.doorbellHaltExits == 1 && doorbell.doorbellOtherExits == 0 &&
            !doorbell.doorbellGuardExceeded && doorbell.eventClearBeforeMismatch &&
            !doorbell.mismatchEventSignaled && doorbell.mismatchMemoryAccessExits == kLoopWrites &&
            doorbell.mismatchHaltExits == 1 && doorbell.mismatchOtherExits == 0 && !doorbell.mismatchGuardExceeded &&
            doorbell.deletePort.ok();
        doorbell.ok = doorbell.comparisonOk;
        doorbell.status = doorbell.ok ? "ok" : "failed";
        if (!doorbell.ok) {
            if (!doorbell.portCreated) doorbell.reason = "WHvCreateNotificationPort failed or unavailable";
            else doorbell.reason = "doorbell comparison did not match expected exits/event";
        }
    }

    // ---- Cleanup of the main probe partition
    cleanup.allReleased = true;
    if (vpCreated && api.deleteVirtualProcessor) {
        cleanup.deleteVirtualProcessor.called = true;
        cleanup.deleteVirtualProcessor.hr = api.deleteVirtualProcessor(partition, 0);
        if (!cleanup.deleteVirtualProcessor.ok()) cleanup.allReleased = false;
    }
    if (ramMapped && api.unmapGpaRange) {
        cleanup.unmapGpaRange.called = true;
        cleanup.unmapGpaRange.hr = api.unmapGpaRange(partition, 0, kRamBytes);
        if (!cleanup.unmapGpaRange.ok()) cleanup.allReleased = false;
    }
    if (partition && api.deletePartition) {
        cleanup.deletePartition.called = true;
        cleanup.deletePartition.hr = api.deletePartition(partition);
        if (!cleanup.deletePartition.ok()) cleanup.allReleased = false;
    }
    if (ram) {
        VirtualFree(ram, 0, MEM_RELEASE);
        ram = nullptr;
    }
    partition = nullptr;

    DWORD handlesAfterMain = 0;
    GetProcessHandleCount(GetCurrentProcess(), &handlesAfterMain);

    // ---- Handle reclaim loop (fresh partitions; warmup first, then measured iterations)
    if (!api.module || !api.createPartition || !api.setupPartition || !api.deletePartition ||
        !api.setPartitionProperty || !api.mapGpaRange || !api.unmapGpaRange ||
        !api.createVirtualProcessor || !api.deleteVirtualProcessor) {
        reclaim.ran = false;
        reclaim.skipReason = "required WHP exports unavailable";
    } else {
        reclaim.ran = true;
        reclaim.iterations = iterations;
        reclaim.probeStartHandles = handlesAtStart;
        reclaim.handlesAfterMainProbe = handlesAfterMain;
        reclaim.allStepsOk = true;
        constexpr size_t kLoopRam = 64u << 10;
        auto cycle = [&](int iterationIndex, bool measured) {
            WHV_PARTITION_HANDLE p = nullptr;
            void* m = nullptr;
            bool mapped = false;
            bool vpCreatedHere = false;
            auto recordFailure = [&](const char* step, HRESULT hr) {
                if (reclaim.allStepsOk) {
                    reclaim.allStepsOk = false;
                    reclaim.failedIteration = measured ? iterationIndex : -1;
                    reclaim.failedStep = step;
                    reclaim.failedHr = Hex32(static_cast<uint32_t>(hr));
                }
            };
            HRESULT hr = api.createPartition(&p);
            if (FAILED(hr)) {
                recordFailure("createPartition", hr);
                return;
            }
            UINT32 count = 1;
            hr = api.setPartitionProperty(p, WHvPartitionPropertyCodeProcessorCount, &count, sizeof(count));
            if (FAILED(hr)) recordFailure("setProcessorCount", hr);
            if (reclaim.allStepsOk) {
                hr = api.setupPartition(p);
                if (FAILED(hr)) recordFailure("setupPartition", hr);
            }
            if (reclaim.allStepsOk) {
                m = VirtualAlloc(nullptr, kLoopRam, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (!m) {
                    recordFailure("virtualAlloc", HRESULT_FROM_WIN32(GetLastError()));
                } else {
                    std::memset(m, 0, kLoopRam);
                    hr = api.mapGpaRange(p, m, 0, kLoopRam,
                        static_cast<WHV_MAP_GPA_RANGE_FLAGS>(WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagWrite | WHvMapGpaRangeFlagExecute));
                    mapped = SUCCEEDED(hr);
                    if (!mapped) recordFailure("mapGpaRange", hr);
                }
            }
            if (mapped && reclaim.allStepsOk) {
                hr = api.createVirtualProcessor(p, 0, 0);
                vpCreatedHere = SUCCEEDED(hr);
                if (!vpCreatedHere) recordFailure("createVirtualProcessor", hr);
            }
            bool releaseOk = true;
            if (vpCreatedHere) {
                hr = api.deleteVirtualProcessor(p, 0);
                if (FAILED(hr)) releaseOk = false;
            }
            if (mapped) {
                hr = api.unmapGpaRange(p, 0, kLoopRam);
                if (FAILED(hr)) releaseOk = false;
            }
            hr = api.deletePartition(p);
            if (FAILED(hr)) releaseOk = false;
            if (m) VirtualFree(m, 0, MEM_RELEASE);
            if (!releaseOk) recordFailure("release", hr);
        };

        const auto loopStart = Clock::now();
        for (int i = 0; i < reclaim.warmupIterations && reclaim.allStepsOk; ++i) cycle(i, false);
        GetProcessHandleCount(GetCurrentProcess(), &reclaim.before);
        for (int i = 0; i < iterations && reclaim.allStepsOk; ++i) cycle(i, true);
        reclaim.elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - loopStart).count();
        Sleep(20);
        GetProcessHandleCount(GetCurrentProcess(), &reclaim.after);
        reclaim.delta = static_cast<int64_t>(reclaim.after) - static_cast<int64_t>(reclaim.before);
        reclaim.leaked = reclaim.allStepsOk && reclaim.delta > 0;
    }
    DWORD handlesFinal = 0;
    GetProcessHandleCount(GetCurrentProcess(), &handlesFinal);
    reclaim.handlesFinal = handlesFinal;

    // ---- Serialize
    JsonWriter json;
    json.beginObject();
    json.key("schema"); json.string("chrix.whp-probe/1");
    json.key("mode"); json.string("self");
    json.key("generatedAtUtc"); json.string(UtcNowIso());
    json.key("context"); WriteIdentity(json, QuerySelfIdentity());
    json.key("api"); WriteApi(json, api);
    json.key("capabilities"); json.raw(capabilityJson.text());
    json.key("whpAvailable");
    json.boolean(api.module != nullptr && caps.hypervisorPresent);
    json.key("minimalExecution"); WriteMinimalExecution(json, minimal);
    json.key("cancellation"); WriteCancellation(json, cancellation);
    json.key("doorbell"); WriteDoorbell(json, doorbell);
    json.key("handleReclaim"); WriteReclaim(json, reclaim);
    json.key("cleanup");
    json.beginObject();
    json.key("deleteNotificationPort"); WriteHrObject(json, cleanup.deleteNotificationPort);
    json.key("deleteVirtualProcessor"); WriteHrObject(json, cleanup.deleteVirtualProcessor);
    json.key("unmapGpaRange"); WriteHrObject(json, cleanup.unmapGpaRange);
    json.key("deletePartition"); WriteHrObject(json, cleanup.deletePartition);
    json.key("allReleased"); json.boolean(cleanup.allReleased);
    json.endObject();
    json.key("limitations");
    json.beginArray();
    json.string("Single vCPU in 64-bit long mode with 2 MiB identity-mapped RAM; no guest kernel, ACPI, APIC or extended exits.");
    json.string("MemoryAccess exits report InstructionByteCount as captured instruction bytes (16) and VpContext.InstructionLength as 0 on this host; the probe advances RIP by its own 3-byte fixture store.");
    json.string("Doorbell fixture: matching 8-byte writes to the registered GPA are consumed without a VM exit and signal the event; a non-matching value still exits as an unmapped-GPA memory write and does not signal the event. Notification signals from a burst of matching writes can arrive shortly after the vCPU run returns, so the non-matching write is probed before the matching burst.");
    json.string("Handle counts come from GetProcessHandleCount in the same process, after warmup; unrelated runtime activity could still add noise.");
    json.string("The probe does not change host policy, Hypervisor Platform state, services, or existing Chrix worker processes.");
    json.endArray();
    json.endObject();
    return json.take();
}

}  // namespace whp_probe
