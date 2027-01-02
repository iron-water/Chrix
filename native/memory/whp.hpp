// SPDX-License-Identifier: GPL-2.0-or-later
// Dynamic Windows Hypervisor Platform loader and the real-WHP probes used by
// E3 (sparse PAGE_WRITECOPY GPA mapping) and E3' (multi-generation mapping).
// Everything is resolved at runtime so the probe still runs (host-only) on
// machines without the Hypervisor Platform feature.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <WinHvPlatform.h>

namespace chrix::memory {

std::string HrText(HRESULT hr);
std::string HrName(HRESULT hr);

struct WhpApi {
    HMODULE dll = nullptr;
    decltype(&::WHvGetCapability) GetCapability = nullptr;
    decltype(&::WHvCreatePartition) CreatePartition = nullptr;
    decltype(&::WHvSetupPartition) SetupPartition = nullptr;
    decltype(&::WHvDeletePartition) DeletePartition = nullptr;
    decltype(&::WHvSetPartitionProperty) SetPartitionProperty = nullptr;
    decltype(&::WHvMapGpaRange) MapGpaRange = nullptr;
    decltype(&::WHvUnmapGpaRange) UnmapGpaRange = nullptr;
    decltype(&::WHvQueryGpaRangeDirtyBitmap) QueryGpaRangeDirtyBitmap = nullptr;
    decltype(&::WHvGetPartitionCounters) GetPartitionCounters = nullptr;
    decltype(&::WHvCreateVirtualProcessor) CreateVirtualProcessor = nullptr;
    decltype(&::WHvDeleteVirtualProcessor) DeleteVirtualProcessor = nullptr;
    decltype(&::WHvRunVirtualProcessor) RunVirtualProcessor = nullptr;
    decltype(&::WHvSetVirtualProcessorRegisters) SetVirtualProcessorRegisters = nullptr;
    decltype(&::WHvCancelRunVirtualProcessor) CancelRunVirtualProcessor = nullptr;
    std::vector<std::string> missingApis;
    DWORD loadError = 0;

    bool Load();
    void Unload();
    bool complete() const { return dll != nullptr && missingApis.empty(); }
};

struct WhpCapabilities {
    bool dllLoaded = false;
    bool apiComplete = false;
    bool hypervisorPresent = false;
    HRESULT hypervisorHr = S_OK;
    bool physicalAddressWidthKnown = false;
    uint32_t physicalAddressWidth = 0;
    HRESULT physicalAddressWidthHr = S_OK;
    std::vector<std::string> missingApis;
    DWORD loadError = 0;

    bool available() const { return dllLoaded && apiComplete && hypervisorPresent; }
};

WhpCapabilities ProbeWhp(WhpApi& api);

class WhpPartition {
public:
    WhpPartition() = default;
    ~WhpPartition() { Close(); }
    WhpPartition(const WhpPartition&) = delete;
    WhpPartition& operator=(const WhpPartition&) = delete;

    // Create + set ProcessorCount + SetupPartition.
    bool Create(WhpApi& api, uint32_t processorCount, std::string* error);
    void Close();
    bool valid() const { return handle_ != nullptr; }
    WHV_PARTITION_HANDLE handle() const { return handle_; }
    HRESULT lastHr() const { return lastHr_; }

    HRESULT MapGpa(void* host, uint64_t gpa, uint64_t bytes, WHV_MAP_GPA_RANGE_FLAGS flags);
    HRESULT UnmapGpa(uint64_t gpa, uint64_t bytes);
    HRESULT QueryDirtyBitmap(uint64_t gpa, uint64_t bytes, uint64_t* bitmap, uint32_t bitmapBytes);
    HRESULT MemoryCounters(WHV_PARTITION_MEMORY_COUNTERS* out);

private:
    WhpApi* api_ = nullptr;
    WHV_PARTITION_HANDLE handle_ = nullptr;
    HRESULT lastHr_ = S_OK;
};

struct WhpMapVariantResult {
    std::string name;
    HRESULT hr = S_OK;
    bool ok = false;
    double mapMs = 0;
    std::string detail;
};

// Probes WHvMapGpaRange with the host-page variants the memory design cares
// about: PAGE_WRITECOPY views with/without write access and a private page.
std::vector<WhpMapVariantResult> ProbeMapVariants(WhpApi& api);

struct MultiPartitionProbe {
    bool attempted = false;
    bool supported = false;      // both partitions accepted WHvMapGpaRange
    HRESULT firstMapHr = S_OK;
    HRESULT secondMapHr = S_OK;
    std::string detail;
};

// Checks whether one process can keep two live partitions with mapped GPA
// pages. This Windows build rejects the second partition's WHvMapGpaRange with
// 0xC0370008, which is why the WHP E3 backend uses one worker process per VM.
MultiPartitionProbe ProbeMultiPartitionLimit(WhpApi& api);

struct GuestWriteProbe {
    bool attempted = false;
    bool ran = false;
    std::string stage;
    HRESULT hr = S_OK;

    // Private (VirtualAlloc) page control: guest write + dirty bitmap semantics.
    bool privateWriteVisible = false;
    bool privateDirtyBit = false;
    bool dirtyBitPersistsAfterQuery = false;
    bool dirtyClearWorks = false;
    HRESULT dirtyQueryHr = S_OK;

    // PAGE_WRITECOPY view mapped into a GPA: does the guest write stay private?
    bool cowMapAccepted = false;
    HRESULT cowMapHr = S_OK;
    bool cowGuestWriteVisible = false;
    bool cowBaselineIntact = false;
    bool cowDirtyBit = false;
    int64_t cowCommitDeltaBytes = 0;

    std::string detail;
};

// Runs a minimal real-mode vCPU store (`mov dword ptr [0x2000], 0x12345678; hlt`)
// against a private page and then against a PAGE_WRITECOPY view of a live pagefile
// section to observe WHP's CoW behaviour and dirty-bitmap tracking.
GuestWriteProbe RunGuestWriteProbe(WhpApi& api);

}  // namespace chrix::memory
