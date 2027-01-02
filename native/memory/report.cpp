// SPDX-License-Identifier: GPL-2.0-or-later
// JSON building blocks and the conservative stop-loss policy shared by E3/E3'.
#include "experiments.hpp"

#include <cstdio>

namespace chrix::memory {

namespace {
inline constexpr double kMiB = 1024.0 * 1024.0;
}

StopLossPolicy MakePolicy(const Config& cfg) {
    StopLossPolicy p;
    p.minFreeCommitBytes = static_cast<uint64_t>(cfg.minFreeCommitMiB * kMiB);
    p.maxProcessPrivateBytes = static_cast<uint64_t>(cfg.maxProcessPrivateMiB * kMiB);
    p.overheadBytesPerVm = static_cast<uint64_t>(cfg.projectionOverheadMiBPerVm * kMiB);
    return p;
}

const char* StopReasonName(StopReason reason) {
    switch (reason) {
        case StopReason::None: return "none";
        case StopReason::CommitReserve: return "commit_reserve";
        case StopReason::ProcessPrivateLimit: return "process_private_limit";
        case StopReason::CommitmentLimitError: return "commitment_limit_error";
        case StopReason::MapFailure: return "map_failure";
    }
    return "unknown";
}

StopReason StopReasonFromName(const std::string& name) {
    if (name == "commit_reserve") return StopReason::CommitReserve;
    if (name == "process_private_limit") return StopReason::ProcessPrivateLimit;
    if (name == "commitment_limit_error") return StopReason::CommitmentLimitError;
    if (name == "map_failure") return StopReason::MapFailure;
    return StopReason::None;
}

HeadroomDecision CheckHeadroom(const Config& cfg, const MemorySnapshot& snap, uint64_t requiredBytes) {
    HeadroomDecision d;
    d.freeCommitBytes = snap.system.commitAvailableBytes;
    d.commitReserveBytes = static_cast<uint64_t>(cfg.minFreeCommitMiB * kMiB);
    d.requiredBytes = requiredBytes;
    if (d.freeCommitBytes < d.commitReserveBytes) {
        d.allowed = false;
        d.reason = StopReason::CommitReserve;
        d.detail = "free commit already below the configured reserve";
        return d;
    }
    if (d.freeCommitBytes - d.commitReserveBytes < requiredBytes) {
        d.allowed = false;
        d.reason = StopReason::CommitReserve;
        char buf[160];
        std::snprintf(buf, sizeof(buf),
                      "step needs %llu bytes but only %llu bytes remain above the %llu-byte reserve",
                      static_cast<unsigned long long>(requiredBytes),
                      static_cast<unsigned long long>(d.freeCommitBytes - d.commitReserveBytes),
                      static_cast<unsigned long long>(d.commitReserveBytes));
        d.detail = buf;
        return d;
    }
    const uint64_t maxPrivate = static_cast<uint64_t>(cfg.maxProcessPrivateMiB * kMiB);
    if (snap.process.privateUsageBytes + requiredBytes > maxPrivate) {
        d.allowed = false;
        d.reason = StopReason::ProcessPrivateLimit;
        char buf[160];
        std::snprintf(buf, sizeof(buf),
                      "step would push process private commit past %llu bytes (currently %llu, needs %llu)",
                      static_cast<unsigned long long>(maxPrivate),
                      static_cast<unsigned long long>(snap.process.privateUsageBytes),
                      static_cast<unsigned long long>(requiredBytes));
        d.detail = buf;
        return d;
    }
    return d;
}

Json SnapshotJson(const MemorySnapshot& snap) {
    Json o = Json::object();
    Json sys = Json::object();
    sys.set("commitLimitBytes", snap.system.commitLimitBytes);
    sys.set("commitTotalBytes", snap.system.commitTotalBytes);
    sys.set("commitAvailableBytes", snap.system.commitAvailableBytes);
    sys.set("physicalTotalBytes", snap.system.physicalTotalBytes);
    sys.set("physicalAvailableBytes", snap.system.physicalAvailableBytes);
    sys.set("systemCacheBytes", snap.system.systemCacheBytes);
    o.set("system", std::move(sys));
    Json proc = Json::object();
    proc.set("privateUsageBytes", snap.process.privateUsageBytes);
    proc.set("workingSetBytes", snap.process.workingSetBytes);
    proc.set("pagefileUsageBytes", snap.process.pagefileUsageBytes);
    proc.set("peakWorkingSetBytes", snap.process.peakWorkingSetBytes);
    proc.set("peakPagefileUsageBytes", snap.process.peakPagefileUsageBytes);
    proc.set("pageFaultCount", snap.process.pageFaultCount);
    proc.set("handleCount", snap.process.handleCount);
    o.set("process", std::move(proc));
    return o;
}

Json LatencyJson(const LatencyStats& stats) {
    Json o = Json::object();
    o.set("count", stats.count);
    o.set("minMs", stats.minMs);
    o.set("p50Ms", stats.p50Ms);
    o.set("p95Ms", stats.p95Ms);
    o.set("maxMs", stats.maxMs);
    o.set("meanMs", stats.meanMs);
    o.set("totalMs", stats.totalMs);
    return o;
}

Json BuildHostJson() {
    Json o = Json::object();
    o.set("arch", "x64");
    SYSTEM_INFO si{};
    GetNativeSystemInfo(&si);
    o.set("logicalProcessors", static_cast<uint32_t>(si.dwNumberOfProcessors));
    o.set("pageSizeBytes", static_cast<uint64_t>(si.dwPageSize));
    o.set("allocationGranularityBytes", static_cast<uint64_t>(si.dwAllocationGranularity));

    Json ver = Json::object();
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ, &key) ==
        ERROR_SUCCESS) {
        wchar_t buf[256];
        DWORD size = sizeof(buf);
        DWORD type = 0;
        if (RegQueryValueExW(key, L"CurrentBuild", nullptr, &type, reinterpret_cast<LPBYTE>(buf), &size) ==
                ERROR_SUCCESS &&
            type == REG_SZ) {
            char narrow[64] = {0};
            WideCharToMultiByte(CP_UTF8, 0, buf, -1, narrow, sizeof(narrow), nullptr, nullptr);
            ver.set("build", narrow);
        }
        size = sizeof(buf);
        if (RegQueryValueExW(key, L"DisplayVersion", nullptr, &type, reinterpret_cast<LPBYTE>(buf), &size) ==
                ERROR_SUCCESS &&
            type == REG_SZ) {
            char narrow[64] = {0};
            WideCharToMultiByte(CP_UTF8, 0, buf, -1, narrow, sizeof(narrow), nullptr, nullptr);
            ver.set("displayVersion", narrow);
        }
        RegCloseKey(key);
    }
    o.set("windows", std::move(ver));

    MemorySnapshot snap = SnapshotMemory();
    o.set("snapshot", SnapshotJson(snap));
    return o;
}

Json BuildWhpCapabilitiesJson(WhpApi& api, const WhpCapabilities& caps,
                              const std::vector<WhpMapVariantResult>& variants,
                              const GuestWriteProbe& probe, Json* missing) {
    (void)api;
    Json o = Json::object();
    o.set("available", caps.available());
    o.set("dllLoaded", caps.dllLoaded);
    o.set("apiComplete", caps.apiComplete);
    o.set("hypervisorPresent", caps.hypervisorPresent);
    o.set("hypervisorHr", HrText(caps.hypervisorHr));
    o.set("physicalAddressWidthKnown", caps.physicalAddressWidthKnown);
    if (caps.physicalAddressWidthKnown) o.set("physicalAddressWidth", caps.physicalAddressWidth);
    if (caps.loadError != 0) o.set("dllLoadError", static_cast<uint64_t>(caps.loadError));
    Json missingApis = Json::array();
    for (const std::string& name : caps.missingApis) missingApis.push(name);
    o.set("missingApis", std::move(missingApis));

    auto add_missing = [missing](const std::string& id, const std::string& detail, HRESULT hr) {
        if (!missing) return;
        Json m = Json::object();
        m.set("id", id);
        m.set("detail", detail);
        m.set("hresult", HrText(hr));
        m.set("hresultName", HrName(hr));
        missing->push(std::move(m));
    };

    if (!caps.dllLoaded) {
        add_missing("whp.dll", "WinHvPlatform.dll could not be loaded", E_FAIL);
    }
    if (!caps.missingApis.empty()) {
        add_missing("whp.api", "one or more WinHvPlatform exports are missing", E_NOTIMPL);
    }
    if (caps.dllLoaded && !caps.hypervisorPresent) {
        add_missing("whp.hypervisor", "WHvGetCapability(HypervisorPresent) reported no hypervisor", caps.hypervisorHr);
    }

    Json vj = Json::array();
    bool cowWriteOk = false;
    for (const WhpMapVariantResult& v : variants) {
        Json vo = Json::object();
        vo.set("name", v.name);
        vo.set("ok", v.ok);
        vo.set("hr", HrText(v.hr));
        vo.set("hrName", HrName(v.hr));
        vo.set("mapMs", v.mapMs);
        vo.set("detail", v.detail);
        vj.push(std::move(vo));
        if (v.name == "cow_view_read_write_track" && v.ok) cowWriteOk = true;
    }
    o.set("mapVariants", std::move(vj));
    if (!variants.empty() && caps.available() && !cowWriteOk) {
        HRESULT hr = E_FAIL;
        for (const WhpMapVariantResult& v : variants) {
            if (v.name == "cow_view_read_write_track") hr = v.hr;
        }
        add_missing("whp.gpa_map_cow_write", "WHvMapGpaRange rejected a PAGE_WRITECOPY view with write flags", hr);
    }

    if (probe.attempted) {
        Json pj = Json::object();
        pj.set("attempted", probe.attempted);
        pj.set("ran", probe.ran);
        pj.set("stage", probe.stage);
        pj.set("hr", HrText(probe.hr));
        pj.set("hrName", HrName(probe.hr));
        pj.set("privateWriteVisible", probe.privateWriteVisible);
        pj.set("privateDirtyBit", probe.privateDirtyBit);
        pj.set("dirtyBitPersistsAfterQuery", probe.dirtyBitPersistsAfterQuery);
        pj.set("dirtyClearWorks", probe.dirtyClearWorks);
        pj.set("dirtyQueryHr", HrText(probe.dirtyQueryHr));
        pj.set("cowMapAccepted", probe.cowMapAccepted);
        pj.set("cowMapHr", HrText(probe.cowMapHr));
        pj.set("cowMapHrName", HrName(probe.cowMapHr));
        pj.set("cowGuestWriteVisible", probe.cowGuestWriteVisible);
        pj.set("cowBaselineIntact", probe.cowBaselineIntact);
        pj.set("cowDirtyBit", probe.cowDirtyBit);
        pj.set("cowCommitDeltaBytes", probe.cowCommitDeltaBytes);
        if (!probe.detail.empty()) pj.set("detail", probe.detail);
        o.set("guestWriteProbe", std::move(pj));
        if (caps.available() && probe.attempted && !probe.ran) {
            add_missing("whp.guest_write_probe", "real-mode vCPU store probe did not complete: " + probe.detail,
                        probe.hr);
        }
        if (caps.available() && probe.ran && probe.cowMapAccepted && probe.cowBaselineIntact == false) {
            add_missing("whp.cow_guest_write_isolated", "guest write to a PAGE_WRITECOPY-mapped GPA changed the baseline section",
                        S_OK);
        }
        if (caps.available() && probe.ran && probe.dirtyQueryHr == S_OK && probe.privateDirtyBit == false) {
            add_missing("whp.dirty_bitmap", "guest write did not set the tracked dirty bit", S_OK);
        }
    }
    return o;
}

}  // namespace chrix::memory
