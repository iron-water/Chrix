// Real Windows Hypervisor Platform dirty-page source (E4 CPU-write side).
//
// Measured WHP semantics this class is built around (Windows 11 26300, SDK
// 10.0.26100, WHvCapabilityCodeFeatures.DirtyPageTracking = 1):
//   * WHvQueryGpaRangeDirtyBitmap() reports pages written by the guest vCPU
//     since the previous query and resets those bits. A second call with no
//     guest activity returns an all-zero bitmap.
//   * Host stores through the WHvMapGpaRange() host pointer are NOT visible
//     in the bitmap; they must be reported to HostWriteLog and unioned.
//   * The range must be mapped with WHvMapGpaRangeFlagTrackDirtyPages.
//   * Only one partition per process may have mapped GPA ranges at a time;
//     mapping a second one returns 0xC0370008.
#pragma once

#include <cstdint>
#include <span>
#include <vector>

#include "whp_snapshot/dirty.hpp"
#include "whp_snapshot/status.hpp"
#include "whp_snapshot/types.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <WinHvPlatform.h>

namespace chrix::whp::snapshot {

struct WhpCapabilities {
    bool hypervisor_present = false;
    bool dirty_page_tracking = false;
    bool xsave = false;
    bool local_apic_emulation = false;
    bool partial_unmap = false;
};

// Queries WHvGetCapability(). Returns WhpUnavailable when the hypervisor is
// absent; capability query failures leave the corresponding flag false.
Status QueryWhpCapabilities(WhpCapabilities& out);

class WhpDirtySource final : public DirtySource {
public:
    // `regions` must be page aligned, sorted, non-overlapping and describe
    // the GPA ranges mapped with WHvMapGpaRangeFlagTrackDirtyPages.
    WhpDirtySource(WHV_PARTITION_HANDLE partition, std::span<const RamRegion> regions);

    // Queries every region. Binding: pages from regions that were queried
    // successfully are always added to `out`, even if a later region fails
    // or the HRESULT reports a partial failure. WHP has already reset those
    // bitmaps, so the caller must retain whatever landed in `out`.
    Status Query(PageSet& out) override;

    const std::vector<RamRegion>& regions() const noexcept { return regions_; }
    std::uint64_t queries() const noexcept { return queries_; }
    std::uint64_t regions_queried() const noexcept { return regions_queried_; }

private:
    WHV_PARTITION_HANDLE partition_ = nullptr;
    std::vector<RamRegion> regions_;
    std::vector<std::uint64_t> bitmap_;
    std::uint64_t queries_ = 0;
    std::uint64_t regions_queried_ = 0;
};

// Decodes a WHvQueryGpaRangeDirtyBitmap() word array into page indices
// relative to the query start. Exposed for tests.
void DecodeDirtyBitmap(std::span<const std::uint64_t> words,
                       std::uint64_t firstPage,
                       std::uint64_t pageCount,
                       PageSet& out);

}  // namespace chrix::whp::snapshot
