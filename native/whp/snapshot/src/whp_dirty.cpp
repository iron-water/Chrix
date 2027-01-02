#include "whp_snapshot/whp_dirty.hpp"

#include "whp_snapshot/snapshot.hpp"

#include <bit>
#include <cstring>

namespace chrix::whp::snapshot {

namespace {

Status HrError(Errc code, const char* what, HRESULT hr) {
    return Status::Error(code, what, static_cast<long>(hr));
}

}  // namespace

Status QueryWhpCapabilities(WhpCapabilities& out) {
    out = WhpCapabilities{};
    WHV_CAPABILITY cap{};
    UINT32 written = 0;
    HRESULT hr = WHvGetCapability(WHvCapabilityCodeHypervisorPresent, &cap, sizeof(cap), &written);
    if (FAILED(hr) || !cap.HypervisorPresent)
        return Status::Error(Errc::WhpUnavailable, "hypervisor not present", static_cast<long>(hr));
    out.hypervisor_present = true;

    WHV_CAPABILITY feat{};
    hr = WHvGetCapability(WHvCapabilityCodeFeatures, &feat, sizeof(feat), &written);
    if (SUCCEEDED(hr)) {
        out.dirty_page_tracking = feat.Features.DirtyPageTracking != 0;
        out.xsave = feat.Features.Xsave != 0;
        out.local_apic_emulation = feat.Features.LocalApicEmulation != 0;
        out.partial_unmap = feat.Features.PartialUnmap != 0;
    }
    return Status::Ok();
}

void DecodeDirtyBitmap(std::span<const std::uint64_t> words,
                       std::uint64_t firstPage,
                       std::uint64_t pageCount,
                       PageSet& out) {
    for (std::size_t w = 0; w < words.size(); ++w) {
        std::uint64_t mask = words[w];
        const std::uint64_t base = static_cast<std::uint64_t>(w) * 64;
        if (base >= pageCount) break;
        // Ignore bits past the end of the requested range (WHP pads to whole words).
        const std::uint64_t valid = (pageCount - base >= 64) ? 64 : (pageCount - base);
        if (valid < 64) mask &= ((std::uint64_t{1} << valid) - 1);
        while (mask != 0) {
            const unsigned bit = static_cast<unsigned>(std::countr_zero(mask));
            out.AddPage(firstPage + base + bit);
            mask &= mask - 1;
        }
    }
}

WhpDirtySource::WhpDirtySource(WHV_PARTITION_HANDLE partition, std::span<const RamRegion> regions)
    : partition_(partition), regions_(regions.begin(), regions.end()) {}

Status WhpDirtySource::Query(PageSet& out) {
    if (partition_ == nullptr) return Status::Error(Errc::InvalidArgument, "null partition handle");
    Status st = ValidateRegions(regions_);
    if (!st.ok()) return st;

    for (const RamRegion& region : regions_) {
        const std::uint64_t pages = region.size / kPageSize;
        const std::size_t words = static_cast<std::size_t>((pages + 63) / 64);
        bitmap_.assign(words, 0);
        const UINT32 bitmapBytes = static_cast<UINT32>(words * sizeof(std::uint64_t));
        const HRESULT hr = WHvQueryGpaRangeDirtyBitmap(partition_, region.gpa, region.size, bitmap_.data(),
                                                       bitmapBytes);
        ++queries_;
        if (FAILED(hr)) {
            // Over-approximate: keep whatever the bitmap holds plus pages from
            // earlier regions so the caller can retain them (never under-count).
            DecodeDirtyBitmap(bitmap_, region.gpa >> kPageShift, pages, out);
            return HrError(Errc::WhpCallFailed, "WHvQueryGpaRangeDirtyBitmap failed", hr);
        }
        DecodeDirtyBitmap(bitmap_, region.gpa >> kPageShift, pages, out);
        ++regions_queried_;
    }
    return Status::Ok();
}

}  // namespace chrix::whp::snapshot
