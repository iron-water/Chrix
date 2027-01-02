// Portable data types shared between the WHP state codec and the snapshot
// format. Nothing here depends on windows.h.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace chrix::whp::snapshot {

// A page-aligned guest physical memory region. `size` is a multiple of 4096
// and non-zero. Regions are kept sorted by gpa and never overlap.
struct RamRegion {
    std::uint64_t gpa = 0;
    std::uint64_t size = 0;
    bool operator==(const RamRegion&) const = default;
};

// Serialised virtual-processor state. Each blob is opaque to the snapshot
// layer and produced/consumed by the WHP state codec:
//   registers - versioned register records (GPRs, segments, control, MSRs)
//   xsave     - raw WHvVirtualProcessorStateTypeXsaveState bytes
//   apic      - raw WHvVirtualProcessorStateTypeInterruptControllerState2 bytes
struct VcpuState {
    std::uint32_t vpIndex = 0;
    std::vector<std::uint8_t> registers;
    std::vector<std::uint8_t> xsave;
    std::vector<std::uint8_t> apic;

    bool has_registers() const noexcept { return !registers.empty(); }
    bool has_xsave() const noexcept { return !xsave.empty(); }
    bool has_apic() const noexcept { return !apic.empty(); }

    bool operator==(const VcpuState&) const = default;
};

// Opaque caller-owned state carried through a snapshot unchanged (device
// state, disk overlay descriptor, mount generation, ...). Names are unique
// inside one snapshot and ordered lexicographically in the encoded form.
struct NamedBlob {
    std::string name;
    std::vector<std::uint8_t> data;
    bool operator==(const NamedBlob&) const = default;
};

}  // namespace chrix::whp::snapshot
