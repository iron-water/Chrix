// SPDX-License-Identifier: GPL-2.0-or-later
// MMIO bus for up to N virtio-mmio devices: routes GPA windows to device
// transports and maps device interrupt line changes onto GSI numbers.  The
// region list is the input for ACPI/DT virtio-mmio description.
#pragma once

#include <cstdint>
#include <functional>
#include <vector>

#include "virtio_mmio.h"

namespace chrix::whp::devices {

class VirtioMmioBus {
public:
    using IrqHandler = std::function<void(uint32_t gsi, bool asserted)>;

    struct Region {
        uint64_t base = 0;
        uint64_t size = 0;
        uint32_t gsi = 0;
        VirtioMmioDevice* device = nullptr;
    };

    VirtioMmioBus() = default;
    VirtioMmioBus(const VirtioMmioBus&) = delete;
    VirtioMmioBus& operator=(const VirtioMmioBus&) = delete;
    VirtioMmioBus(VirtioMmioBus&&) = delete;
    VirtioMmioBus& operator=(VirtioMmioBus&&) = delete;

    void set_irq_handler(IrqHandler handler) { irq_handler_ = std::move(handler); }

    // Map `device` at [base, base + 4 KiB) on GSI `gsi`.  Returns false when
    // the window overlaps an existing region.  The bus must outlive its devices.
    bool attach(uint64_t base, uint32_t gsi, VirtioMmioDevice& device);

    // Route a guest physical access inside a device window.  Returns false when
    // no region covers [gpa, gpa + width).
    bool read(uint64_t gpa, unsigned width, uint32_t& value);
    bool write(uint64_t gpa, unsigned width, uint32_t value);

    const std::vector<Region>& regions() const noexcept { return regions_; }

private:
    std::vector<Region> regions_;
    IrqHandler irq_handler_;
};

} // namespace chrix::whp::devices
