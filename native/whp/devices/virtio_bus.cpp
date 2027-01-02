// SPDX-License-Identifier: GPL-2.0-or-later
#include "virtio_bus.h"

namespace chrix::whp::devices {

bool VirtioMmioBus::attach(uint64_t base, uint32_t gsi, VirtioMmioDevice& device) {
    const uint64_t size = mmio::kWindowSize;
    for (const Region& region : regions_) {
        if (ranges_overlap(base, size, region.base, region.size)) return false;
    }
    Region region;
    region.base = base;
    region.size = size;
    region.gsi = gsi;
    region.device = &device;
    regions_.push_back(region);
    device.set_irq_callback([this, gsi](bool asserted) {
        if (irq_handler_) irq_handler_(gsi, asserted);
    });
    return true;
}

bool VirtioMmioBus::read(uint64_t gpa, unsigned width, uint32_t& value) {
    for (const Region& region : regions_) {
        if (gpa < region.base) continue;
        const uint64_t offset = gpa - region.base;
        if (offset >= region.size || width > region.size - offset) continue;
        value = region.device->mmio_read(static_cast<uint32_t>(offset), width);
        return true;
    }
    return false;
}

bool VirtioMmioBus::write(uint64_t gpa, unsigned width, uint32_t value) {
    for (const Region& region : regions_) {
        if (gpa < region.base) continue;
        const uint64_t offset = gpa - region.base;
        if (offset >= region.size || width > region.size - offset) continue;
        region.device->mmio_write(static_cast<uint32_t>(offset), width, value);
        return true;
    }
    return false;
}

} // namespace chrix::whp::devices
