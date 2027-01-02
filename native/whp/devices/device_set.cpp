// SPDX-License-Identifier: GPL-2.0-or-later
#include "device_set.h"

namespace chrix::whp::devices {

namespace {
bool valid_width(unsigned width) noexcept {
    return width == 1 || width == 2 || width == 4;
}
} // namespace

bool DeviceSet::attach(uint32_t slot, VirtioMmioDevice& device) {
    if (slot >= kDeviceSlotCount) return false;
    if (slots_[slot] != nullptr) return false;
    slots_[slot] = &device;
    const uint32_t gsi = slot_gsi(slot);
    device.set_irq_callback([this, gsi](bool level) {
        if (irq_) irq_(gsi, level);
    });
    return true;
}

uint32_t DeviceSet::count() const noexcept {
    uint32_t n = 0;
    for (const VirtioMmioDevice* device : slots_)
        if (device != nullptr) ++n;
    return n;
}

bool DeviceSet::present(uint32_t slot) const noexcept {
    return slot < kDeviceSlotCount && slots_[slot] != nullptr;
}

VirtioMmioDevice* DeviceSet::device(uint32_t slot) const noexcept {
    return slot < kDeviceSlotCount ? slots_[slot] : nullptr;
}

std::vector<DeviceSlotInfo> DeviceSet::slots() const {
    std::vector<DeviceSlotInfo> out;
    for (uint32_t slot = 0; slot < kDeviceSlotCount; ++slot) {
        if (slots_[slot] == nullptr) continue;
        DeviceSlotInfo info;
        info.slot = slot;
        info.base = slot_base(slot);
        info.gsi = slot_gsi(slot);
        info.device = slots_[slot];
        out.push_back(info);
    }
    return out;
}

bool DeviceSet::mmio_read(uint32_t slot, uint32_t offset, unsigned width, uint32_t& value) {
    if (slot >= kDeviceSlotCount || slots_[slot] == nullptr) return false;
    if (!valid_width(width)) return false;
    if (offset >= mmio::kWindowSize || width > mmio::kWindowSize - offset) return false;
    value = slots_[slot]->mmio_read(offset, width);
    return true;
}

bool DeviceSet::mmio_write(uint32_t slot, uint32_t offset, unsigned width, uint32_t value) {
    if (slot >= kDeviceSlotCount || slots_[slot] == nullptr) return false;
    if (!valid_width(width)) return false;
    if (offset >= mmio::kWindowSize || width > mmio::kWindowSize - offset) return false;
    slots_[slot]->mmio_write(offset, width, value);
    return true;
}

bool DeviceSet::read(uint64_t gpa, unsigned width, uint32_t& value) {
    if (!valid_width(width) || gpa < kDeviceMmioBase) return false;
    const uint64_t rel = gpa - kDeviceMmioBase;
    const uint64_t slot = rel / kDeviceMmioStride;
    if (slot >= kDeviceSlotCount) return false;
    return mmio_read(static_cast<uint32_t>(slot),
                     static_cast<uint32_t>(rel % kDeviceMmioStride), width, value);
}

bool DeviceSet::write(uint64_t gpa, unsigned width, uint32_t value) {
    if (!valid_width(width) || gpa < kDeviceMmioBase) return false;
    const uint64_t rel = gpa - kDeviceMmioBase;
    const uint64_t slot = rel / kDeviceMmioStride;
    if (slot >= kDeviceSlotCount) return false;
    return mmio_write(static_cast<uint32_t>(slot),
                      static_cast<uint32_t>(rel % kDeviceMmioStride), width, value);
}

void DeviceSet::pump() {
    for (uint32_t slot = 0; slot < kDeviceSlotCount; ++slot) {
        if (slots_[slot] != nullptr) slots_[slot]->pump();
    }
}

} // namespace chrix::whp::devices
