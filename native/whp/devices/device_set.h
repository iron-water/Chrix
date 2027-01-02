// SPDX-License-Identifier: GPL-2.0-or-later
// Fixed-slot virtio-mmio device layout shared with the WHP Linux VMM.
//
// Default layout follows QEMU x86 microvm:
//   slot s -> MMIO window 0xFEB00000 + 0x1000 * s, GSI 5 + s  (s = 0..7)
//   slot 0 = block, slot 1 = vsock, slot 2 = net, slots 3..7 reserved
//
// The VMM routes guest MMIO exits by slot and calls mmio_read/mmio_write with
// an offset relative to the slot window (width is 1/2/4).  Interrupts are
// level-sensitive: set_irq() receives (gsi = 5 + slot, level) and the level
// drops only after InterruptACK clears every pending status bit (or reset).
// All entry points are non-blocking and run synchronously; with a multi-vCPU
// VMM the caller's bus lock must also cover host-side vsock.send()/close(),
// net.inject_frame(), and pump() because device instances are not thread-safe.
#pragma once

#include <cstdint>
#include <functional>
#include <utility>
#include <vector>

#include "virtio_blk.h"
#include "virtio_mmio.h"
#include "virtio_net.h"
#include "virtio_vsock.h"

namespace chrix::whp::devices {

inline constexpr uint64_t kDeviceMmioBase = 0xFEB00000ull;
inline constexpr uint64_t kDeviceMmioStride = mmio::kWindowSize; // 0x1000
inline constexpr uint32_t kDeviceFirstGsi = 5;
inline constexpr uint32_t kDeviceSlotCount = 8;

enum DeviceSlot : uint32_t {
    kSlotBlock = 0,
    kSlotVsock = 1,
    kSlotNet = 2,
};

struct DeviceSlotInfo {
    uint32_t slot = 0;
    uint64_t base = 0;
    uint32_t gsi = 0;
    VirtioMmioDevice* device = nullptr;
};

class DeviceSet {
public:
    // Level interrupt sink: (gsi, asserted).  Invoked synchronously from
    // mmio_write()/pump() only when a device's interrupt line changes state.
    using IrqFn = std::function<void(uint32_t gsi, bool level)>;

    DeviceSet() = default;
    ~DeviceSet() = default;
    DeviceSet(const DeviceSet&) = delete;
    DeviceSet& operator=(const DeviceSet&) = delete;
    DeviceSet(DeviceSet&&) = delete;
    DeviceSet& operator=(DeviceSet&&) = delete;

    static constexpr uint64_t slot_base(uint32_t slot) noexcept {
        return kDeviceMmioBase + kDeviceMmioStride * slot;
    }
    static constexpr uint32_t slot_gsi(uint32_t slot) noexcept { return kDeviceFirstGsi + slot; }

    // Install the IRQ sink.  May be called before or after attach(); the sink
    // is consulted dynamically.  The DeviceSet must outlive its devices.
    void set_irq(IrqFn callback) { irq_ = std::move(callback); }

    // Attach a device to slot 0..7.  Returns false when the slot is out of
    // range or already occupied.
    bool attach(uint32_t slot, VirtioMmioDevice& device);
    bool attach_block(VirtioBlockDevice& device) { return attach(kSlotBlock, device); }
    bool attach_vsock(VirtioVsockDevice& device) { return attach(kSlotVsock, device); }
    bool attach_net(VirtioNetDevice& device) { return attach(kSlotNet, device); }

    // Number of occupied slots.
    uint32_t count() const noexcept;
    bool present(uint32_t slot) const noexcept;
    VirtioMmioDevice* device(uint32_t slot) const noexcept;
    // Occupied slots in ascending order (for ACPI/DT construction).
    std::vector<DeviceSlotInfo> slots() const;

    // MMIO exit path: offset is relative to the slot window.  Empty slots,
    // widths other than 1/2/4 and accesses outside the 4 KiB window are
    // rejected (return false) without touching any device.
    bool mmio_read(uint32_t slot, uint32_t offset, unsigned width, uint32_t& value);
    bool mmio_write(uint32_t slot, uint32_t offset, unsigned width, uint32_t value);

    // Same operations addressed by guest physical address in the default map.
    bool read(uint64_t gpa, unsigned width, uint32_t& value);
    bool write(uint64_t gpa, unsigned width, uint32_t value);

    // Bounded, non-blocking pump of every attached device (host-side events).
    void pump();

private:
    VirtioMmioDevice* slots_[kDeviceSlotCount] = {};
    IrqFn irq_;
};

} // namespace chrix::whp::devices
