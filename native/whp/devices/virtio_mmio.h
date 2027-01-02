// SPDX-License-Identifier: GPL-2.0-or-later
// Independent virtio-mmio (version 2, modern) transport for the WHP VMM.
//
// The transport owns the 4 KiB MMIO register window, queue state, feature
// negotiation, reset and interrupt state.  Concrete devices derive from
// VirtioMmioDevice and implement handle()/read_config()/reset_device().
//
// Threading: a device instance is not thread-safe.  The caller serialises all
// mmio_read/mmio_write/pump calls (the VMM's device gate).  IRQ callbacks are
// invoked synchronously on level changes of (interrupt_status != 0).
#pragma once

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "gpa.h"
#include "virtio_ring.h"

namespace chrix::whp::devices {

namespace mmio {
inline constexpr uint32_t kMagic = 0x000;
inline constexpr uint32_t kVersion = 0x004;
inline constexpr uint32_t kDeviceId = 0x008;
inline constexpr uint32_t kVendorId = 0x00c;
inline constexpr uint32_t kDeviceFeatures = 0x010;
inline constexpr uint32_t kDeviceFeaturesSel = 0x014;
inline constexpr uint32_t kDriverFeatures = 0x020;
inline constexpr uint32_t kDriverFeaturesSel = 0x024;
inline constexpr uint32_t kQueueSel = 0x030;
inline constexpr uint32_t kQueueNumMax = 0x034;
inline constexpr uint32_t kQueueNum = 0x038;
inline constexpr uint32_t kQueueReady = 0x044;
inline constexpr uint32_t kQueueNotify = 0x050;
inline constexpr uint32_t kInterruptStatus = 0x060;
inline constexpr uint32_t kInterruptAck = 0x064;
inline constexpr uint32_t kStatus = 0x070;
inline constexpr uint32_t kQueueDescLow = 0x080;
inline constexpr uint32_t kQueueDescHigh = 0x084;
inline constexpr uint32_t kQueueDriverLow = 0x090;
inline constexpr uint32_t kQueueDriverHigh = 0x094;
inline constexpr uint32_t kQueueDeviceLow = 0x0a0;
inline constexpr uint32_t kQueueDeviceHigh = 0x0a4;
inline constexpr uint32_t kConfigGeneration = 0x0fc;
inline constexpr uint32_t kConfig = 0x100;
inline constexpr uint32_t kWindowSize = 0x1000;
inline constexpr uint32_t kMagicValue = 0x74726976u; // "virt"
inline constexpr uint32_t kVersionValue = 2;
inline constexpr uint32_t kVendorValue = 0x58524843u; // "CHRX"
} // namespace mmio

enum StatusBit : uint32_t {
    kStatusAcknowledge = 1,
    kStatusDriver = 2,
    kStatusDriverOk = 4,
    kStatusFeaturesOk = 8,
    kStatusDeviceNeedsReset = 64,
    kStatusFailed = 128,
};
enum InterruptBit : uint32_t {
    kInterruptUsedBuffer = 1,
    kInterruptConfigChange = 2,
};
// VIRTIO_F_VERSION_1 lives at feature bit 32, i.e. bit 0 of the high word.
inline constexpr uint32_t kFeaturesHighVersion1 = 1;

class VirtioMmioDevice {
public:
    VirtioMmioDevice(uint32_t device_id, uint32_t queue_count, uint32_t features_low,
                     Dma dma, uint32_t max_queue_size = 128);
    virtual ~VirtioMmioDevice() = default;

    VirtioMmioDevice(const VirtioMmioDevice&) = delete;
    VirtioMmioDevice& operator=(const VirtioMmioDevice&) = delete;
    VirtioMmioDevice(VirtioMmioDevice&&) = delete;
    VirtioMmioDevice& operator=(VirtioMmioDevice&&) = delete;

    uint32_t device_id() const noexcept { return device_id_; }
    uint32_t queue_count() const noexcept { return queue_count_; }
    uint32_t max_queue_size() const noexcept { return max_queue_size_; }
    uint32_t features_low() const noexcept { return features_low_; }
    const Dma& dma() const noexcept { return dma_; }

    // MMIO window access, offset relative to the 4 KiB window base.
    uint32_t mmio_read(uint32_t offset, unsigned width);
    void mmio_write(uint32_t offset, unsigned width, uint32_t value);

    bool configured() const noexcept;
    bool needs_reset() const noexcept { return (status_ & kStatusDeviceNeedsReset) != 0; }
    bool failed() const noexcept { return (status_ & kStatusFailed) != 0; }
    uint32_t status() const noexcept { return status_; }
    uint32_t interrupt_status() const noexcept { return interrupt_status_; }
    bool irq_asserted() const noexcept { return interrupt_status_ != 0; }
    uint32_t config_generation() const noexcept { return config_generation_; }

    // Level-sensitive interrupt line: called when irq_asserted() changes.
    void set_irq_callback(std::function<void(bool asserted)> callback);

    // Process pending requests on every ready queue (bounded per call).
    void pump();
    // Process pending requests on one queue (used by host-side endpoints).
    void pump_queue(uint32_t index);
    bool queue_ready(uint32_t index) const noexcept;
    bool queue_settled(uint32_t index) const noexcept;
    bool all_queues_settled() const noexcept;
    void append_active_rings(std::vector<GpaRange>& out) const;
    const SplitQueue& queue(uint32_t index) const { return queues_.at(index); }

    uint64_t completions() const noexcept { return completions_; }
    uint64_t rejects() const noexcept { return rejects_; }
    uint64_t resets() const noexcept { return resets_; }
    const std::string& last_failure() const noexcept { return last_failure_; }

protected:
    struct Outcome {
        enum class Kind { Completed, Busy, Malformed };
        Kind kind = Kind::Malformed;
        uint32_t used = 0;

        static Outcome completed(uint32_t bytes) { return Outcome{Kind::Completed, bytes}; }
        static Outcome busy() { return Outcome{Kind::Busy, 0}; }
        static Outcome malformed() { return Outcome{Kind::Malformed, 0}; }
    };

    // Handle one validated chain from queue `queue_index`.  Return
    //   completed(bytes) - chain consumed and published with used length `bytes`
    //   busy()           - leave the chain in the avail ring and retry later
    //   malformed()      - protocol violation: device enters DEVICE_NEEDS_RESET
    virtual Outcome handle(uint32_t queue_index, RingChain& chain) = 0;
    // Device config space at offset >= 0x100 (relative offset; width 1/2/4).
    virtual uint32_t read_config(uint32_t offset, unsigned width) const = 0;
    virtual void write_config(uint32_t offset, unsigned width, uint32_t value) {
        (void)offset;
        (void)width;
        (void)value;
    }
    virtual bool valid_features(uint32_t low) const {
        (void)low;
        return true;
    }
    virtual void reset_device() {}

    void raise_interrupt(uint32_t bits);
    void mark_config_changed();
    void fail(const char* reason = nullptr);
    uint32_t queue_selector() const noexcept { return queue_sel_; }

private:
    static constexpr uint32_t kMaxPerPump = 128;

    void write_status(uint32_t value);
    void write_queue_ready(uint32_t value);
    void write_queue_address(uint32_t offset, uint32_t value);
    SplitQueue* selected_queue() noexcept;
    bool features_accepted() const noexcept;
    void notify_irq();
    void reset_all();
    void pump_queue_internal(uint32_t index);
    std::vector<GpaRange> active_rings(uint32_t exclude) const;

    uint32_t device_id_ = 0;
    uint32_t queue_count_ = 0;
    uint32_t features_low_ = 0;
    uint32_t max_queue_size_ = 128;
    Dma dma_;
    std::vector<SplitQueue> queues_;

    uint32_t status_ = 0;
    uint32_t interrupt_status_ = 0;
    uint32_t queue_sel_ = 0;
    uint32_t device_features_sel_ = 0;
    uint32_t driver_features_sel_ = 0;
    uint32_t driver_features_low_ = 0;
    uint32_t driver_features_high_ = 0;
    uint32_t config_generation_ = 0;

    uint64_t completions_ = 0;
    uint64_t rejects_ = 0;
    uint64_t resets_ = 0;
    std::string last_failure_;
    std::function<void(bool)> irq_callback_;
};

} // namespace chrix::whp::devices
