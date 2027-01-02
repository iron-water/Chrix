// SPDX-License-Identifier: GPL-2.0-or-later
#include "virtio_mmio.h"

namespace chrix::whp::devices {

VirtioMmioDevice::VirtioMmioDevice(uint32_t device_id, uint32_t queue_count, uint32_t features_low,
                                   Dma dma, uint32_t max_queue_size)
    : device_id_(device_id),
      queue_count_(queue_count),
      features_low_(features_low),
      max_queue_size_(max_queue_size),
      dma_(std::move(dma)),
      queues_(queue_count) {
    for (SplitQueue& q : queues_) q.max_size = max_queue_size_;
}

bool VirtioMmioDevice::configured() const noexcept {
    return (status_ & 0x0fu) == 0x0fu && (status_ & 0xc0u) == 0;
}

void VirtioMmioDevice::set_irq_callback(std::function<void(bool)> callback) {
    irq_callback_ = std::move(callback);
}

void VirtioMmioDevice::notify_irq() {
    if (irq_callback_) irq_callback_(interrupt_status_ != 0);
}

void VirtioMmioDevice::raise_interrupt(uint32_t bits) {
    const uint32_t before = interrupt_status_;
    interrupt_status_ |= bits;
    if ((before == 0) != (interrupt_status_ == 0)) notify_irq();
}

void VirtioMmioDevice::mark_config_changed() {
    ++config_generation_;
    raise_interrupt(kInterruptConfigChange);
}

void VirtioMmioDevice::fail(const char* reason) {
    ++rejects_;
    if (reason != nullptr) last_failure_ = reason;
    status_ |= kStatusDeviceNeedsReset;
    raise_interrupt(kInterruptConfigChange);
}

bool VirtioMmioDevice::features_accepted() const noexcept {
    return driver_features_high_ == kFeaturesHighVersion1 &&
           (driver_features_low_ & ~features_low_) == 0 &&
           valid_features(driver_features_low_);
}

SplitQueue* VirtioMmioDevice::selected_queue() noexcept {
    return queue_sel_ < queue_count_ ? &queues_[queue_sel_] : nullptr;
}

std::vector<GpaRange> VirtioMmioDevice::active_rings(uint32_t exclude) const {
    std::vector<GpaRange> out;
    for (uint32_t i = 0; i < queue_count_; ++i) {
        if (i == exclude) continue;
        queues_[i].append_ranges(out);
    }
    return out;
}

void VirtioMmioDevice::append_active_rings(std::vector<GpaRange>& out) const {
    for (const SplitQueue& q : queues_) q.append_ranges(out);
}

void VirtioMmioDevice::reset_all() {
    const bool had_irq = interrupt_status_ != 0;
    for (SplitQueue& q : queues_) q.reset();
    queue_sel_ = 0;
    device_features_sel_ = 0;
    driver_features_sel_ = 0;
    driver_features_low_ = 0;
    driver_features_high_ = 0;
    status_ = 0;
    interrupt_status_ = 0;
    ++resets_;
    reset_device();
    if (had_irq) notify_irq();
}

void VirtioMmioDevice::write_status(uint32_t value) {
    if (value == 0) {
        reset_all();
        return;
    }
    if ((status_ & (kStatusDeviceNeedsReset | kStatusFailed)) != 0) return;
    if ((status_ & value) != status_) {
        fail("status bits may not be cleared");
        return;
    }
    if ((value & ~0x8fu) != 0u) {
        fail("reserved status bit");
        return;
    }
    if ((value & kStatusDriver) != 0 && (value & kStatusAcknowledge) == 0) {
        fail("DRIVER before ACKNOWLEDGE");
        return;
    }
    if ((value & kStatusDriverOk) != 0 && (value & kStatusFeaturesOk) == 0) {
        fail("DRIVER_OK before FEATURES_OK");
        return;
    }
    if ((value & kStatusFeaturesOk) != 0 && !features_accepted()) {
        // The device refuses the feature set; FEATURES_OK stays clear so the
        // driver can renegotiate instead of failing the device.
        status_ = value & ~kStatusFeaturesOk;
        return;
    }
    status_ = value;
}

void VirtioMmioDevice::write_queue_ready(uint32_t value) {
    SplitQueue* q = selected_queue();
    if (q == nullptr) {
        fail("queue select out of range");
        return;
    }
    if (value == 0) {
        q->reset();
        return;
    }
    if (value != 1) {
        fail("invalid queue ready value");
        return;
    }
    if (q->ready) {
        fail("queue ready written twice");
        return;
    }
    const RingError err = q->enable(dma_, active_rings(queue_sel_));
    if (err != RingError::None) fail(to_string(err));
}

void VirtioMmioDevice::write_queue_address(uint32_t offset, uint32_t value) {
    SplitQueue* q = selected_queue();
    if (q == nullptr) {
        fail("queue select out of range");
        return;
    }
    if (q->ready) {
        fail("live queue modification");
        return;
    }
    switch (offset) {
        case mmio::kQueueDescLow:
            q->desc = (q->desc & 0xffffffff00000000ull) | value;
            break;
        case mmio::kQueueDescHigh:
            q->desc = (q->desc & 0xffffffffull) | (uint64_t(value) << 32);
            break;
        case mmio::kQueueDriverLow:
            q->avail = (q->avail & 0xffffffff00000000ull) | value;
            break;
        case mmio::kQueueDriverHigh:
            q->avail = (q->avail & 0xffffffffull) | (uint64_t(value) << 32);
            break;
        case mmio::kQueueDeviceLow:
            q->used = (q->used & 0xffffffff00000000ull) | value;
            break;
        case mmio::kQueueDeviceHigh:
            q->used = (q->used & 0xffffffffull) | (uint64_t(value) << 32);
            break;
        default:
            break;
    }
}

uint32_t VirtioMmioDevice::mmio_read(uint32_t offset, unsigned width) {
    if (width != 1 && width != 2 && width != 4) {
        fail("unsupported MMIO width");
        return 0;
    }
    if (offset >= mmio::kConfig) {
        const uint32_t rel = offset - mmio::kConfig;
        if (rel % width != 0) {
            fail("config alignment");
            return 0;
        }
        return read_config(rel, width);
    }
    if (width != 4 || (offset & 3u) != 0) {
        fail("register alignment");
        return 0;
    }
    const SplitQueue* q = queue_sel_ < queue_count_ ? &queues_[queue_sel_] : nullptr;
    switch (offset) {
        case mmio::kMagic: return mmio::kMagicValue;
        case mmio::kVersion: return mmio::kVersionValue;
        case mmio::kDeviceId: return device_id_;
        case mmio::kVendorId: return mmio::kVendorValue;
        case mmio::kDeviceFeatures:
            if (device_features_sel_ == 0) return features_low_;
            if (device_features_sel_ == 1) return kFeaturesHighVersion1;
            return 0;
        case mmio::kQueueNumMax: return q != nullptr ? max_queue_size_ : 0u;
        case mmio::kQueueReady: return (q != nullptr && q->ready) ? 1u : 0u;
        case mmio::kInterruptStatus: return interrupt_status_;
        case mmio::kStatus: return status_;
        case mmio::kConfigGeneration: return config_generation_;
        default: return 0;
    }
}

void VirtioMmioDevice::mmio_write(uint32_t offset, unsigned width, uint32_t value) {
    if (width != 1 && width != 2 && width != 4) {
        fail("unsupported MMIO width");
        return;
    }
    if (offset >= mmio::kConfig) {
        const uint32_t rel = offset - mmio::kConfig;
        if (rel % width != 0) {
            fail("config alignment");
            return;
        }
        write_config(rel, width, value);
        return;
    }
    if (width != 4 || (offset & 3u) != 0) {
        fail("register alignment");
        return;
    }
    if (offset == mmio::kStatus) {
        write_status(value);
        return;
    }
    if (offset == mmio::kInterruptAck) {
        const uint32_t before = interrupt_status_;
        interrupt_status_ &= ~value;
        if ((before == 0) != (interrupt_status_ == 0)) notify_irq();
        return;
    }
    // After DEVICE_NEEDS_RESET or FAILED the device is inert until status 0.
    if ((status_ & (kStatusDeviceNeedsReset | kStatusFailed)) != 0) return;

    switch (offset) {
        case mmio::kDeviceFeaturesSel:
            device_features_sel_ = value;
            break;
        case mmio::kDriverFeaturesSel:
            driver_features_sel_ = value;
            break;
        case mmio::kDriverFeatures:
            if ((status_ & kStatusFeaturesOk) != 0) {
                fail("driver features changed after FEATURES_OK");
                break;
            }
            if (driver_features_sel_ == 0) driver_features_low_ = value;
            else if (driver_features_sel_ == 1) driver_features_high_ = value;
            break;
        case mmio::kQueueSel:
            queue_sel_ = value;
            break;
        case mmio::kQueueNum: {
            SplitQueue* q = selected_queue();
            if (q == nullptr) {
                fail("queue select out of range");
                break;
            }
            if (q->ready) {
                fail("live queue modification");
                break;
            }
            q->num = value;
            break;
        }
        case mmio::kQueueReady:
            write_queue_ready(value);
            break;
        case mmio::kQueueNotify:
            if (value >= queue_count_) {
                fail("queue notify out of range");
                break;
            }
            pump_queue_internal(value);
            break;
        case mmio::kQueueDescLow:
        case mmio::kQueueDescHigh:
        case mmio::kQueueDriverLow:
        case mmio::kQueueDriverHigh:
        case mmio::kQueueDeviceLow:
        case mmio::kQueueDeviceHigh:
            write_queue_address(offset, value);
            break;
        default:
            break; // read-only or unused register
    }
}

void VirtioMmioDevice::pump_queue_internal(uint32_t index) {
    if (!configured()) return;
    SplitQueue& q = queues_[index];
    if (!q.ready) return;
    const std::vector<GpaRange> rings = active_rings(UINT32_MAX);
    for (uint32_t batch = 0; batch < kMaxPerPump; ++batch) {
        if (!configured()) return;
        RingChain chain;
        RingError err = q.peek(dma_, chain, rings);
        if (err == RingError::Empty) return;
        if (err != RingError::None) {
            fail(to_string(err));
            return;
        }
        const Outcome out = handle(index, chain);
        if (out.kind == Outcome::Kind::Busy) return;
        if (out.kind == Outcome::Kind::Malformed) {
            fail("malformed request");
            return;
        }
        q.claim();
        err = q.complete(dma_, chain, out.used);
        if (err != RingError::None) {
            fail(to_string(err));
            return;
        }
        ++completions_;
        uint16_t avail_flags = 0;
        if (!dma_.read_u16(q.avail, avail_flags)) {
            fail(to_string(RingError::OutOfRange));
            return;
        }
        if ((avail_flags & SplitQueue::kAvailFlagNoInterrupt) == 0)
            raise_interrupt(kInterruptUsedBuffer);
    }
}

void VirtioMmioDevice::pump() {
    if (!configured()) return;
    for (uint32_t i = 0; i < queue_count_; ++i) {
        if (!configured()) return;
        pump_queue_internal(i);
    }
}

void VirtioMmioDevice::pump_queue(uint32_t index) {
    if (index >= queue_count_) return;
    pump_queue_internal(index);
}

bool VirtioMmioDevice::queue_ready(uint32_t index) const noexcept {
    return index < queue_count_ && queues_[index].ready;
}

bool VirtioMmioDevice::queue_settled(uint32_t index) const noexcept {
    if (!configured() || index >= queue_count_) return true;
    return queues_[index].settled(dma_);
}

bool VirtioMmioDevice::all_queues_settled() const noexcept {
    if (!configured()) return true;
    for (const SplitQueue& q : queues_)
        if (!q.settled(dma_)) return false;
    return true;
}

} // namespace chrix::whp::devices
