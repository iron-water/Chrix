// SPDX-License-Identifier: GPL-2.0-or-later
#include "virtio_net.h"

#include <cstring>

namespace chrix::whp::devices {

VirtioNetDevice::VirtioNetDevice(const Dma& dma, std::array<uint8_t, 6> mac)
    : VirtioMmioDevice(kDeviceId, 2, kFeatureMac, dma), mac_(mac) {}

uint32_t VirtioNetDevice::read_config(uint32_t offset, unsigned width) const {
    uint32_t value = 0;
    for (unsigned i = 0; i < width; ++i) {
        if (offset + i < mac_.size()) value |= uint32_t(mac_[offset + i]) << (8 * i);
    }
    return value;
}

void VirtioNetDevice::reset_device() {
    rx_queue_.clear();
}

bool VirtioNetDevice::inject_frame(std::span<const uint8_t> frame) {
    if (frame.size() < kMinFrame || frame.size() > kMaxFrame) return false;
    if (rx_queue_.size() >= kMaxQueuedRx) return false;
    rx_queue_.emplace_back(frame.begin(), frame.end());
    pump_queue(kRxQueue);
    return true;
}

VirtioMmioDevice::Outcome VirtioNetDevice::handle(uint32_t queue_index, RingChain& chain) {
    if (queue_index == kTxQueue) {
        if (chain.writable_bytes() != 0) return Outcome::malformed();
        const uint32_t readable = chain.readable_bytes();
        if (readable < kHeaderSize + kMinFrame || readable > kHeaderSize + kMaxFrame)
            return Outcome::malformed();
        uint8_t header[kHeaderSize];
        if (!chain.read_from(dma(), 0, header, sizeof(header))) return Outcome::malformed();
        // Without negotiated offload features flags and gso_type must be zero.
        if (header[0] != 0 || header[1] != 0) return Outcome::malformed();
        if (endpoint_ == nullptr) return Outcome::busy();
        const uint32_t frame_len = readable - kHeaderSize;
        uint8_t frame[kMaxFrame];
        if (!chain.read_from(dma(), kHeaderSize, frame, frame_len)) return Outcome::malformed();
        if (!endpoint_->transmit(std::span<const uint8_t>(frame, frame_len))) return Outcome::busy();
        ++tx_frames_;
        return Outcome::completed(0);
    }
    if (queue_index != kRxQueue) return Outcome::malformed();
    if (chain.readable_bytes() != 0) return Outcome::malformed();
    const uint32_t writable = chain.writable_bytes();
    if (writable < kHeaderSize + kMinFrame) return Outcome::malformed();

    if (rx_queue_.empty() && endpoint_ != nullptr) {
        // A malformed frame from the host endpoint is dropped, never fails the device.
        for (int attempt = 0; attempt < 4 && rx_queue_.empty(); ++attempt) {
            std::vector<uint8_t> frame;
            if (!endpoint_->receive(frame)) break;
            if (frame.size() < kMinFrame || frame.size() > kMaxFrame) continue;
            rx_queue_.push_back(std::move(frame));
        }
    }
    if (rx_queue_.empty()) return Outcome::busy();
    const std::vector<uint8_t>& frame = rx_queue_.front();
    const uint32_t total = kHeaderSize + static_cast<uint32_t>(frame.size());
    if (writable < total) return Outcome::malformed();
    uint8_t packet[kHeaderSize + kMaxFrame] = {};
    std::memcpy(packet + kHeaderSize, frame.data(), frame.size());
    if (!chain.write(dma(), packet, total)) return Outcome::malformed();
    ++rx_frames_;
    rx_queue_.pop_front();
    return Outcome::completed(total);
}

} // namespace chrix::whp::devices
