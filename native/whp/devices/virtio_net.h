// SPDX-License-Identifier: GPL-2.0-or-later
// Virtio-net (device id 1) data plane over the virtio-mmio transport.
//
// Queue 0 is receive, queue 1 is transmit.  Only the VIRTIO_NET_F_MAC feature
// is offered (no checksum/GSO offloads), so each buffer carries the 12-byte
// zeroed virtio_net_hdr_v1 followed by one Ethernet frame.  Frames can be
// exchanged through a NetEndpoint (pull/push) or queued host-side with
// inject_frame().
#pragma once

#include <array>
#include <cstdint>
#include <deque>
#include <span>
#include <vector>

#include "virtio_mmio.h"

namespace chrix::whp::devices {

class NetEndpoint {
public:
    virtual ~NetEndpoint() = default;
    // Frame transmitted by the guest (Ethernet frame, no virtio header).
    // Return false to leave the request pending; the device retries later.
    virtual bool transmit(std::span<const uint8_t> frame) = 0;
    // Produce the next frame for the guest.  Return false when none is ready.
    virtual bool receive(std::vector<uint8_t>& frame) {
        (void)frame;
        return false;
    }
};

class VirtioNetDevice final : public VirtioMmioDevice {
public:
    static constexpr uint32_t kDeviceId = 1;
    static constexpr uint32_t kRxQueue = 0;
    static constexpr uint32_t kTxQueue = 1;
    static constexpr uint32_t kHeaderSize = 12; // virtio_net_hdr_v1
    static constexpr uint32_t kMinFrame = 14;
    static constexpr uint32_t kMaxFrame = 1518;
    static constexpr uint32_t kMaxQueuedRx = 64;
    static constexpr uint32_t kFeatureMac = 1u << 5;

    explicit VirtioNetDevice(const Dma& dma,
                             std::array<uint8_t, 6> mac = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01});

    // Attach (or detach with nullptr) the packet endpoint.  The caller pumps
    // the device afterwards if a previously busy queue should resume.
    void set_endpoint(NetEndpoint* endpoint) { endpoint_ = endpoint; }
    NetEndpoint* endpoint() const noexcept { return endpoint_; }
    const std::array<uint8_t, 6>& mac() const noexcept { return mac_; }

    // Host-side ingress: queue a frame for the guest (14..1518 bytes) and try
    // to deliver it to posted receive buffers.  Returns false when the frame is
    // invalid or the bounded ingress queue is full.
    bool inject_frame(std::span<const uint8_t> frame);
    size_t queued_rx() const noexcept { return rx_queue_.size(); }

    uint64_t tx_frames() const noexcept { return tx_frames_; }
    uint64_t rx_frames() const noexcept { return rx_frames_; }

protected:
    Outcome handle(uint32_t queue_index, RingChain& chain) override;
    uint32_t read_config(uint32_t offset, unsigned width) const override;
    void reset_device() override;

private:
    std::array<uint8_t, 6> mac_{};
    NetEndpoint* endpoint_ = nullptr;
    std::deque<std::vector<uint8_t>> rx_queue_;
    uint64_t tx_frames_ = 0;
    uint64_t rx_frames_ = 0;
};

} // namespace chrix::whp::devices
