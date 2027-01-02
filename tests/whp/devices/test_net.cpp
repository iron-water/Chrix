// SPDX-License-Identifier: GPL-2.0-or-later
// Virtio-net: MAC config, TX to endpoint, RX via inject/pull, malformed
// chains, backpressure and reset.
#include "test_support.h"

#include <deque>
#include <memory>
#include <vector>

using namespace chrix::whp::devices;
using namespace chrix::whp::tests;

namespace {

struct RecordingNetEndpoint final : NetEndpoint {
    std::deque<std::vector<uint8_t>> pending_rx;
    std::vector<std::vector<uint8_t>> tx;
    bool accept_tx = true;

    bool transmit(std::span<const uint8_t> frame) override {
        if (!accept_tx) return false;
        tx.emplace_back(frame.begin(), frame.end());
        return true;
    }
    bool receive(std::vector<uint8_t>& frame) override {
        if (pending_rx.empty()) return false;
        frame = std::move(pending_rx.front());
        pending_rx.pop_front();
        return true;
    }
};

std::vector<uint8_t> eth_frame(size_t size, uint8_t seed = 0) {
    std::vector<uint8_t> frame(size, 0);
    // Destination 02:00:00:00:00:02, source 02:00:00:00:00:01, ethertype 0x0800.
    static const uint8_t header[14] = {0x02, 0, 0, 0, 0, 2, 0x02, 0, 0, 0, 0, 1, 0x08, 0x00};
    for (size_t i = 0; i < size && i < sizeof(header); ++i) frame[i] = header[i];
    for (size_t i = sizeof(header); i < size; ++i) frame[i] = static_cast<uint8_t>(seed + i);
    return frame;
}

struct NetHarness {
    FlatMemory mem{1u << 20};
    std::vector<std::pair<uint64_t, uint64_t>> writes;
    Dma dma;
    std::unique_ptr<VirtioNetDevice> dev;
    std::unique_ptr<TestDriver> driver;

    explicit NetHarness(std::array<uint8_t, 6> mac = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01})
        : dma(&mem, [this](uint64_t gpa, uint64_t len) { writes.emplace_back(gpa, len); }) {
        dev = std::make_unique<VirtioNetDevice>(dma, mac);
        driver = std::make_unique<TestDriver>(mem, *dev);
        driver->initialize(2, 16);
    }

    void reinit() {
        driver = std::make_unique<TestDriver>(mem, *dev);
        driver->initialize(2, 16);
    }

    // Guest -> host Ethernet frame with the 12-byte zeroed virtio net header.
    bool tx_frame(const std::vector<uint8_t>& frame, uint32_t* used_length = nullptr,
                  bool notify = true) {
        std::vector<uint8_t> buf(12 + frame.size(), 0);
        std::memcpy(buf.data() + 12, frame.data(), frame.size());
        TestDriver::Posted posted =
            driver->post(1, {TestDriver::ChainBuffer::in(std::move(buf))}, notify);
        (void)posted;
        auto used = driver->take_used(1);
        if (used.empty()) return false;
        if (used_length != nullptr) *used_length = used[0].len;
        return true;
    }

    // Post one guest receive buffer (virtio header + frame room).
    TestDriver::Posted post_rx(uint32_t total, bool notify = true) {
        TestDriver::Posted posted = driver->post(0, {TestDriver::ChainBuffer::out(total)}, notify);
        pending_rx.push_back(posted);
        return posted;
    }

    bool guest_receive(uint32_t expected_len, std::vector<uint8_t>& frame) {
        auto used = driver->take_used(0);
        for (const auto& entry : used) completed_rx.push_back(entry);
        if (completed_rx.empty()) return false;
        const TestDriver::UsedEntry entry = completed_rx.front();
        completed_rx.pop_front();
        uint64_t gpa = 0;
        bool found = false;
        for (auto it = pending_rx.begin(); it != pending_rx.end(); ++it) {
            if (it->head == entry.id) {
                gpa = it->gpa[0];
                pending_rx.erase(it);
                found = true;
                break;
            }
        }
        if (!found) return false;
        const uint32_t len = entry.len;
        if (len != expected_len) return false;
        const std::vector<uint8_t> raw = driver->guest_bytes(gpa, len);
        for (int i = 0; i < 12; ++i)
            if (raw[i] != 0) return false; // zeroed virtio_net_hdr_v1
        frame.assign(raw.begin() + 12, raw.end());
        return true;
    }

    std::vector<TestDriver::Posted> pending_rx;
    std::deque<TestDriver::UsedEntry> completed_rx;
};

} // namespace

TEST(net_identity_mac_and_config) {
    NetHarness h({0x02, 0x11, 0x22, 0x33, 0x44, 0x55});
    EXPECT_EQ(h.dev->device_id(), 1u);
    EXPECT_EQ(h.dev->queue_count(), 2u);
    EXPECT_EQ(h.dev->features_low(), VirtioNetDevice::kFeatureMac);
    EXPECT(h.dev->configured());

    EXPECT_EQ(h.driver->read_mmio(mmio::kConfig + 0, 4), 0x33221102u);
    EXPECT_EQ(h.driver->read_mmio(mmio::kConfig + 4, 2), 0x5544u);
    EXPECT_EQ(h.driver->read_mmio(mmio::kConfig + 0, 1), 0x02u);
    EXPECT_EQ(h.driver->read_mmio(mmio::kConfig + 5, 1), 0x55u);
    EXPECT_EQ(h.driver->read_mmio(mmio::kConfig + 2, 2), 0x3322u);
    EXPECT_EQ(h.driver->read_mmio(mmio::kConfig + 6, 2), 0u);
    EXPECT_EQ(h.driver->read_mmio(mmio::kConfig + 8, 4), 0u);
    // Writing the config (e.g. MAC) is ignored without failing the device.
    h.driver->write_mmio(mmio::kConfig + 0, 4, 0xdeadbeefu);
    EXPECT_EQ(h.driver->read_mmio(mmio::kConfig + 0, 4), 0x33221102u);
    EXPECT(!h.dev->needs_reset());
}

TEST(net_tx_delivers_ethernet_frames_to_endpoint) {
    NetHarness h;
    RecordingNetEndpoint ep;
    h.dev->set_endpoint(&ep);

    const std::vector<uint8_t> frame = eth_frame(60, 7);
    uint32_t used = 999;
    EXPECT(h.tx_frame(frame, &used));
    EXPECT_EQ(used, 0u);
    EXPECT_EQ(ep.tx.size(), size_t(1));
    EXPECT(ep.tx[0] == frame);
    EXPECT_EQ(h.dev->tx_frames(), uint64_t(1));

    // Minimum and maximum frame sizes are accepted.
    EXPECT(h.tx_frame(eth_frame(14, 1)));
    EXPECT(h.tx_frame(eth_frame(1518, 2)));
    EXPECT_EQ(ep.tx.size(), size_t(3));
    EXPECT(!h.dev->needs_reset());
}

TEST(net_tx_backpressure_and_missing_endpoint) {
    NetHarness h;
    RecordingNetEndpoint ep;
    const std::vector<uint8_t> frame = eth_frame(64, 3);

    // No endpoint: the chain stays pending rather than being dropped.
    EXPECT(!h.tx_frame(frame));
    EXPECT(!h.dev->queue_settled(1));
    EXPECT(!h.dev->needs_reset());

    // Endpoint refuses: still pending until it accepts and the device pumps.
    ep.accept_tx = false;
    h.dev->set_endpoint(&ep);
    h.dev->pump();
    EXPECT(h.driver->take_used(1).empty());
    EXPECT_EQ(ep.tx.size(), size_t(0));
    ep.accept_tx = true;
    h.dev->pump_queue(1);
    auto used = h.driver->take_used(1);
    EXPECT_EQ(used.size(), size_t(1));
    EXPECT_EQ(used[0].len, 0u);
    EXPECT_EQ(ep.tx.size(), size_t(1));
    EXPECT(ep.tx[0] == frame);

    // A frame submitted while the endpoint is busy is retried on the next pump.
    ep.accept_tx = false;
    EXPECT(!h.tx_frame(frame));
    EXPECT_EQ(ep.tx.size(), size_t(1));
    ep.accept_tx = true;
    h.dev->pump_queue(1);
    used = h.driver->take_used(1);
    EXPECT_EQ(used.size(), size_t(1));
    EXPECT_EQ(ep.tx.size(), size_t(2));
    EXPECT_EQ(h.dev->tx_frames(), uint64_t(2));
    EXPECT(!h.dev->needs_reset());
}

TEST(net_tx_rejects_malformed_headers_and_frames) {
    // Nonzero virtio_net flags (no offload features were negotiated).
    {
        NetHarness h;
        RecordingNetEndpoint ep;
        h.dev->set_endpoint(&ep);
        std::vector<uint8_t> buf(12 + 60, 0);
        buf[0] = 1; // flags
        h.driver->post(1, {TestDriver::ChainBuffer::in(buf)});
        EXPECT(h.dev->needs_reset());
        EXPECT_EQ(ep.tx.size(), size_t(0));
    }
    // Nonzero gso_type.
    {
        NetHarness h;
        RecordingNetEndpoint ep;
        h.dev->set_endpoint(&ep);
        std::vector<uint8_t> buf(12 + 60, 0);
        buf[1] = 1; // gso_type
        h.driver->post(1, {TestDriver::ChainBuffer::in(buf)});
        EXPECT(h.dev->needs_reset());
    }
    // Frame shorter than an Ethernet header.
    {
        NetHarness h;
        EXPECT(!h.tx_frame(eth_frame(10)));
        EXPECT(h.dev->needs_reset());
    }
    // Frame larger than 1518 bytes.
    {
        NetHarness h;
        EXPECT(!h.tx_frame(eth_frame(1519)));
        EXPECT(h.dev->needs_reset());
    }
    // TX chain carrying writable descriptors.
    {
        NetHarness h;
        h.driver->post(1, {TestDriver::ChainBuffer::in(eth_frame(60)),
                           TestDriver::ChainBuffer::out(1)});
        EXPECT(h.dev->needs_reset());
    }
    // TX buffer shorter than header + minimum frame.
    {
        NetHarness h;
        h.driver->post(1, {TestDriver::ChainBuffer::in(std::vector<uint8_t>(20, 0))});
        EXPECT(h.dev->needs_reset());
    }
    // After a fault, reset + re-init restores service.
    {
        NetHarness h;
        RecordingNetEndpoint ep;
        h.dev->set_endpoint(&ep);
        EXPECT(!h.tx_frame(eth_frame(10)));
        EXPECT(h.dev->needs_reset());
        h.driver->write32(mmio::kStatus, 0);
        h.reinit();
        EXPECT(h.tx_frame(eth_frame(64, 4)));
        EXPECT_EQ(ep.tx.size(), size_t(1));
    }
}

TEST(net_rx_inject_frame_and_pull_from_endpoint) {
    NetHarness h;
    RecordingNetEndpoint ep;
    h.dev->set_endpoint(&ep);

    // Post a buffer first: with no frame available it stays pending.
    h.writes.clear();
    h.post_rx(12 + 128);
    auto used = h.driver->take_used(0);
    EXPECT(used.empty());

    // Host injects a frame; it lands in the pending guest buffer.
    const std::vector<uint8_t> frame1 = eth_frame(60, 9);
    EXPECT(h.dev->inject_frame(frame1));
    std::vector<uint8_t> received;
    EXPECT(h.guest_receive(12 + 60, received));
    EXPECT(received == frame1);
    EXPECT_EQ(h.dev->rx_frames(), uint64_t(1));
    EXPECT_EQ(h.dev->queued_rx(), size_t(0));

    // Dma.OnWrite reported the entire RX buffer store (header + frame).
    bool saw_full_write = false;
    for (const auto& w : h.writes)
        if (w.second == 12 + 60) saw_full_write = true;
    EXPECT(saw_full_write);

    // Endpoint pull path: the device polls receive() when a buffer is posted.
    const std::vector<uint8_t> frame2 = eth_frame(100, 21);
    ep.pending_rx.push_back(frame2);
    h.post_rx(12 + 128);
    EXPECT(h.guest_receive(12 + 100, received));
    EXPECT(received == frame2);
    EXPECT_EQ(h.dev->rx_frames(), uint64_t(2));
    EXPECT_EQ(ep.pending_rx.size(), size_t(0));

    // An invalid endpoint frame is dropped; the next valid one is delivered.
    ep.pending_rx.push_back(std::vector<uint8_t>(5, 0xaa));
    const std::vector<uint8_t> frame3 = eth_frame(70, 33);
    ep.pending_rx.push_back(frame3);
    h.post_rx(12 + 128);
    EXPECT(h.guest_receive(12 + 70, received));
    EXPECT(received == frame3);
    EXPECT_EQ(h.dev->rx_frames(), uint64_t(3));
    EXPECT(!h.dev->needs_reset());

    // Invalid injected frames are rejected outright.
    EXPECT(!h.dev->inject_frame(std::vector<uint8_t>(13, 0)));
    EXPECT(!h.dev->inject_frame(std::vector<uint8_t>(1519, 0)));
    EXPECT(!h.dev->needs_reset());
}

TEST(net_rx_queue_is_bounded_and_reset_drops_frames) {
    NetHarness h;
    RecordingNetEndpoint ep;
    h.dev->set_endpoint(&ep);
    for (uint32_t i = 0; i < VirtioNetDevice::kMaxQueuedRx; ++i) {
        EXPECT(h.dev->inject_frame(eth_frame(64, static_cast<uint8_t>(i))));
    }
    EXPECT_EQ(h.dev->queued_rx(), VirtioNetDevice::kMaxQueuedRx);
    EXPECT(!h.dev->inject_frame(eth_frame(64, 0xee))); // bounded ingress queue
    EXPECT_EQ(h.dev->queued_rx(), VirtioNetDevice::kMaxQueuedRx);

    // First frame out is the first injected (FIFO).
    h.post_rx(12 + 64);
    std::vector<uint8_t> received;
    EXPECT(h.guest_receive(12 + 64, received));
    EXPECT(received == eth_frame(64, 0));

    // Reset drops queued frames but keeps the endpoint attached.
    h.driver->write32(mmio::kStatus, 0);
    EXPECT_EQ(h.dev->queued_rx(), size_t(0));
    EXPECT(h.dev->endpoint() == &ep);
    h.reinit();
    EXPECT(h.tx_frame(eth_frame(60, 5)));
    EXPECT_EQ(ep.tx.size(), size_t(1));
    ep.pending_rx.push_back(eth_frame(64, 0x77));
    h.post_rx(12 + 64);
    EXPECT(h.guest_receive(12 + 64, received));
    EXPECT(received == eth_frame(64, 0x77));
}

TEST(net_rx_malformed_chains_fail_device) {
    // RX buffer too small for the queued frame.
    {
        NetHarness h;
        EXPECT(h.dev->inject_frame(eth_frame(60, 1)));
        h.driver->post(0, {TestDriver::ChainBuffer::out(12 + 14)}); // frame needs 12+60
        EXPECT(h.dev->needs_reset());
        EXPECT(h.driver->take_used(0).empty());
    }
    // RX chain with a readable part (device-writable only).
    {
        NetHarness h;
        h.driver->post(0, {TestDriver::ChainBuffer::in(std::vector<uint8_t>(4, 0)),
                           TestDriver::ChainBuffer::out(12 + 64)});
        EXPECT(h.dev->needs_reset());
    }
    // RX buffer shorter than virtio header + minimum Ethernet frame.
    {
        NetHarness h;
        h.driver->post(0, {TestDriver::ChainBuffer::out(12 + 13)});
        EXPECT(h.dev->needs_reset());
    }
    // Fault recovery: reset + re-init + normal delivery.
    {
        NetHarness h;
        h.driver->post(0, {TestDriver::ChainBuffer::out(12 + 13)});
        EXPECT(h.dev->needs_reset());
        h.driver->write32(mmio::kStatus, 0);
        h.reinit();
        const std::vector<uint8_t> frame = eth_frame(64, 8);
        EXPECT(h.dev->inject_frame(frame));
        h.post_rx(12 + 64);
        std::vector<uint8_t> received;
        EXPECT(h.guest_receive(12 + 64, received));
        EXPECT(received == frame);
    }
}
