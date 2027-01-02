// SPDX-License-Identifier: GPL-2.0-or-later
// Joint integration: block + vsock + net on one VirtioMmioBus, sharing a
// checked Dma whose OnWrite hook feeds incremental dirty tracking.  The vsock
// control channel serves a guest request by reading the device's private disk,
// mirroring how the direct-boot Linux guest agent reaches host services.
#include "test_support.h"

#include <map>
#include <vector>

using namespace chrix::whp::devices;
using namespace chrix::whp::tests;

namespace {

struct CaptureNetEndpoint final : NetEndpoint {
    std::vector<std::vector<uint8_t>> tx;
    bool transmit(std::span<const uint8_t> frame) override {
        tx.emplace_back(frame.begin(), frame.end());
        return true;
    }
};

std::vector<uint8_t> vsock_request(uint32_t guest_port, uint32_t host_port) {
    return make_vsock_packet(3, 2, guest_port, host_port, VirtioVsockDevice::kOpRequest, 1, {},
                             VirtioVsockDevice::kWindow, 0);
}
std::vector<uint8_t> vsock_rw(uint32_t guest_port, uint32_t host_port,
                              const std::vector<uint8_t>& payload) {
    return make_vsock_packet(3, 2, guest_port, host_port, VirtioVsockDevice::kOpRw, 1, payload,
                             VirtioVsockDevice::kWindow, 0);
}

} // namespace

TEST(integration_three_devices_share_bus_and_dma_hook) {
    FlatMemory mem(2u << 20);
    std::vector<std::pair<uint64_t, uint64_t>> dirty;
    Dma dma(&mem, [&](uint64_t gpa, uint64_t len) { dirty.emplace_back(gpa, len); });

    std::vector<uint8_t> image(1024);
    for (size_t i = 0; i < image.size(); ++i)
        image[i] = static_cast<uint8_t>(i * 13 + 1);

    VirtioBlockDevice blk(dma, BlockDisk::from_image(image));
    VirtioVsockDevice vsock(dma, 3);
    VirtioNetDevice net(dma);

    VirtioMmioBus bus;
    std::vector<std::pair<uint32_t, bool>> irqs;
    std::map<uint32_t, bool> line;
    bus.set_irq_handler([&](uint32_t gsi, bool asserted) {
        irqs.emplace_back(gsi, asserted);
        line[gsi] = asserted;
    });

    const uint64_t base_blk = 0x20000000ull;
    const uint64_t base_vsock = 0x20001000ull;
    const uint64_t base_net = 0x20002000ull;
    const uint32_t gsi_blk = 5, gsi_vsock = 6, gsi_net = 7;
    EXPECT(bus.attach(base_blk, gsi_blk, blk));
    EXPECT(bus.attach(base_vsock, gsi_vsock, vsock));
    EXPECT(bus.attach(base_net, gsi_net, net));

    // Three independent guest drivers sharing the same FlatMemory but with
    // disjoint bump regions (separate "machines" would use separate RAM).
    TestDriver blk_driver(mem, bus, base_blk, blk);
    blk_driver.initialize(1, 16);
    TestDriver vsock_driver(mem, bus, base_vsock, vsock);
    vsock_driver.set_next_free(0x40000);
    vsock_driver.initialize(3, 16);
    TestDriver net_driver(mem, bus, base_net, net);
    net_driver.set_next_free(0x80000);
    net_driver.initialize(2, 16);
    EXPECT(blk.configured());
    EXPECT(vsock.configured());
    EXPECT(net.configured());

    auto ack = [&](uint64_t base, uint32_t gsi, uint32_t bits) {
        EXPECT(line[gsi]);
        EXPECT(bus.write(base + mmio::kInterruptAck, 4, bits));
        EXPECT(!line[gsi]);
    };

    // ---- vsock control channel: guest connects to port 4040 --------------
    VsockMessageChannel channel(vsock, 4040);
    channel.set_handler([&](std::span<const uint8_t> request) {
        if (request.size() == 5 && std::memcmp(request.data(), "READ0", 5) == 0) {
            std::vector<uint8_t> out(512);
            if (!blk.disk().read(0, out.data(), out.size())) return std::vector<uint8_t>{};
            return out;
        }
        return std::vector<uint8_t>(request.begin(), request.end());
    });
    vsock.listen(4040, &channel);

    auto vsock_tx = [&](std::vector<uint8_t> packet) {
        vsock_driver.post(1, {TestDriver::ChainBuffer::in(std::move(packet))});
        auto used = vsock_driver.take_used(1);
        EXPECT_EQ(used.size(), size_t(1));
        EXPECT_EQ(used.empty() ? 1u : used[0].len, 0u);
    };
    auto vsock_rx = [&](uint32_t total, VsockHeader& header, std::vector<uint8_t>& payload) {
        TestDriver::Posted posted = vsock_driver.post(0, {TestDriver::ChainBuffer::out(total)});
        auto used = vsock_driver.take_used(0);
        if (used.empty()) return uint32_t(0);
        const uint32_t len = used[0].len;
        if (len < 44) return uint32_t(0);
        const std::vector<uint8_t> raw = vsock_driver.guest_bytes(posted.gpa[0], len);
        header = parse_vsock_header(raw.data());
        payload.assign(raw.begin() + 44, raw.end());
        return len;
    };

    vsock_tx(vsock_request(5555, 4040));
    VsockHeader header;
    std::vector<uint8_t> payload;
    EXPECT_EQ(vsock_rx(44 + 8, header, payload), 44u);
    EXPECT_EQ(header.op, VirtioVsockDevice::kOpResponse);
    ack(base_vsock, gsi_vsock, kInterruptUsedBuffer);

    // Guest asks the control channel to read the first disk sector.
    std::vector<uint8_t> framed(4 + 5);
    store_le32(framed.data(), 5);
    std::memcpy(framed.data() + 4, "READ0", 5);
    vsock_tx(vsock_rw(5555, 4040, framed));
    EXPECT_EQ(channel.requests(), uint64_t(1));

    const uint32_t reply_len = vsock_rx(44 + 1024, header, payload);
    EXPECT_EQ(reply_len, 44u + 516u);
    EXPECT_EQ(header.op, VirtioVsockDevice::kOpRw);
    EXPECT_EQ(header.len, 516u);
    EXPECT_EQ(load_le32(payload.data()), 512u);
    EXPECT_EQ(std::memcmp(payload.data() + 4, image.data(), 512), 0);
    {
        bool saw_reply_write = false;
        for (const auto& w : dirty)
            if (w.second == 44 + 516) saw_reply_write = true; // header + payload store
        EXPECT(saw_reply_write);
    }
    ack(base_vsock, gsi_vsock, kInterruptUsedBuffer);

    // ---- block device: guest reads sector 1 through the same bus ---------
    {
        std::vector<uint8_t> req(16, 0);
        store_le32(req.data(), 0); // VIRTIO_BLK_T_IN
        store_le64(req.data() + 8, 1);
        TestDriver::Posted read = blk_driver.post(
            0, {TestDriver::ChainBuffer::in(req), TestDriver::ChainBuffer::out(512),
                TestDriver::ChainBuffer::out(1)});
        auto used = blk_driver.take_used(0);
        EXPECT_EQ(used.size(), size_t(1));
        EXPECT_EQ(used[0].len, 513u);
        EXPECT_EQ(blk_driver.raw(read.gpa[2])[0], 0u);
        EXPECT_EQ(std::memcmp(blk_driver.raw(read.gpa[1]), image.data() + 512, 512), 0);
        bool saw_block_write = false;
        for (const auto& w : dirty)
            if (w.first == read.gpa[1] && w.second == 512) saw_block_write = true;
        EXPECT(saw_block_write);
    }
    ack(base_blk, gsi_blk, kInterruptUsedBuffer);

    // ---- net: host frame injected into the guest -------------------------
    CaptureNetEndpoint endpoint;
    net.set_endpoint(&endpoint);
    const std::vector<uint8_t> frame(60, 0x5a);
    TestDriver::Posted rxbuf = net_driver.post(0, {TestDriver::ChainBuffer::out(12 + 64)});
    EXPECT(net.inject_frame(frame));
    auto used = net_driver.take_used(0);
    EXPECT_EQ(used.size(), size_t(1));
    EXPECT_EQ(used[0].len, 72u);
    EXPECT_EQ(std::memcmp(net_driver.raw(rxbuf.gpa[0]), std::vector<uint8_t>(12, 0).data(), 12), 0);
    EXPECT_EQ(std::memcmp(net_driver.raw(rxbuf.gpa[0] + 12), frame.data(), frame.size()), 0);
    {
        bool saw_net_write = false;
        for (const auto& w : dirty)
            if (w.first == rxbuf.gpa[0] && w.second == 72) saw_net_write = true;
        EXPECT(saw_net_write);
    }
    ack(base_net, gsi_net, kInterruptUsedBuffer);

    // Guest transmits a frame; the endpoint receives it.
    {
        std::vector<uint8_t> buf(12 + frame.size(), 0);
        std::memcpy(buf.data() + 12, frame.data(), frame.size());
        net_driver.post(1, {TestDriver::ChainBuffer::in(buf)});
        auto tx_used = net_driver.take_used(1);
        EXPECT_EQ(tx_used.size(), size_t(1));
        EXPECT_EQ(tx_used.empty() ? 1u : tx_used[0].len, 0u);
        EXPECT_EQ(endpoint.tx.size(), size_t(1));
        EXPECT(endpoint.tx[0] == frame);
    }
    ack(base_net, gsi_net, kInterruptUsedBuffer);

    // ---- reset the vsock device through the bus; guest reconnects --------
    vsock.set_guest_cid(3);
    if (line[gsi_vsock]) ack(base_vsock, gsi_vsock, 0xffffffffu);
    EXPECT(bus.write(base_vsock + mmio::kStatus, 4, 0));
    EXPECT_EQ(vsock.flow_count(), size_t(0));
    EXPECT_EQ(channel.open_partials(), size_t(0));
    vsock_driver.reinitialize(3, 16);
    EXPECT(vsock.configured());
    vsock_tx(vsock_request(5556, 4040));
    EXPECT_EQ(vsock_rx(44 + 8, header, payload), 44u);
    EXPECT_EQ(header.op, VirtioVsockDevice::kOpResponse);
    ack(base_vsock, gsi_vsock, kInterruptUsedBuffer);

    // Every device stayed healthy and all three GSIs were observed.
    EXPECT(!blk.needs_reset());
    EXPECT(!vsock.needs_reset());
    EXPECT(!net.needs_reset());
    bool saw_blk = false, saw_vsock = false, saw_net = false;
    for (const auto& irq : irqs) {
        if (irq.first == gsi_blk) saw_blk = true;
        if (irq.first == gsi_vsock) saw_vsock = true;
        if (irq.first == gsi_net) saw_net = true;
    }
    EXPECT(saw_blk);
    EXPECT(saw_vsock);
    EXPECT(saw_net);
    // Not a single hook report escaped guest RAM.
    for (const auto& w : dirty) {
        EXPECT(w.first < mem.size());
        EXPECT(w.second <= mem.size() - w.first);
    }
}
