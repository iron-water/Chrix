// SPDX-License-Identifier: GPL-2.0-or-later
// VirtioMmioBus: window routing, GSI interrupt wiring and multi-device layout.
#include "test_support.h"

#include <utility>
#include <vector>

using namespace chrix::whp::devices;
using namespace chrix::whp::tests;

TEST(bus_routes_windows_and_maps_irqs_to_gsi) {
    FlatMemory mem(1u << 20);
    Dma dma(&mem, {});
    VirtioBlockDevice blk(dma, BlockDisk(1024, false));
    VirtioVsockDevice vsock(dma, 3);
    VirtioNetDevice net(dma);

    VirtioMmioBus bus;
    std::vector<std::pair<uint32_t, bool>> irqs;
    bus.set_irq_handler([&](uint32_t gsi, bool asserted) { irqs.emplace_back(gsi, asserted); });

    const uint64_t b_blk = 0x10000000ull;
    const uint64_t b_vsock = 0x10002000ull;
    const uint64_t b_net = 0x10004000ull;
    const uint32_t g_blk = 16, g_vsock = 17, g_net = 18;

    EXPECT(bus.attach(b_blk, g_blk, blk));
    EXPECT(bus.attach(b_vsock, g_vsock, vsock));
    EXPECT(bus.attach(b_net, g_net, net));
    EXPECT_EQ(bus.regions().size(), size_t(3));
    EXPECT_EQ(bus.regions()[0].base, b_blk);
    EXPECT_EQ(bus.regions()[0].size, uint64_t(mmio::kWindowSize));
    EXPECT_EQ(bus.regions()[0].gsi, g_blk);
    EXPECT(bus.regions()[0].device == &blk);
    EXPECT_EQ(bus.regions()[1].base, b_vsock);
    EXPECT_EQ(bus.regions()[2].gsi, g_net);

    // Overlapping windows are refused and do not steal the existing callback.
    EXPECT(!bus.attach(b_blk + 0x800, 32, vsock));
    EXPECT(!bus.attach(b_vsock, 32, net));
    EXPECT_EQ(bus.regions().size(), size_t(3));

    // Identification registers per slot.
    uint32_t value = 0;
    EXPECT(bus.read(b_blk + mmio::kMagic, 4, value));
    EXPECT_EQ(value, mmio::kMagicValue);
    EXPECT(bus.read(b_blk + mmio::kVersion, 4, value));
    EXPECT_EQ(value, 2u);
    EXPECT(bus.read(b_blk + mmio::kDeviceId, 4, value));
    EXPECT_EQ(value, 2u);
    EXPECT(bus.read(b_vsock + mmio::kDeviceId, 4, value));
    EXPECT_EQ(value, 19u);
    EXPECT(bus.read(b_net + mmio::kDeviceId, 4, value));
    EXPECT_EQ(value, 1u);
    EXPECT(bus.read(b_vsock + mmio::kVendorId, 4, value));
    EXPECT_EQ(value, mmio::kVendorValue);

    // Device config space through the bus.
    EXPECT(bus.read(b_vsock + mmio::kConfig, 4, value));
    EXPECT_EQ(value, 3u);
    EXPECT(bus.read(b_blk + mmio::kConfig, 4, value));
    EXPECT_EQ(value, 2u); // 1024 bytes = 2 sectors

    // Unmapped addresses and accesses straddling the window fail.
    EXPECT(!bus.read(0x0ffff000ull, 4, value));
    EXPECT(!bus.read(b_blk + mmio::kWindowSize, 4, value));
    EXPECT(!bus.read(b_blk + mmio::kWindowSize + 0x10, 4, value));
    EXPECT(!bus.read(b_blk + mmio::kWindowSize - 2, 4, value));
    EXPECT(!bus.write(0x0ffff000ull, 4, 1));
    EXPECT(!bus.write(b_net + mmio::kWindowSize, 4, 1));
    EXPECT(bus.read(b_blk + mmio::kWindowSize - 4, 4, value)); // last config dword answers

    // Drive the block device through the bus (MMIO exits routed by GPA).
    TestDriver blk_driver(mem, bus, b_blk, blk);
    blk_driver.initialize(1, 16);
    EXPECT(blk.configured());
    std::vector<uint8_t> header(16, 0);
    store_le32(header.data(), 0); // VIRTIO_BLK_T_IN
    store_le64(header.data() + 8, 0);
    TestDriver::Posted read = blk_driver.post(
        0, {TestDriver::ChainBuffer::in(header), TestDriver::ChainBuffer::out(512),
            TestDriver::ChainBuffer::out(1)});
    auto used = blk_driver.take_used(0);
    EXPECT_EQ(used.size(), size_t(1));
    EXPECT_EQ(used[0].len, 513u);
    EXPECT_EQ(blk_driver.raw(read.gpa[2])[0], 0u);
    EXPECT_EQ(blk_driver.raw(read.gpa[1])[0], 0u);
    EXPECT_EQ(irqs.size(), size_t(1));
    EXPECT_EQ(irqs[0].first, g_blk);
    EXPECT(irqs[0].second);
    EXPECT(bus.write(b_blk + mmio::kInterruptAck, 4, kInterruptUsedBuffer));
    EXPECT_EQ(irqs.size(), size_t(2));
    EXPECT_EQ(irqs[1].first, g_blk);
    EXPECT(!irqs[1].second);

    // Config change on the vsock device asserts its own GSI.
    vsock.set_guest_cid(9);
    EXPECT_EQ(irqs.size(), size_t(3));
    EXPECT_EQ(irqs[2].first, g_vsock);
    EXPECT(irqs[2].second);
    EXPECT(bus.read(b_vsock + mmio::kConfig, 4, value));
    EXPECT_EQ(value, 9u);
    EXPECT(bus.write(b_vsock + mmio::kInterruptAck, 4, kInterruptConfigChange));
    EXPECT_EQ(irqs.size(), size_t(4));
    EXPECT_EQ(irqs[3].first, g_vsock);
    EXPECT(!irqs[3].second);

    // Net device on its own window; use a separate bump region in FlatMemory.
    TestDriver net_driver(mem, bus, b_net, net);
    net_driver.set_next_free(0x80000);
    net_driver.initialize(2, 16);
    EXPECT(net.configured());
    const std::vector<uint8_t> frame(64, 0x33);
    EXPECT(net.inject_frame(frame));
    net_driver.post(0, {TestDriver::ChainBuffer::out(12 + 64)});
    used = net_driver.take_used(0);
    EXPECT_EQ(used.size(), size_t(1));
    EXPECT_EQ(used[0].len, 76u);
    EXPECT_EQ(irqs.size(), size_t(5));
    EXPECT_EQ(irqs[4].first, g_net);
    EXPECT(irqs[4].second);
    EXPECT(bus.write(b_net + mmio::kInterruptAck, 4, kInterruptUsedBuffer));
    EXPECT_EQ(irqs.size(), size_t(6));
    EXPECT(!irqs[5].second);

    // Reset the block device through the bus and verify it keeps serving.
    EXPECT(bus.write(b_blk + mmio::kStatus, 4, 0));
    EXPECT(!blk.configured());
    blk_driver.reinitialize(1, 16);
    EXPECT(blk.configured());
    TestDriver::Posted again = blk_driver.post(
        0, {TestDriver::ChainBuffer::in(header), TestDriver::ChainBuffer::out(512),
            TestDriver::ChainBuffer::out(1)});
    used = blk_driver.take_used(0);
    EXPECT_EQ(used.size(), size_t(1));
    EXPECT_EQ(used[0].len, 513u);
    EXPECT_EQ(blk_driver.raw(again.gpa[2])[0], 0u);
    EXPECT(!blk.needs_reset());
}
