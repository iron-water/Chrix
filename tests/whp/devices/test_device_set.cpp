// SPDX-License-Identifier: GPL-2.0-or-later
// DeviceSet: fixed slot layout (0=block, 1=vsock, 2=net), MMIO window/GSI map
// and level IRQ sink, matching the WHP Linux VMM adapter contract.
#include "test_support.h"

#include <utility>
#include <vector>

using namespace chrix::whp::devices;
using namespace chrix::whp::tests;

namespace {

struct SilentVsockEndpoint final : VsockEndpoint {};

struct CaptureNetEndpoint final : NetEndpoint {
    std::vector<std::vector<uint8_t>> tx;
    bool transmit(std::span<const uint8_t> frame) override {
        tx.emplace_back(frame.begin(), frame.end());
        return true;
    }
};

} // namespace

TEST(device_set_layout_attach_and_rejected_accesses) {
    FlatMemory mem(1u << 20);
    Dma dma(&mem, {});
    VirtioBlockDevice blk(dma, BlockDisk(2048));
    VirtioVsockDevice vsock(dma, 3);
    VirtioNetDevice net(dma);

    DeviceSet set;
    EXPECT_EQ(set.count(), 0u);
    EXPECT_EQ(DeviceSet::slot_base(0), 0xFEB00000ull);
    EXPECT_EQ(DeviceSet::slot_base(1), 0xFEB01000ull);
    EXPECT_EQ(DeviceSet::slot_base(2), 0xFEB02000ull);
    EXPECT_EQ(DeviceSet::slot_base(7), 0xFEB07000ull);
    EXPECT_EQ(DeviceSet::slot_gsi(0), 5u);
    EXPECT_EQ(DeviceSet::slot_gsi(2), 7u);
    EXPECT_EQ(DeviceSet::slot_gsi(7), 12u);
    EXPECT_EQ(kDeviceSlotCount, 8u);

    uint32_t value = 0xdeadbeef;
    EXPECT(!set.mmio_read(0, 0, 4, value)); // empty slot
    EXPECT(!set.mmio_write(0, mmio::kStatus, 4, 0));
    EXPECT(!set.read(0xFEB00000ull, 4, value));
    EXPECT(set.slots().empty());

    std::vector<std::pair<uint32_t, bool>> irqs;
    set.set_irq([&](uint32_t gsi, bool level) { irqs.emplace_back(gsi, level); });

    EXPECT(set.attach_block(blk));
    EXPECT(set.attach_vsock(vsock));
    EXPECT(set.attach_net(net));
    EXPECT_EQ(set.count(), 3u);
    EXPECT(!set.attach_block(blk));                    // slot already occupied
    EXPECT(!set.attach(kDeviceSlotCount, net));        // slot out of range
    EXPECT(set.attach(7, blk));                        // slot 7 is free
    EXPECT_EQ(set.count(), 4u);
    EXPECT(set.present(0));
    EXPECT(set.present(1));
    EXPECT(set.present(2));
    EXPECT(set.present(7));
    EXPECT(!set.present(3));
    EXPECT(set.device(1) == &vsock);
    EXPECT(set.device(3) == nullptr);
    EXPECT(set.device(99) == nullptr);

    const std::vector<DeviceSlotInfo> slots = set.slots();
    EXPECT_EQ(slots.size(), size_t(4));
    EXPECT_EQ(slots[0].slot, 0u);
    EXPECT_EQ(slots[0].base, 0xFEB00000ull);
    EXPECT_EQ(slots[0].gsi, 5u);
    EXPECT(slots[0].device == &blk);
    EXPECT_EQ(slots[1].slot, 1u);
    EXPECT_EQ(slots[1].gsi, 6u);
    EXPECT(slots[1].device == &vsock);
    EXPECT_EQ(slots[2].slot, 2u);
    EXPECT_EQ(slots[2].base, 0xFEB02000ull);
    EXPECT(slots[2].device == &net);
    EXPECT_EQ(slots[3].slot, 7u);
    EXPECT_EQ(slots[3].gsi, 12u);

    // Identification and config registers by slot.
    EXPECT(set.mmio_read(0, mmio::kMagic, 4, value));
    EXPECT_EQ(value, mmio::kMagicValue);
    EXPECT(set.mmio_read(1, mmio::kDeviceId, 4, value));
    EXPECT_EQ(value, 19u);
    EXPECT(set.mmio_read(2, mmio::kDeviceId, 4, value));
    EXPECT_EQ(value, 1u);
    EXPECT(set.mmio_read(1, mmio::kConfig, 4, value));
    EXPECT_EQ(value, 3u);
    EXPECT(set.mmio_read(0, mmio::kConfig, 4, value));
    EXPECT_EQ(value, 4u); // 2048 bytes = 4 sectors

    // Guest-physical addressing with the default 0xFEB00000 + 0x1000*slot map.
    EXPECT(set.read(0xFEB00000ull + mmio::kMagic, 4, value));
    EXPECT_EQ(value, mmio::kMagicValue);
    EXPECT(set.read(0xFEB01000ull + mmio::kVersion, 4, value));
    EXPECT_EQ(value, 2u);
    EXPECT(set.read(0xFEB02000ull + mmio::kDeviceId, 4, value));
    EXPECT_EQ(value, 1u);

    // Rejections do not disturb any device.  Slot 3 is empty; widths other
    // than 1/2/4 and accesses outside a 4 KiB window are rejected by DeviceSet.
    EXPECT(!set.mmio_read(3, 0, 4, value));                    // empty slot
    EXPECT(!set.mmio_write(3, mmio::kStatus, 4, 0));           // empty slot
    EXPECT(!set.mmio_write(3, 0, 2, 0));                       // empty slot
    EXPECT(!set.mmio_read(0, 0, 3, value));                    // unsupported width
    EXPECT(!set.mmio_read(0, 0, 8, value));
    EXPECT(!set.mmio_write(0, 0, 8, 0));
    EXPECT(!set.mmio_read(0, mmio::kWindowSize - 2, 4, value)); // crosses window end
    EXPECT(!set.mmio_read(0, mmio::kWindowSize, 4, value));
    EXPECT(!set.mmio_write(0, mmio::kWindowSize, 4, 0));
    EXPECT(!set.read(0xFEB00000ull - 4, 4, value));
    EXPECT(!set.read(0xFEB00000ull + kDeviceSlotCount * kDeviceMmioStride, 4, value));
    EXPECT(!set.write(0xFEB00ff0ull, 8, 0));
    EXPECT(!blk.needs_reset());
    EXPECT(!vsock.needs_reset());
    EXPECT(!net.needs_reset());
    EXPECT(irqs.empty());
}

TEST(device_set_drives_block_vsock_net_with_level_irqs) {
    FlatMemory mem(1u << 20);
    Dma dma(&mem, {});
    VirtioBlockDevice blk(dma, BlockDisk(2048));
    VirtioVsockDevice vsock(dma, 3);
    VirtioNetDevice net(dma);

    DeviceSet set;
    std::vector<std::pair<uint32_t, bool>> irqs;
    set.set_irq([&](uint32_t gsi, bool level) { irqs.emplace_back(gsi, level); });
    EXPECT(set.attach_block(blk));
    EXPECT(set.attach_vsock(vsock));
    EXPECT(set.attach_net(net));

    // --- slot 0: block read ------------------------------------------------
    TestDriver blk_driver(mem, set, kSlotBlock, blk);
    blk_driver.initialize(1, 16);
    EXPECT(blk.configured());
    {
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
    }
    EXPECT_EQ(irqs.size(), size_t(1));
    EXPECT_EQ(irqs[0].first, 5u);
    EXPECT(irqs[0].second);
    EXPECT(set.mmio_write(kSlotBlock, mmio::kInterruptAck, 4, kInterruptUsedBuffer));
    EXPECT_EQ(irqs.size(), size_t(2));
    EXPECT_EQ(irqs[1].first, 5u);
    EXPECT(!irqs[1].second);

    // --- slot 1: vsock request/response ------------------------------------
    SilentVsockEndpoint endpoint;
    vsock.listen(4040, &endpoint);
    TestDriver vsock_driver(mem, set, kSlotVsock, vsock);
    vsock_driver.set_next_free(0x40000);
    vsock_driver.initialize(3, 16);
    EXPECT(vsock.configured());
    {
        std::vector<uint8_t> request =
            make_vsock_packet(3, 2, 5555, 4040, VirtioVsockDevice::kOpRequest, 1, {},
                              VirtioVsockDevice::kWindow, 0);
        vsock_driver.post(1, {TestDriver::ChainBuffer::in(std::move(request))});
        auto used = vsock_driver.take_used(1);
        EXPECT_EQ(used.size(), size_t(1));
        EXPECT_EQ(used[0].len, 0u);
        EXPECT_EQ(vsock.flow_count(), size_t(1));
        TestDriver::Posted rx = vsock_driver.post(0, {TestDriver::ChainBuffer::out(44 + 8)});
        used = vsock_driver.take_used(0);
        EXPECT_EQ(used.size(), size_t(1));
        EXPECT_EQ(used[0].len, 44u);
        const VsockHeader header = parse_vsock_header(vsock_driver.raw(rx.gpa[0]));
        EXPECT_EQ(header.op, VirtioVsockDevice::kOpResponse);
    }
    EXPECT_EQ(irqs.size(), size_t(3));
    EXPECT_EQ(irqs[2].first, 6u);
    EXPECT(irqs[2].second);
    EXPECT(set.mmio_write(kSlotVsock, mmio::kInterruptAck, 4, kInterruptUsedBuffer));
    EXPECT_EQ(irqs.size(), size_t(4));
    EXPECT(!irqs[3].second);

    // Level semantics: two pending bits keep the line high until both are ACKed.
    vsock.set_guest_cid(7);
    EXPECT_EQ(irqs.size(), size_t(5));
    EXPECT_EQ(irqs[4].first, 6u);
    EXPECT(irqs[4].second);
    uint32_t status = 0;
    EXPECT(set.mmio_read(kSlotVsock, mmio::kInterruptStatus, 4, status));
    EXPECT_EQ(status, uint32_t(kInterruptConfigChange));
    EXPECT(set.mmio_write(kSlotVsock, mmio::kInterruptAck, 4, kInterruptConfigChange));
    EXPECT_EQ(irqs.size(), size_t(6));
    EXPECT(!irqs[5].second);

    // --- slot 2: net RX then TX -------------------------------------------
    CaptureNetEndpoint net_endpoint;
    TestDriver net_driver(mem, set, kSlotNet, net);
    net_driver.set_next_free(0x80000);
    net_driver.initialize(2, 16);
    EXPECT(net.configured());
    const std::vector<uint8_t> frame(60, 0x6b);
    TestDriver::Posted rxbuf = net_driver.post(0, {TestDriver::ChainBuffer::out(12 + 64)});
    EXPECT(net.inject_frame(frame));
    auto net_used = net_driver.take_used(0);
    EXPECT_EQ(net_used.size(), size_t(1));
    EXPECT_EQ(net_used[0].len, 72u);
    EXPECT_EQ(std::memcmp(net_driver.raw(rxbuf.gpa[0]) + 12, frame.data(), frame.size()), 0);
    EXPECT_EQ(irqs.size(), size_t(7));
    EXPECT_EQ(irqs[6].first, 7u);
    EXPECT(irqs[6].second);
    EXPECT(set.mmio_write(kSlotNet, mmio::kInterruptAck, 4, kInterruptUsedBuffer));
    EXPECT_EQ(irqs.size(), size_t(8));
    EXPECT(!irqs[7].second);

    // Endpoint attached later: pending TX is delivered by DeviceSet::pump().
    {
        std::vector<uint8_t> buf(12 + frame.size(), 0);
        std::memcpy(buf.data() + 12, frame.data(), frame.size());
        net_driver.post(1, {TestDriver::ChainBuffer::in(buf)});
        EXPECT(net_driver.take_used(1).empty()); // no endpoint yet: stays pending
        net.set_endpoint(&net_endpoint);
        set.pump();
        net_used = net_driver.take_used(1);
        EXPECT_EQ(net_used.size(), size_t(1));
        EXPECT_EQ(net_used[0].len, 0u);
        EXPECT_EQ(net_endpoint.tx.size(), size_t(1));
        EXPECT(net_endpoint.tx[0] == frame);
    }
    EXPECT_EQ(irqs.size(), size_t(9));
    EXPECT_EQ(irqs[8].first, 7u);
    EXPECT(irqs[8].second);
    EXPECT(set.mmio_write(kSlotNet, mmio::kInterruptAck, 4, kInterruptUsedBuffer));

    // Reset the block device through the slot registers and reuse it.
    EXPECT(set.mmio_write(kSlotBlock, mmio::kStatus, 4, 0));
    EXPECT(!blk.configured());
    blk_driver.reinitialize(1, 16);
    EXPECT(blk.configured());
    {
        std::vector<uint8_t> header(16, 0);
        store_le32(header.data(), 0);
        store_le64(header.data() + 8, 1);
        TestDriver::Posted read = blk_driver.post(
            0, {TestDriver::ChainBuffer::in(header), TestDriver::ChainBuffer::out(512),
                TestDriver::ChainBuffer::out(1)});
        auto used = blk_driver.take_used(0);
        EXPECT_EQ(used.size(), size_t(1));
        EXPECT_EQ(used[0].len, 513u);
        EXPECT_EQ(blk_driver.raw(read.gpa[2])[0], 0u);
    }
    EXPECT(!blk.needs_reset());
    EXPECT(!vsock.needs_reset());
    EXPECT(!net.needs_reset());
}
