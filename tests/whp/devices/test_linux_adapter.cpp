// SPDX-License-Identifier: GPL-2.0-or-later
// Mirrors the WHP Linux VMM adapter seam (chrix::whp::linuxvm::MmioDevice /
// IrqLevelFn / flat-RAM GuestMemory) without including native/whp/linux
// headers, so the agreed integration shape is compile-checked on this side:
//   - SlotMmio{read(offset,width)->uint64_t, write(offset,width,uint64_t)}
//   - FlatGuestMemory over one flat RAM block, Dma.on_write ledger
//   - DeviceSet::set_irq(gsi, level) wired to the VMM GSI router
#include "test_support.h"

#include <map>
#include <utility>
#include <vector>

using namespace chrix::whp::devices;
using namespace chrix::whp::tests;

namespace {

// Adapter the Linux VMM writes in native/whp/linux/ over its flat RAM block.
class FlatGuestMemory final : public GuestMemory {
public:
    FlatGuestMemory(uint8_t* base, uint64_t size) : base_(base), size_(size) {}

    bool mapped(uint64_t gpa, uint64_t len, bool write) const noexcept override {
        (void)write;
        return gpa <= size_ && len <= size_ - gpa;
    }
    bool read(uint64_t gpa, void* dst, size_t len) const noexcept override {
        if (!mapped(gpa, len, false)) return false;
        if (len != 0) std::memcpy(dst, base_ + gpa, len);
        return true;
    }
    bool write(uint64_t gpa, const void* src, size_t len) noexcept override {
        if (!mapped(gpa, len, true)) return false;
        if (len != 0) std::memcpy(base_ + gpa, src, len);
        return true;
    }

private:
    uint8_t* base_;
    uint64_t size_;
};

struct IrqRouter {
    std::vector<std::pair<uint32_t, bool>> log;
    std::map<uint32_t, bool> level;
    void set_level(uint32_t gsi, bool asserted) {
        log.emplace_back(gsi, asserted);
        level[gsi] = asserted;
    }
};

// Shape of chrix::whp::linuxvm::MmioDevice.
class SlotMmio {public:
    SlotMmio(DeviceSet& set, uint32_t slot) : set_(set), slot_(slot) {}

    uint64_t read(uint64_t offset, unsigned width) {
        uint32_t value = 0;
        if (!set_.mmio_read(slot_, static_cast<uint32_t>(offset), width, value)) return 0;
        return value;
    }
    void write(uint64_t offset, unsigned width, uint64_t value) {
        set_.mmio_write(slot_, static_cast<uint32_t>(offset), width, static_cast<uint32_t>(value));
    }
    // The VMM MmioBus splits an 8-byte config read into two 4-byte reads.
    uint64_t read64(uint64_t offset) {
        return uint64_t(read(offset, 4)) | (uint64_t(read(offset + 4, 4)) << 32);
    }

private:
    DeviceSet& set_;
    uint32_t slot_;
};

struct SilentVsockEndpoint final : VsockEndpoint {};

} // namespace

TEST(linux_adapter_seam_matches_device_set) {
    FlatMemory mem(1u << 20);
    FlatGuestMemory guest(mem.data(), mem.size());
    std::vector<std::pair<uint64_t, uint64_t>> ledger;
    Dma dma(&guest, [&](uint64_t gpa, uint64_t len) { ledger.emplace_back(gpa, len); });

    // Out-of-range checked accesses fail instead of touching memory.
    uint8_t byte = 0;
    EXPECT(guest.mapped(0, mem.size(), false));
    EXPECT(!guest.mapped(mem.size(), 1, false));
    EXPECT(!guest.mapped(mem.size() - 1, 2, true));
    EXPECT(!guest.read(mem.size(), &byte, 1));
    EXPECT(!guest.write(mem.size(), &byte, 1));
    EXPECT(!dma.write_u32(mem.size() - 2, 1));

    VirtioBlockDevice blk(dma, BlockDisk(4096)); // 8 sectors
    VirtioVsockDevice vsock(dma, 0x1234);
    VirtioNetDevice net(dma);

    DeviceSet set;
    IrqRouter router;
    set.set_irq([&](uint32_t gsi, bool asserted) { router.set_level(gsi, asserted); });
    EXPECT(set.attach_block(blk));
    EXPECT(set.attach_vsock(vsock));
    EXPECT(set.attach_net(net));

    // VMM attaches one MmioDevice per slot at kVirtioMmioBase + 0x1000 * slot.
    SlotMmio mmio_blk(set, kSlotBlock);
    SlotMmio mmio_vsock(set, kSlotVsock);
    SlotMmio mmio_net(set, kSlotNet);
    EXPECT_EQ(DeviceSet::slot_base(kSlotBlock), 0xFEB00000ull);
    EXPECT_EQ(DeviceSet::slot_base(kSlotNet), 0xFEB02000ull);
    EXPECT_EQ(DeviceSet::slot_gsi(kSlotBlock), 5u);
    EXPECT_EQ(DeviceSet::slot_gsi(kSlotNet), 7u);
    EXPECT_EQ(mmio_blk.read(mmio::kMagic, 4), uint64_t(mmio::kMagicValue));
    EXPECT_EQ(mmio_blk.read(mmio::kVersion, 4), 2u);
    EXPECT_EQ(mmio_vsock.read(mmio::kDeviceId, 4), 19u);
    EXPECT_EQ(mmio_net.read(mmio::kDeviceId, 4), 1u);

    // 8-byte config reads arrive as two aligned 4-byte reads.
    EXPECT_EQ(mmio_blk.read64(mmio::kConfig), uint64_t(8));        // capacity in sectors
    EXPECT_EQ(mmio_vsock.read64(mmio::kConfig), uint64_t(0x1234)); // guest CID
    EXPECT_EQ(mmio_blk.read(mmio::kConfig + 8, 4), uint64_t(VirtioBlockDevice::kSizeMax));
    EXPECT_EQ(mmio_net.read(mmio::kConfig, 4), 0x00000002ull); // MAC bytes 0..3
    EXPECT_EQ(mmio_net.read(mmio::kConfig + 4, 2), 0x0100ull); // MAC bytes 4..5

    // An illegal register access faults only the addressed device.
    EXPECT_EQ(mmio_blk.read(0x002, 4), 0u);
    EXPECT(blk.needs_reset());
    EXPECT(!vsock.needs_reset());
    EXPECT(!net.needs_reset());

    // ---- block slot through the adapter ----------------------------------
    TestDriver blk_driver(mem, set, kSlotBlock, blk);
    blk_driver.initialize(1, 16);
    {
        std::vector<uint8_t> header(16, 0);
        store_le32(header.data(), 0);
        store_le64(header.data() + 8, 0);
        TestDriver::Posted read = blk_driver.post(
            0, {TestDriver::ChainBuffer::in(header), TestDriver::ChainBuffer::out(512),
                TestDriver::ChainBuffer::out(1)});
        auto used = blk_driver.take_used(0);
        EXPECT_EQ(used.size(), size_t(1));
        EXPECT_EQ(used[0].len, 513u);
        EXPECT_EQ(blk_driver.raw(read.gpa[2])[0], 0u);
    }
    EXPECT(router.level[5]);
    EXPECT(!router.log.empty());
    EXPECT_EQ(router.log.back().first, 5u);
    EXPECT(router.log.back().second);
    // Guest ACKs through the adapter write path; the level drops.
    mmio_blk.write(mmio::kInterruptAck, 4, kInterruptUsedBuffer);
    EXPECT(!router.level[5]);
    EXPECT_EQ(router.log.back().first, 5u);
    EXPECT(!router.log.back().second);
    EXPECT(!ledger.empty()); // Dma.on_write ledger observed host writes

    // ---- vsock slot through the adapter ----------------------------------
    SilentVsockEndpoint endpoint;
    vsock.listen(4040, &endpoint);
    TestDriver vsock_driver(mem, set, kSlotVsock, vsock);
    vsock_driver.set_next_free(0x40000);
    vsock_driver.initialize(3, 16);
    {
        std::vector<uint8_t> request =
            make_vsock_packet(0x1234, 2, 5555, 4040, VirtioVsockDevice::kOpRequest, 1, {},
                              VirtioVsockDevice::kWindow, 0);
        vsock_driver.post(1, {TestDriver::ChainBuffer::in(std::move(request))});
        auto used = vsock_driver.take_used(1);
        EXPECT_EQ(used.size(), size_t(1));
        TestDriver::Posted rx = vsock_driver.post(0, {TestDriver::ChainBuffer::out(44 + 8)});
        used = vsock_driver.take_used(0);
        EXPECT_EQ(used.size(), size_t(1));
        EXPECT_EQ(used[0].len, 44u);
        EXPECT_EQ(parse_vsock_header(vsock_driver.raw(rx.gpa[0])).op,
                  VirtioVsockDevice::kOpResponse);
    }
    EXPECT(router.level[6]);
    mmio_vsock.write(mmio::kInterruptAck, 4, kInterruptUsedBuffer);
    EXPECT(!router.level[6]);

    // ---- net slot through the adapter ------------------------------------
    TestDriver net_driver(mem, set, kSlotNet, net);
    net_driver.set_next_free(0x80000);
    net_driver.initialize(2, 16);
    const std::vector<uint8_t> frame(64, 0x44);
    net_driver.post(0, {TestDriver::ChainBuffer::out(12 + 64)});
    EXPECT(net.inject_frame(frame));
    auto net_used = net_driver.take_used(0);
    EXPECT_EQ(net_used.size(), size_t(1));
    EXPECT_EQ(net_used[0].len, 76u);
    EXPECT(router.level[7]);
    mmio_net.write(mmio::kInterruptAck, 4, kInterruptUsedBuffer);
    EXPECT(!router.level[7]);

    // Slot-level reset through the adapter, then reuse the block device.
    mmio_blk.write(mmio::kStatus, 4, 0);
    EXPECT(!blk.configured());
    blk_driver.reinitialize(1, 16);
    {
        std::vector<uint8_t> header(16, 0);
        store_le32(header.data(), 0);
        store_le64(header.data() + 8, 0);
        blk_driver.post(0, {TestDriver::ChainBuffer::in(header),
                            TestDriver::ChainBuffer::out(512), TestDriver::ChainBuffer::out(1)});
        auto used = blk_driver.take_used(0);
        EXPECT_EQ(used.size(), size_t(1));
        EXPECT_EQ(used[0].len, 513u);
    }
    EXPECT(!blk.needs_reset());
    EXPECT(!vsock.needs_reset());
    EXPECT(!net.needs_reset());
}


// Optional real-seam 对拍: when the WHP Linux VMM seam header is available
// (same tree after merge, or -LinuxSeamDir pointing at another tree), compile
// against the real chrix::whp::linuxvm::MmioDevice / MmioBus and exercise the
// slot adapter, 8-byte split accesses and level IRQs through it.
#if defined(CHRIX_HAVE_LINUX_SEAM)
#include <mmio_bus.h>
#elif __has_include("../../../native/whp/linux/mmio_bus.h")
#include "../../../native/whp/linux/mmio_bus.h"
#define CHRIX_HAVE_LINUX_SEAM 1
#endif

#ifdef CHRIX_HAVE_LINUX_SEAM
namespace {

class SeamSlotMmio final : public chrix::whp::linuxvm::MmioDevice {
public:
    SeamSlotMmio(DeviceSet& set, uint32_t slot) : set_(set), slot_(slot) {}

    uint64_t read(uint64_t offset, unsigned width) override {
        uint32_t value = 0;
        return set_.mmio_read(slot_, static_cast<uint32_t>(offset), width, value) ? value : 0;
    }
    void write(uint64_t offset, unsigned width, uint64_t value) override {
        set_.mmio_write(slot_, static_cast<uint32_t>(offset), width, static_cast<uint32_t>(value));
    }

private:
    DeviceSet& set_;
    uint32_t slot_;
};

} // namespace

TEST(linux_seam_header_mmio_bus_roundtrip) {
    using namespace chrix::whp::linuxvm;
    static_assert(kVirtioMmioBase == kDeviceMmioBase, "seam base mismatch");
    static_assert(kVirtioMmioStride == kDeviceMmioStride, "seam stride mismatch");
    static_assert(kVirtioMmioSlots == kDeviceSlotCount, "seam slots mismatch");
    static_assert(kVirtioMmioGsiBase == kDeviceFirstGsi, "seam GSI base mismatch");

    FlatMemory mem(1u << 20);
    Dma dma(&mem, {});
    VirtioBlockDevice blk(dma, BlockDisk(4096));
    VirtioVsockDevice vsock(dma, 0x55aa);
    VirtioNetDevice net(dma);

    DeviceSet set;
    std::vector<std::pair<uint32_t, bool>> irqs;
    set.set_irq([&](uint32_t gsi, bool level) { irqs.emplace_back(gsi, level); });
    EXPECT(set.attach_block(blk));
    EXPECT(set.attach_vsock(vsock));
    EXPECT(set.attach_net(net));

    SeamSlotMmio slots[3] = {{set, kSlotBlock}, {set, kSlotVsock}, {set, kSlotNet}};
    MmioBus bus;
    bus.Add(DeviceSet::slot_base(kSlotBlock), 0x1000, &slots[0]);
    bus.Add(DeviceSet::slot_base(kSlotVsock), 0x1000, &slots[1]);
    bus.Add(DeviceSet::slot_base(kSlotNet), 0x1000, &slots[2]);

    uint64_t value = 0;
    EXPECT(bus.Read(kVirtioMmioBase + mmio::kMagic, 4, value));
    EXPECT_EQ(value, uint64_t(mmio::kMagicValue));
    EXPECT(bus.Read(kVirtioMmioBase + kVirtioMmioStride + mmio::kDeviceId, 4, value));
    EXPECT_EQ(value, 19u);
    EXPECT(bus.Read(kVirtioMmioBase + 2 * kVirtioMmioStride + mmio::kDeviceId, 4, value));
    EXPECT_EQ(value, 1u);

    // The real MmioBus splits 8-byte config reads into two 4-byte reads.
    EXPECT(bus.Read(kVirtioMmioBase + mmio::kConfig, 8, value));
    EXPECT_EQ(value, uint64_t(8)); // capacity = 8 sectors
    EXPECT(bus.Read(kVirtioMmioBase + kVirtioMmioStride + mmio::kConfig, 8, value));
    EXPECT_EQ(value, uint64_t(0x55aa)); // guest CID

    // 8-byte register write splits into status=0 (reset) and unused 0x074.
    EXPECT(bus.Write(kVirtioMmioBase + mmio::kStatus, 8, 0));
    EXPECT(!blk.configured());
    EXPECT(!blk.needs_reset());

    // Re-initialise the block device through the real seam bus + DeviceSet.
    TestDriver blk_driver(mem, set, kSlotBlock, blk);
    blk_driver.initialize(1, 16);
    EXPECT(blk.configured());
    std::vector<uint8_t> header(16, 0);
    store_le32(header.data(), 0);
    store_le64(header.data() + 8, 0);
    TestDriver::Posted read = blk_driver.post(
        0, {TestDriver::ChainBuffer::in(header), TestDriver::ChainBuffer::out(512),
            TestDriver::ChainBuffer::out(1)});
    auto used = blk_driver.take_used(0);
    EXPECT_EQ(used.size(), size_t(1));
    EXPECT_EQ(used[0].len, 513u);
    EXPECT_EQ(blk_driver.raw(read.gpa[2])[0], 0u);
    EXPECT_EQ(irqs.size(), size_t(1));
    EXPECT_EQ(irqs[0].first, 5u);
    EXPECT(irqs[0].second);
    // ACK through the real MmioBus write path; the level deasserts.
    EXPECT(bus.Write(kVirtioMmioBase + mmio::kInterruptAck, 4, kInterruptUsedBuffer));
    EXPECT_EQ(irqs.size(), size_t(2));
    EXPECT_EQ(irqs[1].first, 5u);
    EXPECT(!irqs[1].second);

    // Unmapped GPAs and window-straddling 8-byte reads are rejected by the seam.
    EXPECT(!bus.Read(kVirtioMmioBase - 4, 4, value));
    EXPECT(!bus.Read(kVirtioMmioBase + 3 * kVirtioMmioStride, 4, value)); // empty slot 3
    EXPECT(!bus.Read(kVirtioMmioBase + 0xffc, 8, value));
}
#endif
