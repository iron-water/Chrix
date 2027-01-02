// SPDX-License-Identifier: GPL-2.0-or-later
// Host-side tests for the --devices attachment (native/whp/linux/
// attached_devices.*): the native/whp/devices stack driven through the VMM's
// MmioBus windows at 0xFEB00000+slot*0x1000 (GSI 5+slot), over the checked
// GuestMemory/Dma view, with an in-memory private block disk, vsock echo/sink
// endpoints and an offline net loopback.  No WHP partition is needed.
#include "attached_devices.h"
#include "test_support.h"

#include <algorithm>
#include <utility>
#include <vector>

using namespace chrix::whp::devices;
using namespace chrix::whp::linuxvm;
using namespace chrix::whp::tests;

namespace {

constexpr uint64_t kBlockBase = DeviceSet::slot_base(kSlotBlock);  // 0xFEB00000
constexpr uint64_t kVsockBase = DeviceSet::slot_base(kSlotVsock);  // 0xFEB01000
constexpr uint64_t kNetBase = DeviceSet::slot_base(kSlotNet);      // 0xFEB02000

struct IrqLog {
    std::vector<std::pair<uint32_t, bool>> events;
    bool last_level(uint32_t gsi) const {
        for (auto it = events.rbegin(); it != events.rend(); ++it)
            if (it->first == gsi) return it->second;
        return false;
    }
    uint32_t count(uint32_t gsi, bool level) const {
        uint32_t n = 0;
        for (const auto& e : events)
            if (e.first == gsi && e.second == level) ++n;
        return n;
    }
};

std::vector<uint8_t> block_request(uint32_t type, uint64_t sector) {
    std::vector<uint8_t> h(16, 0);
    store_le32(h.data(), type);
    store_le64(h.data() + 8, sector);
    return h;
}

// Guest-side vsock helpers (queue 1 = TX, queue 0 = RX).
void vsock_tx(AttachedDriver& drv, std::vector<uint8_t> packet) {
    drv.post(1, {AttachedDriver::ChainBuffer::in(std::move(packet))});
    auto used = drv.take_used(1);
    EXPECT_EQ(used.size(), size_t(1));
    EXPECT_EQ(used.empty() ? 1u : used[0].len, 0u);
}

uint32_t vsock_rx(AttachedDriver& drv, uint32_t total, VsockHeader& header,
                  std::vector<uint8_t>& payload) {
    AttachedDriver::Posted posted = drv.post(0, {AttachedDriver::ChainBuffer::out(total)});
    auto used = drv.take_used(0);
    if (used.empty()) return 0;
    const uint32_t len = used[0].len;
    if (len < 44) return 0;
    const std::vector<uint8_t> raw = drv.guest_bytes(posted.gpa[0], len);
    header = parse_vsock_header(raw.data());
    payload.assign(raw.begin() + 44, raw.end());
    return len;
}

std::vector<uint8_t> vsock_request(uint32_t guest_port, uint32_t host_port) {
    return make_vsock_packet(3, 2, guest_port, host_port, VirtioVsockDevice::kOpRequest, 1, {},
                             VirtioVsockDevice::kWindow, 0);
}

std::vector<uint8_t> vsock_rw(uint32_t guest_port, uint32_t host_port,
                              const std::vector<uint8_t>& payload) {
    return make_vsock_packet(3, 2, guest_port, host_port, VirtioVsockDevice::kOpRw, 1, payload,
                             VirtioVsockDevice::kWindow, 0);
}

std::vector<uint8_t> pattern_bytes(size_t n, uint8_t seed) {
    std::vector<uint8_t> out(n);
    for (size_t i = 0; i < n; ++i) out[i] = static_cast<uint8_t>((i * 7 + seed) & 0xFF);
    return out;
}

}  // namespace

// ---------------------------------------------------------------------------
// Slot plan / cmdline arguments
// ---------------------------------------------------------------------------
TEST(attached_plan_and_cmdline) {
    AttachedDevices::Config all;
    const std::vector<AttachedDevices::SlotPlan> plan = AttachedDevices::Plan(all);
    EXPECT_EQ(plan.size(), size_t(3));
    if (plan.size() == 3) {
        EXPECT_EQ(plan[0].slot, 0u);
        EXPECT_EQ(plan[0].base, 0xFEB00000ull);
        EXPECT_EQ(plan[0].gsi, 5u);
        EXPECT_EQ(plan[0].device_id, 2u);  // virtio-blk
        EXPECT_EQ(plan[1].slot, 1u);
        EXPECT_EQ(plan[1].base, 0xFEB01000ull);
        EXPECT_EQ(plan[1].gsi, 6u);
        EXPECT_EQ(plan[1].device_id, 19u);  // virtio-vsock
        EXPECT_EQ(plan[2].slot, 2u);
        EXPECT_EQ(plan[2].base, 0xFEB02000ull);
        EXPECT_EQ(plan[2].gsi, 7u);
        EXPECT_EQ(plan[2].device_id, 1u);  // virtio-net
        for (const auto& p : plan) EXPECT_EQ(p.size, 0x1000ull);
    }
    EXPECT_EQ(AttachedDevices::CmdlineArguments(all),
              std::string("virtio_mmio.device=4K@0xfeb00000:5 "
                          "virtio_mmio.device=4K@0xfeb01000:6 "
                          "virtio_mmio.device=4K@0xfeb02000:7"));

    AttachedDevices::Config only_vsock;
    only_vsock.block = false;
    only_vsock.net = false;
    const auto p2 = AttachedDevices::Plan(only_vsock);
    EXPECT_EQ(p2.size(), size_t(1));
    if (!p2.empty()) {
        EXPECT_EQ(p2[0].slot, 1u);
        EXPECT_EQ(p2[0].gsi, 6u);
    }
    EXPECT_EQ(AttachedDevices::CmdlineArguments(only_vsock),
              std::string("virtio_mmio.device=4K@0xfeb01000:6"));

    AttachedDevices::Config none;
    none.block = none.vsock = none.net = false;
    EXPECT(AttachedDevices::Plan(none).empty());
    EXPECT(AttachedDevices::CmdlineArguments(none).empty());
}

// ---------------------------------------------------------------------------
// MmioBus windows, device identity registers and rejected accesses
// ---------------------------------------------------------------------------
TEST(attached_windows_identity_and_noop_when_disabled) {
    FlatMemory mem(4u << 20);
    MmioBus bus;
    EXPECT(bus.Empty());

    // All devices disabled: nothing is attached and the bus stays empty.
    {
        AttachedDevices::Config none;
        none.block = none.vsock = none.net = false;
        AttachedDevices off(mem, none, nullptr);
        EXPECT_EQ(off.AttachTo(bus), 0u);
        EXPECT_EQ(off.Stats().attached, 0u);
        EXPECT(bus.Empty());
        uint64_t v = 0;
        EXPECT(!bus.Read(kBlockBase, 4, v));
        EXPECT(!bus.Write(kBlockBase, 4, 0));
    }

    AttachedDevices::Config cfg;
    IrqLog irqs;
    AttachedDevices attached(mem, cfg, [&](uint32_t gsi, bool level) { irqs.events.emplace_back(gsi, level); });
    EXPECT_EQ(attached.AttachTo(bus), 3u);
    EXPECT(!bus.Empty());

    const uint64_t bases[3] = {kBlockBase, kVsockBase, kNetBase};
    const uint32_t ids[3] = {2u, 19u, 1u};
    for (int i = 0; i < 3; ++i) {
        uint64_t magic = 0, version = 0, device = 0, vendor = 0;
        EXPECT(bus.Read(bases[i] + mmio::kMagic, 4, magic));
        EXPECT(bus.Read(bases[i] + mmio::kVersion, 4, version));
        EXPECT(bus.Read(bases[i] + mmio::kDeviceId, 4, device));
        EXPECT(bus.Read(bases[i] + mmio::kVendorId, 4, vendor));
        EXPECT_EQ(magic, uint64_t(mmio::kMagicValue));
        EXPECT_EQ(version, uint64_t(mmio::kVersionValue));
        EXPECT_EQ(device, uint64_t(ids[i]));
        EXPECT_EQ(vendor, uint64_t(mmio::kVendorValue));
    }

    // Gaps between/after the windows are not claimed by the bus.
    uint64_t v = 0;
    EXPECT(!bus.Read(0xFEB00000ull + 0x4000, 4, v));
    EXPECT(!bus.Read(kBlockBase + 0x1000 - 2, 4, v));  // straddles the window end
    EXPECT(!bus.Write(0xFEB00000ull + 0x3000, 4, 1));

    AttachedStats st = attached.Stats();
    EXPECT(st.block && st.vsock && st.net);
    EXPECT_EQ(st.attached, 3u);
    EXPECT_EQ(st.block_bytes, uint64_t(16) << 20);
    EXPECT_EQ(st.mmio_reads, uint64_t(12));
    EXPECT_EQ(st.mmio_writes, uint64_t(0));
    EXPECT_EQ(st.mmio_rejected, uint64_t(0));
    EXPECT_EQ(st.irq_asserts, uint64_t(0));
    EXPECT_EQ(st.pump_calls, uint64_t(0));
    EXPECT_EQ(st.dma_writes, uint64_t(0));
}

// ---------------------------------------------------------------------------
// In-memory private block disk through a real virtqueue path
// ---------------------------------------------------------------------------
TEST(attached_block_private_memory_disk) {
    FlatMemory mem(4u << 20);
    MmioBus bus;
    AttachedDevices::Config cfg;
    cfg.vsock = false;
    cfg.net = false;
    cfg.block_mib = 1;
    IrqLog irqs;
    AttachedDevices attached(mem, cfg, [&](uint32_t gsi, bool level) { irqs.events.emplace_back(gsi, level); });
    EXPECT_EQ(attached.AttachTo(bus), 1u);
    ASSERT_TRUE(attached.block() != nullptr);
    EXPECT_EQ(attached.block()->disk().capacity_sectors(), uint64_t(2048));
    EXPECT_EQ(attached.block()->disk().size_bytes(), uint64_t(1) << 20);
    // Whole disk starts zeroed and lives only in memory.
    EXPECT(std::all_of(attached.block()->disk().bytes().begin(),
                       attached.block()->disk().bytes().end(),
                       [](uint8_t b) { return b == 0; }));

    AttachedDriver drv(mem, bus, kBlockBase);
    EXPECT(drv.initialize(1, 16));

    // Write a sector: VIRTIO_BLK_T_OUT = 1.
    const std::vector<uint8_t> sector = pattern_bytes(512, 0x31);
    {
        AttachedDriver::Posted posted = drv.post(
            0, {AttachedDriver::ChainBuffer::in(block_request(1, 3)),
                AttachedDriver::ChainBuffer::in(sector), AttachedDriver::ChainBuffer::out(1)});
        auto used = drv.take_used(0);
        EXPECT_EQ(used.size(), size_t(1));
        EXPECT_EQ(used.empty() ? 0u : used[0].len, 1u);
        EXPECT_EQ(drv.raw(posted.gpa[2])[0], 0u);  // VIRTIO_BLK_S_OK
    }
    EXPECT_EQ(irqs.count(5, true), 1u);
    EXPECT(irqs.last_level(5));
    {
        std::vector<uint8_t> disk_sector(512);
        EXPECT(attached.block()->disk().read(3 * 512, disk_sector.data(), 512));
        EXPECT(disk_sector == sector);
    }
    // Acknowledge the used-buffer interrupt: the level line must drop.
    EXPECT(bus.Write(kBlockBase + mmio::kInterruptAck, 4, kInterruptUsedBuffer));
    EXPECT(!irqs.last_level(5));
    EXPECT_EQ(irqs.count(5, false), 1u);

    // Read it back: VIRTIO_BLK_T_IN = 0.
    uint64_t dma_writes_before = attached.Stats().dma_writes;
    uint64_t dma_bytes_before = attached.Stats().dma_write_bytes;
    {
        AttachedDriver::Posted posted = drv.post(
            0, {AttachedDriver::ChainBuffer::in(block_request(0, 3)),
                AttachedDriver::ChainBuffer::out(512), AttachedDriver::ChainBuffer::out(1)});
        auto used = drv.take_used(0);
        EXPECT_EQ(used.size(), size_t(1));
        EXPECT_EQ(used.empty() ? 0u : used[0].len, 513u);
        EXPECT_EQ(drv.raw(posted.gpa[2])[0], 0u);
        EXPECT(drv.guest_bytes(posted.gpa[1], 512) == sector);
    }

    // Out-of-range sector is refused by the device with IOERR (1).
    {
        AttachedDriver::Posted posted = drv.post(
            0, {AttachedDriver::ChainBuffer::in(block_request(0, 2048)),
                AttachedDriver::ChainBuffer::out(512), AttachedDriver::ChainBuffer::out(1)});
        auto used = drv.take_used(0);
        EXPECT_EQ(used.size(), size_t(1));
        EXPECT_EQ(drv.raw(posted.gpa[2])[0], 1u);
    }

    AttachedStats st = attached.Stats();
    EXPECT_EQ(st.blk_writes, uint64_t(1));
    EXPECT_EQ(st.blk_reads, uint64_t(1));  // refused read does not count as a disk read
    EXPECT(st.blk_completions >= 3);
    EXPECT_EQ(st.blk_rejects, uint64_t(0));
    EXPECT(st.dma_writes > dma_writes_before);
    EXPECT(st.dma_write_bytes >= dma_bytes_before + 512);
    EXPECT_EQ(st.mmio_rejected, uint64_t(0));

    // The disk belongs to this device instance; a second attachment is empty.
    {
        AttachedDevices other(mem, cfg, nullptr);
        EXPECT(other.block() != nullptr);
        if (other.block() != nullptr) {
            std::vector<uint8_t> other_sector(512);
            EXPECT(other.block()->disk().read(3 * 512, other_sector.data(), 512));
            EXPECT(std::all_of(other_sector.begin(), other_sector.end(),
                               [](uint8_t b) { return b == 0; }));
        }
    }
}

// ---------------------------------------------------------------------------
// vsock echo (host port 5555) and receive/sink (host port 5556)
// ---------------------------------------------------------------------------
TEST(attached_vsock_echo_and_sink) {
    FlatMemory mem(4u << 20);
    MmioBus bus;
    AttachedDevices::Config cfg;
    cfg.block = false;
    cfg.net = false;
    IrqLog irqs;
    AttachedDevices attached(mem, cfg, [&](uint32_t gsi, bool level) { irqs.events.emplace_back(gsi, level); });
    EXPECT_EQ(attached.AttachTo(bus), 1u);
    ASSERT_TRUE(attached.vsock() != nullptr);

    AttachedDriver drv(mem, bus, kVsockBase);
    EXPECT(drv.initialize(3, 16));

    VsockHeader hdr;
    std::vector<uint8_t> payload;

    // Echo endpoint: connect from guest port 5555 -> host port 5555.
    vsock_tx(drv, vsock_request(5555, 5555));
    EXPECT_EQ(vsock_rx(drv, 44 + 8, hdr, payload), 44u);
    EXPECT_EQ(hdr.op, uint16_t(VirtioVsockDevice::kOpResponse));
    EXPECT(irqs.last_level(6));
    EXPECT(bus.Write(kVsockBase + mmio::kInterruptAck, 4, kInterruptUsedBuffer));
    EXPECT(!irqs.last_level(6));

    const std::vector<uint8_t> echo = {'e', 'c', 'h', 'o', '-', 'o', 'k'};
    vsock_tx(drv, vsock_rw(5555, 5555, echo));
    const uint32_t got = vsock_rx(drv, 44 + 64, hdr, payload);
    EXPECT_EQ(got, 44u + uint32_t(echo.size()));
    EXPECT_EQ(hdr.op, uint16_t(VirtioVsockDevice::kOpRw));
    EXPECT_EQ(hdr.len, uint32_t(echo.size()));
    EXPECT(payload == echo);
    EXPECT(bus.Write(kVsockBase + mmio::kInterruptAck, 4, kInterruptUsedBuffer));

    // Receive/sink endpoint on host port 5556: counts data, sends nothing back.
    vsock_tx(drv, vsock_request(5556, 5556));
    EXPECT_EQ(vsock_rx(drv, 44 + 8, hdr, payload), 44u);
    EXPECT_EQ(hdr.op, uint16_t(VirtioVsockDevice::kOpResponse));
    EXPECT(bus.Write(kVsockBase + mmio::kInterruptAck, 4, kInterruptUsedBuffer));

    const std::vector<uint8_t> sink = {'s', 'i', 'n', 'k', '-', 'd', 'a', 't', 'a'};
    vsock_tx(drv, vsock_rw(5556, 5556, sink));
    // The sink endpoint only receives: it produces no reply bytes for the guest.
    EXPECT_EQ(attached.Stats().vsock_sink_packets, uint64_t(1));
    EXPECT_EQ(attached.Stats().vsock_sink_bytes, uint64_t(sink.size()));
    EXPECT_EQ(attached.Stats().vsock_to_guest, uint64_t(echo.size()));

    // Unlistened host port is denied (RST control packet, denials++).
    const uint64_t denials_before = attached.Stats().vsock_denials;
    vsock_tx(drv, vsock_request(7777, 9999));
    EXPECT_EQ(vsock_rx(drv, 44 + 8, hdr, payload), 44u);
    EXPECT_EQ(hdr.op, uint16_t(VirtioVsockDevice::kOpRst));
    EXPECT_EQ(attached.Stats().vsock_denials, denials_before + 1);

    AttachedStats st = attached.Stats();
    EXPECT_EQ(st.vsock_echo_connects, uint64_t(1));
    EXPECT_EQ(st.vsock_echo_packets, uint64_t(1));
    EXPECT_EQ(st.vsock_echo_bytes, uint64_t(echo.size()));
    EXPECT_EQ(st.vsock_echo_failures, uint64_t(0));
    EXPECT_EQ(st.vsock_sink_connects, uint64_t(1));
    EXPECT_EQ(st.vsock_sink_packets, uint64_t(1));
    EXPECT_EQ(st.vsock_sink_bytes, uint64_t(sink.size()));
    EXPECT_EQ(st.vsock_from_guest, uint64_t(echo.size() + sink.size()));
    EXPECT_EQ(st.vsock_to_guest, uint64_t(echo.size()));
    EXPECT(st.vsock_frames >= 5);
    EXPECT_EQ(st.mmio_rejected, uint64_t(0));
    EXPECT(st.dma_writes > 0);  // RX delivery (control + echo payload) writes guest RAM
    EXPECT(irqs.count(6, true) >= 3);
    EXPECT(irqs.count(6, false) >= 3);
}

// ---------------------------------------------------------------------------
// Offline net loopback: guest TX frame comes back on guest RX, bounded queue
// ---------------------------------------------------------------------------
TEST(attached_net_offline_loopback) {
    FlatMemory mem(4u << 20);
    MmioBus bus;
    AttachedDevices::Config cfg;
    cfg.block = false;
    cfg.vsock = false;
    IrqLog irqs;
    AttachedDevices attached(mem, cfg, [&](uint32_t gsi, bool level) { irqs.events.emplace_back(gsi, level); });
    EXPECT_EQ(attached.AttachTo(bus), 1u);
    ASSERT_TRUE(attached.net() != nullptr);
    EXPECT_EQ(attached.net()->mac(), (std::array<uint8_t, 6>{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}));

    AttachedDriver drv(mem, bus, kNetBase);
    EXPECT(drv.initialize(2, 16));

    std::vector<uint8_t> frame(60, 0);
    for (size_t i = 0; i < frame.size(); ++i) frame[i] = static_cast<uint8_t>(i + 1);
    // Ethernet header: dst = device MAC (self), src = device MAC, ethertype 0x88B5.
    const uint8_t mac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
    std::memcpy(frame.data(), mac, 6);
    std::memcpy(frame.data() + 6, mac, 6);
    frame[12] = 0x88;
    frame[13] = 0xB5;

    // Post an RX buffer without notifying, then transmit on TX.
    AttachedDriver::Posted rxbuf = drv.post(0, {AttachedDriver::ChainBuffer::out(12 + 64)}, false);
    {
        std::vector<uint8_t> txbuf(12 + frame.size(), 0);
        std::memcpy(txbuf.data() + 12, frame.data(), frame.size());
        drv.post(1, {AttachedDriver::ChainBuffer::in(txbuf)});
        auto used = drv.take_used(1);
        EXPECT_EQ(used.size(), size_t(1));
        EXPECT_EQ(used.empty() ? 1u : used[0].len, 0u);
    }
    EXPECT_EQ(attached.Stats().net_tx_frames, uint64_t(1));
    EXPECT_EQ(attached.Stats().net_rx_frames, uint64_t(0));
    EXPECT(irqs.last_level(7));  // TX completion raised GSI 7
    EXPECT_EQ(irqs.count(7, true), 1u);

    // Host pump delivers the queued frame to the posted RX buffer.
    attached.Pump();
    EXPECT_EQ(attached.Stats().pump_calls, uint64_t(1));
    EXPECT_EQ(irqs.count(7, true), 1u);  // line stayed asserted, no new edge
    auto used = drv.take_used(0);
    EXPECT_EQ(used.size(), size_t(1));
    EXPECT_EQ(used.empty() ? 0u : used[0].len, 72u);  // 12-byte vnet header + 60-byte frame
    {
        const std::vector<uint8_t> got = drv.guest_bytes(rxbuf.gpa[0], 72);
        EXPECT(std::all_of(got.begin(), got.begin() + 12, [](uint8_t b) { return b == 0; }));
        EXPECT(std::equal(got.begin() + 12, got.end(), frame.begin()));
        EXPECT(std::equal(got.begin() + 12 + 6, got.begin() + 12 + 12, mac));  // src stayed ours
    }
    EXPECT(irqs.last_level(7));
    EXPECT(bus.Write(kNetBase + mmio::kInterruptAck, 4, kInterruptUsedBuffer));
    EXPECT(!irqs.last_level(7));
    EXPECT_EQ(irqs.count(7, false), 1u);

    AttachedStats st = attached.Stats();
    EXPECT_EQ(st.net_tx_frames, uint64_t(1));
    EXPECT_EQ(st.net_rx_frames, uint64_t(1));
    EXPECT_EQ(st.net_loopback_accepted, uint64_t(1));
    EXPECT_EQ(st.net_loopback_delivered, uint64_t(1));
    EXPECT_EQ(st.net_loopback_dropped, uint64_t(0));

    // Overflow the bounded loopback queue (64 frames) without any RX buffer.
    const uint32_t extra = AttachedDevices::kMaxLoopbackFrames + 6;
    for (uint32_t i = 0; i < extra; ++i) {
        std::vector<uint8_t> txbuf(12 + frame.size(), 0);
        txbuf[12] = static_cast<uint8_t>(i);  // vary the payload
        drv.post(1, {AttachedDriver::ChainBuffer::in(txbuf)});
        auto tx_used = drv.take_used(1);
        EXPECT_EQ(tx_used.size(), size_t(1));
    }
    st = attached.Stats();
    EXPECT_EQ(st.net_tx_frames, uint64_t(1 + extra));
    EXPECT_EQ(st.net_loopback_accepted, uint64_t(1 + AttachedDevices::kMaxLoopbackFrames));
    EXPECT_EQ(st.net_loopback_dropped, uint64_t(6));
    EXPECT_EQ(st.net_rx_frames, uint64_t(1));

    // A new host-pump with a posted RX buffer drains the next looped frame.
    AttachedDriver::Posted rx2 = drv.post(0, {AttachedDriver::ChainBuffer::out(12 + 64)}, false);
    attached.Pump();
    auto used2 = drv.take_used(0);
    EXPECT_EQ(used2.size(), size_t(1));
    EXPECT_EQ(used2.empty() ? 0u : used2[0].len, 72u);
    EXPECT_EQ(drv.raw(rx2.gpa[0])[12], 0u);  // first queued frame (i = 0)
    EXPECT_EQ(attached.Stats().net_loopback_delivered, uint64_t(2));
    EXPECT_EQ(attached.Stats().net_rx_frames, uint64_t(2));
}

// ---------------------------------------------------------------------------
// Stats line format + RamGuestMemory bounds
// ---------------------------------------------------------------------------
TEST(attached_stats_line_and_ram_memory_bounds) {
    FlatMemory mem(1u << 20);
    {
        // RamGuestMemory: checked GPA window over the VMM RAM block.
        std::vector<uint8_t> ram(4096, 0);
        RamGuestMemory view(ram.data(), ram.size());
        EXPECT(view.mapped(0, 4096, true));
        EXPECT(!view.mapped(4096, 1, true));
        EXPECT(!view.mapped(2048, 2049, false));
        EXPECT(!view.mapped(0xFFFFFFFFFFFFF000ull, 0x2000, true));
        const uint8_t src[4] = {1, 2, 3, 4};
        EXPECT(view.write(100, src, 4));
        uint8_t dst[4] = {};
        EXPECT(view.read(100, dst, 4));
        EXPECT(std::equal(dst, dst + 4, src));
        EXPECT(ram[100] == 1 && ram[103] == 4);
        EXPECT(!view.write(4094, src, 4));  // nothing written on out-of-range
        EXPECT(!view.read(4094, dst, 4));
        RamGuestMemory empty(nullptr, 0);
        EXPECT(!empty.mapped(0, 1, false));
        EXPECT(!empty.read(0, dst, 1));
        EXPECT(!empty.write(0, src, 1));
    }

    MmioBus bus;
    AttachedDevices::Config cfg;
    cfg.block_mib = 2;
    AttachedDevices attached(mem, cfg, nullptr);
    EXPECT_EQ(attached.AttachTo(bus), 3u);
    const std::string line = attached.StatsLine();
    EXPECT(line.find('\n') == std::string::npos);
    EXPECT(line.find("attached=3") != std::string::npos);
    EXPECT(line.find("block=1") != std::string::npos);
    EXPECT(line.find("vsock=1") != std::string::npos);
    EXPECT(line.find("net=1") != std::string::npos);
    EXPECT(line.find("block_bytes=2097152") != std::string::npos);
    EXPECT(line.find("mmio_rejected=0") != std::string::npos);
    EXPECT(line.find("blk_reads=0") != std::string::npos);
    EXPECT(line.find("vsock_echo_packets=0") != std::string::npos);
    EXPECT(line.find("net_loopback_dropped=0") != std::string::npos);
    EXPECT(attached.Stats().attached == 3);
}

int main(int argc, char** argv) {
    std::string filter;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--filter" && i + 1 < argc) filter = argv[++i];
        else if (filter.empty()) filter = arg;
    }
    int ran = 0;
    int failed_tests = 0;
    for (const chrix::whp::tests::TestEntry& entry : chrix::whp::tests::registry()) {
        if (!filter.empty() && std::string(entry.name).find(filter) == std::string::npos) continue;
        auto& state = chrix::whp::tests::state();
        state.current = entry.name;
        const int before_failures = state.failures;
        try {
            entry.fn();
        } catch (const std::exception& e) {
            ++state.failures;
            std::cerr << "FAIL [" << entry.name << "] exception: " << e.what() << "\n";
        } catch (...) {
            ++state.failures;
            std::cerr << "FAIL [" << entry.name << "] unknown exception\n";
        }
        ++ran;
        const bool ok = state.failures == before_failures;
        if (!ok) ++failed_tests;
        std::cout << (ok ? "PASS " : "FAIL ") << entry.name << "\n";
    }
    auto& state = chrix::whp::tests::state();
    std::cout << "tests=" << ran << " failed=" << failed_tests << " checks=" << state.checks
              << " check_failures=" << state.failures << "\n";
    return failed_tests == 0 && state.failures == 0 ? 0 : 1;
}
