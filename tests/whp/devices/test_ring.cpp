// SPDX-License-Identifier: GPL-2.0-or-later
// Split virtqueue geometry/chain validation and malformed-ring handling.
#include "test_support.h"

#include <limits>
#include <vector>

using namespace chrix::whp::devices;
using namespace chrix::whp::tests;

namespace {

struct RingFixture {
    FlatMemory mem{1u << 20};
    Dma dma{&mem, {}};
    SplitQueue queue;
    uint64_t desc_gpa = 0x10000;
    uint64_t avail_gpa = 0x20000;
    uint64_t used_gpa = 0x30000;
    uint32_t num = 16;

    RingFixture() {
        queue.max_size = 128;
        queue.num = num;
        queue.desc = desc_gpa;
        queue.avail = avail_gpa;
        queue.used = used_gpa;
    }

    void write_desc(uint16_t id, uint64_t addr, uint32_t len, uint16_t flags, uint16_t next) {
        uint8_t* d = mem.data() + desc_gpa + uint64_t(id) * 16;
        store_le64(d, addr);
        store_le32(d + 8, len);
        store_le16(d + 12, flags);
        store_le16(d + 14, next);
    }
    void post(uint16_t head) {
        const uint16_t idx = load_le16(mem.data() + avail_gpa + 2);
        store_le16(mem.data() + avail_gpa + 4 + uint64_t(idx % num) * 2, head);
        store_le16(mem.data() + avail_gpa + 2, static_cast<uint16_t>(idx + 1));
    }
    void set_avail_idx(uint16_t idx) { store_le16(mem.data() + avail_gpa + 2, idx); }
    uint16_t avail_idx() const { return load_le16(mem.data() + avail_gpa + 2); }
    uint16_t used_idx() const { return load_le16(mem.data() + used_gpa + 2); }
    uint32_t used_id(uint16_t slot) const {
        return load_le32(mem.data() + used_gpa + 4 + uint64_t(slot) * 8);
    }
    uint32_t used_len(uint16_t slot) const {
        return load_le32(mem.data() + used_gpa + 4 + uint64_t(slot) * 8 + 4);
    }
};

RingError enable_sized(SplitQueue& q, const Dma& dma, uint32_t num, uint64_t desc, uint64_t avail,
                       uint64_t used, const std::vector<GpaRange>& others = {}) {
    q.max_size = 128;
    q.num = num;
    q.desc = desc;
    q.avail = avail;
    q.used = used;
    return q.enable(dma, others);
}

class EchoDevice final : public VirtioMmioDevice {
public:
    explicit EchoDevice(const Dma& dma, uint32_t queues = 1)
        : VirtioMmioDevice(0x1234, queues, 0, dma) {}
    Outcome handle(uint32_t, RingChain&) override { return Outcome::completed(0); }
    uint32_t read_config(uint32_t, unsigned) const override { return 0; }
};

void handshake(TestDriver& driver) {
    driver.write32(mmio::kStatus, 0);
    driver.write32(mmio::kStatus, kStatusAcknowledge);
    driver.write32(mmio::kStatus, kStatusAcknowledge | kStatusDriver);
    driver.write32(mmio::kDeviceFeaturesSel, 0);
    driver.write32(mmio::kDriverFeaturesSel, 0);
    driver.write32(mmio::kDriverFeatures, 0);
    driver.write32(mmio::kDeviceFeaturesSel, 1);
    driver.write32(mmio::kDriverFeaturesSel, 1);
    driver.write32(mmio::kDriverFeatures, 1);
    driver.write32(mmio::kStatus, kStatusAcknowledge | kStatusDriver | kStatusFeaturesOk);
}

void configure_queue(TestDriver& driver, uint32_t index, uint32_t num, uint64_t desc,
                     uint64_t avail, uint64_t used) {
    driver.write32(mmio::kQueueSel, index);
    driver.write32(mmio::kQueueNum, num);
    driver.write32(mmio::kQueueDescLow, static_cast<uint32_t>(desc));
    driver.write32(mmio::kQueueDescHigh, static_cast<uint32_t>(desc >> 32));
    driver.write32(mmio::kQueueDriverLow, static_cast<uint32_t>(avail));
    driver.write32(mmio::kQueueDriverHigh, static_cast<uint32_t>(avail >> 32));
    driver.write32(mmio::kQueueDeviceLow, static_cast<uint32_t>(used));
    driver.write32(mmio::kQueueDeviceHigh, static_cast<uint32_t>(used >> 32));
    driver.write32(mmio::kQueueReady, 1);
}

} // namespace

TEST(ring_enable_geometry_checks) {
    FlatMemory mem(1u << 20);
    Dma dma(&mem, {});
    SplitQueue q;

    EXPECT_EQ(enable_sized(q, dma, 0, 0x10000, 0x20000, 0x30000), RingError::BadGeometry);
    EXPECT_EQ(enable_sized(q, dma, 3, 0x10000, 0x20000, 0x30000), RingError::BadGeometry);
    EXPECT_EQ(enable_sized(q, dma, 256, 0x10000, 0x20000, 0x30000), RingError::BadGeometry);
    EXPECT_EQ(enable_sized(q, dma, 16, 0x10001, 0x20000, 0x30000), RingError::BadGeometry);
    EXPECT_EQ(enable_sized(q, dma, 16, 0x10000, 0x20001, 0x30000), RingError::BadGeometry);
    EXPECT_EQ(enable_sized(q, dma, 16, 0x10000, 0x20000, 0x30002), RingError::BadGeometry);
    EXPECT_EQ(enable_sized(q, dma, 16, 0xfffffff0, 0x20000, 0x30000), RingError::OutOfRange);
    EXPECT_EQ(enable_sized(q, dma, 16, 0x10000, 0xffff8, 0x30000), RingError::OutOfRange);
    EXPECT_EQ(enable_sized(q, dma, 16, 0x10000, 0x20000, 0xfff80), RingError::OutOfRange);
    // desc table covers [0x10000, 0x10100); avail placed inside it.
    EXPECT_EQ(enable_sized(q, dma, 16, 0x10000, 0x10010, 0x30000), RingError::RingOverlap);
    // Aliasing another queue's rings.
    EXPECT_EQ(enable_sized(q, dma, 16, 0x10000, 0x20000, 0x30000, {GpaRange{0x20000, 36}}),
              RingError::RingOverlap);
    EXPECT_EQ(q.ready, false);

    EXPECT_EQ(enable_sized(q, dma, 128, 0x10000, 0x20000, 0x30000), RingError::None);
    EXPECT(q.ready);
    q.reset();
    EXPECT(!q.ready);
    EXPECT_EQ(q.num, 0u);
    EXPECT_EQ(q.max_size, 128u);
    EXPECT_EQ(enable_sized(q, dma, 16, 0x10000, 0x20000, 0x30000), RingError::None);

    SplitQueue fresh;
    RingChain chain;
    EXPECT_EQ(fresh.peek(dma, chain, {}), RingError::NotReady);
}

TEST(ring_peek_validates_chain_and_exposes_buffers) {
    RingFixture f;
    EXPECT_EQ(f.queue.enable(f.dma, {}), RingError::None);
    const uint64_t read_gpa = 0x40000;
    const uint64_t write_gpa = 0x50000;
    for (int i = 0; i < 8; ++i) f.mem.data()[read_gpa + i] = static_cast<uint8_t>(0xa0 + i);

    f.write_desc(3, read_gpa, 8, 1, 7);  // readable + NEXT
    f.write_desc(7, write_gpa, 16, 2, 0); // writable, end
    f.post(3);

    RingChain chain;
    EXPECT_EQ(f.queue.peek(f.dma, chain, f.queue.ranges()), RingError::None);
    EXPECT_EQ(chain.head, uint16_t(3));
    EXPECT_EQ(chain.parts.size(), size_t(2));
    EXPECT_EQ(chain.readable_bytes(), 8u);
    EXPECT_EQ(chain.writable_bytes(), 16u);
    EXPECT_EQ(chain.parts[0].writable, false);
    EXPECT_EQ(chain.parts[1].writable, true);

    std::vector<uint8_t> out;
    EXPECT(chain.read(f.dma, out));
    EXPECT_EQ(out.size(), size_t(8));
    EXPECT_EQ(out[0], uint8_t(0xa0));
    EXPECT_EQ(out[7], uint8_t(0xa7));

    uint8_t tail[4] = {};
    EXPECT(chain.read_from(f.dma, 5, tail, 3));
    EXPECT_EQ(tail[0], uint8_t(0xa5));
    EXPECT_EQ(tail[1], uint8_t(0xa6));
    EXPECT_EQ(tail[2], uint8_t(0xa7));
    EXPECT(!chain.read_from(f.dma, 6, tail, 3));

    const uint8_t payload[5] = {1, 2, 3, 4, 5};
    EXPECT(chain.write(f.dma, payload, 5));
    EXPECT_EQ(f.mem.data()[write_gpa], 1);
    EXPECT_EQ(f.mem.data()[write_gpa + 4], 5);
    EXPECT_EQ(f.mem.data()[write_gpa + 5], 0);
    uint8_t too_big[17] = {};
    EXPECT(!chain.write(f.dma, too_big, 17));
    EXPECT(chain.write_last_byte(f.dma, 0) == false); // last segment is 16 bytes, not 1

    // Peeking is non-destructive until claim().
    EXPECT_EQ(f.queue.peek(f.dma, chain, f.queue.ranges()), RingError::None);
    EXPECT_EQ(f.queue.peek(f.dma, chain, f.queue.ranges()), RingError::None);
    f.queue.claim();
    RingChain empty;
    EXPECT_EQ(f.queue.peek(f.dma, empty, f.queue.ranges()), RingError::Empty);
    EXPECT_EQ(f.queue.complete(f.dma, chain, 16), RingError::None);
    EXPECT_EQ(f.used_idx(), uint16_t(1));
    EXPECT_EQ(f.used_id(0), 3u);
    EXPECT_EQ(f.used_len(0), 16u);
}

TEST(ring_peek_rejects_malformed_avail_and_descriptors) {
    FlatMemory mem(1u << 20);
    Dma dma(&mem, {});
    const uint64_t read_gpa = 0x40000;
    const uint64_t write_gpa = 0x50000;

    // Each subcase uses a fresh fixture.
    {
        RingFixture f;
        EXPECT_EQ(f.queue.enable(f.dma, {}), RingError::None);
        RingChain chain;
        EXPECT_EQ(f.queue.peek(f.dma, chain, f.queue.ranges()), RingError::Empty);
        f.set_avail_idx(17); // pending 17 > num 16
        EXPECT_EQ(f.queue.peek(f.dma, chain, f.queue.ranges()), RingError::AvailOverflow);
    }
    {
        RingFixture f;
        EXPECT_EQ(f.queue.enable(f.dma, {}), RingError::None);
        f.set_avail_idx(1);
        store_le16(f.mem.data() + f.avail_gpa + 4, 16); // head == num
        RingChain chain;
        EXPECT_EQ(f.queue.peek(f.dma, chain, {}), RingError::BadDescriptor);
    }
    {
        RingFixture f;
        EXPECT_EQ(f.queue.enable(f.dma, {}), RingError::None);
        f.write_desc(0, read_gpa, 8, 1, 16); // next == num
        f.post(0);
        RingChain chain;
        EXPECT_EQ(f.queue.peek(f.dma, chain, {}), RingError::BadDescriptor);
    }
    {
        RingFixture f;
        EXPECT_EQ(f.queue.enable(f.dma, {}), RingError::None);
        f.write_desc(0, read_gpa, 8, 1, 0); // self cycle
        f.post(0);
        RingChain chain;
        EXPECT_EQ(f.queue.peek(f.dma, chain, {}), RingError::DescriptorCycle);
    }
    {
        RingFixture f;
        EXPECT_EQ(f.queue.enable(f.dma, {}), RingError::None);
        f.write_desc(0, read_gpa, 8, 1, 1);
        f.write_desc(1, write_gpa, 8, 2 | 1, 0); // 1 -> 0 cycle
        f.post(0);
        RingChain chain;
        EXPECT_EQ(f.queue.peek(f.dma, chain, {}), RingError::DescriptorCycle);
    }
    {
        RingFixture f;
        EXPECT_EQ(f.queue.enable(f.dma, {}), RingError::None);
        f.write_desc(0, read_gpa, 8, 4, 0); // INDIRECT is not negotiated
        f.post(0);
        RingChain chain;
        EXPECT_EQ(f.queue.peek(f.dma, chain, {}), RingError::BadFlags);
        f.write_desc(0, read_gpa, 8, 8, 0); // unknown flag
        EXPECT_EQ(f.queue.peek(f.dma, chain, {}), RingError::BadFlags);
    }
    {
        RingFixture f;
        EXPECT_EQ(f.queue.enable(f.dma, {}), RingError::None);
        f.write_desc(0, write_gpa, 8, 2 | 1, 1);
        f.write_desc(1, read_gpa, 8, 0, 0); // readable after writable
        f.post(0);
        RingChain chain;
        EXPECT_EQ(f.queue.peek(f.dma, chain, {}), RingError::BadDirection);
    }
    {
        RingFixture f;
        EXPECT_EQ(f.queue.enable(f.dma, {}), RingError::None);
        f.write_desc(0, read_gpa, SplitQueue::kMaxChainBytes + 1, 0, 0);
        f.post(0);
        RingChain chain;
        EXPECT_EQ(f.queue.peek(f.dma, chain, {}), RingError::BadLength);
        // Two descriptors whose combined payload exceeds 2 MiB.
        f.write_desc(0, 0, 1u << 20, 1, 1);
        f.write_desc(1, 0, (1u << 20) + 1, 0, 0);
        EXPECT_EQ(f.queue.peek(f.dma, chain, {}), RingError::BadLength);
    }
    {
        RingFixture f;
        EXPECT_EQ(f.queue.enable(f.dma, {}), RingError::None);
        f.write_desc(0, 0xf0000, 0x20000, 0, 0); // beyond 1 MiB RAM
        f.post(0);
        RingChain chain;
        EXPECT_EQ(f.queue.peek(f.dma, chain, {}), RingError::OutOfRange);
        f.write_desc(0, std::numeric_limits<uint64_t>::max(), 16, 0, 0);
        EXPECT_EQ(f.queue.peek(f.dma, chain, {}), RingError::OutOfRange);
    }
    {
        RingFixture f;
        EXPECT_EQ(f.queue.enable(f.dma, {}), RingError::None);
        RingChain chain;
        f.write_desc(0, f.desc_gpa, 16, 0, 0); // payload aliases descriptor table
        f.post(0);
        EXPECT_EQ(f.queue.peek(f.dma, chain, f.queue.ranges()), RingError::RingInterference);
        f.write_desc(0, f.used_gpa - 8, 16, 0, 0); // straddles into used ring
        EXPECT_EQ(f.queue.peek(f.dma, chain, f.queue.ranges()), RingError::RingInterference);
        // Not an interference when no protected rings are supplied.
        EXPECT_EQ(f.queue.peek(f.dma, chain, {}), RingError::None);
    }
    // A valid all-writable chain after readable-only chain still validates.
    {
        RingFixture f;
        EXPECT_EQ(f.queue.enable(f.dma, {}), RingError::None);
        f.write_desc(0, write_gpa, 4, 2 | 1, 1);
        f.write_desc(1, write_gpa + 8, 4, 2, 0);
        f.post(0);
        RingChain chain;
        EXPECT_EQ(f.queue.peek(f.dma, chain, {}), RingError::None);
        EXPECT_EQ(chain.parts.size(), size_t(2));
        EXPECT_EQ(chain.writable_bytes(), 8u);
        EXPECT_EQ(chain.readable_bytes(), 0u);
        EXPECT(chain.write(f.dma, reinterpret_cast<const uint8_t*>("ab"), 2));
        EXPECT(!chain.write_last_byte(f.dma, 0)); // last segment is 4 bytes
    }
}

TEST(ring_complete_checks_length_and_publishes_used_entry) {
    RingFixture f;
    EXPECT_EQ(f.queue.enable(f.dma, {}), RingError::None);
    const uint64_t read_gpa = 0x40000;
    const uint64_t write_gpa = 0x50000;
    f.write_desc(0, read_gpa, 8, 1, 1);
    f.write_desc(1, write_gpa, 16, 2, 0);
    f.post(0);

    RingChain chain;
    EXPECT_EQ(f.queue.peek(f.dma, chain, {}), RingError::None);
    EXPECT_EQ(f.queue.complete(f.dma, chain, 4), RingError::None); // before claim still allowed
    EXPECT_EQ(f.used_idx(), uint16_t(1));
    f.queue.reset();

    // Fresh queue: check bad length is rejected before touching the used ring.
    RingFixture g;
    EXPECT_EQ(g.queue.enable(g.dma, {}), RingError::None);
    g.write_desc(0, read_gpa, 8, 1, 1);
    g.write_desc(1, write_gpa, 16, 2, 0);
    g.post(0);
    EXPECT_EQ(g.queue.peek(g.dma, chain, {}), RingError::None);
    g.queue.claim();
    EXPECT_EQ(g.queue.complete(g.dma, chain, 17), RingError::BadUsedLength);
    EXPECT_EQ(g.used_idx(), uint16_t(0));

    // OnWrite hook sees the used-ring writes (id, len, index).
    std::vector<std::pair<uint64_t, uint64_t>> writes;
    Dma hooked(&g.mem, [&](uint64_t gpa, uint64_t len) { writes.emplace_back(gpa, len); });
    EXPECT_EQ(g.queue.complete(hooked, chain, 16), RingError::None);
    EXPECT_EQ(g.used_idx(), uint16_t(1));
    EXPECT_EQ(g.used_id(0), 0u);
    EXPECT_EQ(g.used_len(0), 16u);
    EXPECT_EQ(writes.size(), size_t(3));
    EXPECT_EQ(writes[0].first, g.used_gpa + 4);
    EXPECT_EQ(writes[0].second, uint64_t(4));
    EXPECT_EQ(writes[1].first, g.used_gpa + 8);
    EXPECT_EQ(writes[1].second, uint64_t(4));
    EXPECT_EQ(writes[2].first, g.used_gpa + 2);
    EXPECT_EQ(writes[2].second, uint64_t(2));
    EXPECT(!g.queue.has_pending(g.dma));
    EXPECT(g.queue.settled(g.dma));
}

TEST(ring_used_ring_slot_wraps_with_queue_size) {
    RingFixture f;
    f.num = 4;
    f.queue.num = 4;
    EXPECT_EQ(f.queue.enable(f.dma, {}), RingError::None);
    const uint64_t write_gpa = 0x50000;
    f.write_desc(0, write_gpa, 4, 2, 0);
    RingChain chain;
    for (uint16_t i = 0; i < 6; ++i) {
        f.post(0);
        EXPECT_EQ(f.queue.peek(f.dma, chain, {}), RingError::None);
        f.queue.claim();
        EXPECT_EQ(f.queue.complete(f.dma, chain, 4), RingError::None);
        EXPECT_EQ(f.used_idx(), static_cast<uint16_t>(i + 1));
        EXPECT_EQ(f.used_id(i % 4), 0u);
        EXPECT_EQ(f.used_len(i % 4), 4u);
    }
    EXPECT_EQ(f.avail_idx(), uint16_t(6));
    EXPECT(f.queue.settled(f.dma));
}

TEST(ring_descriptor_fault_sets_needs_reset_and_reset_recovers) {
    FlatMemory mem(1u << 20);
    Dma dma(&mem, {});
    EchoDevice dev(dma);
    TestDriver driver(mem, dev);
    driver.initialize(1, 16);
    EXPECT(!dev.needs_reset());
    EXPECT(dev.configured());

    TestDriver::Posted first =
        driver.post(0, {TestDriver::ChainBuffer::in({1, 2, 3, 4})});
    std::vector<TestDriver::UsedEntry> used = driver.take_used(0);
    EXPECT_EQ(used.size(), size_t(1));
    EXPECT_EQ(used[0].id, uint32_t(first.head));
    EXPECT_EQ(used[0].len, 0u);
    EXPECT_EQ(dev.completions(), uint64_t(1));

    // Corrupt the descriptor address of a pending chain to point outside RAM.
    TestDriver::Posted bad = driver.post(0, {TestDriver::ChainBuffer::in({5, 6, 7, 8})}, false);
    uint8_t* desc = driver.raw(driver.queue(0).desc + uint64_t(bad.head) * 16);
    store_le64(desc, 0x200000); // past the 1 MiB RAM
    driver.notify_queue(0);

    EXPECT(dev.needs_reset());
    EXPECT((dev.status() & kStatusDeviceNeedsReset) != 0);
    EXPECT((dev.interrupt_status() & kInterruptConfigChange) != 0);
    EXPECT_EQ(dev.rejects(), uint64_t(1));
    EXPECT_EQ(dev.last_failure(), std::string("DMA outside guest RAM"));
    EXPECT(driver.take_used(0).empty());
    EXPECT_EQ(dev.completions(), uint64_t(1));

    // While DEVICE_NEEDS_RESET is set: notify does nothing, status cannot be
    // changed except by reset.
    const uint64_t completions_before = dev.completions();
    driver.post(0, {TestDriver::ChainBuffer::in({9})});
    EXPECT(driver.take_used(0).empty());
    EXPECT_EQ(dev.completions(), completions_before);
    driver.write32(mmio::kStatus, 0x0f);
    EXPECT(dev.needs_reset());
    EXPECT_EQ(dev.status() & kStatusDeviceNeedsReset, kStatusDeviceNeedsReset);

    // Reset restores a clean, configurable device.
    driver.write32(mmio::kStatus, 0);
    EXPECT(!dev.needs_reset());
    EXPECT_EQ(dev.status(), 0u);
    EXPECT(!dev.queue_ready(0));
    EXPECT(!dev.configured());
    EXPECT_EQ(dev.interrupt_status(), 0u);
    EXPECT(dev.resets() >= 1u);

    driver.initialize(1, 16);
    EXPECT(dev.configured());
    TestDriver::Posted good = driver.post(0, {TestDriver::ChainBuffer::in({1})});
    used = driver.take_used(0);
    EXPECT_EQ(used.size(), size_t(1));
    EXPECT_EQ(used[0].id, uint32_t(good.head));
    EXPECT_EQ(dev.completions(), completions_before + 1);
}

TEST(ring_queue_enable_rejects_geometry_alias_and_live_changes) {
    auto fresh = [](FlatMemory& mem, Dma& dma, EchoDevice*& dev, TestDriver*& driver) {
        dev = new EchoDevice(dma, 2);
        driver = new TestDriver(mem, *dev);
        handshake(*driver);
    };
    auto destroy = [](EchoDevice* dev, TestDriver* driver) {
        delete driver;
        delete dev;
    };

    // Bad geometry (num not a power of two).
    {
        FlatMemory mem(1u << 20);
        Dma dma(&mem, {});
        EchoDevice* dev;
        TestDriver* driver;
        fresh(mem, dma, dev, driver);
        configure_queue(*driver, 0, 3, 0x10000, 0x20000, 0x30000);
        EXPECT(dev->needs_reset());
        EXPECT_EQ(dev->last_failure(), std::string("bad queue geometry"));
        destroy(dev, driver);
    }
    // Unaligned descriptor table.
    {
        FlatMemory mem(1u << 20);
        Dma dma(&mem, {});
        EchoDevice* dev;
        TestDriver* driver;
        fresh(mem, dma, dev, driver);
        configure_queue(*driver, 0, 16, 0x10008, 0x20000, 0x30000);
        EXPECT(dev->needs_reset());
        EXPECT_EQ(dev->last_failure(), std::string("bad queue geometry"));
        destroy(dev, driver);
    }
    // Ring outside guest RAM.
    {
        FlatMemory mem(1u << 20);
        Dma dma(&mem, {});
        EchoDevice* dev;
        TestDriver* driver;
        fresh(mem, dma, dev, driver);
        configure_queue(*driver, 0, 16, 0x200000, 0x20000, 0x30000);
        EXPECT(dev->needs_reset());
        EXPECT_EQ(dev->last_failure(), std::string("DMA outside guest RAM"));
        destroy(dev, driver);
    }
    // Self-overlapping rings of one queue.
    {
        FlatMemory mem(1u << 20);
        Dma dma(&mem, {});
        EchoDevice* dev;
        TestDriver* driver;
        fresh(mem, dma, dev, driver);
        configure_queue(*driver, 0, 16, 0x10000, 0x10010, 0x30000);
        EXPECT(dev->needs_reset());
        EXPECT_EQ(dev->last_failure(), std::string("overlapping rings"));
        destroy(dev, driver);
    }
    // Queue 1 aliases queue 0's descriptor table.
    {
        FlatMemory mem(1u << 20);
        Dma dma(&mem, {});
        EchoDevice* dev;
        TestDriver* driver;
        fresh(mem, dma, dev, driver);
        configure_queue(*driver, 0, 16, 0x10000, 0x20000, 0x30000);
        EXPECT(!dev->needs_reset());
        EXPECT(dev->queue_ready(0));
        configure_queue(*driver, 1, 16, 0x10000, 0x40000, 0x50000);
        EXPECT(dev->needs_reset());
        EXPECT_EQ(dev->last_failure(), std::string("overlapping rings"));
        destroy(dev, driver);
    }
    // Live modification of a ready queue and double ready.
    {
        FlatMemory mem(1u << 20);
        Dma dma(&mem, {});
        EchoDevice* dev;
        TestDriver* driver;
        fresh(mem, dma, dev, driver);
        configure_queue(*driver, 0, 16, 0x10000, 0x20000, 0x30000);
        EXPECT(!dev->needs_reset());
        driver->write32(mmio::kQueueSel, 0);
        driver->write32(mmio::kQueueNum, 8);
        EXPECT(dev->needs_reset());
        EXPECT_EQ(dev->last_failure(), std::string("live queue modification"));
        destroy(dev, driver);
    }
    {
        FlatMemory mem(1u << 20);
        Dma dma(&mem, {});
        EchoDevice* dev;
        TestDriver* driver;
        fresh(mem, dma, dev, driver);
        configure_queue(*driver, 0, 16, 0x10000, 0x20000, 0x30000);
        driver->write32(mmio::kQueueDescLow, 0x40000);
        EXPECT(dev->needs_reset());
        EXPECT_EQ(dev->last_failure(), std::string("live queue modification"));
        destroy(dev, driver);
    }
    {
        FlatMemory mem(1u << 20);
        Dma dma(&mem, {});
        EchoDevice* dev;
        TestDriver* driver;
        fresh(mem, dma, dev, driver);
        configure_queue(*driver, 0, 16, 0x10000, 0x20000, 0x30000);
        driver->write32(mmio::kQueueSel, 0);
        driver->write32(mmio::kQueueReady, 1);
        EXPECT(dev->needs_reset());
        EXPECT_EQ(dev->last_failure(), std::string("queue ready written twice"));
        destroy(dev, driver);
    }
    // QueueReady values other than 0/1.
    {
        FlatMemory mem(1u << 20);
        Dma dma(&mem, {});
        EchoDevice* dev;
        TestDriver* driver;
        fresh(mem, dma, dev, driver);
        driver->write32(mmio::kQueueSel, 0);
        driver->write32(mmio::kQueueReady, 2);
        EXPECT(dev->needs_reset());
        EXPECT_EQ(dev->last_failure(), std::string("invalid queue ready value"));
        destroy(dev, driver);
    }
    // Queue selector out of range when touching queue registers / notify.
    {
        FlatMemory mem(1u << 20);
        Dma dma(&mem, {});
        EchoDevice* dev;
        TestDriver* driver;
        fresh(mem, dma, dev, driver);
        driver->write32(mmio::kQueueSel, 5);
        driver->write32(mmio::kQueueNum, 16);
        EXPECT(dev->needs_reset());
        EXPECT_EQ(dev->last_failure(), std::string("queue select out of range"));
        destroy(dev, driver);
    }
    {
        FlatMemory mem(1u << 20);
        Dma dma(&mem, {});
        EchoDevice* dev;
        TestDriver* driver;
        fresh(mem, dma, dev, driver);
        driver->write32(mmio::kQueueNotify, 2);
        EXPECT(dev->needs_reset());
        EXPECT_EQ(dev->last_failure(), std::string("queue notify out of range"));
        destroy(dev, driver);
    }
    // QueueReady 0 disables the queue without failing and it can be re-enabled.
    {
        FlatMemory mem(1u << 20);
        Dma dma(&mem, {});
        EchoDevice* dev;
        TestDriver* driver;
        fresh(mem, dma, dev, driver);
        configure_queue(*driver, 0, 16, 0x10000, 0x20000, 0x30000);
        EXPECT(dev->queue_ready(0));
        driver->write32(mmio::kQueueSel, 0);
        driver->write32(mmio::kQueueReady, 0);
        EXPECT(!dev->queue_ready(0));
        EXPECT(!dev->needs_reset());
        configure_queue(*driver, 0, 16, 0x10000, 0x20000, 0x30000);
        EXPECT(dev->queue_ready(0));
        EXPECT(!dev->needs_reset());
        destroy(dev, driver);
    }
}
