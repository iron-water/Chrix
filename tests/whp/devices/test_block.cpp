// SPDX-License-Identifier: GPL-2.0-or-later
// Private block disk + virtio-blk request handling, Dma.OnWrite and faults.
#include "test_support.h"

#include <memory>
#include <tuple>
#include <vector>

using namespace chrix::whp::devices;
using namespace chrix::whp::tests;

namespace {

enum : uint32_t {
    kBlkIn = 0,
    kBlkOut = 1,
    kBlkFlush = 4,
    kBlkGetId = 8,
};

std::vector<uint8_t> pattern_image(size_t size, uint8_t seed = 0) {
    std::vector<uint8_t> image(size);
    for (size_t i = 0; i < size; ++i) image[i] = static_cast<uint8_t>(seed + i * 7 + (i >> 8));
    return image;
}

std::vector<uint8_t> blk_header(uint32_t type, uint64_t sector) {
    std::vector<uint8_t> h(16, 0);
    store_le32(h.data(), type);
    store_le64(h.data() + 8, sector);
    return h;
}

struct BlockHarness {
    FlatMemory mem{1u << 20};
    std::vector<std::pair<uint64_t, uint64_t>> writes;
    Dma dma;
    std::unique_ptr<VirtioBlockDevice> dev;
    std::unique_ptr<TestDriver> driver;

    explicit BlockHarness(std::vector<uint8_t> image, bool read_only = false)
        : dma(&mem, [this](uint64_t gpa, uint64_t len) { writes.emplace_back(gpa, len); }) {
        dev = std::make_unique<VirtioBlockDevice>(dma, BlockDisk::from_image(std::move(image), read_only));
        driver = std::make_unique<TestDriver>(mem, *dev);
        driver->initialize(1, 16);
    }

    void reinit() {
        driver = std::make_unique<TestDriver>(mem, *dev);
        driver->initialize(1, 16);
    }

    // Submit a simple read of `sectors * 512` bytes.
    TestDriver::Posted read_request(uint32_t sectors, uint64_t sector) {
        const uint32_t bytes = sectors * 512;
        return driver->post(0, {TestDriver::ChainBuffer::in(blk_header(kBlkIn, sector)),
                                TestDriver::ChainBuffer::out(bytes),
                                TestDriver::ChainBuffer::out(1)});
    }
    TestDriver::Posted write_request(uint64_t sector, std::vector<uint8_t> data) {
        return driver->post(0, {TestDriver::ChainBuffer::in(blk_header(kBlkOut, sector)),
                                TestDriver::ChainBuffer::in(std::move(data)),
                                TestDriver::ChainBuffer::out(1)});
    }
    uint8_t status_of(const TestDriver::Posted& posted) const {
        return driver->raw(posted.gpa.back())[0];
    }
    std::vector<uint8_t> data_of(const TestDriver::Posted& posted) const {
        return driver->guest_bytes(posted.gpa[1], posted.size[1]);
    }
};

} // namespace

TEST(block_disk_direct_contract) {
    BlockDisk disk(4096);
    EXPECT_EQ(disk.size_bytes(), uint64_t(4096));
    EXPECT_EQ(disk.capacity_sectors(), uint64_t(8));
    EXPECT(!disk.read_only());

    const uint8_t bytes[8] = {0, 1, 2, 3, 4, 5, 6, 7};
    EXPECT(disk.write(512, bytes, sizeof(bytes)));
    uint8_t back[8] = {};
    EXPECT(disk.read(512, back, sizeof(back)));
    EXPECT_EQ(std::memcmp(back, bytes, sizeof(bytes)), 0);
    EXPECT(!disk.read(4092, back, 8)); // straddles the end
    EXPECT(!disk.read(4097, back, 1));
    EXPECT(!disk.write(4088, bytes, 16));
    EXPECT(disk.read(4096, back, 0));
    disk.flush();

    BlockDisk ro = BlockDisk::from_image(pattern_image(1024), true);
    EXPECT(ro.read_only());
    EXPECT_EQ(ro.capacity_sectors(), uint64_t(2));
    EXPECT(!ro.write(0, bytes, 8));
    EXPECT(ro.read(0, back, 8));
    EXPECT_EQ(ro.bytes()[0], uint8_t(0));
}

TEST(block_identifies_capacity_features_and_config) {
    FlatMemory mem(1u << 20);
    Dma dma(&mem, {});
    VirtioBlockDevice dev(dma, BlockDisk(512 * 16));
    EXPECT_EQ(dev.device_id(), 2u);
    EXPECT_EQ(dev.queue_count(), 1u);
    const uint32_t features = dev.features_low();
    EXPECT((features & VirtioBlockDevice::kFeatureSegMax) != 0);
    EXPECT((features & VirtioBlockDevice::kFeatureGeometry) != 0);
    EXPECT((features & VirtioBlockDevice::kFeatureBlkSize) != 0);
    EXPECT((features & VirtioBlockDevice::kFeatureFlush) != 0);
    EXPECT((features & VirtioBlockDevice::kFeatureReadOnly) == 0);

    EXPECT_EQ(dev.mmio_read(mmio::kConfig + 0, 4), 16u); // capacity low
    EXPECT_EQ(dev.mmio_read(mmio::kConfig + 4, 4), 0u);  // capacity high
    EXPECT_EQ(dev.mmio_read(mmio::kConfig + 8, 4), VirtioBlockDevice::kSizeMax);
    EXPECT_EQ(dev.mmio_read(mmio::kConfig + 12, 4), VirtioBlockDevice::kSegMax);
    EXPECT_EQ(dev.mmio_read(mmio::kConfig + 16, 2), 0u); // geometry cylinders
    EXPECT_EQ(dev.mmio_read(mmio::kConfig + 20, 4), 512u);
    EXPECT_EQ(dev.mmio_read(mmio::kConfig + 64, 4), 0u); // beyond config
    // 1/2/4-byte config reads stay little-endian.
    EXPECT_EQ(dev.mmio_read(mmio::kConfig + 0, 1), 16u);
    EXPECT_EQ(dev.mmio_read(mmio::kConfig + 20, 2), 512u);

    VirtioBlockDevice ro(dma, BlockDisk(4096, true));
    EXPECT((ro.features_low() & VirtioBlockDevice::kFeatureReadOnly) != 0);
    EXPECT(!ro.needs_reset());
    ro.mmio_write(mmio::kConfig + 0, 4, 1234); // config writes are ignored
    EXPECT_EQ(ro.mmio_read(mmio::kConfig + 0, 4), 8u);
    EXPECT(!ro.needs_reset());
}

TEST(block_read_write_flush_and_get_id) {
    std::vector<uint8_t> image = pattern_image(1024, 3);
    BlockHarness h(image);
    EXPECT(h.dev->configured());
    EXPECT_EQ(h.dev->features_low() & VirtioBlockDevice::kFeatureReadOnly, 0u);

    // IN: sector 0, 2 sectors (1024 bytes).
    TestDriver::Posted in = h.read_request(2, 0);
    auto used = h.driver->take_used(0);
    EXPECT_EQ(used.size(), size_t(1));
    EXPECT_EQ(used[0].len, 1025u); // 1024 data + 1 status
    EXPECT_EQ(h.status_of(in), 0u);
    EXPECT(h.data_of(in) == image);
    EXPECT_EQ(h.dev->reads(), uint64_t(1));
    EXPECT(!h.dev->needs_reset());

    // IN sector 1 only.
    TestDriver::Posted in1 = h.read_request(1, 1);
    used = h.driver->take_used(0);
    EXPECT_EQ(used.size(), size_t(1));
    EXPECT_EQ(used[0].len, 513u);
    EXPECT_EQ(h.status_of(in1), 0u);
    std::vector<uint8_t> expected(image.begin() + 512, image.end());
    EXPECT(h.data_of(in1) == expected);

    // OUT: overwrite sector 1.
    std::vector<uint8_t> patch(512);
    for (size_t i = 0; i < patch.size(); ++i) patch[i] = static_cast<uint8_t>(0xf0 ^ i);
    TestDriver::Posted out = h.write_request(1, patch);
    used = h.driver->take_used(0);
    EXPECT_EQ(used.size(), size_t(1));
    EXPECT_EQ(used[0].len, 1u);
    EXPECT_EQ(h.status_of(out), 0u);
    EXPECT_EQ(h.dev->writes(), uint64_t(1));
    EXPECT_EQ(std::memcmp(h.dev->disk().bytes().data() + 512, patch.data(), 512), 0);
    // Sector 0 unchanged.
    EXPECT_EQ(std::memcmp(h.dev->disk().bytes().data(), image.data(), 512), 0);

    // Read back the written sector.
    TestDriver::Posted back = h.read_request(1, 1);
    used = h.driver->take_used(0);
    EXPECT_EQ(used.size(), size_t(1));
    EXPECT_EQ(h.status_of(back), 0u);
    EXPECT(h.data_of(back) == patch);

    // FLUSH.
    uint32_t flush_used = 0;
    {
        h.writes.clear();
        TestDriver::Posted flush = h.driver->post(
            0, {TestDriver::ChainBuffer::in(blk_header(kBlkFlush, 0)),
                TestDriver::ChainBuffer::out(1)});
        used = h.driver->take_used(0);
        EXPECT_EQ(used.size(), size_t(1));
        flush_used = used[0].len;
        EXPECT_EQ(h.status_of(flush), 0u);
    }
    EXPECT_EQ(flush_used, 1u);
    EXPECT_EQ(h.dev->flushes(), uint64_t(1));

    // GET_ID.
    {
        TestDriver::Posted id = h.driver->post(
            0, {TestDriver::ChainBuffer::in(blk_header(kBlkGetId, 0)),
                TestDriver::ChainBuffer::out(20), TestDriver::ChainBuffer::out(1)});
        used = h.driver->take_used(0);
        EXPECT_EQ(used.size(), size_t(1));
        EXPECT_EQ(used[0].len, 21u);
        EXPECT_EQ(h.status_of(id), 0u);
        const std::vector<uint8_t> bytes = h.driver->guest_bytes(id.gpa[1], 20);
        EXPECT_EQ(std::memcmp(bytes.data(), "chrix-virtio", 12), 0);
        EXPECT_EQ(bytes[12], 0);
    }

    // Unsupported request type -> VIRTIO_BLK_S_UNSUPP (2), used length 1.
    {
        TestDriver::Posted unknown = h.driver->post(
            0, {TestDriver::ChainBuffer::in(blk_header(99, 0)),
                TestDriver::ChainBuffer::out(1)});
        used = h.driver->take_used(0);
        EXPECT_EQ(used.size(), size_t(1));
        EXPECT_EQ(used[0].len, 1u);
        EXPECT_EQ(h.status_of(unknown), 2u);
    }
    EXPECT(!h.dev->needs_reset());
}

TEST(block_scatter_gather_and_error_statuses) {
    BlockHarness h(pattern_image(2048, 11));

    // IN with data split across two writable descriptors.
    {
        TestDriver::Posted p = h.driver->post(
            0, {TestDriver::ChainBuffer::in(blk_header(kBlkIn, 0)),
                TestDriver::ChainBuffer::out(512), TestDriver::ChainBuffer::out(512),
                TestDriver::ChainBuffer::out(1)});
        auto used = h.driver->take_used(0);
        EXPECT_EQ(used.size(), size_t(1));
        EXPECT_EQ(used[0].len, 1025u);
        EXPECT_EQ(h.driver->raw(p.gpa[3])[0], 0);
        const std::vector<uint8_t> image = h.dev->disk().bytes();
        EXPECT_EQ(std::memcmp(h.driver->raw(p.gpa[1]), image.data(), 512), 0);
        EXPECT_EQ(std::memcmp(h.driver->raw(p.gpa[2]), image.data() + 512, 512), 0);
    }
    // OUT with header + data split across two readable descriptors.
    {
        std::vector<uint8_t> part1(512, 0xaa), part2(512, 0xbb);
        std::vector<uint8_t> header = blk_header(kBlkOut, 2);
        std::vector<uint8_t> readable(16 + 1024);
        std::memcpy(readable.data(), header.data(), 16);
        std::memcpy(readable.data() + 16, part1.data(), 512);
        std::memcpy(readable.data() + 16 + 512, part2.data(), 512);
        TestDriver::Posted p = h.driver->post(
            0, {TestDriver::ChainBuffer::in(std::vector<uint8_t>(readable.begin(), readable.begin() + 16 + 512)),
                TestDriver::ChainBuffer::in(std::vector<uint8_t>(readable.begin() + 16 + 512, readable.end())),
                TestDriver::ChainBuffer::out(1)});
        auto used = h.driver->take_used(0);
        EXPECT_EQ(used.size(), size_t(1));
        EXPECT_EQ(used[0].len, 1u);
        EXPECT_EQ(h.driver->raw(p.gpa[2])[0], 0);
        const std::vector<uint8_t>& disk = h.dev->disk().bytes();
        EXPECT_EQ(std::memcmp(disk.data() + 1024, part1.data(), 512), 0);
        EXPECT_EQ(std::memcmp(disk.data() + 1536, part2.data(), 512), 0);
    }

    // Sector beyond capacity -> IOERR, used length 1.
    {
        TestDriver::Posted p = h.read_request(1, 4);
        auto used = h.driver->take_used(0);
        EXPECT_EQ(used.size(), size_t(1));
        EXPECT_EQ(used[0].len, 1u);
        EXPECT_EQ(h.status_of(p), 1u);
    }
    // Unaligned length -> IOERR.
    {
        TestDriver::Posted p = h.driver->post(0, {TestDriver::ChainBuffer::in(blk_header(kBlkIn, 0)),
                           TestDriver::ChainBuffer::out(100), TestDriver::ChainBuffer::out(1)});
        auto used = h.driver->take_used(0);
        EXPECT_EQ(used.size(), size_t(1));
        EXPECT_EQ(used[0].len, 1u);
        EXPECT_EQ(h.status_of(p), 1u);
    }
    // OUT past the end -> IOERR.
    {
        TestDriver::Posted p = h.write_request(4, std::vector<uint8_t>(512, 0xcc));
        auto used = h.driver->take_used(0);
        EXPECT_EQ(used.size(), size_t(1));
        EXPECT_EQ(used[0].len, 1u);
        EXPECT_EQ(h.status_of(p), 1u);
        EXPECT_EQ(h.dev->disk().bytes()[1024], 0xaa); // unaffected
    }
    // Zero-length IN at the exact end sector is valid (capacity sectors == 4).
    {
        TestDriver::Posted p = h.driver->post(
            0, {TestDriver::ChainBuffer::in(blk_header(kBlkIn, 4)),
                TestDriver::ChainBuffer::out(1)});
        auto used = h.driver->take_used(0);
        EXPECT_EQ(used.size(), size_t(1));
        EXPECT_EQ(used[0].len, 1u);
        EXPECT_EQ(h.status_of(p), 0u);
    }
    // OUT with an extra writable descriptor -> IOERR (old store semantics).
    {
        TestDriver::Posted p = h.driver->post(
            0, {TestDriver::ChainBuffer::in(blk_header(kBlkOut, 0)),
                TestDriver::ChainBuffer::in(std::vector<uint8_t>(512, 0xdd)),
                TestDriver::ChainBuffer::out(1), TestDriver::ChainBuffer::out(1)});
        auto used = h.driver->take_used(0);
        EXPECT_EQ(used.size(), size_t(1));
        EXPECT_EQ(used[0].len, 1u);
        EXPECT_EQ(h.status_of(p), 1u);
    }
    EXPECT(!h.dev->needs_reset());
}

TEST(block_readonly_disk_refuses_writes) {
    BlockHarness h(pattern_image(1024, 5), true);
    EXPECT((h.dev->features_low() & VirtioBlockDevice::kFeatureReadOnly) != 0);

    TestDriver::Posted in = h.read_request(1, 0);
    auto used = h.driver->take_used(0);
    EXPECT_EQ(used.size(), size_t(1));
    EXPECT_EQ(used[0].len, 513u);
    EXPECT_EQ(h.status_of(in), 0u);

    std::vector<uint8_t> patch(512, 0x99);
    TestDriver::Posted out = h.write_request(0, patch);
    used = h.driver->take_used(0);
    EXPECT_EQ(used.size(), size_t(1));
    EXPECT_EQ(used[0].len, 1u);
    EXPECT_EQ(h.status_of(out), 1u);
    EXPECT_EQ(h.dev->writes(), uint64_t(0));
    EXPECT_EQ(h.dev->disk().bytes()[0], uint8_t(5));
    EXPECT(!h.dev->needs_reset());
}

TEST(block_malformed_chains_fail_device_and_reset_recovers) {
    // Single-descriptor chain (no status byte).
    {
        BlockHarness h(pattern_image(512));
        h.driver->post(0, {TestDriver::ChainBuffer::in(blk_header(kBlkIn, 0))});
        EXPECT(h.dev->needs_reset());
        EXPECT(h.driver->take_used(0).empty());
        EXPECT(!h.dev->last_failure().empty());
    }
    // First descriptor writable.
    {
        BlockHarness h(pattern_image(512));
        h.driver->post(0, {TestDriver::ChainBuffer::out(16), TestDriver::ChainBuffer::out(1)});
        EXPECT(h.dev->needs_reset());
    }
    // Status descriptor is not a single byte.
    {
        BlockHarness h(pattern_image(512));
        h.driver->post(0, {TestDriver::ChainBuffer::in(blk_header(kBlkIn, 0)),
                           TestDriver::ChainBuffer::out(2)});
        EXPECT(h.dev->needs_reset());
    }
    // Header shorter than 16 bytes.
    {
        BlockHarness h(pattern_image(512));
        h.driver->post(0, {TestDriver::ChainBuffer::in(std::vector<uint8_t>(8, 0)),
                           TestDriver::ChainBuffer::out(1)});
        EXPECT(h.dev->needs_reset());
    }
    // FLUSH with extra data.
    {
        BlockHarness h(pattern_image(512));
        h.driver->post(0, {TestDriver::ChainBuffer::in(blk_header(kBlkFlush, 0)),
                           TestDriver::ChainBuffer::in(std::vector<uint8_t>(8, 0)),
                           TestDriver::ChainBuffer::out(1)});
        EXPECT(h.dev->needs_reset());
    }
    // GET_ID with a short writable buffer.
    {
        BlockHarness h(pattern_image(512));
        h.driver->post(0, {TestDriver::ChainBuffer::in(blk_header(kBlkGetId, 0)),
                           TestDriver::ChainBuffer::out(20)}); // missing status: shape fails first
        EXPECT(h.dev->needs_reset());
    }
    {
        BlockHarness h(pattern_image(512));
        h.driver->post(0, {TestDriver::ChainBuffer::in(blk_header(kBlkGetId, 0)),
                           TestDriver::ChainBuffer::out(19), TestDriver::ChainBuffer::out(1)});
        EXPECT(h.dev->needs_reset());
    }
    // IN with extra readable data reports IOERR rather than failing the device.
    {
        BlockHarness h(pattern_image(512));
        std::vector<uint8_t> mixed = blk_header(kBlkIn, 0);
        mixed.resize(24, 0);
        TestDriver::Posted p = h.driver->post(
            0, {TestDriver::ChainBuffer::in(mixed), TestDriver::ChainBuffer::out(512),
                TestDriver::ChainBuffer::out(1)});
        auto used = h.driver->take_used(0);
        EXPECT_EQ(used.size(), size_t(1));
        EXPECT_EQ(used[0].len, 1u);
        EXPECT_EQ(h.status_of(p), 1u);
        EXPECT(!h.dev->needs_reset());
    }

    // After a fault, reset and re-initialise restores full service.
    {
        BlockHarness h(pattern_image(512, 9));
        TestDriver::Posted bad = h.driver->post(0, {TestDriver::ChainBuffer::in(blk_header(kBlkIn, 0))});
        (void)bad;
        EXPECT(h.dev->needs_reset());
        h.driver->write32(mmio::kStatus, 0);
        EXPECT(!h.dev->needs_reset());
        h.reinit();
        EXPECT(h.dev->configured());
        TestDriver::Posted good = h.read_request(1, 0);
        auto used = h.driver->take_used(0);
        EXPECT_EQ(used.size(), size_t(1));
        EXPECT_EQ(used[0].len, 513u);
        EXPECT_EQ(h.status_of(good), 0u);    }
}

TEST(block_host_data_writes_keep_dma_onwrite) {
    BlockHarness h(pattern_image(1024, 7));

    // IN request: host writes 512 data bytes + 1 status byte; the used ring
    // publication adds three more hooked writes.
    {
        h.writes.clear();
        TestDriver::Posted in = h.read_request(1, 0);
        auto used = h.driver->take_used(0);
        EXPECT_EQ(used.size(), size_t(1));
        EXPECT_EQ(h.status_of(in), 0u);
        EXPECT(h.writes.size() >= size_t(5));
        bool saw_data = false, saw_status = false;
        for (const auto& entry : h.writes) {
            if (entry.first == in.gpa[1] && entry.second == 512) saw_data = true;
            if (entry.first == in.gpa[2] && entry.second == 1) saw_status = true;
        }
        EXPECT(saw_data);
        EXPECT(saw_status);
        // Used-ring entry writes are reported as well.
        const uint64_t used_gpa = h.driver->queue(0).used;
        bool saw_used_entry = false;
        for (const auto& entry : h.writes)
            if (entry.first == used_gpa + 4 && entry.second == 4) saw_used_entry = true;
        EXPECT(saw_used_entry);
    }

    // OUT request: guest wrote the data; the host only writes the status byte
    // and the used ring, so the data buffer must never appear in OnWrite.
    {
        h.writes.clear();
        std::vector<uint8_t> data(512, 0x5a);
        TestDriver::Posted out = h.write_request(0, data);
        auto used = h.driver->take_used(0);
        EXPECT_EQ(used.size(), size_t(1));
        EXPECT_EQ(h.status_of(out), 0u);
        for (const auto& entry : h.writes) EXPECT(entry.first != out.gpa[1]);
        bool saw_status = false;
        for (const auto& entry : h.writes)
            if (entry.first == out.gpa[2] && entry.second == 1) saw_status = true;
        EXPECT(saw_status);
    }
}

TEST(block_private_disk_isolation_and_reset_persistence) {
    FlatMemory mem(1u << 20);
    Dma dma(&mem, {});
    VirtioBlockDevice a(dma, BlockDisk(1024));
    VirtioBlockDevice b(dma, BlockDisk(1024));

    TestDriver da(mem, a);
    da.initialize(1, 16);
    TestDriver db(mem, b);
    db.initialize(1, 16);

    // Write sector 0 on A through the virtqueue.
    std::vector<uint8_t> payload(512, 0x42);
    std::vector<uint8_t> header(16, 0);
    store_le32(header.data(), kBlkOut);
    store_le64(header.data() + 8, 0);
    TestDriver::Posted out = da.post(0, {TestDriver::ChainBuffer::in(header),
                TestDriver::ChainBuffer::in(payload), TestDriver::ChainBuffer::out(1)});
    auto used = da.take_used(0);
    EXPECT_EQ(used.size(), size_t(1));
    EXPECT_EQ(da.raw(out.gpa[2])[0], 0u);
    EXPECT_EQ(a.disk().bytes()[0], 0x42);
    // B's private disk is untouched.
    for (uint8_t byte : b.disk().bytes()) EXPECT_EQ(byte, uint8_t(0));

    // Reset keeps the private disk content but drops the queue configuration.
    da.write32(mmio::kStatus, 0);
    EXPECT(!a.configured());
    EXPECT_EQ(a.disk().bytes()[0], 0x42);
    da.initialize(1, 16);
    EXPECT(a.configured());

    std::vector<uint8_t> read_header(16, 0);
    store_le32(read_header.data(), kBlkIn);
    TestDriver::Posted in = da.post(0, {TestDriver::ChainBuffer::in(read_header),
                                        TestDriver::ChainBuffer::out(512),
                                        TestDriver::ChainBuffer::out(1)});
    used = da.take_used(0);
    EXPECT_EQ(used.size(), size_t(1));
    EXPECT_EQ(da.raw(in.gpa[2])[0], 0u);
    EXPECT_EQ(da.raw(in.gpa[1])[0], 0x42);
    EXPECT_EQ(da.raw(in.gpa[1])[511], 0x42);
}
