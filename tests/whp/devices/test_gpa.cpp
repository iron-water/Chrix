// SPDX-License-Identifier: GPL-2.0-or-later
// Checked GPA interface and Dma.OnWrite contract.
#include "test_support.h"

#include <limits>
#include <utility>

using namespace chrix::whp::devices;
using namespace chrix::whp::tests;

namespace {

// Memory where only the first `writable_limit` bytes accept host writes.
class GuardedMemory final : public GuestMemory {
public:
    explicit GuardedMemory(size_t size, size_t writable_limit)
        : bytes_(size, 0), writable_limit_(writable_limit) {}

    bool mapped(uint64_t gpa, uint64_t len, bool write) const noexcept override {
        const uint64_t total = bytes_.size();
        if (gpa > total || len > total - gpa) return false;
        if (write && gpa + len > writable_limit_) return false;
        return true;
    }
    bool read(uint64_t gpa, void* dst, size_t len) const noexcept override {
        if (!mapped(gpa, len, false)) return false;
        if (len != 0) std::memcpy(dst, bytes_.data() + gpa, len);
        return true;
    }
    bool write(uint64_t gpa, const void* src, size_t len) noexcept override {
        if (!mapped(gpa, len, true)) return false;
        if (len != 0) std::memcpy(bytes_.data() + gpa, src, len);
        return true;
    }
    std::vector<uint8_t> bytes_;

private:
    size_t writable_limit_;
};

} // namespace

TEST(gpa_flat_memory_range_checks) {
    FlatMemory mem(64);
    EXPECT(mem.mapped(0, 64, false));
    EXPECT(mem.mapped(0, 64, true));
    EXPECT(mem.mapped(64, 0, false));
    EXPECT(!mem.mapped(65, 0, false));
    EXPECT(!mem.mapped(1, 64, false));
    EXPECT(mem.mapped(63, 1, true));
    EXPECT(!mem.mapped(std::numeric_limits<uint64_t>::max(), 1, false));

    const uint8_t pattern[4] = {1, 2, 3, 4};
    EXPECT(mem.write(60, pattern, 4));
    uint8_t back[4] = {};
    EXPECT(mem.read(60, back, 4));
    EXPECT_EQ(std::memcmp(back, pattern, 4), 0);

    // A rejected write must not modify memory.
    EXPECT(!mem.write(61, pattern, 4));
    uint8_t tail[4] = {};
    EXPECT(mem.read(60, tail, 4));
    EXPECT_EQ(tail[0], 1);
    EXPECT_EQ(tail[1], 2);
    EXPECT_EQ(tail[2], 3);
    EXPECT_EQ(tail[3], 4);
}

TEST(dma_checked_reads_and_writes) {
    FlatMemory mem(128);
    std::vector<std::pair<uint64_t, uint64_t>> writes;
    Dma dma(&mem, [&](uint64_t gpa, uint64_t len) { writes.emplace_back(gpa, len); });

    EXPECT(dma.valid(0, 128, true));
    EXPECT(!dma.valid(121, 8, true));
    EXPECT(!dma.valid(std::numeric_limits<uint64_t>::max(), 2, false));
    EXPECT(dma.valid(128, 0, false));
    EXPECT(!dma.valid(129, 0, false));

    EXPECT(dma.write_u32(0x10, 0x11223344u));
    EXPECT_EQ(mem.data()[0x10], 0x44);
    EXPECT_EQ(mem.data()[0x13], 0x11);
    uint32_t v32 = 0;
    EXPECT(dma.read_u32(0x10, v32));
    EXPECT_EQ(v32, 0x11223344u);

    EXPECT(dma.write_u64(0x18, 0x0102030405060708ull));
    uint64_t v64 = 0;
    EXPECT(dma.read_u64(0x18, v64));
    EXPECT_EQ(v64, 0x0102030405060708ull);
    EXPECT(dma.write_u16(0x20, 0xbeefu));
    uint16_t v16 = 0;
    EXPECT(dma.read_u16(0x20, v16));
    EXPECT_EQ(v16, 0xbeefu);
    EXPECT(dma.write_u8(0x22, 0x7fu));
    uint8_t v8 = 0;
    EXPECT(dma.read_u8(0x22, v8));
    EXPECT_EQ(v8, 0x7fu);

    // Out-of-range accesses fail and never touch memory or the hook.
    const size_t before = writes.size();
    EXPECT(!dma.write_u64(0x7c, 0xffffffffffffffffull)); // 0x7c + 8 > 128
    EXPECT(!dma.write_u32(std::numeric_limits<uint64_t>::max(), 1));
    EXPECT(!dma.write(120, "\x01\x02\x03\x04\x05\x06\x07\x08\x09", 9));
    EXPECT_EQ(writes.size(), before);
    uint64_t untouched = 0;
    EXPECT(dma.read_u64(0x78, untouched));
    EXPECT_EQ(untouched, 0u);
    EXPECT_EQ(mem.data()[0x7c], 0);
}

TEST(dma_on_write_hook_reports_exact_ranges) {
    FlatMemory mem(256);
    std::vector<std::pair<uint64_t, uint64_t>> writes;
    Dma dma(&mem, [&](uint64_t gpa, uint64_t len) { writes.emplace_back(gpa, len); });

    const uint8_t data[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    EXPECT(dma.write(0x20, data, 8));
    EXPECT_EQ(writes.size(), size_t(1));
    EXPECT_EQ(writes[0].first, uint64_t(0x20));
    EXPECT_EQ(writes[0].second, uint64_t(8));

    // Failed range: no hook.
    EXPECT(!dma.write(0xfc, data, 8));
    EXPECT_EQ(writes.size(), size_t(1));

    // Zero length: no hook, still valid at the end of RAM.
    EXPECT(dma.write(0x100, data, 0));
    EXPECT_EQ(writes.size(), size_t(1));

    EXPECT(dma.write_u16(0x40, 0x1234));
    EXPECT_EQ(writes.size(), size_t(2));
    EXPECT_EQ(writes[1].first, uint64_t(0x40));
    EXPECT_EQ(writes[1].second, uint64_t(2));

    // Copies of Dma share memory and hook.
    Dma copy = dma;
    EXPECT(copy.write_u8(0x50, 0xaa));
    EXPECT_EQ(writes.size(), size_t(3));
    EXPECT_EQ(writes[2].first, uint64_t(0x50));
    EXPECT_EQ(writes[2].second, uint64_t(1));
    EXPECT_EQ(mem.data()[0x50], 0xaa);
}

TEST(dma_rejects_missing_memory_and_protected_ranges) {
    Dma detached;
    EXPECT(detached.memory() == nullptr);
    EXPECT(!detached.valid(0, 1, false));
    uint8_t byte = 0;
    EXPECT(!detached.read(0, &byte, 1));
    EXPECT(!detached.write(0, &byte, 1));

    GuardedMemory guarded(128, 64);
    std::vector<std::pair<uint64_t, uint64_t>> writes;
    Dma dma(&guarded, [&](uint64_t gpa, uint64_t len) { writes.emplace_back(gpa, len); });

    EXPECT(dma.read(64, &byte, 1)); // reads are allowed past the write limit
    EXPECT(dma.write(60, &byte, 4)); // within the writable prefix
    EXPECT_EQ(writes.size(), size_t(1));
    EXPECT(!dma.write(62, &byte, 4)); // straddles the write limit
    EXPECT_EQ(writes.size(), size_t(1));
    EXPECT_EQ(guarded.bytes_[64], 0);
}

TEST(dma_hook_supports_resetting_and_null_memory) {
    FlatMemory mem(32);
    int calls = 0;
    Dma dma(&mem, [&](uint64_t, uint64_t) { ++calls; });
    EXPECT(dma.write_u8(0, 1));
    EXPECT_EQ(calls, 1);
    dma.set_on_write({});
    EXPECT(dma.write_u8(1, 1));
    EXPECT_EQ(calls, 1);
    dma.attach(nullptr);
    EXPECT(!dma.write_u8(2, 1));
    std::vector<std::pair<uint64_t, uint64_t>> writes;
    dma.attach(&mem, [&](uint64_t gpa, uint64_t len) { writes.emplace_back(gpa, len); });
    EXPECT(dma.write_u16(4, 0xabcd));
    EXPECT_EQ(writes.size(), size_t(1));
    EXPECT_EQ(writes[0].first, uint64_t(4));
    EXPECT_EQ(writes[0].second, uint64_t(2));
}
