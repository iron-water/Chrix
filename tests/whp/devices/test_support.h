// SPDX-License-Identifier: GPL-2.0-or-later
// Minimal self-contained test harness + software virtio-mmio driver for the
// WHP devices tests.  No external test framework; compiles with MSVC cl.
#pragma once

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <deque>
#include <exception>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

#include "devices.h"

namespace chrix::whp::tests {

using namespace chrix::whp::devices;

struct TestState {
    int checks = 0;
    int failures = 0;
    const char* current = "";
};

inline TestState& state() {
    static TestState s;
    return s;
}

using TestFn = void (*)();
struct TestEntry {
    const char* name;
    TestFn fn;
};
inline std::vector<TestEntry>& registry() {
    static std::vector<TestEntry> entries;
    return entries;
}
struct TestRegistrar {
    TestRegistrar(const char* name, TestFn fn) { registry().push_back({name, fn}); }
};

inline const char* short_file(const char* path) {
    const char* slash = std::strrchr(path, '\\');
    if (slash == nullptr) slash = std::strrchr(path, '/');
    return slash != nullptr ? slash + 1 : path;
}

inline std::string show(bool v) { return v ? "true" : "false"; }
template <typename T>
std::string show(const T& v) {
    if constexpr (std::is_enum_v<T>) return std::to_string(static_cast<long long>(v));
    else if constexpr (std::is_integral_v<T>) return std::to_string(v);
    else if constexpr (std::is_same_v<T, std::string>) return v;
    else if constexpr (std::is_same_v<T, const char*>) return v != nullptr ? v : "(null)";
    else return "<?>";
}

template <typename A, typename B>
void expect_eq(const char* file, int line, const char* ea, const char* eb, const A& a, const B& b) {
    TestState& s = state();
    ++s.checks;
    if (a == b) return;
    ++s.failures;
    std::cerr << "FAIL " << short_file(file) << ':' << line << " [" << s.current << "] " << ea
              << " == " << eb << " (" << show(a) << " vs " << show(b) << ")\n";
}

#define EXPECT(cond)                                                                           \
    do {                                                                                       \
        ++::chrix::whp::tests::state().checks;                                                 \
        if (!(cond)) {                                                                         \
            ++::chrix::whp::tests::state().failures;                                           \
            std::cerr << "FAIL " << ::chrix::whp::tests::short_file(__FILE__) << ':' << __LINE__ \
                      << " [" << ::chrix::whp::tests::state().current << "] " #cond "\n";       \
        }                                                                                      \
    } while (0)

#define EXPECT_EQ(a, b) \
    ::chrix::whp::tests::expect_eq(__FILE__, __LINE__, #a, #b, (a), (b))

#define TEST(name)                                                    \
    static void name();                                               \
    static ::chrix::whp::tests::TestRegistrar reg_##name(#name, name); \
    static void name()

// Software virtio-mmio driver used by the tests.  It allocates queues and
// buffers from a FlatMemory bump allocator, posts descriptor chains exactly
// like a guest driver would, and reads back the used ring.
class TestDriver {
public:
    struct DriverQueue {
        uint32_t num = 0;
        uint64_t desc = 0;
        uint64_t avail = 0;
        uint64_t used = 0;
        uint16_t avail_idx = 0;
        uint16_t next_used = 0;
        std::vector<uint16_t> free_descs;
        std::vector<std::pair<uint32_t, std::vector<uint16_t>>> posted;
    };
    struct ChainBuffer {
        std::vector<uint8_t> bytes;
        bool writable = false;

        static ChainBuffer in(std::vector<uint8_t> data) { return ChainBuffer{std::move(data), false}; }
        static ChainBuffer out(size_t size) { return ChainBuffer{std::vector<uint8_t>(size, 0), true}; }
    };
    struct Posted {
        uint16_t head = 0;
        std::vector<uint64_t> gpa;
        std::vector<uint32_t> size;
    };
    struct UsedEntry {
        uint32_t id = 0;
        uint32_t len = 0;
    };

    TestDriver(FlatMemory& mem, VirtioMmioDevice& device)
        : mem_(&mem), dev_(&device), next_(0x1000) {}

    TestDriver(FlatMemory& mem, VirtioMmioBus& bus, uint64_t base, VirtioMmioDevice& device)
        : mem_(&mem), dev_(&device), bus_(&bus), base_(base), next_(0x1000) {}

    TestDriver(FlatMemory& mem, DeviceSet& set, uint32_t slot, VirtioMmioDevice& device)
        : mem_(&mem), dev_(&device), set_(&set), slot_(slot), next_(0x1000) {}

    // -- memory helpers ---------------------------------------------------
    uint64_t alloc(uint64_t size, uint64_t align = 16) {
        next_ = (next_ + align - 1) & ~(align - 1);
        const uint64_t gpa = next_;
        next_ += size == 0 ? 1 : size;
        if (next_ > mem_->size())
            throw std::runtime_error("test driver out of memory");
        return gpa;
    }
    uint64_t next_free() const noexcept { return next_; }
    void set_next_free(uint64_t gpa) noexcept { next_ = gpa; }
    uint8_t* raw(uint64_t gpa) { return mem_->data() + gpa; }
    const uint8_t* raw(uint64_t gpa) const { return mem_->data() + gpa; }
    uint32_t guest_u32(uint64_t gpa) const { return load_le32(mem_->data() + gpa); }
    uint16_t guest_u16(uint64_t gpa) const { return load_le16(mem_->data() + gpa); }
    std::vector<uint8_t> guest_bytes(uint64_t gpa, size_t len) const {
        return std::vector<uint8_t>(mem_->data() + gpa, mem_->data() + gpa + len);
    }
    void guest_poke(uint64_t gpa, const void* src, size_t len) {
        std::memcpy(mem_->data() + gpa, src, len);
    }

    // -- MMIO helpers -----------------------------------------------------
    uint32_t read32(uint32_t offset) { return read_mmio(offset, 4); }
    void write32(uint32_t offset, uint32_t value) { write_mmio(offset, 4, value); }
    uint32_t read_mmio(uint32_t offset, unsigned width) {
        if (set_ != nullptr) {
            uint32_t value = 0;
            set_->mmio_read(slot_, offset, width, value);
            return value;
        }
        if (bus_ != nullptr) {
            uint32_t value = 0;
            bus_->read(base_ + offset, width, value);
            return value;
        }
        return dev_->mmio_read(offset, width);
    }
    void write_mmio(uint32_t offset, unsigned width, uint32_t value) {
        if (set_ != nullptr) {
            set_->mmio_write(slot_, offset, width, value);
            return;
        }
        if (bus_ != nullptr) {
            bus_->write(base_ + offset, width, value);
            return;
        }
        dev_->mmio_write(offset, width, value);
    }

    // -- virtio-mmio initialisation --------------------------------------
    // Full modern handshake per virtio-mmio v2.  Uses `feature_mask` on the
    // low feature word and accepts the device's high word (VERSION_1).
    void initialize(uint32_t queue_count, uint32_t queue_size = 16,
                    uint32_t feature_mask = 0xffffffffu) {
        write32(mmio::kStatus, 0);
        write32(mmio::kStatus, kStatusAcknowledge);
        write32(mmio::kStatus, kStatusAcknowledge | kStatusDriver);
        write32(mmio::kDeviceFeaturesSel, 0);
        const uint32_t offered_low = read32(mmio::kDeviceFeatures);
        write32(mmio::kDriverFeaturesSel, 0);
        write32(mmio::kDriverFeatures, offered_low & feature_mask);
        write32(mmio::kDeviceFeaturesSel, 1);
        const uint32_t offered_high = read32(mmio::kDeviceFeatures);
        write32(mmio::kDriverFeaturesSel, 1);
        write32(mmio::kDriverFeatures, offered_high);
        write32(mmio::kStatus, kStatusAcknowledge | kStatusDriver | kStatusFeaturesOk);
        for (uint32_t i = 0; i < queue_count; ++i) setup_queue(i, queue_size);
        write32(mmio::kStatus, kStatusAcknowledge | kStatusDriver | kStatusFeaturesOk | kStatusDriverOk);
        queue_count_ = queue_count;
        initialized_ = true;
    }

    void setup_queue(uint32_t index, uint32_t size) {
        if (index >= queues_.size()) queues_.resize(index + 1);
        DriverQueue& q = queues_[index];
        q = DriverQueue{};
        q.num = size;
        q.desc = alloc(uint64_t(size) * 16, 16);
        q.avail = alloc(4 + uint64_t(size) * 2, 4);
        q.used = alloc(4 + uint64_t(size) * 8, 4);
        for (uint32_t i = size; i > 0; --i) q.free_descs.push_back(static_cast<uint16_t>(i - 1));
        std::memset(mem_->data() + q.desc, 0, uint64_t(size) * 16);
        std::memset(mem_->data() + q.avail, 0, 4 + uint64_t(size) * 2);
        std::memset(mem_->data() + q.used, 0, 4 + uint64_t(size) * 8);
        write32(mmio::kQueueSel, index);
        write32(mmio::kQueueNum, size);
        write32(mmio::kQueueDescLow, static_cast<uint32_t>(q.desc));
        write32(mmio::kQueueDescHigh, static_cast<uint32_t>(q.desc >> 32));
        write32(mmio::kQueueDriverLow, static_cast<uint32_t>(q.avail));
        write32(mmio::kQueueDriverHigh, static_cast<uint32_t>(q.avail >> 32));
        write32(mmio::kQueueDeviceLow, static_cast<uint32_t>(q.used));
        write32(mmio::kQueueDeviceHigh, static_cast<uint32_t>(q.used >> 32));
        write32(mmio::kQueueReady, 1);
    }

    bool initialized() const noexcept { return initialized_; }

    // Re-run the handshake after the guest wrote status 0; the bump allocator
    // keeps moving forward so stale rings are never reused.
    void reinitialize(uint32_t queue_count, uint32_t queue_size = 16,
                      uint32_t feature_mask = 0xffffffffu) {
        queues_.clear();
        initialized_ = false;
        initialize(queue_count, queue_size, feature_mask);
    }

    DriverQueue& queue(uint32_t index) { return queues_.at(index); }
    const DriverQueue& queue(uint32_t index) const { return queues_.at(index); }

    // -- chain posting ----------------------------------------------------
    Posted post(uint32_t queue_index, const std::vector<ChainBuffer>& buffers, bool notify = true) {
        DriverQueue& q = queues_.at(queue_index);
        if (buffers.empty()) throw std::runtime_error("empty chain");
        std::vector<uint16_t> ids;
        ids.reserve(buffers.size());
        Posted posted;
        posted.gpa.resize(buffers.size());
        posted.size.resize(buffers.size());
        for (size_t i = 0; i < buffers.size(); ++i) {
            if (q.free_descs.empty()) throw std::runtime_error("test driver out of descriptors");
            ids.push_back(q.free_descs.back());
            q.free_descs.pop_back();
            const size_t size = buffers[i].bytes.size();
            posted.size[i] = static_cast<uint32_t>(size);
            posted.gpa[i] = alloc(size == 0 ? 1 : size, 8);
            if (size != 0)
                std::memcpy(mem_->data() + posted.gpa[i], buffers[i].bytes.data(), size);
        }
        for (size_t i = 0; i < ids.size(); ++i) {
            uint8_t* d = mem_->data() + q.desc + uint64_t(ids[i]) * 16;
            store_le64(d, posted.gpa[i]);
            store_le32(d + 8, posted.size[i]);
            uint16_t flags = 0;
            if (i + 1 < ids.size()) flags |= 1; // NEXT
            if (buffers[i].writable) flags |= 2; // WRITE
            store_le16(d + 12, flags);
            store_le16(d + 14, (i + 1 < ids.size()) ? ids[i + 1] : 0);
        }
        posted.head = ids.front();
        q.posted.emplace_back(posted.head, ids);
        uint8_t* a = mem_->data() + q.avail;
        store_le16(a + 4 + uint64_t(q.avail_idx % q.num) * 2, posted.head);
        q.avail_idx = static_cast<uint16_t>(q.avail_idx + 1);
        store_le16(a + 2, q.avail_idx);
        if (notify) notify_queue(queue_index);
        return posted;
    }

    void notify_queue(uint32_t index) { write32(mmio::kQueueNotify, index); }

    std::vector<UsedEntry> take_used(uint32_t queue_index) {
        DriverQueue& q = queues_.at(queue_index);
        std::vector<UsedEntry> out;
        const uint8_t* u = mem_->data() + q.used;
        const uint16_t used_idx = load_le16(u + 2);
        while (q.next_used != used_idx) {
            const uint8_t* e = u + 4 + uint64_t(q.next_used % q.num) * 8;
            UsedEntry entry;
            entry.id = load_le32(e);
            entry.len = load_le32(e + 4);
            out.push_back(entry);
            for (auto it = q.posted.begin(); it != q.posted.end(); ++it) {
                if (it->first == entry.id) {
                    for (uint16_t id : it->second) q.free_descs.push_back(id);
                    q.posted.erase(it);
                    break;
                }
            }
            q.next_used = static_cast<uint16_t>(q.next_used + 1);
        }
        return out;
    }

    // Set avail flags (bit 0 = VIRTQ_AVAIL_F_NO_INTERRUPT).
    void set_avail_flags(uint32_t queue_index, uint16_t flags) {
        store_le16(mem_->data() + queues_.at(queue_index).avail, flags);
    }

private:
    FlatMemory* mem_ = nullptr;
    VirtioMmioDevice* dev_ = nullptr;
    VirtioMmioBus* bus_ = nullptr;
    DeviceSet* set_ = nullptr;
    uint32_t slot_ = 0;
    uint64_t base_ = 0;
    uint64_t next_ = 0x1000;
    uint32_t queue_count_ = 0;
    std::vector<DriverQueue> queues_;
    bool initialized_ = false;
};

// Build a raw virtio-vsock packet for tests.
inline std::vector<uint8_t> make_vsock_packet(uint64_t src_cid, uint64_t dst_cid, uint32_t src_port,
                                              uint32_t dst_port, uint16_t op, uint16_t type = 1,
                                              std::vector<uint8_t> payload = {},
                                              uint32_t buf_alloc = 256 * 1024, uint32_t fwd_cnt = 0,
                                              uint32_t flags = 0) {
    std::vector<uint8_t> packet(44 + payload.size(), 0);
    VsockHeader h;
    h.src_cid = src_cid;
    h.dst_cid = dst_cid;
    h.src_port = src_port;
    h.dst_port = dst_port;
    h.len = static_cast<uint32_t>(payload.size());
    h.type = type;
    h.op = op;
    h.flags = flags;
    h.buf_alloc = buf_alloc;
    h.fwd_cnt = fwd_cnt;
    store_vsock_header(packet.data(), h);
    if (!payload.empty()) std::memcpy(packet.data() + 44, payload.data(), payload.size());
    return packet;
}

} // namespace chrix::whp::tests
