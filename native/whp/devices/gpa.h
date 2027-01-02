// SPDX-License-Identifier: GPL-2.0-or-later
// Checked guest-physical-address access for the WHP virtio device stack.
//
// Every device read and write of guest memory goes through GuestMemory (range
// checked) wrapped by Dma.  A Dma write is the only way a device (or the VMM on
// a device's behalf) stores into guest RAM, and every successful Dma write
// invokes the Dma.OnWrite hook.  Dirty-page tracking for incremental snapshots
// relies on that hook: the byte range reported here is unioned with the WHP
// GPA dirty bitmap, so VMM-side DMA writes (disk fill, network receive, used
// ring publication) are never missed.
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <utility>
#include <vector>

namespace chrix::whp::devices {

// Contract implemented by the VMM's guest RAM (or by FlatMemory in tests).
// Implementations must reject any range outside mapped guest RAM rather than
// clamping or wrapping.
class GuestMemory {
public:
    virtual ~GuestMemory() = default;

    // True when [gpa, gpa+len) lies entirely inside guest RAM.  `write` selects
    // a writable mapping (guest RAM is normally readable and writable).
    virtual bool mapped(uint64_t gpa, uint64_t len, bool write) const noexcept = 0;
    // Copy guest RAM into `dst`; false when the range is not mapped.
    virtual bool read(uint64_t gpa, void* dst, size_t len) const noexcept = 0;
    // Copy `src` into guest RAM; false when the range is not mapped (nothing is
    // written in that case).
    virtual bool write(uint64_t gpa, const void* src, size_t len) noexcept = 0;
};

// Contiguous byte-vector RAM used by tests and by small host-side harnesses.
class FlatMemory final : public GuestMemory {
public:
    explicit FlatMemory(size_t size = 0) : bytes_(size, 0) {}
    explicit FlatMemory(std::vector<uint8_t> bytes) : bytes_(std::move(bytes)) {}

    size_t size() const noexcept { return bytes_.size(); }
    uint8_t* data() noexcept { return bytes_.data(); }
    const uint8_t* data() const noexcept { return bytes_.data(); }
    void resize(size_t size) { bytes_.resize(size, 0); }

    bool mapped(uint64_t gpa, uint64_t len, bool write) const noexcept override {
        (void)write;
        const uint64_t total = static_cast<uint64_t>(bytes_.size());
        return gpa <= total && len <= total - gpa;
    }
    bool read(uint64_t gpa, void* dst, size_t len) const noexcept override {
        if (!mapped(gpa, len, false)) return false;
        if (len != 0) std::memcpy(dst, bytes_.data() + static_cast<size_t>(gpa), len);
        return true;
    }
    bool write(uint64_t gpa, const void* src, size_t len) noexcept override {
        if (!mapped(gpa, len, true)) return false;
        if (len != 0) std::memcpy(bytes_.data() + static_cast<size_t>(gpa), src, len);
        return true;
    }

private:
    std::vector<uint8_t> bytes_;
};

// Checked little-endian DMA accessor for one device (or for a group of devices
// sharing a dirty-tracking hook).  Copies by value; all copies share the
// underlying GuestMemory and invoke the same hook.
class Dma {
public:
    using WriteHook = std::function<void(uint64_t gpa, uint64_t len)>;

    Dma() = default;
    Dma(GuestMemory* memory, WriteHook on_write = {}) : memory_(memory), on_write_(std::move(on_write)) {}

    void attach(GuestMemory* memory, WriteHook on_write = {}) {
        memory_ = memory;
        on_write_ = std::move(on_write);
    }
    void set_on_write(WriteHook on_write) { on_write_ = std::move(on_write); }
    GuestMemory* memory() const noexcept { return memory_; }

    // Range check before touching guest memory.
    bool valid(uint64_t gpa, uint64_t len, bool write) const noexcept {
        return memory_ != nullptr && memory_->mapped(gpa, len, write);
    }
    bool read(uint64_t gpa, void* dst, size_t len) const noexcept {
        if (!memory_ || !memory_->mapped(gpa, len, false)) return false;
        return memory_->read(gpa, dst, len);
    }
    // Writes guest memory and reports [gpa, gpa+len) through OnWrite.  Returns
    // false (and calls no hook) when the range is not mapped.
    bool write(uint64_t gpa, const void* src, size_t len) const noexcept {
        if (!memory_) return false;
        if (!memory_->mapped(gpa, len, true)) return false;
        if (!memory_->write(gpa, src, len)) return false;
        if (on_write_ && len != 0) on_write_(gpa, static_cast<uint64_t>(len));
        return true;
    }

    // Little-endian typed helpers.  There is no host struct overlay: every
    // access is bounds checked and endianness is explicit.
    bool read_u8(uint64_t gpa, uint8_t& out) const noexcept {
        return read(gpa, &out, 1);
    }
    bool read_u16(uint64_t gpa, uint16_t& out) const noexcept {
        uint8_t b[2];
        if (!read(gpa, b, 2)) return false;
        out = static_cast<uint16_t>(uint16_t(b[0]) | (uint16_t(b[1]) << 8));
        return true;
    }
    bool read_u32(uint64_t gpa, uint32_t& out) const noexcept {
        uint8_t b[4];
        if (!read(gpa, b, 4)) return false;
        out = uint32_t(b[0]) | (uint32_t(b[1]) << 8) | (uint32_t(b[2]) << 16) | (uint32_t(b[3]) << 24);
        return true;
    }
    bool read_u64(uint64_t gpa, uint64_t& out) const noexcept {
        uint8_t b[8];
        if (!read(gpa, b, 8)) return false;
        out = 0;
        for (int i = 7; i >= 0; --i) out = (out << 8) | b[i];
        return true;
    }
    bool write_u8(uint64_t gpa, uint8_t value) const noexcept { return write(gpa, &value, 1); }
    bool write_u16(uint64_t gpa, uint16_t value) const noexcept {
        uint8_t b[2] = {uint8_t(value), uint8_t(value >> 8)};
        return write(gpa, b, 2);
    }
    bool write_u32(uint64_t gpa, uint32_t value) const noexcept {
        uint8_t b[4] = {uint8_t(value), uint8_t(value >> 8), uint8_t(value >> 16), uint8_t(value >> 24)};
        return write(gpa, b, 4);
    }
    bool write_u64(uint64_t gpa, uint64_t value) const noexcept {
        uint8_t b[8];
        for (int i = 0; i < 8; ++i) b[i] = uint8_t(value >> (8 * i));
        return write(gpa, b, 8);
    }

private:
    GuestMemory* memory_ = nullptr;
    WriteHook on_write_;
};

// Same little-endian helpers for plain byte buffers.
inline uint16_t load_le16(const uint8_t* p) noexcept {
    return static_cast<uint16_t>(uint16_t(p[0]) | (uint16_t(p[1]) << 8));
}
inline uint32_t load_le32(const uint8_t* p) noexcept {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}
inline uint64_t load_le64(const uint8_t* p) noexcept {
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i) v = (v << 8) | p[i];
    return v;
}
inline void store_le16(uint8_t* p, uint16_t v) noexcept {
    p[0] = uint8_t(v);
    p[1] = uint8_t(v >> 8);
}
inline void store_le32(uint8_t* p, uint32_t v) noexcept {
    p[0] = uint8_t(v);
    p[1] = uint8_t(v >> 8);
    p[2] = uint8_t(v >> 16);
    p[3] = uint8_t(v >> 24);
}
inline void store_le64(uint8_t* p, uint64_t v) noexcept {
    for (int i = 0; i < 8; ++i) p[i] = uint8_t(v >> (8 * i));
}

} // namespace chrix::whp::devices
