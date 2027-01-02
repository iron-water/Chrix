// Minimal MMIO device seam for the standalone WHP Linux VMM.
//
// Owner: P1-01 (native/whp/linux/). Device code (native/whp/devices/) only
// needs to implement MmioDevice::read/write with widths 1, 2 or 4 and call
// the IRQ callback it is given with level semantics (assert/deassert).
#pragma once

#include <cstdint>
#include <functional>
#include <vector>

namespace chrix::whp::linuxvm {

// Widths passed to MmioDevice are always 1, 2 or 4 bytes. offset is relative
// to the device's own window (0-based).
struct MmioDevice {
    virtual ~MmioDevice() = default;
    virtual uint64_t read(uint64_t offset, unsigned width) = 0;
    virtual void write(uint64_t offset, unsigned width, uint64_t value) = 0;
};

// Level-triggered GSI line callback: true = assert, false = deassert.
using IrqLevelFn = std::function<void(uint32_t gsi, bool level)>;

// Fixed virtio-mmio window convention (matches QEMU x86 microvm):
//   base = 0xFEB00000 + slot * 0x1000, slot 0..7
//   GSI  = 5 + slot  (IOAPIC pin 5..12, level, active high)
inline constexpr uint64_t kVirtioMmioBase = 0xFEB00000ull;
inline constexpr uint64_t kVirtioMmioStride = 0x1000ull;
inline constexpr uint32_t kVirtioMmioSlots = 8;
inline constexpr uint32_t kVirtioMmioGsiBase = 5;

class MmioBus {
public:
    struct Entry {
        uint64_t base;
        uint64_t size;
        MmioDevice* dev;
    };

    void Add(uint64_t base, uint64_t size, MmioDevice* dev) {
        entries_.push_back(Entry{base, size, dev});
    }

    bool Empty() const { return entries_.empty(); }

    // Returns true when the GPA range belongs to a device. Widths 1/2/4 are
    // forwarded as-is; 8-byte accesses are split into two 4-byte halves.
    bool Read(uint64_t gpa, unsigned width, uint64_t& value) {
        MmioDevice* dev = nullptr;
        uint64_t off = 0;
        if (!Lookup(gpa, width, dev, off)) return false;
        if (width == 8) {
            uint64_t hi = dev->read(off + 4, 4);
            uint64_t lo = dev->read(off, 4);
            value = lo | (hi << 32);
            return true;
        }
        value = dev->read(off, width);
        return true;
    }

    bool Write(uint64_t gpa, unsigned width, uint64_t value) {
        MmioDevice* dev = nullptr;
        uint64_t off = 0;
        if (!Lookup(gpa, width, dev, off)) return false;
        if (width == 8) {
            dev->write(off, 4, value & 0xFFFFFFFFull);
            dev->write(off + 4, 4, value >> 32);
            return true;
        }
        dev->write(off, width, value);
        return true;
    }

private:
    bool Lookup(uint64_t gpa, unsigned width, MmioDevice*& dev, uint64_t& off) const {
        for (const auto& e : entries_) {
            if (gpa >= e.base && gpa + width <= e.base + e.size) {
                dev = e.dev;
                off = gpa - e.base;
                return true;
            }
        }
        return false;
    }

    std::vector<Entry> entries_;
};

}  // namespace chrix::whp::linuxvm
