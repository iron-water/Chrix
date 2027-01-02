// SPDX-License-Identifier: GPL-2.0-or-later
// Virtio split virtqueue: geometry validation, descriptor-chain validation and
// used-ring publication.  No device policy lives here; every access goes
// through the checked Dma interface.
#pragma once

#include <cstdint>
#include <vector>

#include "gpa.h"

namespace chrix::whp::devices {

struct GpaRange {
    uint64_t base = 0;
    uint64_t size = 0;
};

inline bool ranges_overlap(uint64_t a, uint64_t a_size, uint64_t b, uint64_t b_size) noexcept {
    if (a_size == 0 || b_size == 0) return false;
    return a <= b ? (b - a < a_size) : (a - b < b_size);
}
inline bool ranges_overlap(const GpaRange& a, const GpaRange& b) noexcept {
    return ranges_overlap(a.base, a.size, b.base, b.size);
}

enum class RingError {
    None = 0,
    NotReady,
    Empty,
    BadGeometry,
    RingOverlap,
    AvailOverflow,
    BadDescriptor,
    DescriptorCycle,
    BadFlags,
    BadLength,
    OutOfRange,
    RingInterference,
    BadDirection,
    BadUsedLength,
};
const char* to_string(RingError error) noexcept;

struct Segment {
    uint64_t gpa = 0;
    uint32_t size = 0;
    bool writable = false;
};

// One validated descriptor chain: all device-readable segments precede all
// device-writable segments, every range is inside guest RAM and no payload
// overlaps a live virtqueue ring.
struct RingChain {
    uint16_t head = 0;
    std::vector<Segment> parts;

    uint32_t readable_bytes() const noexcept;
    uint32_t writable_bytes() const noexcept;

    // Concatenate the device-readable stream.
    bool read(const Dma& dma, std::vector<uint8_t>& out) const;
    // Copy `len` bytes at logical offset `offset` of the device-readable stream.
    bool read_from(const Dma& dma, uint64_t offset, void* dst, size_t len) const;
    // Scatter `len` bytes into the device-writable stream (in descriptor order).
    // Each store goes through Dma::write and therefore fires Dma.OnWrite.
    bool write(const Dma& dma, const uint8_t* src, size_t len) const;
    // Virtio status-byte convention: the final descriptor is one writable byte.
    bool write_last_byte(const Dma& dma, uint8_t value) const;
};

// Split virtqueue state.  Fields before the methods are written by the
// transport (from driver registers); the methods never throw.
class SplitQueue {
public:
    static constexpr uint32_t kAbsoluteMax = 1024;
    static constexpr uint32_t kMaxChainBytes = 2u * 1024u * 1024u;
    static constexpr uint16_t kAvailFlagNoInterrupt = 1;

    bool ready = false;
    uint32_t max_size = 128; // QueueNumMax advertised to the driver
    uint32_t num = 0;        // driver QueueNum
    uint64_t desc = 0;       // descriptor table GPA
    uint64_t avail = 0;      // driver (avail) ring GPA
    uint64_t used = 0;       // device (used) ring GPA
    uint16_t next_avail = 0; // next avail index the device will consume
    uint16_t used_idx = 0;   // next used index the device will publish

    // Reset driver configuration; the transport limit max_size is kept.
    void reset() noexcept;

    // Validate QueueNum / ring addresses against guest RAM and the rings of
    // the other enabled queues, then mark the queue ready.
    RingError enable(const Dma& dma, const std::vector<GpaRange>& other_rings);

    // Inspect the next pending chain without consuming it.  `protected_rings`
    // are all live rings (including this queue's); a payload may not alias any.
    RingError peek(const Dma& dma, RingChain& chain, const std::vector<GpaRange>& protected_rings) const;

    // Advance past a peeked chain (after the device accepted it).
    void claim() noexcept { next_avail = static_cast<uint16_t>(next_avail + 1); }

    // Publish a used entry {head, written} and bump used.idx.  `written` must
    // fit in the chain's device-writable bytes.
    RingError complete(const Dma& dma, const RingChain& chain, uint32_t written);

    bool has_pending(const Dma& dma) const noexcept;
    bool settled(const Dma& dma) const noexcept;
    void append_ranges(std::vector<GpaRange>& out) const;
    std::vector<GpaRange> ranges() const;
};

} // namespace chrix::whp::devices
