// SPDX-License-Identifier: GPL-2.0-or-later
#include "virtio_ring.h"

#include <atomic>
#include <cstring>

namespace chrix::whp::devices {

const char* to_string(RingError error) noexcept {
    switch (error) {
        case RingError::None: return "none";
        case RingError::NotReady: return "queue not ready";
        case RingError::Empty: return "queue empty";
        case RingError::BadGeometry: return "bad queue geometry";
        case RingError::RingOverlap: return "overlapping rings";
        case RingError::AvailOverflow: return "avail overflow";
        case RingError::BadDescriptor: return "descriptor index out of range";
        case RingError::DescriptorCycle: return "descriptor cycle";
        case RingError::BadFlags: return "invalid descriptor flags";
        case RingError::BadLength: return "chain length limit";
        case RingError::OutOfRange: return "DMA outside guest RAM";
        case RingError::RingInterference: return "payload overlaps a ring";
        case RingError::BadDirection: return "readable descriptor after writable";
        case RingError::BadUsedLength: return "used length exceeds writable bytes";
    }
    return "unknown";
}

uint32_t RingChain::readable_bytes() const noexcept {
    uint32_t sum = 0;
    for (const Segment& s : parts)
        if (!s.writable) sum += s.size;
    return sum;
}

uint32_t RingChain::writable_bytes() const noexcept {
    uint32_t sum = 0;
    for (const Segment& s : parts)
        if (s.writable) sum += s.size;
    return sum;
}

bool RingChain::read(const Dma& dma, std::vector<uint8_t>& out) const {
    out.resize(readable_bytes());
    size_t at = 0;
    for (const Segment& s : parts) {
        if (s.writable) continue;
        if (s.size == 0) continue;
        if (!dma.read(s.gpa, out.data() + at, s.size)) return false;
        at += s.size;
    }
    return true;
}

bool RingChain::read_from(const Dma& dma, uint64_t offset, void* dst, size_t len) const {
    const uint64_t total = readable_bytes();
    if (offset > total || len > total - offset) return false;
    if (len == 0) return true;
    auto* out = static_cast<uint8_t*>(dst);
    size_t done = 0;
    uint64_t skip = offset;
    for (const Segment& s : parts) {
        if (s.writable || s.size == 0) continue;
        if (skip >= s.size) {
            skip -= s.size;
            continue;
        }
        const size_t take = static_cast<size_t>(
            (s.size - skip) < (len - done) ? (s.size - skip) : (len - done));
        if (!dma.read(s.gpa + skip, out + done, take)) return false;
        done += take;
        skip = 0;
        if (done == len) return true;
    }
    return done == len;
}

bool RingChain::write(const Dma& dma, const uint8_t* src, size_t len) const {
    if (len > writable_bytes()) return false;
    size_t done = 0;
    for (const Segment& s : parts) {
        if (!s.writable || s.size == 0 || done == len) continue;
        const size_t take = static_cast<size_t>((s.size < (len - done)) ? s.size : (len - done));
        if (!dma.write(s.gpa, src + done, take)) return false;
        done += take;
    }
    return done == len;
}

bool RingChain::write_last_byte(const Dma& dma, uint8_t value) const {
    if (parts.empty()) return false;
    const Segment& last = parts.back();
    if (!last.writable || last.size != 1) return false;
    return dma.write_u8(last.gpa, value);
}

void SplitQueue::reset() noexcept {
    ready = false;
    num = 0;
    desc = 0;
    avail = 0;
    used = 0;
    next_avail = 0;
    used_idx = 0;
}

RingError SplitQueue::enable(const Dma& dma, const std::vector<GpaRange>& other_rings) {
    if (num == 0 || num > max_size || num > kAbsoluteMax || (num & (num - 1)) != 0)
        return RingError::BadGeometry;
    if ((desc % 16) != 0 || (avail % 2) != 0 || (used % 4) != 0) return RingError::BadGeometry;

    const uint64_t desc_size = uint64_t(num) * 16;
    const uint64_t avail_size = 4 + uint64_t(num) * 2;
    const uint64_t used_size = 4 + uint64_t(num) * 8;
    if (!dma.valid(desc, desc_size, true) || !dma.valid(avail, avail_size, true) ||
        !dma.valid(used, used_size, true))
        return RingError::OutOfRange;

    const GpaRange mine[3] = {{desc, desc_size}, {avail, avail_size}, {used, used_size}};
    for (int i = 0; i < 3; ++i)
        for (int j = 0; j < i; ++j)
            if (ranges_overlap(mine[i], mine[j])) return RingError::RingOverlap;
    for (const GpaRange& other : other_rings)
        for (const GpaRange& own : mine)
            if (ranges_overlap(own, other)) return RingError::RingOverlap;

    ready = true;
    next_avail = 0;
    used_idx = 0;
    return RingError::None;
}

RingError SplitQueue::peek(const Dma& dma, RingChain& chain,
                           const std::vector<GpaRange>& protected_rings) const {
    chain.parts.clear();
    chain.head = 0;
    if (!ready) return RingError::NotReady;

    uint16_t avail_idx = 0;
    if (!dma.read_u16(avail + 2, avail_idx)) return RingError::OutOfRange;
    std::atomic_thread_fence(std::memory_order_acquire);
    const uint16_t pending = static_cast<uint16_t>(avail_idx - next_avail);
    if (pending == 0) return RingError::Empty;
    if (pending > num) return RingError::AvailOverflow;

    uint16_t head = 0;
    if (!dma.read_u16(avail + 4 + uint64_t(next_avail % num) * 2, head)) return RingError::OutOfRange;
    if (head >= num) return RingError::BadDescriptor;
    chain.head = head;

    uint64_t visited[16] = {}; // 1024 descriptors, kAbsoluteMax
    uint64_t total = 0;
    uint16_t id = head;
    bool saw_writable = false;
    for (uint32_t steps = 0;; ++steps) {
        if (steps >= num) return RingError::DescriptorCycle; // belt and braces
        const uint64_t bit = uint64_t(1) << (id & 63);
        if ((visited[id >> 6] & bit) != 0) return RingError::DescriptorCycle;
        visited[id >> 6] |= bit;

        const uint64_t base = desc + uint64_t(id) * 16;
        uint64_t addr = 0;
        uint32_t len = 0;
        uint16_t flags = 0;
        uint16_t next = 0;
        if (!dma.read_u64(base, addr) || !dma.read_u32(base + 8, len) ||
            !dma.read_u16(base + 12, flags) || !dma.read_u16(base + 14, next))
            return RingError::OutOfRange;
        // Only NEXT (1) and WRITE (2) are defined here; INDIRECT is not offered
        // as a feature, so a chain using it is malformed.
        if ((flags & ~uint16_t(3)) != 0) return RingError::BadFlags;
        const bool writable = (flags & 2) != 0;
        if (saw_writable && !writable) return RingError::BadDirection;
        saw_writable = writable;

        if (len > kMaxChainBytes - total) return RingError::BadLength;
        if (!dma.valid(addr, len, writable)) return RingError::OutOfRange;
        for (const GpaRange& ring : protected_rings)
            if (ranges_overlap(addr, len, ring.base, ring.size)) return RingError::RingInterference;

        chain.parts.push_back(Segment{addr, len, writable});
        total += len;
        if ((flags & 1) == 0) break;
        if (next >= num) return RingError::BadDescriptor;
        id = next;
    }
    return RingError::None;
}

RingError SplitQueue::complete(const Dma& dma, const RingChain& chain, uint32_t written) {
    if (!ready) return RingError::NotReady;
    if (written > chain.writable_bytes()) return RingError::BadUsedLength;
    const uint64_t entry = used + 4 + uint64_t(used_idx % num) * 8;
    if (!dma.write_u32(entry, chain.head)) return RingError::OutOfRange;
    if (!dma.write_u32(entry + 4, written)) return RingError::OutOfRange;
    used_idx = static_cast<uint16_t>(used_idx + 1);
    std::atomic_thread_fence(std::memory_order_release);
    if (!dma.write_u16(used + 2, used_idx)) return RingError::OutOfRange;
    return RingError::None;
}

bool SplitQueue::has_pending(const Dma& dma) const noexcept {
    if (!ready) return false;
    uint16_t avail_idx = 0;
    if (!dma.read_u16(avail + 2, avail_idx)) return false;
    return avail_idx != next_avail;
}

bool SplitQueue::settled(const Dma& dma) const noexcept {
    if (!ready) return true;
    uint16_t avail_idx = 0;
    if (!dma.read_u16(avail + 2, avail_idx)) return false;
    return avail_idx == next_avail;
}

void SplitQueue::append_ranges(std::vector<GpaRange>& out) const {
    if (!ready) return;
    out.push_back(GpaRange{desc, uint64_t(num) * 16});
    out.push_back(GpaRange{avail, 4 + uint64_t(num) * 2});
    out.push_back(GpaRange{used, 4 + uint64_t(num) * 8});
}

std::vector<GpaRange> SplitQueue::ranges() const {
    std::vector<GpaRange> out;
    append_ranges(out);
    return out;
}

} // namespace chrix::whp::devices
