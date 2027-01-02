// SPDX-License-Identifier: GPL-2.0-or-later
#include "virtio_blk.h"

#include <cstring>

namespace chrix::whp::devices {

namespace {
enum BlkRequestType : uint32_t {
    kBlkIn = 0,    // read from disk into guest memory
    kBlkOut = 1,   // write from guest memory to disk
    kBlkFlush = 4, // flush
    kBlkGetId = 8, // device id string
};
enum BlkStatus : uint8_t {
    kBlkOk = 0,
    kBlkIoError = 1,
    kBlkUnsupported = 2,
};
} // namespace

BlockDisk::BlockDisk(uint64_t size_bytes, bool read_only)
    : bytes_(static_cast<size_t>(size_bytes), 0), read_only_(read_only) {}

BlockDisk BlockDisk::from_image(std::vector<uint8_t> image, bool read_only) {
    BlockDisk disk;
    disk.bytes_ = std::move(image);
    disk.read_only_ = read_only;
    return disk;
}

bool BlockDisk::read(uint64_t offset, void* dst, size_t len) const {
    const uint64_t total = bytes_.size();
    if (offset > total || len > total - offset) return false;
    if (len != 0) std::memcpy(dst, bytes_.data() + static_cast<size_t>(offset), len);
    return true;
}

bool BlockDisk::write(uint64_t offset, const void* src, size_t len) {
    if (read_only_) return false;
    const uint64_t total = bytes_.size();
    if (offset > total || len > total - offset) return false;
    if (len != 0) std::memcpy(bytes_.data() + static_cast<size_t>(offset), src, len);
    return true;
}

VirtioBlockDevice::VirtioBlockDevice(const Dma& dma, BlockDisk disk)
    : VirtioMmioDevice(kDeviceId, 1,
                       kFeatureSegMax | kFeatureGeometry | kFeatureBlkSize | kFeatureFlush |
                           (disk.read_only() ? kFeatureReadOnly : 0u),
                       dma),
      disk_(std::move(disk)) {}

uint32_t VirtioBlockDevice::read_config(uint32_t offset, unsigned width) const {
    uint8_t config[64] = {};
    store_le64(config, disk_.capacity_sectors());
    store_le32(config + 8, kSizeMax);
    store_le32(config + 12, kSegMax);
    store_le32(config + 20, kSectorSize);
    if (uint64_t(offset) + width > sizeof(config)) return 0;
    switch (width) {
        case 1: return config[offset];
        case 2: return load_le16(config + offset);
        default: return load_le32(config + offset);
    }
}

VirtioMmioDevice::Outcome VirtioBlockDevice::handle(uint32_t queue_index, RingChain& chain) {
    if (queue_index != kQueueRequest) return Outcome::malformed();
    // Request = 16-byte header (device-readable), optional data, status byte
    // (device-writable, exactly the final descriptor).
    if (chain.parts.size() < 2) return Outcome::malformed();
    if (chain.parts.front().writable) return Outcome::malformed();
    const Segment& last = chain.parts.back();
    if (!last.writable || last.size != 1) return Outcome::malformed();

    const uint32_t readable = chain.readable_bytes();
    const uint32_t writable = chain.writable_bytes();
    if (readable < 16) return Outcome::malformed();

    uint8_t header[16];
    if (!chain.read_from(dma(), 0, header, sizeof(header))) return Outcome::malformed();
    const uint32_t type = load_le32(header);
    const uint64_t sector = load_le64(header + 8);
    const uint64_t capacity = disk_.capacity_sectors();
    const uint64_t disk_size = disk_.size_bytes();

    auto finish = [&](uint8_t status) -> Outcome {
        if (!chain.write_last_byte(dma(), status)) return Outcome::malformed();
        return Outcome::completed(1);
    };

    switch (type) {
        case kBlkIn: {
            if (readable != 16) return finish(kBlkIoError);
            const uint32_t n = writable - 1;
            if (sector > capacity || (n % kSectorSize) != 0 ||
                uint64_t(n) > disk_size - sector * kSectorSize)
                return finish(kBlkIoError);
            if (n != 0) {
                std::vector<uint8_t> data(n);
                if (!disk_.read(sector * kSectorSize, data.data(), n)) return finish(kBlkIoError);
                if (!chain.write(dma(), data.data(), n)) return Outcome::malformed();
            }
            if (!chain.write_last_byte(dma(), kBlkOk)) return Outcome::malformed();
            ++reads_;
            return Outcome::completed(n + 1);
        }
        case kBlkOut: {
            if (disk_.read_only() || writable != 1) return finish(kBlkIoError);
            const uint32_t n = readable - 16;
            if (sector > capacity || (n % kSectorSize) != 0 ||
                uint64_t(n) > disk_size - sector * kSectorSize)
                return finish(kBlkIoError);
            if (n != 0) {
                std::vector<uint8_t> data(n);
                if (!chain.read_from(dma(), 16, data.data(), n)) return Outcome::malformed();
                if (!disk_.write(sector * kSectorSize, data.data(), n)) return finish(kBlkIoError);
            }
            if (!chain.write_last_byte(dma(), kBlkOk)) return Outcome::malformed();
            ++writes_;
            return Outcome::completed(1);
        }
        case kBlkFlush: {
            if (readable != 16 || writable != 1) return Outcome::malformed();
            disk_.flush();
            if (!chain.write_last_byte(dma(), kBlkOk)) return Outcome::malformed();
            ++flushes_;
            return Outcome::completed(1);
        }
        case kBlkGetId: {
            if (readable != 16 || writable < kIdLength + 1) return Outcome::malformed();
            uint8_t id[kIdLength] = {};
            static constexpr char kName[] = "chrix-virtio";
            std::memcpy(id, kName, sizeof(kName) - 1);
            if (!chain.write(dma(), id, kIdLength)) return Outcome::malformed();
            if (!chain.write_last_byte(dma(), kBlkOk)) return Outcome::malformed();
            return Outcome::completed(kIdLength + 1);
        }
        default:
            return finish(kBlkUnsupported);
    }
}

} // namespace chrix::whp::devices
