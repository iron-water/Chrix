// SPDX-License-Identifier: GPL-2.0-or-later
// Virtio-blk (device id 2) over the virtio-mmio transport, backed by a private
// in-memory block disk owned by the device instance.  Each VM gets its own
// disk image; nothing here touches host files or a shared backend.
#pragma once

#include <cstdint>
#include <vector>

#include "virtio_mmio.h"

namespace chrix::whp::devices {

// Private sector-addressed disk.  Reads and writes are range checked; a
// read-only disk refuses writes.  The image can be preloaded and inspected by
// the host through bytes().
class BlockDisk {
public:
    BlockDisk() = default;
    explicit BlockDisk(uint64_t size_bytes, bool read_only = false);
    static BlockDisk from_image(std::vector<uint8_t> image, bool read_only = false);

    uint64_t size_bytes() const noexcept { return bytes_.size(); }
    uint64_t capacity_sectors() const noexcept { return bytes_.size() / 512; }
    bool read_only() const noexcept { return read_only_; }

    bool read(uint64_t offset, void* dst, size_t len) const;
    bool write(uint64_t offset, const void* src, size_t len);
    void flush() noexcept {}

    const std::vector<uint8_t>& bytes() const noexcept { return bytes_; }
    std::vector<uint8_t>& bytes() noexcept { return bytes_; }

private:
    std::vector<uint8_t> bytes_;
    bool read_only_ = false;
};

class VirtioBlockDevice final : public VirtioMmioDevice {
public:
    static constexpr uint32_t kDeviceId = 2;
    static constexpr uint32_t kQueueRequest = 0;
    static constexpr uint32_t kSectorSize = 512;
    // Advertised through config: Linux splits requests so one chain never
    // exceeds size_max * seg_max + header + status (< 2 MiB chain limit).
    static constexpr uint32_t kSizeMax = 64 * 1024;
    static constexpr uint32_t kSegMax = 24;
    static constexpr uint32_t kIdLength = 20;

    static constexpr uint32_t kFeatureSegMax = 1u << 1;
    static constexpr uint32_t kFeatureGeometry = 1u << 2;
    static constexpr uint32_t kFeatureReadOnly = 1u << 5;
    static constexpr uint32_t kFeatureBlkSize = 1u << 6;
    static constexpr uint32_t kFeatureFlush = 1u << 9;

    explicit VirtioBlockDevice(const Dma& dma, BlockDisk disk);

    const BlockDisk& disk() const noexcept { return disk_; }
    BlockDisk& disk() noexcept { return disk_; }
    uint64_t reads() const noexcept { return reads_; }
    uint64_t writes() const noexcept { return writes_; }
    uint64_t flushes() const noexcept { return flushes_; }

protected:
    Outcome handle(uint32_t queue_index, RingChain& chain) override;
    uint32_t read_config(uint32_t offset, unsigned width) const override;

private:
    BlockDisk disk_;
    uint64_t reads_ = 0;
    uint64_t writes_ = 0;
    uint64_t flushes_ = 0;
};

} // namespace chrix::whp::devices
