// Snapshot data model, deterministic binary encoding, and memory helpers.
//
// Encoding (little-endian, format version 1):
//   header  : magic "CHXSNAP1" (8) | u32 version | u32 kind
//             | u64 id | u64 parentId | u64 generation
//             | u32 pageSize | u32 regionCount | u64 pageCount | u64 fullBytes
//             | u64 bodyBytes   (everything after the region table up to trailer)
//             | regions[regionCount] { u64 gpa, u64 size }
//   body    : full   -> raw region images back to back (sum of sizes == fullBytes)
//             incr   -> pageCount * { u64 gpa, u32 len, u8 data[len] } (ascending gpa)
//             u32 vcpuCount, per vcpu: u32 vpIndex, u32 flags (bit0 regs,
//                 bit1 xsave, bit2 apic), then for each present blob: u32 len + bytes
//             u32 extraCount, per extra: u32 nameLen + name, u64 dataLen + data
//   trailer : sha256(all preceding bytes) (32) | "CHXEND01" (8)
#pragma once

#include <cstdint>
#include <span>
#include <vector>

#include "whp_snapshot/page_set.hpp"
#include "whp_snapshot/status.hpp"
#include "whp_snapshot/types.hpp"

namespace chrix::whp::snapshot {

inline constexpr std::uint32_t kSnapshotFormatVersion = 1;

enum class SnapshotKind : std::uint32_t {
    Full = 1,
    Incremental = 2,
};

struct PageRecord {
    std::uint64_t gpa = 0;
    std::vector<std::uint8_t> data;  // always kPageSize bytes
    bool operator==(const PageRecord&) const = default;
};

struct SnapshotData {
    SnapshotKind kind = SnapshotKind::Full;
    std::uint64_t id = 0;
    std::uint64_t parentId = 0;   // 0 for full snapshots
    std::uint64_t generation = 0; // 0 for full, parent.generation + 1 for incremental
    std::vector<RamRegion> regions;

    // Full snapshots: one image per region, same order as `regions`.
    std::vector<std::vector<std::uint8_t>> regionImages;
    // Incremental snapshots: changed pages, strictly ascending by gpa.
    std::vector<PageRecord> pages;

    std::vector<VcpuState> vcpus;
    // Opaque caller state (device / disk / mount descriptors). Strictly
    // ascending by name, unique names.
    std::vector<NamedBlob> extras;
};

// Host view of a page-aligned guest physical RAM window.
struct MemoryRegion {
    std::uint64_t gpa = 0;
    std::uint8_t* host = nullptr;
    std::uint64_t size = 0;
};

// Fully resolved memory content (and leaf state) of a snapshot chain.
struct MaterializedMachine {
    std::vector<RamRegion> regions;
    std::vector<std::vector<std::uint8_t>> memory;
    std::vector<VcpuState> vcpus;
    std::vector<NamedBlob> extras;
    std::uint64_t snapshotId = 0;
    std::uint64_t generation = 0;
};

struct MemoryComparison {
    std::uint64_t differingBytes = 0;
    std::uint64_t firstGpa = 0;
    bool equal() const noexcept { return differingBytes == 0; }
};

Status ValidateRegions(std::span<const RamRegion> regions);
Status ValidateMemoryRegions(std::span<const MemoryRegion> memory);
Status ValidateSnapshotData(const SnapshotData& data);

Status EncodeSnapshot(const SnapshotData& data, std::vector<std::uint8_t>& out);
Status DecodeSnapshot(std::span<const std::uint8_t> bytes, SnapshotData& out);

// Copy all RAM into region images (full snapshot) or only the dirty pages
// into page records (incremental). Fails if a dirty page is outside RAM.
Status CaptureFullMemory(std::span<const MemoryRegion> memory,
                         std::vector<std::vector<std::uint8_t>>& images,
                         std::vector<RamRegion>& regions);
Status CaptureDirtyMemory(std::span<const MemoryRegion> memory,
                          const PageSet& dirty,
                          std::vector<PageRecord>& pages,
                          std::vector<RamRegion>& regions);

// Apply a full or incremental snapshot to the live memory windows.
Status ApplySnapshotMemory(const SnapshotData& snapshot, std::span<const MemoryRegion> memory);

// Resolve chain[0] (Full) followed by Incremental nodes into one image.
// Node regions must all describe the same layout. vcpus/extras come from the
// leaf, or inherited from the nearest ancestor that carries them.
Status MaterializeChain(std::span<const SnapshotData* const> chain, MaterializedMachine& out);

Status CompareMemoryImages(std::span<const RamRegion> regions,
                           std::span<const std::vector<std::uint8_t>> a,
                           std::span<const std::vector<std::uint8_t>> b,
                           MemoryComparison& out);

}  // namespace chrix::whp::snapshot
