// SPDX-License-Identifier: GPL-2.0-or-later
// 1 MiB sparse section mapping used by the E3/E3' experiments. Mirrors
// live_map_sparse() from native/g3/live-machine.h:
//   * one MEM_RESERVE placeholder for the whole guest RAM range
//   * split at 1 MiB run boundaries (VirtualFree + MEM_PRESERVE_PLACEHOLDER)
//   * allocated runs  -> MapViewOfFile3(PAGE_WRITECOPY) from the baseline section
//   * hole runs       -> MEM_RESERVE placeholder (PAGE_NOACCESS), committed later
//                        in 64 KiB chunks like chrix_commit_ram
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

namespace chrix::memory {

inline constexpr uint64_t kPageBytes = 4096;
inline constexpr uint64_t kChunkBytes = 1ULL << 20;       // 1 MiB sparse chunk
inline constexpr uint64_t kHoleCommitBytes = 64ULL << 10; // chrix_commit_ram chunk

struct ChunkBitmap {
    uint32_t chunkCount = 0;
    std::vector<uint64_t> words;

    explicit ChunkBitmap(uint32_t chunks = 0);
    bool test(uint32_t index) const;
    void set(uint32_t index);
    uint32_t count() const;
    uint64_t bytes() const { return static_cast<uint64_t>(count()) * kChunkBytes; }
};

// Deterministic, uniformly scattered 1 MiB chunks (exact count = round(chunks * percent / 100)).
ChunkBitmap MakeRandomBitmap(uint32_t chunkCount, double percent, uint32_t seed);

struct SparseRun {
    uintptr_t address = 0;
    uint64_t offset = 0;  // byte offset in the section / GPA space
    uint64_t length = 0;
    bool mapped = false;  // true: MapViewOfFile3(PAGE_WRITECOPY) view; false: MEM_RESERVE hole
};

struct SparseView {
    uintptr_t base = 0;
    uint64_t bytes = 0;
    std::vector<SparseRun> runs;  // in address order
    uint32_t reserveCalls = 0;
    uint32_t splitCalls = 0;
    uint32_t mapViewCalls = 0;
    uint32_t holeCalls = 0;
    uint32_t mappedRuns = 0;
    uint32_t holeRuns = 0;
    uint64_t mappedBytes = 0;
    uint64_t holeBytes = 0;
    double reserveMs = 0;
    double splitMs = 0;
    double mapViewMs = 0;
    double holeMs = 0;
    double totalMs = 0;
    DWORD lastError = 0;
    std::string error;

    bool hasHoles() const { return holeRuns > 0; }
};

// Map `bytes` of guest RAM using `bitmap` (1 MiB chunks; bit i set = chunk i is
// backed by `section`). `section` must be a section handle created with
// PAGE_READWRITE; the view is mapped with PAGE_WRITECOPY.
bool MapSparseView(HANDLE section, uint64_t bytes, const ChunkBitmap& bitmap, SparseView& view);

// One run of the generalized sparse mapping: `owner` indexes `sections`, or -1
// for a MEM_RESERVE hole. Used by E3' to map a multi-generation patchwork.
struct SparseRunSpec {
    uint64_t offset = 0;
    uint64_t length = 0;
    int32_t owner = -1;
    uint64_t sectionOffset = UINT64_MAX;  // default maps the same offset as the guest
};

// Generalized sparse mapping over a list of sections (one per generation).
bool MapSparseRuns(HANDLE const* sections, size_t sectionCount, uint64_t bytes,
                   const std::vector<SparseRunSpec>& specs, SparseView& view);

// Coalesces `owners` (one entry per 1 MiB chunk; -1 = hole) into runs and maps them.
bool MapSparseOwners(HANDLE const* sections, size_t sectionCount, uint64_t bytes,
                     const std::vector<int32_t>& owners, SparseView& view);

// Unmap every view and release every hole. Safe on partially built views.
void ReleaseSparseView(SparseView& view);

// Commit one 64 KiB hole chunk inside a MEM_RESERVE hole run (the probe calls
// this explicitly instead of installing the production vectored handler).
void* CommitHoleChunk(uintptr_t address, size_t bytes, std::string* error);

}  // namespace chrix::memory
