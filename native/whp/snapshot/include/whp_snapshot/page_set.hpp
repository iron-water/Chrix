// Sparse set of 4 KiB guest physical page frames.
//
// The set is stored as a sorted map of 64-bit words (word index -> mask), so
// both sparse dirty sets (a handful of pages out of GiBs) and contiguous
// ranges are cheap to build, merge and enumerate deterministically.
#pragma once

#include <cstdint>
#include <map>
#include <span>
#include <utility>
#include <vector>

namespace chrix::whp::snapshot {

inline constexpr std::uint64_t kPageSize = 4096;
inline constexpr std::uint32_t kPageShift = 12;
inline constexpr std::uint64_t kPageMask = kPageSize - 1;

struct PageRange {
    std::uint64_t firstPage = 0;
    std::uint64_t pageCount = 0;
    bool operator==(const PageRange&) const = default;
};

class PageSet {
public:
    PageSet() = default;

    void AddPage(std::uint64_t pageIndex);
    void AddPages(std::uint64_t firstPage, std::uint64_t pageCount);

    // Marks every page touched by [gpa, gpa + bytes). Zero-length writes are
    // ignored. Overflowing ranges are saturated to the last representable page.
    void AddGpaRange(std::uint64_t gpa, std::uint64_t bytes);

    void UnionWith(const PageSet& other);
    void Clear() { words_.clear(); }

    bool Contains(std::uint64_t pageIndex) const;
    bool Empty() const noexcept { return words_.empty(); }
    std::uint64_t Count() const;
    std::uint64_t MaxPage() const;  // valid only when !Empty()

    // Sorted, coalesced page ranges.
    std::vector<PageRange> Ranges() const;

    // Deterministic word encoding: strictly increasing word index, non-zero mask.
    std::vector<std::pair<std::uint64_t, std::uint64_t>> Words() const;
    static bool FromWords(std::span<const std::pair<std::uint64_t, std::uint64_t>> words, PageSet& out);

    bool operator==(const PageSet&) const = default;

private:
    std::map<std::uint64_t, std::uint64_t> words_;
};

}  // namespace chrix::whp::snapshot
