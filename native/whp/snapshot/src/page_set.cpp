#include "whp_snapshot/page_set.hpp"

#include <bit>
#include <limits>

namespace chrix::whp::snapshot {

void PageSet::AddPage(std::uint64_t pageIndex) {
    words_[pageIndex >> 6] |= (std::uint64_t{1} << (pageIndex & 63));
}

void PageSet::AddPages(std::uint64_t firstPage, std::uint64_t pageCount) {
    if (pageCount == 0) return;
    // Saturate ranges that would wrap past the end of the GPA space.
    if (pageCount - 1 > std::numeric_limits<std::uint64_t>::max() - firstPage)
        pageCount = std::numeric_limits<std::uint64_t>::max() - firstPage + 1;
    const std::uint64_t lastPage = firstPage + pageCount - 1;
    const std::uint64_t firstWord = firstPage >> 6;
    const std::uint64_t lastWord = lastPage >> 6;
    for (std::uint64_t w = firstWord;; ++w) {
        const unsigned lo = (w == firstWord) ? static_cast<unsigned>(firstPage & 63) : 0u;
        const unsigned hi = (w == lastWord) ? static_cast<unsigned>(lastPage & 63) : 63u;
        const std::uint64_t upper = (hi == 63) ? ~std::uint64_t{0} : ((std::uint64_t{1} << (hi + 1)) - 1);
        const std::uint64_t lower = (lo == 0) ? 0 : ((std::uint64_t{1} << lo) - 1);
        words_[w] |= (upper & ~lower);
        if (w == lastWord) break;
    }
}

void PageSet::AddGpaRange(std::uint64_t gpa, std::uint64_t bytes) {
    if (bytes == 0) return;
    const std::uint64_t lastGpa =
        (bytes - 1 > std::numeric_limits<std::uint64_t>::max() - gpa)
            ? std::numeric_limits<std::uint64_t>::max()
            : gpa + bytes - 1;
    const std::uint64_t firstPage = gpa >> kPageShift;
    const std::uint64_t lastPage = lastGpa >> kPageShift;
    AddPages(firstPage, lastPage - firstPage + 1);
}

void PageSet::UnionWith(const PageSet& other) {
    for (const auto& [wordIndex, mask] : other.words_) words_[wordIndex] |= mask;
}

bool PageSet::Contains(std::uint64_t pageIndex) const {
    const auto it = words_.find(pageIndex >> 6);
    if (it == words_.end()) return false;
    return (it->second & (std::uint64_t{1} << (pageIndex & 63))) != 0;
}

std::uint64_t PageSet::Count() const {
    std::uint64_t total = 0;
    for (const auto& [wordIndex, mask] : words_) {
        (void)wordIndex;
        total += static_cast<std::uint64_t>(std::popcount(mask));
    }
    return total;
}

std::uint64_t PageSet::MaxPage() const {
    const auto it = words_.rbegin();
    const std::uint64_t mask = it->second;
    unsigned top = 63;
    while (((mask >> top) & 1u) == 0) --top;
    return (it->first << 6) + top;
}

std::vector<PageRange> PageSet::Ranges() const {
    std::vector<PageRange> out;
    bool open = false;
    std::uint64_t start = 0;
    std::uint64_t last = 0;
    for (const auto& [wordIndex, storedMask] : words_) {
        std::uint64_t mask = storedMask;
        while (mask != 0) {
            const unsigned bit = static_cast<unsigned>(std::countr_zero(mask));
            const std::uint64_t page = (wordIndex << 6) + bit;
            mask &= mask - 1;
            if (open && page == last + 1) {
                last = page;
            } else {
                if (open) out.push_back(PageRange{start, last - start + 1});
                start = page;
                last = page;
                open = true;
            }
        }
    }
    if (open) out.push_back(PageRange{start, last - start + 1});
    return out;
}

std::vector<std::pair<std::uint64_t, std::uint64_t>> PageSet::Words() const {
    std::vector<std::pair<std::uint64_t, std::uint64_t>> out;
    out.reserve(words_.size());
    for (const auto& kv : words_) out.emplace_back(kv.first, kv.second);
    return out;
}

bool PageSet::FromWords(std::span<const std::pair<std::uint64_t, std::uint64_t>> words, PageSet& out) {
    out.Clear();
    bool first = true;
    std::uint64_t prev = 0;
    for (const auto& [wordIndex, mask] : words) {
        if (mask == 0) return false;
        if (!first && wordIndex <= prev) return false;
        first = false;
        prev = wordIndex;
        out.words_.emplace(wordIndex, mask);
    }
    return true;
}

}  // namespace chrix::whp::snapshot
