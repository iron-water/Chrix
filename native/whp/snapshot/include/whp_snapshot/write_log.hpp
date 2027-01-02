// Host-side write log: the "Dma.OnWrite / other host write" side of the dirty
// tracking union.
//
// WHP's GPA dirty bitmap only sees guest-initiated writes (measured on this
// platform: a host store through a WHvMapGpaRange mapping leaves the bitmap
// clean). Device threads and any other host code that writes guest RAM must
// therefore report the range here so incremental checkpoints can union the
// two sources.
//
// Epoch model: writes accumulate into an open epoch. SealEpoch() atomically
// closes the current epoch, returns its page set, and opens a fresh epoch.
// A NoteWrite() racing with SealEpoch() lands either in the returned set or
// in the next epoch - never lost.
#pragma once

#include <atomic>
#include <cstdint>
#include <mutex>

#include "whp_snapshot/page_set.hpp"

namespace chrix::whp::snapshot {

class HostWriteLog {
public:
    HostWriteLog() = default;
    HostWriteLog(const HostWriteLog&) = delete;
    HostWriteLog& operator=(const HostWriteLog&) = delete;

    // Report a host write of `bytes` at guest physical address `gpa`.
    // Safe to call from any thread that can write guest memory.
    void NoteWrite(std::uint64_t gpa, std::uint64_t bytes);

    // Convenience overload for callers that already know the page frame.
    void NotePage(std::uint64_t pageIndex);

    // Close the current epoch. Returns every page recorded since the previous
    // seal and starts a new epoch. Thread-safe with concurrent NoteWrite().
    PageSet SealEpoch();

    // Drop all pending records without sealing (used when a machine is reset).
    void Reset();

    std::uint64_t SealedEpochs() const noexcept { return sealed_epochs_.load(std::memory_order_relaxed); }
    std::uint64_t TotalWrites() const noexcept { return total_writes_.load(std::memory_order_relaxed); }

private:
    mutable std::mutex mutex_;
    PageSet open_;
    std::atomic<std::uint64_t> sealed_epochs_{0};
    std::atomic<std::uint64_t> total_writes_{0};
};

}  // namespace chrix::whp::snapshot
