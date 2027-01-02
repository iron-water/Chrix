#include "whp_snapshot/write_log.hpp"

namespace chrix::whp::snapshot {

void HostWriteLog::NoteWrite(std::uint64_t gpa, std::uint64_t bytes) {
    total_writes_.fetch_add(1, std::memory_order_relaxed);
    if (bytes == 0) return;
    std::lock_guard<std::mutex> lock(mutex_);
    open_.AddGpaRange(gpa, bytes);
}

void HostWriteLog::NotePage(std::uint64_t pageIndex) {
    total_writes_.fetch_add(1, std::memory_order_relaxed);
    std::lock_guard<std::mutex> lock(mutex_);
    open_.AddPage(pageIndex);
}

PageSet HostWriteLog::SealEpoch() {
    PageSet sealed;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        sealed = std::move(open_);
        open_.Clear();
    }
    sealed_epochs_.fetch_add(1, std::memory_order_relaxed);
    return sealed;
}

void HostWriteLog::Reset() {
    std::lock_guard<std::mutex> lock(mutex_);
    open_.Clear();
}

}  // namespace chrix::whp::snapshot
