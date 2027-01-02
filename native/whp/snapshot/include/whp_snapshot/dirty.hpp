// Dirty tracker: the checkpoint-side accumulator that unions WHP dirty
// bitmap results and sealed host write epochs, and decides when it is safe
// to forget them.
//
// Failure-preservation rule (E4): pages are only dropped after a snapshot
// that contains them has been published successfully. If the publish is
// aborted, WHvQueryGpaRangeDirtyBitmap() has already reset the hardware
// bitmap (measured behaviour), so the queried pages must survive in
// Pending() until the next successful publish. Abandon() keeps them.
#pragma once

#include <cstdint>

#include "whp_snapshot/page_set.hpp"
#include "whp_snapshot/status.hpp"

namespace chrix::whp::snapshot {

// Abstract source of "pages dirtied since the previous query" for one
// checkpoint domain. WhpDirtySource is the real implementation; tests inject
// a fake. Implementations must add pages obtained so far to `out` even when
// a later part of the query fails, so callers can retain them.
class DirtySource {
public:
    virtual ~DirtySource() = default;
    virtual Status Query(PageSet& out) = 0;
};

class DirtyTracker {
public:
    DirtyTracker() = default;

    bool HasBaseline() const noexcept { return has_baseline_; }
    std::uint64_t BaselineId() const noexcept { return baseline_id_; }
    std::uint64_t Generation() const noexcept { return generation_; }
    const PageSet& Pending() const noexcept { return pending_; }
    std::uint64_t PendingPageCount() const noexcept { return pending_.Count(); }

    std::uint64_t CommittedSnapshots() const noexcept { return committed_; }
    std::uint64_t AbandonedAttempts() const noexcept { return abandoned_; }
    std::uint64_t RetainedPages() const noexcept { return retained_pages_; }
    std::uint64_t MergedPages() const noexcept { return merged_pages_; }

    // Union a dirty-source result (WHP bitmap pages, sealed host epoch, ...)
    // into the pending set.
    void MergeDirty(const PageSet& dirty);

    // A snapshot with id `snapshotId` that contains every pending page was
    // published. `full` snapshots re-establish the baseline from scratch.
    void Commit(std::uint64_t snapshotId, bool full);

    // Publish failed or was interrupted after pages had been queried. The
    // pending set is retained so the next capture still includes those pages.
    void Abandon();

    // Forget everything (fresh machine, baseline-less state).
    void Reset();

private:
    PageSet pending_;
    bool has_baseline_ = false;
    std::uint64_t baseline_id_ = 0;
    std::uint64_t generation_ = 0;
    std::uint64_t committed_ = 0;
    std::uint64_t abandoned_ = 0;
    std::uint64_t retained_pages_ = 0;
    std::uint64_t merged_pages_ = 0;
};

}  // namespace chrix::whp::snapshot
