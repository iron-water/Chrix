#include "whp_snapshot/dirty.hpp"

namespace chrix::whp::snapshot {

void DirtyTracker::MergeDirty(const PageSet& dirty) {
    const std::uint64_t before = pending_.Count();
    pending_.UnionWith(dirty);
    const std::uint64_t after = pending_.Count();
    merged_pages_ += after - before;
}

void DirtyTracker::Commit(std::uint64_t snapshotId, bool full) {
    if (full) {
        has_baseline_ = true;
        baseline_id_ = snapshotId;
        generation_ = 0;
    } else {
        // Callers only take the incremental path once HasBaseline() is true.
        has_baseline_ = true;
        baseline_id_ = snapshotId;
        generation_ += 1;
    }
    pending_.Clear();
    ++committed_;
}

void DirtyTracker::Abandon() {
    retained_pages_ += pending_.Count();
    ++abandoned_;
    // Pending pages are deliberately kept: WHP already reset its bitmap when
    // it was queried, so dropping them here would lose the dirty delta.
}

void DirtyTracker::Reset() {
    pending_.Clear();
    has_baseline_ = false;
    baseline_id_ = 0;
    generation_ = 0;
}

}  // namespace chrix::whp::snapshot
