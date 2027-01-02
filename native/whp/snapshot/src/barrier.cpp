#include "whp_snapshot/barrier.hpp"

#include <utility>

namespace chrix::whp::snapshot {

BarrierSession::~BarrierSession() {
    if (owner_ != nullptr) Abort();
}

BarrierSession::BarrierSession(BarrierSession&& other) noexcept : owner_(other.owner_) {
    other.owner_ = nullptr;
}

BarrierSession& BarrierSession::operator=(BarrierSession&& other) noexcept {
    if (this != &other) {
        if (owner_ != nullptr) Abort();
        owner_ = other.owner_;
        other.owner_ = nullptr;
    }
    return *this;
}

void BarrierSession::Commit(std::uint64_t snapshotId, bool full) {
    if (owner_ == nullptr) return;
    ConsistencyBarrier* owner = owner_;
    owner_ = nullptr;
    owner->Release(true, snapshotId, full, false);
}

void BarrierSession::Abort() {
    if (owner_ == nullptr) return;
    ConsistencyBarrier* owner = owner_;
    owner_ = nullptr;
    owner->Release(false, 0, false, true);
}

void BarrierSession::Release() {
    if (owner_ == nullptr) return;
    ConsistencyBarrier* owner = owner_;
    owner_ = nullptr;
    owner->Release(false, 0, false, false);
}

ConsistencyBarrier::ConsistencyBarrier(HostWriteLog& log, DirtySource& whp, DirtyTracker& tracker)
    : log_(log), whp_(whp), tracker_(tracker) {}

ConsistencyBarrier::~ConsistencyBarrier() {
    if (active_) {
        // Defensive: a session outlived its barrier. Retain dirty pages and
        // release the machine rather than dropping either.
        tracker_.Abandon();
        if (resume_) resume_();
        active_ = false;
    }
}

Status ConsistencyBarrier::Enter(const BarrierHooks& hooks, BarrierSession& session) {
    if (active_) return Status::Error(Errc::InvalidState, "a barrier session is already active");
    if (session.active()) return Status::Error(Errc::InvalidState, "barrier session is already bound");
    if (!hooks.quiesce) return Status::Error(Errc::InvalidArgument, "quiesce hook is required");

    // 1. Stop guest and host writers before reading either dirty source.
    Status st = hooks.quiesce();
    if (!st.ok()) {
        ++failed_enters_;
        return st;
    }
    active_ = true;
    resume_ = hooks.resume;
    ++enters_;

    // 2. Consume WHP dirty bitmaps and seal the host write epoch. Both are
    // destructive reads, so the results are merged into the tracker before
    // any failure is reported.
    PageSet whpPages;
    const Status queryStatus = whp_.Query(whpPages);
    PageSet hostPages = log_.SealEpoch();
    last_whp_pages_ = whpPages.Count();
    last_host_pages_ = hostPages.Count();
    tracker_.MergeDirty(whpPages);
    tracker_.MergeDirty(hostPages);

    if (!queryStatus.ok()) {
        // Pages obtained from already-queried regions and the sealed host
        // epoch are retained for the next capture attempt.
        tracker_.Abandon();
        active_ = false;
        std::function<void()> resume = std::move(resume_);
        resume_ = nullptr;
        if (resume) resume();
        ++failed_enters_;
        return queryStatus;
    }

    session.owner_ = this;
    return Status::Ok();
}

void ConsistencyBarrier::Release(bool commit, std::uint64_t snapshotId, bool full, bool abandon) {
    if (!active_) return;
    if (commit) {
        tracker_.Commit(snapshotId, full);
    } else if (abandon) {
        tracker_.Abandon();
    }
    active_ = false;
    std::function<void()> resume = std::move(resume_);
    resume_ = nullptr;
    if (resume) resume();
}

}  // namespace chrix::whp::snapshot
