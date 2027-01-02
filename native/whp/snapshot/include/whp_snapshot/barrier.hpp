// Consistency barrier for snapshot capture (E4).
//
// Order of operations on Enter():
//   1. hooks.quiesce()  - stop vCPUs and device/host writers, drain in-flight
//                         operations. Nothing is touched if this fails.
//   2. WHP dirty bitmap query + host write-log epoch seal. Both sources are
//      consumed exactly once and unioned into DirtyTracker::Pending().
// The machine stays paused until the session is resolved:
//   Commit(id, full) - a snapshot containing the pending pages was published.
//   Abort()          - publish failed or capture was interrupted; pending
//                      pages are retained for the next capture.
//   Release()        - capture finished without changing the tracker.
#pragma once

#include <cstdint>
#include <functional>

#include "whp_snapshot/dirty.hpp"
#include "whp_snapshot/status.hpp"
#include "whp_snapshot/write_log.hpp"

namespace chrix::whp::snapshot {

struct BarrierHooks {
    // Required: block until no vCPU or device/host writer can touch guest
    // RAM, draining in-flight operations. Return an error to abort.
    std::function<Status()> quiesce;
    // Optional: release the machine (resume vCPUs / devices). Called exactly
    // once for every successful Enter(), whatever the capture outcome.
    std::function<void()> resume;
};

class ConsistencyBarrier;

class BarrierSession {
public:
    BarrierSession() = default;
    ~BarrierSession();
    BarrierSession(BarrierSession&& other) noexcept;
    BarrierSession& operator=(BarrierSession&& other) noexcept;
    BarrierSession(const BarrierSession&) = delete;
    BarrierSession& operator=(const BarrierSession&) = delete;

    bool active() const noexcept { return owner_ != nullptr; }

    // Publish succeeded: tracker.Commit(snapshotId, full) then resume.
    void Commit(std::uint64_t snapshotId, bool full);
    // Publish failed / interrupted: tracker.Abandon() (retains pending pages)
    // then resume. Also used by the destructor if still active.
    void Abort();
    // Capture finished without updating the tracker: resume, keep pending.
    void Release();

private:
    friend class ConsistencyBarrier;
    ConsistencyBarrier* owner_ = nullptr;
};

class ConsistencyBarrier {
public:
    ConsistencyBarrier(HostWriteLog& log, DirtySource& whp, DirtyTracker& tracker);
    ~ConsistencyBarrier();
    ConsistencyBarrier(const ConsistencyBarrier&) = delete;
    ConsistencyBarrier& operator=(const ConsistencyBarrier&) = delete;

    Status Enter(const BarrierHooks& hooks, BarrierSession& session);

    std::uint64_t EnterCount() const noexcept { return enters_; }
    std::uint64_t FailedEnterCount() const noexcept { return failed_enters_; }
    std::uint64_t LastHostPages() const noexcept { return last_host_pages_; }
    std::uint64_t LastWhpPages() const noexcept { return last_whp_pages_; }
    bool Active() const noexcept { return active_; }

private:
    friend class BarrierSession;
    void Release(bool commit, std::uint64_t snapshotId, bool full, bool abandon);

    HostWriteLog& log_;
    DirtySource& whp_;
    DirtyTracker& tracker_;
    bool active_ = false;
    std::function<void()> resume_;
    std::uint64_t enters_ = 0;
    std::uint64_t failed_enters_ = 0;
    std::uint64_t last_host_pages_ = 0;
    std::uint64_t last_whp_pages_ = 0;
};

}  // namespace chrix::whp::snapshot
