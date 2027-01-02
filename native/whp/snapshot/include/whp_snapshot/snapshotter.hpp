// Snapshot orchestration: one Capture() call runs the full E4 sequence:
//
//   barrier.Enter (quiesce -> WHP dirty query + host epoch seal -> merge)
//   -> copy dirty pages (or all RAM for a full snapshot)
//   -> capture per-vCPU registers / XSAVE / APIC
//   -> capture opaque extras (device / disk / mount state)
//   -> publish into SnapshotStore (atomic; failure leaves store untouched)
//   -> session.Commit on success (clears pending) / session.Abort on failure
//      (pending dirty pages are kept for the next attempt)
//   -> resume machine
#pragma once

#include <cstdint>
#include <functional>
#include <vector>

#include "whp_snapshot/barrier.hpp"
#include "whp_snapshot/cpu_state_source.hpp"
#include "whp_snapshot/snapshot.hpp"
#include "whp_snapshot/store.hpp"

namespace chrix::whp::snapshot {

struct SnapshotterOptions {
    // Host views of every guest RAM region (page aligned, sorted).
    std::vector<MemoryRegion> memory;
    // Optional: opaque device / disk / mount state captured while the
    // barrier is held. Returned names must be unique; the snapshotter sorts
    // them lexicographically before publishing.
    std::function<Status(std::vector<NamedBlob>&)> capture_extras;
};

struct CaptureRequest {
    std::uint64_t snapshotId = 0;
    // Take a full snapshot even when a baseline exists.
    bool force_full = false;
    // When false the snapshot is standalone: the tracker baseline and
    // pending set are left untouched (used for full snapshots taken only to
    // compare against an incremental chain).
    bool update_tracker = true;
    StoreFault store_fault = StoreFault::None;
};

struct CaptureResult {
    bool full = false;
    std::uint64_t pages_copied = 0;  // incremental: dirty pages; full: all pages
    std::uint64_t snapshot_id = 0;
};

class Snapshotter {
public:
    Snapshotter(ConsistencyBarrier& barrier,
                DirtyTracker& tracker,
                SnapshotStore& store,
                CpuStateSource* cpu,
                SnapshotterOptions options);

    Status Capture(const BarrierHooks& hooks, const CaptureRequest& request, CaptureResult& out);

private:
    ConsistencyBarrier& barrier_;
    DirtyTracker& tracker_;
    SnapshotStore& store_;
    CpuStateSource* cpu_;
    SnapshotterOptions options_;
};

}  // namespace chrix::whp::snapshot
