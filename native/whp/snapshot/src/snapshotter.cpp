#include "whp_snapshot/snapshotter.hpp"

#include <algorithm>
#include <utility>

namespace chrix::whp::snapshot {

Snapshotter::Snapshotter(ConsistencyBarrier& barrier,
                         DirtyTracker& tracker,
                         SnapshotStore& store,
                         CpuStateSource* cpu,
                         SnapshotterOptions options)
    : barrier_(barrier), tracker_(tracker), store_(store), cpu_(cpu), options_(std::move(options)) {}

Status Snapshotter::Capture(const BarrierHooks& hooks, const CaptureRequest& request, CaptureResult& out) {
    out = CaptureResult{};
    if (request.snapshotId == 0)
        return Status::Error(Errc::InvalidArgument, "snapshot id must be non-zero");

    BarrierSession session;
    Status st = barrier_.Enter(hooks, session);
    if (!st.ok()) return st;

    auto abort_with = [&session](Status error) {
        session.Abort();
        return error;
    };

    const bool full = request.force_full || !tracker_.HasBaseline();
    const std::uint64_t dirtyPages = tracker_.PendingPageCount();

    SnapshotData data;
    data.kind = full ? SnapshotKind::Full : SnapshotKind::Incremental;
    data.id = request.snapshotId;

    if (full) {
        data.parentId = 0;
        data.generation = 0;
        st = CaptureFullMemory(options_.memory, data.regionImages, data.regions);
    } else {
        data.parentId = tracker_.BaselineId();
        data.generation = tracker_.Generation() + 1;
        st = CaptureDirtyMemory(options_.memory, tracker_.Pending(), data.pages, data.regions);
    }
    if (!st.ok()) return abort_with(st);

    if (cpu_ != nullptr) {
        st = cpu_->Capture(data.vcpus);
        if (!st.ok()) return abort_with(st);
    }

    if (options_.capture_extras) {
        std::vector<NamedBlob> extras;
        st = options_.capture_extras(extras);
        if (!st.ok()) return abort_with(st);
        std::sort(extras.begin(), extras.end(),
                  [](const NamedBlob& a, const NamedBlob& b) { return a.name < b.name; });
        data.extras = std::move(extras);
    }

    std::uint64_t totalPages = 0;
    for (const RamRegion& r : data.regions) totalPages += r.size / kPageSize;

    st = store_.Publish(std::move(data), request.store_fault);
    if (!st.ok()) return abort_with(st);

    if (request.update_tracker)
        session.Commit(request.snapshotId, full);
    else
        session.Release();

    out.full = full;
    out.pages_copied = full ? totalPages : dirtyPages;
    out.snapshot_id = request.snapshotId;
    return Status::Ok();
}

}  // namespace chrix::whp::snapshot
