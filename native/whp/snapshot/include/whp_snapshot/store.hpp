// Snapshot store: in-memory chain store with strong parent references plus
// atomic file publish.
//
// Parent lifetime: an incremental snapshot node keeps a shared_ptr to its
// parent node. Removing a node from SnapshotStore (or destroying the live
// machine that produced it) therefore never invalidates descendants: their
// ancestor chain stays reachable through the shared_ptr links.
//
// Publish failure: Publish() with an injected fault (or any validation
// error) leaves the store completely unchanged. With the file writer, a
// short/failed write only leaves a temp file that is removed; the previous
// file at `path` is replaced only after the temp copy verified.
#pragma once

#include <cstdint>
#include <filesystem>
#include <memory>
#include <span>
#include <unordered_map>
#include <vector>

#include "whp_snapshot/snapshot.hpp"
#include "whp_snapshot/status.hpp"

namespace chrix::whp::snapshot {

enum class StoreFault {
    None = 0,
    BeforeWrite,               // fail before touching the store
    AfterWriteBeforeCommit,    // simulate work done but no commit
};

struct SnapshotNode {
    SnapshotData data;
    std::shared_ptr<const SnapshotNode> parent;
};

class SnapshotStore {
public:
    SnapshotStore() = default;

    // Publishes a full or incremental snapshot. Incremental snapshots must
    // name an existing parent node and the next generation.
    Status Publish(SnapshotData data, StoreFault fault = StoreFault::None);

    std::shared_ptr<const SnapshotNode> Find(std::uint64_t id) const;
    // Removes the store's reference. Descendants keep the chain alive.
    std::shared_ptr<const SnapshotNode> Remove(std::uint64_t id);
    bool Contains(std::uint64_t id) const;
    std::size_t Size() const noexcept { return nodes_.size(); }

    // Root -> leaf chain of snapshot data for `id`.
    Status ChainFor(std::uint64_t id, std::vector<const SnapshotData*>& chain) const;
    Status Materialize(std::uint64_t id, MaterializedMachine& out) const;

    std::uint64_t PublishedCount() const noexcept { return published_; }
    std::uint64_t FailedPublishCount() const noexcept { return failed_; }

private:
    std::unordered_map<std::uint64_t, std::shared_ptr<const SnapshotNode>> nodes_;
    std::uint64_t published_ = 0;
    std::uint64_t failed_ = 0;
};

// Atomic file publish: write temp, verify by decoding, then replace `path`.
// `fail_after_bytes < encoded.size()` injects a short write: the temp file is
// removed and the previous `path` content is untouched.
Status WriteSnapshotFile(const std::filesystem::path& path,
                         const SnapshotData& data,
                         std::uint64_t fail_after_bytes = ~std::uint64_t{0});

Status ReadSnapshotFile(const std::filesystem::path& path, SnapshotData& out);

}  // namespace chrix::whp::snapshot
