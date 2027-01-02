#include "whp_snapshot/store.hpp"

#include <algorithm>
#include <fstream>
#include <system_error>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

namespace chrix::whp::snapshot {

Status SnapshotStore::Publish(SnapshotData data, StoreFault fault) {
    Status st = ValidateSnapshotData(data);
    if (!st.ok()) {
        ++failed_;
        return st;
    }
    if (nodes_.find(data.id) != nodes_.end()) {
        ++failed_;
        return Status::Error(Errc::DuplicateSnapshot, "snapshot id already exists");
    }
    std::shared_ptr<const SnapshotNode> parent;
    if (data.kind == SnapshotKind::Incremental) {
        const auto it = nodes_.find(data.parentId);
        if (it == nodes_.end()) {
            ++failed_;
            return Status::Error(Errc::MissingParent, "incremental snapshot parent is not in the store");
        }
        if (data.generation != it->second->data.generation + 1) {
            ++failed_;
            return Status::Error(Errc::InvalidArgument, "incremental generation does not follow its parent");
        }
        parent = it->second;
    }
    if (fault != StoreFault::None) {
        ++failed_;
        return Status::Error(Errc::IoFailure, "injected snapshot publish fault");
    }
    auto node = std::make_shared<SnapshotNode>();
    node->data = std::move(data);
    node->parent = std::move(parent);
    nodes_.emplace(node->data.id, node);
    ++published_;
    return Status::Ok();
}

std::shared_ptr<const SnapshotNode> SnapshotStore::Find(std::uint64_t id) const {
    const auto it = nodes_.find(id);
    return it == nodes_.end() ? nullptr : it->second;
}

std::shared_ptr<const SnapshotNode> SnapshotStore::Remove(std::uint64_t id) {
    const auto it = nodes_.find(id);
    if (it == nodes_.end()) return nullptr;
    std::shared_ptr<const SnapshotNode> node = it->second;
    nodes_.erase(it);
    return node;
}

bool SnapshotStore::Contains(std::uint64_t id) const { return nodes_.find(id) != nodes_.end(); }

Status SnapshotStore::ChainFor(std::uint64_t id, std::vector<const SnapshotData*>& chain) const {
    chain.clear();
    std::shared_ptr<const SnapshotNode> node = Find(id);
    if (!node) return Status::Error(Errc::MissingParent, "snapshot id is not in the store");
    for (std::shared_ptr<const SnapshotNode> cur = node; cur; cur = cur->parent)
        chain.push_back(&cur->data);
    std::reverse(chain.begin(), chain.end());
    return Status::Ok();
}

Status SnapshotStore::Materialize(std::uint64_t id, MaterializedMachine& out) const {
    std::vector<const SnapshotData*> chain;
    Status st = ChainFor(id, chain);
    if (!st.ok()) return st;
    return MaterializeChain(chain, out);
}

Status WriteSnapshotFile(const std::filesystem::path& path,
                         const SnapshotData& data,
                         std::uint64_t fail_after_bytes) {
    std::vector<std::uint8_t> encoded;
    Status st = EncodeSnapshot(data, encoded);
    if (!st.ok()) return st;

    std::filesystem::path temp = path;
    temp += L".tmp";
    temp += std::to_wstring(GetCurrentProcessId());

    const std::uint64_t to_write =
        fail_after_bytes < encoded.size() ? fail_after_bytes : static_cast<std::uint64_t>(encoded.size());
    {
        std::ofstream file(temp, std::ios::binary | std::ios::trunc);
        if (!file) return Status::Error(Errc::IoFailure, "cannot create snapshot temp file");
        if (to_write != 0)
            file.write(reinterpret_cast<const char*>(encoded.data()), static_cast<std::streamsize>(to_write));
        file.flush();
        if (!file.good()) {
            file.close();
            std::error_code ec;
            std::filesystem::remove(temp, ec);
            return Status::Error(Errc::IoFailure, "failed writing snapshot temp file");
        }
    }
    if (to_write < encoded.size()) {
        std::error_code ec;
        std::filesystem::remove(temp, ec);
        return Status::Error(Errc::IoFailure, "injected short snapshot write");
    }

    // Verify the temp copy decodes and its digest matches before replacing.
    {
        SnapshotData check;
        st = ReadSnapshotFile(temp, check);
        if (!st.ok()) {
            std::error_code ec;
            std::filesystem::remove(temp, ec);
            return st;
        }
    }
    if (!MoveFileExW(temp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        const DWORD err = GetLastError();
        std::error_code ec;
        std::filesystem::remove(temp, ec);
        return Status::Error(Errc::IoFailure, "atomic snapshot replace failed", static_cast<long>(err));
    }
    return Status::Ok();
}

Status ReadSnapshotFile(const std::filesystem::path& path, SnapshotData& out) {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file) return Status::Error(Errc::IoFailure, "cannot open snapshot file");
    const std::streamsize size = file.tellg();
    if (size < 0) return Status::Error(Errc::IoFailure, "cannot size snapshot file");
    file.seekg(0, std::ios::beg);
    std::vector<std::uint8_t> bytes(static_cast<std::size_t>(size));
    if (size > 0 && !file.read(reinterpret_cast<char*>(bytes.data()), size))
        return Status::Error(Errc::IoFailure, "cannot read snapshot file");
    return DecodeSnapshot(bytes, out);
}

}  // namespace chrix::whp::snapshot
