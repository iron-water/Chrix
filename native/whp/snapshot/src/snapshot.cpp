#include "whp_snapshot/snapshot.hpp"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <limits>

#include "whp_snapshot/sha256.hpp"

namespace chrix::whp::snapshot {
namespace {

constexpr std::array<std::uint8_t, 8> kMagic = {'C', 'H', 'X', 'S', 'N', 'A', 'P', '1'};
constexpr std::array<std::uint8_t, 8> kTrailerMagic = {'C', 'H', 'X', 'E', 'N', 'D', '0', '1'};
constexpr std::size_t kHeaderFixed = 8 + 4 + 4 + 8 + 8 + 8 + 4 + 4 + 8 + 8 + 8;  // 72
constexpr std::size_t kTrailerSize = 32 + 8;                                    // digest + magic
constexpr std::uint32_t kMaxRegions = 64;
constexpr std::uint32_t kMaxVcpus = 4096;
constexpr std::uint32_t kMaxExtras = 4096;
constexpr std::uint32_t kMaxNameBytes = 4096;

class ByteWriter {
public:
    explicit ByteWriter(std::vector<std::uint8_t>& out) : out_(out) {}

    void U8(std::uint8_t v) { out_.push_back(v); }
    void U32(std::uint32_t v) {
        for (int i = 0; i < 4; ++i) out_.push_back(static_cast<std::uint8_t>(v >> (i * 8)));
    }
    void U64(std::uint64_t v) {
        for (int i = 0; i < 8; ++i) out_.push_back(static_cast<std::uint8_t>(v >> (i * 8)));
    }
    void Bytes(const std::uint8_t* p, std::size_t n) { out_.insert(out_.end(), p, p + n); }
    void Bytes(std::span<const std::uint8_t> s) { Bytes(s.data(), s.size()); }

private:
    std::vector<std::uint8_t>& out_;
};

class ByteReader {
public:
    ByteReader(const std::uint8_t* data, std::size_t size) : data_(data), size_(size) {}

    std::size_t remaining() const noexcept { return size_ - pos_; }
    bool U32(std::uint32_t& v) {
        if (remaining() < 4) return false;
        v = 0;
        for (int i = 0; i < 4; ++i) v |= static_cast<std::uint32_t>(data_[pos_ + i]) << (i * 8);
        pos_ += 4;
        return true;
    }
    bool U64(std::uint64_t& v) {
        if (remaining() < 8) return false;
        v = 0;
        for (int i = 0; i < 8; ++i) v |= static_cast<std::uint64_t>(data_[pos_ + i]) << (i * 8);
        pos_ += 8;
        return true;
    }
    bool Bytes(std::size_t n, const std::uint8_t*& p) {
        if (remaining() < n) return false;
        p = data_ + pos_;
        pos_ += n;
        return true;
    }
    bool Skip(std::size_t n) {
        if (remaining() < n) return false;
        pos_ += n;
        return true;
    }

private:
    const std::uint8_t* data_;
    std::size_t size_;
    std::size_t pos_ = 0;
};

std::uint32_t LoadU32(const std::uint8_t* p) noexcept {
    return std::uint32_t(p[0]) | (std::uint32_t(p[1]) << 8) | (std::uint32_t(p[2]) << 16) |
           (std::uint32_t(p[3]) << 24);
}
std::uint64_t LoadU64(const std::uint8_t* p) noexcept {
    return std::uint64_t(LoadU32(p)) | (std::uint64_t(LoadU32(p + 4)) << 32);
}

const RamRegion* FindRegion(std::span<const RamRegion> regions, std::uint64_t gpa, std::uint64_t& offset) noexcept {
    for (const RamRegion& r : regions) {
        if (gpa >= r.gpa && gpa - r.gpa < r.size) {
            offset = gpa - r.gpa;
            return &r;
        }
    }
    return nullptr;
}

bool RegionsEqual(std::span<const RamRegion> a, std::span<const RamRegion> b) noexcept {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i)
        if (!(a[i] == b[i])) return false;
    return true;
}

}  // namespace

const char* ErrcName(Errc code) noexcept {
    switch (code) {
        case Errc::Ok: return "Ok";
        case Errc::InvalidArgument: return "InvalidArgument";
        case Errc::WhpUnavailable: return "WhpUnavailable";
        case Errc::WhpCallFailed: return "WhpCallFailed";
        case Errc::InvalidState: return "InvalidState";
        case Errc::CorruptSnapshot: return "CorruptSnapshot";
        case Errc::DigestMismatch: return "DigestMismatch";
        case Errc::UnsupportedVersion: return "UnsupportedVersion";
        case Errc::MissingParent: return "MissingParent";
        case Errc::DuplicateSnapshot: return "DuplicateSnapshot";
        case Errc::IoFailure: return "IoFailure";
        case Errc::OutOfMemory: return "OutOfMemory";
        case Errc::Internal: return "Internal";
    }
    return "Unknown";
}

std::string Status::ToString() const {
    if (ok()) return "ok";
    std::string s = ErrcName(code);
    if (hresult != 0) {
        char buf[24];
        std::snprintf(buf, sizeof(buf), " hr=0x%08lX", static_cast<unsigned long>(hresult));
        s += buf;
    }
    if (!message.empty()) {
        s += ": ";
        s += message;
    }
    return s;
}

Status ValidateRegions(std::span<const RamRegion> regions) {
    if (regions.empty()) return Status::Error(Errc::InvalidArgument, "no memory regions");
    if (regions.size() > kMaxRegions) return Status::Error(Errc::InvalidArgument, "too many memory regions");
    std::uint64_t prevEnd = 0;
    for (std::size_t i = 0; i < regions.size(); ++i) {
        const RamRegion& r = regions[i];
        if (r.size == 0 || (r.size & kPageMask) != 0)
            return Status::Error(Errc::InvalidArgument, "region size not page aligned");
        if ((r.gpa & kPageMask) != 0) return Status::Error(Errc::InvalidArgument, "region gpa not page aligned");
        if (r.size > std::numeric_limits<std::uint64_t>::max() - r.gpa)
            return Status::Error(Errc::InvalidArgument, "region wraps around the GPA space");
        if (i > 0 && r.gpa < prevEnd)
            return Status::Error(Errc::InvalidArgument, "regions are not sorted or overlap");
        prevEnd = r.gpa + r.size;
    }
    return Status::Ok();
}

Status ValidateMemoryRegions(std::span<const MemoryRegion> memory) {
    if (memory.empty()) return Status::Error(Errc::InvalidArgument, "no memory regions");
    if (memory.size() > kMaxRegions) return Status::Error(Errc::InvalidArgument, "too many memory regions");
    std::uint64_t prevEnd = 0;
    for (std::size_t i = 0; i < memory.size(); ++i) {
        const MemoryRegion& m = memory[i];
        if (m.host == nullptr) return Status::Error(Errc::InvalidArgument, "memory region host pointer is null");
        if (m.size == 0 || (m.size & kPageMask) != 0)
            return Status::Error(Errc::InvalidArgument, "memory region size not page aligned");
        if ((m.gpa & kPageMask) != 0)
            return Status::Error(Errc::InvalidArgument, "memory region gpa not page aligned");
        if (m.size > std::numeric_limits<std::uint64_t>::max() - m.gpa)
            return Status::Error(Errc::InvalidArgument, "memory region wraps around the GPA space");
        if (i > 0 && m.gpa < prevEnd)
            return Status::Error(Errc::InvalidArgument, "memory regions are not sorted or overlap");
        prevEnd = m.gpa + m.size;
    }
    return Status::Ok();
}

Status ValidateSnapshotData(const SnapshotData& d) {
    if (d.id == 0) return Status::Error(Errc::InvalidArgument, "snapshot id must be non-zero");
    Status st = ValidateRegions(d.regions);
    if (!st.ok()) return st;
    if (d.kind != SnapshotKind::Full && d.kind != SnapshotKind::Incremental)
        return Status::Error(Errc::InvalidArgument, "unknown snapshot kind");

    if (d.kind == SnapshotKind::Full) {
        if (d.parentId != 0) return Status::Error(Errc::InvalidArgument, "full snapshot must not have a parent");
        if (d.generation != 0) return Status::Error(Errc::InvalidArgument, "full snapshot generation must be 0");
        if (!d.pages.empty()) return Status::Error(Errc::InvalidArgument, "full snapshot must not carry pages");
        if (d.regionImages.size() != d.regions.size())
            return Status::Error(Errc::InvalidArgument, "region image count mismatch");
        for (std::size_t i = 0; i < d.regions.size(); ++i)
            if (d.regionImages[i].size() != d.regions[i].size)
                return Status::Error(Errc::InvalidArgument, "region image size mismatch");
    } else {
        if (d.parentId == 0) return Status::Error(Errc::InvalidArgument, "incremental snapshot needs a parent");
        if (d.generation == 0) return Status::Error(Errc::InvalidArgument, "incremental generation must be >= 1");
        if (!d.regionImages.empty())
            return Status::Error(Errc::InvalidArgument, "incremental snapshot must not carry region images");
        std::uint64_t prevGpa = 0;
        bool first = true;
        for (const PageRecord& p : d.pages) {
            if ((p.gpa & kPageMask) != 0)
                return Status::Error(Errc::InvalidArgument, "dirty page gpa not page aligned");
            if (p.data.size() != kPageSize) return Status::Error(Errc::InvalidArgument, "dirty page size mismatch");
            if (!first && p.gpa <= prevGpa)
                return Status::Error(Errc::InvalidArgument, "dirty pages are not strictly ascending");
            std::uint64_t off = 0;
            if (FindRegion(d.regions, p.gpa, off) == nullptr)
                return Status::Error(Errc::InvalidArgument, "dirty page outside memory regions");
            prevGpa = p.gpa;
            first = false;
        }
    }

    std::uint32_t prevVp = 0;
    bool firstVp = true;
    for (const VcpuState& v : d.vcpus) {
        if (!firstVp && v.vpIndex <= prevVp)
            return Status::Error(Errc::InvalidArgument, "vcpu states are not strictly ascending by vpIndex");
        firstVp = false;
        prevVp = v.vpIndex;
    }
    for (std::size_t i = 0; i < d.extras.size(); ++i) {
        const NamedBlob& b = d.extras[i];
        if (b.name.empty() || b.name.size() > kMaxNameBytes)
            return Status::Error(Errc::InvalidArgument, "extra blob name is empty or too long");
        if (i > 0 && !(d.extras[i - 1].name < b.name))
            return Status::Error(Errc::InvalidArgument, "extra blobs are not strictly sorted by name");
    }
    if (d.extras.size() > kMaxExtras) return Status::Error(Errc::InvalidArgument, "too many extra blobs");
    return Status::Ok();
}

Status EncodeSnapshot(const SnapshotData& data, std::vector<std::uint8_t>& out) {
    Status st = ValidateSnapshotData(data);
    if (!st.ok()) return st;

    // Body.
    std::vector<std::uint8_t> body;
    std::uint64_t pageCount = 0;
    std::uint64_t fullBytes = 0;
    if (data.kind == SnapshotKind::Full) {
        for (const auto& img : data.regionImages) fullBytes += img.size();
        pageCount = fullBytes / kPageSize;
        body.reserve(static_cast<std::size_t>(fullBytes) + 64);
        for (const auto& img : data.regionImages) body.insert(body.end(), img.begin(), img.end());
    } else {
        pageCount = data.pages.size();
        body.reserve(data.pages.size() * (16 + kPageSize) + 64);
        ByteWriter w(body);
        for (const PageRecord& p : data.pages) {
            w.U64(p.gpa);
            w.U32(static_cast<std::uint32_t>(p.data.size()));
            w.Bytes(p.data);
        }
    }
    {
        ByteWriter w(body);
        w.U32(static_cast<std::uint32_t>(data.vcpus.size()));
        for (const VcpuState& v : data.vcpus) {
            w.U32(v.vpIndex);
            w.U32(static_cast<std::uint32_t>(v.registers.size()));
            w.Bytes(v.registers);
            w.U32(static_cast<std::uint32_t>(v.xsave.size()));
            w.Bytes(v.xsave);
            w.U32(static_cast<std::uint32_t>(v.apic.size()));
            w.Bytes(v.apic);
        }
        w.U32(static_cast<std::uint32_t>(data.extras.size()));
        for (const NamedBlob& b : data.extras) {
            w.U32(static_cast<std::uint32_t>(b.name.size()));
            w.Bytes(reinterpret_cast<const std::uint8_t*>(b.name.data()), b.name.size());
            w.U64(static_cast<std::uint64_t>(b.data.size()));
            w.Bytes(b.data);
        }
    }

    out.clear();
    out.reserve(kHeaderFixed + data.regions.size() * 16 + body.size() + kTrailerSize);
    ByteWriter w(out);
    w.Bytes(kMagic.data(), kMagic.size());
    w.U32(kSnapshotFormatVersion);
    w.U32(static_cast<std::uint32_t>(data.kind));
    w.U64(data.id);
    w.U64(data.parentId);
    w.U64(data.generation);
    w.U32(static_cast<std::uint32_t>(kPageSize));
    w.U32(static_cast<std::uint32_t>(data.regions.size()));
    w.U64(pageCount);
    w.U64(fullBytes);
    w.U64(static_cast<std::uint64_t>(body.size()));
    for (const RamRegion& r : data.regions) {
        w.U64(r.gpa);
        w.U64(r.size);
    }
    out.insert(out.end(), body.begin(), body.end());

    const Sha256Digest digest = Sha256(out);
    out.insert(out.end(), digest.begin(), digest.end());
    out.insert(out.end(), kTrailerMagic.begin(), kTrailerMagic.end());
    return Status::Ok();
}

Status DecodeSnapshot(std::span<const std::uint8_t> bytes, SnapshotData& out) {
    out = SnapshotData{};
    if (bytes.size() < kHeaderFixed + kTrailerSize)
        return Status::Error(Errc::CorruptSnapshot, "snapshot shorter than header + trailer");
    const std::uint8_t* p = bytes.data();
    if (std::memcmp(p, kMagic.data(), kMagic.size()) != 0)
        return Status::Error(Errc::CorruptSnapshot, "bad snapshot magic");
    const std::uint32_t version = LoadU32(p + 8);
    if (version != kSnapshotFormatVersion)
        return Status::Error(Errc::UnsupportedVersion, "unsupported snapshot format version");
    const std::uint32_t kindRaw = LoadU32(p + 12);
    if (kindRaw != static_cast<std::uint32_t>(SnapshotKind::Full) &&
        kindRaw != static_cast<std::uint32_t>(SnapshotKind::Incremental))
        return Status::Error(Errc::CorruptSnapshot, "unknown snapshot kind");

    const std::uint64_t id = LoadU64(p + 16);
    const std::uint64_t parentId = LoadU64(p + 24);
    const std::uint64_t generation = LoadU64(p + 32);
    const std::uint32_t pageSize = LoadU32(p + 40);
    const std::uint32_t regionCount = LoadU32(p + 44);
    const std::uint64_t pageCount = LoadU64(p + 48);
    const std::uint64_t fullBytes = LoadU64(p + 56);
    const std::uint64_t bodyBytes = LoadU64(p + 64);

    if (pageSize != kPageSize) return Status::Error(Errc::CorruptSnapshot, "unexpected page size");
    if (regionCount == 0 || regionCount > kMaxRegions)
        return Status::Error(Errc::CorruptSnapshot, "bad region count");
    const std::size_t regionTable = static_cast<std::size_t>(regionCount) * 16;
    if (bodyBytes > bytes.size()) return Status::Error(Errc::CorruptSnapshot, "body size out of range");
    const std::size_t bodyOffset = kHeaderFixed + regionTable;
    if (bodyOffset > bytes.size() || bytes.size() - bodyOffset < bodyBytes + kTrailerSize)
        return Status::Error(Errc::CorruptSnapshot, "snapshot size does not match header");
    if (bodyOffset + static_cast<std::size_t>(bodyBytes) + kTrailerSize != bytes.size())
        return Status::Error(Errc::CorruptSnapshot, "snapshot has trailing or missing bytes");

    const std::size_t digestOffset = bytes.size() - kTrailerSize;
    if (std::memcmp(p + bytes.size() - 8, kTrailerMagic.data(), 8) != 0)
        return Status::Error(Errc::CorruptSnapshot, "bad snapshot trailer magic");
    const Sha256Digest actual = Sha256(bytes.first(digestOffset));
    if (std::memcmp(actual.data(), p + digestOffset, 32) != 0)
        return Status::Error(Errc::DigestMismatch, "snapshot digest mismatch");

    std::vector<RamRegion> regions;
    regions.reserve(regionCount);
    for (std::uint32_t i = 0; i < regionCount; ++i) {
        const std::uint8_t* rp = p + kHeaderFixed + static_cast<std::size_t>(i) * 16;
        regions.push_back(RamRegion{LoadU64(rp), LoadU64(rp + 8)});
    }
    Status st = ValidateRegions(regions);
    if (!st.ok()) return Status::Error(Errc::CorruptSnapshot, std::string("bad region table: ") + st.message);

    out.kind = static_cast<SnapshotKind>(kindRaw);
    out.id = id;
    out.parentId = parentId;
    out.generation = generation;
    out.regions = std::move(regions);

    ByteReader reader(p + bodyOffset, static_cast<std::size_t>(bodyBytes));
    if (out.kind == SnapshotKind::Full) {
        std::uint64_t sum = 0;
        for (const RamRegion& r : out.regions) sum += r.size;
        if (sum != fullBytes) return Status::Error(Errc::CorruptSnapshot, "full memory size mismatch");
        if (pageCount != fullBytes / kPageSize)
            return Status::Error(Errc::CorruptSnapshot, "full page count mismatch");
        out.regionImages.resize(out.regions.size());
        for (std::size_t i = 0; i < out.regions.size(); ++i) {
            const std::uint8_t* data = nullptr;
            if (!reader.Bytes(static_cast<std::size_t>(out.regions[i].size), data))
                return Status::Error(Errc::CorruptSnapshot, "truncated region image");
            out.regionImages[i].assign(data, data + out.regions[i].size);
        }
    } else {
        if (fullBytes != 0) return Status::Error(Errc::CorruptSnapshot, "incremental snapshot has full bytes");
        if (pageCount > bodyBytes / (12 + kPageSize) + 1)
            return Status::Error(Errc::CorruptSnapshot, "page count out of range");
        out.pages.reserve(static_cast<std::size_t>(pageCount));
        for (std::uint64_t i = 0; i < pageCount; ++i) {
            std::uint64_t gpa = 0;
            std::uint32_t len = 0;
            const std::uint8_t* data = nullptr;
            if (!reader.U64(gpa) || !reader.U32(len) || len != kPageSize || !reader.Bytes(len, data))
                return Status::Error(Errc::CorruptSnapshot, "truncated page record");
            PageRecord rec;
            rec.gpa = gpa;
            rec.data.assign(data, data + len);
            out.pages.push_back(std::move(rec));
        }
    }

    std::uint32_t vcpuCount = 0;
    if (!reader.U32(vcpuCount) || vcpuCount > kMaxVcpus)
        return Status::Error(Errc::CorruptSnapshot, "bad vcpu count");
    out.vcpus.resize(vcpuCount);
    for (std::uint32_t i = 0; i < vcpuCount; ++i) {
        VcpuState& v = out.vcpus[i];
        if (!reader.U32(v.vpIndex)) return Status::Error(Errc::CorruptSnapshot, "truncated vcpu state");
        for (int b = 0; b < 3; ++b) {
            std::uint32_t len = 0;
            if (!reader.U32(len)) return Status::Error(Errc::CorruptSnapshot, "truncated vcpu blob length");
            const std::uint8_t* data = nullptr;
            if (!reader.Bytes(len, data)) return Status::Error(Errc::CorruptSnapshot, "truncated vcpu blob");
            if (b == 0) v.registers.assign(data, data + len);
            if (b == 1) v.xsave.assign(data, data + len);
            if (b == 2) v.apic.assign(data, data + len);
        }
    }

    std::uint32_t extraCount = 0;
    if (!reader.U32(extraCount) || extraCount > kMaxExtras)
        return Status::Error(Errc::CorruptSnapshot, "bad extra count");
    out.extras.resize(extraCount);
    for (std::uint32_t i = 0; i < extraCount; ++i) {
        std::uint32_t nameLen = 0;
        if (!reader.U32(nameLen) || nameLen == 0 || nameLen > kMaxNameBytes)
            return Status::Error(Errc::CorruptSnapshot, "bad extra name length");
        const std::uint8_t* name = nullptr;
        if (!reader.Bytes(nameLen, name)) return Status::Error(Errc::CorruptSnapshot, "truncated extra name");
        out.extras[i].name.assign(reinterpret_cast<const char*>(name), nameLen);
        std::uint64_t dataLen = 0;
        const std::uint8_t* data = nullptr;
        if (!reader.U64(dataLen) || !reader.Bytes(static_cast<std::size_t>(dataLen), data))
            return Status::Error(Errc::CorruptSnapshot, "truncated extra data");
        out.extras[i].data.assign(data, data + dataLen);
    }
    if (reader.remaining() != 0) return Status::Error(Errc::CorruptSnapshot, "unexpected trailing body bytes");

    st = ValidateSnapshotData(out);
    if (!st.ok()) return Status::Error(Errc::CorruptSnapshot, std::string("snapshot validation failed: ") + st.message);
    return Status::Ok();
}

Status CaptureFullMemory(std::span<const MemoryRegion> memory,
                         std::vector<std::vector<std::uint8_t>>& images,
                         std::vector<RamRegion>& regions) {
    Status st = ValidateMemoryRegions(memory);
    if (!st.ok()) return st;
    images.clear();
    regions.clear();
    images.reserve(memory.size());
    regions.reserve(memory.size());
    for (const MemoryRegion& m : memory) {
        regions.push_back(RamRegion{m.gpa, m.size});
        images.emplace_back(m.host, m.host + m.size);
    }
    return Status::Ok();
}

Status CaptureDirtyMemory(std::span<const MemoryRegion> memory,
                          const PageSet& dirty,
                          std::vector<PageRecord>& pages,
                          std::vector<RamRegion>& regions) {
    Status st = ValidateMemoryRegions(memory);
    if (!st.ok()) return st;
    pages.clear();
    regions.clear();
    regions.reserve(memory.size());
    for (const MemoryRegion& m : memory) regions.push_back(RamRegion{m.gpa, m.size});

    for (const PageRange& range : dirty.Ranges()) {
        for (std::uint64_t i = 0; i < range.pageCount; ++i) {
            const std::uint64_t gpa = (range.firstPage + i) << kPageShift;
            std::uint64_t off = 0;
            const RamRegion* region = FindRegion(regions, gpa, off);
            if (region == nullptr)
                return Status::Error(Errc::InvalidArgument, "dirty page outside guest RAM");
            const MemoryRegion* view = nullptr;
            for (const MemoryRegion& m : memory)
                if (m.gpa == region->gpa) {
                    view = &m;
                    break;
                }
            if (view == nullptr) return Status::Error(Errc::Internal, "memory view lookup failed");
            PageRecord rec;
            rec.gpa = gpa;
            rec.data.assign(view->host + off, view->host + off + kPageSize);
            pages.push_back(std::move(rec));
        }
    }
    return Status::Ok();
}

Status ApplySnapshotMemory(const SnapshotData& snapshot, std::span<const MemoryRegion> memory) {
    Status st = ValidateMemoryRegions(memory);
    if (!st.ok()) return st;
    std::vector<RamRegion> live;
    live.reserve(memory.size());
    for (const MemoryRegion& m : memory) live.push_back(RamRegion{m.gpa, m.size});
    if (!RegionsEqual(live, snapshot.regions))
        return Status::Error(Errc::InvalidArgument, "snapshot region layout does not match live memory");

    if (snapshot.kind == SnapshotKind::Full) {
        for (std::size_t i = 0; i < memory.size(); ++i) {
            if (snapshot.regionImages[i].size() != memory[i].size)
                return Status::Error(Errc::CorruptSnapshot, "region image size mismatch");
            std::memcpy(memory[i].host, snapshot.regionImages[i].data(), static_cast<std::size_t>(memory[i].size));
        }
        return Status::Ok();
    }
    for (const PageRecord& p : snapshot.pages) {
        std::uint64_t off = 0;
        const RamRegion* r = FindRegion(snapshot.regions, p.gpa, off);
        if (r == nullptr) return Status::Error(Errc::CorruptSnapshot, "page outside snapshot regions");
        const MemoryRegion* view = nullptr;
        for (const MemoryRegion& m : memory)
            if (m.gpa == r->gpa) {
                view = &m;
                break;
            }
        if (view == nullptr) return Status::Error(Errc::Internal, "memory view lookup failed");
        std::memcpy(view->host + off, p.data.data(), kPageSize);
    }
    return Status::Ok();
}

Status MaterializeChain(std::span<const SnapshotData* const> chain, MaterializedMachine& out) {
    out = MaterializedMachine{};
    if (chain.empty()) return Status::Error(Errc::InvalidArgument, "empty snapshot chain");
    const SnapshotData& root = *chain[0];
    if (root.kind != SnapshotKind::Full)
        return Status::Error(Errc::InvalidArgument, "snapshot chain must start with a full snapshot");
    Status st = ValidateSnapshotData(root);
    if (!st.ok()) return st;

    out.regions = root.regions;
    out.memory = root.regionImages;
    out.vcpus = root.vcpus;
    out.extras = root.extras;
    out.snapshotId = root.id;
    out.generation = root.generation;
    std::uint64_t prevId = root.id;
    std::uint64_t prevGen = root.generation;

    for (std::size_t i = 1; i < chain.size(); ++i) {
        const SnapshotData& node = *chain[i];
        st = ValidateSnapshotData(node);
        if (!st.ok()) return st;
        if (node.kind != SnapshotKind::Incremental)
            return Status::Error(Errc::InvalidArgument, "snapshot chain has a second full snapshot");
        if (node.parentId != prevId)
            return Status::Error(Errc::InvalidArgument, "snapshot chain parent link is broken");
        if (node.generation != prevGen + 1)
            return Status::Error(Errc::InvalidArgument, "snapshot chain generation gap");
        if (!RegionsEqual(out.regions, node.regions))
            return Status::Error(Errc::InvalidArgument, "snapshot chain region layout changed");
        for (const PageRecord& p : node.pages) {
            std::uint64_t off = 0;
            const RamRegion* r = FindRegion(out.regions, p.gpa, off);
            if (r == nullptr) return Status::Error(Errc::CorruptSnapshot, "dirty page outside regions");
            std::size_t regionIndex = static_cast<std::size_t>(r - out.regions.data());
            std::memcpy(out.memory[regionIndex].data() + off, p.data.data(), kPageSize);
        }
        if (!node.vcpus.empty()) out.vcpus = node.vcpus;
        if (!node.extras.empty()) out.extras = node.extras;
        out.snapshotId = node.id;
        out.generation = node.generation;
        prevId = node.id;
        prevGen = node.generation;
    }
    return Status::Ok();
}

Status CompareMemoryImages(std::span<const RamRegion> regions,
                           std::span<const std::vector<std::uint8_t>> a,
                           std::span<const std::vector<std::uint8_t>> b,
                           MemoryComparison& out) {
    out = MemoryComparison{};
    if (a.size() != regions.size() || b.size() != regions.size())
        return Status::Error(Errc::InvalidArgument, "image count does not match regions");
    for (std::size_t i = 0; i < regions.size(); ++i) {
        if (a[i].size() != regions[i].size || b[i].size() != regions[i].size)
            return Status::Error(Errc::InvalidArgument, "image size does not match region size");
        for (std::size_t off = 0; off < a[i].size(); ++off) {
            if (a[i][off] != b[i][off]) {
                if (out.differingBytes == 0) out.firstGpa = regions[i].gpa + off;
                ++out.differingBytes;
            }
        }
    }
    return Status::Ok();
}

}  // namespace chrix::whp::snapshot
