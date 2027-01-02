// Pure logic tests for native/whp/snapshot (no WHP partition required):
// page sets, host write epochs, dirty tracker failure preservation, barrier
// ordering, snapshot codec, 3-generation incremental chains, parent
// destruction, publish failure preservation and atomic file publish.
#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <set>
#include <string>
#include <thread>
#include <tuple>
#include <vector>

#include "test_harness.hpp"
#include "whp_snapshot/whp_snapshot.hpp"

using namespace chrix::whp::snapshot;
using snap_test::TestContext;

namespace {

// ---------------------------------------------------------------------------
// Fakes and helpers
// ---------------------------------------------------------------------------

class FakeDirtySource : public DirtySource {
public:
    PageSet next;
    bool fail = false;
    std::vector<std::string>* events = nullptr;
    int queryCount = 0;

    Status Query(PageSet& out) override {
        ++queryCount;
        if (events) events->push_back("whp.query");
        out.UnionWith(next);
        next.Clear();
        if (fail) return Status::Error(Errc::WhpCallFailed, "fake dirty query failure", 0x1234);
        return Status::Ok();
    }
};

class FakeCpuSource : public CpuStateSource {
public:
    VcpuState state;
    bool fail = false;
    int captures = 0;

    FakeCpuSource() {
        state.vpIndex = 0;
        state.registers.assign(96, 0x5A);
        state.xsave.assign(120, 0xA5);
        state.apic.assign(64, 0x3C);
    }

    Status Capture(std::vector<VcpuState>& out) override {
        ++captures;
        if (fail) return Status::Error(Errc::Internal, "fake cpu capture failure");
        out = {state};
        return Status::Ok();
    }
};

struct DeviceExtras {
    std::uint64_t diskCursor = 0;
    std::uint64_t mountGen = 0;
    std::uint32_t netGen = 0;

    Status operator()(std::vector<NamedBlob>& out) const {
        out.clear();
        NamedBlob net;
        net.name = "device.net";
        for (int i = 0; i < 4; ++i) net.data.push_back(static_cast<std::uint8_t>(netGen >> (i * 8)));
        NamedBlob disk;
        disk.name = "device.virtio-blk";
        for (int i = 0; i < 8; ++i) disk.data.push_back(static_cast<std::uint8_t>(diskCursor >> (i * 8)));
        NamedBlob mount;
        mount.name = "mount.root";
        for (int i = 0; i < 8; ++i) mount.data.push_back(static_cast<std::uint8_t>(mountGen >> (i * 8)));
        out.push_back(std::move(net));
        out.push_back(std::move(disk));
        out.push_back(std::move(mount));
        return Status::Ok();
    }
};

struct SimRegion {
    std::uint64_t gpa = 0;
    std::vector<std::uint8_t> bytes;
};

struct SimMemory {
    std::vector<SimRegion> regions;

    std::vector<MemoryRegion> Views() {
        std::vector<MemoryRegion> views;
        views.reserve(regions.size());
        for (SimRegion& r : regions) views.push_back(MemoryRegion{r.gpa, r.bytes.data(), r.bytes.size()});
        return views;
    }

    SimRegion* Find(std::uint64_t gpa) {
        for (SimRegion& r : regions)
            if (gpa >= r.gpa && gpa < r.gpa + r.bytes.size()) return &r;
        return nullptr;
    }

    void FillPattern(std::uint64_t seed) {
        std::uint64_t s = seed;
        for (SimRegion& r : regions) {
            for (auto& b : r.bytes) {
                s = s * 6364136223846793005ull + 1442695040888963407ull;
                b = static_cast<std::uint8_t>(s >> 56);
            }
        }
    }
};

struct LogicHarness {
    SimMemory mem;
    HostWriteLog log;
    FakeDirtySource whp;
    DirtyTracker tracker;
    SnapshotStore store;
    ConsistencyBarrier barrier;
    FakeCpuSource cpu;
    DeviceExtras extras;
    SnapshotterOptions opts;
    std::unique_ptr<Snapshotter> snap;

    explicit LogicHarness(const std::vector<std::pair<std::uint64_t, std::uint64_t>>& regionSpecs)
        : barrier(log, whp, tracker) {
        for (const auto& [gpa, size] : regionSpecs) {
            SimRegion r;
            r.gpa = gpa;
            r.bytes.resize(static_cast<std::size_t>(size));
            mem.regions.push_back(std::move(r));
        }
        mem.FillPattern(0xC0FFEEull);
        opts.memory = mem.Views();
        opts.capture_extras = [this](std::vector<NamedBlob>& out) { return extras(out); };
        snap = std::make_unique<Snapshotter>(barrier, tracker, store, &cpu, opts);
    }

    BarrierHooks Hooks() {
        BarrierHooks h;
        h.quiesce = []() -> Status { return Status::Ok(); };
        h.resume = []() {};
        return h;
    }

    Status Capture(std::uint64_t id,
                   bool forceFull = false,
                   bool updateTracker = true,
                   StoreFault fault = StoreFault::None,
                   CaptureResult* result = nullptr) {
        CaptureRequest req;
        req.snapshotId = id;
        req.force_full = forceFull;
        req.update_tracker = updateTracker;
        req.store_fault = fault;
        CaptureResult local;
        return snap->Capture(Hooks(), req, result ? *result : local);
    }

    // Host/DMA write: patch the simulated RAM and report it through the log.
    bool HostWrite(std::uint64_t gpa, const std::vector<std::uint8_t>& data) {
        SimRegion* r = mem.Find(gpa);
        if (!r) return false;
        const std::uint64_t off = gpa - r->gpa;
        if (off + data.size() > r->bytes.size()) return false;
        std::memcpy(r->bytes.data() + off, data.data(), data.size());
        log.NoteWrite(gpa, data.size());
        return true;
    }
};

bool SameSnapshot(const SnapshotData& a, const SnapshotData& b) {
    return a.kind == b.kind && a.id == b.id && a.parentId == b.parentId && a.generation == b.generation &&
           a.regions == b.regions && a.regionImages == b.regionImages && a.pages == b.pages &&
           a.vcpus == b.vcpus && a.extras == b.extras;
}

bool SameMaterialized(const MaterializedMachine& a, const MaterializedMachine& b, std::string& why) {
    if (a.regions != b.regions) {
        why = "region layout differs";
        return false;
    }
    MemoryComparison cmp;
    Status st = CompareMemoryImages(a.regions, a.memory, b.memory, cmp);
    if (!st.ok()) {
        why = "compare failed: " + st.ToString();
        return false;
    }
    if (!cmp.equal()) {
        why = "memory differs at first gpa " + std::to_string(cmp.firstGpa) + " (" +
              std::to_string(cmp.differingBytes) + " bytes)";
        return false;
    }
    if (a.vcpus != b.vcpus) {
        why = "vcpu state differs";
        return false;
    }
    if (a.extras != b.extras) {
        why = "extras differ";
        return false;
    }
    why = "equal";
    return true;
}

std::string Hex(const Sha256Digest& d) {
    static const char* kHex = "0123456789abcdef";
    std::string s;
    for (std::uint8_t b : d) {
        s.push_back(kHex[b >> 4]);
        s.push_back(kHex[b & 15]);
    }
    return s;
}

}  // namespace

// ---------------------------------------------------------------------------
// PageSet
// ---------------------------------------------------------------------------

SNAP_TEST("logic", "page_set", logic_page_set_test) {
    PageSet s;
    t.Check(s.Empty(), "new set is empty");
    s.AddPage(0);
    s.AddPage(63);
    s.AddPage(64);
    s.AddPages(100, 5);
    t.CheckEq<std::uint64_t>(s.Count(), 8, "count after single/range adds");
    t.Check(s.Contains(0) && s.Contains(63) && s.Contains(64) && s.Contains(104), "contains added pages");
    t.Check(!s.Contains(1) && !s.Contains(99) && !s.Contains(105), "rejects absent pages");
    t.CheckEq<std::uint64_t>(s.MaxPage(), 104, "max page");

    auto ranges = s.Ranges();
    // pages 63 and 64 coalesce into one range {63, 2}; page 0 and 100..104 are separate.
    bool okRanges = ranges.size() == 3 && ranges[0] == PageRange{0, 1} && ranges[1] == PageRange{63, 2} &&
                    ranges[2] == PageRange{100, 5};
    t.Check(okRanges, "coalesced ranges");

    PageSet g;
    g.AddGpaRange(0x1FFE, 4);  // spans page 1 (0x1FFE..0x1FFF) and page 2 (0x2000..0x2001)
    t.Check(g.Contains(1) && g.Contains(2) && g.Count() == 2 && !g.Contains(3), "gpa range crosses page boundary");
    g.AddGpaRange(0x3000, 0);
    t.CheckEq<std::uint64_t>(g.Count(), 2, "zero-length gpa range ignored");

    PageSet u;
    u.UnionWith(s);
    u.UnionWith(g);
    t.Check(u.Contains(1) && u.Contains(2) && u.Contains(63) && u.Count() == 10, "union merges sets");

    auto words = u.Words();
    PageSet round;
    t.Check(PageSet::FromWords(words, round), "FromWords accepts canonical words");
    t.Check(round == u, "Words/FromWords round-trip");

    std::vector<std::pair<std::uint64_t, std::uint64_t>> bad = {{1, 0}};
    t.Check(!PageSet::FromWords(bad, round), "FromWords rejects zero mask");
    bad = {{2, 1}, {2, 2}};
    t.Check(!PageSet::FromWords(bad, round), "FromWords rejects duplicate/unsorted words");

    // Overflow saturation: must not wrap around.
    PageSet tail;
    tail.AddGpaRange(~std::uint64_t{0} - 3, 16);
    t.Check(tail.Contains((~std::uint64_t{0}) >> 12), "saturating range ends at last page");

    // Equality / Clear.
    PageSet copy = u;
    t.Check(copy == u, "copy compares equal");
    copy.Clear();
    t.Check(copy.Empty() && !(copy == u), "clear empties set");
}

// ---------------------------------------------------------------------------
// SHA-256
// ---------------------------------------------------------------------------

SNAP_TEST("logic", "sha256", logic_sha256_test) {
    const std::uint8_t empty[] = {0};
    t.CheckEq<std::string>(Hex(Sha256(std::span<const std::uint8_t>(empty, 0))),
                           "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "sha256(empty)");
    const std::string abc = "abc";
    t.CheckEq<std::string>(
        Hex(Sha256(std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(abc.data()), abc.size()))),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "sha256(abc)");
    // 56-byte input forces a second padding block.
    std::vector<std::uint8_t> block(56, 'a');
    t.CheckEq<std::string>(Hex(Sha256(block)), "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a",
                           "sha256(56 x 'a')");
}

// ---------------------------------------------------------------------------
// Host write log epochs
// ---------------------------------------------------------------------------

SNAP_TEST("logic", "write_log_epochs", logic_write_log_epochs_test) {
    HostWriteLog log;
    log.NoteWrite(0x1FFE, 4);  // pages 1 and 2
    PageSet e1 = log.SealEpoch();
    t.Check(e1.Contains(1) && e1.Contains(2) && e1.Count() == 2, "seal returns pages across boundary");
    t.CheckEq<std::uint64_t>(log.SealedEpochs(), 1, "sealed epoch counter");
    PageSet e2 = log.SealEpoch();
    t.Check(e2.Empty(), "empty epoch after seal");
    log.NotePage(77);
    PageSet e3 = log.SealEpoch();
    t.Check(e3.Contains(77) && e3.Count() == 1, "NotePage recorded");
    log.NoteWrite(0, 1);
    log.Reset();
    t.Check(log.SealEpoch().Empty(), "Reset drops pending records");
    t.CheckEq<std::uint64_t>(log.TotalWrites(), 3, "write counter");

    // Concurrent writers racing with seals: the union of all sealed epochs
    // must cover every page that was ever written.
    HostWriteLog concurrent;
    constexpr int kThreads = 4;
    constexpr int kPagesPerThread = 64;
    constexpr int kWritesPerThread = 3000;
    std::atomic<int> done{0};
    std::vector<std::thread> writers;
    for (int th = 0; th < kThreads; ++th) {
        writers.emplace_back([&, th] {
            for (int i = 0; i < kWritesPerThread; ++i) {
                const std::uint64_t page = static_cast<std::uint64_t>(th * kPagesPerThread + (i % kPagesPerThread));
                concurrent.NoteWrite(page << kPageShift, 8);
            }
            done.fetch_add(1);
        });
    }
    PageSet collected;
    while (done.load() < kThreads) {
        collected.UnionWith(concurrent.SealEpoch());
        std::this_thread::yield();
    }
    for (auto& w : writers) w.join();
    collected.UnionWith(concurrent.SealEpoch());

    PageSet expected;
    expected.AddPages(0, kThreads * kPagesPerThread);
    t.Check(collected == expected, "concurrent writes + seals never lose a page");
    t.CheckEq<std::uint64_t>(concurrent.TotalWrites(), kThreads * kWritesPerThread, "all writes counted");
    t.InfoNum("seal_epochs_under_race", static_cast<long long>(concurrent.SealedEpochs()));
}

// ---------------------------------------------------------------------------
// Dirty tracker failure preservation
// ---------------------------------------------------------------------------

SNAP_TEST("logic", "tracker_failure_preservation", logic_tracker_failure_preservation_test) {
    HostWriteLog log;
    FakeDirtySource source;
    DirtyTracker tracker;
    ConsistencyBarrier barrier(log, source, tracker);

    source.next.AddPage(5);
    BarrierSession s1;
    t.Require(barrier.Enter(BarrierHooks{[] { return Status::Ok(); }, [] {}}, s1).ok(), "enter #1");
    t.Check(tracker.Pending().Contains(5) && tracker.Pending().Count() == 1, "query merged into pending");
    s1.Abort();  // publish failed
    t.Check(tracker.Pending().Contains(5), "abandoned publish keeps queried page");
    t.CheckEq<std::uint64_t>(tracker.AbandonedAttempts(), 1, "abandon counted");
    t.Check(!tracker.HasBaseline(), "no baseline after abort of first capture");

    source.next.AddPage(7);
    BarrierSession s2;
    t.Require(barrier.Enter(BarrierHooks{[] { return Status::Ok(); }, [] {}}, s2).ok(), "enter #2");
    t.Check(tracker.Pending().Contains(5) && tracker.Pending().Contains(7), "retained + new pages combined");
    s2.Commit(100, true);
    t.Check(tracker.Pending().Empty(), "commit clears pending");
    t.Check(tracker.HasBaseline() && tracker.BaselineId() == 100, "full commit sets baseline");

    source.next.AddPage(9);
    BarrierSession s3;
    t.Require(barrier.Enter(BarrierHooks{[] { return Status::Ok(); }, [] {}}, s3).ok(), "enter #3");
    s3.Abort();
    source.next.AddPage(10);
    BarrierSession s4;
    t.Require(barrier.Enter(BarrierHooks{[] { return Status::Ok(); }, [] {}}, s4).ok(), "enter #4");
    t.Check(tracker.Pending().Contains(9) && tracker.Pending().Contains(10), "second failure also retains");
    s4.Commit(101, false);
    t.Check(tracker.Pending().Empty() && tracker.Generation() == 1 && tracker.BaselineId() == 101,
            "incremental commit advances generation");
    t.CheckEq<std::uint64_t>(tracker.RetainedPages(), 2, "retained page accounting");
}

// ---------------------------------------------------------------------------
// Barrier ordering / quiesce failure / partial query failure
// ---------------------------------------------------------------------------

SNAP_TEST("logic", "barrier_sequence", logic_barrier_sequence_test) {
    HostWriteLog log;
    FakeDirtySource source;
    DirtyTracker tracker;
    ConsistencyBarrier barrier(log, source, tracker);

    std::vector<std::string> events;
    source.events = &events;
    BarrierHooks hooks;
    hooks.quiesce = [&]() -> Status {
        events.push_back("quiesce");
        return Status::Ok();
    };
    hooks.resume = [&] { events.push_back("resume"); };

    log.NoteWrite(0x5000, 4);  // page 5, logged before the barrier
    source.next.AddPage(3);
    BarrierSession session;
    Status st = barrier.Enter(hooks, session);
    t.Require(st.ok(), "barrier enter");
    events.push_back("capture");
    t.Check(tracker.Pending().Contains(3) && tracker.Pending().Contains(5), "union of whp + host epoch");
    session.Commit(1, true);
    const std::vector<std::string> expected = {"quiesce", "whp.query", "capture", "resume"};
    t.Check(events == expected, "order is quiesce -> query -> capture -> resume");
    t.Check(log.SealEpoch().Empty(), "epoch was sealed by barrier");

    // Quiesce failure: nothing is queried, sealed or merged.
    events.clear();
    BarrierHooks failing;
    failing.quiesce = [&]() -> Status {
        events.push_back("quiesce");
        return Status::Error(Errc::InvalidState, "vCPU stuck");
    };
    failing.resume = [&] { events.push_back("resume"); };
    log.NoteWrite(0x6000, 4);  // page 6 stays pending in the log
    const std::uint64_t queriesBefore = static_cast<std::uint64_t>(source.queryCount);
    BarrierSession s2;
    st = barrier.Enter(failing, s2);
    t.Check(!st.ok() && st.code == Errc::InvalidState, "quiesce failure propagated");
    t.Check(static_cast<std::uint64_t>(source.queryCount) == queriesBefore, "no dirty query on quiesce failure");
    t.Check(events.size() == 1 && events[0] == "quiesce", "no resume on failed quiesce");
    t.Check(!tracker.Pending().Contains(6), "pending untouched when quiesce fails");
    t.Check(log.SealEpoch().Contains(6), "host epoch was not sealed by failed barrier");
    t.CheckEq<std::uint64_t>(barrier.FailedEnterCount(), 1, "failed enter counted");

    // Query fails after producing pages: pages + host epoch retained, machine resumed.
    events.clear();
    source.fail = true;
    source.next.AddPage(11);
    log.NoteWrite(0x7000, 4);  // page 7
    tracker.Reset();
    BarrierSession s3;
    st = barrier.Enter(hooks, s3);
    t.Check(!st.ok() && st.code == Errc::WhpCallFailed && st.hresult == 0x1234, "query failure propagated");
    t.Check(!s3.active(), "no session handed out on query failure");
    t.Check(tracker.Pending().Contains(11) && tracker.Pending().Contains(7),
            "partial whp pages and sealed host epoch retained on query failure");
    t.CheckEq<std::uint64_t>(tracker.AbandonedAttempts(), 1, "query failure counted as abandoned attempt");
    bool resumed = false;
    for (const auto& e : events) resumed |= (e == "resume");
    t.Check(resumed, "machine resumed after query failure");
    source.fail = false;
}

// ---------------------------------------------------------------------------
// Host epoch retention across aborted captures
// ---------------------------------------------------------------------------

SNAP_TEST("logic", "barrier_host_epoch_retention", logic_barrier_host_epoch_retention_test) {
    HostWriteLog log;
    FakeDirtySource source;
    DirtyTracker tracker;
    ConsistencyBarrier barrier(log, source, tracker);
    BarrierHooks hooks{[] { return Status::Ok(); }, [] {}};

    log.NoteWrite(20 << kPageShift, 8);
    BarrierSession s1;
    t.Require(barrier.Enter(hooks, s1).ok(), "enter #1");
    t.Check(tracker.Pending().Contains(20), "host write merged");
    s1.Commit(1, true);

    log.NoteWrite(20 << kPageShift, 8);  // host writes the same page again
    BarrierSession s2;
    t.Require(barrier.Enter(hooks, s2).ok(), "enter #2");
    t.Check(tracker.Pending().Contains(20), "second host write re-dirties page");
    s2.Abort();
    t.Check(tracker.Pending().Contains(20), "page kept after abort");

    source.next.AddPage(25);
    BarrierSession s3;
    t.Require(barrier.Enter(hooks, s3).ok(), "enter #3");
    t.Check(tracker.Pending().Contains(20) && tracker.Pending().Contains(25), "retained host page + new page");
    s3.Commit(2, false);
    t.Check(tracker.Pending().Empty() && tracker.Generation() == 1, "commit clears everything");
}

// ---------------------------------------------------------------------------
// Snapshot codec round-trip / determinism
// ---------------------------------------------------------------------------

SNAP_TEST("logic", "snapshot_codec_roundtrip", logic_snapshot_codec_roundtrip_test) {
    SnapshotData full;
    full.kind = SnapshotKind::Full;
    full.id = 7;
    full.regions = {{0x0, 3 * kPageSize}, {0x1'0000'0000ull, 2 * kPageSize}};
    full.regionImages.resize(2);
    full.regionImages[0].resize(3 * kPageSize);
    full.regionImages[1].resize(2 * kPageSize);
    for (std::size_t i = 0; i < full.regionImages[0].size(); ++i) full.regionImages[0][i] = static_cast<std::uint8_t>(i * 7);
    for (std::size_t i = 0; i < full.regionImages[1].size(); ++i) full.regionImages[1][i] = static_cast<std::uint8_t>(i * 13);
    VcpuState v0;
    v0.vpIndex = 0;
    v0.registers = {1, 2, 3, 4};
    v0.xsave.assign(40, 0x11);
    v0.apic.assign(20, 0x22);
    VcpuState v1;
    v1.vpIndex = 1;
    v1.registers = {9, 8, 7};
    full.vcpus = {v0, v1};
    full.extras = {NamedBlob{"device.virtio-blk", {1, 2}}, NamedBlob{"mount.root", {3}}};

    std::vector<std::uint8_t> encoded;
    t.Require(EncodeSnapshot(full, encoded).ok(), "encode full");
    std::vector<std::uint8_t> encoded2;
    t.Require(EncodeSnapshot(full, encoded2).ok(), "encode full again");
    t.Check(encoded == encoded2, "encoding is deterministic");

    SnapshotData decoded;
    t.Require(DecodeSnapshot(encoded, decoded).ok(), "decode full");
    t.Check(SameSnapshot(full, decoded), "full snapshot round-trips exactly");
    t.CheckEq<std::uint64_t>(decoded.regions.size(), 2, "two regions preserved");

    SnapshotData inc;
    inc.kind = SnapshotKind::Incremental;
    inc.id = 8;
    inc.parentId = 7;
    inc.generation = 1;
    inc.regions = full.regions;
    PageRecord p0;
    p0.gpa = 0x1000;
    p0.data.assign(kPageSize, 0xAB);
    PageRecord p1;
    p1.gpa = 0x1'0000'1000ull;
    p1.data.assign(kPageSize, 0xCD);
    inc.pages = {p0, p1};
    inc.vcpus = {v0};
    inc.extras = {NamedBlob{"mount.root", {4, 5, 6}}};
    std::vector<std::uint8_t> incBytes;
    t.Require(EncodeSnapshot(inc, incBytes).ok(), "encode incremental");
    SnapshotData incDecoded;
    t.Require(DecodeSnapshot(incBytes, incDecoded).ok(), "decode incremental");
    t.Check(SameSnapshot(inc, incDecoded), "incremental snapshot round-trips exactly");
    t.InfoNum("full_encoded_bytes", static_cast<long long>(encoded.size()));
    t.InfoNum("incremental_encoded_bytes", static_cast<long long>(incBytes.size()));
}

// ---------------------------------------------------------------------------
// Codec rejects corruption and invalid data
// ---------------------------------------------------------------------------

SNAP_TEST("logic", "snapshot_codec_rejects_corruption", logic_snapshot_codec_rejects_corruption_test) {
    SnapshotData full;
    full.kind = SnapshotKind::Full;
    full.id = 1;
    full.regions = {{0, 2 * kPageSize}};
    full.regionImages = {std::vector<std::uint8_t>(2 * kPageSize, 0x42)};
    std::vector<std::uint8_t> bytes;
    t.Require(EncodeSnapshot(full, bytes).ok(), "encode base");

    SnapshotData out;
    {
        auto flipped = bytes;
        flipped[80] ^= 0x01;  // inside region table / body
        Status st = DecodeSnapshot(flipped, out);
        t.Check(!st.ok() && st.code == Errc::DigestMismatch, "body bit flip -> DigestMismatch");
    }
    {
        auto flipped = bytes;
        flipped[10] ^= 0xFF;  // inside version field
        Status st = DecodeSnapshot(flipped, out);
        t.Check(!st.ok() && st.code == Errc::UnsupportedVersion, "version change -> UnsupportedVersion");
    }
    {
        auto flipped = bytes;
        flipped[0] = 'X';
        t.CheckEq<Errc>(DecodeSnapshot(flipped, out).code, Errc::CorruptSnapshot, "bad magic rejected");
    }
    {
        auto truncated = bytes;
        truncated.resize(bytes.size() - 1);
        t.CheckEq<Errc>(DecodeSnapshot(truncated, out).code, Errc::CorruptSnapshot, "truncated rejected");
    }
    {
        auto extended = bytes;
        extended.push_back(0);
        t.CheckEq<Errc>(DecodeSnapshot(extended, out).code, Errc::CorruptSnapshot, "trailing byte rejected");
    }
    {
        auto badTrailer = bytes;
        badTrailer[badTrailer.size() - 1] = 'X';
        t.CheckEq<Errc>(DecodeSnapshot(badTrailer, out).code, Errc::CorruptSnapshot, "bad trailer magic rejected");
    }

    // Invalid data is rejected before encoding.
    SnapshotData bad;
    bad.kind = SnapshotKind::Incremental;
    bad.id = 2;
    bad.parentId = 0;
    bad.generation = 1;
    bad.regions = {{0, kPageSize}};
    std::vector<std::uint8_t> tmp;
    t.Check(!EncodeSnapshot(bad, tmp).ok(), "incremental without parent rejected");

    bad.parentId = 1;
    bad.pages = {PageRecord{0, std::vector<std::uint8_t>(kPageSize, 1)},
                 PageRecord{0, std::vector<std::uint8_t>(kPageSize, 2)}};
    t.Check(!EncodeSnapshot(bad, tmp).ok(), "duplicate page gpa rejected");

    bad.pages = {PageRecord{4 * kPageSize, std::vector<std::uint8_t>(kPageSize, 1)}};
    t.Check(!EncodeSnapshot(bad, tmp).ok(), "page outside regions rejected");

    SnapshotData badExtras;
    badExtras.kind = SnapshotKind::Full;
    badExtras.id = 3;
    badExtras.regions = {{0, kPageSize}};
    badExtras.regionImages = {std::vector<std::uint8_t>(kPageSize, 0)};
    badExtras.extras = {NamedBlob{"b", {}}, NamedBlob{"a", {}}};
    t.Check(!EncodeSnapshot(badExtras, tmp).ok(), "unsorted extras rejected");
}

// ---------------------------------------------------------------------------
// 3-generation incremental chain matches full snapshots at every generation
// ---------------------------------------------------------------------------

SNAP_TEST("logic", "chain_3gen_matches_full", logic_chain_3gen_matches_full_test) {
    LogicHarness h({{0x0, 64 * kPageSize}, {0x1'0000'0000ull, 32 * kPageSize}});
    h.extras.diskCursor = 1;
    h.extras.mountGen = 10;
    h.extras.netGen = 1;

    CaptureResult r;
    t.Require(h.Capture(1, false, true, StoreFault::None, &r).ok(), "capture full S0");
    t.Check(r.full && r.pages_copied == 96, "first capture is full and copies every page");
    t.CheckEq<std::uint64_t>(h.tracker.Generation(), 0, "S0 generation 0");

    // Generation 1: host writes page 3 (region 0) and page 5 of region 1
    // (> 4 GiB), and the fake WHP source reports one CPU-dirty page (10).
    std::vector<std::uint8_t> v8(8, 0x11);
    t.Require(h.HostWrite(3 * kPageSize + 0x10, v8), "host write gen1 a");
    t.Require(h.HostWrite(0x1'0000'0000ull + 5 * kPageSize, v8), "host write gen1 b");
    h.whp.next.AddPage(10);
    h.extras.diskCursor = 11;
    h.extras.mountGen = 11;
    h.extras.netGen = 2;
    t.Require(h.Capture(2, false, true, StoreFault::None, &r).ok(), "capture incremental S1");
    t.Check(!r.full && r.pages_copied == 3, "S1 carries exactly 3 dirty pages");
    t.Require(h.Capture(101, true, false, StoreFault::None, &r).ok(), "capture standalone full F1");
    t.Check(r.full && r.pages_copied == 96, "F1 is full");

    // Generation 2.
    t.Require(h.HostWrite(10 * kPageSize + 0x80, v8), "host write gen2");
    h.whp.next.AddPage(11);
    h.extras.diskCursor = 22;
    h.extras.mountGen = 12;
    t.Require(h.Capture(3, false, true, StoreFault::None, &r).ok(), "capture incremental S2");
    t.Check(!r.full && r.pages_copied == 2, "S2 carries 2 dirty pages");
    t.Require(h.Capture(102, true, false, StoreFault::None, &r).ok(), "capture standalone full F2");

    // Generation 3.
    t.Require(h.HostWrite(0x1'0000'0000ull + 6 * kPageSize, v8), "host write gen3");
    h.whp.next.AddPage(0);
    h.extras.diskCursor = 33;
    h.extras.mountGen = 13;
    t.Require(h.Capture(4, false, true, StoreFault::None, &r).ok(), "capture incremental S3");
    t.Check(!r.full && r.pages_copied == 2, "S3 carries 2 dirty pages");
    t.Require(h.Capture(103, true, false, StoreFault::None, &r).ok(), "capture standalone full F3");

    // Compare materialised chains against full snapshots at the same point.
    for (const auto& [chainId, fullId, gen] : std::vector<std::tuple<std::uint64_t, std::uint64_t, std::uint64_t>>{
             {2, 101, 1}, {3, 102, 2}, {4, 103, 3}}) {
        MaterializedMachine chain, full;
        t.Require(h.store.Materialize(chainId, chain).ok(), "materialize chain");
        t.Require(h.store.Materialize(fullId, full).ok(), "materialize full");
        std::string why;
        t.Check(SameMaterialized(chain, full, why), "chain gen" + std::to_string(gen) + " == full (" + why + ")");
        t.CheckEq<std::uint64_t>(chain.generation, gen, "materialized generation");
        t.CheckEq<std::uint64_t>(chain.snapshotId, chainId, "materialized leaf id");
    }

    // The materialised image must match the live simulated RAM too.
    {
        MaterializedMachine m;
        t.Require(h.store.Materialize(4, m).ok(), "materialize S3");
        auto views = h.mem.Views();
        for (std::size_t i = 0; i < views.size(); ++i) {
            t.Check(std::memcmp(m.memory[i].data(), views[i].host, static_cast<std::size_t>(views[i].size)) == 0,
                    "materialized memory equals live RAM region " + std::to_string(i));
        }
    }

    // Snapshot sizes: incremental far smaller than full.
    const auto nodeFull = h.store.Find(1);
    const auto nodeInc = h.store.Find(2);
    std::vector<std::uint8_t> fullBytes, incBytes;
    t.Require(EncodeSnapshot(nodeFull->data, fullBytes).ok(), "encode S0");
    t.Require(EncodeSnapshot(nodeInc->data, incBytes).ok(), "encode S1");
    t.InfoNum("s0_encoded_bytes", static_cast<long long>(fullBytes.size()));
    t.InfoNum("s1_encoded_bytes", static_cast<long long>(incBytes.size()));
    t.Check(incBytes.size() < fullBytes.size() / 8, "incremental snapshot is much smaller than full");
    t.CheckEq<std::uint64_t>(nodeInc->data.parentId, 1, "S1 parent id");
    t.CheckEq<std::uint64_t>(nodeInc->data.generation, 1, "S1 generation");
    t.CheckEq<std::size_t>(nodeInc->data.extras.size(), 3, "extras captured");
    t.CheckEq<std::uint64_t>(h.tracker.CommittedSnapshots(), 4, "four committed captures");
    t.CheckEq<std::uint64_t>(h.tracker.Generation(), 3, "tracker generation after S3");
}

// ---------------------------------------------------------------------------
// Parent destruction never breaks descendants
// ---------------------------------------------------------------------------

SNAP_TEST("logic", "parent_destroyed", logic_parent_destroyed_test) {
    LogicHarness h({{0x0, 32 * kPageSize}});
    t.Require(h.Capture(1).ok(), "S0");
    std::vector<std::uint8_t> v(16, 0x77);
    t.Require(h.HostWrite(5 * kPageSize, v), "write g1");
    t.Require(h.Capture(2).ok(), "S1");
    t.Require(h.HostWrite(6 * kPageSize, v), "write g2");
    t.Require(h.Capture(3).ok(), "S2");
    t.Require(h.HostWrite(7 * kPageSize, v), "write g3");
    t.Require(h.Capture(4).ok(), "S3");
    t.Require(h.Capture(200, true, false).ok(), "standalone full reference");  // F3: baseline unchanged

    // Destroy the parents' store entries AND the original memory contents.
    auto removedRoot = h.store.Remove(1);
    auto removedGen1 = h.store.Remove(2);
    t.Check(removedRoot != nullptr && removedGen1 != nullptr, "parents removed from store map");
    t.Check(!h.store.Contains(1) && !h.store.Contains(2), "store no longer maps parents");
    for (auto& r : h.mem.regions) std::fill(r.bytes.begin(), r.bytes.end(), static_cast<std::uint8_t>(0xEE));
    h.tracker.Reset();  // as if the parent machine had been destroyed

    MaterializedMachine chain, full;
    Status st = h.store.Materialize(4, chain);
    t.Require(st.ok(), "materialize deepest child after parents destroyed: " + st.ToString());
    t.Require(h.store.Materialize(200, full).ok(), "materialize standalone full");
    std::string why;
    t.Check(SameMaterialized(chain, full, why), "child image still exact after parent removal (" + why + ")");

    // The removed parent node stays alive through the child's shared_ptr chain.
    t.Check(removedRoot->parent == nullptr && chain.memory[0].size() == 32 * kPageSize, "chain intact");
    // A grandchild of a removed middle node can still be materialised.
    MaterializedMachine mid;
    t.Check(h.store.Materialize(3, mid).ok(), "S2 still materialises after S0/S1 removal");
}

// ---------------------------------------------------------------------------
// Publish fault: previous snapshots survive, dirty pages are retained
// ---------------------------------------------------------------------------

SNAP_TEST("logic", "publish_fault_preserves_previous", logic_publish_fault_preserves_previous_test) {
    LogicHarness h({{0x0, 16 * kPageSize}});
    t.Require(h.Capture(1).ok(), "S0");
    std::vector<std::uint8_t> v(8, 0x21);
    t.Require(h.HostWrite(2 * kPageSize, v), "write before S1");
    t.Require(h.Capture(2).ok(), "S1");

    // Write two more pages, then attempt an incremental publish that fails.
    t.Require(h.HostWrite(3 * kPageSize, v), "write gen2 a");
    t.Require(h.HostWrite(4 * kPageSize, v), "write gen2 b");
    h.whp.next.AddPage(9);
    const std::size_t sizeBefore = h.store.Size();
    Status st = h.Capture(3, false, true, StoreFault::AfterWriteBeforeCommit);
    t.Check(!st.ok() && st.code == Errc::IoFailure, "injected publish fault reported");
    t.CheckEq<std::size_t>(h.store.Size(), sizeBefore, "store unchanged after failed publish");
    t.Check(!h.store.Contains(3), "failed snapshot not visible");
    t.Check(h.store.Contains(2), "previous snapshot still present");
    t.CheckEq<std::uint64_t>(h.tracker.BaselineId(), 2, "baseline did not move");
    t.CheckEq<std::uint64_t>(h.tracker.Generation(), 1, "generation did not advance");
    t.Check(h.tracker.Pending().Contains(3) && h.tracker.Pending().Contains(4) &&
                h.tracker.Pending().Contains(9),
            "dirty pages of the failed attempt are retained");

    MaterializedMachine before;
    t.Require(h.store.Materialize(2, before).ok(), "previous snapshot still decodes");

    // Next attempt (no new writes at all) must still include the retained pages.
    t.Require(h.Capture(4).ok(), "S4 after failure");
    auto node4 = h.store.Find(4);
    t.Require(node4 != nullptr, "S4 present");
    t.CheckEq<std::uint64_t>(node4->data.parentId, 2, "S4 parent is last committed snapshot");
    t.CheckEq<std::uint64_t>(node4->data.generation, 2, "S4 generation follows last committed");
    std::set<std::uint64_t> gpas;
    for (const PageRecord& p : node4->data.pages) gpas.insert(p.gpa);
    t.Check(gpas == std::set<std::uint64_t>({3 * kPageSize, 4 * kPageSize, 9 * kPageSize}),
            "retained pages from the failed attempt are in the next snapshot");

    // Chain S0 -> S2 -> S4 matches a standalone full snapshot of the live RAM.
    t.Require(h.Capture(300, true, false).ok(), "standalone full F");
    MaterializedMachine chain, full;
    t.Require(h.store.Materialize(4, chain).ok(), "materialize chain");
    t.Require(h.store.Materialize(300, full).ok(), "materialize full");
    std::string why;
    t.Check(SameMaterialized(chain, full, why), "chain after failure equals full (" + why + ")");

    // Validation errors also leave the store untouched.
    Status dup = h.store.Publish(node4->data);
    t.Check(!dup.ok() && dup.code == Errc::DuplicateSnapshot, "duplicate id rejected");
    SnapshotData orphan;
    orphan.kind = SnapshotKind::Incremental;
    orphan.id = 500;
    orphan.parentId = 999;
    orphan.generation = 1;
    orphan.regions = {{0, kPageSize}};
    Status missing = h.store.Publish(orphan);
    t.Check(!missing.ok() && missing.code == Errc::MissingParent, "missing parent rejected");
    t.CheckEq<std::size_t>(h.store.Size(), sizeBefore + 2, "store size after rejects (S4 + standalone full)");
    t.CheckEq<std::uint64_t>(h.store.FailedPublishCount(), 3, "failed publish counter");
}

// ---------------------------------------------------------------------------
// Atomic file store
// ---------------------------------------------------------------------------

SNAP_TEST("logic", "file_store_atomic", logic_file_store_atomic_test) {
    const std::filesystem::path dir = std::filesystem::path("tests/whp/snapshot/out/tmp-file-store");
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
    std::filesystem::create_directories(dir, ec);
    const std::filesystem::path file = dir / "snap-1.bin";

    LogicHarness h({{0x0, 8 * kPageSize}});
    t.Require(h.Capture(1).ok(), "S0");
    auto node1 = h.store.Find(1);
    t.Require(node1 != nullptr, "node1");

    Status st = WriteSnapshotFile(file, node1->data);
    t.Require(st.ok(), "write S0 file: " + st.ToString());
    {
        SnapshotData readBack;
        t.Require(ReadSnapshotFile(file, readBack).ok(), "read S0 file");
        t.Check(SameSnapshot(node1->data, readBack), "file round-trip exact");
    }

    // Build S1 data and try a short write: original file must stay intact.
    t.Require(h.HostWrite(kPageSize, std::vector<std::uint8_t>(8, 0x55)), "write");
    t.Require(h.Capture(2).ok(), "S1");
    auto node2 = h.store.Find(2);
    std::vector<std::uint8_t> s1Bytes;
    t.Require(EncodeSnapshot(node2->data, s1Bytes).ok(), "encode S1");
    st = WriteSnapshotFile(file, node2->data, s1Bytes.size() / 2);
    t.Check(!st.ok() && st.code == Errc::IoFailure, "short write reported");
    {
        SnapshotData readBack;
        t.Require(ReadSnapshotFile(file, readBack).ok(), "original file still readable after failed write");
        t.Check(SameSnapshot(node1->data, readBack), "original file content unchanged");
    }
    {
        int leftovers = 0;
        for (const auto& e : std::filesystem::directory_iterator(dir)) {
            if (e.path().filename().string().find(".tmp") != std::string::npos) ++leftovers;
        }
        t.CheckEq<int>(leftovers, 0, "no temp files left behind");
    }

    // Successful replace.
    st = WriteSnapshotFile(file, node2->data);
    t.Require(st.ok(), "write S1 file");
    {
        SnapshotData readBack;
        t.Require(ReadSnapshotFile(file, readBack).ok(), "read S1 file");
        t.Check(SameSnapshot(node2->data, readBack), "replaced file holds S1");
    }

    // Truncated/corrupted file rejected on read.
    {
        std::vector<std::uint8_t> bad(s1Bytes.begin(), s1Bytes.end() - 3);
        std::ofstream f(file, std::ios::binary | std::ios::trunc);
        f.write(reinterpret_cast<const char*>(bad.data()), static_cast<std::streamsize>(bad.size()));
    }
    {
        SnapshotData readBack;
        t.Check(!ReadSnapshotFile(file, readBack).ok(), "truncated file rejected");
    }
    std::filesystem::remove_all(dir, ec);
}

// ---------------------------------------------------------------------------
// Extras (device / disk / mount state) survivability
// ---------------------------------------------------------------------------

SNAP_TEST("logic", "extras_roundtrip", logic_extras_roundtrip_test) {
    LogicHarness h({{0x0, 4 * kPageSize}});
    h.extras.diskCursor = 0x1122334455667788ull;
    h.extras.mountGen = 42;
    h.extras.netGen = 0xDEADBEEF;
    t.Require(h.Capture(1).ok(), "capture");
    auto node = h.store.Find(1);
    t.Require(node != nullptr, "node");
    t.Require(node->data.extras.size() == 3, "three extras captured");
    t.Check(node->data.extras[0].name == "device.net" && node->data.extras[1].name == "device.virtio-blk" &&
                node->data.extras[2].name == "mount.root",
            "extras sorted by name");

    std::vector<std::uint8_t> bytes;
    t.Require(EncodeSnapshot(node->data, bytes).ok(), "encode");
    SnapshotData decoded;
    t.Require(DecodeSnapshot(bytes, decoded).ok(), "decode");
    t.Check(decoded.extras == node->data.extras, "extras survive encode/decode");

    MaterializedMachine m;
    t.Require(h.store.Materialize(1, m).ok(), "materialize");
    t.Check(m.extras == node->data.extras, "extras survive materialization");

    // Extras of the leaf win over the parent's when an incremental snapshot is materialised.
    h.extras.mountGen = 43;
    t.Require(h.Capture(2).ok(), "capture incremental with new extras");
    t.Require(h.store.Materialize(2, m).ok(), "materialize leaf");
    t.CheckEq<std::uint64_t>(m.extras[2].data.size(), 8, "mount.root blob size");
    t.Check(m.extras[2].data[0] == 43 && m.extras[1].data[0] == 0x88, "leaf extras override parent");
}
