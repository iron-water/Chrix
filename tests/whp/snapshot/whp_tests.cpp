// Real-machine WHP tests for the snapshot / E4 consistency module.
//
// Platform constraints this suite works around (measured, documented in the
// module headers):
//   * Only one partition per process may have mapped GPA ranges at a time;
//     a second WHvMapGpaRange fails with 0xC0370008. Every test therefore
//     destroys its machine before creating the next one.
//   * APIC state (WHvVirtualProcessorStateTypeInterruptControllerState2) is
//     only readable when the partition enabled LAPIC emulation (XApic)
//     before WHvSetupPartition.
#include <array>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

#include "test_harness.hpp"
#include "whp_snapshot/whp_snapshot.hpp"

using namespace chrix::whp::snapshot;
using snap_test::TestContext;

namespace {

// ---------------------------------------------------------------------------
// WHP helpers
// ---------------------------------------------------------------------------

bool RequireWhp(TestContext& t) {
    WhpCapabilities caps;
    Status st = QueryWhpCapabilities(caps);
    if (!st.ok() || !caps.hypervisor_present) t.Skip("WHP unavailable: " + st.ToString());
    if (!caps.dirty_page_tracking) t.Skip("WHP dirty page tracking unavailable");
    return true;
}

WHV_X64_SEGMENT_REGISTER MakeSegment(std::uint64_t base,
                                     std::uint32_t limit,
                                     std::uint16_t selector,
                                     std::uint16_t attributes) {
    WHV_X64_SEGMENT_REGISTER s{};
    s.Base = base;
    s.Limit = limit;
    s.Selector = selector;
    s.Attributes = attributes;
    return s;
}

Status SetRegister(WHV_PARTITION_HANDLE partition, std::uint32_t vp, WHV_REGISTER_NAME name, WHV_REGISTER_VALUE v) {
    HRESULT hr = WHvSetVirtualProcessorRegisters(partition, vp, &name, 1, &v);
    if (FAILED(hr)) return Status::Error(Errc::WhpCallFailed, "WHvSetVirtualProcessorRegisters", hr);
    return Status::Ok();
}

Status GetRegister(WHV_PARTITION_HANDLE partition, std::uint32_t vp, WHV_REGISTER_NAME name, WHV_REGISTER_VALUE& v) {
    HRESULT hr = WHvGetVirtualProcessorRegisters(partition, vp, &name, 1, &v);
    if (FAILED(hr)) return Status::Error(Errc::WhpCallFailed, "WHvGetVirtualProcessorRegisters", hr);
    return Status::Ok();
}

Status SetReg64(WHV_PARTITION_HANDLE partition, std::uint32_t vp, WHV_REGISTER_NAME name, std::uint64_t value) {
    WHV_REGISTER_VALUE v{};
    v.Reg64 = value;
    return SetRegister(partition, vp, name, v);
}

Status SetSegment(WHV_PARTITION_HANDLE partition,
                  std::uint32_t vp,
                  WHV_REGISTER_NAME name,
                  std::uint64_t base,
                  std::uint16_t attributes) {
    WHV_REGISTER_VALUE v{};
    v.Segment = MakeSegment(base, 0xFFFF, 0, attributes);
    return SetRegister(partition, vp, name, v);
}

Status SetCsRip(WHV_PARTITION_HANDLE partition, std::uint32_t vp, std::uint64_t codeGpa, std::uint64_t rip) {
    WHV_REGISTER_NAME names[] = {WHvX64RegisterCs, WHvX64RegisterRip};
    WHV_REGISTER_VALUE vals[2]{};
    vals[0].Segment = MakeSegment(codeGpa, 0xFFFF, 0, 0x9B);  // real-mode code segment
    vals[1].Reg64 = rip;
    HRESULT hr = WHvSetVirtualProcessorRegisters(partition, vp, names, 2, vals);
    if (FAILED(hr)) return Status::Error(Errc::WhpCallFailed, "Set Cs/Rip", hr);
    return Status::Ok();
}

// With LAPIC emulation enabled, secondary vCPUs start in the wait-for-SIPI
// state and WHvRunVirtualProcessor would block until an interrupt arrives.
// Deliver a SIPI (edge, physical destination = APIC id = vp index) with a
// start page, the way a real VMM boots application processors.
Status StartSecondaryVcpu(WHV_PARTITION_HANDLE partition, std::uint32_t vpIndex, std::uint8_t startPage) {
    WHV_INTERRUPT_CONTROL ic{};
    ic.Type = WHvX64InterruptTypeSipi;  // 6
    ic.DestinationMode = 0;             // physical
    ic.TriggerMode = 0;                 // edge
    ic.Destination = vpIndex;           // APIC id equals vp index
    ic.Vector = startPage;              // CS base = vector << 12
    HRESULT hr = WHvRequestInterrupt(partition, &ic, sizeof(ic));
    if (FAILED(hr)) return Status::Error(Errc::WhpCallFailed, "WHvRequestInterrupt(SIPI)", hr);
    return Status::Ok();
}

struct RunResult {
    bool stopped = false;
    std::uint32_t steps = 0;
    std::uint32_t cpuid_exits = 0;
    WHV_RUN_VP_EXIT_REASON reason = static_cast<WHV_RUN_VP_EXIT_REASON>(0);
    long hr = 0;
};

// Runs a vCPU until the guest executes the stop marker: CPUID leaf 1. WHP
// raises WHvRunVpExitReasonX64Cpuid and leaves RIP on the CPUID instruction
// (measured), so the host steps RIP past it (0F A2 = 2 bytes) and stops.
Status RunUntilStop(WHV_PARTITION_HANDLE partition, std::uint32_t vp, std::uint32_t maxSteps, RunResult& out) {
    out = RunResult{};
    alignas(16) std::uint8_t storage[512];
    auto* ctx = reinterpret_cast<WHV_RUN_VP_EXIT_CONTEXT*>(storage);
    for (std::uint32_t step = 0; step < maxSteps; ++step) {
        std::memset(storage, 0, sizeof(storage));
        const HRESULT hr = WHvRunVirtualProcessor(partition, vp, ctx, sizeof(storage));
        out.steps = step + 1;
        out.hr = static_cast<long>(hr);
        out.reason = ctx->ExitReason;
        if (FAILED(hr))
            return Status::Error(Errc::WhpCallFailed, "WHvRunVirtualProcessor failed", static_cast<long>(hr));
        if (ctx->ExitReason == WHvRunVpExitReasonX64Cpuid) {
            if (ctx->CpuidAccess.Rax != 1)
                return Status::Error(Errc::InvalidState, "unexpected CPUID leaf exit");
            ++out.cpuid_exits;
            const std::uint64_t nextRip = ctx->VpContext.Rip + 2;
            Status st = SetReg64(partition, vp, WHvX64RegisterRip, nextRip);
            if (!st.ok()) return st;
            out.stopped = true;
            return Status::Ok();
        }
        return Status::Error(Errc::InvalidState, "unexpected vCPU exit 0x" +
                                                     std::to_string(static_cast<unsigned>(ctx->ExitReason)));
    }
    return Status::Error(Errc::InvalidState, "vCPU did not reach the stop marker within the step budget");
}

// One live WHP partition with mapped RAM.
struct WhpMachine {
    WHV_PARTITION_HANDLE partition = nullptr;
    std::uint8_t* mem = nullptr;
    std::uint64_t ram = 0;
    std::uint32_t vpCount = 0;
    bool mapped = false;

    ~WhpMachine() { Destroy(); }

    Status Create(std::uint64_t ramBytes, std::uint32_t vps, bool trackDirty, bool xapic = true) {
        ram = ramBytes;
        vpCount = vps;
        HRESULT hr = WHvCreatePartition(&partition);
        if (FAILED(hr)) return Status::Error(Errc::WhpCallFailed, "WHvCreatePartition", hr);
        hr = WHvSetPartitionProperty(partition, WHvPartitionPropertyCodeProcessorCount, &vpCount, sizeof(vpCount));
        if (FAILED(hr)) {
            Destroy();
            return Status::Error(Errc::WhpCallFailed, "SetProcessorCount", hr);
        }
        if (xapic) {
            WHV_X64_LOCAL_APIC_EMULATION_MODE mode = WHvX64LocalApicEmulationModeXApic;
            hr = WHvSetPartitionProperty(partition, WHvPartitionPropertyCodeLocalApicEmulationMode, &mode,
                                         sizeof(mode));
            if (FAILED(hr)) {
                Destroy();
                return Status::Error(Errc::WhpCallFailed, "SetLocalApicEmulationMode", hr);
            }
        }
        // CPUID leaf 1 exits let the host stop a vCPU at a well defined
        // instruction boundary. (With XApic emulation enabled, `hlt` blocks
        // inside WHvRunVirtualProcessor instead of exiting with X64Halt.)
        {
            WHV_EXTENDED_VM_EXITS exits{};
            exits.X64CpuidExit = 1;
            hr = WHvSetPartitionProperty(partition, WHvPartitionPropertyCodeExtendedVmExits, &exits, sizeof(exits));
            if (FAILED(hr)) {
                Destroy();
                return Status::Error(Errc::WhpCallFailed, "SetExtendedVmExits(Cpuid)", hr);
            }
            UINT32 leaves[] = {1};
            hr = WHvSetPartitionProperty(partition, WHvPartitionPropertyCodeCpuidExitList, leaves, sizeof(leaves));
            if (FAILED(hr)) {
                Destroy();
                return Status::Error(Errc::WhpCallFailed, "SetCpuidExitList", hr);
            }
        }
        hr = WHvSetupPartition(partition);
        if (FAILED(hr)) {
            Destroy();
            return Status::Error(Errc::WhpCallFailed, "WHvSetupPartition", hr);
        }
        mem = static_cast<std::uint8_t*>(
            VirtualAlloc(nullptr, static_cast<SIZE_T>(ram), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
        if (mem == nullptr) {
            Destroy();
            return Status::Error(Errc::OutOfMemory, "VirtualAlloc guest RAM failed");
        }
        std::memset(mem, 0, static_cast<std::size_t>(ram));
        for (std::uint32_t vp = 0; vp < vpCount; ++vp) {
            hr = WHvCreateVirtualProcessor(partition, vp, 0);
            if (FAILED(hr)) {
                Destroy();
                return Status::Error(Errc::WhpCallFailed, "WHvCreateVirtualProcessor", hr);
            }
        }
        WHV_MAP_GPA_RANGE_FLAGS flags =
            WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagWrite | WHvMapGpaRangeFlagExecute;
        if (trackDirty) flags |= WHvMapGpaRangeFlagTrackDirtyPages;
        hr = WHvMapGpaRange(partition, mem, 0, ram, flags);
        if (FAILED(hr)) {
            Destroy();
            return Status::Error(Errc::WhpCallFailed, "WHvMapGpaRange", hr);
        }
        mapped = true;
        return Status::Ok();
    }

    void Destroy() {
        if (partition != nullptr) {
            for (std::uint32_t vp = 0; vp < vpCount; ++vp) WHvDeleteVirtualProcessor(partition, vp);
            WHvDeletePartition(partition);
            partition = nullptr;
        }
        if (mem != nullptr) {
            VirtualFree(mem, 0, MEM_RELEASE);
            mem = nullptr;
        }
        mapped = false;
    }

    MemoryRegion Region() { return MemoryRegion{0, mem, ram}; }

    std::uint16_t ReadU16(std::uint64_t gpa) const {
        std::uint16_t v = 0;
        std::memcpy(&v, mem + gpa, sizeof(v));
        return v;
    }
    void WriteBytes(std::uint64_t gpa, const void* data, std::size_t len) {
        std::memcpy(mem + gpa, data, len);
    }
};

std::array<RamRegion, 1> MachineRegions(const WhpMachine& m) { return {RamRegion{0, m.ram}}; }

// 16-bit real-mode programs (CS base 0x1000, RIP 0).

// Stop marker: mov eax,1 ; cpuid  (CPUID leaf 1 exits to the host).
const std::vector<std::uint8_t> kStopProgram = {0x66, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x0F, 0xA2};

// Writes page 0x20 (0x20010), writes page 0x21 (0x21000), reads page 0x30
// (0x30000, must stay clean), stops at the CPUID marker.
const std::vector<std::uint8_t> kProgramDirty = {
    0xB8, 0x00, 0x20,              // mov ax, 0x2000
    0x8E, 0xD8,                    // mov ds, ax
    0xC7, 0x06, 0x10, 0x00, 0x34, 0x12,  // mov word [0x0010], 0x1234 -> gpa 0x20010
    0xA1, 0x20, 0x00,              // mov ax, [0x0020]               -> read gpa 0x20020
    0xC7, 0x06, 0x00, 0x10, 0x78, 0x56,  // mov word [0x1000], 0x5678 -> gpa 0x21000
    0xB8, 0x00, 0x30,              // mov ax, 0x3000
    0x8E, 0xD8,                    // mov ds, ax
    0xA1, 0x00, 0x00,              // mov ax, [0x0000]               -> read gpa 0x30000
    0x66, 0xB8, 0x01, 0x00, 0x00, 0x00,  // mov eax, 1
    0x0F, 0xA2,                    // cpuid (stop marker)
};

// Copies a mailbox word into a result word and bumps a counter, then stops:
//   ax = *(u16*)0x20100; *(u16*)0x21200 = ax; ++*(u16*)0x21300; cpuid
const std::vector<std::uint8_t> kProgramCopy = {
    0xB8, 0x00, 0x20,              // mov ax, 0x2000
    0x8E, 0xD8,                    // mov ds, ax
    0xA1, 0x00, 0x01,              // mov ax, [0x0100]      -> gpa 0x20100 (page 0x20)
    0xBB, 0x00, 0x21,              // mov bx, 0x2100
    0x8E, 0xDB,                    // mov ds, bx
    0xA3, 0x00, 0x02,              // mov [0x0200], ax      -> gpa 0x21200 (page 0x21)
    0xFF, 0x06, 0x00, 0x03,        // inc word ptr [0x0300] -> gpa 0x21300 (page 0x21)
    0x66, 0xB8, 0x01, 0x00, 0x00, 0x00,  // mov eax, 1
    0x0F, 0xA2,                    // cpuid (stop marker)
};

// Increments a 16-bit counter forever: inc word [0]; jmp $-4.
const std::vector<std::uint8_t> kProgramLoop = {0xFF, 0x06, 0x00, 0x00, 0xEB, 0xFA};

constexpr std::uint64_t kMailbox = 0x20100;
constexpr std::uint64_t kResult = 0x21200;
constexpr std::uint64_t kCounter = 0x21300;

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
        why = "memory differs at gpa " + std::to_string(cmp.firstGpa) + " (" +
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

// XSAVE equivalence with XSTATE_BV semantics: bit 0 (x87) / bit 1 (SSE) clear
// means that component is in its architectural initial state. After a guest
// has run without touching x87, WHP reports XSTATE_BV with the x87 bit clear
// (FCW reads 0); restoring such a blob into a fresh partition makes WHP
// report the component in-use with the init values (FCW=0x037F). Both forms
// describe the same architectural state, so normalize before comparing.
bool XsaveCompatible(std::vector<std::uint8_t> a, std::vector<std::uint8_t> b) {
    if (a.size() != b.size() || a.size() < 576) return false;
    auto normalize = [](std::vector<std::uint8_t>& x) {
        std::uint64_t xstate_bv = 0;
        std::memcpy(&xstate_bv, &x[512], 8);
        if ((xstate_bv & 0x1) == 0) {
            std::memset(&x[0], 0, 24);  // FCW, FSW, FTW, FOP, FIP, FDP
            x[0] = 0x7F;
            x[1] = 0x03;  // FCW = 0x037F (init)
            std::memset(&x[32], 0, 128);  // ST0..ST7 / MM0..MM7
        }
        if ((xstate_bv & 0x2) == 0) {
            const std::uint32_t mxcsr = 0x1F80;
            std::memcpy(&x[24], &mxcsr, 4);
            std::memset(&x[160], 0, 256);  // XMM0..XMM15
        }
        xstate_bv &= ~std::uint64_t{0x3};
        std::memcpy(&x[512], &xstate_bv, 8);
    };
    normalize(a);
    normalize(b);
    return a == b;
}

std::string DiffSummary(const std::vector<std::uint8_t>& a, const std::vector<std::uint8_t>& b) {
    std::string s = "len " + std::to_string(a.size()) + "/" + std::to_string(b.size());
    const std::size_t n = a.size() < b.size() ? a.size() : b.size();
    int shown = 0;
    for (std::size_t i = 0; i < n && shown < 6; ++i) {
        if (a[i] != b[i]) {
            char buf[64];
            std::snprintf(buf, sizeof(buf), " @%zu:%02x->%02x", i, a[i], b[i]);
            s += buf;
            ++shown;
        }
    }
    return s;
}

std::string PageList(const PageSet& pages) {
    std::string s;
    for (const PageRange& r : pages.Ranges()) {
        for (std::uint64_t i = 0; i < r.pageCount; ++i) {
            if (!s.empty()) s += ",";
            s += std::to_string(r.firstPage + i);
        }
    }
    if (s.empty()) s = "(none)";
    return s;
}

// A vCPU thread that runs until cancelled (WHvCancelRunVirtualProcessor) or
// until an unexpected exit. Used to exercise the consistency barrier against
// a really running guest.
class VcpuLoop {
public:
    VcpuLoop(WHV_PARTITION_HANDLE partition, std::uint32_t vp) : partition_(partition), vp_(vp) {}
    ~VcpuLoop() { Quiesce(3000); }

    void Resume() {
        if (thread_.joinable()) return;
        finished_.store(false);
        thread_ = std::thread([this] { Run(); });
    }

    bool Quiesce(int timeoutMs) {
        if (!thread_.joinable()) return true;
        WHvCancelRunVirtualProcessor(partition_, vp_, 0);
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
        while (!finished_.load()) {
            if (std::chrono::steady_clock::now() > deadline) return false;
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        thread_.join();
        return true;
    }

    unsigned last_reason() const { return last_reason_.load(); }

private:
    void Run() {
        alignas(16) std::uint8_t storage[512];
        auto* ctx = reinterpret_cast<WHV_RUN_VP_EXIT_CONTEXT*>(storage);
        for (;;) {
            std::memset(storage, 0, sizeof(storage));
            const HRESULT hr = WHvRunVirtualProcessor(partition_, vp_, ctx, sizeof(storage));
            last_hr_.store(static_cast<long>(hr));
            last_reason_.store(static_cast<unsigned>(ctx->ExitReason));
            if (FAILED(hr)) break;
            if (ctx->ExitReason == WHvRunVpExitReasonCanceled) break;
            if (ctx->ExitReason == WHvRunVpExitReasonX64Halt) break;
            break;
        }
        finished_.store(true);
    }

    WHV_PARTITION_HANDLE partition_;
    std::uint32_t vp_;
    std::thread thread_;
    std::atomic<bool> finished_{true};
    std::atomic<long> last_hr_{0};
    std::atomic<unsigned> last_reason_{0};
};

bool WaitCounter16(const WhpMachine& m, std::uint64_t gpa, std::uint16_t target, int timeoutMs) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    for (;;) {
        const std::uint16_t v = m.ReadU16(gpa);
        if (static_cast<std::int16_t>(v - target) >= 0) return true;
        if (std::chrono::steady_clock::now() > deadline) return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
}

}  // namespace

// ---------------------------------------------------------------------------
// Capabilities
// ---------------------------------------------------------------------------

SNAP_TEST("whp", "capabilities", whp_capabilities_test) {
    WhpCapabilities caps;
    Status st = QueryWhpCapabilities(caps);
    if (!st.ok() || !caps.hypervisor_present) t.Skip("WHP unavailable: " + st.ToString());
    t.Check(caps.hypervisor_present, "hypervisor present");
    t.InfoBool("dirty_page_tracking", caps.dirty_page_tracking);
    t.InfoBool("xsave", caps.xsave);
    t.InfoBool("local_apic_emulation", caps.local_apic_emulation);
    t.InfoBool("partial_unmap", caps.partial_unmap);
    t.Check(caps.dirty_page_tracking, "DirtyPageTracking advertised");
    t.Check(caps.xsave, "Xsave advertised");
    t.Check(caps.local_apic_emulation, "LocalApicEmulation advertised");
}

// ---------------------------------------------------------------------------
// WHP dirty bitmap: guest CPU writes only, query resets
// ---------------------------------------------------------------------------

SNAP_TEST("whp", "dirty_bitmap_cpu_writes", whp_dirty_bitmap_cpu_writes_test) {
    RequireWhp(t);
    WhpMachine m;
    Status st = m.Create(8ull << 20, 1, true, true);
    t.Require(st.ok(), "create machine: " + st.ToString());
    m.WriteBytes(0x1000, kProgramDirty.data(), kProgramDirty.size());
    t.Require(SetCsRip(m.partition, 0, 0x1000, 0).ok(), "set CS/RIP");

    RunResult run;
    st = RunUntilStop(m.partition, 0, 64, run);
    t.Require(st.ok() && run.stopped, "vCPU run to halt: " + st.ToString());
    t.CheckEq<std::uint16_t>(m.ReadU16(0x20010), 0x1234, "guest wrote page 0x20");
    t.CheckEq<std::uint16_t>(m.ReadU16(0x21000), 0x5678, "guest wrote page 0x21");

    WhpDirtySource source(m.partition, MachineRegions(m));
    PageSet q1;
    st = source.Query(q1);
    t.Require(st.ok(), "dirty query #1: " + st.ToString());
    t.Info("dirty_pages_query1", PageList(q1));
    t.Check(q1.Contains(0x20), "CPU-written page 0x20 reported");
    t.Check(q1.Contains(0x21), "CPU-written page 0x21 reported");
    t.Check(!q1.Contains(0x30), "read-only page 0x30 not reported");
    t.Check(!q1.Contains(0x01), "code page 0x01 not reported (fetch is not a write)");
    t.CheckEq<std::uint64_t>(q1.Count(), 2, "exactly the two guest-written pages");

    PageSet q2;
    t.Require(source.Query(q2).ok(), "dirty query #2");
    t.Check(q2.Empty(), "query resets the WHP dirty bitmap");

    // Second execution dirties the same pages again.
    t.Require(SetCsRip(m.partition, 0, 0x1000, 0).ok(), "reset CS/RIP");
    st = RunUntilStop(m.partition, 0, 64, run);
    t.Require(st.ok() && run.stopped, "second run to halt");
    PageSet q3;
    t.Require(source.Query(q3).ok(), "dirty query #3");
    t.Check(q3 == q1, "second run reports the same dirty pages");
    t.InfoNum("queries", static_cast<long long>(source.queries()));
    t.InfoNum("regions_queried", static_cast<long long>(source.regions_queried()));
}

// ---------------------------------------------------------------------------
// Host/DMA writes are invisible to the WHP bitmap and must be unioned
// ---------------------------------------------------------------------------

SNAP_TEST("whp", "host_dma_union", whp_host_dma_union_test) {
    RequireWhp(t);
    WhpMachine m;
    Status st = m.Create(8ull << 20, 1, true, true);
    t.Require(st.ok(), "create machine: " + st.ToString());
    m.WriteBytes(0x1000, kProgramDirty.data(), kProgramDirty.size());
    t.Require(SetCsRip(m.partition, 0, 0x1000, 0).ok(), "set CS/RIP");

    RunResult run;
    t.Require(RunUntilStop(m.partition, 0, 64, run).ok() && run.stopped, "run #1");
    WhpDirtySource source(m.partition, MachineRegions(m));
    PageSet q1;
    t.Require(source.Query(q1).ok(), "query #1");
    t.Check(q1.Contains(0x20) && q1.Contains(0x21), "CPU pages reported");

    // Simulated device DMA: store through the mapped host pointer without
    // telling WHP anything.
    const std::uint64_t magic = 0xDEADBEEFCAFEF00Dull;
    std::memcpy(m.mem + 0x40000, &magic, sizeof(magic));  // page 0x40
    PageSet q2;
    t.Require(source.Query(q2).ok(), "query #2");
    const bool host_visible = q2.Contains(0x40);
    t.InfoBool("host_write_visible_in_whp_bitmap", host_visible);
    t.Check(q2.Empty(), "host store leaves the WHP bitmap clean (measured platform behaviour)");

    // Re-run guest so WHP has fresh pages, then union with the host write log.
    t.Require(SetCsRip(m.partition, 0, 0x1000, 0).ok(), "reset CS/RIP");
    t.Require(RunUntilStop(m.partition, 0, 64, run).ok() && run.stopped, "run #2");

    HostWriteLog log;
    DirtyTracker tracker;
    ConsistencyBarrier barrier(log, source, tracker);
    log.NoteWrite(0x40000, 8);    // page 0x40 (same page as the DMA store)
    log.NoteWrite(0x40FF0, 32);   // spans page 0x40 and 0x41
    std::vector<std::uint8_t> tail(32, 0xAB);
    m.WriteBytes(0x40FF0, tail.data(), tail.size());

    BarrierSession session;
    st = barrier.Enter(BarrierHooks{[] { return Status::Ok(); }, [] {}}, session);
    t.Require(st.ok(), "barrier enter: " + st.ToString());
    const PageSet& pending = tracker.Pending();
    t.Info("whp_pages", PageList(q1));
    t.Info("union_pages", PageList(pending));
    t.Check(pending.Contains(0x20) && pending.Contains(0x21), "union keeps WHP guest-write pages");
    t.Check(pending.Contains(0x40) && pending.Contains(0x41), "union adds host DMA pages");
    t.CheckEq<std::uint64_t>(pending.Count(), 4, "union page count");
    t.CheckEq<std::uint64_t>(barrier.LastWhpPages(), 2, "barrier reported WHP pages");
    t.CheckEq<std::uint64_t>(barrier.LastHostPages(), 2, "barrier reported host pages");
    session.Commit(1, true);
    t.Check(tracker.Pending().Empty(), "commit clears pending");

    // Image capture reads the real host-written bytes for the DMA page.
    std::vector<PageRecord> pages;
    std::vector<RamRegion> regions;
    PageSet one;
    one.AddPage(0x40);
    MemoryRegion view = m.Region();
    st = CaptureDirtyMemory(std::span<const MemoryRegion>(&view, 1), one, pages, regions);
    t.Require(st.ok() && pages.size() == 1, "capture dirty page 0x40");
    std::uint64_t readBack = 0;
    std::memcpy(&readBack, pages[0].data.data(), sizeof(readBack));
    t.CheckEq<std::uint64_t>(readBack, magic, "dirty page record holds the DMA-written bytes");
}

// ---------------------------------------------------------------------------
// Register / XSAVE / APIC capture and restore across partitions
// ---------------------------------------------------------------------------

SNAP_TEST("whp", "cpu_state_roundtrip", whp_cpu_state_roundtrip_test) {
    RequireWhp(t);
    CpuStateOptions options;
    options.capture_xsave = true;
    options.capture_apic = true;
    options.require_apic = true;

    VcpuState stateA;
    const std::uint64_t rax = 0x1122334455667788ull;
    const std::uint64_t rbx = 0xAABBCCDDEEFF0011ull;
    const std::uint64_t r8 = 0x0102030405060708ull;
    const std::uint8_t xmm0[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    {
        WhpMachine a;
        Status st = a.Create(8ull << 20, 1, true, true);
        t.Require(st.ok(), "create machine A: " + st.ToString());
        a.WriteBytes(0x1000, kStopProgram.data(), kStopProgram.size());
        t.Require(SetCsRip(a.partition, 0, 0x1000, 0).ok(), "cs/rip");
        t.Require(SetReg64(a.partition, 0, WHvX64RegisterRax, rax).ok(), "set rax");
        t.Require(SetReg64(a.partition, 0, WHvX64RegisterRbx, rbx).ok(), "set rbx");
        t.Require(SetReg64(a.partition, 0, WHvX64RegisterR8, r8).ok(), "set r8");
        {
            WHV_REGISTER_NAME names[] = {WHvX64RegisterXmm0, WHvX64RegisterXmm1};
            WHV_REGISTER_VALUE vals[2]{};
            std::memcpy(&vals[0].Reg128, xmm0, 16);
            std::memset(&vals[1].Reg128, 0xAA, 16);
            HRESULT hr = WHvSetVirtualProcessorRegisters(a.partition, 0, names, 2, vals);
            t.Require(SUCCEEDED(hr), "set xmm0/xmm1");
        }
        {
            // x87 state: 1.0 in ST(0) plus a control/status word.
            WHV_REGISTER_NAME names[] = {WHvX64RegisterFpMmx0, WHvX64RegisterFpControlStatus};
            WHV_REGISTER_VALUE vals[2]{};
            vals[0].Fp.Mantissa = 0x8000000000000000ull;
            vals[0].Fp.BiasedExponent = 0x3FFF;
            vals[1].FpControlStatus.FpControl = 0x037F;
            vals[1].FpControlStatus.FpStatus = 0x3800;
            vals[1].FpControlStatus.FpTag = 0x3F;
            HRESULT hr = WHvSetVirtualProcessorRegisters(a.partition, 0, names, 2, vals);
            t.Require(SUCCEEDED(hr), "set x87 fp state");
        }
        st = CaptureVcpuState(a.partition, 0, options, stateA);
        t.Require(st.ok(), "capture A state: " + st.ToString());
    }
    const std::size_t layoutCount = RegisterLayout().size();
    t.CheckEq<std::size_t>(stateA.registers.size(), 16 + layoutCount * 24, "register blob size");
    t.Check(stateA.has_xsave(), "XSAVE state captured");
    t.Check(stateA.has_apic(), "APIC state captured");
    t.InfoNum("register_count", static_cast<long long>(layoutCount));
    t.InfoNum("register_blob_bytes", static_cast<long long>(stateA.registers.size()));
    t.InfoNum("xsave_bytes", static_cast<long long>(stateA.xsave.size()));
    t.InfoNum("apic_bytes", static_cast<long long>(stateA.apic.size()));
    t.Check(stateA.xsave.size() >= 576, "XSAVE blob has a legacy area and header");
    t.CheckEq<std::size_t>(stateA.apic.size(), 4096, "APIC state blob size (xApic)");

    // Restore into a fresh partition and re-capture: must be byte-identical.
    VcpuState stateB;
    {
        WhpMachine b;
        Status st = b.Create(8ull << 20, 1, true, true);
        t.Require(st.ok(), "create machine B: " + st.ToString());
        b.WriteBytes(0x1000, kStopProgram.data(), kStopProgram.size());

        st = RestoreVcpuState(b.partition, stateA);
        t.Require(st.ok(), "restore state into B: " + st.ToString());
        st = CaptureVcpuState(b.partition, 0, options, stateB);
        t.Require(st.ok(), "re-capture B state: " + st.ToString());

        t.Check(stateA.registers == stateB.registers, "registers round-trip byte-for-byte");
        t.Check(stateA.xsave == stateB.xsave, "XSAVE round-trip byte-for-byte");
        t.Check(stateA.apic == stateB.apic, "APIC round-trip byte-for-byte");

        // Spot-check the architectural values through WHP directly.
        WHV_REGISTER_VALUE v{};
        t.Require(GetRegister(b.partition, 0, WHvX64RegisterRax, v).ok(), "get rax");
        t.CheckEq<std::uint64_t>(v.Reg64, rax, "RAX restored");
        t.Require(GetRegister(b.partition, 0, WHvX64RegisterRbx, v).ok(), "get rbx");
        t.CheckEq<std::uint64_t>(v.Reg64, rbx, "RBX restored");
        t.Require(GetRegister(b.partition, 0, WHvX64RegisterR8, v).ok(), "get r8");
        t.CheckEq<std::uint64_t>(v.Reg64, r8, "R8 restored");
        t.Require(GetRegister(b.partition, 0, WHvX64RegisterXmm0, v).ok(), "get xmm0");
        t.CheckEq<std::uint32_t>(v.Reg128.Dword[0], 0x04030201u, "XMM0 restored through XSAVE");
        t.Require(GetRegister(b.partition, 0, WHvX64RegisterRip, v).ok(), "get rip");
        t.CheckEq<std::uint64_t>(v.Reg64, 0, "RIP restored");
        t.Require(GetRegister(b.partition, 0, WHvX64RegisterCs, v).ok(), "get cs");
        t.CheckEq<std::uint64_t>(v.Segment.Base, 0x1000, "CS base restored");

        RunResult run;
        st = RunUntilStop(b.partition, 0, 8, run);
        t.Check(st.ok() && run.stopped, "restored vCPU executes to hlt: " + st.ToString());
    }

    // APIC state is unavailable unless LAPIC emulation was enabled before setup.
    {
        WhpMachine c;
        Status st = c.Create(8ull << 20, 1, true, false);
        t.Require(st.ok(), "create machine C (no xApic): " + st.ToString());
        VcpuState stateC;
        CpuStateOptions strict = options;
        strict.require_apic = true;
        Status missing = CaptureVcpuState(c.partition, 0, strict, stateC);
        t.Check(!missing.ok() && missing.code == Errc::WhpCallFailed, "APIC capture fails without xApic emulation");
        t.Info("apic_unavailable_hresult", missing.ToString());
        CpuStateOptions lenient = options;
        lenient.require_apic = false;
        st = CaptureVcpuState(c.partition, 0, lenient, stateC);
        t.Check(st.ok() && stateC.has_registers() && stateC.has_xsave() && !stateC.has_apic(),
                "lenient capture skips unavailable APIC state");
    }
}

// ---------------------------------------------------------------------------
// Full vs incremental restore, 3 generations, on a real WHP partition
// ---------------------------------------------------------------------------

SNAP_TEST("whp", "full_vs_incremental_3gen", whp_full_vs_incremental_3gen_test) {
    RequireWhp(t);
    constexpr std::uint64_t kRam = 8ull << 20;
    WhpMachine m;
    Status st = m.Create(kRam, 1, true, true);
    t.Require(st.ok(), "create machine: " + st.ToString());
    m.WriteBytes(0x1000, kProgramCopy.data(), kProgramCopy.size());
    const std::uint16_t mailbox0 = 100;
    m.WriteBytes(kMailbox, &mailbox0, sizeof(mailbox0));
    t.Require(SetCsRip(m.partition, 0, 0x1000, 0).ok(), "set CS/RIP");

    HostWriteLog log;
    WhpDirtySource whp(m.partition, MachineRegions(m));
    DirtyTracker tracker;
    SnapshotStore store;
    ConsistencyBarrier barrier(log, whp, tracker);
    DeviceExtras extras;
    CpuStateOptions cpuOptions;
    cpuOptions.require_apic = true;
    WhpCpuStateSource cpu(m.partition, 1, cpuOptions);
    SnapshotterOptions opts;
    opts.memory = {m.Region()};
    opts.capture_extras = [&](std::vector<NamedBlob>& out) { return extras(out); };
    Snapshotter snap(barrier, tracker, store, &cpu, opts);
    BarrierHooks hooks{[] { return Status::Ok(); }, [] {}};

    auto run_gen = [&](std::uint16_t mailbox, std::uint16_t expectedCounter) -> Status {
        m.WriteBytes(kMailbox, &mailbox, sizeof(mailbox));
        log.NoteWrite(kMailbox, sizeof(mailbox));
        Status s = SetReg64(m.partition, 0, WHvX64RegisterRip, 0);
        if (!s.ok()) return s;
        RunResult run;
        s = RunUntilStop(m.partition, 0, 64, run);
        if (!s.ok()) return s;
        if (m.ReadU16(kResult) != mailbox)
            return Status::Error(Errc::InvalidState, "guest result word mismatch");
        if (m.ReadU16(kCounter) != expectedCounter)
            return Status::Error(Errc::InvalidState, "guest counter word mismatch");
        return Status::Ok();
    };

    auto capture = [&](std::uint64_t id, bool full, bool update, CaptureResult& out) -> Status {
        CaptureRequest req;
        req.snapshotId = id;
        req.force_full = full;
        req.update_tracker = update;
        return snap.Capture(hooks, req, out);
    };

    // Generation 0: full snapshot.
    t.Require(run_gen(100, 1).ok(), "gen0 guest run");
    extras.diskCursor = 100;
    extras.mountGen = 1;
    extras.netGen = 1;
    CaptureResult r;
    st = capture(1, false, true, r);
    t.Require(st.ok(), "capture S0: " + st.ToString());
    t.Check(r.full && r.pages_copied == kRam / kPageSize, "S0 is full");
    t.CheckEq<std::uint64_t>(barrier.LastWhpPages(), 1, "gen0 CPU dirtied only the result/counter page");

    struct GenInfo {
        std::uint64_t dirtyPages;
        std::uint64_t whpPages;
        std::uint64_t hostPages;
    };
    std::vector<GenInfo> gens;
    gens.push_back({r.pages_copied, barrier.LastWhpPages(), barrier.LastHostPages()});

    const std::uint64_t incIds[3] = {2, 3, 4};
    const std::uint64_t fullIds[3] = {101, 102, 103};
    for (int g = 1; g <= 3; ++g) {
        const std::uint16_t mailbox = static_cast<std::uint16_t>(100 * (g + 1));
        st = run_gen(mailbox, static_cast<std::uint16_t>(g + 1));
        t.Require(st.ok(), "gen" + std::to_string(g) + " guest run: " + st.ToString());
        extras.diskCursor = mailbox;
        extras.mountGen = static_cast<std::uint64_t>(g + 1);
        extras.netGen = static_cast<std::uint32_t>(g + 1);

        st = capture(incIds[g - 1], false, true, r);
        t.Require(st.ok(), "capture incremental S" + std::to_string(g) + ": " + st.ToString());
        t.Check(!r.full, "S" + std::to_string(g) + " is incremental");
        // host: mailbox page 0x20; CPU: result+counter page 0x21.
        t.CheckEq<std::uint64_t>(r.pages_copied, 2, "S" + std::to_string(g) + " carries host+CPU pages");
        t.CheckEq<std::uint64_t>(barrier.LastHostPages(), 1, "gen host page count");
        t.CheckEq<std::uint64_t>(barrier.LastWhpPages(), 1, "gen CPU page count");
        gens.push_back({r.pages_copied, barrier.LastWhpPages(), barrier.LastHostPages()});

        st = capture(fullIds[g - 1], true, false, r);
        t.Require(st.ok(), "capture standalone full F" + std::to_string(g) + ": " + st.ToString());
        t.Check(r.full, "F" + std::to_string(g) + " is full");
    }

    // Merge every informational measurement into the test report.
    for (int g = 0; g <= 3; ++g) {
        t.InfoNum("gen" + std::to_string(g) + "_copied_pages", static_cast<long long>(gens[g].dirtyPages));
        t.InfoNum("gen" + std::to_string(g) + "_whp_pages", static_cast<long long>(gens[g].whpPages));
        t.InfoNum("gen" + std::to_string(g) + "_host_pages", static_cast<long long>(gens[g].hostPages));
    }

    // Encoded sizes.
    for (std::uint64_t id : {std::uint64_t{1}, incIds[0], incIds[1], incIds[2], fullIds[2]}) {
        auto node = store.Find(id);
        t.Require(node != nullptr, "snapshot present: " + std::to_string(id));
        std::vector<std::uint8_t> bytes;
        t.Require(EncodeSnapshot(node->data, bytes).ok(), "encode snapshot " + std::to_string(id));
        t.InfoNum("encoded_bytes_" + std::to_string(id), static_cast<long long>(bytes.size()));
    }

    // Every incremental chain must materialise exactly like the full snapshot
    // taken at the same point.
    for (int g = 1; g <= 3; ++g) {
        MaterializedMachine chain, full;
        const auto t0 = std::chrono::steady_clock::now();
        st = store.Materialize(incIds[g - 1], chain);
        const auto t1 = std::chrono::steady_clock::now();
        t.Require(st.ok(), "materialize chain gen" + std::to_string(g) + ": " + st.ToString());
        t.Require(store.Materialize(fullIds[g - 1], full).ok(), "materialize full gen" + std::to_string(g));
        std::string why;
        t.Check(SameMaterialized(chain, full, why),
                "chain gen" + std::to_string(g) + " == full (" + why + ")");
        t.CheckEq<std::uint64_t>(chain.generation, static_cast<std::uint64_t>(g), "chain generation");
        t.Check(chain.extras.size() == 3 && chain.extras[2].data[0] == static_cast<std::uint8_t>(g + 1),
                "device/mount extras of the leaf are present");
        t.InfoNum("materialize_gen" + std::to_string(g) + "_us",
                  static_cast<long long>(std::chrono::duration_cast<std::chrono::microseconds>(t1 - t0).count()));
        // Spot-check guest words in the materialised image.
        const auto& mem = chain.memory[0];
        std::uint16_t result = 0, counter = 0, mailbox = 0;
        std::memcpy(&result, mem.data() + kResult, 2);
        std::memcpy(&counter, mem.data() + kCounter, 2);
        std::memcpy(&mailbox, mem.data() + kMailbox, 2);
        t.CheckEq<std::uint16_t>(result, static_cast<std::uint16_t>(100 * (g + 1)), "materialised result word");
        t.CheckEq<std::uint16_t>(counter, static_cast<std::uint16_t>(g + 1), "materialised counter word");
        t.CheckEq<std::uint16_t>(mailbox, static_cast<std::uint16_t>(100 * (g + 1)), "materialised mailbox word");
    }

    // Restore the 3rd generation chain into a fresh machine and keep running.
    MaterializedMachine leaf;
    t.Require(store.Materialize(4, leaf).ok(), "materialize leaf S3");
    m.Destroy();  // only one mapped partition per process

    {
        WhpMachine b;
        st = b.Create(kRam, 1, true, true);
        t.Require(st.ok(), "create restore machine: " + st.ToString());
        t.Require(leaf.regions.size() == 1 && leaf.regions[0].size == kRam, "leaf region layout");
        std::memcpy(b.mem, leaf.memory[0].data(), static_cast<std::size_t>(kRam));
        st = RestoreVcpuStates(b.partition, leaf.vcpus);
        t.Require(st.ok(), "restore leaf vCPU state: " + st.ToString());
        t.CheckEq<std::uint16_t>(b.ReadU16(kResult), 400, "restored result word");
        t.CheckEq<std::uint16_t>(b.ReadU16(kCounter), 4, "restored counter word");

        VcpuState recaptured;
        st = CaptureVcpuState(b.partition, 0, cpuOptions, recaptured);
        t.Require(st.ok(), "re-capture restored machine state");
        if (!(recaptured == leaf.vcpus[0])) {
            const bool regs_ok = recaptured.registers == leaf.vcpus[0].registers;
            const bool apic_ok = recaptured.apic == leaf.vcpus[0].apic;
            const bool xsave_raw = recaptured.xsave == leaf.vcpus[0].xsave;
            const bool xsave_ok = xsave_raw || XsaveCompatible(recaptured.xsave, leaf.vcpus[0].xsave);
            t.InfoBool("xsave_raw_equal", xsave_raw);
            t.InfoBool("xsave_semantic_equal", xsave_ok);
            std::string why = "restored state differs:";
            if (!regs_ok) why += " registers(" + DiffSummary(recaptured.registers, leaf.vcpus[0].registers) + ")";
            if (!xsave_ok) why += " xsave(" + DiffSummary(recaptured.xsave, leaf.vcpus[0].xsave) + ")";
            if (!apic_ok) why += " apic(" + DiffSummary(recaptured.apic, leaf.vcpus[0].apic) + ")";
            if (recaptured.vpIndex != leaf.vcpus[0].vpIndex) why += " vpIndex";
            t.Check(regs_ok && xsave_ok && apic_ok && recaptured.vpIndex == leaf.vcpus[0].vpIndex, why);
        } else {
            t.Check(true, "restored CPU state equals the snapshot (regs/xsave/apic)");
        }

        t.Require(SetReg64(b.partition, 0, WHvX64RegisterRip, 0).ok(), "reset RIP for continuation");
        RunResult run;
        st = RunUntilStop(b.partition, 0, 64, run);
        t.Require(st.ok() && run.stopped, "run restored machine: " + st.ToString());
        t.CheckEq<std::uint16_t>(b.ReadU16(kResult), 400, "restored machine reads restored mailbox");
        t.CheckEq<std::uint16_t>(b.ReadU16(kCounter), 5, "restored machine continues from captured state");
    }
}

// ---------------------------------------------------------------------------
// Parent destroyed early: child still restores (twice) and runs
// ---------------------------------------------------------------------------

SNAP_TEST("whp", "parent_destroyed_early", whp_parent_destroyed_early_test) {
    RequireWhp(t);
    constexpr std::uint64_t kRam = 8ull << 20;
    SnapshotStore store;
    DirtyTracker tracker;
    HostWriteLog log;
    std::uint64_t gen1Id = 0;
    {
        WhpMachine a;
        Status st = a.Create(kRam, 1, true, true);
        t.Require(st.ok(), "create parent machine: " + st.ToString());
        a.WriteBytes(0x1000, kProgramCopy.data(), kProgramCopy.size());
        const std::uint16_t mailbox0 = 100;
        a.WriteBytes(kMailbox, &mailbox0, sizeof(mailbox0));
        t.Require(SetCsRip(a.partition, 0, 0x1000, 0).ok(), "cs/rip");

        WhpDirtySource whp(a.partition, MachineRegions(a));
        ConsistencyBarrier barrier(log, whp, tracker);
        CpuStateOptions cpuOptions;
        cpuOptions.require_apic = true;
        WhpCpuStateSource cpu(a.partition, 1, cpuOptions);
        SnapshotterOptions opts;
        opts.memory = {a.Region()};
        Snapshotter snap(barrier, tracker, store, &cpu, opts);
        BarrierHooks hooks{[] { return Status::Ok(); }, [] {}};

        RunResult run;
        t.Require(RunUntilStop(a.partition, 0, 64, run).ok() && run.stopped, "gen0 run");
        CaptureRequest req;
        req.snapshotId = 1;
        CaptureResult r;
        st = snap.Capture(hooks, req, r);
        t.Require(st.ok() && r.full, "S0 full: " + st.ToString());

        const std::uint16_t mailbox1 = 77;
        a.WriteBytes(kMailbox, &mailbox1, sizeof(mailbox1));
        log.NoteWrite(kMailbox, sizeof(mailbox1));
        t.Require(SetReg64(a.partition, 0, WHvX64RegisterRip, 0).ok(), "reset RIP");
        t.Require(RunUntilStop(a.partition, 0, 64, run).ok() && run.stopped, "gen1 run");
        req.snapshotId = 2;
        st = snap.Capture(hooks, req, r);
        t.Require(st.ok() && !r.full, "S1 incremental: " + st.ToString());
        gen1Id = 2;
        t.CheckEq<std::uint16_t>(a.ReadU16(kResult), 77, "parent result after gen1");
        t.CheckEq<std::uint16_t>(a.ReadU16(kCounter), 2, "parent counter after gen1");
    }
    // Parent live machine is gone (destroyed with the scope above), and its
    // full snapshot node is removed from the store as well.
    auto removed = store.Remove(1);
    t.Check(removed != nullptr && !store.Contains(1), "parent full node removed from store map");
    t.CheckEq<std::uint64_t>(tracker.Generation(), 1, "tracker generation");

    for (int child = 0; child < 2; ++child) {
        MaterializedMachine mat;
        Status st = store.Materialize(gen1Id, mat);
        t.Require(st.ok(), "materialize child #" + std::to_string(child) + ": " + st.ToString());
        WhpMachine b;
        st = b.Create(kRam, 1, true, true);
        t.Require(st.ok(), "create child machine #" + std::to_string(child) + ": " + st.ToString());
        std::memcpy(b.mem, mat.memory[0].data(), static_cast<std::size_t>(kRam));
        st = RestoreVcpuStates(b.partition, mat.vcpus);
        t.Require(st.ok(), "restore child vCPU state #" + std::to_string(child) + ": " + st.ToString());
        t.CheckEq<std::uint16_t>(b.ReadU16(kResult), 77, "child result from restored memory");
        t.CheckEq<std::uint16_t>(b.ReadU16(kCounter), 2, "child counter from restored memory");

        t.Require(SetReg64(b.partition, 0, WHvX64RegisterRip, 0).ok(), "reset RIP on child");
        RunResult run;
        st = RunUntilStop(b.partition, 0, 64, run);
        t.Require(st.ok() && run.stopped, "child run #" + std::to_string(child) + ": " + st.ToString());
        t.CheckEq<std::uint16_t>(b.ReadU16(kResult), 77, "child reproduces the result");
        t.CheckEq<std::uint16_t>(b.ReadU16(kCounter), 3, "child continues its own counter");
    }

    // Materialising the leaf still works after all children are gone.
    MaterializedMachine again;
    t.Check(store.Materialize(gen1Id, again).ok(), "leaf materialises after children destroyed");
}

// ---------------------------------------------------------------------------
// Consistency barrier against a really running vCPU
// ---------------------------------------------------------------------------

SNAP_TEST("whp", "barrier_concurrent_vcpu", whp_barrier_concurrent_vcpu_test) {
    RequireWhp(t);
    constexpr std::uint64_t kRam = 4ull << 20;
    constexpr std::uint64_t kLoopCounter = 0x20000;  // DS base 0x20000, offset 0
    WhpMachine m;
    Status st = m.Create(kRam, 1, true, true);
    t.Require(st.ok(), "create machine: " + st.ToString());
    m.WriteBytes(0x1000, kProgramLoop.data(), kProgramLoop.size());
    t.Require(SetCsRip(m.partition, 0, 0x1000, 0).ok(), "cs/rip");
    t.Require(SetSegment(m.partition, 0, WHvX64RegisterDs, 0x20000, 0x93).ok(), "ds base 0x20000");

    HostWriteLog log;
    WhpDirtySource whp(m.partition, MachineRegions(m));
    DirtyTracker tracker;
    SnapshotStore store;
    ConsistencyBarrier barrier(log, whp, tracker);
    CpuStateOptions cpuOptions;
    cpuOptions.require_apic = true;
    WhpCpuStateSource cpu(m.partition, 1, cpuOptions);
    SnapshotterOptions opts;
    opts.memory = {m.Region()};
    Snapshotter snap(barrier, tracker, store, &cpu, opts);

    VcpuLoop loop(m.partition, 0);
    int quiesceCount = 0;
    BarrierHooks hooks;
    hooks.quiesce = [&]() -> Status {
        ++quiesceCount;
        if (!loop.Quiesce(3000)) return Status::Error(Errc::InvalidState, "vCPU did not quiesce");
        return Status::Ok();
    };
    hooks.resume = [&]() { loop.Resume(); };

    loop.Resume();
    t.Require(WaitCounter16(m, kLoopCounter, 200, 5000), "vCPU loop makes progress");

    CaptureResult r;
    CaptureRequest req;
    req.snapshotId = 1;
    st = snap.Capture(hooks, req, r);
    t.Require(st.ok(), "full capture against running vCPU: " + st.ToString());
    t.Check(r.full, "S0 full");
    t.Check(loop.last_reason() == static_cast<unsigned>(WHvRunVpExitReasonCanceled),
            "quiesce cancelled the running vCPU");
    const std::uint16_t afterS0 = m.ReadU16(kLoopCounter);
    t.Require(WaitCounter16(m, kLoopCounter, static_cast<std::uint16_t>(afterS0 + 100), 5000),
              "vCPU resumed after the barrier");

    req.snapshotId = 2;
    st = snap.Capture(hooks, req, r);
    t.Require(st.ok(), "incremental capture #1 against running vCPU: " + st.ToString());
    t.Check(!r.full && r.pages_copied == 1, "incremental capture copies only the counter page");
    auto node2 = store.Find(2);
    t.Require(node2 != nullptr && node2->data.pages.size() == 1, "S2 page records");
    t.CheckEq<std::uint64_t>(node2->data.pages[0].gpa, kLoopCounter, "S2 dirty page is the loop counter page");
    std::uint16_t captured1 = 0;
    std::memcpy(&captured1, node2->data.pages[0].data.data(), sizeof(captured1));
    t.Require(WaitCounter16(m, kLoopCounter, static_cast<std::uint16_t>(captured1 + 50), 5000),
              "vCPU continues after incremental capture");

    req.snapshotId = 3;
    st = snap.Capture(hooks, req, r);
    t.Require(st.ok(), "incremental capture #2 against running vCPU: " + st.ToString());
    auto node3 = store.Find(3);
    t.Require(node3 != nullptr && node3->data.pages.size() == 1, "S3 page records");
    std::uint16_t captured2 = 0;
    std::memcpy(&captured2, node3->data.pages[0].data.data(), sizeof(captured2));
    t.CheckEq<std::uint64_t>(node3->data.pages[0].gpa, kLoopCounter, "S3 dirty page is the loop counter page");
    t.Check(static_cast<std::uint16_t>(captured2 - captured1) >= 50, "counter advanced between captures");
    t.CheckEq<int>(quiesceCount, 3, "barrier quiesced exactly once per capture");

    // Stop the machine and verify the restored image continues the loop.
    t.Require(loop.Quiesce(3000), "final quiesce");
    const std::uint16_t liveAtStop = m.ReadU16(kLoopCounter);
    m.Destroy();

    MaterializedMachine mat;
    t.Require(store.Materialize(3, mat).ok(), "materialize S3 chain");
    std::uint16_t restoredCounter = 0;
    std::memcpy(&restoredCounter, mat.memory[0].data() + kLoopCounter, sizeof(restoredCounter));
    t.CheckEq<std::uint16_t>(restoredCounter, captured2, "restored counter equals the captured value");
    t.Check(restoredCounter != liveAtStop || liveAtStop == captured2, "restored value is a legal barrier state");
    t.InfoNum("captured_g1", captured1);
    t.InfoNum("captured_g2", captured2);
    t.InfoNum("live_at_stop", liveAtStop);

    {
        WhpMachine b;
        st = b.Create(kRam, 1, true, true);
        t.Require(st.ok(), "create restore machine: " + st.ToString());
        std::memcpy(b.mem, mat.memory[0].data(), static_cast<std::size_t>(kRam));
        st = RestoreVcpuStates(b.partition, mat.vcpus);
        t.Require(st.ok(), "restore vCPU state: " + st.ToString());
        t.CheckEq<std::uint16_t>(b.ReadU16(kLoopCounter), captured2, "restored memory holds the barrier counter");

        VcpuLoop resumed(b.partition, 0);
        resumed.Resume();
        t.Require(WaitCounter16(b, kLoopCounter, static_cast<std::uint16_t>(captured2 + 100), 5000),
                  "restored vCPU continues the loop from the captured state");
        t.Require(resumed.Quiesce(3000), "quiesce restored loop");
        t.Check(static_cast<std::uint16_t>(b.ReadU16(kLoopCounter) - captured2) >= 100,
                "restored loop progressed past the captured counter");
    }
}

// ---------------------------------------------------------------------------
// Failed publish retains queried dirty pages across the next capture
// ---------------------------------------------------------------------------

SNAP_TEST("whp", "failed_publish_retains_dirty", whp_failed_publish_retains_dirty_test) {
    RequireWhp(t);
    constexpr std::uint64_t kRam = 8ull << 20;
    WhpMachine m;
    Status st = m.Create(kRam, 1, true, true);
    t.Require(st.ok(), "create machine: " + st.ToString());
    m.WriteBytes(0x1000, kProgramCopy.data(), kProgramCopy.size());
    const std::uint16_t mailbox0 = 111;
    m.WriteBytes(kMailbox, &mailbox0, sizeof(mailbox0));
    t.Require(SetCsRip(m.partition, 0, 0x1000, 0).ok(), "cs/rip");

    HostWriteLog log;
    WhpDirtySource whp(m.partition, MachineRegions(m));
    DirtyTracker tracker;
    SnapshotStore store;
    ConsistencyBarrier barrier(log, whp, tracker);
    CpuStateOptions cpuOptions;
    cpuOptions.require_apic = true;
    WhpCpuStateSource cpu(m.partition, 1, cpuOptions);
    SnapshotterOptions opts;
    opts.memory = {m.Region()};
    Snapshotter snap(barrier, tracker, store, &cpu, opts);
    BarrierHooks hooks{[] { return Status::Ok(); }, [] {}};

    RunResult run;
    t.Require(RunUntilStop(m.partition, 0, 64, run).ok() && run.stopped, "gen0 run");
    CaptureRequest req;
    req.snapshotId = 1;
    CaptureResult r;
    st = snap.Capture(hooks, req, r);
    t.Require(st.ok() && r.full, "S0 full: " + st.ToString());

    // Generation 1 runs the guest so WHP marks page 0x21 dirty.
    const std::uint16_t mailbox1 = 222;
    m.WriteBytes(kMailbox, &mailbox1, sizeof(mailbox1));
    log.NoteWrite(kMailbox, sizeof(mailbox1));
    t.Require(SetReg64(m.partition, 0, WHvX64RegisterRip, 0).ok(), "reset RIP");
    t.Require(RunUntilStop(m.partition, 0, 64, run).ok() && run.stopped, "gen1 run");

    // Publish of snapshot 2 fails after the barrier has already consumed the
    // WHP dirty bitmap and the host epoch.
    req.snapshotId = 2;
    req.store_fault = StoreFault::AfterWriteBeforeCommit;
    st = snap.Capture(hooks, req, r);
    t.Check(!st.ok() && st.code == Errc::IoFailure, "injected publish failure reported");
    t.CheckEq<std::size_t>(store.Size(), 1, "store still holds only S0");
    t.Check(!store.Contains(2), "failed snapshot is not visible");
    t.CheckEq<std::uint64_t>(tracker.BaselineId(), 1, "baseline did not move");
    t.CheckEq<std::uint64_t>(tracker.AbandonedAttempts(), 1, "abandoned attempt counted");
    t.Check(tracker.Pending().Contains(0x20) && tracker.Pending().Contains(0x21),
            "queried WHP page + sealed host page retained after failure");
    t.Info("pending_after_failure", PageList(tracker.Pending()));

    // A subsequent host write happens while the guest is stopped; the WHP
    // bitmap is already empty, so only the retained set carries page 0x21.
    const std::uint16_t mailbox2 = 333;
    m.WriteBytes(kMailbox, &mailbox2, sizeof(mailbox2));
    log.NoteWrite(kMailbox, sizeof(mailbox2));

    req.snapshotId = 3;
    req.store_fault = StoreFault::None;
    st = snap.Capture(hooks, req, r);
    t.Require(st.ok(), "S3 incremental after failure: " + st.ToString());
    t.Check(!r.full && r.pages_copied == 2, "S3 carries both retained dirty pages");
    auto node3 = store.Find(3);
    t.Require(node3 != nullptr, "S3 present");
    t.CheckEq<std::uint64_t>(node3->data.parentId, 1, "S3 parent is last committed snapshot S0");
    t.CheckEq<std::uint64_t>(node3->data.generation, 1, "S3 generation follows S0");
    bool has20 = false, has21 = false;
    for (const PageRecord& p : node3->data.pages) {
        has20 |= p.gpa == 0x20000;
        has21 |= p.gpa == 0x21000;
    }
    t.Check(has20 && has21, "S3 page records include the retained page 0x21 and the new host page 0x20");
    t.CheckEq<std::uint64_t>(barrier.LastWhpPages(), 0, "WHP bitmap was empty on the retry");

    // S0 -> S3 must equal a standalone full snapshot of the current machine.
    req.snapshotId = 100;
    req.force_full = true;
    req.update_tracker = false;
    st = snap.Capture(hooks, req, r);
    t.Require(st.ok() && r.full, "standalone full F: " + st.ToString());

    MaterializedMachine chain, full;
    t.Require(store.Materialize(3, chain).ok(), "materialize S3 chain");
    t.Require(store.Materialize(100, full).ok(), "materialize full F");
    std::string why;
    t.Check(SameMaterialized(chain, full, why), "chain after failed publish equals full (" + why + ")");

    std::uint16_t counter = 0, result = 0, mailbox = 0;
    std::memcpy(&counter, chain.memory[0].data() + kCounter, 2);
    std::memcpy(&result, chain.memory[0].data() + kResult, 2);
    std::memcpy(&mailbox, chain.memory[0].data() + kMailbox, 2);
    t.CheckEq<std::uint16_t>(counter, 2, "retained dirty page carries the counter from the failed attempt");
    t.CheckEq<std::uint16_t>(result, 222, "retained dirty page carries the result from the failed attempt");
    t.CheckEq<std::uint16_t>(mailbox, 333, "host page carries the latest mailbox value");
}

// ---------------------------------------------------------------------------
// Two vCPUs: dirty tracking + state capture/restore for both
// ---------------------------------------------------------------------------

SNAP_TEST("whp", "multi_vcpu", whp_multi_vcpu_test) {
    RequireWhp(t);
    constexpr std::uint64_t kRam = 8ull << 20;
    // vp0 writes 0x1111 to 0x20010 (page 0x20); vp1 writes 0x2222 to 0x21020 (page 0x21).
    // Both end at the CPUID stop marker (hlt blocks with XApic emulation on).
    const std::vector<std::uint8_t> stop = {0x66, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x0F, 0xA2};
    std::vector<std::uint8_t> prog0 = {0xC7, 0x06, 0x10, 0x00, 0x11, 0x11};
    prog0.insert(prog0.end(), stop.begin(), stop.end());
    std::vector<std::uint8_t> prog1 = {0xC7, 0x06, 0x20, 0x00, 0x22, 0x22};
    prog1.insert(prog1.end(), stop.begin(), stop.end());

    std::vector<VcpuState> statesA;
    {
        WhpMachine a;
        Status st = a.Create(kRam, 2, true, true);
        t.Require(st.ok(), "create 2-vCPU machine: " + st.ToString());
        a.WriteBytes(0x1000, prog0.data(), prog0.size());
        a.WriteBytes(0x2000, prog1.data(), prog1.size());
        // vp1 is a secondary CPU: boot it with SIPI (start page 2 -> 0x2000)
        // before running it; with XApic emulation it otherwise waits forever.
        t.Require(StartSecondaryVcpu(a.partition, 1, 2).ok(), "SIPI vp1");
        t.Require(SetCsRip(a.partition, 0, 0x1000, 0).ok(), "vp0 cs/rip");
        t.Require(SetSegment(a.partition, 0, WHvX64RegisterDs, 0x20000, 0x93).ok(), "vp0 ds");
        t.Require(SetCsRip(a.partition, 1, 0x2000, 0).ok(), "vp1 cs/rip");
        t.Require(SetSegment(a.partition, 1, WHvX64RegisterDs, 0x21000, 0x93).ok(), "vp1 ds");

        RunResult r0, r1;
        t.Require(RunUntilStop(a.partition, 0, 16, r0).ok() && r0.stopped, "vp0 run");
        t.Require(RunUntilStop(a.partition, 1, 16, r1).ok() && r1.stopped, "vp1 run");
        t.CheckEq<std::uint16_t>(a.ReadU16(0x20010), 0x1111, "vp0 wrote its page");
        t.CheckEq<std::uint16_t>(a.ReadU16(0x21020), 0x2222, "vp1 wrote its page");
        // Distinct values per vCPU, set after the run (the stop epilogue
        // loads EAX=1), so the restore checks cannot be satisfied by luck.
        t.Require(SetReg64(a.partition, 0, WHvX64RegisterRax, 0xAAAA0001ull).ok(), "vp0 rax");
        t.Require(SetReg64(a.partition, 1, WHvX64RegisterRax, 0xBBBB0002ull).ok(), "vp1 rax");

        WhpDirtySource whp(a.partition, MachineRegions(a));
        PageSet dirty;
        t.Require(whp.Query(dirty).ok(), "dirty query");
        t.Info("dirty_pages", PageList(dirty));
        t.Check(dirty.Contains(0x20) && dirty.Contains(0x21), "both vCPUs' write pages reported");
        t.CheckEq<std::uint64_t>(dirty.Count(), 2, "exactly two dirty pages");

        CpuStateOptions options;
        options.require_apic = true;
        WhpCpuStateSource cpu(a.partition, 2, options);
        st = cpu.Capture(statesA);
        t.Require(st.ok(), "capture 2-vCPU state: " + st.ToString());
        t.CheckEq<std::size_t>(statesA.size(), 2, "two vCPU states captured");
        t.Check(statesA[0].vpIndex == 0 && statesA[1].vpIndex == 1, "vp indices ordered");
        t.Check(statesA[0].has_xsave() && statesA[1].has_xsave(), "both XSAVE states captured");
        t.Check(statesA[0].has_apic() && statesA[1].has_apic(), "both APIC states captured");
    }

    // Restore both vCPUs into a fresh 2-vCPU partition and re-capture.
    {
        WhpMachine b;
        Status st = b.Create(kRam, 2, true, true);
        t.Require(st.ok(), "create restore machine: " + st.ToString());
        st = RestoreVcpuStates(b.partition, statesA);
        t.Require(st.ok(), "restore both vCPU states: " + st.ToString());
        CpuStateOptions options;
        options.require_apic = true;
        WhpCpuStateSource cpu(b.partition, 2, options);
        std::vector<VcpuState> statesB;
        st = cpu.Capture(statesB);
        t.Require(st.ok(), "re-capture 2-vCPU state: " + st.ToString());
        t.Require(statesA.size() == statesB.size(), "same number of vCPU states");
        for (std::size_t i = 0; i < statesA.size(); ++i) {
            t.Check(statesA[i].vpIndex == statesB[i].vpIndex, "vpIndex round-trip");
            t.Check(statesA[i].registers == statesB[i].registers, "registers round-trip byte-for-byte");
            t.Check(statesA[i].apic == statesB[i].apic, "APIC round-trip byte-for-byte");
            const bool xsave_raw = statesA[i].xsave == statesB[i].xsave;
            t.Check(xsave_raw || XsaveCompatible(statesA[i].xsave, statesB[i].xsave),
                    "XSAVE round-trip (byte-exact or XSTATE_BV-equivalent)");
        }

        WHV_REGISTER_VALUE v{};
        t.Require(GetRegister(b.partition, 0, WHvX64RegisterRax, v).ok(), "get vp0 rax");
        t.CheckEq<std::uint64_t>(v.Reg64, 0xAAAA0001ull, "vp0 RAX restored");
        t.Require(GetRegister(b.partition, 1, WHvX64RegisterRax, v).ok(), "get vp1 rax");
        t.CheckEq<std::uint64_t>(v.Reg64, 0xBBBB0002ull, "vp1 RAX restored");
        t.Require(GetRegister(b.partition, 0, WHvX64RegisterDs, v).ok(), "get vp0 ds");
        t.CheckEq<std::uint64_t>(v.Segment.Base, 0x20000, "vp0 DS base restored");
        t.Require(GetRegister(b.partition, 1, WHvX64RegisterDs, v).ok(), "get vp1 ds");
        t.CheckEq<std::uint64_t>(v.Segment.Base, 0x21000, "vp1 DS base restored");
    }
    t.InfoNum("vcpu_states", 2);
}
