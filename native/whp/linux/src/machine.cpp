// Core WHP partition setup, vCPU loops, exit handling and MMIO decoding.
#include "../vmm.h"

#include "../attached_devices.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>

namespace chrix::whp::linuxvm {

namespace {

const char* HrName(HRESULT hr) {
    static thread_local char buf[64];
    if ((hr & 0xFFFF0000u) == 0x80070000u) {
        snprintf(buf, sizeof buf, "HRESULT_FROM_WIN32(%lu)", hr & 0xFFFF);
        return buf;
    }
    switch (hr) {
        case S_OK: return "S_OK";
        case E_ACCESSDENIED: return "E_ACCESSDENIED";
        case E_INVALIDARG: return "E_INVALIDARG";
        case E_OUTOFMEMORY: return "E_OUTOFMEMORY";
        case E_NOTIMPL: return "E_NOTIMPL";
        default: break;
    }
    if (hr == (HRESULT)0xC0350005u) return "WHV_E_INVALID_VP_STATE";
    if (hr == (HRESULT)0xC0350006u) return "WHV_E_INVALID_VP_REGISTER";
    if (hr == (HRESULT)0xC0350008u) return "WHV_E_INVALID_INTERRUPT";
    if (hr == (HRESULT)0xC0350015u) return "WHV_E_INVALID_PENDING_INTERRUPTION";
    snprintf(buf, sizeof buf, "0x%08lX", (unsigned long)hr);
    return buf;
}

struct DecodedMemInsn {
    bool ok = false;
    unsigned size = 0;
    int reg = -1;
    enum Op : int {
        kUnsupported = 0,
        kMovLoad,
        kMovStore,
        kMovStoreImm,
        kAluToReg,
        kRmw,
        kTest,
        kXchg,
        kCmpxchg,
        kXadd,
    } op = kUnsupported;
    uint8_t alu = 0;          // 0 add,1 or,2 adc,3 sbb,4 and,5 sub,6 xor,7 cmp; 0x20 not, 0x21 neg, 0x30 inc, 0x31 dec
    bool signExtend = false;
    bool zeroExtend = false;
    bool rexW = false;
    bool isBitOp = false;
    int bitOp = 0;            // 0 bt, 1 bts, 2 btr, 3 btc
    bool immForm = false;
    uint64_t imm = 0;
    unsigned length = 0;
};

bool ParseModRmMem(const uint8_t* b, int n, int& pos, int& mod, int& reg, int& rm) {
    if (pos >= n) return false;
    uint8_t m = b[pos++];
    mod = (m >> 6) & 3;
    reg = (m >> 3) & 7;
    rm = m & 7;
    if (mod == 3) return true;
    if (rm == 4) {
        if (pos >= n) return false;
        uint8_t sib = b[pos++];
        int base = sib & 7;
        if (mod == 0 && base == 5) pos += 4;
    }
    if (mod == 0 && rm == 5) pos += 4;
    else if (mod == 1) pos += 1;
    else if (mod == 2) pos += 4;
    return pos <= n;
}

DecodedMemInsn DecodeMmio(const uint8_t* bytes, int n) {
    DecodedMemInsn d;
    int pos = 0;
    bool p66 = false;
    int rex = 0;
    for (; pos < n; ++pos) {
        uint8_t c = bytes[pos];
        if (c == 0x66) { p66 = true; continue; }
        if (c == 0x67) continue;
        if (c == 0xF0) continue;
        if (c == 0xF2 || c == 0xF3) return d;
        if (c == 0x26 || c == 0x2E || c == 0x36 || c == 0x3E || c == 0x64 || c == 0x65) continue;
        if (c >= 0x40 && c <= 0x4F) { rex = c; continue; }
        break;
    }
    if (pos >= n) return d;
    d.rexW = (rex & 8) != 0;
    unsigned opsize = d.rexW ? 8 : (p66 ? 2 : 4);
    uint8_t op = bytes[pos++];
    int mod = 0, reg = 0, rm = 0;
    auto parseModRm = [&]() -> bool {
        if (!ParseModRmMem(bytes, n, pos, mod, reg, rm)) return false;
        if (mod == 3) return false;
        if (rex & 4) reg |= 8;
        return true;
    };
    auto readImm = [&](unsigned count) -> uint64_t {
        uint64_t v = 0;
        for (unsigned i = 0; i < count && pos < n; ++i) v |= (uint64_t)bytes[pos++] << (8 * i);
        return v;
    };
    switch (op) {
        case 0x88: if (!parseModRm()) return d; d.size = 1; d.reg = reg; d.op = DecodedMemInsn::kMovStore; break;
        case 0x89: if (!parseModRm()) return d; d.size = opsize; d.reg = reg; d.op = DecodedMemInsn::kMovStore; break;
        case 0x8A: if (!parseModRm()) return d; d.size = 1; d.reg = reg; d.op = DecodedMemInsn::kMovLoad; break;
        case 0x8B: if (!parseModRm()) return d; d.size = opsize; d.reg = reg; d.op = DecodedMemInsn::kMovLoad; break;
        case 0xC6:
            if (!parseModRm()) return d;
            if ((reg & 7) != 0) return d;
            d.size = 1; d.reg = -1; d.op = DecodedMemInsn::kMovStoreImm; d.imm = readImm(1);
            break;
        case 0xC7: {
            if (!parseModRm()) return d;
            if ((reg & 7) != 0) return d;
            d.size = opsize; d.reg = -1; d.op = DecodedMemInsn::kMovStoreImm;
            uint64_t imm = readImm(opsize == 2 ? 2 : 4);
            if (opsize == 8 && (imm & 0x80000000ull)) imm |= 0xFFFFFFFF00000000ull;
            d.imm = imm;
            break;
        }
        case 0x0F: {
            if (pos >= n) return d;
            uint8_t op2 = bytes[pos++];
            if (op2 == 0xB6 || op2 == 0xB7 || op2 == 0xBE || op2 == 0xBF) {
                if (!parseModRm()) return d;
                d.op = DecodedMemInsn::kMovLoad;
                d.reg = reg;
                if (op2 == 0xB6) { d.size = 1; d.zeroExtend = true; }
                else if (op2 == 0xB7) { d.size = 2; d.zeroExtend = true; }
                else if (op2 == 0xBE) { d.size = 1; d.signExtend = true; }
                else { d.size = 2; d.signExtend = true; }
                break;
            }
            if (op2 == 0xAB || op2 == 0xB3 || op2 == 0xBB || op2 == 0xA3) {
                if (!parseModRm()) return d;
                d.size = opsize;
                d.reg = reg;
                d.isBitOp = true;
                d.bitOp = (op2 == 0xA3) ? 0 : (op2 == 0xAB ? 1 : (op2 == 0xB3 ? 2 : 3));
                d.op = (op2 == 0xA3) ? DecodedMemInsn::kTest : DecodedMemInsn::kRmw;
                break;
            }
            if (op2 == 0xBA) {
                if (!parseModRm()) return d;
                int sel = reg & 7;
                if (sel < 4 || pos >= n) return d;
                d.imm = bytes[pos++];
                d.size = opsize;
                d.reg = -1;
                d.immForm = true;
                d.isBitOp = true;
                d.bitOp = (sel == 4) ? 0 : (sel == 5 ? 1 : (sel == 6 ? 2 : 3));
                d.op = (sel == 4) ? DecodedMemInsn::kTest : DecodedMemInsn::kRmw;
                break;
            }
            if (op2 == 0xC0 || op2 == 0xC1) {
                if (!parseModRm()) return d;
                d.size = (op2 == 0xC0) ? 1 : opsize; d.reg = reg; d.op = DecodedMemInsn::kXadd;
                break;
            }
            if (op2 == 0xB0 || op2 == 0xB1) {
                if (!parseModRm()) return d;
                d.size = (op2 == 0xB0) ? 1 : opsize; d.reg = reg; d.op = DecodedMemInsn::kCmpxchg;
                break;
            }
            return d;
        }
        case 0x00: case 0x01: case 0x02: case 0x03:
        case 0x08: case 0x09: case 0x0A: case 0x0B:
        case 0x10: case 0x11: case 0x12: case 0x13:
        case 0x18: case 0x19: case 0x1A: case 0x1B:
        case 0x20: case 0x21: case 0x22: case 0x23:
        case 0x28: case 0x29: case 0x2A: case 0x2B:
        case 0x30: case 0x31: case 0x32: case 0x33:
        case 0x38: case 0x39: case 0x3A: case 0x3B: {
            if (!parseModRm()) return d;
            d.alu = (uint8_t)((op >> 3) & 7);
            d.size = (op & 1) ? opsize : 1;
            d.reg = reg;
            bool regDest = (op & 2) != 0;
            if (regDest) {
                if (d.alu == 7) d.op = DecodedMemInsn::kTest;
                else d.op = DecodedMemInsn::kAluToReg;
                d.reg = reg;
            } else {
                d.op = (d.alu == 7) ? DecodedMemInsn::kTest : DecodedMemInsn::kRmw;
                d.reg = reg;
            }
            break;
        }
        case 0x80: case 0x81: case 0x83: {
            if (!parseModRm()) return d;
            d.alu = (uint8_t)(reg & 7);
            d.size = (op == 0x80) ? 1 : opsize;
            d.reg = -1;
            d.immForm = true;
            d.op = (d.alu == 7) ? DecodedMemInsn::kTest : DecodedMemInsn::kRmw;
            unsigned ib = (op == 0x80) ? 1 : (op == 0x83 ? 1 : (opsize == 2 ? 2 : 4));
            uint64_t imm = readImm(ib);
            if (op == 0x83 && (imm & 0x80)) imm |= ~0xFFull;
            d.imm = imm;
            break;
        }
        case 0xF6: case 0xF7: {
            if (!parseModRm()) return d;
            int sel = reg & 7;
            d.size = (op == 0xF6) ? 1 : opsize;
            d.reg = -1;
            if (sel == 0 || sel == 1) {
                d.op = DecodedMemInsn::kTest;
                d.immForm = true;
                unsigned ib = d.size == 1 ? 1 : (d.size == 2 ? 2 : 4);
                d.imm = readImm(ib);
            } else if (sel == 2) {
                d.op = DecodedMemInsn::kRmw; d.alu = 0x20;
            } else if (sel == 3) {
                d.op = DecodedMemInsn::kRmw; d.alu = 0x21;
            } else {
                return d;
            }
            break;
        }
        case 0xFE: case 0xFF: {
            if (!parseModRm()) return d;
            int sel = reg & 7;
            if (sel != 0 && sel != 1) return d;
            d.size = (op == 0xFE) ? 1 : opsize;
            d.reg = -1;
            d.op = DecodedMemInsn::kRmw;
            d.alu = (sel == 0) ? 0x30 : 0x31;
            break;
        }
        case 0x86: case 0x87:
            if (!parseModRm()) return d;
            d.size = (op == 0x86) ? 1 : opsize; d.reg = reg; d.op = DecodedMemInsn::kXchg;
            break;
        case 0x84: case 0x85:
            if (!parseModRm()) return d;
            d.size = (op == 0x84) ? 1 : opsize; d.reg = reg; d.op = DecodedMemInsn::kTest;
            break;
        default:
            return d;
    }
    d.length = (unsigned)pos;
    d.ok = pos <= n;
    return d;
}

uint64_t MaskSize(uint64_t v, unsigned size) {
    switch (size) {
        case 1: return v & 0xFFull;
        case 2: return v & 0xFFFFull;
        case 4: return v & 0xFFFFFFFFull;
        default: return v;
    }
}

uint64_t AluCompute(uint8_t alu, uint64_t a, uint64_t b, unsigned size) {
    a = MaskSize(a, size);
    b = MaskSize(b, size);
    uint64_t r = 0;
    switch (alu) {
        case 0: case 2: r = a + b; break;
        case 1: r = a | b; break;
        case 3: case 5: case 7: r = a - b; break;
        case 4: r = a & b; break;
        case 6: r = a ^ b; break;
        case 0x20: r = ~a; break;
        case 0x21: r = (uint64_t)(-(int64_t)a); break;
        case 0x30: r = a + 1; break;
        case 0x31: r = a - 1; break;
        default: r = 0; break;
    }
    return MaskSize(r, size);
}

}  // namespace

Machine::Machine(Options opt) : opt_(std::move(opt)) {}

Machine::~Machine() { Cleanup(); }

void Machine::AttachMmioDevice(uint64_t base, uint64_t size, MmioDevice* dev) {
    bus_.Add(base, size, dev);
}

bool Machine::SetupAttachedDevices() {
    // Guest memory is already built; expose the checked view the device stack
    // uses for DMA and wire the virtio-mmio windows onto bus_ (one per occupied
    // slot: 0xFEB00000 + slot*0x1000, GSI 5 + slot).
    attachedRam_ = std::make_unique<RamGuestMemory>(ram_, ramSize_);
    AttachedDevices::Config cfg;
    cfg.block_mib = opt_.devicesBlockMiB;
    cfg.task_output = opt_.taskVsock;
    if (cfg.task_output) cfg.net = cfg.block = false;
    attached_ = std::make_unique<AttachedDevices>(*attachedRam_, cfg,
                                                  [this](uint32_t gsi, bool level) {
                                                      RaiseGsiFromDevice(gsi, level);
                                                  });
    const uint32_t added = attached_->AttachTo(bus_);
    if (added == 0) {
        LogError("devices: nothing attached");
        return false;
    }
    const AttachedStats st = attached_->Stats();
    LogInfo("devices: attached %u slot(s) block=%u vsock=%u net=%u block_bytes=%llu cmdline=[%s]",
            added, st.block ? 1u : 0u, st.vsock ? 1u : 0u, st.net ? 1u : 0u,
            static_cast<unsigned long long>(st.block_bytes),
            AttachedDevices::CmdlineArguments(cfg).c_str());
    return true;
}

void Machine::Cleanup() {
    stop_.store(true);
    if (part_) {
        for (uint32_t vp = 0; vp < vcpus_.size(); ++vp) {
            WHvCancelRunVirtualProcessor(part_, vp, 0);
        }
    }
    if (timerThread_.joinable()) timerThread_.join();
    if (stdinThread_.joinable()) {
        stdinStop_.store(true);
        // ReadFile may be waiting for the peer to close a console or a pipe. The UART
        // and its mutex must outlive the reader, including the check-to-read race.
        auto input = stdinThread_.native_handle();
        while (WaitForSingleObject(input, 5) == WAIT_TIMEOUT) CancelSynchronousIo(input);
        stdinThread_.join();
    }
    for (auto& v : vcpus_) {
        if (v.thread.joinable()) {
            {
                std::lock_guard<std::mutex> lk(v.mtx);
                v.kick = true;
                v.cv.notify_all();
            }
            if (part_) {
                for (uint32_t vp = 0; vp < vcpus_.size(); ++vp) WHvCancelRunVirtualProcessor(part_, vp, 0);
            }
            v.thread.join();
        }
    }
    if (part_) {
        for (uint32_t vp = 0; vp < vcpus_.size(); ++vp) {
            WHvDeleteVirtualProcessor(part_, vp);
        }
        WHvDeletePartition(part_);
        part_ = nullptr;
    }
    // Devices reference ram_ through attachedRam_; tear them down first.
    attached_.reset();
    attachedRam_.reset();
    if (ram_) {
        VirtualFree(ram_, 0, MEM_RELEASE);
        ram_ = nullptr;
    }
}

bool Machine::CreatePartition() {
    HRESULT hr = WHvCreatePartition(&part_);
    if (FAILED(hr)) {
        LogError("WHvCreatePartition failed: %s", HrName(hr));
        return false;
    }
    UINT32 written = 0;
    WHV_CAPABILITY cap{};
    hr = WHvGetCapability(WHvCapabilityCodeProcessorFeatures, &cap, sizeof(WHV_PROCESSOR_FEATURES), &written);
    if (FAILED(hr)) {
        LogError("WHvGetCapability(ProcessorFeatures) failed: %s", HrName(hr));
        return false;
    }
    WHV_PARTITION_PROPERTY prop{};
    prop.ProcessorFeatures = cap.ProcessorFeatures;
    hr = WHvSetPartitionProperty(part_, WHvPartitionPropertyCodeProcessorFeatures, &prop, sizeof(prop));
    if (FAILED(hr)) {
        LogError("set ProcessorFeatures failed: %s", HrName(hr));
        return false;
    }
    {
        memset(&cap, 0, sizeof(cap));
        if (SUCCEEDED(WHvGetCapability(WHvCapabilityCodeProcessorXsaveFeatures, &cap, sizeof(WHV_PROCESSOR_XSAVE_FEATURES), &written))) {
            memset(&prop, 0, sizeof(prop));
            prop.ProcessorXsaveFeatures = cap.ProcessorXsaveFeatures;
            hr = WHvSetPartitionProperty(part_, WHvPartitionPropertyCodeProcessorXsaveFeatures, &prop, sizeof(prop));
            if (FAILED(hr)) LogInfo("ProcessorXsaveFeatures not accepted: %s", HrName(hr));
        }
    }
    {
        memset(&prop, 0, sizeof(prop));
        prop.ProcessorCount = opt_.cpus;
        hr = WHvSetPartitionProperty(part_, WHvPartitionPropertyCodeProcessorCount, &prop, sizeof(prop));
        if (FAILED(hr)) {
            LogError("set ProcessorCount(%u) failed: %s", opt_.cpus, HrName(hr));
            return false;
        }
    }
    {
        memset(&prop, 0, sizeof(prop));
        prop.LocalApicEmulationMode = WHvX64LocalApicEmulationModeNone;
        hr = WHvSetPartitionProperty(part_, WHvPartitionPropertyCodeLocalApicEmulationMode, &prop, sizeof(prop));
        if (FAILED(hr)) LogInfo("LocalApicEmulationMode(None) not accepted: %s", HrName(hr));
    }
    {
        WHV_EXTENDED_VM_EXITS exits{};
        exits.X64CpuidExit = 1;
        exits.X64MsrExit = 1;
        exits.GpaAccessFaultExit = 1;
        memset(&prop, 0, sizeof(prop));
        prop.ExtendedVmExits = exits;
        hr = WHvSetPartitionProperty(part_, WHvPartitionPropertyCodeExtendedVmExits, &prop, sizeof(prop));
        if (FAILED(hr)) {
            LogError("set ExtendedVmExits failed: %s", HrName(hr));
            return false;
        }
    }
    {
        UINT32 leaves[] = {1, 0xB, 0x15, 0x16, 0x1F, 0x40000000};
        hr = WHvSetPartitionProperty(part_, WHvPartitionPropertyCodeCpuidExitList, (const WHV_PARTITION_PROPERTY*)leaves, sizeof(leaves));
        if (FAILED(hr)) {
            LogInfo("CpuidExitList not accepted: %s", HrName(hr));
        }
    }
    hr = WHvSetupPartition(part_);
    if (FAILED(hr)) {
        LogError("WHvSetupPartition failed: %s", HrName(hr));
        return false;
    }
    hr = WHvMapGpaRange(part_, ram_, 0, ramSize_,
                        WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagWrite | WHvMapGpaRangeFlagExecute);
    if (FAILED(hr)) {
        LogError("WHvMapGpaRange(%zu MiB) failed: %s", ramSize_ >> 20, HrName(hr));
        return false;
    }
    // Populate the EPT for the whole RAM block. With GpaAccessFaultExit set,
    // WHP exits on the first access to an unpopulated page; pre-populating
    // avoids per-page exits during boot. Fall back to lazy populate on failure.
    {
        uint64_t t0 = NowNs();
        WHV_MEMORY_RANGE_ENTRY range{0, ramSize_};
        const int accessTypes[] = {WHvMemoryAccessRead, WHvMemoryAccessWrite, WHvMemoryAccessExecute};
        bool allOk = true;
        for (int at : accessTypes) {
            WHV_ADVISE_GPA_RANGE_POPULATE pop{};
            pop.Flags.Prefetch = 1;
            pop.AccessType = (WHV_MEMORY_ACCESS_TYPE)at;
            hr = WHvAdviseGpaRange(part_, &range, 1, WHvAdviseGpaRangeCodePopulate, &pop, sizeof(pop));
            if (FAILED(hr)) { allOk = false; break; }
        }
        LogInfo("EPT populate (%zu MiB): %s in %.1f ms", ramSize_ >> 20, allOk ? "ok" : HrName(hr),
                (NowNs() - t0) / 1.0e6);
    }
    return true;
}

bool Machine::CreateVcpus() {
    apic_.assign(opt_.cpus, ApicState{});
    for (uint32_t i = 0; i < opt_.cpus; ++i) apic_[i].id = i;
    vcpus_.resize(opt_.cpus);
    for (uint32_t vp = 0; vp < opt_.cpus; ++vp) {
        vcpus_[vp].index = vp;
        HRESULT hr = WHvCreateVirtualProcessor(part_, vp, 0);
        if (FAILED(hr)) {
            LogError("WHvCreateVirtualProcessor(%u) failed: %s", vp, HrName(hr));
            return false;
        }
        apic_[vp].wait_for_sipi = (vp != 0);
    }
    ResetVcpuRegisters32(0, layout_.kernelEntry, layout_.bootParams);
    return true;
}

void Machine::SetRip(uint32_t vp, uint64_t rip) {
    WHV_REGISTER_NAME n = WHvX64RegisterRip;
    WHV_REGISTER_VALUE v{};
    v.Reg64 = rip;
    HRESULT hr = WHvSetVirtualProcessorRegisters(part_, vp, &n, 1, &v);
    if (FAILED(hr)) LogDebug("SetRip(vp%u, 0x%llx) failed: %s", vp, (unsigned long long)rip, HrName(hr));
}

uint64_t Machine::GetGpr(uint32_t vp, int reg) {
    WHV_REGISTER_NAME n = (WHV_REGISTER_NAME)(reg & 15);
    WHV_REGISTER_VALUE v{};
    if (FAILED(WHvGetVirtualProcessorRegisters(part_, vp, &n, 1, &v))) return 0;
    return v.Reg64;
}

void Machine::SetGpr(uint32_t vp, int reg, uint64_t value) {
    WHV_REGISTER_NAME n = (WHV_REGISTER_NAME)(reg & 15);
    WHV_REGISTER_VALUE v{};
    v.Reg64 = value;
    WHvSetVirtualProcessorRegisters(part_, vp, &n, 1, &v);
}

void Machine::ResetVcpuRegisters32(uint32_t vp, uint64_t rip, uint64_t rsi) {
    WHV_REGISTER_NAME names[] = {
        WHvX64RegisterRip, WHvX64RegisterRsp, WHvX64RegisterRflags,
        WHvX64RegisterRax, WHvX64RegisterRbx, WHvX64RegisterRcx, WHvX64RegisterRdx,
        WHvX64RegisterRbp, WHvX64RegisterRsi, WHvX64RegisterRdi,
        WHvX64RegisterR8, WHvX64RegisterR9, WHvX64RegisterR10, WHvX64RegisterR11,
        WHvX64RegisterR12, WHvX64RegisterR13, WHvX64RegisterR14, WHvX64RegisterR15,
        WHvX64RegisterCs, WHvX64RegisterDs, WHvX64RegisterEs, WHvX64RegisterSs,
        WHvX64RegisterFs, WHvX64RegisterGs,
        WHvX64RegisterCr0, WHvX64RegisterCr4, WHvX64RegisterEfer,
        WHvX64RegisterGdtr, WHvX64RegisterIdtr,
    };
    const int N = (int)(sizeof(names) / sizeof(names[0]));
    WHV_REGISTER_VALUE values[N]{};
    values[0].Reg64 = rip;
    values[1].Reg64 = 0x90000;
    values[2].Reg64 = 2;
    values[8].Reg64 = rsi;  // Rsi = boot_params for the 32-bit entry
    auto seg = [](WHV_REGISTER_VALUE& v, uint16_t sel, uint16_t attr, uint32_t limit, uint64_t base) {
        v.Segment.Base = base;
        v.Segment.Limit = limit;
        v.Segment.Selector = sel;
        v.Segment.Attributes = attr;
    };
    seg(values[18], 0x10, 0xC09B, 0xFFFFFFFF, 0);  // 32-bit flat code
    for (int i = 19; i <= 23; ++i) seg(values[i], 0x18, 0xC093, 0xFFFFFFFF, 0);  // flat data
    values[24].Reg64 = 0x11;  // CR0.PE | ET
    values[25].Reg64 = 0;
    values[26].Reg64 = 0;
    values[27].Table = WHV_X64_TABLE_REGISTER{};
    values[28].Table = WHV_X64_TABLE_REGISTER{};
    HRESULT hr = WHvSetVirtualProcessorRegisters(part_, vp, names, N, values);
    if (FAILED(hr)) LogError("set BSP registers failed: %s", HrName(hr));
}

void Machine::StartApFromSipi(uint32_t vp, uint32_t vector) {
    uint64_t base = (uint64_t)(vector & 0xFF) << 12;
    WHV_REGISTER_NAME names[] = {
        WHvX64RegisterRip, WHvX64RegisterRsp, WHvX64RegisterRflags,
        WHvX64RegisterRax, WHvX64RegisterRbx, WHvX64RegisterRcx, WHvX64RegisterRdx,
        WHvX64RegisterRbp, WHvX64RegisterRsi, WHvX64RegisterRdi,
        WHvX64RegisterR8, WHvX64RegisterR9, WHvX64RegisterR10, WHvX64RegisterR11,
        WHvX64RegisterR12, WHvX64RegisterR13, WHvX64RegisterR14, WHvX64RegisterR15,
        WHvX64RegisterCs, WHvX64RegisterDs, WHvX64RegisterEs, WHvX64RegisterSs,
        WHvX64RegisterFs, WHvX64RegisterGs,
        WHvX64RegisterCr0, WHvX64RegisterCr4, WHvX64RegisterEfer,
        WHvX64RegisterGdtr, WHvX64RegisterIdtr,
    };
    const int N = (int)(sizeof(names) / sizeof(names[0]));
    WHV_REGISTER_VALUE values[N]{};
    values[0].Reg64 = 0;
    values[1].Reg64 = 0;
    values[2].Reg64 = 2;
    auto seg = [](WHV_REGISTER_VALUE& v, uint16_t sel, uint16_t attr, uint32_t limit, uint64_t baseAddr) {
        v.Segment.Base = baseAddr;
        v.Segment.Limit = limit;
        v.Segment.Selector = sel;
        v.Segment.Attributes = attr;
    };
    // Real-mode style 16-bit code segment at vector << 12.
    seg(values[18], (uint16_t)((vector & 0xFF) << 8), 0x9B, 0xFFFF, base);
    for (int i = 19; i <= 23; ++i) seg(values[i], 0, 0x93, 0xFFFF, 0);
    values[24].Reg64 = 0x60000010ull;  // CR0: real mode, CD/NW/ET set
    values[25].Reg64 = 0;
    values[26].Reg64 = 0;
    values[27].Table = WHV_X64_TABLE_REGISTER{};
    values[28].Table = WHV_X64_TABLE_REGISTER{};
    HRESULT hr = WHvSetVirtualProcessorRegisters(part_, vp, names, N, values);
    if (FAILED(hr)) LogError("AP%u SIPI register setup failed: %s", vp, HrName(hr));
    else LogInfo("AP%u started at SIPI vector 0x%02x (base 0x%llx)", vp, vector & 0xFF, (unsigned long long)base);
}

void Machine::KickVcpu(uint32_t vp) {
    if (vp >= vcpus_.size()) return;
    Vcpu& v = vcpus_[vp];
    {
        std::lock_guard<std::mutex> lk(v.mtx);
        v.kick = true;
    }
    v.cv.notify_all();
    if (part_) WHvCancelRunVirtualProcessor(part_, vp, 0);
}

void Machine::RequestShutdown(int code, const char* reason) {
    bool expected = false;
    if (shutdownDecided_.compare_exchange_strong(expected, true)) {
        exitCode_ = code;
        shutdownReason_ = reason ? reason : "";
        if (code == kExitTimeout) {
            LogError("timeout after %llu ms (%s)", (unsigned long long)opt_.timeoutMs, shutdownReason_.c_str());
        } else if (code == kExitGuestShutdown) {
            LogInfo("guest shutdown: %s", shutdownReason_.c_str());
        } else {
            LogError("shutdown: code=%d reason=%s", code, shutdownReason_.c_str());
        }
    }
    stop_.store(true, std::memory_order_release);
    for (uint32_t vp = 0; vp < vcpus_.size(); ++vp) {
        Vcpu& v = vcpus_[vp];
        {
            std::lock_guard<std::mutex> lk(v.mtx);
            v.kick = true;
        }
        v.cv.notify_all();
        if (part_) WHvCancelRunVirtualProcessor(part_, vp, 0);
    }
    doneCv_.notify_all();
}

int Machine::Run() {
    if (!LoadKernelImage()) return kExitUsage;
    if (!BuildGuestMemory()) return kExitUsage;

    // Wire up device callbacks before the vCPUs start.
    uart_.Reset();
    uart_.tx = [this](uint8_t c) {
        auto* serial = opt_.taskVsock ? stderr : stdout;
        fputc(c, serial);
        if (c == '\n') fflush(serial);
    };
    uart_.irq = [this](bool level) {
        RaiseIsaIrq(kIsaSerialIrq, level);
    };
    cmos_ = CmosRtc{};
    pit_.Reset();
    pic_ = Pic8259{};
    ioapic_ = IoApic{};

    if (opt_.devices) {
        if (!SetupAttachedDevices()) return kExitHostError;
    }

    if (!CreatePartition()) return kExitHostError;
    if (!CreateVcpus()) return kExitHostError;

    startNs_ = NowNs();
    stop_.store(false);
    timerThread_ = std::thread([this] { TimerThreadMain(); });
    if (opt_.stdinSerial) stdinThread_ = std::thread([this] { StdinThreadMain(); });

    for (uint32_t vp = 0; vp < opt_.cpus; ++vp) {
        vcpus_[vp].thread = std::thread([this, vp] { VcpuThread(vp); });
    }

    {
        std::unique_lock<std::mutex> lk(doneMutex_);
        doneCv_.wait(lk, [&] { return stop_.load(); });
    }
    stop_.store(true);

    // Release parked AP threads.
    for (uint32_t vp = 0; vp < opt_.cpus; ++vp) {
        Vcpu& v = vcpus_[vp];
        {
            std::lock_guard<std::mutex> lk(v.mtx);
            v.kick = true;
        }
        v.cv.notify_all();
        WHvCancelRunVirtualProcessor(part_, vp, 0);
    }
    for (auto& v : vcpus_) {
        if (v.thread.joinable()) v.thread.join();
    }
    stop_.store(true);
    doneCv_.notify_all();
    if (timerThread_.joinable()) timerThread_.join();

    fflush(stdout);
    LogInfo("stopped: exit=%d reason=%s exits=%llu io=%llu mmio=%llu cancels=%llu",
            exitCode_, shutdownReason_.c_str(), (unsigned long long)exitCount_.load(),
            (unsigned long long)ioCount_.load(), (unsigned long long)mmioCount_.load(),
            (unsigned long long)cancelCount_.load());
    if (attached_) LogInfo("devices: %s", attached_->StatsLine().c_str());
    return exitCode_;
}

void Machine::StdinThreadMain() {
    HANDLE h = GetStdHandle(STD_INPUT_HANDLE);
    if (!h || h == INVALID_HANDLE_VALUE) return;
    uint8_t buf[256];
    while (!stdinStop_.load() && !stop_.load()) {
        DWORD got = 0;
        if (!ReadFile(h, buf, sizeof(buf), &got, nullptr) || got == 0) break;
        // Apply backpressure to the input pipe instead of dropping bytes in long binary frames.
        for (DWORD offset = 0; offset < got && !stdinStop_.load() && !stop_.load();) {
            size_t n = 0;
            {
                std::lock_guard<std::recursive_mutex> lock(devMutex_);
                n = (std::min)(size_t(got - offset), size_t(4096) - uart_.rx.size());
                if (n != 0) uart_.PushRx(buf + offset, n);
            }
            if (n == 0) Sleep(1);
            else { offset += static_cast<DWORD>(n); KickVcpu(0); }
        }
    }
}

bool Machine::FetchInstructionBytes(uint32_t vp, uint64_t rip, uint8_t* out, int& count) {
    count = 0;
    WHV_TRANSLATE_GVA_RESULT res{};
    WHV_GUEST_PHYSICAL_ADDRESS gpa = 0;
    HRESULT hr = WHvTranslateGva(part_, vp, rip, WHvTranslateGvaFlagValidateExecute, &res, &gpa);
    if (FAILED(hr) || res.ResultCode != WHvTranslateGvaResultSuccess) return false;
    if (gpa >= ramSize_) return false;
    size_t avail = std::min<size_t>(15, ramSize_ - (size_t)gpa);
    memcpy(out, ram_ + gpa, avail);
    count = (int)avail;
    return true;
}

void Machine::GuestWrite(uint64_t gpa, const void* src, size_t len) {
    if (gpa + len > ramSize_) return;
    memcpy(ram_ + gpa, src, len);
}

void Machine::GuestRead(uint64_t gpa, void* dst, size_t len) {
    if (gpa + len > ramSize_) return;
    memcpy(dst, ram_ + gpa, len);
}

uint32_t Machine::ReadPort(uint16_t port, unsigned width) {
    std::lock_guard<std::recursive_mutex> lock(devMutex_);
    if (port >= kCom1Base && port < kCom1Base + 8) return (uint8_t)uart_.Read(port, width);
    if (port >= 0x40 && port <= 0x43) return (uint8_t)pit_.Read(port, width);
    if (port == 0x61) {
        uint8_t v = (uint8_t)((pit_.port61 & 0x03) | 0x10);
        if (pit_.Channel2Out(NowNs())) v |= 0x20;
        return v;
    }
    if (port == 0x70 || port == 0x71) return cmos_.Read(port, width);
    if (port == 0x20) return pic_.ReadCommand();
    if (port == 0x21) return pic_.mask;
    if (port == 0xA0 || port == 0xA1) return 0xFF;
    if (port == 0x64) return 0x14;
    if (port == 0x80) return 0;
    if (port >= 0x608 && port <= 0x60B) {
        uint64_t now = NowNs();
        uint64_t dt = now > startNs_ ? now - startNs_ : 0;
        uint64_t ticks = dt / 1000000000ull * 3579545ull + (dt % 1000000000ull * 3579545ull) / 1000000000ull;
        uint32_t mask = width == 1 ? 0xFF : width == 2 ? 0xFFFF : 0xFFFFFF;
        return ((uint32_t(ticks) & 0xFFFFFF) >> ((port - 0x608) * 8)) & mask;
    }
    if (port == 0xCF8 || port == 0xCFC || port == 0xCFD || port == 0xCFE || port == 0xCFF) return 0xFF;
    if (port == 0x60) return 0;
    return 0xFF;
}

void Machine::WritePort(uint16_t port, unsigned width, uint32_t value) {
    // ACPI PM1a control (sleep) and reset paths.
    if (port == 0x604 || port == 0x605) {
        if ((port == 0x604 && width >= 2 && (value & 0x2000)) ||
            (port == 0x605 && width == 1 && (value & 0x20))) {
            // SLP_EN set in PM1a_CNT -> ACPI S5 sleep.
            RequestShutdown(kExitGuestShutdown, "acpi-s5");
            return;
        }
    }
    if (port == 0xCF9) {
        if (value & 0x04) {
            RequestShutdown(kExitGuestShutdown, "reset-cf9");
            return;
        }
    }
    if (port == 0x501) {
        uint32_t v = value & 0xFF;
        if (v == 0) {
            RequestShutdown(kExitGuestShutdown, "debug-exit-0");
        } else {
            char buf[32];
            snprintf(buf, sizeof buf, "debug-exit-%u", v);
            RequestShutdown(64 + (int)(v & 0x3F), buf);
        }
        return;
    }
    if (port >= kCom1Base && port < kCom1Base + 8) {
        std::lock_guard<std::recursive_mutex> lock(devMutex_);
        uart_.Write(port, width, value);
        return;
    }
    if (port >= 0x40 && port <= 0x43) {
        std::lock_guard<std::recursive_mutex> lock(devMutex_);
        pit_.Write(port, width, value);
        return;
    }
    if (port == 0x61) {
        std::lock_guard<std::recursive_mutex> lock(devMutex_);
        pit_.port61 = (uint8_t)(value & 0x0F);
        return;
    }
    if (port == 0x70 || port == 0x71) {
        std::lock_guard<std::recursive_mutex> lock(devMutex_);
        cmos_.Write(port, width, value);
        return;
    }
    if (port == 0x20) {
        std::lock_guard<std::recursive_mutex> lock(devMutex_);
        pic_.WriteCommand((uint8_t)value);
        return;
    }
    if (port == 0x21) {
        std::lock_guard<std::recursive_mutex> lock(devMutex_);
        pic_.WriteData((uint8_t)value);
        return;
    }
    if (port == 0xA0 || port == 0xA1) return;
    if (port == 0x80) return;
    if (port == 0xCF8) {
        pciConfigAddr_ = value;
        return;
    }
    if (port == 0xCFC) return;
    LogTrace("port write 0x%04x width %u value 0x%x", port, width, value);
}

void Machine::HandleIoPort(uint32_t vp, const WHV_X64_IO_PORT_ACCESS_CONTEXT& io, uint32_t instLen, uint64_t rip) {
    unsigned width = io.AccessInfo.AccessSize;
    if (width != 1 && width != 2 && width != 4) width = 1;
    bool isWrite = io.AccessInfo.IsWrite != 0;
    ioCount_.fetch_add(1, std::memory_order_relaxed);

    if (io.AccessInfo.StringOp) {
        // String I/O (INS/OUTS); support REP prefix byte transfers.
        uint64_t count = io.AccessInfo.RepPrefix ? (io.Rcx & 0xFFFFFFFFull) : 1;
        uint64_t addr = isWrite ? io.Rsi : io.Rdi;
        uint64_t rax = io.Rax;
        // Read DF flag.
        WHV_REGISTER_VALUE rf{};
        WHV_REGISTER_NAME rfn = WHvX64RegisterRflags;
        bool df = false;
        if (SUCCEEDED(WHvGetVirtualProcessorRegisters(part_, vp, &rfn, 1, &rf))) df = (rf.Reg64 & 0x400) != 0;
        for (uint64_t i = 0; i < count && i < 65536; ++i) {
            if (isWrite) {
                uint64_t b = (addr < ramSize_) ? ram_[addr] : 0;
                WritePort(io.PortNumber, 1, (uint32_t)b);
                addr += df ? (uint64_t)-(int64_t)1 : 1;
            } else {
                uint8_t b = (uint8_t)ReadPort(io.PortNumber, 1);
                if (addr < ramSize_) ram_[addr] = b;
                addr += df ? (uint64_t)-(int64_t)1 : 1;
            }
        }
        WHV_REGISTER_NAME regs[3] = {WHvX64RegisterRcx, WHvX64RegisterRsi, WHvX64RegisterRdi};
        WHV_REGISTER_VALUE vals[3]{};
        vals[0].Reg64 = 0;  // RCX = 0
        vals[1].Reg64 = isWrite ? addr : io.Rsi;
        vals[2].Reg64 = isWrite ? io.Rdi : addr;
        (void)rax;
        WHvSetVirtualProcessorRegisters(part_, vp, regs, 3, vals);
        SetRip(vp, rip + (instLen ? instLen : 1));
        return;
    }

    if (isWrite) {
        WritePort(io.PortNumber, width, (uint32_t)io.Rax);
    } else {
        uint32_t val = ReadPort(io.PortNumber, width);
        uint64_t rax = io.Rax;
        switch (width) {
            case 1: rax = (rax & ~0xFFull) | val; break;
            case 2: rax = (rax & ~0xFFFFull) | val; break;
            case 4: rax = val; break;
            default: break;
        }
        WHV_REGISTER_NAME rn = WHvX64RegisterRax;
        WHV_REGISTER_VALUE rv{};
        rv.Reg64 = rax;
        WHvSetVirtualProcessorRegisters(part_, vp, &rn, 1, &rv);
    }
    SetRip(vp, rip + (instLen ? instLen : 1));
}

void Machine::HandleCpuid(uint32_t vp, WHV_RUN_VP_EXIT_CONTEXT& ex) {
    auto& c = ex.CpuidAccess;
    uint64_t leaf = c.Rax & 0xFFFFFFFFull;
    uint64_t subleaf = c.Rcx & 0xFFFFFFFFull;
    uint64_t rax = c.DefaultResultRax;
    uint64_t rbx = c.DefaultResultRbx;
    uint64_t rcx = c.DefaultResultRcx;
    uint64_t rdx = c.DefaultResultRdx;
    uint32_t apicId = apic_[vp].id;
    if (leaf == 1) {
        // Native CPU view: hide the hypervisor bit, x2APIC and TSC-deadline timer.
        rcx &= ~((1ull << 31) | (1ull << 21) | (1ull << 24));
        rbx = (rbx & 0x00FFFFFFull) | ((uint64_t)apicId << 24);
    } else if (leaf == 0x15 && tscKHz_) {
        // Use the same crystal as the emulated LAPIC, keeping kHz precision.
        rax = kApicClockHz / 1000;
        rbx = tscKHz_;
        rcx = kApicClockHz;
        rdx = 0;
    } else if (leaf == 0x16 && tscKHz_) {
        rax = rbx = (tscKHz_ + 500) / 1000;
        rcx = kApicClockHz / 1000000;
        rdx = 0;
    } else if (leaf == 0xB || leaf == 0x1F) {
        if (subleaf == 0) {
            rax = 1;  // shift: 2 logical processors per package at this level
            rbx = opt_.cpus;
            rcx = 0x100;  // SMT level
            rdx = apicId;
        } else if (subleaf == 1) {
            rax = 0;
            rbx = 0;
            rcx = 0x200;  // core level, end of topology
            rdx = apicId;
        } else {
            rax = rbx = rcx = rdx = 0;
        }
    } else if (leaf == 0x40000000) {
        rax = rbx = rcx = rdx = 0;
    }
    WHV_REGISTER_NAME names[] = {WHvX64RegisterRax, WHvX64RegisterRbx, WHvX64RegisterRcx, WHvX64RegisterRdx};
    WHV_REGISTER_VALUE vals[4]{};
    vals[0].Reg64 = rax;
    vals[1].Reg64 = rbx;
    vals[2].Reg64 = rcx;
    vals[3].Reg64 = rdx;
    HRESULT hr = WHvSetVirtualProcessorRegisters(part_, vp, names, 4, vals);
    if (FAILED(hr)) LogDebug("cpuid leaf 0x%llx register update failed: %s", (unsigned long long)leaf, HrName(hr));
    SetRip(vp, ex.VpContext.Rip + (ex.VpContext.InstructionLength ? ex.VpContext.InstructionLength : 2));
    LogTrace("cpuid leaf=0x%llx sub=0x%llx -> eax=0x%x ebx=0x%x ecx=0x%x edx=0x%x",
             (unsigned long long)leaf, (unsigned long long)subleaf, (unsigned)(rax & 0xFFFFFFFF),
             (unsigned)(rbx & 0xFFFFFFFF), (unsigned)(rcx & 0xFFFFFFFF), (unsigned)(rdx & 0xFFFFFFFF));
}

void Machine::HandleMsr(uint32_t vp, WHV_RUN_VP_EXIT_CONTEXT& ex) {
    auto& m = ex.MsrAccess;
    bool isWrite = m.AccessInfo.IsWrite != 0;
    uint32_t msr = m.MsrNumber;
    uint64_t value = ((uint64_t)m.Rdx << 32) | (m.Rax & 0xFFFFFFFFull);
    bool handled = true;
    switch (msr) {
        case 0x1B:  // IA32_APIC_BASE
            if (isWrite) {
                apicBaseMsr_ = value & ~(1ull << 10);  // keep xAPIC/disabled bits; ignore x2APIC enable
            } else {
                value = apicBaseMsr_ | (vp == 0 ? 0x100ull : 0ull);
            }
            break;
        case 0x10:  // TSC
        case 0xC0000080:
        case 0x174: case 0x175: case 0x176:
            handled = false;
            break;
        default:
            handled = false;
            break;
    }
    if (!handled) {
        LogDebug("msr %s 0x%08x value=0x%llx (unhandled)", isWrite ? "write" : "read", msr, (unsigned long long)value);
        if (!isWrite) value = 0;
    } else if (!isWrite) {
        LogTrace("msr read 0x%08x -> 0x%llx", msr, (unsigned long long)value);
    }
    if (!isWrite) {
        WHV_REGISTER_NAME names[] = {WHvX64RegisterRax, WHvX64RegisterRdx};
        WHV_REGISTER_VALUE vals[2]{};
        vals[0].Reg64 = value & 0xFFFFFFFFull;
        vals[1].Reg64 = value >> 32;
        WHvSetVirtualProcessorRegisters(part_, vp, names, 2, vals);
    }
    SetRip(vp, ex.VpContext.Rip + (ex.VpContext.InstructionLength ? ex.VpContext.InstructionLength : 2));
}

bool Machine::MmioRead(uint32_t vp, uint64_t gpa, unsigned size, uint64_t& value) {
    if (gpa >= kApicPageGpa && gpa + size <= kApicPageGpa + 0x1000) {
        std::lock_guard<std::recursive_mutex> lock(devMutex_);
        ApicRead(vp, (uint32_t)(gpa - kApicPageGpa), size, value);
        return true;
    }
    if (gpa >= kIoApicPageGpa && gpa + size <= kIoApicPageGpa + 0x1000) {
        std::lock_guard<std::recursive_mutex> lock(devMutex_);
        IoApicRead((uint32_t)(gpa - kIoApicPageGpa), size, value);
        return true;
    }
    if (bus_.Empty()) return false;
    // Slots attached through AttachMmioDevice (e.g. --devices) share devMutex_
    // with the timer thread's pump and are not thread-safe on their own.
    std::lock_guard<std::recursive_mutex> lock(devMutex_);
    return bus_.Read(gpa, size, value);
}

bool Machine::MmioWrite(uint32_t vp, uint64_t gpa, unsigned size, uint64_t value) {
    if (gpa >= kApicPageGpa && gpa + size <= kApicPageGpa + 0x1000) {
        std::lock_guard<std::recursive_mutex> lock(devMutex_);
        ApicWrite(vp, (uint32_t)(gpa - kApicPageGpa), size, value);
        return true;
    }
    if (gpa >= kIoApicPageGpa && gpa + size <= kIoApicPageGpa + 0x1000) {
        std::lock_guard<std::recursive_mutex> lock(devMutex_);
        IoApicWrite((uint32_t)(gpa - kIoApicPageGpa), size, (uint32_t)value);
        return true;
    }
    if (bus_.Empty()) return false;
    std::lock_guard<std::recursive_mutex> lock(devMutex_);
    return bus_.Write(gpa, size, value);
}

void Machine::ExecuteMmio(uint32_t vp, WHV_RUN_VP_EXIT_CONTEXT& ex) {
    const auto& ma = ex.MemoryAccess;
    uint64_t gpa = ma.Gpa;
    uint8_t bytes[16]{};
    int n = ma.InstructionByteCount;
    if (n > 16) n = 16;
    if (n > 0) memcpy(bytes, ma.InstructionBytes, (size_t)n);
    if (n == 0) {
        if (!FetchInstructionBytes(vp, ex.VpContext.Rip, bytes, n) || n == 0) {
            LogError("MMIO exit without instruction bytes at rip=0x%llx gpa=0x%llx", (unsigned long long)ex.VpContext.Rip,
                     (unsigned long long)gpa);
            RequestShutdown(kExitGuestFault, "mmio undecodable");
            return;
        }
    }
    DecodedMemInsn d = DecodeMmio(bytes, n);
    if (!d.ok) {
        char hex[64] = {0};
        int off = 0;
        for (int i = 0; i < n && i < 8 && off < (int)sizeof(hex) - 4; ++i) {
            off += snprintf(hex + off, sizeof(hex) - (size_t)off, "%02x ", bytes[i]);
        }
        LogError("unhandled MMIO insn at rip=0x%llx gpa=0x%llx bytes=[%s]", (unsigned long long)ex.VpContext.Rip,
                 (unsigned long long)gpa, hex);
        RequestShutdown(kExitGuestFault, "unhandled mmio insn");
        return;
    }
    auto doRead = [&](uint64_t addr, unsigned sz, uint64_t& v) -> bool {
        if (sz == 8) {
            uint64_t lo = 0, hi = 0;
            if (!MmioRead(vp, addr, 4, lo) || !MmioRead(vp, addr + 4, 4, hi)) return false;
            v = lo | (hi << 32);
            return true;
        }
        return MmioRead(vp, addr, sz, v);
    };
    auto doWrite = [&](uint64_t addr, unsigned sz, uint64_t v) -> bool {
        if (sz == 8) {
            return MmioWrite(vp, addr, 4, v & 0xFFFFFFFFull) && MmioWrite(vp, addr + 4, 4, v >> 32);
        }
        return MmioWrite(vp, addr, sz, v);
    };
    unsigned size = d.size;
    uint64_t mask = size >= 8 ? ~0ull : ((1ull << (size * 8)) - 1);
    auto writeRegSized = [&](int reg, uint64_t val) {
        if (reg < 0) return;
        uint64_t cur = GetGpr(vp, reg);
        switch (size) {
            case 1: SetGpr(vp, reg, (cur & ~0xFFull) | (val & 0xFFull)); break;
            case 2: SetGpr(vp, reg, (cur & ~0xFFFFull) | (val & 0xFFFFull)); break;
            case 4: SetGpr(vp, reg, val & 0xFFFFFFFFull); break;
            default: SetGpr(vp, reg, val); break;
        }
    };
    const bool memWrite = (d.op == DecodedMemInsn::kMovStore || d.op == DecodedMemInsn::kMovStoreImm ||
                           d.op == DecodedMemInsn::kRmw || d.op == DecodedMemInsn::kXchg ||
                           d.op == DecodedMemInsn::kCmpxchg || d.op == DecodedMemInsn::kXadd);

    uint64_t old = 0;
    bool needsRead = d.op != DecodedMemInsn::kMovStore && d.op != DecodedMemInsn::kMovStoreImm;
    if (needsRead) {
        if (!doRead(gpa, size, old)) {
            LogError("MMIO read at gpa=0x%llx size=%u not handled (rip=0x%llx)", (unsigned long long)gpa, size,
                     (unsigned long long)ex.VpContext.Rip);
            RequestShutdown(kExitGuestFault, "unhandled mmio read");
            return;
        }
    }
    uint64_t result = 0;
    bool writeBack = false;
    switch (d.op) {
        case DecodedMemInsn::kMovLoad: {
            uint64_t v = old & mask;
            if (d.zeroExtend) {
                result = v;
            } else if (d.signExtend) {
                int64_t sv;
                if (size == 1) sv = (int8_t)v;
                else sv = (int16_t)v;
                result = d.rexW ? (uint64_t)sv : (uint64_t)(uint32_t)(int32_t)sv;
            } else {
                result = v;
            }
            if (d.zeroExtend || d.signExtend) {
                if (!d.rexW && size < 4) result &= 0xFFFFFFFFull;
                SetGpr(vp, d.reg, result);
            } else {
                writeRegSized(d.reg, v);
            }
            break;
        }
        case DecodedMemInsn::kMovStore: {
            uint64_t v = GetGpr(vp, d.reg) & mask;
            if (!doWrite(gpa, size, v)) {
                LogError("MMIO write at gpa=0x%llx size=%u not handled", (unsigned long long)gpa, size);
                RequestShutdown(kExitGuestFault, "unhandled mmio write");
                return;
            }
            break;
        }
        case DecodedMemInsn::kMovStoreImm: {
            if (!doWrite(gpa, size, d.imm & mask)) {
                LogError("MMIO write at gpa=0x%llx size=%u not handled", (unsigned long long)gpa, size);
                RequestShutdown(kExitGuestFault, "unhandled mmio write");
                return;
            }
            break;
        }
        case DecodedMemInsn::kAluToReg: {
            uint64_t rv = GetGpr(vp, d.reg) & mask;
            uint64_t r = AluCompute(d.alu, rv, old, size);
            if (d.alu != 7) writeRegSized(d.reg, r);
            break;
        }
        case DecodedMemInsn::kTest:
            break;
        case DecodedMemInsn::kRmw: {
            uint64_t operand;
            if (d.immForm) operand = d.imm;
            else operand = GetGpr(vp, d.reg);
            if (d.isBitOp) {
                uint32_t bits = size * 8;
                uint32_t bit = (uint32_t)(operand % bits);
                uint64_t v = old & mask;
                if (d.bitOp == 0) {
                    // bt: read only
                    break;
                } else if (d.bitOp == 1) v |= (1ull << bit);
                else if (d.bitOp == 2) v &= ~(1ull << bit);
                else v ^= (1ull << bit);
                result = v & mask;
                writeBack = true;
            } else if (d.alu == 7) {
                // cmp: read only
                break;
            } else {
                result = AluCompute(d.alu, old, operand, size);
                writeBack = true;
            }
            break;
        }
        case DecodedMemInsn::kXchg: {
            uint64_t rv = GetGpr(vp, d.reg) & mask;
            result = rv;
            writeBack = true;
            writeRegSized(d.reg, old & mask);
            break;
        }
        case DecodedMemInsn::kXadd: {
            uint64_t rv = GetGpr(vp, d.reg) & mask;
            result = (old + rv) & mask;
            writeBack = true;
            writeRegSized(d.reg, old & mask);
            break;
        }
        case DecodedMemInsn::kCmpxchg: {
            uint64_t acc = GetGpr(vp, 0) & mask;
            uint64_t rv = GetGpr(vp, d.reg) & mask;
            if (acc == (old & mask)) {
                result = rv;
                writeBack = true;
            } else {
                writeRegSized(0, old & mask);
            }
            break;
        }
        default:
            break;
    }
    if (writeBack) {
        if (!doWrite(gpa, size, result & mask)) {
            LogError("MMIO write at gpa=0x%llx size=%u not handled", (unsigned long long)gpa, size);
            RequestShutdown(kExitGuestFault, "unhandled mmio write");
            return;
        }
    }
    (void)memWrite;
    SetRip(vp, ex.VpContext.Rip + d.length);
    mmioCount_.fetch_add(1, std::memory_order_relaxed);
    LogTrace("mmio %s gpa=0x%llx size=%u rip=0x%llx", memWrite ? "write" : "read", (unsigned long long)gpa, size,
             (unsigned long long)ex.VpContext.Rip);
}

void Machine::HandleMemoryAccess(uint32_t vp, WHV_RUN_VP_EXIT_CONTEXT& ex) {
    const auto& ma = ex.MemoryAccess;
    uint64_t gpa = ma.Gpa;
    uint32_t atype = ma.AccessInfo.AccessType;
    // Mapped guest RAM whose EPT entry has not been populated yet: advise
    // populate and retry the same instruction.
    if (gpa < ramSize_) {
        WHV_MEMORY_RANGE_ENTRY range{gpa & ~0xFFFull, 0x1000};
        WHV_ADVISE_GPA_RANGE_POPULATE pop{};
        pop.Flags.Prefetch = 1;
        pop.AccessType = (WHV_MEMORY_ACCESS_TYPE)atype;
        HRESULT hr = WHvAdviseGpaRange(part_, &range, 1, WHvAdviseGpaRangeCodePopulate, &pop, sizeof(pop));
        if (FAILED(hr)) {
            LogError("populate gpa=0x%llx failed: %s", (unsigned long long)gpa, HrName(hr));
            RequestShutdown(kExitHostError, "populate failed");
        }
        return;
    }
    if (atype == WHvMemoryAccessExecute) {
        LogError("guest instruction fetch from unmapped gpa=0x%llx rip=0x%llx", (unsigned long long)gpa,
                 (unsigned long long)ex.VpContext.Rip);
        RequestShutdown(kExitGuestFault, "execute from unmapped gpa");
        return;
    }
    mmioCount_.fetch_add(1, std::memory_order_relaxed);
    ExecuteMmio(vp, ex);
}

void Machine::HandleExit(uint32_t vp, WHV_RUN_VP_EXIT_CONTEXT& ex) {
    exitCount_.fetch_add(1, std::memory_order_relaxed);
    const uint64_t rip = ex.VpContext.Rip;
    const uint32_t ilen = ex.VpContext.InstructionLength;
    switch (ex.ExitReason) {
        case WHvRunVpExitReasonX64IoPortAccess:
            LogTrace("vp%u io rip=0x%llx port=0x%x size=%u write=%u", vp, (unsigned long long)rip,
                     ex.IoPortAccess.PortNumber, (unsigned)ex.IoPortAccess.AccessInfo.AccessSize,
                     (unsigned)ex.IoPortAccess.AccessInfo.IsWrite);
            HandleIoPort(vp, ex.IoPortAccess, ilen, rip);
            break;
        case WHvRunVpExitReasonMemoryAccess:
            HandleMemoryAccess(vp, ex);
            break;
        case WHvRunVpExitReasonX64Cpuid:
            HandleCpuid(vp, ex);
            break;
        case WHvRunVpExitReasonX64MsrAccess:
            HandleMsr(vp, ex);
            break;
        case WHvRunVpExitReasonX64Halt: {
            Vcpu& v = vcpus_[vp];
            std::unique_lock<std::mutex> lk(v.mtx);
            v.cv.wait_for(lk, std::chrono::milliseconds(1), [&] { return stop_.load() || v.kick; });
            v.kick = false;
            break;
        }
        case WHvRunVpExitReasonX64InterruptWindow:
            break;
        case WHvRunVpExitReasonUnrecoverableException:
            LogError("vp%u unrecoverable exception at rip=0x%llx", vp, (unsigned long long)rip);
            RequestShutdown(kExitGuestFault, "unrecoverable exception");
            break;
        case WHvRunVpExitReasonInvalidVpRegisterValue:
        case WHvRunVpExitReasonUnsupportedFeature:
        case WHvRunVpExitReasonException:
            LogError("vp%u fatal exit reason 0x%x at rip=0x%llx", vp, (unsigned)ex.ExitReason, (unsigned long long)rip);
            RequestShutdown(kExitGuestFault, "fatal vp exit");
            break;
        default:
            LogError("vp%u unknown exit reason 0x%x at rip=0x%llx", vp, (unsigned)ex.ExitReason, (unsigned long long)rip);
            RequestShutdown(kExitGuestFault, "unknown vp exit");
            break;
    }
}

void Machine::VcpuThread(uint32_t vp) {
    Vcpu& v = vcpus_[vp];
    bool injectedPending = false;
    unsigned diagnostics = 0;
    WHV_RUN_VP_EXIT_CONTEXT ex{};

    while (!stop_.load(std::memory_order_acquire)) {
        // INIT and SIPI are written under devMutex_. A queued SIPI already cleared
        // wait_for_sipi, but its launch vector must still be applied before RunVP.
        if (vp != 0) {
            std::unique_lock<std::recursive_mutex> dl(devMutex_);
            auto& ap = apic_[vp];
            if (ap.sipi_pending) {
                ap.sipi_pending = ap.init_pending = false;
                StartApFromSipi(vp, ap.sipi_vector);
                injectedPending = false;
            } else if (ap.wait_for_sipi) {
                std::unique_lock<std::mutex> lk(v.mtx);
                v.kick = false;
                dl.unlock();
                v.cv.wait(lk, [&] { return stop_.load() || v.kick; });
                continue;
            }
        }
        if (injectedPending) {
            // A previous interrupt window was cancelled before delivery; check
            // whether the pending interruption is still queued in WHP.
            WHV_REGISTER_NAME pn = WHvRegisterPendingInterruption;
            WHV_REGISTER_VALUE pv{};
            if (SUCCEEDED(WHvGetVirtualProcessorRegisters(part_, vp, &pn, 1, &pv)) && !pv.PendingInterruption.InterruptionPending) {
                injectedPending = false;
            }
        }
        if (!injectedPending) {
            std::lock_guard<std::recursive_mutex> dl(devMutex_);
            ApicState& a = apic_[vp];
            bool isNmi = false, isExtint = false;
            uint8_t vec = 0;
            if (a.nmi_pending) {
                isNmi = true;
            } else if (a.extint_pending) {
                isExtint = true;
                vec = a.extint_vector;
            } else {
                vec = ApicPickDeliverable(vp);
            }
            if (isNmi || vec != 0) {
                bool deliverable = true;
                if (!isNmi) {
                    WHV_REGISTER_NAME rfn = WHvX64RegisterRflags;
                    WHV_REGISTER_VALUE rf{};
                    if (SUCCEEDED(WHvGetVirtualProcessorRegisters(part_, vp, &rfn, 1, &rf))) {
                        deliverable = (rf.Reg64 & 0x200) != 0;  // IF
                    } else {
                        deliverable = false;
                    }
                }
                if (deliverable) {
                    WHV_REGISTER_NAME pn = WHvRegisterPendingInterruption;
                    WHV_REGISTER_VALUE pv{};
                    pv.PendingInterruption.InterruptionPending = 1;
                    if (isNmi) {
                        pv.PendingInterruption.InterruptionType = WHvX64PendingNmi;
                        pv.PendingInterruption.InterruptionVector = 2;
                    } else {
                        pv.PendingInterruption.InterruptionType = WHvX64PendingInterrupt;
                        pv.PendingInterruption.InterruptionVector = vec;
                    }
                    HRESULT hr = WHvSetVirtualProcessorRegisters(part_, vp, &pn, 1, &pv);
                    if (SUCCEEDED(hr)) {
                        if (isNmi) a.nmi_pending = false;
                        else if (isExtint) a.extint_pending = false;
                        else ApicCommitDelivery(vp, vec);
                        injectedPending = true;
                    } else {
                        LogDebug("vp%u inject vector 0x%x failed: %s", vp, vec, HrName(hr));
                    }
                }
            }
        }

        HRESULT hr = WHvRunVirtualProcessor(part_, vp, &ex, sizeof(ex));
        if (FAILED(hr)) {
            LogError("vp%u WHvRunVirtualProcessor failed: %s", vp, HrName(hr));
            RequestShutdown(kExitHostError, "WHvRunVirtualProcessor failed");
            break;
        }
        if (vp != 0 && diagnostics++ < 64)
            LogDebug("ap%u exit 0x%x rip=0x%llx cs=0x%llx", vp, unsigned(ex.ExitReason), ex.VpContext.Rip, ex.VpContext.Cs.Base);
        if (ex.ExitReason == WHvRunVpExitReasonCanceled) {
            cancelCount_.fetch_add(1, std::memory_order_relaxed);
            continue;
        }
        injectedPending = false;
        HandleExit(vp, ex);
    }
    {
        std::lock_guard<std::mutex> lk(v.mtx);
        v.kick = false;
    }
}

}  // namespace chrix::whp::linuxvm
