// Standalone Windows Hypervisor Platform (WHP) Linux VMM -- P1-01 core.
//
// Independent of the legacy Chrix Worker / kw runtime. vCPU threads only call
// WHP APIs and this native code; no managed callbacks are involved.
#pragma once

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <winhvplatform.h>

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "mmio_bus.h"

namespace chrix::whp::linuxvm {

constexpr uint32_t kMaxCpus = 8;
constexpr uint32_t kMaxIoApicPins = 24;
constexpr uint64_t kApicPageGpa = 0xFEE00000ull;
constexpr uint64_t kIoApicPageGpa = 0xFEC00000ull;
constexpr uint64_t kApicClockHz = 100000000ull;  // emulated local APIC timer clock (before divider)
constexpr uint16_t kCom1Base = 0x3F8;
constexpr uint8_t kIsaSerialIrq = 4;
constexpr uint8_t kIsaTimerIrq = 0;

enum ExitCode : int {
    kExitGuestShutdown = 0,
    kExitUsage = 1,
    kExitTimeout = 2,
    kExitHostError = 3,
    kExitGuestFault = 4,
};

struct Options {
    std::wstring kernelPath;
    std::wstring initrdPath;
    std::string cmdline;
    uint32_t memoryMiB = 512;
    uint32_t cpus = 1;
    uint64_t timeoutMs = 30000;
    int debug = 1;  // 0 errors only, 1 info, 2 verbose exits, 3 trace all mmio/io
    bool stdinSerial = true;
    bool kaslr = false;
    // --devices: attach native/whp/devices (in-memory private block disk, vsock
    // echo/receive, offline net loopback).  Off by default.
    bool devices = false;
    bool taskVsock = false;
    uint32_t devicesBlockMiB = 16;  // private block disk size when devices is on
};

extern Options g_opt;

void LogInfo(const char* fmt, ...);
void LogError(const char* fmt, ...);
void LogDebug(const char* fmt, ...);   // level >= 2
void LogTrace(const char* fmt, ...);   // level >= 3

uint64_t NowNs();
void SleepUntilNs(uint64_t deadlineNs);

struct SerialUart {
    using TxFn = std::function<void(uint8_t)>;
    using IrqFn = std::function<void(bool level)>;

    TxFn tx;
    IrqFn irq;

    uint8_t ier = 0;
    uint8_t lcr = 0;
    uint8_t mcr = 0;
    uint8_t scr = 0;
    uint8_t fcr = 0;
    uint8_t dll = 0x01;
    uint8_t dlm = 0x00;
    bool last_irq = false;
    std::deque<uint8_t> rx;

    void Reset();
    bool RxEmpty() const { return rx.empty(); }
    uint32_t Read(uint16_t port, unsigned width);
    void Write(uint16_t port, unsigned width, uint32_t value);
    void PushRx(const uint8_t* data, size_t len);
    bool InterruptPending() const;
    uint8_t Iir() const;
    uint8_t Lsr() const;
    void UpdateIrq();
};

struct CmosRtc {
    uint8_t index = 0;
    uint8_t regA = 0x26;
    uint8_t regB = 0x02;
    uint8_t Read(uint16_t port, unsigned width);
    void Write(uint16_t port, unsigned width, uint32_t value);
    uint8_t ReadReg(uint8_t idx);
};

struct PitChannel {
    uint8_t mode = 0;
    uint8_t access = 0;  // 1 lobyte, 2 hibyte, 3 lobyte+hibyte
    uint16_t reload = 0;
    uint16_t current = 0;
    bool running = false;
    bool waiting_high = false;
    uint8_t latch_lo = 0, latch_hi = 0;
    bool latched = false;
    bool read_high = false;
    uint64_t start_ns = 0;
    uint64_t wraps = 0;
};

struct Pit8254 {
    static constexpr uint64_t kClockHz = 1193182ull;
    PitChannel ch[3];
    uint8_t port61 = 0;
    void Reset();
    void Write(uint16_t port, unsigned width, uint32_t value);
    uint32_t Read(uint16_t port, unsigned width);
    uint16_t CurrentCount(int channel) const;
    // Returns true if channel 0 wrapped (terminal count reached) since the
    // previous call; used to pulse IRQ0.
    bool Update(uint64_t nowNs);
    uint64_t NextDeadlineNs(uint64_t nowNs) const;
    bool Channel2Out(uint64_t nowNs) const;
};

struct Pic8259 {
    uint8_t irr = 0;
    uint8_t isr = 0;
    uint8_t mask = 0xFF;
    uint8_t vectorBase = 0x08;
    uint8_t icwStep = 0;
    bool initialized = false;
    uint8_t readSel = 0;  // OCW3: 0=irr, 1=isr
    uint32_t Eoi();
    void WriteCommand(uint8_t v);
    void WriteData(uint8_t v);
    uint8_t ReadCommand();
    void Raise(uint8_t irq) { irr |= (uint8_t)(1u << (irq & 7)); }
    bool HasPending() const { return (irr & ~mask) != 0; }
    uint8_t HighestPending() const;
    void Ack(uint8_t irq) { irr &= (uint8_t)~(1u << (irq & 7)); isr |= (uint8_t)(1u << (irq & 7)); }
};

struct ApicState {
    uint32_t id = 0;
    uint32_t svr = 0xFF;
    uint32_t tpr = 0;
    uint32_t isr[8]{};
    uint32_t irr[8]{};
    uint32_t lvt_timer = 0x10000;
    uint32_t lvt_thermal = 0x10000;
    uint32_t lvt_perf = 0x10000;
    uint32_t lvt_lint0 = 0x10000;
    uint32_t lvt_lint1 = 0x10000;
    uint32_t lvt_error = 0x10000;
    uint32_t esr = 0;
    uint32_t init_count = 0;
    uint32_t cur_count = 0;
    uint32_t divide = 0;
    uint32_t icr_high = 0;
    bool timer_running = false;
    bool timer_periodic = false;
    uint64_t timer_base_ns = 0;
    uint64_t timer_deadline_ns = 0;
    uint64_t timer_period_ns = 0;
    bool nmi_pending = false;
    // SMP bring-up state.
    bool wait_for_sipi = false;
    bool init_pending = false;
    bool sipi_pending = false;
    uint32_t sipi_vector = 0;
    // PIC/extint legacy interrupt queued for this vCPU.
    bool extint_pending = false;
    uint8_t extint_vector = 0;
};

struct IoApicEntry {
    uint32_t lo = 0x00010000;  // masked
    uint32_t hi = 0;
    bool line_level = false;
    bool remote_irr = false;
};

struct IoApic {
    uint32_t ioregsel = 0;
    uint32_t id = 0;
    IoApicEntry redir[kMaxIoApicPins];
};

struct Vcpu {
    uint32_t index = 0;
    std::thread thread;
    std::mutex mtx;
    std::condition_variable cv;
    bool kick = false;
    bool start_requested = false;  // AP start via SIPI
    bool waiting = true;           // AP parked waiting for SIPI
    std::atomic<bool> active{false};
};

struct BootLayout {
    uint64_t kernelEntry = 0x100000;
    uint64_t bootParams = 0x10000;
    uint64_t cmdline = 0x20000;
    uint64_t initrd = 0;
    uint64_t initrdSize = 0;
    uint64_t rsdp = 0xE0000;
    uint64_t acpiArea = 0xE0000;
    uint64_t vmgenidPage = 0xE2000;
    uint64_t e820ReservedLo = 0x9FC00;
    uint64_t e820ReservedHi = 0x100000;
};

class AttachedDevices;
class RamGuestMemory;

class Machine {
public:
    explicit Machine(Options opt);
    ~Machine();

    // Returns process exit code (ExitCode).
    int Run();

    // Hook for the device seam (native/whp/devices): attach an MMIO window and
    // receive GSI lines through RaiseGsi(gsi, level).
    void AttachMmioDevice(uint64_t base, uint64_t size, MmioDevice* dev);
    // Level GSI line raised by an attached MMIO device.  The caller holds the
    // VMM device lock (MMIO exits and the periodic pump both run under it).
    void RaiseGsiFromDevice(uint32_t gsi, bool level) { RaiseGsi(gsi, level); }

private:
    // ---- setup ----
    bool LoadKernelImage();
    bool CreatePartition();
    bool BuildGuestMemory();
    bool BuildAcpiTables();
    bool CreateVcpus();
    bool StartThreads();
    bool SetupAttachedDevices();
    void Cleanup();

    // ---- vcpu ----
    void VcpuThread(uint32_t vp);
    void ResetVcpuRegisters32(uint32_t vp, uint64_t rip, uint64_t rsi);
    void StartApFromSipi(uint32_t vp, uint32_t vector);
    void HandleExit(uint32_t vp, WHV_RUN_VP_EXIT_CONTEXT& ex);
    void HandleIoPort(uint32_t vp, const WHV_X64_IO_PORT_ACCESS_CONTEXT& io, uint32_t instLen, uint64_t rip);
    void HandleCpuid(uint32_t vp, WHV_RUN_VP_EXIT_CONTEXT& ex);
    void HandleMsr(uint32_t vp, WHV_RUN_VP_EXIT_CONTEXT& ex);
    void HandleMemoryAccess(uint32_t vp, WHV_RUN_VP_EXIT_CONTEXT& ex);

    // ---- interrupts ----
    void ApicRead(uint32_t vp, uint32_t off, unsigned width, uint64_t& value);
    void ApicWrite(uint32_t vp, uint32_t off, unsigned width, uint64_t value);
    void ApicSetIrr(uint32_t vp, uint8_t vector);
    void ApicEoi(uint32_t vp);
    uint8_t ApicPickDeliverable(uint32_t vp);
    void ApicCommitDelivery(uint32_t vp, uint8_t vector);
    void ApicSendIpi(uint32_t from, uint32_t icrLow, uint32_t icrHigh);
    void ApicInitTarget(uint32_t vp);
    void ApicStartSipi(uint32_t vp, uint32_t vector);
    void ApicTimerTick(uint64_t nowNs);
    uint64_t ApicNextDeadlineNs() const;
    void ApicReset(uint32_t vp);
    void IoApicRead(uint32_t off, unsigned width, uint64_t& value);
    void IoApicWrite(uint32_t off, unsigned width, uint64_t value);
    void IoApicEvaluatePin(uint32_t pin);
    void IoApicInject(uint32_t pin, const IoApicEntry& e, uint8_t vector);
    void RaiseGsi(uint32_t gsi, bool level);
    void RaiseIsaIrq(uint32_t irq, bool level);
    void PitTick(uint64_t nowNs);
    void KickVcpu(uint32_t vp);
    void TimerThreadMain();
    void StdinThreadMain();
    void RequestShutdown(int code, const char* reason);
    uint32_t ReadPort(uint16_t port, unsigned width);
    void WritePort(uint16_t port, unsigned width, uint32_t value);
    void GuestWrite(uint64_t gpa, const void* src, size_t len);
    void GuestRead(uint64_t gpa, void* dst, size_t len);
    void SetRip(uint32_t vp, uint64_t rip);
    void SetGpr(uint32_t vp, int reg, uint64_t value);
    uint64_t GetGpr(uint32_t vp, int reg);
    bool MmioRead(uint32_t vp, uint64_t gpa, unsigned size, uint64_t& value);
    bool MmioWrite(uint32_t vp, uint64_t gpa, unsigned size, uint64_t value);
    void ExecuteMmio(uint32_t vp, WHV_RUN_VP_EXIT_CONTEXT& ex);
    bool FetchInstructionBytes(uint32_t vp, uint64_t rip, uint8_t* out, int& count);

    // ---- state ----
    Options opt_;
    WHV_PARTITION_HANDLE part_ = nullptr;
    uint8_t* ram_ = nullptr;
    size_t ramSize_ = 0;
    uint32_t tscKHz_ = 0;

    BootLayout layout_;
    std::vector<uint8_t> kernelFile_;
    std::vector<uint8_t> initrdFile_;

    std::vector<ApicState> apic_;
    std::deque<Vcpu> vcpus_;

    SerialUart uart_;
    CmosRtc cmos_;
    Pit8254 pit_;
    Pic8259 pic_;
    IoApic ioapic_;
    MmioBus bus_;
    std::unique_ptr<RamGuestMemory> attachedRam_;  // view of ram_ for --devices
    std::unique_ptr<AttachedDevices> attached_;    // only set when --devices is on

    std::recursive_mutex devMutex_;
    std::mutex exitMutex_;
    std::mutex doneMutex_;
    std::condition_variable doneCv_;
    std::atomic<bool> stop_{false};
    std::atomic<bool> shutdownDecided_{false};
    int exitCode_ = 0;
    std::string shutdownReason_;

    std::thread timerThread_;
    std::thread stdinThread_;
    std::atomic<bool> stdinStop_{false};
    uint64_t startNs_ = 0;
    uint64_t apicBaseMsr_ = 0xFEE00900ull;
    uint64_t pciConfigAddr_ = 0xFFFFFFFFull;

    std::atomic<uint64_t> exitCount_{0};
    std::atomic<uint64_t> ioCount_{0};
    std::atomic<uint64_t> mmioCount_{0};
    std::atomic<uint64_t> cancelCount_{0};
};

}  // namespace chrix::whp::linuxvm
