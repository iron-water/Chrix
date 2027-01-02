// Legacy PC devices + emulated local APIC/IOAPIC for the WHP Linux VMM.
#include "../vmm.h"

#include "../attached_devices.h"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <ctime>

namespace chrix::whp::linuxvm {

// ---------------------------------------------------------------------------
// 16550A UART (COM1) with optional interrupt line (ISA IRQ4).
// ---------------------------------------------------------------------------
void SerialUart::Reset() {
    ier = lcr = mcr = scr = fcr = 0;
    dll = 0x01;
    dlm = 0x00;
    last_irq = false;
    rx.clear();
}

bool SerialUart::InterruptPending() const {
    if ((ier & 0x01) && !rx.empty()) return true;   // received data available
    if ((ier & 0x02) && rx.empty()) return true;    // THR empty (we transmit immediately)
    if ((ier & 0x04) && !rx.empty()) return true;   // line status (overrun etc.; not modeled)
    return false;
}

uint8_t SerialUart::Lsr() const {
    uint8_t v = 0x60;  // THRE | TEMT
    if (!rx.empty()) v |= 0x01;
    return v;
}

uint8_t SerialUart::Iir() const {
    if ((ier & 0x01) && !rx.empty()) return 0x04;  // RDA
    if (ier & 0x02) return 0x02;                   // THRI
    return 0x01;                                   // no interrupt pending
}

void SerialUart::UpdateIrq() {
    bool now = InterruptPending();
    if (now != last_irq) {
        last_irq = now;
        if (irq) irq(now);
    }
}

void SerialUart::PushRx(const uint8_t* data, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        if (rx.size() < 4096) rx.push_back(data[i]);
    }
    UpdateIrq();
}

uint32_t SerialUart::Read(uint16_t port, unsigned width) {
    uint8_t off = (uint8_t)(port - kCom1Base);
    uint32_t v = 0;
    if ((lcr & 0x80) && off < 2) {
        switch (off) {
            case 0: v = dll; break;
            case 1: v = dlm; break;
            case 5: v = Lsr(); break;
            default: v = 0; break;
        }
    } else {
        switch (off) {
            case 0:
                if (!rx.empty()) {
                    v = rx.front();
                    rx.pop_front();
                }
                break;
            case 1: v = ier; break;
            case 2: v = Iir(); break;
            case 3: v = lcr; break;
            case 4: v = mcr; break;
            case 5: v = Lsr(); break;
            case 6: v = (mcr & 0x10) ? (((mcr & 2) << 3) | ((mcr & 1) << 5) | ((mcr & 12) << 4)) : 0xB0; break;
            case 7: v = scr; break;
            default: break;
        }
    }
    UpdateIrq();
    if (width == 1) return v & 0xFF;
    if (width == 2) return v & 0xFFFF;
    return v;
}

void SerialUart::Write(uint16_t port, unsigned width, uint32_t value) {
    uint8_t off = (uint8_t)(port - kCom1Base);
    if ((lcr & 0x80) && off < 2) {
        if (off == 0) dll = (uint8_t)value;
        else if (off == 1) dlm = (uint8_t)value;
        return;
    }
    switch (off) {
        case 0:
            if (mcr & 0x10) { if (rx.size() < 4096) rx.push_back((uint8_t)value); }
            else if (tx) tx((uint8_t)value);
            break;
        case 1:
            ier = (uint8_t)(value & 0x0F);
            // Re-enabling THRI re-arms the edge even while the transmitter is empty.
            if (ier & 0x02) last_irq = false;
            break;
        case 2: fcr = (uint8_t)value; if (value & 2) rx.clear(); break;
        case 3: lcr = (uint8_t)value; break;
        case 4: mcr = (uint8_t)value; break;
        case 7: scr = (uint8_t)value; break;
        default: break;
    }
    UpdateIrq();
}

// ---------------------------------------------------------------------------
// CMOS RTC (ports 0x70/0x71)
// ---------------------------------------------------------------------------
uint8_t CmosRtc::ReadReg(uint8_t idx) {
    if (idx == 0x00 || idx == 0x02 || idx == 0x04 || idx == 0x06 || idx == 0x07 || idx == 0x08 || idx == 0x09 || idx == 0x32) {
        time_t t = time(nullptr);
        struct tm tmv;
        gmtime_s(&tmv, &t);
        // Register B defaults to 24-hour packed BCD. Respect any explicit switch to binary.
        const auto encode = [this](int field) -> uint8_t {
            return static_cast<uint8_t>((regB & 4) ? field : ((field / 10) << 4) | (field % 10));
        };
        switch (idx) {
            case 0x00: return encode(tmv.tm_sec);
            case 0x02: return encode(tmv.tm_min);
            case 0x04: return encode(tmv.tm_hour);
            case 0x06: return encode(tmv.tm_wday + 1);
            case 0x07: return encode(tmv.tm_mday);
            case 0x08: return encode(tmv.tm_mon + 1);
            case 0x09: return encode((tmv.tm_year + 1900) % 100);
            case 0x32: return encode((tmv.tm_year + 1900) / 100);
        }
    }
    switch (idx) {
        case 0x0A: return regA;          // divider, UIP clear
        case 0x0B: return regB;          // 24h, bit 2 selects binary
        case 0x0C: return 0;             // IRQ flags clear
        case 0x0D: return 0x80;          // valid RAM/time
        default: return 0;
    }
}

uint8_t CmosRtc::Read(uint16_t port, unsigned width) {
    if (port == 0x71) return ReadReg(index);
    return 0xFF;
}

void CmosRtc::Write(uint16_t port, unsigned width, uint32_t value) {
    if (port == 0x70) {
        index = (uint8_t)(value & 0x7F);
    } else if (port == 0x71) {
        if (index == 0x0A) regA = (uint8_t)((value & 0x70) | 0x06);
        else if (index == 0x0B) regB = (uint8_t)((value & 0x7F) | 0x02);
    }
}

// ---------------------------------------------------------------------------
// 8254 PIT
// ---------------------------------------------------------------------------
void Pit8254::Reset() {
    for (auto& c : ch) c = PitChannel{};
    port61 = 0;
}

static uint64_t PitElapsedTicks(uint64_t startNs, uint64_t nowNs) {
    uint64_t dt = nowNs > startNs ? nowNs - startNs : 0;
    // dt * 1193182 / 1e9 without overflow: split dt into seconds + remainder.
    uint64_t sec = dt / 1000000000ull;
    uint64_t rem = dt % 1000000000ull;
    return sec * Pit8254::kClockHz + (rem * Pit8254::kClockHz) / 1000000000ull;
}

uint16_t Pit8254::CurrentCount(int c) const {
    const PitChannel& chn = ch[c];
    uint32_t reload = chn.reload ? chn.reload : 65536;
    uint64_t ticks = PitElapsedTicks(chn.start_ns, NowNs());
    if (!chn.running) return (uint16_t)chn.reload;
    uint64_t phase = ticks % reload;
    return (uint16_t)(reload - phase);
}

void Pit8254::Write(uint16_t port, unsigned width, uint32_t value) {
    if (port == 0x43) {
        int c = (value >> 6) & 3;
        if (c == 3) return;  // readback command unsupported
        PitChannel& chn = ch[c];
        uint8_t access = (uint8_t)((value >> 4) & 3);
        uint8_t mode = (uint8_t)((value >> 1) & 7);
        if (access == 0) {
            // Counter latch command.
            uint16_t cur = CurrentCount(c);
            chn.latch_lo = (uint8_t)(cur & 0xFF);
            chn.latch_hi = (uint8_t)(cur >> 8);
            chn.latched = true;
            chn.read_high = false;
            return;
        }
        chn.access = access;
        chn.mode = mode;
        chn.waiting_high = false;
        chn.running = false;
        chn.current = 0;
        return;
    }
    int c = port - 0x40;
    if (c < 0 || c > 2) return;
    PitChannel& chn = ch[c];
    if (chn.access == 0) chn.access = 3;
    if (!chn.waiting_high) {
        uint8_t lo = (uint8_t)(value & 0xFF);
        if (chn.access == 1) {  // lobyte only
            chn.reload = lo;
            chn.running = true;
            chn.start_ns = NowNs();
            chn.wraps = 0;
        } else {
            chn.latch_lo = lo;
            chn.waiting_high = true;
        }
    } else {
        uint8_t hi = (uint8_t)(value & 0xFF);
        chn.reload = (uint16_t)(chn.latch_lo | (hi << 8));
        chn.waiting_high = false;
        chn.running = true;
        chn.start_ns = NowNs();
        chn.wraps = 0;
    }
    chn.current = chn.reload;
}

uint32_t Pit8254::Read(uint16_t port, unsigned width) {
    if (port == 0x43) return 0xFF;
    int c = port - 0x40;
    if (c < 0 || c > 2) return 0xFF;
    PitChannel& chn = ch[c];
    uint16_t v;
    if (chn.latched) {
        if (!chn.read_high) { v = chn.latch_lo; chn.read_high = true; }
        else { v = chn.latch_hi; chn.latched = false; chn.read_high = false; }
    } else {
        v = CurrentCount(c);
        if (chn.access == 3) {
            if (!chn.read_high) { chn.latch_lo = (uint8_t)(v & 0xFF); chn.read_high = true; v = chn.latch_lo; }
            else { chn.read_high = false; v = (uint8_t)(CurrentCount(c) >> 8); }
        }
    }
    if (width == 1) return v & 0xFF;
    return v;
}

bool Pit8254::Channel2Out(uint64_t nowNs) const {
    const PitChannel& chn = ch[2];
    if (!chn.running) return true;
    uint32_t reload = chn.reload ? chn.reload : 65536;
    uint64_t ticks = PitElapsedTicks(chn.start_ns, nowNs);
    uint8_t mode = chn.mode & 7;
    if (mode == 0) {
        return ticks >= reload;  // goes high on terminal count
    }
    return true;  // modes 2/3: output stays high
}

bool Pit8254::Update(uint64_t nowNs) {
    PitChannel& chn = ch[0];
    if (!chn.running) return false;
    uint32_t reload = chn.reload ? chn.reload : 65536;
    uint64_t ticks = PitElapsedTicks(chn.start_ns, nowNs);
    uint64_t wraps = ticks / reload;
    if (wraps > chn.wraps) {
        chn.wraps = wraps;
        return true;
    }
    return false;
}

uint64_t Pit8254::NextDeadlineNs(uint64_t nowNs) const {
    const PitChannel& chn = ch[0];
    if (!chn.running) return UINT64_MAX;
    uint32_t reload = chn.reload ? chn.reload : 65536;
    uint64_t periodNs = (uint64_t)((double)reload * 1000000000.0 / (double)kClockHz);
    if (periodNs < 1000) periodNs = 1000;
    return chn.start_ns + (chn.wraps + 1) * periodNs;
}

// ---------------------------------------------------------------------------
// 8259A PIC (master only; slave writes/reads are absorbed)
// ---------------------------------------------------------------------------
uint32_t Pic8259::Eoi() {
    for (int i = 0; i < 8; ++i) {
        if (isr & (1u << i)) {
            isr &= (uint8_t)~(1u << i);
            return (1u << i);
        }
    }
    return 0;
}

void Pic8259::WriteCommand(uint8_t v) {
    if (v & 0x10) {  // ICW1
        icwStep = 1;
        initialized = false;
        irr = isr = 0;
        readSel = 0;
        return;
    }
    if (v & 0x08) {  // OCW3
        if (v & 0x02) readSel = (uint8_t)(v & 1);
        return;
    }
    // OCW2
    if ((v & 0xE0) == 0x20) {  // non-specific EOI
        Eoi();
    }
}

void Pic8259::WriteData(uint8_t v) {
    if (icwStep == 1) {
        vectorBase = (uint8_t)(v & 0xF8);
        icwStep = 2;
    } else if (icwStep == 2) {
        icwStep = 3;
    } else if (icwStep == 3) {
        icwStep = 0;
        initialized = true;
        mask = 0;
    } else {
        mask = v;
    }
}

uint8_t Pic8259::ReadCommand() {
    return readSel ? isr : irr;
}

uint8_t Pic8259::HighestPending() const {
    uint8_t p = (uint8_t)(irr & ~mask);
    for (uint8_t i = 0; i < 8; ++i) {
        if (p & (1u << i)) return i;
    }
    return 0xFF;
}

// ---------------------------------------------------------------------------
// Local APIC helpers
// ---------------------------------------------------------------------------
static uint32_t ApicDivisor(uint32_t cfg) {
    switch (cfg & 0xFF) {
        case 0x0: return 2;
        case 0x1: return 4;
        case 0x2: return 8;
        case 0x3: return 16;
        case 0x8: return 1;
        case 0x9: return 2;
        case 0xA: return 4;
        case 0xB: return 1;
        default: return 1;
    }
}

static void ApicSetBit(uint32_t bits[8], uint8_t vec) {
    bits[vec >> 5] |= (1u << (vec & 31));
}
static void ApicClearBit(uint32_t bits[8], uint8_t vec) {
    bits[vec >> 5] &= ~(1u << (vec & 31));
}
static bool ApicTestBit(const uint32_t bits[8], uint8_t vec) {
    return (bits[vec >> 5] & (1u << (vec & 31))) != 0;
}
static int ApicHighestVector(const uint32_t bits[8]) {
    for (int i = 7; i >= 0; --i) {
        if (bits[i]) {
            unsigned long idx = 0;
            _BitScanReverse(&idx, bits[i]);
            return i * 32 + (int)idx;
        }
    }
    return -1;
}

void Machine::ApicReset(uint32_t vp) {
    uint32_t id = apic_[vp].id;
    apic_[vp] = ApicState{};
    apic_[vp].id = id;
    apic_[vp].svr = 0xFF;
}

void Machine::ApicSetIrr(uint32_t vp, uint8_t vector) {
    if (vp >= apic_.size()) return;
    if (vector < 0x10) return;
    ApicSetBit(apic_[vp].irr, vector);
    KickVcpu(vp);
}

uint8_t Machine::ApicPickDeliverable(uint32_t vp) {
    ApicState& a = apic_[vp];
    if (!(a.svr & 0x100)) return 0;
    int isrVec = ApicHighestVector(a.isr);
    uint32_t isrClass = isrVec >= 0 ? (uint32_t)(isrVec & 0xF0) : 0;
    uint32_t ppr = std::max(a.tpr & 0xF0, isrClass);
    for (int v = 255; v >= 0x10; --v) {
        if (ApicTestBit(a.irr, (uint8_t)v)) {
            if ((uint32_t)(v & 0xF0) > ppr) return (uint8_t)v;
            // Vectors are ordered by priority: once below ppr we can stop.
            if ((uint32_t)(v & 0xF0) <= ppr) break;
        }
    }
    return 0;
}

void Machine::ApicCommitDelivery(uint32_t vp, uint8_t vector) {
    ApicState& a = apic_[vp];
    ApicClearBit(a.irr, vector);
    ApicSetBit(a.isr, vector);
}

void Machine::ApicEoi(uint32_t vp) {
    ApicState& a = apic_[vp];
    int v = ApicHighestVector(a.isr);
    if (v >= 0) {
        ApicClearBit(a.isr, (uint8_t)v);
        // Notify the IOAPIC: level-triggered entries with this vector can fire again.
        for (uint32_t pin = 0; pin < kMaxIoApicPins; ++pin) {
            IoApicEntry& e = ioapic_.redir[pin];
            if ((e.lo & 0xFF) == (uint32_t)v && ((e.lo >> 15) & 1) && e.remote_irr) {
                e.remote_irr = false;
                IoApicEvaluatePin(pin);
            }
        }
    }
    if (ApicPickDeliverable(vp)) KickVcpu(vp);
}

void Machine::ApicInitTarget(uint32_t vp) {
    if (vp == 0 || vp >= vcpus_.size()) return;
    ApicState& a = apic_[vp];
    a.init_pending = true;
    a.wait_for_sipi = true;
    a.sipi_pending = false;
    // Reset the APIC state (INIT resets IRR/ISR/timer).
    uint32_t id = a.id;
    a = ApicState{};
    a.id = id;
    a.svr = 0xFF;
    a.wait_for_sipi = true;
    a.init_pending = true;
    KickVcpu(vp);
}

void Machine::ApicStartSipi(uint32_t vp, uint32_t vector) {
    if (vp == 0 || vp >= vcpus_.size()) return;
    ApicState& a = apic_[vp];
    if (!a.wait_for_sipi) return;
    a.sipi_vector = vector;
    a.sipi_pending = true;
    a.wait_for_sipi = false;
    KickVcpu(vp);
}

void Machine::ApicSendIpi(uint32_t from, uint32_t icrLow, uint32_t icrHigh) {
    uint32_t mode = (icrLow >> 8) & 7;
    uint32_t shorthand = (icrLow >> 18) & 3;
    uint32_t vector = icrLow & 0xFF;
    uint32_t dest = (icrHigh >> 24) & 0xFF;
    bool level = ((icrLow >> 14) & 1) != 0;
    uint32_t targets[kMaxCpus];
    uint32_t count = 0;
    if (shorthand == 1) {  // self
        targets[count++] = from;
    } else if (shorthand == 2) {  // all including self
        for (uint32_t i = 0; i < opt_.cpus; ++i) targets[count++] = i;
    } else if (shorthand == 3) {  // all excluding self
        for (uint32_t i = 0; i < opt_.cpus; ++i) if (i != from) targets[count++] = i;
    } else {
        for (uint32_t i = 0; i < opt_.cpus; ++i) {
            if (apic_[i].id == dest) targets[count++] = i;
        }
    }

    for (uint32_t t = 0; t < count; ++t) {
        uint32_t vp = targets[t];
        switch (mode) {
            case 0:  // fixed
                if (vector >= 0x10) ApicSetIrr(vp, (uint8_t)vector);
                break;
            case 1:  // lowest priority
                if (vector >= 0x10) ApicSetIrr(vp, (uint8_t)vector);
                break;
            case 4:  // NMI
                apic_[vp].nmi_pending = true;
                KickVcpu(vp);
                break;
            case 5:  // INIT
                if (level) ApicInitTarget(vp);
                break;
            case 6:  // SIPI
                ApicStartSipi(vp, vector);
                break;
            default:
                LogDebug("apic: unsupported IPI delivery mode %u", mode);
                break;
        }
    }
}

void Machine::ApicRead(uint32_t vp, uint32_t off, unsigned width, uint64_t& value) {
    ApicState& a = apic_[vp];
    uint32_t aligned = off & ~3u;
    unsigned shift = (off & 3u) * 8;
    uint32_t v = 0;
    if (aligned >= 0x100 && aligned < 0x180) {
        v = a.isr[(aligned - 0x100) >> 4];
    } else if (aligned >= 0x180 && aligned < 0x200) {
        v = 0;  // TMR: no level-triggered tracking required for delivery
    } else if (aligned >= 0x200 && aligned < 0x280) {
        v = a.irr[(aligned - 0x200) >> 4];
    } else {
        switch (aligned) {
            case 0x020: v = (a.id & 0xffu) << 24; break;
            case 0x030: v = 0x00050014; break;  // version 0x14, 6 LVT entries
            case 0x040: v = 0; break;
            case 0x080: v = a.tpr; break;
            case 0x0A0: {
                int isrVec = ApicHighestVector(a.isr);
                uint32_t isrClass = isrVec >= 0 ? (uint32_t)(isrVec & 0xF0) : 0;
                v = std::max(a.tpr & 0xF0, isrClass);
                break;
            }
            case 0x0B0: v = 0; break;
            case 0x0D0: v = (a.id << 24); break;
            case 0x0E0: v = 0xFFFFFFFFu; break;
            case 0x0F0: v = a.svr; break;
            case 0x280: v = a.esr; break;
            case 0x300: v = 0; break;  // ICR low readback: idle
            case 0x310: v = a.icr_high; break;
            case 0x320: v = a.lvt_timer; break;
            case 0x330: v = a.lvt_thermal; break;
            case 0x340: v = a.lvt_perf; break;
            case 0x350: v = a.lvt_lint0; break;
            case 0x360: v = a.lvt_lint1; break;
            case 0x370: v = a.lvt_error; break;
            case 0x380: v = a.init_count; break;
            case 0x390: {
                if (!a.timer_running) {
                    v = 0;
                } else {
                    uint64_t now = NowNs();
                    long double remainingNs = (long double)(a.timer_deadline_ns > now ? a.timer_deadline_ns - now : 0);
                    uint32_t div = ApicDivisor(a.divide);
                    long double ticks = remainingNs * (long double)kApicClockHz / (1.0e9L * (long double)div);
                    uint64_t t = (uint64_t)ticks;
                    if (t > a.init_count) t = a.init_count;
                    v = (uint32_t)t;
                }
                break;
            }
            case 0x3E0: v = a.divide; break;
            default:
                LogTrace("apic: read unhandled offset 0x%x", off);
                v = 0;
                break;
        }
    }
    value = (v >> shift) & (width >= 4 ? 0xFFFFFFFFull : ((1ull << (width * 8)) - 1));
}

void Machine::ApicWrite(uint32_t vp, uint32_t off, unsigned width, uint64_t value) {
    ApicState& a = apic_[vp];
    uint32_t aligned = off & ~3u;
    unsigned shift = (off & 3u) * 8;
    uint32_t val32 = (uint32_t)value << shift;
    auto merge = [&](uint32_t& reg) {
        if (width == 4) {
            reg = (uint32_t)value;
        } else {
            uint32_t mask = ((1u << (width * 8)) - 1u) << shift;
            reg = (reg & ~mask) | ((uint32_t)value << shift & mask);
        }
    };

    if (aligned >= 0x100 && aligned < 0x180) {
        // ISR is read-only.
        return;
    }
    if (aligned >= 0x200 && aligned < 0x280) {
        uint32_t idx = (aligned - 0x200) >> 4;
        uint32_t mask = width == 4 ? 0xFFFFFFFFu : (((1u << (width * 8)) - 1u) << shift);
        uint32_t nv = width == 4 ? (uint32_t)value : (((uint32_t)value << shift) & mask);
        a.irr[idx] = (a.irr[idx] & ~mask) | nv;
        return;
    }

    switch (aligned) {
        case 0x080: {
            merge(a.tpr);
            a.tpr &= 0xFF;
            if (ApicPickDeliverable(vp)) KickVcpu(vp);
            break;
        }
        case 0x0B0:
            ApicEoi(vp);
            break;
        case 0x0F0:
            merge(a.svr);
            if (ApicPickDeliverable(vp)) KickVcpu(vp);
            break;
        case 0x300: {
            uint32_t lo = width == 4 ? (uint32_t)value : val32;
            ApicSendIpi(vp, lo, a.icr_high);
            break;
        }
        case 0x310:
            merge(a.icr_high);
            break;
        case 0x320: {
            merge(a.lvt_timer);
            a.lvt_timer &= ~(1u << 12);  // delivery status is read-only
            uint32_t mode = (a.lvt_timer >> 17) & 3;
            a.timer_periodic = (mode == 1);
            if (a.timer_running && a.init_count != 0) {
                uint32_t div = ApicDivisor(a.divide);
                long double period = (long double)a.init_count * (long double)div * 1.0e9L / (long double)kApicClockHz;
                a.timer_period_ns = (uint64_t)period;
                a.timer_deadline_ns = NowNs() + a.timer_period_ns;
            }
            break;
        }
        case 0x330: merge(a.lvt_thermal); a.lvt_thermal |= 0x10000; break;
        case 0x340: merge(a.lvt_perf); a.lvt_perf |= 0x10000; break;
        case 0x350: merge(a.lvt_lint0); break;
        case 0x360: merge(a.lvt_lint1); break;
        case 0x370: merge(a.lvt_error); break;
        case 0x380: {
            merge(a.init_count);
            uint32_t init = a.init_count;
            a.cur_count = init;
            if (init == 0) {
                a.timer_running = false;
            } else {
                uint32_t div = ApicDivisor(a.divide);
                long double period = (long double)init * (long double)div * 1.0e9L / (long double)kApicClockHz;
                a.timer_period_ns = (uint64_t)period;
                if (a.timer_period_ns < 1000) a.timer_period_ns = 1000;
                a.timer_base_ns = NowNs();
                a.timer_deadline_ns = a.timer_base_ns + a.timer_period_ns;
                a.timer_running = true;
                uint32_t mode = (a.lvt_timer >> 17) & 3;
                a.timer_periodic = (mode == 1);
            }
            break;
        }
        case 0x390:
            break;  // read-only
        case 0x3E0: {
            merge(a.divide);
            if (a.timer_running && a.init_count != 0) {
                uint32_t div = ApicDivisor(a.divide);
                long double period = (long double)a.init_count * (long double)div * 1.0e9L / (long double)kApicClockHz;
                a.timer_period_ns = (uint64_t)period;
                a.timer_deadline_ns = NowNs() + a.timer_period_ns;
            }
            break;
        }
        default:
            LogTrace("apic: write unhandled offset 0x%x val=0x%llx", off, (unsigned long long)value);
            break;
    }
}

void Machine::ApicTimerTick(uint64_t nowNs) {
    for (uint32_t vp = 0; vp < opt_.cpus; ++vp) {
        ApicState& a = apic_[vp];
        if (!a.timer_running) continue;
        if (nowNs < a.timer_deadline_ns) continue;
        // Fire once per tick call; periodic reloads from "now".
        uint8_t vector = (uint8_t)(a.lvt_timer & 0xFF);
        bool masked = (a.lvt_timer & 0x10000) != 0;
        uint32_t dmode = (a.lvt_timer >> 8) & 7;
        if (!masked) {
            if (dmode == 0 && vector >= 0x10) {
                ApicSetIrr(vp, vector);
            } else if (dmode == 4) {
                a.nmi_pending = true;
                KickVcpu(vp);
            }
        }
        if (a.timer_periodic && a.init_count != 0) {
            a.timer_deadline_ns = nowNs + a.timer_period_ns;
        } else {
            a.timer_running = false;
            a.cur_count = 0;
        }
    }
}

// ---------------------------------------------------------------------------
// IOAPIC
// ---------------------------------------------------------------------------
void Machine::IoApicInject(uint32_t pin, const IoApicEntry& e, uint8_t vector) {
    uint32_t dmode = (e.lo >> 8) & 7;
    uint32_t dest = (e.hi >> 24) & 0xFF;
    uint32_t targets[kMaxCpus];
    uint32_t count = 0;
    if ((e.lo >> 11) & 1) {
        // logical destination mode: broadcast to all (best effort)
        for (uint32_t i = 0; i < opt_.cpus; ++i) targets[count++] = i;
    } else {
        for (uint32_t i = 0; i < opt_.cpus; ++i) {
            if (apic_[i].id == dest || (dest == 0xFF && i == 0)) targets[count++] = i;
        }
        if (count == 0 && dest < opt_.cpus) targets[count++] = dest;
        if (count == 0) targets[count++] = 0;
    }
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t vp = targets[i];
        if (dmode == 0 || dmode == 1) {
            if (vector >= 0x10) ApicSetIrr(vp, vector);
        } else if (dmode == 4) {
            apic_[vp].nmi_pending = true;
            KickVcpu(vp);
        } else if (dmode == 5) {
            ApicInitTarget(vp);
        } else {
            LogDebug("ioapic: pin %u unsupported delivery mode %u", pin, dmode);
        }
    }
}

void Machine::IoApicEvaluatePin(uint32_t pin) {
    IoApicEntry& e = ioapic_.redir[pin];
    bool masked = (e.lo >> 16) & 1;
    bool trigLevel = (e.lo >> 15) & 1;
    if (masked) return;
    uint8_t vector = (uint8_t)(e.lo & 0xFF);
    if (trigLevel) {
        if (e.line_level && !e.remote_irr) {
            e.remote_irr = true;
            IoApicInject(pin, e, vector);
        }
    }
}

void Machine::RaiseGsi(uint32_t gsi, bool level) {
    if (gsi >= kMaxIoApicPins) return;
    IoApicEntry& e = ioapic_.redir[gsi];
    bool trigLevel = (e.lo >> 15) & 1;
    bool masked = (e.lo >> 16) & 1;
    bool activeLow = (e.lo >> 13) & 1;
    bool eff = activeLow ? !level : level;
    if (trigLevel) {
        e.line_level = eff;
        IoApicEvaluatePin(gsi);
    } else {
        if (eff && !masked) {
            IoApicInject(gsi, e, (uint8_t)(e.lo & 0xFF));
        }
    }
}

void Machine::RaiseIsaIrq(uint32_t irq, bool level) {
    if (irq < 8) {
        if (level && pic_.initialized && !(pic_.mask & (1u << irq))) {
            pic_.Raise((uint8_t)irq);
            // Try to deliver the highest priority pending PIC interrupt to the BSP.
            uint8_t pending = pic_.HighestPending();
            if (pending != 0xFF) {
                bool blocked = false;
                for (uint8_t i = 0; i < pending; ++i) {
                    if (pic_.isr & (1u << i)) { blocked = true; break; }
                }
                if (!blocked) {
                    pic_.Ack(pending);
                    apic_[0].extint_pending = true;
                    apic_[0].extint_vector = (uint8_t)(pic_.vectorBase + pending);
                    KickVcpu(0);
                }
            }
        }
    }
    // ACPI MADT ISA override: IRQ0 -> GSI2, IRQ4 -> GSI4, others map 1:1.
    uint32_t gsi = irq;
    if (irq == 0) gsi = 2;
    else if (irq == 4) gsi = 4;
    RaiseGsi(gsi, level);
}

void Machine::IoApicRead(uint32_t off, unsigned width, uint64_t& value) {
    uint32_t v = 0;
    switch (off & ~3u) {
        case 0x00: v = ioapic_.ioregsel; break;
        case 0x10: {
            uint32_t reg = ioapic_.ioregsel;
            if (reg == 0) v = (ioapic_.id & 0xF) << 24;
            else if (reg == 1) v = 0x00170011u;  // 24 pins, version 0x11
            else if (reg >= 0x10 && reg < 0x10 + kMaxIoApicPins * 2) {
                uint32_t pin = (reg - 0x10) / 2;
                bool hi = ((reg - 0x10) & 1) != 0;
                v = hi ? ioapic_.redir[pin].hi : ioapic_.redir[pin].lo;
            }
            break;
        }
        default: v = 0; break;
    }
    value = v;
}

void Machine::IoApicWrite(uint32_t off, unsigned width, uint64_t value) {
    uint32_t v = (uint32_t)value;
    switch (off & ~3u) {
        case 0x00:
            ioapic_.ioregsel = v;
            break;
        case 0x10: {
            uint32_t reg = ioapic_.ioregsel;
            if (reg == 0) {
                ioapic_.id = (v >> 24) & 0xF;
            } else if (reg >= 0x10 && reg < 0x10 + kMaxIoApicPins * 2) {
                uint32_t pin = (reg - 0x10) / 2;
                bool hi = ((reg - 0x10) & 1) != 0;
                IoApicEntry& e = ioapic_.redir[pin];
                if (hi) {
                    e.hi = v;
                } else {
                    e.lo = v & ~(1u << 14);  // remote IRR is read-only
                }
                IoApicEvaluatePin(pin);
            }
            break;
        }
        default:
            break;
    }
}

// ---------------------------------------------------------------------------
// Timer / scheduler thread
// ---------------------------------------------------------------------------
void Machine::PitTick(uint64_t nowNs) {
    if (pit_.Update(nowNs)) {
        // IRQ0 pulse.
        RaiseIsaIrq(kIsaTimerIrq, true);
        RaiseIsaIrq(kIsaTimerIrq, false);
    }
}

void Machine::TimerThreadMain() {
    while (!stop_.load(std::memory_order_acquire)) {
        // Interactive protocols can end a request without a newline and block waiting for a reply.
        if (opt_.stdinSerial && !opt_.taskVsock) (void)fflush(stdout);
        uint64_t now = NowNs();
        if (opt_.timeoutMs != 0 && now >= startNs_ + opt_.timeoutMs * 1000000ull) {
            RequestShutdown(kExitTimeout, "timeout");
            break;
        }
        uint64_t deadline = now + 1000000ull;  // 1 ms ceiling
        {
            std::lock_guard<std::recursive_mutex> lock(devMutex_);
            PitTick(now);
            ApicTimerTick(now);
            if (attached_) attached_->Pump();  // vsock echo / net loopback progress under devMutex_
            uint64_t pitNext = pit_.NextDeadlineNs(now);
            if (pitNext < deadline) deadline = pitNext;
            for (uint32_t vp = 0; vp < opt_.cpus; ++vp) {
                const ApicState& a = apic_[vp];
                if (a.timer_running && a.timer_deadline_ns < deadline) deadline = a.timer_deadline_ns;
                // Wake any vCPU that still has pending, undelivered interrupts
                // (for example because IF was clear or an interrupt shadow was active).
                bool pending = a.extint_pending || a.nmi_pending || (a.svr & 0x100 && ApicHighestVector(a.irr) >= 0);
                if (pending) KickVcpu(vp);
            }
        }
        if (stop_.load(std::memory_order_acquire)) break;
        SleepUntilNs(deadline);
    }
}

}  // namespace chrix::whp::linuxvm
