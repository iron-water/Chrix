// SPDX-License-Identifier: GPL-2.0-or-later
// --devices wiring: native/whp/devices on the WHP Linux VMM's MmioBus / GSI /
// DMA path, with an in-memory private block disk, vsock echo + receive
// endpoints and an offline net loopback.  No host file, socket or interface is
// ever opened here.
#include "../attached_devices.h"

#include <cstdio>
#include <cstring>
#include <deque>
#include <span>
#include <utility>

namespace chrix::whp::linuxvm {

// ---------------------------------------------------------------------------
// RamGuestMemory: checked view of the VMM's guest RAM allocation.
// ---------------------------------------------------------------------------
bool RamGuestMemory::mapped(uint64_t gpa, uint64_t len, bool write) const noexcept {
    (void)write;
    if (base_ == nullptr) return false;
    return gpa <= size_ && len <= size_ - gpa;
}

bool RamGuestMemory::read(uint64_t gpa, void* dst, size_t len) const noexcept {
    if (!mapped(gpa, len, false)) return false;
    if (len != 0) std::memcpy(dst, base_ + static_cast<size_t>(gpa), len);
    return true;
}

bool RamGuestMemory::write(uint64_t gpa, const void* src, size_t len) noexcept {
    if (!mapped(gpa, len, true)) return false;
    if (len != 0) std::memcpy(base_ + static_cast<size_t>(gpa), src, len);
    return true;
}

// ---------------------------------------------------------------------------
// vsock endpoints: echo (port 5555) and receive/sink (port 5556).
// ---------------------------------------------------------------------------
struct AttachedDevices::EchoEndpoint final : devices::VsockEndpoint {
    explicit EchoEndpoint(devices::VirtioVsockDevice& device) : device(device) {}

    bool on_connect(uint32_t, uint32_t) override {
        ++connects;
        return true;
    }
    void on_data(uint32_t guest_port, uint32_t host_port, std::span<const uint8_t> data) override {
        ++packets;
        bytes += data.size();
        if (!device.send(host_port, guest_port, data)) ++send_failures;
    }
    void on_close(uint32_t, uint32_t, bool) override { ++closes; }

    devices::VirtioVsockDevice& device;
    uint64_t connects = 0;
    uint64_t closes = 0;
    uint64_t packets = 0;
    uint64_t bytes = 0;
    uint64_t send_failures = 0;
};

struct AttachedDevices::SinkEndpoint final : devices::VsockEndpoint {
    bool task_output = false;
    bool on_connect(uint32_t, uint32_t) override {
        // The init process connects before executing any caller payload. Never accept a second writer.
        if (task_output && connects != 0) return false;
        ++connects;
        return true;
    }
    void on_data(uint32_t, uint32_t, std::span<const uint8_t> data) override {
        ++packets;
        bytes += data.size();
        if (task_output && bytes <= 2 * 1024 * 1024) {
            (void)fwrite(data.data(), 1, data.size(), stdout);
            (void)fflush(stdout);
        }
    }
    void on_close(uint32_t, uint32_t, bool) override { ++closes; }

    uint64_t connects = 0;
    uint64_t closes = 0;
    uint64_t packets = 0;
    uint64_t bytes = 0;
};

// ---------------------------------------------------------------------------
// Offline net endpoint: every valid frame the guest transmits is queued and
// handed back to the guest's receive queue.  Frames are never forwarded to a
// host interface, and frames that overflow the bounded queue are dropped (the
// guest transmit is still completed so its queue does not wedge).
// ---------------------------------------------------------------------------
struct AttachedDevices::LoopEndpoint final : devices::NetEndpoint {
    explicit LoopEndpoint(size_t max_frames) : max_frames(max_frames) {}

    bool transmit(std::span<const uint8_t> frame) override {
        if (frame.size() < devices::VirtioNetDevice::kMinFrame ||
            frame.size() > devices::VirtioNetDevice::kMaxFrame) {
            ++dropped;
            return true;
        }
        if (queue.size() >= max_frames) {
            ++dropped;
            return true;
        }
        queue.emplace_back(frame.begin(), frame.end());
        ++accepted;
        return true;
    }

    bool receive(std::vector<uint8_t>& frame) override {
        if (queue.empty()) return false;
        frame = std::move(queue.front());
        queue.pop_front();
        ++delivered;
        return true;
    }

    std::deque<std::vector<uint8_t>> queue;
    size_t max_frames = 0;
    uint64_t accepted = 0;
    uint64_t delivered = 0;
    uint64_t dropped = 0;
};

// ---------------------------------------------------------------------------
// SlotPort: bridges the VMM MmioBus window of one slot to devices::DeviceSet.
// ---------------------------------------------------------------------------
struct AttachedDevices::SlotPort final : MmioDevice {
    SlotPort(AttachedDevices* owner, uint32_t slot, uint32_t gsi,
             devices::VirtioMmioDevice* device)
        : owner(owner), slot(slot), gsi(gsi), device(device) {}

    uint64_t read(uint64_t offset, unsigned width) override {
        uint32_t value = 0;
        if ((width != 1 && width != 2 && width != 4) || offset >= devices::mmio::kWindowSize) {
            ++owner->counters_.mmio_rejected;
            return 0;
        }
        if (owner->set_.mmio_read(slot, static_cast<uint32_t>(offset), width, value)) {
            ++owner->counters_.mmio_reads;
            return value;
        }
        ++owner->counters_.mmio_rejected;
        return 0;
    }

    void write(uint64_t offset, unsigned width, uint64_t value) override {
        if ((width != 1 && width != 2 && width != 4) || offset >= devices::mmio::kWindowSize) {
            ++owner->counters_.mmio_rejected;
            return;
        }
        if (!owner->set_.mmio_write(slot, static_cast<uint32_t>(offset), width,
                                    static_cast<uint32_t>(value))) {
            ++owner->counters_.mmio_rejected;
            return;
        }
        ++owner->counters_.mmio_writes;
        // If new interrupt bits arrived while the guest driver was acknowledging
        // (InterruptACK) the interrupt status stays non-zero, so the level line
        // never dropped and the device stack sees no new edge.  Re-notify the
        // GSI so an edge-programmed IOAPIC pin still receives the new work; for
        // a level-programmed pin this is idempotent (remote IRR blocks it until
        // EOI, after which IoApicEvaluatePin re-injects the still-high line).
        if (offset == devices::mmio::kInterruptAck && device != nullptr &&
            device->irq_asserted()) {
            owner->RaiseLine(gsi, true);
        }
    }

    AttachedDevices* owner = nullptr;
    uint32_t slot = 0;
    uint32_t gsi = 0;
    devices::VirtioMmioDevice* device = nullptr;
};

// ---------------------------------------------------------------------------
// AttachedDevices
// ---------------------------------------------------------------------------
AttachedDevices::AttachedDevices(devices::GuestMemory& memory, const Config& config, IrqFn irq)
    : memory_(memory), cfg_(config), irq_(std::move(irq)) {
    if (cfg_.block_mib == 0) cfg_.block_mib = 1;
    if (cfg_.block_mib > 256) cfg_.block_mib = 256;

    dma_.attach(&memory_, [this](uint64_t, uint64_t len) {
        ++counters_.dma_writes;
        counters_.dma_write_bytes += len;
    });
    set_.set_irq([this](uint32_t gsi, bool level) { RaiseLine(gsi, level); });

    if (cfg_.block) {
        block_ = std::make_unique<devices::VirtioBlockDevice>(
            dma_, devices::BlockDisk(static_cast<uint64_t>(cfg_.block_mib) << 20));
        set_.attach_block(*block_);
    }
    if (cfg_.vsock) {
        vsock_ = std::make_unique<devices::VirtioVsockDevice>(dma_, kVsockGuestCid);
        echo_ = std::make_unique<EchoEndpoint>(*vsock_);
        sink_ = std::make_unique<SinkEndpoint>();
        sink_->task_output = cfg_.task_output;
        if (!cfg_.task_output) vsock_->listen(kVsockEchoPort, echo_.get());
        vsock_->listen(kVsockSinkPort, sink_.get());
        set_.attach_vsock(*vsock_);
    }
    if (cfg_.net) {
        net_ = std::make_unique<devices::VirtioNetDevice>(dma_);
        loop_ = std::make_unique<LoopEndpoint>(kMaxLoopbackFrames);
        net_->set_endpoint(loop_.get());
        set_.attach_net(*net_);
    }

    plan_ = Plan(cfg_);
    for (const SlotPlan& p : plan_) {
        devices::VirtioMmioDevice* dev = nullptr;
        switch (p.slot) {
            case devices::kSlotBlock: dev = block_.get(); break;
            case devices::kSlotVsock: dev = vsock_.get(); break;
            case devices::kSlotNet: dev = net_.get(); break;
            default: break;
        }
        ports_.push_back(std::make_unique<SlotPort>(this, p.slot, p.gsi, dev));
    }
}

AttachedDevices::~AttachedDevices() = default;

std::vector<AttachedDevices::SlotPlan> AttachedDevices::Plan(const Config& config) {
    std::vector<SlotPlan> out;
    auto add = [&](uint32_t slot, uint32_t device_id, const char* name) {
        SlotPlan p;
        p.slot = slot;
        p.base = devices::DeviceSet::slot_base(slot);
        p.size = devices::mmio::kWindowSize;
        p.gsi = devices::DeviceSet::slot_gsi(slot);
        p.device_id = device_id;
        p.name = name;
        out.push_back(p);
    };
    if (config.block) add(devices::kSlotBlock, devices::VirtioBlockDevice::kDeviceId, "block");
    if (config.vsock) add(devices::kSlotVsock, devices::VirtioVsockDevice::kDeviceId, "vsock");
    if (config.net) add(devices::kSlotNet, devices::VirtioNetDevice::kDeviceId, "net");
    return out;
}

std::string AttachedDevices::CmdlineArguments(const Config& config) {
    std::string out;
    for (const SlotPlan& p : Plan(config)) {
        char buf[80];
        std::snprintf(buf, sizeof buf, "virtio_mmio.device=4K@0x%llx:%u",
                      static_cast<unsigned long long>(p.base), p.gsi);
        if (!out.empty()) out.push_back(' ');
        out += buf;
    }
    return out;
}

uint32_t AttachedDevices::AttachTo(MmioBus& bus) {
    uint32_t added = 0;
    const size_t n = plan_.size() < ports_.size() ? plan_.size() : ports_.size();
    for (size_t i = 0; i < n; ++i) {
        bus.Add(plan_[i].base, plan_[i].size, ports_[i].get());
        ++added;
    }
    return added;
}

void AttachedDevices::Pump() {
    ++counters_.pump_calls;
    set_.pump();
}

void AttachedDevices::RaiseLine(uint32_t gsi, bool level) {
    if (level) ++counters_.irq_asserts;
    else ++counters_.irq_deasserts;
    if (irq_) irq_(gsi, level);
}

AttachedStats AttachedDevices::Stats() const {
    AttachedStats s = counters_;
    s.block = block_ != nullptr;
    s.vsock = vsock_ != nullptr;
    s.net = net_ != nullptr;
    s.attached = set_.count();
    if (block_) {
        s.block_bytes = block_->disk().size_bytes();
        s.blk_reads = block_->reads();
        s.blk_writes = block_->writes();
        s.blk_flushes = block_->flushes();
        s.blk_completions = block_->completions();
        s.blk_rejects = block_->rejects();
    }
    if (vsock_) {
        s.vsock_frames = vsock_->frames();
        s.vsock_denials = vsock_->denials();
        s.vsock_from_guest = vsock_->bytes_from_guest();
        s.vsock_to_guest = vsock_->bytes_to_guest();
    }
    if (echo_) {
        s.vsock_echo_connects = echo_->connects;
        s.vsock_echo_closes = echo_->closes;
        s.vsock_echo_packets = echo_->packets;
        s.vsock_echo_bytes = echo_->bytes;
        s.vsock_echo_failures = echo_->send_failures;
    }
    if (sink_) {
        s.vsock_sink_connects = sink_->connects;
        s.vsock_sink_closes = sink_->closes;
        s.vsock_sink_packets = sink_->packets;
        s.vsock_sink_bytes = sink_->bytes;
    }
    if (net_) {
        s.net_tx_frames = net_->tx_frames();
        s.net_rx_frames = net_->rx_frames();
    }
    if (loop_) {
        s.net_loopback_accepted = loop_->accepted;
        s.net_loopback_delivered = loop_->delivered;
        s.net_loopback_dropped = loop_->dropped;
    }
    return s;
}

std::string AttachedDevices::StatsLine() const {
    const AttachedStats s = Stats();
    std::string out;
    auto kv = [&out](const char* key, uint64_t value) {
        if (!out.empty()) out.push_back(' ');
        out += key;
        out.push_back('=');
        out += std::to_string(value);
    };
    kv("attached", s.attached);
    kv("block", s.block ? 1u : 0u);
    kv("vsock", s.vsock ? 1u : 0u);
    kv("net", s.net ? 1u : 0u);
    kv("block_bytes", s.block_bytes);
    kv("mmio_reads", s.mmio_reads);
    kv("mmio_writes", s.mmio_writes);
    kv("mmio_rejected", s.mmio_rejected);
    kv("irq_asserts", s.irq_asserts);
    kv("irq_deasserts", s.irq_deasserts);
    kv("dma_writes", s.dma_writes);
    kv("dma_bytes", s.dma_write_bytes);
    kv("pump_calls", s.pump_calls);
    kv("blk_reads", s.blk_reads);
    kv("blk_writes", s.blk_writes);
    kv("blk_flushes", s.blk_flushes);
    kv("blk_completions", s.blk_completions);
    kv("blk_rejects", s.blk_rejects);
    kv("vsock_frames", s.vsock_frames);
    kv("vsock_denials", s.vsock_denials);
    kv("vsock_from_guest", s.vsock_from_guest);
    kv("vsock_to_guest", s.vsock_to_guest);
    kv("vsock_echo_connects", s.vsock_echo_connects);
    kv("vsock_echo_closes", s.vsock_echo_closes);
    kv("vsock_echo_packets", s.vsock_echo_packets);
    kv("vsock_echo_bytes", s.vsock_echo_bytes);
    kv("vsock_echo_failures", s.vsock_echo_failures);
    kv("vsock_sink_connects", s.vsock_sink_connects);
    kv("vsock_sink_closes", s.vsock_sink_closes);
    kv("vsock_sink_packets", s.vsock_sink_packets);
    kv("vsock_sink_bytes", s.vsock_sink_bytes);
    kv("net_tx_frames", s.net_tx_frames);
    kv("net_rx_frames", s.net_rx_frames);
    kv("net_loopback_accepted", s.net_loopback_accepted);
    kv("net_loopback_delivered", s.net_loopback_delivered);
    kv("net_loopback_dropped", s.net_loopback_dropped);
    return out;
}

}  // namespace chrix::whp::linuxvm
