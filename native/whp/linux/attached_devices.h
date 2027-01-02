// SPDX-License-Identifier: GPL-2.0-or-later
// Optional attachment of native/whp/devices to the standalone WHP Linux VMM.
//
// `--devices` wires three virtio-mmio devices into the VMM:
//   slot 0  virtio-blk   private disk that lives only in host memory
//   slot 1  virtio-vsock in-process echo (host port 5555) and receive/sink
//                        endpoint (host port 5556)
//   slot 2  virtio-net   offline loopback of guest frames
//
// Nothing here opens a host file, socket or network interface.  The block disk
// is a BlockDisk byte vector owned by the device, the vsock endpoints are
// in-process callbacks, and the net endpoint only queues frames the guest
// transmitted back for guest receive.  Every guest memory access goes through
// the checked Dma (GuestMemory) whose OnWrite hook counts VMM-side DMA writes.
//
// All entry points are non-blocking and must be serialized by the caller (the
// VMM's device lock covers MMIO exits, pump() and IRQ callbacks).
#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "device_set.h"
#include "devices.h"
#include "mmio_bus.h"

namespace chrix::whp::linuxvm {

// Checked guest RAM view handed to the device stack as devices::GuestMemory.
class RamGuestMemory final : public devices::GuestMemory {
public:
    RamGuestMemory(uint8_t* base, size_t size) : base_(base), size_(size) {}

    bool mapped(uint64_t gpa, uint64_t len, bool write) const noexcept override;
    bool read(uint64_t gpa, void* dst, size_t len) const noexcept override;
    bool write(uint64_t gpa, const void* src, size_t len) noexcept override;

private:
    uint8_t* base_ = nullptr;
    size_t size_ = 0;
};

struct AttachedStats {
    bool block = false;
    bool vsock = false;
    bool net = false;
    uint32_t attached = 0;

    uint64_t mmio_reads = 0;
    uint64_t mmio_writes = 0;
    uint64_t mmio_rejected = 0;
    uint64_t irq_asserts = 0;
    uint64_t irq_deasserts = 0;
    uint64_t dma_writes = 0;
    uint64_t dma_write_bytes = 0;
    uint64_t pump_calls = 0;

    // virtio-blk (slot 0)
    uint64_t block_bytes = 0;
    uint64_t blk_reads = 0;
    uint64_t blk_writes = 0;
    uint64_t blk_flushes = 0;
    uint64_t blk_completions = 0;
    uint64_t blk_rejects = 0;

    // virtio-vsock (slot 1)
    uint64_t vsock_frames = 0;
    uint64_t vsock_denials = 0;
    uint64_t vsock_from_guest = 0;
    uint64_t vsock_to_guest = 0;
    uint64_t vsock_echo_connects = 0;
    uint64_t vsock_echo_closes = 0;
    uint64_t vsock_echo_packets = 0;
    uint64_t vsock_echo_bytes = 0;
    uint64_t vsock_echo_failures = 0;
    uint64_t vsock_sink_connects = 0;
    uint64_t vsock_sink_closes = 0;
    uint64_t vsock_sink_packets = 0;
    uint64_t vsock_sink_bytes = 0;

    // virtio-net (slot 2, offline loopback only)
    uint64_t net_tx_frames = 0;
    uint64_t net_rx_frames = 0;
    uint64_t net_loopback_accepted = 0;
    uint64_t net_loopback_delivered = 0;
    uint64_t net_loopback_dropped = 0;
};

class AttachedDevices {
public:
    using IrqFn = std::function<void(uint32_t gsi, bool level)>;

    struct Config {
        bool block = true;
        bool vsock = true;
        bool net = true;
        uint32_t block_mib = 16;  // private in-memory disk size (1..256)
        bool task_output = false;
    };

    // Slot layout shared by the MMIO windows, the GSI numbers and the kernel
    // command line (matches devices::DeviceSet: slot s -> 0xFEB00000 + 0x1000*s,
    // GSI 5 + s).
    struct SlotPlan {
        uint32_t slot = 0;
        uint64_t base = 0;
        uint64_t size = 0;
        uint32_t gsi = 0;
        uint32_t device_id = 0;
        const char* name = "";
    };

    static constexpr uint32_t kVsockEchoPort = 5555;
    static constexpr uint32_t kVsockSinkPort = 5556;
    static constexpr uint64_t kVsockGuestCid = 3;
    static constexpr uint32_t kMaxLoopbackFrames = 64;

    AttachedDevices(devices::GuestMemory& memory, const Config& config, IrqFn irq);
    ~AttachedDevices();

    AttachedDevices(const AttachedDevices&) = delete;
    AttachedDevices& operator=(const AttachedDevices&) = delete;

    // Occupied slots in ascending order (block, vsock, net).
    static std::vector<SlotPlan> Plan(const Config& config);
    // Kernel command line tokens for guest discovery:
    //   virtio_mmio.device=4K@0xfeb00000:5 virtio_mmio.device=4K@0xfeb01000:6 ...
    static std::string CmdlineArguments(const Config& config);

    // Adds one 4 KiB MMIO window per occupied slot to the VMM's MmioBus.
    // Returns the number of windows added.
    uint32_t AttachTo(MmioBus& bus);

    // Host-side progress for posted queues (loopback delivery, pending vsock
    // data).  Call with the VMM device lock held.
    void Pump();

    AttachedStats Stats() const;
    // Single-line key=value summary printed at VMM shutdown.
    std::string StatsLine() const;

    // Diagnostics / tests.
    devices::VirtioBlockDevice* block() const noexcept { return block_.get(); }
    devices::VirtioVsockDevice* vsock() const noexcept { return vsock_.get(); }
    devices::VirtioNetDevice* net() const noexcept { return net_.get(); }
    const Config& config() const noexcept { return cfg_; }

private:
    struct SlotPort;
    struct EchoEndpoint;
    struct SinkEndpoint;
    struct LoopEndpoint;

    void RaiseLine(uint32_t gsi, bool level);

    devices::GuestMemory& memory_;
    Config cfg_;
    IrqFn irq_;
    AttachedStats counters_;
    devices::Dma dma_;
    devices::DeviceSet set_;
    std::unique_ptr<devices::VirtioBlockDevice> block_;
    std::unique_ptr<devices::VirtioVsockDevice> vsock_;
    std::unique_ptr<devices::VirtioNetDevice> net_;
    std::unique_ptr<EchoEndpoint> echo_;
    std::unique_ptr<SinkEndpoint> sink_;
    std::unique_ptr<LoopEndpoint> loop_;
    std::vector<SlotPlan> plan_;
    std::vector<std::unique_ptr<SlotPort>> ports_;
};

}  // namespace chrix::whp::linuxvm
