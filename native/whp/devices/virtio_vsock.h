// SPDX-License-Identifier: GPL-2.0-or-later
// Virtio-vsock (device id 19) with the stream data queues, the event/control
// queue and pluggable host-side endpoints.
//
//   queue 0  RX     guest-posted buffers for host -> guest packets
//   queue 1  TX     guest -> host packets
//   queue 2  event  device -> guest transport events (VIRTIO_VSOCK_EVENT_TRANSPORT_RESET)
//
// Host CID is 2; the guest CID is exposed through device config.  A host port
// endpoint is attached with listen(port, endpoint).  The guest agent control
// channel uses the 4-byte length-prefixed request/reply wire format provided
// by VsockMessageChannel.
#pragma once

#include <array>
#include <cstdint>
#include <deque>
#include <functional>
#include <span>
#include <utility>
#include <vector>

#include "virtio_mmio.h"

namespace chrix::whp::devices {

struct VsockHeader {
    uint64_t src_cid = 0;
    uint64_t dst_cid = 0;
    uint32_t src_port = 0;
    uint32_t dst_port = 0;
    uint32_t len = 0;
    uint16_t type = 0;
    uint16_t op = 0;
    uint32_t flags = 0;
    uint32_t buf_alloc = 0;
    uint32_t fwd_cnt = 0;
};
VsockHeader parse_vsock_header(const uint8_t* data) noexcept;
void store_vsock_header(uint8_t* out, const VsockHeader& header) noexcept;

// Host-side endpoint for a vsock port.  Callbacks are invoked synchronously
// from the device's TX/RX paths; an endpoint may call device.send()/close()
// from on_data().  on_connect() runs before the flow exists, so a connection
// cannot send until on_data()/on_connected().
class VsockEndpoint {
public:
    virtual ~VsockEndpoint() = default;
    // Guest connected from `guest_port` to `host_port`.  Return false to reject
    // the connection (the device answers with RST).
    virtual bool on_connect(uint32_t guest_port, uint32_t host_port) {
        (void)guest_port;
        (void)host_port;
        return true;
    }
    // Guest stream payload (no vsock header).
    virtual void on_data(uint32_t guest_port, uint32_t host_port, std::span<const uint8_t> data) {
        (void)guest_port;
        (void)host_port;
        (void)data;
    }
    // Guest half-closed: `guest_read_closed` means the guest will not read more
    // (host must stop sending); `guest_write_closed` means the guest will not
    // send more.
    virtual void on_shutdown(uint32_t guest_port, uint32_t host_port, bool guest_read_closed,
                             bool guest_write_closed) {
        (void)guest_port;
        (void)host_port;
        (void)guest_read_closed;
        (void)guest_write_closed;
    }
    // Guest credit update (buf_alloc / fwd_cnt).
    virtual void on_credit(uint32_t guest_port, uint32_t host_port, uint32_t buf_alloc,
                           uint32_t fwd_cnt) {
        (void)guest_port;
        (void)host_port;
        (void)buf_alloc;
        (void)fwd_cnt;
    }
    // Flow removed; `reset` is true for RST, shutdown completion or device reset.
    virtual void on_close(uint32_t guest_port, uint32_t host_port, bool reset) {
        (void)guest_port;
        (void)host_port;
        (void)reset;
    }
};

class VirtioVsockDevice final : public VirtioMmioDevice {
public:
    static constexpr uint32_t kDeviceId = 19;
    static constexpr uint32_t kRxQueue = 0;
    static constexpr uint32_t kTxQueue = 1;
    static constexpr uint32_t kEventQueue = 2;
    static constexpr uint64_t kHostCid = 2;
    static constexpr uint32_t kHeaderSize = 44;
    static constexpr uint32_t kStreamType = 1;
    static constexpr uint32_t kWindow = 256 * 1024;
    static constexpr uint32_t kChunk = 4096;
    static constexpr uint32_t kMaxFlows = 64;
    static constexpr uint32_t kMaxControlPackets = 256;

    static constexpr uint16_t kOpRequest = 1;
    static constexpr uint16_t kOpResponse = 2;
    static constexpr uint16_t kOpRst = 3;
    static constexpr uint16_t kOpShutdown = 4;
    static constexpr uint16_t kOpRw = 5;
    static constexpr uint16_t kOpCreditUpdate = 6;
    static constexpr uint16_t kOpCreditRequest = 7;

    static constexpr uint32_t kShutdownReceive = 1; // guest will not read any more
    static constexpr uint32_t kShutdownSend = 2;    // guest will not send any more
    static constexpr uint32_t kEventTransportReset = 0;

    explicit VirtioVsockDevice(const Dma& dma, uint64_t guest_cid = 3);

    uint64_t guest_cid() const noexcept { return guest_cid_; }
    void set_guest_cid(uint64_t cid);

    // Attach (or detach with nullptr) an endpoint to a host port.
    void listen(uint32_t host_port, VsockEndpoint* endpoint);
    VsockEndpoint* endpoint_for(uint32_t host_port) const noexcept;

    // Host -> guest stream data on an established connection.
    bool send(uint32_t host_port, uint32_t guest_port, std::span<const uint8_t> data);
    // Host closes a connection (queues RST when `reset`).
    void close(uint32_t host_port, uint32_t guest_port, bool reset = true);
    // Queue a transport reset event for the event queue.
    void request_transport_reset();

    size_t flow_count() const noexcept { return flows_.size(); }
    bool has_flow(uint32_t host_port, uint32_t guest_port) const noexcept;
    size_t pending_control() const noexcept { return control_.size(); }
    uint64_t frames() const noexcept { return frames_; }
    uint64_t denials() const noexcept { return denials_; }
    uint64_t bytes_from_guest() const noexcept { return bytes_from_guest_; }
    uint64_t bytes_to_guest() const noexcept { return bytes_to_guest_; }

protected:
    Outcome handle(uint32_t queue_index, RingChain& chain) override;
    uint32_t read_config(uint32_t offset, unsigned width) const override;
    void reset_device() override;

private:
    using PacketHeader = std::array<uint8_t, kHeaderSize>;

    struct Flow {
        uint32_t host_port = 0;
        uint32_t guest_port = 0;
        VsockEndpoint* endpoint = nullptr;
        bool guest_reading = true; // host may send stream data to the guest
        bool guest_writing = true; // guest may send stream data to the host
        uint32_t forward = 0;      // bytes forwarded to the endpoint (our fwd_cnt)
        uint32_t sent = 0;         // stream payload bytes sent to the guest
        uint32_t peer_forward = 0; // guest fwd_cnt from its latest packet
        uint32_t peer_window = 0;  // guest buf_alloc from its latest packet
        uint32_t queued = 0;       // bytes in outbound not yet sent
        std::deque<std::vector<uint8_t>> outbound;
        size_t outbound_offset = 0;
    };

    Outcome handle_tx(RingChain& chain);
    Outcome handle_rx(RingChain& chain);
    Outcome handle_event(RingChain& chain);

    Flow* find_flow(uint32_t host_port, uint32_t guest_port) noexcept;
    void remove_flow(Flow* flow, bool reset, bool notify_endpoint);
    void queue_control(uint32_t host_port, uint32_t guest_port, uint16_t op, uint32_t fwd_cnt);
    void discard_control(uint32_t host_port, uint32_t guest_port);
    void write_header(uint8_t* out, uint32_t host_port, uint32_t guest_port, uint16_t op,
                      uint32_t payload_len, uint32_t fwd_cnt) const;

    uint64_t guest_cid_ = 3;
    std::deque<Flow> flows_;
    std::deque<PacketHeader> control_;
    std::vector<std::pair<uint32_t, VsockEndpoint*>> ports_;
    bool event_reset_pending_ = false;
    size_t rr_ = 0;

    uint64_t frames_ = 0;
    uint64_t denials_ = 0;
    uint64_t bytes_from_guest_ = 0;
    uint64_t bytes_to_guest_ = 0;
};

// Length-prefixed request/reply adapter for one host port, matching the guest
// agent control wire format: guest -> host [le32 len][request], host -> guest
// [le32 len][reply].  The handler runs synchronously on the device thread.
class VsockMessageChannel final : public VsockEndpoint {
public:
    using Handler = std::function<std::vector<uint8_t>(std::span<const uint8_t> request)>;

    VsockMessageChannel(VirtioVsockDevice& device, uint32_t host_port,
                        uint32_t max_message = VirtioVsockDevice::kWindow - 4);

    void set_handler(Handler handler) { handler_ = std::move(handler); }
    uint64_t requests() const noexcept { return requests_; }
    size_t open_partials() const noexcept { return partials_.size(); }

    bool on_connect(uint32_t guest_port, uint32_t host_port) override;
    void on_data(uint32_t guest_port, uint32_t host_port, std::span<const uint8_t> data) override;
    void on_close(uint32_t guest_port, uint32_t host_port, bool reset) override;

private:
    struct Partial {
        uint32_t length = 0;
        uint32_t have_length = 0;
        std::vector<uint8_t> body;
    };

    Partial* partial_for(uint32_t guest_port);
    void drop_partial(uint32_t guest_port);

    VirtioVsockDevice& device_;
    uint32_t host_port_;
    uint32_t max_message_;
    Handler handler_;
    std::vector<std::pair<uint32_t, Partial>> partials_;
    uint64_t requests_ = 0;
};

} // namespace chrix::whp::devices
