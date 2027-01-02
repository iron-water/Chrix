// SPDX-License-Identifier: GPL-2.0-or-later
#include "virtio_vsock.h"

#include <algorithm>
#include <cstring>

namespace chrix::whp::devices {

VsockHeader parse_vsock_header(const uint8_t* data) noexcept {
    VsockHeader h;
    h.src_cid = load_le64(data);
    h.dst_cid = load_le64(data + 8);
    h.src_port = load_le32(data + 16);
    h.dst_port = load_le32(data + 20);
    h.len = load_le32(data + 24);
    h.type = load_le16(data + 28);
    h.op = load_le16(data + 30);
    h.flags = load_le32(data + 32);
    h.buf_alloc = load_le32(data + 36);
    h.fwd_cnt = load_le32(data + 40);
    return h;
}

void store_vsock_header(uint8_t* out, const VsockHeader& h) noexcept {
    store_le64(out, h.src_cid);
    store_le64(out + 8, h.dst_cid);
    store_le32(out + 16, h.src_port);
    store_le32(out + 20, h.dst_port);
    store_le32(out + 24, h.len);
    store_le16(out + 28, h.type);
    store_le16(out + 30, h.op);
    store_le32(out + 32, h.flags);
    store_le32(out + 36, h.buf_alloc);
    store_le32(out + 40, h.fwd_cnt);
}

VirtioVsockDevice::VirtioVsockDevice(const Dma& dma, uint64_t guest_cid)
    : VirtioMmioDevice(kDeviceId, 3, 0, dma), guest_cid_(guest_cid) {}

void VirtioVsockDevice::set_guest_cid(uint64_t cid) {
    if (cid == guest_cid_) return;
    guest_cid_ = cid;
    mark_config_changed();
}

uint32_t VirtioVsockDevice::read_config(uint32_t offset, unsigned width) const {
    uint8_t config[8];
    store_le64(config, guest_cid_);
    if (uint64_t(offset) + width > sizeof(config)) return 0;
    switch (width) {
        case 1: return config[offset];
        case 2: return load_le16(config + offset);
        default: return load_le32(config + offset);
    }
}

void VirtioVsockDevice::listen(uint32_t host_port, VsockEndpoint* endpoint) {
    for (auto it = ports_.begin(); it != ports_.end(); ++it) {
        if (it->first != host_port) continue;
        if (endpoint == nullptr) ports_.erase(it);
        else it->second = endpoint;
        return;
    }
    if (endpoint != nullptr) ports_.emplace_back(host_port, endpoint);
}

VsockEndpoint* VirtioVsockDevice::endpoint_for(uint32_t host_port) const noexcept {
    for (const auto& entry : ports_)
        if (entry.first == host_port) return entry.second;
    return nullptr;
}

VirtioVsockDevice::Flow* VirtioVsockDevice::find_flow(uint32_t host_port,
                                                      uint32_t guest_port) noexcept {
    for (Flow& flow : flows_)
        if (flow.host_port == host_port && flow.guest_port == guest_port) return &flow;
    return nullptr;
}

bool VirtioVsockDevice::has_flow(uint32_t host_port, uint32_t guest_port) const noexcept {
    for (const Flow& flow : flows_)
        if (flow.host_port == host_port && flow.guest_port == guest_port) return true;
    return false;
}

void VirtioVsockDevice::write_header(uint8_t* out, uint32_t host_port, uint32_t guest_port,
                                     uint16_t op, uint32_t payload_len, uint32_t fwd_cnt) const {
    VsockHeader h;
    h.src_cid = kHostCid;
    h.dst_cid = guest_cid_;
    h.src_port = host_port;
    h.dst_port = guest_port;
    h.len = payload_len;
    h.type = kStreamType;
    h.op = op;
    h.flags = 0;
    h.buf_alloc = kWindow;
    h.fwd_cnt = fwd_cnt;
    store_vsock_header(out, h);
}

void VirtioVsockDevice::queue_control(uint32_t host_port, uint32_t guest_port, uint16_t op,
                                      uint32_t fwd_cnt) {
    if (control_.size() >= kMaxControlPackets) return;
    PacketHeader packet;
    write_header(packet.data(), host_port, guest_port, op, 0, fwd_cnt);
    control_.push_back(packet);
}

void VirtioVsockDevice::discard_control(uint32_t host_port, uint32_t guest_port) {
    control_.erase(std::remove_if(control_.begin(), control_.end(),
                                  [&](const PacketHeader& p) {
                                      return load_le32(p.data() + 16) == host_port &&
                                             load_le32(p.data() + 20) == guest_port;
                                  }),
                   control_.end());
}

void VirtioVsockDevice::remove_flow(Flow* flow, bool reset, bool notify_endpoint) {
    const uint32_t host_port = flow->host_port;
    const uint32_t guest_port = flow->guest_port;
    VsockEndpoint* endpoint = flow->endpoint;
    const uint32_t forward = flow->forward;
    for (auto it = flows_.begin(); it != flows_.end(); ++it) {
        if (&*it == flow) {
            flows_.erase(it);
            break;
        }
    }
    discard_control(host_port, guest_port);
    if (reset) queue_control(host_port, guest_port, kOpRst, forward);
    if (notify_endpoint && endpoint != nullptr) endpoint->on_close(guest_port, host_port, reset);
}

void VirtioVsockDevice::reset_device() {
    std::deque<Flow> flows = std::move(flows_);
    flows_.clear();
    control_.clear();
    event_reset_pending_ = false;
    rr_ = 0;
    for (Flow& flow : flows) {
        if (flow.endpoint != nullptr) flow.endpoint->on_close(flow.guest_port, flow.host_port, true);
    }
}

bool VirtioVsockDevice::send(uint32_t host_port, uint32_t guest_port,
                             std::span<const uint8_t> data) {
    Flow* flow = find_flow(host_port, guest_port);
    if (flow == nullptr || !flow->guest_reading) return false;
    if (data.size() > kWindow || flow->queued > kWindow - data.size()) return false;
    if (!data.empty()) {
        flow->outbound.emplace_back(data.begin(), data.end());
        flow->queued += static_cast<uint32_t>(data.size());
    }
    pump_queue(kRxQueue);
    return true;
}

void VirtioVsockDevice::close(uint32_t host_port, uint32_t guest_port, bool reset) {
    Flow* flow = find_flow(host_port, guest_port);
    if (flow == nullptr) return;
    remove_flow(flow, reset, true);
    pump_queue(kRxQueue);
}

void VirtioVsockDevice::request_transport_reset() {
    event_reset_pending_ = true;
    pump_queue(kEventQueue);
}

VirtioMmioDevice::Outcome VirtioVsockDevice::handle(uint32_t queue_index, RingChain& chain) {
    switch (queue_index) {
        case kRxQueue: return handle_rx(chain);
        case kTxQueue: return handle_tx(chain);
        case kEventQueue: return handle_event(chain);
        default: return Outcome::malformed();
    }
}

VirtioMmioDevice::Outcome VirtioVsockDevice::handle_event(RingChain& chain) {
    if (chain.readable_bytes() != 0) return Outcome::malformed();
    if (chain.writable_bytes() < 4) return Outcome::malformed();
    if (!event_reset_pending_) return Outcome::busy();
    uint8_t event[4] = {};
    store_le32(event, kEventTransportReset);
    if (!chain.write(dma(), event, 4)) return Outcome::malformed();
    event_reset_pending_ = false;
    return Outcome::completed(4);
}

VirtioMmioDevice::Outcome VirtioVsockDevice::handle_rx(RingChain& chain) {
    if (chain.readable_bytes() != 0) return Outcome::malformed();
    const uint32_t writable = chain.writable_bytes();
    if (writable < kHeaderSize) return Outcome::malformed();
    const uint32_t room = writable - kHeaderSize;

    if (!control_.empty()) {
        if (!chain.write(dma(), control_.front().data(), kHeaderSize)) return Outcome::malformed();
        control_.pop_front();
        return Outcome::completed(kHeaderSize);
    }

    if (flows_.empty()) return Outcome::busy();
    const size_t count = flows_.size();
    for (size_t i = 0; i < count; ++i) {
        Flow& flow = flows_[(rr_ + i) % count];
        if (!flow.guest_reading || flow.queued == 0) continue;
        const uint32_t outstanding = flow.sent - flow.peer_forward;
        if (outstanding >= flow.peer_window) continue;
        if (room == 0) {
            // Header-only credit update; it carries no stream byte.
            PacketHeader packet;
            write_header(packet.data(), flow.host_port, flow.guest_port, kOpCreditUpdate, 0,
                         flow.forward);
            if (!chain.write(dma(), packet.data(), kHeaderSize)) return Outcome::malformed();
            return Outcome::completed(kHeaderSize);
        }
        const std::vector<uint8_t>& chunk = flow.outbound.front();
        uint32_t n = std::min(room, kChunk);
        n = std::min<uint32_t>(n, static_cast<uint32_t>(chunk.size() - flow.outbound_offset));
        n = std::min<uint32_t>(n, flow.peer_window - outstanding);
        if (n == 0) continue;

        uint8_t packet[kHeaderSize + kChunk];
        write_header(packet, flow.host_port, flow.guest_port, kOpRw, n, flow.forward);
        std::memcpy(packet + kHeaderSize, chunk.data() + flow.outbound_offset, n);
        if (!chain.write(dma(), packet, kHeaderSize + n)) return Outcome::malformed();

        flow.sent += n;
        flow.outbound_offset += n;
        flow.queued -= n;
        if (flow.outbound_offset == chunk.size()) {
            flow.outbound.pop_front();
            flow.outbound_offset = 0;
        }
        rr_ = (rr_ + i + 1) % count;
        bytes_to_guest_ += n;
        return Outcome::completed(kHeaderSize + n);
    }
    return Outcome::busy();
}

VirtioMmioDevice::Outcome VirtioVsockDevice::handle_tx(RingChain& chain) {
    if (chain.writable_bytes() != 0) return Outcome::malformed();
    const uint32_t readable = chain.readable_bytes();
    if (readable < kHeaderSize || readable > kWindow + kHeaderSize) return Outcome::malformed();
    if (control_.size() >= kMaxControlPackets) return Outcome::busy();

    std::vector<uint8_t> packet(readable);
    if (!chain.read(dma(), packet)) return Outcome::malformed();
    const VsockHeader h = parse_vsock_header(packet.data());
    if (h.len != readable - kHeaderSize) return Outcome::malformed();
    ++frames_;

    const uint32_t guest_port = h.src_port;
    const uint32_t host_port = h.dst_port;
    Flow* flow = find_flow(host_port, guest_port);
    VsockEndpoint* endpoint = endpoint_for(host_port);
    if (h.src_cid != guest_cid_ || h.dst_cid != kHostCid || h.type != kStreamType ||
        endpoint == nullptr) {
        ++denials_;
        if (h.op != kOpRst) queue_control(host_port, guest_port, kOpRst, 0);
        return Outcome::completed(0);
    }

    if (h.op == kOpRequest) {
        if (flow != nullptr) {
            remove_flow(flow, true, true);
            return Outcome::completed(0);
        }
        discard_control(host_port, guest_port);
        if (flows_.size() >= kMaxFlows) {
            queue_control(host_port, guest_port, kOpRst, 0);
            return Outcome::completed(0);
        }
        if (!endpoint->on_connect(guest_port, host_port)) {
            queue_control(host_port, guest_port, kOpRst, 0);
            return Outcome::completed(0);
        }
        Flow fresh;
        fresh.host_port = host_port;
        fresh.guest_port = guest_port;
        fresh.endpoint = endpoint;
        fresh.peer_window = h.buf_alloc;
        fresh.peer_forward = h.fwd_cnt;
        flows_.push_back(std::move(fresh));
        queue_control(host_port, guest_port, kOpResponse, 0);
        return Outcome::completed(0);
    }

    if (flow == nullptr) {
        if (h.op != kOpRst) queue_control(host_port, guest_port, kOpRst, 0);
        return Outcome::completed(0);
    }
    flow->peer_forward = h.fwd_cnt;
    flow->peer_window = h.buf_alloc;

    if (h.op == kOpRst) {
        remove_flow(flow, false, true);
        return Outcome::completed(0);
    }
    if (h.op == kOpShutdown) {
        const bool rcv_closed = (h.flags & kShutdownReceive) != 0;
        const bool send_closed = (h.flags & kShutdownSend) != 0;
        if (rcv_closed) flow->guest_reading = false;
        if (send_closed) {
            flow->guest_writing = false;
            flow->outbound.clear();
            flow->outbound_offset = 0;
            flow->queued = 0;
        }
        const bool fully_closed = !flow->guest_reading && !flow->guest_writing;
        VsockEndpoint* ep = flow->endpoint;
        if (ep != nullptr) ep->on_shutdown(guest_port, host_port, rcv_closed, send_closed);
        if (fully_closed) {
            Flow* again = find_flow(host_port, guest_port);
            if (again != nullptr) remove_flow(again, true, true);
        }
        return Outcome::completed(0);
    }
    if (h.op == kOpCreditUpdate) {
        VsockEndpoint* ep = flow->endpoint;
        if (ep != nullptr) ep->on_credit(guest_port, host_port, h.buf_alloc, h.fwd_cnt);
        return Outcome::completed(0);
    }
    if (h.op == kOpCreditRequest) {
        queue_control(host_port, guest_port, kOpCreditUpdate, flow->forward);
        return Outcome::completed(0);
    }
    if (h.op != kOpRw || !flow->guest_writing) {
        remove_flow(flow, true, true);
        return Outcome::completed(0);
    }

    const uint32_t payload_len = h.len;
    if (payload_len != 0) {
        flow->forward += payload_len;
        bytes_from_guest_ += payload_len;
        VsockEndpoint* ep = flow->endpoint;
        const uint32_t hp = flow->host_port;
        const uint32_t gp = flow->guest_port;
        if (ep != nullptr)
            ep->on_data(gp, hp, std::span<const uint8_t>(packet.data() + kHeaderSize, payload_len));
    }
    return Outcome::completed(0);
}

// --- VsockMessageChannel -------------------------------------------------

VsockMessageChannel::VsockMessageChannel(VirtioVsockDevice& device, uint32_t host_port,
                                         uint32_t max_message)
    : device_(device), host_port_(host_port), max_message_(max_message) {}

bool VsockMessageChannel::on_connect(uint32_t guest_port, uint32_t host_port) {
    (void)guest_port;
    (void)host_port;
    return true;
}

VsockMessageChannel::Partial* VsockMessageChannel::partial_for(uint32_t guest_port) {
    for (auto& entry : partials_)
        if (entry.first == guest_port) return &entry.second;
    partials_.emplace_back(guest_port, Partial{});
    return &partials_.back().second;
}

void VsockMessageChannel::drop_partial(uint32_t guest_port) {
    for (auto it = partials_.begin(); it != partials_.end(); ++it) {
        if (it->first == guest_port) {
            partials_.erase(it);
            return;
        }
    }
}

void VsockMessageChannel::on_close(uint32_t guest_port, uint32_t host_port, bool reset) {
    (void)host_port;
    (void)reset;
    drop_partial(guest_port);
}

void VsockMessageChannel::on_data(uint32_t guest_port, uint32_t host_port,
                                  std::span<const uint8_t> data) {
    (void)host_port;
    while (!data.empty()) {
        Partial* partial = partial_for(guest_port);
        if (partial->have_length < 4) {
            const size_t take = std::min<size_t>(4 - partial->have_length, data.size());
            for (size_t i = 0; i < take; ++i)
                partial->length |= uint32_t(data[i]) << (8 * (partial->have_length + i));
            partial->have_length += static_cast<uint32_t>(take);
            data = data.subspan(take);
            if (partial->have_length < 4) return;
            if (partial->length == 0 || partial->length > max_message_) {
                drop_partial(guest_port);
                device_.close(host_port_, guest_port, true);
                return;
            }
            partial->body.reserve(partial->length);
        }
        const size_t want = partial->length - partial->body.size();
        const size_t take = std::min<size_t>(want, data.size());
        partial->body.insert(partial->body.end(), data.begin(), data.begin() + take);
        data = data.subspan(take);
        if (partial->body.size() != partial->length) continue;

        // Complete request: reset the reassembly slot before running user code
        // so a handler that closes the connection cannot leave us a dangling
        // Partial pointer.
        std::vector<uint8_t> request = std::move(partial->body);
        *partial = Partial{};
        ++requests_;
        std::vector<uint8_t> reply;
        if (handler_) reply = handler_(std::span<const uint8_t>(request.data(), request.size()));
        if (reply.size() > max_message_) reply.resize(max_message_);
        std::vector<uint8_t> framed(4 + reply.size());
        store_le32(framed.data(), static_cast<uint32_t>(reply.size()));
        if (!reply.empty()) std::memcpy(framed.data() + 4, reply.data(), reply.size());
        if (!device_.send(host_port_, guest_port, framed)) {
            drop_partial(guest_port);
            return;
        }
    }
}

} // namespace chrix::whp::devices
