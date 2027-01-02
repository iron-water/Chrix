// SPDX-License-Identifier: GPL-2.0-or-later
// Virtio-vsock: config/cid, stream flows, credit window, control/event queue,
// resets and the framed message channel.
#include "test_support.h"

#include <memory>
#include <string>
#include <vector>

using namespace chrix::whp::devices;
using namespace chrix::whp::tests;

namespace {

constexpr uint32_t kHostPort = 4040;
constexpr uint32_t kGuestPort = 5555;
constexpr uint32_t kWindow = VirtioVsockDevice::kWindow;

struct RecordingEndpoint final : VsockEndpoint {
    bool accept = true;
    std::vector<std::pair<uint32_t, uint32_t>> connects;
    struct Data {
        uint32_t guest_port = 0;
        uint32_t host_port = 0;
        std::vector<uint8_t> bytes;
    };
    std::vector<Data> received;
    struct Shutdown {
        uint32_t guest_port = 0;
        bool read_closed = false;
        bool write_closed = false;
    };
    std::vector<Shutdown> shutdowns;
    struct Close {
        uint32_t guest_port = 0;
        bool reset = false;
    };
    std::vector<Close> closes;
    std::vector<std::pair<uint32_t, uint32_t>> credits;
    std::function<void(uint32_t, uint32_t, std::span<const uint8_t>)> on_data_hook;

    bool on_connect(uint32_t guest_port, uint32_t host_port) override {
        connects.emplace_back(guest_port, host_port);
        return accept;
    }
    void on_data(uint32_t guest_port, uint32_t host_port,
                 std::span<const uint8_t> data) override {
        received.push_back(Data{guest_port, host_port,
                                std::vector<uint8_t>(data.begin(), data.end())});
        if (on_data_hook) on_data_hook(guest_port, host_port, data);
    }
    void on_shutdown(uint32_t guest_port, uint32_t, bool read_closed, bool write_closed) override {
        shutdowns.push_back(Shutdown{guest_port, read_closed, write_closed});
    }
    void on_credit(uint32_t guest_port, uint32_t, uint32_t buf_alloc, uint32_t fwd_cnt) override {
        (void)guest_port;
        credits.emplace_back(buf_alloc, fwd_cnt);
    }
    void on_close(uint32_t guest_port, uint32_t, bool reset) override {
        closes.push_back(Close{guest_port, reset});
    }
    std::vector<uint8_t> joined() const {
        std::vector<uint8_t> out;
        for (const Data& d : received) out.insert(out.end(), d.bytes.begin(), d.bytes.end());
        return out;
    }
};

std::vector<uint8_t> bytes_of(const std::string& s) {
    return std::vector<uint8_t>(s.begin(), s.end());
}

struct VsockHarness {
    FlatMemory mem{1u << 20};
    std::vector<std::pair<uint64_t, uint64_t>> writes;
    Dma dma;
    std::unique_ptr<VirtioVsockDevice> dev;
    std::unique_ptr<TestDriver> driver;

    explicit VsockHarness(uint64_t cid = 3)
        : dma(&mem, [this](uint64_t gpa, uint64_t len) { writes.emplace_back(gpa, len); }) {
        dev = std::make_unique<VirtioVsockDevice>(dma, cid);
        driver = std::make_unique<TestDriver>(mem, *dev);
        driver->initialize(3, 16);
    }

    void reinit() {
        driver = std::make_unique<TestDriver>(mem, *dev);
        driver->initialize(3, 16);
    }

    // Guest -> host packet on queue 1; returns the used length (0 on success).
    bool guest_send(std::vector<uint8_t> packet, uint32_t* used_len = nullptr) {
        TestDriver::Posted posted = driver->post(1, {TestDriver::ChainBuffer::in(std::move(packet))});
        auto used = driver->take_used(1);
        if (used.empty()) return false;
        if (used_len != nullptr) *used_len = used[0].len;
        (void)posted;
        return true;
    }

    // Post one guest receive buffer of `total` bytes on queue 0 and remember
    // it: a buffer posted while the device is busy stays in the avail ring and
    // is consumed by a later packet, so completion is matched by descriptor head.
    TestDriver::Posted post_rx(uint32_t total) {
        TestDriver::Posted posted = driver->post(0, {TestDriver::ChainBuffer::out(total)});
        pending_rx_.push_back(posted);
        return posted;
    }

    // Receive the next completed guest buffer.  Returns false when no buffer
    // was consumed (device busy; posted buffers remain pending).
    bool guest_receive(const TestDriver::Posted&, VsockHeader& header,
                       std::vector<uint8_t>& payload) {
        auto used = driver->take_used(0);
        for (const TestDriver::UsedEntry& entry : used) completed_rx_.push_back(entry);
        if (completed_rx_.empty()) return false;
        const TestDriver::UsedEntry entry = completed_rx_.front();
        completed_rx_.pop_front();
        uint64_t gpa = 0;
        bool found = false;
        for (auto it = pending_rx_.begin(); it != pending_rx_.end(); ++it) {
            if (it->head == entry.id) {
                gpa = it->gpa[0];
                pending_rx_.erase(it);
                found = true;
                break;
            }
        }
        if (!found || entry.len < 44) return false;
        const std::vector<uint8_t> raw = driver->guest_bytes(gpa, entry.len);
        header = parse_vsock_header(raw.data());
        payload.assign(raw.begin() + 44, raw.end());
        return true;
    }

    std::vector<TestDriver::Posted> pending_rx_;
    std::deque<TestDriver::UsedEntry> completed_rx_;

    void drain_response() {
        TestDriver::Posted rx = post_rx(44);
        VsockHeader header;
        std::vector<uint8_t> payload;
        EXPECT(guest_receive(rx, header, payload));
        EXPECT_EQ(header.op, VirtioVsockDevice::kOpResponse);
        EXPECT_EQ(header.len, 0u);
    }
};

std::vector<uint8_t> request_packet(uint32_t guest_port, uint32_t host_port,
                                    uint32_t buf_alloc = kWindow, uint64_t cid = 3) {
    return make_vsock_packet(cid, 2, guest_port, host_port, VirtioVsockDevice::kOpRequest, 1, {},
                             buf_alloc, 0);
}

std::vector<uint8_t> rw_packet(uint32_t guest_port, uint32_t host_port,
                               const std::vector<uint8_t>& payload, uint32_t buf_alloc = kWindow,
                               uint32_t fwd_cnt = 0, uint64_t cid = 3) {
    return make_vsock_packet(cid, 2, guest_port, host_port, VirtioVsockDevice::kOpRw, 1, payload,
                             buf_alloc, fwd_cnt);
}

} // namespace

TEST(vsock_identifies_and_config_cid) {
    VsockHarness h(3);
    EXPECT_EQ(h.dev->device_id(), 19u);
    EXPECT_EQ(h.dev->queue_count(), 3u);
    EXPECT_EQ(h.dev->features_low(), 0u);
    EXPECT_EQ(h.dev->guest_cid(), uint64_t(3));
    EXPECT(h.dev->configured());

    EXPECT_EQ(h.driver->read_mmio(mmio::kConfig + 0, 4), 3u);
    EXPECT_EQ(h.driver->read_mmio(mmio::kConfig + 4, 4), 0u);
    EXPECT_EQ(h.driver->read_mmio(mmio::kConfig + 0, 1), 3u);
    EXPECT_EQ(h.driver->read_mmio(mmio::kConfig + 0, 2), 3u);
    EXPECT_EQ(h.driver->read_mmio(mmio::kConfig + 8, 4), 0u);

    // Changing the CID raises a config-change notification.
    h.driver->write32(mmio::kInterruptAck, 0xffffffffu);
    h.dev->set_guest_cid(0x123456789ull);
    EXPECT_EQ(h.dev->guest_cid(), uint64_t(0x123456789ull));
    EXPECT_EQ(h.driver->read_mmio(mmio::kConfig + 0, 4), 0x23456789u);
    EXPECT_EQ(h.driver->read_mmio(mmio::kConfig + 4, 4), 1u);
    EXPECT_EQ(h.dev->config_generation(), 1u);
    EXPECT((h.dev->interrupt_status() & kInterruptConfigChange) != 0);
    h.dev->set_guest_cid(0x123456789ull); // unchanged: no further event
    EXPECT_EQ(h.dev->config_generation(), 1u);
}

TEST(vsock_connect_response_and_bidirectional_stream) {
    VsockHarness h;
    RecordingEndpoint ep;
    h.dev->listen(kHostPort, &ep);

    // Guest connects to the host port.
    EXPECT(h.guest_send(request_packet(kGuestPort, kHostPort)));
    EXPECT_EQ(ep.connects.size(), size_t(1));
    EXPECT_EQ(ep.connects[0].first, kGuestPort);
    EXPECT_EQ(ep.connects[0].second, kHostPort);
    EXPECT_EQ(h.dev->flow_count(), size_t(1));
    EXPECT(h.dev->has_flow(kHostPort, kGuestPort));
    EXPECT_EQ(h.dev->pending_control(), size_t(1));
    EXPECT_EQ(h.dev->frames(), uint64_t(1));

    // RESPONSE goes out on the next RX buffer.
    {
        TestDriver::Posted rx = h.post_rx(44 + 8);
        VsockHeader header;
        std::vector<uint8_t> payload;
        EXPECT(h.guest_receive(rx, header, payload));
        EXPECT_EQ(header.src_cid, uint64_t(2));
        EXPECT_EQ(header.dst_cid, uint64_t(3));
        EXPECT_EQ(header.src_port, kHostPort);
        EXPECT_EQ(header.dst_port, kGuestPort);
        EXPECT_EQ(header.len, 0u);
        EXPECT_EQ(header.type, uint16_t(1));
        EXPECT_EQ(header.op, VirtioVsockDevice::kOpResponse);
        EXPECT_EQ(header.buf_alloc, kWindow);
        EXPECT_EQ(header.fwd_cnt, 0u);
        EXPECT_EQ(h.dev->pending_control(), size_t(0));
    }

    // Guest stream data reaches the endpoint.
    const std::vector<uint8_t> hello = bytes_of("hello");
    EXPECT(h.guest_send(rw_packet(kGuestPort, kHostPort, hello)));
    EXPECT_EQ(ep.received.size(), size_t(1));
    EXPECT_EQ(ep.received[0].guest_port, kGuestPort);
    EXPECT_EQ(ep.received[0].host_port, kHostPort);
    EXPECT(ep.received[0].bytes == hello);
    EXPECT_EQ(h.dev->bytes_from_guest(), uint64_t(5));

    // Host replies; credit fields reflect forwarded bytes.
    const std::vector<uint8_t> reply = bytes_of("world!");
    TestDriver::Posted rx = h.post_rx(44 + 100);
    EXPECT(h.dev->send(kHostPort, kGuestPort, reply));
    VsockHeader header;
    std::vector<uint8_t> payload;
    EXPECT(h.guest_receive(rx, header, payload));
    EXPECT_EQ(header.src_port, kHostPort);
    EXPECT_EQ(header.dst_port, kGuestPort);
    EXPECT_EQ(header.op, VirtioVsockDevice::kOpRw);
    EXPECT_EQ(header.len, 6u);
    EXPECT_EQ(header.fwd_cnt, 5u);
    EXPECT_EQ(header.buf_alloc, kWindow);
    EXPECT(payload == reply);
    EXPECT_EQ(h.dev->bytes_to_guest(), uint64_t(6));

    // A fresh RX buffer without pending data stays unconsumed.
    TestDriver::Posted idle = h.post_rx(44 + 16);
    VsockHeader none;
    std::vector<uint8_t> none_payload;
    EXPECT(!h.guest_receive(idle, none, none_payload));

    // Dma.OnWrite covers data + header writes into the guest RX buffer.
    bool saw_rx_write = false;
    for (const auto& w : h.writes)
        if (w.first == rx.gpa[0] && w.second == 44 + 6) saw_rx_write = true;
    EXPECT(saw_rx_write);
    EXPECT(!h.dev->needs_reset());
}

TEST(vsock_credit_window_and_4096_byte_chunking) {
    // --- Peer credit window limits host -> guest stream packets ------------
    {
        VsockHarness h;
        RecordingEndpoint ep;
        h.dev->listen(kHostPort, &ep);
        EXPECT(h.guest_send(request_packet(kGuestPort, kHostPort, /*buf_alloc=*/8)));
        h.drain_response();

        // Host queues 20 bytes; the guest advertised an 8-byte receive window.
        std::vector<uint8_t> data(20);
        for (size_t i = 0; i < data.size(); ++i) data[i] = static_cast<uint8_t>(i);
        EXPECT(h.dev->send(kHostPort, kGuestPort, data));

        auto next_packet = [&](uint32_t room) {
            TestDriver::Posted rx = h.post_rx(44 + room);
            VsockHeader header;
            std::vector<uint8_t> payload;
            const bool ok = h.guest_receive(rx, header, payload);
            if (ok) {
                EXPECT_EQ(header.op, VirtioVsockDevice::kOpRw);
                EXPECT_EQ(header.len, payload.size());
            }
            return std::make_pair(ok, payload);
        };

        auto first = next_packet(100);
        EXPECT(first.first);
        EXPECT_EQ(first.second.size(), size_t(8)); // limited by peer credit, not room
        // Window exhausted: outstanding 8 >= peer_window 8.  This buffer stays
        // posted and receives the next stream packet once credit returns.
        {
            TestDriver::Posted rx = h.post_rx(44 + 100);
            VsockHeader header;
            std::vector<uint8_t> payload;
            EXPECT(!h.guest_receive(rx, header, payload));
        }
        // Guest acknowledges consumption with a credit update (fwd_cnt = 8).
        EXPECT(h.guest_send(make_vsock_packet(3, 2, kGuestPort, kHostPort,
                                              VirtioVsockDevice::kOpCreditUpdate, 1, {}, 8, 8)));
        auto second = next_packet(100);
        EXPECT(second.first);
        EXPECT_EQ(second.second.size(), size_t(8));

        // Credit request gets a CREDIT_UPDATE with our forwarded count (0 here).
        // It is delivered into the buffer left pending by next_packet().
        EXPECT(h.guest_send(make_vsock_packet(3, 2, kGuestPort, kHostPort,
                                              VirtioVsockDevice::kOpCreditRequest, 1, {}, 8, 8)));
        {
            TestDriver::Posted rx = h.post_rx(44 + 8);
            VsockHeader header;
            std::vector<uint8_t> payload;
            EXPECT(h.guest_receive(rx, header, payload));
            EXPECT_EQ(header.op, VirtioVsockDevice::kOpCreditUpdate);
            EXPECT_EQ(header.len, 0u);
            EXPECT_EQ(header.fwd_cnt, 0u);
        }
        EXPECT(h.guest_send(make_vsock_packet(3, 2, kGuestPort, kHostPort,
                                              VirtioVsockDevice::kOpCreditUpdate, 1, {}, 8, 16)));
        auto third = next_packet(100);
        EXPECT(third.first);
        EXPECT_EQ(third.second.size(), size_t(4));
    }

    // --- Wide window: stream data is chunked at 4096 bytes -----------------
    {
        VsockHarness h;
        RecordingEndpoint ep;
        h.dev->listen(kHostPort, &ep);
        EXPECT(h.guest_send(request_packet(kGuestPort, kHostPort, kWindow)));
        h.drain_response(); // consumes its RX buffer; nothing left pending

        std::vector<uint8_t> big(5000);
        for (size_t i = 0; i < big.size(); ++i) big[i] = static_cast<uint8_t>(i * 3);
        EXPECT(h.dev->send(kHostPort, kGuestPort, big));
        std::vector<uint8_t> assembled;
        for (int i = 0; i < 2; ++i) {
            TestDriver::Posted rx = h.post_rx(44 + 8192);
            VsockHeader header;
            std::vector<uint8_t> payload;
            EXPECT(h.guest_receive(rx, header, payload));
            EXPECT_EQ(header.op, VirtioVsockDevice::kOpRw);
            if (i == 0) EXPECT_EQ(payload.size(), size_t(4096));
            else EXPECT_EQ(payload.size(), size_t(904));
            assembled.insert(assembled.end(), payload.begin(), payload.end());
        }
        EXPECT(assembled == big);

        // Zero-room RX buffer yields a header-only credit update, never data.
        EXPECT(h.dev->send(kHostPort, kGuestPort, bytes_of("abc")));
        {
            TestDriver::Posted rx = h.post_rx(44);
            VsockHeader header;
            std::vector<uint8_t> payload;
            EXPECT(h.guest_receive(rx, header, payload));
            EXPECT_EQ(header.op, VirtioVsockDevice::kOpCreditUpdate);
            EXPECT_EQ(header.len, 0u);
            EXPECT_EQ(header.fwd_cnt, 0u);
        }
        {
            TestDriver::Posted rx = h.post_rx(44 + 32);
            VsockHeader header;
            std::vector<uint8_t> payload;
            EXPECT(h.guest_receive(rx, header, payload));
            EXPECT_EQ(header.op, VirtioVsockDevice::kOpRw);
            EXPECT(payload == bytes_of("abc"));
        }
    }
}

TEST(vsock_unserved_ports_bad_identity_and_rejected_connect) {
    VsockHarness h;
    RecordingEndpoint ep;
    h.dev->listen(kHostPort, &ep);

    // Unserved host port -> denial + RST.
    EXPECT(h.guest_send(request_packet(kGuestPort, 9999)));
    EXPECT_EQ(h.dev->denials(), uint64_t(1));
    EXPECT_EQ(h.dev->flow_count(), size_t(0));
    {
        TestDriver::Posted rx = h.post_rx(44);
        VsockHeader header;
        std::vector<uint8_t> payload;
        EXPECT(h.guest_receive(rx, header, payload));
        EXPECT_EQ(header.op, VirtioVsockDevice::kOpRst);
        EXPECT_EQ(header.src_port, 9999u);
        EXPECT_EQ(header.dst_port, kGuestPort);
        EXPECT_EQ(header.len, 0u);
    }

    // Wrong source CID / destination CID / socket type are denied with RST.
    EXPECT(h.guest_send(request_packet(kGuestPort, kHostPort, kWindow, /*cid=*/9)));
    EXPECT_EQ(h.dev->denials(), uint64_t(2));
    EXPECT(h.guest_send(make_vsock_packet(3, 7, kGuestPort, kHostPort,
                                          VirtioVsockDevice::kOpRequest, 1, {}, kWindow, 0)));
    EXPECT_EQ(h.dev->denials(), uint64_t(3));
    EXPECT(h.guest_send(make_vsock_packet(3, 2, kGuestPort, kHostPort,
                                          VirtioVsockDevice::kOpRequest, /*type=*/2, {}, kWindow, 0)));
    EXPECT_EQ(h.dev->denials(), uint64_t(4));
    EXPECT_EQ(ep.connects.size(), size_t(0));
    EXPECT_EQ(h.dev->flow_count(), size_t(0));
    EXPECT_EQ(h.dev->pending_control(), size_t(3));

    // Drain the three queued RSTs.
    for (int i = 0; i < 3; ++i) {
        TestDriver::Posted rx = h.post_rx(44);
        VsockHeader header;
        std::vector<uint8_t> payload;
        EXPECT(h.guest_receive(rx, header, payload));
        EXPECT_EQ(header.op, VirtioVsockDevice::kOpRst);
    }
    // RST for an unknown flow produces no reply.
    const uint64_t denials_before = h.dev->denials();
    EXPECT(h.guest_send(make_vsock_packet(3, 2, kGuestPort, 9999, VirtioVsockDevice::kOpRst)));
    EXPECT_EQ(h.dev->denials(), denials_before + 1);
    EXPECT_EQ(h.dev->pending_control(), size_t(0));

    // Endpoint refusal: RST, no flow.
    ep.accept = false;
    EXPECT(h.guest_send(request_packet(kGuestPort, kHostPort)));
    EXPECT_EQ(ep.connects.size(), size_t(1));
    EXPECT_EQ(h.dev->flow_count(), size_t(0));
    EXPECT_EQ(h.dev->pending_control(), size_t(1));
}

TEST(vsock_shutdown_rst_close_and_flow_replacement) {
    // Guest RST removes the flow without queueing another RST.
    {
        VsockHarness h;
        RecordingEndpoint ep;
        h.dev->listen(kHostPort, &ep);
        EXPECT(h.guest_send(request_packet(kGuestPort, kHostPort)));
        h.drain_response();
        EXPECT(h.guest_send(make_vsock_packet(3, 2, kGuestPort, kHostPort,
                                              VirtioVsockDevice::kOpRst)));
        EXPECT_EQ(h.dev->flow_count(), size_t(0));
        EXPECT_EQ(ep.closes.size(), size_t(1));
        EXPECT_EQ(ep.closes[0].guest_port, kGuestPort);
        EXPECT_EQ(ep.closes[0].reset, false);
        EXPECT_EQ(h.dev->pending_control(), size_t(0));
    }
    // Host close queues RST to the guest and notifies the endpoint.
    {
        VsockHarness h;
        RecordingEndpoint ep;
        h.dev->listen(kHostPort, &ep);
        EXPECT(h.guest_send(request_packet(kGuestPort, kHostPort)));
        h.drain_response();
        h.dev->close(kHostPort, kGuestPort, true);
        EXPECT_EQ(h.dev->flow_count(), size_t(0));
        EXPECT_EQ(ep.closes.size(), size_t(1));
        EXPECT_EQ(ep.closes[0].reset, true);
        TestDriver::Posted rx = h.post_rx(44);
        VsockHeader header;
        std::vector<uint8_t> payload;
        EXPECT(h.guest_receive(rx, header, payload));
        EXPECT_EQ(header.op, VirtioVsockDevice::kOpRst);
        EXPECT_EQ(header.src_port, kHostPort);
        EXPECT_EQ(header.dst_port, kGuestPort);
        EXPECT(!h.dev->send(kHostPort, kGuestPort, bytes_of("x")));
    }
    // SHUTDOWN RCV stops host -> guest data; SHUTDOWN SEND completes the close.
    {
        VsockHarness h;
        RecordingEndpoint ep;
        h.dev->listen(kHostPort, &ep);
        EXPECT(h.guest_send(request_packet(kGuestPort, kHostPort)));
        h.drain_response();
        // flags=1 (RCV): guest will not read more.
        EXPECT(h.guest_send(make_vsock_packet(3, 2, kGuestPort, kHostPort,
                                              VirtioVsockDevice::kOpShutdown, 1, {}, kWindow, 0, 1)));
        EXPECT_EQ(ep.shutdowns.size(), size_t(1));
        EXPECT_EQ(ep.shutdowns[0].guest_port, kGuestPort);
        EXPECT(ep.shutdowns[0].read_closed);
        EXPECT(!ep.shutdowns[0].write_closed);
        EXPECT_EQ(h.dev->flow_count(), size_t(1));
        EXPECT(!h.dev->send(kHostPort, kGuestPort, bytes_of("x")));
        // Guest can still send data after half-close.
        EXPECT(h.guest_send(rw_packet(kGuestPort, kHostPort, bytes_of("tail"))));
        EXPECT_EQ(ep.received.size(), size_t(1));
        // flags=2 (SEND): both directions closed -> flow removed, RST queued.
        EXPECT(h.guest_send(make_vsock_packet(3, 2, kGuestPort, kHostPort,
                                              VirtioVsockDevice::kOpShutdown, 1, {}, kWindow, 0, 2)));
        EXPECT_EQ(h.dev->flow_count(), size_t(0));
        EXPECT_EQ(ep.shutdowns.size(), size_t(2));
        EXPECT(ep.shutdowns[1].write_closed);
        EXPECT_EQ(ep.closes.size(), size_t(1));
        EXPECT_EQ(ep.closes[0].reset, true);
        EXPECT_EQ(h.dev->pending_control(), size_t(1));
    }
    // A second REQUEST on an existing flow resets the old flow and is not
    // accepted until the guest retries (legacy behaviour).
    {
        VsockHarness h;
        RecordingEndpoint ep;
        h.dev->listen(kHostPort, &ep);
        EXPECT(h.guest_send(request_packet(kGuestPort, kHostPort)));
        h.drain_response();
        EXPECT(h.guest_send(request_packet(kGuestPort, kHostPort)));
        EXPECT_EQ(h.dev->flow_count(), size_t(0));
        EXPECT_EQ(ep.closes.size(), size_t(1));
        EXPECT_EQ(ep.closes[0].reset, true);
        EXPECT_EQ(h.dev->pending_control(), size_t(1));
        // Retry now succeeds.
        EXPECT(h.guest_send(request_packet(kGuestPort, kHostPort)));
        EXPECT_EQ(h.dev->flow_count(), size_t(1));
        EXPECT_EQ(ep.connects.size(), size_t(2));
    }
    // Credit updates reach the endpoint.
    {
        VsockHarness h;
        RecordingEndpoint ep;
        h.dev->listen(kHostPort, &ep);
        EXPECT(h.guest_send(request_packet(kGuestPort, kHostPort)));
        h.drain_response();
        EXPECT(h.guest_send(make_vsock_packet(3, 2, kGuestPort, kHostPort,
                                              VirtioVsockDevice::kOpCreditUpdate, 1, {}, 4096, 17)));
        EXPECT_EQ(ep.credits.size(), size_t(1));
        EXPECT_EQ(ep.credits[0].first, 4096u);
        EXPECT_EQ(ep.credits[0].second, 17u);
    }
    // Device reset closes every flow and clears queued control packets/events.
    {
        VsockHarness h;
        RecordingEndpoint ep;
        h.dev->listen(kHostPort, &ep);
        EXPECT(h.guest_send(request_packet(kGuestPort, kHostPort)));
        h.drain_response();
        h.dev->request_transport_reset(); // pending event, no guest event buffer
        h.driver->write32(mmio::kStatus, 0);
        EXPECT_EQ(h.dev->flow_count(), size_t(0));
        EXPECT_EQ(ep.closes.size(), size_t(1));
        EXPECT_EQ(ep.closes[0].reset, true);
        EXPECT_EQ(h.dev->pending_control(), size_t(0));
        h.reinit();
        EXPECT(h.dev->configured());
        // A stale connection attempt after reset opens a fresh flow.
        EXPECT(h.guest_send(request_packet(kGuestPort, kHostPort)));
        EXPECT_EQ(h.dev->flow_count(), size_t(1));
    }
}

TEST(vsock_event_queue_delivers_transport_reset) {
    VsockHarness h;
    // Buffer posted without a pending event stays in the avail ring.
    TestDriver::Posted ev = h.driver->post(2, {TestDriver::ChainBuffer::out(4)});
    auto used = h.driver->take_used(2);
    EXPECT(used.empty());

    h.dev->request_transport_reset();
    used = h.driver->take_used(2);
    EXPECT_EQ(used.size(), size_t(1));
    EXPECT_EQ(used[0].len, 4u);
    EXPECT_EQ(h.driver->guest_u32(ev.gpa[0]), VirtioVsockDevice::kEventTransportReset);

    // The event is consumed once; next buffer waits again.
    TestDriver::Posted ev2 = h.driver->post(2, {TestDriver::ChainBuffer::out(4)});
    used = h.driver->take_used(2);
    EXPECT(used.empty());
    h.dev->request_transport_reset();
    used = h.driver->take_used(2);
    EXPECT_EQ(used.size(), size_t(1));
    EXPECT_EQ(used[0].len, 4u);
    EXPECT_EQ(h.driver->guest_u32(ev2.gpa[0]), 0u);
}

TEST(vsock_malformed_packets_and_chains_fail_device) {
    auto expect_failure = [](VsockHarness& h) {
        EXPECT(h.dev->needs_reset());
        EXPECT(!h.dev->last_failure().empty());
    };

    // Short TX packet (< 44 bytes).
    {
        VsockHarness h;
        h.driver->post(1, {TestDriver::ChainBuffer::in(std::vector<uint8_t>(43, 0))});
        expect_failure(h);
        EXPECT(h.driver->take_used(1).empty());
    }
    // TX packet with a writable descriptor.
    {
        VsockHarness h;
        h.driver->post(1, {TestDriver::ChainBuffer::in(request_packet(kGuestPort, kHostPort)),
                           TestDriver::ChainBuffer::out(1)});
        expect_failure(h);
    }
    // Header length disagrees with payload length.
    {
        VsockHarness h;
        std::vector<uint8_t> packet = rw_packet(kGuestPort, kHostPort, {});
        store_le32(packet.data() + 24, 5); // claims 5 payload bytes
        h.driver->post(1, {TestDriver::ChainBuffer::in(packet)});
        expect_failure(h);
        EXPECT_EQ(h.dev->last_failure(), std::string("malformed request"));
    }
    // TX packet larger than window + header.
    {
        VsockHarness h;
        std::vector<uint8_t> packet(44 + kWindow + 1, 0);
        h.driver->post(1, {TestDriver::ChainBuffer::in(packet)});
        expect_failure(h);
    }
    // RX chain with a readable part.
    {
        VsockHarness h;
        h.driver->post(0, {TestDriver::ChainBuffer::in(std::vector<uint8_t>(4, 0)),
                           TestDriver::ChainBuffer::out(44)});
        expect_failure(h);
    }
    // RX chain shorter than a header.
    {
        VsockHarness h;
        h.driver->post(0, {TestDriver::ChainBuffer::out(43)});
        expect_failure(h);
    }
    // Event chain shorter than 4 bytes.
    {
        VsockHarness h;
        h.driver->post(2, {TestDriver::ChainBuffer::out(3)});
        expect_failure(h);
    }
    // Event chain with a readable part.
    {
        VsockHarness h;
        h.driver->post(2, {TestDriver::ChainBuffer::in(std::vector<uint8_t>(1, 0)),
                           TestDriver::ChainBuffer::out(4)});
        expect_failure(h);
    }
    // After failure, reset + re-init allows a normal connection again.
    {
        VsockHarness h;
        RecordingEndpoint ep;
        h.dev->listen(kHostPort, &ep);
        h.driver->post(1, {TestDriver::ChainBuffer::in(std::vector<uint8_t>(8, 0))});
        expect_failure(h);
        h.driver->write32(mmio::kStatus, 0);
        h.reinit();
        EXPECT(h.guest_send(request_packet(kGuestPort, kHostPort)));
        EXPECT_EQ(h.dev->flow_count(), size_t(1));
    }
}

TEST(vsock_message_channel_framed_requests) {
    VsockHarness h;
    VsockMessageChannel channel(*h.dev, kHostPort);
    channel.set_handler([](std::span<const uint8_t> request) {
        std::vector<uint8_t> reply(request.begin(), request.end());
        for (uint8_t& b : reply) b = static_cast<uint8_t>(b ^ 0x20);
        return reply;
    });
    h.dev->listen(kHostPort, &channel);
    EXPECT(h.guest_send(request_packet(kGuestPort, kHostPort)));
    h.drain_response();

    // Send one framed request "ping" split over three RW packets.
    std::vector<uint8_t> framed(4 + 4);
    store_le32(framed.data(), 4);
    std::memcpy(framed.data() + 4, "ping", 4);
    EXPECT(h.guest_send(rw_packet(kGuestPort, kHostPort, {framed.begin(), framed.begin() + 2})));
    EXPECT(h.guest_send(rw_packet(kGuestPort, kHostPort, {framed.begin() + 2, framed.begin() + 5})));
    EXPECT_EQ(channel.requests(), uint64_t(0));
    EXPECT(h.guest_send(rw_packet(kGuestPort, kHostPort, {framed.begin() + 5, framed.end()})));
    EXPECT_EQ(channel.requests(), uint64_t(1));

    // Reply is framed [le32 len]["PING"], possibly across chunks.
    std::vector<uint8_t> answer;
    for (int i = 0; i < 2; ++i) {
        TestDriver::Posted rx = h.post_rx(44 + 64);
        VsockHeader header;
        std::vector<uint8_t> payload;
        EXPECT(h.guest_receive(rx, header, payload));
        EXPECT_EQ(header.op, VirtioVsockDevice::kOpRw);
        answer.insert(answer.end(), payload.begin(), payload.end());
        if (answer.size() >= 8) break;
    }
    EXPECT_EQ(answer.size(), size_t(8));
    EXPECT_EQ(load_le32(answer.data()), 4u);
    EXPECT_EQ(std::memcmp(answer.data() + 4, "PING", 4), 0);

    // A zero-length prefix closes the connection with RST.
    EXPECT(h.guest_send(rw_packet(kGuestPort, kHostPort, {0, 0, 0, 0})));
    EXPECT_EQ(h.dev->flow_count(), size_t(0));
    EXPECT_EQ(channel.open_partials(), size_t(0));
    TestDriver::Posted rx = h.post_rx(44);
    VsockHeader header;
    std::vector<uint8_t> payload;
    EXPECT(h.guest_receive(rx, header, payload));
    EXPECT_EQ(header.op, VirtioVsockDevice::kOpRst);

    // A partial request followed by guest close drops the reassembly state.
    EXPECT(h.guest_send(request_packet(5556, kHostPort)));
    {
        TestDriver::Posted resp = h.post_rx(44);
        VsockHeader hdr;
        std::vector<uint8_t> body;
        EXPECT(h.guest_receive(resp, hdr, body));
        EXPECT_EQ(hdr.op, VirtioVsockDevice::kOpResponse);
    }
    EXPECT(h.guest_send(rw_packet(5556, kHostPort, {8, 0, 0, 0, 'a', 'b'})));
    EXPECT_EQ(channel.open_partials(), size_t(1));
    EXPECT(h.guest_send(make_vsock_packet(3, 2, 5556, kHostPort, VirtioVsockDevice::kOpRst)));
    EXPECT_EQ(channel.open_partials(), size_t(0));

    // Oversized length prefix closes the connection too.
    EXPECT(h.guest_send(request_packet(5557, kHostPort)));
    {
        TestDriver::Posted resp = h.post_rx(44);
        VsockHeader hdr;
        std::vector<uint8_t> body;
        EXPECT(h.guest_receive(resp, hdr, body));
        EXPECT_EQ(hdr.op, VirtioVsockDevice::kOpResponse);
    }
    std::vector<uint8_t> bad_prefix(4 + 64);
    store_le32(bad_prefix.data(), 0x7fffffffu);
    EXPECT(h.guest_send(rw_packet(5557, kHostPort, bad_prefix)));
    EXPECT_EQ(h.dev->flow_count(), size_t(0));
    EXPECT_EQ(channel.open_partials(), size_t(0));
}

TEST(vsock_endpoint_can_reply_from_on_data) {
    VsockHarness h;
    RecordingEndpoint ep;
    // Echo: reply from inside the on_data callback.
    ep.on_data_hook = [&](uint32_t guest_port, uint32_t host_port, std::span<const uint8_t> data) {
        std::vector<uint8_t> copy(data.begin(), data.end());
        EXPECT(h.dev->send(host_port, guest_port, copy));
    };
    h.dev->listen(kHostPort, &ep);
    EXPECT(h.guest_send(request_packet(kGuestPort, kHostPort)));
    h.drain_response();

    TestDriver::Posted rx = h.post_rx(44 + 64);
    EXPECT(h.guest_send(rw_packet(kGuestPort, kHostPort, bytes_of("echo"))));
    EXPECT_EQ(ep.received.size(), size_t(1));
    VsockHeader header;
    std::vector<uint8_t> payload;
    EXPECT(h.guest_receive(rx, header, payload));
    EXPECT_EQ(header.op, VirtioVsockDevice::kOpRw);
    EXPECT(payload == bytes_of("echo"));
    EXPECT_EQ(h.dev->bytes_to_guest(), uint64_t(4));
    EXPECT(!h.dev->needs_reset());
}
