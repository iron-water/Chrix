// SPDX-License-Identifier: GPL-2.0-or-later
// Virtio-mmio transport registers, feature negotiation, reset and interrupts.
#include "test_support.h"

#include <tuple>
#include <vector>

using namespace chrix::whp::devices;
using namespace chrix::whp::tests;

namespace {

class MmioTestDevice final : public VirtioMmioDevice {
public:
    explicit MmioTestDevice(const Dma& dma) : VirtioMmioDevice(0x55, 2, 0x00001234u, dma) {}

    Outcome handle(uint32_t, RingChain&) override { return Outcome::completed(0); }
    uint32_t read_config(uint32_t offset, unsigned width) const override {
        static const uint8_t cfg[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
        if (uint64_t(offset) + width > sizeof(cfg)) return 0;
        switch (width) {
            case 1: return cfg[offset];
            case 2: return load_le16(cfg + offset);
            default: return load_le32(cfg + offset);
        }
    }
    void write_config(uint32_t offset, unsigned width, uint32_t value) override {
        config_writes.emplace_back(offset, width, value);
    }
    void raise_config() { mark_config_changed(); }

    std::vector<std::tuple<uint32_t, unsigned, uint32_t>> config_writes;
};

} // namespace

TEST(mmio_identification_features_and_config_reads) {
    FlatMemory mem(1u << 20);
    Dma dma(&mem, {});
    MmioTestDevice dev(dma);

    EXPECT_EQ(dev.mmio_read(mmio::kMagic, 4), mmio::kMagicValue);
    EXPECT_EQ(dev.mmio_read(mmio::kVersion, 4), 2u);
    EXPECT_EQ(dev.mmio_read(mmio::kDeviceId, 4), 0x55u);
    EXPECT_EQ(dev.mmio_read(mmio::kVendorId, 4), mmio::kVendorValue);
    EXPECT_EQ(dev.mmio_read(mmio::kStatus, 4), 0u);
    EXPECT_EQ(dev.mmio_read(mmio::kInterruptStatus, 4), 0u);
    EXPECT_EQ(dev.mmio_read(mmio::kConfigGeneration, 4), 0u);

    dev.mmio_write(mmio::kDeviceFeaturesSel, 4, 0);
    EXPECT_EQ(dev.mmio_read(mmio::kDeviceFeatures, 4), 0x1234u);
    dev.mmio_write(mmio::kDeviceFeaturesSel, 4, 1);
    EXPECT_EQ(dev.mmio_read(mmio::kDeviceFeatures, 4), 1u); // VIRTIO_F_VERSION_1
    dev.mmio_write(mmio::kDeviceFeaturesSel, 4, 2);
    EXPECT_EQ(dev.mmio_read(mmio::kDeviceFeatures, 4), 0u);

    // QueueNumMax and QueueReady read 0 for an out-of-range selector.
    dev.mmio_write(mmio::kQueueSel, 4, 0);
    EXPECT_EQ(dev.mmio_read(mmio::kQueueNumMax, 4), 128u);
    dev.mmio_write(mmio::kQueueSel, 4, 1);
    EXPECT_EQ(dev.mmio_read(mmio::kQueueNumMax, 4), 128u);
    dev.mmio_write(mmio::kQueueSel, 4, 99);
    EXPECT_EQ(dev.mmio_read(mmio::kQueueNumMax, 4), 0u);
    EXPECT_EQ(dev.mmio_read(mmio::kQueueReady, 4), 0u);
    EXPECT(!dev.needs_reset());

    // Config space: 1/2/4-byte aligned reads.
    EXPECT_EQ(dev.mmio_read(0x100, 4), 0x44332211u);
    EXPECT_EQ(dev.mmio_read(0x100, 2), 0x2211u);
    EXPECT_EQ(dev.mmio_read(0x103, 1), 0x44u);
    EXPECT_EQ(dev.mmio_read(0x104, 4), 0x88776655u);
    EXPECT_EQ(dev.mmio_read(0x108, 4), 0u);
    dev.mmio_write(0x108, 2, 0xbeef);
    EXPECT_EQ(dev.config_writes.size(), size_t(1));
    EXPECT_EQ(std::get<0>(dev.config_writes[0]), 8u);
    EXPECT_EQ(std::get<1>(dev.config_writes[0]), 2u);
    EXPECT_EQ(std::get<2>(dev.config_writes[0]), 0xbeefu);
    dev.mmio_write(0x104, 4, 0x01020304u);
    EXPECT_EQ(dev.config_writes.size(), size_t(2));
    EXPECT_EQ(std::get<2>(dev.config_writes[1]), 0x01020304u);
    EXPECT(!dev.needs_reset());
}

TEST(mmio_bad_width_or_alignment_fails_the_device) {
    {
        FlatMemory mem(4096);
        Dma dma(&mem, {});
        MmioTestDevice dev(dma);
        EXPECT_EQ(dev.mmio_read(mmio::kMagic, 2), 0u); // register needs 4 bytes
        EXPECT(dev.needs_reset());
        EXPECT_EQ(dev.last_failure(), std::string("register alignment"));
    }
    {
        FlatMemory mem(4096);
        Dma dma(&mem, {});
        MmioTestDevice dev(dma);
        dev.mmio_write(mmio::kQueueSel, 2, 0); // w1h misaligned/q width
        EXPECT(dev.needs_reset());
        EXPECT_EQ(dev.last_failure(), std::string("register alignment"));
    }
    {
        FlatMemory mem(4096);
        Dma dma(&mem, {});
        MmioTestDevice dev(dma);
        EXPECT_EQ(dev.mmio_read(0x052, 4), 0u); // register offset not 4-aligned
        EXPECT(dev.needs_reset());
        EXPECT_EQ(dev.last_failure(), std::string("register alignment"));
    }
    {
        FlatMemory mem(4096);
        Dma dma(&mem, {});
        MmioTestDevice dev(dma);
        EXPECT_EQ(dev.mmio_read(0x100, 3), 0u); // unsupported width
        EXPECT(dev.needs_reset());
        EXPECT_EQ(dev.last_failure(), std::string("unsupported MMIO width"));
    }
    {
        FlatMemory mem(4096);
        Dma dma(&mem, {});
        MmioTestDevice dev(dma);
        EXPECT_EQ(dev.mmio_read(0x101, 2), 0u); // unaligned config read
        EXPECT(dev.needs_reset());
        EXPECT_EQ(dev.last_failure(), std::string("config alignment"));
    }
    {
        FlatMemory mem(4096);
        Dma dma(&mem, {});
        MmioTestDevice dev(dma);
        dev.mmio_write(0x103, 2, 1); // unaligned config write
        EXPECT(dev.needs_reset());
        EXPECT_EQ(dev.last_failure(), std::string("config alignment"));
        EXPECT_EQ(dev.mmio_read(mmio::kMagic, 4), mmio::kMagicValue);
        dev.mmio_write(mmio::kStatus, 4, 0); // reset recovers
        EXPECT(!dev.needs_reset());
        EXPECT_EQ(dev.last_failure(), std::string("config alignment"));
    }
}

TEST(mmio_status_validation_and_feature_negotiation) {
    FlatMemory mem(1u << 20);
    Dma dma(&mem, {});
    MmioTestDevice dev(dma);
    MmioTestDevice& d = dev;

    EXPECT_EQ(d.mmio_read(mmio::kStatus, 4), 0u);
    d.mmio_write(mmio::kStatus, 4, kStatusAcknowledge);
    EXPECT_EQ(d.mmio_read(mmio::kStatus, 4), kStatusAcknowledge);
    d.mmio_write(mmio::kStatus, 4, kStatusAcknowledge | kStatusDriver);
    EXPECT_EQ(d.mmio_read(mmio::kStatus, 4), kStatusAcknowledge | kStatusDriver);

    // Feature words: offer 0x1234 low, 1 high.  Write valid + VERSION_1.
    d.mmio_write(mmio::kDeviceFeaturesSel, 4, 0);
    const uint32_t offered_low = d.mmio_read(mmio::kDeviceFeatures, 4);
    d.mmio_write(mmio::kDriverFeaturesSel, 4, 0);
    d.mmio_write(mmio::kDriverFeatures, 4, offered_low);
    d.mmio_write(mmio::kDeviceFeaturesSel, 4, 1);
    const uint32_t offered_high = d.mmio_read(mmio::kDeviceFeatures, 4);
    d.mmio_write(mmio::kDriverFeaturesSel, 4, 1);
    d.mmio_write(mmio::kDriverFeatures, 4, offered_high);
    d.mmio_write(mmio::kStatus, 4, kStatusAcknowledge | kStatusDriver | kStatusFeaturesOk);
    EXPECT_EQ(d.mmio_read(mmio::kStatus, 4),
              uint32_t(kStatusAcknowledge | kStatusDriver | kStatusFeaturesOk));
    EXPECT(!d.needs_reset());

    // Changing driver features after FEATURES_OK fails the device.
    d.mmio_write(mmio::kDriverFeaturesSel, 4, 0);
    d.mmio_write(mmio::kDriverFeatures, 4, 0);
    EXPECT(d.needs_reset());
    EXPECT_EQ(d.last_failure(), std::string("driver features changed after FEATURES_OK"));
    d.mmio_write(mmio::kStatus, 4, 0);
    EXPECT(!d.needs_reset());

    // Unsupported low feature bit: FEATURES_OK is refused (cleared), not failed.
    d.mmio_write(mmio::kStatus, 4, kStatusAcknowledge);
    d.mmio_write(mmio::kStatus, 4, kStatusAcknowledge | kStatusDriver);
    d.mmio_write(mmio::kDriverFeaturesSel, 4, 0);
    d.mmio_write(mmio::kDriverFeatures, 4, offered_low | 0x80000000u);
    d.mmio_write(mmio::kDriverFeaturesSel, 4, 1);
    d.mmio_write(mmio::kDriverFeatures, 4, 1);
    d.mmio_write(mmio::kStatus, 4, kStatusAcknowledge | kStatusDriver | kStatusFeaturesOk);
    EXPECT_EQ(d.mmio_read(mmio::kStatus, 4), uint32_t(kStatusAcknowledge | kStatusDriver));
    EXPECT(!d.needs_reset());

    // Missing VERSION_1 (high word 0) also refuses FEATURES_OK.
    d.mmio_write(mmio::kDriverFeaturesSel, 4, 0);
    d.mmio_write(mmio::kDriverFeatures, 4, offered_low);
    d.mmio_write(mmio::kDriverFeaturesSel, 4, 1);
    d.mmio_write(mmio::kDriverFeatures, 4, 0);
    d.mmio_write(mmio::kStatus, 4, kStatusAcknowledge | kStatusDriver | kStatusFeaturesOk);
    EXPECT_EQ(d.mmio_read(mmio::kStatus, 4), uint32_t(kStatusAcknowledge | kStatusDriver));
    EXPECT(!d.needs_reset());

    // Now accept with the high word restored.
    d.mmio_write(mmio::kDriverFeaturesSel, 4, 1);
    d.mmio_write(mmio::kDriverFeatures, 4, 1);
    d.mmio_write(mmio::kStatus, 4, kStatusAcknowledge | kStatusDriver | kStatusFeaturesOk);
    EXPECT_EQ(d.mmio_read(mmio::kStatus, 4),
              uint32_t(kStatusAcknowledge | kStatusDriver | kStatusFeaturesOk));
}

TEST(mmio_bad_status_transitions_fail_the_device) {
    {
        FlatMemory mem(4096);
        Dma dma(&mem, {});
        MmioTestDevice dev(dma);
        dev.mmio_write(mmio::kStatus, 4, kStatusDriver); // DRIVER without ACKNOWLEDGE
        EXPECT(dev.needs_reset());
        EXPECT_EQ(dev.last_failure(), std::string("DRIVER before ACKNOWLEDGE"));
    }
    {
        FlatMemory mem(4096);
        Dma dma(&mem, {});
        MmioTestDevice dev(dma);
        dev.mmio_write(mmio::kStatus, 4, kStatusAcknowledge | 0x10u); // reserved bit
        EXPECT(dev.needs_reset());
        EXPECT_EQ(dev.last_failure(), std::string("reserved status bit"));
    }
    {
        FlatMemory mem(4096);
        Dma dma(&mem, {});
        MmioTestDevice dev(dma);
        dev.mmio_write(mmio::kStatus, 4, 1);
        dev.mmio_write(mmio::kStatus, 4, 3);
        dev.mmio_write(mmio::kStatus, 4, 1); // attempt to clear DRIVER
        EXPECT(dev.needs_reset());
        EXPECT_EQ(dev.last_failure(), std::string("status bits may not be cleared"));
    }
    {
        FlatMemory mem(4096);
        Dma dma(&mem, {});
        MmioTestDevice dev(dma);
        dev.mmio_write(mmio::kStatus, 4, 1);
        dev.mmio_write(mmio::kStatus, 4, 3);
        dev.mmio_write(mmio::kStatus, 4, 3 | kStatusDriverOk); // DRIVER_OK before FEATURES_OK
        EXPECT(dev.needs_reset());
        EXPECT_EQ(dev.last_failure(), std::string("DRIVER_OK before FEATURES_OK"));
    }
    {
        FlatMemory mem(4096);
        Dma dma(&mem, {});
        MmioTestDevice dev(dma);
        dev.mmio_write(mmio::kStatus, 4, 1);
        dev.mmio_write(mmio::kStatus, 4, 3);
        dev.mmio_write(mmio::kStatus, 4, 1);
        // After the failure, non-zero status writes are ignored until reset.
        dev.mmio_write(mmio::kStatus, 4, 3);
        EXPECT_EQ(dev.mmio_read(mmio::kStatus, 4) & kStatusDeviceNeedsReset,
                  uint32_t(kStatusDeviceNeedsReset));
        dev.mmio_write(mmio::kStatus, 4, 0);
        EXPECT(!dev.needs_reset());
        EXPECT_EQ(dev.mmio_read(mmio::kStatus, 4), 0u);
    }
}

TEST(mmio_interrupt_pending_ack_level_and_suppression) {
    FlatMemory mem(1u << 20);
    Dma dma(&mem, {});
    MmioTestDevice dev(dma);
    std::vector<bool> levels;
    dev.set_irq_callback([&](bool asserted) { levels.push_back(asserted); });
    TestDriver driver(mem, dev);
    driver.initialize(2, 16);
    EXPECT(!dev.irq_asserted());
    EXPECT_EQ(levels.size(), size_t(0));

    driver.post(0, {TestDriver::ChainBuffer::in({1, 2, 3})});
    EXPECT_EQ(dev.completions(), uint64_t(1));
    EXPECT_EQ(dev.interrupt_status(), uint32_t(kInterruptUsedBuffer));
    EXPECT(dev.irq_asserted());
    EXPECT_EQ(levels.size(), size_t(1));
    EXPECT(static_cast<bool>(levels[0]));

    // A second completion while the line is already asserted does not pulse again.
    driver.post(0, {TestDriver::ChainBuffer::in({4})});
    EXPECT_EQ(dev.completions(), uint64_t(2));
    EXPECT_EQ(dev.interrupt_status(), uint32_t(kInterruptUsedBuffer));
    EXPECT_EQ(levels.size(), size_t(1));

    // InterruptACK clears the written bits and deasserts the line.
    driver.write32(mmio::kInterruptAck, kInterruptUsedBuffer);
    EXPECT_EQ(dev.interrupt_status(), 0u);
    EXPECT(!dev.irq_asserted());
    EXPECT_EQ(levels.size(), size_t(2));
    EXPECT(!static_cast<bool>(levels[1]));

    // VIRTQ_AVAIL_F_NO_INTERRUPT suppresses the used-buffer interrupt.
    driver.set_avail_flags(0, 1);
    driver.post(0, {TestDriver::ChainBuffer::in({5})});
    EXPECT_EQ(dev.completions(), uint64_t(3));
    EXPECT_EQ(dev.interrupt_status(), 0u);
    EXPECT_EQ(levels.size(), size_t(2));

    // Clearing the flag re-enables interrupts for the next completion.
    driver.set_avail_flags(0, 0);
    driver.post(0, {TestDriver::ChainBuffer::in({6})});
    EXPECT_EQ(dev.completions(), uint64_t(4));
    EXPECT_EQ(dev.interrupt_status(), uint32_t(kInterruptUsedBuffer));
    EXPECT(levels.size() >= size_t(3));

    // Config-change interrupt merges with an already asserted line.
    dev.raise_config();
    EXPECT_EQ(dev.interrupt_status(),
              uint32_t(kInterruptUsedBuffer | kInterruptConfigChange));
    EXPECT_EQ(dev.config_generation(), 1u);
    const size_t levels_before = levels.size();
    driver.write32(mmio::kInterruptAck, kInterruptUsedBuffer);
    EXPECT_EQ(dev.interrupt_status(), uint32_t(kInterruptConfigChange));
    EXPECT(dev.irq_asserted());
    EXPECT_EQ(levels.size(), levels_before); // still high, no new edge
    driver.write32(mmio::kInterruptAck, kInterruptConfigChange);
    EXPECT_EQ(dev.interrupt_status(), 0u);
    EXPECT(!dev.irq_asserted());
    EXPECT_EQ(levels.back(), false);

    // Reset with the line asserted deasserts it through the callback.
    dev.raise_config();
    EXPECT(dev.irq_asserted());
    driver.write32(mmio::kStatus, 0);
    EXPECT(!dev.irq_asserted());
    EXPECT_EQ(dev.interrupt_status(), 0u);
    EXPECT(!static_cast<bool>(levels.back()));
}

TEST(mmio_reset_clears_queues_selectors_and_status) {
    FlatMemory mem(1u << 20);
    Dma dma(&mem, {});
    MmioTestDevice dev(dma);
    TestDriver driver(mem, dev);
    driver.initialize(2, 16);
    driver.post(1, {TestDriver::ChainBuffer::in({1})});
    EXPECT(dev.irq_asserted());
    EXPECT_EQ(dev.queue_ready(0), true);
    EXPECT_EQ(dev.queue_ready(1), true);
    EXPECT_EQ(dev.queue(0).num, 16u);
    driver.write32(mmio::kDeviceFeaturesSel, 1);
    driver.write32(mmio::kQueueSel, 1);
    const uint64_t resets_before = dev.resets();

    driver.write32(mmio::kStatus, 0);
    EXPECT_EQ(dev.resets(), resets_before + 1);
    EXPECT_EQ(dev.status(), 0u);
    EXPECT(!dev.configured());
    EXPECT(!dev.needs_reset());
    EXPECT_EQ(dev.interrupt_status(), 0u);
    EXPECT(!dev.irq_asserted());
    EXPECT(!dev.queue_ready(0));
    EXPECT(!dev.queue_ready(1));
    EXPECT_EQ(dev.queue(0).num, 0u);
    EXPECT_EQ(dev.queue(1).num, 0u);
    EXPECT_EQ(dev.queue(0).desc, 0u);
    EXPECT_EQ(dev.queue(0).avail, 0u);
    EXPECT_EQ(dev.queue(0).used, 0u);
    EXPECT_EQ(dev.queue(0).next_avail, uint16_t(0));
    EXPECT_EQ(dev.queue(0).used_idx, uint16_t(0));

    // Selectors are back to their reset values: DeviceFeatures reads the low word,
    // QueueNumMax reads queue 0's limit.
    EXPECT_EQ(dev.mmio_read(mmio::kDeviceFeatures, 4), 0x1234u);
    EXPECT_EQ(dev.mmio_read(mmio::kQueueNumMax, 4), 128u);
    EXPECT(dev.all_queues_settled());

    // The device is reusable after reset.
    driver.initialize(2, 16);
    EXPECT(dev.configured());
    driver.post(1, {TestDriver::ChainBuffer::in({2})});
    EXPECT_EQ(dev.completions(), uint64_t(2));
    EXPECT_EQ(dev.interrupt_status(), uint32_t(kInterruptUsedBuffer));
}

TEST(mmio_config_change_generation_and_queue_state_queries) {
    FlatMemory mem(1u << 20);
    Dma dma(&mem, {});
    MmioTestDevice dev(dma);
    TestDriver driver(mem, dev);
    driver.initialize(2, 16);

    // Settled queue state before and after posting.
    EXPECT(dev.queue_settled(0));
    EXPECT(dev.all_queues_settled());
    TestDriver::Posted posted = driver.post(0, {TestDriver::ChainBuffer::in({1})}, false);
    (void)posted;
    EXPECT(!dev.queue_settled(0)); // driver posted, device has not consumed yet
    EXPECT(!dev.all_queues_settled());
    EXPECT(dev.queue_settled(1));
    dev.pump(); // host-side pump consumes without a notify
    EXPECT(dev.queue_settled(0));
    EXPECT(dev.all_queues_settled());
    EXPECT_EQ(dev.completions(), uint64_t(1));
    EXPECT(dev.queue_settled(99)); // out of range is treated as settled
    driver.write32(mmio::kInterruptAck, kInterruptUsedBuffer);
    EXPECT_EQ(dev.interrupt_status(), 0u);

    // Config generation bump + config-change interrupt.
    EXPECT_EQ(dev.config_generation(), 0u);
    dev.raise_config();
    EXPECT_EQ(dev.config_generation(), 1u);
    EXPECT_EQ(dev.mmio_read(mmio::kConfigGeneration, 4), 1u);
    EXPECT_EQ(dev.interrupt_status(), uint32_t(kInterruptConfigChange));
    driver.write32(mmio::kInterruptAck, kInterruptConfigChange);
    dev.raise_config();
    EXPECT_EQ(dev.config_generation(), 2u);
    EXPECT_EQ(dev.mmio_read(mmio::kConfigGeneration, 4), 2u);
    EXPECT_EQ(dev.interrupt_status(), uint32_t(kInterruptConfigChange));

    // Unhandled host-side pump on a queue is harmless.
    dev.pump_queue(99);
    EXPECT(!dev.needs_reset());
}
