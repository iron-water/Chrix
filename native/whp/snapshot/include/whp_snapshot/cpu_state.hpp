// WHP per-vCPU state capture / restore for snapshots: architectural
// registers, XSAVE area and local-APIC state.
//
// Measured WHP facts (Windows 11 26300, SDK 10.0.26100):
//   * WHvGet/SetVirtualProcessorRegisters round-trips the curated layout
//     below byte-for-byte across partitions once the register values are
//     legal (e.g. XCR0 must be a valid value; writing 0 fails 0xC0350005).
//   * XSAVE state (872 bytes here; size comes from WHP per machine) round
//     trips byte-exact when restored into a fresh partition created with the
//     same configuration. One caveat: after a guest has run without touching
//     x87, WHP reports XSTATE_BV with the x87 in-use bit clear (and FCW
//     reads 0). Restoring such a blob makes WHP report the component in-use
//     with the architectural init values (FCW=0x037F). Both describe the
//     same state; compare with XSTATE_BV-aware normalisation (see
//     tests/whp/snapshot XsaveCompatible) instead of raw bytes.
//   * APIC state (WHvVirtualProcessorStateTypeInterruptControllerState2,
//     4096 bytes) is only available when the partition enabled LAPIC
//     emulation before WHvSetupPartition:
//       WHvPartitionPropertyCodeLocalApicEmulationMode = WHvX64LocalApicEmulationModeXApic
//     Without it the query fails with 0xC0350006. The APIC register names
//     (WHvX64RegisterApicTpr, ...) are rejected by this WHP build.
//   * With LAPIC emulation enabled, secondary vCPUs (vpIndex > 0) start in
//     the wait-for-SIPI state: WHvRunVirtualProcessor blocks until a SIPI
//     is delivered (WHvRequestInterrupt, type WHvX64InterruptTypeSipi,
//     physical destination = vpIndex). Without LAPIC emulation they start
//     directly in the real-mode reset state.
//   * With LAPIC emulation enabled, `hlt` blocks inside
//     WHvRunVirtualProcessor instead of returning WHvRunVpExitReasonX64Halt.
//     Enable WHvPartitionPropertyCodeExtendedVmExits (X64CpuidExit) and a
//     CpuidExitList to get a host-visible stop at a CPUID instruction; WHP
//     leaves RIP on the CPUID instruction, so the host must add its length
//     (2 for `0F A2`) before resuming.
#pragma once

#include <cstdint>
#include <span>
#include <vector>

#include "whp_snapshot/cpu_state_source.hpp"
#include "whp_snapshot/status.hpp"
#include "whp_snapshot/types.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <WinHvPlatform.h>

namespace chrix::whp::snapshot {

inline constexpr std::uint32_t kRegisterBlobMagic = 0x31525043u;  // "CPR1"
inline constexpr std::uint32_t kRegisterLayoutVersion = 1;

struct CpuStateOptions {
    bool capture_xsave = true;
    bool capture_apic = true;
    // If true, a missing APIC state is an error. By default APIC capture is
    // best effort and `apic_capture_failures()` counts the misses.
    bool require_apic = false;
    std::uint32_t max_xsave_bytes = 16384;
    std::uint32_t max_apic_bytes = 16384;
};

// Canonical register order used by the register blob.
std::span<const WHV_REGISTER_NAME> RegisterLayout() noexcept;

// Serialise / parse the register blob (versioned, self-describing).
void EncodeRegisterBlob(std::span<const WHV_REGISTER_VALUE> values, std::vector<std::uint8_t>& out);
Status DecodeRegisterBlob(std::span<const std::uint8_t> blob, std::vector<WHV_REGISTER_VALUE>& out);

// Capture one vCPU. `out.registers` is always filled; `xsave`/`apic` are
// filled when requested and available.
Status CaptureVcpuState(WHV_PARTITION_HANDLE partition,
                        std::uint32_t vpIndex,
                        const CpuStateOptions& options,
                        VcpuState& out);

// Restore one vCPU. Registers, XSAVE and APIC blobs are applied in that
// order; absent blobs are skipped.
Status RestoreVcpuState(WHV_PARTITION_HANDLE partition, const VcpuState& state);
Status RestoreVcpuStates(WHV_PARTITION_HANDLE partition, std::span<const VcpuState> states);

// CpuStateSource over vpIndex 0..vpCount-1 of a live WHP partition.
class WhpCpuStateSource final : public CpuStateSource {
public:
    WhpCpuStateSource(WHV_PARTITION_HANDLE partition, std::uint32_t vpCount, CpuStateOptions options = {});

    Status Capture(std::vector<VcpuState>& out) override;

    std::uint32_t apic_capture_failures() const noexcept { return apic_failures_; }
    std::uint32_t xsave_capture_failures() const noexcept { return xsave_failures_; }

private:
    WHV_PARTITION_HANDLE partition_ = nullptr;
    std::uint32_t vpCount_ = 0;
    CpuStateOptions options_;
    std::uint32_t apic_failures_ = 0;
    std::uint32_t xsave_failures_ = 0;
};

}  // namespace chrix::whp::snapshot
