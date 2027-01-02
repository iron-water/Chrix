#include "whp_snapshot/cpu_state.hpp"

#include <cstring>

namespace chrix::whp::snapshot {
namespace {

constexpr WHV_REGISTER_NAME kLayout[] = {
    // General purpose registers.
    WHvX64RegisterRax, WHvX64RegisterRcx, WHvX64RegisterRdx, WHvX64RegisterRbx,
    WHvX64RegisterRsp, WHvX64RegisterRbp, WHvX64RegisterRsi, WHvX64RegisterRdi,
    WHvX64RegisterR8,  WHvX64RegisterR9,  WHvX64RegisterR10, WHvX64RegisterR11,
    WHvX64RegisterR12, WHvX64RegisterR13, WHvX64RegisterR14, WHvX64RegisterR15,
    WHvX64RegisterRip, WHvX64RegisterRflags,
    // Segments and tables.
    WHvX64RegisterEs, WHvX64RegisterCs, WHvX64RegisterSs, WHvX64RegisterDs,
    WHvX64RegisterFs, WHvX64RegisterGs, WHvX64RegisterLdtr, WHvX64RegisterTr,
    WHvX64RegisterIdtr, WHvX64RegisterGdtr,
    // Control and debug registers.
    WHvX64RegisterCr0, WHvX64RegisterCr2, WHvX64RegisterCr3, WHvX64RegisterCr4, WHvX64RegisterCr8,
    WHvX64RegisterDr0, WHvX64RegisterDr1, WHvX64RegisterDr2, WHvX64RegisterDr3,
    WHvX64RegisterDr6, WHvX64RegisterDr7,
    WHvX64RegisterXCr0,
    // MSRs needed to resume a guest in the same execution mode.
    WHvX64RegisterEfer, WHvX64RegisterPat, WHvX64RegisterStar, WHvX64RegisterLstar,
    WHvX64RegisterCstar, WHvX64RegisterSfmask, WHvX64RegisterSysenterCs,
    WHvX64RegisterSysenterEip, WHvX64RegisterSysenterEsp, WHvX64RegisterKernelGsBase,
};

constexpr std::size_t kLayoutCount = sizeof(kLayout) / sizeof(kLayout[0]);
constexpr std::size_t kRegRecordSize = 4 + 4 + sizeof(WHV_REGISTER_VALUE);  // name, size, value
constexpr std::size_t kRegHeaderSize = 16;

void AppendU32(std::vector<std::uint8_t>& out, std::uint32_t v) {
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<std::uint8_t>(v >> (i * 8)));
}
std::uint32_t ReadU32(const std::uint8_t* p) {
    return std::uint32_t(p[0]) | (std::uint32_t(p[1]) << 8) | (std::uint32_t(p[2]) << 16) |
           (std::uint32_t(p[3]) << 24);
}

Status GetStateBlob(WHV_PARTITION_HANDLE partition,
                    std::uint32_t vpIndex,
                    WHV_VIRTUAL_PROCESSOR_STATE_TYPE type,
                    std::uint32_t maxBytes,
                    std::vector<std::uint8_t>& out) {
    std::uint32_t capacity = maxBytes < 4096 ? 4096 : maxBytes;
    out.assign(capacity, 0);
    UINT32 written = 0;
    HRESULT hr = WHvGetVirtualProcessorState(partition, vpIndex, type, out.data(), capacity, &written);
    if (FAILED(hr) && written > capacity) {
        capacity = written;
        out.assign(capacity, 0);
        hr = WHvGetVirtualProcessorState(partition, vpIndex, type, out.data(), capacity, &written);
    }
    if (FAILED(hr))
        return Status::Error(Errc::WhpCallFailed, "WHvGetVirtualProcessorState failed", static_cast<long>(hr));
    if (written == 0 || written > capacity)
        return Status::Error(Errc::InvalidState, "WHvGetVirtualProcessorState reported an unexpected size");
    out.resize(written);
    return Status::Ok();
}

}  // namespace

std::span<const WHV_REGISTER_NAME> RegisterLayout() noexcept {
    return std::span<const WHV_REGISTER_NAME>(kLayout, kLayoutCount);
}

void EncodeRegisterBlob(std::span<const WHV_REGISTER_VALUE> values, std::vector<std::uint8_t>& out) {
    out.clear();
    out.reserve(kRegHeaderSize + kLayoutCount * kRegRecordSize);
    const auto layout = RegisterLayout();
    const std::size_t count = values.size() < layout.size() ? values.size() : layout.size();
    AppendU32(out, kRegisterBlobMagic);
    AppendU32(out, static_cast<std::uint32_t>(count));
    AppendU32(out, kRegisterLayoutVersion);
    AppendU32(out, 0);
    for (std::size_t i = 0; i < count; ++i) {
        AppendU32(out, static_cast<std::uint32_t>(layout[i]));
        AppendU32(out, static_cast<std::uint32_t>(sizeof(WHV_REGISTER_VALUE)));
        const auto* raw = reinterpret_cast<const std::uint8_t*>(&values[i]);
        out.insert(out.end(), raw, raw + sizeof(WHV_REGISTER_VALUE));
    }
}

Status DecodeRegisterBlob(std::span<const std::uint8_t> blob, std::vector<WHV_REGISTER_VALUE>& out) {
    out.clear();
    const auto layout = RegisterLayout();
    if (blob.size() < kRegHeaderSize) return Status::Error(Errc::CorruptSnapshot, "register blob too short");
    if (ReadU32(blob.data()) != kRegisterBlobMagic)
        return Status::Error(Errc::CorruptSnapshot, "bad register blob magic");
    const std::uint32_t count = ReadU32(blob.data() + 4);
    const std::uint32_t version = ReadU32(blob.data() + 8);
    if (version != kRegisterLayoutVersion)
        return Status::Error(Errc::UnsupportedVersion, "unsupported register layout version");
    if (count != layout.size())
        return Status::Error(Errc::CorruptSnapshot, "register blob layout mismatch");
    if (blob.size() != kRegHeaderSize + static_cast<std::size_t>(count) * kRegRecordSize)
        return Status::Error(Errc::CorruptSnapshot, "register blob length mismatch");
    out.resize(count);
    for (std::size_t i = 0; i < count; ++i) {
        const std::uint8_t* rec = blob.data() + kRegHeaderSize + i * kRegRecordSize;
        if (ReadU32(rec) != static_cast<std::uint32_t>(layout[i]))
            return Status::Error(Errc::CorruptSnapshot, "register blob order mismatch");
        if (ReadU32(rec + 4) != sizeof(WHV_REGISTER_VALUE))
            return Status::Error(Errc::CorruptSnapshot, "register blob record size mismatch");
        std::memcpy(&out[i], rec + 8, sizeof(WHV_REGISTER_VALUE));
    }
    return Status::Ok();
}

Status CaptureVcpuState(WHV_PARTITION_HANDLE partition,
                        std::uint32_t vpIndex,
                        const CpuStateOptions& options,
                        VcpuState& out) {
    out = VcpuState{};
    if (partition == nullptr) return Status::Error(Errc::InvalidArgument, "null partition handle");
    out.vpIndex = vpIndex;

    const auto layout = RegisterLayout();
    std::vector<WHV_REGISTER_VALUE> values(layout.size());
    HRESULT hr = WHvGetVirtualProcessorRegisters(partition, vpIndex, layout.data(),
                                                 static_cast<UINT32>(layout.size()), values.data());
    if (FAILED(hr))
        return Status::Error(Errc::WhpCallFailed, "WHvGetVirtualProcessorRegisters failed", static_cast<long>(hr));
    EncodeRegisterBlob(values, out.registers);

    if (options.capture_xsave) {
        Status st = GetStateBlob(partition, vpIndex, WHvVirtualProcessorStateTypeXsaveState,
                                 options.max_xsave_bytes, out.xsave);
        if (!st.ok()) return st;
    }
    if (options.capture_apic) {
        std::vector<std::uint8_t> apic;
        Status st = GetStateBlob(partition, vpIndex, WHvVirtualProcessorStateTypeInterruptControllerState2,
                                 options.max_apic_bytes, apic);
        if (st.ok()) {
            out.apic = std::move(apic);
        } else if (options.require_apic) {
            return st;
        }
    }
    return Status::Ok();
}

Status RestoreVcpuState(WHV_PARTITION_HANDLE partition, const VcpuState& state) {
    if (partition == nullptr) return Status::Error(Errc::InvalidArgument, "null partition handle");
    const auto layout = RegisterLayout();
    std::vector<WHV_REGISTER_VALUE> values;
    Status st = DecodeRegisterBlob(state.registers, values);
    if (!st.ok()) return st;
    HRESULT hr = WHvSetVirtualProcessorRegisters(partition, state.vpIndex, layout.data(),
                                                 static_cast<UINT32>(values.size()), values.data());
    if (FAILED(hr))
        return Status::Error(Errc::WhpCallFailed, "WHvSetVirtualProcessorRegisters failed",
                             static_cast<long>(hr));
    if (!state.xsave.empty()) {
        hr = WHvSetVirtualProcessorState(partition, state.vpIndex, WHvVirtualProcessorStateTypeXsaveState,
                                         state.xsave.data(), static_cast<UINT32>(state.xsave.size()));
        if (FAILED(hr))
            return Status::Error(Errc::WhpCallFailed, "WHvSetVirtualProcessorState(Xsave) failed",
                                 static_cast<long>(hr));
    }
    if (!state.apic.empty()) {
        hr = WHvSetVirtualProcessorState(partition, state.vpIndex,
                                         WHvVirtualProcessorStateTypeInterruptControllerState2,
                                         state.apic.data(), static_cast<UINT32>(state.apic.size()));
        if (FAILED(hr))
            return Status::Error(Errc::WhpCallFailed, "WHvSetVirtualProcessorState(Apic) failed",
                                 static_cast<long>(hr));
    }
    return Status::Ok();
}

Status RestoreVcpuStates(WHV_PARTITION_HANDLE partition, std::span<const VcpuState> states) {
    for (const VcpuState& s : states) {
        Status st = RestoreVcpuState(partition, s);
        if (!st.ok()) return st;
    }
    return Status::Ok();
}

WhpCpuStateSource::WhpCpuStateSource(WHV_PARTITION_HANDLE partition,
                                     std::uint32_t vpCount,
                                     CpuStateOptions options)
    : partition_(partition), vpCount_(vpCount), options_(options) {}

Status WhpCpuStateSource::Capture(std::vector<VcpuState>& out) {
    out.clear();
    if (partition_ == nullptr) return Status::Error(Errc::InvalidArgument, "null partition handle");
    out.reserve(vpCount_);
    for (std::uint32_t vp = 0; vp < vpCount_; ++vp) {
        VcpuState state;
        Status st = CaptureVcpuState(partition_, vp, options_, state);
        if (!st.ok()) return st;
        if (options_.capture_xsave && state.xsave.empty()) ++xsave_failures_;
        if (options_.capture_apic && state.apic.empty()) {
            ++apic_failures_;
            if (options_.require_apic)
                return Status::Error(Errc::InvalidState, "APIC state unavailable for vCPU");
        }
        out.push_back(std::move(state));
    }
    return Status::Ok();
}

}  // namespace chrix::whp::snapshot
