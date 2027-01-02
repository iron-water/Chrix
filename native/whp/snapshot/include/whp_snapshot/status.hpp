// Error and status vocabulary shared by the WHP snapshot module.
#pragma once

#include <cstdint>
#include <string>
#include <utility>

namespace chrix::whp::snapshot {

enum class Errc : std::uint32_t {
    Ok = 0,
    InvalidArgument,
    WhpUnavailable,
    WhpCallFailed,
    InvalidState,
    CorruptSnapshot,
    DigestMismatch,
    UnsupportedVersion,
    MissingParent,
    DuplicateSnapshot,
    IoFailure,
    OutOfMemory,
    Internal,
};

const char* ErrcName(Errc code) noexcept;

// Small non-throwing status object. `hresult` carries the raw WHP / Win32
// failure when the error came from the platform.
struct Status {
    Errc code = Errc::Ok;
    long hresult = 0;
    std::string message;

    bool ok() const noexcept { return code == Errc::Ok; }
    explicit operator bool() const noexcept { return ok(); }

    static Status Ok() { return {}; }
    static Status Error(Errc c, std::string m, long hr = 0) {
        Status s;
        s.code = c;
        s.message = std::move(m);
        s.hresult = hr;
        return s;
    }

    std::string ToString() const;
};

}  // namespace chrix::whp::snapshot
