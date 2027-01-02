// Minimal, self-contained SHA-256 used for snapshot integrity digests.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace chrix::whp::snapshot {

using Sha256Digest = std::array<std::uint8_t, 32>;

Sha256Digest Sha256(std::span<const std::uint8_t> data) noexcept;

}  // namespace chrix::whp::snapshot
