// Portable interface so the snapshot orchestrator does not depend on WHP
// headers and can be unit tested with fake CPU state providers.
#pragma once

#include <vector>

#include "whp_snapshot/status.hpp"
#include "whp_snapshot/types.hpp"

namespace chrix::whp::snapshot {

class CpuStateSource {
public:
    virtual ~CpuStateSource() = default;
    // Replaces `out` with the current per-vCPU state, ascending by vpIndex.
    virtual Status Capture(std::vector<VcpuState>& out) = 0;
};

}  // namespace chrix::whp::snapshot
