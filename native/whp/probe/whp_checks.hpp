// SPDX-License-Identifier: GPL-2.0-or-later
// Standalone Windows Hypervisor Platform probe checks (P0-06).
#pragma once

#include "json.hpp"

#include <windows.h>

#include <string>

namespace whp_probe {

struct WhpModuleInfo {
    bool loaded = false;
    DWORD loadError = 0;
    std::string path;
    std::string version;
};

// Loads WinHvPlatform.dll just long enough to report its path and file version.
WhpModuleInfo QueryWhpModuleInfo();

// Writes host-level facts (OS build, CPU count, WinHvPlatform module info).
void WriteHostFacts(JsonWriter& json);

// Runs every WHP check in the current process context and returns the complete
// self-mode JSON document (schema "chrix.whp-probe/1", mode "self").
std::string RunSelfProbeJson(int iterations);

}  // namespace whp_probe
