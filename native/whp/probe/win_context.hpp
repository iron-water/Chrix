// SPDX-License-Identifier: GPL-2.0-or-later
// Process token identity and low-privilege child launch helpers for the WHP probe.
#pragma once

#include "json.hpp"

#include <windows.h>

#include <string>

namespace whp_probe {

struct TokenIdentity {
    bool queried = false;
    DWORD queryError = 0;
    bool elevated = false;
    DWORD elevationType = 0;
    bool appContainer = false;
    DWORD capabilityCount = 0;
    bool adminGroupEnabled = false;
    DWORD integrityRid = 0;
    DWORD pid = 0;
};

TokenIdentity QueryTokenIdentity(HANDLE process);
TokenIdentity QuerySelfIdentity();
const char* IntegrityName(DWORD rid);
void WriteIdentity(JsonWriter& json, const TokenIdentity& identity);

// Builds a non-elevated, medium-integrity primary token from the current elevated token.
// Mirrors the Chrix elevated-broker launch (CreateRestrictedToken LUA_TOKEN, owner + default
// DACL fixups, WinMediumLabelSid). Returns nullptr on failure and sets the last Win32 error.
HANDLE CreateRestrictedStandardToken();

struct ChildLaunch {
    bool attempted = false;
    bool appContainer = false;
    std::string method;
    bool spawned = false;
    DWORD lastError = 0;
    bool timedOut = false;
    DWORD exitCode = 0;
    DWORD elapsedMs = 0;
    bool childTokenObserved = false;
    TokenIdentity childToken;
    bool profileCreated = false;
    HRESULT profileDeleteHr = S_OK;
    bool fixtureRemoved = false;
    size_t stdoutBytes = 0;
    size_t stderrBytes = 0;
    bool stdoutValidJson = false;
    std::string stdoutText;
    std::string stderrText;
};

// Launches the probe executable as a non-elevated standard child using the given restricted
// primary token (CreateProcessAsUserW, inheriting only the output pipe handles).
ChildLaunch SpawnStandardChild(const std::wstring& exePath, const std::wstring& args,
                               HANDLE restrictedToken, DWORD timeoutMs = 60000);

// Launches the probe executable inside a zero-capability AppContainer. When restrictedToken is
// non-null the child is created with CreateProcessAsUserW(token, ...) + SECURITY_CAPABILITIES
// (the Chrix worker launch shape). When null (caller is already non-elevated) CreateProcessW
// with SECURITY_CAPABILITIES is used.
ChildLaunch SpawnAppContainerChild(const std::wstring& exePath, const std::wstring& args,
                                   HANDLE restrictedTokenOrNull, DWORD timeoutMs = 60000);

void WriteChildLaunch(JsonWriter& json, const ChildLaunch& launch);

// UTF-16 to UTF-8 helper shared by probe sources.
std::string Utf8(const std::wstring& text);

}  // namespace whp_probe
