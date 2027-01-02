// SPDX-License-Identifier: GPL-2.0-or-later
//
// Chrix one-shot pre-started WHP Linux standby pool (native/whp/standby).
//
// A warm pool of at most kMaxPoolSize (2) small (<= kMaxMemoryMiB = 384 MiB)
// WHP Linux guests.  Each guest is a fresh `chrix-whp.exe` process running a
// trusted static C PID 1 (guest/standby-init.c) that boots without any
// project files or user accounts, prints STANDBY_READY and parks on the COM1
// serial console.  A lease is sent over the guest's serial stdin (identity +
// real shell task or basic C program); the guest executes exactly one task
// and powers off; the pool destroys that VMM process (one-shot consumption)
// and warms a replacement.  When WHP is not available the pool reports
// whp_unavailable and never falls back to host execution or another runtime.
#pragma once

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>

namespace chrix::whp::standby {

inline constexpr uint32_t kProto = 1;
inline constexpr uint32_t kMaxPoolSize = 2;     // host limit: <= 2 concurrent guests
inline constexpr uint32_t kMaxMemoryMiB = 384;  // host limit: 384 MiB per guest
inline constexpr uint32_t kMinMemoryMiB = 64;
inline constexpr uint32_t kDefaultPoolSize = 2;
inline constexpr uint32_t kDefaultMemoryMiB = 384;
inline constexpr size_t kMaxPayloadBytes = 2048;   // decoded cmd/argv bytes
inline constexpr size_t kMaxOutputBytes = 4096;    // guest keeps at most this much output
inline constexpr uint32_t kGuestMaxTimeoutMs = 120000;
inline constexpr size_t kMaxLeaseLineBytes = 3000; // stays below the guest 3072 cap / UART RX deque

struct WhpProbe {
    bool available = false;
    std::string detail;  // ok | missing_dll | missing_export | not_present | error_0x...
};

struct Config {
    std::filesystem::path vmm;     // chrix-whp.exe
    std::filesystem::path kernel;  // bzImage
    std::filesystem::path initrd;  // standby initramfs
    uint32_t poolSize = kDefaultPoolSize;
    uint32_t memoryMiB = kDefaultMemoryMiB;
    uint32_t cpus = 1;
    uint32_t bootTimeoutMs = 20000;
    uint32_t taskTimeoutMs = 20000;
    uint32_t waitTimeoutMs = 30000;
    uint32_t standbyTtlMs = 120000;
    uint32_t maxTaskTimeoutMs = kGuestMaxTimeoutMs;
    std::wstring winhvLibrary = L"WinHvPlatform.dll";  // test seam for a missing WHP
    std::filesystem::path tracePath;                   // optional serial/stderr trace
    int debug = 0;
};

struct LeaseRequest {
    std::string mode;        // "shell" | "argv"
    std::string payloadB64;  // base64(command) or base64(NUL-joined argv)
    uint32_t timeoutMs = 0;  // 0 -> Config::taskTimeoutMs
};

struct LeaseResult {
    bool ok = false;
    std::string error;   // token: whp_unavailable | asset_missing | bad_request | no_ready | ...
    std::string detail;  // token
    std::string leaseId;
    std::string nonce;
    std::string bootId;
    uint32_t vmmPid = 0;
    int vmmExit = -1;
    int exitCode = -1;
    uint64_t totalBytes = 0;
    uint64_t lines = 0;
    bool truncated = false;
    bool timedOut = false;
    uint64_t leaseMs = 0;     // host wall time from lease write to BYE
    uint64_t taskMs = 0;      // guest-measured task wall time
    uint64_t readyAgeMs = 0;  // how long the instance had been warm before leasing
    std::string output;       // decoded task output bytes (<= kMaxOutputBytes)
};

WhpProbe ProbeWhp(const std::wstring& library);
std::string Base64Encode(const std::string& in);
bool Base64Decode(const std::string& in, std::string* out);
std::string SanitizeToken(const std::string& in);
std::string Utf8FromWide(const std::wstring& in);

class Pool {
public:
    explicit Pool(Config cfg);
    ~Pool();
    Pool(const Pool&) = delete;
    Pool& operator=(const Pool&) = delete;

    // Probes WHP (never falls back) and validates the three assets, then
    // starts the replenisher.  On false *detail explains why (token).
    bool Start(std::string* detail);
    void Stop();

    // Waits for a warm instance, sends the lease, waits for the one-shot
    // result and destroys the instance.  Never executes anything on the host.
    LeaseResult Borrow(const LeaseRequest& req);

    // Waits until Config::poolSize instances are warm (READY).
    bool WaitReady(uint32_t timeoutMs, std::string* detail);

    std::string StatusLine();
    std::string SummaryFields();

    bool WhpAvailable() const;
    std::string WhpDetail() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace chrix::whp::standby
