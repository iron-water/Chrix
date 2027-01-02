// SPDX-License-Identifier: GPL-2.0-or-later
//
// whp-standby: one-shot pre-started WHP Linux standby pool prototype.
//
//   whp-standby.exe serve --vmm <chrix-whp.exe> --kernel <bzImage> --initrd <standby.cpio[.gz]>
//                         [--pool-size 1..2] [--memory-mib 64..384] [--cpus 1..2]
//                         [--boot-timeout-ms N] [--lease-timeout-ms N]
//                         [--wait-timeout-ms N] [--standby-ttl-ms N]
//                         [--winhv-library <dll>] [--trace <file>] [--debug N]
//
// `serve` is a line-oriented control process for tests and embedding tests:
// it warms the pool, prints one STANDBY_POOL line and then answers commands
// on stdin with one line each on stdout:
//
//   PING                                    -> PONG proto=1
//   STATUS                                  -> STATUS ... counters + instances
//   WAIT_READY <timeoutMs>                  -> OK ... | ERR code=timeout|whp_unavailable|...
//   BORROW shell <base64(cmd)> [timeoutMs]  -> LEASE ok ... | LEASE err code=...
//   BORROW argv  <base64(argv)> [timeoutMs] -> LEASE ok ... | LEASE err code=...
//   SHUTDOWN                                -> BYE ok=1 ... (then exit 0)
//
// No command is ever executed on the host: when WHP is unavailable (probe
// failure or the --winhv-library test seam) every borrow fails with
// whp_unavailable and nothing is spawned.
#include "standby.h"

#include <fcntl.h>
#include <io.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

using namespace chrix::whp::standby;

namespace {

void PrintUsage()
{
    std::fputs(
        "whp-standby - one-shot pre-started WHP Linux standby pool (prototype)\n"
        "\n"
        "Usage:\n"
        "  whp-standby serve --vmm <chrix-whp.exe> --kernel <bzImage> --initrd <standby.cpio[.gz]>\n"
        "                    [--pool-size <1..2>] [--memory-mib <64..384>] [--cpus <1..2>]\n"
        "                    [--boot-timeout-ms <N>] [--lease-timeout-ms <N>]\n"
        "                    [--wait-timeout-ms <N>] [--standby-ttl-ms <N>]\n"
        "                    [--winhv-library <dll>] [--trace <file>] [--debug <N>]\n"
        "  whp-standby --help\n"
        "\n"
        "Host limits enforced by this prototype: pool-size 1..2 (at most two guests\n"
        "alive at once), memory-mib 64..384 (384 MiB small guests), cpus 1..2.\n"
        "Each guest serves exactly one lease and is destroyed afterwards.\n"
        "When WHP is unavailable the pool does not fall back: borrows return\n"
        "whp_unavailable and nothing is spawned.\n",
        stderr);
}

bool ParseU32(const std::wstring& s, uint32_t* out)
{
    if (s.empty() || s.size() > 10) return false;
    uint64_t v = 0;
    for (wchar_t c : s) {
        if (c < L'0' || c > L'9') return false;
        v = v * 10 + (uint64_t)(c - L'0');
        if (v > 0xFFFFFFFFull) return false;
    }
    *out = (uint32_t)v;
    return true;
}

bool ParseU32A(const std::string& s, uint32_t* out)
{
    if (s.empty() || s.size() > 10) return false;
    uint64_t v = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
        v = v * 10 + (uint64_t)(c - '0');
        if (v > 0xFFFFFFFFull) return false;
    }
    *out = (uint32_t)v;
    return true;
}

std::vector<std::string> SplitSpaces(const std::string& line)
{
    std::vector<std::string> out;
    size_t i = 0;
    while (i < line.size()) {
        while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) ++i;
        if (i >= line.size()) break;
        const size_t s = i;
        while (i < line.size() && line[i] != ' ' && line[i] != '\t') ++i;
        out.push_back(line.substr(s, i - s));
    }
    return out;
}

void WriteLine(const std::string& s)
{
    std::fwrite(s.data(), 1, s.size(), stdout);
    std::fputc('\n', stdout);
    std::fflush(stdout);
}

void CmdWaitReady(Pool& pool, const Config& cfg, uint32_t timeoutMs)
{
    if (!pool.WhpAvailable()) {
        WriteLine("ERR code=whp_unavailable detail=" + SanitizeToken(pool.WhpDetail()));
        return;
    }
    std::string detail;
    if (pool.WaitReady(timeoutMs, &detail)) {
        WriteLine("OK proto=" + std::to_string(kProto) + " pool=" + std::to_string(cfg.poolSize) +
                  " detail=-");
        return;
    }
    if (detail == "timeout") WriteLine("ERR code=timeout detail=timeout");
    else if (detail == "vmm" || detail == "kernel" || detail == "initrd")
        WriteLine("ERR code=asset_missing detail=" + detail);
    else WriteLine("ERR code=" + SanitizeToken(detail) + " detail=-");
}

void CmdBorrow(Pool& pool, Config& cfg, const std::vector<std::string>& parts)
{
    // BORROW <shell|argv> <base64 payload> [timeoutMs]
    if (parts.size() < 3 || parts.size() > 4) {
        WriteLine("LEASE err code=bad_request detail=usage");
        return;
    }
    LeaseRequest req;
    req.mode = parts[1];
    req.payloadB64 = parts[2];
    if (parts.size() == 4) {
        uint32_t t = 0;
        if (!ParseU32A(parts[3], &t)) {
            WriteLine("LEASE err code=bad_request detail=timeout");
            return;
        }
        req.timeoutMs = t;
    }
    const LeaseResult res = pool.Borrow(req);
    if (!res.ok) {
        WriteLine("LEASE err code=" + SanitizeToken(res.error) + " detail=" +
                  SanitizeToken(res.detail));
        return;
    }
    char head[512];
    std::snprintf(head, sizeof head,
                  "LEASE ok id=%s nonce=%s boot=%s vmmPid=%u vmmExit=%d exit=%d bytes=%llu "
                  "lines=%llu truncated=%d timeout=%d leaseMs=%llu taskMs=%llu readyAgeMs=%llu "
                  "output=",
                  res.leaseId.c_str(), res.nonce.c_str(), res.bootId.c_str(), res.vmmPid,
                  res.vmmExit, res.exitCode, (unsigned long long)res.totalBytes,
                  (unsigned long long)res.lines, res.truncated ? 1 : 0, res.timedOut ? 1 : 0,
                  (unsigned long long)res.leaseMs, (unsigned long long)res.taskMs,
                  (unsigned long long)res.readyAgeMs);
    WriteLine(std::string(head) + Base64Encode(res.output));
    (void)cfg;
}

int Serve(Config cfg)
{
    _setmode(_fileno(stdout), _O_BINARY);
    _setmode(_fileno(stdin), _O_BINARY);

    Pool pool(cfg);
    std::string detail;
    const bool started = pool.Start(&detail);
    char poolLine[512];
    std::snprintf(poolLine, sizeof poolLine,
                  "STANDBY_POOL whp=%d detail=%s proto=%u pool=%u memoryMiB=%u cpus=%u "
                  "maxPool=%u maxMemoryMiB=%u started=%d",
                  pool.WhpAvailable() ? 1 : 0, SanitizeToken(detail).c_str(), kProto, cfg.poolSize,
                  cfg.memoryMiB, cfg.cpus, kMaxPoolSize, kMaxMemoryMiB, started ? 1 : 0);
    WriteLine(poolLine);

    std::string line;
    std::cin.clear();
    for (;;) {
        line.clear();
        if (!std::getline(std::cin, line)) break;  // EOF: shut down cleanly
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
        if (line.empty()) continue;
        const std::vector<std::string> parts = SplitSpaces(line);
        if (parts.empty()) continue;
        const std::string& verb = parts[0];
        if (verb == "PING") {
            WriteLine("PONG proto=" + std::to_string(kProto));
        } else if (verb == "STATUS") {
            WriteLine(pool.StatusLine());
        } else if (verb == "WAIT_READY") {
            uint32_t ms = 30000;
            if (parts.size() >= 2 && !ParseU32A(parts[1], &ms)) {
                WriteLine("ERR code=bad_request detail=timeout");
            } else {
                CmdWaitReady(pool, cfg, ms);
            }
        } else if (verb == "BORROW") {
            CmdBorrow(pool, cfg, parts);
        } else if (verb == "SHUTDOWN") {
            pool.Stop();
            WriteLine("BYE ok=1 " + pool.SummaryFields());
            return 0;
        } else {
            WriteLine("ERR code=unknown_command detail=" + SanitizeToken(verb));
        }
    }
    pool.Stop();
    return 0;
}

}  // namespace

int wmain(int argc, wchar_t** argv)
{
    if (argc < 2) {
        PrintUsage();
        return 2;
    }
    const std::wstring command = argv[1];
    if (command == L"--help" || command == L"-h" || command == L"/?") {
        PrintUsage();
        return 0;
    }
    if (command != L"serve") {
        std::fputs("whp-standby: unknown command (expected serve)\n", stderr);
        PrintUsage();
        return 2;
    }

    Config cfg;
    std::wstring assets;
    std::wstring vmm, kernel, initrd;
    bool haveVmm = false, haveKernel = false, haveInitrd = false;
    for (int i = 2; i < argc; ++i) {
        const std::wstring a = argv[i];
        auto next = [&](const wchar_t*& out) -> bool {
            if (i + 1 >= argc) return false;
            out = argv[++i];
            return true;
        };
        const wchar_t* v = nullptr;
        if (a == L"--help" || a == L"-h" || a == L"/?") {
            PrintUsage();
            return 0;
        } else if (a == L"--assets") {
            if (!next(v)) { std::fwprintf(stderr, L"whp-standby: --assets needs a value\n"); return 2; }
            assets = v;
        } else if (a == L"--vmm") {
            if (!next(v)) { std::fwprintf(stderr, L"whp-standby: --vmm needs a value\n"); return 2; }
            vmm = v;
            haveVmm = true;
        } else if (a == L"--kernel") {
            if (!next(v)) { std::fwprintf(stderr, L"whp-standby: --kernel needs a value\n"); return 2; }
            kernel = v;
            haveKernel = true;
        } else if (a == L"--initrd") {
            if (!next(v)) { std::fwprintf(stderr, L"whp-standby: --initrd needs a value\n"); return 2; }
            initrd = v;
            haveInitrd = true;
        } else if (a == L"--pool-size" || a == L"--memory-mib" || a == L"--cpus" ||
                   a == L"--boot-timeout-ms" || a == L"--lease-timeout-ms" ||
                   a == L"--wait-timeout-ms" || a == L"--standby-ttl-ms" || a == L"--debug") {
            if (!next(v)) {
                std::fwprintf(stderr, L"whp-standby: %ls needs a value\n", a.c_str());
                return 2;
            }
            uint32_t num = 0;
            if (!ParseU32(v, &num)) {
                std::fwprintf(stderr, L"whp-standby: bad number for %ls\n", a.c_str());
                return 2;
            }
            if (a == L"--pool-size") cfg.poolSize = num;
            else if (a == L"--memory-mib") cfg.memoryMiB = num;
            else if (a == L"--cpus") cfg.cpus = num;
            else if (a == L"--boot-timeout-ms") cfg.bootTimeoutMs = num;
            else if (a == L"--lease-timeout-ms") cfg.taskTimeoutMs = num;
            else if (a == L"--wait-timeout-ms") cfg.waitTimeoutMs = num;
            else if (a == L"--standby-ttl-ms") cfg.standbyTtlMs = num;
            else cfg.debug = (int)num;
        } else if (a == L"--winhv-library") {
            if (!next(v)) { std::fwprintf(stderr, L"whp-standby: --winhv-library needs a value\n"); return 2; }
            cfg.winhvLibrary = v;
        } else if (a == L"--trace") {
            if (!next(v)) { std::fwprintf(stderr, L"whp-standby: --trace needs a value\n"); return 2; }
            cfg.tracePath = v;
        } else {
            std::fwprintf(stderr, L"whp-standby: unknown option: %ls\n", a.c_str());
            return 2;
        }
    }
    if (!assets.empty()) {
        if (!haveVmm) { vmm = assets + L"\\chrix-whp.exe"; haveVmm = true; }
        if (!haveKernel) { kernel = assets + L"\\bzImage"; haveKernel = true; }
    }
    if (!haveVmm || !haveKernel || !haveInitrd) {
        std::fputs("whp-standby: --vmm, --kernel and --initrd are required\n", stderr);
        return 2;
    }
    cfg.vmm = vmm;
    cfg.kernel = kernel;
    cfg.initrd = initrd;

    if (cfg.poolSize < 1 || cfg.poolSize > kMaxPoolSize) {
        std::fputs("whp-standby: pool-size must be 1..2 (host limit: at most 2 concurrent guests)\n",
                   stderr);
        return 2;
    }
    if (cfg.memoryMiB < kMinMemoryMiB || cfg.memoryMiB > kMaxMemoryMiB) {
        std::fputs("whp-standby: memory-mib must be 64..384 (host limit: 384 MiB per guest)\n",
                   stderr);
        return 2;
    }
    if (cfg.cpus < 1 || cfg.cpus > 2) {
        std::fputs("whp-standby: cpus must be 1..2\n", stderr);
        return 2;
    }
    if (cfg.bootTimeoutMs < 1000 || cfg.bootTimeoutMs > 120000) {
        std::fputs("whp-standby: boot-timeout-ms must be 1000..120000\n", stderr);
        return 2;
    }
    if (cfg.taskTimeoutMs < 100 || cfg.taskTimeoutMs > kGuestMaxTimeoutMs) {
        std::fputs("whp-standby: lease-timeout-ms must be 100..120000\n", stderr);
        return 2;
    }
    if (cfg.waitTimeoutMs < 100 || cfg.waitTimeoutMs > 300000) {
        std::fputs("whp-standby: wait-timeout-ms must be 100..300000\n", stderr);
        return 2;
    }
    if (cfg.standbyTtlMs < 1000 || cfg.standbyTtlMs > 600000) {
        std::fputs("whp-standby: standby-ttl-ms must be 1000..600000\n", stderr);
        return 2;
    }
    return Serve(cfg);
}
