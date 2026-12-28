#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <aclapi.h>
#include <bcrypt.h>
#include <objbase.h>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <algorithm>
#include <atomic>
#include <memory>
#include <string>
#include <thread>
#include <vector>

struct ChrixLaunchOpts {
    unsigned size;
    unsigned flags;
    HANDLE ramSection;
    unsigned long long affinityMask;
    unsigned priorityClass;
    unsigned cpuRateCapPct;
    unsigned ioPriority;
    unsigned memPriority;
    HANDLE initrdSection;
    unsigned initrdSize;
    HANDLE netWakeEvent;
};

extern "C" __declspec(dllimport) uintptr_t chrix_join_owner(HANDLE, uintptr_t);
extern "C" __declspec(dllimport) void *chrix_launch_owned_ex(
    const GUID *, HANDLE, uintptr_t, const wchar_t *, unsigned, unsigned,
    HANDLE, HANDLE, HANDLE, HANDLE, const ChrixLaunchOpts *);
extern "C" __declspec(dllimport) unsigned chrix_wait(void *, unsigned, unsigned *);
extern "C" __declspec(dllimport) void chrix_close(void *);
extern "C" __declspec(dllimport) int chrix_query_worker_metrics_ex(
    void *, unsigned long long *, unsigned *, unsigned *, unsigned *, unsigned *, unsigned *);

namespace {

// This is the physical arena bound, independent of guest ISA; defaults are unchanged.
constexpr uint32_t CHRIX_RAM_MIN_MIB = 48;
constexpr uint32_t CHRIX_RAM_MAX_MIB = 8192;
constexpr uint32_t DemandPagingThresholdMiB = 1536;
// Keep in sync with SharedCacheService.WarmPipeName in product/ResidentWarmPool.cs.
constexpr wchar_t ResidentPipe[] = L"chrix-warm-pool-v1";
static_assert(sizeof(ChrixLaunchOpts) == 64, "ChrixLaunchOpts ABI size");

struct HandleCloser {
    HANDLE v = nullptr;
    HandleCloser() = default;
    explicit HandleCloser(HANDLE h) : v(h) {}
    HandleCloser(const HandleCloser &) = delete;
    HandleCloser &operator=(const HandleCloser &) = delete;
    ~HandleCloser() { close(); }
    void close() {
        if (v && v != INVALID_HANDLE_VALUE) {
            CloseHandle(v);
        }
        v = nullptr;
    }
    HANDLE release() {
        HANDLE tmp = v;
        v = nullptr;
        return tmp;
    }
};

static bool get_env(const wchar_t *name, std::wstring &out) {
    out.clear();
    DWORD need = GetEnvironmentVariableW(name, nullptr, 0);
    if (need == 0) return false;
    std::wstring buf(need, L'\0');
    DWORD got = GetEnvironmentVariableW(name, buf.data(), need);
    if (got == 0 || got >= need) return false;
    buf.resize(got);
    out = std::move(buf);
    return true;
}

static bool env_equals(const wchar_t *name, const wchar_t *expected) {
    std::wstring val;
    return get_env(name, val) && val == expected;
}

static bool is_valid_hex64(const wchar_t *s) {
    if (!s || wcslen(s) != 64) return false;
    for (int i = 0; i < 64; i++) {
        wchar_t c = s[i];
        bool ok = (c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f') || (c >= L'A' && c <= L'F');
        if (!ok) return false;
    }
    return true;
}

static bool is_valid_cmdline(const wchar_t *s) {
    if (!s) return false;
    size_t len = wcslen(s);
    if (len > 450) return false;
    for (size_t i = 0; i < len; i++) {
        wchar_t c = s[i];
        if (c < L' ' || c > L'~' || c == L'"' || c == L'\\') return false;
    }
    return true;
}

static bool parse_u32_exact(const wchar_t *s, uint32_t minVal, uint32_t maxVal, uint32_t &out) {
    if (!s || s[0] < L'0' || s[0] > L'9') return false;
    wchar_t *end = nullptr;
    unsigned long v = wcstoul(s, &end, 10);
    if (!end || *end != L'\0' || v < minVal || v > maxVal) return false;
    out = static_cast<uint32_t>(v);
    return true;
}

static bool get_full_file(const wchar_t *path, std::wstring &out) {
    DWORD need = GetFullPathNameW(path, 0, nullptr, nullptr);
    if (need == 0) return false;
    std::wstring buf(need, L'\0');
    DWORD got = GetFullPathNameW(path, need, buf.data(), nullptr);
    if (got == 0 || got >= need) return false;
    buf.resize(got);
    DWORD attr = GetFileAttributesW(buf.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY) != 0) return false;
    out = std::move(buf);
    return true;
}

static bool dir_exists(const std::wstring &p) {
    if (p.empty()) return false;
    DWORD attr = GetFileAttributesW(p.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

static std::wstring trim_trailing_slashes(std::wstring s) {
    while (s.size() > 3 && (s.back() == L'\\' || s.back() == L'/')) s.pop_back();
    return s;
}

static void maybe_apply_configured_stage_root() {
    std::wstring existing;
    if (get_env(L"CHRIX_STAGE_ROOT", existing) && dir_exists(existing)) return;
    std::wstring localApp;
    if (!get_env(L"LOCALAPPDATA", localApp) || localApp.empty()) return;

    wchar_t curTempBuf[MAX_PATH]{};
    DWORD tn = GetTempPathW(MAX_PATH, curTempBuf);
    if (tn == 0 || tn >= MAX_PATH) return;
    std::wstring curTemp = trim_trailing_slashes(curTempBuf);
    std::wstring defTemp = trim_trailing_slashes(localApp + L"\\Temp");
    if (_wcsicmp(curTemp.c_str(), defTemp.c_str()) != 0) return;

    std::wstring prepPath = localApp + L"\\Chrix\\admin-prep.json";
    HandleCloser hf(CreateFileW(prepPath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (hf.v == INVALID_HANDLE_VALUE) { hf.v = nullptr; return; }
    char buf[8192]{};
    DWORD n = 0;
    if (!ReadFile(hf.v, buf, sizeof(buf) - 1, &n, nullptr) || n == 0) return;
    buf[n] = '\0';

    const char *key = "\"StageRoot\"";
    const char *pos = strstr(buf, key);
    if (!pos) return;
    pos += strlen(key);
    while (*pos && (*pos == ' ' || *pos == '\t' || *pos == '\r' || *pos == '\n')) pos++;
    if (*pos != ':') return;
    pos++;
    while (*pos && (*pos == ' ' || *pos == '\t' || *pos == '\r' || *pos == '\n')) pos++;
    if (*pos != '"') return;
    pos++;

    std::string raw;
    while (*pos && *pos != '"') {
        if (*pos == '\\' && pos[1]) {
            pos++;
            raw.push_back(*pos++);
        } else {
            raw.push_back(*pos++);
        }
    }
    if (*pos != '"' || raw.empty()) return;
    int wneed = MultiByteToWideChar(CP_UTF8, 0, raw.c_str(), static_cast<int>(raw.size()), nullptr, 0);
    if (wneed <= 0) return;
    std::wstring sr(static_cast<size_t>(wneed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, raw.c_str(), static_cast<int>(raw.size()), sr.data(), wneed);
    if (dir_exists(sr)) {
        SetEnvironmentVariableW(L"CHRIX_STAGE_ROOT", sr.c_str());
    }
}

static bool hash_view_sha256(const BYTE *data, ULONGLONG size, std::string &hexOut) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0) return false;
    bool ok = false;
    if (BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0) >= 0) {
        if (BCryptHashData(hash, const_cast<PUCHAR>(data), static_cast<ULONG>(size), 0) >= 0) {
            BYTE digest[32]{};
            if (BCryptFinishHash(hash, digest, 32, 0) >= 0) {
                static const char H[] = "0123456789abcdef";
                hexOut.resize(64);
                for (int i = 0; i < 32; i++) {
                    hexOut[2 * i] = H[digest[i] >> 4];
                    hexOut[2 * i + 1] = H[digest[i] & 15];
                }
                ok = true;
            }
        }
        BCryptDestroyHash(hash);
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

static bool read_exact(HANDLE h, void *buf, DWORD len) {
    BYTE *p = static_cast<BYTE *>(buf);
    DWORD done = 0;
    while (done < len) {
        DWORD got = 0;
        if (!ReadFile(h, p + done, len - done, &got, nullptr) || got == 0) return false;
        done += got;
    }
    return true;
}

static bool write_all(HANDLE h, const void *buf, DWORD len) {
    const BYTE *p = static_cast<const BYTE *>(buf);
    DWORD done = 0;
    while (done < len) {
        DWORD put = 0;
        if (!WriteFile(h, p + done, len - done, &put, nullptr) || put == 0) return false;
        done += put;
    }
    return true;
}

static std::string read_pipe_line(HANDLE h) {
    std::string s;
    char c = 0;
    DWORD n = 0;
    while (ReadFile(h, &c, 1, &n, nullptr) && n == 1) {
        if (c == '\n') break;
        if (c != '\r') s.push_back(c);
    }
    return s;
}

static bool acquire_admission(uint32_t ramMiB, std::vector<std::unique_ptr<HandleCloser>> &leases) {
    MEMORYSTATUSEX m{};
    m.dwLength = sizeof(m);
    if (!GlobalMemoryStatusEx(&m)) {
        fprintf(stderr, "[admission] memory budget unavailable\n");
        return false;
    }
    const uint64_t unit = 128ULL << 20;
    const uint64_t overhead = 768ULL << 20;
    const uint64_t bytes = static_cast<uint64_t>(ramMiB) << 20;
    const uint64_t requested = bytes + overhead;
    // Match Admission.Take for the demand-paged arena. Large pages require an
    // additional full-residency check, but failure there preserves this launch.
    const uint64_t resident = ramMiB > DemandPagingThresholdMiB
        ? (std::max<uint64_t>)(static_cast<uint64_t>(DemandPagingThresholdMiB) << 20, bytes * 3 / 4) : bytes;
    if (m.ullAvailPageFile < requested || m.ullAvailPhys < resident) {
        fprintf(stderr, "[admission] insufficient available guest memory/commit\n");
        return false;
    }
    std::wstring localApp;
    if (!get_env(L"LOCALAPPDATA", localApp) || localApp.empty()) return true;
    std::wstring chrixDir = localApp + L"\\Chrix";
    CreateDirectoryW(chrixDir.c_str(), nullptr);
    std::wstring admDir = chrixDir + L"\\admission-v1";
    CreateDirectoryW(admDir.c_str(), nullptr);

    const uint64_t count = (requested + unit - 1) / unit;
    const uint64_t slots = (m.ullTotalPhys / unit) * 3 / 4;
    for (uint64_t i = 0; i < slots && leases.size() < count; i++) {
        std::wstring slotPath = admDir + L"\\slot-" + std::to_wstring(i) + L".lock";
        HANDLE h = CreateFileW(slotPath.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            leases.push_back(std::make_unique<HandleCloser>(h));
        } else {
            DWORD err = GetLastError();
            if (err != ERROR_SHARING_VIOLATION && err != ERROR_LOCK_VIOLATION) {
                fprintf(stderr, "[admission] slot lock error %lu\n", err);
                return false;
            }
        }
    }
    if (leases.size() < count) {
        fprintf(stderr, "[admission] per-user guest memory quota exhausted\n");
        return false;
    }
    return true;
}

struct FastBootArgs {
    std::wstring initrdFull;
    const wchar_t *digestW = nullptr;
    const wchar_t *cmdlineW = nullptr;
    uint32_t ramMiB = 0;
    const wchar_t *modeW = nullptr;
    uint32_t machine = 183;
    uint32_t cpus = 1;
    uint32_t timeoutSec = 1800;
    bool brokerElevated = false;
    bool userMode = false;
    bool accelerated() const { return brokerElevated && !userMode; }
};

static bool is_process_elevated() {
    HandleCloser tok;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok.v)) return false;
    TOKEN_ELEVATION elev{};
    DWORD got = 0;
    if (!GetTokenInformation(tok.v, TokenElevation, &elev, sizeof(elev), &got)) return false;
    return elev.TokenIsElevated != 0;
}

static std::string wide_to_utf8(const std::wstring &w) {
    if (w.empty()) return {};
    int need = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (need <= 0) return {};
    std::string out(static_cast<size_t>(need), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), need, nullptr, nullptr);
    return out;
}

static std::string json_escape(const std::string &s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '\\': out += "\\\\"; break;
            case '"': out += "\\\""; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

static bool pipe_is_reachable(const std::wstring &pipePath) {
    if (WaitNamedPipeW(pipePath.c_str(), 1)) return true;
    DWORD err = GetLastError();
    return err == ERROR_PIPE_BUSY || err == ERROR_SEM_TIMEOUT;
}

// Authenticate the connected instance before writing even the frame length. Keep
// its process handle open for this exchange, including the response with handles.
static bool trusted_pool_server(HANDLE pipe, bool resident, HandleCloser &server) {
    ULONG pid = 0;
    if (!GetNamedPipeServerProcessId(pipe, &pid) || !pid) return false;
    server.v = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid);
    HandleCloser brokerToken, serverToken;
    if (!server.v || !OpenProcessToken(server.v, TOKEN_QUERY, &serverToken.v) ||
        !OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &brokerToken.v)) return false;

    alignas(TOKEN_USER) BYTE brokerUser[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE]{};
    alignas(TOKEN_USER) BYTE serverUser[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE]{};
    DWORD got = 0;
    if (!GetTokenInformation(brokerToken.v, TokenUser, brokerUser, sizeof(brokerUser), &got) ||
        !GetTokenInformation(serverToken.v, TokenUser, serverUser, sizeof(serverUser), &got)) return false;
    PSID user = reinterpret_cast<TOKEN_USER *>(brokerUser)->User.Sid;
    if (!EqualSid(user, reinterpret_cast<TOKEN_USER *>(serverUser)->User.Sid)) return false;
    if (resident) {
        // DaemonServer.Listen explicitly sets the pipe owner to the user SID.
        PSID owner = nullptr;
        PSECURITY_DESCRIPTOR sd = nullptr;
        DWORD err = GetSecurityInfo(pipe, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &owner, nullptr, nullptr, nullptr, &sd);
        bool sameOwner = err == ERROR_SUCCESS && owner && EqualSid(owner, user);
        if (sd) LocalFree(sd);
        if (!sameOwner) return false;
    }

    TOKEN_ELEVATION brokerElevation{}, serverElevation{};
    if (!GetTokenInformation(brokerToken.v, TokenElevation, &brokerElevation, sizeof(brokerElevation), &got) ||
        !GetTokenInformation(serverToken.v, TokenElevation, &serverElevation, sizeof(serverElevation), &got)) return false;
    // Mirror LocalPipePeer.Verify. A caller and its pool must run at the same
    // elevation, even when CHRIX_CACHE_PIPE explicitly names another instance.
    if (brokerElevation.TokenIsElevated != serverElevation.TokenIsElevated) return false;
    alignas(TOKEN_MANDATORY_LABEL) BYTE label[sizeof(TOKEN_MANDATORY_LABEL) + SECURITY_MAX_SID_SIZE]{};
    if (!GetTokenInformation(serverToken.v, TokenIntegrityLevel, label, sizeof(label), &got)) return false;
    PSID sid = reinterpret_cast<TOKEN_MANDATORY_LABEL *>(label)->Label.Sid;
    if (!IsValidSid(sid) || *GetSidSubAuthorityCount(sid) != 1) return false;
    const DWORD minimum = brokerElevation.TokenIsElevated ? SECURITY_MANDATORY_HIGH_RID : SECURITY_MANDATORY_MEDIUM_RID;
    return *GetSidSubAuthority(sid, 0) >= minimum && WaitForSingleObject(server.v, 0) == WAIT_TIMEOUT;
}

static bool cache_pipe_request(const std::wstring &pipePath, const std::string &reqJson, std::string &respJson, DWORD waitMs = 1500) {
    respJson.clear();
    if (reqJson.empty() || reqJson.size() > 65536) return false;
    HANDLE h = INVALID_HANDLE_VALUE;
    for (int attempt = 0; attempt < 3; attempt++) {
        h = CreateFileW(pipePath.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (h != INVALID_HANDLE_VALUE) break;
        DWORD err = GetLastError();
        if (err != ERROR_PIPE_BUSY) return false;
        if (!WaitNamedPipeW(pipePath.c_str(), waitMs)) return false;
    }
    if (h == INVALID_HANDLE_VALUE) return false;
    HandleCloser pipe(h), server;
    static const std::wstring residentPath = std::wstring(L"\\\\.\\pipe\\") + ResidentPipe;
    if (!trusted_pool_server(pipe.v, _wcsicmp(pipePath.c_str(), residentPath.c_str()) == 0, server)) return false;
    uint32_t reqLen = static_cast<uint32_t>(reqJson.size());
    if (!write_all(pipe.v, &reqLen, 4) || !write_all(pipe.v, reqJson.data(), reqLen)) return false;
    uint32_t respLen = 0;
    if (!read_exact(pipe.v, &respLen, 4) || respLen == 0 || respLen > 65536) return false;
    respJson.resize(respLen);
    return read_exact(pipe.v, respJson.data(), respLen);
}

static const char *json_find_value(const std::string &json, const char *key) {
    std::string pat = "\"";
    pat += key;
    pat += "\"";
    size_t pos = 0;
    while ((pos = json.find(pat, pos)) != std::string::npos) {
        size_t p = pos + pat.size();
        while (p < json.size() && (json[p] == ' ' || json[p] == '\t' || json[p] == '\r' || json[p] == '\n')) p++;
        if (p < json.size() && json[p] == ':') {
            p++;
            while (p < json.size() && (json[p] == ' ' || json[p] == '\t' || json[p] == '\r' || json[p] == '\n')) p++;
            if (p < json.size()) return json.c_str() + p;
        }
        pos += pat.size();
    }
    return nullptr;
}

static bool json_get_bool(const std::string &json, const char *key, bool &out) {
    const char *v = json_find_value(json, key);
    if (!v) return false;
    if (strncmp(v, "true", 4) == 0) { out = true; return true; }
    if (strncmp(v, "false", 5) == 0) { out = false; return true; }
    return false;
}

static bool json_get_u64(const std::string &json, const char *key, uint64_t &out) {
    const char *v = json_find_value(json, key);
    if (!v || *v < '0' || *v > '9') return false;
    char *end = nullptr;
    unsigned long long parsed = strtoull(v, &end, 10);
    if (!end || end == v) return false;
    out = static_cast<uint64_t>(parsed);
    return true;
}

static bool parse_fast_boot(int argc, wchar_t **argv, FastBootArgs &out) {
    if (env_equals(L"CHRIX_NO_FAST_BOOT", L"1")) return false;
    if (argc < 7 || wcscmp(argv[1], L"boot") != 0) return false;
    if (!get_full_file(argv[2], out.initrdFull)) return false;
    if (!is_valid_hex64(argv[3])) return false;
    if (!is_valid_cmdline(argv[4])) return false;
    if (!parse_u32_exact(argv[5], CHRIX_RAM_MIN_MIB, CHRIX_RAM_MAX_MIB, out.ramMiB)) return false;
    if (wcscmp(argv[6], L"interp") != 0 && wcscmp(argv[6], L"jit") != 0) return false;

    out.digestW = argv[3];
    out.cmdlineW = argv[4];
    out.modeW = argv[6];

    bool offline = false;
    for (int i = 7; i < argc; i++) {
        if (wcscmp(argv[i], L"--offline") == 0) {
            offline = true;
        } else if (wcscmp(argv[i], L"--admin-opt-in") == 0) {
            continue; // Compatibility spelling. The actual token determines broker elevation.
        } else if (wcscmp(argv[i], L"--arch") == 0) {
            if (++i >= argc) return false;
            if (wcscmp(argv[i], L"amd64") == 0) out.machine = 62;
            else if (wcscmp(argv[i], L"arm64") == 0) out.machine = 183;
            else return false;
        } else if (wcscmp(argv[i], L"--cpus") == 0) {
            if (++i >= argc || !parse_u32_exact(argv[i], 1, 8, out.cpus)) return false;
        } else if (wcscmp(argv[i], L"--timeout") == 0) {
            if (++i >= argc || !parse_u32_exact(argv[i], 1, 86400, out.timeoutSec)) return false;
        } else {
            return false;
        }
    }
    if (!offline) return false;

    out.brokerElevated = is_process_elevated();
    out.userMode = env_equals(L"CHRIX_USER_MODE", L"1");
    return true;
}

// Use only rights already present in the broker token. Restore disabled rights
// before starting another process (including a cold retry after a pool miss).
static HANDLE try_large_page_section(uint32_t ramMiB, bool inherit) {
    const uint64_t page = GetLargePageMinimum();
    if (page < 4096 || (page & (page - 1)) != 0) return nullptr;
    const uint64_t bytes = static_cast<uint64_t>(ramMiB) << 20;
    const uint64_t size = (bytes + page - 1) & ~(page - 1);
    MEMORYSTATUSEX m{};
    m.dwLength = sizeof(m);
    if (size < bytes || !GlobalMemoryStatusEx(&m) || m.ullAvailPhys < size + (768ULL << 20) ||
        m.ullAvailPageFile < size + (768ULL << 20)) return nullptr;

    HandleCloser token;
    TOKEN_PRIVILEGES request{}, previous{};
    request.PrivilegeCount = 1;
    request.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    DWORD returned = 0;
    if (!LookupPrivilegeValueW(nullptr, L"SeLockMemoryPrivilege", &request.Privileges[0].Luid) ||
        !OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token.v) ||
        !AdjustTokenPrivileges(token.v, FALSE, &request, sizeof(previous), &previous, &returned) ||
        GetLastError() != ERROR_SUCCESS) return nullptr;
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, inherit ? TRUE : FALSE};
    HANDLE section = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE | SEC_COMMIT | SEC_LARGE_PAGES,
                                        static_cast<DWORD>(size >> 32), static_cast<DWORD>(size), nullptr);
    if (previous.PrivilegeCount) AdjustTokenPrivileges(token.v, FALSE, &previous, 0, nullptr, nullptr);
    return section;
}

static ChrixLaunchOpts worker_options(const FastBootArgs &args, HandleCloser &ram, bool cold) {
    ChrixLaunchOpts opts{};
    opts.size = sizeof(opts);
    opts.flags = (args.brokerElevated ? 1u : 0u) | (args.cpus << 8);
    opts.priorityClass = NORMAL_PRIORITY_CLASS;
    if (args.userMode) return opts;
    opts.flags |= 8u; // Soft working-set hint if a hard minimum cannot be applied.
    if (args.accelerated()) {
        opts.flags |= 0x20u | 0x40u; // Hard working set and automatic P-core selection at activation.
        opts.priorityClass = HIGH_PRIORITY_CLASS;
        opts.cpuRateCapPct = 90;
        opts.ioPriority = 3;
        opts.memPriority = MEMORY_PRIORITY_NORMAL;
    }
    if (!env_equals(L"CHRIX_NO_LARGE_PAGES", L"1")) {
        ram.v = try_large_page_section(args.ramMiB, cold);
        opts.ramSection = ram.v;
    }
    return opts;
}

struct GuestIoResult {
    unsigned exitCode = 255;
    bool timedOut = false;
    uint64_t rpcCalls = 0;
    uint64_t rpcDenied = 0;
};

static GuestIoResult run_guest_io_and_wait(
    HandleCloser &hCinW, HandleCloser &hCoutR, HandleCloser &hReqR, HandleCloser &hRspW,
    const BYTE epochBytes[16], uint32_t cpus, uint32_t timeoutSec,
    HANDLE workerWaitHandle, void *coldSess) {
    GuestIoResult res{};
    std::atomic<uint64_t> rpcCalls{0}, rpcDenied{0};
    std::thread rpcThread([&]() {
        BYTE hdr[48]{};
        uint32_t seq = 0;
        while (read_exact(hReqR.v, hdr, 48)) {
            uint32_t magic = 0, id = 0, len = 0, reqSize = 0, statusIn = 0;
            uint16_t ver = 0, op = 0;
            memcpy(&magic, hdr, 4);
            memcpy(&ver, hdr + 4, 2);
            memcpy(&op, hdr + 6, 2);
            memcpy(&id, hdr + 24, 4);
            memcpy(&len, hdr + 28, 4);
            memcpy(&reqSize, hdr + 40, 4);
            memcpy(&statusIn, hdr + 44, 4);
            if (magic != 0x58524843u || ver != 1 || memcmp(hdr + 8, epochBytes, 16) != 0 ||
                id != ++seq || len > 262144 || statusIn != 0) {
                break;
            }
            if (len > 0) {
                std::vector<BYTE> tmp(len);
                if (!read_exact(hReqR.v, tmp.data(), len)) break;
            }
            rpcCalls.fetch_add(1, std::memory_order_relaxed);
            BYTE out[48 + 24]{};
            memcpy(out, hdr, 48);
            uint32_t respLen = 0, st = 0;
            if (op == 1) {
                respLen = 24;
                out[48 + 21] = static_cast<BYTE>(cpus);
            } else if (op == 10) {
                respLen = 4;
                uint32_t geom = 80u | (24u << 16);
                memcpy(out + 48, &geom, 4);
            } else {
                st = 13;
                rpcDenied.fetch_add(1, std::memory_order_relaxed);
            }
            memcpy(out + 28, &respLen, 4);
            memcpy(out + 44, &st, 4);
            if (!write_all(hRspW.v, out, 48 + respLen)) break;
        }
    });

    std::thread outThread([&]() {
        BYTE buf[8192];
        DWORD got = 0;
        HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
        while (ReadFile(hCoutR.v, buf, sizeof(buf), &got, nullptr) && got > 0) {
            write_all(hOut, buf, got);
        }
    });

    std::atomic<bool> stopInput{false};
    HandleCloser hStopEv(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    HANDLE hStdIn = GetStdHandle(STD_INPUT_HANDLE);
    DWORD consoleMode = 0;
    bool interactiveConsole = hStdIn && hStdIn != INVALID_HANDLE_VALUE && GetConsoleMode(hStdIn, &consoleMode) != 0;
    DWORD inType = (hStdIn && hStdIn != INVALID_HANDLE_VALUE) ? GetFileType(hStdIn) : FILE_TYPE_UNKNOWN;
    bool shouldPumpStdin = !interactiveConsole && (inType == FILE_TYPE_PIPE || inType == FILE_TYPE_DISK);

    std::thread stdinThread;
    HANDLE stdinThreadHandle = nullptr;
    if (shouldPumpStdin) {
        stdinThread = std::thread([&]() {
            BYTE buf[4096];
            DWORD got = 0;
            while (!stopInput.load(std::memory_order_relaxed) &&
                   ReadFile(hStdIn, buf, sizeof(buf), &got, nullptr) && got > 0) {
                if (!write_all(hCinW.v, buf, got)) break;
            }
            hCinW.close();
        });
        stdinThreadHandle = static_cast<HANDLE>(stdinThread.native_handle());
    } else if (interactiveConsole) {
        stdinThread = std::thread([&]() {
            HANDLE waitHandles[2]{hStopEv.v, hStdIn};
            while (!stopInput.load(std::memory_order_relaxed)) {
                DWORD w = WaitForMultipleObjects(2, waitHandles, FALSE, INFINITE);
                if (w != WAIT_OBJECT_0 + 1) break;
                INPUT_RECORD rec[16]{};
                DWORD readCnt = 0;
                if (!PeekConsoleInputW(hStdIn, rec, 16, &readCnt) || readCnt == 0) continue;
                BYTE out[64]{};
                DWORD outLen = 0;
                for (DWORD i = 0; i < readCnt && outLen < sizeof(out); i++) {
                    if (!ReadConsoleInputW(hStdIn, &rec[i], 1, &readCnt)) break;
                    if (rec[i].EventType == KEY_EVENT && rec[i].Event.KeyEvent.bKeyDown) {
                        wchar_t wc = rec[i].Event.KeyEvent.uChar.UnicodeChar;
                        if (wc > 0 && wc < 128) out[outLen++] = static_cast<BYTE>(wc);
                    }
                }
                if (outLen > 0 && !write_all(hCinW.v, out, outLen)) break;
            }
            hCinW.close();
        });
    } else {
        hCinW.close();
    }

    ULONGLONG deadline = GetTickCount64() + static_cast<ULONGLONG>(timeoutSec) * 1000ULL;
    for (;;) {
        ULONGLONG now = GetTickCount64();
        if (now >= deadline) {
            res.timedOut = true;
            break;
        }
        unsigned slice = static_cast<unsigned>((std::min<ULONGLONG>)(100ULL, deadline - now));
        if (workerWaitHandle) {
            DWORD w = WaitForSingleObject(workerWaitHandle, slice);
            if (w != WAIT_TIMEOUT) {
                DWORD code = 255;
                if (w == WAIT_OBJECT_0 && GetExitCodeProcess(workerWaitHandle, &code)) {
                    res.exitCode = code;
                }
                break;
            }
        } else {
            if (chrix_wait(coldSess, slice, &res.exitCode) != WAIT_TIMEOUT) break;
        }
    }
    if (coldSess) chrix_close(coldSess);

    stopInput.store(true, std::memory_order_relaxed);
    if (hStopEv.v) SetEvent(hStopEv.v);
    if (stdinThreadHandle) CancelSynchronousIo(stdinThreadHandle);
    hCinW.close();
    hCoutR.close();
    hReqR.close();
    hRspW.close();

    if (stdinThread.joinable()) stdinThread.join();
    outThread.join();
    rpcThread.join();

    res.rpcCalls = rpcCalls.load(std::memory_order_relaxed);
    res.rpcDenied = rpcDenied.load(std::memory_order_relaxed);
    return res;
}

static double qpc_ms(LARGE_INTEGER a, LARGE_INTEGER b, LARGE_INTEGER freq) {
    return static_cast<double>(b.QuadPart - a.QuadPart) * 1000.0 / static_cast<double>(freq.QuadPart);
}

static bool gen_random_guid(GUID &out) {
    using RtlGenRandomFn = BOOLEAN(NTAPI *)(PVOID, ULONG);
    HMODULE hAdv = GetModuleHandleW(L"advapi32.dll");
    if (!hAdv) hAdv = LoadLibraryW(L"advapi32.dll");
    auto fn = hAdv ? reinterpret_cast<RtlGenRandomFn>(reinterpret_cast<void *>(GetProcAddress(hAdv, "SystemFunction036"))) : nullptr;
    if (fn && fn(&out, sizeof(out))) {
        auto *b = reinterpret_cast<BYTE *>(&out);
        b[7] = static_cast<BYTE>((b[7] & 0x0Fu) | 0x40u); // RFC 4122 version 4
        b[8] = static_cast<BYTE>((b[8] & 0x3Fu) | 0x80u); // RFC 4122 variant
        return true;
    }
    return SUCCEEDED(CoCreateGuid(&out));
}

static bool try_warm_pool_boot(
    const FastBootArgs &args, const std::wstring &workerDir, const std::wstring &pipePath,
    int *outExitCode) {
    const bool dbg = env_equals(L"CHRIX_FAST_BOOT_DEBUG", L"1");
    LARGE_INTEGER qFreq{}, t0{}, t1{}, t2{}, t3{}, t4{}, t5{};
    if (dbg) { QueryPerformanceFrequency(&qFreq); QueryPerformanceCounter(&t0); }
    if (!pipe_is_reachable(pipePath)) {
        if (dbg) fprintf(stderr, "[fast-boot-dbg] pipe unreachable err=%lu\n", GetLastError());
        return false;
    }

    HandleCloser hFile(CreateFileW(args.initrdFull.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
    if (hFile.v == INVALID_HANDLE_VALUE) {
        if (dbg) fprintf(stderr, "[fast-boot-dbg] open initrd failed err=%lu\n", GetLastError());
        hFile.v = nullptr;
        return false;
    }
    LARGE_INTEGER li{};
    const uint64_t initrdCap = (std::min<uint64_t>)(static_cast<uint64_t>(args.ramMiB) << 19, 0xFFFFFFFFull);
    if (!GetFileSizeEx(hFile.v, &li) || li.QuadPart <= 0 || static_cast<uint64_t>(li.QuadPart) > initrdCap) {
        *outExitCode = 2;
        fprintf(stderr, "invalid initrd size\n");
        return true;
    }
    const uint64_t initSize64 = static_cast<uint64_t>(li.QuadPart);
    const DWORD initSize = static_cast<DWORD>(initSize64);

    HandleCloser hSec(CreateFileMappingW(hFile.v, nullptr, PAGE_READONLY, static_cast<DWORD>(initSize64 >> 32), initSize, nullptr));
    hFile.close();
    if (!hSec.v) {
        if (dbg) fprintf(stderr, "[fast-boot-dbg] CreateFileMapping failed err=%lu\n", GetLastError());
        return false;
    }
    if (dbg) QueryPerformanceCounter(&t1);

    std::string expectedSha;
    expectedSha.reserve(64);
    for (const wchar_t *q = args.digestW; *q; q++) {
        char c = static_cast<char>(*q);
        if (c >= 'A' && c <= 'Z') c += 32;
        expectedSha.push_back(c);
    }

    auto verifyLocal = [&]() -> int {
        const BYTE *view = static_cast<const BYTE *>(MapViewOfFile(hSec.v, FILE_MAP_READ, 0, 0, initSize));
        if (!view) return -1;
        std::string actualSha;
        bool hashOk = hash_view_sha256(view, initSize, actualSha);
        UnmapViewOfFile(view);
        if (!hashOk) return -1;
        return (actualSha == expectedSha) ? 1 : 0;
    };

    const bool strictVerify = env_equals(L"CHRIX_VERIFY_STRICT", L"1");
    if (strictVerify) {
        int vr = verifyLocal();
        if (vr < 0) return false;
        if (vr == 0) {
            *outExitCode = 3;
            fprintf(stderr, "initrd sha256 mismatch\n");
            return true;
        }
    }

    std::vector<std::unique_ptr<HandleCloser>> admissionLeases;
    if (!acquire_admission(args.ramMiB, admissionLeases)) {
        *outExitCode = 1;
        return true;
    }

    SECURITY_ATTRIBUTES saNone{sizeof(saNone), nullptr, FALSE};
    HANDLE cinR = nullptr, cinW = nullptr, coutR = nullptr, coutW = nullptr;
    HANDLE reqR = nullptr, reqW = nullptr, rspR = nullptr, rspW = nullptr;
    if (!CreatePipe(&cinR, &cinW, &saNone, 0) ||
        !CreatePipe(&coutR, &coutW, &saNone, 0) ||
        !CreatePipe(&reqR, &reqW, &saNone, 1024 * 1024) ||
        !CreatePipe(&rspR, &rspW, &saNone, 1024 * 1024)) {
        if (cinR) CloseHandle(cinR); if (cinW) CloseHandle(cinW);
        if (coutR) CloseHandle(coutR); if (coutW) CloseHandle(coutW);
        if (reqR) CloseHandle(reqR); if (reqW) CloseHandle(reqW);
        if (rspR) CloseHandle(rspR); if (rspW) CloseHandle(rspW);
        return false;
    }
    HandleCloser hCinR(cinR), hCinW(cinW), hCoutR(coutR), hCoutW(coutW);
    HandleCloser hReqR(reqR), hReqW(reqW), hRspR(rspR), hRspW(rspW);

    GUID epochGuid{};
    if (!gen_random_guid(epochGuid)) return false;
    char epochA[64]{};
    snprintf(
        epochA, sizeof(epochA), "%08x%04x%04x%02x%02x%02x%02x%02x%02x%02x%02x",
        epochGuid.Data1, epochGuid.Data2, epochGuid.Data3,
        epochGuid.Data4[0], epochGuid.Data4[1], epochGuid.Data4[2], epochGuid.Data4[3],
        epochGuid.Data4[4], epochGuid.Data4[5], epochGuid.Data4[6], epochGuid.Data4[7]);
    BYTE epochBytes[16]{};
    memcpy(epochBytes, &epochGuid, 16);
    if (dbg) QueryPerformanceCounter(&t2);

    HandleCloser ram;
    const auto opts = worker_options(args, ram, false);
    const bool largePages = ram.v != nullptr;
    auto buildClaimReq = [&](bool inlineVerify) -> std::string {
        std::string req = "{\"op\":\"claim-warm\",\"brokerPid\":" + std::to_string(GetCurrentProcessId()) +
            ",\"runtime\":\"" + json_escape(wide_to_utf8(workerDir)) +
            "\",\"aotPath\":null,\"machine\":" + std::to_string(args.machine) +
            ",\"ram\":" + std::to_string(args.ramMiB) +
            ",\"digest\":\"" + expectedSha +
            "\",\"cmdline\":\"" + json_escape(wide_to_utf8(args.cmdlineW)) +
            "\",\"mode\":\"" + wide_to_utf8(args.modeW) +
            "\",\"epoch\":\"" + std::string(epochA) +
            "\",\"cin\":" + std::to_string(reinterpret_cast<uintptr_t>(hCinR.v)) +
            ",\"cout\":" + std::to_string(reinterpret_cast<uintptr_t>(hCoutW.v)) +
            ",\"req\":" + std::to_string(reinterpret_cast<uintptr_t>(hReqW.v)) +
            ",\"rsp\":" + std::to_string(reinterpret_cast<uintptr_t>(hRspR.v)) +
            ",\"initrd\":0,\"initrdSection\":" + std::to_string(reinterpret_cast<uintptr_t>(hSec.v)) +
            ",\"initrdSize\":" + std::to_string(initSize);
        if (inlineVerify) {
            req += ",\"initrdPath\":\"" + json_escape(wide_to_utf8(args.initrdFull)) + "\"";
        }
        req += ",\"ramSection\":" + std::to_string(reinterpret_cast<uintptr_t>(opts.ramSection)) +
            ",\"affinityMask\":" + std::to_string(opts.affinityMask) +
            ",\"priorityClass\":" + std::to_string(opts.priorityClass) +
            ",\"cpuRateCapPct\":" + std::to_string(opts.cpuRateCapPct) +
            ",\"ioPriority\":" + std::to_string(opts.ioPriority) +
            ",\"memPriority\":" + std::to_string(opts.memPriority) +
            ",\"flags\":" + std::to_string(opts.flags) + ",\"netWake\":0}";
        return req;
    };

    std::string claimResp;
    bool ok = false, claimed = false, fastVerify = false;
    uint64_t waitHandleVal = 0, workerPidVal = 0, appliedAff = 0, appliedPrio = 0, workerElev = 0, appliedIo = 0, wsBoost = 0;
    bool pipeOk = cache_pipe_request(pipePath, buildClaimReq(!strictVerify), claimResp, 1500);
    if (pipeOk) {
        bool digestMismatch = false, verifyFallback = false;
        if (json_get_bool(claimResp, "digestMismatch", digestMismatch) && digestMismatch) {
            *outExitCode = 3;
            fprintf(stderr, "initrd sha256 mismatch\n");
            return true;
        }
        if (!strictVerify && json_get_bool(claimResp, "verifyFallback", verifyFallback) && verifyFallback) {
            int vr = verifyLocal();
            if (vr < 0) return false;
            if (vr == 0) {
                *outExitCode = 3;
                fprintf(stderr, "initrd sha256 mismatch\n");
                return true;
            }
            pipeOk = cache_pipe_request(pipePath, buildClaimReq(false), claimResp, 1500);
        }
    }
    if (!pipeOk ||
        !json_get_bool(claimResp, "ok", ok) || !ok ||
        !json_get_bool(claimResp, "claimed", claimed) || !claimed ||
        !json_get_u64(claimResp, "workerWaitHandle", waitHandleVal) || waitHandleVal == 0 ||
        !json_get_u64(claimResp, "workerPid", workerPidVal) || workerPidVal == 0) {
        if (dbg) fprintf(stderr, "[fast-boot-dbg] claim-warm failed resp=%s err=%lu\n", claimResp.c_str(), GetLastError());
        return false;
    }
    json_get_bool(claimResp, "fastVerify", fastVerify);
    json_get_u64(claimResp, "appliedAffinity", appliedAff);
    json_get_u64(claimResp, "appliedPriority", appliedPrio);
    json_get_u64(claimResp, "workerElevated", workerElev);
    json_get_u64(claimResp, "appliedIoPriority", appliedIo);
    json_get_u64(claimResp, "workingSetBoosted", wsBoost);
    if (dbg) QueryPerformanceCounter(&t3);

    HandleCloser hWorkerWait(reinterpret_cast<HANDLE>(static_cast<uintptr_t>(waitHandleVal)));
    hCinR.close();
    hCoutW.close();
    hReqW.close();
    hRspR.close();
    hSec.close();
    ram.close();

    GuestIoResult io = run_guest_io_and_wait(
        hCinW, hCoutR, hReqR, hRspW, epochBytes, args.cpus, args.timeoutSec, hWorkerWait.v, nullptr);
    hWorkerWait.close();
    if (dbg) QueryPerformanceCounter(&t4);

    std::string relReq = "{\"op\":\"release-warm\",\"workerPid\":" + std::to_string(workerPidVal) + "}";
    std::string relResp;
    cache_pipe_request(pipePath, relReq, relResp, 1000);
    admissionLeases.clear();
    if (dbg) {
        QueryPerformanceCounter(&t5);
        fprintf(stderr, "[fast-boot-dbg] openSec=%.2fms admitPipes=%.2fms claimRpc=%.2fms runWait=%.2fms release=%.2fms total=%.2fms\n",
            qpc_ms(t0, t1, qFreq), qpc_ms(t1, t2, qFreq), qpc_ms(t2, t3, qFreq), qpc_ms(t3, t4, qFreq), qpc_ms(t4, t5, qFreq), qpc_ms(t0, t5, qFreq));
    }

    const char *retireReason = io.timedOut ? "guest-deadline" : "guest-exit";
    fprintf(
        stderr,
        "[worker-retire] transport=warm-pool workerPid=%llu reason=%s exit=%u\n",
        static_cast<unsigned long long>(workerPidVal),
        retireReason,
        io.exitCode);
    if (io.timedOut) {
        fprintf(stderr, "[broker] guest deadline\n");
        fflush(stderr);
        *outExitCode = 1;
        return true;
    }

    fprintf(
        stderr,
        "[broker] appContainer=true capabilities=0 workerElevated=%s jobLimit=1 tier=%s "
        "largePages=%s affinity=0x%llx priority=0x%llx cpuCapPct=%u netFast=False fwRules=0 sharedAot=False "
        "calls=%llu denied=%llu exit=%u ioPrio=%llu wsBoost=%s warmPool=True gcLargePages=False fastVerify=%s netMode=none warmLease=%s\n",
        workerElev ? "True" : "False",
        args.accelerated() ? "admin-accelerated" : (largePages ? "userspace-with-1a-prep" : "userspace-baseline"),
        largePages ? "True" : "False",
        static_cast<unsigned long long>(appliedAff),
        static_cast<unsigned long long>(appliedPrio),
        opts.cpuRateCapPct,
        static_cast<unsigned long long>(io.rpcCalls),
        static_cast<unsigned long long>(io.rpcDenied),
        io.exitCode,
        static_cast<unsigned long long>(appliedIo),
        wsBoost ? "True" : "False",
        fastVerify ? "True" : "False",
        epochA);
    fflush(stderr);
    *outExitCode = static_cast<int>(io.exitCode);
    return true;
}

} // namespace

#include "fast-fork.hpp"

bool chrix_try_fast_boot(int argc, wchar_t **argv, int *outExitCode) {
    FastBootArgs args{};
    if (!parse_fast_boot(argc, argv, args)) return false;
    *outExitCode = 1;

    wchar_t exePath[MAX_PATH]{};
    DWORD exN = GetModuleFileNameW(nullptr, exePath, MAX_PATH);
    if (exN == 0 || exN >= MAX_PATH) return false;
    std::wstring exeDir(exePath);
    size_t slash = exeDir.find_last_of(L'\\');
    if (slash == std::wstring::npos) return false;
    exeDir.resize(slash);

    std::wstring workerDir;
    if (!get_env(L"CHRIX_RUNTIME", workerDir) || !dir_exists(workerDir)) {
        workerDir = exeDir + L"\\worker";
    }
    if (!dir_exists(workerDir)) return false;

    maybe_apply_configured_stage_root();

    if (!args.userMode && args.machine == 62 && !GetEnvironmentVariableW(L"CHRIX_JITCACHE_DIR", nullptr, 0) &&
        !env_equals(L"CHRIX_NO_WARM_POOL", L"1")) {
        std::wstring pipeName;
        if (!get_env(L"CHRIX_CACHE_PIPE", pipeName) || pipeName.empty()) {
            pipeName = ResidentPipe;
        }
        std::wstring pipePath = L"\\\\.\\pipe\\" + pipeName;
        if (try_warm_pool_boot(args, workerDir, pipePath, outExitCode)) {
            return true;
        }
    }

    std::wstring ownerExe = exeDir + L"\\chrix-owner.exe";
    bool useOwnerExe = GetFileAttributesW(ownerExe.c_str()) != INVALID_FILE_ATTRIBUTES;
    std::wstring guardianExe = useOwnerExe ? ownerExe : std::wstring(exePath);

    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE oInR = nullptr, oInW = nullptr, oOutR = nullptr, oOutW = nullptr;
    if (!CreatePipe(&oInR, &oInW, &sa, 0)) return false;
    if (!CreatePipe(&oOutR, &oOutW, &sa, 0)) {
        CloseHandle(oInR); CloseHandle(oInW);
        return false;
    }
    SetHandleInformation(oInW, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(oOutR, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW osi{sizeof(osi)};
    osi.dwFlags = STARTF_USESTDHANDLES;
    osi.hStdInput = oInR;
    osi.hStdOutput = oOutW;
    osi.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    PROCESS_INFORMATION opi{};
    std::wstring ocmd = L"\"" + guardianExe + L"\"";
    if (!useOwnerExe) ocmd += L" --internal-runtime-owner";
    ocmd += L" \"" + workerDir + L"\" \"" + args.initrdFull + L"\" " + std::to_wstring(args.machine) + L" - - " +
        std::to_wstring(12u | (args.brokerElevated ? 1u : 0u));

    BOOL startedOwner = CreateProcessW(guardianExe.c_str(), ocmd.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &osi, &opi);
    CloseHandle(oInR);
    CloseHandle(oOutW);
    if (!startedOwner) {
        CloseHandle(oInW);
        CloseHandle(oOutR);
        return false;
    }
    CloseHandle(opi.hThread);

    HandleCloser ownerProc(opi.hProcess);
    HandleCloser ownerInW(oInW);
    HandleCloser ownerOutR(oOutR);

    HandleCloser hFile(CreateFileW(args.initrdFull.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
    if (hFile.v == INVALID_HANDLE_VALUE) {
        hFile.v = nullptr;
        ownerInW.close();
        WaitForSingleObject(ownerProc.v, 5000);
        fprintf(stderr, "initrd not found\n");
        return true;
    }
    LARGE_INTEGER li{};
    // The initrd is capped at half the guest RAM; 8192 MiB of guest RAM would allow a 4 GiB
    // initrd, which no longer fits a 32-bit size. Keep the cap strictly inside DWORD range so
    // the section length low half can never truncate to 0 (0 would mean "whole file").
    const uint64_t initrdCap = (std::min<uint64_t>)(static_cast<uint64_t>(args.ramMiB) << 19, 0xFFFFFFFFull);
    if (!GetFileSizeEx(hFile.v, &li) || li.QuadPart <= 0 || static_cast<uint64_t>(li.QuadPart) > initrdCap) {
        ownerInW.close();
        WaitForSingleObject(ownerProc.v, 5000);
        *outExitCode = 2;
        fprintf(stderr, "invalid initrd size\n");
        return true;
    }
    const uint64_t initSize64 = static_cast<uint64_t>(li.QuadPart);
    const DWORD initSize = static_cast<DWORD>(initSize64);

    SECURITY_ATTRIBUTES saInh{sizeof(saInh), nullptr, TRUE};
    // Section length high/low halves are both derived from the 64-bit size, never hardcoded.
    HandleCloser hSec(CreateFileMappingW(hFile.v, &saInh, PAGE_READONLY, static_cast<DWORD>(initSize64 >> 32), initSize, nullptr));
    hFile.close();
    if (!hSec.v) {
        ownerInW.close();
        WaitForSingleObject(ownerProc.v, 5000);
        return true;
    }

    const BYTE *view = static_cast<const BYTE *>(MapViewOfFile(hSec.v, FILE_MAP_READ, 0, 0, initSize));
    if (!view) {
        ownerInW.close();
        WaitForSingleObject(ownerProc.v, 5000);
        return true;
    }
    std::string actualSha;
    bool hashOk = hash_view_sha256(view, initSize, actualSha);
    UnmapViewOfFile(view);
    if (!hashOk) {
        ownerInW.close();
        WaitForSingleObject(ownerProc.v, 5000);
        return true;
    }
    std::string expectedSha;
    expectedSha.reserve(64);
    for (const wchar_t *q = args.digestW; *q; q++) {
        char c = static_cast<char>(*q);
        if (c >= 'A' && c <= 'Z') c += 32;
        expectedSha.push_back(c);
    }
    if (actualSha != expectedSha) {
        ownerInW.close();
        WaitForSingleObject(ownerProc.v, 5000);
        *outExitCode = 3;
        fprintf(stderr, "initrd sha256 mismatch\n");
        return true;
    }

    std::vector<std::unique_ptr<HandleCloser>> admissionLeases;
    if (!acquire_admission(args.ramMiB, admissionLeases)) {
        ownerInW.close();
        WaitForSingleObject(ownerProc.v, 5000);
        return true;
    }

    HANDLE cinR = nullptr, cinW = nullptr, coutR = nullptr, coutW = nullptr;
    HANDLE reqR = nullptr, reqW = nullptr, rspR = nullptr, rspW = nullptr;
    if (!CreatePipe(&cinR, &cinW, &saInh, 0) ||
        !CreatePipe(&coutR, &coutW, &saInh, 0) ||
        !CreatePipe(&reqR, &reqW, &saInh, 0) ||
        !CreatePipe(&rspR, &rspW, &saInh, 0)) {
        if (cinR) CloseHandle(cinR); if (cinW) CloseHandle(cinW);
        if (coutR) CloseHandle(coutR); if (coutW) CloseHandle(coutW);
        if (reqR) CloseHandle(reqR); if (reqW) CloseHandle(reqW);
        if (rspR) CloseHandle(rspR); if (rspW) CloseHandle(rspW);
        ownerInW.close();
        WaitForSingleObject(ownerProc.v, 5000);
        return true;
    }
    HandleCloser hCinR(cinR), hCinW(cinW), hCoutR(coutR), hCoutW(coutW);
    HandleCloser hReqR(reqR), hReqW(reqW), hRspR(rspR), hRspW(rspW);
    SetHandleInformation(hCinW.v, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(hCoutR.v, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(hReqR.v, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(hRspW.v, HANDLE_FLAG_INHERIT, 0);

    GUID epochGuid{};
    if (FAILED(CoCreateGuid(&epochGuid))) return true;
    wchar_t epochW[64]{};
    swprintf_s(
        epochW, L"%08x%04x%04x%02x%02x%02x%02x%02x%02x%02x%02x",
        epochGuid.Data1, epochGuid.Data2, epochGuid.Data3,
        epochGuid.Data4[0], epochGuid.Data4[1], epochGuid.Data4[2], epochGuid.Data4[3],
        epochGuid.Data4[4], epochGuid.Data4[5], epochGuid.Data4[6], epochGuid.Data4[7]);
    BYTE epochBytes[16]{};
    memcpy(epochBytes, &epochGuid, 16);

    std::string jobLine = read_pipe_line(ownerOutR.v);
    if (jobLine.empty()) {
        ownerInW.close();
        WaitForSingleObject(ownerProc.v, 5000);
        return true;
    }
    uintptr_t rJob = static_cast<uintptr_t>(strtoull(jobLine.c_str(), nullptr, 10));
    uintptr_t parent = rJob ? chrix_join_owner(ownerProc.v, rJob) : 0;
    if (!parent) {
        ownerInW.close();
        WaitForSingleObject(ownerProc.v, 5000);
        return true;
    }
    char pbuf[64]{};
    snprintf(pbuf, sizeof(pbuf), "%llu\n", static_cast<unsigned long long>(parent));
    if (!write_all(ownerInW.v, pbuf, static_cast<DWORD>(strlen(pbuf)))) {
        ownerInW.close();
        WaitForSingleObject(ownerProc.v, 5000);
        return true;
    }

    std::string guidStr = read_pipe_line(ownerOutR.v);
    if (guidStr.empty() || guidStr == "refused") {
        ownerInW.close();
        WaitForSingleObject(ownerProc.v, 5000);
        fprintf(stderr, "[runtime-owner] runtime owner refused session preparation\n");
        return true;
    }
    GUID sessGuid{};
    std::wstring wguid = L"{" + std::wstring(guidStr.begin(), guidStr.end()) + L"}";
    if (FAILED(CLSIDFromString(wguid.c_str(), &sessGuid))) {
        ownerInW.close();
        WaitForSingleObject(ownerProc.v, 5000);
        return true;
    }

    fprintf(
        stderr,
        "[runtime-owner] {\"session\":\"%s\",\"instance\":null,\"broker\":%lu,\"guardian\":%lu,\"sharedAot\":false}\n",
        guidStr.c_str(),
        static_cast<unsigned long>(GetCurrentProcessId()),
        static_cast<unsigned long>(opi.dwProcessId));
    fflush(stderr);

    std::wstring launchArgs = std::wstring(args.digestW) + L" \"" + args.cmdlineW + L"\" " +
        std::to_wstring(args.ramMiB) + L" " + args.modeW + L" " + epochW + L" " + std::to_wstring(args.machine);

    HandleCloser ram;
    auto opts = worker_options(args, ram, true);
    const bool largePages = ram.v != nullptr;
    opts.initrdSection = hSec.v;
    opts.initrdSize = initSize;

    void *sess = chrix_launch_owned_ex(
        &sessGuid, ownerProc.v, rJob, launchArgs.c_str(), args.ramMiB, args.machine,
        hCinR.v, hCoutW.v, hReqW.v, hRspR.v, &opts);

    hCinR.close();
    hCoutW.close();
    hReqW.close();
    hRspR.close();
    hSec.close();
    ram.close();

    if (!sess) {
        write_all(ownerInW.v, "retire\n", 7);
        read_pipe_line(ownerOutR.v);
        ownerInW.close();
        ownerOutR.close();
        ownerProc.close();
        return true;
    }

    unsigned long long appliedAff = 0;
    unsigned appliedPrio = 0, workerElev = 0, workerPid = 0, appliedIoPrio = 0, wsBoosted = 0;
    chrix_query_worker_metrics_ex(sess, &appliedAff, &appliedPrio, &workerElev, &workerPid, &appliedIoPrio, &wsBoosted);

    GuestIoResult io = run_guest_io_and_wait(
        hCinW, hCoutR, hReqR, hRspW, epochBytes, args.cpus, args.timeoutSec, nullptr, sess);

    write_all(ownerInW.v, "retire\n", 7);
    std::string retired = read_pipe_line(ownerOutR.v);
    ownerInW.close();
    ownerOutR.close();
    ownerProc.close();
    admissionLeases.clear();

    if (io.timedOut) {
        fprintf(stderr, "[broker] guest deadline\n");
        *outExitCode = 1;
        return true;
    }

    fprintf(
        stderr,
        "[broker] appContainer=true capabilities=0 workerElevated=%s jobLimit=1 tier=%s "
        "largePages=%s affinity=0x%llx priority=0x%x cpuCapPct=%u netFast=False fwRules=0 sharedAot=False "
        "calls=%llu denied=%llu exit=%u ioPrio=%u wsBoost=%s warmPool=False gcLargePages=False fastVerify=True netMode=none\n",
        workerElev ? "True" : "False",
        args.accelerated() ? "admin-accelerated" : (largePages ? "userspace-with-1a-prep" : "userspace-baseline"),
        largePages ? "True" : "False",
        appliedAff,
        appliedPrio,
        opts.cpuRateCapPct,
        static_cast<unsigned long long>(io.rpcCalls),
        static_cast<unsigned long long>(io.rpcDenied),
        io.exitCode,
        appliedIoPrio,
        wsBoosted ? "True" : "False");
    fflush(stderr);

    if (retired != "retired" && io.exitCode == 0) {
        *outExitCode = 1;
        return true;
    }
    *outExitCode = static_cast<int>(io.exitCode);
    return true;
}
