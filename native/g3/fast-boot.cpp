#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define _WIN32_WINNT 0x0A00
#include <windows.h>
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

// Guest RAM ceilings (MiB). The native amd64 engine may be configured explicitly up to 8 GiB;
// arm64 stays at 1536 MiB. Defaults are unchanged - these are upper bounds only.
constexpr uint32_t CHRIX_RAM_MIN_MIB = 48;
constexpr uint32_t CHRIX_RAM_MAX_ARM64_MIB = 1536;
constexpr uint32_t CHRIX_RAM_MAX_AMD64_MIB = 8192;
static inline uint32_t chrix_ram_max_mib(uint32_t machine) {
    return machine == 62u ? CHRIX_RAM_MAX_AMD64_MIB : CHRIX_RAM_MAX_ARM64_MIB;
}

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
    const uint64_t requested = (static_cast<uint64_t>(ramMiB) << 20) + overhead;
    if (m.ullAvailPageFile < requested || m.ullAvailPhys < (static_cast<uint64_t>(ramMiB) << 20)) {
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
};

static bool parse_fast_boot(int argc, wchar_t **argv, FastBootArgs &out) {
    if (env_equals(L"CHRIX_NO_FAST_BOOT", L"1")) return false;
    std::wstring cachePipe;
    if (get_env(L"CHRIX_CACHE_PIPE", cachePipe) && !cachePipe.empty()) return false;
    if (argc < 7 || wcscmp(argv[1], L"boot") != 0) return false;
    if (!get_full_file(argv[2], out.initrdFull)) return false;
    if (!is_valid_hex64(argv[3])) return false;
    if (!is_valid_cmdline(argv[4])) return false;
    // Syntactic bound first; the architecture ceiling (amd64 8192 MiB, arm64 1536 MiB) is
    // enforced below once --arch has been parsed into out.machine.
    if (!parse_u32_exact(argv[5], CHRIX_RAM_MIN_MIB, CHRIX_RAM_MAX_AMD64_MIB, out.ramMiB)) return false;
    if (wcscmp(argv[6], L"interp") != 0 && wcscmp(argv[6], L"jit") != 0) return false;

    out.digestW = argv[3];
    out.cmdlineW = argv[4];
    out.modeW = argv[6];

    bool offline = false;
    for (int i = 7; i < argc; i++) {
        if (wcscmp(argv[i], L"--offline") == 0) {
            offline = true;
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
    if (out.ramMiB > chrix_ram_max_mib(out.machine)) return false;

    if (out.machine == 62 && !env_equals(L"CHRIX_NO_WARM_POOL", L"1")) {
        if (WaitNamedPipeW(L"\\\\.\\pipe\\chrix-warm-pool-v1", 1) || GetLastError() == ERROR_PIPE_BUSY || GetLastError() == ERROR_SEM_TIMEOUT) {
            return false;
        }
    }
    return true;
}

} // namespace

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

    std::wstring ownerExe = exeDir + L"\\chrix-owner.exe";
    bool useOwnerExe = GetFileAttributesW(ownerExe.c_str()) != INVALID_FILE_ATTRIBUTES;
    std::wstring guardianExe = useOwnerExe ? ownerExe : std::wstring(exePath);

    maybe_apply_configured_stage_root();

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
    ocmd += L" \"" + workerDir + L"\" \"" + args.initrdFull + L"\" " + std::to_wstring(args.machine) + L" - - 12";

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

    HandleCloser hFile(CreateFileW(args.initrdFull.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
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

    ChrixLaunchOpts opts{};
    opts.size = sizeof(opts);
    opts.flags = 8u;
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
                out[48 + 21] = static_cast<BYTE>(args.cpus);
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

    unsigned exitCode = 255;
    bool timedOut = false;
    ULONGLONG deadline = GetTickCount64() + static_cast<ULONGLONG>(args.timeoutSec) * 1000ULL;
    for (;;) {
        ULONGLONG now = GetTickCount64();
        if (now >= deadline) {
            timedOut = true;
            break;
        }
        unsigned slice = static_cast<unsigned>((std::min<ULONGLONG>)(100ULL, deadline - now));
        if (chrix_wait(sess, slice, &exitCode) != WAIT_TIMEOUT) break;
    }
    chrix_close(sess);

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

    write_all(ownerInW.v, "retire\n", 7);
    std::string retired = read_pipe_line(ownerOutR.v);
    ownerInW.close();
    ownerOutR.close();
    ownerProc.close();
    admissionLeases.clear();

    if (timedOut) {
        fprintf(stderr, "[broker] guest deadline\n");
        *outExitCode = 1;
        return true;
    }

    fprintf(
        stderr,
        "[broker] appContainer=true capabilities=0 workerElevated=%s jobLimit=1 tier=userspace-baseline "
        "largePages=False affinity=0x%llx priority=0x%x cpuCapPct=0 netFast=False fwRules=0 sharedAot=False "
        "calls=%llu denied=%llu exit=%u ioPrio=%u wsBoost=%s warmPool=False gcLargePages=False fastVerify=True netMode=none\n",
        workerElev ? "True" : "False",
        appliedAff,
        appliedPrio,
        static_cast<unsigned long long>(rpcCalls.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(rpcDenied.load(std::memory_order_relaxed)),
        exitCode,
        appliedIoPrio,
        wsBoosted ? "True" : "False");
    fflush(stderr);

    if (retired != "retired" && exitCode == 0) {
        *outExitCode = 1;
        return true;
    }
    *outExitCode = static_cast<int>(exitCode);
    return true;
}
