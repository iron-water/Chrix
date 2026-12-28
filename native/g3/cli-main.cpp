#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <string>
#include <tuple>
#include <vector>

bool chrix_try_fast_boot(int argc, wchar_t **argv, int *outExitCode);
bool chrix_try_fast_fork(const wchar_t *source, const wchar_t *target, int *outExitCode) noexcept;

extern "C" __declspec(dllimport) int chrix_runtime_owner_ex2(
    const wchar_t *runtime,
    const wchar_t *initrd,
    unsigned machine,
    const wchar_t *kernelOverride,
    const wchar_t *aotOverride,
    unsigned flags);

namespace {

struct HostfxrInitParams {
    size_t size;
    const wchar_t *host_path;
    const wchar_t *dotnet_root;
};

typedef int(__cdecl *hostfxr_initialize_for_dotnet_command_line_fn)(
    int argc,
    const wchar_t **argv,
    const HostfxrInitParams *parameters,
    void **host_context_handle);
typedef int(__cdecl *hostfxr_run_app_fn)(void *host_context_handle);
typedef int(__cdecl *hostfxr_close_fn)(void *host_context_handle);

static int serve_internal_runtime_owner(int argc, wchar_t **argv) {
    if (argc < 5 || argc > 8) return 2;
    DWORD mode = 0;
    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE), hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hIn == INVALID_HANDLE_VALUE || hOut == INVALID_HANDLE_VALUE || GetConsoleMode(hIn, &mode) || GetConsoleMode(hOut, &mode)) {
        return 2;
    }
    wchar_t *end = nullptr;
    unsigned long machine = wcstoul(argv[4], &end, 10);
    if (!end || *end != L'\0' || (machine != 62ul && machine != 183ul)) return 2;
    const wchar_t *kOverride = (argc >= 6 && argv[5][0] != L'\0' && wcscmp(argv[5], L"-") != 0) ? argv[5] : nullptr;
    const wchar_t *aotOverride = (argc >= 7 && argv[6][0] != L'\0' && wcscmp(argv[6], L"-") != 0) ? argv[6] : nullptr;
    unsigned flags = 0u;
    if (argc >= 8) {
        wchar_t *fend = nullptr;
        unsigned long fv = wcstoul(argv[7], &fend, 10);
        if (fend && *fend == L'\0') flags = static_cast<unsigned>(fv);
    }
    return chrix_runtime_owner_ex2(argv[2], argv[3], static_cast<unsigned>(machine), kOverride, aotOverride, flags);
}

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

static bool get_reg_string(HKEY root, const wchar_t *subkey, const wchar_t *valName, std::wstring &out) {
    out.clear();
    DWORD type = 0, bytes = 0;
    if (RegGetValueW(root, subkey, valName, RRF_RT_REG_SZ, &type, nullptr, &bytes) != ERROR_SUCCESS || bytes < sizeof(wchar_t)) {
        return false;
    }
    std::wstring buf(bytes / sizeof(wchar_t), L'\0');
    if (RegGetValueW(root, subkey, valName, RRF_RT_REG_SZ, &type, buf.data(), &bytes) != ERROR_SUCCESS) {
        return false;
    }
    while (!buf.empty() && buf.back() == L'\0') buf.pop_back();
    out = std::move(buf);
    return !out.empty();
}

static std::tuple<unsigned long, unsigned long, unsigned long, int> parse_ver_key(const wchar_t *s) {
    wchar_t *p = const_cast<wchar_t *>(s);
    unsigned long maj = wcstoul(p, &p, 10);
    unsigned long min = (*p == L'.') ? wcstoul(p + 1, &p, 10) : 0;
    unsigned long pat = (*p == L'.') ? wcstoul(p + 1, &p, 10) : 0;
    int stable = (*p == L'\0') ? 1 : 0;
    return {maj, min, pat, stable};
}

static bool find_hostfxr_under_root(const std::wstring &root, std::wstring &fxrDll) {
    if (root.empty()) return false;
    std::wstring fxrBase = root + L"\\host\\fxr";
    std::wstring glob = fxrBase + L"\\*";
    WIN32_FIND_DATAW fd{};
    HANDLE fh = FindFirstFileW(glob.c_str(), &fd);
    if (fh == INVALID_HANDLE_VALUE) return false;

    std::tuple<unsigned long, unsigned long, unsigned long, int> bestKey{0, 0, 0, -1};
    std::wstring bestDll;
    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        if (fd.cFileName[0] < L'0' || fd.cFileName[0] > L'9') continue;
        std::wstring cand = fxrBase + L"\\" + fd.cFileName + L"\\hostfxr.dll";
        DWORD attr = GetFileAttributesW(cand.c_str());
        if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY) != 0) continue;
        auto k = parse_ver_key(fd.cFileName);
        if (bestDll.empty() || k > bestKey) {
            bestKey = k;
            bestDll = std::move(cand);
        }
    } while (FindNextFileW(fh, &fd));
    FindClose(fh);
    if (bestDll.empty()) return false;
    fxrDll = std::move(bestDll);
    return true;
}

static bool locate_dotnet_fxr(const std::wstring &exeDir, std::wstring &dotnetRoot, std::wstring &fxrDll) {
    std::vector<std::wstring> roots;
    std::wstring v;
    if (get_env(L"DOTNET_ROOT_X64", v) && !v.empty()) roots.push_back(v);
    if (get_env(L"DOTNET_ROOT", v) && !v.empty()) roots.push_back(v);
    roots.push_back(exeDir);
    if (get_reg_string(HKEY_LOCAL_MACHINE, L"SOFTWARE\\dotnet\\Setup\\InstalledVersions\\x64", L"InstallLocation", v)) roots.push_back(v);
    if (get_reg_string(HKEY_CURRENT_USER, L"SOFTWARE\\dotnet\\Setup\\InstalledVersions\\x64", L"InstallLocation", v)) roots.push_back(v);
    if (get_env(L"ProgramFiles", v) && !v.empty()) roots.push_back(v + L"\\dotnet");
    roots.push_back(L"C:\\Program Files\\dotnet");

    for (const auto &r : roots) {
        std::wstring clean = r;
        while (clean.size() > 3 && (clean.back() == L'\\' || clean.back() == L'/')) clean.pop_back();
        if (find_hostfxr_under_root(clean, fxrDll)) {
            dotnetRoot = clean;
            return true;
        }
    }
    return false;
}

} // namespace

int wmain(int argc, wchar_t **argv) {
    if (argc >= 2 && wcscmp(argv[1], L"--internal-runtime-owner") == 0) {
        return serve_internal_runtime_owner(argc, argv);
    }

    int fastRc = 1;
    if (argc == 5 && wcscmp(argv[1], L"live") == 0 && wcscmp(argv[2], L"fork") == 0 &&
        chrix_try_fast_fork(argv[3], argv[4], &fastRc)) return fastRc;
    // Allow direct native fast-boot for offline initrd boots unless a daemon
    // pipe is explicitly configured (CHRIX_PIPE) or fast-boot is disabled.
    std::wstring daemonPipe;
    if (argc >= 7 && wcscmp(argv[1], L"boot") == 0 && (!get_env(L"CHRIX_PIPE", daemonPipe) || daemonPipe.empty())) {
        if (chrix_try_fast_boot(argc, argv, &fastRc)) {
            return fastRc;
        }
    }
    // Broker-dispatched boots (--internal-app boot) also use the native fast path.
    if (argc >= 8 && wcscmp(argv[1], L"--internal-app") == 0 && wcscmp(argv[2], L"boot") == 0) {
        wchar_t *marker = argv[1];
        argv[1] = argv[0];
        bool handled = chrix_try_fast_boot(argc - 1, argv + 1, &fastRc);
        argv[1] = marker;
        if (handled) return fastRc;
    }

    wchar_t exePath[MAX_PATH]{};
    DWORD exN = GetModuleFileNameW(nullptr, exePath, MAX_PATH);
    if (exN == 0 || exN >= MAX_PATH) return 1;
    std::wstring exeDir(exePath);
    size_t slash = exeDir.find_last_of(L'\\');
    if (slash == std::wstring::npos) return 1;
    exeDir.resize(slash);

    std::wstring managedDll = exeDir + L"\\chrix.dll";
    if (GetFileAttributesW(managedDll.c_str()) == INVALID_FILE_ATTRIBUTES) {
        fprintf(stderr, "missing managed assembly: %ls\n", managedDll.c_str());
        return 1;
    }

    std::wstring dotnetRoot, fxrDll;
    if (!locate_dotnet_fxr(exeDir, dotnetRoot, fxrDll)) {
        fprintf(stderr, "unable to locate hostfxr.dll (.NET 11 runtime)\n");
        return 1;
    }

    HMODULE hFxr = LoadLibraryW(fxrDll.c_str());
    if (!hFxr) {
        fprintf(stderr, "failed to load %ls (%lu)\n", fxrDll.c_str(), GetLastError());
        return 1;
    }

    auto initFn = reinterpret_cast<hostfxr_initialize_for_dotnet_command_line_fn>(
        reinterpret_cast<void *>(GetProcAddress(hFxr, "hostfxr_initialize_for_dotnet_command_line")));
    auto runFn = reinterpret_cast<hostfxr_run_app_fn>(
        reinterpret_cast<void *>(GetProcAddress(hFxr, "hostfxr_run_app")));
    auto closeFn = reinterpret_cast<hostfxr_close_fn>(
        reinterpret_cast<void *>(GetProcAddress(hFxr, "hostfxr_close")));
    if (!initFn || !runFn || !closeFn) {
        FreeLibrary(hFxr);
        return 1;
    }

    std::vector<const wchar_t *> fxrArgv;
    fxrArgv.reserve(static_cast<size_t>(argc));
    fxrArgv.push_back(managedDll.c_str());
    for (int i = 1; i < argc; i++) fxrArgv.push_back(argv[i]);

    HostfxrInitParams params{sizeof(HostfxrInitParams), exePath, dotnetRoot.c_str()};
    void *cxt = nullptr;
    int irc = initFn(static_cast<int>(fxrArgv.size()), fxrArgv.data(), &params, &cxt);
    if (irc != 0 || !cxt) {
        fprintf(stderr, "hostfxr initialize failed (0x%08x)\n", static_cast<unsigned>(irc));
        if (cxt) closeFn(cxt);
        FreeLibrary(hFxr);
        return irc ? irc : 1;
    }
    int rc = runFn(cxt);
    closeFn(cxt);
    return rc;
}
