#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <userenv.h>
#include <sddl.h>
#include <aclapi.h>
#include <objbase.h>
#include <filesystem>
#include <string>
#include <vector>
#include <memory>
#include <cstdio>
#include <cstdlib>
#include <cwchar>
#include <stdexcept>
#include <algorithm>
namespace fs = std::filesystem;
static void check(bool ok, const char *what) { if (!ok) throw std::runtime_error(std::string(what) + " [" + std::to_string(GetLastError()) + "]"); }
struct H { HANDLE v = nullptr; H() = default; H(const H&) = delete; ~H() { close(); } void close() { if (v) { CloseHandle(v); v = nullptr; } } };
static std::vector<BYTE> info(HANDLE t, TOKEN_INFORMATION_CLASS c) { DWORD n = 0; GetTokenInformation(t, c, nullptr, 0, &n); check(n != 0, "token size"); std::vector<BYTE> b(n); check(!!GetTokenInformation(t, c, b.data(), n, &n), "token info"); return b; }
static std::wstring sidtext(PSID sid) { LPWSTR text = nullptr; check(!!ConvertSidToStringSidW(sid, &text), "sid text"); std::wstring s = text; LocalFree(text); return s; }
static void acl(const fs::path &p, const std::wstring &owner, const std::wstring &reader) {
    std::wstring spec = L"D:P(A;;FA;;;SY)(A;;FA;;;" + owner + L")";
    if (!reader.empty()) spec += L"(A;;FRFX;;;" + reader + L")";
    PSECURITY_DESCRIPTOR sd = nullptr; check(!!ConvertStringSecurityDescriptorToSecurityDescriptorW(spec.c_str(), SDDL_REVISION_1, &sd, nullptr), "fixture SDDL");
    BOOL present, def; PACL dacl = nullptr; check(!!GetSecurityDescriptorDacl(sd, &present, &dacl, &def) && present, "fixture DACL");
    std::wstring s = p.wstring(); DWORD e = SetNamedSecurityInfoW(s.data(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr, nullptr, dacl, nullptr);
    LocalFree(sd); SetLastError(e); check(e == ERROR_SUCCESS, "fixture ACL");
}
#include "runtime-owner.cpp"
int wmain(int argc, wchar_t **argv) {
    if (argc < 4 || argc > 7) return 2;
    DWORD mode = 0;
    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE), hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hIn == INVALID_HANDLE_VALUE || hOut == INVALID_HANDLE_VALUE || GetConsoleMode(hIn, &mode) || GetConsoleMode(hOut, &mode)) return 2;
    wchar_t *end = nullptr;
    unsigned long machine = wcstoul(argv[3], &end, 10);
    if (!end || *end != L'\0' || (machine != 62ul && machine != 183ul)) return 2;
    const wchar_t *kOverride = (argc >= 5 && argv[4][0] != L'\0' && wcscmp(argv[4], L"-") != 0) ? argv[4] : nullptr;
    const wchar_t *aotOverride = (argc >= 6 && argv[5][0] != L'\0' && wcscmp(argv[5], L"-") != 0) ? argv[5] : nullptr;
    unsigned flags = 0u;
    if (argc >= 7) {
        wchar_t *fend = nullptr; unsigned long fv = wcstoul(argv[6], &fend, 10);
        if (fend && *fend == L'\0') flags = static_cast<unsigned>(fv);
    }
    return chrix_runtime_owner_ex2(argv[1], argv[2], static_cast<unsigned>(machine), kOverride, aotOverride, flags);
}
