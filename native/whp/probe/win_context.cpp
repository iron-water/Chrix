// SPDX-License-Identifier: GPL-2.0-or-later
#include "win_context.hpp"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <userenv.h>

#include <algorithm>
#include <chrono>
#include <thread>
#include <vector>

namespace whp_probe {

std::string Utf8(const std::wstring& text) {
    if (text.empty()) return {};
    const int size = WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
    if (size <= 0) return {};
    std::string out(static_cast<size_t>(size), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), size, nullptr, nullptr);
    return out;
}

namespace {

std::wstring SidToString(PSID sid) {
    LPWSTR text = nullptr;
    if (!ConvertSidToStringSidW(sid, &text)) return {};
    std::wstring result = text;
    LocalFree(text);
    return result;
}

std::wstring CurrentUserSidString() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return {};
    std::vector<BYTE> buffer(256);
    DWORD needed = 0;
    std::wstring result;
    if (GetTokenInformation(token, TokenUser, buffer.data(), static_cast<DWORD>(buffer.size()), &needed)) {
        result = SidToString(reinterpret_cast<TOKEN_USER*>(buffer.data())->User.Sid);
    }
    CloseHandle(token);
    return result;
}

bool SetAclProtected(const std::wstring& path, const std::wstring& sddl) {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &descriptor, nullptr)) return false;
    BOOL present = FALSE;
    BOOL defaulted = FALSE;
    PACL dacl = nullptr;
    bool ok = false;
    if (GetSecurityDescriptorDacl(descriptor, &present, &dacl, &defaulted) && present && dacl) {
        std::wstring mutablePath = path;
        const DWORD error = SetNamedSecurityInfoW(mutablePath.data(), SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr, nullptr, dacl, nullptr);
        ok = error == ERROR_SUCCESS;
        SetLastError(error);
    } else {
        SetLastError(ERROR_INVALID_SECURITY_DESCR);
    }
    LocalFree(descriptor);
    return ok;
}

bool EnablePrivilege(const wchar_t* name) {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) return false;
    LUID luid{};
    bool ok = false;
    if (LookupPrivilegeValueW(nullptr, name, &luid)) {
        TOKEN_PRIVILEGES privileges{};
        privileges.PrivilegeCount = 1;
        privileges.Privileges[0].Luid = luid;
        privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        ok = AdjustTokenPrivileges(token, FALSE, &privileges, sizeof(privileges), nullptr, nullptr) != FALSE &&
             GetLastError() == ERROR_SUCCESS;
    }
    CloseHandle(token);
    return ok;
}

std::string ReadPipe(HANDLE pipe, size_t capacity) {
    std::string text;
    char buffer[8192];
    for (;;) {
        DWORD read = 0;
        if (!ReadFile(pipe, buffer, sizeof(buffer), &read, nullptr) || read == 0) break;
        if (text.size() < capacity) {
            const size_t take = std::min<size_t>(read, capacity - text.size());
            text.append(buffer, take);
        }
    }
    return text;
}

bool GetTokenInfo(HANDLE token, TOKEN_INFORMATION_CLASS klass, std::vector<BYTE>& buffer) {
    DWORD needed = 0;
    GetTokenInformation(token, klass, nullptr, 0, &needed);
    if (needed == 0) return false;
    buffer.assign(needed, 0);
    return GetTokenInformation(token, klass, buffer.data(), needed, &needed) != FALSE;
}

ChildLaunch SpawnChildImpl(const std::wstring& exeSource, const std::wstring& args, HANDLE token,
                           bool appContainer, DWORD timeoutMs) {
    const auto started = std::chrono::steady_clock::now();
    ChildLaunch out;
    out.attempted = true;
    out.appContainer = appContainer;
    if (appContainer) {
        out.method = token ? "createProcessAsUser-restrictedLua+appContainerZeroCap"
                           : "createProcessW-currentToken+appContainerZeroCap";
    } else {
        out.method = "createProcessAsUser-restrictedLua";
    }

    std::wstring exePath = exeSource;
    std::wstring workDir;
    std::wstring profileName;
    std::wstring fixtureExe;
    std::wstring envBlock;
    PSID sid = nullptr;
    HANDLE job = nullptr;
    bool fixtureCreated = false;
    bool profileNeedsDelete = false;
    bool useEnv = appContainer;

    auto cleanup = [&]() {
        if (job) {
            CloseHandle(job);
            job = nullptr;
        }
        if (appContainer) {
            bool removed = true;
            if (!fixtureExe.empty()) {
                if (!DeleteFileW(fixtureExe.c_str()) && GetLastError() != ERROR_FILE_NOT_FOUND) removed = false;
                fixtureExe.clear();
            }
            if (fixtureCreated) {
                if (!RemoveDirectoryW(workDir.c_str())) removed = false;
                fixtureCreated = false;
            }
            if (profileNeedsDelete) {
                out.profileDeleteHr = DeleteAppContainerProfile(profileName.c_str());
                profileNeedsDelete = false;
            }
            out.fixtureRemoved = removed;
        }
        if (sid) {
            FreeSid(sid);
            sid = nullptr;
        }
    };

    if (appContainer) {
        profileName = L"Chrix.WhpProbe." + std::to_wstring(GetCurrentProcessId()) + L"." +
                      std::to_wstring(static_cast<unsigned long long>(GetTickCount64() & 0xFFFFFFull));
        HRESULT hr = CreateAppContainerProfile(profileName.c_str(), L"Chrix WHP probe",
                                               L"Ephemeral WHP probe fixture", nullptr, 0, &sid);
        if (hr == HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)) {
            hr = DeriveAppContainerSidFromAppContainerName(profileName.c_str(), &sid);
        } else if (SUCCEEDED(hr)) {
            out.profileCreated = true;
            profileNeedsDelete = true;
        }
        if (FAILED(hr)) {
            out.lastError = static_cast<DWORD>(hr);
            cleanup();
            return out;
        }
        wchar_t tempPath[MAX_PATH + 2];
        const DWORD tempLen = GetTempPathW(MAX_PATH, tempPath);
        if (tempLen == 0 || tempLen >= MAX_PATH) {
            out.lastError = GetLastError() ? GetLastError() : ERROR_PATH_NOT_FOUND;
            cleanup();
            return out;
        }
        workDir = std::wstring(tempPath, tempLen) + L"ChrixWhpProbe-" + std::to_wstring(GetCurrentProcessId()) +
                  L"-" + std::to_wstring(static_cast<unsigned long long>(GetTickCount64() & 0xFFFFFFull));
        if (!CreateDirectoryW(workDir.c_str(), nullptr)) {
            out.lastError = GetLastError();
            cleanup();
            return out;
        }
        fixtureCreated = true;
        fixtureExe = workDir + L"\\whp_probe.exe";
        const std::wstring ownerSid = CurrentUserSidString();
        const std::wstring appSid = SidToString(sid);
        const std::wstring sddl = L"D:P(A;;FA;;;SY)(A;;FA;;;" + ownerSid + L")(A;;FRFX;;;" + appSid + L")";
        if (!CopyFileW(exeSource.c_str(), fixtureExe.c_str(), FALSE)) {
            out.lastError = GetLastError();
            cleanup();
            return out;
        }
        if (!SetAclProtected(workDir, sddl) || !SetAclProtected(fixtureExe, sddl)) {
            out.lastError = GetLastError();
            cleanup();
            return out;
        }
        exePath = fixtureExe;

        job = CreateJobObjectW(nullptr, nullptr);
        if (job) {
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof(limits));
        }

        wchar_t winDir[MAX_PATH];
        if (GetWindowsDirectoryW(winDir, MAX_PATH) == 0) winDir[0] = L'\0';
        auto addEnv = [&](const std::wstring& item) {
            envBlock += item;
            envBlock.push_back(L'\0');
        };
        for (const wchar_t* key : {L"ALLUSERSPROFILE", L"APPDATA", L"LOCALAPPDATA", L"ProgramData",
                                   L"ProgramFiles", L"ProgramFiles(x86)", L"ProgramW6432",
                                   L"SystemDrive", L"SystemRoot", L"TEMP", L"TMP", L"USERPROFILE"}) {
            wchar_t value[2048];
            const DWORD length = GetEnvironmentVariableW(key, value, 2048);
            if (length > 0 && length < 2048) addEnv(std::wstring(key) + L"=" + value);
        }
        addEnv(std::wstring(L"PATH=") + winDir + L"\\System32");
        envBlock.push_back(L'\0');
    }

    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE outRead = nullptr;
    HANDLE outWrite = nullptr;
    HANDLE errRead = nullptr;
    HANDLE errWrite = nullptr;
    if (!CreatePipe(&outRead, &outWrite, &sa, 65536) || !CreatePipe(&errRead, &errWrite, &sa, 16384)) {
        out.lastError = GetLastError();
        for (HANDLE h : {outRead, outWrite, errRead, errWrite}) if (h) CloseHandle(h);
        cleanup();
        return out;
    }
    SetHandleInformation(outRead, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(errRead, HANDLE_FLAG_INHERIT, 0);

    SIZE_T attributeBytes = 0;
    const DWORD attributeCount = appContainer ? 3 : 1;
    InitializeProcThreadAttributeList(nullptr, attributeCount, 0, &attributeBytes);
    std::vector<BYTE> attributeStorage(attributeBytes);
    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdOutput = outWrite;
    startup.StartupInfo.hStdError = errWrite;
    startup.lpAttributeList = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attributeStorage.data());
    bool attributesOk = InitializeProcThreadAttributeList(startup.lpAttributeList, attributeCount, 0, &attributeBytes) != FALSE;
    if (attributesOk && appContainer) {
        SECURITY_CAPABILITIES capabilities{};
        capabilities.AppContainerSid = sid;
        capabilities.CapabilityCount = 0;
        capabilities.Capabilities = nullptr;
        attributesOk = UpdateProcThreadAttribute(startup.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                                                 &capabilities, sizeof(capabilities), nullptr, nullptr) != FALSE;
        if (attributesOk && job) {
            attributesOk = UpdateProcThreadAttribute(startup.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST,
                                                     &job, sizeof(job), nullptr, nullptr) != FALSE;
        }
    }
    HANDLE inherited[] = {outWrite, errWrite};
    if (attributesOk) {
        attributesOk = UpdateProcThreadAttribute(startup.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                                 inherited, sizeof(inherited), nullptr, nullptr) != FALSE;
    }
    if (!attributesOk) {
        out.lastError = GetLastError();
        DeleteProcThreadAttributeList(startup.lpAttributeList);
        for (HANDLE h : {outRead, outWrite, errRead, errWrite}) if (h) CloseHandle(h);
        cleanup();
        return out;
    }

    std::wstring commandLine = L"\"" + exePath + L"\" " + args;
    PROCESS_INFORMATION process{};
    const DWORD flags = CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT | (useEnv ? CREATE_UNICODE_ENVIRONMENT : 0);
    BOOL created = FALSE;
    if (token) {
        EnablePrivilege(L"SeAssignPrimaryTokenPrivilege");
        EnablePrivilege(L"SeIncreaseQuotaPrivilege");
        created = CreateProcessAsUserW(token, exePath.c_str(), commandLine.data(), nullptr, nullptr, TRUE, flags,
                                       useEnv ? envBlock.data() : nullptr,
                                       appContainer ? workDir.c_str() : nullptr, &startup.StartupInfo, &process);
    } else {
        created = CreateProcessW(exePath.c_str(), commandLine.data(), nullptr, nullptr, TRUE, flags,
                                 useEnv ? envBlock.data() : nullptr,
                                 appContainer ? workDir.c_str() : nullptr, &startup.StartupInfo, &process);
    }
    out.lastError = created ? 0 : GetLastError();
    DeleteProcThreadAttributeList(startup.lpAttributeList);
    CloseHandle(outWrite);
    CloseHandle(errWrite);
    if (!created) {
        CloseHandle(outRead);
        CloseHandle(errRead);
        cleanup();
        return out;
    }

    out.spawned = true;
    out.childToken = QueryTokenIdentity(process.hProcess);
    out.childTokenObserved = out.childToken.queried;

    std::string stdoutText;
    std::string stderrText;
    std::thread stdoutReader([&]() { stdoutText = ReadPipe(outRead, 4u << 20); });
    std::thread stderrReader([&]() { stderrText = ReadPipe(errRead, 128u << 10); });

    const DWORD wait = WaitForSingleObject(process.hProcess, timeoutMs);
    if (wait == WAIT_TIMEOUT) {
        out.timedOut = true;
        TerminateProcess(process.hProcess, 0xDEADu);
        WaitForSingleObject(process.hProcess, 5000);
    }
    DWORD exitCode = 0;
    GetExitCodeProcess(process.hProcess, &exitCode);
    out.exitCode = exitCode;
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);

    stdoutReader.join();
    stderrReader.join();
    CloseHandle(outRead);
    CloseHandle(errRead);

    out.stdoutText = std::move(stdoutText);
    out.stderrText = std::move(stderrText);
    out.stdoutBytes = out.stdoutText.size();
    out.stderrBytes = out.stderrText.size();

    cleanup();
    out.elapsedMs = static_cast<DWORD>(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - started).count());
    return out;
}

}  // namespace

TokenIdentity QueryTokenIdentity(HANDLE process) {
    TokenIdentity identity;
    identity.pid = GetProcessId(process);
    HANDLE token = nullptr;
    if (!OpenProcessToken(process, TOKEN_QUERY, &token)) {
        identity.queryError = GetLastError();
        return identity;
    }
    identity.queried = true;

    std::vector<BYTE> buffer;
    if (GetTokenInfo(token, TokenElevation, buffer) && buffer.size() >= sizeof(TOKEN_ELEVATION)) {
        identity.elevated = reinterpret_cast<TOKEN_ELEVATION*>(buffer.data())->TokenIsElevated != 0;
    } else if (identity.queryError == 0) {
        identity.queryError = GetLastError();
    }
    if (GetTokenInfo(token, TokenElevationType, buffer) && buffer.size() >= sizeof(DWORD)) {
        identity.elevationType = *reinterpret_cast<DWORD*>(buffer.data());
    }
    if (GetTokenInfo(token, TokenIsAppContainer, buffer) && buffer.size() >= sizeof(DWORD)) {
        identity.appContainer = *reinterpret_cast<DWORD*>(buffer.data()) != 0;
    }
    if (GetTokenInfo(token, TokenCapabilities, buffer) && buffer.size() >= sizeof(TOKEN_GROUPS)) {
        identity.capabilityCount = reinterpret_cast<TOKEN_GROUPS*>(buffer.data())->GroupCount;
    }
    if (GetTokenInfo(token, TokenGroups, buffer) && buffer.size() >= sizeof(TOKEN_GROUPS)) {
        BYTE adminSid[SECURITY_MAX_SID_SIZE]{};
        DWORD adminSidSize = sizeof(adminSid);
        if (CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, adminSid, &adminSidSize)) {
            const auto* groups = reinterpret_cast<TOKEN_GROUPS*>(buffer.data());
            for (DWORD i = 0; i < groups->GroupCount; ++i) {
                if (EqualSid(groups->Groups[i].Sid, adminSid) &&
                    (groups->Groups[i].Attributes & SE_GROUP_ENABLED) != 0) {
                    identity.adminGroupEnabled = true;
                    break;
                }
            }
        }
    }
    if (GetTokenInfo(token, TokenIntegrityLevel, buffer) && buffer.size() >= sizeof(TOKEN_MANDATORY_LABEL)) {
        PSID label = reinterpret_cast<TOKEN_MANDATORY_LABEL*>(buffer.data())->Label.Sid;
        if (label) {
            PUCHAR count = GetSidSubAuthorityCount(label);
            if (count && *count > 0) identity.integrityRid = *GetSidSubAuthority(label, *count - 1);
        }
    }
    CloseHandle(token);
    return identity;
}

TokenIdentity QuerySelfIdentity() {
    return QueryTokenIdentity(GetCurrentProcess());
}

const char* IntegrityName(DWORD rid) {
    switch (rid) {
    case 0x0000: return "untrusted";
    case 0x1000: return "low";
    case 0x2000: return "medium";
    case 0x2001: return "mediumPlus";
    case 0x3000: return "high";
    case 0x4000: return "system";
    case 0x5000: return "protectedProcess";
    default: return "unknown";
    }
}

void WriteIdentity(JsonWriter& json, const TokenIdentity& identity) {
    json.beginObject();
    json.key("pid"); json.number(static_cast<uint64_t>(identity.pid));
    json.key("queried"); json.boolean(identity.queried);
    json.key("queryError"); json.number(static_cast<uint64_t>(identity.queryError));
    json.key("elevated"); json.boolean(identity.elevated);
    json.key("elevationType"); json.number(static_cast<uint64_t>(identity.elevationType));
    json.key("appContainer"); json.boolean(identity.appContainer);
    json.key("capabilityCount"); json.number(static_cast<uint64_t>(identity.capabilityCount));
    json.key("adminGroupEnabled"); json.boolean(identity.adminGroupEnabled);
    json.key("integrityRid"); json.string(Hex32(identity.integrityRid));
    json.key("integrity"); json.string(IntegrityName(identity.integrityRid));
    json.endObject();
}

HANDLE CreateRestrictedStandardToken() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(),
                          TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT, &token)) {
        return nullptr;
    }
    HANDLE restricted = nullptr;
    if (!CreateRestrictedToken(token, DISABLE_MAX_PRIVILEGE | LUA_TOKEN, 0, nullptr, 0, nullptr, 0, nullptr, &restricted)) {
        const DWORD error = GetLastError();
        CloseHandle(token);
        SetLastError(error);
        return nullptr;
    }

    std::vector<BYTE> userBuffer;
    PSID userSid = nullptr;
    if (GetTokenInfo(token, TokenUser, userBuffer) && userBuffer.size() >= sizeof(TOKEN_USER)) {
        userSid = reinterpret_cast<TOKEN_USER*>(userBuffer.data())->User.Sid;
    }

    auto fail = [&](DWORD error) -> HANDLE {
        CloseHandle(restricted);
        CloseHandle(token);
        SetLastError(error ? error : ERROR_GEN_FAILURE);
        return nullptr;
    };

    if (!userSid) return fail(GetLastError());
    const std::wstring ownerSid = SidToString(userSid);
    if (ownerSid.empty()) return fail(GetLastError());

    // Elevated UAC tokens default to Owner=BA and a BA-only DACL; fix both before BA becomes deny-only.
    TOKEN_OWNER owner{userSid};
    if (!SetTokenInformation(restricted, TokenOwner, &owner, sizeof(owner))) return fail(GetLastError());

    const std::wstring sddl = L"D:(A;;GA;;;SY)(A;;GA;;;" + ownerSid + L")";
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &descriptor, nullptr)) {
        return fail(GetLastError());
    }
    BOOL present = FALSE;
    BOOL defaulted = FALSE;
    PACL dacl = nullptr;
    bool daclOk = GetSecurityDescriptorDacl(descriptor, &present, &dacl, &defaulted) && present && dacl;
    if (daclOk) {
        TOKEN_DEFAULT_DACL tokenDacl{dacl};
        daclOk = SetTokenInformation(restricted, TokenDefaultDacl, &tokenDacl, sizeof(tokenDacl)) != FALSE;
    }
    const DWORD daclError = GetLastError();
    LocalFree(descriptor);
    if (!daclOk) return fail(daclError);

    BYTE mediumSid[SECURITY_MAX_SID_SIZE]{};
    DWORD mediumSidSize = sizeof(mediumSid);
    if (!CreateWellKnownSid(WinMediumLabelSid, nullptr, mediumSid, &mediumSidSize)) return fail(GetLastError());
    TOKEN_MANDATORY_LABEL label{};
    label.Label.Sid = mediumSid;
    label.Label.Attributes = SE_GROUP_INTEGRITY;
    if (!SetTokenInformation(restricted, TokenIntegrityLevel, &label, sizeof(label))) return fail(GetLastError());

    CloseHandle(token);
    return restricted;
}

ChildLaunch SpawnStandardChild(const std::wstring& exePath, const std::wstring& args,
                               HANDLE restrictedToken, DWORD timeoutMs) {
    if (!restrictedToken) {
        ChildLaunch out;
        out.attempted = false;
        out.method = "createProcessAsUser-restrictedLua";
        out.lastError = ERROR_INVALID_HANDLE;
        return out;
    }
    return SpawnChildImpl(exePath, args, restrictedToken, false, timeoutMs);
}

ChildLaunch SpawnAppContainerChild(const std::wstring& exePath, const std::wstring& args,
                                   HANDLE restrictedTokenOrNull, DWORD timeoutMs) {
    return SpawnChildImpl(exePath, args, restrictedTokenOrNull, true, timeoutMs);
}

void WriteChildLaunch(JsonWriter& json, const ChildLaunch& launch) {
    json.beginObject();
    json.key("attempted"); json.boolean(launch.attempted);
    json.key("method"); json.string(launch.method);
    json.key("spawned"); json.boolean(launch.spawned);
    json.key("lastError"); json.number(static_cast<uint64_t>(launch.lastError));
    json.key("lastErrorHex"); json.string(Hex32(launch.lastError));
    json.key("timedOut"); json.boolean(launch.timedOut);
    json.key("exitCode"); json.number(static_cast<uint64_t>(launch.exitCode));
    json.key("elapsedMs"); json.number(static_cast<uint64_t>(launch.elapsedMs));
    json.key("childTokenObserved"); json.boolean(launch.childTokenObserved);
    json.key("childToken"); WriteIdentity(json, launch.childToken);
    if (launch.appContainer) {
        json.key("profile");
        json.beginObject();
        json.key("created"); json.boolean(launch.profileCreated);
        json.key("deleteHr"); json.string(Hex32(static_cast<uint32_t>(launch.profileDeleteHr)));
        json.key("deleteOk"); json.boolean(SUCCEEDED(launch.profileDeleteHr));
        json.endObject();
        json.key("fixtureRemoved"); json.boolean(launch.fixtureRemoved);
    }
    json.key("stdoutBytes"); json.number(static_cast<uint64_t>(launch.stdoutBytes));
    json.key("stderrBytes"); json.number(static_cast<uint64_t>(launch.stderrBytes));
    json.key("stdoutValidJson"); json.boolean(launch.stdoutValidJson);
    json.endObject();
}

}  // namespace whp_probe
