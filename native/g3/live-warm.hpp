// SPDX-License-Identifier: GPL-2.0-or-later
// Included by isolated-process.cpp after Session and chrix_activate_standby_impl.
#pragma once
#include <winternl.h>

namespace chrix_data {
// The ABI has no selectable object kind or access mask. From the Worker's
// perspective the request is signal-only and the response is wait-only.
constexpr DWORD access[3] = {FILE_MAP_READ | FILE_MAP_WRITE, EVENT_MODIFY_STATE, SYNCHRONIZE};

static bool suitable(HANDLE handle, unsigned slot) noexcept {
    static auto query = reinterpret_cast<decltype(&NtQueryObject)>(
        reinterpret_cast<void *>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryObject")));
    PUBLIC_OBJECT_BASIC_INFORMATION basic{};
    if (!query || query(handle, ObjectBasicInformation, &basic, sizeof(basic), nullptr) != 0 ||
        (basic.GrantedAccess & access[slot]) != access[slot]) return false;

    struct TypeInfo { PUBLIC_OBJECT_TYPE_INFORMATION info; wchar_t text[32]; } type{};
    if (query(handle, ObjectTypeInformation, &type, sizeof(type), nullptr) != 0) return false;
    const auto &name = type.info.TypeName;
    const wchar_t *expected = slot == 0 ? L"Section" : L"Event";
    if (!name.Buffer || name.Length != wcslen(expected) * sizeof(wchar_t) ||
        std::memcmp(name.Buffer, expected, name.Length) != 0) return false;

    // Query names only for Section/Event, never on a potentially blocking File.
    // Unnamed objects have an empty UNICODE_STRING. Oversized names also fail.
    constexpr auto objectName = static_cast<OBJECT_INFORMATION_CLASS>(1);
    struct NameInfo { UNICODE_STRING value; wchar_t text[2]; } object{};
    return query(handle, objectName, &object, sizeof(object), nullptr) == 0 && object.value.Length == 0;
}

static bool bind(HANDLE broker,HANDLE child,const uintptr_t *broker3,uintptr_t *child3) noexcept {
    // Pin the three actual objects before checking them. DuplicateHandle with
    // an explicit mask alone could grant rights absent from the source. Never
    // use the Broker's original handle numbers again after this step.
    H local[3];
    for (unsigned i = 0; i < 3; ++i) {
        if (!broker3[i] || broker3[i] > INT32_MAX || (broker3[i] & 3u) ||
            !DuplicateHandle(broker, reinterpret_cast<HANDLE>(broker3[i]), GetCurrentProcess(),
                             &local[i].v, 0, FALSE, DUPLICATE_SAME_ACCESS) || !suitable(local[i].v, i)) return false;
    }
    static auto same = reinterpret_cast<decltype(&CompareObjectHandles)>(
        reinterpret_cast<void *>(GetProcAddress(GetModuleHandleW(L"kernelbase.dll"), "CompareObjectHandles")));
    if (!same || same(local[1].v, local[2].v) || GetLastError() != ERROR_NOT_SAME_OBJECT) return false;

    HANDLE targets[3]{};
    for (unsigned i = 0; i < 3; ++i) {
        if (!DuplicateHandle(GetCurrentProcess(), local[i].v, child, &targets[i], access[i], FALSE, 0)) {
            // No handle numbers have been published. Undo just the successful
            // transfers, using the original Session.child even if it has exited.
            while (i) {
                H discard;
                DuplicateHandle(child, targets[--i], GetCurrentProcess(), &discard.v, 0, FALSE, DUPLICATE_CLOSE_SOURCE);
            }
            return false;
        }
    }
    for (unsigned i = 0; i < 3; ++i) child3[i] = reinterpret_cast<uintptr_t>(targets[i]);
    return true;
}
} // namespace chrix_data

extern "C" __declspec(dllexport) int chrix_bind_data(void *session, const uintptr_t *broker3, uintptr_t *child3) {
    if (!child3) return 0;
    std::fill_n(child3, 3, 0);
    auto s = static_cast<Session *>(session);
    BOOL inJob = FALSE;
    if (!broker3 || !s || !s->child.v || !s->job.v || !s->sid || s->workerElevated ||
        !s->workerPid || GetProcessId(s->child.v) != s->workerPid ||
        !IsProcessInJob(s->child.v, s->job.v, &inJob) || !inJob ||
        WaitForSingleObject(s->child.v, 0) != WAIT_TIMEOUT ||
        InterlockedExchange(&s->coldDataAvailable, 0) != 1) return 0;
    return chrix_data::bind(GetCurrentProcess(), s->child.v, broker3, child3) ? 1 : 0;
}

namespace chrix_live_warm {
constexpr DWORD wait_access = SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION;
constexpr DWORD live_access = wait_access | PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_DUP_HANDLE;
constexpr DWORD broker_access = wait_access | PROCESS_DUP_HANDLE;

// An ordinary wait handle must never acquire additional rights during attach.
// Query the private, same-access duplicate so closing the caller's handle cannot
// change the object being validated. Reject surplus rights as well as missing ones.
static bool exact_live_access(HANDLE process) {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return false;
    auto query = reinterpret_cast<decltype(&NtQueryObject)>(
        reinterpret_cast<void *>(GetProcAddress(ntdll,"NtQueryObject")));
    PUBLIC_OBJECT_BASIC_INFORMATION basic{};
    return query && query(process, ObjectBasicInformation, &basic, sizeof(basic), nullptr) >= 0 &&
           basic.GrantedAccess == live_access;
}

static DWORD integrity(HANDLE token) {
    auto bytes = info(token, TokenIntegrityLevel);
    PSID sid = reinterpret_cast<TOKEN_MANDATORY_LABEL *>(bytes.data())->Label.Sid;
    if (!sid || !IsValidSid(sid) || *GetSidSubAuthorityCount(sid) != 1) return 0;
    return *GetSidSubAuthority(sid, 0);
}

static bool elevated_logon(HANDLE token, TOKEN_STATISTICS &stats) {
    DWORD got = 0, sandboxed = 0;
    TOKEN_ELEVATION elevation{};
    return GetTokenInformation(token, TokenStatistics, &stats, sizeof(stats), &got) &&
           GetTokenInformation(token, TokenIsAppContainer, &sandboxed, sizeof(sandboxed), &got) && !sandboxed &&
           GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &got) && elevation.TokenIsElevated;
}

// Match LiveWarmPeer.Image using the kernel's native device path for both
// already-open process objects. An inaccessible or truncated name is a refusal.
static bool same_chrix_image(HANDLE broker) {
    constexpr DWORD capacity = 32768;
    std::wstring poolImage(capacity, L'\0'), brokerImage(capacity, L'\0');
    DWORD poolLength = capacity, brokerLength = capacity;
    if (!QueryFullProcessImageNameW(GetCurrentProcess(), PROCESS_NAME_NATIVE, poolImage.data(), &poolLength) ||
        !QueryFullProcessImageNameW(broker, PROCESS_NAME_NATIVE, brokerImage.data(), &brokerLength) ||
        !poolLength || poolLength != brokerLength || poolLength >= capacity) return false;
    poolImage.resize(poolLength);
    brokerImage.resize(brokerLength);
    const auto slash = poolImage.find_last_of(L'\\');
    return slash != std::wstring::npos && _wcsicmp(poolImage.c_str() + slash + 1, L"chrix.exe") == 0 &&
           poolImage == brokerImage;
}

// LiveWarmPeer pins and verifies the image and internal command before this
// call. Resolve the PID from the connected server end, never from claim JSON.
// Use that one process object for the remaining checks and all duplications.
static bool authorized_broker(HANDLE pipe, H &target) {
    ULONG clientPid = 0, serverPid = 0;
    if (!GetNamedPipeServerProcessId(pipe, &serverPid) || serverPid != GetCurrentProcessId() ||
        !GetNamedPipeClientProcessId(pipe, &clientPid) || !clientPid || clientPid == serverPid) return false;
    target.v = OpenProcess(broker_access | PROCESS_QUERY_INFORMATION, FALSE, clientPid);
    HANDLE broker = target.v;
    if (!broker || GetProcessId(broker) != clientPid || WaitForSingleObject(broker, 0) != WAIT_TIMEOUT ||
        !same_chrix_image(broker)) return false;
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return false;
    auto query = reinterpret_cast<decltype(&NtQueryInformationProcess)>(
        reinterpret_cast<void *>(GetProcAddress(ntdll,"NtQueryInformationProcess")));
    PROCESS_BASIC_INFORMATION basic{};
    ULONG used = 0;
    // ProcessBasicInformation's final pointer-sized field is the parent PID.
    if (!query || query(broker, ProcessBasicInformation, &basic, sizeof(basic), &used) != 0 ||
        used != sizeof(basic) || basic.UniqueProcessId != clientPid ||
        reinterpret_cast<ULONG_PTR>(basic.Reserved3) != serverPid) return false;
    H poolToken, brokerToken;
    TOKEN_STATISTICS poolStats{}, brokerStats{};
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &poolToken.v) ||
        !OpenProcessToken(broker, TOKEN_QUERY, &brokerToken.v) ||
        !elevated_logon(poolToken.v, poolStats) || !elevated_logon(brokerToken.v, brokerStats) ||
        poolStats.AuthenticationId.LowPart != brokerStats.AuthenticationId.LowPart ||
        poolStats.AuthenticationId.HighPart != brokerStats.AuthenticationId.HighPart) return false;
    const DWORD level = integrity(poolToken.v);
    return level >= SECURITY_MANDATORY_HIGH_RID && level == integrity(brokerToken.v);
}

static bool isolated_worker(HANDLE process, unsigned expectedPid) {
    BOOL inJob = FALSE;
    H token;
    if (GetProcessId(process) != expectedPid || !exact_live_access(process) ||
        !IsProcessInJob(process, nullptr, &inJob) || !inJob ||
        !OpenProcessToken(process, TOKEN_QUERY, &token.v)) return false;
    DWORD got = 0, container = 0;
    TOKEN_ELEVATION elevation{};
    if (!GetTokenInformation(token.v, TokenIsAppContainer, &container, sizeof(container), &got) || container != 1 ||
        !GetTokenInformation(token.v, TokenElevation, &elevation, sizeof(elevation), &got) || elevation.TokenIsElevated) return false;
    auto caps = info(token.v, TokenCapabilities);
    return reinterpret_cast<TOKEN_GROUPS *>(caps.data())->GroupCount == 0 &&
           WaitForSingleObject(process, 0) == WAIT_TIMEOUT;
}
} // namespace chrix_live_warm

// The ordinary pool's PID is obtained from the connected pipe by
// SharedCacheService. No option bit can change the ordinary access mask.
extern "C" __declspec(dllexport) int chrix_activate_standby_data(
    void *handle,unsigned brokerPid,unsigned ram,
    HANDLE brokerCin,HANDLE brokerCout,HANDLE brokerReq,HANDLE brokerRsp,HANDLE brokerInitrd,HANDLE brokerRamSec,
    const ChrixLaunchOpts *opts,
    uintptr_t *outChildCin,uintptr_t *outChildCout,uintptr_t *outChildReq,uintptr_t *outChildRsp,uintptr_t *outChildInitrd,uintptr_t *outChildRamSec,
    uintptr_t *outBrokerWaitHandle,uintptr_t *outLocalBrokerWaitHandle,uintptr_t *outChildNetWake,
    const uintptr_t *broker3,uintptr_t *child3){
    if (child3) std::fill_n(child3, 3, 0);
    if (!brokerPid) return 0;
    H broker;
    broker.v = OpenProcess(chrix_live_warm::broker_access, FALSE, brokerPid);
    if (!broker.v) return 0;
    return chrix_activate_standby_impl(handle,broker,chrix_live_warm::wait_access,ram,
        brokerCin,brokerCout,brokerReq,brokerRsp,brokerInitrd,brokerRamSec,opts,
        outChildCin,outChildCout,outChildReq,outChildRsp,outChildInitrd,outChildRamSec,
        outBrokerWaitHandle,outLocalBrokerWaitHandle,outChildNetWake,broker3,child3);
}

// Preserve the original 19-argument export for old pools and native fast boot.
extern "C" __declspec(dllexport) int chrix_activate_standby(
    void *handle,unsigned brokerPid,unsigned ram,
    HANDLE brokerCin,HANDLE brokerCout,HANDLE brokerReq,HANDLE brokerRsp,HANDLE brokerInitrd,HANDLE brokerRamSec,
    const ChrixLaunchOpts *opts,
    uintptr_t *outChildCin,uintptr_t *outChildCout,uintptr_t *outChildReq,uintptr_t *outChildRsp,uintptr_t *outChildInitrd,uintptr_t *outChildRamSec,
    uintptr_t *outBrokerWaitHandle,uintptr_t *outLocalBrokerWaitHandle,uintptr_t *outChildNetWake){
    return chrix_activate_standby_data(handle,brokerPid,ram,
        brokerCin,brokerCout,brokerReq,brokerRsp,brokerInitrd,brokerRamSec,opts,
        outChildCin,outChildCout,outChildReq,outChildRsp,outChildInitrd,outChildRamSec,
        outBrokerWaitHandle,outLocalBrokerWaitHandle,outChildNetWake,nullptr,nullptr);
}

extern "C" __declspec(dllexport) int chrix_activate_live_standby(
    void *handle,HANDLE pipe,unsigned ram,
    HANDLE brokerCin,HANDLE brokerCout,HANDLE brokerReq,HANDLE brokerRsp,HANDLE brokerInitrd,HANDLE brokerRamSec,
    const ChrixLaunchOpts *opts,
    uintptr_t *outChildCin,uintptr_t *outChildCout,uintptr_t *outChildReq,uintptr_t *outChildRsp,uintptr_t *outChildInitrd,uintptr_t *outChildRamSec,
    uintptr_t *outBrokerWaitHandle,uintptr_t *outLocalBrokerWaitHandle,uintptr_t *outChildNetWake){
    try {
        if (!handle || !pipe || pipe == INVALID_HANDLE_VALUE ||
            !opts || opts->size != sizeof(*opts) || brokerRamSec || opts->ramSection ||
            static_cast<Session *>(handle)->machine != 62u) return 0;
        H broker;
        if (!chrix_live_warm::authorized_broker(pipe, broker)) return 0;
        return chrix_activate_standby_impl(handle,broker,chrix_live_warm::live_access,ram,
            brokerCin,brokerCout,brokerReq,brokerRsp,brokerInitrd,brokerRamSec,opts,
            outChildCin,outChildCout,outChildReq,outChildRsp,outChildInitrd,outChildRamSec,
            outBrokerWaitHandle,outLocalBrokerWaitHandle,outChildNetWake);
    } catch (...) { return 0; }
}

// The Broker owns workerWaitHandle throughout. Use the same Session layout as
// cold capture/read-view, but keep the Job, desktop, reaping and cache in the pool.
extern "C" __declspec(dllexport) void *chrix_live_warm_attach(HANDLE workerWaitHandle, unsigned expectedWorkerPid) {
    try {
        if (!workerWaitHandle || workerWaitHandle == INVALID_HANDLE_VALUE || !expectedWorkerPid) return nullptr;
        H worker;
        if (!DuplicateHandle(GetCurrentProcess(), workerWaitHandle, GetCurrentProcess(), &worker.v,
                             0, FALSE, DUPLICATE_SAME_ACCESS) ||
            !chrix_live_warm::isolated_worker(worker.v, expectedWorkerPid)) return nullptr;
        auto view = std::make_unique<Session>();
        view->jcCommitted = view->jcReported = true;
        view->workerPid = expectedWorkerPid;
        view->machine = 62u;
        view->child.v = worker.v;
        worker.v = nullptr;
        return view.release();
    } catch (...) { return nullptr; }
}

// Live.Detach must drain in-flight bank operations first. Release only the
// Broker's private duplicate. An attached view never waits for a running Worker.
extern "C" __declspec(dllexport) void chrix_live_warm_detach(void *job) {
    auto view = static_cast<Session *>(job);
    if (!view || view->job.v || view->sid || view->desk) return;
    view->child.close();
    delete view;
}
