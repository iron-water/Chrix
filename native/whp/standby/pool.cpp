// SPDX-License-Identifier: GPL-2.0-or-later
#include "standby.h"

#include <bcrypt.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <deque>
#include <map>
#include <mutex>
#include <thread>
#include <vector>

namespace chrix::whp::standby {

namespace {

uint64_t NowMs()
{
    using namespace std::chrono;
    return (uint64_t)duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
}

std::string AsciiLower(std::string s)
{
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
    }
    return s;
}

std::wstring QuoteArg(const std::wstring& a)
{
    if (!a.empty() && a.find_first_of(L" \t\n\v\"") == std::wstring::npos) return a;
    std::wstring out = L"\"";
    for (auto it = a.begin();; ++it) {
        size_t backslashes = 0;
        while (it != a.end() && *it == L'\\') {
            ++it;
            ++backslashes;
        }
        if (it == a.end()) {
            out.append(backslashes * 2, L'\\');
            break;
        }
        if (*it == L'"') {
            out.append(backslashes * 2 + 1, L'\\');
            out.push_back(L'"');
        } else {
            out.append(backslashes, L'\\');
            out.push_back(*it);
        }
    }
    out.push_back(L'"');
    return out;
}

std::string BuildMinimalEnv()
{
    // UTF-16 environment block (double NUL terminated): only what the VMM needs.
    wchar_t sysroot[MAX_PATH] = {0};
    GetWindowsDirectoryW(sysroot, MAX_PATH);
    std::wstring env;
    auto add = [&env](const std::wstring& kv) {
        env += kv;
        env.push_back(L'\0');
    };
    add(L"SystemRoot=" + std::wstring(sysroot));
    add(L"PATH=" + std::wstring(sysroot) + L"\\System32;" + std::wstring(sysroot));
    add(L"SystemDrive=C:");
    wchar_t tmp[MAX_PATH] = {0};
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    if (n > 0 && n < MAX_PATH) {
        std::wstring t(tmp, n);
        add(L"TEMP=" + t);
        add(L"TMP=" + t);
    }
    env.push_back(L'\0');
    std::string out;
    const size_t bytes = env.size() * sizeof(wchar_t);
    out.resize(bytes);
    memcpy(out.data(), env.data(), bytes);
    return out;
}

bool WriteAll(HANDLE h, const void* data, size_t n)
{
    const char* p = static_cast<const char*>(data);
    while (n > 0) {
        DWORD chunk = n > 0x40000000u ? 0x40000000u : (DWORD)n;
        DWORD wrote = 0;
        if (!WriteFile(h, p, chunk, &wrote, nullptr) || wrote == 0) return false;
        p += wrote;
        n -= wrote;
    }
    return true;
}

void StripCr(std::string& line)
{
    while (!line.empty() && (line.back() == '\r' || line.back() == '\0')) line.pop_back();
}

bool SplitTokens(const std::string& line, std::string* head,
                 std::map<std::string, std::string>* fields)
{
    size_t i = 0;
    const size_t n = line.size();
    auto next = [&](std::string& tok) -> bool {
        while (i < n && line[i] == ' ') ++i;
        if (i >= n) return false;
        const size_t s = i;
        while (i < n && line[i] != ' ') ++i;
        tok = line.substr(s, i - s);
        return true;
    };
    if (!next(*head)) return false;
    std::string tok;
    while (next(tok)) {
        const size_t eq = tok.find('=');
        if (eq == std::string::npos || eq == 0) continue;
        (*fields)[tok.substr(0, eq)] = tok.substr(eq + 1);
    }
    return true;
}

std::string Field(const std::map<std::string, std::string>& f, const char* key,
                  const char* fallback = "")
{
    auto it = f.find(key);
    return it == f.end() ? std::string(fallback) : it->second;
}

bool ParseU64(const std::string& s, uint64_t* out)
{
    if (s.empty() || s.size() > 20) return false;
    uint64_t v = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
        const uint64_t d = (uint64_t)(c - '0');
        if (v > (UINT64_MAX - d) / 10) return false;
        v = v * 10 + d;
    }
    *out = v;
    return true;
}

bool ParseI32(const std::string& s, int* out)
{
    if (s.empty() || s.size() > 11) return false;
    size_t i = 0;
    bool neg = false;
    if (s[0] == '-') {
        neg = true;
        i = 1;
        if (s.size() == 1) return false;
    }
    int64_t v = 0;
    for (; i < s.size(); ++i) {
        char c = s[i];
        if (c < '0' || c > '9') return false;
        v = v * 10 + (c - '0');
        if (v > 2147483648ll) return false;
    }
    if (neg) v = -v;
    if (v < INT32_MIN || v > INT32_MAX) return false;
    *out = (int)v;
    return true;
}

bool AbsolutePathSafe(const std::string& p)
{
    if (p.empty() || p[0] != '/') return false;
    size_t i = 0;
    while (i < p.size()) {
        while (i < p.size() && p[i] == '/') ++i;
        if (i >= p.size()) break;
        size_t e = i;
        while (e < p.size() && p[e] != '/') ++e;
        if (e - i == 2 && p[i] == '.' && p[i + 1] == '.') return false;
        i = e;
    }
    return true;
}

// Parses `key=value` fields; returns true when the whole string is a legal
// base64 payload for a shell command or a NUL-joined absolute argv.
bool ValidatePayload(const std::string& mode, const std::string& payload, std::string* why)
{
    if (payload.empty()) {
        *why = "empty";
        return false;
    }
    if (payload.size() > kMaxPayloadBytes) {
        *why = "size";
        return false;
    }
    if (mode == "shell") {
        if (payload.find('\0') != std::string::npos) {
            *why = "nul";
            return false;
        }
        return true;
    }
    // argv: NUL separated items, trailing NUL, argv[0] absolute and safe.
    if (payload.back() != '\0') {
        *why = "unterminated";
        return false;
    }
    size_t pos = 0;
    int argc = 0;
    std::string first;
    while (pos < payload.size()) {
        size_t z = payload.find('\0', pos);
        if (z == std::string::npos) {
            *why = "unterminated";
            return false;
        }
        if (z == pos) {
            *why = "empty_arg";
            return false;
        }
        if (++argc > 64) {
            *why = "too_many_args";
            return false;
        }
        if (argc == 1) first = payload.substr(pos, z - pos);
        pos = z + 1;
    }
    if (argc == 0 || !AbsolutePathSafe(first)) {
        *why = "argv0";
        return false;
    }
    return true;
}

enum class EventKind { Ready, Accept, Out, Result, Bye, Error, Closed };

struct LineEvent {
    EventKind kind = EventKind::Error;
    std::string head;
    std::map<std::string, std::string> fields;
};

enum class InstState : int { Starting = 0, Ready = 1, Leased = 2, Stopping = 3 };

}  // namespace

// ---------------------------------------------------------------------------
// Small public helpers
// ---------------------------------------------------------------------------

std::string Utf8FromWide(const std::wstring& in)
{
    if (in.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, in.data(), (int)in.size(), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, in.data(), (int)in.size(), out.data(), n, nullptr, nullptr);
    return out;
}

std::string Base64Encode(const std::string& in)
{
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const unsigned char* p = reinterpret_cast<const unsigned char*>(in.data());
    const size_t n = in.size();
    std::string out;
    out.reserve(((n + 2) / 3) * 4);
    size_t i = 0;
    while (i + 3 <= n) {
        uint32_t v = ((uint32_t)p[i] << 16) | ((uint32_t)p[i + 1] << 8) | p[i + 2];
        out.push_back(tbl[(v >> 18) & 63]);
        out.push_back(tbl[(v >> 12) & 63]);
        out.push_back(tbl[(v >> 6) & 63]);
        out.push_back(tbl[v & 63]);
        i += 3;
    }
    if (n - i == 1) {
        uint32_t v = (uint32_t)p[i] << 16;
        out.push_back(tbl[(v >> 18) & 63]);
        out.push_back(tbl[(v >> 12) & 63]);
        out.push_back('=');
        out.push_back('=');
    } else if (n - i == 2) {
        uint32_t v = ((uint32_t)p[i] << 16) | ((uint32_t)p[i + 1] << 8);
        out.push_back(tbl[(v >> 18) & 63]);
        out.push_back(tbl[(v >> 12) & 63]);
        out.push_back(tbl[(v >> 6) & 63]);
        out.push_back('=');
    }
    return out;
}

bool Base64Decode(const std::string& in, std::string* out)
{
    if (in.empty() || (in.size() % 4) != 0) return false;
    std::string tmp;
    tmp.reserve((in.size() / 4) * 3);
    auto val = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };
    for (size_t i = 0; i < in.size(); i += 4) {
        int v[4];
        int pad = 0;
        for (int j = 0; j < 4; ++j) {
            char c = in[i + (size_t)j];
            if (c == '=') {
                if (i + 4 != in.size() || j < 2) return false;
                v[j] = 0;
                ++pad;
            } else {
                int x = val(c);
                if (x < 0 || pad > 0) return false;
                v[j] = x;
            }
        }
        if (pad == 2 && (v[1] & 0x0F) != 0) return false;
        if (pad == 1 && (v[2] & 0x03) != 0) return false;
        uint32_t triple = ((uint32_t)v[0] << 18) | ((uint32_t)v[1] << 12) |
                          ((uint32_t)v[2] << 6) | (uint32_t)v[3];
        tmp.push_back((char)((triple >> 16) & 0xFF));
        if (pad < 2) tmp.push_back((char)((triple >> 8) & 0xFF));
        if (pad < 1) tmp.push_back((char)(triple & 0xFF));
    }
    *out = std::move(tmp);
    return true;
}

std::string SanitizeToken(const std::string& in)
{
    if (in.empty()) return "-";
    std::string out;
    out.reserve(std::min<size_t>(in.size(), 96));
    for (char c : in) {
        if (out.size() >= 96) break;
        const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                        (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' || c == ':';
        out.push_back(ok ? c : '_');
    }
    return out;
}

WhpProbe ProbeWhp(const std::wstring& library)
{
    WhpProbe result;
    HMODULE mod = LoadLibraryW(library.c_str());
    if (mod == nullptr) {
        result.detail = "missing_dll";
        return result;
    }
    using Fn = HRESULT(WINAPI*)(uint32_t, void*, uint32_t, uint32_t*);
    Fn fn = reinterpret_cast<Fn>(reinterpret_cast<void*>(GetProcAddress(mod, "WHvGetCapability")));
    if (fn == nullptr) {
        FreeLibrary(mod);
        result.detail = "missing_export";
        return result;
    }
    int present = 0;
    uint32_t written = 0;
    // WHvCapabilityCodeHypervisorPresent == 0.  No fallback of any kind: when
    // this is not a usable WHP host the pool refuses to start guests.
    HRESULT hr = fn(0, &present, (uint32_t)sizeof(present), &written);
    FreeLibrary(mod);
    if (FAILED(hr)) {
        char buf[48];
        std::snprintf(buf, sizeof buf, "error_0x%08lx", (unsigned long)hr);
        result.detail = buf;
        return result;
    }
    if (written != sizeof(present)) {
        result.detail = "bad_result";
        return result;
    }
    if (present == 0) {
        result.detail = "not_present";
        return result;
    }
    result.available = true;
    result.detail = "ok";
    return result;
}

// ---------------------------------------------------------------------------
// One pre-started VMM instance
// ---------------------------------------------------------------------------

struct Pool::Impl {
    struct Instance;

    explicit Impl(Config c) : cfg(std::move(c)) {}
    ~Impl() { Stop(); }

    Config cfg;
    WhpProbe whp;
    bool assetsOk = false;
    std::string assetDetail = "ok";

    std::atomic<bool> stopping{false};
    std::mutex mu;
    std::condition_variable cv;
    std::vector<std::shared_ptr<Instance>> instances;
    uint32_t pendingSpawns = 0;
    uint32_t nextSlot = 0;
    std::thread manager;

    std::atomic<uint64_t> consumed{0};
    std::atomic<uint64_t> leases{0};
    std::atomic<uint64_t> failed{0};

    std::mutex traceMu;
    FILE* trace = nullptr;

    bool Start(std::string* detail);
    void Stop();
    void ManagerLoop();
    LeaseResult Borrow(const LeaseRequest& req);
    bool WaitReady(uint32_t timeoutMs, std::string* detail);
    std::string StatusLine();
    std::string SummaryFields();
    int FinishInstance(const std::shared_ptr<Instance>& inst, bool graceful);
    void Trace(uint32_t slot, const char* kind, const std::string& line);
};

struct Pool::Impl::Instance {
    Impl* pool = nullptr;
    const Config* cfg = nullptr;
    uint32_t slot = 0;
    uint32_t pid = 0;

    HANDLE process = nullptr;
    HANDLE thread = nullptr;
    HANDLE job = nullptr;
    HANDLE inWrite = nullptr;
    HANDLE outRead = nullptr;
    HANDLE errRead = nullptr;

    std::thread outThread;
    std::thread errThread;

    std::atomic<int> state{(int)InstState::Starting};
    std::atomic<bool> eof{false};
    std::atomic<uint32_t> leasesServed{0};

    std::mutex m;
    std::condition_variable cv;
    std::vector<LineEvent> events;
    std::string bootId;
    std::atomic<uint64_t> readyAtMs{0};
    uint64_t spawnedAtMs = 0;
    std::string lastError;

    std::deque<std::string> serialTail;
    std::deque<std::string> errTail;

    Instance(Impl* p, const Config* c, uint32_t s) : pool(p), cfg(c), slot(s) { spawnedAtMs = NowMs(); }
    ~Instance() { Destroy(false); }

    bool Dead() const { return eof.load(std::memory_order_acquire); }

    std::string BootId()
    {
        std::lock_guard<std::mutex> lk(m);
        return bootId;
    }

    size_t EventCount()
    {
        std::lock_guard<std::mutex> lk(m);
        return events.size();
    }

    void ReaderLoop(HANDLE pipe, bool isErr);
    void HandleSerialLine(const std::string& line);
    void OnErrLine(const std::string& line);
    // 1 = event, 0 = deadline, -1 = stream closed (EOF before any more events)
    int NextEvent(size_t& idx, uint64_t deadlineMs, LineEvent* out);
    bool Spawn();
    int Destroy(bool graceful);
};

int Pool::Impl::Instance::NextEvent(size_t& idx, uint64_t deadlineMs, LineEvent* out)
{
    std::unique_lock<std::mutex> lk(m);
    for (;;) {
        if (idx < events.size()) {
            *out = events[idx++];
            return 1;
        }
        if (eof.load(std::memory_order_acquire)) return -1;
        const uint64_t now = NowMs();
        if (now >= deadlineMs) return 0;
        cv.wait_for(lk, std::chrono::milliseconds(20));
    }
}

void Pool::Impl::Trace(uint32_t slot, const char* kind, const std::string& line)
{
    if (trace == nullptr) return;
    std::lock_guard<std::mutex> lk(traceMu);
    if (trace != nullptr) {
        std::fprintf(trace, "[slot %u] [%s] %s\n", slot, kind, line.c_str());
        std::fflush(trace);
    }
}

void Pool::Impl::Instance::OnErrLine(const std::string& line)
{
    if (!line.empty()) pool->Trace(slot, "stderr", line);
    std::lock_guard<std::mutex> lk(m);
    errTail.push_back(line);
    if (errTail.size() > 48) errTail.pop_front();
}

void Pool::Impl::Instance::HandleSerialLine(const std::string& line)
{
    if (line.empty()) return;
    pool->Trace(slot, "serial", line);
    if (line.rfind("STANDBY_", 0) != 0) {
        std::lock_guard<std::mutex> lk(m);
        serialTail.push_back(line);
        if (serialTail.size() > 48) serialTail.pop_front();
        return;
    }
    std::string head;
    std::map<std::string, std::string> fields;
    if (!SplitTokens(line, &head, &fields)) return;
    LineEvent ev;
    ev.head = head;
    ev.fields = std::move(fields);
    if (head == "STANDBY_READY") ev.kind = EventKind::Ready;
    else if (head == "STANDBY_ACCEPT") ev.kind = EventKind::Accept;
    else if (head == "STANDBY_OUT") ev.kind = EventKind::Out;
    else if (head == "STANDBY_RESULT") ev.kind = EventKind::Result;
    else if (head == "STANDBY_BYE") ev.kind = EventKind::Bye;
    else if (head == "STANDBY_ERROR") ev.kind = EventKind::Error;
    else if (head == "STANDBY_CLOSED") ev.kind = EventKind::Closed;
    else return;
    {
        std::lock_guard<std::mutex> lk(m);
        if (ev.kind == EventKind::Ready) {
            const std::string boot = Field(ev.fields, "boot");
            if (!boot.empty()) bootId = boot;
            if (state.load() == (int)InstState::Starting) {
                state.store((int)InstState::Ready);
                readyAtMs.store(NowMs());
            }
        }
        events.push_back(std::move(ev));
    }
    cv.notify_all();
    pool->cv.notify_all();
}

void Pool::Impl::Instance::ReaderLoop(HANDLE pipe, bool isErr)
{
    char buf[4096];
    std::string pending;
    for (;;) {
        DWORD got = 0;
        const BOOL ok = ReadFile(pipe, buf, sizeof buf, &got, nullptr);
        if (!ok || got == 0) break;
        pending.append(buf, got);
        size_t pos;
        while ((pos = pending.find('\n')) != std::string::npos) {
            std::string line = pending.substr(0, pos);
            pending.erase(0, pos + 1);
            StripCr(line);
            if (isErr) OnErrLine(line);
            else HandleSerialLine(line);
        }
        if (pending.size() > (1u << 16)) pending.clear();
    }
    if (!pending.empty()) {
        StripCr(pending);
        if (isErr) OnErrLine(pending);
        else HandleSerialLine(pending);
    }
    if (!isErr) {
        eof.store(true, std::memory_order_release);
        cv.notify_all();
    }
    pool->cv.notify_all();
}

bool Pool::Impl::Instance::Spawn()
{
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE inRead = nullptr;
    HANDLE outWrite = nullptr;
    HANDLE errWrite = nullptr;
    auto cleanupEarly = [&]() {
        if (inRead) CloseHandle(inRead);
        if (outWrite) CloseHandle(outWrite);
        if (errWrite) CloseHandle(errWrite);
    };
    if (!CreatePipe(&inRead, &inWrite, &sa, 0)) {
        lastError = "pipe_in_" + std::to_string(GetLastError());
        return false;
    }
    if (!CreatePipe(&outRead, &outWrite, &sa, 0)) {
        lastError = "pipe_out_" + std::to_string(GetLastError());
        cleanupEarly();
        CloseHandle(inWrite);
        inWrite = nullptr;
        return false;
    }
    if (!CreatePipe(&errRead, &errWrite, &sa, 0)) {
        lastError = "pipe_err_" + std::to_string(GetLastError());
        cleanupEarly();
        CloseHandle(inWrite);
        inWrite = nullptr;
        CloseHandle(outRead);
        outRead = nullptr;
        return false;
    }
    // Host-side ends must not leak into any child.
    SetHandleInformation(inWrite, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(outRead, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(errRead, HANDLE_FLAG_INHERIT, 0);

    job = CreateJobObjectW(nullptr, nullptr);
    if (job == nullptr) {
        lastError = "job_" + std::to_string(GetLastError());
        cleanupEarly();
        CloseHandle(inWrite);
        inWrite = nullptr;
        CloseHandle(outRead);
        outRead = nullptr;
        CloseHandle(errRead);
        errRead = nullptr;
        return false;
    }
    {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION li{};
        li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_JOB_MEMORY;
        li.JobMemoryLimit = (SIZE_T)(uint64_t)(cfg->memoryMiB + 256) * 1024ull * 1024ull;
        if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof li)) {
            li = JOBOBJECT_EXTENDED_LIMIT_INFORMATION{};
            li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof li);
        }
    }

    const uint64_t backstopMs = (uint64_t)cfg->bootTimeoutMs + cfg->standbyTtlMs +
                                cfg->maxTaskTimeoutMs + 15000ull;
    std::wstring cmd = QuoteArg(cfg->vmm.wstring()) + L" --kernel " + QuoteArg(cfg->kernel.wstring()) +
                       L" --initrd " + QuoteArg(cfg->initrd.wstring()) +
                       L" --memory-mib " + std::to_wstring(cfg->memoryMiB) +
                       L" --cpus " + std::to_wstring(cfg->cpus) +
                       L" --timeout-ms " + std::to_wstring(backstopMs) +
                       L" --debug 1 --cmdline \"console=ttyS0 quiet nokaslr panic=1 rdinit=/init\"";
    std::vector<wchar_t> cmdBuf(cmd.begin(), cmd.end());
    cmdBuf.push_back(L'\0');

    const std::string env = BuildMinimalEnv();

    STARTUPINFOEXW si{};
    si.StartupInfo.cb = sizeof(STARTUPINFOEXW);
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = inRead;
    si.StartupInfo.hStdOutput = outWrite;
    si.StartupInfo.hStdError = errWrite;
    HANDLE inherit[3] = {inRead, outWrite, errWrite};
    SIZE_T attrSize = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &attrSize);
    std::vector<unsigned char> attrBuf(attrSize);
    LPPROC_THREAD_ATTRIBUTE_LIST attrs =
        reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attrBuf.data());
    const bool attrsInited = InitializeProcThreadAttributeList(attrs, 1, 0, &attrSize) != FALSE;
    bool attrsReady = false;
    if (attrsInited) {
        attrsReady = UpdateProcThreadAttribute(attrs, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherit,
                                               sizeof inherit, nullptr, nullptr) != FALSE;
        if (attrsReady) si.lpAttributeList = attrs;
    }
    if (!attrsReady) {
        lastError = "attr_" + std::to_string(GetLastError());
        if (attrsInited) DeleteProcThreadAttributeList(attrs);
        CloseHandle(job);
        job = nullptr;
        cleanupEarly();
        CloseHandle(inWrite);
        inWrite = nullptr;
        CloseHandle(outRead);
        outRead = nullptr;
        CloseHandle(errRead);
        errRead = nullptr;
        return false;
    }

    PROCESS_INFORMATION pi{};
    const BOOL created = CreateProcessW(
        cfg->vmm.wstring().c_str(), cmdBuf.data(), nullptr, nullptr, TRUE,
        EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW | CREATE_SUSPENDED |
            CREATE_UNICODE_ENVIRONMENT,
        const_cast<char*>(env.data()), nullptr, &si.StartupInfo, &pi);
    DeleteProcThreadAttributeList(attrs);

    // Parent never keeps the child ends.
    CloseHandle(inRead);
    CloseHandle(outWrite);
    CloseHandle(errWrite);

    if (!created) {
        lastError = "create_process_" + std::to_string(GetLastError());
        CloseHandle(job);
        job = nullptr;
        CloseHandle(inWrite);
        inWrite = nullptr;
        CloseHandle(outRead);
        outRead = nullptr;
        CloseHandle(errRead);
        errRead = nullptr;
        return false;
    }
    if (!AssignProcessToJobObject(job, pi.hProcess)) {
        lastError = "assign_job_" + std::to_string(GetLastError());
        TerminateProcess(pi.hProcess, 1);
        WaitForSingleObject(pi.hProcess, 2000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        CloseHandle(job);
        job = nullptr;
        CloseHandle(inWrite);
        inWrite = nullptr;
        CloseHandle(outRead);
        outRead = nullptr;
        CloseHandle(errRead);
        errRead = nullptr;
        return false;
    }
    process = pi.hProcess;
    thread = pi.hThread;
    pid = pi.dwProcessId;

    outThread = std::thread([this] { ReaderLoop(outRead, false); });
    errThread = std::thread([this] { ReaderLoop(errRead, true); });
    if (ResumeThread(thread) == (DWORD)-1) {
        lastError = "resume_" + std::to_string(GetLastError());
        Destroy(false);
        return false;
    }
    return true;
}

int Pool::Impl::Instance::Destroy(bool graceful)
{
    if (inWrite != nullptr) {
        CloseHandle(inWrite);
        inWrite = nullptr;
    }
    DWORD code = 0xFFFFFFFFu;
    if (process != nullptr) {
        const DWORD waitMs = graceful ? 5000u : 1500u;
        if (WaitForSingleObject(process, waitMs) == WAIT_TIMEOUT) {
            TerminateProcess(process, 0xDEADu);
            WaitForSingleObject(process, 2000);
        }
        GetExitCodeProcess(process, &code);
    }
    if (outThread.joinable()) outThread.join();
    if (errThread.joinable()) errThread.join();
    if (outRead != nullptr) {
        CloseHandle(outRead);
        outRead = nullptr;
    }
    if (errRead != nullptr) {
        CloseHandle(errRead);
        errRead = nullptr;
    }
    if (process != nullptr) {
        CloseHandle(process);
        process = nullptr;
    }
    if (thread != nullptr) {
        CloseHandle(thread);
        thread = nullptr;
    }
    if (job != nullptr) {
        CloseHandle(job);
        job = nullptr;
    }
    return (int)code;
}

// ---------------------------------------------------------------------------
// Pool
// ---------------------------------------------------------------------------

bool Pool::Impl::Start(std::string* detail)
{
    whp = ProbeWhp(cfg.winhvLibrary);
    if (!whp.available) {
        if (detail) *detail = whp.detail;
        return false;
    }
    auto isFile = [](const std::filesystem::path& p) {
        std::error_code ec;
        return std::filesystem::is_regular_file(p, ec);
    };
    if (!isFile(cfg.vmm)) {
        assetDetail = "vmm";
        assetsOk = false;
        if (detail) *detail = "asset_missing_vmm";
        return false;
    }
    if (!isFile(cfg.kernel)) {
        assetDetail = "kernel";
        assetsOk = false;
        if (detail) *detail = "asset_missing_kernel";
        return false;
    }
    if (!isFile(cfg.initrd)) {
        assetDetail = "initrd";
        assetsOk = false;
        if (detail) *detail = "asset_missing_initrd";
        return false;
    }
    assetsOk = true;
    if (!cfg.tracePath.empty()) {
        trace = _wfopen(cfg.tracePath.c_str(), L"wb");
    }
    manager = std::thread([this] { ManagerLoop(); });
    if (detail) *detail = "ok";
    return true;
}

void Pool::Impl::Stop()
{
    {
        std::lock_guard<std::mutex> lk(mu);
        stopping.store(true);
        cv.notify_all();
    }
    if (manager.joinable()) manager.join();
    std::vector<std::shared_ptr<Instance>> remaining;
    {
        std::lock_guard<std::mutex> lk(mu);
        remaining.swap(instances);
    }
    for (auto& p : remaining) {
        if (!p) continue;
        int expected = p->state.load();
        if (expected != (int)InstState::Leased) {
            p->state.compare_exchange_strong(expected, (int)InstState::Stopping);
        }
        p->Destroy(false);
        consumed.fetch_add(1);
    }
    {
        std::lock_guard<std::mutex> lk(traceMu);
        if (trace != nullptr) {
            std::fclose(trace);
            trace = nullptr;
        }
    }
}

void Pool::Impl::ManagerLoop()
{
    for (;;) {
        std::shared_ptr<Instance> doomed;
        bool needSpawn = false;
        uint32_t slot = 0;
        {
            std::unique_lock<std::mutex> lk(mu);
            if (stopping.load()) break;
            const uint64_t now = NowMs();
            for (auto it = instances.begin(); it != instances.end(); ++it) {
                auto& p = *it;
                if (!p) continue;
                const int st = p->state.load();
                if (st == (int)InstState::Leased) continue;
                bool dead = p->Dead();
                bool expired = false;
                if (st == (int)InstState::Ready) {
                    const uint64_t readyAt = p->readyAtMs.load();
                    expired = readyAt != 0 && now - readyAt > cfg.standbyTtlMs;
                }
                if (!dead && !expired) continue;
                int expected = st;
                if (p->state.compare_exchange_strong(expected, (int)InstState::Stopping)) {
                    doomed = p;
                    instances.erase(it);
                    break;
                }
            }
            if (!doomed && instances.size() + pendingSpawns < (size_t)cfg.poolSize) {
                ++pendingSpawns;
                needSpawn = true;
                slot = nextSlot++;
            }
        }
        if (doomed) {
            const bool neverReady = doomed->BootId().empty();
            doomed->Destroy(false);
            consumed.fetch_add(1);
            if (neverReady) {
                // A boot failure must not spin: back off briefly before the next spawn.
                std::unique_lock<std::mutex> lk(mu);
                cv.wait_for(lk, std::chrono::milliseconds(500));
            } else {
                std::lock_guard<std::mutex> lk(mu);
                cv.notify_all();
            }
            continue;
        }
        if (needSpawn) {
            auto inst = std::make_shared<Instance>(this, &cfg, slot);
            const bool ok = inst->Spawn();
            bool inserted = false;
            {
                std::lock_guard<std::mutex> lk(mu);
                --pendingSpawns;
                if (ok && !stopping.load()) {
                    instances.push_back(inst);
                    inserted = true;
                }
            }
            if (!inserted) {
                if (ok) {
                    inst->Destroy(false);
                    consumed.fetch_add(1);
                }
            }
            {
                std::lock_guard<std::mutex> lk(mu);
                cv.notify_all();
            }
            continue;
        }
        std::unique_lock<std::mutex> lk(mu);
        cv.wait_for(lk, std::chrono::milliseconds(25));
    }
}

int Pool::Impl::FinishInstance(const std::shared_ptr<Instance>& inst, bool graceful)
{
    {
        std::lock_guard<std::mutex> lk(mu);
        auto it = std::find(instances.begin(), instances.end(), inst);
        if (it != instances.end()) instances.erase(it);
        cv.notify_all();
    }
    // One-shot: the instance is always destroyed, never returned to the pool.
    const int exitCode = inst->Destroy(graceful);
    consumed.fetch_add(1);
    {
        std::lock_guard<std::mutex> lk(mu);
        cv.notify_all();
    }
    return exitCode;
}

LeaseResult Pool::Impl::Borrow(const LeaseRequest& req)
{
    LeaseResult res;
    if (!whp.available) {
        res.error = "whp_unavailable";
        res.detail = SanitizeToken(whp.detail);
        return res;
    }
    if (!assetsOk) {
        res.error = "asset_missing";
        res.detail = SanitizeToken(assetDetail);
        return res;
    }
    if (stopping.load()) {
        res.error = "shutting_down";
        res.detail = "-";
        return res;
    }
    const std::string mode = req.mode;
    if (mode != "shell" && mode != "argv") {
        res.error = "bad_request";
        res.detail = "mode";
        return res;
    }
    std::string payload;
    if (!Base64Decode(req.payloadB64, &payload)) {
        res.error = "bad_request";
        res.detail = "base64";
        return res;
    }
    std::string why;
    if (!ValidatePayload(mode, payload, &why)) {
        res.error = "bad_request";
        res.detail = why;
        return res;
    }
    uint32_t timeoutMs = req.timeoutMs != 0 ? req.timeoutMs : cfg.taskTimeoutMs;
    if (timeoutMs < 1 || timeoutMs > cfg.maxTaskTimeoutMs || timeoutMs > kGuestMaxTimeoutMs) {
        res.error = "bad_request";
        res.detail = "timeout";
        return res;
    }

    unsigned char raw[32];
    if (BCryptGenRandom(nullptr, raw, (ULONG)sizeof raw, BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) {
        res.error = "no_random";
        res.detail = "-";
        return res;
    }
    auto hex = [](const unsigned char* p, size_t n) {
        static const char d[] = "0123456789abcdef";
        std::string s;
        for (size_t i = 0; i < n; ++i) {
            s.push_back(d[p[i] >> 4]);
            s.push_back(d[p[i] & 15]);
        }
        return s;
    };
    res.leaseId = hex(raw, 16);
    res.nonce = hex(raw + 16, 16);

    const std::string leaseLine = "STANDBY_LEASE id=" + res.leaseId + " nonce=" + res.nonce +
                                  " mode=" + mode +
                                  (mode == "shell" ? " cmd=" : " argv=") + req.payloadB64 +
                                  " timeout=" + std::to_string(timeoutMs);
    if (leaseLine.size() + 1 > kMaxLeaseLineBytes) {
        res.error = "bad_request";
        res.detail = "too_long";
        return res;
    }

    // Wait for a warm instance (never a host-executed fallback).
    std::shared_ptr<Instance> inst;
    const uint64_t pickDeadline = NowMs() + cfg.waitTimeoutMs;
    {
        std::unique_lock<std::mutex> lk(mu);
        for (;;) {
            if (stopping.load()) {
                res.error = "shutting_down";
                res.detail = "-";
                return res;
            }
            for (auto& p : instances) {
                if (p && p->state.load() == (int)InstState::Ready && !p->Dead()) {
                    inst = p;
                    break;
                }
            }
            if (inst) break;
            const uint64_t now = NowMs();
            if (now >= pickDeadline) break;
            cv.wait_for(lk, std::chrono::milliseconds(20));
        }
    }
    if (!inst) {
        res.error = "no_ready";
        res.detail = "timeout";
        return res;
    }

    int expected = (int)InstState::Ready;
    if (!inst->state.compare_exchange_strong(expected, (int)InstState::Leased)) {
        res.error = "no_ready";
        res.detail = "raced";
        return res;
    }
    res.bootId = inst->BootId();
    res.vmmPid = inst->pid;
    res.readyAgeMs = NowMs() - inst->readyAtMs.load();
    inst->leasesServed.fetch_add(1);
    const size_t baseIdx = inst->EventCount();

    auto failLease = [&](const char* code, const std::string& detail) -> LeaseResult {
        res.error = code;
        res.detail = SanitizeToken(detail);
        failed.fetch_add(1);
        FinishInstance(inst, false);
        return res;
    };

    const uint64_t t0 = NowMs();
    if (!WriteAll(inst->inWrite, (leaseLine + "\n").data(), leaseLine.size() + 1)) {
        return failLease("write_failed", "stdin");
    }

    // 1. identity handshake: STANDBY_ACCEPT must echo lease id, nonce and boot id.
    size_t idx = baseIdx;
    LineEvent ev;
    bool accepted = false;
    const uint64_t acceptDeadline = NowMs() + 5000;
    while (!accepted) {
        const int r = inst->NextEvent(idx, acceptDeadline, &ev);
        if (r == 0) return failLease("accept_timeout", "guest");
        if (r < 0) return failLease("instance_lost", "eof_before_accept");
        if (ev.kind == EventKind::Error) return failLease("guest_error", Field(ev.fields, "reason", "-"));
        if (ev.kind == EventKind::Accept) {
            if (Field(ev.fields, "id") != res.leaseId || Field(ev.fields, "nonce") != res.nonce) {
                return failLease("bad_result", "accept_mismatch");
            }
            if (Field(ev.fields, "boot") != res.bootId) {
                return failLease("bad_result", "accept_boot");
            }
            accepted = true;
        }
    }

    // 2. output chunks + result line.
    std::map<uint32_t, std::string> chunks;
    uint32_t chunkTotal = 0;
    bool gotResult = false;
    std::map<std::string, std::string> rf;
    const uint64_t resultDeadline = t0 + (uint64_t)timeoutMs + 8000;
    while (!gotResult) {
        const int r = inst->NextEvent(idx, resultDeadline, &ev);
        if (r == 0) return failLease("task_timeout", "host");
        if (r < 0) return failLease("instance_lost", "eof_before_result");
        if (ev.kind == EventKind::Error) return failLease("guest_error", Field(ev.fields, "reason", "-"));
        if (ev.kind == EventKind::Bye) return failLease("bad_result", "bye_before_result");
        if (ev.kind == EventKind::Out) {
            if (Field(ev.fields, "id") != res.leaseId) return failLease("bad_result", "out_id");
            uint64_t i = 0, n = 0;
            if (!ParseU64(Field(ev.fields, "i"), &i) || !ParseU64(Field(ev.fields, "n"), &n) ||
                i < 1 || n < 1 || i > n || n > 1024) {
                return failLease("bad_result", "out_index");
            }
            if (chunkTotal == 0) chunkTotal = (uint32_t)n;
            else if (chunkTotal != (uint32_t)n) return failLease("bad_result", "out_count");
            if (!chunks.emplace((uint32_t)i, Field(ev.fields, "d")).second) {
                return failLease("bad_result", "out_duplicate");
            }
            continue;
        }
        if (ev.kind == EventKind::Result) {
            if (Field(ev.fields, "id") != res.leaseId) return failLease("bad_result", "result_id");
            rf = ev.fields;
            gotResult = true;
        }
    }

    // 3. graceful termination marker.
    bool gotBye = false;
    const uint64_t byeDeadline = NowMs() + 5000;
    while (!gotBye) {
        const int r = inst->NextEvent(idx, byeDeadline, &ev);
        if (r == 0) return failLease("bad_result", "no_bye");
        if (r < 0) return failLease("bad_result", "eof_no_bye");
        if (ev.kind == EventKind::Error) return failLease("guest_error", Field(ev.fields, "reason", "-"));
        if (ev.kind == EventKind::Bye) {
            if (Field(ev.fields, "id") != res.leaseId) return failLease("bad_result", "bye_id");
            gotBye = true;
        }
    }

    // 4. validate the result fields and reassemble the output chunks.
    uint64_t exitCode = 0, bytes = 0, lines = 0, kept = 0, taskMs = 0, declaredChunks = 0;
    if (!ParseU64(Field(rf, "exit"), &exitCode) || exitCode > 255) return failLease("bad_result", "exit");
    if (!ParseU64(Field(rf, "bytes"), &bytes)) return failLease("bad_result", "bytes");
    if (!ParseU64(Field(rf, "lines"), &lines)) return failLease("bad_result", "lines");
    if (!ParseU64(Field(rf, "chunks"), &declaredChunks)) return failLease("bad_result", "chunks");
    if (!ParseU64(Field(rf, "kept"), &kept) || kept > kMaxOutputBytes) return failLease("bad_result", "kept");
    if (!ParseU64(Field(rf, "ms"), &taskMs)) return failLease("bad_result", "ms");
    const bool truncated = Field(rf, "truncated") == "1";
    const bool timedOut = Field(rf, "timeout") == "1";
    if ((Field(rf, "truncated") != "0" && Field(rf, "truncated") != "1") ||
        (Field(rf, "timeout") != "0" && Field(rf, "timeout") != "1")) {
        return failLease("bad_result", "flags");
    }
    if (declaredChunks != chunks.size()) return failLease("bad_result", "chunk_count");
    std::string output;
    output.reserve((size_t)kept);
    for (uint32_t c = 1; c <= (uint32_t)declaredChunks; ++c) {
        auto it = chunks.find(c);
        if (it == chunks.end()) return failLease("bad_result", "chunk_missing");
        std::string part;
        if (!Base64Decode(it->second, &part)) return failLease("bad_result", "chunk_b64");
        output += part;
        if (output.size() > kMaxOutputBytes) return failLease("bad_result", "output_size");
    }
    if (output.size() != (size_t)kept) return failLease("bad_result", "kept_mismatch");
    if (!truncated && bytes != kept) return failLease("bad_result", "bytes_mismatch");
    if (truncated && bytes <= kept) return failLease("bad_result", "bytes_mismatch");

    const int vmmExit = FinishInstance(inst, true);
    res.vmmExit = vmmExit;
    res.leaseMs = NowMs() - t0;
    res.exitCode = (int)exitCode;
    res.totalBytes = bytes;
    res.lines = lines;
    res.truncated = truncated;
    res.timedOut = timedOut;
    res.taskMs = taskMs;
    res.output = std::move(output);
    res.ok = true;
    leases.fetch_add(1);
    return res;
}

bool Pool::Impl::WaitReady(uint32_t timeoutMs, std::string* detail)
{
    if (!whp.available) {
        if (detail) *detail = SanitizeToken(whp.detail);
        return false;
    }
    if (!assetsOk) {
        if (detail) *detail = SanitizeToken(assetDetail);
        return false;
    }
    const uint64_t deadline = NowMs() + timeoutMs;
    std::unique_lock<std::mutex> lk(mu);
    for (;;) {
        if (stopping.load()) {
            if (detail) *detail = "shutting_down";
            return false;
        }
        uint32_t ready = 0;
        for (auto& p : instances) {
            if (p && p->state.load() == (int)InstState::Ready && !p->Dead()) ++ready;
        }
        if (ready >= cfg.poolSize) {
            if (detail) *detail = "-";
            return true;
        }
        const uint64_t now = NowMs();
        if (now >= deadline) {
            if (detail) *detail = "timeout";
            return false;
        }
        cv.wait_for(lk, std::chrono::milliseconds(20));
    }
}

std::string Pool::Impl::StatusLine()
{
    std::lock_guard<std::mutex> lk(mu);
    uint32_t ready = 0, starting = 0, leased = 0;
    std::string inst;
    for (auto& p : instances) {
        if (!p) continue;
        const int st = p->state.load();
        const char* name = st == (int)InstState::Ready ? "ready"
                           : st == (int)InstState::Starting ? "starting"
                           : st == (int)InstState::Leased ? "leased"
                                                          : "stopping";
        if (st == (int)InstState::Ready && !p->Dead()) ++ready;
        else if (st == (int)InstState::Starting) ++starting;
        else if (st == (int)InstState::Leased) ++leased;
        if (!inst.empty()) inst += ",";
        inst += std::to_string(p->pid) + ":" + name + ":" +
                std::to_string(p->leasesServed.load()) + ":" + p->BootId();
    }
    if (inst.empty()) inst = "-";
    DWORD handles = 0;
    GetProcessHandleCount(GetCurrentProcess(), &handles);
    std::string detail = "ok";
    if (!whp.available) detail = SanitizeToken(whp.detail);
    else if (!assetsOk) detail = SanitizeToken("asset_missing_" + assetDetail);
    return "STATUS ok=1 proto=" + std::to_string(kProto) +
           " whp=" + (whp.available ? "1" : "0") + " detail=" + detail +
           " pool=" + std::to_string(cfg.poolSize) +
           " memoryMiB=" + std::to_string(cfg.memoryMiB) +
           " cpus=" + std::to_string(cfg.cpus) +
           " ready=" + std::to_string(ready) +
           " starting=" + std::to_string(starting) +
           " leased=" + std::to_string(leased) +
           " consumed=" + std::to_string(consumed.load()) +
           " leases=" + std::to_string(leases.load()) +
           " failed=" + std::to_string(failed.load()) +
           " maxPool=" + std::to_string(kMaxPoolSize) +
           " maxMemoryMiB=" + std::to_string(kMaxMemoryMiB) +
           " handles=" + std::to_string(handles) +
           " instances=" + inst;
}

std::string Pool::Impl::SummaryFields()
{
    DWORD handles = 0;
    GetProcessHandleCount(GetCurrentProcess(), &handles);
    return "consumed=" + std::to_string(consumed.load()) +
           " leases=" + std::to_string(leases.load()) +
           " failed=" + std::to_string(failed.load()) +
           " handles=" + std::to_string(handles);
}

// ---------------------------------------------------------------------------
// Pool facade
// ---------------------------------------------------------------------------

Pool::Pool(Config cfg) : impl_(std::make_unique<Impl>(std::move(cfg))) {}
Pool::~Pool() = default;

bool Pool::Start(std::string* detail)
{
    return impl_->Start(detail);
}

void Pool::Stop()
{
    impl_->Stop();
}

LeaseResult Pool::Borrow(const LeaseRequest& req)
{
    return impl_->Borrow(req);
}

bool Pool::WaitReady(uint32_t timeoutMs, std::string* detail)
{
    return impl_->WaitReady(timeoutMs, detail);
}

std::string Pool::StatusLine()
{
    return impl_->StatusLine();
}

std::string Pool::SummaryFields()
{
    return impl_->SummaryFields();
}

bool Pool::WhpAvailable() const
{
    return impl_->whp.available;
}

std::string Pool::WhpDetail() const
{
    return impl_->whp.detail;
}

}  // namespace chrix::whp::standby
