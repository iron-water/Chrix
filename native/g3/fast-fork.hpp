// SPDX-License-Identifier: GPL-2.0-or-later
// Included by fast-boot.cpp. The only control protocol here is Machine API v1.
#pragma once
#include <sddl.h>
#include <winternl.h>
#include <set>
#include <string_view>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Data.Json.h>
#pragma comment(lib, "windowsapp.lib")

namespace fast_fork {
using winrt::Windows::Data::Json::JsonObject;
constexpr DWORD maxFrame = 262144; // sdk/dotnet/MachineWire.cs
struct Unavailable {};
struct Interrupted {};
static void require(bool ok) { if (!ok) throw Unavailable{}; }

// Workspace.Name. Leave all other command shapes, including tagged forks and
// private entries, to the managed command parser.
static bool valid_name(std::wstring_view name) {
    if (name.empty() || name.size() > 40 || name.front() < L'a' || name.front() > L'z') return false;
    if (name == L"con" || name == L"prn" || name == L"aux" || name == L"nul") return false;
    if (name.size() == 4 && (name.starts_with(L"com") || name.starts_with(L"lpt")) &&
        name.back() >= L'1' && name.back() <= L'9') return false;
    for (wchar_t c : name)
        if (!(c >= L'a' && c <= L'z') && !(c >= L'0' && c <= L'9') && c != L'-') return false;
    return true;
}

static bool blank(const std::wstring &s) {
    return s.find_first_not_of(L" \t\r\n\v\f\x85\xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000") == std::wstring::npos;
}

// DaemonServer.HomeKey: SHA256(UTF8(absolute.TrimEnd('\\','/').ToUpperInvariant()))[:16].
// Device/8.3 paths can receive additional .NET normalization; defer them to C#.
static std::wstring home_key(const std::wstring &home) {
    require(home.find(L'~') == std::wstring::npos && !home.starts_with(L"\\\\?\\") && !home.starts_with(L"\\\\.\\"));
    const DWORD needed = GetFullPathNameW(home.c_str(), 0, nullptr, nullptr);
    require(needed != 0 && needed <= 32768);
    std::wstring path(needed, L'\0');
    DWORD n = GetFullPathNameW(home.c_str(), needed, path.data(), nullptr);
    require(n && n < needed);
    while (n && (path[n - 1] == L'\\' || path[n - 1] == L'/')) --n;
    require(n != 0);
    std::wstring upper(n, L'\0');
    const int len = static_cast<int>(n);
    require(LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_UPPERCASE, path.data(), len, upper.data(), len,
                          nullptr, nullptr, 0) == len);
    const auto utf8 = wide_to_utf8(upper);
    std::string hex;
    require(!utf8.empty() && hash_view_sha256(reinterpret_cast<const BYTE *>(utf8.data()), utf8.size(), hex));
    return std::wstring(hex.begin(), hex.begin() + 16);
}

static std::wstring pipe_name() {
    std::wstring value;
    if (get_env(L"CHRIX_PIPE", value) && !blank(value)) {
        require(value.size() <= 240 && _wcsicmp(value.c_str(), L"anonymous") != 0);
        for (wchar_t c : value)
            require(c >= 0x20 && (c < 0x7f || c > 0x9f) && c != L':' && c != L'/' && c != L'\\');
        return value;
    }
    HandleCloser token;
    alignas(TOKEN_USER) BYTE storage[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE]{};
    DWORD got = 0;
    LPWSTR raw = nullptr;
    require(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token.v) &&
            GetTokenInformation(token.v, TokenUser, storage, sizeof(storage), &got) &&
            ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER *>(storage)->User.Sid, &raw));
    std::unique_ptr<wchar_t, decltype(&LocalFree)> sid(raw, LocalFree);
    std::wstring name = std::wstring(L"chrix-") + sid.get();
    if (get_env(L"CHRIX_HOME", value) && !blank(value)) name += L"-" + home_key(value);
    return name;
}

static std::wstring image(HANDLE process, DWORD flags) {
    DWORD length = 32768;
    std::wstring path(length, L'\0');
    require(QueryFullProcessImageNameW(process, flags, path.data(), &length) && length);
    path.resize(length);
    return path;
}

// initialize advertises a protocol major, not an installation build ID. Only
// use the native shortcut for our own installed launcher and unchanged payload.
static bool same_daemon(HANDLE server) {
    const auto self = image(GetCurrentProcess(), PROCESS_NAME_NATIVE);
    if (image(server, PROCESS_NAME_NATIVE) != self || self.size() < 10 ||
        _wcsicmp(self.c_str() + self.size() - 10, L"\\chrix.exe") != 0) return false;
    FILETIME started{}, exited{}, kernel{}, user{};
    if (!GetProcessTimes(server, &started, &exited, &kernel, &user)) return false;
    auto exe = image(GetCurrentProcess(), 0);
    auto dll = exe.substr(0, exe.size() - 3) + L"dll";
    for (const auto *path : {exe.c_str(), dll.c_str()}) {
        // A replaced file can carry the old build timestamp. Include the file
        // system's change time as well, and do not follow a redirected bundle.
        HandleCloser file(CreateFileW(path, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                      nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        FILE_BASIC_INFO attrs{};
        const auto created = (static_cast<LONGLONG>(started.dwHighDateTime) << 32) | started.dwLowDateTime;
        if (file.v == INVALID_HANDLE_VALUE || !GetFileInformationByHandleEx(file.v, FileBasicInfo, &attrs, sizeof(attrs)) ||
            (attrs.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
            attrs.CreationTime.QuadPart > created || attrs.LastWriteTime.QuadPart > created || attrs.ChangeTime.QuadPart > created) return false;
    }
    // Verify the actual server role, including the quoted daemon verb used by Client.Launch.
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return false;
    auto query = reinterpret_cast<decltype(&NtQueryInformationProcess)>(
        reinterpret_cast<void *>(GetProcAddress(ntdll, "NtQueryInformationProcess")));
    constexpr ULONG size = 65536 + sizeof(UNICODE_STRING);
    std::vector<BYTE> buffer(size);
    ULONG used = 0;
    if (!query || query(server, static_cast<PROCESSINFOCLASS>(60), buffer.data(), size, &used) != 0 ||
        used < sizeof(UNICODE_STRING) || used > size) return false;
    const auto *cmd = reinterpret_cast<const UNICODE_STRING *>(buffer.data());
    const auto offset = reinterpret_cast<uintptr_t>(cmd->Buffer) - reinterpret_cast<uintptr_t>(buffer.data());
    if (!cmd->Length || cmd->Length % 2 || offset < sizeof(*cmd) || offset > used || cmd->Length > used - offset) return false;
    std::wstring_view args(cmd->Buffer, cmd->Length / sizeof(wchar_t));
    const bool quoted = args.front() == L'"';
    const auto end = quoted ? args.find(L'"', 1) : args.find_first_of(L" \t");
    if (end == args.npos) return false;
    args.remove_prefix(end + (quoted ? 1 : 0));
    if (args.empty() || (args.front() != L' ' && args.front() != L'\t')) return false;
    const auto start = args.find_first_not_of(L" \t");
    if (start == args.npos) return false;
    args.remove_prefix(start);
    const auto verb = args.substr(0, args.find_first_of(L" \t"));
    return verb == L"daemon" || verb == L"\"daemon\"";
}

static HANDLE cancel_event() {
    static HandleCloser event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    return event.v;
}
static BOOL WINAPI on_break(DWORD kind) {
    if (kind != CTRL_C_EVENT && kind != CTRL_BREAK_EVENT) return FALSE;
    return SetEvent(cancel_event());
}
struct Handler {
    Handler() { require(cancel_event() && SetConsoleCtrlHandler(on_break, TRUE)); }
    ~Handler() { SetConsoleCtrlHandler(on_break, FALSE); }
};
struct Apartment {
    Apartment() { winrt::init_apartment(); }
    ~Apartment() { winrt::uninit_apartment(); }
};

// At most one outstanding operation per channel. Always reap it before the
// buffer, event or OVERLAPPED storage can go away (including a preflight miss).
struct Channel {
    HandleCloser pipe, event{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    OVERLAPPED op{};
    std::string bytes;
    bool pending = false;
    ~Channel() {
        if (pending) {
            CancelIoEx(pipe.v, &op);
            DWORD ignored = 0;
            GetOverlappedResult(pipe.v, &op, &ignored, TRUE);
        }
    }
    void connect(const std::wstring &name, HandleCloser &server, DWORD expected = 0) {
        const std::wstring path = L"\\\\.\\pipe\\" + name;
        pipe.v = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
        require(pipe.v != INVALID_HANDLE_VALUE && event.v && trusted_pool_server(pipe.v, true, server));
        require(expected ? GetProcessId(server.v) == expected : same_daemon(server.v));
    }
    void start(DWORD offset, bool write = false) {
        require(!pending && offset < bytes.size() && ResetEvent(event.v));
        op = {};
        op.hEvent = event.v;
        DWORD n = static_cast<DWORD>(bytes.size()) - offset;
        BOOL ok = write ? WriteFile(pipe.v, bytes.data() + offset, n, nullptr, &op)
                        : ReadFile(pipe.v, bytes.data() + offset, n, nullptr, &op);
        if (!ok) {
            DWORD error = GetLastError();
            if (!write && (error == ERROR_BROKEN_PIPE || error == ERROR_HANDLE_EOF)) return;
            require(error == ERROR_IO_PENDING);
        }
        pending = true;
    }
    DWORD finish() {
        DWORD count = 0;
        BOOL ok = GetOverlappedResult(pipe.v, &op, &count, FALSE);
        DWORD error = ok ? ERROR_SUCCESS : GetLastError();
        require(error != ERROR_IO_INCOMPLETE); // keep pending set until cancellation if the event was spurious
        pending = false;
        if (error == ERROR_BROKEN_PIPE || error == ERROR_HANDLE_EOF) return 0;
        require(ok != FALSE);
        return count;
    }
};

static DWORD wait_io(HANDLE *events, DWORD count, ULONGLONG deadline) {
    const auto now = GetTickCount64();
    require(now < deadline);
    const DWORD index = WaitForMultipleObjects(count, events, FALSE, static_cast<DWORD>(deadline - now));
    if (index == WAIT_OBJECT_0) throw Interrupted{};
    require(index < count);
    return index;
}

static JsonObject parse_reply(const std::string &bytes, unsigned id) {
    const int size = static_cast<int>(bytes.size());
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, bytes.data(), size, nullptr, 0);
    require(n > 0);
    std::wstring text(static_cast<size_t>(n), L'\0');
    require(MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, bytes.data(), size, text.data(), n) == n);
    auto reply = JsonObject::Parse(text);
    require(reply.GetNamedString(L"jsonrpc") == L"2.0" && reply.GetNamedNumber(L"id") == id &&
            !reply.HasKey(L"method") && reply.HasKey(L"result") != reply.HasKey(L"error"));
    return reply;
}

// Each request has exactly one numeric id on this fresh, unsubscribed control
// connection. Drain both raw streams concurrently with the final control reply.
struct Client {
    Channel control, out, err;
    HandleCloser daemon;
    ULONGLONG deadline = GetTickCount64() + 12000;
    unsigned next = 0;

    JsonObject rpc(const char *method, const std::string &params, bool *committed = nullptr) {
        const unsigned id = ++next;
        auto &frame = control.bytes;
        frame.assign(4, '\0');
        frame += "{\"jsonrpc\":\"2.0\",\"id\":" + std::to_string(id) + ",\"method\":\"" + method + "\",\"params\":" + params + "}";
        require(frame.size() <= maxFrame + 4);
        const DWORD length = static_cast<DWORD>(frame.size() - 4);
        memcpy(frame.data(), &length, 4);
        require(WaitForSingleObject(daemon.v, 0) == WAIT_TIMEOUT);
        if (WaitForSingleObject(cancel_event(), 0) == WAIT_OBJECT_0) throw Interrupted{};
        if (committed) {
            deadline = GetTickCount64() + 17 * 60 * 1000; // Compatibility.Handle allows 16 minutes.
            out.bytes.resize(32768); err.bytes.resize(32768);
            out.start(0); err.start(0);
            require(out.pending && err.pending);
            *committed = true; // even a partial write forbids a managed retry
        }
        for (DWORD offset = 0; offset < frame.size();) {
            control.start(offset, true);
            HANDLE events[] = {cancel_event(), control.event.v};
            wait_io(events, 2, deadline);
            const DWORD sent = control.finish();
            require(sent != 0);
            offset += sent;
        }

        frame.resize(4);
        control.start(0);
        require(control.pending);
        bool header = true;
        DWORD offset = 0;
        JsonObject reply{nullptr};
        while (control.pending || out.pending || err.pending) {
            HANDLE events[4] = {cancel_event()};
            Channel *active[4]{};
            DWORD count = 1;
            for (Channel *channel : {&control, &out, &err}) if (channel->pending) {
                active[count] = channel;
                events[count++] = channel->event.v;
            }
            Channel *ready = active[wait_io(events, count, deadline)];
            const DWORD got = ready->finish();
            if (ready != &control) {
                if (got) {
                    HANDLE dest = GetStdHandle(ready == &out ? STD_OUTPUT_HANDLE : STD_ERROR_HANDLE);
                    if (dest && dest != INVALID_HANDLE_VALUE) require(write_all(dest, ready->bytes.data(), got));
                    ready->start(0);
                }
                continue;
            }
            require(got != 0);
            offset += got;
            if (offset == frame.size()) {
                if (!header) {
                    reply = parse_reply(frame, id);
                    if (reply.HasKey(L"error")) break; // an unclaimed ticket need not send EOF
                    continue;
                }
                DWORD size = 0;
                memcpy(&size, frame.data(), 4);
                require(size && size <= maxFrame);
                frame.resize(size);
                header = false;
                offset = 0;
            }
            control.start(offset);
            require(control.pending);
        }
        return reply;
    }

    void initialize() {
        auto hello = rpc("initialize", R"({"major":1})").GetNamedObject(L"result");
        require(hello.GetNamedNumber(L"major") == 1);
        const auto caps = hello.GetNamedArray(L"capabilities");
        std::set<std::wstring> found;
        const auto count = caps.Size();
        for (uint32_t i = 0; i < count; ++i) {
            auto cap = caps.GetStringAt(i);
            require(!cap.empty() && cap.size() <= 128 && found.emplace(cap.c_str(), cap.size()).second);
        }
        require(found.contains(L"cliCompat") && found.contains(L"liveFork") && found.contains(L"snapshots"));
    }

    std::string download(Channel &channel) {
        auto ticket = rpc("stream.open", R"({"direction":"download"})").GetNamedObject(L"result");
        const auto id = ticket.GetNamedString(L"streamId"), pipe = ticket.GetNamedString(L"pipeName");
        auto guid = [](std::wstring_view s) {
            return s.size() == 32 && s.find_first_not_of(L"0123456789abcdef") == std::wstring_view::npos;
        };
        constexpr std::wstring_view prefix = L"chrix-stream-";
        const std::wstring_view name(pipe.c_str(), pipe.size());
        require(guid({id.c_str(), id.size()}) && name.starts_with(prefix) && guid(name.substr(prefix.size())));
        HandleCloser peer;
        const DWORD pid = GetProcessId(daemon.v);
        require(pid != 0);
        channel.connect(std::wstring(name), peer, pid);
        return winrt::to_string(id);
    }
};
} // namespace fast_fork

bool chrix_try_fast_fork(const wchar_t *source, const wchar_t *target, int *outExitCode) noexcept {
    using namespace fast_fork;
    bool committed = false;
    try {
        if (!valid_name(source) || !valid_name(target) || env_equals(L"CHRIX_NO_FAST_FORK", L"1")) return false;
        Client client;
        client.control.connect(pipe_name(), client.daemon);
        Handler handler;
        Apartment apartment;
        client.initialize();
        const auto output = client.download(client.out);
        const auto error = client.download(client.err);
        require(output != error);
        const std::string args = "{\"argv\":[\"live\",\"fork\",\"" + wide_to_utf8(source) + "\",\"" + wide_to_utf8(target) +
            "\"],\"cwd\":\"/workspace\",\"stdout\":\"" + output + "\",\"stderr\":\"" + error + "\"}";
        auto reply = client.rpc("cli.invoke", args, &committed);
        if (reply.HasKey(L"error")) {
            const auto fault = reply.GetNamedObject(L"error");
            (void)fault.GetNamedNumber(L"code");
            const auto text = "chrix: " + winrt::to_string(fault.GetNamedString(L"message")) + "\r\n";
            write_all(GetStdHandle(STD_ERROR_HANDLE), text.data(), static_cast<DWORD>(text.size()));
            *outExitCode = 1;
        } else {
            const double exit = reply.GetNamedObject(L"result").GetNamedNumber(L"exit");
            require(exit >= 0 && exit <= 255 && static_cast<int>(exit) == exit);
            *outExitCode = static_cast<int>(exit);
        }
    } catch (const Interrupted &) {
        *outExitCode = 130;
    } catch (...) {
        if (!committed) return false;
        fputs("chrix: live fork response lost or invalid; operation not retried\n", stderr);
        *outExitCode = 1;
    }
    return true;
}
