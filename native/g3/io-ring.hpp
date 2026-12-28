// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once
#include <windows.h>
#include <ioringapi.h>
#include <bit>
#include <new>

// The broker owns one serial producer/consumer. Only stop() can race a batch.
// Resolve even the v1 APIs at runtime so the launcher still loads on Windows 10.
namespace chrix_io {
constexpr UINT32 limit = 64;
struct Request {
    HANDLE file;
    UINT64 offset;
    UINT32 length, bufferOffset, write;
};
static_assert(sizeof(Request) == 32);

template<class T> T resolve(const char* name) noexcept {
    return std::bit_cast<T>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"), name));
}
struct Ring {
    decltype(&CloseIoRing) close = resolve<decltype(close)>("CloseIoRing");
    decltype(&BuildIoRingReadFile) read = resolve<decltype(read)>("BuildIoRingReadFile");
    decltype(&BuildIoRingWriteFile) write = resolve<decltype(write)>("BuildIoRingWriteFile");
    decltype(&BuildIoRingCancelRequest) cancel = resolve<decltype(cancel)>("BuildIoRingCancelRequest");
    decltype(&SubmitIoRing) submit = resolve<decltype(submit)>("SubmitIoRing");
    decltype(&PopIoRingCompletion) pop = resolve<decltype(pop)>("PopIoRingCompletion");
    HIORING ring{};
    HANDLE ready{};
    volatile LONG stopping{};
    UINT_PTR base{};

    bool open() noexcept {
        auto query = resolve<decltype(&QueryIoRingCapabilities)>("QueryIoRingCapabilities");
        auto create = resolve<decltype(&CreateIoRing)>("CreateIoRing");
        auto supports = resolve<decltype(&IsIoRingOpSupported)>("IsIoRingOpSupported");
        auto notify = resolve<decltype(&SetIoRingCompletionEvent)>("SetIoRingCompletionEvent");
        IORING_CAPABILITIES caps{};
        if (!query || !create || !supports || !notify || !close || !read || !cancel || !submit || !pop ||
            query(&caps) != S_OK || caps.MaxVersion < IORING_VERSION_1 ||
            !(caps.FeatureFlags & IORING_FEATURE_SET_COMPLETION_EVENT) ||
            (caps.FeatureFlags & IORING_FEATURE_UM_EMULATION)) return false;
        const auto version = caps.MaxVersion >= IORING_VERSION_3 ? IORING_VERSION_3 : caps.MaxVersion;
        // The completion queue holds both the original requests and their cancellations.
        if (create(version, {}, limit, 2 * limit, &ring) != S_OK ||
            !supports(ring, IORING_OP_READ) || !supports(ring, IORING_OP_CANCEL)) return false;
        if (version < IORING_VERSION_3 || !supports(ring, IORING_OP_WRITE)) write = nullptr;
        ready = CreateEventW(nullptr, FALSE, FALSE, nullptr);
        return ready && notify(ring, ready) == S_OK;
    }
    void discard() noexcept {
        if (ring) { close(ring); ring = nullptr; }
    }
    ~Ring() { discard(); if (ready) CloseHandle(ready); }
    void stop() noexcept { InterlockedExchange(&stopping, 1); SetEvent(ready); }
    bool stopped() noexcept { return InterlockedCompareExchange(&stopping, 0, 0) != 0; }

    // SQ is empty here. Each cancellation has its own tag and CQE. In particular,
    // its completion alone never authorizes release of the original data buffer.
    UINT64 cancelPending(const Request* ops, UINT64 pending) noexcept {
        UINT64 built = 0;
        for (UINT32 i = 0; i < limit; ++i) {
            const UINT64 bit = UINT64{1} << i;
            if ((pending & bit) && cancel(ring, IORING_HANDLE_REF(ops[i].file), base + i, base + limit + i) == S_OK)
                built |= bit;
        }
        UINT32 sent = 0;
        if (!built) return 0;
        submit(ring, 0, 0, &sent);
        // Keep only the accepted prefix, even if cancellation itself failed.
        UINT64 accepted = 0;
        for (; sent && built; --sent) {
            accepted |= built & (0 - built);
            built &= built - 1;
        }
        return accepted;
    }

    HRESULT drain(const Request* ops, UINT32 count, DWORD timeout, HRESULT result, bool sqEmpty = true) noexcept {
        const ULONGLONG deadline = GetTickCount64() + timeout;
        UINT64 pending = ~UINT64{0} >> (limit - count), cancels = 0;
        bool aborting = false;
        while (pending || cancels) {
            IORING_CQE cqe{};
            const HRESULT hr = pop(ring, &cqe);
            if (hr == S_OK) {
                const UINT_PTR tag = cqe.UserData - base;
                const UINT64 bit = UINT64{1} << (tag % limit);
                if (tag < count && (pending & bit)) {
                    pending &= ~bit;
                    if (result == S_OK) {
                        if (cqe.ResultCode != S_OK) result = FAILED(cqe.ResultCode) ? cqe.ResultCode : E_FAIL;
                        else if (cqe.Information != ops[tag].length)
                            result = HRESULT_FROM_WIN32(ops[tag].write ? ERROR_WRITE_FAULT : ERROR_HANDLE_EOF);
                    }
                } else if (tag >= limit && tag < limit + count && (cancels & bit)) {
                    cancels &= ~bit;
                } else result = E_UNEXPECTED; // duplicate, stale generation, or unknown tag
                continue;
            }
            const ULONGLONG now = GetTickCount64();
            if (hr != S_FALSE) result = E_UNEXPECTED;
            if (!aborting && (stopped() || now >= deadline || result == E_UNEXPECTED)) {
                if (result == S_OK) result = HRESULT_FROM_WIN32(stopped() ? ERROR_OPERATION_ABORTED : ERROR_TIMEOUT);
                aborting = true;
                // A second submit on a partially consumed SQ could commit previously
                // unsubmitted writes. In that case only drain the accepted prefix.
                if (sqEmpty) cancels = cancelPending(ops, pending);
                continue;
            }
            // Bounded rechecks also cover the v1 missed-notification race. Once
            // cancelled, keep draining until even a late successful I/O is accounted for.
            const DWORD wait = aborting || deadline - now > 100 ? 100 : static_cast<DWORD>(deadline - now);
            if (WaitForSingleObject(ready, wait) == WAIT_FAILED) { result = E_UNEXPECTED; Sleep(1); }
        }
        if (aborting || result == E_UNEXPECTED) discard();
        return result;
    }

    HRESULT batch(const Request* ops, UINT32 count, BYTE* payload, UINT32 payloadSize,
                  BYTE* reply, UINT32 replySize, UINT32& submitted, DWORD timeout = 30000) noexcept {
        submitted = 0;
        if (!ring) return S_FALSE;
        if (!ops || !count || count > limit) return E_INVALIDARG;
        for (UINT32 i = 0; i < count; ++i) {
            const auto& op = ops[i];
            const UINT32 cap = op.write ? payloadSize : replySize;
            if (!op.file || op.file == INVALID_HANDLE_VALUE || !op.length || op.write > 1 ||
                !(op.write ? payload : reply) || op.bufferOffset > cap || op.length > cap - op.bufferOffset)
                return E_INVALIDARG;
            if (op.write && !write) return S_FALSE;
        }
        base += 2 * limit;
        for (UINT32 i = 0; i < count; ++i) {
            const auto& op = ops[i];
            const IORING_HANDLE_REF file(op.file);
            const IORING_BUFFER_REF buf((op.write ? payload : reply) + op.bufferOffset);
            const HRESULT hr = op.write
                ? write(ring, file, buf, op.length, op.offset, FILE_WRITE_FLAGS_NONE, base + i, IOSQE_FLAGS_NONE)
                : read(ring, file, buf, op.length, op.offset, base + i, IOSQE_FLAGS_NONE);
            if (hr != S_OK) { discard(); return S_FALSE; } // drop the entire unsubmitted SQ
        }
        if (stopped()) { discard(); return HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED); }
        // Nonwaiting submission: errors normally leave the entire SQ queued. Never
        // retry a submit, and defensively handle a nonzero/short accepted count.
        UINT32 actual = 0;
        const HRESULT hr = submit(ring, 0, 0, &actual);
        submitted = actual < count ? actual : count;
        if (hr == S_OK && actual == count) return drain(ops, count, timeout, S_OK);
        const HRESULT error = FAILED(hr) ? hr : E_UNEXPECTED;
        if (submitted) drain(ops, submitted, timeout, error, actual == count);
        discard();
        return error;
    }
};
} // namespace chrix_io

extern "C" __declspec(dllexport) chrix_io::Ring* chrix_ring_create() noexcept {
    auto* r = new (std::nothrow) chrix_io::Ring();
    if (r && !r->open()) { delete r; return nullptr; }
    return r;
}
extern "C" __declspec(dllexport) void chrix_ring_stop(chrix_io::Ring* r) noexcept { r->stop(); }
extern "C" __declspec(dllexport) void chrix_ring_close(chrix_io::Ring* r) noexcept { delete r; }
extern "C" __declspec(dllexport) HRESULT chrix_ring_batch(chrix_io::Ring* r, const chrix_io::Request* ops,
    UINT32 count, BYTE* payload, UINT32 payloadSize, BYTE* reply, UINT32 replySize, UINT32* submitted) noexcept {
    return r->batch(ops, count, payload, payloadSize, reply, replySize, *submitted);
}
