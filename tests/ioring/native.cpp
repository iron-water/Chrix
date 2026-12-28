// SPDX-License-Identifier: GPL-2.0-or-later
#include "../../native/g3/io-ring.hpp"
#include <cassert>
#include <cstdio>
#include <thread>

using namespace chrix_io;

// Supply deterministic CQEs for conditions a regular file cannot reliably reproduce.
static IORING_CQE sequence[4];
static unsigned nextCompletion;
static HRESULT WINAPI next(HIORING, IORING_CQE* entry) {
    assert(nextCompletion < 4);
    *entry = sequence[nextCompletion++];
    return S_OK;
}
static void checkCompletions() {
    Ring ring;
    ring.pop = next;
    ring.base = 128;
    const Request ops[] = {{nullptr, 0, 512, 0, 1}, {nullptr, 512, 1024, 0, 0}};
    sequence[0] = {129, S_OK, 1024};
    sequence[1] = {128, S_OK, 512};
    assert(ring.drain(ops, 2, 10, S_OK) == S_OK && nextCompletion == 2);
    nextCompletion = 0;
    sequence[1].Information = 511;
    assert(ring.drain(ops, 2, 10, S_OK) == HRESULT_FROM_WIN32(ERROR_WRITE_FAULT) && nextCompletion == 2);
    nextCompletion = 0;
    sequence[1] = sequence[0];
    sequence[2] = {0, S_OK, 512};
    sequence[3] = {128, S_OK, 512};
    assert(ring.drain(ops, 2, 10, S_OK) == E_UNEXPECTED && nextCompletion == 4);
}

// Simulate an abnormal provider accepting only the first write. Neither a
// retry nor a subsequent cancellation may submit the remaining write.
static unsigned submits;
static HRESULT WINAPI partial(HIORING, UINT32, UINT32, UINT32* count) {
    ++submits;
    *count = 1;
    return E_FAIL;
}
static HRESULT WINAPI late(HIORING, IORING_CQE* entry) {
    if (nextCompletion++ == 0) return S_FALSE;
    *entry = {128, S_OK, 512};
    return S_OK;
}
static void checkPartial() {
    Ring ring;
    assert(ring.open());
    if (!ring.write) return;
    ring.submit = partial;
    ring.pop = late;
    BYTE data[512]{};
    const Request ops[] = {{ring.ready, 0, 512, 0, 1}, {ring.ready, 512, 512, 0, 1}};
    nextCompletion = 0;
    UINT32 sent = 0;
    assert(ring.batch(ops, 2, data, sizeof(data), nullptr, 0, sent, 0) == E_FAIL);
    assert(sent == 1 && submits == 1 && nextCompletion == 2 && ring.ring == nullptr);
}

static HANDLE started;
static decltype(&SubmitIoRing) realSubmit;
static HRESULT WINAPI observeSubmit(HIORING ring, UINT32 wait, UINT32 timeout, UINT32* count) {
    const auto hr = realSubmit(ring, wait, timeout, count);
    if (hr == S_OK) SetEvent(started);
    return hr;
}

// A connected but empty pipe gives the OS a real, pending read. Releasing the
// buffer requires both the cancellation and original CQE, in either order.
static void checkCancellation(bool stop) {
    Ring ring;
    assert(ring.open());
    wchar_t path[128];
    swprintf_s(path, L"\\\\.\\pipe\\chrix-ioring-%lu", GetCurrentProcessId());
    HANDLE reader = CreateNamedPipeW(path, PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1, 512, 512, 0, nullptr);
    HANDLE writer = CreateFileW(path, GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    assert(reader != INVALID_HANDLE_VALUE && writer != INVALID_HANDLE_VALUE);
    started = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    assert(started);
    realSubmit = ring.submit;
    ring.submit = observeSubmit;
    std::thread closer;
    if (stop) closer = std::thread([&ring]() {
        assert(WaitForSingleObject(started, 2000) == WAIT_OBJECT_0);
        ring.stop();
    });
    BYTE data[512]{};
    Request op{reader, 0, sizeof(data), 0, 0};
    UINT32 sent = 0;
    HRESULT hr = ring.batch(&op, 1, nullptr, 0, data, sizeof(data), sent, stop ? 5000 : 20);
    if (stop) closer.join();
    assert(hr == HRESULT_FROM_WIN32(stop ? ERROR_OPERATION_ABORTED : ERROR_TIMEOUT));
    assert(sent == 1 && ring.ring == nullptr);
    assert(ring.batch(&op, 1, nullptr, 0, data, sizeof(data), sent) == S_FALSE && sent == 0);
    CloseHandle(started);
    CloseHandle(reader);
    CloseHandle(writer);
}

int main() {
    checkCompletions();
    std::puts("PASS reordered, stale and duplicate completions, short write");
    Ring probe;
    if (!probe.open()) return 0;
    checkPartial();
    std::puts("PASS partial submit drains without retry");
    checkCancellation(false);
    checkCancellation(true);
    std::puts("PASS timeout and concurrent close with real pending reads");
}
