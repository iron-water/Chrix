#include "../vmm.h"

#include <algorithm>
#include <cstdarg>
#include <cstdio>

namespace chrix::whp::linuxvm {

Options g_opt;

namespace {

void VLog(const char* tag, const char* fmt, va_list ap) {
    fprintf(stderr, "[whp-linux] %s: ", tag);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    fflush(stderr);
}

}  // namespace

void LogInfo(const char* fmt, ...) {
    if (g_opt.debug < 1) return;
    va_list ap;
    va_start(ap, fmt);
    VLog("info", fmt, ap);
    va_end(ap);
}

void LogError(const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    VLog("error", fmt, ap);
    va_end(ap);
}

void LogDebug(const char* fmt, ...) {
    if (g_opt.debug < 2) return;
    va_list ap;
    va_start(ap, fmt);
    VLog("debug", fmt, ap);
    va_end(ap);
}

void LogTrace(const char* fmt, ...) {
    if (g_opt.debug < 3) return;
    va_list ap;
    va_start(ap, fmt);
    VLog("trace", fmt, ap);
    va_end(ap);
}

uint64_t NowNs() {
    static uint64_t freq = 0;
    if (freq == 0) {
        LARGE_INTEGER f{};
        QueryPerformanceFrequency(&f);
        freq = (uint64_t)f.QuadPart;
    }
    LARGE_INTEGER c{};
    QueryPerformanceCounter(&c);
    uint64_t v = (uint64_t)c.QuadPart;
    return (v / freq) * 1000000000ull + ((v % freq) * 1000000000ull) / freq;
}

void SleepUntilNs(uint64_t deadlineNs) {
    static HANDLE timer = CreateWaitableTimerExW(nullptr, nullptr, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS);
    uint64_t now = NowNs();
    if (deadlineNs <= now) return;
    uint64_t delta = deadlineNs - now;
    if (timer) {
        LARGE_INTEGER due{};
        int64_t d100 = (int64_t)(delta / 100ull);
        if (d100 < 1) d100 = 1;
        due.QuadPart = -d100;
        if (SetWaitableTimer(timer, &due, 0, nullptr, nullptr, FALSE)) {
            WaitForSingleObject(timer, 50);
            return;
        }
    }
    DWORD ms = (DWORD)std::max<uint64_t>(1, delta / 1000000ull);
    Sleep(ms);
}

}  // namespace chrix::whp::linuxvm
