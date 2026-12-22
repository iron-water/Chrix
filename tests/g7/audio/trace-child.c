// SPDX-License-Identifier: GPL-2.0-or-later
// Observe synchronous signals only inside the isolated guest's test command.
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <ucontext.h>
#include <unistd.h>

static void report(const char *text, size_t length) {
    while (length) {
        ssize_t written = write(STDERR_FILENO, text, length);
        if (written <= 0) return;
        text += written;
        length -= (size_t)written;
    }
}

static void hex(uintptr_t value) {
    char digits[sizeof(value) * 2];
    for (size_t i = sizeof digits; i > 0; --i) {
        digits[i - 1] = "0123456789abcdef"[value & 15];
        value >>= 4;
    }
    report(digits, sizeof digits);
}

static uintptr_t parse_hex(const char **cursor) {
    uintptr_t value = 0;
    for (unsigned char ch; (ch = **cursor); ++*cursor) {
        unsigned digit;
        if (ch >= '0' && ch <= '9') digit = ch - '0';
        else if (ch >= 'a' && ch <= 'f') digit = ch - 'a' + 10;
        else break;
        value = value * 16 + digit;
    }
    return value;
}

static int matching_map(char *line, size_t length, uintptr_t rip) {
    line[length] = '\0';
    const char *cursor = line;
    uintptr_t base = parse_hex(&cursor);
    if (*cursor++ != '-') return 0;
    uintptr_t end = parse_hex(&cursor);
    if (rip < base || rip >= end || *cursor++ != ' ') return 0;
    while (*cursor && *cursor != ' ') ++cursor;
    while (*cursor == ' ') ++cursor;
    uintptr_t file_offset = parse_hex(&cursor);
    report("G7 file-offset=", 15);
    hex(rip - base + file_offset);
    report(" map=", 5);
    report(line, length);
    return 1;
}

static void fault(int sig, siginfo_t *info, void *context) {
    uintptr_t rip = ((const ucontext_t *)context)->uc_mcontext.gregs[REG_RIP];
    report("G7 signal=", 10);
    hex(sig);
    report(" code=", 6);
    hex(info->si_code);
    report(" rip=", 5);
    hex(rip);
    report(" address=", 9);
    hex((uintptr_t)info->si_addr);
    report("\n", 1);

    int maps = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
    if (maps >= 0) {
        char block[1024], line[512];
        size_t size = 0;
        ssize_t count;
        int found = 0;
        while (!found && (count = read(maps, block, sizeof block)) > 0) {
            for (ssize_t i = 0; i < count; ++i) {
                char ch = block[i];
                if (size < sizeof line - 1) line[size++] = ch;
                if (ch == '\n') {
                    found = matching_map(line, size, rip);
                    size = 0;
                    if (found) break;
                }
            }
        }
        close(maps);
    }
    _exit(128 + sig);
}

__attribute__((constructor)) static void observe_faults(void) {
    struct sigaction action = {0};
    action.sa_sigaction = fault;
    action.sa_flags = SA_SIGINFO | SA_RESETHAND;
    sigemptyset(&action.sa_mask);
    sigaction(SIGSEGV, &action, NULL);
    sigaction(SIGILL, &action, NULL);
    sigaction(SIGBUS, &action, NULL);
}
