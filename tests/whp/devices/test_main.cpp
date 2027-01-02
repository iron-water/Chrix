// SPDX-License-Identifier: GPL-2.0-or-later
#include "test_support.h"

int main(int argc, char** argv) {
    std::string filter;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--filter" && i + 1 < argc) filter = argv[++i];
        else if (filter.empty()) filter = arg;
    }
    int ran = 0;
    int failed_tests = 0;
    for (const chrix::whp::tests::TestEntry& entry : chrix::whp::tests::registry()) {
        if (!filter.empty() && std::string(entry.name).find(filter) == std::string::npos) continue;
        auto& state = chrix::whp::tests::state();
        state.current = entry.name;
        const int before_failures = state.failures;
        try {
            entry.fn();
        } catch (const std::exception& e) {
            ++state.failures;
            std::cerr << "FAIL [" << entry.name << "] exception: " << e.what() << "\n";
        } catch (...) {
            ++state.failures;
            std::cerr << "FAIL [" << entry.name << "] unknown exception\n";
        }
        ++ran;
        const bool ok = state.failures == before_failures;
        if (!ok) ++failed_tests;
        std::cout << (ok ? "PASS " : "FAIL ") << entry.name << "\n";
    }
    auto& state = chrix::whp::tests::state();
    std::cout << "tests=" << ran << " failed=" << failed_tests << " checks=" << state.checks
              << " check_failures=" << state.failures << "\n";
    return failed_tests == 0 && state.failures == 0 ? 0 : 1;
}
