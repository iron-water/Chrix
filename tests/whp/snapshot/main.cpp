// Runner for tests/whp/snapshot: executes all registered tests, prints a
// human readable summary and writes a structured JSON report.
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include "test_harness.hpp"

namespace snap_test {

std::vector<TestEntry>& Registry() {
    static std::vector<TestEntry> entries;
    return entries;
}

}  // namespace snap_test

namespace {

std::string JsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

struct Finished {
    std::string group;
    std::string name;
    std::string status;  // pass / fail / skip
    double ms = 0.0;
    std::vector<std::string> failures;
    std::vector<std::pair<std::string, std::string>> info;
    int checks = 0;
};

}  // namespace

int main(int argc, char** argv) {
    std::string reportPath;
    std::string only;
    for (int i = 1; i < argc; ++i) {
        if (std::strncmp(argv[i], "--report=", 9) == 0)
            reportPath = argv[i] + 9;
        else if (std::strncmp(argv[i], "--only=", 7) == 0)
            only = argv[i] + 7;
        else if (reportPath.empty())
            reportPath = argv[i];
    }

    auto& entries = snap_test::Registry();
    std::vector<Finished> results;
    int passed = 0, failed = 0, skipped = 0;

    for (const auto& entry : entries) {
        const std::string full = std::string(entry.group) + "." + entry.name;
        if (!only.empty() && full.find(only) == std::string::npos) continue;

        snap_test::TestContext ctx;
        ctx.group = entry.group;
        ctx.name = entry.name;
        const auto start = std::chrono::steady_clock::now();
        std::string status = "pass";
        std::string skipReason;
        try {
            entry.fn(ctx);
            if (!ctx.failures.empty()) status = "fail";
        } catch (const snap_test::SkipTest& skip) {
            status = "skip";
            skipReason = skip.reason;
        } catch (const snap_test::AbortTest&) {
            status = "fail";
        } catch (const std::exception& ex) {
            status = "fail";
            ctx.failures.push_back(std::string("uncaught exception: ") + ex.what());
        } catch (...) {
            status = "fail";
            ctx.failures.push_back("uncaught unknown exception");
        }
        const auto end = std::chrono::steady_clock::now();
        const double ms = std::chrono::duration<double, std::milli>(end - start).count();

        Finished f;
        f.group = ctx.group;
        f.name = ctx.name;
        f.status = status;
        f.ms = ms;
        f.failures = ctx.failures;
        f.info = ctx.info;
        f.checks = ctx.checks;
        results.push_back(f);

        if (status == "pass") ++passed;
        else if (status == "fail") ++failed;
        else ++skipped;

        if (status == "pass") {
            std::printf("[PASS] %-52s %7.1f ms (%d checks)\n", full.c_str(), ms, ctx.checks);
        } else if (status == "skip") {
            std::printf("[SKIP] %-52s %s\n", full.c_str(), skipReason.c_str());
        } else {
            std::printf("[FAIL] %-52s %7.1f ms\n", full.c_str(), ms);
            for (const auto& msg : ctx.failures) std::printf("       - %s\n", msg.c_str());
        }
        for (const auto& [k, v] : ctx.info) std::printf("       . %s = %s\n", k.c_str(), v.c_str());
        std::fflush(stdout);
    }

    std::printf("\n== whp/snapshot tests: %zu run, %d passed, %d failed, %d skipped ==\n", results.size(), passed,
                failed, skipped);

    if (!reportPath.empty()) {
        std::error_code ec;
        const std::filesystem::path p(reportPath);
        if (p.has_parent_path()) std::filesystem::create_directories(p.parent_path(), ec);
        std::ofstream out(p, std::ios::binary | std::ios::trunc);
        if (out) {
            out << "{\n";
            out << "  \"suite\": \"chrix native/whp/snapshot E4\",\n";
            out << "  \"summary\": {\"total\": " << results.size() << ", \"passed\": " << passed
                << ", \"failed\": " << failed << ", \"skipped\": " << skipped << "},\n";
            out << "  \"tests\": [\n";
            for (std::size_t i = 0; i < results.size(); ++i) {
                const Finished& f = results[i];
                out << "    {\"group\": \"" << JsonEscape(f.group) << "\", \"name\": \"" << JsonEscape(f.name)
                    << "\", \"status\": \"" << f.status << "\", \"ms\": " << f.ms << ", \"checks\": " << f.checks;
                out << ", \"failures\": [";
                for (std::size_t j = 0; j < f.failures.size(); ++j) {
                    if (j) out << ", ";
                    out << "\"" << JsonEscape(f.failures[j]) << "\"";
                }
                out << "], \"info\": {";
                for (std::size_t j = 0; j < f.info.size(); ++j) {
                    if (j) out << ", ";
                    out << "\"" << JsonEscape(f.info[j].first) << "\": \"" << JsonEscape(f.info[j].second) << "\"";
                }
                out << "}}";
                out << (i + 1 < results.size() ? ",\n" : "\n");
            }
            out << "  ]\n}\n";
            out.close();
            std::printf("report written: %s\n", p.string().c_str());
        } else {
            std::printf("ERROR: cannot write report %s\n", p.string().c_str());
        }
    }
    return failed == 0 ? 0 : 1;
}
