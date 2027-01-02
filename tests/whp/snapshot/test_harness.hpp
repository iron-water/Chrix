// Tiny self-contained test harness for tests/whp/snapshot.
#pragma once

#include <cstdint>
#include <exception>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace snap_test {

struct SkipTest {
    std::string reason;
};
struct AbortTest {};

struct TestContext {
    std::string group;
    std::string name;
    std::vector<std::string> failures;
    std::vector<std::pair<std::string, std::string>> info;
    int checks = 0;

    bool Check(bool condition, const std::string& what) {
        ++checks;
        if (!condition) failures.push_back(what);
        return condition;
    }

    template <class T>
    bool CheckEq(const T& actual, const T& expected, const std::string& what) {
        ++checks;
        if (actual == expected) return true;
        std::ostringstream os;
        os << what;
        failures.push_back(os.str());
        return false;
    }

    bool Require(bool condition, const std::string& what) {
        ++checks;
        if (!condition) {
            failures.push_back("REQUIRE: " + what);
            throw AbortTest{};
        }
        return true;
    }

    [[noreturn]] void Skip(const std::string& reason) { throw SkipTest{reason}; }

    void Info(const std::string& key, const std::string& value) { info.emplace_back(key, value); }
    void InfoNum(const std::string& key, long long value) { info.emplace_back(key, std::to_string(value)); }
    void InfoBool(const std::string& key, bool value) { info.emplace_back(key, value ? "true" : "false"); }
};

using TestFn = void (*)(TestContext&);

struct TestEntry {
    const char* group;
    const char* name;
    TestFn fn;
};

std::vector<TestEntry>& Registry();

struct Registrar {
    Registrar(const char* group, const char* name, TestFn fn) { Registry().push_back({group, name, fn}); }
};

}  // namespace snap_test

#define SNAP_TEST(group_, name_, fn_)                                     \
    static void fn_(snap_test::TestContext& t);                           \
    static snap_test::Registrar snap_reg_##fn_(group_, name_, fn_);       \
    static void fn_(snap_test::TestContext& t)
