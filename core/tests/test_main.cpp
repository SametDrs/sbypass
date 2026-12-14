#include "test_support.hpp"

#include <iostream>
#include <vector>

namespace sbypass_test {

struct TestEntry {
    const char* name;
    void (*fn)();
};

std::vector<TestEntry>& registry() {
    static std::vector<TestEntry> tests;
    return tests;
}

int& failure_count() {
    static int failures = 0;
    return failures;
}

void register_test(const char* name, void (*fn)()) {
    registry().push_back({name, fn});
}

void check(bool ok, const char* expr, const char* file, int line) {
    if (!ok) {
        ++failure_count();
        std::cerr << file << ':' << line << ": CHECK failed: " << expr << '\n';
    }
}

} // namespace sbypass_test

int main() {
    int passed_cases = 0;
    const auto& tests = sbypass_test::registry();
    if (tests.empty()) {
        std::cerr << "No test cases registered\n";
        return 1;
    }
    for (const auto& test : tests) {
        const int before = sbypass_test::failure_count();
        test.fn();
        if (sbypass_test::failure_count() == before) {
            ++passed_cases;
        } else {
            std::cerr << "[FAIL] " << test.name << '\n';
        }
    }
    const int failures = sbypass_test::failure_count();
    std::cout << passed_cases << '/' << tests.size() << " test cases passed, "
              << failures << " check failure(s)\n";
    return failures == 0 ? 0 : 1;
}
