#pragma once

namespace sbypass_test {
void register_test(const char* name, void (*fn)());
void check(bool ok, const char* expr, const char* file, int line);
} // namespace sbypass_test

#define CHECK(expr) ::sbypass_test::check(static_cast<bool>(expr), #expr, __FILE__, __LINE__)
