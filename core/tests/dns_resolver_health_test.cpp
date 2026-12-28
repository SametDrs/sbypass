#include "sdpi/dns_resolver_health.hpp"
#include "test_support.hpp"

#include <atomic>
#include <chrono>
#include <optional>
#include <thread>
#include <vector>

namespace {

using namespace std::chrono_literals;
using Health = discorddpi::detail::DnsResolverHealth<3>;
using Order = std::vector<std::size_t>;

constexpr auto kCooldown = 60s;
const Health::Clock::time_point kStart{1000s};

// Resolvers one query would contact if none of them responds.
Order order_at(const Health& health, Health::Clock::time_point now, bool responded = false) {
    Order order;
    Health::Tried tried;
    while (const auto index = health.next(tried, responded, now)) {
        CHECK(!tried.test(*index));
        if (tried.test(*index)) {
            break;
        }
        tried.set(*index);
        order.push_back(*index);
    }
    return order;
}

void test_last_working_first() {
    Health health(kCooldown);
    CHECK((order_at(health, kStart) == Order{0, 1, 2}));
    health.succeeded(2);
    CHECK((order_at(health, kStart) == Order{2, 0, 1}));
    health.succeeded(1);
    CHECK((order_at(health, kStart) == Order{1, 0, 2}));
}

void test_cooldown_expires() {
    Health health(kCooldown);
    health.failed(0, kStart);
    CHECK((order_at(health, kStart) == Order{1, 2, 0}));
    CHECK((order_at(health, kStart, true) == Order{1, 2}));
    CHECK((order_at(health, kStart + kCooldown - 1ns, true) == Order{1, 2}));
    CHECK((order_at(health, kStart + kCooldown, true) == Order{0, 1, 2}));

    // A new failure restarts the period, and a success ends it early.
    health.failed(0, kStart + kCooldown);
    CHECK((order_at(health, kStart + kCooldown + 1s, true) == Order{1, 2}));
    health.succeeded(0);
    CHECK((order_at(health, kStart + kCooldown + 1s, true) == Order{0, 1, 2}));
}

void test_failed_last_working() {
    Health health(kCooldown);
    health.succeeded(1);
    health.failed(1, kStart);
    CHECK((order_at(health, kStart, true) == Order{0, 2}));
    health.succeeded(2);
    CHECK((order_at(health, kStart, true) == Order{2, 0}));
    CHECK((order_at(health, kStart + kCooldown) == Order{2, 0, 1}));
}

void test_all_cooling_still_tried() {
    Health health(kCooldown);
    health.succeeded(1);
    for (std::size_t index = 0; index < 3; ++index) {
        health.failed(index, kStart);
    }
    CHECK((order_at(health, kStart + 1s) == Order{1, 0, 2}));
}

void test_failures_during_query() {
    // Resolver 0 is cooling. When 1 and 2 also fail in this query, 0 is still tried.
    Health health(kCooldown);
    health.failed(0, kStart);
    Health::Tried tried;
    CHECK(health.next(tried, false, kStart) == std::optional<std::size_t>{1});
    tried.set(1);
    health.failed(1, kStart);
    CHECK(health.next(tried, false, kStart) == std::optional<std::size_t>{2});
    tried.set(2);
    // If 2 responded without a usable answer, the cooling resolver stays skipped.
    CHECK(!health.next(tried, true, kStart));
    health.failed(2, kStart);
    CHECK(health.next(tried, false, kStart) == std::optional<std::size_t>{0});
    tried.set(0);
    CHECK(!health.next(tried, false, kStart));
}

void test_shared_by_two_workers() {
    Health health(kCooldown);
    std::atomic<int> bad_orders{0};
    const auto worker = [&](std::size_t mine) {
        for (int round = 0; round < 20000; ++round) {
            Health::Tried tried;
            std::size_t picked = 0;
            while (const auto index = health.next(tried, false, kStart)) {
                if (*index >= 3 || tried.test(*index)) {
                    bad_orders.fetch_add(1);
                    return;
                }
                tried.set(*index);
                ++picked;
                if (*index == mine) {
                    health.succeeded(*index);
                } else {
                    health.failed(*index, kStart);
                }
            }
            if (picked != 3) {
                bad_orders.fetch_add(1);
                return;
            }
        }
    };
    std::thread first(worker, 0);
    std::thread second(worker, 1);
    first.join();
    second.join();
    CHECK(bad_orders.load() == 0);
}

struct Registrar {
    Registrar() {
        sbypass_test::register_test("resolver_last_working_first", &test_last_working_first);
        sbypass_test::register_test("resolver_cooldown_expires", &test_cooldown_expires);
        sbypass_test::register_test("resolver_failed_last_working", &test_failed_last_working);
        sbypass_test::register_test("resolver_all_cooling_still_tried", &test_all_cooling_still_tried);
        sbypass_test::register_test("resolver_failures_during_query", &test_failures_during_query);
        sbypass_test::register_test("resolver_shared_by_two_workers", &test_shared_by_two_workers);
    }
};

const Registrar kRegistrar;

} // namespace
