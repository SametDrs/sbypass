#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include "windivert.h"

#include "sdpi/dns_answer.hpp"
#include "sdpi/dns_block_learner.hpp"
#include "sdpi/dns_block_prober.hpp"
#include "sdpi/dns_fixer.hpp"
#include "sdpi/doh_client.hpp"
#include "sdpi/engine_log.hpp"
#include "sdpi/target_profiles.hpp"
#include "sdpi/types.hpp"
#include "test_support.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <future>
#include <initializer_list>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

using namespace discorddpi;
using namespace std::chrono_literals;
using namespace std::string_view_literals;
using Learner = DnsBlockLearner;
using Message = std::vector<uint8_t>;

constexpr std::size_t kV4 = 0;
constexpr std::size_t kV6 = 1;

BlockAddress v4(uint8_t a, uint8_t b, uint8_t c, uint8_t d) {
    const uint8_t bytes[] = {a, b, c, d};
    return BlockAddress::from(bytes);
}

BlockAddress v6(std::initializer_list<uint16_t> head, uint16_t tail = 1) {
    std::array<uint8_t, 16> bytes{};
    std::size_t i = 0;
    for (const uint16_t word : head) {
        bytes[i++] = static_cast<uint8_t>(word >> 8);
        bytes[i++] = static_cast<uint8_t>(word);
    }
    bytes[14] = static_cast<uint8_t>(tail >> 8);
    bytes[15] = static_cast<uint8_t>(tail);
    return BlockAddress::from(bytes);
}

// The block page of a provider that is not built in.
const BlockAddress kBlock4 = v4(85, 29, 9, 9);
const BlockAddress kBlock6 = v6({0x2a02, 0xe0, 1});
const BlockAddress kOther4 = v4(85, 30, 9, 9);

ProbeReply reply(std::initializer_list<BlockAddress> addresses) {
    return {addresses.size() == 0 ? ReplyKind::Empty : ReplyKind::Addresses, addresses};
}

ProbeReply reply(ReplyKind kind) { return {kind, {}}; }

ProbeSample blocked(ProbeReply doh4, ProbeReply doh6 = reply({})) {
    return {ProbeRole::Blocked, {reply({kBlock4}), reply({kBlock6})}, {std::move(doh4), std::move(doh6)}};
}

enum Sample { kCloudflare, kMicrosoft, kMissing, kDiscord, kRoblox, kWattpad, kPastebin };

// The replies of a blocking provider, with the real addresses of 2026-12.
std::vector<ProbeSample> blocking_round() {
    return {
        {ProbeRole::Control, {reply({v4(104, 16, 123, 96), v4(104, 16, 124, 96)}),
                              reply({v6({0x2606, 0x4700, 0, 0, 0, 0, 0x6810})})}, {}},
        {ProbeRole::Control, {reply({v4(184, 26, 130, 66)}), reply({v6({0x2a01, 0x3e6, 1, 0x18e})})}, {}},
        {ProbeRole::Missing, {reply(ReplyKind::NxDomain), reply(ReplyKind::NxDomain)}, {}},
        blocked(reply({v4(162, 159, 128, 233), v4(162, 159, 135, 232)})),
        blocked(reply({v4(128, 116, 21, 3)})),
        blocked(reply({v4(54, 192, 138, 127), v4(52, 84, 150, 37)})),
        blocked(reply({v4(104, 20, 29, 150), v4(172, 66, 171, 73)}),
                reply({v6({0x2606, 0x4700, 0x10}, 0x1d96)})),
    };
}

constexpr Sample kTargets[] = {kDiscord, kRoblox, kWattpad, kPastebin};

LearnResult result_of(const std::vector<ProbeSample>& samples) {
    const auto decision = evaluate_round(samples);
    CHECK((decision.result == LearnResult::Candidate) ==
          (decision.addresses[kV4].has_value() || decision.addresses[kV6].has_value()));
    return decision.result;
}

void test_probe_names() {
    std::set<std::string_view> names;
    std::size_t in_lists = 0;
    std::array<std::size_t, 3> roles{};
    for (const ProbeName& name : block_probe_names()) {
        names.insert(name.wire_name);
        ++roles[static_cast<std::size_t>(name.role)];
        const auto query = dns_wire::build_address_query(name.wire_name, dns_wire::kTypeA, 7);
        dns_wire::Question question;
        CHECK(dns_wire::read_question(std::span<const uint8_t>(query.bytes).first(query.size),
                                      question, false));
        CHECK(question.end == query.size && question.name.view() == name.wire_name);
        in_lists += domain_in_profiles(name.wire_name, kAllProfiles) ? 1 : 0;
    }
    CHECK(names.size() == block_probe_names().size());
    CHECK(roles[static_cast<std::size_t>(ProbeRole::Blocked)] == 4);
    CHECK(roles[static_cast<std::size_t>(ProbeRole::Control)] == 2);
    CHECK(roles[static_cast<std::size_t>(ProbeRole::Missing)] == 1);
    CHECK(in_lists == 2);
}

void test_round_plan() {
    constexpr auto discord = "\7discord\3com\0"sv;
    constexpr auto roblox = "\3www\6roblox\3com\0"sv;
    const auto spares = [](ProfileSet profiles) {
        std::set<std::string_view> names;
        std::set<std::string_view> first;
        for (uint32_t seed = 0; seed < 300; ++seed) {
            const auto plan = plan_round(profiles, seed);
            std::set<std::string_view> all;
            for (const ProbeName& name : plan) {
                all.insert(name.wire_name);
            }
            CHECK(plan.size() == block_probe_names().size() && all.size() == plan.size());
            CHECK(plan.back().role == ProbeRole::Blocked); // The controls are always asked for.
            names.insert(plan.back().wire_name);
            first.insert(plan.front().wire_name);
        }
        CHECK(first.size() >= 6); // The order is random.
        return names;
    };
    CHECK(spares(profile_bit(Profile::Discord)) == std::set{roblox});
    CHECK(spares(profile_bit(Profile::Roblox)) == std::set{discord});
    CHECK(spares(0) == (std::set{discord, roblox}));
    CHECK(spares(kAllProfiles).size() == 4);
    CHECK(spares(profile_bit(Profile::Custom)).size() == 4); // Stands for both lists.
}

void test_three_names_are_enough() {
    for (const Sample spare : kTargets) {
        auto samples = blocking_round();
        samples.erase(samples.begin() + spare);
        CHECK(evaluate_round(samples).addresses[kV4] == kBlock4);
        CHECK(evaluate_round(samples).addresses[kV6] == kBlock6);
    }
}

void test_address_classes() {
    for (const auto& address : {
             v4(0, 0, 0, 0), v4(10, 1, 2, 3), v4(100, 64, 0, 1), v4(100, 127, 255, 1), v4(127, 0, 0, 1),
             v4(169, 254, 1, 1), v4(172, 16, 0, 1), v4(172, 31, 255, 1), v4(192, 0, 2, 1),
             v4(192, 168, 1, 1), v4(198, 18, 0, 5), v4(198, 19, 0, 5), v4(198, 51, 100, 1),
             v4(203, 0, 113, 1), v4(224, 0, 0, 1), v4(240, 0, 0, 1), v4(255, 255, 255, 255),
             v6({}, 0), v6({}, 1), v6({0, 0, 0, 0, 0, 0xffff, 0x5505}), v6({0x64, 0xff9b, 0, 0, 0, 0, 0x5505}),
             v6({0xfe80}), v6({0xfd00, 1}), v6({0xfec0}), v6({0xff02}), v6({0x2001, 0}), v6({0x2001, 0xdb8}),
             v6({0x2002, 0x5505}), v6({0x3fff, 1}), BlockAddress{}}) {
        CHECK(!is_public_address(address));
    }
    for (const auto& address : {
             v4(100, 63, 0, 1), v4(100, 128, 0, 1), v4(172, 15, 0, 1), v4(172, 32, 0, 1), v4(192, 167, 1, 1),
             v4(198, 20, 0, 1), v4(223, 1, 1, 1), kBlock4, kBlock6, v6({0x2001, 0x4860}), v6({0x2a01, 0x358})}) {
        CHECK(is_public_address(address));
    }
    for (const auto& address : {
             v4(104, 16, 0, 1), v4(104, 27, 255, 1), v4(172, 71, 0, 1), v4(162, 159, 36, 12), v4(188, 114, 97, 1),
             v4(142, 251, 1, 1), v4(216, 58, 200, 1), v4(151, 101, 1, 140), v4(199, 232, 1, 1),
             v6({0x2606, 0x4700}), v6({0x2a06, 0x98c7}), v6({0x2a00, 0x1450}), v6({0x2a04, 0x4e42})}) {
        CHECK(is_shared_hosting(address));
    }
    for (const auto& address : {v4(104, 28, 0, 1), v4(172, 72, 0, 1), kBlock4, kBlock6, v6({0x2a06, 0x98c8}),
                                BlockAddress{}}) {
        CHECK(!is_shared_hosting(address));
    }
}

void test_block_page_is_found() {
    const auto decision = evaluate_round(blocking_round());
    CHECK(decision.result == LearnResult::Candidate);
    CHECK(decision.addresses[kV4] == kBlock4);
    CHECK(decision.addresses[kV6] == kBlock6);

    // Any one of the names may be unblocked, gone or without a DoH answer.
    for (const Sample unavailable : kTargets) {
        auto samples = blocking_round();
        samples[unavailable].system = samples[unavailable].doh;
        CHECK(evaluate_round(samples).addresses[kV4] == kBlock4);
        CHECK(evaluate_round(samples).addresses[kV6] == kBlock6);
        samples[unavailable].system = {};
        CHECK(evaluate_round(samples).addresses[kV4] == kBlock4);
        samples.erase(samples.begin() + unavailable);
        CHECK(evaluate_round(samples).addresses[kV4] == kBlock4);
    }

    // Only A replies are redirected.
    auto samples = blocking_round();
    for (const Sample target : kTargets) {
        samples[target].system[kV6] = reply({});
    }
    CHECK(evaluate_round(samples).addresses[kV4] == kBlock4);
    CHECK(!evaluate_round(samples).addresses[kV6]);
}

void test_built_in_address_is_not_learned() {
    auto samples = blocking_round();
    for (const Sample target : kTargets) {
        samples[target].system[kV4] = reply({v4(195, 175, 254, 2)});
    }
    // The families are independent: the IPv6 address can still be new.
    auto decision = evaluate_round(samples);
    CHECK(decision.result == LearnResult::Candidate);
    CHECK(!decision.addresses[kV4] && decision.addresses[kV6] == kBlock6);
    for (const Sample target : kTargets) {
        samples[target].system[kV6] = reply({v6({0x2a01, 0x358, 0x4014, 0xa00}, 3)});
    }
    CHECK(result_of(samples) == LearnResult::KnownAddress);
}

void test_too_few_owners() {
    // Discord and Roblox alone are not enough.
    auto samples = blocking_round();
    samples[kWattpad].system = samples[kWattpad].doh;
    samples[kPastebin].system = samples[kPastebin].doh;
    CHECK(result_of(samples) == LearnResult::InsufficientEvidence);

    // Four names, but two of them are the same site according to DoH.
    samples = blocking_round();
    samples[kWattpad].system = samples[kWattpad].doh;
    samples[kPastebin].doh = samples[kDiscord].doh;
    CHECK(result_of(samples) == LearnResult::InsufficientEvidence);

    // Every name returns the same real address over DoH as well.
    samples = blocking_round();
    for (const Sample target : kTargets) {
        samples[target].doh[kV4] = reply({v4(128, 116, 21, 3)});
    }
    CHECK(result_of(samples) == LearnResult::InsufficientEvidence);

    // Three owners, but the block address differs.
    samples = blocking_round();
    samples[kRoblox].system[kV4] = reply({kOther4});
    samples[kWattpad].system[kV4] = reply({kOther4});
    CHECK(result_of(samples) == LearnResult::InsufficientEvidence);
}

void test_shared_hosting_is_not_learned() {
    // Everything behind one front end, and the resolver returns one shared address.
    for (const auto& shared : {v4(104, 16, 1, 1), kBlock4}) {
        auto samples = blocking_round();
        uint8_t site = 1;
        for (const Sample target : kTargets) {
            samples[target].system[kV4] = reply({shared});
            samples[target].doh[kV4] = reply({v4(104, static_cast<uint8_t>(16 + site), 1, site)});
            ++site;
        }
        CHECK(result_of(samples) == LearnResult::InsufficientEvidence);
    }

    // Even with unrelated hosting, never learn an address of a front end or of a real site.
    for (const auto& shared : {
             v4(188, 114, 96, 1), v4(142, 250, 1, 1), v4(151, 101, 1, 140), // Cloudflare, Google, Fastly
             v4(128, 116, 21, 3), v4(54, 192, 138, 127),                   // Real addresses
             v4(128, 116, 99, 9), v4(52, 84, 1, 1)}) {                     // Same networks
        auto samples = blocking_round();
        for (const Sample target : kTargets) {
            samples[target].system[kV4] = reply({shared});
        }
        CHECK(result_of(samples) == LearnResult::SharedHosting);
    }

    auto samples = blocking_round();
    for (const Sample target : kTargets) {
        samples[target].system[kV6] = reply({v6({0x2606, 0x4700, 0x20}, 5)});
    }
    CHECK(evaluate_round(samples).addresses[kV4] == kBlock4);
    CHECK(!evaluate_round(samples).addresses[kV6]);

    // A list of addresses is a front end, not a block page.
    samples = blocking_round();
    for (const Sample target : kTargets) {
        samples[target].system[kV4] = reply({kBlock4, kOther4});
    }
    CHECK(result_of(samples) != LearnResult::Candidate);
}

void test_blocking_without_an_address() {
    for (const auto& answer : {
             reply(ReplyKind::NxDomain), reply({}), reply({v4(0, 0, 0, 0)}), reply({v4(127, 0, 0, 1)}),
             reply({v4(192, 168, 1, 1)}), reply({v4(10, 0, 0, 1)}), reply({v4(100, 64, 0, 1)}),
             reply({v4(10, 0, 0, 1), v4(10, 0, 0, 2)})}) {
        auto samples = blocking_round();
        for (const Sample target : kTargets) {
            samples[target].system[kV4] = answer;
        }
        CHECK(result_of(samples) == LearnResult::BlockedWithoutAddress);
    }
    // Special-purpose IPv6 answers do not spoil the IPv4 result.
    for (const auto& address : {v6({}, 0), v6({}, 1), v6({0xfe80}), v6({0xfd00}),
                                v6({0x64, 0xff9b, 0, 0, 0, 0, 0x5505})}) {
        auto samples = blocking_round();
        for (const Sample target : kTargets) {
            samples[target].system[kV6] = reply({address});
        }
        CHECK(evaluate_round(samples).addresses[kV4] == kBlock4);
        CHECK(!evaluate_round(samples).addresses[kV6]);
    }
    // Server errors and dropped queries say nothing.
    for (const auto kind : {ReplyKind::Failed, ReplyKind::None}) {
        auto samples = blocking_round();
        for (const Sample target : kTargets) {
            samples[target].system = {reply(kind), reply(kind)};
        }
        CHECK(result_of(samples) == LearnResult::InsufficientEvidence);
    }
}

void test_captive_portal_is_not_learned() {
    // Every name leads to the portal, on a public or a private address.
    for (const auto& portal : {kBlock4, v4(10, 0, 0, 1), v4(192, 168, 4, 1)}) {
        auto samples = blocking_round();
        for (auto& sample : samples) {
            sample.system = {reply({portal}), reply({})};
        }
        CHECK(result_of(samples) == LearnResult::CaptivePortal);
        // DoH does not work before the login either.
        for (auto& sample : samples) {
            sample.doh = {};
        }
        CHECK(result_of(samples) == LearnResult::CaptivePortal);
        samples.resize(3);
        CHECK(result_of(samples) == LearnResult::CaptivePortal);
    }
    // One of the controls is on the portal's allowlist.
    auto samples = blocking_round();
    samples[kMicrosoft].system[kV4] = reply({kBlock4});
    CHECK(result_of(samples) == LearnResult::CaptivePortal);
    // Both are, but names that do not exist still lead to the portal.
    samples = blocking_round();
    samples[kMissing].system[kV4] = reply({kBlock4});
    CHECK(result_of(samples) == LearnResult::CaptivePortal);
    // A resolver that sends only mistyped names to a search page still blocks normally.
    samples[kMissing].system[kV4] = reply({kOther4});
    CHECK(result_of(samples) == LearnResult::Candidate);
    // A redirect that affects only IPv6.
    samples = blocking_round();
    samples[kMissing].system[kV6] = reply({kBlock6});
    CHECK(evaluate_round(samples).addresses[kV4] == kBlock4);
    CHECK(!evaluate_round(samples).addresses[kV6]);
}

void test_missing_evidence() {
    CHECK(result_of({}) == LearnResult::NoReply);

    auto samples = blocking_round(); // No internet.
    for (auto& sample : samples) {
        sample.system = {};
        sample.doh = {};
    }
    CHECK(result_of(samples) == LearnResult::NoReply);

    samples = blocking_round();
    for (auto& sample : samples) {
        sample.doh = {reply(ReplyKind::Failed), reply(ReplyKind::Failed)};
    }
    CHECK(result_of(samples) == LearnResult::DohUnavailable);
    samples.resize(3); // The prober gave up on DoH early.
    CHECK(result_of(samples) == LearnResult::DohUnavailable);

    // DoH has to work for enough of the names, with public addresses.
    for (const auto& doh : {reply(ReplyKind::Failed), reply({}), reply({v4(10, 0, 0, 1)})}) {
        samples = blocking_round();
        samples[kDiscord].doh[kV4] = doh;
        samples[kRoblox].doh[kV4] = doh;
        CHECK(result_of(samples) == LearnResult::InsufficientEvidence);
    }

    // Without working controls a captive portal cannot be ruled out.
    for (const auto kind : {ReplyKind::None, ReplyKind::Failed, ReplyKind::NxDomain, ReplyKind::Empty}) {
        samples = blocking_round();
        samples[kCloudflare].system[kV4] = reply(kind);
        CHECK(result_of(samples) == LearnResult::InsufficientEvidence);
    }
    samples = blocking_round();
    samples.erase(samples.begin(), samples.begin() + 3);
    CHECK(result_of(samples) == LearnResult::InsufficientEvidence);

    // The IPv6 half of a control failed. Many resolvers return no AAAA at all, though.
    samples = blocking_round();
    samples[kCloudflare].system[kV6] = reply(ReplyKind::None);
    CHECK(evaluate_round(samples).addresses[kV4] == kBlock4);
    CHECK(!evaluate_round(samples).addresses[kV6]);
    samples[kCloudflare].system[kV6] = reply({});
    CHECK(evaluate_round(samples).addresses[kV6] == kBlock6);

    // An IPv6 address counts only for names whose IPv4 address is a block page.
    samples = blocking_round();
    samples[kDiscord].system[kV4] = samples[kDiscord].doh[kV4];
    samples[kRoblox].doh[kV6] = reply(ReplyKind::Failed);
    CHECK(evaluate_round(samples).addresses[kV4] == kBlock4);
    CHECK(!evaluate_round(samples).addresses[kV6]);
}

void test_unblocked_connection() {
    auto samples = blocking_round();
    for (const Sample target : kTargets) {
        samples[target].system = samples[target].doh;
    }
    CHECK(result_of(samples) == LearnResult::NotBlocked);
}

RoundDecision found(std::optional<BlockAddress> address4, std::optional<BlockAddress> address6 = {}) {
    return {LearnResult::Candidate, {address4, address6}, {}};
}

// Runs the next planned round and returns the time at which it ended.
Learner::TimePoint run_round(Learner& learner, const RoundDecision& decision) {
    const auto now = learner.next_round();
    CHECK(learner.round_due(now));
    CHECK(!learner.round_due(now - 1ms));
    const auto token = learner.begin_round(now);
    CHECK(!learner.round_due(now + 24h));
    learner.finish_round(token, decision, now);
    return now;
}

const Learner::TimePoint kStart{1000h};

void check_nothing_learned(const Learner& learner, Learner::TimePoint now) {
    CHECK(!learner.learned(AddressFamily::V4, now) && !learner.learned(AddressFamily::V6, now));
    CHECK(learner.status(now).learned == 0);
}

void test_learning_needs_two_rounds() {
    Learner learner;
    CHECK(!learner.round_due(kStart)); // Nothing is planned before restart().
    learner.restart(kStart);
    CHECK(learner.next_round() == kStart + Learner::kSettleDelay);
    CHECK(learner.status(kStart).state == LearnState::Waiting);
    CHECK(learner.status(kStart).last_result == LearnResult::None);

    auto now = run_round(learner, found(kBlock4, kBlock6));
    check_nothing_learned(learner, now);
    CHECK(learner.status(now).state == LearnState::Confirming);
    CHECK(learner.status(now).last_result == LearnResult::Candidate);
    CHECK(learner.next_round() == now + Learner::kConfirmDelay);

    // The families are confirmed separately.
    now = run_round(learner, found(kBlock4));
    CHECK(learner.learned(AddressFamily::V4, now) == kBlock4);
    CHECK(!learner.learned(AddressFamily::V6, now));
    CHECK(learner.status(now).state == LearnState::Learned);
    CHECK(learner.status(now).last_result == LearnResult::Learned);
    CHECK(learner.status(now).learned == 1);
    CHECK(learner.next_round() == now + Learner::kReverifyInterval);

    now = run_round(learner, found(kBlock4, kBlock6));
    CHECK(learner.status(now).learned == 1);
    now = run_round(learner, found(kBlock4, kBlock6));
    CHECK(learner.learned(AddressFamily::V6, now) == kBlock6);
    CHECK(learner.status(now).learned == 2);

    // A second round that follows too quickly does not count as a confirmation.
    learner.restart(now);
    learner.finish_round(learner.begin_round(now), found(kBlock4), now);
    learner.finish_round(learner.begin_round(now + 1s), found(kBlock4), now + 1s);
    check_nothing_learned(learner, now + 1s);

    // An interrupted series starts again.
    learner.restart(now + 2h);
    run_round(learner, found(kBlock4));
    run_round(learner, {LearnResult::NoReply, {}});
    now = run_round(learner, found(kBlock4));
    check_nothing_learned(learner, now);
}

void test_changing_address_is_not_learned() {
    Learner learner;
    learner.restart(kStart);
    run_round(learner, found(kBlock4));
    for (int i = 0; i < 8; ++i) {
        const auto now = run_round(learner, found(i % 2 ? kBlock4 : kOther4));
        check_nothing_learned(learner, now);
        CHECK(learner.next_round() - now >= Learner::kFirstRetry);
    }
}

Learner::TimePoint learn(Learner& learner) {
    learner.restart(kStart);
    run_round(learner, found(kBlock4, kBlock6));
    const auto now = run_round(learner, found(kBlock4, kBlock6));
    CHECK(learner.status(now).learned == 2);
    return now;
}

void test_expiry_and_reverification() {
    Learner learner;
    auto now = learn(learner);
    const auto first = now;
    CHECK(learner.learned(AddressFamily::V4, first + Learner::kLifetime - 1ms));
    check_nothing_learned(learner, first + Learner::kLifetime);
    CHECK(learner.status(first + Learner::kLifetime).state == LearnState::Waiting);

    // Each confirmation extends the lifetime by itself.
    now = run_round(learner, found(kBlock4));
    CHECK(learner.learned(AddressFamily::V4, now + Learner::kLifetime - 1ms) == kBlock4);
    CHECK(!learner.learned(AddressFamily::V6, first + Learner::kLifetime));

    // Rounds without a result keep the entry, but only until it expires.
    const auto expires = now + Learner::kLifetime;
    while (learner.next_round() < expires) {
        now = run_round(learner, {LearnResult::DohUnavailable, {}});
        CHECK(learner.learned(AddressFamily::V4, now) == kBlock4);
    }
    now = run_round(learner, found(kBlock4));
    check_nothing_learned(learner, now); // Expired, so two rounds are needed again.

    // A new address replaces the old one only after its own confirmation.
    now = learn(learner);
    now = run_round(learner, found(kOther4));
    CHECK(learner.learned(AddressFamily::V4, now) == kBlock4);
    now = run_round(learner, found(kOther4));
    CHECK(learner.learned(AddressFamily::V4, now) == kOther4);

    for (const auto result : {LearnResult::NotBlocked, LearnResult::CaptivePortal, LearnResult::SharedHosting,
                              LearnResult::KnownAddress, LearnResult::BlockedWithoutAddress}) {
        Learner other;
        now = learn(other);
        now = run_round(other, {result, {}});
        check_nothing_learned(other, now);
        CHECK(other.status(now).last_result == result);
    }
}

void test_network_change() {
    Learner learner;
    auto now = learn(learner) + 1s;
    learner.network_changed(now);
    check_nothing_learned(learner, now);
    CHECK(learner.status(now).last_result == LearnResult::NetworkChanged);
    CHECK(learner.status(now).state == LearnState::Waiting);
    CHECK(learner.next_round() == now + Learner::kSettleDelay);

    // A candidate of the old network is forgotten, too.
    run_round(learner, found(kBlock4));
    now = learner.next_round();
    learner.network_changed(now);
    now = run_round(learner, found(kBlock4));
    check_nothing_learned(learner, now);

    // A round that was running during the change is discarded.
    now = learner.next_round();
    const auto token = learner.begin_round(now);
    CHECK(learner.status(now).state == LearnState::Probing);
    learner.network_changed(now + 1s);
    learner.finish_round(token, found(kBlock4), now + 2s);
    check_nothing_learned(learner, now + 2s);
    CHECK(learner.status(now + 2s).last_result == LearnResult::NetworkChanged);
    CHECK(learner.next_round() == now + 1s + Learner::kSettleDelay);
}

constexpr auto kSite = "\7example\3org\0"sv;
constexpr auto kProbeSite = "\7discord\3com\0"sv;

void test_doh_has_the_last_word() {
    Learner learner;
    auto now = learn(learner);
    const std::vector<BlockAddress> real{v4(128, 116, 21, 3), v4(128, 116, 21, 4)};
    const std::vector<BlockAddress> same{v4(128, 116, 21, 3), kBlock4};
    CHECK(learner.may_replace(kSite, kBlock4, real, now));
    CHECK(learner.may_replace(kSite, kBlock6, {}, now)); // The name has no AAAA record.
    CHECK(!learner.may_replace(kSite, kOther4, real, now)); // Not learned.
    CHECK(!learner.may_replace(kSite, kBlock4, real, now + Learner::kLifetime));

    // Anyone can point a name of their own at the block page. That affects only this name.
    CHECK(!learner.may_replace(kSite, kBlock4, same, now));
    CHECK(learner.learned(AddressFamily::V4, now) == kBlock4);
    CHECK(learner.status(now).last_result == LearnResult::Learned);
    CHECK(learner.may_replace("\5other\3org\0"sv, kBlock4, real, now));

    // A probe is running while DoH returns the address for a probe name.
    const auto start = learner.next_round();
    const auto token = learner.begin_round(start);
    CHECK(!learner.may_replace(kProbeSite, kBlock4, same, start));
    CHECK(!learner.learned(AddressFamily::V4, start));
    CHECK(learner.learned(AddressFamily::V6, start) == kBlock6);
    CHECK(learner.status(start).last_result == LearnResult::Rejected);
    CHECK(!learner.may_replace(kSite, kBlock4, real, start)); // Replies that were still queued.
    learner.finish_round(token, found(kBlock4), start + 1s);
    CHECK(!learner.learned(AddressFamily::V4, start + 1s));

    // Not learned again during the cooldown, but the probing goes on slowly.
    now = start + 1s;
    while (learner.next_round() < start + Learner::kRejectCooldown) {
        now = run_round(learner, found(kBlock4));
        CHECK(!learner.learned(AddressFamily::V4, now));
        CHECK(learner.next_round() - now >= 1min || learner.next_round() >= start + Learner::kRejectCooldown);
    }
    CHECK(learner.status(now).last_result == LearnResult::Rejected ||
          learner.status(now).last_result == LearnResult::Learned);
    now = run_round(learner, found(kBlock4));
    CHECK(!learner.learned(AddressFamily::V4, now));
    now = run_round(learner, found(kBlock4));
    CHECK(learner.learned(AddressFamily::V4, now) == kBlock4);

    // Another network has its own block page.
    CHECK(!learner.may_replace(kProbeSite, kBlock4, same, now));
    learner.network_changed(now);
    run_round(learner, found(kBlock4));
    now = run_round(learner, found(kBlock4));
    CHECK(learner.learned(AddressFamily::V4, now) == kBlock4);
}

void test_probe_disproves_learned_address() {
    // Every address that DoH gives for a probe name is reported, whatever the result.
    auto samples = blocking_round();
    samples[kWattpad].doh[kV4] = reply({kBlock4});
    samples.erase(samples.begin()); // Too little evidence for anything else.
    samples[0].system = {};
    const auto decision = evaluate_round(samples);
    CHECK(decision.result == LearnResult::InsufficientEvidence);
    CHECK(std::ranges::count(decision.real, kBlock4) == 1);
    CHECK(std::ranges::count(decision.real, v4(128, 116, 21, 3)) == 1);

    Learner learner;
    learn(learner);
    auto now = run_round(learner, decision);
    CHECK(!learner.learned(AddressFamily::V4, now));
    CHECK(learner.learned(AddressFamily::V6, now) == kBlock6);
    CHECK(learner.status(now).last_result == LearnResult::Rejected);
    run_round(learner, found(kBlock4));
    now = run_round(learner, found(kBlock4));
    CHECK(!learner.learned(AddressFamily::V4, now)); // Cooldown.

    // Without a match nothing is dropped.
    learn(learner);
    now = run_round(learner, {LearnResult::InsufficientEvidence, {}, {kOther4}});
    CHECK(learner.status(now).learned == 2);
}

void test_rate_limit() {
    // Retries slow down.
    Learner learner;
    learner.restart(kStart);
    auto previous = 0ns;
    for (int i = 0; i < 10; ++i) {
        const auto now = run_round(learner, {LearnResult::DohUnavailable, {}});
        const auto delay = learner.next_round() - now;
        CHECK(delay >= previous && delay >= Learner::kFirstRetry && delay <= Learner::kMaxRetry);
        previous = delay;
    }
    CHECK(previous == Learner::kMaxRetry);
    CHECK(learner.status(kStart).state == LearnState::Waiting);

    // A connection without blocking is left alone.
    auto now = run_round(learner, {LearnResult::NotBlocked, {}});
    CHECK(learner.next_round() == now + Learner::kIdleInterval);
    CHECK(learner.status(now).state == LearnState::Idle);

    // Waiting for a network is not a round.
    learner.restart(now);
    learner.postpone(LearnResult::NoNetwork, now);
    CHECK(learner.status(now).last_result == LearnResult::NoNetwork);
    CHECK(learner.next_round() == now + Learner::kFirstRetry);

    // Neither is leaving a connection with DNS servers of the user's choice alone.
    learner.restart(now);
    learner.postpone(LearnResult::ManualDns, now);
    CHECK(learner.status(now).state == LearnState::Idle);
    CHECK(std::string_view(to_string(learner.status(now).last_result)) == "manual_dns");
    check_nothing_learned(learner, now);

    // The hourly limit holds while the network keeps changing, and across restarts.
    std::vector<Learner::TimePoint> rounds;
    now += 24h;
    learner.restart(now);
    while (rounds.size() < 100) {
        now += 1s;
        if (learner.round_due(now)) {
            rounds.push_back(now);
            const auto token = learner.begin_round(now);
            if (rounds.size() % 3 == 0) {
                learner.finish_round(token, found(kBlock4), now);
            } else if (rounds.size() % 3 == 1) {
                learner.network_changed(now);
            } else {
                learner.restart(now);
            }
        }
    }
    for (std::size_t i = Learner::kMaxRoundsPerHour; i < rounds.size(); ++i) {
        CHECK(rounds[i] - rounds[i - Learner::kMaxRoundsPerHour] >= 1h);
    }
}

Message dns_reply(std::string_view wire_name, uint16_t type, uint8_t rcode,
                  const std::vector<BlockAddress>& addresses) {
    Message message{0x12, 0x34, 0x81, static_cast<uint8_t>(0x80 | rcode), 0, 1, 0,
                    static_cast<uint8_t>(addresses.size()), 0, 0, 0, 0};
    message.insert(message.end(), wire_name.begin(), wire_name.end());
    message.insert(message.end(), {0, static_cast<uint8_t>(type), 0, 1});
    for (const auto& address : addresses) {
        message.insert(message.end(), {0xc0, 12, 0, static_cast<uint8_t>(address.size == 4 ? 1 : 28), 0, 1,
                                       0, 0, 0, 60, 0, address.size});
        message.insert(message.end(), address.view().begin(), address.view().end());
    }
    return message;
}

void test_system_replies() {
    using namespace dns_wire;
    const auto read = [](const Message& message, uint16_t type = kTypeA, uint16_t id = 0x1234) {
        return read_system_reply(message, kSite, type, id);
    };
    auto message = dns_reply(kSite, kTypeA, 0, {kBlock4, kBlock4, kOther4});
    auto parsed = read(message);
    CHECK(parsed && parsed->kind == ReplyKind::Addresses);
    CHECK(parsed && parsed->addresses == (std::vector{kBlock4, kOther4}));
    message.insert(message.end(), {0, 0xff});
    CHECK(read(message) && read(message)->kind == ReplyKind::Addresses); // Padding is harmless.

    // A built-in block address has to be reported, unlike in a DoH reply.
    message = dns_reply(kSite, kTypeA, 0, {v4(195, 175, 254, 2)});
    CHECK(read(message) && read(message)->kind == ReplyKind::Addresses);
    CHECK(!parse_address_reply(message, kSite, kTypeA, {.id = 0x1234}));

    message = dns_reply(kSite, kTypeAAAA, 0, {kBlock6});
    parsed = read(message, kTypeAAAA);
    CHECK(parsed && parsed->addresses == std::vector{kBlock6});
    message[7] = 0;
    message.resize(message.size() - 28);
    CHECK(read(message, kTypeAAAA) && read(message, kTypeAAAA)->kind == ReplyKind::Empty);

    // Replies to something else are ignored; the prober keeps waiting.
    message = dns_reply(kSite, kTypeA, 0, {kBlock4});
    CHECK(!read(message, kTypeA, 0x1235));
    CHECK(!read(message, kTypeAAAA));
    CHECK(!read_system_reply(message, "\7example\3net\0"sv, kTypeA, 0x1234));
    message[2] = 1; // A query, not a reply.
    CHECK(!read(message));
    CHECK(!read({}));

    CHECK(read(dns_reply(kSite, kTypeA, 3, {}))->kind == ReplyKind::NxDomain);
    CHECK(read(dns_reply(kSite, kTypeA, 2, {}))->kind == ReplyKind::Failed);
    CHECK(read(dns_reply(kSite, kTypeA, 5, {}))->kind == ReplyKind::Failed);
    message = dns_reply(kSite, kTypeA, 0, {kBlock4});
    message[2] = 0x83; // Truncated.
    CHECK(read(message)->kind == ReplyKind::Failed);
    message = dns_reply(kSite, kTypeA, 0, {kBlock4});
    message.pop_back();
    CHECK(read(message)->kind == ReplyKind::Failed);
}

Message datagram(const Message& dns) {
    Message packet(20);
    packet[0] = 0x45;
    packet[3] = static_cast<uint8_t>(28 + dns.size());
    packet[8] = 64;
    packet[9] = 17;
    packet[12] = packet[16] = 192;
    packet[15] = 1;
    packet[19] = 2;
    packet.insert(packet.end(), {0, 53, 0xc0, 0x23, 0, static_cast<uint8_t>(8 + dns.size()), 0, 0});
    packet.insert(packet.end(), dns.begin(), dns.end());
    return packet;
}

// A fixer with a learned address, a fake DoH and a recorder instead of the driver. The
// prober waits longer than any of these tests before its first round.
struct FixerHarness {
    explicit FixerHarness(DnsFixerOptions::Lookup lookup, bool learning = true)
        : fixer(true, log, profile_bit(Profile::Discord), {learning, std::move(lookup)}) {
        fixer.start([this](const uint8_t* bytes, uint32_t size, const void*) {
            std::lock_guard lock(mutex);
            sent.emplace_back(bytes, bytes + size);
            return true;
        });
        auto& learner = fixer.block_learner();
        const auto past = Learner::Clock::now() - 1min;
        for (const auto at : {past, past + Learner::kConfirmDelay}) {
            learner.finish_round(learner.begin_round(at), found(kBlock4, kBlock6), at);
        }
        CHECK(learned() == 2);
    }

    bool handle(const Message& packet) {
        return fixer.try_handle_response(packet.data(), static_cast<uint32_t>(packet.size()), &address);
    }

    uint32_t learned() { return fixer.block_learner().status(Learner::Clock::now()).learned; }

    EngineStatsSnapshot stats() {
        EngineStatsSnapshot result{};
        fixer.populate_stats(result);
        return result;
    }

    // Waits for the workers, then returns everything that was sent.
    std::vector<Message> wait_for(std::size_t count) {
        const auto deadline = Learner::Clock::now() + 5s;
        for (;;) {
            {
                std::lock_guard lock(mutex);
                if (sent.size() >= count || Learner::Clock::now() >= deadline) {
                    return sent;
                }
            }
            std::this_thread::sleep_for(1ms);
        }
    }

    EngineLog log{std::filesystem::path{}};
    WINDIVERT_ADDRESS address{};
    std::mutex mutex;
    std::vector<Message> sent;
    DnsFixer fixer;
};

dns_wire::AnswerSet answer_set(const std::vector<BlockAddress>& addresses) {
    dns_wire::AnswerSet answers;
    answers.ttl = 60;
    for (const auto& address : addresses) {
        answers.addresses[answers.count++] = address.bytes;
    }
    return answers;
}

void test_learned_reply_is_replaced() {
    const auto real4 = v4(93, 184, 1, 1);
    const auto real6 = v6({0x2606, 0x2800}, 7);
    for (const uint16_t type : {dns_wire::kTypeA, dns_wire::kTypeAAAA}) {
        const bool ipv6 = type == dns_wire::kTypeAAAA;
        const auto real = ipv6 ? real6 : real4;
        FixerHarness harness([&](std::string_view name, uint16_t asked) {
            CHECK(name == kSite && asked == type);
            return std::optional(answer_set({real}));
        });
        CHECK(harness.handle(datagram(dns_reply(kSite, type, 0, {ipv6 ? kBlock6 : kBlock4}))));
        const auto sent = harness.wait_for(1);
        const auto expected = dns_reply(kSite, type, 0, {real});
        CHECK(sent.size() == 1 && sent[0].size() == 28 + expected.size() &&
              std::equal(expected.begin(), expected.end(), sent[0].begin() + 28));
        harness.fixer.stop();
        const auto stats = harness.stats();
        CHECK(stats.dns_poison_replaced == 1 && stats.dns_poison_dropped == 0);
        CHECK(harness.learned() == 2);
    }

    // DoH says that the name has no AAAA record.
    FixerHarness harness([](std::string_view, uint16_t) { return std::optional(answer_set({})); });
    CHECK(harness.handle(datagram(dns_reply(kSite, dns_wire::kTypeAAAA, 0, {kBlock6}))));
    const auto sent = harness.wait_for(1);
    const auto expected = dns_reply(kSite, dns_wire::kTypeAAAA, 0, {});
    CHECK(sent.size() == 1 && sent[0].size() == 28 + expected.size() &&
          std::equal(expected.begin(), expected.end(), sent[0].begin() + 28));
}

void test_learned_reply_falls_back_to_the_original() {
    const auto original = datagram(dns_reply(kSite, dns_wire::kTypeA, 0, {kBlock4}));

    // DoH returns the same address: deliver the reply, but still replace it for other names.
    {
        FixerHarness harness([](std::string_view, uint16_t) {
            return std::optional(answer_set({v4(93, 184, 1, 1), kBlock4}));
        });
        CHECK(std::string_view(harness.stats().dns_learning_state) == "learned");
        CHECK(harness.stats().dns_learned_addresses == 2);
        CHECK(harness.handle(original));
        CHECK(harness.wait_for(1) == std::vector<Message>{original});
        CHECK(harness.learned() == 2);
        CHECK(harness.handle(original));
        CHECK(harness.wait_for(2) == (std::vector<Message>{original, original}));

        // For a probe name it shows that the address was learned wrongly.
        const auto probe = datagram(dns_reply(kProbeSite, dns_wire::kTypeA, 0, {kBlock4}));
        CHECK(harness.handle(probe));
        CHECK(harness.wait_for(3) == (std::vector<Message>{original, original, probe}));
        CHECK(harness.learned() == 1);
        CHECK(std::string_view(harness.stats().dns_learning_result) == "rejected");
        CHECK(!harness.handle(original)); // The caller delivers it at once now.
        harness.fixer.stop();
        CHECK(harness.stats().dns_poison_replaced == 0 && harness.stats().dns_poison_dropped == 0);
        CHECK(std::string_view(harness.stats().dns_learning_state) == "disabled");
    }
    // DoH does not answer: deliver the reply and keep the address.
    {
        FixerHarness harness([](std::string_view, uint16_t) { return std::nullopt; });
        CHECK(harness.handle(original));
        CHECK(harness.wait_for(1) == std::vector<Message>{original});
        CHECK(harness.learned() == 2);
        CHECK(harness.stats().dns_poison_dropped == 0);
    }
    // The network changes while DoH is being asked.
    {
        FixerHarness* running = nullptr;
        FixerHarness harness([&](std::string_view, uint16_t) {
            running->fixer.block_learner().network_changed(Learner::Clock::now());
            return std::optional(answer_set({v4(93, 184, 1, 1)}));
        });
        running = &harness;
        CHECK(harness.handle(original));
        CHECK(harness.wait_for(1) == std::vector<Message>{original});
    }
    // Stopping delivers the reply in progress and everything queued behind it.
    {
        std::promise<void> release;
        auto released = release.get_future().share();
        std::atomic<int> lookups{0};
        FixerHarness harness([&](std::string_view, uint16_t) {
            ++lookups;
            released.wait();
            return std::optional(answer_set({v4(93, 184, 1, 1)}));
        });
        CHECK(harness.handle(original));
        CHECK(harness.handle(original));
        CHECK(harness.handle(datagram(dns_reply(kSite, dns_wire::kTypeA, 0, {v4(195, 175, 254, 2)}))));
        // The built-in address has a worker of its own; the second learned one has to wait.
        const auto deadline = Learner::Clock::now() + 5s;
        while (lookups < 2 && Learner::Clock::now() < deadline) {
            std::this_thread::sleep_for(1ms);
        }
        std::thread stopper([&] { harness.fixer.stop(); });
        // stop() marks the fixer as inactive before it waits for the worker.
        while (std::string_view(harness.stats().dns_learning_state) != "disabled") {
            std::this_thread::sleep_for(1ms);
        }
        release.set_value();
        stopper.join();
        CHECK(lookups == 2);
        CHECK(harness.sent == (std::vector<Message>{original, original}));
        CHECK(harness.stats().dns_poison_dropped == 1); // The built-in address is never delivered.
        CHECK(harness.stats().dns_poison_replaced == 0);
    }
}

// Slow lookups for learned addresses must not cost a reply with a built-in address.
void test_built_in_replies_do_not_wait() {
    constexpr auto other = "\5other\3org\0"sv;
    const auto learned = datagram(dns_reply(kSite, dns_wire::kTypeA, 0, {kBlock4}));
    const auto built_in = datagram(dns_reply(other, dns_wire::kTypeA, 0, {v4(195, 175, 254, 2)}));
    std::promise<void> release;
    auto released = release.get_future().share();
    FixerHarness harness([&](std::string_view name, uint16_t) {
        if (name == kSite) {
            released.wait();
            return std::optional<dns_wire::AnswerSet>{};
        }
        return std::optional(answer_set({v4(93, 184, 1, 1)}));
    });
    std::size_t held = 0;
    while (held < 1000 && harness.handle(learned)) {
        ++held;
    }
    CHECK(held >= 32 && held <= 33); // Then the caller delivers the original at once.
    CHECK(harness.handle(built_in));
    const auto sent = harness.wait_for(1);
    const auto expected = dns_reply(other, dns_wire::kTypeA, 0, {v4(93, 184, 1, 1)});
    CHECK(sent.size() == 1 && sent[0].size() == 28 + expected.size() &&
          std::equal(expected.begin(), expected.end(), sent[0].begin() + 28));
    release.set_value();
    CHECK(harness.wait_for(1 + held).size() == 1 + held);
    CHECK(harness.stats().dns_poison_dropped == 0);
}

void test_learning_is_opt_in() {
    CHECK(!DnsFixerOptions{}.learning);
    std::atomic<int> lookups{0};
    FixerHarness harness([&](std::string_view, uint16_t) {
        ++lookups;
        return std::optional(answer_set({v4(93, 184, 1, 1)}));
    }, false);
    // Not even an address that is already known is replaced.
    CHECK(!harness.handle(datagram(dns_reply(kSite, dns_wire::kTypeA, 0, {kBlock4}))));
    CHECK(!harness.handle(datagram(dns_reply(kSite, dns_wire::kTypeAAAA, 0, {kBlock6}))));
    CHECK(std::string_view(harness.stats().dns_learning_state) == "disabled");
    CHECK(lookups == 0);

    // Built-in addresses are.
    CHECK(harness.handle(datagram(dns_reply(kSite, dns_wire::kTypeA, 0, {v4(195, 175, 254, 2)}))));
    CHECK(harness.wait_for(1).size() == 1);
    CHECK(harness.stats().dns_poison_replaced == 1 && lookups == 1);

    // Without the option no round is ever planned, so no probe is sent.
    EngineLog log{std::filesystem::path{}};
    for (const bool learning : {false, true}) {
        DnsFixer fixer(true, log, profile_bit(Profile::Discord), {.learning = learning});
        fixer.start([](const uint8_t*, uint32_t, const void*) { return true; });
        CHECK(fixer.block_learner().round_due(Learner::Clock::now() + 1h) == learning);
    }
}

// Reads from a private registry file, not from the settings of this computer.
void test_manual_dns_detection() {
    const auto directory = std::filesystem::temp_directory_path() /
                           ("sbypass-dns-test-" + std::to_string(GetCurrentProcessId()));
    std::filesystem::create_directory(directory);
    HKEY machine = nullptr;
    CHECK(RegLoadAppKeyW((directory / "hive").c_str(), &machine, KEY_ALL_ACCESS,
                         REG_PROCESS_APPKEY, 0) == ERROR_SUCCESS);
    if (machine) {
        const std::wstring services = L"SYSTEM\\CurrentControlSet\\Services\\";
        const std::wstring v4_key = services + L"Tcpip\\Parameters\\Interfaces\\{1}";
        const std::wstring v6_key = services + L"Tcpip6\\Parameters\\Interfaces\\{1}";
        const std::wstring policy = L"SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient";
        const auto set = [&](const std::wstring& key, const wchar_t* name, std::wstring_view text,
                             DWORD type = REG_SZ) {
            const std::wstring value(text);
            CHECK(RegSetKeyValueW(machine, key.c_str(), name, type, value.c_str(),
                                  static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t))) == ERROR_SUCCESS);
        };
        CHECK(has_manual_dns(machine, "{1}")); // Unknown adapter.
        set(v4_key, L"DhcpNameServer", L"192.168.1.1");
        CHECK(!has_manual_dns(machine, "{1}"));
        set(v4_key, L"NameServer", L"");
        set(v6_key, L"NameServer", L" ");
        set(policy, L"NameServer", L"");
        CHECK(!has_manual_dns(machine, "{1}"));
        for (const auto& key : {v4_key, v6_key, policy}) {
            set(key, L"NameServer", L"1.1.1.3,1.0.0.3");
            CHECK(has_manual_dns(machine, "{1}"));
            set(key, L"NameServer", std::wstring(2000, L'1'));
            CHECK(has_manual_dns(machine, "{1}")); // Too long to read.
            set(key, L"NameServer", L"", REG_BINARY);
            CHECK(has_manual_dns(machine, "{1}")); // Not a string.
            set(key, L"NameServer", L"");
            CHECK(!has_manual_dns(machine, "{1}"));
        }
        set(v4_key, L"ProfileNameServer", L"9.9.9.9"); // Set for one Wi-Fi network only.
        CHECK(has_manual_dns(machine, "{1}"));
        RegCloseKey(machine);
    }
    std::error_code ignored;
    std::filesystem::remove_all(directory, ignored);
}

// The server accepts connections, but never answers the TLS handshake.
void test_doh_lookup_is_cancelled_promptly() {
    WSADATA winsock{};
    CHECK(WSAStartup(MAKEWORD(2, 2), &winsock) == 0);
    const SOCKET listener = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in local{};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int size = sizeof(local);
    CHECK(::bind(listener, reinterpret_cast<const sockaddr*>(&local), size) == 0);
    CHECK(::listen(listener, 8) == 0);
    CHECK(::getsockname(listener, reinterpret_cast<sockaddr*>(&local), &size) == 0);

    EngineLog log{std::filesystem::path{}};
    std::atomic<bool> cancelled{false};
    std::atomic<int64_t> finished{0};
    const auto milliseconds = [] {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
            Learner::Clock::now().time_since_epoch()).count();
    };
    SOCKET client = INVALID_SOCKET;
    {
        DohClient doh(log, [&] { return cancelled.load(); }, {"127.0.0.1", "127.0.0.1", "127.0.0.1"},
                      ntohs(local.sin_port));
        std::thread worker([&] {
            CHECK(!doh.lookup(kSite, dns_wire::kTypeA, Learner::Clock::now() + 30s));
            finished = milliseconds();
        });
        fd_set readable;
        FD_ZERO(&readable);
        FD_SET(listener, &readable);
        const timeval limit{5, 0};
        const bool connected = ::select(0, &readable, nullptr, nullptr, &limit) == 1;
        CHECK(connected);
        if (connected) {
            client = ::accept(listener, nullptr, nullptr);
        }
        std::this_thread::sleep_for(100ms);
        CHECK(finished == 0); // Still waiting for the handshake.
        const auto stopped = milliseconds();
        cancelled = true;
        worker.join();
        CHECK(finished - stopped < 700); // Much less than the network timeout.
        CHECK(!doh.lookup(kSite, dns_wire::kTypeA, Learner::Clock::now() + 30s));

        // The deadline ends a lookup in the same way.
        cancelled = false;
        const auto started = milliseconds();
        CHECK(!doh.lookup(kSite, dns_wire::kTypeA, Learner::Clock::now() + 200ms));
        CHECK(milliseconds() - started < 900);
    }
    ::closesocket(client);
    ::closesocket(listener);
    WSACleanup();
}

// Neither server ever answers the TLS handshake. Both use the same port.
void test_doh_deadline_moves_to_the_next_resolver() {
    WSADATA winsock{};
    CHECK(WSAStartup(MAKEWORD(2, 2), &winsock) == 0);
    std::array<SOCKET, 2> listeners{};
    sockaddr_in local{};
    local.sin_family = AF_INET;
    for (std::size_t i = 0; i < listeners.size(); ++i) {
        listeners[i] = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        local.sin_addr.s_addr = htonl(INADDR_LOOPBACK + static_cast<u_long>(i));
        int size = sizeof(local);
        CHECK(::bind(listeners[i], reinterpret_cast<const sockaddr*>(&local), size) == 0);
        CHECK(::listen(listeners[i], 16) == 0);
        CHECK(::getsockname(listeners[i], reinterpret_cast<sockaddr*>(&local), &size) == 0);
    }
    std::vector<SOCKET> clients;
    // Index of the server that received connections since the last call, if only one did.
    const auto asked = [&]() -> std::optional<std::size_t> {
        std::optional<std::size_t> result;
        bool both = false;
        for (std::size_t i = 0; i < listeners.size(); ++i) {
            for (;;) {
                fd_set readable;
                FD_ZERO(&readable);
                FD_SET(listeners[i], &readable);
                const timeval now{0, 0};
                if (::select(0, &readable, nullptr, nullptr, &now) != 1) {
                    break;
                }
                clients.push_back(::accept(listeners[i], nullptr, nullptr));
                both = both || (result && *result != i);
                result = i;
            }
        }
        return both ? std::nullopt : result;
    };
    EngineLog log{std::filesystem::path{}};
    {
        TimePoint cancel_at = TimePoint::max();
        DohClient doh(log, [&] { return SteadyClock::now() >= cancel_at; },
                      {"127.0.0.1", "127.0.0.2", "127.0.0.2"}, ntohs(local.sin_port));
        const auto look_up = [&](std::chrono::milliseconds time) {
            CHECK(!doh.lookup(kSite, dns_wire::kTypeA, SteadyClock::now() + time));
            return asked();
        };
        constexpr auto kFullTimeout = std::chrono::milliseconds(kDohIoTimeoutMs + 30);
        // Too short to blame the resolver.
        CHECK(look_up(300ms) == 0u);
        // Being cancelled says nothing about it either, however long it took.
        cancel_at = SteadyClock::now() + kFullTimeout;
        CHECK(look_up(kFullTimeout) == 0u);
        cancel_at = TimePoint::max();
        CHECK(look_up(kFullTimeout) == 0u);
        // Now it has used up a full timeout, so the next lookup starts with another one.
        CHECK(look_up(300ms) == 1u);
    }
    for (const auto socket : clients) {
        ::closesocket(socket);
    }
    for (const auto socket : listeners) {
        ::closesocket(socket);
    }
    WSACleanup();
}

void test_unrelated_replies_are_untouched() {
    FixerHarness harness([](std::string_view, uint16_t) {
        CHECK(false);
        return std::nullopt;
    });
    CHECK(!harness.handle(datagram(dns_reply(kSite, dns_wire::kTypeA, 0, {kOther4}))));
    CHECK(!harness.handle(datagram(dns_reply(kSite, dns_wire::kTypeA, 0, {}))));
    CHECK(!harness.handle(datagram(dns_reply(kSite, dns_wire::kTypeA, 3, {}))));
    CHECK(!harness.handle(datagram(dns_reply(kSite, 65, 0, {kBlock4})))); // HTTPS record query
    CHECK(!harness.handle(datagram(dns_reply(kSite, dns_wire::kTypeAAAA, 0, {kBlock4}))));
    auto truncated = datagram(dns_reply(kSite, dns_wire::kTypeA, 0, {kBlock4}));
    truncated.back() = 0;
    CHECK(!harness.handle(truncated));
    harness.fixer.block_learner().network_changed(Learner::Clock::now());
    CHECK(!harness.handle(datagram(dns_reply(kSite, dns_wire::kTypeA, 0, {kBlock4}))));
    harness.fixer.set_enabled(false);
    CHECK(std::string_view(harness.stats().dns_learning_state) == "disabled");
    CHECK(harness.wait_for(0).empty());
}

struct Registrar {
    Registrar() {
        using sbypass_test::register_test;
        register_test("probe_names", &test_probe_names);
        register_test("round_plan", &test_round_plan);
        register_test("three_names_are_enough", &test_three_names_are_enough);
        register_test("address_classes", &test_address_classes);
        register_test("block_page_is_found", &test_block_page_is_found);
        register_test("built_in_address_is_not_learned", &test_built_in_address_is_not_learned);
        register_test("too_few_owners", &test_too_few_owners);
        register_test("shared_hosting_is_not_learned", &test_shared_hosting_is_not_learned);
        register_test("blocking_without_an_address", &test_blocking_without_an_address);
        register_test("captive_portal_is_not_learned", &test_captive_portal_is_not_learned);
        register_test("missing_evidence", &test_missing_evidence);
        register_test("unblocked_connection", &test_unblocked_connection);
        register_test("learning_needs_two_rounds", &test_learning_needs_two_rounds);
        register_test("changing_address_is_not_learned", &test_changing_address_is_not_learned);
        register_test("expiry_and_reverification", &test_expiry_and_reverification);
        register_test("network_change", &test_network_change);
        register_test("doh_has_the_last_word", &test_doh_has_the_last_word);
        register_test("probe_disproves_learned_address", &test_probe_disproves_learned_address);
        register_test("rate_limit", &test_rate_limit);
        register_test("system_replies", &test_system_replies);
        register_test("learned_reply_is_replaced", &test_learned_reply_is_replaced);
        register_test("learned_reply_falls_back_to_the_original",
                      &test_learned_reply_falls_back_to_the_original);
        register_test("built_in_replies_do_not_wait", &test_built_in_replies_do_not_wait);
        register_test("learning_is_opt_in", &test_learning_is_opt_in);
        register_test("manual_dns_detection", &test_manual_dns_detection);
        register_test("doh_lookup_is_cancelled_promptly", &test_doh_lookup_is_cancelled_promptly);
        register_test("doh_deadline_moves_to_the_next_resolver",
                      &test_doh_deadline_moves_to_the_next_resolver);
        register_test("unrelated_replies_are_untouched", &test_unrelated_replies_are_untouched);
    }
};

const Registrar kRegistrar;

} // namespace
