#include "sdpi/dns_block_learner.hpp"

#include "sdpi/dns_answer.hpp"

#include <algorithm>
#include <random>
#include <utility>

namespace discorddpi {
namespace {

using namespace std::string_view_literals;

constexpr std::size_t kV4 = static_cast<std::size_t>(AddressFamily::V4);
constexpr std::size_t kV6 = static_cast<std::size_t>(AddressFamily::V6);

// One address for this many unrelated owners is a block page ...
constexpr std::size_t kMinOwners = 3;
// ... unless all of them could sit behind the same front end.
constexpr std::size_t kMinHosts = 2;

// All four were blocked by court or regulator order in Turkey when this list was made
// (2026-12), and none is sensitive to look up. They belong to four companies on three
// hosting networks: Discord and Pastebin use Cloudflare, Roblox its own network, Wattpad
// Amazon CloudFront. Any three are enough, so one of them may be unblocked or go offline.
constexpr ProbeName kProbeNames[] = {
    {"\3www\12cloudflare\3com\0"sv, ProbeRole::Control},
    {"\3www\11microsoft\3com\0"sv, ProbeRole::Control},
    {"\11dns-check\7invalid\0"sv, ProbeRole::Missing},
    {"\7discord\3com\0"sv, ProbeRole::Blocked},
    {"\3www\6roblox\3com\0"sv, ProbeRole::Blocked},
    {"\3www\7wattpad\3com\0"sv, ProbeRole::Blocked},
    {"\10pastebin\3com\0"sv, ProbeRole::Blocked},
};

struct Prefix {
    std::array<uint8_t, 6> bytes;
    uint8_t bits;
};

bool in_prefix(std::span<const uint8_t> address, const Prefix& prefix) noexcept {
    const std::size_t whole = prefix.bits / 8;
    if (!std::equal(prefix.bytes.begin(), prefix.bytes.begin() + whole, address.begin())) {
        return false;
    }
    const unsigned rest = prefix.bits % 8;
    return rest == 0 || ((address[whole] ^ prefix.bytes[whole]) >> (8 - rest)) == 0;
}

template <std::size_t Count>
bool in_any_prefix(std::span<const uint8_t> address, const Prefix (&prefixes)[Count]) noexcept {
    return std::ranges::any_of(prefixes, [&](const Prefix& p) { return in_prefix(address, p); });
}

// IANA special-purpose registry, multicast and reserved space.
constexpr Prefix kSpecialV4[] = {
    {{0}, 8},
    {{10}, 8},
    {{100, 64}, 10}, // Carrier NAT
    {{127}, 8},
    {{169, 254}, 16},
    {{172, 16}, 12},
    {{192, 0, 0}, 24},
    {{192, 0, 2}, 24},
    {{192, 88, 99}, 24},
    {{192, 168}, 16},
    {{198, 18}, 15}, // Also the made-up answers of local proxies
    {{198, 51, 100}, 24},
    {{203, 0, 113}, 24},
    {{224}, 3}, // Multicast, reserved and broadcast
};

// Everything outside 2000::/3 is special as well, including NAT64 and mapped IPv4.
constexpr Prefix kGlobalV6[] = {{{0x20}, 3}};
constexpr Prefix kSpecialV6[] = {
    {{0x20, 0x01, 0x00}, 23}, // Teredo, ORCHID and other protocol assignments
    {{0x20, 0x01, 0x0d, 0xb8}, 32},
    {{0x20, 0x02}, 16}, // 6to4
    {{0x3f, 0xff, 0x00}, 20},
};

// Published ranges of front ends that share one address between many sites. A second line of
// defense: the owner and hosting rules in evaluate_round() do not depend on this list.
constexpr Prefix kCloudflareV4[] = {
    {{173, 245, 48}, 20}, {{103, 21, 244}, 22},  {{103, 22, 200}, 22},  {{103, 31, 4}, 22},
    {{141, 101, 64}, 18}, {{108, 162, 192}, 18}, {{190, 93, 240}, 20},  {{188, 114, 96}, 20},
    {{197, 234, 240}, 22}, {{198, 41, 128}, 17}, {{162, 158}, 15},      {{104, 16}, 13},
    {{104, 24}, 14},      {{172, 64}, 13},       {{131, 0, 72}, 22},
};
constexpr Prefix kCloudflareV6[] = {
    {{0x24, 0x00, 0xcb, 0x00}, 32}, {{0x26, 0x06, 0x47, 0x00}, 32}, {{0x28, 0x03, 0xf8, 0x00}, 32},
    {{0x24, 0x05, 0xb5, 0x00}, 32}, {{0x24, 0x05, 0x81, 0x00}, 32}, {{0x2a, 0x06, 0x98, 0xc0}, 29},
    {{0x2c, 0x0f, 0xf2, 0x48}, 32},
};
constexpr Prefix kGoogleV4[] = {
    {{142, 250}, 15},    {{172, 217}, 16},     {{172, 253}, 16},     {{216, 58, 192}, 19},
    {{74, 125}, 16},     {{173, 194}, 16},     {{209, 85, 128}, 17}, {{64, 233, 160}, 19},
    {{108, 177, 0}, 17}, {{216, 239, 32}, 19}, {{66, 102, 0}, 20},
};
constexpr Prefix kGoogleV6[] = {
    {{0x26, 0x07, 0xf8, 0xb0}, 32}, {{0x2a, 0x00, 0x14, 0x50}, 32}, {{0x24, 0x04, 0x68, 0x00}, 32},
    {{0x28, 0x00, 0x03, 0xf0}, 32}, {{0x2c, 0x0f, 0xfb, 0x50}, 32}, {{0x20, 0x01, 0x48, 0x60}, 32},
};
constexpr Prefix kFastlyV4[] = {{{151, 101}, 16}, {{199, 232}, 16}, {{146, 75, 0}, 17}};
constexpr Prefix kFastlyV6[] = {{{0x2a, 0x04, 0x4e, 0x40}, 32}, {{0x2a, 0x04, 0x4e, 0x42}, 32}};

// Identifies who hosts an address: a known front end, or else its /16 (IPv4) or /32 (IPv6).
uint64_t host_of(const BlockAddress& address) noexcept {
    const auto bytes = address.view();
    if (address.size == 4) {
        if (in_any_prefix(bytes, kCloudflareV4)) {
            return 1;
        }
        if (in_any_prefix(bytes, kGoogleV4)) {
            return 2;
        }
        if (in_any_prefix(bytes, kFastlyV4)) {
            return 3;
        }
        return (uint64_t{4} << 32) | dns_wire::read_u16(bytes.data());
    }
    if (in_any_prefix(bytes, kCloudflareV6)) {
        return 1;
    }
    if (in_any_prefix(bytes, kGoogleV6)) {
        return 2;
    }
    if (in_any_prefix(bytes, kFastlyV6)) {
        return 3;
    }
    return (uint64_t{6} << 32) | (static_cast<uint64_t>(dns_wire::read_u16(bytes.data())) << 16) |
           dns_wire::read_u16(bytes.data() + 2);
}

bool contains(const std::vector<BlockAddress>& addresses, const BlockAddress& address) noexcept {
    return std::ranges::find(addresses, address) != addresses.end();
}

bool overlaps(const std::vector<BlockAddress>& a, const std::vector<BlockAddress>& b) noexcept {
    return std::ranges::any_of(a, [&](const BlockAddress& address) { return contains(b, address); });
}

bool share_host(const std::vector<BlockAddress>& a, const std::vector<BlockAddress>& b) noexcept {
    return std::ranges::any_of(a, [&](const BlockAddress& x) {
        return std::ranges::any_of(b, [&](const BlockAddress& y) { return host_of(x) == host_of(y); });
    });
}

bool has_addresses(const ProbeReply& reply) noexcept {
    return reply.kind == ReplyKind::Addresses && !reply.addresses.empty();
}

bool all_public(const ProbeReply& reply) noexcept {
    return has_addresses(reply) && std::ranges::all_of(reply.addresses, is_public_address);
}

bool none_public(const ProbeReply& reply) noexcept {
    return has_addresses(reply) && std::ranges::none_of(reply.addresses, is_public_address);
}

// The single address of a reply. Block pages have one; a list is more likely a real site.
const BlockAddress* only_address(const ProbeReply& reply) noexcept {
    return has_addresses(reply) && reply.addresses.size() == 1 ? &reply.addresses.front() : nullptr;
}

using Owners = std::vector<const ProbeSample*>;

// Adds an owner unless its real addresses are also those of an owner already counted.
void add_owner(Owners& owners, const ProbeSample& sample) {
    if (std::ranges::none_of(owners, [&](const ProbeSample* other) {
            return overlaps(other->doh[kV4].addresses, sample.doh[kV4].addresses);
        })) {
        owners.push_back(&sample);
    }
}

bool enough_owners(const Owners& owners) noexcept {
    if (owners.size() < kMinOwners) {
        return false;
    }
    std::size_t hosts = 1;
    for (std::size_t i = 0; i < owners.size() && hosts < kMinHosts; ++i) {
        for (std::size_t j = i + 1; j < owners.size(); ++j) {
            if (!share_host(owners[i]->doh[kV4].addresses, owners[j]->doh[kV4].addresses)) {
                hosts = 2;
                break;
            }
        }
    }
    return hosts >= kMinHosts;
}

struct Candidate {
    BlockAddress address;
    Owners owners;
};

// The address that the system resolver returned for the most owners in `samples`.
std::optional<Candidate> most_common(const Owners& samples, std::size_t family) {
    std::optional<Candidate> best;
    for (const ProbeSample* sample : samples) {
        const BlockAddress* address = only_address(sample->system[family]);
        if (!address || !is_public_address(*address)) {
            continue;
        }
        Candidate candidate{*address, {}};
        for (const ProbeSample* other : samples) {
            const BlockAddress* same = only_address(other->system[family]);
            if (same && *same == *address) {
                add_owner(candidate.owners, *other);
            }
        }
        if (!best || candidate.owners.size() > best->owners.size()) {
            best = std::move(candidate);
        }
    }
    return best;
}

// Whether the address could belong to one of the real sites or to their hosting.
bool may_be_legitimate(const BlockAddress& address, std::span<const ProbeSample> samples,
                       std::size_t family) noexcept {
    if (is_shared_hosting(address)) {
        return true;
    }
    return std::ranges::any_of(samples, [&](const ProbeSample& sample) {
        return std::ranges::any_of(sample.doh[family].addresses, [&](const BlockAddress& real) {
            return host_of(real) == host_of(address);
        });
    });
}

bool is_conclusive(LearnResult result) noexcept {
    return result == LearnResult::Candidate || result == LearnResult::KnownAddress ||
           result == LearnResult::NotBlocked || result == LearnResult::BlockedWithoutAddress;
}

// Whether the result contradicts whatever was learned before.
bool disproves_learned(LearnResult result) noexcept {
    return result == LearnResult::KnownAddress || result == LearnResult::NotBlocked ||
           result == LearnResult::BlockedWithoutAddress || result == LearnResult::SharedHosting ||
           result == LearnResult::CaptivePortal;
}

} // namespace

BlockAddress BlockAddress::from(std::span<const uint8_t> address) noexcept {
    BlockAddress result;
    if (address.size() == 4 || address.size() == 16) {
        std::ranges::copy(address, result.bytes.begin());
        result.size = static_cast<uint8_t>(address.size());
    }
    return result;
}

bool is_public_address(const BlockAddress& address) noexcept {
    if (address.size == 4) {
        return !in_any_prefix(address.view(), kSpecialV4);
    }
    return address.size == 16 && in_any_prefix(address.view(), kGlobalV6) &&
           !in_any_prefix(address.view(), kSpecialV6);
}

bool is_shared_hosting(const BlockAddress& address) noexcept {
    return (address.size == 4 || address.size == 16) && host_of(address) <= 3;
}

std::span<const ProbeName> block_probe_names() noexcept {
    return kProbeNames;
}

std::vector<ProbeName> plan_round(ProfileSet enabled_profiles, uint32_t seed) {
    std::vector<ProbeName> plan(std::begin(kProbeNames), std::end(kProbeNames));
    std::mt19937 random(seed);
    std::ranges::shuffle(plan, random);
    const auto unneeded = [&](const ProbeName& name) {
        constexpr auto listed = static_cast<ProfileSet>(
            profile_bit(Profile::Discord) | profile_bit(Profile::Roblox));
        return domain_in_profiles(name.wire_name, listed) &&
               !domain_in_profiles(name.wire_name, enabled_profiles);
    };
    auto spare = std::ranges::find_if(plan, unneeded);
    if (spare == plan.end()) {
        spare = std::ranges::find(plan, ProbeRole::Blocked, &ProbeName::role);
    }
    std::rotate(spare, spare + 1, plan.end());
    return plan;
}

std::optional<ProbeReply> read_system_reply(
    std::span<const uint8_t> message, std::string_view wire_name, uint16_t type, uint16_t id) {
    using namespace dns_wire;
    constexpr uint16_t kRcodeMask = 0x000f;
    constexpr uint16_t kNxDomain = 3;
    Question question;
    if (message.size() < kHeaderSize || read_u16(message.data()) != id ||
        (read_u16(message.data() + 2) & kQr) == 0 || read_u16(message.data() + 4) != 1 ||
        !read_question(message, question, false) || question.type != type ||
        question.name.view() != wire_name) {
        return std::nullopt;
    }
    ProbeReply reply;
    if ((read_u16(message.data() + 2) & kRcodeMask) == kNxDomain) {
        reply.kind = ReplyKind::NxDomain;
        return reply;
    }
    const auto answers = parse_address_reply(
        message, wire_name, type, ReplyRules{.id = id, .reject_block_ips = false, .allow_padding = true});
    if (!answers || answers->truncated) {
        reply.kind = ReplyKind::Failed;
        return reply;
    }
    for (std::size_t i = 0; i < answers->count; ++i) {
        const auto address = BlockAddress::from(
            std::span(answers->addresses[i]).first(address_size(type)));
        if (!contains(reply.addresses, address)) {
            reply.addresses.push_back(address);
        }
    }
    reply.kind = reply.addresses.empty() ? ReplyKind::Empty : ReplyKind::Addresses;
    return reply;
}

const char* to_string(LearnResult result) noexcept {
    switch (result) {
    case LearnResult::None: return "none";
    case LearnResult::Candidate: return "candidate";
    case LearnResult::Learned: return "learned";
    case LearnResult::KnownAddress: return "known_address";
    case LearnResult::NotBlocked: return "not_blocked";
    case LearnResult::BlockedWithoutAddress: return "blocked_without_address";
    case LearnResult::SharedHosting: return "shared_hosting";
    case LearnResult::InsufficientEvidence: return "insufficient_evidence";
    case LearnResult::CaptivePortal: return "captive_portal";
    case LearnResult::NoReply: return "no_reply";
    case LearnResult::NoNetwork: return "no_network";
    case LearnResult::ManualDns: return "manual_dns";
    case LearnResult::DohUnavailable: return "doh_unavailable";
    case LearnResult::NetworkChanged: return "network_changed";
    case LearnResult::Rejected: return "rejected";
    case LearnResult::Aborted: return "aborted";
    }
    return "none";
}

const char* to_string(LearnState state) noexcept {
    switch (state) {
    case LearnState::Disabled: return "disabled";
    case LearnState::Waiting: return "waiting";
    case LearnState::Probing: return "probing";
    case LearnState::Confirming: return "confirming";
    case LearnState::Learned: return "learned";
    case LearnState::Idle: return "idle";
    }
    return "disabled";
}

namespace {

RoundDecision judge(std::span<const ProbeSample> samples) {
    const auto decide = [](LearnResult result) { return RoundDecision{result}; };

    if (std::ranges::all_of(samples, [](const ProbeSample& sample) {
            return sample.system[kV4].kind == ReplyKind::None &&
                   sample.system[kV6].kind == ReplyKind::None;
        })) {
        return decide(LearnResult::NoReply);
    }

    // Names that are not blocked must resolve normally. A captive portal, or any other
    // resolver that redirects everything, gives them its own address as well.
    std::array<std::vector<BlockAddress>, 2> unblocked;
    std::size_t controls = 0;
    std::size_t good_controls = 0;
    bool v6_checked = true;
    for (const ProbeSample& sample : samples) {
        if (sample.role == ProbeRole::Blocked) {
            continue;
        }
        for (const std::size_t family : {kV4, kV6}) {
            const ProbeReply& reply = sample.system[family];
            if (overlaps(unblocked[family], reply.addresses) ||
                (sample.role == ProbeRole::Control && has_addresses(reply) && !all_public(reply))) {
                return decide(LearnResult::CaptivePortal);
            }
            unblocked[family].insert(
                unblocked[family].end(), reply.addresses.begin(), reply.addresses.end());
        }
        if (sample.role == ProbeRole::Control) {
            ++controls;
            good_controls += has_addresses(sample.system[kV4]) ? 1 : 0;
            const ReplyKind v6 = sample.system[kV6].kind;
            v6_checked = v6_checked && (v6 == ReplyKind::Addresses || v6 == ReplyKind::Empty);
        }
    }

    // Only names whose real addresses are known can count as evidence.
    Owners targets;
    std::size_t replied = 0;
    std::size_t without_address = 0;
    bool shared = false; // Two names have an address in common.
    for (const ProbeSample& sample : samples) {
        if (sample.role != ProbeRole::Blocked || !all_public(sample.doh[kV4])) {
            continue;
        }
        const ProbeReply& reply = sample.system[kV4];
        shared = shared || std::ranges::any_of(targets, [&](const ProbeSample* other) {
            return overlaps(other->system[kV4].addresses, reply.addresses);
        });
        targets.push_back(&sample);
        replied += has_addresses(reply) ? 1 : 0;
        without_address += reply.kind == ReplyKind::NxDomain || reply.kind == ReplyKind::Empty ||
                                   none_public(reply)
                               ? 1
                               : 0;
    }
    if (targets.empty()) {
        return decide(LearnResult::DohUnavailable);
    }
    if (controls == 0 || good_controls != controls) {
        return decide(LearnResult::InsufficientEvidence);
    }

    const auto v4 = most_common(targets, kV4);
    if (!v4 || !enough_owners(v4->owners)) {
        if (without_address >= kMinOwners) {
            return decide(LearnResult::BlockedWithoutAddress);
        }
        // Unblocked names have addresses of their own.
        const bool unblocked_names = without_address == 0 && replied >= kMinOwners && !shared;
        return decide(unblocked_names ? LearnResult::NotBlocked : LearnResult::InsufficientEvidence);
    }
    if (contains(unblocked[kV4], v4->address)) {
        return decide(LearnResult::CaptivePortal);
    }
    if (may_be_legitimate(v4->address, samples, kV4)) {
        return decide(LearnResult::SharedHosting);
    }

    RoundDecision decision;
    if (!dns_wire::is_block_ip(v4->address.view())) {
        decision.addresses[kV4] = v4->address;
    }

    // Most of these names have no real AAAA record, so AAAA replies alone cannot show that
    // the owners are unrelated. Count only those whose A record was just shown to be blocked.
    Owners v6_targets;
    for (const ProbeSample* owner : v4->owners) {
        const ReplyKind doh = owner->doh[kV6].kind;
        if (doh == ReplyKind::Empty || (doh == ReplyKind::Addresses && all_public(owner->doh[kV6]))) {
            v6_targets.push_back(owner);
        }
    }
    const auto v6 = most_common(v6_targets, kV6);
    if (v6_checked && v6 && enough_owners(v6->owners) && !contains(unblocked[kV6], v6->address) &&
        !may_be_legitimate(v6->address, samples, kV6) && !dns_wire::is_block_ip(v6->address.view())) {
        decision.addresses[kV6] = v6->address;
    }
    decision.result = decision.addresses[kV4] || decision.addresses[kV6] ? LearnResult::Candidate
                                                                       : LearnResult::KnownAddress;
    return decision;
}

} // namespace

RoundDecision evaluate_round(std::span<const ProbeSample> samples) {
    RoundDecision decision = judge(samples);
    for (const ProbeSample& sample : samples) {
        for (const ProbeReply& reply : sample.doh) {
            decision.real.insert(decision.real.end(), reply.addresses.begin(), reply.addresses.end());
        }
    }
    return decision;
}

void DnsBlockLearner::restart(TimePoint now) {
    std::lock_guard lock(mutex_);
    reset(LearnResult::None, now);
}

void DnsBlockLearner::network_changed(TimePoint now) {
    std::lock_guard lock(mutex_);
    reset(LearnResult::NetworkChanged, now);
}

DnsBlockLearner::TimePoint DnsBlockLearner::next_round() const {
    std::lock_guard lock(mutex_);
    return next_round_;
}

bool DnsBlockLearner::round_due(TimePoint now) const {
    std::lock_guard lock(mutex_);
    return !probing_ && now >= next_round_;
}

void DnsBlockLearner::postpone(LearnResult reason, TimePoint now) {
    std::lock_guard lock(mutex_);
    last_result_ = reason;
    schedule_retry(now);
}

uint64_t DnsBlockLearner::begin_round(TimePoint now) {
    std::lock_guard lock(mutex_);
    round_starts_[rounds_++ % round_starts_.size()] = now;
    probing_ = true;
    return ++token_;
}

void DnsBlockLearner::finish_round(uint64_t token, const RoundDecision& decision, TimePoint now) {
    std::lock_guard lock(mutex_);
    if (!probing_ || token != token_) {
        return; // Measured on another network.
    }
    probing_ = false;
    last_result_ = decision.result;

    bool confirm = false;
    bool unstable = false;
    std::optional<TimePoint> rejected_until;
    for (std::size_t family = 0; family < slots_.size(); ++family) {
        Slot& slot = slots_[family];
        if (slot.learned && now >= slot.learned->time) {
            slot.learned.reset();
        }
        if (slot.rejected && now >= slot.rejected->time) {
            slot.rejected.reset();
        }
        if (disproves_learned(decision.result)) {
            slot.learned.reset();
        }
        if (slot.learned && contains(decision.real, slot.learned->address)) {
            reject(slot, now);
        }
        const auto& found = decision.addresses[family];
        if (decision.result != LearnResult::Candidate || !found) {
            slot.pending.reset(); // The confirming round has to follow directly.
        } else if (slot.rejected && slot.rejected->address == *found) {
            slot.pending.reset();
            rejected_until = slot.rejected->time;
        } else if ((slot.learned && slot.learned->address == *found) ||
                   (slot.pending && slot.pending->address == *found &&
                    now - slot.pending->time >= kConfirmDelay)) {
            slot.learned = Timed{*found, now + kLifetime};
            slot.pending.reset();
        } else {
            if (!slot.pending || slot.pending->address != *found) {
                unstable = unstable || slot.pending;
                slot.pending = Timed{*found, now};
            }
            confirm = true;
        }
    }
    publish();

    const bool learned = any_learned_.load(std::memory_order_relaxed);
    if (decision.result == LearnResult::Candidate && !confirm) {
        last_result_ = learned ? LearnResult::Learned : LearnResult::Rejected;
    }
    if (!is_conclusive(decision.result) || unstable) { // Unstable: the address keeps changing.
        schedule_retry(now);
        return;
    }
    failures_ = 0;
    if (confirm) {
        schedule(now + kConfirmDelay);
    } else if (learned) {
        schedule(now + kReverifyInterval);
    } else {
        schedule(rejected_until.value_or(now + kIdleInterval));
    }
}

std::optional<BlockAddress> DnsBlockLearner::learned(AddressFamily family, TimePoint now) const {
    if (!any_learned_.load(std::memory_order_acquire)) {
        return std::nullopt;
    }
    std::lock_guard lock(mutex_);
    const auto& entry = slots_[static_cast<std::size_t>(family)].learned;
    return entry && now < entry->time ? std::optional(entry->address) : std::nullopt;
}

bool DnsBlockLearner::may_replace(std::string_view wire_name, const BlockAddress& held,
                                  std::span<const BlockAddress> real, TimePoint now) {
    std::lock_guard lock(mutex_);
    Slot& slot = slots_[held.size == 16 ? kV6 : kV4];
    if (!slot.learned || slot.learned->address != held || now >= slot.learned->time) {
        return false;
    }
    if (std::ranges::find(real, held) == real.end()) {
        return true;
    }
    if (std::ranges::find(kProbeNames, wire_name, &ProbeName::wire_name) != std::end(kProbeNames)) {
        reject(slot, now);
        publish();
    }
    return false;
}

void DnsBlockLearner::reject(Slot& slot, TimePoint now) {
    slot.rejected = Timed{slot.learned->address, now + kRejectCooldown};
    slot.learned.reset();
    last_result_ = LearnResult::Rejected;
}

DnsBlockLearner::Status DnsBlockLearner::status(TimePoint now) const {
    std::lock_guard lock(mutex_);
    Status status;
    status.last_result = last_result_;
    bool pending = false;
    for (const Slot& slot : slots_) {
        status.learned += slot.learned && now < slot.learned->time ? 1 : 0;
        pending = pending || slot.pending;
    }
    if (status.learned != 0) {
        status.state = LearnState::Learned;
    } else if (probing_) {
        status.state = LearnState::Probing;
    } else if (pending) {
        status.state = LearnState::Confirming;
    } else if (is_conclusive(last_result_) || last_result_ == LearnResult::Rejected ||
               last_result_ == LearnResult::ManualDns) {
        status.state = LearnState::Idle;
    }
    return status;
}

void DnsBlockLearner::reset(LearnResult result, TimePoint now) {
    slots_ = {};
    publish();
    probing_ = false;
    ++token_;
    failures_ = 0;
    last_result_ = result;
    schedule(now + kSettleDelay);
}

void DnsBlockLearner::schedule(TimePoint at) {
    next_round_ = at;
    if (rounds_ >= round_starts_.size()) {
        const TimePoint oldest = round_starts_[rounds_ % round_starts_.size()];
        next_round_ = std::max(next_round_, oldest + std::chrono::hours(1));
    }
}

void DnsBlockLearner::schedule_retry(TimePoint now) {
    const std::chrono::seconds delay = kFirstRetry * (1u << std::min(failures_, 5u));
    ++failures_;
    schedule(now + std::min<std::chrono::seconds>(delay, kMaxRetry));
}

void DnsBlockLearner::publish() noexcept {
    any_learned_.store(std::ranges::any_of(slots_, [](const Slot& slot) {
        return slot.learned.has_value();
    }), std::memory_order_release);
}

} // namespace discorddpi
