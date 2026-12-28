#pragma once

#include "sdpi/dns_poison.hpp"
#include "sdpi/target_profiles.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace discorddpi {

// Learns the address of the block page that the DNS server of the current network returns.
// This unit holds all decisions and performs no I/O; DnsBlockProber feeds it.

enum class AddressFamily : uint8_t { V4 = 0, V6 = 1 };

struct BlockAddress {
    std::array<uint8_t, 16> bytes{};
    uint8_t size{0}; // 4 or 16

    static BlockAddress from(std::span<const uint8_t> address) noexcept;
    [[nodiscard]] std::span<const uint8_t> view() const noexcept { return {bytes.data(), size}; }
    bool operator==(const BlockAddress&) const noexcept = default;
};

// False for private, loopback, unspecified, carrier NAT and all other special-purpose ranges.
[[nodiscard]] bool is_public_address(const BlockAddress& address) noexcept;
// True for front ends that serve many unrelated sites from one address.
[[nodiscard]] bool is_shared_hosting(const BlockAddress& address) noexcept;

enum class ProbeRole : uint8_t {
    Blocked, // Expected to be blocked. Each of these names has a different owner.
    Control, // Expected to work on every connection.
    Missing, // Does not exist (RFC 6761); any answer to it is made up by the resolver.
};

struct ProbeName {
    std::string_view wire_name;
    ProbeRole role;
};

// The complete, fixed set of names that is ever asked for.
[[nodiscard]] std::span<const ProbeName> block_probe_names() noexcept;

// The names of one round in random order. The last one is a spare: ask for it only if the
// others leave the result open. A name that belongs only to a profile that is off is the
// first choice for it, so that the DNS server does not see it without need.
[[nodiscard]] std::vector<ProbeName> plan_round(ProfileSet enabled_profiles, uint32_t seed);

enum class ReplyKind : uint8_t { None, Failed, NxDomain, Empty, Addresses };

struct ProbeReply {
    ReplyKind kind{ReplyKind::None};
    std::vector<BlockAddress> addresses;
};

// Classifies a datagram received from a DNS server. Returns nullopt if it does not answer
// this query, in which case the caller keeps waiting.
[[nodiscard]] std::optional<ProbeReply> read_system_reply(
    std::span<const uint8_t> message, std::string_view wire_name, uint16_t type, uint16_t id);

// Replies are indexed by AddressFamily. DoH is only asked for names with the role Blocked.
struct ProbeSample {
    ProbeRole role{ProbeRole::Blocked};
    std::array<ProbeReply, 2> system;
    std::array<ProbeReply, 2> doh;
};

enum class LearnResult : uint8_t {
    None,
    Candidate, // Found in one round; a second round has to confirm it.
    Learned,
    KnownAddress, // The address is built in, so there is nothing to learn.
    NotBlocked,
    BlockedWithoutAddress, // NXDOMAIN, an empty answer or a private address.
    SharedHosting,
    InsufficientEvidence,
    CaptivePortal, // The resolver redirects names that are not blocked, too.
    NoReply,
    NoNetwork,
    ManualDns, // The DNS servers were chosen on purpose; their filtering is respected.
    DohUnavailable,
    NetworkChanged,
    Rejected, // DoH returned the address for a probe name, so it is not a block page.
    Aborted,
};

enum class LearnState : uint8_t { Disabled, Waiting, Probing, Confirming, Learned, Idle };

[[nodiscard]] const char* to_string(LearnResult result) noexcept;
[[nodiscard]] const char* to_string(LearnState state) noexcept;

struct RoundDecision {
    LearnResult result{LearnResult::None};
    // Indexed by AddressFamily. Only set if `result` is Candidate.
    std::array<std::optional<BlockAddress>, 2> addresses{};
    // Everything that DoH returned for the probe names.
    std::vector<BlockAddress> real{};
};

[[nodiscard]] RoundDecision evaluate_round(std::span<const ProbeSample> samples);

// Keeps the learned addresses in memory and decides when to probe. The mutex only guards the
// memory below; callers do their network I/O between calls, never inside one. The caller
// passes the current time, which keeps every decision deterministic in tests.
class DnsBlockLearner {
public:
    using Clock = std::chrono::steady_clock;
    using TimePoint = Clock::time_point;

    static constexpr auto kSettleDelay = std::chrono::seconds(5);
    static constexpr auto kConfirmDelay = std::chrono::seconds(10);
    static constexpr auto kReverifyInterval = std::chrono::minutes(30);
    static constexpr auto kLifetime = std::chrono::minutes(60);
    static constexpr auto kIdleInterval = std::chrono::hours(6);
    static constexpr auto kFirstRetry = std::chrono::minutes(1);
    static constexpr auto kMaxRetry = std::chrono::minutes(30);
    static constexpr auto kRejectCooldown = std::chrono::hours(1);
    // Holds even if the network keeps changing.
    static constexpr std::size_t kMaxRoundsPerHour = 12;

    struct Status {
        LearnState state{LearnState::Waiting};
        uint32_t learned{0};
        LearnResult last_result{LearnResult::None};
    };

    // Forgets everything except the rate limit and plans the first round.
    void restart(TimePoint now);
    void network_changed(TimePoint now);

    [[nodiscard]] TimePoint next_round() const;
    [[nodiscard]] bool round_due(TimePoint now) const;
    // Puts off the due round without counting it as one, e.g. without a network.
    void postpone(LearnResult reason, TimePoint now);
    // Returns a token for finish_round(). A network change invalidates it.
    [[nodiscard]] uint64_t begin_round(TimePoint now);
    void finish_round(uint64_t token, const RoundDecision& decision, TimePoint now);

    // Called for every DNS reply. Does not lock unless something was learned.
    [[nodiscard]] std::optional<BlockAddress> learned(AddressFamily family, TimePoint now) const;
    // Whether a reply for `wire_name` with the learned address `held` may be replaced by
    // `real`, the answer that DoH gave for that name. Not if DoH returned `held` too. Anyone
    // can point a name of their own at a block page, so this drops the entry only if it
    // happens for a probe name. False as well if the entry was dropped in the meantime.
    [[nodiscard]] bool may_replace(std::string_view wire_name, const BlockAddress& held,
                                   std::span<const BlockAddress> real, TimePoint now);

    [[nodiscard]] Status status(TimePoint now) const;

private:
    struct Timed {
        BlockAddress address;
        TimePoint time;
    };

    struct Slot {
        std::optional<Timed> learned;  // Valid until `time`.
        std::optional<Timed> pending;  // First seen at `time`.
        std::optional<Timed> rejected; // Not learned again until `time`.
    };

    void reject(Slot& slot, TimePoint now);
    void reset(LearnResult result, TimePoint now);
    void schedule(TimePoint at);
    void schedule_retry(TimePoint now);
    void publish() noexcept;

    mutable std::mutex mutex_;
    std::atomic<bool> any_learned_{false};
    std::array<Slot, 2> slots_{};
    std::array<TimePoint, kMaxRoundsPerHour> round_starts_{};
    std::size_t rounds_{0};
    uint64_t token_{0};
    bool probing_{false};
    unsigned failures_{0};
    TimePoint next_round_{TimePoint::max()}; // restart() plans the first round.
    LearnResult last_result_{LearnResult::None};
};

} // namespace discorddpi
