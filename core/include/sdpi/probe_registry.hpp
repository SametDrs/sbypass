#pragma once

#include "sdpi/packet_filter.hpp"
#include "sdpi/socket_owner.hpp"
#include "sdpi/target_profiles.hpp"
#include "sdpi/types.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <span>
#include <vector>

namespace discorddpi {

// Connection-test probes of the desktop app. The UI process is not a bypass target;
// it registers one TCP flow, before connecting, whose ClientHello is then processed
// like a target flow of the tested profile. Nothing else the UI sends is affected.

constexpr std::size_t kMaxProbes = 8;
constexpr std::chrono::milliseconds kProbeLifetime{15000};
constexpr uint16_t kProbeRemotePort = 443;

struct ProbeRequest {
    Profile profile{Profile::Discord};
    uint16_t local_port{0};
    IpAddress128 remote_addr{};
    // Used for this connection instead of the live strategy, which stays unchanged.
    std::optional<SplitStrategy> split{};
};

enum class ProbeError : uint8_t {
    Unavailable, // Engine not active, or no verified UI process
    InvalidPort,
    InvalidAddress,
    InvalidStrategy, // A strategy that does not split
    ProfileDisabled,
    Ipv6Disabled,
    PortBusy,
    LimitReached,
};

// Outcome of the most recent ClientHello of the probe connection.
enum class ProbeResult : uint8_t {
    Unused,     // No ClientHello seen
    Rejected,   // Missing or foreign SNI, or not owned by the UI; passed through
    Unmodified, // Accepted, but the active strategy did not change it
    Modified,
};

struct ProbeRegistration {
    uint64_t id{0}; // Valid only without an error; never 0
    std::optional<ProbeError> error{};
};

struct ProbeAdmission {
    uint64_t id{0};
    Profile profile{Profile::Discord};
    std::optional<SplitStrategy> split{};
};

struct ProbeCounters {
    uint64_t hellos_modified{0};
    uint64_t hellos_rejected{0};
};

// VerifiedTarget only if the UI process is the sole owner of the socket.
[[nodiscard]] OwnerVerdict judge_probe_owner(
    std::span<const uint32_t> owner_pids,
    uint32_t ui_pid);

class ProbeRegistry {
public:
    using OwnerQuery = std::function<std::vector<uint32_t>(const FlowKey&)>;

    ProbeRegistry(ProfileSet enabled_profiles, bool enable_ipv6);

    // Without a UI PID (0) every registration is refused. The caller must keep a
    // handle to the process open so that Windows cannot reuse the PID.
    void set_ui_pid(uint32_t pid);
    [[nodiscard]] uint32_t ui_pid() const;

    // The probe is effective as soon as this returns.
    [[nodiscard]] ProbeRegistration register_probe(const ProbeRequest& request, TimePoint now);

    // Removes the probe. Empty if it is unknown or has expired.
    [[nodiscard]] std::optional<ProbeResult> cancel(uint64_t id, TimePoint now);

    // Decides whether an outbound packet is a ClientHello that may be processed for a
    // probe. The first ClientHello binds the probe to its connection; afterwards only
    // that connection's retransmissions and HelloRetryRequest answers are admitted.
    // Windows does not list a socket that is bound but not connected in its public
    // tables, so the owner is checked here and not at registration. `query_owners`
    // runs without the registry lock. If the result is empty the packet must take the
    // normal path.
    [[nodiscard]] std::optional<ProbeAdmission> admit_hello(
        const ParsedPacket& packet,
        TimePoint now,
        const OwnerQuery& query_owners);

    void mark_modified(uint64_t id);
    [[nodiscard]] ProbeCounters counters() const;

private:
    struct Entry {
        uint64_t id{0};
        ProbeRequest request{};
        TimePoint expires_at{};
        ProbeResult result{ProbeResult::Unused};
        uint32_t hellos{0};
        IpAddress128 local_addr{}; // Bound connection; valid once hellos > 0
        uint32_t first_seq{0};

        [[nodiscard]] bool admits(
            const FlowKey& key, uint32_t tcp_seq, TimePoint now) const noexcept;
    };

    void remove_expired_locked(TimePoint now);

    const ProfileSet enabled_profiles_;
    const bool enable_ipv6_;

    mutable std::mutex mutex_;
    uint32_t ui_pid_{0};
    uint64_t next_id_{1};
    std::vector<Entry> entries_;
    ProbeCounters counters_{};
};

} // namespace discorddpi
