#pragma once

#include "sdpi/target_profiles.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <string>

namespace discorddpi {

using SteadyClock = std::chrono::steady_clock;
using TimePoint = SteadyClock::time_point;

enum class Protocol : uint8_t {
    Tcp = 6,
    Udp = 17,
};

enum class FlowClassification : uint8_t {
    Unknown = 0,
    Discord = 1, // Targeted by an enabled profile (name kept for compatibility)
    NonDiscord = 2,
};

enum class FlowSource : uint8_t {
    Unknown = 0,
    SocketLayer = 1,
    FlowLayer = 2,
    IpHelperSeed = 3,
    UdpPortBinding = 4,
};

enum class ProcessRole : uint8_t {
    Unknown = 0,
    Main = 1,
    NetworkUtility = 2,
    Renderer = 3,
    GpuOrMedia = 4,
    Updater = 5,
    OtherChild = 6,
};

enum class TcpSplitMode : uint8_t {
    None = 0,
    FirstByte = 1,    // 2 segments: [0..2), [2..N)
    SniMiddle = 2,    // 2 segments: [0..sni_mid), [sni_mid..N) (fallback offset 2)
    RecordAndSni = 3, // 3 segments: [0..2), [2..sni_mid), [sni_mid..N)
};

// How a ClientHello is split; the part of the TCP strategy a connection test can choose.
struct SplitStrategy {
    TcpSplitMode split_mode{TcpSplitMode::RecordAndSni};
    bool reverse_order{true};
};

// Decoy ClientHello sent ahead of the real (split) one. The decoy carries a
// scrambled SNI and is crafted so the server discards it while a stateless or
// first-packet DPI box consumes it.
enum class FakeMode : uint8_t {
    None = 0,
    BadSeq = 1, // sequence number far outside the receive window
    BadSum = 2, // corrupted TCP checksum
    Ttl = 3,    // low IPv4 TTL / IPv6 hop limit, expires before the server
};

enum class QuicStrategy : uint8_t {
    Observe = 0,            // Pass Discord UDP 443 untouched
    DropDiscordQuic443 = 1, // Drop outbound UDP 443 ONLY for verified Discord PIDs
};

// Unified 128-bit IP address matching WinDivert's host-byte-order UINT32[4] layout:
// - For IPv4 a.b.c.d (host uint32 = (a<<24)|(b<<16)|(c<<8)|d):
//     words[0] = ipv4_host
//     words[1] = 0x0000FFFFu
//     words[2] = 0
//     words[3] = 0
// - For IPv6: matches WinDivertHelperNtohIPv6Address() output and
//   WINDIVERT_DATA_SOCKET / WINDIVERT_DATA_FLOW LocalAddr/RemoteAddr.
struct IpAddress128 {
    std::array<uint32_t, 4> words{0, 0, 0, 0};

    constexpr bool operator==(const IpAddress128& other) const noexcept = default;

    [[nodiscard]] static constexpr IpAddress128 from_ipv4_host(uint32_t ipv4_host) noexcept {
        return IpAddress128{{ipv4_host, 0x0000FFFFu, 0u, 0u}};
    }

    [[nodiscard]] static IpAddress128 from_windivert_words(const uint32_t w[4]) noexcept {
        return IpAddress128{{w[0], w[1], w[2], w[3]}};
    }

    [[nodiscard]] constexpr bool is_ipv4_mapped() const noexcept {
        return words[1] == 0x0000FFFFu && words[2] == 0u && words[3] == 0u;
    }

    [[nodiscard]] constexpr bool is_zero() const noexcept {
        return words[0] == 0u && words[1] == 0u && words[2] == 0u && words[3] == 0u;
    }

    [[nodiscard]] constexpr bool is_ipv4_wildcard() const noexcept {
        return words[0] == 0u && words[1] == 0x0000FFFFu && words[2] == 0u && words[3] == 0u;
    }

    [[nodiscard]] constexpr bool is_wildcard() const noexcept {
        return is_zero() || is_ipv4_wildcard();
    }

    [[nodiscard]] constexpr uint32_t ipv4_host() const noexcept {
        return words[0];
    }

    [[nodiscard]] std::string to_string() const;
};

// Canonical bidirectional 5-tuple normalized to (local, remote).
// Outbound packet: local = src, remote = dst.
// Inbound packet : local = dst, remote = src.
struct FlowKey {
    IpAddress128 local_addr{};
    IpAddress128 remote_addr{};
    uint16_t local_port{0};
    uint16_t remote_port{0};
    uint8_t protocol{0};

    constexpr bool operator==(const FlowKey& other) const noexcept = default;

    [[nodiscard]] constexpr bool is_ipv6() const noexcept {
        return !local_addr.is_ipv4_mapped() && !remote_addr.is_ipv4_mapped();
    }
};

struct FlowKeyHash {
    [[nodiscard]] std::size_t operator()(const FlowKey& k) const noexcept {
        uint64_t h = 0x9E3779B97F4A7C15ULL;
        auto mix = [&h](uint64_t v) noexcept {
            v ^= v >> 30;
            v *= 0xBF58476D1CE4E5B9ULL;
            v ^= v >> 27;
            v *= 0x94D049BB133111EBULL;
            v ^= v >> 31;
            h ^= v + 0x9E3779B97F4A7C15ULL + (h << 6) + (h >> 2);
        };
        mix((static_cast<uint64_t>(k.local_addr.words[0]) << 32) | k.local_addr.words[1]);
        mix((static_cast<uint64_t>(k.local_addr.words[2]) << 32) | k.local_addr.words[3]);
        mix((static_cast<uint64_t>(k.remote_addr.words[0]) << 32) | k.remote_addr.words[1]);
        mix((static_cast<uint64_t>(k.remote_addr.words[2]) << 32) | k.remote_addr.words[3]);
        mix((static_cast<uint64_t>(k.local_port) << 32) |
            (static_cast<uint64_t>(k.remote_port) << 16) |
            static_cast<uint64_t>(k.protocol));
        return static_cast<std::size_t>(h);
    }
};

struct ProcessIdentity {
    uint32_t pid{0};
    uint32_t parent_pid{0};
    uint64_t creation_time_100ns{0};
    std::wstring exe_path{};
    std::wstring signer_name{};
    bool signature_valid{false};
    ProcessRole role{ProcessRole::Unknown};
    Profile profile{Profile::Discord};
};

struct FlowRecord {
    FlowKey key{};
    uint32_t pid{0};
    uint64_t process_creation_time{0};
    uint64_t endpoint_id{0};
    FlowClassification classification{FlowClassification::Unknown};
    Profile profile{Profile::Discord};
    FlowSource source{FlowSource::Unknown};
    TimePoint first_seen{};
    TimePoint last_seen{};
    uint64_t packets_out{0};
    uint64_t packets_in{0};
    uint64_t bytes_out{0};
    uint64_t bytes_in{0};
    uint32_t tls_hellos_processed{0};
    bool tls_established{false};
    bool closing{false};
    bool modified{false};
};

struct ProfileStats {
    uint32_t processes{0};
    uint32_t tcp_flows{0};
    uint32_t udp_flows{0};
    uint64_t modified_connections{0}; // TCP connections with a split ClientHello, since start
    // Answers given for the profile's domains, for whichever process asked. Queries come
    // from the shared Windows resolver, so Browser and Custom have none of their own.
    uint64_t dns_fixes{0};
};

struct EngineStatsSnapshot {
    uint32_t windivert_version_major{0};
    uint32_t windivert_version_minor{0};
    uint64_t uptime_ms{0};

    uint32_t active_discord_processes{0};
    uint32_t active_discord_flows{0};
    uint32_t active_discord_tcp_flows{0};
    uint32_t active_discord_udp_flows{0};
    uint32_t active_discord_ipv4_flows{0};
    uint32_t active_discord_ipv6_flows{0};
    uint32_t active_non_discord_flows{0};

    uint64_t socket_events_total{0};
    uint64_t flow_events_total{0};

    uint64_t packets_seen_total{0};
    uint64_t packets_invalid_passthrough{0};
    uint64_t packets_discord_seen{0};
    uint64_t packets_non_discord_passthrough{0};
    uint64_t packets_unknown_passthrough{0};
    uint64_t packets_modified{0};
    // Subset of packets_modified (TLS splits and QUIC drops; DNS fixes are scoped by
    // domain, not process, and are not included). Ownership is measured against the
    // Windows socket tables, independently of the flow table that allowed the change.
    // Connection-test probes are included only if the UI process does not own them.
    uint64_t packets_non_discord_modified{0}; // Owned by a non-target process; expected 0
    uint64_t packets_modified_owner_unknown{0}; // Owner could not be measured

    // Phase 3 DPI Engine counters
    uint64_t tls_client_hellos_detected{0};
    // Subset of the above: the SNI may lie in a later TCP segment.
    uint64_t tls_client_hellos_sni_missing{0};
    uint64_t tcp_packets_segmented{0};
    uint64_t tcp_segments_injected{0};
    uint64_t quic_packets_dropped_discord{0};

    // Connection-test probes of the UI. They are not part of the counters above, except
    // that a modified probe with an unexpected owner is counted as an isolation problem.
    uint64_t probe_hellos_modified{0};
    uint64_t probe_hellos_rejected{0}; // Wrong or missing SNI, or wrong socket owner

    uint64_t dns_queries_seen{0};
    uint64_t dns_queries_fixed{0};
    uint64_t dns_doh_failures{0};
    uint64_t dns_cache_hits{0};
    uint64_t dns_poison_replaced{0};
    uint64_t dns_poison_dropped{0};
    // Learning the block page address of the provider. Both texts are static.
    const char* dns_learning_state{"disabled"};
    const char* dns_learning_result{"none"};
    uint32_t dns_learned_addresses{0};

    uint64_t bytes_discord_out{0};
    uint64_t bytes_discord_in{0};

    uint64_t pending_enqueued{0};
    uint64_t pending_hit_discord{0};
    uint64_t pending_hit_non_discord{0};
    uint64_t pending_timeout_passthrough{0};
    uint64_t pending_overflow_passthrough{0};

    std::array<ProfileStats, kProfileCount> profiles{}; // Indexed by Profile
};

[[nodiscard]] const char* to_string(FlowClassification c) noexcept;
[[nodiscard]] const char* to_string(FlowSource s) noexcept;
[[nodiscard]] const char* to_string(ProcessRole r) noexcept;
[[nodiscard]] const char* to_string(TcpSplitMode m) noexcept;
[[nodiscard]] const char* to_string(QuicStrategy q) noexcept;
[[nodiscard]] const char* to_string(FakeMode m) noexcept;

} // namespace discorddpi
