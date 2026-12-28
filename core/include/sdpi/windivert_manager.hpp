#pragma once

#include "sdpi/dpi_engine.hpp"
#include "sdpi/dns_fixer.hpp"
#include "sdpi/engine_log.hpp"
#include "sdpi/flow_tracker.hpp"
#include "sdpi/probe_registry.hpp"
#include "sdpi/process_tracker.hpp"
#include "sdpi/socket_monitor.hpp"
#include "sdpi/socket_owner.hpp"
#include "sdpi/types.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <thread>

namespace discorddpi {

enum class NetworkMode : uint8_t {
    ObserveSniff = 0,  // Read-only kernel copy (SNIFF | RECV_ONLY), zero packet delay
    ObserveDivert = 1, // Narrow divert + deferred queue + 100% unchanged re-injection
    ActiveDpi = 2,     // PID-scoped TLS/QUIC and domain-scoped DNS
};

struct EngineConfig {
    NetworkMode mode{NetworkMode::ObserveSniff};
    bool enable_ipv6{true};
    FlowTrackerConfig flow_config{};
    ProcessTrackerConfig process_config{};
    DpiEngineConfig dpi_config{};
    bool dns_fix{true};
    bool dns_learning{false};
    std::filesystem::path log_path;
    std::string start_args;
};

struct EngineStartResult {
    bool ok{false};
    uint32_t win32_error{0};
    std::string message{};
};

class WinDivertManager {
public:
    explicit WinDivertManager(EngineConfig config = {});
    ~WinDivertManager();

    WinDivertManager(const WinDivertManager&) = delete;
    WinDivertManager& operator=(const WinDivertManager&) = delete;

    [[nodiscard]] EngineStartResult start();
    void stop();

    [[nodiscard]] bool is_running() const noexcept {
        return running_.load(std::memory_order_acquire);
    }

    void update_dpi_config(DpiEngineConfig new_dpi_config);
    [[nodiscard]] DpiEngineConfig current_dpi_config() const;
    void set_dns_fix_enabled(bool enabled) noexcept;
    [[nodiscard]] bool dns_fix_enabled() const noexcept;

    // Allows connection-test probes from this process. Call only while a handle to it
    // is held open, so that its PID cannot be reused.
    void set_ui_pid(uint32_t pid);
    [[nodiscard]] ProbeRegistration register_probe(const ProbeRequest& request);
    [[nodiscard]] std::optional<ProbeResult> cancel_probe(uint64_t probe_id);

    [[nodiscard]] EngineStatsSnapshot snapshot_stats() const;
    [[nodiscard]] std::vector<ProcessIdentity> active_discord_processes() const;
    [[nodiscard]] std::vector<FlowRecord> active_discord_flows() const;
    [[nodiscard]] std::vector<CustomAppStatus> custom_app_statuses() const;

    // Resets active network connections owned strictly by verified Discord processes
    // (deletes IPv4 TCP TCBs via SetTcpEntry and recycles Discord's out-of-process
    // Chromium NetworkService child so IPv6 connections and TLS/ECH session caches reset
    // while keeping Discord's main window open). Call after stop().
    uint32_t reset_discord_connections();

    // Validates a WinDivert filter expression without opening a kernel handle.
    [[nodiscard]] static bool validate_filter_syntax(
        const std::string& filter,
        std::string& out_error);

    [[nodiscard]] std::string build_network_filter() const;

private:
    void network_thread_loop();
    void housekeeping_thread_loop();

    void handle_verified_discord_packet(
        const FlowKey& flow_key,
        bool outbound,
        const uint8_t* packet_bytes,
        uint32_t packet_len,
        const void* windivert_addr) noexcept;

    // Returns true if the packet was a valid probe ClientHello and its segments were
    // sent. Otherwise the packet must still take the normal path.
    [[nodiscard]] bool try_handle_probe(
        const ParsedPacket& parsed,
        const uint8_t* packet_bytes,
        uint32_t packet_len,
        const void* windivert_addr) noexcept;

    void reinject_unchanged(
        const uint8_t* packet_bytes,
        uint32_t packet_len,
        const void* windivert_addr) noexcept;

    [[nodiscard]] bool send_packet(
        const uint8_t* packet_bytes,
        uint32_t packet_len,
        const void* windivert_addr) noexcept;

    [[nodiscard]] std::size_t inject_tcp_segments(
        const std::vector<std::vector<uint8_t>>& segments,
        const void* base_windivert_addr) noexcept;

    // Sends the optional decoy, then the segments. Returns the number of segments sent.
    [[nodiscard]] std::size_t inject_split(
        const DpiDecision& decision,
        const void* windivert_addr,
        bool& out_fake_sent) noexcept;

    using OwnerJudge = std::function<OwnerVerdict(std::span<const uint32_t>)>;
    [[nodiscard]] OwnerVerdict judge_target_owners(std::span<const uint32_t> owner_pids);

    // Asks Windows who owns the flow of an outbound packet, read from the packet's
    // own bytes. Call before changing the flow, while its socket still exists.
    [[nodiscard]] OwnerVerdict measure_owner(
        const uint8_t* packet_bytes,
        uint32_t packet_len,
        const OwnerJudge& judge) noexcept;
    // Same for a dropped QUIC packet of a target flow. These can arrive in bursts, so
    // the verdict of a flow is reused briefly. Only UDP target flows use the cache;
    // TLS splits (at most four per flow) and probes are always measured.
    [[nodiscard]] OwnerVerdict measure_quic_owner(
        const uint8_t* packet_bytes,
        uint32_t packet_len) noexcept;
    void count_modified_packet(OwnerVerdict owner) noexcept;

    EngineConfig config_;
    EngineLog log_;
    ProcessTracker process_tracker_;
    FlowTracker flow_tracker_;
    SocketMonitor socket_monitor_;
    DpiEngine dpi_engine_;
    DnsFixer dns_fixer_;
    ProbeRegistry probes_;
    OwnerVerdictCache quic_owners_;

    void* network_handle_{nullptr};
    std::atomic<bool> running_{false};
    TimePoint start_time_{};

    uint32_t driver_major_{0};
    uint32_t driver_minor_{0};

    std::atomic<uint64_t> packets_seen_total_{0};
    std::atomic<uint64_t> packets_invalid_passthrough_{0};
    std::atomic<uint64_t> packets_unknown_passthrough_{0};
    std::atomic<uint64_t> packets_modified_{0};
    std::atomic<uint64_t> packets_non_discord_modified_{0};
    std::atomic<uint64_t> packets_modified_owner_unknown_{0};

    std::atomic<uint64_t> tls_client_hellos_detected_{0};
    std::atomic<uint64_t> tls_client_hellos_sni_missing_{0};
    std::atomic<uint64_t> tcp_packets_segmented_{0};
    std::atomic<uint64_t> tcp_segments_injected_{0};
    std::atomic<uint64_t> quic_packets_dropped_discord_{0};

    std::thread network_thread_;
    std::thread housekeeping_thread_;
    mutable std::mutex send_mutex_;
};

} // namespace discorddpi
