#pragma once

#include "sdpi/types.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <span>
#include <unordered_map>
#include <vector>

namespace discorddpi {

// Cross-check for process isolation. FlowTracker decides what may be modified from
// WinDivert SOCKET/FLOW events; this asks the Windows TCP/UDP tables who owns the
// socket and shares no flow state with FlowTracker, so the two can disagree.

enum class PidStatus : uint8_t {
    VerifiedTarget,
    NotTarget,
    Gone, // Exited: its identity can no longer be checked.
};

enum class OwnerVerdict : uint8_t {
    VerifiedTarget,
    NotTarget,
    Unknown, // No live owner found, or a UDP port shared by target and other processes.
};

// Returns the owning PIDs of the socket(s) that can send on `key`: the exact
// connection for TCP, every socket bound to the local endpoint for UDP. For IPv4 UDP
// this includes IPv6 sockets on the port, which may be dual-stack.
// Empty if there is none or the tables cannot be read.
[[nodiscard]] std::vector<uint32_t> query_socket_owner_pids(const FlowKey& key);

[[nodiscard]] OwnerVerdict judge_socket_owners(
    std::span<const uint32_t> owner_pids,
    const std::function<PidStatus(uint32_t)>& status_of);

[[nodiscard]] bool process_is_running(uint32_t pid) noexcept;

// Remembers recent verdicts so that a stream of packets on one flow does not read the
// socket tables for each packet. An entry expires a fixed time after its measurement,
// however often it is used, because another process may take over the port. Thread-safe.
class OwnerVerdictCache {
public:
    static constexpr std::size_t kMaxEntries = 256;
    static constexpr std::chrono::milliseconds kLifetime{1000};

    [[nodiscard]] std::optional<OwnerVerdict> find(const FlowKey& key, TimePoint now) const;
    void store(const FlowKey& key, OwnerVerdict verdict, TimePoint measured_at);

private:
    struct Entry {
        OwnerVerdict verdict{OwnerVerdict::Unknown};
        TimePoint measured_at{};
    };

    mutable std::mutex mutex_;
    std::unordered_map<FlowKey, Entry, FlowKeyHash> entries_;
};

} // namespace discorddpi
