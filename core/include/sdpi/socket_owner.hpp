#pragma once

#include "sdpi/types.hpp"

#include <cstdint>
#include <functional>
#include <span>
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
// connection for TCP, every socket bound to the local endpoint for UDP.
// Empty if there is none or the tables cannot be read.
[[nodiscard]] std::vector<uint32_t> query_socket_owner_pids(const FlowKey& key);

[[nodiscard]] OwnerVerdict judge_socket_owners(
    std::span<const uint32_t> owner_pids,
    const std::function<PidStatus(uint32_t)>& status_of);

[[nodiscard]] bool process_is_running(uint32_t pid) noexcept;

} // namespace discorddpi
