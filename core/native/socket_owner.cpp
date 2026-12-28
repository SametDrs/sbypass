#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include "windivert.h"

#include "sdpi/socket_owner.hpp"

#include <algorithm>
#include <cstring>
#include <type_traits>

namespace discorddpi {
namespace {

IpAddress128 row_address(DWORD ipv4_network) noexcept {
    return IpAddress128::from_ipv4_host(WinDivertHelperNtohl(ipv4_network));
}

IpAddress128 row_address(const UCHAR (&ipv6_network)[16]) noexcept {
    UINT network[4]{};
    UINT host[4]{};
    std::memcpy(network, ipv6_network, sizeof(network));
    WinDivertHelperNtohIPv6Address(network, host);
    return IpAddress128::from_windivert_words(host);
}

uint16_t row_port(DWORD network) noexcept {
    return WinDivertHelperNtohs(static_cast<UINT16>(network));
}

// Calls `fetch(buffer, size)` until the table fits. Returns false on failure.
template <typename Fetch>
bool read_table(std::vector<uint8_t>& buffer, Fetch fetch) {
    buffer.resize(32 * 1024); // Usually fits, which avoids a separate size query.
    for (int attempt = 0; attempt < 4; ++attempt) {
        auto size = static_cast<DWORD>(buffer.size());
        const DWORD error = fetch(buffer.data(), &size);
        if (error == NO_ERROR) {
            return true;
        }
        if (error != ERROR_INSUFFICIENT_BUFFER) {
            return false;
        }
        // Leave room for sockets opened before the next attempt.
        buffer.resize(std::max<std::size_t>(size, buffer.size()) + 4096);
    }
    return false;
}

void add_owner(std::vector<uint32_t>& owners, uint32_t pid) {
    if (std::find(owners.begin(), owners.end(), pid) == owners.end()) {
        owners.push_back(pid);
    }
}

template <typename Table>
void collect_tcp(const FlowKey& key, ULONG family, std::vector<uint32_t>& owners) {
    std::vector<uint8_t> buffer;
    if (!read_table(buffer, [family](void* data, DWORD* size) {
            return GetExtendedTcpTable(data, size, FALSE, family, TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
        })) {
        return;
    }
    const auto* table = reinterpret_cast<const Table*>(buffer.data());
    for (DWORD i = 0; i < table->dwNumEntries; ++i) {
        const auto& row = table->table[i];
        if (row_port(row.dwLocalPort) != key.local_port || row_port(row.dwRemotePort) != key.remote_port) {
            continue;
        }
        if constexpr (std::is_same_v<Table, MIB_TCPTABLE_OWNER_PID>) {
            if (row_address(row.dwLocalAddr) != key.local_addr ||
                row_address(row.dwRemoteAddr) != key.remote_addr) {
                continue;
            }
        } else if (row_address(row.ucLocalAddr) != key.local_addr ||
                   row_address(row.ucRemoteAddr) != key.remote_addr) {
            continue;
        }
        add_owner(owners, row.dwOwningPid);
    }
}

template <typename Table>
void collect_udp(const FlowKey& key, ULONG family, std::vector<uint32_t>& owners) {
    std::vector<uint8_t> buffer;
    if (!read_table(buffer, [family](void* data, DWORD* size) {
            return GetExtendedUdpTable(data, size, FALSE, family, UDP_TABLE_OWNER_PID, 0);
        })) {
        return;
    }
    const auto* table = reinterpret_cast<const Table*>(buffer.data());
    for (DWORD i = 0; i < table->dwNumEntries; ++i) {
        const auto& row = table->table[i];
        if (row_port(row.dwLocalPort) != key.local_port) {
            continue;
        }
        IpAddress128 local;
        if constexpr (std::is_same_v<Table, MIB_UDPTABLE_OWNER_PID>) {
            local = row_address(row.dwLocalAddr);
        } else {
            local = row_address(row.ucLocalAddr);
        }
        if (local.is_wildcard() || local == key.local_addr) {
            add_owner(owners, row.dwOwningPid);
        }
    }
}

} // namespace

std::vector<uint32_t> query_socket_owner_pids(const FlowKey& key) {
    std::vector<uint32_t> owners;
    const bool tcp = key.protocol == static_cast<uint8_t>(Protocol::Tcp);
    if (!tcp && key.protocol != static_cast<uint8_t>(Protocol::Udp)) {
        return owners;
    }
    if (key.local_addr.is_ipv4_mapped()) {
        if (tcp) {
            collect_tcp<MIB_TCPTABLE_OWNER_PID>(key, AF_INET, owners);
        } else {
            collect_udp<MIB_UDPTABLE_OWNER_PID>(key, AF_INET, owners);
        }
        if (tcp && !owners.empty()) {
            return owners; // The exact connection exists only once.
        }
        // A dual-stack socket can send IPv4 while being listed only as IPv6. For UDP it
        // can share the port with an IPv4 socket of another process.
    }
    if (tcp) {
        collect_tcp<MIB_TCP6TABLE_OWNER_PID>(key, AF_INET6, owners);
    } else {
        collect_udp<MIB_UDP6TABLE_OWNER_PID>(key, AF_INET6, owners);
    }
    return owners;
}

OwnerVerdict judge_socket_owners(
    std::span<const uint32_t> owner_pids,
    const std::function<PidStatus(uint32_t)>& status_of) {
    bool target = false;
    bool other = false;
    for (const uint32_t pid : owner_pids) {
        if (pid == 0) {
            continue; // Windows reports PID 0 once a closed connection has no owner.
        }
        const PidStatus status = status_of(pid);
        target = target || status == PidStatus::VerifiedTarget;
        other = other || status == PidStatus::NotTarget;
    }
    if (target == other) {
        return OwnerVerdict::Unknown;
    }
    return target ? OwnerVerdict::VerifiedTarget : OwnerVerdict::NotTarget;
}

bool process_is_running(uint32_t pid) noexcept {
    const HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (process == nullptr) {
        // Windows reports an unknown PID as ERROR_INVALID_PARAMETER. Any other
        // error, such as access denied, means that the process exists.
        return GetLastError() != ERROR_INVALID_PARAMETER;
    }
    DWORD exit_code = STILL_ACTIVE;
    const bool exited = GetExitCodeProcess(process, &exit_code) && exit_code != STILL_ACTIVE;
    CloseHandle(process);
    return !exited;
}

std::optional<OwnerVerdict> OwnerVerdictCache::find(const FlowKey& key, TimePoint now) const {
    std::lock_guard lock(mutex_);
    const auto it = entries_.find(key);
    if (it == entries_.end() || now - it->second.measured_at >= kLifetime) {
        return std::nullopt;
    }
    return it->second.verdict;
}

void OwnerVerdictCache::store(const FlowKey& key, OwnerVerdict verdict, TimePoint measured_at) {
    std::lock_guard lock(mutex_);
    if (entries_.size() >= kMaxEntries && !entries_.contains(key)) {
        std::erase_if(entries_, [measured_at](const auto& item) {
            return measured_at - item.second.measured_at >= kLifetime;
        });
        if (entries_.size() >= kMaxEntries) {
            entries_.erase(std::min_element(
                entries_.begin(), entries_.end(), [](const auto& a, const auto& b) {
                    return a.second.measured_at < b.second.measured_at;
                }));
        }
    }
    entries_.insert_or_assign(key, Entry{verdict, measured_at});
}

} // namespace discorddpi
