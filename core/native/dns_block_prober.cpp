#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>

#include "sdpi/dns_block_prober.hpp"

#include "sdpi/dns_answer.hpp"
#include "sdpi/engine_log.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <exception>
#include <memory>
#include <optional>
#include <random>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace discorddpi {
namespace {

using Clock = DnsBlockLearner::Clock;

// Windows reports interface changes at once, but not new DNS servers.
constexpr auto kPollInterval = std::chrono::seconds(10);
constexpr auto kMinPollGap = std::chrono::milliseconds(200);
constexpr auto kReplyTimeout = std::chrono::milliseconds(1500);
constexpr int kSendAttempts = 2;
constexpr std::size_t kMaxServers = 4;
constexpr uint16_t kFamilyTypes[] = {dns_wire::kTypeA, dns_wire::kTypeAAAA}; // By AddressFamily.

bool usable_server(const SOCKADDR_INET& server) noexcept {
    if (server.si_family == AF_INET) {
        const auto& address = server.Ipv4.sin_addr.S_un.S_un_b;
        return address.s_b1 != 0 && address.s_b1 != 127;
    }
    if (server.si_family != AF_INET6) {
        return false;
    }
    const auto& address = server.Ipv6.sin6_addr;
    // Windows lists the obsolete site-local servers fec0:0:0:ffff::1-3 where none is set.
    const bool site_local = address.u.Byte[0] == 0xfe && (address.u.Byte[1] & 0xc0) == 0xc0;
    return !site_local && !IN6_IS_ADDR_LOOPBACK(&address) && !IN6_IS_ADDR_UNSPECIFIED(&address);
}

std::optional<SOCKADDR_INET> read_address(const SOCKET_ADDRESS& source) noexcept {
    SOCKADDR_INET result{};
    if (!source.lpSockaddr || source.iSockaddrLength <= 0) {
        return std::nullopt;
    }
    const auto family = source.lpSockaddr->sa_family;
    const std::size_t size = family == AF_INET    ? sizeof(sockaddr_in)
                             : family == AF_INET6 ? sizeof(sockaddr_in6)
                                                  : 0;
    if (size == 0 || static_cast<std::size_t>(source.iSockaddrLength) < size) {
        return std::nullopt;
    }
    std::memcpy(&result, source.lpSockaddr, size);
    return result;
}

std::string address_id(char kind, const SOCKET_ADDRESS& source) {
    std::string id(1, kind);
    if (const auto address = read_address(source)) {
        if (address->si_family == AF_INET) {
            id.append(reinterpret_cast<const char*>(&address->Ipv4.sin_addr), sizeof(IN_ADDR));
        } else {
            id.append(reinterpret_cast<const char*>(&address->Ipv6.sin6_addr), sizeof(IN6_ADDR));
            id += std::to_string(address->Ipv6.sin6_scope_id);
        }
    }
    return id;
}

// The interface with the default route, or 0 without one. Sends nothing.
DWORD best_interface(int family) noexcept {
    SOCKADDR_INET target{};
    target.si_family = static_cast<ADDRESS_FAMILY>(family);
    if (InetPtonW(family, family == AF_INET ? L"1.1.1.1" : L"2606:4700:4700::1111",
                  family == AF_INET ? static_cast<void*>(&target.Ipv4.sin_addr)
                                    : static_cast<void*>(&target.Ipv6.sin6_addr)) != 1) {
        return 0;
    }
    DWORD index = 0;
    return GetBestInterfaceEx(reinterpret_cast<sockaddr*>(&target), &index) == NO_ERROR ? index : 0;
}

// Whether `value` of a registry key names a DNS server. True if it cannot be read, so that
// doubt never leads to learning.
bool names_server(HKEY key, const wchar_t* value) noexcept {
    wchar_t text[512]{};
    DWORD size = sizeof(text);
    const LSTATUS status = RegGetValueW(key, nullptr, value, RRF_RT_REG_SZ, nullptr, text, &size);
    if (status != ERROR_SUCCESS) {
        return status != ERROR_FILE_NOT_FOUND;
    }
    return std::wstring_view(text).find_first_not_of(L" ,;\t") != std::wstring_view::npos;
}

std::string format_address(const std::optional<BlockAddress>& address) {
    char text[INET6_ADDRSTRLEN]{};
    if (!address || !InetNtopA(address->size == 16 ? AF_INET6 : AF_INET, address->bytes.data(),
                               text, sizeof(text))) {
        return "-";
    }
    return text;
}

} // namespace

bool has_manual_dns(HKEY__* machine, std::string_view adapter_name) {
    const std::wstring guid(adapter_name.begin(), adapter_name.end());
    for (const bool ipv6 : {false, true}) {
        const std::wstring path = std::wstring(L"SYSTEM\\CurrentControlSet\\Services\\") +
                                  (ipv6 ? L"Tcpip6" : L"Tcpip") + L"\\Parameters\\Interfaces\\" + guid;
        HKEY key = nullptr;
        const LSTATUS status = RegOpenKeyExW(machine, path.c_str(), 0, KEY_QUERY_VALUE, &key);
        if (status != ERROR_SUCCESS) {
            if (ipv6 && status == ERROR_FILE_NOT_FOUND) {
                continue;
            }
            return true;
        }
        const bool manual = names_server(key, L"NameServer") || names_server(key, L"ProfileNameServer");
        RegCloseKey(key);
        if (manual) {
            return true;
        }
    }
    HKEY policy = nullptr;
    const LSTATUS status = RegOpenKeyExW(
        machine, L"SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient", 0,
        KEY_QUERY_VALUE, &policy);
    if (status != ERROR_SUCCESS) {
        return status != ERROR_FILE_NOT_FOUND;
    }
    const bool manual = names_server(policy, L"NameServer");
    RegCloseKey(policy);
    return manual;
}

// What identifies the current connection, and the DNS servers that Windows uses on it.
struct DnsBlockProber::Network {
    std::string id;
    std::vector<SOCKADDR_INET> servers;
    bool manual_dns{false};

    static Network read();
};

DnsBlockProber::Network DnsBlockProber::Network::read() {
    constexpr ULONG flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST |
                            GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_FRIENDLY_NAME;
    std::vector<std::max_align_t> buffer;
    ULONG size = 16 * 1024;
    ULONG error = ERROR_BUFFER_OVERFLOW;
    for (int attempt = 0; attempt < 4 && error == ERROR_BUFFER_OVERFLOW; ++attempt) {
        buffer.resize(size / sizeof(std::max_align_t) + 1);
        error = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr,
                                     reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()), &size);
    }
    Network network;
    if (error != NO_ERROR) {
        return network; // Treated as offline, which only delays learning.
    }

    const auto* first = reinterpret_cast<const IP_ADAPTER_ADDRESSES*>(buffer.data());
    std::vector<std::string> parts;
    for (const int family : {AF_INET, AF_INET6}) {
        const DWORD index = best_interface(family);
        if (index == 0) {
            continue;
        }
        for (const auto* adapter = first; adapter; adapter = adapter->Next) {
            if ((family == AF_INET ? adapter->IfIndex : adapter->Ipv6IfIndex) != index ||
                adapter->OperStatus != IfOperStatusUp) {
                continue;
            }
            parts.push_back((family == AF_INET ? "4" : "6") + std::string(adapter->AdapterName));
            parts.emplace_back(reinterpret_cast<const char*>(&adapter->NetworkGuid),
                               sizeof(adapter->NetworkGuid));
            parts.push_back(address_id('h', adapter->Dhcpv4Server));
            network.manual_dns = network.manual_dns || has_manual_dns(HKEY_LOCAL_MACHINE, adapter->AdapterName);
            for (const auto* it = adapter->FirstGatewayAddress; it; it = it->Next) {
                parts.push_back(address_id('g', it->Address));
            }
            for (const auto* it = adapter->FirstUnicastAddress; it; it = it->Next) {
                // Windows replaces temporary IPv6 addresses regularly on the same network.
                if (it->Address.lpSockaddr && it->Address.lpSockaddr->sa_family == AF_INET) {
                    parts.push_back(address_id('a', it->Address));
                }
            }
            for (const auto* it = adapter->FirstDnsServerAddress; it; it = it->Next) {
                parts.push_back(address_id('d', it->Address));
                auto server = read_address(it->Address);
                if (!server || !usable_server(*server) || network.servers.size() == kMaxServers) {
                    continue;
                }
                if (server->si_family == AF_INET) {
                    server->Ipv4.sin_port = htons(53);
                } else {
                    server->Ipv6.sin6_port = htons(53);
                }
                if (std::ranges::none_of(network.servers, [&](const SOCKADDR_INET& known) {
                        return std::memcmp(&known, &*server, sizeof(known)) == 0;
                    })) {
                    network.servers.push_back(*server);
                }
            }
        }
    }
    parts.push_back(network.manual_dns ? "manual" : "automatic");
    // Windows does not promise an order, and the same connection can serve both families.
    std::ranges::sort(parts);
    const auto duplicates = std::ranges::unique(parts);
    parts.erase(duplicates.begin(), duplicates.end());
    for (const auto& part : parts) {
        network.id += std::to_string(part.size()) + ':' + part;
    }
    return network;
}

// Publishes its local port for as long as it is open.
class DnsBlockProber::ProbeSocket {
public:
    ProbeSocket(const SOCKADDR_INET& server, std::atomic<uint32_t>& port) noexcept : port_(port) {
        const bool ipv6 = server.si_family == AF_INET6;
        socket_ = ::socket(server.si_family, SOCK_DGRAM, IPPROTO_UDP);
        if (socket_ == INVALID_SOCKET) {
            return;
        }
        // Connecting assigns the port and drops datagrams from any other sender.
        SOCKADDR_INET local{};
        int size = sizeof(local);
        if (::connect(socket_, reinterpret_cast<const sockaddr*>(&server),
                      ipv6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in)) != 0 ||
            ::getsockname(socket_, reinterpret_cast<sockaddr*>(&local), &size) != 0) {
            return;
        }
        const uint16_t local_port = ntohs(ipv6 ? local.Ipv6.sin6_port : local.Ipv4.sin_port);
        if (local_port != 0) {
            port_.store(port_key(ipv6, local_port), std::memory_order_release);
            ready_ = true;
        }
    }

    ~ProbeSocket() {
        // Before closing, so the next owner of the port is not mistaken for a probe.
        port_.store(0, std::memory_order_release);
        if (socket_ != INVALID_SOCKET) {
            ::closesocket(socket_);
        }
    }

    ProbeSocket(const ProbeSocket&) = delete;
    ProbeSocket& operator=(const ProbeSocket&) = delete;

    [[nodiscard]] bool ready() const noexcept { return ready_; }
    [[nodiscard]] SOCKET get() const noexcept { return socket_; }

private:
    std::atomic<uint32_t>& port_;
    SOCKET socket_{INVALID_SOCKET};
    bool ready_{false};
};

DnsBlockProber::DnsBlockProber(DnsBlockLearner& learner, EngineLog& log,
                               ProfileSet enabled_profiles, IsActive is_active, AskDoh ask_doh)
    : learner_(learner), log_(log), enabled_profiles_(enabled_profiles), is_active_(std::move(is_active)), ask_doh_(std::move(ask_doh)) {}

DnsBlockProber::~DnsBlockProber() {
    stop();
}

void DnsBlockProber::start() {
    learner_.restart(Clock::now());
    interface_changed_.store(false, std::memory_order_relaxed);
    stopping_.store(false, std::memory_order_release);
    thread_ = std::thread(&DnsBlockProber::run, this);
}

void DnsBlockProber::request_stop() {
    {
        std::lock_guard lock(mutex_);
        stopping_.store(true, std::memory_order_release);
    }
    wake_.notify_all();
}

void DnsBlockProber::stop() {
    request_stop();
    if (thread_.joinable()) {
        thread_.join();
    }
}

void DnsBlockProber::run() noexcept {
    WSADATA winsock{};
    const bool winsock_ready = WSAStartup(MAKEWORD(2, 2), &winsock) == 0;

    // The callback only sets a flag, so cancelling below, which waits for running
    // callbacks, cannot deadlock. If this fails, polling still finds the change.
    HANDLE notification = nullptr;
    const auto on_change = [](PVOID context, PMIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE) noexcept {
        auto* self = static_cast<DnsBlockProber*>(context);
        {
            std::lock_guard lock(self->mutex_);
            self->interface_changed_.store(true, std::memory_order_release);
        }
        self->wake_.notify_all();
    };
    if (NotifyIpInterfaceChange(AF_UNSPEC, on_change, this, FALSE, &notification) != NO_ERROR) {
        notification = nullptr;
    }

    while (!stopped()) {
        try {
            watch();
        } catch (const std::exception&) {
            // Out of memory. Forget what was learned, as the network is no longer watched.
            log_.write("dns learn stage=watch failed");
            learner_.network_changed(Clock::now());
            std::unique_lock lock(mutex_);
            wake_.wait_for(lock, kPollInterval, [this] { return stopped(); });
        }
    }

    if (notification) {
        CancelMibChangeNotify2(notification);
    }
    if (winsock_ready) {
        WSACleanup();
    }
}

void DnsBlockProber::watch() {
    Network network = Network::read();
    auto last_read = Clock::now();
    for (;;) {
        // An inactive engine leaves a due round waiting, so do not wake up for it.
        const auto poll_at = last_read + kPollInterval;
        const auto wake_at = is_active_() ? std::min(poll_at, learner_.next_round()) : poll_at;
        {
            std::unique_lock lock(mutex_);
            wake_.wait_until(lock, last_read + kMinPollGap, [this] { return stopped(); });
            wake_.wait_until(lock, wake_at, [this] {
                return stopped() || interface_changed_.load(std::memory_order_acquire);
            });
        }
        if (stopped()) {
            return;
        }
        interface_changed_.store(false, std::memory_order_release); // Before reading.
        Network current = Network::read();
        last_read = Clock::now();
        if (current.id != network.id) {
            learner_.network_changed(last_read);
            log_.write("dns learn network_changed servers={}", current.servers.size());
        }
        network = std::move(current);
        if (is_active_() && learner_.round_due(last_read)) {
            if (network.servers.empty()) {
                learner_.postpone(LearnResult::NoNetwork, last_read);
            } else if (network.manual_dns) {
                // A family, school or company filter answers just like a blocking provider.
                learner_.postpone(LearnResult::ManualDns, last_read);
            } else {
                run_round(network);
                last_read = Clock::now();
            }
        }
    }
}

void DnsBlockProber::run_round(Network& network) {
    const auto token = learner_.begin_round(Clock::now());
    RoundDecision decision;
    Network current;
    try {
        decision = probe(network);
        current = Network::read();
    } catch (const std::exception&) {
        learner_.finish_round(token, RoundDecision{LearnResult::Aborted}, Clock::now());
        return;
    }
    const auto now = Clock::now();
    if (decision.result == LearnResult::NetworkChanged || current.id != network.id) {
        learner_.network_changed(now); // Also invalidates this round.
        network = std::move(current);
        return;
    }
    learner_.finish_round(token, decision, now);
    if (log_.enabled()) {
        const auto status = learner_.status(now);
        log_.write("dns learn round={} state={} learned={} v4={} v6={}", to_string(decision.result),
                   to_string(status.state), status.learned, format_address(decision.addresses[0]),
                   format_address(decision.addresses[1]));
    }
}

RoundDecision DnsBlockProber::probe(const Network& network) {
    RoundDecision aborted{LearnResult::Aborted};
    const auto interrupted = [&] {
        if (interface_changed_.exchange(false, std::memory_order_acq_rel) &&
            Network::read().id != network.id) {
            // Reported even if the connection is back by the end of the round.
            aborted.result = LearnResult::NetworkChanged;
            return true;
        }
        return stopped() || !is_active_();
    };

    std::vector<ProbeSample> samples;
    const SOCKADDR_INET* server = nullptr; // The first to reply serves the whole round.
    unsigned doh_answers = 0;
    unsigned doh_failures = 0;
    unsigned unanswered = 0;
    const auto plan = plan_round(enabled_profiles_, std::random_device{}());
    for (const ProbeName& name : plan) {
        if (&name == &plan.back() &&
            evaluate_round(samples).result != LearnResult::InsufficientEvidence) {
            break; // The others were enough.
        }
        ProbeSample sample{.role = name.role, .system = {}, .doh = {}};
        if (name.role == ProbeRole::Blocked) {
            if (doh_failures >= 2 && doh_answers == 0) {
                continue; // DoH is unavailable, but the rest can still reveal a captive portal.
            }
            for (std::size_t family = 0; family < std::size(kFamilyTypes); ++family) {
                if (interrupted()) {
                    return aborted;
                }
                sample.doh[family] = ask_doh_(name.wire_name, kFamilyTypes[family]);
                if (family == 0 && sample.doh[0].kind != ReplyKind::Addresses) {
                    break; // Without its real address the name proves nothing.
                }
            }
            if (sample.doh[0].kind != ReplyKind::Addresses) {
                ++doh_failures;
                continue;
            }
            ++doh_answers;
        }
        for (std::size_t family = 0; family < std::size(kFamilyTypes); ++family) {
            if (server) {
                if (interrupted()) {
                    return aborted;
                }
                sample.system[family] = ask_system(server, name.wire_name, kFamilyTypes[family]);
                continue;
            }
            for (const SOCKADDR_INET& candidate : network.servers) {
                if (interrupted()) {
                    return aborted;
                }
                sample.system[family] = ask_system(&candidate, name.wire_name, kFamilyTypes[family]);
                if (sample.system[family].kind != ReplyKind::None) {
                    server = &candidate;
                    break;
                }
            }
            if (!server) {
                // The provider may drop queries for a blocked name, so try another one.
                if (++unanswered >= 2) {
                    return RoundDecision{LearnResult::NoReply};
                }
                break;
            }
        }
        samples.push_back(std::move(sample));
    }
    return interrupted() ? aborted : evaluate_round(samples);
}

ProbeReply DnsBlockProber::ask_system(const void* server, std::string_view wire_name, uint16_t type) {
    ProbeReply none;
    const auto id = static_cast<uint16_t>(std::random_device{}());
    const auto query = dns_wire::build_address_query(wire_name, type, id);
    const ProbeSocket socket(*static_cast<const SOCKADDR_INET*>(server), probe_port_);
    if (query.size == 0 || !socket.ready()) {
        return none;
    }
    std::array<uint8_t, 4096> buffer;
    for (int attempt = 0; attempt < kSendAttempts; ++attempt) {
        if (::send(socket.get(), reinterpret_cast<const char*>(query.bytes.data()),
                   static_cast<int>(query.size), 0) == SOCKET_ERROR) {
            return none;
        }
        const auto deadline = Clock::now() + kReplyTimeout;
        while (Clock::now() < deadline) {
            if (stopped() || !is_active_()) {
                return none;
            }
            fd_set readable;
            FD_ZERO(&readable);
            FD_SET(socket.get(), &readable);
            const timeval slice{0, 100'000};
            const int ready = ::select(0, &readable, nullptr, nullptr, &slice);
            if (ready == 0) {
                continue;
            }
            const int size = ready == SOCKET_ERROR
                                 ? SOCKET_ERROR
                                 : ::recv(socket.get(), reinterpret_cast<char*>(buffer.data()),
                                          static_cast<int>(buffer.size()), 0);
            if (size == SOCKET_ERROR) {
                return none; // Mostly an ICMP error: nothing listens on that address.
            }
            if (auto reply = read_system_reply(
                    std::span<const uint8_t>(buffer).first(static_cast<std::size_t>(size)),
                    wire_name, type, id)) {
                return *std::move(reply);
            }
        }
    }
    return none;
}

} // namespace discorddpi
