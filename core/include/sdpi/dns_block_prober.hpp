#pragma once

#include "sdpi/dns_block_learner.hpp"

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string_view>
#include <thread>

struct HKEY__;

namespace discorddpi {

class EngineLog;

// Whether the DNS servers of an adapter were set by the user, an administrator or a program
// instead of coming from the network. Windows keeps those apart from the ones it receives.
// True as well if that cannot be read. `machine` is HKEY_LOCAL_MACHINE except in tests.
[[nodiscard]] bool has_manual_dns(HKEY__* machine, std::string_view adapter_name);

// Watches the network connection and runs the probes that DnsBlockLearner asks for, on its
// own low-traffic thread. Never touches the packet path or the DNS workers.
class DnsBlockProber {
public:
    using IsActive = std::function<bool()>;
    // Both are only called from the probing thread. A lookup has to return soon after
    // `IsActive` becomes false, because stop() waits for it.
    using AskDoh = std::function<ProbeReply(std::string_view wire_name, uint16_t type)>;

    DnsBlockProber(DnsBlockLearner& learner, EngineLog& log, ProfileSet enabled_profiles,
                   IsActive is_active, AskDoh ask_doh);
    ~DnsBlockProber();

    DnsBlockProber(const DnsBlockProber&) = delete;
    DnsBlockProber& operator=(const DnsBlockProber&) = delete;

    void start();
    void request_stop();
    void stop();

    // True for the local port of a running probe. The engine must not repair its own probes,
    // because it would then never see what the DNS server really answers.
    [[nodiscard]] bool owns_port(bool ipv6, uint16_t port) const noexcept {
        return port != 0 && probe_port_.load(std::memory_order_acquire) == port_key(ipv6, port);
    }

private:
    struct Network;
    class ProbeSocket;

    static constexpr uint32_t port_key(bool ipv6, uint16_t port) noexcept {
        return (ipv6 ? 0x10000u : 0u) | port;
    }

    void run() noexcept;
    void watch();
    void run_round(Network& network);
    [[nodiscard]] RoundDecision probe(const Network& network);
    [[nodiscard]] ProbeReply ask_system(const void* server, std::string_view wire_name, uint16_t type);
    [[nodiscard]] bool stopped() const noexcept { return stopping_.load(std::memory_order_acquire); }

    DnsBlockLearner& learner_;
    EngineLog& log_;
    const ProfileSet enabled_profiles_;
    const IsActive is_active_;
    const AskDoh ask_doh_;
    std::atomic<uint32_t> probe_port_{0};

    std::mutex mutex_; // Pairs the two flags below with `wake_`.
    std::condition_variable wake_;
    std::atomic<bool> stopping_{true};
    std::atomic<bool> interface_changed_{false};
    std::thread thread_;
};

} // namespace discorddpi
