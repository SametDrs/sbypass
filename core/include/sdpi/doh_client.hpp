#pragma once

#include "sdpi/dns_answer.hpp"
#include "sdpi/dns_resolver_health.hpp"
#include "sdpi/types.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string_view>

namespace discorddpi {

class EngineLog;

constexpr std::array<std::string_view, 3> kDohResolvers = {"1.1.1.1", "1.0.0.1", "8.8.8.8"};
using DohResolverHealth = detail::DnsResolverHealth<kDohResolvers.size()>;

constexpr std::size_t kMaxDohBody = 65535;
constexpr int kDohIoTimeoutMs = 1200;
constexpr auto kResolverCooldown = std::chrono::seconds(60);

// `request` is an HINTERNET whose response headers have arrived.
[[nodiscard]] bool has_dns_content_type(void* request, unsigned long& error) noexcept;

// DoH lookups that stop within milliseconds when they are cancelled. The learning of block
// addresses uses these, with a resolver health of its own, so that it neither delays
// stopping the engine nor affects the DNS workers. Each instance belongs to one thread.
class DohClient {
public:
    using IsCancelled = std::function<bool()>;

    // Tests pass another server and port.
    DohClient(EngineLog& log, IsCancelled is_cancelled,
              std::array<std::string_view, 3> resolvers = kDohResolvers, uint16_t port = 443);
    ~DohClient();

    DohClient(const DohClient&) = delete;
    DohClient& operator=(const DohClient&) = delete;

    [[nodiscard]] std::optional<dns_wire::AnswerSet> lookup(
        std::string_view wire_name, uint16_t type, TimePoint deadline);

private:
    enum class Outcome : uint8_t { Answer, NoName, Unusable, Failed, Expired, Cancelled };

    bool open_session() noexcept;
    Outcome ask(std::string_view resolver, std::string_view wire_name, uint16_t type,
                TimePoint deadline, std::optional<dns_wire::AnswerSet>& answers);

    EngineLog& log_;
    const IsCancelled is_cancelled_;
    const std::array<std::string_view, 3> resolvers_;
    const uint16_t port_;
    void* session_{nullptr}; // HINTERNET, asynchronous
    DohResolverHealth health_{kResolverCooldown};
};

} // namespace discorddpi
