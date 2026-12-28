#pragma once

#include "sdpi/dns_answer.hpp"
#include "sdpi/target_profiles.hpp"

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string_view>

namespace discorddpi {

struct EngineStatsSnapshot;
class DnsBlockLearner;
class EngineLog;

struct DnsFixerOptions {
    using Lookup = std::function<std::optional<dns_wire::AnswerSet>(
        std::string_view wire_name, uint16_t type)>;

    // Learns the block address of the provider. Off by default, because a filter that the
    // user, a school or a company chose on purpose can look just like a blocking provider.
    // While this is off, no probe is sent and only built-in block addresses are replaced.
    bool learning{false};
    Lookup lookup{}; // Replaces DoH in tests.
};

class DnsFixer {
public:
    using SendPacket = std::function<bool(const uint8_t*, uint32_t, const void*)>;

    DnsFixer(bool enabled, EngineLog& log, ProfileSet enabled_profiles, DnsFixerOptions options = {});
    ~DnsFixer();

    void start(SendPacket send_packet);
    void stop();

    void set_enabled(bool enabled) noexcept;
    [[nodiscard]] bool enabled() const noexcept;

    // Called for outbound UDP/53. A false result leaves reinjection to the caller.
    [[nodiscard]] bool try_handle(
        const uint8_t* packet,
        uint32_t packet_len,
        const void* windivert_addr) noexcept;

    // A true result consumes the reply. A reply with a built-in block address is never
    // delivered, even if replacement fails. One with a learned address is delivered later
    // unless DoH returns a different answer.
    [[nodiscard]] bool try_handle_response(
        const uint8_t* packet,
        uint32_t packet_len,
        const void* windivert_addr) noexcept;

    [[nodiscard]] DnsBlockLearner& block_learner() noexcept;

    void populate_stats(EngineStatsSnapshot& stats) const noexcept;

private:
    struct State;
    std::unique_ptr<State> state_;
};

} // namespace discorddpi
