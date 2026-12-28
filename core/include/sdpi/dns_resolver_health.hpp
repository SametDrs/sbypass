#pragma once

#include <array>
#include <bitset>
#include <chrono>
#include <cstddef>
#include <mutex>
#include <optional>

namespace discorddpi::detail {

// Remembers which DoH resolvers work, so a blocked one does not cost every query
// a timeout. Shared by both DNS workers. The mutex only guards the memory below;
// callers do their network I/O between calls, never inside one. The caller passes
// the current time, which keeps the selection deterministic in tests.
template <std::size_t Count>
class DnsResolverHealth {
    static_assert(Count > 0);

public:
    using Clock = std::chrono::steady_clock;
    using Tried = std::bitset<Count>;

    explicit DnsResolverHealth(Clock::duration cooldown) noexcept : cooldown_(cooldown) {
        retry_at_.fill(Clock::time_point::min());
    }

    // Picks the next resolver for one query, or nullopt when the query should give up.
    // Order: the last working resolver, then list order. Resolvers in cooldown are
    // skipped once another resolver has `answered` this query, even with NXDOMAIN; a
    // server error is not an answer. Without one they are tried after the healthy ones.
    [[nodiscard]] std::optional<std::size_t> next(
        const Tried& tried, bool answered, Clock::time_point now) const {
        std::lock_guard lock(mutex_);
        std::optional<std::size_t> cooling;
        const auto consider = [&](std::size_t index) {
            if (tried.test(index)) {
                return false;
            }
            if (now >= retry_at_[index]) {
                return true;
            }
            if (!cooling) {
                cooling = index;
            }
            return false;
        };
        if (consider(last_working_)) {
            return last_working_;
        }
        for (std::size_t index = 0; index < Count; ++index) {
            if (index != last_working_ && consider(index)) {
                return index;
            }
        }
        return answered ? std::nullopt : cooling;
    }

    void succeeded(std::size_t index) {
        std::lock_guard lock(mutex_);
        last_working_ = index;
        retry_at_[index] = Clock::time_point::min();
    }

    void failed(std::size_t index, Clock::time_point now) {
        std::lock_guard lock(mutex_);
        retry_at_[index] = now + cooldown_;
    }

private:
    const Clock::duration cooldown_;
    mutable std::mutex mutex_;
    std::size_t last_working_{0};
    std::array<Clock::time_point, Count> retry_at_{};
};

} // namespace discorddpi::detail
