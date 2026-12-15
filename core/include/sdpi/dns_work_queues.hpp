#pragma once

#include <cstddef>
#include <deque>
#include <optional>
#include <utility>

namespace discorddpi::detail {

enum class DnsQueue { Outbound, Poison };

// The caller holds the queue mutex across selection and removal.
template <typename Item>
class DnsWorkQueues {
public:
    bool try_push(DnsQueue kind, Item&& item) {
        auto& queue = kind == DnsQueue::Outbound ? outbound_ : poison_;
        const auto limit = kind == DnsQueue::Outbound ? kMaxOutbound : kMaxPoison;
        if (queue.size() >= limit) {
            return false;
        }
        queue.push_back(std::move(item));
        return true;
    }

    [[nodiscard]] std::optional<DnsQueue> next() const noexcept {
        if (!outbound_.empty()) {
            return DnsQueue::Outbound;
        }
        if (!poison_.empty()) {
            return DnsQueue::Poison;
        }
        return std::nullopt;
    }

    Item pop() {
        auto& queue = outbound_.empty() ? poison_ : outbound_;
        Item item = std::move(queue.front());
        queue.pop_front();
        return item;
    }

    std::size_t discard_poison() noexcept {
        const auto count = poison_.size();
        poison_.clear();
        return count;
    }

private:
    static constexpr std::size_t kMaxOutbound = 256;
    static constexpr std::size_t kMaxPoison = 64;
    std::deque<Item> outbound_;
    std::deque<Item> poison_;
};

} // namespace discorddpi::detail
