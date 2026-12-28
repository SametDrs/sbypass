#pragma once

#include "sdpi/dns_poison.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>

namespace discorddpi {

// Building address queries and reading their replies. Used for DoH, and for the plain DNS
// probes of the block address learner.
namespace dns_wire {

constexpr uint16_t kRd = 0x0100;

constexpr std::size_t kMaxDnsResponse = 512;
constexpr std::size_t kRecordHeaderSize = 12; // With a compressed owner name.
constexpr std::size_t kMaxAnswers = (kMaxDnsResponse - kHeaderSize - 5) / (kRecordHeaderSize + 4);

// The size of the record data of an A or AAAA record.
constexpr std::size_t address_size(uint16_t type) noexcept {
    return type == kTypeAAAA ? 16 : 4;
}

// All addresses are of the type that was asked for; A uses only the first four bytes.
struct AnswerSet {
    std::array<std::array<uint8_t, 16>, kMaxAnswers> addresses{};
    std::size_t count{0};
    bool truncated{false};
    uint32_t ttl{3600};
};

struct AddressQuery {
    std::array<uint8_t, kHeaderSize + kMaxNameSize + kQuestionTailSize> bytes{};
    std::size_t size{0};
};

// `wire_name` is a complete lowercase wire-format name of at most 255 bytes.
AddressQuery build_address_query(std::string_view wire_name, uint16_t type, uint16_t id) noexcept;

struct ReplyRules {
    uint16_t id{0};
    bool reject_block_ips{true};
    bool allow_padding{false};
};

// Reads the answer to an A or AAAA query. Returns nullopt for errors, including NXDOMAIN, and
// for malformed or contradictory replies. An empty set means that the name has no such record.
std::optional<AnswerSet> parse_address_reply(
    Bytes message, std::string_view expected_name, uint16_t type, const ReplyRules& rules);

} // namespace dns_wire

} // namespace discorddpi
