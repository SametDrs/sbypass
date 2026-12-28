#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace discorddpi {

enum class PoisonVerdict : uint8_t { Clean, Poisoned, Unparseable };

[[nodiscard]] PoisonVerdict response_is_poisoned(std::span<const uint8_t> dns_message) noexcept;

// True for a complete, well-formed response with this A or AAAA address in its answer section.
[[nodiscard]] bool response_has_address(
    std::span<const uint8_t> dns_message,
    std::span<const uint8_t> address) noexcept;

// Shared wire readers for the guard, local queries and DoH replies.
namespace dns_wire {

using Bytes = std::span<const uint8_t>;

constexpr std::size_t kHeaderSize = 12;
constexpr std::size_t kQuestionTailSize = 4;
constexpr std::size_t kMaxNameSize = 255;

constexpr uint16_t kTypeA = 1;
constexpr uint16_t kTypeCname = 5;
constexpr uint16_t kTypeAAAA = 28;
constexpr uint16_t kTypeOpt = 41;
constexpr uint16_t kClassIn = 1;
constexpr uint16_t kQr = 0x8000;
constexpr uint16_t kTc = 0x0200;

constexpr uint16_t read_u16(const uint8_t* bytes) noexcept {
    return static_cast<uint16_t>((static_cast<uint16_t>(bytes[0]) << 8) | bytes[1]);
}

struct DnsName {
    // Keep label lengths in the key so a literal '.' within a label stays distinct.
    std::array<char, kMaxNameSize> wire{};
    std::size_t size{0};

    [[nodiscard]] std::string_view view() const noexcept { return {wire.data(), size}; }
};

struct Question {
    DnsName name;
    uint16_t type{0};
    std::size_t end{0};
};

struct Record {
    DnsName owner;
    uint16_t type{0};
    uint16_t rr_class{0};
    uint32_t ttl{0};
    std::size_t data_offset{0};
    std::size_t data_size{0};
};

struct LabelOffsets;
bool read_name(Bytes message, std::size_t& cursor, DnsName& name, bool compress,
               LabelOffsets* labels = nullptr) noexcept;
bool read_question(Bytes message, Question& question, bool compress,
                   LabelOffsets* labels = nullptr) noexcept;
bool read_record(Bytes message, std::size_t& cursor, Record& record, bool compress,
                 LabelOffsets* labels = nullptr) noexcept;
bool valid_opt(const Record& record, Bytes message) noexcept;
bool is_block_ip(Bytes address) noexcept;

} // namespace dns_wire

// True for a valid reply to an A (or other `type`) query which states that the name does not
// exist. False for server errors such as SERVFAIL and REFUSED, and for malformed replies.
[[nodiscard]] bool is_nxdomain_reply(
    std::span<const uint8_t> dns_message,
    std::string_view wire_name,
    uint16_t type = dns_wire::kTypeA) noexcept;

} // namespace discorddpi
