#include "sdpi/dns_answer.hpp"

#include <algorithm>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

namespace discorddpi::dns_wire {
namespace {

struct AnswerRecord {
    std::string owner;
    std::string alias;
    std::array<uint8_t, 16> address{};
    uint32_t ttl{0};
};

void write_u16(uint8_t* bytes, uint16_t value) noexcept {
    bytes[0] = static_cast<uint8_t>(value >> 8);
    bytes[1] = static_cast<uint8_t>(value);
}

} // namespace

AddressQuery build_address_query(std::string_view wire_name, uint16_t type, uint16_t id) noexcept {
    AddressQuery query;
    if (wire_name.size() > kMaxNameSize) {
        return query;
    }
    uint8_t* bytes = query.bytes.data();
    write_u16(bytes, id);
    write_u16(bytes + 2, kRd);
    write_u16(bytes + 4, 1);
    std::memcpy(bytes + kHeaderSize, wire_name.data(), wire_name.size());
    write_u16(bytes + kHeaderSize + wire_name.size(), type);
    write_u16(bytes + kHeaderSize + wire_name.size() + 2, kClassIn);
    query.size = kHeaderSize + wire_name.size() + kQuestionTailSize;
    return query;
}

std::optional<AnswerSet> parse_address_reply(
    Bytes message, std::string_view expected_name, uint16_t type, const ReplyRules& rules) {
    if (type != kTypeA && type != kTypeAAAA) {
        return std::nullopt;
    }
    Question question;
    if (message.size() < kHeaderSize || read_u16(message.data()) != rules.id ||
        read_u16(message.data() + 4) != 1 || !read_question(message, question, true) ||
        question.type != type || question.name.view() != expected_name) {
        return std::nullopt;
    }
    const uint16_t flags = read_u16(message.data() + 2);
    if ((flags & kQr) == 0 || (flags & (0x780f | kTc | 0x0040)) != 0) {
        return std::nullopt;
    }

    const auto answer_count = read_u16(message.data() + 6);
    const auto authority_count = read_u16(message.data() + 8);
    const auto additional_count = read_u16(message.data() + 10);
    const std::size_t authority_start = answer_count;
    const std::size_t additional_start = authority_start + authority_count;
    const std::size_t record_count = additional_start + additional_count;
    std::size_t cursor = question.end;
    std::vector<AnswerRecord> answers;
    bool saw_opt = false;
    for (std::size_t i = 0; i < record_count; ++i) {
        Record record;
        if (!read_record(message, cursor, record, true)) {
            return std::nullopt;
        }
        if (record.type == kTypeOpt) {
            if (i < additional_start || saw_opt || !valid_opt(record, message)) {
                return std::nullopt;
            }
            saw_opt = true;
        }
        if (i >= authority_start || record.rr_class != kClassIn ||
            (record.type != type && record.type != kTypeCname)) {
            continue;
        }

        AnswerRecord answer;
        answer.owner = record.owner.view();
        answer.ttl = record.ttl;
        if (record.type == type) {
            if (record.data_size != address_size(type) ||
                (rules.reject_block_ips &&
                 is_block_ip(message.subspan(record.data_offset, record.data_size)))) {
                return std::nullopt;
            }
            std::memcpy(answer.address.data(), message.data() + record.data_offset, record.data_size);
        } else {
            DnsName alias;
            std::size_t alias_end = record.data_offset;
            if (!read_name(message.first(cursor), alias_end, alias, true) || alias_end != cursor) {
                return std::nullopt;
            }
            answer.alias = alias.view();
        }
        answers.push_back(std::move(answer));
    }
    if (cursor != message.size() && !rules.allow_padding) {
        return std::nullopt;
    }

    // Follow only the requested owner's CNAME chain. Ignore unrelated address records.
    AnswerSet result;
    std::string_view owner = expected_name;
    for (unsigned hop = 0; hop <= 16; ++hop) {
        std::string_view alias;
        for (const AnswerRecord& answer : answers) {
            if (answer.owner != owner) {
                continue;
            }
            result.ttl = std::min(result.ttl, answer.ttl);
            if (!answer.alias.empty()) {
                if (!alias.empty() && alias != answer.alias) {
                    return std::nullopt;
                }
                alias = answer.alias;
            } else if (result.count == result.addresses.size()) {
                result.truncated = true;
            } else {
                result.addresses[result.count++] = answer.address;
            }
        }
        if (alias.empty()) {
            // NODATA (NOERROR, no address record): answer empty instead of falling back
            // to the ISP resolver, which could return a poisoned address.
            if (result.count == 0) {
                result.ttl = 60u;
                return result;
            }
            result.ttl = std::clamp(result.ttl, 60u, 3600u);
            return result;
        }
        if (result.count != 0) {
            return std::nullopt;
        }
        owner = alias;
    }
    return std::nullopt;
}

} // namespace discorddpi::dns_wire
