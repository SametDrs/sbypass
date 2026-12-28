#include "sdpi/dns_poison.hpp"

#include <algorithm>
#include <bitset>

namespace discorddpi {
namespace dns_wire {
namespace {

constexpr uint16_t kTypeNs = 2;
constexpr uint16_t kTypeSoa = 6;
constexpr uint16_t kTypePtr = 12;
constexpr uint16_t kTypeMx = 15;
// Türk Telekom block page. Extend when other ISPs are seen.
constexpr uint8_t kBlockV4[] = {195, 175, 254, 2};
constexpr uint8_t kBlockV6[] = {0x2a, 0x01, 0x03, 0x58, 0x40, 0x14, 0x0a, 0x00,
                                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03};
constexpr Bytes kBlockIps[] = {kBlockV4, kBlockV6};

} // namespace

bool is_block_ip(Bytes address) noexcept {
    for (const auto blocked : kBlockIps) {
        if (std::ranges::equal(address, blocked)) {
            return true;
        }
    }
    return false;
}

uint32_t read_u32(const uint8_t* bytes) noexcept {
    return (static_cast<uint32_t>(read_u16(bytes)) << 16) | read_u16(bytes + 2);
}

// Compression has a 14-bit offset. Only follow pointers to names or suffixes
// already encountered, never to an incidental zero in a length, TTL or payload.
struct LabelOffsets {
    std::bitset<1u << 14> starts;
};

bool read_name(Bytes message, std::size_t& cursor, DnsName& name, bool compress,
               LabelOffsets* labels) noexcept {
    std::size_t pos = cursor;
    std::size_t limit = message.size();
    unsigned jumps = 0;
    name.size = 0;
    while (pos < limit) {
        if (labels && jumps == 0 && pos < labels->starts.size()) {
            labels->starts[pos] = true;
        }
        const uint8_t len = message[pos++];
        if ((len & 0xc0) == 0xc0) {
            if (!compress || pos == limit || ++jumps > 128) {
                return false;
            }
            const std::size_t target = (static_cast<std::size_t>(len & 0x3f) << 8) | message[pos];
            // Each pointer must end the current name and refer to already encoded data.
            // Lowering the limit also rejects names that revisit the same bytes.
            if (target < kHeaderSize || target >= pos - 1 || (labels && !labels->starts[target])) {
                return false;
            }
            if (jumps == 1) {
                cursor = pos + 1;
            }
            limit = pos - 1;
            pos = target;
            continue;
        }
        if (len > 63 || len > limit - pos || name.size + 1 + len > name.wire.size()) {
            return false;
        }
        name.wire[name.size++] = static_cast<char>(len);
        if (len == 0) {
            if (jumps == 0) {
                cursor = pos;
            }
            return true;
        }
        for (unsigned i = 0; i < len; ++i) {
            const uint8_t byte = message[pos++];
            name.wire[name.size++] = static_cast<char>(
                byte >= 'A' && byte <= 'Z' ? byte + ('a' - 'A') : byte);
        }
    }
    return false;
}

bool read_question(Bytes message, Question& question, bool compress, LabelOffsets* labels) noexcept {
    std::size_t cursor = kHeaderSize;
    if (!read_name(message, cursor, question.name, compress, labels) ||
        message.size() - cursor < kQuestionTailSize) {
        return false;
    }
    question.type = read_u16(message.data() + cursor);
    question.end = cursor + kQuestionTailSize;
    return question.type != 0 && read_u16(message.data() + cursor + 2) == kClassIn;
}

bool read_record(Bytes message, std::size_t& cursor, Record& record, bool compress,
                 LabelOffsets* labels) noexcept {
    if (!read_name(message, cursor, record.owner, compress, labels) || message.size() - cursor < 10) {
        return false;
    }
    const uint8_t* header = message.data() + cursor;
    record.type = read_u16(header);
    record.rr_class = read_u16(header + 2);
    record.ttl = read_u32(header + 4);
    record.data_size = read_u16(header + 8);
    record.data_offset = cursor + 10;
    if (message.size() - record.data_offset < record.data_size) {
        return false;
    }
    cursor = record.data_offset + record.data_size;
    return true;
}

bool valid_opt(const Record& record, Bytes message) noexcept {
    // EDNS(0) with zero extended RCODE and no reserved flags.
    if (record.owner.size != 1 || (record.ttl & ~0x8000u) != 0) {
        return false;
    }
    auto options = message.subspan(record.data_offset, record.data_size);
    while (!options.empty()) {
        if (options.size() < 4) {
            return false;
        }
        const std::size_t size = read_u16(options.data() + 2);
        if (size > options.size() - 4) {
            return false;
        }
        options = options.subspan(4 + size);
    }
    return true;
}

} // namespace dns_wire

namespace {

// Poisoned means that `matches` accepted an A or AAAA address in the answer section.
template <typename Matches>
PoisonVerdict scan_response(std::span<const uint8_t> dns_message, Matches matches) noexcept {
    using namespace dns_wire;
    if (dns_message.size() < kHeaderSize || dns_message.size() > 65535) {
        return PoisonVerdict::Unparseable;
    }
    const auto* header = dns_message.data();
    const uint16_t flags = read_u16(header + 2);
    LabelOffsets labels;
    Question question;
    // Require a complete standard response with one self-contained IN question.
    if ((flags & (kQr | 0x7800 | kTc | 0x0040)) != kQr || read_u16(header + 4) != 1 ||
        !read_question(dns_message, question, false, &labels)) {
        return PoisonVerdict::Unparseable;
    }

    const std::size_t answers = read_u16(header + 6);
    const std::size_t additional_start = answers + read_u16(header + 8);
    const std::size_t records = additional_start + read_u16(header + 10);
    std::size_t cursor = question.end;
    if (records > (dns_message.size() - cursor) / 11) { // Root label + fixed RR fields.
        return PoisonVerdict::Unparseable;
    }
    bool poisoned = false;
    bool saw_opt = false;
    for (std::size_t i = 0; i < records; ++i) {
        Record record;
        if (!read_record(dns_message, cursor, record, true, &labels)) {
            return PoisonVerdict::Unparseable;
        }
        if (record.type == kTypeOpt) {
            if (i < additional_start || saw_opt || !valid_opt(record, dns_message)) {
                return PoisonVerdict::Unparseable;
            }
            saw_opt = true;
        } else if (record.type == kTypeCname || record.type == kTypeNs ||
                   record.type == kTypePtr || record.type == kTypeMx || record.type == kTypeSoa) {
            // Later records (including glue) can refer to a name inside RDATA.
            std::size_t end = record.data_offset;
            if (record.type == kTypeMx) {
                end += 2; // Preference.
            }
            DnsName name;
            const auto bounded = dns_message.first(cursor);
            if (!read_name(bounded, end, name, true, &labels)) {
                return PoisonVerdict::Unparseable;
            }
            if (record.type == kTypeSoa) {
                // MNAME and RNAME are followed by five 32-bit integers.
                if (!read_name(bounded, end, name, true, &labels) || cursor - end != 20) {
                    return PoisonVerdict::Unparseable;
                }
            } else if (end != cursor) {
                return PoisonVerdict::Unparseable;
            }
        } else if (record.rr_class == kClassIn &&
                   (record.type == kTypeA || record.type == kTypeAAAA)) {
            if (record.data_size != (record.type == kTypeA ? 4u : 16u)) {
                return PoisonVerdict::Unparseable;
            }
            if (i < answers && matches(dns_message.subspan(record.data_offset, record.data_size))) {
                poisoned = true;
            }
        }
    }
    // All declared records were validated. Any remaining bytes are padding.
    return poisoned ? PoisonVerdict::Poisoned : PoisonVerdict::Clean;
}

} // namespace

PoisonVerdict response_is_poisoned(std::span<const uint8_t> dns_message) noexcept {
    return scan_response(dns_message, dns_wire::is_block_ip);
}

bool response_has_address(std::span<const uint8_t> dns_message,
                          std::span<const uint8_t> address) noexcept {
    return scan_response(dns_message, [address](std::span<const uint8_t> candidate) noexcept {
        return std::ranges::equal(candidate, address);
    }) == PoisonVerdict::Poisoned;
}

bool is_nxdomain_reply(
    std::span<const uint8_t> dns_message,
    std::string_view wire_name,
    uint16_t type) noexcept {
    using namespace dns_wire;
    constexpr uint16_t kRcodeMask = 0x000f;
    constexpr uint16_t kNxDomain = 3;
    // Clean also means that the message is a complete, well-formed response.
    Question question;
    return response_is_poisoned(dns_message) == PoisonVerdict::Clean &&
        (read_u16(dns_message.data() + 2) & kRcodeMask) == kNxDomain &&
        read_question(dns_message, question, false) &&
        question.type == type && question.name.view() == wire_name;
}

} // namespace discorddpi
