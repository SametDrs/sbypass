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
#include <winhttp.h>
#include "windivert.h"

#include "sdpi/dns_answer.hpp"
#include "sdpi/dns_block_learner.hpp"
#include "sdpi/dns_block_prober.hpp"
#include "sdpi/dns_fixer.hpp"
#include "sdpi/dns_poison.hpp"
#include "sdpi/dns_work_queues.hpp"
#include "sdpi/doh_client.hpp"
#include "sdpi/engine_log.hpp"
#include "sdpi/types.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <mutex>
#include <new>
#include <optional>
#include <span>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace discorddpi {
namespace {

using namespace dns_wire;
using detail::DnsQueue;
using InternetHandle = std::unique_ptr<void, decltype(&WinHttpCloseHandle)>;

constexpr std::size_t kUdpHeaderSize = 8;
constexpr std::size_t kIpv4HeaderSize = 20;
constexpr std::size_t kIpv6HeaderSize = 40;
constexpr std::size_t kMaxCacheEntries = 1024;
constexpr std::size_t kMaxHeldReplies = 32;
constexpr auto kQueryTimeout = std::chrono::seconds(5);
constexpr uint16_t kRa = 0x0080;

void write_u16(uint8_t* bytes, uint16_t value) noexcept {
    bytes[0] = static_cast<uint8_t>(value >> 8);
    bytes[1] = static_cast<uint8_t>(value);
}

void write_u32(uint8_t* bytes, uint32_t value) noexcept {
    write_u16(bytes, static_cast<uint16_t>(value >> 16));
    write_u16(bytes + 2, static_cast<uint16_t>(value));
}

void log_query(EngineLog& log, ProfileSet profiles, const Question& question, const WINDIVERT_ADDRESS& address,
               Bytes packet, std::size_t udp_offset, std::string_view action) noexcept {
    if (!log.enabled() || !domain_in_profiles(question.name.view(), profiles)) {
        return;
    }
    try {
        std::string name;
        auto labels = question.name.view();
        while (labels.size() > 1) {
            const auto len = static_cast<uint8_t>(labels.front());
            if (!name.empty()) {
                name += '.';
            }
            name.append(labels.substr(1, len));
            labels.remove_prefix(1 + len);
        }
        const auto version = packet[0] >> 4;
        log.write("dns qname={} qtype={} ip_version={} if_idx={} impostor={} "
                  "ip_next_header={} udp_offset={} action={}",
                  quote_log_field(name.empty() ? "." : name), question.type, version,
                  address.Network.IfIdx, static_cast<bool>(address.Impostor),
                  packet[version == 6 ? 6 : 9], udp_offset, action);
    } catch (const std::bad_alloc&) {
    }
}

bool parse_query(Bytes message, Question& question) noexcept {
    constexpr uint16_t kAllowedFlags = kRd | 0x0020 | 0x0010; // RD, AD, CD
    if (message.size() < kHeaderSize || (read_u16(message.data() + 2) & ~kAllowedFlags) != 0 ||
        read_u16(message.data() + 4) != 1 || read_u16(message.data() + 6) != 0 ||
        read_u16(message.data() + 8) != 0 || !read_question(message, question, false)) {
        return false;
    }

    const uint16_t additional = read_u16(message.data() + 10);
    if (additional == 0) {
        return question.end == message.size();
    }
    std::size_t cursor = question.end;
    Record opt;
    return additional == 1 && read_record(message, cursor, opt, false) &&
           opt.type == kTypeOpt && valid_opt(opt, message) && cursor == message.size();
}

enum class DnsPort { Source, Destination };

constexpr std::optional<std::size_t> find_udp_header(
    Bytes packet, DnsPort port = DnsPort::Destination) noexcept {
    if (packet.empty()) {
        return std::nullopt;
    }
    std::size_t offset = 0;
    if ((packet[0] >> 4) == 6) {
        if (packet.size() < kIpv6HeaderSize ||
            read_u16(packet.data() + 4) != packet.size() - kIpv6HeaderSize) {
            return std::nullopt;
        }
        offset = kIpv6HeaderSize;
        uint8_t next = packet[6];
        unsigned extensions = 0;
        while (next != static_cast<uint8_t>(Protocol::Udp)) {
            if (++extensions > 16 || packet.size() - offset < 8) {
                return std::nullopt;
            }
            if (next == 44) {
                // RFC 6946 atomic fragment: offset zero and M clear, all UDP bytes present.
                if (read_u16(packet.data() + offset + 2) != 0) {
                    return std::nullopt;
                }
                next = packet[offset];
                offset += 8;
                continue;
            }
            if ((next != 0 && next != 43 && next != 60) ||
                (next == 43 && packet[offset + 3] != 0)) {
                return std::nullopt;
            }
            const std::size_t extension_size = 8 * (1 + static_cast<std::size_t>(packet[offset + 1]));
            if (extension_size > packet.size() - offset) {
                return std::nullopt;
            }
            next = packet[offset];
            offset += extension_size;
        }
    } else {
        if (packet.size() < kIpv4HeaderSize || (packet[0] >> 4) != 4 ||
            packet[9] != static_cast<uint8_t>(Protocol::Udp) ||
            read_u16(packet.data() + 2) != packet.size() ||
            (read_u16(packet.data() + 6) & 0x3fffu) != 0) {
            return std::nullopt;
        }
        offset = 4 * (packet[0] & 0x0fu);
        if (offset < kIpv4HeaderSize || offset > packet.size()) {
            return std::nullopt;
        }
    }

    const std::size_t port_offset = port == DnsPort::Source ? 0 : 2;
    const auto udp = packet.subspan(offset);
    if (udp.size() < kUdpHeaderSize || read_u16(udp.data() + port_offset) != 53) {
        return std::nullopt;
    }
    // Inbound IP payloads may be padded. Keep outbound query validation strict.
    const auto length = read_u16(udp.data() + 4);
    if (length < kUdpHeaderSize || length > udp.size() ||
        (port == DnsPort::Destination && length != udp.size())) {
        return std::nullopt;
    }
    return offset;
}

constexpr std::optional<std::size_t> find_udp_header_src53(Bytes packet) noexcept {
    return find_udp_header(packet, DnsPort::Source);
}

// Build-time regression checks for UDP/53 sent to fe80::1. Only an atomic
// Fragment header can be removed without reassembling the UDP datagram.
static_assert([] {
    std::array<uint8_t, 56> wire{};
    wire[0] = 0x60;
    wire[5] = 8;
    wire[6] = 17;
    wire[24] = 0xfe;
    wire[25] = 0x80;
    wire[39] = 1;
    wire[43] = 53;
    wire[45] = 8;
    if (find_udp_header(Bytes(wire).first(48)) != 40) {
        return false;
    }
    wire[5] = 16;
    wire[6] = 44;
    wire[40] = 17;
    wire[43] = 0;
    wire[45] = 0;
    wire[51] = 53;
    wire[53] = 8;
    if (find_udp_header(wire) != 48) {
        return false;
    }
    wire[43] = 1; // M flag
    if (find_udp_header(wire)) {
        return false;
    }
    wire[43] = 8; // Nonzero offset
    return !find_udp_header(wire);
}());

struct WorkItem {
    Question question;
    // Outbound queries and replies with a learned address retain the whole datagram for
    // fallback. Other inbound replacements retain only the headers and question and must
    // never be reinjected as-is.
    std::vector<uint8_t> packet;
    // Set if the reply was held back because of this learned address.
    std::optional<BlockAddress> learned{};
    WINDIVERT_ADDRESS address{};
    std::size_t udp_offset{0};
    TimePoint deadline{};
};

struct CacheEntry {
    AnswerSet answers;
    TimePoint expires_at;
};

using AnswerCache = std::unordered_map<std::string, CacheEntry>;

// A raw IPv6 packet has no ScopeId field. Windows scopes inbound link-local
// addresses by the injection interface. Only recover a missing index if unique.
// The address table is cached so packet handling never queries it per packet.
class Ipv6ScopeCache {
public:
    DWORD find(const uint8_t* source, UINT32& index) noexcept {
        std::lock_guard lock(mutex_);
        const auto now = SteadyClock::now();
        if (!refreshed_at_ || now - *refreshed_at_ >= kRefreshInterval) {
            refreshed_at_ = now;
            refresh_error_ = refresh();
        }
        if (refresh_error_ != NO_ERROR) {
            return refresh_error_;
        }
        UINT32 found = 0;
        for (const Entry& entry : entries_) {
            if (std::memcmp(entry.address.data(), source, entry.address.size()) == 0) {
                if (found && found != entry.index) {
                    return ERROR_DUP_NAME;
                }
                found = entry.index;
            }
        }
        index = found;
        return found ? NO_ERROR : ERROR_NOT_FOUND;
    }

private:
    static constexpr auto kRefreshInterval = std::chrono::seconds(3);

    struct Entry {
        std::array<uint8_t, 16> address{};
        UINT32 index{0};
    };

    DWORD refresh() noexcept {
        entries_.clear();
        PMIB_UNICASTIPADDRESS_TABLE table = nullptr;
        const DWORD error = GetUnicastIpAddressTable(AF_INET6, &table);
        if (error != NO_ERROR) {
            return error;
        }
        const std::unique_ptr<MIB_UNICASTIPADDRESS_TABLE, decltype(&FreeMibTable)> rows(table, FreeMibTable);
        try {
            entries_.reserve(table->NumEntries);
        } catch (const std::bad_alloc&) {
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        for (ULONG i = 0; i < table->NumEntries; ++i) {
            Entry entry;
            std::memcpy(entry.address.data(), &table->Table[i].Address.Ipv6.sin6_addr, entry.address.size());
            entry.index = table->Table[i].InterfaceIndex;
            entries_.push_back(entry); // Capacity reserved above.
        }
        return NO_ERROR;
    }

    std::mutex mutex_;
    std::vector<Entry> entries_;
    std::optional<TimePoint> refreshed_at_;
    DWORD refresh_error_{NO_ERROR};
};

bool send_response(EngineLog& log, Ipv6ScopeCache& scopes, const DnsFixer::SendPacket& send_packet,
                   Bytes original,
                   const WINDIVERT_ADDRESS& original_address, std::size_t udp_offset,
                   const Question& question, const AnswerSet& answers) {
    std::array<uint8_t, kIpv6HeaderSize + kUdpHeaderSize + kMaxDnsResponse> packet{};
    const bool ipv6 = (original[0] >> 4) == 6;
    const std::size_t ip_size = ipv6 ? kIpv6HeaderSize : kIpv4HeaderSize;
    uint8_t* udp = packet.data() + ip_size;
    uint8_t* dns = udp + kUdpHeaderSize;
    const uint8_t* query = original.data() + udp_offset + kUdpHeaderSize;
    const std::size_t data_size = address_size(question.type);
    const std::size_t record_size = kRecordHeaderSize + data_size;
    const std::size_t count = std::min(answers.count, (kMaxDnsResponse - question.end) / record_size);
    uint16_t flags = kQr | kRa | (read_u16(query + 2) & kRd);
    if (count < answers.count || answers.truncated) {
        flags |= kTc;
    }
    write_u16(dns, read_u16(query));
    write_u16(dns + 2, flags);
    write_u16(dns + 4, 1);
    write_u16(dns + 6, static_cast<uint16_t>(count));
    std::memcpy(dns + kHeaderSize, query + kHeaderSize, question.end - kHeaderSize);

    uint8_t* rr = dns + question.end;
    for (std::size_t i = 0; i < count; ++i, rr += record_size) {
        write_u16(rr, 0xc00c); // Compressed owner points to the copied question name.
        write_u16(rr + 2, question.type);
        write_u16(rr + 4, kClassIn);
        write_u32(rr + 6, answers.ttl);
        write_u16(rr + 10, static_cast<uint16_t>(data_size));
        std::memcpy(rr + kRecordHeaderSize, answers.addresses[i].data(), data_size);
    }

    const auto udp_size = static_cast<uint16_t>(kUdpHeaderSize + question.end + count * record_size);
    const auto packet_size = static_cast<uint32_t>(ip_size + udp_size);
    // Outbound queries need a reversal. Captured replies already point at the client.
    const bool reverse = original_address.Outbound != 0;
    const uint8_t* ports = original.data() + udp_offset;
    write_u16(udp, read_u16(ports + (reverse ? 2 : 0)));
    write_u16(udp + 2, read_u16(ports + (reverse ? 0 : 2)));
    write_u16(udp + 4, udp_size);

    // Use a fresh IP header so source options and extension headers are not replayed backwards.
    const uint8_t protocol = static_cast<uint8_t>(Protocol::Udp);
    if (ipv6) {
        packet[0] = 0x60;
        write_u16(packet.data() + 4, udp_size);
        packet[6] = protocol;
        packet[7] = 64;
    } else {
        packet[0] = 0x45;
        write_u16(packet.data() + 2, static_cast<uint16_t>(packet_size));
        write_u16(packet.data() + 6, 0x4000); // IPv4 atomic datagram.
        packet[8] = 64;
        packet[9] = protocol;
    }
    const std::size_t src = ipv6 ? 8 : 12;
    const std::size_t dst = ipv6 ? 24 : 16;
    const std::size_t address_size = ipv6 ? 16 : 4;
    std::memcpy(packet.data() + src, original.data() + (reverse ? dst : src), address_size);
    std::memcpy(packet.data() + dst, original.data() + (reverse ? src : dst), address_size);

    WINDIVERT_ADDRESS inbound = original_address;
    inbound.Outbound = 0;
    inbound.Impostor = 0; // This is a newly synthesized reply.
    if (ipv6 && inbound.Network.IfIdx == 0 && packet[src] == 0xfe && (packet[src + 1] & 0xc0) == 0x80) {
        const DWORD error = scopes.find(packet.data() + dst, inbound.Network.IfIdx);
        if (error != NO_ERROR) {
            log.write("dns reply scope_error={} if_idx=0", error);
            return false;
        }
    }
    inbound.IPChecksum = 0;
    inbound.UDPChecksum = 0;
    inbound.TCPChecksum = 0;
    if (!WinDivertHelperCalcChecksums(packet.data(), packet_size, &inbound, 0)) {
        log.write("dns reply checksum_failed if_idx={}", inbound.Network.IfIdx);
        return false;
    }
    if (!send_packet(packet.data(), packet_size, &inbound)) {
        log.write("dns reply injection_failed win32_error={} if_idx={} sub_if_idx={}",
                  GetLastError(), inbound.Network.IfIdx, inbound.Network.SubIfIdx);
        return false;
    }
    return true;
}

} // namespace

struct DnsFixer::State {
    State(bool initial_enabled, EngineLog& logger, ProfileSet profiles, DnsFixerOptions options)
        : log(logger), enabled(initial_enabled), enabled_profiles(profiles),
          learning(options.learning), lookup(std::move(options.lookup)),
          held_doh(logger, [this] { return !active(); }),
          probe_doh(logger, [this] { return !active(); }),
          prober(learner, logger, profiles, [this] { return active(); },
                 [this](std::string_view name, uint16_t type) { return ask_doh(name, type); }) {}

    [[nodiscard]] bool active() const noexcept {
        return !stopping.load(std::memory_order_acquire) && enabled.load(std::memory_order_acquire);
    }

    [[nodiscard]] bool should_resolve(TimePoint deadline) const noexcept {
        return active() && SteadyClock::now() < deadline;
    }

    std::optional<AnswerSet> resolve(HINTERNET session, std::string_view name, TimePoint deadline) {
        auto query = build_address_query(name, kTypeA, 0);
        const auto query_size = static_cast<DWORD>(query.size);
        constexpr wchar_t headers[] =
            L"Content-Type: application/dns-message\r\nAccept: application/dns-message\r\n";

        DohResolverHealth::Tried tried;
        bool answered = false; // A resolver stated that the name does not exist.
        while (should_resolve(deadline)) {
            const auto started = SteadyClock::now();
            const auto index = resolver_health.next(tried, answered, started);
            if (!index) {
                break;
            }
            tried.set(*index);
            const auto resolver = kDohResolvers[*index];
            const auto mark_failed = [&] {
                resolver_health.failed(*index, SteadyClock::now());
            };
            // The deadline includes queueing and earlier resolvers. Blame this one
            // only if it used up a full I/O timeout by itself.
            const auto check_deadline = [&] {
                const auto now = SteadyClock::now();
                if (now < deadline) {
                    return;
                }
                log.write("doh resolver={} stage=deadline winhttp_error=0", resolver);
                if (now - started >= std::chrono::milliseconds(kDohIoTimeoutMs)) {
                    resolver_health.failed(*index, now);
                }
            };
            wchar_t ip[16]{};
            std::copy(resolver.begin(), resolver.end(), ip);
            InternetHandle connection(WinHttpConnect(session, ip, INTERNET_DEFAULT_HTTPS_PORT, 0),
                                      WinHttpCloseHandle);
            if (!connection) {
                log.write("doh resolver={} stage=connect winhttp_error={}", resolver, GetLastError());
                mark_failed();
                continue;
            }
            InternetHandle request(WinHttpOpenRequest(connection.get(), L"POST", L"/dns-query", nullptr,
                                                      WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                                      WINHTTP_FLAG_SECURE), WinHttpCloseHandle);
            DWORD disabled = WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES |
                             WINHTTP_DISABLE_AUTHENTICATION;
            if (!request || !WinHttpSetOption(request.get(), WINHTTP_OPTION_DISABLE_FEATURE,
                                              &disabled, sizeof(disabled)) ||
                !WinHttpSendRequest(request.get(), headers, static_cast<DWORD>(-1),
                                    query.bytes.data(), query_size, query_size, 0)) {
                log.write("doh resolver={} stage=request winhttp_error={}", resolver, GetLastError());
                mark_failed();
                continue;
            }
            if (!should_resolve(deadline)) {
                check_deadline();
                break;
            }
            if (!WinHttpReceiveResponse(request.get(), nullptr)) {
                log.write("doh resolver={} stage=receive winhttp_error={}", resolver, GetLastError());
                mark_failed();
                continue;
            }

            DWORD status = 0;
            DWORD size = sizeof(status);
            if (!WinHttpQueryHeaders(request.get(), WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                     WINHTTP_HEADER_NAME_BY_INDEX, &status, &size, WINHTTP_NO_HEADER_INDEX)) {
                log.write("doh resolver={} stage=status winhttp_error={}", resolver, GetLastError());
                mark_failed();
                continue;
            }
            DWORD header_error = ERROR_SUCCESS;
            if (status != HTTP_STATUS_OK || !has_dns_content_type(request.get(), header_error)) {
                log.write("doh resolver={} stage=headers http_status={} winhttp_error={}",
                          resolver, status, header_error);
                mark_failed();
                continue;
            }
            std::vector<uint8_t> body(kMaxDohBody + 1);
            std::size_t used = 0;
            while (should_resolve(deadline) && used <= kMaxDohBody) {
                const auto capacity = static_cast<DWORD>(std::min<std::size_t>(4096, body.size() - used));
                DWORD received = 0;
                if (!WinHttpReadData(request.get(), body.data() + used, capacity, &received)) {
                    log.write("doh resolver={} stage=read winhttp_error={}", resolver, GetLastError());
                    mark_failed();
                    break;
                }
                if (received == 0) {
                    if (auto answers = parse_address_reply(Bytes(body.data(), used), name, kTypeA, {})) {
                        resolver_health.succeeded(*index);
                        return answers;
                    }
                    // Often specific to this name (e.g. NXDOMAIN), so no cooldown. After
                    // SERVFAIL or REFUSED the resolvers in cooldown are still worth trying.
                    const bool nxdomain = is_nxdomain_reply(Bytes(body.data(), used), name);
                    answered = answered || nxdomain;
                    log.write("doh resolver={} stage={} winhttp_error=0", resolver,
                              nxdomain ? "nxdomain" : "invalid_dns_message");
                    break;
                }
                used += received;
            }
            if (used > kMaxDohBody) {
                log.write("doh resolver={} stage=oversize winhttp_error=0", resolver);
                mark_failed();
            }
            check_deadline();
        }
        return std::nullopt;
    }

    // Opens the session of the calling thread on first use.
    bool open_session(InternetHandle& session) noexcept {
        if (session) {
            return true;
        }
        session.reset(WinHttpOpen(L"sbypass DNS", WINHTTP_ACCESS_TYPE_NO_PROXY,
                                  WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0));
        if (!session) {
            log.write("doh resolver=all stage=open winhttp_error={}", GetLastError());
        } else if (!WinHttpSetTimeouts(session.get(), kDohIoTimeoutMs, kDohIoTimeoutMs,
                                           kDohIoTimeoutMs, kDohIoTimeoutMs)) {
            log.write("doh resolver=all stage=timeouts winhttp_error={}", GetLastError());
            session.reset();
        }
        return static_cast<bool>(session);
    }

    // The lookups of the DNS workers, which only need A records.
    std::optional<AnswerSet> ask_resolvers(InternetHandle& session, std::string_view name,
                                           TimePoint deadline) {
        if (lookup) {
            return lookup(name, kTypeA);
        }
        return open_session(session) ? resolve(session.get(), name, deadline) : std::nullopt;
    }

    // The lookups for learning. They stop promptly when the engine does.
    std::optional<AnswerSet> ask_resolvers(DohClient& client, std::string_view name, uint16_t type,
                                           TimePoint deadline) {
        return lookup ? lookup(name, type) : client.lookup(name, type, deadline);
    }

    // Only called from the thread of the prober.
    ProbeReply ask_doh(std::string_view name, uint16_t type) {
        ProbeReply reply;
        const auto answers =
            ask_resolvers(probe_doh, name, type, SteadyClock::now() + kQueryTimeout);
        if (!answers) {
            reply.kind = ReplyKind::Failed;
            return reply;
        }
        for (std::size_t i = 0; i < answers->count; ++i) {
            reply.addresses.push_back(BlockAddress::from(
                Bytes(answers->addresses[i]).first(address_size(type))));
        }
        reply.kind = reply.addresses.empty() ? ReplyKind::Empty : ReplyKind::Addresses;
        return reply;
    }

    template <typename Ask>
    std::optional<AnswerSet> get_answers(const WorkItem& item, AnswerCache& cache, bool& cache_hit,
                                         Ask&& ask) {
        // The wire name ends with the root label, so the type cannot be mistaken for a label.
        std::string key(item.question.name.view());
        key += static_cast<char>(item.question.type);
        const auto now = SteadyClock::now();
        const auto cached = cache.find(key);
        if (cached != cache.end()) {
            if (cached->second.expires_at > now) {
                cache_hits.fetch_add(1, std::memory_order_relaxed);
                cache_hit = true;
                AnswerSet answers = cached->second.answers;
                answers.ttl = static_cast<uint32_t>(
                    std::chrono::ceil<std::chrono::seconds>(cached->second.expires_at - now).count());
                return answers;
            }
            cache.erase(cached);
        }

        auto answers = ask();
        if (answers) {
            if (cache.size() >= kMaxCacheEntries) {
                cache.erase(cache.begin());
            }
            cache.emplace(std::move(key), CacheEntry{
                *answers, SteadyClock::now() + std::chrono::seconds(answers->ttl)});
        } else if (active()) {
            doh_failures.fetch_add(1, std::memory_order_relaxed);
        }
        return answers;
    }

    void count_profile_fix(const Question& question) noexcept {
        for (const auto profile : {Profile::Discord, Profile::Roblox}) {
            if (domain_in_profiles(question.name.view(), profile_bit(profile))) {
                profile_fixes[static_cast<std::size_t>(profile)].fetch_add(1, std::memory_order_relaxed);
            }
        }
    }

    bool enqueue(DnsQueue kind, WorkItem&& item) {
        {
            std::lock_guard lock(queue_mutex);
            if (!active() || !queues.try_push(kind, std::move(item))) {
                return false;
            }
        }
        (kind == DnsQueue::Outbound ? outbound_ready : poison_ready).notify_one();
        return true;
    }

    // Holds back a reply that contains a learned address. On a false result the caller delivers
    // the original reply, which is always better than none if the address was learned wrongly.
    bool hold_learned(Bytes original, const WINDIVERT_ADDRESS& address, std::size_t udp_offset,
                      Bytes dns, const Question& question) noexcept {
        if (!learning || (question.type != kTypeA && question.type != kTypeAAAA)) {
            return false;
        }
        const auto now = SteadyClock::now();
        const auto learned = learner.learned(
            question.type == kTypeA ? AddressFamily::V4 : AddressFamily::V6, now);
        if (!learned || !response_has_address(dns, learned->view())) {
            return false;
        }
        try {
            WorkItem item{question, {original.begin(), original.end()}, learned, address,
                          udp_offset, now + kQueryTimeout};
            std::lock_guard lock(queue_mutex);
            if (!active() || held.size() >= kMaxHeldReplies) {
                return false;
            }
            held.push_back(std::move(item));
        } catch (const std::bad_alloc&) {
            return false;
        }
        held_ready.notify_one();
        return true;
    }

    bool may_replace(const WorkItem& item, const AnswerSet& answers) {
        std::vector<BlockAddress> real;
        for (std::size_t i = 0; i < answers.count; ++i) {
            real.push_back(BlockAddress::from(
                Bytes(answers.addresses[i]).first(address_size(item.question.type))));
        }
        return learner.may_replace(item.question.name.view(), *item.learned, real, SteadyClock::now());
    }

    // Sends the original datagram of an item that could not be answered.
    void reinject(const WorkItem& item, std::string_view action) {
        const bool sent =
            send_packet(item.packet.data(), static_cast<uint32_t>(item.packet.size()), &item.address);
        const DWORD send_error = sent ? ERROR_SUCCESS : GetLastError();
        if (enabled.load(std::memory_order_acquire)) {
            if (sent) {
                log_query(log, enabled_profiles, item.question, item.address, item.packet,
                          item.udp_offset, action);
            } else {
                log_query(log, enabled_profiles, item.question, item.address, item.packet, item.udp_offset,
                          action == "doh-fail" ? "doh-fail-dropped" : "dropped");
                log.write("dns reinject_failed win32_error={} if_idx={}", send_error,
                          item.address.Network.IfIdx);
            }
        }
    }

    // Replies with a learned address have a queue, a thread and DoH connections of their
    // own, so that they can never make a reply with a built-in address expire. After a stop
    // this still delivers what is left in the queue.
    void held_loop() {
        AnswerCache cache;
        for (;;) {
            WorkItem item;
            {
                std::unique_lock lock(queue_mutex);
                held_ready.wait(lock, [this] {
                    return stopping.load(std::memory_order_acquire) || !held.empty();
                });
                if (held.empty()) {
                    return;
                }
                item = std::move(held.front());
                held.pop_front();
            }
            std::string_view action = "passthrough";
            try {
                if (should_resolve(item.deadline)) {
                    bool cached = false;
                    const auto answers = get_answers(item, cache, cached, [&] {
                        return ask_resolvers(held_doh, item.question.name.view(),
                                             item.question.type, item.deadline);
                    });
                    if (answers && should_resolve(item.deadline) && may_replace(item, *answers) &&
                        send_response(log, scopes, send_packet, item.packet, item.address,
                                      item.udp_offset, item.question, *answers)) {
                        count_profile_fix(item.question);
                        poison_replaced.fetch_add(1, std::memory_order_relaxed);
                        log_query(log, enabled_profiles, item.question, item.address, item.packet,
                                  item.udp_offset, "poison-replaced");
                        continue;
                    }
                    if (!answers && active()) {
                        action = "doh-fail";
                    }
                }
            } catch (const std::bad_alloc&) {
                // Deliver the original reply.
            }
            reinject(item, action);
        }
    }

    void worker_loop(DnsQueue kind) {
        // WinHTTP is synchronous. Reserve a worker, session and cache for outbound
        // queries so even an in-flight poison lookup cannot block or evict them.
        const bool replacing_poison = kind == DnsQueue::Poison;
        auto& ready = replacing_poison ? poison_ready : outbound_ready;
        InternetHandle session(nullptr, WinHttpCloseHandle);
        AnswerCache cache;
        for (;;) {
            WorkItem item;
            {
                std::unique_lock lock(queue_mutex);
                ready.wait(lock, [this, kind] {
                    return stopping.load(std::memory_order_acquire) || queues.next() == kind;
                });
                if (queues.next() != kind) {
                    return;
                }
                item = queues.pop();
                if (!replacing_poison && queues.next() == DnsQueue::Poison) {
                    poison_ready.notify_one();
                }
            }

            std::string_view action = "passthrough";
            try {
                if (should_resolve(item.deadline)) {
                    bool cached = false;
                    const auto answers = get_answers(item, cache, cached, [&] {
                        return ask_resolvers(session, item.question.name.view(), item.deadline);
                    });
                    if (answers && should_resolve(item.deadline) &&
                        send_response(log, scopes, send_packet, item.packet, item.address,
                                      item.udp_offset, item.question, *answers)) {
                        count_profile_fix(item.question);
                        if (replacing_poison) {
                            poison_replaced.fetch_add(1, std::memory_order_relaxed);
                            action = "poison-replaced";
                        } else {
                            queries_fixed.fetch_add(1, std::memory_order_relaxed);
                            action = cached ? "cached" : "answered";
                        }
                        log_query(log, enabled_profiles, item.question, item.address, item.packet,
                                  item.udp_offset, action);
                        continue;
                    }
                    if (!answers && active()) {
                        action = "doh-fail";
                    }
                }
            } catch (const std::bad_alloc&) {
                // Only outbound queries have an original datagram to fall back to.
            }
            if (replacing_poison) {
                // Includes resolution/injection failure, expiry, disable and shutdown.
                poison_dropped.fetch_add(1, std::memory_order_relaxed);
                continue;
            }
            reinject(item, action);
        }
    }

    EngineLog& log;
    std::atomic<bool> enabled;
    const ProfileSet enabled_profiles;
    const bool learning;
    const DnsFixerOptions::Lookup lookup;
    std::atomic<bool> stopping{true};
    std::atomic<uint64_t> queries_seen{0};
    std::atomic<uint64_t> queries_fixed{0};
    std::atomic<uint64_t> doh_failures{0};
    std::atomic<uint64_t> cache_hits{0};
    std::atomic<uint64_t> poison_replaced{0};
    std::atomic<uint64_t> poison_dropped{0};
    std::atomic<uint64_t> non_target_queries{0};
    std::array<std::atomic<uint64_t>, kProfileCount> profile_fixes{};
    Ipv6ScopeCache scopes;
    DohResolverHealth resolver_health{kResolverCooldown};
    DnsBlockLearner learner;
    DohClient held_doh;  // Only used by held_worker.
    DohClient probe_doh; // Only used by the thread of the prober.

    std::mutex queue_mutex;
    std::condition_variable outbound_ready;
    std::condition_variable poison_ready;
    std::condition_variable held_ready;
    detail::DnsWorkQueues<WorkItem> queues;
    std::deque<WorkItem> held; // Replies with a learned address.
    SendPacket send_packet;
    std::thread outbound_worker;
    std::thread poison_worker;
    std::thread held_worker;
    DnsBlockProber prober; // Last, because its thread uses the members above.
};

DnsFixer::DnsFixer(bool enabled, EngineLog& log, ProfileSet enabled_profiles, DnsFixerOptions options)
    : state_(std::make_unique<State>(enabled, log, enabled_profiles, std::move(options))) {}

DnsFixer::~DnsFixer() {
    stop();
}

void DnsFixer::start(SendPacket send_packet) {
    state_->send_packet = std::move(send_packet);
    state_->stopping.store(false, std::memory_order_release);
    try {
        state_->outbound_worker = std::thread(&State::worker_loop, state_.get(), DnsQueue::Outbound);
        state_->poison_worker = std::thread(&State::worker_loop, state_.get(), DnsQueue::Poison);
        if (state_->learning) {
            state_->held_worker = std::thread(&State::held_loop, state_.get());
            state_->prober.start();
        }
    } catch (...) {
        stop();
        throw;
    }
}

void DnsFixer::stop() {
    {
        std::lock_guard lock(state_->queue_mutex);
        state_->stopping.store(true, std::memory_order_release);
        state_->poison_dropped.fetch_add(state_->queues.discard_poison(), std::memory_order_relaxed);
    }
    state_->prober.request_stop();
    state_->outbound_ready.notify_one();
    state_->poison_ready.notify_one();
    state_->held_ready.notify_one();
    const bool was_running = state_->outbound_worker.joinable();
    if (was_running) {
        state_->outbound_worker.join();
    }
    if (state_->poison_worker.joinable()) {
        state_->poison_worker.join();
    }
    if (state_->held_worker.joinable()) {
        state_->held_worker.join();
    }
    state_->prober.stop();
    if (was_running && state_->enabled.load(std::memory_order_acquire)) {
        state_->log.write("dns summary queries_seen={} queries_fixed={} non_target_passthrough={} "
                          "doh_failures={} cache_hits={} dns_poison_replaced={} dns_poison_dropped={}",
                          state_->queries_seen.load(std::memory_order_relaxed),
                          state_->queries_fixed.load(std::memory_order_relaxed),
                          state_->non_target_queries.load(std::memory_order_relaxed),
                          state_->doh_failures.load(std::memory_order_relaxed),
                          state_->cache_hits.load(std::memory_order_relaxed),
                          state_->poison_replaced.load(std::memory_order_relaxed),
                          state_->poison_dropped.load(std::memory_order_relaxed));
    }
}

DnsBlockLearner& DnsFixer::block_learner() noexcept {
    return state_->learner;
}

void DnsFixer::set_enabled(bool enabled) noexcept {
    state_->enabled.store(enabled, std::memory_order_release);
}

bool DnsFixer::enabled() const noexcept {
    return state_->enabled.load(std::memory_order_acquire);
}

bool DnsFixer::try_handle(const uint8_t* packet, uint32_t packet_len,
                         const void* windivert_addr) noexcept {
    if (!state_->active()) {
        return false;
    }
    const Bytes original(packet, packet_len);
    const auto offset = find_udp_header(original);
    if (offset && state_->prober.owns_port((original[0] >> 4) == 6,
                                           read_u16(original.data() + *offset))) {
        return false;
    }
    Question question;
    if (!offset || !parse_query(original.subspan(*offset + kUdpHeaderSize), question)) {
        return false;
    }
    const auto& address = *static_cast<const WINDIVERT_ADDRESS*>(windivert_addr);
    state_->queries_seen.fetch_add(1, std::memory_order_relaxed);
    if (!domain_in_profiles(question.name.view(), state_->enabled_profiles)) {
        // Count unmatched queries before any path that logs a name.
        state_->non_target_queries.fetch_add(1, std::memory_order_relaxed);
        return false;
    }
    // The caller reinjects the original on a false result.
    const auto passthrough = [&]() {
        if (state_->active()) {
            log_query(state_->log, state_->enabled_profiles, question, address, original,
                      *offset, "passthrough");
        }
        return false;
    };

    if (question.type != kTypeA) {
        if (state_->active() && send_response(state_->log, state_->scopes, state_->send_packet, original,
                                              address, *offset, question, AnswerSet{})) {
            state_->queries_fixed.fetch_add(1, std::memory_order_relaxed);
            state_->count_profile_fix(question);
            log_query(state_->log, state_->enabled_profiles, question, address, original,
                      *offset, "answered");
            return true;
        }
        return passthrough();
    }

    try {
        if (state_->enqueue(DnsQueue::Outbound, WorkItem{
                question, {original.begin(), original.end()}, std::nullopt, address,
                *offset, SteadyClock::now() + kQueryTimeout})) {
            return true;
        }
    } catch (const std::bad_alloc&) {
        // Let the caller reinject the original query.
    }
    return passthrough();
}

bool DnsFixer::try_handle_response(const uint8_t* packet, uint32_t packet_len,
                                  const void* windivert_addr) noexcept {
    if (!state_->active() || !packet || !windivert_addr) {
        return false;
    }
    const auto& address = *static_cast<const WINDIVERT_ADDRESS*>(windivert_addr);
    if (address.Outbound || address.Loopback) {
        return false;
    }
    const Bytes original(packet, packet_len);
    const auto offset = find_udp_header_src53(original);
    if (!offset) {
        return false;
    }
    const auto udp = original.subspan(*offset);
    const auto dns = udp.first(read_u16(udp.data() + 4)).subspan(kUdpHeaderSize);
    if (state_->prober.owns_port((original[0] >> 4) == 6, read_u16(udp.data() + 2))) {
        return false;
    }
    const auto verdict = response_is_poisoned(dns);
    Question question;
    if (verdict == PoisonVerdict::Unparseable || !read_question(dns, question, false)) {
        return false;
    }
    if (verdict == PoisonVerdict::Clean) {
        return state_->hold_learned(original, address, *offset, dns, question);
    }
    if (!state_->active()) {
        return false;
    }

    try {
        if (question.type != kTypeA) {
            // Local NODATA needs neither a resolver nor a queue slot.
            if (send_response(state_->log, state_->scopes, state_->send_packet, original,
                              address, *offset, question, AnswerSet{})) {
                state_->poison_replaced.fetch_add(1, std::memory_order_relaxed);
                state_->count_profile_fix(question);
                log_query(state_->log, state_->enabled_profiles, question, address, original,
                          *offset, "poison-replaced");
                return true;
            }
        } else {
            const auto prefix = original.first(*offset + kUdpHeaderSize + question.end);
            if (state_->enqueue(DnsQueue::Poison, WorkItem{
                    question, {prefix.begin(), prefix.end()}, std::nullopt, address,
                    *offset, SteadyClock::now() + kQueryTimeout})) {
                return true;
            }
        }
    } catch (const std::bad_alloc&) {
        // Never reinject the original poisoned answer on allocation failure.
    }
    state_->poison_dropped.fetch_add(1, std::memory_order_relaxed);
    return true;
}

void DnsFixer::populate_stats(EngineStatsSnapshot& stats) const noexcept {
    stats.dns_queries_seen = state_->queries_seen.load(std::memory_order_relaxed);
    stats.dns_queries_fixed = state_->queries_fixed.load(std::memory_order_relaxed);
    stats.dns_doh_failures = state_->doh_failures.load(std::memory_order_relaxed);
    stats.dns_cache_hits = state_->cache_hits.load(std::memory_order_relaxed);
    stats.dns_poison_replaced = state_->poison_replaced.load(std::memory_order_relaxed);
    stats.dns_poison_dropped = state_->poison_dropped.load(std::memory_order_relaxed);
    for (std::size_t i = 0; i < kProfileCount; ++i) {
        stats.profiles[i].dns_fixes = state_->profile_fixes[i].load(std::memory_order_relaxed);
    }
    const auto learning = state_->learner.status(SteadyClock::now());
    const bool may_learn = state_->learning && state_->active();
    stats.dns_learning_state = to_string(may_learn ? learning.state : LearnState::Disabled);
    stats.dns_learning_result = to_string(learning.last_result);
    stats.dns_learned_addresses = learning.learned;
}

} // namespace discorddpi
