#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include "windivert.h"

#include "sdpi/dns_poison.hpp"
#include "sdpi/dns_work_queues.hpp"
#include "sdpi/windivert_manager.hpp"
#include "test_support.hpp"

#include <algorithm>
#include <deque>
#include <initializer_list>
#include <string_view>
#include <thread>
#include <vector>

namespace {

using namespace discorddpi;
using Message = std::vector<uint8_t>;

Message response(uint8_t type, uint8_t answers = 1) {
    return {0x12, 0x34, 0x81, 0x80, 0, 1, 0, answers, 0, 0, 0, 0,
            3, 'w', 'w', 'w', 6, 'r', 'o', 'b', 'l', 'o', 'x', 3, 'c', 'o', 'm', 0,
            0, type, 0, 1};
}

void append_record(Message& message, uint8_t type, std::initializer_list<uint8_t> data,
                   uint8_t owner = 12) {
    message.insert(message.end(), {0xc0, owner, 0, type, 0, 1, 0, 0, 0, 60,
                                   0, static_cast<uint8_t>(data.size())});
    message.insert(message.end(), data);
}

void test_poisoned_aaaa() {
    auto message = response(28);
    append_record(message, 28, {0x2a, 0x01, 0x03, 0x58, 0x40, 0x14, 0x0a, 0,
                                0, 0, 0, 0, 0, 0, 0, 3});
    CHECK(response_is_poisoned(message) == PoisonVerdict::Poisoned);
    message.back() = 4;
    CHECK(response_is_poisoned(message) == PoisonVerdict::Clean);
}

void test_poisoned_a_after_cname() {
    auto message = response(1, 2);
    const auto alias = static_cast<uint8_t>(message.size() + 12);
    append_record(message, 5, {3, 'c', 'd', 'n', 0xc0, 16}); // cdn.roblox.com
    append_record(message, 1, {195, 175, 254, 2}, alias);
    CHECK(response_is_poisoned(message) == PoisonVerdict::Poisoned);
}

void test_clean_answers() {
    auto message = response(1);
    append_record(message, 1, {128, 116, 21, 3});
    CHECK(response_is_poisoned(message) == PoisonVerdict::Clean);
    CHECK(response_is_poisoned(response(28, 0)) == PoisonVerdict::Clean);
    message[11] = 1;
    append_record(message, 1, {195, 175, 254, 2}); // Additional, not an answer.
    CHECK(response_is_poisoned(message) == PoisonVerdict::Clean);
}

void test_dns_padding() {
    auto message = response(1);
    append_record(message, 1, {195, 175, 254, 2});
    const auto last_address_byte = message.size() - 1;
    message.insert(message.end(), {0, 0xff, 0xc0, 0});
    CHECK(response_is_poisoned(message) == PoisonVerdict::Poisoned);
    message[last_address_byte] = 3;
    CHECK(response_is_poisoned(message) == PoisonVerdict::Clean);
    message[11] = 1; // A declared additional record must still parse.
    CHECK(response_is_poisoned(message) == PoisonVerdict::Unparseable);
}

void test_nxdomain_reply() {
    using namespace std::string_view_literals;
    constexpr auto name = "\3www\6roblox\3com\0"sv;
    auto message = response(1, 0);
    CHECK(!is_nxdomain_reply(message, name)); // NODATA is handled as a usable answer.
    for (const int rcode : {1, 2, 4, 5}) { // Includes SERVFAIL and REFUSED.
        message[3] = static_cast<uint8_t>(0x80 | rcode);
        CHECK(!is_nxdomain_reply(message, name));
    }
    message[3] = 0x83;
    CHECK(is_nxdomain_reply(message, name));
    CHECK(!is_nxdomain_reply(message, "\6roblox\3com\0"sv));
    CHECK(!is_nxdomain_reply({}, name));
    message.pop_back();
    CHECK(!is_nxdomain_reply(message, name));
    message = response(28, 0);
    message[3] = 0x83;
    CHECK(!is_nxdomain_reply(message, name));
}

void test_dns_work_queues() {
    using detail::DnsQueue;
    detail::DnsWorkQueues<int> queues;
    CHECK(!queues.next());
    for (int i = 0; i < 64; ++i) {
        CHECK(queues.try_push(DnsQueue::Poison, 1000 + i));
    }
    CHECK(!queues.try_push(DnsQueue::Poison, 1064));
    CHECK(queues.next() == DnsQueue::Poison);
    for (int i = 0; i < 256; ++i) {
        CHECK(queues.try_push(DnsQueue::Outbound, int{i}));
    }
    CHECK(!queues.try_push(DnsQueue::Outbound, 256));
    for (int i = 0; i < 256; ++i) {
        CHECK(queues.next() == DnsQueue::Outbound);
        CHECK(queues.pop() == i);
    }
    CHECK(queues.next() == DnsQueue::Poison);
    CHECK(queues.pop() == 1000);
    CHECK(queues.try_push(DnsQueue::Outbound, 257));
    CHECK(queues.next() == DnsQueue::Outbound);
    std::deque<int> poison;
    queues.take_poison(poison);
    CHECK(poison.size() == 63 && poison.front() == 1001 && poison.back() == 1063);
    CHECK(queues.pop() == 257);
    CHECK(!queues.next());
}

void test_truncated_and_malformed_responses() {
    auto message = response(1);
    append_record(message, 1, {195, 175, 254, 2});
    for (std::size_t size = 0; size < message.size(); ++size) {
        CHECK(response_is_poisoned(std::span<const uint8_t>(message).first(size)) ==
              PoisonVerdict::Unparseable);
    }
    message[7] = 2; // Never act on a match before validating the rest of the message.
    CHECK(response_is_poisoned(message) == PoisonVerdict::Unparseable);
    message[7] = 1;
    message[2] = 1; // QR clear.
    CHECK(response_is_poisoned(message) == PoisonVerdict::Unparseable);
    message = response(28);
    append_record(message, 28, {195, 175, 254, 2});
    CHECK(response_is_poisoned(message) == PoisonVerdict::Unparseable);
}

void test_compression_loops() {
    auto message = response(1);
    const auto owner = static_cast<uint8_t>(message.size());
    append_record(message, 1, {195, 175, 254, 2}, owner);
    CHECK(response_is_poisoned(message) == PoisonVerdict::Unparseable);
    message[owner + 1] = 0xff; // Outside the message.
    CHECK(response_is_poisoned(message) == PoisonVerdict::Unparseable);
    message[owner + 1] = 28; // The zero byte in QTYPE is not a root label.
    CHECK(response_is_poisoned(message) == PoisonVerdict::Unparseable);
    message = response(1, 2);
    append_record(message, 5, {0xc0, static_cast<uint8_t>(owner + 12)});
    append_record(message, 1, {195, 175, 254, 2});
    CHECK(response_is_poisoned(message) == PoisonVerdict::Unparseable);
}

void test_compressed_glue() {
    auto message = response(1);
    message[9] = 1;
    message[11] = 1;
    append_record(message, 1, {195, 175, 254, 2});
    const auto ns = static_cast<uint8_t>(message.size() + 12);
    append_record(message, 2, {2, 'n', 's', 0xc0, 16}, 16);
    append_record(message, 1, {192, 0, 2, 1}, ns);
    CHECK(response_is_poisoned(message) == PoisonVerdict::Poisoned);
}

// Offline datagrams only. Exercise IPv4 options and IPv6 destination options,
// both of which must be stripped from the newly synthesized IP header.
Message datagram(const Message& dns, bool ipv6, bool options) {
    const std::size_t ip_size = ipv6 ? 40 : 20;
    const std::size_t extra = options ? (ipv6 ? 8 : 4) : 0;
    Message packet(ip_size + extra);
    if (ipv6) {
        packet[0] = 0x60;
        packet[5] = static_cast<uint8_t>(extra + 8 + dns.size());
        packet[6] = options ? 60 : 17;
        packet[7] = 64;
        packet[8] = packet[24] = 0x20;
        packet[23] = 1;
        packet[39] = 2;
        if (options) {
            packet[40] = 17;
        }
    } else {
        packet[0] = options ? 0x46 : 0x45;
        packet[3] = static_cast<uint8_t>(packet.size() + 8 + dns.size());
        packet[8] = 64;
        packet[9] = 17;
        packet[12] = packet[16] = 192;
        packet[15] = 1;
        packet[19] = 2;
    }
    packet.insert(packet.end(), {0, 53, 0xc0, 0x23, 0, static_cast<uint8_t>(dns.size() + 8), 0, 0});
    packet.insert(packet.end(), dns.begin(), dns.end());
    return packet;
}

void test_inbound_filter() {
    EngineConfig config;
    config.mode = NetworkMode::ActiveDpi;
    config.process_config.discover_all_user_profiles = false;
    config.process_config.install_roots.clear();
    const auto matches = [&](bool ipv6, bool loopback, bool impostor = false) {
        const auto filter = WinDivertManager(config).build_network_filter();
        std::string error;
        CHECK(WinDivertManager::validate_filter_syntax(filter, error));
        const auto packet = datagram(response(28, 0), ipv6, false);
        WINDIVERT_ADDRESS addr{};
        addr.IPv6 = ipv6;
        addr.Loopback = loopback;
        addr.Impostor = impostor;
        return WinDivertHelperEvalFilter(filter.c_str(), packet.data(),
                                         static_cast<UINT>(packet.size()), &addr) != FALSE;
    };
    CHECK(matches(false, false));
    CHECK(matches(true, false));
    CHECK(!matches(false, true));
    CHECK(!matches(false, false, true));
    CHECK(!matches(true, false, true));
    config.dns_fix = false;
    CHECK(matches(false, false));
    CHECK(matches(true, false));
    config.enable_ipv6 = false;
    CHECK(matches(false, false));
    CHECK(!matches(true, false));
    config.dns_fix = true;
    config.mode = NetworkMode::ObserveDivert;
    CHECK(!matches(false, false));
}

void check_inbound_replacement(bool ipv6, bool send_ok) {
    auto message = response(28);
    append_record(message, 28, {0x2a, 0x01, 0x03, 0x58, 0x40, 0x14, 0x0a, 0,
                                0, 0, 0, 0, 0, 0, 0, 3});
    auto packet = datagram(message, ipv6, true);
    const auto original = packet;
    const auto size = static_cast<uint32_t>(packet.size());
    const std::size_t udp = ipv6 ? 48 : 24;
    WINDIVERT_ADDRESS addr{};
    addr.Network.IfIdx = 7;
    addr.IPv6 = ipv6;
    addr.Impostor = 1;
    Message reply;
    WINDIVERT_ADDRESS injected{};
    std::thread::id sender;
    unsigned attempts = 0;
    EngineLog log(std::filesystem::path{});
    DnsFixer fixer(false, log, profile_bit(Profile::Discord));
    fixer.start([&](const uint8_t* bytes, uint32_t length, const void* address) {
        ++attempts;
        reply.assign(bytes, bytes + length);
        injected = *static_cast<const WINDIVERT_ADDRESS*>(address);
        sender = std::this_thread::get_id();
        return send_ok;
    });
    CHECK(!fixer.try_handle_response(packet.data(), size, &addr));
    fixer.set_enabled(true);
    addr.Outbound = 1;
    CHECK(!fixer.try_handle_response(packet.data(), size, &addr));
    addr.Outbound = 0;
    packet[udp + 1] = 54;
    CHECK(!fixer.try_handle_response(packet.data(), size, &addr));
    packet[udp + 1] = 53;
    packet.back() = 4;
    CHECK(!fixer.try_handle_response(packet.data(), size, &addr));
    packet.back() = 3;
    CHECK(!fixer.try_handle_response(packet.data(), size - 1, &addr));
    CHECK(fixer.try_handle_response(packet.data(), size, &addr));
    fixer.stop();
    CHECK(sender == std::this_thread::get_id());

    EngineStatsSnapshot stats{};
    fixer.populate_stats(stats);
    CHECK(stats.dns_poison_replaced == (send_ok ? 1u : 0u));
    CHECK(stats.dns_poison_dropped == (send_ok ? 0u : 1u));
    CHECK(stats.dns_doh_failures == 0);
    CHECK(stats.dns_queries_fixed == 0);
    CHECK(attempts == 1); // An injection failure must not release the original.
    CHECK(packet == original);
    CHECK(!injected.Outbound && !injected.Impostor && injected.Network.IfIdx == 7);
    CHECK(static_cast<bool>(injected.IPv6) == ipv6);
    CHECK(injected.UDPChecksum && (ipv6 || injected.IPChecksum));
    const auto expected = datagram(response(28, 0), ipv6, false);
    const std::size_t ip_size = ipv6 ? 40 : 20;
    CHECK(reply.size() == expected.size());
    if (reply.size() != expected.size()) {
        return;
    }
    CHECK(std::equal(reply.begin() + (ipv6 ? 8 : 12), reply.begin() + ip_size + 6,
                     expected.begin() + (ipv6 ? 8 : 12)));
    CHECK(std::equal(reply.begin() + ip_size + 8, reply.end(), expected.begin() + ip_size + 8));
    auto recalculated = reply;
    CHECK(WinDivertHelperCalcChecksums(recalculated.data(), static_cast<UINT>(recalculated.size()),
                                      nullptr, 0));
    CHECK(recalculated == reply);
}

void test_inbound_replacement() {
    check_inbound_replacement(false, true);
    check_inbound_replacement(true, true);
    check_inbound_replacement(false, false);
}

void test_inbound_udp_padding() {
    // A block IP in a non-A response must produce immediate NODATA even
    // when IP options precede UDP and padding follows it.
    auto message = response(65);
    append_record(message, 1, {195, 175, 254, 2});
    for (bool ipv6 : {false, true}) {
        auto packet = datagram(message, ipv6, true);
        const std::size_t udp = ipv6 ? 48 : 24;
        const auto length = packet[udp + 5];
        packet.insert(packet.end(), {0xaa, 0xbb, 0xcc});
        packet[ipv6 ? 5 : 3] += 3;
        const auto size = static_cast<uint32_t>(packet.size());
        WINDIVERT_ADDRESS addr{};
        addr.IPv6 = ipv6;
        Message reply;
        EngineLog log(std::filesystem::path{});
        DnsFixer fixer(true, log, profile_bit(Profile::Discord));
        fixer.start([&](const uint8_t* bytes, uint32_t count, const void*) {
            reply.assign(bytes, bytes + count);
            return true;
        });
        packet[udp + 5] = 7; // Shorter than a UDP header.
        CHECK(!fixer.try_handle_response(packet.data(), size, &addr));
        packet[udp + 5] = length + 4; // Longer than the IP payload.
        CHECK(!fixer.try_handle_response(packet.data(), size, &addr));
        packet[udp + 5] = length - 1; // Last RDATA byte lies outside UDP.
        CHECK(!fixer.try_handle_response(packet.data(), size, &addr));
        packet[udp + 5] = length;
        CHECK(fixer.try_handle_response(packet.data(), size, &addr));
        fixer.stop();
        const auto expected = response(65, 0);
        const std::size_t dns_offset = (ipv6 ? 40 : 20) + 8;
        CHECK(reply.size() == dns_offset + expected.size() &&
              std::equal(expected.begin(), expected.end(), reply.begin() + dns_offset));
        EngineStatsSnapshot stats{};
        fixer.populate_stats(stats);
        CHECK(stats.dns_poison_replaced == 1);
        CHECK(stats.dns_poison_dropped == 0);
    }
}

void test_outbound_reply_direction() {
    auto query = response(28, 0);
    query[2] = 1;
    query[3] = 0;
    for (bool ipv6 : {false, true}) {
        auto packet = datagram(query, ipv6, false);
        const std::size_t udp = ipv6 ? 40 : 20;
        std::swap(packet[ipv6 ? 23 : 15], packet[ipv6 ? 39 : 19]);
        std::swap(packet[udp], packet[udp + 2]);
        std::swap(packet[udp + 1], packet[udp + 3]);
        WINDIVERT_ADDRESS addr{};
        addr.Outbound = 1;
        addr.IPv6 = ipv6;
        Message reply;
        EngineLog log(std::filesystem::path{});
        DnsFixer fixer(true, log, profile_bit(Profile::Roblox));
        fixer.start([&](const uint8_t* bytes, uint32_t length, const void* address) {
            CHECK(!static_cast<const WINDIVERT_ADDRESS*>(address)->Outbound);
            reply.assign(bytes, bytes + length);
            return true;
        });
        CHECK(fixer.try_handle(packet.data(), static_cast<uint32_t>(packet.size()), &addr));
        fixer.stop();
        const auto expected = datagram(response(28, 0), ipv6, false);
        CHECK(reply.size() == expected.size());
        if (reply.size() == expected.size()) {
            const auto src = ipv6 ? 8 : 12;
            CHECK(std::equal(reply.begin() + src, reply.begin() + udp + 6, expected.begin() + src));
        }
    }
}

struct Registrar {
    Registrar() {
        sbypass_test::register_test("poisoned_aaaa", &test_poisoned_aaaa);
        sbypass_test::register_test("poisoned_a_after_cname", &test_poisoned_a_after_cname);
        sbypass_test::register_test("clean_answers", &test_clean_answers);
        sbypass_test::register_test("dns_padding", &test_dns_padding);
        sbypass_test::register_test("nxdomain_reply", &test_nxdomain_reply);
        sbypass_test::register_test("dns_work_queues", &test_dns_work_queues);
        sbypass_test::register_test("truncated_and_malformed_responses", &test_truncated_and_malformed_responses);
        sbypass_test::register_test("compression_loops", &test_compression_loops);
        sbypass_test::register_test("compressed_glue", &test_compressed_glue);
        sbypass_test::register_test("inbound_filter", &test_inbound_filter);
        sbypass_test::register_test("inbound_replacement", &test_inbound_replacement);
        sbypass_test::register_test("inbound_udp_padding", &test_inbound_udp_padding);
        sbypass_test::register_test("outbound_reply_direction", &test_outbound_reply_direction);
    }
};

const Registrar kRegistrar;

} // namespace
