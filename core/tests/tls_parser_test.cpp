#include "sdpi/dpi_engine.hpp"
#include "sdpi/tls_parser.hpp"
#include "test_support.hpp"

#include <cstdint>
#include <string_view>
#include <vector>

namespace {

using namespace discorddpi;
using Bytes = std::vector<uint8_t>;

constexpr std::string_view kHost = "example.test";

void put_u16(Bytes& out, std::size_t value) {
    out.push_back(static_cast<uint8_t>(value >> 8));
    out.push_back(static_cast<uint8_t>(value));
}

Bytes extension(uint16_t type, const Bytes& data) {
    Bytes out;
    put_u16(out, type);
    put_u16(out, data.size());
    out.insert(out.end(), data.begin(), data.end());
    return out;
}

Bytes server_name() {
    Bytes data;
    put_u16(data, kHost.size() + 3);
    data.push_back(0);
    put_u16(data, kHost.size());
    data.insert(data.end(), kHost.begin(), kHost.end());
    return extension(0, data);
}

constexpr std::size_t kExtensionsLengthOffset = 50;
constexpr std::size_t kExtensionsOffset = 52;

Bytes client_hello(const std::vector<Bytes>& extensions) {
    Bytes body{3, 3};
    body.resize(34, 0xab);                              // Random
    body.push_back(0);                                  // Session ID
    body.insert(body.end(), {0, 2, 0x13, 0x01, 1, 0});  // Cipher suites, compression
    std::size_t size = 0;
    for (const auto& item : extensions) {
        size += item.size();
    }
    put_u16(body, size);
    for (const auto& item : extensions) {
        body.insert(body.end(), item.begin(), item.end());
    }
    Bytes out{0x16, 3, 1};
    put_u16(out, body.size() + 4);
    out.insert(out.end(), {1, 0});
    put_u16(out, body.size());
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

TlsClientHelloInfo parse(const Bytes& hello, std::size_t size) {
    // A copy of the exact size lets memory checkers catch reads past the segment.
    const Bytes segment(hello.begin(), hello.begin() + static_cast<std::ptrdiff_t>(size));
    return TlsParser::parse_client_hello(segment.data(), static_cast<uint32_t>(segment.size()));
}

void test_sni_in_later_segment() {
    // A large key share before the SNI, as in a post-quantum ClientHello.
    const auto key_share = extension(51, Bytes(1300, 0x5a));
    const auto sni = server_name();
    const auto hello = client_hello({key_share, sni});
    const std::size_t sni_end = kExtensionsOffset + key_share.size() + sni.size();
    CHECK(sni_end == hello.size());
    for (std::size_t size = kExtensionsLengthOffset; size < hello.size(); ++size) {
        const auto info = parse(hello, size);
        CHECK(info.is_client_hello);
        CHECK(!info.record_complete_in_segment);
        CHECK(!info.has_sni);
        CHECK(info.sni_beyond_segment);
    }
    const auto info = parse(hello, hello.size());
    CHECK(info.has_sni && info.record_complete_in_segment && !info.sni_beyond_segment);
    CHECK(info.sni_host_offset == hello.size() - kHost.size());
    CHECK(info.sni_host_length == kHost.size());
}

void test_sni_before_the_cut() {
    const auto sni = server_name();
    const auto hello = client_hello({sni, extension(51, Bytes(1300, 0x5a))});
    const std::size_t sni_end = kExtensionsOffset + sni.size();
    for (std::size_t size = kExtensionsLengthOffset; size < hello.size(); ++size) {
        const auto info = parse(hello, size);
        CHECK(info.is_client_hello);
        CHECK(info.has_sni == (size >= sni_end));
        CHECK(info.sni_beyond_segment == (size < sni_end));
    }
}

void test_hello_without_sni() {
    const auto key_share = extension(51, Bytes(40, 0x5a));
    auto hello = client_hello({key_share});
    auto info = parse(hello, hello.size());
    CHECK(info.is_client_hello && !info.has_sni && !info.sni_beyond_segment);

    // An unusable server_name was already read, so no later segment can supply one.
    hello = client_hello({extension(0, {}), key_share});
    info = parse(hello, hello.size() - 1);
    CHECK(info.is_client_hello && !info.has_sni && !info.sni_beyond_segment);

    // Malformed lengths are not evidence of a later segment.
    hello = client_hello({key_share});
    hello[kExtensionsOffset + 2] = 0xff;
    info = parse(hello, hello.size() - 1);
    CHECK(info.is_client_hello && !info.has_sni && !info.sni_beyond_segment);
    hello = client_hello({key_share});
    hello[kExtensionsLengthOffset] = 0xff;
    info = parse(hello, hello.size() - 1);
    CHECK(info.is_client_hello && !info.has_sni && !info.sni_beyond_segment);
}

void test_engine_reports_missing_sni() {
    const auto hello = client_hello({extension(51, Bytes(1300, 0x5a)), server_name()});
    for (const bool complete : {false, true}) {
        const std::size_t payload = complete ? hello.size() : 1200;
        Bytes packet{0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 6, 0, 0, 192, 0, 2, 1, 198, 51, 100, 1};
        packet[2] = static_cast<uint8_t>((40 + payload) >> 8);
        packet[3] = static_cast<uint8_t>(40 + payload);
        packet.insert(packet.end(), {0xc0, 0, 1, 0xbb, 0, 0, 0, 1, 0, 0, 0, 1, 0x50, 0x18, 1, 0, 0, 0, 0, 0});
        packet.insert(packet.end(), hello.begin(), hello.begin() + static_cast<std::ptrdiff_t>(payload));
        const auto decision = DpiEngine().process_discord_outbound_packet(
            packet.data(), static_cast<uint32_t>(packet.size()),
            static_cast<uint8_t>(Protocol::Tcp), 443);
        CHECK(decision.detected_tls_client_hello);
        CHECK(decision.sni_beyond_segment == !complete);
        // Measurement only: a hello without an SNI is still split after two bytes.
        CHECK(decision.action == DpiAction::ReplaceWithSegments);
        CHECK(decision.segments.size() == (complete ? 3u : 2u));
    }
}

struct Registrar {
    Registrar() {
        sbypass_test::register_test("sni_in_later_segment", &test_sni_in_later_segment);
        sbypass_test::register_test("sni_before_the_cut", &test_sni_before_the_cut);
        sbypass_test::register_test("hello_without_sni", &test_hello_without_sni);
        sbypass_test::register_test("engine_reports_missing_sni", &test_engine_reports_missing_sni);
    }
};

const Registrar kRegistrar;

} // namespace
