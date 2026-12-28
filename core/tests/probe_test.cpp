#include "sdpi/dpi_engine.hpp"
#include "sdpi/ipc_server.hpp"
#include "sdpi/probe_registry.hpp"
#include "test_support.hpp"

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace {

using namespace discorddpi;
using namespace std::chrono_literals;
using Bytes = std::vector<uint8_t>;
using Pids = std::vector<uint32_t>;

constexpr uint32_t kUiPid = 4242;
constexpr uint16_t kPort = 50123;
constexpr uint32_t kLocalV4 = 0xc0000201;  // 192.0.2.1
constexpr uint32_t kRemoteV4 = 0xc6336401; // 198.51.100.1
constexpr uint32_t kSeq = 0xfffffff0;      // Wraps within the first ClientHello.
constexpr auto kBoth =
    static_cast<ProfileSet>(profile_bit(Profile::Discord) | profile_bit(Profile::Roblox));
const TimePoint kStart{1000s};

void put_u16(Bytes& out, std::size_t value) {
    out.push_back(static_cast<uint8_t>(value >> 8));
    out.push_back(static_cast<uint8_t>(value));
}

void put_u32(Bytes& out, uint32_t value) {
    put_u16(out, value >> 16);
    put_u16(out, value & 0xffff);
}

// An empty host omits the server_name extension.
Bytes client_hello(std::string_view host) {
    Bytes extensions;
    if (!host.empty()) {
        put_u16(extensions, 0);
        put_u16(extensions, host.size() + 5);
        put_u16(extensions, host.size() + 3);
        extensions.push_back(0);
        put_u16(extensions, host.size());
        extensions.insert(extensions.end(), host.begin(), host.end());
    }
    Bytes body{3, 3};
    body.resize(34, 0xab);
    body.push_back(0);
    body.insert(body.end(), {0, 2, 0x13, 0x01, 1, 0});
    put_u16(body, extensions.size());
    body.insert(body.end(), extensions.begin(), extensions.end());
    Bytes out{0x16, 3, 1};
    put_u16(out, body.size() + 4);
    out.insert(out.end(), {1, 0});
    put_u16(out, body.size());
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

struct Flow {
    uint32_t local{kLocalV4};
    uint32_t remote{kRemoteV4};
    uint16_t local_port{kPort};
    uint16_t remote_port{443};
    uint32_t seq{kSeq};
};

Bytes tcp_packet(const Bytes& payload, const Flow& flow = {}) {
    Bytes out{0x45, 0};
    put_u16(out, 40 + payload.size());
    out.insert(out.end(), {0, 0, 0x40, 0, 64, 6, 0, 0});
    put_u32(out, flow.local);
    put_u32(out, flow.remote);
    put_u16(out, flow.local_port);
    put_u16(out, flow.remote_port);
    put_u32(out, flow.seq);
    out.insert(out.end(), {0, 0, 0, 1, 0x50, 0x18, 1, 0, 0, 0, 0, 0});
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

ProbeRequest request(Profile profile = Profile::Discord, uint16_t port = kPort) {
    return ProbeRequest{profile, port, IpAddress128::from_ipv4_host(kRemoteV4)};
}

struct Fixture {
    ProbeRegistry registry;
    Pids owners{kUiPid};
    int owner_queries{0};

    explicit Fixture(ProfileSet profiles = kBoth, bool ipv6 = true) : registry(profiles, ipv6) {
        registry.set_ui_pid(kUiPid);
    }

    uint64_t add(const ProbeRequest& probe, TimePoint now = kStart) {
        const auto result = registry.register_probe(probe, now);
        CHECK(!result.error && result.id != 0);
        return result.id;
    }

    std::optional<ProbeAdmission> admit(const Bytes& packet, TimePoint now = kStart, bool outbound = true) {
        const auto parsed =
            PacketFilter::parse(packet.data(), static_cast<uint32_t>(packet.size()), outbound);
        CHECK(parsed.valid_five_tuple);
        return registry.admit_hello(parsed, now, [this](const FlowKey&) {
            ++owner_queries;
            return owners;
        });
    }

    std::optional<ProbeAdmission> hello(
        std::string_view host, const Flow& flow = {}, TimePoint now = kStart) {
        return admit(tcp_packet(client_hello(host), flow), now);
    }
};

void test_registration_validation() {
    const auto error_for = [](ProbeRequest probe, ProfileSet profiles = kBoth, bool ipv6 = true) {
        return Fixture(profiles, ipv6).registry.register_probe(probe, kStart).error;
    };
    CHECK(!error_for(request()));
    CHECK(!error_for(request(Profile::Roblox)));
    CHECK(error_for(request(Profile::Browser), kAllProfiles) == ProbeError::ProfileDisabled);
    CHECK(error_for(request(Profile::Roblox), profile_bit(Profile::Discord)) ==
          ProbeError::ProfileDisabled);
    CHECK(error_for(request(Profile::Discord, 0)) == ProbeError::InvalidPort);
    CHECK(error_for(request(Profile::Discord, 1023)) == ProbeError::InvalidPort);
    CHECK(!error_for(request(Profile::Discord, 1024)));

    auto probe = request();
    for (const uint32_t address : {0u, 0x7f000001u, 0xe0000001u, 0xffffffffu}) {
        probe.remote_addr = IpAddress128::from_ipv4_host(address);
        CHECK(error_for(probe) == ProbeError::InvalidAddress);
    }
    for (const auto& address : {IpAddress128{}, IpAddress128{{1, 0, 0, 0}},
                                IpAddress128{{1, 0, 0, 0xfe800000}},
                                IpAddress128{{1, 0, 0, 0xff020000}}}) {
        probe.remote_addr = address;
        CHECK(error_for(probe) == ProbeError::InvalidAddress);
    }
    probe.remote_addr = IpAddress128{{1, 0, 0, 0x26064700}};
    CHECK(!error_for(probe));
    CHECK(error_for(probe, kBoth, false) == ProbeError::Ipv6Disabled);

    ProbeRegistry without_ui(kBoth, true);
    CHECK(without_ui.register_probe(request(), kStart).error == ProbeError::Unavailable);
}

void test_expiry() {
    Fixture f;
    const auto id = f.add(request());
    CHECK(!f.hello("discord.com", {}, kStart + kProbeLifetime));
    CHECK(f.hello("discord.com", {}, kStart + kProbeLifetime - 1ms));
    // Use does not extend the lifetime.
    CHECK(!f.hello("discord.com", {}, kStart + kProbeLifetime));
    CHECK(!f.registry.cancel(id, kStart + kProbeLifetime));
    CHECK(f.add(request(), kStart + kProbeLifetime) != id);
}

void test_one_connection_only() {
    Fixture f;
    const auto id = f.add(request());
    const auto first = f.hello("discord.com");
    CHECK(first && first->id == id && first->profile == Profile::Discord);
    // Same connection: a retransmission and the answer to a HelloRetryRequest.
    CHECK(f.hello("discord.com"));
    CHECK(f.hello("discord.com", {.seq = kSeq + 600}));
    // A new connection on the same ports, or from another local address.
    CHECK(!f.hello("discord.com", {.seq = kSeq + 0x10000}));
    CHECK(!f.hello("discord.com", {.seq = kSeq - 1}));
    CHECK(!f.hello("discord.com", {.local = kLocalV4 + 1}));
    CHECK(f.hello("discord.com"));
    CHECK(!f.hello("discord.com")); // Four per connection, as for target flows.
    CHECK(f.registry.counters().hellos_rejected == 0);
}

void test_capacity_and_cancel() {
    Fixture f;
    std::vector<uint64_t> ids;
    for (std::size_t i = 0; i < kMaxProbes; ++i) {
        ids.push_back(f.add(request(Profile::Discord, static_cast<uint16_t>(kPort + i))));
    }
    const auto next_port = static_cast<uint16_t>(kPort + kMaxProbes);
    const auto extra = request(Profile::Discord, next_port);
    CHECK(f.registry.register_probe(extra, kStart).error == ProbeError::LimitReached);
    CHECK(f.registry.register_probe(request(Profile::Roblox), kStart).error == ProbeError::PortBusy);

    CHECK(f.registry.cancel(ids[0], kStart) == ProbeResult::Unused);
    CHECK(!f.registry.cancel(ids[0], kStart));
    CHECK(!f.hello("discord.com"));
    CHECK(f.add(extra) > ids.back());
    // Expired probes free their slots without being cancelled.
    f.add(request(), kStart + kProbeLifetime);
}

void test_cancel_during_owner_check() {
    Fixture f;
    const auto id = f.add(request());
    const auto packet = tcp_packet(client_hello("discord.com"));
    const auto parsed = PacketFilter::parse(packet.data(), static_cast<uint32_t>(packet.size()), true);
    const auto admitted = f.registry.admit_hello(parsed, kStart, [&](const FlowKey&) {
        CHECK(f.registry.cancel(id, kStart) == ProbeResult::Unused);
        // A new probe on the same ports must not inherit this decision.
        CHECK(!f.registry.register_probe(request(), kStart).error);
        return Pids{kUiPid};
    });
    CHECK(!admitted);
}

void test_tuple_match() {
    Fixture f;
    const auto id = f.add(request());
    CHECK(!f.hello("discord.com", {.remote = kRemoteV4 + 1}));
    CHECK(!f.hello("discord.com", {.local_port = kPort + 1}));
    CHECK(!f.hello("discord.com", {.remote_port = 8443}));
    CHECK(!f.admit(tcp_packet(client_hello("discord.com")), kStart, false));
    CHECK(!f.admit(tcp_packet(Bytes(60, 0x17)))); // Not a ClientHello
    CHECK(f.owner_queries == 0);
    CHECK(f.hello("discord.com")); // None of the above used up the probe.
    CHECK(f.registry.cancel(id, kStart) == ProbeResult::Unmodified);
}

void test_wrong_sni_and_profile() {
    for (const std::string_view host : {"example.com", "notdiscord.com", "discord.com.example.org",
                                        "roblox.com", ""}) {
        Fixture f;
        const auto id = f.add(request());
        CHECK(!f.hello(host));
        CHECK(!f.hello("discord.com")); // A rejected probe stays rejected.
        CHECK(f.registry.counters().hellos_rejected == 1);
        CHECK(f.registry.cancel(id, kStart) == ProbeResult::Rejected);
    }
    Fixture f;
    f.add(request(Profile::Roblox));
    CHECK(!f.hello("discord.com"));
    f.add(request(Profile::Roblox, kPort + 1));
    const auto admitted = f.hello("www.roblox.com", {.local_port = kPort + 1});
    CHECK(admitted && admitted->profile == Profile::Roblox);
}

void test_owner_check() {
    for (const Pids& owners : {Pids{}, Pids{0}, Pids{7}, Pids{kUiPid, 7}}) {
        Fixture f;
        f.owners = owners;
        const auto id = f.add(request());
        CHECK(!f.hello("discord.com"));
        CHECK(f.registry.cancel(id, kStart) == ProbeResult::Rejected);
    }
    // The isolation counter sees a foreign owner as a violation, the UI not.
    CHECK(judge_probe_owner(Pids{kUiPid}, kUiPid) == OwnerVerdict::VerifiedTarget);
    CHECK(judge_probe_owner(Pids{7}, kUiPid) == OwnerVerdict::NotTarget);
    CHECK(judge_probe_owner(Pids{0}, 0) == OwnerVerdict::Unknown);

    Fixture f;
    const auto id = f.add(request());
    CHECK(f.hello("discord.com"));
    f.registry.mark_modified(id);
    CHECK(f.registry.counters().hellos_modified == 1);
    CHECK(f.registry.cancel(id, kStart) == ProbeResult::Modified);
}

void test_strategy_change_applies_to_next_hello() {
    const auto packet = tcp_packet(client_hello("discord.com"));
    DpiEngine engine;
    const auto segments = [&](TcpSplitMode mode) {
        auto config = engine.config();
        config.tcp.split_mode = mode;
        engine.update_config(config);
        return engine.process_discord_outbound_packet(
            packet.data(), static_cast<uint32_t>(packet.size()), 6, 443).segments.size();
    };
    CHECK(segments(TcpSplitMode::RecordAndSni) == 3);
    CHECK(segments(TcpSplitMode::SniMiddle) == 2);
    CHECK(segments(TcpSplitMode::None) == 0);
    CHECK(segments(TcpSplitMode::RecordAndSni) == 3);
}

void test_probe_strategy_leaves_live_config() {
    const auto packet = tcp_packet(client_hello("discord.com"));
    DpiEngine engine;
    const auto process = [&](const std::optional<SplitStrategy>& split) {
        return engine.process_discord_outbound_packet(
            packet.data(), static_cast<uint32_t>(packet.size()), 6, 443, Profile::Discord, split);
    };
    const auto live = process(std::nullopt);
    CHECK(live.split_mode == TcpSplitMode::RecordAndSni && live.segments.size() == 3);

    const auto reversed = process(SplitStrategy{TcpSplitMode::SniMiddle, true});
    const auto forward = process(SplitStrategy{TcpSplitMode::SniMiddle, false});
    CHECK(reversed.split_mode == TcpSplitMode::SniMiddle && forward.segments.size() == 2);
    CHECK(reversed.segments == std::vector<Bytes>(forward.segments.rbegin(), forward.segments.rend()));
    CHECK(process(SplitStrategy{TcpSplitMode::FirstByte, false}).split_mode == TcpSplitMode::FirstByte);

    // Neither the configuration nor the next packet without a strategy is affected.
    CHECK(engine.config().tcp.split_mode == TcpSplitMode::RecordAndSni);
    CHECK(engine.config().tcp.reverse_order);
    CHECK(process(std::nullopt).segments == live.segments);

    auto config = engine.config();
    config.tcp.enabled = false;
    engine.update_config(config);
    CHECK(process(SplitStrategy{}).segments.empty());
}

void test_strategy_belongs_to_its_probe() {
    Fixture f;
    auto first = request();
    first.split = SplitStrategy{TcpSplitMode::SniMiddle, false};
    f.add(first);
    f.add(request(Profile::Discord, kPort + 1));
    // A retransmission keeps the strategy.
    for (int i = 0; i < 2; ++i) {
        const auto chosen = f.hello("discord.com");
        CHECK(chosen && chosen->split && chosen->split->split_mode == TcpSplitMode::SniMiddle &&
              !chosen->split->reverse_order);
    }
    const auto live = f.hello("discord.com", {.local_port = kPort + 1});
    CHECK(live && !live->split);

    auto none = request(Profile::Discord, kPort + 2);
    none.split = SplitStrategy{TcpSplitMode::None, true};
    CHECK(f.registry.register_probe(none, kStart).error == ProbeError::InvalidStrategy);
}

struct IpcFixture {
    Fixture probes;
    IpcServer server{
        {}, {}, {}, {},
        IpcProbeCallbacks{
            [this](const ProbeRequest& probe) { return probes.registry.register_probe(probe, kStart); },
            [this](uint64_t id) { return probes.registry.cancel(id, kStart); }}};

    std::string send(std::string_view line) {
        bool shutdown = false;
        const auto reply = server.handle_json_line(line, shutdown);
        CHECK(!shutdown);
        return reply;
    }
    bool fails_with(std::string_view line, std::string_view code) {
        const auto reply = send(line);
        return reply.starts_with("{\"ok\":false,") &&
            reply.ends_with("\"code\":\"" + std::string(code) + "\"}");
    }
    bool register_fails(std::string_view port, std::string_view address, std::string_view code) {
        return fails_with(
            "{\"cmd\":\"register_probe\",\"profile\":\"discord\",\"local_port\":" + std::string(port) +
                ",\"remote_addr\":" + std::string(address) + "}", code);
    }
};

void test_ipc_register_and_cancel() {
    IpcFixture ipc;
    CHECK(ipc.send(R"({"cmd":"register_probe","profile":"discord","local_port":50123,"remote_addr":"198.51.100.1"})") ==
          R"({"ok":true,"cmd":"register_probe","probe_id":1,"expires_in_ms":15000})");
    CHECK(ipc.probes.hello("discord.com"));
    CHECK(ipc.register_fails("50123", "\"198.51.100.1\"", "port_busy"));
    CHECK(ipc.send(R"({"cmd":"cancel_probe","probe_id":1})") ==
          R"({"ok":true,"cmd":"cancel_probe","probe_id":1,"result":"unmodified"})");
    CHECK(ipc.fails_with(R"({"cmd":"cancel_probe","probe_id":1})", "unknown_probe"));

    // The IPv6 text form must match the address read from a packet.
    CHECK(ipc.send(R"({"cmd":"register_probe","profile":"roblox","local_port":50123,"remote_addr":"2606:4700::1"})")
              .starts_with("{\"ok\":true,"));
    Bytes packet{0x60, 0, 0, 0};
    const auto hello = client_hello("www.roblox.com");
    put_u16(packet, 20 + hello.size());
    packet.insert(packet.end(), {6, 64});
    packet.insert(packet.end(), {0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});
    packet.insert(packet.end(), {0x26, 6, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});
    const auto v4 = tcp_packet(hello);
    packet.insert(packet.end(), v4.begin() + 20, v4.end());
    CHECK(ipc.probes.admit(packet));
}

void test_ipc_probe_strategy() {
    const auto line = [](std::string_view strategy) {
        return R"({"cmd":"register_probe","profile":"discord","local_port":50123,"remote_addr":"198.51.100.1")" +
            std::string(strategy) + "}";
    };
    struct Case { std::string_view name; TcpSplitMode mode; };
    for (const auto& [name, mode] : {Case{"record_and_sni", TcpSplitMode::RecordAndSni},
                                     Case{"sni_middle", TcpSplitMode::SniMiddle},
                                     Case{"first_byte", TcpSplitMode::FirstByte}}) {
        for (const bool reverse : {true, false}) {
            IpcFixture ipc;
            CHECK(ipc.send(line(",\"split_mode\":\"" + std::string(name) + "\",\"reverse_order\":" +
                                (reverse ? "true" : "false"))) ==
                  R"({"ok":true,"cmd":"register_probe","probe_id":1,"expires_in_ms":15000})");
            const auto admitted = ipc.probes.hello("discord.com");
            CHECK(admitted && admitted->split && admitted->split->split_mode == mode &&
                  admitted->split->reverse_order == reverse);
        }
    }

    IpcFixture ipc;
    for (const auto strategy : {
             R"(,"split_mode":"sni_middle")",
             R"(,"reverse_order":true)",
             R"(,"split_mode":"sni_middle","x":true)",
             R"(,"reverse_order":true,"x":"sni_middle")",
             R"(,"split_mode":"sni_middle","reverse_order":true,"x":1)",
             R"(,"split_mode":"none","reverse_order":true)",
             R"(,"split_mode":"sni","reverse_order":true)",
             R"(,"split_mode":"SNI_MIDDLE","reverse_order":true)",
             R"(,"split_mode":"","reverse_order":true)",
             R"(,"split_mode":2,"reverse_order":true)",
             R"(,"split_mode":null,"reverse_order":true)",
             R"(,"split_mode":"sni_middle","reverse_order":"true")",
             R"(,"split_mode":"sni_middle","reverse_order":1)",
             R"(,"split_mode":"sni_middle","reverse_order":null)"}) {
        CHECK(ipc.fails_with(line(strategy), "invalid_request"));
    }
    CHECK(ipc.fails_with(R"({"cmd":"cancel_probe","probe_id":1})", "unknown_probe"));
}

void test_ipc_validation() {
    IpcFixture ipc;
    constexpr std::string_view ip = "\"198.51.100.1\"";
    for (const auto port : {"0", "-1", "65536", "50123.0", "5e4", "050123", "\"50123\"", "true", "null"}) {
        CHECK(ipc.register_fails(port, ip, "invalid_port"));
    }
    CHECK(ipc.register_fails("80", ip, "invalid_port"));
    for (const auto address : {"\"\"", "\"discord.com\"", "\"1.2.3\"", "\"01.2.3.4\"", "\"1.2.3.256\"",
                               "\"1.2.3.4:443\"", "\"1.2.3.4\\u0000\"", "\" 1.2.3.4\"", "\"::ffff:1.2.3.4\"",
                               "\"2606:4700::1%3\"", "\"[2606:4700::1]\"", "\"2606:4700\"", "\"127.0.0.1\"",
                               "\"::1\"", "\"fe80::1\""}) {
        CHECK(ipc.register_fails("50123", address, "invalid_address"));
    }
    CHECK(ipc.register_fails("50123", "16909060", "invalid_request"));
    for (const auto line : {
             R"({"cmd":"register_probe"})",
             R"({"cmd":"register_probe","profile":"discord","local_port":50123})",
             R"({"cmd":"register_probe","profile":"discord","port":50123,"remote_addr":"198.51.100.1"})",
             R"({"cmd":"register_probe","profile":"browsers","local_port":50123,"remote_addr":"198.51.100.1"})",
             R"({"cmd":"register_probe","profile":"Discord","local_port":50123,"remote_addr":"198.51.100.1"})",
             R"({"cmd":"register_probe","profile":"discord","local_port":50123,"remote_addr":"198.51.100.1","x":1})",
             R"({"cmd":"cancel_probe"})",
             R"({"cmd":"cancel_probe","probe_id":0})",
             R"({"cmd":"cancel_probe","probe_id":"1"})",
             R"({"cmd":"cancel_probe","probe_id":99999999999999999999})",
             R"({"cmd":"cancel_probe","probe_id":1,"x":1})"}) {
        CHECK(ipc.fails_with(line, "invalid_request"));
    }

    // Nothing above was registered.
    CHECK(ipc.fails_with(R"({"cmd":"cancel_probe","probe_id":1})", "unknown_probe"));
    ipc.probes.registry.set_ui_pid(0);
    CHECK(ipc.register_fails("50123", ip, "probe_unavailable"));
}

struct Registrar {
    Registrar() {
        sbypass_test::register_test("probe_registration_validation", &test_registration_validation);
        sbypass_test::register_test("probe_expiry", &test_expiry);
        sbypass_test::register_test("probe_one_connection_only", &test_one_connection_only);
        sbypass_test::register_test("probe_capacity_and_cancel", &test_capacity_and_cancel);
        sbypass_test::register_test("probe_cancel_during_owner_check", &test_cancel_during_owner_check);
        sbypass_test::register_test("probe_tuple_match", &test_tuple_match);
        sbypass_test::register_test("probe_wrong_sni_and_profile", &test_wrong_sni_and_profile);
        sbypass_test::register_test("probe_owner_check", &test_owner_check);
        sbypass_test::register_test("strategy_change_next_hello", &test_strategy_change_applies_to_next_hello);
        sbypass_test::register_test("probe_strategy_leaves_live_config", &test_probe_strategy_leaves_live_config);
        sbypass_test::register_test("probe_strategy_belongs_to_its_probe", &test_strategy_belongs_to_its_probe);
        sbypass_test::register_test("probe_ipc_strategy", &test_ipc_probe_strategy);
        sbypass_test::register_test("probe_ipc_register_and_cancel", &test_ipc_register_and_cancel);
        sbypass_test::register_test("probe_ipc_validation", &test_ipc_validation);
    }
};

const Registrar kRegistrar;

} // namespace
