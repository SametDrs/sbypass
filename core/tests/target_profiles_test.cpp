#include "sdpi/target_profiles.hpp"
#include "test_support.hpp"

#include <cstddef>
#include <string>
#include <string_view>

namespace {

using namespace discorddpi;

std::string wire(std::string_view host) {
    std::string out;
    while (!host.empty()) {
        const std::size_t dot = host.find('.');
        const std::string_view label = host.substr(0, dot);
        out.push_back(static_cast<char>(label.size()));
        out.append(label);
        if (dot == std::string_view::npos) {
            break;
        }
        host.remove_prefix(dot + 1);
    }
    out.push_back('\0');
    return out;
}

void test_parse_profiles() {
    CHECK(parse_profiles("discord,browsers") == static_cast<ProfileSet>(0b101));
    CHECK(parse_profiles("") == static_cast<ProfileSet>(0));
    CHECK(!parse_profiles("steam"));
    CHECK(parse_profiles("discord") == static_cast<ProfileSet>(0b001));
    CHECK(parse_profiles("roblox") == static_cast<ProfileSet>(0b010));
    CHECK(parse_profiles("browsers") == static_cast<ProfileSet>(0b100));
    CHECK(parse_profiles("discord,roblox,browsers") == kAllProfiles);
    CHECK(!parse_profiles("discord,"));
    CHECK(!parse_profiles(",discord"));
    CHECK(!parse_profiles("discord,unknown"));
}

void test_profile_for_exe_name() {
    CHECK(profile_for_exe_name(L"robloxstudiobeta.exe", kAllProfiles) == Profile::Roblox);
    CHECK(!profile_for_exe_name(L"robloxstudiobeta.exe", static_cast<ProfileSet>(0b001)));
    CHECK(profile_for_exe_name(L"chrome.exe", static_cast<ProfileSet>(0b100)) == Profile::Browser);
    CHECK(!profile_for_exe_name(L"notepad.exe", kAllProfiles));

    CHECK(profile_for_exe_name(L"discord.exe", static_cast<ProfileSet>(0b001)) == Profile::Discord);
    CHECK(profile_for_exe_name(L"gpu_encoder_helper.exe", static_cast<ProfileSet>(0b001)) ==
          Profile::Discord);
    CHECK(profile_for_exe_name(L"robloxplayerbeta.exe", static_cast<ProfileSet>(0b010)) ==
          Profile::Roblox);
    CHECK(profile_for_exe_name(L"msedge.exe", static_cast<ProfileSet>(0b100)) == Profile::Browser);
    CHECK(profile_for_exe_name(L"firefox.exe", static_cast<ProfileSet>(0b100)) == Profile::Browser);
    CHECK(profile_for_exe_name(L"brave.exe", static_cast<ProfileSet>(0b100)) == Profile::Browser);
    CHECK(profile_for_exe_name(L"opera.exe", static_cast<ProfileSet>(0b100)) == Profile::Browser);
}

void test_signer_allowed() {
    CHECK(signer_allowed(Profile::Roblox, L"roblox corporation"));
    CHECK(!signer_allowed(Profile::Roblox, L"Roblox Corp"));
    CHECK(signer_allowed(Profile::Discord, L"Discord Inc."));
    CHECK(signer_allowed(Profile::Discord, L"discord inc."));
    CHECK(!signer_allowed(Profile::Discord, L"Discord"));

    CHECK(signer_allowed(Profile::Browser, L"Google LLC"));
    CHECK(signer_allowed(Profile::Browser, L"microsoft corporation"));
    CHECK(signer_allowed(Profile::Browser, L"Mozilla Corporation"));
    CHECK(signer_allowed(Profile::Browser, L"Brave Software, Inc."));
    CHECK(signer_allowed(Profile::Browser, L"Opera Norway AS"));
    CHECK(!signer_allowed(Profile::Browser, L"Evil Inc."));

    CHECK(signer_allowed_for_exe(Profile::Browser, L"chrome.exe", L"google llc"));
    CHECK(!signer_allowed_for_exe(Profile::Browser, L"chrome.exe", L"Microsoft Corporation"));
    CHECK(signer_allowed_for_exe(Profile::Browser, L"msedge.exe", L"Microsoft Corporation"));
    CHECK(signer_allowed_for_exe(Profile::Browser, L"firefox.exe", L"Mozilla Corporation"));
    CHECK(signer_allowed_for_exe(Profile::Browser, L"brave.exe", L"Brave Software, Inc."));
    CHECK(signer_allowed_for_exe(Profile::Browser, L"opera.exe", L"Opera Norway AS"));
    CHECK(!signer_allowed_for_exe(Profile::Browser, L"firefox.exe", L"Google LLC"));
}

void test_domain_in_profiles() {
    CHECK(domain_in_profiles(wire("www.roblox.com"), static_cast<ProfileSet>(0b010)));
    CHECK(!domain_in_profiles(wire("www.roblox.com"), static_cast<ProfileSet>(0b001)));
    CHECK(domain_in_profiles(wire("discord.com"), static_cast<ProfileSet>(0b001)));
    CHECK(!domain_in_profiles(wire("notroblox.com"), kAllProfiles));

    constexpr auto roblox = profile_bit(Profile::Roblox);
    for (const auto domain : {"roblox.com", "rbxcdn.com", "rbx.com", "robloxlabs.com",
                              "roblox.cn", "rbxtrk.com"}) {
        CHECK(domain_in_profiles(wire(domain), roblox));
    }
    CHECK(domain_in_profiles(wire("RoBlOx.CoM"), roblox));
    CHECK(domain_in_profiles(wire("a.b.c.roblox.com"), roblox));
    CHECK(!domain_in_profiles(wire("roblox.com.example"), kAllProfiles));
    CHECK(!domain_in_profiles(wire("roblox.com"), ProfileSet{0}));
    CHECK(!domain_in_profiles(wire("discord.com"), ProfileSet{0}));
    CHECK(!domain_in_profiles(wire("discord.com"), roblox));
    CHECK(domain_in_profiles(wire("tr.rbxcdn.com"), static_cast<ProfileSet>(0b010)));
    CHECK(domain_in_profiles(wire("gateway.discord.gg"), static_cast<ProfileSet>(0b001)));
    CHECK(!domain_in_profiles(wire("roblox.com"), static_cast<ProfileSet>(0b100)));
    CHECK(!domain_in_profiles(wire("example.com"), kAllProfiles));
    CHECK(!domain_in_profiles("", kAllProfiles));
}

void test_wire_name_limits() {
    const std::string label(63, 'a');
    CHECK(domain_in_profiles(wire(label + ".roblox.com"), kAllProfiles));
    CHECK(!domain_in_profiles(wire(std::string(64, 'a') + ".roblox.com"), kAllProfiles));

    // Three 64-byte wire labels and the 12-byte suffix leave 51 bytes for one label.
    const auto prefix = label + "." + label + "." + label + ".";
    const auto max_name = wire(prefix + std::string(50, 'b') + ".roblox.com");
    const auto too_long = wire(prefix + std::string(51, 'b') + ".roblox.com");
    CHECK(max_name.size() == 255);
    CHECK(too_long.size() == 256);
    CHECK(domain_in_profiles(max_name, kAllProfiles));
    CHECK(!domain_in_profiles(too_long, kAllProfiles));
}

void test_malformed_wire_names() {
    // Provide enough bytes that a matcher treating 0xC0 as a length could skip to a valid suffix.
    CHECK(!domain_in_profiles(wire(std::string(0xC0, 'x') + ".roblox.com"), kAllProfiles));
    CHECK(!domain_in_profiles("\x05" "abc", kAllProfiles));
    auto missing_root = wire("roblox.com");
    missing_root.pop_back();
    CHECK(!domain_in_profiles(missing_root, kAllProfiles));
}

void test_sni_for_log() {
    CHECK(sni_for_log(Profile::Discord, "discord.com") == "discord.com");
    CHECK(sni_for_log(Profile::Discord, "Gateway.Discord.GG") == "Gateway.Discord.GG");
    CHECK(sni_for_log(Profile::Roblox, "tr.rbxcdn.com") == "tr.rbxcdn.com");
    CHECK(sni_for_log(Profile::Discord, "") == "<unavailable>");
    CHECK(sni_for_log(Profile::Browser, "discord.com") == "<hidden>");
    CHECK(sni_for_log(Profile::Browser, "roblox.com") == "<hidden>");
    CHECK(sni_for_log(Profile::Browser, "example.org") == "<hidden>");
    CHECK(sni_for_log(Profile::Discord, "roblox.com") == "<hidden>");
    CHECK(sni_for_log(Profile::Roblox, "discord.com") == "<hidden>");
    CHECK(sni_for_log(Profile::Discord, "notdiscord.com") == "<hidden>");
    CHECK(sni_for_log(Profile::Roblox, "roblox.com.example.org") == "<hidden>");
    CHECK(sni_for_log(Profile::Discord, "a..discord.com") == "<hidden>");
    CHECK(sni_for_log(Profile::Discord, "private.example/host.discord.com") == "<hidden>");
    CHECK(sni_for_log(Profile::Discord, std::string_view("a\0.discord.com", 14)) == "<hidden>");
    const std::string label(63, 'a');
    const auto prefix = label + "." + label + "." + label + ".";
    const auto max_name = prefix + std::string(50, 'b') + ".roblox.com";
    CHECK(sni_for_log(Profile::Roblox, max_name) == max_name);
    CHECK(sni_for_log(Profile::Roblox, prefix + "b" + max_name) == "<hidden>");
    CHECK(sni_for_log(Profile::Roblox, label + "b.roblox.com") == "<hidden>");
}

void test_profile_drops_quic() {
    CHECK(profile_drops_quic(Profile::Discord));
    CHECK(profile_drops_quic(Profile::Roblox));
    CHECK(profile_drops_quic(Profile::Browser));
}

struct Registrar {
    Registrar() {
        sbypass_test::register_test("parse_profiles", &test_parse_profiles);
        sbypass_test::register_test("profile_for_exe_name", &test_profile_for_exe_name);
        sbypass_test::register_test("signer_allowed", &test_signer_allowed);
        sbypass_test::register_test("domain_in_profiles", &test_domain_in_profiles);
        sbypass_test::register_test("wire_name_limits", &test_wire_name_limits);
        sbypass_test::register_test("malformed_wire_names", &test_malformed_wire_names);
        sbypass_test::register_test("sni_for_log", &test_sni_for_log);
        sbypass_test::register_test("profile_drops_quic", &test_profile_drops_quic);
    }
};

const Registrar kRegistrar;

} // namespace
