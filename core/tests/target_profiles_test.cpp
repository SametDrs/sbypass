#include "sdpi/target_profiles.hpp"

#include <cstddef>
#include <string>
#include <string_view>

namespace sbypass_test {
void register_test(const char* name, void (*fn)());
void check(bool ok, const char* expr, const char* file, int line);
} // namespace sbypass_test

#define CHECK(expr) ::sbypass_test::check(static_cast<bool>(expr), #expr, __FILE__, __LINE__)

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
}

void test_domain_in_profiles() {
    CHECK(domain_in_profiles(wire("www.roblox.com"), static_cast<ProfileSet>(0b010)));
    CHECK(!domain_in_profiles(wire("www.roblox.com"), static_cast<ProfileSet>(0b001)));
    CHECK(domain_in_profiles(wire("discord.com"), static_cast<ProfileSet>(0b001)));
    CHECK(!domain_in_profiles(wire("notroblox.com"), kAllProfiles));

    CHECK(domain_in_profiles(wire("roblox.com"), static_cast<ProfileSet>(0b010)));
    CHECK(domain_in_profiles(wire("tr.rbxcdn.com"), static_cast<ProfileSet>(0b010)));
    CHECK(domain_in_profiles(wire("gateway.discord.gg"), static_cast<ProfileSet>(0b001)));
    CHECK(!domain_in_profiles(wire("roblox.com"), static_cast<ProfileSet>(0b100)));
    CHECK(!domain_in_profiles(wire("example.com"), kAllProfiles));
    CHECK(!domain_in_profiles("", kAllProfiles));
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
        sbypass_test::register_test("profile_drops_quic", &test_profile_drops_quic);
    }
};

const Registrar kRegistrar;

} // namespace
