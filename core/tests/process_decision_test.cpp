#include "sdpi/process_tracker.hpp"
#include "sdpi/target_profiles.hpp"

#include <string>
#include <string_view>
#include <vector>

namespace sbypass_test {
void register_test(const char* name, void (*fn)());
void check(bool ok, const char* expr, const char* file, int line);
} // namespace sbypass_test

#define CHECK(expr) ::sbypass_test::check(static_cast<bool>(expr), #expr, __FILE__, __LINE__)

namespace {

using namespace discorddpi;

const std::vector<std::wstring>& sample_discord_roots() {
    static const std::vector<std::wstring> kRoots = {
        L"c:\\users\\alice\\appdata\\local\\discord\\",
        L"c:\\users\\alice\\appdata\\local\\discordptb\\",
        L"c:\\users\\alice\\appdata\\local\\discordcanary\\",
    };
    return kRoots;
}

void test_discord_under_root_matched() {
    const TargetDecision d = decide_target(
        L"c:\\users\\alice\\appdata\\local\\discord\\app-1.0.9001\\discord.exe",
        L"Discord Inc.",
        true,
        profile_bit(Profile::Discord),
        sample_discord_roots());

    CHECK(d.reason == TargetReason::Matched);
    CHECK(d.profile == Profile::Discord);
    CHECK(d.profile.has_value() && profile_drops_quic(*d.profile));
}

void test_discord_outside_roots_rejected() {
    const TargetDecision outside = decide_target(
        L"c:\\temp\\discord.exe",
        L"Discord Inc.",
        true,
        kAllProfiles,
        sample_discord_roots());

    CHECK(outside.reason == TargetReason::OutsideDiscordRoots);
    CHECK(!outside.profile.has_value());

    const TargetDecision prefix_collision = decide_target(
        L"c:\\users\\alice\\appdata\\local\\discord_evil\\discord.exe",
        L"Discord Inc.",
        true,
        kAllProfiles,
        sample_discord_roots());

    CHECK(prefix_collision.reason == TargetReason::OutsideDiscordRoots);
    CHECK(!prefix_collision.profile.has_value());
}

void test_browser_enabled_and_disabled() {
    constexpr std::wstring_view kChromePath =
        L"c:\\program files\\google\\chrome\\application\\chrome.exe";

    const TargetDecision enabled = decide_target(
        kChromePath,
        L"Google LLC",
        true,
        profile_bit(Profile::Browser),
        sample_discord_roots());

    CHECK(enabled.reason == TargetReason::Matched);
    CHECK(enabled.profile == Profile::Browser);
    CHECK(enabled.profile.has_value() && profile_drops_quic(*enabled.profile));

    const TargetDecision disabled = decide_target(
        kChromePath,
        L"Google LLC",
        true,
        static_cast<ProfileSet>(profile_bit(Profile::Discord) | profile_bit(Profile::Roblox)),
        sample_discord_roots());

    CHECK(disabled.reason == TargetReason::NoProfileName);
    CHECK(!disabled.profile.has_value());
}

void test_roblox_invalid_signature() {
    const TargetDecision d = decide_target(
        L"robloxstudiobeta.exe",
        L"Roblox Corporation",
        false,
        kAllProfiles,
        sample_discord_roots());

    CHECK(d.reason == TargetReason::InvalidSignature);
    CHECK(!d.profile.has_value());

    const TargetDecision valid = decide_target(
        L"robloxstudiobeta.exe",
        L"Roblox Corporation",
        true,
        profile_bit(Profile::Roblox),
        sample_discord_roots());

    CHECK(valid.reason == TargetReason::Matched);
    CHECK(valid.profile == Profile::Roblox);
    CHECK(valid.profile.has_value() && profile_drops_quic(*valid.profile));
}

void test_chrome_signer_mismatch() {
    const TargetDecision evil = decide_target(
        L"chrome.exe",
        L"Evil Inc.",
        true,
        kAllProfiles,
        sample_discord_roots());

    CHECK(evil.reason == TargetReason::SignerMismatch);
    CHECK(!evil.profile.has_value());

    const TargetDecision wrong_vendor = decide_target(
        L"chrome.exe",
        L"Microsoft Corporation",
        true,
        kAllProfiles,
        sample_discord_roots());

    CHECK(wrong_vendor.reason == TargetReason::SignerMismatch);
    CHECK(!wrong_vendor.profile.has_value());
}

struct Registrar {
    Registrar() {
        sbypass_test::register_test(
            "decide_target_discord_under_root", &test_discord_under_root_matched);
        sbypass_test::register_test(
            "decide_target_discord_outside_roots", &test_discord_outside_roots_rejected);
        sbypass_test::register_test(
            "decide_target_browser_enabled_and_disabled", &test_browser_enabled_and_disabled);
        sbypass_test::register_test(
            "decide_target_roblox_invalid_signature", &test_roblox_invalid_signature);
        sbypass_test::register_test(
            "decide_target_chrome_signer_mismatch", &test_chrome_signer_mismatch);
    }
};

const Registrar kRegistrar;

} // namespace
