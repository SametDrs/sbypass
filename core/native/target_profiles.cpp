#include "sdpi/target_profiles.hpp"

#include <array>
#include <cstddef>

namespace discorddpi {
namespace {

struct ExeSignerPair {
    std::wstring_view exe_name;
    std::wstring_view signer;
};

constexpr std::wstring_view kDiscordSigner = L"Discord Inc.";
constexpr std::wstring_view kRobloxSigner = L"Roblox Corporation";

constexpr std::array<std::wstring_view, 10> kDiscordExes = {
    L"discord.exe",
    L"discordptb.exe",
    L"discordcanary.exe",
    L"update.exe",
    L"updater_launcher.exe",
    L"discordsystemhelper.exe",
    L"discordhookhelper.exe",
    L"discordhookhelper64.exe",
    L"audio_effects_helper.exe",
    L"gpu_encoder_helper.exe",
};

constexpr std::array<std::wstring_view, 7> kRobloxExes = {
    L"robloxplayerbeta.exe",
    L"robloxplayerlauncher.exe",
    L"robloxplayerinstaller.exe",
    L"robloxstudiobeta.exe",
    L"robloxstudiolauncherbeta.exe",
    L"robloxstudioinstaller.exe",
    L"robloxcrashhandler.exe",
};

constexpr std::array<ExeSignerPair, 5> kBrowserExes = {{
    {L"chrome.exe", L"Google LLC"},
    {L"msedge.exe", L"Microsoft Corporation"},
    {L"firefox.exe", L"Mozilla Corporation"},
    {L"brave.exe", L"Brave Software, Inc."},
    {L"opera.exe", L"Opera Norway AS"},
}};

constexpr std::array<std::string_view, 10> kDiscordDomains = {
    "discord.com",
    "discord.gg",
    "discordapp.com",
    "discordapp.net",
    "discord.media",
    "discordcdn.com",
    "discord.co",
    "discord.new",
    "discordstatus.com",
    "dis.gd",
};

constexpr std::array<std::string_view, 6> kRobloxDomains = {
    "roblox.com",
    "rbxcdn.com",
    "rbx.com",
    "robloxlabs.com",
    "roblox.cn",
    "rbxtrk.com",
};

constexpr char ascii_tolower(char ch) noexcept {
    return (ch >= 'A' && ch <= 'Z') ? static_cast<char>(ch + ('a' - 'A')) : ch;
}

constexpr wchar_t ascii_tolower(wchar_t ch) noexcept {
    return (ch >= L'A' && ch <= L'Z') ? static_cast<wchar_t>(ch + (L'a' - L'A')) : ch;
}

template <typename CharT>
constexpr bool iequals_ascii(
    std::basic_string_view<CharT> a,
    std::basic_string_view<CharT> b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (ascii_tolower(a[i]) != ascii_tolower(b[i])) {
            return false;
        }
    }
    return true;
}

constexpr bool matches_domain(std::string_view wire, std::string_view domain) noexcept {
    if (wire.empty() || domain.empty()) {
        return false;
    }
    // In wire format, the label length bytes replace dots, plus the first length and root.
    while (wire.size() > domain.size() + 2) {
        const auto len = static_cast<uint8_t>(wire.front());
        if (len == 0 || len > 63 || static_cast<std::size_t>(1) + len >= wire.size()) {
            return false;
        }
        wire.remove_prefix(static_cast<std::size_t>(1) + len);
    }
    while (wire.size() > 1) {
        const std::size_t dot = domain.find('.');
        const std::string_view label = domain.substr(0, dot);
        const auto len = static_cast<uint8_t>(wire.front());
        if (len > 63 || len != label.size() ||
            static_cast<std::size_t>(1) + len >= wire.size() ||
            !iequals_ascii(wire.substr(1, len), label)) {
            return false;
        }
        wire.remove_prefix(static_cast<std::size_t>(1) + len);
        if (dot == std::string_view::npos) {
            return wire.size() == 1 && wire.front() == '\0';
        }
        domain.remove_prefix(dot + 1);
    }
    return false;
}

template <std::size_t N>
bool matches_any_domain(
    std::string_view wire_name,
    const std::array<std::string_view, N>& domains) noexcept {
    for (const auto domain : domains) {
        if (matches_domain(wire_name, domain)) {
            return true;
        }
    }
    return false;
}

} // namespace

const char* profile_name(Profile p) noexcept {
    switch (p) {
    case Profile::Discord:
        return "discord";
    case Profile::Roblox:
        return "roblox";
    case Profile::Browser:
        return "browsers";
    case Profile::Custom:
        return "custom";
    }
    return "";
}

std::optional<ProfileSet> parse_profiles(std::string_view csv) noexcept {
    if (csv.empty()) {
        return ProfileSet{0};
    }

    ProfileSet result = 0;
    std::size_t start = 0;
    while (start <= csv.size()) {
        const std::size_t comma = csv.find(',', start);
        const std::string_view token = (comma == std::string_view::npos)
            ? csv.substr(start)
            : csv.substr(start, comma - start);

        if (token == "discord") {
            result = static_cast<ProfileSet>(result | profile_bit(Profile::Discord));
        } else if (token == "roblox") {
            result = static_cast<ProfileSet>(result | profile_bit(Profile::Roblox));
        } else if (token == "browsers") {
            result = static_cast<ProfileSet>(result | profile_bit(Profile::Browser));
        } else if (token == "custom") {
            result = static_cast<ProfileSet>(result | profile_bit(Profile::Custom));
        } else {
            return std::nullopt;
        }

        if (comma == std::string_view::npos) {
            break;
        }
        start = comma + 1;
    }

    return result;
}

std::optional<Profile> profile_for_exe_name(
    std::wstring_view lower_file_name,
    ProfileSet enabled) noexcept {
    if ((enabled & profile_bit(Profile::Discord)) != 0) {
        for (const auto exe : kDiscordExes) {
            if (lower_file_name == exe) {
                return Profile::Discord;
            }
        }
    }
    if ((enabled & profile_bit(Profile::Roblox)) != 0) {
        for (const auto exe : kRobloxExes) {
            if (lower_file_name == exe) {
                return Profile::Roblox;
            }
        }
    }
    if ((enabled & profile_bit(Profile::Browser)) != 0) {
        for (const auto& entry : kBrowserExes) {
            if (lower_file_name == entry.exe_name) {
                return Profile::Browser;
            }
        }
    }
    return std::nullopt;
}

bool signer_allowed(Profile p, std::wstring_view subject) noexcept {
    switch (p) {
    case Profile::Discord:
        return iequals_ascii(subject, kDiscordSigner);
    case Profile::Roblox:
        return iequals_ascii(subject, kRobloxSigner);
    case Profile::Browser:
        for (const auto& entry : kBrowserExes) {
            if (iequals_ascii(subject, entry.signer)) {
                return true;
            }
        }
        return false;
    case Profile::Custom:
        return false; // The signer belongs to the entry, not to the profile.
    }
    return false;
}

bool signer_allowed_for_exe(
    Profile p,
    std::wstring_view lower_file_name,
    std::wstring_view subject) noexcept {
    switch (p) {
    case Profile::Discord:
        return iequals_ascii(subject, kDiscordSigner);
    case Profile::Roblox:
        return iequals_ascii(subject, kRobloxSigner);
    case Profile::Browser:
        for (const auto& entry : kBrowserExes) {
            if (lower_file_name == entry.exe_name) {
                return iequals_ascii(subject, entry.signer);
            }
        }
        return false;
    case Profile::Custom:
        return false;
    }
    return false;
}

bool domain_in_profiles(std::string_view wire_name, ProfileSet enabled) noexcept {
    if (wire_name.size() <= 1 || wire_name.size() > 255 || enabled == 0) {
        return false;
    }
    if ((enabled & profile_bit(Profile::Custom)) != 0) {
        enabled = static_cast<ProfileSet>(
            enabled | profile_bit(Profile::Discord) | profile_bit(Profile::Roblox));
    }
    if ((enabled & profile_bit(Profile::Discord)) != 0 &&
        matches_any_domain(wire_name, kDiscordDomains)) {
        return true;
    }
    if ((enabled & profile_bit(Profile::Roblox)) != 0 &&
        matches_any_domain(wire_name, kRobloxDomains)) {
        return true;
    }
    return false;
}

bool sni_in_profile(Profile profile, std::string_view sni) noexcept {
    // Encode the dotted TLS name for the existing DNS allowlist matcher.
    std::array<char, 255> wire{};
    if (sni.size() > wire.size() - 2) {
        return false;
    }
    std::size_t pos = 0;
    auto remaining = sni;
    for (;;) {
        const auto dot = remaining.find('.');
        const auto label = remaining.substr(0, dot);
        if (label.empty() || label.size() > 63 || label.front() == '-' || label.back() == '-' ||
            label.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-")
                != std::string_view::npos) {
            return false;
        }
        wire[pos++] = static_cast<char>(label.size());
        label.copy(wire.data() + pos, label.size());
        pos += label.size();
        if (dot == std::string_view::npos) {
            break;
        }
        remaining.remove_prefix(dot + 1);
    }
    const std::string_view wire_name(wire.data(), pos + 1); // Include the zero root label.
    return domain_in_profiles(wire_name, profile_bit(profile));
}

std::string_view sni_for_log(Profile profile, std::string_view sni) noexcept {
    constexpr std::string_view hidden = "<hidden>";
    if (profile == Profile::Browser) {
        return hidden;
    }
    if (sni.empty()) {
        return "<unavailable>";
    }
    return sni_in_profile(profile, sni) ? sni : hidden;
}

bool profile_drops_quic(Profile p) noexcept {
    switch (p) {
    case Profile::Discord:
    case Profile::Roblox:
    case Profile::Browser:
        return true;
    case Profile::Custom:
        return false; // The destination name is not known, so nothing may be dropped.
    }
    return false;
}

bool profile_counts_tls_hellos(Profile p) noexcept {
    return p != Profile::Custom;
}

} // namespace discorddpi
