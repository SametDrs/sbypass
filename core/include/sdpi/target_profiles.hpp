#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>

namespace discorddpi {

enum class Profile : uint8_t {
    Discord = 0,
    Roblox = 1,
    Browser = 2,
    Custom = 3, // Applications added by the user; see custom_apps.hpp
};

constexpr std::size_t kProfileCount = 4;

using ProfileSet = uint8_t;

[[nodiscard]] constexpr ProfileSet profile_bit(Profile p) noexcept {
    return static_cast<ProfileSet>(1u << static_cast<uint8_t>(p));
}

// The profiles with a built-in list of executables. Custom needs entries as well.
constexpr ProfileSet kAllProfiles = 0b111;

// Name used by --profiles and get_status.
[[nodiscard]] const char* profile_name(Profile p) noexcept;

[[nodiscard]] std::optional<ProfileSet> parse_profiles(std::string_view csv) noexcept;

[[nodiscard]] std::optional<Profile> profile_for_exe_name(
    std::wstring_view lower_file_name,
    ProfileSet enabled) noexcept;

[[nodiscard]] bool signer_allowed(Profile p, std::wstring_view subject) noexcept;

[[nodiscard]] bool signer_allowed_for_exe(
    Profile p,
    std::wstring_view lower_file_name,
    std::wstring_view subject) noexcept;

// Custom stands for the Discord and Roblox lists. The browser profile has no list.
[[nodiscard]] bool domain_in_profiles(
    std::string_view wire_name,
    ProfileSet enabled) noexcept;

// Matches a dotted TLS host_name against the domains of one profile. For Custom these
// are the Discord and Roblox domains.
[[nodiscard]] bool sni_in_profile(Profile profile, std::string_view sni) noexcept;

[[nodiscard]] std::string_view sni_for_log(Profile profile, std::string_view sni) noexcept;

[[nodiscard]] bool profile_drops_quic(Profile p) noexcept;

// Whether a ClientHello counts for the tls_client_hellos_* totals, from which the app
// concludes that names are often not visible. A custom application talks to unrelated
// sites, too, and those say nothing about Discord or Roblox.
[[nodiscard]] bool profile_counts_tls_hellos(Profile p) noexcept;

} // namespace discorddpi
