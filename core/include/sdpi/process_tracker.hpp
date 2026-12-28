#pragma once

#include "sdpi/custom_apps.hpp"
#include "sdpi/signature_verifier.hpp"
#include "sdpi/target_profiles.hpp"
#include "sdpi/types.hpp"

#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace discorddpi {

class EngineLog;

enum class TargetReason : uint8_t {
    Matched,
    NoProfileName,
    OutsideDiscordRoots,
    SignerMismatch,
    InvalidSignature,
};

struct TargetDecision {
    std::optional<Profile> profile;
    TargetReason reason;
};

[[nodiscard]] TargetDecision decide_target(
    std::wstring_view normalized_path,
    std::wstring_view signer_subject,
    bool signature_valid,
    ProfileSet enabled,
    const std::vector<std::wstring>& discord_roots) noexcept;

struct ProcessTrackerConfig {
    std::vector<std::wstring> install_roots{
        L"%LOCALAPPDATA%\\Discord",
        L"%LOCALAPPDATA%\\DiscordPTB",
        L"%LOCALAPPDATA%\\DiscordCanary",
    };
    bool verify_signature{true};
    bool discover_all_user_profiles{true};
    ProfileSet enabled_profiles{profile_bit(Profile::Discord)};
    std::vector<CustomApp> custom_apps{}; // Always verified, whatever verify_signature says
    SignatureCheck check_signature{}; // For the built-in profiles; empty except in tests

    [[nodiscard]] ProfileSet eligible_profiles() const noexcept {
        // Only the legacy Discord profile supports running without verification.
        return verify_signature ? enabled_profiles
            : static_cast<ProfileSet>(enabled_profiles & profile_bit(Profile::Discord));
    }
};

struct PidResolution {
    std::optional<ProcessIdentity> identity{};
    // The process may be a custom application, but its file is still being checked.
    // The callback of start_custom_apps() reports the result.
    bool pending{false};
};

class ProcessTracker {
public:
    // `profile` is empty if the process is not a target.
    using CustomResolvedCallback = std::function<void(
        uint32_t pid, uint64_t creation_time_100ns, std::optional<Profile> profile)>;

    explicit ProcessTracker(ProcessTrackerConfig config = {}, EngineLog* log = nullptr);
    ~ProcessTracker();

    ProcessTracker(const ProcessTracker&) = delete;
    ProcessTracker& operator=(const ProcessTracker&) = delete;

    // Pre-warms Authenticode signature cache for installed Discord executables so
    // cold-start launch detection completes in microseconds without WinVerifyTrust lag.
    void prewarm_signatures();

    // Starts checking custom applications in the background. Until then, and after
    // stop_custom_apps(), their untracked processes are not targets. The callback runs
    // without a lock of this class held and never after stop_custom_apps() returns.
    // Works only once. False if the thread cannot be created, or after
    // stop_custom_apps(), which does not wait for a running file check.
    [[nodiscard]] bool start_custom_apps(CustomResolvedCallback on_resolved);
    void stop_custom_apps();
    // In entry order.
    [[nodiscard]] std::vector<CustomAppStatus> custom_app_statuses() const;

    // The desktop app itself is never a custom application: apart from its registered
    // connection tests, its traffic is not touched.
    void set_ui_pid(uint32_t pid) noexcept { ui_pid_.store(pid, std::memory_order_release); }

    // Performs a full process snapshot scan, registers newly discovered Discord
    // processes, removes exited ones, and returns PIDs that exited since last check.
    std::vector<uint32_t> scan_and_reap();

    // Checks only currently tracked processes for termination (O(K) where K is
    // number of active Discord processes, typically 6-10) and returns exited PIDs.
    std::vector<uint32_t> reap_exited();

    // Fast path + on-demand inspection for SOCKET/FLOW events.
    // Returns ProcessIdentity if and only if `pid` is currently alive and verified
    // as a genuine Discord process.
    [[nodiscard]] std::optional<ProcessIdentity> classify_pid(uint32_t pid);
    // Same, but tells an unfinished check from a process that is not a target.
    [[nodiscard]] PidResolution resolve_pid(uint32_t pid);

    [[nodiscard]] bool is_discord_pid(uint32_t pid);

    [[nodiscard]] std::vector<ProcessIdentity> active_discord_processes() const;
    [[nodiscard]] uint32_t active_discord_count() const;
    [[nodiscard]] std::array<uint32_t, kProfileCount> active_counts() const; // By Profile
    [[nodiscard]] const std::vector<std::wstring>& normalized_roots() const noexcept {
        return normalized_roots_;
    }

    // Pure helper exposed for unit testing path boundary logic.
    [[nodiscard]] static bool is_path_under_roots(
        const std::wstring& exe_path,
        const std::vector<std::wstring>& normalized_roots);

    [[nodiscard]] static std::wstring normalize_directory_root(const std::wstring& raw_root);

private:
    struct TrackedProcess {
        ProcessIdentity identity{};
        void* sync_handle{nullptr}; // HANDLE with SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION
    };

    struct NegativeEntry {
        uint64_t creation_time_100ns{0};
        TimePoint verified_at{};
    };

    [[nodiscard]] std::optional<Profile> matches_discord_binary_unlocked(
        const std::wstring& exe_path,
        SignatureResult& out_sig) const;

    void log_signer_mismatch_once(
        const std::wstring& normalized_path,
        const std::wstring& exe_path,
        const std::wstring& signer_subject) const;

    void finish_custom_request(CustomAppRequest&& request, CustomAppVerdict verdict);
    void remember_non_target_locked(uint32_t pid, uint64_t creation_time);

    static void close_handle_safe(void*& h) noexcept;

    ProcessTrackerConfig config_;
    EngineLog* log_{nullptr};
    SignatureVerifier verifier_;
    std::vector<std::wstring> normalized_roots_;

    mutable std::shared_mutex mutex_;
    std::unordered_map<uint32_t, TrackedProcess> discord_procs_;
    std::unordered_map<uint32_t, NegativeEntry> non_discord_cache_;

    std::unordered_set<uint32_t> pending_custom_; // Requests at custom_apps_

    std::atomic<uint32_t> ui_pid_{0};
    CustomResolvedCallback on_custom_resolved_;
    CustomAppVerifier custom_apps_;

    mutable std::mutex mismatch_log_mutex_;
    mutable std::unordered_set<std::wstring> logged_signer_mismatches_;
};

} // namespace discorddpi
