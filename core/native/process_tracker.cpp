#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <tlhelp32.h>

#include "sdpi/engine_log.hpp"
#include "sdpi/process_tracker.hpp"

#include <algorithm>
#include <cwctype>
#include <filesystem>
#include <mutex>

namespace discorddpi {

namespace {

std::wstring expand_env_vars(const std::wstring& input) {
    if (input.empty()) {
        return {};
    }
    const DWORD needed = ExpandEnvironmentStringsW(input.c_str(), nullptr, 0);
    if (needed == 0) {
        return input;
    }
    std::wstring out(needed, L'\0');
    const DWORD written = ExpandEnvironmentStringsW(input.c_str(), out.data(), needed);
    if (written == 0) {
        return input;
    }
    if (!out.empty() && out.back() == L'\0') {
        out.pop_back();
    }
    return out;
}

std::wstring normalize_file_path(const std::wstring& raw_path) {
    if (raw_path.empty()) {
        return {};
    }
    std::error_code ec;
    std::filesystem::path p(raw_path);
    std::wstring norm = p.lexically_normal().wstring();
    std::transform(norm.begin(), norm.end(), norm.begin(), [](wchar_t ch) {
        if (ch == L'/') {
            return L'\\';
        }
        return static_cast<wchar_t>(std::towlower(ch));
    });
    return norm;
}

std::string wide_to_utf8(std::wstring_view w) {
    if (w.empty()) {
        return {};
    }
    const int needed = WideCharToMultiByte(
        CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) {
        return {};
    }
    std::string out(static_cast<std::size_t>(needed), '\0');
    WideCharToMultiByte(
        CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

std::wstring_view extract_file_name(std::wstring_view path) noexcept {
    const std::size_t pos = path.find_last_of(L"\\/");
    return (pos == std::wstring_view::npos) ? path : path.substr(pos + 1);
}

bool is_normalized_path_under_roots(
    std::wstring_view normalized_path,
    const std::vector<std::wstring>& discord_roots) noexcept {
    if (normalized_path.empty()) {
        return false;
    }
    for (const auto& root : discord_roots) {
        if (root.empty()) {
            continue;
        }
        if (root.back() == L'\\') {
            if (normalized_path.size() > root.size() &&
                normalized_path.compare(0, root.size(), root) == 0) {
                return true;
            }
        } else {
            if (normalized_path.size() > root.size() + 1 &&
                normalized_path.compare(0, root.size(), root) == 0 &&
                normalized_path[root.size()] == L'\\') {
                return true;
            }
        }
    }
    return false;
}

std::wstring query_process_command_line_lower(HANDLE proc) {
    struct UnicodeStringLayout {
        USHORT Length;
        USHORT MaximumLength;
        PWSTR Buffer;
    };
    using NtQueryInformationProcessFn =
        LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);

    static const auto fn = reinterpret_cast<NtQueryInformationProcessFn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess"));
    if (fn == nullptr || proc == nullptr) {
        return {};
    }

    constexpr ULONG kProcessCommandLineInformation = 60;
    ULONG needed = 0;
    (void)fn(proc, kProcessCommandLineInformation, nullptr, 0, &needed);
    if (needed < sizeof(UnicodeStringLayout) || needed > 65536) {
        return {};
    }

    std::vector<uint8_t> buf(needed, 0);
    const LONG status =
        fn(proc, kProcessCommandLineInformation, buf.data(), needed, &needed);
    if (status < 0) {
        return {};
    }

    const auto* us = reinterpret_cast<const UnicodeStringLayout*>(buf.data());
    if (us->Buffer == nullptr || us->Length == 0) {
        return {};
    }

    const auto* raw_start = reinterpret_cast<const uint8_t*>(us->Buffer);
    if (raw_start < buf.data() || raw_start + us->Length > buf.data() + buf.size()) {
        return {};
    }

    std::wstring cmd(us->Buffer, us->Length / sizeof(wchar_t));
    std::transform(cmd.begin(), cmd.end(), cmd.begin(), [](wchar_t ch) {
        return static_cast<wchar_t>(std::towlower(ch));
    });
    return cmd;
}

ProcessRole infer_role_from_path_and_cmdline(
    const std::wstring& normalized_full_path,
    const std::wstring& lower_cmdline,
    bool parent_is_discord) {
    const auto pos = normalized_full_path.find_last_of(L'\\');
    const std::wstring filename =
        (pos == std::wstring::npos) ? normalized_full_path : normalized_full_path.substr(pos + 1);

    if (filename == L"update.exe" || filename == L"updater_launcher.exe") {
        return ProcessRole::Updater;
    }
    if (filename == L"audio_effects_helper.exe" || filename == L"gpu_encoder_helper.exe") {
        return ProcessRole::GpuOrMedia;
    }
    if (!lower_cmdline.empty()) {
        if (lower_cmdline.find(L"network.mojom.networkservice") != std::wstring::npos) {
            return ProcessRole::NetworkUtility;
        }
        if (lower_cmdline.find(L"--type=renderer") != std::wstring::npos) {
            return ProcessRole::Renderer;
        }
        if (lower_cmdline.find(L"--type=gpu-process") != std::wstring::npos ||
            lower_cmdline.find(L"audio.mojom.audioservice") != std::wstring::npos) {
            return ProcessRole::GpuOrMedia;
        }
        if (lower_cmdline.find(L"--type=") != std::wstring::npos) {
            return ProcessRole::OtherChild;
        }
    }
    return parent_is_discord ? ProcessRole::OtherChild : ProcessRole::Main;
}

bool query_process_details(
    HANDLE proc,
    std::wstring& out_exe_path,
    uint64_t& out_creation_time_100ns) {
    FILETIME create_ft{}, exit_ft{}, kernel_ft{}, user_ft{};
    if (!GetProcessTimes(proc, &create_ft, &exit_ft, &kernel_ft, &user_ft)) {
        return false;
    }
    out_creation_time_100ns =
        (static_cast<uint64_t>(create_ft.dwHighDateTime) << 32) | create_ft.dwLowDateTime;

    std::wstring buf(1024, L'\0');
    DWORD size = static_cast<DWORD>(buf.size());
    if (!QueryFullProcessImageNameW(proc, 0, buf.data(), &size)) {
        if (GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
            buf.resize(4096, L'\0');
            size = static_cast<DWORD>(buf.size());
            if (!QueryFullProcessImageNameW(proc, 0, buf.data(), &size)) {
                return false;
            }
        } else {
            return false;
        }
    }
    buf.resize(size);
    out_exe_path = std::move(buf);
    return true;
}

bool is_handle_exited(HANDLE h) noexcept {
    if (h == nullptr) {
        return true;
    }
    return WaitForSingleObject(h, 0) != WAIT_TIMEOUT;
}

void add_unique_root(std::vector<std::wstring>& roots, const std::wstring& candidate) {
    const std::wstring norm = ProcessTracker::normalize_directory_root(candidate);
    if (norm.empty()) {
        return;
    }
    if (std::find(roots.begin(), roots.end(), norm) == roots.end()) {
        roots.push_back(norm);
    }
}

} // namespace

TargetDecision decide_target(
    std::wstring_view normalized_path,
    std::wstring_view signer_subject,
    bool signature_valid,
    ProfileSet enabled,
    const std::vector<std::wstring>& discord_roots) noexcept {
    if (normalized_path.empty()) {
        return TargetDecision{std::nullopt, TargetReason::NoProfileName};
    }
    const std::wstring_view file_name = extract_file_name(normalized_path);
    const auto profile = profile_for_exe_name(file_name, enabled);
    if (!profile.has_value()) {
        return TargetDecision{std::nullopt, TargetReason::NoProfileName};
    }
    if (*profile == Profile::Discord &&
        !is_normalized_path_under_roots(normalized_path, discord_roots)) {
        return TargetDecision{std::nullopt, TargetReason::OutsideDiscordRoots};
    }
    if (!signature_valid) {
        return TargetDecision{std::nullopt, TargetReason::InvalidSignature};
    }
    if (!signer_allowed_for_exe(*profile, file_name, signer_subject)) {
        return TargetDecision{std::nullopt, TargetReason::SignerMismatch};
    }
    return TargetDecision{*profile, TargetReason::Matched};
}

std::wstring ProcessTracker::normalize_directory_root(const std::wstring& raw_root) {
    const std::wstring expanded = expand_env_vars(raw_root);
    std::wstring norm = normalize_file_path(expanded);
    while (!norm.empty() && norm.back() == L'\\') {
        norm.pop_back();
    }
    if (norm.empty()) {
        return {};
    }
    norm.push_back(L'\\');
    return norm;
}

bool ProcessTracker::is_path_under_roots(
    const std::wstring& exe_path,
    const std::vector<std::wstring>& normalized_roots) {
    const std::wstring norm_exe = normalize_file_path(exe_path);
    if (norm_exe.empty()) {
        return false;
    }
    const std::wstring_view file_name = extract_file_name(norm_exe);
    if (!profile_for_exe_name(file_name, profile_bit(Profile::Discord)).has_value()) {
        return false;
    }
    return is_normalized_path_under_roots(norm_exe, normalized_roots);
}

ProcessTracker::ProcessTracker(ProcessTrackerConfig config, EngineLog* log)
    : config_(std::move(config)),
      log_(log),
      verifier_(L"", config_.check_signature),
      custom_apps_(config_.custom_apps, log) {
    for (const auto& r : config_.install_roots) {
        add_unique_root(normalized_roots_, r);
    }

    if (config_.discover_all_user_profiles) {
        std::error_code ec;
        const std::filesystem::path users_dir(expand_env_vars(L"%SystemDrive%\\Users"));
        if (std::filesystem::exists(users_dir, ec) && std::filesystem::is_directory(users_dir, ec)) {
            for (const auto& entry : std::filesystem::directory_iterator(users_dir, ec)) {
                if (!entry.is_directory(ec)) {
                    continue;
                }
                const auto local_appdata = entry.path() / L"AppData" / L"Local";
                for (const wchar_t* variant : {L"Discord", L"DiscordPTB", L"DiscordCanary"}) {
                    const auto candidate = local_appdata / variant;
                    if (std::filesystem::exists(candidate, ec)) {
                        add_unique_root(normalized_roots_, candidate.wstring());
                    }
                }
            }
        }
    }
}

ProcessTracker::~ProcessTracker() {
    stop_custom_apps();
    std::unique_lock lock(mutex_);
    for (auto& [pid, tracked] : discord_procs_) {
        close_handle_safe(tracked.sync_handle);
    }
    discord_procs_.clear();
}

void ProcessTracker::close_handle_safe(void*& h) noexcept {
    if (h != nullptr) {
        CloseHandle(static_cast<HANDLE>(h));
        h = nullptr;
    }
}

bool ProcessTracker::start_custom_apps(CustomResolvedCallback on_resolved) {
    on_custom_resolved_ = std::move(on_resolved);
    return custom_apps_.start([this](CustomAppRequest&& request, CustomAppVerdict verdict) {
        finish_custom_request(std::move(request), verdict);
    });
}

void ProcessTracker::stop_custom_apps() {
    custom_apps_.stop();
    // The verifier accepts no more requests, so nothing can become pending again.
    std::unique_lock lock(mutex_);
    pending_custom_.clear();
}

void ProcessTracker::finish_custom_request(CustomAppRequest&& request, CustomAppVerdict verdict) {
    const bool matches = verdict == CustomAppVerdict::Match;
    {
        std::unique_lock lock(mutex_);
        pending_custom_.erase(request.pid);
        if (matches) {
            const CustomApp& app = custom_apps_.app(request.app);
            ProcessIdentity identity{};
            identity.pid = request.pid;
            identity.creation_time_100ns = request.creation_time_100ns;
            identity.exe_path = std::move(request.image_path);
            identity.signer_name = app.signer;
            identity.signature_valid = app.is_signed;
            identity.profile = Profile::Custom;
            identity.role = ProcessRole::Main;
            // Windows does not let anyone change the file of a running process, so the
            // process stays a target even if another file takes over the path later.
            auto& tracked = discord_procs_[request.pid];
            close_handle_safe(tracked.sync_handle);
            tracked.identity = std::move(identity);
            tracked.sync_handle = request.process.release();
        } else if (verdict == CustomAppVerdict::Mismatch) {
            remember_non_target_locked(request.pid, request.creation_time_100ns);
        }
        // Unknown is not remembered; the next event or scan asks again.
    }
    if (on_custom_resolved_) {
        on_custom_resolved_(request.pid, request.creation_time_100ns,
                            matches ? std::optional(Profile::Custom) : std::nullopt);
    }
}

void ProcessTracker::remember_non_target_locked(uint32_t pid, uint64_t creation_time) {
    if (non_discord_cache_.size() >= 2048) {
        non_discord_cache_.clear();
    }
    non_discord_cache_[pid] = NegativeEntry{creation_time, SteadyClock::now()};
}

std::vector<CustomAppStatus> ProcessTracker::custom_app_statuses() const {
    auto result = custom_apps_.file_states();
    if (result.empty()) {
        return result;
    }
    // Any profile: an enabled built-in profile takes precedence for the same file.
    const auto processes = active_discord_processes();
    for (auto& status : result) {
        if (status.state == CustomAppState::NotRunning &&
            std::any_of(processes.begin(), processes.end(), [&](const ProcessIdentity& process) {
                return same_app_path(process.exe_path, status.path);
            })) {
            status.state = CustomAppState::Active;
        }
    }
    return result;
}

void ProcessTracker::log_signer_mismatch_once(
    const std::wstring& normalized_path,
    const std::wstring& exe_path,
    const std::wstring& signer_subject) const {
    if (log_ == nullptr || !log_->enabled()) {
        return;
    }
    constexpr std::size_t kMismatchLogLimit = 1024;
    bool limit_reached = false;
    {
        std::lock_guard lock(mismatch_log_mutex_);
        if (logged_signer_mismatches_.size() >= kMismatchLogLimit ||
            !logged_signer_mismatches_.insert(normalized_path).second) {
            return;
        }
        limit_reached = logged_signer_mismatches_.size() == kMismatchLogLimit;
    }
    log_->write(
        "profile-signer-mismatch path={} subject={}",
        quote_log_field(wide_to_utf8(exe_path)),
        quote_log_field(wide_to_utf8(signer_subject)));
    if (limit_reached) {
        log_->write("profile-signer-mismatch log limit reached");
    }
}

std::optional<Profile> ProcessTracker::matches_discord_binary_unlocked(
    const std::wstring& exe_path,
    SignatureResult& out_sig) const {
    const std::wstring norm_path = normalize_file_path(exe_path);
    if (norm_path.empty()) {
        return std::nullopt;
    }
    const std::wstring_view file_name = extract_file_name(norm_path);
    const auto eligible = config_.eligible_profiles();
    const auto candidate_profile = profile_for_exe_name(file_name, eligible);
    if (!candidate_profile.has_value()) {
        return std::nullopt;
    }
    if (*candidate_profile == Profile::Discord &&
        !is_normalized_path_under_roots(norm_path, normalized_roots_)) {
        return std::nullopt;
    }
    if (!config_.verify_signature) {
        out_sig = SignatureResult{true, true, L"(unverified)", 0};
        return candidate_profile;
    }

    out_sig = verifier_.verify_file(exe_path);
    const TargetDecision decision = decide_target(
        norm_path,
        out_sig.signer_subject,
        out_sig.signature_valid,
        eligible,
        normalized_roots_);
    out_sig.signer_matched = (decision.reason == TargetReason::Matched);
    if (decision.reason == TargetReason::SignerMismatch) {
        log_signer_mismatch_once(norm_path, exe_path, out_sig.signer_subject);
    }
    return decision.profile;
}

void ProcessTracker::prewarm_signatures() {
    if (!config_.verify_signature ||
        (config_.enabled_profiles & profile_bit(Profile::Discord)) == 0) {
        return;
    }
    std::error_code ec;
    for (const auto& root : normalized_roots_) {
        if (root.empty() || !std::filesystem::exists(root, ec)) {
            continue;
        }
        std::filesystem::recursive_directory_iterator it(
            root,
            std::filesystem::directory_options::skip_permission_denied,
            ec);
        const std::filesystem::recursive_directory_iterator end;
        for (; !ec && it != end; it.increment(ec)) {
            if (it.depth() > 5) {
                it.disable_recursion_pending();
                continue;
            }
            if (!it->is_regular_file(ec)) {
                continue;
            }
            const std::wstring candidate = it->path().wstring();
            if (is_path_under_roots(candidate, normalized_roots_)) {
                (void)verifier_.verify_file(candidate);
            }
        }
        ec.clear();
    }
}

std::vector<uint32_t> ProcessTracker::reap_exited() {
    std::vector<uint32_t> exited;
    std::unique_lock lock(mutex_);
    for (auto it = discord_procs_.begin(); it != discord_procs_.end();) {
        if (is_handle_exited(static_cast<HANDLE>(it->second.sync_handle))) {
            exited.push_back(it->first);
            close_handle_safe(it->second.sync_handle);
            it = discord_procs_.erase(it);
        } else {
            ++it;
        }
    }
    return exited;
}

std::vector<uint32_t> ProcessTracker::scan_and_reap() {
    std::vector<uint32_t> exited = reap_exited();

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        return exited;
    }

    struct RawProc {
        uint32_t pid{0};
        uint32_t parent_pid{0};
    };
    std::vector<RawProc> snapshot_procs;
    snapshot_procs.reserve(256);

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(PROCESSENTRY32W);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID > 4) {
                snapshot_procs.push_back(RawProc{pe.th32ProcessID, pe.th32ParentProcessID});
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);

    const auto update_child_role_locked = [this](ProcessIdentity& identity) {
        if (identity.profile != Profile::Discord || identity.role != ProcessRole::Main ||
            identity.parent_pid == 0) {
            return;
        }
        const auto parent = discord_procs_.find(identity.parent_pid);
        if (parent != discord_procs_.end() && parent->second.identity.profile == Profile::Discord) {
            identity.role = ProcessRole::OtherChild;
        }
    };

    for (const auto& rp : snapshot_procs) {
        {
            std::shared_lock lock(mutex_);
            if (discord_procs_.find(rp.pid) != discord_procs_.end()) {
                continue;
            }
        }
        auto id_opt = classify_pid(rp.pid);
        if (id_opt.has_value() && rp.parent_pid != 0) {
            std::unique_lock lock(mutex_);
            auto it = discord_procs_.find(rp.pid);
            if (it != discord_procs_.end()) {
                it->second.identity.parent_pid = rp.parent_pid;
                update_child_role_locked(it->second.identity);
            }
        }
    }

    // Second pass over tracked Discord processes to finalize Main vs Child roles
    // regardless of PID ordering in the snapshot, preserving specific roles
    // (NetworkUtility, Renderer, GpuOrMedia, Updater).
    {
        std::unique_lock lock(mutex_);
        for (auto& [pid, tracked] : discord_procs_) {
            update_child_role_locked(tracked.identity);
        }
    }

    return exited;
}

std::optional<ProcessIdentity> ProcessTracker::classify_pid(uint32_t pid) {
    return resolve_pid(pid).identity;
}

PidResolution ProcessTracker::resolve_pid(uint32_t pid) {
    if (pid <= 4) {
        return {};
    }

    // 1. Fast positive check on already-tracked Discord process.
    {
        std::shared_lock lock(mutex_);
        const auto it = discord_procs_.find(pid);
        if (it != discord_procs_.end()) {
            if (!is_handle_exited(static_cast<HANDLE>(it->second.sync_handle))) {
                return {it->second.identity};
            }
        }
        // The request holds a process handle, so this is still the same process.
        if (pending_custom_.contains(pid)) {
            return {std::nullopt, true};
        }
    }

    // 2. Open process to inspect creation time & full image path.
    HANDLE h = OpenProcess(
        SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
        FALSE,
        static_cast<DWORD>(pid));
    if (h == nullptr) {
        // Fallback without SYNCHRONIZE in case of protected non-Discord system processes.
        h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, static_cast<DWORD>(pid));
        if (h == nullptr) {
            return {};
        }
    }

    std::wstring exe_path;
    uint64_t creation_time = 0;
    if (!query_process_details(h, exe_path, creation_time)) {
        CloseHandle(h);
        return {};
    }

    // 3. Check negative cache keyed by (pid, exact creation_time) so PID reuse
    // can NEVER cause a stale negative cache hit.
    {
        std::shared_lock lock(mutex_);
        const auto neg_it = non_discord_cache_.find(pid);
        if (neg_it != non_discord_cache_.end() &&
            neg_it->second.creation_time_100ns == creation_time) {
            CloseHandle(h);
            return {};
        }
    }

    // 4. Verify profile name + path boundary (for Discord) + Authenticode signature.
    SignatureResult sig{};
    const auto matched_profile = matches_discord_binary_unlocked(exe_path, sig);
    if (!matched_profile.has_value() && sig.unavailable) {
        // Windows could not check the signature now, so this is neither a target nor
        // remembered as none. The next event or scan asks again.
        CloseHandle(h);
        return {};
    }
    if (!matched_profile.has_value()) {
        const auto custom_app = pid == ui_pid_.load(std::memory_order_acquire)
            ? std::nullopt : custom_apps_.find(exe_path);
        if (!custom_app.has_value()) {
            CloseHandle(h);
            std::unique_lock lock(mutex_);
            remember_non_target_locked(pid, creation_time);
            return {};
        }
        // At most the path matches so far. The file is checked on another thread, because
        // this one also handles the events of all other processes.
        CustomAppRequest request{pid, creation_time, *custom_app, std::move(exe_path), UniqueHandle(h)};
        std::unique_lock lock(mutex_);
        const auto tracked = discord_procs_.find(pid);
        if (tracked != discord_procs_.end() &&
            tracked->second.identity.creation_time_100ns == creation_time) {
            return {tracked->second.identity}; // Another thread was faster.
        }
        if (!pending_custom_.insert(pid).second) {
            return {std::nullopt, true};
        }
        if (!custom_apps_.submit(std::move(request))) {
            pending_custom_.erase(pid);
            return {};
        }
        return {std::nullopt, true};
    }

    // 5. Verified target process!
    const std::wstring lower_cmdline = query_process_command_line_lower(h);

    ProcessIdentity identity{};
    identity.pid = pid;
    identity.creation_time_100ns = creation_time;
    identity.exe_path = std::move(exe_path);
    identity.signer_name = std::move(sig.signer_subject);
    identity.signature_valid = sig.signature_valid;
    identity.profile = *matched_profile;
    identity.role = infer_role_from_path_and_cmdline(
        normalize_file_path(identity.exe_path), lower_cmdline, false);

    std::unique_lock lock(mutex_);
    auto existing = discord_procs_.find(pid);
    if (existing != discord_procs_.end()) {
        if (!is_handle_exited(static_cast<HANDLE>(existing->second.sync_handle)) &&
            existing->second.identity.creation_time_100ns == creation_time) {
            CloseHandle(h);
            return {existing->second.identity};
        }
        close_handle_safe(existing->second.sync_handle);
        discord_procs_.erase(existing);
    }

    non_discord_cache_.erase(pid);
    discord_procs_[pid] = TrackedProcess{identity, h};
    return {identity};
}

bool ProcessTracker::is_discord_pid(uint32_t pid) {
    return classify_pid(pid).has_value();
}

std::vector<ProcessIdentity> ProcessTracker::active_discord_processes() const {
    std::vector<ProcessIdentity> result;
    std::shared_lock lock(mutex_);
    result.reserve(discord_procs_.size());
    for (const auto& [pid, tracked] : discord_procs_) {
        if (!is_handle_exited(static_cast<HANDLE>(tracked.sync_handle))) {
            result.push_back(tracked.identity);
        }
    }
    return result;
}

std::array<uint32_t, kProfileCount> ProcessTracker::active_counts() const {
    std::array<uint32_t, kProfileCount> counts{};
    std::shared_lock lock(mutex_);
    for (const auto& [pid, tracked] : discord_procs_) {
        if (!is_handle_exited(static_cast<HANDLE>(tracked.sync_handle))) {
            ++counts[static_cast<std::size_t>(tracked.identity.profile)];
        }
    }
    return counts;
}

uint32_t ProcessTracker::active_discord_count() const {
    uint32_t count = 0;
    std::shared_lock lock(mutex_);
    for (const auto& [pid, tracked] : discord_procs_) {
        if (tracked.identity.profile == Profile::Discord &&
            !is_handle_exited(static_cast<HANDLE>(tracked.sync_handle))) {
            ++count;
        }
    }
    return count;
}

} // namespace discorddpi
