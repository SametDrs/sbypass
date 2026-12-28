#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <bcrypt.h>

#include "sdpi/custom_apps.hpp"
#include "sdpi/engine_log.hpp"
#include "sdpi/signature_verifier.hpp"

#include <algorithm>
#include <cstring>
#include <system_error>
#include <utility>

namespace discorddpi {
namespace {

struct OpenedFile {
    UniqueHandle handle{};
    std::wstring final_path{};
    AppFileIdentity identity{};
};

constexpr bool is_drive_path(std::wstring_view path) noexcept {
    return path.size() > 3 && path[1] == L':' && path[2] == L'\\' &&
           ((path[0] >= L'A' && path[0] <= L'Z') || (path[0] >= L'a' && path[0] <= L'z'));
}

// Windows allows unpaired surrogates in names, but they cannot be passed on as UTF-8.
bool is_valid_utf16(std::wstring_view text) noexcept {
    for (std::size_t i = 0; i < text.size(); ++i) {
        if (IS_LOW_SURROGATE(text[i])) {
            return false;
        }
        if (IS_HIGH_SURROGATE(text[i])) {
            if (i + 1 >= text.size() || !IS_LOW_SURROGATE(text[i + 1])) {
                return false;
            }
            ++i;
        }
    }
    return true;
}

bool is_valid_signer(std::wstring_view signer) noexcept {
    return !signer.empty() && signer.size() <= kMaxCustomAppSigner && is_valid_utf16(signer) &&
           std::none_of(signer.begin(), signer.end(), [](wchar_t ch) { return ch < 0x20; });
}

// Without this prefix Windows would rewrite the path and limit its length.
std::wstring extended_path(const std::wstring& path) {
    return L"\\\\?\\" + path;
}

AppFileError file_error(DWORD code) noexcept {
    switch (code) {
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
    case ERROR_NOT_READY:
        return AppFileError::NotFound;
    case ERROR_ACCESS_DENIED:
        return AppFileError::AccessDenied;
    case ERROR_SHARING_VIOLATION:
    case ERROR_LOCK_VIOLATION:
        return AppFileError::Busy;
    case ERROR_CANT_ACCESS_FILE:
        return AppFileError::AppAlias;
    default:
        return AppFileError::ReadFailed;
    }
}

AppFileError read_final_path(HANDLE file, std::wstring& path) {
    std::wstring buffer(kMaxCustomAppPath + 8, L'\0');
    const DWORD length = GetFinalPathNameByHandleW(
        file, buffer.data(), static_cast<DWORD>(buffer.size()), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (length == 0) {
        // The volume has no drive letter.
        return GetLastError() == ERROR_PATH_NOT_FOUND ? AppFileError::UnsupportedVolume
                                                      : file_error(GetLastError());
    }
    if (length >= buffer.size()) {
        return AppFileError::InvalidPath;
    }
    buffer.resize(length);
    if (buffer.starts_with(L"\\\\?\\UNC\\")) {
        return AppFileError::NetworkPath;
    }
    if (!buffer.starts_with(L"\\\\?\\") || !is_drive_path(std::wstring_view(buffer).substr(4))) {
        return AppFileError::UnsupportedVolume;
    }
    return normalize_app_path(std::wstring_view(buffer).substr(4), path);
}

AppFileError read_identity(HANDLE file, AppFileIdentity& identity) noexcept {
    FILE_STANDARD_INFO standard{};
    FILE_BASIC_INFO basic{};
    if (GetFileType(file) != FILE_TYPE_DISK) {
        return AppFileError::NotAFile;
    }
    if (!GetFileInformationByHandleEx(file, FileStandardInfo, &standard, sizeof(standard)) ||
        !GetFileInformationByHandleEx(file, FileBasicInfo, &basic, sizeof(basic))) {
        return AppFileError::ReadFailed;
    }
    if (standard.Directory) {
        return AppFileError::NotAFile;
    }
    // Reading the content would download it.
    constexpr DWORD kNotLocal = FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_OPEN |
                                FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;
    if ((basic.FileAttributes & kNotLocal) != 0) {
        return AppFileError::CloudOnly;
    }
    // FAT has neither stable file IDs nor change times, so a change could go unnoticed.
    FILE_ID_INFO id{};
    if (!GetFileInformationByHandleEx(file, FileIdInfo, &id, sizeof(id)) ||
        basic.ChangeTime.QuadPart == 0) {
        return AppFileError::UnsupportedVolume;
    }
    static_assert(sizeof(id.FileId) == sizeof(identity.file_id));
    std::memcpy(identity.file_id.data(), &id.FileId, sizeof(id.FileId));
    identity.volume = id.VolumeSerialNumber;
    identity.size = static_cast<uint64_t>(standard.EndOfFile.QuadPart);
    identity.write_time = basic.LastWriteTime.QuadPart;
    identity.change_time = basic.ChangeTime.QuadPart;
    return identity.size > kMaxCustomAppBytes ? AppFileError::TooLarge : AppFileError::None;
}

enum class OpenMode : uint8_t {
    Look, // Attributes only; never disturbs other programs
    // Nobody can write to, rename or replace the file while it is open. This fails if
    // the file is already open for writing.
    ReadLocked,
};

// Links are followed on purpose: compressed and deduplicated files are links, too. The
// caller compares `final_path` instead.
AppFileError open_app_file(const std::wstring& path, OpenMode mode, OpenedFile& out) {
    const std::wstring root = path.substr(0, 3);
    if (GetDriveTypeW(root.c_str()) == DRIVE_REMOTE) {
        return AppFileError::NetworkPath;
    }
    const bool look = mode == OpenMode::Look;
    const HANDLE file = CreateFileW(
        extended_path(path).c_str(),
        look ? FILE_READ_ATTRIBUTES : GENERIC_READ,
        look ? FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE : FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        look ? FILE_FLAG_BACKUP_SEMANTICS : FILE_FLAG_SEQUENTIAL_SCAN,
        nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return file_error(GetLastError());
    }
    out.handle.reset(file);
    if (const auto error = read_identity(file, out.identity); error != AppFileError::None) {
        return error;
    }
    return read_final_path(file, out.final_path);
}

class Sha256Hasher {
public:
    Sha256Hasher() {
        ok_ = BCRYPT_SUCCESS(BCryptCreateHash(
            BCRYPT_SHA256_ALG_HANDLE, &hash_, nullptr, 0, nullptr, 0, 0));
    }
    ~Sha256Hasher() {
        if (hash_ != nullptr) {
            BCryptDestroyHash(hash_);
        }
    }
    Sha256Hasher(const Sha256Hasher&) = delete;
    Sha256Hasher& operator=(const Sha256Hasher&) = delete;

    void add(uint8_t* data, std::size_t size) noexcept {
        ok_ = ok_ && BCRYPT_SUCCESS(BCryptHashData(hash_, data, static_cast<ULONG>(size), 0));
    }
    [[nodiscard]] bool finish(Sha256& out) noexcept {
        return ok_ && BCRYPT_SUCCESS(
            BCryptFinishHash(hash_, out.data(), static_cast<ULONG>(out.size()), 0));
    }

private:
    BCRYPT_HASH_HANDLE hash_{nullptr};
    bool ok_{false};
};

// `file` must have been opened with ReadLocked. Hashing ends early once `keep_running`
// is false.
AppInspection read_app_file(
    const OpenedFile& file,
    bool want_hash,
    bool want_signature,
    const std::atomic<bool>* keep_running) {
    const auto fail = [](AppFileError error) { return AppInspection{error}; };
    AppInspection result{};
    result.path = file.final_path;

    Sha256Hasher hasher;
    std::vector<uint8_t> buffer(1024 * 1024);
    uint64_t total = 0;
    for (;;) {
        if (keep_running != nullptr && !keep_running->load(std::memory_order_acquire)) {
            return fail(AppFileError::ReadFailed);
        }
        DWORD received = 0;
        if (!ReadFile(file.handle.get(), buffer.data(), static_cast<DWORD>(buffer.size()),
                      &received, nullptr)) {
            return fail(file_error(GetLastError()));
        }
        if (total == 0 && (received < 2 || buffer[0] != 'M' || buffer[1] != 'Z')) {
            return fail(AppFileError::NotExecutable);
        }
        total += received;
        if (received == 0 || !want_hash) {
            break;
        }
        hasher.add(buffer.data(), received);
    }
    if (want_hash && (total != file.identity.size || !hasher.finish(result.sha256))) {
        return fail(AppFileError::ReadFailed);
    }
    if (want_signature) {
        const SignatureResult signature =
            SignatureVerifier::verify_open_file(file.handle.get(), extended_path(file.final_path));
        if (signature.signature_valid && is_valid_signer(signature.signer_subject)) {
            result.is_signed = true;
            result.signer = signature.signer_subject;
        }
    }
    return result;
}

bool parse_sha256(std::wstring_view text, Sha256& out) noexcept {
    if (text.size() != out.size() * 2) {
        return false;
    }
    for (std::size_t i = 0; i < text.size(); ++i) {
        const wchar_t ch = text[i];
        unsigned digit = 0;
        if (ch >= L'0' && ch <= L'9') {
            digit = static_cast<unsigned>(ch - L'0');
        } else if (ch >= L'a' && ch <= L'f') {
            digit = static_cast<unsigned>(ch - L'a') + 10;
        } else if (ch >= L'A' && ch <= L'F') {
            digit = static_cast<unsigned>(ch - L'A') + 10;
        } else {
            return false;
        }
        out[i / 2] = static_cast<uint8_t>((out[i / 2] << 4) | digit);
    }
    return true;
}

} // namespace

void HandleCloser::operator()(void* handle) const noexcept {
    CloseHandle(static_cast<HANDLE>(handle));
}

const char* to_string(AppFileError error) noexcept {
    switch (error) {
    case AppFileError::None: return "none";
    case AppFileError::RelativePath: return "relative_path";
    case AppFileError::NetworkPath: return "network_path";
    case AppFileError::DevicePath: return "device_path";
    case AppFileError::InvalidPath: return "invalid_path";
    case AppFileError::InvalidSigner: return "invalid_signer";
    case AppFileError::InvalidHash: return "invalid_hash";
    case AppFileError::Duplicate: return "duplicate";
    case AppFileError::NotFound: return "not_found";
    case AppFileError::AccessDenied: return "access_denied";
    case AppFileError::Busy: return "busy";
    case AppFileError::NotAFile: return "not_a_file";
    case AppFileError::NotExecutable: return "not_executable";
    case AppFileError::AppAlias: return "app_alias";
    case AppFileError::CloudOnly: return "cloud_only";
    case AppFileError::TooLarge: return "too_large";
    case AppFileError::Redirected: return "redirected";
    case AppFileError::UnsupportedVolume: return "unsupported_volume";
    case AppFileError::ReadFailed: return "read_failed";
    case AppFileError::Checking: return "checking";
    }
    return "read_failed";
}

const char* to_string(CustomAppState state) noexcept {
    switch (state) {
    case CustomAppState::Active: return "active";
    case CustomAppState::NotRunning: return "not_running";
    case CustomAppState::Changed: return "changed";
    case CustomAppState::Missing: return "missing";
    case CustomAppState::Invalid: return "invalid";
    }
    return "invalid";
}

AppFileError normalize_app_path(std::wstring_view raw, std::wstring& normalized) {
    normalized.clear();
    if (raw.empty() || raw.size() > kMaxCustomAppPath) {
        return AppFileError::InvalidPath;
    }
    std::wstring path(raw);
    std::replace(path.begin(), path.end(), L'/', L'\\');
    if (path.starts_with(L"\\\\?\\") || path.starts_with(L"\\\\.\\") || path.starts_with(L"\\??\\")) {
        return AppFileError::DevicePath;
    }
    if (path.starts_with(L"\\\\")) {
        return AppFileError::NetworkPath;
    }
    if (!is_drive_path(path)) {
        return AppFileError::RelativePath;
    }
    // A second colon would name an alternate data stream.
    const auto rest = std::wstring_view(path).substr(2);
    if (rest.find_first_of(L"<>:\"|?*") != std::wstring_view::npos || !is_valid_utf16(rest) ||
        std::any_of(rest.begin(), rest.end(), [](wchar_t ch) { return ch < 0x20; })) {
        return AppFileError::InvalidPath;
    }

    std::wstring full(kMaxCustomAppPath + 1, L'\0');
    const DWORD length =
        GetFullPathNameW(path.c_str(), static_cast<DWORD>(full.size()), full.data(), nullptr);
    if (length == 0 || length >= full.size()) {
        return AppFileError::InvalidPath;
    }
    full.resize(length);
    if (full.starts_with(L"\\\\")) {
        return AppFileError::DevicePath; // A reserved name such as NUL
    }
    if (!is_drive_path(full) || full.back() == L'\\') {
        return AppFileError::InvalidPath;
    }
    if (full[0] >= L'a') {
        full[0] = static_cast<wchar_t>(full[0] - L'a' + L'A');
    }
    normalized = std::move(full);
    return AppFileError::None;
}

bool same_app_path(std::wstring_view left, std::wstring_view right) noexcept {
    return !left.empty() && left.size() == right.size() &&
           CompareStringOrdinal(left.data(), static_cast<int>(left.size()), right.data(),
                                static_cast<int>(right.size()), TRUE) == CSTR_EQUAL;
}

AppInspection inspect_app(std::wstring_view raw_path) {
    std::wstring path;
    if (const auto error = normalize_app_path(raw_path, path); error != AppFileError::None) {
        return AppInspection{error};
    }
    // Resolve links first: Windows reports the final path for a running process.
    OpenedFile seen;
    if (const auto error = open_app_file(path, OpenMode::Look, seen); error != AppFileError::None) {
        return AppInspection{error};
    }
    OpenedFile locked;
    if (const auto error = open_app_file(seen.final_path, OpenMode::ReadLocked, locked);
        error != AppFileError::None) {
        return AppInspection{error};
    }
    if (!same_app_path(seen.final_path, locked.final_path)) {
        return AppInspection{AppFileError::Redirected};
    }
    return read_app_file(locked, true, true, nullptr);
}

std::optional<std::vector<CustomApp>> parse_custom_apps(const std::vector<CustomAppSpec>& specs) {
    if (specs.size() > kMaxCustomApps) {
        return std::nullopt;
    }
    std::vector<CustomApp> apps;
    apps.reserve(specs.size());
    for (const auto& spec : specs) {
        CustomApp app{};
        app.is_signed = spec.is_signed;
        app.error = normalize_app_path(spec.path, app.path);
        if (app.error != AppFileError::None) {
            app.path = spec.path;
        } else if (std::any_of(apps.begin(), apps.end(), [&](const CustomApp& other) {
                       return other.error == AppFileError::None &&
                              same_app_path(other.path, app.path);
                   })) {
            app.error = AppFileError::Duplicate;
        } else if (spec.is_signed) {
            app.signer = spec.proof;
            if (!is_valid_signer(app.signer)) {
                app.error = AppFileError::InvalidSigner;
            }
        } else if (!parse_sha256(spec.proof, app.sha256)) {
            app.error = AppFileError::InvalidHash;
        }
        apps.push_back(std::move(app));
    }
    return apps;
}

bool has_valid_custom_app(const std::vector<CustomApp>& apps) noexcept {
    return std::any_of(apps.begin(), apps.end(), [](const CustomApp& app) {
        return app.error == AppFileError::None;
    });
}

bool custom_app_matches(const CustomApp& app, const AppInspection& file) noexcept {
    if (app.error != AppFileError::None || file.error != AppFileError::None ||
        !same_app_path(app.path, file.path)) {
        return false;
    }
    return app.is_signed ? file.is_signed && file.signer == app.signer
                         : file.sha256 == app.sha256;
}

CustomAppVerifier::CustomAppVerifier(std::vector<CustomApp> apps, EngineLog* log)
    : apps_(std::move(apps)), log_(log), checked_(apps_.size()), states_(apps_.size()) {
    for (std::size_t i = 0; i < apps_.size(); ++i) {
        if (apps_[i].error != AppFileError::None) {
            states_[i] = FileState{CustomAppState::Invalid, apps_[i].error};
        }
    }
}

CustomAppVerifier::~CustomAppVerifier() {
    stop();
}

bool CustomAppVerifier::start(ResultCallback on_result) {
    if (worker_.joinable() || !has_valid_custom_app(apps_)) {
        return true;
    }
    on_result_ = std::move(on_result);
    running_.store(true, std::memory_order_release);
    try {
        worker_ = std::thread(&CustomAppVerifier::worker_loop, this);
    } catch (const std::system_error&) {
        running_.store(false, std::memory_order_release);
        return false;
    }
    return true;
}

void CustomAppVerifier::stop() {
    std::deque<CustomAppRequest> dropped;
    {
        std::lock_guard lock(mutex_);
        running_.store(false, std::memory_order_release);
        dropped.swap(queue_);
    }
    wake_.notify_all();
    if (worker_.joinable()) {
        worker_.join();
    }
}

std::optional<std::size_t> CustomAppVerifier::find(std::wstring_view image_path) const {
    for (std::size_t i = 0; i < apps_.size(); ++i) {
        if (apps_[i].error == AppFileError::None && same_app_path(apps_[i].path, image_path)) {
            return i;
        }
    }
    return std::nullopt;
}

bool CustomAppVerifier::submit(CustomAppRequest&& request) {
    {
        std::lock_guard lock(mutex_);
        if (!running_.load(std::memory_order_acquire) || queue_.size() >= kMaxQueuedRequests) {
            return false;
        }
        queue_.push_back(std::move(request));
    }
    wake_.notify_one();
    return true;
}

std::vector<CustomAppStatus> CustomAppVerifier::file_states() const {
    std::vector<CustomAppStatus> result;
    result.reserve(apps_.size());
    std::lock_guard lock(mutex_);
    for (std::size_t i = 0; i < apps_.size(); ++i) {
        result.push_back(CustomAppStatus{apps_[i].path, states_[i].state, states_[i].detail});
    }
    return result;
}

void CustomAppVerifier::publish(std::size_t index, FileState state) {
    {
        std::lock_guard lock(mutex_);
        if (states_[index].state == state.state && states_[index].detail == state.detail) {
            return;
        }
        states_[index] = state;
    }
    if (log_ != nullptr) {
        // The path can contain the user name, so only the position is logged.
        log_->write("custom app index={} file_state={} detail={}", index,
                    state.state == CustomAppState::NotRunning ? "ok" : to_string(state.state),
                    to_string(state.detail));
    }
}

AppFileError CustomAppVerifier::check_file(
    std::size_t index, const std::wstring& path, bool& matches) {
    const CustomApp& app = apps_[index];
    auto& checked = checked_[index];

    OpenedFile seen;
    if (const auto error = open_app_file(path, OpenMode::Look, seen); error != AppFileError::None) {
        return error;
    }
    if (!same_app_path(seen.final_path, app.path)) {
        return AppFileError::Redirected;
    }
    if (checked && checked->identity == seen.identity) {
        matches = checked->matches;
        return AppFileError::None;
    }

    OpenedFile locked;
    if (const auto error = open_app_file(path, OpenMode::ReadLocked, locked);
        error != AppFileError::None) {
        return error;
    }
    if (!same_app_path(locked.final_path, app.path)) {
        return AppFileError::Redirected;
    }
    const AppInspection file = read_app_file(locked, !app.is_signed, app.is_signed, &running_);
    if (file.error != AppFileError::None) {
        return file.error;
    }
    matches = custom_app_matches(app, file);
    checked = CheckedFile{locked.identity, matches};
    return AppFileError::None;
}

CustomAppVerdict CustomAppVerifier::check(std::size_t index, const std::wstring& path) {
    bool matches = false;
    AppFileError error = AppFileError::ReadFailed;
    try {
        error = check_file(index, path, matches);
    } catch (const std::exception&) {
        // Out of memory: try again later.
    }
    if (!running_.load(std::memory_order_acquire)) {
        return CustomAppVerdict::Unknown; // The check may have been cut short.
    }
    switch (error) {
    case AppFileError::None:
        publish(index, FileState{
            matches ? CustomAppState::NotRunning : CustomAppState::Changed, AppFileError::None});
        return matches ? CustomAppVerdict::Match : CustomAppVerdict::Mismatch;
    case AppFileError::Redirected:
    case AppFileError::NotAFile:
    case AppFileError::NotExecutable:
    case AppFileError::AppAlias:
    case AppFileError::TooLarge:
        publish(index, FileState{CustomAppState::Changed, error});
        return CustomAppVerdict::Mismatch;
    case AppFileError::NotFound:
        publish(index, FileState{CustomAppState::Missing, AppFileError::None});
        return CustomAppVerdict::Unknown;
    case AppFileError::Busy:
        publish(index, FileState{CustomAppState::NotRunning, error});
        return CustomAppVerdict::Unknown;
    default:
        publish(index, FileState{CustomAppState::Invalid, error});
        return CustomAppVerdict::Unknown;
    }
}

void CustomAppVerifier::worker_loop() {
    std::size_t next = 0; // Next entry of the current pass over all files
    TimePoint next_pass{};
    for (;;) {
        std::optional<CustomAppRequest> request;
        {
            std::unique_lock lock(mutex_);
            const auto has_work = [this] {
                return !running_.load(std::memory_order_acquire) || !queue_.empty();
            };
            if (next == apps_.size() && !wake_.wait_until(lock, next_pass, has_work)) {
                next = 0;
            }
            if (!running_.load(std::memory_order_acquire)) {
                return;
            }
            if (!queue_.empty()) {
                request = std::move(queue_.front());
                queue_.pop_front();
            }
        }
        if (request) {
            const auto verdict = check(request->app, request->image_path);
            if (!running_.load(std::memory_order_acquire)) {
                return;
            }
            on_result_(std::move(*request), verdict);
            continue;
        }
        if (next < apps_.size()) {
            if (apps_[next].error == AppFileError::None) {
                (void)check(next, apps_[next].path);
            }
            if (++next == apps_.size()) {
                next_pass = SteadyClock::now() + kPollInterval;
            }
        }
    }
}

} // namespace discorddpi
