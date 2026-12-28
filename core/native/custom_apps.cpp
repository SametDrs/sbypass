#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <bcrypt.h>
#include <winioctl.h>

#include "sdpi/custom_apps.hpp"
#include "sdpi/engine_log.hpp"

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <mutex>
#include <system_error>
#include <thread>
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

// 0 if the volume has no change journal. Needs no access rights.
int64_t read_usn(HANDLE file) noexcept {
    READ_FILE_USN_DATA versions{2, 3};
    alignas(USN_RECORD_V3) std::array<std::byte, 1024> buffer{}; // Also holds the file name
    DWORD size = 0;
    if (!DeviceIoControl(file, FSCTL_READ_FILE_USN_DATA, &versions, sizeof(versions), buffer.data(),
                         static_cast<DWORD>(buffer.size()), &size, nullptr) ||
        size < sizeof(USN_RECORD_COMMON_HEADER)) {
        return 0;
    }
    USN_RECORD_COMMON_HEADER header{};
    std::memcpy(&header, buffer.data(), sizeof(header));
    const std::size_t offset = header.MajorVersion == 2 ? offsetof(USN_RECORD_V2, Usn)
                                                        : offsetof(USN_RECORD_V3, Usn);
    int64_t usn = 0;
    if (size >= offset + sizeof(usn)) {
        std::memcpy(&usn, buffer.data() + offset, sizeof(usn));
    }
    return usn;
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
    identity.usn = read_usn(file);
    return identity.size > kMaxCustomAppBytes ? AppFileError::TooLarge : AppFileError::None;
}

enum class OpenMode : uint8_t {
    Look, // Attributes only; never disturbs other programs
    // Shares everything, because the update of an application must not fail while its file
    // is read. read_app_file() notices changes instead.
    Read,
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
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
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

// Hashing ends early once `keep_running` is false.
AppInspection read_content(
    const OpenedFile& file,
    bool want_hash,
    const SignatureCheck* check_signature,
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
    if (check_signature != nullptr) {
        const SignatureResult signature =
            (*check_signature)(file.handle.get(), extended_path(file.final_path));
        if (signature.unavailable) {
            return fail(AppFileError::SignatureUnavailable);
        }
        if (signature.signature_valid && is_valid_signer(signature.signer_subject)) {
            result.is_signed = true;
            result.signer = signature.signer_subject;
        }
    }
    return result;
}

// File times advance in steps of up to about 16 ms. A second change within the step of
// the last one would not show in them.
bool changed_just_now(const AppFileIdentity& identity) noexcept {
    constexpr int64_t kMargin = 100 * 10'000; // 100 ms
    FILETIME time{};
    GetSystemTimePreciseAsFileTime(&time);
    const auto now = static_cast<int64_t>(
        (static_cast<uint64_t>(time.dwHighDateTime) << 32) | time.dwLowDateTime);
    const auto is_near = [now](int64_t value) {
        return value > now - kMargin && value < now + kMargin;
    };
    return is_near(identity.write_time) || is_near(identity.change_time);
}

// `file` must have been opened with Read. Busy if it changed in the meantime. Otherwise
// the result describes the file with exactly `file.identity`, which can be newer than the
// one at the time of opening.
AppInspection read_app_file(
    OpenedFile& file,
    bool want_hash,
    const SignatureCheck* check_signature,
    const std::atomic<bool>* keep_running) {
    for (int waits = 0; changed_just_now(file.identity); ++waits) {
        if (waits == 4) {
            return AppInspection{AppFileError::Busy};
        }
        Sleep(50);
        if (const auto error = read_identity(file.handle.get(), file.identity);
            error != AppFileError::None) {
            return AppInspection{error};
        }
    }
    AppInspection result = read_content(file, want_hash, check_signature, keep_running);
    AppFileIdentity after{};
    if (read_identity(file.handle.get(), after) != AppFileError::None || after != file.identity) {
        return AppInspection{AppFileError::Busy};
    }
    return result;
}

AppInspection inspect_once(const std::wstring& path, const SignatureCheck& check_signature) {
    // Resolve links first: Windows reports the final path for a running process.
    OpenedFile seen;
    if (const auto error = open_app_file(path, OpenMode::Look, seen); error != AppFileError::None) {
        return AppInspection{error};
    }
    OpenedFile file;
    if (const auto error = open_app_file(seen.final_path, OpenMode::Read, file);
        error != AppFileError::None) {
        return AppInspection{error};
    }
    if (!same_app_path(seen.final_path, file.final_path)) {
        return AppInspection{AppFileError::Redirected};
    }
    return read_app_file(file, true, &check_signature, nullptr);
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
    // The app knows no separate code for this.
    case AppFileError::SignatureUnavailable: return "read_failed";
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

AppInspection inspect_app(std::wstring_view raw_path, const SignatureCheck& check_signature) {
    std::wstring path;
    if (const auto error = normalize_app_path(raw_path, path); error != AppFileError::None) {
        return AppInspection{error};
    }
    for (int attempt = 1;; ++attempt) {
        AppInspection result = inspect_once(path, check_signature);
        const bool can_change = result.error == AppFileError::Busy ||
            result.error == AppFileError::SignatureUnavailable;
        if (!can_change || attempt == 3) {
            return result;
        }
        Sleep(250);
    }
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

struct CustomAppVerifier::Shared {
    struct CheckedFile {
        AppFileIdentity identity{};
        bool matches{false};
    };
    struct FileState {
        CustomAppState state{CustomAppState::NotRunning};
        AppFileError detail{AppFileError::Checking};
    };
    struct Retry {
        AppFileError error{AppFileError::None};
        TimePoint at{};
    };

    Shared(std::vector<CustomApp> entries, EngineLog* engine_log, SignatureCheck signature_check);

    void worker_loop();
    [[nodiscard]] CustomAppVerdict answer(CustomAppRequest& request);
    [[nodiscard]] CustomAppVerdict check(std::size_t index, const std::wstring& path);
    [[nodiscard]] AppFileError check_file(
        std::size_t index, const std::wstring& path, bool& matches);
    void publish(std::size_t index, FileState state);
    [[nodiscard]] std::optional<std::size_t> find_exact(std::wstring_view image_path) const;

    const std::vector<CustomApp> apps;
    const SignatureCheck check_signature;

    // Used only by the worker
    std::vector<std::optional<CheckedFile>> checked;
    std::vector<Retry> retries;

    std::atomic<bool> running{false};

    std::mutex mutex;
    std::condition_variable wake;
    std::deque<CustomAppRequest> queue;
    std::vector<FileState> states;
    bool stopped{false};

    // The worker uses what it does not own only while it holds this mutex and `running` is
    // true. stop() clears `running` first and then takes the mutex once. Never taken while
    // `mutex` is held.
    std::mutex outside_mutex;
    EngineLog* const log;
    ResultCallback on_result;
};

CustomAppVerifier::Shared::Shared(
    std::vector<CustomApp> entries, EngineLog* engine_log, SignatureCheck signature_check)
    : apps(std::move(entries)),
      check_signature(std::move(signature_check)),
      checked(apps.size()),
      retries(apps.size()),
      states(apps.size()),
      log(engine_log) {
    for (std::size_t i = 0; i < apps.size(); ++i) {
        if (apps[i].error != AppFileError::None) {
            states[i] = FileState{CustomAppState::Invalid, apps[i].error};
        }
    }
}

std::optional<std::size_t> CustomAppVerifier::Shared::find_exact(
    std::wstring_view image_path) const {
    for (std::size_t i = 0; i < apps.size(); ++i) {
        if (apps[i].error == AppFileError::None && same_app_path(apps[i].path, image_path)) {
            return i;
        }
    }
    return std::nullopt;
}

void CustomAppVerifier::Shared::publish(std::size_t index, FileState state) {
    {
        std::lock_guard lock(mutex);
        if (states[index].state == state.state && states[index].detail == state.detail) {
            return;
        }
        states[index] = state;
    }
    std::lock_guard outside(outside_mutex);
    if (log != nullptr && running.load(std::memory_order_acquire)) {
        // The path can contain the user name, so only the position is logged.
        log->write("custom app index={} file_state={} detail={}", index,
                   state.state == CustomAppState::NotRunning ? "ok" : to_string(state.state),
                   to_string(state.detail));
    }
}

AppFileError CustomAppVerifier::Shared::check_file(
    std::size_t index, const std::wstring& path, bool& matches) {
    const CustomApp& app = apps[index];
    auto& known = checked[index];
    auto& retry = retries[index];

    OpenedFile seen;
    if (const auto error = open_app_file(path, OpenMode::Look, seen); error != AppFileError::None) {
        return error;
    }
    if (!same_app_path(seen.final_path, app.path)) {
        return AppFileError::Redirected;
    }
    if (known && known->identity == seen.identity) {
        matches = known->matches;
        return AppFileError::None;
    }
    if (SteadyClock::now() < retry.at) {
        return retry.error;
    }

    OpenedFile opened;
    if (const auto error = open_app_file(path, OpenMode::Read, opened);
        error != AppFileError::None) {
        return error;
    }
    if (!same_app_path(opened.final_path, app.path)) {
        return AppFileError::Redirected;
    }
    const AppInspection file =
        read_app_file(opened, !app.is_signed, app.is_signed ? &check_signature : nullptr, &running);
    if (file.error != AppFileError::None) {
        if (file.error == AppFileError::Busy || file.error == AppFileError::SignatureUnavailable) {
            retry = Retry{file.error, SteadyClock::now() + kRetryDelay};
        }
        return file.error;
    }
    matches = custom_app_matches(app, file);
    known = CheckedFile{opened.identity, matches};
    return AppFileError::None;
}

CustomAppVerdict CustomAppVerifier::Shared::check(std::size_t index, const std::wstring& path) {
    bool matches = false;
    AppFileError error = AppFileError::ReadFailed;
    try {
        error = check_file(index, path, matches);
    } catch (const std::exception&) {
        // Out of memory: try again later.
    }
    if (!running.load(std::memory_order_acquire)) {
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
    case AppFileError::SignatureUnavailable:
        publish(index, FileState{CustomAppState::NotRunning, error});
        return CustomAppVerdict::Unknown;
    default:
        publish(index, FileState{CustomAppState::Invalid, error});
        return CustomAppVerdict::Unknown;
    }
}

CustomAppVerdict CustomAppVerifier::Shared::answer(CustomAppRequest& request) {
    if (request.app == kResolveCustomApp) {
        try {
            OpenedFile seen;
            // Any error is final here: nothing suggests that the process is an entry.
            if (open_app_file(request.image_path, OpenMode::Look, seen) != AppFileError::None) {
                return CustomAppVerdict::Mismatch;
            }
            const auto index = find_exact(seen.final_path);
            if (!index) {
                return CustomAppVerdict::Mismatch;
            }
            request.app = *index;
            request.image_path = std::move(seen.final_path);
        } catch (const std::exception&) {
            return CustomAppVerdict::Unknown; // Out of memory
        }
    }
    return check(request.app, request.image_path);
}

void CustomAppVerifier::Shared::worker_loop() {
    std::size_t next = 0; // Next entry of the current pass over all files
    TimePoint next_pass{};
    for (;;) {
        std::optional<CustomAppRequest> request;
        {
            std::unique_lock lock(mutex);
            const auto has_work = [this] {
                return !running.load(std::memory_order_acquire) || !queue.empty();
            };
            if (next == apps.size() && !wake.wait_until(lock, next_pass, has_work)) {
                next = 0;
            }
            if (!running.load(std::memory_order_acquire)) {
                return;
            }
            if (!queue.empty()) {
                request = std::move(queue.front());
                queue.pop_front();
            }
        }
        if (request) {
            const auto verdict = answer(*request);
            std::lock_guard outside(outside_mutex);
            if (!running.load(std::memory_order_acquire)) {
                return;
            }
            on_result(std::move(*request), verdict);
            continue;
        }
        if (next < apps.size()) {
            if (apps[next].error == AppFileError::None) {
                (void)check(next, apps[next].path);
            }
            if (++next == apps.size()) {
                next_pass = SteadyClock::now() + kPollInterval;
            }
        }
    }
}

CustomAppVerifier::CustomAppVerifier(
    std::vector<CustomApp> apps, EngineLog* log, SignatureCheck check_signature)
    : shared_(std::make_shared<Shared>(std::move(apps), log, std::move(check_signature))) {}

CustomAppVerifier::~CustomAppVerifier() {
    stop();
}

bool CustomAppVerifier::start(ResultCallback on_result) {
    if (!has_valid_custom_app(shared_->apps)) {
        return true;
    }
    {
        std::lock_guard lock(shared_->mutex);
        if (shared_->stopped) {
            return false;
        }
        if (shared_->running.load(std::memory_order_acquire)) {
            return true;
        }
        // No thread runs yet.
        shared_->on_result = std::move(on_result);
        shared_->running.store(true, std::memory_order_release);
    }
    try {
        std::thread([shared = shared_] { shared->worker_loop(); }).detach();
    } catch (const std::system_error&) {
        stop();
        return false;
    }
    return true;
}

void CustomAppVerifier::stop() {
    std::deque<CustomAppRequest> dropped;
    {
        std::lock_guard lock(shared_->mutex);
        shared_->stopped = true;
        shared_->running.store(false, std::memory_order_release);
        dropped.swap(shared_->queue);
    }
    shared_->wake.notify_all();
    // Waits for a callback or log call that has already begun; see `outside_mutex`.
    std::lock_guard outside(shared_->outside_mutex);
    shared_->on_result = nullptr;
}

const CustomApp& CustomAppVerifier::app(std::size_t index) const {
    return shared_->apps.at(index);
}

std::optional<std::size_t> CustomAppVerifier::find(std::wstring_view image_path) const {
    if (const auto index = shared_->find_exact(image_path)) {
        return index;
    }
    // Windows reports the path that was used to start the process. Short names that it
    // creates always contain this character.
    if (is_drive_path(image_path) && image_path.find(L'~') != std::wstring_view::npos &&
        has_valid_custom_app(shared_->apps)) {
        return kResolveCustomApp;
    }
    return std::nullopt;
}

bool CustomAppVerifier::submit(CustomAppRequest&& request) {
    {
        std::lock_guard lock(shared_->mutex);
        if (!shared_->running.load(std::memory_order_acquire) ||
            shared_->queue.size() >= kMaxQueuedRequests) {
            return false;
        }
        shared_->queue.push_back(std::move(request));
    }
    shared_->wake.notify_one();
    return true;
}

std::vector<CustomAppStatus> CustomAppVerifier::file_states() const {
    std::vector<CustomAppStatus> result;
    result.reserve(shared_->apps.size());
    std::lock_guard lock(shared_->mutex);
    for (std::size_t i = 0; i < shared_->apps.size(); ++i) {
        result.push_back(CustomAppStatus{
            shared_->apps[i].path, shared_->states[i].state, shared_->states[i].detail});
    }
    return result;
}

} // namespace discorddpi
