#pragma once

#include "sdpi/types.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace discorddpi {

class EngineLog;

// Applications added by the user. An entry names one file by its full path and by
// either its Authenticode signer or, if it is not signed, the SHA-256 of its content.
// The inspect mode, which creates entries, and the engine, which checks them, read a
// file with the same functions.

constexpr std::size_t kMaxCustomApps = 16;
constexpr std::size_t kMaxCustomAppPath = 1024;
constexpr std::size_t kMaxCustomAppSigner = 256;
constexpr uint64_t kMaxCustomAppBytes = 512ull * 1024 * 1024;

using Sha256 = std::array<uint8_t, 32>;

enum class AppFileError : uint8_t {
    None,
    // The entry itself
    RelativePath,
    NetworkPath,
    DevicePath,
    InvalidPath,
    InvalidSigner,
    InvalidHash,
    Duplicate,
    // The file
    NotFound,
    AccessDenied,
    Busy, // Open for writing in another process
    NotAFile,
    NotExecutable,
    AppAlias,  // Microsoft Store alias without a file behind it
    CloudOnly, // Content not on this computer
    TooLarge,
    Redirected, // The path now goes through a link
    UnsupportedVolume,
    ReadFailed,
    // No error: the first check has not finished
    Checking,
};

[[nodiscard]] const char* to_string(AppFileError error) noexcept;

// Checks and normalizes a path without touching the disk. Only local "X:\..." paths
// pass. Relative parts and slashes are resolved; the case is kept.
[[nodiscard]] AppFileError normalize_app_path(std::wstring_view raw, std::wstring& normalized);

// Compares like NTFS does: ordinal, ignoring case, independent of the locale.
[[nodiscard]] bool same_app_path(std::wstring_view left, std::wstring_view right) noexcept;

struct AppInspection {
    AppFileError error{AppFileError::None};
    std::wstring path{}; // Final path with links resolved, as Windows reports it for a process
    bool is_signed{false};
    std::wstring signer{};
    Sha256 sha256{};
};

// Reads one file completely. Does not use WinDivert.
[[nodiscard]] AppInspection inspect_app(std::wstring_view raw_path);

struct CustomAppSpec {
    std::wstring path{};
    bool is_signed{false};
    std::wstring proof{}; // Signer subject, or SHA-256 as 64 hex digits
};

struct CustomApp {
    std::wstring path{};
    bool is_signed{false};
    std::wstring signer{};
    Sha256 sha256{};
    AppFileError error{AppFileError::None}; // Set: the entry is invalid and never matches
};

// Keeps the order. A bad entry stays in the list with an error and does not affect the
// others. Empty only if there are more than kMaxCustomApps entries.
[[nodiscard]] std::optional<std::vector<CustomApp>> parse_custom_apps(
    const std::vector<CustomAppSpec>& specs);

[[nodiscard]] bool has_valid_custom_app(const std::vector<CustomApp>& apps) noexcept;

// The file must have exactly the approved signer or content.
[[nodiscard]] bool custom_app_matches(const CustomApp& app, const AppInspection& file) noexcept;

enum class CustomAppState : uint8_t { Active, NotRunning, Changed, Missing, Invalid };

[[nodiscard]] const char* to_string(CustomAppState state) noexcept;

struct CustomAppStatus {
    std::wstring path{};
    CustomAppState state{CustomAppState::NotRunning};
    AppFileError detail{AppFileError::None}; // Reason of the state, if there is one
};

struct HandleCloser {
    void operator()(void* handle) const noexcept;
};
using UniqueHandle = std::unique_ptr<void, HandleCloser>;

enum class CustomAppVerdict : uint8_t {
    Match,
    Mismatch,
    Unknown, // The file could not be checked now; try again later
};

// A process whose image path is that of an entry. The open handle keeps Windows from
// reusing the PID until the request is answered.
struct CustomAppRequest {
    uint32_t pid{0};
    uint64_t creation_time_100ns{0};
    std::size_t app{0};
    std::wstring image_path{};
    UniqueHandle process{};
};

// The change time also moves when a program resets the write time after a change.
struct AppFileIdentity {
    uint64_t volume{0};
    std::array<uint8_t, 16> file_id{};
    uint64_t size{0};
    int64_t write_time{0};
    int64_t change_time{0};

    bool operator==(const AppFileIdentity&) const noexcept = default;
};

// Checks the files of the entries on its own thread, because hashing and signature
// checks can take seconds. A result is reused while the file keeps its identity.
class CustomAppVerifier {
public:
    // Runs on the worker thread without any lock held.
    using ResultCallback = std::function<void(CustomAppRequest&&, CustomAppVerdict)>;

    static constexpr std::size_t kMaxQueuedRequests = 256;
    static constexpr std::chrono::seconds kPollInterval{5};

    explicit CustomAppVerifier(std::vector<CustomApp> apps, EngineLog* log = nullptr);
    ~CustomAppVerifier();

    CustomAppVerifier(const CustomAppVerifier&) = delete;
    CustomAppVerifier& operator=(const CustomAppVerifier&) = delete;

    // False if the thread cannot be created. Does nothing if it runs or there is no
    // valid entry.
    [[nodiscard]] bool start(ResultCallback on_result);
    // Drops the queued requests. No callback runs after this returns.
    void stop();

    [[nodiscard]] const CustomApp& app(std::size_t index) const { return apps_.at(index); }

    // Valid entry with this path. Never touches the disk.
    [[nodiscard]] std::optional<std::size_t> find(std::wstring_view image_path) const;

    // Never blocks on file access. False if the worker does not run or its queue is full.
    [[nodiscard]] bool submit(CustomAppRequest&& request);

    // State of each file in entry order. A valid file is reported as NotRunning.
    [[nodiscard]] std::vector<CustomAppStatus> file_states() const;

private:
    struct CheckedFile {
        AppFileIdentity identity{};
        bool matches{false};
    };
    struct FileState {
        CustomAppState state{CustomAppState::NotRunning};
        AppFileError detail{AppFileError::Checking};
    };

    void worker_loop();
    [[nodiscard]] CustomAppVerdict check(std::size_t index, const std::wstring& path);
    [[nodiscard]] AppFileError check_file(
        std::size_t index, const std::wstring& path, bool& matches);
    void publish(std::size_t index, FileState state);

    const std::vector<CustomApp> apps_;
    EngineLog* const log_;
    ResultCallback on_result_;
    std::vector<std::optional<CheckedFile>> checked_; // Used only by the worker

    mutable std::mutex mutex_;
    std::condition_variable wake_;
    std::deque<CustomAppRequest> queue_;
    std::vector<FileState> states_;
    std::atomic<bool> running_{false};
    std::thread worker_;
};

} // namespace discorddpi
