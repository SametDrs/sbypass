#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <shared_mutex>
#include <string>
#include <unordered_map>

namespace discorddpi {

struct SignatureResult {
    bool signature_valid{false};
    bool signer_matched{false};
    std::wstring signer_subject{};
    uint32_t win32_status{0};
    // The check itself failed, so nothing is known about the signature.
    bool unavailable{false};
};

// Checks the signature of an open file; `path` is informative. Without a file, the one at
// `path` is checked. Tests replace it.
using SignatureCheck = std::function<SignatureResult(void* file, const std::wstring& path)>;

class SignatureVerifier {
public:
    // Pause before a file is checked again after its check was unavailable.
    static constexpr std::chrono::seconds kUnavailableRetryDelay{2};

    // An empty `check` stands for the check by Windows.
    explicit SignatureVerifier(
        std::wstring required_signer = L"Discord Inc.", SignatureCheck check = {});

    // Verifies Authenticode signature offline (no network CRL fetch) and checks
    // whether the signer's simple display name matches `required_signer_`.
    // Results are cached by (normalized_path, file_size, last_write_time). An unavailable
    // result is only repeated for kUnavailableRetryDelay, so that a lasting error does not
    // cause a check for every event.
    [[nodiscard]] SignatureResult verify_file(const std::wstring& file_path) const;

    // Checks an already open file, without the cache and without a required signer. Both
    // the signature and the signer come from `file`, whatever `path` points to.
    [[nodiscard]] static SignatureResult verify_open_file(
        void* file,
        const std::wstring& path);

    // Whether a WinVerifyTrust status says something about the file: a valid, missing or
    // bad signature. Otherwise Windows could not check it, and a later check can succeed.
    // `last_error` is the value of GetLastError() right after the call.
    [[nodiscard]] static bool is_final_status(uint32_t status, uint32_t last_error) noexcept;

    [[nodiscard]] const std::wstring& required_signer() const noexcept {
        return required_signer_;
    }

    [[nodiscard]] std::size_t cache_size() const;
    void clear_cache();

private:
    struct CacheEntry {
        uint64_t file_size{0};
        uint64_t last_write_time{0};
        SignatureResult result{};
        std::chrono::steady_clock::time_point retry_at{}; // Only if result.unavailable
    };

    [[nodiscard]] static SignatureResult verify_file_uncached(
        const std::wstring& file_path,
        const std::wstring& required_signer,
        void* file = nullptr);

    std::wstring required_signer_;
    SignatureCheck check_;
    mutable std::shared_mutex mutex_;
    mutable std::unordered_map<std::wstring, CacheEntry> cache_;
};

} // namespace discorddpi
