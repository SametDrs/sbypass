#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <wincrypt.h>
#include <winioctl.h>
#include "windivert.h"

#include "sdpi/custom_apps.hpp"
#include "sdpi/dns_fixer.hpp"
#include "sdpi/dpi_engine.hpp"
#include "sdpi/engine_log.hpp"
#include "sdpi/flow_tracker.hpp"
#include "sdpi/ipc_server.hpp"
#include "sdpi/process_tracker.hpp"
#include "test_support.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <iostream>
#include <memory>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

using namespace discorddpi;
using namespace std::chrono_literals;
namespace fs = std::filesystem;
using Bytes = std::vector<uint8_t>;

constexpr auto kCustom = profile_bit(Profile::Custom);
constexpr auto kCustomIndex = static_cast<std::size_t>(Profile::Custom);
const std::wstring kZeroHash(64, L'0');

bool eventually(const std::function<bool()>& condition) {
    const auto deadline = SteadyClock::now() + 20s;
    while (!condition()) {
        if (SteadyClock::now() > deadline) {
            return false;
        }
        std::this_thread::sleep_for(5ms);
    }
    return true;
}

class TempDir {
public:
    TempDir() {
        static int counter = 0;
        path_ = fs::temp_directory_path() /
            (L"sbypass-test-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(++counter));
        fs::create_directories(path_);
    }
    ~TempDir() {
        std::error_code ignored;
        fs::remove_all(path_, ignored);
    }
    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;

    fs::path file(const wchar_t* name, std::string_view content) const {
        std::ofstream(path_ / name, std::ios::binary) << content;
        return path_ / name;
    }
    // A real program that nobody signed: this test program.
    fs::path program(const wchar_t* name) const {
        std::wstring self(32768, L'\0');
        self.resize(GetModuleFileNameW(nullptr, self.data(), static_cast<DWORD>(self.size())));
        fs::copy_file(self, path_ / name);
        return path_ / name;
    }
    const fs::path& path() const { return path_; }

private:
    fs::path path_;
};

// Never runs any code; it only has to exist as a process.
class SuspendedProcess {
public:
    explicit SuspendedProcess(const std::wstring& exe) {
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        CHECK(CreateProcessW(exe.c_str(), nullptr, nullptr, nullptr, FALSE,
                             CREATE_SUSPENDED | CREATE_NO_WINDOW, nullptr, nullptr, &startup, &info_));
    }
    ~SuspendedProcess() {
        if (info_.hProcess != nullptr) {
            TerminateProcess(info_.hProcess, 0);
            WaitForSingleObject(info_.hProcess, 5000);
            CloseHandle(info_.hThread);
            CloseHandle(info_.hProcess);
        }
    }
    SuspendedProcess(const SuspendedProcess&) = delete;
    SuspendedProcess& operator=(const SuspendedProcess&) = delete;

    uint32_t pid() const { return info_.dwProcessId; }

private:
    PROCESS_INFORMATION info_{};
};

std::wstring hex(const Sha256& hash) {
    std::wstring text;
    for (const auto byte : hash) {
        text += L"0123456789abcdef"[byte >> 4];
        text += L"0123456789abcdef"[byte & 15];
    }
    return text;
}

CustomAppSpec hash_entry(const AppInspection& file) {
    return {file.path, false, hex(file.sha256)};
}

ProcessTrackerConfig tracker_config(const std::vector<CustomAppSpec>& specs) {
    ProcessTrackerConfig config{};
    config.discover_all_user_profiles = false;
    config.enabled_profiles = kCustom;
    config.custom_apps = parse_custom_apps(specs).value();
    return config;
}

void test_paths() {
    const auto error_of = [](std::wstring_view raw) {
        std::wstring out;
        const auto error = normalize_app_path(raw, out);
        CHECK((error == AppFileError::None) == !out.empty());
        return error;
    };
    std::wstring out;
    CHECK(normalize_app_path(L"c:/Tools\\.\\x\\..\\Rojo.exe", out) == AppFileError::None);
    CHECK(out == L"C:\\Tools\\Rojo.exe");

    for (const auto* raw : {L"rojo.exe", L"..\\rojo.exe", L"\\Tools\\rojo.exe", L"C:rojo.exe", L"C:"}) {
        CHECK(error_of(raw) == AppFileError::RelativePath);
    }
    for (const auto* raw : {L"\\\\server\\share\\a.exe", L"//server/share/a.exe"}) {
        CHECK(error_of(raw) == AppFileError::NetworkPath);
    }
    for (const auto* raw : {L"\\\\?\\C:\\a.exe", L"\\\\.\\C:\\a.exe", L"//?/C:/a.exe", L"\\??\\C:\\a.exe",
                            L"\\\\?\\UNC\\server\\share\\a.exe", L"\\\\.\\pipe\\a"}) {
        CHECK(error_of(raw) == AppFileError::DevicePath);
    }
    for (const auto* raw : {L"", L"C:\\a.exe:stream", L"C:\\a*.exe", L"C:\\a\".exe", L"C:\\a\n.exe",
                            L"C:\\dir\\", L"C:\\a\xd800.exe"}) {
        CHECK(error_of(raw) == AppFileError::InvalidPath);
    }
    CHECK(error_of(std::wstring_view(L"C:\\a\0b.exe", 10)) == AppFileError::InvalidPath);
    const std::wstring longest = L"C:\\" + std::wstring(kMaxCustomAppPath - 3, L'a');
    CHECK(error_of(longest) == AppFileError::None);
    CHECK(error_of(longest + L"a") == AppFileError::InvalidPath);

    CHECK(same_app_path(L"C:\\MASA\u00DCST\u00DC\\A.EXE", L"c:\\masa\u00FCst\u00FC\\a.exe"));
    CHECK(!same_app_path(L"C:\\a.exe", L"C:\\b.exe"));
    CHECK(!same_app_path(L"", L""));
}

void test_parse_entries() {
    const auto apps = parse_custom_apps({
        {L"C:\\Tools\\rojo.exe", false, kZeroHash},
        {L"c:/tools/ROJO.exe", true, L"Someone"},
        {L"C:\\node.exe", true, L"OpenJS Foundation"},
        {L"\\\\server\\a.exe", true, L"Someone"},
        {L"C:\\b.exe", true, L""},
        {L"C:\\b.exe", true, L"a\nb"},
        {L"C:\\b.exe", true, std::wstring(kMaxCustomAppSigner + 1, L'a')},
        {L"C:\\b.exe", false, kZeroHash.substr(1)},
        {L"C:\\b.exe", false, kZeroHash.substr(1) + L"g"},
        // The invalid entries above do not reserve the path.
        {L"C:\\b.exe", false, std::wstring(62, L'0') + L"aF"},
    });
    CHECK(apps && apps->size() == 10);
    if (!apps || apps->size() != 10) {
        return;
    }
    const std::vector<AppFileError> expected{
        AppFileError::None, AppFileError::Duplicate, AppFileError::None, AppFileError::NetworkPath,
        AppFileError::InvalidSigner, AppFileError::InvalidSigner, AppFileError::InvalidSigner,
        AppFileError::InvalidHash, AppFileError::InvalidHash, AppFileError::None};
    for (std::size_t i = 0; i < expected.size(); ++i) {
        CHECK((*apps)[i].error == expected[i]);
    }
    CHECK((*apps)[3].path == L"\\\\server\\a.exe");
    CHECK((*apps)[9].sha256[31] == 0xaf);
    CHECK(has_valid_custom_app(*apps));
    CHECK(!has_valid_custom_app({(*apps)[1], (*apps)[3]}));

    std::vector<CustomAppSpec> many;
    for (std::size_t i = 0; i < kMaxCustomApps; ++i) {
        many.push_back({L"C:\\app" + std::to_wstring(i) + L".exe", false, kZeroHash});
    }
    CHECK(parse_custom_apps(many).has_value());
    many.push_back({L"C:\\one-more.exe", false, kZeroHash});
    CHECK(!parse_custom_apps(many));
    CHECK(parse_profiles("discord,custom") ==
          static_cast<ProfileSet>(profile_bit(Profile::Discord) | kCustom));
}

void test_match_rules() {
    CustomApp signed_app{L"C:\\node.exe", true, L"OpenJS Foundation"};
    AppInspection file{AppFileError::None, L"c:\\NODE.exe", true, L"OpenJS Foundation"};
    CHECK(custom_app_matches(signed_app, file));
    file.sha256[0] = 1; // An update by the same signer is accepted.
    CHECK(custom_app_matches(signed_app, file));
    file.signer = L"OpenJS";
    CHECK(!custom_app_matches(signed_app, file));
    file.signer = signed_app.signer;
    file.is_signed = false;
    CHECK(!custom_app_matches(signed_app, file));
    file.is_signed = true;
    file.path = L"C:\\other\\node.exe";
    CHECK(!custom_app_matches(signed_app, file));

    CustomApp hashed{L"C:\\rojo.exe"};
    AppInspection rojo{AppFileError::None, L"C:\\rojo.exe"};
    CHECK(custom_app_matches(hashed, rojo));
    rojo.sha256[31] = 1;
    CHECK(!custom_app_matches(hashed, rojo));
    CHECK(!custom_app_matches(hashed, AppInspection{AppFileError::Busy, L"C:\\rojo.exe"}));
    hashed.error = AppFileError::Duplicate;
    CHECK(!custom_app_matches(hashed, AppInspection{AppFileError::None, L"C:\\rojo.exe"}));
}

void test_inspect() {
    const TempDir dir;
    const auto path = dir.file(L"sample.exe", "MZ sample");
    const auto file = inspect_app(path.wstring());
    CHECK(file.error == AppFileError::None);
    CHECK(!file.is_signed && file.signer.empty());
    CHECK(hex(file.sha256) == L"3539755a2d5519b82829cab55517a070e15d31ecb0a98f8d58091d7e44399e54");
    const auto json = app_inspection_json(file);
    CHECK(json.starts_with("{\"ok\":true,\"path\":\""));
    CHECK(json.ends_with("sample.exe\",\"signed\":false,\"signer\":null,\"sha256\":\"3539755a2d5519b82829cab55517a070e15d31ecb0a98f8d58091d7e44399e54\"}"));
    const auto quoted = app_inspection_json({AppFileError::None, L"C:\\a.exe", true, L"A \"B\"\\C"});
    const std::string_view expected =
        R"({"ok":true,"path":"C:\\a.exe","signed":true,"signer":"A \"B\"\\C","sha256":"0000)";
    CHECK(quoted.starts_with(expected));

    const auto error_of = [](const fs::path& target) { return inspect_app(target.wstring()).error; };
    CHECK(error_of(dir.path() / L"none.exe") == AppFileError::NotFound);
    CHECK(app_inspection_json(inspect_app((dir.path() / L"none.exe").wstring())) ==
          R"({"ok":false,"error":"not_found"})");
    CHECK(error_of(dir.path()) == AppFileError::NotAFile);
    CHECK(error_of(dir.file(L"text.exe", "#!/bin/sh")) == AppFileError::NotExecutable);
    CHECK(error_of(dir.file(L"empty.exe", "")) == AppFileError::NotExecutable);
    CHECK(inspect_app(L"sample.exe").error == AppFileError::RelativePath);

    // Over the size limit, without writing that much data.
    const auto big = dir.file(L"big.exe", "MZ");
    const UniqueHandle sparse(CreateFileW(big.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                                          OPEN_EXISTING, 0, nullptr));
    DWORD returned = 0;
    LARGE_INTEGER end{};
    end.QuadPart = static_cast<LONGLONG>(kMaxCustomAppBytes) + 1;
    CHECK(DeviceIoControl(sparse.get(), FSCTL_SET_SPARSE, nullptr, 0, nullptr, 0, &returned, nullptr));
    CHECK(SetFilePointerEx(sparse.get(), end, nullptr, FILE_BEGIN) && SetEndOfFile(sparse.get()));
    CHECK(error_of(big) == AppFileError::TooLarge);

    // A writer that changes nothing does not matter, but one that denies reading does.
    UniqueHandle writer(CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    nullptr, OPEN_EXISTING, 0, nullptr));
    CHECK(error_of(path) == AppFileError::None);
    writer.reset();
    writer.reset(CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr));
    CHECK(error_of(path) == AppFileError::Busy);
}

// A junction in the path resolves to the real path, which is what a process reports.
void test_link_in_path() {
    const TempDir dir;
    fs::create_directories(dir.path() / L"v1");
    std::ofstream(dir.path() / L"v1" / L"app.exe", std::ios::binary) << "MZ sample";
    const auto link = dir.path() / L"current";
    const std::wstring command =
        L"mklink /J \"" + link.wstring() + L"\" \"" + (dir.path() / L"v1").wstring() + L"\" >nul";
    CHECK(_wsystem(command.c_str()) == 0);
    const auto file = inspect_app((link / L"app.exe").wstring());
    CHECK(file.error == AppFileError::None);
    CHECK(file.path.ends_with(L"\\v1\\app.exe"));

    // An entry with the path of the link never matches.
    auto through_link = file.path;
    through_link.replace(through_link.rfind(L"v1"), 2, L"current");
    CustomAppVerifier verifier(parse_custom_apps({{through_link, false, hex(file.sha256)}}).value());
    CHECK(verifier.start([](CustomAppRequest&&, CustomAppVerdict) {}));
    CHECK(eventually([&] { return verifier.file_states()[0].state == CustomAppState::Changed; }));
    CHECK(verifier.file_states()[0].detail == AppFileError::Redirected);
    verifier.stop();
    RemoveDirectoryW(link.c_str());
}

void test_file_states() {
    const TempDir dir;
    const auto good = inspect_app(dir.file(L"good.exe", "MZ good").wstring());
    const auto changed = inspect_app(dir.file(L"changed.exe", "MZ one").wstring());
    const auto busy = inspect_app(dir.file(L"busy.exe", "MZ busy").wstring());
    const auto signer_lost = inspect_app(dir.file(L"signer.exe", "MZ unsigned").wstring());
    dir.file(L"changed.exe", "MZ two");
    const UniqueHandle writer(CreateFileW(busy.path.c_str(), GENERIC_WRITE,
                                          0, nullptr, OPEN_EXISTING, 0, nullptr));
    CustomAppVerifier verifier(parse_custom_apps({
        hash_entry(good), hash_entry(changed), hash_entry(busy),
        {signer_lost.path, true, L"Someone"},
        {(dir.path() / L"missing.exe").wstring(), false, kZeroHash},
        {L"relative.exe", false, kZeroHash},
    }).value());
    CHECK(verifier.file_states()[0].detail == AppFileError::Checking);
    CHECK(verifier.find(good.path) == 0u);
    CHECK(!verifier.find(L"relative.exe"));
    CHECK(!verifier.submit(CustomAppRequest{})); // Not running yet

    CHECK(verifier.start([](CustomAppRequest&&, CustomAppVerdict) {}));
    CHECK(eventually([&] { return verifier.file_states()[4].state == CustomAppState::Missing; }));
    const auto states = verifier.file_states();
    CHECK(states[0].state == CustomAppState::NotRunning && states[0].detail == AppFileError::None);
    CHECK(states[1].state == CustomAppState::Changed);
    CHECK(states[2].state == CustomAppState::NotRunning && states[2].detail == AppFileError::Busy);
    CHECK(states[3].state == CustomAppState::Changed);
    CHECK(states[5].state == CustomAppState::Invalid && states[5].detail == AppFileError::RelativePath);
    CHECK(states[5].path == L"relative.exe");
    verifier.stop();
    CHECK(!verifier.submit(CustomAppRequest{}));
}

// WinDivert64.sys is the only signed file that always comes with the project.
void test_signed_file() {
    std::wstring sample(32768, L'\0');
    sample.resize(SearchPathW(nullptr, L"WinDivert64.sys", nullptr,
                              static_cast<DWORD>(sample.size()), sample.data(), nullptr));
    const auto file = inspect_app(sample);
    CHECK(file.error == AppFileError::None);
    if (!file.is_signed) {
        std::cout << "[SKIP] signed_file: this computer does not trust the sample's signature\n";
        return;
    }
    const auto state_with = [&](const std::wstring& signer) {
        CustomAppVerifier verifier(parse_custom_apps({{file.path, true, signer}}).value());
        CHECK(verifier.start([](CustomAppRequest&&, CustomAppVerdict) {}));
        CHECK(eventually([&] { return verifier.file_states()[0].detail != AppFileError::Checking; }));
        return verifier.file_states()[0].state;
    };
    CHECK(state_with(file.signer) == CustomAppState::NotRunning);
    CHECK(state_with(file.signer + L" 2") == CustomAppState::Changed);

    // The same bytes with one more change are no longer signed.
    const TempDir dir;
    fs::copy_file(file.path, dir.path() / L"tampered.exe");
    std::fstream tampered(dir.path() / L"tampered.exe", std::ios::binary | std::ios::in | std::ios::out);
    tampered.seekp(0x400);
    tampered << "changed";
    tampered.close();
    const auto broken = inspect_app((dir.path() / L"tampered.exe").wstring());
    CHECK(broken.error == AppFileError::None && !broken.is_signed && broken.signer.empty());

    // Signature and signer come from the open file, not from whatever is at the path.
    const auto other = dir.program(L"other.exe").wstring();
    const UniqueHandle opened(CreateFileW(file.path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                          OPEN_EXISTING, 0, nullptr));
    const auto by_handle = SignatureVerifier::verify_open_file(opened.get(), other);
    CHECK(by_handle.signature_valid && !by_handle.unavailable && by_handle.signer_subject == file.signer);
    CHECK(SignatureVerifier(L"").verify_file(file.path).signer_subject == file.signer);
}

SignatureResult signed_by(const wchar_t* signer) {
    return SignatureResult{true, true, signer, 0, false};
}

SignatureResult no_answer() {
    return SignatureResult{false, false, {}, static_cast<uint32_t>(TRUST_E_SYSTEM_ERROR), true};
}

CustomAppRequest request_for(const std::wstring& path) {
    CustomAppRequest request{};
    request.image_path = path;
    return request;
}

void test_signature_status() {
    const auto is_final = [](HRESULT status, HRESULT last_error) {
        return SignatureVerifier::is_final_status(
            static_cast<uint32_t>(status), static_cast<uint32_t>(last_error));
    };
    CHECK(is_final(S_OK, S_OK));
    for (const HRESULT reason : {TRUST_E_NOSIGNATURE, TRUST_E_SUBJECT_FORM_UNKNOWN, TRUST_E_PROVIDER_UNKNOWN}) {
        CHECK(is_final(TRUST_E_NOSIGNATURE, reason));
    }
    CHECK(!is_final(TRUST_E_NOSIGNATURE, HRESULT_FROM_WIN32(ERROR_NOT_ENOUGH_MEMORY)));
    CHECK(!is_final(TRUST_E_NOSIGNATURE, S_OK));
    for (const HRESULT status : {
             TRUST_E_SUBJECT_FORM_UNKNOWN, TRUST_E_BAD_DIGEST, TRUST_E_EXPLICIT_DISTRUST,
             TRUST_E_SUBJECT_NOT_TRUSTED, TRUST_E_CERT_SIGNATURE, TRUST_E_NO_SIGNER_CERT,
             CERT_E_UNTRUSTEDROOT, CERT_E_EXPIRED, CERT_E_REVOKED, CERT_E_CHAINING, CRYPT_E_BAD_ENCODE,
             CRYPT_E_ASN1_BADTAG, CRYPT_E_SECURITY_SETTINGS, NTE_BAD_SIGNATURE}) {
        CHECK(is_final(status, status));
    }
    for (const HRESULT status : {
             TRUST_E_SYSTEM_ERROR, TRUST_E_PROVIDER_UNKNOWN, TRUST_E_ACTION_UNKNOWN, CRYPT_E_FILE_ERROR,
             CRYPT_E_REVOCATION_OFFLINE, NTE_FAIL, NTE_NO_MEMORY, E_OUTOFMEMORY, E_FAIL,
             HRESULT_FROM_WIN32(RPC_S_SERVER_UNAVAILABLE), HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED)}) {
        CHECK(!is_final(status, status));
    }
}

// A check that Windows never finishes must not hold up the shutdown of the engine.
void test_stop_during_check() {
    const TempDir dir;
    const auto path = inspect_app(dir.file(L"slow.exe", "MZ slow").wstring()).path;
    std::promise<void> release;
    std::atomic<bool> blocked{false};
    std::atomic<int> answers{0};
    const auto alive = std::make_shared<int>(0);
    const std::weak_ptr<int> worker_data = alive;
    {
        EngineLog log(dir.path() / L"engine.log");
        CustomAppVerifier verifier(
            parse_custom_apps({{path, true, L"Someone"}}).value(), &log,
            [&blocked, alive, gate = release.get_future().share()](void*, const std::wstring&) {
                blocked = true;
                gate.wait();
                return signed_by(L"Someone");
            });
        CHECK(verifier.start([&](CustomAppRequest&&, CustomAppVerdict) { ++answers; }));
        CHECK(verifier.submit(request_for(path)));
        CHECK(eventually([&] { return blocked.load(); }));
        const auto begin = SteadyClock::now();
        verifier.stop();
        CHECK(SteadyClock::now() - begin < 1s);
        CHECK(!verifier.submit(request_for(path)));
        CHECK(!verifier.start([](CustomAppRequest&&, CustomAppVerdict) {}));
        CHECK(verifier.file_states()[0].detail == AppFileError::Checking);
    }
    // The verifier and the log are gone. The thread still ends properly.
    CHECK(worker_data.use_count() > 1);
    release.set_value();
    CHECK(eventually([&] { return worker_data.use_count() == 1; }));
    CHECK(answers == 0);
}

// stop() may only return after a callback that has already begun.
void test_stop_during_callback() {
    const TempDir dir;
    const auto file = inspect_app(dir.file(L"a.exe", "MZ a").wstring());
    CustomAppVerifier verifier(parse_custom_apps({hash_entry(file)}).value());
    std::atomic<int> entered{0};
    std::atomic<int> left{0};
    CHECK(verifier.start([&](CustomAppRequest&&, CustomAppVerdict) {
        ++entered;
        std::this_thread::sleep_for(200ms);
        ++left;
    }));
    CHECK(verifier.submit(request_for(file.path)));
    CHECK(verifier.submit(request_for(file.path)));
    CHECK(eventually([&] { return entered == 1; }));
    verifier.stop();
    CHECK(entered == 1 && left == 1);
}

void test_change_during_check() {
    const TempDir dir;
    const auto path = dir.file(L"app.exe", "MZ app").wstring();
    const auto append_to = [](const std::wstring& target) {
        std::ofstream out(target, std::ios::binary | std::ios::app);
        out << "x";
        CHECK(out.good()); // Writing works while the file is read.
    };
    int calls = 0;
    const auto once = inspect_app(path, [&](void*, const std::wstring&) {
        if (++calls == 1) {
            append_to(path);
        }
        return signed_by(L"Someone");
    });
    CHECK(once.error == AppFileError::None && calls == 2);
    CHECK(once.sha256 == inspect_app(path).sha256);

    calls = 0;
    CHECK(inspect_app(path, [&](void*, const std::wstring&) {
        ++calls;
        append_to(path);
        return signed_by(L"Someone");
    }).error == AppFileError::Busy);
    CHECK(calls == 3);

    // An updater moves the old file away and puts a new one in its place.
    calls = 0;
    const auto replaced = inspect_app(path, [&](void*, const std::wstring&) {
        if (++calls == 1) {
            fs::rename(path, path + L".old");
            std::ofstream(path, std::ios::binary) << "MZ new";
            CHECK(fs::remove(path + L".old"));
        }
        return signed_by(L"Someone");
    });
    CHECK(replaced.error == AppFileError::None && calls == 2);
    CHECK(replaced.sha256 == inspect_app(path).sha256 && replaced.sha256 != once.sha256);

    // The engine does not accept the signature of a file that changed, either.
    std::atomic<int> checks{0};
    std::atomic<int> unknown{0};
    std::atomic<int> matched{0};
    CustomAppVerifier verifier(
        parse_custom_apps({{replaced.path, true, L"Someone"}}).value(), nullptr,
        [&](void*, const std::wstring&) {
            if (++checks == 1) {
                append_to(path);
            }
            return signed_by(L"Someone");
        });
    CHECK(verifier.start([&](CustomAppRequest&&, CustomAppVerdict verdict) {
        ++(verdict == CustomAppVerdict::Match ? matched : unknown);
        CHECK(verdict != CustomAppVerdict::Mismatch);
        CHECK(checks > 1 || verdict == CustomAppVerdict::Unknown);
    }));
    CHECK(verifier.submit(request_for(replaced.path)));
    CHECK(eventually([&] { return unknown == 1; }));
    CHECK(verifier.file_states()[0].state == CustomAppState::NotRunning);
    CHECK(verifier.file_states()[0].detail == AppFileError::Busy);
    CHECK(eventually([&] {
        (void)verifier.submit(request_for(replaced.path));
        std::this_thread::sleep_for(20ms);
        return matched > 0;
    }));
    CHECK(checks == 2);
    verifier.stop();
}

void test_signature_retry() {
    const TempDir dir;
    const auto path = inspect_app(dir.file(L"app.exe", "MZ app").wstring()).path;
    int calls = 0;
    CHECK(inspect_app(path, [&](void*, const std::wstring&) {
        return ++calls == 1 ? no_answer() : signed_by(L"Someone");
    }).signer == L"Someone");
    CHECK(inspect_app(path, [](void*, const std::wstring&) { return no_answer(); }).error ==
          AppFileError::SignatureUnavailable);

    std::atomic<int> checks{0};
    std::atomic<int> matched{0};
    std::atomic<int> refused{0};
    CustomAppVerifier verifier(
        parse_custom_apps({{path, true, L"Someone"}}).value(), nullptr,
        [&](void*, const std::wstring&) {
            return ++checks == 1 ? no_answer() : signed_by(L"Someone");
        });
    const auto begin = SteadyClock::now();
    CHECK(verifier.start([&](CustomAppRequest&&, CustomAppVerdict verdict) {
        matched += verdict == CustomAppVerdict::Match;
        refused += verdict == CustomAppVerdict::Mismatch;
    }));
    CHECK(eventually([&] {
        return verifier.file_states()[0].detail == AppFileError::SignatureUnavailable;
    }));
    CHECK(verifier.file_states()[0].state == CustomAppState::NotRunning);
    // Asking again and again does not repeat the check before the pause is over.
    CHECK(eventually([&] {
        (void)verifier.submit(request_for(path));
        std::this_thread::sleep_for(20ms);
        return matched > 0;
    }));
    CHECK(SteadyClock::now() - begin >= CustomAppVerifier::kRetryDelay);
    CHECK(checks == 2 && refused == 0);
    verifier.stop();

    // A bad signature is an answer, so it is checked only once.
    checks = 0;
    CustomAppVerifier bad(
        parse_custom_apps({{path, true, L"Someone"}}).value(), nullptr,
        [&](void*, const std::wstring&) {
            ++checks;
            return SignatureResult{false, false, {}, static_cast<uint32_t>(TRUST_E_BAD_DIGEST), false};
        });
    refused = 0;
    CHECK(bad.start([&](CustomAppRequest&&, CustomAppVerdict verdict) {
        refused += verdict == CustomAppVerdict::Mismatch;
    }));
    CHECK(bad.submit(request_for(path)) && bad.submit(request_for(path)));
    CHECK(eventually([&] { return refused == 2; }));
    CHECK(checks == 1 && bad.file_states()[0].state == CustomAppState::Changed);
}

// At logon the trust service may not be ready when Discord starts.
void test_trust_outage_for_built_in_profile() {
    const TempDir dir;
    const auto path = inspect_app(dir.program(L"Discord.exe").wstring()).path;
    enum class Answer { None, Bad, Good };
    std::atomic<Answer> answer{Answer::None};
    std::atomic<int> checks{0};
    ProcessTrackerConfig config{};
    config.discover_all_user_profiles = false;
    config.install_roots = {fs::path(path).parent_path().wstring()};
    config.check_signature = [&](void*, const std::wstring&) {
        ++checks;
        switch (answer.load()) {
        case Answer::Good: return signed_by(L"Discord Inc.");
        case Answer::Bad:
            return SignatureResult{false, false, L"Discord Inc.", static_cast<uint32_t>(TRUST_E_BAD_DIGEST), false};
        case Answer::None: break;
        }
        auto result = no_answer();
        result.signer_subject = L"Discord Inc.";
        return result;
    };
    const SuspendedProcess process(path);
    {
        ProcessTracker tracker(config);
        // A lasting error: never a match, and one check per pause however many events come.
        const auto begin = SteadyClock::now();
        int events = 0;
        while (checks < 2 && SteadyClock::now() - begin < 20s) {
            CHECK(!tracker.is_discord_pid(process.pid()));
            ++events;
            std::this_thread::sleep_for(5ms);
        }
        CHECK(checks == 2 && events > 20);
        CHECK(SteadyClock::now() - begin >= SignatureVerifier::kUnavailableRetryDelay);
        // The service works again: the same process becomes a target.
        answer = Answer::Good;
        CHECK(eventually([&] { return tracker.is_discord_pid(process.pid()); }));
        CHECK(checks == 3);
        CHECK(tracker.classify_pid(process.pid())->profile == Profile::Discord);
    }
    // A bad signature is an answer: the process stays refused and is not checked again.
    answer = Answer::Bad;
    checks = 0;
    ProcessTracker tracker(config);
    CHECK(!tracker.is_discord_pid(process.pid()));
    answer = Answer::Good;
    std::this_thread::sleep_for(SignatureVerifier::kUnavailableRetryDelay + 100ms);
    CHECK(!tracker.is_discord_pid(process.pid()));
    CHECK(checks == 1);
}

// A program can set all file times back, but not the change journal.
void test_times_set_back() {
    const TempDir dir;
    const auto file = inspect_app(dir.file(L"app.exe", "MZ one").wstring());
    const UniqueHandle writer(CreateFileW(file.path.c_str(), GENERIC_READ | GENERIC_WRITE,
                                          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                          OPEN_EXISTING, 0, nullptr));
    READ_FILE_USN_DATA versions{2, 3};
    alignas(8) std::array<uint8_t, 1024> record{};
    DWORD size = 0;
    if (!DeviceIoControl(writer.get(), FSCTL_READ_FILE_USN_DATA, &versions, sizeof(versions), record.data(),
                         static_cast<DWORD>(record.size()), &size, nullptr) ||
        reinterpret_cast<const USN_RECORD_V2*>(record.data())->Usn == 0) {
        std::cout << "[SKIP] custom_app_times_set_back: the volume has no change journal\n";
        return;
    }
    CustomAppVerifier verifier(parse_custom_apps({hash_entry(file)}).value());
    std::atomic<int> matched{0};
    std::atomic<int> refused{0};
    CHECK(verifier.start([&](CustomAppRequest&&, CustomAppVerdict verdict) {
        matched += verdict == CustomAppVerdict::Match;
        refused += verdict == CustomAppVerdict::Mismatch;
    }));
    CHECK(verifier.submit(request_for(file.path)));
    CHECK(eventually([&] { return matched == 1; }));

    FILE_BASIC_INFO before{};
    FILE_BASIC_INFO after{};
    DWORD written = 0;
    CHECK(GetFileInformationByHandleEx(writer.get(), FileBasicInfo, &before, sizeof(before)));
    CHECK(WriteFile(writer.get(), "MZ two", 6, &written, nullptr) && written == 6);
    CHECK(SetFileInformationByHandle(writer.get(), FileBasicInfo, &before, sizeof(before)));
    CHECK(GetFileInformationByHandleEx(writer.get(), FileBasicInfo, &after, sizeof(after)));
    CHECK(before.ChangeTime.QuadPart == after.ChangeTime.QuadPart &&
          before.LastWriteTime.QuadPart == after.LastWriteTime.QuadPart);
    CHECK(verifier.submit(request_for(file.path)));
    CHECK(eventually([&] { return matched + refused == 2; }));
    CHECK(refused == 1);
}

FlowKey flow_key(uint8_t protocol, uint16_t local_port) {
    return FlowKey{IpAddress128::from_ipv4_host(0xc0000201), IpAddress128::from_ipv4_host(0xc6336401),
                   local_port, 443, protocol};
}
constexpr auto kTcp = static_cast<uint8_t>(Protocol::Tcp);
constexpr auto kUdp = static_cast<uint8_t>(Protocol::Udp);

void test_running_process() {
    const TempDir dir;
    const auto file = inspect_app(dir.program(L"bot.exe").wstring());
    CHECK(file.error == AppFileError::None && !file.is_signed);
    ProcessTracker tracker(tracker_config({hash_entry(file)}));
    FlowTracker flows(tracker);

    auto first = std::make_unique<SuspendedProcess>(file.path);
    // Not a target, and not remembered as one, before the check runs.
    CHECK(!tracker.resolve_pid(first->pid()).identity && !tracker.resolve_pid(first->pid()).pending);

    // Hold the worker in its first answer so that the second process stays pending.
    std::promise<void> release;
    std::atomic<int> answers{0};
    CHECK(tracker.start_custom_apps(
        [&, gate = release.get_future().share()](uint32_t pid, uint64_t created, std::optional<Profile> profile) {
            if (answers.fetch_add(1) == 0) {
                gate.wait();
            }
            flows.on_process_resolved(pid, created, profile);
        }));
    CHECK(tracker.resolve_pid(first->pid()).pending);
    CHECK(eventually([&] { return answers == 1; }));
    CHECK(tracker.is_discord_pid(first->pid())); // A target for the isolation counters
    CHECK(tracker.classify_pid(first->pid())->profile == Profile::Custom);

    {
        const SuspendedProcess second(file.path);
        const auto tcp = flow_key(kTcp, 50001);
        const auto udp = flow_key(kUdp, 50002);
        flows.on_socket_connect_or_accept(tcp, second.pid(), 1);
        flows.on_socket_connect_or_accept(udp, second.pid(), 2);
        CHECK(tracker.resolve_pid(second.pid()).pending);
        // TCP waits for the answer; UDP passes at once, because it is never changed.
        CHECK(flows.classify_and_account_packet(tcp, true, 100) == FlowClassification::Unknown);
        CHECK(flows.classify_and_account_packet(udp, true, 100) == FlowClassification::NonDiscord);
        // An event caused by the engine's own injection does not take the flow over.
        flows.on_flow_established(tcp, GetCurrentProcessId(), 1);
        CHECK(flows.classify_and_account_packet(tcp, true, 100) == FlowClassification::Unknown);

        release.set_value();
        CHECK(eventually([&] {
            return flows.classify_and_account_packet(tcp, true, 100) == FlowClassification::Discord;
        }));
        CHECK(flows.flow_profile(tcp) == Profile::Custom && flows.flow_profile(udp) == Profile::Custom);

        flows.record_modified(tcp, Profile::Custom);
        flows.record_modified(tcp, Profile::Custom);
        EngineStatsSnapshot stats{};
        flows.populate_stats(stats);
        CHECK(stats.profiles[kCustomIndex].processes == 2);
        CHECK(stats.profiles[kCustomIndex].tcp_flows == 1 && stats.profiles[kCustomIndex].udp_flows == 1);
        CHECK(stats.profiles[kCustomIndex].modified_connections == 1);
        CHECK(stats.profiles[0].processes == 0 && stats.profiles[0].modified_connections == 0);
        CHECK(stats.active_discord_processes == 0 && stats.active_discord_flows == 2);
        CHECK(tracker.custom_app_statuses()[0].state == CustomAppState::Active);
    }
    first.reset();
    tracker.reap_exited();
    CHECK(tracker.custom_app_statuses()[0].state == CustomAppState::NotRunning);

    // The file changes: a new process no longer matches, and the entry says so.
    std::ofstream(file.path, std::ios::binary | std::ios::app) << "x";
    const SuspendedProcess third(file.path);
    CHECK(tracker.resolve_pid(third.pid()).pending);
    CHECK(eventually([&] { return !tracker.resolve_pid(third.pid()).pending; }));
    CHECK(!tracker.is_discord_pid(third.pid()));
    CHECK(tracker.custom_app_statuses()[0].state == CustomAppState::Changed);
    const auto refused = flow_key(kTcp, 50003);
    flows.on_socket_connect_or_accept(refused, third.pid(), 3);
    CHECK(flows.classify_and_account_packet(refused, true, 100) == FlowClassification::NonDiscord);
    tracker.stop_custom_apps();
}

void test_ui_and_stop() {
    const TempDir dir;
    const auto file = inspect_app(dir.program(L"ui.exe").wstring());
    const SuspendedProcess process(file.path);
    ProcessTracker tracker(tracker_config({hash_entry(file)}));
    tracker.set_ui_pid(process.pid());
    CHECK(tracker.start_custom_apps({}));
    CHECK(!tracker.resolve_pid(process.pid()).pending);
    CHECK(!tracker.is_discord_pid(process.pid()));

    const SuspendedProcess other(file.path);
    CHECK(tracker.resolve_pid(other.pid()).pending || tracker.is_discord_pid(other.pid()));
    tracker.stop_custom_apps();
    CHECK(!tracker.resolve_pid(other.pid()).pending);
}

// Windows reports the path that was used to start the process.
void test_short_path() {
    const TempDir dir;
    const auto file = inspect_app(dir.program(L"long program name.exe").wstring());
    const auto other = dir.program(L"another program name.exe");
    const auto short_path = [](const std::wstring& path) {
        std::wstring result(32768, L'\0');
        result.resize(GetShortPathNameW(path.c_str(), result.data(), static_cast<DWORD>(result.size())));
        return result;
    };
    const auto short_name = short_path(file.path);
    if (short_name.find(L'~') == std::wstring::npos) {
        std::cout << "[SKIP] custom_app_short_path: the volume creates no short names\n";
        return;
    }
    ProcessTracker tracker(tracker_config({hash_entry(file)}));
    CHECK(tracker.start_custom_apps({}));
    const SuspendedProcess process(short_name);
    const SuspendedProcess unrelated(short_path(other.wstring()));
    CHECK(tracker.resolve_pid(process.pid()).pending);
    CHECK(eventually([&] { return !tracker.resolve_pid(process.pid()).pending; }));
    const auto identity = tracker.classify_pid(process.pid());
    CHECK(identity && identity->profile == Profile::Custom && identity->exe_path == file.path);
    CHECK(tracker.custom_app_statuses()[0].state == CustomAppState::Active);
    CHECK(eventually([&] { return !tracker.resolve_pid(unrelated.pid()).pending; }));
    CHECK(!tracker.is_discord_pid(unrelated.pid()));
    CHECK(!tracker.resolve_pid(unrelated.pid()).pending); // Remembered as no target
    tracker.stop_custom_apps();
}

void put_u16(Bytes& out, std::size_t value) {
    out.push_back(static_cast<uint8_t>(value >> 8));
    out.push_back(static_cast<uint8_t>(value));
}

void append(Bytes& out, std::string_view text) {
    out.insert(out.end(), text.begin(), text.end());
}

// IPv4 packet with a ClientHello. `padding` bytes of another extension precede the SNI.
Bytes hello_packet(std::string_view host, std::size_t padding = 0) {
    Bytes extensions;
    if (padding != 0) {
        put_u16(extensions, 21);
        put_u16(extensions, padding);
        extensions.resize(extensions.size() + padding);
    }
    if (!host.empty()) {
        put_u16(extensions, 0);
        put_u16(extensions, host.size() + 5);
        put_u16(extensions, host.size() + 3);
        extensions.push_back(0);
        put_u16(extensions, host.size());
        append(extensions, host);
    }
    Bytes body{3, 3};
    body.resize(35);
    body.insert(body.end(), {0, 2, 0x13, 0x01, 1, 0});
    put_u16(body, extensions.size());
    body.insert(body.end(), extensions.begin(), extensions.end());
    Bytes out{0x45, 0};
    put_u16(out, 40 + 9 + body.size());
    out.insert(out.end(), {0, 0, 0x40, 0, 64, 6, 0, 0, 192, 0, 2, 1, 198, 51, 100, 1, 0xc3, 0x51, 1, 0xbb,
                           0, 0, 0, 1, 0, 0, 0, 1, 0x50, 0x18, 1, 0, 0, 0, 0, 0, 0x16, 3, 1});
    put_u16(out, body.size() + 4);
    out.insert(out.end(), {1, 0});
    put_u16(out, body.size());
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

DpiDecision decide(const Bytes& packet, Profile profile, uint8_t protocol = kTcp, DpiEngineConfig config = {}) {
    return DpiEngine(std::move(config)).process_discord_outbound_packet(
        packet.data(), static_cast<uint32_t>(packet.size()), protocol, 443, profile);
}

void test_sni_gate() {
    for (const auto host : {"discord.com", "Gateway.Discord.gg", "www.roblox.com", "tr.rbxcdn.com"}) {
        const auto decision = decide(hello_packet(host), Profile::Custom);
        CHECK(decision.action == DpiAction::ReplaceWithSegments && decision.segments.size() == 3);
        CHECK(sni_for_log(Profile::Custom, host) == host);
    }
    for (const auto mode : {TcpSplitMode::RecordAndSni, TcpSplitMode::SniMiddle, TcpSplitMode::FirstByte}) {
        DpiEngineConfig config{};
        config.tcp.split_mode = mode;
        config.tcp.fake_mode = FakeMode::Ttl;
        for (const auto host : {"example.com", "notdiscord.com", "discord.com.example.org", ""}) {
            const auto decision = decide(hello_packet(host), Profile::Custom, kTcp, config);
            CHECK(decision.action == DpiAction::PassthroughUnchanged);
            CHECK(decision.segments.empty() && decision.fake_packet.empty());
            CHECK(!decision.detected_tls_client_hello);
        }
        // The other profiles are not limited by the name.
        CHECK(decide(hello_packet("example.com"), Profile::Browser, kTcp, config).action ==
              DpiAction::ReplaceWithSegments);
    }
    CHECK(sni_for_log(Profile::Custom, "example.com") == "<hidden>");

    // The name lies in a later segment: unchanged, but reported.
    auto cut = hello_packet("discord.com", 1000);
    cut.resize(600);
    cut[2] = 600 >> 8;
    cut[3] = 600 & 0xff;
    const auto missing = decide(cut, Profile::Custom);
    CHECK(missing.action == DpiAction::PassthroughUnchanged && missing.segments.empty());
    CHECK(missing.detected_tls_client_hello && missing.sni_beyond_segment);

    // Such a ClientHello can be for any site, so the totals leave this profile out.
    CHECK(!profile_counts_tls_hellos(Profile::Custom));
    for (const auto profile : {Profile::Discord, Profile::Roblox, Profile::Browser}) {
        CHECK(profile_counts_tls_hellos(profile));
    }

    CHECK(!profile_drops_quic(Profile::Custom));
    CHECK(decide(Bytes(60), Profile::Custom, kUdp).action == DpiAction::PassthroughUnchanged);
    CHECK(decide(Bytes(60), Profile::Discord, kUdp).action == DpiAction::DropPacket);
}

// AAAA queries are answered without a resolver, so no network is needed.
Bytes aaaa_query(std::string_view host) {
    Bytes dns{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0};
    while (!host.empty()) {
        const auto dot = host.find('.');
        const auto label = host.substr(0, dot);
        dns.push_back(static_cast<uint8_t>(label.size()));
        append(dns, label);
        host.remove_prefix(dot == std::string_view::npos ? host.size() : dot + 1);
    }
    dns.insert(dns.end(), {0, 0, 28, 0, 1});
    Bytes out{0x45, 0};
    put_u16(out, 28 + dns.size());
    out.insert(out.end(), {0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 53, 0xc3, 0x50, 0, 53});
    put_u16(out, 8 + dns.size());
    put_u16(out, 0);
    out.insert(out.end(), dns.begin(), dns.end());
    return out;
}

void test_dns_by_profile() {
    EngineLog log({});
    DnsFixer fixer(true, log, kCustom);
    int sent = 0;
    fixer.start([&](const uint8_t*, uint32_t, const void*) { return ++sent > 0; });
    WINDIVERT_ADDRESS address{};
    address.Outbound = 1;
    const auto handled = [&](std::string_view host) {
        const auto packet = aaaa_query(host);
        return fixer.try_handle(packet.data(), static_cast<uint32_t>(packet.size()), &address);
    };
    CHECK(handled("discord.com"));
    CHECK(handled("www.roblox.com"));
    CHECK(handled("tr.rbxcdn.com"));
    CHECK(!handled("example.com"));
    fixer.stop();
    EngineStatsSnapshot stats{};
    fixer.populate_stats(stats);
    CHECK(sent == 3 && stats.dns_queries_fixed == 3);
    CHECK(stats.profiles[0].dns_fixes == 1 && stats.profiles[1].dns_fixes == 2);
    CHECK(stats.profiles[2].dns_fixes == 0 && stats.profiles[3].dns_fixes == 0);
}

void test_status_json() {
    IpcStatusPayload payload{};
    payload.stats.profiles[0] = {1, 2, 3, 4, 5};
    payload.stats.profiles[kCustomIndex] = {6, 7, 8, 9, 0};
    payload.custom_apps = {
        {L"C:\\a.exe", CustomAppState::Active, AppFileError::None},
        {L"b.exe", CustomAppState::Invalid, AppFileError::RelativePath},
    };
    IpcServer server{{}, [&] { return payload; }, {}, {}};
    bool shutdown = false;
    const auto reply = server.handle_json_line(R"({"cmd":"get_status"})", shutdown);
    CHECK(reply.find("\"active_discord_processes\":0") != std::string::npos);
    const std::string_view expected =
        R"("flows":[],"profiles":{)"
        R"("discord":{"processes":1,"tcp_flows":2,"udp_flows":3,"modified_connections":4,"dns_fixes":5},)"
        R"("roblox":{"processes":0,"tcp_flows":0,"udp_flows":0,"modified_connections":0,"dns_fixes":0},)"
        R"("browsers":{"processes":0,"tcp_flows":0,"udp_flows":0,"modified_connections":0},)"
        R"("custom":{"processes":6,"tcp_flows":7,"udp_flows":8,"modified_connections":9}},)"
        R"("custom_apps":[{"path":"C:\\a.exe","state":"active","detail":null},)"
        R"({"path":"b.exe","state":"invalid","detail":"relative_path"}]})";
    CHECK(reply.ends_with(expected));
}

struct Registrar {
    Registrar() {
        sbypass_test::register_test("custom_app_paths", &test_paths);
        sbypass_test::register_test("custom_app_entries", &test_parse_entries);
        sbypass_test::register_test("custom_app_match_rules", &test_match_rules);
        sbypass_test::register_test("custom_app_inspect", &test_inspect);
        sbypass_test::register_test("custom_app_link_in_path", &test_link_in_path);
        sbypass_test::register_test("custom_app_file_states", &test_file_states);
        sbypass_test::register_test("custom_app_signed_file", &test_signed_file);
        sbypass_test::register_test("custom_app_signature_status", &test_signature_status);
        sbypass_test::register_test("custom_app_stop_during_check", &test_stop_during_check);
        sbypass_test::register_test("custom_app_stop_during_callback", &test_stop_during_callback);
        sbypass_test::register_test("custom_app_change_during_check", &test_change_during_check);
        sbypass_test::register_test("custom_app_signature_retry", &test_signature_retry);
        sbypass_test::register_test("trust_outage_for_built_in_profile",
                                    &test_trust_outage_for_built_in_profile);
        sbypass_test::register_test("custom_app_times_set_back", &test_times_set_back);
        sbypass_test::register_test("custom_app_short_path", &test_short_path);
        sbypass_test::register_test("custom_app_running_process", &test_running_process);
        sbypass_test::register_test("custom_app_ui_and_stop", &test_ui_and_stop);
        sbypass_test::register_test("custom_app_sni_gate", &test_sni_gate);
        sbypass_test::register_test("custom_app_dns_by_profile", &test_dns_by_profile);
        sbypass_test::register_test("custom_app_status_json", &test_status_json);
    }
};

const Registrar kRegistrar;

} // namespace
