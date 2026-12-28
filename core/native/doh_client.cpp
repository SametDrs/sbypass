#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <winhttp.h>

#include "sdpi/doh_client.hpp"

#include "sdpi/engine_log.hpp"

#include <algorithm>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace discorddpi {
namespace {

using InternetHandle = std::unique_ptr<void, decltype(&WinHttpCloseHandle)>;

constexpr auto kCancelPoll = std::chrono::milliseconds(50);

// The state of one request. WinHTTP may use the buffers until it reports that the request
// handle is closed, which can be after a cancelled lookup returned. So the callback owns a
// reference of its own and gives it up only then.
struct Exchange {
    dns_wire::AddressQuery query;
    std::vector<uint8_t> body = std::vector<uint8_t>(kMaxDohBody + 1);

    std::mutex mutex;
    std::condition_variable ready;
    bool done{false};
    DWORD error{ERROR_SUCCESS};
    DWORD bytes{0};

    void begin() {
        std::lock_guard lock(mutex);
        done = false;
        error = ERROR_SUCCESS;
        bytes = 0;
    }

    void complete(DWORD result, DWORD count) {
        {
            std::lock_guard lock(mutex);
            done = true;
            error = result;
            bytes = count;
        }
        ready.notify_all();
    }
};

void CALLBACK on_status(HINTERNET, DWORD_PTR context, DWORD status, LPVOID info, DWORD size) noexcept {
    auto* exchange = reinterpret_cast<std::shared_ptr<Exchange>*>(context);
    if (!exchange) {
        return; // The session or a connection.
    }
    switch (status) {
    case WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE:
    case WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE:
        (*exchange)->complete(ERROR_SUCCESS, 0);
        break;
    case WINHTTP_CALLBACK_STATUS_READ_COMPLETE:
        (*exchange)->complete(ERROR_SUCCESS, size);
        break;
    case WINHTTP_CALLBACK_STATUS_REQUEST_ERROR:
        (*exchange)->complete(static_cast<const WINHTTP_ASYNC_RESULT*>(info)->dwError, 0);
        break;
    case WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING: // Always the last one.
        delete exchange;
        break;
    default:
        break;
    }
}

} // namespace

bool has_dns_content_type(void* request, unsigned long& error) noexcept {
    wchar_t buffer[128]{};
    DWORD size = sizeof(buffer);
    if (!WinHttpQueryHeaders(request, WINHTTP_QUERY_CONTENT_TYPE, WINHTTP_HEADER_NAME_BY_INDEX,
                            buffer, &size, WINHTTP_NO_HEADER_INDEX)) {
        error = GetLastError();
        return false;
    }
    std::wstring_view type(buffer, std::find(std::begin(buffer), std::end(buffer), L'\0'));
    type = type.substr(0, type.find(L';'));
    const auto first = type.find_first_not_of(L" \t");
    if (first == std::wstring_view::npos) {
        return false;
    }
    type = type.substr(first, type.find_last_not_of(L" \t") - first + 1);
    constexpr std::wstring_view expected = L"application/dns-message";
    return type.size() == expected.size() &&
           CompareStringOrdinal(type.data(), static_cast<int>(type.size()), expected.data(),
                                static_cast<int>(expected.size()), TRUE) == CSTR_EQUAL;
}

DohClient::DohClient(EngineLog& log, IsCancelled is_cancelled,
                     std::array<std::string_view, 3> resolvers, uint16_t port)
    : log_(log), is_cancelled_(std::move(is_cancelled)), resolvers_(resolvers), port_(port) {}

DohClient::~DohClient() {
    if (session_) {
        WinHttpCloseHandle(session_);
    }
}

bool DohClient::open_session() noexcept {
    if (session_) {
        return true;
    }
    InternetHandle session(
        WinHttpOpen(L"sbypass DNS", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME,
                    WINHTTP_NO_PROXY_BYPASS, WINHTTP_FLAG_ASYNC),
        WinHttpCloseHandle);
    if (!session ||
        !WinHttpSetTimeouts(session.get(), kDohIoTimeoutMs, kDohIoTimeoutMs, kDohIoTimeoutMs,
                            kDohIoTimeoutMs) ||
        WinHttpSetStatusCallback(
            session.get(), on_status,
            WINHTTP_CALLBACK_FLAG_ALL_COMPLETIONS | WINHTTP_CALLBACK_FLAG_HANDLES,
            0) == WINHTTP_INVALID_STATUS_CALLBACK) {
        log_.write("dns learn doh stage=open winhttp_error={}", GetLastError());
        return false;
    }
    session_ = session.release();
    return true;
}

std::optional<dns_wire::AnswerSet> DohClient::lookup(
    std::string_view wire_name, uint16_t type, TimePoint deadline) {
    std::optional<dns_wire::AnswerSet> answers;
    if (!open_session()) {
        return answers;
    }
    DohResolverHealth::Tried tried;
    bool answered = false; // A resolver stated that the name does not exist.
    while (!is_cancelled_() && SteadyClock::now() < deadline) {
        const auto index = health_.next(tried, answered, SteadyClock::now());
        if (!index) {
            break;
        }
        tried.set(*index);
        const auto started = SteadyClock::now();
        switch (ask(resolvers_[*index], wire_name, type, deadline, answers)) {
        case Outcome::Answer:
            health_.succeeded(*index);
            return answers;
        case Outcome::NoName:
            answered = true;
            break;
        case Outcome::Unusable: // Often specific to this name, so no cooldown.
            break;
        case Outcome::Failed:
            health_.failed(*index, SteadyClock::now());
            break;
        case Outcome::Expired: {
            // The deadline includes earlier resolvers. Blame this one only if it used up a
            // full I/O timeout by itself, so that the next lookup starts with another one.
            const auto now = SteadyClock::now();
            if (now - started >= std::chrono::milliseconds(kDohIoTimeoutMs)) {
                health_.failed(*index, now);
            }
            return std::nullopt;
        }
        case Outcome::Cancelled: // Says nothing about the resolver.
            return std::nullopt;
        }
    }
    return std::nullopt;
}

DohClient::Outcome DohClient::ask(
    std::string_view resolver, std::string_view wire_name, uint16_t type, TimePoint deadline,
    std::optional<dns_wire::AnswerSet>& answers) {
    const auto exchange = std::make_shared<Exchange>();
    exchange->query = dns_wire::build_address_query(wire_name, type, 0);
    const std::wstring host(resolver.begin(), resolver.end());

    const auto fail = [&](std::string_view stage, DWORD error) {
        log_.write("dns learn doh resolver={} stage={} error={}", resolver, stage, error);
        return Outcome::Failed;
    };
    InternetHandle connection(WinHttpConnect(session_, host.c_str(), port_, 0), WinHttpCloseHandle);
    if (!connection) {
        return fail("connect", GetLastError());
    }
    // Closing the request aborts whatever it is doing, without waiting for it.
    InternetHandle request(
        WinHttpOpenRequest(connection.get(), L"POST", L"/dns-query", nullptr, WINHTTP_NO_REFERER,
                           WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE),
        WinHttpCloseHandle);
    if (!request) {
        return fail("open", GetLastError());
    }
    auto context = std::make_unique<std::shared_ptr<Exchange>>(exchange);
    auto context_value = reinterpret_cast<DWORD_PTR>(context.get());
    if (!WinHttpSetOption(request.get(), WINHTTP_OPTION_CONTEXT_VALUE, &context_value,
                          sizeof(context_value))) {
        return fail("context", GetLastError());
    }
    (void)context.release(); // Deleted by the callback once the request is closed.
    DWORD disabled = WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES |
                     WINHTTP_DISABLE_AUTHENTICATION;
    if (!WinHttpSetOption(request.get(), WINHTTP_OPTION_DISABLE_FEATURE, &disabled, sizeof(disabled))) {
        return fail("options", GetLastError());
    }

    const auto interrupted = [&]() -> std::optional<Outcome> {
        if (is_cancelled_()) {
            return Outcome::Cancelled;
        }
        if (SteadyClock::now() >= deadline) {
            log_.write("dns learn doh resolver={} stage=deadline error=0", resolver);
            return Outcome::Expired;
        }
        return std::nullopt;
    };
    // Starts one asynchronous step and waits for it. Returns nullopt on success.
    const auto run = [&](std::string_view stage, auto&& start) -> std::optional<Outcome> {
        // Also between steps, because a body in many small parts never makes a step wait.
        if (const auto outcome = interrupted()) {
            return outcome;
        }
        exchange->begin();
        if (!start()) {
            return fail(stage, GetLastError());
        }
        std::unique_lock lock(exchange->mutex);
        while (!exchange->ready.wait_for(lock, kCancelPoll, [&] { return exchange->done; })) {
            if (const auto outcome = interrupted()) {
                return outcome;
            }
        }
        const DWORD error = exchange->error;
        lock.unlock();
        return error == ERROR_SUCCESS ? std::nullopt : std::optional(fail(stage, error));
    };

    static constexpr wchar_t headers[] =
        L"Content-Type: application/dns-message\r\nAccept: application/dns-message\r\n";
    const auto query_size = static_cast<DWORD>(exchange->query.size);
    if (const auto stopped = run("send", [&] {
            return WinHttpSendRequest(request.get(), headers, static_cast<DWORD>(-1),
                                      exchange->query.bytes.data(), query_size, query_size,
                                      context_value);
        })) {
        return *stopped;
    }
    if (const auto stopped = run("receive", [&] {
            return WinHttpReceiveResponse(request.get(), nullptr);
        })) {
        return *stopped;
    }
    DWORD status = 0;
    DWORD size = sizeof(status);
    if (!WinHttpQueryHeaders(request.get(), WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             WINHTTP_HEADER_NAME_BY_INDEX, &status, &size, WINHTTP_NO_HEADER_INDEX)) {
        return fail("status", GetLastError());
    }
    DWORD header_error = ERROR_SUCCESS;
    if (status != HTTP_STATUS_OK || !has_dns_content_type(request.get(), header_error)) {
        return fail("headers", header_error != ERROR_SUCCESS ? header_error : status);
    }

    std::size_t used = 0;
    for (;;) {
        const auto capacity =
            static_cast<DWORD>(std::min<std::size_t>(4096, exchange->body.size() - used));
        if (const auto stopped = run("read", [&] {
                return WinHttpReadData(request.get(), exchange->body.data() + used, capacity, nullptr);
            })) {
            return *stopped;
        }
        if (exchange->bytes == 0) {
            break;
        }
        used += exchange->bytes;
        if (used > kMaxDohBody) {
            return fail("oversize", 0);
        }
    }
    const auto message = std::span<const uint8_t>(exchange->body).first(used);
    answers = dns_wire::parse_address_reply(message, wire_name, type, {});
    if (answers) {
        return Outcome::Answer;
    }
    return is_nxdomain_reply(message, wire_name, type) ? Outcome::NoName : Outcome::Unusable;
}

} // namespace discorddpi
