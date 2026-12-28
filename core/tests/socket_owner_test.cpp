#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "sdpi/socket_owner.hpp"
#include "test_support.hpp"

#include <vector>

namespace {

using namespace discorddpi;

using Pids = std::vector<uint32_t>;

void test_judge_owners() {
    const auto status = [](uint32_t pid) {
        CHECK(pid != 0);
        return pid < 100 ? PidStatus::VerifiedTarget
            : pid < 200 ? PidStatus::NotTarget : PidStatus::Gone;
    };
    CHECK(judge_socket_owners(Pids{10}, status) == OwnerVerdict::VerifiedTarget);
    CHECK(judge_socket_owners(Pids{10, 11, 0}, status) == OwnerVerdict::VerifiedTarget);
    CHECK(judge_socket_owners(Pids{110}, status) == OwnerVerdict::NotTarget);
    CHECK(judge_socket_owners(Pids{110, 210}, status) == OwnerVerdict::NotTarget);
    CHECK(judge_socket_owners(Pids{10, 110}, status) == OwnerVerdict::Unknown);
    CHECK(judge_socket_owners(Pids{0}, status) == OwnerVerdict::Unknown);
    CHECK(judge_socket_owners(Pids{210}, status) == OwnerVerdict::Unknown);
    CHECK(judge_socket_owners(Pids{}, status) == OwnerVerdict::Unknown);
}

struct Socket {
    SOCKET handle;
    explicit Socket(SOCKET socket_handle) : handle(socket_handle) {}
    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;
    ~Socket() { close(); }
    void close() {
        if (handle != INVALID_SOCKET) {
            closesocket(handle);
            handle = INVALID_SOCKET;
        }
    }
};

struct Endpoint {
    sockaddr_storage storage{};
    int size{0};
    sockaddr* get() { return reinterpret_cast<sockaddr*>(&storage); }
    uint16_t port() const {
        // sin_port and sin6_port share the same offset.
        return ntohs(reinterpret_cast<const sockaddr_in*>(&storage)->sin_port);
    }
};

Endpoint loopback(int family) {
    Endpoint out;
    if (family == AF_INET) {
        auto* address = reinterpret_cast<sockaddr_in*>(&out.storage);
        address->sin_family = AF_INET;
        address->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        out.size = sizeof(*address);
    } else {
        auto* address = reinterpret_cast<sockaddr_in6*>(&out.storage);
        address->sin6_family = AF_INET6;
        address->sin6_addr = in6addr_loopback;
        out.size = sizeof(*address);
    }
    return out;
}

FlowKey loopback_key(int family, Protocol protocol, uint16_t local_port, uint16_t remote_port) {
    FlowKey key;
    key.local_addr = family == AF_INET ? IpAddress128::from_ipv4_host(INADDR_LOOPBACK)
                                       : IpAddress128{{1, 0, 0, 0}};
    key.remote_addr = key.local_addr;
    key.local_port = local_port;
    key.remote_port = remote_port;
    key.protocol = static_cast<uint8_t>(protocol);
    return key;
}

bool bind_any_port(const Socket& target, Endpoint& endpoint) {
    return bind(target.handle, endpoint.get(), endpoint.size) == 0 &&
           getsockname(target.handle, endpoint.get(), &endpoint.size) == 0;
}

// Uses loopback sockets of this process; needs neither the driver nor elevation.
void test_real_socket_owner() {
    WSADATA data{};
    CHECK(WSAStartup(MAKEWORD(2, 2), &data) == 0);
    const Pids self{GetCurrentProcessId()};
    for (const int family : {AF_INET, AF_INET6}) {
        Socket listener(socket(family, SOCK_STREAM, IPPROTO_TCP));
        if (listener.handle == INVALID_SOCKET && family == AF_INET6) {
            continue; // IPv6 is disabled on this machine.
        }
        auto server = loopback(family);
        CHECK(bind_any_port(listener, server) && listen(listener.handle, 1) == 0);
        Socket client(socket(family, SOCK_STREAM, IPPROTO_TCP));
        auto local = loopback(family);
        CHECK(bind_any_port(client, local));
        CHECK(connect(client.handle, server.get(), server.size) == 0);
        CHECK(query_socket_owner_pids(
            loopback_key(family, Protocol::Tcp, local.port(), server.port())) == self);
        // Both endpoints must match: a listener on the port is not the connection.
        CHECK(query_socket_owner_pids(
            loopback_key(family, Protocol::Tcp, server.port(), 1)).empty());

        Socket udp(socket(family, SOCK_DGRAM, IPPROTO_UDP));
        auto bound = loopback(family);
        CHECK(bind_any_port(udp, bound));
        const auto udp_key = loopback_key(family, Protocol::Udp, bound.port(), 443);
        CHECK(query_socket_owner_pids(udp_key) == self);
        udp.close();
        CHECK(query_socket_owner_pids(udp_key).empty());
    }

    // Chromium-style dual-stack UDP socket that sends IPv4 from an IPv6 wildcard bind.
    Socket dual(socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP));
    if (dual.handle != INVALID_SOCKET) {
        DWORD v6_only = 0;
        CHECK(setsockopt(dual.handle, IPPROTO_IPV6, IPV6_V6ONLY,
                         reinterpret_cast<const char*>(&v6_only), sizeof(v6_only)) == 0);
        auto any = loopback(AF_INET6);
        reinterpret_cast<sockaddr_in6*>(&any.storage)->sin6_addr = in6addr_any;
        CHECK(bind_any_port(dual, any));
        CHECK(query_socket_owner_pids(
            loopback_key(AF_INET, Protocol::Udp, any.port(), 443)) == self);
    }
    WSACleanup();
}

void test_process_is_running() {
    CHECK(process_is_running(GetCurrentProcessId()));
    CHECK(process_is_running(4)); // System
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION child{};
    wchar_t command[] = L"cmd.exe /d /c exit 0";
    const bool started = CreateProcessW(nullptr, command, nullptr, nullptr, FALSE,
                                        CREATE_NO_WINDOW, nullptr, nullptr, &startup, &child) != 0;
    CHECK(started);
    if (started) {
        CHECK(WaitForSingleObject(child.hProcess, 10000) == WAIT_OBJECT_0);
        // The open handle keeps the PID reserved, as ProcessTracker does.
        CHECK(!process_is_running(child.dwProcessId));
        CloseHandle(child.hThread);
        CloseHandle(child.hProcess);
    }
}

struct Registrar {
    Registrar() {
        sbypass_test::register_test("judge_owners", &test_judge_owners);
        sbypass_test::register_test("real_socket_owner", &test_real_socket_owner);
        sbypass_test::register_test("process_is_running", &test_process_is_running);
    }
};

const Registrar kRegistrar;

} // namespace
