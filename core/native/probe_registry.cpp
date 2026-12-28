#include "sdpi/probe_registry.hpp"

#include "sdpi/tls_parser.hpp"

#include <algorithm>
#include <string_view>

namespace discorddpi {
namespace {

constexpr uint16_t kMinLocalPort = 1024;
// Same limit as FlowTracker applies to a target flow.
constexpr uint32_t kMaxHellosPerProbe = 4;
// A second ClientHello of one connection starts right after the first, while a new
// connection on the same ports gets a new random sequence number.
constexpr uint32_t kHelloSequenceWindow = 0x10000;

// Excludes addresses that a connection test can never reach through the network filter.
bool is_usable_remote(const IpAddress128& address) noexcept {
    if (address.is_ipv4_mapped()) {
        const uint32_t first = address.ipv4_host() >> 24;
        return first != 0 && first != 127 && first < 224;
    }
    const uint32_t top = address.words[3]; // Most significant 32 bits.
    const bool special = top == 0;         // ::/32 holds :: and ::1.
    const bool multicast = (top >> 24) == 0xFFu;
    const bool link_local = (top >> 22) == 0x3FAu; // fe80::/10
    return !special && !multicast && !link_local;
}

} // namespace

OwnerVerdict judge_probe_owner(std::span<const uint32_t> owner_pids, uint32_t ui_pid) {
    return judge_socket_owners(owner_pids, [ui_pid](uint32_t pid) {
        return pid == ui_pid ? PidStatus::VerifiedTarget : PidStatus::NotTarget;
    });
}

ProbeRegistry::ProbeRegistry(ProfileSet enabled_profiles, bool enable_ipv6)
    : enabled_profiles_(enabled_profiles), enable_ipv6_(enable_ipv6) {}

void ProbeRegistry::set_ui_pid(uint32_t pid) {
    std::lock_guard lock(mutex_);
    ui_pid_ = pid;
    entries_.clear();
}

uint32_t ProbeRegistry::ui_pid() const {
    std::lock_guard lock(mutex_);
    return ui_pid_;
}

void ProbeRegistry::remove_expired_locked(TimePoint now) {
    std::erase_if(entries_, [now](const Entry& entry) { return now >= entry.expires_at; });
}

ProbeRegistration ProbeRegistry::register_probe(const ProbeRequest& request, TimePoint now) {
    const auto fail = [](ProbeError error) { return ProbeRegistration{0, error}; };
    if (request.local_port < kMinLocalPort) {
        return fail(ProbeError::InvalidPort);
    }
    if (!is_usable_remote(request.remote_addr)) {
        return fail(ProbeError::InvalidAddress);
    }
    if (!enable_ipv6_ && !request.remote_addr.is_ipv4_mapped()) {
        return fail(ProbeError::Ipv6Disabled);
    }
    if (request.split && request.split->split_mode == TcpSplitMode::None) {
        return fail(ProbeError::InvalidStrategy);
    }
    // The browser profile has no domain list, so it cannot be probed.
    if ((request.profile != Profile::Discord && request.profile != Profile::Roblox) ||
        (enabled_profiles_ & profile_bit(request.profile)) == 0) {
        return fail(ProbeError::ProfileDisabled);
    }

    std::lock_guard lock(mutex_);
    if (ui_pid_ == 0) {
        return fail(ProbeError::Unavailable);
    }
    remove_expired_locked(now);
    if (std::any_of(entries_.begin(), entries_.end(), [&](const Entry& entry) {
            return entry.request.local_port == request.local_port;
        })) {
        return fail(ProbeError::PortBusy);
    }
    if (entries_.size() >= kMaxProbes) {
        return fail(ProbeError::LimitReached);
    }
    Entry entry{};
    entry.id = next_id_;
    entry.request = request;
    entry.expires_at = now + kProbeLifetime;
    entries_.push_back(entry);
    ++next_id_;
    return ProbeRegistration{entry.id, std::nullopt};
}

std::optional<ProbeResult> ProbeRegistry::cancel(uint64_t id, TimePoint now) {
    std::lock_guard lock(mutex_);
    remove_expired_locked(now);
    const auto it = std::find_if(entries_.begin(), entries_.end(), [id](const Entry& entry) {
        return entry.id == id;
    });
    if (it == entries_.end()) {
        return std::nullopt;
    }
    const ProbeResult result = it->result;
    entries_.erase(it);
    return result;
}

bool ProbeRegistry::Entry::admits(
    const FlowKey& key,
    uint32_t tcp_seq,
    TimePoint now) const noexcept {
    if (now >= expires_at || result == ProbeResult::Rejected ||
        key.protocol != static_cast<uint8_t>(Protocol::Tcp) ||
        key.local_port != request.local_port || key.remote_port != kProbeRemotePort ||
        key.remote_addr != request.remote_addr) {
        return false;
    }
    return hellos == 0 ||
        (hellos < kMaxHellosPerProbe && key.local_addr == local_addr &&
         tcp_seq - first_seq < kHelloSequenceWindow);
}

std::optional<ProbeAdmission> ProbeRegistry::admit_hello(
    const ParsedPacket& packet,
    TimePoint now,
    const OwnerQuery& query_owners) {
    if (!packet.outbound || !packet.valid_five_tuple || packet.is_ip_fragment) {
        return std::nullopt;
    }

    ProbeAdmission admission{};
    uint32_t ui_pid = 0;
    {
        std::lock_guard lock(mutex_);
        const auto it = std::find_if(entries_.begin(), entries_.end(), [&](const Entry& entry) {
            return entry.admits(packet.flow_key, packet.tcp_seq, now);
        });
        if (it == entries_.end()) {
            return std::nullopt;
        }
        admission = ProbeAdmission{it->id, it->request.profile, it->request.split};
        ui_pid = ui_pid_;
    }

    const auto hello = TlsParser::parse_client_hello(packet.payload, packet.payload_len);
    if (!hello.is_client_hello) {
        return std::nullopt;
    }
    const bool allowed = hello.has_sni &&
        sni_in_profile(
            admission.profile,
            std::string_view(
                reinterpret_cast<const char*>(packet.payload) + hello.sni_host_offset,
                hello.sni_host_length)) &&
        judge_probe_owner(query_owners(packet.flow_key), ui_pid) == OwnerVerdict::VerifiedTarget;

    // The probe may have been cancelled while the lock was released.
    std::lock_guard lock(mutex_);
    const auto it = std::find_if(entries_.begin(), entries_.end(), [&](const Entry& entry) {
        return entry.id == admission.id && entry.admits(packet.flow_key, packet.tcp_seq, now);
    });
    if (it == entries_.end()) {
        return std::nullopt;
    }
    if (!allowed) {
        it->result = ProbeResult::Rejected;
        ++counters_.hellos_rejected;
        return std::nullopt;
    }
    if (it->hellos == 0) {
        it->local_addr = packet.flow_key.local_addr;
        it->first_seq = packet.tcp_seq;
    }
    ++it->hellos;
    it->result = ProbeResult::Unmodified;
    return admission;
}

void ProbeRegistry::mark_modified(uint64_t id) {
    std::lock_guard lock(mutex_);
    ++counters_.hellos_modified;
    for (auto& entry : entries_) {
        if (entry.id == id) {
            entry.result = ProbeResult::Modified;
        }
    }
}

ProbeCounters ProbeRegistry::counters() const {
    std::lock_guard lock(mutex_);
    return counters_;
}

} // namespace discorddpi
