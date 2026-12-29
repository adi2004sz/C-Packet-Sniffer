#include "detector.h"

#include <algorithm>
#include <cstdlib>
#include <format>
#include <map>

#include "bounded.h"
#include "login.h"

namespace {

// VLANs are separate networks, so the same address or role can legitimately exist in each.
std::string inVlan(const Packet& p, const std::string& key) { return std::format("{}/{}", p.vlan.value_or(0), key); }

}  // namespace

void Detector::inspect(const Packet& p, std::time_t when) {
    checkFrame(p, when);
    checkCredentials(p, when);
    checkScans(p, when);
    checkExposure(p, when);
    std::visit([&](const auto& message) { on(message, p, when); }, p.message);
}

void Detector::checkCredentials(const Packet& p, std::time_t when) {
    if (p.protocol != Protocol::Tcp || p.payload.empty()) return;
    if (const auto protocol = cleartextLogin(p); !protocol.empty())
        alert("cleartext-login", std::format("{} login without encryption: {} -> {}", protocol, p.src, p.dst), when);
}

void Detector::checkScans(const Packet& p, std::time_t when) {
    if (!p.opensConnection) return;
    const auto port = std::to_string(p.dstPort);
    if (portsPerTarget_.add(p.src + " " + p.dst, port, when))
        alert("port-scan", std::format("{} tried {}+ ports on {}", p.src, BurstDetector::kThreshold, p.dst), when);

    // Normal browsing reaches many web servers, so those ports would only raise false alarms.
    const bool web = p.dstPort == 80 || p.dstPort == 443;
    if (!web && targetsPerPort_.add(p.src + " " + port, p.dst, when))
        alert("host-sweep", std::format("{} tried port {} on {}+ hosts", p.src, port, BurstDetector::kThreshold), when);
}

void Detector::checkFrame(const Packet& p, std::time_t when) {
    // 169.254.169.254 is the metadata service of cloud providers.
    if (p.src.starts_with("169.254.") && p.src != "169.254.169.254")
        alert("no-dhcp-lease", std::format("{} chose its own address, so it got none from DHCP", p.src), when);
    if (p.doubleTagged)
        alert("vlan-hopping", std::format("{} sent a frame with two VLAN tags, outer VLAN {}", p.srcMac, p.vlan.value_or(0)), when);
}

void Detector::checkExposure(const Packet& p, std::time_t when) {
    static const std::map<std::uint16_t, std::string> kInternalOnly = {
        {22, "SSH"},     {23, "Telnet"},      {389, "LDAP"},   {445, "SMB"},          {3306, "MySQL"},
        {3389, "RDP"},   {5432, "PostgreSQL"}, {5900, "VNC"},  {6379, "Redis"},       {27017, "MongoDB"},
    };
    if (!p.acceptsConnection || isInternetAddress(p.src) || !isInternetAddress(p.dst)) return;
    if (const auto service = kInternalOnly.find(p.srcPort); service != kInternalOnly.end())
        alert("exposed-service", std::format("{} on {} accepts connections from the Internet", service->second, p.src), when);
}

void Detector::on(const Arp& arp, const Packet& p, std::time_t when) {
    if (p.src == "0.0.0.0" || !hasRoom(macByIp_, inVlan(p, p.src))) return;
    auto& mac = macByIp_[inVlan(p, p.src)];
    const bool changed = !mac.empty() && mac != arp.mac;
    if (changed && routerByVirtualIp_.contains(p.src))
        alert("failover", std::format("shared address {} moved to {}, a backup router took over", p.src, arp.mac), when);
    else if (changed)
        alert("arp-change", std::format("{} moved from {} to {}", p.src, mac, arp.mac), when);
    mac = arp.mac;
}

void Detector::on(const Dhcp& dhcp, const Packet& p, std::time_t when) {
    if (dhcp.type == Dhcp::kDiscover && dhcpClients_.add(inVlan(p, ""), dhcp.clientMac, when))
        alert("dhcp-flood", "50+ new devices asked for an address within a minute, the address pool may run out", when);
    if (dhcp.type != Dhcp::kOffer && dhcp.type != Dhcp::kAck) return;

    const auto& server = dhcp.server.empty() ? p.src : dhcp.server;
    auto& known = dhcpServerByVlan_[inVlan(p, "")];
    if (known.empty()) known = server;
    if (server != known)
        alert("second-dhcp-server", std::format("{} hands out addresses too, first seen server is {}", server, known), when);
}

void Detector::on(const IcmpRedirect& redirect, const Packet& p, std::time_t when) {
    alert("icmp-redirect", std::format("{} tells {} to send traffic through {}", p.src, p.dst, redirect.gateway), when);
}

void Detector::on(const Dns& dns, const Packet& p, std::time_t when) {
    if (!dns.response && (dns.type == Dns::kAxfr || dns.type == Dns::kIxfr))
        alert("zone-transfer", std::format("{} asked {} for a copy of the whole {} zone", p.src, p.dst, dns.name), when);

    // Many addresses have no name, so failed reverse lookups (address to name) are normal.
    const bool reverse = dns.name.ends_with(".arpa");
    if (dns.response && dns.result == Dns::kNoSuchName && !reverse && failedLookups_.add(p.dst, dns.name, when))
        alert("failed-lookups", std::format("{} looked up 20+ names that do not exist within a minute", p.dst), when);
}

void Detector::on(const Http& http, const Packet& p, std::time_t when) {
    const auto event = std::to_string(++events_);
    const bool refused = http.status == 401 || http.status == 407;
    if (refused && refusedLogins_.add(p.dst + " " + p.src, event, when))
        alert("password-guessing", std::format("{} refused {} 20+ times within a minute", p.src, p.dst), when);
    if (http.status >= 500 && serverErrors_.add(p.src, event, when))
        alert("server-errors", std::format("web server {} failed 20+ times within a minute", p.src), when);
}

void Detector::on(const Tls& tls, const Packet& p, std::time_t when) {
    if (tls.version == 0 || tls.version >= 0x0303) return;
    const auto* name = tls.version == 0x0302 ? "TLS 1.1" : tls.version == 0x0301 ? "TLS 1.0" : "SSL 3.0";
    alert("weak-tls", std::format("{} still accepts {}, which is no longer secure", p.src, name), when);
}

void Detector::on(const Ntp& ntp, const Packet& p, std::time_t when) {
    constexpr std::time_t kMaxDifference = 10;
    if (!ntp.synchronized)
        alert("wrong-clock", std::format("time server {} says its own clock is not set", p.src), when);
    else if (std::abs(ntp.time - when) > kMaxDifference)
        alert("wrong-clock", std::format("time server {} and this computer differ by more than {} s", p.src, kMaxDifference), when);
}

void Detector::on(const Vrrp& vrrp, const Packet& p, std::time_t when) {
    const auto router = inVlan(p, std::to_string(vrrp.routerId));
    if (!hasRoom(masterByRouter_, router)) return;
    for (const auto& ip : vrrp.virtualIps)
        if (hasRoom(routerByVirtualIp_, ip)) routerByVirtualIp_[ip] = router;

    // A normal failover changes the master once. Two masters at once keep replacing each other.
    auto& master = masterByRouter_[router];
    const bool changed = !master.empty() && master != p.src;
    if (changed && masterChanges_.add(router, std::to_string(++events_), when))
        alert("two-masters", std::format("{} and {} both act as master of virtual router {}", std::min(master, p.src),
                                         std::max(master, p.src), vrrp.routerId), when);
    master = p.src;
}

void Detector::alert(std::string kind, std::string text, std::time_t when) {
    auto known = std::ranges::find(alerts, text, &Alert::text);
    if (known == alerts.end() && std::ranges::count(alerts, kind, &Alert::kind) >= std::ptrdiff_t(kMaxAlertsPerKind)) {
        text = std::format("more {} alerts, not listed one by one", kind);
        known = std::ranges::find(alerts, text, &Alert::text);
    }
    if (known != alerts.end()) {
        ++known->count;
        known->when = when;
    } else {
        alerts.push_back({when, std::move(kind), std::move(text)});
    }
}
