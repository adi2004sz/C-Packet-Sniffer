#include "stats.h"

#include <cctype>
#include <format>
#include <map>
#include <string_view>

namespace {

struct CredentialRule {
    std::uint16_t port;
    std::string_view protocol, pattern;
};

constexpr CredentialRule kCredentialRules[] = {
    {21, "FTP", "pass "},
    {23, "Telnet", ""},
    {80, "HTTP", "authorization: basic "},
    {110, "POP3", "pass "},
    {143, "IMAP", " login "},
    {8080, "HTTP", "authorization: basic "},
};

std::string serviceName(const Packet& p) {
    static const std::map<std::uint16_t, std::string> names = {
        {21, "FTP"},     {22, "SSH"},   {23, "Telnet"}, {25, "SMTP"},    {53, "DNS"},  {67, "DHCP"},
        {80, "HTTP"},    {110, "POP3"}, {123, "NTP"},   {143, "IMAP"},   {389, "LDAP"}, {443, "HTTPS"},
        {445, "SMB"},    {993, "IMAPS"}, {3306, "MySQL"}, {3389, "RDP"}, {5432, "PostgreSQL"}, {8080, "HTTP"},
    };
    for (auto port : {p.dstPort, p.srcPort})
        if (auto it = names.find(port); it != names.end()) return it->second;

    switch (p.protocol) {
        case Protocol::Tcp: return "Other TCP";
        case Protocol::Udp: return "Other UDP";
        case Protocol::Icmp: return "ICMP";
        case Protocol::Arp: return "ARP";
        default: return "Other";
    }
}

// Maps are capped so memory stays bounded on long captures.
template <class Map>
bool hasRoom(const Map& map, const std::string& key) {
    return map.size() < Stats::kMaxTracked || map.contains(key);
}

template <class Map>
auto& slot(Map& map, const std::string& key) {
    return hasRoom(map, key) ? map[key] : map["(other)"];
}

bool containsIgnoreCase(Bytes text, std::string_view pattern) {
    return std::search(text.begin(), text.end(), pattern.begin(), pattern.end(),
                       [](std::uint8_t a, char b) { return std::tolower(a) == b; }) != text.end();
}

}  // namespace

void Stats::tick(std::time_t now) {
    if (bytesPerSecond.empty()) {
        first_ = last_ = now;
        bytesPerSecond.push_back(0);
    }
    if (now <= last_) return;
    bytesPerSecond.insert(bytesPerSecond.end(), std::min<std::size_t>(now - last_, kHistorySeconds), 0);
    while (bytesPerSecond.size() > kHistorySeconds) bytesPerSecond.pop_front();
    last_ = now;
}

void Stats::add(const std::optional<Packet>& packet, std::size_t size, std::time_t when) {
    tick(when);
    ++packets;
    bytes += size;
    bytesPerSecond.back() += size;
    if (!packet) {
        ++malformed;
        return;
    }

    services[serviceName(*packet)] += size;
    if (!packet->src.empty()) {
        slot(hosts, packet->src).sent += size;
        slot(hosts, packet->dst).received += size;
    }
    if (!packet->dnsQuery.empty()) ++slot(domains, packet->dnsQuery);

    checkCredentials(*packet, when);
    checkPortScan(*packet, when);
    checkArpSpoofing(*packet, when);
}

void Stats::checkCredentials(const Packet& p, std::time_t when) {
    if (p.protocol != Protocol::Tcp || p.payload.empty()) return;
    for (const auto& rule : kCredentialRules)
        if (p.dstPort == rule.port && containsIgnoreCase(p.payload, rule.pattern))
            alert("cleartext-login", std::format("{} login without encryption: {} -> {}", rule.protocol, p.src, p.dst), when);
}

void Stats::checkPortScan(const Packet& p, std::time_t when) {
    if (when - scanWindowStart_ >= kScanWindow) {
        scannedPorts_.clear();
        scanWindowStart_ = when;
    }
    const std::string pair = p.src + " -> " + p.dst;
    if (!p.opensConnection || !hasRoom(scannedPorts_, pair)) return;

    auto& ports = scannedPorts_[pair];
    if (ports.insert(p.dstPort).second && ports.size() == kScanPorts)
        alert("port-scan", std::format("{} tried {}+ ports on {}", p.src, kScanPorts, p.dst), when);
}

void Stats::checkArpSpoofing(const Packet& p, std::time_t when) {
    if (p.protocol != Protocol::Arp || p.src == "0.0.0.0" || !hasRoom(macByIp_, p.src)) return;
    auto& mac = macByIp_[p.src];
    if (!mac.empty() && mac != p.arpMac)
        alert("arp-change", std::format("{} moved from {} to {}", p.src, mac, p.arpMac), when);
    mac = p.arpMac;
}

void Stats::alert(std::string kind, std::string text, std::time_t when) {
    auto known = std::ranges::find(alerts, text, &Alert::text);
    if (known != alerts.end()) {
        ++known->count;
        known->when = when;
    } else if (alerts.size() < kMaxAlerts) {
        alerts.push_back({when, std::move(kind), std::move(text)});
    }
}
