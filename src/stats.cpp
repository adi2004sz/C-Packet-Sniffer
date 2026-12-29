#include "stats.h"

#include <cctype>
#include <format>
#include <map>
#include <string_view>

namespace {

std::string lower(std::string_view text) {
    std::string out(text);
    for (char& c : out) c = char(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

bool isLoginLine(std::string_view protocol, std::string_view line) {
    if (protocol == "IMAP") {
        const auto tagEnd = line.find(' ');
        return tagEnd != line.npos && line.substr(tagEnd + 1).starts_with("login ");
    }
    if (protocol == "HTTP") {
        const auto colon = line.find(':');
        const auto name = line.substr(0, colon);
        if (colon == line.npos || (name != "authorization" && name != "proxy-authorization")) return false;
        const auto value = line.find_first_not_of(" \t", colon + 1);
        return value != line.npos && line.substr(value).starts_with("basic ");
    }
    return line.starts_with("pass ");
}

std::string_view loginProtocol(std::uint16_t port, std::string_view text) {
    switch (port) {
        case 21: return "FTP";
        case 23: return "Telnet";
        case 110: return "POP3";
        case 143: return "IMAP";
        case 80:
        case 8080: return "HTTP";
        default: return text.substr(0, text.find('\n')).find(" HTTP/1.") != text.npos ? "HTTP" : "";
    }
}

// Returns the protocol that sent a password without encryption, or an empty string.
std::string_view cleartextLogin(const Packet& p) {
    std::string_view text(reinterpret_cast<const char*>(p.payload.data()), p.payload.size());
    const auto protocol = loginProtocol(p.dstPort, text);
    if (protocol.empty() || protocol == "Telnet") return protocol;

    while (!text.empty()) {
        const auto line = text.substr(0, text.find('\n'));
        text.remove_prefix(std::min(text.size(), line.size() + 1));
        const bool httpBodyStarts = protocol == "HTTP" && (line.empty() || line == "\r");
        if (httpBodyStarts) break;
        if (isLoginLine(protocol, lower(line))) return protocol;
    }
    return {};
}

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

}  // namespace

bool BurstDetector::add(const std::string& key, const std::string& value, std::time_t when) {
    const auto expired = [when](const auto& entry) { return when - entry.second >= kWindow; };
    if (when - lastCleanup_ >= kWindow) {
        std::erase_if(lastSeen_, [&](auto& entry) { return std::ranges::all_of(entry.second, expired); });
        lastCleanup_ = when;
    }
    if (!hasRoom(lastSeen_, key)) return false;

    auto& values = lastSeen_[key];
    values[value] = when;
    if (values.size() >= kThreshold) std::erase_if(values, expired);
    if (values.size() < kThreshold) return false;
    values.clear();
    return true;
}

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
    checkScans(*packet, when);
    checkArpSpoofing(*packet, when);
}

void Stats::checkCredentials(const Packet& p, std::time_t when) {
    if (p.protocol != Protocol::Tcp || p.payload.empty()) return;
    if (const auto protocol = cleartextLogin(p); !protocol.empty())
        alert("cleartext-login", std::format("{} login without encryption: {} -> {}", protocol, p.src, p.dst), when);
}

void Stats::checkScans(const Packet& p, std::time_t when) {
    if (!p.opensConnection) return;
    const auto port = std::to_string(p.dstPort);
    if (portsPerTarget_.add(p.src + " " + p.dst, port, when))
        alert("port-scan", std::format("{} tried {}+ ports on {}", p.src, BurstDetector::kThreshold, p.dst), when);

    // Normal browsing reaches many web servers, so those ports would only raise false alarms.
    const bool web = p.dstPort == 80 || p.dstPort == 443;
    if (!web && targetsPerPort_.add(p.src + " " + port, p.dst, when))
        alert("host-sweep", std::format("{} tried port {} on {}+ hosts", p.src, port, BurstDetector::kThreshold), when);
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
