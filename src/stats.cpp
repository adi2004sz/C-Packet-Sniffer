#include "stats.h"

#include <map>

#include "bounded.h"

namespace {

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
    if (const auto* dns = std::get_if<Dns>(&packet->message)) ++slot(domains, dns->name);

    if (packet->vlan) vlans[std::to_string(*packet->vlan)] += size;

    detector.inspect(*packet, when);
}
