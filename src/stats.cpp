#include "stats.h"

#include <map>

#include "bounded.h"

namespace {

std::string serviceName(const Packet& p) {
    static const std::map<std::uint16_t, std::string> names = {
        {21, "FTP"},      {22, "SSH"},         {23, "Telnet"},      {25, "SMTP"},      {53, "DNS"},     {67, "DHCP"},
        {80, "HTTP"},     {110, "POP3"},       {123, "NTP"},        {143, "IMAP"},     {161, "SNMP"},   {389, "LDAP"},
        {443, "HTTPS"},   {445, "SMB"},        {465, "SMTPS"},      {500, "IPsec"},    {587, "SMTP"},   {993, "IMAPS"},
        {1194, "OpenVPN"}, {3306, "MySQL"},    {3389, "RDP"},       {4500, "IPsec"},   {5353, "mDNS"},  {5432, "PostgreSQL"},
        {6379, "Redis"},  {8080, "HTTP"},      {51820, "WireGuard"},
    };
    // The lower port belongs to the service, the higher one is usually picked at random by the client.
    for (auto port : {std::min(p.srcPort, p.dstPort), std::max(p.srcPort, p.dstPort)})
        if (auto it = names.find(port); it != names.end()) return it->second;

    switch (p.protocol) {
        case Protocol::Tcp: return "Other TCP";
        case Protocol::Udp: return "Other UDP";
        case Protocol::Icmp: return "ICMP";
        case Protocol::Arp: return "ARP";
        default: break;
    }
    switch (p.ipProtocol) {
        case 2: return "IGMP";
        case 47: return "GRE";
        case 50: return "IPsec";
        case 112: return "VRRP";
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
        if (isInternetAddress(packet->src) || isInternetAddress(packet->dst)) internetBytes += size;
    }

    if (packet->vlan) vlans[std::to_string(*packet->vlan)] += size;

    countNames(*packet);
    updateDevices(*packet, when);
    detector.inspect(*packet, when);
}

void Stats::countNames(const Packet& p) {
    if (const auto* dns = std::get_if<Dns>(&p.message); dns && !dns->response) ++slot(domains, dns->name);
    if (const auto* tls = std::get_if<Tls>(&p.message); tls && !tls->serverName.empty()) ++slot(sites, tls->serverName);

    const auto* http = std::get_if<Http>(&p.message);
    if (!http) return;
    if (!http->host.empty()) ++slot(sites, http->host);
    if (http->status == 0) return;
    auto& server = slot(webServers, p.src);
    ++server.responses;
    if (http->status >= 500) ++server.serverErrors;
    else if (http->status >= 400) ++server.clientErrors;
}

void Stats::updateDevices(const Packet& p, std::time_t when) {
    if (const auto known = devices.find(p.src); known != devices.end()) {
        known->second.lastSeen = when;
        if (p.vlan) known->second.vlan = std::to_string(*p.vlan);
    }

    std::string ip, mac;
    if (const auto* arp = std::get_if<Arp>(&p.message)) {
        ip = p.src;
        mac = arp->mac;
    } else if (const auto* dhcp = std::get_if<Dhcp>(&p.message)) {
        mac = dhcp->clientMac;
        if (!dhcp->clientName.empty() && hasRoom(nameByMac_, mac)) nameByMac_[mac] = dhcp->clientName;
        if (dhcp->type == Dhcp::kAck) ip = dhcp->assignedIp;
    }
    if (ip.empty() || ip == "0.0.0.0" || !hasRoom(devices, ip)) return;

    const auto name = nameByMac_.find(mac);
    devices[ip] = {.mac = mac,
                   .name = name == nameByMac_.end() ? "" : name->second,
                   .vlan = p.vlan ? std::to_string(*p.vlan) : "",
                   .lastSeen = when};
}
