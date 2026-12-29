#include "packet.h"

#include <arpa/inet.h>
#include <netinet/tcp.h>

#include <algorithm>
#include <cctype>
#include <format>

namespace {

constexpr std::uint16_t kIpv4 = 0x0800, kArp = 0x0806, kIpv6 = 0x86dd, kVlan = 0x8100, kQinQ = 0x88a8;

std::uint16_t u16(Bytes b, std::size_t at) { return b[at] << 8 | b[at + 1]; }

std::string address(int family, Bytes b) {
    char text[INET6_ADDRSTRLEN];
    return inet_ntop(family, b.data(), text, sizeof text);
}

Protocol toProtocol(std::uint8_t number) {
    switch (number) {
        case IPPROTO_TCP: return Protocol::Tcp;
        case IPPROTO_UDP: return Protocol::Udp;
        case IPPROTO_ICMP:
        case IPPROTO_ICMPV6: return Protocol::Icmp;
        default: return Protocol::Other;
    }
}

// Unprintable bytes are replaced so a hostile name cannot inject terminal escape codes.
std::string dnsQuestion(Bytes dns) {
    const bool isQuery = dns.size() > 12 && !(dns[2] & 0x80) && u16(dns, 4) > 0;
    if (!isQuery) return {};

    std::string name;
    std::size_t at = 12;
    while (at < dns.size() && dns[at] != 0) {
        const std::size_t length = dns[at++];
        if (length > 63 || at + length > dns.size() || name.size() + length > 253) return {};
        if (!name.empty()) name += '.';
        for (auto c : dns.subspan(at, length)) name += std::isgraph(c) ? char(std::tolower(c)) : '?';
        at += length;
    }
    return at < dns.size() ? name : std::string{};
}

bool parseTransport(Packet& p, Bytes b) {
    if (p.protocol != Protocol::Tcp && p.protocol != Protocol::Udp) return true;

    if (b.size() < 4) return false;
    p.srcPort = u16(b, 0);
    p.dstPort = u16(b, 2);

    const bool tcp = p.protocol == Protocol::Tcp;
    if (b.size() < (tcp ? 20 : 8)) return false;
    const std::size_t header = tcp ? (b[12] >> 4) * 4 : 8;
    if (header < (tcp ? 20 : 8) || header > b.size()) return false;

    p.payload = b.subspan(header);
    if (tcp) p.opensConnection = (b[13] & (TH_SYN | TH_ACK)) == TH_SYN;
    if (!tcp && p.dstPort == 53) p.dnsQuery = dnsQuestion(p.payload);
    return true;
}

std::optional<Packet> parseIpv4(Bytes b, bool cutByCapture) {
    if (b.size() < 20 || b[0] >> 4 != 4) return {};
    const std::size_t header = (b[0] & 0x0f) * 4;
    if (header < 20 || header > b.size()) return {};

    // Short frames are padded, so trust the IP length. It is 0 with TCP segmentation offload.
    const std::size_t total = u16(b, 2);
    if (total != 0 && total < header) return {};
    if (total != 0) b = b.first(std::min(b.size(), total));

    Packet p{.protocol = toProtocol(b[9]),
             .src = address(AF_INET, b.subspan(12)),
             .dst = address(AF_INET, b.subspan(16))};
    const bool firstFragment = (u16(b, 6) & 0x1fff) == 0;
    if (firstFragment && !parseTransport(p, b.subspan(header)) && !cutByCapture) return {};
    return p;
}

std::optional<Packet> parseIpv6(Bytes b, bool cutByCapture) {
    if (b.size() < 40 || b[0] >> 4 != 6) return {};
    const std::size_t length = u16(b, 4);
    std::uint8_t next = b[6];
    Packet p{.src = address(AF_INET6, b.subspan(8)), .dst = address(AF_INET6, b.subspan(24))};

    b = b.subspan(40);
    if (length != 0) b = b.first(std::min(b.size(), length));

    bool firstFragment = true;
    while (next == IPPROTO_HOPOPTS || next == IPPROTO_ROUTING || next == IPPROTO_DSTOPTS || next == IPPROTO_FRAGMENT) {
        if (b.size() < 8) return {};
        const bool fragment = next == IPPROTO_FRAGMENT;
        const std::size_t header = fragment ? 8 : (b[1] + 1) * 8;
        if (header > b.size()) return {};
        next = b[0];
        if (fragment && u16(b, 2) >> 3 != 0) {
            firstFragment = false;
            break;
        }
        b = b.subspan(header);
    }

    p.protocol = toProtocol(next);
    if (firstFragment && !parseTransport(p, b) && !cutByCapture) return {};
    return p;
}

std::optional<Packet> parseArp(Bytes b) {
    if (b.size() < 28 || u16(b, 0) != 1 || u16(b, 2) != kIpv4) return {};
    return Packet{.protocol = Protocol::Arp,
                  .src = address(AF_INET, b.subspan(14)),
                  .dst = address(AF_INET, b.subspan(24)),
                  .arpMac = std::format("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", b[8], b[9], b[10], b[11], b[12], b[13])};
}

}  // namespace

std::optional<Packet> parse(Bytes frame, bool cutByCapture) {
    if (frame.size() < 14) return {};
    std::uint16_t type = u16(frame, 12);
    Bytes rest = frame.subspan(14);

    while (type == kVlan || type == kQinQ) {
        if (rest.size() < 4) return {};
        type = u16(rest, 2);
        rest = rest.subspan(4);
    }

    switch (type) {
        case kIpv4: return parseIpv4(rest, cutByCapture);
        case kIpv6: return parseIpv6(rest, cutByCapture);
        case kArp:
            if (cutByCapture && rest.size() < 28) return Packet{.protocol = Protocol::Arp};
            return parseArp(rest);
        default: return Packet{};
    }
}
