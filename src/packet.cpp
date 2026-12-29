#include "packet.h"

#include <netinet/in.h>
#include <netinet/tcp.h>

#include <algorithm>

namespace {

constexpr std::uint16_t kIpv4 = 0x0800, kArp = 0x0806, kIpv6 = 0x86dd, kVlan = 0x8100, kQinQ = 0x88a8;
constexpr std::uint8_t kVrrp = 112;

std::uint16_t u16(Bytes b, std::size_t at) { return b[at] << 8 | b[at + 1]; }

Protocol toProtocol(std::uint8_t number) {
    switch (number) {
        case IPPROTO_TCP: return Protocol::Tcp;
        case IPPROTO_UDP: return Protocol::Udp;
        case IPPROTO_ICMP:
        case IPPROTO_ICMPV6: return Protocol::Icmp;
        default: return Protocol::Other;
    }
}

bool parseTransport(Packet& p, Bytes b) {
    if (p.protocol == Protocol::Icmp) p.message = parseIcmp(b, p.ipProtocol == IPPROTO_ICMPV6);
    if (p.ipProtocol == kVrrp && p.src.find(':') == p.src.npos) p.message = parseVrrp(b);
    if (p.protocol != Protocol::Tcp && p.protocol != Protocol::Udp) return true;

    if (b.size() < 4) return false;
    p.srcPort = u16(b, 0);
    p.dstPort = u16(b, 2);

    const bool tcp = p.protocol == Protocol::Tcp;
    if (b.size() < (tcp ? 20 : 8)) return false;
    const std::size_t header = tcp ? (b[12] >> 4) * 4 : 8;
    if (header < (tcp ? 20 : 8) || header > b.size()) return false;

    p.payload = b.subspan(header);
    const auto handshake = tcp ? b[13] & (TH_SYN | TH_ACK) : 0;
    p.opensConnection = handshake == TH_SYN;
    p.acceptsConnection = handshake == (TH_SYN | TH_ACK);
    p.message = parseMessage(p.protocol, p.srcPort, p.dstPort, p.payload);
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
             .ipProtocol = b[9],
             .src = ipText(b.subspan(12, 4)),
             .dst = ipText(b.subspan(16, 4))};
    const bool firstFragment = (u16(b, 6) & 0x1fff) == 0;
    if (firstFragment && !parseTransport(p, b.subspan(header)) && !cutByCapture) return {};
    return p;
}

std::optional<Packet> parseIpv6(Bytes b, bool cutByCapture) {
    if (b.size() < 40 || b[0] >> 4 != 6) return {};
    const std::size_t length = u16(b, 4);
    std::uint8_t next = b[6];
    Packet p{.src = ipText(b.subspan(8, 16)), .dst = ipText(b.subspan(24, 16))};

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
    p.ipProtocol = next;
    if (firstFragment && !parseTransport(p, b) && !cutByCapture) return {};
    return p;
}

std::optional<Packet> parseArp(Bytes b) {
    if (b.size() < 28 || u16(b, 0) != 1 || u16(b, 2) != kIpv4) return {};
    return Packet{.protocol = Protocol::Arp,
                  .src = ipText(b.subspan(14, 4)),
                  .dst = ipText(b.subspan(24, 4)),
                  .message = Arp{macText(b.subspan(8, 6))}};
}

std::optional<Packet> parseNetwork(std::uint16_t type, Bytes b, bool cutByCapture) {
    switch (type) {
        case kIpv4: return parseIpv4(b, cutByCapture);
        case kIpv6: return parseIpv6(b, cutByCapture);
        case kArp: return cutByCapture && b.size() < 28 ? Packet{.protocol = Protocol::Arp} : parseArp(b);
        default: return Packet{};
    }
}

}  // namespace

std::optional<Packet> parse(Bytes frame, bool cutByCapture) {
    Reader in(frame);
    in.skip(6);
    const auto srcMac = in.bytes(6);
    auto type = in.u16();

    // QinQ is a legitimate outer tag. Two ordinary tags are how VLAN hopping works.
    std::optional<std::uint16_t> vlan;
    bool doubleTagged = false;
    while (type == kVlan || type == kQinQ) {
        const auto id = in.u16() & 0x0fff;
        const auto next = in.u16();
        if (!vlan) vlan = id;
        doubleTagged |= type == kVlan && next == kVlan;
        type = next;
    }
    if (!in.ok()) return {};

    auto packet = parseNetwork(type, in.rest(), cutByCapture);
    if (packet) {
        packet->srcMac = macText(srcMac);
        packet->vlan = vlan;
        packet->doubleTagged = doubleTagged;
    }
    return packet;
}
