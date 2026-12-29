#include "protocols.h"

namespace {

std::optional<std::string> readDnsName(Reader& in) {
    std::string name;
    while (const auto length = in.u8()) {
        if (length > 63 || name.size() + length > 253) return {};
        if (!name.empty()) name += '.';
        name += printable(in.bytes(length));
    }
    return in.ok() ? std::optional(name) : std::nullopt;
}

Message parseDns(Bytes data) {
    Reader in(data);
    in.skip(2);
    const auto flags = in.u16();
    const auto questions = in.u16();
    in.skip(6);
    const bool response = flags & 0x8000;
    const auto name = readDnsName(in);
    if (response || questions == 0 || !name || name->empty()) return {};
    return Dns{*name};
}

Message parseDhcp(Bytes data) {
    constexpr std::uint32_t kMagicCookie = 0x63825363;
    constexpr std::uint8_t kPad = 0, kHostName = 12, kMessageType = 53, kServer = 54, kEnd = 255;

    Dhcp out;
    Reader in(data);
    in.skip(16);
    out.assignedIp = ipText(in.bytes(4));
    in.skip(8);
    out.clientMac = macText(in.bytes(6));
    in.skip(10 + 64 + 128);
    if (in.u32() != kMagicCookie) return {};

    while (in.ok()) {
        const auto option = in.u8();
        if (option == kPad) continue;
        if (option == kEnd) break;
        const auto value = in.bytes(in.u8());
        if (option == kMessageType && value.size() == 1) out.type = value[0];
        if (option == kHostName) out.clientName = printable(value);
        if (option == kServer) out.server = ipText(value);
    }
    return in.ok() && out.type != 0 ? Message(out) : Message();
}

}  // namespace

Message parseIcmp(Bytes data, bool v6) {
    constexpr std::uint8_t kRedirect = 5, kRedirectV6 = 137;
    Reader in(data);
    const auto type = in.u8();
    in.skip(v6 ? 7 : 3);
    const auto gateway = in.bytes(v6 ? 16 : 4);
    if (!in.ok() || type != (v6 ? kRedirectV6 : kRedirect)) return {};
    return IcmpRedirect{ipText(gateway)};
}

Message parseMessage(Protocol transport, std::uint16_t srcPort, std::uint16_t dstPort, Bytes payload) {
    if (transport == Protocol::Udp && dstPort == 53) return parseDns(payload);
    if (transport == Protocol::Udp && (dstPort == 67 || srcPort == 67)) return parseDhcp(payload);
    return {};
}
