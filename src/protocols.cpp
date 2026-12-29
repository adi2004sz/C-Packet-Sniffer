#include "protocols.h"

#include <charconv>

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
    const auto name = readDnsName(in);
    const auto type = in.u16();
    if (!in.ok() || questions == 0 || !name || name->empty()) return {};
    return Dns{.name = *name, .type = type, .response = (flags & 0x8000) != 0, .result = flags & 0x000f};
}

Message parseHttp(Bytes data) {
    auto text = asText(data);
    const auto first = takeLine(text);
    if (first.starts_with("HTTP/1.") && first.size() >= 12) {
        Http out;
        std::from_chars(first.data() + 9, first.data() + 12, out.status);
        return out.status >= 100 ? Message(out) : Message();
    }
    if (first.find(" HTTP/1.") == first.npos) return {};

    while (!text.empty()) {
        const auto line = takeLine(text);
        if (line.empty()) break;
        if (!lower(line.substr(0, 5)).starts_with("host:")) continue;
        const auto start = line.find_first_not_of(' ', 5);
        if (start != line.npos) return Http{.host = printable(data.subspan(line.data() + start - asText(data).data(), line.size() - start))};
    }
    return Http{};
}

std::string readServerName(Reader& in) {
    constexpr std::uint16_t kServerNameExtension = 0;
    in.skip(in.u8());   // session id
    in.skip(in.u16());  // cipher suites
    in.skip(in.u8());   // compression methods
    in.skip(2);
    while (in.ok()) {
        const auto type = in.u16();
        const auto body = in.bytes(in.u16());
        if (type != kServerNameExtension || !in.ok()) continue;
        Reader names(body);
        names.skip(3);
        return printable(names.bytes(names.u16()));
    }
    return {};
}

Message parseTls(Bytes data) {
    constexpr std::uint8_t kHandshake = 22, kClientHello = 1, kServerHello = 2;
    Reader in(data);
    const auto record = in.u8();
    in.skip(4);
    const auto message = in.u8();
    in.skip(3);
    const auto version = in.u16();
    in.skip(32);
    if (!in.ok() || record != kHandshake) return {};
    if (message == kServerHello) return Tls{.version = version};
    if (message == kClientHello) return Tls{.serverName = readServerName(in)};
    return {};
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
    const auto uses = [&](std::uint16_t port) { return srcPort == port || dstPort == port; };
    if (transport == Protocol::Udp) {
        if (uses(53)) return parseDns(payload);
        if (uses(67)) return parseDhcp(payload);
        return {};
    }
    if (payload.empty()) return {};
    if (uses(53)) return parseDns(payload.subspan(std::min<std::size_t>(2, payload.size())));  // skip the length
    if (payload[0] == 22) return parseTls(payload);
    return parseHttp(payload);
}
