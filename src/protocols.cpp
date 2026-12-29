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

Message parseMessage(Protocol transport, std::uint16_t, std::uint16_t dstPort, Bytes payload) {
    if (transport == Protocol::Udp && dstPort == 53) return parseDns(payload);
    return {};
}
