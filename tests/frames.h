#pragma once

#include <arpa/inet.h>

#include <ctime>
#include <initializer_list>
#include <string>
#include <vector>

// Builders for the raw frames used in the tests.
namespace frames {

using Frame = std::vector<std::uint8_t>;

inline Frame operator+(Frame a, const Frame& b) {
    a.insert(a.end(), b.begin(), b.end());
    return a;
}

inline Frame u16(std::size_t n) { return {std::uint8_t(n >> 8), std::uint8_t(n)}; }
inline Frame text(const std::string& s) { return {s.begin(), s.end()}; }

inline Frame ip(int family, const std::string& address) {
    Frame out(family == AF_INET ? 4 : 16);
    inet_pton(family, address.c_str(), out.data());
    return out;
}

inline Frame ethernet(std::uint16_t type, const Frame& body) { return Frame(12, 0xaa) + u16(type) + body; }

inline Frame withVlan(Frame frame, std::uint16_t type, std::uint16_t id) {
    const Frame tag = u16(type) + u16(id);
    frame.insert(frame.begin() + 12, tag.begin(), tag.end());
    return frame;
}

inline Frame ipv4(std::uint8_t protocol, const std::string& src, const std::string& dst, const Frame& body) {
    return ethernet(0x0800, Frame{0x45, 0} + u16(20 + body.size()) + Frame{0, 0, 0, 0, 64, protocol, 0, 0} +
                                ip(AF_INET, src) + ip(AF_INET, dst) + body);
}

inline Frame ipv6(std::uint8_t next, const std::string& src, const std::string& dst, const Frame& body) {
    return ethernet(0x86dd, Frame{0x60, 0, 0, 0} + u16(body.size()) + Frame{next, 64} + ip(AF_INET6, src) +
                                ip(AF_INET6, dst) + body);
}

inline constexpr std::uint8_t kSyn = 0x02, kAck = 0x10;

inline Frame tcp(std::uint16_t srcPort, std::uint16_t dstPort, std::uint8_t flags, const Frame& payload) {
    return u16(srcPort) + u16(dstPort) + Frame(8, 0) + Frame{0x50, flags} + Frame(6, 0) + payload;
}

inline Frame tcp(std::uint16_t srcPort, std::uint16_t dstPort, std::uint8_t flags, const std::string& payload = "") {
    return tcp(srcPort, dstPort, flags, text(payload));
}

inline Frame udp(std::uint16_t srcPort, std::uint16_t dstPort, const Frame& payload) {
    return u16(srcPort) + u16(dstPort) + u16(8 + payload.size()) + Frame(2, 0) + payload;
}

inline Frame dns(std::uint16_t flags, std::uint8_t type, std::initializer_list<std::string> labels) {
    Frame out = Frame{0, 1} + u16(flags) + Frame{0, 1, 0, 0, 0, 0, 0, 0};
    for (const auto& label : labels) out = out + Frame{std::uint8_t(label.size())} + text(label);
    return out + Frame{0, 0, type, 0, 1};
}

inline Frame dnsQuery(std::initializer_list<std::string> labels) { return dns(0x0100, 1, labels); }

inline Frame tlsRecord(std::uint8_t type, std::uint16_t version, const Frame& rest) {
    const Frame hello = u16(version) + Frame(32, 0) + rest;
    return Frame{22, 3, 1} + u16(hello.size() + 4) + Frame{type, 0} + u16(hello.size()) + hello;
}

inline Frame clientHello(const std::string& name) {
    const Frame serverName = Frame{0} + u16(name.size()) + text(name);
    const Frame extensions = Frame{0, 23, 0, 0, 0, 0} + u16(serverName.size() + 2) + u16(serverName.size()) + serverName;
    return tlsRecord(1, 0x0303, Frame{0, 0, 2, 0x13, 1, 1, 0} + u16(extensions.size()) + extensions);
}

inline Frame dhcp(std::uint8_t type, std::uint8_t lastMacByte, const std::string& assignedIp, const std::string& server,
                  const std::string& name = "") {
    Frame out = Frame(16, 0) + ip(AF_INET, assignedIp) + Frame(8, 0) + Frame{2, 0, 0, 0, 0, lastMacByte} +
                Frame(10 + 64 + 128, 0) + Frame{0x63, 0x82, 0x53, 0x63, 53, 1, type};
    if (!server.empty()) out = out + Frame{54, 4} + ip(AF_INET, server);
    if (!name.empty()) out = out + Frame{12, std::uint8_t(name.size())} + text(name);
    const bool fromServer = !server.empty();
    return ipv4(IPPROTO_UDP, fromServer ? server : "0.0.0.0", "255.255.255.255",
                udp(fromServer ? 67 : 68, fromServer ? 68 : 67, out + Frame{255}));
}

inline Frame ntp(std::uint8_t flags, std::uint8_t stratum, std::time_t time) {
    const auto seconds = std::uint32_t(time + 2'208'988'800);
    return Frame{flags, stratum} + Frame(38, 0) + u16(seconds >> 16) + u16(seconds & 0xffff) + Frame(4, 0);
}

inline Frame vrrp(const std::string& router, std::uint8_t id, const std::string& virtualIp) {
    return ipv4(112, router, "224.0.0.18", Frame{0x21, id, 100, 1, 0, 1, 0, 0} + ip(AF_INET, virtualIp));
}

inline Frame arpReply(std::uint8_t lastMacByte, const std::string& senderIp) {
    return ethernet(0x0806, Frame{0, 1, 8, 0, 6, 4, 0, 2, 2, 0, 0, 0, 0, lastMacByte} + ip(AF_INET, senderIp) +
                                Frame(6, 0) + ip(AF_INET, "10.0.0.99"));
}

}  // namespace frames
