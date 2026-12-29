#include "bytes.h"

#include <arpa/inet.h>

#include <algorithm>
#include <cctype>
#include <format>

namespace {

bool isInternetV4(std::uint32_t ip) {
    struct Range {
        std::uint32_t network;
        int bits;
    };
    constexpr Range kNotOnInternet[] = {
        {0x00000000, 8},   // 0.0.0.0/8 this network
        {0x0a000000, 8},   // 10.0.0.0/8 private
        {0x64400000, 10},  // 100.64.0.0/10 provider NAT
        {0x7f000000, 8},   // 127.0.0.0/8 loopback
        {0xa9fe0000, 16},  // 169.254.0.0/16 link-local
        {0xac100000, 12},  // 172.16.0.0/12 private
        {0xc0a80000, 16},  // 192.168.0.0/16 private
        {0xe0000000, 3},   // 224.0.0.0/3 multicast, reserved and broadcast
    };
    return std::ranges::none_of(kNotOnInternet, [ip](const Range& r) { return (ip ^ r.network) >> (32 - r.bits) == 0; });
}

}  // namespace

std::string printable(Bytes text) {
    std::string out;
    for (auto c : text) out += std::isgraph(c) ? char(std::tolower(c)) : '?';
    return out;
}

std::string_view asText(Bytes data) { return {reinterpret_cast<const char*>(data.data()), data.size()}; }

std::string lower(std::string_view text) {
    std::string out(text);
    for (char& c : out) c = char(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

std::string_view takeLine(std::string_view& text) {
    auto line = text.substr(0, text.find('\n'));
    text.remove_prefix(std::min(text.size(), line.size() + 1));
    if (line.ends_with('\r')) line.remove_suffix(1);
    return line;
}

std::string macText(Bytes mac) {
    if (mac.size() < 6) return {};
    return std::format("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

std::string ipText(Bytes address) {
    if (address.size() != 4 && address.size() != 16) return {};
    char text[INET6_ADDRSTRLEN];
    return inet_ntop(address.size() == 4 ? AF_INET : AF_INET6, address.data(), text, sizeof text);
}

bool isInternetAddress(const std::string& ip) {
    in_addr v4;
    if (inet_pton(AF_INET, ip.c_str(), &v4) == 1) return isInternetV4(ntohl(v4.s_addr));

    // 2000::/3 holds every IPv6 address given out for the Internet so far.
    in6_addr v6;
    return inet_pton(AF_INET6, ip.c_str(), &v6) == 1 && v6.s6_addr[0] >> 5 == 1;
}
