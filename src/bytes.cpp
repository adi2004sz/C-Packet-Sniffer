#include "bytes.h"

#include <arpa/inet.h>

#include <algorithm>
#include <cctype>
#include <format>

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
