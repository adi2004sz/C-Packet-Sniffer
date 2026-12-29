#include "login.h"

#include <algorithm>
#include <cctype>
#include <string>

namespace {

std::string lower(std::string_view text) {
    std::string out(text);
    for (char& c : out) c = char(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

bool isLoginLine(std::string_view protocol, std::string_view line) {
    if (protocol == "IMAP") {
        const auto tagEnd = line.find(' ');
        return tagEnd != line.npos && line.substr(tagEnd + 1).starts_with("login ");
    }
    if (protocol == "HTTP") {
        const auto colon = line.find(':');
        const auto name = line.substr(0, colon);
        if (colon == line.npos || (name != "authorization" && name != "proxy-authorization")) return false;
        const auto value = line.find_first_not_of(" \t", colon + 1);
        return value != line.npos && line.substr(value).starts_with("basic ");
    }
    return line.starts_with("pass ");
}

std::string_view loginProtocol(std::uint16_t port, std::string_view text) {
    switch (port) {
        case 21: return "FTP";
        case 23: return "Telnet";
        case 110: return "POP3";
        case 143: return "IMAP";
        case 80:
        case 8080: return "HTTP";
        default: return text.substr(0, text.find('\n')).find(" HTTP/1.") != text.npos ? "HTTP" : "";
    }
}

}  // namespace

std::string_view cleartextLogin(const Packet& p) {
    std::string_view text(reinterpret_cast<const char*>(p.payload.data()), p.payload.size());
    const auto protocol = loginProtocol(p.dstPort, text);
    if (protocol.empty() || protocol == "Telnet") return protocol;

    while (!text.empty()) {
        const auto line = text.substr(0, text.find('\n'));
        text.remove_prefix(std::min(text.size(), line.size() + 1));
        const bool httpBodyStarts = protocol == "HTTP" && (line.empty() || line == "\r");
        if (httpBodyStarts) break;
        if (isLoginLine(protocol, lower(line))) return protocol;
    }
    return {};
}
