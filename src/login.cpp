#include "login.h"

namespace {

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
    if (protocol == "SMTP") return line.starts_with("auth plain") || line.starts_with("auth login");
    return line.starts_with("pass ");
}

std::string_view loginProtocol(const Packet& p) {
    switch (p.dstPort) {
        case 21: return "FTP";
        case 23: return "Telnet";
        case 25:
        case 587: return "SMTP";
        case 110: return "POP3";
        case 143: return "IMAP";
        case 80:
        case 8080: return "HTTP";
        default: return std::holds_alternative<Http>(p.message) ? "HTTP" : "";
    }
}

}  // namespace

std::string_view cleartextLogin(const Packet& p) {
    const auto protocol = loginProtocol(p);
    if (protocol.empty() || protocol == "Telnet") return protocol;

    auto text = asText(p.payload);
    while (!text.empty()) {
        const auto line = takeLine(text);
        const bool httpBodyStarts = protocol == "HTTP" && line.empty();
        if (httpBodyStarts) break;
        if (isLoginLine(protocol, lower(line))) return protocol;
    }
    return {};
}
