#include <format>

#include "report.h"

namespace {

std::string quote(std::string_view text) {
    std::string out = "\"";
    for (unsigned char c : text) {
        if (c == '"' || c == '\\') out += '\\';
        if (c < 0x20) out += std::format("\\u{:04x}", c);
        else out += c;
    }
    return out + '"';
}

template <class Items, class Format>
std::string list(const Items& items, Format format) {
    std::string out;
    for (const auto& item : items) out += (out.empty() ? "\n    " : ",\n    ") + format(item);
    return out.empty() ? "[]" : "[" + out + "\n  ]";
}

}  // namespace

std::string json(const Stats& stats, const View& view) {
    constexpr std::size_t kTop = 20;
    const auto field = [](const char* name, const std::string& value) { return std::format("  \"{}\": {}", name, value); };

    return "{\n" + field("source", quote(view.source)) + ",\n" +
           field("seconds", std::to_string(stats.duration())) + ",\n" +
           field("packets", std::to_string(stats.packets)) + ",\n" +
           field("bytes", std::to_string(stats.bytes)) + ",\n" +
           field("internet_bytes", std::to_string(stats.internetBytes)) + ",\n" +
           field("malformed", std::to_string(stats.malformed)) + ",\n" +
           field("dropped", std::to_string(view.dropped)) + ",\n" +
           field("services", list(topCounts(stats.services, kTop), [](const auto& s) {
                     return std::format(R"({{"name": {}, "bytes": {}}})", quote(s.first), s.second);
                 })) + ",\n" +
           field("vlans", list(topCounts(stats.vlans, kTop), [](const auto& v) {
                     return std::format(R"({{"id": {}, "bytes": {}}})", quote(v.first), v.second);
                 })) + ",\n" +
           field("domains", list(topCounts(stats.domains, kTop), [](const auto& d) {
                     return std::format(R"({{"name": {}, "queries": {}}})", quote(d.first), d.second);
                 })) + ",\n" +
           field("sites", list(topCounts(stats.sites, kTop), [](const auto& s) {
                     return std::format(R"({{"name": {}, "visits": {}}})", quote(s.first), s.second);
                 })) + ",\n" +
           field("web_servers", list(top(stats.webServers, kTop, [](const WebServer& w) { return w.errors(); }), [](const auto& w) {
                     return std::format(R"({{"address": {}, "answers": {}, "client_errors": {}, "server_errors": {}}})",
                                        quote(w.first), w.second.responses, w.second.clientErrors, w.second.serverErrors);
                 })) + ",\n" +
           field("devices", list(top(stats.devices, stats.devices.size(), [](const Device& d) { return d.lastSeen; }), [](const auto& d) {
                     return std::format(R"({{"address": {}, "mac": {}, "virtual_mac": {}, "name": {}, "vlan": {}, "last_seen": {}}})",
                                        quote(d.first), quote(d.second.mac), d.second.hasVirtualMac(), quote(d.second.name),
                                        quote(d.second.vlan), d.second.lastSeen);
                 })) + ",\n" +
           field("hosts", list(topHosts(stats, kTop), [](const auto& h) {
                     return std::format(R"({{"address": {}, "sent": {}, "received": {}}})", quote(h.first), h.second.sent, h.second.received);
                 })) + ",\n" +
           field("alerts", list(stats.detector.alerts, [](const Alert& a) {
                     return std::format(R"({{"time": {}, "kind": {}, "text": {}, "count": {}}})", a.when, quote(a.kind), quote(a.text), a.count);
                 })) + "\n}\n";
}
