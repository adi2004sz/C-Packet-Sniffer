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
           field("malformed", std::to_string(stats.malformed)) + ",\n" +
           field("dropped", std::to_string(view.dropped)) + ",\n" +
           field("services", list(topCounts(stats.services, kTop), [](const auto& s) {
                     return std::format(R"({{"name": {}, "bytes": {}}})", quote(s.first), s.second);
                 })) + ",\n" +
           field("domains", list(topCounts(stats.domains, kTop), [](const auto& d) {
                     return std::format(R"({{"name": {}, "queries": {}}})", quote(d.first), d.second);
                 })) + ",\n" +
           field("hosts", list(topHosts(stats, kTop), [](const auto& h) {
                     return std::format(R"({{"address": {}, "sent": {}, "received": {}}})", quote(h.first), h.second.sent, h.second.received);
                 })) + ",\n" +
           field("alerts", list(stats.detector.alerts, [](const Alert& a) {
                     return std::format(R"({{"time": {}, "kind": {}, "text": {}, "count": {}}})", a.when, quote(a.kind), quote(a.text), a.count);
                 })) + "\n}\n";
}
