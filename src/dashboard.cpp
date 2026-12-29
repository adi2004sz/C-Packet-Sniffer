#include <algorithm>
#include <cmath>
#include <format>
#include <regex>
#include <set>

#include "report.h"

namespace {

using Lines = std::vector<std::string>;

constexpr auto kReset = "\033[0m", kBold = "\033[1m", kDim = "\033[2m", kRed = "\033[31m", kGreen = "\033[32m",
               kYellow = "\033[33m", kCyan = "\033[36m";

std::string paint(std::string_view color, std::string_view text) { return std::format("{}{}{}", color, text, kReset); }

std::string repeat(std::string_view text, int times) {
    std::string out;
    while (times-- > 0) out += text;
    return out;
}

// Cuts or pads to an exact number of columns, skipping color codes and UTF-8 continuation bytes.
std::string fit(std::string_view text, int width) {
    std::string out;
    int used = 0;
    for (std::size_t i = 0; i < text.size(); ++i) {
        if (text[i] == '\033') {
            const auto end = text.find('m', i);
            out += text.substr(i, end - i + 1);
            i = end;
            continue;
        }
        if ((text[i] & 0xc0) != 0x80) ++used;
        if (used <= width) out += text[i];
    }
    return out + std::string(std::max(0, width - used), ' ');
}

std::string human(double bytes) {
    constexpr const char* units[] = {"B", "kB", "MB", "GB", "TB"};
    int unit = 0;
    while (bytes >= 1000 && unit < 4) bytes /= 1000, ++unit;
    return std::format("{:.{}f} {}", bytes, unit ? 1 : 0, units[unit]);
}

std::string clock(std::time_t when) {
    char text[16];
    std::tm local{};
    localtime_r(&when, &local);
    std::strftime(text, sizeof text, "%H:%M:%S", &local);
    return text;
}

std::string bar(std::uint64_t value, std::uint64_t max, int width) {
    const int filled = max ? int(std::lround(double(value) / max * width)) : 0;
    return paint(kCyan, repeat("█", filled)) + paint(kDim, repeat("░", width - filled));
}

std::string sparkline(const std::deque<std::uint64_t>& values, std::size_t width) {
    constexpr const char* levels[] = {"▁", "▂", "▃", "▄", "▅", "▆", "▇", "█"};
    const auto begin = values.end() - std::min(width, values.size());
    const auto peak = begin == values.end() ? 0 : *std::max_element(begin, values.end());
    std::string out;
    for (auto it = begin; it != values.end(); ++it) out += levels[peak ? int(double(*it) / peak * 7) : 0];
    return paint(kGreen, out);
}

Lines box(std::string title, Lines rows, std::size_t height, int width) {
    title.resize(std::min<std::size_t>(title.size(), width - 6));
    rows.resize(height);
    Lines out{std::format("╭─ {} {}╮", paint(kBold, title), repeat("─", width - 5 - int(title.size())))};
    for (const auto& row : rows) out.push_back("│ " + fit(row, width - 4) + " │");
    out.push_back("╰" + repeat("─", width - 2) + "╯");
    return out;
}

Lines services(const Stats& stats, std::size_t rows, int width) {
    Lines out;
    for (const auto& [name, bytes] : topCounts(stats.services, rows))
        out.push_back(std::format("{} {} {:>8}", fit(name, 10), bar(bytes, stats.bytes, width - 24), human(bytes)));
    return out;
}

Lines counts(const Counts& counts, std::size_t rows, int width) {
    Lines out;
    for (const auto& [name, count] : topCounts(counts, rows))
        out.push_back(std::format("{} {:>6}", fit(name, width - 11), count));
    return out;
}

Lines devices(const Stats& stats, std::size_t rows, int width) {
    const int nameWidth = width - 65;
    Lines out{paint(kDim, std::format("{:<16}{:<19}{:<9}{}{:<6}{}", "address", "MAC", "type", fit("name", nameWidth), "VLAN", "last seen"))};
    for (const auto& [ip, d] : top(stats.devices, rows, [](const Device& d) { return d.lastSeen; }))
        out.push_back(std::format("{} {:<19}{:<9}{}{:<6}{}", fit(ip, 15), d.mac, d.hasVirtualMac() ? "virtual" : "real",
                                  fit(d.name, nameWidth), d.vlan, clock(d.lastSeen)));
    return out;
}

Lines webServers(const Stats& stats, std::size_t rows, int width) {
    const int nameWidth = width - 31;
    Lines out{paint(kDim, fit("address", nameWidth) + std::format("{:>9}{:>9}{:>9}", "answers", "4xx", "5xx"))};
    for (const auto& [ip, server] : top(stats.webServers, rows, [](const WebServer& w) { return std::pair(w.errors(), w.responses); }))
        out.push_back(std::format("{}{:>9}{:>9}{}", fit(ip, nameWidth), server.responses, server.clientErrors,
                                  paint(server.serverErrors ? kRed : kReset, std::format("{:>9}", server.serverErrors))));
    return out;
}

Lines vlans(const Stats& stats, std::size_t rows, int width) {
    Lines out;
    for (const auto& [id, bytes] : topCounts(stats.vlans, rows))
        out.push_back(std::format("VLAN {:<6} {} {:>8}", id, bar(bytes, stats.bytes, width - 25), human(bytes)));
    return out;
}

Lines hosts(const Stats& stats, std::size_t rows, int width) {
    const auto top = topHosts(stats, rows);
    const int nameWidth = std::min(40, width - 26);
    Lines out{paint(kDim, fit("address", nameWidth) + std::format("{:>10} {:>10}", "sent", "received"))};
    for (const auto& [name, host] : top)
        out.push_back(std::format("{}{:>10} {:>10}  {}", fit(name, nameWidth), human(host.sent), human(host.received),
                                  bar(host.total(), top.front().second.total(), width - 67)));
    return out;
}

Lines alerts(const Stats& stats, std::size_t rows) {
    if (stats.detector.alerts.empty()) return {paint(kGreen, "✓ nothing suspicious so far")};
    auto recent = stats.detector.alerts;
    std::ranges::stable_sort(recent, std::greater{}, &Alert::when);

    // The latest alert of each kind comes first, so a flood of one kind cannot hide the others.
    std::set<std::string> seen;
    std::vector<Alert> ordered, repeated;
    for (const auto& a : recent) (seen.insert(a.kind).second ? ordered : repeated).push_back(a);
    ordered.insert(ordered.end(), repeated.begin(), repeated.end());
    ordered.resize(std::min(rows, ordered.size()));

    Lines out;
    for (const auto& a : ordered)
        out.push_back(std::format("{} {} {}{}", paint(kDim, clock(a.when)), paint(kRed, "▲"), a.text,
                                  a.count > 1 ? paint(kDim, std::format("  x{}", a.count)) : ""));
    return out;
}

// Stacks boxes by importance and skips those that do not fit the terminal.
class Layout {
public:
    explicit Layout(const View& view) : width(std::clamp(view.width, 40, 140)), sideBySide(width >= 80), height_(view.height) {}

    void add(const Lines& more) {
        if (int(lines_.size() + more.size()) < height_) lines_.insert(lines_.end(), more.begin(), more.end());
    }
    void addPair(Lines left, const Lines& right) {
        if (sideBySide)
            for (std::size_t i = 0; i < left.size(); ++i) left[i] += right[i];
        add(left);
        if (!sideBySide) add(right);
    }
    int leftWidth() const { return sideBySide ? width / 2 : width; }
    int rightWidth() const { return sideBySide ? width - width / 2 : width; }
    std::size_t rowsLeft(int borders) const { return std::max(1, height_ - 1 - int(lines_.size()) - borders); }

    std::string text() const {
        std::string out;
        for (const auto& line : lines_) out += line + "\n";
        return out;
    }

    const int width;
    const bool sideBySide;

private:
    int height_;
    Lines lines_;
};

std::string header(const Stats& stats, const View& view) {
    const auto warning = [](std::uint64_t count, const char* name) {
        return count ? paint(kYellow, std::format("{} {}  ", count, name)) : "";
    };
    const auto seconds = stats.duration();
    const auto alertCount = stats.detector.alerts.size();
    return std::format("{}  {}  {:02}:{:02}:{:02}  {} packets  {}  {}{}{}", paint(kBold, "SNIFFER"),
                       paint(alertCount ? kRed : kGreen, std::format("{} alerts", alertCount)), seconds / 3600, seconds / 60 % 60,
                       seconds % 60, stats.packets, human(stats.bytes), warning(view.dropped, "dropped"),
                       warning(stats.malformed, "malformed"), paint(kCyan, view.source));
}

std::string alertTitle(const Stats& stats, std::size_t rows) {
    const auto total = stats.detector.alerts.size();
    return total > rows ? std::format("Alerts: {} of {}", rows, total) : "Alerts";
}

void overviewPage(Layout& page, const Stats& stats, const View& view) {
    const std::size_t rows = std::clamp(page.sideBySide ? (view.height - 12) / 3 : (view.height - 14) / 4, 3, 12);
    const std::size_t alertRows = std::max<std::size_t>(rows, 4);
    const auto seconds = stats.duration();
    const auto& history = stats.bytesPerSecond;
    const auto lastSecond = history.size() > 1 ? history[history.size() - 2] : 0;
    const auto title = std::format("Traffic: {}/s (average {}/s), {}% Internet", human(lastSecond),
                                   human(seconds ? double(stats.bytes) / seconds : 0),
                                   stats.bytes ? stats.internetBytes * 100 / stats.bytes : 0);

    page.add(box(alertTitle(stats, alertRows), alerts(stats, alertRows), alertRows, page.width));
    page.add(box(title, {sparkline(history, page.width - 4)}, 1, page.width));
    page.addPair(box("Services", services(stats, rows, page.leftWidth()), rows, page.leftWidth()),
                 box("DNS lookups", counts(stats.domains, rows, page.rightWidth()), rows, page.rightWidth()));
    page.add(box("Top hosts", hosts(stats, rows, page.width), rows + 1, page.width));
}

void alertsPage(Layout& page, const Stats& stats) {
    const auto rows = std::clamp<std::size_t>(stats.detector.alerts.size(), 1, page.rowsLeft(2));
    page.add(box(alertTitle(stats, rows), alerts(stats, rows), rows, page.width));
}

void devicesPage(Layout& page, const Stats& stats) {
    const std::size_t vlanRows = std::min<std::size_t>(stats.vlans.size(), 5);
    const bool roomForBoth = page.rowsLeft(0) > vlanRows + 10;
    if (vlanRows && roomForBoth) page.add(box("Traffic per VLAN", vlans(stats, vlanRows, page.width), vlanRows, page.width));
    const auto rows = std::clamp<std::size_t>(stats.devices.size(), 1, page.rowsLeft(3));
    page.add(box(std::format("Devices: {}", stats.devices.size()), devices(stats, rows, page.width), rows + 1, page.width));
}

void webPage(Layout& page, const Stats& stats) {
    const auto room = page.sideBySide ? page.rowsLeft(3) : std::max<std::size_t>(1, page.rowsLeft(6) / 2);
    const auto rows = std::clamp<std::size_t>(std::max(stats.sites.size(), stats.webServers.size()), 1, room);
    page.addPair(box("Sites visited", counts(stats.sites, rows, page.leftWidth()), rows + 1, page.leftWidth()),
                 box("Web servers", webServers(stats, rows, page.rightWidth()), rows + 1, page.rightWidth()));
}

}  // namespace

std::string dashboard(const Stats& stats, const View& view) {
    Layout page(view);
    page.add({fit(header(stats, view), page.width)});
    switch (view.page) {
        case Page::Overview: overviewPage(page, stats, view); break;
        case Page::Alerts: alertsPage(page, stats); break;
        case Page::Devices: devicesPage(page, stats); break;
        case Page::Web: webPage(page, stats); break;
    }
    return view.color ? page.text() : std::regex_replace(page.text(), std::regex("\033\\[[0-9;]*m"), "");
}
