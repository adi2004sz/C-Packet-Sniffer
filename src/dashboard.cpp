#include <algorithm>
#include <format>
#include <regex>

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
    const int filled = max ? int(double(value) / max * width + 0.5) : 0;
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

Lines box(const std::string& title, Lines rows, std::size_t height, int width) {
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

Lines domains(const Stats& stats, std::size_t rows, int width) {
    Lines out;
    for (const auto& [name, count] : topCounts(stats.domains, rows))
        out.push_back(std::format("{} {:>6}", fit(name, width - 11), count));
    return out;
}

Lines hosts(const Stats& stats, std::size_t rows, int width) {
    const auto top = topHosts(stats, rows);
    Lines out{paint(kDim, fit("address", 40) + std::format("{:>10} {:>10}", "sent", "received"))};
    for (const auto& [name, host] : top)
        out.push_back(std::format("{}{:>10} {:>10}  {}", fit(name, 40), human(host.sent), human(host.received),
                                  bar(host.total(), top.front().second.total(), width - 67)));
    return out;
}

Lines alerts(const Stats& stats, std::size_t rows) {
    if (stats.alerts.empty()) return {paint(kGreen, "✓ nothing suspicious so far")};
    auto recent = stats.alerts;
    std::ranges::stable_sort(recent, std::greater{}, &Alert::when);
    if (recent.size() > rows) recent.resize(rows);
    Lines out;
    for (const auto& a : recent)
        out.push_back(std::format("{} {} {}{}", paint(kDim, clock(a.when)), paint(kRed, "▲"), a.text,
                                  a.count > 1 ? paint(kDim, std::format("  x{}", a.count)) : ""));
    return out;
}

}  // namespace

std::string dashboard(const Stats& stats, const View& view) {
    const int width = std::clamp(view.width, 80, 140);
    const int left = width / 2, right = width - left;
    const std::size_t rows = std::clamp((view.height - 13) / 3, 3, 12);
    const auto seconds = stats.duration();
    const auto& history = stats.bytesPerSecond;
    const auto lastSecond = history.size() > 1 ? history[history.size() - 2] : 0;

    Lines lines{std::format("{}  {}  {:02}:{:02}:{:02}  {} packets  {}  {}  {}", paint(kBold, "SNIFFER"),
                            paint(kCyan, view.source), seconds / 3600, seconds / 60 % 60, seconds % 60, stats.packets,
                            human(stats.bytes), paint(view.dropped ? kYellow : kDim, std::format("{} dropped", view.dropped)),
                            paint(stats.alerts.empty() ? kGreen : kRed, std::format("{} alerts", stats.alerts.size())))};
    const auto append = [&](const Lines& more) { lines.insert(lines.end(), more.begin(), more.end()); };

    append(box(std::format("Traffic: {}/s (average {}/s)", human(lastSecond), human(seconds ? double(stats.bytes) / seconds : 0)),
               {sparkline(history, width - 4)}, 1, width));
    const auto servicesBox = box("Services", services(stats, rows, left), rows, left);
    const auto domainsBox = box("DNS lookups", domains(stats, rows, right), rows, right);
    for (std::size_t i = 0; i < servicesBox.size(); ++i) lines.push_back(servicesBox[i] + domainsBox[i]);
    append(box("Top hosts", hosts(stats, rows, width), rows + 1, width));
    append(box("Alerts", alerts(stats, rows), rows, width));

    std::string out;
    for (const auto& line : lines) out += line + "\n";
    return view.color ? out : std::regex_replace(out, std::regex("\033\\[[0-9;]*m"), "");
}
