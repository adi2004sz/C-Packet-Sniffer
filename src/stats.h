#pragma once

#include <algorithm>
#include <cstdint>
#include <ctime>
#include <deque>
#include <optional>
#include <set>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "packet.h"

struct Host {
    std::uint64_t sent = 0, received = 0;
    std::uint64_t total() const { return sent + received; }
};

struct Alert {
    std::time_t when;
    std::string kind, text;
    std::uint64_t count = 1;
};

class Stats {
public:
    static constexpr std::size_t kHistorySeconds = 120;
    static constexpr std::size_t kMaxTracked = 10'000;
    static constexpr std::size_t kMaxAlerts = 200;
    static constexpr std::size_t kScanPorts = 20;
    static constexpr std::time_t kScanWindow = 60;

    void add(const std::optional<Packet>& packet, std::size_t bytes, std::time_t when);
    void tick(std::time_t now);
    std::time_t duration() const { return bytesPerSecond.empty() ? 0 : last_ - first_ + 1; }

    std::uint64_t packets = 0, bytes = 0, malformed = 0;
    std::unordered_map<std::string, std::uint64_t> services, domains;
    std::unordered_map<std::string, Host> hosts;
    std::deque<std::uint64_t> bytesPerSecond;
    std::vector<Alert> alerts;

private:
    void checkCredentials(const Packet& p, std::time_t when);
    void checkPortScan(const Packet& p, std::time_t when);
    void checkArpSpoofing(const Packet& p, std::time_t when);
    void alert(std::string kind, std::string text, std::time_t when);

    std::time_t first_ = 0, last_ = 0, scanWindowStart_ = 0;
    std::unordered_map<std::string, std::set<std::uint16_t>> scannedPorts_;
    std::unordered_map<std::string, std::string> macByIp_;
};

template <class Map, class Weight>
auto top(const Map& map, std::size_t count, Weight weight) {
    std::vector<std::pair<std::string, typename Map::mapped_type>> items(map.begin(), map.end());
    count = std::min(count, items.size());
    std::partial_sort(items.begin(), items.begin() + count, items.end(), [&](const auto& a, const auto& b) {
        return std::pair(weight(b.second), a.first) < std::pair(weight(a.second), b.first);
    });
    items.resize(count);
    return items;
}

inline auto topCounts(const std::unordered_map<std::string, std::uint64_t>& map, std::size_t count) {
    return top(map, count, [](std::uint64_t n) { return n; });
}

inline auto topHosts(const Stats& stats, std::size_t count) {
    return top(stats.hosts, count, [](const Host& h) { return h.total(); });
}
