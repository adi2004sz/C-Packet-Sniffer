#pragma once

#include <algorithm>
#include <cstdint>
#include <ctime>
#include <deque>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include "detector.h"
#include "packet.h"

struct Host {
    std::uint64_t sent = 0, received = 0;
    std::uint64_t total() const { return sent + received; }
};

struct Device {
    std::string mac, name;
    std::string vlan;
    std::time_t lastSeen = 0;

    // Virtual machines and phones that hide their real address use locally administered MACs.
    bool hasVirtualMac() const { return mac.size() > 1 && std::string_view("2367abef").find(mac[1]) != std::string_view::npos; }
};

struct WebServer {
    std::uint64_t responses = 0, clientErrors = 0, serverErrors = 0;
    std::uint64_t errors() const { return clientErrors + serverErrors; }
};

using Counts = std::unordered_map<std::string, std::uint64_t>;

class Stats {
public:
    static constexpr std::size_t kHistorySeconds = 120;

    void add(const std::optional<Packet>& packet, std::size_t bytes, std::time_t when);
    void tick(std::time_t now);
    std::time_t duration() const { return bytesPerSecond.empty() ? 0 : last_ - first_ + 1; }

    std::uint64_t packets = 0, bytes = 0, internetBytes = 0, malformed = 0;
    Counts services, domains, sites, vlans;
    std::unordered_map<std::string, Host> hosts;
    std::unordered_map<std::string, Device> devices;  // by IP address
    std::unordered_map<std::string, WebServer> webServers;
    std::deque<std::uint64_t> bytesPerSecond;
    Detector detector;

private:
    void countNames(const Packet& packet);
    void updateDevices(const Packet& packet, std::time_t when);

    std::time_t first_ = 0, last_ = 0;
    std::unordered_map<std::string, std::string> nameByMac_;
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

inline auto topCounts(const Counts& counts, std::size_t count) {
    return top(counts, count, [](std::uint64_t n) { return n; });
}

inline auto topHosts(const Stats& stats, std::size_t count) {
    return top(stats.hosts, count, [](const Host& h) { return h.total(); });
}
