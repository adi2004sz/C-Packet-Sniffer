#pragma once

#include <string>

// Maps are capped so memory stays bounded on long captures.
inline constexpr std::size_t kMaxTracked = 10'000;

template <class Map>
bool hasRoom(const Map& map, const std::string& key) {
    return map.size() < kMaxTracked || map.contains(key);
}

template <class Map>
auto& slot(Map& map, const std::string& key) {
    return hasRoom(map, key) ? map[key] : map["(other)"];
}
