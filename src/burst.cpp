#include "burst.h"

#include <algorithm>

#include "bounded.h"

bool BurstDetector::add(const std::string& key, const std::string& value, std::time_t when) {
    const auto expired = [when](const auto& entry) { return when - entry.second >= kWindow; };
    if (when - lastCleanup_ >= kWindow) {
        std::erase_if(lastSeen_, [&](auto& entry) { return std::ranges::all_of(entry.second, expired); });
        lastCleanup_ = when;
    }
    if (!hasRoom(lastSeen_, key)) return false;

    auto& values = lastSeen_[key];
    values[value] = when;
    if (values.size() >= threshold_) std::erase_if(values, expired);
    if (values.size() < threshold_) return false;
    values.clear();
    return true;
}
