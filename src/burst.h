#pragma once

#include <ctime>
#include <string>
#include <unordered_map>

// Tells when a key was seen with many different values within one minute.
class BurstDetector {
public:
    static constexpr std::size_t kThreshold = 20;
    static constexpr std::time_t kWindow = 60;

    explicit BurstDetector(std::size_t threshold = kThreshold) : threshold_(threshold) {}
    bool add(const std::string& key, const std::string& value, std::time_t when);

private:
    std::size_t threshold_;
    std::unordered_map<std::string, std::unordered_map<std::string, std::time_t>> lastSeen_;
    std::time_t lastCleanup_ = 0;
};
