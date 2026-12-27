#pragma once

#include <string>

#include "stats.h"

struct View {
    std::string source;
    std::uint64_t dropped = 0;
    int width = 100, height = 40;
    bool color = false;
};

std::string dashboard(const Stats& stats, const View& view);
std::string json(const Stats& stats, const View& view);
