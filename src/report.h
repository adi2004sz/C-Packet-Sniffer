#pragma once

#include <string>

#include "stats.h"

enum class Page { Overview, Alerts, Devices, Web };

struct View {
    std::string source;
    std::uint64_t dropped = 0;
    int width = 100, height = 40;
    bool color = false;
    Page page = Page::Overview;
};

std::string dashboard(const Stats& stats, const View& view);
std::string json(const Stats& stats, const View& view);
