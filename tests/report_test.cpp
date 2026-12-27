#include "report.h"

#include <gtest/gtest.h>

#include <sstream>

namespace {

int columns(const std::string& line) {
    return std::ranges::count_if(line, [](char c) { return (c & 0xc0) != 0x80; });
}

Stats sampleStats() {
    Stats stats;
    stats.add(Packet{.protocol = Protocol::Tcp, .src = "10.0.0.1", .dst = "2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff", .dstPort = 443}, 1500, 1'700'000'000);
    stats.add(Packet{.protocol = Protocol::Udp, .src = "10.0.0.1", .dst = "10.0.0.53", .dstPort = 53, .dnsQuery = std::string(200, 'a')}, 80, 1'700'000'001);
    return stats;
}

}  // namespace

TEST(Dashboard, EveryBoxLineHasTheRequestedWidth) {
    for (int width : {80, 101, 140}) {
        std::istringstream lines(dashboard(sampleStats(), {.source = "eth0", .width = width}));
        std::string line;
        std::getline(lines, line);
        while (std::getline(lines, line)) EXPECT_EQ(columns(line), width) << line;
    }
}

TEST(Dashboard, FitsAStandardTerminal) {
    const auto text = dashboard(sampleStats(), {.source = "eth0", .width = 80, .height = 24});
    EXPECT_LE(std::ranges::count(text, '\n'), 23);
}

TEST(Dashboard, ColorIsOptional) {
    EXPECT_EQ(dashboard(sampleStats(), {.source = "eth0"}).find('\033'), std::string::npos);
    EXPECT_NE(dashboard(sampleStats(), {.source = "eth0", .color = true}).find('\033'), std::string::npos);
}

TEST(Dashboard, HandlesNoTraffic) { EXPECT_NE(dashboard({}, {.source = "eth0"}).find("nothing suspicious"), std::string::npos); }

TEST(Json, EscapesText) {
    EXPECT_NE(json({}, {.source = "a\"b\\c\n"}).find(R"("a\"b\\c\u000a")"), std::string::npos);
}
