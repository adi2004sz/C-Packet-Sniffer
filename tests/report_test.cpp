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
    stats.add(Packet{.protocol = Protocol::Udp, .src = "10.0.0.1", .dst = "10.0.0.53", .dstPort = 53, .message = Dns{std::string(200, 'a')}}, 80, 1'700'000'001);
    stats.devices["10.0.0.20"] = {.mac = "02:00:00:00:00:07", .name = std::string(80, 'n'), .vlan = "4094", .lastSeen = 1};
    stats.sites[std::string(200, 's')] = 3;
    stats.webServers["2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff"] = {.responses = 9, .clientErrors = 1, .serverErrors = 2};
    stats.vlans["4094"] = 80;
    return stats;
}

constexpr Page kPages[] = {Page::Overview, Page::Alerts, Page::Devices, Page::Web};

}  // namespace

TEST(Dashboard, EveryLineHasTheRequestedWidth) {
    for (auto page : kPages)
        for (int width : {40, 60, 80, 101, 140}) {
            std::istringstream lines(
                dashboard(sampleStats(), {.source = std::string(200, 'x'), .width = width, .height = 60, .page = page}));
            for (std::string line; std::getline(lines, line);) EXPECT_EQ(columns(line), width) << line;
        }
}

TEST(Dashboard, FitsTheTerminalAndKeepsTheMainBoxVisible) {
    for (auto page : kPages)
        for (int width : {40, 80, 140})
            for (int height = 8; height <= 60; ++height) {
                const auto text = dashboard(sampleStats(), {.source = "eth0", .width = width, .height = height, .page = page});
                EXPECT_LT(std::ranges::count(text, '\n'), height);
                const auto* title = page == Page::Web ? "Sites visited" : page == Page::Devices ? "Devices: 1" : "Alerts";
                EXPECT_NE(text.find(title), std::string::npos) << width << "x" << height;
            }
}

TEST(Dashboard, ShowsEverythingOnAStandardTerminal) {
    EXPECT_NE(dashboard(sampleStats(), {.source = "eth0", .width = 80, .height = 24}).find("Top hosts"), std::string::npos);
}

TEST(Dashboard, ShowsEveryKindOfAlertDuringAFlood) {
    Stats stats;
    stats.detector.alerts.push_back({1, "arp-change", "gateway moved"});
    for (int i = 0; i < 50; ++i) stats.detector.alerts.push_back({100 + i, "cleartext-login", "login " + std::to_string(i)});
    EXPECT_NE(dashboard(stats, {.width = 80, .height = 24}).find("gateway moved"), std::string::npos);
}

TEST(Dashboard, ShowsMalformedPackets) {
    Stats stats;
    stats.add({}, 10, 1);
    EXPECT_NE(dashboard(stats, {.source = "eth0"}).find("1 malformed"), std::string::npos);
}

TEST(Dashboard, ColorIsOptional) {
    EXPECT_EQ(dashboard(sampleStats(), {.source = "eth0"}).find('\033'), std::string::npos);
    EXPECT_NE(dashboard(sampleStats(), {.source = "eth0", .color = true}).find('\033'), std::string::npos);
}

TEST(Dashboard, HandlesNoTraffic) { EXPECT_NE(dashboard({}, {.source = "eth0"}).find("nothing suspicious"), std::string::npos); }

TEST(Json, EscapesText) {
    EXPECT_NE(json({}, {.source = "a\"b\\c\n"}).find(R"("a\"b\\c\u000a")"), std::string::npos);
}
