#include "stats.h"

#include <gtest/gtest.h>

#include "bounded.h"
#include "frames.h"

using namespace frames;

namespace {

constexpr std::time_t kNow = 1'700'000'000;

struct StatsTest : testing::Test {
    Stats stats;

    void see(const Frame& frame, std::time_t when = kNow) { stats.add(parse(frame), frame.size(), when); }

    void send(std::uint16_t port, const std::string& payload) {
        see(ipv4(IPPROTO_TCP, "10.0.0.1", "10.0.0.2", tcp(5000, port, kAck, payload)));
    }

    void connect(std::uint16_t port, std::time_t when = kNow) {
        see(ipv4(IPPROTO_TCP, "10.0.0.1", "10.0.0.2", tcp(5000, port, kSyn)), when);
    }
};

}  // namespace

TEST_F(StatsTest, CountsTrafficPerHostAndService) {
    const auto frame = ipv4(IPPROTO_TCP, "10.0.0.1", "10.0.0.2", tcp(5000, 443, kAck));
    see(frame);
    see(frame);
    EXPECT_EQ(stats.packets, 2);
    EXPECT_EQ(stats.services["HTTPS"], 2 * frame.size());
    EXPECT_EQ(stats.hosts["10.0.0.1"].sent, 2 * frame.size());
    EXPECT_EQ(stats.hosts["10.0.0.2"].received, 2 * frame.size());
}

TEST_F(StatsTest, CountsMalformedFrames) {
    see({1, 2, 3});
    EXPECT_EQ(stats.packets, 1);
    EXPECT_EQ(stats.malformed, 1);
}

TEST_F(StatsTest, KeepsHistoryPerSecond) {
    stats.add({}, 100, kNow);
    stats.add({}, 50, kNow + 2);
    EXPECT_EQ(stats.bytesPerSecond, (std::deque<std::uint64_t>{100, 0, 50}));
    EXPECT_EQ(stats.duration(), 3);

    stats.tick(kNow + 1'000'000);
    EXPECT_EQ(stats.bytesPerSecond.size(), Stats::kHistorySeconds);
}

TEST_F(StatsTest, FlagsCleartextLogins) {
    send(21, "PASS secret\r\n");
    send(80, "GET / HTTP/1.1\r\nAuthorization: Basic dTpw\r\n");
    send(23, "l");
    ASSERT_EQ(stats.detector.alerts.size(), 3);
    EXPECT_EQ(stats.detector.alerts[0].text, "FTP login without encryption: 10.0.0.1 -> 10.0.0.2");
}

TEST_F(StatsTest, IgnoresHarmlessTraffic) {
    send(21, "LIST\r\n");
    send(80, "GET / HTTP/1.1\r\n\r\n");
    send(443, "PASS secret");
    EXPECT_TRUE(stats.detector.alerts.empty());
}

TEST_F(StatsTest, WordsThatLookLikeLoginsAreIgnored) {
    send(21, "RETR bypass notes.txt\r\n");
    send(143, "a1 SEARCH TEXT \"my login page\"\r\n");
    send(80, "POST / HTTP/1.1\r\n\r\nAuthorization: Basic dTpw\r\n");
    EXPECT_TRUE(stats.detector.alerts.empty());
}

TEST_F(StatsTest, FindsLoginsInAnySpellingAndPort) {
    for (const auto* header : {"Authorization:Basic dTpw", "authorization:  basic dTpw", "Proxy-Authorization: Basic dTpw"}) {
        stats = {};
        send(8000, std::string("GET / HTTP/1.1\r\nHost: a\r\n") + header + "\r\n\r\n");
        EXPECT_EQ(stats.detector.alerts.size(), 1) << header;
    }
    stats = {};
    send(143, "a1 LOGIN user secret\r\n");
    send(110, "USER me\r\nPASS secret\r\n");
    send(587, "AUTH PLAIN AG1lAHNlY3JldA==\r\n");
    EXPECT_EQ(stats.detector.alerts.size(), 3);
}

TEST_F(StatsTest, AlertFloodDoesNotHideOtherKinds) {
    for (std::size_t i = 0; i < Detector::kMaxAlertsPerKind + 50; ++i)
        see(ipv4(IPPROTO_TCP, "10.9.0." + std::to_string(i), "10.0.0.2", tcp(5000, 23, kAck, "x")));
    see(arpReply(1, "10.0.0.254"));
    see(arpReply(2, "10.0.0.254"));
    ASSERT_EQ(stats.detector.alerts.size(), Detector::kMaxAlertsPerKind + 2);
    EXPECT_EQ(stats.detector.alerts[Detector::kMaxAlertsPerKind].count, 50);
    EXPECT_EQ(stats.detector.alerts.back().kind, "arp-change");
}

TEST_F(StatsTest, RepeatedAlertsAreCounted) {
    send(23, "a");
    send(23, "b");
    ASSERT_EQ(stats.detector.alerts.size(), 1);
    EXPECT_EQ(stats.detector.alerts[0].count, 2);
}

TEST_F(StatsTest, FlagsPortScan) {
    for (std::size_t port = 1; port < BurstDetector::kThreshold; ++port) connect(port);
    EXPECT_TRUE(stats.detector.alerts.empty());
    connect(BurstDetector::kThreshold);
    ASSERT_EQ(stats.detector.alerts.size(), 1);
    EXPECT_EQ(stats.detector.alerts[0].kind, "port-scan");
}

TEST_F(StatsTest, FlagsPortScanAcrossMinuteBoundary) {
    connect(1, kNow);
    for (std::size_t i = 0; i < BurstDetector::kThreshold; ++i) connect(100 + i, kNow + (i < 10 ? 59 : 61));
    ASSERT_EQ(stats.detector.alerts.size(), 1);
    EXPECT_EQ(stats.detector.alerts[0].kind, "port-scan");
}

TEST_F(StatsTest, FlagsHostSweepButNotBrowsing) {
    const auto visitManyHosts = [&](std::uint16_t port) {
        for (std::size_t i = 1; i <= BurstDetector::kThreshold; ++i)
            see(ipv4(IPPROTO_TCP, "10.0.0.1", "10.0.1." + std::to_string(i), tcp(5000, port, kSyn)));
    };
    visitManyHosts(443);
    EXPECT_TRUE(stats.detector.alerts.empty());
    visitManyHosts(445);
    ASSERT_EQ(stats.detector.alerts.size(), 1);
    EXPECT_EQ(stats.detector.alerts[0].text, "10.0.0.1 tried port 445 on 20+ hosts");
}

TEST_F(StatsTest, SlowConnectionsAreNotAScan) {
    for (std::size_t i = 1; i <= 2 * BurstDetector::kThreshold; ++i) connect(i, kNow + i * 10);
    EXPECT_TRUE(stats.detector.alerts.empty());
}

TEST_F(StatsTest, FlagsChangedArpOwner) {
    see(arpReply(1, "10.0.0.254"));
    see(arpReply(1, "10.0.0.254"));
    EXPECT_TRUE(stats.detector.alerts.empty());
    see(arpReply(2, "10.0.0.254"));
    ASSERT_EQ(stats.detector.alerts.size(), 1);
    EXPECT_EQ(stats.detector.alerts[0].text, "10.0.0.254 moved from 02:00:00:00:00:01 to 02:00:00:00:00:02");
}

TEST_F(StatsTest, ListsDevicesWithTheirDhcpNames) {
    see(dhcp(Dhcp::kRequest, 7, "0.0.0.0", "", "Laptop-7"));
    see(withVlan(dhcp(Dhcp::kAck, 7, "10.0.0.20", "10.0.0.1"), 0x8100, 30));
    see(arpReply(9, "10.0.0.21"));
    ASSERT_EQ(stats.devices.size(), 2);
    EXPECT_EQ(stats.devices["10.0.0.20"].name, "laptop-7");
    EXPECT_EQ(stats.devices["10.0.0.20"].mac, "02:00:00:00:00:07");
    EXPECT_EQ(stats.devices["10.0.0.20"].vlan, "30");
    EXPECT_TRUE(stats.devices["10.0.0.21"].hasVirtualMac());
    EXPECT_FALSE((Device{.mac = "3c:7c:3f:4e:df:89"}).hasVirtualMac());
}

TEST_F(StatsTest, CountsSitesAndWebErrors) {
    send(80, "GET / HTTP/1.1\r\nHost: shop.example\r\n\r\n");
    see(ipv4(IPPROTO_TCP, "10.0.0.1", "10.0.0.2", tcp(5000, 443, kAck, clientHello("shop.example"))));
    for (const auto* status : {"200", "404", "500", "503"}) send(5001, std::string("HTTP/1.1 ") + status + " x\r\n");
    EXPECT_EQ(stats.sites["shop.example"], 2);
    EXPECT_EQ(stats.webServers["10.0.0.1"].responses, 4);
    EXPECT_EQ(stats.webServers["10.0.0.1"].clientErrors, 1);
    EXPECT_EQ(stats.webServers["10.0.0.1"].serverErrors, 2);
}

TEST_F(StatsTest, OrdinaryTrafficKeepsDevicesFresh) {
    see(arpReply(9, "10.0.0.21"));
    see(withVlan(ipv4(IPPROTO_UDP, "10.0.0.21", "10.0.0.2", udp(1, 2, {})), 0x8100, 30), kNow + 500);
    EXPECT_EQ(stats.devices["10.0.0.21"].lastSeen, kNow + 500);
    EXPECT_EQ(stats.devices["10.0.0.21"].vlan, "30");
}

TEST_F(StatsTest, NamesTheServiceNotTheClientPort) {
    see(ipv4(IPPROTO_TCP, "10.0.0.1", "10.0.0.2", tcp(443, 51820, kAck)));
    EXPECT_TRUE(stats.services.contains("HTTPS"));
}

TEST_F(StatsTest, MemoryStaysBounded) {
    for (std::size_t i = 0; i < kMaxTracked + 500; ++i)
        see(ipv4(IPPROTO_UDP, "10.1." + std::to_string(i / 250) + "." + std::to_string(i % 250), "10.0.0.2", udp(1, 2, {})));
    EXPECT_LE(stats.hosts.size(), kMaxTracked + 1);
    EXPECT_GT(stats.hosts["(other)"].sent, 0);
}
