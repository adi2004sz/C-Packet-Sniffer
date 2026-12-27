#include "stats.h"

#include <gtest/gtest.h>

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
    ASSERT_EQ(stats.alerts.size(), 3);
    EXPECT_EQ(stats.alerts[0].text, "FTP login without encryption: 10.0.0.1 -> 10.0.0.2");
}

TEST_F(StatsTest, IgnoresHarmlessTraffic) {
    send(21, "LIST\r\n");
    send(80, "GET / HTTP/1.1\r\n\r\n");
    send(443, "PASS secret");
    EXPECT_TRUE(stats.alerts.empty());
}

TEST_F(StatsTest, RepeatedAlertsAreCounted) {
    send(23, "a");
    send(23, "b");
    ASSERT_EQ(stats.alerts.size(), 1);
    EXPECT_EQ(stats.alerts[0].count, 2);
}

TEST_F(StatsTest, FlagsPortScan) {
    for (std::size_t port = 1; port < Stats::kScanPorts; ++port) connect(port);
    EXPECT_TRUE(stats.alerts.empty());
    connect(Stats::kScanPorts);
    ASSERT_EQ(stats.alerts.size(), 1);
    EXPECT_EQ(stats.alerts[0].kind, "port-scan");
}

TEST_F(StatsTest, SlowConnectionsAreNotAScan) {
    for (std::size_t i = 1; i <= 2 * Stats::kScanPorts; ++i) connect(i, kNow + i * 10);
    EXPECT_TRUE(stats.alerts.empty());
}

TEST_F(StatsTest, FlagsChangedArpOwner) {
    see(arpReply(1, "10.0.0.254"));
    see(arpReply(1, "10.0.0.254"));
    EXPECT_TRUE(stats.alerts.empty());
    see(arpReply(2, "10.0.0.254"));
    ASSERT_EQ(stats.alerts.size(), 1);
    EXPECT_EQ(stats.alerts[0].text, "10.0.0.254 moved from 02:00:00:00:00:01 to 02:00:00:00:00:02");
}

TEST_F(StatsTest, MemoryStaysBounded) {
    for (std::size_t i = 0; i < Stats::kMaxTracked + 500; ++i)
        see(ipv4(IPPROTO_UDP, "10.1." + std::to_string(i / 250) + "." + std::to_string(i % 250), "10.0.0.2", udp(1, 2, {})));
    EXPECT_LE(stats.hosts.size(), Stats::kMaxTracked + 1);
    EXPECT_GT(stats.hosts["(other)"].sent, 0);
}
