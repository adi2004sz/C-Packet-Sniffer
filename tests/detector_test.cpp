#include "detector.h"

#include <gtest/gtest.h>

#include "frames.h"

using namespace frames;

namespace {

constexpr std::time_t kNow = 1'700'000'000;

struct DetectorTest : testing::Test {
    Detector detector;

    void see(const Frame& frame, std::time_t when = kNow) {
        const auto packet = parse(frame);
        ASSERT_TRUE(packet);
        detector.inspect(*packet, when);
    }

    // The text of the only alert, or a summary when there is not exactly one.
    std::string alert() const {
        if (detector.alerts.size() != 1) return std::to_string(detector.alerts.size()) + " alerts";
        return detector.alerts[0].text;
    }
};

const Frame kPlain = ipv4(IPPROTO_UDP, "10.0.0.1", "10.0.0.2", udp(1, 2, {}));

}  // namespace

TEST_F(DetectorTest, FlagsVlanHoppingButNotQinQ) {
    see(withVlan(kPlain, 0x8100, 7));
    see(withVlan(withVlan(kPlain, 0x8100, 7), 0x88a8, 3));
    EXPECT_EQ(alert(), "0 alerts");
    see(withVlan(withVlan(kPlain, 0x8100, 7), 0x8100, 1));
    EXPECT_EQ(alert(), "aa:aa:aa:aa:aa:aa sent a frame with two VLAN tags, outer VLAN 1");
}

TEST_F(DetectorTest, FlagsIcmpRedirect) {
    see(ipv4(IPPROTO_ICMP, "10.0.0.66", "10.0.0.5", Frame{8, 0, 0, 0} + ip(AF_INET, "10.0.0.66")));
    EXPECT_EQ(alert(), "0 alerts");
    see(ipv4(IPPROTO_ICMP, "10.0.0.66", "10.0.0.5", Frame{5, 1, 0, 0} + ip(AF_INET, "10.0.0.66")));
    EXPECT_EQ(alert(), "10.0.0.66 tells 10.0.0.5 to send traffic through 10.0.0.66");
}

TEST_F(DetectorTest, FlagsSecondDhcpServer) {
    see(dhcp(Dhcp::kOffer, 1, "10.0.0.20", "10.0.0.1"));
    see(dhcp(Dhcp::kAck, 1, "10.0.0.20", "10.0.0.1"));
    EXPECT_EQ(alert(), "0 alerts");
    see(dhcp(Dhcp::kOffer, 1, "10.0.0.99", "10.0.0.66"));
    EXPECT_EQ(alert(), "10.0.0.66 hands out addresses too, first seen server is 10.0.0.1");
}

TEST_F(DetectorTest, FlagsDhcpFlood) {
    for (std::uint8_t mac = 1; mac < 50; ++mac) see(dhcp(Dhcp::kDiscover, mac, "0.0.0.0", ""));
    EXPECT_EQ(alert(), "0 alerts");
    see(dhcp(Dhcp::kDiscover, 50, "0.0.0.0", ""));
    EXPECT_EQ(detector.alerts[0].kind, "dhcp-flood");
}

TEST_F(DetectorTest, FlagsSelfAssignedAddress) {
    see(arpReply(1, "169.254.7.9"));
    EXPECT_EQ(alert(), "169.254.7.9 chose its own address, so it got none from DHCP");
}

TEST_F(DetectorTest, FlagsZoneTransfer) {
    see(ipv4(IPPROTO_UDP, "10.0.0.5", "10.0.0.53", udp(5000, 53, dns(0, Dns::kAxfr, {"example", "com"}))));
    EXPECT_EQ(alert(), "10.0.0.5 asked 10.0.0.53 for a copy of the whole example.com zone");
}

TEST_F(DetectorTest, FlagsManyFailedLookups) {
    const auto fail = [&](int i) {
        see(ipv4(IPPROTO_UDP, "10.0.0.53", "10.0.0.5", udp(53, 5000, dns(0x8183, 1, {"x" + std::to_string(i), "example"}))));
    };
    for (int i = 0; i < 100; ++i) fail(1);
    EXPECT_EQ(alert(), "0 alerts");
    for (int i = 0; i < 20; ++i) fail(i);
    EXPECT_EQ(alert(), "10.0.0.5 looked up 20+ names that do not exist within a minute");
}

TEST_F(DetectorTest, FlagsPasswordGuessingAndServerErrors) {
    const auto respond = [&](const std::string& status, int times) {
        for (int i = 0; i < times; ++i)
            see(ipv4(IPPROTO_TCP, "10.0.0.80", "10.0.0.5", tcp(80, 5000, kAck, "HTTP/1.1 " + status + " x\r\n")));
    };
    respond("404", 50);
    respond("401", 19);
    EXPECT_EQ(alert(), "0 alerts");
    respond("401", 1);
    EXPECT_EQ(alert(), "10.0.0.80 refused 10.0.0.5 20+ times within a minute");
    respond("500", 20);
    EXPECT_EQ(detector.alerts.back().text, "web server 10.0.0.80 failed 20+ times within a minute");
}

TEST_F(DetectorTest, FlagsOutdatedTls) {
    const auto choose = [&](std::uint16_t version) {
        see(ipv4(IPPROTO_TCP, "10.0.0.80", "10.0.0.5", tcp(443, 5000, kAck, tlsRecord(2, version, {}))));
    };
    choose(0x0303);
    EXPECT_EQ(alert(), "0 alerts");
    choose(0x0301);
    EXPECT_EQ(alert(), "10.0.0.80 still accepts TLS 1.0, which is no longer secure");
}
