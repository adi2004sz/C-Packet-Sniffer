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
