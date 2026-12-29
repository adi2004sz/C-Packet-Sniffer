#include "packet.h"

#include <gtest/gtest.h>

#include "frames.h"

using namespace frames;

TEST(Parse, ReadsTcpOverIpv4) {
    const auto frame = ipv4(IPPROTO_TCP, "10.0.0.1", "10.0.0.2", tcp(5000, 443, kSyn));
    const auto p = parse(frame);
    ASSERT_TRUE(p);
    EXPECT_EQ(p->protocol, Protocol::Tcp);
    EXPECT_EQ(p->src, "10.0.0.1");
    EXPECT_EQ(p->dst, "10.0.0.2");
    EXPECT_EQ(p->srcPort, 5000);
    EXPECT_EQ(p->dstPort, 443);
    EXPECT_TRUE(p->opensConnection);
}

TEST(Parse, SynAckDoesNotOpenConnection) {
    const auto frame = ipv4(IPPROTO_TCP, "10.0.0.1", "10.0.0.2", tcp(443, 5000, kSyn | kAck));
    EXPECT_FALSE(parse(frame)->opensConnection);
}

TEST(Parse, ReadsDnsQueryOverIpv6) {
    const auto frame = ipv6(IPPROTO_UDP, "fd00::1", "fd00::53", udp(5000, 53, dnsQuery({"WWW", "example", "com"})));
    const auto p = parse(frame);
    ASSERT_TRUE(p);
    EXPECT_EQ(p->src, "fd00::1");
    EXPECT_EQ(std::get<Dns>(p->message).name, "www.example.com");
}

TEST(Parse, SkipsIpv6ExtensionHeaders) {
    const Frame hopByHop = {IPPROTO_UDP, 0, 0, 0, 0, 0, 0, 0};
    const auto frame = ipv6(IPPROTO_HOPOPTS, "fd00::1", "fd00::2", hopByHop + udp(1, 123, {}));
    const auto p = parse(frame);
    ASSERT_TRUE(p);
    EXPECT_EQ(p->dstPort, 123);
}

TEST(Parse, UnwrapsVlanTag) {
    const auto frame = withVlan(ipv4(IPPROTO_UDP, "10.0.0.1", "10.0.0.2", udp(1, 123, {})), 0x8100, 7);
    const auto p = parse(frame);
    ASSERT_TRUE(p);
    EXPECT_EQ(p->dstPort, 123);
    EXPECT_EQ(p->vlan, 7);
    EXPECT_FALSE(p->doubleTagged);
}

TEST(Parse, IgnoresEthernetPadding) {
    const auto frame = ipv4(IPPROTO_TCP, "10.0.0.1", "10.0.0.2", tcp(5000, 23, kAck)) + Frame(6, 0);
    EXPECT_TRUE(parse(frame)->payload.empty());
}

TEST(Parse, LaterFragmentsHaveNoPorts) {
    auto frame = ipv4(IPPROTO_UDP, "10.0.0.1", "10.0.0.2", Frame(4, 0xff));
    frame[14 + 7] = 1;
    const auto p = parse(frame);
    ASSERT_TRUE(p);
    EXPECT_EQ(p->dstPort, 0);
}

TEST(Parse, ReplacesUnprintableDnsCharacters) {
    const auto frame = ipv4(IPPROTO_UDP, "10.0.0.1", "10.0.0.2", udp(1, 53, dnsQuery({"\033[2Jevil", "com"})));
    EXPECT_EQ(std::get<Dns>(parse(frame)->message).name, "?[2jevil.com");
}

TEST(Parse, RejectsEveryTruncatedPrefix) {
    const Frame complete[] = {
        ipv4(IPPROTO_TCP, "10.0.0.1", "10.0.0.2", tcp(5000, 443, kSyn)),
        ipv4(IPPROTO_UDP, "10.0.0.1", "10.0.0.2", udp(5000, 123, {})),
        ipv6(IPPROTO_TCP, "fd00::1", "fd00::2", tcp(5000, 443, kSyn)),
        arpReply(1, "10.0.0.1"),
    };
    for (const auto& frame : complete) {
        ASSERT_TRUE(parse(frame));
        for (std::size_t size = 0; size < frame.size(); ++size)
            EXPECT_FALSE(parse(Frame(frame.begin(), frame.begin() + size))) << "size " << size;
    }
}

TEST(Parse, KeepsAddressesAndPortsOfShortenedCaptures) {
    auto frame = ipv4(IPPROTO_TCP, "10.0.0.1", "10.0.0.2", tcp(5000, 443, kAck, "data"));
    frame.resize(40);
    EXPECT_FALSE(parse(frame));
    const auto p = parse(frame, true);
    ASSERT_TRUE(p);
    EXPECT_EQ(p->src, "10.0.0.1");
    EXPECT_EQ(p->dstPort, 443);
}

TEST(Parse, RejectsImpossibleHeaderLengths) {
    auto shortIp = ipv4(IPPROTO_TCP, "10.0.0.1", "10.0.0.2", tcp(1, 2, kSyn));
    shortIp[14] = 0x41;
    EXPECT_FALSE(parse(shortIp));

    auto longTcp = ipv4(IPPROTO_TCP, "10.0.0.1", "10.0.0.2", tcp(1, 2, kSyn));
    longTcp[14 + 20 + 12] = 0xf0;
    EXPECT_FALSE(parse(longTcp));
}
