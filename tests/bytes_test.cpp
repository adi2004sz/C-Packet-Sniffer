#include "bytes.h"

#include <gtest/gtest.h>

TEST(Reader, StopsAtTheEnd) {
    const std::uint8_t data[] = {1, 2, 3};
    Reader in(data);
    EXPECT_EQ(in.u16(), 0x0102);
    EXPECT_TRUE(in.ok());
    in.u16();
    EXPECT_FALSE(in.ok());
    EXPECT_EQ(in.u32(), 0);
}

TEST(Addresses, KnowsWhatCrossesTheInternet) {
    for (const auto* ip : {"8.8.8.8", "172.15.0.1", "172.32.0.1", "100.128.0.1", "192.169.0.1", "223.255.255.1", "2001:4860::1"})
        EXPECT_TRUE(isInternetAddress(ip)) << ip;
    for (const auto* ip : {"10.1.2.3", "172.16.0.1", "172.31.255.1", "192.168.0.1", "100.64.0.1", "127.0.0.1", "169.254.1.1",
                           "224.0.0.18", "255.255.255.255", "0.0.0.0", "::1", "fe80::1", "fd00::1", "ff02::1", ""})
        EXPECT_FALSE(isInternetAddress(ip)) << ip;
}
