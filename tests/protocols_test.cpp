#include "protocols.h"

#include <gtest/gtest.h>

#include "frames.h"

using namespace frames;

namespace {

template <class T>
T expect(const Message& message) {
    EXPECT_TRUE(std::holds_alternative<T>(message));
    return std::holds_alternative<T>(message) ? std::get<T>(message) : T{};
}

Message overTcp(const Frame& payload) { return parseMessage(Protocol::Tcp, 5000, 443, payload); }

}  // namespace

TEST(Protocols, ReadsDnsResponse) {
    const auto dns = expect<Dns>(parseMessage(Protocol::Udp, 53, 5000, frames::dns(0x8183, 1, {"missing", "example"})));
    EXPECT_EQ(dns.name, "missing.example");
    EXPECT_TRUE(dns.response);
    EXPECT_EQ(dns.result, Dns::kNoSuchName);
}

TEST(Protocols, ReadsDnsOverTcp) {
    const auto query = frames::dns(0, Dns::kAxfr, {"example", "com"});
    EXPECT_EQ(expect<Dns>(parseMessage(Protocol::Tcp, 5000, 53, u16(query.size()) + query)).type, Dns::kAxfr);
    EXPECT_EQ(parseMessage(Protocol::Tcp, 53, 5000, u16(9000) + query).index(), 0);  // one part of a longer answer
}

TEST(Protocols, ReadsHttp) {
    EXPECT_EQ(expect<Http>(overTcp(text("GET / HTTP/1.1\r\nAccept: */*\r\nhost: Shop.example\r\n\r\n"))).host, "shop.example");
    EXPECT_EQ(expect<Http>(overTcp(text("HTTP/1.1 503 Service Unavailable\r\n"))).status, 503);
    EXPECT_EQ(overTcp(text("HTTP/1.1 abc")).index(), 0);
    EXPECT_EQ(overTcp(text("just some text")).index(), 0);
    EXPECT_EQ(overTcp(text("\"GET / HTTP/1.1\" 200\nHost: from-a-log-file\n")).index(), 0);
}

TEST(Protocols, ReadsTls) {
    EXPECT_EQ(expect<Tls>(overTcp(clientHello("shop.example"))).serverName, "shop.example");
    EXPECT_EQ(expect<Tls>(overTcp(tlsRecord(2, 0x0301, {}))).version, 0x0301);
}

TEST(Protocols, ShortenedMessagesAreSafe) {
    const Frame messages[] = {clientHello("shop.example"), frames::dns(0, 1, {"example", "com"}), text("GET / HTTP/1.1\r\nHost: a")};
    for (const auto& message : messages)
        for (std::size_t size = 0; size < message.size(); ++size) {
            const Frame cut(message.begin(), message.begin() + size);
            overTcp(cut);
            parseMessage(Protocol::Udp, 53, 53, cut);
            parseMessage(Protocol::Udp, 67, 68, cut);
        }
}
