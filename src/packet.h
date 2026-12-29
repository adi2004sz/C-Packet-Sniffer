#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>

using Bytes = std::span<const std::uint8_t>;

enum class Protocol { Tcp, Udp, Icmp, Arp, Other };

struct Packet {
    Protocol protocol = Protocol::Other;
    std::string src, dst;
    std::uint16_t srcPort = 0, dstPort = 0;
    bool opensConnection = false;
    std::string arpMac;
    std::string dnsQuery;
    Bytes payload;  // points into the captured frame
};

// Returns nullopt when a header is truncated or malformed. With cutByCapture, the frame was
// shortened when it was saved, so a missing transport header is not an error.
std::optional<Packet> parse(Bytes frame, bool cutByCapture = false);
