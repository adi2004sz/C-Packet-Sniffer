#pragma once

#include <cstdint>
#include <optional>
#include <string>

#include "bytes.h"
#include "protocols.h"

struct Packet {
    Protocol protocol = Protocol::Other;
    std::uint8_t ipProtocol = 0;
    std::string src, dst;
    std::uint16_t srcPort = 0, dstPort = 0;
    bool opensConnection = false, acceptsConnection = false;
    Bytes payload;  // points into the captured frame
    Message message;

    std::string srcMac;
    std::optional<std::uint16_t> vlan;
    bool doubleTagged = false;
};

// Returns nullopt when a header is truncated or malformed. With cutByCapture, the frame was
// shortened when it was saved, so a missing transport header is not an error.
std::optional<Packet> parse(Bytes frame, bool cutByCapture = false);
