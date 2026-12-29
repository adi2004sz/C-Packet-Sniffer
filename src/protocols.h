#pragma once

#include <optional>
#include <string>
#include <variant>

#include "bytes.h"

enum class Protocol { Tcp, Udp, Icmp, Arp, Other };

struct Arp {
    std::string mac;  // belongs to the sender, whose IP is Packet::src
};

struct IcmpRedirect {
    std::string gateway;
};

struct Dns {
    std::string name;
};

using Message = std::variant<std::monostate, Arp, IcmpRedirect, Dns>;

Message parseIcmp(Bytes data, bool v6);

// Recognizes the application protocol from the ports or the content.
Message parseMessage(Protocol transport, std::uint16_t srcPort, std::uint16_t dstPort, Bytes payload);
