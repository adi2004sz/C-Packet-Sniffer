#pragma once

#include <ctime>
#include <optional>
#include <string>
#include <variant>
#include <vector>

#include "bytes.h"

enum class Protocol { Tcp, Udp, Icmp, Arp, Other };

struct Arp {
    std::string mac;  // belongs to the sender, whose IP is Packet::src
};

struct IcmpRedirect {
    std::string gateway;
};

struct Dhcp {
    enum Type { kDiscover = 1, kOffer = 2, kRequest = 3, kAck = 5 };
    int type = 0;
    std::string clientMac, clientName, assignedIp, server;
};

struct Dns {
    enum Type { kIxfr = 251, kAxfr = 252 };
    static constexpr int kNoSuchName = 3;
    std::string name;
    int type = 0;
    bool response = false;
    int result = 0;
};

struct Http {
    std::string host;  // in requests
    int status = 0;    // in responses
};

struct Tls {
    std::string serverName;     // in the client's hello
    std::uint16_t version = 0;  // chosen in the server's hello
};

struct Ntp {
    std::time_t time = 0;
    bool synchronized = false;
};

struct Vrrp {
    int routerId = 0, priority = 0;
    std::vector<std::string> virtualIps;
};

using Message = std::variant<std::monostate, Arp, IcmpRedirect, Dhcp, Dns, Http, Tls, Ntp, Vrrp>;

Message parseIcmp(Bytes data, bool v6);
Message parseVrrp(Bytes data);

// Recognizes the application protocol from the ports or the content.
Message parseMessage(Protocol transport, std::uint16_t srcPort, std::uint16_t dstPort, Bytes payload);
