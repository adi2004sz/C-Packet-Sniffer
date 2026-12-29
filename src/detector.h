#pragma once

#include <cstdint>
#include <ctime>
#include <string>
#include <unordered_map>
#include <vector>

#include "burst.h"
#include "packet.h"

struct Alert {
    std::time_t when;
    std::string kind, text;
    std::uint64_t count = 1;
};

// Looks at each packet and collects alerts. Each on() handles one kind of message.
class Detector {
public:
    static constexpr std::size_t kMaxAlertsPerKind = 100;

    void inspect(const Packet& packet, std::time_t when);

    std::vector<Alert> alerts;

private:
    void checkFrame(const Packet& p, std::time_t when);
    void checkCredentials(const Packet& p, std::time_t when);
    void checkScans(const Packet& p, std::time_t when);
    void checkExposure(const Packet& p, std::time_t when);
    void on(const Arp& arp, const Packet& p, std::time_t when);
    void on(const IcmpRedirect& redirect, const Packet& p, std::time_t when);
    void on(const Dhcp& dhcp, const Packet& p, std::time_t when);
    void on(const Dns& dns, const Packet& p, std::time_t when);
    void on(const Http& http, const Packet& p, std::time_t when);
    void on(const Tls& tls, const Packet& p, std::time_t when);
    void on(const Ntp& ntp, const Packet& p, std::time_t when);
    void on(const Vrrp& vrrp, const Packet& p, std::time_t when);
    void on(std::monostate, const Packet&, std::time_t) {}
    void alert(std::string kind, std::string text, std::time_t when);

    BurstDetector portsPerTarget_, targetsPerPort_, dhcpClients_{50}, failedLookups_, refusedLogins_, serverErrors_, masterChanges_{4};
    std::uint64_t events_ = 0;
    std::unordered_map<std::string, std::string> macByIp_;
    std::unordered_map<std::string, std::string> masterByRouter_, routerByVirtualIp_;
    std::string dhcpServer_;
};
