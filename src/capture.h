#pragma once

#include <pcap.h>

#include <ctime>
#include <functional>
#include <memory>
#include <string>

#include "packet.h"

class Capture {
public:
    using Handler = std::function<void(Bytes frame, std::size_t wireLength, std::time_t when)>;

    static Capture live(const std::string& interface);
    static Capture file(const std::string& path);

    void filter(const std::string& expression);
    void saveTo(const std::string& path);

    // Handles the packets available now. Returns false at the end of a file.
    bool read(const Handler& handler);

    int fd() const { return pcap_get_selectable_fd(pcap_.get()); }
    std::uint64_t dropped() const;

private:
    Capture(pcap_t* pcap, bool isLive);
    [[noreturn]] void fail(const std::string& what) const;

    std::unique_ptr<pcap_t, decltype(&pcap_close)> pcap_;
    std::unique_ptr<pcap_dumper_t, decltype(&pcap_dump_close)> output_{nullptr, pcap_dump_close};
    bool isLive_;
};

std::string defaultInterface();
std::string listInterfaces();
