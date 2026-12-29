#include "capture.h"

#include <arpa/inet.h>

#include <cstdio>
#include <format>
#include <fstream>
#include <stdexcept>

namespace {

constexpr int kSnapLength = 65535, kPromiscuous = 1, kTimeoutMs = 100, kBatch = 10'000;

using Interfaces = std::unique_ptr<pcap_if_t, decltype(&pcap_freealldevs)>;

Interfaces interfaces() {
    char error[PCAP_ERRBUF_SIZE];
    pcap_if_t* all = nullptr;
    if (pcap_findalldevs(&all, error) != 0) throw std::runtime_error(error);
    return {all, pcap_freealldevs};
}

bool isEthernet(const std::string& interface) {
    constexpr int kEthernet = 1, kLoopback = 772;
    int type = 0;
    std::ifstream("/sys/class/net/" + interface + "/type") >> type;
    return type == kEthernet || type == kLoopback;
}

}  // namespace

Capture::Capture(pcap_t* pcap, bool isLive) : pcap_(pcap, pcap_close), isLive_(isLive) {
    if (pcap_datalink(pcap) != DLT_EN10MB) throw std::runtime_error("only Ethernet captures are supported, see --list");
}

Capture Capture::live(const std::string& interface) {
    char error[PCAP_ERRBUF_SIZE] = "";
    pcap_t* pcap = pcap_open_live(interface.c_str(), kSnapLength, kPromiscuous, kTimeoutMs, error);
    if (!pcap) throw std::runtime_error(std::format("cannot capture on {}: {}", interface, error));
    Capture capture(pcap, true);
    if (pcap_setnonblock(pcap, 1, error) != 0) throw std::runtime_error(error);
    return capture;
}

Capture Capture::file(const std::string& path) {
    char error[PCAP_ERRBUF_SIZE];
    pcap_t* pcap = pcap_open_offline(path.c_str(), error);
    if (!pcap) throw std::runtime_error(std::format("cannot read capture: {}", error));
    return {pcap, false};
}

void Capture::fail(const std::string& what) const {
    throw std::runtime_error(std::format("{}: {}", what, pcap_geterr(pcap_.get())));
}

void Capture::filter(const std::string& expression) {
    bpf_program program;
    if (pcap_compile(pcap_.get(), &program, expression.c_str(), 1, PCAP_NETMASK_UNKNOWN) != 0) fail("invalid filter");
    const int result = pcap_setfilter(pcap_.get(), &program);
    pcap_freecode(&program);
    if (result != 0) fail("cannot apply filter");
}

void Capture::saveTo(const std::string& path) {
    output_.reset(pcap_dump_open(pcap_.get(), path.c_str()));
    if (!output_) fail("cannot write capture");
}

bool Capture::read(const Handler& handler) {
    struct Context {
        const Handler& handler;
        pcap_dumper_t* output;
    } context{handler, output_.get()};

    const auto onPacket = [](u_char* user, const pcap_pkthdr* header, const u_char* data) {
        const auto& [handle, output] = *reinterpret_cast<Context*>(user);
        if (output) pcap_dump(reinterpret_cast<u_char*>(output), header, data);
        handle({data, header->caplen}, header->len, header->ts.tv_sec);
    };
    const int count = pcap_dispatch(pcap_.get(), kBatch, onPacket, reinterpret_cast<u_char*>(&context));
    if (count < 0) fail("capture stopped");
    if (output_ && (pcap_dump_flush(output_.get()) != 0 || std::ferror(pcap_dump_file(output_.get()))))
        throw std::runtime_error("cannot write capture, check the free disk space");
    return isLive_ || count > 0;
}

std::uint64_t Capture::dropped() const {
    pcap_stat stats{};
    return isLive_ && pcap_stats(pcap_.get(), &stats) == 0 ? stats.ps_drop : 0;
}

std::string defaultInterface() {
    const auto all = interfaces();
    for (auto* i = all.get(); i; i = i->next)
        if (isEthernet(i->name)) return i->name;
    throw std::runtime_error("no network interface available, try running with sudo");
}

std::string listInterfaces() {
    std::string out;
    const auto all = interfaces();
    for (auto* i = all.get(); i; i = i->next) {
        if (!isEthernet(i->name)) continue;
        out += std::format("{:<16}", i->name);
        for (auto* a = i->addresses; a; a = a->next) {
            if (!a->addr || a->addr->sa_family != AF_INET) continue;
            char text[INET_ADDRSTRLEN];
            out += inet_ntop(AF_INET, &reinterpret_cast<sockaddr_in*>(a->addr)->sin_addr, text, sizeof text);
            out += ' ';
        }
        out += '\n';
    }
    return out;
}
