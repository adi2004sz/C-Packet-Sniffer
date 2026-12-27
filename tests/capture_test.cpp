#include "capture.h"

#include <gtest/gtest.h>

#include <filesystem>

#include "frames.h"

using namespace frames;

namespace {

const std::string kFile = testing::TempDir() + "capture_test.pcap", kCopy = kFile + ".copy";

struct CaptureTest : testing::Test {
    void SetUp() override {
        pcap_t* pcap = pcap_open_dead(DLT_EN10MB, 65535);
        pcap_dumper_t* out = pcap_dump_open(pcap, kFile.c_str());
        for (std::uint16_t port : {53, 443, 53}) {
            const auto frame = ipv4(IPPROTO_UDP, "10.0.0.1", "10.0.0.2", udp(5000, port, {}));
            const pcap_pkthdr header{.ts = {1'700'000'000, 0}, .caplen = bpf_u_int32(frame.size()), .len = 1000};
            pcap_dump(reinterpret_cast<u_char*>(out), &header, frame.data());
        }
        pcap_dump_close(out);
        pcap_close(pcap);
    }

    static int count(Capture capture) {
        int packets = 0;
        while (capture.read([&](Bytes, std::size_t length, std::time_t) {
            ++packets;
            EXPECT_EQ(length, 1000);
        })) {}
        return packets;
    }
};

}  // namespace

TEST_F(CaptureTest, ReadsWholeFile) { EXPECT_EQ(count(Capture::file(kFile)), 3); }

TEST_F(CaptureTest, FiltersAndSaves) {
    auto capture = Capture::file(kFile);
    capture.filter("port 53");
    capture.saveTo(kCopy);
    EXPECT_EQ(count(std::move(capture)), 2);
    EXPECT_EQ(count(Capture::file(kCopy)), 2);
}

TEST_F(CaptureTest, ReportsErrors) {
    EXPECT_THROW(Capture::file("missing.pcap"), std::runtime_error);
    EXPECT_THROW(Capture::file(kFile).filter("not a filter"), std::runtime_error);

    std::filesystem::resize_file(kFile, std::filesystem::file_size(kFile) - 1);
    EXPECT_THROW(count(Capture::file(kFile)), std::runtime_error);
}
