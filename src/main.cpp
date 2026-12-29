#include <getopt.h>
#include <poll.h>
#include <unistd.h>

#include <charconv>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iostream>

#include "capture.h"
#include "report.h"
#include "screen.h"

namespace {

constexpr auto kUsage = R"(Usage: sniffer [options]

  -i, --interface NAME   capture live from this interface (default: first one found)
  -r, --read FILE        analyze a .pcap file instead
  -w, --write FILE       also save the packets to a .pcap file
  -f, --filter EXPR      tcpdump-style filter, e.g. "port 53"
  -t, --time SECONDS     stop the live capture after this long
  -p, --page NAME        page to show: overview, alerts, devices or web
  -j, --json             print a JSON report instead of the dashboard
  -l, --list             list the available interfaces
  -h, --help             show this help

Exit code: 0 = clean, 1 = error, 2 = alerts were raised
)";

struct Options {
    std::string interface, input, output, filter;
    int seconds = 0;
    bool json = false;
    Page page = Page::Overview;
};

volatile std::sig_atomic_t stopped = 0;

int parseSeconds(const char* text) {
    int seconds = 0;
    const char* end = text + std::strlen(text);
    const auto [stop, error] = std::from_chars(text, end, seconds);
    if (error != std::errc{} || stop != end || seconds <= 0)
        throw std::runtime_error(std::string("--time needs a positive number of seconds, got: ") + text);
    return seconds;
}

Page parsePage(const std::string& name) {
    if (name == "overview") return Page::Overview;
    if (name == "alerts") return Page::Alerts;
    if (name == "devices") return Page::Devices;
    if (name == "web") return Page::Web;
    throw std::runtime_error("--page must be overview, alerts, devices or web, got: " + name);
}

Options parseOptions(int argc, char** argv) {
    constexpr option longOptions[] = {
        {"interface", required_argument, nullptr, 'i'}, {"read", required_argument, nullptr, 'r'},
        {"write", required_argument, nullptr, 'w'},     {"filter", required_argument, nullptr, 'f'},
        {"time", required_argument, nullptr, 't'},      {"page", required_argument, nullptr, 'p'},
        {"json", no_argument, nullptr, 'j'},
        {"list", no_argument, nullptr, 'l'},            {"help", no_argument, nullptr, 'h'},
        {},
    };

    Options options;
    for (int c; (c = getopt_long(argc, argv, "i:r:w:f:t:p:jlh", longOptions, nullptr)) != -1;) {
        switch (c) {
            case 'i': options.interface = optarg; break;
            case 'r': options.input = optarg; break;
            case 'w': options.output = optarg; break;
            case 'f': options.filter = optarg; break;
            case 't': options.seconds = parseSeconds(optarg); break;
            case 'p': options.page = parsePage(optarg); break;
            case 'j': options.json = true; break;
            case 'l': std::cout << listInterfaces(); std::exit(0);
            case 'h': std::cout << kUsage; std::exit(0);
            default: std::cerr << kUsage; std::exit(1);
        }
    }
    if (optind < argc) throw std::runtime_error(std::string("unexpected argument: ") + argv[optind]);
    if (!options.input.empty() && (!options.interface.empty() || options.seconds))
        throw std::runtime_error("--interface and --time only apply to live captures, not to --read");
    return options;
}

Capture openCapture(const Options& options) {
    auto capture = options.input.empty() ? Capture::live(options.interface) : Capture::file(options.input);
    if (!options.filter.empty()) capture.filter(options.filter);
    if (!options.output.empty()) {
        std::error_code ignored;
        if (std::filesystem::equivalent(options.input, options.output, ignored))
            throw std::runtime_error("--read and --write point to the same file");
        capture.saveTo(options.output);
    }
    return capture;
}

void runLive(Capture& capture, const Capture::Handler& onPacket, Stats& stats, View& view, int seconds, bool interactive) {
    using Clock = std::chrono::steady_clock;
    const auto start = Clock::now();
    std::optional<Screen> screen;
    if (interactive) screen.emplace();

    while (!stopped && (seconds <= 0 || Clock::now() - start < std::chrono::seconds(seconds))) {
        pollfd ready[] = {{capture.fd(), POLLIN, 0}, {interactive && isatty(STDIN_FILENO) ? STDIN_FILENO : -1, POLLIN, 0}};
        poll(ready, 2, 250);
        capture.read(onPacket);
        stats.tick(std::time(nullptr));
        if (!screen) continue;

        const auto size = terminalSize();
        view.width = size.width;
        view.height = size.height;
        view.dropped = capture.dropped();
        screen->draw(dashboard(stats, view) + " 1 overview  2 alerts  3 devices  4 web  q quit", size.height);
        const char key = screen->key();
        if (key == 'q') break;
        if (key >= '1' && key <= '4') view.page = Page(key - '1');
    }
}

int run(Options options) {
    const bool live = options.input.empty();
    if (live && options.interface.empty()) options.interface = defaultInterface();

    auto capture = openCapture(options);
    const bool terminal = isatty(STDOUT_FILENO);
    Stats stats;
    View view{.source = live ? options.interface : options.input, .color = terminal && !std::getenv("NO_COLOR"),
              .page = options.page};
    if (terminal) {
        const auto size = terminalSize();
        view.width = size.width;
        view.height = size.height;
    }

    const Capture::Handler onPacket = [&](Bytes frame, std::size_t length, std::time_t when) {
        stats.add(parse(frame, frame.size() < length), length, when);
    };

    int exitCode = 0;
    try {
        if (live) runLive(capture, onPacket, stats, view, options.seconds, terminal && !options.json);
        else while (!stopped && capture.read(onPacket)) {}
    } catch (const std::exception& error) {
        std::cerr << "sniffer: " << error.what() << ", reporting what was captured so far\n";
        exitCode = 1;
    }

    view.dropped = capture.dropped();
    std::cout << (options.json ? json(stats, view) : dashboard(stats, view));
    return exitCode ? exitCode : stats.detector.alerts.empty() ? 0 : 2;
}

}  // namespace

int main(int argc, char** argv) {
    std::signal(SIGINT, [](int) { stopped = 1; });
    std::signal(SIGTERM, [](int) { stopped = 1; });
    try {
        return run(parseOptions(argc, argv));
    } catch (const std::exception& error) {
        std::cerr << "sniffer: " << error.what() << '\n';
        return 1;
    }
}
