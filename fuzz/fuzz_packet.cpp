#include "report.h"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    Stats stats;
    stats.add(parse({data, size}), size, 1'700'000'000);
    stats.add(parse({data, size}, true), size, 1'700'000'000);
    dashboard(stats, {.source = "fuzz", .color = true});
    json(stats, {.source = "fuzz"});
    return 0;
}
