#include "EtwParsing.h"

#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <vector>

namespace {
void Check(bool passed, const char* label) {
    if (!passed) { std::cerr << "FAILED: " << label << '\n'; std::exit(1); }
}
void Put32(std::vector<std::uint8_t>& bytes, std::size_t offset, std::uint32_t value) {
    for (std::size_t i = 0; i < 4; ++i) bytes.at(offset + i) = static_cast<std::uint8_t>(value >> (i * 8));
}
std::vector<std::uint8_t> SingleInstance() {
    std::vector<std::uint8_t> bytes(8 + 16 + 32);
    Put32(bytes, 0, 1);
    Put32(bytes, 8 + 4, 1);
    Put32(bytes, 8 + 8, 1234);
    Put32(bytes, 24, 1);
    bytes[28] = 5;
    bytes[30] = 200;
    return bytes;
}
}

int main() {
    using namespace telemetry::etw;
    std::vector<Enablement> enabled;
    auto bytes = SingleInstance();
    Check(ParseEnablements(bytes.data(), bytes.size(), enabled), "valid instance parses");
    Check(enabled.size() == 1 && enabled[0].loggerId == 200 && enabled[0].level == 5 && enabled[0].processId == 1234,
          "logger, level and registering process are decoded");
    Check(!ParseEnablements(bytes.data(), bytes.size() - 1, enabled), "actual returned length bounds last enable record");
    Check(enabled.empty(), "parse failure discards partial results");
    Check(!ParseEnablements(nullptr, 0, enabled), "empty buffer is rejected");

    auto badCount = bytes;
    Put32(badCount, 12, std::numeric_limits<std::uint32_t>::max());
    Check(!ParseEnablements(badCount.data(), badCount.size(), enabled), "oversized enable count is rejected without overflow");
    auto badInstances = bytes;
    Put32(badInstances, 0, 2);
    Check(!ParseEnablements(badInstances.data(), badInstances.size(), enabled), "missing next-instance link is rejected");
    auto badNext = bytes;
    Put32(badNext, 8, 16);
    Check(!ParseEnablements(badNext.data(), badNext.size(), enabled), "last instance must terminate the chain");
    auto disabled = bytes;
    Put32(disabled, 24, 0);
    Check(ParseEnablements(disabled.data(), disabled.size(), enabled) && enabled.empty(), "disabled records are not presented as enabled");

    std::vector<std::uint8_t> multiple(8 + 16 + 32 + 16);
    std::copy(bytes.begin(), bytes.end(), multiple.begin());
    Put32(multiple, 0, 2);
    Put32(multiple, 8, 48);
    Put32(multiple, 56 + 8, 5678);
    Check(ParseEnablements(multiple.data(), multiple.size(), enabled) && enabled.size() == 1,
          "linked instance with no enables is valid");
    Put32(multiple, 8, 17);
    Check(!ParseEnablements(multiple.data(), multiple.size(), enabled), "link cannot overlap its enablement records");

    std::vector<std::uint8_t> none(8);
    Check(ParseEnablements(none.data(), none.size(), enabled) && enabled.empty(), "zero registered instances is valid");
    Check(NextSessionCapacity(64, 129, 4096) == 129, "session capacity grows beyond legacy 64-session limit");
    Check(NextSessionCapacity(64, 64, 4096) == 0, "non-growing retry is rejected");
    Check(NextSessionCapacity(64, 4097, 4096) == 0, "oversized session request is bounded");
    Check(!Fits(8, std::numeric_limits<std::size_t>::max(), 2), "range check does not overflow");
    std::cout << "ETW parser and session-capacity tests passed\n";
}
