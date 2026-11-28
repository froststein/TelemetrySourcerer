#include "InventoryParsing.h"

#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

namespace {

void Require(bool condition, const char* description) {
    if (!condition) { std::cerr << "FAILED: " << description << '\n'; std::exit(1); }
}

void Put16(std::vector<std::uint8_t>& data, std::size_t offset, std::uint16_t value) {
    data.at(offset) = static_cast<std::uint8_t>(value);
    data.at(offset + 1) = static_cast<std::uint8_t>(value >> 8);
}

void Put32(std::vector<std::uint8_t>& data, std::size_t offset, std::uint32_t value) {
    Put16(data, offset, static_cast<std::uint16_t>(value));
    Put16(data, offset + 2, static_cast<std::uint16_t>(value >> 16));
}

std::vector<std::uint8_t> MakeRecord(bool legacy, const std::u16string& name,
                                     const std::u16string& altitude) {
    const std::size_t header = legacy ? 20u : 28u;
    std::vector<std::uint8_t> data(header + (name.size() + altitude.size()) * 2);
    Put32(data, 4, legacy ? 2u : 1u);
    if (!legacy) { Put32(data, 12, 3); Put32(data, 16, 7); }
    const std::size_t strings = legacy ? 12u : 20u;
    Put16(data, strings, static_cast<std::uint16_t>(name.size() * 2));
    Put16(data, strings + 2, static_cast<std::uint16_t>(header));
    Put16(data, strings + 4, static_cast<std::uint16_t>(altitude.size() * 2));
    Put16(data, strings + 6, static_cast<std::uint16_t>(header + name.size() * 2));
    std::size_t cursor = header;
    for (char16_t value : name + altitude) { Put16(data, cursor, value); cursor += 2; }
    return data;
}

}  // namespace

int main() {
    using telemetry::inventory::FilterRecord;
    using telemetry::inventory::ParseFilterRecords;
    std::vector<FilterRecord> records;
    std::wstring error;

    auto mini = MakeRecord(false, u"Example", u"370030");
    Require(ParseFilterRecords(mini.data(), mini.size(), records, error), "valid minifilter");
    Require(records.size() == 1 && records[0].name == L"Example" &&
            records[0].altitude == L"370030" && records[0].frame == 3 &&
            records[0].instances == 7 && !records[0].legacy, "minifilter fields");

    auto legacy = MakeRecord(true, u"Legacy", u"");
    Require(ParseFilterRecords(legacy.data(), legacy.size(), records, error), "valid legacy filter");
    Require(records[0].legacy && records[0].name == L"Legacy" && records[0].altitude.empty(),
            "legacy fields and empty altitude");

    auto chained = mini;
    const auto next = (chained.size() + 7u) & ~std::size_t{7};
    chained.resize(next, 0);
    Put32(chained, 0, static_cast<std::uint32_t>(next));
    chained.insert(chained.end(), legacy.begin(), legacy.end());
    Require(ParseFilterRecords(chained.data(), chained.size(), records, error) && records.size() == 2,
            "aligned record chain");

    auto invalid = mini;
    Put16(invalid, 20, 65534);
    Require(!ParseFilterRecords(invalid.data(), invalid.size(), records, error), "oversized string");
    invalid = mini;
    Put16(invalid, 20, 3);
    Require(!ParseFilterRecords(invalid.data(), invalid.size(), records, error), "odd UTF-16 byte count");
    invalid = mini;
    Put16(invalid, 22, 29);
    Require(!ParseFilterRecords(invalid.data(), invalid.size(), records, error), "unaligned string offset");
    invalid = mini;
    Put16(invalid, 22, 4);
    Require(!ParseFilterRecords(invalid.data(), invalid.size(), records, error), "string overlaps header");
    invalid = mini;
    Put16(invalid, 28, 0);
    Require(!ParseFilterRecords(invalid.data(), invalid.size(), records, error), "embedded NUL");
    invalid = mini;
    Put32(invalid, 4, 3);
    Require(!ParseFilterRecords(invalid.data(), invalid.size(), records, error), "ambiguous record kind");
    invalid = mini;
    Put32(invalid, 0, 8);
    Require(!ParseFilterRecords(invalid.data(), invalid.size(), records, error), "next entry inside header");
    invalid = mini;
    Put32(invalid, 0, 0xfffffff8u);
    Require(!ParseFilterRecords(invalid.data(), invalid.size(), records, error), "out-of-range next entry");
    Require(!ParseFilterRecords(nullptr, mini.size(), records, error), "null buffer");
    Require(!ParseFilterRecords(mini.data(), 27, records, error), "truncated fixed header");

    auto unicode = MakeRecord(false, u"Filter\U0001f680", u"1");
    Require(ParseFilterRecords(unicode.data(), unicode.size(), records, error), "surrogate pair");
    Require(records[0].name == L"Filter\U0001f680", "Unicode value is preserved");
    auto unpaired = MakeRecord(false, std::u16string(1, static_cast<char16_t>(0xd800)), u"1");
    Require(!ParseFilterRecords(unpaired.data(), unpaired.size(), records, error), "unpaired surrogate");

    // Every truncation of a real record must fail without reading past the buffer.
    for (std::size_t size = 0; size < mini.size(); ++size) {
        Require(!ParseFilterRecords(mini.data(), size, records, error), "truncated record payload");
    }
    std::cout << "Inventory parser tests passed\n";
    return 0;
}
