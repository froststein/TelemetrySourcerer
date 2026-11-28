#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace telemetry::inventory {

struct FilterRecord {
    bool legacy = false;
    std::wstring name;
    std::wstring altitude;
    std::uint32_t frame = 0;
    std::uint32_t instances = 0;
};

inline bool RangeFits(std::size_t total, std::size_t offset, std::size_t length) {
    return offset <= total && length <= total - offset;
}

inline std::uint16_t Read16(const std::uint8_t* bytes) {
    return static_cast<std::uint16_t>(bytes[0]) |
           static_cast<std::uint16_t>(static_cast<std::uint16_t>(bytes[1]) << 8);
}

inline std::uint32_t Read32(const std::uint8_t* bytes) {
    return static_cast<std::uint32_t>(Read16(bytes)) |
           (static_cast<std::uint32_t>(Read16(bytes + 2)) << 16);
}

// Filter Manager strings have explicit byte lengths and no terminating NUL.
// Parse bytes instead of casting the wire layout, so truncated/unaligned input
// is handled identically by the Windows collector and the portable tests.
inline bool ReadCountedUtf16(const std::uint8_t* record, std::size_t recordBytes,
                             std::uint16_t offset, std::uint16_t bytes,
                             std::size_t headerBytes, std::wstring& output) {
    output.clear();
    if (bytes == 0) return true;
    if ((offset & 1) || (bytes & 1) || offset < headerBytes ||
        !RangeFits(recordBytes, offset, bytes)) return false;
    const auto* text = record + offset;
    for (std::size_t i = 0; i < bytes; i += 2) {
        const std::uint16_t first = Read16(text + i);
        if (first == 0 || (first >= 0xdc00 && first <= 0xdfff)) return false;
        if (first >= 0xd800 && first <= 0xdbff) {
            if (!RangeFits(bytes, i + 2, 2)) return false;
            const std::uint16_t second = Read16(text + i + 2);
            if (second < 0xdc00 || second > 0xdfff) return false;
            if constexpr (sizeof(wchar_t) == 2) {
                output.push_back(static_cast<wchar_t>(first));
                output.push_back(static_cast<wchar_t>(second));
            } else {
                const std::uint32_t point = 0x10000u +
                    ((static_cast<std::uint32_t>(first) - 0xd800u) << 10) +
                    (static_cast<std::uint32_t>(second) - 0xdc00u);
                output.push_back(static_cast<wchar_t>(point));
            }
            i += 2;
        } else {
            output.push_back(static_cast<wchar_t>(first));
        }
    }
    return true;
}

// Layout: FILTER_AGGREGATE_STANDARD_INFORMATION from the public Windows SDK.
// Inventory.cpp verifies these offsets against the SDK at compile time.
inline bool ParseFilterRecords(const void* input, std::size_t byteCount,
                               std::vector<FilterRecord>& output,
                               std::wstring& error) {
    output.clear();
    error.clear();
    if (!input || byteCount < 8) {
        error = L"Filter Manager returned a truncated record header.";
        return false;
    }
    const auto* bytes = static_cast<const std::uint8_t*>(input);
    std::size_t offset = 0;
    while (RangeFits(byteCount, offset, 8)) {
        const auto* record = bytes + offset;
        const auto next = static_cast<std::size_t>(Read32(record));
        const auto flags = Read32(record + 4);
        const std::size_t headerBytes = flags == 1u ? 28u : 20u;
        const std::size_t available = byteCount - offset;
        if (flags != 1u && flags != 2u) {
            error = L"Filter Manager returned an unsupported filter record kind.";
            return false;
        }
        if (next && ((next & 7u) || next < headerBytes || next >= available)) {
            error = L"Filter Manager returned an invalid next-record offset.";
            return false;
        }
        const std::size_t recordBytes = next ? next : available;
        if (recordBytes < headerBytes) {
            error = L"Filter Manager returned a truncated filter record.";
            return false;
        }

        FilterRecord item;
        item.legacy = flags == 2u;
        const std::size_t strings = item.legacy ? 12u : 20u;
        if (!item.legacy) {
            item.frame = Read32(record + 12);
            item.instances = Read32(record + 16);
        }
        if (!ReadCountedUtf16(record, recordBytes, Read16(record + strings + 2),
                              Read16(record + strings), headerBytes, item.name) ||
            item.name.empty() ||
            !ReadCountedUtf16(record, recordBytes, Read16(record + strings + 6),
                              Read16(record + strings + 4), headerBytes, item.altitude)) {
            error = L"Filter Manager returned an invalid counted Unicode string.";
            return false;
        }
        output.push_back(std::move(item));
        if (!next) return true;
        offset += next;
    }
    error = L"Filter Manager returned a truncated next record.";
    return false;
}

}  // namespace telemetry::inventory
