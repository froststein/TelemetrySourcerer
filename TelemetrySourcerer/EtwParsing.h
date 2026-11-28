#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace telemetry::etw {

inline bool Fits(std::size_t size, std::size_t offset, std::size_t count) noexcept {
    return offset <= size && count <= size - offset;
}

// QueryAllTraces can report more sessions than the supplied pointer array.
// Retry with the reported count; never index a failed query with that count.
inline std::size_t NextSessionCapacity(std::size_t current, std::size_t reported,
                                       std::size_t limit) noexcept {
    return reported > current && reported <= limit ? reported : 0;
}

struct Enablement {
    std::uint16_t loggerId = 0;
    std::uint8_t level = 0;
    std::uint32_t processId = 0;
};

inline std::uint32_t Read32(const std::uint8_t* value) noexcept {
    return static_cast<std::uint32_t>(value[0]) |
           (static_cast<std::uint32_t>(value[1]) << 8) |
           (static_cast<std::uint32_t>(value[2]) << 16) |
           (static_cast<std::uint32_t>(value[3]) << 24);
}

// Parse the documented, fixed-layout TRACE_GUID_INFO/INSTANCE/ENABLE records.
// The caller passes the API's actual returned byte count, not allocation size.
// Decode individual little-endian fields to avoid unaligned structure reads.
inline bool ParseEnablements(const std::uint8_t* data, std::size_t bytes,
                             std::vector<Enablement>& result) {
    result.clear();
    constexpr std::size_t guidHeader = 8;
    constexpr std::size_t instanceHeader = 16;
    constexpr std::size_t enableRecord = 32;
    if (!data || bytes < guidHeader) return false;
    const auto instances = Read32(data);
    if (instances > (bytes - guidHeader) / instanceHeader) return false;

    std::vector<Enablement> parsed;
    std::size_t offset = guidHeader;
    for (std::uint32_t index = 0; index < instances; ++index) {
        if (!Fits(bytes, offset, instanceHeader)) return false;
        const auto next = Read32(data + offset);
        const auto count = Read32(data + offset + 4);
        const auto pid = Read32(data + offset + 8);
        const bool last = index + 1 == instances;
        if (last && next != 0) return false;
        if (!last && (next < instanceHeader || !Fits(bytes, offset, next))) return false;
        const std::size_t end = last ? bytes : offset + next;
        const std::size_t records = offset + instanceHeader;
        if (count > (end - records) / enableRecord) return false;

        for (std::uint32_t i = 0; i < count; ++i) {
            const auto* record = data + records + static_cast<std::size_t>(i) * enableRecord;
            if (Read32(record) == 0) continue;
            Enablement enabled;
            enabled.loggerId = static_cast<std::uint16_t>(record[6]) |
                               static_cast<std::uint16_t>(static_cast<std::uint16_t>(record[7]) << 8);
            enabled.level = record[4];
            enabled.processId = pid;
            parsed.push_back(enabled);
        }
        offset = end;
    }
    result.swap(parsed);
    return true;
}

}  // namespace telemetry::etw
