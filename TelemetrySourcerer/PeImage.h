#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace telemetry::pe {

struct Metadata {
    std::uint16_t machine = 0;
    std::uint16_t magic = 0;
    std::uint16_t sectionCount = 0;
    std::uint32_t timestamp = 0;
    std::uint32_t imageSize = 0;
    std::uint32_t headerSize = 0;
    std::uint32_t checksum = 0;
    std::uint32_t entryPoint = 0;
    std::uint32_t peOffset = 0;
    std::uint32_t exportRva = 0;
    std::uint32_t exportSize = 0;
    std::uint32_t relocationRva = 0;
    std::uint32_t relocationSize = 0;
    // OptionalHeader.ImageBase: preferred address in a file, but the Windows
    // loader can replace it with the actual mapped address in loaded headers.
    std::uint64_t preferredBase = 0;
};

struct Section {
    std::uint32_t virtualAddress = 0;
    std::uint32_t virtualSize = 0;
    std::uint32_t rawOffset = 0;
    std::uint32_t rawSize = 0;
    std::uint32_t characteristics = 0;
};

struct Export {
    std::string name;
    std::uint32_t ordinal = 0;
    std::uint32_t rva = 0;
    bool forwarded = false;
};

struct RelocationRange {
    std::uint32_t rva = 0;
    std::uint32_t size = 0;
};

// Parsing never dereferences PE-controlled addresses. The input is a bounded raw
// file, not an executable mapping. The caller owns its storage for Image's life.
class Image {
public:
    bool Parse(const std::uint8_t* data, std::size_t size, std::string& error);
    const Metadata& metadata() const noexcept { return metadata_; }
    const std::vector<Export>& exports() const noexcept { return exports_; }
    bool ReadRva(std::uint32_t rva, std::size_t length, const std::uint8_t*& bytes) const;
    bool IsExecutable(std::uint32_t rva, std::size_t length = 1) const;
    bool HasRelocation(std::uint32_t rva, std::size_t length) const;

private:
    bool ParseExports(std::string& error);
    bool ParseRelocations(std::string& error);
    bool ReadString(std::uint32_t rva, std::string& result,
                    std::size_t maximum = 4096) const;
    const std::uint8_t* data_ = nullptr;
    std::size_t size_ = 0;
    Metadata metadata_;
    std::vector<Section> sections_;
    std::vector<Export> exports_;
    std::vector<RelocationRange> relocations_;
};

// Accepts a bounded copy of just the image headers, including section headers.
bool ReadMetadata(const std::uint8_t* data, std::size_t size,
                  Metadata& metadata, std::string& error);
// The mapped base must come from the observed module, not its PE header. When
// supplied, a loaded ImageBase may equal that address or the disk preference.
// All other identity fields remain exact matches. A zero base keeps a strict
// disk-to-disk comparison. The optional mismatch receives a static field name.
bool SameImage(const Metadata& disk, const Metadata& loaded,
               std::uint64_t mappedBase = 0, const char** mismatch = nullptr) noexcept;

}  // namespace telemetry::pe
