#include "PeImage.h"

#include <algorithm>
#include <limits>
#include <utility>

namespace telemetry::pe {
namespace {

bool Within(std::size_t size, std::size_t offset, std::size_t length) {
    return offset <= size && length <= size - offset;
}

std::uint16_t U16(const std::uint8_t* bytes) {
    return static_cast<std::uint16_t>(bytes[0] | (static_cast<std::uint16_t>(bytes[1]) << 8));
}

std::uint32_t U32(const std::uint8_t* bytes) {
    return static_cast<std::uint32_t>(bytes[0]) |
           (static_cast<std::uint32_t>(bytes[1]) << 8) |
           (static_cast<std::uint32_t>(bytes[2]) << 16) |
           (static_cast<std::uint32_t>(bytes[3]) << 24);
}

std::uint64_t U64(const std::uint8_t* bytes) {
    return static_cast<std::uint64_t>(U32(bytes)) |
           (static_cast<std::uint64_t>(U32(bytes + 4)) << 32);
}

bool Fail(std::string& error, const char* message) {
    error = message;
    return false;
}

bool Intersects(std::uint64_t a, std::uint64_t aSize,
                std::uint64_t b, std::uint64_t bSize) {
    return aSize && bSize && a < b + bSize && b < a + aSize;
}

}  // namespace

bool ReadMetadata(const std::uint8_t* data, std::size_t size,
                  Metadata& metadata, std::string& error) {
    metadata = {};
    error.clear();
    if (!data || size < 64 || U16(data) != 0x5a4d)
        return Fail(error, "Missing or truncated DOS header.");
    const std::size_t nt = U32(data + 60);
    if (nt < 64 || !Within(size, nt, 24) || U32(data + nt) != 0x00004550)
        return Fail(error, "Invalid PE signature or header offset.");
    metadata.peOffset = static_cast<std::uint32_t>(nt);
    metadata.machine = U16(data + nt + 4);
    metadata.sectionCount = U16(data + nt + 6);
    metadata.timestamp = U32(data + nt + 8);
    const auto optionalSize = U16(data + nt + 20);
    const std::size_t optional = nt + 24;
    if (!Within(size, optional, optionalSize) || optionalSize < 2)
        return Fail(error, "Truncated optional header.");
    metadata.magic = U16(data + optional);
    const bool pe64 = metadata.magic == 0x20b;
    if (!pe64 && metadata.magic != 0x10b)
        return Fail(error, "Unsupported optional-header format.");
    if ((pe64 && metadata.machine != 0x8664) || (!pe64 && metadata.machine != 0x014c))
        return Fail(error, "Only x86 and x64 PE images are compared.");
    const std::size_t directoryOffset = pe64 ? 112 : 96;
    if (optionalSize < directoryOffset)
        return Fail(error, "Optional header is shorter than its fixed fields.");
    metadata.entryPoint = U32(data + optional + 16);
    metadata.preferredBase = pe64 ? U64(data + optional + 24) : U32(data + optional + 28);
    metadata.imageSize = U32(data + optional + 56);
    metadata.headerSize = U32(data + optional + 60);
    metadata.checksum = U32(data + optional + 64);
    const auto directoryCount = U32(data + optional + directoryOffset - 4);
    if (directoryCount > (optionalSize - directoryOffset) / 8)
        return Fail(error, "Data-directory count exceeds the optional header.");
    if (directoryCount > 0) {
        metadata.exportRva = U32(data + optional + directoryOffset);
        metadata.exportSize = U32(data + optional + directoryOffset + 4);
    }
    if (directoryCount > 5) {
        metadata.relocationRva = U32(data + optional + directoryOffset + 40);
        metadata.relocationSize = U32(data + optional + directoryOffset + 44);
    }
    if (!metadata.sectionCount || metadata.sectionCount > 96)
        return Fail(error, "Invalid section count.");
    const std::size_t sections = optional + optionalSize;
    const std::size_t sectionBytes = static_cast<std::size_t>(metadata.sectionCount) * 40;
    if (!Within(size, sections, sectionBytes))
        return Fail(error, "Truncated section table.");
    if (metadata.headerSize < sections + sectionBytes ||
        metadata.imageSize < metadata.headerSize || !metadata.imageSize)
        return Fail(error, "Invalid image or header size.");
    if (metadata.entryPoint && metadata.entryPoint >= metadata.imageSize)
        return Fail(error, "Entry point lies outside the image.");
    const auto validDirectory = [&](std::uint32_t rva, std::uint32_t count) {
        if (!rva && !count) return true;
        return rva && count && Within(metadata.imageSize, rva, count);
    };
    if (!validDirectory(metadata.exportRva, metadata.exportSize) ||
        !validDirectory(metadata.relocationRva, metadata.relocationSize))
        return Fail(error, "An inspected data directory lies outside the image.");
    return true;
}

bool SameImage(const Metadata& disk, const Metadata& loaded,
               std::uint64_t mappedBase, const char** mismatch) noexcept {
    if (mismatch) *mismatch = nullptr;
    const auto different = [&](const char* field) {
        if (mismatch) *mismatch = field;
        return false;
    };
    if (disk.machine != loaded.machine) return different("Machine");
    if (disk.magic != loaded.magic) return different("OptionalHeader.Magic");
    if (disk.sectionCount != loaded.sectionCount) return different("NumberOfSections");
    if (disk.timestamp != loaded.timestamp) return different("TimeDateStamp");
    if (disk.imageSize != loaded.imageSize) return different("SizeOfImage");
    if (disk.headerSize != loaded.headerSize) return different("SizeOfHeaders");
    if (disk.checksum != loaded.checksum) return different("CheckSum");
    if (disk.entryPoint != loaded.entryPoint) return different("AddressOfEntryPoint");
    if (disk.peOffset != loaded.peOffset) return different("e_lfanew");
    if (disk.exportRva != loaded.exportRva) return different("ExportDirectory.RVA");
    if (disk.exportSize != loaded.exportSize) return different("ExportDirectory.Size");
    if (disk.relocationRva != loaded.relocationRva) return different("BaseRelocationDirectory.RVA");
    if (disk.relocationSize != loaded.relocationSize) return different("BaseRelocationDirectory.Size");
    // Windows can rewrite the in-memory ImageBase when applying ASLR. Accept
    // only its original preference or the independently observed module base;
    // an unrelated address still indicates an incomparable image.
    if (loaded.preferredBase != disk.preferredBase &&
        (!mappedBase || loaded.preferredBase != mappedBase)) return different("ImageBase");
    return true;
}

bool Image::Parse(const std::uint8_t* data, std::size_t size, std::string& error) {
    data_ = nullptr;
    size_ = 0;
    metadata_ = {};
    sections_.clear();
    exports_.clear();
    relocations_.clear();
    if (!ReadMetadata(data, size, metadata_, error)) return false;
    if (metadata_.headerSize > size)
        return Fail(error, "Raw file does not contain the declared headers.");
    data_ = data;
    size_ = size;
    const auto optionalSize = U16(data + metadata_.peOffset + 20);
    const std::size_t start = static_cast<std::size_t>(metadata_.peOffset) + 24 + optionalSize;
    for (std::size_t i = 0; i < metadata_.sectionCount; ++i) {
        const auto* header = data + start + i * 40;
        Section section;
        section.virtualSize = U32(header + 8);
        section.virtualAddress = U32(header + 12);
        section.rawSize = U32(header + 16);
        section.rawOffset = U32(header + 20);
        section.characteristics = U32(header + 36);
        const auto virtualSpan = std::max(section.virtualSize, section.rawSize);
        if (virtualSpan && (section.virtualAddress < metadata_.headerSize ||
            !Within(metadata_.imageSize, section.virtualAddress, virtualSpan)))
            return Fail(error, "A section lies outside the image or overlaps its headers.");
        if (section.rawSize && (section.rawOffset < metadata_.headerSize ||
            !Within(size, section.rawOffset, section.rawSize)))
            return Fail(error, "A raw section lies outside the file or overlaps its headers.");
        for (const auto& other : sections_) {
            if ((virtualSpan && Intersects(section.virtualAddress, virtualSpan,
                    other.virtualAddress, std::max(other.virtualSize, other.rawSize))) ||
                (section.rawSize && other.rawSize && Intersects(section.rawOffset,
                    section.rawSize, other.rawOffset, other.rawSize)))
                return Fail(error, "Overlapping sections are not comparable.");
        }
        sections_.push_back(section);
    }
    return ParseExports(error) && ParseRelocations(error);
}

bool Image::ReadRva(std::uint32_t rva, std::size_t length, const std::uint8_t*& bytes) const {
    bytes = nullptr;
    if (!data_ || !Within(metadata_.imageSize, rva, length)) return false;
    if (rva < metadata_.headerSize && Within(metadata_.headerSize, rva, length) &&
        Within(size_, rva, length)) {
        bytes = data_ + rva;
        return true;
    }
    for (const auto& section : sections_) {
        if (rva < section.virtualAddress) continue;
        const auto delta = static_cast<std::size_t>(rva - section.virtualAddress);
        if (delta < section.rawSize && Within(section.rawSize, delta, length)) {
            const auto offset = static_cast<std::size_t>(section.rawOffset) + delta;
            if (!Within(size_, offset, length)) return false;
            bytes = data_ + offset;
            return true;
        }
    }
    return false;
}

bool Image::ReadString(std::uint32_t rva, std::string& result, std::size_t maximum) const {
    result.clear();
    for (std::size_t i = 0; i < maximum; ++i) {
        if (i > std::numeric_limits<std::uint32_t>::max() - rva) return false;
        const std::uint8_t* next = nullptr;
        if (!ReadRva(rva + static_cast<std::uint32_t>(i), 1, next)) return false;
        if (!*next) return true;
        result.push_back(static_cast<char>(*next));
    }
    return false;
}

bool Image::ParseExports(std::string& error) {
    if (!metadata_.exportRva) return true;
    const std::uint8_t* directory = nullptr;
    if (metadata_.exportSize < 40 || !ReadRva(metadata_.exportRva, 40, directory))
        return Fail(error, "Truncated export directory.");
    const auto ordinalBase = U32(directory + 16);
    const auto functionCount = U32(directory + 20);
    const auto nameCount = U32(directory + 24);
    const auto functionRva = U32(directory + 28);
    const auto nameRva = U32(directory + 32);
    const auto ordinalRva = U32(directory + 36);
    if (functionCount > 1048576 || nameCount > 262144)
        return Fail(error, "Export counts exceed the inspection resource limit.");
    if (!nameCount) return true;
    if (!functionCount || !functionRva || !nameRva || !ordinalRva)
        return Fail(error, "Named exports have missing address tables.");
    const std::uint8_t* functions = nullptr;
    const std::uint8_t* names = nullptr;
    const std::uint8_t* ordinals = nullptr;
    if (!ReadRva(functionRva, static_cast<std::size_t>(functionCount) * 4, functions) ||
        !ReadRva(nameRva, static_cast<std::size_t>(nameCount) * 4, names) ||
        !ReadRva(ordinalRva, static_cast<std::size_t>(nameCount) * 2, ordinals))
        return Fail(error, "An export table lies outside raw image data.");
    exports_.reserve(nameCount);
    for (std::size_t i = 0; i < nameCount; ++i) {
        const auto ordinalIndex = U16(ordinals + i * 2);
        if (ordinalIndex >= functionCount || ordinalIndex >
            std::numeric_limits<std::uint32_t>::max() - ordinalBase)
            return Fail(error, "An export ordinal is outside its address table.");
        Export value;
        value.ordinal = ordinalBase + ordinalIndex;
        value.rva = U32(functions + static_cast<std::size_t>(ordinalIndex) * 4);
        if (!U32(names + i * 4) || !ReadString(U32(names + i * 4), value.name) || value.name.empty())
            return Fail(error, "An export name is missing or not bounded by raw image data.");
        if (value.rva >= metadata_.imageSize)
            return Fail(error, "An export address lies outside the image.");
        value.forwarded = value.rva >= metadata_.exportRva &&
            value.rva - metadata_.exportRva < metadata_.exportSize;
        if (value.forwarded) {
            std::string forwarder;
            const auto available = static_cast<std::size_t>(metadata_.exportSize -
                (value.rva - metadata_.exportRva));
            if (!ReadString(value.rva, forwarder, std::min<std::size_t>(available, 4096)) || forwarder.empty())
                return Fail(error, "An export forwarder is not terminated inside its directory.");
        }
        exports_.push_back(std::move(value));
    }
    return true;
}

bool Image::ParseRelocations(std::string& error) {
    if (!metadata_.relocationRva) return true;
    if (metadata_.relocationSize > 16 * 1024 * 1024)
        return Fail(error, "Base-relocation directory exceeds the inspection resource limit.");
    const std::uint8_t* directory = nullptr;
    if (!ReadRva(metadata_.relocationRva, metadata_.relocationSize, directory))
        return Fail(error, "Base-relocation directory is not backed by raw image data.");
    std::size_t offset = 0;
    while (offset < metadata_.relocationSize) {
        if (!Within(metadata_.relocationSize, offset, 8))
            return Fail(error, "Truncated relocation block.");
        const auto page = U32(directory + offset);
        const auto blockSize = U32(directory + offset + 4);
        if (blockSize < 8 || blockSize % 4 || page % 4096 ||
            !Within(metadata_.relocationSize, offset, blockSize))
            return Fail(error, "Invalid relocation block size or page.");
        const auto count = (blockSize - 8) / 2;
        for (std::size_t i = 0; i < count; ++i) {
            const auto entry = U16(directory + offset + 8 + i * 2);
            const auto type = entry >> 12;
            if (!type) continue;  // IMAGE_REL_BASED_ABSOLUTE is padding.
            std::uint32_t width = 0;
            switch (type) {
            case 1: case 2: width = 2; break;
            case 3: width = 4; break;
            case 4:
                width = 2;
                if (++i >= count) return Fail(error, "HIGHADJ relocation is missing its second entry.");
                break;
            case 10: width = 8; break;
            default: return Fail(error, "Unsupported base-relocation type; comparison is incomplete.");
            }
            const std::uint64_t target = static_cast<std::uint64_t>(page) + (entry & 0x0fff);
            if (target > std::numeric_limits<std::uint32_t>::max() ||
                !Within(metadata_.imageSize, static_cast<std::size_t>(target), width))
                return Fail(error, "A relocation target lies outside the image.");
            if (relocations_.size() >= 1048576)
                return Fail(error, "Base-relocation count exceeds the inspection resource limit.");
            relocations_.push_back({ static_cast<std::uint32_t>(target), width });
        }
        offset += blockSize;
    }
    std::sort(relocations_.begin(), relocations_.end(), [](const auto& a, const auto& b) {
        return a.rva < b.rva;
    });
    return true;
}

bool Image::IsExecutable(std::uint32_t rva, std::size_t length) const {
    if (!Within(metadata_.imageSize, rva, length)) return false;
    for (const auto& section : sections_) {
        if ((section.characteristics & 0x20000000) && rva >= section.virtualAddress &&
            Within(std::max(section.virtualSize, section.rawSize),
                static_cast<std::size_t>(rva - section.virtualAddress), length)) return true;
    }
    return false;
}

bool Image::HasRelocation(std::uint32_t rva, std::size_t length) const {
    if (!Within(metadata_.imageSize, rva, length)) return true;
    const auto lower = std::lower_bound(relocations_.begin(), relocations_.end(),
        rva > 7 ? rva - 7 : 0, [](const auto& entry, std::uint32_t value) {
            return entry.rva < value;
        });
    for (auto entry = lower; entry != relocations_.end() &&
        entry->rva < static_cast<std::uint64_t>(rva) + length; ++entry) {
        if (Intersects(rva, length, entry->rva, entry->size)) return true;
    }
    return false;
}

}  // namespace telemetry::pe
