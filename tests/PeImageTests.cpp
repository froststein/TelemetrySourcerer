#include "PeImage.h"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <functional>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <vector>

namespace {
using Bytes = std::vector<std::uint8_t>;

void Check(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

void W16(Bytes& bytes, std::size_t offset, std::uint16_t value) {
    bytes.at(offset) = static_cast<std::uint8_t>(value);
    bytes.at(offset + 1) = static_cast<std::uint8_t>(value >> 8);
}

void W32(Bytes& bytes, std::size_t offset, std::uint32_t value) {
    W16(bytes, offset, static_cast<std::uint16_t>(value));
    W16(bytes, offset + 2, static_cast<std::uint16_t>(value >> 16));
}

void W64(Bytes& bytes, std::size_t offset, std::uint64_t value) {
    W32(bytes, offset, static_cast<std::uint32_t>(value));
    W32(bytes, offset + 4, static_cast<std::uint32_t>(value >> 32));
}

Bytes Fixture() {
    Bytes bytes(0x800);
    W16(bytes, 0, 0x5a4d);
    W32(bytes, 60, 0x80);
    W32(bytes, 0x80, 0x4550);
    W16(bytes, 0x84, 0x8664);
    W16(bytes, 0x86, 3);
    W32(bytes, 0x88, 1234);
    W16(bytes, 0x94, 240);
    W16(bytes, 0x98, 0x20b);
    W32(bytes, 0xa8, 0x1000);  // EntryPoint
    W32(bytes, 0xb0, 0x80000000);  // ImageBase low
    W32(bytes, 0xb4, 1);
    W32(bytes, 0xd0, 0x4000);  // SizeOfImage
    W32(bytes, 0xd4, 0x200);  // SizeOfHeaders
    W32(bytes, 0x104, 16);  // NumberOfRvaAndSizes
    W32(bytes, 0x108, 0x2000);  // Export directory
    W32(bytes, 0x10c, 0x100);
    W32(bytes, 0x130, 0x3000);  // Base relocations
    W32(bytes, 0x134, 12);
    for (std::size_t i = 0; i < 3; ++i) {
        const auto section = 0x188 + i * 40;
        W32(bytes, section + 8, 0x200);
        W32(bytes, section + 12, static_cast<std::uint32_t>((i + 1) * 0x1000));
        W32(bytes, section + 16, 0x200);
        W32(bytes, section + 20, static_cast<std::uint32_t>((i + 1) * 0x200));
        W32(bytes, section + 36, i == 0 ? 0x60000020 : 0x40000040);
    }
    for (std::size_t i = 0; i < 0x200; ++i) bytes[0x200 + i] = static_cast<std::uint8_t>(i);
    W32(bytes, 0x410, 7);  // Ordinal base
    W32(bytes, 0x414, 3);  // Function count
    W32(bytes, 0x418, 3);  // Name count
    W32(bytes, 0x41c, 0x2040);  // Function table
    W32(bytes, 0x420, 0x2050);  // Name table
    W32(bytes, 0x424, 0x2060);  // Ordinal table
    W32(bytes, 0x440, 0x1000);
    W32(bytes, 0x444, 0x20c0);
    W32(bytes, 0x448, 0x21c0);
    W32(bytes, 0x450, 0x2080);
    W32(bytes, 0x454, 0x2088);
    W32(bytes, 0x458, 0x2098);
    W16(bytes, 0x460, 0);
    W16(bytes, 0x462, 1);
    W16(bytes, 0x464, 2);
    std::memcpy(bytes.data() + 0x480, "Example", 8);
    std::memcpy(bytes.data() + 0x488, "Forwarded", 10);
    std::memcpy(bytes.data() + 0x498, "Data", 5);
    std::memcpy(bytes.data() + 0x4c0, "KERNEL32.Sleep", 15);
    W32(bytes, 0x600, 0x1000);
    W32(bytes, 0x604, 12);
    return bytes;
}

Bytes Fixture32() {
    auto bytes = Fixture();
    W16(bytes, 0x84, 0x014c);
    W16(bytes, 0x98, 0x10b);
    W32(bytes, 0xb4, 0x00400000);
    std::fill(bytes.begin() + 0xf8, bytes.begin() + 0x188, 0);
    W32(bytes, 0xf4, 16);
    W32(bytes, 0xf8, 0x2000);
    W32(bytes, 0xfc, 0x100);
    W32(bytes, 0x120, 0x3000);
    W32(bytes, 0x124, 12);
    return bytes;
}

unsigned rejectedCases = 0;
void Reject(const std::function<void(Bytes&)>& mutation, const char* description) {
    auto bytes = Fixture();
    mutation(bytes);
    telemetry::pe::Image image;
    std::string error;
    if (image.Parse(bytes.data(), bytes.size(), error)) throw std::runtime_error(description);
    Check(!error.empty(), "Rejected input must have an explanation");
    ++rejectedCases;
}

void ValidImage() {
    auto bytes = Fixture();
    telemetry::pe::Image image;
    std::string error;
    Check(image.Parse(bytes.data(), bytes.size(), error), "Valid PE64 fixture was rejected");
    Check(image.exports().size() == 3, "Named exports were lost");
    Check(image.exports()[0].name == "Example", "Export name was misread");
    Check(image.exports()[0].ordinal == 7 && image.exports()[2].ordinal == 9,
        "Export ordinals must include the ordinal base");
    Check(image.exports()[1].forwarded && !image.exports()[0].forwarded,
        "Forwarded exports were not identified");
    Check(image.IsExecutable(0x1000, 16) && !image.IsExecutable(0x21c0),
        "Data and executable exports were not distinguished");
    const std::uint8_t* code = nullptr;
    Check(image.ReadRva(0x1000, 16, code) && code == bytes.data() + 0x200,
        "RVA translation ignored raw section offsets");
    Check(!image.ReadRva(0xfffffff0, 32, code), "Wrapping RVA range was accepted");
    Check(!image.ReadRva(0x1000, std::numeric_limits<std::size_t>::max(), code),
        "Wrapping length was accepted");
    Check(!image.HasRelocation(0x1000, 16), "ABSOLUTE relocation padding was treated as a fixup");
    auto metadata = image.metadata();
    Check(telemetry::pe::SameImage(metadata, image.metadata()), "Identical image metadata failed");
    ++metadata.timestamp;
    Check(!telemetry::pe::SameImage(metadata, image.metadata()), "Changed image identity was accepted");

    // PE32 has a different ImageBase, directory-count and directory location.
    auto pe32 = Fixture32();
    Check(image.Parse(pe32.data(), pe32.size(), error), "Valid PE32 fixture was rejected");
    Check(image.metadata().preferredBase == 0x00400000 && image.exports().size() == 3,
        "PE32 optional header fields were misread");
}

void LoadedImageIdentity() {
    using telemetry::pe::Metadata;
    using telemetry::pe::SameImage;
    struct IdentityCase {
        const char* field;
        void (*change)(Metadata&);
    };
    const IdentityCase changes[] = {
        {"Machine", [](Metadata& m) { ++m.machine; }},
        {"OptionalHeader.Magic", [](Metadata& m) { ++m.magic; }},
        {"NumberOfSections", [](Metadata& m) { ++m.sectionCount; }},
        {"TimeDateStamp", [](Metadata& m) { ++m.timestamp; }},
        {"SizeOfImage", [](Metadata& m) { ++m.imageSize; }},
        {"SizeOfHeaders", [](Metadata& m) { ++m.headerSize; }},
        {"CheckSum", [](Metadata& m) { ++m.checksum; }},
        {"AddressOfEntryPoint", [](Metadata& m) { ++m.entryPoint; }},
        {"e_lfanew", [](Metadata& m) { ++m.peOffset; }},
        {"ExportDirectory.RVA", [](Metadata& m) { ++m.exportRva; }},
        {"ExportDirectory.Size", [](Metadata& m) { ++m.exportSize; }},
        {"BaseRelocationDirectory.RVA", [](Metadata& m) { ++m.relocationRva; }},
        {"BaseRelocationDirectory.Size", [](Metadata& m) { ++m.relocationSize; }}
    };
    for (const bool pe32 : {false, true}) {
        const auto bytes = pe32 ? Fixture32() : Fixture();
        telemetry::pe::Image disk;
        std::string error;
        Check(disk.Parse(bytes.data(), bytes.size(), error), "Identity fixture was rejected");

        // A loaded-header snapshot is shorter than the raw file. ASLR can also
        // replace its ImageBase field without changing the image's identity.
        Bytes headers(bytes.begin(), bytes.begin() + disk.metadata().headerSize);
        const std::uint64_t mappedBase = pe32 ? 0x65000000ull : 0x00007ffb12340000ull;
        if (pe32) W32(headers, 0xb4, static_cast<std::uint32_t>(mappedBase));
        else W64(headers, 0xb0, mappedBase);
        Metadata loaded;
        Check(telemetry::pe::ReadMetadata(headers.data(), headers.size(), loaded, error),
            "Header-only ASLR snapshot was rejected");
        Check(loaded.preferredBase == mappedBase, "Loaded ImageBase width or offset was misread");
        Check(!SameImage(disk.metadata(), loaded),
            "Disk-to-disk comparison unexpectedly ignored ImageBase");
        const char* mismatch = "stale";
        Check(SameImage(disk.metadata(), loaded, mappedBase, &mismatch) && !mismatch,
            "The loader's exact ASLR base was treated as a different image");
        Check(!SameImage(disk.metadata(), loaded, mappedBase + 0x10000, &mismatch) &&
            mismatch && std::strcmp(mismatch, "ImageBase") == 0,
            "An unrelated loaded ImageBase was accepted");
        Check(!SameImage(disk.metadata(), loaded, 0, &mismatch),
            "An unverified ASLR base was accepted");
        Check(SameImage(disk.metadata(), disk.metadata(), mappedBase),
            "A loader-preserved preferred ImageBase was rejected");
        Check(SameImage(disk.metadata(), disk.metadata(), disk.metadata().preferredBase),
            "An image loaded at its preferred base was rejected");

        // Allowing the observed ASLR address must not mask real identity
        // differences, including a replaced on-disk file with the same base.
        for (const auto& item : changes) {
            auto different = loaded;
            item.change(different);
            Check(!SameImage(disk.metadata(), different, mappedBase, &mismatch) &&
                mismatch && std::strcmp(mismatch, item.field) == 0,
                "ASLR handling hid a changed image-identity field");
        }
        auto different = loaded;
        different.preferredBase = 0;
        Check(!SameImage(disk.metadata(), different, mappedBase, &mismatch),
            "A zero loaded ImageBase was accepted");
        Check(disk.metadata().preferredBase != mappedBase && loaded.preferredBase == mappedBase,
            "Identity comparison modified its input metadata");
    }
}

void RelocationsAndBoundaries() {
    auto bytes = Fixture();
    W16(bytes, 0x608, 0xa004);  // DIR64 covers 0x1004 through 0x100b.
    telemetry::pe::Image image;
    std::string error;
    Check(image.Parse(bytes.data(), bytes.size(), error), "DIR64 fixture was rejected");
    Check(image.HasRelocation(0x1000, 16), "DIR64 entry overlap was missed");
    Check(image.HasRelocation(0x100b, 1), "Trailing relocation byte overlap was missed");
    Check(!image.HasRelocation(0x100c, 1), "Adjacent window was incorrectly excluded");
    W16(bytes, 0x608, 0x300c);  // HIGHLOW, different width.
    Check(image.Parse(bytes.data(), bytes.size(), error), "HIGHLOW fixture was rejected");
    Check(image.HasRelocation(0x1000, 16) && !image.HasRelocation(0x1010, 1),
        "HIGHLOW width was not respected");
    W16(bytes, 0x608, 0x4004);  // HIGHADJ consumes its second slot as data.
    W16(bytes, 0x60a, 0xffff);
    Check(image.Parse(bytes.data(), bytes.size(), error), "HIGHADJ pair was rejected");
    Check(image.HasRelocation(0x1004, 2), "HIGHADJ overlap was missed");

    bytes = Fixture();
    W32(bytes, 0x190, 0x300);  // Text virtual size exceeds raw bytes.
    Check(image.Parse(bytes.data(), bytes.size(), error), "Zero-fill section tail was rejected");
    const std::uint8_t* data = nullptr;
    Check(image.IsExecutable(0x1210, 16) && !image.ReadRva(0x1210, 16, data),
        "A virtual zero-fill tail was incorrectly treated as disk bytes");
    Check(!image.IsExecutable(0x12f8, 16), "Executable range crossed a section boundary");
}

void MalformedImages() {
    Reject([](Bytes& b) { W16(b, 0, 0); }, "Missing DOS signature accepted");
    Reject([](Bytes& b) { W32(b, 60, 0xfffffff0); }, "Out-of-bounds PE offset accepted");
    Reject([](Bytes& b) { W16(b, 0x94, 0xffff); }, "Truncated optional header accepted");
    Reject([](Bytes& b) { W32(b, 0x104, 0xffffffff); }, "Unbounded directory count accepted");
    Reject([](Bytes& b) { W16(b, 0x84, 0xaa64); }, "Unsupported machine accepted");
    Reject([](Bytes& b) { W16(b, 0x86, 97); }, "Invalid section count accepted");
    Reject([](Bytes& b) { W32(b, 0xd0, 0x100); }, "Image smaller than headers accepted");
    Reject([](Bytes& b) { W32(b, 0x19c, 0xfffffff0); }, "Raw section overflow accepted");
    Reject([](Bytes& b) { W32(b, 0x1bc, 0x1000); }, "Overlapping virtual sections accepted");
    Reject([](Bytes& b) { W32(b, 0x1c4, 0x200); }, "Overlapping raw sections accepted");
    Reject([](Bytes& b) { W32(b, 0x418, 0xffffffff); }, "Unbounded export count accepted");
    Reject([](Bytes& b) { W32(b, 0x420, 0x3fff); }, "Truncated export-name table accepted");
    Reject([](Bytes& b) { W16(b, 0x460, 3); }, "Out-of-range ordinal index accepted");
    Reject([](Bytes& b) { W32(b, 0x410, 0xffffffff); }, "Ordinal addition overflow accepted");
    Reject([](Bytes& b) { W32(b, 0x440, 0xffffffff); }, "Out-of-image export accepted");
    Reject([](Bytes& b) { W32(b, 0x450, 0); }, "Null export-name RVA accepted");
    Reject([](Bytes& b) { W32(b, 0x450, 0x2200); }, "Unbacked export-name RVA accepted");
    Reject([](Bytes& b) { std::fill(b.begin() + 0x480, b.begin() + 0x600, 0xff); },
        "Unterminated export-name string accepted");
    Reject([](Bytes& b) { W32(b, 0x10c, 0xc8); }, "Unbounded forwarder string accepted");
    Reject([](Bytes& b) { W32(b, 0x134, 0); }, "Mismatched relocation RVA and length accepted");
    Reject([](Bytes& b) { W32(b, 0x604, 0); }, "Zero-length relocation block accepted");
    Reject([](Bytes& b) { W32(b, 0x604, 16); }, "Oversized relocation block accepted");
    Reject([](Bytes& b) { W16(b, 0x608, 0x6004); }, "Unsupported relocation type accepted");
    Reject([](Bytes& b) { W16(b, 0x60a, 0x4004); }, "Incomplete HIGHADJ pair accepted");
    Reject([](Bytes& b) { W32(b, 0x600, 0xfffff000); W16(b, 0x608, 0xafff); },
        "Wrapping relocation target accepted");

    auto bytes = Fixture();
    telemetry::pe::Image image;
    std::string error;
    Check(!image.Parse(nullptr, bytes.size(), error), "Null input accepted");
    for (std::size_t size = 0; size < bytes.size(); ++size) {
        Check(!image.Parse(bytes.data(), size, error), "A truncated raw image was accepted");
    }
}

}  // namespace

int main() {
    try {
        ValidImage();
        LoadedImageIdentity();
        RelocationsAndBoundaries();
        MalformedImages();
        std::cout << "PE parser checks passed: PE32/PE32+, exports, forwarding, ordinals, "
            "relocations, ASLR-aware image identity, range boundaries, " << rejectedCases <<
            " malformed fixtures, and 2048 truncated prefixes.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "PE parser test failed: " << error.what() << '\n';
        return 1;
    }
}
