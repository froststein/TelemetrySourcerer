#include "UmHooks.h"
#include "PeImage.h"
#include "WinUtil.h"

#include <psapi.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <iomanip>
#include <limits>
#include <sstream>
#include <vector>

namespace telemetry {
namespace {

constexpr std::size_t ComparisonSize = 16;
constexpr std::size_t MaximumFileSize = 512ull * 1024 * 1024;
constexpr std::size_t MaximumHeaderSize = 1024 * 1024;

class ModuleReference {
public:
    explicit ModuleReference(HMODULE observed) {
        // Hold a reference to an already loaded module; no new DLL is loaded.
        GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
            reinterpret_cast<LPCWSTR>(observed), &handle_);
    }
    ~ModuleReference() { if (handle_) FreeLibrary(handle_); }
    ModuleReference(const ModuleReference&) = delete;
    ModuleReference& operator=(const ModuleReference&) = delete;
    HMODULE get() const noexcept { return handle_; }
private:
    HMODULE handle_ = nullptr;
};

class ReadOnlyView {
public:
    explicit ReadOnlyView(HANDLE mapping) : data_(MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0)) {}
    ~ReadOnlyView() { if (data_) UnmapViewOfFile(data_); }
    ReadOnlyView(const ReadOnlyView&) = delete;
    ReadOnlyView& operator=(const ReadOnlyView&) = delete;
    const std::uint8_t* data() const noexcept { return static_cast<const std::uint8_t*>(data_); }
private:
    void* data_;
};

std::wstring Hex(std::uint64_t value) {
    std::wostringstream output;
    output << L"0x" << std::hex << std::uppercase << value;
    return output.str();
}

std::wstring Ascii(const std::string& value) { return std::wstring(value.begin(), value.end()); }

std::wstring ExportName(const std::string& value) {
    if (value.empty()) return {};
    const auto length = static_cast<int>(value.size());
    const auto required = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
        value.data(), length, nullptr, 0);
    if (required > 0) {
        std::wstring converted(static_cast<std::size_t>(required), L'\0');
        if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), length,
            converted.data(), required) == required) return converted;
    }
    // Export names are specified as ASCII. Show unusual bytes explicitly.
    std::wostringstream escaped;
    for (const unsigned char byte : value) {
        if (byte >= 0x20 && byte <= 0x7e) escaped << static_cast<wchar_t>(byte);
        else escaped << L"\\x" << std::hex << std::setw(2) << std::setfill(L'0')
                     << static_cast<unsigned int>(byte);
    }
    return escaped.str();
}

bool ReadSelf(const void* address, void* destination, std::size_t size) {
    SIZE_T read = 0;
    return ReadProcessMemory(GetCurrentProcess(), address, destination, size, &read) && read == size;
}

std::uint16_t U16(const std::uint8_t* value) {
    return static_cast<std::uint16_t>(value[0] | (static_cast<unsigned int>(value[1]) << 8));
}

std::uint32_t U32(const std::uint8_t* value) {
    return static_cast<std::uint32_t>(value[0]) | (static_cast<std::uint32_t>(value[1]) << 8) |
        (static_cast<std::uint32_t>(value[2]) << 16) | (static_cast<std::uint32_t>(value[3]) << 24);
}

bool ReadLoadedMetadata(HMODULE module, DWORD imageSize, pe::Metadata& metadata,
                        std::string& error) {
    std::array<std::uint8_t, 64> dos{};
    if (imageSize < dos.size() || !ReadSelf(module, dos.data(), dos.size())) {
        error = "The loaded DOS header is unreadable.";
        return false;
    }
    const std::size_t ntOffset = U32(dos.data() + 60);
    if (U16(dos.data()) != 0x5a4d || ntOffset < 64 || ntOffset > MaximumHeaderSize ||
        !ContainsRange(imageSize, ntOffset, 24)) {
        error = "The loaded PE header offset is invalid.";
        return false;
    }
    const auto* base = reinterpret_cast<const std::uint8_t*>(module);
    std::array<std::uint8_t, 24> nt{};
    if (!ReadSelf(base + ntOffset, nt.data(), nt.size())) {
        error = "The loaded PE header is unreadable.";
        return false;
    }
    const std::size_t headerBytes = ntOffset + nt.size() + U16(nt.data() + 20) +
        static_cast<std::size_t>(U16(nt.data() + 6)) * 40;
    if (headerBytes > MaximumHeaderSize || headerBytes > imageSize) {
        error = "Loaded section headers exceed the inspection limit or image size.";
        return false;
    }
    std::vector<std::uint8_t> headers(headerBytes);
    if (!ReadSelf(module, headers.data(), headers.size())) {
        error = "The loaded section headers are unreadable.";
        return false;
    }
    return pe::ReadMetadata(headers.data(), headers.size(), metadata, error);
}

bool ModulePath(HMODULE module, std::wstring& path) {
    std::vector<wchar_t> buffer(512);
    while (buffer.size() <= 32768) {
        const DWORD count = GetModuleFileNameW(module, buffer.data(), static_cast<DWORD>(buffer.size()));
        if (!count) return false;
        if (count < buffer.size()) { path.assign(buffer.data(), count); return true; }
        if (buffer.size() == 32768) break;
        buffer.resize(std::min<std::size_t>(buffer.size() * 2, 32768));
    }
    SetLastError(ERROR_INSUFFICIENT_BUFFER);
    return false;
}

bool EnumerateModules(Report& report, std::vector<HMODULE>& modules) {
    modules.resize(256);
    for (unsigned attempt = 0; attempt < 8; ++attempt) {
        DWORD needed = 0;
        if (!EnumProcessModulesEx(GetCurrentProcess(), modules.data(),
            static_cast<DWORD>(modules.size() * sizeof(HMODULE)), &needed, LIST_MODULES_ALL)) {
            const auto error = GetLastError();
            AddDiagnostic(report, L"Enumerate loaded modules", error, SystemErrorMessage(error), true);
            return false;
        }
        if (needed % sizeof(HMODULE)) {
            AddDiagnostic(report, L"Enumerate loaded modules", ERROR_INVALID_DATA,
                L"Windows returned a misaligned module-array size.", true);
            return false;
        }
        const auto count = static_cast<std::size_t>(needed) / sizeof(HMODULE);
        if (count <= modules.size()) { modules.resize(count); return true; }
        if (count > 65536) break;
        modules.resize(std::min<std::size_t>(65536, count + 64));
    }
    AddDiagnostic(report, L"Enumerate loaded modules", ERROR_MORE_DATA,
        L"The module list kept growing or exceeded the inspection resource limit.", true);
    return false;
}

struct Counts {
    std::size_t inspectedModules = 0;
    std::size_t compared = 0;
    std::size_t forwarded = 0;
    std::size_t data = 0;
    std::size_t relocated = 0;
    std::size_t unreadable = 0;
};

void InspectModule(HMODULE observed, Report& report, Counts& counts) {
    ModuleReference module(observed);
    if (!module.get()) {
        const auto error = GetLastError();
        AddDiagnostic(report, L"Reference loaded module " + Hex(reinterpret_cast<std::uintptr_t>(observed)),
            error, L"The module may have unloaded during enumeration. " + SystemErrorMessage(error));
        return;
    }
    std::wstring path;
    if (!ModulePath(module.get(), path)) {
        const auto error = GetLastError();
        AddDiagnostic(report, L"Read loaded module path", error, SystemErrorMessage(error));
        return;
    }
    const std::wstring operation = L"Inspect " + path;
    MODULEINFO moduleInfo{};
    if (!GetModuleInformation(GetCurrentProcess(), module.get(), &moduleInfo,
        static_cast<DWORD>(sizeof(moduleInfo)))) {
        const auto error = GetLastError();
        AddDiagnostic(report, operation, error, SystemErrorMessage(error));
        return;
    }
    UniqueHandle file(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!file) {
        const auto error = GetLastError();
        AddDiagnostic(report, operation, error, L"Unable to open the disk image. " + SystemErrorMessage(error));
        return;
    }
    LARGE_INTEGER fileSize{};
    if (!GetFileSizeEx(file.get(), &fileSize)) {
        const auto error = GetLastError();
        AddDiagnostic(report, operation, error, SystemErrorMessage(error));
        return;
    }
    if (fileSize.QuadPart < 64 || static_cast<std::uint64_t>(fileSize.QuadPart) > MaximumFileSize) {
        AddDiagnostic(report, operation, ERROR_FILE_TOO_LARGE,
            L"Disk image is empty, too small, or exceeds the 512 MiB inspection limit.");
        return;
    }
    // A raw PAGE_READONLY mapping never invokes the DLL loader or executable
    // image mapping. RVAs are translated through the validated PE section table.
    UniqueHandle mapping(CreateFileMappingW(file.get(), nullptr, PAGE_READONLY, 0, 0, nullptr));
    if (!mapping) {
        const auto error = GetLastError();
        AddDiagnostic(report, operation, error, SystemErrorMessage(error));
        return;
    }
    ReadOnlyView view(mapping.get());
    if (!view.data()) {
        const auto error = GetLastError();
        AddDiagnostic(report, operation, error, SystemErrorMessage(error));
        return;
    }
    pe::Image disk;
    std::string parseError;
    if (!disk.Parse(view.data(), static_cast<std::size_t>(fileSize.QuadPart), parseError)) {
        AddDiagnostic(report, operation, ERROR_BAD_EXE_FORMAT, Ascii(parseError));
        return;
    }
    pe::Metadata loaded;
    if (!ReadLoadedMetadata(module.get(), moduleInfo.SizeOfImage, loaded, parseError)) {
        AddDiagnostic(report, operation, ERROR_BAD_EXE_FORMAT, Ascii(parseError));
        return;
    }
    const auto mappedBase = static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(module.get()));
    const char* differingField = nullptr;
    if (!pe::SameImage(disk.metadata(), loaded, mappedBase, &differingField)) {
        AddDiagnostic(report, operation, ERROR_REVISION_MISMATCH,
            L"Loaded and disk image metadata differ (" + Ascii(differingField) +
            L"); byte comparison was skipped. ImageBase: disk=" + Hex(disk.metadata().preferredBase) +
            L", loaded=" + Hex(loaded.preferredBase) + L", mapped=" + Hex(mappedBase) + L".");
        return;
    }
    if (loaded.imageSize != moduleInfo.SizeOfImage || moduleInfo.lpBaseOfDll != module.get()) {
        AddDiagnostic(report, operation, ERROR_REVISION_MISMATCH,
            L"Loaded PE bounds disagree with GetModuleInformation; byte comparison was skipped. "
            L"SizeOfImage: header=" + Hex(loaded.imageSize) + L", reported=" +
            Hex(moduleInfo.SizeOfImage) + L". Base: observed=" + Hex(mappedBase) +
            L", reported=" + Hex(reinterpret_cast<std::uintptr_t>(moduleInfo.lpBaseOfDll)) + L".");
        return;
    }
    ++counts.inspectedModules;
    std::size_t unreadableHere = 0;
    const auto* base = reinterpret_cast<const std::uint8_t*>(module.get());
    for (const auto& exported : disk.exports()) {
        if (exported.forwarded) { ++counts.forwarded; continue; }
        if (!exported.rva || !disk.IsExecutable(exported.rva)) { ++counts.data; continue; }
        // Relocations legitimately change loaded bytes. Exclude the whole entry
        // window rather than reconstructing or writing function bytes.
        if (disk.HasRelocation(exported.rva, ComparisonSize)) { ++counts.relocated; continue; }
        const std::uint8_t* original = nullptr;
        if (!disk.IsExecutable(exported.rva, ComparisonSize) ||
            !disk.ReadRva(exported.rva, ComparisonSize, original) ||
            !ContainsRange(moduleInfo.SizeOfImage, exported.rva, ComparisonSize)) {
            ++unreadableHere;
            continue;
        }
        std::array<std::uint8_t, ComparisonSize> loadedBytes{};
        if (!ReadSelf(base + exported.rva, loadedBytes.data(), loadedBytes.size())) {
            ++unreadableHere;
            continue;
        }
        ++counts.compared;
        if (std::memcmp(original, loadedBytes.data(), loadedBytes.size()) != 0) {
            report.rows.push_back({ path, ExportName(exported.name),
                std::to_wstring(exported.ordinal), Hex(exported.rva), L"Entry bytes differ" });
        }
    }
    counts.unreadable += unreadableHere;
    if (unreadableHere) {
        AddDiagnostic(report, operation, ERROR_PARTIAL_COPY,
            std::to_wstring(unreadableHere) + L" executable export entries were not safely comparable.");
    }
}

}  // namespace

Report CollectHooks() {
    Report report;
    report.title = L"DLL entry differences";
    report.columns = { L"Module", L"Function", L"Ordinal", L"RVA", L"Comparison" };
    report.notes = {
        L"Scope: named executable exports in this application's own process; first 16 bytes only.",
        L"Differences are observations, not proof of a malicious hook or attribution to a security product.",
        L"Forwarded/data exports, ordinal-only exports, other processes, and IAT/EAT integrity are outside this scan.",
        L"Disk images are read-only baselines, not independently authenticated clean copies. Legitimate instrumentation and loader changes can produce differences."
    };
    std::vector<HMODULE> modules;
    if (!EnumerateModules(report, modules)) return report;
    Counts counts;
    for (const auto module : modules) InspectModule(module, report, counts);
    report.notes.push_back(std::to_wstring(counts.inspectedModules) + L" of " +
        std::to_wstring(modules.size()) + L" loaded module images inspected; " +
        std::to_wstring(counts.compared) + L" export entry windows compared; " +
        std::to_wstring(report.rows.size()) + L" differences.");
    report.notes.push_back(L"Excluded: " + std::to_wstring(counts.forwarded) + L" forwarded exports, " +
        std::to_wstring(counts.data) + L" data/null exports, " +
        std::to_wstring(counts.relocated) + L" entry windows overlapping base relocations, " +
        std::to_wstring(counts.unreadable) + L" unreadable or boundary-limited entry windows.");
    if (counts.relocated) {
        AddDiagnostic(report, L"Relocation-aware comparison", 0,
            L"Relocated entry windows were excluded to avoid ASLR false positives; comparison coverage is partial.");
    }
    if (!counts.compared) {
        AddDiagnostic(report, L"DLL entry comparison", ERROR_NOT_FOUND,
            L"No executable export entry window was successfully compared.", true);
    }
    return report;
}

}  // namespace telemetry
