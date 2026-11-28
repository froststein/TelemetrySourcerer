#include "Inventory.h"
#include "InventoryParsing.h"
#include "WinUtil.h"

#include <fltuser.h>
#include <winsvc.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <set>
#include <string>
#include <vector>

#pragma comment(lib, "Advapi32.lib")
#pragma comment(lib, "FltLib.lib")

namespace telemetry {
namespace {

// Keep the portable parser tied to the SDK's documented layout.
static_assert(FLTFL_ASI_IS_MINIFILTER == 1 && FLTFL_ASI_IS_LEGACYFILTER == 2,
              "Unexpected Filter Manager record flags");
static_assert(offsetof(FILTER_AGGREGATE_STANDARD_INFORMATION, Type.MiniFilter.FrameID) == 12,
              "Unexpected Filter Manager minifilter layout");
static_assert(offsetof(FILTER_AGGREGATE_STANDARD_INFORMATION, Type.MiniFilter.FilterNameLength) == 20,
              "Unexpected Filter Manager minifilter string layout");
static_assert(offsetof(FILTER_AGGREGATE_STANDARD_INFORMATION, Type.LegacyFilter.FilterNameLength) == 12,
              "Unexpected Filter Manager legacy string layout");

class ServiceHandle {
public:
    explicit ServiceHandle(SC_HANDLE handle = nullptr) : handle_(handle) {}
    ~ServiceHandle() { if (handle_) CloseServiceHandle(handle_); }
    ServiceHandle(const ServiceHandle&) = delete;
    ServiceHandle& operator=(const ServiceHandle&) = delete;
    SC_HANDLE get() const { return handle_; }
    explicit operator bool() const { return handle_ != nullptr; }
private:
    SC_HANDLE handle_;
};

class FilterSearchHandle {
public:
    ~FilterSearchHandle() { reset(); }
    FilterSearchHandle() = default;
    FilterSearchHandle(const FilterSearchHandle&) = delete;
    FilterSearchHandle& operator=(const FilterSearchHandle&) = delete;
    HANDLE get() const { return handle_; }
    void reset(HANDLE handle = INVALID_HANDLE_VALUE) {
        if (handle_ && handle_ != INVALID_HANDLE_VALUE) FilterFindClose(handle_);
        handle_ = handle;
    }
private:
    HANDLE handle_ = INVALID_HANDLE_VALUE;
};

// uint64_t storage meets the documented eight-byte filter-buffer alignment.
class AlignedBuffer {
public:
    explicit AlignedBuffer(std::size_t bytes) { resize(bytes); }
    void resize(std::size_t bytes) {
        words_.assign((bytes + sizeof(std::uint64_t) - 1) / sizeof(std::uint64_t), 0);
    }
    void clear() { std::fill(words_.begin(), words_.end(), 0); }
    void* data() { return words_.data(); }
    const void* data() const { return words_.data(); }
    std::size_t size() const { return words_.size() * sizeof(std::uint64_t); }
private:
    std::vector<std::uint64_t> words_;
};

bool ReadApiString(const AlignedBuffer& buffer, const wchar_t* value, std::wstring& text) {
    text.clear();
    if (!value) return true;
    const auto base = reinterpret_cast<std::uintptr_t>(buffer.data());
    const auto address = reinterpret_cast<std::uintptr_t>(value);
    if (address < base || address - base >= buffer.size()) return false;
    return ReadWideString(buffer.data(), buffer.size(), static_cast<std::size_t>(address - base), text);
}

std::wstring ServiceState(DWORD state) {
    switch (state) {
    case SERVICE_STOPPED: return L"Stopped";
    case SERVICE_START_PENDING: return L"Start pending";
    case SERVICE_STOP_PENDING: return L"Stop pending";
    case SERVICE_RUNNING: return L"Running";
    case SERVICE_CONTINUE_PENDING: return L"Continue pending";
    case SERVICE_PAUSE_PENDING: return L"Pause pending";
    case SERVICE_PAUSED: return L"Paused";
    default: return L"Unknown (" + std::to_wstring(state) + L")";
    }
}

std::wstring DriverType(DWORD type) {
    if (type & SERVICE_FILE_SYSTEM_DRIVER) return L"File-system driver";
    if (type & SERVICE_KERNEL_DRIVER) return L"Kernel driver";
    if (type & SERVICE_RECOGNIZER_DRIVER) return L"File-system recognizer";
    return L"Other driver (" + std::to_wstring(type) + L")";
}

std::wstring StartType(DWORD type) {
    switch (type) {
    case SERVICE_BOOT_START: return L"Boot";
    case SERVICE_SYSTEM_START: return L"System";
    case SERVICE_AUTO_START: return L"Automatic";
    case SERVICE_DEMAND_START: return L"Demand";
    case SERVICE_DISABLED: return L"Disabled";
    default: return L"Unknown (" + std::to_wstring(type) + L")";
    }
}

void ReadConfiguration(SC_HANDLE manager, const std::wstring& name, Report& report,
                       std::wstring& startType, std::wstring& path) {
    startType = L"Unavailable";
    path = L"Unavailable";
    ServiceHandle service(OpenServiceW(manager, name.c_str(), SERVICE_QUERY_CONFIG));
    if (!service) {
        const DWORD error = GetLastError();
        AddDiagnostic(report, L"OpenServiceW: " + name, error, SystemErrorMessage(error));
        return;
    }
    AlignedBuffer buffer(4096);
    for (unsigned attempt = 0; attempt < 4; ++attempt) {
        DWORD required = 0;
        auto* configuration = static_cast<QUERY_SERVICE_CONFIGW*>(buffer.data());
        if (QueryServiceConfigW(service.get(), configuration,
                                static_cast<DWORD>(buffer.size()), &required)) {
            std::wstring configuredPath;
            if (!ReadApiString(buffer, configuration->lpBinaryPathName, configuredPath)) {
                AddDiagnostic(report, L"QueryServiceConfigW: " + name, ERROR_INVALID_DATA,
                              L"The configured path points outside the returned buffer or lacks a terminator.");
                return;
            }
            startType = StartType(configuration->dwStartType);
            path = std::move(configuredPath);
            return;
        }
        const DWORD error = GetLastError();
        if (error != ERROR_INSUFFICIENT_BUFFER) {
            AddDiagnostic(report, L"QueryServiceConfigW: " + name, error, SystemErrorMessage(error));
            return;
        }
        if (required <= buffer.size() || required > 64u * 1024u) {
            AddDiagnostic(report, L"QueryServiceConfigW: " + name, ERROR_INVALID_DATA,
                          L"The service configuration reported an invalid or excessive buffer size.");
            return;
        }
        buffer.resize(required);
    }
    AddDiagnostic(report, L"QueryServiceConfigW: " + name, ERROR_RETRY,
                  L"The service configuration kept changing during collection.");
}

void AddFilterError(Report& report, const wchar_t* operation, HRESULT result) {
    const DWORD messageCode = HRESULT_FACILITY(result) == FACILITY_WIN32
        ? HRESULT_CODE(result) : static_cast<DWORD>(result);
    AddDiagnostic(report, operation, static_cast<std::uint32_t>(result),
                  SystemErrorMessage(messageCode), report.rows.empty());
}

}  // namespace

Report CollectDrivers() {
    Report report;
    report.title = L"Driver services";
    report.columns = {L"Service name", L"Display name", L"Type", L"State",
                      L"Start type", L"Configured binary path"};
    report.notes = {
        L"Read-only Service Control Manager inventory of driver services in all states; stopped services are included.",
        L"This is not a complete inventory of loaded kernel modules and does not expose callback addresses.",
        L"Windows omits services the caller cannot query. Configuration access failures are reported separately.",
        L"Paths are the configured service strings, not verified files. Results are a non-atomic snapshot."
    };

    ServiceHandle manager(OpenSCManagerW(nullptr, nullptr,
                                        SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE));
    if (!manager) {
        const DWORD error = GetLastError();
        AddDiagnostic(report, L"OpenSCManagerW", error, SystemErrorMessage(error), true);
        return report;
    }

    constexpr std::size_t maximumPage = 256u * 1024u;
    AlignedBuffer buffer(32u * 1024u);
    std::set<std::wstring> seen;
    DWORD resume = 0;
    bool finished = false;
    for (unsigned page = 0; page < 128; ++page) {
        DWORD required = 0;
        DWORD returned = 0;
        const DWORD previousResume = resume;
        buffer.clear();
        const BOOL success = EnumServicesStatusExW(manager.get(), SC_ENUM_PROCESS_INFO,
            SERVICE_DRIVER, SERVICE_STATE_ALL, static_cast<LPBYTE>(buffer.data()),
            static_cast<DWORD>(buffer.size()), &required, &returned, &resume, nullptr);
        const DWORD error = success ? ERROR_SUCCESS : GetLastError();
        if (!success && error != ERROR_MORE_DATA) {
            AddDiagnostic(report, L"EnumServicesStatusExW", error,
                          SystemErrorMessage(error), report.rows.empty());
            finished = true;
            break;
        }
        if (returned > buffer.size() / sizeof(ENUM_SERVICE_STATUS_PROCESSW)) {
            AddDiagnostic(report, L"EnumServicesStatusExW", ERROR_INVALID_DATA,
                          L"The returned service count exceeds the supplied buffer.", report.rows.empty());
            finished = true;
            break;
        }
        const auto* services = static_cast<const ENUM_SERVICE_STATUS_PROCESSW*>(buffer.data());
        for (DWORD i = 0; i < returned; ++i) {
            std::wstring name;
            std::wstring display;
            if (!ReadApiString(buffer, services[i].lpServiceName, name) || name.empty() ||
                !ReadApiString(buffer, services[i].lpDisplayName, display)) {
                AddDiagnostic(report, L"EnumServicesStatusExW", ERROR_INVALID_DATA,
                              L"A service record contains an invalid name pointer or unterminated string.");
                continue;
            }
            if (!seen.insert(name).second) continue;
            std::wstring startType;
            std::wstring path;
            ReadConfiguration(manager.get(), name, report, startType, path);
            report.rows.push_back({name, display, DriverType(services[i].ServiceStatusProcess.dwServiceType),
                ServiceState(services[i].ServiceStatusProcess.dwCurrentState), startType, path});
        }
        if (success) { finished = true; break; }

        // ERROR_MORE_DATA can contain valid rows. Continue from the API's resume
        // handle, growing within its documented maximum of 256 KiB per page.
        const std::size_t wanted = std::min<std::size_t>(maximumPage,
            std::max<std::size_t>(required, buffer.size() * 2));
        if (wanted > buffer.size()) {
            buffer.resize(wanted);
        } else if (!returned || resume == 0 || resume == previousResume) {
            AddDiagnostic(report, L"EnumServicesStatusExW", ERROR_MORE_DATA,
                          L"The service enumeration made no progress within the maximum page size.",
                          report.rows.empty());
            finished = true;
            break;
        }
    }
    if (!finished) {
        AddDiagnostic(report, L"EnumServicesStatusExW", ERROR_RETRY,
                      L"The driver-service inventory exceeded the bounded pagination limit.",
                      report.rows.empty());
    }
    std::sort(report.rows.begin(), report.rows.end(), [](const auto& a, const auto& b) {
        return a[0] < b[0];
    });
    return report;
}

Report CollectMinifilters() {
    Report report;
    report.title = L"File-system filters";
    report.columns = {L"Filter name", L"Kind", L"Altitude", L"Frame", L"Instances"};
    report.notes = {
        L"Read-only Filter Manager inventory of registered minifilter and legacy-filter metadata.",
        L"This replaces the legacy callback tab with supported metadata queries; callback functions and addresses are not enumerated.",
        L"Results depend on access rights and filters can change during enumeration. No filters are loaded, unloaded, attached, or detached."
    };

    FilterSearchHandle search;
    AlignedBuffer buffer(4096);
    constexpr std::size_t maximumBuffer = 1024u * 1024u;
    bool first = true;
    unsigned resizeAttempts = 0;
    bool finished = false;
    for (unsigned iteration = 0; iteration < 16384; ++iteration) {
        DWORD returned = 0;
        buffer.clear();
        HRESULT result;
        if (first) {
            HANDLE handle = INVALID_HANDLE_VALUE;
            result = FilterFindFirst(FilterAggregateStandardInformation, buffer.data(),
                                     static_cast<DWORD>(buffer.size()), &returned, &handle);
            search.reset(handle);
        } else {
            result = FilterFindNext(search.get(), FilterAggregateStandardInformation, buffer.data(),
                                    static_cast<DWORD>(buffer.size()), &returned);
        }
        if (result == HRESULT_FROM_WIN32(ERROR_NO_MORE_ITEMS)) {
            finished = true;
            break;
        }
        if (result == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER)) {
            if (++resizeAttempts > 8 || returned <= buffer.size() || returned > maximumBuffer) {
                AddDiagnostic(report, first ? L"FilterFindFirst" : L"FilterFindNext", ERROR_MORE_DATA,
                              L"Filter information exceeded the bounded buffer retry limit or reported an invalid size.",
                              report.rows.empty());
                finished = true;
                break;
            }
            buffer.resize(returned);
            continue;
        }
        if (FAILED(result)) {
            AddFilterError(report, first ? L"FilterFindFirst" : L"FilterFindNext", result);
            finished = true;
            break;
        }
        if ((first && (!search.get() || search.get() == INVALID_HANDLE_VALUE)) || returned > buffer.size()) {
            AddDiagnostic(report, first ? L"FilterFindFirst" : L"FilterFindNext", ERROR_INVALID_DATA,
                          L"Filter Manager returned an invalid search handle or byte count.", report.rows.empty());
            finished = true;
            break;
        }
        std::vector<inventory::FilterRecord> filters;
        std::wstring parseError;
        if (!inventory::ParseFilterRecords(buffer.data(), returned, filters, parseError)) {
            AddDiagnostic(report, first ? L"FilterFindFirst" : L"FilterFindNext", ERROR_INVALID_DATA,
                          parseError, report.rows.empty());
            finished = true;
            break;
        }
        for (const auto& filter : filters) {
            report.rows.push_back({filter.name, filter.legacy ? L"Legacy filter" : L"Minifilter",
                filter.altitude, filter.legacy ? L"Not applicable" : std::to_wstring(filter.frame),
                filter.legacy ? L"Not applicable" : std::to_wstring(filter.instances)});
        }
        first = false;
        resizeAttempts = 0;
    }
    if (!finished) {
        AddDiagnostic(report, L"FilterFindNext", ERROR_RETRY,
                      L"Filter enumeration exceeded the bounded record limit.", report.rows.empty());
    }
    return report;
}

}  // namespace telemetry
