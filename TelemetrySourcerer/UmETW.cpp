#include "UmETW.h"
#include "EtwParsing.h"
#include "WinUtil.h"

#include <evntrace.h>
#include <tdh.h>
#include <objbase.h>

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <iterator>
#include <map>
#include <set>
#include <tuple>
#include <vector>

namespace telemetry {
namespace {

constexpr std::size_t kMaxSessions = 4096;
constexpr std::size_t kMaxQueryBytes = 16 * 1024 * 1024;
constexpr unsigned kMaxAttempts = 8;
constexpr std::size_t kNameCharacters = 1024;

struct SessionProperties {
    EVENT_TRACE_PROPERTIES properties{};
    WCHAR loggerName[kNameCharacters]{};
    WCHAR logFileName[kNameCharacters]{};
};

struct Session {
    std::wstring name;
    ULONG64 context = 0;
    std::vector<std::vector<std::wstring>> providerRows;
};

struct GuidLess {
    bool operator()(const GUID& lhs, const GUID& rhs) const noexcept {
        return std::memcmp(&lhs, &rhs, sizeof(GUID)) < 0;
    }
};

using ProviderNames = std::map<GUID, std::wstring, GuidLess>;

// ULONG64 elements guarantee sufficient alignment for Windows ETW records.
class QueryBuffer {
public:
    explicit QueryBuffer(std::size_t bytes = 4096) { resize(bytes); }
    bool resize(std::size_t bytes) {
        if (bytes == 0 || bytes > kMaxQueryBytes) return false;
        words_.assign((bytes + sizeof(ULONG64) - 1) / sizeof(ULONG64), 0);
        bytes_ = bytes;
        return true;
    }
    void* data() { return words_.data(); }
    const std::uint8_t* bytes() const { return reinterpret_cast<const std::uint8_t*>(words_.data()); }
    ULONG capacity() const { return static_cast<ULONG>(bytes_); }
private:
    std::vector<ULONG64> words_;
    std::size_t bytes_ = 0;
};

std::wstring GuidString(const GUID& guid) {
    wchar_t value[40]{};
    return StringFromGUID2(guid, value, static_cast<int>(std::size(value))) ? value : L"(invalid GUID)";
}

void QueryError(Report& report, const std::wstring& operation, ULONG code,
                bool unavailable = false) {
    AddDiagnostic(report, operation, code, SystemErrorMessage(code), unavailable);
}

std::vector<Session> QuerySessions(Report& report) {
    std::vector<Session> sessions;
    std::size_t capacity = 64;
    for (unsigned attempt = 0; attempt < kMaxAttempts; ++attempt) {
        std::vector<SessionProperties> buffers(capacity);
        std::vector<PEVENT_TRACE_PROPERTIES> pointers;
        pointers.reserve(capacity);
        for (auto& buffer : buffers) {
            buffer.properties.Wnode.BufferSize = static_cast<ULONG>(sizeof(SessionProperties));
            buffer.properties.LoggerNameOffset = static_cast<ULONG>(offsetof(SessionProperties, loggerName));
            buffer.properties.LogFileNameOffset = static_cast<ULONG>(offsetof(SessionProperties, logFileName));
            pointers.push_back(&buffer.properties);
        }

        ULONG reported = 0;
        const ULONG status = QueryAllTracesW(pointers.data(), static_cast<ULONG>(pointers.size()), &reported);
        if (status == ERROR_MORE_DATA) {
            const auto next = etw::NextSessionCapacity(capacity, reported, kMaxSessions);
            if (next && attempt + 1 < kMaxAttempts) {
                capacity = next;
                continue;
            }
            AddDiagnostic(report, L"QueryAllTracesW", status,
                          L"The session list changed repeatedly or exceeded the collection limit. Only returned entries are shown.");
        } else if (status != ERROR_SUCCESS) {
            QueryError(report, L"QueryAllTracesW", status, true);
            return sessions;
        } else if (reported > capacity) {
            AddDiagnostic(report, L"QueryAllTracesW", ERROR_INVALID_DATA,
                          L"Windows returned a session count beyond the supplied array.", true);
            return sessions;
        }

        const auto validCount = std::min<std::size_t>(reported, capacity);
        sessions.reserve(validCount);
        std::size_t unresolvedIds = 0;
        for (std::size_t i = 0; i < validCount; ++i) {
            const auto& buffer = buffers[i];
            Session session;
            // Retain the complete value. Truncating an opaque trace handle to
            // the 16-bit provider LoggerId could attribute a provider to the
            // wrong named session on a changed Windows implementation.
            session.context = buffer.properties.Wnode.HistoricalContext;
            if (session.context > 0xffff) ++unresolvedIds;
            const auto offset = buffer.properties.LoggerNameOffset;
            const auto returnedBytes = buffer.properties.Wnode.BufferSize;
            if (returnedBytes < sizeof(EVENT_TRACE_PROPERTIES) || returnedBytes > sizeof(buffer) ||
                offset < sizeof(EVENT_TRACE_PROPERTIES) ||
                !ReadWideString(&buffer, returnedBytes, offset, session.name)) {
                session.name = L"(session name unavailable)";
                AddDiagnostic(report, L"QueryAllTracesW", ERROR_INVALID_DATA,
                              L"An ETW session returned an invalid name offset or unterminated name.");
            }
            sessions.push_back(std::move(session));
        }
        if (unresolvedIds) {
            AddDiagnostic(report, L"ETW session/provider correlation", ERROR_NOT_SUPPORTED,
                          std::to_wstring(unresolvedIds) +
                          L" session identifiers cannot be matched to a 16-bit provider logger ID. Their provider associations remain unresolved.");
        }
        return sessions;
    }
    QueryError(report, L"QueryAllTracesW", ERROR_RETRY, true);
    return sessions;
}

ProviderNames QueryProviderNames(Report& report) {
    ProviderNames names;
    QueryBuffer buffer;
    ULONG used = 0;
    ULONG status = ERROR_INSUFFICIENT_BUFFER;
    for (unsigned attempt = 0; attempt < kMaxAttempts; ++attempt) {
        used = buffer.capacity();
        status = TdhEnumerateProviders(static_cast<PPROVIDER_ENUMERATION_INFO>(buffer.data()), &used);
        if (status != ERROR_INSUFFICIENT_BUFFER) break;
        if (attempt + 1 == kMaxAttempts || used <= buffer.capacity() || !buffer.resize(used)) break;
    }
    if (status != ERROR_SUCCESS) {
        QueryError(report, L"TdhEnumerateProviders (names; GUIDs remain available)", status);
        return names;
    }
    constexpr auto headerSize = offsetof(PROVIDER_ENUMERATION_INFO, TraceProviderInfoArray);
    if (used > buffer.capacity() || used < headerSize) {
        QueryError(report, L"TdhEnumerateProviders", ERROR_INVALID_DATA);
        return names;
    }
    ULONG count = 0;
    std::memcpy(&count, buffer.bytes(), sizeof(count));
    if (count > (used - headerSize) / sizeof(TRACE_PROVIDER_INFO)) {
        QueryError(report, L"TdhEnumerateProviders", ERROR_INVALID_DATA);
        return names;
    }
    const auto namesStart = headerSize + static_cast<std::size_t>(count) * sizeof(TRACE_PROVIDER_INFO);
    bool invalidName = false;
    for (ULONG i = 0; i < count; ++i) {
        TRACE_PROVIDER_INFO info{};
        std::memcpy(&info, buffer.bytes() + headerSize + static_cast<std::size_t>(i) * sizeof(info), sizeof(info));
        std::wstring name;
        if (info.ProviderNameOffset < namesStart ||
            !ReadWideString(buffer.data(), used, info.ProviderNameOffset, name)) {
            invalidName = true;
            continue;
        }
        if (!name.empty()) names.emplace(info.ProviderGuid, std::move(name));
    }
    if (invalidName) {
        AddDiagnostic(report, L"TdhEnumerateProviders", ERROR_INVALID_DATA,
                      L"Some provider-name records were invalid. Those providers are shown by GUID.");
    }
    return names;
}

ULONG QueryGuids(TRACE_QUERY_INFO_CLASS kind, const GUID* guid,
                 QueryBuffer& buffer, ULONG& used) {
    for (unsigned attempt = 0; attempt < kMaxAttempts; ++attempt) {
        used = 0;
        const ULONG status = EnumerateTraceGuidsEx(kind, const_cast<GUID*>(guid),
                                                  guid ? static_cast<ULONG>(sizeof(GUID)) : 0,
                                                  buffer.data(), buffer.capacity(), &used);
        if (status == ERROR_SUCCESS) return used <= buffer.capacity() ? status : ERROR_INVALID_DATA;
        if (status != ERROR_INSUFFICIENT_BUFFER) return status;
        if (attempt + 1 == kMaxAttempts || used <= buffer.capacity() || !buffer.resize(used)) return status;
    }
    return ERROR_RETRY;
}

void AssociateProviders(Report& report, std::vector<Session>& sessions, const ProviderNames& names) {
    static_assert(sizeof(TRACE_GUID_INFO) == 8, "Unexpected ETW GUID record layout");
    static_assert(sizeof(TRACE_PROVIDER_INSTANCE_INFO) == 16, "Unexpected ETW instance layout");
    static_assert(sizeof(TRACE_ENABLE_INFO) == 32, "Unexpected ETW enablement layout");
    static_assert(offsetof(TRACE_ENABLE_INFO, LoggerId) == 6, "Unexpected ETW logger layout");
    static_assert(offsetof(TRACE_ENABLE_INFO, Level) == 4, "Unexpected ETW level layout");

    QueryBuffer list;
    ULONG used = 0;
    const auto status = QueryGuids(TraceGuidQueryList, nullptr, list, used);
    if (status != ERROR_SUCCESS) {
        QueryError(report, L"EnumerateTraceGuidsEx (provider list)", status);
        return;
    }
    if (used % sizeof(GUID) != 0) {
        QueryError(report, L"EnumerateTraceGuidsEx (provider list)", ERROR_INVALID_DATA);
        return;
    }

    std::map<ULONG64, std::vector<std::size_t>> sessionIndices;
    for (std::size_t i = 0; i < sessions.size(); ++i) sessionIndices[sessions[i].context].push_back(i);
    std::set<std::tuple<std::size_t, std::wstring, ULONG, unsigned>> added;
    std::set<std::tuple<USHORT, std::wstring, ULONG, unsigned>> unmatched;
    std::map<ULONG, std::size_t> failures;
    std::size_t disappeared = 0;
    std::vector<etw::Enablement> enabled;
    const auto guidCount = used / sizeof(GUID);
    for (std::size_t i = 0; i < guidCount; ++i) {
        GUID guid{};
        std::memcpy(&guid, list.bytes() + i * sizeof(GUID), sizeof(guid));
        QueryBuffer info;
        ULONG infoBytes = 0;
        const auto infoStatus = QueryGuids(TraceGuidQueryInfo, &guid, info, infoBytes);
        if (infoStatus == ERROR_WMI_GUID_NOT_FOUND || infoStatus == ERROR_NOT_FOUND) {
            ++disappeared;
            continue;
        }
        if (infoStatus != ERROR_SUCCESS) {
            ++failures[infoStatus];
            continue;
        }
        if (!etw::ParseEnablements(info.bytes(), infoBytes, enabled)) {
            ++failures[ERROR_INVALID_DATA];
            continue;
        }
        const auto guidText = GuidString(guid);
        const auto named = names.find(guid);
        const auto providerName = named == names.end() ? L"(name unavailable)" : named->second;
        for (const auto& item : enabled) {
            // Compare the full session value, never its truncated low bits.
            const auto found = sessionIndices.find(item.loggerId);
            if (found == sessionIndices.end()) {
                if (unmatched.emplace(item.loggerId, guidText, item.processId, item.level).second) {
                    report.rows.push_back({L"(session outside named snapshot)", std::to_wstring(item.loggerId),
                                           providerName, guidText, std::to_wstring(item.level),
                                           std::to_wstring(item.processId)});
                }
                continue;
            }
            for (const auto index : found->second) {
                if (!added.emplace(index, guidText, item.processId, item.level).second) continue;
                sessions[index].providerRows.push_back({providerName, guidText,
                    std::to_wstring(item.level), std::to_wstring(item.processId)});
            }
        }
    }
    for (const auto& failure : failures) {
        AddDiagnostic(report, L"EnumerateTraceGuidsEx (provider details)", failure.first,
                      std::to_wstring(failure.second) + L" provider queries failed: " + SystemErrorMessage(failure.first));
    }
    if (disappeared) {
        AddDiagnostic(report, L"EnumerateTraceGuidsEx (provider details)", ERROR_RETRY,
                      std::to_wstring(disappeared) + L" providers disappeared during the snapshot. Refresh to query again.");
    }
    if (!unmatched.empty()) {
        AddDiagnostic(report, L"ETW session/provider correlation", ERROR_NOT_FOUND,
                      L"Some provider enablements could not be matched to a named session in this snapshot. Their logger IDs are shown separately.");
    }
}

}  // namespace

Report CollectEtw() {
    Report report;
    report.title = L"ETW sessions and providers";
    report.columns = {L"Session", L"Session / logger ID", L"Provider", L"Provider GUID", L"Level", L"Provider PID"};
    report.notes = {
        L"Read-only snapshot of sessions accessible to this account; private logging sessions are not returned by QueryAllTracesW.",
        L"Provider associations can change during collection. No provider row means no association was observed, not that the session has no telemetry.",
        L"Named sessions and provider logger IDs are matched by complete numeric equality. This snapshot is not atomic; unmatched enablements remain visible.",
        L"Session access is limited by the current account and session permissions. Access-denied query results are reported explicitly.",
        L"This view reports configuration, not event payloads. Classic system-logger flags are outside provider association enumeration."
    };
    auto sessions = QuerySessions(report);
    if (report.state == CollectionState::Unavailable) return report;
    const auto names = QueryProviderNames(report);
    AssociateProviders(report, sessions, names);
    for (auto& session : sessions) {
        if (session.providerRows.empty()) {
            report.rows.push_back({session.name, std::to_wstring(session.context),
                                   L"(no associated provider observed)", L"", L"", L""});
            continue;
        }
        for (auto& provider : session.providerRows) {
            report.rows.push_back({session.name, std::to_wstring(session.context),
                                  std::move(provider[0]), std::move(provider[1]),
                                  std::move(provider[2]), std::move(provider[3])});
        }
    }
    std::sort(report.rows.begin(), report.rows.end());
    report.notes.push_back(std::to_wstring(sessions.size()) + L" accessible sessions returned.");
    return report;
}

}  // namespace telemetry
