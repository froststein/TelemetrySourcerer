#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace telemetry {

enum class CollectionState { Complete, Partial, Unavailable };

struct Diagnostic {
    std::wstring operation;
    std::uint32_t code = 0;
    std::wstring message;
};

struct Report {
    std::wstring title;
    std::vector<std::wstring> columns;
    std::vector<std::vector<std::wstring>> rows;
    std::vector<Diagnostic> diagnostics;
    std::vector<std::wstring> notes;
    CollectionState state = CollectionState::Complete;
};

// Collectors only query local state; they never change telemetry configuration.
Report CollectEtw();
Report CollectHooks();
Report CollectDrivers();
Report CollectMinifilters();

void AddDiagnostic(Report& report, const std::wstring& operation,
                   std::uint32_t code, const std::wstring& message,
                   bool unavailable = false);
std::wstring SystemErrorMessage(std::uint32_t code);
std::string ToUtf8(const std::wstring& value);
std::string ReportToJson(const Report& report);
const wchar_t* StateName(CollectionState state);

}  // namespace telemetry
