#include "Diagnostics.h"

#include <cstdlib>
#include <iostream>
#include <limits>

using namespace telemetry;
static void Require(bool ok, const char* message) {
    if (!ok) { std::cerr << message << '\n'; std::exit(1); }
}

int main() {
    Report report;
    report.title = L"quotes \" slash \\ newline\n";
    report.columns = {L"name", L"value"};
    report.rows = {{L"\u03a9", std::wstring(L"a\0b", 3)}};
    report.notes = {L"Permission scoped"};
    AddDiagnostic(report, L"query", 5, L"Access denied");
    Require(report.state == CollectionState::Partial, "A failure must not look complete");
    AddDiagnostic(report, L"unavailable", 50, L"Not available", true);
    AddDiagnostic(report, L"another", 1, L"Another failure");
    Require(report.state == CollectionState::Unavailable, "Unavailable must survive later errors");
    const auto json = ReportToJson(report);
    Require(json.find("\\\"") != std::string::npos, "Quotes must be escaped");
    Require(json.find("\\\\") != std::string::npos, "Backslashes must be escaped");
    Require(json.find("\\n") != std::string::npos, "Newlines must be escaped");
    Require(json.find("a\\u0000b") != std::string::npos, "Embedded NUL must be escaped");
    Require(json.find("\"code\":5") != std::string::npos, "Error codes must remain numeric");
    Require(ToUtf8(L"\u03a9") == "\xce\xa9", "Unicode must use UTF-8");
    const std::wstring pair{static_cast<wchar_t>(0xd83d), static_cast<wchar_t>(0xde00)};
    Require(ToUtf8(pair) == "\xf0\x9f\x98\x80", "UTF-16 pairs must combine");
    Require(ToUtf8(std::wstring(1, static_cast<wchar_t>(0xd800))) == "\xef\xbf\xbd", "Invalid surrogate must be replaced");
    std::cout << json << '\n';
    return 0;
}
