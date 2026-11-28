#include "Diagnostics.h"

#ifdef _WIN32
#include "WinUtil.h"
#endif

#include <iomanip>
#include <sstream>

namespace telemetry {

const wchar_t* StateName(CollectionState state) {
    switch (state) {
    case CollectionState::Complete: return L"complete";
    case CollectionState::Partial: return L"partial";
    case CollectionState::Unavailable: return L"unavailable";
    }
    return L"unavailable";
}

void AddDiagnostic(Report& report, const std::wstring& operation,
                   std::uint32_t code, const std::wstring& message, bool unavailable) {
    report.diagnostics.push_back({operation, code, message});
    if (unavailable) report.state = CollectionState::Unavailable;
    else if (report.state == CollectionState::Complete) report.state = CollectionState::Partial;
}

std::wstring SystemErrorMessage(std::uint32_t code) {
#ifdef _WIN32
    wchar_t* buffer = nullptr;
    const DWORD length = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
        FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, code, 0, reinterpret_cast<LPWSTR>(&buffer), 0, nullptr);
    std::wstring result;
    if (length && buffer) result.assign(buffer, length);
    if (buffer) LocalFree(buffer);
    while (!result.empty() && (result.back() == L'\r' || result.back() == L'\n' || result.back() == L' ')) result.pop_back();
    if (!result.empty()) return result;
#endif
    std::wostringstream stream;
    stream << L"Error 0x" << std::hex << std::uppercase << code;
    return stream.str();
}

namespace {
void AppendUtf8(std::string& out, std::uint32_t point) {
    if (point <= 0x7f) out += static_cast<char>(point);
    else if (point <= 0x7ff) {
        out += static_cast<char>(0xc0 | (point >> 6));
        out += static_cast<char>(0x80 | (point & 0x3f));
    } else if (point <= 0xffff) {
        out += static_cast<char>(0xe0 | (point >> 12));
        out += static_cast<char>(0x80 | ((point >> 6) & 0x3f));
        out += static_cast<char>(0x80 | (point & 0x3f));
    } else {
        out += static_cast<char>(0xf0 | (point >> 18));
        out += static_cast<char>(0x80 | ((point >> 12) & 0x3f));
        out += static_cast<char>(0x80 | ((point >> 6) & 0x3f));
        out += static_cast<char>(0x80 | (point & 0x3f));
    }
}

std::string Quoted(const std::wstring& input) {
    static constexpr char hex[] = "0123456789abcdef";
    std::string out = "\"";
    for (unsigned char c : ToUtf8(input)) {
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20) {
                out += "\\u00";
                out += hex[c >> 4];
                out += hex[c & 0xf];
            } else out += static_cast<char>(c);
        }
    }
    return out + "\"";
}

std::string StringArray(const std::vector<std::wstring>& values) {
    std::string out = "[";
    for (std::size_t i = 0; i < values.size(); ++i) {
        if (i) out += ',';
        out += Quoted(values[i]);
    }
    return out + ']';
}
}

std::string ToUtf8(const std::wstring& value) {
    std::string result;
    for (std::size_t i = 0; i < value.size(); ++i) {
        auto point = static_cast<std::uint32_t>(value[i]);
        if (point >= 0xd800 && point <= 0xdbff) {
            if (i + 1 < value.size()) {
                const auto low = static_cast<std::uint32_t>(value[i + 1]);
                if (low >= 0xdc00 && low <= 0xdfff) {
                    point = 0x10000 + ((point - 0xd800) << 10) + low - 0xdc00;
                    ++i;
                } else point = 0xfffd;
            } else point = 0xfffd;
        } else if ((point >= 0xdc00 && point <= 0xdfff) || point > 0x10ffff) point = 0xfffd;
        AppendUtf8(result, point);
    }
    return result;
}

std::string ReportToJson(const Report& report) {
    std::string out = "{\"title\":" + Quoted(report.title) +
        ",\"state\":" + Quoted(StateName(report.state)) +
        ",\"columns\":" + StringArray(report.columns) + ",\"rows\":[";
    for (std::size_t i = 0; i < report.rows.size(); ++i) {
        if (i) out += ',';
        out += StringArray(report.rows[i]);
    }
    out += "],\"diagnostics\":[";
    for (std::size_t i = 0; i < report.diagnostics.size(); ++i) {
        if (i) out += ',';
        const auto& item = report.diagnostics[i];
        out += "{\"operation\":" + Quoted(item.operation) + ",\"code\":" + std::to_string(item.code) +
            ",\"message\":" + Quoted(item.message) + '}';
    }
    return out + "],\"notes\":" + StringArray(report.notes) + '}';
}

}  // namespace telemetry
