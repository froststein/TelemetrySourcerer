#include "WinUtil.h"
#include "Diagnostics.h"
#include "Version.h"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

int wmain(int argc, wchar_t* argv[]) {
    std::wstring output, selected = L"all";
    for (int i = 1; i < argc; ++i) {
        const std::wstring argument = argv[i];
        if (argument == L"--help") {
            std::cout << "TelemetrySourcerer-cli " TS_VERSION "\n"
                "Read-only local inventories. No driver installation or telemetry changes.\n"
                "Usage: TelemetrySourcerer-cli [--collector all|etw|hooks|drivers|filters] [--output report.json]\n"
                "Exit 0: all requested queries completed; 2: partial/unavailable results; 1: argument or output error.\n";
            return 0;
        }
        if ((argument == L"--output" || argument == L"--collector") && i + 1 < argc) {
            if (argument == L"--output") output = argv[++i];
            else selected = argv[++i];
        } else { std::cerr << "Unknown or incomplete argument. Use --help.\n"; return 1; }
    }
    if (selected != L"all" && selected != L"etw" && selected != L"hooks" &&
        selected != L"drivers" && selected != L"filters") {
        std::cerr << "Unknown collector. Use --help.\n"; return 1;
    }
    try {
        struct Entry { const wchar_t* name; telemetry::Report (*collect)(); };
        const Entry entries[] = {{L"etw", telemetry::CollectEtw}, {L"hooks", telemetry::CollectHooks},
            {L"drivers", telemetry::CollectDrivers}, {L"filters", telemetry::CollectMinifilters}};
        std::string json = "{\"application\":\"Telemetry Sourcerer\",\"version\":\"" TS_VERSION
            "\",\"read_only\":true,\"reports\":[";
        bool first = true, partial = false;
        for (const auto& entry : entries) {
            if (selected != L"all" && selected != entry.name) continue;
            telemetry::Report report;
            try {
                report = entry.collect();
            } catch (const std::exception&) {
                report.title = entry.name;
                telemetry::AddDiagnostic(report, L"Collection", ERROR_GEN_FAILURE,
                    L"Collection failed unexpectedly.", true);
            }
            if (!first) json += ',';
            first = false;
            json += telemetry::ReportToJson(report);
            partial = partial || report.state != telemetry::CollectionState::Complete;
        }
        json += "]}\n";
        if (output.empty()) {
            std::cout << json;
            if (!std::cout) return 1;
        } else {
            std::ofstream stream(std::filesystem::path(output), std::ios::binary | std::ios::trunc);
            stream << json;
            stream.close();
            if (!stream) { std::cerr << "Could not write the report file.\n"; return 1; }
        }
        return partial ? 2 : 0;
    } catch (const std::exception&) {
        std::cerr << "Unable to create the report.\n";
        return 1;
    }
}
