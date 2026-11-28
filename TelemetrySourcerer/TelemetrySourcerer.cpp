#include "WinUtil.h"
#include "Diagnostics.h"
#include "Version.h"

#include <commctrl.h>
#include <commdlg.h>
#include <algorithm>
#include <array>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <future>
#include <sstream>
#include <stdexcept>

namespace {
constexpr UINT_PTR CompletionTimer = 1;
constexpr int RefreshId = 100, ExportId = 101, TabsId = 102;
const wchar_t* TabNames[] = {L"ETW sessions", L"DLL differences", L"Driver services", L"File-system filters"};
using Collector = telemetry::Report (*)();
const Collector Collectors[] = {telemetry::CollectEtw, telemetry::CollectHooks,
    telemetry::CollectDrivers, telemetry::CollectMinifilters};

struct Collected {
    int index = 0;
    telemetry::Report report;
};
struct App {
    HWND window = nullptr, tabs = nullptr, list = nullptr, details = nullptr;
    HWND heading = nullptr, status = nullptr, refresh = nullptr, exportButton = nullptr;
    HFONT font = nullptr;
    std::array<telemetry::Report, 4> reports;
    std::array<bool, 4> loaded{};
    std::future<Collected> pending;
    int selected = 0;
    int collecting = 0;
    int sortColumn = -1;
    bool descending = false, busy = false, closing = false;
};

void Layout(App& app) {
    RECT area{};
    GetClientRect(app.window, &area);
    const int width = area.right, height = area.bottom, margin = 14;
    MoveWindow(app.heading, margin, 12, width - margin * 2, 24, TRUE);
    MoveWindow(app.tabs, margin, 43, width - margin * 2, 30, TRUE);
    MoveWindow(app.refresh, margin, 82, 110, 30, TRUE);
    MoveWindow(app.exportButton, margin + 120, 82, 145, 30, TRUE);
    MoveWindow(app.status, margin + 280, 88, std::max(0, width - 310), 24, TRUE);
    MoveWindow(app.list, margin, 122, width - margin * 2, std::max(100, height - 285), TRUE);
    MoveWindow(app.details, margin, height - 153, width - margin * 2, 139, TRUE);
}

void Render(App& app) {
    SendMessageW(app.list, WM_SETREDRAW, FALSE, 0);
    ListView_DeleteAllItems(app.list);
    while (ListView_DeleteColumn(app.list, 0)) {}
    std::wstring details;
    if (app.loaded[app.selected]) {
        const auto& report = app.reports[app.selected];
        RECT rect{};
        GetClientRect(app.list, &rect);
        const int width = std::max(130, (static_cast<int>(rect.right) - 25) / static_cast<int>(std::max<std::size_t>(1, report.columns.size())));
        for (std::size_t i = 0; i < report.columns.size(); ++i) {
            LVCOLUMNW column{};
            column.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
            column.pszText = const_cast<wchar_t*>(report.columns[i].c_str());
            column.cx = width;
            column.iSubItem = static_cast<int>(i);
            ListView_InsertColumn(app.list, static_cast<int>(i), &column);
        }
        for (const auto& row : report.rows) {
            if (row.empty()) continue;
            LVITEMW item{};
            item.mask = LVIF_TEXT;
            item.iItem = ListView_GetItemCount(app.list);
            item.pszText = const_cast<wchar_t*>(row[0].c_str());
            const int inserted = ListView_InsertItem(app.list, &item);
            if (inserted < 0) continue;
            for (std::size_t c = 1; c < row.size() && c < report.columns.size(); ++c)
                ListView_SetItemText(app.list, inserted, static_cast<int>(c), const_cast<wchar_t*>(row[c].c_str()));
        }
        const std::wstring status = std::to_wstring(report.rows.size()) + L" rows | " + telemetry::StateName(report.state);
        if (!app.busy) SetWindowTextW(app.status, status.c_str());
        for (const auto& note : report.notes) details += note + L"\r\n";
        if (!report.diagnostics.empty()) details += L"\r\nCollection diagnostics:\r\n";
        for (const auto& error : report.diagnostics) {
            std::wostringstream line;
            line << error.operation << L" [0x" << std::hex << std::uppercase << error.code << L"]: " << error.message << L"\r\n";
            details += line.str();
        }
    } else {
        details = L"Select Refresh to collect this inventory. Results reflect the permissions of this process.";
        if (!app.busy) SetWindowTextW(app.status, L"Not collected");
    }
    SetWindowTextW(app.details, details.c_str());
    EnableWindow(app.refresh, !app.busy);
    EnableWindow(app.exportButton, app.loaded[app.selected] && !app.busy);
    SendMessageW(app.list, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(app.list, nullptr, TRUE);
}

void StartCollection(App& app) {
    if (app.busy || app.closing) return;
    const int index = app.selected;
    app.collecting = index;
    app.busy = true;
    SetWindowTextW(app.status, L"Collecting...");
    EnableWindow(app.refresh, FALSE);
    EnableWindow(app.exportButton, FALSE);
    try {
        app.pending = std::async(std::launch::async, [index] {
            Collected result;
            result.index = index;
            try {
                result.report = Collectors[index]();
            } catch (const std::exception&) {
                result.report.title = TabNames[index];
                telemetry::AddDiagnostic(result.report, L"Collection", ERROR_GEN_FAILURE,
                    L"Collection could not complete; no complete inventory is available.", true);
            } catch (...) {
                result.report.title = TabNames[index];
                telemetry::AddDiagnostic(result.report, L"Collection", ERROR_GEN_FAILURE,
                    L"Collection failed unexpectedly.", true);
            }
            return result;
        });
    } catch (const std::exception&) {
        app.busy = false;
        SetWindowTextW(app.status, L"Could not start collection");
        EnableWindow(app.refresh, TRUE);
        EnableWindow(app.exportButton, app.loaded[app.selected]);
    }
}

void Export(App& app) {
    if (app.busy || !app.loaded[app.selected]) return;
    std::array<wchar_t, 32768> path{};
    const std::wstring defaultName = L"telemetry-sourcerer.json";
    std::copy(defaultName.begin(), defaultName.end(), path.begin());
    OPENFILENAMEW dialog{};
    dialog.lStructSize = sizeof(dialog);
    dialog.hwndOwner = app.window;
    dialog.lpstrFilter = L"JSON reports (*.json)\0*.json\0All files (*.*)\0*.*\0";
    dialog.lpstrFile = path.data();
    dialog.nMaxFile = static_cast<DWORD>(path.size());
    dialog.lpstrDefExt = L"json";
    dialog.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if (!GetSaveFileNameW(&dialog)) return;
    try {
        std::ofstream stream(std::filesystem::path(path.data()), std::ios::binary | std::ios::trunc);
        stream << telemetry::ReportToJson(app.reports[app.selected]) << '\n';
        stream.close();
        if (!stream) throw std::runtime_error("write failed");
        SetWindowTextW(app.status, L"JSON report saved");
    } catch (const std::exception&) {
        MessageBoxW(app.window, L"The report could not be written to the selected file.", L"Export failed", MB_OK | MB_ICONERROR);
    }
}

LRESULT CALLBACK WindowProc(HWND window, UINT message, WPARAM wParam, LPARAM lParam) {
    auto* app = reinterpret_cast<App*>(GetWindowLongPtrW(window, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
        app = static_cast<App*>(reinterpret_cast<CREATESTRUCTW*>(lParam)->lpCreateParams);
        app->window = window;
        SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(app));
    }
    if (!app) return DefWindowProcW(window, message, wParam, lParam);
    switch (message) {
    case WM_CREATE: {
        const HINSTANCE instance = reinterpret_cast<CREATESTRUCTW*>(lParam)->hInstance;
        auto control = [&](DWORD ex, const wchar_t* type, const wchar_t* text, DWORD style, int id) {
            return CreateWindowExW(ex, type, text, WS_CHILD | WS_VISIBLE | style,
                0, 0, 10, 10, window, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), instance, nullptr);
        };
        app->heading = control(0, L"STATIC", L"Read-only Windows diagnostics  |  No kernel driver required", 0, 0);
        app->tabs = control(0, WC_TABCONTROLW, L"", WS_TABSTOP, TabsId);
        app->refresh = control(0, L"BUTTON", L"Refresh", WS_TABSTOP | BS_PUSHBUTTON, RefreshId);
        app->exportButton = control(0, L"BUTTON", L"Export JSON...", WS_TABSTOP | BS_PUSHBUTTON, ExportId);
        app->status = control(0, L"STATIC", L"Not collected", 0, 0);
        app->list = control(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"", WS_TABSTOP | LVS_REPORT | LVS_SHOWSELALWAYS, 0);
        app->details = control(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_TABSTOP | ES_READONLY | ES_MULTILINE | ES_AUTOVSCROLL | WS_VSCROLL, 0);
        ListView_SetExtendedListViewStyle(app->list, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_LABELTIP);
        app->font = CreateFontW(-16, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
        for (HWND child : {app->heading, app->tabs, app->refresh, app->exportButton, app->status, app->list, app->details})
            SendMessageW(child, WM_SETFONT, reinterpret_cast<WPARAM>(app->font), TRUE);
        for (int i = 0; i < 4; ++i) {
            TCITEMW tab{};
            tab.mask = TCIF_TEXT;
            tab.pszText = const_cast<wchar_t*>(TabNames[i]);
            TabCtrl_InsertItem(app->tabs, i, &tab);
        }
        Layout(*app);
        Render(*app);
        if (!SetTimer(window, CompletionTimer, 100, nullptr)) return -1;
        StartCollection(*app);
        return 0;
    }
    case WM_SIZE: Layout(*app); return 0;
    case WM_GETMINMAXINFO:
        reinterpret_cast<MINMAXINFO*>(lParam)->ptMinTrackSize = {850, 570};
        return 0;
    case WM_COMMAND:
        if (LOWORD(wParam) == RefreshId && HIWORD(wParam) == BN_CLICKED) StartCollection(*app);
        if (LOWORD(wParam) == ExportId && HIWORD(wParam) == BN_CLICKED) Export(*app);
        return 0;
    case WM_NOTIFY: {
        const auto* info = reinterpret_cast<NMHDR*>(lParam);
        if (info->hwndFrom == app->tabs && info->code == TCN_SELCHANGE) {
            app->selected = TabCtrl_GetCurSel(app->tabs);
            app->sortColumn = -1;
            Render(*app);
            if (!app->loaded[app->selected]) StartCollection(*app);
        } else if (info->hwndFrom == app->list && info->code == LVN_COLUMNCLICK && app->loaded[app->selected]) {
            const int column = reinterpret_cast<NMLISTVIEW*>(lParam)->iSubItem;
            app->descending = app->sortColumn == column ? !app->descending : false;
            app->sortColumn = column;
            auto& rows = app->reports[app->selected].rows;
            const bool descending = app->descending;
            std::stable_sort(rows.begin(), rows.end(), [column, descending](const auto& a, const auto& b) {
                const std::wstring empty;
                const auto& av = static_cast<std::size_t>(column) < a.size() ? a[column] : empty;
                const auto& bv = static_cast<std::size_t>(column) < b.size() ? b[column] : empty;
                const int result = CompareStringOrdinal(av.c_str(), -1, bv.c_str(), -1, TRUE);
                return descending ? result == CSTR_GREATER_THAN : result == CSTR_LESS_THAN;
            });
            Render(*app);
        }
        return 0;
    }
    case WM_TIMER: {
        if (wParam != CompletionTimer || !app->busy || !app->pending.valid() ||
            app->pending.wait_for(std::chrono::milliseconds(0)) != std::future_status::ready) return 0;
        Collected result;
        result.index = app->collecting;
        try {
            result = app->pending.get();
        } catch (...) {
            result.report.title = TabNames[result.index];
            telemetry::AddDiagnostic(result.report, L"Collection", ERROR_GEN_FAILURE,
                L"The background query failed.", true);
        }
        app->busy = false;
        app->reports[result.index] = std::move(result.report);
        app->loaded[result.index] = true;
        if (app->closing) { DestroyWindow(window); return 0; }
        Render(*app);
        if (!app->loaded[app->selected]) StartCollection(*app);
        return 0;
    }
    case WM_CLOSE:
        if (app->busy) {
            app->closing = true;
            SetWindowTextW(app->status, L"Finishing the current query before closing...");
            EnableWindow(app->tabs, FALSE);
        } else DestroyWindow(window);
        return 0;
    case WM_DESTROY:
        KillTimer(window, CompletionTimer);
        if (app->pending.valid()) app->pending.wait();
        if (app->font) DeleteObject(app->font);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(window, message, wParam, lParam);
}
}  // namespace

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR, int show) {
    INITCOMMONCONTROLSEX controls{sizeof(controls), ICC_LISTVIEW_CLASSES | ICC_TAB_CLASSES};
    if (!InitCommonControlsEx(&controls)) return 1;
    WNDCLASSEXW windowClass{sizeof(windowClass)};
    windowClass.hInstance = instance;
    windowClass.lpfnWndProc = WindowProc;
    windowClass.lpszClassName = L"TelemetrySourcererDiagnostics";
    windowClass.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    windowClass.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
    windowClass.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
    if (!RegisterClassExW(&windowClass)) return 1;
    App app;
    HWND window = CreateWindowExW(0, windowClass.lpszClassName,
        L"Telemetry Sourcerer " TS_VERSION_W L" - Windows diagnostics",
        WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, 1180, 760,
        nullptr, nullptr, instance, &app);
    if (!window) return 1;
    ShowWindow(window, show);
    MSG message{};
    BOOL result;
    while ((result = GetMessageW(&message, nullptr, 0, 0)) > 0) {
        if (!IsDialogMessageW(window, &message)) {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }
    return result == -1 ? 1 : static_cast<int>(message.wParam);
}
