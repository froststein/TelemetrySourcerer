# Windows 11 validation checklist

**Status: exact Windows 11 26H2 x64 desktop validation is pending.** This checklist records evidence for one build and environment; it is not a compatibility certification. Do not mark a check complete without executing it and retaining its result.

## Record the environment

- [ ] Record the tested commit SHA, test date, Windows edition/version/full OS build (`winver`), and x64 architecture. Confirm the machine actually runs Windows 11 26H2.
- [ ] Record Visual Studio, MSVC v143, Windows SDK, and CMake versions; record whether each run uses a standard or elevated token.
- [ ] Record existing Secure Boot, Memory Integrity, and security-product configuration when relevant to interpreting results. Keep that configuration unchanged for these checks.

## Build and portable tests

Run at the repository root in a Visual Studio developer terminal:

```powershell
cmake -S . -B build -A x64 -DBUILD_TESTING=ON
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure
```

- [ ] Retain configure/build/CTest logs and verify all four suites pass: DiagnosticsTests, EtwTests, InventoryTests, and PeImageTests. Repeat the build and tests with `--config Debug` / `-C Debug`.
- [ ] Confirm both x64 executables launch without a custom kernel driver, WDK installation, test signing, or security-setting changes.

## Collectors and output

Run each collector as a standard user, retain its JSON and `$LASTEXITCODE`, then repeat in an elevated terminal to characterize visibility changes:

```powershell
.\build\Release\TelemetrySourcerer-cli.exe --collector all --output all.json
$LASTEXITCODE
.\build\Release\TelemetrySourcerer-cli.exe --collector etw --output etw.json
.\build\Release\TelemetrySourcerer-cli.exe --collector hooks --output hooks.json
.\build\Release\TelemetrySourcerer-cli.exe --collector drivers --output drivers.json
.\build\Release\TelemetrySourcerer-cli.exe --collector filters --output filters.json
Get-Content -Raw all.json | ConvertFrom-Json | Out-Null
```

- [ ] Inspect each collector's state, notes, and errors. Exit `0` means queries completed in scope; `2` means a partial/unavailable report; `1` means argument, fatal report, or output failure. Do not interpret `2` as a crash or `0` as a security verdict.
- [ ] ETW: compare accessible sessions with a contemporaneous `logman query -ets` listing under the same token. Account for snapshot races and API scope; do not assume the tools expose identical records.
- [ ] ETW: confirm sessions remain present when no provider was observed. Confirm unresolved or ambiguous associations are reported without truncating the full session context. Use the portable association fixtures if that case does not occur naturally.
- [ ] DLL differences: verify module/function/ordinal/RVA fields and exclusion totals. Check that relocation-overlapping entry windows are skipped and that inaccessible or mismatched disk images produce diagnostics. Do not alter system DLLs or process code to force a difference.
- [ ] DLL differences: confirm any difference is described as an observation, not attributed to malware or a security product. No differences means only that the successfully compared entry windows matched.
- [ ] Driver services: compare selected records with `sc.exe query type= driver state= all` and their service configuration. Confirm the report describes service records, not all loaded kernel modules or callback addresses.
- [ ] Filters: compare available metadata with a contemporaneous `fltmc filters` listing under the same token. Distinguish an access error from a successful empty inventory; callback addresses must not be claimed.
- [ ] Run without `--output` and parse standard-output JSON. Test Unicode output paths, unknown collectors, incomplete arguments, and an unwritable destination; check exit codes and that error text does not corrupt JSON.

## GUI and repeatability

- [ ] Open all four tabs; refresh repeatedly, switch tabs while a query runs, resize, sort each column, and close during collection. Check responsiveness and orderly completion.
- [ ] Export each tab to JSON and compare its rows, state, notes, and diagnostics with the displayed report. Confirm cancel and failed-save behavior; validate Unicode text and JSON parsing.
- [ ] Repeat collections to look for crashes or sustained handle/memory growth. Record changing ETW/provider data as snapshots rather than assuming stable totals.
- [ ] Confirm inspection did not stop sessions, disable providers, write DLL code, install a driver/service, or change security settings.

## Evidence and release decision

- [ ] Attach the exact commit, environment record, build/test logs, CLI reports with exit codes, GUI observations, and every unresolved issue. Use different output folders for standard/elevated and Debug/Release runs.
- [ ] Inspect both `windows-2022` CI configurations and their executable/documentation/smoke-report artifacts. Record their results separately: Windows Server CI does not complete this Windows 11 desktop checklist.
- [ ] State the exact configurations that passed and any limitations. Keep Windows 11 compatibility marked pending if desktop checks are incomplete; do not generalize a single passing build to all Windows 11 releases or architectures.
