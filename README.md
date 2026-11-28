# Telemetry Sourcerer — Windows 11 diagnostics edition

Version **0.12.0**, developed on the **`windows11-diagnostics`** branch of the [fork](https://github.com/froststein/TelemetrySourcerer). This edition inventories accessible Windows telemetry metadata and compares selected DLL entry bytes in its own process. It is read-only: it does not disable telemetry, remove hooks, alter callbacks, or load a custom kernel driver.

The intended desktop target is **Windows 11 26H2, x64**. **Validation on that exact Windows 11 desktop release is pending.** Successful compilation, portable tests, and Windows Server CI are separate evidence; none alone establishes Windows 11 runtime compatibility. See [the validation checklist](docs/VALIDATION.md).

The original project and its release history remain available in the upstream repository and the fork's `master` branch. This branch replaces the original suppression features with supported user-mode diagnostics APIs.

## Collectors and their scope

| Collector | What it reports | Limits that matter |
| --- | --- | --- |
| ETW sessions and providers (`etw`) | Accessible sessions, observed provider associations, GUIDs, names where available, levels, and provider process IDs | Visibility depends on permissions and API scope. Private or protected sessions may be absent or unavailable. This is not a system-wide completeness guarantee. |
| DLL entry differences (`hooks`) | Module, named export, ordinal, RVA, and entry-byte differences between this process and the corresponding disk file | First 16 bytes of named executable exports only. No other-process, IAT/EAT, or kernel scanning. Differences are observations, not proof of a malicious hook. |
| Driver services (`drivers`) | Service Control Manager driver-service records, state, start mode, and configured image path where accessible | Service records are not an inventory of all loaded kernel modules. No kernel callback addresses are enumerated. |
| File-system filters (`filters`) | Filter Manager metadata, including filter kind and supported altitude, frame, and instance fields | Uses FltLib enumeration. It does not retrieve callback addresses or inspect filter behavior. |

### ETW interpretation

Session enumeration and provider enumeration are separate snapshots. Sessions remain visible even if no provider association was observed. A providerless row does **not** establish that the session produces no telemetry.

Provider logger IDs are associated only with an exact, unambiguous match to the full session context returned by Windows. The collector does not truncate a context to manufacture a match. Unmatched or ambiguous associations remain unresolved and produce diagnostics. Provider names are optional metadata; a GUID remains useful when name resolution fails.

### DLL comparison interpretation

The collector enumerates modules already present in this process, holds temporary references during inspection, reads the corresponding file without executing it, and validates PE structure and image identity before comparing code. It does not load arbitrary DLLs to inspect them. The disk file is a comparison baseline, not a separately authenticated clean image.

Forwarded exports, data exports, unnamed exports, and null entries are excluded from code comparison. Windows that overlap base relocations are skipped to avoid attributing relocation changes to hooks; the report records the exclusion count. Truncated, unreadable, unsupported, changed, or malformed images are reported as incomplete or unavailable, never silently classified as clean. Legitimate instrumentation, hotpatches, or other loader changes can also cause differences.

## Build

Install **Visual Studio 2022**, the **Desktop development with C++** workload, **MSVC v143**, a Windows SDK, and **CMake 3.21 or later**. Build the Windows applications as **x64**. ARM64 and x86 application builds are not supported by this edition.

From a Visual Studio developer terminal at the repository root:

```powershell
cmake -S . -B build -A x64 -DBUILD_TESTING=ON
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure
```

The executables are `build\Release\TelemetrySourcerer.exe` and `build\Release\TelemetrySourcerer-cli.exe`. The Windows build links the normal Windows SDK libraries; it does not need a WDK, a custom driver, test signing, or changes to Secure Boot, Memory Integrity, or driver signature enforcement.

CMake on a non-Windows host builds only the portable parser and JSON tests, not the Windows applications:

```sh
cmake -S . -B build-portable -DBUILD_TESTING=ON
cmake --build build-portable --parallel
ctest --test-dir build-portable --output-on-failure
```

## Use the GUI

Launch `TelemetrySourcerer.exe`, select a collector tab, and use **Refresh** to collect a new snapshot. Collection runs in the background. Click a column heading to sort its table. **Export JSON...** saves the selected collector's report, including its scope notes and diagnostics.

The process runs with the privileges of its caller. Start with a normal user session. If a query is denied, the report identifies the operation and Windows error; an elevated run may expose additional records. Elevation does not make the documented API scope system-wide.

## Use the CLI

```powershell
.\build\Release\TelemetrySourcerer-cli.exe --collector all --output report.json
.\build\Release\TelemetrySourcerer-cli.exe --collector etw
.\build\Release\TelemetrySourcerer-cli.exe --collector hooks --output hooks.json
```

`--collector` accepts `all`, `etw`, `hooks`, `drivers`, or `filters`; the default is `all`. With no `--output`, JSON is written to standard output. An explicit output path is created or overwritten. `--help` prints usage.

| Exit code | Meaning |
| --- | --- |
| `0` | All requested queries completed within their documented scope. This is not a clean-security verdict or a guarantee of complete system visibility. |
| `2` | At least one collector is partial or unavailable. Read the diagnostics; a JSON report is still produced when output succeeds. |
| `1` | Invalid arguments, an unrecoverable report-generation failure, or an output error. |

CLI JSON contains application/version metadata and a `reports` array. GUI export contains one report. Each report includes `state`, `columns`, `rows`, `notes`, and `diagnostics`; diagnostics retain the failing operation, numeric code, and message. Treat an empty table together with its state and notes, never as evidence that no telemetry or differences exist.

## Validation status

Portable tests exercise JSON escaping, ETW buffer and association parsing, service/filter data bounds, and PE32/PE32+ parsing. PE cases include export ordinals, forwarded exports, relocation exclusions, image identity, malformed tables, and truncated inputs. These tests do not execute the Windows collector APIs.

The Windows CI workflow builds **Debug and Release** on **`windows-2022`**, runs the tests and CLI smoke collections, and packages executables, documentation, and smoke-report JSON. That runner uses Windows Server, not a Windows 11 desktop. Inspect the actual workflow result and its artifacts for the commit being evaluated; the presence of a workflow is not a passing test result.

Before describing this edition as validated on Windows 11 26H2, complete [docs/VALIDATION.md](docs/VALIDATION.md) on that release and record the exact build, privileges, commit, and results. Partial results caused by access restrictions must remain distinguishable from successful empty results.

## API references

- ETW: [QueryAllTracesW](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-queryalltracesw), [EnumerateTraceGuidsEx](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-enumeratetraceguidsex), and [TdhEnumerateProviders](https://learn.microsoft.com/en-us/windows/win32/api/tdh/nf-tdh-tdhenumerateproviders).
- Current-process modules and reads: [EnumProcessModulesEx](https://learn.microsoft.com/en-us/windows/win32/api/psapi/nf-psapi-enumprocessmodulesex), [ReadProcessMemory](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-readprocessmemory), and the [PE/COFF specification](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format).
- Inventories: [EnumServicesStatusExW](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-enumservicesstatusexw) and [FilterFindFirst](https://learn.microsoft.com/en-us/windows/win32/api/fltuser/nf-fltuser-filterfindfirst).
- Target-release information: [Microsoft Windows 11 release information](https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information).

## Credits and license

Telemetry Sourcerer was originally developed by [@Jackson_T](https://twitter.com/Jackson_T), with the source published by [jthuraisamy](https://github.com/jthuraisamy/TelemetrySourcerer).

The original project credited [@gentilkiwi](https://twitter.com/gentilkiwi) and [@fdiskyou](https://twitter.com/fdiskyou) for kernel callback driver code, and [@0x00dtm](https://twitter.com/0x00dtm) for inline user-mode hook comparison logic. Those historical credits are retained; the legacy kernel driver and suppression code are not part of this diagnostics edition.

Licensed under the [Apache License 2.0](LICENSE). See [CHANGELOG.md](CHANGELOG.md) for this branch's changes and the original release history.
