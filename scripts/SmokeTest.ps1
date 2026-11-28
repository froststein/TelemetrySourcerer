#Requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$CliPath,
    [Parameter(Mandatory = $true)][string]$OutputDirectory,
    [string]$GuiPath,
    [string]$DumpbinPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-Condition([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}

function Assert-StringArray($Value, [string]$Description) {
    Assert-Condition ($Value -is [System.Array]) "$Description must be an array."
    foreach ($item in $Value) {
        Assert-Condition ($item -is [string]) "$Description contains a non-string value."
    }
}

$cli = (Resolve-Path -LiteralPath $CliPath).Path
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$output = (Resolve-Path -LiteralPath $OutputDirectory).Path
$reportPath = Join-Path $output 'diagnostics.json'
$os = Get-CimInstance -ClassName Win32_OperatingSystem
$hostDetails = [ordered]@{
    caption = $os.Caption
    version = $os.Version
    build = $os.BuildNumber
    architecture = $os.OSArchitecture
    runtime_note = 'The result applies to this recorded OS build. A hosted Windows Server run does not validate Windows 11 desktop compatibility.'
}
$hostDetails | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $output 'host.json') -Encoding utf8
Write-Host ("Smoke host: {0}; version {1}; build {2}; {3}" -f $os.Caption, $os.Version, $os.BuildNumber, $os.OSArchitecture)

$process = Start-Process -FilePath $cli -ArgumentList @('--collector', 'all', '--output', ('"' + $reportPath + '"')) `
    -PassThru -NoNewWindow `
    -RedirectStandardOutput (Join-Path $output 'cli-stdout.txt') `
    -RedirectStandardError (Join-Path $output 'cli-stderr.txt')
try {
    if (-not $process.WaitForExit(90000)) {
        $process.Kill()
        $process.WaitForExit()
        throw 'The read-only CLI smoke test exceeded 90 seconds.'
    }
    $process.WaitForExit()
    $exitCode = $process.ExitCode
} finally {
    $process.Dispose()
}
Assert-Condition ($exitCode -in @(0, 2)) "CLI failed with exit code $exitCode."
Assert-Condition (Test-Path -LiteralPath $reportPath -PathType Leaf) 'CLI did not produce its JSON report.'
$document = Get-Content -LiteralPath $reportPath -Raw -Encoding utf8 | ConvertFrom-Json -Depth 32
Assert-Condition ($document.application -eq 'Telemetry Sourcerer') 'Unexpected application identifier.'
Assert-Condition ($document.version -is [string] -and $document.version.Length -gt 0) 'Version is missing.'
Assert-Condition ($document.read_only -is [bool] -and $document.read_only) 'Expected a read-only report.'
Assert-Condition ($document.reports -is [System.Array] -and $document.reports.Count -eq 4) 'Expected four reports.'

$titles = @('ETW sessions and providers', 'DLL entry differences', 'Driver services', 'File-system filters')
$summary = @()
$hasIncomplete = $false
for ($index = 0; $index -lt $document.reports.Count; ++$index) {
    $report = $document.reports[$index]
    Assert-Condition ($report.title -eq $titles[$index]) "Unexpected report at index $index."
    Assert-Condition ($report.state -in @('complete', 'partial', 'unavailable')) "Invalid state for $($report.title)."
    Assert-StringArray $report.columns "$($report.title) columns"
    Assert-StringArray $report.notes "$($report.title) notes"
    Assert-Condition ($report.columns.Count -gt 0) "$($report.title) has no column schema."
    Assert-Condition ($report.rows -is [System.Array]) "$($report.title) rows must be an array."
    foreach ($row in $report.rows) {
        Assert-StringArray $row "$($report.title) row"
        Assert-Condition ($row.Count -eq $report.columns.Count) "$($report.title) has a row/column width mismatch."
    }
    Assert-Condition ($report.diagnostics -is [System.Array]) "$($report.title) diagnostics must be an array."
    foreach ($diagnostic in $report.diagnostics) {
        Assert-Condition ($diagnostic.operation -is [string]) 'A diagnostic operation is not a string.'
        Assert-Condition ($diagnostic.message -is [string]) 'A diagnostic message is not a string.'
        Assert-Condition ($diagnostic.code -is [long] -or $diagnostic.code -is [int] -or $diagnostic.code -is [uint32]) 'A diagnostic code is not an integer.'
        Assert-Condition ($diagnostic.code -ge 0 -and $diagnostic.code -le [uint32]::MaxValue) 'A diagnostic code is outside the uint32 range.'
    }
    if ($report.state -ne 'complete') {
        $hasIncomplete = $true
        Assert-Condition ($report.diagnostics.Count -gt 0) "$($report.title) is incomplete without an explanation."
    }
    $summary += [ordered]@{ title = $report.title; state = $report.state; rows = $report.rows.Count; diagnostics = $report.diagnostics.Count }
}
Assert-Condition (($exitCode -eq 2) -eq $hasIncomplete) 'The CLI exit code does not match report completion states.'
Assert-Condition ($document.reports[2].rows.Count -gt 0) 'Driver-service enumeration returned no rows on the smoke-test host.'

# The DLL view can legitimately contain zero difference rows. Require evidence
# that it inspected modules and compared entries, so an unavailable collector
# cannot pass merely by returning a valid empty report. Keep the application's
# existing report schema: this anchored summary is emitted by CollectHooks.
$comparisonPattern = '\A(?<inspected>[0-9]+) of (?<loaded>[0-9]+) loaded module images inspected; (?<compared>[0-9]+) export entry windows compared; (?<differences>[0-9]+) differences\.\z'
$comparisonMatches = @(
    foreach ($note in $document.reports[1].notes) {
        $comparisonMatch = [regex]::Match($note, $comparisonPattern)
        if ($comparisonMatch.Success) { $comparisonMatch }
    }
)
Assert-Condition ($comparisonMatches.Count -eq 1) 'Expected exactly one DLL comparison coverage summary.'
$comparisonGroups = $comparisonMatches[0].Groups
$dllCoverage = [ordered]@{
    modules_inspected = [uint64]$comparisonGroups['inspected'].Value
    modules_loaded = [uint64]$comparisonGroups['loaded'].Value
    export_windows_compared = [uint64]$comparisonGroups['compared'].Value
    differences = [uint64]$comparisonGroups['differences'].Value
}
Assert-Condition ($dllCoverage.modules_inspected -gt 0 -and $dllCoverage.modules_inspected -le $dllCoverage.modules_loaded) 'DLL comparison inspected no modules or reported inconsistent module counts.'
Assert-Condition ($dllCoverage.export_windows_compared -gt 0) 'DLL comparison did not compare any executable export entry windows on the smoke-test host.'
Assert-Condition ($dllCoverage.differences -eq $document.reports[1].rows.Count -and $dllCoverage.differences -le $dllCoverage.export_windows_compared) 'DLL difference rows do not match comparison coverage counts.'
Write-Host ("DLL coverage: {0} of {1} modules inspected; {2} export entry windows compared; {3} differences." -f $dllCoverage.modules_inspected, $dllCoverage.modules_loaded, $dllCoverage.export_windows_compared, $dllCoverage.differences)

# This is a narrow regression check of static imports, not a proof of all behavior.
if ($DumpbinPath) {
    $dumpbin = (Resolve-Path -LiteralPath $DumpbinPath).Path
    $binaries = @($cli)
    if ($GuiPath) { $binaries += (Resolve-Path -LiteralPath $GuiPath).Path }
    $forbidden = '\b(CreateService[AW]|StartService[AW]|ControlService|ChangeServiceConfig2?[AW]|EnableTraceEx2?|ControlTrace[AW]|StopTrace[AW]|FilterLoad|FilterUnload|FilterAttach(?:AtAltitude)?|FilterDetach|WriteProcessMemory|NtWriteVirtualMemory)\b'
    foreach ($binary in $binaries) {
        $imports = & $dumpbin /nologo /imports $binary 2>&1 | Out-String
        Assert-Condition ($LASTEXITCODE -eq 0) "dumpbin failed for $binary."
        $imports | Set-Content -LiteralPath (Join-Path $output ((Split-Path -Leaf $binary) + '.imports.txt')) -Encoding utf8
        Assert-Condition (-not [regex]::IsMatch($imports, $forbidden, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)) "Unexpected telemetry/service/memory mutation import in $binary."
    }
}

[ordered]@{
    validated_utc = [DateTime]::UtcNow.ToString('o')
    host = $hostDetails
    application_version = $document.version
    cli_exit_code = $exitCode
    schema_checks_passed = $true
    dll_comparison_coverage = $dllCoverage
    imports_checked = [bool]$DumpbinPath
    reports = $summary
} | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $output 'smoke-summary.json') -Encoding utf8
Write-Host "Read-only CLI smoke test passed (exit $exitCode)."
# Exit 2 is an expected application result; the completed validation succeeds.
$global:LASTEXITCODE = 0
