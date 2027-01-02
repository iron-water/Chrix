# SPDX-License-Identifier: GPL-2.0-or-later
# Builds and runs the standalone WHP pause/resume sample (tests/whp/pause) and validates its JSON report.
#
#   pwsh -NoProfile -File tests/whp/pause/run.ps1                  # short run: 400 ms pause window
#   pwsh -NoProfile -File tests/whp/pause/run.ps1 -PauseMs 60000   # 60 s long pause parameter
#   pwsh -NoProfile -File tests/whp/pause/run.ps1 -PauseMs 60000 -SkipBuild -ShowReport
#
# Default output directory: .work/whp-pause (bin/ and .work/ are local build artifacts).
param(
    [int]$PauseMs = 400,
    [string]$OutDir = '',
    [switch]$SkipBuild,
    [switch]$ShowReport
)
$ErrorActionPreference = 'Stop'
if (-not $IsWindows) { throw 'The WHP pause sample requires Windows x64.' }
if ($PauseMs -lt 10) { throw 'PauseMs must be at least 10.' }
if ($PauseMs -gt 600000) { throw 'PauseMs must be at most 600000.' }

$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\..'))
if (-not $OutDir) { $OutDir = Join-Path $root '.work\whp-pause' }
$OutDir = [IO.Path]::GetFullPath($OutDir)
$null = [IO.Directory]::CreateDirectory($OutDir)
$bin = Join-Path $OutDir 'bin'
$exe = Join-Path $bin 'whp_pause.exe'

if (-not $SkipBuild) {
    & pwsh -NoProfile -File (Join-Path $PSScriptRoot 'build.ps1') -OutDir $bin
    if ($LASTEXITCODE -ne 0) { throw "WHP pause sample build failed (exit $LASTEXITCODE)." }
}
if (-not (Test-Path -LiteralPath $exe)) { throw "Executable not found: $exe" }

$report = Join-Path $OutDir ("report-{0}ms.json" -f $PauseMs)
$exeArgs = @('--pause-ms', "$PauseMs", '--out', $report)
if ($PauseMs -gt 5000) { $exeArgs += '--long' }
& $exe @exeArgs
if ($LASTEXITCODE -ne 0) { throw "WHP pause sample failed (exit $LASTEXITCODE). Report: $report" }

$checkArgs = @('-B', (Join-Path $PSScriptRoot 'check.py'), $report, '--expect-pause-ms', "$PauseMs", '--self-test')
if ($PauseMs -gt 5000) { $checkArgs += '--require-long' }
& python @checkArgs
if ($LASTEXITCODE -ne 0) { throw "WHP pause report check failed (exit $LASTEXITCODE)." }

if ($ShowReport) { Get-Content -LiteralPath $report -Raw }
Write-Output "report: $report"
