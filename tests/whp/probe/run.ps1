# SPDX-License-Identifier: GPL-2.0-or-later
# Builds and runs the standalone WHP probe (P0-06), then validates its JSON report.
#
#   pwsh -NoProfile -File tests/whp/probe/run.ps1
#   pwsh -NoProfile -File tests/whp/probe/run.ps1 -RequireWhp -Iterations 16
#
# Default output: .work/whp-probe/report.json (bin/ and .work/ are git-ignored).
param(
    [string]$OutDir = '',
    [int]$Iterations = 16,
    [switch]$SkipBuild,
    [switch]$RequireWhp,
    [switch]$ShowReport
)
$ErrorActionPreference = 'Stop'
if (-not $IsWindows) { throw 'The WHP probe requires Windows x64.' }
if ($Iterations -lt 1) { throw 'Iterations must be at least 1.' }

$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\..'))
if (-not $OutDir) { $OutDir = Join-Path $root '.work\whp-probe' }
$OutDir = [IO.Path]::GetFullPath($OutDir)
$null = [IO.Directory]::CreateDirectory($OutDir)
$bin = Join-Path $OutDir 'bin'
$exe = Join-Path $bin 'whp_probe.exe'

if (-not $SkipBuild) {
    & pwsh -NoProfile -File (Join-Path $root 'native\whp\probe\build.ps1') -OutDir $bin
    if ($LASTEXITCODE -ne 0) { throw "WHP probe build failed (exit $LASTEXITCODE)." }
}
if (-not (Test-Path -LiteralPath $exe)) { throw "Probe executable not found: $exe" }

$report = Join-Path $OutDir 'report.json'
& $exe matrix --iterations $Iterations --out $report
if ($LASTEXITCODE -ne 0) { throw "WHP probe failed (exit $LASTEXITCODE)." }

$checkArgs = @('-B', (Join-Path $PSScriptRoot 'check.py'), $report)
if ($RequireWhp) { $checkArgs += '--require-whp' }
& python @checkArgs
if ($LASTEXITCODE -ne 0) { throw "WHP probe report check failed (exit $LASTEXITCODE)." }

if ($ShowReport) { Get-Content -LiteralPath $report -Raw }
Write-Output "report: $report"
