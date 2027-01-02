# SPDX-License-Identifier: GPL-2.0-or-later
# Builds and runs the C# freeze-contract tests for product/Tasks/Effects
# (tests/whp/pause/effects). A 60 s pause is simulated with a manual clock, so the
# whole suite finishes in seconds.
#
#   pwsh -NoProfile -File tests/whp/pause/run-effects.ps1
#   pwsh -NoProfile -File tests/whp/pause/run-effects.ps1 -EffectsDir product/Tasks/Effects
#   pwsh -NoProfile -File tests/whp/pause/run-effects.ps1 -Filter pause-60s
param(
    [string]$EffectsDir = '',
    [string]$Filter = ''
)
$ErrorActionPreference = 'Stop'

$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\..'))
$project = Join-Path $PSScriptRoot 'effects\EffectsPause.Tests.csproj'
if (-not (Test-Path -LiteralPath $project)) { throw "Test project not found: $project" }

if (-not $EffectsDir) {
    $relative = Join-Path $root 'product\Tasks\Effects'
    if (Test-Path -LiteralPath (Join-Path $relative 'TaskEffectLedger.cs')) {
        $EffectsDir = $relative
    } elseif ($env:CHRIX_MAIN_REPO -and (Test-Path -LiteralPath (Join-Path $env:CHRIX_MAIN_REPO 'product\Tasks\Effects\TaskEffectLedger.cs'))) {
        $EffectsDir = Join-Path $env:CHRIX_MAIN_REPO 'product\Tasks\Effects'
    } else {
        throw 'product/Tasks/Effects was not found in this workspace; pass -EffectsDir <path to product\Tasks\Effects>.'
    }
}
$EffectsDir = [IO.Path]::GetFullPath($EffectsDir)
if (-not (Test-Path -LiteralPath (Join-Path $EffectsDir 'TaskEffectLedger.cs'))) {
    throw "TaskEffectLedger.cs not found under $EffectsDir"
}

$runArgs = @('run', '--project', $project, '-c', 'Release', "-p:EffectsDir=$EffectsDir")
if ($Filter) { $runArgs += @('--', $Filter) }
& dotnet @runArgs
if ($LASTEXITCODE -ne 0) { throw "Effects pause tests failed (exit $LASTEXITCODE)." }
