# SPDX-License-Identifier: GPL-2.0-or-later
# Build (MSVC C++20, /W4 /WX) and run the native/memory E3 / E3' experiment harness.
#
# Low-memory smoke (default; safe to run from a working session):
#   pwsh -NoProfile -File tests/whp/memory/run.ps1
# Deterministic self-test only:
#   pwsh -NoProfile -File tests/whp/memory/run.ps1 -Preset selftest
# WHP capability + map-variant + guest-write probe:
#   pwsh -NoProfile -File tests/whp/memory/run.ps1 -Preset capabilities
# Stop-loss dry run (forces the commit reserve above the host's free commit):
#   pwsh -NoProfile -File tests/whp/memory/run.ps1 -Preset stop-check
# Full matrix (1/4/8/16 machines x 4 GiB, E3' 1/3/5 generations; for the main agent):
#   pwsh -NoProfile -File tests/whp/memory/run.ps1 -Preset full -Mode auto
#   pwsh -NoProfile -File tests/whp/memory/run.ps1 -Preset full -Mode host-only
#
# Every preset writes its JSON report to .work/whp-memory/<preset>.json and
# validates it with check_report.py. Exit code 0 = harness + validation passed.
param(
    [ValidateSet('smoke', 'full', 'selftest', 'capabilities', 'stop-check')]
    [string]$Preset = 'smoke',
    [ValidateSet('auto', 'whp', 'host-only')]
    [string]$Mode = 'auto',
    [string]$Out = '',
    [string[]]$Extra = @(),
    [switch]$NoBuild
)
$ErrorActionPreference = 'Stop'
if ($args.Count -ne 0) { throw "Unknown option. Use -Extra for explicit experiment arguments." }
$here = $PSScriptRoot
$root = (Resolve-Path (Join-Path $here '../../..')).Path
$build = Join-Path $root '.work/whp-memory'
$tmp = Join-Path $build 'tmp'
$exe = Join-Path $build 'chrix-memory-probe.exe'
$srcDir = Join-Path $root 'native/memory'
$sources = @(
    'main.cpp', 'e3.cpp', 'e3prime.cpp', 'selftest.cpp', 'report.cpp',
    'whp.cpp', 'sparse.cpp', 'metrics.cpp'
) | ForEach-Object { Join-Path $srcDir $_ }

New-Item -ItemType Directory -Force -Path $build | Out-Null
New-Item -ItemType Directory -Force -Path $tmp | Out-Null

if (-not $NoBuild -or -not (Test-Path -LiteralPath $exe)) {
    $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    $vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if (-not $vs) { throw 'Missing VS x64 C++ tools (MSBuild VC.Tools.x86.x64)' }
    $oldPath = $env:Path
    try {
        # Keep VsDevCmd's cmd.exe environment expansion under its line length limit.
        $env:Path = "$env:SystemRoot\System32;$env:SystemRoot;$env:SystemRoot\System32\Wbem;$PSHOME"
        & (Join-Path $vs 'Common7\Tools\Launch-VsDevShell.ps1') -Arch amd64 -HostArch amd64 -SkipAutomaticLocation | Out-Null
        $flags = @('/nologo', '/std:c++20', '/W4', '/WX', '/O2', '/MT', '/EHsc', '/guard:cf',
                   '/DUNICODE', '/D_UNICODE', "/I$srcDir", "/Fo:$tmp\\", "/Fe:$exe")
        & cl.exe @flags @sources /link psapi.lib onecore.lib advapi32.lib
        if ($LASTEXITCODE) { throw "cl failed ($LASTEXITCODE)" }
    } finally {
        $env:Path = $oldPath
    }
}

if (-not $Out) { $Out = Join-Path $build "$Preset.json" }
$common = @('--mode', $Mode, '--out', $Out)
switch ($Preset) {
    'selftest' {
        $runArgs = @('--suite', 'selftest')
    }
    'capabilities' {
        $runArgs = @('--suite', 'capabilities')
    }
    'smoke' {
        $runArgs = @(
            '--suite', 'all', '--gib', '0.25', '--levels', '1',
            '--allocated-percent', '25', '--write-mib', '0.25', '--hole-pages', '2',
            '--e3p-gib', '0.125', '--e3p-generations', '1,3,5', '--e3p-gen-dirty-percent', '6.25'
        )
    }
    'stop-check' {
        $runArgs = @(
            '--suite', 'e3', '--gib', '0.25', '--levels', '1',
            '--allocated-percent', '25', '--write-mib', '0.25', '--hole-pages', '2',
            '--min-free-commit-mib', '1048576'
        )
    }
    'full' {
        $runArgs = @('--suite', 'all', '--min-free-commit-mib', '3072', '--max-process-private-mib', '8192')
    }
}
$all = @($runArgs) + @($common) + @($Extra)
Write-Host ("chrix-memory-probe " + ($all -join ' '))
& $exe @all
$code = $LASTEXITCODE
if ($code -ne 0) { throw "chrix-memory-probe failed ($code)" }

$checkArgs = @((Join-Path $here 'check_report.py'), '--preset', $Preset, '--report', $Out)
if ($Preset -eq 'stop-check') { $checkArgs += '--expect-stop' }
& python @checkArgs
if ($LASTEXITCODE) { throw "check_report.py failed ($LASTEXITCODE)" }
Write-Host "report: $Out"
exit 0
