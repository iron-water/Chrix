# SPDX-License-Identifier: GPL-2.0-or-later
# Build (WSL Ubuntu 26.04) and run the Chrix WHP runtime test.
#
#   pwsh -NoProfile -File tests/whp/runtime/run.ps1
#       build initrd.cpio.gz from the WSL host runtimes, then start 4 WHP guests
#       (384 MiB, 2 vCPU each) that all listen on 127.0.0.1:19080 and assert
#       CPU / clock / versions / port / markers + no cross-talk + cleanup.
#   pwsh -NoProfile -File tests/whp/runtime/run.ps1 -BuildOnly
#   pwsh -NoProfile -File tests/whp/runtime/run.ps1 -SkipBuild -ShowReport
#
# Defaults assume the usual layout under <repo>/.work:
#   .work/whp-assets/chrix-whp.exe   .work/whp-assets/bzImage
#   .work/guest-task/task-init       .work/whp-runtime/ (initrd, stage, report)
# Host commit: the run is SKIPPED (exit 0, report.status=skipped) when the free
# host commit is below ReserveCommitMiB + Guests x MemoryMiB.
param(
    [switch]$SkipBuild,
    [switch]$BuildOnly,
    [string]$OutDir = '',
    [string]$WhpExe = '',
    [string]$Kernel = '',
    [string]$Agent = '',
    [string]$Initrd = '',
    [int]$Guests = 4,
    [int]$MemoryMiB = 384,
    [int]$Cpus = 2,
    [int]$Port = 19080,
    [int]$ReserveCommitMiB = 3072,
    [int]$TimeoutMs = 30000,
    [string]$WslDistro = 'Ubuntu-26.04',
    [switch]$ShowReport
)
$ErrorActionPreference = 'Stop'
if (-not $IsWindows) { throw 'The WHP runtime test requires Windows x64.' }
$here = $PSScriptRoot
$root = [IO.Path]::GetFullPath((Join-Path $here '..\..\..'))
if (-not $OutDir) { $OutDir = Join-Path $root '.work\whp-runtime' }
$OutDir = [IO.Path]::GetFullPath($OutDir)
$null = [IO.Directory]::CreateDirectory($OutDir)
$assets = Join-Path $root '.work\chrix-linux\linux'
if (-not (Test-Path -LiteralPath $assets)) { $assets = Join-Path $root '.work\whp-assets' }
if (-not $WhpExe) { $WhpExe = Join-Path $assets 'chrix-whp.exe' }
if (-not $Kernel) { $Kernel = Join-Path $assets 'bzImage' }
if (-not $Agent) { $Agent = Join-Path $root '.work\guest-task\task-init' }
if (-not $Initrd) { $Initrd = Join-Path $OutDir 'initrd.cpio.gz' }

function ConvertTo-WslPath([string]$Path) {
    $full = [IO.Path]::GetFullPath($Path)
    if ($full -match '^([A-Za-z]):\\(.*)$') {
        return '/mnt/' + $Matches[1].ToLowerInvariant() + '/' + ($Matches[2] -replace '\\', '/')
    }
    throw "Cannot convert path to WSL form: $Path"
}

if (-not $SkipBuild) {
    $wslRoot = ConvertTo-WslPath $root
    $wslOut = ConvertTo-WslPath $OutDir
    $wslAgent = ConvertTo-WslPath $Agent
    $buildArgs = @('bash', "$wslRoot/tests/whp/runtime/build.sh", '--out', $wslOut, '--agent', $wslAgent)
    Write-Host ("wsl.exe -d $WslDistro -- " + ($buildArgs -join ' '))
    & wsl.exe -d $WslDistro -- @buildArgs
    if ($LASTEXITCODE -ne 0) { throw "initrd build failed (exit $LASTEXITCODE)" }
}
if ($BuildOnly) { Write-Output "initrd: $Initrd"; exit 0 }

$pyArgs = @(
    '-B', (Join-Path $here 'run_runtime.py'),
    '--root', $root, '--out', $OutDir, '--whp', $WhpExe, '--kernel', $Kernel,
    '--initrd', $Initrd, '--guests', "$Guests", '--memory-mib', "$MemoryMiB",
    '--cpus', "$Cpus", '--port', "$Port", '--reserve-commit-mib', "$ReserveCommitMiB",
    '--timeout-ms', "$TimeoutMs"
)
if ($ShowReport) { $pyArgs += '--show-report' }
& python @pyArgs
$code = $LASTEXITCODE
Write-Output "report: $(Join-Path $OutDir 'report.json')"
exit $code
