# SPDX-License-Identifier: GPL-2.0-or-later
#
# tests/whp/projection/run.ps1 — build the guest initramfs in WSL and run the
# real WHP Linux guest FUSE + overlayfs experiment against ReadOnlyFuseProjection.
#
#   pwsh -NoProfile -File tests/whp/projection/run.ps1
#   pwsh -NoProfile -File tests/whp/projection/run.ps1 -SkipGuestBuild
#   pwsh -NoProfile -File tests/whp/projection/run.ps1 -Verbose
#
# Exit code: 0 = every guest result and every host check passed, 1 = failure,
# 2 = missing assets / toolchain.
param(
    [switch]$SkipGuestBuild,
    [string]$WslDistro = 'Ubuntu-26.04',
    [string]$Initrd = '',
    [string]$Kernel = '',
    [string]$Vmm = '',
    [string]$Work = '',
    [string]$Report = '',
    [int]$TimeoutSeconds = 120,
    [switch]$Verbose
)

$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$repo = (Resolve-Path (Join-Path $here '..\..\..')).Path
if (-not $Work) { $Work = Join-Path $repo '.work\whp-projection' }

if (-not $SkipGuestBuild) {
    $wslDir = $here -replace '\\', '/'
    if ($wslDir -match '^([A-Za-z]):/(.*)$') {
        $wslDir = '/mnt/' + $Matches[1].ToLowerInvariant() + '/' + $Matches[2]
    }
    Write-Host "== building guest initramfs in WSL ($WslDistro)"
    & wsl.exe -d $WslDistro -- bash "$wslDir/build_guest.sh"
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

$dotnetArgs = @(
    'run', '--project', (Join-Path $here 'Chrix.WhpProjection.Tests.csproj'),
    '-c', 'Release', '--',
    '--repo', $repo,
    '--work', $Work,
    '--timeout', "$TimeoutSeconds"
)
if ($Initrd) { $dotnetArgs += @('--initrd', $Initrd) }
if ($Kernel) { $dotnetArgs += @('--kernel', $Kernel) }
if ($Vmm) { $dotnetArgs += @('--vmm', $Vmm) }
if ($Report) { $dotnetArgs += @('--report', $Report) }
if ($Verbose) { $dotnetArgs += '--verbose' }

& dotnet @dotnetArgs
exit $LASTEXITCODE
