# SPDX-License-Identifier: GPL-2.0-or-later
# Build (MSVC C++20, /W4 /WX) and run the jitcache broker integration test.
# Single rerun command:
#   pwsh -NoProfile -File tests/aot/cache_broker/run.ps1
# The on/off chrix-aot.dll pairs default to .work/p60/run-on and .work/p60/run-off;
# override with -OnDir / -OffDir (directory or direct .dll path).
param([switch]$NoBuild, [string]$Root = '', [string]$OnDir = '', [string]$OffDir = '')
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$root = (Resolve-Path (Join-Path $here '../../..')).Path
if (-not $Root) { $Root = $root }
if (-not $OnDir) { $OnDir = Join-Path $Root '.work/p60/run-on' }
if (-not $OffDir) { $OffDir = Join-Path $Root '.work/p60/run-off' }
$out = Join-Path $root '.work/p60/broker'
New-Item -ItemType Directory -Force -Path $out | Out-Null
$src = Join-Path $here 'cache_broker_test.cpp'
$exe = Join-Path $out 'cache_broker_test.exe'
if (-not $NoBuild) {
    $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    $vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if (-not $vs) { throw 'Missing VS x64 tools' }
    # Keep VsDevCmd's cmd.exe environment expansion under its line length limit.
    $env:Path = "$env:SystemRoot\System32;$env:SystemRoot;$env:SystemRoot\System32\Wbem;$PSHOME"
    & (Join-Path $vs 'Common7\Tools\Launch-VsDevShell.ps1') -Arch amd64 -HostArch amd64 -SkipAutomaticLocation
    & cl.exe /nologo /std:c++20 /W4 /WX /O2 /MT /EHsc /guard:cf "/I$root\tools\aot" $src "/Fe:$exe" "/Fo:$out\cache_broker_test.obj"
    if ($LASTEXITCODE) { throw "cl failed ($LASTEXITCODE)" }
}
& $exe $Root $OnDir $OffDir
exit $LASTEXITCODE
