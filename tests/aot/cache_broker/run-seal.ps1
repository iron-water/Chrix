# SPDX-License-Identifier: GPL-2.0-or-later
# pwsh -NoProfile -File tests/aot/cache_broker/run-seal.ps1 [-AotDll path/to/chrix-aot.dll]
param([string]$AotDll = '')
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '../../..')).Path
$out = Join-Path $root '.work/cache-seal-test'
New-Item -ItemType Directory -Path $out -Force | Out-Null
if (-not (Get-Command cl.exe -ErrorAction SilentlyContinue)) {
    $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    $vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if (-not $vs) { throw 'Missing VS x64 tools' }
    $env:Path = "$env:SystemRoot\System32;$env:SystemRoot;$env:SystemRoot\System32\Wbem;$PSHOME"
    & (Join-Path $vs 'Common7\Tools\Launch-VsDevShell.ps1') -Arch amd64 -HostArch amd64 -SkipAutomaticLocation
}
$common = @('/nologo', '/std:c++20', '/W4', '/WX', '/EHsc', '/MT', '/guard:cf', "/I$root\tools\aot", "$PSScriptRoot\cache_seal_test.cpp")
& cl.exe @common /DCHRIX_SEAL_FIXTURE /LD "/Fo:$out\fixture.obj" "/Fe:$out\fixture.dll" /link "/IMPLIB:$out\fixture.lib"
if ($LASTEXITCODE) { throw 'Could not build the template compiler fixture' }
& cl.exe @common "/Fo:$out\seal.obj" "/Fe:$out\seal.exe"
if ($LASTEXITCODE) { throw 'Could not build the Broker test' }
& "$out\seal.exe" "$out\fixture.dll"
if ($LASTEXITCODE) { throw 'Broker seal fixture failed' }
if ($AotDll) {
    & "$out\seal.exe" (Resolve-Path $AotDll).Path --real
    if ($LASTEXITCODE) { throw 'Broker seal test with the supplied AOT compiler failed' }
}
