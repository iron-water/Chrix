# SPDX-License-Identifier: GPL-2.0-or-later
# pwsh -NoProfile -File tests/ioring/run.ps1 -RequireNative
param([switch]$RequireNative)
$ErrorActionPreference = 'Stop'
$project = Join-Path $PSScriptRoot 'IoRing.Tests.csproj'
$out = Join-Path $PSScriptRoot 'bin/Release/net11.0'
$test = Join-Path $out 'IoRing.Tests.dll'
& dotnet build $project -c Release --nologo -p:NuGetAudit=false
if ($LASTEXITCODE) { throw 'I/O ring test build failed' }
& dotnet $test --missing
if ($LASTEXITCODE) { throw 'Missing-DLL fallback failed' }
if (!$IsWindows) {
    if ($RequireNative) { throw 'Native I/O ring tests require Windows' }
    return
}
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (!$vs) { throw 'Missing VS x64 tools' }
$oldPath = $env:Path
Push-Location -LiteralPath $out
try {
    # Keep the VS environment below cmd.exe's input size limit.
    $env:Path = "$env:SystemRoot\System32;$env:SystemRoot;$env:SystemRoot\System32\Wbem;$PSHOME"
    & (Join-Path $vs 'Common7\Tools\Launch-VsDevShell.ps1') -Arch amd64 -HostArch amd64 -SkipAutomaticLocation
    $flags = @('/nologo', '/std:c++20', '/W4', '/WX', '/O2', '/MT', '/EHsc', '/guard:cf')
    & cl.exe @flags /LD /TP "$PSScriptRoot/../../native/g3/io-ring.hpp" /link /OUT:chrix-job.dll
    if ($LASTEXITCODE) { throw 'I/O ring bridge compilation failed' }
    & cl.exe @flags "$PSScriptRoot/native.cpp" /Fe:native.exe
    if ($LASTEXITCODE) { throw 'I/O ring native test compilation failed' }
    $proc = Start-Process -FilePath (Join-Path $out 'native.exe') -PassThru -NoNewWindow
    if (!$proc.WaitForExit(8000)) { $proc.Kill(); throw 'I/O ring cancellation did not drain' }
    if ($proc.ExitCode) { throw 'I/O ring completion or cancellation test failed' }
} finally {
    $env:Path = $oldPath
    Pop-Location
}
$mode = if ($RequireNative) { '--require-native' } else { '--auto' }
& dotnet $test $mode
if ($LASTEXITCODE) { throw 'I/O ring disk test failed' }
