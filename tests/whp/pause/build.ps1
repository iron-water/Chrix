# SPDX-License-Identifier: GPL-2.0-or-later
# Builds the standalone WHP pause/resume sample (tests/whp/pause) with MSVC C++20.
#
#   pwsh -NoProfile -File tests/whp/pause/build.ps1
#   pwsh -NoProfile -File tests/whp/pause/build.ps1 -OutDir .work/whp-pause/bin
param(
    [string]$OutDir = ''
)
$ErrorActionPreference = 'Stop'
if (-not $IsWindows) { throw 'The WHP pause sample requires Windows x64.' }
if ([Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne 'X64') { throw 'The WHP pause sample targets Windows x64.' }

$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\..'))
if (-not $OutDir) { $OutDir = Join-Path $root '.work\whp-pause\bin' }
$OutDir = [IO.Path]::GetFullPath($OutDir)
$null = [IO.Directory]::CreateDirectory($OutDir)

$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if (-not (Test-Path -LiteralPath $vswhere)) { throw 'vswhere.exe not found.' }
$vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $vs) { throw 'Visual Studio C++ x64 build tools not found.' }

$source = Join-Path $PSScriptRoot 'whp_pause.cpp'
$exe = Join-Path $OutDir 'whp_pause.exe'

$oldPath = $env:Path
try {
    # Keep the VS environment below cmd.exe's input size limit.
    $env:Path = "$env:SystemRoot\System32;$env:SystemRoot;$env:SystemRoot\System32\Wbem;$PSHOME"
    & (Join-Path $vs 'Common7\Tools\Launch-VsDevShell.ps1') -Arch amd64 -HostArch amd64 -SkipAutomaticLocation | Out-Null
    Push-Location -LiteralPath $OutDir
    try {
        $flags = @('/nologo', '/std:c++20', '/W4', '/WX', '/permissive-', '/utf-8', '/MT', '/EHsc', '/guard:cf', '/O2')
        & cl.exe @flags $source /Fe:$exe /link /CETCOMPAT /DYNAMICBASE /NXCOMPAT winmm.lib
        if ($LASTEXITCODE -ne 0) { throw "cl.exe failed with exit code $LASTEXITCODE" }
    } finally {
        Pop-Location
    }
} finally {
    $env:Path = $oldPath
}

Write-Output $exe
