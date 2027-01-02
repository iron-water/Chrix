param(
    [switch]$Run,
    [string]$Filter = "",
    [string]$Out = ""
)
# Builds and (with -Run) runs the host-side tests for the --devices attachment:
# native/whp/devices + native/whp/linux/src/attached_devices.cpp + this folder.
# Default output goes to <repo>/.work/whp-attached; pass -Out to keep a build in
# an independent directory.
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$repo = (Resolve-Path (Join-Path $here '..\..\..')).Path
$linux = Join-Path $repo 'native\whp\linux'
$devices = Join-Path $repo 'native\whp\devices'
if (-not $Out) { $Out = Join-Path $repo '.work/whp-attached' }
$out = [IO.Directory]::CreateDirectory($Out).FullName

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $vs) { throw 'MSVC build tools not found' }
$vcvars = Join-Path $vs 'VC\Auxiliary\Build\vcvars64.bat'

$sources = @()
$sources += Get-ChildItem $devices -Filter *.cpp | Sort-Object Name | ForEach-Object { $_.FullName }
$sources += Join-Path $linux 'src\attached_devices.cpp'
$sources += Get-ChildItem $here -Filter *.cpp | Sort-Object Name | ForEach-Object { $_.FullName }

$rsp = Join-Path $out 'sources.rsp'
$objdir = ((Join-Path $out '') -replace '\\', '/')
$exe = Join-Path $out 'attached_devices_tests.exe'
$lines = @('/nologo', '/std:c++20', '/EHsc', '/W4', '/O2', '/utf-8', "/I`"$devices`"", "/I`"$linux`"", "/Fe`"$exe`"", "/Fo`"$objdir`"")
$lines += $sources | ForEach-Object { "`"$_`"" }
Set-Content -Path $rsp -Value $lines -Encoding ASCII

# vcvars64.bat overflows cmd.exe's 8 KiB command line when the inherited PATH is
# long; start the child cmd with a minimal PATH.
$env:PATH = "$env:SystemRoot\System32;$env:SystemRoot"
$cmd = "call `"$vcvars`" >nul && cl @`"$rsp`""
& cmd.exe /c $cmd
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if ($Run) {
    if ($Filter) { & $exe $Filter } else { & $exe }
    exit $LASTEXITCODE
}
Write-Output "built $exe"
