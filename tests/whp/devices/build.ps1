param(
    [switch]$Run,
    [string]$Filter = ""
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$repo = (Resolve-Path (Join-Path $here '..\..\..')).Path
$devices = Join-Path $repo 'native\whp\devices'
$out = Join-Path $repo '.work/whp-devices'
New-Item -ItemType Directory -Force -Path $out | Out-Null

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $vs) { throw 'MSVC build tools not found' }
$vcvars = Join-Path $vs 'VC\Auxiliary\Build\vcvars64.bat'

$sources = @()
$sources += Get-ChildItem $devices -Filter *.cpp | Sort-Object Name | ForEach-Object { $_.FullName }
$sources += Get-ChildItem $here -Filter *.cpp | Sort-Object Name | ForEach-Object { $_.FullName }

$rsp = Join-Path $out 'sources.rsp'
$objdir = ((Join-Path $out '') -replace '\\', '/')
$lines = @('/nologo', '/std:c++20', '/EHsc', '/W4', '/O2', '/utf-8', "/I`"$devices`"", "/Fe`"$(Join-Path $out 'virtio_devices_tests.exe')`"", "/Fo`"$objdir`"")
$linux = Join-Path $repo 'native\whp\linux'
$lines += @("/I`"$linux`"", '/DCHRIX_HAVE_LINUX_SEAM=1')
$lines += $sources | ForEach-Object { "`"$_`"" }
Set-Content -Path $rsp -Value $lines -Encoding ASCII

# vcvars64.bat overflows cmd.exe's 8 KiB command line when the inherited PATH is
# already long (FuFuCode sessions run with a very large PATH).  Start from a
# minimal PATH for the child cmd only.
$env:PATH = "$env:SystemRoot\System32;$env:SystemRoot"
$cmd = "call `"$vcvars`" >nul && cl @`"$rsp`""
& cmd.exe /c $cmd
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$exe = Join-Path $out 'virtio_devices_tests.exe'
if ($Run) {
    if ($Filter) { & $exe $Filter } else { & $exe }
    exit $LASTEXITCODE
}
Write-Output "built $exe"
