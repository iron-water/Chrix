param(
    [string]$Out,
    [switch]$Clean
)
# Builds the standalone WHP Linux VMM (whp-linux.exe) with MSVC C++20.
# Finds Visual Studio itself (vswhere, then well-known install roots).
$ErrorActionPreference = 'Stop'

$here = $PSScriptRoot
$repo = (Resolve-Path (Join-Path $here '../../..')).Path
if (-not $Out) { $Out = Join-Path $repo '.work/whp-linux' }
$outDir = [IO.Directory]::CreateDirectory($Out).FullName
$objDir = [IO.Directory]::CreateDirectory((Join-Path $outDir 'obj')).FullName
if ($Clean) {
    Get-ChildItem -LiteralPath $objDir -File -ErrorAction SilentlyContinue | Remove-Item -Force
}

function Find-VcVars {
    $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    $candidates = @()
    if (Test-Path $vswhere) {
        $found = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
        if ($found) { $candidates += $found }
    }
    foreach ($p in @(
        'C:\Program Files\Microsoft Visual Studio\2022\Community',
        'C:\Program Files\Microsoft Visual Studio\2022\Professional',
        'C:\Program Files\Microsoft Visual Studio\2022\Enterprise',
        'C:\Program Files\Microsoft Visual Studio\2022\BuildTools',
        'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools',
        'C:\Program Files\Microsoft Visual Studio\18\Community',
        'C:\Program Files\Microsoft Visual Studio\18\Professional',
        'C:\Program Files\Microsoft Visual Studio\18\BuildTools',
        'C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools'
    )) { $candidates += $p }
    foreach ($c in $candidates) {
        $vcvars = Join-Path $c 'VC\Auxiliary\Build\vcvars64.bat'
        if (Test-Path $vcvars) { return $vcvars }
    }
    return $null
}

$vcvars = Find-VcVars
if (-not $vcvars) { throw 'MSVC x64 build tools not found (vcvars64.bat)' }

# Import the vcvars64 environment. The host PATH can exceed the cmd.exe 8 KiB
# limit, so dump the environment from a batch with a trimmed PATH.
$bat = Join-Path $outDir 'vcvars-env.bat'
@"
@echo off
set PATH=C:\Windows\System32;C:\Windows
call "$vcvars" >nul
set
"@ | Set-Content -Encoding ascii $bat
$lines = & cmd.exe /d /c $bat
if ($LASTEXITCODE -ne 0) { throw 'vcvars64 environment capture failed' }
foreach ($line in $lines) {
    $i = $line.IndexOf('=')
    if ($i -gt 0) {
        $k = $line.Substring(0, $i)
        $v = $line.Substring($i + 1)
        if ($k -in @('INCLUDE', 'LIB', 'LIBPATH', 'PATH', 'VCToolsInstallDir', 'WindowsSdkDir', 'WindowsSdkVersion', 'WindowsSdkBinPath', 'UniversalCRTSdkDir')) {
            Set-Item -Path "Env:$k" -Value $v
        }
    }
}

$sources = @()
$sources += Get-ChildItem -LiteralPath (Join-Path $here 'src') -Filter '*.cpp' | Sort-Object Name | ForEach-Object { $_.FullName }
if (-not $sources) { throw 'no sources found under src/' }
# The optional --devices attachment compiles the shared native/whp/devices
# virtio stack into the VMM (same sources as tests/whp/devices).
$devices = Join-Path $repo 'native\whp\devices'
if (-not (Test-Path (Join-Path $devices 'devices.h'))) { throw 'native/whp/devices not found' }
$sources += Get-ChildItem -LiteralPath $devices -Filter '*.cpp' | Sort-Object Name | ForEach-Object { $_.FullName }
$exe = Join-Path $outDir 'whp-linux.exe'

Push-Location -LiteralPath $outDir
try {
    & cl.exe /nologo /std:c++20 /W4 /O2 /MT /EHsc /permissive- /utf-8 /D_CRT_SECURE_NO_WARNINGS `
        /I (Join-Path $here 'src') /I $here /I $devices $sources `
        /Fe:$exe /Fo:"$objDir\" `
        /link WinHvPlatform.lib bcrypt.lib
    if ($LASTEXITCODE -ne 0) { throw "c++ compile/link failed (exit $LASTEXITCODE)" }
} finally {
    Pop-Location
}
Write-Host "built: $exe"
