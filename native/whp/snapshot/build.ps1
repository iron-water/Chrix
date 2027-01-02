# Builds native/whp/snapshot into out/whp_snapshot.lib with MSVC C++20.
# Uses a trimmed PATH because the inherited environment is close to cmd's
# command-line length limit and vcvars64.bat would overflow it.
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Release',
    [switch]$Clean
)

$ErrorActionPreference = 'Stop'

$moduleDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$outDir = [IO.Path]::GetFullPath((Join-Path $moduleDir '../../../.work/whp-snapshot/lib'))
$objDir = Join-Path $outDir 'obj'
$includeDir = Join-Path $moduleDir 'include'

if ($Clean -and (Test-Path $outDir)) { Remove-Item -Recurse -Force $outDir }
New-Item -ItemType Directory -Force -Path $objDir | Out-Null

function Find-VcVars64 {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    $candidates = @()
    if (Test-Path $vswhere) {
        $installs = & $vswhere -all -products * -format json | ConvertFrom-Json
        foreach ($i in $installs) {
            $p = Join-Path $i.installationPath 'VC\Auxiliary\Build\vcvars64.bat'
            if (Test-Path $p) { $candidates += $p }
        }
    }
    $fallback = 'C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat'
    if ($candidates.Count -eq 0 -and (Test-Path $fallback)) { $candidates += $fallback }
    if ($candidates.Count -eq 0) { throw 'vcvars64.bat not found (MSVC C++ tools missing)' }
    return $candidates[0]
}

$vcvars = Find-VcVars64
$sources = Get-ChildItem (Join-Path $moduleDir 'src') -Filter *.cpp | Sort-Object Name
if ($sources.Count -eq 0) { throw 'no module sources found' }

$optFlags = if ($Configuration -eq 'Release') { '/O2 /DNDEBUG' } else { '/Od /Zi' }
$objNames = @()
foreach ($s in $sources) { $objNames += ('"' + (Join-Path $objDir ($s.BaseName + '.obj')) + '"') }
$srcNames = @()
foreach ($s in $sources) { $srcNames += ('"' + $s.FullName + '"') }

$cmdPath = Join-Path $outDir 'build-module.cmd'
$lines = @(
    '@echo off',
    'set "PATH=C:\Windows\System32;C:\Windows;C:\Windows\System32\Wbem"',
    ('call "' + $vcvars + '" >nul'),
    ('cl /nologo /std:c++20 /EHsc /W4 /permissive- /MP2 ' + $optFlags + ' /c /I"' + $includeDir + '" /Fo"' + $objDir + '\\" ' + ($srcNames -join ' ')),
    'if errorlevel 1 exit /b 1',
    ('lib /nologo /OUT:"' + (Join-Path $outDir 'whp_snapshot.lib') + '" ' + ($objNames -join ' ')),
    'exit /b %errorlevel%'
)
Set-Content -Path $cmdPath -Value $lines -Encoding ASCII

& cmd.exe /c $cmdPath
if ($LASTEXITCODE -ne 0) { throw "module build failed with exit code $LASTEXITCODE" }
Write-Output ('built ' + (Join-Path $outDir 'whp_snapshot.lib'))
