# Builds tests/whp/snapshot/out/whp_snapshot_tests.exe against the
# native/whp/snapshot module (which is rebuilt first unless -NoModuleBuild).
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Release',
    [switch]$NoModuleBuild,
    [switch]$Clean
)

$ErrorActionPreference = 'Stop'

$testDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = (Resolve-Path (Join-Path $testDir '..\..\..')).Path
$moduleDir = Join-Path $root 'native\whp\snapshot'
$includeDir = Join-Path $moduleDir 'include'
$moduleLib = Join-Path $root '.work/whp-snapshot/lib/whp_snapshot.lib'
$outDir = Join-Path $root '.work/whp-snapshot/tests'
$objDir = Join-Path $outDir 'obj'

if ($Clean -and (Test-Path $outDir)) { Remove-Item -Recurse -Force $outDir }
New-Item -ItemType Directory -Force -Path $objDir, $outDir | Out-Null

if (-not $NoModuleBuild) {
    & pwsh -NoProfile -File (Join-Path $moduleDir 'build.ps1') -Configuration $Configuration
    if ($LASTEXITCODE -ne 0) { throw 'module build failed' }
}
if (-not (Test-Path $moduleLib)) { throw "module library missing: $moduleLib" }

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
$sources = Get-ChildItem $testDir -Filter *.cpp | Sort-Object Name
if ($sources.Count -eq 0) { throw 'no test sources found' }

$optFlags = if ($Configuration -eq 'Release') { '/O2 /DNDEBUG' } else { '/Od /Zi' }
$srcNames = @()
foreach ($s in $sources) { $srcNames += ('"' + $s.FullName + '"') }

$cmdPath = Join-Path $outDir 'build-tests.cmd'
$lines = @(
    '@echo off',
    'set "PATH=C:\Windows\System32;C:\Windows;C:\Windows\System32\Wbem"',
    ('call "' + $vcvars + '" >nul'),
    ('cl /nologo /std:c++20 /EHsc /W4 /permissive- /MP2 ' + $optFlags + ' /I"' + $includeDir + '" /I"' + $testDir + '" /Fo"' + $objDir + '\\" /Fe:"' + (Join-Path $outDir 'whp_snapshot_tests.exe') + '" ' + ($srcNames -join ' ') + ' "' + $moduleLib + '" /link WinHvPlatform.lib'),
    'exit /b %errorlevel%'
)
Set-Content -Path $cmdPath -Value $lines -Encoding ASCII

& cmd.exe /c $cmdPath
if ($LASTEXITCODE -ne 0) { throw "test build failed with exit code $LASTEXITCODE" }
Write-Output ('built ' + (Join-Path $outDir 'whp_snapshot_tests.exe'))
