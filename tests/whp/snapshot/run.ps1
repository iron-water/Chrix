# Builds and runs tests/whp/snapshot, writing a structured JSON report to
# .work/whp-snapshot/tests/report.json. Pass -Only <substring> to filter tests.
[CmdletBinding()]
param(
    [string]$Only = '',
    [switch]$NoBuild,
    [switch]$Clean
)

$ErrorActionPreference = 'Stop'
$testDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = (Resolve-Path (Join-Path $testDir '..\..\..')).Path
$outDir = Join-Path $root '.work/whp-snapshot/tests'
$exe = Join-Path $outDir 'whp_snapshot_tests.exe'
$report = Join-Path $outDir 'report.json'

if (-not $NoBuild) {
    & pwsh -NoProfile -File (Join-Path $testDir 'build.ps1') -Clean:$Clean
    if ($LASTEXITCODE -ne 0) { throw 'test build failed' }
}
if (-not (Test-Path $exe)) { throw "test executable missing: $exe (run build.ps1)" }

$args = @("--report=$report")
if ($Only -ne '') { $args += "--only=$Only" }
& $exe @args
exit $LASTEXITCODE
