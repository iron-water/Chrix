# SPDX-License-Identifier: GPL-2.0-or-later
# Only the P7 additions and test doubles, not the full product or Worker.
param([string]$OutputDirectory = (Join-Path $PSScriptRoot '.scratch/managed'))
$ErrorActionPreference = 'Stop'
$stage = Split-Path (Split-Path $PSScriptRoot)
$out = $OutputDirectory
$null = New-Item -ItemType Directory -Force $out
$sdkLine = (dotnet --list-sdks | Where-Object { $_ -match '^11\.' } | Select-Object -Last 1)
if ($sdkLine -notmatch '^([^ ]+) \[(.+)\]$') { throw 'missing .NET 11 SDK' }
$sdk = Join-Path $Matches[2] $Matches[1]
$ref = Get-ChildItem (Join-Path (Split-Path (Split-Path $sdk)) 'packs/Microsoft.NETCore.App.Ref') -Directory |
    Where-Object Name -like '11.*' | Sort-Object Name | Select-Object -Last 1
$refs = Get-ChildItem (Join-Path $ref.FullName 'ref/net11.0') -Filter '*.dll' | ForEach-Object { '/reference:' + $_.FullName }
$src = (Get-ChildItem (Join-Path $stage 'native/g3/managed') -Filter '*Event*.cs').FullName + @(
    (Join-Path $stage 'product/Daemon/Telemetry.cs'), (Join-Path $stage 'product/Daemon/TaskAccounting.cs'),
    (Join-Path $stage 'product/GuestProcessChannel.cs'), (Join-Path $PSScriptRoot 'CompileStubs.cs'),
    (Join-Path $PSScriptRoot 'Checks.cs'), (Join-Path $PSScriptRoot 'ParkingChecks.cs'))
$dll = Join-Path $out 'Checks.dll'
dotnet (Join-Path $sdk 'Roslyn/bincore/csc.dll') /nologo /target:exe /main:ParkingChecks /langversion:preview /warnaserror+ /nullable:enable /nostdlib+ "/out:$dll" $refs $src
if ($LASTEXITCODE) { exit $LASTEXITCODE }
Set-Content (Join-Path $out 'Checks.runtimeconfig.json') '{"runtimeOptions":{"tfm":"net11.0","framework":{"name":"Microsoft.NETCore.App","version":"11.0.0"}}}'
dotnet $dll (Join-Path $out 'instance')
exit $LASTEXITCODE
