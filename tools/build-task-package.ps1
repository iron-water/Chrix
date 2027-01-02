# SPDX-License-Identifier: GPL-2.0-or-later
# Build with MSVC, .NET and a provisioned Linux builder. The resulting WHP package runs without WSL.
[CmdletBinding()]
param(
    [string]$Out = '.work/chrix-linux',
    [string]$Kernel,
    [string]$VmGenIdModule,
    [string]$Shirobako,
    [string]$Distro = 'Ubuntu-26.04',
    [switch]$FetchKernel,
    [switch]$Smoke
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
if ($Kernel -and $FetchKernel) { throw 'Choose either -Kernel or -FetchKernel' }
if (!$Kernel -and !$FetchKernel) { throw 'Specify -Kernel <x86-64 bzImage> for an offline build, or -FetchKernel for the pinned Ubuntu package.' }
if ($Kernel) { $Kernel = (Resolve-Path -LiteralPath $Kernel).Path }
if ($VmGenIdModule) { $VmGenIdModule = (Resolve-Path -LiteralPath $VmGenIdModule).Path }
$target = [IO.Path]::GetFullPath($Out, $repo)
if (Test-Path -LiteralPath $target) { throw "Output already exists. Use a new directory for an atomic build: $target" }
$parent = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($target)).FullName
$tmp = [IO.Directory]::CreateTempSubdirectory('chrix-package-')
$stage = Join-Path $parent ('.task-build-' + [guid]::NewGuid().ToString('N'))
$assets = [IO.Directory]::CreateDirectory((Join-Path $stage 'linux')).FullName
Push-Location -LiteralPath $repo
try {
    & pwsh -NoProfile -File native/whp/linux/build.ps1 -Out (Join-Path $tmp.FullName 'vmm')
    Copy-Item -LiteralPath (Join-Path $tmp.FullName 'vmm/whp-linux.exe') -Destination (Join-Path $assets 'chrix-whp.exe')
    if ($Kernel) { Copy-Item -LiteralPath $Kernel -Destination (Join-Path $assets 'bzImage') }
    $linuxAssets = (& wsl.exe -d $Distro --exec wslpath -a -u $assets).Trim()
    $driver = if ($VmGenIdModule) { (& wsl.exe -d $Distro --exec wslpath -a -u $VmGenIdModule).Trim() } else { '-' }
    $shellDir = if ($Shirobako) { (& wsl.exe -d $Distro --exec wslpath -a -u (Resolve-Path -LiteralPath $Shirobako).Path).Trim() } else { '-' }
    & wsl.exe -d $Distro --exec bash guest/task/package.sh $linuxAssets $(if ($FetchKernel) { 'fetch' } else { 'local' }) $driver $shellDir
    & dotnet publish native/whp/worker/Chrix.Tasks.csproj -c Release --self-contained false -o $stage -p:DebugType=None -p:DebugSymbols=false --nologo -v:q
    Copy-Item -LiteralPath api/task-v1/contract.json -Destination (Join-Path $stage 'task-v1.json')
    $manifest = [ordered]@{}
    foreach ($path in (Get-ChildItem -File -Recurse -LiteralPath $stage | Sort-Object FullName)) {
        $name = [IO.Path]::GetRelativePath($stage, $path.FullName).Replace('\', '/')
        $manifest[$name] = (Get-FileHash -Algorithm SHA256 -LiteralPath $path.FullName).Hash.ToLowerInvariant()
    }
    $manifest | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $stage 'files.json') -Encoding utf8NoBOM
    if ($Smoke) {
        $saved = @{}
        foreach ($key in 'CHRIX_HOME','CHRIX_TASK_ASSETS','CHRIX_DAEMON_IDLE_SECONDS') { $saved[$key] = [Environment]::GetEnvironmentVariable($key) }
        try {
            $env:CHRIX_HOME = Join-Path $tmp.FullName 'smoke-home'
            $env:CHRIX_DAEMON_IDLE_SECONDS = '1'
            $env:CHRIX_TASK_ASSETS = $null
            $result = & (Join-Path $stage 'chrix-tasks.exe') task demo --linux | ConvertFrom-Json
            if (!$result.ok -or $result.result.patch.scope -ne 'chrix-linux' -or $result.result.patch.source -ne 'S1') { throw 'packaged WHP order comparison failed' }
            & python -B tests/task-v1/command_test.py --cli (Join-Path $stage 'chrix-tasks.exe') Command.test_runtime
            Start-Sleep -Seconds 3
        } finally { foreach ($key in $saved.Keys) { [Environment]::SetEnvironmentVariable($key, $saved[$key]) } }
    }
    [IO.Directory]::Move($stage, $target)
    Write-Output "WHP task package ready at $target"
} finally {
    Pop-Location
    if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
    $tmp.Delete($true)
}
