# SPDX-License-Identifier: GPL-2.0-or-later
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$BaseBundle,
    [string]$ApplicationManifest,
    [string]$Zig = '$HOME/.cache/chrix-core-m1/zig-x86_64-linux-0.16.0/zig'
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$base = (Resolve-Path -LiteralPath $BaseBundle).Path
$manifest = Join-Path $base 'assets/amd64/manifest.json'
if ($ApplicationManifest) { $ApplicationManifest = (Resolve-Path -LiteralPath $ApplicationManifest).Path }
$inputAssets = if ($ApplicationManifest) { $ApplicationManifest } else { $manifest }
$runRoot = Join-Path $PSScriptRoot '.artifacts/real'
$run = Join-Path $runRoot ([Guid]::NewGuid().ToString('N').Substring(0, 12))
$null = New-Item -ItemType Directory -Path $run, "$run/assets", "$run/worker", "$run/x64", "$run/stage", "$run/tmp", "$run/evidence"

function Invoke-Build([string]$Project, [string]$Output) {
    dotnet build (Join-Path $root $Project) -c Release --artifacts-path $Output -v minimal | Out-Host
}
$saved = @{}
foreach ($key in 'DOTNET_CLI_HOME','DOTNET_NOLOGO','TEMP','TMP') { $saved[$key] = [Environment]::GetEnvironmentVariable($key) }
$env:DOTNET_CLI_HOME = Join-Path $PSScriptRoot '.artifacts/cli-home'
$env:DOTNET_NOLOGO = '1'
$env:TEMP = $env:TMP = "$run/tmp"
Push-Location $root
try {
    $guest = "$run/guest"
    $null = New-Item -ItemType Directory -Path $guest
    $LinuxGuest = (& wsl --exec wslpath -a $guest).Trim()
    $LinuxRoot = (& wsl --exec wslpath -a $root).Trim()
    $script = @'
set -eu
root=$1
out=$2
zig=$3
case "$zig" in '$HOME/'*) zig="$HOME/${zig#\$HOME/}";; esac
export TMPDIR="$out"
export ZIG_GLOBAL_CACHE_DIR="$root/tests/g7/.artifacts/native/zigglobal" ZIG_LOCAL_CACHE_DIR="$root/tests/g7/.artifacts/native/ziglocal"
mkdir -p "$ZIG_GLOBAL_CACHE_DIR" "$ZIG_LOCAL_CACHE_DIR"
test "$("$zig" version)" = 0.16.0
compile() {
  "$zig" cc -target x86_64-linux-musl -mcpu=baseline -static -Os -s -Wall -Wextra -Werror "$root/$1" -o "$out/$2"
}
compile native/x64/ubuntu-boot.c init
compile native/g3/guest/distro-init.c supervise
compile native/g3/guest/wayland-relay.c chrix-wayland-relay
compile native/g3/guest/chrix-audio.c chrix-audio
compile native/g3/guest/chrix-virgl-relay.c chrix-virgl-relay
compile tests/g7/seccomp-rollback.c seccomp-rollback
'@
    & wsl --exec sh -c ($script.Replace("`r", '')) g7 $LinuxRoot $LinuxGuest $Zig | Out-Host
    python -B tests/g7/repack-guest.py $manifest $inputAssets "$run/assets" $guest

    $art = Join-Path $PSScriptRoot '.artifacts'
    Invoke-Build 'native/g3/managed/Chrix.Worker.csproj' "$art/worker"
    Invoke-Build 'tests/wayland/Chrix.Wayland.Presenter.Tests.csproj' "$art/wl-presenter"
    $hostBin = "$art/wl-presenter/bin/Chrix.Wayland.Presenter.Tests/release"
    Copy-Item -LiteralPath "$base/worker/chrix-device-shim.dll" -Destination "$run/worker"
    Copy-Item -LiteralPath "$base/chrix-job.dll", "$base/chrix-owner.exe" -Destination $run
    Copy-Item -LiteralPath "$base/x64/chrix-aot.dll", "$base/x64/chrix-aot.json", "$base/x64/chrix-kernel.dll" -Destination "$run/x64"
    Copy-Item -Path "$art/worker/bin/Chrix.Worker/release/Chrix.Worker.*", "$art/worker/bin/Chrix.Worker/release/Chrix.Arm64.dll" -Destination "$run/worker"
    Copy-Item -Path "$hostBin/*" -Destination $run -Recurse
    $run
}
finally {
    Pop-Location
    foreach ($key in $saved.Keys) { [Environment]::SetEnvironmentVariable($key, $saved[$key]) }
}
