# SPDX-License-Identifier: GPL-2.0-or-later
[CmdletBinding()]
param(
    [ValidateSet('pulseaudio','pipewire-pulse')][string]$Backend = 'pulseaudio',
    [ValidateSet('test','wasapi','auto')][string]$Sink = 'test',
    [ValidateSet('rc4','rc6','rc7','rc12','rc14','verified')][string]$RuntimePin = 'rc14',
    [switch]$PulseGeneric,
    [switch]$TraceChildren,
    [switch]$Run
)
$ErrorActionPreference = 'Stop'
if ($PulseGeneric -and $Backend -ne 'pulseaudio') { throw '-PulseGeneric selects the PulseAudio server path only.' }
$root = (Resolve-Path "$PSScriptRoot/../../..").Path
$work = Join-Path $root '.work/product-v1/merge-v326'
$out = (Resolve-Path "$work/g7-audio-final").Path
$source = (Resolve-Path "$work/g7-final/prepared").Path
$baseBundle = Join-Path $source 'bundle'
$receipt = Get-Content -LiteralPath "$source/receipt.json" -Raw | ConvertFrom-Json -AsHashtable
$bundle = $baseBundle
$runtimePins = [ordered]@{}
if ($RuntimePin -ne 'verified') {
    # Use the matching launcher, worker, AOT sidecar and amd64 native kernel.
    $bundle = (Resolve-Path (Join-Path $work $RuntimePin)).Path
    $pinFile = Join-Path $work "$RuntimePin-sha.json"
    $approved = @{
        rc4 = '7b2859fbb5c2171dacc739a6eaeea6ef69405274a68767ed2cda58cc8b94a5b5'
        rc6 = 'fdd0ed38056d83b6e2cf612d46a41bfe622b95869a9575d8aa2e68d78fa98fbd'
        rc7 = '3b51b14b72243ea04dfdad47bc91af1478229c78fc342fb3590ee61a1f7c9fa6'
        rc12 = 'd809e9faa17239904ae9be1b0cea99bebdb3ee18314183fe51816a789b53177c'
        rc14 = 'b3bc2457a4939e4efa76092044a5b7378fe5fcbc6b91b650979e8bbad01490db'
    }
    if ((Get-FileHash -LiteralPath $pinFile).Hash -ne $approved[$RuntimePin]) {
        throw "The $RuntimePin runtime SHA-256 index changed."
    }
    $hashes = Get-Content -LiteralPath $pinFile -Raw | ConvertFrom-Json -AsHashtable
    foreach ($name in $receipt.runtimeCopies.Keys) { $runtimePins[$name] = $hashes[$name] }
} else {
    foreach ($item in $receipt.runtimeCopies.GetEnumerator()) { $runtimePins[$item.Key] = $item.Value.sha256 }
}
$payloads = Get-Content -LiteralPath "$out/payloads/payloads.json" -Raw | ConvertFrom-Json -AsHashtable
$profile = $payloads.profiles[$Backend]
$payload = Join-Path "$out/payloads" $profile.file
$script = Join-Path $PSScriptRoot 'guest-sync.sh'
$tracer = if ($TraceChildren) { (Resolve-Path "$out/trace-child.so").Path } else { '-' }
$dotnet = (Get-Command dotnet -CommandType Application).Source
if ((Get-FileHash -LiteralPath $payload).Hash.ToLowerInvariant() -ne $profile.sha256 -or (Get-Item -LiteralPath $payload).Length -ne $profile.bytes) {
    throw 'Selected guest payload differs from the delivery receipt.'
}
if ((Get-FileHash -LiteralPath "$PSScriptRoot/ubuntu-resolute-amd64.lock.json").Hash.ToLowerInvariant() -ne $payloads.lockSha256) {
    throw 'Payload lock differs from the signed package selection.'
}
foreach ($item in $runtimePins.GetEnumerator()) {
    $file = Join-Path $bundle $item.Key
    if ($item.Value -notmatch '^[0-9a-f]{64}$' -or (Get-FileHash -LiteralPath $file).Hash.ToLowerInvariant() -ne $item.Value) {
        throw "File differs from $RuntimePin runtime pin: $file"
    }
}
$base = Join-Path $baseBundle 'assets/amd64/manifest.json'
$audio = Join-Path $baseBundle 'assets/amd64/manifest-gui-audio-relay.json'
foreach ($path in @($base,$audio)) {
    $manifestHash = $receipt.manifests[[IO.Path]::GetFileName($path)].sha256
    if ((Get-FileHash -LiteralPath $path).Hash.ToLowerInvariant() -ne $manifestHash) { throw "Verified manifest changed: $path" }
}
$manifest = Get-Content -LiteralPath $base -Raw | ConvertFrom-Json -AsHashtable
$audioSource = Get-Content -LiteralPath $audio -Raw | ConvertFrom-Json -AsHashtable
if ($manifest.Architecture -ne 'amd64' -or !$manifest.WaylandRelay -or !$audioSource.AudioRelay -or $manifest.InitrdSha -ne $audioSource.InitrdSha) {
    throw 'Expected the verified common EXA1/Wayland/audio initrd.'
}
$fixtureInfo = Get-Content -LiteralPath "$out/fixture-playback/receipt.json" -Raw | ConvertFrom-Json -AsHashtable
$fixtureManifest = Join-Path $out 'fixture-playback/manifest.json'
if ((Get-FileHash -LiteralPath $fixtureManifest).Hash.ToLowerInvariant() -ne $fixtureInfo.manifestSha256 -or
    $fixtureInfo.baseInitrdSha256 -ne $manifest.InitrdSha -or
    (Get-FileHash -LiteralPath "$PSScriptRoot/supervised-bootstrap.sh").Hash.ToLowerInvariant() -ne $fixtureInfo.bootstrapSha256 -or
    (Get-FileHash -LiteralPath "$source/receipt.json").Hash.ToLowerInvariant() -ne $fixtureInfo.runtimeReceiptSha256) {
    throw 'Audio fixture bootstrap or source receipt changed.'
}
$baseManifest = $manifest
$manifest = Get-Content -LiteralPath $fixtureManifest -Raw | ConvertFrom-Json -AsHashtable
if (!$manifest.AudioRelay -or !$manifest.WaylandRelay -or $manifest.RootSha -ne $baseManifest.RootSha -or $manifest.BlankSha -ne $baseManifest.BlankSha -or
    $manifest.Root -ne $baseManifest.Root -or $manifest.Blank -ne $baseManifest.Blank -or $manifest.InitrdSha -ne $fixtureInfo.initrdSha256) {
    throw 'Unexpected audio fixture manifest bindings.'
}
foreach ($kind in @('Initrd','Root','Blank')) {
    $path = $manifest[$kind]
    if (!(Test-Path -LiteralPath $path -PathType Leaf) -or (Get-FileHash -LiteralPath $path).Hash.ToLowerInvariant() -ne $manifest["${kind}Sha"]) {
        throw "Verified guest $kind changed: $path"
    }
}
# Use the original blank overlay. No 142-package GUI template clone is needed for
# audio; the verified audio payload is installed privately only after boot.
$stage = Join-Path $out "fixture-$RuntimePin"
New-Item -ItemType Directory -Path $stage -Force | Out-Null
$assets = Join-Path $stage 'manifest.json'
Copy-Item -LiteralPath $fixtureManifest -Destination $assets -Force
$cliHome = Join-Path $stage 'dotnet-home'
$tmp = Join-Path $stage 'tmp'
New-Item -ItemType Directory -Path $cliHome,$tmp -Force | Out-Null
$old = @{}
$settings = @{
    DOTNET_CLI_HOME = $cliHome; TEMP = $tmp; TMP = $tmp; DOTNET_CLI_TELEMETRY_OPTOUT = '1'
    DOTNET_SKIP_FIRST_TIME_EXPERIENCE = '1'; DOTNET_NOLOGO = '1'; DOTNET_GENERATE_ASPNET_CERTIFICATE = 'false'
    DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE = 'true'
}
try {
    foreach ($key in $settings.Keys) {
        $old[$key] = [Environment]::GetEnvironmentVariable($key,'Process')
        [Environment]::SetEnvironmentVariable($key,$settings[$key],'Process')
    }
    & $dotnet build "$PSScriptRoot/Chrix.G7.AudioFixture.csproj" -c Release --disable-build-servers --artifacts-path "$stage/build" "-p:VerifiedBundle=$bundle" -p:NuGetAudit=false -v minimal
    if ($LASTEXITCODE -ne 0) { throw 'fixture build failed' }
    $client = Join-Path $stage 'build/bin/Chrix.G7.AudioFixture/release/Chrix.Audio.Tests.dll'
    & $dotnet $client --selftest
    if ($LASTEXITCODE -ne 0) { throw 'test sink self-test failed' }
    if (!$Run) { Write-Output "Prepared $RuntimePin without guest or device access. Manifest: $assets"; return }

    $runDirectory = Join-Path $out ('run-' + [Guid]::NewGuid().ToString('N').Substring(0,12))
    $names = @('home','tmp','stage','cache','mounts','profile-local','profile-roaming','evidence')
    foreach ($name in $names) { New-Item -ItemType Directory -Path (Join-Path $runDirectory $name) | Out-Null }
    [ordered]@{ pin = $RuntimePin; bundle = $bundle; initrdSha256 = $manifest.InitrdSha; files = $runtimePins
        backend = $Backend; sink = $Sink; pulseGeneric = [bool]$PulseGeneric; traceChildren = [bool]$TraceChildren } |
        ConvertTo-Json -Depth 4 | Set-Content -LiteralPath "$runDirectory/evidence/runtime.json"
    Write-Output "G7 audio runtime $RuntimePin, logs in $runDirectory"
    $pipe = 'chrix-g7-audio-' + [Guid]::NewGuid().ToString('N')
    $start = [Diagnostics.ProcessStartInfo]::new((Join-Path $bundle 'chrix.exe'))
    $start.UseShellExecute = $false
    $start.WorkingDirectory = $bundle
    foreach ($arg in @('daemon','--resident','--pipe',$pipe)) { $start.ArgumentList.Add($arg) }
    foreach ($key in @($start.Environment.Keys)) {
        if ($key.StartsWith('CHRIX_', [StringComparison]::OrdinalIgnoreCase)) { $start.Environment.Remove($key) | Out-Null }
    }
    $private = @{
        CHRIX_HOME = 'home'; TEMP = 'tmp'; TMP = 'tmp'; CHRIX_STAGE_ROOT = 'stage'; CHRIX_SHARED_CACHE = 'cache'
        CHRIX_MOUNT_ROOT = 'mounts'; LOCALAPPDATA = 'profile-local'; APPDATA = 'profile-roaming'
    }
    foreach ($key in $private.Keys) { $start.Environment[$key] = Join-Path $runDirectory $private[$key] }
    $start.Environment['CHRIX_PIPE'] = $pipe
    $start.Environment['CHRIX_ASSETS'] = $assets
    $start.Environment['CHRIX_RUNTIME'] = Join-Path $bundle 'worker'
    $start.Environment['CHRIX_CACHE_PIPE'] = "$pipe-cache"
    $start.Environment['CHRIX_NO_AUTO_DEVDRIVE'] = '1'
    $start.Environment['CHRIX_NO_WARM_POOL'] = '1'
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $daemon = [Diagnostics.Process]::Start($start)
    $stdout = $daemon.StandardOutput.ReadToEndAsync()
    $stderr = $daemon.StandardError.ReadToEndAsync()
    try {
        Start-Sleep -Seconds 1
        if ($daemon.HasExited) { throw "private daemon failed: $($stderr.GetAwaiter().GetResult())" }
        $pulseMode = if ($PulseGeneric) { 'generic' } else { 'default' }
        $fixtureArgs = @($pipe, $Backend, $Sink, $payload, $script, "$runDirectory/evidence", $pulseMode, $tracer)
        & $dotnet $client @fixtureArgs 2>&1 | Tee-Object -FilePath "$runDirectory/test.log"
        $code = $LASTEXITCODE
        Set-Content -LiteralPath "$runDirectory/test.exit" -Value $code
        if ($code -ne 0) { throw "real guest playback failed, see $runDirectory" }
    } finally {
        if (!$daemon.HasExited) { $daemon.Kill($true); $daemon.WaitForExit(15000) | Out-Null }
        if ($stdout.IsCompletedSuccessfully) { Set-Content -LiteralPath "$runDirectory/daemon.stdout.log" -Value $stdout.Result }
        if ($stderr.IsCompletedSuccessfully) { Set-Content -LiteralPath "$runDirectory/daemon.stderr.log" -Value $stderr.Result }
        $daemon.Dispose()
    }
} finally {
    foreach ($key in $old.Keys) { [Environment]::SetEnvironmentVariable($key,$old[$key],'Process') }
}
