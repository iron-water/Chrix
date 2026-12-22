<#
.SYNOPSIS
    Launch an interactive Chrix Linux shell (or Fufucode FUI session) in Windows Terminal,
    or install/update a Windows Terminal profile.

.DESCRIPTION
    Thin startup convention built strictly on existing Chrix mechanisms (9P share, explicit IPv4
    Forwards, --net-fast, --disk-cache, Control vsock exec/put, and raw-VT `chrix shell` PTY).
    - Default mode: ensures the named amd64 environment exists (applying explicit share/forward/
      offline grants when stopped), starts it in background JIT mode with F0.1-F0.3 validated
      defaults (4 vCPU, 1024 MiB RAM, --net-fast, --disk-cache durable, --detach-key none,
      automatic --admin-opt-in when elevated, large pages / above-normal priority when permitted),
      injects explicit session environment / proxy / workspace metadata into RAM-only tmpfs
      (`/run/chrix-session/next.sh`, mode 0600, unlinked on first source), and attaches `chrix shell`.
    - -InstallProfile mode: adds or updates the profile in Windows Terminal settings.json while
      preserving existing profiles and user-customized properties (backing up settings.json.bak first).

    Security invariants:
    - Never implicitly shares any host directory, and rejects full filesystem/drive roots (e.g. C:\).
    - Never opens wildcard listeners (0.0.0.0 / *), and restricts -Forward to loopback (127.0.0.0/8)
      unless -AllowNonLoopbackForward is explicitly passed with a concrete IPv4 address.
    - Never dumps the host environment; only explicit -PassEnv names, -Env pairs, explicit proxy
      settings, and non-secret Windows Terminal identity (WT_SESSION/TERM_PROGRAM) are forwarded.
#>
[CmdletBinding()]
param(
    [string]$EnvName = "chrix",
    [string]$Runtime = "",
    [string]$Assets = "",
    [ValidateSet("jit", "interp")]
    [string]$Mode = "jit",
    [ValidateRange(1, 8)]
    [int]$Cpus = 4,
    [ValidateRange(48, 1536)]
    [int]$Ram = 1024,
    [Alias("Workspace")]
    [string]$ShareRw = "",
    [string]$ShareRo = "",
    [string[]]$Forward = @(),
    [switch]$AllowNonLoopbackForward,
    [ValidateSet("durable", "unsafe")]
    [string]$DiskCache = "durable",
    [string]$DiskSize = "",
    [string]$DetachKey = "none",
    [string[]]$Env = @(),
    [string[]]$PassEnv = @(),
    [string]$Proxy = "",
    [switch]$UseHostProxy,
    [string]$NoProxy = "",
    [string]$EgressPolicy = "",
    [ValidateSet("", "strict", "inject-only")]
    [string]$EgressMode = "",
    [string[]]$EgressAllow = @(),
    [string[]]$EgressSecret = @(),
    [string]$EgressUpstreamCa = "",
    [switch]$EgressBlockDirect,
    [string[]]$ComputeBridge = @(),
    [int]$ComputeMaxConcurrency = 0,
    [int]$ComputeMaxRps = 0,
    [int]$ComputeMaxReqBytes = 0,
    [int]$ComputeMaxRespBytes = 0,
    [int]$ComputeTimeoutSec = 0,
    [switch]$ComputeNoShm,
    [string]$Workdir = "",
    [string]$Command = "",
    [switch]$StayInShell,
    [switch]$Offline,
    [switch]$Systemd,
    [switch]$KeepAlive,
    [switch]$NoMagpieSync,
    [switch]$NoFuiSync,
    [string]$FuiLinuxRoot = "",
    [switch]$AdminOptIn,
    [switch]$NoPauseOnError,
    [switch]$PrintPlan,
    [switch]$InstallProfile,
    [string]$ProfileName = "Chrix",
    [string]$ProfileGuid = "{9d6c2c48-26a4-4f8b-9f1a-3b5c7d9e0f12}",
    [string]$SettingsPath = "",
    [string]$Icon = "",
    [string]$FontFace = "JetBrainsMono NFM",
    [int]$FontSize = 14
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$DefaultProfileGuid = "{9d6c2c48-26a4-4f8b-9f1a-3b5c7d9e0f12}"

function Test-ValidEnvVarName {
    param([string]$Name)
    return ($Name -cmatch '^[A-Za-z_][A-Za-z0-9_]*$')
}

function ConvertTo-PosixSingleQuoted {
    param([string]$Value)
    if ($null -eq $Value) { return "''" }
    if ($Value.IndexOf([char]0) -ge 0) {
        throw "Environment or path value cannot contain NUL bytes."
    }
    return "'" + $Value.Replace("'", "'\''") + "'"
}

function ConvertTo-Win32ArgQuoted {
    param([string]$Value)
    if ($null -eq $Value) { return '""' }
    $escaped = [regex]::Replace($Value, '(\\*)"', '$1$1\"')
    $escaped = [regex]::Replace($escaped, '(\\+)$', '$1$1')
    return '"' + $escaped + '"'
}

function Get-GuestMountPathForHostShare {
    param([string]$HostSharePath)
    if ([string]::IsNullOrWhiteSpace($HostSharePath)) { return "" }
    $full = [System.IO.Path]::GetFullPath($HostSharePath)
    $volRoot = [System.IO.Path]::GetPathRoot($full)
    $slot = if ($volRoot -and $volRoot.Length -eq 3 -and $volRoot[0] -match '^[A-Za-z]$') {
        $volRoot[0].ToString().ToLowerInvariant()
    } else {
        "host"
    }
    return "/mnt/$slot"
}

function Resolve-ControlledShare {
    param([string]$RwPath, [string]$RoPath)
    if ($RwPath -and $RoPath) {
        throw "Specify either -ShareRw (-Workspace) or -ShareRo, not both."
    }
    $raw = if ($RwPath) { $RwPath } elseif ($RoPath) { $RoPath } else { "" }
    if (-not $raw) {
        return [pscustomobject]@{ Path = $null; Write = $false; GuestPath = "" }
    }
    if (-not (Test-Path -LiteralPath $raw -PathType Container)) {
        throw "Share directory does not exist: $raw"
    }
    $full = [System.IO.Path]::GetFullPath($raw)
    $root = [System.IO.Path]::GetPathRoot($full)
    if ([string]::IsNullOrWhiteSpace($root) -or $full.TrimEnd('\', '/').Equals($root.TrimEnd('\', '/'), [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing to share full filesystem root '$full'. Pass a specific workspace subdirectory instead."
    }
    return [pscustomobject]@{
        Path      = $full
        Write     = [bool]$RwPath
        GuestPath = (Get-GuestMountPathForHostShare -HostSharePath $full)
    }
}

function Resolve-ControlledForwards {
    param([string[]]$Specs, [bool]$AllowNonLoopback, [bool]$IsOffline)
    $list = @()
    foreach ($item in $Specs) {
        if ([string]::IsNullOrWhiteSpace($item)) { continue }
        foreach ($tok in $item.Split(',', [System.StringSplitOptions]::RemoveEmptyEntries)) {
            $t = $tok.Trim()
            if ($t) { $list += $t }
        }
    }
    if ($IsOffline -and $list.Count -gt 0) {
        throw "Cannot combine -Offline with -Forward."
    }
    $normalized = @()
    $hasPrivileged = $false
    foreach ($spec in $list) {
        $m = [regex]::Match($spec, '^(udp:)?([0-9.]+):([0-9]{1,5})=([0-9]{1,5})$')
        if (-not $m.Success) {
            throw "Invalid -Forward '$spec'. Expected explicit [udp:]hostIP:hostPort=guestPort (e.g. 127.0.0.1:8080=8080); wildcards are disallowed."
        }
        $proto = $m.Groups[1].Value
        $ipStr = $m.Groups[2].Value
        [System.Net.IPAddress]$ipObj = $null
        if (-not [System.Net.IPAddress]::TryParse($ipStr, [ref]$ipObj) -or
            $ipObj.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork -or
            $ipObj.ToString() -ne $ipStr) {
            throw "Invalid IPv4 host address in -Forward '$spec'."
        }
        $ipBytes = $ipObj.GetAddressBytes()
        if ($ipBytes.Length -ne 4 -or $ipBytes[0] -eq 0 -or $ipObj.Equals([System.Net.IPAddress]::Broadcast) -or (($ipBytes[0] -band 0xF0) -eq 0xE0)) {
            throw "Wildcard/broadcast/multicast listen address '$ipStr' in -Forward '$spec' is disallowed. Bind an explicit unicast IPv4 address such as 127.0.0.1."
        }
        [uint16]$hp = 0
        [uint16]$gp = 0
        if (-not [uint16]::TryParse($m.Groups[3].Value, [ref]$hp) -or $hp -eq 0 -or
            -not [uint16]::TryParse($m.Groups[4].Value, [ref]$gp) -or $gp -eq 0) {
            throw "Port numbers in -Forward '$spec' must be in 1..65535."
        }
        $isLoopback = [System.Net.IPAddress]::IsLoopback($ipObj)
        if (-not $isLoopback -and -not $AllowNonLoopback) {
            throw "Non-loopback forward '$spec' is blocked by default. Use 127.0.0.1:${hp}=${gp}, or pass -AllowNonLoopbackForward explicitly for a concrete interface IP."
        }
        if ($hp -lt 1024) { $hasPrivileged = $true }
        $normalized += "${proto}${ipStr}:${hp}=${gp}"
    }
    return [pscustomobject]@{
        Specs              = @($normalized | Select-Object -Unique)
        HasPrivilegedPorts = $hasPrivileged
    }
}

function Resolve-ComputeBridgeSpecs {
    param(
        [string[]]$Specs,
        [int]$MaxConcurrency,
        [int]$MaxRps,
        [int]$MaxReqBytes,
        [int]$MaxRespBytes,
        [int]$TimeoutSec,
        [bool]$NoShm
    )
    $rawList = @()
    foreach ($item in $Specs) {
        if ([string]::IsNullOrWhiteSpace($item)) { continue }
        foreach ($tok in $item.Split(',', [System.StringSplitOptions]::RemoveEmptyEntries)) {
            $t = $tok.Trim()
            if ($t) { $rawList += $t }
        }
    }
    $anyLimit = ($MaxConcurrency -gt 0 -or $MaxRps -gt 0 -or $MaxReqBytes -gt 0 -or $MaxRespBytes -gt 0 -or $TimeoutSec -gt 0 -or $NoShm)
    if ($rawList.Count -eq 0) {
        if ($anyLimit) {
            throw "Compute bridge limits (-ComputeMax*/-ComputeTimeoutSec/-ComputeNoShm) require at least one explicit -ComputeBridge [NAME=]http://127.0.0.1:PORT[/PREFIX][@GUESTPORT] specification."
        }
        return [pscustomobject]@{
            Enabled   = $false
            RawSpecs  = @()
            Endpoints = @()
        }
    }
    if ($rawList.Count -gt 8) {
        throw "Compute bridge supports at most 8 authorized endpoints."
    }
    if ($MaxConcurrency -ne 0 -and ($MaxConcurrency -lt 1 -or $MaxConcurrency -gt 16)) { throw "-ComputeMaxConcurrency must be 1..16." }
    if ($MaxRps -ne 0 -and ($MaxRps -lt 1 -or $MaxRps -gt 1000)) { throw "-ComputeMaxRps must be 1..1000." }
    if ($MaxReqBytes -ne 0 -and ($MaxReqBytes -lt 1024 -or $MaxReqBytes -gt 16777216)) { throw "-ComputeMaxReqBytes must be 1024..16777216." }
    if ($MaxRespBytes -ne 0 -and ($MaxRespBytes -lt 1024 -or $MaxRespBytes -gt 67108864)) { throw "-ComputeMaxRespBytes must be 1024..67108864." }
    if ($TimeoutSec -ne 0 -and ($TimeoutSec -lt 1 -or $TimeoutSec -gt 300)) { throw "-ComputeTimeoutSec must be 1..300." }

    $seenNames = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::Ordinal)
    $seenGuestPorts = New-Object System.Collections.Generic.HashSet[int]
    $nextGuestPort = 18080
    $parsed = @()

    foreach ($raw in $rawList) {
        $s = $raw.Trim()
        $name = "default"
        $rest = $s
        $eq = $s.IndexOf('=')
        if ($eq -gt 0) {
            $left = $s.Substring(0, $eq)
            if ($left -notmatch '://' ) {
                $name = $left.Trim()
                $rest = $s.Substring($eq + 1).Trim()
            }
        }
        if ($name -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$') {
            throw "Invalid compute bridge endpoint name '$name' in -ComputeBridge '$raw'."
        }
        if (-not $seenNames.Add($name)) {
            throw "Duplicate compute bridge endpoint name '$name'."
        }
        $guestPort = 0
        $atIdx = $rest.LastIndexOf('@')
        if ($atIdx -gt 0) {
            $gpStr = $rest.Substring($atIdx + 1)
            $rest = $rest.Substring(0, $atIdx)
            if (-not [int]::TryParse($gpStr, [ref]$guestPort) -or $guestPort -lt 1024 -or $guestPort -gt 65535) {
                throw "Invalid guest relay port '@$gpStr' in -ComputeBridge '$raw' (expected 1024..65535)."
            }
        }
        if ($rest.Contains('..') -or $rest.Contains('\')) {
            throw "-ComputeBridge target '$raw' must not contain path traversal or backslashes."
        }
        if ($rest -notmatch '^[a-zA-Z][a-zA-Z0-9+.-]*://') {
            $rest = "http://$rest"
        }
        [System.Uri]$uri = $null
        if (-not [System.Uri]::TryCreate($rest, [System.UriKind]::Absolute, [ref]$uri)) {
            throw "Invalid -ComputeBridge target '$raw'."
        }
        $scheme = $uri.Scheme.ToLowerInvariant()
        if ($scheme -notin @("http", "tcp")) {
            throw "Unsupported -ComputeBridge scheme '$scheme' in '$raw' (expected http or tcp)."
        }
        if (-not [string]::IsNullOrEmpty($uri.UserInfo) -or -not [string]::IsNullOrEmpty($uri.Query) -or -not [string]::IsNullOrEmpty($uri.Fragment)) {
            throw "-ComputeBridge target '$raw' must not contain userinfo, query, or fragment."
        }
        if ($uri.Host -cne "127.0.0.1") {
            throw "Refusing non-loopback -ComputeBridge target '$raw': only explicit 127.0.0.1:<port> host loopback endpoints are permitted (0.0.0.0, LAN, external IPs, and hostnames are rejected)."
        }
        if ($uri.Port -lt 1 -or $uri.Port -gt 65535 -or -not $rest.Contains(":$($uri.Port)")) {
            throw "-ComputeBridge target '$raw' must specify an explicit port 1..65535."
        }
        $prefix = $uri.AbsolutePath
        if ($prefix -eq "/") { $prefix = "" }
        if ($prefix) {
            if ($scheme -ne "http") {
                throw "tcp -ComputeBridge target '$raw' cannot include a path prefix."
            }
            $prefix = $prefix.TrimEnd('/')
            if ($prefix -notmatch '^/(?!/)[!-~]{0,2047}$' -or $prefix.Contains('..') -or $prefix.Contains('\')) {
                throw "Invalid path prefix '$prefix' in -ComputeBridge '$raw'."
            }
        }
        if ($guestPort -eq 0) {
            while ($seenGuestPorts.Contains($nextGuestPort)) { $nextGuestPort++ }
            $guestPort = $nextGuestPort++
        }
        if (-not $seenGuestPorts.Add($guestPort)) {
            throw "Duplicate compute bridge guest port $guestPort."
        }
        $parsed += [pscustomobject]@{
            name         = $name
            scheme       = $scheme
            hostTarget   = "127.0.0.1:$($uri.Port)"
            pathPrefix   = $prefix
            guestPort    = $guestPort
            guestSocket  = "/run/chrix-compute/$name.sock"
            guestBaseUrl = if ($scheme -eq "http") { "http://127.0.0.1:${guestPort}${prefix}" } else { "tcp://127.0.0.1:${guestPort}" }
        }
    }
    return [pscustomobject]@{
        Enabled   = $true
        RawSpecs  = @($rawList)
        Endpoints = @($parsed)
    }
}

function Resolve-DetachKeySpec {
    param([string]$Spec)
    if ([string]::IsNullOrWhiteSpace($Spec)) { return "none" }
    $s = $Spec.Trim()
    if ($s -match '^(none|off)$') { return "none" }
    if ($s -eq 'ctrl-]' -or $s -eq '^]') { return "ctrl-]" }
    if ($s -match '^0[xX]([0-9a-fA-F]{1,2})$') {
        $v = [Convert]::ToInt32($Matches[1], 16)
        if ($v -ge 1 -and $v -le 0x1f) { return ("0x{0:x2}" -f $v) }
    }
    throw "Invalid -DetachKey '$Spec'. Use none, ctrl-], or 0x01..0x1f."
}

function ConvertTo-GuestProxyUrl {
    param([string]$RawUrl)
    $s = $RawUrl.Trim()
    if (-not $s) { return "" }
    if ($s -match '[\r\n\t\x00\s]') {
        throw "Proxy URL cannot contain whitespace or control characters."
    }
    if ($s -notmatch '^[a-zA-Z][a-zA-Z0-9+.-]*://') {
        $s = "http://$s"
    }
    [System.Uri]$uri = $null
    if (-not [System.Uri]::TryCreate($s, [System.UriKind]::Absolute, [ref]$uri)) {
        throw "Invalid proxy URL: $RawUrl"
    }
    $scheme = $uri.Scheme.ToLowerInvariant()
    if ($scheme -notin @("http", "https", "socks5", "socks5h")) {
        throw "Unsupported proxy scheme '$scheme'. Expected http, https, socks5, or socks5h."
    }
    if (-not $uri.Host) {
        throw "Proxy URL is missing a host: $RawUrl"
    }
    $builder = [System.UriBuilder]::new($uri)
    $hostLower = $uri.Host.Trim('[', ']').ToLowerInvariant()
    if ($hostLower -in @("127.0.0.1", "localhost", "::1")) {
        $builder.Host = "host.chrix.internal"
    }
    $resolved = $builder.Uri.AbsoluteUri
    if ($uri.AbsolutePath -eq "/" -and -not $s.EndsWith("/")) {
        $resolved = $resolved.TrimEnd("/")
    }
    return $resolved
}

function Get-RedactedUrlForDisplay {
    param([string]$Url)
    if (-not $Url) { return "" }
    [System.Uri]$u = $null
    if ([System.Uri]::TryCreate($Url, [System.UriKind]::Absolute, [ref]$u) -and $u.UserInfo) {
        $b = [System.UriBuilder]::new($u)
        $b.UserName = "***"
        $b.Password = ""
        return $b.Uri.AbsoluteUri.TrimEnd("/")
    }
    return $Url
}

function ConvertTo-GuestMagpieBaseUrl {
    param([string]$RawUrl)
    $s = if ($null -eq $RawUrl) { "" } else { $RawUrl.Trim() }
    if (-not $s) { return "" }
    [System.Uri]$uri = $null
    if (-not [System.Uri]::TryCreate($s, [System.UriKind]::Absolute, [ref]$uri)) { return "" }
    $scheme = $uri.Scheme.ToLowerInvariant()
    if ($scheme -notin @("http", "https")) { return "" }
    if (-not [string]::IsNullOrEmpty($uri.UserInfo)) { return "" }
    $builder = [System.UriBuilder]::new($uri)
    $hostLower = $uri.Host.Trim('[', ']').ToLowerInvariant()
    if ($hostLower -in @("127.0.0.1", "localhost", "::1")) {
        $builder.Host = "host.chrix.internal"
    }
    $resolved = $builder.Uri.AbsoluteUri
    if ($uri.AbsolutePath -eq "/" -and -not $s.EndsWith("/")) {
        $resolved = $resolved.TrimEnd("/")
    }
    return $resolved.TrimEnd("/")
}

function Resolve-HostMagpieSync {
    param([bool]$IsOffline, [bool]$SkipSync)
    if ($IsOffline -or $SkipSync -or [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        return [pscustomobject]@{ Enabled = $false; Source = ""; Connected = $false; BaseUrl = ""; PayloadJson = $null }
    }
    $fufuDir = Join-Path $env:LOCALAPPDATA "FuFuCode"
    $candidates = @(
        @{ Path = (Join-Path $fufuDir "chrix-magpie-sync.json"); Kind = "projection" },
        @{ Path = (Join-Path $fufuDir "settings.json"); Kind = "settings" }
    )
    foreach ($cand in $candidates) {
        if (-not (Test-Path -LiteralPath $cand.Path -PathType Leaf)) { continue }
        try {
            $doc = Get-Content -LiteralPath $cand.Path -Raw -Encoding UTF8 | ConvertFrom-Json -Depth 16
        } catch {
            continue
        }
        if ($null -eq $doc) { continue }
        if ($cand.Kind -eq "projection" -and $doc.PSObject.Properties.Match("connected").Count -gt 0 -and -not [bool]$doc.connected) {
            $discJson = ([ordered]@{ version = 1; connected = $false }) | ConvertTo-Json -Depth 4 -Compress
            return [pscustomobject]@{ Enabled = $true; Source = $cand.Path; Connected = $false; BaseUrl = ""; PayloadJson = $discJson }
        }
        $ep = if ($doc.PSObject.Properties.Match("endpoint").Count -gt 0) { $doc.endpoint } else { $null }
        if ($null -eq $ep) { continue }
        $prov = if ($ep.PSObject.Properties.Match("providerName").Count -gt 0) { [string]$ep.providerName } else { "" }
        if (-not $prov.Trim().Equals("Magpie", [System.StringComparison]::OrdinalIgnoreCase)) { continue }
        $rawBase = if ($ep.PSObject.Properties.Match("baseUrl").Count -gt 0) { [string]$ep.baseUrl } else { "" }
        $guestBase = ConvertTo-GuestMagpieBaseUrl -RawUrl $rawBase
        if (-not $guestBase) { continue }

        $models = New-Object System.Collections.Generic.List[string]
        $seen = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::Ordinal)
        if ($ep.PSObject.Properties.Match("models").Count -gt 0 -and $ep.models) {
            foreach ($m in @($ep.models)) {
                $ms = if ($null -eq $m) { "" } else { ([string]$m).Trim() }
                if ($ms -and $seen.Add($ms)) { $models.Add($ms) }
            }
        }
        $api = if ($ep.PSObject.Properties.Match("api").Count -gt 0 -and -not [string]::IsNullOrWhiteSpace([string]$ep.api)) {
            ([string]$ep.api).Trim()
        } else {
            "openai-completions"
        }
        $envVar = if ($ep.PSObject.Properties.Match("apiKeyEnvironmentVariable").Count -gt 0 -and -not [string]::IsNullOrWhiteSpace([string]$ep.apiKeyEnvironmentVariable)) {
            ([string]$ep.apiKeyEnvironmentVariable).Trim()
        } else {
            "MAGPIE_API_KEY"
        }
        $payload = [ordered]@{
            version   = 1
            connected = $true
            endpoint  = [ordered]@{
                providerName              = "Magpie"
                baseUrl                   = $guestBase
                apiKeyEnvironmentVariable = $envVar
                models                    = @($models)
                api                       = $api
            }
        }
        if ($doc.PSObject.Properties.Match("thinkingLevel").Count -gt 0 -and -not [string]::IsNullOrWhiteSpace([string]$doc.thinkingLevel)) {
            $payload.thinkingLevel = ([string]$doc.thinkingLevel).Trim()
        }
        return [pscustomobject]@{
            Enabled     = $true
            Source      = $cand.Path
            Connected   = $true
            BaseUrl     = $guestBase
            PayloadJson = ($payload | ConvertTo-Json -Depth 6 -Compress)
        }
    }
    return [pscustomobject]@{ Enabled = $false; Source = ""; Connected = $false; BaseUrl = ""; PayloadJson = $null }
}

function Resolve-HostFuiLinuxSync {
    param(
        [bool]$SkipSync,
        [string]$RootOverride,
        [bool]$RootOverrideBound
    )
    if ($SkipSync) {
        return [pscustomobject]@{ Enabled = $false; Root = ""; Source = ""; VersionId = ""; VersionDir = ""; RuntimeArchive = ""; RuntimeVersion = ""; Reason = "disabled" }
    }
    $candRoot = ""
    if ($RootOverrideBound) {
        $candRoot = $RootOverride
    } elseif ([Environment]::GetEnvironmentVariables().Contains("CHRIX_FUI_LINUX_ROOT")) {
        $candRoot = [string]$env:CHRIX_FUI_LINUX_ROOT
    } else {
        $candRoot = "C:\CustomPrograms\FuFuCode\fui-linux"
    }
    if ([string]::IsNullOrWhiteSpace($candRoot)) {
        return [pscustomobject]@{ Enabled = $false; Root = ""; Source = ""; VersionId = ""; VersionDir = ""; RuntimeArchive = ""; RuntimeVersion = ""; Reason = "unconfigured" }
    }
    $candRoot = $candRoot.Trim()
    $ptrPath = Join-Path $candRoot "current.txt"
    if (-not (Test-Path -LiteralPath $ptrPath -PathType Leaf)) {
        return [pscustomobject]@{ Enabled = $false; Root = $candRoot; Source = ""; VersionId = ""; VersionDir = ""; RuntimeArchive = ""; RuntimeVersion = ""; Reason = "no-current-pointer" }
    }
    $verId = ([System.IO.File]::ReadAllText($ptrPath)).Trim()
    if ([string]::IsNullOrWhiteSpace($verId) -or $verId -notmatch '^[A-Za-z0-9._-]+$') {
        return [pscustomobject]@{ Enabled = $false; Root = $candRoot; Source = $ptrPath; VersionId = ""; VersionDir = ""; RuntimeArchive = ""; RuntimeVersion = ""; Reason = "invalid-version-id" }
    }
    $verDir = Join-Path (Join-Path $candRoot "versions") $verId
    foreach ($req in @("fui", "fui.dll", "FumoHost", "FumoHost.dll")) {
        if (-not (Test-Path -LiteralPath (Join-Path $verDir $req) -PathType Leaf)) {
            return [pscustomobject]@{ Enabled = $false; Root = $candRoot; Source = $ptrPath; VersionId = ""; VersionDir = ""; RuntimeArchive = ""; RuntimeVersion = ""; Reason = "incomplete-version-dir" }
        }
    }
    $rtArchive = ""
    $rtVersion = ""
    $candRtArchive = Join-Path $candRoot "runtime\dotnet-runtime-linux-x64.tar.gz"
    $candRtVerPath = Join-Path $candRoot "runtime\version.txt"
    if ((Test-Path -LiteralPath $candRtArchive -PathType Leaf) -and (Test-Path -LiteralPath $candRtVerPath -PathType Leaf)) {
        $rv = ([System.IO.File]::ReadAllText($candRtVerPath)).Trim()
        if ($rv -and $rv -match '^[A-Za-z0-9._-]+$') {
            $rtArchive = $candRtArchive
            $rtVersion = $rv
        }
    }
    return [pscustomobject]@{
        Enabled        = $true
        Root           = $candRoot
        Source         = $ptrPath
        VersionId      = $verId
        VersionDir     = $verDir
        RuntimeArchive = $rtArchive
        RuntimeVersion = $rtVersion
        Reason         = "ready"
    }
}

function Get-HostConfiguredProxy {
    foreach ($name in @("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy")) {
        $v = [Environment]::GetEnvironmentVariable($name)
        if (-not [string]::IsNullOrWhiteSpace($v)) {
            return $v.Trim()
        }
    }
    try {
        $reg = Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction SilentlyContinue
        if ($reg -and [int]$reg.ProxyEnable -eq 1 -and -not [string]::IsNullOrWhiteSpace($reg.ProxyServer)) {
            $ps = $reg.ProxyServer.Trim()
            if ($ps -match '=') {
                $map = @{}
                foreach ($seg in $ps.Split(';', [System.StringSplitOptions]::RemoveEmptyEntries)) {
                    $kv = $seg.Split('=', 2)
                    if ($kv.Length -eq 2) { $map[$kv[0].Trim().ToLowerInvariant()] = $kv[1].Trim() }
                }
                if ($map.ContainsKey("https")) { return $map["https"] }
                if ($map.ContainsKey("http")) { return $map["http"] }
                if ($map.ContainsKey("socks")) { return "socks5h://$($map['socks'])" }
            } else {
                return $ps
            }
        }
        if ($reg) {
            if (-not [string]::IsNullOrWhiteSpace($reg.AutoConfigURL) -or [int]$reg.AutoDetect -eq 1) {
                throw "Host proxy uses PAC/WPAD (AutoConfigURL/AutoDetect); -UseHostProxy refuses silent direct fallback. Pass an explicit -Proxy URL or resolve via tools/chrix-host-proxy.py."
            }
        }
    } catch {
        if ($_.Exception.Message -like "*refuses silent direct fallback*") { throw }
    }
    return ""
}

function Resolve-ProxyConfiguration {
    param([string]$ExplicitProxy, [bool]$FromHostProxy, [string]$ExplicitNoProxy, [bool]$IsOffline)
    if ($IsOffline -and ($ExplicitProxy -or $FromHostProxy)) {
        throw "Cannot combine -Offline with -Proxy or -UseHostProxy."
    }
    $rawProxy = ""
    $source = "none"
    if ($ExplicitProxy) {
        $rawProxy = $ExplicitProxy
        $source = "explicit"
    } elseif ($FromHostProxy) {
        $rawProxy = Get-HostConfiguredProxy
        if ($rawProxy) { $source = "host" }
    }
    $guestProxy = if ($rawProxy) { ConvertTo-GuestProxyUrl -RawUrl $rawProxy } else { "" }

    $noProxyItems = New-Object System.Collections.Generic.List[string]
    $seenNoProxy = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
    $addNoProxy = {
        param([string]$csv)
        if ([string]::IsNullOrWhiteSpace($csv)) { return }
        foreach ($tok in $csv.Split(',', [System.StringSplitOptions]::RemoveEmptyEntries)) {
            $t = $tok.Trim()
            if ($t -and $seenNoProxy.Add($t)) { $noProxyItems.Add($t) }
        }
    }
    if ($guestProxy -or $ExplicitNoProxy) {
        & $addNoProxy "localhost,127.0.0.1,host.chrix.internal"
        if ($FromHostProxy) {
            & $addNoProxy ([Environment]::GetEnvironmentVariable("NO_PROXY"))
            & $addNoProxy ([Environment]::GetEnvironmentVariable("no_proxy"))
        }
        & $addNoProxy $ExplicitNoProxy
    }
    return [pscustomobject]@{
        Source     = $source
        GuestProxy = $guestProxy
        NoProxy    = ($noProxyItems -join ",")
    }
}

function Parse-ExplicitEnvPairs {
    param([string[]]$Pairs)
    $out = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
    foreach ($rawEntry in $Pairs) {
        if ($null -eq $rawEntry) { continue }
        foreach ($entry in [regex]::Split($rawEntry, ';;(?=[A-Za-z_][A-Za-z0-9_]*=)')) {
            if ($entry.Length -eq 0) { continue }
            $idx = $entry.IndexOf('=')
            if ($idx -lt 1) {
                throw "Invalid -Env entry '$entry'. Expected KEY=VALUE."
            }
            $k = $entry.Substring(0, $idx)
            $v = $entry.Substring($idx + 1)
            if (-not (Test-ValidEnvVarName -Name $k)) {
                throw "Invalid environment variable name '$k' in -Env."
            }
            if ($v.IndexOf([char]0) -ge 0) {
                throw "Environment value for '$k' cannot contain NUL bytes."
            }
            $out[$k] = $v
        }
    }
    return $out
}

function Validate-PassEnvNames {
    param([string[]]$Names)
    $clean = @()
    foreach ($n in $Names) {
        if ([string]::IsNullOrWhiteSpace($n)) { continue }
        foreach ($tok in $n.Split(',', [System.StringSplitOptions]::RemoveEmptyEntries)) {
            $t = $tok.Trim()
            if (-not $t) { continue }
            if (-not (Test-ValidEnvVarName -Name $t)) {
                throw "Invalid environment variable name '$t' in -PassEnv."
            }
            $clean += $t
        }
    }
    return @($clean | Select-Object -Unique)
}

function Resolve-ChrixRuntime {
    param([string]$Explicit)
    $explicitCandidates = @()
    if ($Explicit) { $explicitCandidates += $Explicit }
    if ($env:CHRIX_RUNTIME) {
        $rtParent = Split-Path -Parent $env:CHRIX_RUNTIME
        if ((Split-Path -Leaf $env:CHRIX_RUNTIME) -eq "worker" -and $rtParent) { $explicitCandidates += $rtParent }
        $explicitCandidates += $env:CHRIX_RUNTIME
    }
    $autoCandidates = @(
        (Join-Path $RepoRoot ".work\product-v1\merge-v326\rc14p"),
        (Join-Path $RepoRoot ".work\core-m1\final-package"),
        (Join-Path $RepoRoot ".work\p32-rt"),
        (Join-Path $RepoRoot ".work\w13-aot\bundle-v7"),
        (Join-Path $env:LOCALAPPDATA "Chrix\runtime")
    )
    # Explicit overrides accept any runtime with chrix.exe + worker; auto-discovery prefers
    # complete amd64-bootable runtimes (including x64\chrix-kernel.dll + assets\amd64\manifest.json)
    # so an incomplete staged deploy (e.g. missing kernel/assets) never shadows a bootable build.
    foreach ($c in $explicitCandidates | Select-Object -Unique) {
        if (-not $c) { continue }
        $exe = Join-Path $c "chrix.exe"
        $wrk = Join-Path $c "worker\Chrix.Worker.exe"
        if ((Test-Path -LiteralPath $exe) -and (Test-Path -LiteralPath $wrk)) {
            return (Resolve-Path -LiteralPath $c).Path
        }
    }
    foreach ($c in $autoCandidates | Select-Object -Unique) {
        if (-not $c) { continue }
        $exe = Join-Path $c "chrix.exe"
        $wrk = Join-Path $c "worker\Chrix.Worker.exe"
        $krn = Join-Path $c "x64\chrix-kernel.dll"
        $ast = Join-Path $c "assets\amd64\manifest.json"
        if ((Test-Path -LiteralPath $exe) -and (Test-Path -LiteralPath $wrk) -and (Test-Path -LiteralPath $krn) -and (Test-Path -LiteralPath $ast)) {
            return (Resolve-Path -LiteralPath $c).Path
        }
    }
    foreach ($c in $autoCandidates | Select-Object -Unique) {
        if (-not $c) { continue }
        $exe = Join-Path $c "chrix.exe"
        $wrk = Join-Path $c "worker\Chrix.Worker.exe"
        $krn = Join-Path $c "x64\chrix-kernel.dll"
        if ((Test-Path -LiteralPath $exe) -and (Test-Path -LiteralPath $wrk) -and (Test-Path -LiteralPath $krn)) {
            return (Resolve-Path -LiteralPath $c).Path
        }
    }
    throw "Bootable Chrix amd64 runtime not found (need chrix.exe, worker\Chrix.Worker.exe, and x64\chrix-kernel.dll). Build first with: .\tools\chrix-build.ps1 -WithNetwork -Out .work\p32-rt"
}

function Resolve-ChrixAssets {
    param([string]$Explicit, [string]$RtRoot)
    $candidates = @()
    if ($Explicit) { $candidates += $Explicit }
    if ($env:CHRIX_ASSETS) { $candidates += $env:CHRIX_ASSETS }
    $candidates += @(
        (Join-Path $RtRoot "assets\amd64\manifest.json"),
        (Join-Path $RepoRoot ".work\product-v1\merge-v326\rc14p\assets\amd64\manifest.json"),
        (Join-Path $RepoRoot ".work\core-m1\final-package\assets\amd64\manifest.json"),
        (Join-Path $RepoRoot ".work\f12-assets\manifest.json"),
        (Join-Path $RepoRoot ".work\f01-assets\manifest.json"),
        (Join-Path $RepoRoot ".work\w13-aot\amd64-assets-git\manifest.json"),
        (Join-Path $RepoRoot ".work\w13-aot\bundle-v7\assets\amd64\manifest.json"),
        (Join-Path $RepoRoot "assets\amd64\manifest.json")
    )
    foreach ($c in $candidates | Select-Object -Unique) {
        if ($c -and (Test-Path -LiteralPath $c)) {
            return (Resolve-Path -LiteralPath $c).Path
        }
    }
    throw "Chrix amd64 assets manifest.json not found. Set CHRIX_ASSETS or run tools/chrix-ubuntu-amd64.py."
}

function Find-TerminalSettings {
    param([string]$Explicit)
    if ($Explicit) {
        if (-not (Test-Path -LiteralPath $Explicit)) { throw "Terminal settings file not found: $Explicit" }
        return (Resolve-Path -LiteralPath $Explicit).Path
    }
    $pkgSettings = Get-ChildItem -Path (Join-Path $env:LOCALAPPDATA "Packages") -Filter "Microsoft.WindowsTerminal*" -Directory -ErrorAction SilentlyContinue |
        ForEach-Object { Join-Path $_.FullName "LocalState\settings.json" } |
        Where-Object { Test-Path -LiteralPath $_ } |
        Select-Object -First 1
    if ($pkgSettings) { return $pkgSettings }
    $unpackaged = Join-Path $env:LOCALAPPDATA "Microsoft\Windows Terminal\settings.json"
    if (Test-Path -LiteralPath $unpackaged) { return $unpackaged }
    throw "Windows Terminal settings.json not found under $env:LOCALAPPDATA."
}

function Set-JsonProperty {
    param([psobject]$Obj, [string]$Name, $Value)
    if ($Obj.PSObject.Properties.Match($Name).Count -gt 0) {
        $Obj.$Name = $Value
    } else {
        $Obj | Add-Member -NotePropertyName $Name -NotePropertyValue $Value
    }
}

# Validate all controlled F0.4 / F2.2 arguments upfront (applies to -InstallProfile, -PrintPlan, and live launch).
$shareSpec = Resolve-ControlledShare -RwPath $ShareRw -RoPath $ShareRo
$forwardSpec = Resolve-ControlledForwards -Specs $Forward -AllowNonLoopback ([bool]$AllowNonLoopbackForward) -IsOffline ([bool]$Offline)
$detachKeyResolved = Resolve-DetachKeySpec -Spec $DetachKey
$explicitEnvMap = Parse-ExplicitEnvPairs -Pairs $Env
$passEnvList = Validate-PassEnvNames -Names $PassEnv
$proxySpec = Resolve-ProxyConfiguration -ExplicitProxy $Proxy -FromHostProxy ([bool]$UseHostProxy) -ExplicitNoProxy $NoProxy -IsOffline ([bool]$Offline)
$computeSpec = Resolve-ComputeBridgeSpecs -Specs $ComputeBridge -MaxConcurrency $ComputeMaxConcurrency -MaxRps $ComputeMaxRps -MaxReqBytes $ComputeMaxReqBytes -MaxRespBytes $ComputeMaxRespBytes -TimeoutSec $ComputeTimeoutSec -NoShm ([bool]$ComputeNoShm)

$egressAllowList = @($EgressAllow | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() })
$egressSecretList = @($EgressSecret | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() })
$egressPolicyFull = ""
if ($EgressPolicy) {
    if (-not (Test-Path -LiteralPath $EgressPolicy -PathType Leaf)) {
        throw "Egress policy file not found: $EgressPolicy"
    }
    $egressPolicyFull = (Resolve-Path -LiteralPath $EgressPolicy).Path
}
$egressUpstreamCaFull = ""
if ($EgressUpstreamCa) {
    if (-not (Test-Path -LiteralPath $EgressUpstreamCa -PathType Leaf)) {
        throw "Egress upstream CA file not found: $EgressUpstreamCa"
    }
    $egressUpstreamCaFull = (Resolve-Path -LiteralPath $EgressUpstreamCa).Path
}
foreach ($secSpec in $egressSecretList) {
    if ($secSpec -notmatch '^[A-Za-z0-9._-]+=(vault|env):') {
        throw "Invalid -EgressSecret '$secSpec': secret source must use 'vault:NAME' or 'env:VAR' (plaintext secrets are disallowed)."
    }
}
$egressRequested = [bool]($egressPolicyFull -or $EgressMode -or ($egressAllowList.Count -gt 0) -or ($egressSecretList.Count -gt 0) -or $egressUpstreamCaFull -or $EgressBlockDirect)
if ($Offline -and $egressRequested) {
    throw "Cannot combine -Offline with -Egress* options."
}
if (($Proxy -or $UseHostProxy) -and $egressRequested) {
    throw "Cannot combine -Proxy/-UseHostProxy with -Egress* options; use -Egress* for the host Secret-Injecting Egress Proxy."
}

if ($Workdir) {
    if (-not $Workdir.StartsWith("/") -or $Workdir -match '[\r\n\x00]') {
        throw "Invalid -Workdir '$Workdir'. Must be an absolute Linux path starting with '/'."
    }
}
if ($Command -and $Command.IndexOf([char]0) -ge 0) {
    throw "Invalid -Command: cannot contain NUL bytes."
}

if ($InstallProfile) {
    foreach ($k in $explicitEnvMap.Keys) {
        if ($k -match '(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)') {
            throw "Refusing to persist secret-looking -Env '$k' into Windows Terminal settings.json. Pass -PassEnv $k instead so the value is read from your host environment at launch time."
        }
    }

    $cfgPath = Find-TerminalSettings -Explicit $SettingsPath
    $raw = Get-Content -LiteralPath $cfgPath -Raw -Encoding UTF8
    $json = $raw | ConvertFrom-Json -Depth 32
    if (-not $json.profiles) {
        $json | Add-Member -NotePropertyName "profiles" -NotePropertyValue ([pscustomobject]@{ list = @() }) -Force
    }
    if (-not $json.profiles.list) {
        $json.profiles | Add-Member -NotePropertyName "list" -NotePropertyValue @() -Force
    }

    $pwshExe = (Get-Command pwsh -ErrorAction SilentlyContinue).Source
    if (-not $pwshExe) { $pwshExe = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" }
    $scriptFull = (Resolve-Path -LiteralPath $PSCommandPath).Path

    $cmdParts = @(
        "`"$pwshExe`"", "-NoLogo", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$scriptFull`""
    )
    if ($EnvName -ne "chrix") { $cmdParts += @("-EnvName", $EnvName) }
    if ($Runtime) { $cmdParts += @("-Runtime", (ConvertTo-Win32ArgQuoted $Runtime)) }
    if ($Assets) { $cmdParts += @("-Assets", (ConvertTo-Win32ArgQuoted $Assets)) }
    if ($Mode -ne "jit") { $cmdParts += @("-Mode", $Mode) }
    if ($PSBoundParameters.ContainsKey("Cpus") -or $Cpus -ne 4) { $cmdParts += @("-Cpus", "$Cpus") }
    if ($PSBoundParameters.ContainsKey("Ram") -or $Ram -ne 1024) { $cmdParts += @("-Ram", "$Ram") }
    if ($DiskCache -ne "durable") { $cmdParts += @("-DiskCache", $DiskCache) }
    if ($DiskSize) { $cmdParts += @("-DiskSize", $DiskSize) }
    if ($detachKeyResolved -ne "none") { $cmdParts += @("-DetachKey", $detachKeyResolved) }
    if ($shareSpec.Path) {
        $shareFlag = if ($shareSpec.Write) { "-ShareRw" } else { "-ShareRo" }
        $cmdParts += @($shareFlag, (ConvertTo-Win32ArgQuoted $shareSpec.Path))
    }
    if ($forwardSpec.Specs.Count -gt 0) {
        $cmdParts += @("-Forward", (ConvertTo-Win32ArgQuoted ($forwardSpec.Specs -join ",")))
    }
    if ($AllowNonLoopbackForward) { $cmdParts += "-AllowNonLoopbackForward" }
    if ($passEnvList.Count -gt 0) {
        $cmdParts += @("-PassEnv", (ConvertTo-Win32ArgQuoted ($passEnvList -join ",")))
    }
    if ($explicitEnvMap.Count -gt 0) {
        $envJoined = (@($explicitEnvMap.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" })) -join ";;"
        $cmdParts += @("-Env", (ConvertTo-Win32ArgQuoted $envJoined))
    }
    if ($Proxy) { $cmdParts += @("-Proxy", (ConvertTo-Win32ArgQuoted $Proxy)) }
    if ($UseHostProxy) { $cmdParts += "-UseHostProxy" }
    if ($NoProxy) { $cmdParts += @("-NoProxy", (ConvertTo-Win32ArgQuoted $NoProxy)) }
    if ($egressPolicyFull) { $cmdParts += @("-EgressPolicy", (ConvertTo-Win32ArgQuoted $egressPolicyFull)) }
    if ($EgressMode) { $cmdParts += @("-EgressMode", $EgressMode) }
    foreach ($ea in $egressAllowList) { $cmdParts += @("-EgressAllow", (ConvertTo-Win32ArgQuoted $ea)) }
    foreach ($es in $egressSecretList) { $cmdParts += @("-EgressSecret", (ConvertTo-Win32ArgQuoted $es)) }
    if ($egressUpstreamCaFull) { $cmdParts += @("-EgressUpstreamCa", (ConvertTo-Win32ArgQuoted $egressUpstreamCaFull)) }
    if ($EgressBlockDirect) { $cmdParts += "-EgressBlockDirect" }
    foreach ($cb in $computeSpec.RawSpecs) { $cmdParts += @("-ComputeBridge", (ConvertTo-Win32ArgQuoted $cb)) }
    if ($ComputeMaxConcurrency -gt 0) { $cmdParts += @("-ComputeMaxConcurrency", "$ComputeMaxConcurrency") }
    if ($ComputeMaxRps -gt 0) { $cmdParts += @("-ComputeMaxRps", "$ComputeMaxRps") }
    if ($ComputeMaxReqBytes -gt 0) { $cmdParts += @("-ComputeMaxReqBytes", "$ComputeMaxReqBytes") }
    if ($ComputeMaxRespBytes -gt 0) { $cmdParts += @("-ComputeMaxRespBytes", "$ComputeMaxRespBytes") }
    if ($ComputeTimeoutSec -gt 0) { $cmdParts += @("-ComputeTimeoutSec", "$ComputeTimeoutSec") }
    if ($ComputeNoShm) { $cmdParts += "-ComputeNoShm" }
    if ($Workdir) { $cmdParts += @("-Workdir", (ConvertTo-Win32ArgQuoted $Workdir)) }
    if ($Command) { $cmdParts += @("-Command", (ConvertTo-Win32ArgQuoted $Command)) }
    if ($StayInShell) { $cmdParts += "-StayInShell" }
    if ($Offline) { $cmdParts += "-Offline" }
    if ($Systemd) { $cmdParts += "-Systemd" }
    if ($KeepAlive) { $cmdParts += "-KeepAlive" }
    if ($NoMagpieSync) { $cmdParts += "-NoMagpieSync" }
    if ($NoFuiSync) { $cmdParts += "-NoFuiSync" }
    if ($PSBoundParameters.ContainsKey("FuiLinuxRoot") -and $FuiLinuxRoot) { $cmdParts += @("-FuiLinuxRoot", (ConvertTo-Win32ArgQuoted $FuiLinuxRoot)) }
    if ($AdminOptIn) { $cmdParts += "-AdminOptIn" }
    $cmdLine = $cmdParts -join " "

    $iconCandidates = @()
    if ($Icon) { $iconCandidates += $Icon }
    $iconCandidates += @(
        (Join-Path $PSScriptRoot "chrix-icon.png"),
        (Join-Path $RepoRoot "tools\chrix-icon.png"),
        (Join-Path $PSScriptRoot "chrix-icon.ico")
    )
    $iconResolved = $null
    foreach ($cand in $iconCandidates) {
        if (-not $cand) { continue }
        $fullCand = if ([System.IO.Path]::IsPathRooted($cand)) { $cand } else { Join-Path $RepoRoot $cand }
        if (Test-Path -LiteralPath $fullCand -PathType Leaf) {
            $iconResolved = (Resolve-Path -LiteralPath $fullCand).Path
            break
        }
    }

    $list = @($json.profiles.list)
    $matchIndex = -1
    for ($i = 0; $i -lt $list.Count; $i++) {
        if ($list[$i].guid -eq $ProfileGuid) {
            $matchIndex = $i
            break
        }
    }
    if ($matchIndex -lt 0 -and $ProfileGuid -eq $DefaultProfileGuid) {
        for ($i = 0; $i -lt $list.Count; $i++) {
            if ($list[$i].name -eq $ProfileName) {
                $matchIndex = $i
                break
            }
        }
    }

    $updated = ($matchIndex -ge 0)
    $startDir = if ($shareSpec.Path) { $shareSpec.Path } else { $RepoRoot }

    if ($updated) {
        # Merge in place to preserve existing user customizations (tabColor, opacity, bellStyle, etc.).
        $existing = $list[$matchIndex]
        Set-JsonProperty -Obj $existing -Name "guid" -Value $ProfileGuid
        Set-JsonProperty -Obj $existing -Name "name" -Value $ProfileName
        Set-JsonProperty -Obj $existing -Name "commandline" -Value $cmdLine
        if ($shareSpec.Path -or -not ($existing.PSObject.Properties.Match("startingDirectory").Count -gt 0)) {
            Set-JsonProperty -Obj $existing -Name "startingDirectory" -Value $startDir
        }
        Set-JsonProperty -Obj $existing -Name "hidden" -Value $false
        if ($iconResolved -and ($PSBoundParameters.ContainsKey("Icon") -or -not ($existing.PSObject.Properties.Match("icon").Count -gt 0))) {
            Set-JsonProperty -Obj $existing -Name "icon" -Value $iconResolved
        }
        if (-not ($existing.PSObject.Properties.Match("cursorShape").Count -gt 0)) {
            Set-JsonProperty -Obj $existing -Name "cursorShape" -Value "bar"
        }
        if ($PSBoundParameters.ContainsKey("FontFace") -or $PSBoundParameters.ContainsKey("FontSize") -or -not ($existing.PSObject.Properties.Match("font").Count -gt 0)) {
            $fontObj = if ($existing.PSObject.Properties.Match("font").Count -gt 0 -and $existing.font) { $existing.font } else { [pscustomobject]@{} }
            if ($PSBoundParameters.ContainsKey("FontFace") -or -not ($fontObj.PSObject.Properties.Match("face").Count -gt 0)) {
                Set-JsonProperty -Obj $fontObj -Name "face" -Value $FontFace
            }
            if ($PSBoundParameters.ContainsKey("FontSize") -or -not ($fontObj.PSObject.Properties.Match("size").Count -gt 0)) {
                Set-JsonProperty -Obj $fontObj -Name "size" -Value $FontSize
            }
            Set-JsonProperty -Obj $existing -Name "font" -Value $fontObj
        }
        $list[$matchIndex] = $existing
    } else {
        $newEntry = [ordered]@{
            guid              = $ProfileGuid
            name              = $ProfileName
            commandline       = $cmdLine
            startingDirectory = $startDir
            hidden            = $false
            cursorShape       = "bar"
            font              = [ordered]@{
                face = $FontFace
                size = $FontSize
            }
        }
        if ($iconResolved) {
            $newEntry.icon = $iconResolved
        }
        $list += [pscustomobject]$newEntry
    }
    $json.profiles.list = $list

    Copy-Item -LiteralPath $cfgPath -Destination "$cfgPath.bak" -Force
    $outJson = $json | ConvertTo-Json -Depth 32
    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    [System.IO.File]::WriteAllText($cfgPath, $outJson + [Environment]::NewLine, $utf8NoBom)

    [pscustomobject]@{
        installed = $true
        updated   = $updated
        settings  = $cfgPath
        backup    = "$cfgPath.bak"
        profile   = $ProfileName
        guid      = $ProfileGuid
        icon      = $iconResolved
        command   = $cmdLine
    } | ConvertTo-Json -Depth 4
    exit 0
}

$rtRoot = Resolve-ChrixRuntime -Explicit $Runtime
$chrixExe = Join-Path $rtRoot "chrix.exe"
$env:CHRIX_RUNTIME = Join-Path $rtRoot "worker"
$env:CHRIX_ASSETS = Resolve-ChrixAssets -Explicit $Assets -RtRoot $rtRoot

$chrixHelpText = (& $chrixExe --help 2>&1 | Out-String)
$usesChrixDaemon = ($chrixHelpText -match '\bchrix daemon\b')

$hostInfo = (& $chrixExe host-info | ConvertFrom-Json)
if ($LASTEXITCODE -ne 0) { throw "chrix host-info failed (exit $LASTEXITCODE)" }
$useAdminOptIn = [bool]($AdminOptIn -or (-not $usesChrixDaemon -and $hostInfo.IsElevated))

if ($forwardSpec.HasPrivilegedPorts -and (-not $hostInfo.IsElevated -or -not $useAdminOptIn)) {
    throw "Forwarding privileged host ports (<1024) requires an elevated Windows Terminal session with --admin-opt-in."
}

$envsRaw = & $chrixExe list
if ($LASTEXITCODE -ne 0) { throw "chrix list failed (exit $LASTEXITCODE)" }
$envs = @($envsRaw | ConvertFrom-Json)
$target = $envs | Where-Object { $_.Name -eq $EnvName } | Select-Object -First 1

$savedMeta = $null
$envJsonPath = Join-Path $hostInfo.HomePath "$EnvName\environment.json"
if ($target -and (Test-Path -LiteralPath $envJsonPath -PathType Leaf)) {
    try {
        $savedMeta = Get-Content -LiteralPath $envJsonPath -Raw -Encoding UTF8 | ConvertFrom-Json
    } catch { $savedMeta = $null }
}

$shareBound = $PSBoundParameters.ContainsKey("ShareRw") -or $PSBoundParameters.ContainsKey("ShareRo")
$forwardBound = $PSBoundParameters.ContainsKey("Forward")
$offlineBound = $PSBoundParameters.ContainsKey("Offline")

$effectiveShare = if ($shareBound) { $shareSpec.Path } elseif ($savedMeta) { $savedMeta.Share } else { $null }
$effectiveShareWrite = if ($shareBound) { $shareSpec.Write } elseif ($savedMeta) { [bool]$savedMeta.ShareWrite } else { $false }
$effectiveOffline = if ($offlineBound) { [bool]$Offline } elseif ($savedMeta) { -not [bool]$savedMeta.Network } else { [bool]$Offline }
$effectiveForwards = if ($forwardBound) {
    @($forwardSpec.Specs)
} elseif ($effectiveOffline) {
    @()
} elseif ($savedMeta -and $savedMeta.Forwards) {
    @($savedMeta.Forwards)
} else {
    @()
}

if ($effectiveOffline -and ($Proxy -or $UseHostProxy)) {
    throw "Environment '$EnvName' is offline; cannot configure -Proxy/-UseHostProxy."
}
$savedEgressPolicy = if ($savedMeta -and $savedMeta.PSObject.Properties.Match("EgressPolicy").Count -gt 0 -and $savedMeta.EgressPolicy) { [string]$savedMeta.EgressPolicy } else { "" }
$effectiveEgressPolicy = if ($egressPolicyFull) { $egressPolicyFull } else { $savedEgressPolicy }
$egressEnabled = [bool]($egressRequested -or $effectiveEgressPolicy)
if ($effectiveOffline -and $egressEnabled) {
    throw "Environment '$EnvName' is offline; cannot enable egress policy."
}
if (-not $shareBound -and $effectiveShare) {
    $shareSpec = [pscustomobject]@{
        Path      = $effectiveShare
        Write     = $effectiveShareWrite
        GuestPath = (Get-GuestMountPathForHostShare -HostSharePath $effectiveShare)
    }
}

$startArgsPreview = @("start", $EnvName, $Mode, "--cpus", "$Cpus", "--ram", "$Ram", "--disk-cache", $DiskCache)
if ($Systemd) { $startArgsPreview += @("--init", "systemd") }
if ($useAdminOptIn) { $startArgsPreview += "--admin-opt-in" }
if (-not $usesChrixDaemon -and $hostInfo.HasLargePagePrivilege) { $startArgsPreview += "--large-pages" }
if (-not $usesChrixDaemon -and ($hostInfo.HasIncreaseBasePriorityPrivilege -or $hostInfo.IsElevated)) { $startArgsPreview += @("--priority", "above-normal") }
if (-not $effectiveOffline) { $startArgsPreview += "--net-fast" }
if ($AllowNonLoopbackForward) { $startArgsPreview += "--allow-non-loopback-forward" }
if ($egressPolicyFull) { $startArgsPreview += @("--egress-policy", $egressPolicyFull) }
if ($EgressMode) { $startArgsPreview += @("--egress-mode", $EgressMode) }
foreach ($ea in $egressAllowList) { $startArgsPreview += @("--egress-allow", $ea) }
foreach ($es in $egressSecretList) { $startArgsPreview += @("--egress-secret", $es) }
if ($egressUpstreamCaFull) { $startArgsPreview += @("--egress-upstream-ca", $egressUpstreamCaFull) }
if ($EgressBlockDirect) { $startArgsPreview += "--egress-block-direct" }
foreach ($cb in $computeSpec.RawSpecs) { $startArgsPreview += @("--compute-bridge", $cb) }
if ($ComputeMaxConcurrency -gt 0) { $startArgsPreview += @("--compute-max-concurrency", "$ComputeMaxConcurrency") }
if ($ComputeMaxRps -gt 0) { $startArgsPreview += @("--compute-max-rps", "$ComputeMaxRps") }
if ($ComputeMaxReqBytes -gt 0) { $startArgsPreview += @("--compute-max-req-bytes", "$ComputeMaxReqBytes") }
if ($ComputeMaxRespBytes -gt 0) { $startArgsPreview += @("--compute-max-resp-bytes", "$ComputeMaxRespBytes") }
if ($ComputeTimeoutSec -gt 0) { $startArgsPreview += @("--compute-timeout", "$ComputeTimeoutSec") }
if ($ComputeNoShm) { $startArgsPreview += "--compute-no-shm" }

$shellArgs = @("shell", $EnvName)
if ($detachKeyResolved -ne "none") {
    $shellArgs += @("--detach-key", $detachKeyResolved)
}

$effectiveWorkdir = if ($Workdir) {
    $Workdir
} elseif ($shareBound -and $shareSpec.GuestPath) {
    $shareSpec.GuestPath
} else {
    ""
}

# Build the session environment map (explicit allowlist + proxy + non-secret terminal/workspace metadata).
# Linux env var names are case-sensitive (e.g. HTTP_PROXY and http_proxy are distinct).
$sessionEnv = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
$sessionEnv["CHRIX_GUEST"] = "1"
if (-not [string]::IsNullOrWhiteSpace($env:WT_SESSION)) {
    $sessionEnv["WT_SESSION"] = $env:WT_SESSION
    $sessionEnv["TERM_PROGRAM"] = if (-not [string]::IsNullOrWhiteSpace($env:TERM_PROGRAM)) { $env:TERM_PROGRAM } else { "Windows_Terminal" }
}
if ($shareSpec.GuestPath) {
    $sessionEnv["CHRIX_WORKSPACE"] = $shareSpec.GuestPath
    $sessionEnv["CHRIX_SHARE_MODE"] = if ($effectiveShareWrite) { "rw" } else { "ro" }
}
if ($proxySpec.GuestProxy) {
    $sessionEnv["HTTP_PROXY"] = $proxySpec.GuestProxy
    $sessionEnv["HTTPS_PROXY"] = $proxySpec.GuestProxy
    $sessionEnv["http_proxy"] = $proxySpec.GuestProxy
    $sessionEnv["https_proxy"] = $proxySpec.GuestProxy
    $sessionEnv["ALL_PROXY"] = $proxySpec.GuestProxy
    $sessionEnv["all_proxy"] = $proxySpec.GuestProxy
}
if ($proxySpec.NoProxy) {
    $sessionEnv["NO_PROXY"] = $proxySpec.NoProxy
    $sessionEnv["no_proxy"] = $proxySpec.NoProxy
}
if ($computeSpec.Enabled) {
    $httpEp = $computeSpec.Endpoints | Where-Object { $_.scheme -eq "http" } | Select-Object -First 1
    $firstEp = $computeSpec.Endpoints | Select-Object -First 1
    if ($httpEp) { $sessionEnv["CHRIX_LOCAL_LLM_BASE_URL"] = $httpEp.guestBaseUrl }
    if ($firstEp) { $sessionEnv["CHRIX_COMPUTE_SOCKET"] = $firstEp.guestSocket }
    $sessionEnv["CHRIX_COMPUTE_ENDPOINTS"] = (@($computeSpec.Endpoints | ForEach-Object { $_.name }) -join ",")
    foreach ($cep in $computeSpec.Endpoints) {
        $tag = ($cep.name -replace '[^A-Za-z0-9]', '_').ToUpperInvariant()
        if ($cep.scheme -eq "http") { $sessionEnv["CHRIX_COMPUTE_${tag}_URL"] = $cep.guestBaseUrl }
        $sessionEnv["CHRIX_COMPUTE_${tag}_SOCKET"] = $cep.guestSocket
    }
}
foreach ($name in $passEnvList) {
    $val = [Environment]::GetEnvironmentVariable($name)
    if (-not [string]::IsNullOrEmpty($val)) {
        $sessionEnv[$name] = $val
    }
}
foreach ($kv in $explicitEnvMap.GetEnumerator()) {
    $sessionEnv[$kv.Key] = $kv.Value
}

$magpieSync = Resolve-HostMagpieSync -IsOffline $effectiveOffline -SkipSync ([bool]$NoMagpieSync -or $sessionEnv.Contains("FUFUCODE_DATA_ROOT"))
$fuiSync = Resolve-HostFuiLinuxSync -SkipSync ([bool]$NoFuiSync) -RootOverride $FuiLinuxRoot -RootOverrideBound ($PSBoundParameters.ContainsKey("FuiLinuxRoot"))

if ($PrintPlan) {
    [pscustomobject]@{
        envName          = $EnvName
        exists           = [bool]$target
        state            = if ($target) { $target.state } else { "absent" }
        home             = $hostInfo.HomePath
        runtime          = $rtRoot
        assets           = $env:CHRIX_ASSETS
        isElevated       = [bool]$hostInfo.IsElevated
        adminOptIn       = $useAdminOptIn
        cpus             = $Cpus
        ramMiB           = $Ram
        mode             = $Mode
        diskCache        = $DiskCache
        diskSize         = $DiskSize
        detachKey        = $detachKeyResolved
        offline          = $effectiveOffline
        share            = $effectiveShare
        shareWrite       = $effectiveShareWrite
        guestWorkspace   = $shareSpec.GuestPath
        forwards         = @($effectiveForwards)
        proxy            = (Get-RedactedUrlForDisplay -Url $proxySpec.GuestProxy)
        noProxy          = $proxySpec.NoProxy
        egress           = [pscustomobject]@{
            enabled        = $egressEnabled
            policyFile     = $effectiveEgressPolicy
            mode           = if ($EgressMode) { $EgressMode } elseif ($egressEnabled) { "default" } else { "disabled" }
            allowRules     = @($egressAllowList)
            secretSpecs    = @($egressSecretList)
            upstreamCaFile = $egressUpstreamCaFull
            blockDirect    = [bool]$EgressBlockDirect
        }
        computeBridge    = [pscustomobject]@{
            enabled        = $computeSpec.Enabled
            shmEnabled     = ($computeSpec.Enabled -and -not $ComputeNoShm)
            endpoints      = @($computeSpec.Endpoints)
            maxConcurrency = $ComputeMaxConcurrency
            maxRps         = $ComputeMaxRps
            maxReqBytes    = $ComputeMaxReqBytes
            maxRespBytes   = $ComputeMaxRespBytes
            timeoutSec     = $ComputeTimeoutSec
        }
        magpieSync       = [pscustomobject]@{
            enabled   = $magpieSync.Enabled
            connected = $magpieSync.Connected
            baseUrl   = $magpieSync.BaseUrl
            source    = $magpieSync.Source
        }
        fuiSync          = [pscustomobject]@{
            enabled    = $fuiSync.Enabled
            versionId  = $fuiSync.VersionId
            versionDir = $fuiSync.VersionDir
            source     = $fuiSync.Source
            reason     = $fuiSync.Reason
        }
        workdir          = $effectiveWorkdir
        command          = $Command
        sessionEnvKeys   = @($sessionEnv.Keys)
        startArgs        = $startArgsPreview
        shellArgs        = $shellArgs
    } | ConvertTo-Json -Depth 5
    exit 0
}

if (-not $target) {
    Write-Host "[chrix] creating amd64 Ubuntu environment '$EnvName'..." -ForegroundColor Cyan
    $cArgs = @("create", $EnvName, "trusted", "--arch", "amd64", "--cpus", "$Cpus", "--ram", "$Ram")
    if ($effectiveOffline) { $cArgs += "--offline" }
    if ($effectiveShare) {
        $cArgs += if ($effectiveShareWrite) { @("--share-rw", $effectiveShare) } else { @("--share-ro", $effectiveShare) }
    }
    foreach ($fw in $effectiveForwards) { $cArgs += @("--forward", $fw) }
    if ($DiskSize) { $cArgs += @("--disk-size", $DiskSize) }
    & $chrixExe @cArgs | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "chrix create '$EnvName' failed (exit $LASTEXITCODE)" }
    if ($DiskSize) {
        Write-Host "[chrix] expanding ext4 overlay to $DiskSize..." -ForegroundColor DarkGray
        $gArgs = @("storage", "grow", $EnvName, "--finish")
        if ($useAdminOptIn) { $gArgs += "--admin-opt-in" }
        & $chrixExe @gArgs | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "chrix storage grow '$EnvName' --finish failed (exit $LASTEXITCODE)" }
    }
    $state = "stopped"
} else {
    $state = $target.state
    $grantsChanged = $false
    if ($savedMeta) {
        $savedShare = if ($savedMeta.Share) { [System.IO.Path]::GetFullPath($savedMeta.Share) } else { $null }
        $wantShare = if ($effectiveShare) { [System.IO.Path]::GetFullPath($effectiveShare) } else { $null }
        $savedForwardsStr = (@($savedMeta.Forwards) -join ",")
        $wantForwardsStr = (@($effectiveForwards) -join ",")
        if ($savedShare -ne $wantShare -or
            ([bool]$savedMeta.ShareWrite) -ne $effectiveShareWrite -or
            (-not [bool]$savedMeta.Network) -ne $effectiveOffline -or
            $savedForwardsStr -ne $wantForwardsStr -or
            ($PSBoundParameters.ContainsKey("Cpus") -and [int]$savedMeta.DefaultCpus -ne $Cpus) -or
            ($PSBoundParameters.ContainsKey("Ram") -and [int]$savedMeta.DefaultRam -ne $Ram)) {
            $grantsChanged = $true
        }
    } elseif ($shareBound -or $forwardBound -or $offlineBound) {
        $grantsChanged = $true
    }

    if ($grantsChanged) {
        if ($state -eq "stopped") {
            $cfgArgs = @("configure", $EnvName, "trusted", "--cpus", "$Cpus", "--ram", "$Ram")
            if ($effectiveOffline) { $cfgArgs += "--offline" }
            if ($effectiveShare) {
                $cfgArgs += if ($effectiveShareWrite) { @("--share-rw", $effectiveShare) } else { @("--share-ro", $effectiveShare) }
            }
            foreach ($fw in $effectiveForwards) { $cfgArgs += @("--forward", $fw) }
            & $chrixExe @cfgArgs | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "chrix configure '$EnvName' failed (exit $LASTEXITCODE)" }
        } else {
            Write-Warning "[chrix] environment '$EnvName' is already running; share/forward/offline changes require stopping it first (`chrix stop $EnvName`)."
        }
    }
}

$weStarted = $false
$vmProc = $null
$errLog = $null

if ($state -eq "stopped") {
    $logDir = Join-Path $env:LOCALAPPDATA "Chrix\terminal-logs"
    New-Item -ItemType Directory -Path $logDir -Force | Out-Null
    Get-ChildItem -LiteralPath $logDir -Filter "vm-*.log" -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -Skip 8 |
        Remove-Item -Force -ErrorAction SilentlyContinue

    $nulIn = Join-Path $logDir "empty.in"
    if (-not (Test-Path -LiteralPath $nulIn)) {
        [System.IO.File]::WriteAllBytes($nulIn, [byte[]]@())
    }
    $tag = (Get-Date).ToString("yyyyMMdd-HHmmss") + "-" + ([Guid]::NewGuid().ToString("N").Substring(0, 6))
    $outLog = Join-Path $logDir "vm-$EnvName-$tag.out.log"
    $errLog = Join-Path $logDir "vm-$EnvName-$tag.err.log"

    $netLabel = if ($effectiveOffline) { "offline" } else { "net-fast" }
    Write-Host "[chrix] booting '$EnvName' ($Mode, ${Cpus}c, ${Ram}MiB, $netLabel, disk-cache=$DiskCache)..." -ForegroundColor DarkGray
    $vmProc = Start-Process -FilePath $chrixExe -ArgumentList $startArgsPreview `
        -RedirectStandardInput $nulIn `
        -RedirectStandardOutput $outLog `
        -RedirectStandardError $errLog `
        -WindowStyle Hidden -PassThru
    $weStarted = $true

    $ready = $false
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    while ([DateTime]::UtcNow -lt $deadline) {
        if ($vmProc.HasExited) { break }
        & $chrixExe exec $EnvName "true" --timeout 3 *> $null
        if ($LASTEXITCODE -eq 0) { $ready = $true; break }
        Start-Sleep -Milliseconds 120
    }
    if (-not $ready) {
        if (-not $vmProc.HasExited) {
            try { $vmProc.Kill($true) } catch { }
        }
        Write-Host "[chrix] VM failed to become ready (exit=$($vmProc.ExitCode)). Tail of $($errLog):" -ForegroundColor Red
        if ($errLog -and (Test-Path -LiteralPath $errLog)) {
            Get-Content -LiteralPath $errLog -Tail 25
        }
        if (-not $NoPauseOnError -and -not [Console]::IsInputRedirected) {
            Read-Host "Press Enter to close"
        }
        exit 1
    }
}

if ($proxySpec.GuestProxy) {
    Write-Host "[chrix] proxy -> $(Get-RedactedUrlForDisplay -Url $proxySpec.GuestProxy) (NO_PROXY=$($proxySpec.NoProxy))" -ForegroundColor DarkGray
} elseif ($UseHostProxy) {
    Write-Host "[chrix] -UseHostProxy: no host proxy configured; leaving guest proxy unset." -ForegroundColor DarkGray
}

$egressStatus = $null
if ($egressEnabled) {
    $egRaw = & $chrixExe egress status $EnvName 2>$null
    if ($LASTEXITCODE -eq 0 -and $egRaw) {
        $egressStatus = ($egRaw | Out-String | ConvertFrom-Json -Depth 8)
    } elseif ($weStarted) {
        throw "Host Secret-Injecting Egress Proxy failed to report status for '$EnvName'."
    }
}
if ($egressStatus -and $egressStatus.enabled -and $egressStatus.proxyUrl) {
    $epUrl = [string]$egressStatus.proxyUrl
    $sessionEnv["HTTP_PROXY"] = $epUrl
    $sessionEnv["HTTPS_PROXY"] = $epUrl
    $sessionEnv["http_proxy"] = $epUrl
    $sessionEnv["https_proxy"] = $epUrl
    $egNoProxy = if ($NoProxy) { "localhost,127.0.0.1,$NoProxy" } else { "localhost,127.0.0.1" }
    $sessionEnv["NO_PROXY"] = $egNoProxy
    $sessionEnv["no_proxy"] = $egNoProxy
    if ($egressStatus.caPem) {
        $sessionEnv["SSL_CERT_FILE"] = "/run/chrix-session/ca-bundle.pem"
        $sessionEnv["CURL_CA_BUNDLE"] = "/run/chrix-session/ca-bundle.pem"
        $sessionEnv["REQUESTS_CA_BUNDLE"] = "/run/chrix-session/ca-bundle.pem"
        $sessionEnv["NODE_EXTRA_CA_CERTS"] = "/run/chrix-session/egress-ca.pem"
    }
    if ($egressStatus.rules) {
        foreach ($r in @($egressStatus.rules)) {
            $ge = if ($r.PSObject.Properties.Match("guestEnv").Count -gt 0) { [string]$r.guestEnv } else { "" }
            $ph = if ($r.PSObject.Properties.Match("placeholder").Count -gt 0) { [string]$r.placeholder } else { "" }
            if ($ge -and $ph -and (Test-ValidEnvVarName -Name $ge)) {
                $sessionEnv[$ge] = $ph
            }
        }
    }
    Write-Host "[chrix] secret-egress-proxy -> $epUrl (mode=$($egressStatus.mode), rules=$(@($egressStatus.rules).Count), blockDirect=$($egressStatus.blockDirectEgress))" -ForegroundColor DarkGray
}

$computeStatus = $null
if ($computeSpec.Enabled) {
    $cbRaw = & $chrixExe compute status $EnvName 2>$null
    if ($LASTEXITCODE -eq 0 -and $cbRaw) {
        $computeStatus = ($cbRaw | Out-String | ConvertFrom-Json -Depth 8)
    } elseif ($weStarted) {
        throw "Host Compute Bridge failed to report status for '$EnvName'."
    }
}
if ($computeStatus -and $computeStatus.enabled -and $computeStatus.endpoints) {
    $brokerEps = @($computeStatus.endpoints)
    $httpBrokerEp = $brokerEps | Where-Object { $_.scheme -eq "http" } | Select-Object -First 1
    $firstBrokerEp = $brokerEps | Select-Object -First 1
    if ($httpBrokerEp) { $sessionEnv["CHRIX_LOCAL_LLM_BASE_URL"] = [string]$httpBrokerEp.guestBaseUrl }
    if ($firstBrokerEp) { $sessionEnv["CHRIX_COMPUTE_SOCKET"] = [string]$firstBrokerEp.guestSocket }
    $sessionEnv["CHRIX_COMPUTE_ENDPOINTS"] = (@($brokerEps | ForEach-Object { [string]$_.name }) -join ",")
    foreach ($bep in $brokerEps) {
        $bName = [string]$bep.name
        $bPort = [int]$bep.guestPort
        $bSock = [string]$bep.guestSocket
        $tag = ($bName -replace '[^A-Za-z0-9]', '_').ToUpperInvariant()
        if ([string]$bep.scheme -eq "http") { $sessionEnv["CHRIX_COMPUTE_${tag}_URL"] = [string]$bep.guestBaseUrl }
        $sessionEnv["CHRIX_COMPUTE_${tag}_SOCKET"] = $bSock
        $relayCmd = "mkdir -p /run/chrix-compute && chmod 0755 /run/chrix-compute && if [ -x /usr/local/bin/chrix-compute ]; then pidf=/run/chrix-compute/${bName}.pid; if [ ! -s `"`$pidf`" ] || ! kill -0 `$(cat `"`$pidf`" 2>/dev/null) 2>/dev/null; then rm -f /run/chrix-compute/${bName}.ready; nohup /usr/local/bin/chrix-compute relay --endpoint $(ConvertTo-PosixSingleQuoted -Value $bName) --listen 127.0.0.1:${bPort} --unix $(ConvertTo-PosixSingleQuoted -Value $bSock) --ready-file /run/chrix-compute/${bName}.ready >/run/chrix-compute/${bName}.log 2>&1 </dev/null & echo `$! > `"`$pidf`"; for _ in 1 2 3 4 5 6 7 8 9 10; do [ -f /run/chrix-compute/${bName}.ready ] && break; sleep 0.05; done; fi; fi"
        & $chrixExe exec $EnvName $relayCmd --timeout 10 *> $null
    }
    $epSummary = (@($brokerEps | ForEach-Object { "$($_.name)=$($_.guestBaseUrl) ($($_.guestSocket))" })) -join ", "
    Write-Host "[chrix] compute-bridge -> $epSummary (shm=$($computeStatus.shmEnabled))" -ForegroundColor DarkGray
}

# Stage RAM-only session bootstrap in /run/chrix-session/next.sh via existing `chrix put` + `chrix exec`.
# Never passes secret values on Windows or Linux command lines, never writes them to overlay.ext4,
# and unlinks next.sh on the very first line when bash -i sources it.
$sessionScriptId = [Guid]::NewGuid().ToString("N")
$stagedGuestPath = "/run/chrix-session/s-$sessionScriptId.sh"
$stagedSession = $false

$lines = New-Object System.Collections.Generic.List[string]
$lines.Add("rm -f /run/chrix-session/next.sh")
$lines.Add('if [ -x /opt/dotnet/dotnet ]; then')
$lines.Add('    export DOTNET_ROOT=/opt/dotnet')
$lines.Add('    export DOTNET_ROOT_X64=/opt/dotnet')
$lines.Add('    case ":$PATH:" in *":/opt/dotnet:"*) ;; *) export PATH="/opt/dotnet:$PATH" ;; esac')
$lines.Add('    if [ -z "${DOTNET_SYSTEM_GLOBALIZATION_INVARIANT:-}" ] && ! ldconfig -p 2>/dev/null | grep -q "libicuuc\.so"; then')
$lines.Add('        export DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1')
$lines.Add('    fi')
$lines.Add('fi')
$lines.Add('if [ -d "$HOME/.local/bin" ]; then')
$lines.Add('    case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) export PATH="$HOME/.local/bin:$PATH" ;; esac')
$lines.Add('fi')
foreach ($kv in $sessionEnv.GetEnumerator()) {
    $lines.Add("export $($kv.Key)=$(ConvertTo-PosixSingleQuoted -Value $kv.Value)")
}
if ($effectiveWorkdir) {
    $wdQuoted = ConvertTo-PosixSingleQuoted -Value $effectiveWorkdir
    $lines.Add("if [ -d $wdQuoted ]; then cd $wdQuoted; else printf '[chrix] warning: workdir %s not found\n' $wdQuoted >&2; fi")
}
if ($Command) {
    $cmdQuoted = ConvertTo-PosixSingleQuoted -Value $Command
    if ($StayInShell) {
        $lines.Add("eval $cmdQuoted")
    } else {
        $lines.Add("eval $cmdQuoted; __chrix_rc=`$?; exit `$__chrix_rc")
    }
}
$scriptPayload = ($lines -join "`n") + "`n"

$prepCmd = @'
if id -u mio >/dev/null 2>&1; then
  mkdir -p /run/chrix-session && chmod 0700 /run/chrix-session && chown mio:mio /run/chrix-session
  touch /home/mio/.bashrc && chown mio:mio /home/mio/.bashrc
  grep -qF '# >>> chrix-terminal-session >>>' /home/mio/.bashrc || cat <<'CHRIX_EOF' >> /home/mio/.bashrc
# >>> chrix-terminal-session >>>
if [ -f /run/chrix-session/next.sh ] && [ -O /run/chrix-session/next.sh ]; then
    . /run/chrix-session/next.sh
fi
# <<< chrix-terminal-session <<<
CHRIX_EOF
fi
'@
if (-not $effectiveOffline) {
    $prepCmd += "`n" + @'
if [ -L /etc/resolv.conf ] && [ ! -e /etc/resolv.conf ] || [ ! -s /etc/resolv.conf ] || ! grep -qE '^[[:space:]]*nameserver[[:space:]]+' /etc/resolv.conf 2>/dev/null; then
  rm -f /etc/resolv.conf
  printf '# Chrix resolver\nnameserver 192.168.127.1\n' > /etc/resolv.conf
  chmod 0644 /etc/resolv.conf
fi
if ! grep -qE '(^|[[:space:]])host\.chrix\.internal([[:space:]]|$)' /etc/hosts 2>/dev/null; then
  printf '192.168.127.254 host.chrix.internal\n' >> /etc/hosts
fi
'@
}
if ($fuiSync.Enabled) {
    $prepCmd += "`n" + @'
if [ -x /opt/fufucode-fui/current/fui ] && [ -x /opt/fufucode-fui/current/FumoHost ] && [ -f /opt/fufucode-fui/.current ]; then
  printf '__CHRIX_FUI_VER=%s\n' "$(tr -d ' \t\r\n' < /opt/fufucode-fui/.current 2>/dev/null || true)"
else
  printf '__CHRIX_FUI_VER=\n'
fi
if [ -f /opt/fufucode-fui/fui ] && grep -qF 'DOTNET_ROOT=/opt/dotnet' /opt/fufucode-fui/fui 2>/dev/null; then
  printf '__CHRIX_FUI_WRAP=ok\n'
else
  printf '__CHRIX_FUI_WRAP=stale\n'
fi
if [ -x /opt/dotnet/dotnet ] && [ -f /opt/dotnet/.version ]; then
  printf '__CHRIX_DOTNET_VER=%s\n' "$(tr -d ' \t\r\n' < /opt/dotnet/.version 2>/dev/null || true)"
else
  printf '__CHRIX_DOTNET_VER=\n'
fi
'@
}
$prepOut = & $chrixExe exec $EnvName $prepCmd --timeout 10 2>$null
if ($LASTEXITCODE -eq 0) {
    if ($fuiSync.Enabled) {
        $guestFuiVer = ""
        $guestFuiWrap = ""
        $guestDotnetVer = ""
        foreach ($line in @($prepOut)) {
            if ($line -match '^__CHRIX_FUI_VER=(.*)$') {
                $guestFuiVer = $Matches[1].Trim()
            } elseif ($line -match '^__CHRIX_FUI_WRAP=(.*)$') {
                $guestFuiWrap = $Matches[1].Trim()
            } elseif ($line -match '^__CHRIX_DOTNET_VER=(.*)$') {
                $guestDotnetVer = $Matches[1].Trim()
            }
        }
        if ($fuiSync.RuntimeArchive -and $fuiSync.RuntimeVersion -and ($guestDotnetVer -ne $fuiSync.RuntimeVersion)) {
            Write-Host "[chrix] syncing .NET $($fuiSync.RuntimeVersion) linux-x64 runtime..." -ForegroundColor DarkGray
            $guestRtArchive = "/tmp/chrix-dotnet-$sessionScriptId.tar.gz"
            try {
                & $chrixExe upload $EnvName $fuiSync.RuntimeArchive $guestRtArchive *> $null
                if ($LASTEXITCODE -eq 0) {
                    $installRtSh = @'
set -e
RT_BASE="/opt/dotnet"
RT_VER="__RTVER__"
ARCHIVE="__ARCHIVE__"
STAGE="/opt/.dotnet-staging-__SID__"
OLD="/opt/.dotnet-old-__SID__"
cleanup() { rm -rf "$STAGE" "$ARCHIVE" "$OLD"; }
trap cleanup EXIT

mkdir -p /opt
rm -rf "$STAGE" "$OLD"
mkdir -p "$STAGE"
tar --no-same-owner -xzf "$ARCHIVE" -C "$STAGE"
test -x "$STAGE/dotnet"
chmod -R u+rwX,go+rX "$STAGE"
chmod 0755 "$STAGE/dotnet"
chown -R root:root "$STAGE"
printf '%s\n' "$RT_VER" > "$STAGE/.version"
chmod 0644 "$STAGE/.version"

if [ -d "$RT_BASE" ]; then
  mv "$RT_BASE" "$OLD"
fi
mv "$STAGE" "$RT_BASE"
'@.Replace("__RTVER__", $fuiSync.RuntimeVersion).Replace("__ARCHIVE__", $guestRtArchive).Replace("__SID__", $sessionScriptId)
                    $installRtB64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($installRtSh))
                    & $chrixExe exec $EnvName "printf '%s' '$installRtB64' | base64 -d | sh" --timeout 60 *> $null
                    if ($LASTEXITCODE -ne 0) {
                        Write-Warning "[chrix] .NET linux-x64 runtime install failed (exit $LASTEXITCODE)."
                    }
                } else {
                    Write-Warning "[chrix] .NET linux-x64 runtime upload failed (exit $LASTEXITCODE)."
                }
            } catch {
                Write-Warning "[chrix] .NET linux-x64 runtime sync failed: $($_.Exception.Message)"
            }
        }
        $wrapperSh = @'
FUI_BASE="/opt/fufucode-fui"
mkdir -p "$FUI_BASE" /usr/local/bin
cat <<'WR_EOF' > "$FUI_BASE/.fui.tmp"
#!/bin/sh
if [ -z "${DOTNET_ROOT:-}" ] && [ -x /opt/dotnet/dotnet ]; then
  export DOTNET_ROOT=/opt/dotnet
  export DOTNET_ROOT_X64=/opt/dotnet
fi
if [ -z "${DOTNET_SYSTEM_GLOBALIZATION_INVARIANT:-}" ] && ! ldconfig -p 2>/dev/null | grep -q 'libicuuc\.so'; then
  export DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1
fi
exec /opt/fufucode-fui/current/fui "$@"
WR_EOF
chmod 0755 "$FUI_BASE/.fui.tmp"
mv -f "$FUI_BASE/.fui.tmp" "$FUI_BASE/fui"

cat <<'WR_EOF' > "$FUI_BASE/.FumoHost.tmp"
#!/bin/sh
if [ -z "${DOTNET_ROOT:-}" ] && [ -x /opt/dotnet/dotnet ]; then
  export DOTNET_ROOT=/opt/dotnet
  export DOTNET_ROOT_X64=/opt/dotnet
fi
if [ -z "${DOTNET_SYSTEM_GLOBALIZATION_INVARIANT:-}" ] && ! ldconfig -p 2>/dev/null | grep -q 'libicuuc\.so'; then
  export DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1
fi
exec /opt/fufucode-fui/current/FumoHost "$@"
WR_EOF
chmod 0755 "$FUI_BASE/.FumoHost.tmp"
mv -f "$FUI_BASE/.FumoHost.tmp" "$FUI_BASE/FumoHost"

ln -sfn /opt/fufucode-fui/fui /usr/local/bin/fui
ln -sfn /opt/fufucode-fui/FumoHost /usr/local/bin/FumoHost
'@
        if ($guestFuiVer -ne $fuiSync.VersionId) {
            Write-Host "[chrix] syncing FuFuCode FUI ($($fuiSync.VersionId))..." -ForegroundColor DarkGray
            $tmpFuiTar = Join-Path ([System.IO.Path]::GetTempPath()) "chrix-fui-$sessionScriptId.tar.gz"
            $guestFuiArchive = "/tmp/chrix-fui-$sessionScriptId.tar.gz"
            try {
                try { [void][System.Formats.Tar.TarFile] } catch { Add-Type -AssemblyName System.Formats.Tar }
                $gzFs = [System.IO.File]::Create($tmpFuiTar)
                try {
                    $gzStream = [System.IO.Compression.GZipStream]::new($gzFs, [System.IO.Compression.CompressionLevel]::Fastest)
                    try {
                        [System.Formats.Tar.TarFile]::CreateFromDirectory($fuiSync.VersionDir, $gzStream, $false)
                    } finally {
                        $gzStream.Dispose()
                    }
                } finally {
                    $gzFs.Dispose()
                }
                & $chrixExe upload $EnvName $tmpFuiTar $guestFuiArchive *> $null
                if ($LASTEXITCODE -eq 0) {
                    $installFuiSh = (@'
set -e
FUI_BASE="/opt/fufucode-fui"
VER="__VER__"
ARCHIVE="__ARCHIVE__"
STAGE="$FUI_BASE/versions/.staging-__SID__"
TARGET="$FUI_BASE/versions/$VER"
cleanup() { rm -rf "$STAGE" "$ARCHIVE"; }
trap cleanup EXIT

mkdir -p "$FUI_BASE/versions"
rm -rf "$STAGE"
mkdir -p "$STAGE"
tar --no-same-owner -xzf "$ARCHIVE" -C "$STAGE"
test -f "$STAGE/fui" -a -f "$STAGE/fui.dll" -a -f "$STAGE/FumoHost" -a -f "$STAGE/FumoHost.dll"
chmod -R u+rwX,go+rX "$STAGE"
chmod 0755 "$STAGE/fui" "$STAGE/FumoHost"
chown -R root:root "$STAGE"

for entry in "$FUI_BASE"/* "$FUI_BASE"/.*; do
  base="$(basename "$entry")"
  case "$base" in
    .|..|versions|current|.current) continue ;;
    *) rm -rf "$entry" 2>/dev/null || true ;;
  esac
done

PREV_VER=""
if [ -f "$FUI_BASE/.current" ]; then
  PREV_VER="$(tr -d ' \t\r\n' < "$FUI_BASE/.current" 2>/dev/null || true)"
fi

if [ -d "$TARGET" ]; then
  OLD_TARGET="$FUI_BASE/versions/.old-__SID__"
  rm -rf "$OLD_TARGET"
  mv "$TARGET" "$OLD_TARGET"
fi
mv "$STAGE" "$TARGET"

ln -sfn "versions/$VER" "$FUI_BASE/.current.lnk"
mv -Tf "$FUI_BASE/.current.lnk" "$FUI_BASE/current"

'@ + $wrapperSh + @'

printf '%s\n' "$VER" > "$FUI_BASE/.current.tmp"
chmod 0644 "$FUI_BASE/.current.tmp"
mv -f "$FUI_BASE/.current.tmp" "$FUI_BASE/.current"

for d in "$FUI_BASE/versions"/* "$FUI_BASE/versions"/.old-*; do
  [ -d "$d" ] || continue
  dn="$(basename "$d")"
  case "$dn" in
    "$VER"|"$PREV_VER"|".staging-"*) continue ;;
    *) rm -rf "$d" 2>/dev/null || true ;;
  esac
done
'@).Replace("__VER__", $fuiSync.VersionId).Replace("__ARCHIVE__", $guestFuiArchive).Replace("__SID__", $sessionScriptId)
                    $installFuiB64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($installFuiSh))
                    & $chrixExe exec $EnvName "printf '%s' '$installFuiB64' | base64 -d | sh" --timeout 60 *> $null
                    if ($LASTEXITCODE -ne 0) {
                        Write-Warning "[chrix] FuFuCode FUI guest install failed (exit $LASTEXITCODE); continuing with existing version."
                    }
                } else {
                    Write-Warning "[chrix] FuFuCode FUI archive upload failed (exit $LASTEXITCODE); continuing with existing version."
                }
            } catch {
                Write-Warning "[chrix] FuFuCode FUI sync failed: $($_.Exception.Message)"
            } finally {
                if (Test-Path -LiteralPath $tmpFuiTar) { Remove-Item -LiteralPath $tmpFuiTar -Force -ErrorAction SilentlyContinue }
            }
        } elseif ($guestFuiWrap -ne "ok") {
            $wrapB64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes("set -e`n" + $wrapperSh))
            & $chrixExe exec $EnvName "printf '%s' '$wrapB64' | base64 -d | sh" --timeout 15 *> $null
        }
    }
    $tmpLocal = Join-Path ([System.IO.Path]::GetTempPath()) "chrix-sess-$sessionScriptId.sh"
    try {
        $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
        [System.IO.File]::WriteAllText($tmpLocal, $scriptPayload, $utf8NoBom)
        & $chrixExe put $EnvName $tmpLocal $stagedGuestPath *> $null
        if ($LASTEXITCODE -eq 0) {
            & $chrixExe exec $EnvName "chown mio:mio $stagedGuestPath && chmod 0600 $stagedGuestPath && mv -f $stagedGuestPath /run/chrix-session/next.sh" --timeout 10 *> $null
            if ($LASTEXITCODE -eq 0) { $stagedSession = $true }
        }
    } finally {
        if (Test-Path -LiteralPath $tmpLocal) { Remove-Item -LiteralPath $tmpLocal -Force -ErrorAction SilentlyContinue }
    }

    if ($egressStatus -and $egressStatus.enabled -and $egressStatus.caPem) {
        $tmpCa = Join-Path ([System.IO.Path]::GetTempPath()) "chrix-egress-ca-$sessionScriptId.pem"
        $stagedCa = "/run/chrix-session/ca-$sessionScriptId.pem"
        try {
            $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
            [System.IO.File]::WriteAllText($tmpCa, ([string]$egressStatus.caPem).TrimEnd() + "`n", $utf8NoBom)
            & $chrixExe put $EnvName $tmpCa $stagedCa *> $null
            if ($LASTEXITCODE -eq 0) {
                $caCmd = "chown mio:mio $stagedCa && chmod 0644 $stagedCa && mv -f $stagedCa /run/chrix-session/egress-ca.pem && (cat /etc/ssl/certs/ca-certificates.crt /run/chrix-session/egress-ca.pem 2>/dev/null || cp /run/chrix-session/egress-ca.pem /run/chrix-session/ca-bundle.pem) > /run/chrix-session/ca-bundle.pem && chown mio:mio /run/chrix-session/ca-bundle.pem && chmod 0644 /run/chrix-session/ca-bundle.pem"
                & $chrixExe exec $EnvName $caCmd --timeout 10 *> $null
            }
        } finally {
            if (Test-Path -LiteralPath $tmpCa) { Remove-Item -LiteralPath $tmpCa -Force -ErrorAction SilentlyContinue }
        }
    }

    if ($magpieSync.Enabled -and $magpieSync.PayloadJson) {
        $tmpMagpie = Join-Path ([System.IO.Path]::GetTempPath()) "chrix-magpie-$sessionScriptId.json"
        $stagedMagpie = "/run/chrix-session/magpie-$sessionScriptId.json"
        try {
            $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
            [System.IO.File]::WriteAllText($tmpMagpie, $magpieSync.PayloadJson + "`n", $utf8NoBom)
            & $chrixExe put $EnvName $tmpMagpie $stagedMagpie *> $null
            if ($LASTEXITCODE -eq 0) {
                $mergePy = @'
import json, os, pwd
src = "__SRC__"
dst = "/home/mio/.local/share/FuFuCode/settings.json"
try:
    with open(src, "r", encoding="utf-8") as f:
        sync = json.load(f)
    data = {}
    if os.path.isfile(dst):
        try:
            with open(dst, "r", encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                data = loaded
        except Exception:
            data = {}
    cur_ep = data.get("endpoint") if isinstance(data.get("endpoint"), dict) else None
    cur_prov = str(cur_ep.get("providerName", "")).strip().lower() if cur_ep else ""
    is_magpie_or_empty = (cur_ep is None) or (cur_prov == "magpie")
    if sync.get("connected"):
        if is_magpie_or_empty:
            data.setdefault("version", 1)
            new_ep = dict(sync.get("endpoint") or {})
            if cur_ep and cur_prov == "magpie" and isinstance(cur_ep.get("modelId"), str) and cur_ep["modelId"].strip():
                new_ep["modelId"] = cur_ep["modelId"]
            data["endpoint"] = new_ep
            if isinstance(sync.get("thinkingLevel"), str) and sync["thinkingLevel"].strip():
                data["thinkingLevel"] = sync["thinkingLevel"].strip()
            pw = pwd.getpwnam("mio")
            cur_dir = "/home/mio"
            for seg, mode in ((".local", 0o755), ("share", 0o755), ("FuFuCode", 0o700)):
                cur_dir = os.path.join(cur_dir, seg)
                if not os.path.isdir(cur_dir):
                    os.makedirs(cur_dir, mode=mode, exist_ok=True)
                    os.chown(cur_dir, pw.pw_uid, pw.pw_gid)
                    os.chmod(cur_dir, mode)
                elif os.stat(cur_dir).st_uid == 0:
                    os.chown(cur_dir, pw.pw_uid, pw.pw_gid)
            tmp = dst + ".magpie.tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
                f.write("\n")
            os.chmod(tmp, 0o600)
            os.chown(tmp, pw.pw_uid, pw.pw_gid)
            os.replace(tmp, dst)
    else:
        if cur_ep and cur_prov == "magpie":
            data.pop("endpoint", None)
            tmp = dst + ".magpie.tmp"
            pw = pwd.getpwnam("mio")
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
                f.write("\n")
            os.chmod(tmp, 0o600)
            os.chown(tmp, pw.pw_uid, pw.pw_gid)
            os.replace(tmp, dst)
finally:
    try:
        os.unlink(src)
    except OSError:
        pass
'@.Replace("__SRC__", $stagedMagpie)
                $mergeB64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($mergePy))
                $mergeExec = "if command -v python3 >/dev/null 2>&1 && id -u mio >/dev/null 2>&1; then python3 -c 'import base64; exec(base64.b64decode(`"$mergeB64`").decode())'; else rm -f $stagedMagpie; fi"
                & $chrixExe exec $EnvName $mergeExec --timeout 10 *> $null
            }
        } finally {
            if (Test-Path -LiteralPath $tmpMagpie) { Remove-Item -LiteralPath $tmpMagpie -Force -ErrorAction SilentlyContinue }
        }
    }
}

$shellExit = 0
try {
    try { $host.UI.RawUI.WindowTitle = "Chrix · $EnvName" } catch { }
    & $chrixExe @shellArgs
    $shellExit = $LASTEXITCODE
}
finally {
    if ($stagedSession -and (-not $weStarted -or $KeepAlive)) {
        & $chrixExe exec $EnvName "rm -f $stagedGuestPath /run/chrix-session/next.sh" --timeout 3 *> $null
    }
    if ($weStarted -and -not $KeepAlive -and $vmProc -and -not $vmProc.HasExited) {
        $otherShells = @(Get-CimInstance Win32_Process -Filter "Name='chrix.exe'" -ErrorAction SilentlyContinue |
            Where-Object {
                $_.CommandLine -match "\bshell\s+$([regex]::Escape($EnvName))\b" -and
                (-not $_.ExecutablePath -or $_.ExecutablePath.Equals($chrixExe, [System.StringComparison]::OrdinalIgnoreCase))
            })
        if ($otherShells.Count -eq 0) {
            & $chrixExe stop $EnvName *> $null
            $vmProc.WaitForExit(10000) | Out-Null
        }
    }
}
exit $shellExit
