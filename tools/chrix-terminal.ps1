<#
.SYNOPSIS
    Launch an interactive Chrix Linux shell in Windows Terminal, or install a Chrix profile into Windows Terminal.

.DESCRIPTION
    Auto-detects the built Chrix runtime (.work/p32-rt or product Release/AppData) and amd64 Ubuntu assets.
    - Default mode: ensures the named amd64 environment exists, starts it in background JIT mode if stopped
      (enabling large pages / above-normal priority / shm net-fast when permitted), and attaches `chrix shell`.
    - -InstallProfile mode: adds or updates the "Chrix" profile in Windows Terminal settings.json (backing up
      settings.json.bak first).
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
    [string]$ShareRw = "",
    [string]$ShareRo = "",
    [switch]$Offline,
    [switch]$Systemd,
    [switch]$KeepAlive,
    [switch]$AdminOptIn,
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

function Resolve-ChrixRuntime {
    param([string]$Explicit)
    $candidates = @()
    if ($Explicit) { $candidates += $Explicit }
    if ($env:CHRIX_RUNTIME) {
        $rtParent = Split-Path -Parent $env:CHRIX_RUNTIME
        if ((Split-Path -Leaf $env:CHRIX_RUNTIME) -eq "worker" -and $rtParent) { $candidates += $rtParent }
        $candidates += $env:CHRIX_RUNTIME
    }
    $candidates += @(
        (Join-Path $RepoRoot ".work\p32-rt"),
        (Join-Path $RepoRoot ".work\w13-aot\bundle-v7"),
        (Join-Path $env:LOCALAPPDATA "Chrix\runtime")
    )
    foreach ($c in $candidates | Select-Object -Unique) {
        if (-not $c) { continue }
        $exe = Join-Path $c "chrix.exe"
        $wrk = Join-Path $c "worker\Chrix.Worker.exe"
        if ((Test-Path -LiteralPath $exe) -and (Test-Path -LiteralPath $wrk)) {
            return (Resolve-Path -LiteralPath $c).Path
        }
    }
    throw "Chrix runtime not found. Build first with: .\tools\chrix-build.ps1 -Out .work\p32-rt"
}

function Resolve-ChrixAssets {
    param([string]$Explicit, [string]$RtRoot)
    $candidates = @()
    if ($Explicit) { $candidates += $Explicit }
    if ($env:CHRIX_ASSETS) { $candidates += $env:CHRIX_ASSETS }
    $candidates += @(
        (Join-Path $RtRoot "assets\amd64\manifest.json"),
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

if ($InstallProfile) {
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
    $argEnv = if ($EnvName -ne "chrix") { " -EnvName $EnvName" } else { "" }
    $cmdLine = "`"$pwshExe`" -NoLogo -NoProfile -ExecutionPolicy Bypass -File `"$scriptFull`"$argEnv"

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

    $newEntry = [ordered]@{
        guid              = $ProfileGuid
        name              = $ProfileName
        commandline       = $cmdLine
        startingDirectory = $RepoRoot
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

    $list = @($json.profiles.list)
    $updated = $false
    for ($i = 0; $i -lt $list.Count; $i++) {
        if ($list[$i].guid -eq $ProfileGuid -or $list[$i].name -eq $ProfileName) {
            $list[$i] = [pscustomobject]$newEntry
            $updated = $true
            break
        }
    }
    if (-not $updated) {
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

$envsRaw = & $chrixExe list
if ($LASTEXITCODE -ne 0) { throw "chrix list failed (exit $LASTEXITCODE)" }
$envs = @($envsRaw | ConvertFrom-Json)
$target = $envs | Where-Object { $_.Name -eq $EnvName } | Select-Object -First 1

if (-not $target) {
    Write-Host "[chrix] creating amd64 Ubuntu environment '$EnvName'..." -ForegroundColor Cyan
    $cArgs = @("create", $EnvName, "trusted", "--arch", "amd64", "--cpus", "$Cpus", "--ram", "$Ram")
    if ($Offline) { $cArgs += "--offline" }
    if ($ShareRw) { $cArgs += @("--share-rw", $ShareRw) }
    elseif ($ShareRo) { $cArgs += @("--share-ro", $ShareRo) }
    & $chrixExe @cArgs | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "chrix create '$EnvName' failed (exit $LASTEXITCODE)" }
    $state = "stopped"
} else {
    $state = $target.state
}

$hostInfo = (& $chrixExe host-info | ConvertFrom-Json)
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

    $sArgs = @("start", $EnvName, $Mode, "--cpus", "$Cpus", "--ram", "$Ram")
    if ($Systemd) { $sArgs += @("--init", "systemd") }
    if ($AdminOptIn -or $hostInfo.IsElevated) { $sArgs += "--admin-opt-in" }
    if ($hostInfo.HasLargePagePrivilege) { $sArgs += "--large-pages" }
    if ($hostInfo.HasIncreaseBasePriorityPrivilege -or $hostInfo.IsElevated) { $sArgs += @("--priority", "above-normal") }
    if (-not $Offline) { $sArgs += "--net-fast" }

    Write-Host "[chrix] booting '$EnvName' ($Mode, ${Cpus}c, ${Ram}MiB)..." -ForegroundColor DarkGray
    $vmProc = Start-Process -FilePath $chrixExe -ArgumentList $sArgs `
        -RedirectStandardInput $nulIn `
        -RedirectStandardOutput $outLog `
        -RedirectStandardError $errLog `
        -WindowStyle Hidden -PassThru
    $weStarted = $true

    $ready = $false
    $deadline = [DateTime]::UtcNow.AddSeconds(25)
    while ([DateTime]::UtcNow -lt $deadline) {
        if ($vmProc.HasExited) { break }
        & $chrixExe exec $EnvName "true" --timeout 3 *> $null
        if ($LASTEXITCODE -eq 0) { $ready = $true; break }
        Start-Sleep -Milliseconds 120
    }
    if (-not $ready) {
        Write-Host "[chrix] VM failed to become ready (exit=$($vmProc.ExitCode)). Tail of $($errLog):" -ForegroundColor Red
        if ($errLog -and (Test-Path -LiteralPath $errLog)) {
            Get-Content -LiteralPath $errLog -Tail 25
        }
        Read-Host "Press Enter to close"
        exit 1
    }
}

$shellExit = 0
try {
    $host.UI.RawUI.WindowTitle = "Chrix · $EnvName"
    & $chrixExe shell $EnvName
    $shellExit = $LASTEXITCODE
}
finally {
    if ($weStarted -and -not $KeepAlive -and $vmProc -and -not $vmProc.HasExited) {
        $otherShells = @(Get-CimInstance Win32_Process -Filter "Name='chrix.exe'" -ErrorAction SilentlyContinue |
            Where-Object { $_.CommandLine -match "\bshell\s+$([regex]::Escape($EnvName))\b" })
        if ($otherShells.Count -eq 0) {
            & $chrixExe stop $EnvName *> $null
            $vmProc.WaitForExit(10000) | Out-Null
        }
    }
}
exit $shellExit
