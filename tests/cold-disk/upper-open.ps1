# SPDX-License-Identifier: GPL-2.0-or-later
# Run with pwsh on Windows against a Release chrix.dll; no runtime/guest needed.
param([Parameter(Mandatory)][string]$AssemblyPath, [string]$ScratchDir = [IO.Path]::GetTempPath())
$ErrorActionPreference = 'Stop'
if (!$IsWindows) { throw 'This contract tests Windows file sharing.' }
$asm = [Reflection.Assembly]::LoadFrom($AssemblyPath)
$open = $asm.GetType('Chrix.Product.Broker', $true).GetMethod('OpenUpper', [Reflection.BindingFlags]'NonPublic,Static')
$dir = [IO.Directory]::CreateDirectory((Join-Path $ScratchDir ([guid]::NewGuid().ToString('N'))))
$disk = [IO.Path]::Combine($dir.FullName, 'overlay.ext4')

# Release a real conflicting handle on the first retry, without racing a sleep or adding a product test hook.
class UpperLog : IO.StringWriter {
    [IO.FileStream]$Release
    [void] WriteLine([string]$line) {
        $this.Write($line + "`n")
        if ($this.Release) { $this.Release.Dispose(); $this.Release = $null }
    }
}
function Open-Upper([bool]$playing = $false, [IO.FileStream]$fork = $null) {
    $open.Invoke($null, @($disk, $playing, $fork, [Threading.CancellationToken]::None))
}
function Expect-Error([scriptblock]$action, [int]$code) {
    try { $result = & $action; if ($result) { $result.Dispose() } }
    catch { if ($_.Exception.GetBaseException().HResult -ne $code) { throw }; return }
    throw ('Expected HRESULT 0x{0:x8}' -f $code)
}

$stderr = [Console]::Error
$log = [UpperLog]::new()
$rw = $hold = $null
try {
    [Console]::SetError($log)
    [IO.File]::WriteAllText($disk, 'fixture')
    $rw = Open-Upper
    if (!$rw.CanWrite -or !$rw.CanRead -or $log.ToString()) { throw 'unexpected uncontended open' }
    Expect-Error { [IO.File]::Open($disk, 'Open', 'Read', 'ReadWrite') } 0x80070020
    Expect-Error { [IO.File]::Open($disk, 'Open', 'Write', 'ReadWrite') } 0x80070020
    Expect-Error { [IO.File]::Delete($disk) } 0x80070020
    Expect-Error { Open-Upper $true } 0x80070020
    if (![object]::ReferenceEquals((Open-Upper $false $rw), $rw) -or $log.ToString()) { throw 'fork/replay retried' }
    $rw.Dispose()

    $log.Release = [IO.File]::Open($disk, 'Open', 'Read', 'ReadWrite')
    $rw = Open-Upper
    if (!$rw.CanWrite -or $log.ToString() -cne "[broker-upper] win32=32 retry=1 delayMs=10`n") { throw 'unexpected retry or log' }
    Expect-Error { [IO.File]::Open($disk, 'Open', 'Read', 'ReadWrite') } 0x80070020
    Expect-Error { [IO.File]::Open($disk, 'Open', 'Write', 'ReadWrite') } 0x80070020
    [void]$log.GetStringBuilder().Clear()
    Expect-Error { Open-Upper } 0x80070020
    $attempt = $budget = 0
    foreach ($line in $log.ToString().Trim().Split("`n")) {
        if ($line -cnotmatch '^\[broker-upper\] win32=32 retry=([1-5]) delayMs=([1-9][0-9]*)$') { throw 'unexpected retry telemetry' }
        $attempt++
        if ([int]$Matches[1] -ne $attempt) { throw 'invalid retry sequence' }
        $budget += [int]$Matches[2]
    }
    if ($budget -gt 250) { throw 'retry budget exceeded' }
    $rw.Dispose()

    [void]$log.GetStringBuilder().Clear()
    $hold = Open-Upper $true
    if ($hold.CanWrite) { throw 'writable replay' }
    $hold.Dispose()
    [IO.File]::SetAttributes($disk, 'ReadOnly')
    try { Expect-Error { Open-Upper } 0x80070005 }
    finally { [IO.File]::SetAttributes($disk, 'Normal') }
    [IO.File]::Delete($disk)
    Expect-Error { Open-Upper } 0x80070002
    if ($log.ToString()) { throw 'non-sharing error retried' }
    Write-Output "PASS exclusive upper: silent fast path, transient recovery, persistent conflict ($attempt retries / $budget ms requested), replay/fork, no read/write/delete sharing, access denied, missing file"
} finally {
    [Console]::SetError($stderr)
    if ($rw) { $rw.Dispose() }; if ($hold) { $hold.Dispose() }; if ($log.Release) { $log.Release.Dispose() }
    $log.Dispose()
    [IO.File]::Delete($disk)
    $dir.Delete()
}
