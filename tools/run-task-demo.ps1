# SPDX-License-Identifier: GPL-2.0-or-later
# Launch a private demo daemon without modifying the caller's settings or printing a credential.
[CmdletBinding()]
param([string]$Package = '.work/chrix-linux', [switch]$Json)
$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath($Package, (Split-Path -Parent $PSScriptRoot))
$exe = Join-Path $root 'chrix-tasks.exe'
$manifest = [IO.File]::ReadAllText((Join-Path $root 'files.json')) | ConvertFrom-Json -AsHashtable
foreach ($name in 'chrix-tasks.exe','chrix-tasks.dll','chrix-tasks.deps.json','chrix-tasks.runtimeconfig.json','linux/chrix-whp.exe','linux/orders.cpio','linux/bzImage','task-v1.json') {
    if (!$manifest.ContainsKey($name) -or (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $root $name)).Hash -ne $manifest[$name]) {
        throw "Package file changed or missing: $name"
    }
}
$wire = [IO.File]::ReadAllText((Join-Path $root 'task-v1.json')) | ConvertFrom-Json
if ($wire.protocol -ne 'chrix-task-v1' -or $wire.transport.authEnv -notmatch '^CHRIX_[A-Z_]+$') { throw 'Unrecognized task protocol' }
$homeDir = [IO.Directory]::CreateTempSubdirectory('chrix-demo-')
try {
    $start = [Diagnostics.ProcessStartInfo]::new($exe)
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $start.Environment['CHRIX_HOME'] = $homeDir.FullName
    $start.Environment['CHRIX_DAEMON_IDLE_SECONDS'] = '1'
    [void]$start.Environment.Remove('CHRIX_TASK_ASSETS')
    [void]$start.Environment.Remove($wire.transport.authEnv)
    foreach ($arg in @('task', 'demo', '--linux')) { $start.ArgumentList.Add($arg) }
    $process = [Diagnostics.Process]::Start($start)
    try {
        $text = $process.StandardOutput.ReadToEnd()
        $process.WaitForExit()
        $reply = $text | ConvertFrom-Json
        if ($process.ExitCode -ne 0 -or !$reply.ok) { throw "WHP task demo failed ($($reply.error.code))" }
        $result = $reply.result
        if ($result.patch.scope -ne 'chrix-linux' -or $result.patch.source -ne 'S1' -or $result.comparison.eligible.Count -ne 1 -or
            $result.comparison.eligible[0] -ne 'S1' -or $result.released -ne $true) { throw 'Unexpected order comparison or cleanup result' }
        $digest = [Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($result.patch.content)))
        if ($digest -cne $result.patch.sha256) { throw 'Returned artifact failed its content check' }
        if ($Json) { Write-Output $text.Trim() }
        else {
            [pscustomobject]@{
                Task = $result.taskId
                Runtime = $result.patch.scope
                Accepted = $result.patch.source
                Artifact = $result.patch.path
                Digest = $digest
                Released = $result.released
            }
        }
    } finally { $process.Dispose() }
} finally {
    if ($homeDir.Exists) { $homeDir.Delete($true) }
}
