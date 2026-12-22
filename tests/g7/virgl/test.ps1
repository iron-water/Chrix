# SPDX-License-Identifier: MIT
[CmdletBinding()]
param(
    [ValidatePattern('^[a-z][a-z0-9-]{0,23}$')][string]$BuildName = 'vtest',
    [switch]$Deadline
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../../..')).ProviderPath
$root = Join-Path $repo '.work/product-v1/merge-v326/virgl-native'
$bin = "$root/out/$BuildName/bin"
$inspect = "$root/temp/llvm/bin/llvm-readobj.exe"
$paths = @('libvirglrenderer-1.dll', 'libepoxy-0.dll', 'libwinpthread-1.dll', 'chrix-virgl-wgl.dll', 'virgl-smoke.exe', 'chrix-virgl-vtest.exe')

foreach ($file in $paths) {
    $report = & $inspect --file-headers --coff-imports "$bin/$file"
    if ($LASTEXITCODE -ne 0 -or !($report -match 'Machine: IMAGE_FILE_MACHINE_AMD64')) {
        throw "Expected Windows x64 PE file: $file"
    }
    $hash = (Get-FileHash -LiteralPath "$bin/$file" -Algorithm SHA256).Hash.ToLowerInvariant()
    "$hash  $file"
    $report | Where-Object { $_ -match 'Machine:|Name: .*\.dll$' }
}

foreach ($pair in @{
    'libvirglrenderer-1.dll' = @('virgl_renderer_init', 'virgl_renderer_cleanup', 'virgl_renderer_get_cap_set', 'virgl_renderer_fill_caps', 'virgl_renderer_context_create', 'virgl_renderer_resource_create', 'virgl_renderer_submit_cmd', 'virgl_renderer_transfer_read_iov', 'virgl_renderer_create_fence')
    'chrix-virgl-wgl.dll' = @('chrix_virgl_wgl_open', 'chrix_virgl_wgl_poll', 'chrix_virgl_wgl_close')
}.GetEnumerator()) {
    $exports = & $inspect --coff-exports "$bin/$($pair.Key)"
    if ($LASTEXITCODE -ne 0) { throw "Could not inspect exports of $($pair.Key)" }
    foreach ($name in $pair.Value) {
        if (!($exports -match "^\s*Name: $name\s*$")) { throw "Missing export: $name" }
        "PASS export $name"
    }
}

& "$bin/virgl-smoke.exe" 2>&1 | Tee-Object -FilePath "$root/evidence/$BuildName-smoke.log"
if ($LASTEXITCODE -ne 0) { throw "VirGL readback probe exited with $LASTEXITCODE" }

$python = (Get-Command python.exe -CommandType Application | Select-Object -First 1).Source
$argsList = @('-I', '-B', '-u', "$PSScriptRoot/vtest_smoke.py", "$bin/chrix-virgl-vtest.exe")
if ($Deadline) { $argsList += '--deadline' }
& $python @argsList 2>&1 | Tee-Object -FilePath "$root/evidence/$BuildName-vtest.log"
if ($LASTEXITCODE -ne 0) { throw "vtest stdio tests exited with $LASTEXITCODE" }
