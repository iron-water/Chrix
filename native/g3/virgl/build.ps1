# SPDX-License-Identifier: MIT
[CmdletBinding()]
param(
    [switch]$Offline,
    [ValidatePattern('^[a-z][a-z0-9-]{0,23}$')][string]$BuildName = 'vtest',
    [string]$Ninja
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$sourceDir = $PSScriptRoot
$repo = (Resolve-Path -LiteralPath (Join-Path $sourceDir '../../..')).ProviderPath
$root = Join-Path $repo '.work/product-v1/merge-v326/virgl-native'
$testDir = Join-Path $repo 'tests/g7/virgl'
$lock = Get-Content -LiteralPath "$sourceDir/sources.json" -Raw | ConvertFrom-Json -AsHashtable
$python = (Get-Command python.exe -CommandType Application | Select-Object -First 1).Source
$tar = Join-Path $env:SystemRoot 'System32/tar.exe'
$curl = Join-Path $env:SystemRoot 'System32/curl.exe'

function Require-Success([string]$Step) {
    if ($LASTEXITCODE -ne 0) { throw "$Step exited with $LASTEXITCODE" }
}

function Directory([string]$Path) {
    $null = New-Item -ItemType Directory -Path $Path -Force
}

function Check-Budget {
    $bytes = (Get-ChildItem -LiteralPath $root -File -Recurse -Force | Measure-Object Length -Sum).Sum
    if ($bytes -gt 1.5GB) { throw "Temporary directory exceeds 1.5 GiB: $bytes bytes" }
    Write-Host "Workspace: $([Math]::Round($bytes / 1MB, 1)) MiB"
}

function Get-Archive([string]$Key) {
    $item = $lock[$Key]
    $path = Join-Path "$root/downloads" $item.file
    if (!(Test-Path -LiteralPath $path -PathType Leaf)) {
        if ($Offline) { throw "Offline input missing: $path" }
        $partial = "$path.part"
        try {
            & $curl --fail --location --proto '=https' --proto-redir '=https' --silent --show-error --connect-timeout 10 --max-time 180 --max-filesize $item.maxBytes --output $partial $item.url
            Require-Success "Downloading $($item.file)"
            if ((Get-FileHash -LiteralPath $partial -Algorithm SHA256).Hash -ne $item.sha256) {
                throw "SHA-256 mismatch: $($item.file)"
            }
            Move-Item -LiteralPath $partial -Destination $path
        } finally {
            if (Test-Path -LiteralPath $partial) { Remove-Item -LiteralPath $partial }
        }
    }
    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $item.sha256) {
        throw "SHA-256 mismatch: $path"
    }
    $path
}

function Unpack([string]$Archive, [string]$Destination, [string[]]$Options = @()) {
    Directory $Destination
    & $tar -xf $Archive -C $Destination @Options
    Require-Success "Extracting $Archive"
}

function Replace-Source([string]$Path, [string]$Old, [string]$New) {
    $source = [IO.File]::ReadAllText($Path)
    if ([regex]::Matches($source, [regex]::Escape($Old)).Count -ne 1) {
        throw "Expected exactly one upstream match in $Path"
    }
    [IO.File]::WriteAllText($Path, $source.Replace($Old, $New))
}

if (!$Ninja) {
    $command = Get-Command ninja.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($command) { $Ninja = $command.Source }
}
if (!$Ninja) {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
    if (Test-Path -LiteralPath $vswhere) {
        $Ninja = & $vswhere -all -products '*' -property installationPath | ForEach-Object {
            Join-Path $_ 'Common7/IDE/CommonExtensions/Microsoft/CMake/Ninja/ninja.exe'
        } | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
    }
}
if (!$Ninja) { throw 'A local Ninja is required. Supply its location with -Ninja.' }
$Ninja = (Resolve-Path -LiteralPath $Ninja).ProviderPath

Directory "$root/downloads"
Directory "$root/temp"
Directory "$root/evidence"
$stage = "$root/temp/$BuildName"
$out = "$root/out/$BuildName"
if ((Test-Path -LiteralPath $stage) -or (Test-Path -LiteralPath $out)) {
    throw "Build name already in use: $BuildName. Choose a fresh -BuildName."
}
Check-Budget
$environment = @{
    TEMP = "$stage/tmp"; TMP = "$stage/tmp"; TMPDIR = "$stage/tmp"
    PYTHONNOUSERSITE = '1'; PYTHONDONTWRITEBYTECODE = '1'; PYTHONUNBUFFERED = '1'
    PYTHONPATH = "$stage/python;$stage/yaml/lib"
    NINJA = $Ninja; CC = $null; CFLAGS = $null; CPPFLAGS = $null; LDFLAGS = $null
    PKG_CONFIG_PATH = $null; PKG_CONFIG_LIBDIR = "$stage/no-pkgconfig"
    XDG_CACHE_HOME = "$stage/cache"; XDG_DATA_HOME = "$stage/data"
}
$saved = @{}
foreach ($name in $environment.Keys) { $saved[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }
try {
    Directory "$stage/tmp"
    foreach ($name in $environment.Keys) { [Environment]::SetEnvironmentVariable($name, $environment[$name], 'Process') }

    $toolchain = "$root/temp/llvm"
    $compilerArchive = Get-Archive 'llvm-mingw'
    $compiler = "$toolchain/bin/x86_64-w64-mingw32-clang.exe"
    $extracted = "$toolchain/.archive-sha256"
    if (Test-Path -LiteralPath $toolchain) {
        if (!(Test-Path -LiteralPath $extracted -PathType Leaf) -or
            (Get-Content -LiteralPath $extracted -Raw).Trim() -ne $lock['llvm-mingw'].sha256) {
            throw "Compiler cache has no matching extraction receipt: $toolchain"
        }
    } else {
        try {
            Unpack $compilerArchive $toolchain @('--strip-components', '1')
            Set-Content -LiteralPath $extracted -Value $lock['llvm-mingw'].sha256 -Encoding ascii
        } catch {
            if (Test-Path -LiteralPath $toolchain) { Remove-Item -LiteralPath $toolchain -Recurse -Force }
            throw
        }
    }
    & $compiler --version
    Require-Success 'LLVM-MinGW compiler check'
    & $Ninja --version
    Require-Success 'Ninja check'
    & $python --version
    Require-Success 'Python check'
    Check-Budget

    $renderer = "$stage/renderer"
    Unpack (Get-Archive 'virglrenderer') $renderer @('--strip-components', '1')
    Unpack (Get-Archive 'libepoxy') "$renderer/subprojects/libepoxy" @('--strip-components', '1')
    Unpack (Get-Archive 'meson') "$stage/python"
    Unpack (Get-Archive 'pyyaml') "$stage/yaml" @('--strip-components', '1', 'pyyaml-6.0.3/lib')

    # Use the verified local libepoxy and the Python that is running Meson.
    Replace-Source "$renderer/meson.build" "epoxy_dep = dependency('epoxy', version: '>= 1.5.4')" "epoxy_dep = dependency('epoxy', version: '>= 1.5.4', fallback: ['libepoxy', 'libepoxy_dep'])"
    Replace-Source "$renderer/meson.build" "find_installation('python3')" 'find_installation()'
    # The upstream Windows compatibility paths need these two C fixes with recent Clang/MinGW.
    Replace-Source "$renderer/src/mesa/compat/c11/threads_win32.h" 'static void impl_tss_dtor_invoke()' 'static void impl_tss_dtor_invoke(void)'
    Replace-Source "$renderer/src/drm/drm-uapi/drm.h" '#include <sys/ioccom.h>' "#ifndef _WIN32`n#include <sys/ioccom.h>`n#endif"

    $machine = "$stage/windows-x64.ini"
    $compilerMeson = $compiler.Replace('\', '/')
    $ar = "$toolchain/bin/llvm-ar.exe".Replace('\', '/')
    $strip = "$toolchain/bin/llvm-strip.exe".Replace('\', '/')
    @"
[binaries]
c = '$compilerMeson'
ar = '$ar'
strip = '$strip'
"@ | Set-Content -LiteralPath $machine -Encoding utf8NoBOM
    $build = "$stage/meson"
    $meson = @('-B', '-m', 'mesonbuild.mesonmain')
    & $python @meson setup $build $renderer --native-file $machine --wrap-mode nodownload --force-fallback-for epoxy --prefix $out --buildtype release -Dplatforms= -Dvenus=false -Dvideo=false -Dtests=false -Dlibepoxy:egl=no -Dlibepoxy:glx=no -Dlibepoxy:x11=false -Dlibepoxy:tests=false 2>&1 | Tee-Object -FilePath "$root/evidence/$BuildName-setup.log"
    Require-Success 'Configuring renderer'
    & $python @meson compile -C $build -j 6 2>&1 | Tee-Object -FilePath "$root/evidence/$BuildName-compile.log"
    Require-Success 'Building renderer'
    & $python @meson install -C $build --no-rebuild
    Require-Success 'Staging renderer'

    Copy-Item -LiteralPath "$toolchain/x86_64-w64-mingw32/bin/libwinpthread-1.dll" -Destination "$out/bin/"
    Copy-Item -LiteralPath "$renderer/src/virgl_hw.h", "$renderer/src/virgl_protocol.h", "$renderer/vtest/vtest_protocol.h" -Destination "$out/include/virgl/"
    Copy-Item -LiteralPath "$sourceDir/chrix-virgl-wgl.h" -Destination "$out/include/"
    Directory "$out/licenses"
    Copy-Item -LiteralPath "$renderer/COPYING" -Destination "$out/licenses/virglrenderer.txt"
    Copy-Item -LiteralPath "$renderer/subprojects/libepoxy/COPYING" -Destination "$out/licenses/libepoxy.txt"
    Copy-Item -LiteralPath "$toolchain/LICENSE.TXT" -Destination "$out/licenses/llvm-mingw.txt"

    $ccFlags = @('-std=c17', '-O2', '-Wall', '-Wextra', '-Werror', '-I', "$out/include")
    & $compiler @ccFlags -DCHRIX_VIRGL_WGL_BUILD -shared "$sourceDir/chrix-virgl-wgl.c" -L "$out/lib" -lvirglrenderer -lepoxy -luser32 -lgdi32 "-Wl,--out-implib,$out/lib/libchrix-virgl-wgl.dll.a" -o "$out/bin/chrix-virgl-wgl.dll"
    Require-Success 'Building WGL context provider'
    & $compiler @ccFlags "$sourceDir/vtest-stdio.c" -L "$out/lib" -lchrix-virgl-wgl -lvirglrenderer -lbcrypt '-Wl,--no-insert-timestamp' -o "$out/bin/chrix-virgl-vtest.exe"
    Require-Success 'Building vtest stdio adapter'
    & $compiler @ccFlags "$testDir/virgl-smoke.c" -L "$out/lib" -lchrix-virgl-wgl -lvirglrenderer -o "$out/bin/virgl-smoke.exe"
    Require-Success 'Building frame readback probe'
    Check-Budget
} finally {
    foreach ($name in $saved.Keys) { [Environment]::SetEnvironmentVariable($name, $saved[$name], 'Process') }
}
