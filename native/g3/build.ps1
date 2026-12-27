param([string]$Out)
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
if(!$Out){$Out=Join-Path $root '.work/product/worker'}
$out=[IO.Directory]::CreateDirectory($Out).FullName
$vswhere="${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vs=& $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if(!$vs){throw 'Missing VS x64 tools'}
& (Join-Path $vs 'Common7\Tools\Launch-VsDevShell.ps1') -Arch amd64 -HostArch amd64 -SkipAutomaticLocation
& python "$PSScriptRoot/build-worker.py" $root $out; if($LASTEXITCODE){throw 'shim preparation failed'}
Push-Location -LiteralPath $out
try{
    & python "$root/native/x64/emit-math.py" "$out/g5math.asm"; if($LASTEXITCODE){throw 'x64 operand catalog'}
    & ml64.exe /nologo /c /Fog5math.obj g5math.asm; if($LASTEXITCODE){throw 'fixed x64 arithmetic leaves'}
    & cl.exe /nologo /std:c17 /W4 /WX /O2 /Zi /MT /guard:cf /LD g3shim.c g5math.obj bcrypt.lib Synchronization.lib onecore.lib /link /DEBUG:FULL /INCREMENTAL:NO /CETCOMPAT /EXPORT:g5_math_version /EXPORT:g5_math_vec /EXPORT:g5_math_x87 /OUT:chrix-device-shim.dll
    if($LASTEXITCODE){throw 'shim build failed'}
    & cl.exe /nologo /W4 /WX /O2 /Zi /MT /EHsc /std:c++20 /guard:cf /LD chrix-launch.cpp userenv.lib advapi32.lib ole32.lib user32.lib bcrypt.lib delayimp.lib /link /DELAYLOAD:user32.dll /DEBUG:FULL /INCREMENTAL:NO /CETCOMPAT /IMPLIB:chrix-job.lib /OUT:chrix-job.dll
    if($LASTEXITCODE){throw 'isolated launcher build failed'}
    & cl.exe /nologo /W4 /WX /O2 /Zi /MT /EHsc /std:c++20 /guard:cf "$root/native/g3/owner-main.cpp" userenv.lib advapi32.lib ole32.lib delayimp.lib /link /DELAYLOAD:userenv.dll /DELAYLOAD:ole32.dll /DEBUG:FULL /INCREMENTAL:NO /CETCOMPAT /OUT:chrix-owner.exe
    if($LASTEXITCODE){throw 'native owner launcher build failed'}
    & cl.exe /nologo /W4 /WX /O2 /Zi /MT /EHsc /std:c++20 /guard:cf /LD "$root/native/g3/projfsbridge.cpp" ProjectedFSLib.lib ole32.lib /link /DEBUG:FULL /INCREMENTAL:NO /CETCOMPAT /OUT:projfsbridge.dll
    if($LASTEXITCODE){throw 'projfs bridge build failed'}
    $cfSrc=Join-Path $root 'native/cloudfiles/cfbridge.cpp'
    if(-not (Test-Path -LiteralPath $cfSrc)){$cfSrc=Join-Path $root 'probes/explorer-vscode/cfbridge.cpp'}
    if(Test-Path -LiteralPath $cfSrc){
        & cl.exe /nologo /W4 /WX /O2 /Zi /MT /EHsc /std:c++20 /guard:cf /LD $cfSrc cldapi.lib /link /DEBUG:FULL /INCREMENTAL:NO /CETCOMPAT /OUT:cfbridge.dll
        if($LASTEXITCODE){throw 'cloud files bridge build failed'}
    }
    $pkgCache = if ($env:NUGET_PACKAGES) { $env:NUGET_PACKAGES } else { "$env:USERPROFILE\.nuget\packages" }
    # A different SDK patch can leave a Crossgen2 directory but none of the
    # exact runtime packs needed for an offline ReadyToRun publish.
    $worker = Join-Path $PSScriptRoot 'managed/Chrix.Worker.csproj'
    $items = & dotnet msbuild $worker -nologo '-getProperty:TargetFramework' '-getItem:KnownCrossgen2Pack,KnownFrameworkReference'
    if ($LASTEXITCODE) { throw 'Cannot resolve Worker framework packs' }
    $sdk = ($items -join "`n") | ConvertFrom-Json
    $tfm = $sdk.Properties.TargetFramework
    $crossgen = $sdk.Items.KnownCrossgen2Pack | Where-Object TargetFramework -eq $tfm | Select-Object -First 1
    $packs = @("microsoft.netcore.app.crossgen2.win-x64/$($crossgen.Crossgen2PackVersion)")
    foreach ($fw in $sdk.Items.KnownFrameworkReference) {
        if ($fw.TargetFramework -eq $tfm -and $fw.Identity -in @('Microsoft.NETCore.App','Microsoft.WindowsDesktop.App','Microsoft.AspNetCore.App')) {
            $packs += "$($fw.Identity.ToLowerInvariant()).runtime.win-x64/$($fw.DefaultRuntimeFrameworkVersion)"
        }
    }
    $missing = @($packs | Where-Object { -not (Test-Path -LiteralPath (Join-Path $pkgCache "$_/.nupkg.metadata")) })
    if ($crossgen -and $missing.Count -eq 0) {
        & dotnet publish "$PSScriptRoot/managed/Chrix.Worker.csproj" -c Release -r win-x64 --no-self-contained -p:PublishReadyToRun=true -p:NuGetAudit=false --source $pkgCache --artifacts-path "$root/.work/product/obj/worker" -o $out --nologo
    }else{
        Write-Host "Worker Release build without ReadyToRun. Missing offline packs $($missing -join ', ')"
        & dotnet build "$PSScriptRoot/managed/Chrix.Worker.csproj" -c Release --artifacts-path "$root/.work/product/obj/worker" -o $out --nologo
    }
    if($LASTEXITCODE){throw 'managed device build failed'}
}finally{Pop-Location}
