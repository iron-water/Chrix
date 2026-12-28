param(
    [switch]$WithNetwork,
    [string]$Out,
    [switch]$Offline,
    [Alias('PrebuiltAotDll')][string]$AotDll,
    [string]$ProofManifest,
    [switch]$IncdecJcc,
    [switch]$AluJcc,
    [switch]$NoIncdecJcc,
    [switch]$NoAluJcc,
    [switch]$SinglePage,
    [switch]$RuleStats,
    [string[]]$Elf,
    [string]$LlvmPrefix,
    [string]$Clang,
    [string]$LldLink,
    [string]$WindowsToolchain,
    [string]$Kernel,
    [string]$Arm64Kernel,
    [string[]]$Assets,
    [string]$AotWork,
    [switch]$SkipAot,
    [switch]$KernelGateOnly,
    [switch]$RequireComplete
)
# Chrix product build entry (offline-first).
# Builds CLI + Worker + native DLLs, then assembles kernel, image assets and the
# AOT/DynJIT DLL into one runtime directory. Missing pieces are listed explicitly;
# pass -RequireComplete to fail when a required runtime piece is absent.
# Existing callers that only need the CLI/Worker keep working without -RequireComplete.
# -KernelGateOnly runs only the amd64/arm64 guest kernel gates (validates and copies
# kernels, builds nothing) for packaging preflight checks.
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if(!$Out){$Out=Join-Path $root '.work/product'}
$out=[IO.Directory]::CreateDirectory($Out).FullName

# Offline-first: use only local NuGet/Go caches, never download packages/toolchains.
$env:DOTNET_CLI_TELEMETRY_OPTOUT='1'
$env:DOTNET_NOLOGO='1'
$env:DOTNET_SKIP_FIRST_TIME_EXPERIENCE='1'
$env:GOPROXY='off'
$env:GOSUMDB='off'
$env:GOTOOLCHAIN='local'
$env:GOWORK='off'

$missing=New-Object System.Collections.Generic.List[object]
$requestedFailure=$false
function Add-Missing {
    param([string]$Component,[string]$Detail,[string]$Hint='',[bool]$Required=$true)
    $missing.Add([pscustomobject]@{Component=$Component;Detail=$Detail;Hint=$Hint;Required=$Required}) | Out-Null
}
function Get-Sha256([string]$Path) {
    return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
}
function Resolve-InputPath([string]$Path,[string]$Base) {
    if(!$Path){return $null}
    if([IO.Path]::IsPathRooted($Path)){return [IO.Path]::GetFullPath($Path)}
    $fromCwd=Join-Path (Get-Location).Path $Path
    if(Test-Path -LiteralPath $fromCwd){return [IO.Path]::GetFullPath($fromCwd)}
    $fromRoot=Join-Path $Base $Path
    if(Test-Path -LiteralPath $fromRoot){return [IO.Path]::GetFullPath($fromRoot)}
    return [IO.Path]::GetFullPath($fromCwd)
}
function Get-PeMachine([string]$Path) {
    if(-not (Test-Path -LiteralPath $Path -PathType Leaf)){return 0}
    $fs=$null
    try{
        $fs=[IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
        if($fs.Length -lt 0x40){return 0}
        $br=New-Object IO.BinaryReader($fs)
        if($br.ReadUInt16() -ne 0x5A4D){return 0}
        $fs.Position=0x3C
        $pe=$br.ReadUInt32()
        if(($pe+6) -gt $fs.Length){return 0}
        $fs.Position=$pe
        if($br.ReadUInt32() -ne 0x00004550){return 0}
        return [int]$br.ReadUInt16()
    }catch{return 0}finally{if($fs){$fs.Dispose()}}
}
function Test-PeImage([string]$Path) { return ((Get-PeMachine $Path) -ne 0) }
# Both guest kernels are x64-host PE32+ images built by native/g1/kernel/pe.py:
# host machine 0x8664, optional-header magic PE32+ and a first dedicated `.chrix`
# section at RVA 0x1000 whose raw start holds the CHRXG1 ABI descriptor
# (tag at +0, hook magic at +112, guest machine 62|183 at +128, version 1 at +132).
function Test-GuestKernelPackage([string]$Path,[int]$GuestMachine) {
    if(-not (Test-Path -LiteralPath $Path -PathType Leaf)){return 'file not found'}
    $fs=$null;$br=$null
    try{
        $fs=[IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
        if($fs.Length -lt 0x40){return 'too small for a PE image'}
        $br=New-Object IO.BinaryReader($fs)
        if($br.ReadUInt16() -ne 0x5A4D){return 'not an MZ PE image'}
        $fs.Position=0x3C
        $pe=$br.ReadUInt32()
        if(([long]$pe + 24) -gt $fs.Length){return 'PE header out of range'}
        $fs.Position=$pe
        if($br.ReadUInt32() -ne 0x00004550){return 'missing PE signature'}
        $hostMachine=$br.ReadUInt16()
        $sectionCount=$br.ReadUInt16()
        $fs.Position=[long]$pe + 20
        $optSize=$br.ReadUInt16()
        if($hostMachine -ne 0x8664){return ("host PE is not x64 (machine 0x{0:x4})" -f $hostMachine)}
        if($optSize -lt 2){return 'missing PE optional header'}
        $fs.Position=[long]$pe + 24
        if($br.ReadUInt16() -ne 0x20B){return 'host PE is not PE32+'}
        if($sectionCount -lt 1){return 'PE has no sections'}
        $table=[long]$pe + 24 + $optSize
        if(($table + [long]$sectionCount * 40) -gt $fs.Length){return 'PE section table out of range'}
        $chrixName='.chrix' + [char]0 + [char]0
        $chrix=@()
        for($i=0;$i -lt $sectionCount;$i++){
            $fs.Position=$table + [long]$i * 40
            $rawName=$br.ReadBytes(8)
            $vsize=$br.ReadUInt32();$rva=$br.ReadUInt32();$rawSize=$br.ReadUInt32();$rawPtr=$br.ReadUInt32()
            if($rawName.Length -eq 8 -and [string]::CompareOrdinal([Text.Encoding]::ASCII.GetString($rawName),$chrixName) -eq 0){
                $chrix+=[pscustomobject]@{Index=$i;VirtualSize=$vsize;Rva=$rva;RawSize=$rawSize;RawPtr=$rawPtr}
            }
        }
        if($chrix.Count -eq 0){return 'missing dedicated .chrix descriptor section'}
        if($chrix.Count -gt 1){return "duplicate .chrix sections ($($chrix.Count))"}
        $s=$chrix[0]
        if($s.Index -ne 0){return "descriptor .chrix section is not first (index $($s.Index))"}
        if($s.Rva -ne 0x1000){return ("descriptor .chrix section RVA is 0x{0:x}, expected 0x1000" -f $s.Rva)}
        if([Math]::Min([long]$s.VirtualSize,[long]$s.RawSize) -lt 136){return 'descriptor .chrix section smaller than 136 bytes'}
        if([long]$s.RawPtr -lt 1 -or ([long]$s.RawPtr + [long]$s.RawSize) -gt $fs.Length){return 'descriptor .chrix raw data out of range'}
        $fs.Position=[long]$s.RawPtr
        $desc=$br.ReadBytes(136)
        if($desc.Length -ne 136){return 'truncated CHRXG1 descriptor'}
        $tag=[byte[]](0x43,0x48,0x52,0x58,0x47,0x31,0,0)
        for($i=0;$i -lt 8;$i++){if($desc[$i] -ne $tag[$i]){return 'missing CHRXG1 descriptor tag in .chrix'}}
        $fs.Position=[long]$s.RawPtr + 112
        $hookMagic=$br.ReadUInt64()
        if($hookMagic -ne 0x334D4D494F435258){return ("missing CHRXG1 hook magic at +112 (0x{0:x16})" -f $hookMagic)}
        $fs.Position=[long]$s.RawPtr + 128
        $guest=$br.ReadUInt32()
        $version=$br.ReadUInt32()
        if($guest -ne $GuestMachine){return "descriptor guest machine $guest != expected $GuestMachine"}
        if($version -ne 1){return "descriptor ABI version $version != 1"}
        return $null
    }catch{return "unreadable PE kernel: $($_.Exception.Message)"}finally{if($br){$br.Dispose()}elseif($fs){$fs.Dispose()}}
}
function Add-GuestKernelGate([string]$OutRoot,[string]$Component,[string]$Label,[int]$GuestMachine,[bool]$RequiredIfMissing,[string]$SourcePath,[string]$MissingHint){
    $dest=Join-Path $OutRoot $Component
    $null=[IO.Directory]::CreateDirectory((Split-Path -Parent $dest))
    if($SourcePath -and (Test-Path -LiteralPath $SourcePath -PathType Leaf)){
        $bad=Test-GuestKernelPackage $SourcePath $GuestMachine
        if($bad){
            Add-Missing $Component "not a valid $Label guest kernel ($bad): $SourcePath" $MissingHint $true
        }else{
            Copy-Item -LiteralPath $SourcePath -Destination $dest -Force
            Write-Host "[chrix-build] kernel $Label <- $SourcePath (sha256=$(Get-Sha256 $dest))"
        }
        return
    }
    if(Test-Path -LiteralPath $dest -PathType Leaf){
        $bad=Test-GuestKernelPackage $dest $GuestMachine
        if($bad){
            Add-Missing $Component "existing destination is not a valid $Label guest kernel ($bad): $dest" "remove the invalid destination or $MissingHint" $true
        }else{
            Write-Host "[chrix-build] kernel $Label kept: $dest"
        }
        return
    }
    Add-Missing $Component "missing (looked at $SourcePath)" $MissingHint $RequiredIfMissing
}
function Invoke-GuestKernelGates([string]$OutRoot,[string]$KernelSource,[string]$Arm64KernelSource,[bool]$Arm64Required=$false){
    Add-GuestKernelGate $OutRoot 'x64/chrix-kernel.dll' 'amd64' 62 $true $KernelSource 'build with CHRIX_ISA=amd64 tools/chrix-kernel.sh or pass -Kernel <chrix-kernel.dll>'
    Add-GuestKernelGate $OutRoot 'worker/chrix-kernel.dll' 'arm64' 183 $Arm64Required $Arm64KernelSource 'build with CHRIX_ISA=arm64 tools/chrix-kernel.sh or pass -Arm64Kernel <chrix-kernel.dll>'
}
if($KernelGateOnly){
    $gateKernel=if($Kernel){Resolve-InputPath $Kernel $root}else{Join-Path $root '.work/product/x64/chrix-kernel.dll'}
    $gateArmKernel=if($Arm64Kernel){Resolve-InputPath $Arm64Kernel $root}else{Join-Path $root '.work/product/worker/chrix-kernel.dll'}
    Invoke-GuestKernelGates $out $gateKernel $gateArmKernel ([bool]$Arm64Kernel)
    if($missing.Count -eq 0){
        Write-Host '[chrix-build] kernel gate passed: amd64 and arm64 guest kernels validated'
    }else{
        Write-Host "[chrix-build] kernel gate open items ($($missing.Count)):"
        foreach($m in $missing){
            $sev=if($m.Required){'required'}else{'optional'}
            Write-Host ("  - [{0}] {1}: {2}" -f $sev,$m.Component,$m.Detail)
            if($m.Hint){Write-Host ("      hint: {0}" -f $m.Hint)}
        }
        $gateRequired=@($missing | Where-Object {$_.Required})
        if($gateRequired.Count -gt 0){
            $gateNames=@($gateRequired | ForEach-Object {$_.Component})
            throw ("missing required runtime components: "+($gateNames -join ', '))
        }
        Write-Host '[chrix-build] kernel gate passed: required guest kernels validated'
    }
    return
}

function Copy-AssetSet([string]$ManifestFile,[string]$OutRoot){
    $srcDir=Split-Path -Parent $ManifestFile
    try{
        $m=Get-Content -LiteralPath $ManifestFile -Raw | ConvertFrom-Json
    }catch{
        Add-Missing 'assets' "unreadable asset manifest $ManifestFile`: $($_.Exception.Message)" 'pass a valid manifest.json with -Assets' $true
        return
    }
    $arch=''
    if($m.PSObject.Properties.Name -contains 'Architecture'){$arch=[string]$m.Architecture}
    $sub=if($arch -eq 'amd64'){'amd64'}else{''}
    $destDir=if($sub){Join-Path (Join-Path $OutRoot 'assets') $sub}else{Join-Path $OutRoot 'assets'}
    $null=[IO.Directory]::CreateDirectory($destDir)
    $label=if($sub){"assets/$sub"}else{'assets'}
    $destManifest=Join-Path $destDir 'manifest.json'
    if([IO.Path]::GetFullPath($ManifestFile) -ne [IO.Path]::GetFullPath($destManifest)){
        Copy-Item -LiteralPath $ManifestFile -Destination $destManifest -Force
    }
    foreach($key in @('Initrd','Root','Blank')){
        if(-not ($m.PSObject.Properties.Name -contains $key)){
            Add-Missing "$label/manifest.json" "manifest missing $key" 'provide the complete asset manifest (Version, Initrd, Root, Blank and Sha fields)' $true
            continue
        }
        $name=[string]$m.$key
        if(!$name -or [IO.Path]::GetFileName($name) -ne $name){
            Add-Missing "$label/$key" "unsafe asset filename '$name'" 'asset names must be plain filenames inside the manifest directory' $true
            continue
        }
        $src=Join-Path $srcDir $name
        $dst=Join-Path $destDir $name
        if(-not (Test-Path -LiteralPath $src -PathType Leaf)){
            if(Test-Path -LiteralPath $dst -PathType Leaf){
                Write-Host "[chrix-build] asset kept: $dst"
            }else{
                Add-Missing "$label/$name" "missing image referenced by $ManifestFile" 'place the image next to its manifest or pass -Assets with the complete asset directory' $true
            }
            continue
        }
        $shaKey=$key+'Sha'
        if($m.PSObject.Properties.Name -contains $shaKey){
            $want=([string]$m.$shaKey).ToLowerInvariant()
            if($want){
                $got=Get-Sha256 $src
                if($got -ne $want){
                    Add-Missing "$label/$name" "SHA-256 mismatch (manifest $want, file $got)" 'rebuild the assets or pass matching manifest/images' $true
                    continue
                }
            }
        }
        if([IO.Path]::GetFullPath($src) -ne [IO.Path]::GetFullPath($dst)){
            Copy-Item -LiteralPath $src -Destination $dst -Force
        }
    }
    Write-Host "[chrix-build] assets $label <- $ManifestFile"
}

function Copy-AotArtifacts([string]$SourceDll,[string]$OutRoot){
    $destX64=Join-Path $OutRoot 'x64/chrix-aot.dll'
    $destWorker=Join-Path $OutRoot 'worker/chrix-aot.dll'
    $null=[IO.Directory]::CreateDirectory((Split-Path -Parent $destX64))
    $null=[IO.Directory]::CreateDirectory((Split-Path -Parent $destWorker))
    if([IO.Path]::GetFullPath($SourceDll) -ne [IO.Path]::GetFullPath($destX64)){
        Copy-Item -LiteralPath $SourceDll -Destination $destX64 -Force
    }
    if([IO.Path]::GetFullPath($destX64) -ne [IO.Path]::GetFullPath($destWorker)){
        Copy-Item -LiteralPath $destX64 -Destination $destWorker -Force
    }
    $jsonSrc=[IO.Path]::ChangeExtension($SourceDll,'.json')
    if(Test-Path -LiteralPath $jsonSrc -PathType Leaf){
        foreach($sub in @('x64','worker')){
            $dj=Join-Path $OutRoot "$sub/chrix-aot.json"
            if([IO.Path]::GetFullPath($jsonSrc) -ne [IO.Path]::GetFullPath($dj)){
                Copy-Item -LiteralPath $jsonSrc -Destination $dj -Force
            }
        }
    }
}

# ---- 1. Worker + native device/job/bridge DLLs ----
$worker=Join-Path $out 'worker'
& "$root/native/g3/build.ps1" -Out $worker

# ---- 2. Optional Go network helper (offline module cache only) ----
if($WithNetwork){
    if(-not (Get-Command go -ErrorAction SilentlyContinue)){
        Add-Missing 'worker/chrix-net.exe' 'go not found in PATH' 'install Go 1.27 or omit -WithNetwork (offline workloads do not need the network helper)' $true
        $requestedFailure=$true
    }else{
        $goRc=1
        Push-Location -LiteralPath (Join-Path $root 'native/g3/net')
        try{
            & go build -mod=readonly -trimpath -o (Join-Path $worker 'chrix-net.exe') .
            $goRc=$LASTEXITCODE
        }finally{Pop-Location}
        if($goRc){
            Add-Missing 'worker/chrix-net.exe' "go build failed (exit $goRc) with offline module cache" 'populate GOMODCACHE (e.g. github.com/containers/gvisor-tap-vsock v0.9.1) or build the helper once with network access' $true
            $requestedFailure=$true
        }
    }
}

# ---- 3. Broker (managed product CLI) ----
$pkgCache=if($env:NUGET_PACKAGES){$env:NUGET_PACKAGES}else{"$env:USERPROFILE\.nuget\packages"}
# ReadyToRun is only usable when every exact runtime pack selected by the
# project is present. A different SDK patch can leave a Crossgen2 directory
# behind while the requested runtime pack is absent, which makes publish fail
# during restore even though an ordinary Release build is fully usable.
$brokerPublishReady=$false
try{
    $brokerItems=& dotnet msbuild "$root/product/Chrix.csproj" -nologo '-getProperty:TargetFramework,RuntimeFrameworkVersion' '-getItem:KnownCrossgen2Pack,KnownFrameworkReference'
    if($LASTEXITCODE -eq 0){
        $brokerInfo=($brokerItems -join "`n") | ConvertFrom-Json
        $runtimeVersion=[string]$brokerInfo.Properties.RuntimeFrameworkVersion
        if(!$runtimeVersion){
            $runtimeVersion=[string](($brokerInfo.Items.KnownFrameworkReference | Where-Object Identity -eq 'Microsoft.NETCore.App' | Select-Object -First 1).DefaultRuntimeFrameworkVersion)
        }
        $crossgenVersion=[string](($brokerInfo.Items.KnownCrossgen2Pack | Where-Object TargetFramework -eq $brokerInfo.Properties.TargetFramework | Select-Object -First 1).Crossgen2PackVersion)
        $requiredBrokerPacks=@(
            "microsoft.netcore.app.crossgen2.win-x64/$crossgenVersion",
            "microsoft.netcore.app.runtime.win-x64/$runtimeVersion",
            "microsoft.windowsdesktop.app.runtime.win-x64/$runtimeVersion",
            "microsoft.aspnetcore.app.runtime.win-x64/$runtimeVersion"
        )
        $brokerPublishReady=($requiredBrokerPacks | Where-Object { -not (Test-Path -LiteralPath (Join-Path $pkgCache "$_/.nupkg.metadata")) }).Count -eq 0
        if(!$brokerPublishReady){Write-Host "Broker ReadyToRun disabled: missing exact offline packs $($requiredBrokerPacks -join ', ')"}
    }
}catch{Write-Host "Broker ReadyToRun probe failed, using ordinary Release build: $($_.Exception.Message)"}
if($brokerPublishReady){
    & dotnet publish "$root/product/Chrix.csproj" -c Release -r win-x64 --no-self-contained -p:PublishReadyToRun=true -p:NuGetAudit=false --source $pkgCache --artifacts-path "$root/.work/product/obj/broker" -o $out --nologo
}else{
    & dotnet build "$root/product/Chrix.csproj" -c Release --artifacts-path "$root/.work/product/obj/broker" -o $out --nologo -p:NuGetAudit=false
}
if($LASTEXITCODE){throw 'broker build'}

# ---- 4. Native CLI (chrix.exe) ----
if(-not (Get-Command cl.exe -ErrorAction SilentlyContinue)){
    $vswhere="${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    if(-not (Test-Path -LiteralPath $vswhere)){throw 'Missing VS x64 tools'}
    $vs=& $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if(!$vs){throw 'Missing VS x64 tools'}
    & (Join-Path $vs 'Common7\Tools\Launch-VsDevShell.ps1') -Arch amd64 -HostArch amd64 -SkipAutomaticLocation
}
$cliObj=[IO.Directory]::CreateDirectory("$root/.work/product/obj/cli").FullName
Push-Location -LiteralPath $cliObj
try{
    & cl.exe /nologo /W4 /WX /O2 /Zi /MT /EHsc /std:c++20 /guard:cf "$root/native/g3/cli-main.cpp" "$root/native/g3/fast-boot.cpp" "$worker/chrix-job.lib" delayimp.lib bcrypt.lib ole32.lib advapi32.lib /link /DELAYLOAD:chrix-job.dll /DELAYLOAD:bcrypt.dll /DELAYLOAD:ole32.dll /DEBUG:FULL /INCREMENTAL:NO /CETCOMPAT /PDB:"$out/chrix-host.pdb" /OUT:"$out/chrix.exe"
    if($LASTEXITCODE){throw 'native CLI build'}
}finally{Pop-Location}
Copy-Item -LiteralPath "$worker/chrix-job.dll" -Destination (Join-Path $out 'chrix-job.dll') -Force
Copy-Item -LiteralPath "$worker/chrix-owner.exe" -Destination (Join-Path $out 'chrix-owner.exe') -Force
if(Test-Path -LiteralPath "$worker/projfsbridge.dll"){Copy-Item -LiteralPath "$worker/projfsbridge.dll" -Destination (Join-Path $out 'projfsbridge.dll') -Force}
if(Test-Path -LiteralPath "$worker/cfbridge.dll"){Copy-Item -LiteralPath "$worker/cfbridge.dll" -Destination (Join-Path $out 'cfbridge.dll') -Force}

# ---- 5. Guest kernels (x64-host PE32+: amd64 descriptor machine 62, arm64 machine 183) ----
$kernelSrc=if($Kernel){Resolve-InputPath $Kernel $root}else{Join-Path $root '.work/product/x64/chrix-kernel.dll'}
$armKernelSrc=if($Arm64Kernel){Resolve-InputPath $Arm64Kernel $root}else{Join-Path $root '.work/product/worker/chrix-kernel.dll'}
Invoke-GuestKernelGates $out $kernelSrc $armKernelSrc ([bool]$Arm64Kernel)

# ---- 6. Guest images + asset manifests ----
$assetSpecs=@()
if($Assets -and $Assets.Count -gt 0){
    foreach($a in $Assets){
        $p=Resolve-InputPath $a $root
        if(Test-Path -LiteralPath $p -PathType Container){
            $found=$null
            foreach($rel in @('manifest.json','amd64/manifest.json','assets/manifest.json','assets/amd64/manifest.json')){
                $cand=Join-Path $p $rel
                if(Test-Path -LiteralPath $cand -PathType Leaf){$found=$cand;break}
            }
            if($found){$assetSpecs+=$found}else{
                Add-Missing 'assets' "no manifest.json found in $p" 'pass -Assets <manifest.json> or a directory containing manifest.json / amd64/manifest.json' $true
            }
        }elseif(Test-Path -LiteralPath $p -PathType Leaf){
            $assetSpecs+=$p
        }else{
            Add-Missing 'assets' "asset manifest not found: $a" 'pass -Assets <manifest.json> or an asset directory' $true
        }
    }
}else{
    $assetCandidates=@(
        (Join-Path $root '.work/w13-aot/amd64-assets-git/manifest.json'),
        (Join-Path $root '.work/f12-assets/manifest.json'),
        (Join-Path $root '.work/native-amd64-20261208/locked-workbench/manifest.json'),
        (Join-Path $root '.work/f01-assets/manifest.json'),
        (Join-Path $root '.work/w13-aot/bundle-v7/assets/amd64/manifest.json'),
        (Join-Path $root '.work/tier1-20261210/amd64-assets/manifest.json'),
        (Join-Path $root '.work/p12-bench/systemd-bundle/assets/amd64/manifest.json'),
        (Join-Path $root '.work/product/assets/amd64/manifest.json'),
        (Join-Path $root 'assets/amd64/manifest.json')
    )
    foreach($c in $assetCandidates){
        if(Test-Path -LiteralPath $c -PathType Leaf){$assetSpecs+=$c;break}
    }
    if($assetSpecs.Count -eq 0){
        $existingAssets=Join-Path $out 'assets/amd64/manifest.json'
        if(Test-Path -LiteralPath $existingAssets -PathType Leaf){
            Write-Host "[chrix-build] assets amd64 kept: $existingAssets"
        }else{
            Add-Missing 'assets/amd64/manifest.json' 'missing: no local native amd64 asset manifest found in default locations' 'build with: python tools/chrix-ubuntu-amd64.py --out <new dir> --cloud <signed cloud root> --zig <zig>; or pass -Assets <manifest.json>' $true
        }
    }
}
foreach($mf in $assetSpecs){Copy-AssetSet $mf $out}
if(-not (Test-Path -LiteralPath (Join-Path $out 'assets/manifest.json') -PathType Leaf) -and -not (Test-Path -LiteralPath (Join-Path $out 'assets/amd64/manifest.json') -PathType Leaf)){
    Add-Missing 'assets/manifest.json' 'missing ARM64 asset manifest (optional for native amd64 runtime)' 'pass the ARM64 assets manifest with -Assets when assembling a dual-arch runtime' $false
}

# ---- 7. AOT / DynJIT DLL (prebuilt, native Windows DynJIT default, or WSL offline AOT) ----
$destAot=Join-Path $out 'x64/chrix-aot.dll'
$destWorkerAot=Join-Path $out 'worker/chrix-aot.dll'
if($AotDll){
    $aotSrc=Resolve-InputPath $AotDll $root
    if(-not (Test-Path -LiteralPath $aotSrc -PathType Leaf)){
        Add-Missing 'x64/chrix-aot.dll' "prebuilt DLL not found: $AotDll" 'pass an existing chrix-aot.dll to -AotDll/-PrebuiltAotDll' $true
    }elseif(-not (Test-PeImage $aotSrc)){
        Add-Missing 'x64/chrix-aot.dll' "not a PE DLL: $aotSrc" 'pass a valid chrix-aot.dll built for ABI 2' $true
    }else{
        Copy-AotArtifacts $aotSrc $out
        Write-Host "[chrix-build] aot dll <- prebuilt $aotSrc (sha256=$(Get-Sha256 $aotSrc))"
    }
}elseif($SkipAot){
    if(Test-Path -LiteralPath $destAot -PathType Leaf){
        Write-Host "[chrix-build] aot dll kept (-SkipAot): $destAot"
    }else{
        Write-Host '[chrix-build] aot dll skipped (-SkipAot)'
    }
}else{
    $python=Get-Command python -ErrorAction SilentlyContinue
    if(-not $python){
        Add-Missing 'x64/chrix-aot.dll' 'python not found in PATH' 'install Python 3 or pass -AotDll <prebuilt chrix-aot.dll>' $true
    }else{
        # chrix_aot.py handles optional discovery and verification in one place.
        $proof=if($ProofManifest){Resolve-InputPath $ProofManifest $root}else{$null}
        if($proof -and -not (Test-Path -LiteralPath $proof -PathType Leaf)){
            Add-Missing 'x64/chrix-aot.dll' "proof manifest missing: $proof" 'pass an existing -ProofManifest or omit this option' $true
        }else{
            $aotSource=Get-Content -LiteralPath (Join-Path $root 'tools/aot/chrix_aot.py') -Raw
            $unsupported=@()
            if($IncdecJcc -and $aotSource -notmatch '--incdec-jcc'){$unsupported+='--incdec-jcc'}
            if($AluJcc -and $aotSource -notmatch '--alu-jcc'){$unsupported+='--alu-jcc'}
            if($SinglePage -and $aotSource -notmatch '--single-page'){$unsupported+='--single-page'}
            if($RuleStats -and $aotSource -notmatch '--rule-stats'){$unsupported+='--rule-stats'}
            if($unsupported.Count -gt 0){
                Add-Missing 'x64/chrix-aot.dll' ("chrix_aot.py does not implement: "+($unsupported -join ', ')) 'wait for the rule flag implementation or drop the flag / pass -AotDll <prebuilt>' $true
            }else{
                $hasElf=($Elf -and $Elf.Count -gt 0)
                $prefix=$LlvmPrefix
                if(-not $prefix -and $env:CHRIX_AOT_LLVM_PREFIX){$prefix=$env:CHRIX_AOT_LLVM_PREFIX}
                if($prefix){$prefix=$prefix.Trim()}
                $rootfs=if($env:CHRIX_AOT_ROOTFS){$env:CHRIX_AOT_ROOTFS.Trim()}else{''}
                # Offline ELF AOT, explicit rootfs/llvm-prefix and formal proof replay keep the WSL LLVM-22 path.
                # The default DynJIT-only package build uses the native Windows clang + lld-link toolchain (no WSL, no Z3, no profile).
                $useWsl=$hasElf -or [bool]$proof -or [bool]$prefix -or [bool]$rootfs
                $toolchainOk=$false
                $clangExe=''
                $lldExe=''
                $winToolchain=''
                if($useWsl -and ($Clang -or $LldLink -or $WindowsToolchain)){
                    Add-Missing 'x64/chrix-aot.dll' 'cannot combine -Clang/-LldLink/-WindowsToolchain with -Elf, -ProofManifest, -LlvmPrefix or CHRIX_AOT_ROOTFS' 'native Windows paths select the default DynJIT toolchain; omit them for the WSL LLVM-22 path' $true
                }elseif($useWsl){
                    if(-not $prefix -and -not $rootfs){
                        try{
                            $probe='for d in "$HOME/.cache"/chrix-*/prefix; do [ -x "$d/usr/lib/llvm-22/bin/clang" ] && [ -x "$d/usr/lib/llvm-22/bin/lld-link" ] && printf "%s\n" "$d"; done | sort | tail -n 1'
                            $detected=(& wsl -d Ubuntu-26.04 -- bash -lc $probe 2>$null | Select-Object -Last 1)
                            if($detected){$prefix=$detected.Trim()}
                        }catch{$prefix=''}
                    }
                    $wslPath=if($prefix){$prefix}else{$rootfs}
                    if(-not $wslPath){
                        Add-Missing 'x64/chrix-aot.dll' 'CHRIX_AOT_LLVM_PREFIX is not set and no WSL Ubuntu-26.04 LLVM-22 prefix was found' "set `$env:CHRIX_AOT_LLVM_PREFIX='/home/sushi/.cache/chrix-p60-llvm22/prefix' (unpacked LLVM 22 prefix in WSL Ubuntu-26.04) or pass -LlvmPrefix; offline ELF AOT keeps the WSL path" $true
                    }elseif(-not $wslPath.StartsWith('/')){
                        Add-Missing 'x64/chrix-aot.dll' "WSL toolchain path must be absolute: $wslPath" 'set CHRIX_AOT_LLVM_PREFIX/CHRIX_AOT_ROOTFS to an absolute /... path inside WSL Ubuntu-26.04' $true
                    }elseif($wslPath.Contains("'")){
                        Add-Missing 'x64/chrix-aot.dll' "WSL toolchain path contains an unsupported quote: $wslPath" 'use a plain absolute WSL path' $true
                    }else{
                        $defaultDistro=''
                        try{$defaultDistro=((& wsl -- bash -lc 'printf %s "$WSL_DISTRO_NAME"' 2>$null) -join '').Trim()}catch{$defaultDistro=''}
                        if($defaultDistro -ne 'Ubuntu-26.04'){
                            Add-Missing 'x64/chrix-aot.dll' "default WSL distro is '$defaultDistro' but chrix_aot.py invokes 'wsl --exec' (Ubuntu-26.04 required)" 'run: wsl --set-default Ubuntu-26.04' $true
                        }else{
                            $prefixRc=1
                            try{
                                & wsl -d Ubuntu-26.04 -- bash -lc "test -x '$wslPath/usr/lib/llvm-22/bin/clang' && test -x '$wslPath/usr/lib/llvm-22/bin/lld-link'"
                                $prefixRc=$LASTEXITCODE
                            }catch{$prefixRc=1}
                            if($prefixRc){
                                $kind=if($prefix){'LLVM 22 toolchain prefix'}else{'WSL LLVM-22 rootfs'}
                                Add-Missing 'x64/chrix-aot.dll' "$kind not found at $wslPath (need usr/lib/llvm-22/bin/clang and lld-link)" 'unpack Ubuntu LLVM 22 into WSL Ubuntu-26.04 and set CHRIX_AOT_LLVM_PREFIX/CHRIX_AOT_ROOTFS' $true
                            }else{$toolchainOk=$true}
                        }
                    }
                }else{
                    $tcCand=$WindowsToolchain
                    if(-not $tcCand -and $env:CHRIX_AOT_WINDOWS_TOOLCHAIN){$tcCand=$env:CHRIX_AOT_WINDOWS_TOOLCHAIN}
                    $winToolchainBin=''
                    if($tcCand){
                        $winToolchain=(Resolve-InputPath $tcCand.Trim() $root)
                        if((Test-Path -LiteralPath (Join-Path $winToolchain 'clang.exe') -PathType Leaf) -and (Test-Path -LiteralPath (Join-Path $winToolchain 'lld-link.exe') -PathType Leaf)){
                            $winToolchainBin=$winToolchain
                        }elseif((Test-Path -LiteralPath (Join-Path $winToolchain 'bin/clang.exe') -PathType Leaf) -and (Test-Path -LiteralPath (Join-Path $winToolchain 'bin/lld-link.exe') -PathType Leaf)){
                            $winToolchainBin=Join-Path $winToolchain 'bin'
                        }
                    }
                    $clangCand=$Clang
                    if(-not $clangCand -and $env:CHRIX_AOT_CLANG){$clangCand=$env:CHRIX_AOT_CLANG}
                    $lldCand=$LldLink
                    if(-not $lldCand -and $env:CHRIX_AOT_LLD_LINK){$lldCand=$env:CHRIX_AOT_LLD_LINK}
                    $clangExe=if($clangCand){$clangCand.Trim()}elseif($winToolchainBin){Join-Path $winToolchainBin 'clang.exe'}else{''}
                    $lldExe=if($lldCand){$lldCand.Trim()}elseif($winToolchainBin){Join-Path $winToolchainBin 'lld-link.exe'}else{''}
                    if(-not $clangExe){
                        $found=Get-Command clang.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
                        if(-not $found){$found=Get-Command clang -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1}
                        if($found){$clangExe=$found.Source}
                    }
                    if(-not $lldExe){
                        $found=Get-Command lld-link.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
                        if(-not $found){$found=Get-Command lld-link -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1}
                        if($found){$lldExe=$found.Source}
                    }
                    $badTool=''
                    $badKind=''
                    if($tcCand -and -not $winToolchainBin){$badTool='windows-toolchain';$badKind='missing'}
                    elseif(-not $clangExe){$badTool='clang';$badKind='missing'}
                    elseif(-not [IO.Path]::IsPathRooted($clangExe)){$badTool='clang';$badKind='relative'}
                    elseif(-not (Test-Path -LiteralPath $clangExe -PathType Leaf)){$badTool='clang';$badKind='missing'}
                    elseif(-not $lldExe){$badTool='lld-link';$badKind='missing'}
                    elseif(-not [IO.Path]::IsPathRooted($lldExe)){$badTool='lld-link';$badKind='relative'}
                    elseif(-not (Test-Path -LiteralPath $lldExe -PathType Leaf)){$badTool='lld-link';$badKind='missing'}
                    if($badTool){
                        if($badTool -eq 'windows-toolchain'){
                            Add-Missing 'x64/chrix-aot.dll' "Windows toolchain directory not found or missing clang.exe/lld-link.exe: $winToolchain" 'pass -WindowsToolchain <dir containing clang.exe and lld-link.exe, or its prefix with bin/>, or -Clang/-LldLink full paths (LLVM 22)' $true
                        }else{
                            $badValue=if($badTool -eq 'clang'){$clangExe}else{$lldExe}
                            $detail=if($badKind -eq 'relative'){"Windows $badTool path must be an absolute full path: $badValue"}else{"Windows $badTool not found (default DynJIT build uses native clang + lld-link, not WSL)"}
                            Add-Missing 'x64/chrix-aot.dll' $detail "pass -WindowsToolchain <LLVM 22 dir>, -Clang/-LldLink or set `$env:CHRIX_AOT_CLANG/`$env:CHRIX_AOT_LLD_LINK to the full path of clang.exe / lld-link.exe (LLVM 22), or add the LLVM bin directory to PATH" $true
                        }
                    }else{$toolchainOk=$true}
                }
                if($toolchainOk){
                    $workDir=if($AotWork){[IO.Path]::GetFullPath($AotWork)}else{Join-Path $root '.work/product/obj/aot'}
                    $null=[IO.Directory]::CreateDirectory($workDir)
                    $aotArgs=@("$root/tools/aot/chrix_aot.py")
                    $elfMissing=$false
                    if($hasElf){
                        foreach($e in $Elf){
                            $ep=Resolve-InputPath $e $root
                            if(-not (Test-Path -LiteralPath $ep -PathType Leaf)){
                                Add-Missing 'x64/chrix-aot.dll' "ELF input not found: $e" 'pass existing x86-64 ELF files to -Elf' $true
                                $elfMissing=$true
                            }
                            $aotArgs+=@('--elf',$ep)
                        }
                    }else{
                        $aotArgs+='--dynjit-only'
                    }
                    if(-not $elfMissing){
                        $aotArgs+=@('--release','--architectural-steps','--work',$workDir,'--out',$destAot)
                        if($proof){
                            $aotArgs+=@('--proof-manifest',$proof)
                        }else{
                            # Package-level builds never run Z3 proof replay or profile instrumentation.
                            $aotArgs+='--no-proof'
                        }
                        if(-not $NoIncdecJcc){$aotArgs+='--incdec-jcc'}
                        if(-not $NoAluJcc){$aotArgs+='--alu-jcc'}
                        if($SinglePage){$aotArgs+='--single-page'}
                        if($RuleStats){$aotArgs+='--rule-stats'}
                        $prevPrefix=$env:CHRIX_AOT_LLVM_PREFIX
                        if($useWsl -and $prefix){$env:CHRIX_AOT_LLVM_PREFIX=$prefix}
                        if($useWsl -and -not $prefix -and $rootfs){$aotArgs+=@('--rootfs',$rootfs)}
                        if(-not $useWsl){
                            if($winToolchain){$aotArgs+=@('--windows-toolchain',$winToolchain)}
                            $aotArgs+=@('--clang',$clangExe,'--lld-link',$lldExe)
                        }
                        $aotRc=1
                        try{
                            & python @aotArgs
                            $aotRc=$LASTEXITCODE
                        }finally{
                            if($useWsl -and $prefix){
                                if($null -eq $prevPrefix){Remove-Item Env:CHRIX_AOT_LLVM_PREFIX -ErrorAction SilentlyContinue}else{$env:CHRIX_AOT_LLVM_PREFIX=$prevPrefix}
                            }
                        }
                        if($aotRc){
                            Add-Missing 'x64/chrix-aot.dll' "chrix_aot.py failed (exit $aotRc)" 'see AOT output above; fix proof/toolchain or pass -AotDll <prebuilt>' $true
                        }elseif(-not (Test-Path -LiteralPath $destAot -PathType Leaf)){
                            Add-Missing 'x64/chrix-aot.dll' "chrix_aot.py reported success but $destAot is missing" 'check the AOT log and output path' $true
                        }else{
                            Copy-AotArtifacts $destAot $out
                            Write-Host "[chrix-build] aot dll built: $destAot (sha256=$(Get-Sha256 $destAot))"
                        }
                    }
                }
            }
        }
    }
}

# ---- 8. Summary ----
Write-Host "[chrix-build] runtime: $out"
if($missing.Count -eq 0){
    Write-Host '[chrix-build] complete: CLI, Worker, native DLLs, kernels, assets and AOT DLL assembled'
}else{
    Write-Host "[chrix-build] missing ($($missing.Count)):"
    foreach($m in $missing){
        $sev=if($m.Required){'required'}else{'optional'}
        Write-Host ("  - [{0}] {1}: {2}" -f $sev,$m.Component,$m.Detail)
        if($m.Hint){Write-Host ("      hint: {0}" -f $m.Hint)}
    }
}
$requiredMissing=@($missing | Where-Object {$_.Required})
if($requestedFailure -or ($RequireComplete -and $requiredMissing.Count -gt 0)){
    $names=@($requiredMissing | ForEach-Object {$_.Component})
    throw ("missing required runtime components: "+($names -join ', '))
}
