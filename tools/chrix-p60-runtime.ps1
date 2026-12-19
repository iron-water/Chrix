param(
    [string]$Out,
    [switch]$WithNetwork,
    [switch]$Offline,
    [Alias('PrebuiltAotDll')][string]$AotDll,
    [string]$ProofManifest,
    [switch]$IncdecJcc,
    [switch]$AluJcc,
    [switch]$SinglePage,
    [switch]$RuleStats,
    [string[]]$Elf,
    [string]$LlvmPrefix,
    [string]$Kernel,
    [string]$Arm64Kernel,
    [string[]]$Assets,
    [string]$AotWork,
    [switch]$SkipAot,
    [switch]$AllowIncomplete
)
# P6.0 one-click product runtime builder for the native amd64 runtime
# (default: .work/p60/runtime). It delegates the actual build to
# tools/chrix-build.ps1, then verifies the assembled runtime layout expected by
# the product CLI/Worker, tests/perf-matrix and the AOT/cache broker tests:
#   chrix.exe + chrix.dll + worker/* + x64/chrix-kernel.dll
#   + x64/chrix-aot.dll (+ worker/chrix-aot.dll) + assets/amd64/manifest.json
# Missing required pieces are listed explicitly and make this script exit
# non-zero unless -AllowIncomplete is passed. Offline by default; no downloads.
# The runtime keeps existing product behavior and multi-core (SMP kernel and
# normal --cpus handling are untouched).
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if(!$Out){$Out=Join-Path $root '.work/p60/runtime'}
$out=[IO.Directory]::CreateDirectory($Out).FullName
if($Offline -and $WithNetwork){throw '-Offline and -WithNetwork are mutually exclusive'}

$env:DOTNET_CLI_TELEMETRY_OPTOUT='1'
$env:DOTNET_NOLOGO='1'
$env:DOTNET_SKIP_FIRST_TIME_EXPERIENCE='1'
$env:GOPROXY='off'
$env:GOSUMDB='off'
$env:GOTOOLCHAIN='local'
$env:GOWORK='off'

$buildArgs=@{ Out=$Out }
if($WithNetwork){$buildArgs.WithNetwork=$true}
if($Offline){$buildArgs.Offline=$true}
if($AotDll){$buildArgs.AotDll=$AotDll}
if($ProofManifest){$buildArgs.ProofManifest=$ProofManifest}
if($IncdecJcc){$buildArgs.IncdecJcc=$true}
if($AluJcc){$buildArgs.AluJcc=$true}
if($SinglePage){$buildArgs.SinglePage=$true}
if($RuleStats){$buildArgs.RuleStats=$true}
if($Elf){$buildArgs.Elf=$Elf}
if($LlvmPrefix){$buildArgs.LlvmPrefix=$LlvmPrefix}
if($Kernel){$buildArgs.Kernel=$Kernel}
if($Arm64Kernel){$buildArgs.Arm64Kernel=$Arm64Kernel}
if($Assets){$buildArgs.Assets=$Assets}
if($AotWork){$buildArgs.AotWork=$AotWork}
if($SkipAot){$buildArgs.SkipAot=$true}

& "$root/tools/chrix-build.ps1" @buildArgs

$missing=New-Object System.Collections.Generic.List[object]
function Add-P60Missing {
    param([string]$Component,[string]$Detail,[string]$Hint='',[bool]$Required=$true)
    $missing.Add([pscustomobject]@{Component=$Component;Detail=$Detail;Hint=$Hint;Required=$Required}) | Out-Null
}
function Get-Sha256([string]$Path) {
    return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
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
function Require-File([string]$Rel,[string]$Label){
    $path=Join-Path $out $Rel
    if(-not (Test-Path -LiteralPath $path -PathType Leaf)){
        Add-P60Missing $Rel "missing $Label" 'run tools/chrix-build.ps1 (or pass the matching -Kernel/-Assets/-AotDll inputs) and retry' $true
        return $null
    }
    if((Get-Item -LiteralPath $path).Length -le 0){
        Add-P60Missing $Rel "$Label is empty" 'rebuild the component' $true
        return $null
    }
    return $path
}

$cli=Require-File 'chrix.exe' 'native CLI'
$broker=Require-File 'chrix.dll' 'managed broker'
$workerExe=Require-File 'worker/Chrix.Worker.exe' 'Worker host'
$workerDll=Require-File 'worker/Chrix.Worker.dll' 'Worker managed assembly'
$shim=Require-File 'worker/chrix-device-shim.dll' 'device shim DLL'
$x64Kernel=Join-Path $out 'x64/chrix-kernel.dll'
$armKernel=Join-Path $out 'worker/chrix-kernel.dll'
$aotX64=Join-Path $out 'x64/chrix-aot.dll'
$aotWorker=Join-Path $out 'worker/chrix-aot.dll'

# x64 guest kernel (required for the native amd64 runtime)
if(-not (Test-Path -LiteralPath $x64Kernel -PathType Leaf)){
    Add-P60Missing 'x64/chrix-kernel.dll' 'missing amd64 guest kernel' 'build with: wsl -d Ubuntu-26.04 --cd <repo> --exec env CHRIX_ISA=amd64 bash tools/chrix-kernel.sh; or pass -Kernel <chrix-kernel.dll>' $true
}else{
    $mach=Get-PeMachine $x64Kernel
    if($mach -ne 0x8664){
        Add-P60Missing 'x64/chrix-kernel.dll' "not an amd64 guest kernel (PE machine 0x$($mach.ToString('x')))" 'pass a kernel built with CHRIX_ISA=amd64' $true
    }
}

# AOT / DynJIT DLLs (x64 and worker copies must match)
foreach($pair in @(@('x64/chrix-aot.dll',$aotX64),@('worker/chrix-aot.dll',$aotWorker))){
    $rel=$pair[0]; $path=$pair[1]
    if(-not (Test-Path -LiteralPath $path -PathType Leaf)){
        Add-P60Missing $rel 'missing AOT/DynJIT DLL' 'build with chrix_aot.py --release --proof-manifest <proof> (or pass -AotDll <prebuilt chrix-aot.dll>)' $true
    }elseif((Get-PeMachine $path) -eq 0){
        Add-P60Missing $rel 'not a PE DLL' 'rebuild the AOT DLL or pass a valid -AotDll' $true
    }
}
if((Test-Path -LiteralPath $aotX64 -PathType Leaf) -and (Test-Path -LiteralPath $aotWorker -PathType Leaf)){
    if((Get-Sha256 $aotX64) -ne (Get-Sha256 $aotWorker)){
        Add-P60Missing 'worker/chrix-aot.dll' 'differs from x64/chrix-aot.dll' 'rerun tools/chrix-build.ps1 so both copies are refreshed together' $true
    }
}

# Native amd64 assets (manifest + Initrd/Root/Blank images with matching hashes)
$amd64Manifest=Join-Path $out 'assets/amd64/manifest.json'
if(-not (Test-Path -LiteralPath $amd64Manifest -PathType Leaf)){
    Add-P60Missing 'assets/amd64/manifest.json' 'missing native amd64 assets manifest' 'build with: python tools/chrix-ubuntu-amd64.py --out <new dir> --cloud <signed cloud root> --zig <zig>; or pass -Assets <manifest.json>' $true
}else{
    try{
        $m=Get-Content -LiteralPath $amd64Manifest -Raw | ConvertFrom-Json
        if($m.PSObject.Properties.Name -contains 'Architecture' -and [string]$m.Architecture -ne 'amd64'){
            Add-P60Missing 'assets/amd64/manifest.json' "manifest Architecture is '$($m.Architecture)', expected amd64" 'pass the native amd64 assets manifest' $true
        }
        foreach($key in @('Initrd','Root','Blank')){
            if(-not ($m.PSObject.Properties.Name -contains $key)){
                Add-P60Missing "assets/amd64/manifest.json" "manifest missing $key" 'use a complete native amd64 asset set' $true
                continue
            }
            $name=[string]$m.$key
            if(!$name -or [IO.Path]::GetFileName($name) -ne $name){
                Add-P60Missing "assets/amd64/$key" "unsafe asset filename '$name'" 'asset names must be plain filenames' $true
                continue
            }
            $file=Join-Path (Split-Path -Parent $amd64Manifest) $name
            if(-not (Test-Path -LiteralPath $file -PathType Leaf)){
                Add-P60Missing "assets/amd64/$name" "missing $key image" 'provide the image next to assets/amd64/manifest.json' $true
                continue
            }
            $shaKey=$key+'Sha'
            if($m.PSObject.Properties.Name -contains $shaKey){
                $want=([string]$m.$shaKey).ToLowerInvariant()
                if($want){
                    $got=Get-Sha256 $file
                    if($got -ne $want){
                        Add-P60Missing "assets/amd64/$name" "SHA-256 mismatch (manifest $want, file $got)" 'rebuild the asset set or pass matching manifest/images' $true
                    }
                }
            }
        }
    }catch{
        Add-P60Missing 'assets/amd64/manifest.json' "unreadable manifest: $($_.Exception.Message)" 'provide a valid manifest.json' $true
    }
}

# Optional product/runtime pieces (reported, not blocking an amd64 runtime)
if(-not (Test-Path -LiteralPath $armKernel -PathType Leaf)){
    Add-P60Missing 'worker/chrix-kernel.dll' 'missing arm64 guest kernel (optional for native amd64 runtime)' 'build with: wsl -d Ubuntu-26.04 --cd <repo> --exec bash tools/chrix-kernel.sh; or pass -Arm64Kernel' $false
}elseif((Get-PeMachine $armKernel) -ne 0xAA64){
    Add-P60Missing 'worker/chrix-kernel.dll' 'not an arm64 guest kernel (optional for native amd64 runtime)' 'pass a kernel built with CHRIX_ISA=arm64' $false
}
foreach($opt in @('worker/chrix-net.exe','chrix-job.dll','chrix-owner.exe','projfsbridge.dll','cfbridge.dll','assets/manifest.json')){
    if(-not (Test-Path -LiteralPath (Join-Path $out $opt) -PathType Leaf)){
        Add-P60Missing $opt 'optional runtime file not present' 'use -WithNetwork for chrix-net.exe; ARM64 assets are only needed for dual-arch runtimes' $false
    }
}

# ---- Summary ----
Write-Host "[chrix-p60-runtime] runtime: $out"
foreach($item in @(
    @('chrix.exe',$cli),@('chrix.dll',$broker),@('worker/Chrix.Worker.exe',$workerExe),
    @('worker/Chrix.Worker.dll',$workerDll),@('worker/chrix-device-shim.dll',$shim),
    @('x64/chrix-kernel.dll',$x64Kernel),@('worker/chrix-kernel.dll',$armKernel),
    @('x64/chrix-aot.dll',$aotX64),@('worker/chrix-aot.dll',$aotWorker),
    @('assets/amd64/manifest.json',$amd64Manifest)
)){
    $path=$item[1]
    if($path -and (Test-Path -LiteralPath $path -PathType Leaf)){
        Write-Host ("  {0} sha256={1}" -f $item[0],(Get-Sha256 $path))
    }
}
$aotMeta=Join-Path $out 'x64/chrix-aot.json'
if(Test-Path -LiteralPath $aotMeta -PathType Leaf){
    try{
        $aj=Get-Content -LiteralPath $aotMeta -Raw | ConvertFrom-Json
        $proof=''
        if($aj.PSObject.Properties.Name -contains 'arithmeticProof' -and $aj.arithmeticProof){
            $proof=[string]$aj.arithmeticProof.manifestSha256
        }
        Write-Host ("[chrix-p60-runtime] aot: mode={0} buildId={1} proof={2} incdecJcc={3} aluJcc={4} singlePage={5} ruleStats={6}" -f $aj.mode,$aj.buildId,$proof,$aj.incdecJcc,$aj.aluJcc,$aj.singlePage,$aj.ruleStats)
    }catch{}
}
$required=@($missing | Where-Object {$_.Required})
$optional=@($missing | Where-Object {-not $_.Required})
if($required.Count -gt 0){
    Write-Host "[chrix-p60-runtime] blocked; missing required ($($required.Count)):"
    foreach($m in $required){
        Write-Host ("  - {0}: {1}" -f $m.Component,$m.Detail)
        if($m.Hint){Write-Host ("      hint: {0}" -f $m.Hint)}
    }
}
if($optional.Count -gt 0){
    Write-Host "[chrix-p60-runtime] optional missing ($($optional.Count)):"
    foreach($m in $optional){
        Write-Host ("  - {0}: {1}" -f $m.Component,$m.Detail)
    }
}
if($required.Count -gt 0){
    if($AllowIncomplete){
        Write-Host '[chrix-p60-runtime] incomplete runtime kept (-AllowIncomplete)'
    }else{
        $names=@($required | ForEach-Object {$_.Component})
        throw ("P60 runtime incomplete: "+($names -join ', '))
    }
}else{
    Write-Host ("[chrix-p60-runtime] READY: {0} (product behavior and multi-core/SMP runtime unchanged)" -f $out)
    Write-Host ("[chrix-p60-runtime] perf-matrix: python -B tests/perf-matrix/run.py --runtime `"{0}`" --assets `"{1}`"" -f $out,$amd64Manifest)
}
