param([switch]$WithNetwork,[string]$Out)
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if(!$Out){$Out=Join-Path $root '.work/product'}
$out=[IO.Directory]::CreateDirectory($Out).FullName
$worker=Join-Path $out 'worker'
& "$root/native/g3/build.ps1" -Out $worker
if($WithNetwork){Push-Location -LiteralPath "$root/native/g3/net";try{& go build -mod=readonly -trimpath -o "$worker/chrix-net.exe" .;if($LASTEXITCODE){throw 'network helper build'}}finally{Pop-Location}}
$pkgCache="$env:USERPROFILE\.nuget\packages"
if(Test-Path -LiteralPath "$pkgCache\microsoft.netcore.app.crossgen2.win-x64"){
    & dotnet publish "$root/product/Chrix.csproj" -c Release -r win-x64 --no-self-contained -p:PublishReadyToRun=true -p:NuGetAudit=false --source $pkgCache --artifacts-path "$root/.work/product/obj/broker" -o $out --nologo
}else{
    & dotnet build "$root/product/Chrix.csproj" -c Release --artifacts-path "$root/.work/product/obj/broker" -o $out --nologo
}
if($LASTEXITCODE){throw 'broker build'}
if(-not (Get-Command cl.exe -ErrorAction SilentlyContinue)){
    $vswhere="${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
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
