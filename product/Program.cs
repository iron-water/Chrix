// SPDX-License-Identifier: GPL-2.0-or-later
using System.Security.Cryptography;
using System.Text.Json;
namespace Chrix.Product;
internal static class Program
{
    internal static string Runtime=>Path.GetFullPath(Environment.GetEnvironmentVariable("CHRIX_RUNTIME")??Path.Combine(AppContext.BaseDirectory,"worker"));
    internal static string Hash(string file){using var f=File.OpenRead(file);return Convert.ToHexString(SHA256.HashData(f)).ToLowerInvariant();}
    static bool ParseDiskCache(string v)=>v switch{"durable"=>false,"unsafe"=>true,_=>throw new ArgumentException("disk-cache must be durable or unsafe")};
    static uint ParseAutoOrUint(string v,out bool isAuto){if(v.Equals("auto",StringComparison.OrdinalIgnoreCase)){isAuto=true;return 0u;}isAuto=false;return uint.Parse(v);}
    internal static int Main(string[] a){try{
        if(a.Length>0&&a[0]=="--internal-runtime-owner")return RuntimeOwner.Serve(a);
        if(a.Length==0||a[0] is "--help" or "help")Console.WriteLine("Native amd64: create NAME restricted --arch amd64 --offline; start NAME interp|jit [--init chrix|systemd]. Uses assets/amd64/manifest.json; CHRIX_ASSETS can select a matching local build.");
        if(a.Length==0||a[0] is "--help" or "help")Console.WriteLine("chrix pkg NAME install-local TRUSTED.deb|SIGNED.apk (inside the selected guest, no implicit repository access)");
        if(a.Length==0||a[0] is "--help" or "help")Console.WriteLine("chrix distro list | distro add alpine|debian IMAGE.erofs\nchrix create NAME [trusted|restricted] [--distro default|alpine|debian] [--offline]\nchrix run NAME [--abi native|amd64|i386] -- /GUEST/PROGRAM [ARG ...]\nchrix service NAME define UNIT [--autostart] [--cwd /DIR] -- /GUEST/PROGRAM [ARG ...]\nchrix service NAME list | start|status|restart|stop|logs|remove UNIT");
        if(a.Length==0||a[0] is "--help" or "help")Console.WriteLine("chrix shell NAME [--detach-key none|ctrl-]|0x01..0x1f] (raw VT guest PTY; Ctrl+] passes through by default)\nchrix run NAME [--cwd /DIR] [--stdin] [--timeout SECONDS] -- /PROGRAM [ARG ...]\nchrix upload NAME HOST_FILE /GUEST/NEW_FILE | chrix download NAME /GUEST/FILE NEW_HOST_FILE (streamed, up to 1 GiB)");
        if(a.Length>0&&a[0] is "--help" or "help")Console.WriteLine("chrix mount NAME [--backend auto|projfs|cloudfiles] [--guest-root /DIR] [--root DIR] [--start] [--foreground] | chrix mount | chrix unmount NAME | chrix workspace NAME\nchrix projfs-mount NAME [--backend auto|projfs|cloudfiles] [--guest-root /root/workspace] [--mount-dir DIR]\nchrix host-info | setup-admin [--status|--dry-run|--apply] [--devdrive|--attach-existing VHDX|--detach-devdrive VHDX|--no-auto-mount|--enable-projfs|--defender-exclusions|--grant-large-pages|--grant-symlink|--grant-priority|--grant-manage-volume]\nchrix admin-cache init|status|list|publish|resolve|verify-file|warm|serve|install-service|uninstall-service [--warm-pool N] [--warm-cache] | admin-net inspect [--net-wintun] | etw status|capture|analyze\nchrix ssh key|enable|config|proxy|status NAME [--port N] [--proxy] [--export NEW_DIR] [--strict|--accept-new]\nchrix storage status NAME | chrix storage grow NAME --size 2G | chrix vscode prep|status NAME [--commit ID] [--tar FILE] [--no-prewarm]");
        if(a.Length<1||a[0] is "--help" or "help"){Console.WriteLine("chrix create|configure NAME [trusted|restricted] [--offline] [--cpus N|auto] [--ram M|auto] [--share-ro DIR|--share-rw DIR] [--forward IP:PORT=GUESTPORT] [--disk-size 2G]\nchrix list | start NAME [interp|jit] [--observe] [--cpus N|auto] [--ram M|auto] [--large-pages] [--gc-large-pages] [--cpu-affinity pcores|0xMASK] [--priority normal|above-normal|high] [--cpu-cap-pct N] [--net-fast] [--net-wintun] [--allow-non-loopback-forward] [--disk-cache durable|unsafe] [--admin-firewall] [--admin-opt-in] [--etw-dir DIR] [--shared-aot NAME] | exec NAME COMMAND [--timeout SECONDS] | stop NAME\nchrix revoke NAME share|network|observe | observe NAME | resize NAME COLSxROWS\nchrix put NAME HOST_FILE /GUEST/PATH | get NAME /GUEST/PATH NEW_HOST_FILE\nchrix fork SOURCE NEW | snapshot NAME LABEL | restore SOURCE LABEL NEW\nchrix export NAME LABEL NEW_ARCHIVE | import ARCHIVE NEW | mcp [NAME]\nchrix desktop NAME | open NAME explorer|code\nchrix boot INITRD SHA256 CMDLINE RAM {interp|jit} [--arch arm64|amd64] [--lower FILE SHA256 --upper overlay.ext4] [--disk-cache durable|unsafe] [--share-ro DIR|--share-rw DIR] [--offline] [--forward IP:PORT=GUESTPORT] [--allow-non-loopback-forward]");return a.Length==0?2:0;}
        int Emit(object o){Console.WriteLine(JsonSerializer.Serialize(o,Workspace.Json));return 0;}
        if(a[0] is "host-info" or "capabilities" or "tier"){
            string? homeOvr=null,pipeOvr=null,cacheOvr=null;
            for(int i=1;i<a.Length;i++)switch(a[i]){case "--home":homeOvr=a[++i];break;case "--pipe":pipeOvr=a[++i];break;case "--shared-cache":cacheOvr=a[++i];break;default:throw new ArgumentException("unknown host-info option");}
            return Emit(HostCapabilities.Probe(homeOvr,pipeOvr,cacheOvr));
        }
        if(a[0]=="setup-admin"){
            bool statusOnly=a.Length==1,dryRun=false,apply=false,devDrive=false,enableProjFs=false,defExcl=false,revDef=false,grantLp=false,revLp=false,grantSym=false,revSym=false,noAutoMount=false,grantPrio=false,revPrio=false,grantMv=false,revMv=false;
            string? vhdx=null,attachVhdx=null,detachVhdx=null,mountTarget=null,targetUser=null,homeDir=null;int sizeGiB=16;
            for(int i=1;i<a.Length;i++)switch(a[i]){
                case "--status":statusOnly=true;break;
                case "--dry-run":dryRun=true;break;
                case "--apply":apply=true;break;
                case "--all":devDrive=enableProjFs=defExcl=grantLp=grantSym=grantPrio=true;break;
                case "--devdrive":devDrive=true;break;
                case "--no-auto-mount":noAutoMount=true;break;
                case "--vhdx":vhdx=a[++i];break;
                case "--attach-existing":attachVhdx=a[++i];break;
                case "--detach-devdrive":detachVhdx=a[++i];break;
                case "--size-gb":sizeGiB=int.Parse(a[++i]);break;
                case "--mount":mountTarget=a[++i];break;
                case "--enable-projfs":enableProjFs=true;break;
                case "--defender-exclusions":defExcl=true;break;
                case "--revert-defender-exclusions":revDef=true;break;
                case "--grant-large-pages":grantLp=true;break;
                case "--revoke-large-pages":revLp=true;break;
                case "--grant-symlink":grantSym=true;break;
                case "--revoke-symlink":revSym=true;break;
                case "--grant-priority":grantPrio=true;break;
                case "--revoke-priority":revPrio=true;break;
                case "--grant-manage-volume":grantMv=true;break;
                case "--revoke-manage-volume":revMv=true;break;
                case "--user":targetUser=a[++i];break;
                case "--home":homeDir=a[++i];break;
                default:throw new ArgumentException("unknown setup-admin option: "+a[i]);
            }
            return Emit(AdminSetup.Run(new(statusOnly,dryRun,apply,devDrive,vhdx,attachVhdx,detachVhdx,sizeGiB,mountTarget,enableProjFs,defExcl,revDef,grantLp,revLp,grantSym,revSym,targetUser,homeDir,noAutoMount,grantPrio,revPrio,grantMv,revMv)));
        }
        if(a[0]=="projfs-mount"&&a.Length>=2){
            string backend="auto",guestRoot="/root/workspace";string? mountDir=null;bool verbose=false;
            for(int i=2;i<a.Length;i++)switch(a[i]){
                case "--backend":backend=a[++i];break;
                case "--guest-root":guestRoot=a[++i];break;
                case "--mount-dir":case "--root":mountDir=a[++i];break;
                case "--verbose":verbose=true;break;
                default:throw new ArgumentException("unknown projfs-mount option: "+a[i]);
            }
            return ExplorerMount.Mount(a[1],guestRoot,mountDir,backend,verbose);
        }
        if(a[0]=="admin-cache"&&a.Length>=2){
            string sub=a[1];string? croot=null,cpipe=null,wRuntime=null,wAot=null,wKind=null,wName=null;string arch="amd64";int warmPool=0;bool warmCache=false;
            if(sub=="init"){for(int i=2;i<a.Length;i++)if(a[i]=="--root")croot=a[++i];else throw new ArgumentException("unknown option");return Emit(SharedCacheService.Init(croot));}
            if(sub is "status" or "list"){for(int i=2;i<a.Length;i++)switch(a[i]){case "--root":croot=a[++i];break;case "--pipe":cpipe=a[++i];break;default:throw new ArgumentException("unknown option");}return Emit(SharedCacheService.StatusOrList(sub,croot,cpipe));}
            if(sub=="publish"&&a.Length>=5){string kind=a[2],cname=a[3],src=a[4];for(int i=5;i<a.Length;i++)switch(a[i]){case "--arch":arch=a[++i];break;case "--root":croot=a[++i];break;default:throw new ArgumentException("unknown option");}return Emit(SharedCacheService.Publish(kind,cname,src,arch,croot));}
            if(sub=="resolve"&&a.Length>=4){string kind=a[2],q=a[3];for(int i=4;i<a.Length;i++)switch(a[i]){case "--arch":arch=a[++i];break;case "--pipe":cpipe=a[++i];break;default:throw new ArgumentException("unknown option");}return Emit(SharedCacheService.RequestPipe(new{op="resolve",kind,query=q,arch},cpipe));}
            if(sub=="verify-file"&&a.Length>=4){string fpath=a[2],sha=a[3];for(int i=4;i<a.Length;i++)if(a[i]=="--pipe")cpipe=a[++i];else throw new ArgumentException("unknown option");return Emit(SharedCacheService.RequestPipe(new{op="verify-file",path=Path.GetFullPath(fpath),expectedSha256=sha},cpipe,15000));}
            if(sub=="warm"){for(int i=2;i<a.Length;i++)switch(a[i]){case "--kind":wKind=a[++i];break;case "--name":wName=a[++i];break;case "--root":croot=a[++i];break;case "--pipe":cpipe=a[++i];break;default:throw new ArgumentException("unknown option");}return Emit(SharedCacheService.Warm(wKind,wName,croot,cpipe));}
            if(sub=="serve"){for(int i=2;i<a.Length;i++)switch(a[i]){case "--root":croot=a[++i];break;case "--pipe":cpipe=a[++i];break;case "--warm-pool":warmPool=int.Parse(a[++i]);break;case "--warm-runtime":wRuntime=a[++i];break;case "--warm-aot":wAot=a[++i];break;case "--warm-cache":warmCache=true;break;default:throw new ArgumentException("unknown option");}using var cts=new CancellationTokenSource();Console.CancelKeyPress+=(_,e)=>{e.Cancel=true;cts.Cancel();};return SharedCacheService.ServeForeground(croot,cpipe,cts.Token,warmPool,wRuntime,wAot,warmCache);}
            if(sub=="--service-run"){for(int i=2;i<a.Length;i++)switch(a[i]){case "--root":croot=a[++i];break;case "--pipe":cpipe=a[++i];break;default:throw new ArgumentException("unknown option");}return SharedCacheService.RunAsWindowsService(croot,cpipe);}
            if(sub is "install-service" or "uninstall-service"){for(int i=2;i<a.Length;i++)switch(a[i]){case "--root":croot=a[++i];break;case "--pipe":cpipe=a[++i];break;default:throw new ArgumentException("unknown option");}return Emit(SharedCacheService.InstallOrUninstallService(sub=="install-service",croot,cpipe));}
            throw new ArgumentException("unknown admin-cache action");
        }
        if(a[0]=="admin-net"&&a.Length>=2&&a[1]=="inspect"){
            List<string> fws=[];bool fast=false,fw=false,optIn=false,winTun=false,allowNonLoopback=false;
            for(int i=2;i<a.Length;i++)switch(a[i]){case "--forward":fws.Add(a[++i]);break;case "--net-fast":fast=true;break;case "--net-wintun":winTun=true;break;case "--admin-firewall":fw=true;break;case "--admin-opt-in":optIn=true;break;case "--allow-non-loopback-forward":allowNonLoopback=true;break;default:throw new ArgumentException("unknown admin-net option");}
            return Emit(AdminNetworkScope.Inspect(fws.ToArray(),fast,fw,optIn,winTun,allowNonLoopback));
        }
        if(a[0]=="etw"&&a.Length>=2){
            if(a[1]=="status")return Emit(AdminEtwSession.Status());
            if(a[1]=="analyze"&&a.Length==3)return Emit(AdminEtwSession.AnalyzeRedacted(a[2]));
            if(a[1]=="capture"){int secs=3;string outDir=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"Chrix","etw");bool fallback=false;string etwProf="full";
                for(int i=2;i<a.Length;i++)switch(a[i]){case "--seconds":secs=Math.Clamp(int.Parse(a[++i]),1,60);break;case "--out":outDir=a[++i];break;case "--profile":etwProf=a[++i];break;case "--fallback-observe":fallback=true;break;default:throw new ArgumentException("unknown etw option");}
                var caps=HostCapabilities.Probe();
                if(!caps.IsElevated&&!caps.HasSystemProfilePrivilege&&fallback)return Emit(new{mode="fallback-userspace",authorizedForKernelEtw=false,note="Kernel ETW unavailable without elevation/SeSystemProfilePrivilege; use --observe on running instances."});
                using var s=AdminEtwSession.Start(outDir,"cli",profile:etwProf);Thread.Sleep(secs*1000);return Emit(s.StopAndWriteRedactedSummary(new{source="cli-capture",seconds=secs}));}
            throw new ArgumentException("unknown etw action");
        }
        if(a[0]=="distro"&&a.Length==2&&a[1]=="list")return Emit(DistroImages.List());
        if(a[0]=="distro"&&a.Length==4&&a[1]=="add")return Emit(DistroImages.Register(a[2],a[3]));
        if(a[0]=="distro"&&a.Length>=3&&a[1]=="index"){string img=a[2],name="custom",arch="arm64",fmt="erofs";int chunk=262144;string? outFile=null;for(int i=3;i<a.Length;i++)switch(a[i]){case "--name":name=a[++i];break;case "--arch":arch=a[++i];break;case "--format":fmt=a[++i];break;case "--chunk-size":chunk=int.Parse(a[++i]);break;case "--out":outFile=a[++i];break;default:throw new ArgumentException("unknown distro index option");}var m=RangeImageStore.BuildIndex(img,name,arch,fmt,chunk,outFile);return Emit(new{m.Name,m.Architecture,m.Format,m.Bytes,m.ChunkSize,chunks=m.Chunks.Length,m.Sha256,output=outFile});}
        if(a[0]=="distro"&&a.Length==5&&a[1]=="add-range"&&a[3]=="--url")return Emit(RangeImageStore.Register(a[2],a[4]));
        if(a[0]=="distro"&&a.Length is 2 or 3&&a[1]=="range-status")return Emit(RangeImageStore.Status(a.Length==3?a[2]:null));
        if(a[0]=="distro"&&a.Length==5&&a[1]=="range-read"){using var rb=RangeImageStore.OpenBlock(a[2]);long off=long.Parse(a[3]);int len=int.Parse(a[4]);if(len is <=0 or >4*1024*1024)throw new ArgumentException("read length 1..4 MiB");byte[] buf=new byte[len];rb.Read(off,buf);return Emit(new{offset=off,length=len,sha256=Convert.ToHexStringLower(SHA256.HashData(buf)),fetchedChunks=rb.FetchedChunks,cacheHits=rb.CacheHitChunks,fetchedBytes=rb.FetchedBytes,sparse=rb.IsSparseFile});}
        if(a[0]=="run")return GuestProgram.Cli(a);
        if(a[0]=="pkg"&&a.Length==4&&a[2]=="install-local")return GuestPackage.Install(a[1],a[3]);
        if(a[0]=="service"&&a.Length>=3){if(a[2] is not ("define" or "list" or "start" or "status" or "restart" or "stop" or "logs" or "remove"))throw new ArgumentException("unknown service action");var r=Workspace.Call(a[1],GuestProgram.Pack("/usr/local/lib/chrix/service",a[2..],"/",[],60));var parts=GuestProgram.Split(r);Console.OpenStandardOutput().Write(parts.Out);Console.OpenStandardError().Write(parts.Err);return r.Exit;}
        if(a[0]=="shell"&&(a.Length==2||a.Length==4&&a[2]=="--detach-key"))return GuestTerminal.ConsoleSession(a[1],a.Length==4?GuestTerminal.ParseDetachKey(a[3]):null);
        if(a[0]=="session"&&a.Length is 2 or 3)return GuestExecSession.Cli(a);
        if(a[0]=="upload"&&a.Length==4)return FileTransfer.Copy(a[1],a[2],a[3],true);
        if(a[0]=="download"&&a.Length==4)return FileTransfer.Copy(a[1],a[3],a[2],false);
        if(a[0]=="mcp"&&a.Length is 1 or 2)return Mcp.Run(a.Length==2?a[1]:null);
        if(a[0]=="desktop"&&a.Length==2)return Emit(Desktop.Describe(a[1]));
        if(a[0]=="mount")return CloudFiles.Cli(a);
        if(a[0]=="unmount"&&a.Length==2)return Emit(CloudFiles.Unmount(a[1]));
        if(a[0]=="workspace"&&a.Length==2)return Emit(CloudFiles.WriteWorkspace(a[1]));
        if(a[0]=="ssh"&&a.Length>=3)return SshTools.Cli(a);
        if(a[0]=="storage"&&a.Length>=3){
            if(a[1]=="status"&&a.Length==3)return Emit(Storage.Status(a[2]));
            if(a[1]=="grow"&&a.Length>=4){string? size=null;bool finish=false,adminOptIn=false;
                for(int i=3;i<a.Length;i++)switch(a[i]){case "--size" when i+1<a.Length:size=a[++i];break;case "--finish":finish=true;break;case "--admin-opt-in":adminOptIn=true;break;default:throw new ArgumentException("unknown storage grow option: "+a[i]);}
                return Emit(Storage.Grow(a[2],size??"",finish,adminOptIn));}
            throw new ArgumentException("storage status NAME | storage grow NAME --size 2G [--finish] [--admin-opt-in]");
        }
        if(a[0]=="vscode"&&a.Length>=3)return VsCodePrep.Cli(a);
        if(a[0]=="open"&&a.Length==3)return Desktop.Open(a[1],a[2]);
        if(a[0]=="list"&&a.Length==1)return Emit(Workspace.List());
        if(a[0]=="overlay"&&a.Length==3&&a[1]=="status")return Emit(Workspace.OverlayStatus(a[2]));
        if(a[0]=="overlay"&&a.Length==3&&a[1]=="discard")return Emit(Workspace.DiscardOverlay(a[2]));
        if(a[0]=="slot"&&a.Length>=3){
            if(a[1]=="status"&&a.Length==3)return Emit(SlotManager.Status(a[2]));
            if(a[1]=="commit"&&a.Length==3)return Emit(SlotManager.Commit(a[2]));
            if(a[1]=="rollback"&&(a.Length==3||a.Length==5&&a[3]=="--reason"))return Emit(SlotManager.Rollback(a[2],a.Length==5?a[4]:"manual rollback"));
            if(a[1]=="stage"){string? initrd=null,cmdline=null,kernel=null;uint? sram=null,scpus=null;string label="trial";int attempts=1;
                for(int i=3;i<a.Length;i++)switch(a[i]){case "--initrd":initrd=a[++i];break;case "--kernel":kernel=a[++i];break;case "--cmdline":cmdline=a[++i];break;case "--ram":sram=uint.Parse(a[++i]);break;case "--cpus":scpus=uint.Parse(a[++i]);break;case "--label":label=a[++i];break;case "--attempts":attempts=int.Parse(a[++i]);break;default:throw new ArgumentException("unknown slot stage option");}
                return Emit(SlotManager.Stage(a[2],initrd,cmdline,sram,label,attempts,kernel,scpus));}
            throw new ArgumentException("unknown slot action");
        }
        if(a[0]=="kernel"&&a.Length>=2){
            if(a[1]=="status"&&a.Length==3)return Emit(KernelManager.Status(a[2]));
            if(a[1]=="commit"&&a.Length==3)return Emit(SlotManager.Commit(a[2]));
            if(a[1]=="rollback"&&(a.Length==3||a.Length==5&&a[3]=="--reason"))return Emit(SlotManager.Rollback(a[2],a.Length==5?a[4]:"manual kernel rollback"));
            if(a[1]=="rebuild"){string arch="amd64";bool xfp4=true,smp=true;string? outDir=null,bslot=null;
                for(int i=2;i<a.Length;i++)switch(a[i]){case "--arch":arch=a[++i];break;case "--xfp4":xfp4=a[++i]!="0";break;case "--smp":smp=a[++i]!="0";break;case "--out":outDir=a[++i];break;case "--slot":bslot=a[++i];break;default:throw new ArgumentException("unknown kernel rebuild option");}
                return Emit(KernelManager.Rebuild(arch,xfp4,smp,outDir,bslot));}
            if(a[1]=="stage"&&a.Length>=4){string label="kernel-trial";uint? kcpus=null;int attempts=1;string? cmdExtra=null;
                for(int i=4;i<a.Length;i++)switch(a[i]){case "--label":label=a[++i];break;case "--cpus":kcpus=uint.Parse(a[++i]);break;case "--attempts":attempts=int.Parse(a[++i]);break;case "--cmdline":cmdExtra=a[++i];break;default:throw new ArgumentException("unknown kernel stage option");}
                return Emit(KernelManager.Stage(a[2],a[3],label,kcpus,attempts,cmdExtra));}
            if(a[1]=="swap"&&a.Length>=3){string? kfile=null;bool rebuild=false,xfp4=true,smp=true;uint? kcpus=null;string mode="jit",verify="uname -a && nproc",label="agent-kernel-swap";int timeout=45;
                int i=3;if(i<a.Length&&!a[i].StartsWith("--"))kfile=a[i++];
                for(;i<a.Length;i++)switch(a[i]){case "--rebuild":rebuild=true;break;case "--xfp4":xfp4=a[++i]!="0";break;case "--smp":smp=a[++i]!="0";break;case "--cpus":kcpus=uint.Parse(a[++i]);break;case "--mode":mode=a[++i];break;case "--verify-cmd":verify=a[++i];break;case "--timeout":timeout=int.Parse(a[++i]);break;case "--label":label=a[++i];break;default:throw new ArgumentException("unknown kernel swap option");}
                var (ec,res)=KernelManager.Swap(a[2],kfile,rebuild,xfp4,smp,kcpus,mode,verify,timeout,label);Emit(res);return ec;}
            throw new ArgumentException("unknown kernel action");
        }
        if(a[0]=="create"||a[0]=="configure"){if(a.Length<2)return 2;string profile="trusted";string? dir=null,distro=null,arch=null,diskSize=null;bool wr=false,offline=false,lightweight=false,autoRam=false,autoCpus=false,explicitRam=false,explicitCpus=false;uint ram=0,cpus=0;List<string> ports=[];int i=2;if(i<a.Length&&!a[i].StartsWith("--"))profile=a[i++];else if(a[0]=="configure")throw new ArgumentException("configure requires an explicit replacement profile");for(;i<a.Length;i++)switch(a[i]){case "--arch" when a[0]=="create"&&arch==null&&i+1<a.Length:arch=a[++i];break;case "--disk-size" when a[0]=="create"&&diskSize==null&&i+1<a.Length:diskSize=a[++i];break;case "--distro" when a[0]=="create"&&distro==null&&i+1<a.Length:distro=a[++i];break;case "--lightweight":lightweight=true;break;case "--ram" when i+1<a.Length:ram=ParseAutoOrUint(a[++i],out autoRam);explicitRam=!autoRam;break;case "--cpus" when i+1<a.Length:cpus=ParseAutoOrUint(a[++i],out autoCpus);explicitCpus=!autoCpus;break;case "--offline":offline=true;break;case "--share-ro":case "--cache":case "--share-rw":if(dir!=null)throw new ArgumentException("one share per environment");wr=a[i]=="--share-rw";dir=a[++i];break;case "--forward":ports.Add(a[++i]);break;default:throw new ArgumentException("unknown or repeated environment option");}return Emit(a[0]=="create"?Workspace.Create(a[1],profile,dir,wr,ports.ToArray(),offline,distro??"default",arch,lightweight,ram,cpus==0?1u:cpus,diskSize,autoCpus,autoRam,explicitCpus,explicitRam):Workspace.Configure(a[1],profile,dir,wr,ports.ToArray(),offline,lightweight?true:null,ram,cpus,autoCpus,autoRam));}
        if(a[0]=="template"&&a.Length>=2){
            if(a[1]=="list"&&a.Length==2)return Emit(Workspace.TemplateList());
            if(a[1]=="save"&&a.Length is 4 or 6&&(a.Length==4||a[4]=="--label"))return Emit(Workspace.TemplateSave(a[2],a[3],a.Length==6?a[5]:""));
            if(a[1]=="fork"&&a.Length>=4){string prof="restricted";string? cache=null,arch="amd64";bool fromShared=false;for(int i=4;i<a.Length;i++)switch(a[i]){case "restricted":case "trusted":prof=a[i];break;case "--cache" when i+1<a.Length:cache=a[++i];break;case "--from-shared-cache":fromShared=true;break;case "--arch" when i+1<a.Length:arch=a[++i];break;default:throw new ArgumentException("unknown template fork option");}return Emit(Workspace.TemplateFork(a[2],a[3],prof,cache,fromShared,arch));}
            if(a[1]=="delete"&&a.Length==3)return Emit(Workspace.TemplateDelete(a[2]));
            throw new ArgumentException("unknown template action");
        }
        if(a[0]=="start"&&a.Length>=2){bool obs=false,safe=false,discard=false,autoRecover=false,allowShm=false,enableHostCmd=false,adminOptIn=false,largePages=false,gcLargePages=false,fastNet=false,winTun=false,adminFw=false,resizeStorage=false,unsafeDiskCache=false,autoRam=false,autoCpus=false,allowNonLoopback=false;uint ram=0,cpus=0,cpuCap=0;string? init=null,mode=null,affinity=null,prio=null,etwDir=null,sharedAot=null;List<string> hostCmds=[];for(int i=2;i<a.Length;i++){if(a[i]=="--observe"&&!obs)obs=true;else if(a[i]=="--safe")safe=true;else if(a[i]=="--discard-upper")discard=true;else if(a[i]=="--resize-storage")resizeStorage=true;else if(a[i]=="--auto-recover")autoRecover=true;else if(a[i]=="--shm")allowShm=true;else if(a[i]=="--enable-host-cmds")enableHostCmd=true;else if(a[i]=="--allow-host-cmd"&&++i<a.Length){enableHostCmd=true;hostCmds.Add(a[i]);}else if(a[i]=="--admin-opt-in")adminOptIn=true;else if(a[i]=="--large-pages")largePages=true;else if(a[i]=="--gc-large-pages")gcLargePages=true;else if(a[i]=="--net-fast")fastNet=true;else if(a[i]=="--net-wintun")winTun=true;else if(a[i]=="--admin-firewall")adminFw=true;else if(a[i]=="--allow-non-loopback-forward")allowNonLoopback=true;else if(a[i]=="--disk-cache"){if(++i>=a.Length)throw new ArgumentException("disk-cache must be durable or unsafe");unsafeDiskCache=ParseDiskCache(a[i]);}else if(a[i].StartsWith("--disk-cache=",StringComparison.Ordinal))unsafeDiskCache=ParseDiskCache(a[i][13..]);else if(a[i]=="--cpu-affinity"&&++i<a.Length)affinity=a[i];else if(a[i]=="--priority"&&++i<a.Length)prio=a[i];else if(a[i]=="--cpu-cap-pct"&&++i<a.Length)cpuCap=uint.Parse(a[i]);else if(a[i]=="--etw-dir"&&++i<a.Length)etwDir=a[i];else if(a[i]=="--shared-aot"&&++i<a.Length)sharedAot=a[i];else if(a[i]=="--ram"&&ram==0&&!autoRam&&++i<a.Length)ram=ParseAutoOrUint(a[i],out autoRam);else if(a[i]=="--cpus"&&cpus==0&&!autoCpus&&++i<a.Length)cpus=ParseAutoOrUint(a[i],out autoCpus);else if(a[i]=="--init"&&init==null&&++i<a.Length)init=a[i];else if(i<a.Length&&mode==null&&a[i] is "interp" or "jit")mode=a[i];else return 2;}return Workspace.Start(a[1],mode??"interp",ram,86400,obs,init,safe,discard,autoRecover,enableHostCmd?hostCmds.ToArray():null,allowShm,cpus,adminOptIn,largePages,affinity,prio,cpuCap,fastNet,adminFw,etwDir,sharedAot,gcLargePages,winTun,resizeStorage,unsafeDiskCache,autoCpus,autoRam,allowNonLoopback);}
        if(a[0]=="fetch"&&a.Length>=4){int port=int.Parse(a[2]);string path=a[3],method="GET";byte[] body=[];int timeout=15;Dictionary<string,string> hdrs=new(StringComparer.OrdinalIgnoreCase);for(int i=4;i<a.Length;i++)switch(a[i]){case "--method":method=a[++i];break;case "--body":body=System.Text.Encoding.UTF8.GetBytes(a[++i]);break;case "--header":var kv=a[++i].Split(':',2);if(kv.Length!=2)throw new ArgumentException("expected Key:Value header");hdrs[kv[0].Trim()]=kv[1].Trim();break;case "--timeout":timeout=int.Parse(a[++i]);break;default:throw new ArgumentException("unknown fetch option");}var op=GuestHttp.BuildOperation(port,path,method,hdrs,body,timeout);var rr=Workspace.Call(a[1],op);if(rr.Exit!=0)throw new IOException("guest HTTP loopback failed: errno "+rr.Exit);return Emit(GuestHttp.ParseResponse(Convert.FromBase64String(rr.Base64),method));}
        if(a[0]=="hostcmd"&&a.Length>=3){
            if(a[2]=="list"&&a.Length==3){var r=Workspace.Call(a[1],new("hostcmd-list",""));Console.OpenStandardOutput().Write(Convert.FromBase64String(r.Base64));return r.Exit;}
            if(a[2]=="register"&&a.Length==4){var r=Workspace.Call(a[1],new("hostcmd-register",a[3]));Console.OpenStandardOutput().Write(Convert.FromBase64String(r.Base64));return r.Exit;}
            if(a[2]=="unregister"&&a.Length==4){var r=Workspace.Call(a[1],new("hostcmd-unregister",a[3]));Console.OpenStandardOutput().Write(Convert.FromBase64String(r.Base64));return r.Exit;}
            if(a[2]=="poll"&&(a.Length==3||a.Length==5&&a[3]=="--timeout")){int s=a.Length==5?int.Parse(a[4]):2;var r=Workspace.Call(a[1],new("hostcmd-poll","",Timeout:Math.Clamp(s,1,5)));Console.OpenStandardOutput().Write(Convert.FromBase64String(r.Base64));return r.Exit;}
            if(a[2]=="reply"&&a.Length==5){var r=Workspace.Call(a[1],new("hostcmd-reply",a[3],Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(a[4]))));Console.OpenStandardOutput().Write(Convert.FromBase64String(r.Base64));return r.Exit;}
            throw new ArgumentException("unknown hostcmd action");
        }
        if(a[0]=="shm"&&a.Length>=3){
            object reqObj=a[2] switch{
                "list"=>new{Op="list"},
                "create"=>new{Op="create",Name=a[3],Size=int.Parse(a[4]),Writable=!(a.Length>5&&a[5]=="--ro")},
                "stat"=>new{Op="stat",Name=a[3]},
                "read"=>new{Op="read",Name=a[3],Offset=int.Parse(a[4]),Length=int.Parse(a[5])},
                "write"=>new{Op="write",Name=a[3],Offset=int.Parse(a[4]),DataBase64=Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(a[5]))},
                "write-b64"=>new{Op="write",Name=a[3],Offset=int.Parse(a[4]),DataBase64=a[5]},
                "close"=>new{Op="close",Name=a[3]},
                _=>throw new ArgumentException("unknown shm action"),
            };
            var r=Workspace.Call(a[1],new("shm","",Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(reqObj))));
            Console.OpenStandardOutput().Write(Convert.FromBase64String(r.Base64));Console.WriteLine();return r.Exit;
        }
        if(a[0]=="exec"&&(a.Length==3||a.Length==5&&a[3]=="--timeout")){int seconds=a.Length==3?120:int.Parse(a[4]);if(seconds is <1 or >120)throw new ArgumentException("exec timeout 1..120 seconds");var result=Workspace.Call(a[1],new("exec",a[2],Timeout:seconds));Console.OpenStandardOutput().Write(Convert.FromBase64String(result.Base64));return result.Exit;}
        if(a[0]=="stop"&&a.Length==2)return Workspace.Stop(a[1]);
        if(a[0]=="revoke"&&a.Length==3&&a[2] is "share" or "network" or "observe" or "hostcmd" or "shm")return Workspace.Call(a[1],new("revoke",a[2])).Exit;
        if(a[0]=="observe"&&a.Length==2){var res=Workspace.Call(a[1],new("observe",""));Console.OpenStandardOutput().Write(Convert.FromBase64String(res.Base64));return res.Exit;}
        if(a[0]=="resize"&&a.Length==3)return Workspace.Call(a[1],new("resize",a[2])).Exit;
        if(a[0]=="put"&&a.Length==4){if(new FileInfo(a[2]).Length>65536)throw new ArgumentException("64 KiB transfer limit");return Workspace.Call(a[1],new("put",a[3],Convert.ToBase64String(File.ReadAllBytes(a[2])))).Exit;}
        if(a[0]=="get"&&a.Length==4){var res=Workspace.Call(a[1],new("get",a[2]));if(res.Exit!=0)return res.Exit;using var f=new FileStream(a[3],FileMode.CreateNew,FileAccess.Write,FileShare.None);f.Write(Convert.FromBase64String(res.Base64));return 0;}
        if(a[0]=="fork"&&a.Length==3)return Emit(Workspace.Fork(a[1],a[2]));if(a[0]=="snapshot"&&a.Length==3)return Emit(Workspace.Checkpoint(a[1],a[2]));if(a[0]=="restore"&&a.Length==4)return Emit(Workspace.Restore(a[1],a[2],a[3]));if(a[0]=="export"&&a.Length==4)return Emit(Workspace.Export(a[1],a[2],a[3]));if(a[0]=="import"&&a.Length==3)return Emit(Workspace.Import(a[1],a[2]));
        if(a[0]=="boot"&&a.Length>=6){string? lower=null,sha=null,upper=null,share=null,rangeManifest=null,rangeUrl=null,kernelPath=null,kernelSha=null,affinity=null,prio=null,etwDir=null,sharedAot=null;string arch="arm64";bool write=false,net=true,allowShm=false,enableHostCmd=false,adminOptIn=false,largePages=false,gcLargePages=false,fastNet=false,winTun=false,adminFw=false,unsafeDiskCache=false,allowNonLoopback=false;uint cpus=1,cpuCap=0;List<string> fw=[],hostCmds=[];int timeout=1800;
            for(int i=6;i<a.Length;i++)switch(a[i]){case "--arch":arch=a[++i];break;case "--cpus":cpus=uint.Parse(a[++i]);break;case "--kernel":kernelPath=Path.GetFullPath(a[++i]);kernelSha=Program.Hash(kernelPath);break;case "--lower":lower=Path.GetFullPath(a[++i]);sha=a[++i];break;case "--lower-range":rangeManifest=Path.GetFullPath(a[++i]);rangeUrl=a[++i];break;case "--upper":upper=Path.GetFullPath(a[++i]);break;case "--share-ro":case "--share-rw":write=a[i]=="--share-rw";share=Path.GetFullPath(a[++i]);break;case "--offline":net=false;break;case "--forward":fw.Add(a[++i]);break;case "--allow-non-loopback-forward":allowNonLoopback=true;break;case "--shm":allowShm=true;break;case "--enable-host-cmds":enableHostCmd=true;break;case "--allow-host-cmd":enableHostCmd=true;hostCmds.Add(a[++i]);break;case "--timeout":timeout=int.Parse(a[++i]);break;case "--admin-opt-in":adminOptIn=true;break;case "--large-pages":largePages=true;break;case "--gc-large-pages":gcLargePages=true;break;case "--net-fast":fastNet=true;break;case "--net-wintun":winTun=true;break;case "--admin-firewall":adminFw=true;break;case "--disk-cache" when i+1<a.Length:unsafeDiskCache=ParseDiskCache(a[++i]);break;case "--disk-cache":throw new ArgumentException("disk-cache must be durable or unsafe");case var s when s.StartsWith("--disk-cache=",StringComparison.Ordinal):unsafeDiskCache=ParseDiskCache(s[13..]);break;case "--cpu-affinity":affinity=a[++i];break;case "--priority":prio=a[++i];break;case "--cpu-cap-pct":cpuCap=uint.Parse(a[++i]);break;case "--etw-dir":etwDir=a[++i];break;case "--shared-aot":sharedAot=a[++i];break;default:throw new ArgumentException("unknown boot option");}
            if(!net&&fw.Count!=0||(lower==null&&rangeManifest==null)&&upper!=null||(lower!=null&&rangeManifest!=null))throw new ArgumentException("contradictory resource grants");return Broker.Run(new(Runtime,Path.GetFullPath(a[1]),a[2],a[3],uint.Parse(a[4]),a[5],lower,sha,upper,share,write,net,fw.ToArray(),timeout,arch,RangeManifest:rangeManifest,RangeUrl:rangeUrl,AllowHostCmds:enableHostCmd?hostCmds.ToArray():null,AllowShm:allowShm,Cpus:cpus,KernelPath:kernelPath,KernelSha256:kernelSha,AdminOptIn:adminOptIn,LargePages:largePages,CpuAffinity:affinity,Priority:prio,CpuRateCapPct:cpuCap,FastNetwork:fastNet,AdminFirewall:adminFw,EtwDir:etwDir,SharedAotName:sharedAot,GcLargePages:gcLargePages,WinTun:winTun,UnsafeDiskCache:unsafeDiskCache,AllowNonLoopbackForward:allowNonLoopback),Console.OpenStandardInput(),Console.OpenStandardOutput());}
        return 2;
    }catch(Exception e){Console.Error.WriteLine("chrix: "+e.GetBaseException().Message);return 1;}}
}
