// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.ComponentModel;
using System.Globalization;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;
using Chrix.Audio;
namespace Chrix.Product;

internal sealed record Assets(int Version,string Initrd,string InitrdSha,string Root,string RootSha,string Blank,string BlankSha,bool ForeignAbis=false,string Architecture="arm64",string? CatalogId=null,bool WaylandRelay=false,bool AudioRelay=false,bool VirglRelay=false);
internal sealed record Instance(int Version,string Name,string Id,string Architecture,string RootSha,string Profile,string? Share,bool ShareWrite,bool Network,string[] Forwards,bool Lightweight=false,uint DefaultRam=0,uint DefaultCpus=1,string? EgressPolicy=null,bool Live=false,string? ConfigRevision=null,EngineProfile? DockerEngine=null,IsolatedPlacement? DockerIsolated=null,bool Wayland=false,bool WaylandClipboard=false,bool Audio=false,bool AudioCapture=false);
internal sealed record Snapshot(int Version,string Kind,string Architecture,string RootSha,string UpperSha,long Bytes);
internal sealed record TemplateRecord(int Version,string Name,string Architecture,string RootSha,string UpperSha,long Bytes,bool Lightweight,uint DefaultRam,string Label,string CreatedUtc);
internal static class Workspace
{
    const int MaxRecordBytes=16*1024;
    internal const long MaxDiskBytes=4L<<30, SpaceReserve=16L<<20;
    const long MaxArchiveBytes=MaxDiskBytes+(8L<<20);
    internal static readonly JsonSerializerOptions Json=new(){WriteIndented=true};
    internal static string Home => HostCapabilities.ResolveEffectiveHome().HomePath;
    static string AssetsPath(string? arch)=>Path.GetFullPath(Environment.GetEnvironmentVariable("CHRIX_ASSETS")??(arch=="amd64"?Path.Combine(AppContext.BaseDirectory,"assets","amd64","manifest.json"):Path.Combine(AppContext.BaseDirectory,"assets","manifest.json")));
    internal static string Name(string s){if(!Regex.IsMatch(s,@"\A[a-z][a-z0-9-]{0,39}\z",RegexOptions.CultureInvariant)||Regex.IsMatch(s,@"\A(con|prn|aux|nul|com[1-9]|lpt[1-9])\z"))throw new ArgumentException("Use a short lowercase environment name, starting with a letter.");return s;}
    internal static string Dir(string n)=>Path.Combine(Home,Name(n));
    internal static string Asset(Assets a,string f)=>Path.GetFullPath(f,Path.GetDirectoryName(AssetsPath(a.Architecture))!);
    internal static Assets ReadAssets(string? arch=null){var a=Read<Assets>(AssetsPath(arch));if(a.Version!=1||a.Architecture is not ("arm64" or "amd64")||a.Architecture=="amd64"&&a.ForeignAbis||arch!=null&&a.Architecture!=arch)throw new InvalidDataException("unknown or incompatible architecture/assets format");return a;}
    static T ReadRecord<T>(Stream input,long bytes){if(bytes is <=0 or >MaxRecordBytes)throw new InvalidDataException("invalid metadata size");byte[] b=new byte[(int)bytes];input.ReadExactly(b);if(input.ReadByte()!=-1)throw new InvalidDataException("extra metadata bytes");return JsonSerializer.Deserialize<T>(b)??throw new InvalidDataException("metadata empty");}
    internal static T Read<T>(string f){using var input=File.OpenRead(f);return ReadRecord<T>(input,input.Length);}
    internal static void Write(string f,object v){byte[] b=JsonSerializer.SerializeToUtf8Bytes(v,Json);using var o=new FileStream(f,FileMode.CreateNew,FileAccess.Write,FileShare.None);o.Write(b);o.Flush(true);}
    internal static string ExistingDir(string n){string d=Dir(n);if(File.GetAttributes(d).HasFlag(FileAttributes.ReparsePoint))throw new IOException("environment is a link");return d;}
    internal static string OverlayPath(string n)=>Path.Combine(ExistingDir(n),"overlay.ext4");
    internal const string PendingLiveFile=".live-pending";
    internal static bool UsesForkSections(HotMachineRecord record)
        =>record.Metadata?.DiskBackend is "section-clone" or "section-copy";
    internal static LiveTicket? PendingLive(string dir){
        string path=Path.Combine(dir,PendingLiveFile);
        try{HotMachineStore.RejectLink(path);}
        catch(FileNotFoundException){return null;}
        return Read<LiveTicket>(path);
    }
    internal static Instance Get(string n,string? expectedId=null){
        string dir=ExistingDir(n);
        var pending=PendingLive(dir);
        if(pending!=null&&expectedId==null)throw new FileNotFoundException("environment is not published");
        var x=Read<Instance>(Path.Combine(dir,"environment.json"));
        if(x.DockerIsolated!=null&&Environment.GetEnvironmentVariable("CHRIX_DAEMON_COMPAT_CLI")=="1")
            throw new FileNotFoundException("environment not found");
        if(x.Version!=1||x.Name!=n||x.Architecture is not ("arm64" or "amd64")||!Guid.TryParseExact(x.Id,"N",out _)||x.Profile is not ("trusted" or "restricted"))throw new InvalidDataException("incompatible environment");
        if(expectedId!=null&&x.Id!=expectedId||pending!=null&&(pending.InstanceId!=x.Id||!x.Live))throw new UnauthorizedAccessException("granted environment instance has changed");
        return x;
    }
    internal static string Pipe(Instance x)=>"chrix-"+x.Id;
    static FileStream Lock(string name){var d=ExistingDir(name);try{return new FileStream(Path.Combine(d,"lease"),FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.None);}catch(IOException){throw new IOException("environment busy or locked");}}
    internal static FileStream AcquireLease(string name)=>Lock(name);
    // Only the running broker calls this, with the exact instance lease already held.
    internal static void DisableManagedNetwork(Instance instance){
        var current=Get(instance.Name,instance.Id);
        if(!current.Network&&current.Forwards.Length==0)return;
        string file=Path.Combine(ExistingDir(instance.Name),"environment.json");
        HotMachineStore.RejectLink(file);
        string staged=file+"."+Guid.NewGuid().ToString("N")+".part";
        try{Write(staged,current with{Network=false,Forwards=[]});File.Move(staged,file,true);}
        finally{File.Delete(staged);}
    }
    // The caller owns the stopped-machine lease or the running broker lifetime lease.
    internal static Instance SaveWayland(Instance instance, bool enabled, bool clipboard)
    {
        var current = Get(instance.Name, instance.Id);
        var next = current with { Wayland = enabled, WaylandClipboard = enabled && clipboard };
        if (current.Wayland == next.Wayland && current.WaylandClipboard == next.WaylandClipboard) return next;
        next = next with { ConfigRevision = NewConfigRevision() };
        string path = Path.Combine(ExistingDir(current.Name), "environment.json");
        HotMachineStore.RejectLink(path);
        string staged = path + "." + Guid.NewGuid().ToString("N") + ".part";
        try { Write(staged, next); File.Move(staged, path, true); }
        finally { File.Delete(staged); }
        return next;
    }

    // The caller owns the stopped-machine lease or the running broker lifetime lease.
    internal static Instance SaveAudio(Instance instance, bool enabled, bool capture)
    {
        var current = Get(instance.Name, instance.Id);
        var next = current with { Audio = enabled, AudioCapture = enabled && capture };
        if (current.Audio == next.Audio && current.AudioCapture == next.AudioCapture) return next;
        next = next with { ConfigRevision = NewConfigRevision() };
        string path = Path.Combine(ExistingDir(current.Name), "environment.json");
        HotMachineStore.RejectLink(path);
        string staged = path + "." + Guid.NewGuid().ToString("N") + ".part";
        try { Write(staged, next); File.Move(staged, path, true); }
        finally { File.Delete(staged); }
        return next;
    }

    internal static bool IsIdle(string name){try{using var l=Lock(name);return true;}catch(IOException){return false;}}
    internal static List<object> List(){List<object> result=[];if(!Directory.Exists(Home))return result;var mc=HostCapabilities.ComputeMulticoreGuidance();foreach(string d in Directory.EnumerateDirectories(Home)){var n=Path.GetFileName(d);if(n.StartsWith('.'))continue;try{var x=Get(n);bool idle=IsIdle(n);uint defRam=x.DefaultRam>=Admission.MinGuestRamMiB&&x.DefaultRam<=Admission.MaxGuestRamMiBFor(x.Architecture)?x.DefaultRam:(x.Lightweight?64u:512u);uint defCpus=x.DefaultCpus is >=1 and <=HostCapabilities.MaxKernelGuestCpus?x.DefaultCpus:1u;result.Add(new{x.Name,x.Architecture,x.Profile,x.Lightweight,defaultRam=defRam,defaultCpus=defCpus,recommendedCpus=x.Lightweight?mc.RecommendedLightweightCpus:mc.RecommendedDefaultCpus,recommendedRamMiB=x.Lightweight?mc.RecommendedLightweightRamMiB:mc.RecommendedDefaultRamMiB,safeMaxCpus=mc.SafeMaxGuestCpus,x.Network,hasEgressPolicy=!string.IsNullOrWhiteSpace(x.EgressPolicy),distribution=DistroImages.NameOf(x.RootSha),state=idle?"stopped":"running-or-locked"});}catch(Exception e)when(e is IOException or ArgumentException or JsonException){}}return result;}
    internal static string Stage(string final){Directory.CreateDirectory(Path.GetDirectoryName(final)!);if(Directory.Exists(final)||File.Exists(final))throw new IOException("destination already exists");string d=Path.Combine(Path.GetDirectoryName(final)!,".creating-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(d);return d;}
    internal static void RemoveStage(string d){foreach(string n in new[]{"overlay.ext4","environment.json","snapshot.json","template.json","branch.json",PendingLiveFile}){string p=Path.Combine(d,n);if(File.Exists(p))File.Delete(p);}Directory.Delete(d,false);} // owned new staging files only
    internal static string NewConfigRevision() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
    internal static Instance New(string n,string root,string profile,string? share,bool write,string[] forwards){if(profile is not ("trusted" or "restricted"))throw new ArgumentException("unknown profile");if(profile=="restricted"&&(write||forwards.Length!=0))throw new ArgumentException("restricted profile cannot publish ports or write host shares");if(share!=null&&!Directory.Exists(share))throw new ArgumentException("missing share root");return new(1,Name(n),Guid.NewGuid().ToString("N"),"arm64",root,profile,share==null?null:Path.GetFullPath(share),write,profile=="trusted",forwards,ConfigRevision:NewConfigRevision());}
    static string Populate(string n,Instance meta,Action<string> fill){string final=Dir(n),s=Stage(final);try{fill(Path.Combine(s,"overlay.ext4"));Write(Path.Combine(s,"environment.json"),meta);Directory.Move(s,final);}catch{RemoveStage(s);throw;}return final;}
    internal static Instance Offline(Instance x,bool off){if(off&&x.Forwards.Length!=0)throw new ArgumentException("offline cannot publish ports");foreach(string f in x.Forwards)_=AdminNetworkScope.ParseForward(f);return off?x with{Network=false}:x;}
    static bool VerifyImmutableAsset(string path,string expectedSha){
        bool? fast=SharedCacheService.TryFastVerifyFile(path,expectedSha);
        if(fast.HasValue)return fast.Value;
        return Program.Hash(path).Equals(expectedSha,StringComparison.OrdinalIgnoreCase);
    }
    static string? NormalizeEgressPolicyPath(string? policyPath,bool offline){
        if(string.IsNullOrWhiteSpace(policyPath))return null;
        if(offline)throw new ArgumentException("offline environment cannot attach --egress-policy");
        string full=Path.GetFullPath(policyPath);
        if(!File.Exists(full))throw new FileNotFoundException("egress policy file not found",full);
        if(File.GetAttributes(full).HasFlag(FileAttributes.ReparsePoint))throw new IOException("egress policy file cannot be a reparse point");
        return full;
    }
    internal static object Create(string n,string profile,string? share,bool write,string[] forwards,bool offline=false,string distro="default",string? arch=null,bool lightweight=false,uint defaultRam=0,uint defaultCpus=1,string? diskSize=null,bool autoCpus=false,bool autoRam=false,bool explicitCpus=false,bool explicitRam=false,string? egressPolicy=null){
        var mc=HostCapabilities.ComputeMulticoreGuidance();
        if(profile=="lightweight"){profile="restricted";offline=true;lightweight=true;if(defaultRam==0&&!autoRam)defaultRam=64;}
        string? egressPolicyFull=NormalizeEgressPolicyPath(egressPolicy,offline||profile=="restricted");
        int recCpus=lightweight?mc.RecommendedLightweightCpus:mc.RecommendedDefaultCpus;
        int recRam=lightweight?mc.RecommendedLightweightRamMiB:mc.RecommendedDefaultRamMiB;
        if(autoCpus)defaultCpus=(uint)recCpus;
        if(autoRam)defaultRam=(uint)recRam;
        int maxRamMiB=Admission.MaxGuestRamMiBFor(arch);
        if(defaultRam!=0&&(defaultRam<Admission.MinGuestRamMiB||defaultRam>maxRamMiB))throw new ArgumentException($"RAM must be {Admission.MinGuestRamMiB}..{maxRamMiB} MiB");
        if(defaultCpus is <1 or >HostCapabilities.MaxKernelGuestCpus)throw new ArgumentException($"CPUs must be 1..{HostCapabilities.MaxKernelGuestCpus}");
        long? disk=diskSize==null?null:Storage.ParseSize(diskSize);
        var a=ReadAssets(arch);if(a.Architecture=="amd64"&&distro!="default"&&RangeImageStore.FindByName(distro,"amd64")==null)throw new InvalidDataException("select a matching architecture root/manifest; no cross-ISA fallback");string digest=DistroImages.Select(distro,a);string blank=Asset(a,a.Blank);if(!VerifyImmutableAsset(blank,a.BlankSha))throw new IOException("template digest mismatch");var meta=Offline(New(n,digest,profile,share,write,forwards),offline) with{Architecture=a.Architecture,Lightweight=lightweight,DefaultRam=defaultRam!=0?defaultRam:(lightweight?64u:512u),DefaultCpus=defaultCpus,EgressPolicy=egressPolicyFull};string backend="";Populate(n,meta,d=>backend=DiskCopy.Copy(blank,d));
        // A bigger tool disk is extended sparsely now; the ext4 filesystem inside is grown by
        // `chrix storage grow NAME --finish` (safe-mode maintenance boot) before the first use.
        if(disk!=null){Storage.SetLength(Path.Combine(Dir(n),"overlay.ext4"),disk.Value);Storage.MarkPending(n,disk.Value);}
        return new{name=n,profile=meta.Profile,lightweight=meta.Lightweight,defaultRam=meta.DefaultRam,defaultCpus=meta.DefaultCpus,recommendedCpus=recCpus,recommendedRamMiB=recRam,safeMaxCpus=mc.SafeMaxGuestCpus,recommendedAffinity=mc.RecommendedAffinity,cpusSource=autoCpus?"auto":(explicitCpus?"explicit":"default"),ramSource=autoRam?"auto":(explicitRam?"explicit":"default"),egressPolicy=meta.EgressPolicy,backend,architecture=meta.Architecture,distribution=DistroImages.NameOf(digest),diskMiB=disk==null?null:(long?)(disk.Value>>20),pendingResize=disk!=null,next=disk==null?null:"chrix storage grow "+n+" --finish"};}
    internal static object Configure(string n,string profile,string? share,bool write,string[] forwards,bool offline,bool? lightweight=null,uint defaultRam=0,uint defaultCpus=0,bool autoCpus=false,bool autoRam=false,string? egressPolicy=null){
        var mc=HostCapabilities.ComputeMulticoreGuidance();
        if(profile=="lightweight"){profile="restricted";offline=true;lightweight=true;if(defaultRam==0&&!autoRam)defaultRam=64;}
        string? egressPolicyFull=NormalizeEgressPolicyPath(egressPolicy,offline||profile=="restricted");
        using var lease=Lock(n);var old=Get(n);
        if(old.DockerEngine!=null)throw new InvalidOperationException("use Machine API for Engine machine configuration");
        if(old.DockerIsolated!=null)throw new InvalidOperationException("isolated Docker placement machines are daemon-owned");
        bool effLight=lightweight??old.Lightweight;
        int recCpus=effLight?mc.RecommendedLightweightCpus:mc.RecommendedDefaultCpus;
        int recRam=effLight?mc.RecommendedLightweightRamMiB:mc.RecommendedDefaultRamMiB;
        if(autoCpus)defaultCpus=(uint)recCpus;
        if(autoRam)defaultRam=(uint)recRam;
        int maxRamMiB=Admission.MaxGuestRamMiBFor(old.Architecture);
        if(defaultRam!=0&&(defaultRam<Admission.MinGuestRamMiB||defaultRam>maxRamMiB))throw new ArgumentException($"RAM must be {Admission.MinGuestRamMiB}..{maxRamMiB} MiB");
        if(defaultCpus!=0&&defaultCpus is <1 or >HostCapabilities.MaxKernelGuestCpus)throw new ArgumentException($"CPUs must be 1..{HostCapabilities.MaxKernelGuestCpus}");
        uint prevCpus=old.DefaultCpus is >=1 and <=HostCapabilities.MaxKernelGuestCpus?old.DefaultCpus:1u;var meta=Offline(New(n,old.RootSha,profile,share,write,forwards),offline) with{Id=old.Id,Architecture=old.Architecture,Lightweight=effLight,DefaultRam=defaultRam!=0?defaultRam:old.DefaultRam,DefaultCpus=defaultCpus!=0?defaultCpus:prevCpus,EgressPolicy=egressPolicyFull,Live=old.Live,Wayland=old.Wayland,WaylandClipboard=old.WaylandClipboard,Audio=old.Audio,AudioCapture=old.AudioCapture};var f=Path.Combine(Dir(n),"environment.json");string tmp=f+"."+Guid.NewGuid().ToString("N")+".part";try{Write(tmp,meta);File.Move(tmp,f,true);}finally{if(File.Exists(tmp))File.Delete(tmp);}return new{name=n,replacedGrants=true,meta.Profile,meta.Lightweight,meta.DefaultRam,meta.DefaultCpus,recommendedCpus=recCpus,recommendedRamMiB=recRam,safeMaxCpus=mc.SafeMaxGuestCpus,recommendedAffinity=mc.RecommendedAffinity,meta.Network,egressPolicy=meta.EgressPolicy};}
    internal static object Fork(string source,string n){var x=Get(source);using var lease=Lock(source);var meta=New(n,x.RootSha,"restricted",null,false,[]) with{Architecture=x.Architecture,Lightweight=x.Lightweight,DefaultRam=x.DefaultRam};string backend="";Populate(n,meta,d=>backend=DiskCopy.Copy(Path.Combine(Dir(source),"overlay.ext4"),d));return new{name=n,from=source,backend,grantsRebound=false};}
    internal static object OverlayStatus(string n){
        var x=Get(n);string dir=Dir(n);string upper=Path.Combine(dir,"overlay.ext4");
        var archived=Directory.EnumerateFiles(dir,"overlay-discarded-*.ext4").Select(Path.GetFileName).OrderBy(s=>s).ToArray();
        return new{environment=n,upperBytes=File.Exists(upper)?new FileInfo(upper).Length:0,archivedUppers=archived,lightweight=x.Lightweight};
    }
    internal static object DiscardOverlay(string n){
        using var lease=Lock(n);var x=Get(n);var a=ReadAssets(x.Architecture);
        string dir=Dir(n),upper=Path.Combine(dir,"overlay.ext4");
        string blank=Asset(a,a.Blank);if(!VerifyImmutableAsset(blank,a.BlankSha))throw new IOException("template digest mismatch");
        string stamp=DateTime.UtcNow.ToString("yyyyMMddHHmmss")+"-"+Guid.NewGuid().ToString("N")[..6];
        string archived=Path.Combine(dir,$"overlay-discarded-{stamp}.ext4");
        string fresh=Path.Combine(dir,$".overlay-fresh-{stamp}.ext4");
        string backend="";
        try{backend=DiskCopy.Copy(blank,fresh);File.Move(upper,archived,false);File.Move(fresh,upper,false);}
        catch{if(File.Exists(fresh))File.Delete(fresh);throw;}
        return new{environment=n,discarded=true,archived=Path.GetFileName(archived),backend};
    }
    /* Developer telemetry only: CHRIX_DEV_CMDLINE may add x64 diagnostics flags (e.g. chrix.x64-stats=1); anything else is ignored. */
    static string DevCmdline(){var v=Environment.GetEnvironmentVariable("CHRIX_DEV_CMDLINE");if(string.IsNullOrWhiteSpace(v))return "";var sb=new System.Text.StringBuilder();foreach(var t in v.Split(' ',StringSplitOptions.RemoveEmptyEntries))if(t.StartsWith("chrix.x64-",StringComparison.Ordinal)&&t.All(c=>char.IsAsciiLetterOrDigit(c)||c is '.' or '-' or '=' or '_'))sb.Append(' ').Append(t);return sb.ToString();}
    internal static string GrantArgs(Instance x){var result=x.Network?" chrix.net=ipv4":"";if(x.Share!=null){string? volume=Path.GetPathRoot(x.Share);string slot=volume?.Length==3&&char.IsAsciiLetter(volume[0])?char.ToLowerInvariant(volume[0]).ToString():"host";result+=$" chrix.share={(x.ShareWrite?"rw":"ro")}:{slot}";}return result;}
    internal static int Start(string n,string mode,uint ram,int timeout,bool observe=false,string? init=null,bool safeMode=false,bool discardUpper=false,bool autoRecover=false,string[]? allowHostCmds=null,bool allowShm=false,uint cpus=0,bool adminOptIn=false,bool largePages=false,string? cpuAffinity=null,string? priority=null,uint cpuRateCapPct=0,bool fastNetwork=false,bool adminFirewall=false,string? etwDir=null,string? sharedAotName=null,bool gcLargePages=false,bool winTun=false,bool resizeStorage=false,bool unsafeDiskCache=false,bool autoCpus=false,bool autoRam=false,bool allowNonLoopbackForward=false,EgressPolicyOptions? egressPolicy=null,ComputeBridgeOptions? computeBridge=null,bool audit=false,bool live=false,LiveOrigin? resume=null,string? liveId=null,Stream? liveOutput=null,ReplayLaunch? replay=null){
        // Configure replaces grants under the same lease. Read once after acquiring it and keep it through shutdown.
        using var lease=Lock(n);var x=Get(n,liveId);
        var replayTarget=ReplayStore.Target(x);
        if(replayTarget!=null&&replayTarget!=replay)throw new InvalidOperationException("this target belongs to a replay activation");
        if(replay!=null)return ReplaySession.Run(x,replay);
        string envDir=ExistingDir(n);
        var pending=PendingLive(envDir);
        if((pending!=null)!=(resume!=null)||pending!=null&&(!live||pending.Origin!=resume||pending.PublishByUtc<=DateTime.UtcNow))
            throw new InvalidDataException("live launch does not match the staged restore");
        if(live&&(x.Share!=null||x.ShareWrite||x.EgressPolicy!=null||egressPolicy!=null||allowShm||allowHostCmds!=null||computeBridge!=null||
            resizeStorage||discardUpper||winTun||adminFirewall||allowNonLoopbackForward||unsafeDiskCache||autoRecover||safeMode))
            throw new InvalidOperationException("live requires registered host grants and a managed boot/network backend");
        LiveRestore? restored=resume==null?null:HotMachineStore.OpenRestore(Get(resume.Parent,resume.ParentId),resume);
        LiveForkTransfer.Banks? TakeForkBanks(){
            if(restored==null||!UsesForkSections(restored.Record))return null;
            var origin=restored.Origin;
            if(!origin.Fork||origin.AllocateOnConflict||!HotMachineStore.IsPrivate(ExistingDir(origin.Parent),origin.Label)||
               pending==null||PendingLive(envDir)!=pending||pending.PublishByUtc<=DateTime.UtcNow)
                throw new InvalidDataException("private live fork changed or expired before transfer");
            return LiveForkTransfer.Take(x,origin);
        }
        LiveResources? host=null;
        if(!resizeStorage){
            var g=LiveGrants.OpenForLaunch(x);
            host=new(x,g,restored){Pending=pending};host.Validate();
            if(host.Share!=null&&(x.Share!=null||safeMode||discardUpper||autoRecover)||
               g.HostCommands!=null&&allowHostCmds!=null||g.Egress!=null&&(egressPolicy!=null||x.EgressPolicy!=null||!x.Network)||
               g.Compute!=null&&computeBridge!=null)
                throw new InvalidOperationException("registered host grants cannot be replaced by launch overrides");
        }
        if(x.DockerIsolated!=null){
            x.DockerIsolated.Validate(x);
            if(!live||safeMode||resizeStorage||host?.Grants is not { Shares.Length: 0, Permissions.Length: 0 })
                throw new InvalidOperationException("Docker isolated placement requires its pinned live boot without unrelated grants or storage overrides");
            if(x.Architecture=="amd64")init="systemd";
        }
        var engine=x.DockerEngine;
        if(engine!=null){
            engine.Validate(x);
            if(!live||safeMode||resizeStorage||host?.Grants is not { Shares.Length: 0, Permissions.Length: 0 })
                throw new InvalidOperationException("Docker Engine requires its pinned live boot without unrelated grants or storage overrides");
            if(x.Architecture=="amd64")init="systemd";
        }
        var a=engine!=null?engine.Assets():x.DockerIsolated!=null?x.DockerIsolated.Assets():ReadAssets(x.Architecture);
        if(engine!=null&&a.RootSha!=x.RootSha)throw new InvalidDataException("Docker persistent disk registration does not match its pinned root");
        if(x.DockerIsolated!=null&&a.RootSha!=x.RootSha)throw new InvalidDataException("Docker isolated placement registration does not match its pinned root");
        var root=engine!=null?(Path:engine.FilePath(a.Root),Erofs:false,RangeBacked:false):
            x.DockerIsolated!=null?(Path:x.DockerIsolated.FilePath(a.Root),Erofs:false,RangeBacked:false):DistroImages.Resolve(x.RootSha,a);
        using var ctl=new Control(Pipe(x),host);using var cts=new CancellationTokenSource();ConsoleCancelEventHandler end=(_,e)=>{e.Cancel=true;cts.Cancel();};Console.CancelKeyPress+=end;
        // Do not run storage maintenance on the resumed continuation or a live guest.
        if(!resizeStorage&&!live)Storage.ScheduleResize(x,cts.Token);
        try{if(x.Architecture!=a.Architecture||x.Architecture=="amd64"&&root.Erofs&&!root.RangeBacked)throw new InvalidDataException("wrong runtime architecture");if(init!=null&&(x.Architecture!="amd64"||init is not ("chrix" or "systemd")))throw new ArgumentException("--init chrix|systemd requires native amd64 assets");
            EgressPolicyOptions? effectiveEgress=resizeStorage?null:host?.Grants.Egress??egressPolicy;
            if(!resizeStorage&&!string.IsNullOrWhiteSpace(x.EgressPolicy)){
                if(effectiveEgress==null)effectiveEgress=new EgressPolicyOptions(PolicyFile:x.EgressPolicy);
                else if(string.IsNullOrWhiteSpace(effectiveEgress.PolicyFile))effectiveEgress=effectiveEgress with{PolicyFile=x.EgressPolicy};
            }
            if(!x.Network&&effectiveEgress!=null)throw new ArgumentException("offline environment cannot enable egress policy");
            var mc=HostCapabilities.ComputeMulticoreGuidance();
            uint effectiveRam=autoRam?(uint)(x.Lightweight?mc.RecommendedLightweightRamMiB:mc.RecommendedDefaultRamMiB):(ram!=0?ram:(x.DefaultRam>=Admission.MinGuestRamMiB&&x.DefaultRam<=Admission.MaxGuestRamMiBFor(x.Architecture)?x.DefaultRam:(x.Lightweight?64u:512u)));
            uint effectiveCpus=autoCpus?(uint)(x.Lightweight?mc.RecommendedLightweightCpus:mc.RecommendedDefaultCpus):(cpus!=0?cpus:(x.DefaultCpus is >=1 and <=HostCapabilities.MaxKernelGuestCpus?x.DefaultCpus:1u));
            if(effectiveCpus>(uint)mc.SafeMaxGuestCpus&&cpuRateCapPct==0)
                Console.Error.WriteLine($"[multicore] requested cpus={effectiveCpus} exceeds host topology safeMax={mc.SafeMaxGuestCpus}; consider --cpu-cap-pct {mc.RecommendedCpuCapPct} or --cpu-affinity {mc.RecommendedAffinity}");
            int RunSlot(BootSlotSelection sel){
                uint slotRam=sel.RamOverride??effectiveRam;
                uint slotCpus=sel.CpusOverride??effectiveCpus;
                var policy=Get(n,x.Id);
                // A slot must use the manifest's known graphical initrd. Safe and maintenance
                // boots have no display transport even when the stored preference is enabled.
                bool desktopBoot=engine==null&&x.DockerIsolated==null&&!resizeStorage&&!safeMode;
                string runId=ctl.PrepareRun();
                bool relay=a.WaylandRelay&&desktopBoot&&
                    string.Equals(sel.InitrdSha256,a.InitrdSha,StringComparison.OrdinalIgnoreCase);
                using var waylandRuntime=relay?new WaylandRuntime(x.Id,runId,policy.Wayland,policy.WaylandClipboard):null;
                // Sound rides the same graphical initrd and slot SHA as the Wayland relay.
                bool audioRelay=a.AudioRelay&&desktopBoot&&
                    string.Equals(sel.InitrdSha256,a.InitrdSha,StringComparison.OrdinalIgnoreCase);
                using var audioRuntime=audioRelay?new AudioRuntime(x.Id,runId,policy.Audio,policy.AudioCapture):null;
                // The explicit grant is tied to this machine ID and this helper build.
                // It never changes the restricted worker profile or its network access.
                using var virglRuntime=relay&&a.VirglRelay&&policy.Wayland
                    ? VirglRuntime.Create(x.Id,Environment.GetEnvironmentVariable(VirglRuntime.GrantName)) : null;
                string boot=x.Architecture=="amd64"?"console=hvc0 rdinit=/init"+(init=="systemd"&&!x.Lightweight&&!safeMode&&!resizeStorage?" chrix.init=systemd systemd.unit=multi-user.target systemd.getty_auto=no":""):root.Erofs?"console=hvc0 rdinit=/chrix-erofs-init":"console=hvc0 rdinit=/init systemd.unit=multi-user.target systemd.show_status=0 systemd.getty_auto=no";
                var share=host?.Share;
                string grantArgs=resizeStorage?"":GrantArgs(x)+(share==null?"":LiveGrants.MountArgument(share.Reference));
                if(share!=null&&sel.CmdlineExtra?.Contains("chrix.share=",StringComparison.Ordinal)==true)
                    throw new InvalidDataException("boot slot overrides the registered share mount");
                string extra=(!root.Erofs&&a.ForeignAbis?" chrix.abi=local":"")+((!Console.IsInputRedirected||Environment.GetEnvironmentVariable("CHRIX_INTERNAL_FOREGROUND_TTY")=="1")&&!resizeStorage?" chrix.tty=1":"")+(safeMode?" chrix.safe=1":"")+(discardUpper?" chrix.overlay=discard":"")+(resizeStorage?" chrix.storage=resize-poweroff":"")+(relay?" chrix.wayland=1":"")+(audioRelay?" chrix.audio=1":"")+(virglRuntime!=null?" chrix.virgl=1":"")+(audit?" chrix.x64-audit=1 chrix.x64-stats=1":"")+(string.IsNullOrEmpty(sel.CmdlineExtra)?"":" "+sel.CmdlineExtra)+grantArgs+(engine==null&&x.DockerIsolated==null?DevCmdline():(engine!=null?" chrix.docker=1":" chrix.isolated=1"));
                using var forkBanks=TakeForkBanks();
                return Broker.Run(new(Program.Runtime,sel.InitrdPath,sel.InitrdSha256,boot+extra,slotRam,mode,root.Path,x.RootSha,Path.Combine(envDir,"overlay.ext4"),resizeStorage?null:share?.HostPath??x.Share,!resizeStorage&&(share==null?x.ShareWrite:share.Reference.Mode=="rw"),!resizeStorage&&x.Network,resizeStorage?[]:x.Forwards,timeout,Arch:x.Architecture,Observe:observe||audit,InstanceId:x.Id,AllowHostCmds:resizeStorage?null:host?.Grants.HostCommands??allowHostCmds,AllowShm:!resizeStorage&&(host?.Grants.AllowShm==true||allowShm),Cpus:resizeStorage?1u:slotCpus,KernelPath:sel.KernelPath,KernelSha256:sel.KernelSha256,AdminOptIn:adminOptIn,LargePages:largePages,CpuAffinity:cpuAffinity,Priority:priority,CpuRateCapPct:cpuRateCapPct,FastNetwork:!resizeStorage&&fastNetwork,AdminFirewall:!resizeStorage&&adminFirewall,EtwDir:etwDir,SharedAotName:sharedAotName,GcLargePages:gcLargePages,WinTun:!resizeStorage&&winTun,UnsafeDiskCache:!resizeStorage&&unsafeDiskCache,AllowNonLoopbackForward:!resizeStorage&&allowNonLoopbackForward,EgressPolicy:effectiveEgress,ComputeBridge:resizeStorage?null:host?.Grants.Compute??computeBridge,Headless:liveOutput!=null,Live:live?new LiveBoot(x,host!):null,HostResources:host,ManagedPorts:!resizeStorage&&liveId!=null,Wayland:waylandRuntime,Audio:audioRuntime,Virgl:virglRuntime,ForkBanks:forkBanks),live||liveOutput!=null?Stream.Null:Console.OpenStandardInput(),liveOutput??Console.OpenStandardOutput(),ctl,cts.Token);
            }
            // Engine/isolated provisioning pins the exact kernel and initramfs; ignore the generic
            // slot/default selection instead of falling back to a non-containers kernel.
            var selected=engine!=null?new BootSlotSelection("engine",false,false,null,engine.FilePath(a.Initrd),a.InitrdSha,"",null,engine.Kernel,engine.KernelSha256):
                x.DockerIsolated!=null?new BootSlotSelection("isolated",false,false,null,x.DockerIsolated.FilePath(a.Initrd),a.InitrdSha,"",null,x.DockerIsolated.Kernel,x.DockerIsolated.KernelSha256):
                SlotManager.PrepareBoot(envDir,Asset(a,a.Initrd),a.InitrdSha);
            int exitCode=RunSlot(selected);
            if(selected.IsTrial&&exitCode!=0){
                SlotManager.RecordTrialFailure(envDir,selected.Slot,exitCode);
                if(autoRecover){
                    var fallback=SlotManager.PrepareBoot(envDir,Asset(a,a.Initrd),a.InitrdSha);
                    return RunSlot(fallback);
                }
            }
            return exitCode;
        }finally{Console.CancelKeyPress-=end;}}
    internal static Outcome Call(string n,Operation req,CancellationToken cancel=default,string? expectedId=null){var x=Get(n,expectedId);using var c=CancellationTokenSource.CreateLinkedTokenSource(cancel);c.CancelAfter(TimeSpan.FromSeconds(req.Timeout+12));return Control.Request(Pipe(x),req,c.Token).GetAwaiter().GetResult();}
    internal static int Stop(string n,string? expectedId=null){
        var bound=Get(n,expectedId);
        bool Idle(){_=Get(n,bound.Id);try{using var l=Lock(n);_=Get(n,bound.Id);return true;}
            catch(IOException){return false;}}
        if(Idle())return 0;
        var reply=Call(n,new("shutdown","poweroff"),expectedId:bound.Id);
        if(reply.Exit!=0)return reply.Exit;
        long end=Environment.TickCount64+180000;
        while(!Idle()){
            if(Environment.TickCount64>=end)throw new TimeoutException("guest accepted poweroff but has not stopped");
            Thread.Sleep(200);
        }
        return 0;
    }
    internal static string SnapDir(string n,string label)=>Path.Combine(Dir(n),"snapshots",Name(label));
    internal static object Checkpoint(string n,string label,string? expectedId=null){
        using var lease=Lock(n);var x=Get(n,expectedId);
        string srcDisk=Path.Combine(Dir(n),"overlay.ext4");
        CheckExt4Superblock(srcDisk);
        string final=SnapDir(n,label),s=Stage(final);
        long t0=System.Diagnostics.Stopwatch.GetTimestamp();
        string backend,sha;long bytes;
        try{
            string upper=Path.Combine(s,"overlay.ext4");
            backend=DiskCopy.Copy(srcDisk,upper);
            sha=Program.Hash(upper);bytes=new FileInfo(upper).Length;
            Write(Path.Combine(s,"snapshot.json"),new Snapshot(1,"cold-disk",x.Architecture,x.RootSha,sha,bytes));
            Directory.Move(s,final);
        }catch{RemoveStage(s);throw;}
        double ms=Math.Round((System.Diagnostics.Stopwatch.GetTimestamp()-t0)*1000.0/System.Diagnostics.Stopwatch.Frequency,2);
        return new{environment=n,label,kind="cold-disk",backend,bytes,upperSha=sha,checkpointMs=ms};
    }
    internal static void Validate(Snapshot s,string root,Assets a){if(s.Version!=1||s.Kind!="cold-disk"||s.Architecture!=a.Architecture||s.Architecture=="amd64"&&s.RootSha!=a.RootSha||s.RootSha!=root||s.Bytes<=0||s.Bytes>MaxDiskBytes||s.Bytes%512!=0||s.UpperSha?.Length!=64||!Regex.IsMatch(s.UpperSha,"^[0-9a-f]{64}$"))throw new InvalidDataException("incompatible snapshot");}
    static long Ceiling(string key,long limit){var text=Environment.GetEnvironmentVariable(key);if(text==null)return limit;
        if(!long.TryParse(text,NumberStyles.None,CultureInfo.InvariantCulture,out var bytes))throw new InvalidDataException("invalid byte budget: "+key);
        return Math.Min(limit,bytes); // A caller may tighten, never increase, a limit.
    }
    [DllImport("kernel32.dll",ExactSpelling=true,CharSet=CharSet.Unicode,SetLastError=true)]
    static extern bool GetDiskFreeSpaceExW(string directory,out ulong available,nint total,nint free);
    internal static void CheckSpace(string stage,long bytes){
        // Query the actual destination directory (mount points and the current user's quota matter).
        if(!GetDiskFreeSpaceExW(stage+Path.DirectorySeparatorChar,out var free,0,0))throw new IOException("cannot query cold-disk space",new Win32Exception(Marshal.GetLastWin32Error()));
        long available=Ceiling("CHRIX_COLD_SPACE_BUDGET_BYTES",(long)Math.Min((ulong)long.MaxValue,free));
        if(available<bytes+SpaceReserve)throw new IOException($"insufficient cold-disk space: need {bytes+SpaceReserve} bytes including reserve, available {available}");
    }
    internal static void CheckStageSpace(string stage,long bytes)=>CheckSpace(stage,bytes);
    static void PublishColdDisk(string n,Snapshot s,bool preallocate,Action<FileStream> fill){
        string final=Dir(n),stage=Stage(final);
        try{
            CheckSpace(stage,s.Bytes);
            using(var disk=DiskCopy.OpenNewStagingFile(Path.Combine(stage,"overlay.ext4"),preallocate,s.Bytes)){
                if(disk.Length!=0||disk.Position!=0)throw new InvalidDataException("staged disk is not a new empty file");
                bool deletePending=false,validData=false;
                try{
                    bool wantValidData=preallocate&&s.Bytes>=DiskCopy.MinValidDataBytes
                        &&OperatingSystem.IsWindowsVersionAtLeast(10,0,14393)
                        &&HostCapabilities.HasPrivilege("SeManageVolumePrivilege");
                    if(wantValidData){
                        // Use a revocable delete disposition (not FileOptions.DeleteOnClose) before
                        // extending the valid-data range. If it cannot be set, fall back to a plain
                        // full overwrite without SetFileValidData.
                        deletePending=DiskCopy.TrySetDeleteDisposition(disk.SafeFileHandle);
                        if(deletePending){
                            disk.SetLength(s.Bytes);disk.Position=0;
                            validData=DiskCopy.TrySetFileValidData(disk,s.Bytes);
                        }
                    }
                    fill(disk);
                    if(preallocate&&disk.Position!=s.Bytes)throw new InvalidDataException("staged disk was not fully overwritten");
                    disk.Flush(true);
                    if(disk.Length!=s.Bytes)throw new InvalidDataException("staged disk length mismatch");
                    disk.Position=0;
                    if(Convert.ToHexStringLower(SHA256.HashData(disk))!=s.UpperSha)throw new InvalidDataException("staged disk digest mismatch");
                    // Keep the minimal upper-disk contract enforced by Broker.Run; this is not fsck.
                    disk.Position=1024;Span<byte> sb=stackalloc byte[136];disk.ReadExactly(sb);
                    if(sb[56]!=0x53||sb[57]!=0xef||!sb.Slice(120,12).SequenceEqual("chrix-g1-rw\0"u8))throw new InvalidDataException("not a Chrix ext4 upper");
                    Write(Path.Combine(stage,"environment.json"),New(n,s.RootSha,"restricted",null,false,[]) with{Architecture=s.Architecture});
                    if(deletePending)DiskCopy.ClearDeleteDisposition(disk.SafeFileHandle);
                }catch{
                    if(validData){try{disk.SetLength(0);disk.Position=0;}catch{}}
                    throw;
                }
            }
            // Windows requires closing child handles for the rename. No second disk copy or overwrite.
            if(!File.Exists(Path.Combine(stage,"overlay.ext4")))throw new IOException("staged disk disappeared before publish");
            Directory.Move(stage,final);
        }catch{RemoveStage(stage);throw;}
    }
    internal static object Restore(string source,string label,string n){var x=Get(source);var a=ReadAssets(x.Architecture);var d=SnapDir(source,label);var s=Read<Snapshot>(Path.Combine(d,"snapshot.json"));Validate(s,x.RootSha,a);_=DistroImages.Resolve(s.RootSha,a);
        using var src=File.OpenRead(Path.Combine(d,"overlay.ext4"));if(src.Length!=s.Bytes)throw new InvalidDataException("snapshot disk length mismatch");
        PublishColdDisk(n,s,false,dst=>DiskCopy.Copy(src,dst));return new{name=n,restored=label,newEnvironment=true};}
    internal static object Export(string n,string label,string output){var x=Get(n);var a=ReadAssets(x.Architecture);string d=SnapDir(n,label),src=Path.Combine(d,"overlay.ext4");var s=Read<Snapshot>(Path.Combine(d,"snapshot.json"));Validate(s,x.RootSha,a);_=DistroImages.Resolve(s.RootSha,a);if(Program.Hash(src)!=s.UpperSha)throw new IOException("snapshot changed");string file=Path.GetFullPath(output),tmp=file+"."+Guid.NewGuid().ToString("N")+".part";try{using(var z=ZipFile.Open(tmp,ZipArchiveMode.Create)){z.CreateEntryFromFile(src,"overlay.ext4",CompressionLevel.Fastest);z.CreateEntryFromFile(Path.Combine(d,"snapshot.json"),"snapshot.json");}File.Move(tmp,file,false);}finally{if(File.Exists(tmp))File.Delete(tmp);}return new{path=file,kind=s.Kind,includesHostGrants=false};}
    internal static object Import(string input,string n){
        using var archive=File.OpenRead(input);
        if(archive.Length>Ceiling("CHRIX_IMPORT_MAX_ARCHIVE_BYTES",MaxArchiveBytes))throw new InvalidDataException("archive size limit");
        ColdZip.CheckDirectory(archive); // before ZipArchive materializes entry objects
        using var z=new ZipArchive(archive,ZipArchiveMode.Read);
        if(z.Entries.Count!=2)throw new InvalidDataException("unexpected archive entries");
        var h=z.GetEntry("snapshot.json")??throw new InvalidDataException("no manifest");
        var disk=z.GetEntry("overlay.ext4")??throw new InvalidDataException("no disk");
        if(h.IsEncrypted||disk.IsEncrypted)throw new InvalidDataException("encrypted cold-disk entry");
        if(h.Length is <=0 or >MaxRecordBytes||h.CompressedLength is <=0 or >2*MaxRecordBytes)throw new InvalidDataException("manifest size");
        if(disk.Length is <=0 or >MaxDiskBytes||disk.CompressedLength<=0||disk.CompressedLength>archive.Length-h.CompressedLength)throw new InvalidDataException("disk entry size");
        Snapshot s;using(var manifest=h.Open())s=ReadRecord<Snapshot>(manifest,h.Length);if(s.Architecture is not ("arm64" or "amd64"))throw new InvalidDataException("incompatible snapshot architecture");var a=ReadAssets(s.Architecture);Validate(s,s.RootSha,a);_=DistroImages.Resolve(s.RootSha,a);
        if(disk.Length!=s.Bytes)throw new InvalidDataException("disk entry and manifest length mismatch");
        using var src=disk.Open(); // validate the entry/decoder before reserving space for the output
        PublishColdDisk(n,s,true,dst=>{byte[] buf=new byte[65536];long left=s.Bytes;
            while(left>0){int count=(int)Math.Min(left,buf.Length);src.ReadExactly(buf.AsSpan(0,count));dst.Write(buf,0,count);left-=count;}
            if(src.ReadByte()!=-1)throw new InvalidDataException("extra disk bytes");});
        return new{name=n,imported=true,hostGrants="none"};}
    internal static string TemplatesRoot()=>Path.Combine(Home,".templates");
    internal static string TemplateDir(string name)=>Path.Combine(TemplatesRoot(),Name(name));
    internal static void CheckExt4Superblock(string diskPath){
        using var f=File.OpenRead(diskPath);
        if(f.Length<=1160||f.Length%512!=0)throw new InvalidDataException("invalid template disk length");
        f.Position=1024;Span<byte> sb=stackalloc byte[136];f.ReadExactly(sb);
        if(sb[56]!=0x53||sb[57]!=0xef||!sb.Slice(120,12).SequenceEqual("chrix-g1-rw\0"u8))throw new InvalidDataException("not a Chrix ext4 upper");
    }
    internal static object TemplateSave(string source,string templateName,string label=""){
        using var lease=Lock(source);var x=Get(source);
        string srcDisk=Path.Combine(Dir(source),"overlay.ext4");
        CheckExt4Superblock(srcDisk);
        string final=TemplateDir(templateName),stage=Stage(final);
        long t0=System.Diagnostics.Stopwatch.GetTimestamp();
        string backend,sha;long bytes;
        try{
            string dstDisk=Path.Combine(stage,"overlay.ext4");
            backend=DiskCopy.Copy(srcDisk,dstDisk);
            sha=Program.Hash(dstDisk);bytes=new FileInfo(dstDisk).Length;
            uint defRam=x.DefaultRam>=Admission.MinGuestRamMiB&&x.DefaultRam<=Admission.MaxGuestRamMiBFor(x.Architecture)?x.DefaultRam:(x.Lightweight?64u:512u);
            var rec=new TemplateRecord(1,Name(templateName),x.Architecture,x.RootSha,sha,bytes,x.Lightweight,defRam,string.IsNullOrWhiteSpace(label)?source:label,DateTime.UtcNow.ToString("O"));
            Write(Path.Combine(stage,"template.json"),rec);
            Directory.Move(stage,final);
        }catch{RemoveStage(stage);throw;}
        double ms=Math.Round((System.Diagnostics.Stopwatch.GetTimestamp()-t0)*1000.0/System.Diagnostics.Stopwatch.Frequency,2);
        return new{template=Name(templateName),source,architecture=x.Architecture,backend,bytes,upperSha=sha,saveMs=ms};
    }
    internal static List<object> TemplateList(){
        List<object> result=[];string root=TemplatesRoot();if(!Directory.Exists(root))return result;
        foreach(string d in Directory.EnumerateDirectories(root)){
            string n=Path.GetFileName(d);if(n.StartsWith('.'))continue;
            try{var t=Read<TemplateRecord>(Path.Combine(d,"template.json"));if(t.Version==1&&t.Name==n)result.Add(t);}
            catch(Exception e)when(e is IOException or ArgumentException or JsonException){}
        }
        return result;
    }
    internal static object TemplateFork(string templateName,string newEnv,string profile="restricted",string? cacheDir=null,bool fromSharedCache=false,string? arch="amd64"){
        if(fromSharedCache){
            string? sharedDisk=SharedCacheService.TryResolveReadOnlyArtifact("template",templateName,arch??"amd64");
            if(string.IsNullOrEmpty(sharedDisk))throw new FileNotFoundException("shared cache template not found: "+templateName);
            CheckExt4Superblock(sharedDisk);
            var a=ReadAssets(arch);
            string? roShareShared=cacheDir==null?null:Path.GetFullPath(cacheDir);
            var metaShared=Offline(New(newEnv,a.RootSha,profile,roShareShared,false,[]),profile=="restricted") with{Architecture=a.Architecture,DefaultRam=512u};
            long t0s=System.Diagnostics.Stopwatch.GetTimestamp();
            string backendShared="";
            Populate(newEnv,metaShared,d=>backendShared=DiskCopy.Copy(sharedDisk,d));
            double msShared=Math.Round((System.Diagnostics.Stopwatch.GetTimestamp()-t0s)*1000.0/System.Diagnostics.Stopwatch.Frequency,2);
            return new{name=Name(newEnv),fromTemplate=templateName,fromSharedCache=true,architecture=a.Architecture,profile=metaShared.Profile,backend=backendShared,bytes=new FileInfo(sharedDisk).Length,forkMs=msShared,cacheShare=roShareShared!=null,grantsRebound=false};
        }
        string dir=TemplateDir(templateName);if(!Directory.Exists(dir)||File.GetAttributes(dir).HasFlag(FileAttributes.ReparsePoint))throw new DirectoryNotFoundException("template not found: "+templateName);
        var t=Read<TemplateRecord>(Path.Combine(dir,"template.json"));
        if(t.Version!=1||t.Name!=Name(templateName)||t.Architecture is not ("arm64" or "amd64")||t.Bytes<=0||t.Bytes>MaxDiskBytes||t.Bytes%512!=0||t.UpperSha?.Length!=64||!Regex.IsMatch(t.UpperSha,"^[0-9a-f]{64}$"))throw new InvalidDataException("incompatible template");
        string srcDisk=Path.Combine(dir,"overlay.ext4");
        if(new FileInfo(srcDisk).Length!=t.Bytes)throw new InvalidDataException("template disk length mismatch");
        CheckExt4Superblock(srcDisk);
        string? roShare=cacheDir==null?null:Path.GetFullPath(cacheDir);
        var meta=Offline(New(newEnv,t.RootSha,profile,roShare,false,[]),profile=="restricted") with{Architecture=t.Architecture,Lightweight=t.Lightweight,DefaultRam=t.DefaultRam};
        long t0=System.Diagnostics.Stopwatch.GetTimestamp();
        string backend="";
        Populate(newEnv,meta,d=>backend=DiskCopy.Copy(srcDisk,d));
        double ms=Math.Round((System.Diagnostics.Stopwatch.GetTimestamp()-t0)*1000.0/System.Diagnostics.Stopwatch.Frequency,2);
        return new{name=Name(newEnv),fromTemplate=t.Name,architecture=t.Architecture,profile=meta.Profile,backend,bytes=t.Bytes,forkMs=ms,cacheShare=roShare!=null,grantsRebound=false};
    }
    internal static object TemplateDelete(string templateName){
        string dir=TemplateDir(templateName);if(!Directory.Exists(dir)||File.GetAttributes(dir).HasFlag(FileAttributes.ReparsePoint))throw new DirectoryNotFoundException("template not found: "+templateName);
        RemoveStage(dir);return new{template=Name(templateName),deleted=true};
    }
}

// Bound both the number and the physical span of directory entries *before* feeding the
// archive to ZipArchive. Its Entries property eagerly parses the entire central directory.
internal static class ColdZip
{
    static ushort U16(ReadOnlySpan<byte> s,int at)=>BinaryPrimitives.ReadUInt16LittleEndian(s[at..]);
    static uint U32(ReadOnlySpan<byte> s,int at)=>BinaryPrimitives.ReadUInt32LittleEndian(s[at..]);
    static ulong U64(ReadOnlySpan<byte> s,int at)=>BinaryPrimitives.ReadUInt64LittleEndian(s[at..]);
    internal static void CheckDirectory(FileStream file){
        const int footer=22;long length=file.Length;
        if(length<footer)throw new InvalidDataException("missing ZIP directory");
        byte[] tail=new byte[(int)Math.Min(length,footer+ushort.MaxValue)];file.Position=length-tail.Length;file.ReadExactly(tail);
        int p=tail.AsSpan(0,tail.Length-footer+4).LastIndexOf("PK\x05\x06"u8);
        if(p<0||p+footer+U16(tail,p+20)!=tail.Length)throw new InvalidDataException("invalid ZIP directory footer");
        var e=tail.AsSpan(p);long end=length-tail.Length+p;
        if(U32(e,4)!=0)throw new InvalidDataException("multi-volume archive not supported");
        var count=U16(e,10);if(U16(e,8)!=count||count is not (2 or ushort.MaxValue))throw new InvalidDataException("unexpected archive entries");
        ulong size=U32(e,12),start=U32(e,16);
        if(count==ushort.MaxValue||size==uint.MaxValue||start==uint.MaxValue||start+size!=(ulong)end){
            // Standard single-disk ZIP64 end record and locator used for large v1 exports.
            const int ext=56+20;if(end<ext)throw new InvalidDataException("invalid ZIP64 directory");
            Span<byte> z=stackalloc byte[ext];end-=ext;file.Position=end;file.ReadExactly(z);
            if(U32(z,0)!=0x06064b50||U64(z,4)!=44||U64(z,16)!=0||U64(z,24)!=2||U64(z,32)!=2||
               U32(z,56)!=0x07064b50||U32(z,60)!=0||U64(z,64)!=(ulong)end||U32(z,72)!=1||
               (size!=uint.MaxValue&&size!=U64(z,40))||(start!=uint.MaxValue&&start!=U64(z,48)))throw new InvalidDataException("invalid ZIP64 directory");
            size=U64(z,40);start=U64(z,48);
        }
        if(size is <92 or >65536||size>(ulong)end||start!=(ulong)end-size)throw new InvalidDataException("ZIP directory size limit");
        file.Position=0;
    }
}
internal static class DiskCopy
{
    const uint FsctlDuplicateExtentsToFile=0x00098344;
    const uint FsctlSetSparse=0x000900C4;
    const uint FsctlQueryAllocatedRanges=0x000940CF;
    static readonly byte[] Zero1MiB=new byte[1<<20];
    [StructLayout(LayoutKind.Sequential)]struct Extents{internal nint Source;internal long From,To,Bytes;}
    [StructLayout(LayoutKind.Sequential)]struct FileRange{internal long Offset,Length;}
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool DeviceIoControl(SafeFileHandle h,uint code,ref Extents data,int len,nint output,int outSize,out int got,nint overlapped);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool DeviceIoControl(SafeFileHandle h,uint code,nint input,int inSize,nint output,int outSize,out int got,nint overlapped);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool DeviceIoControl(SafeFileHandle h,uint code,ref FileRange query,int inSize,[Out] FileRange[] ranges,int outSize,out int got,nint overlapped);
    [DllImport("kernel32.dll",ExactSpelling=true,CharSet=CharSet.Unicode,SetLastError=true)]static extern bool GetDiskFreeSpaceW(string? root,out uint sectorsPerCluster,out uint bytesPerSector,out uint freeClusters,out uint totalClusters);
    [DllImport("kernel32.dll",ExactSpelling=true,SetLastError=true)]static extern bool SetFileValidData(SafeFileHandle hFile,long validDataLength);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool SetFileInformationByHandle(SafeFileHandle hFile,int fileInformationClass,ref byte info,uint size);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool SetFileInformationByHandleLong(SafeFileHandle hFile,int fileInformationClass,ref long info,uint size);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern SafeFileHandle CreateFileW(string lpFileName,uint dwDesiredAccess,uint dwShareMode,nint lpSecurityAttributes,uint dwCreationDisposition,uint dwFlagsAndAttributes,nint hTemplateFile);
    [DllImport("chrix-job",ExactSpelling=true)]static extern int chrix_sha256_sparse_handle(SafeFileHandle file,ulong length,[Out] byte[] outSha32);
    [DllImport("chrix-job",ExactSpelling=true)]static extern int chrix_sha256_copy_sparse(SafeFileHandle srcFile,SafeFileHandle dstFile,ulong length,int flushDst,[Out] byte[] outSha32);
    internal const long MinValidDataBytes=16L<<20;
    const uint GenericRead=0x80000000,GenericWrite=0x40000000,DeleteAccess=0x00010000,CreateNewDisposition=1,NormalAttributes=0x80;
    // Open a fresh staging file with DELETE access so a revocable FileDispositionInfo delete flag can
    // protect the pre-SetFileValidData window (crash leaves no readable uninitialized blocks).
    internal static FileStream OpenNewStagingFile(string path,bool preallocate,long length){
        if(!OperatingSystem.IsWindows())
            return new FileStream(path,new FileStreamOptions{Mode=FileMode.CreateNew,Access=FileAccess.ReadWrite,Share=FileShare.None,PreallocationSize=preallocate?length:0});
        var handle=CreateFileW(path,GenericRead|GenericWrite|DeleteAccess,0,0,CreateNewDisposition,NormalAttributes,0);
        if(handle.IsInvalid)throw new IOException("cannot create staged disk",new Win32Exception(Marshal.GetLastWin32Error()));
        try{
            if(preallocate&&length>0){
                long allocation=length;
                if(!SetFileInformationByHandleLong(handle,5 /* FileAllocationInfo */,ref allocation,8))
                    throw new IOException("cannot preallocate staged disk",new Win32Exception(Marshal.GetLastWin32Error()));
            }
            return new FileStream(handle,FileAccess.ReadWrite,4096,false);
        }catch{handle.Dispose();throw;}
    }
    internal static bool TrySetDeleteDisposition(SafeFileHandle handle){
        if(!OperatingSystem.IsWindows()||handle is null||handle.IsInvalid||handle.IsClosed)return false;
        try{
            byte delete=1;
            return SetFileInformationByHandle(handle,4 /* FileDispositionInfo */,ref delete,1);
        }catch(Exception e)when(e is IOException or UnauthorizedAccessException or DllNotFoundException or EntryPointNotFoundException or NotSupportedException){return false;}
    }
    internal static void ClearDeleteDisposition(SafeFileHandle handle){
        byte keep=0;
        if(!SetFileInformationByHandle(handle,4 /* FileDispositionInfo */,ref keep,1))
            throw new IOException("cannot clear delete disposition on staged disk",new Win32Exception(Marshal.GetLastWin32Error()));
    }
    // Only a newly created, empty, non-reparse file that is about to be fully overwritten from 0..length
    // may use SetFileValidData. Missing privilege or any ineligible state silently falls back to the
    // normal zero-filled write path without losing data.
    internal static bool TrySetFileValidData(FileStream file,long length){
        if(!OperatingSystem.IsWindows()||length<MinValidDataBytes)return false;
        try{
            var handle=file.SafeFileHandle;
            if(handle is null||handle.IsInvalid||handle.IsClosed)return false;
            if(!file.CanWrite||!file.CanSeek||file.Position!=0||file.Length!=length)return false;
            var attrs=File.GetAttributes(handle);
            if((attrs&(FileAttributes.Directory|FileAttributes.ReparsePoint|FileAttributes.SparseFile))!=0)return false;
            if(!HostCapabilities.HasPrivilege("SeManageVolumePrivilege")||!HostCapabilities.TryEnablePrivilege("SeManageVolumePrivilege"))return false;
            return SetFileValidData(handle,length);
        }catch(Exception e)when(e is IOException or UnauthorizedAccessException or ObjectDisposedException or DllNotFoundException or EntryPointNotFoundException or NotSupportedException){return false;}
    }
    static void AppendZeros(IncrementalHash hash,long count){
        while(count>0){
            int step=(int)Math.Min(Zero1MiB.Length,count);
            hash.AppendData(Zero1MiB,0,step);
            count-=step;
        }
    }
    static bool TryQueryAllocatedRanges(FileStream file,long len,out List<FileRange> result){
        result=[];
        if(!OperatingSystem.IsWindows()||len<(1L<<20))return false;
        if(!File.GetAttributes(file.SafeFileHandle).HasFlag(FileAttributes.SparseFile))return false;
        var ranges=new FileRange[256];
        long pos=0;
        while(pos<len){
            var q=new FileRange{Offset=pos,Length=len-pos};
            bool ok=DeviceIoControl(file.SafeFileHandle,FsctlQueryAllocatedRanges,ref q,Marshal.SizeOf<FileRange>(),ranges,ranges.Length*Marshal.SizeOf<FileRange>(),out int got,0);
            int err=ok?0:Marshal.GetLastWin32Error();
            if(!ok&&err!=234)return false; // 234 = ERROR_MORE_DATA
            int cnt=got/Marshal.SizeOf<FileRange>();
            if(cnt==0)return ok; // No progress with ERROR_MORE_DATA requires a full scan.
            for(int i=0;i<cnt;i++){
                var r=ranges[i];
                if(r.Offset<pos||r.Length<=0||r.Offset>len-r.Length)return false;
                result.Add(r);
                pos=r.Offset+r.Length;
            }
            if(ok)break;
        }
        return true;
    }
    // Bit-identical SHA-256 using native SHA-NI zero-hole acceleration (with managed fallback).
    internal static string SparseSha256(FileStream file){
        long len=file.Length;
        if(len==0){file.Position=0;return Convert.ToHexStringLower(SHA256.HashData(ReadOnlySpan<byte>.Empty));}
        if(OperatingSystem.IsWindows()&&len>=(1L<<20)){
            try{
                if(file.CanWrite)file.Flush(false);
                file.Position=0;
                byte[] digest=new byte[32];
                if(chrix_sha256_sparse_handle(file.SafeFileHandle,(ulong)len,digest)==1){
                    file.Position=0;
                    return Convert.ToHexStringLower(digest);
                }
            }catch(DllNotFoundException){}
            catch(EntryPointNotFoundException){}
        }
        using var hash=IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buf=System.Buffers.ArrayPool<byte>.Shared.Rent(1<<20);
        try{
            if(TryQueryAllocatedRanges(file,len,out var ranges)){
                long cursor=0;
                foreach(var r in ranges){
                    if(r.Offset>cursor)AppendZeros(hash,r.Offset-cursor);
                    file.Position=r.Offset;
                    long rem=r.Length;
                    while(rem>0){
                        int want=(int)Math.Min(buf.Length,rem);
                        file.ReadExactly(buf.AsSpan(0,want));
                        hash.AppendData(buf,0,want);
                        rem-=want;
                    }
                    cursor=r.Offset+r.Length;
                }
                if(cursor<len)AppendZeros(hash,len-cursor);
            }else{
                file.Position=0;
                long rem=len;
                while(rem>0){
                    int want=(int)Math.Min(buf.Length,rem);
                    file.ReadExactly(buf.AsSpan(0,want));
                    hash.AppendData(buf,0,want);
                    rem-=want;
                }
            }
            file.Position=0;
            return Convert.ToHexStringLower(hash.GetHashAndReset());
        }finally{System.Buffers.ArrayPool<byte>.Shared.Return(buf,clearArray:true);}
    }
    internal static string HashFile(string path){
        using var f=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read|FileShare.Delete);
        return SparseSha256(f);
    }
    internal static (ulong[] Words,uint Bits) QueryNonZero1MiBBitmap(FileStream file,long length){
        if(length<=0)return ([],0u);
        uint bits=checked((uint)((length+(1L<<20)-1)>>20));
        var words=new ulong[(bits+63u)>>6];
        if(TryQueryAllocatedRanges(file,length,out var ranges)){
            foreach(var r in ranges){
                long first=r.Offset>>20,last=(r.Offset+r.Length-1)>>20;
                for(long c=first;c<=last;c++)words[c>>6]|=1UL<<((int)c&63);
            }
        }else{
            for(uint c=0;c<bits;c++)words[c>>6]|=1UL<<((int)c&63);
        }
        return (words,bits);
    }
    static long QueryClusterSize(string? path){
        if(!OperatingSystem.IsWindows()||string.IsNullOrEmpty(path))return 65536;
        string? root=Path.GetPathRoot(Path.GetFullPath(path));
        if(!string.IsNullOrEmpty(root)&&GetDiskFreeSpaceW(root,out uint spc,out uint bps,out _,out _)){
            long c=(long)spc*bps;if(c>=4096&&c<=65536&&(c&(c-1))==0)return c;
        }
        return 65536;
    }
    static void CopyRange(FileStream s,FileStream d,long start,long length,byte[] buf){
        long off=start,end=start+length;s.Position=off;
        while(off<end){
            var span=buf.AsSpan(0,(int)Math.Min(buf.Length,end-off));
            s.ReadExactly(span);
            if(span.ContainsAnyExcept((byte)0)){d.Position=off;d.Write(span);}
            off+=span.Length;
        }
    }
    internal static string Copy(string src,string dst){using var s=new FileStream(src,FileMode.Open,FileAccess.Read,FileShare.Read);using var d=new FileStream(dst,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None);var result=Copy(s,d,QueryClusterSize(dst));d.Flush(true);return result;}
    // Single-pass copy + bit-identical SHA-256: uses ReFS block-clone + SparseSha256 when supported,
    // or NTFS FSCTL_QUERY_ALLOCATED_RANGES sparse copy + incremental SHA-256 with zero-hole skip.
    internal static string CopyAndHash(FileStream s,FileStream d,out string sha256,bool flush=true,long clusterSize=65536){
        long len=s.Length;
        bool srcSparse=OperatingSystem.IsWindows()&&File.GetAttributes(s.SafeFileHandle).HasFlag(FileAttributes.SparseFile);
        if(OperatingSystem.IsWindows()&&len>0){
            var vol=HostCapabilities.InspectPathVolume(d.Name);
            long effCluster=vol.ClusterBytes>0?vol.ClusterBytes:clusterSize;
            if(vol.SupportsBlockClone&&len%effCluster==0&&
               string.Equals(vol.VolumeRoot,HostCapabilities.InspectPathVolume(s.Name).VolumeRoot,StringComparison.OrdinalIgnoreCase)){
                // ReFS FSCTL_DUPLICATE_EXTENTS_TO_FILE duplicates on-disk extents; flush any dirty
                // Cache Manager pages in a writable source first so the clone is byte-identical.
                if(s.CanWrite)s.Flush(true);
                if(srcSparse)DeviceIoControl(d.SafeFileHandle,FsctlSetSparse,0,0,0,0,out _,0);
                d.SetLength(len);
                bool cloned=true;
                long chunk=(1L<<30)&~(effCluster-1);
                for(long off=0;off<len;){
                    long n=Math.Min(chunk,len-off);
                    var info=new Extents{Source=s.SafeFileHandle.DangerousGetHandle(),From=off,To=off,Bytes=n};
                    if(!DeviceIoControl(d.SafeFileHandle,FsctlDuplicateExtentsToFile,ref info,Marshal.SizeOf<Extents>(),0,0,out _,0)){cloned=false;break;}
                    off+=n;
                }
                if(cloned){
                    if(flush)d.Flush(true);
                    sha256=SparseSha256(d);
                    return "block-clone";
                }
            }
        }
        if(OperatingSystem.IsWindows()&&len>=(1L<<20)){
            try{
                if(s.CanWrite)s.Flush(false);
                s.Position=0;d.SetLength(0);d.Position=0;
                byte[] digest=new byte[32];
                if(chrix_sha256_copy_sparse(s.SafeFileHandle,d.SafeFileHandle,(ulong)len,flush?1:0,digest)==1){
                    s.Position=0;d.Position=0;
                    sha256=Convert.ToHexStringLower(digest);
                    return "copy";
                }
            }catch(DllNotFoundException){}
            catch(EntryPointNotFoundException){}
        }
        d.SetLength(0);d.Position=0;s.Position=0;
        bool sparse=OperatingSystem.IsWindows()&&len>=(1L<<20)&&DeviceIoControl(d.SafeFileHandle,FsctlSetSparse,0,0,0,0,out _,0);
        if(sparse)d.SetLength(len);
        using var hash=IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buf=System.Buffers.ArrayPool<byte>.Shared.Rent(1<<20);
        try{
            if(sparse&&TryQueryAllocatedRanges(s,len,out var ranges)){
                long cursor=0;
                foreach(var r in ranges){
                    if(r.Offset>cursor)AppendZeros(hash,r.Offset-cursor);
                    s.Position=r.Offset;
                    long off=r.Offset,end=r.Offset+r.Length;
                    while(off<end){
                        int want=(int)Math.Min(buf.Length,end-off);
                        Span<byte> span=buf.AsSpan(0,want);
                        s.ReadExactly(span);
                        hash.AppendData(span);
                        if(span.ContainsAnyExcept((byte)0)){d.Position=off;d.Write(span);}
                        off+=want;
                    }
                    cursor=end;
                }
                if(cursor<len)AppendZeros(hash,len-cursor);
            }else{
                for(long off=0;off<len;){
                    int want=(int)Math.Min(buf.Length,len-off);
                    Span<byte> span=buf.AsSpan(0,want);
                    s.ReadExactly(span);
                    hash.AppendData(span);
                    if(!sparse||span.ContainsAnyExcept((byte)0)){d.Position=off;d.Write(span);}
                    off+=want;
                }
            }
            if(flush)d.Flush(true);
            sha256=Convert.ToHexStringLower(hash.GetHashAndReset());
            return "copy";
        }finally{System.Buffers.ArrayPool<byte>.Shared.Return(buf,clearArray:true);}
    }
    // A freshly created template destination has no stale extents. Validate
    // the same bytes that we write and avoid rereading a dense GiB of zeros.
    internal static bool MaterializeTemplate(FileStream source, FileStream destination, string expected)
        => MaterializeTemplate(source, destination, expected, out _);
    internal static bool MaterializeTemplate(FileStream source, FileStream destination, string expected, out string backend)
    {
        if (source.Position != 0 || destination.Length != 0 || destination.Position != 0)
            throw new ArgumentException("Template copy requires a fresh destination and a rewound source.");
        long cluster = OperatingSystem.IsWindows() ? QueryClusterSize(destination.Name) : 65536;
        if (OperatingSystem.IsWindows())
        {
            var volume = HostCapabilities.InspectPathVolume(destination.Name);
            if (volume.SupportsBlockClone && volume.ClusterBytes > 0 &&
                string.Equals(volume.VolumeRoot, HostCapabilities.InspectPathVolume(source.Name).VolumeRoot, StringComparison.OrdinalIgnoreCase))
            {
                if (!SparseSha256(source).Equals(expected, StringComparison.OrdinalIgnoreCase)) { backend = "block-clone"; return false; }
                source.Position = 0;
                backend = Copy(source, destination, volume.ClusterBytes);
                return true;
            }
        }
        backend = CopyAndHash(source, destination, out string actual, flush: false, clusterSize: cluster);
        return actual.Equals(expected, StringComparison.OrdinalIgnoreCase);
    }
    // The caller freezes guest writes and retains the output handle through handoff.
    // A transferred source may have no path. The clone ioctl enforces same-volume extents.
    internal static string CloneForFork(FileStream source,FileStream dest){
        long position=source.Position,len=source.Length;
        try{
            var volume=HostCapabilities.InspectPathVolume(dest.Name);
            // Zero disables the clone attempt and avoids sizing a dense file before sparse copy.
            long cluster=volume.SupportsBlockClone?volume.ClusterBytes:0;
            if(source.CanWrite){
                if(cluster>0&&len>0&&len%cluster==0)source.Flush(true);
                else source.Flush(false);
            }
            string backend=Copy(source,dest,cluster);
            dest.Flush(false); // Flush managed writes before duplicating the open handle.
            if(source.Length!=len||dest.Length!=len)throw new IOException("live fork disk length changed");
            dest.Position=0;
            return backend=="block-clone"?"section-clone":"section-copy";
        }finally{source.Position=position;}
    }
    internal static string Copy(FileStream s,FileStream d,long clusterSize=65536){
        if(d.Length!=0||d.Position!=0)throw new ArgumentException("DiskCopy requires a newly created empty destination file.");
        bool cloned=false;long len=s.Length;
        bool srcSparse=OperatingSystem.IsWindows()&&File.GetAttributes(s.SafeFileHandle).HasFlag(FileAttributes.SparseFile);
        if(OperatingSystem.IsWindows()&&clusterSize>0&&len>0&&len%clusterSize==0){
            if(srcSparse)DeviceIoControl(d.SafeFileHandle,FsctlSetSparse,0,0,0,0,out _,0);
            d.SetLength(len);cloned=true;
            long chunk=(1L<<30)&~(clusterSize-1);
            for(long off=0;off<len;){
                long n=Math.Min(chunk,len-off);
                var info=new Extents{Source=s.SafeFileHandle.DangerousGetHandle(),From=off,To=off,Bytes=n};
                if(!DeviceIoControl(d.SafeFileHandle,FsctlDuplicateExtentsToFile,ref info,Marshal.SizeOf<Extents>(),0,0,out _,0)){cloned=false;break;}
                off+=n;
            }
        }
        if(!cloned){
            d.SetLength(0);d.Position=0;s.Position=0;
            bool sparse=OperatingSystem.IsWindows()&&len>=1024*1024&&DeviceIoControl(d.SafeFileHandle,FsctlSetSparse,0,0,0,0,out _,0);
            if(sparse){
                d.SetLength(len);
                byte[] buf=System.Buffers.ArrayPool<byte>.Shared.Rent(1<<20);
                try{
                    if(srcSparse&&TryQueryAllocatedRanges(s,len,out var ranges)){
                        foreach(var r in ranges)CopyRange(s,d,r.Offset,r.Length,buf);
                    }else CopyRange(s,d,0,len,buf);
                }finally{System.Buffers.ArrayPool<byte>.Shared.Return(buf,clearArray:true);}
            }else{
                try{
                    s.CopyTo(d,1<<20);
                    if(d.Length!=len||d.Position!=len)throw new IOException("disk copy did not cover the full range");
                }catch{
                    try{d.SetLength(0);d.Position=0;}catch{}
                    throw;
                }
            }
        }
        return cloned?"block-clone":"copy";
    }
}
