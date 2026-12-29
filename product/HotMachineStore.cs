// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.MemoryMappedFiles;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Chrix.Devices;
using Microsoft.Win32.SafeHandles;

namespace Chrix.Product;

// The broker owns the directory, all file names and the only writable disk
// handle. Checkpoints are immutable. One rename publishes all four banks.
internal sealed record HotMachineRecord(int Version,string Environment,string EnvironmentId,string Label,
    string RootSha,string InitrdSha,string KernelSha,string ShimSha,uint Cpus,uint RamMiB,long DiskBytes,
    long RamBytes,string DiskSha,string RamSha,string NativeSha,string StateSha,string Backend,string CreatedUtc,
    string Architecture="")
{
    internal LiveMetadata? Metadata { get; init; }
    internal string EnvelopeSha { get; init; } = "";
}

internal static class HotMachineStore
{
    const int LegacyAmd64Version=3, LegacyIsaVersion=4;
    internal const string GuestRoot="/root/workspace";
    static uint MachineFor(string architecture)=>architecture switch{
        "amd64"=>62u,"arm64"=>183u,_=>throw new InvalidDataException("unsupported live guest architecture")};
    internal static bool MatchesBoundary(HotSnapshotData state,string architecture,uint cpus,uint ramMiB)
        =>state.Machine==MachineFor(architecture)&&state.Cpus==cpus&&state.RamMib==ramMiB&&state.Flags==HotSnapshot.FlagBoundary;
    internal static string Dir(string envDir)=>Path.Combine(envDir,"hot");
    internal static string PathFor(string envDir,string label)=>Path.Combine(Dir(envDir),Workspace.Name(label));
    internal static string PrivateMarker(string envDir,string label)=>Path.Combine(Dir(envDir),".ephemeral-"+Workspace.Name(label));
    internal static bool IsPrivate(string envDir,string label){
        try{_=File.GetAttributes(PrivateMarker(envDir,label));return true;}
        catch(Exception e)when(e is FileNotFoundException or DirectoryNotFoundException){return false;}
    }
    internal static void RejectLink(string path){
        if(File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint))throw new IOException("linked machine state refused");
    }
    [DllImport("kernel32.dll",EntryPoint="CreateFileW",ExactSpelling=true,CharSet=CharSet.Unicode,SetLastError=true)]
    static extern SafeFileHandle OpenFile(string path,uint access,uint share,nint attributes,uint disposition,uint flags,nint template);
    internal static FileStream OpenOwnedFile(string path){
        const uint read=0x80000000,openExisting=3,openReparsePoint=0x00200000;
        var handle=OpenFile(path,read,(uint)(FileShare.Read|FileShare.Delete),0,openExisting,openReparsePoint,0);
        try{
            if(handle.IsInvalid)throw new IOException("cannot open fixed live file",new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error()));
            if((File.GetAttributes(handle)&(FileAttributes.ReparsePoint|FileAttributes.Directory))!=0)
                throw new IOException("linked machine state refused");
            return new FileStream(handle,FileAccess.Read);
        }catch{handle.Dispose();throw;}
    }
    static byte[] ReadBounded(string path,int max){
        using var input=OpenOwnedFile(path);
        if(input.Length<=0||input.Length>max)throw new InvalidDataException("invalid machine state size");
        var bytes=new byte[(int)input.Length];input.ReadExactly(bytes);
        if(input.ReadByte()!=-1)throw new InvalidDataException("machine state changed while reading");
        return bytes;
    }
    internal static void Write(string dir,string file,byte[] bytes,bool flush=true){
        using var f=new FileStream(Path.Combine(dir,file),FileMode.CreateNew,FileAccess.Write,FileShare.None);
        f.Write(bytes);if(flush)f.Flush(true);
    }
    internal static string Seal(string dir,LiveMetadata metadata,bool flush=true){
        metadata.Validate();
        var bytes=JsonSerializer.SerializeToUtf8Bytes(metadata,LiveMetadata.Json);
        if(bytes.Length>LiveMetadata.MaxBytes)throw new InvalidDataException("live metadata exceeds its byte limit");
        Write(dir,"machine.json",bytes,flush);
        Write(dir,"machine.seal",SecretVault.ProtectDpapi(LiveMetadata.SealDigest(bytes)),flush);
        return Convert.ToHexStringLower(SHA256.HashData(bytes));
    }
    internal static HotMachineRecord Load(Instance source,string label){
        string env=Workspace.ExistingDir(source.Name),dir=PathFor(env,label);
        RejectLink(Dir(env));RejectLink(dir);
        byte[] raw=ReadBounded(Path.Combine(dir,"machine.json"),LiveMetadata.MaxBytes);
        byte[] seal=SecretVault.UnprotectDpapi(ReadBounded(Path.Combine(dir,"machine.seal"),4096));
        byte[] sha=SHA256.HashData(raw);
        HotMachineRecord m;
        if(seal.Length==33){
            if(!CryptographicOperations.FixedTimeEquals(seal,LiveMetadata.SealDigest(raw)))throw new InvalidDataException("live image seal or host mismatch");
            try{
                var v=JsonSerializer.Deserialize<LiveMetadata>(raw,LiveMetadata.Json)??throw new InvalidDataException("empty live image metadata");
                v.Validate();
                m=new(v.Version,v.Name,v.InstanceId,v.Tag,v.Runtime.RootSha256,v.Runtime.InitrdSha256,v.Runtime.KernelSha256,
                    v.Runtime.ShimSha256,v.Cpus,v.RamMiB,v.Banks.Disk.Bytes,v.Banks.Ram.Bytes,v.Banks.Disk.Sha256,v.Banks.Ram.Sha256,
                    v.Banks.Native.Sha256,v.Banks.State.Sha256,v.DiskBackend,v.CreatedUtc,v.Arch){Metadata=v};
            }catch(Exception e)when(e is JsonException or FormatException or InvalidOperationException){throw new InvalidDataException("invalid live image metadata",e);}
        }else{
            if(raw.Length>16384||!CryptographicOperations.FixedTimeEquals(seal,sha))throw new InvalidDataException("legacy live image seal mismatch");
            m=JsonSerializer.Deserialize<HotMachineRecord>(raw)??throw new InvalidDataException("empty machine metadata");
            // v3 had no ISA and could only be captured on amd64. Neither legacy version had resource metadata.
            if(m.Version==LegacyAmd64Version&&m.Architecture=="")m=m with{Architecture="amd64"};
            else if(m.Version!=LegacyIsaVersion)throw new InvalidDataException("unsupported live image version");
        }
        if(m.Architecture is not ("amd64" or "arm64")||m.Architecture!=source.Architecture)
            throw new InvalidDataException("live image architecture mismatch");
        if(m.Environment!=source.Name||m.EnvironmentId!=source.Id||m.RootSha!=source.RootSha||m.Label!=label||
           m.RamMiB<Admission.MinGuestRamMiB||m.RamMiB>Admission.MaxGuestRamMiBFor(m.Architecture)||m.Cpus is <1 or >8||m.RamBytes<=0||m.RamBytes>=((long)m.RamMiB<<20)||m.DiskBytes<=0||m.DiskBytes>Workspace.MaxDiskBytes||m.DiskBytes%512!=0)
            throw new InvalidDataException("live image identity mismatch");
        return m with{EnvelopeSha=Convert.ToHexStringLower(sha)};
    }
    internal static LiveRestore OpenRestore(Instance source,LiveOrigin origin,HotMachineRecord? preloaded=null){
        using var timing=preloaded==null?LiveTiming.Start("brokerRestore"):null;
        var record=preloaded??Load(source,origin.Label);
        timing?.Step("load");
        if(origin.Parent!=source.Name||origin.ParentId!=source.Id||record.EnvelopeSha!=origin.EnvelopeSha)
            throw new InvalidDataException("live source checkpoint binding changed");
        string env=Workspace.ExistingDir(source.Name),dir=PathFor(env,origin.Label);
        if(record.Backend is "section-clone" or "section-copy" &&
           (record.Metadata==null||!origin.Fork||!IsPrivate(env,origin.Label)))
            throw new InvalidDataException("transient banks require the pending private fork");
        var state=State(dir,record,source.DockerEngine!=null||source.DockerIsolated!=null);
        if(!HotSnapshot.TryParse(state,out var decoded,out _))throw new InvalidDataException("live worker state invalid");
        bool network=LiveMetadata.HasNetwork(decoded);
        if(network&&!source.Network)throw new UnauthorizedAccessException("source network authorization was retired");
        timing?.Step("openRestore");
        return new(origin,record,dir,state,network);
    }
    internal static byte[] State(string dir,HotMachineRecord m,bool engine=false){
        byte[] bytes=ReadBounded(Path.Combine(dir,"state.bin"),LiveWire.MaxSnapshotBytes);
        if(m.Metadata!=null&&bytes.LongLength!=m.Metadata.Banks.State.Bytes||
           Convert.ToHexStringLower(SHA256.HashData(bytes))!=m.StateSha||!HotSnapshot.TryParse(bytes,out var data,out _)||
           !MatchesBoundary(data,m.Architecture,m.Cpus,m.RamMiB)||data.Ram.RamBytes!=(ulong)m.RamBytes)
            throw new InvalidDataException("worker state mismatch");
        LiveMetadata.CheckDevices(data,m.Metadata?.Shares.Length??0,m.Metadata?.Ports.Length??0,engine);
        return bytes;
    }
    internal static FileStream OpenBank(string path,long length,string digest){
        var file=OpenOwnedFile(path);
        try{
            if(file.Length!=length||DiskCopy.SparseSha256(file)!=digest)throw new InvalidDataException("machine bank digest mismatch: "+Path.GetFileName(path));
            file.Position=0;return file;
        }catch{file.Dispose();throw;}
    }
    internal static List<object> List(Instance env){
        string envDir=Workspace.ExistingDir(env.Name),root=Dir(envDir);List<object> items=[];
        if(!Directory.Exists(root))return items;
        RejectLink(root);
        foreach(string path in Directory.EnumerateDirectories(root).Order(StringComparer.Ordinal)){
            string label=Path.GetFileName(path);if(label.StartsWith('.'))continue;
            try{if(IsPrivate(envDir,label))continue;var m=Load(env,label);items.Add(new{label,m.CreatedUtc,m.Cpus,m.RamMiB,m.Backend,m.StateSha});}
            catch(Exception e)when(e is IOException or InvalidDataException or ArgumentException or JsonException or CryptographicException or UnauthorizedAccessException){items.Add(new{label,valid=false});}
        }
        return items;
    }
    internal static void RemoveOwned(string dir){
        if(!Directory.Exists(dir))return;
        RejectLink(dir);
        foreach(var name in new[]{"machine.json","machine.seal","state.bin","kernel.bin","ram.bin","overlay.ext4"})File.Delete(Path.Combine(dir,name));
        Directory.Delete(dir,false);
    }
}

internal sealed record LiveOrigin(string Parent,string ParentId,string Label,string EnvelopeSha,bool Fork=false,bool AllocateOnConflict=false);
internal sealed record LiveBoot(Instance Guest,LiveResources Resources)
{
    internal LiveOrigin? Origin=>Resources.Restore?.Origin;
}

internal sealed class LiveSession:IDisposable
{
    [DllImport("chrix-job",ExactSpelling=true)]static extern nint chrix_live_read_view(nint job,SafeMemoryMappedFileHandle section);
    [DllImport("chrix-job",ExactSpelling=true)]static extern int chrix_live_capture_banks(
        nint job,ulong heapOrigin,ulong ramBase,ulong ramBytes,ulong kernelBase,ulong kernelBytes,
        ulong freeMapVa,ulong freeBits,SafeFileHandle ramFile,SafeFileHandle kernelFile,
        [Out] byte[] outRamSha32,[Out] byte[] outKernelSha32);
    [DllImport("chrix-job",ExactSpelling=true)]static extern int chrix_live_capture_sections(
        nint job,ulong heapOrigin,ulong ramBase,ulong ramBytes,ulong kernelBase,ulong kernelBytes,
        ulong freeMapVa,ulong freeBits,SafeMemoryMappedFileHandle ram,SafeMemoryMappedFileHandle kernel,
        [Out] ulong[] words,uint wordCount,out ulong kernelBitmap);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool DeviceIoControl(SafeFileHandle h,uint code,nint p,int n,nint q,int m,out int used,nint async);
    sealed class PreVerifiedBanks(FileStream ram,FileStream kernel,ulong[] ramBitmap,uint ramBits,ulong kernelBitmap):IDisposable
    {
        internal FileStream? Ram=ram,Kernel=kernel;
        internal readonly ulong[] RamBitmap=ramBitmap;
        internal readonly uint RamBits=ramBits;
        internal readonly ulong KernelBitmap=kernelBitmap;
        public void Dispose(){Ram?.Dispose();Ram=null;Kernel?.Dispose();Kernel=null;}
    }
    readonly BootPlan plan;
    readonly LiveBoot live;
    readonly FileStream disk;
    readonly Func<long>? getDiskWriteSeq;
    readonly string kernelSha,shimSha;
    readonly Task<PreVerifiedBanks>? preVerify;
    readonly object gate=new();
    nint job;
    uint workerPid;
    bool prepared,ready,disposed;
    uint seq;
    Capture? capture;
    IDisposable? pendingTransfer;
    LiveTiming? startup=LiveTiming.Start("liveSession");
    internal LiveSession(BootPlan plan,LiveBoot live,FileStream disk,Func<long>? getDiskWriteSeq=null){
        if(plan.Arch!=live.Guest.Architecture)throw new InvalidDataException("live launch architecture mismatch");
        this.plan=plan;this.live=live;this.disk=disk;this.getDiskWriteSeq=getDiskWriteSeq;
        // Match the native runtime owner: x64/ for amd64, worker/ for arm64, or an explicit slot kernel.
        string runtime=Path.GetFullPath(plan.Runtime);
        string kernel=plan.KernelPath??Path.Combine(plan.Arch=="amd64"
            ?Path.Combine(Path.GetDirectoryName(runtime)!,"x64"):runtime,"chrix-kernel.dll");
        kernelSha=Program.Hash(kernel);shimSha=Program.Hash(Path.Combine(runtime,"chrix-device-shim.dll"));
        if(live.Resources.Restore is {} restored){
            CheckRuntime(restored.Record);
            if((restored.Record.Backend is "section-clone" or "section-copy")!=(plan.ForkBanks!=null))
                throw new InvalidDataException("live fork banks do not match the sealed transfer");
            if(plan.ForkBanks==null)preVerify=Task.Run(()=>PreVerifyBanks(restored));
        }
        startup?.Step("runtime");
    }
    void CheckRuntime(HotMachineRecord m){
        if(m.Architecture!=plan.Arch)throw new InvalidDataException("live image architecture mismatch");
        if(m.KernelSha!=kernelSha||m.ShimSha!=shimSha||m.InitrdSha!=plan.Digest||m.RootSha!=live.Guest.RootSha||m.RamMiB!=plan.Ram||m.Cpus!=plan.Cpus||disk.Length!=m.DiskBytes)
            throw new IOException("different live runtime, disk or topology");
    }
    PreVerifiedBanks PreVerifyBanks(LiveRestore restored){
        var m=restored.Record;
        var dir=restored.Directory;
        var diskTask=Task.Run(()=>{
            disk.Position=0;
            try{
                if(DiskCopy.SparseSha256(disk)!=m.DiskSha)throw new IOException("live child disk changed");
            }finally{disk.Position=0;}
        });
        var ramTask=Task.Run(()=>{
            var f=HotMachineStore.OpenBank(Path.Combine(dir,"ram.bin"),m.RamBytes,m.RamSha);
            try{var bm=DiskCopy.QueryNonZero1MiBBitmap(f,m.RamBytes);return (f,bm.Words,bm.Bits);}
            catch{f.Dispose();throw;}
        });
        var kernTask=Task.Run(()=>{
            var f=HotMachineStore.OpenBank(Path.Combine(dir,"kernel.bin"),LiveWire.KernelBytes,m.NativeSha);
            try{var bm=DiskCopy.QueryNonZero1MiBBitmap(f,LiveWire.KernelBytes);return (f,bm.Words.Length>0?bm.Words[0]:~0UL);}
            catch{f.Dispose();throw;}
        });
        FileStream? ramFile=null,kernFile=null;
        try{
            Task.WhenAll(diskTask,ramTask,kernTask).GetAwaiter().GetResult();
            var r=ramTask.Result;var k=kernTask.Result;
            ramFile=r.f;kernFile=k.f;
            var res=new PreVerifiedBanks(ramFile,kernFile,r.Words,r.Bits,k.Item2);
            ramFile=null;kernFile=null;
            return res;
        }catch{
            ramFile?.Dispose();kernFile?.Dispose();
            if(ramTask.IsCompletedSuccessfully)ramTask.Result.f.Dispose();
            if(kernTask.IsCompletedSuccessfully)kernTask.Result.f.Dispose();
            throw;
        }
    }
    internal void Detach(){lock(gate){ready=false;job=0;}}
    bool standbyWorker;
    internal void Attach(nint worker,uint pid,bool standby=false){
        if(worker==0||pid==0)throw new IOException("missing live worker");
        job=worker;workerPid=pid;standbyWorker=standby;
        startup?.Step(standby?"standbyAttached":"coldAttached");
    }
    static Outcome Json(object x)=>new(0,Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(x)));
    internal Outcome Status(){
        LiveTiming? report=null;
        Outcome result;
        lock(gate){
            using var worker=Process.GetProcessById((int)workerPid);
            using var broker=Process.GetCurrentProcess();
            bool usable=ready&&live.Resources.SharesReady;
            result=Json(new{environment=live.Guest.Name,instanceId=live.Guest.Id,running=usable,root=HotMachineStore.GuestRoot,
                processState=usable,restored=usable&&live.Origin!=null,checkpoint=live.Origin?.Label,backend="native-section",
                anonymousFork=plan.ForkBanks!=null,standby=standbyWorker,
                workerPid,workerWorkingSetBytes=worker.WorkingSet64,workerPrivateBytes=worker.PrivateMemorySize64,
                brokerWorkingSetBytes=broker.WorkingSet64,brokerPrivateBytes=broker.PrivateMemorySize64});
            if(usable&&startup!=null){
                startup.Step("statusReady");
                report=startup;startup=null;
            }
        }
        // Flush the whole launch once, not inside service or transfer code.
        report?.Dispose();
        report?.Flush();
        return result;
    }
    int checkpointInProgress;

    internal async Task<Outcome> Checkpoint(string label,CancellationToken cancellation){
        using var timing=LiveTiming.Start("capture");
        label=Workspace.Name(label);
        using var budget=CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        budget.CancelAfter(TimeSpan.FromSeconds(115));
        Capture work;
        bool displayPaused=false;
        async Task ResumeDisplay(){
            if(!displayPaused)return;
            displayPaused=false;
            await plan.Wayland!.SetParkedAsync(false);
        }
        if(Interlocked.CompareExchange(ref checkpointInProgress,1,0)!=0)throw new IOException("live checkpoint busy");
        try
        {
            // Acknowledge the display pause before exposing capture to the worker poller.
            // The parent's lease stays live, with focus and input tickets cleared.
            if(plan.Wayland is { } display){displayPaused=true;await display.SetParkedAsync(true);}
            lock(gate){
                if(!ready||disposed||!live.Resources.SharesReady)throw new InvalidOperationException("live worker unavailable");
                string env=Workspace.ExistingDir(live.Guest.Name);
                Directory.CreateDirectory(HotMachineStore.Dir(env));HotMachineStore.RejectLink(HotMachineStore.Dir(env));
                budget.Token.ThrowIfCancellationRequested();
                bool ephemeral=HotMachineStore.IsPrivate(env,label);
                capture=work=new Capture(checked(++seq),HotMachineStore.PathFor(env,label),label,ephemeral,budget.Token,timing);
                timing?.Step("reserve");
            }
            try{
                await work.Done.Task.WaitAsync(budget.Token);
                // Finish is sent after the worker resumes. The banks and disk clone
                // are sealed, so hashing/publication belongs to this checkpoint
                // caller, outside the private resource reader. Keep 4044 and 4040 live.
                await ResumeDisplay();
                timing?.Step("resume");
                budget.Token.ThrowIfCancellationRequested();
                try{
                    var result=work.Publish(live.Guest,plan,kernelSha,shimSha);
                    if(work.Transfer is {} next){
                        IDisposable? previous;
                        lock(gate){
                            if(disposed)throw new IOException("live worker exited during publication");
                            previous=pendingTransfer;pendingTransfer=next;work.Transfer=null;
                        }
                        previous?.Dispose();
                    }
                    timing?.Step("publish");
                    return result;
                }
                catch(OperationCanceledException){throw;}
                catch(Exception e){throw new IOException("live capture could not be completed",e);}
            }
            catch(OperationCanceledException)when(!cancellation.IsCancellationRequested){throw new TimeoutException("live checkpoint deadline");}
            finally{
                lock(gate){if(capture==work)capture=null;}
                work.Dispose();
            }
        }
        finally
        {
            try { await ResumeDisplay(); }
            finally { Volatile.Write(ref checkpointInProgress,0); }
        }
    }
    nint DuplicateReadSection(FileStream verified){
        // PAGE_READONLY section avoids charging Commit to the Broker while still allowing
        // MapViewOfFile3(..., PAGE_WRITECOPY) in the Worker on SECTION_MAP_READ.
        using var section=MemoryMappedFile.CreateFromFile(verified,null,0,MemoryMappedFileAccess.Read,HandleInheritability.None,true);
        return DuplicateReadSection(section.SafeMemoryMappedFileHandle);
    }
    nint DuplicateReadSection(SafeMemoryMappedFileHandle section){
        nint handle=chrix_live_read_view(job,section);
        return handle!=0?handle:throw new IOException("cannot transfer live section");
    }
    byte[] Prepare(bool extended){
        if(prepared||job==0)throw new IOException("duplicate live preparation");
        prepared=true;
        if(live.Resources.Restore is not {} restored)return new byte[16];
        using var verified=preVerify?.GetAwaiter().GetResult();
        var banks=plan.ForkBanks;
        uint bits=checked((uint)((restored.Record.RamBytes+LiveWire.Block-1)/LiveWire.Block));
        ulong[] words=banks?.Words??verified!.RamBitmap;
        ulong kernelBitmap=banks?.KernelBitmap??verified!.KernelBitmap;
        if(banks!=null&&(!extended||words.Length!=(bits+63)/64||(kernelBitmap&1)==0||
            ((bits&63)!=0&&(words[^1]>>(int)(bits&63))!=0)))throw new InvalidDataException("invalid section bitmap");
        nint ramHandle=banks!=null?DuplicateReadSection(banks.Ram):DuplicateReadSection(verified!.Ram!);
        nint kernelHandle=banks!=null?DuplicateReadSection(banks.Kernel):DuplicateReadSection(verified!.Kernel!);
        byte[] state=restored.StateBytes;
        if(!extended){
            byte[] legacy=new byte[16+state.Length];
            BinaryPrimitives.WriteInt64LittleEndian(legacy,ramHandle);
            BinaryPrimitives.WriteInt64LittleEndian(legacy.AsSpan(8),kernelHandle);
            state.CopyTo(legacy,16);
            return legacy;
        }
        int ramWords=words.Length;
        byte[] reply=new byte[16+4+state.Length+4+ramWords*8+8];
        int p=0;
        BinaryPrimitives.WriteInt64LittleEndian(reply.AsSpan(p),ramHandle);p+=8;
        BinaryPrimitives.WriteInt64LittleEndian(reply.AsSpan(p),kernelHandle);p+=8;
        BinaryPrimitives.WriteInt32LittleEndian(reply.AsSpan(p),state.Length);p+=4;
        state.CopyTo(reply,p);p+=state.Length;
        BinaryPrimitives.WriteUInt32LittleEndian(reply.AsSpan(p),verified?.RamBits??bits);p+=4;
        for(int i=0;i<ramWords;i++){BinaryPrimitives.WriteUInt64LittleEndian(reply.AsSpan(p),words[i]);p+=8;}
        BinaryPrimitives.WriteUInt64LittleEndian(reply.AsSpan(p),kernelBitmap);
        return reply;
    }
    internal byte[] Service(ushort op,byte[] frame){
        lock(gate){
            if(disposed)throw new IOException("live worker closed");
            if(op==LiveWire.Prepare&&(frame.Length==0||(frame.Length==1&&frame[0]==1))){
                try{
                    startup?.Step("awaitPrepare");
                    var reply=Prepare(frame.Length==1&&frame[0]==1);
                    startup?.Step("prepare");
                    return reply;
                }
                catch(Exception e){Console.Error.WriteLine("[live] prepare failed: "+e.Message);throw new IOException("live preparation failed",e);}
            }
            if(op==LiveWire.Ready&&prepared&&!ready&&frame.Length==1&&frame[0]==(live.Origin==null?0:1)){
                ready=true;
                startup?.Step("workerReady");
                return [];
            }
            var c=capture;
            if(op==LiveWire.Poll&&ready&&frame.Length==0){
                if(c==null||c.Claimed)return [];
                c.Timing?.Step("awaitPoll");
                c.Claimed=true;var b=new byte[4];BinaryPrimitives.WriteUInt32LittleEndian(b,c.Id);return b;
            }
            // Consume Finish after denial/timeouts too; otherwise the worker retires its poller.
            bool finish=op==LiveWire.Finish&&frame.Length==5;
            if(!ready||c==null||!c.Claimed||frame.Length<4||BinaryPrimitives.ReadUInt32LittleEndian(frame)!=c.Id){
                if(finish)return [];
                throw new IOException("stale live transaction");
            }
            try{
                if(c.Done.Task.IsCompleted){if(finish)return [];throw new IOException("closed live transaction");}
                switch(op){
                    case LiveWire.Begin:
                        c.Timing?.Step("awaitBegin");
                        c.Begin(frame[4..],plan);
                        c.Timing?.Step("begin");break;
                    case LiveWire.Chunk:
                        if(frame.Length==24&&BinaryPrimitives.ReadUInt32LittleEndian(frame.AsSpan(4))==uint.MaxValue){
                            if(job==0)return [];
                            ulong freeMapVa=BinaryPrimitives.ReadUInt64LittleEndian(frame.AsSpan(8));
                            ulong freeBits=BinaryPrimitives.ReadUInt64LittleEndian(frame.AsSpan(16));
                            c.CaptureDirect(job,freeMapVa,freeBits,disk,getDiskWriteSeq);
                            return [1];
                        }
                        c.Append(frame);break;
                    case LiveWire.FreezeDisk when frame.Length==4:
                        c.Timing?.Step("captureBanks");
                        c.Freeze(disk,live.Resources,getDiskWriteSeq);
                        c.Timing?.Step("freezeDisk");break;
                    case LiveWire.Finish when finish:
                        if(frame[4]!=1)throw new IOException("worker could not seal the machine");
                        c.Timing?.Step("awaitFinish");
                        c.Done.TrySetResult();break;
                    default:throw new IOException("invalid live transaction");
                }
                return [];
            }catch(Exception e){
                Console.Error.WriteLine($"[live] checkpoint failed op={op} site={e.TargetSite?.Name} kind={e.GetType().Name}");
                c.Done.TrySetException(new IOException("live capture could not be completed",e));
                if(finish)return [];
                throw new IOException("checkpoint failed",e);
            }
        }
    }
    public void Dispose(){
        // The checkpoint caller owns the stage through sealing/publication and
        // always disposes it in its finally block. Never remove a bank it is hashing.
        lock(gate){disposed=true;ready=false;capture?.Done.TrySetException(new IOException("worker exited"));capture=null;}
        pendingTransfer?.Dispose();
        if(preVerify!=null){
            try{if(!prepared)preVerify.GetAwaiter().GetResult().Dispose();}
            catch{}
        }
    }
    sealed class Capture(uint id,string final,string label,bool ephemeral,CancellationToken cancel,LiveTiming? timing):IDisposable
    {
        // The worker records steps under gate up to Finish; the checkpoint
        // continuation resumes recording only after the Done handoff.
        internal readonly LiveTiming? Timing=timing;
        internal readonly uint Id=id;
        internal readonly TaskCompletionSource Done=new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal bool Claimed;
        readonly string stage=Workspace.Stage(final);
        readonly Stopwatch timer=Stopwatch.StartNew();
        readonly long[] lengths=[0,LiveWire.KernelBytes];
        readonly FileStream?[] files=new FileStream?[2];
        int bank;
        long offset,diskBytes,speculativeDiskSeq=-1;
        bool speculativeDiskDone;
        string? backend,diskSha,ramSha,kernelSha;
        byte[]? state;
        HotSnapshotData? decoded;
        (JsonElement[] Shares, LivePortCheckpoint[] Ports, LiveGrants.PermissionRef[] Grants)? resources;
        bool published,movedPrivateStage;
        string BankDirectory=>movedPrivateStage?final:stage;
        MemoryMappedFile? ramSection,kernelSection;
        ulong[]? words;
        ulong kernelBitmap;
        FileStream? forkDisk;
        internal IDisposable? Transfer;

        bool ReserveSections(){
            // Only the hidden, one-shot fork may skip the durable banks. If
            // commit is scarce, keep using the existing sparse file path.
            if(!ephemeral||Environment.GetEnvironmentVariable("CHRIX_NO_FORK_SECTIONS")=="1")return false;
            try{
                ramSection=MemoryMappedFile.CreateNew(null,lengths[0],MemoryMappedFileAccess.ReadWrite);
                kernelSection=MemoryMappedFile.CreateNew(null,lengths[1],MemoryMappedFileAccess.ReadWrite);
                words=new ulong[((lengths[0]+LiveWire.Block-1)/LiveWire.Block+63)/64];
                return true;
            }catch(Exception e)when(e is IOException or OutOfMemoryException){
                ramSection?.Dispose();kernelSection?.Dispose();ramSection=kernelSection=null;
                return false;
            }
        }
        void CreateBankFiles(){
            for(int i=0;i<2;i++){
                var f=files[i]=new FileStream(Path.Combine(stage,i==0?"ram.bin":"kernel.bin"),FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None);
                DeviceIoControl(f.SafeFileHandle,0x900C4,0,0,0,0,out _,0);
                f.SetLength(lengths[i]);
            }
        }
        void CloneForkDisk(FileStream disk){
            long position=disk.Position;
            try{
                diskBytes=disk.Length;
                // Windows denies renaming a directory with an open child. Only a
                // private, already hidden image may move ahead of its disk lease.
                if(!movedPrivateStage){Directory.Move(stage,final);movedPrivateStage=true;}
                forkDisk=new FileStream(Path.Combine(final,"overlay.ext4"),FileMode.CreateNew,FileAccess.ReadWrite,FileShare.Delete);
                backend=DiskCopy.CloneForFork(disk,forkDisk);
                if(forkDisk.Length!=diskBytes)throw new IOException("short fork disk clone");
                forkDisk.Flush(false);
                diskSha=LiveMetadata.SectionSentinel;
            }finally{disk.Position=position;}
        }
        void CaptureSections(nint job,ulong freeMapVa,ulong freeBits,FileStream disk,Func<long>? getDiskWriteSeq){
            var info=decoded!.Ram;
            speculativeDiskSeq=getDiskWriteSeq?.Invoke()??-1;
            Task? clone=getDiskWriteSeq!=null?Task.Run(()=>CloneForkDisk(disk)):null;
            try{
                if(chrix_live_capture_sections(job,info.HeapOrigin,checked(info.HeapOrigin+info.RamFirst),info.RamBytes,
                    0x301000000000UL,LiveWire.KernelBytes,freeMapVa,freeBits,ramSection!.SafeMemoryMappedFileHandle,
                    kernelSection!.SafeMemoryMappedFileHandle,words!,checked((uint)words!.Length),out kernelBitmap)!=1)
                    throw new IOException("live section capture failed");
            }finally{clone?.GetAwaiter().GetResult();}
            speculativeDiskDone=clone!=null;
            bank=2;ramSha=kernelSha=LiveMetadata.SectionSentinel;
        }
        internal void Begin(byte[] bytes,BootPlan plan){
            if(state!=null||!HotSnapshot.TryParse(bytes,out var data,out _)||!HotMachineStore.MatchesBoundary(data,plan.Arch,plan.Cpus,plan.Ram))
                throw new IOException("incompatible paused machine");
            state=bytes;decoded=data;lengths[0]=checked((long)data.Ram.RamBytes);
            HotMachineStore.Write(stage,"state.bin",bytes,flush:!ephemeral);
            if(!ReserveSections())CreateBankFiles();
        }
        internal void CaptureDirect(nint job,ulong freeMapVa,ulong freeBits,FileStream disk,Func<long>? getDiskWriteSeq){
            if(bank==0&&offset==0&&decoded!=null&&ramSection!=null){
                CaptureSections(job,freeMapVa,freeBits,disk,getDiskWriteSeq);return;
            }
            if(bank!=0||offset!=0||decoded==null||files[0] is not {} ramF||files[1] is not {} kernF)
                throw new IOException("invalid direct bank capture state");
            byte[] ramHash=new byte[32],kernHash=new byte[32];
            ulong ramBase=decoded.Ram.HeapOrigin+decoded.Ram.RamFirst;
            // All vCPUs are parked and DMA is drained before Begin: overlap overlay copy+hash
            // with direct RAM/kernel capture, then verify zero intervening writes in FreezeDisk.
            Task<(string Backend,string Sha,long Bytes,long Seq)>? diskTask=null;
            if(getDiskWriteSeq!=null){
                long seq0=getDiskWriteSeq();
                diskTask=Task.Run(()=>{
                    if(!ephemeral)disk.Flush(true);
                    long len=disk.Length,pos=disk.Position;
                    try{
                        using var output=new FileStream(Path.Combine(stage,"overlay.ext4"),FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None);
                        string bk=DiskCopy.CopyAndHash(disk,output,out string sha,flush:!ephemeral);
                        if(output.Length!=len)throw new IOException("short overlay clone");
                        return (bk,sha,len,seq0);
                    }finally{disk.Position=pos;}
                });
            }
            int capRc=chrix_live_capture_banks(job,decoded.Ram.HeapOrigin,ramBase,decoded.Ram.RamBytes,0x301000000000UL,LiveWire.KernelBytes,
                freeMapVa,freeBits,ramF.SafeFileHandle,kernF.SafeFileHandle,ramHash,kernHash);
            if(diskTask!=null){
                try{
                    var dr=diskTask.GetAwaiter().GetResult();
                    if(capRc==1){
                        backend=dr.Backend;diskSha=dr.Sha;diskBytes=dr.Bytes;
                        speculativeDiskSeq=dr.Seq;speculativeDiskDone=true;
                    }
                }catch{if(capRc==1)throw;}
            }
            if(capRc!=1)throw new IOException("direct live bank capture failed");
            if(!ephemeral){ramF.Flush(true);kernF.Flush(true);}
            ramF.Dispose();files[0]=null;
            kernF.Dispose();files[1]=null;
            bank=2;offset=0;
            ramSha=Convert.ToHexStringLower(ramHash);
            kernelSha=Convert.ToHexStringLower(kernHash);
        }
        internal void Append(byte[] frame){
            if(bank==0&&offset==0&&ramSection!=null){
                // A legacy worker can still choose the chunk protocol.
                ramSection.Dispose();kernelSection!.Dispose();ramSection=kernelSection=null;
                CreateBankFiles();
            }
            if(frame.Length<16||bank>=2||files[bank] is not {} f||BinaryPrimitives.ReadUInt32LittleEndian(frame.AsSpan(4))!=bank||BinaryPrimitives.ReadInt64LittleEndian(frame.AsSpan(8))!=offset)
                throw new IOException("non-contiguous machine bank");
            int n=(int)Math.Min(LiveWire.Block,lengths[bank]-offset);
            if(frame.Length!=16){if(frame.Length!=16+n)throw new IOException("machine chunk size");f.Position=offset;f.Write(frame,16,n);}
            offset+=n;
            if(offset==lengths[bank]){if(!ephemeral)f.Flush(true);f.Dispose();files[bank]=null;bank++;offset=0;}
        }
        internal void Freeze(FileStream disk,LiveResources host,Func<long>? getDiskWriteSeq){
            cancel.ThrowIfCancellationRequested();
            if(bank!=2||resources!=null||decoded==null)throw new IOException("incomplete machine banks");
            host.Gate.Wait();
            try{
                // Worker is parked with DMA drained; serialize host mutations with actual capture.
                resources=host.Capture(decoded);
                if(speculativeDiskDone&&getDiskWriteSeq!=null&&getDiskWriteSeq()==speculativeDiskSeq&&disk.Length==diskBytes)
                    return;
                string overlayPath=Path.Combine(BankDirectory,"overlay.ext4");
                forkDisk?.Dispose();forkDisk=null;
                if(speculativeDiskDone&&File.Exists(overlayPath))File.Delete(overlayPath);
                if(ramSection!=null){CloneForkDisk(disk);return;}
                if(!ephemeral)disk.Flush(true);
                diskBytes=disk.Length;long pos=disk.Position;
                try{
                    using var output=new FileStream(overlayPath,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None);
                    backend=DiskCopy.CopyAndHash(disk,output,out diskSha,flush:!ephemeral);
                    if(output.Length!=diskBytes)throw new IOException("short overlay clone");
                }finally{disk.Position=pos;}
            }finally{host.Gate.Release();}
        }
        internal Outcome Publish(Instance guest,BootPlan plan,string kernelSha,string shimSha){
            if(backend==null||state==null||resources is not {} frozen||published)throw new IOException("incomplete live image");
            string dSha=diskSha??Program.Hash(Path.Combine(stage,"overlay.ext4"));
            string rSha=ramSha??Program.Hash(Path.Combine(stage,"ram.bin"));
            string kSha=this.kernelSha??Program.Hash(Path.Combine(stage,"kernel.bin"));
            string sSha=Convert.ToHexStringLower(SHA256.HashData(state));
            var m=new LiveMetadata(LiveMetadata.Current,guest.Name,guest.Id,label,guest.Architecture,plan.Cpus,plan.Ram,DateTime.UtcNow.ToString("O"),
                new(guest.RootSha,plan.Digest,kernelSha,shimSha,HotSnapshot.FormatVersion),
                new(new(diskBytes,dSha),new(lengths[0],rSha),new(lengths[1],kSha),new(state.Length,sSha)),
                backend,frozen.Shares,frozen.Ports,frozen.Grants);
            cancel.ThrowIfCancellationRequested();
            Timing?.Step("metadata");
            string envelope=HotMachineStore.Seal(BankDirectory,m,flush:!ephemeral);
            Timing?.Step("seal");
            cancel.ThrowIfCancellationRequested();
            if(!movedPrivateStage)Directory.Move(stage,final);
            if(ramSection!=null){
                Transfer=LiveForkTransfer.Publish(guest.Id,label,envelope,ramSection,kernelSection!,words!,kernelBitmap,forkDisk!);
                ramSection=kernelSection=null;forkDisk=null;
            }
            published=true;
            return Json(new{environment=guest.Name,instanceId=guest.Id,label,checkpoint=label,snapshot=final,root=HotMachineStore.GuestRoot,processState=true,guestStopped=false,backend,sha256=m.Banks.State.Sha256,ramBytes=(long)m.RamMiB<<20,cpus=m.Cpus,stateBytes=state.Length,checkpointMs=timer.ElapsedMilliseconds});
        }
        public void Dispose(){
            Transfer?.Dispose();ramSection?.Dispose();kernelSection?.Dispose();forkDisk?.Dispose();
            foreach(var f in files)f?.Dispose();
            if(!published)HotMachineStore.RemoveOwned(BankDirectory);
        }
    }
}
