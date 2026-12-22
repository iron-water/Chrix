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
    static FileStream OpenOwnedFile(string path){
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
    internal static void Write(string dir,string file,byte[] bytes){
        using var f=new FileStream(Path.Combine(dir,file),FileMode.CreateNew,FileAccess.Write,FileShare.None);
        f.Write(bytes);f.Flush(true);
    }
    internal static void Seal(string dir,LiveMetadata metadata){
        metadata.Validate();
        var bytes=JsonSerializer.SerializeToUtf8Bytes(metadata,LiveMetadata.Json);
        if(bytes.Length>LiveMetadata.MaxBytes)throw new InvalidDataException("live metadata exceeds its byte limit");
        Write(dir,"machine.json",bytes);
        Write(dir,"machine.seal",SecretVault.ProtectDpapi(LiveMetadata.SealDigest(bytes)));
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
    internal static LiveRestore OpenRestore(Instance source,LiveOrigin origin){
        var record=Load(source,origin.Label);
        if(origin.Parent!=source.Name||origin.ParentId!=source.Id||record.EnvelopeSha!=origin.EnvelopeSha)
            throw new InvalidDataException("live source checkpoint binding changed");
        string dir=PathFor(Workspace.ExistingDir(source.Name),origin.Label);
        var state=State(dir,record,source.DockerEngine!=null||source.DockerIsolated!=null);
        if(!HotSnapshot.TryParse(state,out var decoded,out _))throw new InvalidDataException("live worker state invalid");
        bool network=LiveMetadata.HasNetwork(decoded);
        if(network&&!source.Network)throw new UnauthorizedAccessException("source network authorization was retired");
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
            if(file.Length!=length||Convert.ToHexStringLower(SHA256.HashData(file))!=digest)throw new InvalidDataException("machine bank digest mismatch: "+Path.GetFileName(path));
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
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool DeviceIoControl(SafeFileHandle h,uint code,nint p,int n,nint q,int m,out int used,nint async);
    readonly BootPlan plan;
    readonly LiveBoot live;
    readonly FileStream disk;
    readonly string kernelSha,shimSha;
    readonly object gate=new();
    nint job;
    uint workerPid;
    bool prepared,ready,disposed;
    uint seq;
    Capture? capture;
    internal LiveSession(BootPlan plan,LiveBoot live,FileStream disk){
        if(plan.Arch!=live.Guest.Architecture)throw new InvalidDataException("live launch architecture mismatch");
        this.plan=plan;this.live=live;this.disk=disk;
        // Match the native runtime owner: x64/ for amd64, worker/ for arm64, or an explicit slot kernel.
        string runtime=Path.GetFullPath(plan.Runtime);
        string kernel=plan.KernelPath??Path.Combine(plan.Arch=="amd64"
            ?Path.Combine(Path.GetDirectoryName(runtime)!,"x64"):runtime,"chrix-kernel.dll");
        kernelSha=Program.Hash(kernel);shimSha=Program.Hash(Path.Combine(runtime,"chrix-device-shim.dll"));
    }
    internal void Attach(nint worker,uint pid){if(worker==0||pid==0)throw new IOException("missing live worker");job=worker;workerPid=pid;}
    static Outcome Json(object x)=>new(0,Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(x)));
    internal Outcome Status(){
        lock(gate){
            using var worker=Process.GetProcessById((int)workerPid);
            using var broker=Process.GetCurrentProcess();
            bool usable=ready&&live.Resources.SharesReady;
            return Json(new{environment=live.Guest.Name,instanceId=live.Guest.Id,running=usable,root=HotMachineStore.GuestRoot,
                processState=usable,restored=usable&&live.Origin!=null,checkpoint=live.Origin?.Label,backend="native-section",
                workerPid,workerWorkingSetBytes=worker.WorkingSet64,workerPrivateBytes=worker.PrivateMemorySize64,
                brokerWorkingSetBytes=broker.WorkingSet64,brokerPrivateBytes=broker.PrivateMemorySize64});
        }
    }
    int checkpointInProgress;

    internal async Task<Outcome> Checkpoint(string label,CancellationToken cancellation){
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
                capture=work=new Capture(checked(++seq),HotMachineStore.PathFor(env,label),label,budget.Token);
            }
            try{
                await work.Done.Task.WaitAsync(budget.Token);
                // Finish is sent after the worker resumes. The banks and disk clone
                // are sealed, so hashing/publication belongs to this checkpoint
                // caller, outside the private resource reader. Keep 4044 and 4040 live.
                await ResumeDisplay();
                budget.Token.ThrowIfCancellationRequested();
                try{return work.Publish(live.Guest,plan,kernelSha,shimSha);}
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
    nint OpenView(string path,long length,string digest){
        using var f=HotMachineStore.OpenBank(path,length,digest);
        using var section=MemoryMappedFile.CreateFromFile(f,null,0,MemoryMappedFileAccess.CopyOnWrite,HandleInheritability.None,true);
        nint handle=chrix_live_read_view(job,section.SafeMemoryMappedFileHandle);
        return handle!=0?handle:throw new IOException("cannot transfer live section");
    }
    byte[] Prepare(){
        if(prepared||job==0)throw new IOException("duplicate live preparation");
        prepared=true;
        if(live.Resources.Restore is not {} restored)return new byte[16];
        var m=restored.Record;
        if(m.Architecture!=plan.Arch)throw new InvalidDataException("live image architecture mismatch");
        if(m.KernelSha!=kernelSha||m.ShimSha!=shimSha||m.InitrdSha!=plan.Digest||m.RootSha!=live.Guest.RootSha||m.RamMiB!=plan.Ram||m.Cpus!=plan.Cpus||disk.Length!=m.DiskBytes)
            throw new IOException("different live runtime, disk or topology");
        disk.Position=0;
        if(Convert.ToHexStringLower(SHA256.HashData(disk))!=m.DiskSha)throw new IOException("live child disk changed");
        disk.Position=0;
        var dir=restored.Directory;
        byte[] state=restored.StateBytes,reply=new byte[16+state.Length];
        BinaryPrimitives.WriteInt64LittleEndian(reply,OpenView(Path.Combine(dir,"ram.bin"),m.RamBytes,m.RamSha));
        BinaryPrimitives.WriteInt64LittleEndian(reply.AsSpan(8),OpenView(Path.Combine(dir,"kernel.bin"),LiveWire.KernelBytes,m.NativeSha));
        state.CopyTo(reply,16);return reply;
    }
    internal byte[] Service(ushort op,byte[] frame){
        lock(gate){
            if(disposed)throw new IOException("live worker closed");
            if(op==LiveWire.Prepare&&frame.Length==0){
                try{return Prepare();}
                catch(Exception e){Console.Error.WriteLine("[live] prepare failed: "+e.Message);throw new IOException("live preparation failed",e);}
            }
            if(op==LiveWire.Ready&&prepared&&!ready&&frame.Length==1&&frame[0]==(live.Origin==null?0:1)){ready=true;return [];}
            var c=capture;
            if(op==LiveWire.Poll&&ready&&frame.Length==0){
                if(c==null||c.Claimed)return [];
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
                    case LiveWire.Begin:c.Begin(frame[4..],plan);break;
                    case LiveWire.Chunk:c.Append(frame);break;
                    case LiveWire.FreezeDisk when frame.Length==4:c.Freeze(disk,live.Resources);break;
                    case LiveWire.Finish when finish:
                        if(frame[4]!=1)throw new IOException("worker could not seal the machine");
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
    }
    sealed class Capture(uint id,string final,string label,CancellationToken cancel):IDisposable
    {
        internal readonly uint Id=id;
        internal readonly TaskCompletionSource Done=new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal bool Claimed;
        readonly string stage=Workspace.Stage(final);
        readonly Stopwatch timer=Stopwatch.StartNew();
        readonly long[] lengths=[0,LiveWire.KernelBytes];
        readonly FileStream?[] files=new FileStream?[2];
        int bank;
        long offset,diskBytes;
        string? backend;
        byte[]? state;
        HotSnapshotData? decoded;
        (JsonElement[] Shares, LivePortCheckpoint[] Ports, LiveGrants.PermissionRef[] Grants)? resources;
        bool published;
        internal void Begin(byte[] bytes,BootPlan plan){
            if(state!=null||!HotSnapshot.TryParse(bytes,out var data,out _)||!HotMachineStore.MatchesBoundary(data,plan.Arch,plan.Cpus,plan.Ram))
                throw new IOException("incompatible paused machine");
            state=bytes;decoded=data;lengths[0]=checked((long)data.Ram.RamBytes);
            HotMachineStore.Write(stage,"state.bin",bytes);
            for(int i=0;i<2;i++){
                var f=files[i]=new FileStream(Path.Combine(stage,i==0?"ram.bin":"kernel.bin"),FileMode.CreateNew,FileAccess.Write,FileShare.None);
                DeviceIoControl(f.SafeFileHandle,0x900C4,0,0,0,0,out _,0);
                f.SetLength(lengths[i]);
            }
        }
        internal void Append(byte[] frame){
            if(frame.Length<16||bank>=2||files[bank] is not {} f||BinaryPrimitives.ReadUInt32LittleEndian(frame.AsSpan(4))!=bank||BinaryPrimitives.ReadInt64LittleEndian(frame.AsSpan(8))!=offset)
                throw new IOException("non-contiguous machine bank");
            int n=(int)Math.Min(LiveWire.Block,lengths[bank]-offset);
            if(frame.Length!=16){if(frame.Length!=16+n)throw new IOException("machine chunk size");f.Position=offset;f.Write(frame,16,n);}
            offset+=n;
            if(offset==lengths[bank]){f.Flush(true);f.Dispose();files[bank]=null;bank++;offset=0;}
        }
        internal void Freeze(FileStream disk,LiveResources host){
            cancel.ThrowIfCancellationRequested();
            if(bank!=2||backend!=null||decoded==null)throw new IOException("incomplete machine banks");
            host.Gate.Wait();
            try{
                // Worker is parked with DMA drained; serialize host mutations with actual capture.
                resources=host.Capture(decoded);
                disk.Flush(true);diskBytes=disk.Length;long pos=disk.Position;
                try{
                    using var output=new FileStream(Path.Combine(stage,"overlay.ext4"),FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None);
                    backend=DiskCopy.Copy(disk,output);output.Flush(true);
                    if(output.Length!=diskBytes)throw new IOException("short overlay clone");
                }finally{disk.Position=pos;}
            }finally{host.Gate.Release();}
        }
        internal Outcome Publish(Instance guest,BootPlan plan,string kernelSha,string shimSha){
            if(backend==null||state==null||resources is not {} frozen||published)throw new IOException("incomplete live image");
            LiveMetadata.Bank Bank(string file,long size)=>new(size,Program.Hash(Path.Combine(stage,file)));
            var m=new LiveMetadata(LiveMetadata.Current,guest.Name,guest.Id,label,guest.Architecture,plan.Cpus,plan.Ram,DateTime.UtcNow.ToString("O"),
                new(guest.RootSha,plan.Digest,kernelSha,shimSha,HotSnapshot.FormatVersion),
                new(Bank("overlay.ext4",diskBytes),Bank("ram.bin",lengths[0]),Bank("kernel.bin",lengths[1]),Bank("state.bin",state.Length)),
                backend,frozen.Shares,frozen.Ports,frozen.Grants);
            cancel.ThrowIfCancellationRequested();
            HotMachineStore.Seal(stage,m);
            cancel.ThrowIfCancellationRequested();
            Directory.Move(stage,final);published=true;
            return Json(new{environment=guest.Name,instanceId=guest.Id,label,checkpoint=label,snapshot=final,root=HotMachineStore.GuestRoot,processState=true,guestStopped=false,backend,sha256=m.Banks.State.Sha256,ramBytes=(long)m.RamMiB<<20,cpus=m.Cpus,stateBytes=state.Length,checkpointMs=timer.ElapsedMilliseconds});
        }
        public void Dispose(){foreach(var f in files)f?.Dispose();if(!published)HotMachineStore.RemoveOwned(stage);}
    }
}
