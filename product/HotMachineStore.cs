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
    long RamBytes,string DiskSha,string RamSha,string NativeSha,string StateSha,string Backend,string CreatedUtc);

internal static class HotMachineStore
{
    internal const int Version=3;
    internal const string GuestRoot="/root/workspace";
    internal static string Dir(string envDir)=>Path.Combine(envDir,"hot");
    internal static string PathFor(string envDir,string label)=>Path.Combine(Dir(envDir),Workspace.Name(label));
    internal static void RejectLink(string path){
        if(File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint))throw new IOException("linked machine state refused");
    }
    static byte[] ReadBounded(string path,int max){
        RejectLink(path);
        using var input=File.OpenRead(path);
        if(input.Length<=0||input.Length>max)throw new InvalidDataException("invalid machine state size");
        var bytes=new byte[(int)input.Length];input.ReadExactly(bytes);return bytes;
    }
    internal static void Write(string dir,string file,byte[] bytes){
        using var f=new FileStream(Path.Combine(dir,file),FileMode.CreateNew,FileAccess.Write,FileShare.None);
        f.Write(bytes);f.Flush(true);
    }
    internal static void Seal(string dir,HotMachineRecord record){
        var bytes=JsonSerializer.SerializeToUtf8Bytes(record);
        Write(dir,"machine.json",bytes);
        // Bind all digests to this Windows user. A checksum by itself does not
        // authenticate native continuations loaded from a writable directory.
        Write(dir,"machine.seal",SecretVault.ProtectDpapi(SHA256.HashData(bytes)));
    }
    internal static HotMachineRecord Load(Instance source,string label){
        string env=Workspace.ExistingDir(source.Name),dir=PathFor(env,label);
        RejectLink(Dir(env));RejectLink(dir);
        byte[] raw=ReadBounded(Path.Combine(dir,"machine.json"),16384);
        byte[] seal=SecretVault.UnprotectDpapi(ReadBounded(Path.Combine(dir,"machine.seal"),4096));
        if(!CryptographicOperations.FixedTimeEquals(seal,SHA256.HashData(raw)))throw new InvalidDataException("live image seal mismatch");
        var m=JsonSerializer.Deserialize<HotMachineRecord>(raw)??throw new InvalidDataException("empty machine metadata");
        if(m.Version!=Version||m.Environment!=source.Name||m.EnvironmentId!=source.Id||m.RootSha!=source.RootSha||m.Label!=label||source.Architecture!="amd64"||
           m.RamMiB<Admission.MinGuestRamMiB||m.RamMiB>Admission.MaxGuestRamMiBFor("amd64")||m.Cpus is <1 or >8||m.RamBytes<=0||m.RamBytes>=((long)m.RamMiB<<20)||m.DiskBytes<=0||m.DiskBytes>Workspace.MaxDiskBytes||m.DiskBytes%512!=0)
            throw new InvalidDataException("live image identity mismatch");
        return m;
    }
    internal static byte[] State(string dir,HotMachineRecord m){
        byte[] bytes=ReadBounded(Path.Combine(dir,"state.bin"),LiveWire.MaxSnapshotBytes);
        if(Convert.ToHexStringLower(SHA256.HashData(bytes))!=m.StateSha||!HotSnapshot.TryParse(bytes,out var data,out _)||data.Cpus!=m.Cpus||data.RamMib!=m.RamMiB||data.Machine!=62||data.Ram.RamBytes!=(ulong)m.RamBytes)
            throw new InvalidDataException("worker state mismatch");
        return bytes;
    }
    internal static FileStream OpenBank(string path,long length,string digest){
        RejectLink(path);
        var file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read|FileShare.Delete);
        try{
            if(file.Length!=length||Convert.ToHexStringLower(SHA256.HashData(file))!=digest)throw new InvalidDataException("machine bank digest mismatch: "+Path.GetFileName(path));
            file.Position=0;return file;
        }catch{file.Dispose();throw;}
    }
    internal static List<object> List(Instance env){
        string root=Dir(Workspace.ExistingDir(env.Name));List<object> items=[];
        if(!Directory.Exists(root))return items;
        RejectLink(root);
        foreach(string path in Directory.EnumerateDirectories(root).Order(StringComparer.Ordinal)){
            string label=Path.GetFileName(path);if(label.StartsWith('.'))continue;
            try{var m=Load(env,label);items.Add(new{label,m.CreatedUtc,m.Cpus,m.RamMiB,m.Backend,m.StateSha});}
            catch(Exception e)when(e is IOException or InvalidDataException or ArgumentException or JsonException){items.Add(new{label,valid=false});}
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

internal sealed record LiveOrigin(string Parent,string ParentId,string Label);
internal sealed record LiveBoot(Instance Guest,LiveOrigin? Origin);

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
        this.plan=plan;this.live=live;this.disk=disk;
        string kernel=plan.KernelPath??Path.Combine(Path.GetDirectoryName(Path.GetFullPath(plan.Runtime))!,"x64","chrix-kernel.dll");
        if(!File.Exists(kernel))kernel=Path.Combine(plan.Runtime,"chrix-kernel.dll");
        kernelSha=Program.Hash(kernel);shimSha=Program.Hash(Path.Combine(plan.Runtime,"chrix-device-shim.dll"));
    }
    internal void Attach(nint worker,uint pid){if(worker==0||pid==0)throw new IOException("missing live worker");job=worker;workerPid=pid;}
    static Outcome Json(object x)=>new(0,Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(x)));
    internal Outcome Status(){
        lock(gate){
            using var worker=Process.GetProcessById((int)workerPid);
            using var broker=Process.GetCurrentProcess();
            return Json(new{environment=live.Guest.Name,instanceId=live.Guest.Id,running=ready,root=HotMachineStore.GuestRoot,
                processState=ready,restored=ready&&live.Origin!=null,checkpoint=live.Origin?.Label,backend="native-section",
                workerPid,workerWorkingSetBytes=worker.WorkingSet64,workerPrivateBytes=worker.PrivateMemorySize64,
                brokerWorkingSetBytes=broker.WorkingSet64,brokerPrivateBytes=broker.PrivateMemorySize64});
        }
    }
    internal async Task<Outcome> Checkpoint(string label,CancellationToken cancellation){
        label=Workspace.Name(label);
        Capture work;
        lock(gate){
            if(!ready||disposed)throw new InvalidOperationException("live worker unavailable");
            if(capture!=null)throw new IOException("live checkpoint busy");
            string env=Workspace.ExistingDir(live.Guest.Name);
            Directory.CreateDirectory(HotMachineStore.Dir(env));HotMachineStore.RejectLink(HotMachineStore.Dir(env));
            capture=work=new Capture(checked(++seq),HotMachineStore.PathFor(env,label),label);
        }
        try{return await work.Done.Task.WaitAsync(TimeSpan.FromSeconds(115),cancellation);}
        finally{lock(gate){if(capture==work)capture=null;work.Dispose();}}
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
        if(live.Origin is not {} origin)return new byte[16];
        var source=Workspace.Get(origin.Parent,origin.ParentId);
        var m=HotMachineStore.Load(source,origin.Label);
        if(m.KernelSha!=kernelSha||m.ShimSha!=shimSha||m.InitrdSha!=plan.Digest||m.RootSha!=live.Guest.RootSha||m.RamMiB!=plan.Ram||m.Cpus!=plan.Cpus||disk.Length!=m.DiskBytes)
            throw new IOException("different live runtime, disk or topology");
        disk.Position=0;
        if(Convert.ToHexStringLower(SHA256.HashData(disk))!=m.DiskSha)throw new IOException("live child disk changed");
        disk.Position=0;
        var dir=HotMachineStore.PathFor(Workspace.ExistingDir(source.Name),origin.Label);
        byte[] state=HotMachineStore.State(dir,m),reply=new byte[16+state.Length];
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
            if(!ready||c==null||!c.Claimed||frame.Length<4||BinaryPrimitives.ReadUInt32LittleEndian(frame)!=c.Id)throw new IOException("stale live transaction");
            try{
                switch(op){
                    case LiveWire.Begin:c.Begin(frame[4..],plan);break;
                    case LiveWire.Chunk:c.Append(frame);break;
                    case LiveWire.FreezeDisk when frame.Length==4:c.Freeze(disk);break;
                    case LiveWire.Finish when frame.Length==5:
                        if(frame[4]!=1)throw new IOException("worker could not seal the machine");
                        c.Done.TrySetResult(c.Publish(live.Guest,plan,kernelSha,shimSha));break;
                    default:throw new IOException("invalid live transaction");
                }
                return [];
            }catch(Exception e){c.Done.TrySetException(new IOException(e.Message,e));throw new IOException("checkpoint failed",e);}
        }
    }
    public void Dispose(){lock(gate){disposed=true;ready=false;capture?.Done.TrySetException(new IOException("worker exited"));capture?.Dispose();capture=null;}}
    sealed class Capture(uint id,string final,string label):IDisposable
    {
        internal readonly uint Id=id;
        internal readonly TaskCompletionSource<Outcome> Done=new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal bool Claimed;
        readonly string stage=Workspace.Stage(final);
        readonly Stopwatch timer=Stopwatch.StartNew();
        readonly long[] lengths=[0,LiveWire.KernelBytes];
        readonly FileStream?[] files=new FileStream?[2];
        int bank;
        long offset,diskBytes;
        string? backend;
        byte[]? state;
        bool published;
        internal void Begin(byte[] bytes,BootPlan plan){
            if(state!=null||!HotSnapshot.TryParse(bytes,out var data,out _)||data.Machine!=62||data.Cpus!=plan.Cpus||data.RamMib!=plan.Ram||data.Flags!=HotSnapshot.FlagBoundary)throw new IOException("incompatible paused machine");
            state=bytes;lengths[0]=checked((long)data.Ram.RamBytes);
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
        internal void Freeze(FileStream disk){
            if(bank!=2||backend!=null)throw new IOException("incomplete machine banks");
            disk.Flush(true);diskBytes=disk.Length;long pos=disk.Position;
            try{
                using var output=new FileStream(Path.Combine(stage,"overlay.ext4"),FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None);
                backend=DiskCopy.Copy(disk,output);output.Flush(true);
                if(output.Length!=diskBytes)throw new IOException("short overlay clone");
            }finally{disk.Position=pos;}
        }
        internal Outcome Publish(Instance guest,BootPlan plan,string kernelSha,string shimSha){
            if(backend==null||state==null||published)throw new IOException("incomplete live image");
            string Hash(string name)=>Program.Hash(Path.Combine(stage,name));
            var m=new HotMachineRecord(HotMachineStore.Version,guest.Name,guest.Id,label,guest.RootSha,plan.Digest,kernelSha,shimSha,plan.Cpus,plan.Ram,diskBytes,lengths[0],Hash("overlay.ext4"),Hash("ram.bin"),Hash("kernel.bin"),Hash("state.bin"),backend,DateTime.UtcNow.ToString("O"));
            HotMachineStore.Seal(stage,m);Directory.Move(stage,final);published=true;
            return Json(new{environment=guest.Name,instanceId=guest.Id,label,checkpoint=label,snapshot=final,root=HotMachineStore.GuestRoot,processState=true,guestStopped=false,backend,sha256=m.StateSha,ramBytes=(long)m.RamMiB<<20,cpus=m.Cpus,stateBytes=state.Length,checkpointMs=timer.ElapsedMilliseconds});
        }
        public void Dispose(){foreach(var f in files)f?.Dispose();if(!published)HotMachineStore.RemoveOwned(stage);}
    }
}
