// SPDX-License-Identifier: GPL-2.0-or-later
using System.Runtime.CompilerServices;
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;
using Chrix.G2;

namespace Chrix.Devices;
internal static class Program
{
    const string Shim="chrix-device-shim";
    [DllImport(Shim,ExactSpelling=true)]static extern int g2_boot(IntPtr initrd,uint size,string cmdline,uint memoryMiB,nint noDisk0,nint noDisk1);
    [DllImport(Shim,ExactSpelling=true)]static extern uint g2_version();
    [DllImport(Shim,ExactSpelling=true)]static extern nint g2_packet();
    [DllImport(Shim,ExactSpelling=true)]static extern nint g2_irq_ptr();
    [DllImport(Shim,ExactSpelling=true)]static extern int g2_resume(Kind ev,uint access,ulong addr,ulong insn,ulong budget,ulong count);
    [DllImport(Shim,ExactSpelling=true)]static extern nint g3_io_packet();
    [DllImport(Shim,ExactSpelling=true)]static extern int g3_io_resume(uint tag,uint result,uint irq);
    [DllImport(Shim,ExactSpelling=true)]static extern int g3_select_machine(uint machine);
    [DllImport(Shim,ExactSpelling=true)]static extern int g3_set_cpus(uint cpus);
    [DllImport(Shim,ExactSpelling=true)]static extern void g3_set_wait_stats(int on);
    [DllImport(Shim,ExactSpelling=true)]static extern int g3_secondary_boot(uint cpuId);
    [DllImport(Shim,ExactSpelling=true)]static extern void g3_quiesce_smp(int code);
    [DllImport(Shim,ExactSpelling=true)]static extern void g3_prefer_perf_cores();
    [DllImport(Shim,ExactSpelling=true)]static extern int g3_set_ram_section(nint sectionHandle);
    [DllImport(Shim,ExactSpelling=true)]static extern int g3_set_net_wake(nint evHandle);
    [DllImport(Shim,ExactSpelling=true)]static extern uint g3_net_wake_seq();
    [DllImport(Shim,ExactSpelling=true)]static extern uint g3_net_wake_poll();
    [DllImport(Shim,ExactSpelling=true)]static extern int g3_large_pages_active();
    [DllImport("kernel32",ExactSpelling=true)]static extern uint GetCurrentThreadId();
    [DllImport("kernel32",ExactSpelling=true,SetLastError=true)]static extern bool SetStdHandle(int nStdHandle,nint hHandle);
    [DllImport("kernel32",ExactSpelling=true)]static extern nint GetStdHandle(int nStdHandle);
    [DllImport(Shim,ExactSpelling=true)]static extern int g3_boot_section(nint secHandle,uint size,string hex64,string cmdline,uint memoryMiB,uint machine,int verify);
    [DllImport(Shim,ExactSpelling=true)]static extern int g3_verify_sha256(byte[] data,uint len,string hex64);
    [DllImport(Shim,ExactSpelling=true,CharSet=CharSet.Unicode)]static extern void g3_begin_startup_async(uint mach,string? aotPath,uint noDynJit);
    [DllImport(Shim,ExactSpelling=true)]static extern int g3_finish_machine_async(uint mach);
    [DllImport(Shim,ExactSpelling=true)]static extern int g3_stdin_live();
    [DllImport(Shim,ExactSpelling=true)]static extern int g3_hot_pause();
    [DllImport(Shim,ExactSpelling=true)]static extern int g3_hot_resume(int success);
    [DllImport(Shim,ExactSpelling=true)]static extern uint g3_hot_parked_mask();
    [DllImport(Shim,ExactSpelling=true)]static extern int g3_hot_capture_aotstate(uint vcpu,byte[] dst,uint cap);
    [DllImport(Shim,ExactSpelling=true)]static extern int g3_hot_copy_packet(uint vcpu,byte[] dst,uint cap);
    [DllImport(Shim,ExactSpelling=true)]static extern int g3_live_prepare(nint ram,nint kernel);
    [DllImport(Shim,ExactSpelling=true)]static extern int g3_live_resume();
    [DllImport(Shim,ExactSpelling=true)]static extern int g3_live_seal();
    [DllImport(Shim,ExactSpelling=true)]static extern int g3_live_chunk(uint bank,ulong off,[Out] byte[] bytes,uint count);
    [DllImport(Shim,ExactSpelling=true)]static extern int g3_hot_ram_meta([Out] ulong[] meta,uint count);
    [DllImport(Shim,ExactSpelling=true)]static extern long g3_hot_dma_epoch();
    static bool IsPrintableAscii(string s){for(int i=0;i<s.Length;i++)if(s[i]<' '||s[i]>'~')return false;return true;}
    // W4: x64 guests may use up to 8192 MiB of physical RAM; ARM64 keeps the 1536 MiB bound.
    static uint MaxMib(uint machine)=>machine==62?8192U:1536U;
    internal static int Main(string[] a){try{return Run(a);}catch(Exception ex){Console.Error.WriteLine("[chrix] "+ex.Message);return 1;}}
    static int Run(string[] a){
        if(a is ["--selftest"])return DeviceChecks.Run();
        if((a.Length is 9 or 10 or 12)&&a[0]=="--broker")return FromBroker(a);
        if(a.Length==2&&a[0]=="--standby")return FromStandby(a[1]);
        Console.Error.WriteLine("Start this worker through chrix; no direct disk, share or network mode.");return 2;
    }
    static string ResolveInitrdPath(string? overridePath=null){
        if(!string.IsNullOrWhiteSpace(overridePath)&&Path.IsPathFullyQualified(overridePath)&&File.Exists(overridePath))return overridePath;
        foreach(var dir in new[]{Environment.CurrentDirectory,AppContext.BaseDirectory}){
            string loc=Path.Combine(dir,"boot.cpio");
            if(File.Exists(loc))return loc;
            string rf=Path.Combine(dir,"initrd.path");
            if(File.Exists(rf)){string cand=File.ReadAllText(rf).Trim();if(!string.IsNullOrEmpty(cand)&&Path.IsPathFullyQualified(cand)&&File.Exists(cand))return cand;}
        }
        return Path.Combine(AppContext.BaseDirectory,"boot.cpio");
    }
    static int RunActivated(string digest,string cmdline,uint mib,string mode,Guid session,uint machine,bool machineSelected,string rspHandle,string reqHandle,nint ramSec,Stream cinStream,Stream coutStream,nint initrdHandle,nint initSec=0,uint initSz=0,nint netWake=0){
        if(ramSec!=0)g3_set_ram_section(ramSec);
        if(!machineSelected&&machine!=62&&machine!=183)return 252;
        byte[]? b=null;
        if(initSec!=0){
            if(initSz>(long)mib<<19)return 2;
        }else{
            if(initrdHandle!=0){
                using var ifs=new FileStream(new SafeFileHandle(initrdHandle,ownsHandle:true),FileAccess.Read);
                if(ifs.Length>(long)mib<<19)return 2;
                ifs.Position=0;b=new byte[ifs.Length];ifs.ReadExactly(b);
            }else{
                string path=ResolveInitrdPath();
                if(!File.Exists(path)||new FileInfo(path).Length>(long)mib<<19)return 2;
                b=File.ReadAllBytes(path);
            }
            if(g3_verify_sha256(b,(uint)b.Length,digest)!=1)return 3;
            if(!machineSelected&&g3_finish_machine_async(machine)!=1)return 252;
        }
        using var client=new ResourceClient(rspHandle,reqHandle,session);var limits=client.Call(1);if(limits.Length!=24)return 252;long lo=BinaryPrimitives.ReadInt64LittleEndian(limits),hi=BinaryPrimitives.ReadInt64LittleEndian(limits.AsSpan(8));
        if(lo<0||hi<0||lo%512!=0||hi%512!=0)return 252;
        uint cpus=limits[21] is >=1 and <=8?limits[21]:1U;
        // Test one capability that is absent even in a trusted profile; the worker cannot supply a path or an arbitrary capability ID.
        if(!client.TryCallDenied(0xfffe))return 252;
        bool skipIn=g3_stdin_live()==0;
        bool hasNetWake=limits[17]!=0&&netWake!=0&&g3_set_net_wake(netWake)==1;
        var devs=new Virtio?[]{new ConsoleDevice(cinStream,coutStream,skipInput:skipIn),lo==0?null:new BlockDevice(new RemoteBlock(client,0,lo)),hi==0?null:new BlockDevice(new RemoteBlock(client,1,hi)),new VsockDevice(bytes=>client.Call(7,payload:bytes),limits[19]==0?null:bytes=>client.Call(12,payload:bytes),limits[20]==0?null:bytes=>client.Call(13,payload:bytes),limits[22]==0?null:bytes=>client.Call(17,payload:bytes)),limits[16]==0?null:new NinePDevice(bytes=>client.Call(6,payload:bytes)),limits[17]==0?null:new EthernetDevice(x=>client.Call(8,payload:x),()=>client.Call(9),()=>client.Call(14),null,s=>client.CallSpanBody(16,s),hasNetWake?g3_net_wake_seq:null,hasNetWake?g3_net_wake_poll:null)};
        ((ConsoleDevice)devs[0]!).GetSize=()=>BinaryPrimitives.ReadUInt32LittleEndian(client.Call(10));
        return Boot(b,initSec,initSz,digest,cmdline,mib,mode,new DeviceBus(devs),devs,machine,limits[18]!=0?z=>client.Call(11,payload:z).AsSpan().SequenceEqual(new byte[]{1}):null,cpus,limits[23]==1?client:null);
    }
    static int FromBroker(string[] a){if(!Guid.TryParseExact(a[5],"N",out var session)||a[4] is not ("interp" or "jit")||!uint.TryParse(a[3],out uint mib)||mib<48||a[2].Length>450||!IsPrintableAscii(a[2]))return 2;
        if(!uint.TryParse(a[6],out uint machine))return 252;
        if(mib>MaxMib(machine))return 2;
        nint ramSec=(a.Length>=10&&nuint.TryParse(a[9],out nuint sec)&&sec!=0)?(nint)sec:0;
        nint initSec=(a.Length==12&&nuint.TryParse(a[10],out nuint ih)&&ih!=0)?(nint)ih:0;
        uint initSz=(a.Length==12&&uint.TryParse(a[11],out uint isz))?isz:0u;
        uint noDj=Environment.GetEnvironmentVariable("CHRIX_NO_DYNJIT")=="1"?1u:0u;
        nint netWake=nuint.TryParse(Environment.GetEnvironmentVariable("CHRIX_NET_WAKE"),out nuint nw)&&nw!=0?(nint)nw:0;
        g3_begin_startup_async(machine,machine==62?Chrix.X64.Cpu.FindDefaultAotPath():null,noDj);
        return RunActivated(a[1],a[2],mib,a[4],session,machine,false,a[7],a[8],ramSec,new FileStream(new SafeFileHandle(GetStdHandle(-10),ownsHandle:false),FileAccess.Read,1),new FileStream(new SafeFileHandle(GetStdHandle(-11),ownsHandle:false),FileAccess.Write,1),0,initSec,initSz,netWake);
    }
    static int FromStandby(string machineArg){
        if(!uint.TryParse(machineArg,out uint machine)||g2_version()!=1||g3_select_machine(machine)!=1)return 252;
        // Pre-warm runtime primitives, JSON/device types & optional read-only AOT image while zero-capability sandbox is idle.
        _ = g3_verify_sha256(Array.Empty<byte>(),0u,"");
        using (JsonDocument.Parse("{\"digest\":\"\",\"cmdline\":\"\",\"ram\":64,\"mode\":\"jit\",\"epoch\":\"\",\"cin\":0,\"cout\":0,\"req\":0,\"rsp\":0,\"initrd\":0,\"ramSection\":0}")) { }
        _ = new DeviceBus(Array.Empty<Virtio?>());
        if (machine == 62)
        {
            _ = Chrix.X64.Cpu.PreloadAot();
            RuntimeHelpers.RunClassConstructor(typeof(Chrix.X64.Cpu).TypeHandle);
            foreach (var m in typeof(Chrix.X64.Cpu).GetMethods(System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Public))
                if (m.Name is "RunNative" or "EnableAot" or "EnableHostMath" && !m.IsGenericMethodDefinition) RuntimeHelpers.PrepareMethod(m.MethodHandle);
        }
        Console.WriteLine("WARM");
        Console.Out.Flush();
        string? line=Console.ReadLine();
        if(string.IsNullOrWhiteSpace(line))return 0;
        using var doc=JsonDocument.Parse(line);
        var root=doc.RootElement;
        string digest=root.GetProperty("digest").GetString()??"";
        string cmdline=root.GetProperty("cmdline").GetString()??"";
        uint mib=root.GetProperty("ram").GetUInt32();
        string mode=root.GetProperty("mode").GetString()??"";
        string epochStr=root.GetProperty("epoch").GetString()??"";
        nuint cinH=(nuint)root.GetProperty("cin").GetUInt64();
        nuint coutH=(nuint)root.GetProperty("cout").GetUInt64();
        nuint initrdH=(nuint)root.GetProperty("initrd").GetUInt64();
        string rspH=root.GetProperty("rsp").GetUInt64().ToString(System.Globalization.CultureInfo.InvariantCulture);
        string reqH=root.GetProperty("req").GetUInt64().ToString(System.Globalization.CultureInfo.InvariantCulture);
        nint ramSec=(nint)root.GetProperty("ramSection").GetUInt64();
        nint netWake=root.TryGetProperty("netWake",out var nwEl)?(nint)nwEl.GetUInt64():0;
        if(!Guid.TryParseExact(epochStr,"N",out var session)||mode is not ("interp" or "jit")||mib<48||mib>MaxMib(machine)||cmdline.Length>450||cmdline.Any(c=>c<' '||c>'~')||cinH==0||coutH==0||initrdH==0)return 2;
        // Bind duplicated broker console pipes to both Win32 STD handles (for native kernel shim) and managed ConsoleDevice.
        SetStdHandle(-10,(nint)cinH);
        SetStdHandle(-11,(nint)coutH);
        SetStdHandle(-12,(nint)coutH);
        var cinFs=new FileStream(new SafeFileHandle((nint)cinH,ownsHandle:false),FileAccess.Read);
        var coutFs=new FileStream(new SafeFileHandle((nint)coutH,ownsHandle:false),FileAccess.Write);
        Console.SetError(new StreamWriter(coutFs,new System.Text.UTF8Encoding(false),4096,leaveOpen:true){AutoFlush=true});
        return RunActivated(digest,cmdline,mib,mode,session,machine,true,rspH,reqH,ramSec,cinFs,coutFs,(nint)initrdH,0,0,netWake);
    }
    internal static int Boot(byte[] bytes,string cmd,uint mib,string mode,DeviceBus bus,Virtio?[] ds,uint machine,Func<byte[],bool>? observe,uint cpus=1,ResourceClient? live=null)
        =>Boot(bytes,0,0,"",cmd,mib,mode,bus,ds,machine,observe,cpus,live);
    static int Boot(byte[]? bytes,nint initSec,uint initSz,string digest,string cmd,uint mib,string mode,DeviceBus bus,Virtio?[] ds,uint machine,Func<byte[],bool>? observe,uint cpus=1,ResourceClient? live=null){
        if(g2_version()!=1)return 252;
        cpus=Math.Clamp(cpus,1U,8U);
        if(cpus>1U&&g3_set_cpus(cpus)!=1)return 252;
        if(Array.IndexOf(cmd.Split(' '),"chrix.x64-stats=1")>=0)g3_set_wait_stats(1);
        bool jit=mode=="jit"&&RuntimeFeature.IsDynamicCodeSupported;
        string[] cmdParts=cmd.Split(' ');static bool HasCmd(string[] ps,string k)=>Array.IndexOf(ps,k)>=0;
        bool stats=HasCmd(cmdParts,"chrix.x64-stats=1");
        bool hotPages=HasCmd(cmdParts,"chrix.x64-hotpages=1");
        bool decodeDiag=HasCmd(cmdParts,"chrix.x64-decode=1");
        bool syscallDiag=HasCmd(cmdParts,"chrix.x64-syscalls=1");
        bool aotTrace=HasCmd(cmdParts,"chrix.x64-aot-trace=1");
        bool auditMode=HasCmd(cmdParts,"chrix.x64-audit=1");
        bool refMode=HasCmd(cmdParts,"chrix.x64-reference=1");
        bool noAot=HasCmd(cmdParts,"chrix.x64-noaot=1");
        bool prefetchAot=mib>=256||HasCmd(cmdParts,"chrix.aot-prefetch=1");
        bool verifySec=HasCmd(cmdParts,"chrix.verify-sec=1");
        var bs=new BootState(mib,cpus,jit,refMode,noAot,prefetchAot,stats,decodeDiag,syscallDiag,hotPages,aotTrace,auditMode,bus,observe,ds,machine);
        using var liveStop=new CancellationTokenSource();
        Thread? poller=null;
        HotSnapshotData? image=null;
        var runtime=new HotRuntime(bs);
        if(live!=null){
            byte[] init=live.Call(LiveWire.Prepare);
            if(machine!=62||init.Length<16)return 252;
            nint ram=(nint)BinaryPrimitives.ReadInt64LittleEndian(init),kernel=(nint)BinaryPrimitives.ReadInt64LittleEndian(init.AsSpan(8));
            if((ram==0)!=(kernel==0)||(ram==0&&init.Length!=16))return 252;
            if(ram!=0&&(!HotSnapshot.TryParse(init.AsSpan(16),out image,out _)||image.RamMib!=mib||image.Cpus!=cpus||image.Machine!=machine))return 252;
            if(g3_live_prepare(ram,kernel)!=1)throw new IOException("live section mapping unavailable");
        }
        int RunVcpuLoop(uint vcpuId,int rc)=>machine==62?RunX64Vcpu(bs,vcpuId,rc):RunArm64Vcpu(bs,vcpuId,rc);
        var secThreads=new List<Thread>((int)cpus-1);
        for(uint cid=1U;cid<cpus;cid++){
            uint myId=cid;
            var th=new Thread(()=>{try{int src=g3_secondary_boot(myId);RunVcpuLoop(myId,src);}catch(Exception ex){Interlocked.CompareExchange(ref bs.SecError,ex,null);}}){Name=$"chrix-vcpu-{myId}",IsBackground=false};
            th.Start();secThreads.Add(th);
        }
        var pin=bytes!=null?GCHandle.Alloc(bytes,GCHandleType.Pinned):default;
        int rc=255;bool allSecJoined=true;
        try{
            long tk=stats?System.Diagnostics.Stopwatch.GetTimestamp():0;
            g3_prefer_perf_cores(); /* this thread becomes vCPU 0 */
            int rc0=initSec!=0?g3_boot_section(initSec,initSz,digest,cmd,mib,machine,verifySec?1:0):g2_boot(pin.AddrOfPinnedObject(),(uint)bytes!.Length,cmd,mib,0,0);
            if(stats)bs.KernelTicks+=System.Diagnostics.Stopwatch.GetTimestamp()-tk;
            if(live!=null){
                if(image!=null){
                    if(rc0!=258)throw new InvalidDataException("kernel rejected live image");
                    runtime.RestoreDevices(image);
                    rc0=g3_live_resume();
                }
                if(rc0 is not (256 or 257))return rc0==0?252:rc0;
                live.Call(LiveWire.Ready,payload:[(byte)(image==null?0:1)]);
                poller=new Thread(()=>runtime.Poll(live,liveStop.Token)){Name="chrix-live",IsBackground=true};
                poller.Start();
            }
            rc=RunVcpuLoop(0U,rc0);
            g3_quiesce_smp(rc);
            long joinDeadline=Environment.TickCount64+5000L;
            foreach(var th in secThreads){
                while(th.IsAlive&&Environment.TickCount64<joinDeadline){g3_quiesce_smp(rc);th.Join(100);}
                if(th.IsAlive)allSecJoined=false;
            }
            var (pendingQ,flushedD,flushOk)=bus.QuiesceAfterHalt(bs.TryGetDma(),flushWritable:rc==0&&allSecJoined);
            Console.Error.WriteLine($"[quiesce] cpus={cpus} secJoined={(allSecJoined?"true":"false")} pending={pendingQ} flushed={flushedD} flushOk={(flushOk?"true":"false")}");
            if(!allSecJoined)Console.Error.WriteLine("[chrix-smp] secondary vCPU thread did not exit before quiesce deadline");
            if(bs.SecError!=null)Console.Error.WriteLine("[chrix-smp] secondary error: "+bs.SecError.Message);
            Console.Error.WriteLine("[devices] "+FormatDevicesJson(rc,machine,cpus,jit,g3_large_pages_active()!=0,(ulong)bs.TotalRetired,(ulong)bs.TotalCompiled,bs.AnyAot,(ulong)bs.TotalAotSteps,bs.AnyHostMath,(ulong)bs.TotalMathSteps,(ulong)bs.TotalHandoffs,bus.Accesses,ds));
            if(allSecJoined && bs.SecError==null && rc==0 && flushOk && pendingQ==0)bs.Cpu0X64?.FinishMissPublication();
            if(bs.Audit!=null)Console.Error.WriteLine("[audit-summary] "+bs.Audit.ToJson());
            if(stats){double ms(long t)=>Math.Round(t*1000.0/System.Diagnostics.Stopwatch.Frequency,1);Console.Error.WriteLine($"[worker-stats] totalMs={ms(System.Diagnostics.Stopwatch.GetTimestamp()-bs.TBoot)} runMs={ms(bs.RunTicks)} kernelMs={ms(bs.KernelTicks)} ioMs={ms(bs.IoTicks)} copyMs={ms(bs.CopyTicks)} handoffs={bs.TotalHandoffs} csHandoffs={bs.TotalCsHandoffs}");}
            if(bs.Cpu0X64!=null&&stats){
                Console.Error.WriteLine("[x64-stats] "+bs.Cpu0X64.StatsLine()+(cpus>1?" vcpu=0":""));
                if(allSecJoined&&bs.SecError==null)
                    Console.Error.WriteLine("[x64-execution] "+Chrix.X64.Cpu.ExecutionLine(bs.X64Cpus));
            }
            if(bs.Cpu0X64!=null&&hotPages)bs.Cpu0X64.DumpHotPages(Console.Error);
            return rc;
        }finally{
            g3_quiesce_smp(rc);
            foreach(var th in secThreads)if(th.IsAlive)th.Join(1000);
            liveStop.Cancel();poller?.Join(2000);
            if(pin.IsAllocated)pin.Free();
        }
    }
    sealed class BootState
    {
        internal readonly uint Mib,Cpus,Machine;
        internal readonly bool Jit,RefMode,NoAot,PrefetchAot,Stats,DecodeDiag,SyscallDiag,HotPages,AotTrace,AuditMode;
        internal readonly DeviceBus Bus;
        internal readonly Virtio?[] Devs;
        internal readonly AuditRecorder? Audit;
        internal Func<byte[],bool>? Observe;
        readonly object ramLock=new();
        Physical? sharedRam;
        Dma? sharedDma;
        internal long TotalRetired,TotalCompiled,TotalAotSteps,TotalMathSteps,TotalHandoffs,TotalCsHandoffs;
        internal bool AnyAot,AnyHostMath;
        internal readonly Chrix.X64.Cpu?[] X64Cpus;
        internal Chrix.X64.Cpu? Cpu0X64=>X64Cpus[0];
        long syscalls,faults,nextSample;
        internal readonly long TBoot;
        internal long KernelTicks,IoTicks,RunTicks;
        internal long CopyTicks=>0;
        internal Exception? SecError;
        internal BootState(uint mib,uint cpus,bool jit,bool refMode,bool noAot,bool prefetchAot,bool stats,bool decodeDiag,bool syscallDiag,bool hotPages,bool aotTrace,bool auditMode,DeviceBus bus,Func<byte[],bool>? observe,Virtio?[] devs,uint machine){
            X64Cpus=new Chrix.X64.Cpu?[cpus];
            Mib=mib;Cpus=cpus;Machine=machine;Devs=devs;Jit=jit;RefMode=refMode;NoAot=noAot;PrefetchAot=prefetchAot;
            Stats=stats;DecodeDiag=decodeDiag;SyscallDiag=syscallDiag;HotPages=hotPages;AotTrace=aotTrace;AuditMode=auditMode;
            Bus=bus;Observe=observe;Audit=auditMode?new AuditRecorder():null;TBoot=stats?System.Diagnostics.Stopwatch.GetTimestamp():0;
        }
        internal Physical GetRam(nint origin,ulong first,ulong end,ulong zero){
            var r=Volatile.Read(ref sharedRam);if(r!=null)return r;
            lock(ramLock){
                if(sharedRam==null){
                    var nr=new Physical(origin,first,end,zero){IsSmp=Cpus>1U};
                    Volatile.Read(ref sharedDma)?.SetZeroPage(zero);
                    Volatile.Write(ref sharedRam,nr);
                }
                return sharedRam!;
            }
        }
        internal Dma RestoreDma(HotRamMeta r){
            var memory=GetRam((nint)r.HeapOrigin,r.RamFirst,r.RamEnd,r.RamZero);
            var dma=new Dma((nint)r.HeapOrigin,r.RamFirst,r.RamEnd){OnWrite=(p,n)=>memory.InvalidateCodeRange(p,n)};
            dma.SetZeroPage(r.RamZero);Volatile.Write(ref sharedDma,dma);return dma;
        }
        internal Dma? TryGetDma()=>Volatile.Read(ref sharedDma);
        internal Dma EnsureDma(){
            var d=Volatile.Read(ref sharedDma);if(d!=null)return d;
            lock(ramLock){
                if(sharedDma==null){
                    var io=g3_io_packet();
                    var nd=new Dma(Marshal.ReadIntPtr(io,32),(ulong)Marshal.ReadInt64(io,40),(ulong)Marshal.ReadInt64(io,48)){OnWrite=(p,n)=>Volatile.Read(ref sharedRam)?.InvalidateCodeRange(p,n)};
                    var r=Volatile.Read(ref sharedRam);if(r!=null)nd.SetZeroPage(r.Zero);
                    Volatile.Write(ref sharedDma,nd);
                }
                return sharedDma!;
            }
        }
        internal void Sample(Kind ev){
            var obs=Observe;if(obs==null)return;
            bool firstSys=false;
            if(ev==Kind.Syscall)firstSys=Interlocked.Increment(ref syscalls)==1;
            if(ev==Kind.Fault)Interlocked.Increment(ref faults);
            long now=Environment.TickCount64;
            if(!firstSys&&now<Volatile.Read(ref nextSample))return;
            if(!firstSys&&Interlocked.Exchange(ref nextSample,now+200)>now)return;
            if(firstSys)Volatile.Write(ref nextSample,now+200);
            byte[] z=new byte[24];
            BinaryPrimitives.WriteUInt64LittleEndian(z,(ulong)Volatile.Read(ref TotalHandoffs));
            BinaryPrimitives.WriteUInt64LittleEndian(z.AsSpan(8),(ulong)Volatile.Read(ref syscalls));
            BinaryPrimitives.WriteUInt64LittleEndian(z.AsSpan(16),(ulong)Volatile.Read(ref faults));
            if(!obs(z))Observe=null;
        }
    }
    const int HotQuiesceTimeoutMs=30000;
    sealed class HotRuntime(BootState bs)
    {
        internal void Poll(ResourceClient client,CancellationToken stop){
            while(!stop.WaitHandle.WaitOne(25)){
                try{
                    byte[] request=client.Call(LiveWire.Poll);
                    if(request.Length==0)continue;
                    if(request.Length!=4)throw new InvalidDataException("live poll frame");
                    byte[] finish=new byte[5];request.CopyTo(finish,0);
                    try{Checkpoint(client,request);finish[4]=1;}
                    catch(Exception ex){Console.Error.WriteLine("[live] capture failed: "+ex.Message);}
                    client.Call(LiveWire.Finish,payload:finish);
                }catch(Exception ex){if(!stop.IsCancellationRequested)Console.Error.WriteLine("[live] control closed: "+ex.Message);return;}
            }
        }
        void Checkpoint(ResourceClient client,byte[] request){
            if(g3_hot_pause()!=1)throw new IOException("cannot pause worker");
            bool sealedDisk=false;
            try{
                uint expect=(1u<<(int)bs.Cpus)-1u;
                long deadline=Environment.TickCount64+HotQuiesceTimeoutMs;
                uint mask;
                while((mask=g3_hot_parked_mask())!=expect){
                    if(mask==uint.MaxValue)throw new IOException("Linux refused to park all tasks");
                    if(Environment.TickCount64>=deadline)throw new TimeoutException("vCPU rendezvous");
                    Thread.Sleep(1);
                }
                var (pending,_,ok)=DmaQuiescent();
                if(pending!=0||!ok)throw new IOException("device flush incomplete");
                if(g3_live_seal()!=LiveWire.KernelBytes||!Capture(out var data))throw new IOException("incomplete native state");
                byte[] snapshot=HotSnapshot.Serialize(data);
                client.Call(LiveWire.Begin,payload:[..request,..snapshot]);
                byte[] chunk=new byte[LiveWire.Block],frame=new byte[LiveWire.MaxFrame];request.CopyTo(frame,0);
                for(uint bank=0;bank<2;bank++){
                    BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(4),bank);
                    ulong end=bank==0?data.Ram.RamBytes:LiveWire.KernelBytes;
                    for(ulong offset=0;offset<end;offset+=LiveWire.Block){
                        int n=(int)Math.Min((ulong)LiveWire.Block,end-offset);
                        if(g3_live_chunk(bank,offset,chunk,(uint)n)!=n)throw new IOException("live section changed");
                        BinaryPrimitives.WriteUInt64LittleEndian(frame.AsSpan(8),offset);
                        int used=chunk.AsSpan(0,n).ContainsAnyExcept((byte)0)?n:0;
                        chunk.AsSpan(0,used).CopyTo(frame.AsSpan(16));
                        client.CallSpanBody(LiveWire.Chunk,frame.AsSpan(0,16+used));
                    }
                }
                if(g3_hot_parked_mask()!=expect||(ulong)g3_hot_dma_epoch()!=data.Ram.DmaEpoch)throw new IOException("lost pause barrier");
                client.Call(LiveWire.FreezeDisk,payload:request);sealedDisk=true;
            }finally{
                g3_hot_resume(sealedDisk?1:0);
            }
        }
        (int pending,int flushed,bool ok) DmaQuiescent(){
            var devs=bs.Devs;int pending=0,flushed=0;bool ok=true;int held=0;
            try{
                for(;held<devs.Length;held++)if(devs[held] is {} d)Monitor.Enter(d.Gate);
                foreach(var d in devs){
                    if(d==null||!d.Configured)continue;
                    // Preposted RX buffers still belong to the driver. Only claimed heads are in flight.
                    if(d.HasClaimedDma)pending++;
                    if(d is BlockDevice b&&!b.Store.ReadOnly){
                        try{b.Store.Flush();flushed++;}catch(Exception e)when(e is IOException or InvalidDataException or UnauthorizedAccessException){ok=false;}
                    }
                }
            }finally{for(int i=held-1;i>=0;i--)if(devs[i] is {} d)Monitor.Exit(d.Gate);}
            return(pending,flushed,ok);
        }
        bool Capture(out HotSnapshotData data){
            data=new HotSnapshotData();
            ulong[] meta=new ulong[16];
            if(g3_hot_ram_meta(meta,16)!=1)return false;
            uint cpus=bs.Cpus;uint mask=g3_hot_parked_mask();ulong epoch0=(ulong)g3_hot_dma_epoch();long accesses0=bs.Bus.Accesses;
            if(meta[9]!=bs.Machine||meta[10]!=cpus||meta[11]!=HotSnapshot.AotStateBytes||meta[12]!=HotSnapshot.PacketBytes||meta[15]!=((ulong)bs.Mib<<20)||meta[14]+meta[4]!=meta[15])return false;
            data.Flags=HotSnapshot.FlagBoundary;
            data.Machine=bs.Machine;data.Cpus=cpus;data.RamMib=bs.Mib;data.AotStateBytes=HotSnapshot.AotStateBytes;data.PacketBytes=HotSnapshot.PacketBytes;
            var r=data.Ram;
            r.RamBytes=meta[4];r.HeapOrigin=meta[0];r.RamFirst=meta[14];r.RamEnd=meta[15];r.RamZero=meta[3];r.LargePageBytes=meta[6];r.ReservedSize=meta[8];r.DmaEpoch=meta[13];
            r.LargePagesActive=(uint)meta[5];r.ReservedRam=(uint)meta[7];r.PageSize=HotSnapshot.PageSize;r.Machine=bs.Machine;r.Cpus=cpus;r.AotStateBytes=HotSnapshot.AotStateBytes;r.PacketBytes=HotSnapshot.PacketBytes;
            for(uint v=0;v<cpus;v++){
                var st=new HotVcpuState{VcpuId=v,AotState=new byte[HotSnapshot.AotStateBytes],Packet=new byte[HotSnapshot.PacketBytes]};
                if(g3_hot_capture_aotstate(v,st.AotState,(uint)st.AotState.Length)!=1||g3_hot_copy_packet(v,st.Packet,(uint)st.Packet.Length)!=1)return false;
                st.Flags=HotVcpuState.FlagValid|(((mask>>(int)v)&1)!=0?HotVcpuState.FlagParked:0);
                data.Vcpus.Add(st);
            }
            var devs=bs.Devs;
            for(int slot=0;slot<devs.Length;slot++){
                if(devs[slot] is not {} d)continue;
                var rec=new HotDeviceState{Slot=(uint)slot,DeviceId=d.Id,Status=d.Status,Irq=d.Irq,Completions=(ulong)d.Completions,Rejects=(ulong)d.Rejects,Resets=(ulong)d.Resets};
                if(d is ConsoleDevice con){rec.Cols=con.Cols;rec.Rows=con.Rows;rec.Metrics[0]=con.Tx;rec.Metrics[1]=con.Rx;rec.Metrics[2]=(ulong)con.Resizes;rec.Metrics[3]=con.Generation;}
                else if(d is BlockDevice blk){rec.Metrics[0]=(ulong)blk.Reads;rec.Metrics[1]=(ulong)blk.Writes;rec.Metrics[2]=(ulong)blk.Flushes;rec.Metrics[3]=(ulong)blk.Batches;rec.Metrics[4]=(ulong)blk.MaxBatched;rec.Metrics[5]=(ulong)blk.Pipelined;rec.Metrics[6]=(ulong)blk.PumpTicks;rec.Metrics[7]=(ulong)blk.WaitTicks;}
                else if(d is EthernetDevice eth){rec.Metrics[0]=(ulong)eth.Sent;rec.Metrics[1]=(ulong)eth.Received;rec.Metrics[2]=(ulong)eth.TxBatches;rec.Metrics[3]=(ulong)eth.TxMaxBatch;}
                else if(d is VsockDevice vs){rec.Metrics[0]=(ulong)vs.Frames;rec.Metrics[1]=(ulong)vs.Denials;rec.Metrics[2]=(ulong)vs.Messages;}
                else if(d is NinePDevice np){rec.Metrics[0]=(ulong)np.Requests;}
                d.ExportHotQueueState(rec);
                data.Devices.Add(rec);
            }
            if((ulong)g3_hot_dma_epoch()!=epoch0||bs.Bus.Accesses!=accesses0)return false;
            return true;
        }
        // Runs in a new worker before secondary vCPUs are released. User registers
        // come from Linux task_struct and pt_regs. No stale JIT state is imported.
        internal void RestoreDevices(HotSnapshotData snap){
            ulong[] meta=new ulong[16];var r=snap.Ram;
            if(g3_hot_ram_meta(meta,16)!=1||meta[0]!=r.HeapOrigin||meta[3]!=r.RamZero||meta[4]!=r.RamBytes||meta[14]!=r.RamFirst||meta[15]!=r.RamEnd||
               snap.Devices.Count!=bs.Devs.Count(d=>d!=null)||snap.Vcpus.Any(v=>v.Flags!=(HotVcpuState.FlagValid|HotVcpuState.FlagParked)))throw new InvalidDataException("live machine mismatch");
            var dma=bs.RestoreDma(r);
            var tables=new List<(ulong p,ulong size)>();
            foreach(var rec in snap.Devices){
                if(rec.Slot>=bs.Devs.Length||bs.Devs[rec.Slot] is not {} d||!d.ImportHotQueueState(rec,dma,true))throw new InvalidDataException("incompatible device");
                foreach(var ring in rec.Rings){
                    if(ring.Next!=ring.Used)throw new InvalidDataException("pending DMA");
                    if(ring.Ready==0)continue;
                    var q=new VQueue{N=ring.N,Desc=ring.Desc,Avail=ring.Avail,Done=ring.Done};
                    if(dma.U16(ring.Done+2)!=ring.Used||unchecked((ushort)(dma.U16(ring.Avail+2)-ring.Next))>ring.N)throw new InvalidDataException("invalid ring indices");
                    foreach(var t in q.Tables()){
                        if(tables.Any(p=>VQueue.Overlap(t.p,t.size,p.p,p.size)))throw new InvalidDataException("overlapping device rings");
                        tables.Add(t);
                    }
                }
            }
            foreach(var rec in snap.Devices){
                var d=bs.Devs[rec.Slot]!;
                if(!d.ImportHotQueueState(rec,dma,false))throw new InvalidDataException("device restore rejected");
                d.Completions=(long)rec.Completions;d.Rejects=(long)rec.Rejects;d.Resets=(long)rec.Resets;
                switch(d){
                    case ConsoleDevice con:con.Cols=(ushort)rec.Cols;con.Rows=(ushort)rec.Rows;con.Tx=rec.Metrics[0];con.Rx=rec.Metrics[1];con.RebindAfterFork();break;
                    case BlockDevice b:b.Reads=(long)rec.Metrics[0];b.Writes=(long)rec.Metrics[1];b.Flushes=(long)rec.Metrics[2];break;
                    case EthernetDevice eth:eth.RebindAfterFork();break;
                    case VsockDevice vs:vs.RebindAfterFork();break;
                }
            }
        }
    }
    static bool SyscallMayTouchCode(Mmu m,long nr,ulong a0,ulong a1,ulong a2,ulong a3,ulong a4)=>nr switch{
        1 or 2 or 3 or 8 or 10 or 11 or 12 or 15 or 18 or 20 or 21 or 24 or 25 or 28 or 32 or 33 or 39 or 41 or 42 or 44 or 46 or 48 or 49 or 50 or 54 or
        72 or 73 or 74 or 75 or 76 or 77 or 80 or 81 or 82 or 83 or 84 or 85 or 86 or 87 or 88 or 90 or 91 or 92 or 93 or 94 or 95 or
        102 or 104 or 105 or 106 or 107 or 108 or 109 or 110 or 111 or 112 or 113 or 114 or 117 or 119 or 121 or 122 or 123 or 124 or 140 or 141 or 158 or 186 or 200 or 218 or 233 or 234 or 254 or 255 or 257 or 258 or 259 or 260 or 261 or
        263 or 264 or 265 or 266 or 268 or 269 or 273 or 280 or 284 or 285 or 289 or 290 or 291 or 292 or 294 or 316 or 324 or 334 or 436 or 437 or 439 => false,
        202 => m.RangeTouchesMappedCodeFrame(a0,4),
        0 or 17 => m.RangeTouchesCodeFrame(a1,a2),
        89 or 217 => m.RangeTouchesMappedCodeFrame(a1,a2),
        4 or 5 or 6 => m.RangeTouchesMappedCodeFrame(a1,144),
        7 or 271 => a1>4096||m.RangeTouchesMappedCodeFrame(a0,a1*8),
        13 => a2!=0&&m.RangeTouchesMappedCodeFrame(a2,32),
        14 => a2!=0&&m.RangeTouchesMappedCodeFrame(a2,16),
        22 or 293 => m.RangeTouchesMappedCodeFrame(a0,8),
        35 => a1!=0&&m.RangeTouchesMappedCodeFrame(a1,16),
        43 or 288 or 51 or 52 => a1!=0&&m.RangeTouchesMappedCodeFrame(a1,128),
        53 => m.RangeTouchesMappedCodeFrame(a3,8),
        55 => a3!=0&&m.RangeTouchesMappedCodeFrame(a3,256),
        61 => (a1!=0&&m.RangeTouchesMappedCodeFrame(a1,4))||(a3!=0&&m.RangeTouchesMappedCodeFrame(a3,144)),
        63 => m.RangeTouchesMappedCodeFrame(a0,390),
        79 => m.RangeTouchesMappedCodeFrame(a0,a1),
        96 => m.RangeTouchesMappedCodeFrame(a0,16)||(a1!=0&&m.RangeTouchesMappedCodeFrame(a1,8)),
        97 or 98 => m.RangeTouchesMappedCodeFrame(a1,144),
        99 or 100 => m.RangeTouchesMappedCodeFrame(a0,128),
        131 => a1!=0&&m.RangeTouchesMappedCodeFrame(a1,24),
        137 or 138 => m.RangeTouchesMappedCodeFrame(a1,120),
        204 => m.RangeTouchesMappedCodeFrame(a2,a1),
        228 or 229 => a1!=0&&m.RangeTouchesMappedCodeFrame(a1,16),
        230 => a3!=0&&m.RangeTouchesMappedCodeFrame(a3,16),
        232 or 281 or 441 => a2>4096||m.RangeTouchesMappedCodeFrame(a1,a2*12),
        247 => a2!=0&&m.RangeTouchesMappedCodeFrame(a2,128),
        262 => m.RangeTouchesMappedCodeFrame(a2,144),
        267 => m.RangeTouchesMappedCodeFrame(a2,a3),
        302 => a3!=0&&m.RangeTouchesMappedCodeFrame(a3,16),
        318 => m.RangeTouchesMappedCodeFrame(a0,a1),
        332 => m.RangeTouchesMappedCodeFrame(a4,256),
        _ => true,
    };
    static int RunX64Vcpu(BootState bs,uint vcpuId,int rc){
        Chrix.X64.Cpu? x64=null;
        nint box=g2_packet(),io=g3_io_packet();uint tid=GetCurrentThreadId();ulong localHandoffs=0,csHandoffs=0,prevRsp=ulong.MaxValue;bool needCodeBump=true,aotBumpKe=true,aotForceRecheck=false;long lastDmaEpoch=0;
        ulong Field(int off)=>(ulong)Marshal.ReadInt64(box,off); uint IO(int off)=>(uint)Marshal.ReadInt32(io,off);
        while(rc is 256 or 257){if(tid!=GetCurrentThreadId())throw new InvalidDataException("rendezvous thread");
            if(rc==257){if(IO(0)!=1||IO(4)!=56||(ulong)Marshal.ReadInt64(io,48)!=((ulong)bs.Mib<<20))throw new InvalidDataException("device packet");
                long ti=bs.Stats&&vcpuId==0?System.Diagnostics.Stopwatch.GetTimestamp():0;
                var dma=bs.EnsureDma();
                (uint v,uint irq)=bs.Bus.Access(dma,IO(8),IO(12),(int)IO(16),IO(20)!=0,IO(24));
                long tr=bs.Stats&&vcpuId==0?System.Diagnostics.Stopwatch.GetTimestamp():0;if(bs.Stats&&vcpuId==0)bs.IoTicks+=tr-ti;
                rc=g3_io_resume(IO(28),v,irq);if(bs.Stats&&vcpuId==0)bs.KernelTicks+=System.Diagnostics.Stopwatch.GetTimestamp()-tr;continue;}
            int pktSize=Marshal.ReadInt32(box,4);
            if(Marshal.ReadInt32(box)!=1||(pktSize!=920&&pktSize!=1184&&pktSize!=1336&&pktSize!=1624)||Field(48)>uint.MaxValue||Field(56)==0||Field(72)!=((ulong)bs.Mib<<20))throw new InvalidDataException("CPU packet");
            if(x64==null){
                x64=new(bs.GetRam((nint)Field(56),(ulong)Field(64),(ulong)bs.Mib<<20,(ulong)Field(80))){VcpuId=vcpuId,EnableIl=bs.Jit,ReportFirstUnknown=bs.DecodeDiag,DiagnoseSyscalls=bs.SyscallDiag,DiagnoseStats=bs.Stats&&vcpuId==0,DiagnoseHotPages=bs.HotPages&&vcpuId==0,DiagnoseAotTrace=bs.AotTrace&&vcpuId==0};
                if(bs.RefMode){x64.EnableBlocks=false;x64.EnableIl=false;}
                else{x64.EnableHostMath();if(bs.Jit&&!bs.NoAot)x64.EnableAot(prefetch:bs.PrefetchAot);}
                if(bs.Stats)x64.StartExecutionStats();
                bs.X64Cpus[vcpuId]=x64;
            }
            x64.M.Context(Field(8),Field(16));
            x64.IrqWordPtr=g2_irq_ptr();
            ulong curRsp=(ulong)Marshal.ReadInt64(box,120+248);
            bool bumpSlice=needCodeBump||(curRsp!=prevRsp&&x64.M.RangeTouchesCodeFrame(curRsp,2048));
            long curDma=Volatile.Read(ref x64.M.Ram.DmaWriteEpoch);
            if(curDma!=lastDmaEpoch){lastDmaEpoch=curDma;aotBumpKe=true;}
            x64.AotBumpKernelEpoch=aotBumpKe;
            x64.AotForceExecRecheck=aotForceRecheck;
            x64.AllowFastSyscall=bs.Observe==null&&!bs.AuditMode;
            long tr0=bs.Stats&&vcpuId==0?System.Diagnostics.Stopwatch.GetTimestamp():0;var trap=x64.RunNative(box+120,Field(24),Field(32),Field(48)!=0,Field(88),bumpSlice);
            long tk0=bs.Stats&&vcpuId==0?System.Diagnostics.Stopwatch.GetTimestamp():0;if(bs.Stats&&vcpuId==0)bs.RunTicks+=tk0-tr0;
            if(x64.FastHandoffs!=0){localHandoffs+=x64.FastHandoffs;x64.FastHandoffs=0;}
            if(x64.FastKernelRc>=0){
                rc=x64.FastKernelRc;x64.FastKernelRc=-1;
                needCodeBump=false;aotBumpKe=false;aotForceRecheck=false;prevRsp=ulong.MaxValue;
                continue;
            }
            prevRsp=(ulong)Marshal.ReadInt64(box,120+248);
            if(trap is Kind.Interrupt or Kind.Budget){needCodeBump=false;aotBumpKe=false;aotForceRecheck=false;}
            else if(trap==Kind.Fault){needCodeBump=false;aotBumpKe=x64.Direction==2U;aotForceRecheck=false;}
            else if(trap==Kind.Syscall){
                long snr=Marshal.ReadInt64(box,120+64);
                ulong sa0=(ulong)Marshal.ReadInt64(box,120+0),sa1=(ulong)Marshal.ReadInt64(box,120+8),sa2=(ulong)Marshal.ReadInt64(box,120+16),sa3=(ulong)Marshal.ReadInt64(box,120+24),sa4=(ulong)Marshal.ReadInt64(box,120+32);
                needCodeBump=SyscallMayTouchCode(x64.M,snr,sa0,sa1,sa2,sa3,sa4);
                if(snr is 11 or 25||(snr==28&&sa2==4))x64.M.InvalidateCodeRange(sa0,sa1);
                else if(needCodeBump&&snr is 0 or 17 or 89 or 217 or 267)x64.M.InvalidateCodeRange(sa1,sa2);
                if(snr is 59 or 322){aotBumpKe=true;aotForceRecheck=false;}
                else if(snr==9){aotBumpKe=(sa3&0x8000UL)!=0;aotForceRecheck=false;}
                else if(snr is 10 or 11 or 12 or 25 or 28 or 56 or 57 or 58 or 60 or 231 or 435){aotBumpKe=false;aotForceRecheck=false;}
                else if(snr==101){aotBumpKe=true;aotForceRecheck=true;}
                else{aotBumpKe=needCodeBump;aotForceRecheck=false;}
            }
            else{needCodeBump=true;aotBumpKe=true;aotForceRecheck=true;}
            localHandoffs++;csHandoffs++;if(bs.Observe!=null)bs.Sample(trap);
            if(bs.Audit!=null)bs.Audit.Record(trap,x64,box);
            rc=g2_resume(trap,x64.Direction,x64.Address,x64.Instruction,x64.Left,x64.Count);
            if(bs.Stats&&vcpuId==0)bs.KernelTicks+=System.Diagnostics.Stopwatch.GetTimestamp()-tk0;
        }
        Interlocked.Add(ref bs.TotalHandoffs,(long)localHandoffs);
        Interlocked.Add(ref bs.TotalCsHandoffs,(long)csHandoffs);
        if(x64!=null){Interlocked.Add(ref bs.TotalRetired,(long)x64.Steps);Interlocked.Add(ref bs.TotalCompiled,(long)(x64.IlSteps+x64.AotSteps));Interlocked.Add(ref bs.TotalAotSteps,(long)x64.AotSteps);Interlocked.Add(ref bs.TotalMathSteps,(long)x64.HostMathSteps);if(x64.UsingAot)bs.AnyAot=true;if(x64.UsingHostMath)bs.AnyHostMath=true;}
        return rc;
    }
    [MethodImpl(MethodImplOptions.NoInlining)]
    static IArm64Vm CreateArm64Vm(){
#if EMBED_ARM64
        return new Arm64Vm();
#else
        string path=Path.Combine(AppContext.BaseDirectory,"Chrix.Arm64.dll");
        var asm=System.Runtime.Loader.AssemblyLoadContext.Default.LoadFromAssemblyPath(path);
        var t=asm.GetType("Chrix.G2.Arm64Vm")??throw new InvalidOperationException("missing Chrix.G2.Arm64Vm");
        return (IArm64Vm)(Activator.CreateInstance(t,nonPublic:true)??throw new InvalidOperationException("failed creating Chrix.G2.Arm64Vm"));
#endif
    }
    [MethodImpl(MethodImplOptions.NoInlining)]
    static int RunArm64Vcpu(BootState bs,uint vcpuId,int rc){
        IArm64Vm? vm=null;
        nint box=g2_packet(),io=g3_io_packet();uint tid=GetCurrentThreadId();ulong localHandoffs=0;
        ulong Field(int off)=>(ulong)Marshal.ReadInt64(box,off); uint IO(int off)=>(uint)Marshal.ReadInt32(io,off);
        Physical GetArm64Ram(nint origin,ulong first,ulong zero)=>bs.GetRam(origin,first,(ulong)bs.Mib<<20,zero);
        while(rc is 256 or 257){if(tid!=GetCurrentThreadId())throw new InvalidDataException("rendezvous thread");
            if(rc==257){if(IO(0)!=1||IO(4)!=56||(ulong)Marshal.ReadInt64(io,48)!=((ulong)bs.Mib<<20))throw new InvalidDataException("device packet");
                var dma=bs.EnsureDma();
                (uint v,uint irq)=bs.Bus.Access(dma,IO(8),IO(12),(int)IO(16),IO(20)!=0,IO(24));
                rc=g3_io_resume(IO(28),v,irq);continue;}
            int pktSize=Marshal.ReadInt32(box,4);
            if(Marshal.ReadInt32(box)!=1||(pktSize!=920&&pktSize!=1184&&pktSize!=1336&&pktSize!=1624)||Field(48)>uint.MaxValue||Field(56)==0||Field(72)!=((ulong)bs.Mib<<20))throw new InvalidDataException("CPU packet");
            vm??=CreateArm64Vm();
            var ev=vm.StepPacket(box,GetArm64Ram,bs.Mib,bs.Jit,Field(16),Field(24),Field(32),Field(48)!=0,Field(88),Field(40),out uint dir,out ulong addr,out ulong insn,out ulong left,out ulong cnt);
            localHandoffs++;if(bs.Observe!=null)bs.Sample(ev);
            rc=g2_resume(ev,dir,addr,insn,left,cnt);
        }
        Interlocked.Add(ref bs.TotalHandoffs,(long)localHandoffs);
        if(vm!=null){Interlocked.Add(ref bs.TotalRetired,(long)vm.Steps);Interlocked.Add(ref bs.TotalCompiled,(long)vm.CompiledSteps);}
        return rc;
    }
    static string FormatDevicesJson(int rc,uint machine,uint cpus,bool jit,bool largePages,ulong retired,ulong compiled,bool aot,ulong aotSteps,bool hostMath,ulong mathSteps,ulong handoffs,long mmio,Virtio?[] ds){
        var ic=System.Globalization.CultureInfo.InvariantCulture;
        var sb=new System.Text.StringBuilder(384);
        sb.Append("{\"rc\":").Append(rc.ToString(ic))
          .Append(",\"machine\":").Append(machine.ToString(ic))
          .Append(",\"cpus\":").Append(cpus.ToString(ic))
          .Append(",\"mode\":\"").Append(jit?"jit":"interp")
          .Append("\",\"largePages\":").Append(largePages?"true":"false")
          .Append(",\"retired\":").Append(retired.ToString(ic))
          .Append(",\"compiled\":").Append(compiled.ToString(ic))
          .Append(",\"aot\":").Append(aot?"true":"false")
          .Append(",\"aotSteps\":").Append(aotSteps.ToString(ic))
          .Append(",\"hostMath\":").Append(hostMath?"true":"false")
          .Append(",\"mathSteps\":").Append(mathSteps.ToString(ic))
          .Append(",\"handoffs\":").Append(handoffs.ToString(ic))
          .Append(",\"mmio\":").Append(mmio.ToString(ic))
          .Append(",\"devices\":[");
        bool first=true;
        foreach(var v in ds){
            if(v==null)continue;
            if(!first)sb.Append(',');
            first=false;
            var con=v as ConsoleDevice;var blk=v as BlockDevice;var eth=v as EthernetDevice;
            sb.Append("{\"Id\":").Append(v.Id.ToString(ic))
              .Append(",\"Status\":").Append(v.Status.ToString(ic))
              .Append(",\"Completions\":").Append(v.Completions.ToString(ic))
              .Append(",\"Rejects\":").Append(v.Rejects.ToString(ic))
              .Append(",\"Resets\":").Append(v.Resets.ToString(ic))
              .Append(",\"tx\":").Append(con!=null?con.Tx.ToString(ic):eth!=null?eth.Sent.ToString(ic):"null")
              .Append(",\"rx\":").Append(con!=null?con.Rx.ToString(ic):eth!=null?eth.Received.ToString(ic):"null")
              .Append(",\"reads\":").Append(blk!=null?blk.Reads.ToString(ic):"null")
              .Append(",\"writes\":").Append(blk!=null?blk.Writes.ToString(ic):"null")
              .Append(",\"flush\":").Append(blk!=null?blk.Flushes.ToString(ic):"null")
              .Append(",\"batches\":").Append(blk!=null?blk.Batches.ToString(ic):eth!=null?eth.TxBatches.ToString(ic):"null")
              .Append(",\"maxBatch\":").Append(blk!=null?blk.MaxBatched.ToString(ic):eth!=null?eth.TxMaxBatch.ToString(ic):"null")
              .Append(",\"pipelined\":").Append(blk!=null?blk.Pipelined.ToString(ic):"null")
              .Append(",\"pumpMs\":").Append(blk!=null?(blk.PumpTicks*1000.0/System.Diagnostics.Stopwatch.Frequency).ToString("F1",ic):"null")
              .Append(",\"waitMs\":").Append(blk!=null?(blk.WaitTicks*1000.0/System.Diagnostics.Stopwatch.Frequency).ToString("F1",ic):"null")
              .Append('}');
        }
        sb.Append("]}");
        return sb.ToString();
    }
    sealed class AuditRecorder
    {
        const int MaxSeqEvents=512,MaxFaultSamples=64,MaxTrapEvents=32,MaxHistogramKeys=512;
        readonly object sync=new();
        long vmSyscalls,vmFaults,vmIllegal,vmMisaligned,vmBreakpoint;
        bool windowActive,sawBegin,sawEnd;
        long targetSyscalls,targetFaults,targetFaultsRead,targetFaultsWrite,targetFaultsExec,targetIllegal,targetMisaligned,targetBreakpoint;
        int seq;
        readonly Dictionary<long,long> targetHistogram=new();
        readonly List<string> syscallSeq=new(128);
        readonly List<string> faultSamples=new(32);
        readonly List<string> trapEvents=new(16);

        static int PeekGuestAscii(Mmu m,ulong va,Span<byte> dst){
            if(va==0)return 0;
            bool sf=m.Faulted;ulong sv=m.FaultVa;Access sa=m.FaultAccess;
            int n=0;
            try{
                for(;n<dst.Length;n++){
                    if(!m.TryTranslateRead(va+(ulong)n,out ulong pa))break;
                    byte b=m.Ram.ReadByteFast(pa);
                    if(b==0)break;
                    dst[n]=b;
                }
            }finally{m.Faulted=sf;m.FaultVa=sv;m.FaultAccess=sa;}
            return n;
        }
        static string PeekGuestBytesHex(Mmu m,ulong va,int count){
            if(va==0||count<=0)return "";
            bool sf=m.Faulted;ulong sv=m.FaultVa;Access sa=m.FaultAccess;
            Span<byte> tmp=stackalloc byte[Math.Min(count,12)];
            int n=0;
            try{
                for(;n<tmp.Length;n++){
                    if(!m.TryTranslateExec(va+(ulong)n,out ulong pa)&&!m.TryTranslateRead(va+(ulong)n,out pa))break;
                    tmp[n]=m.Ram.ReadByteFast(pa);
                }
            }finally{m.Faulted=sf;m.FaultVa=sv;m.FaultAccess=sa;}
            return n==0?"":Convert.ToHexStringLower(tmp[..n]);
        }

        internal void Record(Kind trap,Chrix.X64.Cpu x64,nint box){
            if(trap is Kind.Budget or Kind.Interrupt)return;
            var ic=System.Globalization.CultureInfo.InvariantCulture;
            ulong rip=(ulong)Marshal.ReadInt64(box,120+256);
            if(trap==Kind.Syscall){
                long snr=Marshal.ReadInt64(box,120+64);
                ulong a0=(ulong)Marshal.ReadInt64(box,120+0),a1=(ulong)Marshal.ReadInt64(box,120+8),a2=(ulong)Marshal.ReadInt64(box,120+16);
                if(snr==257&&a1!=0){
                    Span<byte> pbuf=stackalloc byte[40];
                    int plen=PeekGuestAscii(x64.M,a1,pbuf);
                    if(plen==27&&pbuf[..plen].SequenceEqual("/dev/null#chrix-audit-begin"u8)){lock(sync){windowActive=true;sawBegin=true;}return;}
                    if(plen==25&&pbuf[..plen].SequenceEqual("/dev/null#chrix-audit-end"u8)){lock(sync){windowActive=false;sawEnd=true;}return;}
                }
                lock(sync){
                    vmSyscalls++;
                    if(!windowActive)return;
                    targetSyscalls++;
                    if(targetHistogram.TryGetValue(snr,out long c))targetHistogram[snr]=c+1;
                    else if(targetHistogram.Count<MaxHistogramKeys)targetHistogram[snr]=1;
                    if(syscallSeq.Count<MaxSeqEvents){
                        int s=++seq;
                        syscallSeq.Add($"{{\"seq\":{s.ToString(ic)},\"nr\":{snr.ToString(ic)},\"rip\":\"0x{rip:x}\",\"a0\":{a0.ToString(ic)},\"a1\":{a1.ToString(ic)},\"a2\":{a2.ToString(ic)}}}");
                    }
                }
                return;
            }
            if(trap==Kind.Fault){
                uint dir=x64.Direction;ulong addr=x64.Address;
                lock(sync){
                    vmFaults++;
                    if(!windowActive)return;
                    targetFaults++;
                    if(dir==0)targetFaultsRead++;else if(dir==1)targetFaultsWrite++;else targetFaultsExec++;
                    int s=++seq;
                    string acc=dir==0?"read":dir==1?"write":"exec";
                    string ev=$"{{\"seq\":{s.ToString(ic)},\"access\":\"{acc}\",\"addr\":\"0x{addr:x}\",\"rip\":\"0x{rip:x}\"}}";
                    if(faultSamples.Count>=MaxFaultSamples)faultSamples.RemoveAt(0);
                    faultSamples.Add(ev);
                    if((addr<0x10000UL||addr>=(1UL<<47))&&trapEvents.Count<MaxTrapEvents){
                        trapEvents.Add($"{{\"seq\":{s.ToString(ic)},\"inWindow\":true,\"kind\":\"fault-{acc}\",\"rip\":\"0x{rip:x}\",\"addr\":\"0x{addr:x}\",\"insnTag\":\"0x0\",\"bytes\":\"\"}}");
                    }
                }
                return;
            }
            if(trap is Kind.Illegal or Kind.Misaligned or Kind.Breakpoint){
                ulong addr=x64.Address,tag=x64.Instruction;
                string bytesHex=PeekGuestBytesHex(x64.M,rip,8);
                string kindStr=trap==Kind.Illegal?"illegal":trap==Kind.Misaligned?"misaligned":"breakpoint";
                lock(sync){
                    if(trap==Kind.Illegal)vmIllegal++;else if(trap==Kind.Misaligned)vmMisaligned++;else vmBreakpoint++;
                    bool inWin=windowActive;
                    if(inWin){
                        if(trap==Kind.Illegal)targetIllegal++;else if(trap==Kind.Misaligned)targetMisaligned++;else targetBreakpoint++;
                    }
                    if(trapEvents.Count<MaxTrapEvents){
                        int s=++seq;
                        trapEvents.Add($"{{\"seq\":{s.ToString(ic)},\"inWindow\":{(inWin?"true":"false")},\"kind\":\"{kindStr}\",\"rip\":\"0x{rip:x}\",\"addr\":\"0x{addr:x}\",\"insnTag\":\"0x{tag:x}\",\"bytes\":\"{bytesHex}\"}}");
                    }
                }
            }
        }

        internal string ToJson(){
            var ic=System.Globalization.CultureInfo.InvariantCulture;
            lock(sync){
                var sb=new System.Text.StringBuilder(1024);
                sb.Append("{\"windowSawBegin\":").Append(sawBegin?"true":"false")
                  .Append(",\"windowSawEnd\":").Append(sawEnd?"true":"false")
                  .Append(",\"vm\":{\"syscalls\":").Append(vmSyscalls.ToString(ic))
                  .Append(",\"faults\":").Append(vmFaults.ToString(ic))
                  .Append(",\"illegal\":").Append(vmIllegal.ToString(ic))
                  .Append(",\"misaligned\":").Append(vmMisaligned.ToString(ic))
                  .Append(",\"breakpoint\":").Append(vmBreakpoint.ToString(ic))
                  .Append("},\"target\":{\"syscalls\":").Append(targetSyscalls.ToString(ic))
                  .Append(",\"faults\":").Append(targetFaults.ToString(ic))
                  .Append(",\"faultsRead\":").Append(targetFaultsRead.ToString(ic))
                  .Append(",\"faultsWrite\":").Append(targetFaultsWrite.ToString(ic))
                  .Append(",\"faultsExec\":").Append(targetFaultsExec.ToString(ic))
                  .Append(",\"illegal\":").Append(targetIllegal.ToString(ic))
                  .Append(",\"misaligned\":").Append(targetMisaligned.ToString(ic))
                  .Append(",\"breakpoint\":").Append(targetBreakpoint.ToString(ic))
                  .Append(",\"histogram\":{");
                bool first=true;
                var keys=new List<long>(targetHistogram.Keys);
                keys.Sort();
                foreach(long k in keys){
                    if(!first)sb.Append(',');first=false;
                    sb.Append('"').Append(k.ToString(ic)).Append("\":").Append(targetHistogram[k].ToString(ic));
                }
                sb.Append("},\"syscallSeq\":[");
                for(int i=0;i<syscallSeq.Count;i++){if(i>0)sb.Append(',');sb.Append(syscallSeq[i]);}
                sb.Append("],\"faultSamples\":[");
                for(int i=0;i<faultSamples.Count;i++){if(i>0)sb.Append(',');sb.Append(faultSamples[i]);}
                sb.Append("]},\"trapEvents\":[");
                for(int i=0;i<trapEvents.Count;i++){if(i>0)sb.Append(',');sb.Append(trapEvents[i]);}
                sb.Append("]}");
                return sb.ToString();
            }
        }
    }
}
