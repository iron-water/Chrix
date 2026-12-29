// SPDX-License-Identifier: GPL-2.0-or-later
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using System.Text;
using System.Text.Json;

namespace Chrix.Product;

internal static partial class LiveCli
{
    internal static JsonElement Request(Instance x,string op,string arg,int timeout=5){
        var r=Workspace.Call(x.Name,new Operation(op,arg,Timeout:timeout),default,x.Id);
        byte[] body=Convert.FromBase64String(r.Base64);
        if(r.Exit!=0)throw new IOException(body.Length==0?"live operation unavailable, start the source with chrix live start":Encoding.UTF8.GetString(body));
        return JsonSerializer.Deserialize<JsonElement>(body);
    }
    static object Status(string name){
        var x=Workspace.Get(name);
        if(!Workspace.IsIdle(name))return Request(x,"live-status","status");
        return new{environment=x.Name,instanceId=x.Id,running=false,processState=false,root=HotMachineStore.GuestRoot,backend="stopped"};
    }
    // A service may outlive a CLI whose output is a pipe. Even redirecting all three stdio
    // streams in Process.Start can leak other inheritable handles into the grandchild.
    // Use a fresh process with bInheritHandles=FALSE and no console or stdio handles.
    [StructLayout(LayoutKind.Sequential)]
    struct StartupInfo {
        internal uint Size;
        internal nint Reserved,Desktop,Title;
        internal uint X,Y,Width,Height,Columns,Rows,Fill,Flags;
        internal ushort Show,ReservedBytes;
        internal nint ReservedData,Input,Output,Error;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct ProcessInfo {internal nint Process,Thread;internal uint Pid,Tid;}
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern bool CreateProcessW(string executable,StringBuilder command,nint sa,nint ta,bool inherit,uint flags,nint environment,string? cwd,ref StartupInfo si,out ProcessInfo pi);
    [DllImport("kernel32.dll",ExactSpelling=true)]static extern bool CloseHandle(nint handle);
    [DllImport("kernel32.dll",ExactSpelling=true,SetLastError=true)]static extern uint WaitForSingleObject(SafeProcessHandle handle,uint milliseconds);
    [DllImport("kernel32.dll",ExactSpelling=true,SetLastError=true)]static extern bool GetExitCodeProcess(SafeProcessHandle handle,out uint exitCode);
    [DllImport("kernel32.dll",ExactSpelling=true,SetLastError=true)]static extern bool TerminateProcess(SafeProcessHandle handle,uint exitCode);

    internal static StringBuilder BrokerCommand(string exe,Instance x){
        if(!LiveGrants.ValidId(x.Id))throw new InvalidDataException("invalid instance ID");
        var args=new StringBuilder().Append('"').Append(exe).Append('"');
        if(Path.GetFileNameWithoutExtension(exe).Equals("dotnet",StringComparison.OrdinalIgnoreCase))
            args.Append(" \"").Append(Path.Combine(AppContext.BaseDirectory,"chrix.dll")).Append('"');
        args.Append(" --internal-app live --serve ").Append(Workspace.Name(x.Name)).Append(' ').Append(x.Id);
        return args;
    }
    static SafeProcessHandle Launch(string exe,Instance x,out uint pid){
        var args=BrokerCommand(exe,x);
        StartupInfo si=new(){Size=(uint)Marshal.SizeOf<StartupInfo>()};
        if(!CreateProcessW(exe,args,0,0,false,0x08000000,0,null,ref si,out var info))
            throw new IOException("cannot launch live broker",new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error()));
        CloseHandle(info.Thread);pid=info.Pid;
        return new SafeProcessHandle(info.Process,true);
    }
    static bool Alive(SafeProcessHandle process)=>WaitForSingleObject(process,0) switch{
        0=>false,258=>true,_=>throw new IOException("cannot wait for owned live broker")};

    static void Retire(SafeProcessHandle child){
        // Only the exact CreateProcess handle can be terminated. Its runtime job owns the worker/helper lifetime.
        if(Alive(child)&&((!TerminateProcess(child,1)&&Alive(child))||WaitForSingleObject(child,5000)!=0))
            throw new IOException("cannot retire failed live broker");
    }

    internal static JsonElement StartDetached(Instance x,LiveOrigin? origin,CancellationToken cancellation=default,Action? publish=null,bool sectionFork=false,EarlyLaunch? early=null){
        using var timing=LiveTiming.Start("startDetached");
        if(!Workspace.IsIdle(x.Name))throw new IOException("destination is busy");
        cancellation.ThrowIfCancellationRequested();
        using var budget=CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        budget.CancelAfter(TimeSpan.FromSeconds(x.Architecture=="arm64" ? 270 : 120));
        string pipe=Workspace.Pipe(x);
        timing?.Step("preflight");
        uint pid;
        using var child=early==null?Launch(Environment.ProcessPath??throw new IOException("missing CLI executable"),x,out pid)
            :early.Take(x,out pid);
        Outcome Probe(string kind,Operation operation,int ms){
            long begin=timing?.Timestamp??0;
            bool? exitZero=null;
            try{
                using var timeout=CancellationTokenSource.CreateLinkedTokenSource(budget.Token);
                timeout.CancelAfter(ms);
                _=Workspace.Get(x.Name,x.Id);
                var reply=Control.Request(pipe,operation,timeout.Token,pid).GetAwaiter().GetResult();
                exitZero=reply.Exit==0;
                return reply;
            }finally{timing?.Probe(kind,begin,exitZero);}
        }
        void Backoff(int ms){
            long begin=timing?.Timestamp??0;
            budget.Token.WaitHandle.WaitOne(ms);
            timing?.Waited(begin);
        }
        try{
            timing?.Step(early==null?"launch":"earlyTake");
            if(early!=null){
                early.Release(x,origin,budget.Token);
                timing?.Step("earlyRelease");
            }
            if(sectionFork){
                LiveForkTransfer.Register(x,origin??throw new InvalidDataException("missing fork origin"),pid,child,budget.Token);
                timing?.Step("transferRegister");
            }
            int pollMs=10;
            while(Alive(child)&&!budget.IsCancellationRequested){
                timing?.Round();
                JsonElement? verified=null;
                try{
                    var agent=Probe("agent",new("daemon-run-id","agent-ready",Timeout:1),1500);
                    if(agent.Exit!=0){Backoff(pollMs);pollMs=pollMs<25?pollMs+5:50;continue;}
                    var status=Probe("status",new("live-status","status",Timeout:1),1600);
                    if(status.Exit==0){
                        var s=JsonSerializer.Deserialize<JsonElement>(Convert.FromBase64String(status.Base64));
                        if(s.GetProperty("instanceId").ValueEquals(x.Id)&&s.GetProperty("running").GetBoolean()&&
                           s.GetProperty("restored").GetBoolean()==(origin!=null)&&
                           Probe("shell",GuestProgram.Pack("/bin/sh",["-c","exit 0"],"/",[],6),7500).Exit==0) verified=s;
                    }
                }catch(Exception e)when(e is IOException or TimeoutException or OperationCanceledException){}
                if(verified is {} ready&&Alive(child)){
                    budget.Token.ThrowIfCancellationRequested();
                    timing?.Step("readiness");
                    publish?.Invoke();
                    timing?.Step("publish");
                    return ready;
                }
                Backoff(pollMs);
                pollMs=pollMs<25?pollMs+5:50;
            }
            cancellation.ThrowIfCancellationRequested();
            bool expired=Alive(child);
            string reason=!expired&&GetExitCodeProcess(child,out var code)?$" exit=0x{code:x8}":"";
            Console.Error.WriteLine($"[live] phase={(expired?"readiness-deadline":"early-exit")} arch={x.Architecture} restored={origin!=null}{reason}");
            throw new IOException(expired?"live guest did not become ready":"live broker exited before guest readiness");
        }catch{
            Retire(child);
            throw;
        }
    }
    static int Serve(string[] a){
        using var batch=LiveTiming.Collect();
        var timing=LiveTiming.Start("brokerStage");
        if(!LiveGrants.ValidId(a[2]))throw new ArgumentException("invalid live broker instance ID");
        LiveTicket? expected=null;
        Instance x;
        try{x=Workspace.Get(a[1],a[2]);}
        catch(Exception e)when((e is FileNotFoundException or DirectoryNotFoundException)&&!Directory.Exists(Workspace.Dir(a[1]))){
            timing?.Step("earlyBroker");
            expected=WaitForStage(a[1],a[2]);
            timing?.Step("waitForStage");
            x=Workspace.Get(a[1],a[2]);
        }
        string dir=Workspace.ExistingDir(x.Name);
        var pending=Workspace.PendingLive(dir);
        if(expected!=null&&pending!=expected)throw new InvalidDataException("early live ticket changed");
        var origin=pending?.Origin;
        if(origin!=null){
            string branch=Path.Combine(dir,"branch.json");
            HotMachineStore.RejectLink(branch);
            var record=Workspace.Read<BranchRecord>(branch);
            if(!LiveMetadata.Digest(origin.EnvelopeSha)||!LiveGrants.ValidId(origin.ParentId)||record.Name!=x.Name||record.BaseKind!="live"||
               record.Parent!=origin.Parent||record.ParentId!=origin.ParentId||record.BaseLabel!=origin.Label||
               record.Architecture!=x.Architecture||record.RootSha!=x.RootSha)
                throw new InvalidDataException("live branch binding mismatch");
        }
        string log=Path.Combine(Workspace.ExistingDir(x.Name),$"live-{Guid.NewGuid():N}.log");
        using var output=new StreamWriter(new FileStream(log,FileMode.CreateNew,FileAccess.Write,FileShare.Read)){AutoFlush=true};
        using var guest=new FileStream(Path.ChangeExtension(log,"guest.log"),FileMode.CreateNew,FileAccess.Write,FileShare.Read,1);
        var original=Console.Error;
        try{
            Console.SetError(output);
            timing?.Step("ticketBinding");
            timing?.Dispose();
            return Workspace.Start(x.Name,"jit",0,86400,live:true,resume:origin,liveId:x.Id,liveOutput:guest);
        }catch(Exception e){output.WriteLine("[live] broker launch failed: "+e.GetType().Name+" at "+e.TargetSite?.Name);throw;}
        finally{
            // A failed launch may never have served a usable status.
            try{batch?.Flush();}finally{Console.SetError(original);}
        }
    }
    internal static int Run(string[] a){
        if(a.Length<2)throw new ArgumentException("live action and environment required");
        if(a[0] is "exec" or "cancel")return LiveCommand.Run(a);
        if(a[0]=="--serve"&&a.Length==3)return Serve(a);
        bool measure=a is ["start",_,"--detach"] or ["checkpoint" or "restore" or "fork",..];
        using var batch=measure?LiveTiming.Collect():null;
        using var timing=measure?LiveTiming.Start("liveCli"):null;
        string name=Workspace.Name(a[1]);
        if(a[0]=="start"&&a.Length==2)return Workspace.Start(name,"jit",0,86400,live:true);
        object result=a[0] switch{
            "start" when a.Length==3&&a[2]=="--detach"=>StartDetached(Workspace.Get(name),null),
            "status" when a.Length==2=>Status(name),
            "checkpoint" when a.Length==3=>Branching.HotCheckpoint(name,a[2]),
            "checkpoints" when a.Length==2=>Branching.HotSnapshots(name),
            "fork" when a.Length is 3 or 4=>Branching.HotFork(name,a[2],a.Length==4?a[3]:null),
            "restore" when a.Length==4=>Branching.HotRestore(name,a[2],a[3]),
            "drop" when a.Length==2=>Drop(name),
            _=>throw new ArgumentException("invalid live command")};
        timing?.Step("dispatch");
        Console.WriteLine(JsonSerializer.Serialize(result));
        timing?.Step("output");
        return 0;
    }
    static object Drop(string name){
        var binding=Workspace.Read<BranchRecord>(Path.Combine(Workspace.ExistingDir(name),"branch.json"));
        if(binding.BaseKind!="live")throw new InvalidOperationException("live drop requires a live branch");
        return Branching.Discard(name,true,binding.Parent,binding.ParentId);
    }
}
