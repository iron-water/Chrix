// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using Chrix.Audio;
namespace Chrix.Product;
internal sealed record Operation(string Op,string Path,string? Base64=null,int Timeout=30);
internal sealed record Outcome(int Exit,string Base64);
internal sealed class Control:IDisposable
{
    sealed class Activation(string id, TelemetryBroker? telemetry)
    {
        internal readonly string Id = id;
        internal readonly Outcome Identity = new(0, Convert.ToBase64String(Encoding.ASCII.GetBytes(id)));
        internal readonly TaskCompletionSource AgentReady = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource AccountingReady = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TelemetryBroker? Telemetry = telemetry;
    }
    Activation? activation;

    // Use the same ID on the owner and daemon sides of the instance-bound pipe.
    internal TelemetryBroker? BeginRun(Instance? telemetryMachine, uint cpus, bool taskKernel)
    {
        string id = Interlocked.Exchange(ref preparedId, null) ?? Guid.NewGuid().ToString("N");
        var telemetry = telemetryMachine == null ? null : new TelemetryBroker(telemetryMachine, id, cpus,
            taskKernel ? (op, ct) => TaskGuest(op, ct, continuation: false) : null, stop.Token,
            taskKernel ? (op, ct) => TaskGuest(op, ct, continuation: true) : null);
        Volatile.Write(ref activation, new Activation(id, telemetry));
        return telemetry;
    }

    static bool GuestWorkAllowed(string op, TelemetryBroker? telemetry) => telemetry == null ||
        (op == "shutdown" ? !telemetry.BudgetPaused : telemetry.WorkAdmitted);
    // Preserve G2's bounded pipe frames even for Base64 containing '+'.
    static readonly JsonSerializerOptions Wire=new(){Encoder=System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping};
    static byte[] Encode<T>(T message)=>JsonSerializer.SerializeToUtf8Bytes(message,Wire);
    readonly LiveResources? host;
    internal const int MaxActiveOperations = 8;
    internal const int MaxPendingOperations = 16;
    sealed record Item(uint Id, Operation Request, TaskCompletionSource<Outcome> Completion, long Expires,
        bool Accounted = false, Func<long>? ParkedMs = null)
    {
        internal string? Owner;
        internal readonly GuestProcessChannel.Deadline Deadline = new(Expires, ParkedMs);
    }
    readonly ConcurrentQueue<Item> pending=[];readonly ConcurrentDictionary<uint,Item> active=[];readonly ConcurrentDictionary<string,(string Agent,byte Kind,long Until)> transfers=[];int seq;readonly CancellationTokenSource stop=new();readonly string pipe;readonly Task server;
    internal Action<string>? Revoke;internal Action<int,int>? Resize;internal Func<byte[]?>? Observation;internal Func<byte[]?>? EgressStatus;internal Func<byte[]?>? ComputeStatus;internal EngineRun? Engine;
    // A slot prepares its presentation endpoints before the broker starts. Each
    // attempt consumes a fresh identity that the daemon can only see once active.
    string? preparedId;
    internal string PrepareRun() => preparedId = Guid.NewGuid().ToString("N");
    internal string RunId => Volatile.Read(ref activation)?.Id ?? throw new InvalidOperationException("broker has no activation");
    internal async Task<Outcome> RunInternalGuest(string path,string[] args,byte[] input,int timeout,CancellationToken cancellation)
    {
        var op=GuestProgram.Pack(path,args,"/",input,Math.Clamp(timeout,1,120));
        return await Request(pipe,op,cancellation,(uint)Environment.ProcessId);
    }
    internal WaylandRuntime? Wayland;
    internal AudioRuntime? Audio;
    internal VirglRuntime? Virgl;
    readonly object displayPolicy = new();
    internal HostCommandBroker? HostCmd;internal ShmStore? Shm;
    internal LiveSession? Live;
    readonly ReplaySession? replay;
    internal Control(string name,LiveResources? resources=null,ReplaySession? deterministic=null){pipe=name;host=resources;replay=deterministic;server=Task.Run(Listen);}

    // Structured guest-agent operation; never execute a host shell or trust fstab.
    internal async Task VerifyShare(CancellationToken cancellation)
    {
        if(host?.Share is not {} share)return;
        var binding=share.Reference;
        var req=GuestProgram.Pack("/bin/cat",["/proc/self/mountinfo"],"/",[],2);
        if(active.Count>=MaxActiveOperations||pending.Count>=MaxPendingOperations)throw new IOException("guest control busy");
        uint id=checked((uint)Interlocked.Increment(ref seq));
        var item=new Item(id,req,new(TaskCreationOptions.RunContinuationsAsynchronously),Environment.TickCount64+3000);
        active[id]=item;pending.Enqueue(item);
        Outcome reply;
        try{reply=await item.Completion.Task.WaitAsync(TimeSpan.FromSeconds(3),cancellation);}
        finally{active.TryRemove(id,out _);}
        if(reply.Exit==124)throw new TimeoutException("guest mount check timed out");
        if(reply.Exit!=0)throw new InvalidDataException("guest mount information unavailable");
        var (stdout,_)=GuestProgram.Split(reply);
        int hits=0;
        foreach(string row in Encoding.UTF8.GetString(stdout).Split('\n')){
            var fields=row.Split(' ',StringSplitOptions.RemoveEmptyEntries);
            if(fields.Length<6||fields[4]!=binding.GuestPath)continue;
            int separator=Array.IndexOf(fields,"-",6);
            var options=fields[5].Split(',');
            // A restored VFS can retain its original rw flag across multiple snapshots.
            // The checked read-only 9P server is the authority and denies all writes.
            bool mode=options.Contains(binding.Mode)||binding.Mode=="ro"&&host.Restore!=null&&options.Contains("rw");
            if(++hits!=1||fields[3]!="/"||separator<6||separator+3>=fields.Length||
               fields[separator+1]!="9p"||fields[separator+2]!=binding.MountTag||!mode)
                throw new InvalidDataException("registered guest 9P mount does not match the active mount");
        }
        if(hits!=1)throw new InvalidDataException("registered guest 9P mount is absent");
    }

    internal async Task AwaitShare(CancellationToken cancellation)
    {
        if(host?.Share==null)return;
        using var deadline=CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        // On the interpreted ARM64 path a cold systemd boot can outlive the
        // amd64 mount deadline. The caller still cancels on shutdown/failed boot.
        deadline.CancelAfter(TimeSpan.FromSeconds(host.Machine.Architecture=="arm64" && host.Restore==null ? 240 : 75));
        while(!deadline.IsCancellationRequested){
            try{await VerifyShare(deadline.Token);host.MarkMounted();return;}
            catch(Exception e)when(e is TimeoutException or IOException){await Task.Delay(100,deadline.Token);}
        }
        throw new TimeoutException("registered guest 9P mount never became ready");
    }

    // Only broker-owned EXE1 task channels use transfer kind 3. Public and
    // legacy stream operations keep their original tagged-agent transport.
    async Task<Outcome> TaskGuest(Operation op, CancellationToken cancel, bool continuation)
    {
        var run = Volatile.Read(ref activation);
        if (op.Op is not ("process-open" or "stream-io" or "stream-close") ||
            run?.Telemetry is not { } telemetry) return new(-32005, "");
        // A broker-private continuation is enabled only after EXA1 confirms
        // launch. Probes, prepare and the launch itself get no parking credit.
        bool canPark = continuation && op.Op == "stream-io";
        if (canPark || op.Op == "stream-close" ? telemetry.TaskParkedMs < 0 : !telemetry.WorkAdmitted)
            return new(-32005, "");
        if (op.Op == "process-open" && !run.AccountingReady.Task.IsCompleted)
        {
            try { await run.AccountingReady.Task.WaitAsync(TimeSpan.FromMilliseconds(750), cancel); }
            catch (TimeoutException) { return new(95, ""); }
        }
        uint id = checked((uint)Interlocked.Increment(ref seq));
        var item = new Item(id, op, new(TaskCreationOptions.RunContinuationsAsynchronously),
            Environment.TickCount64 + GuestProcessChannel.TransferMs, true, canPark ? () => telemetry.TaskParkedMs : null);
        if (op.Op != "process-open")
        {
            if (!transfers.TryGetValue(op.Path, out var lease) || lease.Kind != 3 || lease.Until < Environment.TickCount64)
                return new(2, "");
            item.Owner = lease.Agent;
        }
        if (active.Count >= MaxActiveOperations || pending.Count >= MaxPendingOperations) return new(16, "");
        cancel.ThrowIfCancellationRequested();
        active[id] = item;
        pending.Enqueue(item);
        try { return await item.Deadline.Wait(item.Completion.Task, cancel); }
        finally { active.TryRemove(id, out _); }
    }

    async Task<Outcome> IsolatedPort(Operation request,CancellationToken cancellation){
        if(host?.Machine.DockerIsolated is not {} placement)return LivePorts.Error(-32003,"No isolated placement for this machine run");
        await host.Gate.WaitAsync(cancellation);
        try{
            var ports=host.Ports;
            if(ports==null||host.NetworkRevoked||!host.SharesReady)return LivePorts.Error(-32003,"No managed network for this machine run");
            return await ports.IsolatedHandle(placement,request,cancellation);
        }finally{host.Gate.Release();}
    }

    async Task<Outcome> Port(Operation request,CancellationToken cancellation){
        if(host?.Machine.DockerIsolated!=null)return LivePorts.Error(-32003,"The isolated Docker endpoint owns port publication");
        if(host==null)return LivePorts.Error(-32003,"No managed network for this machine run");
        await host.Gate.WaitAsync(cancellation);
        try{
            var ports=host.Ports;
            if(ports==null||host.NetworkRevoked||!host.SharesReady)return LivePorts.Error(-32003,"No managed network for this machine run");
            return await ports.Handle(request,cancellation);
        }finally{host.Gate.Release();}
    }
    static async Task<byte[]?> ReceiveOrEof(Stream s,CancellationToken c){byte[] h=new byte[4];int got=0;while(got<4){int k=await s.ReadAsync(h.AsMemory(got,4-got),c);if(k==0){if(got==0)return null;throw new EndOfStreamException("truncated local frame");}got+=k;}int n=BinaryPrimitives.ReadInt32LittleEndian(h);if(n is <1 or >262144)throw new IOException("bad local frame");byte[] b=new byte[n];await s.ReadExactlyAsync(b,c);return b;}
    static async Task<byte[]> Receive(Stream s,CancellationToken c)=>await ReceiveOrEof(s,c)??throw new EndOfStreamException("empty broker reply");
    static async Task Send(Stream s,byte[] data,CancellationToken c){if(data.Length>262144)throw new IOException("frame size");byte[] h=new byte[4];BinaryPrimitives.WriteInt32LittleEndian(h,data.Length);await s.WriteAsync(h,c);await s.WriteAsync(data,c);await s.FlushAsync(c);}
    [System.Runtime.InteropServices.DllImport("kernel32.dll",ExactSpelling=true,SetLastError=true)]
    static extern bool GetNamedPipeServerProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe,out uint pid);
    [System.Runtime.InteropServices.DllImport("kernel32.dll",ExactSpelling=true,SetLastError=true)]
    static extern bool GetNamedPipeClientProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe,out uint pid);
    internal static async Task<Outcome> Request(string name,Operation req,CancellationToken c,uint? serverPid=null){
        using var p=new NamedPipeClientStream(".",name,PipeDirection.InOut,Chrix.Sdk.LocalPipePeer.Options,System.Security.Principal.TokenImpersonationLevel.Identification);
        await p.ConnectAsync(3000,c);
        Chrix.Sdk.LocalPipePeer.Verify(p);
        if(serverPid is uint expected && (!GetNamedPipeServerProcessId(p.SafePipeHandle,out uint actual)||expected!=actual))
            throw new UnauthorizedAccessException("private pipe does not belong to the launched broker");
        await Send(p,Encode(req),c);
        return JsonSerializer.Deserialize<Outcome>(await Receive(p,c))??throw new IOException("empty broker reply");
    }
    internal sealed class PersistentClient:IDisposable
    {
        readonly string pipeName;readonly SemaphoreSlim gate=new(1,1);NamedPipeClientStream? conn;bool disposed;
        internal PersistentClient(string name){pipeName=name;}
        void Drop(){try{conn?.Dispose();}catch{}conn=null;}
        async Task<NamedPipeClientStream> EnsureAsync(CancellationToken c){if(conn!=null&&conn.IsConnected)return conn;Drop();var p=new NamedPipeClientStream(".",pipeName,PipeDirection.InOut,Chrix.Sdk.LocalPipePeer.Options,System.Security.Principal.TokenImpersonationLevel.Identification);try{await p.ConnectAsync(3000,c);Chrix.Sdk.LocalPipePeer.Verify(p);conn=p;return p;}catch{p.Dispose();throw;}}
        internal async Task<Outcome> RequestAsync(Operation req,CancellationToken c){ObjectDisposedException.ThrowIf(disposed,this);byte[] payload=Encode(req);await gate.WaitAsync(c);try{
            bool reused=conn!=null&&conn.IsConnected;
            for(int attempt=0;attempt<2;attempt++){
                var p=await EnsureAsync(c);
                try{await Send(p,payload,c);}catch(IOException)when(attempt==0&&reused){Drop();reused=false;continue;}
                try{return JsonSerializer.Deserialize<Outcome>(await Receive(p,c))??throw new IOException("empty broker reply");}
                catch(Exception){Drop();throw;}
            }
            throw new IOException("failed to connect to broker pipe");
        }finally{gate.Release();}}
        internal Outcome Request(Operation req,CancellationToken c=default){using var cts=CancellationTokenSource.CreateLinkedTokenSource(c);cts.CancelAfter(TimeSpan.FromSeconds(req.Timeout+12));return RequestAsync(req,cts.Token).GetAwaiter().GetResult();}
        public void Dispose(){if(disposed)return;disposed=true;Drop();gate.Dispose();}
    }
    Outcome DisplayRequest(Operation request)
    {
        var runtime = Volatile.Read(ref Wayland);
        if (runtime == null) return new(95, "");
        if (request.Op == "wayland-status")
        {
            var state = runtime.Status;
            return new(0, Convert.ToBase64String(Encode(new { connected = state.Connected, features = state.FeatureBits })));
        }
        if (request.Op == "wayland-present")
        {
            if (host?.SharesReady == false) return new(11, "");
            lock (displayPolicy) return runtime.Present(request.Path ?? "");
        }
        if (request.Path is not ("0:0" or "1:0" or "1:1")) return new(22, "");
        try { ConfigureWayland(request.Path[0] == '1', request.Path[2] == '1'); return new(0, ""); }
        catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException or JsonException) { return new(5, ""); }
    }

    internal void ConfigureWayland(bool enabled, bool clipboard)
    {
        lock (displayPolicy)
        {
            if (Volatile.Read(ref Wayland) is not { } runtime || host == null)
                throw new IOException("This worker has no Wayland relay.");
            // End an active lease before narrowing its rights. Apply new rights only after
            // persisting current policy under the broker's lifetime machine lease.
            if (!enabled) Interlocked.Exchange(ref Virgl, null)?.Dispose();
            runtime.Configure(enabled, clipboard, restrictOnly: true);
            // Network and display updates both replace environment.json under this gate.
            if (!host.Gate.Wait(TimeSpan.FromSeconds(1))) throw new IOException("Machine grant update is busy.");
            try { Workspace.SaveWayland(host.Machine, enabled, clipboard); }
            finally { host.Gate.Release(); }
            runtime.Configure(enabled, clipboard);
        }
    }

    Outcome AudioRequest(Operation request)
    {
        var runtime = Volatile.Read(ref Audio);
        if (runtime == null) return new(95, "");
        if (request.Op == "audio-status")
        {
            var state = runtime.Status;
            // available is false without an attached trusted presenter or when that host has
            // no usable WASAPI endpoint: the explicit unavailable feedback for the desktop.
            return new(0, Convert.ToBase64String(Encode(new { attached = state.Attached, connected = state.Connected, available = state.Caps != AudioDeviceCaps.None, caps = (uint)state.Caps, features = state.FeatureBits, rate = state.Rate, channels = state.Channels })));
        }
        if (request.Op == "audio-present")
        {
            if (host?.SharesReady == false) return new(11, "");
            lock (displayPolicy) { var result = runtime.Present(request.Path ?? ""); return new(result.Exit, result.Base64); }
        }
        // "0:0" disabled, "1:0" playback only, "1:1" playback plus the explicit microphone opt-in.
        if (request.Path is not ("0:0" or "1:0" or "1:1")) return new(22, "");
        try { ConfigureAudio(request.Path[0] == '1', request.Path[2] == '1'); return new(0, ""); }
        catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException or JsonException) { return new(5, ""); }
    }

    internal void ConfigureAudio(bool enabled, bool capture)
    {
        lock (displayPolicy)
        {
            if (Volatile.Read(ref Audio) is not { } runtime || host == null)
                throw new IOException("This worker has no audio relay.");
            // Narrow first, persist under the broker lifetime lease, then widen: an active lease
            // never keeps rights the user just turned off (same order as ConfigureWayland).
            runtime.Configure(enabled, capture, restrictOnly: true);
            if (!host.Gate.Wait(TimeSpan.FromSeconds(1))) throw new IOException("Machine grant update is busy.");
            try { Workspace.SaveAudio(host.Machine, enabled, capture); }
            finally { host.Gate.Release(); }
            runtime.Configure(enabled, capture);
        }
    }

    async Task Listen(){var cancel=stop.Token;var connections=new List<Task>();try{while(!cancel.IsCancellationRequested){connections.RemoveAll(t=>t.IsCompleted);if(connections.Count>=16){await Task.WhenAny(connections);continue;}var p=EnginePipe.Create(pipe,16,message:false,first:false);try{await p.WaitForConnectionAsync(cancel);}catch{p.Dispose();throw;}connections.Add(Handle(p,cancel));}}catch(OperationCanceledException)when(cancel.IsCancellationRequested){}finally{await Task.WhenAll(connections);}}
    async Task Handle(NamedPipeServerStream p,CancellationToken cancel){using(p)try{bool served=false;
        while(!cancel.IsCancellationRequested){
            using var read=CancellationTokenSource.CreateLinkedTokenSource(cancel);read.CancelAfter(served?180000:5000);
            var raw=await ReceiveOrEof(p,read.Token);if(raw==null)return;
            var req=JsonSerializer.Deserialize<Operation>(raw)??throw new IOException("request");served=true;
            var run=Volatile.Read(ref activation);
            if(replay?.Control(req,cancel) is {} replayReply){await Send(p,Encode(await replayReply),cancel);continue;}
            if(req.Op=="daemon-run-id"){
                if(req.Path=="agent-ready"&&run!=null&&!run.AgentReady.Task.IsCompleted){
                    try{await run.AgentReady.Task.WaitAsync(TimeSpan.FromMilliseconds(750),cancel);}
                    catch(TimeoutException){await Send(p,Encode(new Outcome(11,"")),cancel);continue;}
                }
                await Send(p,Encode(run==null||host?.SharesReady==false?new Outcome(11,""):run.Identity),cancel);continue;
            }
            if(req.Op == "p7-task-step" && run?.Telemetry is { } taskOwner){
                // The daemon uses a private request pipe per step. Its loss must
                // withdraw a queued fragment even while the VM remains parked.
                using var disconnect = CancellationTokenSource.CreateLinkedTokenSource(cancel);
                using var operation = CancellationTokenSource.CreateLinkedTokenSource(cancel);
                var work = taskOwner.Control(req, operation.Token);
                if(!work.IsCompleted){
                    var gone = p.ReadAsync(new byte[1], disconnect.Token).AsTask();
                    if(await Task.WhenAny(work, gone) == gone){operation.Cancel(); _ = await work; return;}
                    disconnect.Cancel();
                    try{await gone;}catch(OperationCanceledException){}
                }
                await Send(p, Encode(await work), cancel);continue;
            }
            if(TelemetryBroker.IsControl(req.Op)){
                var reply=run?.Telemetry is {} telemetry?await telemetry.Control(req,cancel):new Outcome(-32003,"");
                await Send(p,Encode(reply),cancel);continue;
            }
            if(req.Op.StartsWith("engine-",StringComparison.Ordinal)){
                int pid=GetNamedPipeClientProcessId(p.SafePipeHandle,out uint actual)&&actual<=int.MaxValue?(int)actual:0;
                var engine=Volatile.Read(ref Engine);
                if(engine==null){await Send(p,Encode(new Outcome(503,"")),cancel);continue;}
                using var disconnect=CancellationTokenSource.CreateLinkedTokenSource(cancel);
                using var operation=CancellationTokenSource.CreateLinkedTokenSource(cancel);
                var work=engine.Handle(req,pid,operation.Token);
                var gone=p.ReadAsync(new byte[1],disconnect.Token).AsTask();
                if(await Task.WhenAny(work,gone)==gone){operation.Cancel();_=await work;return;}
                disconnect.Cancel();
                try{await gone;}catch(OperationCanceledException){}
                await Send(p,Encode(await work),cancel);continue;
            }
            if(req.Op is "wayland-status" or "wayland-present" or "wayland-configure"){
                await Send(p,Encode(DisplayRequest(req)),cancel);continue;
            }
            if(req.Op=="wayland-drop"){
                using var dropDeadline=CancellationTokenSource.CreateLinkedTokenSource(cancel);
                dropDeadline.CancelAfter(TimeSpan.FromSeconds(req.Timeout is >=1 and <=120?req.Timeout:30));
                await Send(p,Encode(await WaylandDrop.Handle(host,Volatile.Read(ref Wayland),RunId,req,dropDeadline.Token)),cancel);continue;
            }
            if(req.Op is "audio-status" or "audio-present" or "audio-configure"){
                await Send(p,Encode(AudioRequest(req)),cancel);continue;
            }
            if(LivePorts.IsOperation(req.Op)){await Send(p,Encode(await Port(req,cancel)),cancel);continue;}
            if(LivePorts.IsIsolatedOperation(req.Op)){await Send(p,Encode(await IsolatedPort(req,cancel)),cancel);continue;}
            if(IsolatedShareRun.IsOperation(req.Op)){
                Outcome reply=new(403,"");
                if(host!=null){
                    await host.Gate.WaitAsync(cancel);
                    try{if(host.IsolatedShares is {} shares)reply=await shares.Handle(req,cancel);}
                    finally{host.Gate.Release();}
                }
                await Send(p,Encode(reply),cancel);continue;
            }
            if(req.Op=="observe"){var z=Observation?.Invoke();await Send(p,Encode(new Outcome(z==null?13:0,Convert.ToBase64String(z??[]))),cancel);continue;}if(req.Op=="egress-status"){var z=EgressStatus?.Invoke();await Send(p,Encode(new Outcome(z==null?13:0,Convert.ToBase64String(z??[]))),cancel);continue;}if(req.Op=="compute-status"){var z=ComputeStatus?.Invoke();await Send(p,Encode(new Outcome(z==null?13:0,Convert.ToBase64String(z??[]))),cancel);continue;}if(req.Op=="revoke"&&req.Path is "share" or "network" or "observe" or "hostcmd" or "shm" or "egress" or "compute" or "wayland" or "audio"){
                var fn=Revoke;int result=fn==null?11:0;
                try{fn?.Invoke(req.Path);}catch(Exception e)when(e is ArgumentException or InvalidDataException or IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException or JsonException or System.ComponentModel.Win32Exception){result=5;}
                await Send(p,Encode(new Outcome(result,"")),cancel);continue;
            }
            if(req.Op=="resize"&&!GuestWorkAllowed(req.Op,run?.Telemetry)){await Send(p,Encode(new Outcome(-32005,"")),cancel);continue;}
            if(req.Op=="resize"){var fields=req.Path.Split('x');bool valid=fields.Length==2&&int.TryParse(fields[0],out int c)&&int.TryParse(fields[1],out int r)&&c is >=1 and <=1024&&r is >=1 and <=1024&&Resize!=null;if(valid)Resize!(int.Parse(fields[0]),int.Parse(fields[1]));await Send(p,Encode(new Outcome(valid?0:22,"")),cancel);continue;}
            if(req.Op is "machine-host-poll" or "machine-host-reply"){
                Outcome response;
                try{response=host==null || run==null ? new Outcome(13,"") : await HostCallbacks.Dispatch(p,req,run.Identity.Base64,host.Machine,HostCmd,cancel);}
                catch(Exception e)when(e is IOException or TimeoutException or InvalidDataException or UnauthorizedAccessException or
                    FormatException or System.Security.Cryptography.CryptographicException or JsonException or System.ComponentModel.Win32Exception){response=new(13,"");}
                await Send(p,Encode(response),cancel);continue;
            }
            if(req.Op is "hostcmd-register" or "hostcmd-unregister" or "hostcmd-list" or "hostcmd-poll" or "hostcmd-reply"){
                if(HostCmd==null||!HostCmd.Enabled||host?.Grants.HostCommands!=null && req.Op is ("hostcmd-register" or "hostcmd-unregister")){await Send(p,Encode(new Outcome(13,"")),cancel);continue;}
                if(host!=null && req.Op is ("hostcmd-poll" or "hostcmd-reply") && LiveGrants.HasHandler(host.Machine)){
                    await Send(p,Encode(new Outcome(13,"")),cancel);continue;
                }
                byte[] replyBytes;int code=0;
                try{
                    if(req.Op=="hostcmd-register"){HostCmd.RegisterSpec(req.Path);replyBytes=Encode(new{registered=req.Path,allowed=HostCmd.ListAllowed()});}
                    else if(req.Op=="hostcmd-unregister"){bool rm=HostCmd.Unregister(req.Path);replyBytes=Encode(new{removed=rm,allowed=HostCmd.ListAllowed()});}
                    else if(req.Op=="hostcmd-list"){replyBytes=Encode(new{enabled=HostCmd.Enabled,allowed=HostCmd.ListAllowed(),allowedCalls=HostCmd.AllowedCalls,deniedCalls=HostCmd.DeniedCalls});}
                    else if(req.Op=="hostcmd-poll"){replyBytes=HostCmd.PollCallback(Math.Clamp(req.Timeout*1000,100,5000),cancel);}
                    else{using var jd=JsonDocument.Parse(Convert.FromBase64String(req.Base64??""));var root=jd.RootElement;uint cid=uint.Parse(req.Path);bool ok=HostCmd.CompleteCallback(cid,root.GetProperty("exit").GetInt32(),root.TryGetProperty("stdoutBase64",out var so)?so.GetString()??"":"",root.TryGetProperty("stderrBase64",out var se)?se.GetString()??"":"");code=ok?0:2;replyBytes=Encode(new{completed=ok});}
                }catch(Exception ex){code=22;replyBytes=Encode(new{error=ex.Message});}
                await Send(p,Encode(new Outcome(code,Convert.ToBase64String(replyBytes))),cancel);continue;
            }
            if(req.Op=="machine-shm"){
                // A service opened for a compute backend is not a user grant.
                // Check this run and the exact reference while holding the same
                // lease used by checkpoint capture and synchronous revoke.
                var reply = new Outcome(13, "");
                if(host != null && run != null && req.Path == run.Identity.Base64){
                    await host.Gate.WaitAsync(cancel);
                    try{
                        if (host.Grants.AllowShm && Shm?.Enabled == true &&
                            host.Grants.Permissions.Any(x => x.Kind == "sharedMemory" &&
                                LiveGrants.ListPermissions(host.Machine).Contains(x))) {
                            var rawShm=Shm.Handle(Convert.FromBase64String(req.Base64 ?? ""),fromGuest:false);
                            reply=new Outcome(0,Convert.ToBase64String(rawShm));
                        }
                    } finally {host.Gate.Release();}
                }
                await Send(p,Encode(reply),cancel);continue;
            }
            if(req.Op=="shm"){
                if(Shm==null||!Shm.Enabled){await Send(p,Encode(new Outcome(13,Convert.ToBase64String(Encode(new{ok=false,errno=13,error="shm not granted or revoked"})))),cancel);continue;}
                byte[] shResp=Shm.Handle(Convert.FromBase64String(req.Base64??""),fromGuest:false);
                await Send(p,Encode(new Outcome(0,Convert.ToBase64String(shResp))),cancel);continue;
            }
            if(req.Op is "live-checkpoint" or "live-status"){
                var live=Volatile.Read(ref Live);
                Outcome reply;
                try{
                    if(live==null)reply=new(95,"");
                    else if(req.Op=="live-status")reply=live.Status();
                    else{
                        using var operation=CancellationTokenSource.CreateLinkedTokenSource(cancel);
                        using var disconnect=CancellationTokenSource.CreateLinkedTokenSource(cancel);
                        async Task<Outcome> Capture(){using var taskGuard=run?.Telemetry?.Tasks?.Checkpoint();await VerifyShare(operation.Token);return await live.Checkpoint(req.Path,operation.Token);}
                        var work=Capture();
                        var gone=p.ReadAsync(new byte[1],disconnect.Token).AsTask();
                        if(await Task.WhenAny(work,gone)==gone){
                            operation.Cancel();
                            try{_=await work;}catch(OperationCanceledException){}
                            return;
                        }
                        disconnect.Cancel();
                        try{await gone;}catch(OperationCanceledException){}
                        reply=await work;
                    }
                }catch(Exception e)when(e is ArgumentException or InvalidOperationException or IOException or InvalidDataException or TimeoutException or UnauthorizedAccessException){
                    reply=new(5,Convert.ToBase64String(Encoding.UTF8.GetBytes(e.Message)));
                }
                await Send(p,Encode(reply),cancel);continue;
            }
            if((req.Op is not ("exec" or "run" or "get" or "put" or "shutdown" or "guest-http")&&!FileTransfer.Is(req.Op)&&!GuestTerminal.Is(req.Op)&&!GuestTcpStream.Is(req.Op))||string.IsNullOrEmpty(req.Path)||req.Path.Contains('\0')||Encoding.UTF8.GetByteCount(req.Path)>4096||req.Timeout is <1 or >120||(req.Op is "put" or "get"&&!req.Path.StartsWith('/'))||(req.Base64?.Length??0)>88000)throw new IOException("invalid control request");
            if(!GuestWorkAllowed(req.Op,run?.Telemetry)){await Send(p,Encode(new Outcome(-32005,"")),cancel);continue;}
            if(req.Op=="guest-http"&&(!int.TryParse(req.Path,out int hport)||hport is <1 or >65535||Convert.FromBase64String(req.Base64??"").Length>49152))throw new IOException("invalid guest-http request");
            if(req.Op=="run")GuestProgram.Validate(req.Path,Convert.FromBase64String(req.Base64??""));
            if(FileTransfer.Is(req.Op))FileTransfer.Validate(req,Convert.FromBase64String(req.Base64??""));
            if(GuestTerminal.Is(req.Op))GuestTerminal.Validate(req,Convert.FromBase64String(req.Base64??""));
            if(GuestTcpStream.Is(req.Op))GuestTcpStream.Validate(req,Convert.FromBase64String(req.Base64??""));
            if(req.Op=="put"&&Convert.FromBase64String(req.Base64??"").Length>65536)throw new IOException("file transfer limit");uint id=checked((uint)Interlocked.Increment(ref seq));var item=new Item(id,req,new(TaskCreationOptions.RunContinuationsAsynchronously),Environment.TickCount64+(req.Timeout+5)*1000L);
            if(req.Op is "file-data" or "file-seal" or "file-abort" or "pty-io" or "pty-size" or "pty-close" or "stream-io" or "stream-close"){byte wantKind=GuestTcpStream.Is(req.Op)?(byte)2:GuestTerminal.Is(req.Op)?(byte)1:(byte)0;if(!transfers.TryGetValue(req.Path,out var transfer)||transfer.Kind!=wantKind||transfer.Until<Environment.TickCount64){await Send(p,Encode(new Outcome(2,"")),cancel);continue;}item.Owner=transfer.Agent;}
            if(active.Count>=MaxActiveOperations||pending.Count>=MaxPendingOperations)throw new IOException($"control queue full (active={active.Count}/{MaxActiveOperations}, pending={pending.Count}/{MaxPendingOperations})");active[id]=item;pending.Enqueue(item);try{using var gone=CancellationTokenSource.CreateLinkedTokenSource(cancel);var disconnect=p.ReadAsync(new byte[1],gone.Token).AsTask();var work=item.Completion.Task.WaitAsync(TimeSpan.FromSeconds(req.Timeout+5),cancel);if(await Task.WhenAny(work,disconnect)==disconnect)return;gone.Cancel();try{await disconnect;}catch(OperationCanceledException){}Outcome result;try{result=await work;}catch(TimeoutException){result=new(124,"");}await Send(p,Encode(result),cancel);}finally{active.TryRemove(id,out _);}
        }}catch(Exception ex)when(ex is IOException or InvalidDataException or DecoderFallbackException or EncoderFallbackException or OperationCanceledException or JsonException or FormatException){} }
    internal byte[] Service(byte[] b){if(b.AsSpan().SequenceEqual("G3-CONTROL-PING"u8))return b;if((b.Length==1||b.Length==9||b.Length==10&&b[9]==1)&&b[0]==1){var run=Volatile.Read(ref activation);bool accounting=b.Length==10;if(accounting&&run?.Telemetry?.Tasks==null)return "DENY"u8.ToArray();if(accounting)run!.AccountingReady.TrySetResult();else run?.AgentReady.TrySetResult();string? agent=b.Length>=9?Convert.ToHexString(b.AsSpan(1,8)):null;
        for(int i=pending.Count;i>0&&pending.TryDequeue(out var item);i--){if(Environment.TickCount64>item.Deadline.Expires||!active.ContainsKey(item.Id))continue;
            if(!GuestWorkAllowed(item.Request.Op,run?.Telemetry)){
                if((item.ParkedMs != null || item.Accounted && item.Request.Op == "stream-close") &&
                    run?.Telemetry?.TaskParkedMs >= 0){pending.Enqueue(item);continue;}
                item.Completion.TrySetResult(new(-32005,""));continue;
            }
            if(item.Accounted!=accounting||item.Owner!=null&&item.Owner!=agent){pending.Enqueue(item);continue;}
            if(item.Request.Op is "file-read" or "file-write" or "pty-open" or "stream-open" or "process-open"){if(agent==null){item.Completion.TrySetResult(new(95,""));continue;}item.Owner=agent;}
            byte[] path=Encoding.UTF8.GetBytes(item.Request.Path),data=item.Request.Op is "put" or "run" or "guest-http"||FileTransfer.Is(item.Request.Op)||GuestTerminal.Is(item.Request.Op)||GuestTcpStream.Is(item.Request.Op)?Convert.FromBase64String(item.Request.Base64??""):[];byte[] r=new byte[12+path.Length+data.Length];r[0]=item.Request.Op switch{"exec"=>2,"run"=>8,"get"=>3,"put"=>4,"shutdown"=>7,"guest-http"=>18,_=>GuestTcpStream.Is(item.Request.Op)?GuestTcpStream.Opcode(item.Request.Op):GuestTerminal.Is(item.Request.Op)?GuestTerminal.Opcode(item.Request.Op):FileTransfer.Opcode(item.Request.Op)};BinaryPrimitives.WriteUInt32LittleEndian(r.AsSpan(1),item.Id);r[5]=(byte)item.Request.Timeout;BinaryPrimitives.WriteUInt16LittleEndian(r.AsSpan(6),(ushort)path.Length);BinaryPrimitives.WriteUInt32LittleEndian(r.AsSpan(8),(uint)data.Length);path.CopyTo(r,12);data.CopyTo(r,12+path.Length);return r;}return [0];}
        if(b.Length==5&&b[0]==6)return [(byte)(active.ContainsKey(BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(1)))?0:1)];
        if(b.Length>=9&&b.Length<=262144&&b[0]==5&&active.TryGetValue(BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(1)),out var op)&&(op.Request.Op=="pty-io"||b.Length<=65545)){
            int exit=BinaryPrimitives.ReadInt32LittleEndian(b.AsSpan(5));var now=Environment.TickCount64;
            if(op.Owner!=null){byte kind=op.Accounted?(byte)3:GuestTcpStream.Is(op.Request.Op)?(byte)2:GuestTerminal.Is(op.Request.Op)?(byte)1:(byte)0;long leaseMs=kind>=2?120000L:60000L;
                bool capProbe=op.Accounted&&op.Request.Op=="process-open"&&
                    (op.Request.Base64==TaskAccounting.CapabilityProbe||op.Request.Base64==TaskAccounting.CapabilityProbeV2);
                if(!capProbe&&op.Request.Op is ("file-read" or "file-write" or "pty-open" or "stream-open" or "process-open")&&exit==0){foreach(var t in transfers)if(t.Value.Until<now)transfers.TryRemove(t.Key,out _);
                    if(b.Length!=33||transfers.Count>=16||!transfers.TryAdd(Convert.ToHexString(b.AsSpan(9,16)).ToLowerInvariant(),(op.Owner,kind,now+leaseMs)))exit=16;}
                else if(op.Request.Op is "file-data" or "pty-io" or "pty-size" or "stream-io" && exit==0){if(transfers.TryGetValue(op.Request.Path,out var t))transfers.TryUpdate(op.Request.Path,(op.Owner,kind,now+leaseMs),t);}
                else if(op.Request.Op is "file-data" or "file-abort" or "file-seal" or "pty-close" or "stream-io" or "stream-close")transfers.TryRemove(op.Request.Path,out _);}
            op.Completion.TrySetResult(new(exit,Convert.ToBase64String(b.AsSpan(9))));return [0];}return "DENY"u8.ToArray();}
    public void Dispose(){stop.Cancel();try{server.Wait(3000);}finally{stop.Dispose();}}
}
