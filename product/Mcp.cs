// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text;
using System.Text.Json;
namespace Chrix.Product;
internal static class Mcp
{
    internal const int MaxConcurrentCalls = Control.MaxActiveOperations;
    sealed class FlowControlException(string message) : Exception(message);
    sealed record Grant(string Name,string Id,Control.PersistentClient Client,GuestExecSession ExecSession); // A session retains an identity and one persistent Broker NamedPipe, not cached launch grants.
    static object Tool(string name,string description,params string[] args){return new{name,description,inputSchema=new{type="object",properties=args.ToDictionary(k=>k,_=>(object)new{type="string"}),required=args,additionalProperties=false}};}
    static object ProgramTool()=>new{name="guest_run",description="Run an absolute Linux program with literal arguments and optional binary stdin, no shell. An optional amd64/i386 ABI selects the in-guest Linux-user kit, not the native G5 engine.",inputSchema=new{type="object",properties=new{environment=new{type="string"},path=new{type="string"},args=new{type="array",items=new{type="string"},maxItems=64},cwd=new{type="string"},abi=new{type="string",@enum=new[]{"native","amd64","i386"}},stdinBase64=new{type="string",maxLength=65536},timeout=new{type="integer",minimum=1,maximum=120}},required=new[]{"environment","path","args"},additionalProperties=false}};
    static object FetchTool()=>new{name="guest_fetch",description="Send a bounded HTTP/1.1 request over vsock to the guest's own 127.0.0.1:<port> without host port mapping or redirects.",inputSchema=new{type="object",properties=new{environment=new{type="string"},port=new{type="integer",minimum=1,maximum=65535},path=new{type="string"},method=new{type="string",@enum=new[]{"GET","HEAD","POST","PUT","DELETE"}},bodyBase64=new{type="string",maxLength=44000},timeout=new{type="integer",minimum=1,maximum=30}},required=new[]{"environment","port","path"},additionalProperties=false}};
    static object ShmTool()=>new{name="guest_shm",description="Operate on Broker-mediated controlled shared memory regions (list/create/stat/read/write/close) for this environment.",inputSchema=new{type="object",properties=new{environment=new{type="string"},op=new{type="string",@enum=new[]{"list","create","stat","read","write","close"}},name=new{type="string"},size=new{type="integer",minimum=1,maximum=4194304},offset=new{type="integer",minimum=0},length=new{type="integer",minimum=0,maximum=65536},writable=new{type="boolean"},dataBase64=new{type="string",maxLength=90000}},required=new[]{"environment","op"},additionalProperties=false}};
    static object KernelTool()=>new{name="guest_kernel",description="Inspect A/B kernel slots, verify a PE artifact under /workspace without loading it, inspect diagnostics, or commit/roll back an already staged slot. This endpoint does not build or load caller-supplied native modules.",inputSchema=new{type="object",properties=new{environment=new{type="string"},action=new{type="string",@enum=new[]{"status","verify","commit","rollback","diagnostics"}},reason=new{type="string"},kernelPath=new{type="string"},configPath=new{type="string"},bundleId=new{type="string"}},required=new[]{"environment","action"},additionalProperties=false}};
    static object AuditTool()=>new{name="guest_audit",description="Offline zero-network read-only AppContainer audit sandbox for local trusted/artificial ELF or disk image samples (pending O1 sign-off before external untrusted inputs). Captures structured syscall sequence, faults/signals/illegal exit points, and Job-bounded isolation proof.",inputSchema=new{type="object",properties=new{environment=new{type="string"},action=new{type="string",@enum=new[]{"elf","image"}},path=new{type="string"},args=new{type="array",items=new{type="string"},maxItems=32},fsType=new{type="string",@enum=new[]{"auto","ext4","squashfs","erofs"}},timeout=new{type="integer",minimum=5,maximum=60},guestTimeout=new{type="integer",minimum=0,maximum=55},ram=new{type="integer",minimum=128,maximum=1024},mode=new{type="string",@enum=new[]{"jit","interp"}}},required=new[]{"environment","action","path"},additionalProperties=false}};
    static object BranchTool()=>new{name="guest_branch",description="Agent CoW trial branching and cold-disk snapshot time-travel rollback (checkpoint, checkpoints, rollback, create, fanout, list, promote, discard, prune) plus hot machine snapshots captured from a running guest (hotcheckpoint, hotfork, hotrestore, hotsnapshots) for this environment. Live actions require amd64 and a kernel with KW_PARK. They save RAM and device state and restart on fresh host Fibers.",inputSchema=new{type="object",properties=new{environment=new{type="string"},action=new{type="string",@enum=new[]{"checkpoint","checkpoints","rollback","create","fanout","list","promote","discard","prune","hotcheckpoint","hotfork","hotrestore","hotsnapshots"}},label=new{type="string"},keepBackup=new{type="boolean"},branch=new{type="string"},target=new{type="string"},count=new{type="integer",minimum=1,maximum=16},names=new{type="array",items=new{type="string"},maxItems=16},prefix=new{type="string"},fromSnapshot=new{type="string"},fromTemplate=new{type="string"},group=new{type="string"},profile=new{type="string",@enum=new[]{"restricted","trusted","lightweight"}},lightweight=new{type="boolean"},ram=new{type="integer",minimum=48,maximum=16384},cpus=new{type="integer",minimum=1,maximum=64},verifyHash=new{type="boolean"},backupLabel=new{type="string"},discardSiblings=new{type="boolean"},keepBranch=new{type="boolean"},forceStop=new{type="boolean"}},required=new[]{"environment","action"},additionalProperties=false}};
    static object[] Tools()=>[Tool("environments_list","List local Chrix environments."),Tool("guest_exec","Run a command in this running local Linux environment (trusted-user interface, bounded output).","environment","command"),ProgramTool(),GuestExecSession.McpTool(),GuestTerminal.Tool(),FetchTool(),ShmTool(),KernelTool(),AuditTool(),BranchTool(),Tool("guest_read","Read one regular guest file, up to 64 KiB, as base64.","environment","path"),Tool("guest_create_file","Create a new guest file (no overwrite), up to 64 KiB of base64.","environment","path","base64"),Tool("checkpoint","Cold disk checkpoint of a stopped environment.","environment","label"),Tool("host_capabilities","Inspect host capability tier (userspace-baseline vs 1A prep vs 1B admin-accelerated), ReFS volumes, ProjFS, large pages, CPU topology, multicore CPU/RAM recommendations, and flow-control boundaries.")];
    static string? HostPath(string? path)=>path==null?null:Compatibility.WorkspacePath(path);
    static string Arg(JsonElement args,string key)=>args.GetProperty(key).GetString()??throw new InvalidDataException("missing "+key);
    static string? OptStr(JsonElement args,string key)=>args.TryGetProperty(key,out var v)&&v.ValueKind!=JsonValueKind.Null?v.GetString():null;
    static bool? OptBool(JsonElement args,string key)=>args.TryGetProperty(key,out var v)&&v.ValueKind!=JsonValueKind.Null?v.GetBoolean():null;
    static uint OptUint(JsonElement args,string key)=>args.TryGetProperty(key,out var v)&&v.ValueKind!=JsonValueKind.Null?checked((uint)v.GetInt32()):0u;
    static Outcome CallBroker(Grant scope,Operation op,CancellationToken cancel){_=Workspace.Get(scope.Name,scope.Id);return scope.Client.Request(op,cancel);}
    static object Call(JsonElement p,Grant? scope,CancellationToken cancel,int inFlightCalls){var name=Arg(p,"name");p.TryGetProperty("arguments",out var a);object val;bool bad=false;cancel.ThrowIfCancellationRequested();
        if(name=="environments_list")val=scope==null?Workspace.List():new[]{Workspace.Get(scope.Name,scope.Id).Name};
        else if(name=="host_capabilities"){
            if(scope==null)throw new UnauthorizedAccessException("not granted to this MCP session");
            _=Workspace.Get(scope.Name,scope.Id);val=HostCapabilities.Probe();}
        else{
            string n=Workspace.Name(Arg(a,"environment"));if(scope==null||n!=scope.Name)throw new UnauthorizedAccessException("not granted to this MCP session");
            if(name=="guest_session"){
                string act=Arg(a,"action");
                if(act=="open"){
                    bool psh=!a.TryGetProperty("persistentShell",out var ps)||ps.GetBoolean();
                    if(psh)scope.ExecSession.OpenPersistentShell(cancel);
                    val=new{opened=true,persistentShell=scope.ExecSession.HasPersistentShell};
                }else if(act=="status"){
                    var inst=Workspace.Get(scope.Name,scope.Id);
                    var mc=HostCapabilities.ComputeMulticoreGuidance();
                    uint defCpus=inst.DefaultCpus is >=1 and <=HostCapabilities.MaxKernelGuestCpus?inst.DefaultCpus:1u;
                    uint defRam=inst.DefaultRam>=Admission.MinGuestRamMiB&&inst.DefaultRam<=Admission.MaxGuestRamMiBFor(inst.Architecture)?inst.DefaultRam:(inst.Lightweight?64u:512u);
                    val=new{persistentShell=scope.ExecSession.HasPersistentShell,defaultCpus=defCpus,defaultRamMiB=defRam,recommendedCpus=inst.Lightweight?mc.RecommendedLightweightCpus:mc.RecommendedDefaultCpus,recommendedRamMiB=inst.Lightweight?mc.RecommendedLightweightRamMiB:mc.RecommendedDefaultRamMiB,safeMaxCpus=mc.SafeMaxGuestCpus,flowControl=new{maxConcurrentCalls=MaxConcurrentCalls,inFlightCalls,maxQueuedControlOps=Control.MaxPendingOperations,maxPtySlotsPerGuest=GuestTerminal.MaxPtySlots}};
                }else if(act=="close"){
                    scope.ExecSession.ClosePersistentShell();
                    val=new{closed=true};
                }else if(act=="exec"){
                    string cmd=Arg(a,"command");
                    int to=a.TryGetProperty("timeout",out var tv)?tv.GetInt32():60;
                    bool? psh=a.TryGetProperty("persistentShell",out var ps)?ps.GetBoolean():null;
                    string? cwd=a.TryGetProperty("cwd",out var cv)?cv.GetString():null;
                    var (code,output,ms)=scope.ExecSession.Exec(cmd,to,psh,cwd,cancel);
                    bad=code!=0;val=new{exit=code,output,elapsedMs=ms,persistentShell=scope.ExecSession.HasPersistentShell};
                }else if(act=="run"){
                    var vector=a.GetProperty("args");if(vector.ValueKind!=JsonValueKind.Array||vector.GetArrayLength()>64)throw new ArgumentException("invalid argument vector");
                    string[] args=vector.EnumerateArray().Select(e=>e.GetString()??throw new ArgumentException("null argument")).ToArray();
                    string cwd=a.TryGetProperty("cwd",out _)?Arg(a,"cwd"):"/";
                    string abi=a.TryGetProperty("abi",out _)?Arg(a,"abi"):"native";
                    byte[] stdin=a.TryGetProperty("stdinBase64",out _)?Convert.FromBase64String(Arg(a,"stdinBase64")):[];
                    int to=a.TryGetProperty("timeout",out var tv)?tv.GetInt32():120;
                    var (code,so,se,ms)=scope.ExecSession.Run(Arg(a,"path"),args,cwd,stdin,to,abi,cancel);
                    bad=code!=0;val=new{exit=code,stdoutBase64=Convert.ToBase64String(so),stderrBase64=Convert.ToBase64String(se),elapsedMs=ms};
                }else throw new ArgumentException("unknown guest_session action");
            }else if(name=="guest_terminal")val=GuestTerminal.Dispatch(n,scope.Id,a,cancel,scope.Client);
            else if(name=="guest_run"){
                var vector=a.GetProperty("args");if(vector.ValueKind!=JsonValueKind.Array||vector.GetArrayLength()>64)throw new ArgumentException("invalid argument vector");
                string[] args=vector.EnumerateArray().Select(e=>e.GetString()??throw new ArgumentException("null argument")).ToArray();
                var op=GuestProgram.ForAbi(a.TryGetProperty("abi",out _)?Arg(a,"abi"):"native",Arg(a,"path"),args,a.TryGetProperty("cwd",out _)?Arg(a,"cwd"):"/",a.TryGetProperty("stdinBase64",out _)?Convert.FromBase64String(Arg(a,"stdinBase64")):[],a.TryGetProperty("timeout",out var t)?t.GetInt32():120);
                var rr=CallBroker(scope,op,cancel);var streams=GuestProgram.Split(rr);bad=rr.Exit!=0;val=new{exit=rr.Exit,stdoutBase64=Convert.ToBase64String(streams.Out),stderrBase64=Convert.ToBase64String(streams.Err)};
            }else if(name=="guest_fetch"){
                int port=a.GetProperty("port").GetInt32();string path=Arg(a,"path");string method=a.TryGetProperty("method",out _)?Arg(a,"method"):"GET";
                byte[] body=a.TryGetProperty("bodyBase64",out _)?Convert.FromBase64String(Arg(a,"bodyBase64")):[];
                int timeout=a.TryGetProperty("timeout",out var tf)?tf.GetInt32():15;
                var op=GuestHttp.BuildOperation(port,path,method,null,body,timeout);
                var rr=CallBroker(scope,op,cancel);
                if(rr.Exit!=0){bad=true;val=new{exit=rr.Exit,error="guest loopback HTTP failed"};}
                else val=GuestHttp.ParseResponse(Convert.FromBase64String(rr.Base64),method);
            }else if(name=="guest_shm"){
                var reqObj=new ShmStore.ShmRequest(
                    Arg(a,"op"),
                    a.TryGetProperty("name",out var sn)?sn.GetString():null,
                    a.TryGetProperty("size",out var ss)?ss.GetInt32():0,
                    a.TryGetProperty("offset",out var so)?so.GetInt32():0,
                    a.TryGetProperty("length",out var sl)?sl.GetInt32():0,
                    !a.TryGetProperty("writable",out var sw)||sw.GetBoolean(),
                    a.TryGetProperty("dataBase64",out var sd)?sd.GetString():null);
                var rr=CallBroker(scope,new("shm","",Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(reqObj))),cancel);
                bad=rr.Exit!=0;val=JsonSerializer.Deserialize<JsonElement>(Convert.FromBase64String(rr.Base64));
            }else if(name=="guest_kernel"){
                string act=Arg(a,"action");
                if(act=="status")val=KernelManager.Status(n,scope.Id);
                else if(act=="verify"){var inst=Workspace.Get(n,scope.Id);val=KernelManager.InspectPeKernel(HostPath(Arg(a,"kernelPath"))!,inst.Architecture,HostPath(OptStr(a,"configPath")));}
                else if(act=="commit"){_=Workspace.Get(n,scope.Id);val=SlotManager.Commit(n);}
                else if(act=="rollback"){_=Workspace.Get(n,scope.Id);val=SlotManager.Rollback(n,OptStr(a,"reason")??"mcp rollback");}
                else if(act=="diagnostics"){string? bid=OptStr(a,"bundleId");val=bid==null?KernelManager.ListDiagnostics(n,scope.Id):KernelManager.ReadDiagnostic(n,bid,scope.Id);}
                else throw new ArgumentException("unsupported kernel action");
            }else if(name=="guest_audit"){
                _=Workspace.Get(n,scope.Id);
                string act=Arg(a,"action");
                int ato=a.TryGetProperty("timeout",out var atv)&&atv.ValueKind!=JsonValueKind.Null?Math.Clamp(atv.GetInt32(),5,60):25;
                int? agto=a.TryGetProperty("guestTimeout",out var agv)&&agv.ValueKind!=JsonValueKind.Null?Math.Clamp(agv.GetInt32(),0,55):null;
                uint aram=a.TryGetProperty("ram",out var arv)&&arv.ValueKind!=JsonValueKind.Null?checked((uint)arv.GetInt32()):256u;
                string amode=OptStr(a,"mode")??"jit";
                if(a.TryGetProperty("kernelPath",out _))throw new UnauthorizedAccessException("MCP cannot load a caller-supplied native kernel");
                if(act=="elf"){
                    string[]? targs=a.TryGetProperty("args",out var tav)&&tav.ValueKind==JsonValueKind.Array?tav.EnumerateArray().Select(e=>e.GetString()??throw new ArgumentException("null arg")).ToArray():null;
                    var (ec,rep)=AuditSandbox.AuditElf(HostPath(Arg(a,"path"))!,targs,ato,agto,aram,amode,null);
                    bad=ec!=0;val=rep;
                }else if(act=="image"){
                    var (ec,rep)=AuditSandbox.AuditImage(HostPath(Arg(a,"path"))!,OptStr(a,"fsType")??"auto",ato,aram,amode,null);
                    bad=ec!=0;val=rep;
                }else throw new ArgumentException("unknown guest_audit action");
            }else if(name=="guest_branch"){
                string act=Arg(a,"action");
                val=act switch{
                    "checkpoint"=>Workspace.Checkpoint(n,Arg(a,"label"),scope.Id),
                    "checkpoints"=>Branching.Checkpoints(n,scope.Id),
                    "rollback"=>Branching.Rollback(n,Arg(a,"label"),OptBool(a,"keepBackup")??false,scope.Id),
                    "create"=>Branching.Create(n,Arg(a,"branch"),OptStr(a,"fromSnapshot"),OptStr(a,"fromTemplate"),OptStr(a,"group"),OptStr(a,"profile")??"restricted",offline:true,OptBool(a,"lightweight"),OptUint(a,"ram"),OptUint(a,"cpus"),cacheDir:null,verifyHash:OptBool(a,"verifyHash")??false,expectedParentId:scope.Id),
                    "fanout"=>Branching.Fanout(n,a.TryGetProperty("count",out var cv)&&cv.ValueKind!=JsonValueKind.Null?cv.GetInt32():0,a.TryGetProperty("names",out var nv)&&nv.ValueKind==JsonValueKind.Array?nv.EnumerateArray().Select(e=>e.GetString()??throw new ArgumentException("null branch name")).ToArray():null,OptStr(a,"prefix"),OptStr(a,"fromSnapshot"),OptStr(a,"fromTemplate"),OptStr(a,"group"),OptStr(a,"profile")??"restricted",offline:true,OptBool(a,"lightweight"),OptUint(a,"ram"),OptUint(a,"cpus"),cacheDir:null,verifyHash:OptBool(a,"verifyHash")??false,expectedParentId:scope.Id),
                    "list"=>Branching.List(n,OptStr(a,"group"),scope.Id),
                    "promote"=>Branching.Promote(Arg(a,"branch"),targetEnv:n,backupLabel:OptStr(a,"backupLabel"),discardSiblings:OptBool(a,"discardSiblings")??false,keepBranch:OptBool(a,"keepBranch")??false,expectedTargetId:scope.Id),
                    "discard"=>Branching.Discard(Arg(a,"branch"),forceStop:OptBool(a,"forceStop")??false,expectedParent:n,expectedParentId:scope.Id),
                    "prune"=>Branching.Prune(n,OptStr(a,"group"),forceStop:OptBool(a,"forceStop")??false,expectedParentId:scope.Id),
                    "hotcheckpoint"=>Branching.HotCheckpoint(n,Arg(a,"label"),scope.Id),
                    "hotfork"=>Branching.HotFork(n,Arg(a,"branch"),OptStr(a,"label"),scope.Id),
                    "hotrestore"=>Branching.HotRestore(n,Arg(a,"label"),Arg(a,"target"),scope.Id),
                    "hotsnapshots"=>Branching.HotSnapshots(n,scope.Id),
                    _=>throw new ArgumentException("unknown guest_branch action")
                };
            }else if(name=="checkpoint")val=Workspace.Checkpoint(n,Arg(a,"label"),scope.Id);
            else{Operation op=name switch{"guest_exec"=>new("exec",Arg(a,"command"),Timeout:120),"guest_read"=>new("get",Arg(a,"path")),"guest_create_file"=>new("put",Arg(a,"path"),Arg(a,"base64")),_=>throw new ArgumentException("unknown tool")};var rr=CallBroker(scope,op,cancel);bad=rr.Exit!=0;val=name=="guest_exec"?new{exit=rr.Exit,output=Encoding.UTF8.GetString(Convert.FromBase64String(rr.Base64))}:rr;}}
        return new{content=new[]{new{type="text",text=JsonSerializer.Serialize(val)}},isError=bad};}
    internal static int Run(string? name)
    {
        _ = Client.TryRun(name == null ? ["mcp"] : ["mcp", name], out int exit);
        return exit;
    }

    // This side runs in chrixd. MCP control messages are NDJSON *inside* the
    // upload/download pipes; they never share the Machine API's framing or stdio.
    internal static async Task<int> RunAsync(Instance? instance, Stream input, Stream output, CancellationToken cancellation)
    {
        using var client = instance == null ? null : new Control.PersistentClient(Workspace.Pipe(instance));
        using var session = instance == null ? null : new GuestExecSession(instance.Name, instance.Id, client);
        var scope = instance == null ? null : new Grant(instance.Name, instance.Id, client!, session!);
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        using var outputLock = new SemaphoreSlim(1);
        var active = new Dictionary<string, CancellationTokenSource>();
        var tasks = new List<Task>();
        var line = new List<byte>(4096);
        byte[] readBuffer = new byte[8192];

        async Task Write(object value)
        {
            byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(value);
            using var delivery = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
            delivery.CancelAfter(TimeSpan.FromSeconds(30));
            await outputLock.WaitAsync(delivery.Token).ConfigureAwait(false);
            try
            {
                await output.WriteAsync(bytes, delivery.Token).ConfigureAwait(false);
                await output.WriteAsync("\n"u8.ToArray(), delivery.Token).ConfigureAwait(false);
            }
            finally { outputLock.Release(); }
        }
        async Task Dispatch(byte[] bytes)
        {
            JsonElement? id = null;
            object response;
            try
            {
                using var json = JsonDocument.Parse(bytes);
                var root = json.RootElement;
                if (root.GetProperty("jsonrpc").GetString() != "2.0") throw new JsonException("JSON-RPC 2.0 required");
                string method = Arg(root, "method");
                root.TryGetProperty("params", out var p);
                if (!root.TryGetProperty("id", out var i))
                {
                    if (method == "notifications/cancelled" && p.ValueKind == JsonValueKind.Object && p.TryGetProperty("requestId", out var requested))
                    {
                        Task? cancel = null;
                        lock (active) if (active.TryGetValue(requested.GetRawText(), out var old)) cancel = old.CancelAsync();
                        if (cancel != null) await cancel.ConfigureAwait(false);
                    }
                    return;
                }
                if (i.ValueKind is not (JsonValueKind.Number or JsonValueKind.String)) throw new JsonException("invalid id");
                id = i.Clone();
                if (method == "tools/call")
                {
                    var key = i.GetRawText();
                    var target = p.Clone();
                    var ident = id.Value;
                    CancellationTokenSource source;
                    int inFlight;
                    lock (active)
                    {
                        if (active.ContainsKey(key)) throw new ArgumentException("duplicate request id");
                        if (active.Count >= MaxConcurrentCalls) throw new FlowControlException($"MCP concurrency limit reached ({active.Count}/{MaxConcurrentCalls} in-flight); retry after an active call completes");
                        source = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
                        active.Add(key, source);
                        inFlight = active.Count;
                    }
                    tasks.RemoveAll(task => task.IsCompletedSuccessfully);
                    tasks.Add(Task.Run(async () =>
                    {
                        try
                        {
                            object reply;
                            try { reply = new { jsonrpc = "2.0", id = ident, result = Call(target, scope, source.Token, inFlight) }; }
                            catch (Exception ex) { reply = new { jsonrpc = "2.0", id = ident, error = new { code = ex is OperationCanceledException ? -32800 : -32602, message = ex.GetBaseException().Message } }; }
                            await Write(reply).ConfigureAwait(false);
                        }
                        catch { await lifetime.CancelAsync().ConfigureAwait(false); throw; }
                        finally { lock (active) { active.Remove(key); source.Dispose(); } }
                    }));
                    return;
                }
                object result = method switch
                {
                    "initialize" => new { protocolVersion = "2025-06-18", capabilities = new { tools = new { } }, serverInfo = new { name = "chrix", version = "0.1-dev" } },
                    "ping" => new { },
                    "tools/list" => new { tools = scope == null ? Tools()[..1] : Tools() },
                    _ => throw new NotSupportedException("unknown method"),
                };
                response = new { jsonrpc = "2.0", id, result };
            }
            catch (Exception ex)
            {
                response = new { jsonrpc = "2.0", id, error = new { code = ex is FlowControlException ? -32029 : ex is NotSupportedException ? -32601 : ex is JsonException ? -32700 : -32602, message = ex.GetBaseException().Message } };
            }
            await Write(response).ConfigureAwait(false);
        }

        try
        {
            for (;;)
            {
                int read = await input.ReadAsync(readBuffer, lifetime.Token).ConfigureAwait(false);
                if (read == 0)
                {
                    await Task.WhenAll(tasks).ConfigureAwait(false);
                    return line.Count == 0 ? 0 : 2;
                }
                for (int i = 0; i < read; i++)
                {
                    byte c = readBuffer[i];
                    if (c == '\r') continue;
                    if (c != '\n')
                    {
                        line.Add(c);
                        if (line.Count > 128 * 1024) return 2;
                        continue;
                    }
                    if (line.Count == 0) continue;
                    await Dispatch(line.ToArray()).ConfigureAwait(false);
                    line.Clear();
                }
            }
        }
        finally
        {
            await lifetime.CancelAsync().ConfigureAwait(false);
            try { await Task.WhenAll(tasks).ConfigureAwait(false); }
            catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException) { }
        }
    }
}
