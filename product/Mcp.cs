// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text;
using System.Text.Json;
using System.Collections.Concurrent;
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
    static object KernelTool()=>new{name="guest_kernel",description="Inspect or manage A/B dual-slot kernel state (status, commit, rollback) for this environment.",inputSchema=new{type="object",properties=new{environment=new{type="string"},action=new{type="string",@enum=new[]{"status","commit","rollback"}},reason=new{type="string"}},required=new[]{"environment","action"},additionalProperties=false}};
    static object[] Tools()=>[Tool("environments_list","List local Chrix environments."),Tool("guest_exec","Run a command in this running local Linux environment (trusted-user interface, bounded output).","environment","command"),ProgramTool(),GuestExecSession.McpTool(),GuestTerminal.Tool(),FetchTool(),ShmTool(),KernelTool(),Tool("guest_read","Read one regular guest file, up to 64 KiB, as base64.","environment","path"),Tool("guest_create_file","Create a new guest file (no overwrite), up to 64 KiB of base64.","environment","path","base64"),Tool("checkpoint","Cold disk checkpoint of a stopped environment.","environment","label"),Tool("host_capabilities","Inspect host capability tier (userspace-baseline vs 1A prep vs 1B admin-accelerated), ReFS volumes, ProjFS, large pages, CPU topology, multicore CPU/RAM recommendations, and flow-control boundaries.")];
    static string Arg(JsonElement args,string key)=>args.GetProperty(key).GetString()??throw new InvalidDataException("missing "+key);
    static Outcome CallBroker(Grant scope,Operation op,CancellationToken cancel){_=Workspace.Get(scope.Name,scope.Id);return scope.Client.Request(op,cancel);}
    static object Call(JsonElement p,Grant? scope,CancellationToken cancel,int inFlightCalls){var name=Arg(p,"name");p.TryGetProperty("arguments",out var a);object val;bool bad=false;cancel.ThrowIfCancellationRequested();
        if(name=="environments_list")val=scope==null?Workspace.List():new[]{Workspace.Get(scope.Name,scope.Id).Name};
        else if(name=="host_capabilities")val=HostCapabilities.Probe();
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
                    uint defRam=inst.DefaultRam is >=Admission.MinGuestRamMiB and <=Admission.MaxGuestRamMiB?inst.DefaultRam:(inst.Lightweight?64u:512u);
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
                val=act switch{"status"=>KernelManager.Status(n),"commit"=>SlotManager.Commit(n),"rollback"=>SlotManager.Rollback(n,a.TryGetProperty("reason",out var r)?r.GetString()??"mcp rollback":"mcp rollback"),_=>throw new ArgumentException("unknown kernel action")};
            }else if(name=="checkpoint")val=Workspace.Checkpoint(n,Arg(a,"label"),scope.Id);
            else{Operation op=name switch{"guest_exec"=>new("exec",Arg(a,"command"),Timeout:120),"guest_read"=>new("get",Arg(a,"path")),"guest_create_file"=>new("put",Arg(a,"path"),Arg(a,"base64")),_=>throw new ArgumentException("unknown tool")};var rr=CallBroker(scope,op,cancel);bad=rr.Exit!=0;val=name=="guest_exec"?new{exit=rr.Exit,output=Encoding.UTF8.GetString(Convert.FromBase64String(rr.Base64))}:rr;}}
        return new{content=new[]{new{type="text",text=JsonSerializer.Serialize(val)}},isError=bad};}
    static readonly object outputLock=new();static void Write(object v){lock(outputLock)Console.WriteLine(JsonSerializer.Serialize(v));}
    internal static int Run(string? name){
        Grant? scope=null;
        if(name!=null){var inst=Workspace.Get(name);var pc=new Control.PersistentClient(Workspace.Pipe(inst));scope=new(inst.Name,inst.Id,pc,new GuestExecSession(inst.Name,inst.Id,pc));}
        using var stream=Console.OpenStandardInput();var b=new List<byte>(4096);var active=new Dictionary<string,CancellationTokenSource>();var tasks=new List<Task>();
        try{for(;;){int c=stream.ReadByte();if(c<0){Task.WaitAll(tasks.ToArray());return b.Count==0?0:2;}if(c!=10){if(c!=13)b.Add((byte)c);if(b.Count>128*1024)return 2;continue;}if(b.Count==0)continue;
            JsonElement? id=null;try{using var j=JsonDocument.Parse(b.ToArray());var root=j.RootElement;if(root.GetProperty("jsonrpc").GetString()!="2.0")throw new JsonException("JSON-RPC 2.0 required");string method=Arg(root,"method");root.TryGetProperty("params",out var p);if(!root.TryGetProperty("id",out var i)){if(method=="notifications/cancelled"&&p.TryGetProperty("requestId",out var requested)){lock(active)if(active.TryGetValue(requested.GetRawText(),out var old))old.Cancel();}continue;}if(i.ValueKind is not (JsonValueKind.Number or JsonValueKind.String))throw new JsonException("invalid id");id=i.Clone();
                if(method=="tools/call"){var key=i.GetRawText();var target=p.Clone();var ident=i.Clone();var source=new CancellationTokenSource();int inFlight;lock(active){if(active.ContainsKey(key)){source.Dispose();throw new ArgumentException("duplicate request id");}if(active.Count>=MaxConcurrentCalls){source.Dispose();throw new FlowControlException($"MCP concurrency limit reached ({active.Count}/{MaxConcurrentCalls} in-flight); retry after an active call completes");}active.Add(key,source);inFlight=active.Count;}tasks.RemoveAll(t=>t.IsCompleted);tasks.Add(Task.Run(()=>{try{var result=Call(target,scope,source.Token,inFlight);Write(new{jsonrpc="2.0",id=ident,result});}catch(Exception ex){Write(new{jsonrpc="2.0",id=ident,error=new{code=ex is OperationCanceledException?-32800:-32602,message=ex.GetBaseException().Message}});}finally{lock(active){active.Remove(key);source.Dispose();}}}));continue;}
                object result=method switch{"initialize"=>new{protocolVersion="2025-06-18",capabilities=new{tools=new{}},serverInfo=new{name="chrix",version="0.1-dev"}},"ping"=>new{},"tools/list"=>new{tools=scope==null?Tools()[..1]:Tools()},_=>throw new NotSupportedException("unknown method")};Write(new{jsonrpc="2.0",id,result});}
            catch(Exception ex){Write(new{jsonrpc="2.0",id,error=new{code=ex is FlowControlException?-32029:ex is NotSupportedException?-32601:ex is JsonException?-32700:-32602,message=ex.GetBaseException().Message}});}finally{b.Clear();}}}
        finally{scope?.ExecSession.Dispose();scope?.Client.Dispose();}}
}
