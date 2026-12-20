// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
namespace Chrix.Product;
internal sealed record Operation(string Op,string Path,string? Base64=null,int Timeout=30);
internal sealed record Outcome(int Exit,string Base64);
internal sealed class Control:IDisposable
{
    internal const int MaxActiveOperations = 8;
    internal const int MaxPendingOperations = 16;
    sealed record Item(uint Id,Operation Request,TaskCompletionSource<Outcome> Completion,long Expires){internal string? Owner;}
    readonly ConcurrentQueue<Item> pending=[];readonly ConcurrentDictionary<uint,Item> active=[];readonly ConcurrentDictionary<string,(string Agent,byte Kind,long Until)> transfers=[];int seq;readonly CancellationTokenSource stop=new();readonly string pipe;readonly Task server;
    internal Action<string>? Revoke;internal Action<int,int>? Resize;internal Func<byte[]?>? Observation;internal Func<byte[]?>? EgressStatus;internal Func<byte[]?>? ComputeStatus;
    internal HostCommandBroker? HostCmd;internal ShmStore? Shm;
    internal LiveSession? Live;
    internal Control(string name){pipe=name;server=Task.Run(Listen);}
    static async Task<byte[]?> ReceiveOrEof(Stream s,CancellationToken c){byte[] h=new byte[4];int got=0;while(got<4){int k=await s.ReadAsync(h.AsMemory(got,4-got),c);if(k==0){if(got==0)return null;throw new EndOfStreamException("truncated local frame");}got+=k;}int n=BinaryPrimitives.ReadInt32LittleEndian(h);if(n is <1 or >262144)throw new IOException("bad local frame");byte[] b=new byte[n];await s.ReadExactlyAsync(b,c);return b;}
    static async Task<byte[]> Receive(Stream s,CancellationToken c)=>await ReceiveOrEof(s,c)??throw new EndOfStreamException("empty broker reply");
    static async Task Send(Stream s,byte[] data,CancellationToken c){if(data.Length>262144)throw new IOException("frame size");byte[] h=new byte[4];BinaryPrimitives.WriteInt32LittleEndian(h,data.Length);await s.WriteAsync(h,c);await s.WriteAsync(data,c);await s.FlushAsync(c);}
    internal static async Task<Outcome> Request(string name,Operation req,CancellationToken c){using var p=new NamedPipeClientStream(".",name,PipeDirection.InOut,PipeOptions.Asynchronous|PipeOptions.CurrentUserOnly);await p.ConnectAsync(3000,c);await Send(p,JsonSerializer.SerializeToUtf8Bytes(req),c);return JsonSerializer.Deserialize<Outcome>(await Receive(p,c))??throw new IOException("empty broker reply");}
    internal sealed class PersistentClient:IDisposable
    {
        readonly string pipeName;readonly SemaphoreSlim gate=new(1,1);NamedPipeClientStream? conn;bool disposed;
        internal PersistentClient(string name){pipeName=name;}
        void Drop(){try{conn?.Dispose();}catch{}conn=null;}
        async Task<NamedPipeClientStream> EnsureAsync(CancellationToken c){if(conn!=null&&conn.IsConnected)return conn;Drop();var p=new NamedPipeClientStream(".",pipeName,PipeDirection.InOut,PipeOptions.Asynchronous|PipeOptions.CurrentUserOnly);try{await p.ConnectAsync(3000,c);conn=p;return p;}catch{p.Dispose();throw;}}
        internal async Task<Outcome> RequestAsync(Operation req,CancellationToken c){ObjectDisposedException.ThrowIf(disposed,this);byte[] payload=JsonSerializer.SerializeToUtf8Bytes(req);await gate.WaitAsync(c);try{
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
    async Task Listen(){var cancel=stop.Token;var connections=new List<Task>();try{while(!cancel.IsCancellationRequested){connections.RemoveAll(t=>t.IsCompleted);if(connections.Count>=16){await Task.WhenAny(connections);continue;}var p=new NamedPipeServerStream(pipe,PipeDirection.InOut,16,PipeTransmissionMode.Byte,PipeOptions.Asynchronous|PipeOptions.CurrentUserOnly);try{await p.WaitForConnectionAsync(cancel);}catch{p.Dispose();throw;}connections.Add(Handle(p,cancel));}}catch(OperationCanceledException)when(cancel.IsCancellationRequested){}finally{await Task.WhenAll(connections);}}
    async Task Handle(NamedPipeServerStream p,CancellationToken cancel){using(p)try{bool served=false;
        while(!cancel.IsCancellationRequested){
            using var read=CancellationTokenSource.CreateLinkedTokenSource(cancel);read.CancelAfter(served?180000:5000);
            var raw=await ReceiveOrEof(p,read.Token);if(raw==null)return;
            var req=JsonSerializer.Deserialize<Operation>(raw)??throw new IOException("request");served=true;
            if(req.Op=="observe"){var z=Observation?.Invoke();await Send(p,JsonSerializer.SerializeToUtf8Bytes(new Outcome(z==null?13:0,Convert.ToBase64String(z??[]))),cancel);continue;}if(req.Op=="egress-status"){var z=EgressStatus?.Invoke();await Send(p,JsonSerializer.SerializeToUtf8Bytes(new Outcome(z==null?13:0,Convert.ToBase64String(z??[]))),cancel);continue;}if(req.Op=="compute-status"){var z=ComputeStatus?.Invoke();await Send(p,JsonSerializer.SerializeToUtf8Bytes(new Outcome(z==null?13:0,Convert.ToBase64String(z??[]))),cancel);continue;}if(req.Op=="revoke"&&req.Path is "share" or "network" or "observe" or "hostcmd" or "shm" or "egress" or "compute"){var fn=Revoke;if(fn!=null)fn(req.Path);await Send(p,JsonSerializer.SerializeToUtf8Bytes(new Outcome(fn==null?11:0,"")),cancel);continue;}
            if(req.Op=="resize"){var fields=req.Path.Split('x');bool valid=fields.Length==2&&int.TryParse(fields[0],out int c)&&int.TryParse(fields[1],out int r)&&c is >=1 and <=1024&&r is >=1 and <=1024&&Resize!=null;if(valid)Resize!(int.Parse(fields[0]),int.Parse(fields[1]));await Send(p,JsonSerializer.SerializeToUtf8Bytes(new Outcome(valid?0:22,"")),cancel);continue;}
            if(req.Op is "hostcmd-register" or "hostcmd-unregister" or "hostcmd-list" or "hostcmd-poll" or "hostcmd-reply"){
                if(HostCmd==null||!HostCmd.Enabled){await Send(p,JsonSerializer.SerializeToUtf8Bytes(new Outcome(13,"")),cancel);continue;}
                byte[] replyBytes;int code=0;
                try{
                    if(req.Op=="hostcmd-register"){HostCmd.RegisterSpec(req.Path);replyBytes=JsonSerializer.SerializeToUtf8Bytes(new{registered=req.Path,allowed=HostCmd.ListAllowed()});}
                    else if(req.Op=="hostcmd-unregister"){bool rm=HostCmd.Unregister(req.Path);replyBytes=JsonSerializer.SerializeToUtf8Bytes(new{removed=rm,allowed=HostCmd.ListAllowed()});}
                    else if(req.Op=="hostcmd-list"){replyBytes=JsonSerializer.SerializeToUtf8Bytes(new{enabled=HostCmd.Enabled,allowed=HostCmd.ListAllowed(),allowedCalls=HostCmd.AllowedCalls,deniedCalls=HostCmd.DeniedCalls});}
                    else if(req.Op=="hostcmd-poll"){replyBytes=HostCmd.PollCallback(Math.Clamp(req.Timeout*1000,100,5000),cancel);}
                    else{using var jd=JsonDocument.Parse(Convert.FromBase64String(req.Base64??""));var root=jd.RootElement;uint cid=uint.Parse(req.Path);bool ok=HostCmd.CompleteCallback(cid,root.GetProperty("exit").GetInt32(),root.TryGetProperty("stdoutBase64",out var so)?so.GetString()??"":"",root.TryGetProperty("stderrBase64",out var se)?se.GetString()??"":"");code=ok?0:2;replyBytes=JsonSerializer.SerializeToUtf8Bytes(new{completed=ok});}
                }catch(Exception ex){code=22;replyBytes=JsonSerializer.SerializeToUtf8Bytes(new{error=ex.Message});}
                await Send(p,JsonSerializer.SerializeToUtf8Bytes(new Outcome(code,Convert.ToBase64String(replyBytes))),cancel);continue;
            }
            if(req.Op=="shm"){
                if(Shm==null||!Shm.Enabled){await Send(p,JsonSerializer.SerializeToUtf8Bytes(new Outcome(13,Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(new{ok=false,errno=13,error="shm not granted or revoked"})))),cancel);continue;}
                byte[] shResp=Shm.Handle(Convert.FromBase64String(req.Base64??""),fromGuest:false);
                await Send(p,JsonSerializer.SerializeToUtf8Bytes(new Outcome(0,Convert.ToBase64String(shResp))),cancel);continue;
            }
            if(req.Op is "live-checkpoint" or "live-status"){
                var live=Volatile.Read(ref Live);
                Outcome reply;
                try{
                    reply=live==null?new(95,""):req.Op=="live-status"?live.Status():await live.Checkpoint(req.Path,cancel);
                }catch(Exception e)when(e is ArgumentException or InvalidOperationException or IOException or InvalidDataException or TimeoutException or UnauthorizedAccessException){
                    reply=new(5,Convert.ToBase64String(Encoding.UTF8.GetBytes(e.Message)));
                }
                await Send(p,JsonSerializer.SerializeToUtf8Bytes(reply),cancel);continue;
            }
            if((req.Op is not ("exec" or "run" or "get" or "put" or "shutdown" or "guest-http")&&!FileTransfer.Is(req.Op)&&!GuestTerminal.Is(req.Op)&&!GuestTcpStream.Is(req.Op))||string.IsNullOrEmpty(req.Path)||req.Path.Contains('\0')||Encoding.UTF8.GetByteCount(req.Path)>4096||req.Timeout is <1 or >120||(req.Op is "put" or "get"&&!req.Path.StartsWith('/'))||(req.Base64?.Length??0)>88000)throw new IOException("invalid control request");
            if(req.Op=="guest-http"&&(!int.TryParse(req.Path,out int hport)||hport is <1 or >65535||Convert.FromBase64String(req.Base64??"").Length>49152))throw new IOException("invalid guest-http request");
            if(req.Op=="run")GuestProgram.Validate(req.Path,Convert.FromBase64String(req.Base64??""));
            if(FileTransfer.Is(req.Op))FileTransfer.Validate(req,Convert.FromBase64String(req.Base64??""));
            if(GuestTerminal.Is(req.Op))GuestTerminal.Validate(req,Convert.FromBase64String(req.Base64??""));
            if(GuestTcpStream.Is(req.Op))GuestTcpStream.Validate(req,Convert.FromBase64String(req.Base64??""));
            if(req.Op=="put"&&Convert.FromBase64String(req.Base64??"").Length>65536)throw new IOException("file transfer limit");uint id=checked((uint)Interlocked.Increment(ref seq));var item=new Item(id,req,new(TaskCreationOptions.RunContinuationsAsynchronously),Environment.TickCount64+(req.Timeout+5)*1000L);
            if(req.Op is "file-data" or "file-seal" or "file-abort" or "pty-io" or "pty-size" or "pty-close" or "stream-io" or "stream-close"){byte wantKind=GuestTcpStream.Is(req.Op)?(byte)2:GuestTerminal.Is(req.Op)?(byte)1:(byte)0;if(!transfers.TryGetValue(req.Path,out var transfer)||transfer.Kind!=wantKind||transfer.Until<Environment.TickCount64){await Send(p,JsonSerializer.SerializeToUtf8Bytes(new Outcome(2,"")),cancel);continue;}item.Owner=transfer.Agent;}
            if(active.Count>=MaxActiveOperations||pending.Count>=MaxPendingOperations)throw new IOException($"control queue full (active={active.Count}/{MaxActiveOperations}, pending={pending.Count}/{MaxPendingOperations})");active[id]=item;pending.Enqueue(item);try{using var gone=CancellationTokenSource.CreateLinkedTokenSource(cancel);var disconnect=p.ReadAsync(new byte[1],gone.Token).AsTask();var work=item.Completion.Task.WaitAsync(TimeSpan.FromSeconds(req.Timeout+5),cancel);if(await Task.WhenAny(work,disconnect)==disconnect)return;gone.Cancel();try{await disconnect;}catch(OperationCanceledException){}Outcome result;try{result=await work;}catch(TimeoutException){result=new(124,"");}await Send(p,JsonSerializer.SerializeToUtf8Bytes(result),cancel);}finally{active.TryRemove(id,out _);}
        }}catch(Exception ex)when(ex is IOException or InvalidDataException or DecoderFallbackException or EncoderFallbackException or OperationCanceledException or JsonException or FormatException){} }
    internal byte[] Service(byte[] b){if(b.AsSpan().SequenceEqual("G3-CONTROL-PING"u8))return b;if((b.Length==1||b.Length==9)&&b[0]==1){string? agent=b.Length==9?Convert.ToHexString(b.AsSpan(1)):null;
        for(int i=pending.Count;i>0&&pending.TryDequeue(out var item);i--){if(Environment.TickCount64>item.Expires||!active.ContainsKey(item.Id))continue;
            if(item.Owner!=null&&item.Owner!=agent){pending.Enqueue(item);continue;}
            if(item.Request.Op is "file-read" or "file-write" or "pty-open" or "stream-open"){if(agent==null){item.Completion.TrySetResult(new(95,""));continue;}item.Owner=agent;}
            byte[] path=Encoding.UTF8.GetBytes(item.Request.Path),data=item.Request.Op is "put" or "run" or "guest-http"||FileTransfer.Is(item.Request.Op)||GuestTerminal.Is(item.Request.Op)||GuestTcpStream.Is(item.Request.Op)?Convert.FromBase64String(item.Request.Base64??""):[];byte[] r=new byte[12+path.Length+data.Length];r[0]=item.Request.Op switch{"exec"=>2,"run"=>8,"get"=>3,"put"=>4,"shutdown"=>7,"guest-http"=>18,_=>GuestTcpStream.Is(item.Request.Op)?GuestTcpStream.Opcode(item.Request.Op):GuestTerminal.Is(item.Request.Op)?GuestTerminal.Opcode(item.Request.Op):FileTransfer.Opcode(item.Request.Op)};BinaryPrimitives.WriteUInt32LittleEndian(r.AsSpan(1),item.Id);r[5]=(byte)item.Request.Timeout;BinaryPrimitives.WriteUInt16LittleEndian(r.AsSpan(6),(ushort)path.Length);BinaryPrimitives.WriteUInt32LittleEndian(r.AsSpan(8),(uint)data.Length);path.CopyTo(r,12);data.CopyTo(r,12+path.Length);return r;}return [0];}
        if(b.Length==5&&b[0]==6)return [(byte)(active.ContainsKey(BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(1)))?0:1)];
        if(b.Length>=9&&b.Length<=262144&&b[0]==5&&active.TryGetValue(BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(1)),out var op)&&(op.Request.Op=="pty-io"||b.Length<=65545)){
            int exit=BinaryPrimitives.ReadInt32LittleEndian(b.AsSpan(5));var now=Environment.TickCount64;
            if(op.Owner!=null){byte kind=GuestTcpStream.Is(op.Request.Op)?(byte)2:GuestTerminal.Is(op.Request.Op)?(byte)1:(byte)0;long leaseMs=kind==2?120000L:60000L;if(op.Request.Op is "file-read" or "file-write" or "pty-open" or "stream-open" && exit==0){foreach(var t in transfers)if(t.Value.Until<now)transfers.TryRemove(t.Key,out _);
                    if(b.Length!=33||transfers.Count>=16||!transfers.TryAdd(Convert.ToHexString(b.AsSpan(9,16)).ToLowerInvariant(),(op.Owner,kind,now+leaseMs)))exit=16;}
                else if(op.Request.Op is "file-data" or "pty-io" or "pty-size" or "stream-io" && exit==0){if(transfers.TryGetValue(op.Request.Path,out var t))transfers.TryUpdate(op.Request.Path,(op.Owner,kind,now+leaseMs),t);}
                else if(op.Request.Op is "file-data" or "file-abort" or "file-seal" or "pty-close" or "stream-io" or "stream-close")transfers.TryRemove(op.Request.Path,out _);}
            op.Completion.TrySetResult(new(exit,Convert.ToBase64String(b.AsSpan(9))));return [0];}return "DENY"u8.ToArray();}
    public void Dispose(){stop.Cancel();try{server.Wait(3000);}finally{stop.Dispose();}}
}
