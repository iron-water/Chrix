// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.Json;
using Chrix.Devices;

// The test helper has NO sockets. Only its private stdin/stdout and per-test event files.
static class Program
{
    const int CutMs=500, RetireMs=4000;
    static ReadOnlySpan<byte> Marker => "CHRIX-LOCAL-PAUSE"u8;
    // Console writes may silently swallow a closed redirected stdout on Windows. The fixture
    // needs the actual broken-pipe result to witness voluntary exit (no extra control channel).
    [DllImport("kernel32",ExactSpelling=true)]static extern nint GetStdHandle(int id);
    [DllImport("kernel32",ExactSpelling=true,SetLastError=true)]static extern bool WriteFile(nint file,byte[] data,int size,out int written,nint overlapped);
    static void Need(bool value,string why) { if(!value)throw new Exception(why); }
    static int Helper(string dir,bool echo) {
        using var input=Console.OpenStandardInput();using var output=Console.OpenStandardOutput();byte[] h=new byte[4];
        File.WriteAllText(Path.Combine(dir,"ready"),Environment.ProcessId.ToString());
        while(input.Read(h,0,1)!=0){input.ReadExactly(h.AsSpan(1));int n=BinaryPrimitives.ReadInt32BigEndian(h);
            Need(n is >=14 and <=1518,"fixture frame length");byte[] b=new byte[n];input.ReadExactly(b);
            if(echo){output.Write(h);output.Write(b);output.Flush();}
            if(b.AsSpan().IndexOf(Marker)>=0){File.WriteAllText(Path.Combine(dir,"paused"),"before next read");
                bool duplex=File.Exists(Path.Combine(dir,"duplex"));var guard=Stopwatch.StartNew();
                // Cooperative mode reads NO further TX but keeps its RX direction alive. When
                // the parent cancels its reader the helper observes pipe close and exits by itself.
                byte[] heartbeat=new byte[4+60];BinaryPrimitives.WriteUInt32BigEndian(heartbeat,60);
                new byte[]{2,0,0,0,3,1, 2,0,0,0,3,2, 0x88,0xb5}.CopyTo(heartbeat,4);
                while(!File.Exists(Path.Combine(dir,"release"))){if(guard.Elapsed.TotalMinutes>=2)return 3;
                    if(duplex&&!WriteFile(GetStdHandle(-11),heartbeat,heartbeat.Length,out _,0)){
                        Need(Marshal.GetLastPInvokeError() is 109 or 232 or 233,"unexpected stdout error");File.WriteAllText(Path.Combine(dir,"pipe-closed"),"voluntary exit");return 0;}
                    Thread.Sleep(duplex?25:5);}}
            if(b[^1]==0xf9)File.WriteAllText(Path.Combine(dir,"forbidden"),"post-cutoff frame reached helper");
        }
        File.WriteAllText(Path.Combine(dir,"eof"),"clean exit");return 0;
    }
    static byte[] Pack(params byte[][] frames){var o=new List<byte>();foreach(var f in frames){o.Add((byte)f.Length);o.Add((byte)(f.Length>>8));o.AddRange(f);}return o.ToArray();}
    static byte[] Frame(byte tag,bool marker=false){byte[] b=new byte[1518];new byte[]{2,0,0,0,3,1}.CopyTo(b,6);b[^1]=tag;if(marker)Marker.CopyTo(b.AsSpan(16));return b;}
    static async Task Until(Func<bool> ok,int ms,string why){var clock=Stopwatch.StartNew();while(!ok()){if(clock.ElapsedMilliseconds>=ms)throw new TimeoutException(why);await Task.Delay(2);}}
    static async Task<bool> Within(Task t,int ms){try{await t.WaitAsync(TimeSpan.FromMilliseconds(ms));return true;}catch(TimeoutException){return false;}}
    sealed class Instance : IDisposable {
        internal readonly string Dir;internal readonly NetworkBackend Net;internal readonly ResourceSession Rpc;
        internal Instance(string parent,string name){Dir=Directory.CreateDirectory(Path.Combine(parent,name)).FullName;
            Net=new NetworkBackend(Environment.ProcessPath!,["--helper",Dir]);Rpc=new(null,null,null,Guid.NewGuid(),b=>b,Net);}
        internal bool Has(string name)=>File.Exists(Path.Combine(Dir,name));
        internal bool Enabled=>Rpc.Dispatch(1,0,0,[])[17]==1;
        internal byte[] Tx(byte[] b)=>Rpc.Dispatch(8,0,0,b);
        internal byte[] Rx()=>Rpc.Dispatch(9,0,0,[]);
        internal async Task Echo(byte tag){var b=Frame(tag);await Until(()=>Tx(b).Length==0,500,"echo admission");byte[] actual=[];
            await Until(()=>(actual=Rx()).Length!=0,500,"echo response");Need(actual.SequenceEqual(b),"wrong generation/frame");}
        internal void Release()=>File.WriteAllText(Path.Combine(Dir,"release"),"resume");
        public void Dispose(){Release();Net.Dispose();}
    }
    static async Task Case(string root,string name,bool releaseAfterCut,bool disposeOnly,bool duplex=false) {
        using var slow=new Instance(root,name);using var peer=new Instance(root,name+"-peer");
        await Until(()=>slow.Has("ready")&&peer.Has("ready"),5000,"helper did not start");
        if(name=="cooperative"){
            static void Denies(Action action){try{action();}catch(UnauthorizedAccessException){return;}throw new Exception("invalid network request admitted");}
            var wrong=Frame(1);wrong[6]^=1;Denies(()=>slow.Tx(wrong));Denies(()=>slow.Tx(new byte[1519]));Denies(()=>slow.Tx(new byte[13]));
            Denies(()=>slow.Rpc.Dispatch(8,1,0,Frame(1)));Denies(()=>slow.Rpc.Dispatch(9,0,0,[1]));
            // Op 16 batch: any malformed entry rejects the whole batch before admission.
            var good=Pack(Frame(1));Denies(()=>slow.Rpc.Dispatch(16,0,0,Pack(Frame(1),wrong)));Denies(()=>slow.Rpc.Dispatch(16,0,0,[]));
            Denies(()=>slow.Rpc.Dispatch(16,0,0,good[..^1]));Denies(()=>slow.Rpc.Dispatch(16,0,0,[..good,0]));Denies(()=>slow.Rpc.Dispatch(16,1,0,good));
            Denies(()=>slow.Rpc.Dispatch(16,0,0,Pack(Enumerable.Range(0,65).Select(_=>new byte[]{0,0,0,0,0,0,2,0,0,0,3,1,8,0}).ToArray())));
            var offline=new ResourceSession(null,null,null,Guid.NewGuid(),b=>b);Denies(()=>offline.Dispatch(8,0,0,Frame(1)));}
        await peer.Echo(1);
        int pid=int.Parse(File.ReadAllText(Path.Combine(slow.Dir,"ready")));using var child=Process.GetProcessById(pid);
        _=child.SafeHandle; // pin this live process identity (including its eventual exit status)
        if(duplex)File.WriteAllText(Path.Combine(slow.Dir,"duplex"),"keep RX active");
        Need(slow.Tx(Frame(0,true)).Length==0,"marker rejected");await Until(()=>slow.Has("paused"),2000,"pause barrier");
        // Fill only this private pipe with ordinary bounded frames. A sustained retry proves
        // the single TX slot is held, not merely that the helper happens to be sleeping.
        int accepted=0;bool busy=false;
        var sender=Task.Run(()=>{var wait=Stopwatch.StartNew();byte[] b=Frame(2);while(accepted<128){var result=slow.Tx(b);
            if(result.Length==0){accepted++;wait.Restart();}else{Need(result.SequenceEqual(new byte[]{1}),"bad retry");if(wait.ElapsedMilliseconds>=100){busy=true;return;}Thread.Sleep(2);}}});
        await Task.WhenAny(sender,Task.Delay(350));
        var clock=Stopwatch.StartNew();var retire=Task.Run(()=>{if(disposeOnly)slow.Net.Dispose();else slow.Rpc.Revoke("network");return clock.Elapsed.TotalMilliseconds;});
        var cutoff=Task.Run(async()=>{await Until(()=>!slow.Enabled,RetireMs+1500,"no cutoff");return clock.Elapsed.TotalMilliseconds;});
        bool cut=false,finished=false;double peerMs=-1;long denied=0;Task<bool>? secondClose=null;
        try {
            cut=await Within(cutoff,CutMs);
            if(cut){long before=slow.Rpc.Denied;Need(slow.Tx(Frame(0xf9)).Length==0&&slow.Rx().Length==0,"late payload after cutoff");denied=slow.Rpc.Denied-before;
                secondClose=Task.Run(()=>{slow.Net.Dispose();return child.HasExited;});
                var other=Stopwatch.StartNew();await peer.Echo(3);peerMs=other.Elapsed.TotalMilliseconds;
                if(releaseAfterCut)slow.Release();}
            finished=await Within(retire,Math.Max(1,RetireMs-(int)clock.ElapsedMilliseconds));
        } finally {slow.Release();}
        await Task.WhenAll(sender,retire,cutoff).WaitAsync(TimeSpan.FromSeconds(6));
        bool joined=secondClose!=null&&await secondClose.WaitAsync(TimeSpan.FromSeconds(1));
        var post=Stopwatch.StartNew();long count=slow.Rpc.Denied;Need(slow.Tx(Frame(0xf9)).Length==0&&slow.Rx().Length==0,"payload after ACK");long postDenied=slow.Rpc.Denied-count;
        var result=new{test=name,accepted,busy,cutWithinLimit=cut,cutMs=cutoff.Result,denied,peerMs,joined,postDenied,postAckMs=post.Elapsed.TotalMilliseconds,retiredWithinLimit=finished,
            retireMs=retire.Result,helperExited=child.HasExited,helperExit=child.ExitCode,eof=slow.Has("eof"),peerClosed=slow.Has("pipe-closed"),lateDelivery=slow.Has("forbidden")};
        var json=JsonSerializer.Serialize(result);File.WriteAllText(Path.Combine(root,name+".json"),json);Console.WriteLine(json);
        Need(busy&&cut&&cutoff.Result<=CutMs&&finished&&retire.Result<=RetireMs&&denied==2&&peerMs<=500&&joined&&postDenied==2&&result.postAckMs<=500&&child.HasExited&&!slow.Has("forbidden"),"slow-helper deadline/isolation gate");
        Need(!releaseAfterCut||slow.Has("eof"),"cooperative helper did not exit by EOF");
        Need(!duplex||(slow.Has("pipe-closed")&&child.ExitCode==0),"cooperative RX cancellation did not reach helper");
        await peer.Echo(4);slow.Rpc.Revoke("network");Need(!slow.Enabled,"repeated revoke reopened grant");
        Need(slow.Rpc.Dispatch(16,0,0,Pack(Frame(0xfa),Frame(0xfb))) is [2,0]&&!slow.Has("forbidden"),"revoked TX batch was not consumed as link-down");
    }
    static async Task RetryDescriptor(){
        byte[] frame=Frame(42),ram=new byte[4096];var mem=new Dma(ram);int offers=0;
        var nic=new EthernetDevice(data=>{Need(data.SequenceEqual(frame),"descriptor changed");return ++offers==1?[1]:[];},()=>[]);
        void W(uint off,uint val)=>nic.Register(mem,off,4,true,val);
        W(112,1);W(112,3);W(36,1);W(32,1);W(112,11);W(48,1);W(56,4);W(128,128);W(144,256);W(160,384);W(68,1);W(112,15);
        mem.W32(128,1024);mem.W32(136,(uint)(12+frame.Length));frame.CopyTo(ram,1036);mem.W16(258,1);
        var rl=new List<(ulong p,ulong size)>();nic.AppendActiveRings(rl);var rings=rl.ToArray();nic.Pump(mem,rings);Need(mem.U16(386)==0&&nic.Sent==0,"busy TX was consumed");
        await Until(()=>{nic.Pump(mem,rings);return mem.U16(386)==1;},500,"TX was not retried");nic.Pump(mem,rings);
        Need(offers==2&&nic.Completions==1&&nic.Sent==1,"duplicate TX");Console.WriteLine("PASS descriptor retained on busy, completed once on admission");
    }
    // Op 16 TX batch: an admitted prefix completes once and in order; the unadmitted tail is rewound to
    // the avail ring (never completed or dropped) and is resubmitted unchanged after the backoff.
    static async Task RetryBatchTail(){
        byte[] f0=Frame(40),f1=Frame(41),ram=new byte[8192];var mem=new Dma(ram);var seen=new List<int>();int calls=0;
        var nic=new EthernetDevice(_=>throw new Exception("per-frame path used"),()=>[],null,packed=>{calls++;int n=0;
            for(int p=0;p<packed.Length;n++){int len=BinaryPrimitives.ReadUInt16LittleEndian(packed.AsSpan(p));seen.Add(packed[p+2+len-1]);p+=2+len;}
            ushort admit=(ushort)(calls==1?1:n);var r=new byte[2];BinaryPrimitives.WriteUInt16LittleEndian(r,admit);return r;});
        void W(uint off,uint val)=>nic.Register(mem,off,4,true,val);
        W(112,1);W(112,3);W(36,1);W(32,1);W(112,11);W(48,1);W(56,4);W(128,128);W(144,256);W(160,384);W(68,1);W(112,15);
        mem.W32(128,1024);mem.W32(136,(uint)(12+f0.Length));f0.CopyTo(ram,1036);
        mem.W32(144,4096);mem.W32(152,(uint)(12+f1.Length));f1.CopyTo(ram,4108);
        mem.W16(260,0);mem.W16(262,1);mem.W16(258,2);
        var rl=new List<(ulong p,ulong size)>();nic.AppendActiveRings(rl);var rings=rl.ToArray();
        nic.Pump(mem,rings);Need(mem.U16(386)==1&&nic.Sent==1&&mem.U32(388)==0,"batch prefix not completed exactly once");
        await Until(()=>{nic.Pump(mem,rings);return mem.U16(386)==2;},500,"batch tail was not retried");nic.Pump(mem,rings);
        Need(calls==2&&nic.Sent==2&&nic.Completions==2&&mem.U32(396)==1&&seen.SequenceEqual(new[]{40,41,41}),"batch tail duplicated, dropped or reordered");
        Console.WriteLine("PASS TX batch admits an in-order prefix, rewinds the tail, completes each frame once");
    }
    static async Task<int> Main(string[] args){try{
        if(args is ["--helper",var dir])return Helper(dir,true);
        if(args.Length==0)return Helper(Environment.GetEnvironmentVariable("CHRIX_TEST_HELPER_DIR")??throw new Exception("fixture directory required"),false);
        if(args is not ["--test",var root])return 2;
        Need(!Directory.Exists(root),"need new output directory");Directory.CreateDirectory(root);
        await RetryDescriptor();await RetryBatchTail();await Case(root,"cooperative",true,false);await Case(root,"duplex",false,false,true);
        await Case(root,"stalled",false,false);await Case(root,"dispose",false,true);return 0;
    }catch(Exception e){Console.Error.WriteLine(e.Message);return 1;}}
}
