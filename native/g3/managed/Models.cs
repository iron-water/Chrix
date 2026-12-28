// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers;
using System.Buffers.Binary;
namespace Chrix.Devices;

internal sealed class ConsoleDevice:Virtio
{
    readonly Stream output;readonly Queue<byte[]>? inputQ;byte[]? chunk;int cursor;
    internal ulong Tx,Rx;internal ushort Cols=80,Rows=24;internal long Resizes;
    internal ConsoleDevice(Stream source,Stream destination,bool interactive=false,bool skipInput=false):base(3,2,1){output=destination;if(!skipInput){inputQ=new Queue<byte[]>(8);if(interactive&& !Console.IsInputRedirected)_=Task.Run(Keys);else _=Fill(source);}}
    void PushInput(byte[] data){var q=inputQ!;lock(q){while(q.Count>=8)Monitor.Wait(q);q.Enqueue(data);}}
    Task Keys(){try{for(;;){var k=Console.ReadKey(true);string s=k.Key switch{ConsoleKey.Enter=>"\r",ConsoleKey.Backspace=>"\x7f",ConsoleKey.UpArrow=>"\x1b[A",ConsoleKey.DownArrow=>"\x1b[B",ConsoleKey.RightArrow=>"\x1b[C",ConsoleKey.LeftArrow=>"\x1b[D",_=>k.KeyChar.ToString()};PushInput(System.Text.Encoding.UTF8.GetBytes(s));}}catch(InvalidOperationException){}return Task.CompletedTask;}
    async Task Fill(Stream src){try{for(;;){byte[] b=new byte[4096];int n=await src.ReadAsync(b);if(n==0)break;PushInput(n==b.Length?b:b[..n]);}}catch(IOException){}}
    long nextSize;
    internal Func<uint>? GetSize{get;set;}
    internal Func<long>? SizeClockMilliseconds{get;set;}
    internal Action<byte[]>? OnWrite{get;set;}
    internal void PollSize(){if(GetSize==null)return;long now=SizeClockMilliseconds?.Invoke()??Environment.TickCount64;if(now<nextSize)return;nextSize=now+250;uint both=GetSize();Resize((ushort)both,(ushort)(both>>16));}
    // Fork rebind: the child worker owns its own console pipes and size source (GetSize), so the
    // host handles stay. Only drop a host input chunk the parent had partially delivered and
    // force the next poll to re-read the child's terminal size.
    internal void RebindAfterFork(){
        lock(Gate){chunk=null;cursor=0;nextSize=0;}
    }
    uint generation;internal void Resize(ushort cols,ushort rows){if(cols is <1 or >1024||rows is <1 or >1024||cols==Cols&&rows==Rows)return;Cols=cols;Rows=rows;Resizes++;generation++;Irq|=2;}
    internal override uint Generation=>generation;
    protected override uint Config(uint off,int size){uint val=Cols|((uint)Rows<<16);return off<4?(val>>(int)(off*8))&(size==1?255u:size==2?65535u:uint.MaxValue):0;}
    protected override int? Handle(int index,Chain chain){
        if(index==1){if(chain.Count(true)!=0)throw new InvalidDataException("console TX direction");var b=chain.Read();OnWrite?.Invoke(b);output.Write(b);output.Flush();Tx+=(uint)b.Length;return 0;}
        if(chain.Count(false)!=0||chain.Count(true)==0)throw new InvalidDataException("console RX direction");
        if(chunk==null){if(inputQ==null)return null;lock(inputQ){if(!inputQ.TryDequeue(out chunk))return null;Monitor.Pulse(inputQ);}}
        int n=Math.Min(chain.Count(true),chunk!.Length-cursor);chain.Write(chunk.AsSpan(cursor,n).ToArray());cursor+=n;if(cursor==chunk.Length){cursor=0;chunk=null;}Rx+=(uint)n;return n;
    }
}
internal interface IBlock:IDisposable
{
    long Length{get;}bool ReadOnly{get;}void Read(long at,Span<byte> b);void Write(long at,ReadOnlySpan<byte> b);void Flush();
}
// Optional fast path: a block store that can keep several sector requests in flight at once.
// The device claims a batch of descriptor chains, starts every transfer, then completes them.
internal interface IPipelinedBlock:IBlock
{
    void ReadArray(long at,byte[] dst,int count);
    ResourceClient.Pending BeginRead(long at,byte[] dst);
    ResourceClient.Pending BeginWrite(long at,byte[] src,int offset,int count);
    ResourceClient.Pending BeginFlush();
    // One round trip for a whole queue batch: the pipe is latency bound, so coalescing sector
    // requests is what actually raises throughput once several requests are outstanding.
    byte[] Batch(ReadOnlySpan<byte> payload);
    int BatchInto(ReadOnlySpan<byte> payload,byte[] dst,int maxLen);
}
internal sealed class FileBlock(FileStream f,bool ro,bool durable=true):IBlock
{
    readonly long len=f.Length;
    long writeSeq;
    public long Length=>len;public bool ReadOnly=>ro;
    internal Microsoft.Win32.SafeHandles.SafeFileHandle FileHandle=>f.SafeFileHandle;
    internal long WriteSeq=>Volatile.Read(ref writeSeq);
    internal void NoteWrite()=>Interlocked.Increment(ref writeSeq);
    public void Read(long at,Span<byte> b){int done=0;while(done<b.Length){int n=RandomAccess.Read(f.SafeFileHandle,b[done..],at+done);if(n==0)throw new EndOfStreamException();done+=n;}}
    public void Write(long at,ReadOnlySpan<byte> b){if(ro)throw new UnauthorizedAccessException();NoteWrite();RandomAccess.Write(f.SafeFileHandle,b,at);}
    public void Flush(){if(!ro&&durable)f.Flush(true);}public void Dispose()=>f.Dispose();
}
internal sealed class BlockDevice(IBlock store):Virtio(2,1,(1u<<1)|(1u<<2)|(1u<<6)|(1u<<9)|(store.ReadOnly?1u<<5:0))
{
    internal long Reads,Writes,Flushes,Batches,MaxBatched,Pipelined,PumpTicks,WaitTicks;internal IBlock Store=>store;
    // Count a logical write only once, after its individual backend acknowledgement.
    internal Action<int>? WriteCompleted;
    byte[] readBuf=new byte[65536+1];
    internal bool Settled(Dma ram)=>Configured && Q[0].Ready && ram.U16(Q[0].Avail+2)==Q[0].Next;
    const int MaxBatch=64,MaxBatchBytes=1536*1024,MaxBatchPayload=2*1024*1024;
    // Measured 2026-12-13 over the single duplex pipe: sequential I/O stays flat, 8-way parallel
    // read/write medians improve ~9-12% (inside this host's run-to-run noise band), so the batch
    // path stays on for RemoteBlock; a single outstanding request keeps the original round trip.
    internal static readonly bool BlkPipeline=true;
    readonly Req[] pool=MakePool();
    readonly byte[] hdrBuf=new byte[16];
    static Req[] MakePool(){var a=new Req[MaxBatch];for(int i=0;i<MaxBatch;i++)a[i]=new Req();return a;}
    sealed class Req{internal int Queue;internal Chain Chain=null!;internal uint Type;internal long At;internal int DataLen;internal byte[]? Data;internal int DataOffset;internal int Status;internal byte[]? Rented;}
    void ReleaseBatch(int count){
        for(int i=0;i<count;i++){
            var r=pool[i];
            if(r.Rented!=null){ArrayPool<byte>.Shared.Return(r.Rented);r.Rented=null;}
            r.Chain=null!;r.Data=null;
        }
    }
    // Batched pipeline: claim up to MaxBatch chains from every queue, then spend ONE pipe round trip
    // on the whole batch. The pipe is latency bound (~30 us per op on this host) and does not scale
    // with concurrency, so coalescing requests is what raises queue-depth throughput.
    internal override void Pump(Dma mem,(ulong p,ulong size)[] rings){
        if(!BlkPipeline || store is not IPipelinedBlock pb){base.Pump(mem,rings);return;}
        if(!Configured)return;
        long t0=System.Diagnostics.Stopwatch.GetTimestamp();
        int count=0,bytes=0;
        for(int i=0;i<Q.Length&&count<MaxBatch;i++){
            var q=Q[i];if(!q.Ready)continue;
            while(count<MaxBatch&&bytes<MaxBatchBytes){
                var c=q.Claim(mem,rings);if(c==null)break;
                var r=pool[count++];
                r.Queue=i;r.Chain=c;r.Type=0;r.At=0;r.DataLen=0;r.Data=null;r.DataOffset=0;r.Status=0;r.Rented=null;
                bytes+=c.Count(true)+c.Count(false);
            }
        }
        if(count==0){PumpTicks+=System.Diagnostics.Stopwatch.GetTimestamp()-t0;return;}
        Pipelined+=count;
        try{
            if(count==1){Prepare(pool[0]);ServeOne(mem,pool[0]);PumpTicks+=System.Diagnostics.Stopwatch.GetTimestamp()-t0;return;}
            Batches++;if(count>MaxBatched)MaxBatched=count;
            for(int i=0;i<count;i++)Prepare(pool[i]);
            // Split into sub-batches that fit the 2 MiB transport frame (write payloads dominate).
            int start=0;
            while(start<count){
                // Both directions share the 2 MiB frame limit: the request carries write data, the reply
                // carries read data (4 + 8/entry + bytes). An oversized reply would poison the whole stream.
                int end=start,entries=0,payloadLen=4,replyLen=4;
                while(end<count){
                    var r=pool[end];
                    int add=r.Status!=0||r.Type==8?0:(r.Type==1?16+r.DataLen:r.Type is 0 or 4?16:0);
                    bool counted=r.Status==0&&r.Type is 0 or 1 or 4;
                    int radd=counted?8+(r.Type==0?r.DataLen:0):0;
                    if(counted&&entries>0&&(payloadLen+add>MaxBatchPayload||replyLen+radd>MaxBatchPayload||entries>=MaxBatch))break;
                    payloadLen+=add;replyLen+=radd;if(counted)entries++;
                    end++;
                }
                if(end==start)break;
                if(entries>0)WaitTicks+=RunBatch(mem,pb,start,end,entries,payloadLen,replyLen);
                else for(int i=start;i<end;i++)Finish(mem,pool[i]);
                start=end;
            }
            PumpTicks+=System.Diagnostics.Stopwatch.GetTimestamp()-t0;
        }finally{ReleaseBatch(count);}
    }
    // Single outstanding request: keep the original one-round-trip path (no batch framing cost).
    void ServeOne(Dma mem,Req r){
        var c=r.Chain;int used=1;
        try{
            if(r.Status==0){
                switch(r.Type){
                    case 0:{byte[] buf=ArrayPool<byte>.Shared.Rent(r.DataLen);try{if(store is IPipelinedBlock pb)pb.ReadArray(r.At,buf,r.DataLen);else store.Read(r.At,buf.AsSpan(0,r.DataLen));c.Write(buf,0,r.DataLen);}finally{ArrayPool<byte>.Shared.Return(buf);}c.LastByte(0);used=r.DataLen+1;Reads++;break;}
                    case 1:store.Write(r.At,r.Data!.AsSpan(r.DataOffset,r.DataLen));WriteCompleted?.Invoke(r.DataLen);c.LastByte(0);Writes++;break;
                    case 4:store.Flush();c.LastByte(0);Flushes++;break;
                    case 8:{var id=new byte[20];"chrix-virtio"u8.CopyTo(id);c.Write(id);c.LastByte(0);used=21;break;}
                    default:used=1;break;
                }
            }else c.LastByte((byte)(r.Status==2?2:1));
        }catch(IOException){r.Status=1;c.LastByte(1);used=1;}
        var q=Q[r.Queue];q.CompleteClaimed(mem,c,used);Completions++;
        if((mem.U16(q.Avail)&1)==0)Volatile.Write(ref Irq,Irq|1u);
    }
    long RunBatch(Dma mem,IPipelinedBlock pb,int start,int end,int entries,int payloadLen,int replyLen){
        byte[] payload=ArrayPool<byte>.Shared.Rent(payloadLen);
        byte[] replyBuf=ArrayPool<byte>.Shared.Rent(replyLen);
        int pos=4,actualLen=0;long waitTicks=0;bool ok=false;
        try{
            try{
                BinaryPrimitives.WriteUInt16LittleEndian(payload,(ushort)entries);BinaryPrimitives.WriteUInt16LittleEndian(payload.AsSpan(2),0);
                for(int i=start;i<end;i++){
                    var r=pool[i];if(r.Status!=0)continue;
                    byte kind=r.Type switch{0=>(byte)(store.ReadOnly?2:3),1=>(byte)4,4=>(byte)5,_=>(byte)0};
                    if(kind==0)continue;
                    payload[pos]=kind;BinaryPrimitives.WriteUInt32LittleEndian(payload.AsSpan(pos+4),r.Type==4?0u:(uint)r.DataLen);BinaryPrimitives.WriteUInt64LittleEndian(payload.AsSpan(pos+8),(ulong)r.At);pos+=16;
                    if(r.Type==1){Buffer.BlockCopy(r.Data!,r.DataOffset,payload,pos,r.DataLen);pos+=r.DataLen;}
                }
                long t1=System.Diagnostics.Stopwatch.GetTimestamp();
                actualLen=pb.BatchInto(payload.AsSpan(0,payloadLen),replyBuf,replyLen);
                waitTicks=System.Diagnostics.Stopwatch.GetTimestamp()-t1;
                ok=true;
            }catch(IOException){for(int i=start;i<end;i++)if(pool[i].Status==0)pool[i].Status=1;}
            finally{ArrayPool<byte>.Shared.Return(payload);}
            if(ok)ApplyBatch(replyBuf,actualLen,start,end,entries);
            for(int i=start;i<end;i++)Finish(mem,pool[i]);
        }finally{
            for(int i=start;i<end;i++)if(pool[i].Data==replyBuf)pool[i].Data=null;
            ArrayPool<byte>.Shared.Return(replyBuf);
        }
        return waitTicks;
    }
    void Prepare(Req r){
        var c=r.Chain;
        if(c.Parts.Count<2||c.Parts[0].Write||!c.Parts[^1].Write||c.Parts[^1].Size!=1)throw new InvalidDataException("invalid block chain");
        int readable=c.Count(false);if(readable<16)throw new InvalidDataException("short block header");
        byte[] header;
        if(readable==16){c.ReadInto(hdrBuf,0);header=hdrBuf;}
        else{header=ArrayPool<byte>.Shared.Rent(readable);r.Rented=header;c.ReadInto(header,0);}
        uint type=BinaryPrimitives.ReadUInt32LittleEndian(header);ulong sector=BinaryPrimitives.ReadUInt64LittleEndian(header.AsSpan(8));int n=type==0?c.Count(true)-1:readable-16;
        r.Type=type;r.DataLen=n;
        if(type==4){if(readable!=16||c.Count(true)!=1)throw new InvalidDataException("flush payload");return;}
        if(type==8){if(readable!=16||c.Count(true)<21)throw new InvalidDataException("ID payload");return;}
        if(type is not (0 or 1)){r.Status=2;return;}
        if(sector>(ulong)store.Length/512||n%512!=0||(uint)n>(ulong)store.Length-sector*512||type==1&&(store.ReadOnly||c.Count(true)!=1)||type==0&&readable!=16){r.Status=1;return;}
        r.At=(long)sector*512;
        if(type==1){r.Data=header;r.DataOffset=16;}
    }
    void ApplyBatch(byte[] response,int responseLen,int start,int end,int entries){
        if(responseLen<4||BinaryPrimitives.ReadUInt16LittleEndian(response)!=entries)throw new InvalidDataException("block batch reply count");
        int pos=4;
        for(int i=start;i<end;i++){
            var r=pool[i];if(r.Status!=0||r.Type is 8)continue;
            if(pos+8>responseLen)throw new InvalidDataException("short block batch reply");
            uint status=BinaryPrimitives.ReadUInt32LittleEndian(response.AsSpan(pos));int len=BinaryPrimitives.ReadInt32LittleEndian(response.AsSpan(pos+4));pos+=8;
            if(len<0||pos+len>responseLen)throw new InvalidDataException("block batch reply overflow");
            if(status!=0){r.Status=1;continue;}
            if(r.Type==0){if(len!=r.DataLen)throw new InvalidDataException("block batch read length");r.Data=response;r.DataOffset=pos;}
            pos+=len;
        }
        if(pos!=responseLen)throw new InvalidDataException("block batch reply trailing bytes");
    }
    void Finish(Dma mem,Req r){
        var c=r.Chain;int used;
        if(r.Status==0){
            switch(r.Type){
                case 0:c.Write(r.Data!,r.DataOffset,r.DataLen);c.LastByte(0);used=r.DataLen+1;Reads++;break;
                case 1:WriteCompleted?.Invoke(r.DataLen);c.LastByte(0);used=1;Writes++;break;
                case 4:c.LastByte(0);used=1;Flushes++;break;
                case 8:{var id=new byte[20];"chrix-virtio"u8.CopyTo(id);c.Write(id);c.LastByte(0);used=21;break;}
                default:used=1;break;
            }
        }else{c.LastByte((byte)(r.Status==2?2:1));used=1;}
        var q=Q[r.Queue];q.CompleteClaimed(mem,c,used);Completions++;
        if((mem.U16(q.Avail)&1)==0)Volatile.Write(ref Irq,Irq|1u);
    }
    // Linux must split valid large I/O BEFORE it reaches our 2 MiB transport limit. Previously
    // SEG_MAX=120 without SIZE_MAX allowed a single legal request larger than the RPC aperture.
    internal const uint MaxSegment=64*1024,MaxSegments=24;
    protected override uint Config(uint off,int size){Span<byte> b=stackalloc byte[64];b.Clear();BinaryPrimitives.WriteUInt64LittleEndian(b,(ulong)store.Length/512);BinaryPrimitives.WriteUInt32LittleEndian(b[8..],MaxSegment);BinaryPrimitives.WriteUInt32LittleEndian(b[12..],MaxSegments);BinaryPrimitives.WriteUInt32LittleEndian(b[20..],512);return off+size<=64?size switch{1=>b[(int)off],2=>BinaryPrimitives.ReadUInt16LittleEndian(b[(int)off..]),_=>BinaryPrimitives.ReadUInt32LittleEndian(b[(int)off..])}:0;}
    protected override int? Handle(int index,Chain c){
        if(c.Parts.Count<2||c.Parts[0].Write||!c.Parts[^1].Write||c.Parts[^1].Size!=1)throw new InvalidDataException("invalid block chain");var header=c.Read();if(header.Length<16)throw new InvalidDataException("short block header");
        uint type=BinaryPrimitives.ReadUInt32LittleEndian(header);ulong sector=BinaryPrimitives.ReadUInt64LittleEndian(header.AsSpan(8));int n=type==0?c.Count(true)-1:header.Length-16;
        try{
            if(type==4){if(header.Length!=16||c.Count(true)!=1)throw new InvalidDataException("flush payload");store.Flush();Flushes++;}
            else if(type==8){if(header.Length!=16||c.Count(true)<21)throw new InvalidDataException("ID payload");var id=new byte[20];"chrix-virtio"u8.CopyTo(id);c.Write(id);c.LastByte(0);return 21;}
            else if(type is 0 or 1){if(sector>(ulong)store.Length/512||n%512!=0||(uint)n>(ulong)store.Length-sector*512||type==1&&(store.ReadOnly||c.Count(true)!=1)||type==0&&header.Length!=16){c.LastByte(1);return 1;}
                long at=(long)sector*512;if(type==0){if(readBuf.Length<n+1)readBuf=new byte[n+1];store.Read(at,readBuf.AsSpan(0,n));readBuf[n]=0;c.Write(readBuf,n+1);Reads++;return n+1;}else{store.Write(at,header.AsSpan(16));WriteCompleted?.Invoke(n);Writes++;}}
            else{c.LastByte(2);return 1;}c.LastByte(0);return 1;
        }catch(IOException){c.LastByte(1);return 1;}
    }
}
internal sealed class DeviceBus(Virtio?[] devs)
{
    (ulong p,ulong size)[] rings=[];long accesses;int quiesced;internal long Accesses=>Volatile.Read(ref accesses);
    static int OutboundQueueIndex(Virtio d)=>d.Id switch{2 or 9=>0,1 or 3 or 19=>1,_=>-1};
    void LockAllGates(Action action){
        int held=0;
        try{for(;held<devs.Length;held++)if(devs[held] is {} d)Monitor.Enter(d.Gate);action();}
        finally{for(int i=held-1;i>=0;i--)if(devs[i] is {} d)Monitor.Exit(d.Gate);}
    }
    void PublishActiveRingsLocked(){
        var list=new List<(ulong p,ulong size)>();
        foreach(var d in devs)d?.AppendActiveRings(list);
        for(int i=0;i<list.Count;i++)for(int j=0;j<i;j++)
            if(VQueue.Overlap(list[i].p,list[i].size,list[j].p,list[j].size))throw new InvalidDataException("queue aliases another ring");
        Volatile.Write(ref rings,list.ToArray());
    }
    // Restore uses the same publication as a guest queue topology change, before
    // any restored vCPU starts. No pump can see Ready without the protection table.
    internal void PublishRestoredRings()=>LockAllGates(PublishActiveRingsLocked);
    void UpdateRingTopology(Dma mem,uint slot,Virtio d,uint off,int width,uint val){
        LockAllGates(()=>{
            if(Volatile.Read(ref quiesced)!=0)return;
            try{d.Register(mem,off,width,true,val);}
            catch(InvalidDataException ex){Console.Error.WriteLine($"[virtio] reject {slot}/{off:x}: {ex.Message}");d.Fail();return;}
            try{PublishActiveRingsLocked();}
            catch(InvalidDataException){
                // Only QueueReady=1 can add a range. Remove it before another
                // vCPU can pump either device with the last published table.
                if(off==68&&val==1)d.Register(mem,off,width,true,0);
                throw;
            }
        });
    }
    uint ParkBlockBoundary(Dma mem){
        uint code=0;int drives=0,durable=0;
        LockAllGates(()=>{
            try{
                foreach(var d in devs){
                    if(d is BlockDevice b){drives++;if(!b.Settled(mem)){code=16;return;}}
                    else if(d!=null){int qi=OutboundQueueIndex(d);if(qi>=0&&!d.QueueSettled(mem,qi)){code=16;return;}}
                }
                foreach(var d in devs)if(d is BlockDevice b&&!b.Store.ReadOnly){b.Store.Flush();durable++;}
            }catch(Exception e)when(e is IOException or InvalidDataException or UnauthorizedAccessException){code=5;}
        });
        Console.Error.WriteLine($"[park-block] drives={drives} flushed={durable} errno={code}");return 0x43484200U|code;
    }
    internal (int pendingQueues,int flushedDrives,bool flushOk) QuiesceAfterHalt(Dma? mem,bool flushWritable){
        int pending=0,flushed=0;bool ok=true;
        LockAllGates(()=>{
            Volatile.Write(ref quiesced,1);
            foreach(var d in devs){
                if(d==null)continue;
                if(mem!=null&&d.Configured){
                    int qi=OutboundQueueIndex(d);
                    if(qi>=0&&!d.QueueSettled(mem,qi))pending++;
                }
                if(flushWritable&&d is BlockDevice b&&!b.Store.ReadOnly){
                    try{b.Store.Flush();flushed++;}
                    catch(Exception e)when(e is IOException or InvalidDataException or UnauthorizedAccessException){ok=false;}
                }
            }
        });
        return(pending,flushed,ok);
    }
    internal (uint val,uint irq) Access(Dma mem,uint slot,uint off,int width,bool wr,uint val){
        if(Volatile.Read(ref quiesced)!=0)return default;
        Interlocked.Increment(ref accesses);uint result=0,irq=0;
        if(slot==0xfffffffe && off==0 && width==0 && !wr && val==0)return(ParkBlockBoundary(mem),0);
        if(slot==uint.MaxValue&&devs.Length!=0&&devs[0] is ConsoleDevice console){if(Monitor.TryEnter(console.Gate)){try{if(Volatile.Read(ref quiesced)==0)console.PollSize();}finally{Monitor.Exit(console.Gate);}}}
        if(slot!=uint.MaxValue){if(slot>=devs.Length)return default;var d=devs[slot];if(d==null)return default;
            if(wr&&(off==68||(off==112&&val==0))){
                UpdateRingTopology(mem,slot,d,off,width,val);
                if(Volatile.Read(ref d.Irq)!=0)irq|=1u<<(16+(int)slot);
            }
            else lock(d.Gate){
                if(Volatile.Read(ref quiesced)!=0)return default;
                try{result=d.Register(mem,off,width,wr,val);}
                catch(InvalidDataException ex){Console.Error.WriteLine($"[virtio] reject {slot}/{off:x}: {ex.Message}");d.Fail();}
                if(wr&&off==80){try{d.Pump(mem,Volatile.Read(ref rings));}catch(InvalidDataException ex){Console.Error.WriteLine($"[virtio] reject queue {slot}: {ex.Message}");d.Fail();}}
                if(Volatile.Read(ref d.Irq)!=0)irq|=1u<<(16+(int)slot);
            }
            for(int i=0;i<devs.Length;i++)if(i!=(int)slot&&devs[i] is {} od&&Volatile.Read(ref od.Irq)!=0)irq|=1u<<(16+i);
            return(result,irq);
        }
        for(int i=0;i<devs.Length;i++)if(devs[i] is {} d){
            bool mustEnter=d is EthernetDevice eth&&eth.HasPendingWake;
            if(mustEnter)Monitor.Enter(d.Gate);
            else if(!Monitor.TryEnter(d.Gate)){if(Volatile.Read(ref d.Irq)!=0)irq|=1u<<(16+i);continue;}
            try{if(Volatile.Read(ref quiesced)==0)d.Pump(mem,Volatile.Read(ref rings));}catch(InvalidDataException ex){Console.Error.WriteLine($"[virtio] reject queue {i}: {ex.Message}");d.Fail();}
            finally{Monitor.Exit(d.Gate);}
            if(Volatile.Read(ref d.Irq)!=0)irq|=1u<<(16+i);
        }
        return(result,irq);
    }
}
