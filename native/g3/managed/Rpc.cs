// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using Microsoft.Win32.SafeHandles;

namespace Chrix.Devices;
// Each private pipe pair belongs to one execution. No GUID is treated as a substitute for pipe ownership.
// Requests are multiplexed by serial: a caller that needs its reply drains the pipe itself (one reader at
// a time), so a single in-flight request costs no extra thread hand-off while a batch of block requests
// can still be outstanding concurrently and be completed as their replies arrive.
internal sealed class ResourceClient:IDisposable
{
    const int Max=2*1024*1024,MaxInFlight=512;readonly Stream input,output;readonly Guid epoch;
    readonly object writeLock=new(),pendingLock=new(),readGate=new();
    readonly Dictionary<uint,Pending> pending=new();readonly byte[] replyHeader=new byte[48];
    Exception? failure;bool closed;uint seq;byte[] txBuf=new byte[48+65536];
    internal sealed class Pending
    {
        internal readonly ushort Op;internal readonly uint Serial;internal readonly byte[]? Destination;internal readonly int DestinationLength;internal readonly bool VariableLength;
        internal byte[]? Body;internal int ActualLength;internal uint Status;internal readonly ManualResetEventSlim done=new(false);
        internal Pending(ushort op,uint serial,byte[]? dst,int dstLen=-1,bool variableLength=false){Op=op;Serial=serial;Destination=dst;DestinationLength=dst==null?0:(dstLen>=0?dstLen:dst.Length);VariableLength=variableLength;}
        internal void Wait(){WaitStatus();if(Status!=0)throw new IOException("broker denied request");}
        internal int WaitLength(){WaitStatus();if(Status!=0)throw new IOException("broker denied request");return ActualLength;}
        internal uint WaitStatus(){if(done.IsSet)return Status;if(Owner!=null)Owner.Drain(this);done.Wait();return Status;}
        internal byte[] WaitBody(){WaitStatus();if(Status!=0)throw new IOException("broker denied request");return Body??[];}
        internal void Signal(uint status){Status=status;done.Set();}
        internal ResourceClient? Owner;
    }
    internal ResourceClient(string readHandle,string writeHandle,Guid session){
        input=new FileStream(new SafeFileHandle((nint)long.Parse(readHandle),ownsHandle:true),FileAccess.Read,1);
        output=new FileStream(new SafeFileHandle((nint)long.Parse(writeHandle),ownsHandle:true),FileAccess.Write,1);
        epoch=session;
    }
    ResourceClient? data;
    internal ResourceClient(Stream read,Stream write,Guid session){input=read;output=write;epoch=session;}
    internal void EnableData(ReadOnlySpan<byte> limits){
        var peer=ResourceRing.TryOpen(limits);
        if(peer==null)return;
        try{
            if(Call(ResourceRing.Activate).Length!=0)throw new IOException("bad data ring ACK");
            data=new ResourceClient(peer,peer,epoch);
        }catch{peer.Dispose();throw;}
    }
    void Drain(Pending mine){
        if(done(mine))return;
        Monitor.Enter(readGate);
        try{
            while(!done(mine)){
                if(failure!=null){mine.Signal(13);break;}
                try{ReadOne();}catch(Exception ex){FailAll(ex);break;}
            }
        }finally{Monitor.Exit(readGate);}
    }
    static bool done(Pending p)=>p.done.IsSet;
    void ReadOne(){
        input.ReadExactly(replyHeader);
        byte[] h=replyHeader;
        if(BinaryPrimitives.ReadUInt32LittleEndian(h)!=0x58524843||BinaryPrimitives.ReadUInt16LittleEndian(h.AsSpan(4))!=1||new Guid(h.AsSpan(8,16))!=epoch)throw new IOException("wrong RPC reply");
        ushort op=BinaryPrimitives.ReadUInt16LittleEndian(h.AsSpan(6));uint serial=BinaryPrimitives.ReadUInt32LittleEndian(h.AsSpan(24));
        uint len=BinaryPrimitives.ReadUInt32LittleEndian(h.AsSpan(28)),status=BinaryPrimitives.ReadUInt32LittleEndian(h.AsSpan(44));
        if(len>Max)throw new IOException("invalid reply length");
        Pending p;lock(pendingLock){if(!pending.Remove(serial,out p!))throw new IOException("unexpected RPC reply serial");}
        // Once removed, FailAll cannot find this request. Always release its waiter
        // if a peer disconnects mid-body, including a different thread's waiter.
        try{
        if(p.Op!=op)throw new IOException("mismatched RPC reply operation");
        p.Status=status;
        if(p.Destination!=null){
            if(status==0){
                if(p.VariableLength){if(len>(uint)p.DestinationLength)throw new IOException("RPC reply overflow");if(len!=0)input.ReadExactly(p.Destination.AsSpan(0,(int)len));p.ActualLength=(int)len;}
                else{if(len!=(uint)p.DestinationLength)throw new IOException("short block");input.ReadExactly(p.Destination.AsSpan(0,p.DestinationLength));p.ActualLength=p.DestinationLength;}
            }
            else if(len!=0){byte[] drain=ArrayPool<byte>.Shared.Rent((int)len);try{input.ReadExactly(drain.AsSpan(0,(int)len));}finally{ArrayPool<byte>.Shared.Return(drain);}}
        }else if(len!=0){
            byte[] body=new byte[len];input.ReadExactly(body);p.Body=body;
        }
        p.done.Set();
        }catch{p.Signal(13);throw;}
    }
    void FailAll(Exception ex){
        if(ex is not ObjectDisposedException&&failure==null)Console.Error.WriteLine($"[rpc] client stream failed: {ex.GetType().Name} {ex.Message}");
        Pending[] all;lock(pendingLock){failure=ex;all=new Pending[pending.Count];pending.Values.CopyTo(all,0);pending.Clear();}
        foreach(var p in all){p.Status=13;p.done.Set();}
    }
    void WriteReqLocked(ushort op,ulong off,uint size,ReadOnlySpan<byte> payload,uint serial){
        int total=48+payload.Length;if(output is not ResourceRing && txBuf.Length<total)txBuf=new byte[total];
        Span<byte> h=txBuf.AsSpan(0,48);h.Clear();
        BinaryPrimitives.WriteUInt32LittleEndian(h,0x58524843);BinaryPrimitives.WriteUInt16LittleEndian(h[4..],1);BinaryPrimitives.WriteUInt16LittleEndian(h[6..],op);epoch.TryWriteBytes(h[8..24]);BinaryPrimitives.WriteUInt32LittleEndian(h[24..],serial);BinaryPrimitives.WriteUInt32LittleEndian(h[28..],(uint)payload.Length);BinaryPrimitives.WriteUInt64LittleEndian(h[32..],off);BinaryPrimitives.WriteUInt32LittleEndian(h[40..],size);
        if(output is ResourceRing ring){ring.WriteFrame(h,payload);return;}
        payload.CopyTo(txBuf.AsSpan(48));output.Write(txBuf,0,total);output.Flush();
    }
    internal Pending Begin(ushort op,ulong off,uint size,ReadOnlySpan<byte> payload,byte[]? destination=null,int destinationLength=-1,bool variableLength=false){
        if(payload.Length>Max||size>Max)throw new InvalidDataException("RPC limit");
        if(closed)throw new IOException("RPC client closed");
        if(data!=null&&ResourceRing.Accepts(op))return data.Begin(op,off,size,payload,destination,destinationLength,variableLength);
        lock(writeLock){
            if(failure!=null)throw new IOException("RPC stream failed",failure);
            lock(pendingLock){if(pending.Count>=MaxInFlight)throw new IOException("too many in-flight RPC calls");}
            uint serial=checked(++seq);var p=new Pending(op,serial,destination,destinationLength,variableLength){Owner=this};
            lock(pendingLock){if(failure!=null)throw new IOException("RPC stream failed",failure);pending.Add(serial,p);}
            try{WriteReqLocked(op,off,size,payload,serial);}catch{lock(pendingLock)pending.Remove(serial);p.Signal(13);throw;}
            return p;
        }
    }
    internal bool TryCallDenied(ushort op)=>Begin(op,0,0,ReadOnlySpan<byte>.Empty).WaitStatus()!=0;
    internal byte[] Call(ushort op,ulong off=0,uint size=0,byte[]? payload=null)=>Begin(op,off,size,payload==null?ReadOnlySpan<byte>.Empty:payload.AsSpan()).WaitBody();
    internal byte[] CallSpanBody(ushort op,ReadOnlySpan<byte> payload)=>Begin(op,0,0,payload).WaitBody();
    internal int CallIntoVariable(ushort op,ReadOnlySpan<byte> payload,byte[] dst,int maxLen)=>Begin(op,0,(uint)payload.Length,payload,dst,maxLen,variableLength:true).WaitLength();
    internal void CallIntoArray(ushort op,ulong off,byte[] dst,int count)=>Begin(op,off,(uint)count,ReadOnlySpan<byte>.Empty,dst,count).Wait();
    internal void CallInto(ushort op,ulong off,Span<byte> dst){var body=Begin(op,off,(uint)dst.Length,ReadOnlySpan<byte>.Empty).WaitBody();if(body.Length!=dst.Length)throw new IOException("short block");body.CopyTo(dst);}
    internal void CallSpan(ushort op,ulong off,ReadOnlySpan<byte> payload)=>Begin(op,off,(uint)payload.Length,payload).Wait();
    public void Dispose(){bool wasClosed;lock(writeLock){wasClosed=closed;closed=true;}if(!wasClosed){data?.Dispose();try{input.Dispose();}catch{}if(input!=output)try{output.Dispose();}catch{}}FailAll(new ObjectDisposedException(nameof(ResourceClient)));}
}
internal sealed class RemoteBlock(ResourceClient client,int disk,long length):IBlock,IPipelinedBlock
{
    public long Length=>length;public bool ReadOnly=>disk==0;
    public void Read(long at,Span<byte> b)=>client.CallInto((ushort)(disk==0?2:3),(ulong)at,b);
    public void ReadArray(long at,byte[] dst,int count)=>client.CallIntoArray((ushort)(disk==0?2:3),(ulong)at,dst,count);
    public void Write(long at,ReadOnlySpan<byte> b){if(ReadOnly)throw new IOException("read-only disk");client.CallSpan(4,(ulong)at,b);}
    public void Flush(){if(!ReadOnly)client.Call(5);}public void Dispose(){}
    public ResourceClient.Pending BeginRead(long at,byte[] dst)=>client.Begin((ushort)(ReadOnly?2:3),(ulong)at,(uint)dst.Length,ReadOnlySpan<byte>.Empty,dst);
    public ResourceClient.Pending BeginWrite(long at,byte[] src,int offset,int count)=>client.Begin(4,(ulong)at,(uint)count,src.AsSpan(offset,count));
    public ResourceClient.Pending BeginFlush()=>client.Begin(5,0,0,ReadOnlySpan<byte>.Empty);
    public byte[] Batch(ReadOnlySpan<byte> payload)=>client.Begin(15,0,(uint)payload.Length,payload).WaitBody();
    public int BatchInto(ReadOnlySpan<byte> payload,byte[] dst,int maxLen)=>client.CallIntoVariable(15,payload,dst,maxLen);
}
internal sealed class ResourceSession(IBlock? ro,IBlock? rw,NinePShare? share,Guid session,Func<byte[],byte[]> control,NetworkBackend? network=null,Func<byte[],byte[]>? hostCmd=null,Func<byte[],byte[]>? shm=null,uint cpus=1,Func<byte[],byte[]>? compute=null,Func<ushort,byte[],byte[]>? hot=null,Func<byte[],byte[]>? docker=null,Func<byte[],byte[]>? engineShare=null,WaylandDispatch? wayland=null,AudioDispatch? audio=null,Func<ushort,byte[],byte[]>? events=null,Func<ushort,byte[],Func<ushort,ulong,uint,byte[],byte[]>,byte[]>? replay=null,VirglDispatch? virgl=null)
{
    const int Max=2*1024*1024;internal long Calls,Denied;readonly object grants=new();bool shareRevoked,hostCmdRevoked,shmRevoked,computeRevoked;
    internal long BlkCalls,BlkTicks,BlkIoTicks;
    internal long BlkRoReadCnt,BlkRoReadTicks,BlkRoReadBytes;
    internal long BlkRwReadCnt,BlkRwReadTicks,BlkRwReadBytes;
    internal long BlkRwWriteCnt,BlkRwWriteTicks,BlkRwWriteBytes,BlkRwWriteMaxTicks;
    internal long BlkRwFlushCnt,BlkRwFlushTicks,BlkRwFlushMaxTicks;
    internal long BlkBatchCoalesced;
    internal IoRingDisk? DiskRing { get; init; }
    static void NoteMax(ref long slot,long v){long cur;while(v>(cur=Volatile.Read(ref slot)))if(Interlocked.CompareExchange(ref slot,v,cur)==cur)break;}
    void NoteBlkOp(byte k,long dt,long bytes){
        if(k==2){Interlocked.Increment(ref BlkRoReadCnt);Interlocked.Add(ref BlkRoReadTicks,dt);Interlocked.Add(ref BlkRoReadBytes,bytes);}
        else if(k==3){Interlocked.Increment(ref BlkRwReadCnt);Interlocked.Add(ref BlkRwReadTicks,dt);Interlocked.Add(ref BlkRwReadBytes,bytes);}
        else if(k==4){Interlocked.Increment(ref BlkRwWriteCnt);Interlocked.Add(ref BlkRwWriteTicks,dt);Interlocked.Add(ref BlkRwWriteBytes,bytes);NoteMax(ref BlkRwWriteMaxTicks,dt);}
        else if(k==5){Interlocked.Increment(ref BlkRwFlushCnt);Interlocked.Add(ref BlkRwFlushTicks,dt);NoteMax(ref BlkRwFlushMaxTicks,dt);}
    }
    ResourceRing? ring;
    ulong[]? offer;
    Task? serving;
    internal bool RingActive => Volatile.Read(ref serving)!=null;
    internal void CheckRing(){if(Volatile.Read(ref serving) is { IsFaulted:true } task)task.GetAwaiter().GetResult();}
    internal void OfferRing(ResourceRing transport,ulong[] handles){
        if(replay!=null||hot!=null||offer!=null||handles.Length!=3)throw new InvalidOperationException("data ring unavailable");
        (ring,offer)=(transport,handles);
    }
    void StartRing(ResourceRing transport){
        var task=Task.Factory.StartNew(()=>{
            try{
                Thread.CurrentThread.Priority=ThreadPriority.AboveNormal;
                ServeChannel(transport,transport,true);
            }
            catch(EndOfStreamException){/* closing control pipe or Worker shutdown */}
            finally{transport.Stop();}
        },CancellationToken.None,TaskCreationOptions.LongRunning,TaskScheduler.Default);
        Volatile.Write(ref serving,task);
    }
    int geometry=80|(24<<16);internal void Resize(int cols,int rows){if(cols is <1 or >1024||rows is <1 or >1024)throw new ArgumentException("console size out of range");Volatile.Write(ref geometry,cols|(rows<<16));}
    internal Action<byte[]>? Observe;
    internal Action? OnRevokeHostCmd{get;set;}
    internal Action? OnRevokeShm{get;set;}
    internal Action? OnRevokeCompute{get;set;}
    internal void Revoke(string kind){if(kind=="network"){network?.Dispose();return;}lock(grants){if(kind=="share"){Volatile.Write(ref shareRevoked,true);share?.Dispose();}else if(kind=="observe")Observe=null;else if(kind=="hostcmd"){hostCmdRevoked=true;OnRevokeHostCmd?.Invoke();}else if(kind=="shm"){shmRevoked=true;OnRevokeShm?.Invoke();}else if(kind=="compute"){computeRevoked=true;OnRevokeCompute?.Invoke();}else throw new ArgumentException("unknown revocation");}}
    struct BlockWork{internal byte[] Header;internal ushort Op;internal ulong Off;internal uint Size;internal int Len;internal byte[]? Payload;}
    internal void Serve(Stream input,Stream output){
        try{ServeChannel(input,output,false);}
        finally{
            if(serving!=null){ring!.Stop();serving.GetAwaiter().GetResult();}
        }
    }
    // Each channel owns exactly one reader/writer and an independent, non-wrapping
    // serial. The private control pipe remains the lifetime and capability authority.
    void ServeChannel(Stream input,Stream output,bool dataOnly){
        uint seq=0;
        bool offered=false;
        byte[] h=new byte[48];
        while(true){
            int got=input.Read(h,0,48);if(got==0)return;
            if(got<48)input.ReadExactly(h.AsSpan(got));
            uint id=BinaryPrimitives.ReadUInt32LittleEndian(h.AsSpan(24)),len=BinaryPrimitives.ReadUInt32LittleEndian(h.AsSpan(28)),size=BinaryPrimitives.ReadUInt32LittleEndian(h.AsSpan(40));ulong off=BinaryPrimitives.ReadUInt64LittleEndian(h.AsSpan(32));ushort op=BinaryPrimitives.ReadUInt16LittleEndian(h.AsSpan(6));
            if(BinaryPrimitives.ReadUInt32LittleEndian(h)!=0x58524843||BinaryPrimitives.ReadUInt16LittleEndian(h.AsSpan(4))!=1||new Guid(h.AsSpan(8,16))!=session||id!=checked(++seq)||len>Max||size>Max||BinaryPrimitives.ReadUInt32LittleEndian(h.AsSpan(44))!=0)throw new InvalidDataException("RPC header rejected");
            if(dataOnly ? !ResourceRing.Accepts(op) : RingActive && ResourceRing.Accepts(op))
                throw new InvalidDataException("RPC operation on wrong channel");
            if(!dataOnly && op==ResourceRing.Activate && offered && ring!=null && len==0 && size==0 && off==0){
                offered=false;
                StartRing(ring);
                WriteReply(output,h,[],0);
                continue;
            }
            if(replay==null&&op is (2 or 3 or 4 or 5 or 15)){
                byte[]? payload=null;
                try{
                    if(len!=0){payload=ArrayPool<byte>.Shared.Rent((int)len);input.ReadExactly(payload.AsSpan(0,(int)len));}
                    var w=new BlockWork{Header=h,Op=op,Off=off,Size=size,Len=(int)len,Payload=payload};
                    if(op==15)ServeBatch(output,w);else ServeBlock(output,w);
                }
                finally{if(payload!=null)ArrayPool<byte>.Shared.Return(payload);}
                continue;
            }
            if(op==14&&network!=null&&off==0&&size==0&&len==0){
                byte[] frame=ArrayPool<byte>.Shared.Rent(48+NetworkBackend.DefaultRxBatchBytes);
                try{
                    bool live=network.PollBatchInto(frame,48,out int written);
                    Interlocked.Increment(ref Calls);
                    if(!live){Interlocked.Increment(ref Denied);written=0;}
                    h.CopyTo(frame,0);
                    BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(28),(uint)written);
                    BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(44),0u);
                    output.Write(frame,0,48+written);
                }finally{ArrayPool<byte>.Shared.Return(frame);}
                continue;
            }
            byte[] data=len==0?[]:new byte[len];if(len!=0)input.ReadExactly(data);byte[] response=[];
            uint status=0;
            try{response=Dispatch(op,off,size,data);Interlocked.Increment(ref Calls);}catch(Exception ex)when(ex is IOException or UnauthorizedAccessException or ArgumentException){Interlocked.Increment(ref Denied);status=13;}
            if(!dataOnly && id==1 && op==1 && status==0 && offer!=null){
                response=ResourceRing.Offer(response,offer);
                offered=true;
            }
            if(response.Length>Max)throw new IOException("RPC response overflow");
            WriteReply(output,h,response,status);
        }
    }
    void ServeBlock(Stream output,BlockWork w){
        uint status=0;byte[]? frame=null;int bodyLen=0;
        long t0=System.Diagnostics.Stopwatch.GetTimestamp();
        try{
            IBlock d=(w.Op==2?ro:rw)??throw new UnauthorizedAccessException();
            bool flush=w.Op==5;
            if(flush){if(w.Off!=0||w.Size!=0||w.Len!=0)throw new UnauthorizedAccessException();}
            else{if(w.Op==4?w.Len!=(int)w.Size:w.Len!=0)throw new UnauthorizedAccessException();
                if(w.Off>(ulong)d.Length||w.Size>(ulong)d.Length-w.Off||w.Off%512!=0||w.Size%512!=0||w.Size>Max)throw new UnauthorizedAccessException();}
            if(flush){long ts=System.Diagnostics.Stopwatch.GetTimestamp();d.Flush();NoteBlkOp(5,System.Diagnostics.Stopwatch.GetTimestamp()-ts,0);}
            else if(w.Op==4){long ts=System.Diagnostics.Stopwatch.GetTimestamp();d.Write((long)w.Off,w.Payload!.AsSpan(0,(int)w.Size));NoteBlkOp(4,System.Diagnostics.Stopwatch.GetTimestamp()-ts,w.Size);}
            else{
                // Zero-copy read directly into the reply frame buffer (eliminates rent+copy in WriteReply).
                frame=ArrayPool<byte>.Shared.Rent(48+(int)w.Size);
                long ts=System.Diagnostics.Stopwatch.GetTimestamp();
                d.Read((long)w.Off,frame.AsSpan(48,(int)w.Size));
                NoteBlkOp((byte)w.Op,System.Diagnostics.Stopwatch.GetTimestamp()-ts,w.Size);
                bodyLen=(int)w.Size;
            }
            Interlocked.Increment(ref Calls);
        }catch(Exception ex)when(ex is IOException or UnauthorizedAccessException or ArgumentException){Interlocked.Increment(ref Denied);status=13;bodyLen=0;}
        long t1=System.Diagnostics.Stopwatch.GetTimestamp();
        try{
            if(frame!=null&&status==0){
                w.Header.CopyTo(frame,0);
                BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(28),(uint)bodyLen);
                BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(44),0u);
                output.Write(frame,0,48+bodyLen);
            }else WriteReply(output,w.Header,ReadOnlySpan<byte>.Empty,status);
        }finally{Interlocked.Add(ref BlkTicks,System.Diagnostics.Stopwatch.GetTimestamp()-t0);Interlocked.Add(ref BlkIoTicks,t1-t0);Interlocked.Increment(ref BlkCalls);if(frame!=null)ArrayPool<byte>.Shared.Return(frame);}
    }
    // One reply for a whole queue batch. Entries use the single-request op codes:
    // 2 read ro / 3 read rw / 4 write rw / 5 flush. Everything is validated before it runs, reads go
    // directly into the single rented reply frame, and contiguous runs coalesce into one host I/O call.
    void ServeBatch(Stream output,BlockWork w){
        byte[]? frame=null;int frameLen=0;uint status=0;
        long t0=System.Diagnostics.Stopwatch.GetTimestamp();
        try{
            if(w.Off!=0 || w.Size!=w.Len)throw new InvalidDataException("invalid block batch envelope");
            frameLen=RunBatchIntoFrame(w.Payload!,w.Len,out frame);
            Interlocked.Increment(ref Calls);
        }
        catch(Exception ex)when(ex is IOException or UnauthorizedAccessException or ArgumentException or InvalidDataException){Console.Error.WriteLine($"[rpc] batch rejected len={w.Len}: {ex.GetType().Name} {ex.Message}");Interlocked.Increment(ref Denied);status=13;if(frame!=null){ArrayPool<byte>.Shared.Return(frame);frame=null;}}
        long t1=System.Diagnostics.Stopwatch.GetTimestamp();
        try{
            if(frame!=null&&status==0){
                w.Header.CopyTo(frame,0);
                BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(28),(uint)(frameLen-48));
                BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(44),0u);
                output.Write(frame,0,frameLen);
            }else WriteReply(output,w.Header,ReadOnlySpan<byte>.Empty,status);
        }finally{Interlocked.Add(ref BlkTicks,System.Diagnostics.Stopwatch.GetTimestamp()-t0);Interlocked.Add(ref BlkIoTicks,t1-t0);Interlocked.Increment(ref BlkCalls);if(frame!=null)ArrayPool<byte>.Shared.Return(frame);}
    }
    int RunBatchIntoFrame(byte[] payload,int len,out byte[] frame){
        frame=null!;
        if(len<4)throw new InvalidDataException("short block batch");
        int count=BinaryPrimitives.ReadUInt16LittleEndian(payload);
        if(count is <=0 or >64)throw new InvalidDataException("invalid block batch count");
        Span<byte> kind=stackalloc byte[count];Span<uint> elen=stackalloc uint[count];Span<ulong> eoff=stackalloc ulong[count];Span<int> dataPos=stackalloc int[count];
        int pos=4;
        for(int i=0;i<count;i++){
            if(pos+16>len)throw new InvalidDataException("short block batch entry");
            kind[i]=payload[pos];elen[i]=BinaryPrimitives.ReadUInt32LittleEndian(payload.AsSpan(pos+4));eoff[i]=BinaryPrimitives.ReadUInt64LittleEndian(payload.AsSpan(pos+8));pos+=16;
            dataPos[i]=pos;
            if(kind[i]==4){if(elen[i]>Max||pos+(int)elen[i]>len)throw new InvalidDataException("short block batch payload");pos+=(int)elen[i];}
            else if(kind[i] is 2 or 3){if(elen[i] is 0 or >Max)throw new InvalidDataException("invalid block batch read length");}
            else if(kind[i]==5){if(elen[i]!=0||eoff[i]!=0)throw new InvalidDataException("invalid block batch flush");}
            else throw new InvalidDataException("invalid block batch kind");
        }
        if(pos!=len)throw new InvalidDataException("block batch trailing bytes");
        long replyBytes=4+count*8L;for(int i=0;i<count;i++)if(kind[i] is 2 or 3)replyBytes+=elen[i];
        if(replyBytes>Max)throw new InvalidDataException("block batch reply too large");
        frame=ArrayPool<byte>.Shared.Rent(48+(int)replyBytes);
        BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(48),(ushort)count);BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(50),0);
        int outPos=52;
        // For 2–3 cached random sectors, ring submission costs more than direct I/O.
        const int MinRingDepth=4, MaxCoalesceBytes=1024*1024;
        Span<IoRingDisk.Op> ops=stackalloc IoRingDisk.Op[count];
        for(int i=0;i<count;){
            byte k=kind[i];
            IBlock? d=k==2?ro:rw;
            // A queue barrier, change of direction, or intersecting writes ends the group.
            // Keep contiguous extents on the one-syscall path below. Never retry a group
            // that reached the kernel, even when a completion reports a short transfer.
            if(DiskRing is { } io && d is FileBlock file && k is 2 or 3 or 4 && count-i>=MinRingDepth &&
               kind[i+1]==k && eoff[i]+elen[i]!=eoff[i+1] && (k!=4 || !file.ReadOnly)){
                int n=0,cursor=outPos;
                for(int j=i;j<count && kind[j]==k;j++){
                    ulong at=eoff[j];uint length=elen[j];
                    if(length==0 || at%512!=0 || length%512!=0 || at>(ulong)file.Length || length>(ulong)file.Length-at)break;
                    if(k==4){
                        bool conflict=false;
                        for(int z=i;z<j;z++)if(at<eoff[z]+elen[z] && eoff[z]<at+length){conflict=true;break;}
                        if(conflict)break;
                    }
                    ops[n++]=new(k==4,(long)at,(int)length,k==4?dataPos[j]:cursor+8);
                    cursor+=8+(k==4?0:(int)length);
                }
                if(n>=MinRingDepth){
                    long start=System.Diagnostics.Stopwatch.GetTimestamp();
                    if(io.TryBatch(file,ops[..n],k==4?payload:null,frame)){
                        long elapsed=System.Diagnostics.Stopwatch.GetTimestamp()-start;
                        for(int j=0;j<n;j++){
                            int size=k==4?0:ops[j].Length;
                            BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(outPos),0);
                            BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(outPos+4),size);
                            outPos+=8+size;
                            NoteBlkOp(k,elapsed/n,ops[j].Length);
                        }
                        i+=n;continue;
                    }
                }
            }
            // Coalesce contiguous valid runs on the same disk into one host Read/Write syscall.
            // Failed reads may be retried per entry. A write may already have affected the file.
            if(d!=null&&k is 2 or 3 or 4&&eoff[i]<=(ulong)d.Length&&elen[i]<=(ulong)d.Length-eoff[i]&&eoff[i]%512==0&&elen[i]%512==0){
                int runEnd=i+1;long runBytes=elen[i];
                while(runEnd<count&&kind[runEnd]==k&&eoff[runEnd]==eoff[runEnd-1]+elen[runEnd-1]&&eoff[runEnd]<=(ulong)d.Length&&elen[runEnd]<=(ulong)d.Length-eoff[runEnd]&&elen[runEnd]%512==0&&runBytes+elen[runEnd]<=MaxCoalesceBytes){
                    runBytes+=elen[runEnd];runEnd++;
                }
                if(runEnd-i>=2){
                    byte[]? tmp=null;
                    try{
                        tmp=ArrayPool<byte>.Shared.Rent((int)runBytes);
                        if(k==4){
                            int offTmp=0;
                            for(int j=i;j<runEnd;j++){Buffer.BlockCopy(payload,dataPos[j],tmp,offTmp,(int)elen[j]);offTmp+=(int)elen[j];}
                            long ts=System.Diagnostics.Stopwatch.GetTimestamp();
                            d.Write((long)eoff[i],tmp.AsSpan(0,(int)runBytes));
                            NoteBlkOp(4,System.Diagnostics.Stopwatch.GetTimestamp()-ts,runBytes);
                            Interlocked.Add(ref BlkBatchCoalesced,runEnd-i-1);
                            for(int j=i;j<runEnd;j++){BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(outPos),0u);BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(outPos+4),0u);outPos+=8;}
                        }else{
                            long ts=System.Diagnostics.Stopwatch.GetTimestamp();
                            d.Read((long)eoff[i],tmp.AsSpan(0,(int)runBytes));
                            NoteBlkOp(k,System.Diagnostics.Stopwatch.GetTimestamp()-ts,runBytes);
                            Interlocked.Add(ref BlkBatchCoalesced,runEnd-i-1);
                            int offTmp=0;
                            for(int j=i;j<runEnd;j++){
                                int sz=(int)elen[j];
                                BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(outPos),0u);BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(outPos+4),(uint)sz);outPos+=8;
                                Buffer.BlockCopy(tmp,offTmp,frame,outPos,sz);outPos+=sz;offTmp+=sz;
                            }
                        }
                        i=runEnd;continue;
                    }catch(Exception ex)when(k!=4 && ex is IOException or UnauthorizedAccessException or ArgumentException){/* reads can safely retry per entry */}
                    finally{if(tmp!=null)ArrayPool<byte>.Shared.Return(tmp);}
                }
            }
            uint st=0;int dataLen=0;
            try{
                IBlock bd=d??throw new UnauthorizedAccessException();
                if(k==5){long ts=System.Diagnostics.Stopwatch.GetTimestamp();bd.Flush();NoteBlkOp(5,System.Diagnostics.Stopwatch.GetTimestamp()-ts,0);}
                else{
                    ulong off=eoff[i];uint size=elen[i];
                    if(off>(ulong)bd.Length||size>(ulong)bd.Length-off||off%512!=0||size%512!=0)throw new UnauthorizedAccessException();
                    if(k==4){long ts=System.Diagnostics.Stopwatch.GetTimestamp();bd.Write((long)off,payload.AsSpan(dataPos[i],(int)size));NoteBlkOp(4,System.Diagnostics.Stopwatch.GetTimestamp()-ts,size);}
                    else{long ts=System.Diagnostics.Stopwatch.GetTimestamp();bd.Read((long)off,frame.AsSpan(outPos+8,(int)size));NoteBlkOp(k,System.Diagnostics.Stopwatch.GetTimestamp()-ts,size);dataLen=(int)size;}
                }
            }catch(Exception ex)when(ex is IOException or UnauthorizedAccessException or ArgumentException){st=13;dataLen=0;}
            BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(outPos),st);BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(outPos+4),(uint)dataLen);outPos+=8+dataLen;
            i++;
        }
        return outPos;
    }
    void WriteReply(Stream output,byte[] requestHeader,ReadOnlySpan<byte> payload,uint status){
        BinaryPrimitives.WriteUInt32LittleEndian(requestHeader.AsSpan(28),(uint)payload.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(requestHeader.AsSpan(44),status);
        if(output is ResourceRing transport){transport.WriteFrame(requestHeader,payload);return;}
        byte[] frame=ArrayPool<byte>.Shared.Rent(48+payload.Length);
        try{
            requestHeader.CopyTo(frame,0);
            payload.CopyTo(frame.AsSpan(48));
            output.Write(frame,0,48+payload.Length);
        }finally{ArrayPool<byte>.Shared.Return(frame);}
    }
    // Frame-length admission happens here, before the owner sees bytes; the owner still
    // validates every field and never echoes rejected input.
    bool EventLength(ushort op,int len)=>op switch{
        EventWire.Hello=>len==3,EventWire.Poll=>len==1,EventWire.Batch=>len>=EventWire.HeaderBytes&&len<=EventWire.BatchBytes,
        EventWire.Ack or EventWire.Report=>len is >0 and <=EventWire.ReportBytes,EventWire.Warn=>len==4,
        EventWire.End=>len==12||len==20+8*(int)cpus,_=>false};
    internal byte[] Dispatch(ushort op,ulong off,uint size,byte[] bytes){
        if(op is >=ReplayWire.Open and <=ReplayWire.Seal){
            if(replay==null||off!=0||size!=0)throw new UnauthorizedAccessException();
            return replay(op,bytes,ReplayResource);
        }
        if(replay!=null&&op!=1&&op is not (LiveWire.Prepare or LiveWire.Ready))throw new UnauthorizedAccessException();
        if(op is 8 or 9 or 14 or 16){if(network==null||off!=0||size!=0)throw new UnauthorizedAccessException();
            if(op==8){switch(network.Offer(bytes)){case NetworkBackend.Admission.Accepted:return [];case NetworkBackend.Admission.Busy:return [NetworkBackend.Retry];}}
            else if(op==16){
                int accepted=network.OfferBatch(bytes),frames=0;
                if(accepted<0){for(int p=0;p<bytes.Length;frames++)p+=2+BinaryPrimitives.ReadUInt16LittleEndian(bytes.AsSpan(p));Interlocked.Increment(ref Denied);accepted=frames;} // link down consumes the whole batch, as op 8 does
                var reply=new byte[2];BinaryPrimitives.WriteUInt16LittleEndian(reply,(ushort)accepted);return reply;
            }
            else if(op==9){if(bytes.Length!=0)throw new UnauthorizedAccessException();if(network.Poll(out var frame))return frame;}
            else{if(bytes.Length!=0)throw new UnauthorizedAccessException();if(network.PollBatch(out var batch))return batch;}
            // Running guest still has an adapter: link-down is a consumed TX/empty RX, not a fatal RPC error.
            Interlocked.Increment(ref Denied);return [];
        }
        if(op==VsockDevice.DockerRelayOp){
            if(docker==null||off!=0||size!=0||bytes.Length is <17 or >16401)throw new UnauthorizedAccessException();
            return docker(bytes);
        }
        if(op==6&&engineShare!=null&&off==0&&size==0&&bytes.Length is >=7 and <=(int)NinePShare.MaxMsize)
            return engineShare(bytes);
        // 9P data path: NinePShare serialises itself on its own gate and fails closed (EACCES) once revoke
        // disposes it, so only the revoke flag snapshot is needed here; share I/O never runs under grants.
        if(op==6&&share!=null&&off==0&&size==0&&bytes.Length<=NinePShare.MaxMsize){
            if(Volatile.Read(ref shareRevoked)){if(bytes.Length<7)throw new UnauthorizedAccessException();byte[] err=[11,0,0,0,7,bytes[5],bytes[6],13,0,0,0];Interlocked.Increment(ref Denied);return err;}
            return share.Serve(bytes);
        }
        // The worker pulls requests on a private resource channel. Guest traffic stays on op 7.
        if(op>=LiveWire.Poll&&op<=LiveWire.Ready&&off==0&&size==0){
            if(hot==null||bytes.Length>LiveWire.MaxFrame){Interlocked.Increment(ref Denied);throw new UnauthorizedAccessException();}
            return hot(op,bytes);
        }
        if(op==WaylandResource.Op){
            if(wayland==null||!WaylandResource.Valid(off,size,bytes.Length))throw new UnauthorizedAccessException();
            return wayland(off,size,bytes);
        }
        if(op==AudioResource.Op){
            if(audio==null||!AudioResource.Valid(off,size,bytes.Length))throw new UnauthorizedAccessException();
            return audio(off,size,bytes);
        }
        if(op==VirglResource.Op){
            if(virgl==null||!VirglResource.Valid(off,size,bytes.Length))throw new UnauthorizedAccessException();
            return virgl(off,size,bytes);
        }
        // P7 telemetry is owner-to-broker only. It never travels through guest control, a
        // guest syscall, or a caller-supplied handle; malformed frames stay generic denials.
        if(op>=EventWire.Hello&&op<=EventWire.End&&off==0&&size==0){
            if(events==null||!EventLength(op,bytes.Length))throw new UnauthorizedAccessException();
            try{return events(op,bytes);}
            catch(Exception ex)when(ex is InvalidDataException or System.Text.Json.JsonException){throw new UnauthorizedAccessException();}
        }
        lock(grants)return DispatchLocked(op,off,size,bytes);
    }
    byte[] ReplayResource(ushort op,ulong off,uint size,byte[] bytes){
        lock(grants)return DispatchLocked(op,off,size,bytes);
    }
    byte[] DispatchLocked(ushort op,ulong off,uint size,byte[] bytes){
        if(op==10&&off==0&&size==0&&bytes.Length==0){var r=new byte[4];BinaryPrimitives.WriteInt32LittleEndian(r,Volatile.Read(ref geometry));return r;}
        if(op==11&&off==0&&size==0&&bytes.Length==24){var sink=Observe;if(sink==null)return [0];sink(bytes);return [1];}
        if(op==1&&bytes.Length==0&&off==0&&size==0){var r=new byte[virgl==null||replay!=null?26:VirglResource.AvailabilityIndex+1];if(r.Length>VirglResource.AvailabilityIndex)r[VirglResource.AvailabilityIndex]=1;BinaryPrimitives.WriteInt64LittleEndian(r,ro?.Length??0);BinaryPrimitives.WriteInt64LittleEndian(r.AsSpan(8),rw?.Length??0);r[16]=(byte)((share==null||shareRevoked?0:1)|(engineShare==null?0:docker==null?VsockDevice.IsolatedShareLimitBit:VsockDevice.DockerLimitBit));r[17]=(byte)(network?.Enabled==true?(network.Jumbo?3:1):0);r[18]=(byte)(Observe==null?0:1);r[19]=(byte)(hostCmd==null||hostCmdRevoked?0:1);r[20]=(byte)(shm==null||shmRevoked?0:1);r[21]=(byte)Math.Clamp(cpus,1U,8U);r[22]=(byte)(compute==null||computeRevoked?0:1);r[23]=(byte)((hot==null?0:1)|(events==null?0:EventWire.LimitFlag)|(replay==null?0:ReplayWire.LimitFlag));r[WaylandResource.AvailabilityIndex]=(byte)(wayland==null?0:1);r[AudioResource.AvailabilityIndex]=(byte)(audio==null?0:1);return r;}
        if(op is 2 or 3 or 4){IBlock d=(op==2?ro:rw)??throw new UnauthorizedAccessException();if(off>(ulong)d.Length||size>(ulong)d.Length-off||off%512!=0||size%512!=0||size>Max||bytes.Length!=(op==4?size:0))throw new UnauthorizedAccessException();if(op==4){d.Write((long)off,bytes);return [];}var r=new byte[size];d.Read((long)off,r);return r;}
        if(op==5&&rw!=null&&bytes.Length==0&&off==0&&size==0){rw.Flush();return [];}
        if(op==7&&off==0&&size==0&&bytes.Length<=256*1024)return control(bytes);
        if(op==12&&off==0&&size==0&&bytes.Length<=256*1024){if(hostCmd==null||hostCmdRevoked){Interlocked.Increment(ref Denied);throw new UnauthorizedAccessException();}return hostCmd(bytes);}
        if(op==13&&off==0&&size==0&&bytes.Length<=256*1024){if(shm==null||shmRevoked){Interlocked.Increment(ref Denied);throw new UnauthorizedAccessException();}return shm(bytes);}
        if(op==17&&off==0&&size==0&&bytes.Length<=256*1024){if(compute==null||computeRevoked){Interlocked.Increment(ref Denied);throw new UnauthorizedAccessException();}return compute(bytes);}
        throw new UnauthorizedAccessException();
    }
}
