// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.MemoryMappedFiles;
using System.Threading.Channels;
namespace Chrix.Devices;

internal delegate byte[] SpanRpc(ReadOnlySpan<byte> payload);

internal sealed class EthernetDevice(Func<byte[],byte[]> submit,Func<byte[]> receive,Func<byte[]>? receiveBatch=null,Func<byte[],byte[]>? submitBatch=null,SpanRpc? submitBatchSpan=null):Virtio(1,2,1u<<5)
{
    static readonly byte[] Mac=[2,0,0,0,3,1];
    static readonly long BackoffTicks=Math.Max(1L,Stopwatch.Frequency/5000); // ~0.2 ms sub-ms backoff
    // TX batch (op 16): one RPC carries up to MaxTxBatch frames packed as [u16 len][frame]; the reply
    // is the u16 count of the in-order prefix the backend admitted. Unadmitted chains are rewound to
    // the avail ring (never completed), so a Busy ring cannot duplicate or drop a frame.
    internal const int MaxTxBatch=64,MaxTxBatchBytes=MaxTxBatch*(2+1518);
    readonly List<Chain> txChains=new(MaxTxBatch);
    readonly byte[] txScratch=new byte[1530],rxScratch=new byte[12+1518];byte[] txPacked=new byte[MaxTxBatchBytes];
    byte[]? frame,rxBatchBlob;int rxBatchPos;long nextCheck,nextTx;internal long Sent,Received,TxBatches,TxMaxBatch;
    internal override void Pump(Dma mem,(ulong p,ulong size)[] rings){
        if(submitBatch==null&&submitBatchSpan==null){base.Pump(mem,rings);return;}
        if(!Configured)return;
        PumpQueue(mem,rings,0);
        PumpTx(mem,rings);
    }
    void PumpTx(Dma mem,(ulong p,ulong size)[] rings){
        var q=Q[1];if(!q.Ready)return;
        for(int round=0;round<4;round++){ // same 128-chain bound per pump as the per-frame path
            long now=Stopwatch.GetTimestamp();if(now<nextTx)return;
            txChains.Clear();int pos=0;
            try{
                while(txChains.Count<MaxTxBatch){
                    var c=q.Claim(mem,rings);if(c==null)break;
                    txChains.Add(c);
                    if(c.Count(true)!=0)throw new InvalidDataException("network TX direction");
                    int n=c.Count(false);if(n<26||n>1530)throw new InvalidDataException("network TX envelope");
                    c.ReadInto(txScratch,0);
                    if(txScratch[0]!=0||txScratch[1]!=0||!txScratch.AsSpan(18,6).SequenceEqual(Mac))throw new InvalidDataException("network TX envelope");
                    BinaryPrimitives.WriteUInt16LittleEndian(txPacked.AsSpan(pos),(ushort)(n-12));
                    Buffer.BlockCopy(txScratch,12,txPacked,pos+2,n-12);pos+=n-10;
                }
            }catch{q.Next=unchecked((ushort)(q.Next-txChains.Count));txChains.Clear();throw;}
            int count=txChains.Count;if(count==0)return;
            int accepted;
            try{
                var reply=submitBatchSpan!=null?submitBatchSpan(txPacked.AsSpan(0,pos)):submitBatch!(txPacked.AsSpan(0,pos).ToArray());
                if(reply.Length!=2)throw new InvalidDataException("network TX batch reply");
                accepted=BinaryPrimitives.ReadUInt16LittleEndian(reply);
                if(accepted>count)throw new InvalidDataException("network TX batch reply count");
            }catch{q.Next=unchecked((ushort)(q.Next-count));txChains.Clear();throw;}
            q.Next=unchecked((ushort)(q.Next-(count-accepted)));
            for(int i=0;i<accepted;i++){q.CompleteClaimed(mem,txChains[i],0);Completions++;Sent++;}
            if(accepted>0&&(mem.U16(q.Avail)&1)==0)Volatile.Write(ref Irq,Irq|1u);
            TxBatches++;if(count>TxMaxBatch)TxMaxBatch=count;
            txChains.Clear();
            if(accepted<count){nextTx=now+BackoffTicks;return;}
            if(count<MaxTxBatch)return;
        }
    }
    protected override uint Config(uint off,int width){uint n=0;for(int i=0;i<width&&off+i<Mac.Length;i++)n|=(uint)Mac[off+i]<<(8*i);return n;}
    internal override void ResetDevice(){frame=null;rxBatchBlob=null;rxBatchPos=0;nextCheck=nextTx=0;}
    bool EnsureRxBatch(){
        if(rxBatchBlob!=null&&rxBatchPos<rxBatchBlob.Length)return true;
        long now=Stopwatch.GetTimestamp();if(now<nextCheck)return false;
        var blob=receiveBatch!();
        if(blob.Length==0){nextCheck=Stopwatch.GetTimestamp()+BackoffTicks;return false;}
        int pos=0;
        while(pos+2<=blob.Length){
            int len=BinaryPrimitives.ReadUInt16LittleEndian(blob.AsSpan(pos,2));
            pos+=2;
            if(len is <14 or >1518||pos+len>blob.Length)throw new InvalidDataException("network RX batch length");
            pos+=len;
        }
        if(pos!=blob.Length)throw new InvalidDataException("network RX batch trailing bytes");
        rxBatchBlob=blob;rxBatchPos=0;
        return true;
    }
    protected override int? Handle(int index,Chain c){
        if(index==1){long now=Stopwatch.GetTimestamp();if(now<nextTx)return null;
            if(c.Count(true)!=0)throw new InvalidDataException("network TX direction");var b=c.Read();if(b.Length<26||b.Length>1530||b[0]!=0||b[1]!=0||!b.AsSpan(18,6).SequenceEqual(Mac))throw new InvalidDataException("network TX envelope");
            var result=submit(b[12..]);if(result is [NetworkBackend.Retry]){nextTx=now+BackoffTicks;return null;} // keep this descriptor; no duplicate admission
            if(result.Length!=0)throw new InvalidDataException("network TX reply");Sent++;return 0;}
        if(c.Count(false)!=0||c.Count(true)<26)throw new InvalidDataException("network RX direction");
        if(receiveBatch!=null&&frame==null){
            if(!EnsureRxBatch())return null;
            int len=BinaryPrimitives.ReadUInt16LittleEndian(rxBatchBlob.AsSpan(rxBatchPos,2));
            int retLen=12+len;
            if(c.Count(true)<retLen)throw new InvalidDataException("network RX short buffer");
            Buffer.BlockCopy(rxBatchBlob!,rxBatchPos+2,rxScratch,12,len);
            c.Write(rxScratch,0,retLen);
            rxBatchPos+=2+len;
            if(rxBatchPos>=rxBatchBlob!.Length){rxBatchBlob=null;rxBatchPos=0;}
            Received++;return retLen;
        }
        if(frame==null){
            long now=Stopwatch.GetTimestamp();if(now<nextCheck)return null;
            var single=receive();
            if(single.Length==0){nextCheck=Stopwatch.GetTimestamp()+BackoffTicks;return null;}
            if(single.Length is <14 or >1518)throw new InvalidDataException("network RX length");
            frame=single;
        }
        int singleLen=12+frame.Length;
        if(c.Count(true)<singleLen)throw new InvalidDataException("network RX short buffer");
        Buffer.BlockCopy(frame,0,rxScratch,12,frame.Length);
        c.Write(rxScratch,0,singleLen);
        frame=null;Received++;return singleLen;
    }
}
internal sealed class NetworkBackend:IDisposable
{
    // One backend object = one non-renewable grant generation in one ResourceSession.
    // Both mailboxes (or SHM SPSC dual-ring), the child and the cancellation token belong exclusively to it.
    internal const byte Retry=1;
    internal enum Admission { Accepted, Busy, Retired }
    const int GraceMs=2000, CloseMs=3500;
    const uint ShmMagic=0x43484E54u, ShmVersion=1u, ShmFlagClosed=1u;
    const int ShmHeaderSize=4096, ShmRingSize=2*1024*1024, ShmRingMask=ShmRingSize-1, ShmTotalSize=ShmHeaderSize+2*ShmRingSize;
    static readonly byte[] SourceMac=[2,0,0,0,3,1];
    readonly Process proc;
    readonly Channel<byte[]>? inbound,outbound;
    readonly CancellationTokenSource stop=new();readonly object gate=new();
    readonly Task tx,rx;Task? closing;readonly int maxInFlight;int inFlight; // includes frames currently in the pipe write
    readonly MemoryMappedFile? shmFile;
    readonly MemoryMappedViewAccessor? shmView;
    readonly EventWaitHandle? txEvent,rxEvent;
    readonly byte[] shmHdrBuf=new byte[4];
    readonly byte[] shmTxScratch=new byte[4+1518];
    readonly byte[] shmTxPackBuf=new byte[EthernetDevice.MaxTxBatch*(4+1518)];
    readonly byte[] shmRxPackBuf=new byte[96*1024];
    bool shmActive;
    internal bool FastMode{get;}
    internal string TransportMode{get;}
    internal NetworkBackend(string exe,IEnumerable<string> forwards,bool fastMode=false,string? winTunDll=null,string? winTunAdapter=null){
        FastMode=fastMode;
        bool useShm=fastMode&&OperatingSystem.IsWindows()&&Path.GetFileName(exe).Equals("chrix-net.exe",StringComparison.OrdinalIgnoreCase);
        string shmTag="";
        if(useShm){
            shmTag=Guid.NewGuid().ToString("N")[..16];
            shmFile=MemoryMappedFile.CreateNew("Local\\chrix-net-shm-"+shmTag,ShmTotalSize,MemoryMappedFileAccess.ReadWrite);
            shmView=shmFile.CreateViewAccessor(0,ShmTotalSize,MemoryMappedFileAccess.ReadWrite);
            shmView.Write(0,ShmMagic);shmView.Write(4,ShmVersion);shmView.Write(8,(uint)ShmRingSize);shmView.Write(12,0u);shmView.Write(16,0u);
            shmView.Write(64,0u);shmView.Write(128,0u);shmView.Write(192,0u);shmView.Write(256,0u);
            Interlocked.MemoryBarrier();
            txEvent=new EventWaitHandle(false,EventResetMode.AutoReset,"Local\\chrix-net-tx-"+shmTag);
            rxEvent=new EventWaitHandle(false,EventResetMode.AutoReset,"Local\\chrix-net-rx-"+shmTag);
            shmActive=true;
        }
        var start=new ProcessStartInfo(Path.GetFullPath(exe)){UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardOutput=true};
        if(fastMode)start.ArgumentList.Add("--fast");
        if(shmActive){start.ArgumentList.Add("--shm-ring");start.ArgumentList.Add(shmTag);}
        if(!string.IsNullOrWhiteSpace(winTunDll)){
            start.ArgumentList.Add("--wintun-dll");start.ArgumentList.Add(Path.GetFullPath(winTunDll));
            if(!string.IsNullOrWhiteSpace(winTunAdapter)){start.ArgumentList.Add("--wintun-adapter");start.ArgumentList.Add(winTunAdapter);}
        }
        foreach(string f in forwards)start.ArgumentList.Add(f);
        try{
            proc=Process.Start(start)??throw new IOException("network helper did not start");
            if(shmActive){
                string? ready=proc.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(10)).GetAwaiter().GetResult();
                if(!string.Equals(ready?.Trim(),"SHM_READY",StringComparison.Ordinal))
                    throw new IOException("network helper failed SHM dual-ring handshake");
                TransportMode=!string.IsNullOrWhiteSpace(winTunDll)?"shm-wintun":"shm-fast";
                tx=proc.WaitForExitAsync(stop.Token);
                rx=Task.CompletedTask;
                _=tx.ContinueWith(_=>{BeginClose();},TaskScheduler.Default);
                return;
            }
        }catch{
            shmView?.Dispose();shmFile?.Dispose();txEvent?.Dispose();rxEvent?.Dispose();
            throw;
        }
        TransportMode=fastMode?"pipe-fast":"pipe-baseline";
        maxInFlight=fastMode?64:1;
        inbound=Channel.CreateBounded<byte[]>(fastMode?512:128);
        outbound=Channel.CreateBounded<byte[]>(maxInFlight);
        tx=Task.Run(Transmit);rx=Task.Run(Receive);
        _=Task.WhenAny(tx,rx).ContinueWith(_=>{BeginClose();},TaskScheduler.Default); // either pipe ending retires this generation
    }
    bool Live=>closing==null&&(shmActive?(!proc.HasExited&&(shmView!.ReadUInt32(12)&ShmFlagClosed)==0):(!tx.IsCompleted&&!rx.IsCompleted));
    internal bool Enabled {get{lock(gate)return Live;}}
    void WriteRingBytes(long ringBase,uint pos,byte[] src,int count){
        int off=(int)(pos&ShmRingMask);
        int first=Math.Min(count,ShmRingSize-off);
        shmView!.WriteArray(ringBase+off,src,0,first);
        if(first<count)shmView.WriteArray(ringBase,src,first,count-first);
    }
    void ReadRingBytes(long ringBase,uint pos,byte[] dst,int dstOffset,int count){
        int off=(int)(pos&ShmRingMask);
        int first=Math.Min(count,ShmRingSize-off);
        shmView!.ReadArray(ringBase+off,dst,dstOffset,first);
        if(first<count)shmView.ReadArray(ringBase,dst,dstOffset+first,count-first);
    }
    void ReadRingBytes(long ringBase,uint pos,byte[] dst,int count)=>ReadRingBytes(ringBase,pos,dst,0,count);
    internal Admission Offer(byte[] b){
        if(b.Length is <14 or >1518||!b.AsSpan(6,6).SequenceEqual(SourceMac))throw new UnauthorizedAccessException("invalid ethernet source/frame");
        lock(gate){if(!Live)return Admission.Retired;
            if(shmActive){
                uint w=shmView!.ReadUInt32(64);
                Interlocked.MemoryBarrier();
                uint r=shmView.ReadUInt32(128);
                uint used=unchecked(w-r);
                uint free=(uint)(ShmRingSize-1)-used;
                uint need=(uint)(4+b.Length);
                if(free<need)return Admission.Busy;
                BinaryPrimitives.WriteUInt32BigEndian(shmTxScratch,(uint)b.Length);
                Buffer.BlockCopy(b,0,shmTxScratch,4,b.Length);
                WriteRingBytes(ShmHeaderSize,w,shmTxScratch,(int)need);
                Interlocked.MemoryBarrier();
                shmView.Write(64,unchecked(w+need));
                Interlocked.MemoryBarrier();
                txEvent!.Set();
                return Admission.Accepted;
            }
            if(inFlight>=maxInFlight)return Admission.Busy;
            var packet=new byte[4+b.Length];BinaryPrimitives.WriteUInt32BigEndian(packet,(uint)b.Length);b.CopyTo(packet,4);
            if(!outbound!.Writer.TryWrite(packet))throw new IOException("network TX mailbox closed");inFlight++;return Admission.Accepted;}
    }
    // Op 16 TX batch: [u16 len][frame]* with at most EthernetDevice.MaxTxBatch frames. Every frame is
    // validated before any is admitted (a malformed batch is rejected whole); admission is an in-order
    // prefix. Returns the admitted count, or -1 once this grant generation is retired (revoked/closed).
    internal int OfferBatch(byte[] packed){
        if(packed.Length is 0 or >EthernetDevice.MaxTxBatchBytes)throw new UnauthorizedAccessException("invalid TX batch size");
        int count=0;
        for(int p=0;p<packed.Length;){
            if(p+2>packed.Length)throw new UnauthorizedAccessException("short TX batch entry");
            int n=BinaryPrimitives.ReadUInt16LittleEndian(packed.AsSpan(p));p+=2;
            if(n is <14 or >1518||n>packed.Length-p||!packed.AsSpan(p+6,6).SequenceEqual(SourceMac))throw new UnauthorizedAccessException("invalid ethernet source/frame");
            p+=n;if(++count>EthernetDevice.MaxTxBatch)throw new UnauthorizedAccessException("TX batch count");
        }
        lock(gate){if(!Live)return -1;
            int accepted=0,pos=0;
            if(shmActive){
                uint w=shmView!.ReadUInt32(64);
                Interlocked.MemoryBarrier();
                uint r=shmView.ReadUInt32(128);
                uint free=(uint)(ShmRingSize-1)-unchecked(w-r);
                int packPos=0;
                while(pos<packed.Length){
                    int n=BinaryPrimitives.ReadUInt16LittleEndian(packed.AsSpan(pos));uint need=(uint)(4+n);
                    if(free<need)break;
                    BinaryPrimitives.WriteUInt32BigEndian(shmTxPackBuf.AsSpan(packPos,4),(uint)n);
                    Buffer.BlockCopy(packed,pos+2,shmTxPackBuf,packPos+4,n);
                    packPos+=(int)need;free-=need;pos+=2+n;accepted++;
                }
                if(accepted>0){
                    WriteRingBytes(ShmHeaderSize,w,shmTxPackBuf,packPos);
                    Interlocked.MemoryBarrier();
                    shmView.Write(64,unchecked(w+(uint)packPos));
                    Interlocked.MemoryBarrier();
                    txEvent!.Set();
                }
                return accepted;
            }
            while(pos<packed.Length&&inFlight<maxInFlight){
                int n=BinaryPrimitives.ReadUInt16LittleEndian(packed.AsSpan(pos));
                var packet=new byte[4+n];BinaryPrimitives.WriteUInt32BigEndian(packet,(uint)n);Buffer.BlockCopy(packed,pos+2,packet,4,n);
                if(!outbound!.Writer.TryWrite(packet))throw new IOException("network TX mailbox closed");
                inFlight++;pos+=2+n;accepted++;
            }
            return accepted;
        }
    }
    internal bool Poll(out byte[] bytes){lock(gate){bytes=[];if(!Live)return false;
        if(shmActive){
            uint w=shmView!.ReadUInt32(192);
            Interlocked.MemoryBarrier();
            uint r=shmView.ReadUInt32(256);
            uint avail=unchecked(w-r);
            if(avail<4)return true;
            const long rxBase=ShmHeaderSize+ShmRingSize;
            ReadRingBytes(rxBase,r,shmHdrBuf,4);
            uint n=BinaryPrimitives.ReadUInt32BigEndian(shmHdrBuf);
            if(n is <14 or >1518){BeginClose();return false;}
            if(avail<4u+n)return true;
            var frame=new byte[n];
            ReadRingBytes(rxBase,unchecked(r+4u),frame,(int)n);
            Interlocked.MemoryBarrier();
            shmView.Write(256,unchecked(r+4u+n));
            Interlocked.MemoryBarrier();
            if(avail>=(uint)(ShmRingSize>>1))rxEvent!.Set();
            bytes=frame;
            return true;
        }
        if(inbound!.Reader.TryRead(out var pipeFrame))bytes=pipeFrame;return true;}}
    internal bool PollBatch(out byte[] packed,int maxFrames=32,int maxBytes=64*1024){
        lock(gate){
            packed=[];
            if(!Live)return false;
            if(shmActive){
                uint w=shmView!.ReadUInt32(192);
                Interlocked.MemoryBarrier();
                uint r=shmView.ReadUInt32(256);
                uint initAvail=unchecked(w-r);
                if(initAvail<4)return true;
                const long rxBase=ShmHeaderSize+ShmRingSize;
                int cap=Math.Min(maxBytes,shmRxPackBuf.Length);
                int outPos=0,frames=0;
                uint curR=r;
                while(frames<maxFrames){
                    uint avail=unchecked(w-curR);
                    if(avail<4)break;
                    ReadRingBytes(rxBase,curR,shmHdrBuf,0,4);
                    uint n=BinaryPrimitives.ReadUInt32BigEndian(shmHdrBuf);
                    if(n is <14 or >1518){BeginClose();return false;}
                    if(avail<4u+n)break;
                    if(outPos+2+(int)n>cap)break;
                    BinaryPrimitives.WriteUInt16LittleEndian(shmRxPackBuf.AsSpan(outPos,2),(ushort)n);
                    ReadRingBytes(rxBase,unchecked(curR+4u),shmRxPackBuf,outPos+2,(int)n);
                    outPos+=2+(int)n;
                    curR=unchecked(curR+4u+n);
                    frames++;
                }
                if(frames>0){
                    Interlocked.MemoryBarrier();
                    shmView.Write(256,curR);
                    Interlocked.MemoryBarrier();
                    if(initAvail>=(uint)(ShmRingSize>>1))rxEvent!.Set();
                    packed=shmRxPackBuf.AsSpan(0,outPos).ToArray();
                }
                return true;
            }
            if(!inbound!.Reader.TryRead(out var first))return true;
            using var pms=new MemoryStream(Math.Min(maxBytes,4096));
            Span<byte> plen=stackalloc byte[2];
            BinaryPrimitives.WriteUInt16LittleEndian(plen,(ushort)first.Length);
            pms.Write(plen);pms.Write(first);
            int pframes=1;
            while(pframes<maxFrames&&pms.Length+2+1518<=maxBytes&&inbound.Reader.TryRead(out var next)){
                BinaryPrimitives.WriteUInt16LittleEndian(plen,(ushort)next.Length);
                pms.Write(plen);pms.Write(next);
                pframes++;
            }
            packed=pms.ToArray();
            return true;
        }
    }
    async Task Transmit(){
        try{using var stream=proc.StandardInput.BaseStream;await foreach(var packet in outbound!.Reader.ReadAllAsync(stop.Token)){
            lock(gate){if(closing!=null)break;} // claimed before cutoff: at most this one write may be in flight
            await stream.WriteAsync(packet,stop.Token);
            if(!FastMode||!outbound.Reader.TryPeek(out _))await stream.FlushAsync(stop.Token);
            lock(gate){inFlight--;}
        }}catch(Exception e)when(e is IOException or OperationCanceledException or ObjectDisposedException){}
    }
    async Task Receive(){
        try{using var stream=proc.StandardOutput.BaseStream;var h=new byte[4];while(!stop.IsCancellationRequested){await stream.ReadExactlyAsync(h,stop.Token);uint n=BinaryPrimitives.ReadUInt32BigEndian(h);
            if(n is <14 or >1518)throw new IOException("helper frame length");var b=new byte[n];await stream.ReadExactlyAsync(b,stop.Token);
            await inbound!.Writer.WriteAsync(b,stop.Token);}}
        catch(Exception e)when(e is IOException or OperationCanceledException or ObjectDisposedException){}finally{inbound!.Writer.TryComplete();}
    }
    Task BeginClose(){lock(gate){if(closing!=null)return closing;if(shmActive&&shmView!=null){try{shmView.Write(12,ShmFlagClosed);Interlocked.MemoryBarrier();txEvent?.Set();rxEvent?.Set();}catch{}}return closing=Task.Run(Drain).WaitAsync(TimeSpan.FromMilliseconds(CloseMs));}}
    async Task Drain(){
        // The pump owns stdin/EOF. Closing its StreamWriter from the control thread could
        // flush behind a blocked Write. Exiting the child also wakes non-cancellable OS pipe I/O.
        var cancel=stop.CancelAsync();outbound?.Writer.TryComplete();
        if(shmActive){try{proc.StandardInput.Close();}catch{}}
        var exited=proc.WaitForExitAsync();
        try{if(await Task.WhenAny(exited,Task.Delay(GraceMs))!=exited){try{proc.Kill();}catch(InvalidOperationException)when(proc.HasExited){}}}
        finally{try{await Task.WhenAll(tx.ContinueWith(_=>{}),rx.ContinueWith(_=>{}),cancel,exited);}
            finally{
                if(inbound!=null)while(inbound.Reader.TryRead(out _)){}
                if(outbound!=null)while(outbound.Reader.TryRead(out _)){}
                shmView?.Dispose();shmFile?.Dispose();txEvent?.Dispose();rxEvent?.Dispose();
                proc.Dispose();stop.Dispose();}}
    }
    public void Dispose(){
        // Publish the cutoff first; simultaneous revoke/normal dispose join the SAME reaper.
        // Never acknowledge success on timeout. The retired grant stays closed even if OS cleanup is late.
        try{BeginClose().GetAwaiter().GetResult();}
        catch(TimeoutException e){throw new IOException("network helper exit/drain deadline",e);}
        catch(System.ComponentModel.Win32Exception e){throw new IOException("network helper could not be reaped",e);}
    }
}
