// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.MemoryMappedFiles;
using System.Threading.Channels;
namespace Chrix.Devices;

internal delegate byte[] SpanRpc(ReadOnlySpan<byte> payload);

internal sealed class EthernetDevice(Func<byte[],byte[]> submit,Func<byte[]> receive,Func<byte[]>? receiveBatch=null,Func<byte[],byte[]>? submitBatch=null,SpanRpc? submitBatchSpan=null,Func<uint>? getWakeSeq=null,Func<uint>? pollWakeSeq=null,bool jumbo=false):Virtio(1,2,(1u<<5)|(jumbo?NetOffload.Features:0))
{
    // Frame counts exclude the 12-byte virtio header and batch length prefixes.
    internal Action<int>? RxDelivered, TxAccepted;
    static ReadOnlySpan<byte> Mac=>NetOffload.Mac;
    static readonly long BackoffTicks=Math.Max(1L,Stopwatch.Frequency/5000); // ~0.2 ms backoff; bypassed immediately on RX doorbell
    // TX batch (op 16): [u16 len][payload] up to the frame and byte limits. The reply
    // is the u16 count of the in-order prefix the backend admitted. Unadmitted chains are rewound to
    // the avail ring (never completed), so a Busy ring cannot duplicate or drop a frame.
    internal const int MaxTxBatch=64,MaxTxBatchBytes=MaxTxBatch*(2+1518);
    readonly List<Chain> txChains=new(MaxTxBatch);
    internal const int JumboTxBatchBytes=256*1024;
    readonly byte[] txScratch=new byte[jumbo?0:1530],rxScratch=new byte[12+1518];
    readonly byte[] txPacked=new byte[jumbo?JumboTxBatchBytes:MaxTxBatchBytes];
    int rxSegmentOffset;
    int MaxRxEntry=>2+(jumbo?ushort.MaxValue:1518);
    byte[]? frame,rxBatchBlob;int rxBatchPos;long nextCheck,nextTx;uint lastWakeSeq;internal long Sent,Received,TxBatches,TxMaxBatch;
    protected override bool ValidFeatures(uint low)=>
        ((low&NetOffload.HostTso4)==0||(low&NetOffload.Csum)!=0)&&
        ((low&NetOffload.GuestTso4)==0||(low&NetOffload.GuestCsum)!=0);
    internal bool HasPendingWake=>getWakeSeq!=null&&getWakeSeq()!=Volatile.Read(ref lastWakeSeq);
    internal override void Pump(Dma mem,(ulong p,ulong size)[] rings){
        if(submitBatch==null&&submitBatchSpan==null){base.Pump(mem,rings);return;}
        if(!Configured)return;
        PumpQueue(mem,rings,0);
        PumpTx(mem,rings);
        if(HasPendingWake)PumpQueue(mem,rings,0);
    }
    int ReadTx(Chain c,byte[] dst,int at){
        if(c.Count(true)!=0)throw new InvalidDataException("network TX direction");
        int n=c.Count(false);
        if(n<26||n>(jumbo?ushort.MaxValue:1530))throw new InvalidDataException("network TX envelope");
        c.ReadInto(dst,at);
        var packet=dst.AsSpan(at,n);
        if(!packet.Slice(18,6).SequenceEqual(Mac))throw new InvalidDataException("network TX source");
        if(jumbo){
            if(!NetOffload.PrepareTx(packet,DriverFeatures))throw new InvalidDataException("network TX offload");
        }else if(packet[0]!=0||packet[1]!=0)throw new InvalidDataException("network TX envelope");
        return n;
    }
    void PumpTx(Dma mem,(ulong p,ulong size)[] rings){
        var q=Q[1];if(!q.Ready)return;
        for(int round=0;round<4;round++){
            long now=Stopwatch.GetTimestamp();if(now<nextTx)return;
            txChains.Clear();int pos=0;bool byteLimit=false;
            try{
                while(txChains.Count<MaxTxBatch){
                    var c=q.Claim(mem,rings);if(c==null)break;
                    // Rewind the last claim if the next packet needs a fresh batch.
                    if(jumbo&&txChains.Count>0&&c.Count(false)>txPacked.Length-pos-2){q.Next--;byteLimit=true;break;}
                    txChains.Add(c);
                    // On v2 the guest layout matches the RPC payload: DMA straight into the batch.
                    int len=jumbo?ReadTx(c,txPacked,pos+2):ReadTx(c,txScratch,0)-12;
                    BinaryPrimitives.WriteUInt16LittleEndian(txPacked.AsSpan(pos),(ushort)len);
                    if(!jumbo)Buffer.BlockCopy(txScratch,12,txPacked,pos+2,len);
                    pos+=2+len;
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
            if(accepted>0 && TxAccepted is { } account){
                int end=0;
                for(int i=0;i<accepted;i++)end+=2+BinaryPrimitives.ReadUInt16LittleEndian(txPacked.AsSpan(end));
                account(end-(jumbo?14:2)*accepted);
            }
            for(int i=0;i<accepted;i++){q.CompleteClaimed(mem,txChains[i],0);Completions++;Sent++;}
            if(accepted>0){if((mem.U16(q.Avail)&1)==0)Volatile.Write(ref Irq,Irq|1u);if(pollWakeSeq==null)nextCheck=0;}
            TxBatches++;if(count>TxMaxBatch)TxMaxBatch=count;
            txChains.Clear();
            if(accepted<count){nextTx=now+BackoffTicks;return;}
            if(count<MaxTxBatch&&!byteLimit)return;
        }
    }
    protected override uint Config(uint off,int width){uint n=0;for(int i=0;i<width&&off+i<Mac.Length;i++)n|=(uint)Mac[(int)off+i]<<(8*i);return n;}
    internal override void ResetDevice(){frame=null;rxBatchBlob=null;rxBatchPos=rxSegmentOffset=0;nextCheck=nextTx=0;Volatile.Write(ref lastWakeSeq,getWakeSeq!=null?getWakeSeq():0u);}
    // Fork rebind: the new worker keeps its own network backend, SHM ring and wake event (the
    // submit/receive/wake delegates stay as constructed). Drop frames fetched from the parent's
    // backend that never reached the guest and restart backoff plus the wake-sequence baseline.
    internal void RebindAfterFork(){
        lock(Gate){
            frame=null;rxBatchBlob=null;rxBatchPos=rxSegmentOffset=0;nextCheck=nextTx=0;
            Volatile.Write(ref lastWakeSeq,getWakeSeq!=null?getWakeSeq():0u);
            txChains.Clear();
        }
    }
    bool ShouldCheckRx(){
        long now=Stopwatch.GetTimestamp();
        if(now>=nextCheck)return true;
        if(getWakeSeq==null)return false;
        uint last=Volatile.Read(ref lastWakeSeq);
        uint seq=getWakeSeq();
        if(seq!=last){Volatile.Write(ref lastWakeSeq,seq);return true;}
        if(pollWakeSeq!=null){
            seq=pollWakeSeq();
            if(seq!=last){Volatile.Write(ref lastWakeSeq,seq);return true;}
        }
        return false;
    }
    long RxBackoffTicks=>BackoffTicks;
    bool ValidRx(ReadOnlySpan<byte> b)=>jumbo?NetOffload.ValidWire(b,tx:false):b.Length is >=14 and <=1518;
    bool EnsureRxBatch(){
        if(rxBatchBlob!=null&&rxBatchPos<rxBatchBlob.Length)return true;
        if(!ShouldCheckRx())return false;
        uint preSeq=getWakeSeq!=null?getWakeSeq():0u;
        var blob=receiveBatch!();
        if(blob.Length==0){Volatile.Write(ref lastWakeSeq,preSeq);nextCheck=Stopwatch.GetTimestamp()+RxBackoffTicks;return false;}
        if(blob.Length>NetworkBackend.DefaultRxBatchBytes)throw new InvalidDataException("network RX batch size");
        int pos=0,frames=0;
        while(pos+2<=blob.Length){
            int len=BinaryPrimitives.ReadUInt16LittleEndian(blob.AsSpan(pos,2));
            pos+=2;
            if(frames>=NetworkBackend.DefaultRxBatchFrames||len>blob.Length-pos||!ValidRx(blob.AsSpan(pos,len)))throw new InvalidDataException("network RX batch entry");
            pos+=len;frames++;
        }
        if(pos!=blob.Length)throw new InvalidDataException("network RX batch trailing bytes");
        rxBatchBlob=blob;rxBatchPos=0;
        // Full batch means SHM likely still holds queued frames: stream immediately without backoff.
        // Partial batch means Broker drained the SHM ring and pre-armed rxWaiting=1: skip the redundant empty poll.
        if(pollWakeSeq!=null&&frames<NetworkBackend.DefaultRxBatchFrames&&blob.Length<NetworkBackend.DefaultRxBatchBytes-MaxRxEntry){
            Volatile.Write(ref lastWakeSeq,preSeq);
            nextCheck=Stopwatch.GetTimestamp()+RxBackoffTicks;
        }else{
            nextCheck=0;
        }
        return true;
    }
    int DeliverRx(Chain c,byte[] packet,int start,int len){
        const uint guestGso=NetOffload.GuestCsum|NetOffload.GuestTso4;
        int available=c.Count(true),next=0;
        if(!jumbo){
            Buffer.BlockCopy(packet,start,rxScratch,12,len);
            packet=rxScratch;start=0;len+=12;
        }else if(packet[start+1]!=0&&(rxSegmentOffset!=0||(DriverFeatures&guestGso)!=guestGso||available<len)){
            len=NetOffload.RxSegment(packet.AsSpan(start,len),rxSegmentOffset,rxScratch,out next);
            packet=rxScratch;start=0;
        }else{
            // No mergeable buffers: a single chain (possibly scatter/gather) holds this packet.
            packet[start+10]=1;
        }
        if(available<len)throw new InvalidDataException("network RX short buffer");
        c.Write(packet,start,len);
        rxSegmentOffset=next;
        RxDelivered?.Invoke(len-12);Received++;return len;
    }
    protected override int? Handle(int index,Chain c){
        if(index==1){long now=Stopwatch.GetTimestamp();if(now<nextTx)return null;
            var scratch=jumbo?txPacked:txScratch;
            int n=ReadTx(c,scratch,0);
            var result=submit(scratch[(jumbo?0:12)..n]);if(result is [NetworkBackend.Retry]){nextTx=now+BackoffTicks;return null;}
            if(result.Length!=0)throw new InvalidDataException("network TX reply");TxAccepted?.Invoke(n-12);Sent++;return 0;}
        if(c.Count(false)!=0||c.Count(true)<26)throw new InvalidDataException("network RX direction");
        if(receiveBatch!=null&&frame==null){
            if(!EnsureRxBatch())return null;
            int len=BinaryPrimitives.ReadUInt16LittleEndian(rxBatchBlob.AsSpan(rxBatchPos,2));
            int retLen=DeliverRx(c,rxBatchBlob!,rxBatchPos+2,len);
            if(rxSegmentOffset==0){
                rxBatchPos+=2+len;
                if(rxBatchPos>=rxBatchBlob!.Length){rxBatchBlob=null;rxBatchPos=0;}
            }
            return retLen;
        }
        if(frame==null){
            if(!ShouldCheckRx())return null;
            uint preSeq=getWakeSeq!=null?getWakeSeq():0u;
            var single=receive();
            if(single.Length==0){Volatile.Write(ref lastWakeSeq,preSeq);nextCheck=Stopwatch.GetTimestamp()+RxBackoffTicks;return null;}
            if(!ValidRx(single))throw new InvalidDataException("network RX entry");
            frame=single;nextCheck=0;
        }
        int singleLen=DeliverRx(c,frame,0,frame.Length);
        if(rxSegmentOffset==0)frame=null;
        return singleLen;
    }
}
// SHM v2 and CHRX use the same 12-byte little-endian virtio_net_hdr_v1 followed by
// Ethernet. num_buffers belongs to the guest queue, so it is zero on this wire.
internal static class NetOffload
{
    internal const uint Csum=1,GuestCsum=1u<<1,GuestTso4=1u<<7,HostTso4=1u<<11;
    internal const uint Features=Csum|GuestCsum|GuestTso4|HostTso4;
    internal static ReadOnlySpan<byte> Mac=>[2,0,0,0,3,1];
    const byte NeedsCsum=1,TcpV4=1;
    const int Header=12,Eth=14,MaxSegments=1024;
    static ushort Le(ReadOnlySpan<byte> b,int at)=>BinaryPrimitives.ReadUInt16LittleEndian(b[at..]);
    static ushort Be(ReadOnlySpan<byte> b,int at)=>BinaryPrimitives.ReadUInt16BigEndian(b[at..]);
    static void SetBe(Span<byte> b,int at,int n)=>BinaryPrimitives.WriteUInt16BigEndian(b[at..],unchecked((ushort)n));

    // Called on the worker's private copy. Linux may leave num_buffers untouched
    // without MRG_RXBUF, and hdr_len is a linearization hint without GUEST_HDRLEN.
    internal static bool PrepareTx(Span<byte> b,uint features){
        if(b.Length is <26 or >ushort.MaxValue)return false;
        b[10]=b[11]=0;
        if(b[0]!=0&&(features&Csum)==0)return false;
        if(b[1]!=0){
            if((features&HostTso4)==0||!TcpLayout(b,out int headers)||Le(b,2)<headers||Le(b,2)>b.Length-Header)return false;
            BinaryPrimitives.WriteUInt16LittleEndian(b[2..],(ushort)headers);
            return true;
        }
        return ValidSmall(b,tx:true);
    }
    // Revalidate the complete wire image independently at both trust boundaries.
    internal static bool ValidWire(ReadOnlySpan<byte> b,bool tx){
        if(b.Length is <26 or >ushort.MaxValue||Le(b,10)!=0||tx&&!b.Slice(18,6).SequenceEqual(Mac))return false;
        if(b[1]==0)return ValidSmall(b,tx);
        return TcpLayout(b,out int headers)&&Le(b,2)==headers;
    }
    static bool ValidSmall(ReadOnlySpan<byte> b,bool tx){
        if(b.Length>Header+1518||Le(b,2)!=0||Le(b,4)!=0)return false;
        int start=Le(b,6),offset=Le(b,8);
        if(b[0]==0)return start==0&&offset==0;
        // CHECKSUM_PARTIAL is protocol independent (including UDP and IPv6).
        // The helper completes it before filtering. Never permit writes into L2.
        return tx&&b[0]==NeedsCsum&&start>=Eth&&start+offset+2<=b.Length-Header;
    }
    static bool TcpLayout(ReadOnlySpan<byte> b,out int headers){
        headers=0;
        var f=b[Header..];
        if(b[0]!=NeedsCsum||b[1]!=TcpV4||f.Length<Eth+40||Be(f,12)!=0x0800)return false;
        var ip=f[Eth..];int ihl=(ip[0]&15)*4;
        if(ip[0]>>4!=4||ihl<20||ip.Length<ihl+20||ip[9]!=6||Be(ip,2)!=ip.Length||(Be(ip,6)&0xbfff)!=0)return false;
        var tcp=ip[ihl..];int thl=(tcp[12]>>4)*4;
        if(thl<20||thl>=tcp.Length||(tcp[13]&0x26)!=0||Le(b,6)!=Eth+ihl||Le(b,8)!=16)return false;
        headers=Eth+ihl+thl;
        int mss=Le(b,4);
        return mss>0&&ihl+thl+mss<=1500&&tcp.Length-thl<=MaxSegments*mss;
    }
    static ushort Checksum(ReadOnlySpan<byte> bytes,uint sum=0){
        for(int i=0;i+1<bytes.Length;i+=2)sum+=Be(bytes,i);
        if((bytes.Length&1)!=0)sum+=(uint)bytes[^1]<<8;
        while(sum>65535)sum=(sum&65535)+(sum>>16);
        return unchecked((ushort)~sum);
    }
    // A guest can decline either RX feature or submit a regular MTU-sized chain.
    // Emit one fully checksummed packet into that chain and retain the unconsumed
    // payload in the original batch until the next descriptor becomes available.
    internal static int RxSegment(ReadOnlySpan<byte> b,int offset,Span<byte> dst,out int next){
        int headers=Le(b,2),mss=Le(b,4),tcpAt=Le(b,6);
        int remaining=b.Length-Header-headers-offset,take=Math.Min(mss,remaining);
        next=take==remaining?0:offset+take;
        dst[..Header].Clear();dst[10]=1;
        var segment=dst.Slice(Header,headers+take);
        b.Slice(Header,headers).CopyTo(segment);
        b.Slice(Header+headers+offset,take).CopyTo(segment[headers..]);
        var ip=segment.Slice(Eth,tcpAt-Eth);var tcp=segment[tcpAt..];
        SetBe(ip,2,segment.Length-Eth);SetBe(ip,4,Be(ip,4)+offset/mss);
        SetBe(ip,10,0);SetBe(ip,10,Checksum(ip));
        uint seq=BinaryPrimitives.ReadUInt32BigEndian(tcp[4..]);
        BinaryPrimitives.WriteUInt32BigEndian(tcp[4..],unchecked(seq+(uint)offset));
        if(next!=0)tcp[13]&=0xf6; // FIN and PSH only on the final segment
        if(offset!=0)tcp[13]&=0x7f; // CWR only on the first segment
        uint pseudo=(uint)(Be(ip,12)+Be(ip,14)+Be(ip,16)+Be(ip,18)+6+tcp.Length);
        SetBe(tcp,16,0);SetBe(tcp,16,Checksum(tcp,pseudo));
        return Header+segment.Length;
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
    // Keep the v1 layout and command line. Only peers agreeing on v2 before SHM_READY
    // include a virtio-net header inside each length-prefixed payload.
    const int OfferOffset=24,AckOffset=28;
    const uint JumboVersion=2;
    readonly Process proc;
    internal int ProcessId => proc.Id;
    readonly Channel<byte[]>? inbound,outbound;
    readonly CancellationTokenSource stop=new();readonly object gate=new();
    readonly Task tx,rx;Task? closing;readonly int maxInFlight;int inFlight; // includes frames currently in the pipe write
    readonly MemoryMappedFile? shmFile;
    readonly MemoryMappedViewAccessor? shmView;
    readonly EventWaitHandle? txEvent,rxEvent,rxReadyEvent;
    Action? rxWakeCallback;
    TaskCompletionSource? rxWakeDone;
    readonly byte[] shmHdrBuf=new byte[4];
    readonly byte[] shmTxPackBuf;
    readonly byte[] shmRxPackBuf=new byte[192*1024];
    bool shmActive;
    internal const int DefaultRxBatchFrames=96,DefaultRxBatchBytes=144*1024;
    internal bool FastMode{get;}
    internal bool Jumbo{get;}
    // Eight aligned LE u64s shared with gsoStats in gso_windows.go. Cache the
    // final sample after helper exit, before unmapping, for post-revoke reports.
    string? finalJumboStats;
    internal string JumboStats{get{lock(gate)return finalJumboStats??ReadJumboStats();}}
    string ReadJumboStats(){
        ulong Counter(int at)=>Jumbo?shmView!.ReadUInt64(at):0;
        return $"gsoTx={Counter(320)} gsoTxSegments={Counter(336)} groRx={Counter(352)} groRxSegments={Counter(368)} gsoInvalid={Counter(376)} gsoTxBytes={Counter(328)} gsoTxPartial={Counter(344)} groRxBytes={Counter(360)}";
    }
    int TxBatchLimit=>Jumbo?EthernetDevice.JumboTxBatchBytes:EthernetDevice.MaxTxBatchBytes;
    internal string TransportMode{get;}
    internal NetworkBackend(string exe,IEnumerable<string> forwards,bool fastMode=false,string? winTunDll=null,string? winTunAdapter=null,Action? onRxReady=null,int egressProxyPort=0,bool egressBlockDirect=false,bool requestJumbo=false){
        FastMode=fastMode;
        rxWakeCallback=onRxReady;
        bool useShm=fastMode&&OperatingSystem.IsWindows()&&Path.GetFileName(exe).Equals("chrix-net.exe",StringComparison.OrdinalIgnoreCase);
        bool offerJumbo=useShm&&requestJumbo&&string.IsNullOrWhiteSpace(winTunDll)&&string.IsNullOrWhiteSpace(winTunAdapter);
        string shmTag="";
        if(useShm){
            shmTag=Guid.NewGuid().ToString("N")[..16];
            shmFile=MemoryMappedFile.CreateNew("Local\\chrix-net-shm-"+shmTag,ShmTotalSize,MemoryMappedFileAccess.ReadWrite);
            shmView=shmFile.CreateViewAccessor(0,ShmTotalSize,MemoryMappedFileAccess.ReadWrite);
            shmView.Write(0,ShmMagic);shmView.Write(4,ShmVersion);shmView.Write(8,(uint)ShmRingSize);shmView.Write(12,0u);shmView.Write(16,0u);shmView.Write(20,0u);
            shmView.Write(OfferOffset,offerJumbo?JumboVersion:0u);shmView.Write(AckOffset,0u);
            shmView.Write(64,0u);shmView.Write(128,0u);shmView.Write(192,0u);shmView.Write(256,0u);
            Interlocked.MemoryBarrier();
            txEvent=new EventWaitHandle(false,EventResetMode.AutoReset,"Local\\chrix-net-tx-"+shmTag);
            rxEvent=new EventWaitHandle(false,EventResetMode.AutoReset,"Local\\chrix-net-rx-"+shmTag);
            rxReadyEvent=new EventWaitHandle(false,EventResetMode.AutoReset,"Local\\chrix-net-rxready-"+shmTag);
            shmActive=true;
        }
        var start=new ProcessStartInfo(Path.GetFullPath(exe)){UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardOutput=true};
        if(fastMode)start.ArgumentList.Add("--fast");
        if(shmActive){start.ArgumentList.Add("--shm-ring");start.ArgumentList.Add(shmTag);}
        if(!string.IsNullOrWhiteSpace(winTunDll)){
            start.ArgumentList.Add("--wintun-dll");start.ArgumentList.Add(Path.GetFullPath(winTunDll));
            if(!string.IsNullOrWhiteSpace(winTunAdapter)){start.ArgumentList.Add("--wintun-adapter");start.ArgumentList.Add(winTunAdapter);}
        }
        if(egressProxyPort>0){
            start.ArgumentList.Add("--egress-proxy-port");start.ArgumentList.Add(egressProxyPort.ToString());
            if(egressBlockDirect)start.ArgumentList.Add("--egress-block-direct");
        }
        foreach(string f in forwards)start.ArgumentList.Add(f);
        try{
            proc=Process.Start(start)??throw new IOException("network helper did not start");
            if(shmActive){
                string? ready=proc.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(10)).GetAwaiter().GetResult();
                if(!string.Equals(ready?.Trim(),"SHM_READY",StringComparison.Ordinal))
                    throw new IOException("network helper failed SHM dual-ring handshake");
                Interlocked.MemoryBarrier();
                uint ack=shmView!.ReadUInt32(AckOffset);
                if(ack!=0&&(!offerJumbo||ack!=JumboVersion))throw new IOException("unexpected network helper SHM version");
                Jumbo=ack==JumboVersion;
                // Each ring entry uses a 4-byte length in place of the 2-byte RPC prefix.
                shmTxPackBuf=new byte[TxBatchLimit+2*EthernetDevice.MaxTxBatch];
                TransportMode=!string.IsNullOrWhiteSpace(winTunDll)?"shm-wintun":"shm-fast";
                if(rxWakeCallback!=null){
                    rxWakeDone=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                    new Thread(ShmRxWakeLoop){Name="chrix-net-rxwake",IsBackground=true,Priority=ThreadPriority.AboveNormal}.Start();
                }
                tx=proc.WaitForExitAsync(stop.Token);
                rx=Task.CompletedTask;
                _=tx.ContinueWith(_=>{BeginClose();},TaskScheduler.Default);
                return;
            }
        }catch{
            if(proc!=null){
                try{if(!proc.HasExited){proc.Kill();proc.WaitForExit(CloseMs);}}catch(InvalidOperationException){}catch(System.ComponentModel.Win32Exception){}
                proc.Dispose();
            }
            shmView?.Dispose();shmFile?.Dispose();txEvent?.Dispose();rxEvent?.Dispose();rxReadyEvent?.Dispose();
            throw;
        }
        shmTxPackBuf=[];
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
        var view=shmView!.SafeMemoryMappedViewHandle;
        RingBytes.Write(view,(ulong)(ringBase+off),src.AsSpan(0,first));
        if(first<count)RingBytes.Write(view,(ulong)ringBase,src.AsSpan(first,count-first));
    }
    void ReadRingBytes(long ringBase,uint pos,byte[] dst,int dstOffset,int count){
        int off=(int)(pos&ShmRingMask);
        int first=Math.Min(count,ShmRingSize-off);
        var view=shmView!.SafeMemoryMappedViewHandle;
        RingBytes.Read(view,(ulong)(ringBase+off),dst.AsSpan(dstOffset,first));
        if(first<count)RingBytes.Read(view,(ulong)ringBase,dst.AsSpan(dstOffset+first,count-first));
    }
    void ReadRingBytes(long ringBase,uint pos,byte[] dst,int count)=>ReadRingBytes(ringBase,pos,dst,0,count);
    bool ValidTx(ReadOnlySpan<byte> b)=>Jumbo
        ? NetOffload.ValidWire(b,tx:true)
        : b.Length is >=14 and <=1518&&b.Slice(6,6).SequenceEqual(NetOffload.Mac);
    bool ValidRxLength(uint len)=>Jumbo?len is >=26 and <=ushort.MaxValue:len is >=14 and <=1518;
    internal Admission Offer(byte[] b){
        if(!ValidTx(b))throw new UnauthorizedAccessException("invalid ethernet source/frame");
        lock(gate){if(!Live)return Admission.Retired;
            if(shmActive){
                uint w=shmView!.ReadUInt32(64);
                Interlocked.MemoryBarrier();
                uint r=shmView.ReadUInt32(128);
                uint used=unchecked(w-r);
                if(used>=ShmRingSize){BeginClose();return Admission.Retired;}
                uint free=(uint)(ShmRingSize-1)-used;
                uint need=(uint)(4+b.Length);
                if(free<need)return Admission.Busy;
                BinaryPrimitives.WriteUInt32BigEndian(shmTxPackBuf,(uint)b.Length);
                Buffer.BlockCopy(b,0,shmTxPackBuf,4,b.Length);
                WriteRingBytes(ShmHeaderSize,w,shmTxPackBuf,(int)need);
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
        if(packed.Length==0||packed.Length>TxBatchLimit)throw new UnauthorizedAccessException("invalid TX batch size");
        int count=0;
        for(int p=0;p<packed.Length;){
            if(p+2>packed.Length)throw new UnauthorizedAccessException("short TX batch entry");
            int n=BinaryPrimitives.ReadUInt16LittleEndian(packed.AsSpan(p));p+=2;
            if(n>packed.Length-p||!ValidTx(packed.AsSpan(p,n)))throw new UnauthorizedAccessException("invalid ethernet source/frame");
            p+=n;if(++count>EthernetDevice.MaxTxBatch)throw new UnauthorizedAccessException("TX batch count");
        }
        lock(gate){if(!Live)return -1;
            int accepted=0,pos=0;
            if(shmActive){
                uint w=shmView!.ReadUInt32(64);
                Interlocked.MemoryBarrier();
                uint r=shmView.ReadUInt32(128);
                uint used=unchecked(w-r);
                if(used>=ShmRingSize){BeginClose();return -1;}
                uint free=(uint)(ShmRingSize-1)-used;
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
            if(avail<4){
                shmView.Write(20,1u);
                Interlocked.MemoryBarrier();
                w=shmView.ReadUInt32(192);
                avail=unchecked(w-r);
                if(avail==0)return true;
                if(avail<4){BeginClose();return false;}
                shmView.Write(20,0u);
            }
            const long rxBase=ShmHeaderSize+ShmRingSize;
            ReadRingBytes(rxBase,r,shmHdrBuf,4);
            uint n=BinaryPrimitives.ReadUInt32BigEndian(shmHdrBuf);
            if(avail>=ShmRingSize||!ValidRxLength(n)||avail<4u+n){BeginClose();return false;}
            var frame=new byte[n];
            ReadRingBytes(rxBase,unchecked(r+4u),frame,(int)n);
            if(Jumbo&&!NetOffload.ValidWire(frame,tx:false)){BeginClose();return false;}
            Interlocked.MemoryBarrier();
            shmView.Write(256,unchecked(r+4u+n));
            Interlocked.MemoryBarrier();
            if(avail>=(uint)(ShmRingSize>>1))rxEvent!.Set();
            bytes=frame;
            return true;
        }
        if(inbound!.Reader.TryRead(out var pipeFrame))bytes=pipeFrame;return true;}}
    internal bool PollBatch(out byte[] packed,int maxFrames=DefaultRxBatchFrames,int maxBytes=DefaultRxBatchBytes){
        lock(gate){
            packed=[];
            int cap=Math.Min(maxBytes,shmRxPackBuf.Length);
            if(!PollBatchIntoLocked(shmRxPackBuf,0,out int outPos,maxFrames,cap))return false;
            if(outPos>0)packed=shmRxPackBuf.AsSpan(0,outPos).ToArray();
            return true;
        }
    }
    internal bool PollBatchInto(byte[] dst,int dstOffset,out int written,int maxFrames=DefaultRxBatchFrames,int maxBytes=DefaultRxBatchBytes){
        lock(gate){
            int cap=Math.Min(maxBytes,dst.Length-dstOffset);
            return PollBatchIntoLocked(dst,dstOffset,out written,maxFrames,cap);
        }
    }
    bool PollBatchIntoLocked(byte[] dst,int dstOffset,out int written,int maxFrames,int cap){
        written=0;
        if(!Live)return false;
        maxFrames=Math.Min(maxFrames,DefaultRxBatchFrames);
        cap=Math.Min(cap,DefaultRxBatchBytes);
        if(shmActive){
            uint w=shmView!.ReadUInt32(192);
            Interlocked.MemoryBarrier();
            uint r=shmView.ReadUInt32(256);
            uint initAvail=unchecked(w-r);
            if(initAvail<4){
                shmView.Write(20,1u);
                Interlocked.MemoryBarrier();
                w=shmView.ReadUInt32(192);
                initAvail=unchecked(w-r);
                if(initAvail==0)return true;
                if(initAvail<4){BeginClose();return false;}
                shmView.Write(20,0u);
            }
            const long rxBase=ShmHeaderSize+ShmRingSize;
            int outPos=0,frames=0;
            uint curR=r;
            while(frames<maxFrames){
                uint avail=unchecked(w-curR);
                if(avail==0)break;
                // The producer publishes only complete records with a single cursor store.
                if(avail<4){BeginClose();return false;}
                ReadRingBytes(rxBase,curR,shmHdrBuf,0,4);
                uint n=BinaryPrimitives.ReadUInt32BigEndian(shmHdrBuf);
                if(avail>=ShmRingSize||!ValidRxLength(n)||avail<4u+n){BeginClose();return false;}
                if(outPos+2+(int)n>cap)break;
                BinaryPrimitives.WriteUInt16LittleEndian(dst.AsSpan(dstOffset+outPos,2),(ushort)n);
                ReadRingBytes(rxBase,unchecked(curR+4u),dst,dstOffset+outPos+2,(int)n);
                if(Jumbo&&!NetOffload.ValidWire(dst.AsSpan(dstOffset+outPos+2,(int)n),tx:false)){BeginClose();return false;}
                outPos+=2+(int)n;
                curR=unchecked(curR+4u+n);
                frames++;
            }
            if(frames>0){
                Interlocked.MemoryBarrier();
                shmView.Write(256,curR);
                Interlocked.MemoryBarrier();
                if(initAvail>=(uint)(ShmRingSize>>1))rxEvent!.Set();
                // If this partial batch drained the ring, pre-arm rxWaiting=1 with Dekker re-check so
                // Worker does not need a redundant empty op-14 poll to arm the doorbell.
                if(frames<maxFrames&&outPos<cap-(Jumbo?2+ushort.MaxValue:1520)&&unchecked(w-curR)<4){
                    shmView.Write(20,1u);
                    Interlocked.MemoryBarrier();
                    uint w2=shmView.ReadUInt32(192);
                    if(unchecked(w2-curR)>=4){
                        shmView.Write(20,0u);
                        Volatile.Read(ref rxWakeCallback)?.Invoke();
                    }
                }
                written=outPos;
            }
            return true;
        }
        int pPos=0,pFrames=0;
        while(pFrames<maxFrames&&pPos+2+1518<=cap&&inbound!.Reader.TryRead(out var next)){
            BinaryPrimitives.WriteUInt16LittleEndian(dst.AsSpan(dstOffset+pPos,2),(ushort)next.Length);
            Buffer.BlockCopy(next,0,dst,dstOffset+pPos+2,next.Length);
            pPos+=2+next.Length;
            pFrames++;
        }
        written=pPos;
        return true;
    }
    void ShmRxWakeLoop(){
        try{
            while(!stop.IsCancellationRequested){
                if(!rxReadyEvent!.WaitOne(500))continue;
                if(stop.IsCancellationRequested)break;
                var cb=Volatile.Read(ref rxWakeCallback);
                if(cb==null)break;
                try{
                    if((shmView!.ReadUInt32(12)&ShmFlagClosed)!=0)break;
                }catch{break;}
                cb();
            }
        }catch(Exception e)when(e is ObjectDisposedException or AbandonedMutexException){}
        finally{rxWakeDone?.TrySetResult();}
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
            await inbound!.Writer.WriteAsync(b,stop.Token);
            Volatile.Read(ref rxWakeCallback)?.Invoke();}}
        catch(Exception e)when(e is IOException or OperationCanceledException or ObjectDisposedException){}finally{inbound!.Writer.TryComplete();}
    }
    Task BeginClose(){lock(gate){if(closing!=null)return closing;Volatile.Write(ref rxWakeCallback,null);if(shmActive&&shmView!=null){try{shmView.Write(12,ShmFlagClosed);Interlocked.MemoryBarrier();txEvent?.Set();rxEvent?.Set();rxReadyEvent?.Set();}catch{}}return closing=Task.Run(Drain).WaitAsync(TimeSpan.FromMilliseconds(CloseMs));}}
    async Task Drain(){
        // The pump owns stdin/EOF. Closing its StreamWriter from the control thread could
        // flush behind a blocked Write. Exiting the child also wakes non-cancellable OS pipe I/O.
        var cancel=stop.CancelAsync();outbound?.Writer.TryComplete();
        if(shmActive){try{proc.StandardInput.Close();}catch{}}
        var exited=proc.WaitForExitAsync();
        try{if(await Task.WhenAny(exited,Task.Delay(GraceMs))!=exited){try{proc.Kill();}catch(InvalidOperationException)when(proc.HasExited){}}}
        finally{try{await Task.WhenAll(tx.ContinueWith(_=>{}),rx.ContinueWith(_=>{}),rxWakeDone!=null?rxWakeDone.Task.ContinueWith(_=>{}):Task.CompletedTask,cancel,exited);}
            finally{
                if(inbound!=null)while(inbound.Reader.TryRead(out _)){}
                if(outbound!=null)while(outbound.Reader.TryRead(out _)){}
                if(Jumbo)lock(gate)finalJumboStats=ReadJumboStats();
                shmView?.Dispose();shmFile?.Dispose();txEvent?.Dispose();rxEvent?.Dispose();rxReadyEvent?.Dispose();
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
