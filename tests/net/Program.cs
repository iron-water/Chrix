// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.IO.MemoryMappedFiles;
using System.Runtime.Versioning;
using System.Text;
using Chrix.Devices;

// No sockets or elevated network setup. On Windows the test apphost doubles as a
// legacy or v2 SHM peer. The fixture never loads a driver or invokes a real helper.
static class Program
{
    const uint Offloads=1|2|128|2048;
    static void Check(bool ok,string why){if(!ok)throw new Exception(why);}
    static void Reject<T>(Action action) where T:Exception {
        try{action();}catch(T){return;}throw new Exception("expected "+typeof(T).Name);
    }
    static void Le(byte[] b,int p,int n)=>BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(p),checked((ushort)n));
    static void Be(byte[] b,int p,int n)=>BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(p),checked((ushort)n));
    static int Be(ReadOnlySpan<byte> b,int p)=>BinaryPrimitives.ReadUInt16BigEndian(b[p..]);
    static byte[] Pack(params byte[][] entries){
        var b=new byte[entries.Sum(x=>2+x.Length)];int p=0;
        foreach(var x in entries){Le(b,p,x.Length);x.CopyTo(b,p+2);p+=x.Length+2;}
        return b;
    }
    static byte[] Packet(int len){
        var b=new byte[len];new byte[]{2,0,0,0,3,1}.CopyTo(b,18);return b;
    }
    static byte[] Gso(int len=4067,int mss=1448){
        var b=Packet(len);b[0]=b[1]=1;Le(b,2,66);Le(b,4,mss);Le(b,6,34);Le(b,8,16);
        Be(b,24,0x800);b[26]=0x45;Be(b,28,len-26);Be(b,30,65535);Be(b,32,0x4000);b[34]=64;b[35]=6;
        new byte[]{192,168,127,1,192,168,127,2}.CopyTo(b,38);
        BinaryPrimitives.WriteUInt32BigEndian(b.AsSpan(50),0xfffffff0);b[58]=0x80;b[59]=0x19;
        for(int i=78;i<len;i++)b[i]=(byte)(i*17);
        return b;
    }
    static void CheckFrames(){
        foreach(int len in new[]{4067,65535}){
            var tx=Gso(len);Le(tx,2,len-12);Le(tx,10,0xdead);
            Check(!NetOffload.ValidWire(tx,true),"noncanonical wire accepted");
            Check(NetOffload.PrepareTx(tx,Offloads)&&tx.SequenceEqual(Gso(len)),"Linux linear header normalization");
            Check(NetOffload.ValidWire(tx,true)&&NetOffload.ValidWire(tx,false),"GSO rejected");
            Check(!NetOffload.PrepareTx(tx,1)&&!NetOffload.PrepareTx(tx,2048),"missing TX negotiation");
        }
        foreach(bool ipv6 in new[]{false,true}){
            int start=ipv6?54:34;var udp=Packet(12+start+13);udp[0]=1;Le(udp,6,start);Le(udp,8,6);
            Be(udp,24,ipv6?0x86dd:0x800);udp[26]=(byte)(ipv6?0x60:0x45);udp[ipv6?32:35]=17;
            Be(udp,ipv6?30:28,ipv6?13:33);Be(udp,12+start+4,13);Be(udp,12+start+6,42);
            Check(NetOffload.PrepareTx(udp,1)&&NetOffload.ValidWire(udp,true)&&!NetOffload.ValidWire(udp,false),"UDP partial");
            Check(!NetOffload.PrepareTx(udp,0),"unnegotiated checksum");
            Le(udp,6,12);Check(!NetOffload.ValidWire(udp,true),"L2 checksum");
            Le(udp,6,start);Le(udp,8,12);Check(!NetOffload.ValidWire(udp,true),"out of bounds checksum");
        }
        foreach(var (at,value) in new (int,byte)[]{(0,2),(1,4),(2,55),(7,255),(8,6),(10,1),(18,1),(24,0),(26,0x4f),(28,0),(32,0x20),(35,17),(58,0x40),(59,2)}){
            var b=Gso();b[at]=value;Check(!NetOffload.ValidWire(b,true),"invalid wire byte "+at);
        }
        foreach(var b in new[]{Gso(mss:0),Gso(mss:1),Gso(mss:1449),Gso(65536),Packet(1531),new byte[25]})
            Check(!NetOffload.ValidWire(b,true),"invalid envelope or MSS");
    }

    sealed class QueueFixture {
        internal readonly byte[] Ram=new byte[640*1024];
        readonly Dma dma;readonly EthernetDevice nic;readonly (ulong p,ulong size)[] rings;
        internal QueueFixture(EthernetDevice nic,bool tx,uint features=Offloads){
            this.nic=nic;dma=new Dma(Ram);
            void W(uint off,uint v)=>nic.Register(dma,off,4,true,v);
            W(112,1);W(112,3);W(32,features);W(36,1);W(32,1);W(112,11);
            W(48,tx?1U:0U);W(56,8);W(128,128);W(144,256);W(160,384);W(68,1);W(112,15);
            Check(nic.Configured,"feature negotiation");var tables=new List<(ulong,ulong)>();nic.AppendActiveRings(tables);rings=tables.ToArray();
        }
        internal static int At(int id)=>4096+65536*id;
        internal void Post(int id,int length,byte[]? tx=null){
            int p=128+16*id;BinaryPrimitives.WriteUInt64LittleEndian(Ram.AsSpan(p),(ulong)At(id));
            BinaryPrimitives.WriteUInt32LittleEndian(Ram.AsSpan(p+8),(uint)length);Le(Ram,p+12,tx==null?2:0);
            tx?.CopyTo(Ram,At(id));Le(Ram,260+2*id,id);Le(Ram,258,id+1);
        }
        internal void Pump()=>nic.Pump(dma,rings);
        internal int Used=>dma.U16(386);
        internal int UsedLength(int id)=>(int)dma.U32((ulong)(392+8*id));
    }
    static void CheckTx(){
        var mem=new Dma(new byte[4096]);
        Check(new EthernetDevice(_=>[],()=>[]).Register(mem,16,4,false,0)==32,"v1 features");
        int calls=0,charged=0;List<int> admitted=[];
        var nic=new EthernetDevice(_=>throw new Exception(),()=>[],submitBatchSpan:packed=>{
            Check(packed.Length<=256*1024,"TX aggregate");int count=0;
            for(int p=0;p<packed.Length;p+=65537){
                Check(BinaryPrimitives.ReadUInt16LittleEndian(packed[p..])==65535&&NetOffload.ValidWire(packed.Slice(p+2,65535),true),"TX framing");
                if(calls>0||count==0)admitted.Add(packed[p+65536]);count++;
            }
            if(calls++==0){Check(count==3,"TX split");return [1,0];}return [(byte)count,0];
        },jumbo:true){TxAccepted=n=>charged+=n};
        Check(nic.Register(mem,16,4,false,0)==(32|Offloads),"v2 features");
        var q=new QueueFixture(nic,true);
        for(int i=0;i<5;i++){var b=Gso(65535);b[^1]=(byte)i;q.Post(i,b.Length,b);}
        q.Pump();Check(q.Used==1&&charged==65523&&!nic.HasClaimedDma,"prefix was not rewound");
        Thread.Sleep(2);q.Pump();q.Pump();
        Check(calls==3&&q.Used==5&&admitted.SequenceEqual(new[]{0,1,2,3,4})&&charged==5*65523,"TX duplicated or lost");
        var snap=new HotDeviceState();nic.ExportHotQueueState(snap);
        Check(!new EthernetDevice(_=>[],()=>[]).ImportHotQueueState(snap,new Dma(q.Ram),true),"v2 snapshot accepted on v1");
        var invalid=new QueueFixture(new EthernetDevice(_=>[],()=>[],submitBatch:_=>throw new Exception(),jumbo:true),true,0);
        invalid.Post(0,4067,Gso());Reject<InvalidDataException>(invalid.Pump);Check(invalid.Used==0,"unnegotiated GSO consumed");
        var oversize=new QueueFixture(new EthernetDevice(_=>[],()=>[],jumbo:true),true);
        oversize.Post(0,65536,Gso(65536));Reject<InvalidDataException>(oversize.Pump);
    }
    static bool SumOk(ReadOnlySpan<byte> b,int seed=0){
        int sum=seed;for(int i=0;i<b.Length;i++)sum+=b[i]<<((i&1)==0?8:0);
        return sum%65535==0;
    }
    static void CheckRx(){
        var b=Gso();var single=Packet(72);int polls=0,charged=0;
        var nic=new EthernetDevice(_=>[],()=>[],()=>polls++==0?Pack(b,single):[],jumbo:true){RxDelivered=n=>charged+=n};
        var q=new QueueFixture(nic,false);q.Post(0,65535);q.Post(1,1530);q.Pump();
        var expected=b.ToArray();expected[10]=1;
        Check(q.Used==2&&q.UsedLength(0)==b.Length&&q.Ram.AsSpan(QueueFixture.At(0),b.Length).SequenceEqual(expected),"GRO delivery");
        Check(charged==b.Length+single.Length-24&&q.UsedLength(1)==72,"RX accounting");
        foreach(uint features in new[]{0u,NetOffload.GuestCsum,Offloads}){
            polls=0;
            var split=new QueueFixture(new EthernetDevice(_=>[],()=>[],()=>polls++==0?Pack(b,single):[],jumbo:true),false,features);
            int done=0;
            for(int i=0;i<3;i++){
                split.Post(i,features==Offloads&&i==0?1530:65535);split.Pump();
                Check(split.Used==i+1&&polls==1,"RX lost pending segment");
                var segment=split.Ram.AsSpan(QueueFixture.At(i),split.UsedLength(i));
                int take=Math.Min(1448,b.Length-78-done);
                Check(segment.Length==78+take&&segment[..10].IndexOfAnyExcept((byte)0)<0&&segment[10]==1,"fallback header");
                Check(segment[78..].SequenceEqual(b.AsSpan(78+done,take)),"fallback payload");
                var ip=segment[26..46];var tcp=segment[46..];
                Check(Be(ip,2)==segment.Length-26&&Be(ip,4)==((65535+i)&65535)&&SumOk(ip),"IPv4 checksum/ID");
                Check(BinaryPrimitives.ReadUInt32BigEndian(tcp[4..])==unchecked(0xfffffff0u+(uint)done)&&tcp[13]==(i==2?0x19:0x10),"TCP sequence/flags");
                Check(SumOk(tcp,Be(ip,12)+Be(ip,14)+Be(ip,16)+Be(ip,18)+6+tcp.Length),"TCP checksum");done+=take;
            }
            split.Post(3,1530);split.Pump();Check(split.UsedLength(3)==72&&polls==1,"lost batch tail");
        }
        // Linux's non-mergeable big RX path can put the virtio header in its own descriptor.
        var sg=new QueueFixture(new EthernetDevice(_=>[],()=>b.ToArray(),jumbo:true),false);
        sg.Post(0,12);sg.Post(1,65535);Le(sg.Ram,128+12,3);Le(sg.Ram,128+14,1);Le(sg.Ram,258,1);
        sg.Pump();Check(sg.Used==1&&sg.UsedLength(0)==b.Length&&sg.Ram[QueueFixture.At(0)+10]==1&&
            sg.Ram.AsSpan(QueueFixture.At(1),b.Length-12).SequenceEqual(b.AsSpan(12)),"scatter/gather jumbo RX");
        var bad=Gso();bad[8]=0;
        foreach(byte[] blob in new[]{Pack(single,bad),Pack(Enumerable.Repeat(single,97).ToArray()),Pack(Gso(65535),Gso(65535),Gso(65535)),Pack(single)[..^1]}){
            var rx=new QueueFixture(new EthernetDevice(_=>[],()=>[],()=>blob,jumbo:true),false);
            rx.Post(0,1530);Reject<InvalidDataException>(rx.Pump);Check(rx.Used==0,"invalid batch partially written");
        }
        var shortRx=new QueueFixture(new EthernetDevice(_=>[],()=>b,jumbo:true),false);
        shortRx.Post(0,100);Reject<InvalidDataException>(shortRx.Pump);Check(shortRx.Used==0,"RX overrun");
    }

    [SupportedOSPlatform("windows")]
    static void Peer(string[] args){
        Check(args is ["--fast","--shm-ring",_,..],"legacy helper arguments");
        string tag=args[2];
        using var map=MemoryMappedFile.OpenExisting("Local\\chrix-net-shm-"+tag);
        using var view=map.CreateViewAccessor();
        using var control=MemoryMappedFile.OpenExisting(args[^1]);
        using var tagView=control.CreateViewAccessor();tagView.WriteArray(0,Encoding.ASCII.GetBytes(tag),0,16);
        Check(view.ReadUInt32(4)==1&&view.ReadUInt32(28)==0,"shared version");
        if(args[^2]=="v2"&&view.ReadUInt32(24)==2)view.Write(28,2u);
        if(args[^2]=="bad")view.Write(28,3u);
        Thread.MemoryBarrier();Console.WriteLine("SHM_READY");Console.Out.Flush();Console.OpenStandardInput().ReadByte();
    }
    [SupportedOSPlatform("windows")]
    static void CheckShm(string mode,bool request,bool wintun=false){
        var name="Local\\chrix-net-fixture-"+Guid.NewGuid().ToString("N");
        using var control=MemoryMappedFile.CreateNew(name,16);
        using var helper=new NetworkBackend(Environment.ProcessPath!,[mode,name],fastMode:true,
            winTunDll:wintun?"dummy-wintun.dll":null,requestJumbo:request);
        using var tagView=control.CreateViewAccessor();byte[] tag=new byte[16];tagView.ReadArray(0,tag,0,16);
        using var map=MemoryMappedFile.OpenExisting("Local\\chrix-net-shm-"+Encoding.ASCII.GetString(tag));
        using var v=map.CreateViewAccessor();
        bool offered=request&&!wintun;
        Check(v.ReadUInt32(24)==(offered?2u:0)&&helper.Jumbo==(offered&&mode=="v2"),"SHM negotiation");
        Check(helper.TransportMode==(wintun?"shm-wintun":"shm-fast"),"changed transport reporting");
        if(!helper.Jumbo){
            Check(helper.Offer(Packet(72)[12..])==NetworkBackend.Admission.Accepted&&v.ReadUInt32(64)==64,"v1 framing");
            Reject<UnauthorizedAccessException>(()=>helper.Offer(Gso()));return;
        }
        const int ring=2*1024*1024,tx=4096,rx=tx+ring;
        var b=Gso(65535);var small=Packet(72);var bad=Gso();bad[18]^=1;
        foreach(var batch in new[]{Pack(small,bad),Pack(b,b,b,b),Pack(Enumerable.Repeat(small,65).ToArray()),Pack(small)[..^1]})
            Reject<UnauthorizedAccessException>(()=>helper.OfferBatch(batch));
        Check(v.ReadUInt32(64)==0,"partial admission before validation");
        uint w=uint.MaxValue-1,need=65539;
        v.Write(64,w);v.Write(128,unchecked(w-(ring-1-need)));
        Check(helper.OfferBatch(Pack(b,small))==1&&v.ReadUInt32(64)==unchecked(w+need),"wrap and prefix");
        Check(v.ReadUInt16(tx+ring-2)==0&&v.ReadUInt16(tx)==65535&&v.ReadByte(tx+2)==1,"wrapped BE32");
        Check(helper.Offer(small)==NetworkBackend.Admission.Busy&&helper.OfferBatch(Pack(small))==0,"full ring");
        v.Write(128,unchecked(w+need));Check(helper.Offer(small)==NetworkBackend.Admission.Accepted,"retry");
        v.Write(256,w);v.Write(rx+ring-2,(ushort)0);v.Write(rx,(ushort)65535);v.WriteArray(rx+2,b,0,b.Length);v.Write(192,unchecked(w+need));
        Check(helper.PollBatch(out var empty,maxBytes:65536)&&empty.Length==0&&v.ReadUInt32(256)==w,"short batch consumed");
        var reply=new byte[48+65537];
        Check(helper.PollBatchInto(reply,48,out var len)&&len==65537&&reply.AsSpan(48).SequenceEqual(Pack(b)),"RX wrap");
        v.Write(256,0u);v.Write(rx,BinaryPrimitives.ReverseEndianness((uint)small.Length));v.WriteArray(rx+4,small,0,small.Length);v.Write(192,(uint)(small.Length+4));
        Check(helper.Poll(out var frame)&&frame.SequenceEqual(small),"single RX");
        v.Write(256,0u);v.Write(rx+4,(byte)0xff);
        Check(!helper.PollBatch(out _)&&!helper.Enabled&&v.ReadUInt32(256)==0,"bad RX not retired");
    }
    static void Main(string[] args){
        if(OperatingSystem.IsWindows()&&args.Length!=0){Peer(args);return;}
        CheckFrames();CheckTx();CheckRx();Console.WriteLine("PASS virtio negotiation, GSO validation, UDP partial, prefix retries, GRO delivery and fallback");
        if(OperatingSystem.IsWindows()){
            CheckShm("old",true);CheckShm("v2",false);CheckShm("v2",true,true);CheckShm("v2",true);
            Reject<IOException>(()=>{if(OperatingSystem.IsWindows())CheckShm("bad",true);});
            Console.WriteLine("PASS SHM v1/v2 negotiation, WinTun isolation, full/wrapped rings and invalid batches");
        }
    }
}
