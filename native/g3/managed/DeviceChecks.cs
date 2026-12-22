// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
namespace Chrix.Devices;
internal static class DeviceChecks
{
    sealed class Sink():Virtio(3,1,0){internal int Hits;protected override int? Handle(int i,Chain c){if(c.Count(true)!=0)throw new InvalidDataException("wrong direction");Hits++;return 0;}}
    internal static int Run(){int rejects=0;
        void Each(string name,Action<byte[],Action<uint,uint>> mutate,bool bad){byte[] mem=new byte[8192];var d=new Sink();var bus=new DeviceBus([d]);var dma=new Dma(mem);
            void W(uint off,uint v)=>bus.Access(dma,0,off,4,true,v);
            W(112,1);W(112,3);W(36,1);W(32,1);W(112,11);W(48,0);W(56,4);W(128,128);W(144,256);W(160,384);W(68,1);W(112,15);
            BinaryPrimitives.WriteUInt64LittleEndian(mem.AsSpan(128),1024);BinaryPrimitives.WriteUInt32LittleEndian(mem.AsSpan(136),4);BinaryPrimitives.WriteUInt16LittleEndian(mem.AsSpan(258),1);
            mutate(mem,W);W(80,0);var used=dma.U16(386);
            if(bad){if(d.Rejects!=1||d.Hits!=0||used!=0||(d.Status&64)==0)throw new InvalidDataException("missing queue denial: "+name);rejects++;W(112,0);W(80,0);if(d.Status!=0||d.Hits!=0)throw new Exception("reset replay");}
            else if(d.Hits!=1||used!=1||d.Completions!=1)throw new InvalidDataException("completion");}
        Each("valid",(_,_)=>{},false);Each("cycle",(b,_)=>b[140]=1,true);Each("meta",(b,_)=>BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(128),256),true);Each("overflow",(b,_)=>BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(128),ulong.MaxValue-1),true);
        Each("indirect",(b,_)=>b[140]=4,true);Each("avail",(b,_)=>b[258]=5,true);Each("head",(b,_)=>b[260]=7,true);Each("len",(b,_)=>b[139]=0x10,true);Each("direction",(b,_)=>b[140]=2,true);Each("live",(_,w)=>w(128,512),true);
        var f=new Sink();var m=new Dma(new byte[4096]);f.Register(m,112,4,true,3);f.Register(m,32,4,true,uint.MaxValue);f.Register(m,112,4,true,11);if((f.Status&8)!=0)throw new Exception("unsupported features accepted");
        var c=new ConsoleDevice(Stream.Null,Stream.Null);c.Resize(132,43);if(c.Register(m,256,2,false,0)!=132||c.Register(m,258,2,false,0)!=43||c.Register(m,252,4,false,0)!=1||c.Irq!=2)throw new Exception("resize/config IRQ");
        using var block=new TestBlock();var bd=new BlockDevice(block);uint features=bd.Register(m,16,4,false,0),segment=bd.Register(m,264,4,false,0),count=bd.Register(m,268,4,false,0);if((features&6)!=6||segment==0||count==0||(ulong)segment*count+17>2*1024*1024)throw new Exception("guest advertised geometry exceeds transport");
        var bus=new DeviceBus([bd]);uint Fence()=>bus.Access(m,0xfffffffe,0,0,false,0).val;
        if(Fence()!=0x43484210||block.Flushed!=0)throw new Exception("unconfigured block falsely settled");
        void Set(uint off,uint v)=>bd.Register(m,off,4,true,v);
        Set(112,1);Set(112,3);Set(36,1);Set(32,1);Set(112,11);Set(48,0);Set(56,4);Set(128,128);Set(144,256);Set(160,384);Set(68,1);Set(112,15);
        m.W16(258,1);if(Fence()!=0x43484210||block.Flushed!=0)throw new Exception("pending request crossed the fence");
        m.W16(258,0);if(Fence()!=0x43484200||block.Flushed!=1)throw new Exception("missing durable flush");
        block.Fail=true;if(Fence()!=0x43484205||block.Flushed!=1)throw new Exception("flush failure lost");
        // Zero-page DMA: read-only from empty_zero_page (< first) yields zeros; writable to zero_pa must be rejected.
        {
            byte[] zmem=new byte[16384];Array.Fill(zmem,(byte)0xA5,0,8192);
            var zdma=new Dma(zmem,first:8192,zero:4096);
            var zbuf=new byte[64];Array.Fill(zbuf,(byte)0xFF);
            zdma.Copy(4096,zbuf,0,64,false);
            if(Array.Exists(zbuf,b=>b!=0))throw new Exception("zero-page DMA read did not return zeros");
            var zs=new Sink();var zbus=new DeviceBus([zs]);
            void ZW(uint off,uint v)=>zbus.Access(zdma,0,off,4,true,v);
            ZW(112,1);ZW(112,3);ZW(36,1);ZW(32,1);ZW(112,11);ZW(48,0);ZW(56,4);ZW(128,8192+128);ZW(144,8192+256);ZW(160,8192+384);ZW(68,1);ZW(112,15);
            BinaryPrimitives.WriteUInt64LittleEndian(zmem.AsSpan(8192+128),4096);BinaryPrimitives.WriteUInt32LittleEndian(zmem.AsSpan(8192+136),4096);BinaryPrimitives.WriteUInt16LittleEndian(zmem.AsSpan(8192+140),0);BinaryPrimitives.WriteUInt16LittleEndian(zmem.AsSpan(8192+258),1);
            ZW(80,0);if(zs.Hits!=1||zs.Rejects!=0)throw new Exception("zero-page read-only DMA rejected");
            BinaryPrimitives.WriteUInt64LittleEndian(zmem.AsSpan(8192+128),4096);BinaryPrimitives.WriteUInt32LittleEndian(zmem.AsSpan(8192+136),4096);BinaryPrimitives.WriteUInt16LittleEndian(zmem.AsSpan(8192+140),2);BinaryPrimitives.WriteUInt16LittleEndian(zmem.AsSpan(8192+258),2);
            ZW(80,0);if(zs.Rejects!=1||(zs.Status&64)==0)throw new Exception("zero-page writable DMA not rejected");
        }
        CheckMeteredDevices();
        // Multi-device quiesce fence (Block + 9P + Ethernet + Vsock) and post-halt quiesce barrier.
        {
            byte[] qmem=new byte[32768];var qdma=new Dma(qmem);
            using var qblkStore=new TestBlock();var qblk=new BlockDevice(qblkStore);
            var qp9=new NinePDevice(p=>p);
            var qeth=new EthernetDevice(_=>[],()=>[]);
            var qvs=new VsockDevice(b=>b);
            var qbus=new DeviceBus([qblk,qp9,qeth,qvs]);
            void InitDev(Virtio dev,uint slot,int queues,uint feats,ulong baseOff){
                void W(uint off,uint v)=>qbus.Access(qdma,slot,off,4,true,v);
                W(112,1);W(112,3);W(36,1);W(32,1);W(36,0);W(32,feats);W(112,11);
                for(int qi=0;qi<queues;qi++){
                    ulong b=baseOff+(ulong)qi*1024;
                    W(48,(uint)qi);W(56,4);W(128,(uint)b);W(144,(uint)(b+128));W(160,(uint)(b+256));W(68,1);
                }
                W(112,15);
            }
            InitDev(qblk,0,1,0,1024);
            InitDev(qp9,1,1,0,4096);
            InitDev(qeth,2,2,0,8192);
            InitDev(qvs,3,3,0,12288);
            uint QFence()=>qbus.Access(qdma,0xfffffffe,0,0,false,0).val;
            // Pre-posted RX buffers on eth Q[0] and vsock Q[0] must NOT falsely block quiesce.
            qdma.W16(8192+128+2,2);qdma.W16(12288+128+2,2);
            if(QFence()!=0x43484200||qblkStore.Flushed!=1)throw new Exception("multi-device settled fence rejected RX-only queues");
            // Pending 9P request on Q[0] must return EBUSY without flushing block.
            qdma.W16(4096+128+2,1);
            if(QFence()!=0x43484210||qblkStore.Flushed!=1)throw new Exception("pending 9P queue crossed quiesce fence");
            qdma.W16(4096+128+2,0);
            // Pending Ethernet TX on Q[1] must return EBUSY without flushing block.
            qdma.W16(8192+1024+128+2,1);
            if(QFence()!=0x43484210||qblkStore.Flushed!=1)throw new Exception("pending eth TX queue crossed quiesce fence");
            qdma.W16(8192+1024+128+2,0);
            // Pending Vsock TX on Q[1] must return EBUSY without flushing block.
            qdma.W16(12288+1024+128+2,1);
            if(QFence()!=0x43484210||qblkStore.Flushed!=1)throw new Exception("pending vsock TX queue crossed quiesce fence");
            qdma.W16(12288+1024+128+2,0);
            // Post-halt quiesce barrier: flushes writable block once and suppresses subsequent Access calls.
            var (pend,fl,fok)=qbus.QuiesceAfterHalt(qdma,flushWritable:true);
            if(pend!=0||fl!=1||!fok||qblkStore.Flushed!=2)throw new Exception("post-halt quiesce failed");
            long accBefore=qbus.Accesses;
            var (postVal,postIrq)=qbus.Access(qdma,0,0,4,false,0);
            if(postVal!=0||postIrq!=0||qbus.Accesses!=accBefore)throw new Exception("access allowed after quiesce");
        }
        Console.WriteLine($"PASS transport: negotiated modern MMIO, TX used=1, nine negative chains/registers={rejects}, no partial completion, reset/retry, feature refusal, resize/IRQ, zero-page RO DMA + RW denial; multi-device quiesce fence & post-halt barrier");return 0;}
    static void CheckMeteredDevices()
    {
        using var store=new TestBlock();
        var block=new BlockDevice(store);
        var frames=new Queue<byte[]>();
        int admitted=0;
        var net=new EthernetDevice(_=>[],()=>frames.TryDequeue(out var f)?f:[],
            submitBatch:batch=>{admitted++;return [1,0];});
        var counters=new EventCounters();
        if(counters.Sample().Any(x=>x.HasValue))throw new Exception("invented counters for missing devices");
        if(counters.Attach([block,net])!=(EventBudgets.Disk|EventBudgets.Rx|EventBudgets.Tx))
            throw new Exception("wrong device counter capabilities");
        byte[] mem=new byte[16384];var dma=new Dma(mem);
        var bus=new DeviceBus([block,net]);
        void Setup(uint slot,int first,int queues)
        {
            void Reg(uint off,uint v)=>bus.Access(dma,slot,off,4,true,v);
            Reg(112,1);Reg(112,3);Reg(36,1);Reg(32,1);Reg(112,11);
            for(int i=0;i<queues;i++){
                uint ring=(uint)(first+i*1024);
                Reg(48,(uint)i);Reg(56,4);Reg(128,ring);Reg(144,ring+128);Reg(160,ring+256);Reg(68,1);
            }
            Reg(112,15);
        }
        void Desc(int ring,int i,int offset,int length,ushort flags=0,ushort next=0)
        {
            var d=mem.AsSpan(ring+16*i,16);
            BinaryPrimitives.WriteUInt64LittleEndian(d,(ulong)offset);
            BinaryPrimitives.WriteUInt32LittleEndian(d[8..],(uint)length);
            BinaryPrimitives.WriteUInt16LittleEndian(d[12..],flags);
            BinaryPrimitives.WriteUInt16LittleEndian(d[14..],next);
        }
        const int blk=1024,rx=2048,tx=3072;
        Setup(0,blk,1);Setup(1,rx,2);
        Desc(blk,0,4096,16+512,1,1);Desc(blk,1,5000,1,2);mem[4096]=1;
        dma.W16(blk+130,1);bus.Access(dma,0,80,4,true,0);
        if(mem[5000]!=0||counters.Sample()[3]!=512)throw new Exception("write header or status counted");
        store.Fail=true;dma.W16(blk+130,2);bus.Access(dma,0,80,4,true,0);
        if(mem[5000]!=1||counters.Sample()[3]!=512)throw new Exception("failed block write counted");
        for(int i=0;i<2;i++){
            int at=6144+i*256;
            Desc(tx,i,at,12+60+i*4);mem[at+18]=2;mem[at+22]=3;mem[at+23]=1;
        }
        dma.W16(tx+134,1);dma.W16(tx+130,2);bus.Access(dma,1,80,4,true,1);
        if(admitted!=1||counters.Sample()[5]!=60)throw new Exception("TX unaccepted tail included");
        Thread.Sleep(2);bus.Access(dma,1,80,4,true,1);
        if(admitted!=2||counters.Sample()[5]!=124)throw new Exception("TX retry double charged");
        Desc(rx,0,7168,1600,2);frames.Enqueue(new byte[74]);dma.W16(rx+130,1);
        bus.Access(dma,1,80,4,true,0);
        if(counters.Sample()[4]!=74)throw new Exception("RX frame charge includes transport bytes");
        Console.WriteLine("PASS device counters, completed and failed writes, accepted TX prefix and retry, RX payload");
    }
    sealed class TestBlock:IBlock {internal bool Fail;internal int Flushed;public long Length=>1L<<26;public bool ReadOnly=>false;public void Read(long at,Span<byte> b)=>throw new NotSupportedException();public void Write(long at,ReadOnlySpan<byte> b){if(Fail)throw new IOException("test failure");}public void Flush(){if(Fail)throw new IOException("test writeback");Flushed++;}public void Dispose(){}}
}
