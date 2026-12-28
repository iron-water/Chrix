// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Runtime.InteropServices;
namespace Chrix.Devices;

internal sealed class Dma
{
    readonly nint origin;readonly byte[]? test;readonly ulong first,end;ulong zero=ulong.MaxValue;
    internal Action<ulong,int>? OnWrite{get;set;}
    // W4: physical byte addresses are 64-bit; host pointers use 64-bit offset arithmetic.
    nint Addr(ulong p)=>unchecked((nint)((nuint)origin+(nuint)p));
    internal Dma(nint origin,ulong first,ulong end,ulong zero=ulong.MaxValue){if(origin==0||first>=end||first%4096!=0||end%4096!=0||end>8192UL<<20)throw new InvalidDataException("DMA aperture");this.origin=origin;this.first=first;this.end=end;if(zero!=ulong.MaxValue)SetZeroPage(zero);}
    internal Dma(byte[] bytes,ulong first=0,ulong zero=ulong.MaxValue){test=bytes;this.first=first;end=(ulong)bytes.Length;if(zero!=ulong.MaxValue)SetZeroPage(zero);}
    internal void SetZeroPage(ulong z){if(z%4096!=0||z>=first)throw new InvalidDataException("DMA zero page");Volatile.Write(ref zero,z);}
    internal bool IsZeroRead(ulong p,ulong len){ulong z=Volatile.Read(ref zero);return z!=ulong.MaxValue&&p>=z&&p<=z+4096&&len<=z+4096-p;}
    internal void Range(ulong p,ulong len){if(p<first||p>end||len>end-p)throw new InvalidDataException("DMA outside guest RAM");}
    internal void Range(ulong p,ulong len,bool writable){if(!writable&&IsZeroRead(p,len))return;Range(p,len);}
    internal ushort U16(ulong p){Range(p,2);return test!=null?BinaryPrimitives.ReadUInt16LittleEndian(test.AsSpan((int)p)):(ushort)Marshal.ReadInt16(Addr(p));}
    internal uint U32(ulong p){Range(p,4);return test!=null?BinaryPrimitives.ReadUInt32LittleEndian(test.AsSpan((int)p)):(uint)Marshal.ReadInt32(Addr(p));}
    internal ulong U64(ulong p){Range(p,8);return test!=null?BinaryPrimitives.ReadUInt64LittleEndian(test.AsSpan((int)p)):(ulong)Marshal.ReadInt64(Addr(p));}
    internal void W16(ulong p,ushort v){Range(p,2);if(test!=null)BinaryPrimitives.WriteUInt16LittleEndian(test.AsSpan((int)p),v);else Marshal.WriteInt16(Addr(p),(short)v);OnWrite?.Invoke(p,2);}
    internal void W32(ulong p,uint v){Range(p,4);if(test!=null)BinaryPrimitives.WriteUInt32LittleEndian(test.AsSpan((int)p),v);else Marshal.WriteInt32(Addr(p),(int)v);OnWrite?.Invoke(p,4);}
    internal void Copy(ulong p,byte[] b,int off,int n,bool toGuest){if(!toGuest&&IsZeroRead(p,(uint)n)){Array.Clear(b,off,n);return;}Range(p,(uint)n);if(test!=null){if(toGuest)Buffer.BlockCopy(b,off,test,(int)p,n);else Buffer.BlockCopy(test,(int)p,b,off,n);}else if(toGuest)Marshal.Copy(b,off,Addr(p),n);else Marshal.Copy(Addr(p),b,off,n);if(toGuest&&n>0)OnWrite?.Invoke(p,n);}
}
internal readonly record struct Segment(ulong Address,int Size,bool Write);
internal sealed class Chain(Dma ram,List<Segment> segments,ushort head)
{
    internal readonly List<Segment> Parts=segments;internal readonly ushort Head=head;
    internal int Count(bool write){int sum=0;for(int i=0;i<Parts.Count;i++){var s=Parts[i];if(s.Write==write)sum+=s.Size;}return sum;}
    internal byte[] Read(){var b=new byte[Count(false)];int off=0;foreach(var s in Parts){if(!s.Write){ram.Copy(s.Address,b,off,s.Size,false);off+=s.Size;}}return b;}
    // Copies the driver-readable bytes into dst[at..]; the caller has already bounded Count(false).
    internal int ReadInto(byte[] dst,int at){int n=Count(false);if(n>dst.Length-at)throw new InvalidDataException("chain exceeds buffer");int off=at;foreach(var s in Parts){if(!s.Write){ram.Copy(s.Address,dst,off,s.Size,false);off+=s.Size;}}return n;}
    internal void Write(byte[] b)=>Write(b,b.Length);
    internal void Write(byte[] b,int srcOffset,int count){if(count>Count(true))throw new InvalidDataException("short receive chain");int off=0;foreach(var s in Parts)if(s.Write&&off<count){int n=Math.Min(s.Size,count-off);ram.Copy(s.Address,b,srcOffset+off,n,true);off+=n;}}
    internal void Write(byte[] b,int count){Write(b,0,count);}
    static readonly byte[] Status0=[0],Status1=[1],Status2=[2];
    internal void LastByte(byte v){var s=Parts[^1];if(!s.Write||s.Size!=1)throw new InvalidDataException("no status byte");ram.Copy(s.Address,v==0?Status0:v==1?Status1:v==2?Status2:[v],0,1,true);}
}
internal sealed class VQueue
{
    internal ushort Next,Used;internal uint N;internal ulong Desc,Avail,Done;internal bool Ready;
    internal (ulong p,ulong size)[] Tables()=>[(Desc,N*16),(Avail,6+N*2),(Done,6+N*8)];
    internal static bool Overlap(ulong a,ulong n,ulong b,ulong m)=>n!=0&&m!=0&&a<b+m&&b<a+n;
    internal void Enable(Dma mem){if(N==0||N>128||(N&(N-1))!=0||Desc%16!=0||Avail%2!=0||Done%4!=0)throw new InvalidDataException("queue geometry");var tables=Tables();foreach(var s in tables)mem.Range(s.p,s.size);for(int i=0;i<3;i++)for(int j=0;j<i;j++)if(Overlap(tables[i].p,tables[i].size,tables[j].p,tables[j].size))throw new InvalidDataException("overlapping rings");Ready=true;}
    internal Chain? Peek(Dma mem,(ulong p,ulong size)[] protectedRings){
        if(!Ready)return null;int pending=unchecked((ushort)(mem.U16(Avail+2)-Next));if(pending==0)return null;if(pending>N)throw new InvalidDataException("avail overflow");
        Thread.MemoryBarrier();
        ushort head=mem.U16(Avail+4+2UL*(Next%N)),id=head;ulong seenLo=0,seenHi=0;var parts=new List<Segment>(4);int total=0;bool writable=false;
        for(;;){if(id>=N)throw new InvalidDataException("descriptor index/cycle");ulong bit=1UL<<(id&63);if(id<64){if((seenLo&bit)!=0)throw new InvalidDataException("descriptor index/cycle");seenLo|=bit;}else{if((seenHi&bit)!=0)throw new InvalidDataException("descriptor index/cycle");seenHi|=bit;}ulong d=Desc+16UL*id,p=mem.U64(d);uint n=mem.U32(d+8);ushort f=mem.U16(d+12);
            if(n>2*1024*1024-total||(f&~3)!=0||writable&&(f&2)==0)throw new InvalidDataException("invalid segment length, direction or flags");
            mem.Range(p,n,(f&2)!=0);for(int ri=0;ri<protectedRings.Length;ri++){var s=protectedRings[ri];if(Overlap(p,n,s.p,s.size))throw new InvalidDataException("payload touches a ring");}
            writable=(f&2)!=0;parts.Add(new(p,(int)n,writable));total+=(int)n;if((f&1)==0)return new(mem,parts,head);id=mem.U16(d+14);
        }
    }
    internal void Complete(Dma mem,Chain c,int len){if(len<0||len>c.Count(true))throw new InvalidDataException("used length");ulong p=Done+4+8UL*(Used%N);mem.W32(p,c.Head);mem.W32(p+4,(uint)len);Used++;Next++;Thread.MemoryBarrier();mem.W16(Done+2,Used);}
    // Claim removes the descriptor head from the driver-owned ring without completing it yet, so a
    // batch of requests can be in flight concurrently; complete them later under the device gate.
    internal Chain? Claim(Dma mem,(ulong p,ulong size)[] rings){var c=Peek(mem,rings);if(c!=null)Next++;return c;}
    internal void CompleteClaimed(Dma mem,Chain c,int len){if(len<0||len>c.Count(true))throw new InvalidDataException("used length");ulong p=Done+4+8UL*(Used%N);mem.W32(p,c.Head);mem.W32(p+4,(uint)len);Used++;Thread.MemoryBarrier();mem.W16(Done+2,Used);}
}
internal abstract class Virtio(uint deviceId,int queues,uint optionalFeatures)
{
    internal readonly uint Id=deviceId;internal readonly object Gate=new();protected VQueue[] Q=MakeQueues(queues);
    static VQueue[] MakeQueues(int n){var a=new VQueue[n];for(int i=0;i<n;i++)a[i]=new VQueue();return a;}
    internal uint Status,Irq;uint fs,ds,sel,low,high;internal long Completions,Rejects,Resets;internal bool Configured=> (Status&15)==15 && (Status&0xc0)==0;
    protected uint DriverFeatures => low;
    protected virtual bool ValidFeatures(uint features) => true;
    internal bool QueueSettled(Dma ram,int queueIndex)=>!Configured||queueIndex<0||queueIndex>=Q.Length||!Q[queueIndex].Ready||ram.U16(Q[queueIndex].Avail+2)==Q[queueIndex].Next;
    internal void AppendActiveRings(List<(ulong p,ulong size)> dst){for(int i=0;i<Q.Length;i++){var q=Q[i];if(q.Ready){dst.Add((q.Desc,q.N*16));dst.Add((q.Avail,6+q.N*2));dst.Add((q.Done,6+q.N*8));}}}
    // W5 hot snapshot: full virtio config + per-queue state (index/Next/Used/N/Desc/Avail/Done/Ready).
    // A queue with Next != Used has claimed-but-uncompleted DMA and must be drained before capture.
    internal bool HasClaimedDma{get{for(int i=0;i<Q.Length;i++)if(Q[i].Next!=Q[i].Used)return true;return false;}}
    internal void ExportHotQueueState(HotDeviceState rec){
        lock(Gate){
            rec.DeviceId=Id;rec.Status=Status;rec.Irq=Irq;
            rec.Fs=fs;rec.Ds=ds;rec.Sel=sel;rec.Low=low;rec.High=high;
            rec.Rings.Clear();
            for(int i=0;i<Q.Length;i++){
                var q=Q[i];
                rec.Rings.Add(new HotRing{Index=(uint)i,Next=q.Next,Used=q.Used,N=q.N,Desc=q.Desc,Avail=q.Avail,Done=q.Done,Ready=q.Ready?1u:0u});
            }
        }
    }
    static bool HotRingValid(HotRing r,int index,Dma? mem){
        if(r.Index!=(uint)index||r.Ready>1u||r.Flags!=0||r.N>128u)return false;
        if(r.Ready==0u)return true;
        if(r.N==0u||(r.N&(r.N-1))!=0u||r.Desc%16!=0||r.Avail%2!=0||r.Done%4!=0)return false;
        if(mem==null)return false;
        ulong dn=r.N*16UL,an=6UL+r.N*2UL,wn=6UL+r.N*8UL;
        try{mem.Range(r.Desc,dn);mem.Range(r.Avail,an);mem.Range(r.Done,wn);}catch(InvalidDataException){return false;}
        return !(VQueue.Overlap(r.Desc,dn,r.Avail,an)||VQueue.Overlap(r.Desc,dn,r.Done,wn)||VQueue.Overlap(r.Avail,an,r.Done,wn));
    }
    // Strict all-or-nothing import: the whole record is validated first (no side effects, including
    // when validateOnly is set or any bound fails), then the queue array and config swap under Gate.
    internal bool ImportHotQueueState(HotDeviceState rec,Dma mem,bool validateOnly){
        if(rec==null||rec.DeviceId!=Id)return false;
        if((rec.Status&~0xcful)!=0||(rec.Status&2)!=0&&(rec.Status&1)==0||(rec.Status&4)!=0&&(rec.Status&8)==0||(rec.Irq&~3u)!=0)return false;
        // A restored guest keeps its negotiated feature bits. Refuse a transport downgrade
        // (e.g. TCP segmentation to plain Ethernet) before changing any queue state.
        if((rec.Status&8)!=0&&(rec.High!=1||(rec.Low&~optionalFeatures)!=0||!ValidFeatures(rec.Low)))return false;
        if(rec.Rings.Count!=Q.Length)return false;
        for(int i=0;i<rec.Rings.Count;i++)if(!HotRingValid(rec.Rings[i],i,mem))return false;
        if(validateOnly)return true;
        var nq=MakeQueues(queues);
        for(int i=0;i<rec.Rings.Count;i++){
            var r=rec.Rings[i];
            nq[i]=new VQueue{Next=r.Next,Used=r.Used,N=r.N,Desc=r.Desc,Avail=r.Avail,Done=r.Done,Ready=r.Ready==1u};
        }
        lock(Gate){fs=rec.Fs;ds=rec.Ds;sel=rec.Sel;low=rec.Low;high=rec.High;Status=rec.Status;Irq=rec.Irq;Q=nq;}
        return true;
    }
    protected virtual uint Config(uint off,int size)=>0;internal virtual uint Generation=>0;internal virtual void ResetDevice(){}
    internal uint Register(Dma mem,uint off,int width,bool wr,uint v){
        if(off>=0x100){if(width is not (1 or 2 or 4)||(off%(uint)width)!=0)throw new InvalidDataException("config alignment");return wr?0:Config(off-0x100,width);}
        if(width!=4||off%4!=0)throw new InvalidDataException("register alignment");VQueue? q=sel<Q.Length?Q[sel]:null;
        if(!wr)return off switch{0=>0x74726976,4=>2,8=>Id,12=>0x58524843,16=>fs==0?optionalFeatures:fs==1?1U:0U,52=>q==null?0U:128U,68=>q?.Ready==true?1U:0U,96=>Irq,112=>Status,252=>Generation,172 or 176=>uint.MaxValue,_=>0};
        if(off==112){if(v==0){Q=MakeQueues(queues);fs=ds=sel=low=high=Status=Irq=0;Resets++;ResetDevice();return 0;}
            if((Status&v)!=Status||(v&~0x8f)!=0||(v&2)!=0&&(v&1)==0||(v&4)!=0&&(v&8)==0){Fail();return 0;}
            if((v&8)!=0&&(high!=1||(low&~optionalFeatures)!=0||!ValidFeatures(low))){Status=v&~8U;return 0;}Status=v;return 0;}
        if(off==100){Irq&=~v;return 0;}if((Status&0xc0)!=0)return 0;
        switch(off){case 20:fs=v;break;case 36:ds=v;break;case 32:if((Status&8)!=0){Fail();break;}if(ds==0)low=v;else if(ds==1)high=v;break;case 48:sel=v;break;
        case 80:if(v>=Q.Length)throw new InvalidDataException("unknown queue notify");break;
        case 56:case 68:case 128:case 132:case 144:case 148:case 160:case 164:
            if(q==null)throw new InvalidDataException("unknown queue");if(off==68&&v==0){Q[sel]=new();break;}if(q.Ready)throw new InvalidDataException("live queue modification");
            switch(off){case 56:q.N=v;break;case 68:if(v!=1)throw new InvalidDataException("invalid ready");q.Enable(mem);break;
            case 128:q.Desc=(q.Desc&0xffffffff00000000UL)|v;break;case 132:q.Desc=(q.Desc&uint.MaxValue)|((ulong)v<<32);break;
            case 144:q.Avail=(q.Avail&0xffffffff00000000UL)|v;break;case 148:q.Avail=(q.Avail&uint.MaxValue)|((ulong)v<<32);break;
            case 160:q.Done=(q.Done&0xffffffff00000000UL)|v;break;case 164:q.Done=(q.Done&uint.MaxValue)|((ulong)v<<32);break;}break;}
        return 0;
    }
    internal void Fail(){Rejects++;Status|=64;Volatile.Write(ref Irq,Irq|2u);}
    protected abstract int? Handle(int index,Chain chain);
    internal virtual void Pump(Dma mem,(ulong p,ulong size)[] rings){if(!Configured)return;for(int i=0;i<Q.Length;i++)PumpQueue(mem,rings,i);}
    protected void PumpQueue(Dma mem,(ulong p,ulong size)[] rings,int i){var q=Q[i];for(int batch=0;batch<128;batch++){var c=q.Peek(mem,rings);if(c==null)break;var n=Handle(i,c);if(n==null)break;q.Complete(mem,c,n.Value);Completions++;if((mem.U16(q.Avail)&1)==0)Volatile.Write(ref Irq,Irq|1u);}}
}
