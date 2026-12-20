// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;

namespace Chrix.G2;
internal enum Access:uint { Read, Write, Exec }
internal sealed class PageFault(ulong va, Access access):Exception { public readonly ulong Va=va;public readonly Access Access=access; }

// Offsets are guest physical offsets, never host pointers from an ELF, PTE, or kernel packet.
// The native range is obtained once from the trusted shim after its own VirtualAlloc succeeded.
internal sealed class Physical
{
    // Not UP-only: the native kernel runs 1..8 vCPUs (IsSmp), one Cpu per vCPU thread.
    // Direct checked reads/writes through Marshal.Read*/Write* stay coherent with the kernel
    // without per-slice 4 KiB page copies, while keeping AllowUnsafeBlocks=false. The shared
    // code-frame bitmap, frame generations and SMC/DMA epochs below use Interlocked and the
    // shim's g3_ram_{cmpxchg,xadd,xchg,rmw} atomics whenever two vCPUs can run at once.
    // See docs/adr/0016-smp-is-not-up-only.md.
    internal long FillCount=>0;internal long FillTicks=>0;internal long CommitCount=>0;internal long CommitTicks=>0;internal bool TrackStats;
    internal readonly byte[]? Bytes;
    internal readonly IntPtr Origin;
    internal readonly uint First,End,Zero;
    internal bool IsSmp{get;set;}
    internal readonly long[] SharedCodeFrames;
    internal readonly int[] SharedFrameGen;
    // The worker DLL observes these two 32-bit counters with acquire/release atomics.
    internal readonly int[] SharedFrameEpochs=GC.AllocateArray<int>(2,pinned:true);
    internal ref int GlobalSmcEpoch=>ref SharedFrameEpochs[0];
    internal ref int SharedCodeMarkEpoch=>ref SharedFrameEpochs[1];
    internal Action<uint>? NativeInvalidate; // owns bit, frame generation and both native cache epochs
    internal long DmaWriteEpoch;
    internal Action<uint>? OnDmaInvalidateCodeFrame{get;set;}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal void InvalidateCodeRange(uint p,int len){
        if(len<=0)return;
        if(p<First||(ulong)p+(uint)len>End)throw new InvalidDataException("invalid DMA write range");
        bool touchedCode=false;
        uint end=(uint)(((ulong)p+(uint)len-1UL)&~4095UL);
        for(uint f=p&~4095U;;f+=4096U){
            uint pg=f>>12;long mask=1L<<(int)(pg&63);
            if((Volatile.Read(ref SharedCodeFrames[pg>>6])&mask)!=0){
                if(NativeInvalidate is { } invalidate)invalidate(f);
                else if((Interlocked.And(ref SharedCodeFrames[pg>>6],~mask)&mask)!=0){
                    Interlocked.Increment(ref SharedFrameGen[pg]);
                    Interlocked.Increment(ref GlobalSmcEpoch);
                    OnDmaInvalidateCodeFrame?.Invoke(f);
                }
                touchedCode=true;
            }
            if(f>=end)break;
        }
        if(touchedCode||IsSmp){Interlocked.Increment(ref DmaWriteEpoch);if(Origin!=IntPtr.Zero)g3_note_dma_write();}
    }
    [DllImport("chrix-device-shim",ExactSpelling=true)]static extern void g3_note_dma_write();
    [DllImport("chrix-device-shim",ExactSpelling=true)]static extern int g3_ram_cmpxchg(uint paddr,uint width,ulong expected,ulong desired,out ulong oldOut);
    [DllImport("chrix-device-shim",ExactSpelling=true)]static extern int g3_ram_xadd(uint paddr,uint width,ulong add,out ulong oldOut);
    [DllImport("chrix-device-shim",ExactSpelling=true)]static extern int g3_ram_xchg(uint paddr,uint width,ulong val,out ulong oldOut);
    [DllImport("chrix-device-shim",ExactSpelling=true)]static extern int g3_ram_rmw(uint paddr,uint width,uint op,ulong arg,out ulong oldOut,out ulong newOut);
    public Physical(byte[] memory){Bytes=memory;End=(uint)memory.Length;Zero=uint.MaxValue;uint pages=(End>>12)+2;SharedCodeFrames=new long[(pages>>6)+2];SharedFrameGen=new int[pages];}
    public Physical(IntPtr root,uint first,uint end,uint zero){
        if(root==IntPtr.Zero||first%4096!=0||end%4096!=0||first>=end||end>1536U<<20||zero%4096!=0||zero>=first)throw new ArgumentException("invalid physical arena");
        Origin=root;First=first;End=end;Zero=zero;
        int pages=(int)(end>>12);
        SharedCodeFrames=GC.AllocateArray<long>((pages+63)>>6,pinned:true);
        SharedFrameGen=GC.AllocateArray<int>(pages,pinned:true);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal int AtomicCmpxchg(uint p,int w,ulong expected,ulong desired,out ulong oldOut){
        if(Origin==IntPtr.Zero){oldOut=0;return 2;}
        return g3_ram_cmpxchg(p,(uint)w,expected,desired,out oldOut);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal int AtomicXadd(uint p,int w,ulong add,out ulong oldOut){
        if(Origin==IntPtr.Zero){oldOut=0;return 2;}
        return g3_ram_xadd(p,(uint)w,add,out oldOut);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal int AtomicXchg(uint p,int w,ulong val,out ulong oldOut){
        if(Origin==IntPtr.Zero){oldOut=0;return 2;}
        return g3_ram_xchg(p,(uint)w,val,out oldOut);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal int AtomicRmw(uint p,int w,uint op,ulong arg,out ulong oldOut,out ulong newOut){
        if(Origin==IntPtr.Zero){oldOut=newOut=0;return 2;}
        return g3_ram_rmw(p,(uint)w,op,arg,out oldOut,out newOut);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)] internal bool Page(ulong p)=>p>=First && p+4096<=End && p<=End && (p&4095)==0;
    internal void CodeWords(uint frame,int[] into){
        if(frame==Zero){Array.Clear(into);return;}
        if(!Page(frame)||into.Length!=1024)throw new InvalidDataException("invalid code page");
        if(Bytes is not null)Buffer.BlockCopy(Bytes,(int)frame,into,0,4096);
        else Marshal.Copy(IntPtr.Add(Origin,(int)frame),into,0,1024);
    }
    internal void Begin(){}
    internal void Flush(){}
    [MethodImpl(MethodImplOptions.AggressiveInlining)] internal byte ReadByteFast(uint p){
        if((p&~4095U)==Zero)return 0;
        if(p<First||p>=End)throw new InvalidDataException("outside managed physical aperture");
        return Bytes is not null?Bytes[p]:Marshal.ReadByte(Origin,(int)p);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)] internal void CopyBytes(uint paddr,byte[] dst,int len){
        if((paddr&~4095U)==Zero&&(paddr&4095)+(uint)len<=4096){Array.Clear(dst,0,len);return;}
        if(paddr<First||(ulong)paddr+(uint)len>End)throw new InvalidDataException("outside managed physical aperture");
        if(Bytes is not null)Buffer.BlockCopy(Bytes,(int)paddr,dst,0,len);
        else Marshal.Copy(IntPtr.Add(Origin,(int)paddr),dst,0,len);
    }
    [MethodImpl(MethodImplOptions.NoInlining)] internal void ReadPage(uint frame,byte[] dst){
        if(frame==Zero){Array.Clear(dst,0,4096);return;}
        if(!Page(frame)||dst.Length<4096)throw new InvalidDataException("invalid code page");
        if(Bytes is not null)Buffer.BlockCopy(Bytes,(int)frame,dst,0,4096);
        else Marshal.Copy(IntPtr.Add(Origin,(int)frame),dst,0,4096);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)] internal bool MatchesWords(uint paddr,ulong[] words,int byteLen){
        if((paddr&~4095U)==Zero&&(paddr&4095)+(uint)byteLen<=4096){
            for(int i=0;i<words.Length;i++)if(words[i]!=0)return false;
            return true;
        }
        if(paddr<First||(ulong)paddr+(uint)byteLen>End)throw new InvalidDataException("outside managed physical aperture");
        int pos=(int)paddr,full=byteLen>>3,rem=byteLen&7;
        if(Bytes is not null){
            var span=Bytes.AsSpan(pos,byteLen);
            for(int i=0;i<full;i++)if(BinaryPrimitives.ReadUInt64LittleEndian(span.Slice(i<<3,8))!=words[i])return false;
            if(rem!=0){
                ulong tail=words[full];int baseOff=full<<3;
                for(int k=0;k<rem;k++)if(span[baseOff+k]!=(byte)(tail>>(k<<3)))return false;
            }
            return true;
        }
        nint origin=Origin;
        if(full<=4){
            if(full>=1&&(ulong)Marshal.ReadInt64(origin,pos)!=words[0])return false;
            if(full>=2&&(ulong)Marshal.ReadInt64(origin,pos+8)!=words[1])return false;
            if(full>=3&&(ulong)Marshal.ReadInt64(origin,pos+16)!=words[2])return false;
            if(full>=4&&(ulong)Marshal.ReadInt64(origin,pos+24)!=words[3])return false;
        }else{
            for(int i=0;i<full;i++)if((ulong)Marshal.ReadInt64(origin,pos+(i<<3))!=words[i])return false;
        }
        if(rem!=0){
            ulong tail=words[full];int p=pos+(full<<3);
            if(rem>=4){if((uint)Marshal.ReadInt32(origin,p)!=(uint)tail)return false;p+=4;tail>>=32;rem-=4;}
            if(rem>=2){if((ushort)Marshal.ReadInt16(origin,p)!=(ushort)tail)return false;p+=2;tail>>=16;rem-=2;}
            if(rem!=0){if(Marshal.ReadByte(origin,p)!=(byte)tail)return false;}
        }
        return true;
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal ulong DataRead(uint p,int size)=>Read(p,size);
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal void DataWrite(uint p,int size,ulong v)=>Write(p,size,v);
    [MethodImpl(MethodImplOptions.AggressiveInlining)] internal ulong Read(uint p,int size){
        if((p&~4095U)==Zero && ((p&4095)+(uint)size)<=4096)return 0;
        if(p<First || (ulong)p+(uint)size>End)throw new InvalidDataException("outside managed physical aperture");
        if(Bytes is not null){var s=Bytes.AsSpan((int)p,size);return size switch {1=>s[0],2=>BinaryPrimitives.ReadUInt16LittleEndian(s),4=>BinaryPrimitives.ReadUInt32LittleEndian(s),8=>BinaryPrimitives.ReadUInt64LittleEndian(s),_=>throw new ArgumentException()};}
        return size switch {1=>Marshal.ReadByte(Origin,(int)p),2=>(ushort)Marshal.ReadInt16(Origin,(int)p),4=>(uint)Marshal.ReadInt32(Origin,(int)p),8=>(ulong)Marshal.ReadInt64(Origin,(int)p),_=>throw new ArgumentException()};
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)] internal void Write(uint p,int size,ulong v){
        if(p<First||(ulong)p+(uint)size>End)throw new InvalidDataException("outside writable aperture");
        if(Bytes is not null){var s=Bytes.AsSpan((int)p,size);switch(size){case 1:s[0]=(byte)v;break;case 2:BinaryPrimitives.WriteUInt16LittleEndian(s,(ushort)v);break;case 4:BinaryPrimitives.WriteUInt32LittleEndian(s,(uint)v);break;case 8:BinaryPrimitives.WriteUInt64LittleEndian(s,v);break;default:throw new ArgumentException();}return;}
        switch(size){case 1:Marshal.WriteByte(Origin,(int)p,(byte)v);break;case 2:Marshal.WriteInt16(Origin,(int)p,(short)v);break;case 4:Marshal.WriteInt32(Origin,(int)p,(int)v);break;case 8:Marshal.WriteInt64(Origin,(int)p,(long)v);break;default:throw new ArgumentException();}
    }
}

internal sealed class Mmu
{
    internal readonly Physical Ram;
    internal sealed class CodePage {internal readonly int[] Words=new int[1024];internal uint Frame;internal ulong Slice,Version;}
    readonly CodePage?[] codeFast=new CodePage[8192];readonly Dictionary<uint,CodePage> codeAll=new(4096);
    readonly long[] isCodeFrame;readonly int[] frameGen;readonly int[] previous=new int[1024];
    ulong slice=1;ulong lastVa=ulong.MaxValue;CodePage? lastPage;long lastGlobalSmc;long lastSharedCodeMark;
    internal ulong WritesToCode;internal long WalkCount,WalkTicks,FaultCount,LastFaultTick,CodeReloads,CodeSliceChecks,CodeSliceTicks;
    internal bool Faulted,Misaligned,LastWalkWritable;internal ulong FaultVa;internal Access FaultAccess;
    internal bool TrackStats{get=>Ram.TrackStats;set=>Ram.TrackStats=value;}
    internal long FillCount=>Ram.FillCount;internal long FillTicks=>Ram.FillTicks;internal long CommitCount=>Ram.CommitCount;internal long CommitTicks=>Ram.CommitTicks;
    internal ulong Slice=>slice;
    internal void BeginSlice(bool bumpCodeSlice=true){
        Ram.Begin();if(bumpCodeSlice)slice++;lastVa=ulong.MaxValue;Faulted=false;Misaligned=false;
        SyncFrameEpochs();
    }
    internal void SyncFrameEpochs(){
        int g=Volatile.Read(ref Ram.GlobalSmcEpoch);
        int cm=Volatile.Read(ref Ram.SharedCodeMarkEpoch);
        if(g!=lastGlobalSmc){lastGlobalSmc=g;lastSharedCodeMark=cm;WritesToCode++;InvalidateWriteTlb();}
        else if(cm!=lastSharedCodeMark){lastSharedCodeMark=cm;InvalidateWriteTlb();}
    }
    internal void EndSlice()=>Ram.Flush();

    // Split direct-mapped soft-TLB per access type. Bits 52..63 hold generation (1..4094);
    // bits 0..51 hold (va >> 12). Any non-canonical va has bits 36..51 != 0 and never matches
    // a cached entry (which always satisfies va >> 48 == 0), giving a 1-compare hit path.
    // Invariant: WriteTag never caches a physical frame whose isCodeFrame bit is 1, and
    // ReadTag/WriteTag are never populated in byte[] test mode (RamOrigin == 0). Thus every
    // TryWrite fast-path hit is guaranteed SMC-free without touching isCodeFrame[].
    const int TlbSize=8192,TlbMask=8191;
    internal readonly IntPtr RamOrigin;
    internal readonly uint RamZero;
    internal readonly ulong[] ReadTag=new ulong[TlbSize],WriteTag=new ulong[TlbSize],ExecTag=new ulong[TlbSize];
    internal readonly uint[] ReadFrame=new uint[TlbSize],WriteFrame=new uint[TlbSize],ExecFrame=new uint[TlbSize];
    internal ulong GenShift=1UL<<52,WriteGenShift=1UL<<52;uint gen=1,writeGen=1;ulong root;ulong epoch=ulong.MaxValue;
    internal ulong CurrentRoot=>root;
    internal ulong CurrentEpoch=>epoch;
    internal Action<uint>? OnMarkCodeFrame{get;set;}
    internal Action<uint>? OnInvalidateCodeFrame{get;set;}

    internal delegate bool NativeWalkDelegate(ulong va,Access access,out uint frame,out bool writable);
    NativeWalkDelegate? nativeWalk;
    internal NativeWalkDelegate? NativeWalk{
        get=>nativeWalk;
        set{
            if(value==nativeWalk)return;
            Array.Clear(ReadTag);Array.Clear(WriteTag);Array.Clear(ExecTag);
            nativeWalk=value;
        }
    }

    public Mmu(Physical ram){
        Ram=ram;
        RamOrigin=ram.Origin;
        RamZero=ram.Zero;
        frameGen=ram.SharedFrameGen;
        isCodeFrame=ram.SharedCodeFrames;
        lastGlobalSmc=Volatile.Read(ref ram.GlobalSmcEpoch);
        lastSharedCodeMark=Volatile.Read(ref ram.SharedCodeMarkEpoch);
    }

    internal void Context(ulong pgd,ulong serial){
        if(pgd==root&&serial==epoch)return;
        root=pgd;epoch=serial;lastVa=ulong.MaxValue;
        if(++gen>=4095U){Array.Clear(ReadTag);Array.Clear(ExecTag);gen=1;}
        if(++writeGen>=4095U){Array.Clear(WriteTag);writeGen=1;}
        GenShift=(ulong)gen<<52;
        WriteGenShift=(ulong)writeGen<<52;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]bool WriteHit(int idx,ulong key)=>
        WriteTag[idx]==key && (!Ram.IsSmp || Volatile.Read(ref Ram.SharedCodeMarkEpoch)==lastSharedCodeMark);

    [MethodImpl(MethodImplOptions.NoInlining)]void InvalidateWriteTlb(){
        if(++writeGen>=4095U){Array.Clear(WriteTag);writeGen=1;}
        WriteGenShift=(ulong)writeGen<<52;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]internal bool TryWalk(ulong va,Access access,out uint frame){
        long t0=TrackStats?System.Diagnostics.Stopwatch.GetTimestamp():0;
        WalkCount++;
        if(NativeWalk!=null){
            if(NativeWalk(va,access,out frame,out bool writable)){
                LastWalkWritable=writable;
                if(TrackStats)WalkTicks+=System.Diagnostics.Stopwatch.GetTimestamp()-t0;
                return true;
            }
            Faulted=true;FaultVa=va;FaultAccess=access;frame=0;
            if(TrackStats){FaultCount++;LastFaultTick=System.Diagnostics.Stopwatch.GetTimestamp();WalkTicks+=LastFaultTick-t0;}
            return false;
        }
        ulong p=root;
        if((va>>48)==0){
            for(int shift=39;shift>=12;shift-=9){
                if(!Ram.Page(p))break;
                ulong e=Ram.Read((uint)(p+((va>>shift)&511)*8),8);
                p=((e>>10)&0xfffffffffffUL)<<12;
                if((e&1)==0)break;
                if((e&14)==0){if(shift==12)break;continue;}
                ulong need=access switch{Access.Read=>0x52UL,Access.Write=>0xd4UL,_=>0x58UL};
                if(shift!=12||(e&need)!=need||(e&6)==4||(!Ram.Page(p)&&!(p==Ram.Zero&&access!=Access.Write)))break;
                if(TrackStats)WalkTicks+=System.Diagnostics.Stopwatch.GetTimestamp()-t0;
                LastWalkWritable=(e&4)!=0;
                frame=(uint)p;return true;
            }
        }
        Faulted=true;FaultVa=va;FaultAccess=access;frame=0;
        if(TrackStats){FaultCount++;LastFaultTick=System.Diagnostics.Stopwatch.GetTimestamp();WalkTicks+=LastFaultTick-t0;}
        return false;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]bool TryTranslateReadSlow(ulong va,ulong key,int idx,out uint paddr){
        if(!TryWalk(va,Access.Read,out uint f)){paddr=0;return false;}
        if(NativeWalk==null&&RamOrigin!=IntPtr.Zero){ReadTag[idx]=key;ReadFrame[idx]=f;}
        paddr=f+(uint)(va&4095);return true;
    }
    [MethodImpl(MethodImplOptions.NoInlining)]bool TryTranslateWriteSlow(ulong va,ulong key,int idx,out uint paddr){
        if(!TryWalk(va,Access.Write,out uint f)){paddr=0;return false;}
        if(NativeWalk==null)CacheManagedWrite(idx,key,f);
        paddr=f+(uint)(va&4095);return true;
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]void CacheManagedWrite(int idx,ulong key,uint f){
        uint pg=f>>12;
        if(RamOrigin!=IntPtr.Zero&&(Volatile.Read(ref isCodeFrame[pg>>6])&(1L<<(int)(pg&63)))==0){WriteTag[idx]=key;WriteFrame[idx]=f;}
    }
    [MethodImpl(MethodImplOptions.NoInlining)]bool TryTranslateExecSlow(ulong va,ulong key,int idx,out uint paddr,out bool execWritable){
        if(!TryWalk(va,Access.Exec,out uint f)){paddr=0;execWritable=false;return false;}
        bool w=LastWalkWritable;
        if(NativeWalk==null){ExecTag[idx]=key;ExecFrame[idx]=f|(w?1U:0U);}
        paddr=f+(uint)(va&4095);execWritable=w;return true;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal bool TryTranslateRead(ulong va,out uint paddr){
        ulong key=(va>>12)|GenShift;int idx=(int)key&TlbMask;
        if(ReadTag[idx]==key){paddr=ReadFrame[idx]+(uint)(va&4095);return true;}
        return TryTranslateReadSlow(va,key,idx,out paddr);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal bool TryTranslateWrite(ulong va,out uint paddr){
        ulong key=(va>>12)|WriteGenShift;int idx=(int)key&TlbMask;
        if(WriteHit(idx,key)){paddr=WriteFrame[idx]+(uint)(va&4095);return true;}
        return TryTranslateWriteSlow(va,key,idx,out paddr);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal bool TryTranslateExec(ulong va,out uint paddr,out bool execWritable){
        ulong key=(va>>12)|GenShift;int idx=(int)key&TlbMask;
        if(ExecTag[idx]==key){uint ef=ExecFrame[idx];paddr=(ef&~1U)+(uint)(va&4095);execWritable=(ef&1U)!=0;return true;}
        return TryTranslateExecSlow(va,key,idx,out paddr,out execWritable);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal bool TryTranslateExec(ulong va,out uint paddr)=>TryTranslateExec(va,out paddr,out _);
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal bool TryPeekExec(ulong va,out uint paddr){
        if(NativeWalk!=null){
            bool hit=NativeWalk(va,(Access)3,out uint frame,out _);
            paddr=hit?frame+(uint)(va&4095):0;
            return hit;
        }
        ulong key=(va>>12)|GenShift;int idx=(int)key&TlbMask;
        if(ExecTag[idx]==key){paddr=(ExecFrame[idx]&~1U)+(uint)(va&4095);return true;}
        paddr=0;return false;
    }
    [MethodImpl(MethodImplOptions.NoInlining)]internal bool TryProbeWrite(ulong va,int n){
        if(!TryTranslateWrite(va,out _))return false;
        if((va&4095)+(uint)n>4096&&!TryTranslateWrite((va|4095UL)+1,out _))return false;
        return true;
    }

    // Specialized zero-exception fixed-width reads & writes with minimal inlinable fast paths
    // so RyuJIT compiles DynamicMethods rapidly without IR bloat.
    [MethodImpl(MethodImplOptions.NoInlining)]internal ulong TryReadSlow(ulong va,int n){
        if((int)(va&4095)+n<=4096){
            if(!TryTranslateRead(va,out uint p))return 0;
            return Ram.DataRead(p,n);
        }
        ulong v=0;
        for(int i=0;i<n;i++){
            if(!TryTranslateRead(va+(uint)i,out uint pi))return 0;
            v|=Ram.DataRead(pi,1)<<(8*i);
        }
        return v;
    }
    // Returns: 0 = ok, 1 = SMC (code page modified), 2 = page fault (Faulted=true)
    [MethodImpl(MethodImplOptions.NoInlining)]internal int TryWriteSlow(ulong va,int n,ulong v){
        if((int)(va&4095)+n<=4096){
            if(!TryTranslateWrite(va,out uint p))return 2;
            Ram.DataWrite(p,n,v);
            return Modified(p)?1:0;
        }
        if(!TryTranslateWrite(va,out uint p1)||!TryTranslateWrite((va|4095UL)+1,out uint p2))return 2;
        for(int i=0;i<n;i++){TryTranslateWrite(va+(uint)i,out uint pi);Ram.DataWrite(pi,1,v>>(8*i));}
        return (Modified(p1)|Modified(p2))?1:0;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]internal ulong Read1NI(ulong va)=>TryRead1(va);
    [MethodImpl(MethodImplOptions.NoInlining)]internal ulong Read2NI(ulong va)=>TryRead2(va);
    [MethodImpl(MethodImplOptions.NoInlining)]internal ulong Read4NI(ulong va)=>TryRead4(va);
    [MethodImpl(MethodImplOptions.NoInlining)]internal ulong Read8NI(ulong va)=>TryRead8(va);
    [MethodImpl(MethodImplOptions.NoInlining)]internal int Write1NI(ulong va,ulong v)=>TryWrite1(va,v);
    [MethodImpl(MethodImplOptions.NoInlining)]internal int Write2NI(ulong va,ulong v)=>TryWrite2(va,v);
    [MethodImpl(MethodImplOptions.NoInlining)]internal int Write4NI(ulong va,ulong v)=>TryWrite4(va,v);
    [MethodImpl(MethodImplOptions.NoInlining)]internal int Write8NI(ulong va,ulong v)=>TryWrite8(va,v);
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal ulong TryRead1(ulong va){
        ulong key=(va>>12)|GenShift;int idx=(int)key&TlbMask;
        if(ReadTag[idx]==key){uint f=ReadFrame[idx];return f!=RamZero?Marshal.ReadByte(RamOrigin,(int)(f+(uint)(va&4095))):0UL;}
        return TryReadSlow(va,1);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal ulong TryRead2(ulong va){
        if((va&4095)<=4094){
            ulong key=(va>>12)|GenShift;int idx=(int)key&TlbMask;
            if(ReadTag[idx]==key){uint f=ReadFrame[idx];return f!=RamZero?(ushort)Marshal.ReadInt16(RamOrigin,(int)(f+(uint)(va&4095))):0UL;}
        }
        return TryReadSlow(va,2);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal ulong TryRead4(ulong va){
        if((va&4095)<=4092){
            ulong key=(va>>12)|GenShift;int idx=(int)key&TlbMask;
            if(ReadTag[idx]==key){uint f=ReadFrame[idx];return f!=RamZero?(uint)Marshal.ReadInt32(RamOrigin,(int)(f+(uint)(va&4095))):0UL;}
        }
        return TryReadSlow(va,4);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal ulong TryRead8(ulong va){
        if((va&4095)<=4088){
            ulong key=(va>>12)|GenShift;int idx=(int)key&TlbMask;
            if(ReadTag[idx]==key){uint f=ReadFrame[idx];return f!=RamZero?(ulong)Marshal.ReadInt64(RamOrigin,(int)(f+(uint)(va&4095))):0UL;}
        }
        return TryReadSlow(va,8);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal ulong TryReadN(ulong va,int w)=>w switch{1=>TryRead1(va),2=>TryRead2(va),4=>TryRead4(va),_=>TryRead8(va)};

    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal int TryWrite1(ulong va,ulong v){
        ulong key=(va>>12)|WriteGenShift;int idx=(int)key&TlbMask;
        if(WriteHit(idx,key)){Marshal.WriteByte(RamOrigin,(int)(WriteFrame[idx]+(uint)(va&4095)),(byte)v);return 0;}
        return TryWriteSlow(va,1,v);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal int TryWrite2(ulong va,ulong v){
        if((va&4095)<=4094){
            ulong key=(va>>12)|WriteGenShift;int idx=(int)key&TlbMask;
            if(WriteHit(idx,key)){Marshal.WriteInt16(RamOrigin,(int)(WriteFrame[idx]+(uint)(va&4095)),(short)v);return 0;}
        }
        return TryWriteSlow(va,2,v);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal int TryWrite4(ulong va,ulong v){
        if((va&4095)<=4092){
            ulong key=(va>>12)|WriteGenShift;int idx=(int)key&TlbMask;
            if(WriteHit(idx,key)){Marshal.WriteInt32(RamOrigin,(int)(WriteFrame[idx]+(uint)(va&4095)),(int)v);return 0;}
        }
        return TryWriteSlow(va,4,v);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal int TryWrite8(ulong va,ulong v){
        if((va&4095)<=4088){
            ulong key=(va>>12)|WriteGenShift;int idx=(int)key&TlbMask;
            if(WriteHit(idx,key)){Marshal.WriteInt64(RamOrigin,(int)(WriteFrame[idx]+(uint)(va&4095)),(long)v);return 0;}
        }
        return TryWriteSlow(va,8,v);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal int TryWriteN(ulong va,int w,ulong v)=>w switch{1=>TryWrite1(va,v),2=>TryWrite2(va,v),4=>TryWrite4(va,v),_=>TryWrite8(va,v)};

    // 16-byte SIMD vector memory operations (zero-exception, split-page atomic write probe)
    [MethodImpl(MethodImplOptions.NoInlining)]Vector128<byte> TryRead16Slow(ulong va){
        ulong lo=TryRead8(va);if(Faulted)return default;
        ulong hi=TryRead8(va+8);if(Faulted)return default;
        return Vector128.Create(lo,hi).AsByte();
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal Vector128<byte> TryRead16(ulong va){
        if((va&4095)<=4080){
            ulong key=(va>>12)|GenShift;int idx=(int)key&TlbMask;
            if(ReadTag[idx]==key){
                uint f=ReadFrame[idx];
                if(f==RamZero)return Vector128<byte>.Zero;
                int p=(int)(f+(uint)(va&4095));
                return Vector128.Create((ulong)Marshal.ReadInt64(RamOrigin,p),(ulong)Marshal.ReadInt64(RamOrigin,p+8)).AsByte();
            }
        }
        return TryRead16Slow(va);
    }
    [MethodImpl(MethodImplOptions.NoInlining)]int TryWrite16Slow(ulong va,Vector128<byte> v){
        if(!TryProbeWrite(va,16))return 2;
        var u=v.AsUInt64();
        int st1=TryWrite8(va,u.GetElement(0));
        int st2=TryWrite8(va+8,u.GetElement(1));
        return (st1|st2)!=0?1:0;
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal int TryWrite16(ulong va,Vector128<byte> v){
        if((va&4095)<=4080){
            ulong key=(va>>12)|WriteGenShift;int idx=(int)key&TlbMask;
            if(WriteHit(idx,key)){
                int p=(int)(WriteFrame[idx]+(uint)(va&4095));
                var u=v.AsUInt64();
                Marshal.WriteInt64(RamOrigin,p,(long)u.GetElement(0));
                Marshal.WriteInt64(RamOrigin,p+8,(long)u.GetElement(1));
                return 0;
            }
        }
        return TryWrite16Slow(va,v);
    }
    // 32-byte AVX/AVX2 vector memory operations (zero-exception, split-page atomic write probe)
    [MethodImpl(MethodImplOptions.NoInlining)]Vector256<byte> TryRead32Slow(ulong va){
        var lo=TryRead16(va);if(Faulted)return default;
        var hi=TryRead16(va+16);if(Faulted)return default;
        return Vector256.Create(lo,hi);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal Vector256<byte> TryRead32(ulong va){
        if((va&4095)<=4064){
            ulong key=(va>>12)|GenShift;int idx=(int)key&TlbMask;
            if(ReadTag[idx]==key){
                uint f=ReadFrame[idx];
                if(f==RamZero)return Vector256<byte>.Zero;
                int p=(int)(f+(uint)(va&4095));
                return Vector256.Create(
                    (ulong)Marshal.ReadInt64(RamOrigin,p),(ulong)Marshal.ReadInt64(RamOrigin,p+8),
                    (ulong)Marshal.ReadInt64(RamOrigin,p+16),(ulong)Marshal.ReadInt64(RamOrigin,p+24)).AsByte();
            }
        }
        return TryRead32Slow(va);
    }
    [MethodImpl(MethodImplOptions.NoInlining)]int TryWrite32Slow(ulong va,Vector256<byte> v){
        if(!TryProbeWrite(va,32))return 2;
        int st1=TryWrite16(va,v.GetLower());
        int st2=TryWrite16(va+16,v.GetUpper());
        return (st1|st2)!=0?1:0;
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal int TryWrite32(ulong va,Vector256<byte> v){
        if((va&4095)<=4064){
            ulong key=(va>>12)|WriteGenShift;int idx=(int)key&TlbMask;
            if(WriteHit(idx,key)){
                int p=(int)(WriteFrame[idx]+(uint)(va&4095));
                var u=v.AsUInt64();
                Marshal.WriteInt64(RamOrigin,p,(long)u.GetElement(0));
                Marshal.WriteInt64(RamOrigin,p+8,(long)u.GetElement(1));
                Marshal.WriteInt64(RamOrigin,p+16,(long)u.GetElement(2));
                Marshal.WriteInt64(RamOrigin,p+24,(long)u.GetElement(3));
                return 0;
            }
        }
        return TryWrite32Slow(va,v);
    }
    [MethodImpl(MethodImplOptions.NoInlining)]internal int SetMisaligned(ulong va,Access access){Misaligned=true;Faulted=true;FaultVa=va;FaultAccess=access;if(TrackStats){FaultCount++;LastFaultTick=System.Diagnostics.Stopwatch.GetTimestamp();}return 2;}

    // Throwing API kept for ARM64 G2 and x64 One() slow interpreter
    [MethodImpl(MethodImplOptions.NoInlining)]uint ThrowWalk(ulong va,Access access){
        if(!TryWalk(va,access,out uint f)){Faulted=false;throw new PageFault(va,access);}
        return f;
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal uint TranslateRead(ulong va){
        ulong key=(va>>12)|GenShift;int idx=(int)key&TlbMask;
        if(ReadTag[idx]==key)return ReadFrame[idx]+(uint)(va&4095);
        uint frame=ThrowWalk(va,Access.Read);if(NativeWalk==null&&RamOrigin!=IntPtr.Zero){ReadTag[idx]=key;ReadFrame[idx]=frame;}return frame+(uint)(va&4095);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal uint TranslateWrite(ulong va){
        ulong key=(va>>12)|WriteGenShift;int idx=(int)key&TlbMask;
        if(WriteHit(idx,key))return WriteFrame[idx]+(uint)(va&4095);
        uint frame=ThrowWalk(va,Access.Write);
        if(NativeWalk==null)CacheManagedWrite(idx,key,frame);
        return frame+(uint)(va&4095);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal uint TranslateExec(ulong va){
        ulong key=(va>>12)|GenShift;int idx=(int)key&TlbMask;
        if(ExecTag[idx]==key)return (ExecFrame[idx]&~1U)+(uint)(va&4095);
        uint frame=ThrowWalk(va,Access.Exec);
        if(NativeWalk==null){ExecTag[idx]=key;ExecFrame[idx]=frame|(LastWalkWritable?1U:0U);}
        return frame+(uint)(va&4095);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal uint Translate(ulong va,Access access)=>access switch{
        Access.Read=>TranslateRead(va),Access.Write=>TranslateWrite(va),_=>TranslateExec(va)};

    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal uint FrameGen(uint frame)=>(uint)Volatile.Read(ref frameGen[frame>>12]);
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal bool IsCodeFrame(uint frame){
        uint pg=frame>>12;return pg<frameGen.Length && (Volatile.Read(ref isCodeFrame[pg>>6])&(1L<<(int)(pg&63)))!=0;
    }
    bool TryPeekWalkFrame(ulong va,out uint frame){
        if(NativeWalk!=null)return NativeWalk(va,Access.Write,out frame,out _);
        ulong p=root;
        if((va>>48)==0){
            for(int shift=39;shift>=12;shift-=9){
                if(!Ram.Page(p))break;
                ulong e=Ram.Read((uint)(p+((va>>shift)&511)*8),8);
                p=((e>>10)&0xfffffffffffUL)<<12;
                if((e&1)==0)break;
                if((e&14)==0){if(shift==12)break;continue;}
                if(shift!=12||(e&0xd4UL)!=0xd4UL||(e&6)==4||!Ram.Page(p))break;
                frame=(uint)p;return true;
            }
        }
        frame=0;return false;
    }
    internal bool RangeTouchesCodeFrame(ulong va,ulong len){
        if(len==0)return false;
        if(len>65536||va>ulong.MaxValue-len)return true;
        ulong end=(va+len-1)&~4095UL;
        for(ulong p=va&~4095UL;p<=end;p+=4096){
            ulong pg=p>>12;int idx=(int)pg&TlbMask;
            if(WriteHit(idx,pg|WriteGenShift))continue;
            uint frame;
            if(ReadTag[idx]==(pg|GenShift))frame=ReadFrame[idx];
            else if(ExecTag[idx]==(pg|GenShift))frame=ExecFrame[idx]&~1U;
            else if(!TryPeekWalkFrame(p,out frame))return true;
            if(IsCodeFrame(frame))return true;
        }
        return false;
    }
    internal bool RangeTouchesMappedCodeFrame(ulong va,ulong len){
        if(len==0)return false;
        if(len>65536||va>ulong.MaxValue-len)return true;
        ulong end=(va+len-1)&~4095UL;
        for(ulong p=va&~4095UL;p<=end;p+=4096){
            ulong pg=p>>12;int idx=(int)pg&TlbMask;
            if(WriteHit(idx,pg|WriteGenShift))continue;
            uint frame;
            if(ReadTag[idx]==(pg|GenShift))frame=ReadFrame[idx];
            else if(ExecTag[idx]==(pg|GenShift))frame=ExecFrame[idx]&~1U;
            else if(!TryPeekWalkFrame(p,out frame))continue;
            if(IsCodeFrame(frame))return true;
        }
        return false;
    }
    internal void InvalidateCodeRange(ulong va,ulong len){
        if(len==0||len>1048576||va>ulong.MaxValue-len)return;
        ulong end=(va+len-1)&~4095UL;
        for(ulong p=va&~4095UL;p<=end;p+=4096){
            ulong pg=p>>12;int idx=(int)pg&TlbMask;
            if(WriteHit(idx,pg|WriteGenShift))continue;
            uint frame;
            if(ReadTag[idx]==(pg|GenShift))frame=ReadFrame[idx];
            else if(ExecTag[idx]==(pg|GenShift))frame=ExecFrame[idx]&~1U;
            else if(!TryPeekWalkFrame(p,out frame))continue;
            if(IsCodeFrame(frame))Modified(frame);
        }
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal void MarkCodeFrame(uint frame){
        uint pg=frame>>12;if(pg>=frameGen.Length)return;
        long mask=1L<<(int)(pg&63);
        if((Volatile.Read(ref isCodeFrame[pg>>6])&mask)!=0)return;
        if((Ram.NativeInvalidate==null||OnMarkCodeFrame==null) && (Interlocked.Or(ref isCodeFrame[pg>>6],mask)&mask)==0)
            Interlocked.Increment(ref Ram.SharedCodeMarkEpoch);
        OnMarkCodeFrame?.Invoke(frame);
        InvalidateWriteTlb();
    }
    [MethodImpl(MethodImplOptions.NoInlining)]internal bool MarkCodeFrameFromAot(uint frame){
        uint pg=frame>>12;if(pg>=frameGen.Length)return false;
        long mask=1L<<(int)(pg&63);
        if((Interlocked.Or(ref isCodeFrame[pg>>6],mask)&mask)!=0)return false;
        Interlocked.Increment(ref Ram.SharedCodeMarkEpoch);InvalidateWriteTlb();return true;
    }
    [MethodImpl(MethodImplOptions.NoInlining)]internal void NotifySmcFromAot(uint frame){
        uint pg=frame>>12;long mask=1L<<(int)(pg&63);
        ModifiedSlow(pg,mask);
        InvalidateWriteTlb();
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal bool MatchesCode(uint paddr,ulong[] words,int byteLen){
        if(!TrackStats)return Ram.MatchesWords(paddr,words,byteLen);
        long tc=System.Diagnostics.Stopwatch.GetTimestamp();
        bool ok=Ram.MatchesWords(paddr,words,byteLen);
        CodeSliceChecks++;CodeSliceTicks+=System.Diagnostics.Stopwatch.GetTimestamp()-tc;
        return ok;
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal byte FetchByte(ulong pc)=>Ram.ReadByteFast(TranslateExec(pc));
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal ulong FetchExec(ulong pc,int n)=>Ram.Read(TranslateExec(pc),n);

    // ARM64 G2 whole-page code cache (kept intact for Chrix.G2 compatibility)
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal CodePage Code(ulong pc)=>lastVa==pc>>12?lastPage!:LoadCode(pc);
    [MethodImpl(MethodImplOptions.NoInlining)]CodePage LoadCode(ulong pc){
        uint frame=TranslateExec(pc)&~4095U;int idx=(int)(frame>>12)&8191;var p=codeFast[idx];
        if(p==null||p.Frame!=frame){
            if(!codeAll.TryGetValue(frame,out p)){
                if(codeAll.Count>=24576){codeAll.Clear();Array.Clear(codeFast);}
                p=new CodePage{Frame=frame,Version=1,Slice=slice};Ram.CodeWords(frame,p.Words);
                codeAll[frame]=p;MarkCodeFrame(frame);CodeReloads++;
            }
            codeFast[idx]=p;
        }
        if(p.Slice!=slice){long tc=TrackStats?System.Diagnostics.Stopwatch.GetTimestamp():0;Ram.CodeWords(frame,previous);if(!p.Words.AsSpan().SequenceEqual(previous)){previous.CopyTo(p.Words,0);p.Version++;CodeReloads++;OnInvalidateCodeFrame?.Invoke(frame);}p.Slice=slice;MarkCodeFrame(frame);if(TrackStats){CodeSliceChecks++;CodeSliceTicks+=System.Diagnostics.Stopwatch.GetTimestamp()-tc;}}
        lastVa=pc>>12;lastPage=p;return p;
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal uint Fetch(ulong pc)=>(uint)Code(pc).Words[(int)(pc>>2)&1023];

    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal bool Modified(uint p){
        uint pg=p>>12;long mask=1L<<(int)(pg&63);
        if((Volatile.Read(ref isCodeFrame[pg>>6])&mask)!=0){ModifiedSlow(pg,mask);return true;}
        return false;
    }
    [MethodImpl(MethodImplOptions.NoInlining)]void ModifiedSlow(uint pg,long mask){
        // Clear the bit atomically so physical frames recycled by Linux as stack/heap never trigger false SMC again.
        uint frame=pg<<12;
        if(Ram.NativeInvalidate is { } invalidate){
            invalidate(frame);
            lastGlobalSmc=Volatile.Read(ref Ram.GlobalSmcEpoch);
        }else if((Interlocked.And(ref isCodeFrame[pg>>6],~mask)&mask)!=0){
            Interlocked.Increment(ref frameGen[pg]);
            lastGlobalSmc=Interlocked.Increment(ref Ram.GlobalSmcEpoch);
            OnInvalidateCodeFrame?.Invoke(frame);
        }
        WritesToCode++;
        lastVa=ulong.MaxValue;
        if(codeAll.TryGetValue(frame,out var slot)){
            slot.Slice=ulong.MaxValue;slot.Version++;
            codeAll.Remove(frame);
            int idx=(int)pg&8191;
            if(codeFast[idx]==slot)codeFast[idx]=null;
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal ulong Read(ulong a,int n){
        uint p=TranslateRead(a);if((int)(a&4095)+n<=4096)return Ram.DataRead(p,n);
        ulong v=0;for(int i=0;i<n;i++)v|=Ram.DataRead(TranslateRead(a+(uint)i),1)<<(8*i);return v;
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal void Write(ulong a,int n,ulong v){
        uint p=TranslateWrite(a);if((int)(a&4095)+n<=4096){Ram.DataWrite(p,n,v);Modified(p);return;}
        // Probe every byte's page before writing even the first byte.
        uint p2=TranslateWrite((a|4095UL)+1);for(int i=0;i<n;i++)Ram.DataWrite(TranslateWrite(a+(uint)i),1,v>>(8*i));Modified(p);Modified(p2);
    }
}
internal enum Kind:uint {Budget,Syscall,Fault,Illegal,Breakpoint,Misaligned,Interrupt}
internal interface IArm64Vm
{
    ulong Steps { get; }
    ulong CompiledSteps { get; }
    Kind StepPacket(nint box, Func<nint, uint, uint, Physical> getRam, uint mib, bool jit,
        ulong serial, ulong budget, ulong count, bool pending, ulong deadline,
        ulong hostCpuVal, out uint dir, out ulong addr, out ulong insn, out ulong left, out ulong cnt);
}
