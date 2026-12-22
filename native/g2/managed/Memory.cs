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
    // The architecture-independent physical address space is a byte offset in an up-to-8 GiB arena.
    internal const ulong MaxArenaBytes=8192UL<<20;
    internal readonly ulong First,End,Zero;
    internal bool IsSmp{get;set;}
    internal readonly long[] SharedCodeFrames;
    internal readonly int[] SharedFrameGen;
    // The worker DLL observes these two 32-bit counters with acquire/release atomics.
    internal readonly int[] SharedFrameEpochs=GC.AllocateArray<int>(2,pinned:true);
    internal ref int GlobalSmcEpoch=>ref SharedFrameEpochs[0];
    internal ref int SharedCodeMarkEpoch=>ref SharedFrameEpochs[1];
    internal Action<ulong>? NativeInvalidate; // owns bit, frame generation and both native cache epochs
    internal long DmaWriteEpoch;
    Arm64Ram? arm64;
    internal Arm64Ram? Arm64=>arm64; // Set before a vCPU's first guest instruction, never cleared.
    internal void EnableArm64(){
        if(Volatile.Read(ref arm64)==null)Interlocked.CompareExchange(ref arm64,new Arm64Ram(this),null);
    }
    internal Action<ulong>? OnDmaInvalidateCodeFrame{get;set;}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal void InvalidateCodeRange(ulong p,int len){
        if(len<=0)return;
        if(p<First||p>End||(uint)len>End-p)throw new InvalidDataException("invalid DMA write range");
        bool touchedCode=false;
        ulong end=(p+(uint)len-1UL)&~4095UL;
        for(ulong f=p&~4095UL;;f+=4096UL){
            uint pg=(uint)(f>>12);long mask=1L<<(int)(pg&63);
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
        if(touchedCode||IsSmp||Volatile.Read(ref arm64)!=null){Interlocked.Increment(ref DmaWriteEpoch);if(Origin!=IntPtr.Zero)g3_note_dma_write();}
    }
    [DllImport("chrix-device-shim",ExactSpelling=true)]static extern void g3_note_dma_write();
    [DllImport("chrix-device-shim",ExactSpelling=true)]static extern int g3_ram_cmpxchg(ulong paddr,uint width,ulong expected,ulong desired,out ulong oldOut);
    [DllImport("chrix-device-shim",ExactSpelling=true)]static extern int g3_ram_xadd(ulong paddr,uint width,ulong add,out ulong oldOut);
    [DllImport("chrix-device-shim",ExactSpelling=true)]static extern int g3_ram_xchg(ulong paddr,uint width,ulong val,out ulong oldOut);
    [DllImport("chrix-device-shim",ExactSpelling=true)]static extern int g3_ram_rmw(ulong paddr,uint width,uint op,ulong arg,out ulong oldOut,out ulong newOut);
    [MethodImpl(MethodImplOptions.AggressiveInlining)]static IntPtr Ptr(IntPtr origin,ulong offset)=>unchecked((IntPtr)((nuint)origin+(nuint)offset));
    public Physical(byte[] memory,ulong first=0){
        if((first&4095UL)!=0||first>MaxArenaBytes||(ulong)memory.Length>MaxArenaBytes-first)throw new ArgumentException("invalid array aperture");
        Bytes=memory;First=first;End=first+(ulong)memory.Length;Zero=ulong.MaxValue;
        int pages=(int)((End+4095UL)>>12);SharedCodeFrames=new long[(pages+63)>>6];SharedFrameGen=new int[pages];
    }
    public Physical(IntPtr root,ulong first,ulong end,ulong zero){
        if(IntPtr.Size!=8||root==IntPtr.Zero||first%4096!=0||end%4096!=0||first>=end||end>MaxArenaBytes||zero%4096!=0||zero>=first||end>(ulong)nuint.MaxValue-(ulong)(nuint)root)throw new ArgumentException("invalid physical arena");
        Origin=root;First=first;End=end;Zero=zero;
        int pages=checked((int)(end>>12));
        SharedCodeFrames=GC.AllocateArray<long>((pages+63)>>6,pinned:true);
        SharedFrameGen=GC.AllocateArray<int>(pages,pinned:true);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal int AtomicCmpxchg(ulong p,int w,ulong expected,ulong desired,out ulong oldOut){
        if(Origin==IntPtr.Zero){oldOut=0;return 2;}
        return g3_ram_cmpxchg(p,(uint)w,expected,desired,out oldOut);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal int AtomicXadd(ulong p,int w,ulong add,out ulong oldOut){
        if(Origin==IntPtr.Zero){oldOut=0;return 2;}
        return g3_ram_xadd(p,(uint)w,add,out oldOut);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal int AtomicXchg(ulong p,int w,ulong val,out ulong oldOut){
        if(Origin==IntPtr.Zero){oldOut=0;return 2;}
        return g3_ram_xchg(p,(uint)w,val,out oldOut);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal int AtomicRmw(ulong p,int w,uint op,ulong arg,out ulong oldOut,out ulong newOut){
        if(Origin==IntPtr.Zero){oldOut=newOut=0;return 2;}
        return g3_ram_rmw(p,(uint)w,op,arg,out oldOut,out newOut);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)] internal bool Page(ulong p)=>p>=First && p<=End && End-p>=4096 && (p&4095)==0;
    internal void CodeWords(ulong frame,int[] into){
        if(frame==Zero){Array.Clear(into);return;}
        if(!Page(frame)||into.Length!=1024)throw new InvalidDataException("invalid code page");
        if(Bytes is not null)Buffer.BlockCopy(Bytes,checked((int)(frame-First)),into,0,4096);
        else Marshal.Copy(Ptr(Origin,frame),into,0,1024);
    }
    internal void Begin(){}
    internal void Flush(){}
    [MethodImpl(MethodImplOptions.AggressiveInlining)] internal byte ReadByteFast(ulong p){
        if((p&~4095UL)==Zero)return 0;
        if(p<First||p>=End)throw new InvalidDataException("outside managed physical aperture");
        return Bytes is not null?Bytes[checked((int)(p-First))]:Marshal.ReadByte(Ptr(Origin,p));
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)] internal void CopyBytes(ulong paddr,byte[] dst,int len){
        if((paddr&~4095UL)==Zero&&(paddr&4095)+(uint)len<=4096){Array.Clear(dst,0,len);return;}
        if(paddr<First||paddr>End||(uint)len>End-paddr)throw new InvalidDataException("outside managed physical aperture");
        if(Bytes is not null)Buffer.BlockCopy(Bytes,checked((int)(paddr-First)),dst,0,len);
        else Marshal.Copy(Ptr(Origin,paddr),dst,0,len);
    }
    [MethodImpl(MethodImplOptions.NoInlining)] internal void ReadPage(ulong frame,byte[] dst){
        if(frame==Zero){Array.Clear(dst,0,4096);return;}
        if(!Page(frame)||dst.Length<4096)throw new InvalidDataException("invalid code page");
        if(Bytes is not null)Buffer.BlockCopy(Bytes,checked((int)(frame-First)),dst,0,4096);
        else Marshal.Copy(Ptr(Origin,frame),dst,0,4096);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)] internal bool MatchesWords(ulong paddr,ulong[] words,int byteLen){
        if((paddr&~4095UL)==Zero&&(paddr&4095)+(uint)byteLen<=4096){
            for(int i=0;i<words.Length;i++)if(words[i]!=0)return false;
            return true;
        }
        if(paddr<First||paddr>End||(uint)byteLen>End-paddr)throw new InvalidDataException("outside managed physical aperture");
        int pos=Bytes is not null?checked((int)(paddr-First)):0,full=byteLen>>3,rem=byteLen&7;
        if(Bytes is not null){
            var span=Bytes.AsSpan(pos,byteLen);
            for(int i=0;i<full;i++)if(BinaryPrimitives.ReadUInt64LittleEndian(span.Slice(i<<3,8))!=words[i])return false;
            if(rem!=0){
                ulong tail=words[full];int baseOff=full<<3;
                for(int k=0;k<rem;k++)if(span[baseOff+k]!=(byte)(tail>>(k<<3)))return false;
            }
            return true;
        }
        nint origin=Ptr(Origin,paddr);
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
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal ulong DataRead(ulong p,int size)=>Read(p,size);
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal void DataWrite(ulong p,int size,ulong v)=>Write(p,size,v);
    [MethodImpl(MethodImplOptions.AggressiveInlining)] internal ulong Read(ulong p,int size){
        if((p&~4095UL)==Zero && ((p&4095)+(uint)size)<=4096)return 0;
        if(p<First || p>End||(uint)size>End-p)throw new InvalidDataException("outside managed physical aperture");
        if(Bytes is not null){var s=Bytes.AsSpan(checked((int)(p-First)),size);return size switch {1=>s[0],2=>BinaryPrimitives.ReadUInt16LittleEndian(s),4=>BinaryPrimitives.ReadUInt32LittleEndian(s),8=>BinaryPrimitives.ReadUInt64LittleEndian(s),_=>throw new ArgumentException()};}
        return size switch {1=>Marshal.ReadByte(Ptr(Origin,p)),2=>(ushort)Marshal.ReadInt16(Ptr(Origin,p)),4=>(uint)Marshal.ReadInt32(Ptr(Origin,p)),8=>(ulong)Marshal.ReadInt64(Ptr(Origin,p)),_=>throw new ArgumentException()};
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)] internal void Write(ulong p,int size,ulong v){
        if(p<First||p>End||(uint)size>End-p)throw new InvalidDataException("outside writable aperture");
        if(Bytes is not null){var s=Bytes.AsSpan(checked((int)(p-First)),size);switch(size){case 1:s[0]=(byte)v;break;case 2:BinaryPrimitives.WriteUInt16LittleEndian(s,(ushort)v);break;case 4:BinaryPrimitives.WriteUInt32LittleEndian(s,(uint)v);break;case 8:BinaryPrimitives.WriteUInt64LittleEndian(s,v);break;default:throw new ArgumentException();}return;}
        switch(size){case 1:Marshal.WriteByte(Ptr(Origin,p),(byte)v);break;case 2:Marshal.WriteInt16(Ptr(Origin,p),(short)v);break;case 4:Marshal.WriteInt32(Ptr(Origin,p),(int)v);break;case 8:Marshal.WriteInt64(Ptr(Origin,p),(long)v);break;default:throw new ArgumentException();}
    }
}

// ARM exclusives track physical granules, not user VAs. Stripe collisions may cause an
// architecturally permitted spurious STXR failure; they can never make a store succeed at
// another address. Each stripe serializes the ARM guest stores that may clear its monitor.
// Actual compare-exchanges on mapped RAM are hardware operations, not protected only by
// a managed lock: the native Linux kernel does not acquire these locks.
internal sealed class Arm64Ram(Physical ram)
{
    sealed class Stripe { internal ulong Version; }
    const int StripeMask=4095;
    readonly Stripe[] stripes=Enumerable.Range(0,StripeMask+1).Select(_=>new Stripe()).ToArray();
    static int StripeOf(ulong p)=>(int)((p>>4)^(p>>16)^(p>>32))&StripeMask;
    internal readonly record struct Reservation(ulong Address,int Width,ulong Version,long DmaEpoch,ulong Lo,ulong Hi);

    [DllImport("chrix-device-shim",ExactSpelling=true)]
    static extern int g3_ram_cmpxchg128(ulong pa,ulong expectedLo,ulong expectedHi,ulong desiredLo,ulong desiredHi,out ulong oldLo,out ulong oldHi);
    internal static ulong Mask(int width)=>width>=8?ulong.MaxValue:(1UL<<(8*width))-1;

    // With one vCPU the only observer of an ordinary store is its own
    // exclusive monitor. DMA independently invalidates via DmaWriteEpoch.
    ulong monitoredGranule = ulong.MaxValue;
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal void Write(ulong p,int n,ulong value){
        if(ram.IsSmp){WriteShared(p,n,value);return;}
        ram.DataWrite(p,n,value);
        if(monitoredGranule!=ulong.MaxValue &&
            (p>>4==monitoredGranule || (p+(uint)n-1)>>4==monitoredGranule)){
            stripes[StripeOf(monitoredGranule<<4)].Version++;
            monitoredGranule=ulong.MaxValue;
        }
    }
    [MethodImpl(MethodImplOptions.NoInlining)]
    void WriteShared(ulong p,int n,ulong value){
        int i=StripeOf(p),j=StripeOf(p+(uint)n-1);
        var a=stripes[i];var b=stripes[j];
        if(i==j){lock(a){ram.DataWrite(p,n,value);a.Version++;}return;}
        // An ordinary unaligned scalar store can overlap two granules. Keep a
        // single lock order across threads, even if the stripe hash wraps.
        lock(i<j?a:b)lock(i<j?b:a){ram.DataWrite(p,n,value);a.Version++;b.Version++;}
    }

    (ulong Lo,ulong Hi) CompareRaw(ulong p,int n,ulong lo,ulong hi,ulong newLo,ulong newHi){
        if(n is not (1 or 2 or 4 or 8 or 16)||(p&((uint)n-1))!=0||p<ram.First||p>ram.End||(uint)n>ram.End-p)
            throw new InvalidDataException("invalid ARM64 physical atomic operand");
        lo&=Mask(n);newLo&=Mask(n);
        if(ram.Bytes!=null){ // In-memory oracle shares the same stripe protocol.
            ulong prev=ram.Read(p,Math.Min(n,8)),prevHi=n==16?ram.Read(p+8,8):0;
            if(prev==lo&&prevHi==hi){ram.Write(p,Math.Min(n,8),newLo);if(n==16)ram.Write(p+8,8,newHi);}
            return (prev,prevHi);
        }
        if(n==16){
            if(g3_ram_cmpxchg128(p,lo,hi,newLo,newHi,out ulong oldLo,out ulong oldHi)==1)return(oldLo,oldHi);
        }else if(ram.AtomicCmpxchg(p,n,lo,newLo,out ulong old)==1)return(old,0);
        throw new InvalidDataException("native ARM64 atomic denied after translation");
    }

    internal Reservation LoadExclusive(ulong p,int n){
        if(!ram.IsSmp)monitoredGranule=p>>4;
        var stripe=stripes[StripeOf(p)];
        lock(stripe){
            long dma=Volatile.Read(ref ram.DmaWriteEpoch);
            var value=n!=16?(ram.Read(p,n),0UL):(p&~4095UL)==ram.Zero?(0UL,0UL):CompareRaw(p,16,0,0,0,0);
            return new(p,n,stripe.Version,dma,value.Item1,value.Item2);
        }
    }
    internal bool StoreExclusive(Reservation r,ulong p,int n,ulong lo,ulong hi){
        if(r.Width!=n||r.Address!=p)return false;
        var stripe=stripes[StripeOf(p)];
        lock(stripe){
            if(r.Version!=stripe.Version||r.DmaEpoch!=Volatile.Read(ref ram.DmaWriteEpoch))return false;
            if(CompareRaw(p,n,r.Lo,r.Hi,lo,hi)!=(r.Lo,r.Hi))return false;
            stripe.Version++;return true;
        }
    }
    internal (ulong Lo,ulong Hi) CompareExchange(ulong p,int n,ulong lo,ulong hi,ulong newLo,ulong newHi,out bool stored){
        var stripe=stripes[StripeOf(p)];
        lock(stripe){
            var old=CompareRaw(p,n,lo,hi,newLo,newHi);
            stored=old==(lo&Mask(n),hi);
            if(stored)stripe.Version++;
            return old;
        }
    }
    internal ulong Rmw(ulong p,int n,int op,ulong rhs){
        var stripe=stripes[StripeOf(p)];
        lock(stripe){
            ulong cur=ram.Read(p,n),mask=Mask(n);rhs&=mask;
            int shift=64-8*n;
            for(;;){
                long l=(long)(cur<<shift),r=(long)(rhs<<shift);
                ulong val=op switch{
                    0=>unchecked(cur+rhs),1=>cur&~rhs,2=>cur^rhs,3=>cur|rhs,
                    4=>l>=r?cur:rhs,5=>l<=r?cur:rhs,6=>Math.Max(cur,rhs),7=>Math.Min(cur,rhs),8=>rhs,
                    _=>throw new ArgumentOutOfRangeException(nameof(op))
                };
                ulong seen=CompareRaw(p,n,cur,0,val&mask,0).Lo;
                if(seen==cur){stripe.Version++;return cur;}
                cur=seen;
            }
        }
    }
}

internal sealed class Mmu
{
    internal readonly Physical Ram;
    internal sealed class CodePage {internal readonly int[] Words=new int[1024];internal ulong Frame;internal ulong Slice,Version;internal uint Generation;}
    readonly CodePage?[] codeFast=new CodePage[8192];readonly Dictionary<ulong,CodePage> codeAll=new(4096);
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
    [MethodImpl(MethodImplOptions.AggressiveInlining)]nint HostAddress(ulong offset)=>unchecked((nint)((nuint)RamOrigin+(nuint)offset));
    internal readonly ulong RamZero;
    internal readonly ulong[] ReadTag=new ulong[TlbSize],WriteTag=new ulong[TlbSize],ExecTag=new ulong[TlbSize];
    internal readonly ulong[] ReadFrame=new ulong[TlbSize],WriteFrame=new ulong[TlbSize],ExecFrame=new ulong[TlbSize];
    internal ulong GenShift=1UL<<52,WriteGenShift=1UL<<52;uint gen=1,writeGen=1;ulong root;ulong epoch=ulong.MaxValue;
    internal ulong CurrentRoot=>root;
    internal ulong CurrentEpoch=>epoch;
    internal Action<ulong>? OnMarkCodeFrame{get;set;}
    internal Action<ulong>? OnInvalidateCodeFrame{get;set;}

    internal delegate bool NativeWalkDelegate(ulong va,Access access,out ulong frame,out bool writable);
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

    [MethodImpl(MethodImplOptions.NoInlining)]internal bool TryWalk(ulong va,Access access,out ulong frame){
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
                ulong e=Ram.Read(p+((va>>shift)&511)*8,8);
                p=((e>>10)&0xfffffffffffUL)<<12;
                if((e&1)==0)break;
                if((e&14)==0){if(shift==12)break;continue;}
                ulong need=access switch{Access.Read=>0x52UL,Access.Write=>0xd4UL,_=>0x58UL};
                if(shift!=12||(e&need)!=need||(e&6)==4||(!Ram.Page(p)&&!(p==Ram.Zero&&access!=Access.Write)))break;
                if(TrackStats)WalkTicks+=System.Diagnostics.Stopwatch.GetTimestamp()-t0;
                LastWalkWritable=(e&4)!=0;
                frame=p;return true;
            }
        }
        Faulted=true;FaultVa=va;FaultAccess=access;frame=0;
        if(TrackStats){FaultCount++;LastFaultTick=System.Diagnostics.Stopwatch.GetTimestamp();WalkTicks+=LastFaultTick-t0;}
        return false;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]bool TryTranslateReadSlow(ulong va,ulong key,int idx,out ulong paddr){
        if(!TryWalk(va,Access.Read,out ulong f)){paddr=0;return false;}
        if(NativeWalk==null&&RamOrigin!=IntPtr.Zero){ReadTag[idx]=key;ReadFrame[idx]=f;}
        paddr=f+(uint)(va&4095);return true;
    }
    [MethodImpl(MethodImplOptions.NoInlining)]bool TryTranslateWriteSlow(ulong va,ulong key,int idx,out ulong paddr){
        if(!TryWalk(va,Access.Write,out ulong f)){paddr=0;return false;}
        if(NativeWalk==null)CacheManagedWrite(idx,key,f);
        paddr=f+(uint)(va&4095);return true;
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]void CacheManagedWrite(int idx,ulong key,ulong f){
        uint pg=(uint)(f>>12);
        if(RamOrigin!=IntPtr.Zero&&(Volatile.Read(ref isCodeFrame[pg>>6])&(1L<<(int)(pg&63)))==0){WriteTag[idx]=key;WriteFrame[idx]=f;}
    }
    [MethodImpl(MethodImplOptions.NoInlining)]bool TryTranslateExecSlow(ulong va,ulong key,int idx,out ulong paddr,out bool execWritable){
        if(!TryWalk(va,Access.Exec,out ulong f)){paddr=0;execWritable=false;return false;}
        bool w=LastWalkWritable;
        if(NativeWalk==null){ExecTag[idx]=key;ExecFrame[idx]=f|(w?1UL:0UL);}
        paddr=f+(uint)(va&4095);execWritable=w;return true;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal bool TryTranslateRead(ulong va,out ulong paddr){
        ulong key=(va>>12)|GenShift;int idx=(int)key&TlbMask;
        if(ReadTag[idx]==key){paddr=ReadFrame[idx]+(uint)(va&4095);return true;}
        return TryTranslateReadSlow(va,key,idx,out paddr);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal bool TryTranslateWrite(ulong va,out ulong paddr){
        ulong key=(va>>12)|WriteGenShift;int idx=(int)key&TlbMask;
        if(WriteHit(idx,key)){paddr=WriteFrame[idx]+(uint)(va&4095);return true;}
        return TryTranslateWriteSlow(va,key,idx,out paddr);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal bool TryTranslateExec(ulong va,out ulong paddr,out bool execWritable){
        ulong key=(va>>12)|GenShift;int idx=(int)key&TlbMask;
        if(ExecTag[idx]==key){ulong ef=ExecFrame[idx];paddr=(ef&~1UL)+(uint)(va&4095);execWritable=(ef&1UL)!=0;return true;}
        return TryTranslateExecSlow(va,key,idx,out paddr,out execWritable);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal bool TryTranslateExec(ulong va,out ulong paddr)=>TryTranslateExec(va,out paddr,out _);
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal bool TryPeekExec(ulong va,out ulong paddr){
        if(NativeWalk!=null){
            bool hit=NativeWalk(va,(Access)3,out ulong frame,out _);
            paddr=hit?frame+(uint)(va&4095):0;
            return hit;
        }
        ulong key=(va>>12)|GenShift;int idx=(int)key&TlbMask;
        if(ExecTag[idx]==key){paddr=(ExecFrame[idx]&~1UL)+(uint)(va&4095);return true;}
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
            if(!TryTranslateRead(va,out ulong p))return 0;
            return Ram.DataRead(p,n);
        }
        ulong v=0;
        for(int i=0;i<n;i++){
            if(!TryTranslateRead(va+(uint)i,out ulong pi))return 0;
            v|=Ram.DataRead(pi,1)<<(8*i);
        }
        return v;
    }
    // Returns: 0 = ok, 1 = SMC (code page modified), 2 = page fault (Faulted=true)
    [MethodImpl(MethodImplOptions.NoInlining)]internal int TryWriteSlow(ulong va,int n,ulong v){
        if((int)(va&4095)+n<=4096){
            if(!TryTranslateWrite(va,out ulong p))return 2;
            Ram.DataWrite(p,n,v);
            return Modified(p)?1:0;
        }
        if(!TryTranslateWrite(va,out ulong p1)||!TryTranslateWrite((va|4095UL)+1,out ulong p2))return 2;
        for(int i=0;i<n;i++){TryTranslateWrite(va+(uint)i,out ulong pi);Ram.DataWrite(pi,1,v>>(8*i));}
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
        if(ReadTag[idx]==key){ulong f=ReadFrame[idx];return f!=RamZero?Marshal.ReadByte(HostAddress(f+(va&4095))):0UL;}
        return TryReadSlow(va,1);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal ulong TryRead2(ulong va){
        if((va&4095)<=4094){
            ulong key=(va>>12)|GenShift;int idx=(int)key&TlbMask;
            if(ReadTag[idx]==key){ulong f=ReadFrame[idx];return f!=RamZero?(ushort)Marshal.ReadInt16(HostAddress(f+(va&4095))):0UL;}
        }
        return TryReadSlow(va,2);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal ulong TryRead4(ulong va){
        if((va&4095)<=4092){
            ulong key=(va>>12)|GenShift;int idx=(int)key&TlbMask;
            if(ReadTag[idx]==key){ulong f=ReadFrame[idx];return f!=RamZero?(uint)Marshal.ReadInt32(HostAddress(f+(va&4095))):0UL;}
        }
        return TryReadSlow(va,4);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal ulong TryRead8(ulong va){
        if((va&4095)<=4088){
            ulong key=(va>>12)|GenShift;int idx=(int)key&TlbMask;
            if(ReadTag[idx]==key){ulong f=ReadFrame[idx];return f!=RamZero?(ulong)Marshal.ReadInt64(HostAddress(f+(va&4095))):0UL;}
        }
        return TryReadSlow(va,8);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal ulong TryReadN(ulong va,int w)=>w switch{1=>TryRead1(va),2=>TryRead2(va),4=>TryRead4(va),_=>TryRead8(va)};

    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal int TryWrite1(ulong va,ulong v){
        ulong key=(va>>12)|WriteGenShift;int idx=(int)key&TlbMask;
        if(WriteHit(idx,key)){Marshal.WriteByte(HostAddress(WriteFrame[idx]+(va&4095)),(byte)v);return 0;}
        return TryWriteSlow(va,1,v);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal int TryWrite2(ulong va,ulong v){
        if((va&4095)<=4094){
            ulong key=(va>>12)|WriteGenShift;int idx=(int)key&TlbMask;
            if(WriteHit(idx,key)){Marshal.WriteInt16(HostAddress(WriteFrame[idx]+(va&4095)),(short)v);return 0;}
        }
        return TryWriteSlow(va,2,v);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal int TryWrite4(ulong va,ulong v){
        if((va&4095)<=4092){
            ulong key=(va>>12)|WriteGenShift;int idx=(int)key&TlbMask;
            if(WriteHit(idx,key)){Marshal.WriteInt32(HostAddress(WriteFrame[idx]+(va&4095)),(int)v);return 0;}
        }
        return TryWriteSlow(va,4,v);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal int TryWrite8(ulong va,ulong v){
        if((va&4095)<=4088){
            ulong key=(va>>12)|WriteGenShift;int idx=(int)key&TlbMask;
            if(WriteHit(idx,key)){Marshal.WriteInt64(HostAddress(WriteFrame[idx]+(va&4095)),(long)v);return 0;}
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
                ulong f=ReadFrame[idx];
                if(f==RamZero)return Vector128<byte>.Zero;
                nint p=HostAddress(f+(va&4095));
                return Vector128.Create((ulong)Marshal.ReadInt64(p),(ulong)Marshal.ReadInt64(p+8)).AsByte();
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
                nint p=HostAddress(WriteFrame[idx]+(va&4095));
                var u=v.AsUInt64();
                Marshal.WriteInt64(p,(long)u.GetElement(0));
                Marshal.WriteInt64(p+8,(long)u.GetElement(1));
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
                ulong f=ReadFrame[idx];
                if(f==RamZero)return Vector256<byte>.Zero;
                nint p=HostAddress(f+(va&4095));
                return Vector256.Create(
                    (ulong)Marshal.ReadInt64(p),(ulong)Marshal.ReadInt64(p+8),
                    (ulong)Marshal.ReadInt64(p+16),(ulong)Marshal.ReadInt64(p+24)).AsByte();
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
                nint p=HostAddress(WriteFrame[idx]+(va&4095));
                var u=v.AsUInt64();
                Marshal.WriteInt64(p,(long)u.GetElement(0));
                Marshal.WriteInt64(p+8,(long)u.GetElement(1));
                Marshal.WriteInt64(p+16,(long)u.GetElement(2));
                Marshal.WriteInt64(p+24,(long)u.GetElement(3));
                return 0;
            }
        }
        return TryWrite32Slow(va,v);
    }
    [MethodImpl(MethodImplOptions.NoInlining)]internal int SetMisaligned(ulong va,Access access){Misaligned=true;Faulted=true;FaultVa=va;FaultAccess=access;if(TrackStats){FaultCount++;LastFaultTick=System.Diagnostics.Stopwatch.GetTimestamp();}return 2;}

    // Throwing API kept for ARM64 G2 and x64 One() slow interpreter
    [MethodImpl(MethodImplOptions.NoInlining)]ulong ThrowWalk(ulong va,Access access){
        if(!TryWalk(va,access,out ulong f)){Faulted=false;throw new PageFault(va,access);}
        return f;
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal ulong TranslateRead(ulong va){
        ulong key=(va>>12)|GenShift;int idx=(int)key&TlbMask;
        if(ReadTag[idx]==key)return ReadFrame[idx]+(uint)(va&4095);
        ulong frame=ThrowWalk(va,Access.Read);if(NativeWalk==null&&RamOrigin!=IntPtr.Zero){ReadTag[idx]=key;ReadFrame[idx]=frame;}return frame+(uint)(va&4095);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal ulong TranslateWrite(ulong va){
        ulong key=(va>>12)|WriteGenShift;int idx=(int)key&TlbMask;
        if(WriteHit(idx,key))return WriteFrame[idx]+(uint)(va&4095);
        ulong frame=ThrowWalk(va,Access.Write);
        if(NativeWalk==null)CacheManagedWrite(idx,key,frame);
        return frame+(uint)(va&4095);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal ulong TranslateExec(ulong va){
        ulong key=(va>>12)|GenShift;int idx=(int)key&TlbMask;
        if(ExecTag[idx]==key)return (ExecFrame[idx]&~1UL)+(uint)(va&4095);
        ulong frame=ThrowWalk(va,Access.Exec);
        if(NativeWalk==null){ExecTag[idx]=key;ExecFrame[idx]=frame|(LastWalkWritable?1UL:0UL);}
        return frame+(uint)(va&4095);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal ulong Translate(ulong va,Access access)=>access switch{
        Access.Read=>TranslateRead(va),Access.Write=>TranslateWrite(va),_=>TranslateExec(va)};

    // Range-check the *full* PFN before narrowing to a managed array index.
    [MethodImpl(MethodImplOptions.AggressiveInlining)]bool TryFrameIndex(ulong address,out int pg){
        ulong pfn=address>>12;
        if(pfn>=(ulong)frameGen.Length){pg=0;return false;}
        pg=(int)pfn;return true;
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal uint FrameGen(ulong frame)=>TryFrameIndex(frame,out int pg)?(uint)Volatile.Read(ref frameGen[pg]):0;
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal bool IsCodeFrame(ulong frame)=>
        TryFrameIndex(frame,out int pg) && (Volatile.Read(ref isCodeFrame[pg>>6])&(1L<<(pg&63)))!=0;
    bool TryPeekWalkFrame(ulong va,out ulong frame){
        if(NativeWalk!=null)return NativeWalk(va,Access.Write,out frame,out _);
        ulong p=root;
        if((va>>48)==0){
            for(int shift=39;shift>=12;shift-=9){
                if(!Ram.Page(p))break;
                ulong e=Ram.Read(p+((va>>shift)&511)*8,8);
                p=((e>>10)&0xfffffffffffUL)<<12;
                if((e&1)==0)break;
                if((e&14)==0){if(shift==12)break;continue;}
                if(shift!=12||(e&0xd4UL)!=0xd4UL||(e&6)==4||!Ram.Page(p))break;
                frame=p;return true;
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
            ulong frame;
            if(ReadTag[idx]==(pg|GenShift))frame=ReadFrame[idx];
            else if(ExecTag[idx]==(pg|GenShift))frame=ExecFrame[idx]&~1UL;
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
            ulong frame;
            if(ReadTag[idx]==(pg|GenShift))frame=ReadFrame[idx];
            else if(ExecTag[idx]==(pg|GenShift))frame=ExecFrame[idx]&~1UL;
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
            ulong frame;
            if(ReadTag[idx]==(pg|GenShift))frame=ReadFrame[idx];
            else if(ExecTag[idx]==(pg|GenShift))frame=ExecFrame[idx]&~1UL;
            else if(!TryPeekWalkFrame(p,out frame))continue;
            if(IsCodeFrame(frame))Modified(frame);
        }
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal void MarkCodeFrame(ulong frame){
        if(!TryFrameIndex(frame,out int pg))return;
        long mask=1L<<(pg&63);
        if((Volatile.Read(ref isCodeFrame[pg>>6])&mask)!=0)return;
        if((Ram.NativeInvalidate==null||OnMarkCodeFrame==null) && (Interlocked.Or(ref isCodeFrame[pg>>6],mask)&mask)==0)
            Interlocked.Increment(ref Ram.SharedCodeMarkEpoch);
        OnMarkCodeFrame?.Invoke(frame);
        InvalidateWriteTlb();
    }
    [MethodImpl(MethodImplOptions.NoInlining)]internal bool MarkCodeFrameFromAot(ulong frame){
        if(!TryFrameIndex(frame,out int pg))return false;
        long mask=1L<<(pg&63);
        if((Interlocked.Or(ref isCodeFrame[pg>>6],mask)&mask)!=0)return false;
        Interlocked.Increment(ref Ram.SharedCodeMarkEpoch);InvalidateWriteTlb();return true;
    }
    [MethodImpl(MethodImplOptions.NoInlining)]internal void NotifySmcFromAot(ulong frame){
        if(!TryFrameIndex(frame,out int pg))return;
        ModifiedSlow(pg,1L<<(pg&63));
        InvalidateWriteTlb();
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal bool MatchesCode(ulong paddr,ulong[] words,int byteLen){
        if(!TrackStats)return Ram.MatchesWords(paddr,words,byteLen);
        long tc=System.Diagnostics.Stopwatch.GetTimestamp();
        bool ok=Ram.MatchesWords(paddr,words,byteLen);
        CodeSliceChecks++;CodeSliceTicks+=System.Diagnostics.Stopwatch.GetTimestamp()-tc;
        return ok;
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal byte FetchByte(ulong pc)=>Ram.ReadByteFast(TranslateExec(pc));
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal ulong FetchExec(ulong pc,int n)=>Ram.Read(TranslateExec(pc),n);

    // ARM64 executable pages use the shared physical-frame registry, including writable aliases.
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal bool CodeCurrent(CodePage p)=>!Ram.IsSmp||p.Generation==FrameGen(p.Frame);
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal CodePage Code(ulong pc)=>
        lastVa==(pc>>12)&&CodeCurrent(lastPage!)?lastPage!:LoadCode(pc);
    [MethodImpl(MethodImplOptions.NoInlining)]CodePage LoadCode(ulong pc){
        ulong frame=TranslateExec(pc)&~4095UL;int idx=(int)(frame>>12)&8191;var p=codeFast[idx];
        if(p==null||p.Frame!=frame){
            if(!codeAll.TryGetValue(frame,out p)){
                if(codeAll.Count>=24576){codeAll.Clear();Array.Clear(codeFast);}
                p=new CodePage{Frame=frame,Version=1,Slice=slice};
                CopyCodeStable(frame,p.Words,out p.Generation);
                codeAll[frame]=p;CodeReloads++;
            }
            codeFast[idx]=p;
        }
        if(p.Slice!=slice||!CodeCurrent(p)){
            long tc=TrackStats?System.Diagnostics.Stopwatch.GetTimestamp():0;
            CopyCodeStable(frame,previous,out p.Generation);
            if(!p.Words.AsSpan().SequenceEqual(previous)){previous.CopyTo(p.Words,0);p.Version++;CodeReloads++;OnInvalidateCodeFrame?.Invoke(frame);}
            p.Slice=slice;
            if(TrackStats){CodeSliceChecks++;CodeSliceTicks+=System.Diagnostics.Stopwatch.GetTimestamp()-tc;}
        }
        lastVa=pc>>12;lastPage=p;return p;
    }
    void CopyCodeStable(ulong frame,int[] words,out uint generation){
        // Read the generation before marking/sampling, then verify it again. A writer
        // that cleared the registry bit during the copy must not leave a stale snapshot.
        do{
            generation=FrameGen(frame);
            if(frame!=Ram.Zero)MarkCodeFrame(frame);
            Ram.CodeWords(frame,words);
        }while(Ram.IsSmp&&generation!=FrameGen(frame));
    }
    internal void InvalidateGuestCode(ulong va){
        // IC IVAU is by VA, but invalidate the actual frame even through an RX alias.
        if(!TryTranslateRead(va,out ulong p)&&!TryTranslateExec(va,out p)){Faulted=false;throw new PageFault(va,Access.Read);}
        Faulted=false;Modified(p);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal uint Fetch(ulong pc)=>(uint)Code(pc).Words[(int)(pc>>2)&1023];

    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal bool Modified(ulong p){
        if(!TryFrameIndex(p,out int pg))return false;
        long mask=1L<<(pg&63);
        if((Volatile.Read(ref isCodeFrame[pg>>6])&mask)!=0){ModifiedSlow(pg,mask);return true;}
        return false;
    }
    [MethodImpl(MethodImplOptions.NoInlining)]void ModifiedSlow(int pg,long mask){
        // Clear the bit atomically so physical frames recycled by Linux as stack/heap never trigger false SMC again.
        ulong frame=(ulong)pg<<12;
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
        ulong p=TranslateRead(a);if((int)(a&4095)+n<=4096)return Ram.DataRead(p,n);
        ulong v=0;for(int i=0;i<n;i++)v|=Ram.DataRead(TranslateRead(a+(uint)i),1)<<(8*i);return v;
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal void Write(ulong a,int n,ulong v){
        ulong p=TranslateWrite(a);var arm=Ram.Arm64;
        if((int)(a&4095)+n<=4096){if(arm==null)Ram.DataWrite(p,n,v);else arm.Write(p,n,v);Modified(p);return;}
        // Probe both pages before changing the first byte. Keep the checked PAs for the commit.
        ulong p2=TranslateWrite((a|4095UL)+1);
        int left=4096-(int)(a&4095);
        for(int i=0;i<n;i++){
            ulong pi=i<left?p+(uint)i:p2+(uint)(i-left);
            if(arm==null)Ram.DataWrite(pi,1,v>>(8*i));else arm.Write(pi,1,v>>(8*i));
        }
        Modified(p);Modified(p2);
    }
}
internal enum Kind:uint {Budget,Syscall,Fault,Illegal,Breakpoint,Misaligned,Interrupt}
internal interface IArm64Vm
{
    ulong Steps { get; }
    ulong CompiledSteps { get; }
    Kind StepPacket(nint box, Func<nint, ulong, ulong, Physical> getRam, uint mib, bool jit,
        ulong serial, ulong budget, ulong count, bool pending, ulong deadline,
        ulong hostCpuVal, out uint dir, out ulong addr, out ulong insn, out ulong left, out ulong cnt);
}
