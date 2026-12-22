// SPDX-License-Identifier: GPL-2.0-or-later
// Checked x86-64 execution core. The default path is the offline AOT DLL and the online DynJIT
// in Engine.Aot.cs; One() here is the semantic reference and the fallback used whenever that
// environment does not qualify (no translator DLL, host below x86-64-v3, translator disabled or
// rejected by the proof gate). Raw guest bytes are never executed on the host CPU: only
// translator-emitted host code, published write-then-execute, runs there. One vCPU per Cpu
// instance; the native kernel may run 1..8 of them (docs/adr/0016-smp-is-not-up-only.md).
// Unknown encodings trap at the original RIP. Each fetch checks EXEC, each operand checks its
// own permission.
using System.Buffers.Binary;
using System.Diagnostics;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics.X86;
using Chrix.G2;
namespace Chrix.X64;

internal sealed partial class Cpu(Physical ram)
{
    internal readonly Mmu M=new(ram);internal readonly byte[] Packet=new byte[800];
    // Single pinned AotState backing store (ABI 2: 832B = 104 words): [0..15]=GPRs,
    // [16..103]=AotState (ABI 1 was 808B = 101 words; ABI 2 appends ram_first/end/zero
    // as 64-bit words at r[101..103]). xmm@168 and ymmh@424 are MemoryMarshal views over
    // this very array (Engine.Aot.cs AotXmmView/AotYmmHiView), so the DLL and C# share one store.
    readonly ulong[] r=GC.AllocateArray<ulong>(AotStateWords,pinned:true);
    ulong rip { get=>r[16]; set=>r[16]=value; }
    ulong fs { get=>r[17]; set=>r[17]=value; }
    ulong gs { get=>r[18]; set=>r[18]=value; }
    // AotState.rflags and mxcsr occupy adjacent 32-bit lanes of word 19.
    uint flags { get=>(uint)r[19]; set=>r[19]=(r[19]&0xffffffff00000000UL)|value; }
    uint mxcsr { get=>(uint)(r[19]>>32); set=>r[19]=((ulong)value<<32)|(uint)r[19]; }
    uint trapAbi { get=>(uint)r[20]; set=>r[20]=value; }
    ulong cur,segment;byte rex,segPrefix;int width;bool hasRex,addr32;
    nint nativeBox;bool vecSynced,vecDirty;
    internal ulong Left,Count,Steps,Address,Instruction;internal uint Direction;internal nint IrqWordPtr{get;set;}internal bool DiagnoseSyscalls{get;set;}readonly HashSet<long> reportedSyscalls=[];
    // Debugging a trusted image only: translate the bytes *already consumed* by
    // its first failed decode. Never inspect past the fault or log registers.
    internal bool ReportFirstUnknown;
    void Unknown(){if(!ReportFirstUnknown)return;ReportFirstUnknown=false;
        int n=(int)Math.Min(cur-rip,15);Span<byte> bytes=stackalloc byte[n];for(int i=0;i<n;i++)bytes[i]=M.FetchByte(rip+(uint)i);
        Console.Error.WriteLine($"[x64-decode] rip=0x{rip:x} consumed={Convert.ToHexString(bytes)}");}
    const uint CF=1,PF=4,AF=16,ZF=64,SF=128,OF=2048;
    sealed class Unsupported:Exception;
    ulong Field(int i)=>BinaryPrimitives.ReadUInt64LittleEndian(Packet.AsSpan(i));
    void Put(int i,ulong n)=>BinaryPrimitives.WriteUInt64LittleEndian(Packet.AsSpan(i),n);
    [MethodImpl(MethodImplOptions.AggressiveInlining)]void EnsureVec(bool dirty){
        if(!vecSynced){LoadVec();}
        if(xmmLoaded&&xmmDirty){FlushXmmToPacket();vecDirty=true;}
        if(dirty){vecDirty=true;xmmLoaded=false;}
    }
    [MethodImpl(MethodImplOptions.NoInlining)]void LoadVec(){
        Marshal.Copy(IntPtr.Add(nativeBox,288),Packet,288,512);
        BinaryPrimitives.WriteUInt32LittleEndian(Packet.AsSpan(268),mxcsr);
        BinaryPrimitives.WriteUInt32LittleEndian(Packet.AsSpan(276),trapAbi);
        vecSynced=true;
    }
    void Load(){
        nint nb=nativeBox;
        xmmLoaded=false;xmmDirty=false;ymmLoaded=false;ymmDirty=false;aotYield=false;
        if(nb!=IntPtr.Zero){
            r[0]=(ulong)Marshal.ReadInt64(nb,0);
            r[1]=(ulong)Marshal.ReadInt64(nb,80);r[2]=(ulong)Marshal.ReadInt64(nb,88);r[3]=(ulong)Marshal.ReadInt64(nb,96);
            r[4]=(ulong)Marshal.ReadInt64(nb,248);
            r[5]=(ulong)Marshal.ReadInt64(nb,112);r[6]=(ulong)Marshal.ReadInt64(nb,120);r[7]=(ulong)Marshal.ReadInt64(nb,128);
            r[8]=(ulong)Marshal.ReadInt64(nb,136);r[9]=(ulong)Marshal.ReadInt64(nb,144);r[10]=(ulong)Marshal.ReadInt64(nb,152);
            r[11]=(ulong)Marshal.ReadInt64(nb,160);r[12]=(ulong)Marshal.ReadInt64(nb,168);r[13]=(ulong)Marshal.ReadInt64(nb,176);
            r[14]=(ulong)Marshal.ReadInt64(nb,184);r[15]=(ulong)Marshal.ReadInt64(nb,192);
            rip=(ulong)Marshal.ReadInt64(nb,256);flags=(uint)Marshal.ReadInt32(nb,264);
            mxcsr=(uint)Marshal.ReadInt32(nb,268);trapAbi=(uint)Marshal.ReadInt32(nb,276);
            fs=(ulong)Marshal.ReadInt64(nb,280);gs=(ulong)Marshal.ReadInt64(nb,216);
            vecSynced=false;vecDirty=false;return;
        }
        for(int i=0;i<16;i++)r[i]=Field(i switch{0=>0,4=>248,_=>(9+i)*8});rip=Field(256);flags=BinaryPrimitives.ReadUInt32LittleEndian(Packet.AsSpan(264));
        mxcsr=BinaryPrimitives.ReadUInt32LittleEndian(Packet.AsSpan(268));trapAbi=BinaryPrimitives.ReadUInt32LittleEndian(Packet.AsSpan(276));
        fs=Field(280);gs=Field(27*8);vecSynced=true;vecDirty=false;
    }
    void Store(){
        nint nb=nativeBox;
        if(nb!=IntPtr.Zero){
            Marshal.WriteInt64(nb,0,(long)r[0]);
            Marshal.WriteInt64(nb,80,(long)r[1]);Marshal.WriteInt64(nb,88,(long)r[2]);Marshal.WriteInt64(nb,96,(long)r[3]);
            Marshal.WriteInt64(nb,248,(long)r[4]);
            Marshal.WriteInt64(nb,112,(long)r[5]);Marshal.WriteInt64(nb,120,(long)r[6]);Marshal.WriteInt64(nb,128,(long)r[7]);
            Marshal.WriteInt64(nb,136,(long)r[8]);Marshal.WriteInt64(nb,144,(long)r[9]);Marshal.WriteInt64(nb,152,(long)r[10]);
            Marshal.WriteInt64(nb,160,(long)r[11]);Marshal.WriteInt64(nb,168,(long)r[12]);Marshal.WriteInt64(nb,176,(long)r[13]);
            Marshal.WriteInt64(nb,184,(long)r[14]);Marshal.WriteInt64(nb,192,(long)r[15]);
            Marshal.WriteInt64(nb,256,(long)rip);Marshal.WriteInt32(nb,264,(int)flags);
            if(vecDirty){
                Marshal.WriteInt32(nb,268,(int)mxcsr);
                if(vecSynced){
                    if(xmmLoaded&&xmmDirty)FlushXmmToPacket();
                    Marshal.Copy(Packet,288,IntPtr.Add(nb,288),512);
                }else if(xmmLoaded&&xmmDirty){
                    FlushXmmToNative(nb);
                }
            }else if(xmmLoaded&&xmmDirty){
                FlushXmmToNative(nb);
            }
            if(ymmDirty)FlushYmmToNative(nb);
            return;
        }
        if(xmmLoaded&&xmmDirty)FlushXmmToPacket();
        for(int i=0;i<16;i++)Put(i switch{0=>0,4=>248,_=>(9+i)*8},r[i]);Put(256,rip);BinaryPrimitives.WriteUInt32LittleEndian(Packet.AsSpan(264),flags);
        BinaryPrimitives.WriteUInt32LittleEndian(Packet.AsSpan(268),mxcsr);
    }
    // UP instruction bytes use the same checked, coherent executable-page view as
    // ARM64. Never access the next guest page until the decoder actually needs it.
    [MethodImpl(MethodImplOptions.AggressiveInlining)]byte Next(){if(cur-rip>=15)throw new Unsupported();ulong p=cur;byte b=M.FetchByte(p);cur=p+1;return b;}
    ulong Imm(int n){
        if((cur&4095)+(uint)n<=4096 && cur-rip+(uint)n<=15){ulong v=M.FetchExec(cur,n);cur+=(uint)n;return v;}
        ulong slow=0;for(int i=0;i<n;i++)slow|=(ulong)Next()<<(8*i);return slow;
    }
    static ulong Sign(ulong x,int n)=>n switch{1=>(ulong)(long)(sbyte)x,2=>(ulong)(long)(short)x,4=>(ulong)(long)(int)x,_=>x};
    static ulong Mask(int n)=>n==8?ulong.MaxValue:(1UL<<(n*8))-1;
    readonly record struct Operand(int Reg,ulong Base,bool Rip=false,bool Stack=false);
    Operand Mod(int spec){int mod=spec>>6,rm=spec&7,baseReg=rm+((rex&1)<<3);if(mod==3)return new(baseReg,0);
        ulong a=0;bool rel=false,stack=false;if(rm==4){int sib=Next(),idx=(sib>>3&7)+((rex&2)<<2),bp=sib&7;if(idx!=4)a=r[idx]<<(sib>>6);if(bp==5&&mod==0)a+=Sign(Imm(4),4);else{int b=bp+((rex&1)<<3);a+=r[b];stack=b is 4 or 5;}}
        else if(rm==5&&mod==0){a=Sign(Imm(4),4);rel=true;}else{a=r[baseReg];stack=baseReg==5;}
        if(mod==1)a+=Sign(Imm(1),1);if(mod==2)a+=Sign(Imm(4),4);return new(-1,a,rel,stack);}
    int Ext(int s)=>(s>>3&7)+((rex&4)<<1);
    ulong Addr(Operand o){ulong a=o.Base+(o.Rip?cur:0);return addr32?(uint)a:a;}
    bool High(Operand o)=>width==1&&!hasRex&&o.Reg is >=4 and <=7;
    ulong Get(Operand o)=>o.Reg<0?M.Read(segment+Addr(o),width):High(o)?(r[o.Reg-4]>>8)&255:r[o.Reg]&Mask(width);
    void Set(Operand o,ulong v){v&=Mask(width);if(o.Reg<0)M.Write(segment+Addr(o),width,v);else if(High(o))r[o.Reg-4]=(r[o.Reg-4]&~0xff00UL)|(v<<8);else r[o.Reg]=width<4?(r[o.Reg]&~Mask(width))|v:v;}
    void Exchange(Operand rm,Operand rg){
        if(rm.Reg<0&&M.Ram.IsSmp){
            ulong a=segment+Addr(rm);ProbeWrite(rm);
            if((a&4095)+(uint)width<=4096){ulong p=M.TranslateWrite(a);if(M.Ram.AtomicXchg(p,width,Get(rg),out ulong old)==1){M.Modified(p);Set(rg,old);return;}}
        }
        ulong a0=Get(rm),b=Get(rg);Set(rm,b);Set(rg,a0);
    }
    void ProbeWrite(Operand rm){if(rm.Reg>=0)return;ulong a=segment+Addr(rm);M.Translate(a,Access.Write);if((a&4095)+(uint)width>4096)M.Translate((a|4095UL)+1,Access.Write);}
    void CompareExchange(byte op,bool locked){if(op==0xb0)width=1;byte spec=Next();var rm=Mod(spec);if(locked&&rm.Reg>=0)throw new Unsupported();ProbeWrite(rm);
        var acc=new Operand(0,0);ulong src=Get(new(Ext(spec),0)),a=Get(acc);
        if(rm.Reg<0&&M.Ram.IsSmp){
            ulong ea=segment+Addr(rm);
            if((ea&4095)+(uint)width<=4096){ulong p=M.TranslateWrite(ea);if(M.Ram.AtomicCmpxchg(p,width,a,src,out ulong oldAtom)==1){M.Modified(p);Alu(7,acc,oldAtom);if(a!=oldAtom)Set(acc,oldAtom);return;}}
        }
        ulong old=Get(rm);Alu(7,acc,old);
        if(a==old)Set(rm,src);else{if(rm.Reg<0)Set(rm,old);Set(acc,old);}}
    void CompareExchange8(){byte spec=Next();if(spec>=0xc0||(spec&56)!=8||(rex&8)!=0)throw new Unsupported();var rm=Mod(spec);width=8;ProbeWrite(rm);
        ulong match=((ulong)(uint)r[2]<<32)|(uint)r[0],des=((ulong)(uint)r[1]<<32)|(uint)r[3];
        if(M.Ram.IsSmp){
            ulong ea=segment+Addr(rm);
            if((ea&4095)+8<=4096){ulong p=M.TranslateWrite(ea);if(M.Ram.AtomicCmpxchg(p,8,match,des,out ulong oldAtom)==1){M.Modified(p);bool eq=oldAtom==match;if(!eq){r[0]=(uint)oldAtom;r[2]=oldAtom>>32;}flags=(flags&~ZF)|(eq?ZF:0);return;}}
        }
        ulong old=Get(rm);bool same=old==match;
        Set(rm,same?des:old);if(!same){r[0]=(uint)old;r[2]=old>>32;}flags=(flags&~ZF)|(same?ZF:0);}
    void Xadd(byte op,bool locked){byte spec=Next();if(locked&&spec>=0xc0)throw new Unsupported();if(op==0xc0)width=1;var dst=Mod(spec);var src=new Operand(Ext(spec),0);ProbeWrite(dst);ulong add=Get(src);
        if(dst.Reg<0&&M.Ram.IsSmp){
            ulong ea=segment+Addr(dst);
            if((ea&4095)+(uint)width<=4096){ulong p=M.TranslateWrite(ea);if(M.Ram.AtomicXadd(p,width,add,out ulong oldAtom)==1){M.Modified(p);_=width switch{1=>FastAlu8(0,oldAtom,add),2=>FastAlu16(0,oldAtom,add),4=>FastAlu32(0,oldAtom,add),_=>FastAlu64(0,oldAtom,add)};Set(src,oldAtom);return;}}
        }
        ulong old=Get(dst);Alu(0,dst,add);if(dst.Reg!=src.Reg)Set(src,old);}
    void BitString(byte op,bool locked){byte spec=Next();int k=op==0xba?spec>>3&7:op switch{0xa3=>4,0xab=>5,0xb3=>6,_=>7};if(k<4||locked&&(spec>=0xc0||k==4))throw new Unsupported();var dst=Mod(spec);ulong index=op==0xba?Next():r[Ext(spec)];int bit=(int)index&(width*8-1);
        if(op!=0xba&&dst.Reg<0){long word=(long)Sign(index,width)>>(width==8?6:width==4?5:4);dst=dst with{Base=dst.Base+unchecked((ulong)(word*width))};}
        if(k!=4)ProbeWrite(dst);
        ulong mask=1UL<<bit;
        if(locked&&dst.Reg<0&&M.Ram.IsSmp){
            ulong ea=segment+Addr(dst);
            if((ea&4095)+(uint)width<=4096){ulong p=M.TranslateWrite(ea);uint rop=k==5?12U:k==6?13U:14U;if(M.Ram.AtomicRmw(p,width,rop,mask,out ulong oldAtom,out _)==1){M.Modified(p);flags=(flags&~CF)|(uint)((oldAtom>>bit)&1);return;}}
        }
        ulong v=Get(dst);if(k!=4)Set(dst,k==5?v|mask:k==6?v&~mask:v^mask);flags=(flags&~CF)|(uint)((v>>bit)&1);}
    bool TryLockedAluMem(int k,Operand dest,ulong b,bool keepCarry=false){
        if(!M.Ram.IsSmp||dest.Reg>=0||k is 2 or 3)return false;
        ulong ea=segment+Addr(dest);
        if((ea&4095)+(uint)width>4096)return false;
        ulong p=M.TranslateWrite(ea);
        uint rop=keepCarry?(k==0?8U:9U):(uint)k;
        if(M.Ram.AtomicRmw(p,width,rop,b,out ulong oldAtom,out _)!=1)return false;
        M.Modified(p);
        uint savedCf=keepCarry?(flags&CF):0U;
        _=width switch{1=>FastAlu8(k,oldAtom,b),2=>FastAlu16(k,oldAtom,b),4=>FastAlu32(k,oldAtom,b),_=>FastAlu64(k,oldAtom,b)};
        if(keepCarry)flags=(flags&~CF)|savedCf;
        return true;
    }
    void Locked(byte op){if(op==0x0f){byte second=Next();if(second==0xc7){CompareExchange8();return;}if(second is 0xc0 or 0xc1){Xadd(second,true);return;}if(second is 0xba or 0xab or 0xb3 or 0xbb){BitString(second,true);return;}if(second is not (0xb0 or 0xb1))throw new Unsupported();CompareExchange(second,true);return;}
        if(op<=0x31&&(op&7)<=1){byte m=Next();if(m>=0xc0)throw new Unsupported();var dest=Mod(m);if((op&1)==0)width=1;ulong right=Get(new(Ext(m),0));ProbeWrite(dest);if(!TryLockedAluMem(op>>3,dest,right))Alu(op>>3,dest,right);return;}
        if(op is 0xff or 0xfe){byte m=Next();int sub=m>>3&7;if(m>=0xc0||sub>1)throw new Unsupported();if(op==0xfe)width=1;var dest=Mod(m);ProbeWrite(dest);if(!TryLockedAluMem(sub==0?0:5,dest,1,true))Alu(sub==0?0:5,dest,1,true);return;}
        if(op is 0xf6 or 0xf7){
            byte spec0=Next();
            if(spec0>=0xc0||(spec0>>3&7)!=2)throw new Unsupported();
            if(op==0xf6)width=1;
            var dest=Mod(spec0);ProbeWrite(dest);
            // LOCK NOT leaves every flag unchanged. On SMP use the existing checked
            // native RMW operation (10=NOT); do not degrade to an unlocked load/store.
            if(M.Ram.IsSmp){
                ulong ea=segment+Addr(dest);
                if((ea&4095)+(uint)width>4096)throw new Unsupported();
                ulong p=M.TranslateWrite(ea);
                if(M.Ram.AtomicRmw(p,width,10U,0,out _,out _)!=1)throw new Unsupported();
                M.Modified(p);
            }else Set(dest,~Get(dest));
            return;
        }
        if(op is not (0x80 or 0x81 or 0x83))throw new Unsupported();byte spec=Next();int k=spec>>3&7;if(spec>=0xc0||k==7)throw new Unsupported();var rm=Mod(spec);
        if(op==0x80)width=1;int n=op is 0x80 or 0x83?1:Math.Min(4,width);ulong b=Sign(Imm(n),n);ProbeWrite(rm);if(!TryLockedAluMem(k,rm,b))Alu(k,rm,b);}
    // AMD64 XMM0..15 occupy kw_regs.v[0..15] in the kernel-owned 800-byte task packet.
    // No worker-local vector cache: scheduling two threads sharing a PGD must not share XMM.
    static int XmmSlot(int reg)=>288+16*reg;
    sealed class VectorAlignment(ulong address,Access access):Exception {internal readonly ulong Address=address;internal readonly Access Access=access;}
    (ulong Lo,ulong Hi) ReadXmm(Operand src,bool aligned=false){
        if(src.Reg>=0){EnsureVec(false);int off=XmmSlot(src.Reg);return (Field(off),Field(off+8));}
        ulong a=segment+Addr(src);
        if(aligned&&(a&15)!=0)throw new VectorAlignment(a,Access.Read); // #GP before paging
        return (M.Read(a,8),M.Read(a+8,8)); // complete both reads before changing a register
    }
    void WriteXmm(Operand dst,(ulong Lo,ulong Hi) v,bool aligned=false){
        if(dst.Reg>=0){EnsureVec(true);int off=XmmSlot(dst.Reg);Put(off,v.Lo);Put(off+8,v.Hi);return;}
        ulong a=segment+Addr(dst);
        if(aligned&&(a&15)!=0)throw new VectorAlignment(a,Access.Write);
        if((a&4095)>4080){M.Translate(a,Access.Write);M.Translate((a|4095UL)+1,Access.Write);}
        M.Write(a,8,v.Lo);M.Write(a+8,8,v.Hi);
    }
    void VectorMove(bool store,bool aligned=false){byte spec=Next();var rm=Mod(spec);var reg=new Operand(Ext(spec),0);
        if(store)WriteXmm(rm,ReadXmm(reg),aligned);else WriteXmm(reg,ReadXmm(rm,aligned));}
    void MoveIntXmm(bool store){byte spec=Next();var rm=Mod(spec);var reg=new Operand(Ext(spec),0);
        width=(rex&8)!=0?8:4;if(store)Set(rm,ReadXmm(reg).Lo);else WriteXmm(reg,(Get(rm),0));}
    void MoveLowQ(bool store){byte spec=Next();var rm=Mod(spec);var x=new Operand(Ext(spec),0);
        if(!store)(rm,x)=(x,rm);
        ulong val=x.Reg>=0?ReadXmm(x).Lo:M.Read(segment+Addr(x),8);
        if(rm.Reg>=0)WriteXmm(rm,(val,0));else M.Write(segment+Addr(rm),8,val);}
    static UInt128 Bits((ulong Lo,ulong Hi) x)=>((UInt128)x.Hi<<64)|x.Lo;
    static (ulong Lo,ulong Hi) Halves(UInt128 x)=>((ulong)x,(ulong)(x>>64));
    // Shared value semantics, not shared register banks: MMX aliases physical x87 registers;
    // the 66-prefixed SSE2 forms use independent, twice-as-wide XMM registers.
    static bool OriginalMmxBinary(byte op)=>op is >=0x60 and <=0x6b or >=0x74 and <=0x76
        or 0xd1 or 0xd2 or 0xd3 or 0xd5 or 0xd8 or 0xd9 or 0xdb or 0xdc or 0xdd or 0xdf
        or 0xe1 or 0xe2 or 0xe5 or 0xe8 or 0xe9 or 0xeb or 0xec or 0xed or 0xef
        or 0xf1 or 0xf2 or 0xf3 or 0xf5 or 0xf8 or 0xf9 or 0xfa or 0xfc or 0xfd or 0xfe;
    static ulong Lane(UInt128 v,int i,int bits)=>(ulong)(v>>(i*bits))&Mask(bits/8);
    static long SignedLane(ulong v,int bits)=>(long)(v<<(64-bits))>>(64-bits);
    static ulong Saturate(long n,int bits,bool signed)=>signed?(ulong)Math.Clamp(n,-(1L<<(bits-1)),(1L<<(bits-1))-1):
        (ulong)Math.Clamp(n,0L,(long)Mask(bits/8));
    static UInt128 PackedResult(byte op,UInt128 a,UInt128 b,int size){
        int total=size*8;
        if(op is 0xdb or 0xdf or 0xeb or 0xef)return op switch{0xdb=>a&b,0xdf=>~a&b,0xeb=>a|b,_=>a^b};
        UInt128 z=0;
        if(op is 0x60 or 0x61 or 0x62 or >=0x68 and <=0x6a or 0x6c or 0x6d){
            int bits=op>=0x6c?64:8<<(op&3),half=total/(2*bits),first=op is >=0x68 and <=0x6a or 0x6d?half:0;
            for(int i=0;i<half;i++)z|=((UInt128)Lane(a,first+i,bits)|((UInt128)Lane(b,first+i,bits)<<bits))<<(2*i*bits);
        }else if(op is 0x63 or 0x67 or 0x6b){
            int bits=op==0x6b?16:8,half=total/(bits*2);ulong mask=Mask(bits/8);
            for(int i=0;i<2*half;i++){long n=SignedLane(Lane(i<half?a:b,i%half,bits*2),bits*2);z|=(UInt128)(Saturate(n,bits,op!=0x67)&mask)<<(i*bits);}
        }else if(op is >=0xd1 and <=0xd3 or 0xe1 or 0xe2 or >=0xf1 and <=0xf3){
            int bits=8<<(op&3);ulong n=(ulong)b,mask=Mask(bits/8);
            for(int i=0;i<total/bits;i++){ulong x=Lane(a,i,bits);ulong v=(op&0xf0)==0xe0?(ulong)(SignedLane(x,bits)>>(int)Math.Min(n,(ulong)bits-1)):
                n>=(uint)bits?0:(op&0xf0)==0xd0?x>>(int)n:x<<(int)n;z|=(UInt128)(v&mask)<<(i*bits);}
        }else if(op==0xf5){
            for(int i=0;i<total/32;i++){int p=i*2;long v=SignedLane(Lane(a,p,16),16)*SignedLane(Lane(b,p,16),16)
                    +SignedLane(Lane(a,p+1,16),16)*SignedLane(Lane(b,p+1,16),16);z|=(UInt128)(uint)v<<(i*32);}
        }else if(op==0xf4){for(int i=0;i<total/64;i++)z|=(UInt128)(Lane(a,i*2,32)*Lane(b,i*2,32))<<(64*i);
        }else if(op==0xf6){for(int i=0;i<total/8;i++)z+=(UInt128)(uint)Math.Abs((int)Lane(a,i,8)-(int)Lane(b,i,8))<<(64*(i/8));
        }else{
            int bits=op switch{0x65 or 0x75 or 0xd5 or 0xd9 or 0xdd or 0xe3 or 0xe4 or 0xe5 or 0xe9 or 0xea or 0xed or 0xee or 0xf9 or 0xfd=>16,
                0x66 or 0x76 or 0xfa or 0xfe=>32,0xd4 or 0xfb=>64,_=>8};ulong mask=Mask(bits/8);
            for(int i=0;i<total/bits;i++){ulong x=Lane(a,i,bits),y=Lane(b,i,bits);long sx=SignedLane(x,bits),sy=SignedLane(y,bits);
                ulong v=op switch{0xfc or 0xfd or 0xfe or 0xd4=>x+y,0xf8 or 0xf9 or 0xfa or 0xfb=>x-y,
                    0xdc or 0xdd=>Saturate((long)x+(long)y,bits,false),0xd8 or 0xd9=>Saturate((long)x-(long)y,bits,false),
                    0xec or 0xed=>Saturate(sx+sy,bits,true),0xe8 or 0xe9=>Saturate(sx-sy,bits,true),
                    0x64 or 0x65 or 0x66=>sx>sy?mask:0,0x74 or 0x75 or 0x76=>x==y?mask:0,
                    0xd5=>x*y,0xe5=>(ulong)((sx*sy)>>16),0xe4=>(x*y)>>16,0xe0 or 0xe3=>(x+y+1)/2,
                    0xda=>Math.Min(x,y),0xde=>Math.Max(x,y),0xea=>(ulong)Math.Min(sx,sy),0xee=>(ulong)Math.Max(sx,sy),_=>throw new Unsupported()};z|=(UInt128)(v&mask)<<(i*bits);}
        }return z;}

    // FXStack stores FXSAVE's *logical* ST(0)..ST(7); MMn always denotes physical Rn.
    const uint MmxTrapAbi=0x58465032; // XFP2 in kw_regs._pad: paired #MF, #AC and #SS delivery
    const uint SimdTrapAbi=0x58465033; // XFP3 also distinguishes SIMD #XM (vector 19)
    const ulong MmxFaultTag=0x584436344d460000UL;
    const ulong SimdFaultTag=0x58443634584d0000UL;
    const ulong AddressTrapTag=0x5844363441440000UL;
    sealed class PendingX87(uint bits):Exception {internal readonly uint Bits=bits;}
    sealed class SimdFault(uint bits):Exception {internal readonly uint Bits=bits;}
    sealed class AddressTrap(uint vector):Exception {internal readonly uint Vector=vector;}
    int Top=>(Packet[FxEnv+3]>>3)&7;
    void WaitX87(){EnsureVec(false);uint faults=(uint)(Packet[FxEnv+2]&~Packet[FxEnv]&63);if(faults!=0)throw new PendingX87(faults);}
    ulong FpuAddress(Operand rm,int n,Access access){ulong a=segment+Addr(rm);
        static bool Canon(ulong v)=>((long)v>>47) is 0 or -1;
        if(!Canon(a)||!Canon(a+(uint)n-1)){if(rm.Stack&&segPrefix is not (0x64 or 0x65))throw new AddressTrap(12);throw new VectorAlignment(a,access);}
        if((flags&0x40000)!=0&&(a&(uint)(n-1))!=0)throw new AddressTrap(17);return a;}
    ulong Mm(int physical)=>Field(FxStack+16*((physical-Top)&7));
    void ZeroTop(){int top=Top;if(top==0)return;Span<byte> slots=stackalloc byte[128];Packet.AsSpan(FxStack,128).CopyTo(slots);
        for(int phys=0;phys<8;phys++)slots.Slice(((phys-top)&7)*16,16).CopyTo(Packet.AsSpan(FxStack+phys*16));Packet[FxEnv+3]&=0xc7;}
    void FinishMmx(int dst,ulong result){EnsureVec(true);ZeroTop();Packet[FxEnv+4]=0xff;if(dst<0)return;int off=FxStack+16*dst;Put(off,result);
        BinaryPrimitives.WriteUInt16LittleEndian(Packet.AsSpan(off+8),0xffff);}
    void MmxMove(byte op){byte spec=Next();var rm=Mod(spec);int reg=spec>>3&7;WaitX87();
        width=(op&1)!=0||(rex&8)!=0?8:4;bool gpr=(op&1)==0,store=(op&0x10)!=0;
        if(!store){ulong v=rm.Reg<0?M.Read(FpuAddress(rm,width,Access.Read),width):gpr?Get(rm):Mm(rm.Reg&7);FinishMmx(reg,v);return;}
        ulong src=Mm(reg);if(rm.Reg>=0&&!gpr)FinishMmx(rm.Reg&7,src);
        else if(rm.Reg<0){ulong a=FpuAddress(rm,width,Access.Write);ZeroTop();M.Write(a,width,src);FinishMmx(-1,0);} // store #PF normalizes TOP; #GP/#AC do not
        else{Set(rm,src);FinishMmx(-1,0);}
    }
    void PackedBinary(byte op,bool xmm){byte spec=Next();var rm=Mod(spec);
        if(xmm){var dst=new Operand(Ext(spec),0);var b=Bits(ReadXmm(rm,true));WriteXmm(dst,Halves(PackedResult(op,Bits(ReadXmm(dst)),b,16)));}
        else{int dst=spec>>3&7;WaitX87();int n=op is >=0x60 and <=0x62?4:8;ulong b=rm.Reg>=0?Mm(rm.Reg&7):M.Read(FpuAddress(rm,n,Access.Read),n);
            FinishMmx(dst,(ulong)PackedResult(op,Mm(dst),b,8));}}
    void PackedImmediate(byte op,bool xmm){byte spec=Next();if(spec<0xc0)throw new Unsupported();int sub=spec>>3&7,n=Next();
        if(xmm&&op==0x73&&sub is 3 or 7){var dst=Mod(spec);var v=Bits(ReadXmm(dst));WriteXmm(dst,Halves(n>=16?0:sub==3?v>>(8*n):v<<(8*n)));return;}
        byte shift=(byte)((sub switch{2=>0xd0,4 when op!=0x73=>0xe0,6=>0xf0,_=>throw new Unsupported()})+(op&3));
        if(xmm){var dst=Mod(spec);WriteXmm(dst,Halves(PackedResult(shift,Bits(ReadXmm(dst)),(uint)n,16)));}
        else{WaitX87();int dst=spec&7;FinishMmx(dst,(ulong)PackedResult(shift,Mm(dst),(uint)n,8));}}
    ushort Fsw {get=>BinaryPrimitives.ReadUInt16LittleEndian(Packet.AsSpan(FxEnv+2));set=>BinaryPrimitives.WriteUInt16LittleEndian(Packet.AsSpan(FxEnv+2),value);}
    void X87Control(byte op){EnsureVec(true);byte spec=Next();
        if(op==0xdb&&spec==0xe3){ZeroTop();Packet.AsSpan(FxEnv,24).Clear();BinaryPrimitives.WriteUInt16LittleEndian(Packet.AsSpan(FxEnv),0x37f);return;}
        if(op==0xdb&&spec==0xe2){Fsw&=0x7f00;return;} // FNCLEX incl. SF/ES/B, no wait
        if(op==0xdf&&spec==0xe0){r[0]=(r[0]&~0xffffUL)|Fsw;return;}
        int sub=spec>>3&7;if(spec>=0xc0||!(op==0xd9&&sub is 5 or 7||op==0xdd&&sub==7)){X87Data(op,spec);return;}var rm=Mod(spec);
        if(sub==5){WaitX87();ushort cw=(ushort)((M.Read(FpuAddress(rm,2,Access.Read),2)&0x1f3f)|0x40);
            BinaryPrimitives.WriteUInt16LittleEndian(Packet.AsSpan(FxEnv),cw);ushort fsw=Fsw;Fsw=(ushort)((fsw&~0x8080)|((fsw&~cw&63)!=0?0x8080:0));}
        else M.Write(FpuAddress(rm,2,Access.Write),2,op==0xdd?Fsw:BinaryPrimitives.ReadUInt16LittleEndian(Packet.AsSpan(FxEnv)));}
    void ShuffleDwords(){byte spec=Next();var rm=Mod(spec);int n=Next();UInt128 src=Bits(ReadXmm(rm,true)),z=0;for(int i=0;i<4;i++)z|=(UInt128)(uint)(src>>(32*(n>>(i*2)&3)))<<(i*32);WriteXmm(new(Ext(spec),0),Halves(z));}
    void ShuffleWords(bool high){byte spec=Next();var rm=Mod(spec);int ctl=Next();var src=ReadXmm(rm,true);ulong v=high?src.Hi:src.Lo,z=0;for(int i=0;i<4;i++)z|=(v>>(16*(ctl>>(2*i)&3))&65535)<<(16*i);WriteXmm(new(Ext(spec),0),high?(src.Lo,z):(z,src.Hi));}
    void ByteMask(){byte spec=Next();if(spec<0xc0)throw new Unsupported();var v=Bits(ReadXmm(Mod(spec)));uint result=0;for(int i=0;i<16;i++)result|=(uint)(v>>(i*8+7)&1)<<i;r[Ext(spec)]=result;}
    void MoveHalf(byte op,bool pd){byte spec=Next();var rm=Mod(spec);var x=new Operand(Ext(spec),0);var v=ReadXmm(x);bool high=(op&4)!=0;
        if((op&1)!=0){if(rm.Reg>=0)throw new Unsupported();M.Write(segment+Addr(rm),8,high?v.Hi:v.Lo);return;}
        if(pd&&rm.Reg>=0)throw new Unsupported();ulong value=rm.Reg<0?M.Read(segment+Addr(rm),8):high?ReadXmm(rm).Lo:ReadXmm(rm).Hi;
        WriteXmm(x,high?(v.Lo,value):(value,v.Hi));}
    // First 16 wire vector slots are XMM. The next ten preserve the legacy FPU
    // environment and 8x80-bit aliased ST/MM slots for FXSAVE/signal round trips.
    // MMX is enumerated only with the matching trap ABI; there is no full x87, XSAVE or AVX unit.
    // The scalar and vector FP paths implement DAZ. Keep this mask in sync
    // with the XSAVE signal frame and the DynJIT LDMXCSR reserved-bit test.
    const int FxEnv=544,FxStack=576;const uint MxcsrMask=0xffff;
    void FxState(){byte spec=Next();int group=spec>>3&7;if(spec>=0xc0){if(group is 5 or 6 or 7)return;throw new Unsupported();}var rm=Mod(spec);ulong a=segment+Addr(rm);
        if(group is 4 or 5 or 6){if(!V3Active)throw new Unsupported();ExecXsave(group,a);return;}
        if(group>3)throw new Unsupported();
        if(group>=2){if(group==2){uint value=(uint)M.Read(a,4);if((value&~MxcsrMask)!=0)throw new VectorAlignment(a,Access.Read);PutMxcsr(value);}else M.Write(a,4,GetMxcsr());return;}
        EnsureVec(group!=0);
        bool save=group==0;Access access=save?Access.Write:Access.Read;if((a&15)!=0)throw new VectorAlignment(a,access);
        // Architectural area is 512 bytes; the SW-reserved tail [464,512) is not written.
        // Stage the defined fields; failed loads never partially restore a task's state.
        Span<byte> fx=stackalloc byte[416];
        if(save){Packet.AsSpan(FxEnv,24).CopyTo(fx);if((rex&8)==0){fx.Slice(12,4).Clear();fx.Slice(20,4).Clear();}
            BinaryPrimitives.WriteUInt32LittleEndian(fx[24..],GetMxcsr());BinaryPrimitives.WriteUInt32LittleEndian(fx[28..],MxcsrMask);
            Packet.AsSpan(FxStack,128).CopyTo(fx[32..]);Packet.AsSpan(288,256).CopyTo(fx[160..]);
            M.Translate(a,access);if((a&4095)+(uint)fx.Length>4096)M.Translate((a|4095UL)+1,access);
            for(int i=0;i<fx.Length;i+=8)M.Write(a+(uint)i,8,BinaryPrimitives.ReadUInt64LittleEndian(fx[i..]));
        }else{for(int i=0;i<fx.Length;i+=8)BinaryPrimitives.WriteUInt64LittleEndian(fx[i..],M.Read(a+(uint)i,8));
            uint mx=BinaryPrimitives.ReadUInt32LittleEndian(fx[24..]);if((mx&~MxcsrMask)!=0)throw new VectorAlignment(a,Access.Read);
            if((rex&8)==0){fx.Slice(12,4).Clear();fx.Slice(20,4).Clear();}fx[5]=0;
            for(int i=0;i<8;i++)fx.Slice(32+i*16+10,6).Clear();fx[..24].CopyTo(Packet.AsSpan(FxEnv));fx.Slice(32,128).CopyTo(Packet.AsSpan(FxStack));
            fx[160..].CopyTo(Packet.AsSpan(288));PutMxcsr(mx);}}
    uint GetMxcsr()=>mxcsr;
    void PutMxcsr(uint v){mxcsr=v;vecDirty=true;if(vecSynced)BinaryPrimitives.WriteUInt32LittleEndian(Packet.AsSpan(268),v);}
    ulong sliceDeadline;
    sealed class StringInterrupt:Exception;
    void StringMove(byte op,bool repeat){if((op&1)==0)width=1;bool move=(op&0xfe)==0xa4;ulong delta=(flags&0x400)!=0?0UL-(uint)width:(uint)width;
        int done=0;
        if(repeat&&(flags&0x400)==0&&width==1&&r[1]>=8){
            if(!move){
                ulong fill8=(byte)r[0]*0x0101010101010101UL;
                while(r[1]>=8&&done<=4088&&(r[7]&4095)<=4088){if(done!=0&&(done&511)==0&&(ulong)Stopwatch.GetTimestamp()>=sliceDeadline)throw new StringInterrupt();
                    M.Write(r[7],8,fill8);r[7]+=8;r[1]-=8;done+=8;}
            }else{
                ulong s0=segment+r[6],d0=r[7];
                if(!(s0<d0&&d0-s0<8)){
                    while(r[1]>=8&&done<=4088&&((segment+r[6])&4095)<=4088&&(r[7]&4095)<=4088){if(done!=0&&(done&511)==0&&(ulong)Stopwatch.GetTimestamp()>=sliceDeadline)throw new StringInterrupt();
                        ulong v8=M.Read(segment+r[6],8);M.Write(r[7],8,v8);r[6]+=8;r[7]+=8;r[1]-=8;done+=8;}
                }
            }
        }
        for(;!repeat||r[1]!=0;done++){if(done==4096||(done!=0&&(done&63)==0&&(ulong)Stopwatch.GetTimestamp()>=sliceDeadline))throw new StringInterrupt();
            ulong v=move?M.Read(segment+r[6],width):r[0];M.Write(r[7],width,v);if(move)r[6]+=delta;r[7]+=delta;if(!repeat)break;r[1]--;}}
    uint ResultFlags(ulong raw){ulong v=raw&Mask(width),sign=1UL<<(width*8-1);return (v==0?ZF:0)|((v&sign)!=0?SF:0)|((BitOperations.PopCount((uint)(byte)v)&1)==0?PF:0);}
    void Alu(int k,Operand dst,ulong b,bool preserveCarry=false){ulong a=Get(dst),mask=Mask(width),s=1UL<<(8*width-1);b&=mask;ulong carry=k is 2 or 3?flags&CF:0;ulong value=k switch{0 or 2=>a+b+carry,1=>a|b,4=>a&b,3 or 5 or 7=>a-b-carry,6=>a^b,_=>throw new Unsupported()};ulong v=value&mask;uint f=ResultFlags(v);
        if(k is 0 or 2 or 3 or 5 or 7){bool sub=k is 3 or 5 or 7;if(sub?(UInt128)a<(UInt128)b+carry:(UInt128)a+b+carry>mask)f|=CF;if(((a^b^v)&16)!=0)f|=AF;if(((sub?a^b:~(a^b))&(a^v)&s)!=0)f|=OF;}
        if(k!=7)Set(dst,v);if(preserveCarry)f=(f&~CF)|(flags&CF);flags=(flags&~(CF|PF|AF|ZF|SF|OF))|f;}
    void ScalarTest(byte op){
        if((op&1)==0)width=1;
        Operand lhs=new(0,0);ulong rhs;
        if(op is 0x84 or 0x85){byte spec=Next();lhs=Mod(spec);rhs=Get(new(Ext(spec),0));}
        else rhs=width==8?Sign(Imm(4),4):Imm(width);
        // Decode the entire instruction (RIP-relative EA includes the immediate), then
        // read the operand. No write, even for EAX; a fault must leave RFLAGS untouched.
        uint result=ResultFlags(Get(lhs)&rhs);
        flags=(flags&~(CF|PF|AF|ZF|SF|OF))|result; // CF=OF=0; choose zero for undefined AF.
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]bool Test(int c){bool s=(flags&SF)!=0,o=(flags&OF)!=0,z=(flags&ZF)!=0,cf=(flags&CF)!=0;bool yes=(c>>1) switch{0=>o,1=>cf,2=>z,3=>cf||z,4=>s,5=>(flags&PF)!=0,6=>s!=o,_=>s!=o||z};return (c&1)==0?yes:!yes;}
    void Push(ulong v){ulong a=r[4]-8;M.Write(a,8,v);r[4]=a;}
    void Multiply(ulong a,ulong b,Operand dest,bool wide,bool signed){int bits=width*8;UInt128 prod=signed?(UInt128)((Int128)(long)Sign(a,width)*(long)Sign(b,width)):(UInt128)(a&Mask(width))*(b&Mask(width));
        ulong lo=(ulong)prod&Mask(width),hi=(ulong)(prod>>bits)&Mask(width);bool overflow=signed?(Int128)prod!=(long)Sign(lo,width):hi!=0;
        if(wide&&width==1){r[0]=(r[0]&~0xffffUL)|(ushort)prod;}else{Set(dest,lo);if(wide)Set(new(2,0),hi);}
        flags=(flags&~(CF|OF))|(overflow?CF|OF:0);}
    sealed class DivideFault:Exception;
    void Divide(ulong d,bool signed){int bits=width*8;ulong mask=Mask(width);if(d==0)throw new DivideFault();
        UInt128 raw=width==1?(ushort)r[0]:((UInt128)(r[2]&mask)<<bits)|(r[0]&mask);ulong q,rem;
        if(signed){int shift=128-2*bits;Int128 a=(Int128)(raw<<shift)>>shift,b=(long)Sign(d,width);
            if(a==Int128.MinValue&&b==-1)throw new DivideFault();Int128 v=a/b,bound=(Int128)1<<(bits-1);
            if(v < -bound||v>=bound)throw new DivideFault();q=(ulong)v&mask;rem=(ulong)(a%b)&mask;
        }else{UInt128 v=raw/d;if(v>mask)throw new DivideFault();q=(ulong)v;rem=(ulong)(raw%d);}
        if(width==1)r[0]=(r[0]&~0xffffUL)|(rem<<8)|q;else{Set(new(0,0),q);Set(new(2,0),rem);}}
    void Negate(Operand rm,ulong a){ulong v=0-a;Set(rm,v);flags=(flags&~(CF|PF|AF|ZF|SF|OF))|ResultFlags(v)|(a!=0?CF:0)|((a&15)!=0?AF:0)|(a==(1UL<<(width*8-1))?OF:0);}
    void Group3(byte op){if(op==0xf6)width=1;byte spec=Next();int k=spec>>3&7;var rm=Mod(spec);
        if(k==0){int len=Math.Min(4,width);ulong imm=Sign(Imm(len),len);flags=(flags&~(CF|PF|AF|ZF|SF|OF))|ResultFlags(Get(rm)&imm);return;}
        if(k==1)throw new Unsupported();ulong a=Get(rm);
        if(k==2)Set(rm,~a);else if(k==3)Negate(rm,a);
        else if(k<=5)Multiply(r[0],a,new(0,0),true,k==5);else Divide(a,k==7);}
    void ScanBit(bool reverse){byte spec=Next();ulong val=Get(Mod(spec));if(val!=0)Set(new(Ext(spec),0),(uint)(reverse?63-BitOperations.LeadingZeroCount(val):BitOperations.TrailingZeroCount(val)));flags=(flags&~ZF)|(val==0?ZF:0);}
    void DoubleShift(byte op){byte spec=Next();var dst=Mod(spec);int bits=width*8,count=((op&1)==0?Next():(byte)r[1])&(bits==64?63:31);ulong a=Get(dst),b=Get(new(Ext(spec),0));if(count==0){if(width==4&&dst.Reg>=0)r[dst.Reg]=(uint)a;return;}
        bool right=(op&8)!=0;UInt128 both=right?((UInt128)b<<bits)|a:((UInt128)a<<bits)|b;ulong result=(ulong)(right?both>>count:(both<<count)>>bits)&Mask(width);
        bool cf=((both>>(right?count-1:2*bits-count))&1)!=0;uint of=count==1&&((a^result)&(1UL<<(bits-1)))!=0?OF:0;Set(dst,result);flags=(flags&~(CF|PF|SF|ZF|(count==1?OF:0)))|ResultFlags(result)|(cf?CF:0)|of;}
    void CpuId(){uint leaf=(uint)r[0],sub=(uint)r[1];r[0]=r[1]=r[2]=r[3]=0;
        bool v3=V3Active;
        if(PairedMath){var c=hostMath!;if(leaf==0){r[0]=v3?0x0du:7u;r[3]=(uint)c.Vendor.B;r[2]=(uint)c.Vendor.D;r[1]=(uint)c.Vendor.C;}
            else if(leaf==1){r[0]=(uint)c.Model.A;
                r[1]=(1U<<31)|(1U<<23)|(c.Isa>=1?1U:0)|(c.Isa>=2?1U<<9:0)|(c.Isa>=3?1U<<19:0)|(c.Isa>=4?1U<<20:0)|(Aes.IsSupported?1U<<25:0)|(Pclmulqdq.IsSupported?1U<<1:0)
                    |(v3?(1U<<12)|(1U<<22)|(1U<<26)|(1U<<27)|(1U<<28)|(1U<<29):0);
                r[2]=(uint)c.Model.D&0x07808111U;}
            else if(leaf==7&&sub==0){r[3]=(1U<<29)|(v3?(1U<<3)|(1U<<5)|(1U<<8):0);}
            else if(leaf==0x0d&&v3){
                if(sub==0){r[0]=7;r[3]=832;r[1]=832;r[2]=0;}
                else if(sub==1){r[0]=1;r[3]=832;r[1]=0;r[2]=0;}
                else if(sub==2){r[0]=256;r[3]=576;r[1]=0;r[2]=0;}}
            else if(leaf==0x40000000){r[0]=0x40000000;r[3]=0x69726843;r[1]=0x72695678;r[2]=0x55504374;}
            else if(leaf==0x80000000)r[0]=0x80000001;else if(leaf==0x80000001){r[2]=(1U<<29)|(1U<<11);if(v3)r[1]|=1U<<5;}return;}
        // Synthetic UP CPU, not the host's CPUID. Advertises XFP4/x86-64-v3 only when kernel ABI is XFP4 and host supports AVX2.
        if(leaf==0){r[0]=v3?0x0du:trapAbi is SimdTrapAbi or XsaveTrapAbi?7u:1u;r[3]=0x69726843;r[2]=0x72695678;r[1]=0x55504374;} // ChrixVirtCPU
        else if(leaf==1){r[0]=0x600;
            if(v3)r[1]=(1U<<0)|(1U<<1)|(1U<<9)|(1U<<12)|(1U<<19)|(1U<<20)|(1U<<22)|(1U<<23)|(1U<<25)|(1U<<26)|(1U<<27)|(1U<<28)|(1U<<29)|(1U<<31);
            r[2]=(1U<<4)|(1U<<8)|(1U<<15)|(1U<<24); // virtual TSC, CX8, CMOV, FXSR
            if(trapAbi is MmxTrapAbi or SimdTrapAbi or XsaveTrapAbi)r[2]|=1U<<23; // paired #MF-capable kernel only
            if(v3)r[2]|=(1U<<0)|(1U<<25)|(1U<<26);} // FPU, SSE, SSE2
        else if(leaf==7&&sub==0&&trapAbi is SimdTrapAbi or XsaveTrapAbi){r[3]=(1U<<29)|(v3?(1U<<3)|(1U<<5)|(1U<<8):0);}
        else if(leaf==0x0d&&v3){
            if(sub==0){r[0]=7;r[3]=832;r[1]=832;r[2]=0;}
            else if(sub==1){r[0]=1;r[3]=832;r[1]=0;r[2]=0;}
            else if(sub==2){r[0]=256;r[3]=576;r[1]=0;r[2]=0;}}
        else if(leaf==0x80000000)r[0]=0x80000001;else if(leaf==0x80000001){r[2]=(1U<<29)|(1U<<11);if(v3)r[1]|=1U<<5;}}
    void Shift(int k,Operand dst,int n){if(k is not (0 or 1 or 2 or 3 or 4 or 5 or 7))throw new Unsupported();ulong v=Get(dst);int bits=width*8;n&=bits==64?63:31;if(n==0){if(width==4&&dst.Reg>=0)r[dst.Reg]=(uint)v;return;}ulong sign=1UL<<(bits-1),mask=Mask(width),signed=(v&sign)!=0?v|~mask:v;
        if(k<=1){int c=n%bits;ulong zrot=c==0?v:(k==0?v<<c|v>>(bits-c):v>>c|v<<(bits-c))&mask;Set(dst,zrot);bool cf=(zrot&(k==0?1UL:sign))!=0;flags=(flags&~CF)|(cf?CF:0);if(n==1){bool of=(zrot&sign)!=0^(k==0?cf:(zrot&(sign>>1))!=0);flags=(flags&~OF)|(of?OF:0);}return;}
        if(k<=3){int c=bits<32?n%(bits+1):n;UInt128 ring=((UInt128)(flags&CF)<<bits)|v;UInt128 rot=c==0?ring:(k==2?(ring<<c)|(ring>>(bits+1-c)):(ring>>c)|(ring<<(bits+1-c)));ulong zrot=(ulong)rot&mask;Set(dst,zrot);
            if(c!=0){bool cf=((rot>>bits)&1)!=0;flags=(flags&~CF)|(cf?CF:0);}
            if(n==1){bool of=((zrot&sign)!=0)^(k==2?(flags&CF)!=0:(zrot&(sign>>1))!=0);flags=(flags&~OF)|(of?OF:0);}return;}
        ulong z=(k==4?v<<n:k==5?v>>n:(ulong)((long)signed>>n))&mask;uint f=ResultFlags(z);if(n<=bits&&((k==4?v>>(bits-n):v>>(n-1))&1)!=0)f|=CF;
        if(n==1&&(k==4?((z&sign)!=0)!=((f&CF)!=0):k==5&&(v&sign)!=0))f|=OF;Set(dst,z);flags=(flags&~(CF|PF|ZF|SF|(n==1?OF:0)))|f;}
    Kind One(){cur=rip;rex=segPrefix=0;hasRex=addr32=false;segment=0;byte op=Next();
        bool locked=false,f3=false,f2=false,shortWord=false,repeat66=false;
        // Last segment override and last effective REX win. A legacy prefix after REX
        // cancels that REX. Next still enforces executable fetch and the 15-byte limit.
        while(true){
            if(op is >=0x40 and <=0x4f){hasRex=true;rex=(byte)(op-0x40);op=Next();continue;}
            if(op==0xf0)locked=true;else if(op==0xf3){f3=true;f2=false;}else if(op==0xf2){f2=true;f3=false;}else if(op==0x67)addr32=true;
            else if(op==0x66){repeat66|=shortWord;shortWord=true;}
            else if(op is 0x26 or 0x2e or 0x36 or 0x3e or 0x64 or 0x65)segPrefix=op;else break;
            hasRex=false;rex=0;op=Next();}
        segment=segPrefix==0x64?fs:segPrefix==0x65?gs:0;bool notrack=segPrefix==0x3e&&op==0xff;
        // 67 does not alter the relative displacement, stack width or target
        // width of direct branches in long mode (e.g. linker-relaxed PLT calls).
        bool relBranch=op is 0xe3 or 0xe8 or 0xe9 or 0xeb or >=0x70 and <=0x7f;
        bool addrScalar=op<0x40 || op is >=0x50 and <=0x5f or 0x69 or 0x6b or >=0x80 and <=0x8f or >=0x90 and <=0x99 or >=0xa0 and <=0xa3 or >=0xb0 and <=0xbf or 0xc0 or 0xc1 or 0xc6 or 0xc7 or >=0xd0 and <=0xd3 or 0xf6 or 0xf7 or 0xfe or 0xff;
        bool limited=addr32&&!relBranch&&!addrScalar||segPrefix is 0x26 or 0x36||segPrefix==0x3e&&!notrack,nopOnly=repeat66||segPrefix==0x2e;
        // ELF TLS descriptors use the standard linker relaxation padding
        // 66 48 8d ... / 66 66 48 e8 ...; REX.W wins for the LEA.
        if(!locked&&!f2&&!f3&&shortWord&&((op==0x8d&&(rex&8)!=0)||op==0xe8)){shortWord=false;nopOnly=false;}
        if(!locked&&!f2&&!f3&&!shortWord&&!hasRex&&!nopOnly&&op is 0xc4 or 0xc5&&V3Active){ExecVex(op);rip=cur;return Kind.Budget;}
        bool control=op==0x9b||op is >=0xd8 and <=0xdf;
        if(PairedMath&&!locked){
            if(op is >=0xd8 and <=0xdf&&!f2&&!f3){long tm=diagnoseStats?Stopwatch.GetTimestamp():0;HostX87(op,shortWord);if(diagnoseStats){hostMathTicks+=Stopwatch.GetTimestamp()-tm;RecordOneOp(0x870000|op);}rip=cur;return Kind.Budget;}
            if(op==0x0f){int pfx=f2?(shortWord?4:2):f3?3:shortWord?1:0;
                if(!repeat66&&segPrefix is not (0x26 or 0x2e or 0x36 or 0x3e)&&TryFastSimdOne(pfx)){rip=cur;return Kind.Budget;}
                long tm=diagnoseStats?Stopwatch.GetTimestamp():0;ulong saveCur=cur;if(HostSimd(pfx)){if(diagnoseStats){hostMathTicks+=Stopwatch.GetTimestamp()-tm;int s2=M.FetchByte(saveCur);RecordOneOp(0x500000|(pfx<<16)|s2);}rip=cur;return Kind.Budget;}}}
        if(diagnoseStats){int pfx=f2?2:f3?3:shortWord?1:locked?5:0;int sig=(pfx<<16)|op;if(op==0x0f){int s2=M.FetchByte(cur);sig=(pfx<<16)|0x0f00|s2;}RecordOneOp(sig);}
        if(limited&&((op!=0x0f&&!control)||locked||f3||shortWord))throw new Unsupported();
        if(notrack&&(shortWord||f3))throw new Unsupported();width=(rex&8)!=0?8:shortWord?2:4;
        if(f2){if(locked||limited||nopOnly||shortWord||op!=0x0f)throw new Unsupported();byte second=Next();
            if(second is 0x2a or 0x2c or 0x2d or 0x58 or 0x59 or 0x5a or >=0x5c and <=0x5f)ScalarFp(second);
            else if(second==0x70)ShuffleWords(false);
            else if(second is 0x10 or 0x11){EnsureVec(second==0x10);byte spec=Next();var rm=Mod(spec);int dst=XmmSlot(Ext(spec));if(second==0x11){if(rm.Reg>=0){EnsureVec(true);Put(XmmSlot(rm.Reg),Field(dst));}else M.Write(segment+Addr(rm),8,Field(dst));}
                else if(rm.Reg>=0)Put(dst,Field(XmmSlot(rm.Reg)));else{ulong v=M.Read(segment+Addr(rm),8);Put(dst,v);Put(dst+8,0);}} // MOVSD: register dest keeps upper half only for reg-to-reg
            else throw new Unsupported();}
        else if(locked){if(nopOnly||notrack||f3)throw new Unsupported();Locked(op);}
        else if(!nopOnly&&op is 0xa4 or 0xa5 or 0xaa or 0xab)StringMove(op,f3);
        else if(f3&&op is 0xc3 or 0x90 && !shortWord&&!nopOnly){if(op==0xc3){ulong v=M.Read(r[4],8);r[4]+=8;cur=v;}else if((rex&1)!=0)throw new Unsupported();} // REP RET is an ordinary near return; PAUSE is a hint on UP
        else if(f3){if(op!=0x0f||nopOnly)throw new Unsupported();byte second=Next();if(shortWord&&second!=0xb8)throw new Unsupported();
            if(second is 0x6f or 0x7f)VectorMove(second==0x7f);
            else if(second is 0x2a or 0x2c or 0x2d or 0x58 or 0x59 or 0x5a or >=0x5c and <=0x5f)ScalarFp(second,true);
            else if(second is 0x10 or 0x11){EnsureVec(second==0x10);byte spec=Next();var rm=Mod(spec);int dst=XmmSlot(Ext(spec));if(second==0x11){uint v=(uint)Field(dst);if(rm.Reg>=0){EnsureVec(true);int to=XmmSlot(rm.Reg);Put(to,(Field(to)&0xffffffff00000000UL)|v);}else M.Write(segment+Addr(rm),4,v);}
                else if(rm.Reg>=0)Put(dst,(Field(dst)&0xffffffff00000000UL)|(uint)Field(XmmSlot(rm.Reg)));else{ulong v=M.Read(segment+Addr(rm),4);Put(dst,v);Put(dst+8,0);}}
            else if(second==0x70)ShuffleWords(true);
            else if(second==0xb8&&(PairedMath||V3Active)){byte spec=Next();ulong value=Get(Mod(spec));Set(new(Ext(spec),0),(uint)BitOperations.PopCount(value));flags=(flags&~(CF|OF|SF|AF|ZF|PF))|(value==0?ZF:0);}
            else if(second==0x7e)MoveLowQ(false);
            else if(second is 0xbc or 0xbd){if(V3Active)ExecCountZeros(second==0xbd);else ScanBit(second==0xbd);}
            else if(second==0x1e){byte spec=Next();if(!(spec==0xfa&&!hasRex)&&((spec&0xf8)!=0xc8))throw new Unsupported();
                // ENDBR64 / RDSSP{D,Q}: IBT/SHSTK are disabled in this *guest*. RDSSP
                // leaves the destination intact (not zeroed); never read a host shadow stack pointer.
            }else throw new Unsupported();
        }
        else if(op==0x90&&(rex&1)==0){} // REX.B instead selects XCHG with r8, not a NOP.
        else if(control&&!shortWord){if(op==0x9b)WaitX87();else X87Control(op);}
        else if(nopOnly&&op!=0x0f)throw new Unsupported();
        else if(op is >=0x90 and <=0x97)Exchange(new((op&7)+((rex&1)<<3),0),new(0,0));
        else if(op is 0x86 or 0x87){if(op==0x86)width=1;byte spec=Next();var rm=Mod(spec);Exchange(rm,new(Ext(spec),0));}
        else if(op==0x8f){byte spec=Next();if((spec&56)!=0)throw new Unsupported();width=shortWord?2:8;ulong old=r[4],v=M.Read(old,width);r[4]=old+(uint)width;try{var dst=Mod(spec);Set(dst,v);}catch{r[4]=old;throw;}} // memory EA sees post-POP RSP; fault retains old RSP
        else if(op==0xfe){byte spec=Next();int k=spec>>3&7;if(k>1)throw new Unsupported();width=1;Alu(k==0?0:5,Mod(spec),1,true);}
        else if(op is 0x84 or 0x85 or 0xa8 or 0xa9)ScalarTest(op);
        else if(op is >=0xa0 and <=0xa3){if((op&1)==0)width=1;ulong address=segment+Imm(addr32?4:8);var ax=new Operand(0,0);if((op&2)==0)Set(ax,M.Read(address,width));else M.Write(address,width,Get(ax));}
        else if(op is 0xf6 or 0xf7)Group3(op);
        else if(op is 0x69 or 0x6b){byte spec=Next();var rm=Mod(spec);int n=op==0x6b?1:Math.Min(4,width);ulong imm=Sign(Imm(n),n);Multiply(Get(rm),imm,new(Ext(spec),0),false,true);}
        else if(op<0x40&&(op&7)<=5){int form=op&7,k=op>>3;if((form&1)==0)width=1;
            if(form>=4){int n=Math.Min(width,4);Alu(k,new(0,0),Sign(Imm(n),n));}
            else{byte spec=Next();var rm=Mod(spec);var reg=new Operand(Ext(spec),0);if(form<2)Alu(k,rm,Get(reg));else Alu(k,reg,Get(rm));}}
        else if(shortWord&&op is not (0x0f or 0x89 or 0x8b or 0x8c or 0x81 or 0x83 or 0xc7 or 0x98 or 0x99 or 0xc1 or 0xd1 or 0xd3 or 0xff) && op is not (>=0xb8 and <=0xbf))throw new Unsupported();
        else if(op==0x8c){byte spec=Next();int sreg=(spec>>3)&7;if(sreg>5)throw new Unsupported();var rm=Mod(spec);ulong sv=sreg switch{1=>0x33UL,2=>0x2bUL,_=>0UL};if(rm.Reg<0)width=2;Set(rm,sv);}
        else if(op==0xcf&&(rex&8)!=0){ulong sp=r[4],newIp=M.Read(sp,8),newCs=M.Read(sp+8,8),newFl=M.Read(sp+16,8),newSp=M.Read(sp+24,8),newSs=M.Read(sp+32,8);
            if((newCs&0xffff)!=0x33||(newSs&0xffff)!=0x2b||newIp>=(1UL<<47))throw new VectorAlignment(newIp,Access.Read);
            const uint user=0x240cd5;flags=(flags&~user)|((uint)newFl&user);r[4]=newSp;cur=newIp;}
        else if(op==0x98)Set(new(0,0),Sign(r[0],width/2));
        else if(op==0x99)Set(new(2,0),(r[0]&(1UL<<(width*8-1)))!=0?ulong.MaxValue:0);
        else if(op==0xc9){ulong sp=r[5],bp=M.Read(sp,8);r[4]=sp+8;r[5]=bp;}
        else if(op is 0xfc or 0xfd)flags=(flags&~0x400U)|(op==0xfd?0x400U:0);
        else if(op is 0xf5 or 0xf8 or 0xf9)flags=op==0xf5?flags^CF:op==0xf8?flags&~CF:flags|CF;
        else if(op==0x9e)flags=(flags&~0xd5U)|((uint)(r[0]>>8)&0xd5U);
        else if(op==0x9f)r[0]=(r[0]&~0xff00UL)|(((ulong)((flags&0xd5U)|2U))<<8);
        else if(op==0x9c)Push(flags&~0x30000U);else if(op==0x9d){uint v=(uint)M.Read(r[4],8);const uint user=0x240cd5;flags=(flags&~user)|(v&user);r[4]+=8;}
        else if(op is >=0xb0 and <=0xb7){width=1;Set(new((op&7)+((rex&1)<<3),0),Next());}
        else if(op is >=0xb8 and <=0xbf)Set(new((op&7)+((rex&1)<<3),0),Imm(width));
        else if(op is >=0x50 and <=0x57)Push(r[(op&7)+((rex&1)<<3)]);
        else if(op is >=0x58 and <=0x5f){ulong v=M.Read(r[4],8);r[4]+=8;r[(op&7)+((rex&1)<<3)]=v;}
        else if(op is 0x68 or 0x6a){int n=op==0x68?4:1;Push(Sign(Imm(n),n));}
        else if(op==0xe3){ulong d=Sign(Imm(1),1);if((addr32?(uint)r[1]:r[1])==0)cur+=d;}
        else if(op is 0xe8 or 0xe9 or 0xeb||op is >=0x70 and <=0x7f){int n=op is 0xe8 or 0xe9?4:1;ulong d=Sign(Imm(n),n);if(op==0xe8)Push(cur);if(op>=0xe8||Test(op&15))cur+=d;}
        else if(op is 0xc3 or 0xc2){ulong args=op==0xc2?Imm(2):0;ulong v=M.Read(r[4],8);r[4]+=8+args;cur=v;}
        else if(op==0x0f){byte second=Next();bool mmx=!shortWord&&(OriginalMmxBinary(second)||second is 0x6e or 0x6f or >=0x71 and <=0x73 or 0x77 or 0x7e or 0x7f);
            if(limited&&!mmx||nopOnly&&second!=0x1f&&!mmx)throw new Unsupported();
            if(second==5){if(DiagnoseSyscalls&&reportedSyscalls.Count<128&&reportedSyscalls.Add((long)r[0]))Console.Error.WriteLine($"[x64-syscall] nr={(long)r[0]} (first use)");rip=cur;r[1]=cur;r[11]=flags; // SYSCALL clobbers rcx,r11; kernel writes RAX at offset 0.
                nint nb=nativeBox;if(nb!=IntPtr.Zero){Marshal.WriteInt64(nb,64,(long)r[0]);Marshal.WriteInt64(nb,8,(long)r[6]);Marshal.WriteInt64(nb,16,(long)r[2]);Marshal.WriteInt64(nb,24,(long)r[10]);Marshal.WriteInt64(nb,32,(long)r[8]);Marshal.WriteInt64(nb,40,(long)r[9]);}
                else{Put(8*8,r[0]);Put(8,r[6]);Put(16,r[2]);Put(24,r[10]);Put(32,r[8]);Put(40,r[9]);}
                r[0]=r[7];return Kind.Syscall;}
            if(second is >=0x80 and <=0x8f&&!shortWord){ulong d=Sign(Imm(4),4);if(Test(second&15))cur+=d;}
            else if(OriginalMmxBinary(second))PackedBinary(second,shortWord);
            else if(!shortWord&&second is 0x6e or 0x6f or 0x7e or 0x7f)MmxMove(second);
            else if(!shortWord&&second==0x77){EnsureVec(true);WaitX87();ZeroTop();Packet[FxEnv+4]=0;}
            else if(second is >=0x71 and <=0x73)PackedImmediate(second,shortWord);
            else if(shortWord&&second is 0x6c or 0x6d or 0xd4 or 0xda or 0xde or 0xe0 or 0xe3 or 0xe4 or 0xea or 0xee or 0xf4 or 0xf6 or 0xfb)PackedBinary(second,true);
            else if(shortWord&&second==0x70)ShuffleDwords();
            else if(second==0xc6){byte spec=Next();var rm=Mod(spec);var dst=new Operand(Ext(spec),0);byte imm=Next();var a=ReadXmm(dst);var b=ReadXmm(rm,true);if(shortWord)WriteXmm(dst,((imm&1)==0?a.Lo:a.Hi,(imm&2)==0?b.Lo:b.Hi));
                else{uint Lane32((ulong Lo,ulong Hi) v,int i)=>(uint)((i<2?v.Lo:v.Hi)>>(32*(i&1)));WriteXmm(dst,(Lane32(a,imm&3)|(ulong)Lane32(a,imm>>2&3)<<32,Lane32(b,imm>>4&3)|(ulong)Lane32(b,imm>>6)<<32));}}
            else if(shortWord&&second==0xd7)ByteMask();
            else if(shortWord&&second is 0x6e or 0x7e)MoveIntXmm(second==0x7e);
            else if(shortWord&&second==0xd6)MoveLowQ(true);
            else if(second is 0x12 or 0x13 or 0x16 or 0x17)MoveHalf(second,shortWord);
            else if(second is 0x10 or 0x11 or 0x28 or 0x29)VectorMove((second&1)!=0,second>=0x28); // MOV[AU]P{S,D}
            else if(second is 0x2e or 0x2f)ScalarFp(second,!shortWord);
            else if(second is >=0x54 and <=0x57){byte spec=Next();var rm=Mod(spec);var dst=new Operand(Ext(spec),0);UInt128 a=Bits(ReadXmm(dst)),b=Bits(ReadXmm(rm,true));WriteXmm(dst,Halves(second switch{0x54=>a&b,0x55=>~a&b,0x56=>a|b,_=>a^b}));}
            else if(shortWord&&second is 0x6f or 0x7f)VectorMove(second==0x7f,true); // MOVDQA
            else if(second==0x1f){byte spec=Next();if((spec&56)!=0)throw new Unsupported();_=Mod(spec);} // /0: consume SIB/disp; no operand access
            else if(second==0x18&&!shortWord){byte spec=Next();if(spec>=0xc0||(spec&0x20)!=0)throw new Unsupported();_=Mod(spec);} // PREFETCHNTA/T0/T1/T2: hint, not a demand load
            else if(second==0x31&&!shortWord){r[0]=(uint)Count;r[2]=Count>>32;} // virtual instruction clock; not a host timing oracle
            else if(second==0x01&&!shortWord&&V3Active){byte spec=Next();if(spec!=0xd0||(uint)r[1]!=0)throw new Unsupported();EnsureYmm(false);r[0]=(uint)Xcr0;r[2]=(uint)(Xcr0>>32);}
            else if(second==0x38){byte s3=Next();
                if(!shortWord&&s3 is >=0xc8 and <=0xcd){byte spec=Next();var rm=Mod(spec);int rg=Ext(spec);int st=ExecShaNi(60+(s3-0xc8),rg,rm.Reg,0,rm.Reg<0?segment+Addr(rm):0,rm.Reg<0);if(st==2)ThrowIfMmuFault(M);}
                else if(V3Active&&s3 is 0xf0 or 0xf1){ExecMovbe(s3==0xf1);}
                else throw new Unsupported();}
            else if(second==0x3a){byte s3=Next();
                if(!shortWord&&s3==0xcc){byte spec=Next();var rm=Mod(spec);byte imm=Next();int rg=Ext(spec);int st=ExecShaNi(66,rg,rm.Reg,imm,rm.Reg<0?segment+Addr(rm):0,rm.Reg<0);if(st==2)ThrowIfMmuFault(M);}
                else if(shortWord&&s3==0x0f&&Ssse3.IsSupported){byte spec=Next();var rm=Mod(spec);byte imm=Next();int rg=Ext(spec);int st=ExecSimdOp(36,rg,rm.Reg,imm,rm.Reg<0?segment+Addr(rm):0,rm.Reg<0);if(st==2)ThrowIfMmuFault(M);}
                else throw new Unsupported();}
            else if(second==0xa2&&!shortWord)CpuId();
            else if(second==0xae&&!shortWord)FxState();
            else if(second==0xc7&&!shortWord)CompareExchange8();
            else if(second is >=0xc8 and <=0xcf && width!=2){var d=new Operand((second&7)+((rex&1)<<3),0);ulong v=Get(d);Set(d,width==8?BinaryPrimitives.ReverseEndianness(v):BinaryPrimitives.ReverseEndianness((uint)v));}
            else if(second==0xaf){byte spec=Next();var rm=Mod(spec);var rg=new Operand(Ext(spec),0);Multiply(Get(rg),Get(rm),rg,false,true);}
            else if(second is 0xa4 or 0xa5 or 0xac or 0xad)DoubleShift(second);
            else if(second is 0xb0 or 0xb1)CompareExchange(second,false);
            else if(second is 0xc0 or 0xc1)Xadd(second,false);
            else if(second is 0xbc or 0xbd)ScanBit(second==0xbd);
            else if(second is 0xa3 or 0xab or 0xb3 or 0xbb or 0xba)BitString(second,false);
            else if(second is 0xb6 or 0xb7 or 0xbe or 0xbf){byte spec=Next();var rm=Mod(spec);int dst=width;width=(second&1)==0?1:2;ulong val=Get(rm);if((second&8)!=0 && (val&(1UL<<(width*8-1)))!=0)val|=~Mask(width);width=dst;Set(new(Ext(spec),0),val);}
            else if(second is >=0x90 and <=0x9f){byte spec=Next();var rm=Mod(spec);width=1;Set(rm,Test(second&15)?1UL:0);}
            else if(second is >=0x40 and <=0x4f){byte spec=Next();var rm=Mod(spec);ulong val=Get(rm);if(Test(second&15))Set(new(Ext(spec),0),val);else if(width==4)r[Ext(spec)]=(uint)r[Ext(spec)];}
            else throw new Unsupported();}
        else if(op is 0xc0 or 0xc1 or 0xd0 or 0xd1 or 0xd2 or 0xd3){byte spec=Next();var rm=Mod(spec);if((op&1)==0)width=1;int n=op<0xd0?Next():op<0xd2?1:(byte)r[1];Shift(spec>>3&7,rm,n);}
        else if(op is 0x80 or 0x88 or 0x8a){width=1;byte spec=Next();var rm=Mod(spec);var rg=new Operand(Ext(spec),0);if(op==0x80){ulong imm=Next();Alu(spec>>3&7,rm,imm);}else if(op==0x88)Set(rm,Get(rg));else Set(rg,Get(rm));}
        else if(op==0x63){byte spec=Next();var rm=Mod(spec);int dst=width;width=4;ulong v=Sign(Get(rm),4);width=dst;Set(new(Ext(spec),0),v);}
        else if(op is 0x89 or 0x8b or 0x8d or 0xc6 or 0xc7 or 0x81 or 0x83 or 0xff){
            byte spec=Next();var rm=Mod(spec);var rg=new Operand(Ext(spec),0);int k=spec>>3&7;
            if(notrack&&k is not (2 or 4) || op==0xff&&width==2&&k>1)throw new Unsupported();
            switch(op){case 0x89:Set(rm,Get(rg));break;case 0x8b:Set(rg,Get(rm));break;case 0x8d:if(rm.Reg>=0)throw new Unsupported();Set(rg,Addr(rm));break;
            case 0xc6:case 0xc7:if(k!=0)throw new Unsupported();if(op==0xc6)width=1;int len=Math.Min(4,width);Set(rm,Sign(Imm(len),len));break;
            case 0x81:case 0x83:int n=op==0x83?1:Math.Min(4,width);ulong b=Sign(Imm(n),n);Alu(k,rm,b);break;
            case 0xff:if(k is 0 or 1)Alu(k==0?0:5,rm,1,true);else if(k is 2 or 4 or 6){width=8;ulong target=Get(rm);if(k==2)Push(cur);if(k==6)Push(target);else cur=target;}else throw new Unsupported();break;
            }}
        else throw new Unsupported();rip=cur;return Kind.Budget;}
    // A bounded managed decode + IL tier for frequently executed x86-64 basic blocks.
    // No guest bytes execute on the host CPU and no unsafe pointers touch guest memory.
    // Every memory operand goes through checked Mmu.Read/Write with exact fault RIP/count
    // and immediate self-modifying-code exit via M.WritesToCode.
    enum Op:byte {
        Nop,Mov,Imm,Lea,Load,Movzx,Movsx,Store,StoreImm,Push,PushImm,PushMem,Pop,PopMem,Leave,
        AluReg,AluImm,AluLoad,AluMemReg,AluMemImm,CmpMemReg,CmpMemImm,TestReg,TestImm,TestMemReg,TestMemImm,
        Shift,ShiftCl,Neg,Not,Inc,Dec,IncDecMem,ImulReg,ImulImm,MulDiv,Cmov,Setcc,
        BtReg,BtMem,BsfBsr,Bswap,SignExt,XchgReg,XchgMem,Cmpxchg,Xadd,Popcnt,
        SimdMov,SimdOp,Crc32,ScalarFp,VexOp,
        Jcc,Jmp,CallRel,CallInd,JmpInd,Ret
    }
    readonly record struct Micro(Op Op,byte Width,sbyte Dst,sbyte Src,byte Sub,sbyte Base,sbyte Index,byte ScaleSeg,ushort Off,ushort Next,ulong Val,ulong Imm2=0);
    sealed class Block{internal ulong Paddr;internal uint FrameGen,FallDelta;internal ulong Slice,TargetDelta;internal Micro[]? Ops;internal ulong[]? RawWords;internal int RawLen,Hits;internal short RawShift;internal bool SelfLoop,BackBranch,HasBudget;internal Func<Cpu,int,int>? Code;internal Block? Link1,Link2;internal ulong Link1Pc,Link2Pc,Link1Tok,Link2Tok;}
    readonly Block?[] blocks=new Block[262144];readonly Dictionary<ulong,Block> blockMap=new(65536);readonly byte[] decodeBuf=new byte[512],pageBuf=new byte[4096];
    internal int BlockThreshold=2,IlPromotion=384;internal bool EnableBlocks=true;internal ulong BlockSteps;
    const int MaxDecodedBlocks=524288,MaxLiveIl=65536;
    ulong blockPc,pollAt,cacheEpoch;
    static ulong[] PackWords(byte[] buf,int start,int len){
        int n=(len+7)>>3;var w=new ulong[n];int full=len>>3;var sp=buf.AsSpan(start,len);
        for(int i=0;i<full;i++)w[i]=BinaryPrimitives.ReadUInt64LittleEndian(sp.Slice(i<<3,8));
        int rem=len&7;
        if(rem!=0){ulong tail=0;int off=full<<3;for(int k=0;k<rem;k++)tail|=(ulong)sp[off+k]<<(k<<3);w[full]=tail;}
        return w;
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]static uint Flags8(byte v)=>(v==0?ZF:0)|((v&0x80)!=0?SF:0)|((BitOperations.PopCount(v)&1)==0?PF:0);
    [MethodImpl(MethodImplOptions.AggressiveInlining)]static uint Flags16(ushort v)=>(v==0?ZF:0)|((v&0x8000)!=0?SF:0)|((BitOperations.PopCount((uint)(byte)v)&1)==0?PF:0);
    [MethodImpl(MethodImplOptions.AggressiveInlining)]static uint Flags32(uint v)=>(v==0?ZF:0)|((v&0x80000000U)!=0?SF:0)|((BitOperations.PopCount((uint)(byte)v)&1)==0?PF:0);
    [MethodImpl(MethodImplOptions.AggressiveInlining)]static uint Flags64(ulong v)=>(v==0?ZF:0)|((v&(1UL<<63))!=0?SF:0)|((BitOperations.PopCount((uint)(byte)v)&1)==0?PF:0);
    [MethodImpl(MethodImplOptions.AggressiveInlining)]void FastCmp8(ulong a,ulong b){byte x=(byte)a,y=(byte)b,v=(byte)(x-y);uint f=Flags8(v)|(x<y?CF:0)|(((x^y^v)&16)!=0?AF:0)|(((x^y)&(x^v)&0x80)!=0?OF:0);flags=(flags&~(CF|PF|AF|ZF|SF|OF))|f;}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]void FastCmp16(ulong a,ulong b){ushort x=(ushort)a,y=(ushort)b,v=(ushort)(x-y);uint f=Flags16(v)|(x<y?CF:0)|(((x^y^v)&16)!=0?AF:0)|(((x^y)&(x^v)&0x8000)!=0?OF:0);flags=(flags&~(CF|PF|AF|ZF|SF|OF))|f;}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]void FastCmp32(ulong a,ulong b){uint x=(uint)a,y=(uint)b,v=x-y;uint f=Flags32(v)|(x<y?CF:0)|(((x^y^v)&16)!=0?AF:0)|(((x^y)&(x^v)&0x80000000U)!=0?OF:0);flags=(flags&~(CF|PF|AF|ZF|SF|OF))|f;}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]void FastCmp64(ulong a,ulong b){ulong v=a-b;uint f=Flags64(v)|(a<b?CF:0)|(((a^b^v)&16)!=0?AF:0)|(((a^b)&(a^v)&(1UL<<63))!=0?OF:0);flags=(flags&~(CF|PF|AF|ZF|SF|OF))|f;}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]void FastTest8(ulong a,ulong b){flags=(flags&~(CF|PF|AF|ZF|SF|OF))|Flags8((byte)(a&b));}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]void FastTest16(ulong a,ulong b){flags=(flags&~(CF|PF|AF|ZF|SF|OF))|Flags16((ushort)(a&b));}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]void FastTest32(ulong a,ulong b){flags=(flags&~(CF|PF|AF|ZF|SF|OF))|Flags32((uint)(a&b));}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]void FastTest64(ulong a,ulong b){flags=(flags&~(CF|PF|AF|ZF|SF|OF))|Flags64(a&b);}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]ulong FastAlu8(int k,ulong aa,ulong bb){
        byte a=(byte)aa,b=(byte)bb,v;uint f;
        switch(k){
            case 0:v=(byte)(a+b);f=Flags8(v)|((uint)a+b>255?CF:0)|(((a^b^v)&16)!=0?AF:0)|((~(a^b)&(a^v)&0x80)!=0?OF:0);break;
            case 1:v=(byte)(a|b);f=Flags8(v);break;
            case 4:v=(byte)(a&b);f=Flags8(v);break;
            case 5:case 7:v=(byte)(a-b);f=Flags8(v)|(a<b?CF:0)|(((a^b^v)&16)!=0?AF:0)|(((a^b)&(a^v)&0x80)!=0?OF:0);break;
            case 6:v=(byte)(a^b);f=Flags8(v);break;
            case 2:{uint c=flags&CF;v=(byte)(a+b+c);f=Flags8(v)|((uint)a+b+c>255?CF:0)|(((a^b^v)&16)!=0?AF:0)|((~(a^b)&(a^v)&0x80)!=0?OF:0);break;}
            default:{uint c=flags&CF;v=(byte)(a-b-c);f=Flags8(v)|((uint)a<(uint)b+c?CF:0)|(((a^b^v)&16)!=0?AF:0)|(((a^b)&(a^v)&0x80)!=0?OF:0);break;}
        }
        flags=(flags&~(CF|PF|AF|ZF|SF|OF))|f;return v;
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]ulong FastAlu16(int k,ulong aa,ulong bb){
        ushort a=(ushort)aa,b=(ushort)bb,v;uint f;
        switch(k){
            case 0:v=(ushort)(a+b);f=Flags16(v)|((uint)a+b>0xffff?CF:0)|(((a^b^v)&16)!=0?AF:0)|((~(a^b)&(a^v)&0x8000)!=0?OF:0);break;
            case 1:v=(ushort)(a|b);f=Flags16(v);break;
            case 4:v=(ushort)(a&b);f=Flags16(v);break;
            case 5:case 7:v=(ushort)(a-b);f=Flags16(v)|(a<b?CF:0)|(((a^b^v)&16)!=0?AF:0)|(((a^b)&(a^v)&0x8000)!=0?OF:0);break;
            case 6:v=(ushort)(a^b);f=Flags16(v);break;
            case 2:{uint c=flags&CF;v=(ushort)(a+b+c);f=Flags16(v)|((uint)a+b+c>0xffff?CF:0)|(((a^b^v)&16)!=0?AF:0)|((~(a^b)&(a^v)&0x8000)!=0?OF:0);break;}
            default:{uint c=flags&CF;v=(ushort)(a-b-c);f=Flags16(v)|((uint)a<(uint)b+c?CF:0)|(((a^b^v)&16)!=0?AF:0)|(((a^b)&(a^v)&0x8000)!=0?OF:0);break;}
        }
        flags=(flags&~(CF|PF|AF|ZF|SF|OF))|f;return v;
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]ulong FastAdd32(ulong aa,ulong bb){uint a=(uint)aa,b=(uint)bb,v=a+b;flags=(flags&~(CF|PF|AF|ZF|SF|OF))|Flags32(v)|(v<a?CF:0)|(((a^b^v)&16)!=0?AF:0)|((~(a^b)&(a^v)&0x80000000U)!=0?OF:0);return v;}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]ulong FastOr32(ulong aa,ulong bb){uint v=(uint)aa|(uint)bb;flags=(flags&~(CF|PF|AF|ZF|SF|OF))|Flags32(v);return v;}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]ulong FastAnd32(ulong aa,ulong bb){uint v=(uint)aa&(uint)bb;flags=(flags&~(CF|PF|AF|ZF|SF|OF))|Flags32(v);return v;}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]ulong FastSub32(ulong aa,ulong bb){uint a=(uint)aa,b=(uint)bb,v=a-b;flags=(flags&~(CF|PF|AF|ZF|SF|OF))|Flags32(v)|(a<b?CF:0)|(((a^b^v)&16)!=0?AF:0)|(((a^b)&(a^v)&0x80000000U)!=0?OF:0);return v;}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]ulong FastXor32(ulong aa,ulong bb){uint v=(uint)aa^(uint)bb;flags=(flags&~(CF|PF|AF|ZF|SF|OF))|Flags32(v);return v;}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]ulong FastAdd64(ulong a,ulong b){ulong v=a+b;flags=(flags&~(CF|PF|AF|ZF|SF|OF))|Flags64(v)|(v<a?CF:0)|(((a^b^v)&16)!=0?AF:0)|((~(a^b)&(a^v)&(1UL<<63))!=0?OF:0);return v;}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]ulong FastOr64(ulong a,ulong b){ulong v=a|b;flags=(flags&~(CF|PF|AF|ZF|SF|OF))|Flags64(v);return v;}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]ulong FastAnd64(ulong a,ulong b){ulong v=a&b;flags=(flags&~(CF|PF|AF|ZF|SF|OF))|Flags64(v);return v;}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]ulong FastSub64(ulong a,ulong b){ulong v=a-b;flags=(flags&~(CF|PF|AF|ZF|SF|OF))|Flags64(v)|(a<b?CF:0)|(((a^b^v)&16)!=0?AF:0)|(((a^b)&(a^v)&(1UL<<63))!=0?OF:0);return v;}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]ulong FastXor64(ulong a,ulong b){ulong v=a^b;flags=(flags&~(CF|PF|AF|ZF|SF|OF))|Flags64(v);return v;}
    [MethodImpl(MethodImplOptions.NoInlining)]void Cmp8NI(ulong a,ulong b)=>FastCmp8(a,b);
    [MethodImpl(MethodImplOptions.NoInlining)]void Cmp16NI(ulong a,ulong b)=>FastCmp16(a,b);
    [MethodImpl(MethodImplOptions.NoInlining)]void Cmp32NI(ulong a,ulong b)=>FastCmp32(a,b);
    [MethodImpl(MethodImplOptions.NoInlining)]void Cmp64NI(ulong a,ulong b)=>FastCmp64(a,b);
    [MethodImpl(MethodImplOptions.NoInlining)]void Test8NI(ulong a,ulong b)=>FastTest8(a,b);
    [MethodImpl(MethodImplOptions.NoInlining)]void Test16NI(ulong a,ulong b)=>FastTest16(a,b);
    [MethodImpl(MethodImplOptions.NoInlining)]void Test32NI(ulong a,ulong b)=>FastTest32(a,b);
    [MethodImpl(MethodImplOptions.NoInlining)]void Test64NI(ulong a,ulong b)=>FastTest64(a,b);
    [MethodImpl(MethodImplOptions.NoInlining)]ulong Add32NI(ulong a,ulong b)=>FastAdd32(a,b);
    [MethodImpl(MethodImplOptions.NoInlining)]ulong Or32NI(ulong a,ulong b)=>FastOr32(a,b);
    [MethodImpl(MethodImplOptions.NoInlining)]ulong And32NI(ulong a,ulong b)=>FastAnd32(a,b);
    [MethodImpl(MethodImplOptions.NoInlining)]ulong Sub32NI(ulong a,ulong b)=>FastSub32(a,b);
    [MethodImpl(MethodImplOptions.NoInlining)]ulong Xor32NI(ulong a,ulong b)=>FastXor32(a,b);
    [MethodImpl(MethodImplOptions.NoInlining)]ulong Add64NI(ulong a,ulong b)=>FastAdd64(a,b);
    [MethodImpl(MethodImplOptions.NoInlining)]ulong Or64NI(ulong a,ulong b)=>FastOr64(a,b);
    [MethodImpl(MethodImplOptions.NoInlining)]ulong And64NI(ulong a,ulong b)=>FastAnd64(a,b);
    [MethodImpl(MethodImplOptions.NoInlining)]ulong Sub64NI(ulong a,ulong b)=>FastSub64(a,b);
    [MethodImpl(MethodImplOptions.NoInlining)]ulong Xor64NI(ulong a,ulong b)=>FastXor64(a,b);
    [MethodImpl(MethodImplOptions.NoInlining)]ulong Alu8NI(int k,ulong a,ulong b)=>FastAlu8(k,a,b);
    [MethodImpl(MethodImplOptions.NoInlining)]ulong Alu16NI(int k,ulong a,ulong b)=>FastAlu16(k,a,b);
    [MethodImpl(MethodImplOptions.NoInlining)]ulong Alu32NI(int k,ulong a,ulong b)=>FastAlu32(k,a,b);
    [MethodImpl(MethodImplOptions.NoInlining)]ulong Alu64NI(int k,ulong a,ulong b)=>FastAlu64(k,a,b);
    [MethodImpl(MethodImplOptions.NoInlining)]ulong IncDecNI(int sub,int w,ulong a)=>FastIncDec(sub,w,a);
    [MethodImpl(MethodImplOptions.NoInlining)]ulong NegNI(int w,ulong a)=>FastNeg(w,a);
    [MethodImpl(MethodImplOptions.NoInlining)]ulong ShiftNI(int k,int w,ulong v,int n)=>FastShift(k,w,v,n);
    [MethodImpl(MethodImplOptions.NoInlining)]ulong ImulNI(int w,ulong a,ulong b)=>FastImul(w,a,b);
    [MethodImpl(MethodImplOptions.AggressiveInlining)]ulong FastAlu32(int k,ulong aa,ulong bb){
        uint a=(uint)aa,b=(uint)bb,v;uint f;
        switch(k){
            case 0:v=a+b;f=Flags32(v)|(v<a?CF:0)|(((a^b^v)&16)!=0?AF:0)|((~(a^b)&(a^v)&0x80000000U)!=0?OF:0);break;
            case 1:v=a|b;f=Flags32(v);break;
            case 4:v=a&b;f=Flags32(v);break;
            case 5:case 7:v=a-b;f=Flags32(v)|(a<b?CF:0)|(((a^b^v)&16)!=0?AF:0)|(((a^b)&(a^v)&0x80000000U)!=0?OF:0);break;
            case 6:v=a^b;f=Flags32(v);break;
            case 2:{uint c=flags&CF;v=a+b+c;f=Flags32(v)|(v<a||(c!=0&&v==a)?CF:0)|(((a^b^v)&16)!=0?AF:0)|((~(a^b)&(a^v)&0x80000000U)!=0?OF:0);break;}
            default:{uint c=flags&CF;v=a-b-c;f=Flags32(v)|(a<b||(c!=0&&a==b)?CF:0)|(((a^b^v)&16)!=0?AF:0)|(((a^b)&(a^v)&0x80000000U)!=0?OF:0);break;}
        }
        flags=(flags&~(CF|PF|AF|ZF|SF|OF))|f;return v;
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]ulong FastAlu64(int k,ulong a,ulong b){
        ulong v;uint f;
        switch(k){
            case 0:v=a+b;f=Flags64(v)|(v<a?CF:0)|(((a^b^v)&16)!=0?AF:0)|((~(a^b)&(a^v)&(1UL<<63))!=0?OF:0);break;
            case 1:v=a|b;f=Flags64(v);break;
            case 4:v=a&b;f=Flags64(v);break;
            case 5:case 7:v=a-b;f=Flags64(v)|(a<b?CF:0)|(((a^b^v)&16)!=0?AF:0)|(((a^b)&(a^v)&(1UL<<63))!=0?OF:0);break;
            case 6:v=a^b;f=Flags64(v);break;
            case 2:{ulong c=flags&CF;v=a+b+c;f=Flags64(v)|(v<a||(c!=0&&v==a)?CF:0)|(((a^b^v)&16)!=0?AF:0)|((~(a^b)&(a^v)&(1UL<<63))!=0?OF:0);break;}
            default:{ulong c=flags&CF;v=a-b-c;f=Flags64(v)|(a<b||(c!=0&&a==b)?CF:0)|(((a^b^v)&16)!=0?AF:0)|(((a^b)&(a^v)&(1UL<<63))!=0?OF:0);break;}
        }
        flags=(flags&~(CF|PF|AF|ZF|SF|OF))|f;return v;
    }
    [MethodImpl(MethodImplOptions.NoInlining)]int FastAluMem(int sub,int w,ulong addr,ulong rhs){
        bool locked=(sub&0x40)!=0;int k=sub&7;
        if(!M.TryProbeWrite(addr,w))return 2;
        if(locked&&M.Ram.IsSmp&&k is not (2 or 3)&&(addr&4095)+(uint)w<=4096&&M.TryTranslateWrite(addr,out ulong p)){
            if(M.Ram.AtomicRmw(p,w,(uint)k,rhs,out ulong oldA,out _)==1){
                _=w switch{1=>FastAlu8(k,oldA,rhs),2=>FastAlu16(k,oldA,rhs),4=>FastAlu32(k,oldA,rhs),_=>FastAlu64(k,oldA,rhs)};
                return M.Modified(p)?1:0;
            }
        }
        ulong lhs=M.TryReadN(addr,w);if(M.Faulted)return 2;
        ulong res=w switch{1=>FastAlu8(k,lhs,rhs),2=>FastAlu16(k,lhs,rhs),4=>FastAlu32(k,lhs,rhs),_=>FastAlu64(k,lhs,rhs)};
        return M.TryWriteN(addr,w,res);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]ulong FastIncDec(int sub,int w,ulong a){
        if(w==8){ulong v=sub==0?a+1:a-1;uint f=Flags64(v)|(((a^1UL^v)&16)!=0?AF:0)|(v==(sub==0?1UL<<63:(1UL<<63)-1)?OF:0);flags=(flags&~(PF|AF|ZF|SF|OF))|f;return v;}
        if(w==4){uint x=(uint)a,u=sub==0?x+1:x-1;uint f32=Flags32(u)|(((x^1U^u)&16)!=0?AF:0)|(u==(sub==0?0x80000000U:0x7fffffffU)?OF:0);flags=(flags&~(PF|AF|ZF|SF|OF))|f32;return u;}
        if(w==2){ushort x=(ushort)a,u=(ushort)(sub==0?x+1:x-1);uint f16=Flags16(u)|(((x^1U^u)&16)!=0?AF:0)|(u==(sub==0?0x8000:0x7fff)?OF:0);flags=(flags&~(PF|AF|ZF|SF|OF))|f16;return u;}
        byte xb=(byte)a,ub=(byte)(sub==0?xb+1:xb-1);uint f8=Flags8(ub)|(((xb^1U^ub)&16)!=0?AF:0)|(ub==(sub==0?0x80:0x7f)?OF:0);flags=(flags&~(PF|AF|ZF|SF|OF))|f8;return ub;
    }
    [MethodImpl(MethodImplOptions.NoInlining)]int FastIncDecMem(int sub,int w,ulong addr){
        bool locked=(sub&0x40)!=0;int k=sub&7;
        if(!M.TryProbeWrite(addr,w))return 2;
        if(locked&&M.Ram.IsSmp&&(addr&4095)+(uint)w<=4096&&M.TryTranslateWrite(addr,out ulong p)){
            uint rop=k==0?8U:9U;
            if(M.Ram.AtomicRmw(p,w,rop,1UL,out ulong oldA,out _)==1){
                _=FastIncDec(k,w,oldA);
                return M.Modified(p)?1:0;
            }
        }
        ulong lhs=M.TryReadN(addr,w);if(M.Faulted)return 2;
        ulong res=FastIncDec(k,w,lhs);
        return M.TryWriteN(addr,w,res);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]ulong FastNeg(int w,ulong a){
        if(w==8){ulong v=0-a;flags=(flags&~(CF|PF|AF|ZF|SF|OF))|Flags64(v)|(a!=0?CF:0)|((a&15)!=0?AF:0)|(a==(1UL<<63)?OF:0);return v;}
        if(w==4){uint x=(uint)a,u=0-x;flags=(flags&~(CF|PF|AF|ZF|SF|OF))|Flags32(u)|(x!=0?CF:0)|((x&15)!=0?AF:0)|(x==0x80000000U?OF:0);return u;}
        if(w==2){ushort x=(ushort)a,u=(ushort)(0-x);flags=(flags&~(CF|PF|AF|ZF|SF|OF))|Flags16(u)|(x!=0?CF:0)|((x&15)!=0?AF:0)|(x==0x8000?OF:0);return u;}
        byte xb=(byte)a,ub=(byte)(0-xb);flags=(flags&~(CF|PF|AF|ZF|SF|OF))|Flags8(ub)|(xb!=0?CF:0)|((xb&15)!=0?AF:0)|(xb==0x80?OF:0);return ub;
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]ulong FastShift(int k,int w,ulong v,int n){
        int bits=w*8;n&=bits==64?63:31;ulong mask=Mask(w);v&=mask;if(n==0)return v;ulong sign=1UL<<(bits-1);
        if(k<=1){int c=n%bits;ulong zrot=c==0?v:(k==0?v<<c|v>>(bits-c):v>>c|v<<(bits-c))&mask;bool cf=(zrot&(k==0?1UL:sign))!=0;flags=(flags&~CF)|(cf?CF:0);
            if(n==1){bool of=((zrot&sign)!=0)^(k==0?cf:(zrot&(sign>>1))!=0);flags=(flags&~OF)|(of?OF:0);}return zrot;}
        ulong signed=(v&sign)!=0?v|~mask:v;
        ulong z=(k==4?v<<n:k==5?v>>n:(ulong)((long)signed>>n))&mask;
        uint f=w==8?Flags64(z):w==4?Flags32((uint)z):w==2?Flags16((ushort)z):Flags8((byte)z);
        if(n<=bits&&((k==4?v>>(bits-n):v>>(n-1))&1)!=0)f|=CF;
        if(n==1&&(k==4?((z&sign)!=0)!=((f&CF)!=0):k==5&&(v&sign)!=0))f|=OF;
        flags=(flags&~(CF|PF|ZF|SF|(n==1?OF:0)))|f;return z;
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]ulong FastImul(int w,ulong a,ulong b){
        if(w==8){Int128 p=(Int128)(long)a*(long)b;ulong lo=(ulong)p;flags=(flags&~(CF|OF))|(p!=(long)lo?CF|OF:0);return lo;}
        if(w==4){long p32=(long)(int)a*(int)b;uint lo32=(uint)p32;flags=(flags&~(CF|OF))|(p32!=(int)lo32?CF|OF:0);return lo32;}
        int p16=(short)a*(short)b;ushort lo16=(ushort)p16;flags=(flags&~(CF|OF))|(p16!=(short)lo16?CF|OF:0);return lo16;
    }
    ulong FastBtReg(int k,int w,ulong dstVal,ulong index){
        int bit=(int)index&(w*8-1);flags=(flags&~CF)|(uint)((dstVal>>bit)&1);
        if(k==4)return w==4?(uint)dstVal:dstVal;
        ulong mask=1UL<<bit;ulong res=k==5?dstVal|mask:k==6?dstVal&~mask:dstVal^mask;
        return w==4?(uint)res:res;
    }
    [MethodImpl(MethodImplOptions.NoInlining)]int FastBtMem(int sub,int w,ulong addr,ulong index,bool isImm){
        bool locked=(sub&0x40)!=0;int k=sub&7;
        int bit=(int)index&(w*8-1);
        if(!isImm){long word=(long)Sign(index,w)>>(w==8?6:w==4?5:4);addr+=unchecked((ulong)(word*w));}
        if(k!=4&&!M.TryProbeWrite(addr,w))return 2;
        if(locked&&k!=4&&M.Ram.IsSmp&&(addr&4095)+(uint)w<=4096&&M.TryTranslateWrite(addr,out ulong p)){
            ulong mask=1UL<<bit;
            uint rop=k==5?12U:k==6?13U:14U;
            if(M.Ram.AtomicRmw(p,w,rop,mask,out ulong oldA,out _)==1){
                flags=(flags&~CF)|(uint)((oldA>>bit)&1);
                return M.Modified(p)?1:0;
            }
        }
        ulong v=M.TryReadN(addr,w);if(M.Faulted)return 2;
        int st=0;
        if(k!=4){ulong mask=1UL<<bit;st=M.TryWriteN(addr,w,k==5?v|mask:k==6?v&~mask:v^mask);if(st==2)return 2;}
        flags=(flags&~CF)|(uint)((v>>bit)&1);return st;
    }
    void FastBsfBsr(int sub,int w,int dst,ulong val){
        val&=Mask(w);
        if(sub>=2){
            int bits=w*8;
            ulong cnt=val==0?(ulong)bits:(sub==3?(ulong)(BitOperations.LeadingZeroCount(val)-(64-bits)):(ulong)BitOperations.TrailingZeroCount(val));
            PutReg(dst,w,cnt);
            flags=(flags&~(CF|ZF|SF|OF|PF|AF))|(val==0?CF:0)|(cnt==0?ZF:0);
            return;
        }
        flags=(flags&~ZF)|(val==0?ZF:0);
        if(val!=0)PutReg(dst,w,(uint)(sub!=0?63-BitOperations.LeadingZeroCount(val):BitOperations.TrailingZeroCount(val)));
    }
    void FastPopcnt(int w,int dst,ulong val){
        val&=Mask(w);PutReg(dst,w,(uint)BitOperations.PopCount(val));flags=(flags&~(CF|OF|SF|AF|ZF|PF))|(val==0?ZF:0);
    }
    [MethodImpl(MethodImplOptions.NoInlining)]int FastXchgMem(int w,int regIdx,ulong ea){
        if(!M.TryProbeWrite(ea,w))return 2;
        if(M.Ram.IsSmp&&(ea&4095)+(uint)w<=4096&&M.TryTranslateWrite(ea,out ulong p)&&M.Ram.AtomicXchg(p,w,r[regIdx],out ulong oldA)==1){
            int stA=M.Modified(p)?1:0;PutReg(regIdx,w,oldA);return stA;
        }
        ulong old=M.TryReadN(ea,w);if(M.Faulted)return 2;
        int st=M.TryWriteN(ea,w,r[regIdx]);
        PutReg(regIdx,w,old);return st;
    }
    [MethodImpl(MethodImplOptions.NoInlining)]int FastCmpxchg(int w,int dst,int src,ulong ea,bool isMem){
        if(isMem&&!M.TryProbeWrite(ea,w))return 2;
        if(isMem&&M.Ram.IsSmp&&(ea&4095)+(uint)w<=4096&&M.TryTranslateWrite(ea,out ulong p)){
            ulong a0=r[0],sv0=r[src],m0=Mask(w);
            if(M.Ram.AtomicCmpxchg(p,w,a0&m0,sv0&m0,out ulong oldA)==1){
                if(w==1)FastCmp8(a0,oldA);else if(w==2)FastCmp16(a0,oldA);else if(w==4)FastCmp32(a0,oldA);else FastCmp64(a0,oldA);
                if((a0&m0)!=(oldA&m0))PutReg(0,w,oldA);
                return M.Modified(p)?1:0;
            }
        }
        ulong old=isMem?M.TryReadN(ea,w):r[dst];if(isMem&&M.Faulted)return 2;
        ulong a=r[0],sv=r[src],mask=Mask(w);
        if(w==1)FastCmp8(a,old);else if(w==2)FastCmp16(a,old);else if(w==4)FastCmp32(a,old);else FastCmp64(a,old);
        if((a&mask)==(old&mask)){
            if(isMem)return M.TryWriteN(ea,w,sv);
            PutReg(dst,w,sv);return 0;
        }
        int st=isMem?M.TryWriteN(ea,w,old):0;
        PutReg(0,w,old);return st;
    }
    [MethodImpl(MethodImplOptions.NoInlining)]int FastXadd(int w,int dst,int src,ulong ea,bool isMem){
        if(isMem&&!M.TryProbeWrite(ea,w))return 2;
        if(isMem&&M.Ram.IsSmp&&(ea&4095)+(uint)w<=4096&&M.TryTranslateWrite(ea,out ulong p)){
            ulong add0=r[src];
            if(M.Ram.AtomicXadd(p,w,add0,out ulong oldA)==1){
                _=w switch{1=>FastAlu8(0,oldA,add0),2=>FastAlu16(0,oldA,add0),4=>FastAlu32(0,oldA,add0),_=>FastAlu64(0,oldA,add0)};
                PutReg(src,w,oldA);return M.Modified(p)?1:0;
            }
        }
        ulong old=isMem?M.TryReadN(ea,w):r[dst];if(isMem&&M.Faulted)return 2;
        ulong add=r[src];
        ulong sum=w switch{1=>FastAlu8(0,old,add),2=>FastAlu16(0,old,add),4=>FastAlu32(0,old,add),_=>FastAlu64(0,old,add)};
        int st=0;
        if(isMem)st=M.TryWriteN(ea,w,sum);else PutReg(dst,w,sum);
        if(isMem||dst!=src)PutReg(src,w,old);
        return st;
    }
    // Returns: 0 = ok, 2 = page fault (M.Faulted=true), 3 = #DE divide error (bail to One())
    [MethodImpl(MethodImplOptions.NoInlining)]int FastMulDiv(int sub,int w,int src,ulong ea,bool isMem){
        ulong d=isMem?M.TryReadN(ea,w):r[src];if(isMem&&M.Faulted)return 2;
        if(sub<=5){
            bool signed=sub==5;
            if(w==8){
                if(!signed){UInt128 p=(UInt128)r[0]*d;ulong lo=(ulong)p,hi=(ulong)(p>>64);r[0]=lo;r[2]=hi;flags=(flags&~(CF|OF))|(hi!=0?CF|OF:0);}
                else{Int128 p=(Int128)(long)r[0]*(long)d;ulong lo=(ulong)p,hi=(ulong)(p>>64);r[0]=lo;r[2]=hi;flags=(flags&~(CF|OF))|(p!=(long)lo?CF|OF:0);}
            }else if(w==4){
                if(!signed){ulong p=(ulong)(uint)r[0]*(uint)d;uint lo=(uint)p,hi=(uint)(p>>32);r[0]=lo;r[2]=hi;flags=(flags&~(CF|OF))|(hi!=0?CF|OF:0);}
                else{long p=(long)(int)r[0]*(int)d;uint lo=(uint)p,hi=(uint)((ulong)p>>32);r[0]=lo;r[2]=hi;flags=(flags&~(CF|OF))|(p!=(int)lo?CF|OF:0);}
            }else if(w==2){
                if(!signed){uint p=(uint)(ushort)r[0]*(ushort)d;ushort lo=(ushort)p,hi=(ushort)(p>>16);PutReg(0,2,lo);PutReg(2,2,hi);flags=(flags&~(CF|OF))|(hi!=0?CF|OF:0);}
                else{int p=(short)r[0]*(short)d;ushort lo=(ushort)p,hi=(ushort)((uint)p>>16);PutReg(0,2,lo);PutReg(2,2,hi);flags=(flags&~(CF|OF))|(p!=(short)lo?CF|OF:0);}
            }else{
                if(!signed){ushort p=(ushort)((byte)r[0]*(byte)d);r[0]=(r[0]&~0xffffUL)|p;flags=(flags&~(CF|OF))|((p>>8)!=0?CF|OF:0);}
                else{short p=(short)((sbyte)r[0]*(sbyte)d);r[0]=(r[0]&~0xffffUL)|(ushort)p;flags=(flags&~(CF|OF))|(p!=(sbyte)p?CF|OF:0);}
            }
            return 0;
        }
        bool sdiv=sub==7;
        ulong mask=Mask(w);d&=mask;if(d==0)return 3;
        if(w==8){
            if(!sdiv){
                if(r[2]==0){ulong a=r[0];r[0]=a/d;r[2]=a%d;return 0;}
                if(r[2]>=d)return 3;
                UInt128 raw=((UInt128)r[2]<<64)|r[0];UInt128 v=raw/d;if(v>ulong.MaxValue)return 3;
                r[0]=(ulong)v;r[2]=(ulong)(raw%d);return 0;
            }
            long b=(long)d;
            if((long)r[2]==((long)r[0]>>63)){
                long a=(long)r[0];if(a==long.MinValue&&b==-1)return 3;
                r[0]=(ulong)(a/b);r[2]=(ulong)(a%b);return 0;
            }
            Int128 num=((Int128)(long)r[2]<<64)|r[0];
            if(num==Int128.MinValue&&b==-1)return 3;
            Int128 q=num/b;if(q<long.MinValue||q>long.MaxValue)return 3;
            r[0]=(ulong)(long)q;r[2]=(ulong)(long)(num%b);return 0;
        }
        if(w==4){
            if(!sdiv){
                ulong raw32=((ulong)(uint)r[2]<<32)|(uint)r[0];ulong q32=raw32/d;if(q32>uint.MaxValue)return 3;
                r[0]=(uint)q32;r[2]=(uint)(raw32%d);return 0;
            }
            long rawS32=unchecked((long)(((ulong)(uint)r[2]<<32)|(uint)r[0]));long b32=(int)d;
            if(rawS32==long.MinValue&&b32==-1)return 3;
            long qS32=rawS32/b32;if(qS32<int.MinValue||qS32>int.MaxValue)return 3;
            r[0]=(uint)(int)qS32;r[2]=(uint)(int)(rawS32%b32);return 0;
        }
        int bits=w*8;
        UInt128 rawS=w==1?(ushort)r[0]:((UInt128)(r[2]&mask)<<bits)|(r[0]&mask);ulong qS,remS;
        if(sdiv){int shift=128-2*bits;Int128 a=(Int128)(rawS<<shift)>>shift,b=(long)Sign(d,w);
            if(a==Int128.MinValue&&b==-1)return 3;Int128 v=a/b,bound=(Int128)1<<(bits-1);
            if(v<-bound||v>=bound)return 3;qS=(ulong)v&mask;remS=(ulong)(a%b)&mask;
        }else{UInt128 v=rawS/d;if(v>mask)return 3;qS=(ulong)v;remS=(ulong)(rawS%d);}
        if(w==1)r[0]=(r[0]&~0xffffUL)|(remS<<8)|qS;else{PutReg(0,w,qS);PutReg(2,w,remS);}
        return 0;
    }
    static bool IsTerminal(Op op)=>op is Op.Jcc or Op.Jmp or Op.CallRel or Op.CallInd or Op.JmpInd or Op.Ret;
    static void Decode(Block b,byte[] buf,int availLen,bool allowPopcnt,bool allowV3=false,Dictionary<int,long>? trunc=null){
        DecodeSlice(buf,0,availLen,allowPopcnt,allowV3,out var ops,out uint fallDelta,out ulong targetDelta,out bool selfLoop,trunc);
        b.Ops=ops;b.FallDelta=fallDelta;b.TargetDelta=targetDelta;b.SelfLoop=selfLoop;b.RawShift=0;b.HasBudget=false;
        b.BackBranch=ops.Length>0&&ops[^1].Op is Op.Jcc or Op.Jmp&&(long)targetDelta<0;
        int keep=ops.Length>0?(int)fallDelta:Math.Min(4,availLen);
        b.RawLen=keep;b.RawWords=keep>0?PackWords(buf,0,keep):null;
    }
    static void DecodeSlice(byte[] buf,int startOff,int availLen,bool allowPopcnt,bool allowV3,out Micro[] outOps,out uint outFallDelta,out ulong outTargetDelta,out bool outSelfLoop,Dictionary<int,long>? trunc=null){
        var ops=new List<Micro>(16);int at=0;outOps=[];outFallDelta=0;outTargetDelta=0;outSelfLoop=false;
        void Trunc(int key){if(trunc!=null){trunc.TryGetValue(key,out long c);trunc[key]=c+1;}}
        bool Take(out byte v){if(at>=availLen){v=0;return false;}v=buf[startOff+at++];return true;}
        bool Immediate(int bytes,out ulong v){v=0;if(at>availLen-bytes)return false;for(int i=0;i<bytes;i++)v|=(ulong)buf[startOff+at++]<<(8*i);return true;}
        void Finish(int endAt,out Micro[] rOps,out uint rFall){
            if(ops.Count>=1){rFall=(uint)endAt;rOps=ops.ToArray();}
            else{rFall=0;rOps=[];}
        }
        bool ParseEa(byte m,byte rex,out sbyte rmReg,out sbyte eaBase,out sbyte eaIdx,out byte eaScale,out ulong eaDisp,out bool isRip){
            int mod=m>>6,rm=m&7;eaBase=-1;eaIdx=-1;eaScale=0;eaDisp=0;isRip=false;
            if(mod==3){rmReg=(sbyte)(rm+((rex&1)<<3));return true;}
            rmReg=-1;
            if(rm==4){if(!Take(out byte sib))return false;eaScale=(byte)(sib>>6);int idx=((sib>>3)&7)+((rex&2)<<2);if(idx!=4)eaIdx=(sbyte)idx;int bp=sib&7;
                if(bp==5&&mod==0){if(!Immediate(4,out ulong d))return false;eaDisp=Sign(d,4);}else eaBase=(sbyte)(bp+((rex&1)<<3));}
            else if(rm==5&&mod==0){if(!Immediate(4,out ulong d))return false;eaDisp=Sign(d,4);eaBase=-2;isRip=true;}
            else eaBase=(sbyte)(rm+((rex&1)<<3));
            if(mod==1){if(!Immediate(1,out ulong d))return false;eaDisp+=Sign(d,1);}
            else if(mod==2){if(!Immediate(4,out ulong d))return false;eaDisp+=Sign(d,4);}
            return true;
        }
        for(int n=0;n<32;n++){
            int insStart=at;ushort uOff=(ushort)insStart;
            if(!Take(out byte op)){Finish(insStart,out outOps,out outFallDelta);return;}
            byte rex=0,segPrefix=0;bool hasRex=false,locked=false,f3=false,f2=false,p66=false,repeat66=false,badPrefix=false;
            while(true){
                if(op is >=0x40 and <=0x4f){hasRex=true;rex=(byte)(op-0x40);if(!Take(out op)){Finish(insStart,out outOps,out outFallDelta);return;}continue;}
                if(op==0xf0){locked=true;}
                else if(op==0xf3){f3=true;f2=false;}else if(op==0xf2){f2=true;f3=false;}else if(op==0x66){repeat66|=p66;p66=true;}
                else if(op is 0x64 or 0x65 or 0x3e or 0x2e){segPrefix=op;}
                else if(op is 0x67 or 0x26 or 0x36){badPrefix=true;break;}
                else break;
                hasRex=false;rex=0;if(!Take(out op)){Finish(insStart,out outOps,out outFallDelta);return;}
            }
            if(badPrefix||(segPrefix==0x3e&&op!=0xff)||(segPrefix==0x2e&&op!=0x0f)||(locked&&(f2||f3||repeat66||segPrefix is 0x2e or 0x3e))){Trunc((badPrefix?0x10000:locked?0x100f0:0x20000)|op);Finish(insStart,out outOps,out outFallDelta);return;}
            byte segCode=segPrefix==0x64?(byte)1:segPrefix==0x65?(byte)2:(byte)0;
            bool IsHigh(int reg)=>!hasRex&&reg is >=4 and <=7;
            if(locked){
                byte lw=(rex&8)!=0?(byte)8:p66?(byte)2:(byte)4;
                if(op==0x0f){
                    if(!Take(out byte s2)){Finish(insStart,out outOps,out outFallDelta);return;}
                    if(s2 is 0xb0 or 0xb1 or 0xc0 or 0xc1 or 0xab or 0xb3 or 0xbb or 0xba){
                        if(!Take(out byte spec)||!ParseEa(spec,rex,out sbyte rm,out sbyte eb,out sbyte ei,out byte es,out ulong ed,out bool rr)||rm>=0){Finish(insStart,out outOps,out outFallDelta);return;}
                        int sub2=(spec>>3)&7;sbyte rg=(sbyte)(sub2+((rex&4)<<1));
                        if(s2==0xba){
                            if(sub2<5||!Immediate(1,out ulong bimm)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}
                            if(rr)ed=unchecked((ulong)at+ed);byte ssb=(byte)(es|(segCode<<2)|0x10);
                            ops.Add(new(Op.BtMem,lw,-1,-1,(byte)(sub2|0xc0),eb,ei,ssb,uOff,(ushort)at,ed,bimm));continue;
                        }
                        if(at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}
                        if(rr)ed=unchecked((ulong)at+ed);byte ss=(byte)(es|(segCode<<2)|0x10);ushort uN=(ushort)at;
                        if(s2 is 0xab or 0xb3 or 0xbb){byte bk=s2==0xab?(byte)5:s2==0xb3?(byte)6:(byte)7;ops.Add(new(Op.BtMem,lw,-1,rg,(byte)(bk|0x40),eb,ei,ss,uOff,uN,ed));continue;}
                        byte cw=(s2&1)==0?(byte)1:lw;if(cw==1&&IsHigh(rg)){Finish(insStart,out outOps,out outFallDelta);return;}
                        ops.Add(new(s2<=0xb1?Op.Cmpxchg:Op.Xadd,cw,-1,rg,0,eb,ei,ss,uOff,uN,ed));continue;
                    }
                    Trunc(0x10f00|s2);Finish(insStart,out outOps,out outFallDelta);return;
                }
                if(!Take(out byte lm)||!ParseEa(lm,rex,out sbyte lrm,out sbyte leb,out sbyte lei,out byte les,out ulong led,out bool lrr)||lrm>=0){Trunc(0x100f0);Finish(insStart,out outOps,out outFallDelta);return;}
                int lsub=(lm>>3)&7;sbyte lrg=(sbyte)(lsub+((rex&4)<<1));
                ulong LDisp()=>lrr?unchecked((ulong)at+led):led;
                byte lss=(byte)(les|(segCode<<2)|0x10);
                if(op<=0x31&&(op&7)<=1){
                    byte aw=(op&1)==0?(byte)1:lw;if((aw==1&&IsHigh(lrg))||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}
                    ops.Add(new(Op.AluMemReg,aw,-1,lrg,(byte)((op>>3)|0x40),leb,lei,lss,uOff,(ushort)at,LDisp()));continue;
                }
                if(op is 0x80 or 0x81 or 0x83&&lsub!=7){
                    byte aw=op==0x80?(byte)1:lw;int ib=op is 0x80 or 0x83?1:Math.Min(4,(int)aw);
                    if(!Immediate(ib,out ulong iv)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}
                    ulong val=op==0x80?iv:Sign(iv,ib);
                    ops.Add(new(Op.AluMemImm,aw,-1,-1,(byte)(lsub|0x40),leb,lei,lss,uOff,(ushort)at,LDisp(),val));continue;
                }
                if(op is 0x86 or 0x87&&at-insStart<=15){
                    byte xw=op==0x86?(byte)1:lw;if(xw==1&&IsHigh(lrg)){Finish(insStart,out outOps,out outFallDelta);return;}
                    ops.Add(new(Op.XchgMem,xw,-1,lrg,0,leb,lei,lss,uOff,(ushort)at,LDisp()));continue;
                }
                if(op is 0xfe or 0xff&&lsub<2&&at-insStart<=15){
                    byte iw=op==0xfe?(byte)1:lw;
                    ops.Add(new(Op.IncDecMem,iw,-1,-1,(byte)((lsub==0?0:5)|0x40),leb,lei,lss,uOff,(ushort)at,LDisp()));continue;
                }
                Trunc(0x100f0);Finish(insStart,out outOps,out outFallDelta);return;
            }
            if(f2){
                if(segPrefix!=0||repeat66||op!=0x0f||!Sse2.IsSupported){Trunc(0x20000|op);Finish(insStart,out outOps,out outFallDelta);return;}
                if(!Take(out byte s2)){Finish(insStart,out outOps,out outFallDelta);return;}
                if(!p66&&s2 is 0x10 or 0x11){
                    if(!Take(out byte spec)||!ParseEa(spec,rex,out sbyte rm,out sbyte eb,out sbyte ei,out byte es,out ulong ed,out bool rr)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}
                    sbyte rg=(sbyte)(((spec>>3)&7)+((rex&4)<<1));if(rr)ed=unchecked((ulong)at+ed);byte ss=(byte)(es|(segCode<<2)|(rm<0?0x10:0));
                    bool st=s2==0x11;ops.Add(new(Op.SimdMov,8,st?rm:rg,st?rg:rm,(byte)(st?7:6),eb,ei,ss,uOff,(ushort)at,ed));continue;
                }
                if(!p66&&s2 is 0x2a or 0x2c){
                    if(!Take(out byte spec)||!ParseEa(spec,rex,out sbyte rm,out sbyte eb,out sbyte ei,out byte es,out ulong ed,out bool rr)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}
                    sbyte rg=(sbyte)(((spec>>3)&7)+((rex&4)<<1));if(rr)ed=unchecked((ulong)at+ed);byte ss=(byte)(es|(segCode<<2)|(rm<0?0x10:0));
                    byte cw=(rex&8)!=0?(byte)8:(byte)4;
                    ops.Add(new(Op.ScalarFp,cw,rg,rm,(byte)(s2==0x2a?4:5),eb,ei,ss,uOff,(ushort)at,ed));continue;
                }
                if(!p66&&s2==0x70){
                    if(!Take(out byte spec)||!ParseEa(spec,rex,out sbyte rm,out sbyte eb,out sbyte ei,out byte es,out ulong ed,out bool rr)||!Immediate(1,out ulong iv)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}
                    sbyte rg=(sbyte)(((spec>>3)&7)+((rex&4)<<1));if(rr)ed=unchecked((ulong)at+ed);byte ss=(byte)(es|(segCode<<2)|(rm<0?0x10:0));
                    ops.Add(new(Op.SimdOp,16,rg,rm,33,eb,ei,ss,uOff,(ushort)at,ed,iv));continue;
                }
                if(s2==0x38&&allowPopcnt&&Sse42.IsSupported){
                    if(!Take(out byte s3)||s3 is not (0xf0 or 0xf1)||!Take(out byte spec)||!ParseEa(spec,rex,out sbyte rm,out sbyte eb,out sbyte ei,out byte es,out ulong ed,out bool rr)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}
                    byte cw=s3==0xf0?(byte)1:(rex&8)!=0?(byte)8:p66?(byte)2:(byte)4;
                    if(cw==1&&rm>=0&&IsHigh(rm)){Finish(insStart,out outOps,out outFallDelta);return;}
                    sbyte rg=(sbyte)(((spec>>3)&7)+((rex&4)<<1));if(rr)ed=unchecked((ulong)at+ed);byte ss=(byte)(es|(segCode<<2)|(rm<0?0x10:0));
                    ops.Add(new(Op.Crc32,cw,rg,rm,0,eb,ei,ss,uOff,(ushort)at,ed));continue;
                }
                Trunc(0x20f00|s2);Finish(insStart,out outOps,out outFallDelta);return;
            }
            if(f3){
                if(segPrefix!=0||repeat66){Finish(insStart,out outOps,out outFallDelta);return;}
                if(!p66&&op==0x90&&(rex&1)==0){if(at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}ops.Add(new(Op.Nop,8,-1,-1,0,-1,-1,0,uOff,(ushort)at,0));continue;}
                if(!p66&&op==0xc3){if(at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}ops.Add(new(Op.Ret,8,-1,-1,0,-1,-1,0,uOff,(ushort)at,0));outFallDelta=(uint)at;outOps=ops.ToArray();return;}
                if(op==0x0f){
                    if(!Take(out byte s2)){Finish(insStart,out outOps,out outFallDelta);return;}
                    if(!p66&&!hasRex&&s2==0x1e){if(!Take(out byte s3)||s3!=0xfa||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}ops.Add(new(Op.Nop,8,-1,-1,0,-1,-1,0,uOff,(ushort)at,0));continue;}
                    if(!p66&&Sse2.IsSupported&&s2 is 0x6f or 0x7f or 0x7e or 0x10 or 0x11){
                        if(!Take(out byte spec)||!ParseEa(spec,rex,out sbyte rm,out sbyte eb,out sbyte ei,out byte es,out ulong ed,out bool rr)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}
                        sbyte rg=(sbyte)(((spec>>3)&7)+((rex&4)<<1));if(rr)ed=unchecked((ulong)at+ed);byte ss=(byte)(es|(segCode<<2)|(rm<0?0x10:0));
                        bool st=s2 is 0x7f or 0x11;byte sk=s2 switch{0x6f=>0,0x7f=>1,0x7e=>4,0x10=>8,_=>9};byte sw=s2 is 0x10 or 0x11?(byte)4:s2==0x7e?(byte)8:(byte)16;
                        ops.Add(new(Op.SimdMov,sw,st?rm:rg,st?rg:rm,sk,eb,ei,ss,uOff,(ushort)at,ed));continue;
                    }
                    if(!p66&&Sse2.IsSupported&&s2==0x70){
                        if(!Take(out byte spec)||!ParseEa(spec,rex,out sbyte rm,out sbyte eb,out sbyte ei,out byte es,out ulong ed,out bool rr)||!Immediate(1,out ulong iv)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}
                        sbyte rg=(sbyte)(((spec>>3)&7)+((rex&4)<<1));if(rr)ed=unchecked((ulong)at+ed);byte ss=(byte)(es|(segCode<<2)|(rm<0?0x10:0));
                        ops.Add(new(Op.SimdOp,16,rg,rm,34,eb,ei,ss,uOff,(ushort)at,ed,iv));continue;
                    }
                    if(s2==0xb8&&allowPopcnt){
                        if(!Take(out byte spec)||!ParseEa(spec,rex,out sbyte rm,out sbyte eb,out sbyte ei,out byte es,out ulong ed,out bool rr)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}
                        byte pw=(rex&8)!=0?(byte)8:p66?(byte)2:(byte)4;sbyte rg=(sbyte)(((spec>>3)&7)+((rex&4)<<1));
                        if(rr)ed=unchecked((ulong)at+ed);byte ss=(byte)(es|(segCode<<2)|(rm<0?0x10:0));
                        ops.Add(new(Op.Popcnt,pw,rg,rm,0,eb,ei,ss,uOff,(ushort)at,ed));continue;}
                    if(s2 is 0xbc or 0xbd){
                        if(!Take(out byte spec)||!ParseEa(spec,rex,out sbyte rm,out sbyte eb,out sbyte ei,out byte es,out ulong ed,out bool rr)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}
                        byte bw=(rex&8)!=0?(byte)8:p66?(byte)2:(byte)4;sbyte rg=(sbyte)(((spec>>3)&7)+((rex&4)<<1));
                        if(rr)ed=unchecked((ulong)at+ed);byte ss=(byte)(es|(segCode<<2)|(rm<0?0x10:0));
                        ops.Add(new(Op.BsfBsr,bw,rg,rm,(byte)((s2==0xbd?1:0)|(allowV3?2:0)),eb,ei,ss,uOff,(ushort)at,ed));continue;}
                    Trunc(0x30f00|s2);Finish(insStart,out outOps,out outFallDelta);return;
                }
                Trunc(0x30000|op);Finish(insStart,out outOps,out outFallDelta);return;
            }
            if(allowV3&&!p66&&!repeat66&&!hasRex&&segPrefix is 0 or 0x64 or 0x65&&op is 0xc4 or 0xc5){
                int vR,vX,vB,vMap,vW,vVvvv,vL,vPp;
                if(op==0xc5){
                    if(!Take(out byte b1)){Finish(insStart,out outOps,out outFallDelta);return;}
                    vR=((b1>>7)^1)&1;vX=0;vB=0;vMap=1;vW=0;vVvvv=(~b1>>3)&15;vL=(b1>>2)&1;vPp=b1&3;
                }else{
                    if(!Take(out byte b1)||!Take(out byte b2)){Finish(insStart,out outOps,out outFallDelta);return;}
                    vR=((b1>>7)^1)&1;vX=((b1>>6)^1)&1;vB=((b1>>5)^1)&1;vMap=b1&31;vW=(b2>>7)&1;vVvvv=(~b2>>3)&15;vL=(b2>>2)&1;vPp=b2&3;
                }
                if(vMap is <1 or >3||!Take(out byte vop)){Trunc(0x40000|op);Finish(insStart,out outOps,out outFallDelta);return;}
                if(vMap==1&&vPp==0&&vop==0x77&&at-insStart<=15){
                    ops.Add(new(Op.VexOp,16,-1,-1,(byte)(vL!=0?37:36),-1,-1,0,uOff,(ushort)at,0));continue;
                }
                byte vrex=(byte)((vW<<3)|(vR<<2)|(vX<<1)|vB);
                if(!Take(out byte vspec)||!ParseEa(vspec,vrex,out sbyte vrm,out sbyte veb,out sbyte vei,out byte ves,out ulong ved,out bool vrr)){Trunc(0x40000|op);Finish(insStart,out outOps,out outFallDelta);return;}
                int vsub3=(vspec>>3)&7;sbyte vrg=(sbyte)(vsub3+((vrex&4)<<1));byte vgw=vW!=0?(byte)8:(byte)4;
                ulong VDisp()=>vrr?unchecked((ulong)at+ved):ved;
                byte Vss()=>(byte)(ves|(segCode<<2)|(vrm<0?0x10:0));
                ulong VMeta(byte imm8=0)=>(ulong)(vVvvv|(vL<<4)|(imm8<<8));
                if(vL==0){
                    if(vMap==2&&vPp==0&&vop==0xf2&&at-insStart<=15){ops.Add(new(Op.VexOp,vgw,vrg,vrm,16,veb,vei,Vss(),uOff,(ushort)at,VDisp(),VMeta()));continue;}
                    if(vMap==2&&vPp==0&&vop==0xf3&&vsub3 is 1 or 2 or 3&&at-insStart<=15){ops.Add(new(Op.VexOp,vgw,(sbyte)vVvvv,vrm,(byte)(16+vsub3),veb,vei,Vss(),uOff,(ushort)at,VDisp(),VMeta()));continue;}
                    if(vMap==2&&vop==0xf7&&vPp is 1 or 2 or 3&&at-insStart<=15){ops.Add(new(Op.VexOp,vgw,vrg,vrm,(byte)(19+vPp),veb,vei,Vss(),uOff,(ushort)at,VDisp(),VMeta()));continue;}
                    if(vMap==3&&vPp==3&&vop==0xf0){if(Immediate(1,out ulong riv)&&at-insStart<=15){ops.Add(new(Op.VexOp,vgw,vrg,vrm,23,veb,vei,Vss(),uOff,(ushort)at,VDisp(),VMeta((byte)riv)));continue;}Trunc(0x40000|op);Finish(insStart,out outOps,out outFallDelta);return;}
                }
                if(vMap==1&&at-insStart<=15){
                    if((vPp is 0 or 1&&vop is 0x10 or 0x11 or 0x28 or 0x29)||(vPp is 1 or 2&&vop is 0x6f or 0x7f)){
                        bool st=vop is 0x11 or 0x29 or 0x7f,al=vop is 0x28 or 0x29||(vPp==1&&vop is 0x6f or 0x7f);
                        ops.Add(new(Op.VexOp,(byte)(vL!=0?32:16),st?vrm:vrg,st?vrg:vrm,(byte)((st?1:0)|(al?2:0)),veb,vei,Vss(),uOff,(ushort)at,VDisp(),VMeta()));continue;
                    }
                    if(vPp is 2 or 3&&vop is 0x10 or 0x11){
                        bool isD=vPp==3,st=vop==0x11;
                        ops.Add(new(Op.VexOp,(byte)(isD?8:4),st?vrm:vrg,st?vrg:vrm,(byte)(4+(isD?2:0)+(st?1:0)),veb,vei,Vss(),uOff,(ushort)at,VDisp(),VMeta()));continue;
                    }
                    if((vPp==1&&vop is 0x6e or 0x7e or 0xd6)||(vPp==2&&vop==0x7e)){
                        byte sk,mw;sbyte vd,vs;
                        if(vPp==2&&vop==0x7e){sk=8;mw=8;vd=vrg;vs=vrm;}
                        else if(vop==0xd6){sk=9;mw=8;vd=vrm;vs=vrg;}
                        else if(vop==0x6e){sk=10;mw=vgw;vd=vrg;vs=vrm;}
                        else{sk=11;mw=vgw;vd=vrm;vs=vrg;}
                        ops.Add(new(Op.VexOp,mw,vd,vs,sk,veb,vei,Vss(),uOff,(ushort)at,VDisp(),VMeta()));continue;
                    }
                    if((vPp is 0 or 1&&vop is 0x54 or 0x55 or 0x56 or 0x57)||(vPp==1&&vop is 0xdb or 0xdf or 0xeb or 0xef)){
                        byte sk=vop switch{0x54 or 0xdb=>12,0x55 or 0xdf=>13,0x56 or 0xeb=>14,_=>15};
                        ops.Add(new(Op.VexOp,(byte)(vL!=0?32:16),vrg,vrm,sk,veb,vei,Vss(),uOff,(ushort)at,VDisp(),VMeta()));continue;
                    }
                    if(vPp is 0 or 1&&vop is 0x2e or 0x2f){
                        byte sk=(byte)((vPp==1?0:2)+(vop==0x2f?1:0));
                        ops.Add(new(Op.ScalarFp,(byte)(vPp==1?8:4),vrg,vrm,sk,veb,vei,Vss(),uOff,(ushort)at,VDisp()));continue;
                    }
                    if(vPp==3&&vop is 0x2a or 0x2c){
                        ops.Add(new(Op.VexOp,vgw,vrg,vrm,(byte)(vop==0x2a?24:25),veb,vei,Vss(),uOff,(ushort)at,VDisp(),VMeta()));continue;
                    }
                    if(vPp is 2 or 3&&vop is 0x58 or 0x5c or 0x59 or 0x5e or 0x51){
                        byte sk=(byte)((vPp==3?26:31)+vop switch{0x58=>0,0x5c=>1,0x59=>2,0x5e=>3,_=>4});
                        ops.Add(new(Op.VexOp,(byte)(vPp==3?8:4),vrg,vrm,sk,veb,vei,Vss(),uOff,(ushort)at,VDisp(),VMeta()));continue;
                    }
                }
                Trunc(0x40000|op);Finish(insStart,out outOps,out outFallDelta);return;
            }
            if(p66&&((op==0x8d&&(rex&8)!=0)||op==0xe8)){p66=false;repeat66=false;}
            if(op==0x90&&(rex&1)==0&&segPrefix!=0x2e){if(at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}ops.Add(new(Op.Nop,8,-1,-1,0,-1,-1,0,uOff,(ushort)at,0));continue;}
            if(repeat66){
                if(op==0x0f&&Take(out byte s2)&&s2==0x1f&&Take(out byte spec)&&(spec&56)==0&&ParseEa(spec,rex,out _,out _,out _,out _,out _,out _)&&at-insStart<=15){
                    ops.Add(new(Op.Nop,8,-1,-1,0,-1,-1,0,uOff,(ushort)at,0));continue;}
                Trunc(0x660000|op);Finish(insStart,out outOps,out outFallDelta);return;
            }
            byte w=(rex&8)!=0?(byte)8:p66?(byte)2:(byte)4;int ext=(rex&1)<<3;
            bool shortWord=p66&&(rex&8)==0;
            if(segPrefix==0x2e){
                if(op==0x0f&&Take(out byte s2)&&s2==0x1f&&Take(out byte spec)&&(spec&56)==0&&ParseEa(spec,rex,out _,out _,out _,out _,out _,out _)&&at-insStart<=15){
                    ops.Add(new(Op.Nop,8,-1,-1,0,-1,-1,0,uOff,(ushort)at,0));continue;}
                Trunc(0x2e0000|op);Finish(insStart,out outOps,out outFallDelta);return;
            }
            if(shortWord&&op is not (0x0f or 0x89 or 0x8b or 0xc7 or 0x81 or 0x83 or 0x85 or 0xa1 or 0xa3 or 0xa9 or 0xf6 or 0xf7 or 0xfe or 0x69 or 0x6b or 0x98 or 0x99 or 0xc1 or 0xd1 or 0xd3 or 0xff or >=0xb8 and <=0xbf) && !(op<0x40&&(op&7) is 1 or 3 or 5)){
                Trunc(0x660000|op);Finish(insStart,out outOps,out outFallDelta);return;
            }
            if(op is >=0x50 and <=0x57){if(at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}ops.Add(new(Op.Push,8,-1,(sbyte)((op&7)+ext),0,-1,-1,0,uOff,(ushort)at,0));continue;}
            if(op is >=0x58 and <=0x5f){if(at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}ops.Add(new(Op.Pop,8,(sbyte)((op&7)+ext),-1,0,-1,-1,0,uOff,(ushort)at,0));continue;}
            if(op is 0x68 or 0x6a){int ib=op==0x68?4:1;if(!Immediate(ib,out ulong iv)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}ops.Add(new(Op.PushImm,8,-1,-1,0,-1,-1,0,uOff,(ushort)at,Sign(iv,ib)));continue;}
            if(op is >=0x90 and <=0x97){if(at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}ops.Add(new(Op.XchgReg,w,(sbyte)((op&7)+ext),0,0,-1,-1,0,uOff,(ushort)at,0));continue;}
            if(op is 0x98 or 0x99){if(at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}ops.Add(new(Op.SignExt,w,-1,-1,(byte)(op-0x98),-1,-1,0,uOff,(ushort)at,0));continue;}
            if(op==0xc9){if(at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}ops.Add(new(Op.Leave,8,-1,-1,0,-1,-1,0,uOff,(ushort)at,0));continue;}
            if(op==0xc3){if(at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}ops.Add(new(Op.Ret,8,-1,-1,0,-1,-1,0,uOff,(ushort)at,0));outFallDelta=(uint)at;outOps=ops.ToArray();return;}
            if(op==0xc2){if(!Immediate(2,out ulong iv)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}ops.Add(new(Op.Ret,8,-1,-1,0,-1,-1,0,uOff,(ushort)at,iv));outFallDelta=(uint)at;outOps=ops.ToArray();return;}
            if(op==0xe8){if(!Immediate(4,out ulong d)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}outFallDelta=(uint)at;outTargetDelta=unchecked((ulong)at+Sign(d,4));ops.Add(new(Op.CallRel,8,-1,-1,0,-1,-1,0,uOff,(ushort)at,0));outOps=ops.ToArray();return;}
            if(op is >=0x70 and <=0x7f or 0xeb or 0xe9){int rel=op==0xe9?4:1;if(!Immediate(rel,out ulong d)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}
                outFallDelta=(uint)at;outTargetDelta=unchecked((ulong)at+Sign(d,rel));bool jcc=op<0xe0;ops.Add(new(jcc?Op.Jcc:Op.Jmp,w,-1,-1,(byte)(op&15),-1,-1,0,uOff,(ushort)at,0));outSelfLoop=outTargetDelta==0;outOps=ops.ToArray();return;}
            if(op is >=0xa0 and <=0xa3){if(!Immediate(8,out ulong moffs)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}
                byte mw=(op&1)==0?(byte)1:w;bool st=op>=0xa2;byte ss=(byte)((segCode<<2)|0x10);
                ops.Add(new(st?Op.Store:Op.Load,mw,st?(sbyte)-1:(sbyte)0,st?(sbyte)0:(sbyte)-1,0,-1,-1,ss,uOff,(ushort)at,moffs));continue;}
            if(op is >=0xb0 and <=0xb7){int reg=(op&7)+ext;if(IsHigh(reg)||!Immediate(1,out ulong iv)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}ops.Add(new(Op.Imm,1,(sbyte)reg,-1,0,-1,-1,0,uOff,(ushort)at,iv));continue;}
            if(op is >=0xb8 and <=0xbf){if(!Immediate(w,out ulong iv)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}ops.Add(new(Op.Imm,w,(sbyte)((op&7)+ext),-1,0,-1,-1,0,uOff,(ushort)at,iv));continue;}
            if(op<=0x3d&&(op&7) is 4 or 5){bool b8=(op&1)==0;byte aw=b8?(byte)1:w;int ib=b8?1:Math.Min(4,(int)aw);if(!Immediate(ib,out ulong iv)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}ops.Add(new(Op.AluImm,aw,0,-1,(byte)(op>>3),-1,-1,0,uOff,(ushort)at,b8?iv:Sign(iv,ib)));continue;}
            if(op is 0xa8 or 0xa9){byte tw=op==0xa8?(byte)1:w;int ib=op==0xa8?1:Math.Min(4,(int)tw);if(!Immediate(ib,out ulong iv)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}ops.Add(new(Op.TestImm,tw,0,-1,0,-1,-1,0,uOff,(ushort)at,op==0xa8?iv:Sign(iv,ib)));continue;}
            if(op==0x0f){
                if(!Take(out byte s2)){Finish(insStart,out outOps,out outFallDelta);return;}
                if(s2 is >=0x80 and <=0x8f&&!shortWord){if(!Immediate(4,out ulong d)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}
                    outFallDelta=(uint)at;outTargetDelta=unchecked((ulong)at+Sign(d,4));ops.Add(new(Op.Jcc,w,-1,-1,(byte)(s2&15),-1,-1,0,uOff,(ushort)at,0));outSelfLoop=outTargetDelta==0;outOps=ops.ToArray();return;}
                if(s2==0x1f){if(!Take(out byte spec)||(spec&56)!=0||!ParseEa(spec,rex,out _,out _,out _,out _,out _,out _)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}
                    ops.Add(new(Op.Nop,8,-1,-1,0,-1,-1,0,uOff,(ushort)at,0));continue;}
                if(s2==0x18&&!shortWord){if(!Take(out byte spec)||spec>=0xc0||(spec&0x20)!=0||!ParseEa(spec,rex,out _,out _,out _,out _,out _,out _)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}
                    ops.Add(new(Op.Nop,8,-1,-1,0,-1,-1,0,uOff,(ushort)at,0));continue;}
                if(s2 is >=0xc8 and <=0xcf&&w!=2){if(at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}ops.Add(new(Op.Bswap,w,(sbyte)((s2&7)+ext),-1,0,-1,-1,0,uOff,(ushort)at,0));continue;}
                if(s2 is 0xb0 or 0xb1 or 0xc0 or 0xc1){
                    if(!Take(out byte spec)||!ParseEa(spec,rex,out sbyte rm,out sbyte eb,out sbyte ei,out byte es,out ulong ed,out bool rr)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}
                    byte cw=(s2&1)==0?(byte)1:w;sbyte rg=(sbyte)(((spec>>3)&7)+((rex&4)<<1));
                    if(cw==1&&(IsHigh(rg)||(rm>=0&&IsHigh(rm)))){Finish(insStart,out outOps,out outFallDelta);return;}
                    if(rr)ed=unchecked((ulong)at+ed);byte ss=(byte)(es|(segCode<<2)|(rm<0?0x10:0));
                    ops.Add(new(s2<=0xb1?Op.Cmpxchg:Op.Xadd,cw,rm,rg,0,eb,ei,ss,uOff,(ushort)at,ed));continue;
                }
                if(s2 is >=0x40 and <=0x4f or >=0x90 and <=0x9f or 0xb6 or 0xb7 or 0xbe or 0xbf or 0xaf or 0xa3 or 0xab or 0xb3 or 0xbb or 0xba or 0xbc or 0xbd){
                    if(!Take(out byte spec)||!ParseEa(spec,rex,out sbyte rm,out sbyte eb,out sbyte ei,out byte es,out ulong ed,out bool ripRel)){Finish(insStart,out outOps,out outFallDelta);return;}
                    int sub2=(spec>>3)&7;sbyte rg=(sbyte)(sub2+((rex&4)<<1));
                    if(s2==0xba){
                        if(sub2<4||!Immediate(1,out ulong bimm)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}
                        if(ripRel)ed=unchecked((ulong)at+ed);byte ssb=(byte)(es|(segCode<<2)|(rm<0?0x10:0));ushort uNb=(ushort)at;
                        if(rm>=0)ops.Add(new(Op.BtReg,w,rm,-1,(byte)(sub2|0x80),-1,-1,0,uOff,uNb,bimm));
                        else ops.Add(new(Op.BtMem,w,-1,-1,(byte)(sub2|0x80),eb,ei,ssb,uOff,uNb,ed,bimm));continue;
                    }
                    if(at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}
                    if(ripRel)ed=unchecked((ulong)at+ed);byte ss=(byte)(es|(segCode<<2)|(rm<0?0x10:0));ushort uNext=(ushort)at;
                    if(s2 is 0xa3 or 0xab or 0xb3 or 0xbb){
                        byte bk=s2 switch{0xa3=>4,0xab=>5,0xb3=>6,_=>7};
                        if(rm>=0)ops.Add(new(Op.BtReg,w,rm,rg,bk,-1,-1,0,uOff,uNext,0));
                        else ops.Add(new(Op.BtMem,w,-1,rg,bk,eb,ei,ss,uOff,uNext,ed));continue;
                    }
                    if(s2 is 0xbc or 0xbd){ops.Add(new(Op.BsfBsr,w,rg,rm,(byte)(s2==0xbd?1:0),eb,ei,ss,uOff,uNext,ed));continue;}
                    if(s2 is >=0x90 and <=0x9f){if(shortWord||rm<0||IsHigh(rm)){Finish(insStart,out outOps,out outFallDelta);return;}ops.Add(new(Op.Setcc,1,rm,-1,(byte)(s2&15),-1,-1,0,uOff,uNext,0));continue;}
                    if(s2 is >=0x40 and <=0x4f){ops.Add(new(Op.Cmov,w,rg,rm,(byte)(s2&15),eb,ei,ss,uOff,uNext,ed));continue;}
                    if(s2==0xaf){ops.Add(new(Op.ImulReg,w,rg,rm,0,eb,ei,ss,uOff,uNext,ed));continue;}
                    byte sw=(s2&1)==0?(byte)1:(byte)2;
                    if(sw==1&&rm>=0&&IsHigh(rm)){
                        if((s2&8)==0){ops.Add(new(Op.Movzx,w,rg,(sbyte)(rm-4),0x81,-1,-1,0,uOff,uNext,0));continue;}
                        Finish(insStart,out outOps,out outFallDelta);return;
                    }
                    ops.Add(new((s2&8)==0?Op.Movzx:Op.Movsx,w,rg,rm,sw,eb,ei,ss,uOff,uNext,ed));continue;
                }
                if(Sse2.IsSupported){
                    if(s2 is 0x2e or 0x2f){
                        if(!Take(out byte spec)||!ParseEa(spec,rex,out sbyte rm,out sbyte eb,out sbyte ei,out byte es,out ulong ed,out bool rr)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}
                        sbyte rg=(sbyte)(((spec>>3)&7)+((rex&4)<<1));if(rr)ed=unchecked((ulong)at+ed);byte ss=(byte)(es|(segCode<<2)|(rm<0?0x10:0));
                        byte sk=(byte)((p66?0:2)+(s2==0x2f?1:0));
                        ops.Add(new(Op.ScalarFp,(byte)(p66?8:4),rg,rm,sk,eb,ei,ss,uOff,(ushort)at,ed));continue;
                    }
                    if(s2 is 0x10 or 0x11 or 0x28 or 0x29 || (p66&&s2 is 0x6f or 0x7f)){
                        if(!Take(out byte spec)||!ParseEa(spec,rex,out sbyte rm,out sbyte eb,out sbyte ei,out byte es,out ulong ed,out bool rr)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}
                        sbyte rg=(sbyte)(((spec>>3)&7)+((rex&4)<<1));if(rr)ed=unchecked((ulong)at+ed);byte ss=(byte)(es|(segCode<<2)|(rm<0?0x10:0));
                        bool st=s2 is 0x11 or 0x29 or 0x7f;byte sk=s2==0x10?(byte)0:s2==0x11?(byte)1:st?(byte)3:(byte)2;
                        ops.Add(new(Op.SimdMov,16,st?rm:rg,st?rg:rm,sk,eb,ei,ss,uOff,(ushort)at,ed));continue;
                    }
                    if(p66&&s2 is 0x6e or 0x7e or 0xd6){
                        if(!Take(out byte spec)||!ParseEa(spec,rex,out sbyte rm,out sbyte eb,out sbyte ei,out byte es,out ulong ed,out bool rr)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}
                        sbyte rg=(sbyte)(((spec>>3)&7)+((rex&4)<<1));if(rr)ed=unchecked((ulong)at+ed);byte ss=(byte)(es|(segCode<<2)|(rm<0?0x10:0));
                        byte mw=(rex&8)!=0?(byte)8:(byte)4;
                        if(s2==0xd6)ops.Add(new(Op.SimdMov,8,rm,rg,5,eb,ei,ss,uOff,(ushort)at,ed));
                        else if(s2==0x6e)ops.Add(new(Op.SimdMov,mw,rg,rm,10,eb,ei,ss,uOff,(ushort)at,ed));
                        else ops.Add(new(Op.SimdMov,mw,rm,rg,11,eb,ei,ss,uOff,(ushort)at,ed));continue;
                    }
                    if(s2 is 0x12 or 0x13 or 0x16 or 0x17){
                        if(!Take(out byte spec)||!ParseEa(spec,rex,out sbyte rm,out sbyte eb,out sbyte ei,out byte es,out ulong ed,out bool rr)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}
                        if(rm>=0&&(p66||(s2&1)!=0)){Finish(insStart,out outOps,out outFallDelta);return;}
                        sbyte rg=(sbyte)(((spec>>3)&7)+((rex&4)<<1));if(rr)ed=unchecked((ulong)at+ed);byte ss=(byte)(es|(segCode<<2)|(rm<0?0x10:0));
                        byte sk=rm>=0?(s2==0x12?(byte)16:(byte)17):s2 switch{0x12=>(byte)12,0x13=>(byte)13,0x16=>(byte)14,_=>(byte)15};
                        bool st=(s2&1)!=0;ops.Add(new(Op.SimdMov,8,st?rm:rg,st?rg:rm,sk,eb,ei,ss,uOff,(ushort)at,ed));continue;
                    }
                    if(s2 is 0x14 or 0x15 or 0x54 or 0x55 or 0x56 or 0x57 || (p66&&s2 is 0xdb or 0xdf or 0xeb or 0xef or 0x74 or 0x75 or 0x76 or 0x64 or 0x65 or 0x66 or 0xfc or 0xfd or 0xfe or 0xd4 or 0xf8 or 0xf9 or 0xfa or 0xfb or 0xda or 0xde or 0xea or 0xee or 0x60 or 0x61 or 0x62 or 0x6c or 0x68 or 0x69 or 0x6a or 0x6d)){
                        if(!Take(out byte spec)||!ParseEa(spec,rex,out sbyte rm,out sbyte eb,out sbyte ei,out byte es,out ulong ed,out bool rr)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}
                        sbyte rg=(sbyte)(((spec>>3)&7)+((rex&4)<<1));if(rr)ed=unchecked((ulong)at+ed);byte ss=(byte)(es|(segCode<<2)|(rm<0?0x10:0));
                        byte sk=s2 switch{0x14=>p66?(byte)27:(byte)26,0x15=>p66?(byte)31:(byte)30,
                            0x54 or 0xdb=>0,0x55 or 0xdf=>1,0x56 or 0xeb=>2,0x57 or 0xef=>3,
                            0x74=>4,0x75=>5,0x76=>6,0x64=>8,0x65=>9,0x66=>10,
                            0xfc=>12,0xfd=>13,0xfe=>14,0xd4=>15,0xf8=>16,0xf9=>17,0xfa=>18,0xfb=>19,
                            0xda=>20,0xde=>21,0xea=>22,0xee=>23,0x60=>24,0x61=>25,0x62=>26,0x6c=>27,
                            0x68=>28,0x69=>29,0x6a=>30,_=>31};
                        ops.Add(new(Op.SimdOp,16,rg,rm,sk,eb,ei,ss,uOff,(ushort)at,ed));continue;
                    }
                    if((p66&&s2 is 0x70 or 0xc6)||(!p66&&s2==0xc6)){
                        if(!Take(out byte spec)||!ParseEa(spec,rex,out sbyte rm,out sbyte eb,out sbyte ei,out byte es,out ulong ed,out bool rr)||!Immediate(1,out ulong iv)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}
                        sbyte rg=(sbyte)(((spec>>3)&7)+((rex&4)<<1));if(rr)ed=unchecked((ulong)at+ed);byte ss=(byte)(es|(segCode<<2)|(rm<0?0x10:0));
                        byte sk=s2==0x70?(byte)32:p66?(byte)59:(byte)58;
                        ops.Add(new(Op.SimdOp,16,rg,rm,sk,eb,ei,ss,uOff,(ushort)at,ed,iv));continue;
                    }
                    if(s2==0x50||(p66&&s2==0xd7)){
                        if(!Take(out byte spec)||spec<0xc0||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}
                        sbyte rg=(sbyte)(((spec>>3)&7)+((rex&4)<<1));sbyte rm=(sbyte)((spec&7)+((rex&1)<<3));
                        byte sk=s2==0xd7?(byte)37:p66?(byte)39:(byte)38;
                        ops.Add(new(Op.SimdOp,4,rg,rm,sk,-1,-1,0,uOff,(ushort)at,0));continue;
                    }
                    if(p66&&s2 is 0x71 or 0x72 or 0x73){
                        if(!Take(out byte spec)||spec<0xc0||!Immediate(1,out ulong iv)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}
                        int shsub=(spec>>3)&7;sbyte rm=(sbyte)((spec&7)+((rex&1)<<3));
                        int sk=(s2,shsub) switch{(0x71,2)=>40,(0x71,4)=>41,(0x71,6)=>42,(0x72,2)=>43,(0x72,4)=>44,(0x72,6)=>45,(0x73,2)=>46,(0x73,6)=>47,(0x73,3)=>48,(0x73,7)=>49,_=>-1};
                        if(sk<0){Finish(insStart,out outOps,out outFallDelta);return;}
                        ops.Add(new(Op.SimdOp,16,rm,-1,(byte)sk,-1,-1,0,uOff,(ushort)at,0,iv));continue;
                    }
                    if(!p66&&s2==0x38){
                        if(!Take(out byte s3)){Finish(insStart,out outOps,out outFallDelta);return;}
                        if(s3 is >=0xc8 and <=0xcd){
                            if(!Take(out byte spec)||!ParseEa(spec,rex,out sbyte rm,out sbyte eb,out sbyte ei,out byte es,out ulong ed,out bool rr)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}
                            sbyte rg=(sbyte)(((spec>>3)&7)+((rex&4)<<1));if(rr)ed=unchecked((ulong)at+ed);byte ss=(byte)(es|(segCode<<2)|(rm<0?0x10:0));
                            ops.Add(new(Op.SimdOp,16,rg,rm,(byte)(60+(s3-0xc8)),eb,ei,ss,uOff,(ushort)at,ed));continue;
                        }
                        Trunc(0x0f3800|s3);Finish(insStart,out outOps,out outFallDelta);return;
                    }
                    if(!p66&&s2==0x3a){
                        if(!Take(out byte s3)){Finish(insStart,out outOps,out outFallDelta);return;}
                        if(s3==0xcc){
                            if(!Take(out byte spec)||!ParseEa(spec,rex,out sbyte rm,out sbyte eb,out sbyte ei,out byte es,out ulong ed,out bool rr)||!Immediate(1,out ulong iv)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}
                            sbyte rg=(sbyte)(((spec>>3)&7)+((rex&4)<<1));if(rr)ed=unchecked((ulong)at+ed);byte ss=(byte)(es|(segCode<<2)|(rm<0?0x10:0));
                            ops.Add(new(Op.SimdOp,16,rg,rm,66,eb,ei,ss,uOff,(ushort)at,ed,iv));continue;
                        }
                        Trunc(0x0f3a00|s3);Finish(insStart,out outOps,out outFallDelta);return;
                    }
                    if(p66&&allowPopcnt&&s2==0x38){
                        if(!Take(out byte s3)){Finish(insStart,out outOps,out outFallDelta);return;}
                        int sk=s3 switch{0x00 when Ssse3.IsSupported=>35,0x17 when Sse41.IsSupported=>50,0x29 when Sse41.IsSupported=>7,0x37 when Sse42.IsSupported=>11,
                            >=0xdb and <=0xdf when Aes.IsSupported=>51+(s3-0xdb),_=>-1};
                        if(sk>=0){
                            if(!Take(out byte spec)||!ParseEa(spec,rex,out sbyte rm,out sbyte eb,out sbyte ei,out byte es,out ulong ed,out bool rr)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}
                            sbyte rg=(sbyte)(((spec>>3)&7)+((rex&4)<<1));if(rr)ed=unchecked((ulong)at+ed);byte ss=(byte)(es|(segCode<<2)|(rm<0?0x10:0));
                            ops.Add(new(Op.SimdOp,16,rg,rm,(byte)sk,eb,ei,ss,uOff,(ushort)at,ed));continue;
                        }
                        Trunc(0x663800|s3);Finish(insStart,out outOps,out outFallDelta);return;
                    }
                    if(p66&&allowPopcnt&&s2==0x3a){
                        if(!Take(out byte s3)){Finish(insStart,out outOps,out outFallDelta);return;}
                        int sk=s3 switch{0x0f when Ssse3.IsSupported=>36,0x44 when Pclmulqdq.IsSupported=>57,0xdf when Aes.IsSupported=>56,_=>-1};
                        if(sk>=0){
                            if(!Take(out byte spec)||!ParseEa(spec,rex,out sbyte rm,out sbyte eb,out sbyte ei,out byte es,out ulong ed,out bool rr)||!Immediate(1,out ulong iv)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}
                            sbyte rg=(sbyte)(((spec>>3)&7)+((rex&4)<<1));if(rr)ed=unchecked((ulong)at+ed);byte ss=(byte)(es|(segCode<<2)|(rm<0?0x10:0));
                            ops.Add(new(Op.SimdOp,16,rg,rm,(byte)sk,eb,ei,ss,uOff,(ushort)at,ed,iv));continue;
                        }
                        Trunc(0x663a00|s3);Finish(insStart,out outOps,out outFallDelta);return;
                    }
                }
                Trunc((p66?0x660f00:0x0f00)|s2);Finish(insStart,out outOps,out outFallDelta);return;
            }
            if(!Take(out byte m)||!ParseEa(m,rex,out sbyte rm2,out sbyte eb2,out sbyte ei2,out byte es2,out ulong ed2,out bool rip2)){Finish(insStart,out outOps,out outFallDelta);return;}
            int sub=(m>>3)&7;sbyte rg2=(sbyte)(sub+((rex&4)<<1));
            ulong FinalDisp()=>rip2?unchecked((ulong)at+ed2):ed2;
            byte Ss(bool hasMem)=>(byte)(es2|(segCode<<2)|(hasMem?0x10:0));
            if(op==0x63){if(at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}ops.Add(new(Op.Movsx,w,rg2,rm2,4,eb2,ei2,Ss(rm2<0),uOff,(ushort)at,FinalDisp()));continue;}
            if(op is 0x69 or 0x6b){int ib=op==0x6b?1:Math.Min(4,(int)w);if(!Immediate(ib,out ulong iv)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}ops.Add(new(Op.ImulImm,w,rg2,rm2,0,eb2,ei2,Ss(rm2<0),uOff,(ushort)at,FinalDisp(),Sign(iv,ib)));continue;}
            if(op==0x8d){if(rm2>=0||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}ops.Add(new(Op.Lea,w,rg2,-1,0,eb2,ei2,es2,uOff,(ushort)at,FinalDisp()));continue;}
            if(op==0x8f){if(sub!=0||shortWord||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}
                if(rm2>=0)ops.Add(new(Op.Pop,8,rm2,-1,0,-1,-1,0,uOff,(ushort)at,0));
                else ops.Add(new(Op.PopMem,8,-1,-1,0,eb2,ei2,Ss(true),uOff,(ushort)at,FinalDisp()));continue;}
            if(op is 0x86 or 0x87){byte xw=op==0x86?(byte)1:w;if((xw==1&&(IsHigh(rg2)||(rm2>=0&&IsHigh(rm2))))||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}
                if(rm2>=0)ops.Add(new(Op.XchgReg,xw,rm2,rg2,0,-1,-1,0,uOff,(ushort)at,0));
                else ops.Add(new(Op.XchgMem,xw,-1,rg2,0,eb2,ei2,Ss(true),uOff,(ushort)at,FinalDisp()));continue;}
            if(op is 0x89 or 0x8b){if(at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}ushort uN=(ushort)at;
                if(rm2>=0)ops.Add(new(Op.Mov,w,op==0x89?rm2:rg2,op==0x89?rg2:rm2,0,-1,-1,0,uOff,uN,0));
                else ops.Add(new(op==0x89?Op.Store:Op.Load,w,op==0x89?(sbyte)-1:rg2,op==0x89?rg2:(sbyte)-1,0,eb2,ei2,Ss(true),uOff,uN,FinalDisp()));continue;}
            if(op is 0x88 or 0x8a){if(at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}ushort uN=(ushort)at;
                if(rm2>=0){if(IsHigh(rg2)||IsHigh(rm2)){Finish(insStart,out outOps,out outFallDelta);return;}ops.Add(new(Op.Mov,1,op==0x88?rm2:rg2,op==0x88?rg2:rm2,0,-1,-1,0,uOff,uN,0));continue;}
                if(op==0x88){bool hi=IsHigh(rg2);ops.Add(new(Op.Store,1,-1,hi?(sbyte)(rg2-4):rg2,(byte)(hi?1:0),eb2,ei2,Ss(true),uOff,uN,FinalDisp()));continue;}
                if(IsHigh(rg2)){Finish(insStart,out outOps,out outFallDelta);return;}
                ops.Add(new(Op.Load,1,rg2,-1,0,eb2,ei2,Ss(true),uOff,uN,FinalDisp()));continue;}
            if(op is 0xc6 or 0xc7){if(sub!=0){Finish(insStart,out outOps,out outFallDelta);return;}byte iw=op==0xc6?(byte)1:w;int ib=op==0xc6?1:Math.Min(4,(int)iw);
                if(!Immediate(ib,out ulong iv)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}ulong val=op==0xc6?iv:Sign(iv,ib);ushort uN=(ushort)at;
                if(rm2>=0){if(iw==1&&IsHigh(rm2)){Finish(insStart,out outOps,out outFallDelta);return;}ops.Add(new(Op.Imm,iw,rm2,-1,0,-1,-1,0,uOff,uN,val));continue;}
                ops.Add(new(Op.StoreImm,iw,-1,-1,0,eb2,ei2,Ss(true),uOff,uN,FinalDisp(),val));continue;}
            if(op<0x3c&&(op&7)<4){bool b8=(op&1)==0;byte aw=b8?(byte)1:w;if((b8&&(IsHigh(rg2)||(rm2>=0&&IsHigh(rm2))))||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}
                bool rev=(op&2)!=0;byte k=(byte)(op>>3);ushort uN=(ushort)at;
                if(rm2>=0){ops.Add(new(Op.AluReg,aw,rev?rg2:rm2,rev?rm2:rg2,k,-1,-1,0,uOff,uN,0));continue;}
                if(rev){ops.Add(new(Op.AluLoad,aw,rg2,-1,k,eb2,ei2,Ss(true),uOff,uN,FinalDisp()));continue;}
                if(k==7){ops.Add(new(Op.CmpMemReg,aw,-1,rg2,7,eb2,ei2,Ss(true),uOff,uN,FinalDisp()));continue;}
                ops.Add(new(Op.AluMemReg,aw,-1,rg2,k,eb2,ei2,Ss(true),uOff,uN,FinalDisp()));continue;}
            if(op==0x80){if(!Immediate(1,out ulong iv)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}ushort uN=(ushort)at;
                if(rm2>=0){if(IsHigh(rm2)){Finish(insStart,out outOps,out outFallDelta);return;}ops.Add(new(Op.AluImm,1,rm2,-1,(byte)sub,-1,-1,0,uOff,uN,iv));continue;}
                if(sub==7){ops.Add(new(Op.CmpMemImm,1,-1,-1,7,eb2,ei2,Ss(true),uOff,uN,FinalDisp(),iv));continue;}
                ops.Add(new(Op.AluMemImm,1,-1,-1,(byte)sub,eb2,ei2,Ss(true),uOff,uN,FinalDisp(),iv));continue;}
            if(op is 0x81 or 0x83){int ib=op==0x83?1:Math.Min(4,(int)w);if(!Immediate(ib,out ulong iv)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}ulong val=Sign(iv,ib);ushort uN=(ushort)at;
                if(rm2>=0){ops.Add(new(Op.AluImm,w,rm2,-1,(byte)sub,-1,-1,0,uOff,uN,val));continue;}
                if(sub==7){ops.Add(new(Op.CmpMemImm,w,-1,-1,7,eb2,ei2,Ss(true),uOff,uN,FinalDisp(),val));continue;}
                ops.Add(new(Op.AluMemImm,w,-1,-1,(byte)sub,eb2,ei2,Ss(true),uOff,uN,FinalDisp(),val));continue;}
            if(op is 0x84 or 0x85){byte tw=op==0x84?(byte)1:w;if(at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}ushort uN=(ushort)at;
                if(rm2>=0){byte hm=tw==1?(byte)((IsHigh(rm2)?1:0)|(IsHigh(rg2)?2:0)):(byte)0;
                    ops.Add(new(Op.TestReg,tw,(hm&1)!=0?(sbyte)(rm2-4):rm2,(hm&2)!=0?(sbyte)(rg2-4):rg2,hm,-1,-1,0,uOff,uN,0));continue;}
                bool hg=tw==1&&IsHigh(rg2);
                ops.Add(new(Op.TestMemReg,tw,-1,hg?(sbyte)(rg2-4):rg2,(byte)(hg?2:0),eb2,ei2,Ss(true),uOff,uN,FinalDisp()));continue;}
            if(op is 0xf6 or 0xf7){
                byte tw=op==0xf6?(byte)1:w;
                if(sub==0){int ib=op==0xf6?1:Math.Min(4,(int)tw);if(!Immediate(ib,out ulong iv)||at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}ulong val=op==0xf6?iv:Sign(iv,ib);ushort uN=(ushort)at;
                    if(rm2>=0){if(tw==1&&IsHigh(rm2)){Finish(insStart,out outOps,out outFallDelta);return;}ops.Add(new(Op.TestImm,tw,rm2,-1,0,-1,-1,0,uOff,uN,val));continue;}
                    ops.Add(new(Op.TestMemImm,tw,-1,-1,0,eb2,ei2,Ss(true),uOff,uN,FinalDisp(),val));continue;}
                if(rm2>=0&&sub is 2 or 3&&!(tw==1&&IsHigh(rm2))&&at-insStart<=15){ops.Add(new(sub==2?Op.Not:Op.Neg,tw,rm2,-1,0,-1,-1,0,uOff,(ushort)at,0));continue;}
                if(sub is >=4 and <=7&&!(tw==1&&rm2>=0&&IsHigh(rm2))&&at-insStart<=15){ops.Add(new(Op.MulDiv,tw,-1,rm2,(byte)sub,eb2,ei2,Ss(rm2<0),uOff,(ushort)at,FinalDisp()));continue;}
                Trunc(0x40000|op);Finish(insStart,out outOps,out outFallDelta);return;}
            if(op is 0xc0 or 0xc1 or 0xd0 or 0xd1 or 0xd2 or 0xd3&&rm2>=0&&sub is 0 or 1 or 4 or 5 or 7){
                byte sw=(op&1)==0?(byte)1:w;if(sw==1&&IsHigh(rm2)){Finish(insStart,out outOps,out outFallDelta);return;}
                ulong k=1;if(op is 0xc0 or 0xc1&&!Immediate(1,out k)){Finish(insStart,out outOps,out outFallDelta);return;}if(at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}
                ops.Add(new(op is 0xd2 or 0xd3?Op.ShiftCl:Op.Shift,sw,rm2,-1,(byte)sub,-1,-1,0,uOff,(ushort)at,k));continue;}
            if(op==0xfe&&sub<2&&at-insStart<=15){
                ushort uN=(ushort)at;
                if(rm2>=0){if(IsHigh(rm2)){Finish(insStart,out outOps,out outFallDelta);return;}ops.Add(new(sub==0?Op.Inc:Op.Dec,1,rm2,-1,0,-1,-1,0,uOff,uN,0));continue;}
                ops.Add(new(Op.IncDecMem,1,-1,-1,(byte)(sub==0?0:5),eb2,ei2,Ss(true),uOff,uN,FinalDisp()));continue;}
            if(op==0xff){if(at-insStart>15){Finish(insStart,out outOps,out outFallDelta);return;}ushort uN=(ushort)at;
                if(sub<2&&segPrefix!=0x3e){
                    if(rm2>=0){ops.Add(new(sub==0?Op.Inc:Op.Dec,w,rm2,-1,0,-1,-1,0,uOff,uN,0));continue;}
                    ops.Add(new(Op.IncDecMem,w,-1,-1,(byte)(sub==0?0:5),eb2,ei2,Ss(true),uOff,uN,FinalDisp()));continue;}
                if(sub==6&&!shortWord&&segPrefix!=0x3e){
                    if(rm2>=0)ops.Add(new(Op.Push,8,-1,rm2,0,-1,-1,0,uOff,uN,0));
                    else ops.Add(new(Op.PushMem,8,-1,-1,0,eb2,ei2,Ss(true),uOff,uN,FinalDisp()));continue;}
                if(sub is 2 or 4&&!shortWord){ops.Add(new(sub==2?Op.CallInd:Op.JmpInd,8,-1,rm2,0,eb2,ei2,Ss(rm2<0),uOff,uN,FinalDisp()));outFallDelta=(uint)at;outOps=ops.ToArray();return;}
                Trunc(0x50000|sub);Finish(insStart,out outOps,out outFallDelta);return;}
            Trunc(0x40000|op);Finish(insStart,out outOps,out outFallDelta);return;
        }
        Finish(at,out outOps,out outFallDelta);
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]ulong Ea(in Micro m){
        ulong a=m.Val;if(m.Base>=0)a+=r[m.Base];else if(m.Base==-2)a+=blockPc;if(m.Index>=0)a+=r[m.Index]<<(m.ScaleSeg&3);
        int s=(m.ScaleSeg>>2)&3;if(s==1)a+=fs;else if(s==2)a+=gs;return a;
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]void PutReg(int reg,int w,ulong v){r[reg]=w==1?(r[reg]&~0xffUL)|(byte)v:w==2?(r[reg]&~0xffffUL)|(ushort)v:w==4?(uint)v:v;}
    [MethodImpl(MethodImplOptions.NoInlining)]ulong ReadWN(ulong a,int w)=>M.TryReadN(a,w);
    [MethodImpl(MethodImplOptions.NoInlining)]int WriteWN(ulong a,int w,ulong v)=>M.TryWriteN(a,w,v);
    [MethodImpl(MethodImplOptions.NoInlining)]void FastCmpW(int w,ulong a,ulong b){if(w==1)FastCmp8(a,b);else if(w==2)FastCmp16(a,b);else if(w==4)FastCmp32(a,b);else FastCmp64(a,b);}
    [MethodImpl(MethodImplOptions.NoInlining)]void FastTestW(int w,ulong a,ulong b){if(w==1)FastTest8(a,b);else if(w==2)FastTest16(a,b);else if(w==4)FastTest32(a,b);else FastTest64(a,b);}
    [MethodImpl(MethodImplOptions.NoInlining)]ulong FastAluW(int k,int w,ulong a,ulong b)=>w switch{1=>FastAlu8(k,a,b),2=>FastAlu16(k,a,b),4=>FastAlu32(k,a,b),_=>FastAlu64(k,a,b)};
    int RunBlock(Block b,int maxIters){
        var ops=b.Ops!;int done=0,rem=b.SelfLoop?maxIters:1;ulong pc=blockPc;var mmu=M;
        while(true){
            for(int i=0;i<ops.Length;i++){
                ref readonly var m=ref ops[i];
                switch(m.Op){
                    case Op.Nop:break;
                    case Op.Mov:PutReg(m.Dst,m.Width,r[m.Src]);break;
                    case Op.Imm:PutReg(m.Dst,m.Width,m.Val);break;
                    case Op.Lea:PutReg(m.Dst,m.Width,Ea(m));break;
                    case Op.Load:{ulong v=ReadWN(Ea(m),m.Width);if(mmu.Faulted){rip=pc+m.Off;return -(done+i+1);}PutReg(m.Dst,m.Width,v);break;}
                    case Op.Movzx:{ulong v=(m.ScaleSeg&0x10)!=0?ReadWN(Ea(m),m.Sub):m.Sub==0x81?(byte)(r[m.Src]>>8):m.Sub==1?(byte)r[m.Src]:(ushort)r[m.Src];if(mmu.Faulted){rip=pc+m.Off;return -(done+i+1);}PutReg(m.Dst,m.Width,v);break;}
                    case Op.Movsx:{ulong v=(m.ScaleSeg&0x10)!=0?ReadWN(Ea(m),m.Sub):r[m.Src];if(mmu.Faulted){rip=pc+m.Off;return -(done+i+1);}ulong sv=m.Sub==1?(ulong)(long)(sbyte)v:m.Sub==2?(ulong)(long)(short)v:(ulong)(long)(int)v;PutReg(m.Dst,m.Width,sv);break;}
                    case Op.Store:{ulong sv=m.Sub!=0?(r[m.Src]>>8):r[m.Src];int st=WriteWN(Ea(m),m.Width,sv);if(st!=0){if(st==2){rip=pc+m.Off;return -(done+i+1);}rip=pc+m.Next;return done+i+1;}break;}
                    case Op.StoreImm:{int st=WriteWN(Ea(m),m.Width,m.Imm2);if(st!=0){if(st==2){rip=pc+m.Off;return -(done+i+1);}rip=pc+m.Next;return done+i+1;}break;}
                    case Op.Push:{ulong a=r[4]-8;int st=mmu.TryWrite8(a,r[m.Src]);if(st==2){rip=pc+m.Off;return -(done+i+1);}r[4]=a;if(st==1){rip=pc+m.Next;return done+i+1;}break;}
                    case Op.PushImm:{ulong a=r[4]-8;int st=mmu.TryWrite8(a,m.Val);if(st==2){rip=pc+m.Off;return -(done+i+1);}r[4]=a;if(st==1){rip=pc+m.Next;return done+i+1;}break;}
                    case Op.PushMem:{ulong v=mmu.TryRead8(Ea(m));if(mmu.Faulted){rip=pc+m.Off;return -(done+i+1);}ulong a=r[4]-8;int st=mmu.TryWrite8(a,v);if(st==2){rip=pc+m.Off;return -(done+i+1);}r[4]=a;if(st==1){rip=pc+m.Next;return done+i+1;}break;}
                    case Op.Pop:{ulong v=mmu.TryRead8(r[4]);if(mmu.Faulted){rip=pc+m.Off;return -(done+i+1);}r[4]+=8;r[m.Dst]=v;break;}
                    case Op.PopMem:{ulong old=r[4],v=mmu.TryRead8(old);if(mmu.Faulted){rip=pc+m.Off;return -(done+i+1);}r[4]=old+8;int st=mmu.TryWrite8(Ea(m),v);if(st!=0){if(st==2){r[4]=old;rip=pc+m.Off;return -(done+i+1);}rip=pc+m.Next;return done+i+1;}break;}
                    case Op.Leave:{ulong sp=r[5];ulong bp=mmu.TryRead8(sp);if(mmu.Faulted){rip=pc+m.Off;return -(done+i+1);}r[4]=sp+8;r[5]=bp;break;}
                    case Op.AluReg:{if(m.Sub==7)FastCmpW(m.Width,r[m.Dst],r[m.Src]);else PutReg(m.Dst,m.Width,FastAluW(m.Sub,m.Width,r[m.Dst],r[m.Src]));break;}
                    case Op.AluImm:{if(m.Sub==7)FastCmpW(m.Width,r[m.Dst],m.Val);else PutReg(m.Dst,m.Width,FastAluW(m.Sub,m.Width,r[m.Dst],m.Val));break;}
                    case Op.AluLoad:{ulong rhs=ReadWN(Ea(m),m.Width);if(mmu.Faulted){rip=pc+m.Off;return -(done+i+1);}if(m.Sub==7)FastCmpW(m.Width,r[m.Dst],rhs);else PutReg(m.Dst,m.Width,FastAluW(m.Sub,m.Width,r[m.Dst],rhs));break;}
                    case Op.AluMemReg:{int st=FastAluMem(m.Sub,m.Width,Ea(m),r[m.Src]);if(st!=0){if(st==2){rip=pc+m.Off;return -(done+i+1);}rip=pc+m.Next;return done+i+1;}break;}
                    case Op.AluMemImm:{int st=FastAluMem(m.Sub,m.Width,Ea(m),m.Imm2);if(st!=0){if(st==2){rip=pc+m.Off;return -(done+i+1);}rip=pc+m.Next;return done+i+1;}break;}
                    case Op.CmpMemReg:{ulong lhs=ReadWN(Ea(m),m.Width);if(mmu.Faulted){rip=pc+m.Off;return -(done+i+1);}FastCmpW(m.Width,lhs,r[m.Src]);break;}
                    case Op.CmpMemImm:{ulong lhs=ReadWN(Ea(m),m.Width);if(mmu.Faulted){rip=pc+m.Off;return -(done+i+1);}FastCmpW(m.Width,lhs,m.Imm2);break;}
                    case Op.TestReg:FastTestW(m.Width,(m.Sub&1)!=0?r[m.Dst]>>8:r[m.Dst],(m.Sub&2)!=0?r[m.Src]>>8:r[m.Src]);break;
                    case Op.TestImm:FastTestW(m.Width,r[m.Dst],m.Val);break;
                    case Op.TestMemReg:{ulong lhs=ReadWN(Ea(m),m.Width);if(mmu.Faulted){rip=pc+m.Off;return -(done+i+1);}FastTestW(m.Width,lhs,(m.Sub&2)!=0?r[m.Src]>>8:r[m.Src]);break;}
                    case Op.TestMemImm:{ulong lhs=ReadWN(Ea(m),m.Width);if(mmu.Faulted){rip=pc+m.Off;return -(done+i+1);}FastTestW(m.Width,lhs,m.Imm2);break;}
                    case Op.Shift:PutReg(m.Dst,m.Width,FastShift(m.Sub,m.Width,r[m.Dst],(int)m.Val));break;
                    case Op.ShiftCl:PutReg(m.Dst,m.Width,FastShift(m.Sub,m.Width,r[m.Dst],(byte)r[1]));break;
                    case Op.Neg:PutReg(m.Dst,m.Width,FastNeg(m.Width,r[m.Dst]));break;
                    case Op.Not:PutReg(m.Dst,m.Width,~r[m.Dst]);break;
                    case Op.Inc:PutReg(m.Dst,m.Width,FastIncDec(0,m.Width,r[m.Dst]));break;
                    case Op.Dec:PutReg(m.Dst,m.Width,FastIncDec(5,m.Width,r[m.Dst]));break;
                    case Op.IncDecMem:{int st=FastIncDecMem(m.Sub,m.Width,Ea(m));if(st!=0){if(st==2){rip=pc+m.Off;return -(done+i+1);}rip=pc+m.Next;return done+i+1;}break;}
                    case Op.ImulReg:{ulong rhs=(m.ScaleSeg&0x10)!=0?ReadWN(Ea(m),m.Width):r[m.Src];if(mmu.Faulted){rip=pc+m.Off;return -(done+i+1);}PutReg(m.Dst,m.Width,FastImul(m.Width,r[m.Dst],rhs));break;}
                    case Op.ImulImm:{ulong lhs=(m.ScaleSeg&0x10)!=0?ReadWN(Ea(m),m.Width):r[m.Src];if(mmu.Faulted){rip=pc+m.Off;return -(done+i+1);}PutReg(m.Dst,m.Width,FastImul(m.Width,lhs,m.Imm2));break;}
                    case Op.MulDiv:{bool isMem=(m.ScaleSeg&0x10)!=0;int st=FastMulDiv(m.Sub,m.Width,m.Src,isMem?Ea(m):0,isMem);if(st!=0){rip=pc+m.Off;return -(done+i+1);}break;}
                    case Op.Cmov:{ulong v=(m.ScaleSeg&0x10)!=0?ReadWN(Ea(m),m.Width):r[m.Src];if(mmu.Faulted){rip=pc+m.Off;return -(done+i+1);}if(Test(m.Sub))PutReg(m.Dst,m.Width,v);else if(m.Width==4)r[m.Dst]=(uint)r[m.Dst];break;}
                    case Op.Setcc:r[m.Dst]=(r[m.Dst]&~0xffUL)|(Test(m.Sub)?1UL:0UL);break;
                    case Op.BtReg:{int k=m.Sub&7;ulong idx=(m.Sub&0x80)!=0?m.Val:r[m.Src];ulong res=FastBtReg(k,m.Width,r[m.Dst],idx);if(k!=4)PutReg(m.Dst,m.Width,res);break;}
                    case Op.BtMem:{int k=m.Sub&0x47;bool isImm=(m.Sub&0x80)!=0;ulong idx=isImm?m.Imm2:r[m.Src];int st=FastBtMem(k,m.Width,Ea(m),idx,isImm);if(st!=0){if(st==2){rip=pc+m.Off;return -(done+i+1);}rip=pc+m.Next;return done+i+1;}break;}
                    case Op.BsfBsr:{ulong v=(m.ScaleSeg&0x10)!=0?ReadWN(Ea(m),m.Width):r[m.Src];if(mmu.Faulted){rip=pc+m.Off;return -(done+i+1);}FastBsfBsr(m.Sub,m.Width,m.Dst,v);break;}
                    case Op.Bswap:r[m.Dst]=m.Width==8?BinaryPrimitives.ReverseEndianness(r[m.Dst]):BinaryPrimitives.ReverseEndianness((uint)r[m.Dst]);break;
                    case Op.SignExt:{if(m.Sub==0)PutReg(0,m.Width,Sign(r[0],m.Width/2));else PutReg(2,m.Width,(r[0]&(1UL<<(m.Width*8-1)))!=0?ulong.MaxValue:0);break;}
                    case Op.XchgReg:{ulong a=r[m.Dst],bv=r[m.Src];PutReg(m.Dst,m.Width,bv);PutReg(m.Src,m.Width,a);break;}
                    case Op.XchgMem:{int st=FastXchgMem(m.Width,m.Src,Ea(m));if(st!=0){if(st==2){rip=pc+m.Off;return -(done+i+1);}rip=pc+m.Next;return done+i+1;}break;}
                    case Op.Cmpxchg:{bool isMem=(m.ScaleSeg&0x10)!=0;int st=FastCmpxchg(m.Width,m.Dst,m.Src,isMem?Ea(m):0,isMem);if(st!=0){if(st==2){rip=pc+m.Off;return -(done+i+1);}rip=pc+m.Next;return done+i+1;}break;}
                    case Op.Xadd:{bool isMem=(m.ScaleSeg&0x10)!=0;int st=FastXadd(m.Width,m.Dst,m.Src,isMem?Ea(m):0,isMem);if(st!=0){if(st==2){rip=pc+m.Off;return -(done+i+1);}rip=pc+m.Next;return done+i+1;}break;}
                    case Op.Popcnt:{ulong v=(m.ScaleSeg&0x10)!=0?ReadWN(Ea(m),m.Width):r[m.Src];if(mmu.Faulted){rip=pc+m.Off;return -(done+i+1);}FastPopcnt(m.Width,m.Dst,v);break;}
                    case Op.SimdMov:{bool isMem=(m.ScaleSeg&0x10)!=0;int st=ExecSimdMov(m.Sub,m.Dst,m.Src,m.Width,isMem?Ea(m):0,isMem);if(st!=0){if(st==2){rip=pc+m.Off;return -(done+i+1);}rip=pc+m.Next;return done+i+1;}break;}
                    case Op.SimdOp:{bool isMem=(m.ScaleSeg&0x10)!=0;int st=ExecSimdOp(m.Sub,m.Dst,m.Src,(byte)m.Imm2,isMem?Ea(m):0,isMem);if(st!=0){rip=pc+m.Off;return -(done+i+1);}break;}
                    case Op.Crc32:{bool isMem=(m.ScaleSeg&0x10)!=0;int st=ExecCrc32(m.Width,m.Dst,m.Src,isMem?Ea(m):0,isMem);if(st!=0){rip=pc+m.Off;return -(done+i+1);}break;}
                    case Op.ScalarFp:{bool isMem=(m.ScaleSeg&0x10)!=0;int st=ExecScalarFp(m.Sub,m.Width,m.Dst,m.Src,isMem?Ea(m):0,isMem);if(st!=0){rip=pc+m.Off;return -(done+i+1);}break;}
                    case Op.VexOp:{bool isMem=(m.ScaleSeg&0x10)!=0;int st=ExecVexFast(m.Sub,m.Width,m.Dst,m.Src,(uint)m.Imm2,isMem?Ea(m):0,isMem);if(st!=0){if(st==2){rip=pc+m.Off;return -(done+i+1);}rip=pc+m.Next;return done+i+1;}break;}
                    case Op.Jcc:done+=ops.Length;if(Test(m.Sub)){if(b.SelfLoop&&--rem>0)goto nextIter;rip=pc+b.TargetDelta;}else rip=pc+b.FallDelta;return done;
                    case Op.Jmp:done+=ops.Length;if(b.SelfLoop&&--rem>0)goto nextIter;rip=pc+b.TargetDelta;return done;
                    case Op.CallRel:{ulong a=r[4]-8;int st=mmu.TryWrite8(a,pc+m.Next);if(st==2){rip=pc+m.Off;return -(done+i+1);}r[4]=a;rip=pc+b.TargetDelta;return done+i+1;}
                    case Op.CallInd:{ulong tgt=(m.ScaleSeg&0x10)!=0?mmu.TryRead8(Ea(m)):r[m.Src];if(mmu.Faulted){rip=pc+m.Off;return -(done+i+1);}ulong a=r[4]-8;int st=mmu.TryWrite8(a,pc+m.Next);if(st==2){rip=pc+m.Off;return -(done+i+1);}r[4]=a;rip=tgt;return done+i+1;}
                    case Op.JmpInd:{ulong tgt=(m.ScaleSeg&0x10)!=0?mmu.TryRead8(Ea(m)):r[m.Src];if(mmu.Faulted){rip=pc+m.Off;return -(done+i+1);}rip=tgt;return done+i+1;}
                    case Op.Ret:{ulong v=mmu.TryRead8(r[4]);if(mmu.Faulted){rip=pc+m.Off;return -(done+i+1);}r[4]+=8+m.Val;rip=v;return done+i+1;}
                }
            }
            rip=pc+b.FallDelta;return done+ops.Length;
            nextIter:;
        }
    }
    struct PcBlockEntry{internal ulong Pc,Tok;internal Block? B;}
    const int PcBlockSize=16384,PcBlockMask=PcBlockSize-1;
    readonly PcBlockEntry[] pcBlockCache=new PcBlockEntry[PcBlockSize];
    bool aotYield;
    void RunBlocks(){
        aotYield=false;
        Block? prev=null;
        var mmu=M;var bTbl=blocks;var bMap=blockMap;var pcTbl=pcBlockCache;
        ulong curSlice=mmu.Slice,curEpoch=mmu.CurrentEpoch^mmu.CurrentRoot,prevSmc=mmu.WritesToCode;
        ulong epochMix=curEpoch*0x9e3779b97f4a7c15UL;
        ulong linkTok=((curSlice<<20)^(prevSmc+cacheEpoch))^epochMix;
        ulong left=Left,poll=pollAt,steps=0,ilSteps=0;
        bool useIl=EnableIl&&RuntimeFeature.IsDynamicCodeSupported,diag=diagnoseStats,hot=DiagnoseHotPages;
        try{
            while(left>poll){
                ulong entryPc=rip;
                Block? b=null;
                if(prev!=null){
                    if(prev.Link1Tok==linkTok&&prev.Link1Pc==entryPc)b=prev.Link1;
                    else if(prev.Link2Tok==linkTok&&prev.Link2Pc==entryPc)b=prev.Link2;
                }
                if(b==null){
                    int pcIdx=(int)(((entryPc*0x9e3779b1UL)>>16)&PcBlockMask);
                    ref var pce=ref pcTbl[pcIdx];
                    if(pce.Tok==linkTok&&pce.Pc==entryPc&&pce.B!=null){
                        b=pce.B;
                        if(prev!=null){
                            if(prev.Link1Tok!=linkTok||prev.Link1Pc==entryPc){prev.Link1=b;prev.Link1Pc=entryPc;prev.Link1Tok=linkTok;}
                            else{prev.Link2=b;prev.Link2Pc=entryPc;prev.Link2Tok=linkTok;}
                        }
                    }else{
                        if(!mmu.TryTranslateExec(entryPc,out ulong paddr))return;
                        ulong frame=paddr&~4095UL;
                        uint fgen=mmu.FrameGen(frame);
                        if(aotLib!=null&&left>Math.Max(poll,AotMinBudget)&&(aotLib.HasDynJit||IsKnownAotFrame(frame))&&!IsAotRejected(paddr,fgen)){if(diag)aotYieldCount++;aotYield=true;return;}
                        int idx=(int)((paddr*0x9e3779b97f4a7c15UL)>>46);b=bTbl[idx];
                        if(b==null||b.Paddr!=paddr){
                            if(!bMap.TryGetValue(paddr,out b)){
                                if(bMap.Count>=MaxDecodedBlocks){
                                    cacheEpoch+=0x100000000UL;linkTok=((curSlice<<20)^(prevSmc+cacheEpoch))^epochMix;prev=null;
                                    var keep=new List<Block>(Math.Min(bMap.Count,liveIlCount+65536));
                                    foreach(var kv in bMap)if(kv.Value.Code!=null||kv.Value.Hits>=8)keep.Add(kv.Value);
                                    if(keep.Count>(MaxDecodedBlocks*3)/4)keep.RemoveAll(static x=>x.Code==null);
                                    bMap.Clear();Array.Clear(bTbl);
                                    foreach(var kb in keep){bMap[kb.Paddr]=kb;bTbl[(int)((kb.Paddr*0x9e3779b97f4a7c15UL)>>46)]=kb;}
                                }
                                b=new Block{Paddr=paddr,FrameGen=uint.MaxValue};
                                bMap[paddr]=b;
                            }
                            bTbl[idx]=b;
                        }
                        if(b.Ops!=null&&(b.Slice!=curSlice||b.FrameGen!=fgen)){
                            if(b.RawWords!=null&&mmu.MatchesCode(unchecked((ulong)((long)paddr+b.RawShift)),b.RawWords,b.RawLen)){
                                if(b.Ops.Length>0)mmu.MarkCodeFrame(frame);
                                b.Slice=curSlice;b.FrameGen=fgen;
                            }else{
                                if(b.Code!=null){liveIlCount--;b.Code=null;}
                                b.Ops=null;b.RawWords=null;b.RawLen=0;b.RawShift=0;b.HasBudget=false;b.BackBranch=false;b.Hits=0;
                            }
                        }
                        if(b.Ops==null){
                            if(++b.Hits<BlockThreshold)return;
                            long td=diag?Stopwatch.GetTimestamp():0;
                            int availBytes=Math.Min(decodeBuf.Length,4096-(int)(paddr&4095));
                            mmu.Ram.CopyBytes(paddr,decodeBuf,availBytes);
                            Decode(b,decodeBuf,availBytes,PairedMath||V3Active,V3Active,diag?truncReasons:null);
                            if(b.Ops!.Length>0)mmu.MarkCodeFrame(frame);
                            b.Slice=curSlice;b.FrameGen=fgen;
                            if(diag){decodeTicks+=Stopwatch.GetTimestamp()-td;decodeCount++;if(b.Ops!.Length==0)decodeZeroOps++;}
                        }
                        if(b.Ops!.Length==0)return;
                        pce.Pc=entryPc;pce.Tok=linkTok;pce.B=b;
                        if(prev!=null){
                            if(prev.Link1Tok!=linkTok||prev.Link1Pc==entryPc){prev.Link1=b;prev.Link1Pc=entryPc;prev.Link1Tok=linkTok;}
                            else{prev.Link2=b;prev.Link2Pc=entryPc;prev.Link2Tok=linkTok;}
                        }
                    }
                }
                var ops=b.Ops!;if((ulong)ops.Length>left)return;
                blockPc=entryPc;
                if(useIl){
                    bool first=false;
                    if(b.Code==null){
                        int promo=IlPromotion<=4?IlPromotion:aotLib!=null?(b.SelfLoop?16:b.BackBranch?512:Math.Max(4096,32768/Math.Max(1,ops.Length))):(b.SelfLoop?16:b.BackBranch?128:Math.Max(384,3072/Math.Max(1,ops.Length)));
                        int target=BlockThreshold+promo;
                        if(b.Hits<target)b.Hits++;
                        if(b.Hits==target){
                            if(liveIlCount<MaxLiveIl){b.Code=CompileBlock(b);first=true;b.Hits++;}
                            else if(diag){ilCapSkipped++;b.Hits++;}
                        }
                    }
                    if(b.Code!=null){
                        int budget=b.HasBudget?(first&&diag?ops.Length:(int)Math.Min(4096UL,Math.Min(left,Math.Max((ulong)ops.Length,left-poll)))):0;
                        long t0=diag?Stopwatch.GetTimestamp():0;
                        int n=b.Code(this,budget);
                        if(diag){long dt=Stopwatch.GetTimestamp()-t0;if(first)firstIlTicks+=dt;else ilRunTicks+=dt;}
                        if(n<0){uint d=(uint)(-(n+1));left-=d;steps+=d;ilSteps+=d;return;}
                        uint rn=(uint)n;left-=rn;steps+=rn;ilSteps+=rn;if(hot)RecordHotPage(b.Paddr&~4095UL,b.FrameGen,rn);
                        if(mmu.WritesToCode!=prevSmc){prevSmc=mmu.WritesToCode;linkTok=((curSlice<<20)^(prevSmc+cacheEpoch))^epochMix;prev=null;}else prev=b;
                        continue;
                    }
                }
                ulong avail=left-poll;
                int maxIters=b.SelfLoop?(int)Math.Min(Math.Max(1UL,Math.Min(left,avail)/(uint)ops.Length),4096UL):1;
                long tb=diag?Stopwatch.GetTimestamp():0;
                int k=RunBlock(b,maxIters);
                if(diag)blkRunTicks+=Stopwatch.GetTimestamp()-tb;
                if(k<0){uint d=(uint)(-(k+1));left-=d;steps+=d;return;}
                uint rk=(uint)k;left-=rk;steps+=rk;if(hot)RecordHotPage(b.Paddr&~4095UL,b.FrameGen,rk);
                if(mmu.WritesToCode!=prevSmc){prevSmc=mmu.WritesToCode;linkTok=((curSlice<<20)^(prevSmc+cacheEpoch))^epochMix;prev=null;}else prev=b;
            }
        }finally{
            Left=left;Count+=steps;Steps+=steps;BlockSteps+=steps;IlSteps+=ilSteps;
        }
    }
    internal Kind RunNative(nint regBox,ulong budget,ulong count,bool irq,ulong deadline,bool bumpCodeSlice=true){nativeBox=regBox;try{return RunCore(budget,count,irq,deadline,bumpCodeSlice);}finally{nativeBox=IntPtr.Zero;}}
    internal Kind Run(ulong budget,ulong count,bool irq,ulong deadline){nativeBox=IntPtr.Zero;return RunCore(budget,count,irq,deadline,true);}
    Kind RunCore(ulong budget,ulong count,bool irq,ulong deadline,bool bumpCodeSlice){long ts=diagnoseStats?Stopwatch.GetTimestamp():0;FastKernelRc=-1;Load();Left=budget;Count=count;ulong startSteps=Steps;sliceDeadline=deadline;Address=Instruction=0;Direction=0;M.BeginSlice(bumpCodeSlice);if(diagnoseStats)sliceSetupTicks+=Stopwatch.GetTimestamp()-ts;
        bool hasIrqPtr=M.Ram.IsSmp&&IrqWordPtr!=IntPtr.Zero;
        pollAt=(deadline==ulong.MaxValue&&!hasIrqPtr)?0:budget;try{
        if(irq||(hasIrqPtr&&Marshal.ReadInt32(IrqWordPtr)!=0))return Kind.Interrupt;ulong pollStep=hasIrqPtr?(aotLib!=null?65536UL:4096UL):(aotLib!=null?524288UL:4096UL);bool aotFreshKernel=AotBumpKernelEpoch,aotForceRecheck=AotForceExecRecheck;AotBumpKernelEpoch=true;AotForceExecRecheck=false;while(Left!=0){if(Left<=pollAt){if((sliceDeadline!=ulong.MaxValue&&(ulong)Stopwatch.GetTimestamp()>=sliceDeadline)||(hasIrqPtr&&Marshal.ReadInt32(IrqWordPtr)!=0))return Kind.Interrupt;pollAt=Left>pollStep?Left-pollStep:0;}
            if(EnableBlocks){
                if(aotLib!=null){bool fromY=aotYield;aotYield=false;int ar=TryRunAot(fromY,aotFreshKernel,aotForceRecheck,out var aotKind);aotFreshKernel=false;aotForceRecheck=false;if(ar!=0)return aotKind;if(Left==0)return Kind.Budget;if(Left<=pollAt||aotYield)continue;if(nativeBox!=IntPtr.Zero&&aotLib.HasDynJit&&aotLib.Pages==0&&Left<=DynJitMinBudget&&Steps>startSteps)return Kind.Interrupt;}
                if(aotLib==null||!aotLib.HasDynJit){RunBlocks();if(Left==0)return Kind.Budget;if((Left<=pollAt||aotYield)&&!M.Faulted)continue;}
            }
            if(M.Faulted){bool mis=M.Misaligned;M.Faulted=false;M.Misaligned=false;if(diagnoseStats){faultCaught++;if(M.LastFaultTick!=0){faultCatchTicks+=Stopwatch.GetTimestamp()-M.LastFaultTick;M.LastFaultTick=0;}}Address=M.FaultVa;Direction=(uint)M.FaultAccess;return mis?Kind.Misaligned:Kind.Fault;}
            long to=diagnoseStats?Stopwatch.GetTimestamp():0;var ev=One();if(diagnoseStats)oneTicks+=Stopwatch.GetTimestamp()-to;Count++;Steps++;Left--;if(ev!=Kind.Budget)return ev;}return Kind.Budget;
        }catch(AddressTrap ex){Address=rip;Instruction=AddressTrapTag|ex.Vector;return Kind.Illegal;}
        catch(PendingX87 ex){Address=rip;Instruction=MmxFaultTag|ex.Bits;return Kind.Illegal;} // synchronous #MF, no retirement
        catch(SimdFault ex){Address=rip;Instruction=SimdFaultTag|ex.Bits;return Kind.Illegal;} // synchronous #XM, no destination/flag write
        catch(DivideFault){Address=rip;Instruction=0x5844363444450000UL;return Kind.Illegal;} // x64 synchronous #DE tag; see abi.py
        catch(StringInterrupt){return Kind.Interrupt;}catch(PageFault f){if(diagnoseStats){faultCaught++;if(M.LastFaultTick!=0){faultCatchTicks+=Stopwatch.GetTimestamp()-M.LastFaultTick;M.LastFaultTick=0;}}Address=f.Va;Direction=(uint)f.Access;return Kind.Fault;}catch(VectorAlignment f){Address=f.Address;Direction=(uint)f.Access;return Kind.Misaligned;}catch(Unsupported){Unknown();Address=rip;return Kind.Illegal;}finally{long te=diagnoseStats?Stopwatch.GetTimestamp():0;if(FastKernelRc<0)Store();M.EndSlice();if(diagnoseStats)sliceSetupTicks+=Stopwatch.GetTimestamp()-te;}}
}
