// SPDX-License-Identifier: GPL-2.0-or-later
// Native .NET 11 Vector128 / SSE2 / SSSE3 / SSE4.1 / SSE4.2 / AES-NI / PCLMULQDQ fast paths.
// Zero unsafe pointers; all memory accesses go through zero-exception Mmu.TryRead*/TryWrite*
// with exact 16-byte alignment (#GP) and split-page write probing.
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
using Chrix.G2;

namespace Chrix.X64;

internal sealed partial class Cpu
{
    bool xmmLoaded,xmmDirty;

    // xmm is the pinned AotState view (Engine.Aot.cs AotXmmView), so these flags only track
    // which copy is authoritative: xmmLoaded = the view holds live data (AOT writes land in
    // it directly and TryRunAot marks it loaded+dirty on exit), otherwise Packet/nativeBox
    // wins and LoadXmm brings the words back. xmmDirty = the view owes a flush.
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    void MarkXmmDirty(){xmmDirty=true;}

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    void EnsureXmm(bool dirty){
        if(!xmmLoaded)LoadXmm();
        if(dirty)xmmDirty=true;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    void LoadXmm(){
        nint nb=nativeBox;
        if(nb!=IntPtr.Zero&&!vecSynced){
            for(int i=0;i<16;i++){
                int off=288+i*16;
                ulong lo=(ulong)Marshal.ReadInt64(nb,off);
                ulong hi=(ulong)Marshal.ReadInt64(nb,off+8);
                xmm[i]=Vector128.Create(lo,hi).AsByte();
            }
        }else{
            var span=Packet.AsSpan();
            for(int i=0;i<16;i++){
                int off=288+i*16;
                ulong lo=BinaryPrimitives.ReadUInt64LittleEndian(span.Slice(off,8));
                ulong hi=BinaryPrimitives.ReadUInt64LittleEndian(span.Slice(off+8,8));
                xmm[i]=Vector128.Create(lo,hi).AsByte();
            }
        }
        xmmLoaded=true;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    void FlushXmmToPacket(){
        var span=Packet.AsSpan();
        for(int i=0;i<16;i++){
            int off=288+i*16;
            var u=xmm[i].AsUInt64();
            BinaryPrimitives.WriteUInt64LittleEndian(span.Slice(off,8),u.GetElement(0));
            BinaryPrimitives.WriteUInt64LittleEndian(span.Slice(off+8,8),u.GetElement(1));
        }
        xmmDirty=false;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    void FlushXmmToNative(nint nb){
        for(int i=0;i<16;i++){
            int off=288+i*16;
            var u=xmm[i].AsUInt64();
            Marshal.WriteInt64(nb,off,(long)u.GetElement(0));
            Marshal.WriteInt64(nb,off+8,(long)u.GetElement(1));
        }
    }

    // Sub-operation codes for Op.SimdMov
    // 0: MOVUPS/MOVUPD/MOVDQU load   (xmm[dst] <- rm128)
    // 1: MOVUPS/MOVUPD/MOVDQU store  (rm128    <- xmm[src])
    // 2: MOVAPS/MOVAPD/MOVDQA load   (aligned! xmm[dst] <- rm128)
    // 3: MOVAPS/MOVAPD/MOVDQA store  (aligned! rm128    <- xmm[src])
    // 4: MOVQ load (f3 0f 7e)        (xmm[dst] <- (rm64, 0))
    // 5: MOVQ store (66 0f d6)       (rm64     <- xmm[src].lo; reg dest zeroes hi64)
    // 6: MOVSD load (f2 0f 10)       (mem: (m64,0); reg: (src.lo, dst.hi))
    // 7: MOVSD store (f2 0f 11)      (mem: m64<-src.lo; reg: (src.lo, dst.hi))
    // 8: MOVSS load (f3 0f 10)       (mem: (m32,0); reg: replace lo32)
    // 9: MOVSS store (f3 0f 11)      (mem: m32<-src.lo32; reg: replace lo32)
    // 10: MOVD/MOVQ GPR/mem -> XMM   (66 0f 6e, w=4 or 8; zeroes upper bits)
    // 11: MOVD/MOVQ XMM -> GPR/mem   (66 0f 7e, w=4 or 8)
    // 12: MOVLPS/LPD load            (mem64 -> lo64, preserve hi64)
    // 13: MOVLPS/LPD store           (lo64 -> mem64)
    // 14: MOVHPS/HPD load            (mem64 -> hi64, preserve lo64)
    // 15: MOVHPS/HPD store           (hi64 -> mem64)
    // 16: MOVHLPS (0f 12 reg-reg)    (dst.lo <- src.hi, preserve dst.hi)
    // 17: MOVLHPS (0f 16 reg-reg)    (dst.hi <- src.lo, preserve dst.lo)
    [MethodImpl(MethodImplOptions.NoInlining)]
    int ExecSimdMovNI(int kind,int dst,int src,int w,ulong ea,bool isMem)=>ExecSimdMov(kind,dst,src,w,ea,isMem);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    int ExecSimdMov(int kind,int dst,int src,int w,ulong ea,bool isMem){
        EnsureXmm(false);
        switch(kind){
            case 0:case 2:{
                Vector128<byte> v;
                if(isMem){
                    if(kind==2&&(ea&15)!=0)return M.SetMisaligned(ea,Access.Read);
                    v=M.TryRead16(ea);if(M.Faulted)return 2;
                }else v=xmm[src];
                xmm[dst]=v;MarkXmmDirty();return 0;
            }
            case 1:case 3:{
                var v=xmm[src];
                if(isMem){
                    if(kind==3&&(ea&15)!=0)return M.SetMisaligned(ea,Access.Write);
                    return M.TryWrite16(ea,v);
                }
                xmm[dst]=v;MarkXmmDirty();return 0;
            }
            case 4:{
                ulong v=isMem?M.TryRead8(ea):xmm[src].AsUInt64().GetElement(0);
                if(isMem&&M.Faulted)return 2;
                xmm[dst]=Vector128.Create(v,0UL).AsByte();MarkXmmDirty();return 0;
            }
            case 5:{
                ulong v=xmm[src].AsUInt64().GetElement(0);
                if(isMem)return M.TryWrite8(ea,v);
                xmm[dst]=Vector128.Create(v,0UL).AsByte();MarkXmmDirty();return 0;
            }
            case 6:{
                if(isMem){ulong v=M.TryRead8(ea);if(M.Faulted)return 2;xmm[dst]=Vector128.Create(v,0UL).AsByte();}
                else{ulong lo=xmm[src].AsUInt64().GetElement(0),hi=xmm[dst].AsUInt64().GetElement(1);xmm[dst]=Vector128.Create(lo,hi).AsByte();}
                MarkXmmDirty();return 0;
            }
            case 7:{
                ulong lo=xmm[src].AsUInt64().GetElement(0);
                if(isMem)return M.TryWrite8(ea,lo);
                ulong hi=xmm[dst].AsUInt64().GetElement(1);xmm[dst]=Vector128.Create(lo,hi).AsByte();MarkXmmDirty();return 0;
            }
            case 8:{
                if(isMem){uint v=(uint)M.TryRead4(ea);if(M.Faulted)return 2;xmm[dst]=Vector128.Create(v,0U,0U,0U).AsByte();}
                else{uint lo=xmm[src].AsUInt32().GetElement(0);xmm[dst]=xmm[dst].AsUInt32().WithElement(0,lo).AsByte();}
                MarkXmmDirty();return 0;
            }
            case 9:{
                uint lo=xmm[src].AsUInt32().GetElement(0);
                if(isMem)return M.TryWrite4(ea,lo);
                xmm[dst]=xmm[dst].AsUInt32().WithElement(0,lo).AsByte();MarkXmmDirty();return 0;
            }
            case 10:{
                ulong v=isMem?(w==8?M.TryRead8(ea):M.TryRead4(ea)):(w==8?r[src]:(uint)r[src]);
                if(isMem&&M.Faulted)return 2;
                xmm[dst]=Vector128.Create(v,0UL).AsByte();MarkXmmDirty();return 0;
            }
            case 11:{
                ulong v=xmm[src].AsUInt64().GetElement(0);
                if(isMem)return w==8?M.TryWrite8(ea,v):M.TryWrite4(ea,(uint)v);
                r[dst]=w==8?v:(uint)v;return 0;
            }
            case 12:{ulong lo=M.TryRead8(ea);if(M.Faulted)return 2;xmm[dst]=xmm[dst].AsUInt64().WithElement(0,lo).AsByte();MarkXmmDirty();return 0;}
            case 13:return M.TryWrite8(ea,xmm[src].AsUInt64().GetElement(0));
            case 14:{ulong hi=M.TryRead8(ea);if(M.Faulted)return 2;xmm[dst]=xmm[dst].AsUInt64().WithElement(1,hi).AsByte();MarkXmmDirty();return 0;}
            case 15:return M.TryWrite8(ea,xmm[src].AsUInt64().GetElement(1));
            case 16:{ulong hi=xmm[src].AsUInt64().GetElement(1);xmm[dst]=xmm[dst].AsUInt64().WithElement(0,hi).AsByte();MarkXmmDirty();return 0;}
            case 17:{ulong lo=xmm[src].AsUInt64().GetElement(0);xmm[dst]=xmm[dst].AsUInt64().WithElement(1,lo).AsByte();MarkXmmDirty();return 0;}
            default:return 0;
        }
    }

    // Sub-operation codes for Op.SimdOp (all 128-bit memory operands require 16-byte alignment!)
    // 0: AND   1: ANDN (~a & b)   2: OR   3: XOR
    // 4: PCMPEQB   5: PCMPEQW   6: PCMPEQD   7: PCMPEQQ (SSE4.1)
    // 8: PCMPGTB   9: PCMPGTW  10: PCMPGTD  11: PCMPGTQ (SSE4.2)
    // 12: PADDB   13: PADDW    14: PADDD    15: PADDQ
    // 16: PSUBB   17: PSUBW    18: PSUBD    19: PSUBQ
    // 20: PMINUB  21: PMAXUB   22: PMINSW   23: PMAXSW
    // 24: PUNPCKLBW 25: PUNPCKLWD 26: PUNPCKLDQ 27: PUNPCKLQDQ
    // 28: PUNPCKHBW 29: PUNPCKHWD 30: PUNPCKHDQ 31: PUNPCKHQDQ
    // 32: PSHUFD(imm)  33: PSHUFLW(imm)  34: PSHUFHW(imm)  35: PSHUFB(SSSE3)  36: PALIGNR(SSSE3,imm)
    // 37: PMOVMSKB(gpr dst)  38: MOVMSKPS(gpr dst)  39: MOVMSKPD(gpr dst)
    // 40: PSRLW(imm) 41: PSRAW(imm) 42: PSLLW(imm)
    // 43: PSRLD(imm) 44: PSRAD(imm) 45: PSLLD(imm)
    // 46: PSRLQ(imm) 47: PSLLQ(imm) 48: PSRLDQ(imm) 49: PSLLDQ(imm)
    // 50: PTEST(SSE4.1, flags only!)
    // 51: AESIMC  52: AESENC  53: AESENCLAST  54: AESDEC  55: AESDECLAST  56: AESKEYGENASSIST(imm)
    // 57: PCLMULQDQ(imm)
    // 58: SHUFPS(imm)  59: SHUFPD(imm)
    [MethodImpl(MethodImplOptions.NoInlining)]
    int ExecSimdOp(int kind,int dst,int src,byte imm,ulong ea,bool isMem){
        if(kind is >=60 and <=66)return ExecShaNi(kind,dst,src,imm,ea,isMem);
        EnsureXmm(false);
        if(kind is 37 or 38 or 39){
            var s=xmm[src];
            r[dst]=kind==37?(uint)Sse2.MoveMask(s):kind==38?(uint)Sse.MoveMask(s.AsSingle()):(uint)Sse2.MoveMask(s.AsDouble());
            return 0;
        }
        if(kind is >=40 and <=49){
            var a=xmm[dst];
            var cnt=Vector128.Create((ulong)imm);
            xmm[dst]=kind switch{
                40=>Sse2.ShiftRightLogical(a.AsUInt16(),cnt.AsUInt16()).AsByte(),
                41=>Sse2.ShiftRightArithmetic(a.AsInt16(),cnt.AsInt16()).AsByte(),
                42=>Sse2.ShiftLeftLogical(a.AsUInt16(),cnt.AsUInt16()).AsByte(),
                43=>Sse2.ShiftRightLogical(a.AsUInt32(),cnt.AsUInt32()).AsByte(),
                44=>Sse2.ShiftRightArithmetic(a.AsInt32(),cnt.AsInt32()).AsByte(),
                45=>Sse2.ShiftLeftLogical(a.AsUInt32(),cnt.AsUInt32()).AsByte(),
                46=>Sse2.ShiftRightLogical(a.AsUInt64(),cnt).AsByte(),
                47=>Sse2.ShiftLeftLogical(a.AsUInt64(),cnt).AsByte(),
                48=>imm>=16?Vector128<byte>.Zero:ShiftRightBytes(a,imm),
                _=>imm>=16?Vector128<byte>.Zero:ShiftLeftBytes(a,imm),
            };
            MarkXmmDirty();return 0;
        }
        Vector128<byte> b;
        if(isMem){
            if((ea&15)!=0)return M.SetMisaligned(ea,Access.Read);
            b=M.TryRead16(ea);if(M.Faulted)return 2;
        }else b=xmm[src];
        var a0=xmm[dst];
        if(kind==50){
            uint zf=Sse41.TestZ(a0,b)?ZF:0;
            uint cf=Sse41.TestC(a0,b)?CF:0;
            flags=(flags&~(CF|PF|AF|ZF|SF|OF))|zf|cf;
            return 0;
        }
#pragma warning disable CA1857 // Dynamic guest immediate byte for emulated x86-64 instructions
        Vector128<byte> res=kind switch{
            0=>Vector128.BitwiseAnd(a0,b),
            1=>Sse2.AndNot(a0,b),
            2=>Vector128.BitwiseOr(a0,b),
            3=>Vector128.Xor(a0,b),
            4=>Sse2.CompareEqual(a0,b),
            5=>Sse2.CompareEqual(a0.AsInt16(),b.AsInt16()).AsByte(),
            6=>Sse2.CompareEqual(a0.AsInt32(),b.AsInt32()).AsByte(),
            7=>Sse41.CompareEqual(a0.AsInt64(),b.AsInt64()).AsByte(),
            8=>Sse2.CompareGreaterThan(a0.AsSByte(),b.AsSByte()).AsByte(),
            9=>Sse2.CompareGreaterThan(a0.AsInt16(),b.AsInt16()).AsByte(),
            10=>Sse2.CompareGreaterThan(a0.AsInt32(),b.AsInt32()).AsByte(),
            11=>Sse42.CompareGreaterThan(a0.AsInt64(),b.AsInt64()).AsByte(),
            12=>Sse2.Add(a0,b),
            13=>Sse2.Add(a0.AsInt16(),b.AsInt16()).AsByte(),
            14=>Sse2.Add(a0.AsInt32(),b.AsInt32()).AsByte(),
            15=>Sse2.Add(a0.AsInt64(),b.AsInt64()).AsByte(),
            16=>Sse2.Subtract(a0,b),
            17=>Sse2.Subtract(a0.AsInt16(),b.AsInt16()).AsByte(),
            18=>Sse2.Subtract(a0.AsInt32(),b.AsInt32()).AsByte(),
            19=>Sse2.Subtract(a0.AsInt64(),b.AsInt64()).AsByte(),
            20=>Sse2.Min(a0,b),
            21=>Sse2.Max(a0,b),
            22=>Sse2.Min(a0.AsInt16(),b.AsInt16()).AsByte(),
            23=>Sse2.Max(a0.AsInt16(),b.AsInt16()).AsByte(),
            24=>Sse2.UnpackLow(a0,b),
            25=>Sse2.UnpackLow(a0.AsUInt16(),b.AsUInt16()).AsByte(),
            26=>Sse2.UnpackLow(a0.AsUInt32(),b.AsUInt32()).AsByte(),
            27=>Sse2.UnpackLow(a0.AsUInt64(),b.AsUInt64()).AsByte(),
            28=>Sse2.UnpackHigh(a0,b),
            29=>Sse2.UnpackHigh(a0.AsUInt16(),b.AsUInt16()).AsByte(),
            30=>Sse2.UnpackHigh(a0.AsUInt32(),b.AsUInt32()).AsByte(),
            31=>Sse2.UnpackHigh(a0.AsUInt64(),b.AsUInt64()).AsByte(),
            32=>Sse2.Shuffle(b.AsInt32(),imm).AsByte(),
            33=>Sse2.ShuffleLow(b.AsInt16(),imm).AsByte(),
            34=>Sse2.ShuffleHigh(b.AsInt16(),imm).AsByte(),
            35=>Ssse3.Shuffle(a0,b),
            36=>Ssse3.AlignRight(a0,b,imm),
            51=>Aes.InverseMixColumns(b),
            52=>Aes.Encrypt(a0,b),
            53=>Aes.EncryptLast(a0,b),
            54=>Aes.Decrypt(a0,b),
            55=>Aes.DecryptLast(a0,b),
            56=>Aes.KeygenAssist(b,imm),
            57=>(imm&0x11) switch{
                0x00=>Pclmulqdq.CarrylessMultiply(a0.AsUInt64(),b.AsUInt64(),0x00).AsByte(),
                0x01=>Pclmulqdq.CarrylessMultiply(a0.AsUInt64(),b.AsUInt64(),0x01).AsByte(),
                0x10=>Pclmulqdq.CarrylessMultiply(a0.AsUInt64(),b.AsUInt64(),0x10).AsByte(),
                _=>Pclmulqdq.CarrylessMultiply(a0.AsUInt64(),b.AsUInt64(),0x11).AsByte(),
            },
            58=>Sse.Shuffle(a0.AsSingle(),b.AsSingle(),imm).AsByte(),
            _=>(imm&3) switch{
                0=>Sse2.Shuffle(a0.AsDouble(),b.AsDouble(),0).AsByte(),
                1=>Sse2.Shuffle(a0.AsDouble(),b.AsDouble(),1).AsByte(),
                2=>Sse2.Shuffle(a0.AsDouble(),b.AsDouble(),2).AsByte(),
                _=>Sse2.Shuffle(a0.AsDouble(),b.AsDouble(),3).AsByte(),
            },
        };
#pragma warning restore CA1857
        xmm[dst]=res;MarkXmmDirty();return 0;
    }

    static Vector128<byte> ShiftRightBytes(Vector128<byte> a,byte n)=>n switch{
        0=>a,1=>Sse2.ShiftRightLogical128BitLane(a,1),2=>Sse2.ShiftRightLogical128BitLane(a,2),3=>Sse2.ShiftRightLogical128BitLane(a,3),
        4=>Sse2.ShiftRightLogical128BitLane(a,4),5=>Sse2.ShiftRightLogical128BitLane(a,5),6=>Sse2.ShiftRightLogical128BitLane(a,6),7=>Sse2.ShiftRightLogical128BitLane(a,7),
        8=>Sse2.ShiftRightLogical128BitLane(a,8),9=>Sse2.ShiftRightLogical128BitLane(a,9),10=>Sse2.ShiftRightLogical128BitLane(a,10),11=>Sse2.ShiftRightLogical128BitLane(a,11),
        12=>Sse2.ShiftRightLogical128BitLane(a,12),13=>Sse2.ShiftRightLogical128BitLane(a,13),14=>Sse2.ShiftRightLogical128BitLane(a,14),_=>Sse2.ShiftRightLogical128BitLane(a,15)
    };
    static Vector128<byte> ShiftLeftBytes(Vector128<byte> a,byte n)=>n switch{
        0=>a,1=>Sse2.ShiftLeftLogical128BitLane(a,1),2=>Sse2.ShiftLeftLogical128BitLane(a,2),3=>Sse2.ShiftLeftLogical128BitLane(a,3),
        4=>Sse2.ShiftLeftLogical128BitLane(a,4),5=>Sse2.ShiftLeftLogical128BitLane(a,5),6=>Sse2.ShiftLeftLogical128BitLane(a,6),7=>Sse2.ShiftLeftLogical128BitLane(a,7),
        8=>Sse2.ShiftLeftLogical128BitLane(a,8),9=>Sse2.ShiftLeftLogical128BitLane(a,9),10=>Sse2.ShiftLeftLogical128BitLane(a,10),11=>Sse2.ShiftLeftLogical128BitLane(a,11),
        12=>Sse2.ShiftLeftLogical128BitLane(a,12),13=>Sse2.ShiftLeftLogical128BitLane(a,13),14=>Sse2.ShiftLeftLogical128BitLane(a,14),_=>Sse2.ShiftLeftLogical128BitLane(a,15)
    };

    [MethodImpl(MethodImplOptions.NoInlining)]
    int ExecCrc32(int w,int dst,int src,ulong ea,bool isMem){
        ulong val=isMem?M.TryReadN(ea,w):r[src];
        if(isMem&&M.Faulted)return 2;
        if(w==8)r[dst]=Sse42.X64.Crc32(r[dst],val);
        else r[dst]=w==1?Sse42.Crc32((uint)r[dst],(byte)val):w==2?Sse42.Crc32((uint)r[dst],(ushort)val):Sse42.Crc32((uint)r[dst],(uint)val);
        return 0;
    }

    // Fast exact scalar IEEE-754 operations (UCOMISD/COMISD/UCOMISS/COMISS/CVTSI2SD/CVTTSD2SI).
    // Returns: 0 = ok, 2 = page fault (M.Faulted=true), 3 = unmasked MXCSR/DAZ/AC/non-canonical (bail to One()).
    [MethodImpl(MethodImplOptions.NoInlining)]
    int ExecScalarFp(int kind,int w,int dst,int src,ulong ea,bool isMem){
        uint mx=mxcsr;
        if((mx&0x1fc0)!=0x1f80)return 3;
        if(isMem&&(((flags&0x40000)!=0)||(((long)ea>>47) is not (0 or -1))))return 3;
        if(kind==4&&w==8&&(mx&0x6000)!=0)return 3;
        EnsureXmm(false);
        void Sticky(int ex){
            if(ex!=0&&(mx&(uint)ex)!=(uint)ex){mxcsr=mx|(uint)ex;vecDirty=true;if(vecSynced)BinaryPrimitives.WriteUInt32LittleEndian(Packet.AsSpan(268),mxcsr);}
        }
        if(kind<=1){ // UCOMISD / COMISD
            ulong b=isMem?M.TryRead8(ea):xmm[src].AsUInt64().GetElement(0);
            if(isMem&&M.Faulted)return 2;
            ulong a=xmm[dst].AsUInt64().GetElement(0);
            const ulong sign=1UL<<63,inf=0x7ff0_0000_0000_0000UL,frac=0x000f_ffff_ffff_ffffUL,quiet=0x0008_0000_0000_0000UL;
            int ex=(((a&inf)==0&&(a&frac)!=0)||((b&inf)==0&&(b&frac)!=0))?2:0;
            bool na=(a&~sign)>inf,nb=(b&~sign)>inf,nan=na||nb;
            if(nan&&(kind==1||(na&&(a&quiet)==0)||(nb&&(b&quiet)==0)))ex|=1;
            Sticky(ex);
            double x=BitConverter.UInt64BitsToDouble(a),y=BitConverter.UInt64BitsToDouble(b);
            flags=(flags&~(CF|PF|AF|ZF|SF|OF))|(nan?CF|PF|ZF:x<y?CF:x==y?ZF:0);
            return 0;
        }
        if(kind<=3){ // UCOMISS / COMISS
            uint b=isMem?(uint)M.TryRead4(ea):xmm[src].AsUInt32().GetElement(0);
            if(isMem&&M.Faulted)return 2;
            uint a=xmm[dst].AsUInt32().GetElement(0);
            const uint sign=1U<<31,inf=0x7f80_0000U,frac=0x007f_ffffU,quiet=0x0040_0000U;
            int ex=(((a&inf)==0&&(a&frac)!=0)||((b&inf)==0&&(b&frac)!=0))?2:0;
            bool na=(a&~sign)>inf,nb=(b&~sign)>inf,nan=na||nb;
            if(nan&&(kind==3||(na&&(a&quiet)==0)||(nb&&(b&quiet)==0)))ex|=1;
            Sticky(ex);
            float x=BitConverter.UInt32BitsToSingle(a),y=BitConverter.UInt32BitsToSingle(b);
            flags=(flags&~(CF|PF|AF|ZF|SF|OF))|(nan?CF|PF|ZF:x<y?CF:x==y?ZF:0);
            return 0;
        }
        if(kind==4){ // CVTSI2SD (w=4 or 8)
            ulong raw=isMem?(w==8?M.TryRead8(ea):M.TryRead4(ea)):r[src];
            if(isMem&&M.Faulted)return 2;
            double d;
            if(w==4)d=(int)raw;
            else{
                long v=(long)raw;d=(double)v;
                if((v<-(1L<<53)||v>(1L<<53))&&(d>=9223372036854775808.0||(long)d!=v))Sticky(32);
            }
            ulong hi=xmm[dst].AsUInt64().GetElement(1);
            xmm[dst]=Vector128.Create(BitConverter.DoubleToUInt64Bits(d),hi).AsByte();MarkXmmDirty();
            return 0;
        }
        { // kind==5: CVTTSD2SI (w=4 or 8)
            ulong bits=isMem?M.TryRead8(ea):xmm[src].AsUInt64().GetElement(0);
            if(isMem&&M.Faulted)return 2;
            int den=((bits&0x7ff0_0000_0000_0000UL)==0&&(bits&0x000f_ffff_ffff_ffffUL)!=0)?2:0;
            double x=BitConverter.UInt64BitsToDouble(bits),y=Math.Truncate(x);
            double limit=w==8?9223372036854775808.0:2147483648.0;
            bool valid=double.IsFinite(y)&&y>=-limit&&y<limit;
            Sticky(den|(valid?(x==y?0:32):1));
            ulong v=valid?(w==8?(ulong)(long)y:(uint)(int)y):(w==8?0x8000_0000_0000_0000UL:0x8000_0000UL);
            r[dst]=w==8?v:(uint)v;
            return 0;
        }
    }

    // Fast native SIMD/Crypto dispatch inside One() BEFORE falling back to Win64 P/Invoke HostSimd.
    // Handles AES-NI / PCLMULQDQ / CRC32 (even on 1st hit!) plus hot SSE2 moves/bitwise.
    bool TryFastSimdOne(int pfx){
        if(!Sse2.IsSupported)return false;
        ulong at=cur;
        byte s2=Next();
        if(pfx==0){
            if(s2 is 0x10 or 0x11 or 0x28 or 0x29){
                byte spec=Next();var rm=Mod(spec);int rg=Ext(spec);
                int kind=s2 switch{0x10=>0,0x11=>1,0x28=>2,_=>3};
                bool store=(s2&1)!=0;
                int st=ExecSimdMov(kind,store?rm.Reg:rg,store?rg:rm.Reg,16,rm.Reg<0?segment+Addr(rm):0,rm.Reg<0);
                if(st==2){if(M.Misaligned){M.Misaligned=false;M.Faulted=false;throw new VectorAlignment(M.FaultVa,M.FaultAccess);}M.Faulted=false;throw new PageFault(M.FaultVa,M.FaultAccess);}
                return true;
            }
            if(s2 is >=0x54 and <=0x57){
                byte spec=Next();var rm=Mod(spec);int rg=Ext(spec);
                int st=ExecSimdOp(s2-0x54,rg,rm.Reg,0,rm.Reg<0?segment+Addr(rm):0,rm.Reg<0);
                if(st==2){if(M.Misaligned){M.Misaligned=false;M.Faulted=false;throw new VectorAlignment(M.FaultVa,M.FaultAccess);}M.Faulted=false;throw new PageFault(M.FaultVa,M.FaultAccess);}
                return true;
            }
            if(s2==0x38){
                byte s3=Next();
                if(s3 is >=0xc8 and <=0xcd){
                    byte spec=Next();var rm=Mod(spec);int rg=Ext(spec);
                    int st=ExecShaNi(60+(s3-0xc8),rg,rm.Reg,0,rm.Reg<0?segment+Addr(rm):0,rm.Reg<0);
                    if(st==2){if(M.Misaligned){M.Misaligned=false;M.Faulted=false;throw new VectorAlignment(M.FaultVa,M.FaultAccess);}M.Faulted=false;throw new PageFault(M.FaultVa,M.FaultAccess);}
                    return true;
                }
            }else if(s2==0x3a){
                byte s3=Next();
                if(s3==0xcc){
                    byte spec=Next();var rm=Mod(spec);byte imm=Next();int rg=Ext(spec);
                    int st=ExecShaNi(66,rg,rm.Reg,imm,rm.Reg<0?segment+Addr(rm):0,rm.Reg<0);
                    if(st==2){if(M.Misaligned){M.Misaligned=false;M.Faulted=false;throw new VectorAlignment(M.FaultVa,M.FaultAccess);}M.Faulted=false;throw new PageFault(M.FaultVa,M.FaultAccess);}
                    return true;
                }
            }
        }else if(pfx==1){ // 66 0F ...
            if(s2 is 0x6f or 0x7f or 0x10 or 0x11 or 0x28 or 0x29){
                byte spec=Next();var rm=Mod(spec);int rg=Ext(spec);
                bool store=s2 is 0x7f or 0x11 or 0x29;
                int kind=s2==0x10?0:s2==0x11?1:store?3:2;
                int st=ExecSimdMov(kind,store?rm.Reg:rg,store?rg:rm.Reg,16,rm.Reg<0?segment+Addr(rm):0,rm.Reg<0);
                if(st==2){if(M.Misaligned){M.Misaligned=false;M.Faulted=false;throw new VectorAlignment(M.FaultVa,M.FaultAccess);}M.Faulted=false;throw new PageFault(M.FaultVa,M.FaultAccess);}
                return true;
            }
            if(s2 is 0x54 or 0x55 or 0x56 or 0x57 or 0xdb or 0xdf or 0xeb or 0xef){
                byte spec=Next();var rm=Mod(spec);int rg=Ext(spec);
                int kind=s2 switch{0x54 or 0xdb=>0,0x55 or 0xdf=>1,0x56 or 0xeb=>2,_=>3};
                int st=ExecSimdOp(kind,rg,rm.Reg,0,rm.Reg<0?segment+Addr(rm):0,rm.Reg<0);
                if(st==2){if(M.Misaligned){M.Misaligned=false;M.Faulted=false;throw new VectorAlignment(M.FaultVa,M.FaultAccess);}M.Faulted=false;throw new PageFault(M.FaultVa,M.FaultAccess);}
                return true;
            }
            if(s2==0x38&&PairedMath){
                byte s3=Next();
                if(s3 is >=0xdb and <=0xdf && Aes.IsSupported){
                    byte spec=Next();var rm=Mod(spec);int rg=Ext(spec);
                    int st=ExecSimdOp(51+(s3-0xdb),rg,rm.Reg,0,rm.Reg<0?segment+Addr(rm):0,rm.Reg<0);
                    if(st==2){if(M.Misaligned){M.Misaligned=false;M.Faulted=false;throw new VectorAlignment(M.FaultVa,M.FaultAccess);}M.Faulted=false;throw new PageFault(M.FaultVa,M.FaultAccess);}
                    return true;
                }
            }else if(s2==0x3a&&PairedMath){
                byte s3=Next();
                if((s3==0xdf&&Aes.IsSupported)||(s3==0x44&&Pclmulqdq.IsSupported)){
                    byte spec=Next();var rm=Mod(spec);byte imm=Next();int rg=Ext(spec);
                    int st=ExecSimdOp(s3==0xdf?56:57,rg,rm.Reg,imm,rm.Reg<0?segment+Addr(rm):0,rm.Reg<0);
                    if(st==2){if(M.Misaligned){M.Misaligned=false;M.Faulted=false;throw new VectorAlignment(M.FaultVa,M.FaultAccess);}M.Faulted=false;throw new PageFault(M.FaultVa,M.FaultAccess);}
                    return true;
                }
            }
        }else if(pfx==3){ // F3 0F ...
            if(s2 is 0x6f or 0x7f){
                byte spec=Next();var rm=Mod(spec);int rg=Ext(spec);
                bool store=s2==0x7f;
                int st=ExecSimdMov(store?1:0,store?rm.Reg:rg,store?rg:rm.Reg,16,rm.Reg<0?segment+Addr(rm):0,rm.Reg<0);
                if(st==2){if(M.Misaligned){M.Misaligned=false;M.Faulted=false;throw new VectorAlignment(M.FaultVa,M.FaultAccess);}M.Faulted=false;throw new PageFault(M.FaultVa,M.FaultAccess);}
                return true;
            }
        }else if((pfx is 2 or 4)&&s2==0x38&&PairedMath&&Sse42.IsSupported){ // F2 [66] 0F 38 F0/F1 CRC32
            byte s3=Next();
            if(s3 is 0xf0 or 0xf1){
                byte spec=Next();var rm=Mod(spec);int rg=Ext(spec);
                int cw=s3==0xf0?1:(rex&8)!=0?8:pfx==4?2:4;
                if(rm.Reg<0){
                    ulong ea=segment+Addr(rm);
                    int st=ExecCrc32(cw,rg,-1,ea,true);
                    if(st==2){M.Faulted=false;throw new PageFault(M.FaultVa,M.FaultAccess);}
                }else{
                    ulong val=cw==1&&!hasRex&&rm.Reg is >=4 and <=7?(r[rm.Reg-4]>>8)&255:r[rm.Reg];
                    if(cw==8)r[rg]=Sse42.X64.Crc32(r[rg],val);
                    else r[rg]=cw==1?Sse42.Crc32((uint)r[rg],(byte)val):cw==2?Sse42.Crc32((uint)r[rg],(ushort)val):Sse42.Crc32((uint)r[rg],(uint)val);
                }
                return true;
            }
        }
        cur=at;return false;
    }
}
