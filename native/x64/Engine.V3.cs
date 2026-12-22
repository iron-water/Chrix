// SPDX-License-Identifier: GPL-2.0-or-later
// SHA-NI hardware/exact crypto acceleration + x86-64-v3 (XFP4/XSAVE, MOVBE, LZCNT, TZCNT,
// BMI1, BMI2, F16C, FMA3, AVX, AVX2) using .NET 11 Vector128/Vector256/Avx2/Fma/Bmi1/Bmi2.
// Zero unsafe pointers; all memory accesses go through checked zero-exception Mmu methods.
using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
using Chrix.G2;

namespace Chrix.X64;

internal sealed partial class Cpu
{
    internal const uint XsaveTrapAbi=0x58465034; // XFP4: XSAVE/YMM_Hi128 + x86-64-v3 capable kernel
    internal ulong Xcr0=7UL; // x87 (bit 0) | SSE (bit 1) | AVX (bit 2)
    bool ymmLoaded,ymmDirty;
    internal bool SimulateNoAvx2{get;set;} // test hook verifying graceful downgrade to x86-64-v2

    internal bool HostV3Capable=>!SimulateNoAvx2&&Avx.IsSupported&&Avx2.IsSupported&&Fma.IsSupported&&Bmi1.IsSupported&&Bmi2.IsSupported;
    internal bool V3Active=>trapAbi==XsaveTrapAbi&&HostV3Capable;

    // ymmHi is the pinned AotState view (Engine.Aot.cs AotYmmHiView); like xmm the flag pair
    // only records which copy is authoritative and whether a flush is owed.
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    void EnsureYmm(bool dirty){
        if(!ymmLoaded){
            nint nb=nativeBox;
            if(nb!=IntPtr.Zero&&trapAbi==XsaveTrapAbi){
                Xcr0=(ulong)Marshal.ReadInt64(nb,800);
                for(int i=0;i<16;i++)
                    ymmHi[i]=Vector128.Create((ulong)Marshal.ReadInt64(nb,808+i*16),(ulong)Marshal.ReadInt64(nb,816+i*16)).AsByte();
            }
            ymmLoaded=true;
        }
        if(dirty)ymmDirty=true;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    void FlushYmmToNative(nint nb){
        if(trapAbi!=XsaveTrapAbi)return;
        Marshal.WriteInt64(nb,800,(long)Xcr0);
        for(int i=0;i<16;i++){
            var v=ymmHi[i].AsUInt64();
            Marshal.WriteInt64(nb,808+i*16,(long)v.GetElement(0));
            Marshal.WriteInt64(nb,816+i*16,(long)v.GetElement(1));
        }
        ymmDirty=false;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    Vector256<byte> GetYmm(int idx){EnsureXmm(false);EnsureYmm(false);return Vector256.Create(xmm[idx],ymmHi[idx]);}

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    void SetYmm(int idx,Vector256<byte> v){EnsureXmm(true);EnsureYmm(true);xmm[idx]=v.GetLower();ymmHi[idx]=v.GetUpper();}

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    void SetXmmVex(int idx,Vector128<byte> v){EnsureXmm(true);EnsureYmm(true);xmm[idx]=v;ymmHi[idx]=Vector128<byte>.Zero;}

    internal Vector128<byte> ReadYmmHi(int idx)=>ymmHi[idx];
    internal void WriteYmmHi(int idx,Vector128<byte> v){ymmHi[idx]=v;ymmDirty=true;}

    // Zero-exception VEX fast executor for Block/BlockIL (matches ExecVex/TryExecBmi/ExecVex0F 1:1).
    // Returns: 0 = ok, 1 = SMC on store, 2 = page/alignment fault (M.Faulted / M.Misaligned set).
    [MethodImpl(MethodImplOptions.NoInlining)]
    internal int ExecVexFast(int kind,int w,int dst,int src,uint meta,ulong ea,bool isMem){
        int vvvv=(int)(meta&15U);
        bool is256=(meta&16U)!=0;
        byte imm=(byte)(meta>>8);
        if(kind is 36 or 37){ // VZEROUPPER / VZEROALL
            if(kind==37)EnsureXmm(true);
            EnsureYmm(true);
            for(int i=0;i<16;i++){ymmHi[i]=Vector128<byte>.Zero;if(kind==37)xmm[i]=Vector128<byte>.Zero;}
            return 0;
        }
        if(kind is >=16 and <=23){ // BMI1 / BMI2
            bool w64=w==8;
            ulong sv=isMem?(w64?M.TryRead8(ea):M.TryRead4(ea)):(w64?r[src]:(uint)r[src]);
            if(isMem&&M.Faulted)return 2;
            switch(kind){
                case 16:{ // ANDN
                    ulong a=w64?r[vvvv]:(uint)r[vvvv];
                    ulong res=w64?Bmi1.X64.AndNot(a,sv):Bmi1.AndNot((uint)a,(uint)sv);
                    r[dst]=w64?res:(uint)res;
                    flags=(flags&~(CF|OF|ZF|SF|AF|PF))|(res==0?ZF:0)|((res&(w64?1UL<<63:1UL<<31))!=0?SF:0);
                    return 0;
                }
                case 17:case 18:case 19:{ // BLSR / BLSMSK / BLSI
                    ulong res=kind switch{
                        17=>w64?Bmi1.X64.ResetLowestSetBit(sv):Bmi1.ResetLowestSetBit((uint)sv),
                        18=>w64?Bmi1.X64.GetMaskUpToLowestSetBit(sv):Bmi1.GetMaskUpToLowestSetBit((uint)sv),
                        _=>w64?Bmi1.X64.ExtractLowestSetBit(sv):Bmi1.ExtractLowestSetBit((uint)sv),
                    };
                    r[dst]=w64?res:(uint)res;
                    uint cf=kind==19?(sv!=0?CF:0):(sv==0?CF:0);
                    flags=(flags&~(CF|OF|ZF|SF|AF|PF))|cf|(res==0?ZF:0)|((res&(w64?1UL<<63:1UL<<31))!=0?SF:0);
                    return 0;
                }
                case 20:case 21:case 22:{ // SHLX / SARX / SHRX
                    int cnt=(int)(r[vvvv]&(w64?63UL:31UL));
                    ulong res=kind switch{
                        20=>w64?(sv<<cnt):(uint)((uint)sv<<cnt),
                        21=>w64?(ulong)((long)sv>>cnt):(uint)((int)(uint)sv>>cnt),
                        _=>w64?(sv>>cnt):(uint)((uint)sv>>cnt),
                    };
                    r[dst]=w64?res:(uint)res;return 0;
                }
                default:{ // 23: RORX
                    ulong res=w64?BitOperations.RotateRight(sv,imm&63):BitOperations.RotateRight((uint)sv,imm&31);
                    r[dst]=w64?res:(uint)res;return 0;
                }
            }
        }
        EnsureXmm(false);EnsureYmm(false);
        if(kind<=3){ // VMOVUPS/D/APS/D/DQU/DQA (0=ld_u,1=st_u,2=ld_a,3=st_a)
            bool store=(kind&1)!=0,aligned=(kind&2)!=0;
            if(is256){
                if(store){
                    var v=GetYmm(src);
                    if(isMem){if(aligned&&(ea&31)!=0)return M.SetMisaligned(ea,Access.Write);return M.TryWrite32(ea,v);}
                    SetYmm(dst,v);return 0;
                }
                Vector256<byte> lv;
                if(isMem){if(aligned&&(ea&31)!=0)return M.SetMisaligned(ea,Access.Read);lv=M.TryRead32(ea);if(M.Faulted)return 2;}
                else lv=GetYmm(src);
                SetYmm(dst,lv);return 0;
            }
            if(store){
                var v=xmm[src];
                if(isMem){if(aligned&&(ea&15)!=0)return M.SetMisaligned(ea,Access.Write);return M.TryWrite16(ea,v);}
                SetXmmVex(dst,v);return 0;
            }
            Vector128<byte> l128;
            if(isMem){if(aligned&&(ea&15)!=0)return M.SetMisaligned(ea,Access.Read);l128=M.TryRead16(ea);if(M.Faulted)return 2;}
            else l128=xmm[src];
            SetXmmVex(dst,l128);return 0;
        }
        if(kind<=7){ // VMOVSS/SD (4=ss_ld,5=ss_st,6=sd_ld,7=sd_st)
            bool isD=kind>=6,store=(kind&1)!=0;
            if(!store){
                if(isMem){
                    if(isD){ulong v=M.TryRead8(ea);if(M.Faulted)return 2;SetXmmVex(dst,Vector128.Create(v,0UL).AsByte());}
                    else{uint v=(uint)M.TryRead4(ea);if(M.Faulted)return 2;SetXmmVex(dst,Vector128.Create(v,0U,0U,0U).AsByte());}
                }else{
                    if(isD)SetXmmVex(dst,Vector128.Create(xmm[src].AsUInt64().GetElement(0),xmm[vvvv].AsUInt64().GetElement(1)).AsByte());
                    else SetXmmVex(dst,xmm[vvvv].AsUInt32().WithElement(0,xmm[src].AsUInt32().GetElement(0)).AsByte());
                }
                return 0;
            }
            if(isMem){
                return isD?M.TryWrite8(ea,xmm[src].AsUInt64().GetElement(0)):M.TryWrite4(ea,xmm[src].AsUInt32().GetElement(0));
            }
            if(isD)SetXmmVex(dst,Vector128.Create(xmm[src].AsUInt64().GetElement(0),xmm[vvvv].AsUInt64().GetElement(1)).AsByte());
            else SetXmmVex(dst,xmm[vvvv].AsUInt32().WithElement(0,xmm[src].AsUInt32().GetElement(0)).AsByte());
            return 0;
        }
        if(kind<=11){ // VMOVQ/D (8=q_ld,9=q_st,10=gpr2xmm,11=xmm2gpr)
            if(kind==8){
                ulong v=isMem?M.TryRead8(ea):xmm[src].AsUInt64().GetElement(0);
                if(isMem&&M.Faulted)return 2;
                SetXmmVex(dst,Vector128.Create(v,0UL).AsByte());return 0;
            }
            if(kind==9){
                ulong v=xmm[src].AsUInt64().GetElement(0);
                if(isMem)return M.TryWrite8(ea,v);
                SetXmmVex(dst,Vector128.Create(v,0UL).AsByte());return 0;
            }
            if(kind==10){
                ulong v=isMem?(w==8?M.TryRead8(ea):M.TryRead4(ea)):(w==8?r[src]:(uint)r[src]);
                if(isMem&&M.Faulted)return 2;
                SetXmmVex(dst,Vector128.Create(v,0UL).AsByte());return 0;
            }
            ulong q=xmm[src].AsUInt64().GetElement(0);
            if(isMem)return w==8?M.TryWrite8(ea,q):M.TryWrite4(ea,(uint)q);
            r[dst]=w==8?q:(uint)q;return 0;
        }
        if(kind<=15){ // VAND/VANDN/VOR/VXOR (12..15)
            if(is256){
                var a=GetYmm(vvvv);
                var b=isMem?M.TryRead32(ea):GetYmm(src);
                if(isMem&&M.Faulted)return 2;
                var res=kind switch{12=>Vector256.BitwiseAnd(a,b),13=>Avx2.AndNot(a,b),14=>Vector256.BitwiseOr(a,b),_=>Vector256.Xor(a,b)};
                SetYmm(dst,res);return 0;
            }
            {
                var a=xmm[vvvv];
                var b=isMem?M.TryRead16(ea):xmm[src];
                if(isMem&&M.Faulted)return 2;
                var res=kind switch{12=>Vector128.BitwiseAnd(a,b),13=>Sse2.AndNot(a,b),14=>Vector128.BitwiseOr(a,b),_=>Vector128.Xor(a,b)};
                SetXmmVex(dst,res);return 0;
            }
        }
        if(kind==24){ // VCVTSI2SD (w=4 or 8)
            ulong raw=isMem?(w==8?M.TryRead8(ea):M.TryRead4(ea)):(w==8?r[src]:(uint)r[src]);
            if(isMem&&M.Faulted)return 2;
            double dv=w==8?(double)(long)raw:(double)(int)raw;
            SetXmmVex(dst,Vector128.Create(dv,xmm[vvvv].AsDouble().GetElement(1)).AsByte());return 0;
        }
        if(kind==25){ // VCVTTSD2SI (w=4 or 8)
            ulong raw=isMem?M.TryRead8(ea):xmm[src].AsUInt64().GetElement(0);
            if(isMem&&M.Faulted)return 2;
            double d=BitConverter.UInt64BitsToDouble(raw),y=Math.Truncate(d);
            double lim=w==8?9223372036854775808.0:2147483648.0;
            ulong v=double.IsFinite(y)&&y>=-lim&&y<lim?(w==8?(ulong)(long)y:(uint)(int)y):(w==8?0x8000_0000_0000_0000UL:0x8000_0000UL);
            r[dst]=w==8?v:(uint)v;return 0;
        }
        if(kind<=30){ // VADD/VSUB/VMUL/VDIV/VSQRT SD (26..30)
            var a=xmm[vvvv].AsDouble();
            Vector128<double> b;
            if(isMem){ulong raw=M.TryRead8(ea);if(M.Faulted)return 2;b=Vector128.CreateScalar(BitConverter.UInt64BitsToDouble(raw));}
            else b=xmm[src].AsDouble();
            var res=kind switch{26=>Sse2.AddScalar(a,b),27=>Sse2.SubtractScalar(a,b),28=>Sse2.MultiplyScalar(a,b),29=>Sse2.DivideScalar(a,b),_=>Sse2.SqrtScalar(a,b)};
            SetXmmVex(dst,res.AsByte());return 0;
        }
        { // VADD/VSUB/VMUL/VDIV/VSQRT SS (31..35)
            var a=xmm[vvvv].AsSingle();
            Vector128<float> b;
            if(isMem){uint raw=(uint)M.TryRead4(ea);if(M.Faulted)return 2;b=Vector128.CreateScalar(BitConverter.UInt32BitsToSingle(raw));}
            else b=xmm[src].AsSingle();
            var res=kind switch{31=>Sse.AddScalar(a,b),32=>Sse.SubtractScalar(a,b),33=>Sse.MultiplyScalar(a,b),34=>Sse.DivideScalar(a,b),_=>Sse.SqrtScalar(a,b)};
            SetXmmVex(dst,res.AsByte());return 0;
        }
    }

    // XSAVE (0F AE /4), XRSTOR (0F AE /5), XSAVEOPT (0F AE /6) for XCR0={x87,SSE,AVX}.
    [MethodImpl(MethodImplOptions.NoInlining)]
    void ExecXsave(int group,ulong a){
        EnsureYmm(false);
        ulong mask=(((ulong)(uint)r[2]<<32)|(uint)r[0])&Xcr0;
        bool save=group!=5;
        Access access=save?Access.Write:Access.Read;
        if((a&63)!=0)throw new VectorAlignment(a,access);
        if(save){
            EnsureVec(false);
            uint totalLen=(mask&4)!=0?832U:576U;
            // Probe write permissions across the full span + read XSTATE_BV before modifying memory.
            for(uint off=0;off<totalLen;off+=4096)M.Translate(a+off,Access.Write);
            M.Translate(a+totalLen-1,Access.Write);
            ulong oldBv=M.Read(a+512,8);
            if((mask&1)!=0){
                Span<byte> env=stackalloc byte[24];
                Packet.AsSpan(FxEnv,24).CopyTo(env);
                if((rex&8)==0){env.Slice(12,4).Clear();env.Slice(20,4).Clear();}
                for(int i=0;i<24;i+=8)M.Write(a+(uint)i,8,BinaryPrimitives.ReadUInt64LittleEndian(env[i..]));
                for(int i=0;i<128;i+=8)M.Write(a+32U+(uint)i,8,BinaryPrimitives.ReadUInt64LittleEndian(Packet.AsSpan(FxStack+i)));
            }
            if((mask&2)!=0){
                M.Write(a+24,4,GetMxcsr());
                M.Write(a+28,4,MxcsrMask);
                for(int i=0;i<256;i+=8)M.Write(a+160U+(uint)i,8,BinaryPrimitives.ReadUInt64LittleEndian(Packet.AsSpan(288+i)));
            }
            M.Write(a+512,8,(oldBv&~mask)|mask);
            if((mask&4)!=0){
                for(int i=0;i<16;i++){
                    var v=ymmHi[i].AsUInt64();
                    M.Write(a+576U+(uint)(i*16),8,v.GetElement(0));
                    M.Write(a+584U+(uint)(i*16),8,v.GetElement(1));
                }
            }
            return;
        }
        // XRSTOR: validate header & stage all reads before committing any architectural state.
        ulong xstateBv=M.Read(a+512,8);
        ulong xcompBv=M.Read(a+520,8);
        if((xcompBv&(1UL<<63))!=0||(xstateBv&~Xcr0)!=0)throw new VectorAlignment(a,Access.Read);
        ulong toLoad=mask&xstateBv,toInit=mask&~xstateBv;
        Span<byte> x87Env=stackalloc byte[24];
        Span<byte> x87Stk=stackalloc byte[128];
        Span<byte> sseBuf=stackalloc byte[256];
        Span<ulong> ymmBuf=stackalloc ulong[32];
        uint mx=0;
        if((toLoad&1)!=0){
            for(int i=0;i<24;i+=8)BinaryPrimitives.WriteUInt64LittleEndian(x87Env[i..],M.Read(a+(uint)i,8));
            for(int i=0;i<128;i+=8)BinaryPrimitives.WriteUInt64LittleEndian(x87Stk[i..],M.Read(a+32U+(uint)i,8));
        }
        if((toLoad&2)!=0){
            mx=(uint)M.Read(a+24,4);
            if((mx&~MxcsrMask)!=0)throw new VectorAlignment(a,Access.Read);
            for(int i=0;i<256;i+=8)BinaryPrimitives.WriteUInt64LittleEndian(sseBuf[i..],M.Read(a+160U+(uint)i,8));
        }
        if((toLoad&4)!=0){
            for(int i=0;i<32;i++)ymmBuf[i]=M.Read(a+576U+(uint)(i*8),8);
        }
        // Commit state cleanly (no faults possible below).
        EnsureVec((mask&3)!=0);
        if((mask&4)!=0)EnsureYmm(true);
        if((toLoad&1)!=0){
            if((rex&8)==0){x87Env.Slice(12,4).Clear();x87Env.Slice(20,4).Clear();}
            x87Env[5]=0;
            for(int i=0;i<8;i++)x87Stk.Slice(i*16+10,6).Clear();
            x87Env.CopyTo(Packet.AsSpan(FxEnv));
            x87Stk.CopyTo(Packet.AsSpan(FxStack));
        }else if((toInit&1)!=0){
            Packet.AsSpan(FxEnv,24).Clear();
            Packet[FxEnv]=0x7f;Packet[FxEnv+1]=0x03; // FCW = 0x037f
            Packet.AsSpan(FxStack,128).Clear();
        }
        if((toLoad&2)!=0){
            sseBuf.CopyTo(Packet.AsSpan(288));
            PutMxcsr(mx);
        }else if((toInit&2)!=0){
            Packet.AsSpan(288,256).Clear();
            PutMxcsr(0x1f80);
        }
        if((toLoad&4)!=0){
            for(int i=0;i<16;i++)ymmHi[i]=Vector128.Create(ymmBuf[i*2],ymmBuf[i*2+1]).AsByte();
        }else if((toInit&4)!=0){
            for(int i=0;i<16;i++)ymmHi[i]=Vector128<byte>.Zero;
        }
    }

    // SHA-NI exact architectural implementation (Intel SDM Vol. 2: SHA1RNDS4/SHA1NEXTE/SHA1MSG1/SHA1MSG2/SHA256RNDS2/SHA256MSG1/SHA256MSG2).
    // Kind: 60=SHA1NEXTE, 61=SHA1MSG1, 62=SHA1MSG2, 63=SHA256RNDS2, 64=SHA256MSG1, 65=SHA256MSG2, 66=SHA1RNDS4(imm8)
    [MethodImpl(MethodImplOptions.NoInlining)]
    internal int ExecShaNi(int kind,int dst,int src,byte imm,ulong ea,bool isMem){
        EnsureXmm(false);
        Vector128<byte> b;
        if(isMem){
            if((ea&15)!=0)return M.SetMisaligned(ea,Access.Read);
            b=M.TryRead16(ea);if(M.Faulted)return 2;
        }else b=xmm[src];
        var d=xmm[dst].AsUInt32();
        var s=b.AsUInt32();
        Vector128<uint> res;
        switch(kind){
            case 60:{ // SHA1NEXTE: dst[3] = src[3] + ROL32(dst[3], 30), dst[2..0] = src[2..0]
                uint e=BitOperations.RotateLeft(d.GetElement(3),30);
                res=Vector128.Create(s.GetElement(0),s.GetElement(1),s.GetElement(2),unchecked(s.GetElement(3)+e));
                break;
            }
            case 61:{ // SHA1MSG1
                uint w0=d.GetElement(3),w1=d.GetElement(2),w2=d.GetElement(1),w3=d.GetElement(0);
                uint w4=s.GetElement(3),w5=s.GetElement(2);
                res=Vector128.Create(w3^w5,w2^w4,w1^w3,w0^w2);
                break;
            }
            case 62:{ // SHA1MSG2
                uint w13=s.GetElement(2),w14=s.GetElement(1),w15=s.GetElement(0);
                uint w16=BitOperations.RotateLeft(d.GetElement(3)^w13,1);
                uint w17=BitOperations.RotateLeft(d.GetElement(2)^w14,1);
                uint w18=BitOperations.RotateLeft(d.GetElement(1)^w15,1);
                uint w19=BitOperations.RotateLeft(d.GetElement(0)^w16,1);
                res=Vector128.Create(w19,w18,w17,w16);
                break;
            }
            case 63:{ // SHA256RNDS2 (implicit XMM0[63:0] = WK0, WK1)
                var x0=xmm[0].AsUInt32();
                uint wk0=x0.GetElement(0),wk1=x0.GetElement(1);
                uint a0=s.GetElement(3),b0=s.GetElement(2),e0=s.GetElement(1),f0=s.GetElement(0);
                uint c0=d.GetElement(3),dd0=d.GetElement(2),g0=d.GetElement(1),h0=d.GetElement(0);
                static uint Ch(uint x,uint y,uint z)=>(x&y)^(~x&z);
                static uint Maj(uint x,uint y,uint z)=>(x&y)^(x&z)^(y&z);
                static uint Sig0(uint x)=>BitOperations.RotateRight(x,2)^BitOperations.RotateRight(x,13)^BitOperations.RotateRight(x,22);
                static uint Sig1(uint x)=>BitOperations.RotateRight(x,6)^BitOperations.RotateRight(x,11)^BitOperations.RotateRight(x,25);
                uint t1=unchecked(Ch(e0,f0,g0)+Sig1(e0)+wk0+h0);
                uint a1=unchecked(t1+Maj(a0,b0,c0)+Sig0(a0));
                uint b1=a0,c1=b0,d1=c0,e1=unchecked(t1+dd0),f1=e0,g1=f0,h1=g0;
                uint t2=unchecked(Ch(e1,f1,g1)+Sig1(e1)+wk1+h1);
                uint a2=unchecked(t2+Maj(a1,b1,c1)+Sig0(a1));
                uint b2=a1,e2=unchecked(t2+d1),f2=e1;
                res=Vector128.Create(f2,e2,b2,a2);
                break;
            }
            case 64:{ // SHA256MSG1
                static uint Sm0(uint x)=>BitOperations.RotateRight(x,7)^BitOperations.RotateRight(x,18)^(x>>3);
                uint w0=d.GetElement(0),w1=d.GetElement(1),w2=d.GetElement(2),w3=d.GetElement(3),w4=s.GetElement(0);
                res=Vector128.Create(unchecked(w0+Sm0(w1)),unchecked(w1+Sm0(w2)),unchecked(w2+Sm0(w3)),unchecked(w3+Sm0(w4)));
                break;
            }
            case 65:{ // SHA256MSG2
                static uint Sm1(uint x)=>BitOperations.RotateRight(x,17)^BitOperations.RotateRight(x,19)^(x>>10);
                uint w14=s.GetElement(2),w15=s.GetElement(3);
                uint w16=unchecked(d.GetElement(0)+Sm1(w14));
                uint w17=unchecked(d.GetElement(1)+Sm1(w15));
                uint w18=unchecked(d.GetElement(2)+Sm1(w16));
                uint w19=unchecked(d.GetElement(3)+Sm1(w17));
                res=Vector128.Create(w16,w17,w18,w19);
                break;
            }
            default:{ // 66: SHA1RNDS4(imm8)
                int fn=imm&3;
                uint k=fn switch{0=>0x5A827999U,1=>0x6ED9EBA1U,2=>0x8F1BBCDCU,_=>0xCA62C1D6U};
                uint F(uint x,uint y,uint z)=>fn switch{0=>(x&y)^(~x&z),2=>(x&y)^(x&z)^(y&z),_=>x^y^z};
                uint a=d.GetElement(3),bb=d.GetElement(2),c=d.GetElement(1),dd=d.GetElement(0);
                uint e=0;
                for(int round=0;round<4;round++){
                    uint w=s.GetElement(3-round);
                    uint na=unchecked(F(bb,c,dd)+BitOperations.RotateLeft(a,5)+w+k+e);
                    e=dd;dd=c;c=BitOperations.RotateLeft(bb,30);bb=a;a=na;
                }
                res=Vector128.Create(dd,c,bb,a);
                break;
            }
        }
        xmm[dst]=res.AsByte();MarkXmmDirty();return 0;
    }

    // MOVBE load (0F 38 F0) / store (0F 38 F1), 16/32/64-bit
    void ExecMovbe(bool store){
        byte spec=Next();var rm=Mod(spec);if(rm.Reg>=0)throw new Unsupported();
        int rg=Ext(spec);ulong ea=segment+Addr(rm);
        if(!store){
            ulong v=M.Read(ea,width);
            ulong swapped=width==8?BinaryPrimitives.ReverseEndianness(v):width==4?BinaryPrimitives.ReverseEndianness((uint)v):BinaryPrimitives.ReverseEndianness((ushort)v);
            Set(new(rg,0),swapped);
        }else{
            ulong v=Get(new(rg,0));
            ulong swapped=width==8?BinaryPrimitives.ReverseEndianness(v):width==4?BinaryPrimitives.ReverseEndianness((uint)v):BinaryPrimitives.ReverseEndianness((ushort)v);
            M.Write(ea,width,swapped);
        }
    }

    // LZCNT (F3 0F BD) & TZCNT (F3 0F BC) when BMI1/LZCNT active
    void ExecCountZeros(bool leading){
        byte spec=Next();ulong val=Get(Mod(spec));
        int bits=width*8;
        ulong cnt;
        if(val==0)cnt=(ulong)bits;
        else if(leading)cnt=(ulong)(BitOperations.LeadingZeroCount(val)-(64-bits));
        else cnt=(ulong)BitOperations.TrailingZeroCount(val);
        Set(new(Ext(spec),0),cnt);
        flags=(flags&~(CF|ZF|SF|OF|PF|AF))|(val==0?CF:0)|(cnt==0?ZF:0);
    }

    static void ThrowIfMmuFault(Mmu m){
        if(m.Misaligned){m.Misaligned=false;m.Faulted=false;throw new VectorAlignment(m.FaultVa,m.FaultAccess);}
        if(m.Faulted){m.Faulted=false;throw new PageFault(m.FaultVa,m.FaultAccess);}
    }

    Vector128<byte> VexRead128(Operand rm,bool aligned=false){
        if(rm.Reg>=0)return xmm[rm.Reg];
        ulong ea=segment+Addr(rm);
        if(aligned&&(ea&15)!=0)throw new VectorAlignment(ea,Access.Read);
        var v=M.TryRead16(ea);ThrowIfMmuFault(M);return v;
    }
    Vector256<byte> VexRead256(Operand rm,bool aligned=false){
        if(rm.Reg>=0)return GetYmm(rm.Reg);
        ulong ea=segment+Addr(rm);
        if(aligned&&(ea&31)!=0)throw new VectorAlignment(ea,Access.Read);
        var v=M.TryRead32(ea);ThrowIfMmuFault(M);return v;
    }
    void VexWrite128(Operand rm,Vector128<byte> v,bool aligned=false){
        if(rm.Reg>=0){SetXmmVex(rm.Reg,v);return;}
        ulong ea=segment+Addr(rm);
        if(aligned&&(ea&15)!=0)throw new VectorAlignment(ea,Access.Write);
        M.TryWrite16(ea,v);ThrowIfMmuFault(M);
    }
    void VexWrite256(Operand rm,Vector256<byte> v,bool aligned=false){
        if(rm.Reg>=0){SetYmm(rm.Reg,v);return;}
        ulong ea=segment+Addr(rm);
        if(aligned&&(ea&31)!=0)throw new VectorAlignment(ea,Access.Write);
        M.TryWrite32(ea,v);ThrowIfMmuFault(M);
    }

    // 2-byte (0xC5) and 3-byte (0xC4) VEX prefix decoder and executor for BMI1/BMI2/F16C/FMA3/AVX/AVX2.
    void ExecVex(byte lead){
        if(!V3Active)throw new Unsupported();
        int R,X,B,map,W,vvvv,L,pp;
        if(lead==0xc5){
            byte b1=Next();
            R=((b1>>7)^1)&1;X=0;B=0;map=1;W=0;
            vvvv=(~b1>>3)&15;L=(b1>>2)&1;pp=b1&3;
        }else{
            byte b1=Next(),b2=Next();
            R=((b1>>7)^1)&1;X=((b1>>6)^1)&1;B=((b1>>5)^1)&1;map=b1&31;
            W=(b2>>7)&1;vvvv=(~b2>>3)&15;L=(b2>>2)&1;pp=b2&3;
        }
        if(map is <1 or >3)throw new Unsupported();
        // Set rex bits so Mod()/Ext() naturally decode R/X/B/W!
        rex=(byte)((W<<3)|(R<<2)|(X<<1)|B);hasRex=true;
        width=W!=0?8:4;
        byte op=Next();

        // VZEROUPPER (VEX.128.0F.77) / VZEROALL (VEX.256.0F.77)
        if(map==1&&pp==0&&op==0x77){
            EnsureXmm(true);EnsureYmm(true);
            for(int i=0;i<16;i++){ymmHi[i]=Vector128<byte>.Zero;if(L!=0)xmm[i]=Vector128<byte>.Zero;}
            return;
        }

        // BMI1 & BMI2 (GPR instructions with L==0)
        if(L==0&&TryExecBmi(map,pp,W,vvvv,op))return;

        EnsureXmm(false);EnsureYmm(false);
        // F16C
        if(map==2&&pp==1&&W==0&&op==0x13){ExecVcvtPh2Ps(L!=0);return;}
        if(map==3&&pp==1&&W==0&&op==0x1d){ExecVcvtPs2Ph(L!=0);return;}
        // VGATHER* (map 2, pp=1, op 0x90..0x93)
        if(map==2&&pp==1&&op is >=0x90 and <=0x93){ExecVgather(op,W!=0,L!=0,vvvv);return;}
        // FMA3 (map 2, pp=1, op 0x96..0xbf)
        if(map==2&&pp==1&&op is >=0x96 and <=0xbf){ExecFma3(op,W!=0,L!=0,vvvv);return;}
        // AVX / AVX2
        if(map==1){ExecVex0F(pp,W!=0,L!=0,vvvv,op);return;}
        if(map==2){ExecVex0F38(pp,W!=0,L!=0,vvvv,op);return;}
        if(map==3){ExecVex0F3A(pp,W!=0,L!=0,vvvv,op);return;}
        throw new Unsupported();
    }

    bool TryExecBmi(int map,int pp,int W,int vvvv,byte op){
        bool w64=W!=0;
        if(map==2&&pp==0&&op==0xf2){ // ANDN r, vvvv, r/m
            byte spec=Next();var rm=Mod(spec);int dst=Ext(spec);
            ulong a=Get(new(vvvv,0)),b=Get(rm);
            ulong res=w64?Bmi1.X64.AndNot(a,b):Bmi1.AndNot((uint)a,(uint)b);
            Set(new(dst,0),res);
            flags=(flags&~(CF|OF|ZF|SF|AF|PF))|(res==0?ZF:0)|((res&(w64?1UL<<63:1UL<<31))!=0?SF:0);
            return true;
        }
        if(map==2&&pp==0&&op==0xf3){ // BLSR (/1), BLSMSK (/2), BLSI (/3)
            byte spec=Next();int sub=(spec>>3)&7;if(sub is <1 or >3)return false;
            var rm=Mod(spec);ulong a=Get(rm);
            ulong res=sub switch{
                1=>w64?Bmi1.X64.ResetLowestSetBit(a):Bmi1.ResetLowestSetBit((uint)a),
                2=>w64?Bmi1.X64.GetMaskUpToLowestSetBit(a):Bmi1.GetMaskUpToLowestSetBit((uint)a),
                _=>w64?Bmi1.X64.ExtractLowestSetBit(a):Bmi1.ExtractLowestSetBit((uint)a),
            };
            Set(new(vvvv,0),res);
            uint cf=sub==3?(a!=0?CF:0):(a==0?CF:0);
            flags=(flags&~(CF|OF|ZF|SF|AF|PF))|cf|(res==0?ZF:0)|((res&(w64?1UL<<63:1UL<<31))!=0?SF:0);
            return true;
        }
        if(map==2&&pp==0&&op==0xf7){ // BEXTR r, r/m, vvvv
            byte spec=Next();var rm=Mod(spec);int dst=Ext(spec);
            ulong src=Get(rm),ctrl=Get(new(vvvv,0));
            ulong res=w64?Bmi1.X64.BitFieldExtract(src,(ushort)ctrl):Bmi1.BitFieldExtract((uint)src,(ushort)ctrl);
            Set(new(dst,0),res);
            flags=(flags&~(CF|OF|ZF|SF|AF|PF))|(res==0?ZF:0);
            return true;
        }
        if(map==2&&pp==0&&op==0xf5){ // BZHI r, r/m, vvvv
            byte spec=Next();var rm=Mod(spec);int dst=Ext(spec);
            ulong src=Get(rm),idx=Get(new(vvvv,0))&0xff;
            ulong res=w64?Bmi2.X64.ZeroHighBits(src,idx):Bmi2.ZeroHighBits((uint)src,(uint)idx);
            Set(new(dst,0),res);
            uint cf=(int)idx>=(w64?64:32)?CF:0;
            flags=(flags&~(CF|OF|ZF|SF|AF|PF))|cf|(res==0?ZF:0)|((res&(w64?1UL<<63:1UL<<31))!=0?SF:0);
            return true;
        }
        if(map==2&&pp==3&&op==0xf6){ // MULX r1(reg), r2(vvvv), r/m (implicit RDX/EDX)
            byte spec=Next();var rm=Mod(spec);int hiReg=Ext(spec);
            ulong a=w64?r[2]:(uint)r[2],b=Get(rm);
            ulong lo,hi;
            if(w64){UInt128 p=(UInt128)a*b;lo=(ulong)p;hi=(ulong)(p>>64);}
            else{ulong p=(uint)a*(ulong)(uint)b;lo=(uint)p;hi=(uint)(p>>32);}
            Set(new(vvvv,0),lo);Set(new(hiReg,0),hi); // hiReg overwrites vvvv if same
            return true;
        }
        if(map==2&&op==0xf5&&pp is 2 or 3){ // PEXT (F3), PDEP (F2)
            byte spec=Next();var rm=Mod(spec);int dst=Ext(spec);
            ulong src=Get(new(vvvv,0)),mask=Get(rm);
            ulong res=pp==3?(w64?Bmi2.X64.ParallelBitDeposit(src,mask):Bmi2.ParallelBitDeposit((uint)src,(uint)mask))
                           :(w64?Bmi2.X64.ParallelBitExtract(src,mask):Bmi2.ParallelBitExtract((uint)src,(uint)mask));
            Set(new(dst,0),res);return true;
        }
        if(map==2&&op==0xf7&&pp is 1 or 2 or 3){ // SHLX (66), SARX (F3), SHRX (F2)
            byte spec=Next();var rm=Mod(spec);int dst=Ext(spec);
            ulong src=Get(rm);int cnt=(int)(Get(new(vvvv,0))&(w64?63UL:31UL));
            ulong res=pp switch{
                1=>w64?(src<<cnt):(uint)((uint)src<<cnt),
                2=>w64?(ulong)((long)src>>cnt):(uint)((int)(uint)src>>cnt),
                _=>w64?(src>>cnt):(uint)((uint)src>>cnt),
            };
            Set(new(dst,0),res);return true;
        }
        if(map==3&&pp==3&&op==0xf0){ // RORX r, r/m, imm8
            byte spec=Next();var rm=Mod(spec);byte imm=Next();int dst=Ext(spec);
            ulong src=Get(rm);
            ulong res=w64?BitOperations.RotateRight(src,imm&63):BitOperations.RotateRight((uint)src,imm&31);
            Set(new(dst,0),res);return true;
        }
        return false;
    }

    void ExecVcvtPh2Ps(bool is256){
        byte spec=Next();var rm=Mod(spec);int dst=Ext(spec);
        Span<ushort> h=stackalloc ushort[8];
        if(rm.Reg>=0){
            var s=xmm[rm.Reg].AsUInt16();
            int n=is256?8:4;for(int i=0;i<n;i++)h[i]=s.GetElement(i);
        }else{
            ulong ea=segment+Addr(rm);
            if(is256){var v=M.TryRead16(ea);ThrowIfMmuFault(M);var s=v.AsUInt16();for(int i=0;i<8;i++)h[i]=s.GetElement(i);}
            else{ulong v=M.TryRead8(ea);ThrowIfMmuFault(M);for(int i=0;i<4;i++)h[i]=(ushort)(v>>(16*i));}
        }
        Span<float> f=stackalloc float[8];
        int count=is256?8:4;
        for(int i=0;i<count;i++)f[i]=(float)BitConverter.UInt16BitsToHalf(h[i]);
        if(is256)SetYmm(dst,Vector256.Create(f).AsByte());
        else SetXmmVex(dst,Vector128.Create(f[..4]).AsByte());
    }

    void ExecVcvtPs2Ph(bool is256){
        byte spec=Next();var rm=Mod(spec);byte imm=Next();int src=Ext(spec);
        int count=is256?8:4;
        Span<ushort> h=stackalloc ushort[8];
        var v256=is256?GetYmm(src).AsSingle():Vector256.Create(xmm[src].AsSingle(),Vector128<float>.Zero);
        int rc=(imm&4)!=0?(int)((mxcsr>>13)&3):(imm&3);
        for(int i=0;i<count;i++){
            float x=v256.GetElement(i);
            // Default round-to-nearest-even matches (Half)x; handle directed rounding cleanly
            Half hv=(Half)x;
            if(rc!=0&&float.IsFinite(x)){
                float back=(float)hv;
                if(rc==1&&back>x)hv=BitConverter.UInt16BitsToHalf(DecHalf(BitConverter.HalfToUInt16Bits(hv)));
                else if(rc==2&&back<x)hv=BitConverter.UInt16BitsToHalf(IncHalf(BitConverter.HalfToUInt16Bits(hv)));
                else if(rc==3&&MathF.Abs(back)>MathF.Abs(x))hv=BitConverter.UInt16BitsToHalf(TruncHalf(BitConverter.HalfToUInt16Bits(hv)));
            }
            h[i]=BitConverter.HalfToUInt16Bits(hv);
        }
        if(rm.Reg>=0)SetXmmVex(rm.Reg,Vector128.Create(h).AsByte());
        else{
            ulong ea=segment+Addr(rm);
            if(is256){M.TryWrite16(ea,Vector128.Create(h).AsByte());ThrowIfMmuFault(M);}
            else{ulong q=h[0]|((ulong)h[1]<<16)|((ulong)h[2]<<32)|((ulong)h[3]<<48);M.TryWrite8(ea,q);ThrowIfMmuFault(M);}
        }
        static ushort DecHalf(ushort b)=>(b&0x7fff)==0?unchecked((ushort)0x8001):(b&0x8000)!=0?(ushort)(b+1):(ushort)(b-1);
        static ushort IncHalf(ushort b)=>(b&0x7fff)==0?(ushort)0x0001:(b&0x8000)!=0?(ushort)(b-1):(ushort)(b+1);
        static ushort TruncHalf(ushort b)=>(b&0x7fff)==0?(ushort)(b&0x8000):(ushort)(b-1);
    }

    void ExecVgather(byte op,bool val64,bool is256,int maskReg){
        byte spec=Next();
        int mod=spec>>6;
        if(mod==3||(spec&7)!=4)throw new Unsupported();
        byte sib=Next();
        int scale=sib>>6;
        int vindex=((sib>>3)&7)|((rex&2)<<2);
        int dst=Ext(spec);
        if(dst==maskReg||dst==vindex||maskReg==vindex)throw new Unsupported();
        bool hasBase=!(mod==0&&(sib&7)==5);
        int baseReg=hasBase?((sib&7)|((rex&1)<<3)):-1;
        ulong disp=mod switch{0=>hasBase?0UL:Sign(Imm(4),4),1=>Sign(Imm(1),1),_=>Sign(Imm(4),4)};
        ulong baseAddr=hasBase?(addr32?(uint)r[baseReg]:r[baseReg]):0UL;
        baseAddr+=disp;
        bool idx64=op is 0x91 or 0x93;
        int lanes=(!idx64&&!val64)?(is256?8:4):(is256?4:2);
        var idxVec=is256?GetYmm(vindex):Vector256.Create(xmm[vindex],Vector128<byte>.Zero);
        var maskVec=is256?GetYmm(maskReg):Vector256.Create(xmm[maskReg],Vector128<byte>.Zero);
        var dstVec=is256?GetYmm(dst):Vector256.Create(xmm[dst],Vector128<byte>.Zero);
        Span<ulong> vals=stackalloc ulong[8];
        Span<bool> active=stackalloc bool[8];
        for(int i=0;i<lanes;i++){
            bool on=val64?((long)maskVec.AsUInt64().GetElement(i)<0):((int)maskVec.AsUInt32().GetElement(i)<0);
            active[i]=on;
            if(!on)continue;
            long ix=idx64?(long)idxVec.AsInt64().GetElement(i):(long)idxVec.AsInt32().GetElement(i);
            ulong laneOff=baseAddr+((ulong)ix<<scale);
            ulong ea=segment+(addr32?(uint)laneOff:laneOff);
            ulong v=val64?M.TryRead8(ea):M.TryRead4(ea);
            ThrowIfMmuFault(M);
            vals[i]=v;
        }
        if(val64){
            Span<ulong> out64=stackalloc ulong[4];
            var d64=dstVec.AsUInt64();
            for(int i=0;i<lanes;i++)out64[i]=active[i]?vals[i]:d64.GetElement(i);
            if(is256)SetYmm(dst,Vector256.Create(out64).AsByte());
            else SetXmmVex(dst,Vector128.Create(out64[..2]).AsByte());
        }else{
            Span<uint> out32=stackalloc uint[8];
            var d32=dstVec.AsUInt32();
            for(int i=0;i<lanes;i++)out32[i]=active[i]?(uint)vals[i]:d32.GetElement(i);
            if(is256&&!idx64)SetYmm(dst,Vector256.Create(out32).AsByte());
            else SetXmmVex(dst,Vector128.Create(out32[..4]).AsByte());
        }
        SetYmm(maskReg,Vector256<byte>.Zero);
    }

    void ExecFma3(byte op,bool isDouble,bool is256,int vvvv){
        byte spec=Next();var rm=Mod(spec);int dst=Ext(spec);
        bool scalar=(op&1)!=0&&op is >=0x99 and <=0xbf&&(op&0x0f) is 0x09 or 0x0b or 0x0d or 0x0f;
        int order=op switch{>=0x96 and <=0x9f=>132,>=0xa6 and <=0xaf=>213,_=>231};
        int sub=op&0x0f; // 6=fmaddsub, 7=fmsubadd, 8/9=fmadd, a/b=fmsub, c/d=fnmadd, e/f=fnmsub
        if(scalar){
            if(isDouble){
                var a=xmm[dst].AsDouble();var b=xmm[vvvv].AsDouble();
                var c=rm.Reg>=0?xmm[rm.Reg].AsDouble():Vector128.CreateScalar(BitConverter.UInt64BitsToDouble(ReadScalar8(rm)));
                (Vector128<double> x,Vector128<double> y,Vector128<double> z)=order switch{132=>(a,c,b),213=>(b,a,c),_=>(b,c,a)};
                var r0=sub switch{
                    0x9=>Fma.MultiplyAddScalar(x,y,z),
                    0xb=>Fma.MultiplySubtractScalar(x,y,z),
                    0xd=>Fma.MultiplyAddNegatedScalar(x,y,z),
                    _=>Fma.MultiplySubtractNegatedScalar(x,y,z),
                };
                SetXmmVex(dst,Vector128.Create(r0.GetElement(0),a.GetElement(1)).AsByte());
            }else{
                var a=xmm[dst].AsSingle();var b=xmm[vvvv].AsSingle();
                var c=rm.Reg>=0?xmm[rm.Reg].AsSingle():Vector128.CreateScalar(BitConverter.UInt32BitsToSingle(ReadScalar4(rm)));
                (Vector128<float> x,Vector128<float> y,Vector128<float> z)=order switch{132=>(a,c,b),213=>(b,a,c),_=>(b,c,a)};
                var r0=sub switch{
                    0x9=>Fma.MultiplyAddScalar(x,y,z),
                    0xb=>Fma.MultiplySubtractScalar(x,y,z),
                    0xd=>Fma.MultiplyAddNegatedScalar(x,y,z),
                    _=>Fma.MultiplySubtractNegatedScalar(x,y,z),
                };
                SetXmmVex(dst,a.WithElement(0,r0.GetElement(0)).AsByte());
            }
            return;
        }
        if(is256){
            if(isDouble){
                var a=GetYmm(dst).AsDouble();var b=GetYmm(vvvv).AsDouble();var c=VexRead256(rm).AsDouble();
                (Vector256<double> x,Vector256<double> y,Vector256<double> z)=order switch{132=>(a,c,b),213=>(b,a,c),_=>(b,c,a)};
                var r0=sub switch{
                    0x6=>Fma.MultiplyAddSubtract(x,y,z),0x7=>Fma.MultiplySubtractAdd(x,y,z),
                    0x8=>Fma.MultiplyAdd(x,y,z),0xa=>Fma.MultiplySubtract(x,y,z),
                    0xc=>Fma.MultiplyAddNegated(x,y,z),_=>Fma.MultiplySubtractNegated(x,y,z),
                };
                SetYmm(dst,r0.AsByte());
            }else{
                var a=GetYmm(dst).AsSingle();var b=GetYmm(vvvv).AsSingle();var c=VexRead256(rm).AsSingle();
                (Vector256<float> x,Vector256<float> y,Vector256<float> z)=order switch{132=>(a,c,b),213=>(b,a,c),_=>(b,c,a)};
                var r0=sub switch{
                    0x6=>Fma.MultiplyAddSubtract(x,y,z),0x7=>Fma.MultiplySubtractAdd(x,y,z),
                    0x8=>Fma.MultiplyAdd(x,y,z),0xa=>Fma.MultiplySubtract(x,y,z),
                    0xc=>Fma.MultiplyAddNegated(x,y,z),_=>Fma.MultiplySubtractNegated(x,y,z),
                };
                SetYmm(dst,r0.AsByte());
            }
        }else{
            if(isDouble){
                var a=xmm[dst].AsDouble();var b=xmm[vvvv].AsDouble();var c=VexRead128(rm).AsDouble();
                (Vector128<double> x,Vector128<double> y,Vector128<double> z)=order switch{132=>(a,c,b),213=>(b,a,c),_=>(b,c,a)};
                var r0=sub switch{
                    0x6=>Fma.MultiplyAddSubtract(x,y,z),0x7=>Fma.MultiplySubtractAdd(x,y,z),
                    0x8=>Fma.MultiplyAdd(x,y,z),0xa=>Fma.MultiplySubtract(x,y,z),
                    0xc=>Fma.MultiplyAddNegated(x,y,z),_=>Fma.MultiplySubtractNegated(x,y,z),
                };
                SetXmmVex(dst,r0.AsByte());
            }else{
                var a=xmm[dst].AsSingle();var b=xmm[vvvv].AsSingle();var c=VexRead128(rm).AsSingle();
                (Vector128<float> x,Vector128<float> y,Vector128<float> z)=order switch{132=>(a,c,b),213=>(b,a,c),_=>(b,c,a)};
                var r0=sub switch{
                    0x6=>Fma.MultiplyAddSubtract(x,y,z),0x7=>Fma.MultiplySubtractAdd(x,y,z),
                    0x8=>Fma.MultiplyAdd(x,y,z),0xa=>Fma.MultiplySubtract(x,y,z),
                    0xc=>Fma.MultiplyAddNegated(x,y,z),_=>Fma.MultiplySubtractNegated(x,y,z),
                };
                SetXmmVex(dst,r0.AsByte());
            }
        }
    }

    uint ReadScalar4(Operand rm){uint v=(uint)M.TryRead4(segment+Addr(rm));ThrowIfMmuFault(M);return v;}
    ulong ReadScalar8(Operand rm){ulong v=M.TryRead8(segment+Addr(rm));ThrowIfMmuFault(M);return v;}

    static FloatComparisonMode CmpMode(byte imm)=>(FloatComparisonMode)(imm&31);

    void ExecVex0F(int pp,bool isW,bool is256,int vvvv,byte op){
        byte spec=Next();var rm=Mod(spec);int rg=Ext(spec);
        // VLDMXCSR (C5 F8 AE /2) & VSTMXCSR (C5 F8 AE /3)
        if(!is256&&pp==0&&op==0xae&&vvvv==0){
            int g=(spec>>3)&7;
            if(rm.Reg>=0||g is not (2 or 3))throw new Unsupported();
            ulong a0=segment+Addr(rm);
            if(g==2){uint v0=(uint)M.Read(a0,4);if((v0&~MxcsrMask)!=0)throw new VectorAlignment(a0,Access.Read);PutMxcsr(v0);}
            else M.Write(a0,4,GetMxcsr());
            return;
        }
        // Full 128/256 moves: VMOVUPS/D, VMOVAPS/D, VMOVDQU/A
        if((pp is 0 or 1&&op is 0x10 or 0x11 or 0x28 or 0x29)||(pp is 1 or 2&&op is 0x6f or 0x7f)){
            bool store=op is 0x11 or 0x29 or 0x7f;
            bool aligned=op is 0x28 or 0x29||(pp==1&&op is 0x6f or 0x7f);
            if(is256){if(store)VexWrite256(rm,GetYmm(rg),aligned);else SetYmm(rg,VexRead256(rm,aligned));}
            else{if(store)VexWrite128(rm,xmm[rg],aligned);else SetXmmVex(rg,VexRead128(rm,aligned));}
            return;
        }
        // VLDDQU (F2 0F F0 /r): memory-only unaligned 128/256-bit load
        if(pp==3&&op==0xf0){
            if(rm.Reg>=0)throw new Unsupported();
            if(is256)SetYmm(rg,VexRead256(rm));else SetXmmVex(rg,VexRead128(rm));
            return;
        }
        // VMOVSS / VMOVSD
        if(pp is 2 or 3&&op is 0x10 or 0x11){
            bool isD=pp==3,store=op==0x11;
            if(!store){
                if(rm.Reg<0){
                    if(isD)SetXmmVex(rg,Vector128.Create(ReadScalar8(rm),0UL).AsByte());
                    else SetXmmVex(rg,Vector128.Create(ReadScalar4(rm),0U,0U,0U).AsByte());
                }else{
                    if(isD)SetXmmVex(rg,Vector128.Create(xmm[rm.Reg].AsUInt64().GetElement(0),xmm[vvvv].AsUInt64().GetElement(1)).AsByte());
                    else SetXmmVex(rg,xmm[vvvv].AsUInt32().WithElement(0,xmm[rm.Reg].AsUInt32().GetElement(0)).AsByte());
                }
            }else{
                if(rm.Reg<0){
                    ulong ea=segment+Addr(rm);
                    if(isD)M.TryWrite8(ea,xmm[rg].AsUInt64().GetElement(0));else M.TryWrite4(ea,xmm[rg].AsUInt32().GetElement(0));
                    ThrowIfMmuFault(M);
                }else{
                    if(isD)SetXmmVex(rm.Reg,Vector128.Create(xmm[rg].AsUInt64().GetElement(0),xmm[vvvv].AsUInt64().GetElement(1)).AsByte());
                    else SetXmmVex(rm.Reg,xmm[vvvv].AsUInt32().WithElement(0,xmm[rg].AsUInt32().GetElement(0)).AsByte());
                }
            }
            return;
        }
        // VMOVD / VMOVQ
        if((pp==1&&op is 0x6e or 0x7e or 0xd6)||(pp==2&&op==0x7e)){
            if(pp==2&&op==0x7e){ulong v=rm.Reg<0?ReadScalar8(rm):xmm[rm.Reg].AsUInt64().GetElement(0);SetXmmVex(rg,Vector128.Create(v,0UL).AsByte());return;}
            if(op==0xd6){ulong v=xmm[rg].AsUInt64().GetElement(0);if(rm.Reg<0){M.TryWrite8(segment+Addr(rm),v);ThrowIfMmuFault(M);}else SetXmmVex(rm.Reg,Vector128.Create(v,0UL).AsByte());return;}
            if(op==0x6e){ulong v=rm.Reg<0?(isW?ReadScalar8(rm):ReadScalar4(rm)):(isW?r[rm.Reg]:(uint)r[rm.Reg]);SetXmmVex(rg,Vector128.Create(v,0UL).AsByte());return;}
            ulong q=xmm[rg].AsUInt64().GetElement(0);
            if(rm.Reg<0){ulong ea=segment+Addr(rm);if(isW)M.TryWrite8(ea,q);else M.TryWrite4(ea,(uint)q);ThrowIfMmuFault(M);}
            else r[rm.Reg]=isW?q:(uint)q;
            return;
        }
        // VMOVDDUP (F2 12), VMOVSLDUP (F3 12), VMOVSHDUP (F3 16)
        if(pp==3&&op==0x12){
            if(is256){var d=VexRead256(rm).AsDouble();SetYmm(rg,Avx.UnpackLow(d,d).AsByte());}
            else{ulong v=rm.Reg<0?ReadScalar8(rm):xmm[rm.Reg].AsUInt64().GetElement(0);SetXmmVex(rg,Vector128.Create(v,v).AsByte());}
            return;
        }
        if(pp==2&&op is 0x12 or 0x16){
            if(is256){var s=VexRead256(rm).AsSingle();SetYmm(rg,(op==0x12?Avx.DuplicateEvenIndexed(s):Avx.DuplicateOddIndexed(s)).AsByte());}
            else{var s=VexRead128(rm).AsSingle();SetXmmVex(rg,(op==0x12?Sse3.MoveLowAndDuplicate(s):Sse3.MoveHighAndDuplicate(s)).AsByte());}
            return;
        }
        // VMOVLPS/PD/HLPS (12/13), VMOVHPS/PD/LHPS (16/17)
        if(pp is 0 or 1&&op is 0x12 or 0x13 or 0x16 or 0x17){
            if(op is 0x13 or 0x17){ulong ea=segment+Addr(rm);M.TryWrite8(ea,xmm[rg].AsUInt64().GetElement(op==0x17?1:0));ThrowIfMmuFault(M);return;}
            ulong aLo=xmm[vvvv].AsUInt64().GetElement(0),aHi=xmm[vvvv].AsUInt64().GetElement(1);
            if(rm.Reg>=0){
                if(op==0x12)SetXmmVex(rg,Vector128.Create(xmm[rm.Reg].AsUInt64().GetElement(1),aHi).AsByte());
                else SetXmmVex(rg,Vector128.Create(aLo,xmm[rm.Reg].AsUInt64().GetElement(0)).AsByte());
            }else{
                ulong v=ReadScalar8(rm);
                SetXmmVex(rg,(op==0x12?Vector128.Create(v,aHi):Vector128.Create(aLo,v)).AsByte());
            }
            return;
        }
        // VPMOVMSKB (66 D7), VMOVMSKPS (00 50), VMOVMSKPD (66 50)
        if(op==0x50||(pp==1&&op==0xd7)){
            if(rm.Reg<0)throw new Unsupported();
            if(op==0xd7)r[rg]=is256?(uint)Avx2.MoveMask(GetYmm(rm.Reg)):(uint)Sse2.MoveMask(xmm[rm.Reg]);
            else if(pp==0)r[rg]=is256?(uint)Avx.MoveMask(GetYmm(rm.Reg).AsSingle()):(uint)Sse.MoveMask(xmm[rm.Reg].AsSingle());
            else r[rg]=is256?(uint)Avx.MoveMask(GetYmm(rm.Reg).AsDouble()):(uint)Sse2.MoveMask(xmm[rm.Reg].AsDouble());
            return;
        }
        // VUCOMISS/D, VCOMISS/D
        if(pp is 0 or 1&&op is 0x2e or 0x2f){
            bool isD=pp==1;
            if(isD){
                double x=xmm[rg].AsDouble().GetElement(0);
                double y=rm.Reg<0?BitConverter.UInt64BitsToDouble(ReadScalar8(rm)):xmm[rm.Reg].AsDouble().GetElement(0);
                bool nan=double.IsNaN(x)||double.IsNaN(y);
                flags=(flags&~(CF|PF|AF|ZF|SF|OF))|(nan?CF|PF|ZF:x<y?CF:x==y?ZF:0);
            }else{
                float x=xmm[rg].AsSingle().GetElement(0);
                float y=rm.Reg<0?BitConverter.UInt32BitsToSingle(ReadScalar4(rm)):xmm[rm.Reg].AsSingle().GetElement(0);
                bool nan=float.IsNaN(x)||float.IsNaN(y);
                flags=(flags&~(CF|PF|AF|ZF|SF|OF))|(nan?CF|PF|ZF:x<y?CF:x==y?ZF:0);
            }
            return;
        }
        // Scalar FP arithmetic (F3/F2 51/58/59/5C/5D/5E/5F/C2)
        if(pp is 2 or 3&&op is 0x51 or 0x58 or 0x59 or 0x5c or 0x5d or 0x5e or 0x5f or 0xc2){
            bool isD=pp==3;
            byte imm=op==0xc2?Next():(byte)0;
            if(isD){
                var a=xmm[vvvv].AsDouble();var b=rm.Reg<0?Vector128.CreateScalar(BitConverter.UInt64BitsToDouble(ReadScalar8(rm))):xmm[rm.Reg].AsDouble();
#pragma warning disable CA1857
                var res=op switch{
                    0x51=>Sse2.SqrtScalar(a,b),0x58=>Sse2.AddScalar(a,b),0x59=>Sse2.MultiplyScalar(a,b),
                    0x5c=>Sse2.SubtractScalar(a,b),0x5d=>Sse2.MinScalar(a,b),0x5e=>Sse2.DivideScalar(a,b),
                    0x5f=>Sse2.MaxScalar(a,b),_=>Avx.CompareScalar(a,b,CmpMode(imm)),
                };
#pragma warning restore CA1857
                SetXmmVex(rg,res.AsByte());
            }else{
                var a=xmm[vvvv].AsSingle();var b=rm.Reg<0?Vector128.CreateScalar(BitConverter.UInt32BitsToSingle(ReadScalar4(rm))):xmm[rm.Reg].AsSingle();
#pragma warning disable CA1857
                var res=op switch{
                    0x51=>Sse.SqrtScalar(a,b),0x58=>Sse.AddScalar(a,b),0x59=>Sse.MultiplyScalar(a,b),
                    0x5c=>Sse.SubtractScalar(a,b),0x5d=>Sse.MinScalar(a,b),0x5e=>Sse.DivideScalar(a,b),
                    0x5f=>Sse.MaxScalar(a,b),_=>Avx.CompareScalar(a,b,CmpMode(imm)),
                };
#pragma warning restore CA1857
                SetXmmVex(rg,res.AsByte());
            }
            return;
        }
        // Scalar conversions: VCVTSI2SS/SD (2A), VCVTTSS/SD2SI (2C), VCVTSS/SD2SI (2D), VCVTSS2SD/SD2SS (5A)
        if(pp is 2 or 3&&op is 0x2a or 0x2c or 0x2d or 0x5a){
            bool isD=pp==3;
            if(op==0x2a){
                ulong raw=rm.Reg<0?(isW?ReadScalar8(rm):ReadScalar4(rm)):(isW?r[rm.Reg]:(uint)r[rm.Reg]);
                if(isD){double dv=isW?(double)(long)raw:(double)(int)raw;SetXmmVex(rg,Vector128.Create(dv,xmm[vvvv].AsDouble().GetElement(1)).AsByte());}
                else{float fv=isW?(float)(long)raw:(float)(int)raw;SetXmmVex(rg,xmm[vvvv].AsSingle().WithElement(0,fv).AsByte());}
                return;
            }
            if(op is 0x2c or 0x2d){
                bool trunc=op==0x2c;
                if(isD){
                    double d=rm.Reg<0?BitConverter.UInt64BitsToDouble(ReadScalar8(rm)):xmm[rm.Reg].AsDouble().GetElement(0);
                    double y=trunc?Math.Truncate(d):Math.Round(d,MidpointRounding.ToEven);
                    double lim=isW?9223372036854775808.0:2147483648.0;
                    ulong v=double.IsFinite(y)&&y>=-lim&&y<lim?(isW?(ulong)(long)y:(uint)(int)y):(isW?0x8000_0000_0000_0000UL:0x8000_0000UL);
                    r[rg]=isW?v:(uint)v;
                }else{
                    float f=rm.Reg<0?BitConverter.UInt32BitsToSingle(ReadScalar4(rm)):xmm[rm.Reg].AsSingle().GetElement(0);
                    double y=trunc?Math.Truncate(f):Math.Round(f,MidpointRounding.ToEven);
                    double lim=isW?9223372036854775808.0:2147483648.0;
                    ulong v=double.IsFinite(y)&&y>=-lim&&y<lim?(isW?(ulong)(long)y:(uint)(int)y):(isW?0x8000_0000_0000_0000UL:0x8000_0000UL);
                    r[rg]=isW?v:(uint)v;
                }
                return;
            }
            // 0x5A: VCVTSD2SS (F2) / VCVTSS2SD (F3)
            if(isD){
                double d=rm.Reg<0?BitConverter.UInt64BitsToDouble(ReadScalar8(rm)):xmm[rm.Reg].AsDouble().GetElement(0);
                SetXmmVex(rg,xmm[vvvv].AsSingle().WithElement(0,(float)d).AsByte());
            }else{
                float f=rm.Reg<0?BitConverter.UInt32BitsToSingle(ReadScalar4(rm)):xmm[rm.Reg].AsSingle().GetElement(0);
                SetXmmVex(rg,Vector128.Create((double)f,xmm[vvvv].AsDouble().GetElement(1)).AsByte());
            }
            return;
        }
        // Packed conversions: VCVTDQ2PS (00 5B), VCVTPS2DQ (66 5B), VCVTTPS2DQ (F3 5B),
        // VCVTPS2PD (00 5A), VCVTPD2PS (66 5A), VCVTDQ2PD (F3 E6), VCVTPD2DQ (F2 E6), VCVTTPD2DQ (66 E6)
        if(op is 0x5b or 0x5a or 0xe6){
            if(op==0x5b){
                if(is256){var s=VexRead256(rm);SetYmm(rg,pp==0?Avx.ConvertToVector256Single(s.AsInt32()).AsByte():pp==1?Avx.ConvertToVector256Int32(s.AsSingle()).AsByte():Avx.ConvertToVector256Int32WithTruncation(s.AsSingle()).AsByte());}
                else{var s=VexRead128(rm);SetXmmVex(rg,pp==0?Sse2.ConvertToVector128Single(s.AsInt32()).AsByte():pp==1?Sse2.ConvertToVector128Int32(s.AsSingle()).AsByte():Sse2.ConvertToVector128Int32WithTruncation(s.AsSingle()).AsByte());}
                return;
            }
            if(op==0x5a&&pp==0){ // VCVTPS2PD
                if(is256)SetYmm(rg,Avx.ConvertToVector256Double(VexRead128(rm).AsSingle()).AsByte());
                else{var s=rm.Reg<0?Vector128.Create(ReadScalar8(rm),0UL).AsSingle():xmm[rm.Reg].AsSingle();SetXmmVex(rg,Sse2.ConvertToVector128Double(s).AsByte());}
                return;
            }
            if(op==0x5a&&pp==1){ // VCVTPD2PS
                if(is256)SetXmmVex(rg,Avx.ConvertToVector128Single(VexRead256(rm).AsDouble()).AsByte());
                else SetXmmVex(rg,Sse2.ConvertToVector128Single(VexRead128(rm).AsDouble()).AsByte());
                return;
            }
            if(op==0xe6){
                if(pp==2){if(is256)SetYmm(rg,Avx.ConvertToVector256Double(VexRead128(rm).AsInt32()).AsByte());else{var s=rm.Reg<0?Vector128.Create(ReadScalar8(rm),0UL).AsInt32():xmm[rm.Reg].AsInt32();SetXmmVex(rg,Sse2.ConvertToVector128Double(s).AsByte());}}
                else if(pp==3){if(is256)SetXmmVex(rg,Avx.ConvertToVector128Int32(VexRead256(rm).AsDouble()).AsByte());else SetXmmVex(rg,Sse2.ConvertToVector128Int32(VexRead128(rm).AsDouble()).AsByte());}
                else if(pp==1){if(is256)SetXmmVex(rg,Avx.ConvertToVector128Int32WithTruncation(VexRead256(rm).AsDouble()).AsByte());else SetXmmVex(rg,Sse2.ConvertToVector128Int32WithTruncation(VexRead128(rm).AsDouble()).AsByte());}
                else throw new Unsupported();
                return;
            }
        }
        // Immediate shifts: VPSRLW/PSRAW/PSLLW (66 71), VPSRLD/PSRAD/PSLLD (66 72), VPSRLQ/PSLLQ/PSRLDQ/PSLLDQ (66 73)
        if(pp==1&&op is 0x71 or 0x72 or 0x73){
            if(rm.Reg<0)throw new Unsupported();
            int sub=(spec>>3)&7;byte imm=Next();
            if(is256){
                var a=GetYmm(rm.Reg);var cnt=Vector128.Create((ulong)imm);
                Vector256<byte> res=(op,sub) switch{
                    (0x71,2)=>Avx2.ShiftRightLogical(a.AsUInt16(),cnt.AsUInt16()).AsByte(),
                    (0x71,4)=>Avx2.ShiftRightArithmetic(a.AsInt16(),cnt.AsInt16()).AsByte(),
                    (0x71,6)=>Avx2.ShiftLeftLogical(a.AsUInt16(),cnt.AsUInt16()).AsByte(),
                    (0x72,2)=>Avx2.ShiftRightLogical(a.AsUInt32(),cnt.AsUInt32()).AsByte(),
                    (0x72,4)=>Avx2.ShiftRightArithmetic(a.AsInt32(),cnt.AsInt32()).AsByte(),
                    (0x72,6)=>Avx2.ShiftLeftLogical(a.AsUInt32(),cnt.AsUInt32()).AsByte(),
                    (0x73,2)=>Avx2.ShiftRightLogical(a.AsUInt64(),cnt).AsByte(),
                    (0x73,6)=>Avx2.ShiftLeftLogical(a.AsUInt64(),cnt).AsByte(),
                    (0x73,3)=>imm>=16?Vector256<byte>.Zero:Vector256.Create(ShiftRightBytes(a.GetLower(),imm),ShiftRightBytes(a.GetUpper(),imm)),
                    (0x73,7)=>imm>=16?Vector256<byte>.Zero:Vector256.Create(ShiftLeftBytes(a.GetLower(),imm),ShiftLeftBytes(a.GetUpper(),imm)),
                    _=>throw new Unsupported(),
                };
                SetYmm(vvvv,res);
            }else{
                var a=xmm[rm.Reg];var cnt=Vector128.Create((ulong)imm);
                Vector128<byte> res=(op,sub) switch{
                    (0x71,2)=>Sse2.ShiftRightLogical(a.AsUInt16(),cnt.AsUInt16()).AsByte(),
                    (0x71,4)=>Sse2.ShiftRightArithmetic(a.AsInt16(),cnt.AsInt16()).AsByte(),
                    (0x71,6)=>Sse2.ShiftLeftLogical(a.AsUInt16(),cnt.AsUInt16()).AsByte(),
                    (0x72,2)=>Sse2.ShiftRightLogical(a.AsUInt32(),cnt.AsUInt32()).AsByte(),
                    (0x72,4)=>Sse2.ShiftRightArithmetic(a.AsInt32(),cnt.AsInt32()).AsByte(),
                    (0x72,6)=>Sse2.ShiftLeftLogical(a.AsUInt32(),cnt.AsUInt32()).AsByte(),
                    (0x73,2)=>Sse2.ShiftRightLogical(a.AsUInt64(),cnt).AsByte(),
                    (0x73,6)=>Sse2.ShiftLeftLogical(a.AsUInt64(),cnt).AsByte(),
                    (0x73,3)=>imm>=16?Vector128<byte>.Zero:ShiftRightBytes(a,imm),
                    (0x73,7)=>imm>=16?Vector128<byte>.Zero:ShiftLeftBytes(a,imm),
                    _=>throw new Unsupported(),
                };
                SetXmmVex(vvvv,res);
            }
            return;
        }
        // VPINSRW (66 C4 /r ib) & VPEXTRW (66 C5 /r ib)
        if(pp==1&&op is 0xc4 or 0xc5){
            byte imm=Next();
            if(op==0xc4){
                ushort v=rm.Reg<0?(ushort)M.TryRead2(segment+Addr(rm)):(ushort)r[rm.Reg];
                if(rm.Reg<0)ThrowIfMmuFault(M);
                SetXmmVex(rg,xmm[vvvv].AsUInt16().WithElement(imm&7,v).AsByte());
            }else{
                if(rm.Reg<0)throw new Unsupported();
                r[rg]=xmm[rm.Reg].AsUInt16().GetElement(imm&7);
            }
            return;
        }
        // Packed shuffles with imm8: VPSHUFD (66 70), VPSHUFLW (F2 70), VPSHUFHW (F3 70), VSHUFPS (00 C6), VSHUFPD (66 C6)
        if(op is 0x70 or 0xc6){
            byte imm=Next();
#pragma warning disable CA1857
            if(is256){
                var b=VexRead256(rm);
                Vector256<byte> res=(op,pp) switch{
                    (0x70,1)=>Avx2.Shuffle(b.AsInt32(),imm).AsByte(),
                    (0x70,2)=>Avx2.ShuffleHigh(b.AsInt16(),imm).AsByte(),
                    (0x70,3)=>Avx2.ShuffleLow(b.AsInt16(),imm).AsByte(),
                    (0xc6,0)=>Avx.Shuffle(GetYmm(vvvv).AsSingle(),b.AsSingle(),imm).AsByte(),
                    (0xc6,1)=>Avx.Shuffle(GetYmm(vvvv).AsDouble(),b.AsDouble(),imm).AsByte(),
                    _=>throw new Unsupported(),
                };
                SetYmm(rg,res);
            }else{
                var b=VexRead128(rm);
                Vector128<byte> res=(op,pp) switch{
                    (0x70,1)=>Sse2.Shuffle(b.AsInt32(),imm).AsByte(),
                    (0x70,2)=>Sse2.ShuffleHigh(b.AsInt16(),imm).AsByte(),
                    (0x70,3)=>Sse2.ShuffleLow(b.AsInt16(),imm).AsByte(),
                    (0xc6,0)=>Sse.Shuffle(xmm[vvvv].AsSingle(),b.AsSingle(),imm).AsByte(),
                    (0xc6,1)=>Sse2.Shuffle(xmm[vvvv].AsDouble(),b.AsDouble(),imm).AsByte(),
                    _=>throw new Unsupported(),
                };
                SetXmmVex(rg,res);
            }
#pragma warning restore CA1857
            return;
        }
        // Packed FP/int binary & unary ops on 0F map
        byte cmpImm=op==0xc2?Next():(byte)0;
#pragma warning disable CA1857
        if(is256){
            var a=GetYmm(vvvv);var b=VexRead256(rm);
            Vector256<byte> res=(pp,op) switch{
                // Packed float (pp=0) & double (pp=1)
                (0,0x51)=>Avx.Sqrt(b.AsSingle()).AsByte(),(1,0x51)=>Avx.Sqrt(b.AsDouble()).AsByte(),
                (0,0x52)=>Avx.ReciprocalSqrt(b.AsSingle()).AsByte(),(0,0x53)=>Avx.Reciprocal(b.AsSingle()).AsByte(),
                (0,0x54) or (1,0x54) or (1,0xdb)=>Vector256.BitwiseAnd(a,b),
                (0,0x55) or (1,0x55) or (1,0xdf)=>Avx2.AndNot(a,b),
                (0,0x56) or (1,0x56) or (1,0xeb)=>Vector256.BitwiseOr(a,b),
                (0,0x57) or (1,0x57) or (1,0xef)=>Vector256.Xor(a,b),
                (0,0x58)=>Avx.Add(a.AsSingle(),b.AsSingle()).AsByte(),(1,0x58)=>Avx.Add(a.AsDouble(),b.AsDouble()).AsByte(),
                (0,0x59)=>Avx.Multiply(a.AsSingle(),b.AsSingle()).AsByte(),(1,0x59)=>Avx.Multiply(a.AsDouble(),b.AsDouble()).AsByte(),
                (0,0x5c)=>Avx.Subtract(a.AsSingle(),b.AsSingle()).AsByte(),(1,0x5c)=>Avx.Subtract(a.AsDouble(),b.AsDouble()).AsByte(),
                (0,0x5d)=>Avx.Min(a.AsSingle(),b.AsSingle()).AsByte(),(1,0x5d)=>Avx.Min(a.AsDouble(),b.AsDouble()).AsByte(),
                (0,0x5e)=>Avx.Divide(a.AsSingle(),b.AsSingle()).AsByte(),(1,0x5e)=>Avx.Divide(a.AsDouble(),b.AsDouble()).AsByte(),
                (0,0x5f)=>Avx.Max(a.AsSingle(),b.AsSingle()).AsByte(),(1,0x5f)=>Avx.Max(a.AsDouble(),b.AsDouble()).AsByte(),
                (0,0xc2)=>Avx.Compare(a.AsSingle(),b.AsSingle(),CmpMode(cmpImm)).AsByte(),
                (1,0xc2)=>Avx.Compare(a.AsDouble(),b.AsDouble(),CmpMode(cmpImm)).AsByte(),
                (0,0x14)=>Avx.UnpackLow(a.AsSingle(),b.AsSingle()).AsByte(),(1,0x14)=>Avx.UnpackLow(a.AsDouble(),b.AsDouble()).AsByte(),
                (0,0x15)=>Avx.UnpackHigh(a.AsSingle(),b.AsSingle()).AsByte(),(1,0x15)=>Avx.UnpackHigh(a.AsDouble(),b.AsDouble()).AsByte(),
                (3,0x7c)=>Avx.HorizontalAdd(a.AsSingle(),b.AsSingle()).AsByte(),(1,0x7c)=>Avx.HorizontalAdd(a.AsDouble(),b.AsDouble()).AsByte(),
                (3,0x7d)=>Avx.HorizontalSubtract(a.AsSingle(),b.AsSingle()).AsByte(),(1,0x7d)=>Avx.HorizontalSubtract(a.AsDouble(),b.AsDouble()).AsByte(),
                // Packed integer (pp=1)
                (1,0x60)=>Avx2.UnpackLow(a,b),(1,0x61)=>Avx2.UnpackLow(a.AsUInt16(),b.AsUInt16()).AsByte(),
                (1,0x62)=>Avx2.UnpackLow(a.AsUInt32(),b.AsUInt32()).AsByte(),(1,0x6c)=>Avx2.UnpackLow(a.AsUInt64(),b.AsUInt64()).AsByte(),
                (1,0x68)=>Avx2.UnpackHigh(a,b),(1,0x69)=>Avx2.UnpackHigh(a.AsUInt16(),b.AsUInt16()).AsByte(),
                (1,0x6a)=>Avx2.UnpackHigh(a.AsUInt32(),b.AsUInt32()).AsByte(),(1,0x6d)=>Avx2.UnpackHigh(a.AsUInt64(),b.AsUInt64()).AsByte(),
                (1,0x63)=>Avx2.PackSignedSaturate(a.AsInt16(),b.AsInt16()).AsByte(),(1,0x67)=>Avx2.PackUnsignedSaturate(a.AsInt16(),b.AsInt16()),
                (1,0x6b)=>Avx2.PackSignedSaturate(a.AsInt32(),b.AsInt32()).AsByte(),
                (1,0x64)=>Avx2.CompareGreaterThan(a.AsSByte(),b.AsSByte()).AsByte(),(1,0x65)=>Avx2.CompareGreaterThan(a.AsInt16(),b.AsInt16()).AsByte(),
                (1,0x66)=>Avx2.CompareGreaterThan(a.AsInt32(),b.AsInt32()).AsByte(),
                (1,0x74)=>Avx2.CompareEqual(a,b),(1,0x75)=>Avx2.CompareEqual(a.AsInt16(),b.AsInt16()).AsByte(),(1,0x76)=>Avx2.CompareEqual(a.AsInt32(),b.AsInt32()).AsByte(),
                (1,0xd1)=>Avx2.ShiftRightLogical(a.AsUInt16(),b.GetLower().AsUInt16()).AsByte(),(1,0xd2)=>Avx2.ShiftRightLogical(a.AsUInt32(),b.GetLower().AsUInt32()).AsByte(),
                (1,0xd3)=>Avx2.ShiftRightLogical(a.AsUInt64(),b.GetLower().AsUInt64()).AsByte(),
                (1,0xe1)=>Avx2.ShiftRightArithmetic(a.AsInt16(),b.GetLower().AsInt16()).AsByte(),(1,0xe2)=>Avx2.ShiftRightArithmetic(a.AsInt32(),b.GetLower().AsInt32()).AsByte(),
                (1,0xf1)=>Avx2.ShiftLeftLogical(a.AsUInt16(),b.GetLower().AsUInt16()).AsByte(),(1,0xf2)=>Avx2.ShiftLeftLogical(a.AsUInt32(),b.GetLower().AsUInt32()).AsByte(),
                (1,0xf3)=>Avx2.ShiftLeftLogical(a.AsUInt64(),b.GetLower().AsUInt64()).AsByte(),
                (1,0xd4)=>Avx2.Add(a.AsInt64(),b.AsInt64()).AsByte(),(1,0xfc)=>Avx2.Add(a,b),
                (1,0xfd)=>Avx2.Add(a.AsInt16(),b.AsInt16()).AsByte(),(1,0xfe)=>Avx2.Add(a.AsInt32(),b.AsInt32()).AsByte(),
                (1,0xdc)=>Avx2.AddSaturate(a,b),(1,0xdd)=>Avx2.AddSaturate(a.AsUInt16(),b.AsUInt16()).AsByte(),
                (1,0xec)=>Avx2.AddSaturate(a.AsSByte(),b.AsSByte()).AsByte(),(1,0xed)=>Avx2.AddSaturate(a.AsInt16(),b.AsInt16()).AsByte(),
                (1,0xd8)=>Avx2.SubtractSaturate(a,b),(1,0xd9)=>Avx2.SubtractSaturate(a.AsUInt16(),b.AsUInt16()).AsByte(),
                (1,0xe8)=>Avx2.SubtractSaturate(a.AsSByte(),b.AsSByte()).AsByte(),(1,0xe9)=>Avx2.SubtractSaturate(a.AsInt16(),b.AsInt16()).AsByte(),
                (1,0xf8)=>Avx2.Subtract(a,b),(1,0xf9)=>Avx2.Subtract(a.AsInt16(),b.AsInt16()).AsByte(),
                (1,0xfa)=>Avx2.Subtract(a.AsInt32(),b.AsInt32()).AsByte(),(1,0xfb)=>Avx2.Subtract(a.AsInt64(),b.AsInt64()).AsByte(),
                (1,0xd5)=>Avx2.MultiplyLow(a.AsInt16(),b.AsInt16()).AsByte(),(1,0xe4)=>Avx2.MultiplyHigh(a.AsUInt16(),b.AsUInt16()).AsByte(),
                (1,0xe5)=>Avx2.MultiplyHigh(a.AsInt16(),b.AsInt16()).AsByte(),(1,0xf4)=>Avx2.Multiply(a.AsUInt32(),b.AsUInt32()).AsByte(),
                (1,0xf5)=>Avx2.MultiplyAddAdjacent(a.AsInt16(),b.AsInt16()).AsByte(),(1,0xf6)=>Avx2.SumAbsoluteDifferences(a,b).AsByte(),
                (1,0xda)=>Avx2.Min(a,b),(1,0xde)=>Avx2.Max(a,b),(1,0xea)=>Avx2.Min(a.AsInt16(),b.AsInt16()).AsByte(),(1,0xee)=>Avx2.Max(a.AsInt16(),b.AsInt16()).AsByte(),
                (1,0xe0)=>Avx2.Average(a,b),(1,0xe3)=>Avx2.Average(a.AsUInt16(),b.AsUInt16()).AsByte(),
                _=>throw new Unsupported(),
            };
            SetYmm(rg,res);
        }else{
            var a=xmm[vvvv];var b=VexRead128(rm);
            Vector128<byte> res=(pp,op) switch{
                (0,0x51)=>Sse.Sqrt(b.AsSingle()).AsByte(),(1,0x51)=>Sse2.Sqrt(b.AsDouble()).AsByte(),
                (0,0x52)=>Sse.ReciprocalSqrt(b.AsSingle()).AsByte(),(0,0x53)=>Sse.Reciprocal(b.AsSingle()).AsByte(),
                (0,0x54) or (1,0x54) or (1,0xdb)=>Vector128.BitwiseAnd(a,b),
                (0,0x55) or (1,0x55) or (1,0xdf)=>Sse2.AndNot(a,b),
                (0,0x56) or (1,0x56) or (1,0xeb)=>Vector128.BitwiseOr(a,b),
                (0,0x57) or (1,0x57) or (1,0xef)=>Vector128.Xor(a,b),
                (0,0x58)=>Sse.Add(a.AsSingle(),b.AsSingle()).AsByte(),(1,0x58)=>Sse2.Add(a.AsDouble(),b.AsDouble()).AsByte(),
                (0,0x59)=>Sse.Multiply(a.AsSingle(),b.AsSingle()).AsByte(),(1,0x59)=>Sse2.Multiply(a.AsDouble(),b.AsDouble()).AsByte(),
                (0,0x5c)=>Sse.Subtract(a.AsSingle(),b.AsSingle()).AsByte(),(1,0x5c)=>Sse2.Subtract(a.AsDouble(),b.AsDouble()).AsByte(),
                (0,0x5d)=>Sse.Min(a.AsSingle(),b.AsSingle()).AsByte(),(1,0x5d)=>Sse2.Min(a.AsDouble(),b.AsDouble()).AsByte(),
                (0,0x5e)=>Sse.Divide(a.AsSingle(),b.AsSingle()).AsByte(),(1,0x5e)=>Sse2.Divide(a.AsDouble(),b.AsDouble()).AsByte(),
                (0,0x5f)=>Sse.Max(a.AsSingle(),b.AsSingle()).AsByte(),(1,0x5f)=>Sse2.Max(a.AsDouble(),b.AsDouble()).AsByte(),
                (0,0xc2)=>Avx.Compare(a.AsSingle(),b.AsSingle(),CmpMode(cmpImm)).AsByte(),
                (1,0xc2)=>Avx.Compare(a.AsDouble(),b.AsDouble(),CmpMode(cmpImm)).AsByte(),
                (0,0x14)=>Sse.UnpackLow(a.AsSingle(),b.AsSingle()).AsByte(),(1,0x14)=>Sse2.UnpackLow(a.AsDouble(),b.AsDouble()).AsByte(),
                (0,0x15)=>Sse.UnpackHigh(a.AsSingle(),b.AsSingle()).AsByte(),(1,0x15)=>Sse2.UnpackHigh(a.AsDouble(),b.AsDouble()).AsByte(),
                (3,0x7c)=>Sse3.HorizontalAdd(a.AsSingle(),b.AsSingle()).AsByte(),(1,0x7c)=>Sse3.HorizontalAdd(a.AsDouble(),b.AsDouble()).AsByte(),
                (3,0x7d)=>Sse3.HorizontalSubtract(a.AsSingle(),b.AsSingle()).AsByte(),(1,0x7d)=>Sse3.HorizontalSubtract(a.AsDouble(),b.AsDouble()).AsByte(),
                (1,0x60)=>Sse2.UnpackLow(a,b),(1,0x61)=>Sse2.UnpackLow(a.AsUInt16(),b.AsUInt16()).AsByte(),
                (1,0x62)=>Sse2.UnpackLow(a.AsUInt32(),b.AsUInt32()).AsByte(),(1,0x6c)=>Sse2.UnpackLow(a.AsUInt64(),b.AsUInt64()).AsByte(),
                (1,0x68)=>Sse2.UnpackHigh(a,b),(1,0x69)=>Sse2.UnpackHigh(a.AsUInt16(),b.AsUInt16()).AsByte(),
                (1,0x6a)=>Sse2.UnpackHigh(a.AsUInt32(),b.AsUInt32()).AsByte(),(1,0x6d)=>Sse2.UnpackHigh(a.AsUInt64(),b.AsUInt64()).AsByte(),
                (1,0x63)=>Sse2.PackSignedSaturate(a.AsInt16(),b.AsInt16()).AsByte(),(1,0x67)=>Sse2.PackUnsignedSaturate(a.AsInt16(),b.AsInt16()),
                (1,0x6b)=>Sse2.PackSignedSaturate(a.AsInt32(),b.AsInt32()).AsByte(),
                (1,0x64)=>Sse2.CompareGreaterThan(a.AsSByte(),b.AsSByte()).AsByte(),(1,0x65)=>Sse2.CompareGreaterThan(a.AsInt16(),b.AsInt16()).AsByte(),
                (1,0x66)=>Sse2.CompareGreaterThan(a.AsInt32(),b.AsInt32()).AsByte(),
                (1,0x74)=>Sse2.CompareEqual(a,b),(1,0x75)=>Sse2.CompareEqual(a.AsInt16(),b.AsInt16()).AsByte(),(1,0x76)=>Sse2.CompareEqual(a.AsInt32(),b.AsInt32()).AsByte(),
                (1,0xd1)=>Sse2.ShiftRightLogical(a.AsUInt16(),b.AsUInt16()).AsByte(),(1,0xd2)=>Sse2.ShiftRightLogical(a.AsUInt32(),b.AsUInt32()).AsByte(),
                (1,0xd3)=>Sse2.ShiftRightLogical(a.AsUInt64(),b.AsUInt64()).AsByte(),
                (1,0xe1)=>Sse2.ShiftRightArithmetic(a.AsInt16(),b.AsInt16()).AsByte(),(1,0xe2)=>Sse2.ShiftRightArithmetic(a.AsInt32(),b.AsInt32()).AsByte(),
                (1,0xf1)=>Sse2.ShiftLeftLogical(a.AsUInt16(),b.AsUInt16()).AsByte(),(1,0xf2)=>Sse2.ShiftLeftLogical(a.AsUInt32(),b.AsUInt32()).AsByte(),
                (1,0xf3)=>Sse2.ShiftLeftLogical(a.AsUInt64(),b.AsUInt64()).AsByte(),
                (1,0xd4)=>Sse2.Add(a.AsInt64(),b.AsInt64()).AsByte(),(1,0xfc)=>Sse2.Add(a,b),
                (1,0xfd)=>Sse2.Add(a.AsInt16(),b.AsInt16()).AsByte(),(1,0xfe)=>Sse2.Add(a.AsInt32(),b.AsInt32()).AsByte(),
                (1,0xdc)=>Sse2.AddSaturate(a,b),(1,0xdd)=>Sse2.AddSaturate(a.AsUInt16(),b.AsUInt16()).AsByte(),
                (1,0xec)=>Sse2.AddSaturate(a.AsSByte(),b.AsSByte()).AsByte(),(1,0xed)=>Sse2.AddSaturate(a.AsInt16(),b.AsInt16()).AsByte(),
                (1,0xd8)=>Sse2.SubtractSaturate(a,b),(1,0xd9)=>Sse2.SubtractSaturate(a.AsUInt16(),b.AsUInt16()).AsByte(),
                (1,0xe8)=>Sse2.SubtractSaturate(a.AsSByte(),b.AsSByte()).AsByte(),(1,0xe9)=>Sse2.SubtractSaturate(a.AsInt16(),b.AsInt16()).AsByte(),
                (1,0xf8)=>Sse2.Subtract(a,b),(1,0xf9)=>Sse2.Subtract(a.AsInt16(),b.AsInt16()).AsByte(),
                (1,0xfa)=>Sse2.Subtract(a.AsInt32(),b.AsInt32()).AsByte(),(1,0xfb)=>Sse2.Subtract(a.AsInt64(),b.AsInt64()).AsByte(),
                (1,0xd5)=>Sse2.MultiplyLow(a.AsInt16(),b.AsInt16()).AsByte(),(1,0xe4)=>Sse2.MultiplyHigh(a.AsUInt16(),b.AsUInt16()).AsByte(),
                (1,0xe5)=>Sse2.MultiplyHigh(a.AsInt16(),b.AsInt16()).AsByte(),(1,0xf4)=>Sse2.Multiply(a.AsUInt32(),b.AsUInt32()).AsByte(),
                (1,0xf5)=>Sse2.MultiplyAddAdjacent(a.AsInt16(),b.AsInt16()).AsByte(),(1,0xf6)=>Sse2.SumAbsoluteDifferences(a,b).AsByte(),
                (1,0xda)=>Sse2.Min(a,b),(1,0xde)=>Sse2.Max(a,b),(1,0xea)=>Sse2.Min(a.AsInt16(),b.AsInt16()).AsByte(),(1,0xee)=>Sse2.Max(a.AsInt16(),b.AsInt16()).AsByte(),
                (1,0xe0)=>Sse2.Average(a,b),(1,0xe3)=>Sse2.Average(a.AsUInt16(),b.AsUInt16()).AsByte(),
                _=>throw new Unsupported(),
            };
            SetXmmVex(rg,res);
        }
#pragma warning restore CA1857
    }

    void ExecVex0F38(int pp,bool isW,bool is256,int vvvv,byte op){
        if(pp!=1)throw new Unsupported();
        byte spec=Next();var rm=Mod(spec);int rg=Ext(spec);
        // VMASKMOVPS/PD (2C/2D load, 2E/2F store; W=0) & VPMASKMOVD/Q (8C load, 8E store; W=0->32b, W=1->64b)
        if(op is 0x2c or 0x2d or 0x2e or 0x2f or 0x8c or 0x8e){
            if(rm.Reg>=0||(op<=0x2f&&isW))throw new Unsupported();
            bool isStore=op is 0x2e or 0x2f or 0x8e;
            bool is64=op is 0x2d or 0x2f||(op is 0x8c or 0x8e&&isW);
            ulong ea=segment+Addr(rm);
            if(is64){
                int n=is256?4:2;
                var mask=is256?GetYmm(vvvv).AsUInt64():Vector256.Create(xmm[vvvv],Vector128<byte>.Zero).AsUInt64();
                if(!isStore){
                    Span<ulong> res=stackalloc ulong[4];
                    for(int i=0;i<n;i++){
                        if((mask.GetElement(i)&(1UL<<63))!=0){
                            res[i]=M.TryRead8(ea+(ulong)(i*8));
                            ThrowIfMmuFault(M);
                        }
                    }
                    if(is256)SetYmm(rg,Vector256.Create(res[0],res[1],res[2],res[3]).AsByte());
                    else SetXmmVex(rg,Vector128.Create(res[0],res[1]).AsByte());
                }else{
                    var src=is256?GetYmm(rg).AsUInt64():Vector256.Create(xmm[rg],Vector128<byte>.Zero).AsUInt64();
                    for(int i=0;i<n;i++){
                        if((mask.GetElement(i)&(1UL<<63))!=0){
                            ulong la=ea+(ulong)(i*8);
                            M.Translate(la,Access.Write);
                            if((la&4095UL)+8UL>4096UL)M.Translate((la|4095UL)+1UL,Access.Write);
                        }
                    }
                    for(int i=0;i<n;i++)if((mask.GetElement(i)&(1UL<<63))!=0)M.Write(ea+(ulong)(i*8),8,src.GetElement(i));
                }
            }else{
                int n=is256?8:4;
                var mask=is256?GetYmm(vvvv).AsUInt32():Vector256.Create(xmm[vvvv],Vector128<byte>.Zero).AsUInt32();
                if(!isStore){
                    Span<uint> res=stackalloc uint[8];
                    for(int i=0;i<n;i++){
                        if((mask.GetElement(i)&0x80000000U)!=0){
                            res[i]=(uint)M.TryRead4(ea+(ulong)(i*4));
                            ThrowIfMmuFault(M);
                        }
                    }
                    if(is256)SetYmm(rg,Vector256.Create(res[0],res[1],res[2],res[3],res[4],res[5],res[6],res[7]).AsByte());
                    else SetXmmVex(rg,Vector128.Create(res[0],res[1],res[2],res[3]).AsByte());
                }else{
                    var src=is256?GetYmm(rg).AsUInt32():Vector256.Create(xmm[rg],Vector128<byte>.Zero).AsUInt32();
                    for(int i=0;i<n;i++){
                        if((mask.GetElement(i)&0x80000000U)!=0){
                            ulong la=ea+(ulong)(i*4);
                            M.Translate(la,Access.Write);
                            if((la&4095UL)+4UL>4096UL)M.Translate((la|4095UL)+1UL,Access.Write);
                        }
                    }
                    for(int i=0;i<n;i++)if((mask.GetElement(i)&0x80000000U)!=0)M.Write(ea+(ulong)(i*4),4,src.GetElement(i));
                }
            }
            return;
        }
        // VPTEST (17), VTESTPS (0E), VTESTPD (0F)
        if(op is 0x17 or 0x0e or 0x0f){
            bool zf,cf;
            if(is256){
                var a=GetYmm(rg);var b=VexRead256(rm);
                if(op==0x17){zf=Avx.TestZ(a,b);cf=Avx.TestC(a,b);}
                else if(op==0x0e){zf=Avx.TestZ(a.AsSingle(),b.AsSingle());cf=Avx.TestC(a.AsSingle(),b.AsSingle());}
                else{zf=Avx.TestZ(a.AsDouble(),b.AsDouble());cf=Avx.TestC(a.AsDouble(),b.AsDouble());}
            }else{
                var a=xmm[rg];var b=VexRead128(rm);
                if(op==0x17){zf=Sse41.TestZ(a,b);cf=Sse41.TestC(a,b);}
                else if(op==0x0e){zf=Avx.TestZ(a.AsSingle(),b.AsSingle());cf=Avx.TestC(a.AsSingle(),b.AsSingle());}
                else{zf=Avx.TestZ(a.AsDouble(),b.AsDouble());cf=Avx.TestC(a.AsDouble(),b.AsDouble());}
            }
            flags=(flags&~(CF|PF|AF|ZF|SF|OF))|(zf?ZF:0)|(cf?CF:0);
            return;
        }
        // Broadcasts: VBROADCASTSS (18), VBROADCASTSD (19), VBROADCASTF128/I128 (1A/5A), VPBROADCASTB (78), W (79), D (58), Q (59)
        if(op is 0x18 or 0x19 or 0x1a or 0x5a or 0x58 or 0x59 or 0x78 or 0x79){
            if(op is 0x1a or 0x5a){
                if(!is256||rm.Reg>=0)throw new Unsupported();
                var v128=VexRead128(rm);SetYmm(rg,Vector256.Create(v128,v128));return;
            }
            if(op is 0x18 or 0x58){
                uint v=rm.Reg<0?ReadScalar4(rm):xmm[rm.Reg].AsUInt32().GetElement(0);
                if(is256)SetYmm(rg,Vector256.Create(v).AsByte());else SetXmmVex(rg,Vector128.Create(v).AsByte());
                return;
            }
            if(op is 0x19 or 0x59){
                ulong v=rm.Reg<0?ReadScalar8(rm):xmm[rm.Reg].AsUInt64().GetElement(0);
                if(is256)SetYmm(rg,Vector256.Create(v).AsByte());else SetXmmVex(rg,Vector128.Create(v).AsByte());
                return;
            }
            if(op==0x78){
                byte v=rm.Reg<0?(byte)M.TryRead1(segment+Addr(rm)):xmm[rm.Reg].GetElement(0);if(rm.Reg<0)ThrowIfMmuFault(M);
                if(is256)SetYmm(rg,Vector256.Create(v));else SetXmmVex(rg,Vector128.Create(v));
                return;
            }
            ushort wv=rm.Reg<0?(ushort)M.TryRead2(segment+Addr(rm)):xmm[rm.Reg].AsUInt16().GetElement(0);if(rm.Reg<0)ThrowIfMmuFault(M);
            if(is256)SetYmm(rg,Vector256.Create(wv).AsByte());else SetXmmVex(rg,Vector128.Create(wv).AsByte());
            return;
        }
        // VPMOVSX* (20..25) / VPMOVZX* (30..35)
        if(op is >=0x20 and <=0x25 or >=0x30 and <=0x35){
            Vector128<byte> LoadNarrow(int bytes){
                if(rm.Reg>=0)return xmm[rm.Reg];
                ulong ea=segment+Addr(rm);
                if(bytes==16)return VexRead128(rm);
                if(bytes==8){ulong q=ReadScalar8(rm);return Vector128.Create(q,0UL).AsByte();}
                if(bytes==4){uint d=ReadScalar4(rm);return Vector128.Create(d,0U,0U,0U).AsByte();}
                ushort w2=(ushort)M.TryRead2(ea);ThrowIfMmuFault(M);return Vector128.Create(w2,0,0,0,0,0,0,0).AsByte();
            }
            if(is256){
                int nb=op switch{0x20 or 0x30 or 0x23 or 0x33 or 0x25 or 0x35=>16,0x21 or 0x31 or 0x24 or 0x34=>8,_=>4};
                var s=LoadNarrow(nb);
                Vector256<byte> res=op switch{
                    0x20=>Avx2.ConvertToVector256Int16(s.AsSByte()).AsByte(),0x21=>Avx2.ConvertToVector256Int32(s.AsSByte()).AsByte(),
                    0x22=>Avx2.ConvertToVector256Int64(s.AsSByte()).AsByte(),0x23=>Avx2.ConvertToVector256Int32(s.AsInt16()).AsByte(),
                    0x24=>Avx2.ConvertToVector256Int64(s.AsInt16()).AsByte(),0x25=>Avx2.ConvertToVector256Int64(s.AsInt32()).AsByte(),
                    0x30=>Avx2.ConvertToVector256Int16(s).AsByte(),0x31=>Avx2.ConvertToVector256Int32(s).AsByte(),
                    0x32=>Avx2.ConvertToVector256Int64(s).AsByte(),0x33=>Avx2.ConvertToVector256Int32(s.AsUInt16()).AsByte(),
                    0x34=>Avx2.ConvertToVector256Int64(s.AsUInt16()).AsByte(),_=>Avx2.ConvertToVector256Int64(s.AsUInt32()).AsByte(),
                };
                SetYmm(rg,res);
            }else{
                int nb=op switch{0x20 or 0x30 or 0x23 or 0x33 or 0x25 or 0x35=>8,0x21 or 0x31 or 0x24 or 0x34=>4,_=>2};
                var s=LoadNarrow(nb);
                Vector128<byte> res=op switch{
                    0x20=>Sse41.ConvertToVector128Int16(s.AsSByte()).AsByte(),0x21=>Sse41.ConvertToVector128Int32(s.AsSByte()).AsByte(),
                    0x22=>Sse41.ConvertToVector128Int64(s.AsSByte()).AsByte(),0x23=>Sse41.ConvertToVector128Int32(s.AsInt16()).AsByte(),
                    0x24=>Sse41.ConvertToVector128Int64(s.AsInt16()).AsByte(),0x25=>Sse41.ConvertToVector128Int64(s.AsInt32()).AsByte(),
                    0x30=>Sse41.ConvertToVector128Int16(s).AsByte(),0x31=>Sse41.ConvertToVector128Int32(s).AsByte(),
                    0x32=>Sse41.ConvertToVector128Int64(s).AsByte(),0x33=>Sse41.ConvertToVector128Int32(s.AsUInt16()).AsByte(),
                    0x34=>Sse41.ConvertToVector128Int64(s.AsUInt16()).AsByte(),_=>Sse41.ConvertToVector128Int64(s.AsUInt32()).AsByte(),
                };
                SetXmmVex(rg,res);
            }
            return;
        }
        // Full 128/256 AVX2 0F38 ops
        if(is256){
            var a=GetYmm(vvvv);var b=VexRead256(rm);
            Vector256<byte> res=op switch{
                0x00=>Avx2.Shuffle(a,b),
                0x01=>Avx2.HorizontalAdd(a.AsInt16(),b.AsInt16()).AsByte(),0x02=>Avx2.HorizontalAdd(a.AsInt32(),b.AsInt32()).AsByte(),
                0x03=>Avx2.HorizontalAddSaturate(a.AsInt16(),b.AsInt16()).AsByte(),
                0x04=>Avx2.MultiplyAddAdjacent(a,b.AsSByte()).AsByte(),
                0x05=>Avx2.HorizontalSubtract(a.AsInt16(),b.AsInt16()).AsByte(),0x06=>Avx2.HorizontalSubtract(a.AsInt32(),b.AsInt32()).AsByte(),
                0x07=>Avx2.HorizontalSubtractSaturate(a.AsInt16(),b.AsInt16()).AsByte(),
                0x08=>Avx2.Sign(a.AsSByte(),b.AsSByte()).AsByte(),0x09=>Avx2.Sign(a.AsInt16(),b.AsInt16()).AsByte(),0x0a=>Avx2.Sign(a.AsInt32(),b.AsInt32()).AsByte(),
                0x0b=>Avx2.MultiplyHighRoundScale(a.AsInt16(),b.AsInt16()).AsByte(),
                0x0c=>Avx.PermuteVar(a.AsSingle(),b.AsInt32()).AsByte(),0x0d=>Avx.PermuteVar(a.AsDouble(),b.AsInt64()).AsByte(),
                0x16=>Avx2.PermuteVar8x32(b.AsSingle(),a.AsInt32()).AsByte(),
                0x36=>Avx2.PermuteVar8x32(b.AsInt32(),a.AsInt32()).AsByte(),
                0x1c=>Avx2.Abs(b.AsSByte()),0x1d=>Avx2.Abs(b.AsInt16()).AsByte(),0x1e=>Avx2.Abs(b.AsInt32()).AsByte(),
                0x28=>Avx2.Multiply(a.AsInt32(),b.AsInt32()).AsByte(),0x29=>Avx2.CompareEqual(a.AsInt64(),b.AsInt64()).AsByte(),
                0x2b=>Avx2.PackUnsignedSaturate(a.AsInt32(),b.AsInt32()).AsByte(),
                0x37=>Avx2.CompareGreaterThan(a.AsInt64(),b.AsInt64()).AsByte(),
                0x38=>Avx2.Min(a.AsSByte(),b.AsSByte()).AsByte(),0x39=>Avx2.Min(a.AsInt32(),b.AsInt32()).AsByte(),
                0x3a=>Avx2.Min(a.AsUInt16(),b.AsUInt16()).AsByte(),0x3b=>Avx2.Min(a.AsUInt32(),b.AsUInt32()).AsByte(),
                0x3c=>Avx2.Max(a.AsSByte(),b.AsSByte()).AsByte(),0x3d=>Avx2.Max(a.AsInt32(),b.AsInt32()).AsByte(),
                0x3e=>Avx2.Max(a.AsUInt16(),b.AsUInt16()).AsByte(),0x3f=>Avx2.Max(a.AsUInt32(),b.AsUInt32()).AsByte(),
                0x40=>Avx2.MultiplyLow(a.AsInt32(),b.AsInt32()).AsByte(),
                0x45=>isW?Avx2.ShiftRightLogicalVariable(a.AsUInt64(),b.AsUInt64()).AsByte():Avx2.ShiftRightLogicalVariable(a.AsUInt32(),b.AsUInt32()).AsByte(),
                0x46=>Avx2.ShiftRightArithmeticVariable(a.AsInt32(),b.AsUInt32()).AsByte(),
                0x47=>isW?Avx2.ShiftLeftLogicalVariable(a.AsUInt64(),b.AsUInt64()).AsByte():Avx2.ShiftLeftLogicalVariable(a.AsUInt32(),b.AsUInt32()).AsByte(),
                _=>throw new Unsupported(),
            };
            SetYmm(rg,res);
        }else{
            var a=xmm[vvvv];var b=VexRead128(rm);
            Vector128<byte> res=op switch{
                0x00=>Ssse3.Shuffle(a,b),
                0x01=>Ssse3.HorizontalAdd(a.AsInt16(),b.AsInt16()).AsByte(),0x02=>Ssse3.HorizontalAdd(a.AsInt32(),b.AsInt32()).AsByte(),
                0x03=>Ssse3.HorizontalAddSaturate(a.AsInt16(),b.AsInt16()).AsByte(),
                0x04=>Ssse3.MultiplyAddAdjacent(a,b.AsSByte()).AsByte(),
                0x05=>Ssse3.HorizontalSubtract(a.AsInt16(),b.AsInt16()).AsByte(),0x06=>Ssse3.HorizontalSubtract(a.AsInt32(),b.AsInt32()).AsByte(),
                0x07=>Ssse3.HorizontalSubtractSaturate(a.AsInt16(),b.AsInt16()).AsByte(),
                0x08=>Ssse3.Sign(a.AsSByte(),b.AsSByte()).AsByte(),0x09=>Ssse3.Sign(a.AsInt16(),b.AsInt16()).AsByte(),0x0a=>Ssse3.Sign(a.AsInt32(),b.AsInt32()).AsByte(),
                0x0b=>Ssse3.MultiplyHighRoundScale(a.AsInt16(),b.AsInt16()).AsByte(),
                0x0c=>Avx.PermuteVar(a.AsSingle(),b.AsInt32()).AsByte(),0x0d=>Avx.PermuteVar(a.AsDouble(),b.AsInt64()).AsByte(),
                0x1c=>Ssse3.Abs(b.AsSByte()),0x1d=>Ssse3.Abs(b.AsInt16()).AsByte(),0x1e=>Ssse3.Abs(b.AsInt32()).AsByte(),
                0x28=>Sse41.Multiply(a.AsInt32(),b.AsInt32()).AsByte(),0x29=>Sse41.CompareEqual(a.AsInt64(),b.AsInt64()).AsByte(),
                0x2b=>Sse41.PackUnsignedSaturate(a.AsInt32(),b.AsInt32()).AsByte(),
                0x37=>Sse42.CompareGreaterThan(a.AsInt64(),b.AsInt64()).AsByte(),
                0x38=>Sse41.Min(a.AsSByte(),b.AsSByte()).AsByte(),0x39=>Sse41.Min(a.AsInt32(),b.AsInt32()).AsByte(),
                0x3a=>Sse41.Min(a.AsUInt16(),b.AsUInt16()).AsByte(),0x3b=>Sse41.Min(a.AsUInt32(),b.AsUInt32()).AsByte(),
                0x3c=>Sse41.Max(a.AsSByte(),b.AsSByte()).AsByte(),0x3d=>Sse41.Max(a.AsInt32(),b.AsInt32()).AsByte(),
                0x3e=>Sse41.Max(a.AsUInt16(),b.AsUInt16()).AsByte(),0x3f=>Sse41.Max(a.AsUInt32(),b.AsUInt32()).AsByte(),
                0x40=>Sse41.MultiplyLow(a.AsInt32(),b.AsInt32()).AsByte(),
                0x45=>isW?Avx2.ShiftRightLogicalVariable(a.AsUInt64(),b.AsUInt64()).AsByte():Avx2.ShiftRightLogicalVariable(a.AsUInt32(),b.AsUInt32()).AsByte(),
                0x46=>Avx2.ShiftRightArithmeticVariable(a.AsInt32(),b.AsUInt32()).AsByte(),
                0x47=>isW?Avx2.ShiftLeftLogicalVariable(a.AsUInt64(),b.AsUInt64()).AsByte():Avx2.ShiftLeftLogicalVariable(a.AsUInt32(),b.AsUInt32()).AsByte(),
                0xdb=>Aes.InverseMixColumns(b),0xdc=>Aes.Encrypt(a,b),0xdd=>Aes.EncryptLast(a,b),0xde=>Aes.Decrypt(a,b),0xdf=>Aes.DecryptLast(a,b),
                _=>throw new Unsupported(),
            };
            SetXmmVex(rg,res);
        }
    }

    void ExecVex0F3A(int pp,bool isW,bool is256,int vvvv,byte op){
        if(pp!=1)throw new Unsupported();
        byte spec=Next();var rm=Mod(spec);byte imm=Next();int rg=Ext(spec);
#pragma warning disable CA1857
        // VINSERTF128/I128 (18/38), VEXTRACTF128/I128 (19/39), VPERM2F128/I128 (06/46), VPERMQ (00), VPERMPD (01)
        if(op is 0x18 or 0x38){if(!is256)throw new Unsupported();SetYmm(rg,Avx2.InsertVector128(GetYmm(vvvv),VexRead128(rm),(byte)(imm&1)));return;}
        if(op is 0x19 or 0x39){if(!is256)throw new Unsupported();VexWrite128(rm,Avx2.ExtractVector128(GetYmm(rg),(byte)(imm&1)));return;}
        if(op is 0x06 or 0x46){if(!is256)throw new Unsupported();SetYmm(rg,Avx2.Permute2x128(GetYmm(vvvv),VexRead256(rm),imm));return;}
        if(op is 0x00 or 0x01){if(!is256)throw new Unsupported();var b=VexRead256(rm);SetYmm(rg,op==0x00?Avx2.Permute4x64(b.AsUInt64(),imm).AsByte():Avx2.Permute4x64(b.AsDouble(),imm).AsByte());return;}
        // VPEXTRB/W/D/Q (14/15/16), VEXTRACTPS (17), VPINSRB/W/D/Q (20/22).
        if(op is >=0x14 and <=0x17){
            if(op==0x17&&(is256||vvvv!=0))throw new Unsupported();
            int size=op switch{0x14=>1,0x15=>2,0x16 when isW=>8,_=>4};
            var source=xmm[rg];
            ulong value=size switch{
                1=>source.GetElement(imm&15),
                2=>source.AsUInt16().GetElement(imm&7),
                8=>source.AsUInt64().GetElement(imm&1),
                _=>source.AsUInt32().GetElement(imm&3)
            };
            if(rm.Reg<0){M.TryWriteN(segment+Addr(rm),size,value);ThrowIfMmuFault(M);}
            else r[rm.Reg]=value;
            return;
        }
        if(op is 0x20 or 0x22){
            int sz=op==0x20?1:isW?8:4;
            ulong v=rm.Reg<0?M.TryReadN(segment+Addr(rm),sz):r[rm.Reg];if(rm.Reg<0)ThrowIfMmuFault(M);
            var a=xmm[vvvv];
            SetXmmVex(rg,op==0x20?a.WithElement(imm&15,(byte)v):isW?a.AsUInt64().WithElement(imm&1,v).AsByte():a.AsUInt32().WithElement(imm&3,(uint)v).AsByte());
            return;
        }
        if(op==0x4a||op==0x4b||op==0x4c){ // VBLENDVPS/PD, VPBLENDVB (4th reg in imm[7:4])
            int mreg=(imm>>4)&15;
            if(is256){
                var a=GetYmm(vvvv);var b=VexRead256(rm);var m=GetYmm(mreg);
                SetYmm(rg,op==0x4a?Avx.BlendVariable(a.AsSingle(),b.AsSingle(),m.AsSingle()).AsByte():op==0x4b?Avx.BlendVariable(a.AsDouble(),b.AsDouble(),m.AsDouble()).AsByte():Avx2.BlendVariable(a,b,m));
            }else{
                var a=xmm[vvvv];var b=VexRead128(rm);var m=xmm[mreg];
                SetXmmVex(rg,op==0x4a?Sse41.BlendVariable(a.AsSingle(),b.AsSingle(),m.AsSingle()).AsByte():op==0x4b?Sse41.BlendVariable(a.AsDouble(),b.AsDouble(),m.AsDouble()).AsByte():Sse41.BlendVariable(a,b,m));
            }
            return;
        }
        if(is256){
            var a=GetYmm(vvvv);var b=VexRead256(rm);
            Vector256<byte> res=op switch{
                0x02=>Avx2.Blend(a.AsUInt32(),b.AsUInt32(),imm).AsByte(),
                0x04=>Avx.Permute(b.AsSingle(),imm).AsByte(),0x05=>Avx.Permute(b.AsDouble(),imm).AsByte(),
                0x08=>Round256S(b.AsSingle(),imm).AsByte(),0x09=>Round256D(b.AsDouble(),imm).AsByte(),
                0x0c=>Avx.Blend(a.AsSingle(),b.AsSingle(),imm).AsByte(),0x0d=>Avx.Blend(a.AsDouble(),b.AsDouble(),imm).AsByte(),
                0x0e=>Avx2.Blend(a.AsUInt16(),b.AsUInt16(),imm).AsByte(),
                0x0f=>Avx2.AlignRight(a,b,imm),
                _=>throw new Unsupported(),
            };
            SetYmm(rg,res);
        }else{
            var a=xmm[vvvv];var b=VexRead128(rm);
            Vector128<byte> res=op switch{
                0x02=>Avx2.Blend(a.AsUInt32(),b.AsUInt32(),imm).AsByte(),
                0x04=>Avx.Permute(b.AsSingle(),imm).AsByte(),0x05=>Avx.Permute(b.AsDouble(),imm).AsByte(),
                0x08=>Round128S(b.AsSingle(),imm).AsByte(),0x09=>Round128D(b.AsDouble(),imm).AsByte(),
                0x0a=>RoundScalar128S(a.AsSingle(),b.AsSingle(),imm).AsByte(),
                0x0b=>RoundScalar128D(a.AsDouble(),b.AsDouble(),imm).AsByte(),
                0x0c=>Sse41.Blend(a.AsSingle(),b.AsSingle(),imm).AsByte(),0x0d=>Sse41.Blend(a.AsDouble(),b.AsDouble(),imm).AsByte(),
                0x0e=>Sse41.Blend(a.AsUInt16(),b.AsUInt16(),imm).AsByte(),
                0x0f=>Ssse3.AlignRight(a,b,imm),
                0x44=>Pclmulqdq.CarrylessMultiply(a.AsUInt64(),b.AsUInt64(),imm).AsByte(),
                0xdf=>Aes.KeygenAssist(b,imm),
                _=>throw new Unsupported(),
            };
            SetXmmVex(rg,res);
        }
#pragma warning restore CA1857
        static Vector128<float> RoundScalar128S(Vector128<float> a,Vector128<float> b,byte m)=>(m&3) switch{0=>Sse41.RoundToNearestIntegerScalar(a,b),1=>Sse41.FloorScalar(a,b),2=>Sse41.CeilingScalar(a,b),_=>Sse41.RoundToZeroScalar(a,b)};
        static Vector128<double> RoundScalar128D(Vector128<double> a,Vector128<double> b,byte m)=>(m&3) switch{0=>Sse41.RoundToNearestIntegerScalar(a,b),1=>Sse41.FloorScalar(a,b),2=>Sse41.CeilingScalar(a,b),_=>Sse41.RoundToZeroScalar(a,b)};
        static Vector128<float> Round128S(Vector128<float> x,byte m)=>(m&3) switch{0=>Sse41.RoundToNearestInteger(x),1=>Sse41.Floor(x),2=>Sse41.Ceiling(x),_=>Sse41.RoundToZero(x)};
        static Vector128<double> Round128D(Vector128<double> x,byte m)=>(m&3) switch{0=>Sse41.RoundToNearestInteger(x),1=>Sse41.Floor(x),2=>Sse41.Ceiling(x),_=>Sse41.RoundToZero(x)};
        static Vector256<float> Round256S(Vector256<float> x,byte m)=>(m&3) switch{0=>Avx.RoundToNearestInteger(x),1=>Avx.Floor(x),2=>Avx.Ceiling(x),_=>Avx.RoundToZero(x)};
        static Vector256<double> Round256D(Vector256<double> x,byte m)=>(m&3) switch{0=>Avx.RoundToNearestInteger(x),1=>Avx.Floor(x),2=>Avx.Ceiling(x),_=>Avx.RoundToZero(x)};
    }
}
