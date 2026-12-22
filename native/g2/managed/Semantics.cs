// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Runtime.CompilerServices;

namespace Chrix.G2;
internal sealed partial class Semantics
{
    internal readonly byte[] Buf=new byte[ArenaSize];internal readonly Mmu Mem;
    int rmwBytes;ulong rmwAddress;
    internal Semantics(Mmu m){Mem=m;InitConstants(Buf);ClearReservation();}
    static float F(ulong x)=>BitConverter.UInt32BitsToSingle((uint)x);
    static double D(ulong x)=>BitConverter.UInt64BitsToDouble(x);
    static ulong FB(float x)=>BitConverter.SingleToUInt32Bits(x);
    static ulong DB(double x)=>BitConverter.DoubleToUInt64Bits(x);
    [MethodImpl(MethodImplOptions.AggressiveInlining)] ulong U8(ulong p)=>Buf[checked((int)p)];
    [MethodImpl(MethodImplOptions.AggressiveInlining)] ulong U16(ulong p)=>BinaryPrimitives.ReadUInt16LittleEndian(Buf.AsSpan(checked((int)p)));
    [MethodImpl(MethodImplOptions.AggressiveInlining)] internal ulong U32(ulong p)=>BinaryPrimitives.ReadUInt32LittleEndian(Buf.AsSpan(checked((int)p)));
    [MethodImpl(MethodImplOptions.AggressiveInlining)] internal ulong U64(ulong p)=>BinaryPrimitives.ReadUInt64LittleEndian(Buf.AsSpan(checked((int)p)));
    ulong I8W(ulong p)=>(uint)(sbyte)U8(p);ulong I8X(ulong p)=>(ulong)(sbyte)U8(p);ulong I16W(ulong p)=>(uint)(short)U16(p);ulong I16X(ulong p)=>(ulong)(short)U16(p);ulong I32X(ulong p)=>(ulong)(int)U32(p);
    [MethodImpl(MethodImplOptions.AggressiveInlining)]void Put1(ulong p,ulong v)=>Buf[checked((int)p)]=(byte)v;
    [MethodImpl(MethodImplOptions.AggressiveInlining)]void Put2(ulong p,ulong v)=>BinaryPrimitives.WriteUInt16LittleEndian(Buf.AsSpan(checked((int)p)),(ushort)v);
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal void Put4(ulong p,ulong v)=>BinaryPrimitives.WriteUInt32LittleEndian(Buf.AsSpan(checked((int)p)),(uint)v);
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal void Put8(ulong p,ulong v)=>BinaryPrimitives.WriteUInt64LittleEndian(Buf.AsSpan(checked((int)p)),v);
    internal ulong Pc;
    [MethodImpl(MethodImplOptions.AggressiveInlining)] internal void LoadPc()=>Pc=U64(Regs+256);
    [MethodImpl(MethodImplOptions.AggressiveInlining)] internal void SavePc()=>Put8(Regs+256,Pc);
    internal ulong Word(uint w){SavePc();var result=Execute(w);LoadPc();return result;}
    internal Span<byte> Registers=>Buf.AsSpan(Regs,800);
    internal void ClearReservation()=>Put8(Hart,ulong.MaxValue);
    internal ulong ReadGuest(ulong a,ulong n)=>Mem.Read(a,(int)n);
    internal void WriteGuest(ulong a,ulong n,ulong v)=>Mem.Write(a,(int)n,v);
    internal void ProbeGuest(ulong a,ulong access)=>Mem.Translate(a,(Access)access);
    // The standalone G2 UP oracle uses bounded private staging. G3 must dispatch
    // every RMW to its checked atomic backend; never silently stage a shared write.
    internal ulong BeginRmw(ulong a,ulong n){
        if(Mem.Ram.Arm64!=null)throw new InvalidDataException("G3 ARM64 atomic missed checked dispatch");
        if(n is not (1 or 2 or 4 or 8 or 16)||rmwBytes!=0||(a&(n-1))!=0)throw new InvalidDataException("bad RMW");
        Mem.Translate(a,Access.Write); rmwAddress=a;
        Put8(Rmw,Mem.Read(a,(int)Math.Min(n,8)));if(n==16)Put8(Rmw+8,Mem.Read(a+8,8));rmwBytes=(int)n;return Rmw;
    }
    internal void FinishRmw(){if(rmwBytes==0)return;Mem.Write(rmwAddress,Math.Min(8,rmwBytes),U64(Rmw));if(rmwBytes==16)Mem.Write(rmwAddress+8,8,U64(Rmw+8));rmwBytes=0;}
    internal void DiscardScratch(){Global0=StackTop;rmwBytes=0;}
    internal void InvalidateCode(ulong va){if(Mem.Ram.Arm64!=null)Mem.InvalidateGuestCode(va);}
}
