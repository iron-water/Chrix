// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Security.Cryptography;
using Chrix.Devices;

namespace HotCodec.Tests;

// Wire layout of the hot snapshot record, mirrored from HotSnapshot.Serialize/TryParse so a case
// can address one field instead of scanning for it. Case "layout.offsets" checks these offsets
// against a real serialized blob, and a drifted offset would also surface as a wrong error code
// in the topology cases instead of silently patching a harmless byte.
internal static class Layout
{
    internal const int Header=64,RamMeta=128,VcpuHead=16,DevHead=136,RingHead=48,Trailer=32,AotState=832,Packet=1624;
    internal const int VcpuBody=VcpuHead+AotState+Packet;   // x64: 2472
    internal const int ArmRegs=800,PacketRegs=120;
    internal static int ArmVcpuAt(int index)=>Header+RamMeta+index*(VcpuHead+ArmRegs+Packet);
    internal static int ArmPacketAt(int index)=>ArmVcpuAt(index)+VcpuHead+ArmRegs;

    // Header fields, absolute offsets.
    internal static class H
    {
        internal const int Magic=0,Version=8,HeaderBytes=12,Size=16,Flags=20,Machine=24,Cpus=28,RamMib=32,
            AotBytes=36,PacketBytes=40,DeviceCount=44,ForkTag=48,Reserved=56;
    }
    // RAM section fields, relative to Layout.Header.
    internal static class R
    {
        internal const int RamBytes=0,HeapOrigin=8,RamFirst=16,RamEnd=24,RamZero=32,LargePageBytes=40,ReservedSize=48,DmaEpoch=56,
            LargePagesActive=64,ReservedRam=68,PageSize=72,Machine=76,Cpus=80,AotBytes=84,PacketBytes=88,Reserved32=92,Reserved64=96;
    }
    // Device record fields, relative to the record start.
    internal static class D
    {
        internal const int Slot=0,DeviceId=4,Status=8,Irq=12,Completions=16,Rejects=24,Resets=32,Metrics=40,
            Cols=104,Rows=106,RingCount=108,Reserved16=110,Fs=112,Ds=116,Sel=120,Low=124,High=128,Reserved32=132;
    }
    // Ring record fields, relative to the record start.
    internal static class Q
    {
        internal const int Desc=0,Avail=8,Done=16,N=24,Index=28,Next=32,Used=34,Ready=36,Flags=40,Reserved=44;
    }
    // vCPU record fields, relative to the record start.
    internal static class V
    {
        internal const int Id=0,Flags=4,AotLength=8,PacketLength=12,Aot=16,Packet=16+AotState;
    }

    internal static int VcpuAt(int index)=>Header+RamMeta+index*VcpuBody;
    // The device table count sits right after the last vCPU record, so it shares that offset.
    internal static int DeviceTableAt(int cpus)=>VcpuAt(cpus);
    // ringsBefore: ring counts of the devices that precede the addressed one, in file order.
    internal static int DeviceAt(int cpus,params int[] ringsBefore)
    {
        int p=DeviceTableAt(cpus)+4;
        foreach(int n in ringsBefore)p+=DevHead+n*RingHead;
        return p;
    }
    internal static int RingAt(int device,int index)=>device+DevHead+index*RingHead;
}

// Byte surgery on a serialized record: field writes, the SHA-256 trailer and re-sealing.
internal static class Bytes
{
    internal static ushort U16(byte[] b,int o)=>BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(o));
    internal static uint U32(byte[] b,int o)=>BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(o));
    internal static ulong U64(byte[] b,int o)=>BinaryPrimitives.ReadUInt64LittleEndian(b.AsSpan(o));
    internal static byte[] W16(byte[] b,int o,ushort v){BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(o),v);return b;}
    internal static byte[] W32(byte[] b,int o,uint v){BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(o),v);return b;}
    internal static byte[] W64(byte[] b,int o,ulong v){BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(o),v);return b;}

    // The codec's digest rule: SHA-256 over [0,len-32) stored in the last 32 bytes.
    internal static byte[] Digest(byte[] b){SHA256.HashData(b.AsSpan(0,b.Length-Layout.Trailer)).CopyTo(b,b.Length-Layout.Trailer);return b;}
    // Same payload, valid digest: separates "the digest caught it" from "the topology check caught it".
    internal static byte[] Resign(byte[] b)=>Digest((byte[])b.Clone());
    // Re-seal a rebuilt record: the length field must match the new size before digesting.
    internal static byte[] Seal(byte[] b){W32(b,Layout.H.Size,(uint)b.Length);return Digest(b);}
    // Drop payload bytes and re-seal, keeping the 32-byte trailer space.
    internal static byte[] Cut(byte[] blob,int drop)
    {
        int keep=blob.Length-Layout.Trailer-drop;
        byte[] b=new byte[keep+Layout.Trailer];
        Array.Copy(blob,b,keep);
        return Seal(b);
    }
    // Append zero payload bytes and re-seal.
    internal static byte[] Grow(byte[] blob,int add)
    {
        byte[] b=new byte[blob.Length+add];
        Array.Copy(blob,b,blob.Length-Layout.Trailer);
        return Seal(b);
    }
}

internal static class Harness
{
    internal static int Passed,Failed;
    internal static readonly List<string> Failures=[];

    internal static void Case(string name,Action body)
    {
        try{body();Passed++;Console.WriteLine($"PASS {name}");}
        catch(Exception e){Failed++;Failures.Add($"{name}: {e.Message}");Console.WriteLine($"FAIL {name}: {e.Message}");}
    }
    internal static void True(bool ok,string what){if(!ok)throw new InvalidDataException(what);}
    internal static void Eq32(string what,uint actual,uint expected)
    {
        if(actual!=expected)throw new InvalidDataException($"{what}: got {actual} (0x{actual:X8}), want {expected} (0x{expected:X8})");
    }
    internal static void Eq64(string what,ulong actual,ulong expected)
    {
        if(actual!=expected)throw new InvalidDataException($"{what}: got 0x{actual:X16}, want 0x{expected:X16}");
    }
    internal static void EqInt(string what,int actual,int expected)
    {
        if(actual!=expected)throw new InvalidDataException($"{what}: got {actual}, want {expected}");
    }
    internal static void EqBytes(string what,byte[] actual,byte[] expected)
    {
        if(!actual.AsSpan().SequenceEqual(expected))throw new InvalidDataException($"{what}: {actual.Length} bytes differ from {expected.Length}");
    }
    // TryParse must answer with a code, never with an exception, on any input.
    internal static HotSnapshotData Accepted(byte[] blob,string what)
    {
        bool ok;
        HotSnapshotData? data;
        string error;
        try{ok=HotSnapshot.TryParse(blob,out data,out error);}
        catch(Exception e){throw new InvalidDataException($"{what}: TryParse threw {e.GetType().Name}: {e.Message}");}
        if(!ok)throw new InvalidDataException($"{what}: refused with \"{error}\", expected acceptance");
        return data!;
    }
    internal static void Refused(byte[] blob,string code,string what)
    {
        bool ok;
        string error;
        try{ok=HotSnapshot.TryParse(blob,out _,out error);}
        catch(Exception e){throw new InvalidDataException($"{what}: TryParse threw {e.GetType().Name}: {e.Message}");}
        if(ok)throw new InvalidDataException($"{what}: accepted, expected \"{code}\"");
        if(error!=code)throw new InvalidDataException($"{what}: refused with \"{error}\", expected \"{code}\"");
    }
    internal static void Throws(Action body,string message,string what)
    {
        try{body();}
        catch(InvalidDataException e)
        {
            if(e.Message!=message)throw new InvalidDataException($"{what}: threw \"{e.Message}\", expected \"{message}\"");
            return;
        }
        throw new InvalidDataException($"{what}: no InvalidDataException(\"{message}\")");
    }
}
