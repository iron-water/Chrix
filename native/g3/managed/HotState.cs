// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Chrix.Devices;

// Only the worker can reach these private resource operations. A session
// advertises them on byte 23 of the limits reply. The broker chooses the paths.
internal static class LiveWire
{
    internal const ushort Poll=18,Begin=19,Chunk=20,FreezeDisk=21,Finish=22,Prepare=23,Ready=24;
    internal const int Block=1<<20,MaxFrame=Block+16,MaxSnapshotBytes=192*1024,KernelBytes=64<<20;
}

// G2's handoff packet always contains an 800-byte kw_regs bank at offset 120.
// The live record pairs that packet with either the derived x64 AOT state (the
// existing format) or the ARM64 register bank itself. The ARM64 VM has no AOT state.
internal readonly record struct CpuAbi(uint Machine,int StateBytes)
{
    internal const uint Amd64=62,Arm64=183,MinRamMiB=48,MaxRamMiB=8192;
    internal const int Amd64StateBytes=832,RegisterBytes=800,PacketBytes=1624;
    internal const int Version=1,Pgd=8,Serial=16,Budget=24,Count=32,Features=40,Pending=48,
        Origin=56,First=64,End=72,Zero=80,Deadline=88,Registers=120;
    internal bool IsAmd64=>Machine==Amd64;
    internal static bool TryGet(uint machine,out CpuAbi abi){
        int bytes=machine switch{Amd64=>Amd64StateBytes,Arm64=>RegisterBytes,_=>0};
        abi=new(machine,bytes);return bytes!=0;
    }
    internal bool MatchesLive(ulong stateBytes,ulong packetBytes)=>stateBytes==(uint)StateBytes&&packetBytes==PacketBytes;
    // Preserve the reader's older x64 execution packet variants. Hot snapshots
    // and ARM64 in this worker use only the complete, current packet.
    internal bool AcceptsPacket(int size)=>size==PacketBytes||IsAmd64&&size is 920 or 1184 or 1336;
}

internal readonly record struct RamWindow(ulong Origin,ulong First,ulong End)
{
    internal const int PageSize=4096;
    internal bool IsValid=>Origin!=0&&First!=0&&First<End&&End<=((ulong)CpuAbi.MaxRamMiB<<20)&&
        ((Origin|First|End)&(PageSize-1))==0&&End<=(ulong)long.MaxValue&&Origin<=(ulong)long.MaxValue-End;
    internal bool Contains(ulong start,ulong length)=>start>=First&&start<=End&&length<=End-start;
    internal bool HasZeroPage(ulong zero)=>First>=PageSize&&zero<=First-PageSize&&zero%PageSize==0;
}

internal sealed class HotRamMeta
{
    internal ulong RamBytes,HeapOrigin,RamFirst,RamEnd,RamZero,LargePageBytes,ReservedSize,DmaEpoch;
    internal uint LargePagesActive,ReservedRam,PageSize,Machine,Cpus,StateBytes,PacketBytes;
    internal RamWindow Window=>new(HeapOrigin,RamFirst,RamEnd);
}

internal sealed class HotVcpuState
{
    internal const uint FlagParked=1,FlagValid=2;
    internal uint VcpuId,Flags;
    internal byte[] State=[],Packet=[];
}

internal sealed class HotRing
{
    internal ulong Desc,Avail,Done;
    internal uint N,Index,Ready,Flags;
    internal ushort Next,Used;
}

internal sealed class HotDeviceState
{
    internal uint Slot,DeviceId,Status,Irq,Cols,Rows;
    internal uint Fs,Ds,Sel,Low,High;
    internal ulong Completions,Rejects,Resets;
    internal readonly ulong[] Metrics=new ulong[8];
    internal readonly List<HotRing> Rings=[];
}

internal sealed class HotSnapshotData
{
    internal uint Flags,Machine,Cpus,RamMib,StateBytes,PacketBytes;
    internal ulong ForkTag;
    internal HotRamMeta Ram=new();
    internal readonly List<HotVcpuState> Vcpus=[];
    internal readonly List<HotDeviceState> Devices=[];
}

// Serializable binary snapshot: architecture-specific state and common handoff
// packet per vCPU, RAM metadata, and device state. Restoring execution uses the
// matching Linux KW_PARK continuation in kernel/RAM, not a saved host stack,
// JIT pointer, or a replay of these boundary packets.
internal static class HotSnapshot
{
    internal const uint FormatVersion=2;
    internal const int HeaderBytes=64,RamMetaBytes=128,VcpuHeaderBytes=16,DeviceHeaderBytes=136,RingBytes=48,TrailerBytes=32;
    internal const int PageSize=RamWindow.PageSize;
    internal const uint FlagBoundary=1,FlagFork=2,FlagRequested=4;
    internal const int MaxCpus=8,MaxDevices=16,MaxRings=8,MaxQueues=8;
    internal static ReadOnlySpan<byte> Magic=>"CHRXHOT\0"u8;

    static string? RamError(HotSnapshotData d){
        var r=d.Ram;
        if(r.PageSize!=PageSize||r.Machine!=d.Machine||r.Cpus!=d.Cpus||r.StateBytes!=d.StateBytes||r.PacketBytes!=d.PacketBytes)return "shape";
        if(r.RamEnd!=((ulong)d.RamMib<<20)||!r.Window.IsValid||r.RamBytes!=r.RamEnd-r.RamFirst)return "range";
        if(!r.Window.HasZeroPage(r.RamZero))return "zero";
        return null;
    }
    static bool ValidVcpuPayload(CpuAbi abi,HotRamMeta ram,HotVcpuState v){
        if(abi.IsAmd64)return true; // AMD64 v2 payloads remain opaque to the codec.
        var packet=v.Packet.AsSpan();
        if(v.Flags!=(HotVcpuState.FlagParked|HotVcpuState.FlagValid)||
           BinaryPrimitives.ReadUInt32LittleEndian(packet)!=CpuAbi.Version||
           BinaryPrimitives.ReadUInt32LittleEndian(packet[4..])!=CpuAbi.PacketBytes)return false;
        ulong pgd=BinaryPrimitives.ReadUInt64LittleEndian(packet[CpuAbi.Pgd..]);
        return (pgd==0||(pgd%PageSize==0&&ram.Window.Contains(pgd,PageSize)))&&
            BinaryPrimitives.ReadUInt64LittleEndian(packet[CpuAbi.Origin..])==ram.HeapOrigin&&
            BinaryPrimitives.ReadUInt64LittleEndian(packet[CpuAbi.First..])==ram.RamFirst&&
            BinaryPrimitives.ReadUInt64LittleEndian(packet[CpuAbi.End..])==ram.RamEnd&&
            BinaryPrimitives.ReadUInt64LittleEndian(packet[CpuAbi.Zero..])==ram.RamZero&&
            packet.Slice(CpuAbi.Registers,CpuAbi.RegisterBytes).SequenceEqual(v.State);
    }
    static bool KnownDevice(uint id)=>id is 1u or 2u or 3u or 9u or 19u;
    static void CheckRing(HotRing ring,ref uint readyMask){
        if(ring.Index>=MaxQueues||ring.Ready>1u||ring.Flags!=0||ring.N>128u)throw new InvalidDataException("hot ring shape");
        if(ring.Ready!=1u)return;
        if(ring.N==0u||(ring.N&(ring.N-1))!=0u||ring.Desc%16!=0||ring.Avail%2!=0||ring.Done%4!=0)throw new InvalidDataException("hot ring geometry");
        if((readyMask>>(int)ring.Index&1)!=0)throw new InvalidDataException("hot ring index");
        readyMask|=1u<<(int)ring.Index;
    }

    internal static byte[] Serialize(HotSnapshotData d){
        if(!CpuAbi.TryGet(d.Machine,out var abi)||!abi.MatchesLive(d.StateBytes,d.PacketBytes)||
           d.Cpus is <1 or >MaxCpus||d.Vcpus.Count!=(int)d.Cpus||d.Devices.Count>MaxDevices||
           d.RamMib is <CpuAbi.MinRamMiB or >CpuAbi.MaxRamMiB||
           (d.Flags&~(FlagBoundary|FlagFork|FlagRequested))!=0||(!abi.IsAmd64&&(d.Flags&FlagBoundary)==0))
            throw new InvalidDataException("hot snapshot shape");
        if(RamError(d) is {} ramError)throw new InvalidDataException("hot ram "+ramError);
        uint cpuMask=0;
        foreach(var v in d.Vcpus){
            if(v.VcpuId>=d.Cpus||(cpuMask>>(int)v.VcpuId&1)!=0||(v.Flags&~(HotVcpuState.FlagParked|HotVcpuState.FlagValid))!=0)throw new InvalidDataException("hot vcpu shape");
            cpuMask|=1u<<(int)v.VcpuId;
            if(!abi.MatchesLive((uint)v.State.Length,(uint)v.Packet.Length))throw new InvalidDataException("hot vcpu shape");
            if(!ValidVcpuPayload(abi,d.Ram,v))throw new InvalidDataException("hot vcpu abi");
        }
        if(cpuMask!=((1u<<(int)d.Cpus)-1u))throw new InvalidDataException("hot vcpu set");
        uint slots=0;
        foreach(var dev in d.Devices){
            if(dev.Slot>=MaxDevices||(slots>>(int)dev.Slot&1)!=0)throw new InvalidDataException("hot device slot");
            slots|=1u<<(int)dev.Slot;
            if(!KnownDevice(dev.DeviceId))throw new InvalidDataException("hot device id");
            if(dev.Rings.Count>MaxRings)throw new InvalidDataException("hot rings");
            uint readyMask=0;foreach(var ring in dev.Rings)CheckRing(ring,ref readyMask);
        }
        long size=HeaderBytes+RamMetaBytes+4L;
        foreach(var v in d.Vcpus)size+=VcpuHeaderBytes+v.State.Length+v.Packet.Length;
        foreach(var dev in d.Devices)size+=DeviceHeaderBytes+dev.Rings.Count*RingBytes;
        size+=TrailerBytes;
        if(size>LiveWire.MaxSnapshotBytes)throw new InvalidDataException("hot snapshot too large");
        byte[] b=new byte[size];int pos=0;
        Magic.CopyTo(b);pos+=8;
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(pos),FormatVersion);pos+=4;
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(pos),HeaderBytes);pos+=4;
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(pos),(uint)size);pos+=4;
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(pos),d.Flags);pos+=4;
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(pos),d.Machine);pos+=4;
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(pos),d.Cpus);pos+=4;
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(pos),d.RamMib);pos+=4;
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(pos),d.StateBytes);pos+=4;
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(pos),d.PacketBytes);pos+=4;
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(pos),(uint)d.Devices.Count);pos+=4;
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(pos),d.ForkTag);pos+=8;
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(pos),0UL);pos+=8;
        var r=d.Ram;
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(pos),r.RamBytes);pos+=8;
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(pos),r.HeapOrigin);pos+=8;
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(pos),r.RamFirst);pos+=8;
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(pos),r.RamEnd);pos+=8;
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(pos),r.RamZero);pos+=8;
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(pos),r.LargePageBytes);pos+=8;
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(pos),r.ReservedSize);pos+=8;
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(pos),r.DmaEpoch);pos+=8;
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(pos),r.LargePagesActive);pos+=4;
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(pos),r.ReservedRam);pos+=4;
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(pos),r.PageSize);pos+=4;
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(pos),r.Machine);pos+=4;
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(pos),r.Cpus);pos+=4;
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(pos),r.StateBytes);pos+=4;
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(pos),r.PacketBytes);pos+=4;
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(pos),0u);pos+=4;
        pos+=32; // four reserved u64 words keep the section length fixed at 128 bytes
        foreach(var v in d.Vcpus){
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(pos),v.VcpuId);pos+=4;
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(pos),v.Flags);pos+=4;
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(pos),(uint)v.State.Length);pos+=4;
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(pos),(uint)v.Packet.Length);pos+=4;
            v.State.CopyTo(b,pos);pos+=v.State.Length;
            v.Packet.CopyTo(b,pos);pos+=v.Packet.Length;
        }
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(pos),(uint)d.Devices.Count);pos+=4;
        foreach(var dev in d.Devices){
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(pos),dev.Slot);pos+=4;
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(pos),dev.DeviceId);pos+=4;
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(pos),dev.Status);pos+=4;
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(pos),dev.Irq);pos+=4;
            BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(pos),dev.Completions);pos+=8;
            BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(pos),dev.Rejects);pos+=8;
            BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(pos),dev.Resets);pos+=8;
            for(int i=0;i<8;i++){BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(pos),dev.Metrics[i]);pos+=8;}
            BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(pos),(ushort)dev.Cols);pos+=2;
            BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(pos),(ushort)dev.Rows);pos+=2;
            BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(pos),(ushort)dev.Rings.Count);pos+=2;
            BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(pos),0);pos+=2;
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(pos),dev.Fs);pos+=4;
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(pos),dev.Ds);pos+=4;
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(pos),dev.Sel);pos+=4;
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(pos),dev.Low);pos+=4;
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(pos),dev.High);pos+=4;
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(pos),0);pos+=4;
            foreach(var ring in dev.Rings){
                BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(pos),ring.Desc);pos+=8;
                BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(pos),ring.Avail);pos+=8;
                BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(pos),ring.Done);pos+=8;
                BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(pos),ring.N);pos+=4;
                BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(pos),ring.Index);pos+=4;
                BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(pos),ring.Next);pos+=2;
                BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(pos),ring.Used);pos+=2;
                BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(pos),ring.Ready);pos+=4;
                BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(pos),ring.Flags);pos+=4;
                BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(pos),0);pos+=4;
            }
        }
        if(pos!=b.Length-TrailerBytes)throw new InvalidDataException("hot snapshot size mismatch");
        byte[] digest=SHA256.HashData(b.AsSpan(0,pos));
        digest.CopyTo(b,pos);
        return b;
    }

    internal static bool TryParse(ReadOnlySpan<byte> b,out HotSnapshotData data,out string error){
        data=new HotSnapshotData();error="";
        if(b.Length>LiveWire.MaxSnapshotBytes||b.Length<HeaderBytes+RamMetaBytes+4+TrailerBytes){error="short";return false;}
        if(!b[..8].SequenceEqual(Magic)){error="magic";return false;}
        if(BinaryPrimitives.ReadUInt32LittleEndian(b[8..])!=FormatVersion){error="version";return false;}
        if(BinaryPrimitives.ReadUInt32LittleEndian(b[12..])!=HeaderBytes){error="header";return false;}
        if(BinaryPrimitives.ReadUInt32LittleEndian(b[16..])!=(uint)b.Length){error="length";return false;}
        uint flags=BinaryPrimitives.ReadUInt32LittleEndian(b[20..]);
        if((flags&~(FlagBoundary|FlagFork|FlagRequested))!=0){error="flags";return false;}
        uint machine=BinaryPrimitives.ReadUInt32LittleEndian(b[24..]);
        uint cpus=BinaryPrimitives.ReadUInt32LittleEndian(b[28..]);
        uint ramMib=BinaryPrimitives.ReadUInt32LittleEndian(b[32..]);
        uint stateBytes=BinaryPrimitives.ReadUInt32LittleEndian(b[36..]);
        uint pktBytes=BinaryPrimitives.ReadUInt32LittleEndian(b[40..]);
        uint devCount=BinaryPrimitives.ReadUInt32LittleEndian(b[44..]);
        if(!CpuAbi.TryGet(machine,out var abi)){error="machine";return false;}
        if(cpus is <1 or >MaxCpus){error="cpus";return false;}
        if(ramMib is <CpuAbi.MinRamMiB or >CpuAbi.MaxRamMiB){error="ram";return false;}
        if(!abi.MatchesLive(stateBytes,pktBytes)){error="abi";return false;}
        if(!abi.IsAmd64&&(flags&FlagBoundary)==0){error="flags";return false;}
        if(devCount>MaxDevices){error="devices";return false;}
        if(BinaryPrimitives.ReadUInt64LittleEndian(b[56..])!=0){error="reserved";return false;}
        if(!SHA256.HashData(b[..^TrailerBytes]).AsSpan().SequenceEqual(b[^TrailerBytes..])){error="checksum";return false;}
        data.Flags=flags;data.Machine=machine;data.Cpus=cpus;data.RamMib=ramMib;data.StateBytes=stateBytes;data.PacketBytes=pktBytes;
        data.ForkTag=BinaryPrimitives.ReadUInt64LittleEndian(b[48..]);
        int pos=HeaderBytes;
        var r=data.Ram;
        r.RamBytes=BinaryPrimitives.ReadUInt64LittleEndian(b[pos..]);pos+=8;
        r.HeapOrigin=BinaryPrimitives.ReadUInt64LittleEndian(b[pos..]);pos+=8;
        r.RamFirst=BinaryPrimitives.ReadUInt64LittleEndian(b[pos..]);pos+=8;
        r.RamEnd=BinaryPrimitives.ReadUInt64LittleEndian(b[pos..]);pos+=8;
        r.RamZero=BinaryPrimitives.ReadUInt64LittleEndian(b[pos..]);pos+=8;
        r.LargePageBytes=BinaryPrimitives.ReadUInt64LittleEndian(b[pos..]);pos+=8;
        r.ReservedSize=BinaryPrimitives.ReadUInt64LittleEndian(b[pos..]);pos+=8;
        r.DmaEpoch=BinaryPrimitives.ReadUInt64LittleEndian(b[pos..]);pos+=8;
        r.LargePagesActive=BinaryPrimitives.ReadUInt32LittleEndian(b[pos..]);pos+=4;
        r.ReservedRam=BinaryPrimitives.ReadUInt32LittleEndian(b[pos..]);pos+=4;
        r.PageSize=BinaryPrimitives.ReadUInt32LittleEndian(b[pos..]);pos+=4;
        r.Machine=BinaryPrimitives.ReadUInt32LittleEndian(b[pos..]);pos+=4;
        r.Cpus=BinaryPrimitives.ReadUInt32LittleEndian(b[pos..]);pos+=4;
        r.StateBytes=BinaryPrimitives.ReadUInt32LittleEndian(b[pos..]);pos+=4;
        r.PacketBytes=BinaryPrimitives.ReadUInt32LittleEndian(b[pos..]);pos+=4;
        if(BinaryPrimitives.ReadUInt32LittleEndian(b[pos..])!=0){error="ram-reserved";return false;}pos+=4;
        for(int i=0;i<4;i++){if(BinaryPrimitives.ReadUInt64LittleEndian(b[pos..])!=0){error="ram-reserved";return false;}pos+=8;}
        if(RamError(data) is {} ramError){error="ram-"+ramError;return false;}
        uint cpuMask=0;
        for(uint i=0;i<cpus;i++){
            if(pos+VcpuHeaderBytes>b.Length-TrailerBytes){error="vcpu-truncated";return false;}
            var v=new HotVcpuState{
                VcpuId=BinaryPrimitives.ReadUInt32LittleEndian(b[pos..]),
                Flags=BinaryPrimitives.ReadUInt32LittleEndian(b[(pos+4)..])};
            uint sb=BinaryPrimitives.ReadUInt32LittleEndian(b[(pos+8)..]);
            uint pb=BinaryPrimitives.ReadUInt32LittleEndian(b[(pos+12)..]);
            pos+=VcpuHeaderBytes;
            if(v.VcpuId>=cpus||(cpuMask>>(int)v.VcpuId&1)!=0||!abi.MatchesLive(sb,pb)||(v.Flags&~(HotVcpuState.FlagParked|HotVcpuState.FlagValid))!=0){error="vcpu-shape";return false;}
            cpuMask|=1u<<(int)v.VcpuId;
            if(pos+(int)sb+(int)pb>b.Length-TrailerBytes){error="vcpu-truncated";return false;}
            v.State=b.Slice(pos,(int)sb).ToArray();pos+=(int)sb;
            v.Packet=b.Slice(pos,(int)pb).ToArray();pos+=(int)pb;
            if(!ValidVcpuPayload(abi,r,v)){error="vcpu-abi";return false;}
            data.Vcpus.Add(v);
        }
        if(cpuMask!=((1u<<(int)cpus)-1u)){error="vcpu-missing";return false;}
        if(pos+4>b.Length-TrailerBytes){error="device-truncated";return false;}
        uint tableCount=BinaryPrimitives.ReadUInt32LittleEndian(b[pos..]);pos+=4;
        if(tableCount!=devCount){error="device-count";return false;}
        uint slotMask=0;
        for(uint i=0;i<devCount;i++){
            if(pos+DeviceHeaderBytes>b.Length-TrailerBytes){error="device-truncated";return false;}
            var dev=new HotDeviceState{
                Slot=BinaryPrimitives.ReadUInt32LittleEndian(b[pos..]),
                DeviceId=BinaryPrimitives.ReadUInt32LittleEndian(b[(pos+4)..]),
                Status=BinaryPrimitives.ReadUInt32LittleEndian(b[(pos+8)..]),
                Irq=BinaryPrimitives.ReadUInt32LittleEndian(b[(pos+12)..]),
                Completions=BinaryPrimitives.ReadUInt64LittleEndian(b[(pos+16)..]),
                Rejects=BinaryPrimitives.ReadUInt64LittleEndian(b[(pos+24)..]),
                Resets=BinaryPrimitives.ReadUInt64LittleEndian(b[(pos+32)..])};
            pos+=40;
            for(int k=0;k<8;k++){dev.Metrics[k]=BinaryPrimitives.ReadUInt64LittleEndian(b[pos..]);pos+=8;}
            dev.Cols=BinaryPrimitives.ReadUInt16LittleEndian(b[pos..]);pos+=2;
            dev.Rows=BinaryPrimitives.ReadUInt16LittleEndian(b[(pos)..]);pos+=2;
            int rings=BinaryPrimitives.ReadUInt16LittleEndian(b[pos..]);pos+=2;
            if(BinaryPrimitives.ReadUInt16LittleEndian(b[pos..])!=0){error="device-reserved";return false;}pos+=2;
            dev.Fs=BinaryPrimitives.ReadUInt32LittleEndian(b[pos..]);pos+=4;
            dev.Ds=BinaryPrimitives.ReadUInt32LittleEndian(b[pos..]);pos+=4;
            dev.Sel=BinaryPrimitives.ReadUInt32LittleEndian(b[pos..]);pos+=4;
            dev.Low=BinaryPrimitives.ReadUInt32LittleEndian(b[pos..]);pos+=4;
            dev.High=BinaryPrimitives.ReadUInt32LittleEndian(b[pos..]);pos+=4;
            if(BinaryPrimitives.ReadUInt32LittleEndian(b[pos..])!=0){error="device-reserved";return false;}pos+=4;
            if(dev.Slot>=MaxDevices||(slotMask>>(int)dev.Slot&1)!=0){error="device-slot";return false;}
            slotMask|=1u<<(int)dev.Slot;
            if(!KnownDevice(dev.DeviceId)){error="device-id";return false;}
            if((dev.Status&~0xcful)!=0||(dev.Status&2)!=0&&(dev.Status&1)==0||(dev.Status&4)!=0&&(dev.Status&8)==0||(dev.Irq&~3u)!=0){error="device-state";return false;}
            if(rings>MaxRings){error="rings";return false;}
            if(pos+rings*RingBytes>b.Length-TrailerBytes){error="ring-truncated";return false;}
            uint readyMask=0;
            for(int k=0;k<rings;k++){
                var ring=new HotRing{
                    Desc=BinaryPrimitives.ReadUInt64LittleEndian(b[pos..]),
                    Avail=BinaryPrimitives.ReadUInt64LittleEndian(b[(pos+8)..]),
                    Done=BinaryPrimitives.ReadUInt64LittleEndian(b[(pos+16)..]),
                    N=BinaryPrimitives.ReadUInt32LittleEndian(b[(pos+24)..]),
                    Index=BinaryPrimitives.ReadUInt32LittleEndian(b[(pos+28)..]),
                    Next=BinaryPrimitives.ReadUInt16LittleEndian(b[(pos+32)..]),
                    Used=BinaryPrimitives.ReadUInt16LittleEndian(b[(pos+34)..]),
                    Ready=BinaryPrimitives.ReadUInt32LittleEndian(b[(pos+36)..]),
                    Flags=BinaryPrimitives.ReadUInt32LittleEndian(b[(pos+40)..])};
                if(BinaryPrimitives.ReadUInt32LittleEndian(b[(pos+44)..])!=0){error="ring-reserved";return false;}
                pos+=RingBytes;
                if(ring.Index>=MaxQueues||ring.Ready>1u||ring.Flags!=0||ring.N>128u){error="ring-shape";return false;}
                if(ring.Ready==1u){
                    if(ring.N==0u||(ring.N&(ring.N-1))!=0u||ring.Desc%16!=0||ring.Avail%2!=0||ring.Done%4!=0){error="ring-geometry";return false;}
                    if((readyMask>>(int)ring.Index&1)!=0){error="ring-index";return false;}
                    readyMask|=1u<<(int)ring.Index;
                }
                dev.Rings.Add(ring);
            }
            data.Devices.Add(dev);
        }
        if(pos!=b.Length-TrailerBytes){error="trailing";return false;}
        return true;
    }
}
