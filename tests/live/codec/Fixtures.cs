// SPDX-License-Identifier: GPL-2.0-or-later
using Chrix.Devices;
using static HotCodec.Tests.Harness;

namespace HotCodec.Tests;

// Models shaped like the ones the native capture path builds (shim-device.c g3_hot_ram_meta):
//   HeapOrigin = host VA of guest PA 0, RamFirst/RamEnd = aperture [first,end) measured from PA 0,
//   RamBytes = RamEnd-RamFirst, RamZero = PA of the shared zero page below the RAM window,
//   LargePageBytes/ReservedSize/DmaEpoch = large-page size, reserved arena size, DMA write epoch.
// Capture() only succeeds when RamFirst+RamBytes==RamEnd and RamEnd==ramMib<<20, so every
// fixture keeps both identities and puts the zero page below the RAM window.
internal static class Fixtures
{
    internal const ulong HeapBase=0x0000_02A4_1B00_0000;   // host VA of guest PA 0, above 4 GiB
    internal const ulong Epoch=0x0000_0001_0000_0007;      // non-zero upper word
    internal const ulong LargePageSize=0x20_0000;          // 2 MiB large page

    internal static ulong RamFirst(uint ramMib)=>(ulong)ramMib<<17;      // 1/8 of the aperture stays unbacked
    internal static ulong RamEnd(uint ramMib)=>(ulong)ramMib<<20;
    internal static ulong RamBytes(uint ramMib)=>RamEnd(ramMib)-RamFirst(ramMib);

    internal static HotRamMeta Ram(uint machine,uint cpus,uint ramMib)=>new(){
        RamBytes=RamBytes(ramMib),HeapOrigin=HeapBase,RamFirst=RamFirst(ramMib),RamEnd=RamEnd(ramMib),RamZero=0x1000,
        LargePageBytes=LargePageSize,ReservedSize=(ulong)ramMib<<19,DmaEpoch=Epoch,
        LargePagesActive=(uint)(RamBytes(ramMib)/LargePageSize),ReservedRam=1,
        PageSize=HotSnapshot.PageSize,Machine=machine,Cpus=cpus,
        StateBytes=(uint)(machine==183?Layout.ArmRegs:Layout.AotState),PacketBytes=Layout.Packet};

    internal static HotSnapshotData Snapshot(uint cpus,uint ramMib=48,uint machine=62,uint flags=HotSnapshot.FlagBoundary,ulong forkTag=0)
    {
        var ram=Ram(machine,cpus,ramMib);
        var d=new HotSnapshotData{Flags=flags,Machine=machine,Cpus=cpus,RamMib=ramMib,ForkTag=forkTag,
            StateBytes=ram.StateBytes,PacketBytes=ram.PacketBytes,Ram=ram};
        for(uint v=0;v<cpus;v++)d.Vcpus.Add(Vcpu(v,ram));
        return d;
    }

    // AMD64 v2 stores an opaque boundary pair. ARM64 stores the exact kw_regs
    // bank from a real-shaped G2 packet; idle secondaries may have no user root.
    static HotVcpuState Vcpu(uint id,HotRamMeta ram){
        byte[] state=Noise((int)ram.StateBytes,unchecked((int)(id*104729+11)));
        byte[] packet;
        if(ram.Machine==183){
            packet=new byte[Layout.Packet];
            Bytes.W32(packet,0,1);Bytes.W32(packet,4,Layout.Packet);
            Bytes.W64(packet,8,id!=0?0:ram.RamEnd-4096);
            Bytes.W64(packet,56,ram.HeapOrigin);Bytes.W64(packet,64,ram.RamFirst);
            Bytes.W64(packet,72,ram.RamEnd);Bytes.W64(packet,80,ram.RamZero);
            state.CopyTo(packet,Layout.PacketRegs);
        }else packet=Noise(Layout.Packet,unchecked((int)(id*15485863+7)));
        return new HotVcpuState{VcpuId=id,Flags=HotVcpuState.FlagValid|HotVcpuState.FlagParked,State=state,Packet=packet};
    }

    static byte[] Noise(int n,int seed){byte[] b=new byte[n];new Random(seed).NextBytes(b);return b;}

    // A ready split-virtqueue: Desc 16-aligned, Avail even, Done 4-aligned; the cursor keeps a
    // page gap so the three tables of neighbouring queues never overlap.
    internal static HotRing Ring(ref ulong cursor,uint index,uint n,ushort next,ushort used)
    {
        ulong desc=cursor,avail=desc+n*16UL,done=(avail+6+n*2UL+3UL)&~3UL;
        cursor=(done+6+n*8UL+0x1000UL+15UL)&~15UL;
        return new HotRing{Index=index,N=n,Desc=desc,Avail=avail,Done=done,Next=next,Used=used,Ready=1,Flags=0};
    }
    // A queue the driver never set up: ExportHotQueueState emits index and Ready=0 with a zero body.
    internal static HotRing Virgin(uint index)=>new(){Index=index};

    internal static HotDeviceState Device(uint slot,uint id,uint status,uint irq)=>new(){Slot=slot,DeviceId=id,Status=status,Irq=irq};

    // Device ids and queue counts come from the managed device classes:
    // 1 Ethernet (2 queues), 2 Block (1), 3 Console (2), 9 NineP (1), 19 Vsock (3).
    internal static HotDeviceState Ethernet(uint slot,ref ulong cursor)
    {
        var d=Device(slot,1,15,1);   // ACK|DRIVER|DRIVER_OK|FEATURES_OK, irq line 1
        d.Completions=0x1_0000_0001;d.Rejects=2;d.Resets=1;
        d.Metrics[0]=0x1000_0000_0000_1111;d.Metrics[1]=0x2000_0000_0000_2222;
        d.Metrics[2]=0x3000_0000_0000_3333;d.Metrics[3]=0x4000_0000_0000_4444;
        d.Rings.Add(Ring(ref cursor,0,128,17,17));   // receive
        d.Rings.Add(Ring(ref cursor,1,64,5,5));      // transmit
        return d;
    }
    internal static HotDeviceState Block(uint slot,ref ulong cursor)
    {
        var d=Device(slot,2,15,2);
        d.Completions=0xABCD_0000_0001;d.Rejects=0x8000_0000_0000_0001;d.Resets=0x0000_0001_0000_0000;
        for(int i=0;i<8;i++)d.Metrics[i]=unchecked(((ulong)(i+1)<<56)|(ulong)(0x0101_0101u*(uint)(i+1)));
        d.Rings.Add(Ring(ref cursor,0,32,9,9));
        return d;
    }
    internal static HotDeviceState Console(uint slot)
    {
        var d=Device(slot,3,3,3);    // ACK|DRIVER only: the driver never finished queue setup
        d.Cols=200;d.Rows=60;d.Completions=0x4000_0000_0000_0001;
        d.Metrics[0]=0x11;d.Metrics[1]=0x22;d.Metrics[2]=0x33;d.Metrics[3]=0x44;
        d.Rings.Add(Virgin(0));d.Rings.Add(Virgin(1));
        return d;
    }
    internal static HotDeviceState NineP(uint slot,ref ulong cursor)
    {
        var d=Device(slot,9,15,1);
        d.Completions=0x9000_0000_0000_0001;d.Metrics[0]=0x5_0000_0000;
        d.Rings.Add(Ring(ref cursor,0,64,0,0));       // configured, nothing submitted yet
        return d;
    }
    internal static HotDeviceState Vsock(uint slot,ref ulong cursor)
    {
        var d=Device(slot,19,15,2);
        d.Completions=0x1900_0000_0000_0001;d.Rejects=0x1900_0000_0000_0002;d.Resets=0x1900_0000_0000_0003;
        d.Metrics[0]=0x1900_0000_0000_0010;d.Metrics[1]=0x1900_0000_0000_0020;d.Metrics[2]=0x1900_0000_0000_0030;
        d.Rings.Add(Ring(ref cursor,0,64,21,21));d.Rings.Add(Ring(ref cursor,1,64,22,22));d.Rings.Add(Ring(ref cursor,2,16,0,0));
        return d;
    }

    // Ring tables start at the middle of the aperture, so an 8192 MiB machine puts every queue
    // address above 4 GiB while a 48 MiB machine keeps them inside its own window.
    internal static ulong Cursor(HotSnapshotData d)=>(ulong)d.RamMib<<19;

    internal static HotSnapshotData WithDevices(uint cpus,uint ramMib,uint machine=62)
    {
        var d=Snapshot(cpus,ramMib,machine);
        ulong cursor=Cursor(d);
        d.Devices.Add(Ethernet(0,ref cursor));
        d.Devices.Add(Block(1,ref cursor));
        d.Devices.Add(Console(2));
        d.Devices.Add(NineP(3,ref cursor));
        d.Devices.Add(Vsock(4,ref cursor));
        return d;
    }
    internal static HotSnapshotData HighMemory()=>WithDevices(8,8192);

    // Ceiling shape: MaxCpus vCPUs, MaxDevices slots, MaxRings queues per device.
    internal static HotSnapshotData MaxShape(uint ramMib=8192)
    {
        var d=Snapshot(8,ramMib);
        ulong cursor=Cursor(d);
        uint[] ids=[1,2,3,9,19];uint[] sizes=[16,32,64,128];
        for(uint slot=0;slot<HotSnapshot.MaxDevices;slot++){
            var dev=Device(slot,ids[slot%5],15,slot%4);
            dev.Completions=0x1000_0000_0000_0000UL|slot;dev.Rejects=slot;dev.Resets=slot;
            for(int i=0;i<8;i++)dev.Metrics[i]=unchecked(((ulong)(slot*8+(uint)i)<<48)|(ulong)(0x1111u*(uint)(i+1)));
            for(uint q=0;q<HotSnapshot.MaxRings;q++)dev.Rings.Add(Ring(ref cursor,q,sizes[(slot+q)%4],(ushort)(slot*8+q),(ushort)(slot*8+q)));
            d.Devices.Add(dev);
        }
        return d;
    }

    internal static int Size(HotSnapshotData d)
    {
        long size=Layout.Header+Layout.RamMeta+4;
        foreach(var v in d.Vcpus)size+=Layout.VcpuHead+v.State.Length+v.Packet.Length;
        foreach(var dev in d.Devices)size+=Layout.DevHead+dev.Rings.Count*Layout.RingHead;
        return (int)(size+Layout.Trailer);
    }

    // Field-by-field equality: every serialized field must come back unchanged.
    internal static void Same(HotSnapshotData a,HotSnapshotData b,string what)
    {
        Eq32(what+".flags",a.Flags,b.Flags);
        Eq32(what+".machine",a.Machine,b.Machine);
        Eq32(what+".cpus",a.Cpus,b.Cpus);
        Eq32(what+".ramMib",a.RamMib,b.RamMib);
        Eq32(what+".aotStateBytes",a.StateBytes,b.StateBytes);
        Eq32(what+".packetBytes",a.PacketBytes,b.PacketBytes);
        Eq64(what+".forkTag",a.ForkTag,b.ForkTag);
        SameRam(a.Ram,b.Ram,what+".ram");
        EqInt(what+".vcpuCount",a.Vcpus.Count,b.Vcpus.Count);
        for(int i=0;i<b.Vcpus.Count;i++)SameVcpu(a.Vcpus[i],b.Vcpus[i],$"{what}.vcpu{i}");
        EqInt(what+".deviceCount",a.Devices.Count,b.Devices.Count);
        for(int i=0;i<b.Devices.Count;i++)SameDevice(a.Devices[i],b.Devices[i],$"{what}.device{i}");
    }
    static void SameRam(HotRamMeta a,HotRamMeta b,string what)
    {
        Eq64(what+".ramBytes",a.RamBytes,b.RamBytes);
        Eq64(what+".heapOrigin",a.HeapOrigin,b.HeapOrigin);
        Eq64(what+".ramFirst",a.RamFirst,b.RamFirst);
        Eq64(what+".ramEnd",a.RamEnd,b.RamEnd);
        Eq64(what+".ramZero",a.RamZero,b.RamZero);
        Eq64(what+".largePageBytes",a.LargePageBytes,b.LargePageBytes);
        Eq64(what+".reservedSize",a.ReservedSize,b.ReservedSize);
        Eq64(what+".dmaEpoch",a.DmaEpoch,b.DmaEpoch);
        Eq32(what+".largePagesActive",a.LargePagesActive,b.LargePagesActive);
        Eq32(what+".reservedRam",a.ReservedRam,b.ReservedRam);
        Eq32(what+".pageSize",a.PageSize,b.PageSize);
        Eq32(what+".machine",a.Machine,b.Machine);
        Eq32(what+".cpus",a.Cpus,b.Cpus);
        Eq32(what+".aotStateBytes",a.StateBytes,b.StateBytes);
        Eq32(what+".packetBytes",a.PacketBytes,b.PacketBytes);
    }
    static void SameVcpu(HotVcpuState a,HotVcpuState b,string what)
    {
        Eq32(what+".vcpuId",a.VcpuId,b.VcpuId);
        Eq32(what+".flags",a.Flags,b.Flags);
        EqInt(what+".aotLength",a.State.Length,b.State.Length);
        EqInt(what+".packetLength",a.Packet.Length,b.Packet.Length);
        EqBytes(what+".aotState",a.State,b.State);
        EqBytes(what+".packet",a.Packet,b.Packet);
    }
    static void SameDevice(HotDeviceState a,HotDeviceState b,string what)
    {
        Eq32(what+".slot",a.Slot,b.Slot);
        Eq32(what+".deviceId",a.DeviceId,b.DeviceId);
        Eq32(what+".status",a.Status,b.Status);
        Eq32(what+".irq",a.Irq,b.Irq);
        Eq32(what+".cols",a.Cols,b.Cols);
        Eq32(what+".rows",a.Rows,b.Rows);
        Eq32(what+".fs",a.Fs,b.Fs);
        Eq32(what+".ds",a.Ds,b.Ds);
        Eq32(what+".sel",a.Sel,b.Sel);
        Eq32(what+".low",a.Low,b.Low);
        Eq32(what+".high",a.High,b.High);
        Eq64(what+".completions",a.Completions,b.Completions);
        Eq64(what+".rejects",a.Rejects,b.Rejects);
        Eq64(what+".resets",a.Resets,b.Resets);
        for(int i=0;i<8;i++)Eq64($"{what}.metric{i}",a.Metrics[i],b.Metrics[i]);
        EqInt(what+".ringCount",a.Rings.Count,b.Rings.Count);
        for(int i=0;i<b.Rings.Count;i++){
            var x=a.Rings[i];var y=b.Rings[i];string w=$"{what}.ring{i}";
            Eq64(w+".desc",x.Desc,y.Desc);Eq64(w+".avail",x.Avail,y.Avail);Eq64(w+".done",x.Done,y.Done);
            Eq32(w+".n",x.N,y.N);Eq32(w+".index",x.Index,y.Index);
            Eq32(w+".next",x.Next,y.Next);Eq32(w+".used",x.Used,y.Used);
            Eq32(w+".ready",x.Ready,y.Ready);Eq32(w+".flags",x.Flags,y.Flags);
        }
    }
}
