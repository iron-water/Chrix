// SPDX-License-Identifier: GPL-2.0-or-later
using System.Security.Cryptography;
using Chrix.Devices;
using static HotCodec.Tests.Harness;

namespace HotCodec.Tests;

// Codec regression for the hot snapshot record in native/g3/managed/HotState.cs. No worker,
// broker, native shim or guest: HotSnapshot.Serialize/TryParse are the whole subject.
internal static class Cases
{
    internal static int Run()
    {
        LayoutOffsets();
        RoundTrips();
        Arm64Abi();
        DeviceRings();
        DeviceBusCases.Run();
        Lengths();
        Digests();
        Duplicates();
        Topology();
        SerializeGuards();
        Properties();
        Console.WriteLine();
        foreach(string f in Failures)Console.WriteLine("  FAILED "+f);
        Console.WriteLine($"{(Failed==0?"PASS":"FAIL")} hot snapshot codec: {Passed} cases passed, {Failed} failed");
        return Failed==0?0:1;
    }

    // One 48 MiB / 1 vCPU / 5 device record used as the "known good" baseline.
    static byte[] Good()=>HotSnapshot.Serialize(Fixtures.WithDevices(1,48));

    // Full round trip: the record survives serialize -> parse unchanged, the size field and the
    // size formula agree, the trailer is SHA-256 over the payload, and re-encoding is canonical.
    static void Check(HotSnapshotData d)
    {
        byte[] blob=HotSnapshot.Serialize(d);
        EqInt("size field",(int)Bytes.U32(blob,Layout.H.Size),blob.Length);
        EqInt("size formula",blob.Length,Fixtures.Size(d));
        EqBytes("trailer",blob[(blob.Length-Layout.Trailer)..],SHA256.HashData(blob.AsSpan(0,blob.Length-Layout.Trailer)));
        var parsed=Accepted(blob,"round trip");
        Fixtures.Same(parsed,d,"round trip");
        EqBytes("canonical re-encode",HotSnapshot.Serialize(parsed),blob);
    }

    // Every offset in Layout is checked against a real blob, so a layout change cannot make the
    // topology cases below patch a harmless byte.
    static void LayoutOffsets()
    {
        Case("layout.offsets",()=>{
            var d=Fixtures.WithDevices(1,48);
            byte[] b=HotSnapshot.Serialize(d);
            int eth=Layout.DeviceAt(1),block=Layout.DeviceAt(1,2),console=Layout.DeviceAt(1,2,1),ninep=Layout.DeviceAt(1,2,1,2),vsock=Layout.DeviceAt(1,2,1,2,1);
            Eq32("eth slot",Bytes.U32(b,eth+Layout.D.Slot),0);
            Eq32("eth id",Bytes.U32(b,eth+Layout.D.DeviceId),1);
            Eq32("block id",Bytes.U32(b,block+Layout.D.DeviceId),2);
            Eq32("console rings",Bytes.U16(b,console+Layout.D.RingCount),2);
            Eq32("console cols",Bytes.U16(b,console+Layout.D.Cols),200);
            Eq32("ninep id",Bytes.U32(b,ninep+Layout.D.DeviceId),9);
            Eq32("vsock rings",Bytes.U16(b,vsock+Layout.D.RingCount),3);
            Eq32("vsock device id",Bytes.U32(b,vsock+Layout.D.DeviceId),19);
            Eq32("vcpu0 id",Bytes.U32(b,Layout.VcpuAt(0)+Layout.V.Id),0);
            Eq32("table count",Bytes.U32(b,Layout.DeviceTableAt(1)),5);
            EqInt("payload end",vsock+Layout.DevHead+3*Layout.RingHead,b.Length-Layout.Trailer);
            Eq32("ram page size",Bytes.U32(b,Layout.Header+Layout.R.PageSize),4096);
            Eq32("header device count",Bytes.U32(b,Layout.H.DeviceCount),5);
            Eq64("eth ring0 desc",Bytes.U64(b,Layout.RingAt(eth,0)+Layout.Q.Desc),d.Devices[0].Rings[0].Desc);
            Eq64("eth ring1 done",Bytes.U64(b,Layout.RingAt(eth,1)+Layout.Q.Done),d.Devices[0].Rings[1].Done);
            Eq32("eth ring0 ready",Bytes.U32(b,Layout.RingAt(eth,0)+Layout.Q.Ready),1);
            Eq32("vsock ring2 index",Bytes.U32(b,Layout.RingAt(vsock,2)+Layout.Q.Index),2);
            True(b.AsSpan(Layout.VcpuAt(0)+Layout.V.Packet,CpuAbi.PacketBytes).SequenceEqual(d.Vcpus[0].Packet),"vcpu packet offset");
            True(b.AsSpan(Layout.VcpuAt(0)+Layout.V.Aot,CpuAbi.Amd64StateBytes).SequenceEqual(d.Vcpus[0].State),"vcpu aot offset");
        });
    }

    static void RoundTrips()
    {
        foreach(uint cpus in new uint[]{1,2,8})Case($"roundtrip.cpus={cpus}",()=>Check(Fixtures.Snapshot(cpus)));
        Case("roundtrip.2cpu.devices",()=>Check(Fixtures.WithDevices(2,256)));
        Case("roundtrip.8cpu.devices",()=>Check(Fixtures.WithDevices(8,512)));
        Case("roundtrip.arm64.1536mib",()=>Check(Fixtures.WithDevices(2,1536,183)));
        Case("roundtrip.fork-flags",()=>Check(Fixtures.Snapshot(2,128,
            flags:HotSnapshot.FlagBoundary|HotSnapshot.FlagFork|HotSnapshot.FlagRequested,forkTag:0xCAFE_F00D_1234_5678)));
        Case("roundtrip.8192mib.high-address",()=>Check(Fixtures.HighMemory()));
        Case("roundtrip.8192mib.maxshape",()=>Check(Fixtures.MaxShape(8192)));
        Case("roundtrip.vcpu-file-order",()=>{
            // Coverage is by id mask, not by file order: the restore path only inspects the set.
            var d=Fixtures.Snapshot(4);
            d.Vcpus.Reverse();
            Check(d);
        });
        Case("roundtrip.parked-flags",()=>{
            var d=Fixtures.Snapshot(2);
            d.Vcpus[1].Flags=HotVcpuState.FlagValid;   // not parked
            Check(d);
        });
        Case("roundtrip.counter-widths",()=>{
            var d=Fixtures.WithDevices(1,48);
            var dev=d.Devices[1];
            True(dev.Completions>uint.MaxValue&&dev.Rejects>uint.MaxValue&&dev.Resets>uint.MaxValue,"fixture must exercise the upper halves");
            Check(d);
            var p=Accepted(HotSnapshot.Serialize(d),"counter widths");
            for(int i=0;i<8;i++)Eq64($"metric[{i}]",p.Devices[1].Metrics[i],dev.Metrics[i]);
        });
        Case("roundtrip.device-config-regs",()=>{
            var d=Fixtures.Snapshot(1,48);
            ulong cursor=Fixtures.Cursor(d);
            var dev=Fixtures.Device(0,2,15,2);
            dev.Fs=0x1000_0001;dev.Ds=0x2000_0002;dev.Sel=0x3000_0003;dev.Low=0x4000_0004;dev.High=0x5000_0005;
            dev.Cols=80;dev.Rows=24;dev.Rings.Add(Fixtures.Ring(ref cursor,0,16,3,3));
            d.Devices.Add(dev);
            Check(d);
            var p=Accepted(HotSnapshot.Serialize(d),"config regs");
            Eq32("fs",p.Devices[0].Fs,dev.Fs);Eq32("ds",p.Devices[0].Ds,dev.Ds);Eq32("sel",p.Devices[0].Sel,dev.Sel);
            Eq32("low",p.Devices[0].Low,dev.Low);Eq32("high",p.Devices[0].High,dev.High);
        });
        Case("roundtrip.status-mask-boundaries",()=>{
            // The codec's device-state rule accepts every bit of 0xcf, requires ACKNOWLEDGE for
            // DRIVER and FEATURES_OK for DRIVER_OK, and rejects anything above the mask.
            foreach(uint status in new uint[]{0,1,3,15,0x40,0x80,0xcf}){
                var d=Fixtures.Snapshot(1,48);
                ulong cursor=Fixtures.Cursor(d);
                var dev=Fixtures.Device(0,2,status,3);
                dev.Rings.Add(Fixtures.Ring(ref cursor,0,16,0,0));
                d.Devices.Add(dev);
                Eq32($"status {status}",Accepted(HotSnapshot.Serialize(d),$"status {status}").Devices[0].Status,status);
            }
            foreach(uint status in new uint[]{2,4,7,0xd0,0x100}){
                var d=Fixtures.Snapshot(1,48);
                ulong cursor=Fixtures.Cursor(d);
                var dev=Fixtures.Device(0,2,status,3);
                dev.Rings.Add(Fixtures.Ring(ref cursor,0,16,0,0));
                d.Devices.Add(dev);
                byte[] blob=HotSnapshot.Serialize(d);
                Bytes.W32(blob,Layout.DeviceAt(1)+Layout.D.Status,status);   // Serialize does not police status
                Refused(Bytes.Resign(blob),"device-state",$"status {status}");
            }
        });
    }

    static void Arm64Abi()
    {
        static byte[] Arm()=>HotSnapshot.Serialize(Fixtures.WithDevices(2,8192,183));
        Case("arm64.abi.4gib",()=>{
            var d=Fixtures.WithDevices(2,4096,183);
            Check(d);
            var b=HotSnapshot.Serialize(d);
            Eq32("machine",Bytes.U32(b,Layout.H.Machine),183);
            Eq32("unchanged format",Bytes.U32(b,Layout.H.Version),2);
            Eq32("state size",Bytes.U32(b,Layout.H.AotBytes),800);
            Eq32("packet size",Bytes.U32(b,Layout.H.PacketBytes),1624);
            Eq32("second vcpu",Bytes.U32(b,Layout.ArmVcpuAt(1)),1);
            int packet=Layout.ArmPacketAt(0);
            Eq64("one-past RAM end",Bytes.U64(b,packet+72),0x1_0000_0000);
            True(b.AsSpan(packet+120,800).SequenceEqual(d.Vcpus[0].State),"packet kw_regs must exactly match ARM state");
        });
        Case("arm64.abi.8gib.smp",()=>{
            var d=Fixtures.WithDevices(8,8192,183);Check(d);
            var b=HotSnapshot.Serialize(d);
            Eq64("high PGD",Bytes.U64(b,Layout.ArmPacketAt(0)+8),0x1_FFFF_F000);
            int countAt=Layout.ArmVcpuAt(8);
            Eq32("table count after 8 ARM banks",Bytes.U32(b,countAt),5);
            True(d.Devices[0].Rings[0].Desc>=0x1_0000_0000,"DMA tables above 4 GiB");
        });
        Case("arm64.abi.refuses-relabeled-x64",()=>{
            byte[] b=Good();
            Bytes.W32(b,Layout.H.Machine,183);Bytes.W32(b,Layout.Header+Layout.R.Machine,183);
            Refused(Bytes.Resign(b),"abi","x64 AOT is not ARM64 state");
        });
        Case("arm64.abi.refuses-header-prefix-only",()=>{
            byte[] b=Arm();Bytes.W32(b,Layout.H.PacketBytes,920);
            Refused(Bytes.Resign(b),"abi","120-byte header plus registers is not the full native packet");
        });
        Case("arm64.abi.refuses-no-boundary",()=>{
            byte[] b=Arm();Bytes.W32(b,Layout.H.Flags,0);
            Refused(Bytes.Resign(b),"flags","missing machine boundary");
            var d=Fixtures.Snapshot(1,48,183,flags:0);
            Throws(()=>HotSnapshot.Serialize(d),"hot snapshot shape","cannot emit ARM without boundary");
        });
        void RejectPacket(string name,Action<byte[]> edit)=>Case("arm64.abi."+name,()=>{
            byte[] b=Arm();edit(b);Refused(Bytes.Resign(b),"vcpu-abi",name);
        });
        int p=Layout.ArmPacketAt(0);
        RejectPacket("packet-version",b=>Bytes.W32(b,p,2));
        RejectPacket("packet-size",b=>Bytes.W32(b,p+4,920));
        RejectPacket("missing-park",b=>Bytes.W32(b,Layout.ArmVcpuAt(1)+Layout.V.Flags,HotVcpuState.FlagValid));
        RejectPacket("register-mismatch",b=>b[p+120+799]^=1);
        RejectPacket("host-origin-mismatch",b=>Bytes.W64(b,p+56,Fixtures.HeapBase+(1UL<<32)));
        RejectPacket("truncated-aperture",b=>Bytes.W64(b,p+72,(uint)Fixtures.RamEnd(8192)));
        RejectPacket("pgd-at-end",b=>Bytes.W64(b,p+8,Fixtures.RamEnd(8192)));
        RejectPacket("pgd-wrap",b=>Bytes.W64(b,p+8,ulong.MaxValue-4095));
        Case("arm64.abi.refuses-wrapping-host-range",()=>{
            byte[] b=Arm();Bytes.W64(b,Layout.Header+Layout.R.HeapOrigin,ulong.MaxValue-4095);
            Refused(Bytes.Resign(b),"ram-range","host base + guest end must not overflow");
            var d=Fixtures.Snapshot(1,8192,183);
            d.Ram.HeapOrigin=(ulong)long.MaxValue-4095;
            Throws(()=>HotSnapshot.Serialize(d),"hot ram range","host address bound");
        });
        Case("arm64.abi.refuses-inconsistent-state-on-encode",()=>{
            var d=Fixtures.Snapshot(1,48,183);
            d.Vcpus[0].State[0]^=1;
            Throws(()=>HotSnapshot.Serialize(d),"hot vcpu abi","ARM state must come from the same packet");
        });
        Case("arm64.abi.aperture-checks-full-width",()=>{
            var w=new RamWindow(Fixtures.HeapBase,0x1_0000_0000,0x2_0000_0000);
            True(w.IsValid&&w.Contains(0x1_FFFF_F000,4096),"last complete page above 4 GiB");
            True(!w.Contains(0xFFFF_F000,4096)&&!w.Contains(0x1_FFFF_F000,4097),"below first or past end");
            True(!w.Contains(ulong.MaxValue-4095,4096)&&!w.Contains(w.First,ulong.MaxValue),"overflow must not enter the aperture");
        });
    }

    static void DeviceRings()
    {
        Case("rings.virgin-queues",()=>{
            var d=Fixtures.WithDevices(1,48);
            Eq32("console status",d.Devices[2].Status,3);   // ACK|DRIVER: setup never completed
            var p=Accepted(HotSnapshot.Serialize(d),"virgin queues");
            foreach(var ring in p.Devices[2].Rings){
                Eq32("ready",ring.Ready,0);Eq32("n",ring.N,0);Eq32("next",ring.Next,0);Eq32("used",ring.Used,0);
                Eq32("flags",ring.Flags,0);Eq64("desc",ring.Desc,0);Eq64("avail",ring.Avail,0);Eq64("done",ring.Done,0);
            }
        });
        Case("rings.ready-geometry",()=>{
            var p=Accepted(Good(),"ring geometry");
            int ready=0;
            foreach(var dev in p.Devices)foreach(var ring in dev.Rings){
                if(ring.Ready!=1u)continue;
                ready++;
                True(ring.N is >0 and <=128&&(ring.N&(ring.N-1))==0,$"device {dev.Slot} queue {ring.Index}: n={ring.N} is not a power of two");
                Eq64($"device {dev.Slot} queue {ring.Index} desc alignment",ring.Desc%16,0);
                Eq64($"device {dev.Slot} queue {ring.Index} avail alignment",ring.Avail%2,0);
                Eq64($"device {dev.Slot} queue {ring.Index} done alignment",ring.Done%4,0);
                True(ring.Desc<ring.Avail&&ring.Avail<ring.Done,$"device {dev.Slot} queue {ring.Index}: table order");
                Eq32($"device {dev.Slot} queue {ring.Index} drained",ring.Next,ring.Used);
            }
            EqInt("ready queues in the baseline",ready,7);   // eth 2 + block 1 + ninep 1 + vsock 3
        });
        Case("rings.max-eight",()=>{
            var d=Fixtures.Snapshot(1,48);
            ulong cursor=Fixtures.Cursor(d);
            uint[] sizes=[16,32,64,128];
            var dev=Fixtures.Device(0,19,15,2);
            for(uint q=0;q<HotSnapshot.MaxRings;q++)dev.Rings.Add(Fixtures.Ring(ref cursor,q,sizes[q%4],(ushort)q,(ushort)q));
            d.Devices.Add(dev);
            Check(d);
            EqInt("rings",Accepted(HotSnapshot.Serialize(d),"max rings").Devices[0].Rings.Count,8);
        });
        Case("rings.high-address",()=>{
            var p=Accepted(HotSnapshot.Serialize(Fixtures.HighMemory()),"high rings");
            ulong desc=p.Devices[0].Rings[0].Desc,done=p.Devices[0].Rings[0].Done;
            Eq64("desc",desc,Fixtures.Cursor(Fixtures.HighMemory()));
            True(desc>uint.MaxValue&&done>desc,"8192 MiB queue tables must sit above 4 GiB");
            True(p.Devices[4].Rings[2].Avail>uint.MaxValue,"vsock queue 2 addresses must stay 64-bit");
        });
        Case("rings.index-duplicate-virgin",()=>{
            // CheckRing() returns before the duplicate-index rule when Ready!=1, so two unconfigured
            // queues may carry the same index. Capture always exports Index=i, so this pins the
            // guard's scope rather than a supported layout.
            var d=Fixtures.Snapshot(1,48);
            var dev=Fixtures.Device(0,19,3,0);
            dev.Rings.Add(Fixtures.Virgin(0));dev.Rings.Add(Fixtures.Virgin(0));
            d.Devices.Add(dev);
            Check(d);
        });
        Case("rings.claimed-dma-passes-codec",()=>{
            // Next!=Used is claimed-but-uncompleted DMA. The codec accepts the record; the restore
            // path rejects it ("pending DMA") after capture has already drained the device.
            var d=Fixtures.Snapshot(1,48);
            ulong cursor=Fixtures.Cursor(d);
            var dev=Fixtures.Device(0,2,15,1);
            dev.Rings.Add(Fixtures.Ring(ref cursor,0,32,11,9));
            d.Devices.Add(dev);
            Check(d);
            var p=Accepted(HotSnapshot.Serialize(d),"claimed dma");
            Eq32("next",p.Devices[0].Rings[0].Next,11);
            Eq32("used",p.Devices[0].Rings[0].Used,9);
        });
    }

    static void Lengths()
    {
        const int minimum=Layout.Header+Layout.RamMeta+4+Layout.Trailer;   // 228
        Case("length.zero",()=>Refused([],"short","empty"));
        Case("length.min-minus-one",()=>Refused(new byte[minimum-1],"short","227 bytes"));
        Case("length.min",()=>Refused(new byte[minimum],"magic","228 bytes is past the short gate"));
        Case("length.oversize",()=>Refused(new byte[LiveWire.MaxSnapshotBytes+1],"short","ceiling + 1"));
        Case("length.size-field-below",()=>{byte[] b=Good();Bytes.W32(b,Layout.H.Size,(uint)(b.Length-1));Refused(b,"length","size field one below");});
        Case("length.size-field-above",()=>{byte[] b=Good();Bytes.W32(b,Layout.H.Size,(uint)(b.Length+1));Refused(b,"length","size field one above");});
        Case("length.size-field-zero",()=>{byte[] b=Good();Bytes.W32(b,Layout.H.Size,0);Refused(b,"length","size field zeroed");});
        Case("length.trailer-dropped",()=>{byte[] b=Good();Refused(b[..^Layout.Trailer],"length","trailer dropped");});
        Case("length.tail-dropped",()=>{byte[] b=Good();Refused(b[..^8],"length","eight bytes dropped");});
        Case("length.bytes-appended",()=>{byte[] b=Good();Refused([..b,..new byte[8]],"length","eight bytes appended");});
        Case("length.payload-one-byte-short-resealed",()=>Refused(Bytes.Cut(Good(),1),"ring-truncated","one payload byte cut and re-sealed"));
    }

    static void Digests()
    {
        Case("digest.is-sha256-of-payload",()=>{
            byte[] b=Good();
            byte[] want=SHA256.HashData(b.AsSpan(0,b.Length-Layout.Trailer));
            EqInt("digest width",want.Length,32);
            EqBytes("trailer",b[(b.Length-Layout.Trailer)..],want);
            byte[] other=(byte[])b.Clone();
            other[Layout.Header+Layout.R.PageSize]^=1;
            True(!SHA256.HashData(other.AsSpan(0,other.Length-Layout.Trailer)).AsSpan().SequenceEqual(want),"digest must cover the payload");
        });
        Case("digest.flip-payload",()=>{byte[] b=Good();b[Layout.VcpuAt(0)+Layout.V.Packet+100]^=0x40;Refused(b,"checksum","payload byte flipped");});
        Case("digest.flip-trailer",()=>{byte[] b=Good();b[^1]^=0x01;Refused(b,"checksum","trailer byte flipped");});
        Case("digest.zero-trailer",()=>{byte[] b=Good();Array.Clear(b,b.Length-Layout.Trailer,Layout.Trailer);Refused(b,"checksum","trailer zeroed");});
        Case("digest.flip-ram-meta",()=>{byte[] b=Good();b[Layout.Header+Layout.R.ReservedSize]^=0x80;Refused(b,"checksum","ram meta byte flipped");});
        Case("digest.resign-accepts-metric",()=>{
            byte[] b=Good();
            int at=Layout.DeviceAt(1,2)+Layout.D.Metrics+8*3;   // block device metric 3
            ulong before=Bytes.U64(b,at);
            b[at]^=0x40;
            ulong after=Bytes.U64(b,at);
            True(before!=after,"patch must change the metric");
            Refused(b,"checksum","metric change without re-sign");
            var p=Accepted(Bytes.Resign(b),"metric change re-signed");
            Eq64("metric after re-sign",p.Devices[1].Metrics[3],after);
        });
        Case("digest.single-byte-flip-sweep",()=>{
            // Every byte of the record is protected: [0,48) are the header fields checked before the
            // digest, [56,64) is the reserved word, and everything from 48 on is caught by SHA-256.
            byte[] blob=Good();
            for(int i=0;i<blob.Length;i++){
                byte[] b=(byte[])blob.Clone();
                b[i]^=0x01;
                if(i>=Layout.Header)Refused(b,"checksum",$"flip at {i}");
                else if(i>=Layout.H.Reserved)Refused(b,"reserved",$"flip at {i}");
                else{
                    bool ok=HotSnapshot.TryParse(b,out _,out string e);
                    True(!ok&&e.Length>0,$"flip at {i} must be refused with a code");
                }
            }
        });
    }

    static void Duplicates()
    {
        Case("slot.serialize.duplicate",()=>{var d=Fixtures.WithDevices(1,48);d.Devices[1].Slot=0;Throws(()=>HotSnapshot.Serialize(d),"hot device slot","duplicate slot");});
        Case("slot.serialize.out-of-range",()=>{var d=Fixtures.WithDevices(1,48);d.Devices[0].Slot=16;Throws(()=>HotSnapshot.Serialize(d),"hot device slot","slot 16");});
        Case("slot.parse.duplicate",()=>{
            byte[] b=Good();
            Bytes.W32(b,Layout.DeviceAt(1,2)+Layout.D.Slot,0);
            Refused(b,"checksum","duplicate slot without re-sign");
            Refused(Bytes.Resign(b),"device-slot","duplicate slot re-signed");
        });
        Case("slot.parse.out-of-range",()=>{
            byte[] b=Good();
            Bytes.W32(b,Layout.DeviceAt(1,2)+Layout.D.Slot,16);
            Refused(Bytes.Resign(b),"device-slot","slot 16 re-signed");
        });
        Case("vcpu.serialize.duplicate",()=>{var d=Fixtures.Snapshot(2);d.Vcpus[1].VcpuId=0;Throws(()=>HotSnapshot.Serialize(d),"hot vcpu shape","duplicate vcpu id");});
        Case("vcpu.parse.duplicate",()=>{
            byte[] b=HotSnapshot.Serialize(Fixtures.Snapshot(2));
            Bytes.W32(b,Layout.VcpuAt(1)+Layout.V.Id,0);
            Refused(b,"checksum","duplicate vcpu id without re-sign");
            Refused(Bytes.Resign(b),"vcpu-shape","duplicate vcpu id re-signed");
        });
        Case("ring.serialize.duplicate-index",()=>{
            var d=Fixtures.WithDevices(1,48);
            d.Devices[0].Rings[1].Index=0;
            Throws(()=>HotSnapshot.Serialize(d),"hot ring index","duplicate ring index");
        });
        Case("ring.parse.duplicate-index",()=>{
            byte[] b=Good();
            int ring1=Layout.RingAt(Layout.DeviceAt(1),1);
            Bytes.W32(b,ring1+Layout.Q.Index,0);
            Refused(b,"checksum","duplicate ring index without re-sign");
            Refused(Bytes.Resign(b),"ring-index","duplicate ring index re-signed");
        });
    }

    // Structural rejection after the digest is valid: a re-signed record must still fail on the
    // topology rules, so integrity never stands in for shape validation.
    static void Topology()
    {
        static HotSnapshotData One()=>Fixtures.WithDevices(1,48);
        static HotSnapshotData Two()=>Fixtures.WithDevices(2,48);
        int header=Layout.Header;
        int vcpu0=Layout.VcpuAt(0),vcpu1=Layout.VcpuAt(1);
        int dev0=Layout.DeviceAt(1),dev1=Layout.DeviceAt(1,2);
        int ring0=Layout.RingAt(dev0,0),ring1=Layout.RingAt(dev0,1);

        void T(string name,Func<HotSnapshotData> make,Action<byte[]> patch,string code,string unsigned="checksum")
        {
            Case(name,()=>{
                byte[] raw=HotSnapshot.Serialize(make());
                patch(raw);
                Refused(raw,unsigned,name+" (digest intact)");
                Refused(Bytes.Resign(raw),code,name+" (re-signed)");
            });
        }
        void Cut(string name,Func<HotSnapshotData> make,int drop,string code)
        {
            Case(name,()=>{
                byte[] blob=HotSnapshot.Serialize(make());
                Accepted(blob,name+" (baseline)");
                Refused(Bytes.Cut(blob,drop),code,name);
            });
        }
        void Grow(string name,Func<HotSnapshotData> make,int add,string code)
        {
            Case(name,()=>{
                byte[] blob=HotSnapshot.Serialize(make());
                Accepted(blob,name+" (baseline)");
                Refused(Bytes.Grow(blob,add),code,name);
            });
        }

        // Header fields are checked before the digest, so the same code appears either way.
        T("topology.header.magic",One,b=>b[0]^=0xff,"magic","magic");
        T("topology.header.version",One,b=>Bytes.W32(b,Layout.H.Version,3),"version","version");
        T("topology.header.bytes",One,b=>Bytes.W32(b,Layout.H.HeaderBytes,68),"header","header");
        T("topology.header.flags",One,b=>Bytes.W32(b,Layout.H.Flags,8),"flags","flags");
        T("topology.header.machine",One,b=>Bytes.W32(b,Layout.H.Machine,63),"machine","machine");
        T("topology.header.cpus-zero",One,b=>Bytes.W32(b,Layout.H.Cpus,0),"cpus","cpus");
        T("topology.header.cpus-nine",One,b=>Bytes.W32(b,Layout.H.Cpus,9),"cpus","cpus");
        T("topology.header.ram-mib-low",One,b=>Bytes.W32(b,Layout.H.RamMib,47),"ram","ram");
        T("topology.header.ram-mib-high",One,b=>Bytes.W32(b,Layout.H.RamMib,8193),"ram","ram");
        T("topology.header.aot-bytes",One,b=>Bytes.W32(b,Layout.H.AotBytes,831),"abi","abi");
        T("topology.header.packet-bytes",One,b=>Bytes.W32(b,Layout.H.PacketBytes,1623),"abi","abi");
        T("topology.header.device-count",One,b=>Bytes.W32(b,Layout.H.DeviceCount,17),"devices","devices");
        T("topology.header.reserved",One,b=>Bytes.W64(b,Layout.H.Reserved,1),"reserved","reserved");

        T("topology.ram.reserved32",One,b=>Bytes.W32(b,header+Layout.R.Reserved32,1),"ram-reserved");
        T("topology.ram.reserved64",One,b=>Bytes.W64(b,header+Layout.R.Reserved64+16,1),"ram-reserved");
        T("topology.ram.page-size",One,b=>Bytes.W32(b,header+Layout.R.PageSize,8192),"ram-shape");
        T("topology.ram.machine",One,b=>Bytes.W32(b,header+Layout.R.Machine,183),"ram-shape");
        T("topology.ram.cpus",One,b=>Bytes.W32(b,header+Layout.R.Cpus,2),"ram-shape");
        T("topology.ram.aot-bytes",One,b=>Bytes.W32(b,header+Layout.R.AotBytes,833),"ram-shape");
        T("topology.ram.packet-bytes",One,b=>Bytes.W32(b,header+Layout.R.PacketBytes,1625),"ram-shape");
        T("topology.ram.end",One,b=>Bytes.W64(b,header+Layout.R.RamEnd,Fixtures.RamEnd(48)+4096),"ram-range");
        T("topology.ram.bytes",One,b=>Bytes.W64(b,header+Layout.R.RamBytes,Fixtures.RamBytes(48)-4096),"ram-range");
        T("topology.ram.first-unaligned",One,b=>Bytes.W64(b,header+Layout.R.RamFirst,Fixtures.RamFirst(48)+8),"ram-range");
        T("topology.ram.first-zero",One,b=>Bytes.W64(b,header+Layout.R.RamFirst,0),"ram-range");
        T("topology.ram.first-past-end",One,b=>Bytes.W64(b,header+Layout.R.RamFirst,Fixtures.RamEnd(48)),"ram-range");
        T("topology.ram.zero-above-window",One,b=>Bytes.W64(b,header+Layout.R.RamZero,Fixtures.RamFirst(48)),"ram-zero");
        T("topology.ram.zero-unaligned",One,b=>Bytes.W64(b,header+Layout.R.RamZero,0x1001),"ram-zero");
        T("topology.ram.mib-vs-end",()=>Fixtures.HighMemory(),b=>Bytes.W32(b,Layout.H.RamMib,4096),"ram-range");

        T("topology.vcpu.flags",One,b=>Bytes.W32(b,vcpu0+Layout.V.Flags,HotVcpuState.FlagValid|4u),"vcpu-shape");
        T("topology.vcpu.id-range",Two,b=>Bytes.W32(b,vcpu1+Layout.V.Id,2),"vcpu-shape");
        T("topology.vcpu.id-duplicate",Two,b=>Bytes.W32(b,vcpu1+Layout.V.Id,0),"vcpu-shape");
        T("topology.vcpu.aot-length",One,b=>Bytes.W32(b,vcpu0+Layout.V.AotLength,831),"vcpu-shape");
        T("topology.vcpu.packet-length",One,b=>Bytes.W32(b,vcpu0+Layout.V.PacketLength,1623),"vcpu-shape");

        T("topology.device.count-table",One,b=>Bytes.W32(b,Layout.DeviceTableAt(1),4),"device-count");
        T("topology.device.id-unknown",One,b=>Bytes.W32(b,dev0+Layout.D.DeviceId,4),"device-id");
        T("topology.device.id-zero",One,b=>Bytes.W32(b,dev0+Layout.D.DeviceId,0),"device-id");
        T("topology.device.status-bits",One,b=>Bytes.W32(b,dev0+Layout.D.Status,0x100),"device-state");
        T("topology.device.status-driver-without-ack",One,b=>Bytes.W32(b,dev0+Layout.D.Status,2),"device-state");
        T("topology.device.status-driverok-without-features",One,b=>Bytes.W32(b,dev0+Layout.D.Status,4),"device-state");
        T("topology.device.irq-range",One,b=>Bytes.W32(b,dev0+Layout.D.Irq,4),"device-state");
        T("topology.device.reserved16",One,b=>Bytes.W16(b,dev0+Layout.D.Reserved16,1),"device-reserved");
        T("topology.device.reserved32",One,b=>Bytes.W32(b,dev0+Layout.D.Reserved32,1),"device-reserved");
        T("topology.device.rings-over-max",One,b=>Bytes.W16(b,dev0+Layout.D.RingCount,9),"rings");
        T("topology.device.slot-duplicate",One,b=>Bytes.W32(b,dev1+Layout.D.Slot,0),"device-slot");
        T("topology.device.slot-range",One,b=>Bytes.W32(b,dev1+Layout.D.Slot,16),"device-slot");

        T("topology.ring.n-over-max",One,b=>Bytes.W32(b,ring0+Layout.Q.N,256),"ring-shape");
        T("topology.ring.ready-two",One,b=>Bytes.W32(b,ring0+Layout.Q.Ready,2),"ring-shape");
        T("topology.ring.flags",One,b=>Bytes.W32(b,ring0+Layout.Q.Flags,1),"ring-shape");
        T("topology.ring.index-range",One,b=>Bytes.W32(b,ring0+Layout.Q.Index,8),"ring-shape");
        T("topology.ring.reserved",One,b=>Bytes.W32(b,ring0+Layout.Q.Reserved,1),"ring-reserved");
        T("topology.ring.n-not-pow2",One,b=>Bytes.W32(b,ring0+Layout.Q.N,48),"ring-geometry");
        T("topology.ring.n-zero",One,b=>Bytes.W32(b,ring0+Layout.Q.N,0),"ring-geometry");
        T("topology.ring.desc-align",One,b=>Bytes.W64(b,ring0+Layout.Q.Desc,Bytes.U64(b,ring0+Layout.Q.Desc)+8),"ring-geometry");
        T("topology.ring.avail-align",One,b=>Bytes.W64(b,ring0+Layout.Q.Avail,Bytes.U64(b,ring0+Layout.Q.Avail)+1),"ring-geometry");
        T("topology.ring.done-align",One,b=>Bytes.W64(b,ring0+Layout.Q.Done,Bytes.U64(b,ring0+Layout.Q.Done)+2),"ring-geometry");
        T("topology.ring.index-duplicate",One,b=>Bytes.W32(b,ring1+Layout.Q.Index,0),"ring-index");

        Cut("topology.cut.vcpu-truncated",()=>Fixtures.Snapshot(2),1624,"vcpu-truncated");
        Cut("topology.cut.device-truncated",One,200,"device-truncated");
        Cut("topology.cut.ring-truncated",One,8,"ring-truncated");
        Grow("topology.grow.trailing",One,8,"trailing");
    }

    // Serialize must refuse to emit an invalid record instead of writing bytes TryParse rejects.
    static void SerializeGuards()
    {
        void G(string name,Action<HotSnapshotData> mutate,string message)
            =>Case("serialize."+name,()=>{var d=Fixtures.WithDevices(2,48);mutate(d);Throws(()=>HotSnapshot.Serialize(d),message,name);});

        G("cpus-zero",d=>d.Cpus=0,"hot snapshot shape");
        G("cpus-nine",d=>d.Cpus=9,"hot snapshot shape");
        G("vcpu-count",d=>d.Vcpus.RemoveAt(0),"hot snapshot shape");
        G("device-count",d=>{for(int i=0;i<12;i++)d.Devices.Add(new HotDeviceState());},"hot snapshot shape");
        G("aot-bytes",d=>d.StateBytes=831,"hot snapshot shape");
        G("packet-bytes",d=>d.PacketBytes=1623,"hot snapshot shape");
        G("machine",d=>d.Machine=63,"hot snapshot shape");
        G("ram-mib-low",d=>d.RamMib=47,"hot snapshot shape");
        G("ram-mib-high",d=>d.RamMib=8193,"hot snapshot shape");
        G("flags",d=>d.Flags=8,"hot snapshot shape");
        G("vcpu-id-duplicate",d=>d.Vcpus[1].VcpuId=0,"hot vcpu shape");
        G("vcpu-flags",d=>d.Vcpus[0].Flags=HotVcpuState.FlagValid|4u,"hot vcpu shape");
        G("vcpu-aot-length",d=>d.Vcpus[0].State=d.Vcpus[0].State[..831],"hot vcpu shape");
        G("vcpu-packet-length",d=>d.Vcpus[0].Packet=[],"hot vcpu shape");
        G("device-slot-duplicate",d=>d.Devices[1].Slot=0,"hot device slot");
        G("device-slot-range",d=>d.Devices[0].Slot=16,"hot device slot");
        G("device-id",d=>d.Devices[0].DeviceId=4,"hot device id");
        G("rings-over-max",d=>{var dev=d.Devices[0];while(dev.Rings.Count<9)dev.Rings.Add(Fixtures.Virgin((uint)dev.Rings.Count));},"hot rings");
        G("ring-n-not-pow2",d=>d.Devices[0].Rings[0].N=48,"hot ring geometry");
        G("ring-n-zero",d=>d.Devices[0].Rings[0].N=0,"hot ring geometry");
        G("ring-desc-align",d=>d.Devices[0].Rings[0].Desc+=8,"hot ring geometry");
        G("ring-avail-align",d=>d.Devices[0].Rings[0].Avail+=1,"hot ring geometry");
        G("ring-done-align",d=>d.Devices[0].Rings[0].Done+=2,"hot ring geometry");
        G("ring-index-duplicate",d=>d.Devices[0].Rings[1].Index=0,"hot ring index");
        G("ring-index-range",d=>d.Devices[0].Rings[0].Index=8,"hot ring shape");
        G("ring-ready-two",d=>d.Devices[0].Rings[0].Ready=2,"hot ring shape");
        G("ring-flags",d=>d.Devices[0].Rings[0].Flags=1,"hot ring shape");
        G("ring-n-over-max",d=>d.Devices[0].Rings[0].N=256,"hot ring shape");
        G("ram-page-size",d=>d.Ram.PageSize=8192,"hot ram shape");
        G("ram-machine",d=>d.Ram.Machine=183,"hot ram shape");
        G("ram-cpus",d=>d.Ram.Cpus=1,"hot ram shape");
        G("ram-aot-bytes",d=>d.Ram.StateBytes=831,"hot ram shape");
        G("ram-packet-bytes",d=>d.Ram.PacketBytes=1623,"hot ram shape");
        G("ram-end",d=>d.Ram.RamEnd+=4096,"hot ram range");
        G("ram-bytes",d=>d.Ram.RamBytes-=4096,"hot ram range");
        G("ram-first-zero",d=>d.Ram.RamFirst=0,"hot ram range");
        G("ram-first-align",d=>d.Ram.RamFirst+=8,"hot ram range");
        G("ram-zero-above-window",d=>d.Ram.RamZero=d.Ram.RamFirst,"hot ram zero");
        G("ram-zero-align",d=>d.Ram.RamZero=0x1001,"hot ram zero");
    }

    static void Properties()
    {
        Case("property.size-ceiling",()=>{
            var d=Fixtures.MaxShape(8192);
            byte[] blob=HotSnapshot.Serialize(d);
            int ceiling=Layout.Header+Layout.RamMeta+4+HotSnapshot.MaxCpus*Layout.VcpuBody
                +HotSnapshot.MaxDevices*(Layout.DevHead+HotSnapshot.MaxRings*Layout.RingHead)+Layout.Trailer;
            EqInt("ceiling formula",ceiling,28324);
            EqInt("max shape size",blob.Length,ceiling);
            EqInt("snapshot ceiling",LiveWire.MaxSnapshotBytes,192*1024);
            EqInt("cpus",(int)d.Cpus,HotSnapshot.MaxCpus);
            EqInt("devices",d.Devices.Count,HotSnapshot.MaxDevices);
            EqInt("rings",d.Devices[0].Rings.Count,HotSnapshot.MaxRings);
            // The "hot snapshot too large" guard in Serialize is therefore unreachable today.
            True(ceiling<LiveWire.MaxSnapshotBytes,"max shape must stay under the snapshot ceiling");
        });
        Case("property.fuzz",()=>{
            var rng=new Random(0x5A17);
            byte[][] bases=[
                HotSnapshot.Serialize(Fixtures.Snapshot(2)),
                HotSnapshot.Serialize(Fixtures.WithDevices(1,48)),
                HotSnapshot.Serialize(Fixtures.WithDevices(8,512))];
            int accepted=0,refused=0;
            for(int n=0;n<600;n++){
                byte[] b=(byte[])bases[rng.Next(bases.Length)].Clone();
                int mode=rng.Next(4);
                if(mode==0)for(int k=rng.Next(1,9);k>0;k--)b[rng.Next(b.Length)]^=(byte)rng.Next(1,256);
                else if(mode==1)b=Bytes.Cut(b,rng.Next(1,2000));
                else if(mode==2){b[rng.Next(b.Length-Layout.Trailer)]^=(byte)rng.Next(1,256);b=Bytes.Resign(b);}
                else b=Bytes.Grow(b,rng.Next(1,64));
                bool ok;
                HotSnapshotData? data;
                string error;
                try{ok=HotSnapshot.TryParse(b,out data,out error);}
                catch(Exception e){throw new InvalidDataException($"fuzz#{n} mode={mode}: TryParse threw {e.GetType().Name}: {e.Message}");}
                if(mode!=2)True(!ok,$"fuzz#{n} mode={mode}: an unrepaired change must be refused");
                if(ok){accepted++;EqBytes($"fuzz#{n} canonical",HotSnapshot.Serialize(data!),b);}
                else{refused++;True(error.Length>0,$"fuzz#{n} mode={mode}: empty error code");}
            }
            True(accepted>0&&refused>0,$"fuzz produced no discrimination (accepted={accepted}, refused={refused})");
        });
    }
}
