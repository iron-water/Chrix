// SPDX-License-Identifier: GPL-2.0-or-later
using Chrix.Devices;
using static HotCodec.Tests.Harness;

namespace HotCodec.Tests;

internal static class DeviceBusCases
{
    const ulong FourGiB=1UL<<32;
    sealed class Probe(uint id):Virtio(id,1,0)
    {
        internal (ulong p,ulong size)[] Seen=[];
        internal Action? DuringReset;
        internal override void Pump(Dma mem,(ulong p,ulong size)[] rings)=>Seen=rings;
        internal override void ResetDevice()=>DuringReset?.Invoke();
        protected override int? Handle(int index,Chain chain)=>throw new NotSupportedException();
    }

    // Import and queue registration call Range but don't dereference a table.
    // Probe observes the protected ranges without needing a real multi-GiB mapping.
    static Dma Ram()=>new(new IntPtr((long)Fixtures.HeapBase),FourGiB,2*FourGiB);
    static HotRing Import(Probe probe,Dma mem,ulong addr){
        var d=Fixtures.Device(0,probe.Id,15,1);
        d.High=1; // VIRTIO_F_VERSION_1 is required with FEATURES_OK.
        var ring=Fixtures.Ring(ref addr,0,16,0,0);
        d.Rings.Add(ring);
        True(probe.ImportHotQueueState(d,mem,false),"import valid restored ring");
        return ring;
    }

    internal static void Run(){
        Case("device-bus.restore.publishes-before-first-notify-and-poll",()=>{
            var mem=Ram();var a=new Probe(2);var b=new Probe(9);
            HotRing ar=Import(a,mem,FourGiB+0x1000),br=Import(b,mem,FourGiB+0x4000);
            var bus=new DeviceBus([a,b]);
            bus.PublishRestoredRings();
            bus.Access(mem,0,80,4,true,0);
            EqInt("first notify got both queues",a.Seen.Length,6);
            True(a.Seen.Contains((ar.Desc,16UL*ar.N))&&a.Seen.Contains((br.Done,6UL+8UL*br.N)),"64-bit protected ranges from both devices");
            bus.Access(mem,uint.MaxValue,0,0,false,0);
            True(ReferenceEquals(a.Seen,b.Seen),"all device polls see the published immutable table");
        });
        Case("device-bus.smp.reset-publishes-before-unlocking-other-devices",()=>{
            var mem=Ram();var a=new Probe(2);var b=new Probe(9);
            Import(a,mem,FourGiB+0x1000);Import(b,mem,FourGiB+0x4000);
            var bus=new DeviceBus([a,b]);bus.PublishRestoredRings();
            bus.Access(mem,1,80,4,true,0);var old=b.Seen;
            using var entered=new ManualResetEventSlim();using var finish=new ManualResetEventSlim();
            a.DuringReset=()=>{entered.Set();True(finish.Wait(TimeSpan.FromSeconds(3)),"reset gate wait");};
            var reset=Task.Run(()=>bus.Access(mem,0,112,4,true,0));
            try{
                True(entered.Wait(TimeSpan.FromSeconds(3)),"reset entered");
                bool gateOpen=Monitor.TryEnter(b.Gate);
                if(gateOpen)Monitor.Exit(b.Gate);
                True(!gateOpen,"another vCPU must not pump while topology is being replaced");
            }finally{finish.Set();reset.GetAwaiter().GetResult();}
            bus.Access(mem,1,80,4,true,0);
            EqInt("new table dropped reset device",b.Seen.Length,3);
            EqInt("old table was not mutated",old.Length,6);
        });
        Case("device-bus.smp.rejects-cross-device-ring-alias",()=>{
            var mem=Ram();var a=new Probe(2);var b=new Probe(9);
            HotRing ar=Import(a,mem,FourGiB+0x1000);
            var bus=new DeviceBus([a,b]);bus.PublishRestoredRings();
            void W(uint offset,uint value)=>bus.Access(mem,1,offset,4,true,value);
            void W64(uint offset,ulong value){W(offset,(uint)value);W(offset+4,(uint)(value>>32));}
            W(56,ar.N);W64(128,ar.Desc);W64(144,ar.Avail);W64(160,ar.Done);
            Throws(()=>W(68,1),"queue aliases another ring","cross-device alias rejected");
            Eq32("rejected queue not published as ready",bus.Access(mem,1,68,4,false,0).val,0);
            bus.Access(mem,0,80,4,true,0);
            EqInt("old protection remains",a.Seen.Length,3);
        });
    }
}
