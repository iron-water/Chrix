// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using Chrix.Devices;

// One real split virtqueue completion at a time, backed only by an owned byte array.
// No guest process, OS sockets, or changes to the production entry points.
sealed class Fixture(Func<byte[], byte[]> service, Func<byte[], byte[]>? compute = null, uint port = 4040, VirglDispatch? virgl = null)
{
    const int Header = 44;
    readonly uint Port = port;
    const uint Window = 256 * 1024;
    readonly byte[] ram = new byte[160 * 1024];
    readonly VsockDevice device = new(service, compute: compute, virgl: virgl);
    readonly ushort[] next = [0, 0];
    uint lastForward;
    Dma mem = null!;
    static void Check(bool ok, string what) { if (!ok) throw new Exception(what); }
    static uint U(byte[] b, int at) => BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(at));
    static void W(byte[] b, int at, uint v) => BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(at), v);
    static uint Table(int q) => (uint)(64 + q * 256);
    void Reg(uint off, uint v) => device.Register(mem, off, 4, true, v);
    void Init() {
        mem = new Dma(ram);
        Reg(112, 1); Reg(112, 3); Reg(36, 1); Reg(32, 1); Reg(112, 11);
        for (int q = 0; q < 2; q++) {
            uint t = Table(q); Reg(48, (uint)q); Reg(56, 4); Reg(128, t); Reg(144, t+64); Reg(160, t+96); Reg(68, 1);
        }
        Reg(112, 15);
    }
    byte[] Post(int q, byte[]? send, params int[] sizes) {
        uint t = Table(q); int data = 1024, total = sizes.Sum();
        Array.Fill(ram, (byte)0xa5, data, total + sizes.Length);
        for (int i=0, src=0; i<sizes.Length; i++) {
            uint d=t+(uint)(16*i); mem.W32(d,(uint)data); mem.W32(d+4,0); mem.W32(d+8,(uint)sizes[i]);
            mem.W16(d+12,(ushort)((q==0?2:0) | (i+1<sizes.Length?1:0))); mem.W16(d+14,(ushort)(i+1));
            if (send!=null) Array.Copy(send,src,ram,data,sizes[i]); src+=sizes[i]; data+=sizes[i]+1;
        }
        uint slot=(uint)(next[q]%4); mem.W16(t+68+2*slot,0); mem.W16(t+66,++next[q]);
        var rings = new List<(ulong p, ulong size)>();
        device.AppendActiveRings(rings);
        device.Pump(mem, [.. rings]);
        Check(mem.U16(t+98)==next[q], "descriptor did not complete");
        int used=checked((int)mem.U32(t+104+8*slot)); Check(used<=total && (q==0 || used==0), "used length");
        byte[] bytes=new byte[used]; data=1024; int off=0;
        foreach(int size in sizes) {
            int n=Math.Min(used-off,size); ram.AsSpan(data,n).CopyTo(bytes.AsSpan(off)); off+=n;
            Check(ram[data+size]==0xa5, "write past descriptor"); data+=size+1;
        }
        return bytes;
    }
    void Tx(uint peer, ushort op, byte[]? data=null, uint credit=Window, uint forward=0, uint flags=0) {
        data??=[]; byte[] b=new byte[Header+data.Length]; W(b,0,3); W(b,8,2); W(b,16,peer); W(b,20,Port); W(b,24,(uint)data.Length);
        b[28]=1; BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(30),op); W(b,32,flags); W(b,36,credit); W(b,40,forward);
        data.CopyTo(b,Header); Post(1,b,b.Length);
    }
    byte[] Rx(uint peer, ushort op, params int[] sizes) {
        var b=Post(0,null,sizes); Check(b.Length>=Header && U(b,0)==2 && U(b,8)==3 && U(b,16)==Port && U(b,20)==peer &&
            BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(28))==1 && BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(30))==op &&
            U(b,24)==b.Length-Header && U(b,36)==Window, "RX tuple/op/header length/credit");lastForward=U(b,40);
        return b[Header..];
    }
    void Connect(uint peer, uint credit=Window) { Tx(peer,1,credit:credit); Rx(peer,2,Header); }
    static byte[] Frame(byte[] data) { var b=new byte[4+data.Length]; W(b,0,(uint)data.Length); data.CopyTo(b,4); return b; }
    static byte[] Payload(int n) { var b=new byte[n];new Random(601+n).NextBytes(b);return b; }

    static void Sizes() {
        byte[] reply=[]; var f=new Fixture(_=>reply); f.Init(); f.Connect(5100);
        foreach (int fileBytes in new[]{5715,4095,4096,4097,65536}) {
            // Same service reply layout as a PUT: operation header, path, file. The stream
            // length prefix occurs once, the transport header once per posted RX chain.
            byte[] path="/run/vsock.bin"u8.ToArray();reply=new byte[12+path.Length+fileBytes]; reply[0]=4; W(reply,1,1); reply[5]=30;
            BinaryPrimitives.WriteUInt16LittleEndian(reply.AsSpan(6),(ushort)path.Length); W(reply,8,(uint)fileBytes);
            path.CopyTo(reply,12);Payload(fileBytes).CopyTo(reply,12+path.Length);byte[] expected=Frame(reply);
            f.Tx(5100,5,Frame([1])); using var got=new MemoryStream(); int parts=0;
            while(got.Length<expected.Length) {
                int[] sizes=(parts++%4) switch {0=>[3776],1=>[17,27,701],2=>[4096],_=>[Header,4096]};
                var data=f.Rx(5100,5,sizes); Check(data.Length>0 && data.Length<=sizes.Sum()-Header,"per-chain data capacity"); got.Write(data);
            }
            Check(got.ToArray().AsSpan().SequenceEqual(expected),"stream contents");
            Console.WriteLine($"PASS file={fileBytes} control={reply.Length} stream={expected.Length} packets={parts}");
        }
    }
    static void CreditAndClose() {
        var f=new Fixture(b=>b); f.Init(); const uint a=5100,b=5101; f.Connect(a,7); f.Connect(b);
        var frame=Frame(Payload(200)); f.Tx(a,5,frame,credit:7); Check(f.Rx(a,5,4096).AsSpan().SequenceEqual(frame.AsSpan(0,7)),"peer credit");
        f.Tx(b,5,Frame([23])); Check(f.Rx(b,5,4096).AsSpan().SequenceEqual(Frame([23])),"other flow blocked by exhausted credit");
        f.Tx(a,6,credit:7,forward:7); Check(f.Rx(a,5,47).AsSpan().SequenceEqual(frame.AsSpan(7,3)),"chain-limited fragment");
        Check(f.Rx(a,5,4096).AsSpan().SequenceEqual(frame.AsSpan(10,4)),"credit charged once per emitted byte");
        f.Tx(a,7,credit:7,forward:7); f.Rx(a,6,Header); Check(f.lastForward==frame.Length,"forward count includes only inbound stream bytes");
        f.Tx(a,3); f.Connect(a); f.Tx(a,5,Frame([42])); Check(f.Rx(a,5,4096).AsSpan().SequenceEqual(Frame([42])),"stale tail on reconnect");
        f.Tx(a,5,frame); f.Rx(a,5,47); f.Tx(a,4,flags:3); f.Rx(a,3,Header);
        f.Tx(b,5,Frame([24])); Check(f.Rx(b,5,4096).AsSpan().SequenceEqual(Frame([24])),"surviving flow after shutdown");
        Console.WriteLine("PASS partial credits, peer disconnect/reuse, full shutdown and independent flow");
    }
    static void FramingAndFailure() {
        const uint a=5200,b=5201;var seen=new List<byte>();
        var f=new Fixture(data=>{if(data[0]==9)throw new IOException("test service offline");seen.Add(data[0]);return data;});
        f.Init();f.Connect(a);f.Connect(b);
        byte[] stream=[..Frame([1]),..Frame([2,3])];f.Tx(a,5,stream[..2]);f.Tx(a,5,stream[2..]);
        f.Rx(a,6,Header); // no payload space; the first length prefix must still be intact
        var got=new List<byte>();while(got.Count<stream.Length)got.AddRange(f.Rx(a,5,Header+1));
        Check(got.SequenceEqual(stream),"split prefix or coalesced messages");
        f.Tx(a,4,flags:1);f.Tx(a,5,Frame([4]));Check(seen.SequenceEqual(new byte[]{1,2,4}),"SHUT_RD stopped the input direction");
        f.Tx(a,4,flags:2);f.Rx(a,3,Header);f.Connect(a);
        f.Tx(a,5,Frame([9]));f.Rx(a,3,Header); // service error resets only a
        f.Tx(b,5,Frame([42]));Check(f.Rx(b,5,4096).AsSpan().SequenceEqual(Frame([42])),"service failure leaked to peer");
        Console.WriteLine("PASS split prefixes, coalesced requests, header-only RX, half-close and service failure");
    }
    static void ComputePortRouting() {
        var fOff = new Fixture(b => b, compute: null, port: VsockDevice.ComputePort);
        fOff.Init();
        fOff.Tx(5300, 1);
        fOff.Rx(5300, 3, Header); // default-off ComputePort 4043 must send RST
        bool revoked = false;
        var fOn = new Fixture(b => b, compute: req => { if (revoked) throw new IOException("revoked"); return [.. req, 0x7f]; }, port: VsockDevice.ComputePort);
        fOn.Init(); fOn.Connect(5301);
        fOn.Tx(5301, 5, Frame([10, 20]));
        Check(fOn.Rx(5301, 5, 4096).AsSpan().SequenceEqual(Frame([10, 20, 0x7f])), "compute port 4043 round-trip");
        revoked = true;
        fOn.Tx(5301, 5, Frame([30]));
        fOn.Rx(5301, 3, Header); // live revoke must send RST
        Console.WriteLine("PASS compute port 4043 default-RST, authorized round-trip, and revoke-RST");
    }
    static void VirglStreams()
    {
        const uint peer=5590;
        var disabled=new Fixture(_=>throw new Exception("unexpected control request"),port:VsockDevice.VirglPort);
        disabled.Init(); disabled.Tx(peer,1); disabled.Rx(peer,3,Header);
        var received=new List<byte>();
        ulong current=0;
        uint consumed=0;
        byte[] pending=[];
        int closes=0;
        byte[] Render(ulong stream,uint command,byte[] data)
        {
            Check(VirglResource.Valid(stream,command,data.Length),"invalid VirGL resource request");
            if(command==VirglResource.Open){Check(stream>current,"stream ID reused");current=stream;consumed=0;return [1];}
            Check(stream==current,"wrong renderer session");
            if(command==VirglResource.Close){closes++;return [1];}
            if(command==VirglResource.Write){received.AddRange(data);return [1];}
            byte[] result=[1,0,0,0,0,..pending]; W(result,1,consumed); pending=[]; return result;
        }
        var f=new Fixture(_=>throw new Exception("unexpected control request"),port:VsockDevice.VirglPort,virgl:Render);
        f.Init();f.Connect(peer);
        byte[] bytes=Payload(9234);f.Tx(peer,5,bytes[..2]);f.Tx(peer,5,bytes[2..]);
        Check(received.SequenceEqual(bytes),"vtest upload gained a length prefix");
        f.Tx(peer,7);f.Rx(peer,6,Header);Check(f.lastForward==0,"credit before consumption");
        consumed=(uint)bytes.Length;pending=bytes;Thread.Sleep(20);
        var got=new List<byte>();while(got.Count<bytes.Length)got.AddRange(f.Rx(peer,5,Header+3000));
        Check(got.SequenceEqual(bytes)&&f.lastForward==consumed,"raw readback or credit mismatch");
        f.device.RebindAfterFork();Check(closes==1,"renderer survived fork");
        f.Connect(peer);f.Tx(peer,5,[42]);consumed=1;Thread.Sleep(20);f.Rx(peer,6,Header);
        Check(f.lastForward==1,"pure upload did not regain credit");
        consumed=2;Thread.Sleep(20);f.Rx(peer,3,Header);Check(closes==2,"bad renderer credit accepted");
        f.Connect(peer);f.Tx(peer,5,Payload(131072));f.Tx(peer,5,Payload(131072));f.Tx(peer,5,[1]);
        f.Rx(peer,3,Header);Check(closes==3,"window overrun accepted");
        Console.WriteLine("PASS VirGL default denial, raw fragments, credit, fork retirement and bounds");
    }
    static int Main() { try { Sizes(); CreditAndClose(); FramingAndFailure(); ComputePortRouting(); VirglStreams(); return 0; } catch(Exception e) {Console.Error.WriteLine(e.Message);return 1;} }
}
