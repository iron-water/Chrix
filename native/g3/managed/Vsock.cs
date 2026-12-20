// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
namespace Chrix.Devices;

// Virtio-vsock STREAM, guest CID 3, host CID 2. Each host port is an explicit broker capability,
// never an OS socket port: 4040 = Control, 4041 = Allowlisted Host Commands, 4042 = Controlled kwshm.
// Packet counters use modulo-2^32 credit arithmetic; queues and frames are bounded.
internal sealed class VsockDevice:Virtio
{
    internal const uint ControlPort=4040,HostCmdPort=4041,ShmPort=4042,ComputePort=4043;
    const uint Window=256*1024;const int Header=44,Chunk=4096;
    readonly Dictionary<uint,Func<byte[],byte[]>> ports=[];
    sealed class Flow(uint dst,uint peer) {
        internal readonly uint Dst=dst,Peer=peer;internal uint Forward,Sent,PeerForward,PeerWindow;
        internal readonly MemoryStream Rx=new();internal readonly Queue<byte[]> Pending=[];
        internal int Offset,QueuedBytes;internal bool Reading=true,Writing=true; // from/to guest, respectively
    }
    readonly Dictionary<(uint Dst,uint Peer),Flow> flows=[];readonly Queue<byte[]> control=[];
    readonly LinkedList<Flow> sending=[]; // one entry per flow with pending stream bytes
    static readonly byte[] TransportResetEvent=new byte[4]; // id 0 = VIRTIO_VSOCK_EVENT_TRANSPORT_RESET
    bool transportReset;
    internal long Frames,Denials,Messages;

    internal VsockDevice(Func<byte[],byte[]> service,Func<byte[],byte[]>? hostCmd=null,Func<byte[],byte[]>? shm=null,Func<byte[],byte[]>? compute=null):base(19,3,0){
        ports[ControlPort]=service;
        if(hostCmd!=null)ports[HostCmdPort]=hostCmd;
        if(shm!=null)ports[ShmPort]=shm;
        if(compute!=null)ports[ComputePort]=compute;
    }

    protected override uint Config(uint off,int size)=>off==0?3U:0;
    internal override void ResetDevice(){flows.Clear();control.Clear();sending.Clear();transportReset=false;}
    // Fork rebind: the new worker owns none of the parent's host sessions or unfinished frames.
    // Drop every flow, queued control reply and unsent stream frame, then ask the guest vsock
    // transport for a reset so its connected sockets see ECONNRESET and the user agent reconnects
    // through this worker's own port services (the port delegates stay as constructed).
    internal void RebindAfterFork(){
        lock(Gate){
            flows.Clear();control.Clear();sending.Clear();
            transportReset=true;
        }
    }
    byte[] Packet(uint dst,uint peer,ushort op,Flow? f,ReadOnlySpan<byte> data=default){var b=new byte[Header+data.Length];BinaryPrimitives.WriteUInt64LittleEndian(b,2);BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(8),3);W(b,16,dst);W(b,20,peer);W(b,24,(uint)data.Length);BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(28),1);BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(30),op);W(b,36,Window);W(b,40,f?.Forward??0);data.CopyTo(b.AsSpan(Header));return b;}
    static uint U(byte[] b,int i)=>BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(i));static void W(byte[] b,int i,uint v)=>BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(i),v);
    void DiscardControl(uint dst,uint peer){for(int i=control.Count;i>0;i--){var p=control.Dequeue();if(U(p,16)!=dst||U(p,20)!=peer)control.Enqueue(p);}}
    void DiscardData(Flow f){sending.Remove(f);f.Pending.Clear();f.Offset=f.QueuedBytes=0;}
    void Close(Flow f,bool reset){DiscardData(f);DiscardControl(f.Dst,f.Peer);flows.Remove((f.Dst,f.Peer));if(reset)control.Enqueue(Packet(f.Dst,f.Peer,3,f));}
    int? Receive(Chain c){
        int room=c.Count(true)-Header;if(c.Count(false)!=0||room<0)throw new InvalidDataException("vsock RX");
        if(control.TryPeek(out var h)){c.Write(h);control.Dequeue();return Header;}
        for(int i=sending.Count;i>0;i--){var node=sending.First!;var f=node.Value;
            uint outstanding=unchecked(f.Sent-f.PeerForward);
            if(outstanding>=f.PeerWindow){sending.RemoveFirst();sending.AddLast(node);continue;}
            // A header-only buffer can carry a credit update but must not consume a stream byte.
            if(room==0){c.Write(Packet(f.Dst,f.Peer,6,f));return Header;}
            var frame=f.Pending.Peek();int n=(int)Math.Min(f.PeerWindow-outstanding,(uint)Math.Min(Math.Min(room,Chunk),frame.Length-f.Offset));
            // Each posted chain gets its own vsock header; the service length prefix stays in the stream.
            c.Write(Packet(f.Dst,f.Peer,5,f,frame.AsSpan(f.Offset,n)));
            f.Sent=unchecked(f.Sent+(uint)n);f.Offset+=n;f.QueuedBytes-=n;
            if(f.Offset==frame.Length){f.Pending.Dequeue();f.Offset=0;}
            sending.RemoveFirst();if(f.Pending.Count!=0)sending.AddLast(node);return Header+n;
        }
        return null;
    }
    protected override int? Handle(int index,Chain c){
        if(index==2){ // event queue: the only event is the 4-byte transport reset id
            if(!transportReset)return null;
            if(c.Count(false)!=0||c.Count(true)<4)throw new InvalidDataException("vsock event");
            c.Write(TransportResetEvent,0,4);transportReset=false;return 4;
        }
        if(index==0)return Receive(c);
        if(control.Count>=256)return null; // backpressure until a guest RX chain takes a control packet
        if(c.Count(true)!=0)throw new InvalidDataException("vsock TX");var b=c.Read();if(b.Length<Header||U(b,24)!=b.Length-Header||b.Length>Window+Header)throw new InvalidDataException("vsock framing");Frames++;
        uint peer=U(b,16),dst=U(b,20);ushort op=BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(30));flows.TryGetValue((dst,peer),out var f);
        if(BinaryPrimitives.ReadUInt64LittleEndian(b)!=3||BinaryPrimitives.ReadUInt64LittleEndian(b.AsSpan(8))!=2||BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(28))!=1||!ports.TryGetValue(dst,out var service)){Denials++;if(op!=3)control.Enqueue(Packet(dst,peer,3,null));return 0;}
        if(op==1){if(f!=null){Close(f,true);return 0;}DiscardControl(dst,peer);if(flows.Count>=16){control.Enqueue(Packet(dst,peer,3,null));return 0;}flows[(dst,peer)]=f=new(dst,peer);f.PeerWindow=U(b,36);control.Enqueue(Packet(dst,peer,2,f));return 0;}
        if(f==null){if(op!=3)control.Enqueue(Packet(dst,peer,3,null));return 0;}f.PeerForward=U(b,40);f.PeerWindow=U(b,36);
        if(op==3){Close(f,false);return 0;}if(op==4){uint flags=U(b,32);if((flags&2)!=0)f.Reading=false;if((flags&1)!=0){f.Writing=false;DiscardData(f);}if(!f.Reading&&!f.Writing)Close(f,true);return 0;}
        if(op==7){control.Enqueue(Packet(dst,peer,6,f));return 0;}if(op==6)return 0;
        if(op!=5||!f.Reading||f.Rx.Length+b.Length-Header>Window){Close(f,true);return 0;}
        f.Forward=unchecked(f.Forward+(uint)(b.Length-Header));
        f.Rx.Write(b,Header,b.Length-Header);var joined=f.Rx.ToArray();int at=0;
        while(joined.Length-at>=4){uint size=U(joined,at);if(size==0||size>Window-4){Close(f,true);return 0;}if(joined.Length-at-4<size)break;
            byte[] reply;try{reply=service(joined.AsSpan(at+4,(int)size).ToArray());}catch(IOException){Close(f,true);return 0;}
            if(reply.Length>Window-4){Close(f,true);return 0;}
            if(f.Writing){ // peer SHUT_RD discards replies, not its still-valid incoming stream
                if(f.QueuedBytes+4L+reply.Length>Window||f.Pending.Count>=64){Close(f,true);return 0;}
                var frame=new byte[4+reply.Length];W(frame,0,(uint)reply.Length);reply.CopyTo(frame,4);
                if(f.Pending.Count==0)sending.AddLast(f);f.Pending.Enqueue(frame);f.QueuedBytes+=frame.Length;
            }
            at+=4+(int)size;Messages++;
        }
        f.Rx.SetLength(0);f.Rx.Write(joined,at,joined.Length-at);return 0;
    }
}
