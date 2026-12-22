// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
namespace Chrix.Devices;

// Virtio-vsock STREAM, guest CID 3, host CID 2. Each host port is an explicit broker capability,
// never an OS socket port: 4040 = Control, 4041 = Allowlisted Host Commands, 4042 = Controlled kwshm.
// Packet counters use modulo-2^32 credit arithmetic; queues and frames are bounded.
internal sealed class VsockDevice:Virtio
{
    internal const uint ControlPort=4040,HostCmdPort=4041,ShmPort=4042,ComputePort=4043,WaylandPort=4044,DockerPort=4045,AudioPort=4046,VirglPort=4047;
    internal const ushort DockerRelayOp=26;
    internal const byte DockerLimitBit=2, IsolatedShareLimitBit=4; // in limits[16], alongside the legacy 9P bit
    const uint Window=256*1024;const int Header=44,Chunk=4096;
    const int WaylandTickMs = 10;
    readonly Dictionary<uint,Func<byte[],byte[]>> ports=[];
    readonly WaylandDispatch? wayland;
    readonly AudioDispatch? audio;
    readonly VirglDispatch? virgl;
    long nextWaylandTick;
    sealed class Flow(uint dst,uint peer) {
        internal readonly uint Dst=dst,Peer=peer;internal uint Forward,Sent,PeerForward,PeerWindow;
        internal readonly MemoryStream Rx=new();internal readonly Queue<byte[]> Pending=[];
        internal ulong WaylandStream;
        internal uint WaylandLength;
        internal int WaylandPrefixBytes, WaylandBodyBytes;
        internal byte[]? WaylandBody;
        internal bool WaylandPending, WaylandCloseAfterWrite;
        internal ulong VirglStream;
        internal uint VirglSubmitted;
        internal ulong AudioStream;
        internal uint AudioLength;
        internal int AudioPrefixBytes, AudioBodyBytes;
        internal byte[]? AudioBody;
        internal bool AudioPending, AudioCloseAfterWrite;
        internal int Offset,QueuedBytes;internal bool Reading=true,Writing=true; // from/to guest, respectively
    }
    readonly Dictionary<(uint Dst,uint Peer),Flow> flows=[];readonly Queue<byte[]> control=[];
    ulong highestWaylandStream, highestAudioStream, highestVirglStream;
    readonly LinkedList<Flow> sending=[]; // one entry per flow with pending stream bytes
    static readonly byte[] TransportResetEvent=new byte[4]; // id 0 = VIRTIO_VSOCK_EVENT_TRANSPORT_RESET
    bool transportReset;
    internal long Frames,Denials,Messages;

    internal VsockDevice(Func<byte[],byte[]> service,Func<byte[],byte[]>? hostCmd=null,Func<byte[],byte[]>? shm=null,Func<byte[],byte[]>? compute=null,Func<byte[],byte[]>? docker=null,WaylandDispatch? wayland=null,AudioDispatch? audio=null,VirglDispatch? virgl=null):base(19,3,0){
        this.wayland=wayland;
        this.audio=audio;
        this.virgl=virgl;
        ports[ControlPort]=service;
        if(hostCmd!=null)ports[HostCmdPort]=hostCmd;
        if(shm!=null)ports[ShmPort]=shm;
        if(compute!=null)ports[ComputePort]=compute;
        if(docker!=null)ports[DockerPort]=docker;
    }

    protected override uint Config(uint off,int size)=>off==0?3U:0;
    internal override void ResetDevice(){foreach(var f in flows.Values.ToArray()){WaylandClose(f);AudioClose(f);VirglClose(f);}flows.Clear();control.Clear();sending.Clear();transportReset=false;}
    // Fork rebind: the new worker owns none of the parent's host sessions or unfinished frames.
    // Drop every flow, queued control reply and unsent stream frame, then ask the guest vsock
    // transport for a reset so its connected sockets see ECONNRESET and the user agent reconnects
    // through this worker's own port services (the port delegates stay as constructed).
    internal void RebindAfterFork(){
        lock(Gate){
            foreach(var f in flows.Values.ToArray()){WaylandClose(f);AudioClose(f);VirglClose(f);}
            flows.Clear();control.Clear();sending.Clear();
            transportReset=true;
        }
    }
    internal void WriteReplayState(BinaryWriter writer)
    {
        lock(Gate){
            writer.Write(transportReset);
            writer.Write(control.Count);
            foreach(var packet in control)WriteBytes(packet);
            writer.Write(flows.Count);
            foreach(var flow in flows.Values.OrderBy(flow=>flow.Dst).ThenBy(flow=>flow.Peer)){
                writer.Write(flow.Dst);writer.Write(flow.Peer);writer.Write(flow.Forward);writer.Write(flow.Sent);
                writer.Write(flow.PeerForward);writer.Write(flow.PeerWindow);writer.Write(flow.Offset);writer.Write(flow.QueuedBytes);
                writer.Write(flow.Reading);writer.Write(flow.Writing);
                WriteBytes(flow.Rx.GetBuffer().AsSpan(0,(int)flow.Rx.Length));
                writer.Write(flow.Pending.Count);
                foreach(var packet in flow.Pending)WriteBytes(packet);
            }
            writer.Write(sending.Count);
            foreach(var flow in sending){writer.Write(flow.Dst);writer.Write(flow.Peer);}
        }
        void WriteBytes(ReadOnlySpan<byte> bytes){writer.Write(bytes.Length);writer.Write(bytes);}
    }
    byte[] Packet(uint dst,uint peer,ushort op,Flow? f,ReadOnlySpan<byte> data=default){var b=new byte[Header+data.Length];BinaryPrimitives.WriteUInt64LittleEndian(b,2);BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(8),3);W(b,16,dst);W(b,20,peer);W(b,24,(uint)data.Length);BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(28),1);BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(30),op);W(b,36,Window);W(b,40,f?.Forward??0);data.CopyTo(b.AsSpan(Header));return b;}
    static uint U(byte[] b,int i)=>BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(i));static void W(byte[] b,int i,uint v)=>BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(i),v);
    void DiscardControl(uint dst,uint peer){for(int i=control.Count;i>0;i--){var p=control.Dequeue();if(U(p,16)!=dst||U(p,20)!=peer)control.Enqueue(p);}}
    void DiscardData(Flow f){sending.Remove(f);f.Pending.Clear();f.Offset=f.QueuedBytes=0;}
    void WaylandClose(Flow f)
    {
        if (f.WaylandStream == 0) return;
        try { _ = wayland!(f.WaylandStream, WaylandResource.Close, []); }
        catch (IOException) { }
        f.WaylandStream = 0;
    }

    void AudioClose(Flow f)
    {
        if (f.AudioStream == 0) return;
        try { _ = audio!(f.AudioStream, AudioResource.Close, []); }
        catch (IOException) { }
        f.AudioStream = 0;
    }

    void VirglClose(Flow f)
    {
        if (f.VirglStream == 0) return;
        try { _ = virgl!(f.VirglStream, VirglResource.Close, []); }
        catch (IOException) { }
        f.VirglStream = 0;
    }

    void TickVirgl(Flow f)
    {
        // Don't pull more data from a stalled peer. Credit reflects helper stdin
        // consumption, not receipt by the device or enqueueing at the broker.
        if (f.QueuedBytes > Window - VirglResource.ReadSize || f.Pending.Count >= 64) return;
        try
        {
            byte[] reply = virgl!(f.VirglStream, VirglResource.Poll, []);
            if (reply.Length is < VirglResource.Header or > VirglResource.Header + VirglResource.ReadSize || reply[0] != 1)
            { Close(f, true); return; }
            uint consumed = U(reply, 1);
            uint delta = unchecked(consumed - f.Forward);
            if (delta > unchecked(f.VirglSubmitted - f.Forward)) { Close(f, true); return; }
            f.Forward = consumed;
            if (reply.Length > VirglResource.Header)
            {
                byte[] chunk = reply[VirglResource.Header..];
                if (f.Pending.Count == 0) sending.AddLast(f);
                f.Pending.Enqueue(chunk);
                f.QueuedBytes += chunk.Length;
            }
            // A pure upload can exhaust the window without any vtest reply.
            if (delta != 0 && f.Pending.Count == 0) control.Enqueue(Packet(f.Dst, f.Peer, 6, f));
        }
        catch (IOException) { Close(f, true); }
    }

    internal override void Pump(Dma mem, (ulong p, ulong size)[] rings)
    {
        if (Configured && (wayland != null || audio != null || virgl != null) && flows.Count != 0 && control.Count <= 240)
        {
            long now = Environment.TickCount64;
            if (now >= nextWaylandTick)
            {
                nextWaylandTick = now + WaylandTickMs;
                // The resource service only inspects its queue. Presenter I/O stays outside the device gate.
                foreach (var f in flows.Values.Where(f => f.WaylandStream != 0 || f.AudioStream != 0 || f.VirglStream != 0).ToArray())
                {
                    if (f.WaylandStream != 0) TickWayland(f);
                    else if (f.AudioStream != 0) TickAudio(f);
                    else TickVirgl(f);
                }
            }
        }
        base.Pump(mem, rings);
    }

    void TickWayland(Flow f)
    {
        try
        {
            if (!WaylandOpen(f)) { Close(f, true); return; }
            if (!f.WaylandPending) return;
            byte[] reply = wayland!(f.WaylandStream, WaylandResource.ReadReply, []);
            if (reply is [WaylandResource.Deferred]) return;
            if (reply.Length is < 33 or > WaylandResource.MaxFrame + 1 ||
                reply[0] is not (WaylandResource.Keep or WaylandResource.ReplyThenReset) ||
                !QueueReply(f, reply.AsSpan(1))) { Close(f, true); return; }
            f.WaylandPending = false;
            f.WaylandCloseAfterWrite = reply[0] == WaylandResource.ReplyThenReset;
        }
        catch (IOException) { Close(f, true); }
    }

    void TickAudio(Flow f)
    {
        try
        {
            if (!AudioOpen(f)) { Close(f, true); return; }
            if (!f.AudioPending) return;
            byte[] reply = audio!(f.AudioStream, AudioResource.ReadReply, []);
            if (reply is [AudioResource.Deferred]) return;
            if (reply is [AudioResource.Reset]) { Close(f, true); return; }
            if (reply.Length < 1 + 24 || reply.Length > AudioResource.MaxFrame + 1 ||
                reply[0] is not (AudioResource.Keep or AudioResource.ReplyThenReset) ||
                !QueueReply(f, reply.AsSpan(1))) { Close(f, true); return; }
            f.AudioPending = false;
            f.AudioCloseAfterWrite = reply[0] == AudioResource.ReplyThenReset;
        }
        catch (IOException) { Close(f, true); }
    }

    bool AudioOpen(Flow f)
    {
        try { return audio!(f.AudioStream, AudioResource.IsOpen, []) is [1]; }
        catch (IOException) { return false; }
    }

    bool ReceiveAudio(Flow f, ReadOnlySpan<byte> bytes)
    {
        // Large PCM chunks arrive in many virtio packets. Assemble one bounded AUD1 frame
        // directly instead of copying the growing prefix and body on each fragment.
        while (f.AudioPrefixBytes < 4 && !bytes.IsEmpty)
        {
            f.AudioLength |= (uint)bytes[0] << (8 * f.AudioPrefixBytes++);
            bytes = bytes[1..];
        }
        if (f.AudioPrefixBytes < 4) return true;
        if (f.AudioLength is < 24 or > AudioResource.MaxFrame) return false;
        var body = f.AudioBody ??= new byte[(int)f.AudioLength];
        if (bytes.Length > body.Length - f.AudioBodyBytes) return false;
        bytes.CopyTo(body.AsSpan(f.AudioBodyBytes));
        f.AudioBodyBytes += bytes.Length;
        if (f.AudioBodyBytes != body.Length) return true;
        if (audio!(f.AudioStream, AudioResource.Frame, body) is not [1]) return false;
        f.AudioPending = true;
        f.AudioBody = null;
        f.AudioLength = 0;
        f.AudioPrefixBytes = f.AudioBodyBytes = 0;
        Messages++;
        return true;
    }

    bool WaylandOpen(Flow f)
    {
        try { return wayland!(f.WaylandStream, WaylandResource.IsOpen, []) is [1]; }
        catch (IOException) { return false; }
    }

    bool ReceiveWayland(Flow f, ReadOnlySpan<byte> bytes)
    {
        // Large software buffers arrive in many virtio packets. Assemble one bounded frame
        // directly instead of copying the growing prefix and body on each fragment.
        while (f.WaylandPrefixBytes < 4 && !bytes.IsEmpty)
        {
            f.WaylandLength |= (uint)bytes[0] << (8 * f.WaylandPrefixBytes++);
            bytes = bytes[1..];
        }
        if (f.WaylandPrefixBytes < 4) return true;
        if (f.WaylandLength is < 24 or > WaylandResource.MaxFrame) return false;
        var body = f.WaylandBody ??= new byte[(int)f.WaylandLength];
        if (bytes.Length > body.Length - f.WaylandBodyBytes) return false;
        bytes.CopyTo(body.AsSpan(f.WaylandBodyBytes));
        f.WaylandBodyBytes += bytes.Length;
        if (f.WaylandBodyBytes != body.Length) return true;
        if (wayland!(f.WaylandStream, WaylandResource.Frame, body) is not [1]) return false;
        f.WaylandPending = true;
        f.WaylandBody = null;
        f.WaylandLength = 0;
        f.WaylandPrefixBytes = f.WaylandBodyBytes = 0;
        Messages++;
        return true;
    }

    bool QueueReply(Flow f, ReadOnlySpan<byte> reply)
    {
        if (f.QueuedBytes + 4L + reply.Length > Window || f.Pending.Count >= 64) return false;
        byte[] frame = new byte[4 + reply.Length];
        W(frame, 0, (uint)reply.Length);
        reply.CopyTo(frame.AsSpan(4));
        if (f.Pending.Count == 0) sending.AddLast(f);
        f.Pending.Enqueue(frame);
        f.QueuedBytes += frame.Length;
        return true;
    }
    void Close(Flow f,bool reset){WaylandClose(f);AudioClose(f);VirglClose(f);DiscardData(f);DiscardControl(f.Dst,f.Peer);flows.Remove((f.Dst,f.Peer));if(reset)control.Enqueue(Packet(f.Dst,f.Peer,3,f));}
    int? Receive(Chain c){
        int room=c.Count(true)-Header;if(c.Count(false)!=0||room<0)throw new InvalidDataException("vsock RX");
        if(control.TryPeek(out var h)){c.Write(h);control.Dequeue();return Header;}
        for(int i=sending.Count;i>0;i--){var node=sending.First!;var f=node.Value;
            uint outstanding=unchecked(f.Sent-f.PeerForward);
            if(outstanding>=f.PeerWindow){sending.RemoveFirst();sending.AddLast(node);continue;}
            // A header-only buffer can carry a credit update but must not consume a stream byte.
            if(room==0){c.Write(Packet(f.Dst,f.Peer,6,f));return Header;}
            if(f.WaylandStream!=0&&!WaylandOpen(f)){
                Close(f,true);
                c.Write(control.Dequeue());
                return Header;
            }
            if(f.AudioStream!=0&&!AudioOpen(f)){
                Close(f,true);
                c.Write(control.Dequeue());
                return Header;
            }
            var frame=f.Pending.Peek();int n=(int)Math.Min(f.PeerWindow-outstanding,(uint)Math.Min(Math.Min(room,Chunk),frame.Length-f.Offset));
            // Each posted chain gets its own vsock header; the service length prefix stays in the stream.
            c.Write(Packet(f.Dst,f.Peer,5,f,frame.AsSpan(f.Offset,n)));
            f.Sent=unchecked(f.Sent+(uint)n);f.Offset+=n;f.QueuedBytes-=n;
            if(f.Offset==frame.Length){f.Pending.Dequeue();f.Offset=0;}
            sending.RemoveFirst();
            if(f.Pending.Count!=0)sending.AddLast(node);
            else if(f.WaylandCloseAfterWrite){WaylandClose(f);flows.Remove((f.Dst,f.Peer));control.Enqueue(Packet(f.Dst,f.Peer,3,f));}
            else if(f.AudioCloseAfterWrite){AudioClose(f);flows.Remove((f.Dst,f.Peer));control.Enqueue(Packet(f.Dst,f.Peer,3,f));}
            return Header+n;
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
        bool display=dst==WaylandPort&&wayland!=null;bool sound=dst==AudioPort&&audio!=null;
        bool gpu=dst==VirglPort&&virgl!=null;
        ports.TryGetValue(dst,out var service);
        if(BinaryPrimitives.ReadUInt64LittleEndian(b)!=3||BinaryPrimitives.ReadUInt64LittleEndian(b.AsSpan(8))!=2||BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(28))!=1||(!display&&!sound&&!gpu&&service==null)){Denials++;if(op!=3)control.Enqueue(Packet(dst,peer,3,null));return 0;}
        if(op==1){
            if(f!=null){Close(f,true);return 0;}
            DiscardControl(dst,peer);
            if(flows.Count>=16){control.Enqueue(Packet(dst,peer,3,null));return 0;}
            flows[(dst,peer)]=f=new(dst,peer);f.PeerWindow=U(b,36);
            if(display){
                if(highestWaylandStream==ulong.MaxValue){Close(f,true);return 0;}
                f.WaylandStream=++highestWaylandStream;
                try{if(wayland!(f.WaylandStream,WaylandResource.Open,[]) is not [1]){Close(f,true);return 0;}}
                catch(IOException){Close(f,true);return 0;}
            }
            if(sound){
                if(highestAudioStream==ulong.MaxValue){Close(f,true);return 0;}
                f.AudioStream=++highestAudioStream;
                try{if(audio!(f.AudioStream,AudioResource.Open,[]) is not [1]){Close(f,true);return 0;}}
                catch(IOException){Close(f,true);return 0;}
            }
            if(gpu){
                if(highestVirglStream==ulong.MaxValue){Close(f,true);return 0;}
                f.VirglStream=++highestVirglStream;
                try{if(virgl!(f.VirglStream,VirglResource.Open,[]) is not [1]){Close(f,true);return 0;}}
                catch(IOException){Close(f,true);return 0;}
            }
            control.Enqueue(Packet(dst,peer,2,f));return 0;
        }
        if(f==null){if(op!=3)control.Enqueue(Packet(dst,peer,3,null));return 0;}
        if(display&&op==5&&(f.WaylandCloseAfterWrite||f.WaylandPending||f.Pending.Count!=0)){Close(f,true);return 0;}
        if(sound&&op==5&&(f.AudioCloseAfterWrite||f.AudioPending||f.Pending.Count!=0)){Close(f,true);return 0;}
        f.PeerForward=U(b,40);f.PeerWindow=U(b,36);
        if(op==3){Close(f,false);return 0;}if(op==4){if(display||sound||gpu){Close(f,true);return 0;}uint flags=U(b,32);if((flags&2)!=0)f.Reading=false;if((flags&1)!=0){f.Writing=false;DiscardData(f);}if(!f.Reading&&!f.Writing)Close(f,true);return 0;}
        if(op==7){control.Enqueue(Packet(dst,peer,6,f));return 0;}if(op==6)return 0;
        if(op!=5||!f.Reading){Close(f,true);return 0;}
        if(display)
        {
            try
            {
                if (!ReceiveWayland(f, b.AsSpan(Header))) { Close(f,true); return 0; }
                f.Forward = unchecked(f.Forward + (uint)(b.Length - Header));
            }
            catch (IOException) { Close(f,true); }
            return 0;
        }
        if(sound)
        {
            try
            {
                if (!ReceiveAudio(f, b.AsSpan(Header))) { Close(f,true); return 0; }
                f.Forward = unchecked(f.Forward + (uint)(b.Length - Header));
            }
            catch (IOException) { Close(f,true); }
            return 0;
        }
        if(gpu)
        {
            int length = b.Length - Header;
            if (length == 0 || unchecked(f.VirglSubmitted - f.Forward) + length > Window)
            { Close(f,true); return 0; }
            try
            {
                if (virgl!(f.VirglStream, VirglResource.Write, b[Header..]) is not [1]) { Close(f,true); return 0; }
                f.VirglSubmitted = unchecked(f.VirglSubmitted + (uint)length);
                Messages++;
            }
            catch (IOException) { Close(f,true); }
            return 0;
        }
        if(f.Rx.Length+b.Length-Header>Window){Close(f,true);return 0;}
        f.Forward=unchecked(f.Forward+(uint)(b.Length-Header));
        f.Rx.Write(b,Header,b.Length-Header);var joined=f.Rx.ToArray();int at=0;
        while(joined.Length-at>=4){uint size=U(joined,at);if(size==0||size>Window-4){Close(f,true);return 0;}if(joined.Length-at-4<size)break;
            try
            {
                byte[] request=joined.AsSpan(at+4,(int)size).ToArray();
                byte[] reply=service!(request);
                // Peer SHUT_RD discards replies on the legacy ports.
                if(reply.Length>Window-4||f.Writing&&!QueueReply(f,reply)){Close(f,true);return 0;}
            }
            catch(IOException){Close(f,true);return 0;}
            at+=4+(int)size;Messages++;
        }
        f.Rx.SetLength(0);f.Rx.Write(joined,at,joined.Length-at);return 0;
    }
}
