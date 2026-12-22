// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Threading.Channels;

namespace Chrix.Product;

// One kernel TAP per participating placement. The only uplink is its existing
// instance-bound broker stream. Each Docker network has its own forwarding table.
internal sealed class IsolatedNetworkSwitch(CancellationToken stop) : IAsyncDisposable
{
    readonly Dictionary<string, Dictionary<IsolatedMachine, Link>> networks = new(StringComparer.Ordinal);
    readonly List<Task> retired = [];
    static ReadOnlySpan<byte> ArpHeader => [0, 1, 8, 0, 6, 4];

    internal bool HasFailed(string id) => networks.TryGetValue(id, out var members) && members.Values.Any(link => link.Work.IsCompleted);

    internal async Task Refresh(IsolatedNetwork network, IGrouping<IsolatedMachine, IsolatedContainer>[] placements, CancellationToken ct)
    {
        retired.RemoveAll(t => t.IsCompletedSuccessfully);
        if (network.PlacementSlots == null || placements.Length < 2)
        {
            Forget(network.Id);
            return;
        }
        if (placements.Length > 64) throw new IsolatedFault(409, "isolated network link limit reached");
        if (!networks.TryGetValue(network.Id, out var links)) networks.Add(network.Id, links = new());
        foreach (var old in links.Where(pair => pair.Value.Work.IsCompleted || placements.All(p => p.Key != pair.Key)).ToArray())
        {
            links.Remove(old.Key);
            Retire(old.Value);
        }
        var attached = new List<IsolatedMachine>();
        try
        {
            foreach (var placement in placements)
            {
                if (links.ContainsKey(placement.Key)) continue;
                int slot = network.PlacementSlots[placement.First().Placement];
                byte[] subnet = System.Net.IPAddress.Parse(network.Gateway).GetAddressBytes();
                var link = await Link.Open(placement.Key, IsolatedGuest.NetworkName(network.Id), subnet[1], slot, stop, ct);
                foreach (var existing in links.Values)
                {
                    existing.Peers.Update(peers => [.. peers, link]);
                    link.Peers.Update(peers => [.. peers, existing]);
                }
                links.Add(placement.Key, link);
                attached.Add(placement.Key);
            }
        }
        catch
        {
            foreach (var key in attached)
            {
                Retire(links[key]);
                links.Remove(key);
            }
            throw;
        }
    }

    void Retire(Link link)
    {
        foreach (var other in link.Peers.Take()) other.Peers.Update(peers => peers.Where(p => p != link).ToArray());
        retired.Add(link.DisposeAsync().AsTask());
    }

    internal void Forget(string id)
    {
        if (networks.Remove(id, out var links)) foreach (var link in links.Values) Retire(link);
    }

    public async ValueTask DisposeAsync()
    {
        foreach (string id in networks.Keys.ToArray()) Forget(id);
        await Task.WhenAll(retired);
    }

    sealed class PeerSet
    {
        Link[] links = [];
        internal Link[] Snapshot => Volatile.Read(ref links);
        internal void Update(Func<Link[], Link[]> change) => Volatile.Write(ref links, change(links));
        internal Link[] Take() => Interlocked.Exchange(ref links, []);
    }

    sealed class Link : IAsyncDisposable
    {
        readonly IsolatedGuestChannel channel;
        readonly CancellationTokenSource lifetime;
        readonly int slot;
        readonly byte octet;
        readonly Channel<byte[]> output = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(32)
        { SingleReader = true, FullMode = BoundedChannelFullMode.DropWrite });
        internal readonly PeerSet Peers = new();
        internal Task Work { get; }

        Link(IsolatedGuestChannel channel, CancellationTokenSource lifetime, byte octet, int slot)
        {
            this.channel = channel; this.lifetime = lifetime; this.octet = octet; this.slot = slot;
            Work = Run(lifetime.Token);
        }

        internal static async Task<Link> Open(IsolatedMachine machine, string network, byte octet, int slot, CancellationToken stop, CancellationToken ct)
        {
            var life = CancellationTokenSource.CreateLinkedTokenSource(stop);
            try
            {
                var channel = await IsolatedGuestChannel.Open(machine, "network-link", [network], life.Token, ct);
                return new(channel, life, octet, slot);
            }
            catch { life.Dispose(); throw; }
        }

        async Task Run(CancellationToken ct)
        {
            var input = Receive(ct);
            var write = Send(ct);
            try { await Task.WhenAny(input, write); }
            finally { await lifetime.CancelAsync(); }
            try { await Task.WhenAll(input, write); }
            catch (Exception e) when (e is IOException or OperationCanceledException) { }
            finally { await channel.DisposeAsync(); }
        }

        async Task Receive(CancellationToken ct)
        {
            while (true)
            {
                var frame = await channel.Frame(ct);
                if (frame.Kind != 5 || frame.Data.Length is < 34 or > 1514) throw new IOException("invalid isolated link frame");
                int destination = Destination(frame.Data, octet, slot);
                if (destination < 0) continue;
                foreach (var peer in Peers.Snapshot)
                    if (peer.slot == destination) peer.output.Writer.TryWrite(frame.Data);
            }
        }

        async Task Send(CancellationToken ct)
        {
            await foreach (var packet in output.Reader.ReadAllAsync(ct))
            {
                var frame = new byte[packet.Length + 2];
                BinaryPrimitives.WriteUInt16BigEndian(frame, (ushort)packet.Length);
                packet.CopyTo(frame, 2);
                await channel.Write(frame, ct);
            }
        }

        public async ValueTask DisposeAsync()
        {
            await lifetime.CancelAsync();
            try { await Work; }
            finally { lifetime.Dispose(); }
        }
    }

    // Admit only traffic whose source belongs to this placement's reserved range.
    // Directed delivery for both IPv4 and ARP prevents an adjacent placement from
    // claiming the common DNS gateway or observing broadcasts to other slots.
    internal static int Destination(ReadOnlySpan<byte> frame, byte octet, int slot)
    {
        if (frame.Length is < 34 or > 1514 || (frame[6] & 1) != 0 || frame[6..12].IndexOfAnyExcept((byte)0) < 0) return -1;
        int source, target;
        switch (BinaryPrimitives.ReadUInt16BigEndian(frame[12..]))
        {
            case 0x0800:
                if (frame[14] >> 4 != 4 || (frame[0] & 1) != 0) return -1;
                source = 26; target = 30;
                break;
            case 0x0806:
                if (frame.Length < 42 || !frame[14..20].SequenceEqual(ArpHeader) || frame[20] != 0 ||
                    frame[21] is not (1 or 2) || !frame[22..28].SequenceEqual(frame[6..12])) return -1;
                source = 28; target = 38;
                break;
            default: return -1;
        }
        static bool Valid(ReadOnlySpan<byte> ip, byte network) => ip[0] == 10 && ip[1] == network && ip[3] is > 0 and < 255 && (ip[2] != 0 || ip[3] != 1);
        if (!Valid(frame[source..], octet) || !Valid(frame[target..], octet) || frame[source + 2] != slot || frame[target + 2] == slot) return -1;
        return frame[target + 2];
    }
}
