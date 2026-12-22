// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Threading.Channels;

namespace Chrix.Product;

internal sealed partial class IsolatedService
{
    // Neither filters chosen by Ryuk nor the URL determine authorization. Only the digest-pinned
    // helper + the owner's exact session label supply scope; every resource check intersects it.
    async Task StartRyuk(IsolatedContainer c, CancellationToken ct)
    {
        if (c.RyukSession == null) return;
        if (ryuk.TryGetValue(c.Id, out var existing))
        {
            if (!existing.Work.IsCompleted) return;
            ryuk.Remove(c.Id); existing.Stop.Dispose(); _ = existing.Work.Exception;
        }
        var cancel = CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
        IsolatedGuestChannel first;
        try
        {
            // The guest acknowledges only after binding the private Unix socket. Do this before first start.
            await guest.Require(Machine(c), "ryuk-dir", [c.GuestId!], ct);
            first = await IsolatedGuestChannel.Open(Machine(c), "ryuk", [c.GuestId!], cancel.Token).WaitAsync(ct);
        }
        catch { await cancel.CancelAsync(); cancel.Dispose(); throw; }
        ryuk.Add(c.Id, (cancel, RyukRelay(c, first, cancel.Token)));
    }
    void StopRyuk(string id)
    {
        if (!ryuk.Remove(id, out var relay)) return;
        _ = relay.Stop.CancelAsync();
        _ = relay.Work.ContinueWith(t => { relay.Stop.Dispose(); _ = t.Exception; }, TaskScheduler.Default);
    }
    async Task RyukRelay(IsolatedContainer c, IsolatedGuestChannel channel, CancellationToken ct)
    {
        var scope = new RyukScope(c.Id, c.RyukSession!);
        using var stopRelay = CancellationTokenSource.CreateLinkedTokenSource(ct);
        using var write = new SemaphoreSlim(1, 1);
        var streams = new Dictionary<uint, (RyukStream Stream, Task Work)>();
        async Task Send(byte kind, uint id, ReadOnlyMemory<byte> bytes, CancellationToken cancel)
        {
            await write.WaitAsync(cancel);
            try
            {
                var head = new byte[9]; head[0] = kind;
                BinaryPrimitives.WriteUInt32BigEndian(head.AsSpan(1), id);
                BinaryPrimitives.WriteInt32BigEndian(head.AsSpan(5), bytes.Length);
                await channel.Write(head, cancel); await channel.Write(bytes, cancel);
            }
            finally { write.Release(); }
        }
        async Task Use(RyukStream stream, uint id)
        {
            try { await Serve(new IsolatedWire(stream), scope, stopRelay.Token); }
            catch (Exception e) when (e is IOException or OperationCanceledException or ChannelClosedException) { }
            finally
            {
                stream.End();
                try { await Send(2, id, ReadOnlyMemory<byte>.Empty, stopRelay.Token); }
                catch (Exception e) when (e is IOException or OperationCanceledException or ChannelClosedException) { }
            }
        }
        try
        {
            await using var guestChannel = channel;
            while (!ct.IsCancellationRequested)
            {
                var frame = await channel.Frame(ct);
                if (frame.Kind != 5 || frame.Data.Length < 5) throw new IOException("invalid scoped Ryuk relay frame");
                byte kind = frame.Data[0]; uint id = BinaryPrimitives.ReadUInt32BigEndian(frame.Data.AsSpan(1, 4));
                if (id == 0 || kind is < 1 or > 3 || kind != 2 && frame.Data.Length != 5) throw new IOException("invalid scoped Ryuk connection");
                foreach (uint key in streams.Where(x => x.Value.Work.IsCompleted).Select(x => x.Key).ToArray()) streams.Remove(key);
                if (kind == 1)
                {
                    if (streams.ContainsKey(id) || streams.Count >= 8) { await Send(2, id, ReadOnlyMemory<byte>.Empty, ct); continue; }
                    var connection = new RyukStream((bytes, cancel) => Send(1, id, bytes, cancel));
                    streams.Add(id, (connection, Use(connection, id)));
                }
                else if (streams.TryGetValue(id, out var found))
                {
                    if (kind == 3) found.Stream.End();
                    else if (!found.Stream.Enqueue(frame.Data[5..]))
                    {
                        found.Stream.End(); await Send(2, id, ReadOnlyMemory<byte>.Empty, ct);
                    }
                }
            }
        }
        catch (Exception e) when (e is IsolatedFault or IOException or OperationCanceledException or ChannelClosedException) { }
        finally
        {
            await stopRelay.CancelAsync();
            foreach (var found in streams.Values) found.Stream.End();
            await Task.WhenAll(streams.Values.Select(x => x.Work));
        }
    }
    sealed class RyukStream(Func<ReadOnlyMemory<byte>, CancellationToken, Task> send) : Stream
    {
        readonly Channel<byte[]> incoming = Channel.CreateBounded<byte[]>(4);
        byte[] bytes = [];
        int at;
        internal bool Enqueue(byte[] data) => incoming.Writer.TryWrite(data);
        internal void End() => incoming.Writer.TryComplete();
        public override bool CanRead => true;
        public override bool CanWrite => true;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void SetLength(long value) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override async ValueTask<int> ReadAsync(Memory<byte> target, CancellationToken cancellationToken = default)
        {
            if (target.IsEmpty) return 0;
            while (at == bytes.Length)
            {
                try { bytes = await incoming.Reader.ReadAsync(cancellationToken); at = 0; }
                catch (ChannelClosedException) { return 0; }
            }
            int n = Math.Min(target.Length, bytes.Length - at);
            bytes.AsMemory(at, n).CopyTo(target); at += n; return n;
        }
        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            while (!buffer.IsEmpty)
            {
                int n = Math.Min(32768, buffer.Length); await send(buffer[..n], cancellationToken); buffer = buffer[n..];
            }
        }
    }
}
