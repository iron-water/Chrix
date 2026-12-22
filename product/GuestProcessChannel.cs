// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;

namespace Chrix.Product;

internal static class GuestProcessChannel
{
    internal const int MaxParkMs = 12_000, FrameMs = 5000, TransferMs = 4500;

    // The owner clock counts only confirmed VM parking. Re-evaluate on timer
    // expiry, never resubmit the operation or advance a partially sent frame.
    internal readonly struct Deadline(long end, Func<long>? parkedMs)
    {
        readonly long baseline = parkedMs?.Invoke() ?? 0;
        // Never let a single transfer or frame span the 15s admission lease.
        readonly long wallLimit = Environment.TickCount64 + MaxParkMs;
        internal long Expires => parkedMs == null || baseline < 0 ? end :
            Math.Min(wallLimit, end + Math.Max(0L, parkedMs() - baseline));

        internal async Task<Outcome> Wait(Task<Outcome> pending, CancellationToken cancel)
        {
            while (true)
            {
                long due = Expires;
                try { return await pending.WaitAsync(TimeSpan.FromMilliseconds(Math.Max(0, due - Environment.TickCount64)), cancel); }
                catch (TimeoutException) when (due < Expires)
                {
                    // A faulted transport may itself throw TimeoutException.
                    if (pending.IsCompleted) return await pending;
                }
            }
        }
    }

    internal static async Task<byte[]> Exchange(Func<Operation, CancellationToken, Task<Outcome>> call, string handle,
        byte[] body, CancellationToken cancel, Func<long>? parkedMs = null)
    {
        using var round = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        var deadline = new Deadline(Environment.TickCount64 + FrameMs, parkedMs);
        round.CancelAfter(parkedMs == null ? FrameMs : MaxParkMs);
        byte[] send = new byte[4 + body.Length];
        BinaryPrimitives.WriteInt32LittleEndian(send, body.Length);
        body.CopyTo(send, 4);
        byte[] result = new byte[4 + 12 + 2 * 16384];
        int sent = 0, received = 0;
        while (true)
        {
            int want = Math.Min(GuestTcpStream.MaxWrite, send.Length - sent);
            byte[] push = new byte[4 + want]; // The relay manages EOF per stdio descriptor.
            send.AsSpan(sent, want).CopyTo(push.AsSpan(4));
            round.Token.ThrowIfCancellationRequested();
            if (parkedMs != null && Environment.TickCount64 >= deadline.Expires) throw new TimeoutException();
            var pending = call(new("stream-io", handle, Convert.ToBase64String(push), 3), round.Token);
            Outcome got;
            try { got = parkedMs == null ? await pending : await deadline.Wait(pending, round.Token); }
            catch (TimeoutException) { round.Cancel(); throw; }
            if (got.Exit != 0) throw new IOException($"guest relay stream lost ({got.Exit})");
            byte[] packet = Convert.FromBase64String(got.Base64);
            if (packet.Length < 12 || packet.Length > 12 + GuestTcpStream.MaxRead) throw new IOException("guest relay framing");
            int accepted = BinaryPrimitives.ReadInt32LittleEndian(packet);
            uint flags = BinaryPrimitives.ReadUInt32LittleEndian(packet.AsSpan(4));
            int size = packet.Length - 12;
            if (accepted < 0 || accepted > want || (flags & ~3u) != 0 ||
                BinaryPrimitives.ReadInt32LittleEndian(packet.AsSpan(8)) != 0 || received + size > result.Length)
                throw new IOException("invalid guest relay stream status");
            sent += accepted;
            packet.AsSpan(12).CopyTo(result.AsSpan(received));
            received += size;
            if (received >= 4)
            {
                int n = BinaryPrimitives.ReadInt32LittleEndian(result);
                if (n <= 0 || n > result.Length - 4 || received > n + 4) throw new IOException("invalid guest relay message length");
                if (sent == send.Length && received == n + 4) return result[4..received];
            }
            if (flags != 0) throw new IOException("guest relay disconnected before reply");
            if (accepted == 0 && size == 0) await Task.Delay(2, round.Token);
        }
    }
}
