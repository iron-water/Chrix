// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Globalization;

namespace Chrix.Product;

/*
 * Controlled guest-loopback TCP bidirectional stream over the Broker control pipe.
 * Connects strictly to 127.0.0.1:<port> inside the guest network namespace (opcodes 19..21 in agent.c),
 * requiring zero host listening sockets and working in --offline and restricted environments.
 */
internal static class GuestTcpStream
{
    internal const int MaxWrite = 32768;
    internal const int MaxRead = 49152;
    const int MaxBufferedStdin = 128 * 1024;
    const uint FlagHalfCloseWr = 1u;
    const uint StatusRdEof = 1u;
    const uint StatusWrClosed = 2u;

    internal static bool Is(string op) => op is "stream-open" or "stream-io" or "stream-close" or "process-open";

    internal static byte Opcode(string op) => op switch
    {
        "stream-open" => 19,
        "stream-io" => 20,
        "stream-close" => 21,
        "process-open" => 22,
        _ => throw new InvalidDataException("unknown stream opcode"),
    };

    internal static void Validate(Operation op, byte[] b)
    {
        if (op.Op == "process-open")
        {
            if (op.Path != "EXE1" || b.Length != 0) throw new InvalidDataException("invalid process stream request");
            return;
        }
        if (op.Op == "stream-open")
        {
            if (b.Length != 0 || string.IsNullOrEmpty(op.Path) || op.Path[0] == '0'
                || op.Path.Any(c => c < '0' || c > '9')
                || !int.TryParse(op.Path, NumberStyles.None, CultureInfo.InvariantCulture, out int port)
                || port is < 1 or > 65535)
                throw new InvalidDataException("invalid stream-open port");
            return;
        }
        if (op.Path.Length != 32 || op.Path.Any(c => !(c is >= '0' and <= '9' or >= 'a' and <= 'f')))
            throw new InvalidDataException("bad stream handle");
        if (op.Op == "stream-close")
        {
            if (b.Length != 0) throw new InvalidDataException("invalid stream-close payload");
            return;
        }
        if (op.Op == "stream-io")
        {
            if (b.Length < 4 || b.Length > 4 + MaxWrite) throw new InvalidDataException("invalid stream-io length");
            uint flags = BinaryPrimitives.ReadUInt32LittleEndian(b);
            if ((flags & ~FlagHalfCloseWr) != 0) throw new InvalidDataException("invalid stream-io flags");
            return;
        }
        throw new InvalidDataException("unknown stream operation");
    }

    static string ParseToken(byte[] b)
    {
        if (b.Length != 24) throw new IOException("matching guest agent with loopback stream support required");
        return Convert.ToHexString(b.AsSpan(0, 16)).ToLowerInvariant();
    }

    internal readonly record struct Batch(int Accepted, bool RdEof, bool WrClosed, int ErrorCode, byte[] Output);

    static Batch ParseBatch(byte[] b, int sent)
    {
        if (b.Length < 12 || b.Length > 12 + MaxRead) throw new IOException("invalid stream-io reply");
        int accepted = BinaryPrimitives.ReadInt32LittleEndian(b);
        uint status = BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(4));
        int err = BinaryPrimitives.ReadInt32LittleEndian(b.AsSpan(8));
        if (accepted < 0 || accepted > sent) throw new IOException("invalid stream-io accepted byte count");
        return new Batch(accepted, (status & StatusRdEof) != 0, (status & StatusWrClosed) != 0, err, b[12..]);
    }

    internal static bool ProbeLoopback(string name, int guestPort, int timeoutSeconds = 5)
    {
        if (guestPort is < 1 or > 65535) return false;
        try
        {
            var inst = Workspace.Get(name);
            using var client = new Control.PersistentClient(Workspace.Pipe(inst));
            var opened = client.Request(new Operation("stream-open", guestPort.ToString(CultureInfo.InvariantCulture), "", timeoutSeconds));
            if (opened.Exit != 0) return false;
            string handle = ParseToken(Convert.FromBase64String(opened.Base64));
            try { _ = client.Request(new Operation("stream-close", handle, "", 5)); } catch { }
            return true;
        }
        catch (Exception e) when (e is IOException or TimeoutException or UnauthorizedAccessException or OperationCanceledException)
        {
            return false;
        }
    }

    internal static int RelayStdio(string name, int guestPort)
    {
        if (guestPort is < 1 or > 65535) throw new ArgumentException("guest port 1..65535");
        var inst = Workspace.Get(name);
        using var client = new Control.PersistentClient(Workspace.Pipe(inst));
        var opened = client.Request(new Operation("stream-open", guestPort.ToString(CultureInfo.InvariantCulture), "", 15));
        if (opened.Exit != 0)
            throw new IOException($"cannot connect to guest 127.0.0.1:{guestPort} via control stream (errno {opened.Exit})");
        string handle = ParseToken(Convert.FromBase64String(opened.Base64));

        using var stdin = Console.OpenStandardInput();
        using var stdout = Console.OpenStandardOutput();
        var pending = new Queue<byte>();
        var queueLock = new object();
        var spaceAvailable = new ManualResetEventSlim(true);
        bool stdinEof = false;
        bool stopReader = false;

        var reader = Task.Run(() =>
        {
            byte[] buf = new byte[16384];
            try
            {
                while (!Volatile.Read(ref stopReader))
                {
                    int n = stdin.Read(buf, 0, buf.Length);
                    if (n <= 0) break;
                    int offset = 0;
                    while (offset < n && !Volatile.Read(ref stopReader))
                    {
                        lock (queueLock)
                        {
                            int free = MaxBufferedStdin - pending.Count;
                            if (free > 0)
                            {
                                int take = Math.Min(free, n - offset);
                                for (int i = 0; i < take; i++) pending.Enqueue(buf[offset + i]);
                                offset += take;
                                if (pending.Count >= MaxBufferedStdin) spaceAvailable.Reset();
                                continue;
                            }
                        }
                        spaceAvailable.Wait(50);
                    }
                }
            }
            catch (Exception e) when (e is IOException or ObjectDisposedException or InvalidOperationException) { }
            finally
            {
                lock (queueLock) stdinEof = true;
            }
        });

        try
        {
            byte[] sendBuf = new byte[4 + MaxWrite];
            bool halfCloseSent = false;
            while (true)
            {
                int chunkLen = 0;
                bool wantHalfClose = false;
                lock (queueLock)
                {
                    if (pending.Count > 0)
                    {
                        chunkLen = Math.Min(MaxWrite, pending.Count);
                        int i = 0;
                        foreach (byte b in pending)
                        {
                            sendBuf[4 + i++] = b;
                            if (i == chunkLen) break;
                        }
                    }
                    if (stdinEof && pending.Count == chunkLen && !halfCloseSent)
                        wantHalfClose = true;
                }

                uint flags = wantHalfClose ? FlagHalfCloseWr : 0u;
                BinaryPrimitives.WriteUInt32LittleEndian(sendBuf, flags);
                string payloadB64 = Convert.ToBase64String(sendBuf, 0, 4 + chunkLen);
                var reply = client.Request(new Operation("stream-io", handle, payloadB64, 30));
                if (reply.Exit != 0)
                    throw new IOException($"guest control stream io failed (errno {reply.Exit})");

                var batch = ParseBatch(Convert.FromBase64String(reply.Base64), chunkLen);
                if (batch.Accepted > 0)
                {
                    lock (queueLock)
                    {
                        for (int i = 0; i < batch.Accepted && pending.Count > 0; i++) pending.Dequeue();
                        if (pending.Count < MaxBufferedStdin) spaceAvailable.Set();
                    }
                }
                if (wantHalfClose && batch.Accepted == chunkLen) halfCloseSent = true;
                if (batch.Output.Length > 0)
                {
                    stdout.Write(batch.Output, 0, batch.Output.Length);
                    stdout.Flush();
                }
                if (batch.RdEof) break;
                if (batch.WrClosed && batch.ErrorCode != 0) break;
            }
            return 0;
        }
        finally
        {
            Volatile.Write(ref stopReader, true);
            spaceAvailable.Set();
            try { _ = client.Request(new Operation("stream-close", handle, "", 5)); } catch { }
            try { stdin.Close(); } catch { }
            try { reader.Wait(500); } catch { }
            spaceAvailable.Dispose();
        }
    }
}
