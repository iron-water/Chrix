// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Text;

namespace Chrix.Product;

internal readonly record struct GuestReply(int Exit, byte[] Stdout, byte[] Stderr);

/*
 * Byte-level guest file access over the broker control pipe, shared by every desktop feature
 * (Cloud Files hydration/write-back, ssh key install, vscode-server pre-seeding, disk resize).
 *
 * The guest agent owns the actual file: `file-write` creates an unnamed (O_TMPFILE) inode in the
 * destination directory and only `file-seal` links it into place, refusing to replace anything, so a
 * partially uploaded file never appears. Reads are streamed back in 48 KiB blocks and the transfer is
 * aborted explicitly on any failure (the guest also expires it after 60 s of inactivity).
 * No Windows path, no shell string and no elevated helper is involved in this layer.
 */
internal sealed class GuestStream
{
    internal const int Block = 49152;
    const long MaxBytes = 1L << 30;

    readonly string pipe;

    internal GuestStream(string pipeName) { pipe = pipeName; }

    static CancellationToken Token(int seconds)
    {
        var cts = new CancellationTokenSource();
        cts.CancelAfter(TimeSpan.FromSeconds(seconds + 12));
        return cts.Token;
    }

    internal Outcome Call(Operation request, int timeout = 60)
        => Control.Request(pipe, request with { Timeout = timeout }, Token(timeout)).GetAwaiter().GetResult();

    // Structured guest program invocation: the program and its argv are data, never a shell command.
    internal GuestReply Run(string program, string[] args, int timeout = 60)
    {
        var reply = Call(GuestProgram.Pack(program, args, "/", [], timeout), timeout);
        var (stdout, stderr) = GuestProgram.Split(reply);
        return new GuestReply(reply.Exit, stdout, stderr);
    }

    void Require(string guestPath)
    {
        if (!guestPath.StartsWith('/') || guestPath.Length < 2 || guestPath.EndsWith('/') || guestPath.Contains('\0'))
            throw new ArgumentException("expected an absolute guest file path");
    }

    static byte[] Size(long value)
    {
        byte[] buffer = new byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(buffer, value);
        return buffer;
    }

    static string Handle(Outcome reply)
    {
        var head = Convert.FromBase64String(reply.Base64);
        if (head.Length != 24) throw new IOException("guest file stream framing");
        return Convert.ToHexStringLower(head.AsSpan(0, 16));
    }

    // Returns null when the guest refused the request (missing parent directory, existing leaf, quota).
    string? Begin(string guestPath, long length)
    {
        var reply = Call(new Operation("file-write", guestPath, Convert.ToBase64String(Size(length))));
        return reply.Exit == 0 ? Handle(reply) : null;
    }

    void Send(string handle, long offset, ReadOnlySpan<byte> data)
    {
        byte[] payload = new byte[8 + data.Length];
        BinaryPrimitives.WriteInt64LittleEndian(payload, offset);
        data.CopyTo(payload.AsSpan(8));
        var reply = Call(new Operation("file-data", handle, Convert.ToBase64String(payload)));
        if (reply.Exit != 0) throw new IOException($"guest write failed ({reply.Exit})");
    }

    void Abort(string handle)
    {
        try { _ = Call(new Operation("file-abort", handle), 15); }
        catch (Exception e) when (e is IOException or TimeoutException or OperationCanceledException) { }
    }

    // Returns false when the guest declined to create the leaf (EEXIST from a previous upload,
    // missing parent directory, quota). Callers decide whether that is benign.
    internal bool TryWriteFile(string guestPath, ReadOnlySpan<byte> content, int mode = 0)
    {
        Require(guestPath);
        if (content.Length > MaxBytes) throw new IOException("guest file exceeds the 1 GiB limit");
        return Begin(guestPath, content.Length) is { } handle && Finish(guestPath, handle, content, mode);
    }

    bool Finish(string guestPath, string handle, ReadOnlySpan<byte> content, int mode)
    {
        bool sealedTransfer = false;
        try
        {
            for (long offset = 0; offset < content.Length;)
            {
                int count = (int)Math.Min(Block, content.Length - offset);
                Send(handle, offset, content.Slice((int)offset, count));
                offset += count;
            }
            var seal = Call(new Operation("file-seal", handle));
            if (seal.Exit != 0) throw new IOException($"guest seal failed ({seal.Exit}) for {guestPath}");
            sealedTransfer = true;
        }
        finally
        {
            if (!sealedTransfer) Abort(handle);
        }
        if (mode != 0)
        {
            var chmod = Run("/bin/chmod", [Convert.ToString(mode, 8), guestPath]);
            if (chmod.Exit != 0) throw new IOException($"guest chmod failed ({chmod.Exit}) for {guestPath}");
        }
        return true;
    }

    internal void WriteFile(string guestPath, ReadOnlySpan<byte> content, int mode = 0)
    {
        if (!TryWriteFile(guestPath, content, mode)) throw new IOException($"guest refused to create {guestPath}");
    }

    // Streams an existing local file without materializing it in memory (image/tarball pre-seeding).
    internal void WriteFileFrom(string guestPath, Stream source, long length, int mode = 0)
    {
        Require(guestPath);
        if (length < 0 || length > MaxBytes) throw new IOException("guest file exceeds the 1 GiB limit");
        string handle = Begin(guestPath, length) ?? throw new IOException($"guest refused to create {guestPath}");
        bool sealedTransfer = false;
        try
        {
            byte[] buffer = new byte[Block];
            long offset = 0;
            while (offset < length)
            {
                int count = (int)Math.Min(buffer.Length, length - offset);
                source.ReadExactly(buffer, 0, count);
                Send(handle, offset, buffer.AsSpan(0, count));
                offset += count;
            }
            var seal = Call(new Operation("file-seal", handle));
            if (seal.Exit != 0) throw new IOException($"guest seal failed ({seal.Exit}) for {guestPath}");
            sealedTransfer = true;
        }
        finally
        {
            if (!sealedTransfer) Abort(handle);
        }
        if (mode != 0)
        {
            var chmod = Run("/bin/chmod", [Convert.ToString(mode, 8), guestPath]);
            if (chmod.Exit != 0) throw new IOException($"guest chmod failed ({chmod.Exit}) for {guestPath}");
        }
    }

    // Whole-file read for small control files (host keys, unit files, probe output).
    internal byte[] ReadFile(string guestPath, long maxBytes = 1L << 20)
    {
        Require(guestPath);
        var hello = Call(new Operation("file-read", guestPath));
        if (hello.Exit != 0) throw new IOException($"guest open failed ({hello.Exit}) for {guestPath}");
        var head = Convert.FromBase64String(hello.Base64);
        if (head.Length != 24) throw new IOException("guest file stream framing");
        long total = BinaryPrimitives.ReadInt64LittleEndian(head.AsSpan(16));
        return ReadHandle(guestPath, Convert.ToHexStringLower(head.AsSpan(0, 16)), total, 0, total, maxBytes);
    }

    // The guest file agent is a sequential block transport, not pread. Retain
    // only the intersection of each real block with the hydration window.
    internal byte[] ReadRange(string guestPath, long offset, long length)
    {
        Require(guestPath);
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        ArgumentOutOfRangeException.ThrowIfNegative(length);
        var hello = Call(new Operation("file-read", guestPath));
        if (hello.Exit != 0) throw new IOException($"guest open failed ({hello.Exit}) for {guestPath}");
        var head = Convert.FromBase64String(hello.Base64);
        if (head.Length != 24) throw new IOException("guest file stream framing");
        long total = BinaryPrimitives.ReadInt64LittleEndian(head.AsSpan(16));
        long start = Math.Min(offset, total);
        return ReadHandle(guestPath, Convert.ToHexStringLower(head.AsSpan(0, 16)), total,
            start, start + Math.Min(length, total - start), Array.MaxLength);
    }

    byte[] ReadHandle(string guestPath, string handle, long total, long start, long end, long maximum)
    {
        bool released = false;
        try
        {
            if (total < 0 || end - start > Math.Min(maximum, Array.MaxLength))
                throw new IOException("invalid or excessive guest read length");
            byte[] data = new byte[end - start];
            long offset = 0;
            while (data.Length != 0 && offset < end)
            {
                int want = (int)Math.Min(Block, total - offset);
                var reply = Call(new Operation("file-data", handle, Convert.ToBase64String(Size(offset))));
                if (reply.Exit != 0) throw new IOException($"guest read failed ({reply.Exit}) for {guestPath}");
                byte[] chunk = Convert.FromBase64String(reply.Base64);
                if (chunk.Length != want) throw new IOException("short guest read");
                long first = Math.Max(offset, start), last = Math.Min(offset + want, end);
                if (first < last)
                    chunk.AsSpan((int)(first - offset), (int)(last - first)).CopyTo(data.AsSpan((int)(first - start)));
                offset += want;
            }
            if (offset == total)
            {
                var done = Call(new Operation("file-seal", handle));
                if (done.Exit != 0) throw new IOException($"guest file changed while reading ({done.Exit})");
                released = true;
            }
            return data;
        }
        finally { if (!released) Abort(handle); }
    }

    internal string ReadText(string guestPath, long maxBytes = 1L << 20) => Encoding.UTF8.GetString(ReadFile(guestPath, maxBytes));
}
