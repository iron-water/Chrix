// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Security.Cryptography;
using Chrix.Devices;

namespace Chrix.Product;

internal sealed record ReplayMismatch(string Reason, ulong Record, string ExpectedKind, string ActualKind,
    ReplayPosition ExpectedPosition, ReplayPosition ActualPosition, ushort ExpectedOperation, ushort ActualOperation,
    ulong? ExpectedRip = null, ulong? ActualRip = null);

internal sealed class ReplayDiverged(ReplayMismatch mismatch) : Exception(mismatch.Reason)
{
    internal ReplayMismatch Mismatch { get; } = mismatch;
}

// One append-only stream in vCPU order. Request bodies are represented by a hash.
// Only the input returned to the guest is retained. Point and seal records are proof
// data and never drive guest execution.
internal sealed class ReplayTrace : IDisposable
{
    enum Kind : byte { Input = 1, Point = 2, End = 3 }
    const int HeaderBytes = 40;
    internal const long MaxBytes = 1L << 30;
    static ReadOnlySpan<byte> Magic => "CHRXRP1\0"u8;
    readonly FileStream stream;
    readonly bool writing;
    ulong sequence;
    ReplayPosition lastPosition;
    bool ended;

    readonly record struct Frame(Kind Kind, bool Denied, ushort Op, ReplayPosition Position, byte[] Body);

    internal ReplayTrace(FileStream stream, bool writing)
    {
        this.stream = stream;
        this.writing = writing;
        if (writing) stream.Write(Magic);
        else
        {
            Span<byte> magic = stackalloc byte[8];
            if (stream.Length > MaxBytes || stream.ReadAtLeast(magic, magic.Length, false) != magic.Length || !magic.SequenceEqual(Magic))
                throw new InvalidDataException("invalid replay trace header");
        }
    }

    internal ulong Records => sequence;
    internal ReplayPosition LastPosition => lastPosition;

    void Append(Kind kind, ReplayPosition position, ushort op, bool denied, ReadOnlySpan<byte> prefix, ReadOnlySpan<byte> bytes)
    {
        if (!writing || ended) throw new InvalidOperationException("replay trace is closed for writes");
        if (stream.Position > MaxBytes - HeaderBytes - prefix.Length - bytes.Length)
            throw new IOException("replay trace byte limit exceeded");
        Advance(position);
        Span<byte> header = stackalloc byte[HeaderBytes];
        header[0] = (byte)kind;
        header[1] = denied ? (byte)1 : (byte)0;
        BinaryPrimitives.WriteUInt16LittleEndian(header[2..], op);
        BinaryPrimitives.WriteInt32LittleEndian(header[4..], prefix.Length + bytes.Length);
        ReplayWire.WritePosition(header[8..], position);
        BinaryPrimitives.WriteUInt64LittleEndian(header[32..], sequence);
        stream.Write(header);
        stream.Write(prefix);
        stream.Write(bytes);
        ended = kind == Kind.End;
    }

    Frame Read()
    {
        if (writing || ended) throw new InvalidOperationException("replay trace is closed for reads");
        Span<byte> header = stackalloc byte[HeaderBytes];
        stream.ReadExactly(header);
        var kind = (Kind)header[0];
        bool denied = header[1] == 1;
        ushort op = BinaryPrimitives.ReadUInt16LittleEndian(header[2..]);
        int length = BinaryPrimitives.ReadInt32LittleEndian(header[4..]);
        var position = ReplayWire.Position(header[8..]);
        if (header[1] > 1 || BinaryPrimitives.ReadUInt64LittleEndian(header[32..]) != sequence + 1 || length < 0 ||
            length > stream.Length - stream.Position || !(kind switch
            {
                Kind.Input => op != 0 && length >= ReplayWire.HashBytes && length <= ReplayWire.HashBytes + ReplayWire.MaxData &&
                    (!denied || length == ReplayWire.HashBytes),
                Kind.Point => op == 0 && !denied && length == ReplayWire.PointBytes - ReplayWire.PositionBytes,
                Kind.End => op == 0 && !denied && length == ReplayWire.SealBytes - ReplayWire.PositionBytes,
                _ => false,
            })) throw new InvalidDataException("invalid replay trace record");
        Advance(position);
        var body = new byte[length];
        stream.ReadExactly(body);
        ended = kind == Kind.End;
        if (ended && stream.Position != stream.Length) throw new InvalidDataException("bytes after replay terminal state");
        return new(kind, denied, op, position, body);
    }

    void Advance(ReplayPosition position)
    {
        if (position.Boundary == 0 || position.Boundary < lastPosition.Boundary || position.Retired < lastPosition.Retired ||
            position.TimeNs < lastPosition.TimeNs) throw new InvalidDataException("invalid replay record position");
        lastPosition = position;
        sequence = checked(sequence + 1);
    }

    Frame Expect(Kind kind, ReplayPosition position, ushort op)
    {
        var expected = Read();
        if (expected.Kind != kind || expected.Position != position || expected.Op != op)
            throw Mismatch("boundary, channel or instruction count differs", expected, kind, position, op);
        return expected;
    }

    ReplayDiverged Mismatch(string reason, Frame expected, Kind kind, ReplayPosition actual, ushort op,
        ulong? expectedRip = null, ulong? actualRip = null) => new(new(reason, sequence,
            expected.Kind.ToString(), kind.ToString(), expected.Position, actual, expected.Op, op, expectedRip, actualRip));

    internal byte[] Exchange(ReplayPosition position, ushort op, ReadOnlySpan<byte> request, Func<byte[]>? live)
    {
        Span<byte> digest = stackalloc byte[ReplayWire.HashBytes];
        SHA256.HashData(request, digest);
        if (writing)
        {
            byte[] data;
            bool denied = false;
            try { data = (live ?? throw new InvalidOperationException("missing live replay channel"))(); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException)
            { data = []; denied = true; }
            if (data.Length > ReplayWire.MaxData) throw new IOException("oversize replay external input");
            if (!ended) Append(Kind.Input, position, op, denied, digest, data);
            return [denied ? (byte)1 : (byte)0, .. data];
        }
        if (live != null) throw new InvalidOperationException("playback cannot call an external service");
        var expected = Expect(Kind.Input, position, op);
        if (!digest.SequenceEqual(expected.Body.AsSpan(0, ReplayWire.HashBytes)))
            throw Mismatch("guest request differs", expected, Kind.Input, position, op);
        return [expected.Denied ? (byte)1 : (byte)0, .. expected.Body.AsSpan(ReplayWire.HashBytes)];
    }

    internal void Check(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != ReplayWire.PointBytes) throw new InvalidDataException("invalid replay point length");
        var position = ReplayWire.Position(bytes);
        var payload = bytes[ReplayWire.PositionBytes..];
        if (writing) Append(Kind.Point, position, 0, false, payload, []);
        else
        {
            var expected = Expect(Kind.Point, position, 0);
            if (!payload.SequenceEqual(expected.Body))
                throw Mismatch("CPU or device execution differs", expected, Kind.Point, position, 0,
                    BinaryPrimitives.ReadUInt64LittleEndian(expected.Body), BinaryPrimitives.ReadUInt64LittleEndian(payload));
        }
    }

    internal void Seal(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != ReplayWire.SealBytes) throw new InvalidDataException("invalid replay seal length");
        var position = ReplayWire.Position(bytes);
        var payload = bytes[ReplayWire.PositionBytes..];
        if (writing) Append(Kind.End, position, 0, false, payload, []);
        else
        {
            var expected = Expect(Kind.End, position, 0);
            if (!payload.SequenceEqual(expected.Body))
            {
                int size = ReplayWire.HashBytes;
                string reason = !payload[..size].SequenceEqual(expected.Body.AsSpan(0, size)) ? "final guest RAM differs" :
                    !payload.Slice(size, size).SequenceEqual(expected.Body.AsSpan(size, size)) ? "final device state differs" :
                    "final console output differs";
                throw Mismatch(reason, expected, Kind.End, position, 0);
            }
        }
    }

    internal (long Bytes, string Sha256) Commit()
    {
        if (!writing || !ended) throw new InvalidOperationException("unsealed replay trace");
        stream.Flush(true);
        stream.Position = 0;
        return (stream.Length, Convert.ToHexStringLower(SHA256.HashData(stream)));
    }

    public void Dispose() => stream.Dispose();
}
