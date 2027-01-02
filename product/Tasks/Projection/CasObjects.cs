// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Chrix.Tasks.Projection;

public enum CasObjectError
{
    Missing,
    DigestMismatch,
    InvalidFormat,
    TooLarge,
    SizeMismatch,
    SourceFailure,
}

public sealed class CasObjectException : Exception
{
    public CasObjectError Code { get; }
    public string? Digest { get; }

    public CasObjectException(CasObjectError code, string? digest, string message, Exception? inner = null)
        : base(message, inner)
    {
        Code = code;
        Digest = digest;
    }
}

// External object supply. Implementations must return the exact payload for a
// canonical lowercase SHA-256 hex digest, or throw CasObjectException.
public interface ICasObjectSource
{
    ReadOnlyMemory<byte> ReadObject(string digest);
}

public sealed class MemoryCasObjectSource : ICasObjectSource
{
    readonly Dictionary<string, ReadOnlyMemory<byte>> _objects = new(StringComparer.Ordinal);

    public int Count => _objects.Count;

    // Stores the content under its own digest and returns that digest.
    public string Put(ReadOnlySpan<byte> content)
    {
        string digest = CasDigest.ComputeHex(content);
        _objects[digest] = content.ToArray();
        return digest;
    }

    // Stores content under a caller-declared digest after verifying it.
    public void Put(string digest, ReadOnlySpan<byte> content)
    {
        if (!CasDigest.TryNormalize(digest, out string canonical))
            throw new CasObjectException(CasObjectError.InvalidFormat, digest, $"not a SHA-256 digest: '{digest}'");
        string actual = CasDigest.ComputeHex(content);
        if (!string.Equals(actual, canonical, StringComparison.Ordinal))
            throw new CasObjectException(CasObjectError.DigestMismatch, canonical,
                $"content hashes to {actual}, not {canonical}");
        _objects[canonical] = content.ToArray();
    }

    public ReadOnlyMemory<byte> ReadObject(string digest)
    {
        if (!CasDigest.TryNormalize(digest, out string canonical))
            throw new CasObjectException(CasObjectError.InvalidFormat, digest, $"not a SHA-256 digest: '{digest}'");
        if (!_objects.TryGetValue(canonical, out var data))
            throw new CasObjectException(CasObjectError.Missing, canonical, $"object {canonical} is not present");
        return data;
    }
}

public sealed record CasObjectRecord(string Digest, ReadOnlyMemory<byte> Data);

// Self-contained bundle format for passing objects alongside a manifest:
//
//   "CHXCAS01" (8 bytes) | version u32 (=1) | reserved u32 (=0)
//   repeat until clean EOF:
//       digest (32 raw SHA-256 bytes) | length u64 | payload (length bytes)
//
// The reader verifies every payload against its digest and rejects truncated,
// oversized, or malformed streams instead of returning partial data.
public sealed class CasObjectStream : ICasObjectSource
{
    public static ReadOnlySpan<byte> Magic => "CHXCAS01"u8;
    public const uint FormatVersion = 1;
    public const int HeaderSize = 16;
    public const int RecordHeaderSize = 40;

    public const long DefaultMaxObjectBytes = 256L * 1024 * 1024;
    public const long DefaultMaxTotalBytes = 1024L * 1024 * 1024;

    readonly Dictionary<string, ReadOnlyMemory<byte>> _objects;

    CasObjectStream(Dictionary<string, ReadOnlyMemory<byte>> objects, long totalBytes)
    {
        _objects = objects;
        TotalBytes = totalBytes;
    }

    public int ObjectCount => _objects.Count;
    public long TotalBytes { get; }

    public ReadOnlyMemory<byte> ReadObject(string digest)
    {
        if (!CasDigest.TryNormalize(digest, out string canonical))
            throw new CasObjectException(CasObjectError.InvalidFormat, digest, $"not a SHA-256 digest: '{digest}'");
        if (!_objects.TryGetValue(canonical, out var data))
            throw new CasObjectException(CasObjectError.Missing, canonical, $"object {canonical} is not present in the stream");
        return data;
    }

    public static CasObjectStream Read(Stream stream, long maxObjectBytes = DefaultMaxObjectBytes,
        long maxTotalBytes = DefaultMaxTotalBytes)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (maxObjectBytes < 0 || maxObjectBytes > int.MaxValue)
            throw new ArgumentOutOfRangeException(nameof(maxObjectBytes));
        if (maxTotalBytes < 0)
            throw new ArgumentOutOfRangeException(nameof(maxTotalBytes));

        byte[] header = new byte[HeaderSize];
        if (!TryReadExact(stream, header))
            throw new CasObjectException(CasObjectError.InvalidFormat, null, "object stream header is truncated");
        if (!header.AsSpan(0, 8).SequenceEqual(Magic))
            throw new CasObjectException(CasObjectError.InvalidFormat, null, "object stream magic is invalid");
        uint version = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(8));
        uint reserved = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(12));
        if (version != FormatVersion)
            throw new CasObjectException(CasObjectError.InvalidFormat, null, $"unsupported object stream version {version}");
        if (reserved != 0)
            throw new CasObjectException(CasObjectError.InvalidFormat, null, "object stream reserved field must be zero");

        var objects = new Dictionary<string, ReadOnlyMemory<byte>>(StringComparer.Ordinal);
        long total = 0;
        byte[] recordHeader = new byte[RecordHeaderSize];
        while (true)
        {
            int first = stream.ReadByte();
            if (first < 0) break; // clean EOF at a record boundary
            recordHeader[0] = (byte)first;
            if (!TryReadExact(stream, recordHeader.AsSpan(1)))
                throw new CasObjectException(CasObjectError.InvalidFormat, null, "object stream record header is truncated");

            string digest = Convert.ToHexStringLower(recordHeader.AsSpan(0, 32));
            ulong length = BinaryPrimitives.ReadUInt64LittleEndian(recordHeader.AsSpan(32));
            if (length > (ulong)maxObjectBytes || length > int.MaxValue)
                throw new CasObjectException(CasObjectError.TooLarge, digest, $"object {digest} declares disallowed length {length}");
            if ((long)length > maxTotalBytes - total)
                throw new CasObjectException(CasObjectError.TooLarge, digest, "object stream exceeds the total byte budget");

            byte[] payload = new byte[(int)length];
            if (!TryReadExact(stream, payload))
                throw new CasObjectException(CasObjectError.InvalidFormat, digest, $"object {digest} payload is truncated");

            string actual = CasDigest.ComputeHex(payload);
            if (!string.Equals(actual, digest, StringComparison.Ordinal))
                throw new CasObjectException(CasObjectError.DigestMismatch, digest,
                    $"object payload hashes to {actual}, not {digest}");
            total += (long)length;

            if (objects.TryGetValue(digest, out var existing))
            {
                if (existing.Length != payload.Length || !existing.Span.SequenceEqual(payload))
                    throw new CasObjectException(CasObjectError.DigestMismatch, digest, "duplicate digest with different payload");
            }
            else
            {
                objects.Add(digest, payload);
            }
        }
        return new CasObjectStream(objects, total);
    }

    public static void Write(Stream stream, IEnumerable<CasObjectRecord> objects)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(objects);
        Span<byte> header = stackalloc byte[HeaderSize];
        Magic.CopyTo(header);
        BinaryPrimitives.WriteUInt32LittleEndian(header[8..], FormatVersion);
        BinaryPrimitives.WriteUInt32LittleEndian(header[12..], 0);
        stream.Write(header);

        Span<byte> recordHeader = stackalloc byte[RecordHeaderSize];
        foreach (var record in objects)
        {
            if (record is null) throw new ArgumentException("object record is null", nameof(objects));
            if (!CasDigest.TryNormalize(record.Digest, out string digest))
                throw new CasObjectException(CasObjectError.InvalidFormat, record.Digest, $"not a SHA-256 digest: '{record.Digest}'");
            string actual = CasDigest.ComputeHex(record.Data.Span);
            if (!string.Equals(actual, digest, StringComparison.Ordinal))
                throw new CasObjectException(CasObjectError.DigestMismatch, digest, $"object data hashes to {actual}, not {digest}");
            Convert.FromHexString(digest).CopyTo(recordHeader[..32]);
            BinaryPrimitives.WriteUInt64LittleEndian(recordHeader[32..], (ulong)record.Data.Length);
            stream.Write(recordHeader);
            stream.Write(record.Data.Span);
        }
        stream.Flush();
    }

    static bool TryReadExact(Stream stream, Span<byte> buffer)
    {
        int read = 0;
        while (read < buffer.Length)
        {
            int n = stream.Read(buffer[read..]);
            if (n == 0) return false;
            read += n;
        }
        return true;
    }
}
