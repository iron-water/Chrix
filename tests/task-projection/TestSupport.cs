// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Text;
using Chrix.Tasks.Projection;

namespace Chrix.Tasks.Projection.Tests;

sealed class CheckFailedException(string message) : Exception(message);

static class Check
{
    public static void True(bool condition, string message)
    {
        if (!condition) throw new CheckFailedException(message);
    }

    public static void False(bool condition, string message) => True(!condition, message);

    public static void Equal<T>(T expected, T actual, string message)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
            throw new CheckFailedException($"{message}: expected [{Format(expected)}], got [{Format(actual)}]");
    }

    public static void NotEqual<T>(T notExpected, T actual, string message)
    {
        if (EqualityComparer<T>.Default.Equals(notExpected, actual))
            throw new CheckFailedException($"{message}: value unexpectedly equals [{Format(actual)}]");
    }

    public static void Bytes(ReadOnlySpan<byte> expected, ReadOnlySpan<byte> actual, string message)
    {
        if (!expected.SequenceEqual(actual))
            throw new CheckFailedException($"{message}: expected {Convert.ToHexString(expected)}, got {Convert.ToHexString(actual)}");
    }

    public static void Text(string expected, ReadOnlySpan<byte> actual, string message)
        => Bytes(Encoding.UTF8.GetBytes(expected), actual, message);

    public static TException Throws<TException>(Action action, string message) where TException : Exception
    {
        try
        {
            action();
        }
        catch (TException e)
        {
            return e;
        }
        catch (Exception e)
        {
            throw new CheckFailedException($"{message}: expected {typeof(TException).Name}, got {e.GetType().Name}: {e.Message}");
        }
        throw new CheckFailedException($"{message}: expected {typeof(TException).Name}, nothing was thrown");
    }

    static string Format<T>(T value) => value switch
    {
        null => "<null>",
        byte[] bytes => Convert.ToHexString(bytes),
        _ => value.ToString() ?? "",
    };
}

static class TestRunner
{
    static int _passed;
    static int _failed;

    public static void Run(string name, Action body)
    {
        try
        {
            body();
            _passed++;
            Console.WriteLine($"ok   {name}");
        }
        catch (Exception e)
        {
            _failed++;
            Console.Error.WriteLine($"FAIL {name}: {e.GetType().Name}: {e.Message}");
            if (e is not CheckFailedException) Console.Error.WriteLine(e.StackTrace);
        }
    }

    public static int Summary()
    {
        Console.WriteLine($"--- {_passed} passed, {_failed} failed");
        return _failed == 0 ? 0 : 1;
    }
}

static class Bytes
{
    public static byte[] U32(uint value)
    {
        byte[] b = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(b, value);
        return b;
    }

    public static byte[] U64(ulong value)
    {
        byte[] b = new byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(b, value);
        return b;
    }

    public static byte[] Concat(params byte[][] parts)
    {
        int total = 0;
        foreach (var part in parts) total += part.Length;
        byte[] result = new byte[total];
        int at = 0;
        foreach (var part in parts)
        {
            part.CopyTo(result, at);
            at += part.Length;
        }
        return result;
    }

    public static byte[] CString(string value)
    {
        byte[] raw = Encoding.UTF8.GetBytes(value);
        byte[] result = new byte[raw.Length + 1];
        raw.CopyTo(result, 0);
        return result;
    }
}

sealed class FuseReply
{
    public static readonly FuseReply NoReply = new(false, 0, 0, []);

    FuseReply(bool hasReply, int error, ulong unique, byte[] body)
    {
        HasReply = hasReply;
        Error = error;
        Unique = unique;
        Body = body;
    }

    public bool HasReply { get; }
    public int Error { get; } // 0 or negative errno
    public int Errno => -Error;
    public ulong Unique { get; }
    public byte[] Body { get; }
    public bool Ok => Error == 0;

    public static FuseReply Parse(byte[] raw, ulong expectedUnique)
    {
        Check.True(raw.Length >= FuseWire.OutHeaderSize, "reply shorter than fuse_out_header");
        var header = FuseWire.ParseOutHeader(raw);
        Check.Equal((uint)raw.Length, header.Length, "out header length matches reply length");
        Check.Equal(expectedUnique, header.Unique, "out header unique matches request");
        if (header.Error != 0) Check.Equal(FuseWire.OutHeaderSize, raw.Length, "error reply must not carry a body");
        return new FuseReply(true, header.Error, header.Unique, raw[FuseWire.OutHeaderSize..]);
    }

    public byte[] ExpectOk(string what = "call")
    {
        Check.Equal(0, Error, $"{what} should succeed (errno {Errno})");
        return Body;
    }

    public void ExpectErrno(int errno, string what = "call")
    {
        Check.Equal(-errno, Error, $"{what} should fail with errno {errno}");
    }
}

readonly record struct AttrOut(ulong Ino, ulong Size, ulong Blocks, ulong Atime, ulong Mtime, ulong Ctime,
    uint AtimeNsec, uint MtimeNsec, uint CtimeNsec, uint Mode, uint Nlink, uint Uid, uint Gid, uint Rdev,
    uint Blksize, uint Flags, ulong AttrValid)
{
    public static AttrOut Parse(byte[] body)
    {
        Check.Equal(FuseWire.AttrOutSize, body.Length, "attr_out size");
        return ParseAttr(body, 16, BinaryPrimitives.ReadUInt64LittleEndian(body));
    }

    public static AttrOut ParseEntryAttr(byte[] body)
    {
        Check.Equal(FuseWire.EntryOutSize, body.Length, "entry_out size");
        return ParseAttr(body, 40, BinaryPrimitives.ReadUInt64LittleEndian(body.AsSpan(24)));
    }

    static AttrOut ParseAttr(byte[] body, int at, ulong attrValid)
    {
        var span = body.AsSpan(at);
        return new AttrOut(
            BinaryPrimitives.ReadUInt64LittleEndian(span),
            BinaryPrimitives.ReadUInt64LittleEndian(span[8..]),
            BinaryPrimitives.ReadUInt64LittleEndian(span[16..]),
            BinaryPrimitives.ReadUInt64LittleEndian(span[24..]),
            BinaryPrimitives.ReadUInt64LittleEndian(span[32..]),
            BinaryPrimitives.ReadUInt64LittleEndian(span[40..]),
            BinaryPrimitives.ReadUInt32LittleEndian(span[48..]),
            BinaryPrimitives.ReadUInt32LittleEndian(span[52..]),
            BinaryPrimitives.ReadUInt32LittleEndian(span[56..]),
            BinaryPrimitives.ReadUInt32LittleEndian(span[60..]),
            BinaryPrimitives.ReadUInt32LittleEndian(span[64..]),
            BinaryPrimitives.ReadUInt32LittleEndian(span[68..]),
            BinaryPrimitives.ReadUInt32LittleEndian(span[72..]),
            BinaryPrimitives.ReadUInt32LittleEndian(span[76..]),
            BinaryPrimitives.ReadUInt32LittleEndian(span[80..]),
            BinaryPrimitives.ReadUInt32LittleEndian(span[84..]),
            attrValid);
    }
}

readonly record struct EntryOut(ulong NodeId, ulong Generation, ulong EntryValid, ulong AttrValid, AttrOut Attr)
{
    public static EntryOut Parse(byte[] body)
    {
        Check.Equal(FuseWire.EntryOutSize, body.Length, "entry_out size");
        return new EntryOut(
            BinaryPrimitives.ReadUInt64LittleEndian(body),
            BinaryPrimitives.ReadUInt64LittleEndian(body.AsSpan(8)),
            BinaryPrimitives.ReadUInt64LittleEndian(body.AsSpan(16)),
            BinaryPrimitives.ReadUInt64LittleEndian(body.AsSpan(24)),
            AttrOut.ParseEntryAttr(body));
    }
}

readonly record struct OpenOut(ulong Fh, uint OpenFlags)
{
    public static OpenOut Parse(byte[] body)
    {
        Check.Equal(FuseWire.OpenOutSize, body.Length, "open_out size");
        return new OpenOut(BinaryPrimitives.ReadUInt64LittleEndian(body),
            BinaryPrimitives.ReadUInt32LittleEndian(body.AsSpan(8)));
    }
}

readonly record struct DirentOut(ulong Ino, ulong Off, uint Type, string Name);

sealed class FuseClient
{
    readonly ReadOnlyFuseProjection _session;
    ulong _unique = 1;

    public FuseClient(ReadOnlyFuseProjection session)
    {
        _session = session;
    }

    public ReadOnlyFuseProjection Session => _session;
    public ulong NextUnique => _unique;

    public byte[] Build(FuseOpcode opcode, ulong nodeId, byte[]? body = null, uint uid = 0, uint gid = 0,
        ulong? unique = null, ushort totalExtLen = 0, ushort padding = 0)
    {
        body ??= [];
        byte[] frame = new byte[FuseWire.InHeaderSize + body.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(frame, (uint)frame.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(4), (uint)opcode);
        BinaryPrimitives.WriteUInt64LittleEndian(frame.AsSpan(8), unique ?? _unique++);
        BinaryPrimitives.WriteUInt64LittleEndian(frame.AsSpan(16), nodeId);
        BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(24), uid);
        BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(28), gid);
        BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(32), 1);
        BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(36), totalExtLen);
        BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(38), padding);
        body.CopyTo(frame.AsSpan(FuseWire.InHeaderSize));
        return frame;
    }

    public FuseReply Call(FuseOpcode opcode, ulong nodeId = 0, byte[]? body = null, uint uid = 0, uint gid = 0)
    {
        ulong unique = _unique++;
        byte[]? raw = _session.Process(Build(opcode, nodeId, body, uid, gid, unique));
        if (raw == null) return FuseReply.NoReply;
        return FuseReply.Parse(raw, unique);
    }

    public void Init(uint minor = 38, uint maxReadahead = 131072,
        uint flags = FuseInitFlags.AsyncRead | FuseInitFlags.ParallelDirops | FuseInitFlags.MaxPages,
        bool extended = true)
    {
        byte[] body = new byte[extended ? FuseWire.InitInSizeV36 : FuseWire.InitInSize];
        BinaryPrimitives.WriteUInt32LittleEndian(body, 7);
        BinaryPrimitives.WriteUInt32LittleEndian(body.AsSpan(4), minor);
        BinaryPrimitives.WriteUInt32LittleEndian(body.AsSpan(8), maxReadahead);
        BinaryPrimitives.WriteUInt32LittleEndian(body.AsSpan(12), flags);
        var reply = Call(FuseOpcode.Init, 0, body);
        reply.ExpectOk("INIT");
        Check.Equal(FuseWire.InitOutSize, reply.Body.Length, "INIT reply size");
    }

    public EntryOut Lookup(ulong parent, string name, bool expectOk = true)
    {
        var reply = Call(FuseOpcode.Lookup, parent, Bytes.CString(name));
        if (!expectOk)
        {
            reply.ExpectErrno(FuseErrno.ENOENT, $"lookup '{name}'");
            return default;
        }
        return EntryOut.Parse(reply.ExpectOk($"lookup '{name}'"));
    }

    public void LookupErrno(ulong parent, string name, int errno)
        => Call(FuseOpcode.Lookup, parent, Bytes.CString(name)).ExpectErrno(errno, $"lookup '{name}'");

    public AttrOut Getattr(ulong nodeId)
        => AttrOut.Parse(Call(FuseOpcode.Getattr, nodeId, new byte[FuseWire.GetattrInSize]).ExpectOk("getattr"));

    public OpenOut Open(ulong nodeId, uint flags = 0)
        => OpenOut.Parse(Call(FuseOpcode.Open, nodeId, Bytes.Concat(Bytes.U32(flags), Bytes.U32(0))).ExpectOk("open"));

    public OpenOut Opendir(ulong nodeId, uint flags = 0)
        => OpenOut.Parse(Call(FuseOpcode.Opendir, nodeId, Bytes.Concat(Bytes.U32(flags), Bytes.U32(0))).ExpectOk("opendir"));

    public byte[] Read(ulong nodeId, ulong fh, ulong offset, uint size)
        => Call(FuseOpcode.Read, nodeId, ReadBody(fh, offset, size)).ExpectOk("read");

    public void Release(ulong nodeId, ulong fh, bool directory = false)
        => Call(directory ? FuseOpcode.Releasedir : FuseOpcode.Release, nodeId, ReleaseBody(fh)).ExpectOk("release");

    public void ReleaseErrno(ulong nodeId, ulong fh, int errno, bool directory = false)
        => Call(directory ? FuseOpcode.Releasedir : FuseOpcode.Release, nodeId, ReleaseBody(fh)).ExpectErrno(errno, "release");

    public void Forget(ulong nodeId, ulong nlookup)
    {
        var reply = Call(FuseOpcode.Forget, nodeId, Bytes.U64(nlookup));
        Check.False(reply.HasReply, "FORGET must not produce a reply");
    }

    public List<DirentOut> Readdir(ulong nodeId, ulong fh, uint size = 4096, ulong offset = 0)
    {
        var body = Call(FuseOpcode.Readdir, nodeId, ReadBody(fh, offset, size)).ExpectOk("readdir");
        return ParseDirents(body);
    }

    public List<DirentOut> ReaddirAll(ulong nodeId, ulong fh, uint size = 4096)
    {
        var result = new List<DirentOut>();
        ulong offset = 0;
        while (true)
        {
            var page = Readdir(nodeId, fh, size, offset);
            if (page.Count == 0) break;
            result.AddRange(page);
            offset = page[^1].Off;
            if (result.Count > 20000) throw new CheckFailedException("readdir did not terminate");
        }
        return result;
    }

    public static byte[] ReadBody(ulong fh, ulong offset, uint size, uint flags = 0, uint padding = 0)
    {
        byte[] body = new byte[FuseWire.ReadInSize];
        BinaryPrimitives.WriteUInt64LittleEndian(body, fh);
        BinaryPrimitives.WriteUInt64LittleEndian(body.AsSpan(8), offset);
        BinaryPrimitives.WriteUInt32LittleEndian(body.AsSpan(16), size);
        BinaryPrimitives.WriteUInt32LittleEndian(body.AsSpan(20), flags);
        BinaryPrimitives.WriteUInt64LittleEndian(body.AsSpan(24), 0);
        BinaryPrimitives.WriteUInt32LittleEndian(body.AsSpan(32), 0);
        BinaryPrimitives.WriteUInt32LittleEndian(body.AsSpan(36), padding);
        return body;
    }

    public static byte[] ReleaseBody(ulong fh)
    {
        byte[] body = new byte[FuseWire.ReleaseInSize];
        BinaryPrimitives.WriteUInt64LittleEndian(body, fh);
        return body;
    }

    public static List<DirentOut> ParseDirents(byte[] body)
    {
        var result = new List<DirentOut>();
        int at = 0;
        while (at < body.Length)
        {
            Check.True(body.Length - at >= FuseWire.DirentHeaderSize, "dirent header fits in reply");
            ulong ino = BinaryPrimitives.ReadUInt64LittleEndian(body.AsSpan(at));
            ulong off = BinaryPrimitives.ReadUInt64LittleEndian(body.AsSpan(at + 8));
            uint namelen = BinaryPrimitives.ReadUInt32LittleEndian(body.AsSpan(at + 16));
            uint type = BinaryPrimitives.ReadUInt32LittleEndian(body.AsSpan(at + 20));
            Check.True(namelen is > 0 and <= FuseWire.MaxNameLength, "dirent namelen in range");
            int raw = FuseWire.DirentHeaderSize + (int)namelen;
            int aligned = FuseWire.Align8(raw);
            Check.True(at + aligned <= body.Length, "dirent record fits in reply");
            string name = Encoding.UTF8.GetString(body, at + FuseWire.DirentHeaderSize, (int)namelen);
            result.Add(new DirentOut(ino, off, type, name));
            at += aligned;
        }
        return result;
    }
}

static class Fixtures
{
    public static CasManifestEntry File(string path, string digest, long size, long mtimeNs = 100,
        int mode = -1, uint uid = 0, uint gid = 0) => new()
        {
            Path = path,
            Kind = CasEntryKind.File,
            Digest = digest,
            Size = size,
            Mode = mode,
            MtimeNs = mtimeNs,
            Uid = uid,
            Gid = gid,
        };

    public static CasManifestEntry Dir(string path, long mtimeNs = 100, int mode = -1) => new()
    {
        Path = path,
        Kind = CasEntryKind.Directory,
        Mode = mode,
        MtimeNs = mtimeNs,
    };

    public static CasManifestEntry Link(string path, string target, long mtimeNs = 100) => new()
    {
        Path = path,
        Kind = CasEntryKind.Symlink,
        LinkTarget = target,
        MtimeNs = mtimeNs,
    };

    public static CasManifestEntry FileFrom(MemoryCasObjectSource objects, string path, string content,
        long mtimeNs = 100, int mode = -1)
    {
        byte[] data = Encoding.UTF8.GetBytes(content);
        string digest = objects.Put(data);
        return File(path, digest, data.Length, mtimeNs, mode);
    }
}
