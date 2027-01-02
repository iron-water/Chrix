// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Text;
using Chrix.Tasks.Projection;

namespace Chrix.Tasks.Projection.Tests;

static class ObjectTests
{
    sealed class DelegateSource : ICasObjectSource
    {
        readonly Func<string, ReadOnlyMemory<byte>> _read;
        public int Calls;

        public DelegateSource(Func<string, ReadOnlyMemory<byte>> read)
        {
            _read = read;
        }

        public ReadOnlyMemory<byte> ReadObject(string digest)
        {
            Calls++;
            return _read(digest);
        }
    }

    static byte[] Header(uint version = 1, uint reserved = 0)
    {
        byte[] header = new byte[CasObjectStream.HeaderSize];
        CasObjectStream.Magic.CopyTo(header);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(8), version);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(12), reserved);
        return header;
    }

    static byte[] Record(string digestHex, byte[] payload)
        => Bytes.Concat(Convert.FromHexString(digestHex), Bytes.U64((ulong)payload.Length), payload);

    static byte[] StreamBytes(params (string Digest, byte[] Payload)[] records)
    {
        var parts = new List<byte[]> { Header() };
        foreach (var (digest, payload) in records) parts.Add(Record(digest, payload));
        return Bytes.Concat(parts.ToArray());
    }

    static CasObjectStream Parse(byte[] data, long maxObject = CasObjectStream.DefaultMaxObjectBytes,
        long maxTotal = CasObjectStream.DefaultMaxTotalBytes)
        => CasObjectStream.Read(new MemoryStream(data), maxObject, maxTotal);

    static CasObjectException StreamRejects(byte[] data, string what,
        long maxObject = CasObjectStream.DefaultMaxObjectBytes, long maxTotal = CasObjectStream.DefaultMaxTotalBytes)
        => Check.Throws<CasObjectException>(() => Parse(data, maxObject, maxTotal), what);

    public static void Run()
    {
        TestRunner.Run("object.stream.roundtrip", () =>
        {
            byte[] alpha = "alpha"u8.ToArray();
            byte[] bravo = "bravo!"u8.ToArray();
            string da = CasDigest.ComputeHex(alpha);
            string db = CasDigest.ComputeHex(bravo);
            var buffer = new MemoryStream();
            CasObjectStream.Write(buffer, [
                new CasObjectRecord(da, alpha),
                new CasObjectRecord(db, bravo),
            ]);
            var stream = Parse(buffer.ToArray());
            Check.Equal(2, stream.ObjectCount, "object count");
            Check.Equal(11L, stream.TotalBytes, "total bytes");
            Check.Bytes(alpha, stream.ReadObject(da).Span, "alpha payload");
            Check.Bytes(bravo, stream.ReadObject(db).Span, "bravo payload");
            Check.Equal(CasObjectError.Missing, Check.Throws<CasObjectException>(
                () => stream.ReadObject(CasDigest.ComputeHex("nope"u8)), "missing object").Code, "missing code");
            Check.Equal(CasObjectError.InvalidFormat, Check.Throws<CasObjectException>(
                () => stream.ReadObject("not-a-digest"), "invalid digest lookup").Code, "invalid digest code");

            var emptyBuffer = new MemoryStream();
            CasObjectStream.Write(emptyBuffer, []);
            var empty = Parse(emptyBuffer.ToArray());
            Check.Equal(0, empty.ObjectCount, "empty stream has no objects");
        });

        TestRunner.Run("object.stream.rejects", () =>
        {
            byte[] alpha = "alpha"u8.ToArray();
            string da = CasDigest.ComputeHex(alpha);
            byte[] good = StreamBytes((da, alpha));

            Check.Equal(CasObjectError.InvalidFormat, StreamRejects([], "empty stream").Code, "empty");
            Check.Equal(CasObjectError.InvalidFormat, StreamRejects([1, 2, 3, 4, 5], "short header").Code, "short header");
            byte[] badMagic = (byte[])good.Clone();
            badMagic[0] = (byte)'X';
            Check.Equal(CasObjectError.InvalidFormat, StreamRejects(badMagic, "bad magic").Code, "bad magic");
            byte[] badVersion = Header(version: 2);
            Check.Equal(CasObjectError.InvalidFormat, StreamRejects(badVersion, "bad version").Code, "bad version");
            byte[] badReserved = Header(reserved: 1);
            Check.Equal(CasObjectError.InvalidFormat, StreamRejects(badReserved, "bad reserved").Code, "bad reserved");
            byte[] shortRecord = Bytes.Concat(Header(), Convert.FromHexString(da), new byte[2]);
            Check.Equal(CasObjectError.InvalidFormat, StreamRejects(shortRecord, "short record header").Code, "short record header");
            byte[] truncatedPayload = Bytes.Concat(Header(), Convert.FromHexString(da), Bytes.U64(5), "alp"u8.ToArray());
            Check.Equal(CasObjectError.InvalidFormat, StreamRejects(truncatedPayload, "truncated payload").Code, "truncated payload");
            Check.Equal(CasObjectError.InvalidFormat, StreamRejects([.. good, 0], "trailing byte").Code, "trailing byte");
            byte[] tampered = (byte[])good.Clone();
            tampered[^1] ^= 0xFF;
            Check.Equal(CasObjectError.DigestMismatch, StreamRejects(tampered, "digest mismatch").Code, "digest mismatch");
            byte[] huge = Bytes.Concat(Header(), Convert.FromHexString(da), Bytes.U64(1024), new byte[0]);
            Check.Equal(CasObjectError.TooLarge, StreamRejects(huge, "object over limit", maxObject: 16).Code, "object limit");
            byte[] overTotal = StreamBytes((da, alpha), (da, alpha));
            Check.Equal(CasObjectError.TooLarge, StreamRejects(overTotal, "total over budget", maxTotal: 6).Code, "total budget");
        });

        TestRunner.Run("object.stream.write.validates", () =>
        {
            byte[] data = "alpha"u8.ToArray();
            string digest = CasDigest.ComputeHex(data);
            Check.Equal(CasObjectError.DigestMismatch, Check.Throws<CasObjectException>(() =>
                CasObjectStream.Write(new MemoryStream(), [new CasObjectRecord(CasDigest.ComputeHex("other"u8), data)]),
                "wrong digest on write").Code, "write digest validation");
            Check.Equal(CasObjectError.InvalidFormat, Check.Throws<CasObjectException>(() =>
                CasObjectStream.Write(new MemoryStream(), [new CasObjectRecord("zz", data)]),
                "invalid digest on write").Code, "write digest format validation");
            Check.True(digest.Length == 64, "sanity digest");
        });

        TestRunner.Run("object.memory.validates", () =>
        {
            var memory = new MemoryCasObjectSource();
            string digest = memory.Put("alpha"u8);
            Check.Equal(1, memory.Count, "memory count");
            Check.Bytes("alpha"u8, memory.ReadObject(digest).Span, "memory payload");
            Check.Equal(CasObjectError.Missing, Check.Throws<CasObjectException>(
                () => memory.ReadObject(CasDigest.ComputeHex("nope"u8)), "memory missing").Code, "missing");
            Check.Equal(CasObjectError.DigestMismatch, Check.Throws<CasObjectException>(
                () => memory.Put(CasDigest.ComputeHex("alpha"u8), "bravo"u8), "memory wrong digest").Code, "put mismatch");
            Check.Equal(CasObjectError.InvalidFormat, Check.Throws<CasObjectException>(
                () => memory.ReadObject("bogus"), "memory bogus digest").Code, "invalid digest");
        });

        TestRunner.Run("object.stream.as.store.source", () =>
        {
            var objects = new MemoryCasObjectSource();
            string alphaDigest = objects.Put("alpha"u8);
            string bravoDigest = objects.Put("bravo!"u8);
            var manifest = CasManifest.Create([
                Fixtures.File("a.txt", alphaDigest, 5),
                Fixtures.File("b.txt", bravoDigest, 6),
            ]);
            var buffer = new MemoryStream();
            CasObjectStream.Write(buffer, [
                new CasObjectRecord(alphaDigest, "alpha"u8.ToArray()),
                new CasObjectRecord(bravoDigest, "bravo!"u8.ToArray()),
            ]);
            var stream = CasObjectStream.Read(new MemoryStream(buffer.ToArray()));
            var store = new ProjectionStore(stream);
            store.Publish(manifest);
            var client = new FuseClient(store.OpenSession());
            client.Init();
            var a = client.Lookup(1, "a.txt");
            var open = client.Open(a.NodeId);
            Check.Text("alpha", client.Read(a.NodeId, open.Fh, 0, 5), "read from object stream");
        });

        TestRunner.Run("fuse.read.fail.closed.missing", () =>
        {
            string digest = CasDigest.ComputeHex("missing"u8);
            var objects = new MemoryCasObjectSource();
            var manifest = CasManifest.Create([Fixtures.File("a.txt", digest, 7)]);
            var store = new ProjectionStore(objects);
            store.Publish(manifest);
            var client = new FuseClient(store.OpenSession());
            client.Init();
            var entry = client.Lookup(1, "a.txt");
            var open = client.Open(entry.NodeId);
            client.Call(FuseOpcode.Read, entry.NodeId, FuseClient.ReadBody(open.Fh, 0, 7))
                .ExpectErrno(FuseErrno.EIO, "missing object read");
            var snapshot = client.Session.TakeReadSet();
            Check.False(snapshot.Complete, "failed read leaves read set incomplete");
            Check.True(snapshot.Gaps.Any(g => g.Kind == CoverageGapKind.UnreadableObject && g.Path == "a.txt"),
                "unreadable object gap recorded");
            Check.True(snapshot.Gaps.Any(g => g.Kind == CoverageGapKind.UnreadableObject && g.Detail.Contains("Missing")),
                "gap names missing object");
            Check.True(snapshot.Find(ReadEntryKind.ContentRead, "a.txt") == null, "no content entry for failed read");
            Check.True(snapshot.Find(ReadEntryKind.StatOnly, "a.txt") != null, "metadata observed before failure");

            // The failed object was not cached: supplying it later lets the same handle succeed.
            objects.Put(digest, "missing"u8);
            Check.Text("missing", client.Read(entry.NodeId, open.Fh, 0, 7), "read succeeds once object exists");
            Check.False(client.Session.TakeReadSet().Complete, "earlier gap still taints the open window");
            client.Session.ResetReadSet();
            Check.Text("missing", client.Read(entry.NodeId, open.Fh, 0, 7), "read after reset");
        });

        TestRunner.Run("fuse.read.fail.closed.corrupt", () =>
        {
            byte[] content = "alpha"u8.ToArray();
            string digest = CasDigest.ComputeHex(content);
            var manifest = CasManifest.Create([Fixtures.File("a.txt", digest, 5)]);
            var corrupt = new DelegateSource(_ => "wrong"u8.ToArray());
            var store = new ProjectionStore(corrupt);
            store.Publish(manifest);
            var client = new FuseClient(store.OpenSession());
            client.Init();
            var entry = client.Lookup(1, "a.txt");
            var open = client.Open(entry.NodeId);
            client.Call(FuseOpcode.Read, entry.NodeId, FuseClient.ReadBody(open.Fh, 0, 5))
                .ExpectErrno(FuseErrno.EIO, "corrupt object read");
            var snapshot = client.Session.TakeReadSet();
            Check.True(snapshot.Gaps.Any(g => g.Kind == CoverageGapKind.UnreadableObject && g.Detail.Contains("DigestMismatch")),
                "digest mismatch gap");

            var throwing = new DelegateSource(_ => throw new IOException("store offline"));
            var store2 = new ProjectionStore(throwing);
            store2.Publish(manifest);
            var client2 = new FuseClient(store2.OpenSession());
            client2.Init();
            var e2 = client2.Lookup(1, "a.txt");
            var o2 = client2.Open(e2.NodeId);
            client2.Call(FuseOpcode.Read, e2.NodeId, FuseClient.ReadBody(o2.Fh, 0, 5))
                .ExpectErrno(FuseErrno.EIO, "source failure read");
            Check.True(client2.Session.TakeReadSet().Gaps.Any(g =>
                g.Kind == CoverageGapKind.UnreadableObject && g.Detail.Contains("SourceFailure")), "source failure gap");
        });

        TestRunner.Run("fuse.read.fail.closed.size.mismatch", () =>
        {
            byte[] content = "alpha"u8.ToArray();
            string digest = CasDigest.ComputeHex(content);
            var objects = new MemoryCasObjectSource();
            objects.Put(digest, content);
            var manifest = CasManifest.Create([Fixtures.File("a.txt", digest, 10)]); // declares more than object holds
            var store = new ProjectionStore(objects);
            store.Publish(manifest);
            var client = new FuseClient(store.OpenSession());
            client.Init();
            var entry = client.Lookup(1, "a.txt");
            var open = client.Open(entry.NodeId);
            client.Call(FuseOpcode.Read, entry.NodeId, FuseClient.ReadBody(open.Fh, 0, 10))
                .ExpectErrno(FuseErrno.EIO, "size mismatch read");
            var snapshot = client.Session.TakeReadSet();
            Check.True(snapshot.Gaps.Any(g => g.Kind == CoverageGapKind.UnreadableObject && g.Detail.Contains("SizeMismatch")),
                "size mismatch gap");
            Check.False(snapshot.Complete, "size mismatch is incomplete");
        });

        TestRunner.Run("object.cache.verified.once", () =>
        {
            byte[] content = "alpha"u8.ToArray();
            string digest = CasDigest.ComputeHex(content);
            var source = new DelegateSource(d =>
                d == digest ? content : throw new CasObjectException(CasObjectError.Missing, d, "missing"));
            var manifest = CasManifest.Create([Fixtures.File("a.txt", digest, 5)]);
            var store = new ProjectionStore(source);
            store.Publish(manifest);
            var sessionA = new FuseClient(store.OpenSession());
            sessionA.Init();
            var entry = sessionA.Lookup(1, "a.txt");
            var open = sessionA.Open(entry.NodeId);
            Check.Text("alpha", sessionA.Read(entry.NodeId, open.Fh, 0, 5), "first read loads object");
            Check.Text("alpha", sessionA.Read(entry.NodeId, open.Fh, 0, 5), "second read uses cache");
            var sessionB = new FuseClient(store.OpenSession());
            sessionB.Init();
            var entry2 = sessionB.Lookup(1, "a.txt");
            var open2 = sessionB.Open(entry2.NodeId);
            Check.Text("alpha", sessionB.Read(entry2.NodeId, open2.Fh, 0, 5), "other session shares cache");
            Check.Equal(1, source.Calls, "verified object loaded once");
        });

        TestRunner.Run("object.truncated.stream.in.read", () =>
        {
            byte[] alpha = "alpha"u8.ToArray();
            string da = CasDigest.ComputeHex(alpha);
            // A record whose digest is valid but whose payload is cut short must not
            // produce partial content.
            byte[] truncated = Bytes.Concat(Header(), Convert.FromHexString(da), Bytes.U64(5), "alp"u8.ToArray());
            Check.Equal(CasObjectError.InvalidFormat, StreamRejects(truncated, "truncated in read").Code, "truncated");
            Check.True(Encoding.UTF8.GetByteCount("alpha") == 5, "sanity");
        });
    }
}
