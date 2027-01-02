// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using Chrix.Tasks.Projection;

namespace Chrix.Tasks.Projection.Tests;

static class WireTests
{
    static (ProjectionStore Store, CasManifest Manifest, FuseClient Client, MemoryCasObjectSource Objects) NewSession(
        bool init = true, bool cold = true)
    {
        var objects = new MemoryCasObjectSource();
        string digest = objects.Put("alpha"u8);
        var manifest = CasManifest.Create([Fixtures.File("a.txt", digest, 5)]);
        var store = new ProjectionStore(objects);
        store.Publish(manifest);
        var client = new FuseClient(store.OpenSession(coldWindow: cold));
        if (init) client.Init();
        return (store, manifest, client, objects);
    }

    static uint U32(byte[] body, int offset) => BinaryPrimitives.ReadUInt32LittleEndian(body.AsSpan(offset));
    static ushort U16(byte[] body, int offset) => BinaryPrimitives.ReadUInt16LittleEndian(body.AsSpan(offset));

    public static void Run()
    {
        TestRunner.Run("wire.struct.sizes", () =>
        {
            Check.Equal(40, FuseWire.InHeaderSize, "in header");
            Check.Equal(16, FuseWire.OutHeaderSize, "out header");
            Check.Equal(88, FuseWire.AttrSize, "attr");
            Check.Equal(104, FuseWire.AttrOutSize, "attr_out");
            Check.Equal(128, FuseWire.EntryOutSize, "entry_out");
            Check.Equal(16, FuseWire.OpenOutSize, "open_out");
            Check.Equal(64, FuseWire.InitOutSize, "init_out");
            Check.Equal(64, FuseWire.InitInSizeV36, "init_in v36");
            Check.Equal(40, FuseWire.ReadInSize, "read_in");
            Check.Equal(24, FuseWire.ReleaseInSize, "release_in");
            Check.Equal(24, FuseWire.FlushInSize, "flush_in");
            Check.Equal(16, FuseWire.FsyncInSize, "fsync_in");
            Check.Equal(80, FuseWire.StatfsOutSize, "statfs_out");
            Check.Equal(24, FuseWire.DirentHeaderSize, "dirent header");
        });

        TestRunner.Run("wire.init.negotiation", () =>
        {
            var (_, _, client, _) = NewSession(init: false);
            client.Init(minor: 38, maxReadahead: 131072,
                flags: FuseInitFlags.AsyncRead | FuseInitFlags.ParallelDirops | FuseInitFlags.MaxPages | FuseInitFlags.InitExt);
            // Re-run with a raw call to inspect the reply body.
            var (_, _, rawClient, _) = NewSession(init: false);
            byte[] body = new byte[64];
            BinaryPrimitives.WriteUInt32LittleEndian(body, 7);
            BinaryPrimitives.WriteUInt32LittleEndian(body.AsSpan(4), 38);
            BinaryPrimitives.WriteUInt32LittleEndian(body.AsSpan(8), 131072);
            BinaryPrimitives.WriteUInt32LittleEndian(body.AsSpan(12),
                FuseInitFlags.AsyncRead | FuseInitFlags.ParallelDirops | FuseInitFlags.MaxPages | FuseInitFlags.InitExt | (1u << 13));
            byte[] reply = rawClient.Call(FuseOpcode.Init, 0, body).ExpectOk("INIT");
            Check.Equal(64, reply.Length, "init_out size");
            Check.Equal(7u, U32(reply, 0), "major");
            Check.Equal(31u, U32(reply, 4), "negotiated minor capped at 31");
            Check.Equal(131072u, U32(reply, 8), "max_readahead");
            Check.Equal(FuseInitFlags.AsyncRead | FuseInitFlags.ParallelDirops | FuseInitFlags.MaxPages, U32(reply, 12), "negotiated flags");
            Check.Equal((ushort)16, U16(reply, 16), "max_background");
            Check.Equal((ushort)12, U16(reply, 18), "congestion_threshold");
            Check.Equal(131072u, U32(reply, 20), "max_write");
            Check.Equal(1u, U32(reply, 24), "time_gran");
            Check.Equal((ushort)32, U16(reply, 28), "max_pages");
            Check.Equal((ushort)0, U16(reply, 30), "map_alignment");
            Check.Equal(0u, U32(reply, 32), "flags2");
            for (int i = 36; i < 64; i++) Check.Equal((byte)0, reply[i], $"unused byte {i}");

            // 16-byte init_in and a smaller kernel minor.
            var (_, _, shortClient, _) = NewSession(init: false);
            byte[] shortBody = new byte[16];
            BinaryPrimitives.WriteUInt32LittleEndian(shortBody, 7);
            BinaryPrimitives.WriteUInt32LittleEndian(shortBody.AsSpan(4), 23);
            BinaryPrimitives.WriteUInt32LittleEndian(shortBody.AsSpan(8), 4096);
            BinaryPrimitives.WriteUInt32LittleEndian(shortBody.AsSpan(12), FuseInitFlags.AsyncRead);
            byte[] shortReply = shortClient.Call(FuseOpcode.Init, 0, shortBody).ExpectOk("short INIT");
            Check.Equal(23u, U32(shortReply, 4), "negotiated minor 23");
            Check.Equal(4096u, U32(shortReply, 8), "max_readahead echo");
            Check.Equal(FuseInitFlags.AsyncRead, U32(shortReply, 12), "only offered flags");
            Check.True(shortClient.Session.Initialized, "session initialized");
        });

        TestRunner.Run("wire.init.rejects", () =>
        {
            var (_, _, client, _) = NewSession(init: false);
            byte[] Body(uint major, uint minor, int length = 64)
            {
                byte[] b = new byte[length];
                BinaryPrimitives.WriteUInt32LittleEndian(b, major);
                BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(4), minor);
                return b;
            }
            client.Call(FuseOpcode.Init, 0, Body(6, 38)).ExpectErrno(FuseErrno.EIO, "major 6");
            Check.False(client.Session.Initialized, "still uninitialized");
            client.Call(FuseOpcode.Init, 0, Body(7, 22)).ExpectErrno(FuseErrno.EPROTO, "minor 22");
            client.Call(FuseOpcode.Init, 0, Body(7, 38, 20)).ExpectErrno(FuseErrno.EINVAL, "bad init length");
            byte[] dirty = Body(7, 38);
            dirty[20] = 1;
            client.Call(FuseOpcode.Init, 0, dirty).ExpectErrno(FuseErrno.EINVAL, "nonzero unused init bytes");
            client.Call(FuseOpcode.Getattr, 1, new byte[16]).ExpectErrno(FuseErrno.EIO, "op before INIT");
            client.Init();
            client.Call(FuseOpcode.Init, 0, Body(7, 38)).ExpectErrno(FuseErrno.EIO, "duplicate INIT");
        });

        TestRunner.Run("wire.framing.poisons", () =>
        {
            // Truncated header.
            var (_, _, client, _) = NewSession();
            Check.Throws<FuseProtocolException>(() => client.Session.Process(new byte[20]), "truncated header");
            Check.True(client.Session.Faulted, "faulted after truncated header");
            Check.Throws<FuseProtocolException>(() => client.Session.Process(new byte[64]), "faulted session refuses work");
            var snapshot = client.Session.TakeReadSet();
            Check.False(snapshot.Complete, "faulted session read set is incomplete");
            Check.True(snapshot.Gaps.Any(g => g.Kind == CoverageGapKind.ProtocolFault), "protocol fault gap recorded");

            // Declared length larger than buffer.
            var (_, _, c2, _) = NewSession();
            byte[] frame = c2.Build(FuseOpcode.Getattr, 1, new byte[16]);
            BinaryPrimitives.WriteUInt32LittleEndian(frame, (uint)frame.Length + 1);
            Check.Throws<FuseProtocolException>(() => c2.Session.Process(frame), "len too large");
            Check.True(c2.Session.Faulted, "faulted after len mismatch");

            // Declared length smaller than buffer.
            var (_, _, c3, _) = NewSession();
            byte[] frame3 = c3.Build(FuseOpcode.Getattr, 1, new byte[16]);
            BinaryPrimitives.WriteUInt32LittleEndian(frame3, (uint)frame3.Length - 1);
            Check.Throws<FuseProtocolException>(() => c3.Session.Process(frame3), "len too small");
            Check.True(c3.Session.Faulted, "faulted after short len");

            // Trailing garbage after the declared frame is also a framing error.
            var (_, _, c4, _) = NewSession();
            byte[] frame4 = c4.Build(FuseOpcode.Getattr, 1, new byte[16]);
            byte[] withTail = [.. frame4, 0];
            Check.Throws<FuseProtocolException>(() => c4.Session.Process(withTail), "trailing bytes");
            Check.True(c4.Session.Faulted, "faulted after trailing bytes");
        });

        TestRunner.Run("wire.header.extlen.padding", () =>
        {
            var (_, _, client, _) = NewSession();
            var withExt = client.Call(FuseOpcode.Getattr, 1, new byte[16]);
            // Sanity: the clean form succeeds.
            withExt.ExpectOk("baseline getattr");

            byte[] frame = client.Build(FuseOpcode.Getattr, 1, new byte[16], totalExtLen: 1);
            ulong unique = BinaryPrimitives.ReadUInt64LittleEndian(frame.AsSpan(8));
            byte[]? reply = client.Session.Process(frame);
            Check.True(reply != null, "reply to extlen request");
            FuseReply.Parse(reply!, unique).ExpectErrno(FuseErrno.EINVAL, "nonzero total_extlen");
            Check.False(client.Session.Faulted, "extlen is a request error, not a framing fault");

            byte[] frame2 = client.Build(FuseOpcode.Getattr, 1, new byte[16], padding: 2);
            ulong unique2 = BinaryPrimitives.ReadUInt64LittleEndian(frame2.AsSpan(8));
            FuseReply.Parse(client.Session.Process(frame2)!, unique2).ExpectErrno(FuseErrno.EINVAL, "nonzero padding");
            client.Call(FuseOpcode.Getattr, 1, new byte[16]).ExpectOk("session still usable");
        });

        TestRunner.Run("wire.body.lengths", () =>
        {
            var (_, _, client, _) = NewSession();
            ulong root = 1;
            var entry = client.Lookup(root, "a.txt");
            ulong file = entry.NodeId;
            var open = client.Open(file);
            ulong fh = open.Fh;

            // LOOKUP name validation.
            client.Call(FuseOpcode.Lookup, root, []).ExpectErrno(FuseErrno.EINVAL, "empty lookup body");
            client.Call(FuseOpcode.Lookup, root, "abc"u8.ToArray()).ExpectErrno(FuseErrno.EINVAL, "unterminated name");
            client.Call(FuseOpcode.Lookup, root, [.. "a"u8, 0, (byte)'b', 0]).ExpectErrno(FuseErrno.EINVAL, "interior NUL");
            client.Call(FuseOpcode.Lookup, root, Bytes.CString("a/b")).ExpectErrno(FuseErrno.EINVAL, "slash in name");
            client.Call(FuseOpcode.Lookup, root, Bytes.CString(new string('x', 256))).ExpectErrno(FuseErrno.EINVAL, "name too long");
            client.Call(FuseOpcode.Lookup, root, [.. Bytes.CString("a.txt"), (byte)'z']).ExpectErrno(FuseErrno.EINVAL, "trailing garbage");
            client.Call(FuseOpcode.Lookup, root, Bytes.CString(".")).ExpectErrno(FuseErrno.EINVAL, "dot lookup");
            client.Call(FuseOpcode.Lookup, root, Bytes.CString("..")).ExpectErrno(FuseErrno.EINVAL, "dotdot lookup");
            client.Call(FuseOpcode.Lookup, root, Bytes.CString("\u0001")).ExpectErrno(FuseErrno.EINVAL, "control char in name");
            client.Call(FuseOpcode.Lookup, root, [0xFF, 0, 0]).ExpectErrno(FuseErrno.EINVAL, "invalid utf8 name");

            // Fixed-size request bodies must match the kernel ABI exactly.
            client.Call(FuseOpcode.Open, file, new byte[4]).ExpectErrno(FuseErrno.EINVAL, "open body 4");
            client.Call(FuseOpcode.Opendir, root, new byte[4]).ExpectErrno(FuseErrno.EINVAL, "opendir body 4");
            client.Call(FuseOpcode.Read, file, new byte[39]).ExpectErrno(FuseErrno.EINVAL, "read body 39");
            client.Call(FuseOpcode.Read, file, FuseClient.ReadBody(fh, 0, 1, padding: 1)).ExpectErrno(FuseErrno.EINVAL, "read padding");
            client.Call(FuseOpcode.Release, file, new byte[16]).ExpectErrno(FuseErrno.EINVAL, "release body 16");
            client.Call(FuseOpcode.Releasedir, root, new byte[16]).ExpectErrno(FuseErrno.EINVAL, "releasedir body 16");
            client.Call(FuseOpcode.Flush, file, new byte[16]).ExpectErrno(FuseErrno.EINVAL, "flush body 16");
            client.Call(FuseOpcode.Fsync, file, new byte[8]).ExpectErrno(FuseErrno.EINVAL, "fsync body 8");
            client.Call(FuseOpcode.Fsyncdir, root, new byte[8]).ExpectErrno(FuseErrno.EINVAL, "fsyncdir body 8");
            client.Call(FuseOpcode.Getattr, root, new byte[8]).ExpectErrno(FuseErrno.EINVAL, "getattr body 8");
            client.Call(FuseOpcode.Getattr, root, Bytes.Concat(Bytes.U32(2), Bytes.U32(0), Bytes.U64(0))).ExpectErrno(FuseErrno.EINVAL, "getattr unknown flag");
            client.Call(FuseOpcode.Getattr, root, Bytes.Concat(Bytes.U32(1), Bytes.U32(0), Bytes.U64(0))).ExpectErrno(FuseErrno.EINVAL, "getattr fh flag without fh");
            client.Call(FuseOpcode.Getattr, root, Bytes.Concat(Bytes.U32(0), Bytes.U32(0), Bytes.U64(1))).ExpectErrno(FuseErrno.EINVAL, "getattr fh without flag");
            client.Call(FuseOpcode.Access, root, new byte[4]).ExpectErrno(FuseErrno.EINVAL, "access body 4");
            client.Call(FuseOpcode.Lseek, file, new byte[8]).ExpectErrno(FuseErrno.EINVAL, "lseek body 8");
            client.Call(FuseOpcode.Statfs, root, new byte[4]).ExpectErrno(FuseErrno.EINVAL, "statfs body 4");
            client.Call(FuseOpcode.Getxattr, root, new byte[4]).ExpectErrno(FuseErrno.EINVAL, "getxattr body 4");
            client.Call(FuseOpcode.Getxattr, root, Bytes.Concat(new byte[8], Bytes.CString(""))).ExpectErrno(FuseErrno.EINVAL, "getxattr empty name");
            client.Call(FuseOpcode.Listxattr, root, new byte[4]).ExpectErrno(FuseErrno.EINVAL, "listxattr body 4");
            client.Call(FuseOpcode.Readlink, root, new byte[4]).ExpectErrno(FuseErrno.EINVAL, "readlink body 4");
            client.Call(FuseOpcode.Destroy, root, new byte[4]).ExpectErrno(FuseErrno.EINVAL, "destroy body 4");
            client.Call(FuseOpcode.Destroy, root, Bytes.Concat(Bytes.U32(1), Bytes.U32(0))).ExpectErrno(FuseErrno.EINVAL, "destroy nonzero flags");
            Check.False(client.Session.Destroyed, "rejected destroy did not destroy");

            // No-reply frames with broken bodies poison the session instead.
            var (_, _, f1, _) = NewSession();
            Check.Throws<FuseProtocolException>(() => f1.Call(FuseOpcode.Forget, 1, new byte[4]), "forget body 4");
            Check.True(f1.Session.Faulted, "forget framing fault");

            var (_, _, f2, _) = NewSession();
            byte[] badBatch = Bytes.Concat(Bytes.U32(2), Bytes.U32(0), Bytes.U64(2), Bytes.U64(1));
            Check.Throws<FuseProtocolException>(() => f2.Call(FuseOpcode.BatchForget, 0, badBatch), "batch forget count mismatch");
            Check.True(f2.Session.Faulted, "batch forget framing fault");

            var (_, _, f3, _) = NewSession();
            Check.Throws<FuseProtocolException>(() => f3.Call(FuseOpcode.Interrupt, 0, new byte[4]), "interrupt body 4");
            Check.True(f3.Session.Faulted, "interrupt framing fault");
        });

        TestRunner.Run("wire.noreply.ops", () =>
        {
            var (_, _, client, _) = NewSession();
            var entry = client.Lookup(1, "a.txt");
            client.Forget(entry.NodeId, 1);

            byte[] batch = Bytes.Concat(Bytes.U32(1), Bytes.U32(0), Bytes.U64(991), Bytes.U64(1));
            var batchReply = client.Call(FuseOpcode.BatchForget, 0, batch);
            Check.False(batchReply.HasReply, "BATCH_FORGET is one-way");
            var interrupt = client.Call(FuseOpcode.Interrupt, 0, Bytes.U64(client.NextUnique));
            Check.False(interrupt.HasReply, "INTERRUPT is one-way");
            client.Call(FuseOpcode.Getattr, 1, new byte[16]).ExpectOk("session still works after one-way ops");
        });

        TestRunner.Run("wire.write.ops.rejected.readonly", () =>
        {
            var (_, _, client, _) = NewSession();
            var entry = client.Lookup(1, "a.txt");
            ulong node = entry.NodeId;
            var writeOps = new[]
            {
                FuseOpcode.Setattr, FuseOpcode.Symlink, FuseOpcode.Mknod, FuseOpcode.Mkdir, FuseOpcode.Unlink,
                FuseOpcode.Rmdir, FuseOpcode.Rename, FuseOpcode.Rename2, FuseOpcode.Link, FuseOpcode.Write,
                FuseOpcode.Setxattr, FuseOpcode.Removexattr, FuseOpcode.Create, FuseOpcode.Fallocate,
                FuseOpcode.CopyFileRange, FuseOpcode.Setupmapping, FuseOpcode.Removemapping, FuseOpcode.Syncfs,
                FuseOpcode.Tmpfile,
            };
            foreach (var op in writeOps)
                client.Call(op, node, new byte[16]).ExpectErrno(FuseErrno.EROFS, $"{op} is rejected read-only");

            var unsupported = new[]
            {
                FuseOpcode.Readdirplus, FuseOpcode.Statx, FuseOpcode.Getlk, FuseOpcode.Setlk, FuseOpcode.Setlkw,
                FuseOpcode.Bmap, FuseOpcode.Ioctl, FuseOpcode.Poll, FuseOpcode.NotifyReply,
            };
            foreach (var op in unsupported)
                client.Call(op, node, new byte[16]).ExpectErrno(FuseErrno.ENOSYS, $"{op} is unsupported");

            client.Call((FuseOpcode)250, node, []).ExpectErrno(FuseErrno.ENOSYS, "unknown opcode");
        });

        TestRunner.Run("wire.destroy.lifecycle", () =>
        {
            var (_, _, client, _) = NewSession();
            client.Call(FuseOpcode.Destroy, 0, []).ExpectOk("DESTROY");
            Check.True(client.Session.Destroyed, "destroyed flag");
            client.Call(FuseOpcode.Getattr, 1, new byte[16]).ExpectErrno(FuseErrno.EIO, "no work after DESTROY");

            var (_, _, c2, _) = NewSession();
            c2.Call(FuseOpcode.Destroy, 0, new byte[8]).ExpectOk("DESTROY with zeroed body");
            Check.True(c2.Session.Destroyed, "destroyed flag with body");
        });
    }
}
