// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using Chrix.Tasks.Projection;

namespace Chrix.Tasks.Projection.Tests;

static class FuseLifecycleTests
{
    static (MemoryCasObjectSource Objects, ProjectionStore Store, ProjectionGeneration Generation, FuseClient Client) Setup()
    {
        var objects = new MemoryCasObjectSource();
        string alpha = objects.Put("alpha"u8);
        string bravo = objects.Put("bravo!"u8);
        var manifest = CasManifest.Create([
            Fixtures.Dir("src", mtimeNs: 100),
            Fixtures.File("src/a.txt", alpha, 5, mtimeNs: 100),
            Fixtures.File("b.txt", bravo, 6, mtimeNs: 200),
            Fixtures.Link("link", "src/a.txt", mtimeNs: 300),
        ]);
        var store = new ProjectionStore(objects);
        var generation = store.Publish(manifest);
        var client = new FuseClient(store.OpenSession());
        client.Init();
        return (objects, store, generation, client);
    }

    static byte[] GetattrBody(ulong fh = 0, uint flags = 0)
        => Bytes.Concat(Bytes.U32(flags), Bytes.U32(0), Bytes.U64(fh));

    static byte[] FlushBody(ulong fh) => Bytes.Concat(Bytes.U64(fh), new byte[16]);

    static byte[] FsyncBody(ulong fh) => Bytes.Concat(Bytes.U64(fh), new byte[8]);

    static byte[] AccessBody(uint mask) => Bytes.Concat(Bytes.U32(mask), Bytes.U32(0));

    static byte[] LseekBody(ulong fh, ulong offset, uint whence, uint padding = 0)
        => Bytes.Concat(Bytes.U64(fh), Bytes.U64(offset), Bytes.U32(whence), Bytes.U32(padding));

    static void AssertDirentPadding(byte[] body)
    {
        int at = 0;
        while (at < body.Length)
        {
            Check.True(body.Length - at >= FuseWire.DirentHeaderSize, "dirent header present");
            uint namelen = BinaryPrimitives.ReadUInt32LittleEndian(body.AsSpan(at + 16));
            int raw = FuseWire.DirentHeaderSize + (int)namelen;
            int aligned = FuseWire.Align8(raw);
            for (int i = at + raw; i < at + aligned; i++)
                Check.Equal((byte)0, body[i], "dirent alignment padding is zero");
            at += aligned;
        }
        Check.Equal(body.Length, at, "dirent records fill the reply exactly");
    }

    public static void Run()
    {
        TestRunner.Run("fuse.lookup.getattr.attrs", () =>
        {
            var (_, _, generation, client) = Setup();
            var root = client.Lookup(1, "b.txt").Attr;
            Check.Equal(FuseMode.Regular | 0x124u, root.Mode, "file mode");
            Check.Equal(6ul, root.Size, "file size");
            Check.Equal(1u, root.Nlink, "file nlink");
            Check.Equal(1ul, root.Blocks, "file blocks");
            Check.Equal(4096u, root.Blksize, "blksize");
            Check.Equal(0ul, root.Mtime, "mtime seconds");
            Check.Equal(200u, root.MtimeNsec, "mtime nanoseconds");

            var srcEntry = client.Lookup(1, "src");
            Check.NotEqual(1ul, srcEntry.NodeId, "child nodeid is distinct from root");
            Check.Equal(1ul, srcEntry.Generation, "entry generation");
            Check.Equal(0ul, srcEntry.EntryValid, "entry_valid is zero (no kernel caching)");
            Check.Equal(0ul, srcEntry.AttrValid, "attr_valid is zero");
            Check.Equal(srcEntry.NodeId, srcEntry.Attr.Ino, "attr.ino matches nodeid");
            Check.Equal(FuseMode.Directory | 0x16Du, srcEntry.Attr.Mode, "dir mode");
            Check.Equal(4096ul, srcEntry.Attr.Size, "dir size");
            Check.Equal(2u, srcEntry.Attr.Nlink, "src nlink");
            Check.Equal(100u, srcEntry.Attr.MtimeNsec, "dir mtime ns");

            var fileEntry = client.Lookup(srcEntry.NodeId, "a.txt");
            var byId = client.Getattr(fileEntry.NodeId);
            Check.Equal(fileEntry.NodeId, byId.Ino, "getattr ino");
            Check.Equal(fileEntry.Attr.Size, byId.Size, "getattr size");
            Check.Equal(fileEntry.Attr.Mode, byId.Mode, "getattr mode");
            Check.Equal(fileEntry.Attr.MtimeNsec, byId.MtimeNsec, "getattr mtime ns");
            Check.Equal(0ul, byId.AttrValid, "attr_valid is zero");

            var rootAttr = client.Getattr(1);
            Check.Equal(1ul, rootAttr.Ino, "root ino");
            Check.Equal(FuseMode.Directory | 0x16Du, rootAttr.Mode, "root mode");
            Check.Equal(3u, rootAttr.Nlink, "root nlink = 2 + 1 subdir");
            client.Call(FuseOpcode.Getattr, 424242, GetattrBody()).ExpectErrno(FuseErrno.ESTALE, "unknown nodeid getattr");
            Check.True(generation.FileCount == 2 && generation.SymlinkCount == 1, "generation counts");
        });

        TestRunner.Run("fuse.open.read.release.lifecycle", () =>
        {
            var (_, _, _, client) = Setup();
            var src = client.Lookup(1, "src");
            var entry = client.Lookup(src.NodeId, "a.txt");
            ulong file = entry.NodeId;

            var open = client.Open(file);
            Check.True(open.Fh != 0, "handle is nonzero");
            Check.Equal(0u, open.OpenFlags, "no direct-io/keep-cache flags");
            Check.Text("alpha", client.Read(file, open.Fh, 0, 5), "full read");
            Check.Text("alpha", client.Read(file, open.Fh, 0, 4096), "read capped by EOF");
            Check.Text("lph", client.Read(file, open.Fh, 1, 3), "partial read");
            Check.Equal(0, client.Read(file, open.Fh, 5, 10).Length, "read at EOF returns empty");
            Check.Equal(0, client.Read(file, open.Fh, 4096, 10).Length, "read past EOF returns empty");
            Check.Equal(0, client.Read(file, open.Fh, 0, 0).Length, "zero-size read returns empty");

            client.Call(FuseOpcode.Read, file, FuseClient.ReadBody(open.Fh, 0, FuseWire.MaxReadBytes + 1))
                .ExpectErrno(FuseErrno.EINVAL, "oversized read");
            client.Call(FuseOpcode.Read, 1, FuseClient.ReadBody(open.Fh, 0, 1))
                .ExpectErrno(FuseErrno.EINVAL, "nodeid mismatch on read");
            client.Call(FuseOpcode.Read, file, FuseClient.ReadBody(987654, 0, 1))
                .ExpectErrno(FuseErrno.EBADF, "unknown fh on read");

            Check.Text("alpha", client.Read(file, open.Fh, 0, 5), "handle still usable before release");
            client.Call(FuseOpcode.Flush, file, FlushBody(open.Fh)).ExpectOk("FLUSH");
            client.Call(FuseOpcode.Fsync, file, FsyncBody(open.Fh)).ExpectOk("FSYNC");
            Check.Text("alpha", client.Read(file, open.Fh, 0, 5), "handle usable after flush/fsync");

            client.Release(file, open.Fh);
            client.Call(FuseOpcode.Read, file, FuseClient.ReadBody(open.Fh, 0, 1)).ExpectErrno(FuseErrno.EBADF, "read after release");
            client.ReleaseErrno(file, open.Fh, FuseErrno.EBADF);

            // Opening the same file twice yields independent handles.
            var second = client.Open(file);
            Check.NotEqual(open.Fh, second.Fh, "handles are unique");
            Check.Text("alpha", client.Read(file, second.Fh, 0, 5), "second handle reads");
            client.Release(file, second.Fh);
            var third = client.Open(file);
            Check.Text("al", client.Read(file, third.Fh, 0, 2), "new handle after releases");
            client.Release(file, third.Fh);
        });

        TestRunner.Run("fuse.open.flags.readonly", () =>
        {
            var (_, _, _, client) = Setup();
            var entry = client.Lookup(1, "b.txt");
            ulong file = entry.NodeId;
            foreach (uint flags in new[] { LinuxOpenFlags.WriteOnly, LinuxOpenFlags.ReadWrite, LinuxOpenFlags.Truncate,
                         LinuxOpenFlags.Create, LinuxOpenFlags.Append })
            {
                client.Call(FuseOpcode.Open, file, Bytes.Concat(Bytes.U32(flags), Bytes.U32(0)))
                    .ExpectErrno(FuseErrno.EROFS, $"open flags 0x{flags:x}");
            }
            Check.False(client.Session.Destroyed, "rejected opens are normal errors");

            client.Call(FuseOpcode.Open, 1, Bytes.Concat(Bytes.U32(0), Bytes.U32(0))).ExpectErrno(FuseErrno.EISDIR, "open root");
            var src = client.Lookup(1, "src");
            client.Call(FuseOpcode.Open, src.NodeId, Bytes.Concat(Bytes.U32(0), Bytes.U32(0))).ExpectErrno(FuseErrno.EISDIR, "open dir");
            client.Call(FuseOpcode.Opendir, file, Bytes.Concat(Bytes.U32(0), Bytes.U32(0))).ExpectErrno(FuseErrno.ENOTDIR, "opendir file");
            var link = client.Lookup(1, "link");
            client.Call(FuseOpcode.Open, link.NodeId, Bytes.Concat(Bytes.U32(0), Bytes.U32(0))).ExpectErrno(FuseErrno.ELOOP, "open symlink");
            client.Call(FuseOpcode.Opendir, link.NodeId, Bytes.Concat(Bytes.U32(0), Bytes.U32(0))).ExpectErrno(FuseErrno.ENOTDIR, "opendir symlink");
            client.Call(FuseOpcode.Opendir, 1, Bytes.Concat(Bytes.U32(LinuxOpenFlags.WriteOnly), Bytes.U32(0))).ExpectErrno(FuseErrno.EISDIR, "opendir write");
        });

        TestRunner.Run("fuse.handle.kind.mismatch", () =>
        {
            var (_, _, _, client) = Setup();
            var src = client.Lookup(1, "src");
            var file = client.Lookup(1, "b.txt");
            var dirOpen = client.Opendir(src.NodeId);
            var fileOpen = client.Open(file.NodeId);

            client.Call(FuseOpcode.Read, src.NodeId, FuseClient.ReadBody(dirOpen.Fh, 0, 1)).ExpectErrno(FuseErrno.EBADF, "READ dir fh");
            client.Call(FuseOpcode.Readdir, file.NodeId, FuseClient.ReadBody(fileOpen.Fh, 0, 4096)).ExpectErrno(FuseErrno.EBADF, "READDIR file fh");
            client.ReleaseErrno(src.NodeId, dirOpen.Fh, FuseErrno.EBADF, directory: false);
            client.ReleaseErrno(file.NodeId, fileOpen.Fh, FuseErrno.EBADF, directory: true);
            client.Call(FuseOpcode.Flush, src.NodeId, FlushBody(dirOpen.Fh)).ExpectErrno(FuseErrno.EBADF, "FLUSH dir fh");
            client.Call(FuseOpcode.Fsync, src.NodeId, FsyncBody(dirOpen.Fh)).ExpectErrno(FuseErrno.EBADF, "FSYNC dir fh");
            client.Call(FuseOpcode.Fsyncdir, src.NodeId, FsyncBody(fileOpen.Fh)).ExpectErrno(FuseErrno.EBADF, "FSYNCDIR file fh");
            client.Call(FuseOpcode.Fsyncdir, src.NodeId, FsyncBody(dirOpen.Fh)).ExpectOk("FSYNCDIR dir fh");

            client.Release(file.NodeId, fileOpen.Fh);
            client.Release(src.NodeId, dirOpen.Fh, directory: true);
        });

        TestRunner.Run("fuse.lookup.errors", () =>
        {
            var (_, _, _, client) = Setup();
            client.LookupErrno(1, "missing", FuseErrno.ENOENT);
            var file = client.Lookup(1, "b.txt");
            client.LookupErrno(file.NodeId, "child", FuseErrno.ENOTDIR);
            client.LookupErrno(777777, "x", FuseErrno.ESTALE);
            var src = client.Lookup(1, "src");
            client.LookupErrno(src.NodeId, "missing.txt", FuseErrno.ENOENT);
            client.LookupErrno(src.NodeId, "A.TXT", FuseErrno.ENOENT); // case-sensitive
        });

        TestRunner.Run("fuse.readdir.layout", () =>
        {
            var (_, _, _, client) = Setup();
            var b = client.Lookup(1, "b.txt");
            var link = client.Lookup(1, "link");
            var src = client.Lookup(1, "src");
            var rootOpen = client.Opendir(1);
            ulong unique = client.NextUnique;
            byte[] frame = client.Build(FuseOpcode.Readdir, 1, FuseClient.ReadBody(rootOpen.Fh, 0, 4096), unique: unique);
            byte[] rawReply = client.Session.Process(frame)!;
            byte[] raw = FuseReply.Parse(rawReply, unique).ExpectOk("REaddir raw");
            AssertDirentPadding(raw);

            var entries = FuseClient.ParseDirents(raw);
            Check.Equal(5, entries.Count, "root has ., .., and 3 children");
            Check.Equal(".|..|b.txt|link|src", string.Join("|", entries.Select(e => e.Name)), "sorted listing");
            Check.Equal(1ul, entries[0].Ino, "dot ino");
            Check.Equal(1ul, entries[1].Ino, "dotdot ino at root");
            Check.Equal(b.NodeId, entries[2].Ino, "file ino");
            Check.Equal(link.NodeId, entries[3].Ino, "link ino");
            Check.Equal(src.NodeId, entries[4].Ino, "dir ino");
            Check.Equal(FuseDirType.Directory, entries[0].Type, "dot type");
            Check.Equal(FuseDirType.Directory, entries[1].Type, "dotdot type");
            Check.Equal(FuseDirType.Regular, entries[2].Type, "file type");
            Check.Equal(FuseDirType.Symlink, entries[3].Type, "symlink type");
            Check.Equal(FuseDirType.Directory, entries[4].Type, "dir type");
            for (int i = 0; i < entries.Count; i++)
                Check.Equal((ulong)(i + 1), entries[i].Off, $"dirent offset {i}");

            // Paging one entry at a time (every record is 32 bytes here).
            var paged = client.ReaddirAll(1, rootOpen.Fh, size: 32);
            Check.Equal(".|..|b.txt|link|src", string.Join("|", paged.Select(e => e.Name)), "paged listing");
            Check.Equal(5, paged.Select(e => e.Off).Distinct().Count(), "paged offsets are distinct");

            // Offset resumes at the cookie.
            var tail = client.Readdir(1, rootOpen.Fh, 4096, offset: 1);
            Check.Equal("..|b.txt|link|src", string.Join("|", tail.Select(e => e.Name)), "resume at offset 1");
            Check.Equal(0, client.Readdir(1, rootOpen.Fh, 4096, offset: 5).Count, "offset at end returns EOF");
            Check.Equal(0, client.Readdir(1, rootOpen.Fh, 4096, offset: 999).Count, "offset past end returns EOF");

            // Buffer too small for even one entry is an error, never a silent truncation.
            client.Call(FuseOpcode.Readdir, 1, FuseClient.ReadBody(rootOpen.Fh, 0, 16)).ExpectErrno(FuseErrno.EINVAL, "tiny readdir buffer");
            client.Call(FuseOpcode.Readdir, 1, FuseClient.ReadBody(rootOpen.Fh, 0, 0)).ExpectErrno(FuseErrno.EINVAL, "zero readdir size");
            client.Call(FuseOpcode.Readdir, 1, FuseClient.ReadBody(rootOpen.Fh, 0, FuseWire.MaxReaddirBytes + 1))
                .ExpectErrno(FuseErrno.EINVAL, "oversized readdir");

            var srcOpen = client.Opendir(src.NodeId);
            var srcEntries = client.ReaddirAll(src.NodeId, srcOpen.Fh, 64);
            Check.Equal(".|..|a.txt", string.Join("|", srcEntries.Select(e => e.Name)), "src listing");
            Check.Equal(1ul, srcEntries[1].Ino, "src dotdot points at root ino");
            Check.Equal(src.NodeId, srcEntries[0].Ino, "src dot ino");

            var fileOpen = client.Open(b.NodeId);
            client.Call(FuseOpcode.Readdir, b.NodeId, FuseClient.ReadBody(fileOpen.Fh, 0, 4096)).ExpectErrno(FuseErrno.EBADF, "readdir on file fh");
            client.Release(b.NodeId, fileOpen.Fh);
            client.Release(1, rootOpen.Fh, directory: true);
            client.Release(src.NodeId, srcOpen.Fh, directory: true);
        });

        TestRunner.Run("fuse.symlink.readlink", () =>
        {
            var (_, _, _, client) = Setup();
            var link = client.Lookup(1, "link");
            Check.Equal(FuseMode.Symlink | 0x1FFu, link.Attr.Mode, "symlink mode");
            Check.Equal(9ul, link.Attr.Size, "symlink size is target length");
            Check.Equal(1u, link.Attr.Nlink, "symlink nlink");
            byte[] target = client.Call(FuseOpcode.Readlink, link.NodeId, []).ExpectOk("READLINK");
            Check.Text("src/a.txt", target, "readlink returns raw target without NUL");
            var file = client.Lookup(1, "b.txt");
            client.Call(FuseOpcode.Readlink, file.NodeId, []).ExpectErrno(FuseErrno.EINVAL, "readlink on regular file");
            client.Call(FuseOpcode.Readlink, 424242, []).ExpectErrno(FuseErrno.ESTALE, "readlink unknown node");
        });

        TestRunner.Run("fuse.access", () =>
        {
            var (_, _, _, client) = Setup();
            var file = client.Lookup(1, "b.txt");
            var dir = client.Lookup(1, "src");
            client.Call(FuseOpcode.Access, file.NodeId, AccessBody(0)).ExpectOk("F_OK as root");
            client.Call(FuseOpcode.Access, file.NodeId, AccessBody(4), uid: 0, gid: 0).ExpectOk("R_OK as root");
            client.Call(FuseOpcode.Access, file.NodeId, AccessBody(4), uid: 1000, gid: 1000).ExpectOk("R_OK as other");
            client.Call(FuseOpcode.Access, file.NodeId, AccessBody(1), uid: 1000, gid: 1000).ExpectErrno(FuseErrno.EACCES, "X_OK on 0444 file");
            client.Call(FuseOpcode.Access, file.NodeId, AccessBody(5), uid: 1000, gid: 1000).ExpectErrno(FuseErrno.EACCES, "R|X on file");
            client.Call(FuseOpcode.Access, dir.NodeId, AccessBody(1), uid: 1000, gid: 1000).ExpectOk("X_OK on 0555 dir");
            client.Call(FuseOpcode.Access, file.NodeId, AccessBody(2), uid: 0, gid: 0).ExpectErrno(FuseErrno.EROFS, "W_OK is read-only");
            client.Call(FuseOpcode.Access, file.NodeId, AccessBody(8)).ExpectErrno(FuseErrno.EINVAL, "unknown access mask");
            client.Call(FuseOpcode.Access, 424242, AccessBody(0)).ExpectErrno(FuseErrno.ESTALE, "access unknown node");
            client.Call(FuseOpcode.Access, file.NodeId, AccessBody(1), uid: 0, gid: 0)
                .ExpectErrno(FuseErrno.EACCES, "root X_OK on 0444 file still needs an execute bit");

            var exeObjects = new MemoryCasObjectSource();
            string data = exeObjects.Put("x"u8);
            var exeStore = new ProjectionStore(exeObjects);
            exeStore.Publish(CasManifest.Create([
                Fixtures.File("x.sh", data, 1, mode: 0x16D), // 0555
                Fixtures.File("plain", data, 1, mode: 0x100), // 0400
            ]));
            var exeClient = new FuseClient(exeStore.OpenSession());
            exeClient.Init();
            var exe = exeClient.Lookup(1, "x.sh");
            exeClient.Call(FuseOpcode.Access, exe.NodeId, AccessBody(1), uid: 0, gid: 0).ExpectOk("root X_OK on executable");
            var plain = exeClient.Lookup(1, "plain");
            exeClient.Call(FuseOpcode.Access, plain.NodeId, AccessBody(1), uid: 0, gid: 0)
                .ExpectErrno(FuseErrno.EACCES, "root X_OK on non-executable");
        });

        TestRunner.Run("fuse.lseek", () =>
        {
            var (_, _, _, client) = Setup();
            var file = client.Lookup(1, "b.txt");
            var open = client.Open(file.NodeId);
            ulong fh = open.Fh;
            ulong Lseek(ulong offset, uint whence)
            {
                var reply = client.Call(FuseOpcode.Lseek, file.NodeId, LseekBody(fh, offset, whence));
                return BinaryPrimitives.ReadUInt64LittleEndian(reply.ExpectOk("LSEEK"));
            }
            Check.Equal(3ul, Lseek(3, 0), "SEEK_SET");
            Check.Equal(6ul, Lseek(0, 2), "SEEK_END");
            Check.Equal(4ul, Lseek(unchecked((ulong)-2L), 2), "SEEK_END negative");
            Check.Equal(0ul, Lseek(0, 3), "SEEK_DATA at start");
            Check.Equal(5ul, Lseek(5, 3), "SEEK_DATA inside");
            Check.Equal(6ul, Lseek(0, 4), "SEEK_HOLE at start");
            client.Call(FuseOpcode.Lseek, file.NodeId, LseekBody(fh, 6, 3)).ExpectErrno(FuseErrno.ENXIO, "SEEK_DATA at EOF");
            client.Call(FuseOpcode.Lseek, file.NodeId, LseekBody(fh, 6, 4)).ExpectErrno(FuseErrno.ENXIO, "SEEK_HOLE at EOF");
            client.Call(FuseOpcode.Lseek, file.NodeId, LseekBody(fh, 1, 2)).ExpectErrno(FuseErrno.EINVAL, "SEEK_END past end");
            client.Call(FuseOpcode.Lseek, file.NodeId, LseekBody(fh, unchecked((ulong)-7L), 2)).ExpectErrno(FuseErrno.EINVAL, "SEEK_END before start");
            client.Call(FuseOpcode.Lseek, file.NodeId, LseekBody(fh, 1ul << 63, 0)).ExpectErrno(FuseErrno.EINVAL, "negative SEEK_SET");
            client.Call(FuseOpcode.Lseek, file.NodeId, LseekBody(fh, 0, 1)).ExpectErrno(FuseErrno.EINVAL, "SEEK_CUR unsupported");
            client.Call(FuseOpcode.Lseek, file.NodeId, LseekBody(fh, 0, 9)).ExpectErrno(FuseErrno.EINVAL, "bad whence");
            client.Call(FuseOpcode.Lseek, file.NodeId, LseekBody(fh, 0, 0, padding: 1)).ExpectErrno(FuseErrno.EINVAL, "lseek padding");
            client.Call(FuseOpcode.Lseek, file.NodeId, LseekBody(999999, 0, 0)).ExpectErrno(FuseErrno.EBADF, "lseek unknown fh");
            var dir = client.Lookup(1, "src");
            var dirOpen = client.Opendir(dir.NodeId);
            client.Call(FuseOpcode.Lseek, dir.NodeId, LseekBody(dirOpen.Fh, 0, 0)).ExpectErrno(FuseErrno.EBADF, "lseek dir fh");
            client.Release(file.NodeId, fh);
            client.Release(dir.NodeId, dirOpen.Fh, directory: true);
        });

        TestRunner.Run("fuse.statfs.xattr", () =>
        {
            var (_, _, _, client) = Setup();
            byte[] statfs = client.Call(FuseOpcode.Statfs, 1, []).ExpectOk("STATFS");
            Check.Equal(FuseWire.StatfsOutSize, statfs.Length, "statfs size");
            Check.Equal(5ul, BinaryPrimitives.ReadUInt64LittleEndian(statfs.AsSpan(24)), "statfs files = all nodes");
            Check.Equal(1ul, BinaryPrimitives.ReadUInt64LittleEndian(statfs), "statfs blocks");
            Check.Equal(0ul, BinaryPrimitives.ReadUInt64LittleEndian(statfs.AsSpan(8)), "statfs bfree");
            Check.Equal(0ul, BinaryPrimitives.ReadUInt64LittleEndian(statfs.AsSpan(16)), "statfs bavail");
            Check.Equal(0ul, BinaryPrimitives.ReadUInt64LittleEndian(statfs.AsSpan(32)), "statfs ffree");
            Check.Equal(4096u, BinaryPrimitives.ReadUInt32LittleEndian(statfs.AsSpan(40)), "statfs bsize");
            Check.Equal(255u, BinaryPrimitives.ReadUInt32LittleEndian(statfs.AsSpan(44)), "statfs namelen");
            Check.Equal(4096u, BinaryPrimitives.ReadUInt32LittleEndian(statfs.AsSpan(48)), "statfs frsize");

            var file = client.Lookup(1, "b.txt");
            byte[] xattrBody = Bytes.Concat(new byte[8], Bytes.CString("user.test"));
            client.Call(FuseOpcode.Getxattr, file.NodeId, xattrBody).ExpectErrno(FuseErrno.ENODATA, "getxattr reports none");
            client.Call(FuseOpcode.Getxattr, 424242, xattrBody).ExpectErrno(FuseErrno.ESTALE, "getxattr unknown node");
            client.Call(FuseOpcode.Getxattr, file.NodeId, Bytes.Concat(new byte[8], "user.test"u8.ToArray(), [0, 0]))
                .ExpectErrno(FuseErrno.EINVAL, "getxattr trailing bytes");
            byte[] listx = client.Call(FuseOpcode.Listxattr, file.NodeId, new byte[8]).ExpectOk("LISTXATTR");
            Check.Equal(8, listx.Length, "LISTXATTR probe returns fuse_getxattr_out");
            Check.True(listx.All(b => b == 0), "size and padding are zero");
            byte[] data = client.Call(FuseOpcode.Listxattr, file.NodeId, Bytes.Concat(Bytes.U32(128), Bytes.U32(0)))
                .ExpectOk("LISTXATTR data");
            Check.Equal(0, data.Length, "listxattr data request returns empty list");
            client.Call(FuseOpcode.Listxattr, 424242, new byte[8]).ExpectErrno(FuseErrno.ESTALE, "listxattr unknown node");
        });

        TestRunner.Run("fuse.forget.refcounts", () =>
        {
            var (_, _, _, client) = Setup();
            var entry = client.Lookup(1, "b.txt");
            var again = client.Lookup(1, "b.txt");
            Check.Equal(entry.NodeId, again.NodeId, "same nodeid for repeated lookup");
            client.Forget(entry.NodeId, 1);
            client.Getattr(entry.NodeId);
            client.Forget(entry.NodeId, 1);
            client.Call(FuseOpcode.Getattr, entry.NodeId, GetattrBody()).ExpectErrno(FuseErrno.ESTALE, "forgotten node");
            client.Forget(entry.NodeId, 5); // extra forget for unknown node is ignored
            client.Forget(1, 1); // root is never forgotten
            client.Getattr(1);

            // An open handle keeps the node resolvable until release.
            var src = client.Lookup(1, "src");
            var file = client.Lookup(src.NodeId, "a.txt");
            var open = client.Open(file.NodeId);
            client.Forget(file.NodeId, 1);
            client.Getattr(file.NodeId);
            Check.Text("alpha", client.Read(file.NodeId, open.Fh, 0, 5), "open handle survives lookup forget");
            client.Release(file.NodeId, open.Fh);
            client.Call(FuseOpcode.Getattr, file.NodeId, GetattrBody()).ExpectErrno(FuseErrno.ESTALE, "node dropped after release");

            // OpenHandle tracking after release while lookup count remains.
            var b = client.Lookup(1, "b.txt");
            var bOpen = client.Open(b.NodeId);
            client.Release(b.NodeId, bOpen.Fh);
            client.Getattr(b.NodeId);
            client.Forget(b.NodeId, 1);
            client.Call(FuseOpcode.Getattr, b.NodeId, GetattrBody()).ExpectErrno(FuseErrno.ESTALE, "release then forget drops node");

            // BATCH_FORGET forgets several nodes in one frame.
            var x = client.Lookup(1, "b.txt");
            var y = client.Lookup(1, "link");
            byte[] batch = Bytes.Concat(Bytes.U32(2), Bytes.U32(0),
                Bytes.U64(x.NodeId), Bytes.U64(1), Bytes.U64(y.NodeId), Bytes.U64(1));
            var batchReply = client.Call(FuseOpcode.BatchForget, 0, batch);
            Check.False(batchReply.HasReply, "BATCH_FORGET has no reply");
            client.Call(FuseOpcode.Getattr, x.NodeId, GetattrBody()).ExpectErrno(FuseErrno.ESTALE, "batch forgot x");
            client.Call(FuseOpcode.Getattr, y.NodeId, GetattrBody()).ExpectErrno(FuseErrno.ESTALE, "batch forgot y");
            client.Getattr(1);
        });

        TestRunner.Run("fuse.empty.file", () =>
        {
            var objects = new MemoryCasObjectSource();
            string empty = objects.Put(ReadOnlySpan<byte>.Empty);
            Check.Equal(CasDigest.Empty, empty, "empty digest");
            var manifest = CasManifest.Create([Fixtures.File("empty", empty, 0, mtimeNs: 50)]);
            var store = new ProjectionStore(objects);
            store.Publish(manifest);
            var client = new FuseClient(store.OpenSession());
            client.Init();
            var entry = client.Lookup(1, "empty");
            Check.Equal(0ul, entry.Attr.Size, "empty file size");
            var open = client.Open(entry.NodeId);
            Check.Equal(0, client.Read(entry.NodeId, open.Fh, 0, 4096).Length, "read empty file");
            Check.Equal(0, client.Read(entry.NodeId, open.Fh, 10, 4096).Length, "read empty file past EOF");
            var snapshot = client.Session.TakeReadSet();
            Check.True(snapshot.Complete, "empty file read is complete");
            Check.Equal(CasDigest.Empty, snapshot.Find(ReadEntryKind.ContentRead, "empty")!.Digest, "empty content digest recorded");
            client.Release(entry.NodeId, open.Fh);
        });

        TestRunner.Run("fuse.readdir.survives.open.file", () =>
        {
            // A root directory handle stays usable while files are opened and released.
            var (_, _, _, client) = Setup();
            var rootOpen = client.Opendir(1);
            var file = client.Lookup(1, "b.txt");
            var fileOpen = client.Open(file.NodeId);
            Check.Text("bravo!", client.Read(file.NodeId, fileOpen.Fh, 0, 6), "file read");
            client.Release(file.NodeId, fileOpen.Fh);
            Check.Equal(".|..|b.txt|link|src",
                string.Join("|", client.ReaddirAll(1, rootOpen.Fh, 64).Select(e => e.Name)), "dir handle still lists");
            client.Release(1, rootOpen.Fh, directory: true);
        });
    }
}
