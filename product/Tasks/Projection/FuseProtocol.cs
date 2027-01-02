// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Text;

namespace Chrix.Tasks.Projection;

// Linux FUSE opcodes (include/uapi/linux/fuse.h). Values are part of the kernel ABI.
public enum FuseOpcode : uint
{
    Lookup = 1,
    Forget = 2,
    Getattr = 3,
    Setattr = 4,
    Readlink = 5,
    Symlink = 6,
    Mknod = 8,
    Mkdir = 9,
    Unlink = 10,
    Rmdir = 11,
    Rename = 12,
    Link = 13,
    Open = 14,
    Read = 15,
    Write = 16,
    Statfs = 17,
    Release = 18,
    Fsync = 20,
    Setxattr = 21,
    Getxattr = 22,
    Listxattr = 23,
    Removexattr = 24,
    Flush = 25,
    Init = 26,
    Opendir = 27,
    Readdir = 28,
    Releasedir = 29,
    Fsyncdir = 30,
    Getlk = 31,
    Setlk = 32,
    Setlkw = 33,
    Access = 34,
    Create = 35,
    Interrupt = 36,
    Bmap = 37,
    Destroy = 38,
    Ioctl = 39,
    Poll = 40,
    NotifyReply = 41,
    BatchForget = 42,
    Fallocate = 43,
    Readdirplus = 44,
    Rename2 = 45,
    Lseek = 46,
    CopyFileRange = 47,
    Setupmapping = 48,
    Removemapping = 49,
    Syncfs = 50,
    Tmpfile = 51,
    Statx = 52,
}

// Positive Linux errno values. The FUSE out header carries the negated value.
public static class FuseErrno
{
    public const int Ok = 0;
    public const int EPERM = 1;
    public const int ENOENT = 2;
    public const int EIO = 5;
    public const int ENXIO = 6;
    public const int EBADF = 9;
    public const int EAGAIN = 11;
    public const int ENOMEM = 12;
    public const int EACCES = 13;
    public const int EFAULT = 14;
    public const int EBUSY = 16;
    public const int EEXIST = 17;
    public const int EXDEV = 18;
    public const int ENODEV = 19;
    public const int ENOTDIR = 20;
    public const int EISDIR = 21;
    public const int EINVAL = 22;
    public const int EFBIG = 27;
    public const int ENOSPC = 28;
    public const int ESPIPE = 29;
    public const int EROFS = 30;
    public const int ERANGE = 34;
    public const int ENAMETOOLONG = 36;
    public const int ENOSYS = 38;
    public const int ENOTEMPTY = 39;
    public const int ELOOP = 40;
    public const int ENODATA = 61;
    public const int EPROTO = 71;
    public const int EOVERFLOW = 75;
    public const int ENOTSUP = 95;
    public const int ESTALE = 116;
}

// File type bits of st_mode (bits 12..15).
public static class FuseMode
{
    public const uint TypeMask = 0xF000;
    public const uint Regular = 0x8000;
    public const uint Directory = 0x4000;
    public const uint Symlink = 0xA000;
}

// d_type values used inside fuse_dirent.
public static class FuseDirType
{
    public const uint Unknown = 0;
    public const uint Directory = 4;
    public const uint Regular = 8;
    public const uint Symlink = 10;
}

// INIT flags. Only the subset this projection understands is negotiated back.
public static class FuseInitFlags
{
    public const uint AsyncRead = 1u << 0;
    public const uint ParallelDirops = 1u << 18;
    public const uint MaxPages = 1u << 22;
    public const uint InitExt = 1u << 30;
}

public static class FuseOpenFlags
{
    public const uint FopenDirectIo = 1u << 0;
    public const uint FopenKeepCache = 1u << 1;
}

// Linux open(2) flag bits that matter to a read-only projection.
public static class LinuxOpenFlags
{
    public const uint AccessMode = 0x3;
    public const uint ReadOnly = 0x0;
    public const uint WriteOnly = 0x1;
    public const uint ReadWrite = 0x2;
    public const uint Create = 0x40;
    public const uint Truncate = 0x200;
    public const uint Append = 0x400;
}

// struct fuse_in_header: 40 bytes.
public readonly record struct FuseInHeader(
    uint Length,
    FuseOpcode Opcode,
    ulong Unique,
    ulong NodeId,
    uint Uid,
    uint Gid,
    uint Pid,
    ushort TotalExtLen,
    ushort Padding);

// struct fuse_out_header: 16 bytes. Error is zero or a negated errno.
public readonly record struct FuseOutHeader(uint Length, int Error, ulong Unique);

public record struct FuseAttr(
    ulong Ino,
    ulong Size,
    ulong Blocks,
    ulong Atime,
    ulong Mtime,
    ulong Ctime,
    uint AtimeNsec,
    uint MtimeNsec,
    uint CtimeNsec,
    uint Mode,
    uint Nlink,
    uint Uid,
    uint Gid,
    uint Rdev,
    uint Blksize,
    uint Flags);

public record struct FuseStatfs(
    ulong Blocks,
    ulong Bfree,
    ulong Bavail,
    ulong Files,
    ulong Ffree,
    uint Bsize,
    uint Namelen,
    uint Frsize,
    uint Padding);

public readonly record struct FuseInitIn(uint Major, uint Minor, uint MaxReadahead, uint Flags, uint Flags2);
public readonly record struct FuseOpenIn(uint Flags, uint OpenFlags);
public readonly record struct FuseReadIn(ulong Fh, ulong Offset, uint Size, uint ReadFlags, ulong LockOwner, uint Flags, uint Padding);
public readonly record struct FuseReleaseIn(ulong Fh, uint Flags, uint ReleaseFlags, ulong LockOwner);
public readonly record struct FuseFlushIn(ulong Fh, uint Unused, uint Padding, ulong LockOwner);
public readonly record struct FuseFsyncIn(ulong Fh, uint FsyncFlags, uint Padding);
public readonly record struct FuseForgetIn(ulong NLookup);
public readonly record struct FuseBatchForgetIn(uint Count, uint Dummy);
public readonly record struct FuseForgetOne(ulong NodeId, ulong NLookup);
public readonly record struct FuseGetattrIn(uint GetattrFlags, uint Dummy, ulong Fh);
public readonly record struct FuseAccessIn(uint Mask, uint Padding);
public readonly record struct FuseGetxattrIn(uint Size, uint Padding);
public readonly record struct FuseLseekIn(ulong Fh, ulong Offset, uint Whence, uint Padding);
public readonly record struct FuseInterruptIn(ulong Unique);

// Raised when the request framing itself is broken. The session is poisoned:
// a stream that lost framing cannot be trusted for later requests.
public sealed class FuseProtocolException : Exception
{
    public FuseProtocolException(string message) : base(message) { }
}

// Binary layout and codecs for the read-only FUSE wire subset.
// Every multi-byte field is little-endian, matching the Linux kernel ABI.
public static class FuseWire
{
    public const uint MajorVersion = 7;
    public const uint MinorVersion = 31; // newest minor this handler speaks
    public const uint MinSupportedMinor = 23;

    public const int InHeaderSize = 40;
    public const int OutHeaderSize = 16;
    public const int AttrSize = 88;
    public const int AttrOutSize = 104;
    public const int EntryOutSize = 128;
    public const int OpenOutSize = 16;
    public const int InitInSize = 16;
    public const int InitInSizeV36 = 64;
    public const int InitOutSize = 64;
    public const int ReadInSize = 40;
    public const int WriteInSize = 40;
    public const int ReleaseInSize = 24;
    public const int FlushInSize = 24;
    public const int FsyncInSize = 16;
    public const int OpenInSize = 8;
    public const int GetattrInSize = 16;
    public const int ForgetInSize = 8;
    public const int BatchForgetInSize = 8;
    public const int ForgetOneSize = 16;
    public const int AccessInSize = 8;
    public const int GetxattrInSize = 8;
    public const int GetxattrOutSize = 8; // u32 size followed by u32 padding
    public const int LseekInSize = 24;
    public const int LseekOutSize = 8;
    public const int StatfsOutSize = 80;
    public const int DirentHeaderSize = 24;
    public const int InterruptInSize = 8;

    public const int MaxNameLength = 255;
    public const int MaxPathLength = 4096;
    public const int PageSize = 4096;
    public const int MaxPages = 32;
    public const int MaxWriteBytes = MaxPages * PageSize;
    public const int MaxReadBytes = 1024 * 1024;
    public const int MaxReaddirBytes = 1024 * 1024;

    public const uint GetattrFh = 1;

    static readonly UTF8Encoding StrictUtf8 = new(false, true);

    public static int Align8(int value) => (value + 7) & ~7;

    public static FuseInHeader ParseInHeader(ReadOnlySpan<byte> data)
    {
        if (data.Length < InHeaderSize) throw new ArgumentException("truncated fuse_in_header", nameof(data));
        return new FuseInHeader(
            BinaryPrimitives.ReadUInt32LittleEndian(data),
            (FuseOpcode)BinaryPrimitives.ReadUInt32LittleEndian(data[4..]),
            BinaryPrimitives.ReadUInt64LittleEndian(data[8..]),
            BinaryPrimitives.ReadUInt64LittleEndian(data[16..]),
            BinaryPrimitives.ReadUInt32LittleEndian(data[24..]),
            BinaryPrimitives.ReadUInt32LittleEndian(data[28..]),
            BinaryPrimitives.ReadUInt32LittleEndian(data[32..]),
            BinaryPrimitives.ReadUInt16LittleEndian(data[36..]),
            BinaryPrimitives.ReadUInt16LittleEndian(data[38..]));
    }

    public static FuseOutHeader ParseOutHeader(ReadOnlySpan<byte> data)
    {
        if (data.Length < OutHeaderSize) throw new ArgumentException("truncated fuse_out_header", nameof(data));
        return new FuseOutHeader(
            BinaryPrimitives.ReadUInt32LittleEndian(data),
            BinaryPrimitives.ReadInt32LittleEndian(data[4..]),
            BinaryPrimitives.ReadUInt64LittleEndian(data[8..]));
    }

    // Writes the out header. totalLength includes the header; error is 0 or -errno.
    public static void WriteOutHeader(Span<byte> dest, int totalLength, int error, ulong unique)
    {
        BinaryPrimitives.WriteUInt32LittleEndian(dest, (uint)totalLength);
        BinaryPrimitives.WriteInt32LittleEndian(dest[4..], error);
        BinaryPrimitives.WriteUInt64LittleEndian(dest[8..], unique);
    }

    public static void WriteAttr(Span<byte> dest, in FuseAttr a)
    {
        if (dest.Length < AttrSize) throw new ArgumentException("attr buffer too small", nameof(dest));
        BinaryPrimitives.WriteUInt64LittleEndian(dest, a.Ino);
        BinaryPrimitives.WriteUInt64LittleEndian(dest[8..], a.Size);
        BinaryPrimitives.WriteUInt64LittleEndian(dest[16..], a.Blocks);
        BinaryPrimitives.WriteUInt64LittleEndian(dest[24..], a.Atime);
        BinaryPrimitives.WriteUInt64LittleEndian(dest[32..], a.Mtime);
        BinaryPrimitives.WriteUInt64LittleEndian(dest[40..], a.Ctime);
        BinaryPrimitives.WriteUInt32LittleEndian(dest[48..], a.AtimeNsec);
        BinaryPrimitives.WriteUInt32LittleEndian(dest[52..], a.MtimeNsec);
        BinaryPrimitives.WriteUInt32LittleEndian(dest[56..], a.CtimeNsec);
        BinaryPrimitives.WriteUInt32LittleEndian(dest[60..], a.Mode);
        BinaryPrimitives.WriteUInt32LittleEndian(dest[64..], a.Nlink);
        BinaryPrimitives.WriteUInt32LittleEndian(dest[68..], a.Uid);
        BinaryPrimitives.WriteUInt32LittleEndian(dest[72..], a.Gid);
        BinaryPrimitives.WriteUInt32LittleEndian(dest[76..], a.Rdev);
        BinaryPrimitives.WriteUInt32LittleEndian(dest[80..], a.Blksize);
        BinaryPrimitives.WriteUInt32LittleEndian(dest[84..], a.Flags);
    }

    public static void WriteAttrOut(Span<byte> dest, in FuseAttr attr, ulong attrValid = 0, uint attrValidNsec = 0)
    {
        if (dest.Length < AttrOutSize) throw new ArgumentException("attr_out buffer too small", nameof(dest));
        dest[..16].Clear();
        BinaryPrimitives.WriteUInt64LittleEndian(dest, attrValid);
        BinaryPrimitives.WriteUInt32LittleEndian(dest[8..], attrValidNsec);
        WriteAttr(dest[16..], attr);
    }

    public static void WriteEntryOut(Span<byte> dest, ulong nodeId, ulong generation, in FuseAttr attr,
        ulong entryValid = 0, ulong attrValid = 0, uint entryValidNsec = 0, uint attrValidNsec = 0)
    {
        if (dest.Length < EntryOutSize) throw new ArgumentException("entry_out buffer too small", nameof(dest));
        dest[..40].Clear();
        BinaryPrimitives.WriteUInt64LittleEndian(dest, nodeId);
        BinaryPrimitives.WriteUInt64LittleEndian(dest[8..], generation);
        BinaryPrimitives.WriteUInt64LittleEndian(dest[16..], entryValid);
        BinaryPrimitives.WriteUInt64LittleEndian(dest[24..], attrValid);
        BinaryPrimitives.WriteUInt32LittleEndian(dest[32..], entryValidNsec);
        BinaryPrimitives.WriteUInt32LittleEndian(dest[36..], attrValidNsec);
        WriteAttr(dest[40..], attr);
    }

    public static void WriteOpenOut(Span<byte> dest, ulong fh, uint openFlags = 0)
    {
        if (dest.Length < OpenOutSize) throw new ArgumentException("open_out buffer too small", nameof(dest));
        BinaryPrimitives.WriteUInt64LittleEndian(dest, fh);
        BinaryPrimitives.WriteUInt32LittleEndian(dest[8..], openFlags);
        BinaryPrimitives.WriteUInt32LittleEndian(dest[12..], 0);
    }

    public static void WriteInitOut(Span<byte> dest, uint minor, uint maxReadahead, uint flags,
        ushort maxBackground, ushort congestionThreshold, uint maxWrite, uint timeGran,
        ushort maxPages, ushort mapAlignment, uint flags2 = 0)
    {
        if (dest.Length < InitOutSize) throw new ArgumentException("init_out buffer too small", nameof(dest));
        dest[..InitOutSize].Clear();
        BinaryPrimitives.WriteUInt32LittleEndian(dest, MajorVersion);
        BinaryPrimitives.WriteUInt32LittleEndian(dest[4..], minor);
        BinaryPrimitives.WriteUInt32LittleEndian(dest[8..], maxReadahead);
        BinaryPrimitives.WriteUInt32LittleEndian(dest[12..], flags);
        BinaryPrimitives.WriteUInt16LittleEndian(dest[16..], maxBackground);
        BinaryPrimitives.WriteUInt16LittleEndian(dest[18..], congestionThreshold);
        BinaryPrimitives.WriteUInt32LittleEndian(dest[20..], maxWrite);
        BinaryPrimitives.WriteUInt32LittleEndian(dest[24..], timeGran);
        BinaryPrimitives.WriteUInt16LittleEndian(dest[28..], maxPages);
        BinaryPrimitives.WriteUInt16LittleEndian(dest[30..], mapAlignment);
        BinaryPrimitives.WriteUInt32LittleEndian(dest[32..], flags2);
    }

    public static void WriteStatfsOut(Span<byte> dest, in FuseStatfs st)
    {
        if (dest.Length < StatfsOutSize) throw new ArgumentException("statfs_out buffer too small", nameof(dest));
        dest[..StatfsOutSize].Clear();
        BinaryPrimitives.WriteUInt64LittleEndian(dest, st.Blocks);
        BinaryPrimitives.WriteUInt64LittleEndian(dest[8..], st.Bfree);
        BinaryPrimitives.WriteUInt64LittleEndian(dest[16..], st.Bavail);
        BinaryPrimitives.WriteUInt64LittleEndian(dest[24..], st.Files);
        BinaryPrimitives.WriteUInt64LittleEndian(dest[32..], st.Ffree);
        BinaryPrimitives.WriteUInt32LittleEndian(dest[40..], st.Bsize);
        BinaryPrimitives.WriteUInt32LittleEndian(dest[44..], st.Namelen);
        BinaryPrimitives.WriteUInt32LittleEndian(dest[48..], st.Frsize);
        BinaryPrimitives.WriteUInt32LittleEndian(dest[52..], st.Padding);
    }

    public static void WriteLseekOut(Span<byte> dest, ulong offset)
    {
        if (dest.Length < LseekOutSize) throw new ArgumentException("lseek_out buffer too small", nameof(dest));
        BinaryPrimitives.WriteUInt64LittleEndian(dest, offset);
    }

    // Returns the aligned number of bytes written. The caller must zero the buffer
    // or tolerate the padding written here (padding is explicitly zeroed).
    public static int WriteDirent(Span<byte> dest, ulong ino, ulong off, uint type, ReadOnlySpan<byte> name)
    {
        if (name.Length > MaxNameLength) throw new ArgumentException("dirent name too long", nameof(name));
        int raw = DirentHeaderSize + name.Length;
        int aligned = Align8(raw);
        if (dest.Length < aligned) throw new ArgumentException("dirent buffer too small", nameof(dest));
        dest[..aligned].Clear();
        BinaryPrimitives.WriteUInt64LittleEndian(dest, ino);
        BinaryPrimitives.WriteUInt64LittleEndian(dest[8..], off);
        BinaryPrimitives.WriteUInt32LittleEndian(dest[16..], (uint)name.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(dest[20..], type);
        name.CopyTo(dest[DirentHeaderSize..]);
        return aligned;
    }

    public static FuseInitIn ParseInitIn(ReadOnlySpan<byte> body)
    {
        if (body.Length < InitInSize) throw new ArgumentException("truncated init_in", nameof(body));
        uint flags2 = body.Length >= InitInSizeV36 ? BinaryPrimitives.ReadUInt32LittleEndian(body[16..]) : 0;
        return new FuseInitIn(
            BinaryPrimitives.ReadUInt32LittleEndian(body),
            BinaryPrimitives.ReadUInt32LittleEndian(body[4..]),
            BinaryPrimitives.ReadUInt32LittleEndian(body[8..]),
            BinaryPrimitives.ReadUInt32LittleEndian(body[12..]),
            flags2);
    }

    public static FuseOpenIn ParseOpenIn(ReadOnlySpan<byte> body)
    {
        if (body.Length < OpenInSize) throw new ArgumentException("truncated open_in", nameof(body));
        return new FuseOpenIn(
            BinaryPrimitives.ReadUInt32LittleEndian(body),
            BinaryPrimitives.ReadUInt32LittleEndian(body[4..]));
    }

    public static FuseReadIn ParseReadIn(ReadOnlySpan<byte> body)
    {
        if (body.Length < ReadInSize) throw new ArgumentException("truncated read_in", nameof(body));
        return new FuseReadIn(
            BinaryPrimitives.ReadUInt64LittleEndian(body),
            BinaryPrimitives.ReadUInt64LittleEndian(body[8..]),
            BinaryPrimitives.ReadUInt32LittleEndian(body[16..]),
            BinaryPrimitives.ReadUInt32LittleEndian(body[20..]),
            BinaryPrimitives.ReadUInt64LittleEndian(body[24..]),
            BinaryPrimitives.ReadUInt32LittleEndian(body[32..]),
            BinaryPrimitives.ReadUInt32LittleEndian(body[36..]));
    }

    public static FuseReleaseIn ParseReleaseIn(ReadOnlySpan<byte> body)
    {
        if (body.Length < ReleaseInSize) throw new ArgumentException("truncated release_in", nameof(body));
        return new FuseReleaseIn(
            BinaryPrimitives.ReadUInt64LittleEndian(body),
            BinaryPrimitives.ReadUInt32LittleEndian(body[8..]),
            BinaryPrimitives.ReadUInt32LittleEndian(body[12..]),
            BinaryPrimitives.ReadUInt64LittleEndian(body[16..]));
    }

    public static FuseFlushIn ParseFlushIn(ReadOnlySpan<byte> body)
    {
        if (body.Length < FlushInSize) throw new ArgumentException("truncated flush_in", nameof(body));
        return new FuseFlushIn(
            BinaryPrimitives.ReadUInt64LittleEndian(body),
            BinaryPrimitives.ReadUInt32LittleEndian(body[8..]),
            BinaryPrimitives.ReadUInt32LittleEndian(body[12..]),
            BinaryPrimitives.ReadUInt64LittleEndian(body[16..]));
    }

    public static FuseFsyncIn ParseFsyncIn(ReadOnlySpan<byte> body)
    {
        if (body.Length < FsyncInSize) throw new ArgumentException("truncated fsync_in", nameof(body));
        return new FuseFsyncIn(
            BinaryPrimitives.ReadUInt64LittleEndian(body),
            BinaryPrimitives.ReadUInt32LittleEndian(body[8..]),
            BinaryPrimitives.ReadUInt32LittleEndian(body[12..]));
    }

    public static FuseForgetIn ParseForgetIn(ReadOnlySpan<byte> body)
    {
        if (body.Length < ForgetInSize) throw new ArgumentException("truncated forget_in", nameof(body));
        return new FuseForgetIn(BinaryPrimitives.ReadUInt64LittleEndian(body));
    }

    public static FuseBatchForgetIn ParseBatchForgetIn(ReadOnlySpan<byte> body)
    {
        if (body.Length < BatchForgetInSize) throw new ArgumentException("truncated batch_forget_in", nameof(body));
        return new FuseBatchForgetIn(
            BinaryPrimitives.ReadUInt32LittleEndian(body),
            BinaryPrimitives.ReadUInt32LittleEndian(body[4..]));
    }

    public static FuseForgetOne ParseForgetOne(ReadOnlySpan<byte> body)
    {
        if (body.Length < ForgetOneSize) throw new ArgumentException("truncated forget_one", nameof(body));
        return new FuseForgetOne(
            BinaryPrimitives.ReadUInt64LittleEndian(body),
            BinaryPrimitives.ReadUInt64LittleEndian(body[8..]));
    }

    public static FuseGetattrIn ParseGetattrIn(ReadOnlySpan<byte> body)
    {
        if (body.Length < GetattrInSize) throw new ArgumentException("truncated getattr_in", nameof(body));
        return new FuseGetattrIn(
            BinaryPrimitives.ReadUInt32LittleEndian(body),
            BinaryPrimitives.ReadUInt32LittleEndian(body[4..]),
            BinaryPrimitives.ReadUInt64LittleEndian(body[8..]));
    }

    public static FuseAccessIn ParseAccessIn(ReadOnlySpan<byte> body)
    {
        if (body.Length < AccessInSize) throw new ArgumentException("truncated access_in", nameof(body));
        return new FuseAccessIn(
            BinaryPrimitives.ReadUInt32LittleEndian(body),
            BinaryPrimitives.ReadUInt32LittleEndian(body[4..]));
    }

    public static FuseGetxattrIn ParseGetxattrIn(ReadOnlySpan<byte> body)
    {
        if (body.Length < GetxattrInSize) throw new ArgumentException("truncated getxattr_in", nameof(body));
        return new FuseGetxattrIn(
            BinaryPrimitives.ReadUInt32LittleEndian(body),
            BinaryPrimitives.ReadUInt32LittleEndian(body[4..]));
    }

    public static FuseLseekIn ParseLseekIn(ReadOnlySpan<byte> body)
    {
        if (body.Length < LseekInSize) throw new ArgumentException("truncated lseek_in", nameof(body));
        return new FuseLseekIn(
            BinaryPrimitives.ReadUInt64LittleEndian(body),
            BinaryPrimitives.ReadUInt64LittleEndian(body[8..]),
            BinaryPrimitives.ReadUInt32LittleEndian(body[16..]),
            BinaryPrimitives.ReadUInt32LittleEndian(body[20..]));
    }

    public static FuseInterruptIn ParseInterruptIn(ReadOnlySpan<byte> body)
    {
        if (body.Length < InterruptInSize) throw new ArgumentException("truncated interrupt_in", nameof(body));
        return new FuseInterruptIn(BinaryPrimitives.ReadUInt64LittleEndian(body));
    }

    // Parses a NUL-terminated UTF-8 string that occupies the whole span (exactly one
    // trailing NUL, no interior NUL, no trailing garbage).
    public static bool TryParseNullTerminatedUtf8(ReadOnlySpan<byte> data, out string value)
    {
        value = "";
        if (data.Length < 1 || data[^1] != 0) return false;
        ReadOnlySpan<byte> raw = data[..^1];
        if (raw.IndexOf((byte)0) >= 0) return false;
        try
        {
            value = StrictUtf8.GetString(raw);
            return true;
        }
        catch (DecoderFallbackException)
        {
            return false;
        }
    }
}
