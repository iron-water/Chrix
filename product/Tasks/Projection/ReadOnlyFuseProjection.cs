// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Text;

namespace Chrix.Tasks.Projection;

// A read-only FUSE request handler bound to one projection generation (one mount
// session). It speaks the real Linux FUSE binary ABI, resolves every path from the
// in-memory CAS manifest, and never materializes host directories.
//
// Session state is guarded by a lock and is safe to call from multiple device
// threads. Process() returns the complete reply frame (out header + body), or null
// for the one-way FUSE opcodes (FORGET, BATCH_FORGET, INTERRUPT).
public sealed class ReadOnlyFuseProjection
{
    const int MaxRequestFrameBytes = 16 * 1024 * 1024;

    sealed class NodeState
    {
        public required ProjectionNode Node { get; init; }
        public ulong LookupCount { get; set; }
        public int OpenHandles { get; set; }
    }

    readonly record struct HandleState(ulong Id, ulong NodeId, ProjectionNode Node, bool IsDirectory);

    readonly record struct DirEntry(ulong Ino, uint Type, byte[] Name);

    readonly object _gate = new();
    readonly ProjectionStore _store;
    readonly long _sessionId;
    readonly Dictionary<ulong, NodeState> _nodes = new();
    readonly Dictionary<ulong, HandleState> _handles = new();
    readonly ReadSetBuilder _readSet = new();
    ProjectionGeneration _rootGeneration;
    ulong _nextHandle = 1;
    bool _initialized;
    bool _destroyed;
    bool _faulted;
    bool _servedAny;
    bool _windowCold;
    long _windowId = 1;
    long _windowGenerationId;
    string _windowBaselineId;

    internal ReadOnlyFuseProjection(ProjectionStore store, ProjectionGeneration generation, long sessionId,
        bool coldWindow)
    {
        _store = store;
        _rootGeneration = generation;
        _sessionId = sessionId;
        _windowCold = coldWindow;
        _windowGenerationId = generation.GenerationId;
        _windowBaselineId = generation.BaselineId;
        if (!coldWindow)
            _readSet.Gap(CoverageGapKind.HotWindow, null, "session was created without a cold observation window");
    }

    public long SessionId => _sessionId;

    public long GenerationId
    {
        get { lock (_gate) return _rootGeneration.GenerationId; }
    }

    public uint NegotiatedMinor { get; private set; }

    public bool Initialized
    {
        get { lock (_gate) return _initialized; }
    }

    public bool Destroyed
    {
        get { lock (_gate) return _destroyed; }
    }

    public bool Faulted
    {
        get { lock (_gate) return _faulted; }
    }

    // Serves one FUSE request frame. Throws FuseProtocolException (and poisons the
    // session) when the frame framing itself is broken; all other failures are
    // returned as negative errno in a normal FUSE reply.
    public byte[]? Process(ReadOnlySpan<byte> request)
    {
        lock (_gate)
        {
            if (_faulted) throw new FuseProtocolException("FUSE session is faulted");
            if (request.Length > MaxRequestFrameBytes)
                Fault($"request frame of {request.Length} bytes exceeds the {MaxRequestFrameBytes}-byte limit");
            if (request.Length < FuseWire.InHeaderSize)
                Fault($"truncated fuse_in_header: {request.Length} bytes");
            var header = FuseWire.ParseInHeader(request);
            if (header.Length != (uint)request.Length)
                Fault($"fuse_in_header.len {header.Length} does not match frame length {request.Length}");
            if (header.TotalExtLen != 0 || header.Padding != 0)
                return ReplyError(header.Unique, FuseErrno.EINVAL);

            ReadOnlySpan<byte> body = request[FuseWire.InHeaderSize..];
            if (_destroyed) return ReplyError(header.Unique, FuseErrno.EIO);
            if (!_initialized)
            {
                if (header.Opcode != FuseOpcode.Init) return ReplyError(header.Unique, FuseErrno.EIO);
                return HandleInit(header, body);
            }
            _servedAny = true;
            return Dispatch(header, body);
        }
    }

    // Peek at the current observation window, optionally starting a new one.
    // A new window after any served request is marked hot (guest caches may
    // suppress future FUSE requests) and can never be Complete.
    public ReadSetSnapshot TakeReadSet(bool reset = false)
    {
        lock (_gate)
        {
            var snapshot = _readSet.Build(_windowId, _windowGenerationId, _windowBaselineId, _windowCold);
            if (reset) StartWindowLocked();
            return snapshot;
        }
    }

    public void ResetReadSet()
    {
        lock (_gate) StartWindowLocked();
    }

    // Publishes a new generation on the store and rebinds this session's root
    // nodeid 1 to it. Existing node ids and handles keep their old generation and
    // remain valid; reads through them are reported as StaleGeneration gaps.
    public ProjectionGeneration SwitchGeneration(CasManifest manifest, string? baselineId = null)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        lock (_gate)
        {
            if (_faulted) throw new FuseProtocolException("FUSE session is faulted");
            var next = _store.Publish(manifest, baselineId);
            RebindLocked(next);
            return next;
        }
    }

    // Rebinds the root to an existing generation from the same store.
    public void Rebind(ProjectionGeneration generation)
    {
        ArgumentNullException.ThrowIfNull(generation);
        lock (_gate)
        {
            if (_faulted) throw new FuseProtocolException("FUSE session is faulted");
            if (!_store.Owns(generation))
                throw new ArgumentException("generation does not belong to this session's store", nameof(generation));
            RebindLocked(generation);
        }
    }

    void RebindLocked(ProjectionGeneration generation)
    {
        var previous = _rootGeneration;
        if (ReferenceEquals(previous, generation)) return;
        _rootGeneration = generation;
        if (!_servedAny && _readSet.EntryCount == 0)
        {
            // Nothing was observed yet: keep the cold window and re-anchor it.
            _windowGenerationId = generation.GenerationId;
            _windowBaselineId = generation.BaselineId;
            return;
        }
        _readSet.Gap(CoverageGapKind.GenerationChanged, null,
            $"session root moved from generation {previous.GenerationId} to generation {generation.GenerationId}");
    }

    void StartWindowLocked()
    {
        _windowId++;
        _windowGenerationId = _rootGeneration.GenerationId;
        _windowBaselineId = _rootGeneration.BaselineId;
        _readSet.Clear();
        if (_servedAny)
        {
            _windowCold = false;
            _readSet.Gap(CoverageGapKind.HotWindow, null,
                "observation window began after the session had already served requests");
        }
        else if (!_windowCold)
        {
            _readSet.Gap(CoverageGapKind.HotWindow, null, "session was created without a cold observation window");
        }
    }

    void Fault(string message)
    {
        _faulted = true;
        _readSet.Gap(CoverageGapKind.ProtocolFault, null, message);
        throw new FuseProtocolException(message);
    }

    byte[] ReplyError(ulong unique, int errno)
    {
        byte[] frame = new byte[FuseWire.OutHeaderSize];
        FuseWire.WriteOutHeader(frame, FuseWire.OutHeaderSize, -errno, unique);
        return frame;
    }

    byte[] Reply(ulong unique, ReadOnlySpan<byte> body)
    {
        byte[] frame = new byte[FuseWire.OutHeaderSize + body.Length];
        FuseWire.WriteOutHeader(frame, frame.Length, 0, unique);
        body.CopyTo(frame.AsSpan(FuseWire.OutHeaderSize));
        return frame;
    }

    byte[] ReplyWith(ulong unique, int bodyLength, Action<Span<byte>> fill)
    {
        byte[] frame = new byte[FuseWire.OutHeaderSize + bodyLength];
        FuseWire.WriteOutHeader(frame, frame.Length, 0, unique);
        fill(frame.AsSpan(FuseWire.OutHeaderSize));
        return frame;
    }

    byte[] HandleInit(FuseInHeader h, ReadOnlySpan<byte> body)
    {
        if (body.Length != FuseWire.InitInSize && body.Length != FuseWire.InitInSizeV36)
            return ReplyError(h.Unique, FuseErrno.EINVAL);
        if (body.Length == FuseWire.InitInSizeV36 && body[20..].IndexOfAnyExcept((byte)0) >= 0)
            return ReplyError(h.Unique, FuseErrno.EINVAL);
        var init = FuseWire.ParseInitIn(body);
        if (init.Major != FuseWire.MajorVersion) return ReplyError(h.Unique, FuseErrno.EIO);
        if (init.Minor < FuseWire.MinSupportedMinor) return ReplyError(h.Unique, FuseErrno.EPROTO);

        uint minor = Math.Min(init.Minor, FuseWire.MinorVersion);
        uint flags = init.Flags & (FuseInitFlags.AsyncRead | FuseInitFlags.ParallelDirops | FuseInitFlags.MaxPages);
        uint maxReadahead = Math.Min(init.MaxReadahead, (uint)FuseWire.MaxReadBytes);
        _initialized = true;
        NegotiatedMinor = minor;
        return ReplyWith(h.Unique, FuseWire.InitOutSize, dest => FuseWire.WriteInitOut(dest,
            minor, maxReadahead, flags, maxBackground: 16, congestionThreshold: 12,
            maxWrite: (uint)FuseWire.MaxWriteBytes, timeGran: 1,
            maxPages: (ushort)FuseWire.MaxPages, mapAlignment: 0, flags2: 0));
    }

    byte[]? Dispatch(FuseInHeader h, ReadOnlySpan<byte> body)
    {
        switch (h.Opcode)
        {
            case FuseOpcode.Init:
                return ReplyError(h.Unique, FuseErrno.EIO); // duplicate INIT
            case FuseOpcode.Lookup:
                return HandleLookup(h, body);
            case FuseOpcode.Forget:
                return HandleForget(h, body);
            case FuseOpcode.BatchForget:
                return HandleBatchForget(h, body);
            case FuseOpcode.Getattr:
                return HandleGetattr(h, body);
            case FuseOpcode.Readlink:
                return HandleReadlink(h, body);
            case FuseOpcode.Open:
                return HandleOpen(h, body);
            case FuseOpcode.Read:
                return HandleRead(h, body);
            case FuseOpcode.Release:
                return HandleRelease(h, body, directory: false);
            case FuseOpcode.Flush:
                return HandleFlush(h, body);
            case FuseOpcode.Fsync:
                return HandleFsync(h, body, directory: false);
            case FuseOpcode.Fsyncdir:
                return HandleFsync(h, body, directory: true);
            case FuseOpcode.Statfs:
                return HandleStatfs(h, body);
            case FuseOpcode.Getxattr:
                return HandleGetxattr(h, body);
            case FuseOpcode.Listxattr:
                return HandleListxattr(h, body);
            case FuseOpcode.Opendir:
                return HandleOpendir(h, body);
            case FuseOpcode.Readdir:
                return HandleReaddir(h, body);
            case FuseOpcode.Releasedir:
                return HandleRelease(h, body, directory: true);
            case FuseOpcode.Access:
                return HandleAccess(h, body);
            case FuseOpcode.Lseek:
                return HandleLseek(h, body);
            case FuseOpcode.Interrupt:
                return HandleInterrupt(h, body);
            case FuseOpcode.Destroy:
                return HandleDestroy(h, body);

            // Read-side operations this projection does not negotiate/implement.
            case FuseOpcode.Readdirplus:
            case FuseOpcode.Statx:
            case FuseOpcode.Getlk:
            case FuseOpcode.Setlk:
            case FuseOpcode.Setlkw:
            case FuseOpcode.Bmap:
            case FuseOpcode.Ioctl:
            case FuseOpcode.Poll:
            case FuseOpcode.NotifyReply:
                return ReplyError(h.Unique, FuseErrno.ENOSYS);

            // Anything that would mutate the filesystem is rejected read-only.
            case FuseOpcode.Setattr:
            case FuseOpcode.Symlink:
            case FuseOpcode.Mknod:
            case FuseOpcode.Mkdir:
            case FuseOpcode.Unlink:
            case FuseOpcode.Rmdir:
            case FuseOpcode.Rename:
            case FuseOpcode.Rename2:
            case FuseOpcode.Link:
            case FuseOpcode.Write:
            case FuseOpcode.Setxattr:
            case FuseOpcode.Removexattr:
            case FuseOpcode.Create:
            case FuseOpcode.Fallocate:
            case FuseOpcode.CopyFileRange:
            case FuseOpcode.Setupmapping:
            case FuseOpcode.Removemapping:
            case FuseOpcode.Syncfs:
            case FuseOpcode.Tmpfile:
                return ReplyError(h.Unique, FuseErrno.EROFS);

            default:
                return ReplyError(h.Unique, FuseErrno.ENOSYS);
        }
    }

    ProjectionNode? ResolveNode(ulong nodeId) =>
        nodeId == 1 ? _rootGeneration.Root : _nodes.TryGetValue(nodeId, out var state) ? state.Node : null;

    ulong VisibleNodeId(ProjectionNode node) =>
        ReferenceEquals(node, _rootGeneration.Root) ? 1UL : node.Id;

    static bool HandleMatchesNode(in HandleState handle, ulong headerNodeId) =>
        headerNodeId == 0 || headerNodeId == handle.NodeId;

    void NoteStaleIfNeeded(ProjectionNode node)
    {
        if (!ReferenceEquals(node.Generation, _rootGeneration))
            _readSet.Gap(CoverageGapKind.StaleGeneration, node.Path,
                $"observed generation {node.Generation.GenerationId}, session root is generation {_rootGeneration.GenerationId}");
    }

    void RecordStat(ProjectionNode node)
    {
        _readSet.StatOnly(node.Path, node.StatDigest);
        NoteStaleIfNeeded(node);
    }

    void RecordContent(ProjectionNode node)
    {
        _readSet.ContentRead(node.Path, node.ContentDigest!);
        NoteStaleIfNeeded(node);
    }

    void RecordListing(ProjectionNode node)
    {
        _readSet.DirListing(node.Path, node.ListingDigest!);
        NoteStaleIfNeeded(node);
    }

    void AddLookupRef(ProjectionNode node)
    {
        if (ReferenceEquals(node, _rootGeneration.Root)) return;
        if (_nodes.TryGetValue(node.Id, out var state))
        {
            if (!ReferenceEquals(state.Node, node))
                throw new InvalidOperationException($"node id {node.Id} is already bound to a different node");
            state.LookupCount++;
        }
        else
        {
            _nodes.Add(node.Id, new NodeState { Node = node, LookupCount = 1 });
        }
    }

    void AdjustOpenHandles(ProjectionNode node, int delta)
    {
        if (ReferenceEquals(node, _rootGeneration.Root)) return;
        if (_nodes.TryGetValue(node.Id, out var state) && ReferenceEquals(state.Node, node))
            state.OpenHandles = Math.Max(0, state.OpenHandles + delta);
    }

    void ForgetNode(ulong nodeId, ulong count)
    {
        if (nodeId == 1) return; // the kernel never forgets the root
        if (!_nodes.TryGetValue(nodeId, out var state)) return;
        state.LookupCount = state.LookupCount > count ? state.LookupCount - count : 0;
        if (state.LookupCount == 0 && state.OpenHandles == 0) _nodes.Remove(nodeId);
    }

    byte[] HandleLookup(FuseInHeader h, ReadOnlySpan<byte> body)
    {
        if (!FuseWire.TryParseNullTerminatedUtf8(body, out string name) || !ProjectionPath.IsValidName(name))
            return ReplyError(h.Unique, FuseErrno.EINVAL);
        var parent = ResolveNode(h.NodeId);
        if (parent == null) return ReplyError(h.Unique, FuseErrno.ESTALE);
        if (!parent.IsDirectory) return ReplyError(h.Unique, FuseErrno.ENOTDIR);

        if (!parent.Children.TryGetValue(name, out var child))
        {
            _readSet.LookupMiss(ProjectionPath.Combine(parent.Path, name));
            return ReplyError(h.Unique, FuseErrno.ENOENT);
        }

        RecordStat(child);
        AddLookupRef(child);
        ulong childVisible = VisibleNodeId(child);
        return ReplyWith(h.Unique, FuseWire.EntryOutSize, dest => FuseWire.WriteEntryOut(dest,
            childVisible, (ulong)child.Generation.GenerationId, child.ToAttr(childVisible),
            entryValid: 0, attrValid: 0));
    }

    byte[]? HandleForget(FuseInHeader h, ReadOnlySpan<byte> body)
    {
        if (body.Length != FuseWire.ForgetInSize) Fault("FORGET body must be exactly 8 bytes");
        ForgetNode(h.NodeId, FuseWire.ParseForgetIn(body).NLookup);
        return null;
    }

    byte[]? HandleBatchForget(FuseInHeader h, ReadOnlySpan<byte> body)
    {
        if (body.Length < FuseWire.BatchForgetInSize) Fault("truncated BATCH_FORGET header");
        var head = FuseWire.ParseBatchForgetIn(body);
        ulong expected = FuseWire.BatchForgetInSize + (ulong)head.Count * FuseWire.ForgetOneSize;
        if (expected != (ulong)body.Length)
            Fault($"BATCH_FORGET declares {head.Count} entries but body is {body.Length} bytes");
        for (uint i = 0; i < head.Count; i++)
        {
            int offset = FuseWire.BatchForgetInSize + (int)i * FuseWire.ForgetOneSize;
            var one = FuseWire.ParseForgetOne(body[offset..]);
            ForgetNode(one.NodeId, one.NLookup);
        }
        return null;
    }

    byte[] HandleGetattr(FuseInHeader h, ReadOnlySpan<byte> body)
    {
        if (body.Length != 0 && body.Length != FuseWire.GetattrInSize)
            return ReplyError(h.Unique, FuseErrno.EINVAL);

        ProjectionNode? node;
        ulong ino;
        if (body.Length == FuseWire.GetattrInSize)
        {
            var ga = FuseWire.ParseGetattrIn(body);
            if ((ga.GetattrFlags & ~FuseWire.GetattrFh) != 0)
                return ReplyError(h.Unique, FuseErrno.EINVAL);
            if ((ga.GetattrFlags & FuseWire.GetattrFh) != 0)
            {
                if (ga.Fh == 0) return ReplyError(h.Unique, FuseErrno.EINVAL);
                if (!_handles.TryGetValue(ga.Fh, out var handle))
                    return ReplyError(h.Unique, FuseErrno.EBADF);
                if (!HandleMatchesNode(handle, h.NodeId))
                    return ReplyError(h.Unique, FuseErrno.EINVAL);
                node = handle.Node;
                ino = handle.NodeId;
            }
            else
            {
                if (ga.Fh != 0) return ReplyError(h.Unique, FuseErrno.EINVAL);
                node = ResolveNode(h.NodeId);
                ino = node == null ? 0 : VisibleNodeId(node);
            }
        }
        else
        {
            node = ResolveNode(h.NodeId);
            ino = node == null ? 0 : VisibleNodeId(node);
        }
        if (node == null) return ReplyError(h.Unique, FuseErrno.ESTALE);

        RecordStat(node);
        return ReplyWith(h.Unique, FuseWire.AttrOutSize, dest => FuseWire.WriteAttrOut(dest, node.ToAttr(ino), 0, 0));
    }

    byte[] HandleReadlink(FuseInHeader h, ReadOnlySpan<byte> body)
    {
        if (body.Length != 0) return ReplyError(h.Unique, FuseErrno.EINVAL);
        var node = ResolveNode(h.NodeId);
        if (node == null) return ReplyError(h.Unique, FuseErrno.ESTALE);
        if (!node.IsSymlink) return ReplyError(h.Unique, FuseErrno.EINVAL);
        RecordContent(node);
        return Reply(h.Unique, Encoding.UTF8.GetBytes(node.LinkTarget!));
    }

    byte[] HandleOpen(FuseInHeader h, ReadOnlySpan<byte> body)
    {
        if (body.Length != FuseWire.OpenInSize) return ReplyError(h.Unique, FuseErrno.EINVAL);
        var open = FuseWire.ParseOpenIn(body);
        var node = ResolveNode(h.NodeId);
        if (node == null) return ReplyError(h.Unique, FuseErrno.ESTALE);
        if (node.IsDirectory) return ReplyError(h.Unique, FuseErrno.EISDIR);
        if (node.IsSymlink) return ReplyError(h.Unique, FuseErrno.ELOOP);
        RecordStat(node);
        if ((open.Flags & LinuxOpenFlags.AccessMode) != LinuxOpenFlags.ReadOnly ||
            (open.Flags & (LinuxOpenFlags.Create | LinuxOpenFlags.Truncate | LinuxOpenFlags.Append)) != 0)
            return ReplyError(h.Unique, FuseErrno.EROFS);

        ulong fh = _nextHandle++;
        _handles.Add(fh, new HandleState(fh, VisibleNodeId(node), node, IsDirectory: false));
        AdjustOpenHandles(node, +1);
        return ReplyWith(h.Unique, FuseWire.OpenOutSize, dest => FuseWire.WriteOpenOut(dest, fh, 0));
    }

    byte[] HandleOpendir(FuseInHeader h, ReadOnlySpan<byte> body)
    {
        if (body.Length != FuseWire.OpenInSize) return ReplyError(h.Unique, FuseErrno.EINVAL);
        var open = FuseWire.ParseOpenIn(body);
        var node = ResolveNode(h.NodeId);
        if (node == null) return ReplyError(h.Unique, FuseErrno.ESTALE);
        if (!node.IsDirectory) return ReplyError(h.Unique, FuseErrno.ENOTDIR);
        RecordStat(node);
        if ((open.Flags & LinuxOpenFlags.AccessMode) != LinuxOpenFlags.ReadOnly)
            return ReplyError(h.Unique, FuseErrno.EISDIR);

        ulong fh = _nextHandle++;
        _handles.Add(fh, new HandleState(fh, VisibleNodeId(node), node, IsDirectory: true));
        AdjustOpenHandles(node, +1);
        return ReplyWith(h.Unique, FuseWire.OpenOutSize, dest => FuseWire.WriteOpenOut(dest, fh, 0));
    }

    byte[] HandleRead(FuseInHeader h, ReadOnlySpan<byte> body)
    {
        if (body.Length != FuseWire.ReadInSize) return ReplyError(h.Unique, FuseErrno.EINVAL);
        var read = FuseWire.ParseReadIn(body);
        if (read.Padding != 0) return ReplyError(h.Unique, FuseErrno.EINVAL);
        if (!_handles.TryGetValue(read.Fh, out var handle) || handle.IsDirectory)
            return ReplyError(h.Unique, FuseErrno.EBADF);
        if (!HandleMatchesNode(handle, h.NodeId)) return ReplyError(h.Unique, FuseErrno.EINVAL);
        if (read.Size > FuseWire.MaxReadBytes) return ReplyError(h.Unique, FuseErrno.EINVAL);
        var node = handle.Node;
        if (!node.IsFile) return ReplyError(h.Unique, FuseErrno.EBADF);

        ReadOnlyMemory<byte> content;
        try
        {
            content = _store.LoadContent(node);
        }
        catch (CasObjectException e)
        {
            _readSet.Gap(CoverageGapKind.UnreadableObject, node.Path, $"{e.Code}: {e.Message}");
            return ReplyError(h.Unique, FuseErrno.EIO);
        }

        RecordContent(node);
        if (read.Size == 0 || read.Offset >= (ulong)node.Size)
            return Reply(h.Unique, ReadOnlySpan<byte>.Empty);
        int offset = (int)read.Offset;
        int available = (int)Math.Min((ulong)node.Size - read.Offset, read.Size);
        return Reply(h.Unique, content.Span.Slice(offset, available));
    }

    byte[]? HandleRelease(FuseInHeader h, ReadOnlySpan<byte> body, bool directory)
    {
        if (body.Length != FuseWire.ReleaseInSize) return ReplyError(h.Unique, FuseErrno.EINVAL);
        var release = FuseWire.ParseReleaseIn(body);
        if (!_handles.TryGetValue(release.Fh, out var handle))
            return ReplyError(h.Unique, FuseErrno.EBADF);
        if (handle.IsDirectory != directory) return ReplyError(h.Unique, FuseErrno.EBADF);
        if (!HandleMatchesNode(handle, h.NodeId)) return ReplyError(h.Unique, FuseErrno.EINVAL);

        _handles.Remove(handle.Id);
        AdjustOpenHandles(handle.Node, -1);
        if (!ReferenceEquals(handle.Node, _rootGeneration.Root) &&
            _nodes.TryGetValue(handle.Node.Id, out var state) &&
            ReferenceEquals(state.Node, handle.Node) &&
            state.LookupCount == 0 && state.OpenHandles == 0)
            _nodes.Remove(handle.Node.Id);
        return Reply(h.Unique, ReadOnlySpan<byte>.Empty);
    }

    byte[] HandleFlush(FuseInHeader h, ReadOnlySpan<byte> body)
    {
        if (body.Length != FuseWire.FlushInSize) return ReplyError(h.Unique, FuseErrno.EINVAL);
        var flush = FuseWire.ParseFlushIn(body);
        if (!_handles.TryGetValue(flush.Fh, out var handle) || handle.IsDirectory)
            return ReplyError(h.Unique, FuseErrno.EBADF);
        if (!HandleMatchesNode(handle, h.NodeId)) return ReplyError(h.Unique, FuseErrno.EINVAL);
        return Reply(h.Unique, ReadOnlySpan<byte>.Empty);
    }

    byte[] HandleFsync(FuseInHeader h, ReadOnlySpan<byte> body, bool directory)
    {
        if (body.Length != FuseWire.FsyncInSize) return ReplyError(h.Unique, FuseErrno.EINVAL);
        var fsync = FuseWire.ParseFsyncIn(body);
        if (!_handles.TryGetValue(fsync.Fh, out var handle) || handle.IsDirectory != directory)
            return ReplyError(h.Unique, FuseErrno.EBADF);
        if (!HandleMatchesNode(handle, h.NodeId)) return ReplyError(h.Unique, FuseErrno.EINVAL);
        return Reply(h.Unique, ReadOnlySpan<byte>.Empty);
    }

    List<DirEntry> BuildDirEntries(in HandleState handle, ProjectionNode dir)
    {
        var entries = new List<DirEntry>(dir.Children.Count + 2)
        {
            new(handle.NodeId, FuseDirType.Directory, "."u8.ToArray()),
            new(ParentIno(handle, dir), FuseDirType.Directory, ".."u8.ToArray()),
        };
        foreach (var pair in dir.Children.OrderBy(p => p.Key, StringComparer.Ordinal))
        {
            entries.Add(new DirEntry(pair.Value.Id, ProjectionRules.DirType(pair.Value.Kind),
                Encoding.UTF8.GetBytes(pair.Key)));
        }
        return entries;
    }

    ulong ParentIno(in HandleState handle, ProjectionNode dir)
    {
        var parent = dir.Parent;
        if (parent == null) return handle.NodeId;
        return ReferenceEquals(parent, _rootGeneration.Root) ? 1UL : parent.Id;
    }

    byte[] HandleReaddir(FuseInHeader h, ReadOnlySpan<byte> body)
    {
        if (body.Length != FuseWire.ReadInSize) return ReplyError(h.Unique, FuseErrno.EINVAL);
        var read = FuseWire.ParseReadIn(body);
        if (read.Padding != 0) return ReplyError(h.Unique, FuseErrno.EINVAL);
        if (!_handles.TryGetValue(read.Fh, out var handle) || !handle.IsDirectory)
            return ReplyError(h.Unique, FuseErrno.EBADF);
        if (!HandleMatchesNode(handle, h.NodeId)) return ReplyError(h.Unique, FuseErrno.EINVAL);
        if (read.Size == 0 || read.Size > FuseWire.MaxReaddirBytes)
            return ReplyError(h.Unique, FuseErrno.EINVAL);

        var dir = handle.Node;
        var entries = BuildDirEntries(handle, dir);
        RecordListing(dir);

        int start;
        if (read.Offset == 0) start = 0;
        else if (read.Offset > int.MaxValue) return Reply(h.Unique, ReadOnlySpan<byte>.Empty);
        else start = (int)read.Offset;
        if (start >= entries.Count) return Reply(h.Unique, ReadOnlySpan<byte>.Empty);

        int limit = (int)read.Size;
        byte[] buffer = new byte[limit];
        int used = 0;
        int index = start;
        while (index < entries.Count)
        {
            var entry = entries[index];
            int aligned = FuseWire.Align8(FuseWire.DirentHeaderSize + entry.Name.Length);
            if (used + aligned > limit) break;
            FuseWire.WriteDirent(buffer.AsSpan(used), entry.Ino, (ulong)(index + 1), entry.Type, entry.Name);
            used += aligned;
            index++;
        }
        if (index == start) return ReplyError(h.Unique, FuseErrno.EINVAL);
        return Reply(h.Unique, buffer.AsSpan(0, used));
    }

    byte[] HandleStatfs(FuseInHeader h, ReadOnlySpan<byte> body)
    {
        if (body.Length != 0) return ReplyError(h.Unique, FuseErrno.EINVAL);
        var generation = _rootGeneration;
        ulong files = (ulong)generation.FileCount + (ulong)generation.DirectoryCount + (ulong)generation.SymlinkCount;
        ulong blocks = (ulong)Math.Max(1L, (generation.TotalFileBytes + FuseWire.PageSize - 1) / FuseWire.PageSize);
        _readSet.Gap(CoverageGapKind.UntrackedOperation, null, "STATFS");
        var statfs = new FuseStatfs(blocks, 0, 0, files, 0, FuseWire.PageSize, FuseWire.MaxNameLength, FuseWire.PageSize, 0);
        return ReplyWith(h.Unique, FuseWire.StatfsOutSize, dest => FuseWire.WriteStatfsOut(dest, statfs));
    }

    byte[] HandleGetxattr(FuseInHeader h, ReadOnlySpan<byte> body)
    {
        if (body.Length < FuseWire.GetxattrInSize) return ReplyError(h.Unique, FuseErrno.EINVAL);
        if (!FuseWire.TryParseNullTerminatedUtf8(body[FuseWire.GetxattrInSize..], out string name) || name.Length == 0)
            return ReplyError(h.Unique, FuseErrno.EINVAL);
        var node = ResolveNode(h.NodeId);
        if (node == null) return ReplyError(h.Unique, FuseErrno.ESTALE);
        // The projection has no xattr model: every query deterministically reports none.
        return ReplyError(h.Unique, FuseErrno.ENODATA);
    }

    byte[] HandleListxattr(FuseInHeader h, ReadOnlySpan<byte> body)
    {
        if (body.Length != FuseWire.GetxattrInSize) return ReplyError(h.Unique, FuseErrno.EINVAL);
        var node = ResolveNode(h.NodeId);
        if (node == null) return ReplyError(h.Unique, FuseErrno.ESTALE);
        // A size probe requires a fuse_getxattr_out even for an empty attribute set.
        // Linux overlayfs probes the lower inode before copy-up and whiteout creation.
        return FuseWire.ParseGetxattrIn(body).Size == 0
            ? Reply(h.Unique, new byte[FuseWire.GetxattrOutSize])
            : Reply(h.Unique, ReadOnlySpan<byte>.Empty);
    }

    byte[] HandleAccess(FuseInHeader h, ReadOnlySpan<byte> body)
    {
        if (body.Length != FuseWire.AccessInSize) return ReplyError(h.Unique, FuseErrno.EINVAL);
        var access = FuseWire.ParseAccessIn(body);
        if ((access.Mask & ~7u) != 0) return ReplyError(h.Unique, FuseErrno.EINVAL);
        var node = ResolveNode(h.NodeId);
        if (node == null) return ReplyError(h.Unique, FuseErrno.ESTALE);
        RecordStat(node);
        if ((access.Mask & 2u) != 0) return ReplyError(h.Unique, FuseErrno.EROFS); // W_OK
        if (access.Mask == 0) return Reply(h.Unique, ReadOnlySpan<byte>.Empty);

        bool allowed;
        if (h.Uid == 0)
        {
            // root bypasses read permission checks, but X_OK on a regular file
            // still requires at least one execute bit to be set.
            allowed = (access.Mask & 1u) == 0 || node.IsDirectory ||
                (node.Permissions & ProjectionRules.ExecuteBits) != 0;
        }
        else
        {
            int shift = h.Uid == node.Uid ? 6 : h.Gid == node.Gid ? 3 : 0;
            int bits = (node.Permissions >> shift) & 7;
            allowed = ((access.Mask & 4u) == 0 || (bits & 4) != 0) &&
                ((access.Mask & 1u) == 0 || (bits & 1) != 0);
        }
        return allowed ? Reply(h.Unique, ReadOnlySpan<byte>.Empty) : ReplyError(h.Unique, FuseErrno.EACCES);
    }

    byte[] HandleLseek(FuseInHeader h, ReadOnlySpan<byte> body)
    {
        if (body.Length != FuseWire.LseekInSize) return ReplyError(h.Unique, FuseErrno.EINVAL);
        var lseek = FuseWire.ParseLseekIn(body);
        if (lseek.Padding != 0) return ReplyError(h.Unique, FuseErrno.EINVAL);
        if (!_handles.TryGetValue(lseek.Fh, out var handle) || handle.IsDirectory)
            return ReplyError(h.Unique, FuseErrno.EBADF);
        if (!HandleMatchesNode(handle, h.NodeId)) return ReplyError(h.Unique, FuseErrno.EINVAL);
        RecordStat(handle.Node);

        long size = handle.Node.Size;
        long offset = unchecked((long)lseek.Offset);
        long result;
        switch (lseek.Whence)
        {
            case 0: // SEEK_SET
                if (offset < 0) return ReplyError(h.Unique, FuseErrno.EINVAL);
                result = offset;
                break;
            case 2: // SEEK_END
                if (offset > 0 || offset < -size) return ReplyError(h.Unique, FuseErrno.EINVAL);
                result = size + offset;
                break;
            case 3: // SEEK_DATA
                if (offset < 0 || offset >= size) return ReplyError(h.Unique, FuseErrno.ENXIO);
                result = offset;
                break;
            case 4: // SEEK_HOLE
                if (offset < 0 || offset >= size) return ReplyError(h.Unique, FuseErrno.ENXIO);
                result = size;
                break;
            default:
                return ReplyError(h.Unique, FuseErrno.EINVAL);
        }
        return ReplyWith(h.Unique, FuseWire.LseekOutSize, dest => FuseWire.WriteLseekOut(dest, (ulong)result));
    }

    byte[]? HandleInterrupt(FuseInHeader h, ReadOnlySpan<byte> body)
    {
        if (body.Length != FuseWire.InterruptInSize) Fault("INTERRUPT body must be exactly 8 bytes");
        return null; // synchronous handler: nothing to interrupt, and INTERRUPT has no reply
    }

    byte[] HandleDestroy(FuseInHeader h, ReadOnlySpan<byte> body)
    {
        if (body.Length != 0 && body.Length != 8) return ReplyError(h.Unique, FuseErrno.EINVAL);
        if (body.Length == 8 && (BinaryPrimitives.ReadUInt32LittleEndian(body) != 0 ||
                                 BinaryPrimitives.ReadUInt32LittleEndian(body[4..]) != 0))
            return ReplyError(h.Unique, FuseErrno.EINVAL);
        _destroyed = true;
        return Reply(h.Unique, ReadOnlySpan<byte>.Empty);
    }
}
