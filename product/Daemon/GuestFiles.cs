// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Chrix.Product;

internal static class GuestFiles
{
    const int Invalid = -32602, Internal = -32603, Unsupported = -32003, Missing = -32004, Conflict = -32005;
    const int Block = GuestStream.Block, MaxPathBytes = 4095, MaxLeafBytes = 255;
    const long MaxFile = 1L << 30; // The deployed guest file agent's XFER_MAX.
    const long MaxWireInteger = 9007199254740991;
    static readonly UTF8Encoding Utf8 = new(false, true);
    static readonly SemaphoreSlim SpoolSlots = new(4, 4);

    // Workspace.Call is synchronous; do not hold the connection's request-reading loop in guest I/O.
    internal static Task<object> Handle(RpcCall call) => Task.Run(() => Dispatch(call), call.Cancellation);

    static async Task<object> Dispatch(RpcCall call)
    {
        var instance = call.Instance;
        var ct = call.Cancellation;
        if (call.Method == "fs.umount")
        {
            await DetachProjection(instance, ct).ConfigureAwait(false);
            return new { mounted = false };
        }

        string path = LinuxPath(call.Str("path"), projection: call.Method == "fs.mount");
        if (!Catalog.Running(instance)) throw new RpcFault(Conflict, "Guest filesystem operations require a running machine.");
        try
        {
            return call.Method switch
            {
                "fs.stat" => Stat(instance, path, ct),
                "fs.list" => List(instance, path, call.Str("cursor"), call.Int("limit", 100), ct),
                "fs.read" => await Read(instance, path, call).ConfigureAwait(false),
                "fs.write" => await Write(instance, path, call).ConfigureAwait(false),
                "fs.mount" => await Mount(instance, path, call).ConfigureAwait(false),
                _ => throw new RpcFault(Unsupported, "Unsupported guest filesystem operation.")
            };
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        { throw new RpcFault(Conflict, "Guest filesystem operation timed out."); }
    }

    static string LinuxPath(string path, bool projection)
    {
        try
        {
            if (!path.StartsWith('/') || path.Contains('\0') || path.Contains("//", StringComparison.Ordinal) ||
                Utf8.GetByteCount(path) > MaxPathBytes || path.Split('/').Any(p => p is "." or "..") ||
                (projection && (path.EndsWith('/') || path.Any(c => c is '\\' or < ' ' or '\x7f'))))
                throw new RpcFault(Invalid, "Expected an absolute Linux path with no dot components (at most 4095 UTF-8 bytes).");
        }
        catch (EncoderFallbackException) { throw new RpcFault(Invalid, "Invalid Unicode in guest path."); }
        return path.Length > 1 ? path.TrimEnd('/') : path;
    }

    static long? Count(RpcCall call, string key)
    {
        if (!call.Has(key)) return null;
        if (!call.Params.GetProperty(key).TryGetInt64(out long value) || value is < 0 or > MaxWireInteger)
            throw new RpcFault(Invalid, $"Invalid {key}.");
        return value;
    }

    static Outcome Broker(Instance guest, Operation op, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        try { return Workspace.Call(guest.Name, op, ct, guest.Id); }
        catch (UnauthorizedAccessException) { throw new RpcFault(Conflict, "The machine identity or access changed."); }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException)
        { throw new RpcFault(Missing, "Machine no longer exists."); }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        { throw new RpcFault(Conflict, "The guest broker request timed out."); }
        catch (Exception e) when (e is IOException or TimeoutException)
        { throw new RpcFault(Conflict, "The guest broker is unavailable or busy."); }
    }

    // Only fixed scripts enter sh -c. Paths and all other caller data are separate argv values.
    static byte[] GuestRun(Instance guest, string script, string cwd, string[] args, CancellationToken ct, int timeout = 30)
    {
        var result = Broker(guest, GuestProgram.Pack("/usr/bin/env",
            ["LC_ALL=C", "/bin/sh", "-c", script.ReplaceLineEndings("\n"), "chrix-fs", .. args], cwd, [], timeout), ct);
        if (result.Exit != 0)
            throw result.Exit switch
            {
                44 => new RpcFault(Missing, "Guest path does not exist."),
                45 or 124 or 126 => new RpcFault(Conflict, "The guest path or filesystem state does not permit this operation."),
                95 or 127 => new RpcFault(Unsupported, "The matching guest filesystem tools are unavailable."),
                _ => new RpcFault(Internal, $"Guest filesystem helper failed (exit {result.Exit}).")
            };
        return GuestProgram.Split(result).Out;
    }

    sealed record Entry(string Path, string Kind, long? SizeBytes, DateTimeOffset? ModifiedAt);

    static Entry Metadata(string path, ReadOnlySpan<byte> bytes)
    {
        var fields = Encoding.ASCII.GetString(bytes).TrimEnd('\n').Split(' ');
        if (fields.Length != 3 || !int.TryParse(fields[0], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out int mode) ||
            !long.TryParse(fields[1], NumberStyles.None, CultureInfo.InvariantCulture, out long size) ||
            !long.TryParse(fields[2], NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out long mtime))
            throw new RpcFault(Internal, "Invalid guest metadata reply.");
        string kind = (mode & 0xf000) switch { 0x4000 => "directory", 0x8000 => "file", 0xa000 => "symlink", _ => "other" };
        DateTimeOffset? date = mtime is >= -62135596800 and <= 253402300799 ? DateTimeOffset.FromUnixTimeSeconds(mtime) : null;
        return new(path, kind, (kind is "file" or "symlink") && size <= MaxWireInteger ? size : null, date);
    }

    const string StatScript = """
        command -v stat >/dev/null || exit 95
        stat -c '%f %s %Y' -- "$1" 2>/dev/null && exit 0
        [ -e "$1" ] || [ -L "$1" ] || exit 44
        exit 45
        """;

    static Entry Stat(Instance guest, string path, CancellationToken ct) =>
        Metadata(path, GuestRun(guest, StatScript, "/", [path], ct));

    // C-locale byte ordering within the two glob groups (hidden, then visible). File names are NUL
    // framed separately from stat output, so quotes, newlines and non-UTF-8 names cannot forge metadata.
    const string ListScript = """
        command -v stat >/dev/null || exit 95
        [ ! -L "$1" ] || exit 45
        [ -e "$1" ] || exit 44
        cd -P -- "$1" 2>/dev/null || exit 45
        after=$(printf '%b.' "$2")
        after=${after%.}
        limit=$3
        set --
        for item in ./.* ./*; do
            leaf=${item#./}
            case "$leaf" in .|..) continue;; esac
            if [ -n "$after" ]; then
                case "$after" in
                    .*) case "$leaf" in .*) [ "$leaf" \> "$after" ] || continue;; esac;;
                    *) case "$leaf" in .*) continue;; esac
                       [ "$leaf" \> "$after" ] || continue;;
                esac
            fi
            [ -e "$item" ] || [ -L "$item" ] || continue
            set -- "$@" "$item"
            [ "$#" -lt "$limit" ] || break
        done
        printf '%s\n' "$#"
        [ "$#" -ne 0 ] || exit 0
        for item do printf '%s\0' "${item#./}"; done
        stat -c '%f %s %Y' -- "$@" 2>/dev/null || exit 45
        """;

    static object List(Instance guest, string path, string cursor, int limit, CancellationToken ct)
    {
        var (entries, next) = ListPage(guest, path, cursor, limit, ct);
        return new { entries, cursor = next };
    }

    static (List<Entry> Entries, string? Cursor) ListPage(Instance guest, string path, string cursor, int limit, CancellationToken ct)
    {
        // Worst-case default JSON escaping is six bytes per UTF-16 code unit. Leave envelope headroom.
        int pageSize = Math.Min(limit, (192 * 1024) / (6 * (path.Length + 1 + MaxLeafBytes) + 128));
        var scope = SHA256.HashData(Utf8.GetBytes(guest.Id + "\0" + path));
        string after = ListMarker(cursor, scope);
        byte[] output = GuestRun(guest, ListScript, "/", [path, after, (pageSize + 1).ToString(CultureInfo.InvariantCulture)], ct);
        int pos = 0;
        if (!int.TryParse(Encoding.ASCII.GetString(Field(output, ref pos, (byte)'\n')), NumberStyles.None,
                CultureInfo.InvariantCulture, out int count) || count < 0 || count > pageSize + 1)
            throw new RpcFault(Internal, "Invalid guest listing reply.");

        var names = new byte[count][];
        for (int i = 0; i < count; i++)
        {
            var name = Field(output, ref pos, 0);
            if (name.Length is 0 or > MaxLeafBytes || name.IndexOf((byte)'/') >= 0 || name.SequenceEqual("."u8) || name.SequenceEqual(".."u8))
                throw new RpcFault(Internal, "Invalid guest directory entry.");
            names[i] = name.ToArray();
        }
        List<Entry> entries = [];
        for (int i = 0; i < count; i++)
        {
            var meta = Field(output, ref pos, (byte)'\n');
            if (i == pageSize) continue;
            string leaf;
            try { leaf = Utf8.GetString(names[i]); }
            catch (DecoderFallbackException) { continue; } // JSON cannot represent arbitrary Linux filename bytes.
            string child = (path == "/" ? "" : path) + "/" + leaf;
            if (child.Length <= 4096) entries.Add(Metadata(child, meta));
        }
        if (pos != output.Length) throw new RpcFault(Internal, "Invalid trailing data in guest listing reply.");
        // The cursor records the last *scanned* name, including names not representable in JSON.
        return (entries, count > pageSize ? Convert.ToBase64String([.. scope, .. names[pageSize - 1]]) : null);
    }

    // ARM64 uses the same bounded stat batches as fs.list. Interpreting the
    // guest HTTP server's Python import graph can exceed the mount deadline.
    static GuestEntry? Project(Entry entry, string relative)
    {
        if (entry.Kind is not ("file" or "directory")) return null;
        string name = relative[(relative.LastIndexOf('/') + 1)..];
        if (relative.Length != 0 && (!GuestWorkspaceClient.IsPortableName(name) ||
            name.StartsWith(".chrix-sync-", StringComparison.Ordinal))) return null;
        return new(name, relative, entry.Kind == "directory", entry.SizeBytes ?? 0,
            (entry.ModifiedAt ?? DateTimeOffset.UnixEpoch).ToFileTime());
    }

    internal static List<GuestEntry> ProjectionList(Instance guest, string path, string relative, CancellationToken ct)
    {
        List<GuestEntry> result = [];
        string cursor = "";
        try
        {
            for (int page = 0; page < GuestWorkspaceClient.MaxListPages; ++page)
            {
                var (entries, next) = ListPage(guest, path, cursor, 128, ct);
                foreach (var entry in entries)
                {
                    string leaf = entry.Path[(entry.Path.LastIndexOf('/') + 1)..];
                    if (Project(entry, relative.Length == 0 ? leaf : relative + "/" + leaf) is { } item)
                        result.Add(item);
                }
                if (next == null) return result;
                cursor = next;
            }
            throw new IOException("Guest directory exceeds the projection page limit.");
        }
        catch (RpcFault ex) { throw new IOException(ex.Message, ex); }
    }

    internal static GuestEntry? ProjectionStat(Instance guest, string path, string relative, CancellationToken ct)
    {
        try { return Project(Stat(guest, path, ct), relative); }
        catch (RpcFault ex) when (ex.Code == Missing) { return null; }
        catch (RpcFault ex) { throw new IOException(ex.Message, ex); }
    }

    static ReadOnlySpan<byte> Field(byte[] output, ref int pos, byte separator)
    {
        var rest = output.AsSpan(pos);
        int end = rest.IndexOf(separator);
        if (end < 0) throw new RpcFault(Internal, "Truncated guest listing reply.");
        pos += end + 1;
        return rest[..end];
    }

    static string ListMarker(string cursor, byte[] scope)
    {
        if (cursor.Length == 0) return "";
        Span<byte> data = stackalloc byte[32 + MaxLeafBytes];
        if (!Convert.TryFromBase64String(cursor, data, out int size) || size <= scope.Length || !data[..scope.Length].SequenceEqual(scope))
            throw new RpcFault(Invalid, "Invalid directory cursor for this machine and path.");
        var leaf = data[scope.Length..size];
        if (leaf.IndexOf((byte)0) >= 0 || leaf.IndexOf((byte)'/') >= 0)
            throw new RpcFault(Invalid, "Invalid directory cursor.");
        var octal = new StringBuilder(leaf.Length * 5);
        foreach (byte b in leaf) octal.Append("\\0").Append((char)('0' + (b >> 6)))
            .Append((char)('0' + ((b >> 3) & 7))).Append((char)('0' + (b & 7)));
        return octal.ToString();
    }

    static byte[] Transfer(Instance guest, string op, string address, byte[] payload, CancellationToken ct)
    {
        var result = Broker(guest, new Operation(op, address, Convert.ToBase64String(payload), op == "file-abort" ? 2 : 30), ct);
        if (result.Exit != 0)
            throw result.Exit switch
            {
                2 or 20 when op is "file-read" or "file-write" => new RpcFault(Missing, "Guest file or its parent directory does not exist."),
                17 => new RpcFault(Conflict, "The guest destination already exists."),
                27 => new RpcFault(Unsupported, "Guest file transfers are limited to 1 GiB."),
                38 or 95 => new RpcFault(Unsupported, "The guest agent or filesystem does not support this transfer."),
                _ => new RpcFault(Conflict, $"Guest {op} refused or interrupted the transfer (errno/status {result.Exit}).")
            };
        return Convert.FromBase64String(result.Base64);
    }

    static (string Handle, long Size) OpenTransfer(Instance guest, string op, string path, byte[] data, CancellationToken ct)
    {
        var header = Transfer(guest, op, path, data, ct);
        if (header.Length != 24) throw new RpcFault(Internal, "Invalid guest transfer header.");
        return (Convert.ToHexStringLower(header.AsSpan(0, 16)), BinaryPrimitives.ReadInt64LittleEndian(header.AsSpan(16)));
    }

    static byte[] Offset(long value)
    {
        var data = new byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(data, value);
        return data;
    }

    static void Abort(Instance guest, string? handle)
    {
        if (handle is null) return;
        try { _ = Transfer(guest, "file-abort", handle, [], CancellationToken.None); }
        catch (Exception ex) when (ex is RpcFault or IOException or FormatException or OperationCanceledException) { }
    }

    static async Task<object> Read(Instance guest, string path, RpcCall call)
    {
        if (path == "/") throw new RpcFault(Conflict, "Cannot read a directory as a file.");
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(call.Cancellation);
        deadline.CancelAfter(TimeSpan.FromMinutes(5));
        var ct = deadline.Token;
        long offset = Count(call, "offsetBytes") ?? 0, length = Count(call, "lengthBytes") ?? long.MaxValue;
        var output = call.Stream("streamId");
        var (handle, size) = OpenTransfer(guest, "file-read", path, [], ct);
        bool sealedRead = false;
        try
        {
            if (size is < 0 or > MaxFile) throw new RpcFault(Internal, "Invalid guest file length.");
            long start = Math.Min(size, offset), end = start + Math.Min(size - start, length);
            long position = 0, sent = 0;
            // The deployed agent only accepts sequential file-data offsets. Discard prefix blocks,
            // slicing the first and last requested blocks, and do not hydrate data beyond the window.
            while (start < end && position < end)
            {
                var chunk = Transfer(guest, "file-data", handle, Offset(position), ct);
                if (chunk.Length != Math.Min(Block, size - position)) throw new RpcFault(Conflict, "Short guest file read.");
                long from = Math.Max(position, start), to = Math.Min(position + chunk.Length, end);
                if (from < to)
                {
                    await output.WriteAsync(chunk.AsMemory((int)(from - position), (int)(to - from)), ct).ConfigureAwait(false);
                    sent += to - from;
                }
                position += chunk.Length;
            }
            if (position == size)
            {
                _ = Transfer(guest, "file-seal", handle, [], ct); // Full traversal also checks the recorded size/ctime.
                sealedRead = true;
            }
            await output.FlushAsync(ct).ConfigureAwait(false);
            return new { bytesRead = sent };
        }
        finally { if (!sealedRead) Abort(guest, handle); }
    }

    // Both operands are leaves in the same directory (the argv runner chdirs there once) so
    // replacement stays a same-filesystem rename. -T prevents treating a directory as a target.
    const string ReplaceScript = """
        [ -f "$1" ] && [ ! -L "$1" ] || exit 45
        if [ -e "$2" ] && [ ! -f "$2" ] && [ ! -L "$2" ]; then exit 45; fi
        mv -fT -- "$1" "$2" 2>/dev/null || exit 45
        """;

    static async Task<object> Write(Instance guest, string path, RpcCall call)
    {
        if (path == "/") throw new RpcFault(Conflict, "Cannot write a directory as a file.");
        int slash = path.LastIndexOf('/');
        string parent = slash == 0 ? "/" : path[..slash], leaf = path[(slash + 1)..];
        var expected = Count(call, "expectedBytes");
        if (expected > MaxFile) throw new RpcFault(Unsupported, "Guest file transfers are limited to 1 GiB.");
        bool overwrite = call.Bool("overwrite");
        // Fail existing-path conflicts before spooling; file-seal independently enforces no-replace.
        Entry? before;
        try { before = Stat(guest, path, call.Cancellation); }
        catch (RpcFault ex) when (ex.Code == Missing) { before = null; }
        if (before is not null && (!overwrite || before.Kind is not ("file" or "symlink")))
            throw new RpcFault(Conflict, "The guest destination already exists or is not a replaceable file.");

        string? stage = overwrite ? ".chrix-fs-stage-" + Guid.NewGuid().ToString("N") : null;
        string target = stage is null ? path : path[..(slash + 1)] + stage;
        if (Utf8.GetByteCount(target) > MaxPathBytes) throw new RpcFault(Invalid, "Guest parent path is too long for staged replacement.");

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(call.Cancellation);
        deadline.CancelAfter(TimeSpan.FromMinutes(5));
        var ct = deadline.Token;
        var input = call.Stream("streamId");
        FileStream? spool = null;
        string? handle = null;
        bool haveSpoolSlot = false, removeStage = false;
        try
        {
            long size;
            if (expected.HasValue) size = expected.Value;
            else
            {
                // The guest file agent needs an exact size before accepting data. Only unknown-size
                // uploads are spooled, bounded by XFER_MAX, and the private host file is delete-on-close.
                await SpoolSlots.WaitAsync(ct).ConfigureAwait(false);
                haveSpoolSlot = true;
                string dir = Path.Combine(Workspace.Home, ".fs-spool");
                Directory.CreateDirectory(dir);
                if (File.GetAttributes(dir).HasFlag(FileAttributes.ReparsePoint))
                    throw new RpcFault(Conflict, "The service spool directory is not a plain directory.");
                spool = new FileStream(Path.Combine(dir, Guid.NewGuid().ToString("N")), FileMode.CreateNew, FileAccess.ReadWrite,
                    FileShare.None, Block, FileOptions.Asynchronous | FileOptions.SequentialScan | FileOptions.DeleteOnClose);
                size = await Spool(input, spool, ct).ConfigureAwait(false);
                spool.Position = 0;
                input = spool;
            }

            var opened = OpenTransfer(guest, "file-write", target, Offset(size), ct);
            handle = opened.Handle;
            if (opened.Size != size) throw new RpcFault(Internal, "The guest did not accept the promised file length.");
            for (long pos = 0; pos < size;)
            {
                int n = (int)Math.Min(Block, size - pos);
                var chunk = new byte[8 + n];
                BinaryPrimitives.WriteInt64LittleEndian(chunk, pos);
                if (await input.ReadAtLeastAsync(chunk.AsMemory(8), n, throwOnEndOfStream: false, ct).ConfigureAwait(false) != n)
                    throw new RpcFault(Conflict, "Upload ended before expectedBytes; destination not published.");
                _ = Transfer(guest, "file-data", handle, chunk, ct);
                pos += n;
            }
            if (await input.ReadAsync(new byte[1].AsMemory(), ct).ConfigureAwait(false) != 0)
                throw new RpcFault(Conflict, "Upload exceeds expectedBytes; destination not published.");

            // Host staging resources must close before the guest destination can change.
            spool?.Dispose();
            spool = null;
            ct.ThrowIfCancellationRequested();
            // Treat publication as a commit: never retry it, and don't cancel the broker reply
            // because the raw/control client disconnected after commit was admitted.
            _ = Transfer(guest, "file-seal", handle, [], CancellationToken.None);
            handle = null;
            if (stage is not null)
            {
                // Only remove a staging leaf whose creation was confirmed; a collision or lost
                // seal reply is not authority to remove whatever file happens to be there.
                removeStage = true;
                ct.ThrowIfCancellationRequested();
                _ = GuestRun(guest, ReplaceScript, parent, ["./" + stage, "./" + leaf], CancellationToken.None);
                removeStage = false;
            }
            return new { bytesWritten = size };
        }
        finally
        {
            try { spool?.Dispose(); }
            finally
            {
                if (haveSpoolSlot) SpoolSlots.Release();
                Abort(guest, handle);
                if (removeStage)
                    try { _ = GuestRun(guest, "rm -f -- \"$1\"", parent, ["./" + stage], CancellationToken.None, timeout: 2); }
                    catch (Exception ex) when (ex is RpcFault or IOException or FormatException or OperationCanceledException) { }
            }
        }
    }

    static async Task<long> Spool(Stream input, FileStream spool, CancellationToken ct)
    {
        var buffer = new byte[Block];
        long total = 0;
        for (int n; (n = await input.ReadAsync(buffer.AsMemory(), ct).ConfigureAwait(false)) > 0;)
        {
            total += n;
            if (total > MaxFile) throw new RpcFault(Unsupported, "Guest file transfers are limited to 1 GiB.");
            await spool.WriteAsync(buffer.AsMemory(0, n), ct).ConfigureAwait(false);
        }
        return total;
    }

    // Each projection is daemon-owned, bound to the verified instance ID, and independent of the
    // requesting connection. No legacy .mounts record, helper process, share grant or fork metadata.
    static readonly SemaphoreSlim ProjectionGate = new(1, 1);
    static readonly Dictionary<string, Projection> Projections = new(StringComparer.Ordinal);
    static readonly TimeSpan ProjectionDeadline = TimeSpan.FromSeconds(60);
    static bool projectionsClosing;

    sealed record Receipt(string Name, string InstanceId, string Path, string HostPath, string Backend, bool Mounted = true);
    sealed class Projection(Instance guest, string path, string? explicitRoot)
    {
        internal readonly Instance Guest = guest;
        internal readonly string Path = path;
        internal readonly string? ExplicitRoot = explicitRoot;
        internal readonly CancellationTokenSource Stop = new();
        internal readonly TaskCompletionSource<Receipt> Ready = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal Task Worker = Task.CompletedTask;
    }

    static string ServicePool => LocalDirectory(Path.Combine(Workspace.Home, ".projections"));

    static IEnumerable<string> ProjectionBackends(string requested)
    {
        if (!OperatingSystem.IsWindows()) yield break;
        var caps = HostCapabilities.Probe();
        if ((requested is "auto" or "projfs") && caps.IsProjFsRunning &&
            ExplorerMount.FindBridgeDll(ExplorerMount.ProjDll, "CHRIX_PROJFS_BRIDGE") is not null) yield return "projfs";
        if ((requested is "auto" or "cloudfiles") && caps.IsCloudFilesAvailable &&
            ExplorerMount.FindBridgeDll(ExplorerMount.CfDll, "CHRIX_CLOUDFILES_BRIDGE") is not null) yield return "cloudfiles";
    }

    internal static bool ProjectionAvailable() => ProjectionBackends("auto").Any();

    static string LocalDirectory(string path)
    {
        path = path.Replace('/', '\\');
        if (path.Length < 4 || !char.IsAsciiLetter(path[0]) || path[1] != ':' || path[2] != '\\')
            throw new RpcFault(Invalid, "Projection hostPath must be an absolute local drive path.");
        foreach (var part in Path.TrimEndingDirectorySeparator(path)[3..].Split('\\'))
            if (part.Length == 0 || part.EndsWith('.') || part.EndsWith(' ') || part.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
                throw new RpcFault(Invalid, "Projection hostPath must use plain canonical directory components.");
        var full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        return char.ToUpperInvariant(full[0]) + full[1..];
    }

    static bool Below(string root, string path, StringComparison comparison) =>
        path.StartsWith(root + Path.DirectorySeparatorChar, comparison);

    static string AuthorizedRoot(string requested)
    {
        string path = LocalDirectory(requested);
        string? external = Environment.GetEnvironmentVariable("CHRIX_PROJECTION_POOL");
        // Outside the daemon tree, only an operator-configured managed pool can authorize an
        // explicit workspace reservation. The API caller never supplies/changes that pool.
        if (path.Length > 200) throw new RpcFault(Invalid, "Projection hostPath exceeds the Explorer path limit.");
        if (!Below(ServicePool, path, StringComparison.Ordinal) &&
            (string.IsNullOrWhiteSpace(external) || !Below(LocalDirectory(external), path, StringComparison.Ordinal)))
            throw new RpcFault(Conflict, "hostPath is outside the service-owned or configured workspace projection pool.");
        return path;
    }

    static async Task<object> Mount(Instance guest, string path, RpcCall call)
    {
        var ct = call.Cancellation;
        if (!OperatingSystem.IsWindows()) throw new RpcFault(Unsupported, "Workspace projection requires Windows.");
        if (guest.Network || guest.Share != null || guest.Forwards.Length != 0 || guest.EgressPolicy != null)
            throw new RpcFault(Conflict, "A projected workspace must be offline and unbound.");
        var grants = LiveGrants.OpenForLaunch(guest);
        if (grants.Shares.Length != 0 || grants.Permissions.Length != 0)
            throw new RpcFault(Conflict, "Workspace projection cannot inherit host grants.");
        string? requestedRoot = call.Has("hostPath") ? AuthorizedRoot(call.Str("hostPath")) : null;
        string backend = call.Str("backend", "auto");
        await ProjectionGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (projectionsClosing || !Catalog.Running(guest)) throw new RpcFault(Conflict, "The guest is not available for projection.");
            SweepProjections();
            if (Projections.TryGetValue(guest.Id, out var active))
            {
                if (!active.Stop.IsCancellationRequested && !active.Worker.IsCompleted && active.Ready.Task.IsCompletedSuccessfully)
                {
                    var receipt = active.Ready.Task.Result;
                    bool sameRoot = requestedRoot is null ? active.ExplicitRoot is null :
                        StringComparer.Ordinal.Equals(requestedRoot, receipt.HostPath);
                    if (sameRoot && path == receipt.Path && (backend == "auto" || backend == receipt.Backend)) return receipt;
                }
                throw new RpcFault(Conflict, "A different projection is mounted or the prior projection has not detached.");
            }
            if (requestedRoot is not null && Projections.Values.Any(p => p.Ready.Task.IsCompletedSuccessfully &&
                (StringComparer.OrdinalIgnoreCase.Equals(p.Ready.Task.Result.HostPath, requestedRoot) ||
                 Below(p.Ready.Task.Result.HostPath, requestedRoot, StringComparison.OrdinalIgnoreCase) ||
                 Below(requestedRoot, p.Ready.Task.Result.HostPath, StringComparison.OrdinalIgnoreCase))))
                throw new RpcFault(Conflict, "hostPath overlaps a different mounted projection.");
            var backends = ProjectionBackends(backend).ToArray();
            if (backends.Length == 0) throw new RpcFault(Unsupported, "The requested Explorer projection backend is unavailable.");
            if (CloudFiles.CurrentMount(guest.Name) is not null)
                throw new RpcFault(Conflict, "An existing CLI mount must be unmounted before projecting this machine.");

            // The canonical empty workspace is provisioned in the guest overlay,
            // never on the host or by following a guest link. Arbitrary paths
            // still have to exist and pass the canonical directory check below.
            var root = GuestRun(guest, """
                [ ! -L "$1" ] || exit 45
                if [ "$1" = /workspace ] && [ ! -e "$1" ]; then
                    mkdir -m 0700 /workspace || exit 45
                fi
                [ -e "$1" ] || exit 44
                cd -P -- "$1" 2>/dev/null || exit 45
                pwd -P
                """, "/", [path], ct);
            if (!root.AsSpan().SequenceEqual(Utf8.GetBytes(path + "\n")))
                throw new RpcFault(Conflict, "Projection requires a real guest directory, without symlink path components.");

            var projection = new Projection(guest, path, requestedRoot);
            Projections.Add(guest.Id, projection);
            projection.Worker = Task.Factory.StartNew(() => ServeProjection(projection, backends),
                CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
            try
            {
                var receipt = await projection.Ready.Task.WaitAsync(ProjectionDeadline, ct).ConfigureAwait(false);
                if (projection.Worker.IsCompleted) throw new RpcFault(Conflict, "The Explorer backend did not remain active.");
                return receipt;
            }
            catch (TimeoutException)
            {
                projection.Stop.Cancel();
                throw new RpcFault(Conflict, "The Explorer backend did not confirm readiness before the deadline.");
            }
            catch
            {
                projection.Stop.Cancel();
                throw;
            }
        }
        finally { ProjectionGate.Release(); }
    }

    static void ServeProjection(Projection projection, string[] backends)
    {
        var ct = projection.Stop.Token;
        try
        {
            using var guest = new GuestWorkspaceClient(projection.Guest, projection.Path, stop: ct);
            guest.EnsureHelpers();
            _ = guest.List("");
            foreach (string backend in backends)
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    // A fresh service-owned root for each auto attempt; an explicit root never moves.
                    string pool = ServicePool;
                    string root = projection.ExplicitRoot ?? Path.Combine(pool, projection.Guest.Id + "-" + Guid.NewGuid().ToString("N")[..8]);
                    if (root.Length > 200) throw new RpcFault(Conflict, "The service projection root exceeds the Explorer path limit.");
                    using var pins = DirectoryPins.Open(root, projection.ExplicitRoot is null ? pool : null);
                    var plan = ExplorerMount.ResolveMountPlan(projection.Guest.Name, backend, root);
                    void Ready(string actual)
                    {
                        if (!StringComparer.OrdinalIgnoreCase.Equals(root, actual))
                            throw new RpcFault(Conflict, "Explorer selected an unauthorized projection path.");
                        ct.ThrowIfCancellationRequested();
                        projection.Ready.TrySetResult(new(projection.Guest.Name, projection.Guest.Id, projection.Path, actual, plan.Backend));
                    }
                    int result = plan.Backend == "projfs"
                        ? ExplorerMount.RunProjFs(guest, projection.Guest.Name, projection.Path, plan, false, ct, Ready)
                        : ExplorerMount.RunCloudFiles(guest, projection.Guest.Name, projection.Path, plan, false, ct, Ready);
                    if (result != 0 || !projection.Ready.Task.IsCompletedSuccessfully)
                        throw new IOException("The Explorer projection backend stopped without confirming readiness.");
                    return;
                }
                catch (Exception ex) when (!projection.Ready.Task.IsCompletedSuccessfully && !ct.IsCancellationRequested &&
                    ex is IOException or InvalidOperationException or PlatformNotSupportedException or DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
                {
                    // If a failed backend changed the explicit root, the next attempt's checks
                    // reject it. Never unregister or remove someone else's host directory to retry.
                }
            }
            throw new RpcFault(Unsupported, "No available Explorer backend could start a projection at the authorized host path.");
        }
        catch (Exception ex)
        {
            if (!projection.Ready.TrySetException(ex)) throw;
        }
    }

    static void SweepProjections()
    {
        foreach (var item in Projections.Where(x => x.Value.Worker.IsCompletedSuccessfully).ToArray())
        {
            Projections.Remove(item.Key);
            item.Value.Stop.Dispose();
        }
    }

    static async Task AwaitDetach(Task worker, CancellationToken ct)
    {
        try { await worker.WaitAsync(ProjectionDeadline, ct).ConfigureAwait(false); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception) { throw new RpcFault(Conflict, "Projection detachment could not be confirmed."); }
    }

    // Router/daemon lifecycle uses these hooks before retiring a machine or shutting down.
    internal static async Task DetachProjection(Instance guest, CancellationToken ct)
    {
        await ProjectionGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            SweepProjections();
            if (!Projections.TryGetValue(guest.Id, out var projection)) return;
            projection.Stop.Cancel();
            await AwaitDetach(projection.Worker, ct).ConfigureAwait(false);
            SweepProjections();
        }
        finally { ProjectionGate.Release(); }
    }

    internal static async Task StopProjections()
    {
        await ProjectionGate.WaitAsync().ConfigureAwait(false);
        try
        {
            projectionsClosing = true;
            foreach (var p in Projections.Values) p.Stop.Cancel();
            await AwaitDetach(Task.WhenAll(Projections.Values.Select(p => p.Worker)), CancellationToken.None).ConfigureAwait(false);
            SweepProjections();
        }
        finally { ProjectionGate.Release(); }
    }

    // Pin every host directory component without sharing DELETE and refuse reparse points before
    // the Explorer backend adds its own tag. Projections do not authorize any other host path.
    sealed class DirectoryPins : IDisposable
    {
        readonly List<SafeFileHandle> handles = [];

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        static extern SafeFileHandle CreateFileW(string path, uint access, FileShare share, nint security,
            uint disposition, uint flags, nint template);

        internal static DirectoryPins Open(string root, string? createIn)
        {
            const uint listDirectoryAndReadAttributes = 0x81, openExisting = 3, backupAndNoFollow = 0x02200000;
            var result = new DirectoryPins();
            try
            {
                string current = Path.GetPathRoot(root)!;
                if (new DriveInfo(current).DriveType != DriveType.Fixed)
                    throw new RpcFault(Conflict, "Projections require a fixed local drive.");
                foreach (string part in root[current.Length..].Split('\\'))
                {
                    current = Path.Combine(current, part);
                    if (createIn is not null && (current == createIn || current == root)) Directory.CreateDirectory(current);
                    var handle = CreateFileW(current, listDirectoryAndReadAttributes, FileShare.ReadWrite, 0, openExisting, backupAndNoFollow, 0);
                    if (handle.IsInvalid)
                    {
                        handle.Dispose();
                        throw new RpcFault(Conflict, "Cannot pin the dedicated host projection directory.");
                    }
                    result.handles.Add(handle);
                    if ((File.GetAttributes(current) & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != FileAttributes.Directory)
                        throw new RpcFault(Conflict, "The projection path contains a link or non-directory component.");
                }
                if (Directory.EnumerateFileSystemEntries(root).Any())
                    throw new RpcFault(Conflict, "An explicit projection directory must already exist and be empty.");
                return result;
            }
            catch { result.Dispose(); throw; }
        }

        public void Dispose()
        {
            for (int i = handles.Count - 1; i >= 0; --i) handles[i].Dispose();
        }
    }
}
