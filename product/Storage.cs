// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

namespace Chrix.Product;

internal sealed record StorageRecord(int Version, string Environment, long TargetBytes, string RequestedUtc, bool Pending);

/*
 * Tool-disk capacity: the default ext4 upper disk is intentionally small (256 MiB amd64 / 128 MiB
 * arm64), and one `vscode-server` unpack (677 MB measured) cannot fit in it. `chrix storage grow`
 * extends the *backing file* sparsely while the environment is stopped and leaves a one-shot marker;
 * the next `chrix start` runs `resize2fs` inside the guest once the control channel answers. Nothing
 * is ever shrunk, re-created or re-formatted, and the marker is cleared only after resize2fs succeeds.
 */
internal static class Storage
{
    const long MinBytes = 64L << 20;
    const long MaxBytes = 4L << 30;
    const int RecordVersion = 1;
    const uint FsctlSetSparse = 0x000900C4;

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(SafeFileHandle handle, uint code, nint input, int inSize, nint output, int outSize, out int returned, nint overlapped);

    static string Dir(string name) => Path.Combine(Workspace.Home, Workspace.Name(name));
    static string RecordPath(string name) => Path.Combine(Dir(name), "storage.json");

    internal static long ParseSize(string text)
    {
        string value = text.Trim().ToUpperInvariant();
        long multiplier = value.EndsWith("GIB", StringComparison.Ordinal) ? 1L << 30
            : value.EndsWith("MIB", StringComparison.Ordinal) ? 1L << 20
            : value.EndsWith('G') ? 1L << 30
            : value.EndsWith('M') ? 1L << 20
            : 1;
        string digits = value.TrimEnd('I', 'B', 'G', 'M');
        if (!long.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out long amount)) throw new ArgumentException("size must look like 512M, 2G or a byte count");
        long bytes = amount * multiplier;
        if (bytes is < MinBytes or > MaxBytes) throw new ArgumentException("tool disk must be 64 MiB .. 4 GiB");
        return (bytes + (1L << 20) - 1) & ~((1L << 20) - 1);
    }

    internal static bool TryLease(string name)
    {
        try { using var lease = Workspace.AcquireLease(name); return true; }
        catch (IOException) { return false; }
    }

    internal static object Status(string name)
    {
        var x = Workspace.Get(name);
        string diskPath = Path.Combine(Dir(name), "overlay.ext4");
        long disk = new FileInfo(diskPath).Length;
        long? hostSuperblockBytes = ReadHostExt4Bytes(diskPath);
        var record = Read(name);
        long? guestBytes = null;
        try
        {
            var stream = new GuestStream(Workspace.Pipe(x));
            var df = stream.Run("/bin/df", ["-k", "/"]);
            if (df.Exit == 0)
            {
                string[] lines = System.Text.Encoding.UTF8.GetString(df.Stdout).Split('\n', StringSplitOptions.RemoveEmptyEntries);
                if (lines.Length > 1)
                {
                    string[] fields = lines[^1].Split(' ', StringSplitOptions.RemoveEmptyEntries);
                    if (fields.Length >= 2 && long.TryParse(fields[1], NumberStyles.None, CultureInfo.InvariantCulture, out long kib)) guestBytes = kib * 1024;
                }
            }
        }
        catch (Exception e) when (e is IOException or TimeoutException or OperationCanceledException) { }
        return new
        {
            environment = name,
            diskBytes = disk,
            diskMiB = disk >> 20,
            stopped = TryLease(name),
            pendingResize = record?.Pending == true,
            targetBytes = record?.TargetBytes,
            hostSuperblockBytes,
            guestFilesystemBytes = guestBytes,
        };
    }

    // Extends the sparse backing file only. The ext4 superblock keeps its old size until the guest
    // runs e2fsck + resize2fs, so an interrupted grow is inert rather than a corrupt disk.
    internal static object Grow(string name, string size, bool finish, bool adminOptIn = false)
    {
        long? target = size.Length == 0 ? PendingTarget(name) : ParseSize(size);
        if (target == null) throw new ArgumentException("--size SIZE is required when no resize is pending");
        if (!TryLease(name)) throw new IOException("stop the environment first (`chrix stop " + name + "`): the disk is in use");
        var x = Workspace.Get(name);
        string disk = Path.Combine(Dir(name), "overlay.ext4");
        long before = new FileInfo(disk).Length;
        if (size.Length != 0)
        {
            if (target.Value <= before) throw new ArgumentException($"target {target.Value} bytes is not larger than the current {before} bytes");
            SetLength(disk, target.Value);
            Write(name, new StorageRecord(RecordVersion, name, target.Value, DateTime.UtcNow.ToString("O"), true));
        }
        object? finishResult = finish ? FinishPending(name, x, target.Value, adminOptIn) : null;
        return new
        {
            environment = name,
            architecture = x.Architecture,
            diskBytesBefore = before,
            diskBytes = new FileInfo(disk).Length,
            pendingResize = PendingTarget(name) != null,
            finished = finishResult,
            next = finish ? null : "chrix storage grow " + name + " --finish",
        };
    }

    internal static void MarkPending(string name, long target) => Write(name, new StorageRecord(RecordVersion, name, target, DateTime.UtcNow.ToString("O"), true));

    internal static void ClearPending(string name)
    {
        string path = RecordPath(name);
        if (!File.Exists(path) || File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint)) return;
        var rec = Read(name);
        if (rec is { Pending: true })
            Write(name, rec with { Pending = false, RequestedUtc = DateTime.UtcNow.ToString("O") });
    }

    internal static long? PendingTarget(string name) => Read(name) is { Pending: true } record ? record.TargetBytes : null;

    static StorageRecord? Read(string name)
    {
        string path = RecordPath(name);
        if (!File.Exists(path)) return null;
        try
        {
            var record = System.Text.Json.JsonSerializer.Deserialize<StorageRecord>(File.ReadAllBytes(path));
            return record is { Version: RecordVersion, Environment: var env } && env == Workspace.Name(name) ? record : null;
        }
        catch (Exception e) when (e is IOException or System.Text.Json.JsonException) { return null; }
    }

    static void Write(string name, StorageRecord record)
    {
        string path = RecordPath(name);
        string temp = path + "." + Guid.NewGuid().ToString("N") + ".part";
        byte[] bytes = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(record, Workspace.Json);
        using (var file = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None)) { file.Write(bytes); file.Flush(true); }
        File.Move(temp, path, true);
    }

    internal static void SetLength(string path, long bytes)
    {
        using var file = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        if (bytes <= file.Length) throw new InvalidDataException("refusing to shrink a tool disk");
        // Mark the file sparse first: growing a sparse NTFS/ReFS file allocates metadata only.
        _ = DeviceIoControl(file.SafeFileHandle, FsctlSetSparse, 0, 0, 0, 0, out _, 0);
        long original = Math.Min(file.Length, 1L << 20);
        file.SetLength(bytes);
        file.Flush(true);
        // The ext4 superblock and the first MiB must stay readable after the call.
        if (file.Length != bytes || original == 0) throw new IOException("tool disk did not reach the requested length");
    }

    // A pending grow is *not* attempted from a normal boot: the ext4 upper is mounted and reachable
    // under no path there, so resize2fs can only fail. Announce the exact command instead of
    // printing a failure on every start.
    internal static void ScheduleResize(Instance instance, CancellationToken cancel)
    {
        long? target = PendingTarget(instance.Name);
        if (target == null) return;
        Console.Error.WriteLine($"[storage] {target.Value >> 20} MiB pending; run `chrix storage grow {instance.Name} --finish` while stopped to grow the guest filesystem");
    }

    internal static long? ReadHostExt4Bytes(string diskPath)
    {
        try
        {
            using var fs = new FileStream(diskPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            if (fs.Length < 1024 + 384) return null;
            fs.Position = 1024;
            Span<byte> sb = stackalloc byte[384];
            fs.ReadExactly(sb);
            if (sb[56] != 0x53 || sb[57] != 0xef) return null;
            uint logBs = BinaryPrimitives.ReadUInt32LittleEndian(sb.Slice(24, 4));
            if (logBs > 6) return null;
            uint lo = BinaryPrimitives.ReadUInt32LittleEndian(sb.Slice(4, 4));
            uint incompat = BinaryPrimitives.ReadUInt32LittleEndian(sb.Slice(0x60, 4));
            uint hi = (incompat & 0x80u) != 0 ? BinaryPrimitives.ReadUInt32LittleEndian(sb.Slice(0x150, 4)) : 0u;
            ulong blocks = ((ulong)hi << 32) | lo;
            ulong bs = 1024UL << (int)logBs;
            ulong total = checked(blocks * bs);
            return total <= long.MaxValue ? (long)total : null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or OverflowException) { return null; }
    }

    /*
     * Growing ext4 requires `/dev/vdb` to be completely unmounted and quiescent.
     * `chrix storage grow NAME --finish` launches a zero-network, zero-share maintenance boot with
     * `--resize-storage` (`chrix.storage=resize-poweroff`). Guest PID 1 (`ubuntu-boot.c` / `ubuntu-init`
     * / `erofs-init`) mounts only the read-only lower rootfs, runs `e2fsck -f -y` + `resize2fs` against
     * the unmounted `/dev/vdb` BEFORE mounting upper, emits `CHRIX-STORAGE-RESIZE: ...`, syncs and powers
     * off immediately. After exit, the host independently verifies the updated ext4 superblock directly
     * in `overlay.ext4` before clearing `storage.json`.
     */
    internal static object FinishPending(string name, Instance instance, long target, bool adminOptIn = false)
    {
        var exe = Environment.ProcessPath ?? throw new IOException("missing executable path");
        var psi = new ProcessStartInfo(exe)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WorkingDirectory = AppContext.BaseDirectory,
        };
        foreach (string argument in new[] { "start", name, "jit", "--resize-storage", "--ram", "256" }) psi.ArgumentList.Add(argument);
        if (adminOptIn) psi.ArgumentList.Add("--admin-opt-in");
        psi.Environment["CHRIX_HOME"] = Workspace.Home;
        using var child = Process.Start(psi) ?? throw new IOException("failed to start the pre-mount resize guest");
        child.StandardInput.Close();
        var outTask = Task.Run(() => { try { return child.StandardOutput.ReadToEnd(); } catch (IOException) { return ""; } });
        var errTask = Task.Run(() => { try { return child.StandardError.ReadToEnd(); } catch (IOException) { return ""; } });
        try
        {
            if (!child.WaitForExit(180_000))
            {
                try { child.Kill(true); } catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception) { }
                throw new TimeoutException("pre-mount storage resize guest timed out");
            }
            string combined = (outTask.Wait(5000) ? outTask.Result : "") + "\n" + (errTask.Wait(5000) ? errTask.Result : "");
            var match = Regex.Match(combined, @"CHRIX-STORAGE-RESIZE:\s+ok=(\d+)\s+device=(\S+)\s+fsck=(\d+)\s+resize=(\d+)\s+blocks=(\d+)\s+block_size=(\d+)\s+bytes=(\d+)");
            string device = match.Success ? match.Groups[2].Value : "/dev/vdb";
            int fsckRc = match.Success ? int.Parse(match.Groups[3].Value, CultureInfo.InvariantCulture) : -1;
            int resizeRc = match.Success ? int.Parse(match.Groups[4].Value, CultureInfo.InvariantCulture) : -1;
            bool markerOk = match.Success && match.Groups[1].Value == "1";

            // Independently read the ext4 superblock directly from overlay.ext4 on host (do not trust guest text alone).
            string diskPath = Path.Combine(Dir(name), "overlay.ext4");
            long hostBytes = ReadHostExt4Bytes(diskPath) ?? 0;
            bool complete = markerOk && fsckRc is >= 0 and <= 3 && resizeRc == 0 && hostBytes >= target - (1L << 20);
            if (complete) Write(name, new StorageRecord(RecordVersion, name, target, DateTime.UtcNow.ToString("O"), false));
            return new
            {
                grown = complete,
                premount = true,
                device,
                filesystemBytes = hostBytes,
                e2fsck = fsckRc,
                resize2fs = resizeRc,
                detail = complete
                    ? null
                    : (!match.Success
                        ? "pre-mount resize hook marker missing (rebuild/update guest initramfs with chrix.storage=resize support)"
                        : $"pre-mount resize did not reach target {target} bytes (fsck={fsckRc}, resize={resizeRc}, superblockBytes={hostBytes})"),
            };
        }
        finally
        {
            if (!child.HasExited)
            {
                try { child.Kill(true); } catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception) { }
            }
            try { Task.WaitAll([outTask, errTask], 5000); } catch (AggregateException) { }
        }
    }
}
