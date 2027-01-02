// SPDX-License-Identifier: GPL-2.0-or-later
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Win32.SafeHandles;

namespace Chrix.Product;

// All request data is guest-only. The executable, kernel and launch policy belong to the host.
internal static class TaskGuest
{
    static readonly SemaphoreSlim Capacity = new(4);
    static string Assets => Path.GetFullPath(Environment.GetEnvironmentVariable("CHRIX_TASK_ASSETS") ??
        Path.Combine(AppContext.BaseDirectory, "linux"));
    static string[] Paths(bool command) => new[] { "chrix-whp.exe", "bzImage", command ? "exec.cpio" : "orders.cpio" }
        .Select(name => Path.Combine(Assets, name)).ToArray();

    [DllImport("WinHvPlatform.dll", ExactSpelling = true)]
    static extern int WHvGetCapability(uint capability, out int value, uint size, out uint written);

    internal static void RecoverScratch()
    {
        // Called only by the sole pipe owner after a daemon restart. A crashed worker may have
        // held the image open briefly. Never follow links or recursively delete unrelated files.
        var root = new DirectoryInfo(Path.Combine(TaskEndpoint.Home, "task-scratch"));
        if (!root.Exists || root.Attributes.HasFlag(FileAttributes.ReparsePoint)) return;
        foreach (var directory in root.EnumerateDirectories())
        {
            if (!Guid.TryParseExact(directory.Name, "N", out _) || directory.Attributes.HasFlag(FileAttributes.ReparsePoint)) continue;
            try
            {
                File.Delete(Path.Combine(directory.FullName, "run.cpio"));
                directory.Delete();
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        }
    }

    internal static string Identity(bool command = false)
    {
        var paths = Paths(command);
        if (paths.Any(path => !File.Exists(path))) throw new TaskFault("guestUnavailable");
        try
        {
            // WHvCapabilityCodeHypervisorPresent. A missing WHP feature is an admission failure.
            if (WHvGetCapability(0, out int present, sizeof(int), out uint bytes) < 0 || bytes != sizeof(int) || present == 0)
                throw new TaskFault("whpUnavailable");
        }
        catch (Exception e) when (e is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        { throw new TaskFault("whpUnavailable"); }
        return string.Join('-', paths.Select(path =>
        {
            using var stream = File.OpenRead(path);
            return Convert.ToHexStringLower(SHA256.HashData(stream));
        }));
    }

    internal sealed record Entry(string Path, byte[] Content, bool Directory = false, bool Workspace = false);

    static void AppendFile(Stream output, Entry entry, int ino)
    {
        byte[] name = Encoding.UTF8.GetBytes(entry.Path + "\0");
        int owner = entry.Workspace ? 65534 : 0;
        int[] values = [ino, ino == 0 ? 0 : entry.Directory ? 0x41ed : 0x81a4, owner, owner, 1, 0, entry.Content.Length, 0, 0, 0, 0, name.Length, 0];
        output.Write(Encoding.ASCII.GetBytes("070701" + string.Concat(values.Select(v => v.ToString("x8")))));
        output.Write(name);
        output.Write(new byte[(-output.Position) & 3]);
        output.Write(entry.Content);
        output.Write(new byte[(-output.Position) & 3]);
    }

    internal static Task<JsonObject> Orders(string source, string data, string environment, CancellationToken ct) =>
        Run(false, [new("task/pricing.sql", Encoding.UTF8.GetBytes(source)), new("task/data", Encoding.ASCII.GetBytes(data))], environment, 45, ct);

    internal static async Task<JsonObject> Run(bool command, IReadOnlyList<Entry> entries, string environment, int seconds, CancellationToken ct, Action<string>? onFrame = null)
    {
        await Capacity.WaitAsync(ct);
        try
        {
            string[] paths = Paths(command);
            using var binary = File.OpenRead(paths[0]);
            using var kernel = File.OpenRead(paths[1]);
            using var template = File.OpenRead(paths[2]);
            if (environment != Identity(command)) throw new TaskFault("environmentChanged");
            var temp = Directory.CreateDirectory(Path.Combine(TaskEndpoint.Home, "task-scratch", Guid.NewGuid().ToString("N")));
            try
            {
                string initrd = Path.Combine(temp.FullName, "run.cpio");
                await using (var output = new FileStream(initrd, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    await template.CopyToAsync(output, ct);
                    output.Write(new byte[(-output.Position) & 3]);
                    int ino = 0;
                    foreach (var entry in entries) AppendFile(output, entry, ++ino);
                    AppendFile(output, new("TRAILER!!!", []), 0);
                    output.Write(new byte[(-output.Position) & 511]);
                }
                var start = new ProcessStartInfo(binary.Name)
                {
                    UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = temp.FullName,
                    RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true
                };
                start.Environment.Clear();
                start.Environment["SystemRoot"] = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                string cmdline = "console=ttyS0 quiet nokaslr panic=1 rdinit=/init chrix.timeout=" + seconds.ToString(CultureInfo.InvariantCulture);
                foreach (string a in new[] { "--kernel", kernel.Name, "--initrd", initrd, "--memory-mib", command ? "1280" : "768", "--cpus", "2", "--no-stdin",
                    "--timeout-ms", ((seconds + 15) * 1000).ToString(CultureInfo.InvariantCulture), "--cmdline", cmdline }) start.ArgumentList.Add(a);
                start.ArgumentList.Add("--task-vsock");
                using var job = CreateWorkerJob();
                ct.ThrowIfCancellationRequested();
                using var child = Process.Start(start) ?? throw new TaskFault("guestUnavailable");
                try
                {
                    if (!AssignProcessToJobObject(job, child.SafeHandle)) throw new Win32Exception(Marshal.GetLastWin32Error());
                    using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    timeout.CancelAfter(TimeSpan.FromSeconds(seconds + 20));
                    child.StandardInput.Close();
                    Task discard = child.StandardError.BaseStream.CopyToAsync(Stream.Null, timeout.Token);
                    var serial = new byte[2 * 1024 * 1024];
                    int n = 0, startLine = 0;
                    while (n < serial.Length)
                    {
                        int count = await child.StandardOutput.BaseStream.ReadAsync(serial.AsMemory(n), timeout.Token);
                        if (count == 0) break;
                        int end = n + count;
                        for (int at = n; at < end; at++)
                        {
                            if (serial[at] != '\n') continue;
                            onFrame?.Invoke(Encoding.UTF8.GetString(serial, startLine, at - startLine).TrimEnd('\r'));
                            startLine = at + 1;
                        }
                        n = end;
                    }
                    if (n == serial.Length) throw new TaskFault("outputLimit");
                    await child.WaitForExitAsync(timeout.Token);
                    await discard;
                    if (child.ExitCode != 0) throw new TaskFault("guestFailure");
                    return Verify(Encoding.UTF8.GetString(serial, 0, n), child.Id, command);
                }
                finally { if (!child.HasExited) { child.Kill(true); child.WaitForExit(3000); } }
            }
            finally { temp.Delete(recursive: true); }
        }
        finally { Capacity.Release(); }
    }

    static JsonObject Verify(string serial, int pid, bool command)
    {
        string marker = command ? "CHRIX_EXEC=" : "CHRIX_ORDER=";
        string[] lines = serial.Replace("\r", "").Split('\n');
        int ready = Array.IndexOf(lines, "CHRIX_READY");
        int first = Array.FindIndex(lines, l => l.StartsWith(marker, StringComparison.Ordinal));
        int exit = Array.FindIndex(lines, l => l.StartsWith("CHRIX_EXIT=", StringComparison.Ordinal));
        if (lines.Contains("CHRIX_EXIT=124") && lines.Any(l => l.StartsWith("CHRIX_TIMEOUT=", StringComparison.Ordinal)))
            throw new TaskFault("timeout");
        if (serial.Contains("Initramfs unpacking failed", StringComparison.Ordinal)) throw new TaskFault("imageUnpackFailed");
        if (ready < 0 || first <= ready || exit <= first || lines[exit] != "CHRIX_EXIT=0" ||
            lines.Count(l => l == "CHRIX_READY") != 1 || lines.Count(l => l.StartsWith(marker, StringComparison.Ordinal)) != 1 ||
            lines.Count(l => l.StartsWith("CHRIX_EXIT=", StringComparison.Ordinal)) != 1)
            throw new TaskFault("unverifiedInput");
        var result = JsonNode.Parse(lines[first][marker.Length..])?.AsObject() ?? throw new TaskFault("unverifiedGuest");
        if ((!command && result["ok"]?.GetValue<bool>() != true) || result["cpus"]?.GetValue<int>() != 2)
            throw new TaskFault("unverifiedGuest");
        result["processId"] = pid;
        return result;
    }

    // Bound a worker's lifetime to its daemon even if the daemon exits without running finally blocks.
    [StructLayout(LayoutKind.Sequential)]
    struct JobLimits
    {
        public long ProcessTime, JobTime;
        public uint Flags;
        public nuint MinWorkingSet, MaxWorkingSet;
        public uint ActiveProcesses;
        public nuint Affinity;
        public uint PriorityClass, SchedulingClass;
        public ulong ReadOps, WriteOps, OtherOps, ReadBytes, WriteBytes, OtherBytes;
        public nuint ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory;
    }
    [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
    static extern SafeFileHandle CreateJobObjectW(nint attributes, nint name);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool SetInformationJobObject(SafeFileHandle job, int type, in JobLimits limits, uint size);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool AssignProcessToJobObject(SafeFileHandle job, SafeProcessHandle process);
    static SafeFileHandle CreateWorkerJob()
    {
        var job = CreateJobObjectW(0, 0);
        // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        var limits = new JobLimits { Flags = 0x2008, ActiveProcesses = 1 };
        if (!job.IsInvalid && SetInformationJobObject(job, 9, in limits, (uint)Marshal.SizeOf<JobLimits>())) return job;
        int code = Marshal.GetLastWin32Error();
        job.Dispose();
        throw new Win32Exception(code);
    }
}
