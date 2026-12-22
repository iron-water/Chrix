// SPDX-License-Identifier: GPL-2.0-or-later
using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;

namespace Chrix.Product;

/*
 * `chrix mount` — resident Windows Explorer / local VS Code workspace mount for a running guest.
 *
 * Delegates backend selection (`Dev Drive + ProjFS -> NTFS + ProjFS -> NTFS + Cloud Files fallback`)
 * and guest communication (`GuestWorkspaceClient`) to `ExplorerMount`, while owning background
 * daemonization, state persistence (`.mounts/<env>.json`), `chrix unmount`, and `.code-workspace`.
 */
internal sealed record MountState(int Version, string Environment, string InstanceId, string SyncRoot, string GuestRoot,
    int Pid, string StartedUtc, string Bridge, string Backend = "cloudfiles");

internal sealed record MountInfo(string Environment, bool Mounted, string SyncRoot, string? GuestRoot, int Pid, string? Workspace, string? Backend = null);

internal sealed record LocalWorkspace(string Environment, string Path, string Folder, bool Mounted);

internal static class CloudFiles
{
    const int SchemaVersion = 1;

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    static extern nint GetStdHandle(int nStdHandle);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    static extern bool SetHandleInformation(nint hObject, uint dwMask, uint dwFlags);

    // Ensure background daemons (`mount serve` / `start`) spawned via Process.Start do not inherit
    // the parent CLI's own redirected stdout/stderr/stdin pipe handles, which would block callers
    // like Python `subprocess.run(..., capture_output=True)` after this CLI exits.
    static void ClearStdHandleInheritance()
    {
        if (!OperatingSystem.IsWindows()) return;
        const uint handleFlagInherit = 1;
        foreach (int stdId in new[] { -10, -11, -12 })
        {
            nint h = GetStdHandle(stdId);
            if (h != 0 && h != -1) _ = SetHandleInformation(h, handleFlagInherit, 0);
        }
    }

    static string MountsHome => Path.Combine(Workspace.Home, ".mounts");
    static string WorkspacesHome => Path.Combine(Workspace.Home, ".workspaces");

    internal static string SyncRootFor(string name, string backend = "projfs")
        => HostCapabilities.ResolveDefaultMountRoot(Workspace.Name(name), backend).MountPath;

    internal static string WorkspaceFileFor(string name) => Path.Combine(WorkspacesHome, "chrix-" + Workspace.Name(name) + ".code-workspace");

    static string RecordPath(string name) => Path.Combine(MountsHome, Workspace.Name(name) + ".json");

    static string Pipe(string instanceId) => "chrix-mount-" + instanceId;

    internal static MountState? CurrentMount(string name)
    {
        string path = RecordPath(name);
        if (!File.Exists(path)) return null;
        var state = ReadState(path);
        if (state == null) return null;
        try
        {
            using var probe = new NamedPipeClientStream(".", Pipe(state.InstanceId), PipeDirection.InOut, PipeOptions.CurrentUserOnly);
            probe.Connect(400);
            return state;
        }
        catch (Exception e) when (e is IOException or TimeoutException or UnauthorizedAccessException or ArgumentException)
        {
            return null;
        }
    }

    static MountState? ReadState(string path)
    {
        try
        {
            var state = JsonSerializer.Deserialize<MountState>(File.ReadAllBytes(path));
            return state is { Version: SchemaVersion } ? state : null;
        }
        catch (Exception e) when (e is IOException or JsonException) { return null; }
    }

    internal static MountInfo Describe(string name) => CurrentMount(name) is { } state
        ? new MountInfo(name, true, state.SyncRoot, state.GuestRoot, state.Pid, WorkspaceFileFor(name), state.Backend)
        : new MountInfo(name, false, SyncRootFor(name), null, 0, null);

    internal static List<MountInfo> List()
    {
        List<MountInfo> result = [];
        if (!Directory.Exists(MountsHome)) return result;
        foreach (string file in Directory.EnumerateFiles(MountsHome, "*.json"))
        {
            string name = Path.GetFileNameWithoutExtension(file);
            if (!IsEnvironmentName(name)) continue;
            try { result.Add(Describe(name)); }
            catch (Exception e) when (e is IOException or ArgumentException) { }
        }
        result.Sort((a, b) => string.CompareOrdinal(a.Environment, b.Environment));
        return result;
    }

    static bool IsEnvironmentName(string name)
    {
        try { Workspace.Name(name); return true; }
        catch (ArgumentException) { return false; }
    }

    internal static int Cli(string[] a)
    {
        if (a.Length == 1 || a.Length == 2 && a[1] is "--list" or "list" or "--status" or "status") return Emit(List());
        if (a.Length == 3 && a[1] == "unmount") return Emit(Unmount(a[2]));
        if (a.Length == 3 && a[1] == "workspace") return Emit(WriteWorkspace(a[2]));
        if (a.Length >= 2 && (a[1] == "serve" || (a.Length >= 3 && a[2] == "serve"))) return Serve(a);
        if (a.Length < 2 || a[1].StartsWith("--", StringComparison.Ordinal))
            throw new ArgumentException("mount NAME [--backend auto|projfs|cloudfiles] [--guest-root /DIR] [--root DIR] [--start] [--foreground] | mount | unmount NAME | workspace NAME");
        string name = a[1], guestRoot = "/root/workspace", backend = "auto";
        int timeout = 60;
        uint ram = 0;
        string? root = null, mode = null;
        bool start = false, foreground = false, force = false;
        for (int i = 2; i < a.Length; i++)
            switch (a[i])
            {
                case "--backend" when i + 1 < a.Length: backend = a[++i]; break;
                case "--guest-root" when i + 1 < a.Length: guestRoot = a[++i]; break;
                case "--root" when i + 1 < a.Length: root = a[++i]; break;
                case "--start": start = true; break;
                case "--foreground": foreground = true; break;
                case "--force": force = true; break;
                case "--timeout" when i + 1 < a.Length: timeout = int.Parse(a[++i]); break;
                case "--ram" when i + 1 < a.Length: ram = uint.Parse(a[++i]); break;
                case "interp" or "jit" when mode == null: mode = a[i]; break;
                default: throw new ArgumentException("unknown mount option: " + a[i]);
            }
        if (timeout is < 5 or > 900) throw new ArgumentException("mount timeout 5..900 seconds");
        return Emit(Mount(name, guestRoot, root, start, foreground, force, timeout, ram, mode, backend));
    }

    static int Emit(object value) { Console.WriteLine(JsonSerializer.Serialize(value, Workspace.Json)); return 0; }

    static void RequireGuestDir(string guestRoot)
    {
        if (guestRoot.Length < 2 || guestRoot[0] != '/' || guestRoot.Contains('\0') || guestRoot.EndsWith('/'))
            throw new ArgumentException("--guest-root must be an absolute Linux directory path");
        foreach (string segment in guestRoot.Split('/'))
            if (segment is "." or "..") throw new ArgumentException("--guest-root cannot contain . or ..");
    }

    internal static object Mount(string name, string guestRoot, string? root, bool start, bool foreground, bool force, int timeout, uint ram, string? mode, string backendReq = "auto")
    {
        RequireGuestDir(guestRoot);
        var instance = Workspace.Get(name);
        var plan = ExplorerMount.ResolveMountPlan(name, backendReq, root);

        var existing = CurrentMount(name);
        if (existing != null && force) Unmount(name);
        else if (existing != null)
            return new { environment = name, mounted = true, backend = existing.Backend, syncRoot = existing.SyncRoot, guestRoot = existing.GuestRoot, existing.Pid, reconciled = true, note = "already mounted; unmount first to change options" };

        if (!EnvironmentReady(instance))
        {
            if (!start) throw new IOException("environment is not running; start it (`chrix start " + name + "`) or pass --start");
            LaunchVm(name, mode ?? "jit", ram);
            WaitReady(instance, timeout);
        }

        Directory.CreateDirectory(MountsHome);
        Directory.CreateDirectory(plan.MountRoot);
        string recordPath = RecordPath(name);
        if (File.Exists(recordPath)) File.Delete(recordPath);

        if (foreground) return RunServe(name, instance.Id, guestRoot, plan) == 0
            ? new { environment = name, mounted = false, stopped = true }
            : throw new IOException("mount service exited");

        var psi = new ProcessStartInfo(Environment.ProcessPath ?? throw new IOException("missing executable path"))
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WorkingDirectory = AppContext.BaseDirectory,
        };
        List<string> args = ["mount", name, "serve", "--guest-root", guestRoot, "--instance", instance.Id, "--bridge", plan.BridgePath, "--backend", plan.Backend, "--log", Path.Combine(MountsHome, Workspace.Name(name) + ".log")];
        if (!string.IsNullOrWhiteSpace(root)) { args.Add("--root"); args.Add(plan.MountRoot); }
        foreach (string argument in args) psi.ArgumentList.Add(argument);
        psi.Environment["CHRIX_HOME"] = Workspace.Home;
        ClearStdHandleInheritance();
        var child = Process.Start(psi) ?? throw new IOException("failed to start the mount service");
        child.StandardInput.Close();
        var transcript = new StringBuilder();
        async Task Drain(StreamReader reader)
        {
            var buffer = new char[4096];
            int read;
            while ((read = await reader.ReadAsync(buffer)) > 0)
                lock (transcript) { transcript.Append(buffer, 0, read); if (transcript.Length > 16384) transcript.Remove(0, transcript.Length - 16384); }
        }
        var copy = Task.WhenAll(Drain(child.StandardOutput), Drain(child.StandardError));
        long deadline = Environment.TickCount64 + timeout * 1000L;
        while (Environment.TickCount64 < deadline)
        {
            if (child.HasExited)
            {
                copy.Wait(2000);
                string tail;
                lock (transcript) tail = transcript.ToString();
                throw new IOException($"mount service exited ({child.ExitCode}): {tail.Trim()}");
            }
            if (ReadState(recordPath) is { } state)
            {
                var workspace = WriteWorkspace(name);
                return new { environment = name, mounted = true, backend = state.Backend, syncRoot = state.SyncRoot, guestRoot = state.GuestRoot, state.Pid, workspace = workspace.Path, folder = workspace.Folder };
            }
            Thread.Sleep(100);
        }
        try { child.Kill(true); }
        catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception) { }
        throw new TimeoutException($"mount did not become ready within {timeout}s");
    }

    static int RunServe(string name, string instanceId, string guestRoot, ResolvedMountPlan plan)
        => new MountServer(name, instanceId, guestRoot, plan).Run();

    internal static object Unmount(string name)
    {
        Workspace.Name(name);
        string path = RecordPath(name);
        if (!File.Exists(path)) return new { environment = name, mounted = false, note = "not mounted" };
        var state = ReadState(path);
        bool stopped = false;
        if (state != null)
        {
            try
            {
                using var pipe = new NamedPipeClientStream(".", Pipe(state.InstanceId), PipeDirection.InOut, PipeOptions.CurrentUserOnly | PipeOptions.Asynchronous);
                pipe.Connect(2000);
                using var cts = new CancellationTokenSource(5000);
                pipe.Write("stop"u8);
                pipe.Flush();
                var reply = new byte[2];
                pipe.ReadExactlyAsync(reply, cts.Token).AsTask().GetAwaiter().GetResult();
                stopped = reply[0] == (byte)'o';
            }
            catch (Exception e) when (e is IOException or TimeoutException or OperationCanceledException or UnauthorizedAccessException or InvalidOperationException or System.ComponentModel.Win32Exception) { stopped = false; }
            if (!stopped) stopped = TerminateResident(state);
        }
        try { File.Delete(path); } catch (IOException) { }
        return new { environment = name, mounted = false, stopped };
    }

    static bool TerminateResident(MountState state)
    {
        try
        {
            using var process = Process.GetProcessById(state.Pid);
            string? module = process.MainModule?.FileName;
            if (module == null || !string.Equals(Path.GetFileName(module), "chrix.exe", StringComparison.OrdinalIgnoreCase)) return false;
            var started = DateTime.Parse(state.StartedUtc, null, System.Globalization.DateTimeStyles.RoundtripKind).ToUniversalTime();
            if (process.StartTime.ToUniversalTime() > started.AddMinutes(5)) return false;
            process.Kill(true);
            process.WaitForExit(5000);
            return true;
        }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception or IOException or FormatException) { return false; }
    }

    static bool EnvironmentReady(Instance instance)
    {
        try
        {
            var reply = Control.Request(Workspace.Pipe(instance), new Operation("exec", "true", Timeout: 5), CancellationToken.None).GetAwaiter().GetResult();
            return reply.Exit == 0;
        }
        catch (Exception e) when (e is IOException or TimeoutException or UnauthorizedAccessException or OperationCanceledException) { return false; }
    }

    static void LaunchVm(string name, string mode, uint ram)
    {
        var psi = new ProcessStartInfo(Environment.ProcessPath ?? throw new IOException("missing executable path"))
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WorkingDirectory = AppContext.BaseDirectory,
        };
        foreach (string argument in new[] { "start", name, mode }) psi.ArgumentList.Add(argument);
        if (ram != 0) { psi.ArgumentList.Add("--ram"); psi.ArgumentList.Add(ram.ToString(System.Globalization.CultureInfo.InvariantCulture)); }
        psi.Environment["CHRIX_HOME"] = Workspace.Home;
        ClearStdHandleInheritance();
        var vm = Process.Start(psi) ?? throw new IOException("failed to start the guest");
        vm.StandardInput.Close();
        _ = vm.StandardOutput.ReadToEndAsync();
        _ = vm.StandardError.ReadToEndAsync();
    }

    static void WaitReady(Instance instance, int timeout)
    {
        long deadline = Environment.TickCount64 + timeout * 1000L;
        while (Environment.TickCount64 < deadline)
        {
            if (EnvironmentReady(instance)) return;
            Thread.Sleep(250);
        }
        throw new TimeoutException("guest did not answer the control channel; check the `chrix start` output");
    }

    internal static LocalWorkspace WriteWorkspace(string name)
    {
        Workspace.Name(name);
        var state = CurrentMount(name) ?? throw new IOException("environment is not mounted; run `chrix mount " + name + "` first");
        Directory.CreateDirectory(WorkspacesHome);
        string path = WorkspaceFileFor(name);
        var document = new Dictionary<string, object>
        {
            ["folders"] = new[] { new { name = "Chrix · " + name, path = state.SyncRoot } },
            ["settings"] = new Dictionary<string, object>
            {
                ["files.exclude"] = new Dictionary<string, bool> { [".chrix-*"] = true },
                ["files.watcherExclude"] = new Dictionary<string, bool> { ["**/.chrix-*"] = true },
                ["search.followSymlinks"] = false,
            },
        };
        string text = JsonSerializer.Serialize(document, Workspace.Json) + "\n";
        string temp = path + "." + Guid.NewGuid().ToString("N") + ".part";
        File.WriteAllText(temp, text, new UTF8Encoding(false));
        File.Move(temp, path, true);
        return new LocalWorkspace(name, path, state.SyncRoot, true);
    }

    internal static int Open(string name, string app)
    {
        Workspace.Name(name);
        if (app is not ("explorer" or "code")) throw new ArgumentException("choose explorer or code");
        var state = CurrentMount(name) ?? throw new IOException("environment is not mounted; run `chrix mount " + name + "` first");
        var psi = new ProcessStartInfo
        {
            UseShellExecute = true,
            FileName = app == "explorer" ? Path.Combine(Environment.SystemDirectory, "..", "explorer.exe") : "code",
        };
        psi.ArgumentList.Add(app == "explorer" ? state.SyncRoot : WriteWorkspace(name).Path);
        Process.Start(psi);
        return 0;
    }

    static int Serve(string[] a)
    {
        string? name = null, guestRoot = null, root = null, instance = null, bridge = null, logFile = null;
        string backend = "auto";
        for (int i = 1; i < a.Length; i++)
            switch (a[i])
            {
                case "serve" when i is 1 or 2: break;
                case "--guest-root" when i + 1 < a.Length: guestRoot = a[++i]; break;
                case "--root" when i + 1 < a.Length: root = a[++i]; break;
                case "--instance" when i + 1 < a.Length: instance = a[++i]; break;
                case "--bridge" when i + 1 < a.Length: bridge = a[++i]; break;
                case "--backend" when i + 1 < a.Length: backend = a[++i]; break;
                case "--log" when i + 1 < a.Length: logFile = a[++i]; break;
                default: if (name == null) { name = a[i]; break; } throw new ArgumentException("unknown mount serve option: " + a[i]);
            }
        if (name == null || guestRoot == null || instance == null)
            throw new ArgumentException("internal: mount serve requires NAME --guest-root DIR --instance ID");
        if (!string.IsNullOrWhiteSpace(logFile))
        {
            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(logFile))!);
            var lw = TextWriter.Synchronized(new StreamWriter(logFile, append: false, Encoding.UTF8) { AutoFlush = true });
            Console.SetOut(lw);
            Console.SetError(lw);
        }
        var plan = ExplorerMount.ResolveMountPlan(name, backend, root, bridge);
        return RunServe(name, instance, guestRoot, plan);
    }

    sealed class MountServer
    {
        readonly string name, instanceId, guestRoot;
        readonly ResolvedMountPlan plan;
        readonly GuestWorkspaceClient guest;
        readonly CancellationTokenSource cancel = new();
        int failures;

        internal MountServer(string name, string instanceId, string guestRoot, ResolvedMountPlan plan)
        {
            this.name = name;
            this.instanceId = instanceId;
            this.guestRoot = guestRoot.TrimEnd('/') is { Length: > 0 } trimmed ? trimmed : "/";
            this.plan = plan;
            guest = new GuestWorkspaceClient(Workspace.Get(name, instanceId), this.guestRoot, cacheMs: 15000);
        }

        internal int Run()
        {
            try
            {
                guest.EnsureHelpers();
                try { _ = guest.List(""); } catch { }
            }
            catch (Exception e)
            {
                Console.Error.WriteLine("chrix mount: " + e.GetBaseException().Message);
                return 1;
            }

            new Thread(ControlLoop) { IsBackground = true, Name = "chrix-mount-stop" }.Start();

            void PublishReady(string activeDir)
            {
                Publish(new MountState(SchemaVersion, name, instanceId, activeDir, guestRoot, Environment.ProcessId, DateTime.UtcNow.ToString("O"), plan.BridgePath, plan.Backend));
                Console.WriteLine($"READY backend={plan.Backend} syncRoot={activeDir} guestRoot={guestRoot} pid={Environment.ProcessId}");
                Console.Out.Flush();
            }

            int TrackFailure(Exception _)
            {
                if (Interlocked.Increment(ref failures) >= 24)
                {
                    Console.Error.WriteLine("[sync] guest channel is gone; unmounting");
                    cancel.Cancel();
                }
                return -1;
            }

            try
            {
                bool verbose = string.Equals(Environment.GetEnvironmentVariable("CHRIX_MOUNT_VERBOSE"), "1", StringComparison.Ordinal);
                int rc = plan.Backend == "projfs"
                    ? ExplorerMount.RunProjFs(guest, name, guestRoot, plan, verbose, cancel.Token, PublishReady, TrackFailure)
                    : ExplorerMount.RunCloudFiles(guest, name, guestRoot, plan, verbose, cancel.Token, PublishReady, TrackFailure);
                Console.WriteLine("STOPPED");
                return rc;
            }
            catch (Exception e)
            {
                Console.Error.WriteLine("chrix mount: " + e.GetBaseException().Message);
                return 1;
            }
            finally
            {
                guest.Shutdown();
                try { File.Delete(RecordPath(name)); }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
            }
        }

        void Publish(MountState state)
        {
            Directory.CreateDirectory(MountsHome);
            string path = RecordPath(name);
            string temp = path + "." + Guid.NewGuid().ToString("N") + ".part";
            byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(state, Workspace.Json);
            using (var file = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                file.Write(bytes);
                file.Flush(true);
            }
            File.Move(temp, path, true);
        }

        void ControlLoop()
        {
            using var server = new NamedPipeServerStream(Pipe(instanceId), PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.CurrentUserOnly);
            try
            {
                while (!cancel.IsCancellationRequested)
                {
                    server.WaitForConnectionAsync(cancel.Token).GetAwaiter().GetResult();
                    var buffer = new byte[8];
                    int read = server.Read(buffer, 0, buffer.Length);
                    if (read == 4 && buffer[0] == (byte)'s' && buffer[1] == (byte)'t' && buffer[2] == (byte)'o' && buffer[3] == (byte)'p')
                    {
                        server.Write("ok"u8);
                        server.Flush();
                        cancel.Cancel();
                        return;
                    }
                    try { server.Disconnect(); } catch (IOException) { }
                }
            }
            catch (Exception e) when (e is IOException or OperationCanceledException or UnauthorizedAccessException or ObjectDisposedException) { }
        }
    }
}
