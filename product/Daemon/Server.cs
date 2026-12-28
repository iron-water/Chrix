// SPDX-License-Identifier: GPL-2.0-or-later
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace Chrix.Product;

// Restrict the control and raw endpoints to the token user, including elevated
// group owners. Do not inherit a discretionary ACL from the launching process.
internal static class DaemonServer
{
    internal static bool Elevated
    {
        get
        {
            if (!OperatingSystem.IsWindows()) return false;
            using var identity = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)
                || HostCapabilities.QueryElevation().Elevated;
        }
    }

    internal static string PipeName()
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("chrixd requires Windows x64");
        var configured = Environment.GetEnvironmentVariable("CHRIX_PIPE");
        if (!string.IsNullOrWhiteSpace(configured)) return CheckName(configured);
        using var identity = WindowsIdentity.GetCurrent();
        string prefix = "chrix-" + (identity.User?.Value ?? throw new IOException("missing user SID"));
        string? home = Environment.GetEnvironmentVariable("CHRIX_HOME");
        return string.IsNullOrWhiteSpace(home) ? prefix : prefix + "-" + HomeKey(home);
    }

    static string HomeKey(string path) => Convert.ToHexStringLower(SHA256.HashData(
        Encoding.UTF8.GetBytes(Path.GetFullPath(path).TrimEnd('\\', '/').ToUpperInvariant())))[..16];

    internal static string CheckName(string name)
    {
        if (name.Length is < 1 or > 240 || name.Any(c => c is '/' or '\\' or ':' || char.IsControl(c))
            || name.Equals("anonymous", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("expected bare local pipe name");
        return name;
    }

    internal static NamedPipeServerStream Listen(string name, bool first, bool raw = false) =>
        EnginePipe.Create(CheckName(name), raw ? 1 : 65, message: false, first);

    internal static int Run(string[] args)
    {
        if (!OperatingSystem.IsWindows() || !Environment.Is64BitProcess)
            throw new PlatformNotSupportedException("chrixd requires Windows x64");
        string name = PipeName();
        int? idle = null;
        Instance? engine = null;
        string? isolated = null;
        for (int i = 0; i < args.Length; ++i)
        {
            switch (args[i])
            {
                case "--pipe" when i + 1 < args.Length: name = CheckName(args[++i]); break;
                case "--resident" when idle == null: idle = 0; break;
                case "--docker-engine" when engine == null && i + 1 < args.Length:
                    engine = EngineBootstrap.Select(args[++i]); break;
                case "--docker-isolated" when isolated == null && i + 1 < args.Length:
                    isolated = Path.GetFullPath(args[++i]); break;
                case "--idle-seconds" when idle == null && i + 1 < args.Length &&
                    int.TryParse(args[i + 1], out int seconds) && seconds is >= 1 and <= 86400:
                    ++i; idle = seconds; break;
                default: throw new ArgumentException("daemon [--resident | --idle-seconds 1..86400] [--pipe NAME] [--docker-engine NAME] [--docker-isolated CONFIG]");
            }
        }
        if (Elevated && (engine != null || isolated != null))
            throw new UnauthorizedAccessException("launch Docker endpoints from a non-elevated user session");
        bool privateProbe = EngineEndpoint.IsProbeControlPipe(name);
        if (privateProbe && (engine == null || !Path.IsPathFullyQualified(Environment.GetEnvironmentVariable("CHRIX_HOME") ?? "")))
            throw new ArgumentException("A private Engine probe requires an explicit CHRIX_HOME and a provisioned Engine.");
        // The home lock is shared by normal and probe listeners even when they
        // choose different pipe names. Normal listeners also respect older daemons.
        string home = Workspace.Home;
        using var compatibleLease = privateProbe ? null : OpenLease(Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Chrix", "leases"), HomeKey(home) + ".lock");
        using var lease = OpenLease(home, ".chrixd.lock", FileMode.CreateNew);
        using var stop = new CancellationTokenSource();
        ConsoleCancelEventHandler cancel = (_, e) => { e.Cancel = true; stop.Cancel(); };
        Console.CancelKeyPress += cancel;
        try { Serve(name, idle, engine, isolated, stop.Token).GetAwaiter().GetResult(); return 0; }
        finally { Console.CancelKeyPress -= cancel; }
    }

    static FileStream OpenLease(string directory, string filename, FileMode mode = FileMode.OpenOrCreate)
    {
        Directory.CreateDirectory(directory);
        return new FileStream(Path.Combine(directory, filename), mode, FileAccess.ReadWrite,
            FileShare.None, 1, FileOptions.DeleteOnClose);
    }

    internal static async Task Serve(string name, int? idle, Instance? engine, string? isolated, CancellationToken stop)
    {
        var active = new List<Task>();
        long emptySince = Environment.TickCount64;
        using var endpointStop = CancellationTokenSource.CreateLinkedTokenSource(stop);
        if (engine != null) EngineEndpoint.Configure(new DaemonEngineHost(engine, name));
        if (isolated != null) IsolatedEndpoint.Configure(IsolatedBootstrap.Options(isolated));
        NamedPipeServerStream? listener = Listen(name, true);
        await using var pool = Elevated && engine == null && isolated == null
            ? SharedCacheService.TryStartResidentPool(name, endpointStop.Token) : null;
        bool resident = pool != null && string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("CHRIX_HOME"));
        int idleSeconds = idle ?? (engine != null || isolated != null ? 0 : 120);
        var engineTask = engine != null ? EngineEndpoint.RunAsync(name, endpointStop.Token) : Task.CompletedTask;
        var isolatedTask = isolated != null ? IsolatedEndpoint.RunAsync(endpointStop.Token) : Task.CompletedTask;
        var capabilities = Features.Detect();
        if (capabilities.Contains("kernelEvents") || capabilities.Contains("resourceBudgets"))
            Catalog.AdoptTelemetry(stop);
        try
        {
            while (!stop.IsCancellationRequested)
            {
                var accept = listener.WaitForConnectionAsync(stop);
                while (!accept.IsCompleted)
                {
                    // An explicit idle timeout may reap spare slots, never a claimed guest.
                    bool hasWork = IsolatedEndpoint.HasWork || pool?.HasWork == true
                        || (idle == null && resident && pool?.CanStayResident == true);
                    if (active.Count != 0 || hasWork) emptySince = Environment.TickCount64;
                    active.RemoveAll(t => t.IsCompleted);
                    if (active.Count == 0 && !hasWork && idleSeconds > 0 && Environment.TickCount64 - emptySince >= idleSeconds * 1000L
                        && (pool == null || pool.TrySealIfIdle()))
                    {
                        listener.Dispose();
                        try { await accept; } catch (Exception e) when (e is IOException or ObjectDisposedException or OperationCanceledException) { }
                        return;
                    }
                    await Task.WhenAny(accept, Task.Delay(1000, stop));
                    stop.ThrowIfCancellationRequested();
                }
                await accept;
                var connected = listener;
                listener = null;
                active.Add(RpcConnection.Serve(connected, capabilities, stop));
                emptySince = Environment.TickCount64;
                active.RemoveAll(t => t.IsCompleted);
                if (active.Count >= 64) await Task.WhenAny(active).WaitAsync(stop);
                listener = Listen(name, false);
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        finally
        {
            listener?.Dispose();
            await Task.WhenAll(active);
            await GuestFiles.StopProjections();
            await endpointStop.CancelAsync();
            try { await Task.WhenAll(engineTask, isolatedTask); }
            catch (Exception e) when (e is IOException or OperationCanceledException or ObjectDisposedException) { }
        }
    }
}
