// SPDX-License-Identifier: GPL-2.0-or-later
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json;

namespace Chrix.Product;

internal static partial class SharedCacheService
{
    // Keep this default in sync with native/g3/fast-boot.cpp. CHRIX_PIPE is
    // exclusively the Machine API endpoint, never a cache or standby address.
    const string ResidentPipe = "chrix-warm-pool-v1";
    internal static string WarmPipeName => Environment.GetEnvironmentVariable("CHRIX_CACHE_PIPE") is { Length: > 0 } configured
        ? configured : ResidentPipe;
    static bool WarmPoolDisabled => Environment.GetEnvironmentVariable("CHRIX_NO_WARM_POOL") == "1"
        || Environment.GetEnvironmentVariable("CHRIX_USER_MODE") == "1";

    internal static ResidentPool? TryStartResidentPool(string controlPipe, CancellationToken stop)
    {
        if (!OperatingSystem.IsWindows() || stop.IsCancellationRequested || WarmPoolDisabled
            || !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("CHRIX_CACHE_PIPE"))
            || controlPipe.Equals(ResidentPipe, StringComparison.OrdinalIgnoreCase)) return null;

        NamedPipeServerStream? first = null;
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            if (!HostCapabilities.QueryElevation().Elevated
                || !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)) return null;
            string runtime = Program.Runtime;
            if (!File.Exists(Path.Combine(runtime, "Chrix.Worker.exe"))
                || !File.Exists(Path.Combine(runtime, "chrix-device-shim.dll"))
                || !File.Exists(Path.Combine(runtime, "..", "x64", "chrix-kernel.dll"))
                || !NativeLibrary.TryLoad(Path.Combine(AppContext.BaseDirectory, "chrix-job.dll"), out nint job)) return null;
            try
            {
                if (!NativeLibrary.TryGetExport(job, "chrix_watch_pool", out _)
                    || !NativeLibrary.TryGetExport(job, "chrix_activate_standby", out _)) return null;
            }
            finally { NativeLibrary.Free(job); }

            // FirstPipeInstance is the lease. Bind before any spawn, including
            // when two homes start concurrently or a manual pool is busy.
            first = DaemonServer.Listen(ResidentPipe, first: true);
            var resident = new ResidentPool(first, runtime, HostCapabilities.DefaultSharedCacheRoot,
                ResolveConfiguredStageRoot(), stop);
            first = null;
            return resident;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException
            or NotSupportedException or System.Security.SecurityException or System.ComponentModel.Win32Exception)
        {
            return null;
        }
        finally { first?.Dispose(); }
    }

    internal sealed class ResidentPool : IAsyncDisposable
    {
        readonly CancellationTokenSource shutdown;
        readonly WarmWorkerPool pool;
        readonly Task serving;

        internal ResidentPool(NamedPipeServerStream first, string runtime, string root, string? stageRoot, CancellationToken stop)
        {
            shutdown = CancellationTokenSource.CreateLinkedTokenSource(stop);
            pool = new WarmWorkerPool(runtime, 62u, 2, allowElevated: true, stageRoot: stageRoot, quiet: true);
            serving = ServeClients(first, isFirst => DaemonServer.Listen(ResidentPipe, isFirst),
                root, pool, resident: true, shutdown.Token);
        }

        internal bool CanStayResident => !serving.IsCompleted && (pool.TotalSpawned > 0 || pool.SpawnFailures == 0);
        internal bool HasWork => pool.HasWork;
        internal bool TrySealIfIdle() => pool.TrySealIfIdle();

        public async ValueTask DisposeAsync()
        {
            await shutdown.CancelAsync();
            try { await serving; }
            finally
            {
                pool.Dispose();
                shutdown.Dispose();
                ClearPins();
            }
        }
    }

    static async Task ServeClients(NamedPipeServerStream listener, Func<bool, NamedPipeServerStream> listen,
        string root, WarmWorkerPool? pool, bool resident, CancellationToken stop)
    {
        using var expiry = new Timer(_ => ExpirePins(Environment.TickCount64), null, 30_000, 30_000);
        var active = new List<Task>();
        try
        {
            while (!stop.IsCancellationRequested)
            {
                active.RemoveAll(t => t.IsCompleted);
                if (active.Count >= 16) await Task.WhenAny(active).WaitAsync(stop);
                await listener.WaitForConnectionAsync(stop);
                var client = listener;
                // Keep the name continuously occupied across a handoff.
                listener = listen(false);
                active.Add(Task.Run(() => HandleClient(client, root, pool, resident, stop)));
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        catch (Exception ex) when (resident && ex is IOException or UnauthorizedAccessException or ObjectDisposedException) { }
        finally
        {
            listener.Dispose();
            await Task.WhenAll(active);
        }
    }

    static async Task HandleClient(NamedPipeServerStream pipe, string root, WarmWorkerPool? pool, bool resident, CancellationToken stop)
    {
        using (pipe)
        using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop))
        {
            object reply;
            try
            {
                deadline.CancelAfter(TimeSpan.FromSeconds(5));
                using var request = JsonDocument.Parse(await ReadFrameAsync(pipe, deadline.Token));
                deadline.CancelAfter(Timeout.Infinite);
                var req = request.RootElement;
                string? op = req.GetProperty("op").GetString();
                reply = (resident ? op is "status" or "claim-warm" or LiveWarmPeer.Operation or "release-warm" or "verify-file"
                                  : op != LiveWarmPeer.Operation)
                    ? HandleReadOnlyRequest(root, req, pipe, pool)
                    : new { ok = false, error = "unsupported standby operation" };
            }
            catch (OperationCanceledException) when (deadline.IsCancellationRequested) { return; }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                reply = new { ok = false, error = resident ? "invalid standby request" : ex.Message };
            }
            try
            {
                deadline.CancelAfter(TimeSpan.FromSeconds(5));
                byte[] payload = JsonSerializer.SerializeToUtf8Bytes(reply);
                var header = new byte[4];
                System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(header, payload.Length);
                await pipe.WriteAsync(header, deadline.Token);
                await pipe.WriteAsync(payload, deadline.Token);
            }
            catch (Exception ex) when (ex is OperationCanceledException or IOException or InvalidOperationException)
            {
                if (reply is WarmWorkerPool.ClaimReply claim) pool?.Abandon(claim);
            }
        }
    }
}
