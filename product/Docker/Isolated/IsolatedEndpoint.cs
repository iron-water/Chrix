// SPDX-License-Identifier: GPL-2.0-or-later
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace Chrix.Product;

internal static class IsolatedEndpoint
{
    static readonly object Gate = new();
    static IsolatedOptions? options;
    static IsolatedService? service;
    static string? listenerName;
    static TaskCompletionSource<bool> ready = new(TaskCreationOptions.RunContinuationsAsynchronously);
    static int listening;
    internal static bool Available => Volatile.Read(ref service) != null;
    internal static bool Configured { get { lock (Gate) return options != null; } }
    internal static bool HasWork => Volatile.Read(ref service)?.HasWork == true;

    // Call from trusted daemon composition only. CLI/API input must not select an arbitrary provider, pipe, or asset.
    internal static void Configure(IsolatedOptions value)
    {
        lock (Gate)
        {
            if (options != null || listening != 0) throw new InvalidOperationException("isolated endpoint already configured");
            if (value.PipeSuffix != null && (value.PipeSuffix.Length is < 8 or > 32 || value.PipeSuffix.Any(c => !char.IsAsciiLetterOrDigit(c))))
                throw new ArgumentException("invalid isolated test pipe suffix");
            if (!value.TemplateImages.Concat(value.RyukImages).All(IsolatedValues.Digest)) throw new ArgumentException("expected immutable platform image digest pins");
            if (value.TemplateImages.Overlaps(value.RyukImages)) throw new ArgumentException("Ryuk images must not be templated");
            if (!string.Equals(Path.GetFullPath(value.Home), Path.GetFullPath(Workspace.Home), StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException("isolated endpoint must share the daemon-owned home");
            options = value;
        }
    }
    internal static Task<bool> WaitUntilReady(CancellationToken ct) => ready.Task.WaitAsync(ct);
    internal static async Task RunAsync(CancellationToken ct)
    {
        IsolatedOptions? cfg;
        lock (Gate) { if (listening != 0) throw new InvalidOperationException("isolated endpoint already listening"); listening = 1; cfg = options; }
        if (cfg == null || !OperatingSystem.IsWindows()) { ready.TrySetResult(false); return; }
        await ListenWindows(cfg, ct);
    }
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    static async Task ListenWindows(IsolatedOptions cfg, CancellationToken ct)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
        IsolatedService? runtime = null;
        NamedPipeServerStream? listener = null;
        var connected = new List<Task>();
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            string sid = identity.User?.Value ?? throw new IOException("missing current Windows SID");
            string name = "chrix-docker-" + sid + (cfg.PipeSuffix == null ? "" : "-" + cfg.PipeSuffix);
            using var startup = CancellationTokenSource.CreateLinkedTokenSource(ct);
            startup.CancelAfter(cfg.StartupTimeout);
            var status = await cfg.Platform.Probe(startup.Token);
            if (status.Arch is not ("amd64" or "arm64") || string.IsNullOrWhiteSpace(status.RuntimeIdentity) || status.UserScope != sid ||
                string.IsNullOrWhiteSpace(status.CheckpointCompatibility)) throw IsolatedFault.Unavailable("unverified isolated runtime");
            runtime = new(cfg, status, stop.Token);
            listener = NewPipe(name, true);
            listenerName = name; Volatile.Write(ref service, runtime); ready.TrySetResult(true);
            while (!stop.IsCancellationRequested)
            {
                await listener.WaitForConnectionAsync(stop.Token);
                connected.Add(ServePipe(listener, runtime, stop.Token)); listener = null;
                connected.RemoveAll(t => t.IsCompleted);
                if (connected.Count >= 64) await Task.WhenAny(connected).WaitAsync(stop.Token);
                listener = NewPipe(name, false);
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        catch (Exception e) when (runtime == null || !Available)
        {
            // No credentials or private path details reach CLI logs. Explicit diagnostics are owned by composition.
            if (e is not (IOException or IsolatedFault or UnauthorizedAccessException or OperationCanceledException or InvalidDataException or PlatformNotSupportedException)) throw;
            Console.Error.WriteLine("[docker-isolated] startup failed: " + (e is IsolatedFault fault ? fault.Message : e.GetType().Name));
        }
        finally
        {
            Volatile.Write(ref service, null);
            ready.TrySetResult(false);
            listener?.Dispose();
            await stop.CancelAsync();
            await Task.WhenAll(connected);
            if (runtime != null) await runtime.DisposeAsync();
        }
    }
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    internal static NamedPipeServerStream NewPipe(string name, bool first)
    {
        var pipe = new NamedPipeServerStream(name, PipeDirection.InOut, 65, PipeTransmissionMode.Message,
            PipeOptions.CurrentUserOnly | PipeOptions.Asynchronous | (first ? PipeOptions.FirstPipeInstance : 0), 65536, 65536);
        // HTTP is a byte stream across all nonempty messages. Windows in Byte read mode can
        // swallow Win32 WriteFile(0), which is Docker's write-half EOF, so keep Message reads.
        // Docker clients still use Byte reads; no message boundaries belong to the HTTP protocol.
        try { pipe.ReadMode = PipeTransmissionMode.Message; return pipe; }
        catch { pipe.Dispose(); throw; }
    }
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool PeekNamedPipe(SafePipeHandle handle, nint buffer, uint length, nint read, nint available, nint left);
    internal static async Task WatchDisconnect(SafePipeHandle handle, CancellationTokenSource stop)
    {
        try
        {
            while (!stop.IsCancellationRequested)
            {
                await Task.Delay(300, stop.Token);
                if (!PeekNamedPipe(handle, 0, 0, 0, 0, 0) && Marshal.GetLastWin32Error() is 109 or 232 or 233 or 6)
                { await stop.CancelAsync(); return; }
            }
        }
        catch (Exception e) when (e is ObjectDisposedException or OperationCanceledException) { }
    }
    static async Task ServePipe(NamedPipeServerStream pipe, IsolatedService runtime, CancellationToken ct)
    {
        using (pipe)
        using (var cancellation = CancellationTokenSource.CreateLinkedTokenSource(ct))
        {
            var watch = WatchDisconnect(pipe.SafePipeHandle, cancellation);
            try { await runtime.Serve(new IsolatedWire(pipe), null, cancellation.Token); }
            catch (Exception e) when (e is IOException or ObjectDisposedException or OperationCanceledException) { }
            finally { await cancellation.CancelAsync(); await watch; }
        }
    }
    internal static object? Describe() => Available && listenerName != null ? new { mode = "isolated", contextName = "chrix", endpoint = "npipe:////./pipe/" + listenerName } : null;
    internal static async Task<object> Handle(RpcCall call)
    {
        if (call.Method == "docker.endpoints") return new { endpoints = Describe() is { } one ? new[] { one } : Array.Empty<object>() };
        var runtime = Volatile.Read(ref service) ?? throw new RpcFault(-32003, "isolated Docker backend unavailable");
        try
        {
            return call.Method switch
            {
                "docker.containers" when call.Str("mode") == "isolated" => await runtime.MachineList(call.Bool("all"), call.Int("limit", 100), call.Str("cursor"), call.Cancellation),
                "docker.template.markReady" => await runtime.MarkReady(call.Str("containerId"), call.Cancellation),
                _ => throw new RpcFault(-32003, "unsupported isolated Docker method")
            };
        }
        catch (IsolatedFault e)
        {
            throw new RpcFault(e.Status switch { 400 => -32602, 404 => -32004, 409 => -32005, 403 or 501 or 503 => -32003, _ => -32603 }, e.Message);
        }
    }
}
