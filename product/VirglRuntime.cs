// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Threading.Channels;
using Chrix.Devices;

namespace Chrix.Product;

// One trusted local renderer per explicitly selected machine. No paths or
// process arguments are supplied by the guest or by a Machine API client.
internal sealed class VirglRuntime : IDisposable
{
    internal const string GrantName = "CHRIX_VIRGL_GRANT";
    static readonly string[] Files = ["chrix-virgl-vtest.exe", "chrix-virgl-wgl.dll",
        "libvirglrenderer-1.dll", "libepoxy-0.dll", "libwinpthread-1.dll"];
    readonly object gate = new();
    readonly string folder;
    readonly List<FileStream> pins = [];
    Session? active;
    ulong highest;
    bool disposed;

    VirglRuntime(string folder) => this.folder = folder;

    internal static bool Matches(string id, string? grant) => Guid.TryParseExact(id, "N", out _) &&
        grant is { Length: 97 } && grant.StartsWith(id + ":", StringComparison.Ordinal) &&
        grant.AsSpan(33).IndexOfAnyExcept("0123456789abcdef".AsSpan()) < 0;

    internal static VirglRuntime? Create(string id, string? grant)
    {
        if (!Matches(id, grant)) return null;
        string folder = Path.Combine(AppContext.BaseDirectory, "virgl");
        var runtime = new VirglRuntime(folder);
        try
        {
            if ((File.GetAttributes(folder) & FileAttributes.ReparsePoint) != 0)
                throw new InvalidDataException("VirGL helper directory must be local to the bundle.");
            using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            foreach (string name in Files)
            {
                string path = Path.Combine(folder, name);
                if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                    throw new InvalidDataException("Invalid VirGL helper file.");
                var pin = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read);
                runtime.pins.Add(pin);
                if (pin.Length is <= 0 or > 128 * 1024 * 1024) throw new InvalidDataException("Invalid VirGL helper size.");
                digest.AppendData(SHA256.HashData(pin));
            }
            if (Convert.ToHexStringLower(digest.GetHashAndReset()) != grant![33..])
                throw new InvalidDataException("VirGL helper does not match the machine grant.");
            return runtime;
        }
        catch { runtime.Dispose(); throw; }
    }

    sealed class Session(ulong stream)
    {
        internal readonly ulong Stream = stream;
        internal readonly CancellationTokenSource Stop = new();
        internal readonly Channel<byte[]> Input = Channel.CreateBounded<byte[]>(256);
        internal readonly Channel<byte[]> Output = Channel.CreateBounded<byte[]>(8);
        internal int Queued;
        internal uint Consumed;
        internal Task Worker = Task.CompletedTask;
    }

    // Never wait for stdin, stdout, a GPU fence or a process exit from the worker's device gate.
    internal byte[] Dispatch(ulong stream, uint command, byte[] bytes)
    {
        lock (gate)
        {
            if (disposed || !VirglResource.Valid(stream, command, bytes.Length)) return [0];
            if (command == VirglResource.Open)
            {
                if (stream <= highest) return [0];
                highest = stream;
                if (active != null) return [0];
                var created = active = new Session(stream);
                created.Worker = Task.Run(() => RunAsync(created));
                return [1];
            }
            if (active is not { } current || current.Stream != stream || current.Stop.IsCancellationRequested) return [0];
            if (command == VirglResource.Close) { current.Stop.Cancel(); return [1]; }
            if (command == VirglResource.Write)
            {
                if (bytes.Length > VirglResource.Window - current.Queued || !current.Input.Writer.TryWrite(bytes))
                { current.Stop.Cancel(); return [0]; }
                current.Queued += bytes.Length;
                return [1];
            }
            current.Output.Reader.TryRead(out byte[]? data);
            byte[] reply = new byte[VirglResource.Header + (data?.Length ?? 0)];
            reply[0] = 1;
            BinaryPrimitives.WriteUInt32LittleEndian(reply.AsSpan(1), current.Consumed);
            data?.CopyTo(reply, VirglResource.Header);
            return reply;
        }
    }

    async Task SendAsync(Session session, Stream input, CancellationToken cancel)
    {
        await foreach (var chunk in session.Input.Reader.ReadAllAsync(cancel))
        {
            await input.WriteAsync(chunk, cancel);
            await input.FlushAsync(cancel);
            lock (gate)
            {
                session.Queued -= chunk.Length;
                session.Consumed = unchecked(session.Consumed + (uint)chunk.Length);
            }
        }
    }

    static async Task ReceiveAsync(Session session, Stream output, CancellationToken cancel)
    {
        byte[] buffer = new byte[VirglResource.ReadSize];
        while (await output.ReadAsync(buffer, cancel) is int count && count > 0)
            await session.Output.Writer.WriteAsync(buffer[..count], cancel);
    }

    static async Task DrainErrorsAsync(Stream error, CancellationToken cancel)
    {
        // Avoid unbounded ReadToEnd on helper diagnostics. Never write guest text to the console.
        byte[] buffer = new byte[4096];
        while (await error.ReadAsync(buffer, cancel) > 0) { }
    }

    async Task RunAsync(Session session)
    {
        var start = new ProcessStartInfo(Path.Combine(folder, Files[0]))
        {
            WorkingDirectory = folder, UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true
        };
        start.ArgumentList.Add("--stdio");
        start.Environment.Clear();
        foreach (string name in new[] { "SystemRoot", "windir", "LOCALAPPDATA", "TEMP", "TMP" })
            if (Environment.GetEnvironmentVariable(name) is { Length: > 0 } value) start.Environment[name] = value;
        start.Environment["PATH"] = Environment.SystemDirectory;
        using var process = new Process { StartInfo = start };
        CancellationToken cancel = session.Stop.Token;
        try
        {
            cancel.ThrowIfCancellationRequested();
            if (!process.Start()) throw new IOException("Cannot start renderer.");
            Task[] tasks = [];
            try
            {
                // Windows anonymous pipes may use blocking handles. Keep each direction independent.
                tasks = [Task.Run(() => SendAsync(session, process.StandardInput.BaseStream, cancel)),
                         Task.Run(() => ReceiveAsync(session, process.StandardOutput.BaseStream, cancel)),
                         Task.Run(() => DrainErrorsAsync(process.StandardError.BaseStream, cancel)),
                         process.WaitForExitAsync(cancel)];
                await Task.WhenAny(tasks);
            }
            finally
            {
                session.Stop.Cancel();
                if (!process.HasExited) process.Kill();
                await Task.WhenAll(tasks);
            }
        }
        catch (OperationCanceledException) when (cancel.IsCancellationRequested) { }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or System.ComponentModel.Win32Exception or UnauthorizedAccessException)
        { Console.Error.WriteLine($"[virgl] helper closed ({ex.GetType().Name})"); }
        finally
        {
            lock (gate)
            {
                if (active == session) active = null;
                session.Stop.Dispose();
            }
        }
    }

    public void Dispose()
    {
        Task? worker;
        lock (gate)
        {
            if (disposed) return;
            disposed = true;
            active?.Stop.Cancel();
            worker = active?.Worker;
        }
        try { worker?.Wait(TimeSpan.FromSeconds(3)); }
        finally { foreach (var pin in pins) pin.Dispose(); }
    }
}
