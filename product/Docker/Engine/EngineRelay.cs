// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Threading.Channels;
using Microsoft.Win32.SafeHandles;

namespace Chrix.Product;

// One instance lives inside one authorized engine broker. Exchange runs on the
// resource RPC thread: it never waits for a client, opens a host socket, or
// runs outside that worker's inherited resource-channel authorization.
internal sealed class EngineRelayBroker : IAsyncDisposable
{
    internal const int Chunk = 16384, Window = Chunk * 4, Limit = 48;
    internal const ushort ResourceOp = 26;
    internal const uint VsockPort = 4045;
    const int Header = 17, KeyLength = 32;
    internal const string GuestKeyPath = "/run/chrix-docker/relay.key";
    enum Op : byte { Hello = 1, Pull, Open, Data, Fin, Reset, Credit, Ack, Wait }
    readonly object gate = new();
    readonly SortedDictionary<uint, Flow> flows = [];
    readonly CancellationTokenSource retired = new();
    readonly Task listener, expiry;
    int daemonPid;
    readonly byte[] runKey = RandomNumberGenerator.GetBytes(KeyLength);
    ulong session;
    long activity;
    uint next, cursor;
    bool disposed;

    sealed class Flow
    {
        internal readonly Channel<byte[]> Tx = Bounded(), Rx = Bounded();
        internal readonly CancellationTokenSource Abort = new();
        internal bool Open, Reset, TxFin, RxFin;
        internal int Credit = Window;
        static Channel<byte[]> Bounded() => Channel.CreateBounded<byte[]>(new BoundedChannelOptions(4)
        { SingleReader = true, AllowSynchronousContinuations = false });
    }

    internal static string PipeName(string instanceId, string runId) =>
        $"chrix-engine-relay-{Guid.ParseExact(instanceId, "N"):N}-{Guid.ParseExact(runId, "N"):N}";

    internal EngineRelayBroker(string instanceId, string runId, int daemonPid)
    {
        if (daemonPid < 0) throw new ArgumentOutOfRangeException(nameof(daemonPid));
        this.daemonPid = daemonPid;
        listener = Listen(PipeName(instanceId, runId));
        expiry = Expire();
    }

    internal bool ListenerActive => !listener.IsCompleted;
    internal int DaemonPid => Volatile.Read(ref daemonPid);
    internal void BindDaemon(int pid)
    {
        if (pid <= 0) throw new ArgumentOutOfRangeException(nameof(pid));
        lock (gate)
        {
            if (disposed) throw new IOException("Docker relay retired");
            if (daemonPid == pid) return;
            Volatile.Write(ref daemonPid, pid);
            // Old local streams are retired; keep the authenticated guest session.
            // Pull sends the old stream resets before reclaiming their bounded slots.
            foreach (var f in flows.Values) { f.Reset = true; f.Abort.Cancel(); }
        }
    }

    // The trusted lifecycle owner supplies exactly these bytes on stdin to the
    // guest relay --bootstrap-key-stdin and then closes stdin. Never put them
    // in argv or logs. A fork receives its own key after transport reset.
    internal byte[] CopyBootstrapKey()
    {
        lock (gate) { ObjectDisposedException.ThrowIf(disposed, this); return (byte[])runKey.Clone(); }
    }

    async Task Expire()
    {
        var ct = retired.Token;
        try
        {
            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1));
            while (await timer.WaitForNextTickAsync(ct)) lock (gate)
                if (!Live && session != 0)
                {
                    foreach (var (id, flow) in flows.ToArray()) Drop(id, flow);
                    session = 0;
                }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
    }

    internal bool Ready { get { lock (gate) return Live; } }
    bool Live => !disposed && session != 0 && Environment.TickCount64 - activity < 15000;

    byte[] Reply(Op op, uint id = 0, uint value = 0, byte[]? bytes = null)
    {
        var frame = new byte[Header + (bytes?.Length ?? 0)];
        frame[0] = (byte)op;
        BinaryPrimitives.WriteUInt64LittleEndian(frame.AsSpan(1), session);
        BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(9), id);
        BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(13), value);
        bytes?.CopyTo(frame, Header);
        return frame;
    }

    void Drop(uint id, Flow f)
    {
        flows.Remove(id);
        f.Abort.Cancel();
        f.Tx.Writer.TryComplete();
        f.Rx.Writer.TryComplete();
    }

    internal byte[] Exchange(byte[] frame)
    {
        if (frame.Length < Header || frame.Length > Header + Chunk) throw new IOException("Docker relay frame size");
        var s = BinaryPrimitives.ReadUInt64LittleEndian(frame.AsSpan(1));
        var id = BinaryPrimitives.ReadUInt32LittleEndian(frame.AsSpan(9));
        var n = BinaryPrimitives.ReadUInt32LittleEndian(frame.AsSpan(13));
        var type = (Op)frame[0];
        bool shape = type switch
        {
            Op.Data => n != 0 && frame.Length == Header + (long)n,
            Op.Hello => frame.Length == Header + KeyLength,
            _ => frame.Length == Header,
        };
        if (!shape) throw new IOException("Docker relay frame shape");
        lock (gate)
        {
            if (disposed) throw new IOException("Docker relay retired");
            if (type == Op.Hello && s == 0 && id == 0 && n == 1)
            {
                if (!CryptographicOperations.FixedTimeEquals(runKey, frame.AsSpan(Header)))
                    throw new IOException("Docker relay authentication failed");
                if (Live) throw new IOException("Docker relay already connected");
                foreach (var (i, f) in flows.ToArray()) Drop(i, f);
                session = BinaryPrimitives.ReadUInt64LittleEndian(Guid.NewGuid().ToByteArray()) | 1UL;
                next = cursor = 0;
                activity = Environment.TickCount64;
                return Reply(Op.Hello, value: 1);
            }
            if (!Live || s != session) throw new IOException("Docker relay generation mismatch");
            activity = Environment.TickCount64;
            if (type == Op.Pull && id == 0 && n == 0) return Pull();
            if (id == 0) throw new IOException("Docker relay invalid stream");
            if (!flows.TryGetValue(id, out var flow) || !flow.Open) return Reply(Op.Reset, id);
            if (flow.Reset || (type == Op.Reset && n == 0)) { Drop(id, flow); return Reply(Op.Reset, id); }
            switch (type)
            {
                case Op.Data when !flow.RxFin:
                    return Reply(flow.Rx.Writer.TryWrite(frame[Header..]) ? Op.Ack : Op.Wait, id);
                case Op.Fin when n == 0 && !flow.RxFin:
                    if (!flow.Rx.Writer.TryWrite([])) return Reply(Op.Wait, id);
                    flow.RxFin = true;
                    return Reply(Op.Ack, id);
                case Op.Credit when n > 0 && n <= Window - flow.Credit:
                    flow.Credit += (int)n;
                    return Reply(Op.Ack, id);
                default:
                    Drop(id, flow);
                    return Reply(Op.Reset, id);
            }
        }
    }

    byte[] Pull()
    {
        // A stalled consumer cannot prevent another Docker connection from
        // making progress. The snapshot is bounded by Limit.
        while (flows.Count > 0)
        {
            KeyValuePair<uint, Flow> match = default;
            foreach (var pair in flows)
            {
                var flow = pair.Value;
                if (!flow.Reset && flow.Open && (!flow.Tx.Reader.TryPeek(out var part) || part.Length > flow.Credit)) continue;
                if (match.Key == 0) match = pair;
                if (pair.Key > cursor) { match = pair; break; }
            }
            if (match.Key == 0) break;
            var (id, f) = match;
            cursor = id;
            if (f.Reset) { bool opened = f.Open; Drop(id, f); if (opened) return Reply(Op.Reset, id); continue; }
            if (!f.Open) { f.Open = true; return Reply(Op.Open, id, Window); }
            if (!f.Tx.Reader.TryRead(out var packet)) return Reply(Op.Wait);
            if (packet.Length == 0) { f.TxFin = true; return Reply(Op.Fin, id); }
            f.Credit -= packet.Length;
            return Reply(Op.Data, id, (uint)packet.Length, packet);
        }
        return Reply(Op.Wait);
    }

    async Task Listen(string name)
    {
        var live = new List<Task>();
        var stop = retired.Token;
        bool first = true;
        try
        {
            while (!stop.IsCancellationRequested)
            {
                live.RemoveAll(t => t.IsCompleted);
                if (live.Count >= Limit) { await Task.WhenAny(live).WaitAsync(stop); continue; }
                var pipe = EnginePipe.Create(name, Limit + 1, message: false, first);
                first = false;
                try { await pipe.WaitForConnectionAsync(stop); }
                catch { pipe.Dispose(); throw; }
                live.Add(Serve(pipe, stop));
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        finally { await Task.WhenAll(live); }
    }

    async Task Serve(NamedPipeServerStream pipe, CancellationToken stop)
    {
        using var conn = new EngineRelayStream(pipe);
        Flow f;
        uint id;
        lock (gate)
        {
            if (!Live || daemonPid == 0 || !EnginePipe.ClientPid(pipe, daemonPid) || flows.Count >= Limit || next == uint.MaxValue) return;
            id = ++next;
            flows.Add(id, f = new Flow());
        }
        using var life = CancellationTokenSource.CreateLinkedTokenSource(stop, f.Abort.Token);
        var token = life.Token;
        async Task Upload()
        {
            var buffer = new byte[Chunk];
            while (true)
            {
                int n = await conn.ReadAsync(buffer, token);
                await f.Tx.Writer.WriteAsync(buffer[..n], token);
                if (n == 0) break;
            }
        }
        async Task Download()
        {
            await foreach (var chunk in f.Rx.Reader.ReadAllAsync(token))
            {
                if (chunk.Length == 0) { await conn.FinishWriting(token); return; }
                await conn.WriteAsync(chunk, token);
            }
        }
        try
        {
            // A dead local peer that never wrote FIN is still observed by its
            // framed read. The cap bounds abandoned traffic even during reset.
            using var watch = EnginePipeWatch.Start(pipe, life);
            var tx = Upload(); var rx = Download();
            var done = await Task.WhenAny(tx, rx);
            if (!done.IsCompletedSuccessfully) life.Cancel();
            await Task.WhenAll(tx, rx);
            // The last local write may complete before the guest consumes the
            // final FIN. Keep its tombstone until it has taken FIN or reset.
            using var wait = CancellationTokenSource.CreateLinkedTokenSource(token);
            wait.CancelAfter(TimeSpan.FromSeconds(2));
            while (!wait.IsCancellationRequested)
            {
                lock (gate)
                    if (f.TxFin && f.Credit == Window) { Drop(id, f); return; }
                await Task.Delay(4, wait.Token);
            }
        }
        catch (Exception e) when (e is IOException or OperationCanceledException or ChannelClosedException or ObjectDisposedException) { }
        finally { lock (gate) if (flows.ContainsKey(id)) { f.Reset = true; if (!Live) Drop(id, f); } }
    }

    internal void Retire()
    {
        lock (gate)
        {
            if (disposed) return;
            disposed = true;
            CryptographicOperations.ZeroMemory(runKey);
            foreach (var (id, flow) in flows.ToArray()) Drop(id, flow);
            retired.Cancel();
        }
    }

    public async ValueTask DisposeAsync()
    {
        Retire();
        try { await Task.WhenAll(listener, expiry); }
        finally { retired.Dispose(); }
    }
}

// Private daemon↔broker pipe records only. 0 = write EOF, not read EOF;
// a physical disconnect (short header) is an error that cancels both halves.
internal sealed class EngineRelayStream(PipeStream pipe) : Stream
{
    int remaining;
    bool readFin, writeFin;
    readonly byte[] readHeader = new byte[4], writeHeader = new byte[4];
    internal static async Task<EngineRelayStream> Connect(string instanceId, string runId, int brokerPid, CancellationToken ct)
    {
        var pipe = new NamedPipeClientStream(".", EngineRelayBroker.PipeName(instanceId, runId), PipeDirection.InOut,
            PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        try
        {
            await pipe.ConnectAsync(2000, ct);
            if (brokerPid <= 0 || !GetNamedPipeServerProcessId(pipe.SafePipeHandle, out uint actual) || actual != (uint)brokerPid)
                throw new IOException("Docker relay broker identity mismatch");
            return new(pipe);
        }
        catch { pipe.Dispose(); throw; }
    }

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint pid);
    public override async ValueTask<int> ReadAsync(Memory<byte> b, CancellationToken ct = default)
    {
        if (readFin || b.IsEmpty) return 0;
        if (remaining == 0)
        {
            await pipe.ReadExactlyAsync(readHeader, ct);
            remaining = BinaryPrimitives.ReadInt32LittleEndian(readHeader);
            if (remaining is < 0 or > EngineRelayBroker.Chunk) throw new IOException("Docker relay record limit");
            if (remaining == 0) { readFin = true; return 0; }
        }
        int n = await pipe.ReadAsync(b[..Math.Min(b.Length, remaining)], ct);
        if (n == 0) throw new EndOfStreamException();
        remaining -= n;
        return n;
    }
    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> b, CancellationToken ct = default)
    {
        if (writeFin) throw new IOException("Docker relay already half-closed");
        while (!b.IsEmpty)
        {
            int n = Math.Min(b.Length, EngineRelayBroker.Chunk);
            BinaryPrimitives.WriteInt32LittleEndian(writeHeader, n);
            await pipe.WriteAsync(writeHeader, ct);
            await pipe.WriteAsync(b[..n], ct);
            b = b[n..];
        }
    }
    internal async Task FinishWriting(CancellationToken ct)
    {
        if (writeFin) return;
        writeFin = true;
        Array.Clear(writeHeader);
        await pipe.WriteAsync(writeHeader, ct);
    }
    protected override void Dispose(bool disposing) { if (disposing) pipe.Dispose(); base.Dispose(disposing); }
    public override bool CanRead => true;
    public override bool CanWrite => true;
    public override bool CanSeek => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override void Flush() { }
    public override int Read(byte[] b, int o, int n) => throw new NotSupportedException();
    public override void Write(byte[] b, int o, int n) => throw new NotSupportedException();
    public override long Seek(long o, SeekOrigin from) => throw new NotSupportedException();
    public override void SetLength(long n) => throw new NotSupportedException();
}

internal static class EnginePipe
{
    const uint AccessDuplex = 3, Overlapped = 0x40000000, FirstInstance = 0x00080000;
    const uint TypeMessage = 4, ReadMessage = 2, RejectRemoteClients = 8;
    [StructLayout(LayoutKind.Sequential)]
    struct SecurityAttributes { internal int Size; internal nint Descriptor; internal int Inherit; }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string sddl, uint revision, out nint descriptor, nint size);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    static extern SafePipeHandle CreateNamedPipeW(string path, uint access, uint mode, uint instances, uint outputBytes, uint inputBytes, uint timeout, ref SecurityAttributes security);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    static extern nint LocalFree(nint memory);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint pid);

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    static extern bool GetTokenInformation(SafeAccessTokenHandle token, int kind, out uint value, int size, out int returned);

    internal static string UserSid()
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        using var identity = WindowsIdentity.GetCurrent();
        return identity.User?.Value ?? throw new IOException("Windows SID unavailable");
    }
    internal static NamedPipeServerStream Create(string name, int count, bool message, bool first)
    {
        // Equivalent to CurrentUserOnly (owner and sole DACL entry are the
        // current user). Additionally reject remote NPFS connections in-kernel.
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        using var identity = WindowsIdentity.GetCurrent();
        string sid = identity.User?.Value ?? throw new IOException("Windows SID unavailable");
        if (!GetTokenInformation(identity.AccessToken, 20 /* TokenElevation */, out uint elevated, 4, out _))
            throw Win32("query pipe server token");
        // Elevated brokers must reject medium-integrity clients of the same
        // account, including on raw data, control, and warm pool endpoints.
        // Build the ML ACE natively: PipeSecurity drops mandatory labels.
        string label = elevated != 0 ? "S:(ML;;NWNRNX;;;HI)" : "";
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW($"O:{sid}D:P(A;;GA;;;{sid}){label}", 1, out nint d, 0))
            throw Win32("create Engine pipe ACL");
        try
        {
            var attrs = new SecurityAttributes { Size = Marshal.SizeOf<SecurityAttributes>(), Descriptor = d };
            var handle = CreateNamedPipeW(@"\\.\pipe\" + name, AccessDuplex | Overlapped | (first ? FirstInstance : 0),
                RejectRemoteClients | (message ? TypeMessage | ReadMessage : 0), (uint)count, 65536, 65536, 0, ref attrs);
            try
            {
                if (handle.IsInvalid) throw Win32("listen on Engine pipe");
                return new NamedPipeServerStream(PipeDirection.InOut, isAsync: true, isConnected: false, handle);
            }
            catch { handle.Dispose(); throw; }
        }
        finally { _ = LocalFree(d); }
    }
    static IOException Win32(string action) => new(action, new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error()));
    internal static int ClientPid(NamedPipeServerStream pipe) =>
        GetNamedPipeClientProcessId(pipe.SafePipeHandle, out uint pid) && pid <= int.MaxValue ? (int)pid : 0;
    internal static bool ClientPid(NamedPipeServerStream pipe, int expected) => expected > 0 && ClientPid(pipe) == expected;
}

internal static class EnginePipeWatch
{
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool PeekNamedPipe(SafePipeHandle pipe, nint buffer, uint size, nint read, nint available, nint left);

    internal static IDisposable Start(PipeStream pipe, CancellationTokenSource connection)
    {
        var wake = CancellationTokenSource.CreateLinkedTokenSource(connection.Token);
        var watch = Watch();
        return new WatchLease(wake, watch);
        async Task Watch()
        {
            try
            {
                using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1));
                while (await timer.WaitForNextTickAsync(wake.Token))
                    if (!PeekNamedPipe(pipe.SafePipeHandle, 0, 0, 0, 0, 0)) { connection.Cancel(); return; }
            }
            catch (Exception e) when (e is OperationCanceledException or ObjectDisposedException or InvalidOperationException) { }
        }
    }
    sealed class WatchLease(CancellationTokenSource cancel, Task task) : IDisposable
    {
        public void Dispose() { cancel.Cancel(); task.GetAwaiter().GetResult(); cancel.Dispose(); }
    }
}
