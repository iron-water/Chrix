// SPDX-License-Identifier: GPL-2.0-or-later
// F3.4 Controlled Host Compute / AI Inference Bridge over vsock port 4043 + ShmStore port 4042.
// Runs strictly inside the host Broker (zero GPU/NPU kernel drivers in guest, zero hardware/network
// capabilities in AppContainer Worker, zero unsafe C#). Default-deny: only explicitly authorized
// host 127.0.0.1:<port> loopback services can be reached by logical endpoint name; enforces strict
// concurrency, RPS rate, request/response byte, and timeout limits, with instant live revocation.
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Chrix.Product;

internal sealed record ComputeBridgeOptions(
    string[] Endpoints,
    int MaxConcurrency = HostComputeBridge.DefaultMaxConcurrency,
    int MaxRps = HostComputeBridge.DefaultMaxRps,
    int MaxRequestBytes = HostComputeBridge.DefaultMaxRequestBytes,
    int MaxResponseBytes = HostComputeBridge.DefaultMaxResponseBytes,
    int TimeoutSec = HostComputeBridge.DefaultTimeoutSec,
    bool EnableShm = true);

internal sealed record ComputeEndpointSpec(
    string Name,
    string Scheme,
    int HostPort,
    string PathPrefix,
    int GuestPort)
{
    internal string GuestSocket => $"/run/chrix-compute/{Name}.sock";
    internal string GuestBaseUrl => $"http://127.0.0.1:{GuestPort}{PathPrefix}";
    internal string HostTarget => $"127.0.0.1:{HostPort}";
}

internal sealed class HostComputeBridge : IDisposable
{
    internal const int MaxEndpoints = 8;
    internal const int DefaultMaxConcurrency = 4;
    internal const int MaxAllowedConcurrency = 16;
    internal const int DefaultMaxRps = 60;
    internal const int MaxAllowedRps = 1000;
    internal const int DefaultMaxRequestBytes = 4 * 1024 * 1024;
    internal const int MaxAllowedRequestBytes = 16 * 1024 * 1024;
    internal const int DefaultMaxResponseBytes = 16 * 1024 * 1024;
    internal const int MaxAllowedResponseBytes = 64 * 1024 * 1024;
    internal const int DefaultTimeoutSec = 60;
    internal const int MaxAllowedTimeoutSec = 300;
    internal const int MaxStreamChunkBytes = 49152;
    const int MaxStreamRxQueueBytes = 256 * 1024;
    const int MaxWaitMsPerRpc = 5;
    const int MaxHttpHeadInspectBytes = 8192;

    static readonly Regex NameRx = new("^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    static readonly Regex SafePathRx = new("^/(?!/)[!-~]{0,2047}$", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    static readonly Regex SafeHeaderValRx = new("^[\x20-\x7e]{1,256}$", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    sealed class StreamSession : IDisposable
    {
        internal required string HandleHex;
        internal required ComputeEndpointSpec Endpoint;
        internal required TcpClient Client;
        internal required NetworkStream NetStream;
        internal required CancellationTokenSource Cts;
        internal CancellationTokenRegistration CancelReg;
        internal readonly object RxLock = new();
        internal readonly Queue<byte[]> RxChunks = [];
        internal int RxQueuedBytes;
        internal bool RdEof;
        internal bool WrClosed;
        internal int ErrorCode;
        internal long TxTotal;
        internal long RxTotal;
        internal long LastActivityMs;
        internal readonly ManualResetEventSlim RxReady = new(false);
        internal readonly SemaphoreSlim RxSpace = new(1, 1);
        internal bool PrefixValidated;
        internal readonly MemoryStream PrefixBuf = new();
        int disposed;

        internal bool IsDisposed => Volatile.Read(ref disposed) != 0;
        internal bool TryMarkDisposed() => Interlocked.Exchange(ref disposed, 1) == 0;

        public void Dispose()
        {
            TryMarkDisposed();
            try { CancelReg.Dispose(); } catch { }
            try { Cts.Cancel(); } catch { }
            try { NetStream.Dispose(); } catch { }
            try { Client.Dispose(); } catch { }
            try { Cts.Dispose(); } catch { }
            try { RxReady.Set(); } catch { }
            PrefixBuf.Dispose();
        }
    }

    sealed class ShmJob : IDisposable
    {
        internal required string JobId;
        internal required CancellationTokenSource Cts;
        internal readonly ManualResetEventSlim Done = new(false);
        internal volatile bool Completed;
        internal byte[]? ResultJson;
        internal long CreatedMs;

        public void Dispose()
        {
            try { Cts.Cancel(); } catch { }
            try { Cts.Dispose(); } catch { }
            try { Done.Set(); } catch { }
        }
    }

    sealed record BridgeJsonReq(
        string? Op,
        string? Endpoint = null,
        string? Handle = null,
        string? JobId = null,
        int TimeoutSec = 0,
        int TimeoutMs = 0,
        int WaitMs = 0,
        string? Method = null,
        string? Path = null,
        string? ContentType = null,
        string? InRegion = null,
        int InOffset = 0,
        int InLength = 0,
        string? OutRegion = null,
        int OutOffset = 0,
        int OutMaxLength = 0,
        string? Meta = null);

    readonly Dictionary<string, ComputeEndpointSpec> endpoints;
    readonly ComputeEndpointSpec[] orderedEndpoints;
    readonly ShmStore? shm;
    readonly CancellationTokenSource revokeCts = new();
    readonly ConcurrentDictionary<string, StreamSession> streams = new(StringComparer.Ordinal);
    readonly ConcurrentDictionary<string, ShmJob> shmJobs = new(StringComparer.Ordinal);
    readonly SocketsHttpHandler httpHandler;
    readonly HttpClient httpClient;
    readonly object rateLock = new();
    readonly Queue<long> rateWindowMs = [];
    int activeSlots;
    volatile bool revoked;

    internal int MaxConcurrency { get; }
    internal int MaxRps { get; }
    internal int MaxRequestBytes { get; }
    internal int MaxResponseBytes { get; }
    internal int TimeoutSec { get; }
    internal bool Enabled => !revoked;
    internal bool Revoked => revoked;
    internal bool ShmEnabled => shm != null && shm.Enabled;
    internal ComputeEndpointSpec[] Endpoints => orderedEndpoints;

    long totalStreams, totalShmJobs, deniedCalls, timeoutCalls, totalTxBytes, totalRxBytes;
    internal long TotalStreams => Volatile.Read(ref totalStreams);
    internal long TotalShmJobs => Volatile.Read(ref totalShmJobs);
    internal long DeniedCalls => Volatile.Read(ref deniedCalls);
    internal long TimeoutCalls => Volatile.Read(ref timeoutCalls);
    internal long TotalTxBytes => Volatile.Read(ref totalTxBytes);
    internal long TotalRxBytes => Volatile.Read(ref totalRxBytes);

    internal static ComputeEndpointSpec[] ParseEndpoints(string[] specs)
    {
        if (specs == null || specs.Length == 0)
            throw new ArgumentException("compute bridge requires at least one explicit 127.0.0.1:<port> endpoint");
        if (specs.Length > MaxEndpoints)
            throw new ArgumentException($"compute bridge supports at most {MaxEndpoints} endpoints");

        var list = new List<ComputeEndpointSpec>(specs.Length);
        var seenNames = new HashSet<string>(StringComparer.Ordinal);
        var seenGuestPorts = new HashSet<int>();
        int nextAutoGuestPort = 18080;

        foreach (string raw in specs)
        {
            if (string.IsNullOrWhiteSpace(raw))
                throw new ArgumentException("empty compute bridge endpoint spec");
            string s = raw.Trim();
            if (s.Any(c => c < 0x20 || c == 0x7f || char.IsWhiteSpace(c)))
                throw new ArgumentException($"invalid characters in compute bridge spec '{raw}'");

            string name = "default";
            int eq = s.IndexOf('=');
            int schemeIdx = s.IndexOf("://", StringComparison.Ordinal);
            if (eq >= 0 && (schemeIdx < 0 || eq < schemeIdx))
            {
                name = s[..eq];
                s = s[(eq + 1)..];
            }
            if (!NameRx.IsMatch(name))
                throw new ArgumentException($"invalid compute bridge endpoint name '{name}'");
            if (!seenNames.Add(name))
                throw new ArgumentException($"duplicate compute bridge endpoint name '{name}'");

            int guestPort = 0;
            int at = s.LastIndexOf('@');
            if (at >= 0)
            {
                string gpStr = s[(at + 1)..];
                if (!int.TryParse(gpStr, NumberStyles.None, CultureInfo.InvariantCulture, out guestPort) || guestPort is < 1024 or > 65535)
                    throw new ArgumentException($"invalid compute bridge guest port '{gpStr}' (expected 1024..65535)");
                s = s[..at];
            }

            if (s.Contains("..", StringComparison.Ordinal) || s.Contains('\\'))
                throw new ArgumentException($"compute bridge target '{raw}' must not contain path traversal or backslashes");
            if (!s.Contains("://", StringComparison.Ordinal))
                s = "http://" + s;

            if (!Uri.TryCreate(s, UriKind.Absolute, out var uri))
                throw new ArgumentException($"invalid compute bridge target '{raw}'");

            string scheme = uri.Scheme.ToLowerInvariant();
            if (scheme is not ("http" or "tcp"))
                throw new ArgumentException($"unsupported compute bridge scheme '{scheme}' (expected http or tcp)");
            if (!string.IsNullOrEmpty(uri.UserInfo) || !string.IsNullOrEmpty(uri.Query) || !string.IsNullOrEmpty(uri.Fragment))
                throw new ArgumentException($"compute bridge target '{raw}' cannot include credentials, query, or fragment");

            // Strict fail-closed loopback literal check: NEVER allow 0.0.0.0, LAN IPs, external IPs, or hostnames.
            if (!string.Equals(uri.Host, "127.0.0.1", StringComparison.Ordinal))
                throw new ArgumentException($"compute bridge target '{raw}' rejected: only explicit 127.0.0.1:<port> host loopback endpoints are permitted");

            // Require an explicit port in the authority (never silently fall back to port 80).
            int port = uri.Port;
            if (port is < 1 or > 65535 || !s.Contains($":{port}", StringComparison.Ordinal))
                throw new ArgumentException($"compute bridge target '{raw}' must specify an explicit port 1..65535");

            string pathPrefix = uri.AbsolutePath;
            if (pathPrefix == "/") pathPrefix = "";
            if (!string.IsNullOrEmpty(pathPrefix))
            {
                if (scheme != "http")
                    throw new ArgumentException($"tcp compute bridge target '{raw}' cannot specify a URL path prefix");
                pathPrefix = pathPrefix.TrimEnd('/');
                if (!SafePathRx.IsMatch(pathPrefix) || pathPrefix.Contains("..", StringComparison.Ordinal) || pathPrefix.Contains('\\'))
                    throw new ArgumentException($"invalid compute bridge path prefix '{pathPrefix}'");
            }

            if (guestPort == 0)
            {
                while (seenGuestPorts.Contains(nextAutoGuestPort)) nextAutoGuestPort++;
                guestPort = nextAutoGuestPort++;
            }
            if (!seenGuestPorts.Add(guestPort))
                throw new ArgumentException($"duplicate compute bridge guest port {guestPort}");

            list.Add(new ComputeEndpointSpec(name, scheme, port, pathPrefix, guestPort));
        }
        return [.. list];
    }

    internal HostComputeBridge(ComputeBridgeOptions opts, ShmStore? shmStore)
    {
        if (opts.MaxConcurrency is < 1 or > MaxAllowedConcurrency)
            throw new ArgumentException($"compute max-concurrency must be 1..{MaxAllowedConcurrency}");
        if (opts.MaxRps is < 1 or > MaxAllowedRps)
            throw new ArgumentException($"compute max-rps must be 1..{MaxAllowedRps}");
        if (opts.MaxRequestBytes is < 1024 or > MaxAllowedRequestBytes)
            throw new ArgumentException($"compute max-request-bytes must be 1024..{MaxAllowedRequestBytes}");
        if (opts.MaxResponseBytes is < 1024 or > MaxAllowedResponseBytes)
            throw new ArgumentException($"compute max-response-bytes must be 1024..{MaxAllowedResponseBytes}");
        if (opts.TimeoutSec is < 1 or > MaxAllowedTimeoutSec)
            throw new ArgumentException($"compute timeout must be 1..{MaxAllowedTimeoutSec} s");

        orderedEndpoints = ParseEndpoints(opts.Endpoints);
        endpoints = new Dictionary<string, ComputeEndpointSpec>(StringComparer.Ordinal);
        foreach (var ep in orderedEndpoints) endpoints[ep.Name] = ep;

        MaxConcurrency = opts.MaxConcurrency;
        MaxRps = opts.MaxRps;
        MaxRequestBytes = opts.MaxRequestBytes;
        MaxResponseBytes = opts.MaxResponseBytes;
        TimeoutSec = opts.TimeoutSec;
        shm = shmStore;

        httpHandler = new SocketsHttpHandler
        {
            UseProxy = false,
            AllowAutoRedirect = false,
            UseCookies = false,
            AutomaticDecompression = DecompressionMethods.None,
            ConnectTimeout = TimeSpan.FromSeconds(Math.Min(TimeoutSec, 10)),
            PooledConnectionLifetime = TimeSpan.FromSeconds(30),
        };
        httpClient = new HttpClient(httpHandler) { Timeout = Timeout.InfiniteTimeSpan };
    }

    internal byte[] StatusJsonBytes() => JsonSerializer.SerializeToUtf8Bytes(new
    {
        enabled = !revoked,
        revoked,
        shmEnabled = ShmEnabled,
        endpoints = orderedEndpoints.Select(e => new
        {
            name = e.Name,
            scheme = e.Scheme,
            hostTarget = e.HostTarget,
            pathPrefix = e.PathPrefix,
            guestPort = e.GuestPort,
            guestSocket = e.GuestSocket,
            guestBaseUrl = e.GuestBaseUrl,
        }).ToArray(),
        limits = new
        {
            maxConcurrency = MaxConcurrency,
            maxRps = MaxRps,
            maxRequestBytes = MaxRequestBytes,
            maxResponseBytes = MaxResponseBytes,
            timeoutSec = TimeoutSec,
        },
        metrics = new
        {
            activeStreams = streams.Count,
            activeShmJobs = shmJobs.Count,
            totalStreams = TotalStreams,
            totalShmJobs = TotalShmJobs,
            deniedCalls = DeniedCalls,
            timeoutCalls = TimeoutCalls,
            bytesTx = TotalTxBytes,
            bytesRx = TotalRxBytes,
        },
    }, Workspace.Json);

    internal void Revoke()
    {
        if (revoked) return;
        revoked = true;
        try { revokeCts.Cancel(); } catch { }
        foreach (var kv in streams)
            if (streams.TryRemove(kv.Key, out var s))
                CloseStreamInternal(s);
        foreach (var kv in shmJobs)
            if (shmJobs.TryRemove(kv.Key, out var j))
                j.Dispose();
    }

    bool TryConsumeRateToken()
    {
        long now = Environment.TickCount64;
        lock (rateLock)
        {
            while (rateWindowMs.Count > 0 && now - rateWindowMs.Peek() >= 1000L)
                rateWindowMs.Dequeue();
            if (rateWindowMs.Count >= MaxRps) return false;
            rateWindowMs.Enqueue(now);
            return true;
        }
    }

    bool TryAcquireSlot()
    {
        while (true)
        {
            int cur = Volatile.Read(ref activeSlots);
            if (cur >= MaxConcurrency) return false;
            if (Interlocked.CompareExchange(ref activeSlots, cur + 1, cur) == cur) return true;
        }
    }

    void ReleaseSlot() => Interlocked.Decrement(ref activeSlots);

    void ReapIdleResources()
    {
        long now = Environment.TickCount64;
        long leaseMs = Math.Clamp(TimeoutSec * 1000L, 5000L, 120000L);
        foreach (var kv in streams)
        {
            if (now - Volatile.Read(ref kv.Value.LastActivityMs) > leaseMs && streams.TryRemove(kv.Key, out var s))
                CloseStreamInternal(s);
        }
        foreach (var kv in shmJobs)
        {
            if (kv.Value.Completed && now - kv.Value.CreatedMs > 60000L && shmJobs.TryRemove(kv.Key, out var j))
                j.Dispose();
        }
    }

    void CloseStreamInternal(StreamSession s)
    {
        if (s.TryMarkDisposed())
        {
            ReleaseSlot();
            s.Dispose();
        }
    }

    static byte[] OkJson(object payload) => JsonSerializer.SerializeToUtf8Bytes(payload);
    static byte[] ErrJson(int errno, string error) => JsonSerializer.SerializeToUtf8Bytes(new { ok = false, errno, error });

    static byte[] BinaryIoReply(int accepted, uint flags, int errno, ReadOnlySpan<byte> data)
    {
        byte[] r = new byte[16 + data.Length];
        r[0] = (byte)'C'; r[1] = (byte)'B'; r[2] = (byte)'I'; r[3] = (byte)'O';
        BinaryPrimitives.WriteInt32LittleEndian(r.AsSpan(4), accepted);
        BinaryPrimitives.WriteUInt32LittleEndian(r.AsSpan(8), flags);
        BinaryPrimitives.WriteInt32LittleEndian(r.AsSpan(12), errno);
        if (!data.IsEmpty) data.CopyTo(r.AsSpan(16));
        return r;
    }

    // Called by ResourceSession on vsock port 4043 (RPC op 17). Strictly non-blocking / <= 5 ms wait.
    internal byte[] DispatchGuest(byte[] frame)
    {
        ReapIdleResources();
        if (revoked)
        {
            Interlocked.Increment(ref deniedCalls);
            return frame.Length >= 4 && frame[0] == 'C' && frame[1] == 'B' && frame[2] == 'I' && frame[3] == 'O'
                ? BinaryIoReply(0, 3u, 13, ReadOnlySpan<byte>.Empty)
                : ErrJson(13, "compute bridge revoked");
        }
        if (frame.Length < 2 || frame.Length > 256 * 1024)
        {
            Interlocked.Increment(ref deniedCalls);
            return ErrJson(22, "invalid compute bridge frame length");
        }

        if (frame.Length >= 4 && frame[0] == 'C' && frame[1] == 'B' && frame[2] == 'I' && frame[3] == 'O')
            return HandleBinaryIo(frame);

        BridgeJsonReq? req;
        try { req = JsonSerializer.Deserialize<BridgeJsonReq>(frame, new JsonSerializerOptions { PropertyNameCaseInsensitive = true }); }
        catch (JsonException) { Interlocked.Increment(ref deniedCalls); return ErrJson(22, "malformed compute bridge JSON"); }
        if (req == null || string.IsNullOrEmpty(req.Op))
        {
            Interlocked.Increment(ref deniedCalls);
            return ErrJson(22, "missing compute bridge op");
        }

        return req.Op switch
        {
            "list" => HandleList(),
            "open" => HandleOpen(req),
            "close" => HandleClose(req),
            "shm-invoke" => HandleShmInvoke(req),
            "shm-poll" => HandleShmPoll(req),
            _ => Deny(22, "unknown compute bridge op: " + req.Op),
        };
    }

    byte[] Deny(int errno, string error)
    {
        Interlocked.Increment(ref deniedCalls);
        return ErrJson(errno, error);
    }

    byte[] HandleList() => OkJson(new
    {
        ok = true,
        shmEnabled = ShmEnabled,
        endpoints = orderedEndpoints.Select(e => new
        {
            name = e.Name,
            scheme = e.Scheme,
            pathPrefix = e.PathPrefix,
            guestPort = e.GuestPort,
            guestSocket = e.GuestSocket,
            guestBaseUrl = e.GuestBaseUrl,
        }).ToArray(),
        limits = new
        {
            maxConcurrency = MaxConcurrency,
            maxRps = MaxRps,
            maxRequestBytes = MaxRequestBytes,
            maxResponseBytes = MaxResponseBytes,
            timeoutSec = TimeoutSec,
        },
    });

    byte[] HandleOpen(BridgeJsonReq req)
    {
        string epName = string.IsNullOrEmpty(req.Endpoint) ? "default" : req.Endpoint;
        if (!NameRx.IsMatch(epName) || !endpoints.TryGetValue(epName, out var ep))
            return Deny(13, $"compute endpoint '{epName}' is not authorized");
        if (!TryConsumeRateToken())
            return Deny(11, "compute bridge rate limit exceeded");
        if (!TryAcquireSlot())
            return Deny(16, "compute bridge concurrency limit reached");

        int effTimeout = req.TimeoutSec > 0 ? Math.Min(req.TimeoutSec, TimeoutSec) : TimeoutSec;
        TcpClient? client = null;
        CancellationTokenSource? cts = null;
        try
        {
            client = new TcpClient(AddressFamily.InterNetwork) { NoDelay = true, SendTimeout = Math.Min(effTimeout * 1000, 5000) };
            cts = CancellationTokenSource.CreateLinkedTokenSource(revokeCts.Token);
            cts.CancelAfter(TimeSpan.FromSeconds(effTimeout));

            using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(cts.Token);
            connectCts.CancelAfter(TimeSpan.FromSeconds(Math.Min(effTimeout, 5)));
            // Strictly connect ONLY to IPAddress.Loopback (127.0.0.1) and the pre-authorized HostPort.
            client.ConnectAsync(IPAddress.Loopback, ep.HostPort, connectCts.Token).AsTask().GetAwaiter().GetResult();

            Span<byte> idBytes = stackalloc byte[16];
            RandomNumberGenerator.Fill(idBytes);
            string handleHex = Convert.ToHexStringLower(idBytes);
            var session = new StreamSession
            {
                HandleHex = handleHex,
                Endpoint = ep,
                Client = client,
                NetStream = client.GetStream(),
                Cts = cts,
                LastActivityMs = Environment.TickCount64,
                PrefixValidated = string.IsNullOrEmpty(ep.PathPrefix),
            };
            session.CancelReg = cts.Token.Register(() => { try { session.Client.Close(); } catch { } });
            streams[handleHex] = session;
            Interlocked.Increment(ref totalStreams);
            _ = Task.Run(() => PumpStreamRxAsync(session));
            return OkJson(new
            {
                ok = true,
                handle = handleHex,
                endpoint = ep.Name,
                maxChunk = MaxStreamChunkBytes,
                timeoutSec = effTimeout,
            });
        }
        catch (Exception ex) when (ex is SocketException or OperationCanceledException or IOException)
        {
            try { client?.Dispose(); } catch { }
            try { cts?.Dispose(); } catch { }
            ReleaseSlot();
            if (revoked) return Deny(13, "compute bridge revoked");
            if (ex is OperationCanceledException)
            {
                Interlocked.Increment(ref timeoutCalls);
                return ErrJson(110, "compute bridge connect timed out");
            }
            return ErrJson(111, "authorized host compute endpoint refused connection");
        }
    }

    async Task PumpStreamRxAsync(StreamSession s)
    {
        byte[] buf = new byte[16384];
        try
        {
            while (!s.Cts.IsCancellationRequested)
            {
                while (true)
                {
                    int queued;
                    lock (s.RxLock) queued = s.RxQueuedBytes;
                    if (queued < MaxStreamRxQueueBytes) break;
                    await s.RxSpace.WaitAsync(100, s.Cts.Token).ConfigureAwait(false);
                }

                int n = await s.NetStream.ReadAsync(buf.AsMemory(0, buf.Length), s.Cts.Token).ConfigureAwait(false);
                if (n <= 0)
                {
                    lock (s.RxLock) { s.RdEof = true; s.RxReady.Set(); }
                    return;
                }

                long nextRx = Interlocked.Add(ref s.RxTotal, n);
                Interlocked.Add(ref totalRxBytes, n);
                if (nextRx > MaxResponseBytes)
                {
                    Interlocked.Increment(ref deniedCalls);
                    lock (s.RxLock)
                    {
                        s.ErrorCode = 90; // EMSGSIZE
                        s.RdEof = true;
                        s.WrClosed = true;
                        s.RxReady.Set();
                    }
                    try { s.Cts.Cancel(); } catch { }
                    return;
                }

                byte[] copy = new byte[n];
                Buffer.BlockCopy(buf, 0, copy, 0, n);
                lock (s.RxLock)
                {
                    s.RxChunks.Enqueue(copy);
                    s.RxQueuedBytes += n;
                    s.RxReady.Set();
                }
            }
        }
        catch (OperationCanceledException)
        {
            if (s.IsDisposed && !revoked) return;
            int err = revoked ? 13 : 110;
            if (!revoked) Interlocked.Increment(ref timeoutCalls);
            lock (s.RxLock)
            {
                if (s.ErrorCode == 0) s.ErrorCode = err;
                s.RdEof = true;
                s.WrClosed = true;
                s.RxReady.Set();
            }
        }
        catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException)
        {
            int err = revoked ? 13 : 104;
            lock (s.RxLock)
            {
                if (!s.RdEof && s.ErrorCode == 0) s.ErrorCode = err;
                s.RdEof = true;
                s.RxReady.Set();
            }
        }
    }

    byte[] HandleClose(BridgeJsonReq req)
    {
        if (string.IsNullOrEmpty(req.Handle) || !streams.TryRemove(req.Handle, out var s))
            return ErrJson(2, "unknown compute stream handle");
        CloseStreamInternal(s);
        return OkJson(new { ok = true, closed = true });
    }

    bool TryValidateHttpPathPrefix(StreamSession s, ReadOnlySpan<byte> incoming, out byte[]? toFlush, out int denyErrno)
    {
        toFlush = null;
        denyErrno = 0;
        if (s.PrefixValidated) return true;
        if (s.PrefixBuf.Length + incoming.Length > MaxHttpHeadInspectBytes)
        {
            denyErrno = 90;
            return false;
        }
        s.PrefixBuf.Write(incoming);
        byte[] buf = s.PrefixBuf.GetBuffer();
        int len = (int)s.PrefixBuf.Length;
        int crlf = buf.AsSpan(0, len).IndexOf("\r\n"u8);
        if (crlf < 0) return true; // Wait for complete request line before flushing to host

        string line = Encoding.Latin1.GetString(buf, 0, crlf);
        string[] parts = line.Split(' ');
        if (parts.Length != 3 || !parts[2].StartsWith("HTTP/1.", StringComparison.Ordinal))
        {
            denyErrno = 22;
            return false;
        }
        string target = parts[1];
        int q = target.IndexOf('?');
        string pathOnly = q >= 0 ? target[..q] : target;
        if (!SafePathRx.IsMatch(pathOnly) || pathOnly.Contains("..", StringComparison.Ordinal) || pathOnly.Contains('\\'))
        {
            denyErrno = 13;
            return false;
        }
        string pref = s.Endpoint.PathPrefix;
        bool allowed = pathOnly.Equals(pref, StringComparison.Ordinal) || pathOnly.StartsWith(pref + "/", StringComparison.Ordinal);
        if (!allowed)
        {
            denyErrno = 13;
            return false;
        }

        // Wait for end of HTTP headers so we can force Connection: close and prevent keep-alive prefix bypass.
        int hdrEnd = buf.AsSpan(0, len).IndexOf("\r\n\r\n"u8);
        if (hdrEnd < 0) return true;

        string headerText = Encoding.Latin1.GetString(buf, 0, hdrEnd);
        string[] lines = headerText.Split("\r\n");
        var sb = new StringBuilder(headerText.Length + 32);
        sb.Append(lines[0]).Append("\r\n");
        for (int i = 1; i < lines.Length; i++)
        {
            if (lines[i].StartsWith("Connection:", StringComparison.OrdinalIgnoreCase) ||
                lines[i].StartsWith("Proxy-Connection:", StringComparison.OrdinalIgnoreCase))
                continue;
            sb.Append(lines[i]).Append("\r\n");
        }
        sb.Append("Connection: close\r\n\r\n");
        byte[] rewrittenHead = Encoding.Latin1.GetBytes(sb.ToString());
        int bodyOff = hdrEnd + 4;
        int bodyLen = len - bodyOff;
        byte[] combined = new byte[rewrittenHead.Length + bodyLen];
        Buffer.BlockCopy(rewrittenHead, 0, combined, 0, rewrittenHead.Length);
        if (bodyLen > 0) Buffer.BlockCopy(buf, bodyOff, combined, rewrittenHead.Length, bodyLen);

        s.PrefixValidated = true;
        toFlush = combined;
        s.PrefixBuf.SetLength(0);
        return true;
    }

    byte[] HandleBinaryIo(byte[] frame)
    {
        if (frame.Length < 32) return BinaryIoReply(0, 3u, 22, ReadOnlySpan<byte>.Empty);
        string handleHex = Convert.ToHexStringLower(frame.AsSpan(4, 16));
        uint inFlags = BinaryPrimitives.ReadUInt32LittleEndian(frame.AsSpan(20));
        uint waitMs = BinaryPrimitives.ReadUInt32LittleEndian(frame.AsSpan(24));
        uint maxRead = BinaryPrimitives.ReadUInt32LittleEndian(frame.AsSpan(28));
        if ((inFlags & ~1u) != 0 || maxRead > MaxStreamChunkBytes || frame.Length - 32 > MaxStreamChunkBytes)
            return BinaryIoReply(0, 3u, 22, ReadOnlySpan<byte>.Empty);

        if (!streams.TryGetValue(handleHex, out var s))
            return BinaryIoReply(0, 3u, 2, ReadOnlySpan<byte>.Empty);

        Volatile.Write(ref s.LastActivityMs, Environment.TickCount64);
        int writeLen = frame.Length - 32;
        int accepted = 0;
        int errCode = 0;

        if (writeLen > 0 && !s.WrClosed)
        {
            long nextTx = Interlocked.Add(ref s.TxTotal, writeLen);
            if (nextTx > MaxRequestBytes)
            {
                Interlocked.Increment(ref deniedCalls);
                errCode = 90; // EMSGSIZE
                s.WrClosed = true;
                lock (s.RxLock) { s.ErrorCode = 90; s.RdEof = true; }
                if (streams.TryRemove(handleHex, out var gone)) CloseStreamInternal(gone);
                return BinaryIoReply(0, 3u, 90, ReadOnlySpan<byte>.Empty);
            }

            if (!s.PrefixValidated)
            {
                if (!TryValidateHttpPathPrefix(s, frame.AsSpan(32, writeLen), out var flushed, out int denyErr))
                {
                    Interlocked.Increment(ref deniedCalls);
                    if (streams.TryRemove(handleHex, out var gone)) CloseStreamInternal(gone);
                    return BinaryIoReply(0, 3u, denyErr, ReadOnlySpan<byte>.Empty);
                }
                accepted = writeLen;
                if (flushed != null)
                {
                    try
                    {
                        s.NetStream.Write(flushed, 0, flushed.Length);
                        s.NetStream.Flush();
                        Interlocked.Add(ref totalTxBytes, flushed.Length);
                    }
                    catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException)
                    {
                        s.WrClosed = true;
                        errCode = revoked ? 13 : 32;
                    }
                }
            }
            else
            {
                try
                {
                    s.NetStream.Write(frame, 32, writeLen);
                    s.NetStream.Flush();
                    accepted = writeLen;
                    Interlocked.Add(ref totalTxBytes, writeLen);
                }
                catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException)
                {
                    s.WrClosed = true;
                    errCode = revoked ? 13 : (s.Cts.IsCancellationRequested ? 110 : 32);
                }
            }
        }

        if ((inFlags & 1u) != 0 && !s.WrClosed)
        {
            try { s.Client.Client.Shutdown(SocketShutdown.Send); } catch { }
            s.WrClosed = true;
        }

        int boundedWait = (int)Math.Min(waitMs, (uint)MaxWaitMsPerRpc);
        bool needWait;
        lock (s.RxLock) needWait = s.RxChunks.Count == 0 && !s.RdEof && maxRead > 0;
        if (needWait && boundedWait > 0)
        {
            try { s.RxReady.Wait(boundedWait); } catch (ObjectDisposedException) { }
        }

        byte[] outBuf = [];
        bool rdEof;
        bool wrClosed = s.WrClosed;
        lock (s.RxLock)
        {
            if (errCode == 0) errCode = s.ErrorCode;
            if (maxRead > 0 && s.RxChunks.Count > 0)
            {
                using var ms = new MemoryStream((int)Math.Min(s.RxQueuedBytes, maxRead));
                while (s.RxChunks.Count > 0 && ms.Length < maxRead)
                {
                    var head = s.RxChunks.Peek();
                    int room = (int)maxRead - (int)ms.Length;
                    if (head.Length <= room)
                    {
                        ms.Write(head, 0, head.Length);
                        s.RxChunks.Dequeue();
                        s.RxQueuedBytes -= head.Length;
                    }
                    else
                    {
                        ms.Write(head, 0, room);
                        byte[] rem = new byte[head.Length - room];
                        Buffer.BlockCopy(head, room, rem, 0, rem.Length);
                        // Replace head with remainder by rebuilding small queue in-place.
                        s.RxChunks.Dequeue();
                        var rest = s.RxChunks.ToArray();
                        s.RxChunks.Clear();
                        s.RxChunks.Enqueue(rem);
                        foreach (var item in rest) s.RxChunks.Enqueue(item);
                        s.RxQueuedBytes -= room;
                    }
                }
                outBuf = ms.ToArray();
                if (s.RxQueuedBytes < MaxStreamRxQueueBytes && s.RxSpace.CurrentCount == 0)
                    try { s.RxSpace.Release(); } catch { }
            }
            rdEof = (s.RdEof || s.IsDisposed || revoked) && s.RxChunks.Count == 0;
            if (!rdEof && !s.IsDisposed && !revoked && s.RxChunks.Count == 0) s.RxReady.Reset();
        }

        uint outFlags = (rdEof ? 1u : 0u) | (wrClosed ? 2u : 0u);
        if (rdEof && (wrClosed || errCode != 0))
        {
            if (streams.TryRemove(handleHex, out var done)) CloseStreamInternal(done);
        }
        return BinaryIoReply(accepted, outFlags, errCode, outBuf);
    }

    byte[] HandleShmInvoke(BridgeJsonReq req)
    {
        if (shm == null || !shm.Enabled)
            return Deny(13, "shm not enabled or revoked");
        string epName = string.IsNullOrEmpty(req.Endpoint) ? "default" : req.Endpoint;
        if (!NameRx.IsMatch(epName) || !endpoints.TryGetValue(epName, out var ep))
            return Deny(13, $"compute endpoint '{epName}' is not authorized");
        if (ep.Scheme != "http")
            return Deny(22, $"shm-invoke requires an http compute endpoint (got {ep.Scheme})");
        if (!TryConsumeRateToken())
            return Deny(11, "compute bridge rate limit exceeded");

        string method = string.IsNullOrEmpty(req.Method) ? "POST" : req.Method.ToUpperInvariant();
        if (method is not ("POST" or "PUT" or "GET"))
            return Deny(22, "unsupported shm-invoke HTTP method: " + method);

        string path = string.IsNullOrEmpty(req.Path) ? (string.IsNullOrEmpty(ep.PathPrefix) ? "/" : ep.PathPrefix) : req.Path;
        int qIdx = path.IndexOf('?');
        string pathOnly = qIdx >= 0 ? path[..qIdx] : path;
        if (!SafePathRx.IsMatch(pathOnly) || pathOnly.Contains("..", StringComparison.Ordinal) || pathOnly.Contains('\\'))
            return Deny(22, "invalid shm-invoke path");
        if (!string.IsNullOrEmpty(ep.PathPrefix) && !pathOnly.Equals(ep.PathPrefix, StringComparison.Ordinal) && !pathOnly.StartsWith(ep.PathPrefix + "/", StringComparison.Ordinal))
            return Deny(13, $"shm-invoke path '{pathOnly}' outside authorized prefix '{ep.PathPrefix}'");

        if (string.IsNullOrEmpty(req.InRegion) || string.IsNullOrEmpty(req.OutRegion))
            return Deny(22, "shm-invoke requires inRegion and outRegion");
        if (req.InLength < 0 || req.InLength > MaxRequestBytes)
            return Deny(90, "shm-invoke input exceeds maxRequestBytes");
        int maxOut = Math.Min(MaxResponseBytes, ShmStore.MaxRegionBytes);
        if (req.OutMaxLength <= 0 || req.OutMaxLength > maxOut)
            return Deny(90, $"shm-invoke outMaxLength must be 1..{maxOut}");

        string contentType = string.IsNullOrEmpty(req.ContentType) ? "application/octet-stream" : req.ContentType;
        if (!SafeHeaderValRx.IsMatch(contentType))
            return Deny(22, "invalid contentType");
        if (req.Meta != null && !SafeHeaderValRx.IsMatch(req.Meta))
            return Deny(22, "invalid meta header");

        if (!shm.TryReadSlice(req.InRegion, req.InOffset, req.InLength, out byte[] inBytes, out int rdErr, out string rdMsg))
            return Deny(rdErr, rdMsg);
        if (!shm.ValidateSlice(req.OutRegion, req.OutOffset, req.OutMaxLength, requireGuestWritable: true, out int outErr, out string outMsg))
            return Deny(outErr, outMsg);

        if (!TryAcquireSlot())
            return Deny(16, "compute bridge concurrency limit reached");

        int effTimeoutMs = req.TimeoutMs > 0
            ? Math.Clamp(req.TimeoutMs, 100, TimeoutSec * 1000)
            : (req.TimeoutSec > 0 ? Math.Clamp(req.TimeoutSec * 1000, 100, TimeoutSec * 1000) : TimeoutSec * 1000);

        Span<byte> jid = stackalloc byte[16];
        RandomNumberGenerator.Fill(jid);
        string jobId = Convert.ToHexStringLower(jid);
        var cts = CancellationTokenSource.CreateLinkedTokenSource(revokeCts.Token);
        cts.CancelAfter(effTimeoutMs);
        var job = new ShmJob { JobId = jobId, Cts = cts, CreatedMs = Environment.TickCount64 };
        shmJobs[jobId] = job;
        Interlocked.Increment(ref totalShmJobs);

        string outRegion = req.OutRegion;
        int outOffset = req.OutOffset;
        int outMaxLen = req.OutMaxLength;
        string? meta = req.Meta;
        _ = Task.Run(() => RunShmInvokeAsync(job, ep, method, path, contentType, meta, inBytes, outRegion, outOffset, outMaxLen));
        return OkJson(new { ok = true, jobId, inLength = inBytes.Length, outMaxLength = outMaxLen });
    }

    async Task RunShmInvokeAsync(
        ShmJob job, ComputeEndpointSpec ep, string method, string path, string contentType, string? meta,
        byte[] inBytes, string outRegion, int outOffset, int outMaxLen)
    {
        try
        {
            using var msg = new HttpRequestMessage(new HttpMethod(method), $"http://127.0.0.1:{ep.HostPort}{path}");
            if (method != "GET")
            {
                var content = new ByteArrayContent(inBytes);
                content.Headers.ContentType = MediaTypeHeaderValue.Parse(contentType);
                msg.Content = content;
            }
            msg.Headers.TryAddWithoutValidation("X-Chrix-Compute-Transport", "shm");
            msg.Headers.TryAddWithoutValidation("X-Chrix-Compute-Endpoint", ep.Name);
            if (!string.IsNullOrEmpty(meta))
                msg.Headers.TryAddWithoutValidation("X-Chrix-Compute-Meta", meta);
            Interlocked.Add(ref totalTxBytes, inBytes.Length);

            using var resp = await httpClient.SendAsync(msg, HttpCompletionOption.ResponseHeadersRead, job.Cts.Token).ConfigureAwait(false);
            using var stream = await resp.Content.ReadAsStreamAsync(job.Cts.Token).ConfigureAwait(false);
            using var ms = new MemoryStream(Math.Min(outMaxLen, 65536));
            byte[] buf = new byte[32768];
            while (true)
            {
                int n = await stream.ReadAsync(buf.AsMemory(0, buf.Length), job.Cts.Token).ConfigureAwait(false);
                if (n <= 0) break;
                if (ms.Length + n > outMaxLen)
                {
                    Interlocked.Increment(ref deniedCalls);
                    job.ResultJson = JsonSerializer.SerializeToUtf8Bytes(new { ok = false, done = true, errno = 90, error = "shm-invoke response exceeds outMaxLength/maxResponseBytes" });
                    return;
                }
                ms.Write(buf, 0, n);
            }

            byte[] outBytes = ms.ToArray();
            Interlocked.Add(ref totalRxBytes, outBytes.Length);
            if (revoked || shm == null || !shm.Enabled)
            {
                Interlocked.Increment(ref deniedCalls);
                job.ResultJson = JsonSerializer.SerializeToUtf8Bytes(new { ok = false, done = true, errno = 13, error = "compute bridge or shm revoked" });
                return;
            }
            if (!shm.TryWriteSlice(outRegion, outOffset, outBytes, out long gen, out int wrErr, out string wrMsg))
            {
                Interlocked.Increment(ref deniedCalls);
                job.ResultJson = JsonSerializer.SerializeToUtf8Bytes(new { ok = false, done = true, errno = wrErr, error = wrMsg });
                return;
            }

            string respCt = resp.Content.Headers.ContentType?.ToString() ?? "application/octet-stream";
            job.ResultJson = JsonSerializer.SerializeToUtf8Bytes(new
            {
                ok = true,
                done = true,
                status = (int)resp.StatusCode,
                outRegion,
                outOffset,
                outLength = outBytes.Length,
                outGeneration = gen,
                contentType = respCt,
            });
        }
        catch (OperationCanceledException)
        {
            if (revoked)
            {
                Interlocked.Increment(ref deniedCalls);
                job.ResultJson = JsonSerializer.SerializeToUtf8Bytes(new { ok = false, done = true, errno = 13, error = "compute bridge revoked" });
            }
            else
            {
                Interlocked.Increment(ref timeoutCalls);
                job.ResultJson = JsonSerializer.SerializeToUtf8Bytes(new { ok = false, done = true, errno = 110, error = "compute bridge shm-invoke timed out" });
            }
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or SocketException or FormatException)
        {
            job.ResultJson = JsonSerializer.SerializeToUtf8Bytes(new { ok = false, done = true, errno = 111, error = "host compute endpoint request failed: " + ex.Message });
        }
        finally
        {
            job.Completed = true;
            try { job.Done.Set(); } catch (ObjectDisposedException) { }
            ReleaseSlot();
        }
    }

    byte[] HandleShmPoll(BridgeJsonReq req)
    {
        if (string.IsNullOrEmpty(req.JobId) || !shmJobs.TryGetValue(req.JobId, out var job))
            return ErrJson(2, "unknown shm-invoke jobId");
        int w = Math.Clamp(req.WaitMs, 0, MaxWaitMsPerRpc);
        if (!job.Completed && w > 0)
        {
            try { job.Done.Wait(w); } catch (ObjectDisposedException) { }
        }
        if (!job.Completed)
            return OkJson(new { ok = true, done = false, jobId = job.JobId });
        if (shmJobs.TryRemove(job.JobId, out var doneJob))
        {
            byte[] res = doneJob.ResultJson ?? ErrJson(5, "empty shm-invoke result");
            doneJob.Dispose();
            return res;
        }
        return ErrJson(2, "shm-invoke job already collected");
    }

    public void Dispose()
    {
        Revoke();
        try { httpClient.Dispose(); } catch { }
        try { httpHandler.Dispose(); } catch { }
        try { revokeCts.Dispose(); } catch { }
    }
}
