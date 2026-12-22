// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Chrix.Product;

internal sealed class IsolatedFault(int status, string message) : Exception(message)
{
    internal int Status { get; } = status;
    internal static IsolatedFault Bad(string text = "invalid Docker request") => new(400, text);
    internal static IsolatedFault Missing(string resource) => new(404, $"no such {resource}");
    internal static IsolatedFault Unsupported(string text = "unsupported Docker operation") => new(501, text);
    internal static IsolatedFault Unavailable(string text = "isolated guest backend unavailable") => new(503, text);
}

// One bounded read buffer survives keepalive and the handoff to a hijacked connection.
internal sealed class IsolatedWire(Stream stream)
{
    internal const string Raw = "application/vnd.docker.raw-stream", Mux = "application/vnd.docker.multiplexed-stream";
    static readonly byte[] CrLf = "\r\n"u8.ToArray();
    readonly byte[] buffer = new byte[8192];
    int position, end;
    bool inputEnded;
    internal bool Committed { get; private set; }
    internal bool Closed { get; private set; }
    internal void NewResponse() => Committed = false;
    internal void CloseAfterReply() => Closed = true;

    // A zero-length read into a nonempty buffer ends INPUT only. On a Win32 message
    // pipe this can be WriteFile(0) on a still-connected peer; don't close the output.
    async ValueTask<int> ReadInput(Memory<byte> bytes, CancellationToken ct)
    {
        if (inputEnded || bytes.IsEmpty) return 0;
        int n = await stream.ReadAsync(bytes, ct);
        if (n == 0) inputEnded = true;
        return n;
    }
    async ValueTask<int> Byte(CancellationToken ct)
    {
        if (position == end) { position = 0; end = await ReadInput(buffer, ct); }
        return end == 0 ? -1 : buffer[position++];
    }
    internal async ValueTask<int> Read(Memory<byte> bytes, CancellationToken ct)
    {
        if (position == end) return await ReadInput(bytes, ct);
        int n = Math.Min(bytes.Length, end - position);
        buffer.AsMemory(position, n).CopyTo(bytes); position += n;
        return n;
    }
    internal async Task PumpInput(Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask> forward,
        Func<CancellationToken, ValueTask> halfClose, CancellationToken ct)
    {
        byte[] bytes = new byte[32768];
        for (int n; (n = await Read(bytes, ct)) != 0;) await forward(bytes.AsMemory(0, n), ct);
        await halfClose(ct);
    }
    internal async Task<string?> Line(int max, CancellationToken ct, bool allowEof = false)
    {
        var line = new byte[max];
        for (int n = 0; ;)
        {
            int b = await Byte(ct);
            if (b < 0 && allowEof && n == 0) return null;
            if (b == '\r' && await Byte(ct) == '\n') return Encoding.ASCII.GetString(line, 0, n);
            if (b is < 32 and not '\t' or >= 127 || n == max) throw IsolatedFault.Bad("invalid HTTP line");
            line[n++] = (byte)b;
        }
    }
    internal async Task<IsolatedRequest?> Request(CancellationToken ct)
    {
        var line = await Line(8192, ct, true);
        if (line == null) return null;
        var fields = line.Split(' ');
        if (fields.Length != 3 || fields[0].Length is < 1 or > 12 || fields[0].Any(c => !char.IsAsciiLetterUpper(c)) ||
            fields[2] is not ("HTTP/1.1" or "HTTP/1.0")) throw IsolatedFault.Bad("invalid HTTP request line");
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var sessionMethods = new List<string>();
        int total = line.Length, headerCount = 0;
        while (true)
        {
            var h = (await Line(8192, ct))!;
            if (h.Length == 0) break;
            total += h.Length + 2;
            if (total > 32768 || ++headerCount > 64) throw IsolatedFault.Bad("HTTP headers too large");
            int colon = h.IndexOf(':');
            if (colon <= 0 || h[..colon].Any(c => !char.IsAsciiLetterOrDigit(c) && c is not '-' and not '_'))
                throw IsolatedFault.Bad("invalid HTTP header");
            string key = h[..colon], value = h[(colon + 1)..].Trim(' ', '\t');
            if (key.Equals(IsolatedRequest.SessionMethod, StringComparison.OrdinalIgnoreCase))
                sessionMethods.Add(value);
            if (!headers.TryAdd(key, value) && !key.Equals(IsolatedRequest.SessionMethod, StringComparison.OrdinalIgnoreCase))
                throw IsolatedFault.Bad("duplicate HTTP header");
        }
        string Header(string x) => headers.GetValueOrDefault(x) ?? "";
        long size = 0;
        if (headers.ContainsKey("Content-Length") &&
            (!long.TryParse(Header("Content-Length"), NumberStyles.None, CultureInfo.InvariantCulture, out size) || size > IsolatedBody.Limit))
            throw IsolatedFault.Bad("invalid Content-Length");
        bool chunked = headers.ContainsKey("Transfer-Encoding");
        if (chunked && (headers.ContainsKey("Content-Length") || !Header("Transfer-Encoding").Equals("chunked", StringComparison.OrdinalIgnoreCase)))
            throw IsolatedFault.Bad("ambiguous or unsupported HTTP body framing");
        bool expect = headers.ContainsKey("Expect");
        if (expect && !Header("Expect").Equals("100-continue", StringComparison.OrdinalIgnoreCase))
            throw IsolatedFault.Bad("unsupported Expect header");
        bool keep = fields[2] == "HTTP/1.1" ? !Token(Header("Connection"), "close") : Token(Header("Connection"), "keep-alive");
        if (sessionMethods.Count > 1 && (fields[0] != "POST" || !Token(Header("Connection"), "upgrade") ||
            !Header("Upgrade").Equals("h2c", StringComparison.OrdinalIgnoreCase) || IsolatedRoute.Parse(fields[0], fields[1]).Id != "buildSession"))
            throw IsolatedFault.Bad("duplicate HTTP header");
        return new(fields[0], fields[1], headers, new(this, size, chunked), keep, expect, sessionMethods.ToArray());
    }
    internal static bool Token(string header, string token) => header.Split(',').Any(s => s.Trim().Equals(token, StringComparison.OrdinalIgnoreCase));
    internal ValueTask Continue(CancellationToken ct) => Write("HTTP/1.1 100 Continue\r\n\r\n"u8.ToArray(), ct);
    internal ValueTask Write(ReadOnlyMemory<byte> bytes, CancellationToken ct) => stream.WriteAsync(bytes, ct);
    internal async Task Headers(int status, string? media, long? size, bool keep, CancellationToken ct, IReadOnlyDictionary<string, string>? headers = null, string? upgrade = null, bool chunks = false)
    {
        if (Committed) throw new InvalidOperationException("HTTP response already committed");
        string reason = status switch
        {
            101 => "Switching Protocols", 200 => "OK", 201 => "Created", 204 => "No Content", 304 => "Not Modified",
            400 => "Bad Request", 403 => "Forbidden", 404 => "Not Found", 409 => "Conflict", 500 => "Internal Server Error",
            501 => "Not Implemented", 503 => "Service Unavailable", _ => throw new InvalidOperationException("unknown HTTP response")
        };
        var h = new StringBuilder($"HTTP/1.1 {status} {reason}\r\n");
        if (upgrade != null) h.Append("Connection: Upgrade\r\nUpgrade: ").Append(upgrade).Append("\r\n");
        else if (!keep)
        {
            h.Append("Connection: close\r\n"); Closed = true;
        }
        if (media != null) h.Append("Content-Type: ").Append(media).Append("\r\n");
        if (chunks) h.Append("Transfer-Encoding: chunked\r\n");
        else if (size.HasValue && status is not (101 or 204 or 304))
            h.Append("Content-Length: ").Append(size.Value.ToString(CultureInfo.InvariantCulture)).Append("\r\n");
        if (headers != null) foreach (var (name, value) in headers)
        {
            if (value.Any(c => c is < ' ' or > '~')) throw new InvalidOperationException("unsafe HTTP response header");
            h.Append(name).Append(": ").Append(value).Append("\r\n");
        }
        h.Append("\r\n");
        Committed = true;
        await Write(Encoding.ASCII.GetBytes(h.ToString()), ct);
    }
    internal async Task Fixed(int status, ReadOnlyMemory<byte> body, string? media, IsolatedRequest? request, CancellationToken ct,
        IReadOnlyDictionary<string, string>? headers = null)
    {
        await Headers(status, media, body.Length, request is { Keep: true, Body.Complete: true }, ct, headers);
        if (request?.Method != "HEAD" && status is not (204 or 304) && !body.IsEmpty) await Write(body, ct);
    }
    internal Task Json(int status, object value, IsolatedRequest? request, CancellationToken ct) =>
        Fixed(status, JsonSerializer.SerializeToUtf8Bytes(value), "application/json", request, ct);
    internal async Task Chunk(ReadOnlyMemory<byte> bytes, CancellationToken ct)
    {
        if (bytes.IsEmpty) return;
        await Write(Encoding.ASCII.GetBytes(bytes.Length.ToString("x", CultureInfo.InvariantCulture) + "\r\n"), ct);
        await Write(bytes, ct);
        await Write(CrLf, ct);
    }
    internal ValueTask EndChunks(CancellationToken ct) => Write("0\r\n\r\n"u8.ToArray(), ct);
    internal Task JsonLine(object value, CancellationToken ct)
    {
        byte[] line = [.. JsonSerializer.SerializeToUtf8Bytes(value), (byte)'\n'];
        return Chunk(line, ct);
    }
    internal static byte[] Stdio(byte channel, byte[] data, bool tty)
    {
        if (tty) return data;
        if (channel is not (1 or 2)) throw new InvalidDataException("guest stream channel");
        byte[] frame = new byte[data.Length + 8]; frame[0] = channel;
        BinaryPrimitives.WriteUInt32BigEndian(frame.AsSpan(4), (uint)data.Length);
        data.CopyTo(frame, 8); return frame;
    }
}

internal sealed record IsolatedRequest(string Method, string Target, Dictionary<string, string> Headers, IsolatedBody Body, bool Keep, bool Expect,
    string[]? SessionMethods = null)
{
    internal const string SessionMethod = "x-docker-expose-session-grpc-method";
    internal string Header(string key) => Headers.GetValueOrDefault(key) ?? "";
    internal bool IsUpgrade(string protocol) => IsolatedWire.Token(Header("Connection"), "upgrade") && Header("Upgrade").Equals(protocol, StringComparison.OrdinalIgnoreCase);
    internal async Task<JsonElement> Json(CancellationToken ct, bool optional = false)
    {
        using var data = new MemoryStream();
        await Body.Copy(data, 262144, ct);
        if (data.Length == 0 && optional) return JsonSerializer.SerializeToElement(new { });
        try
        {
            using var doc = JsonDocument.Parse(data.ToArray(), new JsonDocumentOptions { MaxDepth = 32 });
            Check(doc.RootElement);
            if (doc.RootElement.ValueKind != JsonValueKind.Object) throw IsolatedFault.Bad("expected a Docker JSON object");
            return doc.RootElement.Clone();
        }
        catch (JsonException) { throw IsolatedFault.Bad("malformed Docker JSON"); }
        static void Check(JsonElement e)
        {
            if (e.ValueKind == JsonValueKind.Array) { foreach (var v in e.EnumerateArray()) Check(v); }
            if (e.ValueKind != JsonValueKind.Object) return;
            var keys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var p in e.EnumerateObject())
            {
                if (!keys.Add(p.Name)) throw IsolatedFault.Bad("duplicate Docker JSON key");
                Check(p.Value);
            }
        }
    }
}

internal sealed class IsolatedBody(IsolatedWire wire, long remaining, bool chunked)
{
    internal const long Limit = 4L << 30;
    long decoded;
    bool end, chunkSuffix;
    internal bool Complete => chunked ? end : remaining == 0;
    internal async ValueTask<int> Read(Memory<byte> buffer, CancellationToken ct)
    {
        if (Complete || buffer.IsEmpty) return 0;
        if (chunked && remaining == 0)
        {
            if (chunkSuffix && await wire.Line(0, ct) != "") throw IsolatedFault.Bad("invalid chunk ending");
            string line = (await wire.Line(1024, ct))!.Split(';', 2)[0];
            if (!long.TryParse(line, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out remaining) || remaining < 0 || remaining > Limit - decoded)
                throw IsolatedFault.Bad("invalid chunk size");
            if (remaining == 0)
            {
                for (int n = 0; ; n++)
                {
                    string trailer = (await wire.Line(1024, ct))!;
                    if (trailer.Length == 0) { end = true; return 0; }
                    if (n == 15 || trailer.IndexOf(':') <= 0) throw IsolatedFault.Bad("invalid chunk trailers");
                }
            }
            chunkSuffix = true;
        }
        int read = await wire.Read(buffer[..(int)Math.Min(buffer.Length, remaining)], ct);
        if (read == 0) throw IsolatedFault.Bad("truncated HTTP body");
        remaining -= read; decoded += read; return read;
    }
    internal async Task Copy(Stream target, long limit, CancellationToken ct)
    {
        byte[] buf = new byte[32768];
        for (int n; (n = await Read(buf, ct)) != 0;)
        {
            if (decoded > limit) throw IsolatedFault.Bad("Docker request body too large");
            await target.WriteAsync(buf.AsMemory(0, n), ct);
        }
    }
}

internal sealed record IsolatedRoute(string Id, string Resource, int Version, Dictionary<string, string[]> Query)
{
    // This is the G1 allowlist, not an upstream API proxy. Keep the vectors in sync with api/docker-v1.
    const string Definitions = """
        HEAD /_ping pingHead
        GET /_ping pingGet
        GET /version version
        GET /info info
        GET /containers/json containerList all limit size filters
        POST /containers/create containerCreate name platform
        GET /containers/{id}/json containerInspect size
        POST /containers/{id}/start containerStart
        POST /containers/{id}/stop containerStop signal t
        POST /containers/{id}/restart containerRestart signal t
        POST /containers/{id}/kill containerKill signal
        POST /containers/{id}/wait containerWait condition
        DELETE /containers/{id} containerDelete force v link
        POST /containers/prune containerPrune filters
        GET /containers/{id}/logs containerLogs stdout stderr follow since until tail timestamps
        POST /containers/{id}/attach containerAttach detachKeys logs stream stdin stdout stderr
        POST /containers/{id}/resize containerResize h w
        HEAD /containers/{id}/archive containerArchiveInfo path
        GET /containers/{id}/archive containerArchiveGet path
        PUT /containers/{id}/archive containerArchivePut path noOverwriteDirNonDir copyUIDGID
        POST /containers/{id}/exec execCreate
        POST /exec/{id}/start execStart
        GET /exec/{id}/json execInspect
        POST /exec/{id}/resize execResize h w
        GET /images/json imageList all filters digests shared-size
        POST /images/create imagePull fromImage tag platform fromSrc
        GET /images/{ref}/json imageInspect manifests
        POST /images/{ref}/tag imageTag repo tag
        DELETE /images/{ref} imageDelete force noprune
        POST /images/load imageLoad quiet platform
        GET /images/get imageSave names platform
        GET /images/{ref}/get imageSaveOne
        POST /images/prune imagePrune filters
        GET /networks networkList filters
        POST /networks/create networkCreate
        GET /networks/{id} networkInspect verbose scope
        POST /networks/{id}/connect networkConnect
        POST /networks/{id}/disconnect networkDisconnect
        DELETE /networks/{id} networkDelete
        POST /networks/prune networkPrune filters
        GET /volumes volumeList filters
        POST /volumes/create volumeCreate
        GET /volumes/{id} volumeInspect
        DELETE /volumes/{id} volumeDelete force
        POST /volumes/prune volumePrune filters
        GET /events events since until filters
        POST /build build version session dockerfile t buildargs labels target platform pull nocache remote
        POST /session buildSession
        POST /grpc buildkitGrpc
        """;
    static readonly (string Verb, Regex Path, string Id, string[] Keys, bool Image)[] Routes = Definitions.Split('\n')
        .Select(line => line.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries)).Select(row => (row[0],
            new Regex("^" + Regex.Escape(row[1]).Replace(@"\{id}", "([^/]+)").Replace(@"\{ref}", "(.+)") + "$", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking),
            row[2], row[3..], row[1].Contains("{ref}", StringComparison.Ordinal))).ToArray();
    static readonly Regex Prefix = new(@"^/v((?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))(?=/|$)", RegexOptions.CultureInvariant);
    static readonly UTF8Encoding Utf8 = new(false, true);
    internal static IsolatedRoute Parse(string method, string target)
    {
        if (!target.StartsWith('/') || target.StartsWith("//", StringComparison.Ordinal) || target.Any(c => c is <= ' ' or >= '\u007f' or '#' or '\\'))
            throw IsolatedFault.Bad("expected an origin-form request target");
        var parts = target.Split('?', 2);
        string path = parts[0];
        int version = 48;
        var prefix = Prefix.Match(path);
        if (prefix.Success)
        {
            string v = prefix.Groups[1].Value;
            string[] n = v.Split('.');
            int major = int.TryParse(n[0], CultureInfo.InvariantCulture, out int m) ? m : int.MaxValue;
            version = int.TryParse(n[1], CultureInfo.InvariantCulture, out int k) ? k : int.MaxValue;
            if (major < 1 || major == 1 && version < 44) throw IsolatedFault.Bad($"client version {v} is too old. Minimum supported API version is 1.44");
            if (major > 1 || version > 48) throw IsolatedFault.Bad($"client version {v} is too new. Maximum supported API version is 1.48");
            path = path[prefix.Length..];
        }
        else if (path.Length > 2 && path.StartsWith("/v", StringComparison.Ordinal) && char.IsAsciiDigit(path[2]))
            throw IsolatedFault.Bad("invalid API version prefix");
        _ = Decode(path); // validate encoding even for an unknown route
        foreach (var route in Routes)
        {
            if (route.Verb != method) continue;
            var match = route.Path.Match(path);
            if (!match.Success) continue;
            string resource = match.Groups.Count == 1 ? "" : Decode(match.Groups[1].Value);
            if (match.Groups.Count != 1 && (resource.Any(c => c is <= ' ' or '\\' or '?' or '#' or '\u007f') ||
                !route.Image && resource.Contains('/') || resource.Split('/').Any(p => p is "" or "." or ".."))) throw IsolatedFault.Bad("invalid resource identifier");
            var options = new Dictionary<string, string[]>(StringComparer.Ordinal);
            if (parts.Length == 2 && parts[1].Length != 0)
            {
                foreach (var pair in parts[1].Split('&'))
                {
                    var fields = pair.Split('=', 2);
                    string key = Decode(fields[0].Replace('+', ' ')), value = fields.Length == 2 ? Decode(fields[1].Replace('+', ' ')) : "";
                    if (key.Length == 0 || key.Contains('\0') || value.Contains('\0')) throw IsolatedFault.Bad("invalid query option");
                    if (!route.Keys.Contains(key)) throw IsolatedFault.Unsupported("unsupported query option");
                    if (!options.TryAdd(key, [value]))
                    {
                        if (key is not ("t" or "names" or "platform") || route.Id is "containerStop" or "containerRestart") throw IsolatedFault.Bad("duplicate query option");
                        options[key] = [.. options[key], value];
                    }
                }
            }
            var r = new IsolatedRoute(route.Id, resource, version, options);
            if (route.Id == "imageInspect" && options.ContainsKey("manifests"))
            {
                if (version < 48) throw IsolatedFault.Unsupported();
                _ = r.Flag("manifests"); // The local image store has a single platform per manifest.
            }
            if (r.Get("fromSrc") != "" || r.Get("remote") != "" || r.Flag("link") ||
                version < 48 && route.Id is "imageLoad" or "imageSave" && r.Get("platform") != "") throw IsolatedFault.Unsupported();
            return r;
        }
        throw IsolatedFault.Unsupported();
    }
    internal static string Decode(string value)
    {
        var bytes = new byte[value.Length]; int n = 0;
        for (int i = 0; i < value.Length; i++)
        {
            if (value[i] != '%') { bytes[n++] = (byte)value[i]; continue; }
            if (i + 2 >= value.Length || !byte.TryParse(value.AsSpan(i + 1, 2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out byte b))
                throw IsolatedFault.Bad("invalid URL escape");
            bytes[n++] = b; i += 2;
        }
        try { return Utf8.GetString(bytes, 0, n); }
        catch (DecoderFallbackException) { throw IsolatedFault.Bad("invalid UTF-8 in request target"); }
    }
    internal string Get(string key, string fallback = "") => Query.TryGetValue(key, out var v) ? v[0] : fallback;
    internal string[] All(string key) => Query.GetValueOrDefault(key) ?? [];
    internal bool Flag(string key, bool fallback = false) => Get(key).ToLowerInvariant() switch
    {
        "" => fallback, "1" or "true" => true, "0" or "false" => false, _ => throw IsolatedFault.Bad("invalid Boolean query option")
    };
    internal int Int(string key, int fallback, int min, int max) => !Query.ContainsKey(key) ? fallback :
        int.TryParse(Get(key), NumberStyles.Integer, CultureInfo.InvariantCulture, out int value) && value >= min && value <= max
        ? value : throw IsolatedFault.Bad("invalid integer query option");
}
