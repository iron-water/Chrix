// SPDX-License-Identifier: GPL-2.0-or-later
using System.Globalization;
using System.Text;
using System.Text.Json;

namespace Chrix.Product;

internal sealed class EngineHttpFault(int status, string message) : IOException(message)
{
    internal int Status { get; } = status;
}

// Only HTTP framing and declared P3 bridge exceptions are interpreted here.
// Build, attach, logs, events, registry auth and unknown routes are not emulated.
internal static class EngineHttp
{
    internal const int HeadLimit = 64 * 1024, BodyLimit = 8 * 1024 * 1024;
    const int LineLimit = 16 * 1024;
    internal enum BodyKind { None, Fixed, Chunked, Close }
    internal sealed record Head(string Line, List<KeyValuePair<string, string>> Fields)
    {
        internal string? Header(string key) => Fields.FirstOrDefault(x => Eq(x.Key, key)).Value;
        internal bool Token(string key, string value) => Fields.Where(x => Eq(x.Key, key)).SelectMany(x => x.Value.Split(','))
            .Any(x => Eq(x.Trim(), value));
        internal void Remove(params string[] keys) => Fields.RemoveAll(x => keys.Any(k => Eq(k, x.Key)));
        internal void Set(string key, string value) { Remove(key); Fields.Add(new(key, value)); }
        internal byte[] Serialize()
        {
            var text = new StringBuilder(Line).Append("\r\n");
            foreach (var (key, value) in Fields) text.Append(key).Append(": ").Append(value).Append("\r\n");
            return Encoding.Latin1.GetBytes(text.Append("\r\n").ToString());
        }
        internal int Status => int.TryParse(Line.Split(' ', 3).ElementAtOrDefault(1), NumberStyles.None, CultureInfo.InvariantCulture, out int status)
            && status is >= 100 and <= 599 && (Line.StartsWith("HTTP/1.1 ") || Line.StartsWith("HTTP/1.0 "))
            ? status : throw new IOException("invalid guest HTTP response");
    }

    internal sealed record Request(Head Head, string Method, string Target, string Route, string Prefix, bool Upgrade, bool Close, bool Expect);
    internal readonly record struct Frame(BodyKind Kind, long Length = 0);

    static bool Eq(string? a, string? b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
    static bool IsToken(char c) => char.IsAsciiLetterOrDigit(c) || "!#$%&'*+-.^_`|~".Contains(c);
    static EngineHttpFault Bad(string text) => new(400, text);

    internal static Request Parse(Head head)
    {
        var fields = head.Line.Split(' ');
        if (fields.Length != 3 || fields[2] != "HTTP/1.1" || fields[0].Length == 0 || !fields[0].All(IsToken))
            throw Bad("invalid Docker HTTP request line");
        string target = fields[1];
        if (target.Length == 0 || target[0] != '/' || target.StartsWith("//") ||
            target.Any(c => c < 0x21 || c > 0x7e || c is '\\' or '#')) throw Bad("expected an origin-form Docker request");
        string path = target.Split('?', 2)[0];
        for (int i = 0; i < path.Length; i++)
            if (path[i] == '%' && (i + 2 >= path.Length || !Uri.IsHexDigit(path[i + 1]) || !Uri.IsHexDigit(path[i + 2])))
                throw Bad("invalid Docker request escape");
        path = Uri.UnescapeDataString(path);
        if (path.Contains("//", StringComparison.Ordinal) || path.Any(c => char.IsControl(c) || c is '\\' or '#' or '?') ||
            path.Split('/').Any(p => p is "." or "..")) throw Bad("ambiguous Docker request path");
        string version = "";
        int slash = path.IndexOf('/', 1);
        if (slash > 2 && path[1] == 'v')
        {
            var pair = path[2..slash].Split('.');
            if (pair.Length == 2 && pair.All(p => p.Length > 0 && p.All(char.IsAsciiDigit)))
            { version = path[..slash]; path = path[slash..]; }
        }
        bool upgrade = head.Token("Connection", "Upgrade") && head.Header("Upgrade") != null;
        // Docker's DialHijack uses an origin-form URL without an authority for BuildKit.
        bool localBuildKit = upgrade && Eq(head.Header("Upgrade"), "h2c") && fields[0] == "POST" && path is "/grpc" or "/session";
        if (head.Fields.Count(h => Eq(h.Key, "Host")) != 1 || string.IsNullOrWhiteSpace(head.Header("Host")) && !localBuildKit)
            throw Bad("exactly one Host header is required");
        // Never let hop-by-hop connection nominations change an interpretation
        // made by the downstream parser, bridge, or upstream Docker parser.
        foreach (string critical in new[] { "Content-Length", "Transfer-Encoding", "Host", "Expect", "Content-Type" })
            if (head.Token("Connection", critical)) throw Bad("ambiguous Connection header");
        if (fields[0] == "CONNECT") throw new EngineHttpFault(501, "CONNECT is not a Docker HTTP operation");
        string? expect = head.Header("Expect");
        if (expect != null && !Eq(expect, "100-continue")) throw new EngineHttpFault(417, "unsupported expectation");
        return new(head, fields[0], target, path, version, upgrade, head.Token("Connection", "close"), expect != null);
    }

    internal static Frame Framing(Head head, bool response, string method)
    {
        var length = head.Fields.Where(p => Eq(p.Key, "Content-Length")).Select(p => p.Value).ToArray();
        var transfer = head.Fields.Where(p => Eq(p.Key, "Transfer-Encoding")).Select(p => p.Value).ToArray();
        if (length.Length > 1 || transfer.Length > 1 || length.Length != 0 && transfer.Length != 0)
            throw Bad("ambiguous Docker HTTP message length");
        if (response && (method == "HEAD" || head.Status is < 200 or 204 or 304)) return new(BodyKind.None);
        if (transfer.Length > 0)
            return Eq(transfer[0], "chunked") ? new(BodyKind.Chunked) : throw Bad("unsupported transfer encoding");
        if (length.Length == 0) return new(response ? BodyKind.Close : BodyKind.None);
        if (!long.TryParse(length[0], NumberStyles.None, CultureInfo.InvariantCulture, out long n) || n < 0)
            throw Bad("invalid content length");
        return new(BodyKind.Fixed, n);
    }

    internal sealed class Reader(Stream stream)
    {
        readonly byte[] buffer = new byte[16384];
        int offset, end;
        async ValueTask<bool> Fill(CancellationToken ct)
        {
            if (offset < end) return true;
            offset = 0;
            end = await stream.ReadAsync(buffer, ct);
            return end != 0;
        }
        async Task<byte[]?> Line(CancellationToken ct)
        {
            using var bytes = new MemoryStream();
            while (await Fill(ct))
            {
                int n = Array.IndexOf(buffer, (byte)'\n', offset, end - offset);
                int take = (n < 0 ? end : n + 1) - offset;
                if (bytes.Length + take > LineLimit) throw new EngineHttpFault(431, "Docker HTTP line exceeds the limit");
                bytes.Write(buffer, offset, take); offset += take;
                if (n >= 0)
                {
                    byte[] line = bytes.ToArray();
                    if (line.Length < 2 || line[^2] != '\r' || line.AsSpan(0, line.Length - 2).Contains((byte)'\r'))
                        throw Bad("malformed Docker HTTP line ending");
                    return line;
                }
            }
            return bytes.Length == 0 ? null : throw new EndOfStreamException();
        }
        static KeyValuePair<string,string> HeaderLine(string line)
        {
            int delim = line.IndexOf(':');
            if (delim <= 0 || !line[..delim].All(IsToken) || line[(delim + 1)..].Any(c => c < 0x20 && c != '\t' || c == 0x7f))
                throw Bad("malformed Docker HTTP header");
            return new(line[..delim], line[(delim + 1)..].Trim(' ', '\t'));
        }
        internal async Task<Head?> ReadHead(CancellationToken ct)
        {
            if (await Line(ct) is not byte[] first) return null;
            int total = first.Length;
            string line = Encoding.Latin1.GetString(first, 0, first.Length - 2);
            if (line.Length == 0 || line.Any(c => c < 0x20 || c == 0x7f)) throw Bad("malformed Docker HTTP start line");
            var fields = new List<KeyValuePair<string,string>>();
            while (true)
            {
                byte[] trailing = await Line(ct) ?? throw new EndOfStreamException();
                total += trailing.Length;
                if (total > HeadLimit || fields.Count > 128) throw new EngineHttpFault(431, "Docker HTTP headers exceed the limit");
                if (trailing.Length == 2) return new(line, fields);
                fields.Add(HeaderLine(Encoding.Latin1.GetString(trailing, 0, trailing.Length - 2)));
            }
        }
        async Task<int> Copy(Stream destination, long length, CancellationToken ct)
        {
            if (!await Fill(ct)) return 0;
            int take = (int)Math.Min(length, end - offset);
            await destination.WriteAsync(buffer.AsMemory(offset, take), ct);
            offset += take;
            return take;
        }
        internal async Task Raw(Stream destination, CancellationToken ct)
        {
            while (await Copy(destination, long.MaxValue, ct) != 0) { }
        }
        async Task Exact(Stream dest, long n, CancellationToken ct)
        {
            while (n > 0)
            {
                int k = await Copy(dest, n, ct);
                if (k == 0) throw new EndOfStreamException();
                n -= k;
            }
        }
        internal async Task Body(Frame frame, Stream dest, bool rawChunks, CancellationToken ct, long maximum = long.MaxValue)
        {
            if (frame.Kind == BodyKind.None) return;
            if (frame.Kind == BodyKind.Fixed)
            {
                if (frame.Length > maximum) throw new EngineHttpFault(413, "Docker bridge body exceeds the limit");
                await Exact(dest, frame.Length, ct); return;
            }
            if (frame.Kind == BodyKind.Close)
            {
                long left = maximum;
                while (true)
                {
                    int n = await Copy(dest, left == long.MaxValue ? left : left + 1, ct);
                    if (n == 0) return;
                    left -= n;
                    if (left < 0) throw new EngineHttpFault(413, "Docker bridge body exceeds the limit");
                }
            }
            long available = maximum;
            while (true)
            {
                byte[] size = await Line(ct) ?? throw new EndOfStreamException();
                var small = Encoding.Latin1.GetString(size, 0, size.Length - 2).Split(';', 2)[0];
                if (!long.TryParse(small, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out long n) || n < 0)
                    throw Bad("invalid Docker HTTP chunk size");
                if (n > available) throw new EngineHttpFault(413, "Docker bridge body exceeds the limit");
                available -= n;
                if (rawChunks) await dest.WriteAsync(size, ct);
                if (n == 0) break;
                await Exact(dest, n, ct);
                byte[] crlf = await Line(ct) ?? throw new EndOfStreamException();
                if (crlf.Length != 2) throw Bad("invalid Docker HTTP chunk ending");
                if (rawChunks) await dest.WriteAsync(crlf, ct);
            }
            int count = 0;
            while (true)
            {
                byte[] tail = await Line(ct) ?? throw new EndOfStreamException();
                count += tail.Length;
                if (count > HeadLimit) throw new EngineHttpFault(431, "Docker HTTP trailers exceed the limit");
                if (tail.Length != 2)
                {
                    string name = HeaderLine(Encoding.Latin1.GetString(tail, 0, tail.Length - 2)).Key;
                    if (new[] { "Content-Length", "Transfer-Encoding", "Connection", "Host", "Expect", "Upgrade" }.Any(p => Eq(p, name)))
                        throw Bad("invalid Docker HTTP trailer");
                }
                if (rawChunks) await dest.WriteAsync(tail, ct);
                if (tail.Length == 2) return;
            }
        }
        internal async Task<byte[]> Collect(Frame frame, CancellationToken ct, int max = BodyLimit)
        {
            using var output = new MemoryStream();
            await Body(frame, output, false, ct, max);
            return output.ToArray();
        }
    }

    internal static async Task Error(Stream client, int status, string message, bool head, CancellationToken ct)
    {
        var body = JsonSerializer.SerializeToUtf8Bytes(new { message });
        var reason = status switch { 400 => "Bad Request", 403 => "Forbidden", 404 => "Not Found", 409 => "Conflict", 413 => "Content Too Large",
            417 => "Expectation Failed", 431 => "Request Header Fields Too Large", 501 => "Not Implemented", 503 => "Service Unavailable", _ => "Internal Server Error" };
        var h = new Head($"HTTP/1.1 {status} {reason}", [new("Content-Type", "application/json"), new("Connection", "close"),
            new("Content-Length", body.Length.ToString(CultureInfo.InvariantCulture))]);
        await client.WriteAsync(h.Serialize(), ct);
        if (!head) await client.WriteAsync(body, ct);
    }
    internal static void SetLength(Head h, int length)
    {
        h.Remove("Transfer-Encoding", "Trailer");
        h.Set("Content-Length", length.ToString(CultureInfo.InvariantCulture));
    }
}
