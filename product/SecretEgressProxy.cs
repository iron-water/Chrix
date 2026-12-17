// SPDX-License-Identifier: GPL-2.0-or-later
// F2.2 Host-side Secret-Injecting Egress Proxy & fine-grained egress policy engine.
// Runs strictly in the host Broker process (zero secrets ever enter Chrix.Worker, chrix-net.exe, or guest).
// Supports HTTP & HTTPS (ephemeral per-session MITM CA ONLY for secret-bearing hosts; pure TCP tunnel for
// non-secret allowed hosts), Host/Port/CIDR/Path-prefix enforcement, zero-buffer SSE chunked streaming,
// anti-DNS-rebinding IP pinning, zero-redirect credential leakage, and instant live revoke with memory zeroing.
using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Chrix.Product;

internal sealed record EgressPolicyOptions(
    string? PolicyFile = null,
    string? Mode = null,
    string[]? AllowRules = null,
    string[]? SecretSpecs = null,
    string? UpstreamCaFile = null,
    bool? BlockDirectEgress = null);

internal sealed class SecretEgressProxy : IDisposable
{
    const int MaxHeaderBytes = 64 * 1024;
    const int MaxRequestBodyBytes = 16 * 1024 * 1024;
    static readonly Regex HeaderNameRx = new("^[!#$%&'*+\\-.^_`|~0-9A-Za-z]{1,64}$", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    static readonly Regex EnvVarRx = new("^[A-Za-z_][A-Za-z0-9_]{0,127}$", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    static readonly HashSet<string> DisallowedInjectionHeaders = new(StringComparer.OrdinalIgnoreCase)
        { "Host", "Content-Length", "Transfer-Encoding", "Connection", "Proxy-Connection", "Proxy-Authorization", "TE", "Trailer", "Upgrade" };
    static readonly HashSet<string> HopByHopHeaders = new(StringComparer.OrdinalIgnoreCase)
        { "Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Proxy-Connection", "TE", "Trailer", "Transfer-Encoding", "Upgrade" };

    sealed class PolicyFileDto
    {
        public int Version { get; set; } = 1;
        public string? Mode { get; set; }
        public bool? BlockDirectEgress { get; set; }
        public string[]? AllowHosts { get; set; }
        public string[]? AllowCidrs { get; set; }
        public string[]? Allow { get; set; }
        public string? UpstreamCaFile { get; set; }
        public SecretRuleDto[]? Secrets { get; set; }
    }

    sealed class SecretRuleDto
    {
        public string? Name { get; set; }
        public string? Source { get; set; }
        public string? Value { get; set; } // Explicitly rejected if present (no plaintext secrets in policy files)
        public string? Placeholder { get; set; }
        public string? GuestEnv { get; set; }
        public string? Header { get; set; }
        public string? Prefix { get; set; }
        public string[]? Hosts { get; set; }
        public int[]? Ports { get; set; }
        public string[]? Cidrs { get; set; }
        public string[]? PathPrefixes { get; set; }
    }

    internal sealed class CompiledSecretRule : IDisposable
    {
        internal string Name { get; }
        internal string Placeholder { get; }
        internal string? GuestEnv { get; }
        internal string Header { get; }
        internal string Prefix { get; }
        internal string[] Hosts { get; }
        internal int[] Ports { get; }
        internal IPNetwork[] Cidrs { get; }
        internal string[] CidrStrings { get; }
        internal string[] PathPrefixes { get; }
        readonly object secretLock = new();
        byte[]? secretBytes;

        internal CompiledSecretRule(string name, string placeholder, string? guestEnv, string header, string prefix,
            string[] hosts, int[] ports, IPNetwork[] cidrs, string[] cidrStrings, string[] pathPrefixes, byte[] secretBytes)
        {
            Name = name;
            Placeholder = placeholder;
            GuestEnv = guestEnv;
            Header = header;
            Prefix = prefix;
            Hosts = hosts;
            Ports = ports;
            Cidrs = cidrs;
            CidrStrings = cidrStrings;
            PathPrefixes = pathPrefixes;
            this.secretBytes = secretBytes;
        }

        internal bool MatchesHostAndPort(string host, int port)
        {
            if (Ports.Length > 0 && !Ports.Contains(port)) return false;
            if (Hosts.Length == 0) return true;
            foreach (string pat in Hosts)
                if (MatchHostPattern(pat, host)) return true;
            return false;
        }

        internal bool MatchesCidr(IPAddress ip)
        {
            if (Cidrs.Length == 0) return true;
            foreach (var net in Cidrs)
                if (net.Contains(ip)) return true;
            return false;
        }

        internal bool MatchesPath(string canonicalPath)
        {
            if (PathPrefixes.Length == 0) return true;
            foreach (string p in PathPrefixes)
                if (MatchPathPrefix(p, canonicalPath)) return true;
            return false;
        }

        internal bool TryGetSecretString(out string secret)
        {
            lock (secretLock)
            {
                if (secretBytes == null) { secret = ""; return false; }
                secret = Encoding.UTF8.GetString(secretBytes);
                return true;
            }
        }

        public void Dispose()
        {
            lock (secretLock)
            {
                if (secretBytes != null)
                {
                    CryptographicOperations.ZeroMemory(secretBytes);
                    secretBytes = null;
                }
            }
        }
    }

    sealed class ActiveConnection : IDisposable
    {
        internal TcpClient Client { get; }
        Socket? upstream;
        int disposed;
        internal ActiveConnection(TcpClient client) { Client = client; }
        internal void AttachUpstream(Socket s) => Interlocked.Exchange(ref upstream, s);
        public void Dispose()
        {
            if (Interlocked.Exchange(ref disposed, 1) != 0) return;
            try { Client.Client.LingerState = new LingerOption(true, 0); } catch { }
            try { Client.Close(); } catch { }
            var up = Interlocked.Exchange(ref upstream, null);
            if (up != null)
            {
                try { up.LingerState = new LingerOption(true, 0); } catch { }
                try { up.Close(); } catch { }
            }
        }
    }

    sealed class BufferedStreamReader
    {
        readonly Stream stream;
        readonly byte[] buf = new byte[16384];
        int pos, len;

        internal BufferedStreamReader(Stream stream) { this.stream = stream; }

        internal async Task<byte[]?> ReadHeadersBlockAsync(CancellationToken ct)
        {
            using var ms = new MemoryStream();
            while (true)
            {
                if (pos >= len)
                {
                    int n = await stream.ReadAsync(buf.AsMemory(0, buf.Length), ct);
                    if (n == 0)
                    {
                        if (ms.Length == 0) return null;
                        throw new EndOfStreamException("truncated HTTP headers");
                    }
                    pos = 0;
                    len = n;
                }
                int start = pos;
                while (pos < len)
                {
                    byte b = buf[pos++];
                    ms.WriteByte(b);
                    if (ms.Length > MaxHeaderBytes)
                        throw new InvalidDataException("HTTP header block exceeded 64 KiB");
                    if (ms.Length >= 4)
                    {
                        var span = ms.GetBuffer().AsSpan((int)ms.Length - 4, 4);
                        if (span[0] == '\r' && span[1] == '\n' && span[2] == '\r' && span[3] == '\n')
                            return ms.ToArray();
                    }
                }
                _ = start;
            }
        }

        internal async Task<string> ReadLineAsync(CancellationToken ct)
        {
            using var ms = new MemoryStream();
            while (true)
            {
                if (pos >= len)
                {
                    int n = await stream.ReadAsync(buf.AsMemory(0, buf.Length), ct);
                    if (n == 0) throw new EndOfStreamException("unexpected EOF in HTTP chunked body");
                    pos = 0;
                    len = n;
                }
                byte b = buf[pos++];
                if (b == '\n')
                {
                    byte[] raw = ms.ToArray();
                    int end = raw.Length;
                    if (end > 0 && raw[end - 1] == '\r') end--;
                    return Encoding.ASCII.GetString(raw, 0, end);
                }
                ms.WriteByte(b);
                if (ms.Length > 4096) throw new InvalidDataException("HTTP chunk line too long");
            }
        }

        internal async Task ReadExactAsync(byte[] dst, int offset, int count, CancellationToken ct)
        {
            int done = 0;
            while (done < count)
            {
                if (pos < len)
                {
                    int take = Math.Min(count - done, len - pos);
                    Buffer.BlockCopy(buf, pos, dst, offset + done, take);
                    pos += take;
                    done += take;
                    continue;
                }
                int n = await stream.ReadAsync(dst.AsMemory(offset + done, count - done), ct);
                if (n == 0) throw new EndOfStreamException("truncated HTTP request body");
                done += n;
            }
        }
    }

    readonly string mode;
    readonly bool strictMode;
    readonly bool blockDirectEgress;
    readonly string[] allowHosts;
    readonly IPNetwork[] allowCidrs;
    readonly string[] allowCidrStrings;
    readonly CompiledSecretRule[] rules;
    readonly X509Certificate2Collection? upstreamCaCerts;
    readonly TcpListener listener;
    readonly CancellationTokenSource cts = new();
    readonly ConcurrentDictionary<long, ActiveConnection> active = new();
    readonly ConcurrentDictionary<string, X509Certificate2> leafCertCache = new(StringComparer.OrdinalIgnoreCase);
    readonly object caLock = new();
    ECDsa? caKey;
    X509Certificate2? caCert;
    readonly X509SubjectKeyIdentifierExtension caSki;
    readonly string caPem;
    readonly Task acceptLoop;
    long connSeq;
    long totalRequests, injectedRequests, passthroughRequests, blockedRequests;
    volatile bool revoked;
    int disposed;

    internal int Port { get; }
    internal string Mode => mode;
    internal bool BlockDirectEgress => blockDirectEgress;
    internal string ProxyUrl => $"http://host.chrix.internal:{Port}";
    internal string CaPem => caPem;
    internal long TotalRequests => Interlocked.Read(ref totalRequests);
    internal long InjectedRequests => Interlocked.Read(ref injectedRequests);
    internal long PassthroughRequests => Interlocked.Read(ref passthroughRequests);
    internal long BlockedRequests => Interlocked.Read(ref blockedRequests);

    SecretEgressProxy(string mode, bool blockDirectEgress, string[] allowHosts, IPNetwork[] allowCidrs, string[] allowCidrStrings,
        CompiledSecretRule[] rules, X509Certificate2Collection? upstreamCaCerts)
    {
        this.mode = mode;
        strictMode = mode == "strict";
        this.blockDirectEgress = blockDirectEgress;
        this.allowHosts = allowHosts;
        this.allowCidrs = allowCidrs;
        this.allowCidrStrings = allowCidrStrings;
        this.rules = rules;
        this.upstreamCaCerts = upstreamCaCerts;

        // Generate ephemeral per-session ECDSA P-256 CA strictly in host Broker RAM (never touches OS trust store).
        caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string tag = Guid.NewGuid().ToString("N")[..8];
        var req = new CertificateRequest($"CN=Chrix Ephemeral Egress CA {tag}", caKey, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(certificateAuthority: true, hasPathLengthConstraint: true, pathLengthConstraint: 0, critical: true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, critical: true));
        caSki = new X509SubjectKeyIdentifierExtension(req.PublicKey, critical: false);
        req.CertificateExtensions.Add(caSki);
        req.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromSubjectKeyIdentifier(caSki));
        DateTimeOffset now = DateTimeOffset.UtcNow;
        caCert = req.CreateSelfSigned(now.AddMinutes(-5), now.AddHours(24));
        caPem = caCert.ExportCertificatePem();

        listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start(64);
        Port = ((IPEndPoint)listener.LocalEndpoint).Port;
        acceptLoop = Task.Run(AcceptLoopAsync);
    }

    internal static SecretEgressProxy Start(EgressPolicyOptions opt)
    {
        List<string> allowHosts = [];
        List<IPNetwork> allowCidrs = [];
        List<string> allowCidrStrings = [];
        List<CompiledSecretRule> compiled = [];
        string? fileMode = null;
        bool? fileBlockDirect = null;
        string? upstreamCaFile = opt.UpstreamCaFile;

        try
        {
            if (!string.IsNullOrWhiteSpace(opt.PolicyFile))
            {
                string full = Path.GetFullPath(opt.PolicyFile);
                if (!File.Exists(full)) throw new FileNotFoundException("egress policy file not found", full);
                if (File.GetAttributes(full).HasFlag(FileAttributes.ReparsePoint))
                    throw new IOException("egress policy file cannot be a reparse point");
                var dto = JsonSerializer.Deserialize<PolicyFileDto>(File.ReadAllText(full, Encoding.UTF8),
                    new JsonSerializerOptions { PropertyNameCaseInsensitive = true })
                    ?? throw new InvalidDataException("empty egress policy file");
                if (dto.Version != 1) throw new InvalidDataException("unsupported egress policy version");
                fileMode = dto.Mode;
                fileBlockDirect = dto.BlockDirectEgress;
                if (string.IsNullOrWhiteSpace(upstreamCaFile) && !string.IsNullOrWhiteSpace(dto.UpstreamCaFile))
                    upstreamCaFile = Path.IsPathRooted(dto.UpstreamCaFile)
                        ? dto.UpstreamCaFile
                        : Path.GetFullPath(dto.UpstreamCaFile, Path.GetDirectoryName(full)!);

                if (dto.AllowHosts != null)
                    foreach (string h in dto.AllowHosts) AddAllowRule(h, allowHosts, allowCidrs, allowCidrStrings);
                if (dto.AllowCidrs != null)
                    foreach (string c in dto.AllowCidrs) AddAllowCidr(c, allowCidrs, allowCidrStrings);
                if (dto.Allow != null)
                    foreach (string a in dto.Allow) AddAllowRule(a, allowHosts, allowCidrs, allowCidrStrings);
                if (dto.Secrets != null)
                    foreach (var s in dto.Secrets) compiled.Add(CompileRuleDto(s));
            }

            if (opt.AllowRules != null)
                foreach (string a in opt.AllowRules)
                    AddAllowRule(a, allowHosts, allowCidrs, allowCidrStrings);

            if (opt.SecretSpecs != null)
                foreach (string spec in opt.SecretSpecs)
                    compiled.Add(CompileInlineSecretSpec(spec));

            string mode = (opt.Mode ?? fileMode ?? "strict").Trim().ToLowerInvariant();
            if (mode is not ("strict" or "inject-only"))
                throw new ArgumentException("egress mode must be 'strict' or 'inject-only'");

            bool blockDirect = opt.BlockDirectEgress ?? fileBlockDirect ?? (mode == "strict");

            // Check duplicate secret names or duplicate placeholders
            var seenNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var seenPlaceholders = new HashSet<string>(StringComparer.Ordinal);
            foreach (var r in compiled)
            {
                if (!seenNames.Add(r.Name)) throw new ArgumentException($"duplicate egress secret rule name '{r.Name}'");
                if (!seenPlaceholders.Add(r.Placeholder)) throw new ArgumentException($"duplicate egress secret placeholder '{r.Placeholder}'");
            }

            X509Certificate2Collection? upstreamCa = null;
            if (!string.IsNullOrWhiteSpace(upstreamCaFile))
            {
                string caFull = Path.GetFullPath(upstreamCaFile);
                if (!File.Exists(caFull)) throw new FileNotFoundException("egress upstream CA file not found", caFull);
                upstreamCa = [];
                upstreamCa.ImportFromPemFile(caFull);
                if (upstreamCa.Count == 0) throw new InvalidDataException("egress upstream CA file contained no PEM certificates");
            }

            return new SecretEgressProxy(
                mode,
                blockDirect,
                allowHosts.Distinct(StringComparer.OrdinalIgnoreCase).ToArray(),
                allowCidrs.ToArray(),
                allowCidrStrings.Distinct(StringComparer.OrdinalIgnoreCase).ToArray(),
                compiled.ToArray(),
                upstreamCa);
        }
        catch
        {
            foreach (var r in compiled) r.Dispose();
            throw;
        }
    }

    static void AddAllowCidr(string raw, List<IPNetwork> cidrs, List<string> strings)
    {
        string s = raw.Trim();
        if (string.IsNullOrEmpty(s)) return;
        if (!IPNetwork.TryParse(s, out var net))
            throw new ArgumentException("invalid egress CIDR: " + raw);
        cidrs.Add(net);
        strings.Add(net.ToString());
    }

    static void AddAllowRule(string raw, List<string> hosts, List<IPNetwork> cidrs, List<string> cidrStrings)
    {
        foreach (string tok in raw.Split(',', StringSplitOptions.RemoveEmptyEntries))
        {
            string s = tok.Trim();
            if (string.IsNullOrEmpty(s)) continue;
            if (s.Contains('/'))
                AddAllowCidr(s, cidrs, cidrStrings);
            else if (IPAddress.TryParse(s, out var ip))
            {
                int bits = ip.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
                var net = new IPNetwork(ip, bits);
                cidrs.Add(net);
                cidrStrings.Add(net.ToString());
            }
            else
                hosts.Add(NormalizeHostPattern(s, allowBareWildcard: false));
        }
    }

    static string NormalizeHostPattern(string raw, bool allowBareWildcard)
    {
        string h = raw.Trim().TrimEnd('.').ToLowerInvariant();
        if (string.IsNullOrEmpty(h) || h.Length > 253)
            throw new ArgumentException("invalid egress host pattern: " + raw);
        if (h == "*")
        {
            if (!allowBareWildcard) throw new ArgumentException("bare '*' wildcard host is disallowed in egress rules");
            return "*";
        }
        if (h.Any(c => c <= ' ' || c == '@' || c == '/' || c == '\\' || c == ':'))
            throw new ArgumentException("invalid character in egress host pattern: " + raw);
        if (h.StartsWith("*.", StringComparison.Ordinal))
        {
            string rest = h[2..];
            if (string.IsNullOrEmpty(rest) || rest.Contains('*') || !rest.Contains('.'))
                throw new ArgumentException("invalid wildcard host pattern (must be *.domain.tld): " + raw);
        }
        else if (h.Contains('*'))
        {
            throw new ArgumentException("wildcard '*' only allowed as leading '*.': " + raw);
        }
        return h;
    }

    static string NormalizePathPrefix(string raw)
    {
        string p = raw.Trim();
        if (!p.StartsWith('/') || p.Contains("..", StringComparison.Ordinal) || p.Contains('\\') || p.Contains('\0') || p.Contains('?') || p.Contains('#'))
            throw new ArgumentException("invalid egress path prefix: " + raw);
        return p;
    }

    static string ValidateHeaderName(string raw)
    {
        string h = raw.Trim();
        if (!HeaderNameRx.IsMatch(h) || DisallowedInjectionHeaders.Contains(h))
            throw new ArgumentException("invalid or disallowed secret injection header: " + raw);
        return h;
    }

    static string NormalizeHeaderPrefix(string? raw, string header)
    {
        if (raw == null)
            return header.Equals("Authorization", StringComparison.OrdinalIgnoreCase) ? "Bearer " : "";
        if (raw.Any(c => c is '\r' or '\n' or '\0'))
            throw new ArgumentException("invalid secret header prefix");
        return raw;
    }

    static byte[] ResolveSecretSource(string source, string ruleName)
    {
        if (string.IsNullOrWhiteSpace(source))
            throw new ArgumentException($"egress secret rule '{ruleName}' requires source 'vault:NAME' or 'env:VAR'");
        if (source.StartsWith("vault:", StringComparison.Ordinal))
        {
            string vname = source[6..].Trim();
            return SecretVault.ReadSecretBytes(vname);
        }
        if (source.StartsWith("env:", StringComparison.Ordinal))
        {
            string envVar = source[4..].Trim();
            if (!EnvVarRx.IsMatch(envVar))
                throw new ArgumentException($"invalid host environment variable name in secret source: {envVar}");
            string? val = Environment.GetEnvironmentVariable(envVar);
            if (string.IsNullOrEmpty(val))
                throw new InvalidOperationException($"host environment variable '{envVar}' required by egress secret '{ruleName}' is unset or empty");
            if (val.Any(c => c is '\r' or '\n' or '\0'))
                throw new ArgumentException($"host secret '{envVar}' contains disallowed control characters");
            return Encoding.UTF8.GetBytes(val);
        }
        throw new ArgumentException($"egress secret source for '{ruleName}' must be 'vault:NAME' or 'env:VAR' (inline literal secrets are forbidden)");
    }

    static CompiledSecretRule CompileRuleDto(SecretRuleDto dto)
    {
        if (!string.IsNullOrEmpty(dto.Value))
            throw new ArgumentException("plaintext secret 'value' is forbidden in egress policy files; use 'source': 'vault:NAME' or 'env:VAR'");
        string name = SecretVault.ValidateName(dto.Name ?? "");
        string src = dto.Source ?? "";
        string placeholder = string.IsNullOrWhiteSpace(dto.Placeholder) ? $"chrix-secret:{name}" : dto.Placeholder.Trim();
        if (placeholder.Length < 8 || placeholder.Any(c => c <= ' ' || c == '\x7f'))
            throw new ArgumentException($"invalid secret placeholder for '{name}' (must be >=8 printable non-space chars)");
        string? guestEnv = string.IsNullOrWhiteSpace(dto.GuestEnv) ? null : dto.GuestEnv.Trim();
        if (guestEnv == null && src.StartsWith("env:", StringComparison.Ordinal))
            guestEnv = src[4..].Trim();
        if (guestEnv != null && !EnvVarRx.IsMatch(guestEnv))
            throw new ArgumentException("invalid guestEnv name: " + guestEnv);

        string header = ValidateHeaderName(string.IsNullOrWhiteSpace(dto.Header) ? "Authorization" : dto.Header);
        string prefix = NormalizeHeaderPrefix(dto.Prefix, header);

        List<string> hosts = [];
        if (dto.Hosts != null)
            foreach (string h in dto.Hosts) hosts.Add(NormalizeHostPattern(h, allowBareWildcard: false));
        List<IPNetwork> cidrs = [];
        List<string> cidrStrings = [];
        if (dto.Cidrs != null)
            foreach (string c in dto.Cidrs) AddAllowCidr(c, cidrs, cidrStrings);
        if (hosts.Count == 0 && cidrs.Count == 0)
            throw new ArgumentException($"egress secret rule '{name}' must declare at least one host or CIDR");

        List<int> ports = [];
        if (dto.Ports != null)
        {
            foreach (int p in dto.Ports)
            {
                if (p is < 1 or > 65535) throw new ArgumentException($"invalid port {p} in egress secret rule '{name}'");
                ports.Add(p);
            }
        }
        List<string> paths = [];
        if (dto.PathPrefixes != null)
            foreach (string pp in dto.PathPrefixes) paths.Add(NormalizePathPrefix(pp));

        byte[] secretBytes = ResolveSecretSource(src, name);
        return new CompiledSecretRule(name, placeholder, guestEnv, header, prefix,
            hosts.Distinct(StringComparer.OrdinalIgnoreCase).ToArray(),
            ports.Distinct().ToArray(),
            cidrs.ToArray(),
            cidrStrings.Distinct(StringComparer.OrdinalIgnoreCase).ToArray(),
            paths.Distinct(StringComparer.Ordinal).ToArray(),
            secretBytes);
    }

    // Inline syntax:
    //   NAME=SOURCE@HOST[:PORT][/PATH_PREFIX][#HEADER[:PREFIX]][?cidr=CIDR&env=GUEST_VAR&placeholder=TOK&host=H2&path=/p2/]
    // Examples:
    //   openai=env:OPENAI_API_KEY@api.openai.com/v1/#Authorization:Bearer
    //   anth=vault:anthropic@api.anthropic.com/v1/#x-api-key?env=ANTHROPIC_API_KEY
    internal static CompiledSecretRule CompileInlineSecretSpec(string spec)
    {
        if (string.IsNullOrWhiteSpace(spec)) throw new ArgumentException("empty --egress-secret spec");
        int eq = spec.IndexOf('=');
        if (eq <= 0) throw new ArgumentException("expected NAME=SOURCE@HOST... in --egress-secret: " + spec);
        string name = SecretVault.ValidateName(spec[..eq].Trim());
        string rest = spec[(eq + 1)..].Trim();

        string query = "";
        int qIdx = rest.IndexOf('?');
        if (qIdx >= 0) { query = rest[(qIdx + 1)..]; rest = rest[..qIdx]; }

        string? headerPart = null;
        int hIdx = rest.IndexOf('#');
        if (hIdx >= 0) { headerPart = rest[(hIdx + 1)..]; rest = rest[..hIdx]; }

        int at = rest.IndexOf('@');
        if (at <= 0 || at == rest.Length - 1)
            throw new ArgumentException("expected SOURCE@HOST[/PATH] in --egress-secret: " + spec);
        string source = rest[..at].Trim();
        string target = rest[(at + 1)..].Trim();

        string hostPort = target;
        List<string> paths = [];
        int slash = target.IndexOf('/');
        if (slash >= 0)
        {
            hostPort = target[..slash];
            paths.Add(NormalizePathPrefix(target[slash..]));
        }

        List<string> hosts = [];
        List<int> ports = [];
        int colon = hostPort.LastIndexOf(':');
        if (colon > 0 && !hostPort.Contains(']'))
        {
            string hOnly = hostPort[..colon];
            if (!int.TryParse(hostPort[(colon + 1)..], out int p) || p is < 1 or > 65535)
                throw new ArgumentException("invalid port in --egress-secret: " + spec);
            hosts.Add(NormalizeHostPattern(hOnly, allowBareWildcard: false));
            ports.Add(p);
        }
        else
        {
            hosts.Add(NormalizeHostPattern(hostPort, allowBareWildcard: false));
        }

        string header = "Authorization";
        string? prefix = null;
        if (!string.IsNullOrWhiteSpace(headerPart))
        {
            int hc = headerPart.IndexOf(':');
            if (hc >= 0)
            {
                header = ValidateHeaderName(headerPart[..hc]);
                string rawPfx = headerPart[(hc + 1)..];
                // Convenience: `#Authorization:Bearer` -> `"Bearer "` (common auth schemes without CLI space quoting).
                if (rawPfx.Equals("Bearer", StringComparison.OrdinalIgnoreCase)
                    || rawPfx.Equals("Token", StringComparison.OrdinalIgnoreCase)
                    || rawPfx.Equals("Basic", StringComparison.OrdinalIgnoreCase))
                    prefix = rawPfx + " ";
                else
                    prefix = rawPfx;
            }
            else
            {
                header = ValidateHeaderName(headerPart);
                prefix = "";
            }
        }

        List<string> cidrs = [];
        string? placeholder = null;
        string? guestEnv = null;
        if (!string.IsNullOrEmpty(query))
        {
            foreach (string pair in query.Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                int peq = pair.IndexOf('=');
                if (peq <= 0) throw new ArgumentException("invalid query parameter in --egress-secret: " + pair);
                string k = pair[..peq].Trim().ToLowerInvariant();
                string v = Uri.UnescapeDataString(pair[(peq + 1)..].Trim());
                switch (k)
                {
                    case "cidr":
                        foreach (string c in v.Split(',', StringSplitOptions.RemoveEmptyEntries)) cidrs.Add(c.Trim());
                        break;
                    case "host":
                        foreach (string h in v.Split(',', StringSplitOptions.RemoveEmptyEntries)) hosts.Add(NormalizeHostPattern(h, allowBareWildcard: false));
                        break;
                    case "path":
                        paths.Add(NormalizePathPrefix(v));
                        break;
                    case "port":
                        if (!int.TryParse(v, out int qp) || qp is < 1 or > 65535) throw new ArgumentException("invalid port query: " + v);
                        ports.Add(qp);
                        break;
                    case "placeholder":
                        placeholder = v;
                        break;
                    case "env":
                        guestEnv = v;
                        break;
                    default:
                        throw new ArgumentException("unknown --egress-secret query key: " + k);
                }
            }
        }

        var dto = new SecretRuleDto
        {
            Name = name,
            Source = source,
            Placeholder = placeholder,
            GuestEnv = guestEnv,
            Header = header,
            Prefix = prefix,
            Hosts = hosts.ToArray(),
            Ports = ports.ToArray(),
            Cidrs = cidrs.ToArray(),
            PathPrefixes = paths.ToArray(),
        };
        return CompileRuleDto(dto);
    }

    static bool MatchHostPattern(string pattern, string host)
    {
        if (pattern.StartsWith("*.", StringComparison.Ordinal))
        {
            string suffix = pattern[1..]; // ".example.com"
            return host.Length > suffix.Length && host.EndsWith(suffix, StringComparison.OrdinalIgnoreCase);
        }
        return host.Equals(pattern, StringComparison.OrdinalIgnoreCase);
    }

    static bool MatchPathPrefix(string prefix, string canonicalPath)
    {
        if (prefix == "/") return canonicalPath.StartsWith('/');
        if (prefix.EndsWith('/'))
            return canonicalPath.StartsWith(prefix, StringComparison.Ordinal);
        return canonicalPath.Equals(prefix, StringComparison.Ordinal)
            || (canonicalPath.Length > prefix.Length && canonicalPath.StartsWith(prefix, StringComparison.Ordinal) && canonicalPath[prefix.Length] == '/');
    }

    static bool TryCanonicalizePath(string rawTarget, out string canonicalPath, out string? error)
    {
        canonicalPath = "/";
        error = null;
        if (string.IsNullOrEmpty(rawTarget) || rawTarget.Contains('\0') || rawTarget.Contains('\\') || rawTarget.Any(c => c < 0x20 || c == 0x7f))
        {
            error = "invalid characters in request target";
            return false;
        }
        int q = rawTarget.IndexOfAny(['?', '#']);
        string pathOnly = q >= 0 ? rawTarget[..q] : rawTarget;
        if (!pathOnly.StartsWith('/'))
        {
            error = "request path must start with '/'";
            return false;
        }
        // Fail-closed on dot-segment traversal or percent-encoded slash/dot/null smuggling.
        string lower = pathOnly.ToLowerInvariant();
        if (lower.Contains("%2e", StringComparison.Ordinal) || lower.Contains("%2f", StringComparison.Ordinal)
            || lower.Contains("%5c", StringComparison.Ordinal) || lower.Contains("%00", StringComparison.Ordinal))
        {
            error = "encoded path traversal sequences are disallowed";
            return false;
        }
        string[] segs = pathOnly.Split('/');
        foreach (string seg in segs)
        {
            if (seg is "." or "..")
            {
                error = "dot-segment path traversal is disallowed";
                return false;
            }
        }
        canonicalPath = pathOnly;
        return true;
    }

    bool IsHostExplicitlyLoopbackNamed(string host)
    {
        if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase)
            || host.Equals("127.0.0.1", StringComparison.Ordinal)
            || host.Equals("::1", StringComparison.Ordinal)
            || host.Equals("192.168.127.254", StringComparison.Ordinal)
            || host.Equals("host.chrix.internal", StringComparison.OrdinalIgnoreCase)
            || host.EndsWith(".chrix.internal", StringComparison.OrdinalIgnoreCase))
            return true;
        return false;
    }

    bool IsHostAllowedByPolicy(string host, int port)
    {
        foreach (string pat in allowHosts)
            if (MatchHostPattern(pat, host)) return true;
        foreach (var r in rules)
            if (r.MatchesHostAndPort(host, port)) return true;
        return false;
    }

    bool NeedsTlsInspection(string host, int port)
    {
        foreach (var r in rules)
            if (r.MatchesHostAndPort(host, port)) return true;
        return false;
    }

    static bool IsAlwaysBlockedIp(IPAddress ip)
    {
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            Span<byte> b = stackalloc byte[4];
            ip.TryWriteBytes(b, out _);
            if (b[0] == 0) return true;                            // 0.0.0.0/8
            if (b[0] == 169 && b[1] == 254) return true;           // 169.254.0.0/16 (IMDS/link-local)
            if ((b[0] & 0xF0) == 0xE0) return true;                // 224.0.0.0/4 multicast
            if (b[0] == 255 && b[1] == 255 && b[2] == 255 && b[3] == 255) return true;
        }
        else if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (ip.IsIPv6LinkLocal || ip.IsIPv6Multicast || ip.Equals(IPAddress.IPv6Any)) return true;
        }
        return false;
    }

    bool IsIpAllowedByPolicyOrRules(string host, int port, IPAddress ip)
    {
        if (IsAlwaysBlockedIp(ip)) return false;

        bool explicitLoopbackCidr = allowCidrs.Any(c => c.Contains(ip))
            || rules.Any(r => r.MatchesHostAndPort(host, port) && r.Cidrs.Length > 0 && r.MatchesCidr(ip));
        if (IPAddress.IsLoopback(ip) && !explicitLoopbackCidr && !IsHostExplicitlyLoopbackNamed(host))
            return false; // Anti-DNS-rebinding SSRF guard

        if (!strictMode) return true;

        // Strict mode: IP must be authorized by either allowCidrs, an allowHost (with optional allowCidrs),
        // or a matching secret rule (and if that rule specifies Cidrs, IP must satisfy those Cidrs).
        if (allowCidrs.Any(c => c.Contains(ip)))
        {
            if (allowHosts.Length == 0 || allowHosts.Any(p => MatchHostPattern(p, host)))
                return true;
        }
        if (allowHosts.Any(p => MatchHostPattern(p, host)))
        {
            if (allowCidrs.Length == 0 || allowCidrs.Any(c => c.Contains(ip)))
                return true;
        }
        foreach (var r in rules)
        {
            if (r.MatchesHostAndPort(host, port) && r.MatchesCidr(ip))
                return true;
        }
        return false;
    }

    async Task<IPAddress?> ResolveAndPinIpAsync(string host, int port, CancellationToken ct)
    {
        IPAddress[] candidates;
        if (host.Equals("192.168.127.254", StringComparison.Ordinal)
            || host.Equals("host.chrix.internal", StringComparison.OrdinalIgnoreCase)
            || host.EndsWith(".chrix.internal", StringComparison.OrdinalIgnoreCase))
        {
            candidates = [IPAddress.Loopback];
        }
        else if (IPAddress.TryParse(host, out var literal))
        {
            candidates = [literal];
        }
        else
        {
            try { candidates = await Dns.GetHostAddressesAsync(host, ct); }
            catch { return null; }
        }

        // Prefer IPv4 first for deterministic compatibility with local fixtures and guest networking.
        foreach (var ip in candidates.OrderBy(a => a.AddressFamily == AddressFamily.InterNetwork ? 0 : 1))
        {
            if (IsIpAllowedByPolicyOrRules(host, port, ip))
                return ip;
        }
        return null;
    }

    X509Certificate2 GetOrCreateLeafCert(string host, out bool disposeAfterUse)
    {
        disposeAfterUse = false;
        if (leafCertCache.TryGetValue(host, out var existing)) return existing;
        lock (caLock)
        {
            if (revoked || caCert == null || caKey == null)
                throw new ObjectDisposedException(nameof(SecretEgressProxy));
            if (leafCertCache.TryGetValue(host, out existing)) return existing;

            using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var req = new CertificateRequest($"CN={host}", leafKey, HashAlgorithmName.SHA256);
            var san = new SubjectAlternativeNameBuilder();
            if (IPAddress.TryParse(host, out var ip)) san.AddIpAddress(ip);
            else san.AddDnsName(host);
            req.CertificateExtensions.Add(san.Build());
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
            req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, critical: false));
            req.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromSubjectKeyIdentifier(caSki));

            byte[] serial = RandomNumberGenerator.GetBytes(16);
            serial[0] &= 0x7F;
            DateTimeOffset now = DateTimeOffset.UtcNow;
            using var signed = req.Create(caCert, now.AddMinutes(-5), now.AddHours(12), serial);
            using var combined = signed.CopyWithPrivateKey(leafKey);
            byte[] pfx = combined.Export(X509ContentType.Pfx);
            try
            {
                // UserKeySet ensures Windows Schannel accepts the server certificate cleanly;
                // every cached X509Certificate2 is explicitly Disposed on Revoke/Dispose.
                var cert = X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.UserKeySet);
                if (leafCertCache.Count < 256)
                {
                    leafCertCache[host] = cert;
                }
                else
                {
                    disposeAfterUse = true;
                }
                return cert;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pfx);
            }
        }
    }

    async Task AcceptLoopAsync()
    {
        try
        {
            while (!cts.IsCancellationRequested && !revoked)
            {
                var client = await listener.AcceptTcpClientAsync(cts.Token);
                client.NoDelay = true;
                long id = Interlocked.Increment(ref connSeq);
                var ac = new ActiveConnection(client);
                if (revoked || !active.TryAdd(id, ac))
                {
                    ac.Dispose();
                    continue;
                }
                _ = Task.Run(() => HandleClientAsync(id, ac));
            }
        }
        catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or SocketException) { }
    }

    async Task HandleClientAsync(long id, ActiveConnection ac)
    {
        try
        {
            using var stream = ac.Client.GetStream();
            var reader = new BufferedStreamReader(stream);
            byte[]? rawHdr = await reader.ReadHeadersBlockAsync(cts.Token);
            if (rawHdr == null) return;
            if (!TryParseRequestHead(rawHdr, out string method, out string target, out string version, out var headers, out string? parseErr))
            {
                await WriteSimpleResponseAsync(stream, 400, "Bad Request", parseErr ?? "malformed HTTP request", cts.Token);
                return;
            }
            _ = version;

            if (method.Equals("CONNECT", StringComparison.OrdinalIgnoreCase))
            {
                await HandleConnectAsync(ac, stream, target, cts.Token);
                return;
            }

            // Plain HTTP proxy request (absolute-form URI: http://host[:port]/path)
            await HandleHttpRequestCoreAsync(ac, reader, stream, method, target, headers, isHttpsTunnel: false, tunnelHost: null, tunnelPort: 0, cts.Token);
        }
        catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException or SocketException or AuthenticationException) { }
        finally
        {
            if (active.TryRemove(id, out var removed))
                removed.Dispose();
            else
                ac.Dispose();
        }
    }

    async Task HandleConnectAsync(ActiveConnection ac, NetworkStream clientStream, string authority, CancellationToken ct)
    {
        Interlocked.Increment(ref totalRequests);
        if (revoked)
        {
            Interlocked.Increment(ref blockedRequests);
            await WriteSimpleResponseAsync(clientStream, 403, "Forbidden", "egress proxy revoked", ct);
            return;
        }
        if (!TryParseHostPort(authority, defaultPort: 0, out string host, out int port) || port == 0)
        {
            Interlocked.Increment(ref blockedRequests);
            await WriteSimpleResponseAsync(clientStream, 400, "Bad Request", "invalid CONNECT authority", ct);
            return;
        }

        // Strict host allowlist check BEFORE dialing or terminating TLS!
        if (strictMode && !IsHostAllowedByPolicy(host, port) && !IPAddress.TryParse(host, out _))
        {
            Interlocked.Increment(ref blockedRequests);
            await WriteSimpleResponseAsync(clientStream, 403, "Forbidden", $"egress denied for host '{host}'", ct);
            return;
        }

        // Resolve & validate IP/CIDR BEFORE accepting CONNECT!
        IPAddress? pinnedIp = await ResolveAndPinIpAsync(host, port, ct);
        if (pinnedIp == null)
        {
            Interlocked.Increment(ref blockedRequests);
            await WriteSimpleResponseAsync(clientStream, 403, "Forbidden", $"egress denied for target '{host}:{port}'", ct);
            return;
        }

        if (!NeedsTlsInspection(host, port))
        {
            // Ordinary allowed host (no secret rule): pure blind TCP tunnel, zero MITM, zero secret injection!
            Interlocked.Increment(ref passthroughRequests);
            using var upstream = new Socket(pinnedIp.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            ac.AttachUpstream(upstream);
            try
            {
                using var dialCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                dialCts.CancelAfter(TimeSpan.FromSeconds(10));
                await upstream.ConnectAsync(new IPEndPoint(pinnedIp, port), dialCts.Token);
            }
            catch
            {
                await WriteSimpleResponseAsync(clientStream, 502, "Bad Gateway", "upstream connect failed", ct);
                return;
            }
            await clientStream.WriteAsync("HTTP/1.1 200 Connection Established\r\n\r\n"u8.ToArray(), ct);
            await clientStream.FlushAsync(ct);

            using var upStream = new NetworkStream(upstream, ownsSocket: false);
            var t1 = PumpHalfAsync(clientStream, upStream, ct);
            var t2 = PumpHalfAsync(upStream, clientStream, ct);
            await Task.WhenAny(t1, t2);
            try { upstream.Shutdown(SocketShutdown.Both); } catch { }
            try { ac.Client.Client.Shutdown(SocketShutdown.Both); } catch { }
            try { await Task.WhenAll(t1, t2); } catch { }
            return;
        }

        // Secret-bearing host: terminate guest-side TLS with ephemeral per-session CA, inspect HTTP/1.1, inject on exact match!
        await clientStream.WriteAsync("HTTP/1.1 200 Connection Established\r\n\r\n"u8.ToArray(), ct);
        await clientStream.FlushAsync(ct);

        X509Certificate2 leafCert = GetOrCreateLeafCert(host, out bool disposeLeaf);
        try
        {
            using var ssl = new SslStream(clientStream, leaveInnerStreamOpen: true);
            var serverOpts = new SslServerAuthenticationOptions
            {
                ServerCertificate = leafCert,
                ClientCertificateRequired = false,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            };
            await ssl.AuthenticateAsServerAsync(serverOpts, ct);

            var tlsReader = new BufferedStreamReader(ssl);
            bool keepGoing = true;
            while (keepGoing && !ct.IsCancellationRequested && !revoked)
            {
                byte[]? reqHdr = await tlsReader.ReadHeadersBlockAsync(ct);
                if (reqHdr == null) break;
                if (!TryParseRequestHead(reqHdr, out string method, out string reqTarget, out _, out var headers, out string? err))
                {
                    await WriteSimpleResponseAsync(ssl, 400, "Bad Request", err ?? "malformed HTTP request", ct);
                    break;
                }
                keepGoing = await HandleHttpRequestCoreAsync(ac, tlsReader, ssl, method, reqTarget, headers, isHttpsTunnel: true, tunnelHost: host, tunnelPort: port, ct);
            }
        }
        finally
        {
            if (disposeLeaf) leafCert.Dispose();
        }
    }

    static async Task PumpHalfAsync(Stream src, Stream dst, CancellationToken ct)
    {
        byte[] buf = new byte[16384];
        try
        {
            while (!ct.IsCancellationRequested)
            {
                int n = await src.ReadAsync(buf.AsMemory(0, buf.Length), ct);
                if (n == 0) break;
                await dst.WriteAsync(buf.AsMemory(0, n), ct);
                await dst.FlushAsync(ct);
            }
        }
        catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException or SocketException) { }
    }

    async Task<bool> HandleHttpRequestCoreAsync(
        ActiveConnection ac, BufferedStreamReader reader, Stream clientOut,
        string method, string target, List<(string Name, string Value)> headers,
        bool isHttpsTunnel, string? tunnelHost, int tunnelPort, CancellationToken ct)
    {
        Interlocked.Increment(ref totalRequests);
        if (revoked)
        {
            Interlocked.Increment(ref blockedRequests);
            await WriteSimpleResponseAsync(clientOut, 403, "Forbidden", "egress proxy revoked", ct);
            return false;
        }

        string scheme, targetHost, pathAndQuery;
        int targetPort;
        if (isHttpsTunnel)
        {
            scheme = "https";
            targetHost = tunnelHost!;
            targetPort = tunnelPort;
            // Enforce Host header matches CONNECT authority (prevents host-header smuggling inside TLS tunnel!)
            string? hostHdr = headers.FirstOrDefault(h => h.Name.Equals("Host", StringComparison.OrdinalIgnoreCase)).Value;
            if (string.IsNullOrWhiteSpace(hostHdr) || !TryParseHostPort(hostHdr, tunnelPort, out string hHost, out int hPort)
                || !hHost.Equals(tunnelHost, StringComparison.OrdinalIgnoreCase) || hPort != tunnelPort)
            {
                Interlocked.Increment(ref blockedRequests);
                await WriteSimpleResponseAsync(clientOut, 421, "Misdirected Request", "Host header does not match CONNECT authority", ct);
                return false;
            }
            if (target.StartsWith("https://", StringComparison.OrdinalIgnoreCase) || target.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
            {
                if (!Uri.TryCreate(target, UriKind.Absolute, out var abs) || !abs.Host.Equals(tunnelHost, StringComparison.OrdinalIgnoreCase))
                {
                    Interlocked.Increment(ref blockedRequests);
                    await WriteSimpleResponseAsync(clientOut, 421, "Misdirected Request", "request target authority mismatch", ct);
                    return false;
                }
                pathAndQuery = abs.PathAndQuery;
            }
            else
            {
                pathAndQuery = target;
            }
        }
        else
        {
            if (!Uri.TryCreate(target, UriKind.Absolute, out var uri) || !uri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase)
                || !string.IsNullOrEmpty(uri.UserInfo) || string.IsNullOrEmpty(uri.Host))
            {
                Interlocked.Increment(ref blockedRequests);
                await WriteSimpleResponseAsync(clientOut, 400, "Bad Request", "expected credential-free http:// absolute URI", ct);
                return false;
            }
            scheme = "http";
            targetHost = uri.Host.TrimEnd('.').ToLowerInvariant();
            targetPort = uri.IsDefaultPort ? 80 : uri.Port;
            pathAndQuery = uri.PathAndQuery;
        }

        if (!TryCanonicalizePath(pathAndQuery, out string canonicalPath, out string? pathErr))
        {
            Interlocked.Increment(ref blockedRequests);
            await WriteSimpleResponseAsync(clientOut, 400, "Bad Request", pathErr ?? "invalid path", ct);
            return false;
        }

        // Read request body cleanly before policy/upstream step so stream framing stays synchronized.
        byte[]? bodyBytes = await ReadRequestBodyAsync(reader, headers, ct);

        if (strictMode && !IsHostAllowedByPolicy(targetHost, targetPort) && !IPAddress.TryParse(targetHost, out _))
        {
            Interlocked.Increment(ref blockedRequests);
            await WriteSimpleResponseAsync(clientOut, 403, "Forbidden", $"egress denied for host '{targetHost}'", ct);
            return false;
        }

        IPAddress? pinnedIp = await ResolveAndPinIpAsync(targetHost, targetPort, ct);
        if (pinnedIp == null)
        {
            Interlocked.Increment(ref blockedRequests);
            await WriteSimpleResponseAsync(clientOut, 403, "Forbidden", $"egress denied for '{targetHost}:{targetPort}' (CIDR/host policy)", ct);
            return false;
        }

        // Evaluate blind credential injection rules strictly against (Host, Port, PinnedIP/CIDR, CanonicalPath, Header+Placeholder).
        var outHeaders = new List<(string Name, string Value)>(headers.Count);
        bool didInject = false;
        foreach (var (hName, hVal) in headers)
        {
            if (HopByHopHeaders.Contains(hName) || hName.Equals("Host", StringComparison.OrdinalIgnoreCase)
                || hName.Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
                continue;

            string effectiveVal = hVal;
            bool dropHeader = false;
            foreach (var rule in rules)
            {
                if (!hName.Equals(rule.Header, StringComparison.OrdinalIgnoreCase)) continue;
                if (!effectiveVal.Contains(rule.Placeholder, StringComparison.Ordinal)) continue;

                bool ruleAllowed = rule.MatchesHostAndPort(targetHost, targetPort)
                    && rule.MatchesCidr(pinnedIp)
                    && rule.MatchesPath(canonicalPath);

                if (!ruleAllowed)
                {
                    if (strictMode)
                    {
                        Interlocked.Increment(ref blockedRequests);
                        await WriteSimpleResponseAsync(clientOut, 403, "Forbidden",
                            $"secret rule '{rule.Name}' not authorized for {targetHost}:{targetPort}{canonicalPath}", ct);
                        return false;
                    }
                    // inject-only mode: NEVER inject real secret, and scrub placeholder header so nothing leaks.
                    dropHeader = true;
                    break;
                }

                if (!rule.TryGetSecretString(out string realSecret))
                {
                    Interlocked.Increment(ref blockedRequests);
                    await WriteSimpleResponseAsync(clientOut, 403, "Forbidden", "secret revoked", ct);
                    return false;
                }

                if (!string.IsNullOrEmpty(rule.Prefix) && effectiveVal.Equals(rule.Placeholder, StringComparison.Ordinal))
                    effectiveVal = rule.Prefix + realSecret;
                else
                    effectiveVal = effectiveVal.Replace(rule.Placeholder, realSecret, StringComparison.Ordinal);
                didInject = true;
                break;
            }

            if (!dropHeader)
                outHeaders.Add((hName, effectiveVal));
        }

        if (didInject) Interlocked.Increment(ref injectedRequests);
        else Interlocked.Increment(ref passthroughRequests);

        // Forward upstream via dedicated SocketsHttpHandler with:
        //   - AllowAutoRedirect = false (CRITICAL: never follow 302 with injected secret!)
        //   - ConnectCallback pinning exact validated IP (anti-DNS-rebinding)
        //   - Strict upstream TLS validation (host OS trust store or explicit --egress-upstream-ca)
        using var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.None,
            UseProxy = false,
            UseCookies = false,
            PooledConnectionLifetime = TimeSpan.Zero,
            ConnectCallback = async (ctx, dialCt) =>
            {
                var sock = new Socket(pinnedIp.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                ac.AttachUpstream(sock);
                try
                {
                    using var tCts = CancellationTokenSource.CreateLinkedTokenSource(dialCt, ct);
                    tCts.CancelAfter(TimeSpan.FromSeconds(15));
                    await sock.ConnectAsync(new IPEndPoint(pinnedIp, ctx.DnsEndPoint.Port), tCts.Token);
                    return new NetworkStream(sock, ownsSocket: true);
                }
                catch
                {
                    sock.Dispose();
                    throw;
                }
            },
        };
        if (scheme == "https")
        {
            handler.SslOptions = new SslClientAuthenticationOptions
            {
                TargetHost = targetHost,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            };
            if (upstreamCaCerts != null)
            {
                var caStore = upstreamCaCerts;
                handler.SslOptions.RemoteCertificateValidationCallback = (_, cert, _, errors) =>
                {
                    if (cert == null) return false;
                    // Hostname/SAN verification is ALWAYS mandatory!
                    if ((errors & (SslPolicyErrors.RemoteCertificateNameMismatch | SslPolicyErrors.RemoteCertificateNotAvailable)) != 0)
                        return false;
                    bool ownLeaf = cert is not X509Certificate2;
                    X509Certificate2 leaf = cert as X509Certificate2 ?? X509CertificateLoader.LoadCertificate(cert.GetRawCertData());
                    try
                    {
                        using var chain = new X509Chain();
                        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                        chain.ChainPolicy.CustomTrustStore.AddRange(caStore);
                        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
                        return chain.Build(leaf);
                    }
                    finally
                    {
                        if (ownLeaf) leaf.Dispose();
                    }
                };
            }
        }

        using var httpClient = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
        var uriBuilder = new UriBuilder(scheme, targetHost, targetPort);
        string fullUrl = $"{scheme}://{targetHost}:{(scheme == "https" && targetPort == 443 ? "" : scheme == "http" && targetPort == 80 ? "" : targetPort.ToString(CultureInfo.InvariantCulture))}";
        if (fullUrl.EndsWith(':')) fullUrl = fullUrl[..^1];
        fullUrl += pathAndQuery;

        using var upReq = new HttpRequestMessage(new HttpMethod(method), fullUrl)
        {
            Version = HttpVersion.Version11,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };
        string hostAuthority = (scheme == "https" && targetPort == 443) || (scheme == "http" && targetPort == 80)
            ? targetHost : $"{targetHost}:{targetPort}";
        upReq.Headers.Host = hostAuthority;

        ByteArrayContent? content = bodyBytes != null ? new ByteArrayContent(bodyBytes) : null;
        if (content != null) upReq.Content = content;

        foreach (var (hName, hVal) in outHeaders)
        {
            if (!upReq.Headers.TryAddWithoutValidation(hName, hVal) && content != null)
                content.Headers.TryAddWithoutValidation(hName, hVal);
        }

        HttpResponseMessage upResp;
        try
        {
            upResp = await httpClient.SendAsync(upReq, HttpCompletionOption.ResponseHeadersRead, ct);
        }
        catch (HttpRequestException ex)
        {
            int status = ex.InnerException is AuthenticationException ? 502 : 502;
            await WriteSimpleResponseAsync(clientOut, status, "Bad Gateway", "upstream request failed: " + ex.Message, ct);
            return false;
        }

        using (upResp)
        {
            await StreamUpstreamResponseAsync(upResp, method, clientOut, ct);
        }
        return false; // Connection: close after each response ensures deterministic stream framing
    }

    static async Task StreamUpstreamResponseAsync(HttpResponseMessage resp, string reqMethod, Stream dst, CancellationToken ct)
    {
        var sb = new StringBuilder(512);
        int code = (int)resp.StatusCode;
        string reason = string.IsNullOrWhiteSpace(resp.ReasonPhrase) ? resp.StatusCode.ToString() : resp.ReasonPhrase;
        sb.Append("HTTP/1.1 ").Append(code).Append(' ').Append(reason).Append("\r\n");

        bool noBody = reqMethod.Equals("HEAD", StringComparison.OrdinalIgnoreCase)
            || code is 204 or 304 || (code is >= 100 and < 200);
        long? contentLen = resp.Content.Headers.ContentLength;
        bool useChunked = !noBody && !contentLen.HasValue;
        foreach (var h in resp.Headers)
        {
            if (HopByHopHeaders.Contains(h.Key)) continue;
            foreach (string v in h.Value)
                sb.Append(h.Key).Append(": ").Append(v).Append("\r\n");
        }
        foreach (var h in resp.Content.Headers)
        {
            if (HopByHopHeaders.Contains(h.Key) || h.Key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase)) continue;
            foreach (string v in h.Value)
                sb.Append(h.Key).Append(": ").Append(v).Append("\r\n");
        }
        if (useChunked)
            sb.Append("Transfer-Encoding: chunked\r\n");
        else if (contentLen.HasValue)
            sb.Append("Content-Length: ").Append(contentLen.Value.ToString(CultureInfo.InvariantCulture)).Append("\r\n");
        sb.Append("Connection: close\r\n\r\n");

        await dst.WriteAsync(Encoding.ASCII.GetBytes(sb.ToString()), ct);
        await dst.FlushAsync(ct);
        if (noBody) return;

        await using var bodyStream = await resp.Content.ReadAsStreamAsync(ct);
        byte[] buf = new byte[16384];
        byte[] crlf = "\r\n"u8.ToArray();
        while (true)
        {
            int n = await bodyStream.ReadAsync(buf.AsMemory(0, buf.Length), ct);
            if (n == 0) break;
            if (useChunked)
            {
                await dst.WriteAsync(Encoding.ASCII.GetBytes(n.ToString("x", CultureInfo.InvariantCulture) + "\r\n"), ct);
                await dst.WriteAsync(buf.AsMemory(0, n), ct);
                await dst.WriteAsync(crlf, ct);
            }
            else
            {
                await dst.WriteAsync(buf.AsMemory(0, n), ct);
            }
            // Immediate flush guarantees zero-buffering SSE streaming!
            await dst.FlushAsync(ct);
        }
        if (useChunked)
        {
            await dst.WriteAsync("0\r\n\r\n"u8.ToArray(), ct);
            await dst.FlushAsync(ct);
        }
    }

    static async Task<byte[]?> ReadRequestBodyAsync(BufferedStreamReader reader, List<(string Name, string Value)> headers, CancellationToken ct)
    {
        bool isChunked = headers.Any(h => h.Name.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase)
            && h.Value.Contains("chunked", StringComparison.OrdinalIgnoreCase));
        var clHdr = headers.FirstOrDefault(h => h.Name.Equals("Content-Length", StringComparison.OrdinalIgnoreCase));
        if (isChunked)
        {
            using var ms = new MemoryStream();
            while (true)
            {
                string line = await reader.ReadLineAsync(ct);
                int semi = line.IndexOf(';');
                if (semi >= 0) line = line[..semi];
                if (!int.TryParse(line.Trim(), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out int chunkLen) || chunkLen < 0)
                    throw new InvalidDataException("invalid chunk size");
                if (chunkLen == 0)
                {
                    while (true)
                    {
                        string trailer = await reader.ReadLineAsync(ct);
                        if (trailer.Length == 0) break;
                    }
                    break;
                }
                if (ms.Length + chunkLen > MaxRequestBodyBytes)
                    throw new InvalidDataException("chunked request body exceeded limit");
                byte[] tmp = new byte[chunkLen];
                await reader.ReadExactAsync(tmp, 0, chunkLen, ct);
                ms.Write(tmp, 0, chunkLen);
                string endLine = await reader.ReadLineAsync(ct);
                if (endLine.Length != 0) throw new InvalidDataException("missing CRLF after chunk");
            }
            return ms.ToArray();
        }
        if (!string.IsNullOrEmpty(clHdr.Name))
        {
            if (!int.TryParse(clHdr.Value.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out int len) || len < 0 || len > MaxRequestBodyBytes)
                throw new InvalidDataException("invalid Content-Length");
            if (len == 0) return [];
            byte[] data = new byte[len];
            await reader.ReadExactAsync(data, 0, len, ct);
            return data;
        }
        return null;
    }

    static bool TryParseRequestHead(byte[] raw, out string method, out string target, out string version,
        out List<(string Name, string Value)> headers, out string? err)
    {
        method = target = version = "";
        headers = [];
        err = null;
        string text = Encoding.ASCII.GetString(raw);
        string[] lines = text.Split("\r\n");
        if (lines.Length < 2) { err = "empty request"; return false; }
        string[] reqParts = lines[0].Split(' ');
        if (reqParts.Length != 3 || !reqParts[2].StartsWith("HTTP/1.", StringComparison.Ordinal))
        {
            err = "invalid HTTP/1.x request line";
            return false;
        }
        method = reqParts[0];
        target = reqParts[1];
        version = reqParts[2];
        int hostCount = 0;
        bool hasCl = false, hasTe = false;
        for (int i = 1; i < lines.Length; i++)
        {
            string line = lines[i];
            if (line.Length == 0) break;
            if (line[0] is ' ' or '\t') { err = "obs-fold headers disallowed"; return false; }
            int colon = line.IndexOf(':');
            if (colon <= 0) { err = "malformed header"; return false; }
            string k = line[..colon].Trim();
            string v = line[(colon + 1)..].Trim();
            if (!HeaderNameRx.IsMatch(k)) { err = "invalid header name"; return false; }
            if (k.Equals("Host", StringComparison.OrdinalIgnoreCase)) hostCount++;
            if (k.Equals("Content-Length", StringComparison.OrdinalIgnoreCase)) hasCl = true;
            if (k.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase)) hasTe = true;
            headers.Add((k, v));
        }
        if (hostCount > 1) { err = "duplicate Host header"; return false; }
        if (hasCl && hasTe) { err = "ambiguous Content-Length and Transfer-Encoding"; return false; }
        return true;
    }

    static bool TryParseHostPort(string raw, int defaultPort, out string host, out int port)
    {
        host = "";
        port = defaultPort;
        string s = raw.Trim();
        if (string.IsNullOrEmpty(s) || s.Any(c => c <= ' ' || c == '@' || c == '/' || c == '\\'))
            return false;
        if (s.StartsWith('['))
        {
            int end = s.IndexOf(']');
            if (end <= 1) return false;
            host = s[1..end].ToLowerInvariant();
            if (end + 1 < s.Length)
            {
                if (s[end + 1] != ':' || !int.TryParse(s[(end + 2)..], out port) || port is < 1 or > 65535) return false;
            }
            return port is >= 1 and <= 65535;
        }
        int colon = s.LastIndexOf(':');
        if (colon > 0)
        {
            host = s[..colon].TrimEnd('.').ToLowerInvariant();
            if (!int.TryParse(s[(colon + 1)..], out port) || port is < 1 or > 65535) return false;
            return !string.IsNullOrEmpty(host);
        }
        host = s.TrimEnd('.').ToLowerInvariant();
        return !string.IsNullOrEmpty(host) && port is >= 1 and <= 65535;
    }

    static async Task WriteSimpleResponseAsync(Stream dst, int code, string reason, string body, CancellationToken ct)
    {
        byte[] payload = Encoding.UTF8.GetBytes(body + "\n");
        string head = $"HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {payload.Length}\r\nConnection: close\r\n\r\n";
        await dst.WriteAsync(Encoding.ASCII.GetBytes(head), ct);
        await dst.WriteAsync(payload, ct);
        await dst.FlushAsync(ct);
    }

    internal byte[] StatusJsonBytes()
    {
        var obj = new
        {
            enabled = !revoked,
            revoked,
            mode,
            blockDirectEgress,
            port = Port,
            proxyUrl = ProxyUrl,
            caPem = revoked ? "" : caPem,
            allowHosts,
            allowCidrs = allowCidrStrings,
            rules = rules.Select(r => new
            {
                name = r.Name,
                placeholder = r.Placeholder,
                guestEnv = r.GuestEnv,
                header = r.Header,
                prefix = r.Prefix,
                hosts = r.Hosts,
                ports = r.Ports,
                cidrs = r.CidrStrings,
                pathPrefixes = r.PathPrefixes,
            }).ToArray(),
            stats = new
            {
                totalRequests = TotalRequests,
                injectedRequests = InjectedRequests,
                passthroughRequests = PassthroughRequests,
                blockedRequests = BlockedRequests,
                activeConnections = active.Count,
            },
        };
        return JsonSerializer.SerializeToUtf8Bytes(obj, Workspace.Json);
    }

    internal void Revoke()
    {
        if (revoked) return;
        revoked = true;
        // 1. Immediately zero and discard all in-memory real secret byte arrays.
        foreach (var r in rules) r.Dispose();
        // 2. Cancel all in-flight upstream requests & SSE streams and stop accepting new connections.
        try { cts.Cancel(); } catch { }
        try { listener.Stop(); } catch { }
        // 3. Force-close every tracked client & upstream socket (SO_LINGER 0) for immediate cut.
        foreach (var kv in active)
            if (active.TryRemove(kv.Key, out var conn))
                conn.Dispose();
        // 4. Destroy ephemeral CA private key and all cached leaf certificates.
        lock (caLock)
        {
            foreach (var kv in leafCertCache)
                if (leafCertCache.TryRemove(kv.Key, out var c))
                    try { c.Dispose(); } catch { }
            try { caCert?.Dispose(); } catch { }
            caCert = null;
            try { caKey?.Dispose(); } catch { }
            caKey = null;
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0) return;
        Revoke();
        try { acceptLoop.Wait(2000); } catch { }
        if (upstreamCaCerts != null)
            foreach (var c in upstreamCaCerts)
                try { c.Dispose(); } catch { }
        cts.Dispose();
    }
}
