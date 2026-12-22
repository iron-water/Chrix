// SPDX-License-Identifier: GPL-2.0-or-later
using System.Formats.Tar;
using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Chrix.Product;

internal sealed record IsolatedReference(string Registry, string Repository, string Selector, bool ByDigest)
{
    internal string Name => Registry + "/" + Repository + (ByDigest ? "@" : ":") + Selector;
    internal static IsolatedReference Parse(string input, string tag = "")
    {
        if (input.Length is < 1 or > 512 || input.Contains("://", StringComparison.Ordinal) || input.Contains('\\')) throw IsolatedFault.Bad("invalid image reference");
        var suffix = input.Split('@');
        if (suffix.Length > 2 || suffix.Length == 2 && !IsolatedValues.Digest(suffix[1])) throw IsolatedFault.Bad("invalid image digest");
        string name = suffix[0];
        int split = name.LastIndexOf(':');
        string? originalTag = split > name.LastIndexOf('/') ? name[(split + 1)..] : null;
        if (originalTag != null) name = name[..split];
        string selector = suffix.Length == 2 ? suffix[1] : tag.Length != 0 ? tag : originalTag ?? "latest";
        if (suffix.Length == 2 && tag != "" || suffix.Length == 1 && !Regex.IsMatch(selector, @"\A[\w][\w.-]{0,127}\z", RegexOptions.CultureInvariant | RegexOptions.ECMAScript))
            throw IsolatedFault.Bad("invalid image tag");
        var parts = name.Split('/');
        string registry = "docker.io";
        if (parts.Length > 1 && (parts[0].Contains('.') || parts[0].Contains(':') || parts[0] == "localhost"))
        {
            registry = parts[0]; parts = parts[1..];
            if (!Regex.IsMatch(registry, @"\A[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::[1-9][0-9]{0,4})?\z", RegexOptions.CultureInvariant)) throw IsolatedFault.Bad("invalid registry host");
        }
        if (parts.Any(p => !Regex.IsMatch(p, @"\A[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*\z", RegexOptions.CultureInvariant)))
            throw IsolatedFault.Bad("invalid image repository");
        if (registry is "index.docker.io" or "registry-1.docker.io") registry = "docker.io";
        if (registry == "docker.io" && parts.Length == 1) parts = ["library", .. parts];
        return new(registry, string.Join('/', parts), selector, suffix.Length == 2);
    }
    internal string Display => (Registry != "docker.io" ? Registry + "/" + Repository : Repository.StartsWith("library/", StringComparison.Ordinal) ? Repository[8..] : Repository)
        + (ByDigest ? "@" : ":") + Selector;
}

// Broker-owned OCI store. Untrusted tar pathnames are never used as host filesystem paths.
// A descriptor is only publishable after checking digest, exact size, config platform and DiffIDs.
internal sealed class IsolatedImages : IDisposable
{
    internal const string OciManifest = "application/vnd.oci.image.manifest.v1+json", OciIndex = "application/vnd.oci.image.index.v1+json";
    const string DockerManifest = "application/vnd.docker.distribution.manifest.v2+json", DockerIndex = "application/vnd.docker.distribution.manifest.list.v2+json";
    const string RefAnnotation = "org.opencontainers.image.ref.name";
    const int MetadataLimit = 4 << 20;
    static readonly HttpClient Client = new(new SocketsHttpHandler
    {
        AllowAutoRedirect = false, UseCookies = false, UseProxy = false, ConnectTimeout = TimeSpan.FromSeconds(12),
        MaxConnectionsPerServer = 4, MaxResponseHeadersLength = 32
    }) { Timeout = Timeout.InfiniteTimeSpan };
    readonly string root, blobs, temp;
    readonly HashSet<string> registries, redirectHosts;
    readonly SemaphoreSlim operation = new(1, 1);
    internal IsolatedImages(string storeRoot, IReadOnlyCollection<string> registries, IReadOnlyCollection<string> redirectHosts)
    {
        root = Path.Combine(storeRoot, "content"); blobs = Path.Combine(root, "sha256"); temp = Path.Combine(root, "staging");
        foreach (var d in new[] { root, blobs, temp }) { Directory.CreateDirectory(d); IsolatedStore.NoLink(d); }
        this.registries = new(registries, StringComparer.OrdinalIgnoreCase);
        this.redirectHosts = new(redirectHosts, StringComparer.OrdinalIgnoreCase);
    }
    public void Dispose() => operation.Dispose();
    internal string Temporary() => Path.Combine(temp, Guid.NewGuid().ToString("N") + ".tar");
    static JsonElement Attr(JsonElement value, string field) => IsolatedValues.At(value, field);
    static string Field(JsonElement value, string field) => IsolatedValues.Text(value, field);
    static JsonElement Parse(byte[] bytes)
    {
        using var d = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 32 });
        return d.RootElement.Clone();
    }
    internal object ManifestSummary(IsolatedImage image, string[] containers)
    {
        using var input = File.OpenRead(Blob(image.Digest));
        if (input.Length is < 1 or > MetadataLimit) throw new InvalidDataException("invalid local image manifest");
        using var manifest = JsonDocument.Parse(input);
        string mediaType = Field(manifest.RootElement, "mediaType");
        if (mediaType == "") mediaType = OciManifest;
        var platform = new { os = "linux", architecture = image.Arch };
        return new { ID = image.Digest, Descriptor = new { digest = image.Digest, size = input.Length, mediaType, platform },
            Available = true, Kind = "image", Size = new { Total = image.Size, Content = image.Size },
            ImageData = new { Platform = platform, Containers = containers, Size = new { Unpacked = 0L } } };
    }
    string Blob(string digest)
    {
        if (!IsolatedValues.Digest(digest)) throw new InvalidDataException("invalid OCI digest");
        string p = Path.Combine(blobs, digest[7..]); IsolatedStore.NoLink(p); return p;
    }
    sealed record Descriptor(string Digest, long Size, string Media, JsonElement Platform)
    {
        internal static Descriptor Read(JsonElement e)
        {
            string digest = Field(e, "digest"), media = Field(e, "mediaType");
            var bytes = Attr(e, "size");
            if (!IsolatedValues.Digest(digest) || bytes.ValueKind != JsonValueKind.Number || !bytes.TryGetInt64(out long n) || n is < 1 or > IsolatedBody.Limit || media.Length > 192)
                throw new InvalidDataException("invalid OCI descriptor");
            if (!IsolatedValues.Default(Attr(e, "urls"))) throw IsolatedFault.Unsupported("foreign OCI blob URLs are unsupported");
            return new(digest, n, media, Attr(e, "platform"));
        }
    }
    static async Task<string> Verify(string path, long size, CancellationToken ct)
    {
        using var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 65536, FileOptions.SequentialScan);
        if (f.Length != size) throw new InvalidDataException("OCI descriptor length mismatch");
        return "sha256:" + Convert.ToHexStringLower(await SHA256.HashDataAsync(f, ct));
    }
    async Task Check(Descriptor d, CancellationToken ct)
    {
        if (await Verify(Blob(d.Digest), d.Size, ct) != d.Digest) throw new InvalidDataException("OCI content digest mismatch");
    }
    async Task Install(string path, string digest, long length, CancellationToken ct)
    {
        string final = Blob(digest);
        if (File.Exists(final))
        {
            if (await Verify(final, length, ct) != digest) throw new InvalidDataException("existing OCI content failed verification");
            return;
        }
        File.Move(path, final, false);
    }
    async Task<Descriptor> PutBytes(byte[] bytes, string media, CancellationToken ct, string expected = "")
    {
        string digest = IsolatedValues.Sha(bytes);
        if (expected != "" && digest != expected) throw new InvalidDataException("manifest digest mismatch");
        string stage = Temporary();
        try
        {
            using (var f = new FileStream(stage, FileMode.CreateNew, FileAccess.Write, FileShare.None)) { await f.WriteAsync(bytes, ct); f.Flush(true); }
            await Install(stage, digest, bytes.Length, ct);
            return new(digest, bytes.Length, media, default);
        }
        finally { File.Delete(stage); }
    }
    async Task<(Descriptor Config, Descriptor[] Layers, JsonElement ConfigDoc)> Inspect(Descriptor manifest, CancellationToken ct, bool verifyLayers = true)
    {
        if (manifest.Size > MetadataLimit || manifest.Media is not (OciManifest or DockerManifest or "")) throw new InvalidDataException("not an OCI platform manifest");
        await Check(manifest, ct);
        var doc = Parse(await File.ReadAllBytesAsync(Blob(manifest.Digest), ct));
        if (IsolatedValues.Number(doc, "schemaVersion") != 2) throw new InvalidDataException("invalid image manifest version");
        var config = Descriptor.Read(Attr(doc, "config"));
        if (config.Size > MetadataLimit || config.Media is not ("application/vnd.oci.image.config.v1+json" or "application/vnd.docker.container.image.v1+json"))
            throw new InvalidDataException("invalid image config descriptor");
        await Check(config, ct);
        var configDoc = Parse(await File.ReadAllBytesAsync(Blob(config.Digest), ct));
        var layers = IsolatedValues.Array(doc, "layers").Select(Descriptor.Read).ToArray();
        string[] diffIds = IsolatedValues.Strings(Attr(configDoc, "rootfs"), "diff_ids");
        if (diffIds.Length != layers.Length || diffIds.Any(x => !IsolatedValues.Digest(x))) throw new InvalidDataException("OCI image DiffIDs do not match manifest");
        if (verifyLayers)
        {
            for (int i = 0; i < layers.Length; i++)
            {
                var d = layers[i];
                await Check(d, ct);
                using var content = File.OpenRead(Blob(d.Digest));
                using Stream layer = d.Media switch
                {
                    "application/vnd.oci.image.layer.v1.tar+gzip" or "application/vnd.docker.image.rootfs.diff.tar.gzip" => new GZipStream(content, CompressionMode.Decompress),
                    "application/vnd.oci.image.layer.v1.tar" or "application/vnd.docker.image.rootfs.diff.tar" => content,
                    _ => throw IsolatedFault.Unsupported("unsupported OCI layer compression or type")
                };
                using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                long expanded = 0; byte[] buffer = new byte[65536];
                for (int n; (n = await layer.ReadAsync(buffer, ct)) != 0;)
                {
                    if ((expanded += n) > IsolatedBody.Limit) throw IsolatedFault.Bad("expanded OCI layer exceeds storage limit");
                    hash.AppendData(buffer, 0, n);
                }
                if ("sha256:" + Convert.ToHexStringLower(hash.GetHashAndReset()) != diffIds[i]) throw new InvalidDataException("OCI layer DiffID mismatch");
            }
        }
        return (config, layers, configDoc);
    }
    async Task<IsolatedImage> Register(Descriptor manifest, string arch, CancellationToken ct)
    {
        var (config, layers, doc) = await Inspect(manifest, ct);
        if (Field(doc, "os") != "linux" || Field(doc, "architecture") != arch ||
            arch == "arm64" && Field(doc, "variant") is not ("" or "v8")) throw new InvalidDataException("image platform mismatch");
        JsonElement runtime = Attr(doc, "config");
        if (runtime.ValueKind is not (JsonValueKind.Object or JsonValueKind.Null or JsonValueKind.Undefined)) throw new InvalidDataException("invalid image config");
        if (runtime.ValueKind is JsonValueKind.Undefined or JsonValueKind.Null) runtime = JsonSerializer.SerializeToElement(new { });
        DateTimeOffset.TryParse(Field(doc, "created"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var created);
        return new(manifest.Digest, config.Digest, arch, config.Size + layers.Sum(x => x.Size), created, runtime);
    }

    internal sealed record Credentials(string Username, string Password, string IdentityToken, string RegistryToken)
    {
        internal static Credentials FromHeader(string value, string registry)
        {
            if (value == "") return new("", "", "", "");
            try
            {
                string b64 = value.Replace('-', '+').Replace('_', '/'); b64 = b64.PadRight((b64.Length + 3) / 4 * 4, '=');
                var json = Parse(Convert.FromBase64String(b64));
                string server = Field(json, "serveraddress");
                if (server != "")
                {
                    if (!Uri.TryCreate(server.Contains("://", StringComparison.Ordinal) ? server : "https://" + server, UriKind.Absolute, out var u) ||
                        u.Scheme != "https" || u.UserInfo != "" || u.Authority != registry && !(registry == "docker.io" && u.Authority is "index.docker.io" or "registry-1.docker.io"))
                        throw new IsolatedFault(403, "registry credentials do not match requested registry");
                }
                return new(Field(json, "username"), Field(json, "password"), Field(json, "identitytoken"), Field(json, "registrytoken"));
            }
            catch (Exception e) when (e is FormatException or JsonException) { throw IsolatedFault.Bad("invalid registry auth header"); }
        }
    }
    internal Credentials AdmitPull(IsolatedReference reference, string authHeader)
    {
        if (!registries.Contains(reference.Registry)) throw new IsolatedFault(403, "registry not in the isolated pull policy");
        var auth = Credentials.FromHeader(authHeader, reference.Registry);
        if (auth.IdentityToken != "") throw IsolatedFault.Unsupported("registry refresh-token authentication is not configured");
        return auth;
    }
    internal async Task<IsolatedImage> Pull(IsolatedReference reference, string arch, string authHeader, CancellationToken ct)
    {
        var auth = AdmitPull(reference, authHeader);
        string server = reference.Registry == "docker.io" ? "registry-1.docker.io" : reference.Registry;
        var uri = new Uri("https://" + server + "/v2/" + reference.Repository + "/");
        string bearer = auth.RegistryToken;
        await operation.WaitAsync(ct);
        try
        {
            async Task<HttpResponseMessage> Request(string path, bool manifest, long offset = 0)
            {
                Uri current = new(uri, path);
                for (int attempt = 0; attempt < 5; attempt++)
                {
                    using var req = new HttpRequestMessage(HttpMethod.Get, current);
                    if (manifest) req.Headers.TryAddWithoutValidation("Accept", string.Join(", ", OciIndex, DockerIndex, OciManifest, DockerManifest));
                    if (offset != 0) req.Headers.Range = new RangeHeaderValue(offset, null);
                    if (uri.Authority == current.Authority && bearer != "") req.Headers.Authorization = new("Bearer", bearer);
                    var rsp = await Client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct);
                    if (rsp.StatusCode == HttpStatusCode.Unauthorized && uri.Authority == current.Authority && attempt == 0 && bearer == "")
                    {
                        using (rsp)
                        {
                            var challenge = rsp.Headers.WwwAuthenticate.FirstOrDefault(x => x.Scheme.Equals("Bearer", StringComparison.OrdinalIgnoreCase));
                            if (challenge == null) throw new IsolatedFault(403, "registry authentication refused");
                            var fields = Regex.Matches(challenge.Parameter ?? "", "(?:^|,)[ ]*([a-z]+)=\"([^\"\\r\\n]*)\"").Cast<Match>()
                                .ToDictionary(x => x.Groups[1].Value, x => x.Groups[2].Value, StringComparer.Ordinal);
                            if (!fields.TryGetValue("realm", out var realm) || !Uri.TryCreate(realm, UriKind.Absolute, out var tokenUri) ||
                                tokenUri.Scheme != "https" || tokenUri.UserInfo != "" || tokenUri.Fragment != "" ||
                                tokenUri.Authority != uri.Authority && !(reference.Registry == "docker.io" && tokenUri.Authority == "auth.docker.io"))
                                throw new IsolatedFault(403, "unapproved registry token service");
                            // Construct the pull scope ourselves; never blindly lift a challenge's wider scope.
                            var tokenUrl = new UriBuilder(tokenUri) { Query = "service=" + Uri.EscapeDataString(fields.GetValueOrDefault("service") ?? "") +
                                "&scope=" + Uri.EscapeDataString("repository:" + reference.Repository + ":pull") };
                            using var tr = new HttpRequestMessage(HttpMethod.Get, tokenUrl.Uri);
                            if (auth.Username != "" || auth.Password != "") tr.Headers.Authorization = new("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes(auth.Username + ":" + auth.Password)));
                            using var reply = await Client.SendAsync(tr, HttpCompletionOption.ResponseHeadersRead, ct);
                            if (!reply.IsSuccessStatusCode) throw new IsolatedFault(403, "registry token request refused");
                            var token = Parse(await Metadata(reply, ct));
                            bearer = Field(token, "token"); if (bearer == "") bearer = Field(token, "access_token");
                            if (bearer.Length == 0 || bearer.Any(c => c <= ' ' || c >= '\u007f')) throw new IsolatedFault(403, "invalid registry token");
                        }
                        continue;
                    }
                    if ((int)rsp.StatusCode is 301 or 302 or 303 or 307 or 308)
                    {
                        using (rsp)
                        {
                            var loc = rsp.Headers.Location ?? throw IsolatedFault.Unavailable("registry redirect has no location");
                            current = new Uri(current, loc);
                            if (current.Scheme != "https" || current.UserInfo != "" || current.Fragment != "" ||
                                current.Authority != uri.Authority && (manifest || !redirectHosts.Contains(current.Authority)))
                                throw new IsolatedFault(403, "registry redirect outside pull policy");
                        }
                        continue;
                    }
                    if (rsp.IsSuccessStatusCode) return rsp;
                    using (rsp)
                    {
                        if (rsp.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden) throw new IsolatedFault(403, "registry access refused");
                        if (rsp.StatusCode == HttpStatusCode.NotFound && manifest) throw IsolatedFault.Missing("registry image");
                        throw IsolatedFault.Unavailable("registry download unavailable");
                    }
                }
                throw IsolatedFault.Unavailable("registry redirect limit exceeded");
            }
            async Task<Descriptor> Manifest(string selector, string expected = "", long? size = null)
            {
                using var response = await Request("manifests/" + selector, true);
                byte[] data = await Metadata(response, ct);
                if (size != null && size != data.Length) throw new InvalidDataException("platform manifest length mismatch");
                string media = Field(Parse(data), "mediaType");
                if (media == "") media = response.Content.Headers.ContentType?.MediaType ?? "";
                string actual = IsolatedValues.Sha(data);
                if (response.Headers.TryGetValues("Docker-Content-Digest", out var announced) && announced.SingleOrDefault() != actual)
                    throw new InvalidDataException("registry manifest digest disagrees with content");
                return await PutBytes(data, media, ct, expected);
            }
            var selected = await Manifest(reference.Selector, reference.ByDigest ? reference.Selector : "");
            if (selected.Media is OciIndex or DockerIndex)
            {
                var index = Parse(await File.ReadAllBytesAsync(Blob(selected.Digest), ct));
                var d = IsolatedValues.Array(index, "manifests").Select(Descriptor.Read).FirstOrDefault(x => PlatformMatches(x.Platform, arch))
                    ?? throw IsolatedFault.Missing("registry image platform");
                selected = await Manifest(d.Digest, d.Digest, d.Size);
            }
            if (selected.Media is not (OciManifest or DockerManifest)) throw IsolatedFault.Unsupported("unsupported OCI manifest type");
            var doc = Parse(await File.ReadAllBytesAsync(Blob(selected.Digest), ct));
            var config = Descriptor.Read(Attr(doc, "config"));
            if (config.Size > MetadataLimit) throw IsolatedFault.Bad("image config exceeds metadata limit");
            foreach (var d in new[] { config }.Concat(IsolatedValues.Array(doc, "layers").Select(Descriptor.Read)))
                await Download(d, offset => Request("blobs/" + d.Digest, false, offset), ct);
            return await Register(selected, arch, ct);
        }
        finally { operation.Release(); }
    }
    static bool PlatformMatches(JsonElement p, string arch) => Field(p, "os") == "linux" && Field(p, "architecture") == arch &&
        Field(p, "variant") is "" or "v8";
    static async Task<byte[]> Metadata(HttpResponseMessage response, CancellationToken ct)
    {
        using var content = await response.Content.ReadAsStreamAsync(ct);
        byte[] bytes = new byte[MetadataLimit + 1];
        int size = await content.ReadAtLeastAsync(bytes.AsMemory(), bytes.Length, false, ct);
        if (size > MetadataLimit) throw new InvalidDataException("OCI metadata limit");
        return bytes[..size];
    }
    async Task Download(Descriptor d, Func<long, Task<HttpResponseMessage>> request, CancellationToken ct)
    {
        if (File.Exists(Blob(d.Digest))) { await Check(d, ct); return; }
        string file = Path.Combine(temp, d.Digest[7..] + ".part"); IsolatedStore.NoLink(file);
        using (var output = new FileStream(file, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None))
        {
            for (int attempt = 0; attempt < 3; attempt++)
            {
                long start = output.Length;
                if (start == d.Size) break;
                if (start > d.Size) { output.SetLength(0); start = 0; }
                try
                {
                    using var rsp = await request(start);
                    if (rsp.StatusCode == HttpStatusCode.OK) { output.SetLength(0); start = 0; }
                    else if (rsp.StatusCode != HttpStatusCode.PartialContent || start == 0 || rsp.Content.Headers.ContentRange is not { Unit: "bytes" } range ||
                        range.From != start || range.To != d.Size - 1 || range.Length != d.Size)
                        throw new InvalidDataException("invalid OCI resume Content-Range");
                    if (rsp.Content.Headers.ContentLength is long n && n != d.Size - start) throw new InvalidDataException("wrong OCI blob length");
                    output.Position = start;
                    using var source = await rsp.Content.ReadAsStreamAsync(ct);
                    await CopySized(source, output, d.Size - start, ct);
                    output.Flush(true);
                    break;
                }
                catch (IOException) when (attempt < 2 && !ct.IsCancellationRequested) { }
                catch (HttpRequestException) when (attempt < 2 && !ct.IsCancellationRequested) { }
            }
        }
        if (await Verify(file, d.Size, ct) != d.Digest) { File.Delete(file); throw new InvalidDataException("OCI blob digest mismatch"); }
        await Install(file, d.Digest, d.Size, ct);
    }
    static async Task CopySized(Stream source, Stream output, long size, CancellationToken ct)
    {
        byte[] bytes = new byte[65536];
        while (size != 0)
        {
            int got = await source.ReadAsync(bytes.AsMemory(0, (int)Math.Min(bytes.Length, size)), ct);
            if (got == 0) throw new EndOfStreamException("short OCI blob");
            await output.WriteAsync(bytes.AsMemory(0, got), ct); size -= got;
        }
        if (await source.ReadAsync(bytes.AsMemory(0, 1), ct) != 0) throw new InvalidDataException("oversized OCI blob");
    }

    internal async Task<(IsolatedImage Image, string[] Names)[]> Load(string archive, string arch, CancellationToken ct)
    {
        await operation.WaitAsync(ct);
        var paths = new Dictionary<string, (string Path, long Size)>(StringComparer.Ordinal);
        var staged = new List<string>();
        try
        {
            using var file = File.OpenRead(archive);
            int a = file.ReadByte(), b = file.ReadByte(); file.Position = 0;
            using Stream content = a == 0x1f && b == 0x8b ? new GZipStream(file, CompressionMode.Decompress) : file;
            using var input = new TarReader(content);
            long total = 0;
            while (await input.GetNextEntryAsync(false, ct) is { } entry)
            {
                if (entry.EntryType is TarEntryType.Directory) continue;
                if (entry.EntryType is not (TarEntryType.RegularFile or TarEntryType.V7RegularFile) || entry.DataStream == null ||
                    entry.Length is < 0 or > IsolatedBody.Limit || paths.Count > 2048 || (total += entry.Length) > 2 * IsolatedBody.Limit)
                    throw new InvalidDataException("unsupported OCI archive entry");
                string name = entry.Name.StartsWith("./", StringComparison.Ordinal) ? entry.Name[2..] : entry.Name;
                if (name.Contains('\\') || name.Split('/').Any(p => p is "" or ".." or ".") || paths.ContainsKey(name))
                    throw new InvalidDataException("invalid or duplicate OCI archive entry");
                string path = Temporary(); staged.Add(path);
                using (var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    await CopySized(entry.DataStream, output, entry.Length, ct); output.Flush(true);
                }
                if (name.StartsWith("blobs/sha256/", StringComparison.Ordinal))
                {
                    string digest = "sha256:" + name[13..];
                    if (!IsolatedValues.Digest(digest) || await Verify(path, entry.Length, ct) != digest) throw new InvalidDataException("OCI archive blob digest mismatch");
                    await Install(path, digest, entry.Length, ct);
                    path = Blob(digest);
                }
                paths.Add(name, (path, entry.Length));
            }
            async Task<JsonElement> Read(string name)
            {
                if (!paths.TryGetValue(name, out var value) || value.Size > MetadataLimit) throw new InvalidDataException("missing or oversized archive metadata");
                return Parse(await File.ReadAllBytesAsync(value.Path, ct));
            }
            var loaded = new List<(IsolatedImage, string[])>();
            if (paths.ContainsKey("index.json") && paths.ContainsKey("oci-layout"))
            {
                if (Field(await Read("oci-layout"), "imageLayoutVersion") != "1.0.0") throw new InvalidDataException("unsupported OCI layout version");
                var index = await Read("index.json");
                foreach (var field in IsolatedValues.Array(index, "manifests"))
                {
                    var d = Descriptor.Read(field);
                    if (PlatformMatches(d.Platform, arch) || !IsolatedValues.Some(d.Platform))
                    {
                        var aliases = Field(Attr(field, "annotations"), RefAnnotation);
                        if (d.Media is OciIndex or DockerIndex)
                        {
                            await Check(d, ct);
                            if (d.Size > MetadataLimit) throw new InvalidDataException("nested image index too large");
                            d = IsolatedValues.Array(Parse(await File.ReadAllBytesAsync(Blob(d.Digest), ct)), "manifests").Select(Descriptor.Read)
                                .FirstOrDefault(x => PlatformMatches(x.Platform, arch)) ?? throw IsolatedFault.Missing("archive image platform");
                        }
                        var image = await Register(d, arch, ct);
                        // OCI ref names are optional and some exporters use unqualified annotations.
                        loaded.Add((image, aliases == "" ? [] : [IsolatedReference.Parse(aliases).Name]));
                    }
                }
            }
            else
            {
                var docker = await Read("manifest.json");
                foreach (var item in docker.EnumerateArray())
                {
                    string cfg = Field(item, "Config");
                    var configDoc = await Read(cfg);
                    if (Field(configDoc, "architecture") != arch || Field(configDoc, "os") != "linux") continue;
                    async Task<object> Stage(string name, string media)
                    {
                        if (!paths.TryGetValue(name, out var entry)) throw new InvalidDataException("missing Docker archive member");
                        string digest = await Verify(entry.Path, entry.Size, ct);
                        string installed = Blob(digest);
                        if (installed != entry.Path) await Install(entry.Path, digest, entry.Size, ct);
                        paths[name] = (installed, entry.Size);
                        return new { mediaType = media, digest, size = entry.Size };
                    }
                    var config = await Stage(cfg, "application/vnd.oci.image.config.v1+json");
                    var layers = new List<object>();
                    foreach (var layer in IsolatedValues.Strings(item, "Layers"))
                    {
                        if (!paths.TryGetValue(layer, out var entry)) throw new InvalidDataException("missing Docker layer");
                        bool gzip;
                        using (var f = File.OpenRead(entry.Path)) gzip = f.ReadByte() == 0x1f && f.ReadByte() == 0x8b;
                        layers.Add(await Stage(layer, "application/vnd.oci.image.layer.v1.tar" + (gzip ? "+gzip" : "")));
                    }
                    var d = await PutBytes(JsonSerializer.SerializeToUtf8Bytes(new { schemaVersion = 2, mediaType = OciManifest, config, layers }), OciManifest, ct);
                    loaded.Add((await Register(d, arch, ct), IsolatedValues.Strings(item, "RepoTags").Select(x => IsolatedReference.Parse(x).Name).ToArray()));
                }
            }
            if (loaded.Count == 0) throw IsolatedFault.Missing("archive image platform");
            return loaded.ToArray();
        }
        finally { foreach (var p in staged) File.Delete(p); operation.Release(); }
    }
    internal static string GuestTag(string digest) => "chrix.local/isolated/" + digest[7..] + ":verified";
    internal async Task<string> Export(IEnumerable<(IsolatedImage Image, string[] Names)> items, bool docker, CancellationToken ct)
    {
        string path = Temporary();
        try
        {
            using var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            using var tar = new TarWriter(output, TarEntryFormat.Pax, leaveOpen: true);
            var written = new HashSet<string>(StringComparer.Ordinal);
            var index = new List<object>(); var legacy = new List<object>();
            async Task Add(Descriptor d)
            {
                if (!written.Add(d.Digest)) return;
                await Check(d, ct);
                using var blob = File.OpenRead(Blob(d.Digest));
                await tar.WriteEntryAsync(new PaxTarEntry(TarEntryType.RegularFile, "blobs/sha256/" + d.Digest[7..]) { DataStream = blob }, ct);
            }
            foreach (var (item, names) in items)
            {
                string manifestPath = Blob(item.Digest);
                var d = new Descriptor(item.Digest, new FileInfo(manifestPath).Length, "", default);
                var (config, layers, _) = await Inspect(d, ct, false);
                await Add(d); await Add(config);
                foreach (var layer in layers) await Add(layer);
                var media = Field(Parse(await File.ReadAllBytesAsync(manifestPath, ct)), "mediaType");
                if (media is not (DockerManifest or OciManifest)) media = OciManifest;
                foreach (string name in names.DefaultIfEmpty(GuestTag(item.Digest)))
                    index.Add(new { mediaType = media, digest = d.Digest, size = d.Size, platform = new { os = "linux", architecture = item.Arch },
                        annotations = new Dictionary<string, string> { [RefAnnotation] = name, ["io.containerd.image.name"] = name } });
                if (docker) legacy.Add(new { Config = "blobs/sha256/" + config.Digest[7..], RepoTags = names, Layers = layers.Select(x => "blobs/sha256/" + x.Digest[7..]).ToArray() });
            }
            async Task MetadataEntry(string name, object value)
            {
                using var data = new MemoryStream(JsonSerializer.SerializeToUtf8Bytes(value));
                await tar.WriteEntryAsync(new PaxTarEntry(TarEntryType.RegularFile, name) { DataStream = data }, ct);
            }
            await MetadataEntry("oci-layout", new { imageLayoutVersion = "1.0.0" });
            await MetadataEntry("index.json", new { schemaVersion = 2, mediaType = OciIndex, manifests = index });
            if (docker) await MetadataEntry("manifest.json", legacy);
            await tar.DisposeAsync(); output.Flush(true);
            return path;
        }
        catch { File.Delete(path); throw; }
    }
}
