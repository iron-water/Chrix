// SPDX-License-Identifier: GPL-2.0-or-later
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Chrix.Product;

internal sealed class GuestFsRefusedException(int status, string message) : IOException(message)
{
    internal int Status { get; } = status;
}

internal sealed record GuestEntry(string Name, string Relative, bool IsDir, long Size, long MtimeFileTime);

/*
 * Shared resident guest filesystem client for both Explorer mount backends (`ProjFS` and `Cloud Files`).
 *
 * Uses one long-lived Broker control pipe (`GuestStream`) plus an authenticated 127.0.0.1 guest
 * loopback helper (`guest-http`) for metadata & directory mutations and byte-windowed `file-read` /
 * `file-write` transfers over the pipe. All path checks fail closed against `.`, `..`, NUL, control
 * bytes and Linux symlinks (`O_NOFOLLOW` / `lstat`). Read-only list/stat use a handle-relative
 * directory-fd fast path in the resident helper; mutation endpoints never use that fast path and
 * keep their path-based symlink checks and atomic replace/rename semantics.
 */
internal sealed class GuestWorkspaceClient : IDisposable
{
    internal const long MaxHydrate = 128L << 20;
    internal const int MaxListPages = 256;
    const int MaxEntriesPerPage = 128;
    const string HelpersDir = "/run/chrix-cf";
    const string PythonHelper = "list.py";
    const string ShellHelper = "list.sh";
    const string ServerHelper = "serve.py";

    readonly GuestStream stream;
    readonly Instance? metadataGuest;
    readonly CancellationToken stop;
    readonly string guestRoot;
    readonly int cacheMs;
    readonly object gate = new();
    readonly string token = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(24));
    readonly ConcurrentDictionary<string, (long Expiry, List<GuestEntry> Items)> listings = new(StringComparer.Ordinal);
    readonly ConcurrentDictionary<string, (long Expiry, GuestEntry? Entry)> statCache = new(StringComparer.Ordinal);
    bool helpersReady, posixOnly;
    int port;

    internal GuestWorkspaceClient(Instance guest, string guestRoot, int cacheMs = 5000, CancellationToken stop = default)
    {
        stream = new GuestStream(Workspace.Pipe(guest));
        metadataGuest = guest.Architecture == "arm64" ? guest : null;
        this.stop = stop;
        string trimmed = guestRoot.TrimEnd('/');
        this.guestRoot = trimmed.Length > 0 ? trimmed : "/";
        this.cacheMs = Math.Max(500, cacheMs);
    }

    static string PortFile => HelpersDir + "/port";

    static readonly string PythonSource = string.Join('\n', new[]
    {
        "import os, shutil, stat, sys",
        "out = sys.stdout.buffer",
        "def rec(*parts):",
        "    out.write(b'\\0'.join(p.encode('utf-8', 'surrogateescape') for p in parts) + b'\\0')",
        "def entries(d):",
        "    a = os.lstat(d)",
        "    if stat.S_ISLNK(a.st_mode) or not stat.S_ISDIR(a.st_mode): sys.exit(2)",
        "    found = []",
        "    with os.scandir(d) as it:",
        "        for e in it:",
        "            if e.name.startswith('.chrix-sync-'): continue",
        "            try: st = e.stat(follow_symlinks=False)",
        "            except OSError: continue",
        "            if stat.S_ISLNK(st.st_mode): continue",
        "            if stat.S_ISDIR(st.st_mode): found.append((e.name, 'd', '0', str(int(st.st_mtime))))",
        "            elif stat.S_ISREG(st.st_mode): found.append((e.name, 'f', str(st.st_size), str(int(st.st_mtime))))",
        "    return sorted(found, key=lambda x: x[0])",
        "cmd = sys.argv[1]",
        "if cmd == 'list':",
        "    after, limit, n = sys.argv[3], int(sys.argv[4]), 0",
        "    for row in entries(sys.argv[2]):",
        "        if after and row[0] <= after: continue",
        "        if n >= limit: break",
        "        rec(row[1], row[2], row[3], row[0]); n += 1",
        "elif cmd == 'stat':",
        "    try: st = os.lstat(sys.argv[2])",
        "    except FileNotFoundError: sys.exit(2)",
        "    if stat.S_ISLNK(st.st_mode): sys.exit(13)",
        "    if stat.S_ISDIR(st.st_mode): rec('d', '0', str(int(st.st_mtime)), 'x')",
        "    elif stat.S_ISREG(st.st_mode): rec('f', str(st.st_size), str(int(st.st_mtime)), 'x')",
        "    else: sys.exit(13)",
        "elif cmd == 'replace':",
        "    tmp, dst = sys.argv[2], sys.argv[3]",
        "    os.makedirs(os.path.dirname(dst), exist_ok=True)",
        "    try: st = os.lstat(dst)",
        "    except FileNotFoundError: st = None",
        "    if st is not None and (stat.S_ISLNK(st.st_mode) or stat.S_ISDIR(st.st_mode)):",
        "        os.unlink(tmp); sys.exit(21)",
        "    os.chmod(tmp, 0o644)",
        "    os.replace(tmp, dst)",
        "elif cmd == 'delete':",
        "    p = sys.argv[2]",
        "    try: st = os.lstat(p)",
        "    except FileNotFoundError: sys.exit(0)",
        "    if stat.S_ISLNK(st.st_mode): sys.exit(22)",
        "    shutil.rmtree(p) if stat.S_ISDIR(st.st_mode) else os.unlink(p)",
        "elif cmd == 'rename':",
        "    src, dst = sys.argv[2], sys.argv[3]",
        "    st = os.lstat(src)",
        "    if stat.S_ISLNK(st.st_mode): sys.exit(22)",
        "    os.makedirs(os.path.dirname(dst), exist_ok=True)",
        "    os.replace(src, dst)",
        "else:",
        "    sys.exit(2)",
        "",
    });

    static readonly string ShellSource = string.Join('\n', new[]
    {
        "set -u",
        "rec(){ printf '%s\\0' \"$1\" \"$2\" \"$3\" \"$4\"; }",
        "case $1 in",
        "list)",
        "  cd \"$2\" 2>/dev/null || exit 2",
        "  for f in * .*; do",
        "    case $f in .|..|.chrix-sync-*) continue;; esac",
        "    [ -e \"$f\" ] || [ -L \"$f\" ] || continue",
        "    [ -L \"$f\" ] && continue",
        "    case $f in *[[:cntrl:]]*) continue;; esac",
        "    if [ -d \"$f\" ]; then rec d 0 \"$(date -r \"$f\" +%s 2>/dev/null || echo 0)\" \"$f\"",
        "    elif [ -f \"$f\" ]; then rec f \"$(wc -c < \"$f\")\" \"$(date -r \"$f\" +%s 2>/dev/null || echo 0)\" \"$f\"",
        "    fi",
        "  done ;;",
        "stat)",
        "  [ -L \"$2\" ] && exit 13",
        "  if [ -d \"$2\" ]; then rec d 0 \"$(date -r \"$2\" +%s 2>/dev/null || echo 0)\" x",
        "  elif [ -f \"$2\" ]; then rec f \"$(wc -c < \"$2\")\" \"$(date -r \"$2\" +%s 2>/dev/null || echo 0)\" x",
        "  else exit 2; fi ;;",
        "replace) mkdir -p \"$(dirname \"$3\")\" && chmod 644 \"$2\" && mv -f \"$2\" \"$3\" ;;",
        "delete) [ -L \"$2\" ] && exit 22; rm -rf \"$2\" ;;",
        "rename) [ -L \"$2\" ] && exit 22; mkdir -p \"$(dirname \"$3\")\" && mv -f \"$2\" \"$3\" ;;",
        "mkdir) mkdir -p \"$2\" ;;",
        "*) exit 2 ;;",
        "esac",
        "",
    });

    static readonly string ServerSource = string.Join('\n', new[]
    {
        "import base64, http.server, json, os, shutil, socketserver, stat, sys, time",
        "from urllib.parse import urlparse, parse_qs",
        "IDLE = 900",
        "TOKEN = sys.stdin.read().strip()",
        "",
        "def out(handler, code, payload):",
        "    body = json.dumps(payload).encode()",
        "    handler.send_response(code)",
        "    handler.send_header('Content-Type', 'application/json')",
        "    handler.send_header('Content-Length', str(len(body)))",
        "    handler.send_header('Connection', 'close')",
        "    handler.end_headers()",
        "    handler.wfile.write(body)",
        "",
        "def name(entry):",
        "    return base64.b64encode(entry.encode('utf-8', 'surrogateescape')).decode('ascii')",
        "",
        "def parent_leaf(target):",
        "    if target == '/': return '/', None",
        "    cut = target.rstrip('/').rfind('/')",
        "    if cut <= 0: return '/', target.lstrip('/')",
        "    return target[:cut] or '/', target[cut + 1:]",
        "",
        "def stat_handle(target):",
        "    if target == '/': return os.lstat('/')",
        "    parent, leaf = parent_leaf(target)",
        "    flags = os.O_DIRECTORY | getattr(os, 'O_PATH', os.O_RDONLY)",
        "    fd = os.open(parent, flags)",
        "    try:",
        "        return os.stat(leaf, dir_fd=fd, follow_symlinks=False)",
        "    finally:",
        "        os.close(fd)",
        "",
        "def scan_handle(target):",
        "    fd = os.open(target, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)",
        "    try:",
        "        rows = []",
        "        for entry in os.listdir(fd):",
        "            if entry.startswith('.chrix-sync-'): continue",
        "            try: st = os.stat(entry, dir_fd=fd, follow_symlinks=False)",
        "            except OSError: continue",
        "            if stat.S_ISLNK(st.st_mode): continue",
        "            if stat.S_ISDIR(st.st_mode): rows.append((entry, 'd', 0, int(st.st_mtime)))",
        "            elif stat.S_ISREG(st.st_mode): rows.append((entry, 'f', st.st_size, int(st.st_mtime)))",
        "        return rows",
        "    finally:",
        "        os.close(fd)",
        "",
        "class Handler(http.server.BaseHTTPRequestHandler):",
        "    protocol_version = 'HTTP/1.1'",
        "    def log_message(self, *args):",
        "        pass",
        "    def authed(self):",
        "        if self.headers.get('X-Chrix-Token') != TOKEN:",
        "            out(self, 403, {'error': 'forbidden'})",
        "            return False",
        "        return True",
        "    def q(self, key):",
        "        values = parse_qs(urlparse(self.path).query, keep_blank_values=True)",
        "        return values.get(key, [''])[0]",
        "    def do_GET(self):",
        "        global LAST",
        "        if not self.authed(): return",
        "        LAST = time.time()",
        "        path = self.path.split('?', 1)[0]",
        "        try:",
        "            if path == '/list': self.list_dir()",
        "            elif path == '/stat': self.stat_entry()",
        "            elif path == '/ping': out(self, 200, {'ok': True, 'pid': os.getpid()})",
        "            elif path == '/shutdown': out(self, 200, {'ok': True}); os._exit(0)",
        "            else: out(self, 404, {'error': 'unknown'})",
        "        except SystemExit:",
        "            raise",
        "        except FileNotFoundError as e:",
        "            out(self, 404, {'error': str(e)})",
        "        except PermissionError as e:",
        "            out(self, 403, {'error': str(e)})",
        "        except OSError as e:",
        "            out(self, 409, {'error': str(e), 'errno': e.errno})",
        "        except Exception as e:",
        "            out(self, 500, {'error': str(e)})",
        "    def do_POST(self):",
        "        global LAST",
        "        if not self.authed(): return",
        "        LAST = time.time()",
        "        path = self.path.split('?', 1)[0]",
        "        try:",
        "            if path == '/replace': self.op_replace()",
        "            elif path == '/delete': self.op_delete()",
        "            elif path == '/rename': self.op_rename()",
        "            elif path == '/mkdir': self.op_mkdir()",
        "            else: out(self, 404, {'error': 'unknown'})",
        "        except FileNotFoundError as e:",
        "            out(self, 404, {'error': str(e)})",
        "        except PermissionError as e:",
        "            out(self, 403, {'error': str(e)})",
        "        except OSError as e:",
        "            out(self, 409, {'error': str(e), 'errno': e.errno})",
        "        except Exception as e:",
        "            out(self, 500, {'error': str(e)})",
        "    def list_dir(self):",
        "        target = self.q('path')",
        "        after = self.q('after')",
        "        limit = int(self.q('limit') or '128')",
        "        info = os.lstat(target)",
        "        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):",
        "            return out(self, 412, {'error': 'not a directory'})",
        "        rows = scan_handle(target)",
        "        rows.sort(key=lambda r: r[0])",
        "        page = [r for r in rows if r[0] > after][:limit]",
        "        out(self, 200, {'entries': [{'n': name(r[0]), 'd': r[1] == 'd', 's': r[2], 'm': r[3]} for r in page]})",
        "    def stat_entry(self):",
        "        target = self.q('path')",
        "        info = stat_handle(target)",
        "        if stat.S_ISLNK(info.st_mode):",
        "            return out(self, 403, {'error': 'symlink refused'})",
        "        if stat.S_ISDIR(info.st_mode):",
        "            return out(self, 200, {'d': True, 's': 0, 'm': int(info.st_mtime)})",
        "        if stat.S_ISREG(info.st_mode):",
        "            return out(self, 200, {'d': False, 's': info.st_size, 'm': int(info.st_mtime)})",
        "        return out(self, 412, {'error': 'unsupported node type'})",
        "    def op_replace(self):",
        "        tmp, dst = self.q('tmp'), self.q('dst')",
        "        os.makedirs(os.path.dirname(dst), exist_ok=True)",
        "        try: info = os.lstat(dst)",
        "        except FileNotFoundError: info = None",
        "        if info is not None and (stat.S_ISLNK(info.st_mode) or stat.S_ISDIR(info.st_mode)):",
        "            os.unlink(tmp); return out(self, 409, {'error': 'target is not a regular file'})",
        "        os.chmod(tmp, 0o644)",
        "        os.replace(tmp, dst)",
        "        out(self, 200, {'ok': True})",
        "    def op_delete(self):",
        "        target = self.q('path')",
        "        info = os.lstat(target)",
        "        if stat.S_ISLNK(info.st_mode): return out(self, 403, {'error': 'refusing symlink'})",
        "        shutil.rmtree(target) if stat.S_ISDIR(info.st_mode) else os.unlink(target)",
        "        out(self, 200, {'ok': True})",
        "    def op_rename(self):",
        "        src, dst = self.q('src'), self.q('dst')",
        "        if stat.S_ISLNK(os.lstat(src).st_mode): return out(self, 403, {'error': 'refusing symlink'})",
        "        os.makedirs(os.path.dirname(dst), exist_ok=True)",
        "        os.replace(src, dst)",
        "        out(self, 200, {'ok': True})",
        "    def op_mkdir(self):",
        "        os.makedirs(self.q('path'), exist_ok=True)",
        "        out(self, 200, {'ok': True})",
        "",
        "LAST = time.time()",
        "class Loop(socketserver.ThreadingTCPServer):",
        "    allow_reuse_address = False",
        "    daemon_threads = True",
        "server = Loop(('127.0.0.1', int(sys.argv[1])), Handler)",
        "with open(sys.argv[2], 'w') as f:",
        "    f.write(str(server.server_address[1]))",
        "pid = os.fork()",
        "if pid > 0:",
        "    print(json.dumps({'port': server.server_address[1]}), flush=True)",
        "    os._exit(0)",
        "os.setsid()",
        "devnull = os.open('/dev/null', os.O_RDWR)",
        "for fd in (0, 1, 2): os.dup2(devnull, fd)",
        "if devnull > 2: os.close(devnull)",
        "server.timeout = 30",
        "while time.time() - LAST < IDLE:",
        "    server.handle_request()",
        "",
    });

    internal void EnsureHelpers()
    {
        lock (gate)
        {
            if (helpersReady) return;
            var probe = Run("/bin/sh", ["-c",
                "umask 077 && mkdir -p /run/chrix-cf && chmod 700 /run/chrix-cf && rm -f /run/chrix-cf/serve.py /run/chrix-cf/list.py /run/chrix-cf/list.sh /run/chrix-cf/port /run/chrix-cf/token && command -v python3 >/dev/null 2>&1"]);
            posixOnly = probe.Exit != 0;
            if (metadataGuest == null && !posixOnly && stream.TryWriteFile(HelpersDir + "/" + ServerHelper, Encoding.UTF8.GetBytes(ServerSource)))
            {
                StartServer();
            }
            if (posixOnly || port == 0)
            {
                EnsureOneShotHelpersLocked();
            }
            helpersReady = true;
        }
    }

    void EnsureOneShotHelpersLocked()
    {
        _ = Run("/bin/mkdir", ["-p", HelpersDir]);
        if (!stream.TryWriteFile(HelpersDir + "/" + PythonHelper, Encoding.UTF8.GetBytes(PythonSource)))
            throw new IOException("could not install the guest listing helper");
        if (!stream.TryWriteFile(HelpersDir + "/" + ShellHelper, Encoding.UTF8.GetBytes(ShellSource)))
            throw new IOException("could not install the guest listing helper");
    }

    (int Exit, byte[] Stdout, byte[] Stderr) Run(string program, string[] args, int timeout = 60)
    {
        var reply = stream.Run(program, args, timeout);
        return (reply.Exit, reply.Stdout, reply.Stderr);
    }

    void StartServer()
    {
        try
        {
            var op = GuestProgram.Pack("/usr/bin/python3", [HelpersDir + "/" + ServerHelper, "0", PortFile], "/", Encoding.ASCII.GetBytes(token), 30);
            var reply = stream.Call(op, 30);
            var (stdout, stderr) = GuestProgram.Split(reply);
            if (reply.Exit != 0)
            {
                Console.Error.WriteLine($"[guest-fs] daemon launch failed exit={reply.Exit}: {Encoding.UTF8.GetString(stderr).Trim()}");
                return;
            }
            using var doc = JsonDocument.Parse(stdout);
            if (doc.RootElement.TryGetProperty("port", out var pel) && pel.GetInt32() is > 0 and < 65536 && pel.GetInt32() is var p)
                port = p;
        }
        catch (Exception e) when (e is IOException or TimeoutException or OperationCanceledException or FormatException or JsonException)
        {
            Console.Error.WriteLine($"[guest-fs] daemon launch error: {e.Message}");
            port = 0;
        }
    }

    // Returns null only when no resident HTTP daemon is active/reachable (transport unavailable),
    // so callers fall back to one-shot helpers. Deterministic HTTP 4xx errors keep the daemon alive
    // and raise GuestFsRefusedException immediately so pre-delete/pre-rename vetoes stay sub-ms.
    byte[]? Http(string target, string method = "GET", int timeout = 20)
    {
        if (port == 0) return null;
        int status;
        byte[] body;
        try
        {
            var hdrs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["X-Chrix-Token"] = token };
            var op = GuestHttp.BuildOperation(port, target, method, hdrs, [], Math.Clamp(timeout, 1, 30));
            var reply = stream.Call(op, timeout);
            if (reply.Exit != 0)
            {
                Console.Error.WriteLine($"[guest-fs] guest-http port={port} target={target} failed exit={reply.Exit}; switching to one-shot helpers");
                port = 0;
                EnsureOneShotHelpersLocked();
                return null;
            }
            (status, _, _, body) = GuestHttp.Read(Convert.FromBase64String(reply.Base64), method);
        }
        catch (Exception e) when (e is IOException or InvalidDataException or TimeoutException or OperationCanceledException or FormatException or ArgumentException)
        {
            port = 0;
            EnsureOneShotHelpersLocked();
            return null;
        }

        if (status == 200) return body;
        if (status >= 500) { port = 0; EnsureOneShotHelpersLocked(); return null; }

        string detail = $"HTTP {status}";
        try
        {
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.TryGetProperty("error", out var errEl) && errEl.GetString() is { } msg)
                detail = msg;
        }
        catch (JsonException) { }
        throw new GuestFsRefusedException(status, detail);
    }

    static string Esc(string value) => Uri.EscapeDataString(value);

    string GuestPath(string rel)
    {
        string clean = rel.Replace('\\', '/').Trim('/');
        if (clean.Length == 0) return guestRoot;
        foreach (string segment in clean.Split('/'))
            if (segment.Length == 0 || segment is "." or ".." || segment.Contains('\0'))
                throw new InvalidDataException("unsafe mount path: " + rel);
        return guestRoot == "/" ? "/" + clean : guestRoot + "/" + clean;
    }

    static readonly UTF8Encoding StrictUtf8 = new(false, true);

    static long Time(long unix) => DateTimeOffset.FromUnixTimeSeconds(Math.Clamp(unix, 0, 253402300799)).ToFileTime();

    internal static bool IsPortableName(string name)
    {
        if (name.Length is 0 or > 255 || name is "." or "..") return false;
        if (name[^1] is '.' or ' ') return false;
        foreach (char ch in name)
        {
            if (ch < 0x20 || ch == 0x7f) return false;
            if (ch is '\\' or '/' or ':' or '*' or '?' or '"' or '<' or '>' or '|') return false;
        }
        return true;
    }

    List<GuestEntry> ParseJson(byte[] body, string rel)
    {
        using var doc = JsonDocument.Parse(body);
        var result = new List<GuestEntry>();
        foreach (var item in doc.RootElement.GetProperty("entries").EnumerateArray())
        {
            bool isDir = item.GetProperty("d").GetBoolean();
            long size = item.GetProperty("s").GetInt64();
            long mtime = item.GetProperty("m").GetInt64();
            string encoded = item.GetProperty("n").GetString() ?? "";
            string name;
            try { name = StrictUtf8.GetString(Convert.FromBase64String(encoded)); }
            catch (Exception e) when (e is FormatException or DecoderFallbackException) { continue; }
            if (!IsPortableName(name)) continue;
            string child = rel.Length == 0 ? name : rel + "/" + name;
            result.Add(new GuestEntry(name, child, isDir, isDir ? 0 : Math.Max(0, size), Time(mtime)));
        }
        return result;
    }

    List<GuestEntry> ParseNul(byte[] payload, string rel)
    {
        var fields = new List<string>();
        int start = 0;
        for (int i = 0; i < payload.Length; i++)
        {
            if (payload[i] != 0) continue;
            fields.Add(Encoding.UTF8.GetString(payload, start, i - start));
            start = i + 1;
        }
        if (fields.Count % 4 != 0) throw new InvalidDataException("guest listing framing");
        var result = new List<GuestEntry>();
        for (int i = 0; i < fields.Count; i += 4)
        {
            string kind = fields[i], size = fields[i + 1], mtime = fields[i + 2], name = fields[i + 3];
            if (kind is not ("d" or "f")) continue;
            if (!IsPortableName(name)) continue;
            if (!long.TryParse(size, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out long bytes)) continue;
            if (!long.TryParse(mtime, System.Globalization.NumberStyles.AllowLeadingSign, System.Globalization.CultureInfo.InvariantCulture, out long unix)) continue;
            string child = rel.Length == 0 ? name : rel + "/" + name;
            result.Add(new GuestEntry(name, child, kind == "d", kind == "d" ? 0 : Math.Max(0, bytes), Time(unix)));
        }
        return result;
    }

    List<GuestEntry> ListPageOneShot(string path, string rel, string after)
    {
        var run = posixOnly
            ? Run("/bin/sh", [HelpersDir + "/" + ShellHelper, "list", path])
            : Run("/usr/bin/python3", [HelpersDir + "/" + PythonHelper, "list", path, after, MaxEntriesPerPage.ToString(System.Globalization.CultureInfo.InvariantCulture)]);
        if (run.Exit != 0) throw new IOException($"guest list failed ({run.Exit}) for {rel}: {Encoding.UTF8.GetString(run.Stderr).Trim()}");
        return ParseNul(run.Stdout, rel);
    }

    internal List<GuestEntry> List(string rel)
    {
        string key = rel.Replace('\\', '/').Trim('/');
        if (listings.TryGetValue(key, out var cached) && cached.Expiry > Environment.TickCount64)
            return cached.Items;

        List<GuestEntry> items;
        lock (gate)
        {
            EnsureHelpers();
            string path = GuestPath(key);
            items = metadataGuest != null ? GuestFiles.ProjectionList(metadataGuest, path, key, stop) : ListWithHelpers(path, key);
        }

        long exp = Environment.TickCount64 + cacheMs;
        if (listings.Count > 4096) listings.Clear();
        listings[key] = (exp, items);
        if (statCache.Count > 16384) statCache.Clear();
        foreach (var e in items) statCache[e.Relative] = (exp, e);
        return items;
    }

    List<GuestEntry> ListWithHelpers(string path, string key)
    {
        List<GuestEntry> items = [];
        string after = "";
        for (int page = 0; page < MaxListPages; page++)
        {
            List<GuestEntry> entries = [];
            if (port != 0)
            {
                byte[]? body = Http("/list?path=" + Esc(path) + "&after=" + Esc(after)
                    + "&limit=" + MaxEntriesPerPage.ToString(System.Globalization.CultureInfo.InvariantCulture));
                if (body != null) entries = ParseJson(body, key);
            }
            if (port == 0) entries = ListPageOneShot(path, key, after);
            items.AddRange(entries);
            if (posixOnly || entries.Count < MaxEntriesPerPage) break;
            after = entries[^1].Name;
        }
        return items;
    }

    static readonly HashSet<string> ShellProbeNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "desktop.ini", "thumbs.db", "ehthumbs.db", "ehthumbs_vista.db",
        "folder.jpg", "folder.gif", "folder.ico", "autorun.inf",
        "target.lnk", "albumartsmall.jpg", ".ds_store"
    };

    internal GuestEntry? TryStat(string rel)
    {
        string key = rel.Replace('\\', '/').Trim('/');
        long now = Environment.TickCount64;
        if (statCache.TryGetValue(key, out var hit) && hit.Expiry > now)
            return hit.Entry;

        // If the parent directory listing is already fresh in cache and this entry was not populated
        // into statCache (including case-insensitive lookup on Windows Explorer probes), avoid a guest
        // round-trip for non-existent Windows shell probe files (desktop.ini, Thumbs.db, folder.jpg, ...).
        if (key.Length > 0)
        {
            int slash = key.LastIndexOf('/');
            string parent = slash > 0 ? key[..slash] : "";
            string leaf = slash >= 0 ? key[(slash + 1)..] : key;
            if (!listings.TryGetValue(parent, out var parentCache) || parentCache.Expiry <= now)
            {
                // When Explorer probes a Windows shell metadata file before enumerating the folder,
                // one List(parent) call populates the entire directory and eliminates 10-30 sequential guest RPCs.
                if (ShellProbeNames.Contains(leaf))
                {
                    try { _ = List(parent); } catch { }
                    listings.TryGetValue(parent, out parentCache);
                    now = Environment.TickCount64;
                }
            }
            if (parentCache.Items != null && parentCache.Expiry > now)
            {
                foreach (var it in parentCache.Items)
                {
                    if (it.Name.Equals(leaf, StringComparison.OrdinalIgnoreCase))
                        return it;
                }
                return null;
            }
        }

        GuestEntry? resolved = null;
        lock (gate)
        {
            EnsureHelpers();
            string path = GuestPath(key);
            if (port != 0)
            {
                try
                {
                    byte[]? body = Http("/stat?path=" + Esc(path));
                    if (body != null)
                    {
                        using var doc = JsonDocument.Parse(body);
                        bool isDir = doc.RootElement.GetProperty("d").GetBoolean();
                        long size = doc.RootElement.GetProperty("s").GetInt64();
                        long mtime = doc.RootElement.GetProperty("m").GetInt64();
                        string leaf = key.Length == 0 ? "" : key[(key.LastIndexOf('/') + 1)..];
                        resolved = new GuestEntry(leaf, key, isDir, isDir ? 0 : Math.Max(0, size), Time(mtime));
                    }
                }
                catch (GuestFsRefusedException ex) when (ex.Status == 404)
                {
                    statCache[key] = (Environment.TickCount64 + Math.Min(cacheMs, 1500), null);
                    return null;
                }
            }
            if (metadataGuest != null)
                resolved = GuestFiles.ProjectionStat(metadataGuest, path, key, stop);
            else if (resolved == null && port == 0)
            {
                var run = posixOnly
                    ? Run("/bin/sh", [HelpersDir + "/" + ShellHelper, "stat", path])
                    : Run("/usr/bin/python3", [HelpersDir + "/" + PythonHelper, "stat", path]);
                if (run.Exit == 2)
                {
                    statCache[key] = (Environment.TickCount64 + Math.Min(cacheMs, 1500), null);
                    return null;
                }
                if (run.Exit != 0) throw new IOException($"guest stat failed ({run.Exit}) for {key}");
                var entries = ParseNul(run.Stdout, key);
                if (entries.Count != 1) throw new IOException("guest stat framing");
                resolved = entries[0] with { Name = key.Length == 0 ? "" : key[(key.LastIndexOf('/') + 1)..], Relative = key };
            }
        }
        if (resolved != null) statCache[key] = (Environment.TickCount64 + cacheMs, resolved);
        return resolved;
    }

    internal GuestEntry StatFile(string rel)
    {
        var entry = TryStat(rel);
        if (entry == null || entry.IsDir) throw new IOException($"guest stat failed for {rel}");
        return entry;
    }

    internal byte[] ReadRange(string rel, long offset, long length)
    {
        if (length == 0) return [];
        if (length < 0 || length > MaxHydrate) throw new IOException("read length out of range");
        lock (gate) { return stream.ReadRange(GuestPath(rel), offset, length); }
    }

    internal void Write(string rel, byte[] content)
    {
        if (content.LongLength > MaxHydrate) throw new IOException("file exceeds the mount write limit");
        lock (gate)
        {
            EnsureHelpers();
            string target = GuestPath(rel);
            int slash = target.LastIndexOf('/');
            string parent = slash <= 0 ? "/" : target[..slash];
            string temp = (parent == "/" ? "" : parent) + "/.chrix-sync-" + Guid.NewGuid().ToString("N");
            if (!stream.TryWriteFile(temp, content))
            {
                MkdirLocked(parent);
                stream.WriteFile(temp, content);
            }
            bool replaced = port != 0 && Http("/replace?tmp=" + Esc(temp) + "&dst=" + Esc(target), "POST") != null;
            if (!replaced)
            {
                string[] script = posixOnly
                    ? [HelpersDir + "/" + ShellHelper, "replace", temp, target]
                    : [HelpersDir + "/" + PythonHelper, "replace", temp, target];
                var run = Run(posixOnly ? "/bin/sh" : "/usr/bin/python3", script);
                if (run.Exit != 0) throw new IOException($"guest replace failed ({run.Exit}) for {rel}");
            }
        }
        Invalidate(rel);
    }

    void MkdirLocked(string guestPath)
    {
        var run = Run("/bin/mkdir", ["-p", guestPath]);
        if (run.Exit != 0) throw new IOException($"guest mkdir failed ({run.Exit}) for {guestPath}");
    }

    internal void Mkdir(string rel)
    {
        lock (gate)
        {
            EnsureHelpers();
            string path = GuestPath(rel);
            if (port != 0 && Http("/mkdir?path=" + Esc(path), "POST") != null) { Invalidate(rel); return; }
            MkdirLocked(path);
        }
        Invalidate(rel);
    }

    internal void Delete(string rel)
    {
        lock (gate)
        {
            EnsureHelpers();
            string path = GuestPath(rel);
            if (path == guestRoot) throw new InvalidDataException("refusing to delete the mount root");
            if (port != 0)
            {
                try
                {
                    if (Http("/delete?path=" + Esc(path), "POST") != null) { Invalidate(rel); return; }
                }
                catch (GuestFsRefusedException ex) when (ex.Status == 404)
                {
                    Invalidate(rel);
                    return;
                }
            }
            var run = posixOnly
                ? Run("/bin/sh", [HelpersDir + "/" + ShellHelper, "delete", path])
                : Run("/usr/bin/python3", [HelpersDir + "/" + PythonHelper, "delete", path]);
            if (run.Exit != 0) throw new IOException($"guest delete failed ({run.Exit}) for {rel}");
        }
        Invalidate(rel);
    }

    internal void Rename(string oldRel, string newRel)
    {
        lock (gate)
        {
            EnsureHelpers();
            string source = GuestPath(oldRel), target = GuestPath(newRel);
            if (port != 0 && Http("/rename?src=" + Esc(source) + "&dst=" + Esc(target), "POST") != null)
            {
                Invalidate(oldRel);
                Invalidate(newRel);
                return;
            }
            var run = posixOnly
                ? Run("/bin/sh", [HelpersDir + "/" + ShellHelper, "rename", source, target])
                : Run("/usr/bin/python3", [HelpersDir + "/" + PythonHelper, "rename", source, target]);
            if (run.Exit != 0) throw new IOException($"guest rename failed ({run.Exit}) for {oldRel}");
        }
        Invalidate(oldRel);
        Invalidate(newRel);
    }

    internal void Invalidate(string rel)
    {
        string clean = rel.Replace('\\', '/').Trim('/');
        if (clean.Length == 0) { listings.Clear(); statCache.Clear(); return; }
        listings.TryRemove(clean, out _);
        statCache.TryRemove(clean, out _);
        int slash = clean.LastIndexOf('/');
        listings.TryRemove(slash > 0 ? clean[..slash] : "", out _);
    }

    internal void Shutdown()
    {
        lock (gate)
        {
            if (port == 0) return;
            try { _ = Http("/shutdown", "GET", 10); }
            catch (Exception e) when (e is IOException or TimeoutException or OperationCanceledException) { }
            port = 0;
        }
    }

    public void Dispose() => Shutdown();
}
