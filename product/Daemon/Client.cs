// SPDX-License-Identifier: GPL-2.0-or-later
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Chrix.Sdk;

namespace Chrix.Product;

internal static class Client
{
    const int CopyBuffer = 32768;

    internal static bool TryRun(string[] args, out int exit)
    {
        exit = 0;
        if (args.Length == 0 || args[0] is "help" or "--help" or "daemon" or "--internal-app" || Compatibility.IsPrivateEntry(args))
            return false;
        if ((args[0] is "admin-cache" or "setup-admin" or "admin-net" or "host-info" or "capabilities" or "tier" || (args[0] == "etw" && args.Length > 1 && args[1] == "capture"))
            && string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("CHRIX_PIPE")))
            return false;

        // Backwards-compatible local spelling. Never grant host administration
        // options on a client-selected endpoint or to a cli.invoke request.
        if (args[0] is "boot" or "start" && args[^1] == "--admin-opt-in" &&
            string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("CHRIX_PIPE")) &&
            HostCapabilities.QueryElevation().Elevated)
            args = args[..^1];

        using var cancelled = new CancellationTokenSource();
        bool detached = false;
        ConsoleCancelEventHandler onBreak = (_, e) =>
        {
            e.Cancel = true;
            if (args[0] == "shell" && e.SpecialKey == ConsoleSpecialKey.ControlBreak) Volatile.Write(ref detached, true);
            cancelled.Cancel();
        };
        Console.CancelKeyPress += onBreak;
        try { exit = RunAsync(args, cancelled.Token).GetAwaiter().GetResult(); }
        catch (OperationCanceledException) when (cancelled.IsCancellationRequested) { exit = Volatile.Read(ref detached) ? 0 : 130; }
        finally { Console.CancelKeyPress -= onBreak; }
        return true;
    }

    internal static ProcessStartInfo SelfStartInfo()
    {
        string exe = Path.GetFullPath(Environment.ProcessPath ?? throw new IOException("missing Chrix executable path"));
        var psi = new ProcessStartInfo(exe) { WorkingDirectory = AppContext.BaseDirectory, UseShellExecute = false, CreateNoWindow = true };
        if (Path.GetFileNameWithoutExtension(exe).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
        {
            string dll = Path.Combine(AppContext.BaseDirectory, typeof(Client).Assembly.GetName().Name + ".dll");
            if (!File.Exists(dll)) throw new IOException("missing Chrix assembly path");
            psi.ArgumentList.Add(dll);
        }
        return psi;
    }

    // Launch without inheriting the CLI's stdio (or any other inheritable handles).
    // In particular, exiting a CLI invoked by Python/PowerShell must close its
    // captured output immediately even while the daemon stays up.
    [StructLayout(LayoutKind.Sequential)]
    struct StartupInfo
    {
        internal uint Size;
        internal nint Reserved, Desktop, Title;
        internal uint X, Y, Width, Height, Columns, Rows, Fill, Flags;
        internal ushort Show, ReservedBytes;
        internal nint ReservedData, Input, Output, Error;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct ProcessInfo { internal nint Process, Thread; internal uint Pid, Tid; }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    static extern bool CreateProcessW(string exe, StringBuilder command, nint pa, nint ta,
        bool inherit, uint flags, nint env, string cwd, ref StartupInfo startup, out ProcessInfo process);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    static extern bool CloseHandle(nint handle);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    static extern bool WaitNamedPipeW(string pipe, uint timeoutMilliseconds);

    static string QuoteArgument(string value)
    {
        var quoted = new StringBuilder().Append('"');
        int slashes = 0;
        foreach (char c in value)
        {
            if (c == '\\') { slashes++; continue; }
            quoted.Append('\\', c == '"' ? slashes * 2 + 1 : slashes).Append(c);
            slashes = 0;
        }
        return quoted.Append('\\', slashes * 2).Append('"').ToString();
    }

    static void Launch(string pipe)
    {
        var self = SelfStartInfo();
        var argv = new[] { self.FileName }.Concat(self.ArgumentList).Concat(new[] { "daemon", "--pipe", pipe });
        if (int.TryParse(Environment.GetEnvironmentVariable("CHRIX_DAEMON_IDLE_SECONDS"), out int idle) && idle is >= 1 and <= 86400)
            argv = argv.Concat(["--idle-seconds", idle.ToString(System.Globalization.CultureInfo.InvariantCulture)]);
        var command = new StringBuilder(string.Join(' ', argv.Select(QuoteArgument)));
        // Never carry the shell's arbitrary environment into a long-lived server.
        // Some local build/benchmark options and paths are part of the Chrix launcher contract.
        var env = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (string key in new[] { "SystemRoot", "SystemDrive", "windir", "TEMP", "TMP", "USERPROFILE", "LOCALAPPDATA",
            "APPDATA", "ProgramData", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "USERNAME", "USERDOMAIN",
            "CHRIX_NO_AUTO_DEVDRIVE", "CHRIX_NO_WARM_POOL", "CHRIX_NO_LARGE_PAGES", "CHRIX_VERIFY_STRICT",
            "CHRIX_USER_MODE", "CHRIX_CACHE_PIPE", "CHRIX_NO_WINTUN", "CHRIX_NO_FORK_SECTIONS",
            "CHRIX_NO_GSO", "CHRIX_NO_IORING", "CHRIX_NO_DATA_RING", "CHRIX_NO_WAYLAND_SECTION",
            "CHRIX_COLD_SPACE_BUDGET_BYTES", "CHRIX_IMPORT_MAX_ARCHIVE_BYTES", "CHRIX_BLK_STATS", "CHRIX_9P_STATS", "CHRIX_MOUNT_VERBOSE" })
            if (Environment.GetEnvironmentVariable(key) is { Length: > 0 } value) env[key] = value;
        foreach (string key in new[] { "CHRIX_HOME", "CHRIX_ASSETS", "CHRIX_RUNTIME", "CHRIX_MOUNT_ROOT", "CHRIX_PROJECTION_POOL",
            "CHRIX_SSH_HOME", "CHRIX_STAGE_ROOT", "CHRIX_SHARED_CACHE", "CHRIX_WINTUN_DLL" })
            if (Environment.GetEnvironmentVariable(key) is { } path && !string.IsNullOrWhiteSpace(path)) env[key] = Path.GetFullPath(path);
        env["CHRIX_PIPE"] = pipe;
        env["PATH"] = Environment.SystemDirectory;
        // Reuse the already-loaded runtime's installation when it has a host/fxr
        // directory. Do not forward DOTNET_* injection/profiler settings.
        string? root = Directory.GetParent(RuntimeEnvironment.GetRuntimeDirectory().TrimEnd('\\', '/'))?.Parent?.Parent?.FullName;
        if (root != null && Directory.Exists(Path.Combine(root, "host", "fxr"))) env["DOTNET_ROOT_X64"] = root;
        var block = Marshal.StringToHGlobalUni(string.Join('\0', env.Select(kv => kv.Key + "=" + kv.Value)) + '\0');
        try
        {
            StartupInfo startup = new() { Size = (uint)Marshal.SizeOf<StartupInfo>() };
            if (!CreateProcessW(self.FileName, command, 0, 0, false, 0x08000400 /* no window | Unicode env */,
                    block, self.WorkingDirectory, ref startup, out var process))
                throw new IOException("could not launch chrixd", new Win32Exception(Marshal.GetLastWin32Error()));
            CloseHandle(process.Thread);
            CloseHandle(process.Process);
        }
        finally { Marshal.FreeHGlobal(block); }
    }

    static async Task<MachineClient> ConnectAsync(CancellationToken token)
    {
        string name = DaemonServer.PipeName();
        token.ThrowIfCancellationRequested();
        // Only an absent endpoint can trigger autostart. A busy endpoint, a bad
        // handshake, or a rejected operation must never launch a replacement.
        if (!WaitNamedPipeW(@"\\.\pipe\" + name, 1) && Marshal.GetLastWin32Error() == 2 /* ERROR_FILE_NOT_FOUND */)
            Launch(name);
        using var connect = CancellationTokenSource.CreateLinkedTokenSource(token);
        connect.CancelAfter(TimeSpan.FromSeconds(12));
        try { return await MachineClient.ConnectAsync(name, connect.Token).ConfigureAwait(false); }
        catch (OperationCanceledException) when (!token.IsCancellationRequested)
        { throw new TimeoutException("chrixd did not complete the Machine API handshake"); }
    }

    static async Task<RawPipe> OpenAsync(MachineClient client, bool upload, CancellationToken token)
    {
        var (id, stream) = await client.OpenStreamAsync(upload ? "upload" : "download", token).ConfigureAwait(false);
        return new RawPipe(id, stream);
    }

    sealed record RawPipe(string Id, Stream Stream) : IDisposable
    {
        public void Dispose() => Stream.Dispose();
    }

    static async Task<int> RunAsync(string[] a, CancellationToken token)
    {
        if (a is ["--version"]) a = ["version"];
        if (a[0] == "shell" && !(a.Length == 2 || a.Length == 4 && a[2] == "--detach-key"))
            throw new ArgumentException("shell NAME [--detach-key none|ctrl-]|0x01..0x1f]");
        if (a[0] == "mcp" && a.Length is not (1 or 2)) throw new ArgumentException("mcp [NAME]");
        await using var connection = await ConnectAsync(token).ConfigureAwait(false);
        switch (a[0])
        {
            case "stop" when a.Length == 2:
                _ = await connection.CallAsync("machine.stop", new { name = a[1] }, token).ConfigureAwait(false);
                return 0;
            case "put" or "get" or "upload" or "download" when a.Length == 4:
                return await CopyFileAsync(connection, a, token).ConfigureAwait(false);
            case "shell":
                return await ShellAsync(connection, a[1], a.Length == 4 ? GuestTerminal.ParseDetachKey(a[3]) : null, token).ConfigureAwait(false);
            case "mcp":
            {
                using var stdin = Console.OpenStandardInput();
                Dictionary<string, object> args = new();
                if (a.Length == 2) args["name"] = a[1];
                // MCP protocol bytes are exclusively stdin/stdout. Transport
                // failures go to the outer CLI error handler on local stderr.
                return await Relay(connection, "mcp.open", args, stdin, stderr: false, token).ConfigureAwait(false);
            }
        }
        // Explicit secret provisioning passes only the selected value as stdin,
        // not the variable name or the client's environment to the daemon.
        if (a is ["secret", "set", var name, "--from-env", var variable])
        {
            string value = Environment.GetEnvironmentVariable(variable) is { Length: > 0 } secret ? secret
                : throw new ArgumentException("requested host environment variable is empty or unset");
            byte[] bytes = Encoding.UTF8.GetBytes(value);
            try
            {
                using var input = new MemoryStream(bytes, writable: false);
                return await Relay(connection, "cli.invoke", CliParameters(["secret", "set", name, "--stdin"]), input,
                    stderr: true, token).ConfigureAwait(false);
            }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        }
        using var foreground = Compatibility.IsForegroundBoot(a) && !Console.IsInputRedirected && !Console.IsOutputRedirected
            ? new LocalTerminal(interruptible: true) : null;
        using var stdinForCli = NeedsStdin(a) ? Console.OpenStandardInput() : null;
        using var boot = CliFileGrant.Issue(a);
        using var directory = new CliDirectoryGrant(a);
        return await Relay(connection, "cli.invoke", CliParameters(boot?.Arguments ?? directory.Arguments),
            stdinForCli, stderr: true, token, foreground).ConfigureAwait(false);
    }

    static Dictionary<string, object> CliParameters(string[] argv) => new() { ["argv"] = argv, ["cwd"] = "/workspace" };

    static bool NeedsStdin(string[] a) => a[0] is "boot" or "session"
        || Compatibility.IsForegroundBoot(a) && LocalTerminal.HasInput()
        || a is ["ssh", "proxy", ..] || a is ["secret", "set", _, "--stdin"]
        || (a[0] == "run" || a is ["live", "exec", ..]) && a.TakeWhile(s => s != "--").Contains("--stdin", StringComparer.Ordinal);

    static async Task<int> CopyFileAsync(MachineClient connection, string[] a, CancellationToken token)
    {
        bool uploading = a[0] is "put" or "upload", small = a[0] is "put" or "get";
        int hostIndex = uploading ? 2 : 3;
        long limit = small ? Compatibility.SmallFileLimit : Compatibility.StreamedFileLimit;
        string host = Path.GetFullPath(a[hostIndex]);
        if (!uploading && (File.Exists(host) || Directory.Exists(host))) throw new IOException("destination already exists");

        string? temporary = null;
        using var hash = small ? null : IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        try
        {
            long bytes;
            string localPath = uploading ? host : Path.Combine(Path.GetDirectoryName(host)!, ".chrix-part-" + Guid.NewGuid().ToString("N"));
            using (var local = new FileStream(localPath, uploading ? FileMode.Open : FileMode.CreateNew,
                uploading ? FileAccess.Read : FileAccess.Write, uploading ? FileShare.Read : FileShare.None,
                CopyBuffer, FileOptions.Asynchronous | FileOptions.SequentialScan))
            {
                if (!uploading) temporary = localPath;
                if (uploading && local.Length > limit)
                    throw new IOException(small ? "64 KiB transfer limit" : "file exceeds 1 GiB limit");
                string[] argv = (string[])a.Clone();
                argv[hostIndex] = Compatibility.RawFileOperand(uploading ? local.Length : null);
                int exit = await Relay(connection, "cli.invoke", CliParameters(argv), uploading ? local : null,
                    stderr: true, token, fileOutput: uploading ? null : local, fileLimit: limit, fileHash: hash).ConfigureAwait(false);
                if (exit != 0) return exit;
                if (!uploading) local.Flush(true);
                bytes = local.Length;
            }
            if (temporary != null)
            {
                token.ThrowIfCancellationRequested();
                File.Move(temporary, host, overwrite: false);
                temporary = null;
            }
            if (hash != null)
                Console.WriteLine(JsonSerializer.Serialize(new { bytes, sha256 = Convert.ToHexStringLower(hash.GetHashAndReset()) }));
            return 0;
        }
        finally { if (temporary != null) File.Delete(temporary); }
    }

    static async Task<int> ShellAsync(MachineClient connection, string name, byte? detach, CancellationToken token)
    {
        using var terminal = new LocalTerminal();
        var machine = await connection.CallAsync("machine.get", new { name }, token).ConfigureAwait(false);
        string expectedId = machine.GetProperty("instanceId").GetString() ?? throw new IOException("missing machine instance ID");
        using var upload = await OpenAsync(connection, true, token).ConfigureAwait(false);
        using var download = await OpenAsync(connection, false, token).ConfigureAwait(false);
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(token);
        CancellationToken ct = lifetime.Token;
        var (cols, rows) = terminal.Size();
        var output = terminal.CopyOutput(download.Stream, ct);
        try
        {
            var reply = await connection.CallAsync("pty.open", new { name, cols, rows, expectedId, stdin = upload.Id, stdout = download.Id }, ct).ConfigureAwait(false);
            string ptyId = reply.GetProperty("ptyId").GetString() ?? throw new IOException("missing PTY ID");
            string executionId = reply.GetProperty("executionId").GetString() ?? throw new IOException("missing execution ID");
            Task<bool>? input = Task.Run(() => terminal.CopyInput(upload, detach, ct));
            _ = input.ContinueWith(task => _ = task.Exception, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously);
            while (!output.IsCompleted)
            {
                var delay = Task.Delay(100, ct);
                await (input == null ? Task.WhenAny(output, delay) : Task.WhenAny(output, input, delay)).ConfigureAwait(false);
                ct.ThrowIfCancellationRequested();
                if (input is { IsCompleted: true })
                {
                    if (await input.ConfigureAwait(false))
                    {
                        _ = await connection.CallAsync("pty.close", new { name, ptyId, expectedId }, ct).ConfigureAwait(false);
                        return 0;
                    }
                    input = null;
                }
                if (output.IsCompleted) break;
                var (c, r) = terminal.Size();
                if (c == cols && r == rows) continue;
                try { _ = await connection.CallAsync("pty.resize", new { name, ptyId, expectedId, cols = c, rows = r }, ct).ConfigureAwait(false); }
                catch (ChrixRpcException e) when (e.Code == -32004) { break; } // shell exited during resize
                (cols, rows) = (c, r);
            }
            await output.ConfigureAwait(false);
            var result = await connection.CallAsync("exec.wait", new { name, executionId, expectedId }, ct).ConfigureAwait(false);
            return result.GetProperty("exit").GetInt32();
        }
        finally
        {
            await lifetime.CancelAsync().ConfigureAwait(false);
            terminal.CancelRead();
            _ = output.ContinueWith(task => _ = task.Exception, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously);
        }
    }

    // Only the CLI touches the caller's console. DAEMON/Worker see a bounded PTY
    // behind the regular raw stream protocol, not the Windows console handles.
    sealed class LocalTerminal : IDisposable
    {
        [DllImport("kernel32.dll", ExactSpelling = true)] static extern nint GetStdHandle(int slot);
        [DllImport("kernel32.dll", ExactSpelling = true)] static extern uint GetFileType(nint handle);

        // A redirected file or pipe carries input; NUL and invalid handles do not.
        internal static bool HasInput() => !Console.IsInputRedirected || GetFileType(GetStdHandle(-10)) is 1 or 3;
        [DllImport("kernel32.dll", ExactSpelling = true)] static extern bool GetConsoleMode(nint handle, out uint mode);
        [DllImport("kernel32.dll", ExactSpelling = true)] static extern bool SetConsoleMode(nint handle, uint mode);
        [DllImport("kernel32.dll", ExactSpelling = true)] static extern bool CancelIoEx(nint handle, nint overlapped);
        [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        static extern bool ReadConsoleW(nint handle, [Out] char[] buffer, uint count, out uint read, nint control);
        [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        static extern bool WriteConsoleW(nint handle, [In] char[] buffer, uint count, out uint written, nint reserved);

        readonly nint input, output;
        readonly uint inputMode, outputMode;

        internal LocalTerminal(bool interruptible = false)
        {
            if (Console.IsInputRedirected || Console.IsOutputRedirected) throw new IOException("shell needs a terminal; for automation use run or the SDK terminal");
            input = GetStdHandle(-10);
            output = GetStdHandle(-11);
            if (!GetConsoleMode(input, out inputMode) || !GetConsoleMode(output, out outputMode))
                throw new IOException("shell needs an interactive Windows console");
            uint processed = interruptible ? 1u : 0u; // Ctrl+C cancels a foreground boot; shell sends it into the guest.
            if (!SetConsoleMode(input, (inputMode & ~0x7fu) | 0x280u | processed)
                && !SetConsoleMode(input, (inputMode & ~0x1fu) | 0x200u | processed))
                throw new IOException("failed to enable virtual terminal input");
            if (!SetConsoleMode(output, outputMode | 0xdu) && !SetConsoleMode(output, outputMode | 0x5u))
            {
                SetConsoleMode(input, inputMode);
                throw new IOException("failed to enable virtual terminal output");
            }
        }

        internal (int Cols, int Rows) Size() => (Math.Clamp(Console.WindowWidth, 1, 1024), Math.Clamp(Console.WindowHeight, 1, 1024));
        internal void CancelRead() => CancelIoEx(input, 0);
        public void Dispose() { SetConsoleMode(input, inputMode); SetConsoleMode(output, outputMode); }

        internal async Task<bool> CopyInput(RawPipe pipe, byte? detach, CancellationToken ct)
        {
            char[] chars = new char[2048];
            byte[] bytes = new byte[8192];
            Encoder encoder = Encoding.UTF8.GetEncoder();
            try
            {
                while (!ct.IsCancellationRequested && ReadConsoleW(input, chars, (uint)chars.Length, out uint read, 0))
                {
                    if (read == 0) break;
                    int count = encoder.GetBytes(chars, 0, checked((int)read), bytes, 0, flush: false);
                    if (detach.HasValue && count == 1 && bytes[0] == detach.Value) return true;
                    if (count > 0) await pipe.Stream.WriteAsync(bytes.AsMemory(0, count), ct).ConfigureAwait(false);
                }
            }
            catch (IOException) { /* Guest already disconnected. */ }
            finally { pipe.Dispose(); }
            return false;
        }

        internal async Task CopyOutput(Stream source, CancellationToken token)
        {
            using var reader = new StreamReader(source, new UTF8Encoding(false), detectEncodingFromByteOrderMarks: false, leaveOpen: true);
            char[] chars = new char[8193];
            int tail = 0;
            while (true)
            {
                int read = await reader.ReadAsync(chars.AsMemory(tail, chars.Length - tail), token).ConfigureAwait(false);
                int count = read + tail;
                tail = read > 0 && char.IsHighSurrogate(chars[count - 1]) ? 1 : 0;
                if (count > tail && (!WriteConsoleW(output, chars, (uint)(count - tail), out uint n, 0) || n != count - tail))
                    throw new IOException("terminal output failed");
                if (read == 0) break;
                if (tail != 0) chars[0] = chars[count - 1];
            }
        }
    }

    static async Task CopyBytes(Stream source, Stream destination, long limit, IncrementalHash? hash,
        bool allowEarlyClose, CancellationToken ct)
    {
        byte[] block = new byte[CopyBuffer];
        long count = 0;
        for (int size; (size = await source.ReadAsync(block, ct).ConfigureAwait(false)) != 0;)
        {
            if (size > limit - count) throw new IOException("file transfer limit exceeded");
            try { await destination.WriteAsync(block.AsMemory(0, size), ct).ConfigureAwait(false); }
            catch (IOException) when (allowEarlyClose) { break; }
            hash?.AppendData(block, 0, size);
            count += size;
        }
    }

    static async Task<int> Relay(MachineClient connection, string method, Dictionary<string, object> args,
        Stream? input, bool stderr, CancellationToken token, LocalTerminal? foreground = null,
        FileStream? fileOutput = null, long fileLimit = long.MaxValue, IncrementalHash? fileHash = null)
    {
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(token);
        CancellationToken ct = cancellation.Token;
        using var up = input != null ? await OpenAsync(connection, true, ct).ConfigureAwait(false) : null;
        using var down = await OpenAsync(connection, false, ct).ConfigureAwait(false);
        using var err = stderr ? await OpenAsync(connection, false, ct).ConfigureAwait(false) : null;
        if (up != null) args["stdin"] = up.Id;
        args["stdout"] = down.Id;
        if (err != null) args["stderr"] = err.Id;
        using var output = fileOutput == null ? Console.OpenStandardOutput() : Stream.Null;
        using var error = err != null ? Console.OpenStandardError() : Stream.Null;

        async Task Read(RawPipe? source, Stream destination)
        {
            if (source == null) return;
            try
            {
                if (foreground != null && ReferenceEquals(source, down)) await foreground.CopyOutput(source.Stream, ct).ConfigureAwait(false);
                else if (ReferenceEquals(source, down) && fileOutput != null)
                    await CopyBytes(source.Stream, fileOutput, fileLimit, fileHash, allowEarlyClose: false, ct).ConfigureAwait(false);
                else await source.Stream.CopyToAsync(destination, CopyBuffer, ct).ConfigureAwait(false);
            }
            catch { await cancellation.CancelAsync().ConfigureAwait(false); throw; }
        }
        async Task Send()
        {
            if (up == null) return;
            try
            {
                if (foreground != null) { _ = await foreground.CopyInput(up, null, ct).ConfigureAwait(false); return; }
                await CopyBytes(input!, up.Stream, fileLimit, fileHash, allowEarlyClose: fileLimit == long.MaxValue, ct).ConfigureAwait(false);
            }
            // An upload refusal can close the stream before the RPC error arrives.
            catch (IOException) when (fileLimit != long.MaxValue) { throw; }
            catch { await cancellation.CancelAsync().ConfigureAwait(false); throw; }
            finally { up.Dispose(); }
        }
        var outputTask = Read(down, output);
        var errorTask = Read(err, error);
        // Windows console/redirected input may be a synchronous handle. Do not
        // block the output drains or control request on the first input read.
        var inputTask = Task.Run(Send);
        try
        {
            var result = await connection.CallAsync(method, args, ct).ConfigureAwait(false);
            await Task.WhenAll(outputTask, errorTask).WaitAsync(ct).ConfigureAwait(false);
            int exit = result.GetProperty("exit").GetInt32();
            if (exit == 0 && fileLimit != long.MaxValue && up != null) await inputTask.ConfigureAwait(false);
            return exit;
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested)
        {
            foreach (Task task in new[] { inputTask, outputTask, errorTask })
                if (task.IsFaulted) await task.ConfigureAwait(false);
            throw;
        }
        finally
        {
            await cancellation.CancelAsync().ConfigureAwait(false);
            foreground?.CancelRead();
            if (fileLimit != long.MaxValue)
            {
                up?.Dispose();
                down.Dispose();
                err?.Dispose();
                try { await Task.WhenAll(inputTask, outputTask, errorTask).ConfigureAwait(false); }
                catch (Exception e) when (e is IOException or OperationCanceledException or ObjectDisposedException) { }
            }
            else
            {
                // Interactive stdin may still be blocked after the child exits.
                foreach (Task task in new[] { inputTask, outputTask, errorTask })
                    _ = task.ContinueWith(faulted => _ = faulted.Exception, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously);
            }
        }
    }
}
