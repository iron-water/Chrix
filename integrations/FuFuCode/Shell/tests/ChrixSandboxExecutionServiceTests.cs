using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using FuFuCode.Core.Backend;

namespace Chrix.FuFuCode.Shell.Tests;

/// <summary>每个测试独立的工作目录、假 chrix 状态目录与临时环境变量。</summary>
internal sealed class ShellTestContext : IDisposable
{
    private readonly Dictionary<string, string?> _savedEnv = new();

    internal string Root { get; }
    internal string StateDir { get; }
    internal string HostRoot { get; }
    internal string FakeChrix { get; }

    internal ShellTestContext()
    {
        Root = Path.Combine(Path.GetTempPath(), "chrix-fufucode-shell-" + Guid.NewGuid().ToString("N"));
        StateDir = Path.Combine(Root, "state");
        HostRoot = Path.Combine(Root, "workspace");
        Directory.CreateDirectory(StateDir);
        Directory.CreateDirectory(HostRoot);
        SetEnv("FAKE_CHRIX_STATE_DIR", StateDir);
        FakeChrix = ResolveSelf();
    }

    internal void SetEnv(string name, string? value)
    {
        if (!_savedEnv.ContainsKey(name)) _savedEnv[name] = Environment.GetEnvironmentVariable(name);
        Environment.SetEnvironmentVariable(name, value);
    }

    internal ChrixSandboxExecutionService CreateService(
        string environment = "work",
        string? executable = null,
        IReadOnlyList<ChrixGuestPathMapping>? mappings = null,
        TimeSpan? cancelTimeout = null,
        TimeSpan? cancelConfirmWait = null)
    {
        return new ChrixSandboxExecutionService(new ChrixGuestExecutionOptions
        {
            Environment = environment,
            ChrixExecutable = executable ?? FakeChrix,
            PathMappings = mappings ?? [new ChrixGuestPathMapping(HostRoot, "/root/workspace")],
            CancelTimeout = cancelTimeout ?? TimeSpan.FromSeconds(10),
            CancelConfirmWait = cancelConfirmWait ?? TimeSpan.FromMilliseconds(500),
        });
    }

    internal static ProcessStartInfo StartInfo(string program, string workingDirectory, params string[] arguments)
    {
        var psi = new ProcessStartInfo
        {
            FileName = program,
            WorkingDirectory = workingDirectory,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = new UTF8Encoding(false),
            StandardErrorEncoding = new UTF8Encoding(false),
        };
        foreach (var argument in arguments) psi.ArgumentList.Add(argument);
        return psi;
    }

    internal List<JsonElement> ReadLog(string file)
    {
        string path = Path.Combine(StateDir, file);
        var result = new List<JsonElement>();
        if (!File.Exists(path)) return result;
        foreach (var line in File.ReadAllLines(path))
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            using var doc = JsonDocument.Parse(line);
            result.Add(doc.RootElement.Clone());
        }
        return result;
    }

    internal static async Task WaitForAsync(Func<bool> condition, int timeoutMs, string what)
    {
        long deadline = Environment.TickCount64 + timeoutMs;
        while (Environment.TickCount64 < deadline)
        {
            if (condition()) return;
            await Task.Delay(10);
        }
        throw new AssertionException($"timed out waiting for {what}");
    }

    internal static async Task<string?> ReadLineWithTimeoutAsync(StreamReader reader, int timeoutMs = 5000)
    {
        return await reader.ReadLineAsync().WaitAsync(TimeSpan.FromMilliseconds(timeoutMs));
    }

    public void Dispose()
    {
        foreach (var (name, value) in _savedEnv) Environment.SetEnvironmentVariable(name, value);
        try { if (Directory.Exists(Root)) Directory.Delete(Root, recursive: true); }
        catch { }
    }

    private static string ResolveSelf()
    {
        string processPath = Environment.ProcessPath ?? throw new InvalidOperationException("missing Environment.ProcessPath");
        // 用 `dotnet X.dll` 启动测试时，把测试程序集本身当 chrix.dll（ChrixLiveCli 会用 dotnet 宿主启动它）。
        if (Path.GetFileNameWithoutExtension(processPath).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
            return typeof(ShellTestContext).Assembly.Location;
        return processPath;
    }
}

internal static class ChrixSandboxExecutionServiceTests
{
    internal static IReadOnlyList<(string Name, Func<Task> Body)> All() =>
    [
        ("StartAsync_BuildsExactExecArgv_AndSeparatesStreams", StartAsync_BuildsExactExecArgv_AndSeparatesStreams),
        ("StartAsync_StdinIsClosedForGuest", StartAsync_StdinIsClosedForGuest),
        ("StartAsync_SeparatesOutputStreamsAndExitCode", StartAsync_SeparatesOutputStreamsAndExitCode),
        ("StartAsync_CliFailureSurfacesOnStderr", StartAsync_CliFailureSurfacesOnStderr),
        ("StartAsync_ArgumentsStringForm_IsSplitIntoArgv", StartAsync_ArgumentsStringForm_IsSplitIntoArgv),
        ("StartAsync_GeneratesUniqueExecutionIds", StartAsync_GeneratesUniqueExecutionIds),
        ("Kill_DeliversCancelToGuest_AndKillsProcessGroup", Kill_DeliversCancelToGuest_AndKillsProcessGroup),
        ("Kill_AfterExit_DoesNotInvokeCancel", Kill_AfterExit_DoesNotInvokeCancel),
        ("Kill_IsIdempotent_AndCancelsOnce", Kill_IsIdempotent_AndCancelsOnce),
        ("Kill_FailsClosed_WhenCancelNotDelivered_ThenRetrySucceeds", Kill_FailsClosed_WhenCancelNotDelivered_ThenRetrySucceeds),
        ("Kill_FailsClosed_WhenCancelTimesOut", Kill_FailsClosed_WhenCancelTimesOut),
        ("WaitForExitAsync_HonorsCancellation", WaitForExitAsync_HonorsCancellation),
        ("Dispose_WhileRunning_DeliversCancel", Dispose_WhileRunning_DeliversCancel),
        ("PathMapping_MapsHostWorkspace_AndAllowsGuestPaths", PathMapping_MapsHostWorkspace_AndAllowsGuestPaths),
        ("StartAsync_FailsClosed_OnUnmappableInputs", StartAsync_FailsClosed_OnUnmappableInputs),
        ("Constructor_FailsClosed_OnInvalidOptions", Constructor_FailsClosed_OnInvalidOptions),
        ("StartAsync_FailsClosed_OnMissingChrixExecutable", StartAsync_FailsClosed_OnMissingChrixExecutable),
        ("SplitCommandLine_MatchesWindowsRules", SplitCommandLine_MatchesWindowsRules),
    ];

    private static async Task StartAsync_BuildsExactExecArgv_AndSeparatesStreams()
    {
        using var ctx = new ShellTestContext();
        var service = ctx.CreateService();
        string cwd = Path.Combine(ctx.HostRoot, "sub");
        Directory.CreateDirectory(cwd);
        var psi = ShellTestContext.StartInfo("/bin/echo", cwd, "hello world", "a\"b", "$HOME", "");
        psi.Environment["LEAK_PROBE"] = "secret";
        psi.Environment["PATH"] = "C:\\leak";

        using var process = await StartAsync(service, psi, default);
        string stdout = await process.StandardOutput.ReadToEndAsync();
        string stderr = await process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync(default);

        Check.Equal(0, process.ExitCode, "ExitCode");
        Check.True(process.HasExited, "HasExited");

        var log = ctx.ReadLog("exec.log");
        Check.Equal(1, log.Count, "exec.log count");
        var entry = log[0];
        string id = entry.GetProperty("id").GetString()!;
        Check.True(Regex.IsMatch(id, "^[0-9a-f]{32}$"), $"execution id format: {id}");
        Check.Equal(process.ExecutionId, id, "ExecutionId");
        Check.Equal(process.Id, entry.GetProperty("pid").GetInt32(), "process.Id == host cli pid");
        Check.Equal("work", entry.GetProperty("env").GetString(), "env");
        Check.Equal("/root/workspace/sub", entry.GetProperty("cwd").GetString(), "cwd");

        string[] argv = entry.GetProperty("argv").EnumerateArray().Select(e => e.GetString()).ToArray()!;
        Check.Equal(13, argv.Length, "argv length");
        Check.Equal("live", argv[0], "argv[0]");
        Check.Equal("exec", argv[1], "argv[1]");
        Check.Equal("work", argv[2], "argv[2]");
        Check.Equal("--cwd", argv[3], "argv[3]");
        Check.Equal("/root/workspace/sub", argv[4], "argv[4]");
        Check.Equal("--id", argv[5], "argv[5]");
        Check.Equal(id, argv[6], "argv[6]");
        Check.Equal("--", argv[7], "argv[7]");
        Check.Equal("/bin/echo", argv[8], "argv[8]");
        Check.Equal("hello world", argv[9], "argv[9]");
        Check.Equal("a\"b", argv[10], "argv[10]");
        Check.Equal("$HOME", argv[11], "argv[11]");
        Check.Equal("", argv[12], "argv[12]");

        using var doc = JsonDocument.Parse(stdout.Trim());
        var root = doc.RootElement;
        Check.Equal("work", root.GetProperty("env").GetString(), "echo env");
        Check.Equal("/root/workspace/sub", root.GetProperty("cwd").GetString(), "echo cwd");
        Check.Equal(id, root.GetProperty("id").GetString(), "echo id");
        Check.Equal("/bin/echo", root.GetProperty("program").GetString(), "echo program");
        string echoed = string.Join("\u001f", root.GetProperty("args").EnumerateArray().Select(e => e.GetString()));
        Check.Equal("hello world\u001fa\"b\u001f$HOME\u001f", echoed, "echo args");
        Check.Equal("<unset>", root.GetProperty("leakProbe").GetString(), "start.Environment 不应泄漏到 CLI 进程");
        Check.True(root.GetProperty("path").GetString() != "C:\\leak", "start.Environment PATH 不应覆盖 CLI 环境");
        Check.True(stderr.Contains($"stderr:work:{id}", StringComparison.Ordinal), "stderr: " + stderr);
        Check.True(!stdout.Contains("stderr:", StringComparison.Ordinal), "stderr must not mix into stdout");
    }

    private static async Task StartAsync_StdinIsClosedForGuest()
    {
        using var ctx = new ShellTestContext();
        ctx.SetEnv("FAKE_CHRIX_EXEC_MODE", "stdin-eof");
        var service = ctx.CreateService();
        using var process = await StartAsync(service, ShellTestContext.StartInfo("/bin/cat", ctx.HostRoot), default);
        string stdout = await process.StandardOutput.ReadToEndAsync();
        await process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync(default);
        Check.Equal(0, process.ExitCode, "ExitCode");
        using var doc = JsonDocument.Parse(stdout.Trim());
        Check.Equal(0L, doc.RootElement.GetProperty("stdinBytes").GetInt64(), "guest stdin must be EOF");
    }

    private static async Task StartAsync_SeparatesOutputStreamsAndExitCode()
    {
        using var ctx = new ShellTestContext();
        ctx.SetEnv("FAKE_CHRIX_EXEC_MODE", "stream");
        ctx.SetEnv("FAKE_CHRIX_EXIT", "7");
        var service = ctx.CreateService();
        using var process = await StartAsync(service, ShellTestContext.StartInfo("/bin/sh", ctx.HostRoot, "-c", "x"), default);
        var stdoutTask = process.StandardOutput.ReadToEndAsync();
        var stderrTask = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync(default);
        Check.Equal(7, process.ExitCode, "ExitCode");
        Check.Equal("OUT-1\nOUT-2\n", (await stdoutTask).Replace("\r\n", "\n"), "stdout");
        Check.Equal("ERR-1\nERR-2\n", (await stderrTask).Replace("\r\n", "\n"), "stderr");
    }

    private static async Task StartAsync_CliFailureSurfacesOnStderr()
    {
        using var ctx = new ShellTestContext();
        ctx.SetEnv("FAKE_CHRIX_FAIL_EXEC", "1");
        var service = ctx.CreateService();
        using var process = await StartAsync(service, ShellTestContext.StartInfo("/bin/echo", ctx.HostRoot, "hi"), default);
        string stdout = await process.StandardOutput.ReadToEndAsync();
        string stderr = await process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync(default);
        Check.Equal(1, process.ExitCode, "ExitCode");
        Check.Equal("", stdout, "stdout");
        Check.True(stderr.Contains("environment 'work' is not running", StringComparison.Ordinal), "stderr: " + stderr);
    }

    private static async Task StartAsync_ArgumentsStringForm_IsSplitIntoArgv()
    {
        using var ctx = new ShellTestContext();
        var service = ctx.CreateService();
        var psi = ShellTestContext.StartInfo("/bin/echo", ctx.HostRoot);
        psi.Arguments = "a \"b c\" d";
        using var process = await StartAsync(service, psi, default);
        await process.StandardOutput.ReadToEndAsync();
        await process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync(default);
        var log = ctx.ReadLog("exec.log");
        string joined = string.Join(",", log[0].GetProperty("args").EnumerateArray().Select(e => e.GetString()));
        Check.Equal("a,b c,d", joined, "split args");
    }

    private static async Task StartAsync_GeneratesUniqueExecutionIds()
    {
        using var ctx = new ShellTestContext();
        var service = ctx.CreateService();
        var ids = new List<string>();
        for (int i = 0; i < 2; i++)
        {
            using var process = await StartAsync(service, ShellTestContext.StartInfo("/bin/echo", ctx.HostRoot, "i"), default);
            await process.StandardOutput.ReadToEndAsync();
            await process.StandardError.ReadToEndAsync();
            await process.WaitForExitAsync(default);
            ids.Add(process.ExecutionId);
        }
        Check.True(ids[0] != ids[1], "execution ids must differ");
        Check.True(ids.All(id => Regex.IsMatch(id, "^[0-9a-f]{32}$")), "id format");
    }

    private static async Task Kill_DeliversCancelToGuest_AndKillsProcessGroup()
    {
        using var ctx = new ShellTestContext();
        ctx.SetEnv("FAKE_CHRIX_EXEC_MODE", "wait-cancel");
        var service = ctx.CreateService();
        using var process = await StartAsync(service, ShellTestContext.StartInfo("/bin/sleep", ctx.HostRoot, "60"), default);
        string? ready = await ShellTestContext.ReadLineWithTimeoutAsync(process.StandardOutput);
        Check.Equal("READY", ready?.Trim(), "fake exec ready");
        string id = process.ExecutionId;

        process.Kill();

        await process.WaitForExitAsync(default).WaitAsync(TimeSpan.FromSeconds(5));
        Check.Equal(137, process.ExitCode, "cancelled exit code");
        var log = ctx.ReadLog("cancel.log");
        Check.Equal(1, log.Count, "cancel.log count");
        Check.Equal("work", log[0].GetProperty("env").GetString(), "cancel env");
        Check.Equal(id, log[0].GetProperty("id").GetString(), "cancel id");
        string argv = string.Join(",", log[0].GetProperty("argv").EnumerateArray().Select(e => e.GetString()));
        Check.Equal("live,cancel,work,--id," + id, argv, "cancel argv");
        Check.True(File.Exists(Path.Combine(ctx.StateDir, "cancel-" + id + ".marker")), "cancel marker");
        string rest = (await process.StandardError.ReadToEndAsync()).Replace("\r\n", "\n");
        Check.True(rest.Contains("CANCELLED", StringComparison.Ordinal), "stderr CANCELLED: " + rest);
    }

    private static async Task Kill_AfterExit_DoesNotInvokeCancel()
    {
        using var ctx = new ShellTestContext();
        var service = ctx.CreateService();
        using var process = await StartAsync(service, ShellTestContext.StartInfo("/bin/true", ctx.HostRoot), default);
        await process.StandardOutput.ReadToEndAsync();
        await process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync(default);
        process.Kill();
        Check.Equal(0, ctx.ReadLog("cancel.log").Count, "cancel should not run for an exited process");
    }

    private static async Task Kill_IsIdempotent_AndCancelsOnce()
    {
        using var ctx = new ShellTestContext();
        ctx.SetEnv("FAKE_CHRIX_EXEC_MODE", "wait-cancel");
        var service = ctx.CreateService();
        using var process = await StartAsync(service, ShellTestContext.StartInfo("/bin/sleep", ctx.HostRoot, "60"), default);
        Check.Equal("READY", (await ShellTestContext.ReadLineWithTimeoutAsync(process.StandardOutput))?.Trim(), "ready");
        process.Kill();
        process.Kill();
        await process.WaitForExitAsync(default).WaitAsync(TimeSpan.FromSeconds(5));
        Check.Equal(137, process.ExitCode, "exit code");
        Check.Equal(1, ctx.ReadLog("cancel.log").Count, "cancel delivered once");
    }

    private static async Task Kill_FailsClosed_WhenCancelNotDelivered_ThenRetrySucceeds()
    {
        using var ctx = new ShellTestContext();
        ctx.SetEnv("FAKE_CHRIX_EXEC_MODE", "wait-cancel");
        var service = ctx.CreateService();
        using var process = await StartAsync(service, ShellTestContext.StartInfo("/bin/sleep", ctx.HostRoot, "60"), default);
        Check.Equal("READY", (await ShellTestContext.ReadLineWithTimeoutAsync(process.StandardOutput))?.Trim(), "ready");

        ctx.SetEnv("FAKE_CHRIX_CANCEL_FAIL", "1");
        var error = Check.Throws<IOException>(process.Kill, "Kill with failing cancel");
        Check.True(error.Message.Contains("chrix live cancel 失败", StringComparison.Ordinal), "message: " + error.Message);
        Check.True(error.Message.Contains("exit 1", StringComparison.Ordinal), "message: " + error.Message);
        Check.True(!process.HasExited, "process must still be running after failed cancel");
        Check.Equal(1, ctx.ReadLog("cancel.log").Count, "first cancel attempt logged");

        ctx.SetEnv("FAKE_CHRIX_CANCEL_FAIL", null);
        process.Kill();
        await process.WaitForExitAsync(default).WaitAsync(TimeSpan.FromSeconds(5));
        Check.Equal(137, process.ExitCode, "exit code after retry cancel");
        Check.Equal(2, ctx.ReadLog("cancel.log").Count, "second cancel attempt logged");
    }

    private static async Task Kill_FailsClosed_WhenCancelTimesOut()
    {
        using var ctx = new ShellTestContext();
        ctx.SetEnv("FAKE_CHRIX_EXEC_MODE", "wait-cancel");
        var service = ctx.CreateService(cancelTimeout: TimeSpan.FromMilliseconds(400));
        using var process = await StartAsync(service, ShellTestContext.StartInfo("/bin/sleep", ctx.HostRoot, "60"), default);
        Check.Equal("READY", (await ShellTestContext.ReadLineWithTimeoutAsync(process.StandardOutput))?.Trim(), "ready");

        ctx.SetEnv("FAKE_CHRIX_CANCEL_SLEEP_MS", "5000");
        var error = Check.Throws<TimeoutException>(process.Kill, "Kill with hanging cancel");
        Check.True(error.Message.Contains("未确认", StringComparison.Ordinal), "message: " + error.Message);
        Check.True(!process.HasExited, "still running after cancel timeout");

        ctx.SetEnv("FAKE_CHRIX_CANCEL_SLEEP_MS", null);
        process.Kill();
        await process.WaitForExitAsync(default).WaitAsync(TimeSpan.FromSeconds(5));
        Check.Equal(137, process.ExitCode, "exit code after retry cancel");
    }

    private static async Task WaitForExitAsync_HonorsCancellation()
    {
        using var ctx = new ShellTestContext();
        ctx.SetEnv("FAKE_CHRIX_EXEC_MODE", "wait-cancel");
        var service = ctx.CreateService();
        using var process = await StartAsync(service, ShellTestContext.StartInfo("/bin/sleep", ctx.HostRoot, "60"), default);
        Check.Equal("READY", (await ShellTestContext.ReadLineWithTimeoutAsync(process.StandardOutput))?.Trim(), "ready");

        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));
        await Check.ThrowsAsync<OperationCanceledException>(() => process.WaitForExitAsync(cts.Token), "WaitForExitAsync(token)");
        Check.True(!process.HasExited, "still running after token cancellation");

        process.Kill();
        await process.WaitForExitAsync(default).WaitAsync(TimeSpan.FromSeconds(5));
        Check.Equal(137, process.ExitCode, "exit code after kill");
    }

    private static async Task Dispose_WhileRunning_DeliversCancel()
    {
        using var ctx = new ShellTestContext();
        ctx.SetEnv("FAKE_CHRIX_EXEC_MODE", "wait-cancel");
        var service = ctx.CreateService();
        var process = await StartAsync(service, ShellTestContext.StartInfo("/bin/sleep", ctx.HostRoot, "60"), default);
        Check.Equal("READY", (await ShellTestContext.ReadLineWithTimeoutAsync(process.StandardOutput))?.Trim(), "ready");
        string id = process.ExecutionId;

        process.Dispose();

        await ShellTestContext.WaitForAsync(() => File.Exists(Path.Combine(ctx.StateDir, "cancel-" + id + ".marker")),
            5000, "cancel marker after Dispose");
        var log = ctx.ReadLog("cancel.log");
        Check.Equal(1, log.Count, "cancel.log count");
        Check.Equal(id, log[0].GetProperty("id").GetString(), "cancel id");
    }

    private static async Task PathMapping_MapsHostWorkspace_AndAllowsGuestPaths()
    {
        using var ctx = new ShellTestContext();
        var service = ctx.CreateService();

        using (var process = await StartAsync(service, ShellTestContext.StartInfo("/bin/echo", "/etc", "guest-cwd"), default))
        {
            await process.StandardOutput.ReadToEndAsync();
            await process.StandardError.ReadToEndAsync();
            await process.WaitForExitAsync(default);
        }
        var first = ctx.ReadLog("exec.log");
        Check.Equal("/etc", first[0].GetProperty("cwd").GetString(), "guest cwd passthrough");

        string script = Path.Combine(ctx.HostRoot, "bin", "tool.sh");
        using (var process = await StartAsync(service, ShellTestContext.StartInfo(script, ctx.HostRoot, "mapped-program"), default))
        {
            await process.StandardOutput.ReadToEndAsync();
            await process.StandardError.ReadToEndAsync();
            await process.WaitForExitAsync(default);
        }
        var second = ctx.ReadLog("exec.log");
        Check.Equal("/root/workspace/bin/tool.sh", second[1].GetProperty("program").GetString(), "mapped program");
        Check.Equal("/root/workspace", second[1].GetProperty("cwd").GetString(), "mapped cwd root");
    }

    private static async Task StartAsync_FailsClosed_OnUnmappableInputs()
    {
        using var ctx = new ShellTestContext();
        var service = ctx.CreateService();
        string outside = Path.Combine(ctx.Root, "outside");
        Directory.CreateDirectory(outside);

        await ExpectStartFails<InvalidOperationException>(service,
            ShellTestContext.StartInfo("/bin/echo", outside, "x"), "cwd outside mapping");
        await ExpectStartFails<InvalidOperationException>(service,
            ShellTestContext.StartInfo("/bin/echo", "", "x"), "empty cwd");
        await ExpectStartFails<InvalidOperationException>(service,
            ShellTestContext.StartInfo("/bin/echo", "relative/sub", "x"), "relative host cwd");
        await ExpectStartFails<InvalidOperationException>(service,
            ShellTestContext.StartInfo("bash", ctx.HostRoot, "-c", "x"), "bare program name");
        await ExpectStartFails<InvalidOperationException>(service,
            ShellTestContext.StartInfo(Path.Combine(outside, "pwsh.exe"), ctx.HostRoot, "-c", "x"), "host program outside mapping");

        var shellExecute = ShellTestContext.StartInfo("/bin/echo", ctx.HostRoot, "x");
        shellExecute.UseShellExecute = true;
        await ExpectStartFails<NotSupportedException>(service, shellExecute, "UseShellExecute=true");

        var noRedirect = ShellTestContext.StartInfo("/bin/echo", ctx.HostRoot, "x");
        noRedirect.RedirectStandardOutput = false;
        await ExpectStartFails<NotSupportedException>(service, noRedirect, "RedirectStandardOutput=false");

        await ExpectStartFails<ArgumentException>(service,
            ShellTestContext.StartInfo("/bin/echo", ctx.HostRoot, "a\0b"), "NUL in argument");

        var conflict = ShellTestContext.StartInfo("/bin/echo", ctx.HostRoot, "x");
        conflict.Arguments = "y";
        await ExpectStartFails<InvalidOperationException>(service, conflict, "ArgumentList + Arguments conflict");

        var unclosed = ShellTestContext.StartInfo("/bin/echo", ctx.HostRoot);
        unclosed.Arguments = "\"unterminated";
        await ExpectStartFails<FormatException>(service, unclosed, "unclosed quote in Arguments");

        using var cts = new CancellationTokenSource();
        cts.Cancel();
        await ExpectStartFails<OperationCanceledException>(service,
            ShellTestContext.StartInfo("/bin/echo", ctx.HostRoot, "x"), "pre-cancelled token", cts.Token);
        Check.Equal(0, ctx.ReadLog("exec.log").Count, "no CLI process may start for rejected inputs");
    }

    private static async Task Constructor_FailsClosed_OnInvalidOptions()
    {
        Check.Throws<ArgumentException>(() => new ChrixSandboxExecutionService(new ChrixGuestExecutionOptions { Environment = "" }), "empty env");
        Check.Throws<ArgumentException>(() => new ChrixSandboxExecutionService(new ChrixGuestExecutionOptions { Environment = "Work" }), "uppercase env");
        Check.Throws<ArgumentException>(() => new ChrixSandboxExecutionService(new ChrixGuestExecutionOptions { Environment = "-x" }), "option-like env");
        Check.Throws<ArgumentException>(() => new ChrixSandboxExecutionService(new ChrixGuestExecutionOptions { Environment = "work space" }), "space env");
        Check.Throws<ArgumentException>(() => new ChrixSandboxExecutionService(new ChrixGuestExecutionOptions { Environment = "con" }), "reserved device env");
        Check.Throws<ArgumentException>(() => new ChrixSandboxExecutionService(new ChrixGuestExecutionOptions { Environment = new string('a', 41) }), "overlong env");
        Check.Throws<ArgumentException>(() => new ChrixSandboxExecutionService(new ChrixGuestExecutionOptions
        {
            Environment = "work",
            PathMappings = [new ChrixGuestPathMapping("relative/host", "/root/workspace")],
        }), "relative HostRoot mapping");
        Check.Throws<ArgumentException>(() => new ChrixSandboxExecutionService(new ChrixGuestExecutionOptions
        {
            Environment = "work",
            PathMappings = [new ChrixGuestPathMapping(Path.GetTempPath(), "relative/guest")],
        }), "relative GuestRoot mapping");
        Check.Throws<ArgumentOutOfRangeException>(() => new ChrixSandboxExecutionService(new ChrixGuestExecutionOptions
        {
            Environment = "work",
            CancelTimeout = TimeSpan.Zero,
        }), "zero cancel timeout");
        await Task.CompletedTask;
    }

    private static async Task StartAsync_FailsClosed_OnMissingChrixExecutable()
    {
        using var ctx = new ShellTestContext();
        var service = ctx.CreateService(executable: Path.Combine(ctx.Root, "no-such-chrix.exe"));
        var error = await Check.ThrowsAsync<IOException>(async () =>
        {
            using var process = await StartAsync(service, ShellTestContext.StartInfo("/bin/echo", ctx.HostRoot, "x"), default);
        }, "missing chrix executable");
        Check.True(error.Message.Contains("chrix 可执行文件", StringComparison.Ordinal), "hint: " + error.Message);
        Check.Equal(0, ctx.ReadLog("exec.log").Count, "nothing may run without chrix CLI");
    }

    private static Task SplitCommandLine_MatchesWindowsRules()
    {
        Check.Equal("a|b c|d", string.Join("|", ChrixSandboxExecutionService.SplitCommandLine("a \"b c\" d")), "quoted");
        var empty = ChrixSandboxExecutionService.SplitCommandLine("\"\"");
        Check.Equal(1, empty.Count, "empty quoted count");
        Check.Equal("", empty[0], "empty quoted value");
        Check.Equal("a\"b", ChrixSandboxExecutionService.SplitCommandLine("a\\\"b")[0], "escaped quote");
        Check.Equal("a\\", ChrixSandboxExecutionService.SplitCommandLine("\"a\\\\\"").Single(), "even backslashes");
        Check.Equal(0, ChrixSandboxExecutionService.SplitCommandLine("   ").Count, "blank");
        Check.Throws<FormatException>(() => ChrixSandboxExecutionService.SplitCommandLine("\"unterminated"), "unclosed quote");
        return Task.CompletedTask;
    }

    private static async Task<ChrixCommandProcess> StartAsync(ChrixSandboxExecutionService service, ProcessStartInfo psi,
        CancellationToken token = default)
    {
        return (ChrixCommandProcess)await service.StartAsync(psi, token);
    }

    private static async Task ExpectStartFails<T>(ChrixSandboxExecutionService service, ProcessStartInfo psi,
        string what, CancellationToken token = default) where T : Exception
    {
        await Check.ThrowsAsync<T>(async () =>
        {
            using var process = await StartAsync(service, psi, token);
        }, what);
    }
}
