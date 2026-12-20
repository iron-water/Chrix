using System.Diagnostics;
using System.Text;
using System.Text.Json;
using Chrix.FuFuCode.Host;
using FuFuCode.Core.Backend;
using FuFuCode.Core.Services;

namespace Chrix.FuFuCode.Host.Tests;

internal static class Program
{
    internal static async Task<int> Main(string[] args)
    {
        // 测试程序集同时充当假 chrix CLI：ChrixSandboxExecutionService 会以 `live exec|cancel ...` 启动它。
        if (args.Length > 0 && args[0] == "live")
            return FakeChrix.Run(args);
        return await HostTests.RunAsync();
    }
}

internal sealed class AssertionException(string message) : Exception(message);

internal static class Check
{
    internal static void True(bool condition, string message)
    {
        if (!condition) throw new AssertionException(message);
    }

    internal static void Equal<T>(T expected, T actual, string what)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
            throw new AssertionException($"{what}: expected <{expected}>, actual <{actual}>");
    }

    internal static async Task<T> ThrowsAsync<T>(Func<Task> action, string what) where T : Exception
    {
        try { await action(); }
        catch (T ex) { return ex; }
        catch (Exception ex)
        {
            throw new AssertionException($"{what}: expected {typeof(T).Name}, got {ex.GetType().Name}: {ex.Message}");
        }
        throw new AssertionException($"{what}: expected {typeof(T).Name}, nothing was thrown");
    }
}

/// <summary>每个测试独立的临时数据根 / 假 chrix 状态目录 / 环境变量；视图目录建在真实 WorkspacePool.Views 下并在结束时清理。</summary>
internal sealed class HostTestContext : IDisposable
{
    private readonly Dictionary<string, string?> _saved = new();
    private readonly List<string> _views = [];

    internal string Root { get; }
    internal string DataRoot { get; }
    internal string StateDir { get; }

    internal HostTestContext()
    {
        Root = Path.Combine(Path.GetTempPath(), "chrix-host-tests-" + Guid.NewGuid().ToString("N"));
        DataRoot = Path.Combine(Root, "data");
        StateDir = Path.Combine(Root, "state");
        Directory.CreateDirectory(DataRoot);
        Directory.CreateDirectory(StateDir);
        SetEnv("FAKE_CHRIX_STATE_DIR", StateDir);
        SetEnv("CHRIX_EXE", ResolveSelf());
        SetEnv("FUFUCODE_CHRIX", null);
        SetEnv("FUFUCODE_CHRIX_GUEST_ROOT", null);
        SetEnv("FUFUCODE_CHRIX_GUEST_SHELL", null);
        SetEnv("FAKE_CHRIX_EXEC_MODE", null);
        SetEnv("FAKE_CHRIX_EXIT", null);
    }

    internal void SetEnv(string name, string? value)
    {
        if (!_saved.ContainsKey(name)) _saved[name] = Environment.GetEnvironmentVariable(name);
        Environment.SetEnvironmentVariable(name, value);
    }

    /// <summary>在真实 WorkspacePool.Views 下建一个托管视图（元数据 + 可选 chrix 绑定），返回记录与视图根。</summary>
    internal (WorkspaceRecord Record, string ViewRoot, string Environment) CreateView(string name, string provider, bool binding = true)
    {
        var pool = WorkspacePool.For(DataRoot);
        var viewId = Guid.NewGuid().ToString("N")[..10];
        var viewRoot = Path.Combine(pool.Views, viewId);
        Directory.CreateDirectory(viewRoot);
        _views.Add(viewRoot);
        var repo = Path.Combine(Root, "repo-" + name);
        Directory.CreateDirectory(repo);
        var commit = new string('c', 40);
        var record = new WorkspaceRecord(
            new WorkspaceIdentity(repo, null, commit, null, viewRoot),
            "chat", provider, repo, repo,
            new WorkspaceMaterialization(Path.Combine(viewRoot, ".git"), "basekey"),
            [], true);
        File.WriteAllBytes(viewRoot + ".json", JsonSerializer.SerializeToUtf8Bytes(record, new JsonSerializerOptions(JsonSerializerDefaults.Web)));
        var environment = ChrixNames.ForView(viewRoot);
        if (binding)
            new ChrixWorkspaceRegistry(DataRoot).SaveBinding(new ChrixWorkspaceBinding(
                viewRoot, environment, "/root/workspace", "basekey", repo, commit, DateTime.UtcNow.ToString("O"), [environment]));
        return (record, viewRoot, environment);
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

    public void Dispose()
    {
        foreach (var (name, value) in _saved) Environment.SetEnvironmentVariable(name, value);
        foreach (var view in _views)
        {
            try { if (Directory.Exists(view)) Directory.Delete(view, recursive: true); } catch { }
            try { File.Delete(view + ".json"); } catch { }
        }
        try { if (Directory.Exists(Root)) Directory.Delete(Root, recursive: true); } catch { }
    }

    private static string ResolveSelf()
    {
        string processPath = Environment.ProcessPath ?? throw new InvalidOperationException("missing Environment.ProcessPath");
        if (Path.GetFileNameWithoutExtension(processPath).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
            return typeof(HostTestContext).Assembly.Location;
        return processPath;
    }
}

internal sealed class FakeForkProvider(string name) : IWorkspaceForkProvider
{
    public string Name => name;
    public Task<WorkspaceMaterialization> CreateAsync(WorkspaceBuild build, CancellationToken ct) =>
        throw new NotSupportedException("fake provider");
    public Task RemoveAsync(WorkspacePool pool, WorkspaceRecord record, CancellationToken ct) => Task.CompletedTask;
}

internal static class HostTests
{
    internal static IReadOnlyList<(string Name, Func<Task> Body)> All() =>
    [
        ("Register_IsOptIn_Idempotent_AndCoexistsWithOtherProviders", Register_IsOptIn_Idempotent_AndCoexistsWithOtherProviders),
        ("CommandProvider_OnlyForChrixViews", CommandProvider_OnlyForChrixViews),
        ("GuestCommand_BuildsExecArgv_WithMappedCwd", GuestCommand_BuildsExecArgv_WithMappedCwd),
        ("GuestCommand_ShellSelection_AndFailClosed", GuestCommand_ShellSelection_AndFailClosed),
        ("GuestCommand_Kill_DeliversLiveCancel", GuestCommand_Kill_DeliversLiveCancel),
    ];

    internal static async Task<int> RunAsync()
    {
        int passed = 0, failed = 0;
        foreach (var (name, body) in All())
        {
            var watch = Stopwatch.StartNew();
            try
            {
                await body();
                passed++;
                Console.WriteLine($"PASS {name} ({watch.ElapsedMilliseconds} ms)");
            }
            catch (Exception ex)
            {
                failed++;
                Console.WriteLine($"FAIL {name}: {ex.GetType().Name}: {ex.Message}");
                if (ex is not AssertionException) Console.WriteLine(ex.StackTrace);
            }
        }
        Console.WriteLine($"TOTAL {passed} passed, {failed} failed");
        return failed == 0 ? 0 : 1;
    }

    private static async Task Register_IsOptIn_Idempotent_AndCoexistsWithOtherProviders()
    {
        using var ctx = new HostTestContext();
        await using var services = new KernelServices();

        Check.True(await ChrixHostIntegration.RegisterWorkspaceProviderAsync(services, ctx.DataRoot) is null, "未开启时返回 null");
        Check.Equal(0, services.All<IWorkspaceForkProvider>().Count, "未开启时不注册 provider");

        // 先放一个 Collection 基数的既有 provider：chrix 注册必须共存，不能冲突也不能替换。
        var fake = new FakeForkProvider("fake");
        var fakeRegistration = await services.RegisterAsync(new ServiceModule("workspace:fake",
            [new(typeof(IWorkspaceForkProvider), ServiceCardinality.Collection)], [], [],
            (scope, _) => { scope.Provide<IWorkspaceForkProvider>(fake); return ValueTask.CompletedTask; }));

        ctx.SetEnv("FUFUCODE_CHRIX", "1");
        var handle = await ChrixHostIntegration.RegisterWorkspaceProviderAsync(services, ctx.DataRoot);
        Check.True(handle is not null, "开启后返回注册句柄");
        var providers = services.All<IWorkspaceForkProvider>();
        Check.Equal(2, providers.Count, "既有 provider 保留 + chrix 追加");
        Check.True(providers.Any(p => p.Name == "fake"), "fake provider 仍在");
        Check.True(providers.Any(p => p.Name == "chrix"), "chrix provider 已注册");

        Check.True(await ChrixHostIntegration.RegisterWorkspaceProviderAsync(services, ctx.DataRoot) is null, "重复注册是幂等的");
        Check.Equal(2, services.All<IWorkspaceForkProvider>().Count, "重复注册不新增");

        await handle!.DisposeAsync();
        Check.Equal(1, services.All<IWorkspaceForkProvider>().Count, "撤销后只剩 fake");
        await fakeRegistration.DisposeAsync();
    }

    private static Task CommandProvider_OnlyForChrixViews()
    {
        using var ctx = new HostTestContext();
        var service = new WorkspaceService(ctx.DataRoot);
        var plain = Path.Combine(ctx.Root, "plain");
        Directory.CreateDirectory(plain);
        var (_, chrixView, _) = ctx.CreateView("scope", "chrix");
        var (_, refsView, _) = ctx.CreateView("refsview", "refs", binding: false);

        // 未开启：即使 chrix 视图也返回 null（默认行为）。
        Check.True(ChrixHostIntegration.CommandProvider(ctx.DataRoot, service, chrixView) is null, "未开启时 chrix 视图也是 null");

        ctx.SetEnv("FUFUCODE_CHRIX", "1");
        Check.True(ChrixHostIntegration.CommandProvider(ctx.DataRoot, service, plain) is null, "普通目录返回 null");
        Check.True(ChrixHostIntegration.CommandProvider(ctx.DataRoot, service, refsView) is null, "非 chrix 视图返回 null");
        Check.True(ChrixHostIntegration.CommandProvider(ctx.DataRoot, service, chrixView) is not null, "chrix 视图返回 provider");
        var sub = Path.Combine(chrixView, "src", "sub");
        Directory.CreateDirectory(sub);
        Check.True(ChrixHostIntegration.CommandProvider(ctx.DataRoot, service, sub) is not null, "chrix 视图子目录也返回 provider");
        return Task.CompletedTask;
    }

    private static async Task GuestCommand_BuildsExecArgv_WithMappedCwd()
    {
        using var ctx = new HostTestContext();
        ctx.SetEnv("FUFUCODE_CHRIX", "1");
        var (_, viewRoot, environment) = ctx.CreateView("exec", "chrix");
        var hook = ChrixHostIntegration.CommandProvider(ctx.DataRoot, new WorkspaceService(ctx.DataRoot), viewRoot)!;
        var sandbox = hook(new PureToolCall("t1", "run_command", "{}"), "echo hi", null)!;
        Check.Equal("chrix-guest", sandbox.ProviderId, "provider id");

        var (exit, stdout, stderr) = await RunAsync(sandbox, HostPsi(viewRoot));
        Check.Equal(0, exit, "exit code");
        using var doc = JsonDocument.Parse(stdout.Trim());
        var root = doc.RootElement;
        Check.Equal(environment, root.GetProperty("env").GetString()!, "env");
        Check.Equal("/root/workspace", root.GetProperty("cwd").GetString()!, "cwd");
        Check.Equal("/bin/sh", root.GetProperty("program").GetString()!, "program");
        var argv = root.GetProperty("args").EnumerateArray().Select(e => e.GetString()!).ToArray();
        Check.True(argv.SequenceEqual(["-c", "echo hi"]), "argv: " + string.Join('|', argv));
        Check.True(stderr.Contains("stderr:" + environment), "stderr 独立于 stdout");
        Check.True(!stdout.Contains("stderr:"), "stdout 不混 stderr");

        // 视图内子目录 → 客体工作区子目录（挂载根前缀映射）。
        var sub = Path.Combine(viewRoot, "src");
        Directory.CreateDirectory(sub);
        var (exit2, stdout2, _) = await RunAsync(sandbox, HostPsi(sub));
        Check.Equal(0, exit2, "sub exit code");
        using var doc2 = JsonDocument.Parse(stdout2.Trim());
        Check.Equal("/root/workspace/src", doc2.RootElement.GetProperty("cwd").GetString()!, "sub cwd");

        // 假 CLI 的 exec 记录：argv 形如 live exec ENV --cwd CWD --id ID -- /bin/sh -c CMD。
        var log = ctx.ReadLog("exec.log");
        Check.Equal(2, log.Count, "exec 次数");
        var first = log[0].GetProperty("argv").EnumerateArray().Select(e => e.GetString()!).ToArray();
        Check.True(first.Length >= 10 && first[0] == "live" && first[1] == "exec" && first[2] == environment, "argv 前缀: " + string.Join(' ', first));
        var id = log[0].GetProperty("id").GetString()!;
        Check.True(id.Length == 32 && id.All(char.IsAsciiHexDigitLower), "--id 是 32 位小写十六进制: " + id);
        Check.True(first.Contains("--cwd") && first.Contains("--id") && first[first.Length - 4] == "--", "argv 含 --cwd/--id/--");
    }

    private static async Task GuestCommand_ShellSelection_AndFailClosed()
    {
        using var ctx = new HostTestContext();
        ctx.SetEnv("FUFUCODE_CHRIX", "1");
        var (record, viewRoot, _) = ctx.CreateView("shells", "chrix");
        var provider = ChrixGuestCommandProvider.ForView(ctx.DataRoot, record);
        var sandbox = provider.ForCall(new PureToolCall("t1", "run_command", "{}"), "echo s", "bash");

        var (_, stdout, _) = await RunAsync(sandbox, HostPsi(viewRoot));
        using var doc = JsonDocument.Parse(stdout.Trim());
        Check.Equal("/bin/bash", doc.RootElement.GetProperty("program").GetString()!, "显式 shell=bash → /bin/bash");

        var shSandbox = provider.ForCall(new PureToolCall("t2", "run_command", "{}"), "echo s", "sh");
        var (_, stdout2, _) = await RunAsync(shSandbox, HostPsi(viewRoot));
        using var doc2 = JsonDocument.Parse(stdout2.Trim());
        Check.Equal("/bin/sh", doc2.RootElement.GetProperty("program").GetString()!, "显式 shell=sh → /bin/sh");

        // 宿主 shell 在客体里不执行：fail closed，不静默替换。
        var pwshSandbox = provider.ForCall(new PureToolCall("t3", "run_command", "{}"), "echo x", "pwsh");
        var error = await Check.ThrowsAsync<NotSupportedException>(
            () => pwshSandbox.StartAsync(HostPsi(viewRoot), default).AsTask(), "shell=pwsh");
        Check.True(error.Message.Contains("宿主 shell"), "宿主 shell 提示: " + error.Message);

        // 映射之外的宿主 cwd：fail closed（不回退宿主执行）。
        var outside = Path.Combine(ctx.Root, "outside");
        Directory.CreateDirectory(outside);
        await Check.ThrowsAsync<InvalidOperationException>(
            () => sandbox.StartAsync(HostPsi(outside), default).AsTask(), "未映射 cwd");

        // 绑定缺失：视图照常打开，但 run_command fail closed 并带原因。
        var (noBindRecord, _, _) = ctx.CreateView("nobind", "chrix", binding: false);
        var noBind = ChrixGuestCommandProvider.ForView(ctx.DataRoot, noBindRecord);
        var noBindError = await Check.ThrowsAsync<InvalidOperationException>(
            () => noBind.ForCall(new PureToolCall("t4", "run_command", "{}"), "echo x", null)
                .StartAsync(HostPsi(viewRoot), default).AsTask(), "缺绑定");
        Check.True(noBindError.Message.Contains("绑定"), "缺绑定提示: " + noBindError.Message);

        // 默认客体 shell 可由 FUFUCODE_CHRIX_GUEST_SHELL 覆盖；非法值 fail closed。
        ctx.SetEnv("FUFUCODE_CHRIX_GUEST_SHELL", "/bin/bash");
        var custom = ChrixGuestCommandProvider.ForView(ctx.DataRoot, record);
        var (_, stdout3, _) = await RunAsync(custom.ForCall(new PureToolCall("t5", "run_command", "{}"), "echo d", null), HostPsi(viewRoot));
        using var doc3 = JsonDocument.Parse(stdout3.Trim());
        Check.Equal("/bin/bash", doc3.RootElement.GetProperty("program").GetString()!, "FUFUCODE_CHRIX_GUEST_SHELL 覆盖默认 shell");

        ctx.SetEnv("FUFUCODE_CHRIX_GUEST_SHELL", "relative/sh");
        var bad = ChrixGuestCommandProvider.ForView(ctx.DataRoot, record);
        var badError = await Check.ThrowsAsync<InvalidOperationException>(
            () => bad.ForCall(new PureToolCall("t6", "run_command", "{}"), "echo x", null)
                .StartAsync(HostPsi(viewRoot), default).AsTask(), "非法 GUEST_SHELL");
        Check.True(badError.Message.Contains("FUFUCODE_CHRIX_GUEST_SHELL"), "非法 GUEST_SHELL 提示: " + badError.Message);
    }

    private static async Task GuestCommand_Kill_DeliversLiveCancel()
    {
        using var ctx = new HostTestContext();
        ctx.SetEnv("FUFUCODE_CHRIX", "1");
        ctx.SetEnv("FAKE_CHRIX_EXEC_MODE", "wait-cancel");
        var (_, viewRoot, environment) = ctx.CreateView("cancel", "chrix");
        var hook = ChrixHostIntegration.CommandProvider(ctx.DataRoot, new WorkspaceService(ctx.DataRoot), viewRoot)!;
        var sandbox = hook(new PureToolCall("t1", "run_command", "{}"), "sleep 100", null)!;

        using var process = await sandbox.StartAsync(HostPsi(viewRoot), default);
        var ready = await process.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(15));
        Check.Equal("READY", ready, "fake exec 就绪");

        process.Kill();
        await process.WaitForExitAsync(default).WaitAsync(TimeSpan.FromSeconds(15));
        Check.Equal(137, process.ExitCode, "取消后的退出码");

        var execLog = ctx.ReadLog("exec.log");
        var cancelLog = ctx.ReadLog("cancel.log");
        Check.Equal(1, execLog.Count, "exec 次数");
        Check.Equal(1, cancelLog.Count, "cancel 次数");
        var execId = execLog[0].GetProperty("id").GetString()!;
        Check.Equal(environment, cancelLog[0].GetProperty("env").GetString()!, "cancel 目标环境");
        Check.Equal(execId, cancelLog[0].GetProperty("id").GetString()!, "cancel 的 --id 与 exec 一致");
    }

    /// <summary>与模板 RunProvidedCommandAsync 构造的宿主 psi 同形：只带已授权工作目录与 UTF-8 编码约定。</summary>
    private static ProcessStartInfo HostPsi(string workingDirectory) => new()
    {
        FileName = ChrixSandboxExecutionService.DefaultProviderId,
        WorkingDirectory = workingDirectory,
        UseShellExecute = false,
        CreateNoWindow = true,
        RedirectStandardOutput = true,
        RedirectStandardError = true,
        StandardOutputEncoding = new UTF8Encoding(false),
        StandardErrorEncoding = new UTF8Encoding(false),
    };

    private static async Task<(int ExitCode, string StdOut, string StdErr)> RunAsync(ISandboxExecutionService service, ProcessStartInfo psi)
    {
        using var process = await service.StartAsync(psi, default);
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync(default).WaitAsync(TimeSpan.FromSeconds(30));
        return (process.ExitCode, await stdout, await stderr);
    }
}
