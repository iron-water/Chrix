using System.Text;
using Chrix.FuFuCode;
using FuFuCode.Core.Backend;

namespace Chrix.FuFuCode.Tests;

/// <summary>
/// <c>--live</c>：用真实 <see cref="ChrixLiveCli"/> + provider 跑两任务端到端。
/// <para>
/// 只用公开 API，不改生产代码；本机临时目录里建独立 Git 仓库与「能落到视图」的视图根；
/// 全程走真实 mount / guest exec / live checkpoint / live restore / GitCandidate（git apply --check 复核）。
/// 不联网、不伪造步骤：产品不提供的能力（例如 <c>processState</c>）只如实报告，不做原地断言。
/// 退出时清理测试自有环境（视图机器、基线机器、临时目录、环境变量）。
/// </para>
/// </summary>
internal static class RealWorkflow
{
    private const string GuestGit = "/usr/local/bin/git";
    private static readonly DateTime Start = DateTime.UtcNow;

    public static async Task<int> RunAsync(string[] args)
    {
        var root = Path.Combine(Path.GetTempPath(), "chrix-live-e2e-" + Guid.NewGuid().ToString("N")[..8]);
        var dataRoot = Path.Combine(root, "data");
        var viewsRoot = Path.Combine(root, "v");
        var repo = Path.Combine(root, "repo");
        var saved = new Dictionary<string, string?>(StringComparer.Ordinal);
        WorkspacePool? pool = null;
        var provider = default(ChrixWorkspaceForkProvider);
        ChrixWorkspaceRegistry? registry = null;
        IChrixLive? live = null;
        var failures = new List<string>();
        var baselines = new List<ChrixBaselineBinding>();
        try
        {
            Environment.SetEnvironmentVariable(ChrixWorkspaceOptions.EnableVariable, "1");
            foreach (var name in new[] { ChrixWorkspaceOptions.EnableVariable, ChrixWorkspaceOptions.GuestRootVariable, ChrixWorkspaceOptions.ExecutableVariable, ChrixWorkspaceOptions.HomeVariable })
                saved[name] = Environment.GetEnvironmentVariable(name);

            var options = ChrixWorkspaceOptions.FromEnvironment();
            options.Validate();
            Directory.CreateDirectory(viewsRoot);

            var inner = new ChrixLiveCli(options);
            var testGit = Environment.GetEnvironmentVariable("FUFUCODE_CHRIX_TEST_GIT");
            live = string.IsNullOrWhiteSpace(testGit) ? inner : new GitProvisioningLive(inner, testGit!);
            Note($"客体 git 供给：{(string.IsNullOrWhiteSpace(testGit) ? "依赖客体自带 git（脚本会尝试安装）" : "先 upload 本机 git 到 " + GuestGit)}");
            Note($"chrix 可执行文件：{options.Executable ?? "chrix（PATH 解析）"}｜客体工作区根：{options.GuestRoot}");

            pool = WorkspacePool.For(dataRoot);
            registry = new ChrixWorkspaceRegistry(dataRoot);
            provider = new ChrixWorkspaceForkProvider(_ => live);

            var commit = await CreateRepositoryAsync(repo).ConfigureAwait(false);
            Note($"临时仓库 {repo} @ {commit[..12]}");

            // ---- 任务 1 -----------------------------------------------------------------
            var first = await RunTaskAsync("task1", "a1b2c3d4e5", repo, commit, pool, provider, live, registry, root, options).ConfigureAwait(false);
            baselines.Add(first.Baseline);
            var baselineAfterFirst = $"{first.Baseline.Environment}/{first.Baseline.Label}";

            // ---- 任务 2（必须命中同一热基线） -------------------------------------------
            var second = await RunTaskAsync("task2", "b2c3d4e5f6", repo, commit, pool, provider, live, registry, root, options).ConfigureAwait(false);
            if (!baselines.Any(b => b.Key == second.Baseline.Key)) baselines.Add(second.Baseline);
            Check(first.BaselineKey == second.BaselineKey, "两个任务共用同一基线建键");
            Check($"{second.Baseline.Environment}/{second.Baseline.Label}" == baselineAfterFirst, "两个任务命中同一热基线（机器与标签都没变）");
            Check(first.InstallMarker == second.InstallMarker && first.InstallMarker.Split('\n', StringSplitOptions.RemoveEmptyEntries).Length == 1,
                "依赖安装只写了一次标记：" + first.InstallMarker.Trim());
            Note($"两个任务命中同一热基线 {baselineAfterFirst}；安装标记：{first.InstallMarker.Trim()}");
        }
        catch (Exception error)
        {
            failures.Add(error.GetType().Name + ": " + error.Message);
            Console.Error.WriteLine("[live] 失败：" + error);
        }
        finally
        {
            await CleanupAsync(provider, pool, live, baselines, root).ConfigureAwait(false);
            foreach (var (name, value) in saved) Environment.SetEnvironmentVariable(name, value);
        }

        Console.WriteLine();
        Console.WriteLine($"[live] 用时 {Elapsed()}｜失败 {failures.Count}");
        foreach (var failure in failures) Console.WriteLine("  FAIL " + failure);
        return failures.Count == 0 ? 0 : 1;
    }

    // ---- 单个任务 ---------------------------------------------------------------------

    private sealed record TaskOutcome(string ViewRoot, string BaselineKey, ChrixBaselineBinding Baseline, string InstallMarker,
        string CheckpointId, WorkspaceCaps Caps, int ChangedFiles);

    private static async Task<TaskOutcome> RunTaskAsync(string name, string viewId, string repo, string commit,
        WorkspacePool pool, ChrixWorkspaceForkProvider provider, IChrixLive live, ChrixWorkspaceRegistry registry,
        string root, ChrixWorkspaceOptions options)
    {
        var ct = CancellationToken.None;
        var view = Path.Combine(root, "v", viewId);
        Note($"[{name}] 视图根 {view}");

        // 依赖声明：安装命令写一次带时间戳的标记（两个视图都能看到同一行 = 基线里只跑过一次）。
        var marker = options.GuestRoot.TrimEnd('/') + "/.install-marker";
        var install = $"printf 'installed %s\\n' \"$(date -u +%s)\" >> {marker}";
        var shares = new[] { "node_modules" };
        var configuration = new WorkspaceConfiguration(Provider: ChrixWorkspaceOptions.ProviderName,
            Dependencies: [new WorkspaceDependency(["package-lock.json"], install, shares)]);
        var dependencies = new[] { new WorkspaceDependencyKey(ChrixWorkspaceRegistry.Hash(commit + install + string.Join(',', shares)), shares) };
        var request = new WorkspaceRequest(repo, repo, Host: "chat");
        var build = new WorkspaceBuild(pool, request, Path.Combine(repo, ".git"), commit, view, configuration, dependencies);

        var materialization = await provider.CreateAsync(build, ct).ConfigureAwait(false);
        Check(Directory.Exists(view), "真实 mount 把客体工作区投影到了视图根");
        var upstream = await File.ReadAllTextAsync(Path.Combine(repo, "README.md"), ct).ConfigureAwait(false);
        Check(File.ReadAllText(Path.Combine(view, "README.md")) == upstream, "视图里读到仓库内容");
        Note($"[{name}] mount 投影可读（README {upstream.Trim().Length} 字符）");

        var key = materialization.BaseKey ?? throw new InvalidOperationException("provider 没有返回基线建键");
        var binding = registry.FindBinding(view) ?? throw new InvalidOperationException("provider 没有写绑定");
        var baseline = registry.FindBaseline(key) ?? throw new InvalidOperationException("provider 没有写基线记账");

        // 通过 guest exec 改文件，再从宿主侧投影读回。
        var fileName = name + "-edit.txt";
        var content = "edited by guest at " + DateTime.UtcNow.ToString("O");
        var write = await live.ExecAsync(new ChrixLiveExec(binding.Environment, "/bin/sh",
            ["-c", $"printf '%s\\n' '{content}' > {Quote(binding.GuestRoot)}/{fileName}"], binding.GuestRoot), ct).ConfigureAwait(false);
        write.Require("guest exec 写文件");
        await WaitForProjectionAsync(Path.Combine(view, fileName), ct).ConfigureAwait(false);
        var projected = (await File.ReadAllTextAsync(Path.Combine(view, fileName), ct).ConfigureAwait(false)).Trim();
        Check(projected == content, "guest 里写的文件能在宿主投影里读到");
        Note($"[{name}] guest exec 改文件 → 宿主投影一致");

        var installed = (await File.ReadAllTextAsync(Path.Combine(view, ".install-marker"), ct).ConfigureAwait(false)).Trim();
        Check(installed.Split('\n', StringSplitOptions.RemoveEmptyEntries).Length == 1, "基线安装标记只有一行");

        // 服务进程 + /dev/shm 标记（进程状态是否随检查点保留由产品的 processState 决定）。
        await ExecCheckedAsync(live, binding, "/bin/sh",
            ["-c", $"nohup /bin/sh -c 'while :; do sleep 5; done' >/dev/null 2>&1 & echo $! > {Quote(binding.GuestRoot)}/.service.pid"], "启动客体服务").ConfigureAwait(false);
        await ExecCheckedAsync(live, binding, "/bin/sh",
            ["-c", "printf 'fumo-shm\\n' > /dev/shm/fumo-e2e-marker"], "写 /dev/shm 标记").ConfigureAwait(false);
        var alive = await ExecCheckedAsync(live, binding, "/bin/sh",
            ["-c", "kill -0 \"$(cat " + Quote(binding.GuestRoot) + "/.service.pid)\""], "确认服务在跑").ConfigureAwait(false);

        // 每任务一个检查点。
        var history = new ChrixWorkspaceHistory(view, pool.DataRoot, _ => live);
        var checkpoint = await history.CheckpointAsync(ct).ConfigureAwait(false);
        Check(!string.IsNullOrWhiteSpace(checkpoint), "拿到检查点标签");
        Note($"[{name}] 检查点 {checkpoint}｜能力位 {history.Caps}");

        // GitCandidate：patch 必须与视图实际文件一致。
        var service = new WorkspaceService(pool.DataRoot);
        var record = new WorkspaceRecord(new WorkspaceIdentity(repo, null, commit, null, view), "chat",
            ChrixWorkspaceOptions.ProviderName, repo, repo, materialization, dependencies, true);
        var viewApi = new ChrixWorkspaceView(service, record, _ => live);
        var candidate = await viewApi.PublishAsync(ct).ConfigureAwait(false);
        await VerifyCandidateAsync(root, repo, commit, view, candidate, name).ConfigureAwait(false);

        // 回滚：从检查点 restore 出子机器并挂回同一视图根。
        await history.RestoreAsync(checkpoint, ct).ConfigureAwait(false);
        var afterRestore = registry.FindBinding(view) ?? throw new InvalidOperationException("回滚后绑定丢失");
        Check(afterRestore.Environment != binding.Environment, "回滚切到了新机器");
        Check(Directory.Exists(view) && File.Exists(Path.Combine(view, fileName)), "回滚后视图仍投影出客体文件");
        var caps = history.Caps;
        var shm = await live.ExecAsync(new ChrixLiveExec(afterRestore.Environment, "/bin/sh",
            ["-c", "cat /dev/shm/fumo-e2e-marker"], "/"), ct).ConfigureAwait(false);
        if (caps.HasFlag(WorkspaceCaps.ProcessState))
        {
            Check(shm.ExitCode == 0, "/dev/shm 标记随检查点保留（进程状态热恢复已启用）");
            var service2 = await live.ExecAsync(new ChrixLiveExec(afterRestore.Environment, "/bin/sh",
                ["-c", "kill -0 \"$(cat " + Quote(afterRestore.GuestRoot) + "/.service.pid)\""], "/"), ct).ConfigureAwait(false);
            Check(service2.ExitCode == 0, "服务进程随检查点保留（进程状态热恢复已启用）");
            Note($"[{name}] processState=true：/dev/shm 标记与服务进程都随检查点保留");
            Check(alive.ExitCode == 0, "检查点前服务可探活");
        }
        else
        {
            Note($"[{name}] 产品未提供 processState，不声明 ProcessState：只记录 /dev/shm 复查 exit={shm.ExitCode}（不做存活断言，也不伪造结论）");
        }
        Note($"[{name}] 回滚到 {checkpoint} → 新机器 {afterRestore.Environment}；GitCandidate 改动 {candidate.ChangedFiles.Count} 个文件");

        return new TaskOutcome(view, key, baseline, installed, checkpoint, caps, candidate.ChangedFiles.Count);
    }

    // ---- GitCandidate 复核 -------------------------------------------------------------

    private static async Task VerifyCandidateAsync(string root, string repo, string commit, string view, GitCandidate candidate, string name)
    {
        Check(candidate.BaseCommit == commit, "候选补丁以视图基础提交为基准");
        var patchFile = Path.Combine(root, name + ".candidate.patch");
        await File.WriteAllBytesAsync(patchFile, candidate.Patch).ConfigureAwait(false);
        var scratch = Path.Combine(root, "scratch-" + name);
        await ChrixBundle.GitAsync(root, ["clone", "--quiet", "--no-checkout", "--", repo, scratch], CancellationToken.None).ConfigureAwait(false);
        await ChrixBundle.GitAsync(scratch, ["checkout", "--quiet", "--detach", commit], CancellationToken.None).ConfigureAwait(false);
        await ChrixBundle.GitAsync(scratch, ["apply", "--check", "--binary", "--whitespace=nowarn", patchFile], CancellationToken.None).ConfigureAwait(false);
        await ChrixBundle.GitAsync(scratch, ["apply", "--binary", "--whitespace=nowarn", patchFile], CancellationToken.None).ConfigureAwait(false);

        foreach (var relative in candidate.ChangedFiles)
        {
            var applied = Path.Combine(scratch, relative.Replace('/', Path.DirectorySeparatorChar));
            var projected = Path.Combine(view, relative.Replace('/', Path.DirectorySeparatorChar));
            if (!File.Exists(applied)) throw new InvalidOperationException($"{name}: 补丁声明的文件没有落到 checkout：{relative}");
            await WaitForProjectionAsync(projected, CancellationToken.None).ConfigureAwait(false);
            Check(Normalize(await File.ReadAllTextAsync(applied).ConfigureAwait(false)) ==
                  Normalize(await File.ReadAllTextAsync(projected).ConfigureAwait(false)), $"{name}: {relative} 的补丁内容与视图实际一致");
        }
        Note($"[{name}] git apply --check 通过，{candidate.ChangedFiles.Count} 个文件与视图逐字节一致");
    }

    // A guest-side create is observable once the mount's directory cache expires.
    private static async Task WaitForProjectionAsync(string file, CancellationToken ct)
    {
        long deadline = Environment.TickCount64 + 15000;
        while (!File.Exists(file))
        {
            if (Environment.TickCount64 >= deadline) throw new IOException("guest file not projected: " + file);
            await Task.Delay(200, ct).ConfigureAwait(false);
        }
    }

    private static string Normalize(string text) => text.Replace("\r\n", "\n", StringComparison.Ordinal);

    // ---- 清理 -------------------------------------------------------------------------

    private static async Task CleanupAsync(ChrixWorkspaceForkProvider? provider, WorkspacePool? pool, IChrixLive? live,
        IReadOnlyList<ChrixBaselineBinding> baselines, string root)
    {
        try
        {
            if (live is not null)
            {
                var registry = new ChrixWorkspaceRegistry(pool?.DataRoot ?? Path.Combine(root, "data"));
                foreach (var view in SafeEnumerate(Path.Combine(root, "v")))
                {
                    var binding = registry.FindBinding(view);
                    if (binding is not null && provider is not null && pool is not null)
                    {
                        var record = new WorkspaceRecord(new WorkspaceIdentity(view, null, null, null, view), "chat",
                            ChrixWorkspaceOptions.ProviderName, binding.Repository, binding.Repository,
                            new WorkspaceMaterialization(Path.Combine(view, ".git"), binding.BaselineKey), [], true);
                        await provider.RemoveAsync(pool, record, CancellationToken.None).ConfigureAwait(false);
                        Note("[cleanup] 回收视图机器 " + binding.Environment);
                    }
                    var metadata = view + ".json";
                    if (File.Exists(metadata)) File.Delete(metadata);
                }
                foreach (var baseline in baselines)
                {
                    var target = baseline.Environment;
                    await QuietAsync(() => live.DropAsync(target, CancellationToken.None)).ConfigureAwait(false);
                    Note("[cleanup] 回收基线机器 " + target);
                }
            }
        }
        catch (Exception error)
        {
            Console.Error.WriteLine("[cleanup] 回收失败（不掩盖主结果）：" + error.Message);
        }
        finally
        {
            DeleteTree(root);
            Note("[cleanup] 临时目录已删除 " + root);
        }

        static IEnumerable<string> SafeEnumerate(string path) =>
            Directory.Exists(path) ? Directory.GetDirectories(path) : [];
    }

    /// <summary>清掉只读位再删树（git 对象在 Windows 上是只读的）；测试侧自带一份，不改生产代码。</summary>
    private static void DeleteTree(string path)
    {
        try
        {
            if (!Directory.Exists(path)) return;
            foreach (var file in Directory.EnumerateFiles(path, "*", SearchOption.AllDirectories))
                try { File.SetAttributes(file, FileAttributes.Normal); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
            Directory.Delete(path, true);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine("[cleanup] 临时目录未能完全删除：" + error.Message);
        }
    }

    private static async Task QuietAsync(Func<Task> action)
    {
        try { await action().ConfigureAwait(false); }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            Console.Error.WriteLine("[cleanup] 忽略：" + error.Message);
        }
    }

    /// <summary>POSIX shell 单引号转义（与生产实现同一规则，测试侧自带一份）。</summary>
    private static string Quote(string value) => "'" + value.Replace("'", "'\\''", StringComparison.Ordinal) + "'";

    // ---- 环境与工具 -------------------------------------------------------------------

    private static async Task<string> CreateRepositoryAsync(string repo)
    {
        Directory.CreateDirectory(repo);
        await ChrixBundle.GitAsync(repo, ["init", "--quiet"], CancellationToken.None).ConfigureAwait(false);
        await ChrixBundle.GitAsync(repo, ["config", "user.email", "e2e@local"], CancellationToken.None).ConfigureAwait(false);
        await ChrixBundle.GitAsync(repo, ["config", "user.name", "e2e"], CancellationToken.None).ConfigureAwait(false);
        await File.WriteAllTextAsync(Path.Combine(repo, "README.md"), "# chrix live e2e\n\nbaseline content\n").ConfigureAwait(false);
        await File.WriteAllTextAsync(Path.Combine(repo, "package-lock.json"), "{}\n").ConfigureAwait(false);
        await ChrixBundle.GitAsync(repo, ["add", "-A"], CancellationToken.None).ConfigureAwait(false);
        await ChrixBundle.GitAsync(repo, ["commit", "-q", "-m", "baseline"], CancellationToken.None).ConfigureAwait(false);
        return Encoding.UTF8.GetString(await ChrixBundle.GitAsync(repo, ["rev-parse", "HEAD"], CancellationToken.None).ConfigureAwait(false)).Trim();
    }

    private static async Task<ChrixLiveExecResult> ExecCheckedAsync(IChrixLive live, ChrixWorkspaceBinding binding,
        string program, string[] arguments, string what)
    {
        var result = await live.ExecAsync(new ChrixLiveExec(binding.Environment, program, arguments, binding.GuestRoot), CancellationToken.None).ConfigureAwait(false);
        result.Require(what);
        return result;
    }

    private static void Check(bool condition, string what)
    {
        if (!condition) throw new InvalidOperationException("断言失败：" + what);
    }

    private static void Note(string message) => Console.WriteLine($"[live +{Elapsed()}] {message}");

    private static string Elapsed() => (DateTime.UtcNow - Start).TotalSeconds.ToString("0.0") + "s";

    /// <summary>测试装饰器：机器创建后先把本机 git（<c>FUFUCODE_CHRIX_TEST_GIT</c>）upload 进客体并 chmod +x，
    /// 其余调用原样转发给真实 <see cref="ChrixLiveCli"/>；不改生产代码。</summary>
    private sealed class GitProvisioningLive(IChrixLive inner, string gitPath) : IChrixLive
    {
        public async Task<ChrixLiveMachine> CreateAsync(ChrixLiveCreate request, CancellationToken ct)
        {
            var machine = await inner.CreateAsync(request, ct).ConfigureAwait(false);
            await inner.UploadAsync(request.Environment, gitPath, GuestGit, ct).ConfigureAwait(false);
            var chmod = await inner.ExecAsync(new ChrixLiveExec(request.Environment, "/bin/chmod", ["+x", GuestGit], "/"), ct).ConfigureAwait(false);
            chmod.Require("chmod +x 客体 git");
            var version = await inner.ExecAsync(new ChrixLiveExec(request.Environment, GuestGit, ["--version"], "/"), ct).ConfigureAwait(false);
            version.Require("客体 git --version");
            Note("客体 git 已就绪：" + version.OutText.Trim());
            return machine;
        }

        public Task<ChrixLiveExecResult> ExecAsync(ChrixLiveExec request, CancellationToken ct) => inner.ExecAsync(request, ct);
        public Task UploadAsync(string environment, string hostFile, string guestPath, CancellationToken ct) => inner.UploadAsync(environment, hostFile, guestPath, ct);
        public Task<ChrixLiveMachine> StartAsync(string environment, CancellationToken ct) => inner.StartAsync(environment, ct);
        public Task<ChrixLiveMachine> ForkAsync(ChrixLiveForkRequest request, CancellationToken ct) => inner.ForkAsync(request, ct);
        public Task<ChrixLiveMachine> CheckpointAsync(ChrixLiveCheckpointRequest request, CancellationToken ct) => inner.CheckpointAsync(request, ct);
        public Task<IReadOnlyList<string>> CheckpointsAsync(string environment, CancellationToken ct) => inner.CheckpointsAsync(environment, ct);
        public Task<ChrixLiveMachine> RestoreAsync(ChrixLiveRestoreRequest request, CancellationToken ct) => inner.RestoreAsync(request, ct);
        public Task DropAsync(string environment, CancellationToken ct) => inner.DropAsync(environment, ct);
        public Task<ChrixLiveStatus?> StatusAsync(string environment, CancellationToken ct) => inner.StatusAsync(environment, ct);
        public Task<ChrixLiveMountResult> MountAsync(ChrixLiveMountRequest request, CancellationToken ct) => inner.MountAsync(request, ct);
        public Task UnmountAsync(string environment, CancellationToken ct) => inner.UnmountAsync(environment, ct);
        public Task StopAsync(string environment, CancellationToken ct) => inner.StopAsync(environment, ct);
    }
}
