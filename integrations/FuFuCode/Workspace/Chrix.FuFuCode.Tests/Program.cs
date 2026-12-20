using System.Text;
using Chrix.FuFuCode;
using Chrix.FuFuCode.Tests;
using FuFuCode.Core.Backend;

const string Commit = "0123456789abcdef0123456789abcdef01234567";
const string OtherCommit = "fedcba9876543210fedcba9876543210fedcba98";
const string ViewId = "a1b2c3d4e5";

// --live：跑真实 chrix 双任务 e2e（真实 ChrixLiveCli + provider，只编译不代跑；执行由操作者负责）。
if (args.Contains("--live", StringComparer.Ordinal)) return await Chrix.FuFuCode.Tests.RealWorkflow.RunAsync(args);

var root = Path.Combine(Path.GetTempPath(), "chrix-fufucode-tests-" + Guid.NewGuid().ToString("N")[..8]);
Directory.CreateDirectory(root);
var repoCommits = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
var passed = 0;
var failures = new List<string>();

try
{
    await Run("gate off: provider refuses with actionable message", async () =>
    {
        Environment.SetEnvironmentVariable(ChrixWorkspaceOptions.EnableVariable, null);
        var live = new FakeChrixLive();
        var provider = new ChrixWorkspaceForkProvider(_ => live);
        var build = Build("gate-off", shares: ["node_modules"]);
        var error = await Throws<NotSupportedException>(() => provider.CreateAsync(build, default));
        Check(error.Message.Contains(ChrixWorkspaceOptions.EnableVariable, StringComparison.Ordinal), "提示要包含开启变量名");
        Check(live.Calls.Count == 0, "未开启时不能碰 chrix");
        Environment.SetEnvironmentVariable(ChrixWorkspaceOptions.EnableVariable, "1");
    });

    await Run("names: env name / view env / share path", () =>
    {
        Check(ChrixNames.IsValidEnvironment("fumo-v-a1b2c3d4e5"), "合法环境名");
        Check(!ChrixNames.IsValidEnvironment("Fumo"), "大写非法");
        Check(!ChrixNames.IsValidEnvironment("con"), "设备名非法");
        Check(ChrixNames.ForView(Path.Combine(root, "v", ViewId)) == "fumo-v-" + ViewId, "视图机器名");
        Check(ThrowsSync<ArgumentException>(() => ChrixNames.ForView(Path.Combine(root, "v", "not-a-view-id"))), "非法视图目录名");
        Check(ChrixNames.CheckpointLabel(DateTime.UtcNow).StartsWith("cp-", StringComparison.Ordinal), "检查点标签");
        Check(ChrixNames.IsValidEnvironment(ChrixNames.CheckpointLabel(DateTime.UtcNow)), "检查点标签满足 chrix Name()");
        return Task.CompletedTask;
    });

    await Run("baseline key: stable, commit/deps sensitive", () =>
    {
        var options = new ChrixWorkspaceOptions();
        var a = ChrixBaselines.Key(Build("key", shares: ["node_modules"], viewId: "aaaaaaaaaa"), options);
        var b = ChrixBaselines.Key(Build("key", shares: ["node_modules"], viewId: "bbbbbbbbbb"), options);
        Check(a == b, "相同输入 → 相同建键（视图不同不影响基线）");
        var c = ChrixBaselines.Key(Build("key", shares: ["node_modules"], commit: OtherCommit, viewId: "cccccccccc"), options);
        Check(a != c, "换提交 → 换建键");
        var d = ChrixBaselines.Key(Build("key", shares: ["node_modules", "dist"], viewId: "dddddddddd"), options);
        Check(a != d, "换依赖 → 换建键");
        return Task.CompletedTask;
    });

    await Run("bundle: 只含目标提交，临时 ref 用完即删", async () =>
    {
        var repo = Path.Combine(root, "bundle-repo");
        Directory.CreateDirectory(repo);
        await ChrixBundle.GitAsync(repo, ["init", "--quiet"], default);
        await ChrixBundle.GitAsync(repo, ["config", "user.email", "tests@local"], default);
        await ChrixBundle.GitAsync(repo, ["config", "user.name", "tests"], default);
        await File.WriteAllTextAsync(Path.Combine(repo, "a.txt"), "a\n");
        await ChrixBundle.GitAsync(repo, ["add", "-A"], default);
        await ChrixBundle.GitAsync(repo, ["commit", "-q", "-m", "x"], default);
        var commit = Encoding.UTF8.GetString(await ChrixBundle.GitAsync(repo, ["rev-parse", "HEAD"], default)).Trim();

        var file = Path.Combine(root, "bundles", "base.bundle");
        Directory.CreateDirectory(Path.GetDirectoryName(file)!);
        var reference = await ChrixBundle.CreateAsync(repo, commit, file, default);

        Check(File.Exists(file), "bundle 生成了");
        Check(reference == ChrixBundle.Reference, "bundle ref 是固定名 " + ChrixBundle.Reference);
        var heads = Encoding.UTF8.GetString(await ChrixBundle.GitAsync(repo, ["bundle", "list-heads", file], default)).Trim();
        Check(heads.Contains(reference, StringComparison.Ordinal) && heads.Contains(commit, StringComparison.Ordinal), "bundle 里是目标提交");
        var refs = Encoding.UTF8.GetString(await ChrixBundle.GitAsync(repo, ["for-each-ref", "--format=%(refname)"], default))
            .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        Check(refs.All(name => !name.Contains("fumo", StringComparison.Ordinal)), "宿主仓库没有留下任何临时 ref：" + string.Join(',', refs));
        Check(!Directory.EnumerateDirectories(Path.GetTempPath(), "fumo-bundle-*").Any(), "临时克隆已删除");
    });

    await Run("provider create: baseline (create + live start + bundle upload + checkpoint) then live fork + mount + binding", async () =>
    {
        var live = new FakeChrixLive { ProcessState = true };
        var provider = new ChrixWorkspaceForkProvider(_ => live);
        var build = Build("create", shares: ["node_modules"], install: "npm ci");
        var view = build.ViewRoot;
        var key = ChrixBaselines.Key(build, ChrixWorkspaceOptions.FromEnvironment());
        var baselineEnv = ChrixNames.ForBaseline(key);
        var viewEnv = "fumo-v-" + ViewId;

        var materialization = await provider.CreateAsync(build, default);

        Check(materialization.GitDirectory == Path.Combine(view, ".git"), "GitDirectory 在视图根下");
        Check(materialization.BaseKey == key, "BaseKey 是基线建键");
        Check(live.Calls.Contains($"create {baselineEnv} restricted arch=amd64"), "建基线机器（显式 --arch amd64，不给 9P 共享）");
        Check(!live.Calls.Any(c => c.Contains("--share-ro", StringComparison.Ordinal)), "基线不用 9P 共享");
        Check(live.Uploads.Count == 1 && live.Uploads[0].Environment == baselineEnv && live.Uploads[0].GuestPath == ChrixBaselines.GuestBundlePath,
            "仓库用 chrix upload 送进客体");
        Check(Path.GetFileName(live.Uploads[0].HostFile).StartsWith("fumo-baseline-", StringComparison.Ordinal), "上传的是本次打的 git bundle");
        Check(!File.Exists(live.Uploads[0].HostFile), "宿主侧 bundle 临时文件已清理");
        Check(live.Execs.Count(e => e.Environment == baselineEnv) == 2, "基线：检出 + 安装各一次");
        var checkout = live.Execs.First(e => e.Environment == baselineEnv);
        Check(checkout.Arguments[^1].Contains(build.Commit, StringComparison.Ordinal), "检出脚本带目标提交");
        Check(checkout.Arguments[^1].Contains(ChrixBundle.Reference, StringComparison.Ordinal), "检出脚本从 bundle 的 ref 拉取");
        Check(checkout.Arguments[^1].Contains(ChrixBaselines.GuestBundlePath, StringComparison.Ordinal), "检出脚本用 upload 落点 " + ChrixBaselines.GuestBundlePath);
        Check(live.Execs.Last(e => e.Environment == baselineEnv).WorkingDirectory == ChrixWorkspaceOptions.DefaultGuestRoot, "安装命令在客体工作区根执行");
        Check(live.Calls.Contains($"live checkpoint {baselineEnv} {ChrixBaselines.BaselineLabel}"), "基线热快照");
        Check(live.Calls.Contains("stop " + baselineEnv) && !live.Machines[baselineEnv].Live, "基线做完就停机（不常驻内存）");
        Check(!live.Calls.Any(c => c.StartsWith("live fork ", StringComparison.Ordinal)), "不为每个任务再从运行机产生一遍 checkpoint");
        Check(live.Calls.Contains($"live restore {baselineEnv} {ChrixBaselines.BaselineLabel} {viewEnv}"), "视图 = 从基线 LABEL 直接 live restore");
        Check(live.Calls.Contains($"mount {viewEnv} /root/workspace -> {view}"), "挂载到视图根（用 JSON 的 root）");
        var binding = new ChrixWorkspaceRegistry(build.Pool.DataRoot).FindBinding(view);
        Check(binding is not null && binding.Environment == viewEnv && binding.BaselineKey == key, "写入绑定");
        Check(binding!.Owned is not null && binding.Owned.SequenceEqual([viewEnv]), "绑定记住本视图创建的机器");
        Check(binding.ProcessState, "绑定记住产品给的 processState");
        Check(live.Machines[viewEnv].Live && live.Machines[viewEnv].Mounted, "视图机器在跑且已挂载");
    });

    await Run("provider create: second view reuses the baseline", async () =>
    {
        var live = new FakeChrixLive();
        var provider = new ChrixWorkspaceForkProvider(_ => live);
        var first = Build("reuse", shares: ["node_modules"]);
        await provider.CreateAsync(first, default);
        var second = Build("reuse", shares: ["node_modules"], viewId: "b2c3d4e5f6");
        await provider.CreateAsync(second, default);
        Check(live.Calls.Count(c => c.StartsWith("create ", StringComparison.Ordinal)) == 1, "基线只建一次");
        Check(live.Calls.Count(c => c.StartsWith("live restore ", StringComparison.Ordinal)) == 2, "每个视图各 restore 一次");
        Check(live.Calls.Count(c => c.StartsWith("live checkpoints ", StringComparison.Ordinal)) >= 1, "复用前用 live checkpoints 确认标签");
        Check(!live.Calls.Any(c => c.StartsWith("live fork ", StringComparison.Ordinal)), "不从运行机再产生 checkpoint");
    });

    await Run("provider create: 工作区根尊重用户配置，其次产品 root，最后默认值", async () =>
    {
        var live = new FakeChrixLive { Root = null };
        var provider = new ChrixWorkspaceForkProvider(_ => live);
        var build = Build("no-root", shares: ["node_modules"]);
        await provider.CreateAsync(build, default);
        Check(live.Calls.Contains($"mount fumo-v-{ViewId} {ChrixWorkspaceOptions.DefaultGuestRoot} -> {build.ViewRoot}"), "没有 root 字段时退回默认客体根");
        Check(new ChrixWorkspaceRegistry(build.Pool.DataRoot).FindBinding(build.ViewRoot)!.GuestRoot == ChrixWorkspaceOptions.DefaultGuestRoot, "绑定记默认根");

        try
        {
            Environment.SetEnvironmentVariable(ChrixWorkspaceOptions.GuestRootVariable, "/srv/ws");
            var configured = new FakeChrixLive { Root = "/root/workspace" };
            await new ChrixWorkspaceForkProvider(_ => configured)
                .CreateAsync(Build("configured-root", shares: ["node_modules"], viewId: "f6a7b8c9d0"), default);
            Check(configured.Calls.Contains($"mount fumo-v-f6a7b8c9d0 /srv/ws -> " + Path.Combine(root, "configured-root", "v", "f6a7b8c9d0")),
                "用户显式配置的客体工作区根优先于产品 JSON 的 root");
        }
        finally
        {
            Environment.SetEnvironmentVariable(ChrixWorkspaceOptions.GuestRootVariable, null);
        }
    });

    await Run("baseline: 停机后仍可复用（标签在），机器没了才重建", async () =>
    {
        var live = new FakeChrixLive();
        var provider = new ChrixWorkspaceForkProvider(_ => live);
        var first = Build("baseline-reuse", shares: ["node_modules"]);
        await provider.CreateAsync(first, default);
        var key = ChrixBaselines.Key(first, ChrixWorkspaceOptions.FromEnvironment());
        var baselineEnv = ChrixNames.ForBaseline(key);
        Check(!live.Machines[baselineEnv].Live, "基线恒为停机状态");

        live.Calls.Clear();
        await provider.CreateAsync(Build("baseline-reuse", shares: ["node_modules"], viewId: "b2c3d4e5f6"), default);
        Check(!live.Calls.Any(c => c.StartsWith("create ", StringComparison.Ordinal)), "停机基线照样命中，不重建");
        Check(!live.Calls.Any(c => c.StartsWith("live start ", StringComparison.Ordinal)), "命中路径不需要重启基线机器");
        Check(live.Calls.Any(c => c == "live checkpoints " + baselineEnv), "复用前确认标签");

        await live.DropAsync(baselineEnv, default);   // 机器没了
        live.Calls.Clear();
        await provider.CreateAsync(Build("baseline-reuse", shares: ["node_modules"], viewId: "c3d4e5f6a7"), default);
        Check(live.Calls.Contains($"create {baselineEnv} restricted arch=amd64"), "机器没了 → 重建基线");
        Check(live.Calls.Contains($"live checkpoint {baselineEnv} {ChrixBaselines.BaselineLabel}"), "重建后重新打基线快照");
        Check(live.Calls.Contains("stop " + baselineEnv), "重建后仍停机");
    });

    await Run("baseline: 取消时不删环境", async () =>
    {
        var live = new FakeChrixLive();
        var provider = new ChrixWorkspaceForkProvider(_ => live);
        var build = Build("baseline-cancel", shares: ["node_modules"]);
        var key = ChrixBaselines.Key(build, ChrixWorkspaceOptions.FromEnvironment());
        var baselineEnv = ChrixNames.ForBaseline(key);
        using var cts = new CancellationTokenSource();
        live.OnCheckpoint = _ => { cts.Cancel(); return new OperationCanceledException(); };
        await Throws<OperationCanceledException>(() => provider.CreateAsync(build, cts.Token));
        Check(!live.Calls.Contains("live drop " + baselineEnv), "取消时不回收环境（可能属于并发方）");
    });

    await Run("provider create: restore failure leaves no binding", async () =>
    {
        var live = new FakeChrixLive();
        var provider = new ChrixWorkspaceForkProvider(_ => live);
        var build = Build("restore-fail-create", shares: ["node_modules"]);
        live.OnRestore = _ => new IOException("restore refused");
        var error = await Throws<IOException>(() => provider.CreateAsync(build, default));
        Check(error.Message.Contains("restore refused", StringComparison.Ordinal), "原样带出错误");
        Check(new ChrixWorkspaceRegistry(build.Pool.DataRoot).FindBinding(build.ViewRoot) is null, "失败不留绑定");
    });

    await Run("provider create: mount failure cleans up and leaves no binding", async () =>
    {
        var live = new FakeChrixLive { OnMount = _ => new IOException("mount refused") };
        var provider = new ChrixWorkspaceForkProvider(_ => live);
        var build = Build("mount-fail", shares: ["node_modules"]);
        var error = await Throws<IOException>(() => provider.CreateAsync(build, default));
        Check(error.Message.Contains("mount refused", StringComparison.Ordinal), "原样带出错误");
        Check(new ChrixWorkspaceRegistry(build.Pool.DataRoot).FindBinding(build.ViewRoot) is null, "失败不留绑定");
        Check(live.Calls.Contains("live drop fumo-v-" + ViewId), "失败回收视图机器");
    });

    await Run("provider remove: drops every machine the view created and clears records", async () =>
    {
        var live = new FakeChrixLive();
        var provider = new ChrixWorkspaceForkProvider(_ => live);
        var build = Build("remove", shares: ["node_modules"]);
        await provider.CreateAsync(build, default);
        var registry = new ChrixWorkspaceRegistry(build.Pool.DataRoot);
        var binding = registry.FindBinding(build.ViewRoot)!;
        var history = new ChrixWorkspaceHistory(build.ViewRoot, build.Pool.DataRoot, _ => live);
        var id = await history.CheckpointAsync(default);
        await history.RestoreAsync(id, default);          // 多出一台恢复子机器
        var current = registry.FindBinding(build.ViewRoot)!;
        var owned = current.Owned!;
        Check(owned.Length == 2, "绑定记住两台机器（fork 出来的 + restore 出来的）");

        await provider.RemoveAsync(build.Pool, Record(build, current), default);

        foreach (var name in owned) Check(live.Calls.Contains("live drop " + name), "回收 " + name);
        Check(registry.FindBinding(build.ViewRoot) is null, "绑定已删");
        Check(registry.Checkpoints(build.ViewRoot).Count == 0, "检查点记录已删");
    });

    await Run("history checkpoint: live checkpoint on the bound machine, recorded, machine stays live", async () =>
    {
        var live = new FakeChrixLive();
        var build = await Created("checkpoint", live);
        var registry = new ChrixWorkspaceRegistry(build.Pool.DataRoot);
        var binding = registry.FindBinding(build.ViewRoot)!;
        var history = new ChrixWorkspaceHistory(build.ViewRoot, build.Pool.DataRoot, _ => live);

        var id = await history.CheckpointAsync(default);

        Check(id.StartsWith("cp-", StringComparison.Ordinal), "检查点 ID 是热快照标签");
        Check(live.Calls.Contains($"live checkpoint {binding.Environment} {id}"), "对接 chrix live checkpoint ENV LABEL");
        Check(live.Machines[binding.Environment].Live, "检查点后机器保持运行");
        var records = registry.Checkpoints(build.ViewRoot);
        Check(records.Count == 1 && records[0].Id == id && records[0].Owner == binding.Environment && records[0].Sequence == 1, "检查点记账（标签 + 载体）");
    });

    await Run("history checkpoint: failure records nothing", async () =>
    {
        var live = new FakeChrixLive();
        var build = await Created("checkpoint-fail", live);
        var registry = new ChrixWorkspaceRegistry(build.Pool.DataRoot);
        var history = new ChrixWorkspaceHistory(build.ViewRoot, build.Pool.DataRoot, _ => live);
        live.OnCheckpoint = _ => new IOException("checkpoint refused");
        var error = await Throws<IOException>(() => history.CheckpointAsync(default));
        Check(error.Message.Contains("checkpoint refused", StringComparison.Ordinal), "原样带出错误");
        Check(registry.Checkpoints(build.ViewRoot).Count == 0, "失败不记账");
    });

    await Run("history restore: live restore child, remount at the same view root, rebind", async () =>
    {
        var live = new FakeChrixLive();
        var build = await Created("restore", live);
        var registry = new ChrixWorkspaceRegistry(build.Pool.DataRoot);
        var binding = registry.FindBinding(build.ViewRoot)!;
        var history = new ChrixWorkspaceHistory(build.ViewRoot, build.Pool.DataRoot, _ => live);
        var id = await history.CheckpointAsync(default);
        live.Calls.Clear();

        await history.RestoreAsync(id, default);

        var after = registry.FindBinding(build.ViewRoot)!;
        var child = after.Environment;
        Check(child.StartsWith("fumo-v-" + ViewId + "-r", StringComparison.Ordinal), "回滚出一台子机器：" + child);
        Check(after.Environment != binding.Environment, "绑定切到子机器");
        Check(live.Calls.Contains($"live restore {binding.Environment} {id} {child}"), "对接 chrix live restore ENV LABEL CHILD");
        Check(live.Calls.Contains("unmount " + binding.Environment), "摘旧挂载");
        Check(live.Calls.Contains($"mount {child} {ChrixWorkspaceOptions.DefaultGuestRoot} -> {build.ViewRoot}"), "子机器挂回同一视图根");
        Check(live.Machines[child].Live && live.Machines[child].Mounted, "子机器在跑且已挂载");
        Check(live.Calls.Contains("stop " + binding.Environment), "旧机器停机");
        Check(!live.Calls.Contains("live drop " + binding.Environment), "旧机器还是检查点载体 → 不 drop");
        Check(after.Owned!.Contains(binding.Environment) && after.Owned!.Contains(child), "绑定记住两台机器");
    });

    await Run("history restore: 不对源机器做多余 live start（源开着关着都行）", async () =>
    {
        var live = new FakeChrixLive();
        var build = await Created("restore-owner", live);
        var registry = new ChrixWorkspaceRegistry(build.Pool.DataRoot);
        var binding = registry.FindBinding(build.ViewRoot)!;
        var history = new ChrixWorkspaceHistory(build.ViewRoot, build.Pool.DataRoot, _ => live);
        var id = await history.CheckpointAsync(default);
        await history.RestoreAsync(id, default);        // 载体（原视图机器）被停机保留
        Check(!live.Machines[binding.Environment].Live, "第一次回滚后载体停机");
        live.Calls.Clear();

        await history.RestoreAsync(id, default);        // 再回滚到同一检查点：不再先 live start 载体

        Check(!live.Calls.Any(c => c.StartsWith("live start ", StringComparison.Ordinal)), "回滚不对载体做多余 live start：" + string.Join(" | ", live.Calls));
        Check(live.Calls.Any(c => c.StartsWith("live restore " + binding.Environment + " " + id + " ", StringComparison.Ordinal)), "直接从停机载体 restore");
    });

    await Run("history restore: failed switch puts the old mount back and drops the child", async () =>
    {
        var live = new FakeChrixLive();
        var build = await Created("restore-fail", live);
        var registry = new ChrixWorkspaceRegistry(build.Pool.DataRoot);
        var binding = registry.FindBinding(build.ViewRoot)!;
        var history = new ChrixWorkspaceHistory(build.ViewRoot, build.Pool.DataRoot, _ => live);
        var id = await history.CheckpointAsync(default);
        live.OnMount = request => request.Environment != binding.Environment ? new IOException("mount refused") : null;

        var error = await Throws<IOException>(() => history.RestoreAsync(id, default));

        Check(error.Message.Contains("mount refused", StringComparison.Ordinal), "原样带出错误");
        Check(registry.FindBinding(build.ViewRoot)!.Environment == binding.Environment, "绑定保持原样");
        Check(live.Machines[binding.Environment].Mounted, "旧机器挂回");
        Check(live.Calls.Any(c => c.StartsWith("live drop fumo-v-" + ViewId + "-r", StringComparison.Ordinal)), "没用上的子机器被 drop");
    });

    await Run("history restore: restore failure keeps the binding and the old mount", async () =>
    {
        var live = new FakeChrixLive();
        var build = await Created("restore-refused", live);
        var registry = new ChrixWorkspaceRegistry(build.Pool.DataRoot);
        var binding = registry.FindBinding(build.ViewRoot)!;
        var history = new ChrixWorkspaceHistory(build.ViewRoot, build.Pool.DataRoot, _ => live);
        var id = await history.CheckpointAsync(default);
        live.OnRestore = _ => new IOException("restore refused");

        var error = await Throws<IOException>(() => history.RestoreAsync(id, default));

        Check(error.Message.Contains("restore refused", StringComparison.Ordinal), "原样带出错误");
        Check(registry.FindBinding(build.ViewRoot)!.Environment == binding.Environment, "绑定保持原样");
        Check(live.Machines[binding.Environment].Mounted, "旧机器仍挂载");
    });

    await Run("history: unknown checkpoint and diff are refused honestly", async () =>
    {
        var live = new FakeChrixLive();
        var build = await Created("history-errors", live);
        var history = new ChrixWorkspaceHistory(build.ViewRoot, build.Pool.DataRoot, _ => live);
        await Throws<ArgumentException>(() => history.RestoreAsync("cp-does-not-exist", default));
        await Throws<NotSupportedException>(() => history.DiffAsync("a", "b", default));
    });

    await Run("caps: ProcessState 只在产品确实提供时声明", async () =>
    {
        var withoutProcessState = new FakeChrixLive { ProcessState = false };
        var a = await Created("caps-off", withoutProcessState);
        var historyA = new ChrixWorkspaceHistory(a.ViewRoot, a.Pool.DataRoot, _ => withoutProcessState);
        Check(historyA.Caps == (WorkspaceCaps.Checkpoint | WorkspaceCaps.Restore), "没有 processState 就不声明 ProcessState：" + historyA.Caps);
        Check(!historyA.Caps.HasFlag(WorkspaceCaps.Fork), "不声称 Fork");

        var withProcessState = new FakeChrixLive { ProcessState = true };
        var b = await Created("caps-on", withProcessState);
        var historyB = new ChrixWorkspaceHistory(b.ViewRoot, b.Pool.DataRoot, _ => withProcessState);
        Check(historyB.Caps.HasFlag(WorkspaceCaps.ProcessState), "产品给了 processState 才声明：" + historyB.Caps);
        Check(historyB.Caps.HasFlag(WorkspaceCaps.Checkpoint) && historyB.Caps.HasFlag(WorkspaceCaps.Restore), "检查点与回滚");
    });

    await Run("view publish: in-guest patch becomes a GitCandidate", async () =>
    {
        var live = new FakeChrixLive();
        var build = await Created("publish", live);
        var binding = new ChrixWorkspaceRegistry(build.Pool.DataRoot).FindBinding(build.ViewRoot)!;
        var service = new WorkspaceService(build.Pool.DataRoot);
        var view = new ChrixWorkspaceView(service, Record(build, binding), _ => live);
        var patch = Encoding.UTF8.GetBytes("diff --git a/README.md b/README.md\n");
        var names = Encoding.UTF8.GetBytes("README.md\0src/a.cs\0");
        live.OnExec = request =>
        {
            var args = request.Arguments;
            if (args.Contains("--name-only")) return new ChrixLiveExecResult(0, names, []);
            if (args.Contains("diff")) return new ChrixLiveExecResult(0, patch, []);
            return new ChrixLiveExecResult(0, [], []);
        };

        var candidate = await view.PublishAsync();

        Check(candidate.BaseCommit == build.Commit, "候选基于视图基础提交");
        Check(candidate.Patch.SequenceEqual(patch), "补丁字节原样返回");
        Check(candidate.ChangedFiles.SequenceEqual(["README.md", "src/a.cs"]), "改动文件列表");
        var add = live.Execs.Last(e => e.Arguments.Contains("add"));
        Check(add.Arguments.Contains(":(top,exclude,literal)node_modules"), "暂存时排除共享依赖");
        Check(add.WorkingDirectory == binding.GuestRoot, "在客体工作区根执行");
        var diff = live.Execs.Last(e => e.Arguments.Contains("--cached") && e.Arguments.Contains("--binary"));
        Check(diff.Arguments.Contains(build.Commit), "diff 以基础提交为基准");
        Check(diff.Arguments.Contains("--no-renames") && diff.Arguments.Contains("--full-index"), "与 FuFuCode 的 DiffArgs 对齐");
    });

    await Run("registry: binding / baseline / checkpoints round-trip", () =>
    {
        var data = Path.Combine(root, "registry-" + Guid.NewGuid().ToString("N")[..6]);
        var registry = new ChrixWorkspaceRegistry(data);
        var view = Path.Combine(root, "v", "c3d4e5f6a7");
        registry.SaveBinding(new ChrixWorkspaceBinding(view, "fumo-v-c3d4e5f6a7", "/root/workspace", "key", "repo", Commit, "now", ["fumo-v-c3d4e5f6a7"], true));
        var binding = registry.FindBinding(view)!;
        Check(binding.Environment == "fumo-v-c3d4e5f6a7", "绑定读回");
        Check(binding.Owned!.SequenceEqual(["fumo-v-c3d4e5f6a7"]) && binding.ProcessState, "绑定字段读回");
        Check(registry.FindBinding(Path.Combine(root, "v", "ffffffffff")) is null, "未知视图没有绑定");
        registry.SaveBaseline(new ChrixBaselineBinding("key", "fumo-base-0123456789", "baseline", "repo", Commit, [], "now"));
        Check(registry.FindBaseline("key")!.Environment == "fumo-base-0123456789", "基线读回");
        registry.SaveCheckpoints(view, [new ChrixCheckpoint("cp-1", "env-1", "now", 1), new ChrixCheckpoint("cp-2", "env-2", "now", 2)]);
        Check(registry.Checkpoints(view).Select(c => c.Id).SequenceEqual(["cp-1", "cp-2"]), "检查点按序号读回");
        registry.RemoveCheckpoints(view);
        Check(registry.Checkpoints(view).Count == 0, "检查点清空");
        registry.RemoveBinding(view);
        Check(registry.FindBinding(view) is null, "绑定删除");
        return Task.CompletedTask;
    });

    await Run("options: guest root validation", () =>
    {
        Check(ThrowsSync<ArgumentException>(() => new ChrixWorkspaceOptions { GuestRoot = "relative" }.Validate()), "必须绝对路径");
        Check(ThrowsSync<ArgumentException>(() => new ChrixWorkspaceOptions { GuestRoot = "/root/../etc" }.Validate()), "不能含 ..");
        new ChrixWorkspaceOptions { GuestRoot = "/workspace" }.Validate();
        return Task.CompletedTask;
    });
}
finally
{
    Environment.SetEnvironmentVariable(ChrixWorkspaceOptions.EnableVariable, null);
    DeleteTree(root);
}

Console.WriteLine();
Console.WriteLine($"通过 {passed}，失败 {failures.Count}");
foreach (var failure in failures) Console.WriteLine("  FAIL " + failure);
return failures.Count == 0 ? 0 : 1;

async Task Run(string name, Func<Task> test)
{
    Environment.SetEnvironmentVariable(ChrixWorkspaceOptions.EnableVariable, "1");
    try
    {
        await test();
        passed++;
        Console.WriteLine("PASS " + name);
    }
    catch (Exception error)
    {
        failures.Add(name + " — " + error.GetType().Name + ": " + error.Message);
        Console.WriteLine("FAIL " + name + " — " + error.Message);
    }
}

void Check(bool condition, string what)
{
    if (!condition) throw new InvalidOperationException("断言失败：" + what);
}

async Task<T> Throws<T>(Func<Task> action) where T : Exception
{
    try { await action(); }
    catch (T error) { return error; }
    catch (Exception error) { throw new InvalidOperationException($"期望 {typeof(T).Name}，实际 {error.GetType().Name}: {error.Message}"); }
    throw new InvalidOperationException($"期望 {typeof(T).Name}，但没有抛异常");
}

bool ThrowsSync<T>(Action action) where T : Exception
{
    try { action(); return false; }
    catch (T) { return true; }
}

/// <summary>清掉只读位再删树：git 的对象文件在 Windows 上是只读的。</summary>
void DeleteTree(string path)
{
    try
    {
        if (!Directory.Exists(path)) return;
        foreach (var file in Directory.EnumerateFiles(path, "*", SearchOption.AllDirectories))
            try { File.SetAttributes(file, FileAttributes.Normal); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        Directory.Delete(path, true);
    }
    catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
}

WorkspaceBuild Build(string name, string[]? shares = null, string? install = null, string? commit = null, string viewId = ViewId)
{
    var data = Path.Combine(root, name);
    Directory.CreateDirectory(data);
    var repo = Path.Combine(root, "repo-" + name);
    var resolved = commit ?? CreateRepo(repo);
    var view = Path.Combine(data, "v", viewId);
    var pool = WorkspacePool.For(data);
    var declared = install is null ? null : new[] { new WorkspaceDependency(["package-lock.json"], install, shares ?? []) };
    var configuration = new WorkspaceConfiguration(Provider: ChrixWorkspaceOptions.ProviderName, Dependencies: declared);
    var dependencies = shares is { Length: > 0 }
        ? new[] { new WorkspaceDependencyKey(ChrixWorkspaceRegistry.Hash(name + string.Join(',', shares)), shares) }
        : [];
    var request = new WorkspaceRequest(repo, repo, Host: "chat");
    return new WorkspaceBuild(pool, request, Path.Combine(repo, ".git"), resolved, view, configuration, dependencies);
}

/// <summary>建一个真实 git 仓库并返回提交（基线打包要打真 bundle，所以不能用假哈希）。同一仓库路径复用同一提交。</summary>
string CreateRepo(string repo)
{
    if (repoCommits.TryGetValue(repo, out var existing)) return existing;
    Directory.CreateDirectory(repo);
    GitSync(repo, "init", "--quiet");
    GitSync(repo, "config", "user.email", "tests@local");
    GitSync(repo, "config", "user.name", "tests");
    File.WriteAllText(Path.Combine(repo, "README.md"), "hello\n");
    GitSync(repo, "add", "-A");
    GitSync(repo, "commit", "-q", "-m", "base");
    var head = GitSync(repo, "rev-parse", "HEAD").Trim();
    repoCommits[repo] = head;
    return head;
}

string GitSync(string workingDirectory, params string[] arguments)
{
    var start = new System.Diagnostics.ProcessStartInfo("git")
    {
        WorkingDirectory = workingDirectory,
        UseShellExecute = false,
        CreateNoWindow = true,
        RedirectStandardOutput = true,
        RedirectStandardError = true,
    };
    foreach (var argument in arguments) start.ArgumentList.Add(argument);
    using var process = System.Diagnostics.Process.Start(start) ?? throw new InvalidOperationException("无法启动 git");
    var stdout = process.StandardOutput.ReadToEnd();
    var stderr = process.StandardError.ReadToEnd();
    process.WaitForExit();
    if (process.ExitCode != 0) throw new InvalidOperationException($"git {string.Join(' ', arguments)} 失败：{stderr.Trim()}");
    return stdout;
}

async Task<WorkspaceBuild> Created(string name, FakeChrixLive live)
{
    var build = Build(name, shares: ["node_modules"]);
    var provider = new ChrixWorkspaceForkProvider(_ => live);
    await provider.CreateAsync(build, default);
    return build;
}

WorkspaceRecord Record(WorkspaceBuild build, ChrixWorkspaceBinding binding) =>
    new(new WorkspaceIdentity(build.Request.ProjectPath, null, build.Commit, null, build.ViewRoot),
        "chat", ChrixWorkspaceOptions.ProviderName, build.Request.Repository, build.Request.Repository,
        new WorkspaceMaterialization(Path.Combine(build.ViewRoot, ".git"), binding.BaselineKey),
        build.Dependencies, true);
