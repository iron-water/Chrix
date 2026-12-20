using FuFuCode.Core.Backend;

namespace Chrix.FuFuCode;

/// <summary>
/// FuFuCode 工作区 provider「chrix」：视图不是宿主目录克隆，而是一台从预热基线 <c>chrix live fork</c> 出来的
/// chrix 客体机器，客体工作区通过 <c>chrix mount</c> 投影到 <see cref="WorkspaceBuild.ViewRoot"/>。
/// <para>
/// <b>默认关闭</b>（见 <see cref="ChrixWorkspaceOptions.RequireEnabled"/>）；项目 <c>.fumo/workspace.json</c>
/// 写 <c>"provider": "chrix"</c> 且设置 <c>FUFUCODE_CHRIX=1</c> 才会走到这里，refs / git provider 不受影响。
/// </para>
/// <para>
/// 任何一步失败都抛出并清理本次已创建的客体机器（<c>chrix live drop</c>）；产品没给的能力直接
/// <see cref="NotSupportedException"/>，不回退到别的 provider，也不返回伪造的成功结果。
/// </para>
/// </summary>
public sealed class ChrixWorkspaceForkProvider : IWorkspaceForkProvider
{
    private readonly Func<ChrixWorkspaceOptions, IChrixLive> liveFactory;

    /// <summary>生产构造：使用产品的 <c>chrix live</c> JSON 命令（<see cref="ChrixLiveCli"/>）。</summary>
    public ChrixWorkspaceForkProvider() : this(ChrixLiveCli.Factory) { }

    /// <summary>测试/集成构造：替换活机器控制面。</summary>
    public ChrixWorkspaceForkProvider(Func<ChrixWorkspaceOptions, IChrixLive> liveFactory) =>
        this.liveFactory = liveFactory ?? throw new ArgumentNullException(nameof(liveFactory));

    public string Name => ChrixWorkspaceOptions.ProviderName;

    public async Task<WorkspaceMaterialization> CreateAsync(WorkspaceBuild build, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(build);
        ChrixWorkspaceOptions.RequireEnabled("chrix 工作区 provider");
        var options = ChrixWorkspaceOptions.FromEnvironment();
        options.Validate();

        var view = Path.GetFullPath(build.ViewRoot);
        if (Directory.Exists(view) || File.Exists(view))
            throw new IOException("视图目录已存在，chrix provider 不会覆盖：" + view);

        var registry = new ChrixWorkspaceRegistry(build.Pool.DataRoot);
        var live = liveFactory(options);
        var baselines = new ChrixBaselines(live, registry, options);
        var key = ChrixBaselines.Key(build, options);
        var baseline = await baselines.EnsureAsync(build, key, ct).ConfigureAwait(false);

        var environment = ChrixNames.ForView(view);
        if (await live.StatusAsync(environment, ct).ConfigureAwait(false) is not null)
        {
            // 同一视图 ID 的残留活机器（上次崩溃未清理）：被别的记账引用就不能动，否则先清掉避免 restore 撞名。
            if (registry.IsReferenced(environment))
                throw new IOException("视图环境被其他记账引用，不能重建：" + environment);
            await live.DropAsync(environment, ct).ConfigureAwait(false);
        }

        // 从基线的不可变 LABEL 直接 restore：产品侧自动启动子机并等就绪，源机器开着关着都支持。
        var machine = await live.RestoreAsync(new ChrixLiveRestoreRequest(baseline.Environment, baseline.Label, environment), ct).ConfigureAwait(false);
        // 工作区根尊重用户配置：显式配置优先，其次产品 JSON 的 root，最后默认值。
        var guestRoot = options.ResolveGuestRoot(machine.Root);
        try
        {
            await live.MountAsync(new ChrixLiveMountRequest(environment, guestRoot, view), ct).ConfigureAwait(false);
            registry.SaveBinding(new ChrixWorkspaceBinding(
                view, environment, guestRoot, key, build.Request.Repository, build.Commit,
                DateTime.UtcNow.ToString("O"), [environment], machine.ProcessState));
            return new WorkspaceMaterialization(Path.Combine(view, ".git"), key);
        }
        catch
        {
            // 半成品视图不能留下：先摘挂载，再停、再 drop 机器（取消时不碰，避免删到并发方的环境）。
            await ChrixBaselines.QuietAsync(() => live.UnmountAsync(environment, CancellationToken.None)).ConfigureAwait(false);
            if (!ct.IsCancellationRequested)
            {
                await ChrixBaselines.QuietAsync(() => live.StopAsync(environment, CancellationToken.None)).ConfigureAwait(false);
                await ChrixBaselines.QuietAsync(() => live.DropAsync(environment, CancellationToken.None)).ConfigureAwait(false);
            }
            registry.RemoveBinding(view);
            throw;
        }
    }

    public async Task RemoveAsync(WorkspacePool pool, WorkspaceRecord record, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(pool);
        ArgumentNullException.ThrowIfNull(record);
        var view = Path.GetFullPath(record.Identity.ViewRoot);
        var registry = new ChrixWorkspaceRegistry(pool.DataRoot);
        var binding = registry.FindBinding(view);
        // 绑定可能因为 CreateAsync 半途失败而缺失：视图目录名本身能推出环境名，照样回收。
        var environment = binding?.Environment ?? TryDeriveEnvironment(view);
        if (environment is null) return;

        var live = liveFactory(ChrixWorkspaceOptions.FromEnvironment());
        // 清理是幂等的：机器已经不在、没挂载都不算错误；真正的错误只记 Trace，不阻止视图元数据回收。
        await ChrixBaselines.QuietAsync(() => live.UnmountAsync(environment, ct)).ConfigureAwait(false);
        await ChrixBaselines.QuietAsync(() => live.StopAsync(environment, ct)).ConfigureAwait(false);
        await ChrixBaselines.QuietAsync(() => live.DropAsync(environment, ct)).ConfigureAwait(false);

        // 这个视图创建过的全部机器（检查点载体、恢复出来的子机器）一起回收。
        var owned = (binding?.Owned ?? []).Append(environment)
            .Concat(registry.Checkpoints(view).Select(c => c.Owner))
            .Where(name => !string.IsNullOrWhiteSpace(name))
            .Distinct(StringComparer.Ordinal)
            .ToArray();
        foreach (var name in owned)
        {
            if (string.Equals(name, environment, StringComparison.Ordinal)) continue;
            var target = name;
            await ChrixBaselines.QuietAsync(() => live.StopAsync(target, ct)).ConfigureAwait(false);
            await ChrixBaselines.QuietAsync(() => live.DropAsync(target, ct)).ConfigureAwait(false);
        }

        registry.RemoveCheckpoints(view);
        registry.RemoveBinding(view);
    }

    private static string? TryDeriveEnvironment(string viewRoot)
    {
        try { return ChrixNames.ForView(viewRoot); }
        catch (ArgumentException) { return null; }
    }
}
