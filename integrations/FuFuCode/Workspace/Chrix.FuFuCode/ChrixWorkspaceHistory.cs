using FuFuCode.Core.Backend;

namespace Chrix.FuFuCode;

/// <summary>
/// chrix 视图的 <see cref="IWorkspaceHistory"/>，逐项对接 <c>chrix live checkpoint ENV LABEL</c> 与
/// <c>chrix live restore ENV LABEL CHILD</c>。
/// <para>
/// <b>检查点</b>（<see cref="CheckpointAsync"/>）：在视图当前绑定的机器上做一次热快照，返回快照标签（检查点 ID）。
/// 机器保持运行，工作区继续可用。检查点属于做快照的那台机器（<see cref="ChrixCheckpoint.Owner"/>）。
/// </para>
/// <para>
/// <b>回滚</b>（<see cref="RestoreAsync"/>）：从检查点载体机器 <c>live restore</c> 出一台子机器（产品侧自动启动并等就绪），
/// 把视图挂载从当前机器切到子机器，绑定随之更新。旧机器若还是某个检查点的载体就只停机保留，否则 <c>live drop</c>。
/// 再次回滚到同一载体上的另一个检查点时，会先把载体 <c>live start</c> 起来（restore 的源必须处于 live 状态）。
/// </para>
/// <para>
/// <b>能力位</b>：<see cref="Caps"/> 只声明 <c>Checkpoint | Restore</c>，<c>ProcessState</c> 仅当产品在
/// fork/restore 的 JSON 里给出 <c>processState: true</c>（真实启用了进程状态热恢复）时才声明。
/// </para>
/// <para>
/// <b>差异</b>（<see cref="DiffAsync"/>）：检查点是整机状态而不是文件树，本实现<b>不提供</b>两个快照之间的文本差异，
/// 明确抛 <see cref="NotSupportedException"/>（不返回空串假装没有差异）。
/// </para>
/// </summary>
public sealed class ChrixWorkspaceHistory : IWorkspaceHistory
{
    private readonly ChrixWorkspaceRegistry registry;
    private readonly Func<ChrixWorkspaceOptions, IChrixLive> liveFactory;

    public ChrixWorkspaceHistory(string workspaceRoot, string dataRoot,
        Func<ChrixWorkspaceOptions, IChrixLive>? liveFactory = null)
    {
        if (string.IsNullOrWhiteSpace(workspaceRoot)) throw new ArgumentException("缺少工作区根。", nameof(workspaceRoot));
        Root = Path.GetFullPath(workspaceRoot);
        registry = new ChrixWorkspaceRegistry(dataRoot);
        this.liveFactory = liveFactory ?? ChrixLiveCli.Factory;
    }

    public string Root { get; }

    /// <summary>
    /// 检查点 / 回滚；<c>ProcessState</c> 只在产品确实提供进程状态热恢复时声明（绑定里记的 fork/restore
    /// <c>processState</c>）。不声称 <c>Fork</c>（未实现 <c>ICheckpointForkHistory</c>）。
    /// </summary>
    public WorkspaceCaps Caps
    {
        get
        {
            var caps = WorkspaceCaps.Checkpoint | WorkspaceCaps.Restore;
            try
            {
                return registry.FindBinding(Root)?.ProcessState == true ? caps | WorkspaceCaps.ProcessState : caps;
            }
            catch (Exception error) when (error is IOException or System.Text.Json.JsonException or ArgumentException)
            {
                return caps;
            }
        }
    }

    /// <summary>与 FuFuCode 既有后端一致的探测式工厂：不可用时给出原因而不是抛异常。</summary>
    public static bool TryCreate(string workspaceRoot, string dataRoot, out ChrixWorkspaceHistory? history, out string? reason,
        Func<ChrixWorkspaceOptions, IChrixLive>? liveFactory = null)
    {
        try
        {
            var created = new ChrixWorkspaceHistory(workspaceRoot, dataRoot, liveFactory);
            if (!ChrixWorkspaceOptions.IsEnabled)
            {
                history = null;
                reason = $"chrix 集成默认关闭：设置 {ChrixWorkspaceOptions.EnableVariable}=1 后可用。";
                return false;
            }
            if (new ChrixWorkspaceRegistry(dataRoot).FindBinding(created.Root) is null)
            {
                history = null;
                reason = "这个工作区不是 chrix provider 创建的视图（没有 chrix 绑定）。";
                return false;
            }
            history = created;
            reason = null;
            return true;
        }
        catch (Exception error) when (error is IOException or ArgumentException or UnauthorizedAccessException)
        {
            history = null;
            reason = error.Message;
            return false;
        }
    }

    public async Task<string> CheckpointAsync(CancellationToken ct)
    {
        ChrixWorkspaceOptions.RequireEnabled("chrix 工作区检查点");
        var options = ChrixWorkspaceOptions.FromEnvironment();
        var binding = RequireBinding();
        var live = liveFactory(options);
        var checkpoints = registry.Checkpoints(Root).ToList();
        var sequence = checkpoints.Count == 0 ? 1 : checkpoints.Max(c => c.Sequence) + 1;
        var label = ChrixNames.CheckpointLabel(DateTime.UtcNow);

        // chrix live checkpoint ENV LABEL：在视图当前机器上做热快照；机器保持运行。
        var machine = await live.CheckpointAsync(new ChrixLiveCheckpointRequest(binding.Environment, label), ct).ConfigureAwait(false);
        var id = string.IsNullOrWhiteSpace(machine.Checkpoint) ? label : machine.Checkpoint!;

        checkpoints.Add(new ChrixCheckpoint(id, binding.Environment, DateTime.UtcNow.ToString("O"), sequence));
        registry.SaveCheckpoints(Root, checkpoints);
        return id;
    }

    public async Task RestoreAsync(string id, CancellationToken ct)
    {
        ChrixWorkspaceOptions.RequireEnabled("chrix 工作区回滚");
        if (string.IsNullOrWhiteSpace(id)) throw new ArgumentException("检查点 ID 不能为空。", nameof(id));
        var options = ChrixWorkspaceOptions.FromEnvironment();
        var binding = RequireBinding();
        var checkpoints = registry.Checkpoints(Root).ToList();
        var target = checkpoints.FirstOrDefault(c => c.Id == id)
            ?? throw new ArgumentException($"此检查点不属于本 chrix 工作区：'{id}'。");
        var live = liveFactory(options);

        // chrix live restore ENV LABEL CHILD：源无论开着还是关着都支持，产品侧自动启动子机器并等客体就绪。
        var child = ChrixNames.RequireEnvironment(ChrixNames.ForView(Root) + "-r" + Guid.NewGuid().ToString("N")[..6]);
        var machine = await live.RestoreAsync(new ChrixLiveRestoreRequest(target.Owner, id, child), ct).ConfigureAwait(false);
        var guestRoot = options.ResolveGuestRoot(machine.Root);

        // 视图根是挂载点：先把旧机器的挂载摘掉，再把子机器挂到同一视图根。
        await live.UnmountAsync(binding.Environment, ct).ConfigureAwait(false);
        try
        {
            await live.MountAsync(new ChrixLiveMountRequest(child, guestRoot, Root), ct).ConfigureAwait(false);
        }
        catch
        {
            // 切不过去就把旧机器挂回去，并丢掉没用上的子机器；错误照实抛出。
            await ChrixBaselines.QuietAsync(() => live.MountAsync(new ChrixLiveMountRequest(binding.Environment, binding.GuestRoot, Root), CancellationToken.None)).ConfigureAwait(false);
            await ChrixBaselines.QuietAsync(() => live.StopAsync(child, CancellationToken.None)).ConfigureAwait(false);
            await ChrixBaselines.QuietAsync(() => live.DropAsync(child, CancellationToken.None)).ConfigureAwait(false);
            throw;
        }

        var owned = (binding.Owned ?? [binding.Environment]).Append(child).Distinct(StringComparer.Ordinal).ToArray();
        registry.SaveBinding(binding with
        {
            Environment = child,
            GuestRoot = guestRoot,
            Owned = owned,
            ProcessState = machine.ProcessState,
        });

        // 旧机器：还是某个检查点的载体就只停机保留（下次 restore 前会再 live start），否则 drop。
        var old = binding.Environment;
        await ChrixBaselines.QuietAsync(() => live.StopAsync(old, ct)).ConfigureAwait(false);
        if (!checkpoints.Any(c => string.Equals(c.Owner, old, StringComparison.Ordinal)))
            await ChrixBaselines.QuietAsync(() => live.DropAsync(old, ct)).ConfigureAwait(false);
    }

    public Task<string> DiffAsync(string from, string to, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        throw new NotSupportedException(
            "chrix 历史的检查点是整机热快照，不提供两个快照之间的文本差异。请在客体里用 git diff，或对当前视图发布补丁（GitCandidate）。");
    }

    private ChrixWorkspaceBinding RequireBinding() =>
        registry.FindBinding(Root)
        ?? throw new NotSupportedException("这个工作区不是 chrix provider 创建的视图（没有 chrix 绑定）：" + Root);
}
