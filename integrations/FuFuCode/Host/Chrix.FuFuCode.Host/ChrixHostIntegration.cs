using FuFuCode.Core.Backend;
using FuFuCode.Core.Services;

namespace Chrix.FuFuCode.Host;

/// <summary>
/// chrix → FuFuCode 宿主侧接线（opt-in：只有 <c>FUFUCODE_CHRIX=1</c> 才生效；未开启时全部入口返回 null，
/// 宿主行为与未集成时完全一致）。
/// <para>
/// 两条注册路径：
/// ① <see cref="RegisterWorkspaceProviderAsync"/>：把 <see cref="ChrixWorkspaceForkProvider"/> 以
///    <see cref="ServiceCardinality.Collection"/> 基数放进宿主服务表（<see cref="KernelServices"/>），
///    <c>WorkspaceService.Driver("chrix")</c> 才找得到它；不替换 refs / git / devdrive 任何既有 provider。
/// ② <see cref="CommandProvider"/>：给会话的 <c>ProductionToolDispatcher.CommandProvider</c> 提供 per-call 钩子；
///    只有「会话工作区是 chrix 视图」才返回客体命令 provider，其它工作区返回 null——默认的宿主 shell 解析 /
///    写入隔离 / 本地进程路径逐字节不变。
/// </para>
/// <para>
/// 为什么不把 chrix 的 <see cref="ISandboxExecutionService"/> 直接放进 <c>CommandServices</c>：
/// <c>CommandServices</c> 是应用级共享表，放进去会对所有工作区生效；而且宿主 shell 解析（<c>CommandShells.Resolve</c>）
/// 发生在 <c>WriteIsolation</c>/<c>CommandServices</c> 之前，模型在 chrix 工作区里显式写 <c>shell: "bash"</c>
/// 在 Windows 宿主上会先被宿主 shell 目录拒绝。per-call 钩子插在宿主 shell 解析之前，才能做到「只有 chrix 工作区走客体 shell」。
/// </para>
/// </summary>
public static class ChrixHostIntegration
{
    /// <summary>工作区 provider 在宿主服务表里的模块 ID（与 <c>WorkspaceService</c> 内置的 workspace:&lt;name&gt; 同构）。</summary>
    public const string WorkspaceProviderModuleId = "workspace:" + ChrixWorkspaceOptions.ProviderName;

    /// <summary>
    /// 把 chrix 工作区 provider 注册进宿主服务表。未开启（<c>FUFUCODE_CHRIX</c> 未设置）返回 null；
    /// 已注册（同模块 ID 已在表里）也返回 null（幂等）。返回的句柄撤销注册。
    /// </summary>
    public static async ValueTask<IAsyncDisposable?> RegisterWorkspaceProviderAsync(
        KernelServices services, string dataRoot, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentException.ThrowIfNullOrWhiteSpace(dataRoot);
        if (!ChrixWorkspaceOptions.IsEnabled) return null;
        if (services.Status.Any(status => string.Equals(status.Id, WorkspaceProviderModuleId, StringComparison.Ordinal)))
            return null;
        // provider 自身在未开启/配置非法时 fail closed（ChrixWorkspaceOptions.RequireEnabled / Validate），不静默回退到 refs / git。
        var provider = new ChrixWorkspaceForkProvider();
        var module = new ServiceModule(WorkspaceProviderModuleId,
            [new(typeof(IWorkspaceForkProvider), ServiceCardinality.Collection)], [], [],
            (scope, _) =>
            {
                // 必须按契约类型 Provide：Provide<T>(value) 用的是 T 的静态类型作契约。
                scope.Provide<IWorkspaceForkProvider>(provider);
                return ValueTask.CompletedTask;
            });
        return await services.RegisterAsync(module, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// 为某个会话解析命令 provider（<c>ProductionToolDispatcher.CommandProvider</c> 的 per-call 钩子）。
    /// <list type="bullet">
    /// <item>未开启 chrix：返回 null（默认行为）。</item>
    /// <item>会话工作区不是 chrix 视图（普通目录 / refs / git / devdrive 视图）：返回 null（默认行为）。</item>
    /// <item>会话工作区是 chrix 视图（视图根或其子目录）：返回客体命令 provider，绝不回退宿主执行。</item>
    /// </list>
    /// </summary>
    public static Func<PureToolCall, string, string?, ISandboxExecutionService?>? CommandProvider(
        string dataRoot, WorkspaceService workspaces, string workspaceRoot)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dataRoot);
        ArgumentNullException.ThrowIfNull(workspaces);
        if (!ChrixWorkspaceOptions.IsEnabled) return null;
        var record = FindView(workspaces, workspaceRoot);
        if (record is null || !string.Equals(record.Provider, ChrixWorkspaceOptions.ProviderName, StringComparison.Ordinal))
            return null;
        return ChrixGuestCommandProvider.ForView(dataRoot, record).ForCall;
    }

    /// <summary>从会话工作区（视图根或视图内子目录）找回 FuFuCode 的托管视图记录；普通目录返回 null。</summary>
    internal static WorkspaceRecord? FindView(WorkspaceService workspaces, string? workspaceRoot)
    {
        if (string.IsNullOrWhiteSpace(workspaceRoot)) return null;
        string? candidate;
        try { candidate = Path.GetFullPath(workspaceRoot); }
        catch (Exception error) when (error is ArgumentException or NotSupportedException or PathTooLongException) { return null; }
        while (candidate is not null)
        {
            // Lookup 对非托管目录（不在 Pool.Views 下）直接返回 null；只有「视图根缺元数据」这类损坏状态才抛 IOException。
            var record = workspaces.Lookup(candidate);
            if (record is not null) return record;
            candidate = Path.GetDirectoryName(candidate);
        }
        return null;
    }
}
