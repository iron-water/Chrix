namespace Chrix.FuFuCode;

/// <summary>一次客体命令请求。程序必须是绝对 Linux 路径；argv 是数据，绝不拼接成 shell 字符串。</summary>
public sealed record ChrixLiveExec(
    string Environment,
    string Program,
    string[] Arguments,
    string WorkingDirectory = "/",
    byte[]? Stdin = null);

public sealed record ChrixLiveExecResult(int ExitCode, byte[] StdOut, byte[] StdErr)
{
    public string OutText => System.Text.Encoding.UTF8.GetString(StdOut);
    public string ErrText => System.Text.Encoding.UTF8.GetString(StdErr);

    /// <summary>非零退出时抛出带上下文的异常，供基线准备流程直接失败而不是继续。</summary>
    public ChrixLiveExecResult Require(string what)
    {
        if (ExitCode == 0) return this;
        var detail = ErrText.Trim();
        if (detail.Length > 400) detail = detail[..400] + "…";
        throw new IOException($"chrix 客体命令失败（{what}，exit {ExitCode}）：{detail}");
    }
}

/// <summary>
/// <c>chrix live fork / checkpoint / restore / status</c> 的 JSON 结果：
/// <c>environment</c>、<c>root</c>（客体工作区根，只有确实提供映射时才返回）、<c>processState</c>（仅真实启用的
/// 进程状态热恢复才为 true）、<c>checkpoint</c>（快照标签）、<c>backend</c>。
/// </summary>
public sealed record ChrixLiveMachine(
    string Environment,
    string? Root = null,
    bool ProcessState = false,
    string? Checkpoint = null,
    string? Backend = null);

public sealed record ChrixLiveStatus(
    string Environment,
    string? Root = null,
    bool ProcessState = false,
    string? Checkpoint = null,
    string? Backend = null);

/// <summary>
/// 新建一台客体机器（<c>chrix create</c> + <c>chrix live start --detach</c>）。
/// 不给 9P 共享：<c>live start</c> 不继承共享、端口转发等宿主授权，仓库靠 git bundle + <c>chrix upload</c> 进客体。
/// </summary>
public sealed record ChrixLiveCreate(string Environment, int? RamMiB = null, int? Cpus = null,
    string Profile = "restricted", bool Offline = false, string Architecture = "amd64");

public sealed record ChrixLiveForkRequest(string Source, string Environment);

public sealed record ChrixLiveCheckpointRequest(string Environment, string Label);

public sealed record ChrixLiveRestoreRequest(string Source, string Label, string Target);

public sealed record ChrixLiveMountRequest(string Environment, string GuestRoot, string HostRoot);

public sealed record ChrixLiveMountResult(string Environment, string GuestRoot, string SyncRoot, string Backend);

/// <summary>
/// chrix 活机器（live machine）控制面的最小接缝，逐项对应操作者确定的 CLI：
/// <c>live start / fork / checkpoint / restore / drop / status / exec</c>，加上既有的 <c>create / mount / unmount / stop</c>。
/// <para>
/// 生产实现是 <see cref="ChrixLiveCli"/>；测试用内存实现替换它。产品没有提供的能力一律
/// <see cref="NotSupportedException"/>，绝不返回伪造的成功结果。
/// </para>
/// </summary>
public interface IChrixLive
{
    Task<ChrixLiveExecResult> ExecAsync(ChrixLiveExec request, CancellationToken ct);

    /// <summary><c>chrix upload ENV HOSTFILE GUESTPATH</c>：把宿主文件送进客体（≤1 GiB），用于 git bundle。</summary>
    Task UploadAsync(string environment, string hostFile, string guestPath, CancellationToken ct);

    /// <summary>chrix create + <c>chrix live start ENV --detach</c>（产品侧自动等就绪）。</summary>
    Task<ChrixLiveMachine> CreateAsync(ChrixLiveCreate request, CancellationToken ct);

    /// <summary><c>chrix live start ENV --detach</c>：自动等客体就绪。</summary>
    Task<ChrixLiveMachine> StartAsync(string environment, CancellationToken ct);

    /// <summary><c>chrix live fork ENV CHILD</c>：产品侧自动启动 CHILD 并等客体就绪。</summary>
    Task<ChrixLiveMachine> ForkAsync(ChrixLiveForkRequest request, CancellationToken ct);

    /// <summary><c>chrix live checkpoint ENV LABEL</c>。</summary>
    Task<ChrixLiveMachine> CheckpointAsync(ChrixLiveCheckpointRequest request, CancellationToken ct);

    /// <summary><c>chrix live checkpoints ENV</c>：确认某台机器上已有哪些热快照标签（复用缓存时校验）。</summary>
    Task<IReadOnlyList<string>> CheckpointsAsync(string environment, CancellationToken ct);

    /// <summary><c>chrix live restore ENV LABEL CHILD</c>：产品侧自动启动 CHILD 并等客体就绪。</summary>
    Task<ChrixLiveMachine> RestoreAsync(ChrixLiveRestoreRequest request, CancellationToken ct);

    /// <summary><c>chrix live drop CHILD</c>。</summary>
    Task DropAsync(string environment, CancellationToken ct);

    /// <summary><c>chrix live status ENV</c>；机器不在活状态时返回 null（不抛异常）。</summary>
    Task<ChrixLiveStatus?> StatusAsync(string environment, CancellationToken ct);

    Task<ChrixLiveMountResult> MountAsync(ChrixLiveMountRequest request, CancellationToken ct);
    Task UnmountAsync(string environment, CancellationToken ct);

    /// <summary><c>chrix stop ENV</c>（普通停机，用于清理）。</summary>
    Task StopAsync(string environment, CancellationToken ct);
}
