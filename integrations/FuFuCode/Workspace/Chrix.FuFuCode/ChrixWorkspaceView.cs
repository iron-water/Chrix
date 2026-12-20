using System.Text;
using FuFuCode.Core.Backend;

namespace Chrix.FuFuCode;

/// <summary>
/// chrix 视图：<see cref="Root"/> 是客体工作区在宿主的挂载点，<see cref="BaseCommit"/> 是基线检出的提交。
/// <para>
/// <b>GitCandidate 交付</b>：补丁在<b>客体里</b>生成（<c>git add --all</c> + <c>git diff --cached &lt;base&gt;</c>），
/// 参数与 FuFuCode 自己的 <c>WorkspaceGit.Candidate</c> 逐项一致（<c>--binary --full-index --no-renames
/// --src-prefix=a/ --dst-prefix=b/ --no-ext-diff --no-textconv</c>，排除共享依赖目录），因此产物能直接进入
/// FuFuCode 现有的集成事务（<c>WorkspaceCandidate.CreateAsync</c> 会回读校验补丁与候选提交逐字节一致）。
/// 宿主侧不跑 git，避免把客体工作区的行尾/配置假设带进补丁。
/// </para>
/// </summary>
public sealed class ChrixWorkspaceView : IWorkspaceView
{
    private readonly WorkspaceRecord record;
    private readonly ChrixWorkspaceRegistry registry;
    private readonly Func<ChrixWorkspaceOptions, IChrixLive> liveFactory;
    private readonly WorkspaceView inner;

    public ChrixWorkspaceView(WorkspaceService service, WorkspaceRecord record)
        : this(service, record, ChrixLiveCli.Factory) { }

    public ChrixWorkspaceView(WorkspaceService service, WorkspaceRecord record,
        Func<ChrixWorkspaceOptions, IChrixLive> liveFactory)
    {
        ArgumentNullException.ThrowIfNull(service);
        ArgumentNullException.ThrowIfNull(record);
        ArgumentNullException.ThrowIfNull(liveFactory);
        this.record = record;
        this.liveFactory = liveFactory;
        registry = new ChrixWorkspaceRegistry(service.Pool.DataRoot);
        // 复用 FuFuCode 自己的销毁流程：WorkspaceService.Remove → 本 provider 的 RemoveAsync → 删元数据。
        inner = new WorkspaceView(service, record);
    }

    public WorkspaceRecord Record => record;
    public string Root => record.Identity.ViewRoot;
    public string BaseCommit => record.Identity.BaseCommit!;

    /// <summary>在客体里生成 GitCandidate。失败即抛出，不返回空补丁冒充成功。</summary>
    public async Task<GitCandidate> PublishAsync(CancellationToken ct = default)
    {
        ChrixWorkspaceOptions.RequireEnabled("chrix 工作区发布");
        var binding = registry.FindBinding(Root)
            ?? throw new InvalidOperationException("这个视图没有 chrix 绑定（不是 chrix provider 创建的，或绑定已被移除）：" + Root);
        var commit = record.Identity.BaseCommit;
        if (commit is null || commit.Length is not (40 or 64) || !commit.All(char.IsAsciiHexDigit))
            throw new InvalidDataException("chrix 视图缺少可用的基础提交：" + commit);

        var live = liveFactory(ChrixWorkspaceOptions.FromEnvironment());
        var environment = binding.Environment;
        var guestRoot = binding.GuestRoot;
        var shares = record.Dependencies.SelectMany(d => d.Share).Distinct(StringComparer.Ordinal).ToArray();
        var pathspec = ChrixGuestGit.Pathspec(shares);

        var add = await live.ExecAsync(
            ChrixGuestGit.Exec(environment, guestRoot, ["-C", guestRoot, "add", "--all", "--", .. pathspec]), ct).ConfigureAwait(false);
        add.Require("客体里暂存工作区改动");

        var diff = await live.ExecAsync(
            ChrixGuestGit.Exec(environment, guestRoot,
                ["-C", guestRoot, "diff", "--cached", "--binary", "--full-index", "--no-renames",
                 "--src-prefix=a/", "--dst-prefix=b/", "--no-ext-diff", "--no-textconv", commit, "--", .. pathspec]), ct).ConfigureAwait(false);
        diff.Require("客体里生成候选补丁");

        var names = await live.ExecAsync(
            ChrixGuestGit.Exec(environment, guestRoot,
                ["-C", guestRoot, "diff", "--cached", "--no-renames", "--name-only", "-z", commit, "--", .. pathspec]), ct).ConfigureAwait(false);
        names.Require("客体里列出候选改动文件");

        return new GitCandidate(commit, diff.StdOut, SplitNames(names.StdOut));
    }

    public ValueTask DisposeAsync() => inner.DisposeAsync();

    private static string[] SplitNames(byte[] bytes) =>
        Encoding.UTF8.GetString(bytes).Split('\0', StringSplitOptions.RemoveEmptyEntries);
}
