using System.Text;
using System.Text.Json;
using FuFuCode.Core.Backend;

namespace Chrix.FuFuCode;

/// <summary>
/// 预热基线：按「提交 + WorkspaceDependencyKey 哈希」建键，未命中时 <c>chrix create</c> 一台客体机器、
/// <c>chrix live start</c>、检出仓库、运行项目声明的安装命令，然后 <c>chrix live checkpoint … baseline</c>；
/// 命中时直接复用已存盘的基线机器。
/// <para>
/// 基线机器<b>保持 live</b>：<c>chrix live fork</c> 的源必须处于 live 状态（普通 <c>chrix start</c> 不支持）。
/// 机器被停机但还在时，下次用到会重新 <c>chrix live start</c>；机器没了就重建基线。
/// </para>
/// </summary>
public sealed class ChrixBaselines
{
    /// <summary>基线热快照的固定标签（chrix Name() 约束内）。</summary>
    public const string BaselineLabel = "baseline";

    private readonly IChrixLive live;
    private readonly ChrixWorkspaceRegistry registry;
    private readonly ChrixWorkspaceOptions options;

    public ChrixBaselines(IChrixLive live, ChrixWorkspaceRegistry registry, ChrixWorkspaceOptions options)
    {
        this.live = live ?? throw new ArgumentNullException(nameof(live));
        this.registry = registry ?? throw new ArgumentNullException(nameof(registry));
        this.options = options ?? throw new ArgumentNullException(nameof(options));
        options.Validate();
    }

    /// <summary>基线建键：仓库身份 + 提交 + 依赖哈希 + 安装命令 + 客体工作区根。</summary>
    public static string Key(WorkspaceBuild build, ChrixWorkspaceOptions options)
    {
        ArgumentNullException.ThrowIfNull(build);
        ArgumentNullException.ThrowIfNull(options);
        var dependencies = build.Dependencies.Select(d => d.Hash).OrderBy(h => h, StringComparer.Ordinal).ToArray();
        var declared = build.Configuration.Dependencies ?? [];
        var payload = JsonSerializer.Serialize(new
        {
            version = 1,
            repository = ChrixWorkspaceRegistry.Key(build.Request.Repository),
            commit = build.Commit,
            dependencies,
            install = declared.Select(d => d.Install).ToArray(),
            share = declared.SelectMany(d => d.Share).OrderBy(s => s, StringComparer.Ordinal).ToArray(),
            guestRoot = options.GuestRoot,
        });
        return ChrixWorkspaceRegistry.Hash(payload);
    }

    /// <summary>
    /// 取回或建立基线。返回的绑定保证：仓库已检出到 commit、依赖已安装、快照标签在机器上确实存在。
    /// 基线机器做完就停机（checkpoint 是不可变标签，命中时直接 <c>live restore</c>，不需要源在运行）。
    /// </summary>
    public async Task<ChrixBaselineBinding> EnsureAsync(WorkspaceBuild build, string key, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(build);
        ArgumentException.ThrowIfNullOrEmpty(key);

        var existing = registry.FindBaseline(key);
        if (existing is not null)
        {
            // 复用前用 live checkpoints 确认标签还在（缓存命中判定不靠猜）。
            var labels = await live.CheckpointsAsync(existing.Environment, ct).ConfigureAwait(false);
            if (labels.Contains(existing.Label, StringComparer.Ordinal)) return existing;
            registry.RemoveBaseline(key);
        }

        return await CreateAsync(build, key, ct).ConfigureAwait(false);
    }

    private async Task<ChrixBaselineBinding> CreateAsync(WorkspaceBuild build, string key, CancellationToken ct)
    {
        var environment = ChrixNames.ForBaseline(key);
        var created = false;
        try
        {
            // 目录/机器已存在就是残留（本进程上次崩溃或并发）：不是我们这一轮创建的，先确认它没被别的记账引用再清。
            var existing = await live.StatusAsync(environment, ct).ConfigureAwait(false);
            if (existing is not null)
            {
                if (registry.IsReferenced(environment))
                    throw new IOException("基线环境被其他记账引用，不能重建：" + environment);
                await live.DropAsync(environment, ct).ConfigureAwait(false);
            }

            await live.CreateAsync(new ChrixLiveCreate(environment), ct).ConfigureAwait(false);
            created = true;

            // 仓库进客体：宿主侧打 git bundle → chrix upload → 客体独立检出（不用 9P 共享）。
            var bundleFile = Path.Combine(Path.GetTempPath(), $"fumo-baseline-{key[..10]}-{Guid.NewGuid().ToString("N")[..6]}.bundle");
            try
            {
                var reference = await ChrixBundle.CreateAsync(build.Request.Repository, build.Commit, bundleFile, ct).ConfigureAwait(false);
                await live.UploadAsync(environment, bundleFile, GuestBundlePath, ct).ConfigureAwait(false);
                await ExecAsync(environment, "/bin/sh", ["-c", CheckoutScript(build, options, reference)], "/", "基线检出仓库", ct).ConfigureAwait(false);
            }
            finally
            {
                if (File.Exists(bundleFile)) File.Delete(bundleFile);
            }

            var declared = build.Configuration.Dependencies ?? [];
            foreach (var dependency in declared)
            {
                ct.ThrowIfCancellationRequested();
                await ExecAsync(environment, "/bin/sh", ["-c", dependency.Install], options.GuestRoot, "基线安装依赖", ct).ConfigureAwait(false);
            }

            var machine = await live.CheckpointAsync(new ChrixLiveCheckpointRequest(environment, BaselineLabel), ct).ConfigureAwait(false);
            var label = string.IsNullOrWhiteSpace(machine.Checkpoint) ? BaselineLabel : machine.Checkpoint!;
            var binding = new ChrixBaselineBinding(
                key, environment, label, build.Request.Repository, build.Commit,
                build.Dependencies.Select(d => d.Hash).ToArray(), DateTime.UtcNow.ToString("O"));
            registry.SaveBaseline(binding);
            // 基线做完就停机：checkpoint 是不可变标签，命中时直接 live restore，不需要常驻内存。
            await ChrixBaselines.QuietAsync(() => live.StopAsync(environment, ct)).ConfigureAwait(false);
            return binding;
        }
        catch
        {
            // 取消或并发创建时不动别人的环境：只有确凿由本轮创建、且不是取消，才回收。
            if (created && !ct.IsCancellationRequested && !registry.IsReferenced(environment))
                await QuietAsync(() => live.DropAsync(environment, CancellationToken.None)).ConfigureAwait(false);
            throw;
        }
    }

    private async Task ExecAsync(string environment, string program, string[] arguments, string cwd, string what, CancellationToken ct)
    {
        var result = await live.ExecAsync(new ChrixLiveExec(environment, program, arguments, cwd), ct).ConfigureAwait(false);
        result.Require(what);
    }

    /// <summary>基线 bundle 在客体里的落点（临时文件，检出后删除）。</summary>
    public const string GuestBundlePath = "/tmp/fumo-baseline.bundle";

    /// <summary>
    /// 客体里的检出脚本：先确保有 git（缺了就装），从 <c>chrix upload</c> 送上来的 git bundle
    /// 独立检出仓库（<c>git init</c> + <c>git fetch &lt;bundle&gt; &lt;ref&gt;</c>），检出到指定提交并回读校验。
    /// 提交与 ref 名都按数据传给 git（单引号转义），不拼进命令字符串。
    /// </summary>
    internal static string CheckoutScript(WorkspaceBuild build, ChrixWorkspaceOptions options, string bundleReference)
    {
        var commit = build.Commit;
        if (commit.Length is not (40 or 64) || !commit.All(char.IsAsciiHexDigit))
            throw new ArgumentException("基线检出需要完整 Git 对象 ID：" + commit);
        if (!string.Equals(bundleReference, ChrixBundle.Reference, StringComparison.Ordinal))
            throw new ArgumentException("bundle ref 名不符合约定：" + bundleReference);
        var root = options.GuestRoot;
        var sb = new StringBuilder();
        sb.AppendLine("set -eu");
        sb.AppendLine("if ! command -v git >/dev/null 2>&1; then");
        sb.AppendLine("  (apt-get update -qq && apt-get install -y -qq git) >/dev/null 2>&1 || (apk add --no-cache git) >/dev/null 2>&1 || true");
        sb.AppendLine("fi");
        sb.AppendLine("command -v git >/dev/null 2>&1 || { echo 'guest has no git' >&2; exit 127; }");
        sb.AppendLine($"root={Quote(root)}");
        sb.AppendLine($"bundle={Quote(GuestBundlePath)}");
        sb.AppendLine($"ref={Quote(bundleReference)}");
        sb.AppendLine("if [ ! -d \"$root/.git\" ]; then");
        sb.AppendLine("  if [ -d \"$root\" ] && [ -n \"$(ls -A \"$root\")\" ]; then echo 'checkout root must be empty' >&2; exit 2; fi");
        sb.AppendLine("  mkdir -p \"$root\"");
        sb.AppendLine("  git -C \"$root\" init --quiet");
        sb.AppendLine("  git -C \"$root\" fetch --quiet -- \"$bundle\" \"$ref\"");
        sb.AppendLine("fi");
        sb.AppendLine($"git -c core.autocrlf=false -C \"$root\" -c advice.detachedHead=false checkout --detach {Quote(commit)}");
        sb.AppendLine($"head=$(git -C \"$root\" rev-parse --verify HEAD^{{commit}})");
        sb.AppendLine($"if [ \"$head\" != {Quote(commit)} ]; then echo \"checkout mismatch: $head\" >&2; exit 3; fi");
        sb.AppendLine("rm -f \"$bundle\"");
        return sb.ToString().ReplaceLineEndings("\n");
    }

    /// <summary>POSIX shell 单引号转义：值作为数据传递，不解释。</summary>
    internal static string Quote(string value) => "'" + value.Replace("'", "'\\''", StringComparison.Ordinal) + "'";

    internal static async Task QuietAsync(Func<Task> action)
    {
        try { await action().ConfigureAwait(false); }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            System.Diagnostics.Trace.TraceWarning("chrix 清理失败（忽略）：" + error.Message);
        }
    }
}
