using System.Diagnostics;
using FuFuCode.Core.Backend;

namespace Chrix.FuFuCode.Host;

/// <summary>
/// 一个 chrix 视图会话的客体命令 provider：把 FuFuCode <c>run_command</c> 的原始命令文本交给客体 POSIX shell
/// （缺省 <c>/bin/sh -c</c>，模型显式指定 <c>sh</c> / <c>bash</c> 时用对应的客体 shell）在客体工作区里执行。
/// 启动与取消仍由 <see cref="ChrixSandboxExecutionService"/> 走 <c>chrix live exec</c> / <c>chrix live cancel</c>。
/// <para>
/// 只服务一个 chrix 视图：环境名与客体工作区根取自 provider 创建视图时写入的 <see cref="ChrixWorkspaceBinding"/>。
/// 路径映射只有一条——宿主视图挂载根（<see cref="WorkspaceRecord.Identity"/> 的 <c>ViewRoot</c>）→ 客体工作区根
/// （<see cref="ChrixWorkspaceBinding.GuestRoot"/>）；视图内子目录按前缀映射，映射之外的宿主 cwd 由
/// <see cref="ChrixGuestPathMapper"/> fail closed（抛异常），绝不回退到宿主本地执行。
/// </para>
/// <para>
/// 配置不完整（绑定缺失 / 环境名非法 / 映射非法）时构造不抛异常，而是让每次 <c>StartAsync</c> fail closed 并带上原因，
/// 这样会话本身照常打开，但 <c>run_command</c> 会给出明确的错误而不是悄悄跑到宿主上。
/// </para>
/// </summary>
public sealed class ChrixGuestCommandProvider
{
    /// <summary>客体默认 shell 的覆盖变量（必须是客体绝对路径，缺省 <see cref="DefaultGuestShell"/>）。</summary>
    public const string GuestShellVariable = "FUFUCODE_CHRIX_GUEST_SHELL";

    /// <summary>客体默认 shell：<c>/bin/sh</c>（Alpine busybox / Ubuntu dash 都在；与基线安装脚本一致）。</summary>
    public const string DefaultGuestShell = "/bin/sh";

    private readonly ChrixSandboxExecutionService? _service;
    private readonly string _guestShell;
    private readonly string? _unavailable;

    private ChrixGuestCommandProvider(ChrixSandboxExecutionService? service, string guestShell, string? unavailable)
    {
        _service = service;
        _guestShell = guestShell;
        _unavailable = unavailable;
    }

    /// <summary>
    /// 为一个 chrix 视图记录构造 provider：绑定（环境名 + 客体工作区根）缺失或不合法时返回 fail-closed 实例。
    /// </summary>
    public static ChrixGuestCommandProvider ForView(string dataRoot, WorkspaceRecord record)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dataRoot);
        ArgumentNullException.ThrowIfNull(record);
        var viewRoot = record.Identity.ViewRoot;

        string guestShell;
        try { guestShell = ResolveDefaultGuestShell(); }
        catch (ArgumentException error) { return Unavailable(DefaultGuestShell, error.Message); }

        var binding = new ChrixWorkspaceRegistry(dataRoot).FindBinding(viewRoot);
        if (binding is null)
            return Unavailable(guestShell, "chrix 视图缺少绑定记录（不是 chrix provider 创建的，或绑定已被移除）：" + viewRoot);
        if (!string.Equals(ChrixWorkspaceRegistry.Key(binding.ViewRoot), ChrixWorkspaceRegistry.Key(viewRoot), StringComparison.Ordinal))
            return Unavailable(guestShell, $"chrix 绑定与视图不一致：{binding.ViewRoot} ≠ {viewRoot}");

        try
        {
            var options = ChrixWorkspaceOptions.FromEnvironment();
            var execution = new ChrixGuestExecutionOptions
            {
                Environment = binding.Environment,
                ChrixExecutable = options.Executable,
                // 宿主视图挂载点 ↔ 客体工作区根：chrix mount 把客体的 GuestRoot 投影到宿主的 ViewRoot。
                PathMappings = [new ChrixGuestPathMapping(viewRoot, binding.GuestRoot)],
            };
            return new ChrixGuestCommandProvider(new ChrixSandboxExecutionService(execution), guestShell, null);
        }
        catch (Exception error) when (error is ArgumentException or IOException or InvalidOperationException)
        {
            return Unavailable(guestShell, "chrix 客体命令 provider 配置无效：" + error.Message);
        }
    }

    /// <summary>per-call 钩子：每次 <c>run_command</c> 生成一个绑定本次命令与请求 shell 的 provider 实例。</summary>
    public ISandboxExecutionService ForCall(PureToolCall call, string command, string? requestedShell) =>
        new ChrixGuestCommandService(this, command, requestedShell);

    /// <summary>
    /// 把模型请求的 <c>shell</c> 参数映射成客体程序：省略 → 默认客体 shell；<c>sh</c> / <c>bash</c> → 对应客体 shell；
    /// 宿主 shell（<c>pwsh</c> / <c>powershell</c> / <c>cmd</c> / <c>git-bash</c>）→ <see cref="NotSupportedException"/>（不静默替换）。
    /// </summary>
    internal string ResolveGuestProgram(string? requestedShell)
    {
        if (string.IsNullOrWhiteSpace(requestedShell)) return _guestShell;
        var id = requestedShell.Trim().ToLowerInvariant();
        return id switch
        {
            "sh" => "/bin/sh",
            "bash" => "/bin/bash",
            "pwsh" or "powershell" or "cmd" or "git-bash" => throw new NotSupportedException(
                $"chrix 工作区在客体里执行：'{id}' 是宿主 shell，客体不执行它；请省略 shell 参数或改用 sh / bash。"),
            _ => throw new NotSupportedException($"chrix 工作区只支持客体 shell（sh / bash），不支持 '{requestedShell}'。"),
        };
    }

    private static ChrixGuestCommandProvider Unavailable(string guestShell, string reason) =>
        new(null, guestShell, reason);

    private static string ResolveDefaultGuestShell()
    {
        var raw = Environment.GetEnvironmentVariable(GuestShellVariable);
        if (string.IsNullOrWhiteSpace(raw)) return DefaultGuestShell;
        var shell = raw.Trim();
        if (shell.Length < 2 || shell[0] != '/' || shell.Contains('\0') || shell.EndsWith('/') ||
            shell.Split('/').Any(segment => segment is "." or ".."))
            throw new ArgumentException($"{GuestShellVariable} 必须是客体绝对路径（以 / 开头，例如 /bin/sh）：{raw}");
        return shell;
    }

    /// <summary>
    /// 一次 <c>run_command</c> 的客体执行句柄：忽略宿主 shell 的 psi，按原始命令文本构造客体 psi
    /// （<c>/bin/sh -c &lt;command&gt;</c>），宿主 psi 只提供已授权的工作目录与输出编码。
    /// </summary>
    private sealed class ChrixGuestCommandService(ChrixGuestCommandProvider owner, string command, string? requestedShell)
        : ISandboxExecutionService
    {
        public string ProviderId => ChrixSandboxExecutionService.DefaultProviderId;

        public ValueTask<ICommandProcess> StartAsync(ProcessStartInfo start, CancellationToken token)
        {
            ArgumentNullException.ThrowIfNull(start);
            token.ThrowIfCancellationRequested();
            if (owner._unavailable is { } reason) throw new InvalidOperationException(reason);
            if (owner._service is not { } service) throw new InvalidOperationException("chrix 客体命令 provider 不可用。");
            if (string.IsNullOrEmpty(command)) throw new ArgumentException("chrix 客体命令不能为空。");

            var program = owner.ResolveGuestProgram(requestedShell);
            var guest = new ProcessStartInfo
            {
                FileName = program,
                // 宿主工作目录原样交给 ChrixGuestPathMapper：视图内路径映射为客体路径，映射之外 fail closed。
                WorkingDirectory = start.WorkingDirectory ?? string.Empty,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = start.StandardOutputEncoding,
                StandardErrorEncoding = start.StandardErrorEncoding,
            };
            // argv 逐项传给 `chrix live exec … -- /bin/sh -c <command>`，不拼 shell 字符串。
            guest.ArgumentList.Add("-c");
            guest.ArgumentList.Add(command);
            return service.StartAsync(guest, token);
        }
    }
}
