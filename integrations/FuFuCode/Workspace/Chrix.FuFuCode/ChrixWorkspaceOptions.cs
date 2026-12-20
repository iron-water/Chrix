namespace Chrix.FuFuCode;

/// <summary>
/// chrix 工作区集成的进程级开关与路径约定。
/// <para>
/// <b>默认关闭</b>：只有显式设置 <see cref="EnableVariable"/>=1 才会启用；未开启时所有 chrix 入口都抛出
/// <see cref="NotSupportedException"/> 并说明如何开启，绝不静默回退到 refs / git provider，也不改变既有 provider 的任何行为。
/// </para>
/// </summary>
public sealed record ChrixWorkspaceOptions
{
    /// <summary>启用开关：<c>1 / true / on / yes</c>。默认未设置（关闭）。</summary>
    public const string EnableVariable = "FUFUCODE_CHRIX";

    /// <summary>chrix 可执行文件路径；缺省用 PATH 上的 <c>chrix</c>。</summary>
    public const string ExecutableVariable = "CHRIX_EXE";

    /// <summary>chrix 的 CHRIX_HOME；缺省沿用子进程继承的环境（chrix 自己解析）。</summary>
    public const string HomeVariable = "CHRIX_HOME";

    /// <summary>客体里的工作区根目录；缺省 <see cref="DefaultGuestRoot"/>。</summary>
    public const string GuestRootVariable = "FUFUCODE_CHRIX_GUEST_ROOT";

    /// <summary>FuFuCode 项目 <c>.fumo/workspace.json</c> 里选择的 provider 名。</summary>
    public const string ProviderName = "chrix";

    public const string DefaultGuestRoot = "/root/workspace";

    public string? Executable { get; init; }
    public string? Home { get; init; }
    public string GuestRoot { get; init; } = DefaultGuestRoot;

    /// <summary>用户是否显式配置了客体工作区根（显式配置优先于产品 JSON 的 <c>root</c>）。</summary>
    public bool GuestRootConfigured { get; init; }

    public static bool IsEnabled => Parse(Environment.GetEnvironmentVariable(EnableVariable));

    public static ChrixWorkspaceOptions FromEnvironment()
    {
        var guestRoot = Environment.GetEnvironmentVariable(GuestRootVariable);
        var options = new ChrixWorkspaceOptions
        {
            Executable = NullIfBlank(Environment.GetEnvironmentVariable(ExecutableVariable)),
            Home = NullIfBlank(Environment.GetEnvironmentVariable(HomeVariable)),
            GuestRoot = string.IsNullOrWhiteSpace(guestRoot) ? DefaultGuestRoot : guestRoot.Trim(),
            GuestRootConfigured = !string.IsNullOrWhiteSpace(guestRoot),
        };
        options.Validate();
        return options;
    }

    /// <summary>工作区根：用户显式配置优先，其次产品 JSON 的 <c>root</c>，最后默认值。</summary>
    public string ResolveGuestRoot(string? reportedRoot) =>
        GuestRootConfigured || string.IsNullOrWhiteSpace(reportedRoot) ? GuestRoot : reportedRoot!;

    /// <summary>未开启时给出可执行的开启步骤，而不是假装成功。</summary>
    public static void RequireEnabled(string operation)
    {
        if (IsEnabled) return;
        throw new NotSupportedException(
            $"{operation}：chrix 集成默认关闭。设置 {EnableVariable}=1 并在项目 .fumo/workspace.json 写 \"provider\": \"{ProviderName}\" 后才会启用；" +
            "未开启时 refs / git provider 的行为不变。");
    }

    public void Validate()
    {
        if (GuestRoot.Length < 2 || GuestRoot[0] != '/' || GuestRoot.EndsWith('/') || GuestRoot.Contains('\0'))
            throw new ArgumentException("chrix 客体工作区根必须是非根的绝对 Linux 路径：" + GuestRoot);
        foreach (var segment in GuestRoot.Split('/'))
            if (segment is "." or "..")
                throw new ArgumentException("chrix 客体工作区根不能包含 . 或 ..：" + GuestRoot);
    }

    private static bool Parse(string? value) =>
        !string.IsNullOrWhiteSpace(value) && value.Trim().ToLowerInvariant() is "1" or "true" or "on" or "yes";

    private static string? NullIfBlank(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();
}
