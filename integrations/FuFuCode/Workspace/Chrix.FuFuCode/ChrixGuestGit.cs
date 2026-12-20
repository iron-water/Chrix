namespace Chrix.FuFuCode;

/// <summary>客体侧 git 调用的统一入口：程序走 <c>/usr/bin/env</c>，argv 直接传递，不经过 shell 字符串拼接。</summary>
internal static class ChrixGuestGit
{
    /// <summary>客体里解析 git 的绝对程序路径（<c>env</c> 按 PATH 找 git）。</summary>
    public const string EnvProgram = "/usr/bin/env";

    public static ChrixLiveExec Exec(string environment, string workingDirectory, params string[] gitArguments) =>
        new(environment, EnvProgram, ["git", .. gitArguments], workingDirectory);

    /// <summary>与 FuFuCode <c>WorkspaceDependencies.Pathspec</c> 一致的共享依赖排除规则。</summary>
    public static string Exclude(string share) => ":(top,exclude,literal)" + share;

    public static string[] Pathspec(string[] shares) => [".", .. shares.Select(Exclude)];
}
