using System.Text.RegularExpressions;

namespace Chrix.FuFuCode;

/// <summary>chrix 环境名 / 快照标签 / 客体路径的命名规则（与 chrix 产品的 Name() 约束一致）。</summary>
public static partial class ChrixNames
{
    /// <summary>chrix 环境名：<c>^[a-z][a-z0-9-]{0,39}$</c>，且不是 Windows 设备名。</summary>
    [GeneratedRegex("^[a-z][a-z0-9-]{0,39}$", RegexOptions.CultureInvariant)]
    private static partial Regex EnvironmentPattern();

    public static bool IsValidEnvironment(string? name) =>
        name is not null && EnvironmentPattern().IsMatch(name) &&
        name is not ("con" or "prn" or "aux" or "nul" or "com1" or "com2" or "com3" or "com4" or "com5" or "com6" or "com7" or "com8" or "com9"
            or "lpt1" or "lpt2" or "lpt3" or "lpt4" or "lpt5" or "lpt6" or "lpt7" or "lpt8" or "lpt9");

    public static string RequireEnvironment(string name)
    {
        if (!IsValidEnvironment(name))
            throw new ArgumentException("chrix 环境名必须是 ^[a-z][a-z0-9-]{0,39}$ 且不是设备名：" + name);
        return name;
    }

    /// <summary>基线机器名：由基线建键派生，稳定可复现（同一建键永远映射到同一个环境名）。</summary>
    public static string ForBaseline(string baselineKey) => RequireEnvironment("fumo-base-" + baselineKey[..10]);

    /// <summary>视图机器名：由视图目录名（10 位十六进制视图 ID）派生。</summary>
    public static string ForView(string viewRoot)
    {
        var id = Path.GetFileName(Path.TrimEndingDirectorySeparator(Path.GetFullPath(viewRoot))).ToLowerInvariant();
        if (id.Length != 10 || !id.All(char.IsAsciiHexDigit))
            throw new ArgumentException("chrix 视图目录名必须是 FuFuCode 的 10 位十六进制视图 ID：" + viewRoot);
        return RequireEnvironment("fumo-v-" + id);
    }

    /// <summary>热快照标签：时间戳 + 随机后缀，满足 chrix Name() 约束。</summary>
    public static string CheckpointLabel(DateTime utcNow) =>
        RequireEnvironment("cp-" + utcNow.ToString("yyyyMMdd-HHmmss", System.Globalization.CultureInfo.InvariantCulture) + "-" + Guid.NewGuid().ToString("N")[..4]);
}
