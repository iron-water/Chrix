using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Chrix.FuFuCode;

/// <summary>视图 → 客体机器的绑定。由 provider 创建视图时写入，RemoveAsync 时删除。</summary>
/// <param name="Owned">本视图创建过的全部机器（当前绑定机器、检查点载体、恢复出来的子机器），回收时逐个 drop。</param>
public sealed record ChrixWorkspaceBinding(
    string ViewRoot,
    string Environment,
    string GuestRoot,
    string BaselineKey,
    string Repository,
    string Commit,
    string CreatedUtc,
    string[]? Owned = null,
    bool ProcessState = false);

/// <summary>基线（预热机器 + 热快照标签）→ 建键身份的绑定。</summary>
public sealed record ChrixBaselineBinding(
    string Key,
    string Environment,
    string Label,
    string Repository,
    string Commit,
    string[] Dependencies,
    string CreatedUtc);

/// <summary>检查点记录：标签 + 记录它的机器（<c>chrix live checkpoint ENV LABEL</c> 的 ENV；恢复时用它做源）。</summary>
public sealed record ChrixCheckpoint(string Id, string Owner, string CreatedUtc, int Sequence);

/// <summary>
/// chrix 集成的本机记账（只写 FuFuCode 自己的数据根，<c>&lt;dataRoot&gt;/chrix/</c>）。
/// <para>它是 chrix 产品状态的索引，不是第二份真源：机器/快照是否真的存在，永远以 chrix 的查询结果为准。</para>
/// </summary>
public sealed class ChrixWorkspaceRegistry
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { WriteIndented = true };
    private readonly string directory;

    public string Root { get; }

    public ChrixWorkspaceRegistry(string dataRoot)
    {
        if (string.IsNullOrWhiteSpace(dataRoot)) throw new ArgumentException("缺少 FuFuCode 数据根。", nameof(dataRoot));
        Root = Path.GetFullPath(dataRoot);
        directory = Path.Combine(Root, "chrix");
    }

    private string Bindings => Path.Combine(directory, "workspaces");
    private string Baselines => Path.Combine(directory, "baselines");

    /// <summary>这台机器是否被任何视图绑定 / 基线记账引用（回收前用它挡住“删别人的环境”）。</summary>
    public bool IsReferenced(string environment)
    {
        foreach (var file in Enumerate(Bindings))
        {
            var binding = Read<ChrixWorkspaceBinding>(file);
            if (binding is null) continue;
            if (string.Equals(binding.Environment, environment, StringComparison.Ordinal)) return true;
            if (binding.Owned?.Any(name => string.Equals(name, environment, StringComparison.Ordinal)) == true) return true;
        }
        foreach (var file in Enumerate(Baselines))
        {
            var baseline = Read<ChrixBaselineBinding>(file);
            if (baseline is not null && string.Equals(baseline.Environment, environment, StringComparison.Ordinal)) return true;
        }
        return false;
    }

    private static IEnumerable<string> Enumerate(string path) =>
        Directory.Exists(path) ? Directory.EnumerateFiles(path, "*.json") : [];

    public static string Hash(string text) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)));

    public static string Key(string path) => OperatingSystem.IsWindows() ? Path.GetFullPath(path).ToUpperInvariant() : Path.GetFullPath(path);

    private static string ShortId(string hash) => hash.Length <= 16 ? hash : hash[..16];

    private static void Direct(string path)
    {
        var full = Path.GetFullPath(path);
        for (var p = new DirectoryInfo(full); p is not null; p = p.Parent)
            if (p.LinkTarget is not null || (p.Exists || File.Exists(p.FullName)) && File.GetAttributes(p.FullName).HasFlag(FileAttributes.ReparsePoint))
                throw new IOException("chrix 记账路径不能经过链接：" + p.FullName);
    }

    private static T? Read<T>(string path) where T : class
    {
        if (!File.Exists(path)) return null;
        Direct(path);
        return JsonSerializer.Deserialize<T>(File.ReadAllBytes(path), Json);
    }

    private static void Write<T>(string path, T value)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        Direct(Path.GetDirectoryName(path)!);
        var tmp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            File.WriteAllBytes(tmp, JsonSerializer.SerializeToUtf8Bytes(value, Json));
            File.Move(tmp, path, true);
        }
        finally
        {
            if (File.Exists(tmp)) File.Delete(tmp);
        }
    }

    private string BindingPath(string viewRoot) => Path.Combine(Bindings, ShortId(Hash(Key(viewRoot))) + ".json");

    public ChrixWorkspaceBinding? FindBinding(string viewRoot)
    {
        var binding = Read<ChrixWorkspaceBinding>(BindingPath(viewRoot));
        return binding is not null && string.Equals(Key(binding.ViewRoot), Key(viewRoot), StringComparison.Ordinal) ? binding : null;
    }

    public void SaveBinding(ChrixWorkspaceBinding binding) => Write(BindingPath(binding.ViewRoot), binding);

    public void RemoveBinding(string viewRoot)
    {
        var path = BindingPath(viewRoot);
        if (File.Exists(path)) File.Delete(path);
    }

    public ChrixBaselineBinding? FindBaseline(string key)
    {
        var binding = Read<ChrixBaselineBinding>(Path.Combine(Baselines, ShortId(key) + ".json"));
        return binding is not null && binding.Key == key ? binding : null;
    }

    public void SaveBaseline(ChrixBaselineBinding binding) =>
        Write(Path.Combine(Baselines, ShortId(binding.Key) + ".json"), binding);

    public void RemoveBaseline(string key)
    {
        var path = Path.Combine(Baselines, ShortId(key) + ".json");
        if (File.Exists(path)) File.Delete(path);
    }

    // ---- 检查点（按视图记账） --------------------------------------------------------------

    private string CheckpointPath(string viewRoot) => Path.Combine(directory, "checkpoints", ShortId(Hash(Key(viewRoot))) + ".json");

    public IReadOnlyList<ChrixCheckpoint> Checkpoints(string viewRoot)
    {
        var list = Read<List<ChrixCheckpoint>>(CheckpointPath(viewRoot));
        return list is null ? [] : list.OrderBy(c => c.Sequence).ToArray();
    }

    public void SaveCheckpoints(string viewRoot, IEnumerable<ChrixCheckpoint> checkpoints) =>
        Write(CheckpointPath(viewRoot), checkpoints.OrderBy(c => c.Sequence).ToList());

    public void RemoveCheckpoints(string viewRoot)
    {
        var path = CheckpointPath(viewRoot);
        if (File.Exists(path)) File.Delete(path);
    }
}
