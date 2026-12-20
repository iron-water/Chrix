using System.Diagnostics;

namespace Chrix.FuFuCode;

/// <summary>
/// 宿主侧 git：把目标提交打成 <c>git bundle</c>，再由 <c>chrix upload</c> 送进客体独立检出。
/// <para>
/// 不使用 9P 共享（<c>live start</c> 不继承共享、端口转发等宿主授权）。bundle 需要一个 ref 名，
/// 所以先在宿主仓库建一个临时 ref（<c>refs/fumo/chrix-bundles/…</c>，与 FuFuCode 自己的
/// <c>refs/fumo/…</c> 约定一致），打完包立刻删除；不写用户的分支、HEAD 或索引。
/// </para>
/// </summary>
public static class ChrixBundle
{
    /// <summary>bundle 里的 ref 名（固定名，只存在于临时克隆里，不碰宿主 refs）。</summary>
    public const string Reference = "refs/heads/fumo-baseline";

    /// <summary>
    /// 在 <paramref name="outputFile"/> 生成只含 <paramref name="commit"/> 历史的 bundle。
    /// 全程不写宿主仓库：先用一个临时共享克隆（alternates，不复制对象）承载 ref，再从临时仓库打包，最后删掉临时仓库。
    /// 返回 bundle 里的 ref 名（客体检出时用它 fetch）。
    /// </summary>
    public static async Task<string> CreateAsync(string repository, string commit, string outputFile, CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(repository);
        ArgumentException.ThrowIfNullOrWhiteSpace(outputFile);
        if (commit.Length is not (40 or 64) || !commit.All(char.IsAsciiHexDigit))
            throw new ArgumentException("git bundle 需要完整 Git 对象 ID：" + commit);
        var source = Path.GetFullPath(repository);
        if (!Directory.Exists(source)) throw new DirectoryNotFoundException(source);
        const string reference = "refs/heads/fumo-baseline";
        var staging = Path.Combine(Path.GetTempPath(), "fumo-bundle-" + Guid.NewGuid().ToString("N")[..12]);
        var parent = Path.GetDirectoryName(staging)!;
        try
        {
            try
            {
                // --shared：临时克隆只放 alternates，不复制对象，宿主仓库保持只读。
                await GitAsync(parent, ["clone", "--shared", "--no-checkout", "--quiet", "--", source, staging], ct).ConfigureAwait(false);
            }
            catch (IOException)
            {
                await GitAsync(parent, ["clone", "--no-checkout", "--quiet", "--", source, staging], ct).ConfigureAwait(false);
            }
            await GitAsync(staging, ["update-ref", reference, commit], ct).ConfigureAwait(false);
            await GitAsync(staging, ["bundle", "create", Path.GetFullPath(outputFile), reference], ct).ConfigureAwait(false);
        }
        finally
        {
            DeleteTree(staging);
        }
        return reference;
    }

    internal static void DeleteTree(string path)
    {
        try
        {
            if (!Directory.Exists(path)) return;
            foreach (var file in Directory.EnumerateFiles(path, "*", SearchOption.AllDirectories))
                try { File.SetAttributes(file, FileAttributes.Normal); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
            Directory.Delete(path, true);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }

    /// <summary>跑一条宿主 git 命令（argv 直传）；非零退出抛 <see cref="IOException"/> 并带 stderr。</summary>
    public static async Task<byte[]> GitAsync(string workingDirectory, IReadOnlyList<string> arguments, CancellationToken ct)
    {
        var start = new ProcessStartInfo("git")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WorkingDirectory = Path.GetFullPath(workingDirectory),
        };
        start.ArgumentList.Add("-c");
        start.ArgumentList.Add("safe.directory=*");
        start.ArgumentList.Add("-c");
        start.ArgumentList.Add("core.longpaths=true");
        foreach (var argument in arguments) start.ArgumentList.Add(argument);
        using var process = Process.Start(start) ?? throw new IOException("无法启动宿主 git。");
        using var buffer = new MemoryStream();
        var stdout = process.StandardOutput.BaseStream.CopyToAsync(buffer);
        var stderr = process.StandardError.ReadToEndAsync(ct);
        try
        {
            await process.WaitForExitAsync(ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            try { if (!process.HasExited) process.Kill(entireProcessTree: true); } catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception) { }
            throw;
        }
        await stdout.ConfigureAwait(false);
        var error = await stderr.ConfigureAwait(false);
        if (process.ExitCode != 0)
            throw new IOException($"宿主 git {string.Join(' ', arguments.Take(2))} 失败（exit {process.ExitCode}）：{error.ToString().Trim()}");
        return buffer.ToArray();
    }
}
