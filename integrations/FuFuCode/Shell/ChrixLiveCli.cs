using System.ComponentModel;
using System.Diagnostics;
using System.Text;

namespace FuFuCode.Core.Backend;

internal sealed record ChrixCancelResult(bool TimedOut, int ExitCode, string StandardOutput, string StandardError);

/// <summary>
/// 定位并调用 Chrix 宿主 CLI（<c>chrix live exec</c> / <c>chrix live cancel</c>）。
/// 只用进程边界与 CLI 交互，不链接 Chrix 内部程序集。
/// </summary>
internal sealed class ChrixLiveCli
{
    private static readonly UTF8Encoding Utf8NoBom = new(false);
    private readonly string _fileName;
    private readonly string? _assemblyPath;

    private ChrixLiveCli(string fileName, string? assemblyPath)
    {
        _fileName = fileName;
        _assemblyPath = assemblyPath;
    }

    internal static ChrixLiveCli Resolve(string? configuredExecutable)
    {
        string? candidate = configuredExecutable;
        if (string.IsNullOrWhiteSpace(candidate)) candidate = Environment.GetEnvironmentVariable("CHRIX_EXE");
        if (string.IsNullOrWhiteSpace(candidate)) candidate = OperatingSystem.IsWindows() ? "chrix.exe" : "chrix";
        candidate = candidate.Trim();

        const string hint = "请安装 chrix CLI、设置 CHRIX_EXE，或在 ChrixGuestExecutionOptions.ChrixExecutable 指定路径。";
        string resolved = ResolvePath(candidate, "chrix 可执行文件", hint);
        if (resolved.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
            return new ChrixLiveCli(ResolveDotnetHost(), resolved);
        return new ChrixLiveCli(resolved, null);
    }

    internal ProcessStartInfo CreateStartInfo(IReadOnlyList<string> arguments,
        Encoding? standardOutputEncoding = null, Encoding? standardErrorEncoding = null)
    {
        var psi = new ProcessStartInfo
        {
            FileName = _fileName,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = standardOutputEncoding ?? Utf8NoBom,
            StandardErrorEncoding = standardErrorEncoding ?? Utf8NoBom,
        };
        // 不显式设置 psi.Environment：子进程继承当前宿主进程环境（CHRIX_HOME/PATH 等），
        // 绝不把 FuFuCode 传给命令的 ProcessStartInfo.Environment 混进 CLI。
        if (_assemblyPath is not null) psi.ArgumentList.Add(_assemblyPath);
        foreach (var argument in arguments) psi.ArgumentList.Add(argument);
        return psi;
    }

    /// <summary>同步执行 <c>chrix live cancel ENV --id ID</c>，把取消请求送达客体。</summary>
    internal ChrixCancelResult Cancel(string environment, string executionId, TimeSpan timeout)
    {
        var psi = CreateStartInfo(["live", "cancel", environment, "--id", executionId]);
        Process process;
        try
        {
            process = Process.Start(psi) ?? throw new IOException("系统未返回 chrix live cancel 进程句柄。");
        }
        catch (Exception ex) when (ex is Win32Exception or IOException)
        {
            throw new IOException($"无法启动 chrix live cancel（{psi.FileName}）：{ex.Message}", ex);
        }
        using (process)
        {
            try { process.StandardInput.Close(); } catch { }
            var stdout = process.StandardOutput.ReadToEndAsync();
            var stderr = process.StandardError.ReadToEndAsync();
            using var cts = new CancellationTokenSource(timeout);
            try
            {
                process.WaitForExitAsync(cts.Token).GetAwaiter().GetResult();
            }
            catch (OperationCanceledException)
            {
                try { process.Kill(entireProcessTree: true); } catch { }
                try { process.WaitForExit(2000); } catch { }
                return new ChrixCancelResult(true, -1, Drain(stdout), Drain(stderr));
            }
            return new ChrixCancelResult(false, process.ExitCode, Drain(stdout), Drain(stderr));
        }
    }

    private static string Drain(Task<string> task)
    {
        try { return task.Wait(TimeSpan.FromSeconds(2)) ? task.Result : ""; }
        catch { return ""; }
    }

    private static string ResolvePath(string candidate, string what, string hint)
    {
        bool rooted = Path.IsPathFullyQualified(candidate)
                      || candidate.Contains(Path.DirectorySeparatorChar)
                      || candidate.Contains(Path.AltDirectorySeparatorChar);
        if (rooted)
        {
            string full = Path.GetFullPath(candidate);
            if (!File.Exists(full)) throw new FileNotFoundException($"{what}不存在：{full}。{hint}");
            return full;
        }

        var names = new List<string> { candidate };
        if (OperatingSystem.IsWindows() && !candidate.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            names.Add(candidate + ".exe");
        string? path = Environment.GetEnvironmentVariable("PATH");
        if (!string.IsNullOrEmpty(path))
        {
            foreach (var directory in path.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                foreach (var name in names)
                {
                    try
                    {
                        string full = Path.Combine(directory.Trim('"'), name);
                        if (File.Exists(full)) return Path.GetFullPath(full);
                    }
                    catch (ArgumentException) { }
                }
            }
        }
        throw new FileNotFoundException($"{what} '{candidate}' 不在 PATH 中。{hint}");
    }

    private static string ResolveDotnetHost()
    {
        string? host = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH");
        if (!string.IsNullOrWhiteSpace(host) && File.Exists(host)) return host;
        string? processPath = Environment.ProcessPath;
        if (!string.IsNullOrWhiteSpace(processPath) &&
            Path.GetFileNameWithoutExtension(processPath).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
            return processPath;
        return ResolvePath(OperatingSystem.IsWindows() ? "dotnet.exe" : "dotnet", "dotnet 宿主",
            "启动 chrix.dll 需要 dotnet 宿主；请安装 .NET 运行时或设置 DOTNET_HOST_PATH。");
    }
}
