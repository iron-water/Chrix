using System.Diagnostics;
using System.Text;
using System.Text.Json;

namespace Chrix.FuFuCode;

/// <summary>
/// 产品 CLI 的进程封装：只启动 <c>chrix</c> 可执行文件本身，argv 逐项传递（不经过 shell 拼接），
/// 显式设置 CHRIX_HOME，带取消与超时。
/// </summary>
internal static class ChrixCli
{
    internal sealed record Result(int ExitCode, byte[] StdOut, byte[] StdErr)
    {
        public string OutText => Encoding.UTF8.GetString(StdOut);
        public string ErrText => Encoding.UTF8.GetString(StdErr);

        public string Describe()
        {
            var err = ErrText.Trim();
            var output = OutText.Trim();
            if (err.Length > 400) err = err[..400] + "…";
            if (output.Length > 400) output = output[..400] + "…";
            return $"exit {ExitCode}" + (err.Length > 0 ? $"，stderr: {err}" : "") + (output.Length > 0 ? $"，stdout: {output}" : "");
        }
    }

    public static string Executable(ChrixWorkspaceOptions options) =>
        string.IsNullOrWhiteSpace(options.Executable) ? "chrix" : options.Executable;

    public static ProcessStartInfo StartInfo(ChrixWorkspaceOptions options, IReadOnlyList<string> arguments, bool redirectInput)
    {
        var start = new ProcessStartInfo(Executable(options))
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = redirectInput,
            WorkingDirectory = AppContext.BaseDirectory,
        };
        foreach (var argument in arguments) start.ArgumentList.Add(argument);
        if (!string.IsNullOrWhiteSpace(options.Home)) start.Environment["CHRIX_HOME"] = options.Home;
        return start;
    }

    public static async Task<Result> RunAsync(ChrixWorkspaceOptions options, IReadOnlyList<string> arguments,
        byte[]? stdin, int timeoutSeconds, CancellationToken ct)
    {
        var start = StartInfo(options, arguments, stdin is not null);
        using var process = Process.Start(start)
            ?? throw new IOException("无法启动 chrix 可执行文件：" + Executable(options) + "（可用 CHRIX_EXE 指定完整路径）");
        var stdout = ReadAllAsync(process.StandardOutput.BaseStream);
        var stderr = ReadAllAsync(process.StandardError.BaseStream);
        if (stdin is not null)
        {
            await process.StandardInput.BaseStream.WriteAsync(stdin, ct).ConfigureAwait(false);
            process.StandardInput.Close();
        }
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(Math.Max(1, timeoutSeconds)));
        try
        {
            await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            try { if (!process.HasExited) process.Kill(entireProcessTree: true); } catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception) { }
            if (ct.IsCancellationRequested) throw;
            throw new TimeoutException($"chrix {string.Join(' ', arguments.Take(3))} 超时（{timeoutSeconds}s）");
        }
        return new(process.ExitCode, await stdout.ConfigureAwait(false), await stderr.ConfigureAwait(false));
    }

    private static async Task<byte[]> ReadAllAsync(Stream stream)
    {
        using var buffer = new MemoryStream();
        await stream.CopyToAsync(buffer).ConfigureAwait(false);
        return buffer.ToArray();
    }
}

/// <summary>
/// <see cref="IChrixLive"/> 的产品实现，逐项对应操作者确定的 CLI：
/// <code>
/// chrix live start ENV                         前台启动（源 ENV 必须先 live start）
/// chrix live fork ENV CHILD                    自动启动 CHILD 并等客体就绪
/// chrix live checkpoint ENV LABEL
/// chrix live restore ENV LABEL CHILD           自动启动 CHILD 并等客体就绪
/// chrix live drop CHILD
/// chrix live status ENV
/// chrix live exec ENV --id ID --cwd PATH -- PROGRAM ...
/// </code>
/// 以及既有的 <c>chrix create / mount / unmount / stop</c>。JSON 字段只读操作者列出的
/// <c>environment / root / processState / checkpoint / backend</c>；产品没给的能力抛
/// <see cref="NotSupportedException"/>，绝不假装成功。
/// </summary>
public sealed class ChrixLiveCli : IChrixLive
{
    /// <summary>默认工厂：生产代码用它拿 <see cref="ChrixLiveCli"/>；测试替换成内存实现。</summary>
    public static Func<ChrixWorkspaceOptions, IChrixLive> Factory { get; } = static options => new ChrixLiveCli(options);

    private const int CommandSeconds = 150;   // 客体程序上限 120s，进程层留余量
    private const int LifecycleSeconds = 600; // fork / restore 自动启动并等就绪

    private readonly ChrixWorkspaceOptions options;

    public ChrixLiveCli(ChrixWorkspaceOptions? options = null)
    {
        this.options = options ?? ChrixWorkspaceOptions.FromEnvironment();
        this.options.Validate();
    }

    private static string Token() => "fumo-" + Guid.NewGuid().ToString("N")[..12];

    // ---- 客体命令 -------------------------------------------------------------------------

    public async Task<ChrixLiveExecResult> ExecAsync(ChrixLiveExec request, CancellationToken ct)
    {
        ChrixNames.RequireEnvironment(request.Environment);
        if (request.Program.Length < 2 || request.Program[0] != '/')
            throw new ArgumentException("客体程序必须是绝对 Linux 路径：" + request.Program);
        var arguments = new List<string> { "live", "exec", request.Environment, "--id", Token(), "--cwd", request.WorkingDirectory };
        if (request.Stdin is not null) arguments.Add("--stdin");
        arguments.Add("--");
        arguments.Add(request.Program);
        arguments.AddRange(request.Arguments);
        var result = await ChrixCli.RunAsync(options, arguments, request.Stdin, CommandSeconds, ct).ConfigureAwait(false);
        return new ChrixLiveExecResult(result.ExitCode, result.StdOut, result.StdErr);
    }

    // ---- 机器生命周期 ---------------------------------------------------------------------

    public async Task<ChrixLiveMachine> CreateAsync(ChrixLiveCreate request, CancellationToken ct)
    {
        ChrixNames.RequireEnvironment(request.Environment);
        var arguments = new List<string> { "create", request.Environment, request.Profile };
        if (!string.IsNullOrWhiteSpace(request.Architecture)) { arguments.Add("--arch"); arguments.Add(request.Architecture); }
        if (request.RamMiB is { } ram) { arguments.Add("--ram"); arguments.Add(ram.ToString(System.Globalization.CultureInfo.InvariantCulture)); }
        if (request.Cpus is { } cpus) { arguments.Add("--cpus"); arguments.Add(cpus.ToString(System.Globalization.CultureInfo.InvariantCulture)); }
        if (request.Offline) arguments.Add("--offline");
        var result = await ChrixCli.RunAsync(options, arguments, null, 300, ct).ConfigureAwait(false);
        Require(result, "chrix create " + request.Environment);
        return await StartAsync(request.Environment, ct).ConfigureAwait(false);
    }

    public async Task<ChrixLiveMachine> StartAsync(string environment, CancellationToken ct)
    {
        ChrixNames.RequireEnvironment(environment);
        // chrix live start ENV --detach：产品侧自动等客体就绪（不继承 9P 共享、端口转发等宿主授权）。
        var result = await ChrixCli.RunAsync(options, ["live", "start", environment, "--detach"], null, LifecycleSeconds, ct).ConfigureAwait(false);
        if (result.ExitCode != 0)
        {
            var text = result.ErrText + "\n" + result.OutText;
            if (IsUnknownLiveAction(result) || text.Contains("detach", StringComparison.OrdinalIgnoreCase) && text.Contains("unknown", StringComparison.OrdinalIgnoreCase))
                throw new NotSupportedException($"chrix live start {environment} --detach：当前 chrix 版本不支持（{result.Describe()}）。");
            Require(result, "chrix live start " + environment);
        }
        // 没打印 JSON 也接受：root 留空，调用方退回配置的客体根。
        if (result.StdOut.Length == 0) return new ChrixLiveMachine(environment);
        try
        {
            using var json = Parse(result.StdOut, "chrix live start");
            return Machine(environment, json.RootElement);
        }
        catch (InvalidDataException)
        {
            return new ChrixLiveMachine(environment);
        }
    }

    public async Task UploadAsync(string environment, string hostFile, string guestPath, CancellationToken ct)
    {
        ChrixNames.RequireEnvironment(environment);
        if (guestPath.Length < 2 || guestPath[0] != '/' || guestPath.EndsWith('/'))
            throw new ArgumentException("chrix upload 的目标必须是绝对客体文件路径：" + guestPath);
        var host = Path.GetFullPath(hostFile);
        if (!File.Exists(host)) throw new FileNotFoundException("要上传的宿主文件不存在。", host);
        var result = await ChrixCli.RunAsync(options, ["upload", environment, host, guestPath], null, LifecycleSeconds, ct).ConfigureAwait(false);
        Require(result, $"chrix upload {environment}");
    }

    public async Task<ChrixLiveMachine> ForkAsync(ChrixLiveForkRequest request, CancellationToken ct)
    {
        ChrixNames.RequireEnvironment(request.Source);
        ChrixNames.RequireEnvironment(request.Environment);
        using var json = await RunLiveJsonAsync(["live", "fork", request.Source, request.Environment], "chrix live fork", LifecycleSeconds, ct).ConfigureAwait(false);
        return Machine(request.Environment, json.RootElement);
    }

    public async Task<ChrixLiveMachine> CheckpointAsync(ChrixLiveCheckpointRequest request, CancellationToken ct)
    {
        ChrixNames.RequireEnvironment(request.Environment);
        ChrixNames.RequireEnvironment(request.Label);
        using var json = await RunLiveJsonAsync(["live", "checkpoint", request.Environment, request.Label], "chrix live checkpoint", LifecycleSeconds, ct).ConfigureAwait(false);
        var machine = Machine(request.Environment, json.RootElement);
        return machine with { Checkpoint = machine.Checkpoint ?? request.Label };
    }

    public async Task<IReadOnlyList<string>> CheckpointsAsync(string environment, CancellationToken ct)
    {
        if (!ChrixNames.IsValidEnvironment(environment)) return [];
        var result = await ChrixCli.RunAsync(options, ["live", "checkpoints", environment], null, 120, ct).ConfigureAwait(false);
        if (result.ExitCode != 0) return []; // 机器不在/没有快照：如实回答“没有”
        using var json = Parse(result.StdOut, "chrix live checkpoints");
        var labels = new List<string>();
        Collect(json.RootElement, labels);
        return labels;

        static void Collect(JsonElement element, List<string> labels)
        {
            switch (element.ValueKind)
            {
                case JsonValueKind.String:
                    if (element.GetString() is { Length: > 0 } text) labels.Add(text);
                    break;
                case JsonValueKind.Array:
                    foreach (var item in element.EnumerateArray()) Collect(item, labels);
                    break;
                case JsonValueKind.Object:
                    foreach (var name in new[] { "checkpoint", "label", "checkpoints", "labels" })
                        if (element.TryGetProperty(name, out var value)) Collect(value, labels);
                    break;
            }
        }
    }

    public async Task<ChrixLiveMachine> RestoreAsync(ChrixLiveRestoreRequest request, CancellationToken ct)
    {
        ChrixNames.RequireEnvironment(request.Source);
        ChrixNames.RequireEnvironment(request.Target);
        ChrixNames.RequireEnvironment(request.Label);
        using var json = await RunLiveJsonAsync(["live", "restore", request.Source, request.Label, request.Target], "chrix live restore", LifecycleSeconds, ct).ConfigureAwait(false);
        return Machine(request.Target, json.RootElement);
    }

    public async Task DropAsync(string environment, CancellationToken ct)
    {
        ChrixNames.RequireEnvironment(environment);
        var result = await ChrixCli.RunAsync(options, ["live", "drop", environment], null, 300, ct).ConfigureAwait(false);
        if (result.ExitCode != 0 && !IsMissing(result)) Require(result, "chrix live drop " + environment);
    }

    public async Task<ChrixLiveStatus?> StatusAsync(string environment, CancellationToken ct)
    {
        if (!ChrixNames.IsValidEnvironment(environment)) return null;
        var result = await ChrixCli.RunAsync(options, ["live", "status", environment], null, 120, ct).ConfigureAwait(false);
        if (result.ExitCode != 0) return null; // 不是活机器（不存在/未 live start）：如实回答“没有”
        using var json = Parse(result.StdOut, "chrix live status");
        var machine = Machine(environment, json.RootElement);
        return new ChrixLiveStatus(machine.Environment, machine.Root, machine.ProcessState, machine.Checkpoint, machine.Backend);
    }

    public async Task<ChrixLiveMountResult> MountAsync(ChrixLiveMountRequest request, CancellationToken ct)
    {
        ChrixNames.RequireEnvironment(request.Environment);
        var arguments = new List<string>
        {
            "mount", request.Environment, "--guest-root", request.GuestRoot, "--root", Path.GetFullPath(request.HostRoot), "--backend", "auto",
        };
        var result = await ChrixCli.RunAsync(options, arguments, null, 180, ct).ConfigureAwait(false);
        Require(result, "chrix mount " + request.Environment);
        using var json = Parse(result.StdOut, "chrix mount");
        var root = json.RootElement;
        return new ChrixLiveMountResult(
            request.Environment,
            request.GuestRoot,
            Str(root, "syncRoot") ?? Path.GetFullPath(request.HostRoot),
            Str(root, "backend") ?? "unknown");
    }

    public async Task UnmountAsync(string environment, CancellationToken ct)
    {
        ChrixNames.RequireEnvironment(environment);
        var result = await ChrixCli.RunAsync(options, ["unmount", environment], null, 120, ct).ConfigureAwait(false);
        if (result.ExitCode != 0 && !IsMissing(result)) Require(result, "chrix unmount " + environment);
    }

    public async Task StopAsync(string environment, CancellationToken ct)
    {
        ChrixNames.RequireEnvironment(environment);
        var result = await ChrixCli.RunAsync(options, ["stop", environment], null, 240, ct).ConfigureAwait(false);
        if (result.ExitCode != 0 && !IsMissing(result)) Require(result, "chrix stop " + environment);
    }

    // ---- JSON / 错误处理 ------------------------------------------------------------------

    private static ChrixLiveMachine Machine(string environment, JsonElement root) => new(
        Str(root, "environment") ?? environment,
        Str(root, "root"),
        Bool(root, "processState"),
        Str(root, "checkpoint"),
        Str(root, "backend"));

    private async Task<JsonDocument> RunLiveJsonAsync(IReadOnlyList<string> arguments, string what, int timeoutSeconds, CancellationToken ct)
    {
        var result = await ChrixCli.RunAsync(options, arguments, null, timeoutSeconds, ct).ConfigureAwait(false);
        if (result.ExitCode != 0)
        {
            if (IsUnknownLiveAction(result))
                throw new NotSupportedException($"{what}：当前 chrix 版本不支持这个 live 动作（{result.Describe()}）。需要支持该动作的 chrix 构建。");
            Require(result, what);
        }
        return Parse(result.StdOut, what);
    }

    private static bool IsUnknownLiveAction(ChrixCli.Result result)
    {
        var text = result.ErrText + "\n" + result.OutText;
        return text.Contains("unknown live action", StringComparison.OrdinalIgnoreCase)
            || text.Contains("unknown live", StringComparison.OrdinalIgnoreCase)
            || text.Contains("usage: chrix live", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsMissing(ChrixCli.Result result)
    {
        var text = result.ErrText + "\n" + result.OutText;
        return text.Contains("not found", StringComparison.OrdinalIgnoreCase)
            || text.Contains("no such", StringComparison.OrdinalIgnoreCase)
            || text.Contains("does not exist", StringComparison.OrdinalIgnoreCase)
            || text.Contains("could not find", StringComparison.OrdinalIgnoreCase)
            || text.Contains("cannot find", StringComparison.OrdinalIgnoreCase)
            || text.Contains("没有", StringComparison.Ordinal)
            || text.Contains("不存在", StringComparison.Ordinal)
            || text.Contains("找不到", StringComparison.Ordinal)
            || text.Contains("未找到", StringComparison.Ordinal);
    }

    private static void Require(ChrixCli.Result result, string what)
    {
        if (result.ExitCode != 0) throw new IOException($"{what} 失败（{result.Describe()}）");
    }

    private static JsonDocument Parse(byte[] bytes, string what)
    {
        try { return JsonDocument.Parse(bytes); }
        catch (JsonException error) { throw new InvalidDataException($"{what} 没有返回 JSON：" + error.Message); }
    }

    private static string? Str(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static bool Bool(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.True;
}
