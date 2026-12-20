using System.ComponentModel;
using System.Diagnostics;
using System.Text;

namespace FuFuCode.Core.Backend;

/// <summary>
/// 在 Chrix 客体里执行命令的 <see cref="ISandboxExecutionService"/> 实现。
/// <para>
/// 每次启动对应一条宿主 CLI 调用：
/// <c>chrix live exec ENV --cwd PATH --id ID -- PROGRAM [ARGS...]</c>；
/// 取消通过 <c>chrix live cancel ENV --id ID</c> 把取消送达客体，由客体杀掉整个进程组。
/// </para>
/// <para>
/// 客体进程的标准输出与标准错误分别走 exec 客户端进程的 stdout / stderr 两条独立管道；
/// 退出码沿用 exec 客户端进程的退出码。任何无法忠实翻译成客体执行的输入都 fail closed（抛异常），
/// 绝不回退到宿主本地执行。
/// </para>
/// </summary>
public sealed class ChrixSandboxExecutionService : ISandboxExecutionService
{
    public const string DefaultProviderId = "chrix-guest";
    private static readonly UTF8Encoding Utf8NoBom = new(false);

    private readonly ChrixGuestExecutionOptions _options;
    private readonly ChrixGuestPathMapper _paths;
    private readonly object _cliGate = new();
    private ChrixLiveCli? _cli;

    public ChrixSandboxExecutionService(ChrixGuestExecutionOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        _options = options;
        _paths = new ChrixGuestPathMapper(options.PathMappings);
    }

    public string ProviderId => DefaultProviderId;

    public ValueTask<ICommandProcess> StartAsync(ProcessStartInfo start, CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(start);
        token.ThrowIfCancellationRequested();

        if (start.UseShellExecute)
            throw new NotSupportedException("chrix-guest 不支持 UseShellExecute=true；命令必须显式给出客体程序与参数。");
        if (!start.RedirectStandardOutput || !start.RedirectStandardError)
            throw new NotSupportedException("chrix-guest 要求 RedirectStandardOutput 与 RedirectStandardError 为 true（标准输出与标准错误必须分开）。");

        string program = ResolveProgram(start);
        string[] arguments = BuildArguments(start);
        string cwd = _paths.ResolveWorkingDirectory(start.WorkingDirectory);
        string executionId = Guid.NewGuid().ToString("N");

        var cli = ResolveCli();
        var cliArguments = new List<string>(10 + arguments.Length)
        {
            "live", "exec", _options.Environment,
            "--cwd", cwd,
            "--id", executionId,
            "--", program,
        };
        cliArguments.AddRange(arguments);

        var psi = cli.CreateStartInfo(cliArguments, start.StandardOutputEncoding ?? Utf8NoBom, start.StandardErrorEncoding ?? Utf8NoBom);
        Process process;
        try
        {
            process = Process.Start(psi) ?? throw new IOException("系统未返回 chrix live exec 进程句柄。");
        }
        catch (Exception ex) when (ex is Win32Exception or IOException)
        {
            throw new IOException($"无法启动 chrix live exec（{psi.FileName}）：{ex.Message}", ex);
        }
        // 客体 stdin 立即 EOF：不继承宿主控制台输入，也不让交互命令挂起。
        try { process.StandardInput.Close(); } catch { }

        var command = new ChrixCommandProcess(process, cli, _options, executionId);
        if (token.IsCancellationRequested)
        {
            try { command.Kill(); }
            finally { command.Dispose(); }
            token.ThrowIfCancellationRequested();
        }
        return ValueTask.FromResult<ICommandProcess>(command);
    }

    private ChrixLiveCli ResolveCli()
    {
        lock (_cliGate) return _cli ??= ChrixLiveCli.Resolve(_options.ChrixExecutable);
    }

    private string ResolveProgram(ProcessStartInfo start)
    {
        string fileName = start.FileName ?? "";
        if (string.IsNullOrWhiteSpace(fileName))
            throw new InvalidOperationException("命令缺少 FileName（客体程序路径，例如 /bin/bash）。");
        if (fileName.Contains('\0'))
            throw new ArgumentException("FileName 不能包含 NUL。");

        if (fileName[0] == '/')
        {
            ChrixGuestPathMapper.ValidateGuestPath(fileName, "客体程序路径");
            return fileName;
        }

        if (Path.IsPathFullyQualified(fileName) && _paths.TryMapHostPath(fileName, out var mapped))
            return mapped;

        throw new InvalidOperationException(
            $"chrix-guest 需要客体绝对程序路径（以 / 开头，例如 /bin/bash）；无法把宿主程序 '{fileName}' 映射到客体（{_paths.DescribeMappings()}）。" +
            " 宿主 shell（pwsh.exe / cmd.exe 等）不会在客体里执行，也不会回退到本地执行。");
    }

    internal static string[] BuildArguments(ProcessStartInfo start)
    {
        var arguments = new List<string>();
        if (start.ArgumentList.Count > 0)
        {
            if (!string.IsNullOrEmpty(start.Arguments))
                throw new InvalidOperationException("ProcessStartInfo 同时设置了 ArgumentList 与 Arguments，无法无歧义映射到客体 argv。");
            foreach (var argument in start.ArgumentList)
            {
                if (argument is null) throw new ArgumentException("ArgumentList 不能包含 null。");
                arguments.Add(argument);
            }
        }
        else if (!string.IsNullOrEmpty(start.Arguments))
        {
            arguments.AddRange(SplitCommandLine(start.Arguments));
        }

        foreach (var argument in arguments)
        {
            if (argument.Contains('\0'))
                throw new ArgumentException("客体参数不能包含 NUL。");
            if (Utf8NoBom.GetByteCount(argument) > ChrixGuestPathMapper.MaxGuestPathBytes)
                throw new ArgumentException($"客体参数超过 {ChrixGuestPathMapper.MaxGuestPathBytes} UTF-8 字节上限。");
        }
        return arguments.ToArray();
    }

    /// <summary>按 Windows CRT / CommandLineToArgvW 规则拆分 <see cref="ProcessStartInfo.Arguments"/> 字符串。</summary>
    internal static List<string> SplitCommandLine(string commandLine)
    {
        var arguments = new List<string>();
        var current = new StringBuilder();
        bool inQuotes = false, hasToken = false;
        int i = 0;
        while (i < commandLine.Length)
        {
            char c = commandLine[i];
            if (!inQuotes && (c == ' ' || c == '\t'))
            {
                if (hasToken)
                {
                    arguments.Add(current.ToString());
                    current.Clear();
                    hasToken = false;
                }
                i++;
                continue;
            }
            hasToken = true;
            if (c == '"')
            {
                inQuotes = !inQuotes;
                i++;
                continue;
            }
            if (c == '\\')
            {
                int backslashes = 0;
                while (i < commandLine.Length && commandLine[i] == '\\') { backslashes++; i++; }
                if (i < commandLine.Length && commandLine[i] == '"')
                {
                    current.Append('\\', backslashes / 2);
                    if (backslashes % 2 == 1) current.Append('"');
                    else inQuotes = !inQuotes;
                    i++;
                }
                else
                {
                    current.Append('\\', backslashes);
                }
                continue;
            }
            current.Append(c);
            i++;
        }
        if (inQuotes) throw new FormatException("Arguments 中存在未闭合的双引号。");
        if (hasToken) arguments.Add(current.ToString());
        return arguments;
    }
}
