    // [chrix-host] 客体命令 provider 的启动路径：psi 只带已授权的工作目录与 UTF-8 编码约定，客体程序与 argv 由 provider 构造。
    private Task<PureToolResult> RunProvidedCommandAsync(PureToolCall call, ISandboxExecutionService provider, string cmd,
        string workingDirectory, int timeoutSeconds, string? description, bool escalate, string? justification, CancellationToken ct)
    {
        var psi = new ProcessStartInfo
        {
            FileName = provider.ProviderId,
            WorkingDirectory = workingDirectory,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = new UTF8Encoding(false),
            StandardErrorEncoding = new UTF8Encoding(false),
        };
        var shell = new ResolvedCommandShell(new CommandShellKind(provider.ProviderId, provider.ProviderId, CommandShellFamily.Posix), provider.ProviderId, IsFallback: false);
        return RunProcessAsync(provider.StartAsync, call, psi, cmd, shell, workingDirectory, timeoutSeconds, description, escalate, justification, ct);
    }
