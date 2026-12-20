    /// <summary>[chrix-host] 按次解析命令执行 provider（客体工作区）：返回非 null 时在宿主 shell 解析之前接管本次命令；返回 null 保持默认行为。</summary>
    public Func<PureToolCall, string, string?, ISandboxExecutionService?>? CommandProvider { get; init; }
