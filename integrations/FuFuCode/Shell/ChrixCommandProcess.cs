using System.Diagnostics;

namespace FuFuCode.Core.Backend;

/// <summary>
/// 一个客体进程的宿主侧句柄：包装 <c>chrix live exec</c> 客户端进程。
/// <para>
/// 标准输出 / 标准错误分别是客户端进程的两条独立管道；<see cref="Id"/> 是客户端进程的宿主 PID；
/// <see cref="ExitCode"/> 是客体程序的退出码（由 CLI 透传）。
/// <see cref="Kill"/> 通过 <c>chrix live cancel ENV --id ID</c> 把取消送达客体并杀掉整个客体进程组，
/// 取消未能送达（CLI 失败 / 超时 / 找不到可执行文件）时抛异常，不假装成功。
/// </para>
/// </summary>
public sealed class ChrixCommandProcess : ICommandProcess
{
    private readonly Process _host;
    private readonly ChrixLiveCli _cli;
    private readonly ChrixGuestExecutionOptions _options;
    private readonly object _killGate = new();
    private int _disposed;
    private bool _cancelDelivered;

    internal ChrixCommandProcess(Process host, ChrixLiveCli cli, ChrixGuestExecutionOptions options, string executionId)
    {
        _host = host;
        _cli = cli;
        _options = options;
        ExecutionId = executionId;
        StandardOutput = host.StandardOutput;
        StandardError = host.StandardError;
    }

    /// <summary>本次执行传给 <c>chrix live exec --id</c> 的标识，也是 <c>chrix live cancel --id</c> 的键。</summary>
    public string ExecutionId { get; }

    /// <summary>命令所在的目标 Chrix 环境名。</summary>
    public string EnvironmentName => _options.Environment;

    public int Id => _host.Id;

    public int ExitCode => _host.ExitCode;

    public bool HasExited => _host.HasExited;

    public StreamReader StandardOutput { get; }

    public StreamReader StandardError { get; }

    public Task WaitForExitAsync(CancellationToken token) => _host.WaitForExitAsync(token);

    public void Kill()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        KillCore(bestEffort: false);
    }

    private void KillCore(bool bestEffort)
    {
        lock (_killGate)
        {
            if (HostExited()) return;
            if (!_cancelDelivered)
            {
                ChrixCancelResult result;
                try
                {
                    result = _cli.Cancel(_options.Environment, ExecutionId, _options.CancelTimeout);
                }
                catch (IOException ex)
                {
                    if (bestEffort) return;
                    throw new IOException($"取消未能送达客体（id={ExecutionId}）：{ex.Message}", ex);
                }

                if (result.TimedOut)
                {
                    if (HostExited() || bestEffort) return;
                    if (WaitBrieflyForExit()) return;
                    throw new TimeoutException(
                        $"chrix live cancel 超时（{_options.CancelTimeout.TotalSeconds:0.#}s，id={ExecutionId}）；客体进程组终止未确认。");
                }
                if (result.ExitCode != 0)
                {
                    // 取消与自然退出竞态：exec 客户端已退出说明客体进程已结束，不必再取消。
                    if (HostExited() || bestEffort) return;
                    if (WaitBrieflyForExit()) return;
                    string detail = string.IsNullOrWhiteSpace(result.StandardError) ? "(无 stderr)" : result.StandardError.Trim();
                    throw new IOException(
                        $"chrix live cancel 失败（exit {result.ExitCode}，id={ExecutionId}）：{detail}；客体进程组终止未确认。");
                }
                _cancelDelivered = true;
            }
            if (!bestEffort)
                _host.WaitForExit((int)Math.Min(_options.CancelConfirmWait.TotalMilliseconds, int.MaxValue));
        }
    }

    private bool HostExited()
    {
        try { return _host.HasExited; }
        catch (InvalidOperationException) { return true; }
    }

    // 取消失败时给 exec 客户端一个很短的退出宽限期，避开“exec 正在自然退出”的竞态。
    private bool WaitBrieflyForExit()
    {
        int grace = (int)Math.Min(_options.CancelConfirmWait.TotalMilliseconds, 500);
        if (grace <= 0) return HostExited();
        try { return _host.WaitForExit(grace) || HostExited(); }
        catch (InvalidOperationException) { return true; }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        try
        {
            if (!HostExited())
            {
                // 放弃仍在运行的客体进程时必须尽力把取消送达客体；Dispose 不抛异常，避免覆盖调用方的原始异常。
                try { KillCore(bestEffort: true); } catch { }
                try
                {
                    if (!_host.WaitForExit(2000)) _host.Kill(entireProcessTree: true);
                }
                catch { }
            }
        }
        finally
        {
            try { StandardOutput.Dispose(); } catch { }
            try { StandardError.Dispose(); } catch { }
            try { _host.Dispose(); } catch { }
        }
    }
}
