// 仅用于在 Chrix 仓库里独立编译/测试：逐字镜像 FuFuCode 现有接口
// （C:\Projects\FuFuCode\src\FuFuCode.Fumo\Shell\CommandProcess.cs）。
// 合入 FuFuCode 时不要复制本文件——FuFuCode 已提供这两个接口。

using System.Diagnostics;

namespace FuFuCode.Core.Backend;

public interface ICommandProcess : IDisposable
{
    int Id { get; }
    int ExitCode { get; }
    bool HasExited { get; }
    StreamReader StandardOutput { get; }
    StreamReader StandardError { get; }
    Task WaitForExitAsync(CancellationToken token);
    void Kill();
}

public interface ISandboxExecutionService
{
    string ProviderId { get; }
    ValueTask<ICommandProcess> StartAsync(ProcessStartInfo start, CancellationToken token);
}
