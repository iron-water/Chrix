using Chrix.FuFuCode;

namespace Chrix.FuFuCode.Tests;

/// <summary>
/// 内存版活机器控制面：记录每次调用，按脚本回答，行为契约与 <see cref="ChrixLiveCli"/> 一致
/// （<c>live start / fork / checkpoint / restore / drop / status / exec</c> + <c>create / mount / unmount / stop</c>）。
/// </summary>
internal sealed class FakeChrixLive : IChrixLive
{
    public readonly List<string> Calls = [];
    public readonly List<ChrixLiveExec> Execs = [];
    public readonly List<(string Environment, string HostFile, string GuestPath)> Uploads = [];
    public readonly Dictionary<string, FakeMachine> Machines = new(StringComparer.Ordinal);
    public Func<ChrixLiveExec, ChrixLiveExecResult?>? OnExec;
    public Func<ChrixLiveMountRequest, Exception?>? OnMount;
    public Func<ChrixLiveCheckpointRequest, Exception?>? OnCheckpoint;
    public Func<ChrixLiveRestoreRequest, Exception?>? OnRestore;

    /// <summary>产品 JSON 的 <c>processState</c>：默认 false（未启用进程状态热恢复）。</summary>
    public bool ProcessState;
    /// <summary>产品 JSON 的 <c>root</c>：默认给客体工作区根；设为 null 可模拟“产品没有提供 root”。</summary>
    public string? Root = "/root/workspace";

    internal sealed class FakeMachine
    {
        public bool Live;
        public bool Mounted;
        public string? MountRoot;
        public string? MountGuestRoot;
        public readonly List<string> Checkpoints = [];
    }

    private FakeMachine Ensure(string environment)
    {
        if (!Machines.TryGetValue(environment, out var machine)) Machines[environment] = machine = new FakeMachine();
        return machine;
    }

    private ChrixLiveMachine Machine(string environment, string? checkpoint = null) =>
        new(environment, Root, ProcessState, checkpoint, "hot");

    public Task<ChrixLiveExecResult> ExecAsync(ChrixLiveExec request, CancellationToken ct)
    {
        Execs.Add(request);
        Calls.Add("exec " + request.Environment + " " + request.Program + " " + string.Join(' ', request.Arguments));
        var scripted = OnExec?.Invoke(request);
        return Task.FromResult(scripted ?? new ChrixLiveExecResult(0, [], []));
    }

    public async Task<ChrixLiveMachine> CreateAsync(ChrixLiveCreate request, CancellationToken ct)
    {
        Calls.Add($"create {request.Environment} {request.Profile} arch={request.Architecture}");
        Ensure(request.Environment);
        return await StartAsync(request.Environment, ct).ConfigureAwait(false);
    }

    public Task UploadAsync(string environment, string hostFile, string guestPath, CancellationToken ct)
    {
        Calls.Add($"upload {environment} {hostFile} {guestPath}");
        Uploads.Add((environment, hostFile, guestPath));
        if (!File.Exists(hostFile)) return Task.FromException(new IOException("要上传的宿主文件不存在：" + hostFile));
        return Task.CompletedTask;
    }

    public Task<ChrixLiveMachine> StartAsync(string environment, CancellationToken ct)
    {
        Calls.Add("live start " + environment);
        if (!Machines.TryGetValue(environment, out var machine))
            return Task.FromException<ChrixLiveMachine>(new IOException("环境不存在：" + environment));
        machine.Live = true;
        return Task.FromResult(Machine(environment));
    }

    public Task<ChrixLiveMachine> ForkAsync(ChrixLiveForkRequest request, CancellationToken ct)
    {
        Calls.Add("live fork " + request.Source + " " + request.Environment);
        // fork 自动启动子机器并等客体就绪。
        Ensure(request.Environment).Live = true;
        return Task.FromResult(Machine(request.Environment));
    }

    public Task<ChrixLiveMachine> CheckpointAsync(ChrixLiveCheckpointRequest request, CancellationToken ct)
    {
        Calls.Add("live checkpoint " + request.Environment + " " + request.Label);
        if (OnCheckpoint?.Invoke(request) is { } error) return Task.FromException<ChrixLiveMachine>(error);
        var machine = Ensure(request.Environment);
        machine.Checkpoints.Add(request.Label);
        return Task.FromResult(Machine(request.Environment, request.Label));
    }

    public Task<IReadOnlyList<string>> CheckpointsAsync(string environment, CancellationToken ct)
    {
        Calls.Add("live checkpoints " + environment);
        return Task.FromResult<IReadOnlyList<string>>(
            Machines.TryGetValue(environment, out var machine) ? machine.Checkpoints.ToArray() : []);
    }

    public Task<ChrixLiveMachine> RestoreAsync(ChrixLiveRestoreRequest request, CancellationToken ct)
    {
        Calls.Add("live restore " + request.Source + " " + request.Label + " " + request.Target);
        if (OnRestore?.Invoke(request) is { } error) return Task.FromException<ChrixLiveMachine>(error);
        var source = Ensure(request.Source);
        // 源无论开着还是关着都支持（标签存在即可）。
        if (!source.Checkpoints.Contains(request.Label))
            return Task.FromException<ChrixLiveMachine>(new IOException($"restore 源没有这个标签：{request.Source} label={request.Label}"));
        Ensure(request.Target).Live = true; // restore 自动启动子机器
        return Task.FromResult(Machine(request.Target, request.Label));
    }

    public Task DropAsync(string environment, CancellationToken ct)
    {
        Calls.Add("live drop " + environment);
        Machines.Remove(environment);
        return Task.CompletedTask;
    }

    public Task<ChrixLiveStatus?> StatusAsync(string environment, CancellationToken ct)
    {
        Calls.Add("live status " + environment);
        if (!Machines.TryGetValue(environment, out var machine) || !machine.Live) return Task.FromResult<ChrixLiveStatus?>(null);
        return Task.FromResult<ChrixLiveStatus?>(new ChrixLiveStatus(environment, Root, ProcessState, machine.Checkpoints.LastOrDefault(), "hot"));
    }

    public Task<ChrixLiveMountResult> MountAsync(ChrixLiveMountRequest request, CancellationToken ct)
    {
        Calls.Add("mount " + request.Environment + " " + request.GuestRoot + " -> " + request.HostRoot);
        if (OnMount?.Invoke(request) is { } error) return Task.FromException<ChrixLiveMountResult>(error);
        var machine = Ensure(request.Environment);
        machine.Mounted = true;
        machine.MountRoot = request.HostRoot;
        machine.MountGuestRoot = request.GuestRoot;
        return Task.FromResult(new ChrixLiveMountResult(request.Environment, request.GuestRoot, request.HostRoot, "projfs"));
    }

    public Task UnmountAsync(string environment, CancellationToken ct)
    {
        Calls.Add("unmount " + environment);
        if (Machines.TryGetValue(environment, out var machine)) machine.Mounted = false;
        return Task.CompletedTask;
    }

    public Task StopAsync(string environment, CancellationToken ct)
    {
        Calls.Add("stop " + environment);
        if (Machines.TryGetValue(environment, out var machine)) machine.Live = false;
        return Task.CompletedTask;
    }
}
