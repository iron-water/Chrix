using System.Diagnostics;
using System.Text.Json;
using Chrix.Sdk;
using FuFuCode.App.Abstractions;
using FuFuCode.Core;
using FuFuCode.Core.Backend;
using FuFuCode.Core.Extensions;
using FuFuCode.Core.Hosting;
using FuFuCode.Extensions.Chrix;
using FuFuCode.Host.Tests;

if (args.Length is not (4 or 5)) throw new ArgumentException("Expected isolated root, staged FumoHost, staged extension, Git path and optional guest architecture.");
string arch = args.Length == 5 ? args[4] : "amd64";
if (arch is not ("amd64" or "arm64")) throw new ArgumentException("Unsupported guest architecture.");
string root = Path.GetFullPath(args[0]);
string hostExe = Path.GetFullPath(args[1]);
string extensionBuild = Path.GetFullPath(args[2]);
string gitExe = Path.GetFullPath(args[3]);
string pipe = MachineClient.ResolvePipeName();
Check(pipe.StartsWith("chrix-p2-e2e-", StringComparison.Ordinal) &&
    Environment.GetEnvironmentVariable("CHRIX_HOME") == Path.Combine(root, "home"), "private daemon endpoint and HOME");
string data = Directory.CreateDirectory(Path.Combine(root, "fumo")).FullName;
string project = Directory.CreateDirectory(Path.Combine(root, "project")).FullName;
string poolRoot = Path.Combine(root, "pool");
string packageRoot = Path.Combine(root, "packages");
string package = Directory.CreateDirectory(Path.Combine(packageRoot, "chrix")).FullName;
string extensionData = Directory.CreateDirectory(Path.Combine(data, "extensions", "chrix")).FullName;
string projectConfig = Directory.CreateDirectory(Path.Combine(project, ".fumo")).FullName;
var layout = new AppDataLayout(data);
// This is the whole fixture watchdog, including two boots, the multi-page
// Git checkout, real approval turns and both shutdowns on the A64 interpreter.
using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(arch == "arm64" ? 420 : 115));
var ct = deadline.Token;
await File.WriteAllTextAsync(Path.Combine(project, "marker.txt"), "private-fixture\n", ct);
// More than a page on both projection backends. Use the real host commit.
var pages = Directory.CreateDirectory(Path.Combine(project, "pages")).FullName;
for (int i = 0; i < 140; ++i)
    await File.WriteAllTextAsync(Path.Combine(pages, $"item-{i:D3}"), $"payload {i}\n", ct);
await File.WriteAllTextAsync(Path.Combine(projectConfig, "workspace.json"), """{"provider":"chrix","history":"shadow-git","checkpoints":"on"}""", ct);
await Git("init", "-q");
await Git("-c", "core.autocrlf=false", "add", "--all");
await Git("-c", "user.name=P2 Fixture", "-c", "user.email=p2@example.invalid", "commit", "-qm", "fixture");
var pool = await WorkspacePool.ConfigureProjectionAsync(data, poolRoot, ct);
Check(pool.Views == Path.Combine(poolRoot, "v") && !WorkspacePool.For(data).IsProjection, "native default pool remains independent");
foreach (var name in new[] { "manifest.json", "FuFuCode.Extensions.Chrix.dll", "Chrix.Sdk.dll" })
    File.Copy(Path.Combine(extensionBuild, name), Path.Combine(package, name));
await using var model = new FakeModelServer();
const string authVariable = "FU_P2_TEST_MODEL_KEY";
new AppSettingsStore(layout).Update(s => s with { Endpoint = new CompatibleEndpoint("private-fixture", model.BaseUrl,
    "main-chat-model", authVariable, Api: ModelApi.OpenAiCompletions) });
var hostStart = new ProcessStartInfo(hostExe) { WorkingDirectory = root, UseShellExecute = false, CreateNoWindow = true,
    RedirectStandardOutput = true, RedirectStandardError = true };
foreach (var item in new[] { "--app-data", data, "--no-browser-relay", "--idle-minutes", "2" }) hostStart.ArgumentList.Add(item);
hostStart.Environment["FUFUCODE_EXTENSION_ROOT"] = packageRoot;
hostStart.Environment["FUFUCODE_DATA_ROOT"] = data;
hostStart.Environment[authVariable] = "local-fixture";
using var host = Process.Start(hostStart) ?? throw new IOException("Unable to start private FumoHost.");
var hostOut = host.StandardOutput.ReadToEndAsync();
var hostErr = host.StandardError.ReadToEndAsync();
await using var chrix = await MachineClient.ConnectAsync(pipe, ct);
MachineKey? template = null, childKey = null;
try
{
    while (!File.Exists(HostEndpointFile.PathOf(layout)))
    {
        ct.ThrowIfCancellationRequested();
        if (host.HasExited) throw new IOException("FumoHost exited before listening.");
        await Task.Delay(35, ct);
    }
    await using var control = await FumoHostClient.ConnectAsync(layout, "p2-private-controller", ct);
    Check(control.Welcome.Pid == host.Id && control.Welcome.DataRoot == data && control.Welcome.WorkspaceProviderSettings,
        "separate real FumoHost accepted the private client");
    var installed = (await control.RequestAsync<HostExtensionsSnapshot>(HostProtocol.Ops.ExtensionsList, null, ct)).Extensions.Single(e => e.Id == "chrix");
    Check(!installed.Enabled && installed.Phase == ExtensionPhase.Disabled, "extension package is disabled by default");
    await SetExtension(true);
    await control.RequestAsync(HostProtocol.Ops.ProjectTrust, new HostProjectTrustArgs(project, ProjectTrustDecision.Trust), ct);
    var parent = await control.RequestAsync<HostSessionInfo>(HostProtocol.Ops.Create,
        new HostCreateArgs(project, "private local session", ExecutionMode: "manual", CheckpointsMode: "on"), ct);
    await Subscribe(parent.Id);
    await Turn(parent.Id, "prepare the source checkpoint");
    var point = (await control.RequestAsync<SessionForkPoint[]>(HostProtocol.Ops.ForkPoints, new HostSessionArgs(parent.Id), ct)).Single();
    var history = await control.RequestAsync<HostHistory>(HostProtocol.Ops.History, new HostSessionArgs(parent.Id), ct);
    var events = new KernelEventLog();
    events.Bind(history.FilePath ?? throw new InvalidDataException("The source session has no event log."));
    var checkpoint = events.ReadFull().Single(e => (e.Message is { } message && "native_" + message.EntryId == point.EntryId) ||
        "event:" + e.Sequence == point.EntryId).Checkpoint
        ?? throw new InvalidDataException("The fork point has no checkpoint.");
    var shadow = "--git-dir=" + ShadowGitHistory.RepositoryPath(project, data);
    await Git(shadow, "update-ref", "refs/heads/p2-template", checkpoint);
    var gitBundle = Path.Combine(root, "template.bundle");
    await Git(shadow, "bundle", "create", gitBundle, "refs/heads/p2-template");
    var sourceMachine = MachineState.Parse(await chrix.CallAsync("machine.create", new { name = "p2-template", arch, cpus = 1, ramMiB = 512 }, ct));
    template = sourceMachine.Key;
    Check(sourceMachine.Arch == arch, $"template uses {arch}");
    await chrix.CallAsync("machine.start", template.Args(), ct);
    byte[] bundleBytes = await File.ReadAllBytesAsync(gitBundle, ct);
    var (uploadId, uploadStream) = await chrix.OpenStreamAsync("upload", ct);
    var uploaded = chrix.CallAsync("fs.write", template.Args(("path", "/tmp/p2-template.bundle"), ("streamId", uploadId),
        ("expectedBytes", bundleBytes.Length)), ct);
    using (uploadStream) await uploadStream.WriteAsync(bundleBytes, ct);
    Check((await uploaded).GetProperty("bytesWritten").GetInt32() == bundleBytes.Length, "exact host checkpoint copied to test guest");
    await Guest(template, ["/usr/bin/git", "clone", "-q", "--branch", "p2-template", "/tmp/p2-template.bundle", "/workspace"]);
    await chrix.CallAsync("machine.stop", template.Args(), ct);
    var templateBinding = new ChrixBinding(template, "/workspace");
    await File.WriteAllTextAsync(Path.Combine(extensionData, "sources.json"), JsonSerializer.Serialize(new
    {
        version = 1, sources = new[] { new { projectPath = project, mode = "adaptive", binding = templateBinding.Value } }
    }), ct);

    Console.WriteLine("Running FumoHost session.fork against the private template.");
    var fork = await control.RequestAsync<HostForkResult>(HostProtocol.Ops.Fork, new HostForkArgs(parent.Id, point.EntryId), ct);
    string view = fork.Session.ProjectPath;
    var workspace = new WorkspaceService(data).Lookup(view) ?? throw new InvalidDataException("No host-owned materialization record.");
    childKey = ChrixBinding.Read(workspace.ExecutionBinding).Machine;
    Check((await childKey.ReadAsync(chrix, ct)).Arch == arch, $"fork kept the requested guest architecture {arch}");
    string projected = Path.Combine(view, "pages");
    var names = Directory.EnumerateFiles(projected, "item-*").Select(Path.GetFileName).Order(StringComparer.Ordinal);
    Check(names.SequenceEqual(Enumerable.Range(0, 140).Select(i => $"item-{i:D3}")) &&
        await File.ReadAllTextAsync(Path.Combine(projected, "item-139"), ct) == "payload 139\n",
        $"{arch} projection enumerated 140 entries and hydrated the last page");
    Check(fork.ParentSessionId == parent.Id && workspace.Ready && workspace.Provider == "chrix" && workspace.Identity.BaseCommit == checkpoint &&
        Path.GetDirectoryName(view) == pool.Views && childKey.InstanceId != template.InstanceId, "real FumoHost fork materialized the expected guest in the opt-in pool");
    await Subscribe(fork.Session.Id);
    await control.RequestAsync(HostProtocol.Ops.SetMode, new HostTextArgs(fork.Session.Id, "manual"), ct);
    await using var remote = await RemoteSession.OpenAsync(new(layout, "p2-private-app") { StartHost = false }, fork.Session.Id, ct);
    var online = await remote.ReadWorkspaceProviderAsync("chrix", ct);
    Check(online?.TargetId == childKey.InstanceId && online.Scope == "machine" &&
        await remote.ReadWorkspaceProviderAsync("chrix", "stoppedMachine", ct) is null, "real WebSocket subscription exposes the online owner only");

    const string guestCommand = "printf 'P2-GUEST:%s:%s:' \"$(uname -s)\" \"$PWD\"; cat marker.txt";
    var denial = await Turn(fork.Session.Id, "deny fixture command", "sh", guestCommand, "deny", requireApproval: true);
    Check(!denial.Contains("P2-GUEST:Linux:/workspace:private-fixture", StringComparison.Ordinal), "normal manual approval denial prevented guest output");
    var guestOutput = await Turn(fork.Session.Id, "run the exact fixture command", "sh", guestCommand, "approve", requireApproval: true);
    Check(guestOutput.Contains("P2-GUEST:Linux:/workspace:private-fixture", StringComparison.Ordinal), "approved run_command reached the real guest with its mapped cwd");
    var localWithExtension = await Turn(parent.Id, "check independent local route with provider loaded", "cmd", "echo P2-LOCAL-LOADED", "approve", requireApproval: true);
    Check(localWithExtension.Contains("P2-LOCAL-LOADED", StringComparison.Ordinal), "an unbound session used the host with the extension active");

    await SetExtension(false);
    Check(await remote.ReadWorkspaceProviderAsync("chrix", ct) is null, "unload withdrew the subscribed provider entirely");
    var unavailable = await Turn(fork.Session.Id, "check the unloaded route", "sh", guestCommand, "approve");
    Check(unavailable.Contains("providerUnavailable", StringComparison.Ordinal) &&
        !unavailable.Contains("P2-GUEST:Linux:/workspace:private-fixture", StringComparison.Ordinal), "unloaded bound route refused execution without host fallback");
    var local = await Turn(parent.Id, "check independent local route", "cmd", "echo P2-LOCAL-FIXTURE", "approve", requireApproval: true);
    Check(local.Contains("P2-LOCAL-FIXTURE", StringComparison.Ordinal), "an unbound session kept its host launcher");
    await SetExtension(true);
    Check((await remote.ReadWorkspaceProviderAsync("chrix", ct))?.TargetId == childKey.InstanceId, "reload reattached the same live owner");

    await chrix.CallAsync("machine.stop", childKey.Args(), ct);
    var prior = await childKey.ReadAsync(chrix, ct);
    Check(prior.State == "stopped" && await remote.ReadWorkspaceProviderAsync("chrix", ct) is null, "stopping detached the live execution route");
    var detached = await Turn(fork.Session.Id, "check the detached route", "sh", guestCommand, "approve");
    Check(detached.Contains("bindingInvalid", StringComparison.Ordinal) &&
        !detached.Contains("P2-GUEST:Linux:/workspace:private-fixture", StringComparison.Ordinal), "detached settings binding does not allow guest or host execution");
    await using var peer = await RemoteSession.OpenAsync(new(layout, "p2-private-second-app") { StartHost = false }, fork.Session.Id, ct);
    var locks = new PermissionLockStore(data, project);
    locks.ExtensionKeys.Register(ExtensionManifest.Load(Path.Combine(package, "manifest.json")));
    const string cpu = ChrixPermissions.Cpus, ram = ChrixPermissions.RamMiB;
    var initially = await Observe(remote);
    Check(initially.ObservationRevision == prior.Revision && initially.WritableKeys.ToHashSet().SetEquals([cpu, ram]) &&
        initially.Settings.Single(e => e.Key == cpu).ValueStatus == "observed", "live host published only the negotiated stopped settings and exact revision");
    Check(locks.SetHumanLocked(cpu, true).Success, "isolated host human lock was installed");
    var locked = await Observe(remote);
    Check(locked.Settings.Single(e => e.Key == cpu).Locked &&
        !(await remote.ApplyWorkspaceProviderSettingsAsync(locked, Patch(cpu, 2), ct)).Success &&
        await childKey.ReadAsync(chrix, ct) == prior, "real host lock denied the proposal before Chrix changed");
    Check(locks.SetHuman(cpu, new LockSpec(PermissionLockState.Bounded, ChrixApi.Element(new { minimum = 1, maximum = 2 }))).Success,
        "isolated host CPU bound was installed");
    var bounded = await Observe(remote);
    Check(!(await remote.ApplyWorkspaceProviderSettingsAsync(bounded, Patch(cpu, 3), ct)).Success &&
        await childKey.ReadAsync(chrix, ct) == prior, "real host refused an out-of-bound proposal");
    var oldPeer = await Observe(peer);
    var fresh = await Observe(remote);
    var updated = await remote.ApplyWorkspaceProviderSettingsAsync(fresh, Patch(cpu, 2), ct);
    var current = await childKey.ReadAsync(chrix, ct);
    Check(updated.Success && current.Cpus == 2 && current.RamMiB == 512 && current.Revision != prior.Revision,
        "one host-authorized CAS changed only the exact bound guest CPU");
    Check(!(await peer.ApplyWorkspaceProviderSettingsAsync(oldPeer, Patch(ram, 768), ct)).Success &&
        !(await remote.ApplyWorkspaceProviderSettingsAsync(fresh, Patch(cpu, 1), ct)).Success &&
        await childKey.ReadAsync(chrix, ct) == current, "stale peer revision and consumed observation both refused");
    var reread = await Observe(peer);
    var ramUpdate = await peer.ApplyWorkspaceProviderSettingsAsync(reread, Patch(ram, 768), ct);
    var resized = await childKey.ReadAsync(chrix, ct);
    Check(ramUpdate.Success && resized.Cpus == 2 && resized.RamMiB == 768 && resized.Revision != current.Revision,
        "a fresh host observation allowed a single RAM CAS");

    await control.RequestAsync(HostProtocol.Ops.Shutdown, new HostShutdownArgs(Force: true), ct);
    await host.WaitForExitAsync(ct);
    Check(host.ExitCode == 0, "private FumoHost shut down cleanly");
    await using var cleanupRuntime = new ExtensionRuntime(new() { DataRoot = data, Roots = [packageRoot], WatchState = false });
    await cleanupRuntime.StartAsync(project, ct);
    var retained = new WorkspaceService(data, cleanupRuntime.Services).Open(view);
    await retained.DisposeAsync();
    Check(!File.Exists(view + ".json") && !File.Exists(view + ".exec-lease") &&
        !Directory.EnumerateFiles(Path.Combine(extensionData, "workspaces-v1")).Any(), "normal retirement removed the view record, lease and ownership journal");
    var inventory = await chrix.CallAsync("machine.list", new { }, ct);
    Check(!inventory.GetProperty("machines").EnumerateArray().Any(item => item.GetProperty("instanceId").GetString() == childKey.InstanceId),
        "normal workspace retirement deleted the exact stopped child");
    childKey = null;
    await chrix.CallAsync("machine.delete", template.Args(), ct);
    template = null;
    Console.WriteLine($"PASS real P2 workspace session, FumoHost execution and unload, stopped-machine lock path and retirement ({arch})");

    async Task SetExtension(bool enable)
    {
        var list = await control.RequestAsync<HostExtensionsSnapshot>(HostProtocol.Ops.ExtensionsSetEnabled, new HostExtensionEnableArgs("chrix", enable), ct);
        var state = list.Extensions.Single(e => e.Id == "chrix");
        Check(state.Enabled == enable && state.Phase == (enable ? ExtensionPhase.Active : ExtensionPhase.Disabled),
            $"FumoHost extension phase {state.Phase} ({state.Error})");
    }

    async Task Subscribe(string sessionId) => await control.RequestAsync<HostSubscribeResult>(HostProtocol.Ops.Subscribe, new HostSubscribeArgs(sessionId), ct);

    async Task<string> Turn(string sessionId, string prompt, string? shell = null, string? command = null, string? decision = null,
        bool requireApproval = false)
    {
        int since = model.StreamingRequests;
        if (command is not null) model.ToolCalls.Enqueue(("run_command", JsonSerializer.Serialize(new { command, shell })));
        await control.RequestAsync(HostProtocol.Ops.Send, new HostSendArgs(sessionId, prompt), ct);
        bool sawApproval = false;
        while (true)
        {
            var frame = await control.Frames.ReadAsync(ct);
            if (frame.Session != sessionId) continue;
            if (frame.Type == HostProtocol.Frames.Approval)
            {
                var approval = HostProtocol.Read<HostApproval>(frame.Payload);
                using var card = JsonDocument.Parse(approval.ArgsJson);
                var payload = card.RootElement;
                using var request = JsonDocument.Parse(payload.TryGetProperty("arguments", out var inner) ? inner.GetString()! : approval.ArgsJson);
                Check(!sawApproval && decision is not null && approval.ToolName == "run_command" &&
                    request.RootElement.GetProperty("command").GetString() == command &&
                    request.RootElement.GetProperty("shell").GetString() == shell, "real approval matched the exact private fixture command");
                var response = await control.RequestAsync<HostApprovalClosed>(HostProtocol.Ops.Approve,
                    new HostApproveArgs(sessionId, approval.ApprovalId, decision!), ct);
                Check(response.Accepted && response.Approved == (decision == "approve"), "host recorded the fixture approval decision");
                sawApproval = true;
            }
            if (frame.Type == HostProtocol.Frames.Event && frame.Payload.TryGetProperty("$kind", out var kind) && kind.GetString() == "TurnSettled") break;
        }
        while (!(await control.RequestAsync<HostStatus>(HostProtocol.Ops.Status, null, ct)).Sessions.Any(s => s.Id == sessionId && !s.Busy && s.Activity == SessionActivity.Idle))
            await Task.Delay(25, ct);
        if (requireApproval) Check(sawApproval, "the fixture command used the normal manual approval flow");
        // Read only tool output so model prompt text cannot satisfy an execution assertion.
        var newRequests = model.Requests.Skip(since).ToArray();
        if (newRequests.Length < 2) return "";
        using var followup = JsonDocument.Parse(newRequests[^1]);
        return followup.RootElement.GetProperty("messages").EnumerateArray().Last(message => message.GetProperty("role").GetString() == "tool")
            .GetProperty("content").GetString() ?? "";
    }

    async Task<HostWorkspaceProviderState> Observe(RemoteSession session) =>
        await session.ReadWorkspaceProviderAsync("chrix", "stoppedMachine", ct) is { } state && state.TargetId == childKey?.InstanceId
            ? state : throw new InvalidOperationException("The exact stopped-machine subscription observation was unavailable.");
}
catch (Exception error)
{
    Console.Error.WriteLine(error);
    return 1;
}
finally
{
    if (!host.HasExited)
    {
        try
        {
            using var shutdown = new CancellationTokenSource(TimeSpan.FromSeconds(4));
            await using var client = await FumoHostClient.ConnectAsync(layout, "p2-private-cleanup", shutdown.Token);
            await client.RequestAsync(HostProtocol.Ops.Shutdown, new HostShutdownArgs(Force: true), shutdown.Token);
            await host.WaitForExitAsync(shutdown.Token);
        }
        catch (Exception) { if (!host.HasExited) host.Kill(entireProcessTree: true); }
    }
    await host.WaitForExitAsync();
    await File.WriteAllTextAsync(Path.Combine(root, "fumohost.stdout.log"), await hostOut);
    await File.WriteAllTextAsync(Path.Combine(root, "fumohost.stderr.log"), await hostErr);
    foreach (var key in new[] { childKey, template })
    {
        if (key is null) continue;
        foreach (var method in new[] { "fs.umount", "machine.stop", "machine.delete" })
        {
            using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(method == "machine.stop" ? 30 : 6));
            try { await chrix.CallAsync(method, key.Args(), cleanup.Token); }
            catch (Exception e) { Console.Error.WriteLine($"Private recovery {method} {e.GetType().Name}"); }
        }
    }
}
return 0;

async Task Git(params string[] arguments)
{
    var start = new ProcessStartInfo(gitExe) { WorkingDirectory = project, UseShellExecute = false, CreateNoWindow = true,
        RedirectStandardOutput = true, RedirectStandardError = true };
    foreach (string arg in arguments) start.ArgumentList.Add(arg);
    using var tool = Process.Start(start) ?? throw new IOException("Cannot start fixture Git.");
    var stdout = tool.StandardOutput.ReadToEndAsync(ct);
    var stderr = tool.StandardError.ReadToEndAsync(ct);
    await tool.WaitForExitAsync(ct);
    if (tool.ExitCode != 0) throw new IOException(await stdout + "\n" + await stderr);
}

async Task Guest(MachineKey key, string[] argv)
{
    var result = await chrix.CallAsync("exec.run", key.Args(("argv", argv)), ct);
    int exit = result.GetProperty("exit").GetInt32();
    Check(exit == 0, $"private Linux template Git checkout (exit {exit}, requires /usr/bin/git in the guest)");
}

static Dictionary<string, JsonElement> Patch(string key, int value) => new() { [key] = ChrixApi.Element(value) };
static void Check(bool condition, string title)
{
    if (!condition) throw new InvalidOperationException(title);
    Console.WriteLine("PASS " + title);
}
