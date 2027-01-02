// SPDX-License-Identifier: GPL-2.0-or-later
using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;
using System.Security.Cryptography;
using System.Text.Json;
using Fumo;
using Fumo.Kernel;

if (args.Length != 1) throw new ArgumentException("Pass the absolute path of the Chrix package built with -Shirobako");
var package = Path.GetFullPath(args[0]);
var cli = Path.Combine(package, "chrix-tasks.exe");
var contract = Path.Combine(package, "task-v1.json");
var auth = JsonDocument.Parse(File.ReadAllText(contract)).RootElement.GetProperty("transport").GetProperty("authEnv").GetString()!;
var root = Directory.CreateTempSubdirectory("chrix-fumo-");
var config = Directory.CreateDirectory(Path.Combine(root.FullName,"data")).FullName;
var workspace = Directory.CreateDirectory(Path.Combine(root.FullName,"repo")).FullName;
Environment.SetEnvironmentVariable(auth, Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32)));
Environment.SetEnvironmentVariable("CHRIX_HOME",Path.Combine(root.FullName,"home"));
Environment.SetEnvironmentVariable("CHRIX_TASK_ASSETS",null);
Environment.SetEnvironmentVariable("CHRIX_DAEMON_IDLE_SECONDS","2");
void Check(bool condition, string name)
{
    if (!condition) throw new InvalidOperationException(name);
    Console.WriteLine("PASS " + name);
}
void Configure(string path) => File.WriteAllText(Path.Combine(config, CommandTargetRoute.ConfigFileName),
    JsonSerializer.Serialize(new {version=1,runtime="chrix-linux",cli=path,contract,inputs=new[]{"a.txt"}}));
async Task<JsonElement> Rpc(string method, object parameters, string? denied = null)
{
    var start = new ProcessStartInfo(cli)
    {
        UseShellExecute = false, RedirectStandardInput = true, RedirectStandardOutput = true,
        RedirectStandardError = true, ArgumentList = { "task", "rpc" }
    };
    using var client = Process.Start(start)!;
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(95));
    var stdout = client.StandardOutput.ReadToEndAsync(timeout.Token);
    var stderr = client.StandardError.ReadToEndAsync(timeout.Token);
    await JsonSerializer.SerializeAsync(client.StandardInput.BaseStream, new { method, @params = parameters }, cancellationToken:timeout.Token);
    client.StandardInput.Close();
    await client.WaitForExitAsync(timeout.Token);
    var text = await stdout;
    if ((text + await stderr).Contains(Environment.GetEnvironmentVariable(auth)!)) throw new InvalidDataException("unexpected credential in transport");
    using var result = JsonDocument.Parse(text);
    var body = result.RootElement;
    if (denied != null)
    {
        Check(client.ExitCode != 0 && body.GetProperty("error").GetProperty("code").GetString() == denied, "previous owner denied");
        return default;
    }
    if (!body.GetProperty("ok").GetBoolean() || client.ExitCode != 0) throw new InvalidOperationException("RPC failed " + method);
    return body.GetProperty("result").Clone();
}

async Task<PureToolResult> Dispatch(string command, string shell)
{
    var target = CommandTargetRoute.Load(config);
    var dispatcher = new ProductionToolDispatcher(workspace) { CommandTarget = target };
    return await dispatcher.DispatchAsync(new PureToolCall(Guid.NewGuid().ToString("N"),"run_command",
        JsonSerializer.Serialize(new {command,shell,timeout_seconds=55})));
}
try
{
    File.WriteAllText(Path.Combine(workspace,"a.txt"),"first");
    File.WriteAllText(Path.Combine(workspace,"unselected"),"ignore this");
    Directory.CreateDirectory(Path.Combine(workspace,".fumo"));
    const string check = "test \"$(uname -s)\" = Linux && test ! -e unselected && test \"$(cat a.txt)\" = first";
    File.WriteAllText(Path.Combine(workspace,".fumo","workspace.json"),JsonSerializer.Serialize(new {check,checkShell="sh"}));
    Check(CommandTargetRoute.Load(config).Runtime == "host","unconfigured workspace remains on host");
    Configure(cli);
    const string command = check + " && printf selected && printf changed >a.txt";
    var direct = await Dispatch(command, "bash");
    Check(direct.Success && direct.ExitCode==0 && direct.Content.Contains("selected") && direct.Content.Contains("[chrix-linux executionId="),
        "real run_command in WHP against selected files: " + direct.Content[..Math.Min(150,direct.Content.Length)]);
    Check(File.ReadAllText(Path.Combine(workspace,"a.txt")) == "first", "guest changes are isolated");
    var match = Regex.Match(direct.Content, @"\[chrix-linux executionId=([a-f0-9]+) inputDigest=([a-f0-9]+) taskId=(fufu-[a-f0-9]+) runtime=chrix-linux\]\s*$");
    Check(match.Success, "interactive command carries a task handle");
    string taskId = match.Groups[3].Value;
    var view = await Rpc("task.observe", new { taskId });
    var fresh = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
    var transfer = await Rpc("task.handover", new { taskId, requestId = "handover", leaseEpoch = view.GetProperty("leaseEpoch").GetInt32(),
        expectedRevision = view.GetProperty("revision").GetInt32(), nextTokenHash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(fresh))) });
    await Rpc("task.observe", new {taskId}, "accessDenied");
    Environment.SetEnvironmentVariable(auth,fresh);
    var inherited = await Rpc("task.observe",new {taskId});
    var receipt = inherited.GetProperty("latest");
    var independent = await Rpc("task.exec",new {taskId="independent",requestId="start",runtime="chrix-linux", argv=new[]{"/bin/bash","-c",command},
        files=new Dictionary<string,string> { ["a.txt"] = Convert.ToBase64String("first"u8) },timeoutSeconds=55});
    foreach (var key in new[]{"inputDigest","commandDigest","environmentDigest","exitCode","retainedDigest","output"})
        Check(receipt.GetProperty(key).GetRawText() == independent.GetProperty(key).GetRawText(), "cross-client parity " + key);
    Check(inherited.GetProperty("executionId").GetString()==match.Groups[1].Value && match.Groups[2].Value==receipt.GetProperty("inputDigest").GetString() &&
        independent.GetProperty("executionId").GetString()!=match.Groups[1].Value,"observe reconnects, independent check executes afresh");
    await Rpc("task.release",new { taskId, requestId="done", leaseEpoch=transfer.GetProperty("leaseEpoch").GetInt32(),expectedRevision=transfer.GetProperty("revision").GetInt32() });
    var project=ProjectStore.Open(workspace,config);
    var first=project.Collect();
    File.WriteAllText(Path.Combine(workspace,"a.txt"),"second");
    var second=project.Collect();
    var original=await project.CheckAsync(first,first);
    Check(original.ExitCode==0 && !original.CleanSlot, "automatic check sees the chosen Starry generation");
    var changed=await project.CheckAsync(first,second);
    Check(changed.ExitCode!=0 && project.FindCheckEvidence(first,first,true)==null, "changed input failed and cannot authorize a clean export");
    var script=await Dispatch("Get-Content -Path 'a.txt' -Raw", "srbk");
    Check(script.Success && script.ExitCode==0 && script.Content.Contains("second") && script.Content.Contains("executionId"),
        "Shirobako invocation inside the guest: " + script.Content[..Math.Min(190,script.Content.Length)]);
    Configure(Path.Combine(root.FullName,"unavailable.exe"));
    var denied=await Dispatch("printf not-called", "sh");
    Check(!denied.Success && !denied.Content.Contains("not-called"),"missing provider cannot run a host command");
}
finally
{
    // Starry makes immutable files read-only. Restrict cleanup to this test's private tree.
    var options = new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint };
    foreach (var file in root.EnumerateFiles("*", options))
        if (file.IsReadOnly) file.IsReadOnly = false;
    root.Delete(recursive: true);
}
