// SPDX-License-Identifier: GPL-2.0-or-later
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Chrix.Tasks.Inputs;
using static Chrix.Product.TaskEndpoint;

namespace Chrix.Product;

internal static partial class TaskService
{
    // An explicit one-shot guest command has no trusted check, no automatic promotion,
    // and no host path parameters. Only the selected bytes enter a disposable /work.
    sealed record CommandPlan(string Execution, string Environment, string Input, string Argv,
        List<TaskGuest.Entry> Entries, int Timeout, int Preview, ProgressBuffer Progress);

    static CommandPlan PrepareCommand(JsonObject p, JsonObject state, string subject, string execution)
    {
        Only(p, "taskId", "requestId", "runtime", "argv", "files", "goal", "timeoutSeconds", "ttlSeconds", "maxOutputBytes", "service");
        Require(Text(p, "runtime") == "chrix-linux", "unsupportedRuntime");
        int timeout = Number(p, "timeoutSeconds", 1, 240, 30);
        int preview = Number(p, "maxOutputBytes", 1, 32768, 8192);
        var argv = p["argv"]?.AsArray().Select(a => a!.GetValue<string>()).ToArray() ?? [];
        Require(argv.Length is > 0 and <= 256 && argv[0].Length > 0 && argv.All(a => !a.Contains('\0')));
        var encoded = Encoding.UTF8.GetBytes(string.Join('\0', argv) + '\0');
        Require(encoded.Length <= 32768, "inputLimit");
        JsonObject? service = p["service"] is { } cfg ? ServiceSpec(cfg.AsObject(), timeout) : null;
        var entries = new List<TaskGuest.Entry> { new("task/watch", []), new("work", [], true, true) };
        if (service != null)
        {
            entries.Add(new("task/service.json", JsonSerializer.SerializeToUtf8Bytes(service)));
            entries.Add(new("task/exec-argv", [.."/usr/bin/python3\0-I\0-B\0-S\0/task/service.py\0"u8, ..encoded]));
        }
        else entries.Add(new("task/exec-argv", encoded));
        var files = p["files"]?.AsObject() ?? new JsonObject();
        Require(files.Count <= 512, "inputLimit");
        var tree = new Dictionary<string, (string Name, bool Folder)>(StringComparer.OrdinalIgnoreCase);
        var manifest = new JsonObject();
        int total = 0;
        foreach (var (path, _) in files.OrderBy(x => x.Key, StringComparer.Ordinal))
        {
            try { Require(InputPath.Normalize(path) == path, "invalidPath"); }
            catch (InputException) { throw new TaskFault("invalidPath"); }
            Require(path.Split('/').All(s => Encoding.UTF8.GetByteCount(s) <= 255), "invalidPath");
            foreach (string directory in InputPath.Ancestors(path))
            {
                if (tree.TryAdd(directory, (directory, true))) entries.Add(new("work/" + directory, [], true, true));
                else Require(tree[directory] == (directory, true), "pathConflict");
            }
            Require(tree.TryAdd(path, (path, false)), "pathConflict");
            byte[] bytes = Convert.FromBase64String(Text(files, path));
            total += bytes.Length;
            Require(total <= 160 * 1024 && tree.Count <= 2048, "inputLimit");
            Require(SensitiveData.ClassifyPath(path) == null && SensitiveData.ScanContent(path, bytes) == null, "sensitiveInput");
            manifest[path] = Convert.ToHexStringLower(SHA256.HashData(bytes));
            entries.Add(new("work/" + path, bytes, false, true));
        }
        string input = TaskJournal.Digest(JsonSerializer.SerializeToElement(manifest));
        string env = TaskGuest.Identity(command: true);
        InitializeState(p, subject, state, "chrix-linux", env, "command-v1", "Execute in a private Linux workspace", 1);
        state["inputDigest"] = input;
        if (service != null) state["serviceSpecDigest"] = TaskJournal.Digest(JsonSerializer.SerializeToElement(service));
        return new(execution, env, input, Convert.ToHexStringLower(SHA256.HashData(encoded)), entries, timeout, preview, new(service));
    }

    static async Task<JsonObject> RunCommand(CommandPlan plan, CancellationToken ct)
    {
        var watch = Stopwatch.StartNew();
        var result = Object(new { executionId = plan.Execution, status = "unknown", inputDigest = plan.Input,
            commandDigest = plan.Argv, environmentDigest = Hash(plan.Environment), readSetComplete = false,
            advance = false, checksUsed = 1, egress = "blocked", truncated = false, output = "" });
        try
        {
            var guest = await TaskGuest.Run(true, plan.Entries, plan.Environment, plan.Timeout, ct, plan.Progress.Accept);
            ct.ThrowIfCancellationRequested();
            var bytes = Convert.FromBase64String(Text(guest, "output"));
            long total = guest["totalBytes"]?.GetValue<long>() ?? -1;
            long lines = guest["lines"]?.GetValue<long>() ?? -1;
            Require(bytes.Length <= 65536 && total >= bytes.Length && lines >= 0 && lines <= total &&
                guest["truncated"]?.GetValue<bool>() == (total > bytes.Length), "unverifiedGuest");
            var service = plan.Progress.Finish(bytes);
            if (service != null) result["service"] = service;
            if (service != null && Text(service, "state") != "ready")
            {
                result["status"] = "blocked";
                result["reason"] = Text(service, "state");
            }
            else
            {
                result["exitCode"] = Number(guest, "exitCode", 0, 255);
                result["status"] = "completed";
            }
            result["cpus"] = guest["cpus"]!.DeepClone();
            result["output"] = Encoding.UTF8.GetString(bytes.AsSpan(0, Math.Min(plan.Preview, bytes.Length)));
            result["truncated"] = total > plan.Preview || total > bytes.Length;
            result["totalBytes"] = total;
            result["lines"] = lines;
            result["retainedBytes"] = bytes.Length;
            result["retainedDigest"] = Convert.ToHexStringLower(SHA256.HashData(bytes));
            // Removed before returning to the caller. Binary output pages have a separate read operation.
            result["retained"] = Convert.ToBase64String(bytes);
        }
        catch (OperationCanceledException) { result["status"] = ct.IsCancellationRequested ? "cancelled" : "timeout"; }
        catch (TaskFault e) { result["reason"] = e.Code; if (e.Code == "timeout") result["status"] = "timeout"; }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception or
            JsonException or InvalidOperationException or FormatException or ArgumentException)
        { result["reason"] = "workerFailure"; }
        result["elapsedMs"] = watch.Elapsed.TotalMilliseconds;
        return result;
    }

    static async Task<JsonObject> Output(string id, JsonObject p, string subject, CancellationToken stop)
    {
        Only(p, "taskId", "executionId", "offset", "length");
        using var journal = await Lock(id, stop);
        var s = journal.State;
        Authorize(s, subject);
        string execution = Key(p, "executionId");
        if (s["active"]?.ToString() == execution && Progress.TryGetValue(execution, out var active))
            return Stamp(s, active.Page(execution, p));
        Require(Text(s, "status") != "released" && execution == s["lastExecution"]?.ToString() && s["retained"] != null, "outputUnavailable");
        byte[] bytes = Convert.FromBase64String(Text(s, "retained"));
        Require(Convert.ToHexStringLower(SHA256.HashData(bytes)) == s["latest"]?["retainedDigest"]?.ToString(), "outputChanged");
        int offset = Number(p, "offset", 0, bytes.Length, 0);
        int count = Math.Min(Number(p, "length", 1, 32768, 8192), bytes.Length - offset);
        return Stamp(s, Object(new { executionId = s["lastExecution"], offset, nextOffset = offset + count,
            eof = offset + count == bytes.Length, data = Convert.ToBase64String(bytes, offset, count),
            retainedBytes = bytes.Length, totalBytes = s["latest"]!["totalBytes"] }));
    }
}
