// SPDX-License-Identifier: GPL-2.0-or-later
using System.Diagnostics;
using System.Text.Json.Nodes;
using static Chrix.Product.TaskEndpoint;

namespace Chrix.Product;

internal static partial class TaskService
{
    sealed record CheckPlan(string Method, string Execution, string Runtime, string Environment, JsonObject Sources,
        string Data, string OriginalData, string[] Candidates, int Allowance);
    sealed record Evaluation(JsonObject? Baseline, List<JsonObject> Trials, string Status, int Used);

    static CheckPlan Prepare(JsonObject s, JsonObject p, string method, string execution)
    {
        var sources = s["sources"]!.AsObject();
        string data = Text(s, "dataBaseline");
        string[] candidates = [];
        int limit = 1;
        if (method != "task.run")
        {
            Require(s["caseId"]?.ToString() == Key(p, "caseId"), "caseNotFound");
            if (method == "case.try")
            {
                Only(p, "taskId", "requestId", "leaseEpoch", "expectedRevision", "caseId", "candidate", "requireLive");
                Require(p["requireLive"]?.GetValue<bool>() != true, "liveForkUnavailable");
                candidates = [Key(p, "candidate")];
            }
            else
            {
                Only(p, "taskId", "requestId", "leaseEpoch", "expectedRevision", "caseId", "checkRef", "dataBaseline", "vary", "candidates", "maxExecutions");
                Require(Text(p, "checkRef") == Text(s, "checkRef"), "untrustedCheck");
                Require(p["vary"] is JsonArray { Count: 1 } vary && vary[0]?.GetValue<string>() == "source", "unsupportedVariation");
                candidates = p["candidates"]?.AsArray().Select(v => v!.GetValue<string>()).ToArray() ?? [];
                Require(candidates.Length is > 0 and <= 16 && candidates.Distinct().Count() == candidates.Length);
                limit = Math.Min(1 + candidates.Length, Number(p, "maxExecutions", 1, 64));
                data = Data(p);
            }
            Require(candidates.All(x => x != "S0" && sources.ContainsKey(x)), "candidateNotFound");
        }
        limit = Math.Min(limit, s["remainingChecks"]!.GetValue<int>());
        Require(limit > 0, "budgetExhausted");
        return new(method, execution, Text(s, "runtime"), Text(s, "environment"), sources, data, Text(s, "dataBaseline"), candidates, limit);
    }

    static async Task<JsonObject> EvaluateOne(CheckPlan plan, string state, CancellationToken cancel)
    {
        string query = Text(plan.Sources, state);
        var started = Stopwatch.GetTimestamp();
        var item = Object(new { state, data = plan.Data, executionId = state == "S0" ? plan.Execution : Id(),
            sourceDigest = Hash(query), environmentDigest = Hash(plan.Environment + "\nprices-v1\n" + plan.Data),
            result = "unknown", readSetComplete = false, recovery = "rebuild" });
        try
        {
            var response = await OrderCheck.Run(plan.Runtime, query, plan.Data, plan.Environment, cancel);
            var prices = response["observed"]?.AsArray();
            if (response["data"]?.ToString() != plan.Data || response["loaded"]?.ToString() != Hash(query) || prices?.Count != 2)
            {
                item["reason"] = "unverifiedInput";
                return item;
            }
            item["loaded"] = state;
            item["observed"] = prices.DeepClone();
            item["processId"] = response["processId"]?.DeepClone();
            if (plan.Runtime == "chrix-linux")
                foreach (var capability in new[] { "cpus", "vmgenid", "vmgenidBound" })
                    item[capability] = response[capability]?.DeepClone();
            item["result"] = state == "S0" ? (prices.ToJsonString() == "[null,75]" ? "reproduced" : "notReproduced")
                : prices.ToJsonString() == "[100,75]" ? "passed" : "failed";
        }
        catch (OperationCanceledException) { item["reason"] = cancel.IsCancellationRequested ? "cancelled" : "timeout"; }
        catch (TaskFault e) { item["reason"] = e.Code; }
        catch (Exception e) when (e is IOException or System.ComponentModel.Win32Exception or System.Text.Json.JsonException or InvalidOperationException)
        { item["reason"] = "workerFailure"; }
        finally { item["elapsedMs"] = Stopwatch.GetElapsedTime(started).TotalMilliseconds; }
        return item;
    }

    static async Task<Evaluation> Evaluate(CheckPlan plan, CancellationToken cancel)
    {
        JsonObject? original = null;
        var trials = new List<JsonObject>();
        int used = 0;
        string? block = null;
        if (plan.Method != "case.try")
        {
            original = await EvaluateOne(plan, "S0", cancel);
            used++;
            if (Text(original, "result") != "reproduced") block = Text(original, "result");
            else if (plan.Data != plan.OriginalData) block = "differentEnvironment";
        }
        foreach (string state in plan.Candidates)
        {
            string? reason = block ?? (cancel.IsCancellationRequested ? "cancelled" : used >= plan.Allowance ? "budgetExhausted" : null);
            if (reason != null)
            {
                trials.Add(Object(new { state, result = "notRun", reason }));
                continue;
            }
            var trial = await EvaluateOne(plan, state, cancel);
            used++;
            trial["trialId"] = Id();
            trials.Add(trial);
        }
        string status = cancel.IsCancellationRequested ? "cancelled" : block ??
            (trials.Any(x => Text(x, "result") is "unknown" or "notRun") ? "incomplete" : "completed");
        return new(original, trials, status, used);
    }

    static JsonObject Record(JsonObject s, CheckPlan plan, Evaluation run)
    {
        var approved = new List<string>();
        foreach (var item in run.Trials)
        {
            if (item["trialId"] == null) continue;
            string state = Text(item, "state");
            // Exploratory attempts cannot stand in for fixed-condition comparisons.
            if (plan.Method == "case.compare" && run.Status == "completed" && Text(item, "result") == "passed")
            {
                var source = Text(plan.Sources, state);
                string artifactId = "patch-" + Text(item, "trialId");
                s["artifacts"]![artifactId] = Object(new { kind = "source-replacement", path = "pricing.sql", content = source,
                    sha256 = Hash(source), baseSha256 = Hash(Text(plan.Sources, "S0")), checkRef = "prices-v1", source = state,
                    executionId = item["executionId"], environmentDigest = item["environmentDigest"], scope = plan.Runtime });
                item["artifactId"] = artifactId;
                approved.Add(state);
            }
            s["trials"]![Text(item, "trialId")] = item.DeepClone();
        }
        if (plan.Method == "task.run") s["original"] = run.Baseline!.DeepClone();
        s["lastExecution"] = plan.Execution;
        s["status"] = run.Status;
        var result = Object(new { status = run.Status, executionId = plan.Execution, scope = plan.Runtime,
            baseline = run.Baseline, trials = run.Trials, checksUsed = run.Used, eligible = approved,
            expected = new[] { 100, 75 }, advance = false, effects = new { egress = "blocked" } });
        s["latest"] = result.DeepClone();
        return result;
    }
}

internal static class TaskDemo
{
    internal static async Task<JsonObject> Run(bool linux)
    {
        string id = "orders-" + Guid.NewGuid().ToString("N")[..12];
        string? previous = Environment.GetEnvironmentVariable("CHRIX_TASK_TOKEN");
        string NewSecret() => Convert.ToHexStringLower(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
        async Task<JsonObject> Send(string method, object input)
        {
            var request = System.Text.Json.JsonSerializer.SerializeToElement(new { method, @params = input });
            var response = await TaskEndpoint.SendAsync(request, CancellationToken.None);
            if (response["ok"]?.GetValue<bool>() != true) throw new TaskFault(response["error"]!["code"]!.ToString());
            return response["result"]!.AsObject();
        }
        try
        {
            Environment.SetEnvironmentVariable("CHRIX_TASK_TOKEN", NewSecret());
            var first = await Send("task.run", new { taskId = id, requestId = "start", runtime = linux ? "chrix-linux" : "host-fixture", checkRef = "prices-v1", dataBaseline = "D0", maxExecutions = 4, ttlSeconds = 300 });
            var snapshot = await Send("case.capture", new { taskId = id, requestId = "capture", caseId = "orders-null", executionId = first["executionId"], expectedRevision = first["revision"], leaseEpoch = 1 });
            string token = NewSecret();
            await Send("task.handover", new { taskId = id, requestId = "transfer", expectedRevision = snapshot["revision"], leaseEpoch = 1, nextTokenHash = Hash(token) });
            Environment.SetEnvironmentVariable("CHRIX_TASK_TOKEN", token);
            var view = await Send("task.observe", new { taskId = id });
            var comparison = await Send("case.compare", new { taskId = id, requestId = "compare", expectedRevision = view["revision"], leaseEpoch = view["leaseEpoch"],
                caseId = view["caseId"], checkRef = view["checkRef"], dataBaseline = view["dataBaseline"], candidates = view["candidates"], vary = new[] { "source" }, maxExecutions = 3 });
            if (comparison["status"]?.ToString() != "completed" || comparison["eligible"]?.ToJsonString() != "[\"S1\"]")
                throw new TaskFault("demoVerificationFailed");
            var success = comparison["trials"]!.AsArray().Single(x => x!["result"]!.ToString() == "passed")!;
            var artifact = await Send("artifact.take", new { taskId = id, requestId = "take", artifactId = success["artifactId"], expectedRevision = comparison["revision"], leaseEpoch = 2 });
            await Send("task.release", new { taskId = id, requestId = "release", expectedRevision = artifact["revision"], leaseEpoch = 2 });
            return Object(new { ok = true, result = new { taskId = id, comparison, patch = artifact["artifact"], released = true } });
        }
        finally { Environment.SetEnvironmentVariable("CHRIX_TASK_TOKEN", previous); }
    }
}
