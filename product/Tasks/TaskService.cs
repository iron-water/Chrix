// SPDX-License-Identifier: GPL-2.0-or-later
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Nodes;
using static Chrix.Product.TaskEndpoint;

namespace Chrix.Product;

internal static partial class TaskService
{
    static readonly ConcurrentDictionary<string, CancellationTokenSource> Running = new(StringComparer.Ordinal);
    static string Root => Path.Combine(Home, ".tasks-v1");
    static async Task<TaskJournal> Lock(string id, CancellationToken ct)
    {
        long end = Environment.TickCount64 + 5000;
        while (true)
        {
            try { return TaskJournal.Open(Root, id); }
            catch (IOException e) when (e.Message == "taskLocked" && Environment.TickCount64 < end)
            { await Task.Delay(15, ct); }
        }
    }
    static long Now => DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    static string Id() => Guid.NewGuid().ToString("N");
    static void Require(bool test, string code = "invalidRequest")
    {
        if (!test) throw new TaskFault(code);
    }
    static string Text(JsonObject o, string key) => o[key]?.GetValue<string>() ?? throw new TaskFault("invalidRequest");
    static int Number(JsonObject o, string key, int min, int max, int? fallback = null)
    {
        int n = o[key]?.GetValue<int>() ?? fallback ?? throw new TaskFault("invalidRequest");
        Require(n >= min && n <= max);
        return n;
    }
    static string Key(JsonObject o, string key)
    {
        string id = Text(o, key);
        TaskJournal.ValidateId(id);
        return id;
    }
    static void Only(JsonObject o, params string[] names) => Require(o.All(k => k.Value != null && names.Contains(k.Key)));
    static string Data(JsonObject o) => Text(o, "dataBaseline") is "D0" or "D1" ? Text(o, "dataBaseline") : throw new TaskFault("invalidData");
    static void Authorize(JsonObject s, string subject)
    {
        Require(s["owner"]?.GetValue<string>() == subject, "accessDenied");
        Require(s["expires"]!.GetValue<long>() > Now, "leaseExpired");
    }
    static void CheckVersion(JsonObject p, JsonObject s)
    {
        Require(Number(p, "leaseEpoch", 1, int.MaxValue) == s["leaseEpoch"]!.GetValue<int>(), "leaseChanged");
        Require(Number(p, "expectedRevision", 1, int.MaxValue) == s["revision"]!.GetValue<int>(), "changed");
    }
    static void Advance(JsonObject s, string kind, string execution)
    {
        int rev = s["revision"]!.GetValue<int>() + 1;
        s["revision"] = rev;
        var events = s["events"]!.AsArray();
        events.Add(Object(new { revision = rev, kind, executionId = execution }));
        if (events.Count > 32) events.RemoveAt(0);
    }
    static JsonObject Stamp(JsonObject state, JsonObject result)
    {
        foreach (string name in new[] { "taskId", "revision", "leaseEpoch", "remainingChecks", "runtime", "expires" })
            result[name] = state[name]!.DeepClone();
        return result;
    }
    static void Initialize(JsonObject p, string subject, JsonObject s)
    {
        Only(p, "taskId", "requestId", "runtime", "dataBaseline", "checkRef", "sources", "maxExecutions", "goal", "ttlSeconds");
        string runtime = Text(p, "runtime");
        Require(runtime is "chrix-linux" or "host-fixture", "unsupportedRuntime");
        Require(Text(p, "checkRef") == "prices-v1", "untrustedCheck");
        string data = Data(p);
        JsonObject sources = p["sources"]?.AsObject() ?? OrderCheck.Examples();
        Require(sources.Count is >= 2 and <= 17 && sources.ContainsKey("S0"));
        foreach (var pair in sources)
        {
            TaskJournal.ValidateId(pair.Key);
            string source = Text(sources, pair.Key);
            Require(source.Length is > 0 and <= 4096 && !source.Contains('\0'));
        }
        var environment = runtime == "chrix-linux" ? TaskGuest.Identity() : "host-fixture/windows-sqlite/v1";
        InitializeState(p, subject, s, runtime, environment, "prices-v1", "Check prices on the original order data", Number(p, "maxExecutions", 1, 64));
        s["dataBaseline"] = data;
        s["sources"] = sources.DeepClone();
    }

    static void InitializeState(JsonObject p, string subject, JsonObject s, string runtime, string environment,
        string check, string defaultGoal, int budget)
    {
        string goal = p["goal"]?.GetValue<string>() ?? defaultGoal;
        Require(goal.Length <= 256);
        s["taskId"] = Key(p, "taskId");
        s["owner"] = subject;
        s["leaseEpoch"] = 1;
        s["revision"] = 0;
        s["expires"] = Now + Number(p, "ttlSeconds", 1, 604800, 3600);
        s["remainingChecks"] = budget;
        s["runtime"] = runtime;
        s["environment"] = environment;
        s["checkRef"] = check;
        s["goal"] = goal;
        s["events"] = new JsonArray();
        s["artifacts"] = new JsonObject();
        s["trials"] = new JsonObject();
        s["status"] = "admitted";
    }

    internal static async Task<JsonObject> Execute(JsonElement request, string subject, CancellationToken stop)
    {
        var envelope = JsonNode.Parse(request.GetRawText())!.AsObject();
        Only(envelope, "method", "params");
        var method = Text(envelope, "method");
        var p = envelope["params"]?.AsObject() ?? throw new TaskFault("invalidRequest");
        var id = Key(p, "taskId");
        bool create = method is "task.run" or "task.exec";
        if (!create && !Directory.Exists(Path.Combine(Root, id))) throw new TaskFault("accessDenied");
        if (method == "task.output") return await Output(id, p, subject, stop);
        if (method == "task.observe") return await Observe(id, p, subject, stop);
        string key = Key(p, "requestId");
        string digest = TaskJournal.Digest(request);
        string execution = Id();
        CheckPlan? plan = null;
        CommandPlan? command = null;
        using var clock = CancellationTokenSource.CreateLinkedTokenSource(stop);
        using (var journal = await Lock(id, stop))
        {
            var s = journal.State;
            if (create && !s.ContainsKey("owner"))
            {
                if (method == "task.exec") command = PrepareCommand(p, s, subject, execution);
                else Initialize(p, subject, s);
            }
            else
            {
                Authorize(s, EffectAuthorizationSubject(method, subject, s));
                if (journal.Replay(subject, key, digest) is { } replay)
                {
                    if (replay["status"]?.ToString() == "executionUnknown" && Running.ContainsKey(replay["executionId"]!.ToString()))
                        replay["status"] = "running";
                    return replay;
                }
                Require(!create, "taskExists");
                CheckVersion(p, s);
                if (method == "task.cancel")
                {
                    Only(p, "taskId", "requestId", "leaseEpoch", "expectedRevision", "executionId");
                    var target = Key(p, "executionId");
                    Require(s["active"]?.ToString() == target, "changed");
                    if (!Running.TryGetValue(target, out var cancel)) throw new TaskFault("executionUnknown");
                    journal.Admit(subject, key, digest, execution);
                    cancel.Cancel();
                    Advance(s, "cancelRequested", target);
                    var receipt = Stamp(s, Object(new { status = "cancelRequested", executionId = target }));
                    journal.Complete(subject, key, receipt);
                    return receipt;
                }
                bool inFlight = s["active"] is { } a && Running.ContainsKey(a.ToString());
                Require(!journal.HasPending || (inFlight && method == "task.handover" && s["checkRef"]?.ToString() == "command-v1"),
                    inFlight ? "busy" : "executionUnknown");
                Require(s["revision"]!.GetValue<int>() < 512, "journalFull");
                Require(s["status"]!.ToString() != "released" || method is "artifact.take" or "task.handover", "released");
            }
            if (!create && method is not ("case.try" or "case.compare"))
                return Control(journal, s, p, method, subject, key, digest, execution);
            if (command == null)
            {
                Require(s["checkRef"]?.ToString() == "prices-v1", "caseNotFound");
                plan = Prepare(s, p, method, execution);
            }
            clock.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(s["expires"]!.GetValue<long>() - Now, 1, 300)));
            s["active"] = execution;
            s["status"] = "running";
            s["remainingChecks"] = s["remainingChecks"]!.GetValue<int>() - (plan?.Allowance ?? 1);
            Advance(s, "admitted", execution);
            journal.Admit(subject, key, digest, execution);
            if (!Running.TryAdd(execution, clock)) throw new TaskFault("executionUnknown");
            if (command != null) Progress[execution] = command.Progress;
        }
        try
        {
            // The lock is released during work so observations and cancellation overtake a slow guest.
            var run = plan != null ? await Evaluate(plan, clock.Token) : null;
            var commandResult = command != null ? await RunCommand(command, clock.Token) : null;
            using var journal = await Lock(id, CancellationToken.None);
            var s = journal.State;
            Require(s["active"]?.ToString() == execution, "executionUnknown");
            s.Remove("active");
            JsonObject response;
            if (commandResult != null)
            {
                response = commandResult;
                if (s["serviceSpecDigest"] != null) response["serviceSpecDigest"] = s["serviceSpecDigest"]!.DeepClone();
                if (response.Remove("retained", out var retained)) s["retained"] = retained;
                if (clock.IsCancellationRequested) response["status"] = "cancelled";
                s["lastExecution"] = execution;
                s["status"] = Text(response, "status");
                s["latest"] = response.DeepClone();
            }
            else
            {
                s["remainingChecks"] = s["remainingChecks"]!.GetValue<int>() + (plan!.Allowance - run!.Used);
                response = Record(s, plan, clock.IsCancellationRequested ? run with { Status = "cancelled" } : run);
            }
            Advance(s, Text(response, "status"), execution);
            Stamp(s, response);
            journal.Complete(subject, key, response);
            Authorize(s, subject);
            return response;
        }
        finally
        {
            Progress.TryRemove(execution, out _);
            Running.TryRemove(execution, out _);
        }
    }

    static JsonObject Control(TaskJournal journal, JsonObject s, JsonObject p, string method, string subject,
        string key, string digest, string execution)
    {
        JsonObject result;
        switch (method)
        {
            case "effect.request" or "effect.status" or "effect.decide" or "effect.send":
                return Upload(journal, s, p, method, subject, key, digest, execution);
            case "case.capture":
                Only(p, "taskId", "requestId", "leaseEpoch", "expectedRevision", "caseId", "executionId");
                var original = s["original"]?.AsObject() ?? throw new TaskFault("missingBaseline");
                Require(Text(original, "executionId") == Key(p, "executionId") && Text(original, "result") == "reproduced", "notReproduced");
                Require(s["caseId"] == null, "caseExists");
                s["caseId"] = Key(p, "caseId");
                result = Object(new { status = "captured", caseId = s["caseId"], beforeTrigger = s["dataBaseline"], afterTrigger = original, recovery = "rebuild" });
                break;
            case "task.handover":
                Only(p, "taskId", "requestId", "leaseEpoch", "expectedRevision", "nextTokenHash");
                string next = Text(p, "nextTokenHash");
                Require(next.Length == 64 && next.All(char.IsAsciiHexDigitLower) && next != subject);
                s["owner"] = next;
                s["leaseEpoch"] = s["leaseEpoch"]!.GetValue<int>() + 1;
                result = Object(new { status = "transferred" });
                break;
            case "artifact.take":
                Only(p, "taskId", "requestId", "leaseEpoch", "expectedRevision", "artifactId");
                string artifact = Key(p, "artifactId");
                var stored = s["artifacts"]![artifact]?.AsObject() ?? throw new TaskFault("artifactNotFound");
                Require(Hash(Text(stored, "content")) == Text(stored, "sha256"), "artifactChanged");
                result = Object(new { status = "taken", artifactId = artifact, artifact = stored, advance = false });
                break;
            case "task.release":
                Only(p, "taskId", "requestId", "leaseEpoch", "expectedRevision", "trialId");
                string? trial = p["trialId"] == null ? null : Key(p, "trialId");
                if (trial == null)
                {
                    s["status"] = "released";
                    s.Remove("sources");
                    s.Remove("retained");
                    if (s["checkRef"]?.ToString() == "command-v1") s.Remove("latest");
                    s["trials"] = new JsonObject();
                }
                else Require(s["trials"]!.AsObject().Remove(trial), "trialNotFound");
                result = Object(new { status = "released", trialId = trial });
                break;
            default: throw new TaskFault("unsupportedMethod");
        }
        Advance(s, method, execution);
        Stamp(s, result);
        // No external action occurs here. State and the completed response share one commit.
        journal.Commit(subject, key, digest, result);
        return result;
    }

    static async Task<JsonObject> Observe(string id, JsonObject p, string subject, CancellationToken stop)
    {
        Only(p, "taskId", "since", "maxBytes", "waitMs");
        int since = Number(p, "since", 0, int.MaxValue, 0);
        long until = Environment.TickCount64 + Number(p, "waitMs", 0, 30000, 0);
        int max = Number(p, "maxBytes", 1024, 65536, 16384);
        while (true)
        {
            using (var journal = await Lock(id, stop))
            {
                var s = journal.State;
                Authorize(s, subject);
                var rev = s["revision"]!.GetValue<int>();
                Require(since <= rev, "invalidCursor");
                if (since < rev || Environment.TickCount64 >= until)
                {
                    var recent = s["events"]!.AsArray();
                    bool gap = recent.Count > 0 && recent[0]!["revision"]!.GetValue<int>() > since + 1;
                    var changes = recent.Where(e => e!["revision"]!.GetValue<int>() > since).ToArray();
                    string status = s["active"] is { } active && !Running.ContainsKey(active.ToString()) ? "executionUnknown" : Text(s, "status");
                    string[] actions = status switch
                    {
                        "running" when s["checkRef"]?.ToString() == "command-v1" => ["task.observe", "task.output", "task.cancel", "task.handover"],
                        "running" => ["task.observe", "task.cancel"],
                        "executionUnknown" => ["task.observe"],
                        "released" when s["checkRef"]?.ToString() == "command-v1" => ["task.handover"],
                        "released" => ["artifact.take", "task.handover"],
                        _ when s["checkRef"]?.ToString() == "command-v1" => s["retained"] == null ? ["task.handover", "task.release"] : ["task.output", "task.handover", "task.release"],
                        _ => [..(s["caseId"] != null ? new[] { "case.try", "case.compare" } : s["original"]?["result"]?.ToString() == "reproduced" ? new[] { "case.capture" } : []), "task.handover", "task.release", "artifact.take"]
                    };
                    var view = Stamp(s, Object(new { status, nextCursor = rev, gap, checkRef = s["checkRef"], goal = s["goal"],
                        executionId = s["active"] ?? s["lastExecution"], caseId = s["caseId"], dataBaseline = s["dataBaseline"],
                        candidates = s["sources"]?.AsObject().Select(x => x.Key).Where(x => x != "S0").ToArray(),
                        latest = s["latest"], original = s["original"], actions, egress = "blocked", events = changes,
                        pendingEffects = s["effects"]?.AsObject().Where(e => e.Value?["state"]?.ToString() is "requested" or "approved" &&
                            e.Value?["leaseEpoch"]?.ToString() == s["leaseEpoch"]?.ToString()).Select(e => e.Key).ToArray(),
                        trialIds = s["trials"]!.AsObject().Select(x => x.Key).ToArray(), artifactIds = s["artifacts"]!.AsObject().Select(x => x.Key).ToArray() }));
                    if (s["active"] is { } live && Progress.TryGetValue(live.ToString(), out var buffer))
                        view["progress"] = buffer.Snapshot();
                    foreach (string field in new[] { "events", "latest", "original", "progress", "pendingEffects", "goal", "trialIds", "artifactIds", "candidates", "actions" })
                    {
                        if (JsonSerializer.SerializeToUtf8Bytes(view).Length <= max) break;
                        view.Remove(field);
                        view["truncated"] = true;
                        if (field == "events") view["gap"] = true;
                    }
                    return view;
                }
            }
            await Task.Delay(80, stop);
        }
    }
}
