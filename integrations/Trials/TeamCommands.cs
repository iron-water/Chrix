// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text.Json.Nodes;
using Chrix.Product.Tasks.Effects;
using Chrix.Tasks.Inputs;
using Starry;
using Starry.Store;
using StarryTasks;

namespace Chrix.Trials;

/// <summary>status / artifact-take / egress-request / release subcommands (all read the persisted report).</summary>
public static class TeamCommands
{
    public static async Task<(int ExitCode, JsonObject Result)> StatusAsync(TeamLayout layout, CancellationToken ct = default)
    {
        JsonObject report = ReportFile.Load(layout.ReportPath);
        var store = SnapshotStore.Open(layout.StoreDir);
        TeamBudgetSnapshot budget = TeamBudget.Open(layout.BudgetPath).Snapshot();
        RefName mainRef = new("main");
        string expectedGeneration = ReportFile.Str(Get(Get(report, "baseline"), "starryGeneration"));
        bool mainPresent = store.TryGetRef(mainRef, out GenerationId mainGeneration);
        bool mainMatches = mainPresent && string.Equals(mainGeneration.Value, expectedGeneration, StringComparison.Ordinal);
        var ledger = new TaskEvidenceLedger(store, layout.EvidenceDir);
        IReadOnlyList<TaskEvidenceRecord> records = ledger.Records();

        var trials = new JsonObject();
        foreach (string name in new[] { "A", "B", "C" })
        {
            JsonObject? trial = Obj(Get(report, "trials"), name);
            string scene = layout.TrialScene(name);
            trials[name] = new JsonObject
            {
                ["candidateGeneration"] = ReportFile.StrOrNull(Get(trial, "candidateGeneration")),
                ["candidateState"] = ReportFile.StrOrNull(Get(trial, "candidateState")),
                ["changedPaths"] = Get(trial, "changedPaths")?.DeepClone() ?? new JsonArray(),
                ["checkExitCode"] = Get(Get(trial, "check"), "exitCode") is null ? null : ReportFile.Int(Get(Get(trial, "check"), "exitCode")),
                ["stateUnchanged"] = ReportFile.Bool(Get(trial, "stateUnchanged")),
                ["keptForDiagnosis"] = ReportFile.Bool(Get(trial, "keptForDiagnosis")),
                ["sceneDir"] = scene,
                ["sceneExists"] = scene.Length > 0 && Directory.Exists(scene),
            };
        }

        // Lookup only: recomputes composition and reads stored evidence; never invokes a verifier.
        var advance = new JsonObject();
        try
        {
            TargetDefinition target = ledger.LoadTarget(mainRef, FixtureProject.DefinitionPath, TeamRunner.EnvironmentFromReport(report));
            GenerationId candA = new(ReportFile.Str(Get(Get(Get(report, "trials"), "A"), "candidateGeneration")));
            GenerationId candC = new(ReportFile.Str(Get(Get(Get(report, "trials"), "C"), "candidateGeneration")));
            AdvanceDecision decision = ledger.QueryAdvance(target, [candA, candC], ct);
            advance["allowed"] = decision.Allowed;
            advance["reason"] = decision.Reason;
            advance["composedGeneration"] = decision.ComposedGeneration?.Value;
            advance["composedState"] = decision.ComposedState?.Value;
            advance["evidenceRecordId"] = decision.Evidence?.RecordId;
            advance["conflicts"] = decision.Conflicts is null ? null : ReportFile.StringArray(decision.Conflicts);
        }
        catch (Exception e) when (e is TaskBindingException or IOException or InvalidDataException)
        {
            advance["allowed"] = false;
            advance["reason"] = e is TaskBindingException binding ? binding.Code : "unavailable";
            advance["message"] = e.Message;
        }

        var inputs = new TaskInputs(layout.InputsDir);
        var artifacts = new JsonObject();
        bool artifactsReadable = true;
        foreach (string name in TeamRunner.SelectedArtifacts)
        {
            JsonObject? artifact = Obj(Get(report, "artifacts"), name);
            string patchId = ReportFile.Str(Get(artifact, "patchId"));
            bool readable = false;
            try
            {
                PatchArtifact? patch = patchId.Length == 64 ? inputs.TryOpenPatch(patchId) : null;
                readable = patch is not null && string.Equals(patch.Id, patchId, StringComparison.Ordinal);
            }
            catch (InputException)
            {
                readable = false;
            }
            artifactsReadable &= readable;
            artifacts[name] = new JsonObject { ["patchId"] = patchId, ["readable"] = readable };
        }

        int ledgerEffects;
        using (var gate = new EgressGate(layout.EffectsDir, layout.TaskId))
        {
            JsonObject status = await gate.StatusAsync(ct).ConfigureAwait(false);
            ledgerEffects = EgressGate.EffectCount(status);
        }
        JsonArray requests = Get(Get(report, "egress"), "requests") as JsonArray ?? [];
        string lastDecision = requests.Count > 0 && requests[^1] is JsonObject last ? ReportFile.Str(Get(last, "decision")) : "";

        var result = new JsonObject
        {
            ["schema"] = "chrix.trials.team-status/1",
            ["taskId"] = layout.TaskId,
            ["status"] = ReportFile.Str(Get(report, "status")),
            ["failures"] = Get(report, "failures")?.DeepClone() ?? new JsonArray(),
            ["budget"] = budget.ToJson(),
            ["mainline"] = new JsonObject
            {
                ["ref"] = "main",
                ["generation"] = mainPresent ? mainGeneration.Value : null,
                ["expected"] = expectedGeneration,
                ["matches"] = mainMatches,
            },
            ["trials"] = trials,
            ["freshViewExists"] = Directory.Exists(layout.FreshDir),
            ["evidenceRecords"] = records.Count,
            ["advance"] = advance,
            ["egress"] = new JsonObject
            {
                ["requests"] = requests.Count,
                ["lastDecision"] = lastDecision.Length == 0 ? null : lastDecision,
                ["ledgerEffects"] = ledgerEffects,
            },
            ["artifacts"] = new JsonObject
            {
                ["selected"] = ReportFile.StringArray(TeamRunner.SelectedArtifacts),
                ["readable"] = artifactsReadable,
                ["patches"] = artifacts,
            },
            ["release"] = Get(report, "release")?.DeepClone(),
        };
        return (0, result);
    }

    public static async Task<(int ExitCode, JsonObject Result)> ArtifactTakeAsync(TeamLayout layout, string[] selected, CancellationToken ct = default)
    {
        JsonObject report = ReportFile.Load(layout.ReportPath);
        string[] delivered = ReportFile.ReadStringArray(Get(report, "selectedArtifacts"));
        string[] requested = selected.Select(s => s.Trim()).Where(s => s.Length > 0).Distinct(StringComparer.Ordinal).ToArray();
        if (requested.Length == 0)
            throw new TeamCliException("invalid-arguments", "--select needs at least one artifact name");
        foreach (string name in requested)
        {
            if (!delivered.Contains(name, StringComparer.Ordinal))
            {
                return (1, new JsonObject
                {
                    ["ok"] = false,
                    ["error"] = "artifact-not-selected",
                    ["message"] = $"trial '{name}' is not in the delivered artifact set [{string.Join(",", delivered)}]",
                });
            }
        }

        var inputs = new TaskInputs(layout.InputsDir);
        string baseDigest = ReportFile.Str(Get(Get(report, "baseline"), "inputDigest"));
        InputSnapshot baseSnapshot = inputs.TryOpenSnapshot(baseDigest)
            ?? throw new TeamCliException("baseline-missing", "baseline snapshot is missing from the input store: " + baseDigest);

        var artifacts = new JsonArray();
        foreach (string name in requested)
        {
            JsonObject? trial = Obj(Get(report, "trials"), name);
            string patchId = ReportFile.Str(Get(Get(trial, "patch"), "id"));
            PatchArtifact patch = (patchId.Length == 64 ? inputs.TryOpenPatch(patchId) : null)
                ?? throw new TeamCliException("artifact-missing", "patch artifact is missing from the input store: " + patchId);
            JsonObject readback = await TeamRunner.ReadArtifactAsync(inputs, baseSnapshot, patch, ct).ConfigureAwait(false);
            var item = new JsonObject { ["trial"] = name };
            foreach (KeyValuePair<string, JsonNode?> pair in readback.ToList())
                item[pair.Key] = pair.Value?.DeepClone();
            artifacts.Add(item);
        }

        JsonArray requests = Get(Get(report, "egress"), "requests") as JsonArray ?? [];
        string? egressDecision = requests.Count > 0 && requests[^1] is JsonObject last ? ReportFile.StrOrNull(Get(last, "decision")) : null;
        return (0, new JsonObject
        {
            ["schema"] = "chrix.trials.artifact-take/1",
            ["taskId"] = layout.TaskId,
            ["selected"] = ReportFile.StringArray(requested),
            ["artifacts"] = artifacts,
            ["egressDecision"] = egressDecision,
        });
    }

    public static async Task<(int ExitCode, JsonObject Result)> EgressRequestAsync(TeamLayout layout, string policy, string targetHost, CancellationToken ct = default)
    {
        if (policy != EgressGate.PolicyDeny && policy != EgressGate.PolicyMockLoopback)
            throw new TeamCliException("invalid-arguments", "--policy must be 'deny' or 'mock-loopback'");
        JsonObject report = ReportFile.Load(layout.ReportPath);
        byte[] bundle = TeamRunner.BuildReleaseBundleFromReport(report);
        string digest = EffectDigest.Of(bundle);
        string bundleDigest = ReportFile.Str(Get(Get(report, "egress"), "bundleDigest"));
        if (bundleDigest.Length > 0 && !string.Equals(bundleDigest, digest, StringComparison.Ordinal))
            throw new TeamCliException("bundle-mismatch", "rebuilt release bundle digest differs from the recorded bundle digest");

        string host = string.IsNullOrWhiteSpace(targetHost) ? "127.0.0.1" : targetHost.Trim();
        EgressDecision decision;
        int deliveries = 0;
        int ledgerEffects;
        if (policy == EgressGate.PolicyMockLoopback && EffectTarget.IsLoopbackHost(host))
        {
            await using var receiver = new LoopbackUploadReceiver("release-storage", "/upload");
            var request = new EgressRequest("release-storage", receiver.Host, receiver.Port, receiver.Path, digest, bundle.LongLength, bundle);
            using var gate = new EgressGate(layout.EffectsDir, layout.TaskId);
            decision = await gate.RequestAsync(request, policy, ct).ConfigureAwait(false);
            if (decision.EffectId is not null) deliveries = receiver.Deliveries(decision.EffectId);
            ledgerEffects = EgressGate.EffectCount(await gate.StatusAsync(ct).ConfigureAwait(false));
        }
        else
        {
            // deny: never touches the ledger; mock-loopback with a non-loopback host is refused before any socket.
            var request = new EgressRequest("release-storage", host, 9, "/upload", digest, bundle.LongLength, bundle);
            using var gate = new EgressGate(layout.EffectsDir, layout.TaskId);
            decision = await gate.RequestAsync(request, policy, ct).ConfigureAwait(false);
            ledgerEffects = EgressGate.EffectCount(await gate.StatusAsync(ct).ConfigureAwait(false));
        }

        JsonObject egress = Obj(report, "egress") ?? throw new TeamCliException("report-invalid", "report has no egress section");
        JsonArray requests = Get(egress, "requests") as JsonArray ?? [];
        if (Get(egress, "requests") is not JsonArray) egress["requests"] = requests;
        int seq = requests.Count + 1;
        requests.Add(TeamRunner.RequestJson(seq, decision));
        egress["ledgerEffects"] = ledgerEffects;
        ReportFile.Save(layout.ReportPath, report);

        return (0, new JsonObject
        {
            ["schema"] = "chrix.trials.egress-request/1",
            ["taskId"] = layout.TaskId,
            ["seq"] = seq,
            ["policy"] = decision.Policy,
            ["decision"] = decision.Decision,
            ["reason"] = decision.Reason,
            ["target"] = decision.Target,
            ["digest"] = decision.Digest,
            ["length"] = decision.Length,
            ["effectId"] = decision.EffectId,
            ["bytesSent"] = decision.BytesSent,
            ["receipt"] = decision.Receipt,
            ["error"] = decision.Error,
            ["deliveries"] = deliveries,
            ["ledgerEffects"] = ledgerEffects,
        });
    }

    public static Task<(int ExitCode, JsonObject Result)> ReleaseAsync(TeamLayout layout, CancellationToken ct = default)
    {
        JsonObject report = ReportFile.Load(layout.ReportPath);
        var store = SnapshotStore.Open(layout.StoreDir);
        var released = new JsonArray();
        foreach (string name in new[] { "A", "C" })
        {
            string scene = layout.TrialScene(name);
            if (Directory.Exists(scene)) DestroyWorkspace(store, scene, ct);
            released.Add(name);
        }
        var retained = new JsonArray();
        retained.Add("B");
        bool freshReleased = false;
        if (Directory.Exists(layout.FreshDir))
        {
            FileTree.Delete(layout.FreshDir);
            freshReleased = true;
        }

        string expected = ReportFile.Str(Get(Get(report, "baseline"), "starryGeneration"));
        bool mainPresent = store.TryGetRef(new RefName("main"), out GenerationId mainGeneration);
        bool mainUnchanged = mainPresent && string.Equals(mainGeneration.Value, expected, StringComparison.Ordinal);
        string bScene = layout.TrialScene("B");
        bool bSceneExists = Directory.Exists(bScene);
        string releasedAt = DateTimeOffset.UtcNow.ToString("O");

        var release = new JsonObject
        {
            ["released"] = released,
            ["freshViewReleased"] = freshReleased,
            ["retained"] = retained,
            ["releasedAt"] = releasedAt,
            ["mainGeneration"] = mainPresent ? mainGeneration.Value : null,
            ["mainUnchanged"] = mainUnchanged,
            ["bSceneExists"] = bSceneExists,
        };
        report["release"] = release.DeepClone();
        if (Obj(report, "mainline") is { } mainline) mainline["unchanged"] = mainUnchanged;
        ReportFile.Save(layout.ReportPath, report);

        return Task.FromResult<(int, JsonObject)>((0, new JsonObject
        {
            ["schema"] = "chrix.trials.release/1",
            ["taskId"] = layout.TaskId,
            ["released"] = ReportFile.StringArray(["A", "C"]),
            ["freshViewReleased"] = freshReleased,
            ["retained"] = ReportFile.StringArray(["B"]),
            ["releasedAt"] = releasedAt,
            ["mainGeneration"] = mainPresent ? mainGeneration.Value : null,
            ["mainUnchanged"] = mainUnchanged,
            ["bSceneExists"] = bSceneExists,
        }));
    }

    static void DestroyWorkspace(SnapshotStore store, string scene, CancellationToken ct)
    {
        try
        {
            using Workspace workspace = store.OpenWorkspace(scene);
            workspace.Destroy(ct);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            try { store.ForgetWorkspace(scene, ct); } catch (Exception forget) when (forget is not OperationCanceledException) { }
            FileTree.Delete(scene);
        }
        if (Directory.Exists(scene)) FileTree.Delete(scene);
    }

    static JsonNode? Get(JsonNode? node, string key) =>
        node is JsonObject obj && obj.TryGetPropertyValue(key, out JsonNode? value) ? value : null;

    static JsonObject? Obj(JsonNode? node, string key) => Get(node, key) as JsonObject;
}
