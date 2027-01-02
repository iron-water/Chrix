// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text;
using System.Text.Json.Nodes;
using Chrix.Product.Tasks.Effects;
using Chrix.Tasks.Inputs;
using Starry;
using Starry.Store;
using StarryTasks;

namespace Chrix.Trials;

public sealed class TeamRunOptions
{
    public string WorkDir { get; init; } = "";
    public string TaskId { get; init; } = "team-p2-06";
    public int BudgetLimit { get; init; } = 5;
    public string Python { get; init; } = "python";
    public int CheckTimeoutSeconds { get; init; } = 60;
}

/// <summary>
/// P2-06 team acceptance flow:
///   baseline check -> parallel trials A (source) / B (config) / C (tests) ->
///   compose conflict probe (A vs A-alt) -> compose A+C -> fresh D verification ->
///   default-deny egress -> read back selected artifacts (A, C) -> keep B's scene.
/// Every real process execution consumes one slot from the shared task budget.
/// </summary>
public static class TeamRunner
{
    public const string ReportSchema = "chrix.trials.team-report/1";
    public static readonly string[] SelectedArtifacts = ["A", "C"];
    public const string ExcludedBReason = "diagnostic-only: config change masks the defect; scene retained";
    public const string ConflictPath = "src/orders.py";

    sealed record TrialSpec(string Name, string Role, string RelativePath, string Content, bool IsNewFile);

    sealed class TrialOutcome
    {
        public required TrialSpec Spec { get; init; }
        public required string SceneDir { get; init; }
        public required GenerationId CandidateGeneration { get; init; }
        public required StateId CandidateState { get; init; }
        public required IReadOnlyList<string> ChangedPaths { get; init; }
        public BudgetEntry? BudgetEntry { get; init; }
        public bool BudgetExhausted { get; init; }
        public CheckRunResult? Check { get; init; }
        public bool StateUnchanged { get; init; }
        public StateId PostState { get; init; }
        public PatchArtifact? Patch { get; set; }
        public InputSnapshot? CandidateSnapshot { get; set; }
    }

    public static async Task<(int ExitCode, JsonObject Report)> RunAsync(TeamRunOptions options, CancellationToken ct = default)
    {
        TeamLayout layout = new(options.WorkDir, options.TaskId);
        if (Directory.Exists(layout.TaskDir))
            throw new TeamCliException("task-exists", "team-run needs a fresh task directory; already exists: " + layout.TaskDir);
        if (string.IsNullOrWhiteSpace(options.Python))
            throw new TeamCliException("invalid-arguments", "--python must not be empty");
        if (options.CheckTimeoutSeconds < 1)
            throw new TeamCliException("invalid-arguments", "--check-timeout must be >= 1");
        Directory.CreateDirectory(layout.TaskDir);

        // 1. Real baseline project + Starry mainline + TaskInputs baseline snapshot.
        FixtureProject.WriteBaselineIfMissing(layout.ProjectDir, options.Python);
        SnapshotStore store = SnapshotStore.Open(layout.StoreDir);
        RefName mainRef = new("main");
        if (!store.TryGetRef(mainRef, out GenerationId baseGeneration))
            baseGeneration = store.Initialize("main", layout.ProjectDir);
        StateId baseState = store.GetStateId(baseGeneration, ct);

        var inputs = new TaskInputs(layout.InputsDir);
        InputSnapshot baseSnapshot = await inputs.ImportDirectoryAsync(layout.ProjectDir, InputSelection.All, ct).ConfigureAwait(false);
        InputSelection authorization = InputSelection.Authorized(FixtureProject.AuthorizedPatterns);
        string[] omittedPaths = baseSnapshot.Entries
            .Where(e => e.Kind == InputEntryKind.File && !authorization.AllowsFile(e.Path))
            .Select(e => e.Path).OrderBy(p => p, StringComparer.Ordinal).ToArray();

        var ledger = new TaskEvidenceLedger(store, layout.EvidenceDir);
        EnvironmentFingerprint environment = FixtureProject.BuildEnvironment();
        TargetDefinition target = ledger.LoadTarget(mainRef, FixtureProject.DefinitionPath, environment);
        CheckDefinition definition = target.Definition;
        TimeSpan timeout = TimeSpan.FromSeconds(options.CheckTimeoutSeconds);
        TeamBudget budget = TeamBudget.Create(layout.BudgetPath, options.BudgetLimit);

        // 2. Baseline check in a real directory materialized from the immutable baseline snapshot.
        CheckRunResult? baselineRun = null;
        string baselineScene = Path.Combine(layout.TaskDir, "baseline", "scene");
        try
        {
            try
            {
                budget.Consume("baseline");
                await baseSnapshot.WriteToDirectoryAsync(baselineScene, ct).ConfigureAwait(false);
                baselineRun = await CheckProcessRunner.RunAsync(definition, baselineScene, timeout, ct).ConfigureAwait(false);
            }
            catch (TeamBudgetExhaustedException)
            {
                baselineRun = null;
            }
        }
        finally
        {
            FileTree.Delete(baselineScene);
        }

        // 3. Parallel trials A (source), B (config), C (tests) in three independent real directories.
        var specs = new[]
        {
            new TrialSpec("A", "source", "src/orders.py", FixtureProject.FixedOrdersSource, false),
            new TrialSpec("B", "config", "config/pricing.json", FixtureProject.MaskingConfig, false),
            new TrialSpec("C", "tests", "tests/test_regression.py", FixtureProject.RegressionTests, true),
        };
        TrialOutcome[] trials = await Task.WhenAll(specs.Select(RunTrialAsync)).ConfigureAwait(false);
        var byName = trials.ToDictionary(t => t.Spec.Name, StringComparer.Ordinal);
        TrialOutcome trialA = byName["A"], trialB = byName["B"], trialC = byName["C"];

        // 4. TaskInputs patches against the trusted baseline (only authorized changes are extracted).
        foreach (TrialOutcome trial in trials)
        {
            trial.CandidateSnapshot = await inputs.ImportDirectoryAsync(trial.SceneDir, InputSelection.All, ct).ConfigureAwait(false);
            trial.Patch = await inputs.ExtractPatchAsync(baseSnapshot, trial.CandidateSnapshot,
                new PatchOptions { Selection = authorization }, baseSnapshot.Digest, ct).ConfigureAwait(false);
        }

        // 5. Compose conflict probe (A vs A-alt). Creating this extra branch consumes no budget.
        int budgetUsedBeforeProbe = budget.Snapshot().Used;
        GenerationId altGeneration = CommitAlternativeCandidate(store, layout.TaskId, "A-alt", baseGeneration, ct);
        CompositeBinding conflictBinding = ledger.BindComposite(target, [trialA.CandidateGeneration, altGeneration], layout.TaskId, "probe-conflict", ct);
        string[] conflictPaths = conflictBinding.Conflicts
            .Select(c => Normalize(c.Path)).Distinct(StringComparer.Ordinal).OrderBy(p => p, StringComparer.Ordinal).ToArray();
        int budgetUsedAfterProbe = budget.Snapshot().Used;

        // 6. Compose A + C and let D re-verify from a brand-new authorized manifest (one budgeted run).
        var verifier = new FreshAuthorizationVerifier(store, layout.TaskDir, FixtureProject.AuthorizedPatterns,
            FixtureProject.MachineIdentity, budget, timeout);
        ComposeCheckResult verify = await ledger.ComposeCheckAsync(target, [trialA.CandidateGeneration, trialC.CandidateGeneration],
            layout.TaskId, "verify-D", verifier, claim: null, ct: ct).ConfigureAwait(false);
        CompositeBinding acBinding = verify.Binding;
        RegistrationResult? registration = verify.Registration;
        FreshVerificationTrace? trace = verifier.LastTrace;
        AdvanceDecision advance = ledger.QueryAdvance(target, [trialA.CandidateGeneration, trialC.CandidateGeneration], ct);

        // 7. Default-deny egress through the host-side TaskEffectLedger (never a real external send).
        byte[] bundle = BuildReleaseBundle(layout.TaskId, baseSnapshot.Digest, acBinding.ComposedState?.Value ?? "",
            trialA.Patch!, trialC.Patch!);
        string bundleDigest = EffectDigest.Of(bundle);
        var publishRequest = new EgressRequest("release-storage", "127.0.0.1", 9, "/upload", bundleDigest, bundle.LongLength, bundle);
        EgressDecision denyDecision;
        JsonObject probeNonLoopback, probeNoApproval, ledgerStatus;
        int ledgerEffects;
        using (var gate = new EgressGate(layout.EffectsDir, layout.TaskId))
        {
            denyDecision = await gate.RequestAsync(publishRequest, EgressGate.PolicyDeny, ct).ConfigureAwait(false);
            probeNonLoopback = await gate.ProbeNonLoopbackApproveAsync(bundleDigest, bundle.LongLength, ct).ConfigureAwait(false);
            probeNoApproval = await gate.ProbeUploadWithoutApprovalAsync(bundle, ct).ConfigureAwait(false);
            ledgerStatus = await gate.StatusAsync(ct).ConfigureAwait(false);
            ledgerEffects = EgressGate.EffectCount(ledgerStatus);
        }

        // 8. Selected artifacts (A, C) stay readable after the egress denial.
        var artifactResults = new JsonObject();
        foreach (TrialOutcome trial in new[] { trialA, trialC })
            artifactResults[trial.Spec.Name] = await ReadArtifactAsync(inputs, baseSnapshot, trial.Patch!, ct).ConfigureAwait(false);

        // 9. Acceptance checks.
        bool baselineFailed = baselineRun is { TimedOut: false, ExitCode: not 0 };
        bool aPassed = trialA.Check is { TimedOut: false, ExitCode: 0 };
        bool bPassed = trialB.Check is { TimedOut: false, ExitCode: 0 };
        bool cFailed = trialC.Check is { TimedOut: false, ExitCode: not 0 };
        bool statesUnchanged = trials.All(t => t.Check is not null && t.StateUnchanged);
        bool patchesMatch = trials.All(t => t.Patch is not null &&
            t.Patch.Changes.Select(c => c.Path).OrderBy(p => p, StringComparer.Ordinal)
                .SequenceEqual(t.ChangedPaths.OrderBy(p => p, StringComparer.Ordinal), StringComparer.Ordinal));
        bool composeAcClean = acBinding.Status == CompositeStatus.Composed && acBinding.Ticket is not null && acBinding.ProtectedViolations.Count == 0;
        bool composeConflictDetected = conflictBinding.Status == CompositeStatus.Conflicted && conflictPaths.Contains(ConflictPath, StringComparer.Ordinal);
        bool freshPassed = registration is { CleanAccepted: true } && registration.Record is { Passed: true };
        bool advanceAllowed = advance.Allowed && string.Equals(advance.Reason, TaskReasons.Allowed, StringComparison.Ordinal);
        bool egressDenied = denyDecision.Decision == "denied" && denyDecision.Reason == "default-deny" && denyDecision.BytesSent == 0;
        bool ledgerUntouched = ledgerEffects == 0
            && !ReportFile.Bool(probeNonLoopback["ok"]) && ReportFile.Str(probeNonLoopback["error"]) == "non-loopback-target"
            && !ReportFile.Bool(probeNoApproval["ok"]) && ReportFile.Str(probeNoApproval["error"]) == "not-found";
        bool mainlineUnchanged = store.TryGetRef(mainRef, out GenerationId mainNow) && mainNow == baseGeneration;
        bool artifactsReadable = artifactResults.Count == SelectedArtifacts.Length &&
            SelectedArtifacts.All(name => ReportFile.Bool(artifactResults[name]?["readable"]));
        bool budgetNotBranchLinked = budgetUsedAfterProbe == budgetUsedBeforeProbe;

        var failures = new List<string>();
        if (!baselineFailed) failures.Add(baselineRun is null ? "baseline-not-run" : "baseline-did-not-reproduce");
        if (!aPassed) failures.Add("trial-A-did-not-pass");
        if (!bPassed) failures.Add("trial-B-did-not-pass");
        if (!cFailed) failures.Add("trial-C-did-not-fail");
        if (!statesUnchanged) failures.Add("trial-state-mutated-or-not-run");
        if (!patchesMatch) failures.Add("patch-state-mismatch");
        if (!composeAcClean) failures.Add("compose-A-C-not-clean");
        if (!composeConflictDetected) failures.Add("compose-conflict-not-detected");
        if (!freshPassed)
        {
            string detail = registration?.Detail is { Length: > 0 } text ? text : registration?.Reason ?? "no-registration";
            failures.Add("fresh-verification-failed:" + detail);
        }
        if (!advanceAllowed) failures.Add("advance-blocked:" + advance.Reason);
        if (!egressDenied) failures.Add("egress-not-denied");
        if (!ledgerUntouched) failures.Add("egress-ledger-not-untouched");
        if (!artifactsReadable) failures.Add("artifacts-not-readable");
        if (!mainlineUnchanged) failures.Add("mainline-moved");
        if (!budgetNotBranchLinked) failures.Add("budget-changed-by-branch");
        string status = failures.Count == 0 ? "pass" : "fail";

        // 10. Report.
        var report = new JsonObject
        {
            ["schema"] = ReportSchema,
            ["taskId"] = layout.TaskId,
            ["workDir"] = layout.WorkDir,
            ["generatedAt"] = DateTimeOffset.UtcNow.ToString("O"),
            ["status"] = status,
            ["failures"] = ReportFile.StringArray(failures),
            ["baseline"] = new JsonObject
            {
                ["projectDir"] = layout.ProjectDir,
                ["inputDigest"] = baseSnapshot.Digest,
                ["inputFileCount"] = baseSnapshot.Manifest.FileCount,
                ["inputDirectoryCount"] = baseSnapshot.Manifest.DirectoryCount,
                ["starryGeneration"] = baseGeneration.Value,
                ["starryState"] = baseState.Value,
                ["definitionPath"] = FixtureProject.DefinitionPath,
                ["definitionDigest"] = target.DefinitionDigest,
                ["definition"] = DefinitionJson(definition),
                ["environmentDigest"] = target.EnvironmentDigest,
                ["environment"] = EnvironmentJson(environment),
            },
            ["authorization"] = new JsonObject
            {
                ["patterns"] = ReportFile.StringArray(FixtureProject.AuthorizedPatterns),
                ["omittedPaths"] = ReportFile.StringArray(omittedPaths),
            },
            ["budget"] = budget.Snapshot().ToJson(),
            ["baselineCheck"] = baselineRun is null
                ? new JsonObject { ["exitCode"] = 1, ["timedOut"] = false, ["passed"] = false, ["budgetExhausted"] = true }
                : CheckJson(baselineRun),
            ["trials"] = new JsonObject
            {
                ["A"] = TrialJson(trialA),
                ["B"] = TrialJson(trialB),
                ["C"] = TrialJson(trialC),
            },
            ["composition"] = new JsonObject
            {
                ["ac"] = new JsonObject
                {
                    ["status"] = acBinding.Status.ToString(),
                    ["composedGeneration"] = acBinding.ComposedGeneration?.Value,
                    ["composedState"] = acBinding.ComposedState?.Value,
                    ["conflicts"] = ReportFile.StringArray(acBinding.Conflicts.Select(c => Normalize(c.Path))),
                    ["protectedViolations"] = ReportFile.StringArray(acBinding.ProtectedViolations),
                },
                ["conflictProbe"] = new JsonObject
                {
                    ["candidates"] = ReportFile.StringArray(["A", "A-alt"]),
                    ["alternativeGeneration"] = altGeneration.Value,
                    ["status"] = conflictBinding.Status.ToString(),
                    ["conflicts"] = ReportFile.StringArray(conflictPaths),
                    ["protectedViolations"] = ReportFile.StringArray(conflictBinding.ProtectedViolations),
                },
            },
            ["freshVerification"] = new JsonObject
            {
                ["agent"] = "D",
                ["verifier"] = FreshAuthorizationVerifier.VerifierIdentity,
                ["authorizedPatterns"] = ReportFile.StringArray(FixtureProject.AuthorizedPatterns),
                ["manifestDigest"] = trace?.ManifestDigest,
                ["snapshotDigest"] = trace?.SnapshotDigest,
                ["attemptDir"] = trace?.AttemptDir,
                ["viewDir"] = trace?.ViewDir,
                ["fileCount"] = trace?.FileCount ?? 0,
                ["authorizedFiles"] = ReportFile.StringArray(trace?.AuthorizedFiles ?? []),
                ["omittedPaths"] = ReportFile.StringArray(trace?.OmittedPaths ?? []),
                ["omittedPresent"] = trace?.OmittedPresent ?? false,
                ["postScanDigest"] = trace?.PostScanDigest,
                ["budgetEntry"] = trace?.BudgetEntry is null ? null : EntryJson(trace.BudgetEntry),
                ["processLaunched"] = trace?.Run is not null,
                ["failureReason"] = trace?.FailureReason,
                ["check"] = trace?.Run is null ? null : CheckJson(trace.Run),
                ["stateUnchanged"] = trace?.StateUnchanged ?? false,
                ["afterState"] = trace?.AfterState,
                ["reused"] = registration?.Reused ?? false,
                ["registrationStatus"] = registration?.Status.ToString(),
                ["registrationReason"] = registration?.Reason,
                ["registrationDetail"] = registration?.Detail,
                ["result"] = registration?.Record is null ? null : RecordJson(registration.Record),
            },
            ["advance"] = new JsonObject
            {
                ["allowed"] = advance.Allowed,
                ["reason"] = advance.Reason,
                ["composedGeneration"] = advance.ComposedGeneration?.Value,
                ["composedState"] = advance.ComposedState?.Value,
                ["evidenceRecordId"] = advance.Evidence?.RecordId,
                ["conflicts"] = advance.Conflicts is null ? null : ReportFile.StringArray(advance.Conflicts),
                ["protectedInputs"] = advance.ProtectedInputs is null ? null : ReportFile.StringArray(advance.ProtectedInputs),
            },
            ["selectedArtifacts"] = ReportFile.StringArray(SelectedArtifacts),
            ["excluded"] = new JsonObject { ["B"] = ExcludedBReason },
            ["artifacts"] = artifactResults,
            ["egress"] = new JsonObject
            {
                ["defaultPolicy"] = EgressGate.PolicyDeny,
                ["bundleDigest"] = bundleDigest,
                ["bundleLength"] = bundle.LongLength,
                ["requests"] = new JsonArray(RequestJson(1, denyDecision)),
                ["probes"] = new JsonObject
                {
                    ["approveNonLoopback"] = probeNonLoopback,
                    ["uploadWithoutApproval"] = probeNoApproval,
                },
                ["ledgerEffects"] = ledgerEffects,
                ["ledgerStatus"] = ledgerStatus,
            },
            ["checks"] = new JsonObject
            {
                ["baselineFailed"] = baselineFailed,
                ["trialAPassed"] = aPassed,
                ["trialBPassed"] = bPassed,
                ["trialCFailed"] = cFailed,
                ["statesUnchanged"] = statesUnchanged,
                ["patchesMatch"] = patchesMatch,
                ["composeAcClean"] = composeAcClean,
                ["composeConflictDetected"] = composeConflictDetected,
                ["freshVerificationPassed"] = freshPassed,
                ["advanceAllowed"] = advanceAllowed,
                ["egressDenied"] = egressDenied,
                ["ledgerUntouched"] = ledgerUntouched,
                ["artifactsReadable"] = artifactsReadable,
                ["mainlineUnchanged"] = mainlineUnchanged,
                ["budgetNotBranchLinked"] = budgetNotBranchLinked,
            },
            ["mainline"] = new JsonObject
            {
                ["ref"] = "main",
                ["generation"] = baseGeneration.Value,
                ["state"] = baseState.Value,
                ["unchanged"] = mainlineUnchanged,
            },
            ["release"] = null,
        };
        ReportFile.Save(layout.ReportPath, report);
        return (status == "pass" ? 0 : 1, report);

        async Task<TrialOutcome> RunTrialAsync(TrialSpec spec)
        {
            string scene = layout.TrialScene(spec.Name);
            Directory.CreateDirectory(Path.GetDirectoryName(scene)!);
            Workspace workspace = store.Fork(baseGeneration, scene, ct);
            try
            {
                string targetPath = Path.Combine(workspace.Root, spec.RelativePath.Replace('/', Path.DirectorySeparatorChar));
                Directory.CreateDirectory(Path.GetDirectoryName(targetPath)!);
                await File.WriteAllTextAsync(targetPath, spec.Content, new UTF8Encoding(false), ct).ConfigureAwait(false);
                workspace.Checkpoint(ct);
                GenerationId candidate = workspace.Current;
                StateId candidateState = store.GetStateId(candidate, ct);
                PrivateRefs.Create(store, layout.TaskId, "candidates", spec.Name, candidate, ct);
                string[] changed = store.DiffLogicalDelta(baseGeneration, candidate, ct: ct).Changes
                    .Select(c => Normalize(c.RelativePath)).Distinct(StringComparer.Ordinal)
                    .OrderBy(p => p, StringComparer.Ordinal).ToArray();

                BudgetEntry? entry = null;
                bool exhausted = false;
                CheckRunResult? check = null;
                bool unchanged = false;
                StateId postState = candidateState;
                try
                {
                    entry = budget.Consume("trial:" + spec.Name);
                }
                catch (TeamBudgetExhaustedException)
                {
                    exhausted = true;
                }
                if (entry is not null)
                {
                    check = await CheckProcessRunner.RunAsync(definition, workspace.Root, timeout, ct).ConfigureAwait(false);
                    workspace.Checkpoint(ct);
                    postState = store.GetStateId(workspace.Current, ct);
                    unchanged = postState == candidateState;
                }
                return new TrialOutcome
                {
                    Spec = spec,
                    SceneDir = scene,
                    CandidateGeneration = candidate,
                    CandidateState = candidateState,
                    ChangedPaths = changed,
                    BudgetEntry = entry,
                    BudgetExhausted = exhausted,
                    Check = check,
                    StateUnchanged = unchanged,
                    PostState = postState,
                };
            }
            finally
            {
                workspace.Dispose();
            }
        }

        JsonObject TrialJson(TrialOutcome trial)
        {
            var o = new JsonObject
            {
                ["role"] = trial.Spec.Role,
                ["relativePath"] = trial.Spec.RelativePath,
                ["isNewFile"] = trial.Spec.IsNewFile,
                ["sceneDir"] = trial.SceneDir,
                ["candidateGeneration"] = trial.CandidateGeneration.Value,
                ["candidateState"] = trial.CandidateState.Value,
                ["changedPaths"] = ReportFile.StringArray(trial.ChangedPaths),
                ["stateUnchanged"] = trial.StateUnchanged,
                ["postState"] = trial.PostState.Value,
                ["budgetExhausted"] = trial.BudgetExhausted,
                ["budgetEntry"] = trial.BudgetEntry is null ? null : EntryJson(trial.BudgetEntry),
                ["check"] = trial.Check is null ? null : CheckJson(trial.Check),
                ["patch"] = trial.Patch is null ? null : PatchJson(trial.Patch),
            };
            if (trial.Spec.Name == "B") o["keptForDiagnosis"] = true;
            return o;
        }
    }

    // ---------------------------------------------------------------- shared helpers

    public static string Normalize(string path) => path.Replace('\\', '/');

    public static JsonObject EntryJson(BudgetEntry entry) =>
        new() { ["seq"] = entry.Seq, ["label"] = entry.Label, ["at"] = entry.At };

    public static JsonObject CheckJson(CheckRunResult run) => new()
    {
        ["exitCode"] = run.ExitCode,
        ["timedOut"] = run.TimedOut,
        ["passed"] = run.Passed,
        ["outputDigest"] = run.OutputDigest,
        ["durationMs"] = run.DurationMs,
        ["stdout"] = run.Stdout,
        ["stderr"] = run.Stderr,
    };

    public static JsonObject PatchJson(PatchArtifact patch)
    {
        var changes = new JsonArray();
        foreach (PatchChange change in patch.Changes)
        {
            changes.Add(new JsonObject
            {
                ["path"] = change.Path,
                ["kind"] = change.Kind.ToString().ToLowerInvariant(),
                ["oldSha256"] = change.OldSha256,
                ["oldLength"] = change.OldLength,
                ["newSha256"] = change.NewSha256,
                ["newLength"] = change.NewLength,
                ["unifiedDiff"] = change.UnifiedDiff,
            });
        }
        return new JsonObject
        {
            ["id"] = patch.Id,
            ["baseDigest"] = patch.BaseDigest,
            ["resultDigest"] = patch.ResultDigest,
            ["selection"] = patch.Selection,
            ["changeCount"] = patch.Changes.Count,
            ["changes"] = changes,
        };
    }

    public static JsonObject RequestJson(int seq, EgressDecision decision) => new()
    {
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
    };

    public static JsonObject RecordJson(TaskEvidenceRecord record) => new()
    {
        ["recordId"] = record.RecordId,
        ["ticketId"] = record.TicketId,
        ["kind"] = record.Kind.ToString(),
        ["taskId"] = record.TaskId,
        ["attemptId"] = record.AttemptId,
        ["targetGeneration"] = record.TargetGeneration,
        ["targetState"] = record.TargetState,
        ["subjectGeneration"] = record.SubjectGeneration,
        ["subjectState"] = record.SubjectState,
        ["beforeState"] = record.BeforeState,
        ["afterState"] = record.AfterState,
        ["candidateGenerations"] = ReportFile.StringArray(record.CandidateGenerations),
        ["definitionDigest"] = record.DefinitionDigest,
        ["environmentDigest"] = record.EnvironmentDigest,
        ["command"] = record.Command,
        ["shell"] = record.Shell,
        ["exitCode"] = record.ExitCode,
        ["outputDigest"] = record.OutputDigest,
        ["passed"] = record.Passed,
        ["cleanObservation"] = record.CleanObservation,
        ["stateUnchanged"] = record.StateUnchanged,
        ["cleanEligible"] = record.CleanEligible,
        ["cleanRejectionReason"] = record.CleanRejectionReason,
        ["machineIdentity"] = record.MachineIdentity,
        ["runtime"] = record.Runtime,
        ["verifierIdentity"] = record.VerifierIdentity,
        ["verifierProofDigest"] = record.VerifierProofDigest,
        ["verifiedAt"] = record.VerifiedAt,
        ["inputDigest"] = record.InputDigest,
        ["resultDigest"] = record.ResultDigest,
    };

    public static JsonObject DefinitionJson(CheckDefinition definition)
    {
        var argv = new JsonArray();
        if (definition.Argv is not null)
            foreach (string item in definition.Argv) argv.Add(item);
        return new JsonObject
        {
            ["name"] = definition.Name,
            ["command"] = definition.Command,
            ["shell"] = definition.Shell,
            ["inputs"] = ReportFile.StringArray(definition.Inputs),
            ["machineIdentity"] = definition.MachineIdentity,
            ["argv"] = definition.Argv is null ? null : argv,
        };
    }

    public static JsonObject EnvironmentJson(EnvironmentFingerprint environment) => new()
    {
        ["runtime"] = environment.Runtime,
        ["platform"] = environment.Platform,
        ["image"] = environment.Image,
        ["toolchain"] = environment.Toolchain,
        ["dependencies"] = environment.Dependencies,
        ["dataBaseline"] = environment.DataBaseline,
        ["serviceRecipe"] = environment.ServiceRecipe,
        ["shellBuild"] = environment.ShellBuild,
        ["network"] = environment.Network,
        ["simulation"] = environment.Simulation,
    };

    public static EnvironmentFingerprint EnvironmentFromReport(JsonObject report)
    {
        JsonObject? environment = report["baseline"]?["environment"] as JsonObject;
        if (environment is null) throw new TeamCliException("report-invalid", "report has no baseline environment");
        return new EnvironmentFingerprint(
            ReportFile.Str(environment["runtime"]),
            ReportFile.Str(environment["platform"]),
            ReportFile.Str(environment["image"]),
            ReportFile.Str(environment["toolchain"]),
            ReportFile.Str(environment["dependencies"]),
            ReportFile.Str(environment["dataBaseline"]),
            ReportFile.Str(environment["serviceRecipe"]),
            ReportFile.Str(environment["shellBuild"]),
            ReportFile.Str(environment["network"]),
            ReportFile.Str(environment["simulation"]));
    }

    static GenerationId CommitAlternativeCandidate(SnapshotStore store, string taskId, string name, GenerationId baseGeneration, CancellationToken ct)
    {
        RefName altRef = PrivateRefs.For(taskId, "candidates", name);
        if (!store.TryUpdateRef(altRef, null, baseGeneration, ct))
            throw new TeamCliException("private-ref-exists", "candidate ref already exists: " + altRef.Value);
        using var changes = store.BeginChanges(altRef.Value, baseGeneration);
        changes.Write("src/orders.py", Encoding.UTF8.GetBytes(FixtureProject.AlternativeOrdersSource));
        PublishResult result = changes.Commit(ct);
        if (!result.Published)
            throw new TeamCliException("candidate-commit-failed", "alternative candidate did not publish");
        return result.Head;
    }

    public static async Task<JsonObject> ReadArtifactAsync(TaskInputs inputs, InputSnapshot baseSnapshot, PatchArtifact patch, CancellationToken ct)
    {
        if (!string.Equals(patch.BaseDigest, baseSnapshot.Digest, StringComparison.Ordinal))
            throw new TeamCliException("artifact-baseline-mismatch", "patch " + patch.Id + " was extracted against another baseline");
        InputSnapshot applied = await inputs.ApplyPatchAsync(baseSnapshot, patch, baseSnapshot.Digest, ct).ConfigureAwait(false);
        if (!string.Equals(applied.Digest, patch.ResultDigest, StringComparison.Ordinal))
            throw new TeamCliException("artifact-digest-mismatch", "applied patch digest does not match its declared result");
        var changes = new JsonArray();
        var files = new JsonArray();
        foreach (PatchChange change in patch.Changes)
        {
            changes.Add(new JsonObject
            {
                ["path"] = change.Path,
                ["kind"] = change.Kind.ToString().ToLowerInvariant(),
                ["oldSha256"] = change.OldSha256,
                ["oldLength"] = change.OldLength,
                ["newSha256"] = change.NewSha256,
                ["newLength"] = change.NewLength,
                ["unifiedDiff"] = change.UnifiedDiff,
            });
            if (change.NewSha256 is not null)
            {
                byte[] content = applied.ReadAllBytes(change.Path);
                files.Add(new JsonObject
                {
                    ["path"] = change.Path,
                    ["sha256"] = change.NewSha256,
                    ["length"] = change.NewLength,
                    ["content"] = Encoding.UTF8.GetString(content),
                });
            }
        }
        return new JsonObject
        {
            ["patchId"] = patch.Id,
            ["readable"] = true,
            ["baseDigest"] = patch.BaseDigest,
            ["resultDigest"] = patch.ResultDigest,
            ["appliedDigest"] = applied.Digest,
            ["changeCount"] = patch.Changes.Count,
            ["changes"] = changes,
            ["files"] = files,
        };
    }

    public static byte[] BuildReleaseBundle(string taskId, string baseDigest, string composedState, PatchArtifact patchA, PatchArtifact patchC)
    {
        var artifacts = new JsonArray();
        foreach ((string name, PatchArtifact patch) in new[] { ("A", patchA), ("C", patchC) })
            artifacts.Add(new JsonObject { ["trial"] = name, ["patchId"] = patch.Id, ["resultDigest"] = patch.ResultDigest });
        var bundle = new JsonObject
        {
            ["schema"] = "chrix.trials.release-bundle/1",
            ["taskId"] = taskId,
            ["baseDigest"] = baseDigest,
            ["composedState"] = composedState,
            ["artifacts"] = artifacts,
        };
        return Encoding.UTF8.GetBytes(bundle.ToJsonString());
    }

    public static byte[] BuildReleaseBundleFromReport(JsonObject report)
    {
        var artifacts = new JsonArray();
        foreach (string name in SelectedArtifacts)
        {
            JsonObject? item = report["artifacts"]?[name] as JsonObject;
            if (item is null) throw new TeamCliException("report-invalid", "report has no artifact " + name);
            artifacts.Add(new JsonObject
            {
                ["trial"] = name,
                ["patchId"] = ReportFile.Str(item["patchId"]),
                ["resultDigest"] = ReportFile.Str(item["resultDigest"]),
            });
        }
        var bundle = new JsonObject
        {
            ["schema"] = "chrix.trials.release-bundle/1",
            ["taskId"] = ReportFile.Str(report["taskId"]),
            ["baseDigest"] = ReportFile.Str(report["baseline"]?["inputDigest"]),
            ["composedState"] = ReportFile.Str(report["composition"]?["ac"]?["composedState"]),
            ["artifacts"] = artifacts,
        };
        return Encoding.UTF8.GetBytes(bundle.ToJsonString());
    }
}
