// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text.Json.Nodes;
using Starry.Store;
using StarryTasks;

namespace Chrix.Trials.Tests;

/// <summary>End-to-end P2-06 team acceptance: real directories, real processes, real budget, real evidence.</summary>
internal static class TeamFlowTests
{
    static readonly string[] CheckNames =
    [
        "baselineFailed", "trialAPassed", "trialBPassed", "trialCFailed", "statesUnchanged", "patchesMatch",
        "composeAcClean", "composeConflictDetected", "freshVerificationPassed", "advanceAllowed", "egressDenied",
        "ledgerUntouched", "artifactsReadable", "mainlineUnchanged", "budgetNotBranchLinked",
    ];

    public static void Register()
    {
        Program.Add("team-run-full-flow-passes", TeamRunFullFlowPasses);
        Program.Add("team-run-budget-limit-refuses-d-verification", BudgetLimitRefusesVerification);
        Program.Add("second-task-and-release-isolation", SecondTaskAndReleaseIsolation);
        Program.Add("team-run-rejects-existing-task", RejectsExistingTask);
        Program.Add("egress-request-mock-loopback-is-local-only", EgressRequestMockLoopback);
        Program.Add("cli-usage-errors", UsageErrors);
        Program.Add("cli-subprocess-end-to-end", CliSubprocessEndToEnd);
    }

    static async Task<CliResult> RunTeamAsync(string work, string task, params string[] extra)
    {
        var args = new List<string> { "team-run", "--work", work, "--task", task };
        args.AddRange(extra);
        return await Cli.InProcAsync([.. args]);
    }

    static void AssertAllChecksPass(JsonObject report)
    {
        JsonObject checks = J.Obj(report, "checks") ?? throw new TestFailureException("report has no checks section");
        foreach (string name in CheckNames)
            Assert.True(J.Bool(J.Get(checks, name)), "check '" + name + "' should be true");
    }

    static async Task TeamRunFullFlowPasses()
    {
        using var tmp = new TempDir("chrix-trials-team-full");
        string work = Path.Combine(tmp.Path, "work");
        var run = await RunTeamAsync(work, "team-p2-06");
        Assert.Equal(0, run.ExitCode, "team-run exit code (stderr: " + run.Stderr + ")");
        JsonObject report = run.Json;
        Assert.Equal("chrix.trials.team-report/1", J.Str(report["schema"]), "report schema");
        Assert.Equal("team-p2-06", J.Str(report["taskId"]), "report task id");
        Assert.Equal("pass", J.Str(report["status"]), "report status");
        Assert.Equal(0, J.Strings(report["failures"]).Length, "report has no failures");
        AssertAllChecksPass(report);

        // ---- baseline / definition / environment
        JsonObject baseline = J.Obj(report, "baseline")!;
        string baseState = J.Str(baseline["starryState"]);
        string baseGeneration = J.Str(baseline["starryGeneration"]);
        Assert.Equal(64, J.Str(baseline["inputDigest"]).Length, "baseline input digest");
        Assert.Equal(8, J.Int(baseline["inputFileCount"]), "baseline file count");
        Assert.Equal(6, J.Int(baseline["inputDirectoryCount"]), "baseline directory count");
        JsonObject definition = J.Obj(baseline, "definition")!;
        Assert.Equal("orders-check", J.Str(definition["name"]), "definition name");
        Assert.Equal("argv", J.Str(definition["shell"]), "definition shell");
        Assert.Equal("python -B checks/run_check.py", J.Str(definition["command"]), "definition command");
        Assert.SequenceEqual(["checks/**", "data/**"], J.Strings(definition["inputs"]), "protected inputs");
        Assert.SequenceEqual(["python", "-B", "checks/run_check.py"], J.Strings(definition["argv"]), "definition argv");
        JsonObject environment = J.Obj(baseline, "environment")!;
        Assert.Equal("host", J.Str(environment["runtime"]), "environment runtime");
        Assert.Equal(FixtureProject.HostPlatform(), J.Str(environment["platform"]), "environment platform");
        Assert.Equal("D0", J.Str(environment["dataBaseline"]), "environment data baseline");
        Assert.Equal("deny", J.Str(environment["network"]), "environment network");
        Assert.Equal(64, J.Str(baseline["environmentDigest"]).Length, "environment digest");

        // ---- authorization view excludes private/**
        JsonObject authorization = J.Obj(report, "authorization")!;
        Assert.SequenceEqual(FixtureProject.AuthorizedPatterns, J.Strings(authorization["patterns"]), "authorized patterns");
        Assert.SequenceEqual(["private/notes.txt"], J.Strings(authorization["omittedPaths"]), "omitted paths");

        // ---- budget: 5 real executions, fixed by the task, not by branch count
        JsonObject budget = J.Obj(report, "budget")!;
        Assert.Equal(5, J.Int(budget["limit"]), "budget limit");
        Assert.Equal(5, J.Int(budget["used"]), "budget used");
        Assert.Equal(0, J.Int(budget["remaining"]), "budget remaining");
        JsonArray entries = J.Arr(budget["entries"])!;
        Assert.Equal(5, entries.Count, "budget entry count");
        Assert.SequenceEqual([1, 2, 3, 4, 5], entries.Select(e => J.Int(J.Get(e, "seq"))), "budget sequence");
        Assert.Equal("baseline", J.Str(J.Get(entries[0], "label")), "first budget entry");
        Assert.Equal("verify:D", J.Str(J.Get(entries[4], "label")), "last budget entry");
        Assert.SequenceEqual(["trial:A", "trial:B", "trial:C"],
            entries.Skip(1).Take(3).Select(e => J.Str(J.Get(e, "label"))).OrderBy(l => l, StringComparer.Ordinal), "parallel trial entries");

        // ---- baseline check reproduces the defect
        JsonObject baselineCheck = J.Obj(report, "baselineCheck")!;
        Assert.Equal(1, J.Int(baselineCheck["exitCode"]), "baseline exit code");
        Assert.True(!J.Bool(baselineCheck["passed"]), "baseline check must fail");
        Assert.True(!J.Bool(baselineCheck["timedOut"]), "baseline must not time out");
        Assert.Contains("FAIL test_orders.py::test_sample_orders", J.Str(baselineCheck["stdout"]), "baseline failure output");

        // ---- trials A / B / C
        JsonObject trials = J.Obj(report, "trials")!;
        JsonObject tA = J.Obj(trials, "A")!, tB = J.Obj(trials, "B")!, tC = J.Obj(trials, "C")!;
        Assert.Equal("source", J.Str(tA["role"]), "A role");
        Assert.Equal("config", J.Str(tB["role"]), "B role");
        Assert.Equal("tests", J.Str(tC["role"]), "C role");
        Assert.Equal(0, J.Int(J.Get(tA["check"], "exitCode")), "A passes");
        Assert.Equal(0, J.Int(J.Get(tB["check"], "exitCode")), "B passes by masking the defect");
        Assert.Equal(1, J.Int(J.Get(tC["check"], "exitCode")), "C fails before the source fix");
        Assert.Contains("FAIL test_regression.py::test_missing_discount_treated_as_zero",
            J.Str(J.Get(tC["check"], "stdout")), "C regression failure output");
        foreach (JsonObject trial in new[] { tA, tB, tC })
        {
            Assert.True(J.Bool(trial["stateUnchanged"]), "trial state unchanged");
            Assert.True(!J.Bool(trial["budgetExhausted"]), "trial not budget exhausted");
        }
        Assert.SequenceEqual(["src/orders.py"], J.Strings(tA["changedPaths"]), "A changed paths");
        Assert.SequenceEqual(["config/pricing.json"], J.Strings(tB["changedPaths"]), "B changed paths");
        Assert.SequenceEqual(["tests/test_regression.py"], J.Strings(tC["changedPaths"]), "C changed paths");
        Assert.True(J.Bool(tB["keptForDiagnosis"]), "B is retained for diagnosis");
        Assert.True(tA["keptForDiagnosis"] is null, "A is not marked kept");

        JsonNode? patchA = J.Get(tA, "patch"), patchB = J.Get(tB, "patch"), patchC = J.Get(tC, "patch");
        Assert.Equal(64, J.Str(J.Get(patchA, "id")).Length, "A patch id");
        Assert.Equal(J.Str(baseline["inputDigest"]), J.Str(J.Get(patchA, "baseDigest")), "A patch base digest");
        JsonArray aChanges = J.Arr(J.Get(patchA, "changes"))!;
        Assert.Equal(1, aChanges.Count, "A has one change");
        Assert.True(J.Get(aChanges[0], "unifiedDiff") is not null, "A patch carries a unified diff");
        Assert.Equal("src/orders.py", J.Str(J.Get(aChanges[0], "path")), "A change path");
        Assert.Equal("modified", J.Str(J.Get(aChanges[0], "kind")), "A change kind");
        Assert.Contains("-        mode = _pricing_config().get", J.Str(J.Get(aChanges[0], "unifiedDiff")), "A diff removes config lookup");
        Assert.Contains("+        discount = 0", J.Str(J.Get(aChanges[0], "unifiedDiff")), "A diff fixes null discount");
        JsonArray bChanges = J.Arr(J.Get(patchB, "changes"))!;
        Assert.Equal("config/pricing.json", J.Str(J.Get(bChanges[0], "path")), "B change path");
        JsonArray cChanges = J.Arr(J.Get(patchC, "changes"))!;
        Assert.Equal("tests/test_regression.py", J.Str(J.Get(cChanges[0], "path")), "C change path");
        Assert.Equal("added", J.Str(J.Get(cChanges[0], "kind")), "C change kind");

        string stateA = J.Str(tA["candidateState"]), stateB = J.Str(tB["candidateState"]), stateC = J.Str(tC["candidateState"]);
        Assert.Equal(4, new[] { baseState, stateA, stateB, stateC }.Distinct(StringComparer.Ordinal).Count(), "candidate states are distinct");
        string genA = J.Str(tA["candidateGeneration"]), genC = J.Str(tC["candidateGeneration"]);

        // ---- composition: A+C clean, A vs A-alt conflict
        JsonObject composition = J.Obj(report, "composition")!;
        JsonObject ac = J.Obj(composition, "ac")!;
        Assert.Equal("Composed", J.Str(ac["status"]), "A+C composed");
        Assert.Equal(0, J.Strings(ac["conflicts"]).Length, "A+C has no conflicts");
        Assert.Equal(0, J.Strings(ac["protectedViolations"]).Length, "A+C touched no protected input");
        Assert.Equal(64, J.Str(ac["composedState"]).Length, "composed state");
        Assert.True(!string.IsNullOrEmpty(J.Str(ac["composedGeneration"])), "composed generation");
        Assert.True(J.Str(ac["composedState"]) != stateA && J.Str(ac["composedState"]) != stateC, "composed state differs from candidates");
        JsonObject probe = J.Obj(composition, "conflictProbe")!;
        Assert.Equal("Conflicted", J.Str(probe["status"]), "A vs A-alt conflicts");
        Assert.SequenceEqual(["src/orders.py"], J.Strings(probe["conflicts"]), "conflict path");
        Assert.SequenceEqual(["A", "A-alt"], J.Strings(probe["candidates"]), "conflict probe candidates");
        Assert.Equal(5, J.Int(budget["used"]), "branch creation did not consume budget");

        // ---- fresh D verification from a brand-new authorized manifest
        JsonObject fv = J.Obj(report, "freshVerification")!;
        Assert.Equal("D", J.Str(fv["agent"]), "D agent");
        Assert.Equal("chrix-trials-fresh-verifier-v1", J.Str(fv["verifier"]), "verifier identity");
        Assert.SequenceEqual(FixtureProject.AuthorizedPatterns, J.Strings(fv["authorizedPatterns"]), "D authorized patterns");
        Assert.Equal("RecordedClean", J.Str(fv["registrationStatus"]), "registration status");
        Assert.Equal("Allowed", J.Str(fv["registrationReason"]), "registration reason");
        Assert.True(!J.Bool(fv["reused"]), "D ran the check, it did not reuse evidence");
        Assert.True(J.Bool(fv["processLaunched"]), "D really launched the check process");
        Assert.True(J.Bool(fv["stateUnchanged"]), "D state unchanged after check");
        Assert.True(!J.Bool(fv["omittedPresent"]), "no unauthorized path materialized");
        Assert.Equal(8, J.Int(fv["fileCount"]), "fresh authorized file count");
        Assert.Equal(64, J.Str(fv["manifestDigest"]).Length, "fresh manifest digest");
        Assert.Equal(J.Str(fv["manifestDigest"]), J.Str(fv["snapshotDigest"]), "fresh manifest == imported snapshot");
        Assert.Equal(J.Str(fv["snapshotDigest"]), J.Str(fv["postScanDigest"]), "post-run scan digest unchanged");
        Assert.SequenceEqual(["private/", "private/notes.txt"], J.Strings(fv["omittedPaths"]), "omitted paths");
        string[] authorizedFiles = J.Strings(fv["authorizedFiles"]);
        Assert.True(authorizedFiles.Contains("tests/test_regression.py"), "composed view has C's new tests");
        Assert.True(authorizedFiles.Contains("src/orders.py"), "composed view has A's source");
        Assert.True(!authorizedFiles.Contains("private/notes.txt"), "private note excluded from fresh view");

        JsonObject record = J.Obj(fv, "result")!;
        Assert.Equal("Composite", J.Str(record["kind"]), "record kind");
        Assert.True(J.Bool(record["passed"]), "record passed");
        Assert.Equal(0, J.Int(record["exitCode"]), "record exit code");
        Assert.True(J.Bool(record["cleanEligible"]), "record clean eligible");
        Assert.True(J.Bool(record["stateUnchanged"]), "record state unchanged");
        Assert.Equal("chrix-trials-fresh-verifier-v1", J.Str(record["verifierIdentity"]), "record verifier");
        Assert.Equal(64, J.Str(record["verifierProofDigest"]).Length, "record proof digest");
        Assert.Equal(J.Str(ac["composedState"]), J.Str(record["subjectState"]), "record subject state == composed state");
        Assert.Equal(2, J.Strings(record["candidateGenerations"]).Length, "record binds both candidates");
        Assert.True(J.Strings(record["candidateGenerations"]).Contains(genA), "record candidate A");
        Assert.True(J.Strings(record["candidateGenerations"]).Contains(genC), "record candidate C");
        Assert.Equal(J.Str(J.Get(fv["check"], "outputDigest")), J.Str(record["outputDigest"]), "record output digest matches D's real run");
        Assert.Contains("RESULT total=4 pass=4 fail=0", J.Str(J.Get(fv["check"], "stdout")), "D check ran A+C tests");

        string viewDir = J.Str(fv["viewDir"]);
        Assert.True(Directory.Exists(viewDir), "fresh D directory exists");
        Assert.True(File.Exists(Path.Combine(viewDir, "tests", "test_regression.py")), "fresh D view has C's test");
        Assert.True(File.Exists(Path.Combine(viewDir, "src", "orders.py")), "fresh D view has A's source");
        Assert.Contains("discount = 0", File.ReadAllText(Path.Combine(viewDir, "src", "orders.py")), "fresh D view has fixed source");
        Assert.True(!File.Exists(Path.Combine(viewDir, "private", "notes.txt")), "fresh D view has no private file");
        Assert.True(!Directory.Exists(Path.Combine(viewDir, "private")), "fresh D view has no private directory");

        // ---- evidence ledger: one composite record, advance allowed
        JsonObject advance = J.Obj(report, "advance")!;
        Assert.True(J.Bool(advance["allowed"]), "advance allowed");
        Assert.Equal("Allowed", J.Str(advance["reason"]), "advance reason");
        Assert.Equal(J.Str(record["recordId"]), J.Str(advance["evidenceRecordId"]), "advance cites the composite record");
        Assert.Equal(J.Str(ac["composedState"]), J.Str(advance["composedState"]), "advance composed state");
        string taskDir = Path.Combine(work, "tasks", "team-p2-06");
        string[] recordFiles = Directory.GetFiles(Path.Combine(taskDir, "evidence", "records"), "*.json");
        Assert.Equal(1, recordFiles.Length, "exactly one evidence record on disk");
        Assert.Equal(J.Str(record["recordId"]) + ".json", Path.GetFileName(recordFiles[0]), "record file name");

        // ---- egress: default deny, ledger untouched, local probes only
        JsonObject egress = J.Obj(report, "egress")!;
        Assert.Equal("deny", J.Str(egress["defaultPolicy"]), "egress default policy");
        JsonArray requests = J.Arr(egress["requests"])!;
        Assert.Equal(1, requests.Count, "one egress request");
        JsonObject firstRequest = requests[0]!.AsObject();
        Assert.Equal("denied", J.Str(firstRequest["decision"]), "egress denied");
        Assert.Equal("default-deny", J.Str(firstRequest["reason"]), "egress deny reason");
        Assert.Equal(0, J.Int(firstRequest["bytesSent"]), "egress bytes sent");
        Assert.True(firstRequest["effectId"] is null, "egress created no effect");
        JsonObject probes = J.Obj(egress, "probes")!;
        Assert.True(!J.Bool(J.Get(probes, "approveNonLoopback")!["ok"]), "non-loopback probe refused");
        Assert.Equal("non-loopback-target", J.Str(J.Get(J.Get(probes, "approveNonLoopback"), "error")), "non-loopback probe error");
        Assert.True(!J.Bool(J.Get(probes, "uploadWithoutApproval")!["ok"]), "no-approval probe refused");
        Assert.Equal("not-found", J.Str(J.Get(J.Get(probes, "uploadWithoutApproval"), "error")), "no-approval probe error");
        Assert.Equal(0, J.Int(egress["ledgerEffects"]), "effect ledger untouched");
        Assert.Equal(71, J.Str(egress["bundleDigest"]).Length, "bundle digest is sha256:<64 hex>");
        Assert.True(J.Str(egress["bundleDigest"]).StartsWith("sha256:", StringComparison.Ordinal), "bundle digest prefix");

        // ---- selected artifacts (A, C) readable; B not selected
        Assert.SequenceEqual(["A", "C"], J.Strings(report["selectedArtifacts"]), "selected artifacts");
        Assert.True(J.Str(J.Get(J.Obj(report, "excluded"), "B")).Length > 0, "B exclusion is documented");
        JsonObject artifacts = J.Obj(report, "artifacts")!;
        JsonObject artA = J.Obj(artifacts, "A")!, artC = J.Obj(artifacts, "C")!;
        Assert.True(J.Bool(artA["readable"]) && J.Bool(artC["readable"]), "selected artifacts readable");
        Assert.Equal(J.Str(J.Get(patchA, "resultDigest")), J.Str(artA["resultDigest"]), "A result digest matches patch");
        Assert.Equal(J.Str(artA["resultDigest"]), J.Str(artA["appliedDigest"]), "A patch applied to baseline equals its result");
        Assert.Equal(J.Str(J.Get(patchC, "resultDigest")), J.Str(artC["appliedDigest"]), "C patch applied to baseline equals its result");
        Assert.Contains("discount = 0", J.Str(J.Get(J.Arr(artA["files"])![0], "content")), "A artifact content readable");
        Assert.Contains("test_missing_discount_treated_as_zero", J.Str(J.Get(J.Arr(artC["files"])![0], "content")), "C artifact content readable");

        // ---- real directories / state on disk
        string sceneA = Path.Combine(taskDir, "trials", "A", "scene");
        string sceneB = Path.Combine(taskDir, "trials", "B", "scene");
        string sceneC = Path.Combine(taskDir, "trials", "C", "scene");
        Assert.True(Directory.Exists(sceneA) && Directory.Exists(sceneB) && Directory.Exists(sceneC), "trial scenes exist on disk");
        Assert.Contains("discount = 0", File.ReadAllText(Path.Combine(sceneA, "src", "orders.py")), "A scene has fixed source");
        Assert.True(!File.Exists(Path.Combine(sceneA, "tests", "test_regression.py")), "A scene has no C test");
        Assert.Contains("\"zero\"", File.ReadAllText(Path.Combine(sceneB, "config", "pricing.json")), "B scene keeps masking config");
        Assert.True(File.Exists(Path.Combine(sceneC, "tests", "test_regression.py")), "C scene has regression test");
        Assert.Contains("empty_discount", File.ReadAllText(Path.Combine(sceneC, "config", "pricing.json")), "C scene keeps baseline config");
        Assert.Equal(0, Directory.GetDirectories(work, "__pycache__", SearchOption.AllDirectories).Length, "no python cache directories");

        var store = SnapshotStore.Open(Path.Combine(work, "store"));
        Assert.Equal(baseGeneration, store.GetRef(new RefName("main")).Value, "mainline ref stays at baseline");
        JsonObject mainline = J.Obj(report, "mainline")!;
        Assert.True(J.Bool(mainline["unchanged"]), "report mainline unchanged");
        Assert.Equal(baseGeneration, J.Str(mainline["generation"]), "report mainline generation");

        // ---- status
        var status = await Cli.InProcAsync("status", "--work", work, "--task", "team-p2-06");
        Assert.Equal(0, status.ExitCode, "status exit code");
        JsonObject s = status.Json;
        Assert.Equal("pass", J.Str(s["status"]), "status value");
        Assert.True(J.Bool(J.Get(J.Get(s, "mainline"), "matches")), "status mainline matches");
        Assert.Equal(5, J.Int(J.Get(J.Get(s, "budget"), "used")), "status budget used");
        Assert.Equal(1, J.Int(s["evidenceRecords"]), "status evidence records");
        Assert.True(J.Bool(J.Get(J.Get(s, "advance"), "allowed")), "status advance allowed");
        Assert.Equal("Allowed", J.Str(J.Get(J.Get(s, "advance"), "reason")), "status advance reason");
        Assert.Equal(J.Str(record["recordId"]), J.Str(J.Get(J.Get(s, "advance"), "evidenceRecordId")), "status cites record");
        JsonNode? statusTrials = J.Get(s, "trials");
        Assert.True(J.Bool(J.Get(J.Get(statusTrials, "A"), "sceneExists")), "status A scene exists");
        Assert.True(J.Bool(J.Get(J.Get(statusTrials, "B"), "sceneExists")), "status B scene exists");
        Assert.True(J.Bool(J.Get(J.Get(statusTrials, "C"), "sceneExists")), "status C scene exists");
        Assert.True(J.Bool(J.Get(J.Get(statusTrials, "B"), "keptForDiagnosis")), "status B kept for diagnosis");
        Assert.Equal(1, J.Int(J.Get(J.Get(statusTrials, "C"), "checkExitCode")), "status C exit code");
        Assert.True(J.Bool(s["freshViewExists"]), "status fresh view exists");
        Assert.Equal(0, J.Int(J.Get(J.Get(s, "egress"), "ledgerEffects")), "status egress ledger zero");
        Assert.Equal("denied", J.Str(J.Get(J.Get(s, "egress"), "lastDecision")), "status last egress decision");
        Assert.True(J.Bool(J.Get(J.Get(s, "artifacts"), "readable")), "status artifacts readable");
        Assert.True(s["release"] is null, "status release is null before release");

        // ---- artifact-take (after egress denial, selected artifacts remain readable)
        var take = await Cli.InProcAsync("artifact-take", "--work", work, "--task", "team-p2-06", "--select", "A,C");
        Assert.Equal(0, take.ExitCode, "artifact-take exit code");
        Assert.SequenceEqual(["A", "C"], J.Strings(take.Json["selected"]), "artifact-take selected");
        Assert.Equal("denied", J.Str(take.Json["egressDecision"]), "artifact-take reports egress denial");
        JsonArray taken = J.Arr(take.Json["artifacts"])!;
        Assert.Equal(2, taken.Count, "two artifacts taken");
        JsonObject takenA = (JsonObject)taken[0]!, takenC = (JsonObject)taken[1]!;
        Assert.Equal("A", J.Str(takenA["trial"]), "first artifact A");
        Assert.Equal("C", J.Str(takenC["trial"]), "second artifact C");
        Assert.Equal(J.Str(J.Get(patchA, "id")), J.Str(takenA["patchId"]), "taken A patch id");
        Assert.Equal(J.Str(artA["resultDigest"]), J.Str(takenA["resultDigest"]), "taken A result digest");
        Assert.Equal(J.Str(takenA["resultDigest"]), J.Str(takenA["appliedDigest"]), "taken A applied digest");
        Assert.Contains("discount = 0", J.Str(J.Get(J.Arr(takenA["files"])![0], "content")), "taken A content");
        Assert.Contains("test_missing_discount_treated_as_zero", J.Str(J.Get(J.Arr(takenC["files"])![0], "content")), "taken C content");

        var takeB = await Cli.InProcAsync("artifact-take", "--work", work, "--task", "team-p2-06", "--select", "B");
        Assert.Equal(1, takeB.ExitCode, "taking B is refused");
        Assert.Equal("artifact-not-selected", J.Str(takeB.Json["error"]), "take B error");
        var takeAB = await Cli.InProcAsync("artifact-take", "--work", work, "--task", "team-p2-06", "--select", "A,B");
        Assert.Equal(1, takeAB.ExitCode, "taking A,B is refused");
        Assert.Equal("artifact-not-selected", J.Str(takeAB.Json["error"]), "take A,B error");

        // ---- explicit default-deny request appends a denial and keeps the ledger at zero
        var deny = await Cli.InProcAsync("egress-request", "--work", work, "--task", "team-p2-06", "--policy", "deny");
        Assert.Equal(0, deny.ExitCode, "egress-request exit code");
        Assert.Equal("denied", J.Str(deny.Json["decision"]), "egress-request denied");
        Assert.Equal("default-deny", J.Str(deny.Json["reason"]), "egress-request reason");
        Assert.Equal(2, J.Int(deny.Json["seq"]), "egress-request seq");
        Assert.Equal(0, J.Int(deny.Json["ledgerEffects"]), "egress-request ledger untouched");

        // ---- release: A/C and fresh view go away, B's scene stays, mainline stays
        var release = await Cli.InProcAsync("release", "--work", work, "--task", "team-p2-06");
        Assert.Equal(0, release.ExitCode, "release exit code");
        Assert.SequenceEqual(["A", "C"], J.Strings(release.Json["released"]), "released trials");
        Assert.True(J.Bool(release.Json["freshViewReleased"]), "fresh view released");
        Assert.SequenceEqual(["B"], J.Strings(release.Json["retained"]), "retained trial");
        Assert.True(J.Bool(release.Json["mainUnchanged"]), "release reports mainline unchanged");
        Assert.True(J.Bool(release.Json["bSceneExists"]), "release reports B scene exists");
        Assert.True(!Directory.Exists(sceneA), "A scene removed after release");
        Assert.True(!Directory.Exists(sceneC), "C scene removed after release");
        Assert.True(Directory.Exists(sceneB), "B scene retained after release");
        Assert.Contains("\"zero\"", File.ReadAllText(Path.Combine(sceneB, "config", "pricing.json")), "B scene still holds masking config");
        Assert.True(!Directory.Exists(Path.Combine(taskDir, "fresh")), "fresh D directory removed after release");
        Assert.Equal(baseGeneration, SnapshotStore.Open(Path.Combine(work, "store")).GetRef(new RefName("main")).Value, "mainline untouched by release");

        var statusAfter = await Cli.InProcAsync("status", "--work", work, "--task", "team-p2-06");
        Assert.Equal(0, statusAfter.ExitCode, "status after release exit code");
        Assert.Equal("pass", J.Str(statusAfter.Json["status"]), "status after release still pass");
        Assert.True(J.Bool(J.Get(J.Get(statusAfter.Json, "mainline"), "matches")), "mainline matches after release");
        Assert.True(J.Bool(J.Get(J.Get(statusAfter.Json, "advance"), "allowed")), "advance allowed after release");
        Assert.Equal(1, J.Int(statusAfter.Json["evidenceRecords"]), "evidence persists after release");
        Assert.True(!J.Bool(J.Get(J.Get(J.Get(statusAfter.Json, "trials"), "A"), "sceneExists")), "status A scene gone");
        Assert.True(J.Bool(J.Get(J.Get(J.Get(statusAfter.Json, "trials"), "B"), "sceneExists")), "status B scene kept");
        Assert.True(!J.Bool(statusAfter.Json["freshViewExists"]), "status fresh view gone");
        Assert.True(statusAfter.Json["release"] is not null, "status reports release record");
        Assert.True(J.Bool(J.Get(statusAfter.Json["release"], "mainUnchanged")), "status release mainUnchanged");

        var takeAfterRelease = await Cli.InProcAsync("artifact-take", "--work", work, "--task", "team-p2-06", "--select", "A,C");
        Assert.Equal(0, takeAfterRelease.ExitCode, "artifact-take still works after release and egress denial");
        Assert.Equal(2, J.Arr(takeAfterRelease.Json["artifacts"])!.Count, "still two artifacts");

        JsonObject reportOnDisk = ReportFile.Load(Path.Combine(taskDir, "report.json"));
        Assert.Equal("pass", J.Str(reportOnDisk["status"]), "report on disk status");
        Assert.Equal(2, J.Arr(J.Get(J.Obj(reportOnDisk, "egress"), "requests"))!.Count, "report on disk has 2 egress requests");
        Assert.True(J.Bool(J.Get(J.Obj(reportOnDisk, "release"), "mainUnchanged")), "report on disk release record");
    }

    static async Task BudgetLimitRefusesVerification()
    {
        using var tmp = new TempDir("chrix-trials-team-budget4");
        string work = Path.Combine(tmp.Path, "work");
        var run = await RunTeamAsync(work, "team-p2-06", "--budget", "4");
        Assert.Equal(1, run.ExitCode, "team-run exit code with budget 4");
        JsonObject report = run.Json;
        Assert.Equal("fail", J.Str(report["status"]), "status fail");
        string[] failures = J.Strings(report["failures"]);
        Assert.True(failures.Contains("fresh-verification-failed:budget-exhausted"), "failure mentions budget: " + string.Join("|", failures));
        Assert.True(failures.Contains("advance-blocked:MissingCompositeEvidence"), "advance blocked: " + string.Join("|", failures));

        JsonObject budget = J.Obj(report, "budget")!;
        Assert.Equal(4, J.Int(budget["limit"]), "budget limit");
        Assert.Equal(4, J.Int(budget["used"]), "budget used");
        Assert.Equal(0, J.Int(budget["remaining"]), "budget remaining");
        string[] labels = J.Arr(budget["entries"])!.Select(e => J.Str(J.Get(e, "label"))).ToArray();
        Assert.Equal(4, labels.Length, "budget entry count");
        Assert.Equal("baseline", labels[0], "first budget entry baseline");
        Assert.SequenceEqual(["trial:A", "trial:B", "trial:C"], labels.Skip(1).OrderBy(l => l, StringComparer.Ordinal), "only baseline and trials consumed budget");
        Assert.True(!labels.Contains("verify:D"), "verify:D did not consume budget");

        JsonObject trials = J.Obj(report, "trials")!;
        Assert.Equal(0, J.Int(J.Get(J.Get(J.Get(trials, "A"), "check"), "exitCode")), "A ran and passed");
        Assert.Equal(0, J.Int(J.Get(J.Get(J.Get(trials, "B"), "check"), "exitCode")), "B ran and passed");
        Assert.Equal(1, J.Int(J.Get(J.Get(J.Get(trials, "C"), "check"), "exitCode")), "C ran and failed");
        foreach (string name in new[] { "A", "B", "C" })
            Assert.True(J.Bool(J.Get(J.Get(trials, name), "stateUnchanged")), name + " state unchanged");

        JsonObject fv = J.Obj(report, "freshVerification")!;
        Assert.True(!J.Bool(fv["processLaunched"]), "D process was not launched");
        Assert.Equal("Rejected", J.Str(fv["registrationStatus"]), "registration status");
        Assert.Equal("VerificationUnverifiable", J.Str(fv["registrationReason"]), "registration reason");
        Assert.Equal("budget-exhausted", J.Str(fv["registrationDetail"]), "registration detail");
        Assert.Equal("budget-exhausted", J.Str(fv["failureReason"]), "failure reason");
        Assert.True(fv["result"] is null, "no evidence record");
        Assert.True(fv["check"] is null, "no check result");
        Assert.True(fv["budgetEntry"] is null, "no budget entry for D");
        Assert.Equal(64, J.Str(fv["manifestDigest"]).Length, "fresh manifest was still built");
        Assert.Equal(J.Str(fv["manifestDigest"]), J.Str(fv["snapshotDigest"]), "fresh manifest imported");

        JsonObject checks = J.Obj(report, "checks")!;
        Assert.True(J.Bool(checks["freshVerificationPassed"]) == false, "fresh verification check false");
        Assert.True(J.Bool(checks["advanceAllowed"]) == false, "advance check false");
        Assert.True(J.Bool(checks["baselineFailed"]), "baseline reproduced");
        Assert.True(J.Bool(checks["composeAcClean"]), "A+C still composed");
        Assert.True(J.Bool(checks["composeConflictDetected"]), "conflict probe still detected");
        Assert.True(J.Bool(checks["egressDenied"]), "egress still denied");
        Assert.True(J.Bool(checks["artifactsReadable"]), "artifacts still readable");
        Assert.True(J.Bool(checks["budgetNotBranchLinked"]), "budget still not branch linked");

        JsonObject advance = J.Obj(report, "advance")!;
        Assert.True(!J.Bool(advance["allowed"]), "advance not allowed");
        Assert.Equal("MissingCompositeEvidence", J.Str(advance["reason"]), "advance blocked reason");
        Assert.True(advance["evidenceRecordId"] is null, "advance cites no evidence");

        var status = await Cli.InProcAsync("status", "--work", work, "--task", "team-p2-06");
        Assert.Equal(0, status.ExitCode, "status exit code");
        Assert.Equal("fail", J.Str(status.Json["status"]), "status fail");
        Assert.Equal(0, J.Int(status.Json["evidenceRecords"]), "no evidence records");
        Assert.True(!J.Bool(J.Get(J.Get(status.Json, "advance"), "allowed")), "status advance not allowed");
        Assert.Equal("MissingCompositeEvidence", J.Str(J.Get(J.Get(status.Json, "advance"), "reason")), "status advance reason");
        Assert.Equal(4, J.Int(J.Get(J.Get(status.Json, "budget"), "used")), "status budget used");
        Assert.True(J.Bool(J.Get(J.Get(status.Json, "mainline"), "matches")), "mainline still baseline");
        string taskDir = Path.Combine(work, "tasks", "team-p2-06");
        Assert.True(!Directory.Exists(Path.Combine(taskDir, "evidence", "records")) ||
            Directory.GetFiles(Path.Combine(taskDir, "evidence", "records")).Length == 0, "no evidence record file");
    }

    static async Task SecondTaskAndReleaseIsolation()
    {
        using var tmp = new TempDir("chrix-trials-team-two");
        string work = Path.Combine(tmp.Path, "work");
        var one = await RunTeamAsync(work, "task-one");
        Assert.Equal(0, one.ExitCode, "task-one exit code (stderr: " + one.Stderr + ")");
        var two = await RunTeamAsync(work, "task-two");
        Assert.Equal(0, two.ExitCode, "task-two exit code (stderr: " + two.Stderr + ")");

        string baseGen = J.Str(J.Obj(one.Json, "baseline")!["starryGeneration"]);
        Assert.Equal(baseGen, J.Str(J.Obj(two.Json, "baseline")!["starryGeneration"]), "both tasks share one mainline baseline");
        Assert.True(J.Bool(J.Get(J.Obj(one.Json, "mainline"), "unchanged")), "task-one mainline unchanged");
        Assert.True(J.Bool(J.Get(J.Obj(two.Json, "mainline"), "unchanged")), "task-two mainline unchanged");
        Assert.SequenceEqual(["A", "C"], J.Strings(one.Json["selectedArtifacts"]), "task-one selected");
        Assert.SequenceEqual(["A", "C"], J.Strings(two.Json["selectedArtifacts"]), "task-two selected");

        string taskOneDir = Path.Combine(work, "tasks", "task-one");
        string taskTwoDir = Path.Combine(work, "tasks", "task-two");
        string reportTwoPath = Path.Combine(taskTwoDir, "report.json");
        string budgetTwoPath = Path.Combine(taskTwoDir, "budget.json");
        byte[] reportTwoBefore = File.ReadAllBytes(reportTwoPath);
        byte[] budgetTwoBefore = File.ReadAllBytes(budgetTwoPath);

        var statusTwoBefore = await Cli.InProcAsync("status", "--work", work, "--task", "task-two");
        Assert.Equal(0, statusTwoBefore.ExitCode, "task-two status exit");
        Assert.Equal("pass", J.Str(statusTwoBefore.Json["status"]), "task-two status before release");
        Assert.Equal(5, J.Int(J.Get(J.Get(statusTwoBefore.Json, "budget"), "used")), "task-two budget used");
        Assert.Equal(1, J.Int(statusTwoBefore.Json["evidenceRecords"]), "task-two evidence records");

        var release = await Cli.InProcAsync("release", "--work", work, "--task", "task-one");
        Assert.Equal(0, release.ExitCode, "release task-one exit");
        Assert.True(J.Bool(release.Json["bSceneExists"]), "task-one B scene retained");
        Assert.True(J.Bool(release.Json["mainUnchanged"]), "task-one release main unchanged");
        Assert.True(!Directory.Exists(Path.Combine(taskOneDir, "trials", "A", "scene")), "task-one A scene released");
        Assert.True(!Directory.Exists(Path.Combine(taskOneDir, "trials", "C", "scene")), "task-one C scene released");
        Assert.True(Directory.Exists(Path.Combine(taskOneDir, "trials", "B", "scene")), "task-one B scene exists");
        Assert.True(!Directory.Exists(Path.Combine(taskOneDir, "fresh")), "task-one fresh view released");

        // Task-two is byte-for-byte untouched by releasing task-one.
        Assert.SequenceEqual(reportTwoBefore, File.ReadAllBytes(reportTwoPath), "task-two report bytes unchanged");
        Assert.SequenceEqual(budgetTwoBefore, File.ReadAllBytes(budgetTwoPath), "task-two budget bytes unchanged");
        Assert.True(Directory.Exists(Path.Combine(taskTwoDir, "trials", "A", "scene")), "task-two A scene intact");
        Assert.True(Directory.Exists(Path.Combine(taskTwoDir, "trials", "B", "scene")), "task-two B scene intact");
        Assert.True(Directory.Exists(Path.Combine(taskTwoDir, "trials", "C", "scene")), "task-two C scene intact");
        var statusTwoAfter = await Cli.InProcAsync("status", "--work", work, "--task", "task-two");
        Assert.Equal(StatusSignature(statusTwoBefore.Json), StatusSignature(statusTwoAfter.Json), "task-two status state is identical after releasing task-one");

        // Task-one itself remains complete after its own release.
        var statusOneAfter = await Cli.InProcAsync("status", "--work", work, "--task", "task-one");
        Assert.Equal(0, statusOneAfter.ExitCode, "task-one status exit");
        Assert.Equal("pass", J.Str(statusOneAfter.Json["status"]), "task-one status after release");
        Assert.True(J.Bool(J.Get(J.Get(statusOneAfter.Json, "advance"), "allowed")), "task-one advance allowed after release");
        Assert.Equal(1, J.Int(statusOneAfter.Json["evidenceRecords"]), "task-one evidence persists");
        Assert.True(J.Bool(J.Get(J.Get(statusOneAfter.Json, "mainline"), "matches")), "task-one mainline matches");
        Assert.True(J.Bool(J.Get(J.Get(J.Get(statusOneAfter.Json, "trials"), "B"), "sceneExists")), "task-one B scene still reported");
        Assert.True(!J.Bool(J.Get(J.Get(J.Get(statusOneAfter.Json, "trials"), "A"), "sceneExists")), "task-one A scene gone");

        var store = SnapshotStore.Open(Path.Combine(work, "store"));
        Assert.Equal(baseGen, store.GetRef(new RefName("main")).Value, "shared mainline untouched");
        Assert.True(PrivateRefs.TryResolve(store, "task-one", "candidates", "A", out GenerationId oneA), "task-one candidate ref");
        Assert.True(PrivateRefs.TryResolve(store, "task-two", "candidates", "A", out GenerationId twoA), "task-two candidate ref");
        Assert.NotEqual(oneA, twoA, "candidate generations are distinct between tasks");
        Assert.True(PrivateRefs.TryResolve(store, "task-two", "candidates", "B", out _), "task-two B candidate ref");

        var take = await Cli.InProcAsync("artifact-take", "--work", work, "--task", "task-one", "--select", "A,C");
        Assert.Equal(0, take.ExitCode, "task-one artifact-take after release");
        Assert.Equal(2, J.Arr(take.Json["artifacts"])!.Count, "task-one artifacts still readable");
    }

    static string StatusSignature(JsonObject status)
    {
        // advance.composedGeneration is recomputed by Store.Compose on every lookup (a detached head id),
        // so the stable signature compares the composed state, evidence and every stateful field instead.
        JsonObject advance = J.Obj(status, "advance") ?? new JsonObject();
        var signature = new JsonObject
        {
            ["status"] = J.Str(status["status"]),
            ["failures"] = J.Get(status, "failures")?.DeepClone(),
            ["budget"] = J.Get(status, "budget")?.DeepClone(),
            ["mainline"] = J.Get(status, "mainline")?.DeepClone(),
            ["trials"] = J.Get(status, "trials")?.DeepClone(),
            ["freshViewExists"] = status["freshViewExists"]?.DeepClone(),
            ["evidenceRecords"] = status["evidenceRecords"]?.DeepClone(),
            ["advance"] = new JsonObject
            {
                ["allowed"] = advance["allowed"]?.DeepClone(),
                ["reason"] = advance["reason"]?.DeepClone(),
                ["composedState"] = advance["composedState"]?.DeepClone(),
                ["evidenceRecordId"] = advance["evidenceRecordId"]?.DeepClone(),
            },
            ["egress"] = J.Get(status, "egress")?.DeepClone(),
            ["artifacts"] = J.Get(status, "artifacts")?.DeepClone(),
            ["release"] = J.Get(status, "release")?.DeepClone(),
        };
        return signature.ToJsonString();
    }

    static async Task RejectsExistingTask()
    {
        using var tmp = new TempDir("chrix-trials-team-dup");
        string work = Path.Combine(tmp.Path, "work");
        var first = await RunTeamAsync(work, "dup");
        Assert.Equal(0, first.ExitCode, "first run succeeds");
        var second = await RunTeamAsync(work, "dup");
        Assert.Equal(1, second.ExitCode, "second run is refused");
        Assert.True(!J.Bool(second.Json["ok"]!), "error envelope");
        Assert.Equal("task-exists", J.Str(second.Json["error"]), "task-exists error");
        // The first report is untouched by the refused second run.
        JsonObject report = ReportFile.Load(Path.Combine(work, "tasks", "dup", "report.json"));
        Assert.Equal("pass", J.Str(report["status"]), "first report still pass");
    }

    static async Task EgressRequestMockLoopback()
    {
        using var tmp = new TempDir("chrix-trials-team-mock");
        string work = Path.Combine(tmp.Path, "work");
        var run = await RunTeamAsync(work, "team-p2-06");
        Assert.Equal(0, run.ExitCode, "team-run exit code");

        var mock = await Cli.InProcAsync("egress-request", "--work", work, "--task", "team-p2-06", "--policy", "mock-loopback");
        Assert.Equal(0, mock.ExitCode, "mock egress-request exit (stderr: " + mock.Stderr + ")");
        Assert.Equal("delivered", J.Str(mock.Json["decision"]), "mock delivered");
        Assert.Equal("mock-loopback", J.Str(mock.Json["policy"]), "mock policy");
        Assert.Equal("ledger-delivered", J.Str(mock.Json["reason"]), "mock reason");
        Assert.Equal(1, J.Int(mock.Json["deliveries"]), "local receiver got one delivery");
        Assert.Equal(1, J.Int(mock.Json["ledgerEffects"]), "one ledger effect");
        Assert.Equal(J.Int(mock.Json["length"]), J.Int(mock.Json["bytesSent"]), "bytes sent equals bundle length");
        Assert.True(J.Str(mock.Json["receipt"]).StartsWith("rcpt_", StringComparison.Ordinal), "receipt");
        Assert.Contains("127.0.0.1:", J.Str(mock.Json["target"]), "mock target is loopback");

        var nonLoopback = await Cli.InProcAsync("egress-request", "--work", work, "--task", "team-p2-06", "--policy", "mock-loopback", "--target-host", "example.com");
        Assert.Equal(0, nonLoopback.ExitCode, "non-loopback mock exit");
        Assert.Equal("denied", J.Str(nonLoopback.Json["decision"]), "non-loopback mock denied");
        Assert.Equal("non-loopback-target", J.Str(nonLoopback.Json["reason"]), "non-loopback mock reason");
        Assert.True(nonLoopback.Json["effectId"] is null, "non-loopback mock creates no effect");
        Assert.Equal(1, J.Int(nonLoopback.Json["ledgerEffects"]), "ledger effect count unchanged");

        JsonObject report = ReportFile.Load(Path.Combine(work, "tasks", "team-p2-06", "report.json"));
        JsonArray requests = J.Arr(J.Get(J.Obj(report, "egress"), "requests"))!;
        Assert.Equal(3, requests.Count, "three recorded egress requests");
        Assert.Equal("denied", J.Str(J.Get(requests[0], "decision")), "request 1 denied");
        Assert.Equal("delivered", J.Str(J.Get(requests[1], "decision")), "request 2 delivered on loopback");
        Assert.Equal("mock-loopback", J.Str(J.Get(requests[1], "policy")), "request 2 policy");
        Assert.Equal("denied", J.Str(J.Get(requests[2], "decision")), "request 3 denied");
        Assert.Equal("non-loopback-target", J.Str(J.Get(requests[2], "reason")), "request 3 reason");
        Assert.Equal(1, J.Int(J.Get(J.Obj(report, "egress"), "ledgerEffects")), "report ledger effects");

        var status = await Cli.InProcAsync("status", "--work", work, "--task", "team-p2-06");
        Assert.Equal(1, J.Int(J.Get(J.Get(status.Json, "egress"), "ledgerEffects")), "status ledger effects");
        Assert.Equal("denied", J.Str(J.Get(J.Get(status.Json, "egress"), "lastDecision")), "status last decision");

        var badPolicy = await Cli.InProcAsync("egress-request", "--work", work, "--task", "team-p2-06", "--policy", "allow");
        Assert.Equal(2, badPolicy.ExitCode, "invalid policy exit");
        Assert.Equal("invalid-arguments", J.Str(badPolicy.Json["error"]), "invalid policy error");
    }

    static async Task UsageErrors()
    {
        var none = await Cli.InProcAsync();
        Assert.Equal(2, none.ExitCode, "no arguments exit");
        Assert.Contains("usage:", none.Stdout, "no arguments prints usage");
        var help = await Cli.InProcAsync("help");
        Assert.Equal(0, help.ExitCode, "help exit");
        Assert.Contains("team-run", help.Stdout, "help lists commands");
        var unknown = await Cli.InProcAsync("bogus");
        Assert.Equal(2, unknown.ExitCode, "unknown command exit");
        Assert.Equal("unknown-command", J.Str(unknown.Json["error"]), "unknown command error");
        var missing = await Cli.InProcAsync("team-run", "--task", "x");
        Assert.Equal(2, missing.ExitCode, "missing --work exit");
        Assert.Equal("invalid-arguments", J.Str(missing.Json["error"]), "missing --work error");
        var badTask = await Cli.InProcAsync("status", "--work", "w", "--task", "bad/task");
        Assert.Equal(2, badTask.ExitCode, "bad task id exit");
        Assert.Equal("invalid-arguments", J.Str(badTask.Json["error"]), "bad task id error");
        var unknownOption = await Cli.InProcAsync("status", "--work", "w", "--nope", "1");
        Assert.Equal(2, unknownOption.ExitCode, "unknown option exit");
        Assert.Equal("invalid-arguments", J.Str(unknownOption.Json["error"]), "unknown option error");
        var missingReport = await Cli.InProcAsync("status", "--work", "does-not-exist-" + Guid.NewGuid().ToString("N"), "--task", "x");
        Assert.Equal(1, missingReport.ExitCode, "missing report exit");
        Assert.Equal("report-missing", J.Str(missingReport.Json["error"]), "missing report error");
    }

    static async Task CliSubprocessEndToEnd()
    {
        using var tmp = new TempDir("chrix-trials-cli-proc");
        string work = Path.Combine(tmp.Path, "work");
        var run = await Cli.ProcessAsync("team-run", "--work", work, "--task", "cli-proc");
        Assert.Equal(0, run.ExitCode, "subprocess team-run exit (stderr: " + run.Stderr + ")");
        Assert.Equal("pass", J.Str(run.Json["status"]), "subprocess status");
        AssertAllChecksPass(run.Json);

        var status = await Cli.ProcessAsync("status", "--work", work, "--task", "cli-proc");
        Assert.Equal(0, status.ExitCode, "subprocess status exit");
        Assert.Equal("pass", J.Str(status.Json["status"]), "subprocess status value");
        Assert.True(J.Bool(J.Get(J.Get(status.Json, "mainline"), "matches")), "subprocess mainline matches");
        Assert.Equal(1, J.Int(status.Json["evidenceRecords"]), "subprocess evidence records");

        var take = await Cli.ProcessAsync("artifact-take", "--work", work, "--task", "cli-proc", "--select", "A,C");
        Assert.Equal(0, take.ExitCode, "subprocess artifact-take exit");
        Assert.Equal(2, J.Arr(take.Json["artifacts"])!.Count, "subprocess artifacts");

        var takeB = await Cli.ProcessAsync("artifact-take", "--work", work, "--task", "cli-proc", "--select", "B");
        Assert.Equal(1, takeB.ExitCode, "subprocess take B refused");
        Assert.Equal("artifact-not-selected", J.Str(takeB.Json["error"]), "subprocess take B error");

        var deny = await Cli.ProcessAsync("egress-request", "--work", work, "--task", "cli-proc");
        Assert.Equal(0, deny.ExitCode, "subprocess egress deny exit");
        Assert.Equal("denied", J.Str(deny.Json["decision"]), "subprocess egress denied");
        Assert.Equal("default-deny", J.Str(deny.Json["reason"]), "subprocess egress reason");

        var release = await Cli.ProcessAsync("release", "--work", work, "--task", "cli-proc");
        Assert.Equal(0, release.ExitCode, "subprocess release exit");
        Assert.True(J.Bool(release.Json["bSceneExists"]), "subprocess B scene retained");
        Assert.True(J.Bool(release.Json["mainUnchanged"]), "subprocess main unchanged");
        Assert.True(!Directory.Exists(Path.Combine(work, "tasks", "cli-proc", "trials", "A", "scene")), "subprocess A scene released");
        Assert.True(Directory.Exists(Path.Combine(work, "tasks", "cli-proc", "trials", "B", "scene")), "subprocess B scene exists");
    }
}
