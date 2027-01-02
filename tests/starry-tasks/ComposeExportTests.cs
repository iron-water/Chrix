// SPDX-License-Identifier: GPL-2.0-or-later
using Starry.Store;

namespace StarryTasks.Tests;

internal static class ComposeExportTests
{
    public static void Register(List<TestCase> tests)
    {
        tests.Add(new TestCase("compose-check-blocks-failing-composition", ComposeCheckBlocksFailingComposition));
        tests.Add(new TestCase("export-query-and-flakiness", ExportQueryAndFlakiness));
        tests.Add(new TestCase("advance-query-stale-and-pinned-input", AdvanceQueryStaleAndPinnedInput));
    }

    private static async Task ComposeCheckBlocksFailingComposition(TestContext ctx)
    {
        CheckFixture fx = CheckFixture.Create(ctx.Subdirectory("fixture"));
        GenerationId a = fx.CommitCandidate("A", fx.Base, ("a.txt", "1"));
        GenerationId b = fx.CommitCandidate("B", fx.Base, ("b.txt", "1"));
        GenerationId c = fx.CommitCandidate("C", fx.Base, ("notes.txt", "c-change"));

        RegistrationResult aResult = await fx.Ledger.CheckAsync(fx.BindCandidate(a, "attempt-A"), fx.Verifier);
        RegistrationResult bResult = await fx.Ledger.CheckAsync(fx.BindCandidate(b, "attempt-B"), fx.Verifier);
        Assert.True(aResult.CleanAccepted && aResult.Record is { Passed: true }, "candidate A passes individually");
        Assert.True(bResult.CleanAccepted && bResult.Record is { Passed: true }, "candidate B passes individually");
        Assert.Equal(a, fx.Store.GetRef(fx.PrivateRef("A")), "A private ref was not moved by verification");
        Assert.Equal(b, fx.Store.GetRef(fx.PrivateRef("B")), "B private ref was not moved by verification");
        GenerationId mainBefore = fx.Store.GetRef(fx.TargetRef);

        ComposeCheckResult composed = await fx.Ledger.ComposeCheckAsync(fx.Target, [a, b],
            CheckFixture.TaskId, "attempt-AB", fx.Verifier);
        Assert.Equal(CompositeStatus.Composed, composed.Binding.Status, "A and B compose without conflict");
        Assert.True(composed.Binding.ComposedGeneration is not null && composed.Binding.ComposedState is not null,
            "composition yields a head and authenticated state");
        Assert.True(composed.Binding.Ticket is not null && composed.Binding.Ticket.CandidateGenerations.Count == 2,
            "composite ticket binds both candidate generations");
        Assert.True(composed.Registration is { Recorded: true }, "composed check is verified and recorded");
        Assert.True(composed.Registration!.Record is { Passed: false, ExitCode: 1, CleanEligible: true },
            "composed A+B state fails the target check cleanly");
        Assert.Equal(mainBefore, fx.Store.GetRef(fx.TargetRef), "composing and checking did not move the target ref");

        AdvanceDecision blocked = fx.Ledger.QueryAdvance(fx.Target, [a, b]);
        Assert.True(!blocked.Allowed, "advance is blocked when both individual passes fail after composition");
        Assert.Equal(TaskReasons.CompositeCheckFailed, blocked.Reason, "composite failure reason");
        Assert.Equal(composed.Binding.ComposedState, blocked.ComposedState, "advance query recomputes the same composed state");

        AdvanceDecision single = fx.Ledger.QueryAdvance(fx.Target, [a]);
        Assert.True(single.Allowed && single.Evidence?.RecordId == aResult.Record!.RecordId,
            "a single verified candidate has the exact same composed state");
        AdvanceDecision unverified = fx.Ledger.QueryAdvance(fx.Target, [a, c]);
        Assert.True(!unverified.Allowed, "a candidate without composed-state evidence is blocked");
        Assert.Equal(TaskReasons.MissingCompositeEvidence, unverified.Reason, "missing composite evidence reason");

        ComposeCheckResult positive = await fx.Ledger.ComposeCheckAsync(fx.Target, [a, c],
            CheckFixture.TaskId, "attempt-AC", fx.Verifier);
        Assert.Equal(CompositeStatus.Composed, positive.Binding.Status, "A and C compose");
        Assert.True(positive.Registration is { CleanAccepted: true } && positive.Registration.Record!.Passed,
            "composed A+C passes the target check");
        AdvanceDecision allowed = fx.Ledger.QueryAdvance(fx.Target, [a, c]);
        Assert.True(allowed.Allowed, "advance is allowed after a clean composed-state pass");
        Assert.Equal(TaskReasons.Allowed, allowed.Reason, "advance allowed reason");
        Assert.Equal(positive.Registration!.Record!.RecordId, allowed.Evidence?.RecordId, "advance cites the composite record");
        Assert.Equal(positive.Binding.ComposedState, allowed.ComposedState, "advance reports the composed state");

        GenerationId conflicting = fx.CommitCandidate("D", fx.Base, ("a.txt", "2"));
        ComposeCheckResult conflict = await fx.Ledger.ComposeCheckAsync(fx.Target, [a, conflicting],
            CheckFixture.TaskId, "attempt-conflict", fx.Verifier);
        Assert.Equal(CompositeStatus.Conflicted, conflict.Binding.Status, "overlapping edits conflict");
        Assert.True(conflict.Binding.Conflicts.Any(static item => item.Path == "a.txt"), "conflict names a.txt");
        Assert.True(conflict.Registration is null, "a conflict produces no registration");
        AdvanceDecision conflictAdvance = fx.Ledger.QueryAdvance(fx.Target, [a, conflicting]);
        Assert.True(!conflictAdvance.Allowed, "conflicted composition blocks advance");
        Assert.Equal(TaskReasons.ComposeConflicted, conflictAdvance.Reason, "conflict reason");
        Assert.True(conflictAdvance.Conflicts!.Contains("a.txt"), "conflict path is reported");

        GenerationId tampered = fx.CommitCandidate("tampered", fx.Base, ("a.txt", "1"), ("tests/expected.txt", "x"));
        ComposeCheckResult tamperedComposite = await fx.Ledger.ComposeCheckAsync(fx.Target, [tampered],
            CheckFixture.TaskId, "attempt-tampered", fx.Verifier);
        Assert.Equal(CompositeStatus.Composed, tamperedComposite.Binding.Status, "tampered candidate still composes");
        Assert.True(tamperedComposite.Binding.ProtectedViolations.Contains("tests/expected.txt"),
            "composite binding records the protected input change");
        Assert.True(tamperedComposite.Registration is { Status: RegistrationStatus.Rejected },
            "tampered candidate never obtains composite evidence");
        Assert.Equal(TaskReasons.ProtectedInputTouched, tamperedComposite.Registration!.Reason, "protected composite reason");
        AdvanceDecision tamperedAdvance = fx.Ledger.QueryAdvance(fx.Target, [tampered]);
        Assert.True(!tamperedAdvance.Allowed, "protected input blocks advance");
        Assert.Equal(TaskReasons.ProtectedInputTouched, tamperedAdvance.Reason, "protected advance reason");
        Assert.Equal(mainBefore, fx.Store.GetRef(fx.TargetRef), "target ref stayed unchanged through every query");
    }

    private static async Task ExportQueryAndFlakiness(TestContext ctx)
    {
        CheckFixture fx = CheckFixture.Create(ctx.Subdirectory("fixture"));
        int calls = fx.Verifier.Calls;
        ExportDecision missing = fx.Ledger.QueryExport(fx.TargetRef, fx.DefinitionPath, fx.Environment);
        Assert.True(!missing.Allowed, "export is denied before any evidence exists");
        Assert.Equal(TaskReasons.MissingCleanEvidence, missing.Reason, "initial export query reason");
        Assert.Equal(calls, fx.Verifier.Calls, "export query never invokes a verifier");

        VerificationTicket baselineTicket = fx.Ledger.BindTargetHead(fx.Target, CheckFixture.TaskId, "attempt-baseline");
        RegistrationResult baseline = await fx.Ledger.CheckAsync(baselineTicket, fx.Verifier);
        Assert.True(baseline.Recorded && baseline.Record!.ExitCode == 1 && baseline.Record.CleanEligible,
            "baseline clean failure is recorded");
        int callsAfterBaseline = fx.Verifier.Calls;
        ExportDecision failed = fx.Ledger.QueryExport(fx.TargetRef, fx.DefinitionPath, fx.Environment);
        Assert.True(!failed.Allowed, "failed check denies export");
        Assert.Equal(TaskReasons.CheckFailed, failed.Reason, "failed check export reason");
        Assert.Equal(callsAfterBaseline, fx.Verifier.Calls, "failed export query is lookup-only");

        GenerationId candidate = fx.CommitCandidate("A", fx.Base, ("a.txt", "1"));
        fx.BranchAt("main-pass", candidate);
        ExportDecision beforePass = fx.Ledger.QueryExport(new RefName("main-pass"), fx.DefinitionPath, fx.Environment);
        Assert.True(!beforePass.Allowed, "passing state has no export evidence yet");
        Assert.Equal(TaskReasons.MissingCleanEvidence, beforePass.Reason, "passing state missing evidence reason");

        TargetDefinition passTarget = fx.Ledger.LoadTarget(new RefName("main-pass"), fx.DefinitionPath, fx.Environment);
        VerificationTicket passTicket = fx.Ledger.BindTargetHead(passTarget, CheckFixture.TaskId, "attempt-pass");
        RegistrationResult passResult = await fx.Ledger.CheckAsync(passTicket, fx.Verifier);
        Assert.True(passResult.CleanAccepted && passResult.Record is { Passed: true }, "passing head check recorded cleanly");
        int callsAfterPass = fx.Verifier.Calls;
        ExportDecision allowed = fx.Ledger.QueryExport(new RefName("main-pass"), fx.DefinitionPath, fx.Environment);
        Assert.True(allowed.Allowed && allowed.Evidence?.RecordId == passResult.Record!.RecordId,
            "export is allowed with the clean pass evidence");
        Assert.Equal(callsAfterPass, fx.Verifier.Calls, "allowed export query is lookup-only");

        ExportDecision otherEnvironment = fx.Ledger.QueryExport(new RefName("main-pass"), fx.DefinitionPath,
            fx.WithDataBaseline("D1"));
        Assert.True(!otherEnvironment.Allowed, "a different environment query does not find D0 evidence");
        Assert.Equal(TaskReasons.MissingCleanEvidence, otherEnvironment.Reason, "other environment miss reason");
        ExportDecision pinned = fx.Ledger.QueryExport(passTarget, fx.Environment);
        Assert.True(pinned.Allowed, "pinned export query is allowed while the ref still points at the binding");
        fx.CommitRef(new RefName("main-pass"), passTarget.TargetGeneration, create: false, ("notes.txt", "advanced"));
        ExportDecision moved = fx.Ledger.QueryExport(passTarget, fx.Environment);
        Assert.True(!moved.Allowed, "pinned export query rejects a moved target ref");
        Assert.Equal(TaskReasons.TargetMoved, moved.Reason, "moved ref reason");

        CheckFixture flakyFx = CheckFixture.Create(ctx.Subdirectory("flaky"), CheckMode.FlakyEnvironment);
        VerificationTicket flakyTicket = flakyFx.Ledger.BindTargetHead(flakyFx.Target, CheckFixture.TaskId, "attempt-flaky");
        var passVerifier = new HostProcessVerifier(flakyFx.Store, flakyFx.Scratch, CheckFixture.MachineIdentity,
            new Dictionary<string, string?> { ["STARRY_TASK_FLAG"] = "pass" });
        var failVerifier = new HostProcessVerifier(flakyFx.Store, flakyFx.Scratch, CheckFixture.MachineIdentity,
            new Dictionary<string, string?> { ["STARRY_TASK_FLAG"] = "fail" });
        RegistrationResult firstSample = await flakyFx.Ledger.CheckAsync(flakyTicket, passVerifier);
        Assert.True(firstSample.CleanAccepted && firstSample.Record is { Passed: true }, "first real sample passes");
        ExecutionObservation actualFailure = await failVerifier.ObserveAsync(flakyTicket, flakyFx.Definition);
        Assert.Equal(1, actualFailure.ExitCode, "second real sample actually fails");
        RegistrationResult secondSample = await flakyFx.Ledger.RegisterAsync(flakyTicket, actualFailure, failVerifier);
        Assert.True(secondSample.CleanAccepted && secondSample.Record is { ExitCode: 1 },
            "second real sample records a clean failure");
        Assert.True(flakyFx.Ledger.IsFlaky(flakyTicket.SubjectState, flakyTicket.DefinitionDigest,
            flakyTicket.EnvironmentDigest), "conflicting clean outcomes mark the state flaky");
        Assert.True(flakyFx.Ledger.FindCleanEvidence(flakyTicket.SubjectState, flakyTicket.DefinitionDigest,
            flakyTicket.EnvironmentDigest) is null, "flaky state never returns reusable clean evidence");
        ExportDecision flakyDenied = flakyFx.Ledger.QueryExport(flakyFx.TargetRef, flakyFx.DefinitionPath, flakyFx.Environment);
        Assert.True(!flakyDenied.Allowed, "flaky state blocks export");
        Assert.Equal(TaskReasons.Flaky, flakyDenied.Reason, "flaky export reason");
    }

    private static async Task AdvanceQueryStaleAndPinnedInput(TestContext ctx)
    {
        CheckFixture fx = CheckFixture.Create(ctx.Subdirectory("fixture"));
        GenerationId a = fx.CommitCandidate("A", fx.Base, ("a.txt", "1"));
        TargetDefinition staleTarget = fx.Target;
        GenerationId moved = fx.CommitMain(fx.Base, ("notes.txt", "moved"));
        AdvanceDecision staleAdvance = fx.Ledger.QueryAdvance(staleTarget, [a]);
        Assert.True(!staleAdvance.Allowed, "stale target binding blocks advance");
        Assert.Equal(TaskReasons.TargetMoved, staleAdvance.Reason, "stale target reason");
        TargetDefinition movedTarget = fx.Ledger.LoadTarget(fx.TargetRef, fx.DefinitionPath, fx.Environment);
        Assert.Equal(moved, movedTarget.TargetGeneration, "fresh target binding follows the moved ref");

        AdvanceDecision missingComposite = fx.Ledger.QueryAdvance(movedTarget, [a]);
        Assert.True(!missingComposite.Allowed, "composed state needs its own check evidence");
        Assert.Equal(TaskReasons.MissingCompositeEvidence, missingComposite.Reason, "missing composite evidence reason");

        GenerationId c1 = fx.CommitCandidate("c1", movedTarget.TargetGeneration, ("a.txt", "1"));
        GenerationId c2 = fx.CommitCandidate("c2", movedTarget.TargetGeneration, ("a.txt", "1"), ("notes.txt", "c2-change"));
        VerificationTicket ticketC1 = fx.Ledger.BindCandidate(movedTarget, c1, CheckFixture.TaskId, "attempt-c1");
        ExecutionObservation actualC1 = await fx.Verifier.ObserveAsync(ticketC1, movedTarget.Definition);
        Assert.True(PrivateRefs.CompareAndSwap(fx.Store, CheckFixture.TaskId, "candidates", "c1", c1, c2),
            "private ref advanced from c1 to c2 while verification was pending");
        RegistrationResult pinned = await fx.Ledger.RegisterAsync(ticketC1, actualC1, fx.Verifier);
        Assert.True(pinned.CleanAccepted && pinned.Record!.SubjectGeneration == c1.Value,
            "the bound execution stays pinned to c1 when the private ref moves");

        VerificationTicket ticketC2 = fx.Ledger.BindCandidate(movedTarget, c2, CheckFixture.TaskId, "attempt-c2");
        Assert.True(fx.Ledger.FindCleanEvidence(ticketC2.SubjectState, ticketC2.DefinitionDigest,
            ticketC2.EnvironmentDigest) is null, "c2 does not inherit c1 clean evidence");
        ExecutionObservation actualC2 = await fx.Verifier.ObserveAsync(ticketC2, movedTarget.Definition);
        RegistrationResult swapped = await fx.Ledger.RegisterAsync(ticketC2,
            actualC2 with { BeforeState = ticketC1.SubjectState }, fx.Verifier);
        Assert.Equal(RegistrationStatus.Rejected, swapped.Status, "claim carrying the old input state is rejected");
        Assert.Equal(TaskReasons.StateMismatch, swapped.Reason, "input swap rejection reason");
    }
}
