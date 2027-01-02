// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text;
using Starry;
using Starry.Store;

namespace StarryTasks.Tests;

internal static class BindingTests
{
    public static void Register(List<TestCase> tests)
    {
        tests.Add(new TestCase("verifier-gating-and-no-fabrication", VerifierGating));
        tests.Add(new TestCase("protected-definition-and-inputs-rejected", ProtectedDefinitionAndInputs));
        tests.Add(new TestCase("environment-fingerprint-noncrossing", EnvironmentFingerprintNoncrossing));
        tests.Add(new TestCase("input-writes-and-incomplete-observation", InputWritesAndIncompleteObservation));
        tests.Add(new TestCase("receipt-digests-and-client-replacement", ReceiptDigestsAndClientReplacement));
        tests.Add(new TestCase("shell-kinds-real-results", ShellKindsRealResults));
    }

    private static async Task VerifierGating(TestContext ctx)
    {
        CheckFixture fx = CheckFixture.Create(ctx.Subdirectory("fixture"));
        GenerationId candidate = fx.CommitCandidate("A", fx.Base, ("a.txt", "1"));
        VerificationTicket ticket = fx.BindCandidate(candidate, "attempt-1");

        ExecutionObservation observed = await fx.Verifier.ObserveAsync(ticket, fx.Definition);
        await Assert.ThrowsAsync<ArgumentNullException>(
            async () => await fx.Ledger.RegisterAsync(ticket, observed, null!), "null verifier must be rejected");

        RegistrationResult pass = await fx.Ledger.CheckAsync(ticket, fx.Verifier);
        Assert.True(pass.CleanAccepted && pass.Record is { Passed: true, CleanEligible: true }, "real trusted verifier records a clean pass");
        Assert.True(fx.Verifier.Calls >= 1, "the trusted verifier was invoked");
        string recordId = pass.Record!.RecordId;
        int callsBeforeReuse = fx.Verifier.Calls;
        RegistrationResult reuse = await fx.Ledger.CheckAsync(ticket, fx.Verifier);
        Assert.True(reuse.Reused && reuse.Record?.RecordId == recordId, "second check reuses the clean pass");
        Assert.Equal(callsBeforeReuse, fx.Verifier.Calls, "reuse does not invoke the verifier again");

        VerificationTicket baselineTicket = fx.Ledger.BindTargetHead(fx.Target, CheckFixture.TaskId, "attempt-baseline");
        ExecutionObservation actualFailure = await fx.Verifier.ObserveAsync(baselineTicket, fx.Definition);
        Assert.Equal(1, actualFailure.ExitCode, "baseline check really fails");
        int recordCount = fx.Ledger.Records().Count;
        ExecutionObservation lyingClaim = actualFailure with
        {
            ExitCode = 0,
            OutputDigest = Canonical.Sha256Hex(Encoding.UTF8.GetBytes("FAKE PASS\n")),
        };
        RegistrationResult lie = await fx.Ledger.RegisterAsync(baselineTicket, lyingClaim, fx.Verifier);
        Assert.Equal(RegistrationStatus.Rejected, lie.Status, "lying claim is rejected");
        Assert.Equal(TaskReasons.VerificationRejected, lie.Reason, "lying claim reason");
        Assert.Equal(recordCount, fx.Ledger.Records().Count, "rejected claim leaves no record");

        RegistrationResult truthfulFailure = await fx.Ledger.RegisterAsync(baselineTicket, actualFailure, fx.Verifier);
        Assert.True(truthfulFailure.Recorded, "truthful verified failure is recorded");
        Assert.True(truthfulFailure.CleanAccepted && truthfulFailure.Record!.ExitCode == 1 && !truthfulFailure.Record.Passed,
            "verified failure is clean-eligible but not a pass");

        VerificationTicket rejectTicket = fx.Ledger.BindTargetHead(fx.Target, CheckFixture.TaskId, "attempt-reject");
        int before = fx.Ledger.Records().Count;
        RegistrationResult rejected = await fx.Ledger.CheckAsync(rejectTicket, new RejectingVerifier(VerificationOutcome.Rejected, "no"));
        Assert.Equal(RegistrationStatus.Rejected, rejected.Status, "verifier rejection is not recorded");
        Assert.Equal(TaskReasons.VerificationRejected, rejected.Reason, "rejection code");
        RegistrationResult unverifiable = await fx.Ledger.CheckAsync(rejectTicket, new RejectingVerifier(VerificationOutcome.Unverifiable, "unknown"));
        Assert.Equal(TaskReasons.VerificationUnverifiable, unverifiable.Reason, "unverifiable code");
        RegistrationResult thrown = await fx.Ledger.CheckAsync(rejectTicket, new ThrowingVerifier());
        Assert.Equal(TaskReasons.VerifierFailed, thrown.Reason, "verifier exception is not recorded");
        Assert.Equal(before, fx.Ledger.Records().Count, "rejected, unverifiable and failed verifications store nothing");

        ExecutionObservation actual = await fx.Verifier.ObserveAsync(rejectTicket, fx.Definition);
        VerificationVerdict tampered = VerificationVerdict.Verified("tamper-verifier", actual with
        {
            BeforeState = new StateId(new string('f', 64)),
        }, new string('a', 64));
        RegistrationResult mismatch = await fx.Ledger.CheckAsync(rejectTicket, new FixedVerdictVerifier(tampered));
        Assert.Equal(RegistrationStatus.Rejected, mismatch.Status, "verifier binding mismatch is rejected");
        Assert.Equal(TaskReasons.VerifierBindingMismatch, mismatch.Reason, "mismatch code");
        RegistrationResult noProof = await fx.Ledger.CheckAsync(rejectTicket,
            new FixedVerdictVerifier(VerificationVerdict.Verified("no-proof", actual, "")));
        Assert.Equal(TaskReasons.VerifierInvalid, noProof.Reason, "verdict without proof digest is rejected");
        Assert.Equal(before, fx.Ledger.Records().Count, "mismatched verdicts store nothing");

        VerificationTicket claimTicket = fx.BindCandidate(candidate, "attempt-claim");
        ExecutionObservation claimActual = await fx.Verifier.ObserveAsync(claimTicket, fx.Definition);
        int callsBeforeMismatch = fx.Verifier.Calls;
        RegistrationResult envMismatch = await fx.Ledger.RegisterAsync(claimTicket,
            claimActual with { EnvironmentDigest = fx.LinuxEnvironment().Digest }, fx.Verifier);
        Assert.Equal(TaskReasons.EnvironmentMismatch, envMismatch.Reason, "observation environment mismatch");
        RegistrationResult defMismatch = await fx.Ledger.RegisterAsync(claimTicket,
            claimActual with { Command = "echo forged" }, fx.Verifier);
        Assert.Equal(TaskReasons.DefinitionMismatch, defMismatch.Reason, "observation definition mismatch");
        RegistrationResult stateMismatch = await fx.Ledger.RegisterAsync(claimTicket,
            claimActual with { BeforeState = new StateId(new string('e', 64)) }, fx.Verifier);
        Assert.Equal(TaskReasons.StateMismatch, stateMismatch.Reason, "observation state mismatch");
        RegistrationResult machineMismatch = await fx.Ledger.RegisterAsync(claimTicket,
            claimActual with { MachineIdentity = "other-machine" }, fx.Verifier);
        Assert.Equal(TaskReasons.MachineIdentityMismatch, machineMismatch.Reason, "observation machine mismatch");
        RegistrationResult ticketMismatch = await fx.Ledger.RegisterAsync(claimTicket,
            claimActual with { TicketId = new string('b', 64) }, fx.Verifier);
        Assert.Equal(TaskReasons.TicketMismatch, ticketMismatch.Reason, "observation ticket mismatch");
        Assert.Equal(callsBeforeMismatch, fx.Verifier.Calls, "binding mismatches are rejected before the verifier");
        Assert.Equal(0, Directory.GetFiles(fx.Root, "evidence.ndjson", SearchOption.AllDirectories).Length,
            "no Starry slot evidence log was written");
        Assert.Equal(0, Directory.GetFiles(fx.Root, "slot-*.json", SearchOption.AllDirectories).Length,
            "no slot was simulated or issued");
        Assert.Equal(0, Directory.GetFiles(fx.Root, "slot-*.lock", SearchOption.AllDirectories).Length,
            "no slot lock was created");
    }

    private static async Task ProtectedDefinitionAndInputs(TestContext ctx)
    {
        CheckFixture fx = CheckFixture.Create(ctx.Subdirectory("fixture"));
        GenerationId tamperDefinition = fx.CommitCandidate("tamper-definition", fx.Base,
            ("a.txt", "1"), (fx.DefinitionPath, "{\"name\":\"forged\",\"command\":\"exit 0\"}"));
        VerificationTicket definitionTicket = fx.BindCandidate(tamperDefinition, "attempt-def");
        Assert.True(definitionTicket.ProtectedViolations.Contains(fx.DefinitionPath),
            "changed definition file is a protected violation");
        int calls = fx.Verifier.Calls;
        RegistrationResult definitionResult = await fx.Ledger.CheckAsync(definitionTicket, fx.Verifier);
        Assert.Equal(RegistrationStatus.Rejected, definitionResult.Status, "candidate changing assertions cannot obtain evidence");
        Assert.Equal(TaskReasons.ProtectedInputTouched, definitionResult.Reason, "protected definition reason");
        Assert.Equal(calls, fx.Verifier.Calls, "protected-input candidates are rejected before verification");
        Assert.True(fx.Ledger.FindCleanEvidence(definitionTicket.SubjectState, fx.Target.DefinitionDigest,
            fx.Environment.Digest) is null, "no clean evidence for tampered candidate");

        GenerationId tamperInput = fx.CommitCandidate("tamper-input", fx.Base,
            ("a.txt", "1"), ("tests/expected.txt", "tampered"));
        VerificationTicket inputTicket = fx.BindCandidate(tamperInput, "attempt-input");
        Assert.True(inputTicket.ProtectedViolations.Contains("tests/expected.txt"),
            "changed protected input is listed");
        RegistrationResult inputResult = await fx.Ledger.CheckAsync(inputTicket, fx.Verifier);
        Assert.Equal(TaskReasons.ProtectedInputTouched, inputResult.Reason, "protected input reason");

        GenerationId addedInput = fx.CommitCandidate("added-input", fx.Base,
            ("a.txt", "1"), ("tests/new-case.txt", "added"));
        VerificationTicket addedTicket = fx.BindCandidate(addedInput, "attempt-added");
        Assert.True(addedTicket.ProtectedViolations.Contains("tests/new-case.txt"),
            "new file under a protected glob is listed");

        GenerationId ordinary = fx.CommitCandidate("ordinary", fx.Base,
            ("a.txt", "1"), ("app.txt", "feature-change"));
        VerificationTicket ordinaryTicket = fx.BindCandidate(ordinary, "attempt-ordinary");
        Assert.Equal(0, ordinaryTicket.ProtectedViolations.Count, "ordinary source change is allowed");
        RegistrationResult ordinaryResult = await fx.Ledger.CheckAsync(ordinaryTicket, fx.Verifier);
        Assert.True(ordinaryResult.CleanAccepted && ordinaryResult.Record is { Passed: true },
            "ordinary source candidate obtains clean pass");

        AdvanceDecision advance = fx.Ledger.QueryAdvance(fx.Target, [tamperInput]);
        Assert.True(!advance.Allowed, "advance with tampered candidate is blocked");
        Assert.Equal(TaskReasons.ProtectedInputTouched, advance.Reason, "advance reports protected inputs");
        Assert.True(advance.ProtectedInputs!.Contains("tests/expected.txt"), "advance names the touched protected input");

        VerificationTicket hidden = definitionTicket with { ProtectedViolations = [] };
        RegistrationResult hiddenResult = await fx.Ledger.CheckAsync(hidden, fx.Verifier);
        Assert.Equal(RegistrationStatus.Rejected, hiddenResult.Status, "ticket that hides protected violations is rejected");
        Assert.Equal(TaskReasons.TicketInvalid, hiddenResult.Reason, "ticket integrity failure");

        CheckDefinition forged = fx.Definition with { Command = "exit 0" };
        VerificationTicket forgedTicket = ordinaryTicket with
        {
            Target = ordinaryTicket.Target with { Definition = forged, DefinitionDigest = forged.Digest },
        };
        RegistrationResult forgedResult = await fx.Ledger.CheckAsync(forgedTicket, fx.Verifier);
        Assert.Equal(RegistrationStatus.Rejected, forgedResult.Status, "forged target definition record is rejected");
        Assert.Equal(TaskReasons.DefinitionMismatch, forgedResult.Reason, "forged definition reason");
    }

    private static async Task EnvironmentFingerprintNoncrossing(TestContext ctx)
    {
        CheckFixture fx = CheckFixture.Create(ctx.Subdirectory("fixture"));
        EnvironmentFingerprint d0 = fx.Environment;
        EnvironmentFingerprint d1 = fx.WithDataBaseline("D1");
        EnvironmentFingerprint linux = fx.LinuxEnvironment();
        Assert.Equal(d0.Digest, (d0 with { }).Digest, "fingerprint digest is deterministic");
        Assert.NotEqual(d0.Digest, d1.Digest, "D0 and D1 fingerprints differ");
        Assert.NotEqual(d0.Digest, linux.Digest, "host and Linux fingerprints differ");
        Assert.Throws<ArgumentException>(() => (d0 with { DataBaseline = " " }).Validate(), "empty fingerprint field rejected");
        Assert.Throws<ArgumentException>(() => (d0 with { Platform = "win-x64\n" }).Validate(), "control character rejected");

        GenerationId candidate = fx.CommitCandidate("A", fx.Base, ("a.txt", "1"));
        TargetDefinition targetD1 = fx.Ledger.LoadTarget(fx.TargetRef, fx.DefinitionPath, d1);
        Assert.Equal(fx.Target.DefinitionDigest, targetD1.DefinitionDigest, "same target definition across environments");
        Assert.NotEqual(fx.Target.EnvironmentDigest, targetD1.EnvironmentDigest, "environment digest differs");

        VerificationTicket ticketD1 = fx.Ledger.BindCandidate(targetD1, candidate, CheckFixture.TaskId, "attempt-d1");
        RegistrationResult d1Result = await fx.Ledger.CheckAsync(ticketD1, fx.Verifier);
        Assert.True(d1Result.CleanAccepted && d1Result.Record is { Passed: true }, "D1 pass is recorded cleanly");
        Assert.True(fx.Ledger.FindCleanEvidence(ticketD1.SubjectState, targetD1.DefinitionDigest, d0.Digest) is null,
            "a D1 pass is not visible under the D0 environment fingerprint");

        fx.BranchAt("main-pass", candidate);
        int callsBeforeQueries = fx.Verifier.Calls;
        ExportDecision d0Export = fx.Ledger.QueryExport(new RefName("main-pass"), fx.DefinitionPath, d0);
        Assert.True(!d0Export.Allowed, "D0 export query does not reuse the D1 pass");
        Assert.Equal(TaskReasons.MissingCleanEvidence, d0Export.Reason, "D0 query miss reason");
        ExportDecision d1Export = fx.Ledger.QueryExport(new RefName("main-pass"), fx.DefinitionPath, d1);
        Assert.True(d1Export.Allowed && d1Export.Evidence?.Passed == true, "D1 export query finds the D1 pass");
        Assert.Equal(callsBeforeQueries, fx.Verifier.Calls, "export queries are lookup-only");
        ExportDecision pinnedMismatch = fx.Ledger.QueryExport(targetD1, d0);
        Assert.True(!pinnedMismatch.Allowed, "pinned binding rejects a different expected environment");
        Assert.Equal(TaskReasons.EnvironmentMismatch, pinnedMismatch.Reason, "environment mismatch reason");

        TargetDefinition targetLinux = fx.Ledger.LoadTarget(fx.TargetRef, fx.DefinitionPath, linux);
        VerificationTicket ticketLinux = fx.Ledger.BindCandidate(targetLinux, candidate, CheckFixture.TaskId, "attempt-linux");
        RegistrationResult linuxResult = await fx.Ledger.CheckAsync(ticketLinux, fx.Verifier);
        Assert.Equal(RegistrationStatus.Rejected, linuxResult.Status, "host verifier cannot certify a Linux target");
        Assert.Equal(TaskReasons.VerificationUnverifiable, linuxResult.Reason, "unverifiable Linux target");
        Assert.True(fx.Ledger.FindCleanEvidence(ticketLinux.SubjectState, targetLinux.DefinitionDigest, linux.Digest) is null,
            "no evidence exists for the Linux environment");

        VerificationTicket ticketD0 = fx.BindCandidate(candidate, "attempt-d0");
        ExecutionObservation actual = await fx.Verifier.ObserveAsync(ticketD0, fx.Definition);
        int callsBeforeClaim = fx.Verifier.Calls;
        RegistrationResult wrongEnvironment = await fx.Ledger.RegisterAsync(ticketD0,
            actual with { EnvironmentDigest = d1.Digest }, fx.Verifier);
        Assert.Equal(TaskReasons.EnvironmentMismatch, wrongEnvironment.Reason, "mixed environment claim is rejected");
        Assert.Equal(callsBeforeClaim, fx.Verifier.Calls, "mismatched claim never reaches the verifier");

        CheckDefinition modified = fx.Definition with { Name = "exactly-one-v2" };
        GenerationId modifiedDefinition = fx.CommitMain(fx.Base,
            (fx.DefinitionPath, Encoding.UTF8.GetString(DefinitionCodec.ToUtf8(modified))));
        TargetDefinition newTarget = fx.Ledger.LoadTarget(fx.TargetRef, fx.DefinitionPath, d0);
        Assert.Equal(modifiedDefinition, newTarget.TargetGeneration, "target head advanced with the new definition");
        Assert.NotEqual(fx.Target.DefinitionDigest, newTarget.DefinitionDigest, "changed assertion changes the definition digest");
        Assert.True(fx.Ledger.FindCleanEvidence(fx.Store.GetStateId(candidate), newTarget.DefinitionDigest, d0.Digest) is null,
            "evidence under the old assertion is not reused for the new definition");
    }

    private static async Task InputWritesAndIncompleteObservation(TestContext ctx)
    {
        CheckFixture dirty = CheckFixture.Create(ctx.Subdirectory("dirty"), CheckMode.Dirty);
        VerificationTicket dirtyTicket = dirty.Ledger.BindTargetHead(dirty.Target, CheckFixture.TaskId, "attempt-dirty");
        RegistrationResult dirtyResult = await dirty.Ledger.CheckAsync(dirtyTicket, dirty.Verifier);
        Assert.Equal(RegistrationStatus.RecordedNonClean, dirtyResult.Status, "input write is recorded as non-clean");
        Assert.Equal(TaskReasons.InputMutated, dirtyResult.Record!.CleanRejectionReason, "input mutation reason");
        Assert.True(!dirtyResult.Record.StateUnchanged && dirtyResult.Record.BeforeState != dirtyResult.Record.AfterState,
            "before and after states differ after the check wrote a file");
        Assert.True(dirtyResult.Record.Passed && !dirtyResult.Record.CleanEligible, "dirty check passed but is not clean-eligible");
        Assert.True(dirty.Ledger.FindCleanEvidence(dirty.Target.TargetState, dirty.Target.DefinitionDigest,
            dirty.Environment.Digest) is null, "dirty check does not create clean evidence");
        ExportDecision dirtyExport = dirty.Ledger.QueryExport(dirty.TargetRef, dirty.DefinitionPath, dirty.Environment);
        Assert.True(!dirtyExport.Allowed, "export refuses a dirty check");
        Assert.Equal(TaskReasons.MissingCleanEvidence, dirtyExport.Reason, "dirty export reason");

        CheckFixture clean = CheckFixture.Create(ctx.Subdirectory("incomplete"));
        GenerationId candidate = clean.CommitCandidate("A", clean.Base, ("a.txt", "1"));
        VerificationTicket ticket = clean.BindCandidate(candidate, "attempt-incomplete");
        var incompleteVerifier = new HostProcessVerifier(clean.Store, clean.Scratch, CheckFixture.MachineIdentity)
        {
            IncompleteObservation = true,
        };
        RegistrationResult incomplete = await clean.Ledger.CheckAsync(ticket, incompleteVerifier);
        Assert.Equal(RegistrationStatus.RecordedNonClean, incomplete.Status, "incomplete observation is non-clean");
        Assert.Equal(TaskReasons.ObservationNotClean, incomplete.Record!.CleanRejectionReason, "incomplete observation reason");
        Assert.True(incomplete.Record.Passed && !incomplete.Record.CleanEligible, "incomplete pass is not clean-eligible");
        Assert.True(clean.Ledger.FindCleanEvidence(ticket.SubjectState, ticket.DefinitionDigest,
            ticket.EnvironmentDigest) is null, "incomplete observation creates no clean evidence");

        ExecutionObservation truthful = await incompleteVerifier.ObserveAsync(ticket, clean.Definition);
        Assert.True(!truthful.CleanObservation, "test verifier reports an incomplete observation");
        RegistrationResult lying = await clean.Ledger.RegisterAsync(ticket,
            truthful with { CleanObservation = true }, incompleteVerifier);
        Assert.Equal(RegistrationStatus.Rejected, lying.Status, "claim pretending to be complete is rejected");
        Assert.Equal(TaskReasons.VerificationRejected, lying.Reason, "verifier rejects the altered claim");
    }

    private static async Task ReceiptDigestsAndClientReplacement(TestContext ctx)
    {
        CheckFixture fx = CheckFixture.Create(ctx.Subdirectory("fixture"));
        GenerationId candidate = fx.CommitCandidate("A", fx.Base, ("a.txt", "1"));
        VerificationTicket cliTicket = fx.Ledger.BindCandidate(fx.Target, candidate, "task-cli", "attempt-1");
        RegistrationResult cli = await fx.Ledger.CheckAsync(cliTicket, fx.Verifier);
        Assert.True(cli.CleanAccepted && cli.Record is { Passed: true }, "CLI-style client records a clean pass");

        var otherLedger = new TaskEvidenceLedger(fx.Store, ctx.SubPath("ledger-fumocode"));
        var otherVerifier = new HostProcessVerifier(fx.Store, ctx.SubPath("scratch-fumocode"), CheckFixture.MachineIdentity);
        VerificationTicket fumoTicket = otherLedger.BindCandidate(fx.Target, candidate, "task-fumocode", "attempt-9");
        RegistrationResult fumo = await otherLedger.CheckAsync(fumoTicket, otherVerifier);
        Assert.True(fumo.CleanAccepted && fumo.Record is { Passed: true }, "FuFuCode-style client records a clean pass");
        Assert.NotEqual(cliTicket.TicketId, fumoTicket.TicketId, "different task/attempt ids yield different tickets");
        Assert.NotEqual(cli.Record!.RecordId, fumo.Record!.RecordId, "independent runs have distinct record ids");
        Assert.Equal(cli.Record.InputDigest, fumo.Record.InputDigest, "input digest matches for identical inputs");
        Assert.Equal(cli.Record.ResultDigest, fumo.Record.ResultDigest, "result digest matches for identical results");
        Assert.Equal(cli.Record.ExitCode, fumo.Record.ExitCode, "exit codes agree");
        Assert.Equal(cli.Record.OutputDigest, fumo.Record.OutputDigest, "output digests agree");

        EnvironmentFingerprint d1 = fx.WithDataBaseline("D1");
        Assert.True(fx.Ledger.FindCleanEvidence(cliTicket.SubjectState, fx.Target.DefinitionDigest, d1.Digest) is null,
            "D0 evidence must miss before the independent D1 run");
        TargetDefinition targetD1 = fx.Ledger.LoadTarget(fx.TargetRef, fx.DefinitionPath, d1);
        VerificationTicket d1Ticket = fx.Ledger.BindCandidate(targetD1, candidate, CheckFixture.TaskId, "attempt-d1");
        RegistrationResult d1Result = await fx.Ledger.CheckAsync(d1Ticket, fx.Verifier);
        Assert.True(d1Result.CleanAccepted, "D1 environment pass recorded");
        Assert.NotEqual(cli.Record.InputDigest, d1Result.Record!.InputDigest, "different environment changes input digest");

        fx.BranchAt("main-pass", candidate);
        var reopenedStore = SnapshotStore.Open(fx.StoreRoot);
        var reopenedLedger = new TaskEvidenceLedger(reopenedStore, fx.LedgerRoot);
        ExportDecision export = reopenedLedger.QueryExport(new RefName("main-pass"), fx.DefinitionPath, fx.Environment);
        Assert.True(export.Allowed && export.Evidence?.RecordId == cli.Record.RecordId,
            "a replacement client reopens the store and finds the original clean evidence");
        Assert.Equal(d1Result.Record.RecordId, reopenedLedger.FindCleanEvidence(cliTicket.SubjectState, fx.Target.DefinitionDigest, d1.Digest)?.RecordId,
            "Only the actual D1 record is returned for the D1 lookup");
    }

    private static async Task ShellKindsRealResults(TestContext ctx)
    {
        CheckFixture fx = CheckFixture.Create(ctx.Subdirectory("fixture"));
        // argv shell: real result through the normal verification path.
        CheckFixture argvFixture = CheckFixture.Create(ctx.Subdirectory("argv"), CheckMode.ArgvVersion);
        VerificationTicket argvTicket = argvFixture.Ledger.BindTargetHead(argvFixture.Target, CheckFixture.TaskId, "attempt-argv");
        RegistrationResult argvResult = await argvFixture.Ledger.CheckAsync(argvTicket, argvFixture.Verifier);
        Assert.True(argvResult.CleanAccepted && argvResult.Record is { Passed: true }, "argv shell returns a real passing result");
        Assert.True(Canonical.IsHex64(argvResult.Record!.OutputDigest), "argv stdout digest is recorded");

        // sh and bash: real result through the same trusted verifier when the shell is present on this host.
        string script = "a=; b=\nIFS= read -r a < a.txt || test -n \"$a\" || exit 2\nIFS= read -r b < b.txt || test -n \"$b\" || exit 2\nif [ \"$a$b\" = \"10\" ] || [ \"$a$b\" = \"01\" ]; then echo PASS; exit 0; fi\necho FAIL; exit 1\n";
        foreach ((string name, string shell) in new[] { ("sh", "sh"), ("bash", "bash") })
        {
            string branch = name + "-target";
            fx.Store.CreateBranch(branch, fx.Base);
            CheckDefinition posixDefinition = fx.Definition with { Name = "posix-" + name, Shell = shell, Command = ". checks/check.sh", Argv = null };
            GenerationId targetGeneration = fx.CommitRef(new RefName(branch), fx.Base, create: false,
                (fx.DefinitionPath, Encoding.UTF8.GetString(DefinitionCodec.ToUtf8(posixDefinition))),
                ("checks/check.sh", script));
            EnvironmentFingerprint env = fx.Environment with { ShellBuild = "host-" + shell };
            TargetDefinition target = fx.Ledger.LoadTarget(new RefName(branch), fx.DefinitionPath, env);
            Assert.Equal(targetGeneration, target.TargetGeneration, name + " target branch head");
            GenerationId candidate = fx.CommitRef(PrivateRefs.For(CheckFixture.TaskId, "candidates", name + "-A"),
                targetGeneration, create: true, ("a.txt", "1"));
            VerificationTicket ticket = fx.Ledger.BindCandidate(target, candidate, CheckFixture.TaskId, "attempt-" + name);
            RegistrationResult result = await fx.Ledger.CheckAsync(ticket, fx.Verifier);
            if (result.Status == RegistrationStatus.Rejected && result.Reason == TaskReasons.VerificationUnverifiable &&
                result.Detail?.Contains("Win32Exception", StringComparison.Ordinal) == true)
                ctx.Skip(name + " shell is unavailable on this host: " + result.Detail);
            Assert.True(result.CleanAccepted && result.Record is { Passed: true }, name + " shell returns a real passing result");
        }
    }
}
