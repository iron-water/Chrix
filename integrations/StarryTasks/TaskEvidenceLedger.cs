// SPDX-License-Identifier: GPL-2.0-or-later
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using Starry.Store;

namespace StarryTasks;

/// <summary>
/// Trusted-result ledger for Starry generations. It never creates a slot lease, never touches
/// Starry's SlotPool evidence log, and cannot append a record without a caller-supplied
/// <see cref="ITrustedVerifier"/> returning a Verified verdict bound to the same facts.
/// </summary>
public sealed class TaskEvidenceLedger
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        AllowDuplicateProperties = false,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter<VerificationKind>() },
    };

    public SnapshotStore Store { get; }
    public string Root { get; }

    public TaskEvidenceLedger(SnapshotStore store, string root)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentException.ThrowIfNullOrWhiteSpace(root);
        Store = store;
        Root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));
        string storeRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(store.Root));
        StringComparison comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (string.Equals(Root, storeRoot, comparison) ||
            Root.StartsWith(storeRoot + Path.DirectorySeparatorChar, comparison) ||
            storeRoot.StartsWith(Root + Path.DirectorySeparatorChar, comparison))
            throw new ArgumentException("The task ledger root must be disjoint from the snapshot store.", nameof(root));
        Directory.CreateDirectory(Path.Combine(Root, "records"));
    }

    public TargetDefinition LoadTarget(RefName targetRef, string definitionPath, EnvironmentFingerprint environment,
        CancellationToken ct = default) =>
        TaskBindings.LoadTarget(Store, targetRef, definitionPath, environment, ct);

    public VerificationTicket BindTargetHead(TargetDefinition target, string taskId, string attemptId,
        CancellationToken ct = default) =>
        TaskBindings.BindTargetHead(Store, target, taskId, attemptId, ct);

    public VerificationTicket BindCandidate(TargetDefinition target, GenerationId candidateGeneration,
        string taskId, string attemptId, CancellationToken ct = default) =>
        TaskBindings.BindCandidate(Store, target, candidateGeneration, taskId, attemptId, ct);

    public CompositeBinding BindComposite(TargetDefinition target, IReadOnlyList<GenerationId> candidates,
        string taskId, string attemptId, CancellationToken ct = default) =>
        TaskBindings.BindComposite(Store, target, candidates, taskId, attemptId, ct);

    /// <summary>Execute/attest through the trusted verifier and record the verified result.
    /// An existing clean pass for the same state/definition/environment is reused without invocation.</summary>
    public async ValueTask<RegistrationResult> CheckAsync(VerificationTicket ticket, ITrustedVerifier verifier,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(ticket);
        ArgumentNullException.ThrowIfNull(verifier);
        TicketCheck check = TaskBindings.ValidateTicket(Store, ticket, ct);
        if (!check.Ok) return RegistrationResult.Reject(check.Code, check.Reason);
        if (check.Violations.Count != 0)
            return RegistrationResult.Reject(TaskReasons.ProtectedInputTouched,
                "Candidate changes: " + string.Join(", ", check.Violations));
        TargetDefinition actual = check.Target!;
        string definitionDigest = actual.DefinitionDigest;
        string environmentDigest = actual.EnvironmentDigest;
        if (!IsFlaky(ticket.SubjectState, definitionDigest, environmentDigest))
        {
            TaskEvidenceRecord? hit = FindCleanEvidence(ticket.SubjectState, definitionDigest, environmentDigest);
            if (hit is not null)
                return new RegistrationResult(RegistrationStatus.RecordedClean, TaskReasons.Reused, hit, Reused: true);
        }

        VerificationVerdict? verdict;
        try
        {
            verdict = await verifier.VerifyAsync(new VerificationRequest(ticket, actual.Definition, null), ct)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception e)
        {
            return RegistrationResult.Reject(TaskReasons.VerifierFailed, e.GetType().Name + ": " + e.Message);
        }
        return CompleteRegistration(ticket, actual, check.Violations, claim: null, verdict, ct);
    }

    /// <summary>Register a reported guest/runner observation after the trusted verifier attests it.
    /// Nothing is stored when the verifier rejects, is unavailable or returns a mismatched attestation.</summary>
    public async ValueTask<RegistrationResult> RegisterAsync(VerificationTicket ticket, ExecutionObservation observation,
        ITrustedVerifier verifier, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(ticket);
        ArgumentNullException.ThrowIfNull(observation);
        ArgumentNullException.ThrowIfNull(verifier);
        TicketCheck check = TaskBindings.ValidateTicket(Store, ticket, ct);
        if (!check.Ok) return RegistrationResult.Reject(check.Code, check.Reason);
        if (check.Violations.Count != 0)
            return RegistrationResult.Reject(TaskReasons.ProtectedInputTouched,
                "Candidate changes: " + string.Join(", ", check.Violations));
        TargetDefinition actual = check.Target!;
        var observationCheck = TaskBindings.CheckObservation(ticket, actual, check.Violations, observation);
        if (!observationCheck.Ok)
            return RegistrationResult.Reject(observationCheck.Code, observationCheck.Reason);

        VerificationVerdict? verdict;
        try
        {
            verdict = await verifier.VerifyAsync(new VerificationRequest(ticket, actual.Definition, observation), ct)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception e)
        {
            return RegistrationResult.Reject(TaskReasons.VerifierFailed, e.GetType().Name + ": " + e.Message);
        }
        return CompleteRegistration(ticket, actual, check.Violations, observation, verdict, ct);
    }

    /// <summary>Compose candidates, then either run the trusted verifier (claim null) or verify the
    /// supplied composed-state observation. Conflicts and unknown bases never produce a ticket.</summary>
    public async ValueTask<ComposeCheckResult> ComposeCheckAsync(TargetDefinition target,
        IReadOnlyList<GenerationId> candidates, string taskId, string attemptId, ITrustedVerifier verifier,
        ExecutionObservation? claim = null, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(verifier);
        CompositeBinding binding = TaskBindings.BindComposite(Store, target, candidates, taskId, attemptId, ct);
        if (binding.Status != CompositeStatus.Composed || binding.Ticket is null)
            return new ComposeCheckResult(binding, null);
        RegistrationResult registration = claim is null
            ? await CheckAsync(binding.Ticket, verifier, ct).ConfigureAwait(false)
            : await RegisterAsync(binding.Ticket, claim, verifier, ct).ConfigureAwait(false);
        return new ComposeCheckResult(binding, registration);
    }

    public bool IsFlaky(StateId state, string definitionDigest, string environmentDigest)
    {
        List<TaskEvidenceRecord> clean = KeyRecords(state, definitionDigest, environmentDigest)
            .Where(static r => r.CleanEligible).ToList();
        return clean.Any(static r => r.ExitCode == 0) && clean.Any(static r => r.ExitCode != 0);
    }

    /// <summary>Lookup only. Returns a clean pass for this state/definition/environment, never executes.</summary>
    public TaskEvidenceRecord? FindCleanEvidence(StateId state, string definitionDigest, string environmentDigest)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(definitionDigest);
        ArgumentException.ThrowIfNullOrWhiteSpace(environmentDigest);
        List<TaskEvidenceRecord> clean = KeyRecords(state, definitionDigest, environmentDigest)
            .Where(static r => r.CleanEligible).ToList();
        if (clean.Any(static r => r.ExitCode == 0) && clean.Any(static r => r.ExitCode != 0)) return null;
        return clean.Where(static r => r.ExitCode == 0)
            .OrderByDescending(static r => r.VerifiedAt, StringComparer.Ordinal)
            .ThenByDescending(static r => r.RecordId, StringComparer.Ordinal)
            .FirstOrDefault();
    }

    public IReadOnlyList<TaskEvidenceRecord> Records() => LoadRecords();

    /// <summary>Export-time evidence query. Reads the current target head, compares the expected
    /// environment fingerprint and returns a decision without invoking any verifier or command.</summary>
    public ExportDecision QueryExport(RefName targetRef, string definitionPath, EnvironmentFingerprint expectedEnvironment)
    {
        ArgumentNullException.ThrowIfNull(expectedEnvironment);
        TargetDefinition target;
        try { target = TaskBindings.LoadTarget(Store, targetRef, definitionPath, expectedEnvironment); }
        catch (TaskBindingException e) { return new ExportDecision(false, e.Code, null); }
        catch (Exception e) when (e is IOException or InvalidDataException or FileNotFoundException or DirectoryNotFoundException)
        {
            return new ExportDecision(false, TaskReasons.TargetUnavailable, null);
        }
        return QueryExportCore(target, expectedEnvironment);
    }

    /// <summary>Export query against a pinned target binding; rejects when the target ref moved.</summary>
    public ExportDecision QueryExport(TargetDefinition target, EnvironmentFingerprint expectedEnvironment)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(expectedEnvironment);
        if (!Store.TryGetRef(target.TargetRef, out GenerationId head) || head != target.TargetGeneration)
            return new ExportDecision(false, TaskReasons.TargetMoved, null);
        return QueryExportCore(target, expectedEnvironment);
    }

    private ExportDecision QueryExportCore(TargetDefinition target, EnvironmentFingerprint expectedEnvironment)
    {
        TargetDefinition actual;
        try { actual = TaskBindings.Rehydrate(Store, target); }
        catch (TaskBindingException e) { return new ExportDecision(false, e.Code, null); }
        try { expectedEnvironment.Validate(); }
        catch (ArgumentException) { return new ExportDecision(false, TaskReasons.EnvironmentMismatch, null); }
        string environmentDigest = actual.EnvironmentDigest;
        if (!string.Equals(expectedEnvironment.Digest, environmentDigest, StringComparison.Ordinal))
            return new ExportDecision(false, TaskReasons.EnvironmentMismatch, null,
                actual.TargetGeneration, actual.TargetState, actual.DefinitionDigest, environmentDigest);

        string definitionDigest = actual.DefinitionDigest;
        if (IsFlaky(actual.TargetState, definitionDigest, environmentDigest))
            return new ExportDecision(false, TaskReasons.Flaky, null,
                actual.TargetGeneration, actual.TargetState, definitionDigest, environmentDigest);
        TaskEvidenceRecord? hit = FindCleanEvidence(actual.TargetState, definitionDigest, environmentDigest);
        if (hit is not null)
            return new ExportDecision(true, TaskReasons.Allowed, hit,
                actual.TargetGeneration, actual.TargetState, definitionDigest, environmentDigest);
        TaskEvidenceRecord? failure = FindCleanFailure(actual.TargetState, definitionDigest, environmentDigest);
        return new ExportDecision(false, failure is not null ? TaskReasons.CheckFailed : TaskReasons.MissingCleanEvidence,
            null, actual.TargetGeneration, actual.TargetState, definitionDigest, environmentDigest);
    }

    /// <summary>Advance-time query. Lookup only; recomputes composition and checks clean evidence
    /// for the composed state. A failed composed check or a conflict blocks advance.</summary>
    public AdvanceDecision QueryAdvance(TargetDefinition target, IReadOnlyList<GenerationId> candidates,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(candidates);
        if (candidates.Count == 0) return new AdvanceDecision(false, TaskReasons.MissingCandidates);
        if (!Store.TryGetRef(target.TargetRef, out GenerationId head) || head != target.TargetGeneration)
            return new AdvanceDecision(false, TaskReasons.TargetMoved);
        TargetDefinition actual;
        try { actual = TaskBindings.Rehydrate(Store, target, ct); }
        catch (TaskBindingException e) { return new AdvanceDecision(false, e.Code); }

        StateComposeResult composed = Store.Compose(actual.TargetGeneration, candidates, ct);
        if (composed.Status == ComposeStatus.Conflicted)
        {
            return new AdvanceDecision(false, TaskReasons.ComposeConflicted, null, null,
                composed.Conflicts.Select(static c => c.Path).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray());
        }
        if (composed.Status == ComposeStatus.BaseUnknown)
            return new AdvanceDecision(false, TaskReasons.ComposeBaseUnknown);
        if (composed.Head is not { } composedHead || composed.State is not { } composedState)
            return new AdvanceDecision(false, TaskReasons.MissingCompositeEvidence);
        if (Store.GetStateId(composedHead, ct) != composedState)
            return new AdvanceDecision(false, TaskReasons.MissingCompositeEvidence);

        string[] violations = InputProtection.ChangedProtectedPaths(Store, actual.TargetGeneration, composedHead,
            actual.Definition, actual.DefinitionPath, ct);
        if (violations.Length != 0)
            return new AdvanceDecision(false, TaskReasons.ProtectedInputTouched, composedHead, composedState,
                null, violations);

        string definitionDigest = actual.DefinitionDigest;
        string environmentDigest = actual.EnvironmentDigest;
        if (IsFlaky(composedState, definitionDigest, environmentDigest))
            return new AdvanceDecision(false, TaskReasons.Flaky, composedHead, composedState);
        TaskEvidenceRecord? hit = FindCleanEvidence(composedState, definitionDigest, environmentDigest);
        if (hit is not null)
            return new AdvanceDecision(true, TaskReasons.Allowed, composedHead, composedState, null, null, hit);
        TaskEvidenceRecord? failure = FindCleanFailure(composedState, definitionDigest, environmentDigest);
        return new AdvanceDecision(false,
            failure is not null ? TaskReasons.CompositeCheckFailed : TaskReasons.MissingCompositeEvidence,
            composedHead, composedState);
    }

    private RegistrationResult CompleteRegistration(VerificationTicket ticket, TargetDefinition actual,
        IReadOnlyList<string> violations, ExecutionObservation? claim, VerificationVerdict? verdict,
        CancellationToken ct)
    {
        if (verdict is null) return RegistrationResult.Reject(TaskReasons.VerifierInvalid, "Verifier returned null.");
        if (!Enum.IsDefined(verdict.Outcome)) return RegistrationResult.Reject(TaskReasons.VerifierInvalid, "Unknown outcome.");
        if (!Canonical.IsSafeText(verdict.VerifierIdentity, 256))
            return RegistrationResult.Reject(TaskReasons.VerifierInvalid, "Verifier identity is missing.");
        if (verdict.Outcome != VerificationOutcome.Verified)
        {
            string code = verdict.Outcome == VerificationOutcome.Rejected
                ? TaskReasons.VerificationRejected : TaskReasons.VerificationUnverifiable;
            return RegistrationResult.Reject(code, verdict.Reason);
        }
        if (verdict.Attested is null)
            return RegistrationResult.Reject(TaskReasons.VerifierInvalid, "Verified verdict has no attested observation.");
        if (string.IsNullOrWhiteSpace(verdict.ProofDigest) || verdict.ProofDigest.Length > 1024 ||
            verdict.ProofDigest.Any(char.IsControl))
            return RegistrationResult.Reject(TaskReasons.VerifierInvalid, "Verified verdict has no proof digest.");

        var attestedCheck = TaskBindings.CheckObservation(ticket, actual, violations, verdict.Attested);
        if (!attestedCheck.Ok)
            return RegistrationResult.Reject(TaskReasons.VerifierBindingMismatch,
                attestedCheck.Code + ": " + attestedCheck.Reason);
        if (claim is not null && !Equals(verdict.Attested, claim))
            return RegistrationResult.Reject(TaskReasons.VerifierBindingMismatch,
                "Verifier attested a different observation than the supplied claim.");

        ExecutionObservation attested = verdict.Attested;
        bool stateUnchanged = attested.BeforeState == attested.AfterState;
        bool clean = stateUnchanged && attested.CleanObservation && violations.Count == 0;
        string? rejection = clean ? null
            : !stateUnchanged ? TaskReasons.InputMutated
            : !attested.CleanObservation ? TaskReasons.ObservationNotClean
            : TaskReasons.ProtectedInputTouched;

        var candidateStates = new List<string>(ticket.CandidateGenerations.Count);
        foreach (GenerationId candidate in ticket.CandidateGenerations)
            candidateStates.Add(Store.GetStateId(candidate, ct).Value);

        TaskEvidenceRecord record = BuildRecord(ticket, actual, verdict, attested, candidateStates,
            stateUnchanged, clean, rejection);
        TaskEvidenceRecord stored = PersistRecord(record);
        RegistrationStatus status = stored.CleanEligible
            ? RegistrationStatus.RecordedClean : RegistrationStatus.RecordedNonClean;
        return new RegistrationResult(status, stored.CleanEligible ? TaskReasons.Allowed : stored.CleanRejectionReason ?? TaskReasons.ObservationNotClean, stored);
    }

    private static TaskEvidenceRecord BuildRecord(VerificationTicket ticket, TargetDefinition actual,
        VerificationVerdict verdict, ExecutionObservation attested, IReadOnlyList<string> candidateStates,
        bool stateUnchanged, bool clean, string? rejection)
    {
        string ticketId = ticket.TicketId;
        string proof = verdict.ProofDigest!;
        string verifierIdentity = verdict.VerifierIdentity;
        string candidateList = string.Join(",", ticket.CandidateGenerations.Select(static g => g.Value));
        string candidateStateList = string.Join(",", candidateStates);
        string inputDigest = Canonical.HashDomain("task-input-v1",
            actual.TargetState.Value, ticket.SubjectState.Value, ticket.DefinitionDigest,
            actual.EnvironmentDigest, candidateList, candidateStateList);
        string resultDigest = Canonical.HashDomain("task-result-v1",
            inputDigest, attested.ExitCode.ToString(CultureInfo.InvariantCulture), attested.OutputDigest,
            clean ? "clean" : "non-clean:" + (rejection ?? ""));
        string recordId = Canonical.HashDomain("task-record-v1",
            ticketId, verifierIdentity, proof, attested.TicketId, attested.TaskId, attested.AttemptId,
            attested.Kind.ToString(), attested.TargetGeneration.Value, attested.TargetState.Value,
            attested.SubjectGeneration.Value, attested.BeforeState.Value, attested.AfterState.Value,
            attested.DefinitionDigest, attested.EnvironmentDigest, attested.Command, attested.Shell,
            attested.ExitCode.ToString(CultureInfo.InvariantCulture), attested.OutputDigest,
            attested.CleanObservation ? "clean-observation" : "non-clean-observation",
            attested.MachineIdentity, attested.Runtime, attested.Provenance ?? "", candidateList,
            candidateStateList, rejection ?? "");

        return new TaskEvidenceRecord
        {
            Schema = TaskEvidenceRecord.CurrentSchema,
            RecordId = recordId,
            TicketId = ticketId,
            Kind = ticket.Kind,
            TaskId = ticket.TaskId,
            AttemptId = ticket.AttemptId,
            TargetRef = actual.TargetRef.Value,
            TargetGeneration = actual.TargetGeneration.Value,
            TargetState = actual.TargetState.Value,
            DefinitionPath = actual.DefinitionPath,
            SubjectGeneration = ticket.SubjectGeneration.Value,
            SubjectState = ticket.SubjectState.Value,
            BeforeState = attested.BeforeState.Value,
            AfterState = attested.AfterState.Value,
            CandidateGenerations = ticket.CandidateGenerations.Select(static g => g.Value).ToArray(),
            CandidateStates = candidateStates.ToArray(),
            DefinitionDigest = actual.DefinitionDigest,
            EnvironmentDigest = actual.EnvironmentDigest,
            Command = attested.Command,
            Shell = attested.Shell,
            ExitCode = attested.ExitCode,
            OutputDigest = attested.OutputDigest,
            CleanObservation = attested.CleanObservation,
            StateUnchanged = stateUnchanged,
            CleanEligible = clean,
            CleanRejectionReason = rejection,
            MachineIdentity = attested.MachineIdentity,
            Runtime = attested.Runtime,
            VerifierIdentity = verifierIdentity,
            VerifierProofDigest = proof,
            VerifiedAt = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture),
            InputDigest = inputDigest,
            ResultDigest = resultDigest,
        };
    }

    private TaskEvidenceRecord PersistRecord(TaskEvidenceRecord record)
    {
        string recordsDirectory = Path.Combine(Root, "records");
        string path = Path.Combine(recordsDirectory, record.RecordId + ".json");
        using FileStream guard = AcquireLock();
        Directory.CreateDirectory(recordsDirectory);
        if (File.Exists(path)) return ReadRecord(path);
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(record, JsonOptions);
        string temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                stream.Write(bytes, 0, bytes.Length);
                stream.Flush(flushToDisk: true);
            }
            try { File.Move(temporary, path, overwrite: false); }
            catch (IOException) when (File.Exists(path)) { /* identical record won a race */ }
            return File.Exists(path) ? ReadRecord(path) : record;
        }
        finally
        {
            try { if (File.Exists(temporary)) File.Delete(temporary); } catch (IOException) { }
        }
    }

    private FileStream AcquireLock()
    {
        Directory.CreateDirectory(Root);
        string path = Path.Combine(Root, ".lock");
        long deadline = Environment.TickCount64 + 30_000;
        while (true)
        {
            try { return new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None); }
            catch (IOException e) when ((e.HResult & 0xffff) is 11 or 32 or 33 && Environment.TickCount64 < deadline)
            {
                Thread.Sleep(20);
            }
        }
    }

    private TaskEvidenceRecord? FindCleanFailure(StateId state, string definitionDigest, string environmentDigest) =>
        KeyRecords(state, definitionDigest, environmentDigest)
            .Where(static r => r.CleanEligible && r.ExitCode != 0)
            .OrderByDescending(static r => r.VerifiedAt, StringComparer.Ordinal)
            .ThenByDescending(static r => r.RecordId, StringComparer.Ordinal)
            .FirstOrDefault();

    private List<TaskEvidenceRecord> KeyRecords(StateId state, string definitionDigest, string environmentDigest) =>
        LoadRecords().Where(r =>
            string.Equals(r.SubjectState, state.Value, StringComparison.Ordinal) &&
            string.Equals(r.DefinitionDigest, definitionDigest, StringComparison.Ordinal) &&
            string.Equals(r.EnvironmentDigest, environmentDigest, StringComparison.Ordinal)).ToList();

    private List<TaskEvidenceRecord> LoadRecords()
    {
        string recordsDirectory = Path.Combine(Root, "records");
        var records = new List<TaskEvidenceRecord>();
        if (!Directory.Exists(recordsDirectory)) return records;
        string[] files = Directory.GetFiles(recordsDirectory, "*.json");
        Array.Sort(files, StringComparer.Ordinal);
        foreach (string file in files)
        {
            TaskEvidenceRecord record = ReadRecord(file);
            if (!string.Equals(record.RecordId, Path.GetFileNameWithoutExtension(file), StringComparison.Ordinal))
                throw new InvalidDataException("Evidence record id does not match its file name: " + file);
            records.Add(record);
        }
        return records;
    }

    private static TaskEvidenceRecord ReadRecord(string path)
    {
        TaskEvidenceRecord? record;
        try
        {
            using FileStream stream = new(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
            record = JsonSerializer.Deserialize<TaskEvidenceRecord>(stream, JsonOptions);
        }
        catch (JsonException e) { throw new InvalidDataException("Invalid evidence record: " + path, e); }
        if (record is null || !string.Equals(record.Schema, TaskEvidenceRecord.CurrentSchema, StringComparison.Ordinal))
            throw new InvalidDataException("Unsupported evidence record: " + path);
        if (!Canonical.IsHex64(record.RecordId) || !Canonical.IsHex64(record.DefinitionDigest) ||
            !Canonical.IsHex64(record.EnvironmentDigest) || !Canonical.IsHex64(record.OutputDigest))
            throw new InvalidDataException("Evidence record has invalid digests: " + path);
        if (record.CandidateGenerations is null || record.CandidateStates is null)
            throw new InvalidDataException("Evidence record has no candidate list: " + path);
        return record;
    }
}

/// <summary>Caller-supplied trusted verifier seam (for example a Chrix guest receipt verifier).</summary>
public interface ITrustedVerifier
{
    /// <summary>
    /// Verify the request. When request.Claim is non-null, attest only if the claim is exact and
    /// independently verified against the real execution/machine state. When Claim is null, execute
    /// or attest the check through the trusted path and return the actual observation. Must not
    /// fabricate success or write Starry's slot evidence log.
    /// </summary>
    ValueTask<VerificationVerdict> VerifyAsync(VerificationRequest request, CancellationToken ct = default);
}
