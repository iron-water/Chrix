// SPDX-License-Identifier: GPL-2.0-or-later
using System.Collections.Concurrent;
using System.Text.RegularExpressions;
using Starry;
using Starry.Store;

namespace StarryTasks;

/// <summary>
/// Reads target-owned definitions and candidate/composed states from a real SnapshotStore and
/// produces immutable verification tickets. All facts are re-read from storage; nothing is trusted
/// from the caller's record instance alone.
/// </summary>
public static class TaskBindings
{
    public static TargetDefinition LoadTarget(SnapshotStore store, RefName targetRef, string definitionPath,
        EnvironmentFingerprint environment, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(environment);
        string path = Canonical.NormalizeRelativePath(definitionPath);
        GenerationId generation;
        try { generation = store.GetRef(targetRef); }
        catch (FileNotFoundException) { throw new TaskBindingException(TaskReasons.TargetUnavailable, "Target ref was not found: " + targetRef); }
        catch (DirectoryNotFoundException) { throw new TaskBindingException(TaskReasons.TargetUnavailable, "Target ref was not found: " + targetRef); }
        catch (InvalidDataException e) { throw new TaskBindingException(TaskReasons.TargetUnavailable, "Target ref is invalid: " + e.Message); }
        return ReadTarget(store, targetRef, generation, path, environment, ct);
    }

    public static TargetDefinition Rehydrate(SnapshotStore store, TargetDefinition target, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(target);
        string path = Canonical.NormalizeRelativePath(target.DefinitionPath);
        if (target.Environment is null)
            throw new TaskBindingException(TaskReasons.EnvironmentMismatch, "Target binding has no environment fingerprint.");
        string declaredEnvironment;
        try { declaredEnvironment = target.Environment.Digest; }
        catch (ArgumentException e) { throw new TaskBindingException(TaskReasons.EnvironmentMismatch, e.Message); }
        if (!string.Equals(declaredEnvironment, target.EnvironmentDigest, StringComparison.Ordinal))
            throw new TaskBindingException(TaskReasons.EnvironmentMismatch, "Target environment digest does not match its fingerprint.");
        CheckDefinition declared;
        string declaredDigest;
        try
        {
            declared = target.Definition;
            declaredDigest = declared.Digest;
            declared.Validate();
        }
        catch (Exception e) when (e is ArgumentException or NullReferenceException)
        {
            throw new TaskBindingException(TaskReasons.DefinitionMismatch, "Target definition record is invalid: " + e.Message);
        }
        if (!string.Equals(declaredDigest, target.DefinitionDigest, StringComparison.Ordinal))
            throw new TaskBindingException(TaskReasons.DefinitionMismatch, "Target definition record was modified after loading.");
        TargetDefinition actual = ReadTarget(store, target.TargetRef, target.TargetGeneration, path, target.Environment, ct);
        if (!string.Equals(actual.DefinitionDigest, target.DefinitionDigest, StringComparison.Ordinal))
            throw new TaskBindingException(TaskReasons.DefinitionMismatch, "Stored check definition no longer matches the binding.");
        if (actual.TargetState != target.TargetState)
            throw new TaskBindingException(TaskReasons.StateMismatch, "Target state no longer matches the binding.");
        if (!string.Equals(actual.EnvironmentDigest, target.EnvironmentDigest, StringComparison.Ordinal))
            throw new TaskBindingException(TaskReasons.EnvironmentMismatch, "Target environment binding changed.");
        return actual;
    }

    public static VerificationTicket BindTargetHead(SnapshotStore store, TargetDefinition target,
        string taskId, string attemptId, CancellationToken ct = default)
    {
        TargetDefinition actual = Rehydrate(store, target, ct);
        return CreateTicket(VerificationKind.TargetHead, taskId, attemptId, actual,
            actual.TargetGeneration, actual.TargetState, [], [], ct);
    }

    public static VerificationTicket BindCandidate(SnapshotStore store, TargetDefinition target,
        GenerationId candidateGeneration, string taskId, string attemptId, CancellationToken ct = default)
    {
        TargetDefinition actual = Rehydrate(store, target, ct);
        StateId candidateState = store.GetStateId(candidateGeneration, ct);
        string[] violations = InputProtection.ChangedProtectedPaths(store, actual.TargetGeneration, candidateGeneration,
            actual.Definition, actual.DefinitionPath, ct);
        return CreateTicket(VerificationKind.Candidate, taskId, attemptId, actual,
            candidateGeneration, candidateState, [], violations, ct);
    }

    public static CompositeBinding BindComposite(SnapshotStore store, TargetDefinition target,
        IReadOnlyList<GenerationId> candidates, string taskId, string attemptId, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(candidates);
        if (candidates.Count == 0) throw new ArgumentException("At least one candidate is required.", nameof(candidates));
        TargetDefinition actual = Rehydrate(store, target, ct);
        if (!store.TryGetRef(actual.TargetRef, out GenerationId head) || head != actual.TargetGeneration)
            return new(CompositeStatus.TargetMoved, null, null, [], null, []);

        StateComposeResult composed = store.Compose(actual.TargetGeneration, candidates, ct);
        if (composed.Status == ComposeStatus.Conflicted)
            return new(CompositeStatus.Conflicted, null, null, composed.Conflicts, null, []);
        if (composed.Status == ComposeStatus.BaseUnknown)
            return new(CompositeStatus.BaseUnknown, null, null, [], null, []);
        if (composed.Head is not { } composedHead || composed.State is not { } composedState)
            throw new InvalidDataException("Composition reported success without a head or state.");
        StateId verified = store.GetStateId(composedHead, ct);
        if (verified != composedState)
            throw new InvalidDataException("Composed generation state does not match the composed state id.");
        string[] violations = InputProtection.ChangedProtectedPaths(store, actual.TargetGeneration, composedHead,
            actual.Definition, actual.DefinitionPath, ct);
        VerificationTicket ticket = CreateTicket(VerificationKind.Composite, taskId, attemptId, actual,
            composedHead, composedState, candidates, violations, ct);
        return new(CompositeStatus.Composed, composedHead, composedState, [], ticket, violations);
    }

    internal static TicketCheck ValidateTicket(SnapshotStore store, VerificationTicket ticket, CancellationToken ct = default)
    {
        if (ticket is null) return TicketCheck.Fail(TaskReasons.TicketInvalid, "Ticket is null.");
        if (!Canonical.IsSafeToken(ticket.TaskId) || !Canonical.IsSafeToken(ticket.AttemptId))
            return TicketCheck.Fail(TaskReasons.TicketInvalid, "Task or attempt id is invalid.");
        if (ticket.Target is null) return TicketCheck.Fail(TaskReasons.TicketInvalid, "Ticket has no target binding.");

        TargetDefinition actual;
        try { actual = Rehydrate(store, ticket.Target, ct); }
        catch (TaskBindingException e) { return TicketCheck.Fail(e.Code, e.Message); }

        if (ticket.Environment is null || !string.Equals(ticket.EnvironmentDigest, actual.EnvironmentDigest, StringComparison.Ordinal) ||
            !string.Equals(ticket.Environment.Digest, actual.EnvironmentDigest, StringComparison.Ordinal))
            return TicketCheck.Fail(TaskReasons.EnvironmentMismatch, "Ticket environment differs from the target binding environment.");
        if (!string.Equals(ticket.DefinitionDigest, actual.DefinitionDigest, StringComparison.Ordinal))
            return TicketCheck.Fail(TaskReasons.DefinitionMismatch, "Ticket definition digest differs from stored definition.");

        StateId subjectState;
        try { subjectState = store.GetStateId(ticket.SubjectGeneration, ct); }
        catch (Exception e) when (e is IOException or InvalidDataException or FileNotFoundException)
        {
            return TicketCheck.Fail(TaskReasons.StateMismatch, "Subject generation is unavailable: " + e.Message);
        }
        if (subjectState != ticket.SubjectState)
            return TicketCheck.Fail(TaskReasons.StateMismatch, "Subject generation state changed after binding.");

        switch (ticket.Kind)
        {
            case VerificationKind.TargetHead when ticket.SubjectGeneration != actual.TargetGeneration || ticket.CandidateGenerations.Count != 0:
                return TicketCheck.Fail(TaskReasons.TicketInvalid, "TargetHead ticket must point at the target generation only.");
            case VerificationKind.Candidate when ticket.CandidateGenerations.Count != 0:
                return TicketCheck.Fail(TaskReasons.TicketInvalid, "Candidate ticket must not carry a composed candidate list.");
            case VerificationKind.Composite when ticket.CandidateGenerations.Count == 0:
                return TicketCheck.Fail(TaskReasons.TicketInvalid, "Composite ticket requires candidate generations.");
        }

        string[] violations;
        try
        {
            violations = InputProtection.ChangedProtectedPaths(store, actual.TargetGeneration, ticket.SubjectGeneration,
                actual.Definition, actual.DefinitionPath, ct);
        }
        catch (Exception e) when (e is IOException or InvalidDataException)
        {
            return TicketCheck.Fail(TaskReasons.TicketInvalid, "Could not inspect protected inputs: " + e.Message);
        }
        if (!violations.AsSpan().SequenceEqual(ticket.ProtectedViolations.ToArray()))
            return TicketCheck.Fail(TaskReasons.TicketInvalid, "Ticket protected-input list does not match stored facts.");

        string expectedId = ComputeTicketId(ticket.Kind, ticket.TaskId, ticket.AttemptId, actual,
            ticket.SubjectGeneration, ticket.SubjectState, ticket.CandidateGenerations, violations);
        if (!string.Equals(expectedId, ticket.TicketId, StringComparison.Ordinal))
            return TicketCheck.Fail(TaskReasons.TicketInvalid, "Ticket id does not match its bound facts.");
        return new TicketCheck(true, TaskReasons.Allowed, actual, subjectState, violations, null);
    }

    internal static (bool Ok, string Code, string Reason) CheckObservation(VerificationTicket ticket,
        TargetDefinition actual, IReadOnlyList<string> actualViolations, ExecutionObservation observation)
    {
        try { observation.Validate(); }
        catch (ArgumentException e) { return (false, TaskReasons.ObservationMismatch, e.Message); }

        if (!string.Equals(observation.TicketId, ticket.TicketId, StringComparison.Ordinal))
            return (false, TaskReasons.TicketMismatch, "Observation names a different ticket.");
        if (observation.TaskId != ticket.TaskId || observation.AttemptId != ticket.AttemptId || observation.Kind != ticket.Kind ||
            observation.TargetGeneration != actual.TargetGeneration || observation.TargetState != actual.TargetState ||
            observation.SubjectGeneration != ticket.SubjectGeneration)
            return (false, TaskReasons.ObservationMismatch, "Observation binding does not match the ticket.");
        if (observation.BeforeState != ticket.SubjectState)
            return (false, TaskReasons.StateMismatch, "Observation before-state does not match the bound subject state.");
        if (!string.Equals(observation.DefinitionDigest, actual.DefinitionDigest, StringComparison.Ordinal) ||
            observation.Command != actual.Definition.Command || observation.Shell != actual.Definition.Shell)
            return (false, TaskReasons.DefinitionMismatch, "Observation was produced with another check definition.");
        if (!string.Equals(observation.EnvironmentDigest, actual.EnvironmentDigest, StringComparison.Ordinal) ||
            observation.Runtime != actual.Environment.Runtime)
            return (false, TaskReasons.EnvironmentMismatch, "Observation environment differs from the target environment fingerprint.");
        if (!string.Equals(observation.MachineIdentity, actual.Definition.MachineIdentity, StringComparison.Ordinal))
            return (false, TaskReasons.MachineIdentityMismatch, "Observation machine identity differs from the target definition.");
        if (actualViolations.Count != 0 || ticket.ProtectedViolations.Count != 0)
            return (false, TaskReasons.ProtectedInputTouched, "Candidate changed the check definition or protected inputs.");
        return (true, TaskReasons.Allowed, "");
    }

    internal static string ComputeTicketId(VerificationKind kind, string taskId, string attemptId,
        TargetDefinition target, GenerationId subjectGeneration, StateId subjectState,
        IReadOnlyList<GenerationId> candidateGenerations, IReadOnlyList<string> violations) =>
        Canonical.HashDomain("verification-ticket-v1",
            kind.ToString(), taskId, attemptId, target.TargetRef.Value, target.TargetGeneration.Value,
            target.TargetState.Value, target.DefinitionPath, target.DefinitionDigest, subjectGeneration.Value,
            subjectState.Value, string.Join(",", candidateGenerations.Select(static g => g.Value)),
            string.Join("\n", violations));

    private static VerificationTicket CreateTicket(VerificationKind kind, string taskId, string attemptId,
        TargetDefinition actual, GenerationId subjectGeneration, StateId subjectState,
        IReadOnlyList<GenerationId> candidates, IReadOnlyList<string> violations, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (!Canonical.IsSafeToken(taskId)) throw new ArgumentException("Task id is empty or invalid.", nameof(taskId));
        if (!Canonical.IsSafeToken(attemptId)) throw new ArgumentException("Attempt id is empty or invalid.", nameof(attemptId));
        GenerationId[] candidateCopy = [.. candidates];
        string[] violationCopy = [.. violations];
        string id = ComputeTicketId(kind, taskId, attemptId, actual, subjectGeneration, subjectState, candidateCopy, violationCopy);
        return new VerificationTicket(id, kind, taskId, attemptId, actual, subjectGeneration, subjectState,
            candidateCopy, violationCopy);
    }

    private static TargetDefinition ReadTarget(SnapshotStore store, RefName targetRef, GenerationId generation,
        string definitionPath, EnvironmentFingerprint environment, CancellationToken ct)
    {
        string environmentDigest;
        try
        {
            environment.Validate();
            environmentDigest = environment.Digest;
        }
        catch (ArgumentException e) { throw new TaskBindingException(TaskReasons.EnvironmentMismatch, e.Message); }
        TreeManifest manifest;
        try { manifest = store.Manifest(generation); }
        catch (Exception e) when (e is IOException or InvalidDataException or FileNotFoundException)
        {
            throw new TaskBindingException(TaskReasons.TargetUnavailable, "Target generation is unavailable: " + e.Message);
        }
        TreeEntry? entry = manifest.GetEntry(definitionPath);
        if (entry is null || entry.Kind != EntryKind.File)
            throw new TaskBindingException(TaskReasons.DefinitionMissing, "Check definition file was not found: " + definitionPath);
        if (entry.SnapshotOnly)
            throw new TaskBindingException("DefinitionInvalid", "Check definition cannot be a snapshot-only entry.");
        if (entry.Length > DefinitionCodec.MaxBytes)
            throw new TaskBindingException("DefinitionInvalid", "Check definition file exceeds the size limit.");

        byte[] bytes;
        using (Stream stream = store.OpenRead(generation, definitionPath))
        using (var buffer = new MemoryStream(checked((int)Math.Max(0, entry.Length))))
        {
            byte[] chunk = new byte[16 * 1024];
            int read;
            while ((read = stream.Read(chunk, 0, chunk.Length)) > 0)
            {
                if (buffer.Length + read > DefinitionCodec.MaxBytes)
                    throw new TaskBindingException("DefinitionInvalid", "Check definition stream exceeds the size limit.");
                buffer.Write(chunk, 0, read);
            }
            bytes = buffer.ToArray();
        }
        if (bytes.LongLength != entry.Length)
            throw new TaskBindingException("DefinitionInvalid", "Check definition length does not match its manifest entry.");
        if (!string.IsNullOrEmpty(entry.Sha256) && !string.Equals(Canonical.Sha256Hex(bytes), entry.Sha256, StringComparison.OrdinalIgnoreCase))
            throw new TaskBindingException("DefinitionInvalid", "Check definition bytes do not match the manifest digest.");
        CheckDefinition definition = DefinitionCodec.Parse(bytes);
        string digest = CheckDefinition.ComputeDigest(definition);
        StateId state = store.GetStateId(generation, ct);
        return new TargetDefinition(targetRef, generation, state, definitionPath, definition, digest,
            environment, environmentDigest);
    }
}

internal sealed record TicketCheck(bool Ok, string Code, TargetDefinition? Target, StateId? SubjectState,
    IReadOnlyList<string> Violations, string? Reason)
{
    public static TicketCheck Fail(string code, string reason) => new(false, code, null, null, [], reason);
}

/// <summary>Protected-input discovery on top of SnapshotStore logical deltas.</summary>
internal static class InputProtection
{
    private static readonly ConcurrentDictionary<(string Pattern, bool IgnoreCase), Regex> Patterns = new();

    public static string[] ChangedProtectedPaths(SnapshotStore store, GenerationId from, GenerationId to,
        CheckDefinition definition, string definitionPath, CancellationToken ct)
    {
        if (from == to) return [];
        string normalizedDefinition = Canonical.NormalizeRelativePath(definitionPath);
        IReadOnlyList<TreeChange> changes = store.DiffLogicalDelta(from, to, ct: ct).Changes;
        var hits = new SortedSet<string>(StringComparer.Ordinal);
        foreach (TreeChange change in changes)
        {
            ct.ThrowIfCancellationRequested();
            Consider(change.RelativePath);
            if (change.Before is { } before) Consider(before.RelativePath);
            if (change.After is { } after) Consider(after.RelativePath);
        }
        return [.. hits];

        void Consider(string raw)
        {
            string path;
            try { path = Canonical.NormalizeRelativePath(raw); }
            catch (ArgumentException) { return; }
            if (IsProtected(definition, normalizedDefinition, path)) hits.Add(path);
        }
    }

    public static bool IsProtected(CheckDefinition definition, string normalizedDefinitionPath, string normalizedPath)
    {
        StringComparison comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (string.Equals(normalizedPath, normalizedDefinitionPath, comparison)) return true;
        foreach (string pattern in definition.Inputs)
            if (MatchesGlob(pattern, normalizedPath)) return true;
        return false;
    }

    private static bool MatchesGlob(string pattern, string path)
    {
        bool ignoreCase = OperatingSystem.IsWindows();
        Regex regex = Patterns.GetOrAdd((pattern, ignoreCase), static key =>
        {
            string normalized = key.Pattern.Replace('\\', '/');
            if (normalized.StartsWith("./", StringComparison.Ordinal)) normalized = normalized[2..];
            normalized = normalized.TrimStart('/');
            if (normalized.EndsWith('/')) normalized += "**";
            bool anchored = normalized.Contains('/');
            string expression = Regex.Escape(normalized)
                .Replace(@"\*\*/", "(?:.*/)?", StringComparison.Ordinal)
                .Replace(@"\*\*", ".*", StringComparison.Ordinal)
                .Replace(@"\*", "[^/]*", StringComparison.Ordinal)
                .Replace(@"\?", "[^/]", StringComparison.Ordinal);
            RegexOptions options = RegexOptions.NonBacktracking | RegexOptions.CultureInvariant |
                (key.IgnoreCase ? RegexOptions.IgnoreCase : RegexOptions.None);
            return new Regex((anchored ? "^" : "^(?:.*/)?") + expression + @"\z", options);
        });
        return regex.IsMatch(path);
    }
}
