// SPDX-License-Identifier: GPL-2.0-or-later
using System.Globalization;
using System.Text.Json.Serialization;
using Starry.Store;

namespace StarryTasks;

public enum VerificationKind
{
    TargetHead,
    Candidate,
    Composite,
}

public enum VerificationOutcome
{
    Verified,
    Rejected,
    Unverifiable,
}

public enum RegistrationStatus
{
    RecordedClean,
    RecordedNonClean,
    Rejected,
}

public enum CompositeStatus
{
    Composed,
    Conflicted,
    BaseUnknown,
    TargetMoved,
}

/// <summary>Stable reason/code names returned by binding, registration and query results.</summary>
public static class TaskReasons
{
    public const string Allowed = "Allowed";
    public const string Reused = "Reused";
    public const string MissingCleanEvidence = "MissingCleanEvidence";
    public const string CheckFailed = "CheckFailed";
    public const string Flaky = "Flaky";
    public const string EnvironmentMismatch = "EnvironmentMismatch";
    public const string DefinitionMismatch = "DefinitionMismatch";
    public const string DefinitionMissing = "DefinitionMissing";
    public const string TargetUnavailable = "TargetUnavailable";
    public const string TargetMoved = "TargetMoved";
    public const string ComposeConflicted = "ComposeConflicted";
    public const string ComposeBaseUnknown = "ComposeBaseUnknown";
    public const string ProtectedInputTouched = "ProtectedInputTouched";
    public const string CompositeCheckFailed = "CompositeCheckFailed";
    public const string MissingCompositeEvidence = "MissingCompositeEvidence";
    public const string MissingCandidates = "MissingCandidates";
    public const string InputMutated = "InputMutated";
    public const string ObservationNotClean = "ObservationNotClean";
    public const string VerificationRejected = "VerificationRejected";
    public const string VerificationUnverifiable = "VerificationUnverifiable";
    public const string VerifierBindingMismatch = "VerifierBindingMismatch";
    public const string VerifierFailed = "VerifierFailed";
    public const string VerifierInvalid = "VerifierInvalid";
    public const string TicketInvalid = "TicketInvalid";
    public const string TicketMismatch = "TicketMismatch";
    public const string ObservationMismatch = "ObservationMismatch";
    public const string StateMismatch = "StateMismatch";
    public const string MachineIdentityMismatch = "MachineIdentityMismatch";
    public const string PlatformMismatch = "PlatformMismatch";
    public const string RuntimeMismatch = "RuntimeMismatch";
    public const string WhpUnavailable = "WhpUnavailable";
    public const string StateDirectoryNotFresh = "StateDirectoryNotFresh";
    public const string StateInvalid = "StateInvalid";
    public const string ExecutionNotFound = "ExecutionNotFound";
}

public sealed class TaskBindingException(string code, string message) : InvalidOperationException(message)
{
    public string Code { get; } = code;
    public override string ToString() => Code + ": " + Message;
}

/// <summary>
/// Fixed environment identity. It must not contain run-specific values (PID, port, execution id).
/// Values are part of the target definition digest and the evidence lookup key.
/// </summary>
public sealed record EnvironmentFingerprint(
    string Runtime,
    string Platform,
    string Image,
    string Toolchain,
    string Dependencies,
    string DataBaseline,
    string ServiceRecipe,
    string ShellBuild,
    string Network,
    string Simulation)
{
    public string[] Fields() =>
        [Runtime, Platform, Image, Toolchain, Dependencies, DataBaseline, ServiceRecipe, ShellBuild, Network, Simulation];

    public void Validate()
    {
        string[] fields = Fields();
        for (int i = 0; i < fields.Length; i++)
        {
            string? value = fields[i];
            if (string.IsNullOrWhiteSpace(value) || value.Length > 512 || value.Any(char.IsControl))
                throw new ArgumentException($"Environment fingerprint field {i} is empty or invalid.");
        }
    }

    [JsonIgnore]
    public string Digest
    {
        get
        {
            Validate();
            return Canonical.HashDomain("environment-fingerprint-v1", Fields());
        }
    }
}

/// <summary>Target-owned check definition. Candidates never supply or replace it.</summary>
public sealed record CheckDefinition(
    string Name,
    string Command,
    string Shell,
    IReadOnlyList<string> Inputs,
    string MachineIdentity,
    IReadOnlyList<string>? Argv = null)
{
    public static readonly IReadOnlyList<string> KnownShells = ["sh", "bash", "pwsh", "cmd", "argv", "srbk"];

    public void Validate()
    {
        if (string.IsNullOrWhiteSpace(Name) || Name.Length > 256 || Name.Any(char.IsControl))
            throw new ArgumentException("Check name is empty or invalid.");
        if (string.IsNullOrWhiteSpace(Command) || Command.Length > 65536 || Command.Any(char.IsControl))
            throw new ArgumentException("Check command is empty or invalid.");
        if (!KnownShells.Contains(Shell, StringComparer.Ordinal))
            throw new ArgumentException("Unsupported shell: " + Shell);
        if (Inputs is null) throw new ArgumentException("Inputs are required (use an empty list for none).");
        foreach (string? input in Inputs)
        {
            if (string.IsNullOrWhiteSpace(input) || input.Length > 512 || input.Any(char.IsControl))
                throw new ArgumentException("Protected input pattern is empty or invalid.");
        }
        if (string.IsNullOrWhiteSpace(MachineIdentity) || MachineIdentity.Length > 256 || MachineIdentity.Any(char.IsControl))
            throw new ArgumentException("Machine identity is empty or invalid.");
        if (Shell == "argv")
        {
            if (Argv is null || Argv.Count == 0) throw new ArgumentException("argv shell requires a non-empty Argv list.");
            foreach (string? item in Argv)
                if (string.IsNullOrWhiteSpace(item) || item.Length > 8192 || item.Any(char.IsControl))
                    throw new ArgumentException("Argv entry is empty or invalid.");
        }
        else if (Argv is { Count: > 0 })
        {
            throw new ArgumentException("Argv is only valid when Shell is 'argv'.");
        }
    }

    [JsonIgnore]
    public string Digest => ComputeDigest(this);

    public static string ComputeDigest(CheckDefinition definition)
    {
        ArgumentNullException.ThrowIfNull(definition);
        definition.Validate();
        string[] inputs = [definition.Inputs.Count.ToString(CultureInfo.InvariantCulture), .. definition.Inputs];
        string[] argv = definition.Argv is { Count: > 0 } list
            ? [list.Count.ToString(CultureInfo.InvariantCulture), .. list]
            : ["0"];
        return Canonical.HashDomain("check-definition-v1",
            [definition.Name, definition.Command, definition.Shell, .. inputs,
             definition.MachineIdentity, .. argv]);
    }
}

/// <summary>
/// A target generation, the check definition read from that immutable generation, and the fixed
/// environment fingerprint resolved for this target binding. The environment is intentionally
/// separate from the definition file so D0/D1 or host/guest results for the same source state
/// never collide.
/// </summary>
public sealed record TargetDefinition(
    RefName TargetRef,
    GenerationId TargetGeneration,
    StateId TargetState,
    string DefinitionPath,
    CheckDefinition Definition,
    string DefinitionDigest,
    EnvironmentFingerprint Environment,
    string EnvironmentDigest);

/// <summary>
/// Immutable binding produced from stored facts. SubjectGeneration is the candidate, composed or target
/// generation; the target owns the definition and protected input list.
/// </summary>
public sealed record VerificationTicket(
    string TicketId,
    VerificationKind Kind,
    string TaskId,
    string AttemptId,
    TargetDefinition Target,
    GenerationId SubjectGeneration,
    StateId SubjectState,
    IReadOnlyList<GenerationId> CandidateGenerations,
    IReadOnlyList<string> ProtectedViolations)
{
    [JsonIgnore]
    public CheckDefinition Definition => Target.Definition;

    [JsonIgnore]
    public EnvironmentFingerprint Environment => Target.Environment;

    [JsonIgnore]
    public string DefinitionDigest => Target.DefinitionDigest;

    [JsonIgnore]
    public string EnvironmentDigest => Target.EnvironmentDigest;

    [JsonIgnore]
    public bool EligibleForClean => ProtectedViolations.Count == 0;
}

/// <summary>
/// What a runner or guest reported for one check execution. The adapter never records this
/// directly: a caller-supplied trusted verifier must attest it first.
/// </summary>
public sealed record ExecutionObservation(
    string TicketId,
    string TaskId,
    string AttemptId,
    VerificationKind Kind,
    GenerationId TargetGeneration,
    StateId TargetState,
    GenerationId SubjectGeneration,
    StateId BeforeState,
    StateId AfterState,
    string DefinitionDigest,
    string EnvironmentDigest,
    string Command,
    string Shell,
    int ExitCode,
    string OutputDigest,
    bool CleanObservation,
    string MachineIdentity,
    string Runtime,
    string? Provenance = null)
{
    public void Validate()
    {
        if (!Canonical.IsSafeToken(TicketId, 128)) throw new ArgumentException("Invalid ticket id.");
        if (!Canonical.IsSafeToken(TaskId, 128)) throw new ArgumentException("Invalid task id.");
        if (!Canonical.IsSafeToken(AttemptId, 128)) throw new ArgumentException("Invalid attempt id.");
        if (!Enum.IsDefined(Kind)) throw new ArgumentException("Invalid verification kind.");
        if (!Canonical.IsHex64(DefinitionDigest)) throw new ArgumentException("Definition digest must be 64 lowercase hex characters.");
        if (!Canonical.IsHex64(EnvironmentDigest)) throw new ArgumentException("Environment digest must be 64 lowercase hex characters.");
        if (!Canonical.IsSafeText(Command, 65536)) throw new ArgumentException("Invalid command.");
        if (!Canonical.IsSafeToken(Shell, 16)) throw new ArgumentException("Invalid shell.");
        if (ExitCode is < 0 or > 255) throw new ArgumentException("Exit code must be 0..255.");
        if (!Canonical.IsHex64(OutputDigest)) throw new ArgumentException("Output digest must be 64 lowercase hex characters.");
        if (!Canonical.IsSafeText(MachineIdentity, 256)) throw new ArgumentException("Invalid machine identity.");
        if (!Canonical.IsSafeText(Runtime, 128)) throw new ArgumentException("Invalid runtime.");
        if (Provenance is { Length: > 1024 } || Provenance?.Any(char.IsControl) == true)
            throw new ArgumentException("Invalid provenance.");
    }
}

public sealed record VerificationRequest(
    VerificationTicket Ticket,
    CheckDefinition Definition,
    ExecutionObservation? Claim);

/// <summary>
/// Result from a caller-supplied trusted verifier. When Outcome is Verified, Attested must be the
/// exact observation the verifier vouches for (equal to Claim when a claim was supplied).
/// </summary>
public sealed record VerificationVerdict(
    VerificationOutcome Outcome,
    string VerifierIdentity,
    string Reason,
    ExecutionObservation? Attested,
    string? ProofDigest = null)
{
    public static VerificationVerdict Verified(string verifierIdentity, ExecutionObservation attested, string proofDigest) =>
        new(VerificationOutcome.Verified, verifierIdentity, "verified", attested, proofDigest);

    public static VerificationVerdict Rejected(string verifierIdentity, string reason) =>
        new(VerificationOutcome.Rejected, verifierIdentity, reason, null);

    public static VerificationVerdict Unverifiable(string verifierIdentity, string reason) =>
        new(VerificationOutcome.Unverifiable, verifierIdentity, reason, null);
}

/// <summary>One immutable, verifier-attested result record stored outside the target store.</summary>
public sealed record TaskEvidenceRecord
{
    public const string CurrentSchema = "starry-tasks.evidence/1";

    public string Schema { get; init; } = CurrentSchema;
    public string RecordId { get; init; } = "";
    public string TicketId { get; init; } = "";
    public VerificationKind Kind { get; init; }
    public string TaskId { get; init; } = "";
    public string AttemptId { get; init; } = "";
    public string TargetRef { get; init; } = "";
    public string TargetGeneration { get; init; } = "";
    public string TargetState { get; init; } = "";
    public string DefinitionPath { get; init; } = "";
    public string SubjectGeneration { get; init; } = "";
    public string SubjectState { get; init; } = "";
    public string BeforeState { get; init; } = "";
    public string AfterState { get; init; } = "";
    public IReadOnlyList<string> CandidateGenerations { get; init; } = [];
    public IReadOnlyList<string> CandidateStates { get; init; } = [];
    public string DefinitionDigest { get; init; } = "";
    public string EnvironmentDigest { get; init; } = "";
    public string Command { get; init; } = "";
    public string Shell { get; init; } = "";
    public int ExitCode { get; init; }
    public string OutputDigest { get; init; } = "";
    public bool CleanObservation { get; init; }
    public bool StateUnchanged { get; init; }
    public bool CleanEligible { get; init; }
    public string? CleanRejectionReason { get; init; }
    public string MachineIdentity { get; init; } = "";
    public string Runtime { get; init; } = "";
    public string VerifierIdentity { get; init; } = "";
    public string VerifierProofDigest { get; init; } = "";
    public string VerifiedAt { get; init; } = "";
    public string InputDigest { get; init; } = "";
    public string ResultDigest { get; init; } = "";

    [JsonIgnore]
    public bool Passed => ExitCode == 0;

    [JsonIgnore]
    public bool CanAuthorizeCleanReuse => CleanEligible && StateUnchanged;

    /// <summary>Map to Starry's host-slot Evidence shape for existing FUMO/Labmem consumers.
    /// This is a projection only; the ledger remains the source of flakiness and clean checks.</summary>
    public Starry.Store.Evidence ToStarryEvidence(string environment)
    {
        ArgumentException.ThrowIfNullOrEmpty(environment);
        DateTimeOffset at = DateTimeOffset.TryParse(VerifiedAt, CultureInfo.InvariantCulture,
            DateTimeStyles.RoundtripKind, out DateTimeOffset parsed) ? parsed : DateTimeOffset.UnixEpoch;
        return new Starry.Store.Evidence(new Starry.Store.StateId(BeforeState), new Starry.Store.StateId(AfterState),
            Command, environment, ExitCode, OutputDigest, RecordId, CleanEligible, at);
    }
}

public sealed record RegistrationResult(
    RegistrationStatus Status,
    string Reason,
    TaskEvidenceRecord? Record,
    bool Reused = false,
    string? Detail = null)
{
    public bool Recorded => Record is not null;
    public bool CleanAccepted => Status == RegistrationStatus.RecordedClean;

    public static RegistrationResult Reject(string reason, string? detail = null) =>
        new(RegistrationStatus.Rejected, reason, null, false, detail);
}

public sealed record CompositeBinding(
    CompositeStatus Status,
    GenerationId? ComposedGeneration,
    StateId? ComposedState,
    IReadOnlyList<ComposeConflict> Conflicts,
    VerificationTicket? Ticket,
    IReadOnlyList<string> ProtectedViolations);

public sealed record ComposeCheckResult(CompositeBinding Binding, RegistrationResult? Registration);

public sealed record ExportDecision(
    bool Allowed,
    string Reason,
    TaskEvidenceRecord? Evidence,
    GenerationId? TargetGeneration = null,
    StateId? TargetState = null,
    string? DefinitionDigest = null,
    string? EnvironmentDigest = null);

public sealed record AdvanceDecision(
    bool Allowed,
    string Reason,
    GenerationId? ComposedGeneration = null,
    StateId? ComposedState = null,
    IReadOnlyList<string>? Conflicts = null,
    IReadOnlyList<string>? ProtectedInputs = null,
    TaskEvidenceRecord? Evidence = null);
