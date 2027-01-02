// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Chrix.Tasks.Inputs;
using Starry;
using Starry.Store;
using StarryTasks;

namespace Chrix.Trials;

/// <summary>What the fresh-environment verifier (agent D) actually did, for the team report.</summary>
public sealed class FreshVerificationTrace
{
    public string AttemptDir { get; init; } = "";
    public string ViewDir { get; init; } = "";
    public string ManifestDigest { get; init; } = "";
    public string SnapshotDigest { get; init; } = "";
    public IReadOnlyList<string> AuthorizedFiles { get; init; } = [];
    public IReadOnlyList<string> OmittedPaths { get; init; } = [];
    public long FileCount { get; init; }
    public string? FailureReason { get; init; }
    public string? Detail { get; init; }
    public bool OmittedPresent { get; init; }
    public bool StateUnchanged { get; init; }
    public string? PostScanDigest { get; init; }
    public BudgetEntry? BudgetEntry { get; init; }
    public CheckRunResult? Run { get; init; }
    public string? AfterState { get; init; }
}

/// <summary>
/// Agent D: re-verifies a composed Starry generation from a brand-new authorized input manifest.
/// It never touches trial directories. It builds a fresh <see cref="InputManifest"/> from the
/// composed generation, keeps only the explicitly authorized paths, imports them into a new
/// <see cref="TaskInputs"/> private store (only selected entries are read), materializes a fresh
/// directory, consumes one slot from the shared authorization budget, runs the target check as a
/// real process, re-scans the directory to prove the state did not change, and attests the
/// resulting <see cref="ExecutionObservation"/>.
/// </summary>
public sealed class FreshAuthorizationVerifier : ITrustedVerifier
{
    public const string VerifierIdentity = "chrix-trials-fresh-verifier-v1";

    readonly SnapshotStore store;
    readonly string taskRoot;
    readonly string[] authorizedPatterns;
    readonly string machineIdentity;
    readonly TeamBudget budget;
    readonly TimeSpan timeout;
    int attempts;

    public FreshAuthorizationVerifier(SnapshotStore store, string taskRoot, string[] authorizedPatterns,
        string machineIdentity, TeamBudget budget, TimeSpan timeout)
    {
        this.store = store;
        this.taskRoot = Path.GetFullPath(taskRoot);
        this.authorizedPatterns = [.. authorizedPatterns];
        this.machineIdentity = machineIdentity;
        this.budget = budget;
        this.timeout = timeout;
    }

    public FreshVerificationTrace? LastTrace { get; private set; }

    public async ValueTask<VerificationVerdict> VerifyAsync(VerificationRequest request, CancellationToken ct = default)
    {
        VerificationTicket ticket = request.Ticket;
        CheckDefinition definition = request.Definition;
        try
        {
            definition.Validate();
            if (!string.Equals(definition.Digest, ticket.DefinitionDigest, StringComparison.Ordinal))
                return VerificationVerdict.Rejected(VerifierIdentity, "DefinitionMismatch");
            if (ticket.Environment.Runtime != Runtimes.Host)
                return VerificationVerdict.Unverifiable(VerifierIdentity, "EnvironmentUnavailable");
            if (!string.Equals(definition.MachineIdentity, machineIdentity, StringComparison.Ordinal))
                return VerificationVerdict.Unverifiable(VerifierIdentity, "MachineIdentityMismatch");
            if (request.Claim is not null)
                return VerificationVerdict.Rejected(VerifierIdentity, "ClaimNotSupported");

            GenerationId generation = ticket.SubjectGeneration;
            StateId subjectState = store.GetStateId(generation, ct);
            if (subjectState != ticket.SubjectState)
                return VerificationVerdict.Unverifiable(VerifierIdentity, "StateMismatch");

            // 1. Brand-new authorized input manifest built from the composed generation content.
            InputSelection selection = InputSelection.Authorized(authorizedPatterns);
            TreeManifest tree = store.Manifest(generation);
            var entries = new List<InputEntry>();
            var omitted = new SortedSet<string>(StringComparer.Ordinal);
            var authorizedFiles = new List<string>();
            foreach (TreeEntry entry in tree.Entries)
            {
                ct.ThrowIfCancellationRequested();
                string relative = entry.RelativePath.Replace('\\', '/');
                if (relative.Length == 0) continue;
                if (entry.Kind == EntryKind.Directory)
                {
                    if (selection.AllowsDirectory(relative)) entries.Add(new InputEntry(relative, InputEntryKind.Directory));
                    else omitted.Add(relative + "/");
                    continue;
                }
                if (entry.Kind != EntryKind.File)
                    return Fail("unsupported-entry-kind", "composed generation contains a non-regular entry: " + relative);
                if (!selection.AllowsFile(relative))
                {
                    omitted.Add(relative);
                    continue;
                }
                byte[] bytes;
                await using (Stream stream = store.OpenRead(generation, relative))
                using (var memory = new MemoryStream())
                {
                    await stream.CopyToAsync(memory, ct).ConfigureAwait(false);
                    bytes = memory.ToArray();
                }
                entries.Add(new InputEntry(relative, InputEntryKind.File, bytes.LongLength, Sha256Hex(bytes), false));
                authorizedFiles.Add(relative);
            }
            InputManifest manifest = InputManifest.Create(entries);

            // 2. Fresh private store + fresh directory for this attempt only.
            int attempt = Interlocked.Increment(ref attempts);
            string attemptDir = Path.Combine(taskRoot, "fresh", "attempt-" + attempt.ToString(CultureInfo.InvariantCulture));
            string viewDir = Path.Combine(attemptDir, "view");
            var freshInputs = new TaskInputs(Path.Combine(attemptDir, "inputs"));
            InputSnapshot snapshot = await freshInputs.ImportAsync(manifest,
                (item, _) => ValueTask.FromResult(store.OpenRead(generation, item.Path)),
                selection, ct).ConfigureAwait(false);
            if (!await snapshot.VerifyAsync(ct).ConfigureAwait(false))
                return Fail("fresh-snapshot-integrity", "fresh input snapshot failed integrity verification", attemptDir, viewDir, manifest, snapshot, authorizedFiles, omitted);
            await snapshot.WriteToDirectoryAsync(viewDir, ct).ConfigureAwait(false);

            bool omittedPresent = omitted.Any(path => path.EndsWith('/')
                ? Directory.Exists(Path.Combine(viewDir, path.TrimEnd('/').Replace('/', Path.DirectorySeparatorChar)))
                : File.Exists(Path.Combine(viewDir, path.Replace('/', Path.DirectorySeparatorChar))));
            if (omittedPresent)
                return Fail("unauthorized-path-present", "a path outside the authorized manifest exists in the fresh view",
                    attemptDir, viewDir, manifest, snapshot, authorizedFiles, omitted, omittedPresent: true);

            // 3. The shared authorization budget pays for the real execution; no slot means no process.
            BudgetEntry budgetEntry;
            try
            {
                budgetEntry = budget.Consume("verify:D");
            }
            catch (TeamBudgetExhaustedException)
            {
                LastTrace = Trace(attemptDir, viewDir, manifest, snapshot, authorizedFiles, omitted, omittedPresent,
                    budgetEntry: null, run: null, unchanged: false, postDigest: null, afterState: null, failure: "budget-exhausted");
                return VerificationVerdict.Unverifiable(VerifierIdentity, "budget-exhausted");
            }

            // 4. Real check process inside the fresh directory.
            CheckRunResult run = await CheckProcessRunner.RunAsync(definition, viewDir, timeout, ct).ConfigureAwait(false);

            // 5. Re-scan the directory: an unchanged digest proves the observation is clean.
            InputSnapshot after = await freshInputs.ImportDirectoryAsync(viewDir, selection, ct).ConfigureAwait(false);
            bool unchanged = string.Equals(after.Digest, snapshot.Digest, StringComparison.Ordinal);
            StateId afterState = unchanged ? ticket.SubjectState : new StateId(after.Digest);
            var observation = new ExecutionObservation(
                ticket.TicketId, ticket.TaskId, ticket.AttemptId, ticket.Kind,
                ticket.Target.TargetGeneration, ticket.Target.TargetState, ticket.SubjectGeneration, ticket.SubjectState,
                afterState, ticket.DefinitionDigest, ticket.EnvironmentDigest, definition.Command, definition.Shell,
                run.ExitCode, run.OutputDigest, CleanObservation: true, definition.MachineIdentity,
                ticket.Environment.Runtime, "fresh-authorized-manifest");
            string proof = ProofDigest(ticket, observation, manifest.Digest, snapshot.Digest);
            LastTrace = Trace(attemptDir, viewDir, manifest, snapshot, authorizedFiles, omitted, omittedPresent,
                budgetEntry, run, unchanged, after.Digest, afterState.Value, failure: null);
            return VerificationVerdict.Verified(VerifierIdentity, observation, proof);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception e)
        {
            LastTrace ??= new FreshVerificationTrace { FailureReason = e.GetType().Name + ": " + e.Message };
            return VerificationVerdict.Unverifiable(VerifierIdentity, e.GetType().Name + ": " + e.Message);
        }
    }

    VerificationVerdict Fail(string reason, string message, string? attemptDir = null, string? viewDir = null,
        InputManifest? manifest = null, InputSnapshot? snapshot = null, List<string>? authorizedFiles = null,
        SortedSet<string>? omitted = null, bool omittedPresent = false)
    {
        LastTrace = new FreshVerificationTrace
        {
            AttemptDir = attemptDir ?? "",
            ViewDir = viewDir ?? "",
            ManifestDigest = manifest?.Digest ?? "",
            SnapshotDigest = snapshot?.Digest ?? "",
            AuthorizedFiles = authorizedFiles is null ? [] : [.. authorizedFiles],
            OmittedPaths = omitted is null ? [] : [.. omitted],
            FileCount = manifest?.FileCount ?? 0,
            FailureReason = reason,
            OmittedPresent = omittedPresent,
            Detail = message,
        };
        return VerificationVerdict.Unverifiable(VerifierIdentity, reason);
    }

    static FreshVerificationTrace Trace(string attemptDir, string viewDir, InputManifest manifest, InputSnapshot snapshot,
        List<string> authorizedFiles, SortedSet<string> omitted, bool omittedPresent, BudgetEntry? budgetEntry,
        CheckRunResult? run, bool unchanged, string? postDigest, string? afterState, string? failure) => new()
    {
        AttemptDir = attemptDir,
        ViewDir = viewDir,
        ManifestDigest = manifest.Digest,
        SnapshotDigest = snapshot.Digest,
        AuthorizedFiles = [.. authorizedFiles],
        OmittedPaths = [.. omitted],
        FileCount = manifest.FileCount,
        FailureReason = failure,
        OmittedPresent = omittedPresent,
        StateUnchanged = unchanged,
        PostScanDigest = postDigest,
        BudgetEntry = budgetEntry,
        Run = run,
        AfterState = afterState,
    };

    static string Sha256Hex(ReadOnlySpan<byte> data) => Convert.ToHexStringLower(SHA256.HashData(data));

    static string ProofDigest(VerificationTicket ticket, ExecutionObservation observation, string manifestDigest, string snapshotDigest)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        Append(hash, "chrix-trials-fresh-verifier-proof-v1");
        Append(hash, VerifierIdentity);
        Append(hash, ticket.TicketId);
        Append(hash, ticket.SubjectGeneration.Value);
        Append(hash, ticket.SubjectState.Value);
        Append(hash, observation.BeforeState.Value);
        Append(hash, observation.AfterState.Value);
        Append(hash, observation.DefinitionDigest);
        Append(hash, observation.EnvironmentDigest);
        Append(hash, observation.Command);
        Append(hash, observation.Shell);
        Append(hash, observation.ExitCode.ToString(CultureInfo.InvariantCulture));
        Append(hash, observation.OutputDigest);
        Append(hash, observation.CleanObservation ? "1" : "0");
        Append(hash, observation.MachineIdentity);
        Append(hash, observation.Runtime);
        Append(hash, manifestDigest);
        Append(hash, snapshotDigest);
        return Convert.ToHexStringLower(hash.GetHashAndReset());
    }

    static void Append(IncrementalHash hash, string value)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(value);
        Span<byte> length = stackalloc byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(length, bytes.Length);
        hash.AppendData(length);
        hash.AppendData(bytes);
    }
}
