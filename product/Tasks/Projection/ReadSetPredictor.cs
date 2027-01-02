// SPDX-License-Identifier: GPL-2.0-or-later

namespace Chrix.Tasks.Projection;

public enum PredictionMismatchKind
{
    ContentChanged,
    ContentMissing,
    KindChanged,
    StatChanged,
    StatMissing,
    DirListingChanged,
    DirListingMissing,
    LookupNowPresent,
    LookupParentNotDirectory,
}

public sealed record PredictionMismatch(ReadEntryKind Kind, string Path, PredictionMismatchKind Mismatch, string Detail);

public sealed class PredictionResult
{
    internal PredictionResult(bool hit, bool priorComplete, long priorGenerationId, long candidateGenerationId,
        string? candidateBaselineId, int checkedCount, PredictionMismatch[] mismatches)
    {
        Hit = hit;
        PriorComplete = priorComplete;
        PriorGenerationId = priorGenerationId;
        CandidateGenerationId = candidateGenerationId;
        CandidateBaselineId = candidateBaselineId;
        Checked = checkedCount;
        Mismatches = mismatches;
    }

    // True only when the prior window was complete and every observed entry still
    // matches the candidate generation.
    public bool Hit { get; }
    public bool PriorComplete { get; }
    public long PriorGenerationId { get; }
    public long CandidateGenerationId { get; }
    public string? CandidateBaselineId { get; }
    public int Checked { get; }
    public IReadOnlyList<PredictionMismatch> Mismatches { get; }
}

// Compares a prior read set with a candidate generation (or a preview built by
// ProjectionStore.Predict). An incomplete prior read set never predicts a hit,
// even if all of its recorded entries happen to match.
public static class ReadSetPredictor
{
    public static PredictionResult Predict(ReadSetSnapshot prior, ProjectionGeneration candidate)
    {
        ArgumentNullException.ThrowIfNull(prior);
        ArgumentNullException.ThrowIfNull(candidate);

        var mismatches = new List<PredictionMismatch>();
        int checkedCount = 0;
        foreach (var entry in prior.Entries)
        {
            checkedCount++;
            var node = candidate.Find(entry.Path);
            switch (entry.Kind)
            {
                case ReadEntryKind.ContentRead:
                    CompareContent(entry, node, mismatches);
                    break;
                case ReadEntryKind.StatOnly:
                    if (node == null)
                        mismatches.Add(new(entry.Kind, entry.Path, PredictionMismatchKind.StatMissing, "path is absent"));
                    else if (entry.Digest == null || !string.Equals(node.StatDigest, entry.Digest, StringComparison.Ordinal))
                        mismatches.Add(new(entry.Kind, entry.Path, PredictionMismatchKind.StatChanged,
                            $"expected {entry.Digest ?? "<null>"}, candidate {node.StatDigest}"));
                    break;
                case ReadEntryKind.DirListing:
                    if (node == null)
                        mismatches.Add(new(entry.Kind, entry.Path, PredictionMismatchKind.DirListingMissing, "directory is absent"));
                    else if (!node.IsDirectory)
                        mismatches.Add(new(entry.Kind, entry.Path, PredictionMismatchKind.DirListingChanged, "candidate path is not a directory"));
                    else if (entry.Digest == null || !string.Equals(node.ListingDigest, entry.Digest, StringComparison.Ordinal))
                        mismatches.Add(new(entry.Kind, entry.Path, PredictionMismatchKind.DirListingChanged,
                            $"expected {entry.Digest ?? "<null>"}, candidate {node.ListingDigest}"));
                    break;
                case ReadEntryKind.LookupMiss:
                    if (node != null)
                    {
                        mismatches.Add(new(entry.Kind, entry.Path, PredictionMismatchKind.LookupNowPresent, "path now exists"));
                    }
                    else
                    {
                        string parentPath = ProjectionPath.ParentOf(entry.Path);
                        var parent = candidate.Find(parentPath);
                        if (parent != null && !parent.IsDirectory)
                            mismatches.Add(new(entry.Kind, entry.Path, PredictionMismatchKind.LookupParentNotDirectory,
                                $"parent '{parentPath}' is no longer a directory"));
                    }
                    break;
                default:
                    throw new InvalidOperationException($"unknown read entry kind {entry.Kind}");
            }
        }

        var ordered = mismatches
            .OrderBy(m => (int)m.Kind)
            .ThenBy(m => m.Path, StringComparer.Ordinal)
            .ThenBy(m => (int)m.Mismatch)
            .ThenBy(m => m.Detail, StringComparer.Ordinal)
            .ToArray();
        bool hit = prior.Complete && ordered.Length == 0;
        return new PredictionResult(hit, prior.Complete, prior.GenerationId, candidate.GenerationId,
            candidate.BaselineId, checkedCount, ordered);
    }

    static void CompareContent(ReadEntry entry, ProjectionNode? node, List<PredictionMismatch> mismatches)
    {
        if (node == null)
        {
            mismatches.Add(new(entry.Kind, entry.Path, PredictionMismatchKind.ContentMissing, "path is absent"));
            return;
        }
        if (node.IsDirectory)
        {
            mismatches.Add(new(entry.Kind, entry.Path, PredictionMismatchKind.KindChanged, "candidate path is a directory"));
            return;
        }
        if (entry.Digest == null || node.ContentDigest == null || !string.Equals(node.ContentDigest, entry.Digest, StringComparison.Ordinal))
        {
            mismatches.Add(new(entry.Kind, entry.Path, PredictionMismatchKind.ContentChanged,
                $"expected {entry.Digest ?? "<null>"}, candidate {node.ContentDigest ?? "<null>"}"));
        }
    }
}
