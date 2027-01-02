// SPDX-License-Identifier: GPL-2.0-or-later

namespace Chrix.Tasks.Projection;

// The four structured read kinds that describe what a cold-window command observed.
public enum ReadEntryKind
{
    ContentRead,
    StatOnly,
    DirListing,
    LookupMiss,
}

public sealed record ReadEntry(ReadEntryKind Kind, string Path, string? Digest = null);

// Reasons an observation window cannot claim a complete read set.
public enum CoverageGapKind
{
    // The window began after the guest may already have cached data in kernel
    // page/dentry cache, so a later command could miss FUSE entirely.
    HotWindow,
    // An operation was served whose result is not representable by the four kinds.
    UntrackedOperation,
    // A read went through a handle/node from a generation other than the session root.
    StaleGeneration,
    // The CAS object needed for a read was missing or failed verification.
    UnreadableObject,
    // The session root generation changed while this window was still open.
    GenerationChanged,
    // The request stream lost framing; the session was poisoned.
    ProtocolFault,
}

public sealed record CoverageGap(CoverageGapKind Kind, string? Path, string Detail);

// Immutable result of an observation window. Complete is true only when the
// window was cold and no coverage gap was recorded; a hot window or any gap must
// never be used for fine-grained Evidence reuse.
public sealed class ReadSetSnapshot
{
    internal ReadSetSnapshot(long windowId, long generationId, string? baselineId, bool coldWindow,
        ReadEntry[] entries, CoverageGap[] gaps)
    {
        WindowId = windowId;
        GenerationId = generationId;
        BaselineId = baselineId;
        ColdWindow = coldWindow;
        Entries = Array.AsReadOnly(entries);
        Gaps = Array.AsReadOnly(gaps);
        Complete = coldWindow && gaps.Length == 0;
    }

    public long WindowId { get; }
    public long GenerationId { get; }
    public string? BaselineId { get; }
    public bool ColdWindow { get; }
    public bool Complete { get; }
    public IReadOnlyList<ReadEntry> Entries { get; }
    public IReadOnlyList<CoverageGap> Gaps { get; }

    public IReadOnlyList<ReadEntry> EntriesOfKind(ReadEntryKind kind)
    {
        var selected = new List<ReadEntry>();
        foreach (var entry in Entries)
        {
            if (entry.Kind == kind) selected.Add(entry);
        }
        return selected;
    }

    public ReadEntry? Find(ReadEntryKind kind, string path)
    {
        foreach (var entry in Entries)
        {
            if (entry.Kind == kind && string.Equals(entry.Path, path, StringComparison.Ordinal)) return entry;
        }
        return null;
    }
}

internal sealed class ReadSetBuilder
{
    readonly Dictionary<(ReadEntryKind Kind, string Path), string?> _entries = new();
    readonly Dictionary<(CoverageGapKind Kind, string Path, string Detail), CoverageGap> _gaps = new();

    public int EntryCount => _entries.Count;
    public int GapCount => _gaps.Count;

    public void ContentRead(string path, string digest) => _entries[(ReadEntryKind.ContentRead, path)] = digest;

    public void StatOnly(string path, string digest) => _entries[(ReadEntryKind.StatOnly, path)] = digest;

    public void DirListing(string path, string digest) => _entries[(ReadEntryKind.DirListing, path)] = digest;

    public void LookupMiss(string path) => _entries[(ReadEntryKind.LookupMiss, path)] = null;

    public void Gap(CoverageGapKind kind, string? path, string detail)
    {
        string normalizedPath = path ?? "";
        _gaps.TryAdd((kind, normalizedPath, detail), new CoverageGap(kind, path, detail));
    }

    public bool HasGap(CoverageGapKind kind)
    {
        foreach (var key in _gaps.Keys)
        {
            if (key.Kind == kind) return true;
        }
        return false;
    }

    public ReadSetSnapshot Build(long windowId, long generationId, string? baselineId, bool coldWindow)
    {
        var entries = _entries
            .Select(pair => new ReadEntry(pair.Key.Kind, pair.Key.Path, pair.Value))
            .OrderBy(e => (int)e.Kind)
            .ThenBy(e => e.Path, StringComparer.Ordinal)
            .ToArray();
        var gaps = _gaps.Values
            .OrderBy(g => (int)g.Kind)
            .ThenBy(g => g.Path ?? "", StringComparer.Ordinal)
            .ThenBy(g => g.Detail, StringComparer.Ordinal)
            .ToArray();
        return new ReadSetSnapshot(windowId, generationId, baselineId, coldWindow, entries, gaps);
    }

    public void Clear()
    {
        _entries.Clear();
        _gaps.Clear();
    }
}
