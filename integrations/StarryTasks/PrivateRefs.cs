// SPDX-License-Identifier: GPL-2.0-or-later
using Starry.Store;

namespace StarryTasks;

/// <summary>
/// Task-private atomically updated refs under <c>private/tasks/&lt;task&gt;/...</c>. They are
/// ordinary Starry refs (compare-and-swap, persistent) but are fenced off from public target refs.
/// </summary>
public static class PrivateRefs
{
    public const string Prefix = "private/tasks/";

    public static RefName For(string taskId, string scope, string name)
    {
        RequireToken(taskId, nameof(taskId));
        RequireToken(scope, nameof(scope));
        RequireToken(name, nameof(name));
        return new RefName($"{Prefix}{taskId}/{scope}/{name}");
    }

    public static bool IsPrivate(RefName name) =>
        name.Value is not null && name.Value.StartsWith(Prefix, StringComparison.Ordinal);

    public static void Guard(string taskId, RefName name)
    {
        RequireToken(taskId, nameof(taskId));
        if (name.Value is null || !name.Value.StartsWith(Prefix + taskId + "/", StringComparison.Ordinal))
            throw new ArgumentException("Ref is not private to task '" + taskId + "': " + name);
    }

    /// <summary>Create a new private ref with CAS semantics. Returns false when the ref already exists.</summary>
    public static bool TryCreate(SnapshotStore store, string taskId, string scope, string name,
        GenerationId target, CancellationToken ct = default) =>
        store.TryUpdateRef(For(taskId, scope, name), null, target, ct);

    public static GenerationId Create(SnapshotStore store, string taskId, string scope, string name,
        GenerationId target, CancellationToken ct = default)
    {
        RefName @ref = For(taskId, scope, name);
        if (!store.TryUpdateRef(@ref, null, target, ct))
            throw new TaskBindingException("PrivateRefConflict", "Private ref already exists: " + @ref);
        return store.GetRef(@ref);
    }

    public static bool TryResolve(SnapshotStore store, string taskId, string scope, string name, out GenerationId generation) =>
        store.TryGetRef(For(taskId, scope, name), out generation);

    public static GenerationId Resolve(SnapshotStore store, string taskId, string scope, string name)
    {
        RefName @ref = For(taskId, scope, name);
        if (!store.TryGetRef(@ref, out GenerationId generation))
            throw new TaskBindingException("PrivateRefMissing", "Private ref was not found: " + @ref);
        return generation;
    }

    public static bool CompareAndSwap(SnapshotStore store, string taskId, string scope, string name,
        GenerationId expected, GenerationId next, CancellationToken ct = default) =>
        store.TryUpdateRef(For(taskId, scope, name), expected, next, ct);

    public static bool Delete(SnapshotStore store, string taskId, string scope, string name,
        GenerationId expected, CancellationToken ct = default) =>
        store.TryUpdateRef(For(taskId, scope, name), expected, null, ct);

    private static void RequireToken(string value, string name)
    {
        if (!Canonical.IsSafeToken(value, 64) || value.Contains('/') || value.Contains('\\'))
            throw new ArgumentException("Invalid ref token for " + name + ": " + value, name);
    }
}
