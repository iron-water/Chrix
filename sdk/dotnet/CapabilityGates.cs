// SPDX-License-Identifier: GPL-2.0-or-later
using System.Collections.Frozen;
using System.Text.Json;

namespace Chrix.Sdk;

/// <summary>One <c>x-chrix-capability-conditions</c> entry: when <see cref="Param"/> equals the
/// configured value, <see cref="Requires"/> must all be declared.</summary>
internal sealed record CapabilityCondition(string Param, string? EqualsString, bool? EqualsBool, string[] Requires)
{
    public bool Matches(JsonElement value)
    {
        if (EqualsBool is bool expectedBool)
        {
            return value.ValueKind == (expectedBool ? JsonValueKind.True : JsonValueKind.False);
        }

        return value.ValueKind == JsonValueKind.String
            && string.Equals(value.GetString(), EqualsString, StringComparison.Ordinal);
    }
}

/// <summary>
/// Capability gate table mirrored from api/machine-v1/openrpc.json: <c>x-chrix-requires</c> per
/// method, <c>x-chrix-capability-conditions</c> per method and
/// <c>x-chrix-event-kind-capabilities</c>. The SDK uses it to degrade locally: a call whose
/// required capability is not in the handshake's capability set fails fast with -32003 instead
/// of a round trip. tests/sdk/dotnet asserts this table is exactly in sync with openrpc.json.
/// </summary>
internal static class CapabilityGates
{
    public const int UnsupportedCode = -32003;

    private static readonly FrozenDictionary<string, string[]> MethodRequires = new Dictionary<string, string[]>(StringComparer.Ordinal)
    {
        ["exec.spawn"] = ["execAsync"],
        ["exec.wait"] = ["execAsync"],
        ["exec.signal"] = ["execAsync"],
        ["pty.open"] = ["pty"],
        ["pty.resize"] = ["pty"],
        ["pty.close"] = ["pty"],
        ["fs.stat"] = ["guestFs"],
        ["fs.list"] = ["guestFs"],
        ["fs.read"] = ["guestFs"],
        ["fs.write"] = ["guestFs"],
        ["snapshot.checkpoint"] = ["snapshots"],
        ["snapshot.list"] = ["snapshots"],
        ["snapshot.fork"] = ["snapshots"],
        ["snapshot.restore"] = ["snapshots"],
        ["snapshot.drop"] = ["snapshots"],
        ["snapshot.tree"] = ["snapshots"],
        ["share.add"] = ["hostShares"],
        ["share.list"] = ["hostShares"],
        ["share.remove"] = ["hostShares"],
        ["port.publish"] = ["portForward"],
        ["port.list"] = ["portForward"],
        ["port.unpublish"] = ["portForward"],
        ["permissions.get"] = ["hostPermissions"],
        ["permissions.configure"] = ["hostPermissions"],
        ["fs.mount"] = ["workspaceProjection"],
        ["fs.umount"] = ["workspaceProjection"],
        ["guest.fetch"] = ["guestFetch"],
        ["shm.list"] = ["shm"],
        ["shm.create"] = ["shm"],
        ["shm.stat"] = ["shm"],
        ["shm.read"] = ["shm"],
        ["shm.write"] = ["shm"],
        ["shm.close"] = ["shm"],
        ["hostCommands.list"] = ["hostCommands"],
        ["hostCommands.poll"] = ["hostCommands"],
        ["hostCommands.reply"] = ["hostCommands"],
        ["session.open"] = ["execSessions"],
        ["session.status"] = ["execSessions"],
        ["session.exec"] = ["execSessions"],
        ["session.run"] = ["execSessions"],
        ["session.close"] = ["execSessions"],
        ["cli.invoke"] = ["cliCompat"],
        ["mcp.open"] = ["mcpCompat"],
        ["image.list"] = ["imageCatalog"],
        ["image.get"] = ["imageCatalog"],
        ["docker.template.markReady"] = ["dockerIsolated"],
        ["wayland.status"] = ["wayland"],
        ["wayland.configure"] = ["wayland"],
        ["events.subscribe"] = ["events"],
        ["events.unsubscribe"] = ["events"],
        ["events.query"] = ["events"],
        ["events.configure"] = ["kernelEvents"],
        ["metrics.get"] = ["resourceBudgets"],
        ["budget.set"] = ["resourceBudgets"],
        ["budget.get"] = ["resourceBudgets"],
        ["budget.clear"] = ["resourceBudgets"],
        ["budget.resume"] = ["resourceBudgets"],
        ["replay.record"] = ["replay"],
        ["replay.stop"] = ["replay"],
        ["replay.start"] = ["replay"],
        ["replay.list"] = ["replay"],
        ["replay.drop"] = ["replay"],
    }.ToFrozenDictionary(StringComparer.Ordinal);

    private static readonly FrozenDictionary<string, CapabilityCondition[]> MethodConditions = new Dictionary<string, CapabilityCondition[]>(StringComparer.Ordinal)
    {
        ["machine.create"] =
        [
            new("arch", "arm64", null, ["arch.arm64"]),
            new("live", null, true, ["liveFork"]),
        ],
        ["machine.configure"] =
        [
            new("live", null, true, ["liveFork"]),
        ],
        ["snapshot.checkpoint"] =
        [
            new("kind", "live", null, ["liveFork"]),
        ],
        ["snapshot.fork"] =
        [
            new("kind", "live", null, ["liveFork"]),
        ],
        ["image.list"] =
        [
            new("arch", "arm64", null, ["arch.arm64"]),
        ],
        ["image.get"] =
        [
            new("arch", "arm64", null, ["arch.arm64"]),
        ],
        ["docker.containers"] =
        [
            new("mode", "engine", null, ["dockerEngine"]),
            new("mode", "isolated", null, ["dockerIsolated"]),
        ],
    }.ToFrozenDictionary(StringComparer.Ordinal);

    private static readonly FrozenDictionary<string, string> EventKindRequires = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["kernel.exec"] = "kernelEvents",
        ["kernel.fileWrite"] = "kernelEvents",
        ["kernel.connect"] = "kernelEvents",
        ["meter.sample"] = "resourceBudgets",
        ["budget.exceeded"] = "resourceBudgets",
        ["budget.unavailable"] = "resourceBudgets",
    }.ToFrozenDictionary(StringComparer.Ordinal);

    public static IReadOnlyDictionary<string, string[]> MethodRequirements => MethodRequires;

    public static IReadOnlyDictionary<string, CapabilityCondition[]> Conditions => MethodConditions;

    public static IReadOnlyDictionary<string, string> EventKindRequirements => EventKindRequires;

    /// <summary>
    /// Returns the capabilities a call needs that are missing from <paramref name="capabilities"/>,
    /// mirroring the server's method gate, parameter-conditional gate and event-kind gate.
    /// </summary>
    public static bool TryGetMissing(string method, JsonElement? parameters, IReadOnlySet<string> capabilities, out string[] missing)
    {
        List<string>? list = null;

        if (MethodRequires.TryGetValue(method, out var required))
        {
            foreach (var capability in required)
            {
                if (!capabilities.Contains(capability))
                {
                    Add(ref list, capability);
                }
            }
        }

        if (parameters is { ValueKind: JsonValueKind.Object } p)
        {
            if (MethodConditions.TryGetValue(method, out var conditions))
            {
                foreach (var condition in conditions)
                {
                    if (!p.TryGetProperty(condition.Param, out var value) || !condition.Matches(value))
                    {
                        continue;
                    }

                    foreach (var capability in condition.Requires)
                    {
                        if (!capabilities.Contains(capability))
                        {
                            Add(ref list, capability);
                        }
                    }
                }
            }

            if (method is "events.subscribe" or "events.query"
                && p.TryGetProperty("kinds", out var kinds)
                && kinds.ValueKind == JsonValueKind.Array)
            {
                foreach (var kind in kinds.EnumerateArray())
                {
                    if (kind.ValueKind != JsonValueKind.String)
                    {
                        continue;
                    }

                    if (EventKindRequires.TryGetValue(kind.GetString()!, out var capability) && !capabilities.Contains(capability))
                    {
                        Add(ref list, capability);
                    }
                }
            }
        }

        missing = list?.ToArray() ?? [];
        return missing.Length > 0;
    }

    public static bool SupportsEventKind(IReadOnlySet<string> capabilities, string kind)
        => !EventKindRequires.TryGetValue(kind, out var capability) || capabilities.Contains(capability);

    private static void Add(ref List<string>? list, string capability)
    {
        list ??= [];
        if (!list.Contains(capability))
        {
            list.Add(capability);
        }
    }
}
