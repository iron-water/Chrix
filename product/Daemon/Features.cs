// SPDX-License-Identifier: GPL-2.0-or-later
using System.Collections.Frozen;

namespace Chrix.Product;

internal static class Features
{
    internal static bool WaylandAvailable(string arch)
    {
        if (!OperatingSystem.IsWindows()) return false;
        try
        {
            var assets = Workspace.ReadAssets(arch);
            return assets.WaylandRelay && File.Exists(Workspace.Asset(assets, assets.Initrd));
        }
        catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException or ArgumentException or System.Text.Json.JsonException)
        { return false; }
    }

    internal static IReadOnlySet<string> Detect()
    {
        // Presence of an OpenRPC schema is not evidence of an installed backend.
        var set = new HashSet<string>(StringComparer.Ordinal)
        {
            "machineRevision", "events", "imageCatalog", "snapshots", "cliCompat", "mcpCompat"
        };
        bool arm64 = Catalog.HasImage("arm64") && File.Exists(Path.Combine(Program.Runtime,"chrix-kernel.dll"));
        if (arm64) set.Add("arch.arm64");
        bool amd64 = Catalog.HasImage("amd64");
        if (amd64 && OperatingSystem.IsWindows() && File.Exists(Path.Combine(Program.Runtime, "Chrix.Worker.exe")) &&
            Telemetry.HasKernel(Program.Runtime) && Telemetry.HasShim(Program.Runtime))
            set.UnionWith(["kernelEvents", "resourceBudgets"]);
        if (amd64 && ReplayStore.Installed(Program.Runtime)) set.Add("replay");
        if (amd64 || arm64)
        {
            set.UnionWith(["execAsync", "execSessions", "pty", "guestFs", "guestFetch", "liveFork"]);
            if (OperatingSystem.IsWindows())
            {
                set.UnionWith(["hostPermissions", "hostShares", "hostCommands", "shm"]);
                if (File.Exists(Path.Combine(Program.Runtime, "chrix-net.exe"))) set.Add("portForward");
                if (GuestFiles.ProjectionAvailable()) set.Add("workspaceProjection");
                if ((Catalog.HasImage("amd64") && WaylandAvailable("amd64")) || arm64 && WaylandAvailable("arm64")) set.Add("wayland");
            }
        }
        return set.ToFrozenSet(StringComparer.Ordinal);
    }

    // 能力随端点是否实际可用（已监听且必需探针通过）动态声明。
    internal static IReadOnlySet<string> Current(IReadOnlySet<string> installed)
    {
        var set = installed;
        if (EngineEndpoint.Available && !set.Contains("dockerEngine"))
            set = set.Append("dockerEngine").ToFrozenSet(StringComparer.Ordinal);
        if (IsolatedEndpoint.Available && !set.Contains("dockerIsolated"))
            set = set.Append("dockerIsolated").ToFrozenSet(StringComparer.Ordinal);
        return set;
    }
}
