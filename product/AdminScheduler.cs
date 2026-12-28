// SPDX-License-Identifier: GPL-2.0-or-later
using System.Globalization;

namespace Chrix.Product;

internal sealed record SchedulerPlan(
    ulong AffinityMask,
    uint PriorityClass,
    string PriorityName,
    uint CpuRateCapPct,
    uint IoPriority,
    uint MemPriority,
    bool Degraded,
    string? DegradedReason,
    CpuTopologyInfo Topology)
{
    internal uint LaunchFlags { get; init; }
}

internal static class AdminScheduler
{
    internal const uint NormalPriorityClass = 0x00000020;
    internal const uint AboveNormalPriorityClass = 0x00008000;
    internal const uint HighPriorityClass = 0x00000080;
    // ChrixLaunchOpts.flags, shared by cold launches and warm claims.
    private const uint AdminWorkingSet = 0x20;
    private const uint AutoPerformanceCores = 0x40;

    internal static SchedulerPlan Resolve(
        string? affinitySpec,
        string? prioritySpec,
        uint requestedCpuCapPct,
        bool adminOptIn,
        uint vcpus)
    {
        var topo = HostCapabilities.DetectCpuTopology();
        var (elevated, _) = HostCapabilities.QueryElevation();

        // --admin-opt-in remains accepted for compatibility. Only the token can authorize acceleration.
        _ = adminOptIn;
        bool userMode = Environment.GetEnvironmentVariable("CHRIX_USER_MODE") == "1";
        bool admin = elevated && !userMode;
        uint launchFlags = admin ? AdminWorkingSet : 0u;
        ulong mask = 0;
        string? affinity = affinitySpec?.Trim().ToLowerInvariant();
        if (affinity == "auto" || (admin && string.IsNullOrEmpty(affinity)))
        {
            // Homogeneous CPUs also have a nonzero PerformanceCoreMask. Leave them unrestricted.
            if (topo.IsHybrid && topo.PerformanceCores >= Math.Max(1u, vcpus) && topo.PerformanceCoreMask != 0)
            {
                mask = topo.PerformanceCoreMask;
                launchFlags |= AutoPerformanceCores;
            }
        }
        else if (!string.IsNullOrEmpty(affinity))
        {
            string s = affinity;
            if (s is "all" or "none" or "default")
            {
                mask = 0;
            }
            else if (s is "pcores" or "p-cores")
            {
                mask = topo.PerformanceCoreMask != 0 ? topo.PerformanceCoreMask : topo.RecommendedSmpAffinityMask;
                // Keep at least max(vcpus, 1) bits, never starving the UI if all cores are equal.
                if (mask == topo.AllCoresMask && topo.LogicalProcessors > (int)vcpus && topo.LogicalProcessors > 1)
                    mask &= mask - 1;
            }
            else if (s is "ecores" or "e-cores")
            {
                mask = topo.EfficiencyCoreMask != 0 ? topo.EfficiencyCoreMask : topo.AllCoresMask;
            }
            else
            {
                string hex = s.StartsWith("0x", StringComparison.Ordinal) ? s[2..] : s;
                if (!ulong.TryParse(hex, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out mask) || mask == 0)
                    throw new ArgumentException("invalid --cpu-affinity (use pcores|ecores|all|auto|0xHEXMASK)");
                mask &= topo.AllCoresMask;
                if (mask == 0) throw new ArgumentException("affinity mask has no bits on this host");
            }
        }

        string pName = string.IsNullOrWhiteSpace(prioritySpec)
            ? (admin ? "high" : "normal") : prioritySpec.Trim().ToLowerInvariant();
        uint prioClass = NormalPriorityClass;
        uint cpuCap = requestedCpuCapPct;
        uint ioPrio = 0;
        uint memPrio = 0;
        bool degraded = false;
        string? reason = null;

        if (pName == "normal")
        {
            prioClass = NormalPriorityClass;
        }
        else if (pName is "above-normal" or "abovenormal")
        {
            prioClass = AboveNormalPriorityClass;
            memPrio = 5; // MEMORY_PRIORITY_NORMAL
            if (cpuCap > 95) cpuCap = 90;
        }
        else if (pName == "high")
        {
            // HIGH requires a successful hard Job quota. Keep stricter caller limits.
            cpuCap = cpuCap == 0 ? 90u : Math.Min(cpuCap, 90u);
            memPrio = 5; // Highest documented ProcessMemoryPriority value.
            if (admin || (!userMode && HostCapabilities.HasPrivilege("SeIncreaseBasePriorityPrivilege")))
            {
                prioClass = HighPriorityClass;
                ioPrio = 3; // IoPriorityHintHigh
            }
            else
            {
                prioClass = AboveNormalPriorityClass;
                pName = "above-normal";
                degraded = true;
                reason = userMode ? "user-mode-capped-to-above-normal" : "non-elevated-capped-to-above-normal";
            }
        }
        else
        {
            throw new ArgumentException("invalid --priority (expected normal|above-normal|high)");
        }

        if (cpuCap > 95) throw new ArgumentException("--cpu-cap-pct must be 0 or 10..95");
        return new SchedulerPlan(mask, prioClass, pName, cpuCap, ioPrio, memPrio, degraded, reason, topo)
        {
            LaunchFlags = launchFlags
        };
    }
}
