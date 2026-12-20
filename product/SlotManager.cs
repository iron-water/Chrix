// SPDX-License-Identifier: GPL-2.0-or-later
// Dual-slot (A/B) initrd/config staging, trial boot tracking, and automatic rollback
// to the last verified known-good slot on failed or unconfirmed boots.
using System.Text.Json;

namespace Chrix.Product;

internal sealed record SlotSpec(
    string Slot,
    string? InitrdPath,
    string? InitrdSha256,
    string? CmdlineExtra,
    uint? Ram,
    string Label,
    bool Verified,
    string UpdatedUtc,
    string? KernelPath = null,
    string? KernelSha256 = null,
    uint? Cpus = null);

internal sealed record SlotState(
    int Version,
    string ActiveSlot,
    string? PendingSlot,
    int BootAttemptsLeft,
    string? LastRollbackReason,
    SlotSpec SlotA,
    SlotSpec? SlotB);

internal sealed record BootSlotSelection(
    string Slot,
    bool IsTrial,
    bool AutoRolledBack,
    string? RollbackReason,
    string InitrdPath,
    string InitrdSha256,
    string CmdlineExtra,
    uint? RamOverride,
    string? KernelPath = null,
    string? KernelSha256 = null,
    uint? CpusOverride = null);

internal static class SlotManager
{
    static string SlotsFile(string envDir) => Path.Combine(envDir, "slots.json");
    static string SlotsDir(string envDir) => Path.Combine(envDir, "slots");

    static void NotLink(string path)
    {
        if (File.Exists(path) || Directory.Exists(path))
            if (File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint))
                throw new IOException("linked slot path refused: " + path);
    }

    static void SaveAtomic(string path, SlotState state)
    {
        string tmp = path + "." + Guid.NewGuid().ToString("N") + ".part";
        try
        {
            byte[] data = JsonSerializer.SerializeToUtf8Bytes(state, Workspace.Json);
            using (var f = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                f.Write(data);
                f.Flush(true);
            }
            File.Move(tmp, path, true);
        }
        finally { if (File.Exists(tmp)) File.Delete(tmp); }
    }

    internal static SlotState LoadOrDefault(string envDir)
    {
        string f = SlotsFile(envDir);
        if (!File.Exists(f))
            return new SlotState(1, "a", null, 0, null, new SlotSpec("a", null, null, null, null, "default", true, DateTime.UtcNow.ToString("O")), null);
        NotLink(f);
        var state = JsonSerializer.Deserialize<SlotState>(File.ReadAllBytes(f))
            ?? throw new InvalidDataException("empty slots.json");
        if (state.Version != 1 || state.ActiveSlot is not ("a" or "b"))
            throw new InvalidDataException("invalid slots.json");
        return state;
    }

    static SlotSpec GetSlot(SlotState state, string id) => id switch
    {
        "a" => state.SlotA,
        "b" => state.SlotB ?? throw new InvalidDataException("slot b is empty"),
        _ => throw new ArgumentException("unknown slot: " + id),
    };

    static string OtherSlot(string id) => id == "a" ? "b" : "a";

    internal static object Status(string envName)
    {
        _ = Workspace.Get(envName);
        string dir = Path.Combine(Workspace.Home, Workspace.Name(envName));
        var st = LoadOrDefault(dir);
        return new
        {
            environment = envName,
            activeSlot = st.ActiveSlot,
            pendingSlot = st.PendingSlot,
            bootAttemptsLeft = st.BootAttemptsLeft,
            lastRollbackReason = st.LastRollbackReason,
            slotA = st.SlotA,
            slotB = st.SlotB,
        };
    }

    internal static object Stage(string envName, string? initrdFile, string? cmdlineExtra, uint? ram, string label, int attempts = 1, string? kernelFile = null, uint? cpus = null)
    {
        if (attempts is < 1 or > 5) throw new ArgumentException("trial attempts must be 1..5");
        if (cpus.HasValue && cpus.Value is < 1 or > 8) throw new ArgumentException("slot CPUs must be 1..8");
        if (cmdlineExtra != null && (cmdlineExtra.Length > 200 || cmdlineExtra.Any(c => c < ' ' || c > '~' || c == '"' || c == '\\')))
            throw new ArgumentException("invalid slot cmdlineExtra");
        if (string.IsNullOrWhiteSpace(label) || label.Length > 64)
            throw new ArgumentException("invalid slot label");
        using var lease = Workspace.AcquireLease(envName);
        var inst = Workspace.Get(envName);
        // RAM ceiling follows the environment architecture: amd64 up to 8 GiB, arm64 stays at 1536 MiB.
        int maxRamMiB = Admission.MaxGuestRamMiBFor(inst.Architecture);
        if (ram.HasValue && (ram.Value < Admission.MinGuestRamMiB || ram.Value > maxRamMiB))
            throw new ArgumentException($"slot RAM must be {Admission.MinGuestRamMiB}..{maxRamMiB} MiB");
        string dir = Path.Combine(Workspace.Home, Workspace.Name(envName));
        var cur = LoadOrDefault(dir);
        string target = OtherSlot(cur.ActiveSlot);
        string? stagedPath = null;
        string? stagedSha = null;
        if (initrdFile != null)
        {
            string src = Path.GetFullPath(initrdFile);
            if (!File.Exists(src)) throw new FileNotFoundException("candidate initrd not found", src);
            Directory.CreateDirectory(SlotsDir(dir)); NotLink(SlotsDir(dir));
            stagedSha = Program.Hash(src);
            stagedPath = Path.Combine(SlotsDir(dir), $"slot-{target}.cpio");
            string tmp = stagedPath + "." + Guid.NewGuid().ToString("N") + ".part";
            try
            {
                File.Copy(src, tmp, false);
                if (Program.Hash(tmp) != stagedSha) throw new IOException("staged initrd hash mismatch");
                File.Move(tmp, stagedPath, true);
            }
            finally { if (File.Exists(tmp)) File.Delete(tmp); }
        }
        string? stagedKernelPath = null;
        string? stagedKernelSha = null;
        if (kernelFile != null)
        {
            string ksrc = Path.GetFullPath(kernelFile);
            if (!File.Exists(ksrc)) throw new FileNotFoundException("candidate kernel not found", ksrc);
            if (File.GetAttributes(ksrc).HasFlag(FileAttributes.ReparsePoint)) throw new IOException("linked candidate kernel refused");
            Directory.CreateDirectory(SlotsDir(dir)); NotLink(SlotsDir(dir));
            stagedKernelSha = Program.Hash(ksrc);
            stagedKernelPath = Path.Combine(SlotsDir(dir), $"slot-{target}-kernel.dll");
            string tmp = stagedKernelPath + "." + Guid.NewGuid().ToString("N") + ".part";
            try
            {
                File.Copy(ksrc, tmp, false);
                if (Program.Hash(tmp) != stagedKernelSha) throw new IOException("staged kernel hash mismatch");
                File.Move(tmp, stagedKernelPath, true);
            }
            finally { if (File.Exists(tmp)) File.Delete(tmp); }
        }
        var spec = new SlotSpec(target, stagedPath, stagedSha, cmdlineExtra, ram, label, false, DateTime.UtcNow.ToString("O"), stagedKernelPath, stagedKernelSha, cpus);
        var next = target == "a"
            ? cur with { SlotA = spec, PendingSlot = target, BootAttemptsLeft = attempts }
            : cur with { SlotB = spec, PendingSlot = target, BootAttemptsLeft = attempts };
        SaveAtomic(SlotsFile(dir), next);
        return new { environment = envName, stagedSlot = target, activeSlot = next.ActiveSlot, bootAttemptsLeft = attempts, initrdSha256 = stagedSha, kernelSha256 = stagedKernelSha, cpus, label };
    }

    internal static object Commit(string envName)
    {
        using var lease = Workspace.AcquireLease(envName);
        _ = Workspace.Get(envName);
        string dir = Path.Combine(Workspace.Home, Workspace.Name(envName));
        var cur = LoadOrDefault(dir);
        if (cur.PendingSlot == null)
            return new { environment = envName, activeSlot = cur.ActiveSlot, committed = false, reason = "no pending trial slot" };
        string p = cur.PendingSlot;
        var spec = GetSlot(cur, p) with { Verified = true, UpdatedUtc = DateTime.UtcNow.ToString("O") };
        var next = p == "a"
            ? cur with { ActiveSlot = "a", PendingSlot = null, BootAttemptsLeft = 0, LastRollbackReason = null, SlotA = spec }
            : cur with { ActiveSlot = "b", PendingSlot = null, BootAttemptsLeft = 0, LastRollbackReason = null, SlotB = spec };
        SaveAtomic(SlotsFile(dir), next);
        return new { environment = envName, activeSlot = next.ActiveSlot, committed = true, label = spec.Label };
    }

    internal static object Rollback(string envName, string reason = "manual rollback", bool switchToPreviousIfCommitted = true)
    {
        using var lease = Workspace.AcquireLease(envName);
        _ = Workspace.Get(envName);
        string dir = Path.Combine(Workspace.Home, Workspace.Name(envName));
        var cur = LoadOrDefault(dir);
        string nextActive = cur.ActiveSlot;
        if (cur.PendingSlot == null && switchToPreviousIfCommitted)
        {
            string prev = OtherSlot(cur.ActiveSlot);
            var prevSpec = prev == "a" ? cur.SlotA : cur.SlotB;
            if (prevSpec != null && prevSpec.Verified) nextActive = prev;
        }
        var next = cur with { ActiveSlot = nextActive, PendingSlot = null, BootAttemptsLeft = 0, LastRollbackReason = reason };
        SaveAtomic(SlotsFile(dir), next);
        return new { environment = envName, activeSlot = next.ActiveSlot, rolledBack = true, reason };
    }

    internal static BootSlotSelection PrepareBoot(string envDir, string defaultInitrd, string defaultInitrdSha)
    {
        string f = SlotsFile(envDir);
        if (!File.Exists(f))
            return new BootSlotSelection("a", false, false, null, defaultInitrd, defaultInitrdSha, "", null);
        var cur = LoadOrDefault(envDir);
        if (cur.PendingSlot != null)
        {
            if (cur.BootAttemptsLeft > 0)
            {
                var trial = GetSlot(cur, cur.PendingSlot);
                var updated = cur with { BootAttemptsLeft = cur.BootAttemptsLeft - 1 };
                SaveAtomic(f, updated);
                return new BootSlotSelection(
                    trial.Slot, true, false, null,
                    trial.InitrdPath ?? defaultInitrd,
                    trial.InitrdSha256 ?? defaultInitrdSha,
                    trial.CmdlineExtra ?? "",
                    trial.Ram,
                    trial.KernelPath,
                    trial.KernelSha256,
                    trial.Cpus);
            }
            string why = $"trial slot {cur.PendingSlot} unconfirmed after boot attempts exhausted; rolled back to slot {cur.ActiveSlot}";
            var rolled = cur with { PendingSlot = null, BootAttemptsLeft = 0, LastRollbackReason = why };
            SaveAtomic(f, rolled);
            Console.Error.WriteLine("[slots] AUTO-ROLLBACK: " + why);
            var activeAfter = GetSlot(rolled, rolled.ActiveSlot);
            return new BootSlotSelection(
                activeAfter.Slot, false, true, why,
                activeAfter.InitrdPath ?? defaultInitrd,
                activeAfter.InitrdSha256 ?? defaultInitrdSha,
                activeAfter.CmdlineExtra ?? "",
                activeAfter.Ram,
                activeAfter.KernelPath,
                activeAfter.KernelSha256,
                activeAfter.Cpus);
        }
        var active = GetSlot(cur, cur.ActiveSlot);
        return new BootSlotSelection(
            active.Slot, false, false, null,
            active.InitrdPath ?? defaultInitrd,
            active.InitrdSha256 ?? defaultInitrdSha,
            active.CmdlineExtra ?? "",
            active.Ram,
            active.KernelPath,
            active.KernelSha256,
            active.Cpus);
    }

    internal static void RecordTrialFailure(string envDir, string failedSlot, int exitCode)
    {
        string f = SlotsFile(envDir);
        if (!File.Exists(f)) return;
        var cur = LoadOrDefault(envDir);
        if (cur.PendingSlot != failedSlot) return;
        string why = $"trial slot {failedSlot} exited abnormally (exit={exitCode}); rolled back to slot {cur.ActiveSlot}";
        var rolled = cur with { PendingSlot = null, BootAttemptsLeft = 0, LastRollbackReason = why };
        SaveAtomic(f, rolled);
        Console.Error.WriteLine("[slots] AUTO-ROLLBACK: " + why);
    }
}
