// SPDX-License-Identifier: GPL-2.0-or-later
using System.Runtime.InteropServices;
namespace Chrix.Product;

internal sealed record AdmissionSnapshot(
    long HostTotalRamMiB,
    long HostAvailableRamMiB,
    long HostAvailableCommitMiB,
    int AdmissionUnitMiB,
    int PerGuestOverheadMiB,
    int TotalSlots,
    int UsedSlots,
    int FreeSlots,
    int MinGuestRamMiB,
    int MaxGuestRamMiB,
    int MaxGuestRamMiBAmd64);

internal static class Admission
{
    internal const int UnitMiB = 128;
    internal const int PerGuestOverheadMiB = 768;
    internal const int MinGuestRamMiB = 48;
    // Guidance and the demand-paging threshold stay at 1536 MiB. This is not the
    // explicit configuration ceiling. Keep the legacy x64 status field for callers.
    internal const int MaxGuestRamMiB = 1536;
    internal const int MaxSupportedGuestRamMiB = 8192;
    internal const int MaxGuestRamMiBAmd64 = MaxSupportedGuestRamMiB;

    internal static int MaxGuestRamMiBFor(string? arch) => arch is "amd64" or "arm64" ? MaxSupportedGuestRamMiB : MaxGuestRamMiB;
    // Guest machine ids used by the broker/worker handoff: 62 = amd64, 183 = arm64.
    internal static int MaxGuestRamMiBForMachine(uint machine) => machine is 62u or 183u ? MaxSupportedGuestRamMiB : MaxGuestRamMiB;

    [StructLayout(LayoutKind.Sequential)]struct Memory {internal uint Size,Load;internal ulong Total,Available,Commit,CommitAvailable,Virtual,VirtualAvailable,Extended;}
    [DllImport("kernel32",SetLastError=true)]static extern bool GlobalMemoryStatusEx(ref Memory status);

    static string SlotDir()=>Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"Chrix","admission-v1");

    // Non-destructive read-only probe of host memory & active per-user admission slots for multicore flow control.
    internal static AdmissionSnapshot Inspect()
    {
        if (!OperatingSystem.IsWindows())
            return new(0, 0, 0, UnitMiB, PerGuestOverheadMiB, 0, 0, 0, MinGuestRamMiB, MaxGuestRamMiB, MaxGuestRamMiBAmd64);
        var m = new Memory { Size = (uint)Marshal.SizeOf<Memory>() };
        if (!GlobalMemoryStatusEx(ref m))
            return new(0, 0, 0, UnitMiB, PerGuestOverheadMiB, 0, 0, 0, MinGuestRamMiB, MaxGuestRamMiB, MaxGuestRamMiBAmd64);
        ulong unit = (ulong)UnitMiB << 20;
        ulong totalSlotsRaw = m.Total / unit * 3 / 4;
        int totalSlots = (int)Math.Min((ulong)int.MaxValue, totalSlotsRaw);
        int usedSlots = 0;
        string home = SlotDir();
        if (Directory.Exists(home))
        {
            for (int i = 0; i < totalSlots; i++)
            {
                string path = Path.Combine(home, $"slot-{i}.lock");
                if (!File.Exists(path)) continue;
                try { using var _ = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None); }
                catch (IOException ex) when ((ex.HResult & 65535) is 32 or 33) { usedSlots++; }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { usedSlots++; }
            }
        }
        long totalMiB = (long)Math.Min((ulong)long.MaxValue, m.Total >> 20);
        long availMiB = (long)Math.Min((ulong)long.MaxValue, m.Available >> 20);
        long commitMiB = (long)Math.Min((ulong)long.MaxValue, m.CommitAvailable >> 20);
        return new AdmissionSnapshot(
            HostTotalRamMiB: totalMiB,
            HostAvailableRamMiB: availMiB,
            HostAvailableCommitMiB: commitMiB,
            AdmissionUnitMiB: UnitMiB,
            PerGuestOverheadMiB: PerGuestOverheadMiB,
            TotalSlots: totalSlots,
            UsedSlots: usedSlots,
            FreeSlots: Math.Max(0, totalSlots - usedSlots),
            MinGuestRamMiB: MinGuestRamMiB,
            MaxGuestRamMiB: MaxGuestRamMiB,
            MaxGuestRamMiBAmd64: MaxGuestRamMiBAmd64);
    }

    internal static bool CanLockRam(uint mib)
    {
        var m = new Memory { Size = (uint)Marshal.SizeOf<Memory>() };
        return GlobalMemoryStatusEx(ref m) && m.Available >= ((ulong)mib + PerGuestOverheadMiB) << 20;
    }

    // Per-user machine-wide 128 MiB reservations. Non-inheritable file handles are released by
    // Windows on broker death. Slot files carry no credentials or user data; no fixed guest count.
    // 64-bit byte count on purpose: 8192 MiB is 0x2_0000_0000 and must never be shifted as 32-bit.
    internal static IDisposable Take(uint ram, bool demandPaged)
    {
        var m = new Memory { Size = (uint)Marshal.SizeOf<Memory>() };
        if (!GlobalMemoryStatusEx(ref m)) throw new IOException("memory budget unavailable");
        ulong unit = (ulong)UnitMiB << 20;
        ulong overhead = (ulong)PerGuestOverheadMiB << 20;
        ulong bytes = (ulong)ram << 20, requested = bytes + overhead;
        // Keep full commit and user quota for the worst case. For the reserved
        // RAM aperture require 75% resident headroom, including the original
        // 1536 MiB minimum. Large pages need the whole arena up front.
        ulong resident = demandPaged && ram > MaxGuestRamMiB
            ? Math.Max((ulong)MaxGuestRamMiB << 20, bytes * 3 / 4) : bytes;
        if (m.CommitAvailable < requested || m.Available < resident)
            throw new IOException($"insufficient available guest memory/commit (physical {m.Available >> 20}/{resident >> 20} MiB, commit {m.CommitAvailable >> 20}/{requested >> 20} MiB)");
        string home = SlotDir();
        Directory.CreateDirectory(home);
        var lease = new Lease();
        try
        {
            ulong count = (requested + unit - 1) / unit, slots = m.Total / unit * 3 / 4;
            for (ulong i = 0; i < slots && (ulong)lease.Files.Count < count; i++)
            {
                try { lease.Files.Add(new FileStream(Path.Combine(home, $"slot-{i}.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None)); }
                catch (IOException ex) when ((ex.HResult & 65535) is 32 or 33) { }
            }
            if ((ulong)lease.Files.Count < count) throw new IOException("per-user guest memory quota exhausted");
            return lease;
        }
        catch { lease.Dispose(); throw; }
    }
    sealed class Lease:IDisposable{internal readonly List<FileStream> Files=[];public void Dispose(){foreach(var f in Files)f.Dispose();Files.Clear();}}
}
