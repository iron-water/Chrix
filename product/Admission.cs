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
    int MaxGuestRamMiB);

internal static class Admission
{
    internal const int UnitMiB = 128;
    internal const int PerGuestOverheadMiB = 768;
    internal const int MinGuestRamMiB = 48;
    internal const int MaxGuestRamMiB = 1536;

    [StructLayout(LayoutKind.Sequential)]struct Memory {internal uint Size,Load;internal ulong Total,Available,Commit,CommitAvailable,Virtual,VirtualAvailable,Extended;}
    [DllImport("kernel32",SetLastError=true)]static extern bool GlobalMemoryStatusEx(ref Memory status);

    static string SlotDir()=>Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"Chrix","admission-v1");

    // Non-destructive read-only probe of host memory & active per-user admission slots for multicore flow control.
    internal static AdmissionSnapshot Inspect()
    {
        if (!OperatingSystem.IsWindows())
            return new(0, 0, 0, UnitMiB, PerGuestOverheadMiB, 0, 0, 0, MinGuestRamMiB, MaxGuestRamMiB);
        var m = new Memory { Size = (uint)Marshal.SizeOf<Memory>() };
        if (!GlobalMemoryStatusEx(ref m))
            return new(0, 0, 0, UnitMiB, PerGuestOverheadMiB, 0, 0, 0, MinGuestRamMiB, MaxGuestRamMiB);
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
            MaxGuestRamMiB: MaxGuestRamMiB);
    }

    // Per-user machine-wide 128 MiB reservations. Non-inheritable file handles are released by
    // Windows on broker death. Slot files carry no credentials or user data; no fixed guest count.
    internal static IDisposable Take(uint ram){var m=new Memory{Size=(uint)Marshal.SizeOf<Memory>()};if(!GlobalMemoryStatusEx(ref m))throw new IOException("memory budget unavailable");ulong unit=(ulong)UnitMiB<<20,overhead=(ulong)PerGuestOverheadMiB<<20,requested=((ulong)ram<<20)+overhead;if(m.CommitAvailable<requested||m.Available<((ulong)ram<<20))throw new IOException("insufficient available guest memory/commit");
        string home=SlotDir();Directory.CreateDirectory(home);var lease=new Lease();try{ulong count=(requested+unit-1)/unit,slots=m.Total/unit*3/4;for(ulong i=0;i<slots&&(ulong)lease.Files.Count<count;i++){try{lease.Files.Add(new FileStream(Path.Combine(home,$"slot-{i}.lock"),FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.None));}catch(IOException ex)when((ex.HResult&65535) is 32 or 33){}}
            if((ulong)lease.Files.Count<count)throw new IOException("per-user guest memory quota exhausted");return lease;}catch{lease.Dispose();throw;}}
    sealed class Lease:IDisposable{internal readonly List<FileStream> Files=[];public void Dispose(){foreach(var f in Files)f.Dispose();Files.Clear();}}
}
