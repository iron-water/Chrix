// SPDX-License-Identifier: GPL-2.0-or-later
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
namespace Chrix.Product;

// Start the guardian *before* joining its job or creating any network helper/worker.
// Each broker handles a single boot. No on-disk authority, cleanup-by-name or PID lookup.
internal sealed class RuntimeOwner(Process child, Guid id, nuint jobHandle) : IDisposable
{
    internal Guid Id { get; } = id;
    internal SafeProcessHandle Guardian => child.SafeHandle;
    internal nuint RemoteJob => jobHandle;
    [DllImport("chrix-job", ExactSpelling = true)] static extern nuint chrix_join_owner(SafeProcessHandle guardian, nuint remoteJob);
    [DllImport("chrix-job", ExactSpelling = true)] static extern nuint chrix_watch_pool(SafeProcessHandle guardian);
    [DllImport("chrix-job", CharSet = CharSet.Unicode, ExactSpelling = true)] static extern int chrix_runtime_owner_ex2(string runtime, string initrd, uint machine, string? kernelOverride, string? aotOverride, uint flags);
    internal static int Serve(string[] a)
    {
        if (a.Length is < 4 or > 7 || !Console.IsInputRedirected || !Console.IsOutputRedirected || !uint.TryParse(a[3], out uint m)) return 2;
        string? kOverride = a.Length >= 5 && !string.IsNullOrEmpty(a[4]) && a[4] != "-" ? a[4] : null;
        string? aotOverride = a.Length >= 6 && !string.IsNullOrEmpty(a[5]) && a[5] != "-" ? a[5] : null;
        uint flags = a.Length >= 7 && uint.TryParse(a[6], out uint f) ? f : 0u;
        return chrix_runtime_owner_ex2(a[1], a[2], m, kOverride, aotOverride, flags);
    }
    static string Read(Process p, int seconds, CancellationToken token = default) => p.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(seconds), token).GetAwaiter().GetResult() ?? throw new IOException("runtime owner disconnected");
    internal static RuntimeOwner Start(string runtime, string initrd, uint machine, string? instance, string? kernelOverride = null, string? aotOverride = null, bool allowElevatedBroker = false, bool zeroCopyInitrd = false, bool standbyStage = false, string? stageRoot = null, CancellationToken token = default, bool quiet = false)
    {
        var exe = Environment.ProcessPath ?? throw new IOException("missing broker executable path");
        string nativeOwner = Path.Combine(AppContext.BaseDirectory, "chrix-owner.exe");
        // The CLI's --internal-runtime-owner uses the same chrix-job.dll as
        // this process. An old standalone owner may wait for a permanent pool
        // to exit because it only understands the cold broker protocol.
        bool useNativeOwner = !standbyStage && File.Exists(nativeOwner) && File.Exists(Path.Combine(AppContext.BaseDirectory, "chrix-job.dll"));
        var si = new ProcessStartInfo(useNativeOwner ? nativeOwner : exe)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            StandardInputEncoding = System.Text.Encoding.ASCII,
            StandardOutputEncoding = System.Text.Encoding.ASCII
        };
        if (!string.IsNullOrWhiteSpace(stageRoot) && Directory.Exists(stageRoot))
            si.Environment["CHRIX_STAGE_ROOT"] = Path.GetFullPath(stageRoot);
        if (!useNativeOwner)
        {
            if (Path.GetFileName(exe).Equals("dotnet.exe", StringComparison.OrdinalIgnoreCase)) si.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "chrix.dll"));
            si.ArgumentList.Add("--internal-runtime-owner");
        }
        foreach (var arg in new[] { runtime, initrd, machine.ToString(CultureInfo.InvariantCulture) }) si.ArgumentList.Add(arg);
        uint flags = (allowElevatedBroker ? 1u : 0u) | (zeroCopyInitrd ? 2u : 0u) | (standbyStage ? 4u | 16u : 0u);
        if (!string.IsNullOrEmpty(kernelOverride) || !string.IsNullOrEmpty(aotOverride) || flags != 0u)
        {
            si.ArgumentList.Add(!string.IsNullOrEmpty(kernelOverride) ? Path.GetFullPath(kernelOverride) : "-");
            si.ArgumentList.Add(!string.IsNullOrEmpty(aotOverride) ? Path.GetFullPath(aotOverride) : "-");
            si.ArgumentList.Add(flags.ToString(CultureInfo.InvariantCulture));
        }
        var p = Process.Start(si) ?? throw new IOException("runtime owner did not start");
        try
        {
            nuint job = nuint.Parse(Read(p, 30, token), CultureInfo.InvariantCulture);
            // Standby has a per-slot outer Job. The daemon must remain outside
            // so retiring one worker cannot affect other slots or the daemon.
            nuint parent = standbyStage ? chrix_watch_pool(p.SafeHandle) : chrix_join_owner(p.SafeHandle, job);
            if (parent == 0) throw new IOException("broker lifetime Job assignment refused");
            p.StandardInput.WriteLine(parent.ToString(CultureInfo.InvariantCulture)); p.StandardInput.Flush();
            if (!Guid.TryParseExact(Read(p, 90, token), "D", out var session)) throw new IOException("runtime owner could not prepare stage/profile");
            if (!quiet) Console.Error.WriteLine("[runtime-owner] " + FormatReceipt(session, instance, Environment.ProcessId, p.Id, !string.IsNullOrEmpty(aotOverride)));
            return new(p, session, job);
        }
        catch { ClosePipes(p); throw; }
    }
    static void ClosePipes(Process guardian)
    {
        try { guardian.StandardInput.Dispose(); }
        finally
        {
            try { guardian.StandardOutput.Dispose(); }
            finally { guardian.Dispose(); }
        }
    }
    static string FormatReceipt(Guid session, string? instance, int broker, int guardian, bool sharedAot)
    {
        var sb = new StringBuilder(160);
        sb.Append("{\"session\":\"").Append(session.ToString("D")).Append("\",\"instance\":");
        if (instance == null) sb.Append("null");
        else
        {
            sb.Append('"');
            foreach (char c in instance)
            {
                if (c is '"' or '\\') sb.Append('\\').Append(c);
                else if (c < ' ') sb.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                else sb.Append(c);
            }
            sb.Append('"');
        }
        sb.Append(",\"broker\":").Append(broker.ToString(CultureInfo.InvariantCulture))
          .Append(",\"guardian\":").Append(guardian.ToString(CultureInfo.InvariantCulture))
          .Append(",\"sharedAot\":").Append(sharedAot ? "true}" : "false}");
        return sb.ToString();
    }
    public void Dispose()
    {
        try
        {
            child.StandardInput.WriteLine("retire"); child.StandardInput.Flush();
            if (Read(child, 25) != "retired") throw new IOException("runtime retirement not confirmed; no unverified cleanup");
        }
        finally { ClosePipes(child); }
    }
}
