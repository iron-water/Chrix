// SPDX-License-Identifier: GPL-2.0-or-later
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Chrix.Product;

// A live restore needs access to the worker's section handles. Do not negotiate
// this by adding optional fields to claim-warm: old peers must reject it.
internal static class LiveWarmPeer
{
    internal const string Operation = "claim-warm-live-v1";
    const uint QueryLimited = 0x1000, QueryInformation = 0x400, Synchronize = 0x100000;

    [DllImport("kernel32.dll", ExactSpelling = true)]
    static extern SafeProcessHandle OpenProcess(uint access, bool inherit, uint pid);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint pid);
    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    static extern bool QueryFullProcessImageNameW(SafeProcessHandle process, uint flags, StringBuilder name, ref int size);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    static extern uint WaitForSingleObject(SafeProcessHandle process, uint ms);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    static extern uint GetProcessId(SafeProcessHandle process);
    [DllImport("advapi32.dll", ExactSpelling = true)]
    static extern bool OpenProcessToken(SafeProcessHandle process, uint access, out SafeAccessTokenHandle token);
    [DllImport("advapi32.dll", ExactSpelling = true)]
    static extern bool GetTokenInformation(SafeAccessTokenHandle token, int kind, out uint result, int size, out int returned);
    [DllImport("ntdll.dll", ExactSpelling = true)]
    static extern int NtQueryInformationProcess(SafeProcessHandle process, int kind, nint buffer, int size, out int returned);

    static string Image(SafeProcessHandle process)
    {
        int size = 32768;
        var name = new StringBuilder(size);
        if (!QueryFullProcessImageNameW(process, 1 /* native device path */, name, ref size))
            throw new UnauthorizedAccessException("cannot identify live standby peer");
        return name.ToString();
    }

    // WindowsPrincipal.IsInRole duplicates primary tokens. Query the enabled
    // group list directly so peer token access stays limited to TOKEN_QUERY.
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    static bool ElevatedAdmin(WindowsIdentity identity) => identity.User != null &&
        identity.Groups?.Contains(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null)) == true &&
        GetTokenInformation(identity.AccessToken, 20 /* TokenElevation */, out uint elevated, sizeof(uint), out _) && elevated != 0;

    static SafeProcessHandle CheckPeer(uint pid, bool broker)
    {
        if (!OperatingSystem.IsWindows() || pid == 0 || pid == Environment.ProcessId)
            throw new UnauthorizedAccessException("live standby requires a separate broker");
        var peer = OpenProcess(Synchronize | QueryLimited | (broker ? QueryInformation : 0), false, pid);
        try
        {
            using var self = OpenProcess(QueryInformation | QueryLimited, false, (uint)Environment.ProcessId);
            using var current = WindowsIdentity.GetCurrent();
            if (peer.IsInvalid || self.IsInvalid || !ElevatedAdmin(current)
                || !string.Equals(Path.GetFileName(Environment.ProcessPath), "chrix.exe", StringComparison.OrdinalIgnoreCase)
                || !string.Equals(Image(peer), Image(self), StringComparison.Ordinal)
                || !OpenProcessToken(peer, 8 /* TOKEN_QUERY */, out var token))
                throw new UnauthorizedAccessException("untrusted live standby image");
            using (token)
            using (var remote = new WindowsIdentity(token.DangerousGetHandle()))
            {
                if (!ElevatedAdmin(remote) || !Equals(current.User, remote.User)
                    || !IsChildBroker(broker ? peer : self, broker ? Environment.ProcessId : (int)pid)
                    || WaitForSingleObject(peer, 0) != 258u)
                    throw new UnauthorizedAccessException("untrusted live standby peer");
            }
            return peer;
        }
        catch { peer.Dispose(); throw; }
    }

    // Check the actual process command line, never text supplied in the frame.
    // Only the daemon's own detached section-fork receiver has a matching
    // unpublished ticket. Neither an ordinary start nor a manual pool qualifies.
    static bool IsChildBroker(SafeProcessHandle process, int parent)
    {
        const int commandLine = 60, size = 65536 + 16;
        nint buffer = Marshal.AllocHGlobal(size);
        try
        {
            int basicSize = 6 * IntPtr.Size;
            if (NtQueryInformationProcess(process, 0 /* ProcessBasicInformation */, buffer, basicSize, out int used) != 0
                || used != basicSize || Marshal.ReadIntPtr(buffer, 5 * IntPtr.Size) != parent
                || NtQueryInformationProcess(process, commandLine, buffer, size, out used) != 0
                || used < 2 * IntPtr.Size || used > size) return false;
            int length = (ushort)Marshal.ReadInt16(buffer);
            nint start = Marshal.ReadIntPtr(buffer, IntPtr.Size);
            if (length == 0 || length % 2 != 0 || start < buffer + 2 * IntPtr.Size || start > buffer + used - length) return false;
            string args = Marshal.PtrToStringUni(start, length / 2);
            int end = args.IndexOf('"', 1);
            if (args[0] != '"' || end < 2 || end + 1 >= args.Length || args[end + 1] != ' ') return false;
            string[] tokens = args[(end + 2)..].Split(' ');
            if (tokens is not ["--internal-app", "live", "--serve", var name, var id] || !Guid.TryParseExact(id, "N", out _))
                return false;
            var child = Workspace.Get(Workspace.Name(name), id);
            var pending = Workspace.PendingLive(Workspace.ExistingDir(name));
            return child.Live && child.Architecture == "amd64" && pending != null && pending.InstanceId == id && pending.Origin.Fork
                && pending.PublishByUtc > DateTime.UtcNow
                && string.Equals(args, LiveCli.BrokerCommand(Environment.ProcessPath!, child).ToString(), StringComparison.OrdinalIgnoreCase);
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    internal static SafeProcessHandle VerifyBroker(uint pipePid) => CheckPeer(pipePid, broker: true);

    internal static SafeProcessHandle VerifyPool(NamedPipeClientStream pipe)
    {
        Chrix.Sdk.LocalPipePeer.Verify(pipe);
        if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out uint pid))
            throw new UnauthorizedAccessException("cannot identify live standby server");
        return CheckPeer(pid, broker: false);
    }

    internal static bool Matches(SafeProcessHandle process, uint pid) => pid != 0 && !process.IsInvalid
        && GetProcessId(process) == pid && WaitForSingleObject(process, 0) == 258u;
}
