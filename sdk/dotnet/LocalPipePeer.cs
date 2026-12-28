// SPDX-License-Identifier: GPL-2.0-or-later
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace Chrix.Sdk;

// CurrentUserOnly uses the client's default token owner. Elevated Windows
// sessions can have BUILTIN\Administrators as owner even when the pipe is
// correctly owned by the individual user. Check both ends before sending data.
internal static class LocalPipePeer
{
    [DllImport("kernel32.dll", ExactSpelling = true)]
    static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint pid);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    static extern SafeProcessHandle OpenProcess(uint access, bool inherit, uint pid);
    [DllImport("advapi32.dll", ExactSpelling = true)]
    static extern bool OpenProcessToken(SafeProcessHandle process, uint access, out SafeAccessTokenHandle token);
    [DllImport("advapi32.dll", ExactSpelling = true)]
    static extern bool GetTokenInformation(SafeAccessTokenHandle token, int kind, out uint value, int size, out int returned);

    internal static PipeOptions Options => PipeOptions.Asynchronous | (OperatingSystem.IsWindows()
        ? PipeOptions.None : PipeOptions.CurrentUserOnly);

    internal static void Verify(NamedPipeClientStream pipe)
    {
        if (!OperatingSystem.IsWindows()) return;
        using var caller = WindowsIdentity.GetCurrent();
        var user = caller.User ?? throw new UnauthorizedAccessException("Missing client SID");
        if (!user.Equals(pipe.GetAccessControl().GetOwner(typeof(SecurityIdentifier))) ||
            !GetNamedPipeServerProcessId(pipe.SafePipeHandle, out var pid))
            throw new UnauthorizedAccessException("Unexpected local pipe owner");
        using var process = OpenProcess(0x1000 /* PROCESS_QUERY_LIMITED_INFORMATION */, false, pid);
        if (process.IsInvalid || !OpenProcessToken(process, 8 /* TOKEN_QUERY */, out var token))
            throw new UnauthorizedAccessException("Cannot verify local pipe server");
        using (token)
        using (var server = new WindowsIdentity(token.DangerousGetHandle()))
        {
            if (server.User == null || !user.Equals(server.User) ||
                !GetTokenInformation(caller.AccessToken, 20 /* TokenElevation */, out uint clientLevel, 4, out _) ||
                !GetTokenInformation(token, 20, out uint serverLevel, 4, out _) || clientLevel != serverLevel)
                throw new UnauthorizedAccessException("Local pipe server identity or elevation mismatch");
        }
    }
}
