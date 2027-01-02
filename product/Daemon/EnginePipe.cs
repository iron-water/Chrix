// SPDX-License-Identifier: GPL-2.0-or-later
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace Chrix.Product;

internal static class EnginePipe
{
    const uint AccessDuplex = 3, Overlapped = 0x40000000, FirstInstance = 0x00080000;
    const uint TypeMessage = 4, ReadMessage = 2, RejectRemoteClients = 8;
    [StructLayout(LayoutKind.Sequential)]
    struct SecurityAttributes { internal int Size; internal nint Descriptor; internal int Inherit; }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string sddl, uint revision, out nint descriptor, nint size);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    static extern SafePipeHandle CreateNamedPipeW(string path, uint access, uint mode, uint instances, uint outputBytes, uint inputBytes, uint timeout, ref SecurityAttributes security);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    static extern nint LocalFree(nint memory);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint pid);

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    static extern bool GetTokenInformation(SafeAccessTokenHandle token, int kind, out uint value, int size, out int returned);

    internal static string UserSid()
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        using var identity = WindowsIdentity.GetCurrent();
        return identity.User?.Value ?? throw new IOException("Windows SID unavailable");
    }
    internal static NamedPipeServerStream Create(string name, int count, bool message, bool first)
    {
        // Equivalent to CurrentUserOnly (owner and sole DACL entry are the
        // current user). Additionally reject remote NPFS connections in-kernel.
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        using var identity = WindowsIdentity.GetCurrent();
        string sid = identity.User?.Value ?? throw new IOException("Windows SID unavailable");
        if (!GetTokenInformation(identity.AccessToken, 20 /* TokenElevation */, out uint elevated, 4, out _))
            throw Win32("query pipe server token");
        // Elevated brokers must reject medium-integrity clients of the same
        // account, including on raw data, control, and warm pool endpoints.
        // Build the ML ACE natively: PipeSecurity drops mandatory labels.
        string label = elevated != 0 ? "S:(ML;;NWNRNX;;;HI)" : "";
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW($"O:{sid}D:P(A;;GA;;;{sid}){label}", 1, out nint d, 0))
            throw Win32("create Engine pipe ACL");
        try
        {
            var attrs = new SecurityAttributes { Size = Marshal.SizeOf<SecurityAttributes>(), Descriptor = d };
            var handle = CreateNamedPipeW(@"\\.\pipe\" + name, AccessDuplex | Overlapped | (first ? FirstInstance : 0),
                RejectRemoteClients | (message ? TypeMessage | ReadMessage : 0), (uint)count, 65536, 65536, 0, ref attrs);
            try
            {
                if (handle.IsInvalid) throw Win32("listen on Engine pipe");
                return new NamedPipeServerStream(PipeDirection.InOut, isAsync: true, isConnected: false, handle);
            }
            catch { handle.Dispose(); throw; }
        }
        finally { _ = LocalFree(d); }
    }
    static IOException Win32(string action) => new(action, new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error()));
    internal static int ClientPid(NamedPipeServerStream pipe) =>
        GetNamedPipeClientProcessId(pipe.SafePipeHandle, out uint pid) && pid <= int.MaxValue ? (int)pid : 0;
    internal static bool ClientPid(NamedPipeServerStream pipe, int expected) => expected > 0 && ClientPid(pipe) == expected;
}
