// SPDX-License-Identifier: GPL-2.0-or-later
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

namespace Chrix.Product;

internal static partial class Client
{
    internal static ProcessStartInfo SelfStartInfo()
    {
        string exe = Path.GetFullPath(Environment.ProcessPath ?? throw new IOException("missing Chrix executable path"));
        var psi = new ProcessStartInfo(exe) { WorkingDirectory = AppContext.BaseDirectory, UseShellExecute = false, CreateNoWindow = true };
        if (Path.GetFileNameWithoutExtension(exe).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
        {
            string dll = Path.Combine(AppContext.BaseDirectory, typeof(Client).Assembly.GetName().Name + ".dll");
            if (!File.Exists(dll)) throw new IOException("missing Chrix assembly path");
            psi.ArgumentList.Add(dll);
        }
        return psi;
    }

    // Launch without inheriting the CLI's stdio (or any other inheritable handles).
    // In particular, exiting a CLI invoked by Python/PowerShell must close its
    // captured output immediately even while the daemon stays up.
    [StructLayout(LayoutKind.Sequential)]
    struct StartupInfo
    {
        internal uint Size;
        internal nint Reserved, Desktop, Title;
        internal uint X, Y, Width, Height, Columns, Rows, Fill, Flags;
        internal ushort Show, ReservedBytes;
        internal nint ReservedData, Input, Output, Error;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct ProcessInfo { internal nint Process, Thread; internal uint Pid, Tid; }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    static extern bool CreateProcessW(string exe, StringBuilder command, nint pa, nint ta,
        bool inherit, uint flags, nint env, string cwd, ref StartupInfo startup, out ProcessInfo process);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    static extern bool CloseHandle(nint handle);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    static extern bool WaitNamedPipeW(string pipe, uint timeoutMilliseconds);

    static string QuoteArgument(string value)
    {
        var quoted = new StringBuilder().Append('"');
        int slashes = 0;
        foreach (char c in value)
        {
            if (c == '\\') { slashes++; continue; }
            quoted.Append('\\', c == '"' ? slashes * 2 + 1 : slashes).Append(c);
            slashes = 0;
        }
        return quoted.Append('\\', slashes * 2).Append('"').ToString();
    }

    internal static void Launch(string pipe, bool tasks = false)
    {
        var self = SelfStartInfo();
        string[] commandArgs = tasks ? ["task", "serve"] : ["daemon", "--pipe", pipe];
        var argv = new[] { self.FileName }.Concat(self.ArgumentList).Concat(commandArgs);
        if (int.TryParse(Environment.GetEnvironmentVariable("CHRIX_DAEMON_IDLE_SECONDS"), out int idle) && idle is >= 1 and <= 86400)
            argv = argv.Concat(["--idle-seconds", idle.ToString(System.Globalization.CultureInfo.InvariantCulture)]);
        var command = new StringBuilder(string.Join(' ', argv.Select(QuoteArgument)));
        // Never carry the shell's arbitrary environment into a long-lived server.
        // Some local build/benchmark options and paths are part of the Chrix launcher contract.
        var env = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (string key in new[] { "SystemRoot", "SystemDrive", "windir", "TEMP", "TMP", "USERPROFILE", "LOCALAPPDATA",
            "APPDATA", "ProgramData", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "USERNAME", "USERDOMAIN",
            "CHRIX_NO_AUTO_DEVDRIVE", "CHRIX_NO_WARM_POOL", "CHRIX_NO_LARGE_PAGES", "CHRIX_VERIFY_STRICT",
            "CHRIX_USER_MODE", "CHRIX_CACHE_PIPE", "CHRIX_NO_WINTUN", "CHRIX_NO_FORK_SECTIONS",
            "CHRIX_NO_GSO", "CHRIX_NO_IORING", "CHRIX_NO_DATA_RING", "CHRIX_NO_WAYLAND_SECTION",
            "CHRIX_COLD_SPACE_BUDGET_BYTES", "CHRIX_IMPORT_MAX_ARCHIVE_BYTES", "CHRIX_BLK_STATS", "CHRIX_9P_STATS", "CHRIX_MOUNT_VERBOSE" })
            if (Environment.GetEnvironmentVariable(key) is { Length: > 0 } value) env[key] = value;
        foreach (string key in new[] { "CHRIX_HOME", "CHRIX_ASSETS", "CHRIX_RUNTIME", "CHRIX_MOUNT_ROOT", "CHRIX_PROJECTION_POOL",
            "CHRIX_SSH_HOME", "CHRIX_STAGE_ROOT", "CHRIX_SHARED_CACHE", "CHRIX_WINTUN_DLL" })
            if (Environment.GetEnvironmentVariable(key) is { } path && !string.IsNullOrWhiteSpace(path)) env[key] = Path.GetFullPath(path);
        env["CHRIX_PIPE"] = pipe;
        if (tasks && Environment.GetEnvironmentVariable("CHRIX_TASK_ASSETS") is { Length: > 0 } taskAssets)
            env["CHRIX_TASK_ASSETS"] = Path.GetFullPath(taskAssets);
        if (tasks && Environment.GetEnvironmentVariable("CHRIX_EFFECT_APPROVER_HASH") is { Length: 64 or 71 } approver)
            env["CHRIX_EFFECT_APPROVER_HASH"] = approver;
        env["PATH"] = Environment.SystemDirectory;
        // Reuse the already-loaded runtime's installation when it has a host/fxr
        // directory. Do not forward DOTNET_* injection/profiler settings.
        string? root = Directory.GetParent(RuntimeEnvironment.GetRuntimeDirectory().TrimEnd('\\', '/'))?.Parent?.Parent?.FullName;
        if (root != null && Directory.Exists(Path.Combine(root, "host", "fxr"))) env["DOTNET_ROOT_X64"] = root;
        var block = Marshal.StringToHGlobalUni(string.Join('\0', env.Select(kv => kv.Key + "=" + kv.Value)) + '\0');
        try
        {
            StartupInfo startup = new() { Size = (uint)Marshal.SizeOf<StartupInfo>() };
            if (!CreateProcessW(self.FileName, command, 0, 0, false, 0x08000400 /* no window | Unicode env */,
                    block, self.WorkingDirectory, ref startup, out var process))
                throw new IOException("could not launch chrixd", new Win32Exception(Marshal.GetLastWin32Error()));
            CloseHandle(process.Thread);
            CloseHandle(process.Process);
        }
        finally { Marshal.FreeHGlobal(block); }
    }

    internal static bool Absent(string name) => !WaitNamedPipeW(@"\\.\pipe\" + name, 1) && Marshal.GetLastWin32Error() == 2;
}
