// SPDX-License-Identifier: GPL-2.0-or-later
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Chrix.Sdk;

namespace Chrix.Desktop;

internal sealed record DesktopOptions(string? Pipe, string Executable, bool Tray, bool Resident, bool AutoStart, int IdleSeconds)
{
    internal static DesktopOptions Parse(string[] args)
    {
        string? pipe = null;
        string exe = Path.Combine(AppContext.BaseDirectory, "chrix.exe");
        bool tray = false, resident = false, auto = true;
        int idle = 120;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 0; i < args.Length; i++)
        {
            if (!seen.Add(args[i])) throw new ArgumentException("Duplicate desktop option.");
            switch (args[i])
            {
                case "--pipe" when i + 1 < args.Length: pipe = args[++i]; break;
                case "--chrix-exe" when i + 1 < args.Length && Path.IsPathFullyQualified(args[i + 1]):
                    exe = Path.GetFullPath(args[++i]); break;
                case "--tray": tray = true; break;
                case "--resident": resident = true; break;
                case "--no-autostart": auto = false; break;
                case "--idle-seconds" when i + 1 < args.Length && int.TryParse(args[i + 1], NumberStyles.None,
                    CultureInfo.InvariantCulture, out idle) && idle is >= 1 and <= 86400: i++; break;
                default: throw new ArgumentException("Invalid desktop option.");
            }
        }
        if ((resident && seen.Contains("--idle-seconds")) || (resident && !auto) ||
            (pipe != null && string.IsNullOrWhiteSpace(pipe))) throw new ArgumentException("Incompatible desktop options.");
        return new(pipe, exe, tray, resident, auto, idle);
    }

    internal string ModeLabel => !AutoStart ? "connect only" :
        Resident ? "resident (if this app starts chrixd)" : $"on demand ({IdleSeconds} s idle, if this app starts chrixd)";
}

internal sealed class DaemonConnection(DesktopOptions options)
{
    readonly string pipe = CheckPipe(MachineClient.ResolvePipeName(options.Pipe));
    readonly SemaphoreSlim gate = new(1, 1);

    static string CheckPipe(string name) => name.Length <= 240 && !name.Contains(':') &&
        !name.Equals("anonymous", StringComparison.OrdinalIgnoreCase) ? name : throw new ArgumentException("Invalid local daemon pipe.");

    internal async Task<MachineClient> ConnectAsync(CancellationToken token)
    {
        if (!OperatingSystem.IsWindows() || RuntimeInformation.OSArchitecture != Architecture.X64 ||
            RuntimeInformation.ProcessArchitecture != Architecture.X64)
            throw new PlatformNotSupportedException("Chrix Desktop requires Windows x64.");
        await gate.WaitAsync(token).ConfigureAwait(false);
        try
        {
            token.ThrowIfCancellationRequested();
            // Only a missing endpoint permits a launch. A busy, wrong-version or rejected
            // endpoint is not replaced. The daemon itself takes the single-root owner lease.
            if (options.AutoStart && !WaitNamedPipeW(@"\\.\pipe\" + pipe, 1) && Marshal.GetLastWin32Error() == 2)
                Launch();
            return await MachineClient.ConnectAsync(pipe, token).ConfigureAwait(false);
        }
        finally { gate.Release(); }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    void Launch()
    {
        using var identity = WindowsIdentity.GetCurrent();
        if (new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            throw new UnauthorizedAccessException("Use a non-elevated session.");
        var path = options.Executable;
        if (path.Length < 3 || path[1] != ':' || !Path.GetExtension(path).Equals(".exe", StringComparison.OrdinalIgnoreCase) || !File.Exists(path))
            throw new FileNotFoundException("The trusted Chrix executable is not installed next to Desktop or at --chrix-exe.");
        var start = BuildStartInfo(options, pipe);
        using var child = Process.Start(start) ?? throw new IOException("Could not start the local daemon.");
    }

    internal static ProcessStartInfo BuildStartInfo(DesktopOptions options, string pipe)
    {
        var start = new ProcessStartInfo(options.Executable)
        { UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Path.GetDirectoryName(options.Executable)! };
        start.ArgumentList.Add("daemon"); start.ArgumentList.Add("--pipe"); start.ArgumentList.Add(pipe);
        if (options.Resident) start.ArgumentList.Add("--resident");
        else { start.ArgumentList.Add("--idle-seconds"); start.ArgumentList.Add(options.IdleSeconds.ToString(CultureInfo.InvariantCulture)); }
        // No inherited FUMO/session secrets, launcher selectors, .NET profiler settings or PATH.
        start.Environment.Clear();
        foreach (var key in new[] { "SystemRoot", "SystemDrive", "windir", "TEMP", "TMP", "USERPROFILE", "LOCALAPPDATA",
            "APPDATA", "ProgramData", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "USERNAME", "USERDOMAIN",
            "CHRIX_NO_AUTO_DEVDRIVE", "CHRIX_NO_WARM_POOL", "CHRIX_NO_LARGE_PAGES" })
            if (Environment.GetEnvironmentVariable(key) is { Length: > 0 } value) start.Environment[key] = value;
        foreach (var key in new[] { "CHRIX_HOME", "CHRIX_ASSETS", "CHRIX_RUNTIME", "CHRIX_MOUNT_ROOT", "CHRIX_PROJECTION_POOL",
            "CHRIX_SSH_HOME", "CHRIX_STAGE_ROOT", "CHRIX_SHARED_CACHE" })
            if (Environment.GetEnvironmentVariable(key) is { } path && !string.IsNullOrWhiteSpace(path)) start.Environment[key] = Path.GetFullPath(path);
        start.Environment["CHRIX_PIPE"] = pipe;
        start.Environment["PATH"] = Environment.SystemDirectory;
        var root = Directory.GetParent(RuntimeEnvironment.GetRuntimeDirectory().TrimEnd('\\', '/'))?.Parent?.Parent?.FullName;
        if (root != null && Directory.Exists(Path.Combine(root, "host", "fxr"))) start.Environment["DOTNET_ROOT_X64"] = root;
        return start;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool WaitNamedPipeW(string path, uint milliseconds);
}
