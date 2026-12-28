// SPDX-License-Identifier: GPL-2.0-or-later
using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using Chrix.Devices;
using System.Text.RegularExpressions;

namespace Chrix.Product;

internal sealed record ForwardSpec(string Protocol, string HostIp, ushort HostPort, ushort GuestPort, bool IsPrivilegedPort, bool IsNonLoopback);

internal sealed class AdminNetworkScope : IDisposable
{
    readonly List<string> ruleNames = [];
    string? winTunAdapterName;
    string? winTunNatName;
    bool configureAttempted;
    bool disposed;

    internal int ActiveRules => ruleNames.Count;
    internal IReadOnlyList<string> RuleNames => ruleNames;
    internal string? WinTunAdapterName => winTunAdapterName;

    internal static string RequireSignedWinTun(bool adminOptIn)
    {
        var (elevated, _) = HostCapabilities.QueryElevation();
        if (!elevated || !adminOptIn)
            throw new UnauthorizedAccessException("--net-wintun requires an elevated Administrator session with explicit --admin-opt-in");
        string? dll = HostCapabilities.TryFindSignedWinTunPath();
        if (string.IsNullOrEmpty(dll))
            throw new FileNotFoundException("WHQL-signed official wintun.dll not found or Authenticode verification failed (place signed wintun.dll in runtime dir or set CHRIX_WINTUN_DLL)");
        return dll;
    }

    // Pin the verified amd64 DLL until the helper has loaded it. Authenticode
    // alone permits any trusted publisher. The default uses the reviewed 0.14.1
    // binary, never an arbitrary DLL renamed to wintun.dll.
    internal static FileStream? TryPinDefaultWinTun(BootPlan plan, bool accelerated)
    {
        if (!accelerated || !plan.Network || plan.FastNetwork || plan.WinTun || plan.ManagedPorts ||
            plan.Live != null || plan.EgressPolicy != null || plan.AdminFirewall || plan.AllowNonLoopbackForward ||
            plan.Forwards.Any(f => f.StartsWith("udp:", StringComparison.Ordinal)) ||
            Environment.GetEnvironmentVariable("CHRIX_NO_WINTUN") == "1") return null;
        FileStream? file = null;
        try
        {
            string? path = HostCapabilities.TryFindSignedWinTunPath();
            if (path == null) return null;
            file = File.OpenRead(path);
            if (file.Length < 4 * 1024 * 1024 && Convert.ToHexString(SHA256.HashData(file)) ==
                "E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE") return file;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or CryptographicException) { }
        file?.Dispose();
        return null;
    }

    internal static (AdminNetworkScope? Scope, NetworkBackend? Backend) Start(BootPlan plan, Guid id, string exe,
        LivePorts? ports, string? dll, bool fast, Action? wake, int proxyPort, bool blockDirect)
    {
        if (!plan.Network) return (null, null);
        while (true)
        {
            AdminNetworkScope? scope = null;
            NetworkBackend? backend = null;
            try
            {
                if (ports == null)
                    scope = Activate(id, exe, plan.Forwards, plan.AdminFirewall, plan.AdminOptIn,
                        dll != null, plan.AllowNonLoopbackForward, automatic: dll != null && !plan.WinTun);
                backend = new NetworkBackend(exe, ports?.Arguments ?? plan.Forwards, fast, dll,
                    scope?.WinTunAdapterName, wake, proxyPort, blockDirect,
                    requestJumbo: plan.FastNetwork && !plan.WinTun && Environment.GetEnvironmentVariable("CHRIX_NO_GSO") != "1");
                if (dll != null) scope!.ConfigureWinTunInterface();
                if (!backend.Enabled) throw new IOException("network helper stopped during startup");
                return (scope, backend);
            }
            catch (Exception e)
            {
                backend?.Dispose();
                scope?.Dispose();
                // Only optional adapter setup may fall back. Invalid grants,
                // explicit requests and address conflicts still fail closed.
                if (dll == null || plan.WinTun || e is not (IOException or TimeoutException or System.ComponentModel.Win32Exception)) throw;
                dll = null;
            }
        }
    }

    internal static ForwardSpec ParseForward(string spec)
    {
        bool isUdp = spec.StartsWith("udp:", StringComparison.Ordinal);
        string body = isUdp ? spec[4..] : spec;
        var m = Regex.Match(body, @"^([0-9.]+):([0-9]{1,5})=([0-9]{1,5})$");
        if (!m.Success || !IPAddress.TryParse(m.Groups[1].Value, out var ip)
            || ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork
            || ip.ToString() != m.Groups[1].Value
            || !ushort.TryParse(m.Groups[2].Value, out ushort hp) || hp == 0
            || !ushort.TryParse(m.Groups[3].Value, out ushort gp) || gp == 0)
            throw new ArgumentException("invalid IPv4 port mapping: " + spec);
        Span<byte> octets = stackalloc byte[4];
        if (!ip.TryWriteBytes(octets, out int written) || written != 4
            || octets[0] == 0
            || ip.Equals(IPAddress.Broadcast)
            || (octets[0] & 0xF0) == 0xE0)
            throw new ArgumentException("wildcard, broadcast, or multicast listen address is disallowed: " + spec);
        bool isLoopback = IPAddress.IsLoopback(ip);
        return new ForwardSpec(isUdp ? "UDP" : "TCP", ip.ToString(), hp, gp, hp < 1024, !isLoopback);
    }

    internal static object Inspect(string[] forwards, bool fastMode, bool adminFirewall, bool adminOptIn, bool winTun = false, bool allowNonLoopbackForward = false)
    {
        var parsed = forwards.Select(ParseForward).ToArray();
        var caps = HostCapabilities.Probe();
        bool hasNonLoopback = parsed.Any(f => f.IsNonLoopback);
        bool needsAdmin = adminFirewall || winTun || parsed.Any(f => f.IsPrivilegedPort);
        bool permitted = (!needsAdmin || (caps.IsElevated && adminOptIn)) && (!winTun || caps.HasSignedWinTun) && (!hasNonLoopback || allowNonLoopbackForward);
        return new
        {
            isElevated = caps.IsElevated,
            adminOptIn,
            allowNonLoopbackForward,
            hasNonLoopback,
            fastMode,
            shmDualRingAvailable = true,
            adminFirewall,
            winTunRequested = winTun,
            hasSignedWinTun = caps.HasSignedWinTun,
            signedWinTunPath = caps.SignedWinTunPath,
            winTunReady = caps.IsElevated && adminOptIn && caps.HasSignedWinTun,
            forwards = parsed,
            needsElevation = needsAdmin,
            permitted,
            natPreview = winTun ? new { adapter = "ChrixTun-<session>", gatewayIp = "192.168.127.1/24", natName = "Chrix-Temp-Nat-<session>", cleanupOnExitAndRevoke = true } : null,
            rulePreview = parsed.Select(f => new
            {
                ruleName = $"Chrix-Temp-<session>-{f.Protocol}-{f.HostPort}",
                protocol = f.Protocol,
                localIp = f.HostIp,
                localPort = f.HostPort,
                direction = "in",
                action = "allow",
                cleanupOnExitAndRevoke = true
            }).ToArray()
        };
    }

    internal static AdminNetworkScope? Activate(Guid sessionId, string netHelperExe, string[] forwards, bool adminFirewall, bool adminOptIn, bool enableWinTun = false, bool allowNonLoopbackForward = false, bool automatic = false)
    {
        if (forwards.Length == 0 && !enableWinTun) return null;
        var parsed = forwards.Select(ParseForward).ToArray();
        var (elevated, _) = HostCapabilities.QueryElevation();

        if (parsed.Any(f => f.IsNonLoopback) && !allowNonLoopbackForward)
            throw new UnauthorizedAccessException("binding non-loopback host interfaces requires explicit --allow-non-loopback-forward");

        if (parsed.Any(f => f.IsPrivilegedPort) && (!elevated || !adminOptIn))
            throw new UnauthorizedAccessException("binding privileged host ports (<1024) requires an elevated session with explicit --admin-opt-in");

        if ((adminFirewall || enableWinTun) && (!elevated || !adminOptIn && (!automatic || adminFirewall)))
            throw new UnauthorizedAccessException("--admin-firewall / --net-wintun requires an elevated session with explicit --admin-opt-in");

        if (!adminFirewall && !enableWinTun) return null;

        string exePath = Path.GetFullPath(netHelperExe);
        if (!File.Exists(exePath)) throw new FileNotFoundException("network helper missing", exePath);

        var scope = new AdminNetworkScope();
        try
        {
            string tag = sessionId.ToString("N")[..12];
            if (enableWinTun)
            {
                scope.winTunAdapterName = $"ChrixTun-{tag}";
                scope.winTunNatName = $"Chrix-Temp-Nat-{tag}";
            }
            if (adminFirewall)
            {
                int idx = 0;
                foreach (var f in parsed)
                {
                    string rule = $"Chrix-Temp-{tag}-{idx++}-{f.Protocol}-{f.HostPort}";
                    // Strictly bound to exact executable, exact protocol, exact local IP, exact port; never wildcard.
                    RunNetsh([
                        "advfirewall", "firewall", "add", "rule",
                        $"name={rule}", "dir=in", "action=allow",
                        $"protocol={f.Protocol}", $"localip={f.HostIp}", $"localport={f.HostPort}",
                        $"program={exePath}", "profile=private,domain"
                    ]);
                    scope.ruleNames.Add(rule);
                }
                Console.Error.WriteLine($"[admin-net] firewallRulesAdded={scope.ruleNames.Count}");
            }
            return scope;
        }
        catch
        {
            scope.Dispose();
            throw;
        }
    }

    void ConfigureWinTunInterface()
    {
        // Do not reuse another guest's fixed subnet or an existing host NAT.
        // The helper's ready signal follows WintunStartSession, not just mmap.
        string script = string.Join("; ",
            "$ErrorActionPreference='Stop'",
            $"$ad = Get-NetAdapter -Name '{winTunAdapterName}'",
            "if (Get-NetIPAddress -IPAddress 192.168.127.1 -ErrorAction SilentlyContinue) {exit 2}",
            "if (Get-NetNat) {exit 3}",
            "New-NetIPAddress -InterfaceIndex $ad.ifIndex -IPAddress 192.168.127.1 -PrefixLength 24 -PolicyStore ActiveStore | Out-Null",
            $"New-NetNat -Name '{winTunNatName}' -InternalIPInterfaceAddressPrefix '192.168.127.0/24' | Out-Null");
        configureAttempted = true;
        RunPowerShell(script);
    }

    static void RunPowerShell(string script, int timeoutMs = 15000)
    {
        var si = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"))
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
        };
        foreach (string a in new[] { "-NoProfile", "-NonInteractive", "-Command", script }) si.ArgumentList.Add(a);
        using var p = Process.Start(si) ?? throw new IOException("failed to start PowerShell");
        p.StandardInput.Close();
        p.BeginOutputReadLine();
        p.BeginErrorReadLine();
        if (!p.WaitForExit(timeoutMs))
        {
            try { p.Kill(true); p.WaitForExit(2000); } catch (InvalidOperationException) { }
            throw new TimeoutException("WinTUN network configuration timed out");
        }
        if (p.ExitCode != 0) throw new IOException($"WinTUN network configuration unavailable ({p.ExitCode})");
    }

    static void RunNetsh(string[] args)
    {
        var si = new ProcessStartInfo("netsh.exe")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (string a in args) si.ArgumentList.Add(a);
        using var p = Process.Start(si) ?? throw new IOException("failed to start netsh.exe");
        p.StandardInput.Close();
        string stdout = p.StandardOutput.ReadToEnd();
        string stderr = p.StandardError.ReadToEnd();
        if (!p.WaitForExit(15000)) { try { p.Kill(true); } catch { } throw new TimeoutException("netsh timed out"); }
        if (p.ExitCode != 0) throw new IOException($"netsh failed ({p.ExitCode}): {stderr} {stdout}".Trim());
    }

    public void Dispose()
    {
        if (disposed) return;
        disposed = true;
        if (configureAttempted && !string.IsNullOrEmpty(winTunNatName))
        {
            try { RunPowerShell($"Remove-NetNat -Name '{winTunNatName}' -Confirm:$false -ErrorAction SilentlyContinue", 10000); }
            catch (Exception ex) { Console.Error.WriteLine($"[admin-net] failed to remove NetNat {winTunNatName}: {ex.Message}"); }
        }
        int removed = 0;
        foreach (string rule in ruleNames)
        {
            try
            {
                RunNetsh(["advfirewall", "firewall", "delete", "rule", $"name={rule}"]);
                removed++;
            }
            catch (Exception ex) { Console.Error.WriteLine($"[admin-net] failed to delete firewall rule {rule}: {ex.Message}"); }
        }
        if (ruleNames.Count > 0)
            Console.Error.WriteLine($"[admin-net] firewallRulesRemoved={removed}/{ruleNames.Count}");
        ruleNames.Clear();
    }
}
