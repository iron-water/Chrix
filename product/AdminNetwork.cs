// SPDX-License-Identifier: GPL-2.0-or-later
using System.Diagnostics;
using System.Net;
using System.Text.RegularExpressions;

namespace Chrix.Product;

internal sealed record ForwardSpec(string Protocol, string HostIp, ushort HostPort, ushort GuestPort, bool IsPrivilegedPort, bool IsNonLoopback);

internal sealed class AdminNetworkScope : IDisposable
{
    readonly List<string> ruleNames = [];
    string? winTunAdapterName;
    string? winTunNatName;
    CancellationTokenSource? natCts;
    Task? natSetup;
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

    internal static AdminNetworkScope? Activate(Guid sessionId, string netHelperExe, string[] forwards, bool adminFirewall, bool adminOptIn, bool enableWinTun = false, bool allowNonLoopbackForward = false)
    {
        if (forwards.Length == 0 && !enableWinTun) return null;
        var parsed = forwards.Select(ParseForward).ToArray();
        var (elevated, _) = HostCapabilities.QueryElevation();

        if (parsed.Any(f => f.IsNonLoopback) && !allowNonLoopbackForward)
            throw new UnauthorizedAccessException("binding non-loopback host interfaces requires explicit --allow-non-loopback-forward");

        if (parsed.Any(f => f.IsPrivilegedPort) && (!elevated || !adminOptIn))
            throw new UnauthorizedAccessException("binding privileged host ports (<1024) requires an elevated session with explicit --admin-opt-in");

        if ((adminFirewall || enableWinTun) && (!elevated || !adminOptIn))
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
                scope.natCts = new CancellationTokenSource();
                // Wait briefly for chrix-net.exe to bring up the WinTUN interface, then bind gateway IP & scoped NAT.
                string adapter = scope.winTunAdapterName;
                string nat = scope.winTunNatName;
                CancellationToken ct = scope.natCts.Token;
                scope.natSetup = Task.Run(() => ConfigureWinTunInterface(adapter, nat, ct), ct);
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

    static void ConfigureWinTunInterface(string adapterName, string natName, CancellationToken cancel)
    {
        try
        {
            string script = string.Join("; ",
                "$ErrorActionPreference='Stop'",
                $"$ad = $null; for ($i=0; $i -lt 40; $i++) {{ $ad = Get-NetAdapter -Name '{adapterName}' -ErrorAction SilentlyContinue; if ($ad) {{ break }}; Start-Sleep -Milliseconds 100 }}",
                "if (-not $ad) { exit 0 }",
                "New-NetIPAddress -InterfaceIndex $ad.ifIndex -IPAddress 192.168.127.1 -PrefixLength 24 -ErrorAction SilentlyContinue | Out-Null",
                $"if (-not (Get-NetNat -Name '{natName}' -ErrorAction SilentlyContinue)) {{ New-NetNat -Name '{natName}' -InternalIPInterfaceAddressPrefix '192.168.127.0/24' -ErrorAction SilentlyContinue | Out-Null }}");
            if (!cancel.IsCancellationRequested)
                RunPowerShell(script, 20000);
            // If the grant was revoked while the script ran, the NAT may already exist: remove it here
            // so a fast revoke/exit never leaves Chrix-Temp-Nat-* behind on the host.
            if (cancel.IsCancellationRequested)
                RunPowerShell($"Remove-NetNat -Name '{natName}' -Confirm:$false -ErrorAction SilentlyContinue", 10000);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[admin-net] WinTUN IP/NAT setup note: {ex.Message}");
        }
    }

    static void RunPowerShell(string script, int timeoutMs = 15000)
    {
        var si = new ProcessStartInfo("powershell.exe")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (string a in new[] { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script })
            si.ArgumentList.Add(a);
        using var p = Process.Start(si) ?? throw new IOException("failed to start powershell.exe");
        p.StandardInput.Close();
        _ = p.StandardOutput.ReadToEnd();
        _ = p.StandardError.ReadToEnd();
        if (!p.WaitForExit(timeoutMs)) { try { p.Kill(true); } catch { } }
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
        try { natCts?.Cancel(); } catch { }
        // The WinTUN IP/NAT helper runs asynchronously; wait for it before removing the NAT, otherwise
        // a revoke/exit that races the 4 s adapter poll can leave the temporary NAT behind on the host.
        try { natSetup?.Wait(8000); } catch { }
        try { natCts?.Dispose(); } catch { }
        if (!string.IsNullOrEmpty(winTunNatName))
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
