// SPDX-License-Identifier: GPL-2.0-or-later
using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using static Chrix.Product.IsolatedValues;

namespace Chrix.Product;

internal sealed partial class IsolatedService
{
    readonly Dictionary<string, int> healthFailures = new(StringComparer.Ordinal);
    readonly HashSet<(string, uint)> captureTried = new();
    static string[] HealthCommand(IsolatedContainer c) => Strings(c.Healthcheck, "Test") is { Length: > 0 } test && test[0] != "NONE" ? test : [];
    static long Nano(JsonElement value, string key, long fallback)
    {
        var x = At(value, key);
        if (!Some(x)) return fallback;
        if (x.ValueKind != JsonValueKind.Number || !x.TryGetInt64(out long n) || n < 0 || n > 3_600_000_000_000L)
            throw IsolatedFault.Bad("invalid Docker healthcheck duration");
        return n == 0 ? fallback : n;
    }
    static void ValidateHealth(JsonElement value)
    {
        Options(value, "Test", "Interval", "Timeout", "Retries", "StartPeriod", "StartInterval");
        string[] cmd = Strings(value, "Test");
        if (cmd.Length > 0 && !(cmd is ["NONE"] or ["CMD-SHELL", _] || cmd[0] == "CMD" && cmd.Length >= 2))
            throw IsolatedFault.Bad("invalid healthcheck command");
        foreach (var key in new[] { "Interval", "Timeout", "StartPeriod", "StartInterval" }) _ = Nano(value, key, 0);
        _ = Number(value, "Retries", 0, 0, 100);
    }
    async Task CheckHealth(IsolatedContainer c, CancellationToken ct)
    {
        var cmd = HealthCommand(c);
        if (cmd.Length == 0) return;
        var now = DateTimeOffset.UtcNow;
        if (nextChecks.TryGetValue(c.Id, out var next) && next > now) return;
        var health = c.Healthcheck;
        var interval = TimeSpan.FromTicks(Nano(health, "Interval", 30_000_000_000) / 100);
        var period = TimeSpan.FromTicks(Nano(health, "StartPeriod", 0) / 100);
        var startup = TimeSpan.FromTicks(Nano(health, "StartInterval", 5_000_000_000) / 100);
        bool initial = c.Started.HasValue && now - c.Started.Value < period;
        if (!nextChecks.ContainsKey(c.Id) && c.Started is { } started && now < started + (initial ? startup : interval))
        { nextChecks[c.Id] = started + (initial ? startup : interval); return; }
        nextChecks[c.Id] = now + (initial ? startup : interval);
        int seconds = (int)Math.Clamp(Math.Ceiling(Nano(health, "Timeout", 30_000_000_000) / 1_000_000_000d), 1, 600);
        string[] argv = cmd[0] == "CMD-SHELL" ? ["/bin/sh", "-c", cmd[1]] : cmd[1..];
        var result = await guest.Run(Machine(c), "health", [c.GuestId!, seconds.ToString(CultureInfo.InvariantCulture), .. argv], ct);
        string? outcome = null;
        if (result.Exit == 0)
        {
            healthFailures.Remove(c.Id);
            outcome = "healthy";
        }
        else if (result.Exit == 1 && (!initial || c.Health == "healthy"))
        {
            int count = healthFailures.GetValueOrDefault(c.Id) + 1;
            healthFailures[c.Id] = count;
            int retries = Number(health, "Retries", 3); if (retries == 0) retries = 3;
            if (count >= retries) outcome = "unhealthy";
        }
        if (outcome != null && c.Health != outcome)
        {
            c = c with { Health = outcome }; State.Containers[c.Id] = c; Save(); Emit(c, "health_status: " + outcome);
        }
        if (result.Exit == 0) _ = await Capture(c, ct);
    }
    internal Task<object> MarkReady(string id, CancellationToken ct) => Locked<object>(ct, async () =>
    {
        if (!HexId(id)) throw IsolatedFault.Bad("manual readiness requires the full container ID");
        var c = await Reconcile(Container(id, null), ct, false);
        if (c.State != "running" || c.Id != id) throw new IsolatedFault(409, "manual readiness requires a running isolated container");
        _ = await Capture(c, ct);
        return new { accepted = true };
    });
    bool Eligible(IsolatedContainer c) => options.TemplateImages.Contains(c.ImageDigest) && !coldOnce.Contains(c.Id) &&
        c.Placement.StartsWith("container:", StringComparison.Ordinal) && c.RyukSession == null && c.Labels.GetValueOrDefault("chrix.template") != "off" &&
        !c.OpenStdin && !c.Tty && c.Mounts.All(m => m.Type is "tmpfs" or "anonymous") &&
        c.Networks.All(n => State.Networks[n.Id].Placement == "private-default");
    bool CanTemplate(IsolatedContainer c) => Eligible(c) && c.Machine?.Compatibility == status.CheckpointCompatibility &&
        State.Containers.Values.Count(x => x.Machine == c.Machine) == 1;
    string Key(IsolatedContainer c) => IsolatedTemplateKey.Hash(c.ImageDigest, c.Env, c.Entrypoint, c.Cmd, c.Mounts);
    string TemplateScope(IsolatedContainer c) => status.UserScope + "/" + c.Arch + "/private-container/" +
        Sha(Encoding.UTF8.GetBytes(c.Labels.GetValueOrDefault("org.testcontainers.sessionId") ?? "")) + "/" + status.CheckpointCompatibility;
    static string RuntimeKey(IsolatedContainer c) => Sha(JsonSerializer.SerializeToUtf8Bytes(new
    {
        c.User, c.WorkingDir, c.Hostname, c.Tty, c.OpenStdin, c.Healthcheck, c.StopSignal,
        Networks = c.Networks.Select(n => n.Id).Order(StringComparer.Ordinal).ToArray(),
        Ports = c.Ports.Select(p => new { p.Key, p.Protocol, p.GuestPort }).OrderBy(p => p.GuestPort).ToArray()
    }));
    string TemplateIndex(IsolatedContainer c) => TemplateScope(c) + "/" + Key(c) + "/" + RuntimeKey(c);
    bool CanDefer(IsolatedContainer c) => Eligible(c) && State.Templates.ContainsKey(TemplateIndex(c)) &&
        c.Mounts.Where(m => m.Type == "anonymous").All(m => !State.Volumes.ContainsKey(m.Source));

    async Task<bool> Capture(IsolatedContainer c, CancellationToken ct)
    {
        if (!CanTemplate(c) || c.State != "running" || c.Generation != 1 || c.Restored != false ||
            !captureTried.Add((c.Id, c.Generation))) return false;
        string key = Key(c), scope = TemplateScope(c), runtime = RuntimeKey(c), index = scope + "/" + key + "/" + runtime;
        if (State.Templates.ContainsKey(index) || State.Templates.Count >= 64) return false;
        var existing = State.Execs.Values.Any(e => e.ContainerId == c.Id);
        if (existing || interactiveContainers.Contains(c.Id) || !cleanFirstStart.Contains(c.Id)) return false;
        if ((await guest.Inspect(Machine(c), c.GuestId!, ct))?.Status != "running") return false;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        // Published ports have a short ingress lease. A private machine can copy
        // the full disk while the health monitor retains exclusive ownership.
        deadline.CancelAfter(TimeSpan.FromSeconds(c.Ports.Length == 0 ? 90 : 3));
        var token = deadline.Token;
        IIsolatedIngressFreeze? frozen = null;
        IsolatedTemplate? pending = null;
        try
        {
            if (c.Ports.Length != 0)
            {
                if (!publications.TryGetValue(c.Id, out var publication) || !publication.Active ||
                    (frozen = await publication.TryFreezeIngress(token)) == null) return false;
            }
            string ck = await Platform.Capture(Machine(c), "p4-" + Id()[..24], token);
            if (ck.Length is < 1 or > 256) throw IsolatedFault.Unavailable("invalid isolation checkpoint token");
            pending = new(key, scope, runtime, Machine(c), ck, c.GuestId!, c.Mounts.Where(m => m.Type == "anonymous")
                .ToDictionary(m => m.Target, m => m.GuestSource ?? m.Source));
            if (frozen != null && !await frozen.StillFrozen(token)) throw IsolatedFault.Unavailable("template ingress fence expired");
            token.ThrowIfCancellationRequested();
            State.Templates.Add(index, pending); Save(); pending = null;
            Emit(c, "chrix.template.captured"); return true;
        }
        catch (Exception e) when (e is IsolatedFault or IOException or OperationCanceledException)
        {
            if (pending != null)
            {
                using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(2));
                try { await Platform.Drop(pending, cleanup.Token); } catch (Exception drop) when (drop is IsolatedFault or IOException or OperationCanceledException) { }
            }
            ct.ThrowIfCancellationRequested();
            Console.Error.WriteLine("[docker-isolated] template capture failed: " + e.GetType().Name);
            return false;
        }
        finally { if (frozen != null) await frozen.DisposeAsync(); }
    }
    readonly HashSet<string> cleanFirstStart = new(StringComparer.Ordinal);
    readonly HashSet<string> interactiveContainers = new(StringComparer.Ordinal);
    async Task<bool> CleanMounts(IsolatedContainer c, CancellationToken ct)
    {
        foreach (var m in c.Mounts.Where(m => m.Type == "anonymous"))
            if (await guest.Require(Machine(c), "volume", ["empty", IsolatedGuest.MountRoot(m.GuestSource ?? m.Source)], ct) != "true") return false;
        return true;
    }
    async Task<IsolatedContainer?> TryTemplate(IsolatedContainer c, CancellationToken ct)
    {
        if (!Eligible(c) || interactiveContainers.Contains(c.Id)) return null;
        if (c.Machine == null)
        {
            // Deferred creates reserve fresh anonymous names under the service lock.
            // Do not substitute a checkpoint for any independently provisioned volume.
            if (c.Mounts.Any(m => m.Type == "anonymous" &&
                (!State.Volumes.TryGetValue(m.Source, out var v) || !v.Anonymous || v.Machine != null ||
                 v.Placement != c.Placement || v.GuestSource != null))) return null;
        }
        else
        {
            if (!CanTemplate(c)) return null;
            try { if (!await CleanMounts(c, ct)) return null; }
            catch (Exception e) when (e is IsolatedFault or IOException) { return null; }
            cleanFirstStart.Add(c.Id);
        }
        string index = TemplateIndex(c);
        if (!State.Templates.TryGetValue(index, out var t) || t.Source == c.Machine) return null;
        IsolatedMachine? child = null;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(90));
        try
        {
            child = await Platform.Fork(t, c.Placement, c.Arch, deadline.Token);
            if (child == c.Machine || child == t.Source || child.Arch != c.Arch || child.Compatibility != status.CheckpointCompatibility)
                throw IsolatedFault.Unavailable("incompatible restored isolated placement");
            // Platform.Fork must establish fresh identity/private layers and deny inherited ingress; mix additional entropy before use.
            await guest.Require(child, "refresh-entropy", [Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32))], deadline.Token);
            if ((await guest.Inspect(child, t.GuestId, deadline.Token))?.Status != "running") throw IsolatedFault.Unavailable("restored container task not running");
            return c with { Machine = child, GuestId = t.GuestId, Mounts = c.Mounts.Select(m => m.Type == "anonymous"
                ? m with { GuestSource = t.AnonymousSources[m.Target] } : m).ToArray() };
        }
        catch (Exception e) when (e is IsolatedFault or IOException or InvalidDataException or KeyNotFoundException or OperationCanceledException)
        {
            if (child != null && child != t.Source && child != c.Machine)
            {
                using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                try { await Platform.Retire(child, cleanup.Token); }
                catch (Exception err) when (err is IsolatedFault or IOException or OperationCanceledException)
                { Console.Error.WriteLine("[docker-isolated] template child cleanup failed: " + err.GetType().Name); }
            }
            ct.ThrowIfCancellationRequested();
            Console.Error.WriteLine("[docker-isolated] template restore failed: " + e.GetType().Name);
            return null;
        }
    }
    void CommitRestoredVolumes(IsolatedContainer c)
    {
        foreach (var m in c.Mounts.Where(m => m.Type == "anonymous"))
            if (State.Volumes.TryGetValue(m.Source, out var volume)) State.Volumes[m.Source] = volume with { Machine = c.Machine, GuestSource = m.GuestSource };
    }
    Task RetireReplaced(IsolatedContainer original, IsolatedContainer restored, CancellationToken ct) =>
        original.Machine != null && original.Machine != restored.Machine && !State.Containers.Values.Any(x => x.Machine == original.Machine) &&
        !State.Volumes.Values.Any(x => x.Machine == original.Machine) && !State.Templates.Values.Any(x => x.Source == original.Machine)
            ? Platform.Retire(original.Machine, ct) : Task.CompletedTask;
}
