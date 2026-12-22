// SPDX-License-Identifier: GPL-2.0-or-later
using System.Globalization;
using Avalonia.Controls;
using Chrix.Sdk;
using Chrix.Sdk.Generated;
using static Chrix.Sdk.Generated.MachineMethods;

namespace Chrix.Ui;

public sealed partial class ChrixManagementView
{
    readonly TextBox configCpus = Field("ConfigCpus", "vCPU (unchanged)", 10), configRam = Field("ConfigRam", "MiB (unchanged)", 10),
        retainSeconds = Field("RetentionSeconds", "Retention seconds (unchanged)", 5),
        writePrefixes = Field("EventWritePrefixes", "One guest path prefix per line", 2056);
    readonly CheckBox configLive = new() { Name = "ConfigLive", Content = "Enable live machine" },
        enableCapture = new() { Name = "EnableCapture", Content = "Capture kernel events" },
        setPrefixes = new() { Name = "ReplacePrefixes", Content = "Replace file-write prefix list" };
    readonly TextBlock settingsSummary = Text("Select a machine.", "SettingsState"),
        captureState = Text("No capture configuration has been applied by this page.", "CaptureState"),
        locksSummary = Text("", "LockState");
    readonly ListBox locks = List("WorkspaceLocks");
    MachineRow? settingsBaseline;

    static string CpusText(MachineRow row) => row.Cpus.ToString(CultureInfo.InvariantCulture);
    static string RamText(MachineRow row) => row.RamMiB.ToString(CultureInfo.InvariantCulture);

    void SyncSettingsDraft(MachineRow? current, bool reset = false)
    {
        var previous = settingsBaseline;
        if (current is not { } machine)
        {
            settingsBaseline = null;
            if (previous != null || reset)
            {
                configCpus.Text = configRam.Text = "";
                configLive.IsChecked = false;
            }
            return;
        }
        if (reset || previous is null || previous.Key != machine.Key)
        {
            settingsBaseline = machine;
            configCpus.Text = CpusText(machine);
            configRam.Text = RamText(machine);
            configLive.IsChecked = machine.Live;
            return;
        }
        // Only untouched fields follow a refreshed receipt. An unrelated RAM edit must
        // not revert a CPU change made in the other client while this page was open. The
        // edit baseline keeps the revision of the originally loaded object while any field
        // is dirty, so a stale draft can never be submitted under a newer revision.
        bool dirty = !Follows(configCpus, CpusText(previous), CpusText(machine))
            | !Follows(configRam, RamText(previous), RamText(machine))
            | !Follows(configLive, previous.Live, machine.Live);
        if (!dirty || previous.Revision is null) settingsBaseline = machine;
    }

    // Untouched fields adopt the new receipt; explicit edits stay and are evaluated against
    // the rebased object on the next explicit apply. Used after a confirmed apply (receipt)
    // and after a -32005 conflict (latest receipt) so "check current and try explicitly" works.
    void RebaseSettingsDraft(MachineRow row)
    {
        var previous = settingsBaseline;
        if (previous is null || previous.Key != row.Key)
        {
            SyncSettingsDraft(row, reset: true);
            return;
        }
        _ = Follows(configCpus, CpusText(previous), CpusText(row));
        _ = Follows(configRam, RamText(previous), RamText(row));
        _ = Follows(configLive, previous.Live, row.Live);
        settingsBaseline = row;
    }

    static bool Follows(TextBox field, string previous, string current)
    {
        if (field.Text != previous) return false;
        field.Text = current;
        return true;
    }

    static bool Follows(CheckBox field, bool previous, bool current)
    {
        if (field.IsChecked != previous) return false;
        field.IsChecked = current;
        return true;
    }

    static MachineRow RowFor(Machine receipt) => new(Identity(receipt), receipt.Arch, receipt.State,
        receipt.Cpus, receipt.RamMiB, receipt.Image, receipt.Live, receipt.Revision);

    Control BuildSettings()
    {
        writePrefixes.AcceptsReturn = true;
        writePrefixes.MinHeight = 58;
        writePrefixes.MaxHeight = 100;
        var controls = Stack(Title("Settings"), Text(host.IsWorkspace
                ? "FuFuCode owns lock decisions. This page does not unlock or edit the host lock registry."
                : $"Standalone operator. Daemon launch policy: {host.DaemonMode ?? "provided by local host"}."),
            Title("Registered machine resources"), Row(configCpus, configRam, configLive,
                Command("ApplyConfiguration", "Apply stopped-machine changes", ApplyConfiguration, () => Editing && Selected?.State == MachineState.Stopped)),
            settingsSummary, Title("Kernel event capture"), Row(enableCapture, retainSeconds, setPrefixes), writePrefixes,
            Text("Unselected replacement keeps the current prefixes. Replacing with an empty list captures no writes. Read-back is only available on apply."),
            Command("ApplyCapture", "Apply capture policy", ApplyCapture, () => Editing && Selected != null && Has(MachineCapabilities.KernelEvents)), captureState);
        if (host.IsWorkspace) controls.Children.AddRange([Title("Workspace locks"), locksSummary, locks]);
        return Scroll(controls);
    }

    void ApplyConfiguration()
    {
        if (Selected is not { } machine) return;
        if (settingsBaseline is not { } baseline || baseline.Key != machine.Key)
        {
            SyncSettingsDraft(machine, reset: true);
            if (settingsBaseline is not { } loaded) return;
            baseline = loaded;
        }
        if (!OptionalPositive(configCpus, out var cpus) || !OptionalPositive(configRam, out var ram))
        { feedback.Text = "Resources must be positive whole numbers."; return; }
        bool live = configLive.IsChecked == true;
        // The request states the whole draft against the object the edit was loaded from,
        // pinned to that object's revision: a concurrent configure moved the daemon revision
        // and is rejected (-32005) instead of being silently overwritten.
        var args = new MachineConfigureParams
        {
            Name = baseline.Key.Name, ExpectedId = baseline.Key.InstanceId,
            Cpus = cpus is { } c && c != baseline.Cpus ? c : null,
            RamMiB = ram is { } r && r != baseline.RamMiB ? r : null,
            Live = live != baseline.Live ? live : null,
            ExpectedRevision = Has(MachineCapabilities.MachineRevision) ? baseline.Revision : null,
        };
        if (args.Cpus == null && args.RamMiB == null && args.Live == null) { feedback.Text = "No machine changes to apply."; return; }
        var key = baseline.Key;
        Operate("Machine settings applied.", async (client, rev, token) =>
        {
            try
            {
                var receipt = Decode<Machine>(await Mutate(client, MachineConfigure, args, key, rev, token));
                if (rev == revision && Selected is { } current && current.Key == key) RebaseSettingsDraft(RowFor(receipt));
            }
            catch (ChrixRpcException e) when (e.Code == -32005)
            {
                // "check the current machine and try explicitly": rebase the draft to the
                // authoritative current receipt so the next explicit apply uses its revision.
                if (rev == revision && Selected is { } same && same.Key == key)
                {
                    MachineRow observed = same;
                    try
                    {
                        using var rebase = Deadline(token, 6);
                        var latest = Decode<Machine>(await client.CallAsync(MachineGet,
                            new MachineGetParams { Name = key.Name, ExpectedId = key.InstanceId }, rebase.Token));
                        observed = RowFor(latest);
                    }
                    catch (Exception refresh) when (Recoverable(refresh)) { }
                    if (rev == revision && Selected is { } now && now.Key == key) RebaseSettingsDraft(observed);
                }
                throw;
            }
        });
    }

    void ApplyCapture()
    {
        if (Selected is not { } machine) return;
        if (!OptionalPositive(retainSeconds, out var retention) || retention > 86400)
        { feedback.Text = "Retention must be 1–86400 seconds or omitted."; return; }
        var prefixes = setPrefixes.IsChecked == true ? (writePrefixes.Text ?? "").Replace("\r\n", "\n", StringComparison.Ordinal)
            .Split('\n', StringSplitOptions.RemoveEmptyEntries) : null;
        var args = new EventConfigureParams { Name = machine.Key.Name, ExpectedId = machine.Key.InstanceId,
            Enabled = enableCapture.IsChecked == true, RetentionSeconds = retention, WritePrefixes = prefixes };
        Operate("Capture policy applied.", async (client, rev, token) =>
        {
            var reply = Decode<EventConfigureResult>(await Mutate(client, EventsConfigure, args, machine.Key, rev, token));
            if (rev == revision) captureState.Text = $"Last confirmed apply: {(reply.Enabled ? "enabled" : "disabled")} · " +
                $"{reply.WritePrefixes.Count} file prefix(es) · retention {reply.RetentionSeconds} s.";
        });
    }

    async Task LoadSettings(MachineClient client, MachineRow? machine, int rev, CancellationToken token)
    {
        var lines = new List<string> { "Capabilities: " + string.Join(", ", client.Capabilities.Order(StringComparer.Ordinal).Select(c => Display(c, 90))) };
        if (machine is { Key: var key })
        {
            if (client.Supports(MachineCapabilities.HostShares))
            {
                try
                {
                    var shares = await Read<Chrix.Sdk.Generated.ShareList>(client, MachineMethods.ShareList,
                        new ShareListParams { Name = key.Name, ExpectedId = key.InstanceId }, token);
                    lines.Add("9P shares (guest mount only): " + (shares.Shares.Count == 0 ? "none" :
                        string.Join(", ", shares.Shares.Select(s => $"{Display(s.Path, 96)} ({s.Mode})"))));
                }
                catch (ChrixRpcException e) { lines.Add("Shares: " + Explain(e)); }
            }
            if (client.Supports(MachineCapabilities.PortForward))
            {
                try
                {
                    var ports = await Read<Chrix.Sdk.Generated.PortList>(client, MachineMethods.PortList,
                        new PortListParams { Name = key.Name, ExpectedId = key.InstanceId }, token);
                    lines.Add("Ports: " + (ports.Ports.Count == 0 ? "none" : string.Join(", ", ports.Ports.Select(p =>
                        $"{p.Protocol} {Display(p.HostIp, 48)}:{p.HostPort} → {p.GuestPort}"))));
                }
                catch (ChrixRpcException e) { lines.Add("Ports: " + Explain(e)); }
            }
            if (client.Supports(MachineCapabilities.HostPermissions))
            {
                try
                {
                    var grants = await Read<Permissions>(client, PermissionsGet,
                        new PermissionsGetParams { Name = key.Name, ExpectedId = key.InstanceId }, token);
                    lines.Add("Bound host authorizations: " + (grants.Grants.Count == 0 ? "none" :
                        string.Join(", ", grants.Grants.Select(g => g.Kind).Distinct())));
                }
                catch (ChrixRpcException e) { lines.Add("Host authorizations: " + Explain(e)); }
            }
        }
        if (!client.Supports(MachineCapabilities.KernelEvents)) lines.Add("Kernel event capture is unavailable.");
        if (!IsCurrent(client, Page.Settings, rev, token)) return;
        settingsSummary.Text = string.Join('\n', lines);
        if (!host.IsWorkspace) return;
        if (host.Policy is null)
        {
            locksSummary.Text = "No host policy adapter. This workspace view is read-only.";
            return;
        }
        try
        {
            using var deadline = Deadline(token, 5);
            var state = await host.Policy.ReadLocksAsync(machine?.Key, deadline.Token);
            if (!IsCurrent(client, Page.Settings, rev, token)) return;
            locksSummary.Text = state.Count == 0 ? "The host did not report locks for this target." : "Current host lock decisions (read-only).";
            SetItems(locks, state.Take(128).OrderBy(s => s.Key, StringComparer.Ordinal).Select(s => $"{Display(s.Key, 90)}  ·  {Display(s.State, 30)}" +
                (s.Scope is null ? "" : $"  ·  {Display(s.Scope, 40)}") + (s.Bound is null ? "" : $"  ·  {Display(s.Bound, 100)}")).ToArray());
        }
        catch (Exception e) when (Recoverable(e))
        {
            if (!IsCurrent(client, Page.Settings, rev, token)) return;
            SetItems(locks, Array.Empty<string>());
            locksSummary.Text = "Host lock decisions are unavailable; no authority is inferred.";
        }
    }
}
