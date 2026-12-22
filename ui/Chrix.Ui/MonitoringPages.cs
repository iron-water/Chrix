// SPDX-License-Identifier: GPL-2.0-or-later
using System.Globalization;
using System.Text.Json;
using Avalonia.Controls;
using Chrix.Sdk;
using Chrix.Sdk.Generated;
using static Chrix.Sdk.Generated.MachineMethods;

namespace Chrix.Ui;

public sealed partial class ChrixManagementView
{
    readonly TextBlock statsSummary = Text("Select a machine.", "StatsSummary"),
        eventSummary = Text("", "ActivityState");
    readonly TextBox statsTask = Field("StatsTask", "Optional task ID", 128);
    readonly ListBox activity = List("ExecutionActivity");
    readonly Queue<string> activityRows = new();
    EventCursor? activityCursor;
    string? activityRun, gapNotice;

    sealed class DockerPage(string id)
    {
        internal readonly TextBlock Status = Text("Connecting…", id + "State");
        internal readonly ListBox List = ChrixManagementView.List(id + "Containers");
        internal readonly CheckBox All = new() { Name = id + "ShowStopped", Content = "Include stopped containers", IsChecked = true };
    }

    readonly DockerPage engine = new("Engine"), isolated = new("Isolated");

    Control BuildStatistics()
    {
        statsTask.TextChanged += (_, _) => { statsSummary.Text = "Refreshing counters…"; Wake(); };
        return Scroll(Stack(Title("Resource counters"), statsTask,
            Text("Blank task ID shows machine counters. Values are supplied by the daemon, not estimated from configured RAM or host time."),
            statsSummary, Title("Execution and budget activity"), eventSummary, activity,
            Text("Machine API v1 does not expose interpreter/JIT/AOT tier breakdowns.")));
    }

    Control BuildDocker(DockerMode mode)
    {
        var ui = mode == DockerMode.Engine ? engine : isolated;
        ui.All.IsCheckedChanged += (_, _) => { SetItems(ui.List, Array.Empty<string>()); Wake(); };
        return Scroll(Stack(Title(mode == DockerMode.Engine ? "Docker engine mode" : "Docker isolated mode"),
            ui.Status, ui.All, ui.List,
            Text("This page observes daemon container state. It does not change the active Docker context.")));
    }

    static string DockerCapability(DockerMode mode) => mode == DockerMode.Engine ? MachineCapabilities.DockerEngine : MachineCapabilities.DockerIsolated;

    async Task LoadDocker(MachineClient client, DockerMode mode, int rev, CancellationToken token)
    {
        var ui = mode == DockerMode.Engine ? engine : isolated;
        var page = mode == DockerMode.Engine ? Page.Engine : Page.Isolated;
        if (!client.Supports(DockerCapability(mode)))
        { SetItems(ui.List, Array.Empty<string>()); ui.Status.Text = "This Docker mode is unavailable in the daemon."; return; }
        bool all = ui.All.IsChecked == true;
        var endpoints = await Read<Chrix.Sdk.Generated.DockerEndpoints>(client, MachineMethods.DockerEndpoints, null, token);
        var result = await ReadPages<DockerContainer>(client, DockerContainers, cursor => new DockerContainersParams
            { Mode = mode, All = all, Cursor = cursor, Limit = 64 }, json =>
            { var list = Decode<DockerContainerList>(json); return (list.Containers, list.Cursor); }, token);
        if (!IsCurrent(client, page, rev, token) || all != (ui.All.IsChecked == true)) return;
        var names = catalog.Where(x => Visible(x.Key)).Select(x => x.Key.Name).ToHashSet(StringComparer.Ordinal);
        var rows = result.Items.Where(c => IsFullView || (c.Name != null && names.Contains(c.Name)))
            .Select(c => $"{Display(string.Join(", ", c.Names), 110)}  ·  {Display(c.State, 40)}  ·  {Display(c.Image, 96)}  ·  {Display(c.ContainerId, 12)}" +
                (c.Name is null ? "" : $"  [{Display(c.Name, 40)}]")).ToArray();
        SetItems(ui.List, rows);
        ui.Status.Text = $"{(endpoints.Endpoints.Any(e => e.Mode == mode) ? "Endpoint advertised." : "Endpoint not currently advertised.")} " +
            PageCount(rows.Length, "visible container(s)", result.More) + (IsFullView ? "" : " Unattributed containers are hidden.");
    }

    async Task LoadStatistics(MachineClient client, MachineRow? machine, int rev, CancellationToken token)
    {
        var key = machine?.Key;
        if (key == null) { statsSummary.Text = "Select a machine."; return; }
        var task = statsTask.Text?.Trim();
        string summary, run = "";
        if (!client.Supports(MachineCapabilities.ResourceBudgets)) summary = "Resource counters are not provided by this daemon.";
        else
        {
            try
            {
                var metrics = await Read<MetricsResult>(client, MetricsGet,
                    new MetricsGetParams { Name = key.Name, ExpectedId = key.InstanceId }, token);
                if (metrics.Name != key.Name || !ValidId(metrics.RunId)) throw new JsonException("Invalid metrics identity.");
                run = metrics.RunId;
                if (!string.IsNullOrEmpty(task))
                {
                    var scoped = await Read<MetricsResult>(client, MetricsGet,
                        new MetricsGetParams { Name = key.Name, ExpectedId = key.InstanceId, TaskId = task }, token);
                    if (scoped.Name != key.Name || scoped.RunId != run || scoped.Sample.TaskId != task)
                        throw new JsonException("Metrics scope changed during read.");
                    metrics = scoped;
                }
                var c = metrics.Sample.Counters;
                summary = $"{metrics.Sample.Scope} · elapsed {Counter(metrics.Sample.ElapsedMs)} ms\n" +
                    $"CPU time: {Counter(c.CpuTimeNs)} ns · retired user instructions: {Counter(c.RetiredInstructions)}\n" +
                    $"Accounted memory: {Counter(c.MemoryBytes)} B · virtual disk writes: {Counter(c.DiskWriteBytes)} B\n" +
                    $"Network RX: {Counter(c.NetworkRxBytes)} B · TX: {Counter(c.NetworkTxBytes)} B";
            }
            catch (ChrixRpcException e) { summary = Explain(e) + " No current sample."; }
        }
        if (!IsCurrent(client, Page.Statistics, rev, token) || task != statsTask.Text?.Trim()) return;
        statsSummary.Text = summary;
        if (!client.Supports(MachineCapabilities.Events)) { eventSummary.Text = "The daemon has no event journal."; return; }
        // Run identity is optional for the daemon-wide operator's name history, but
        // mandatory for narrow workspace views: old same-name instances are not attributed to this one.
        if (!IsFullView && run.Length == 0)
        {
            ResetActivity();
            eventSummary.Text = "No verified current run. Workspace event history is not attributed by name alone.";
            return;
        }
        if (activityRun != run) { ResetActivity(); activityRun = run; }
        var query = new EventQueryParams { Name = key.Name, After = activityCursor, Limit = 32, Kinds = client.Supports(MachineCapabilities.ResourceBudgets)
            ? [EventKind.ExecStarted, EventKind.ExecExited, EventKind.ExecLost, EventKind.BudgetExceeded, EventKind.BudgetUnavailable]
            : [EventKind.ExecStarted, EventKind.ExecExited, EventKind.ExecLost] };
        JsonElement page;
        try { page = await Read<JsonElement>(client, EventsQuery, query, token); }
        catch (ChrixRpcException e) when (e.Code == -32602 && activityCursor is not null)
        {
            if (IsCurrent(client, Page.Statistics, rev, token)) { ResetActivity(); gapNotice = "Journal cursor invalid; reloading retained history."; Wake(); }
            return;
        }
        if (!IsCurrent(client, Page.Statistics, rev, token)) return;
        activityCursor = Decode<EventCursor>(page.GetProperty("next"));
        foreach (var item in page.GetProperty("items").EnumerateArray())
        {
            string? kind = GetString(item, "kind");
            if (kind == "stream.gap")
            {
                gapNotice = "Event journal reported a gap. History below is incomplete; machine state is reconciled independently.";
                continue;
            }
            if (run.Length != 0 && GetString(item, "runId") != run) continue;
            if (kind is not ("exec.started" or "exec.exited" or "exec.lost" or "budget.exceeded" or "budget.unavailable")) continue;
            var data = item.GetProperty("data");
            var id = GetString(data, "executionId");
            var exit = data.TryGetProperty("exit", out var code) && code.TryGetInt32(out int value) ? $" · exit {value}" : "";
            var time = item.GetProperty("timeUnixMs").GetInt64();
            var stamp = time is >= 0 and <= 253402300799999L ? DateTimeOffset.FromUnixTimeMilliseconds(time).ToString("HH:mm:ss 'UTC'", CultureInfo.InvariantCulture) : "—";
            if (activityRows.Count == 80) activityRows.Dequeue();
            activityRows.Enqueue($"{stamp}  ·  {kind}{(id is null ? "" : $"  ·  {Display(id, 32)}")}{exit}");
        }
        SetItems(activity, activityRows.Reverse().ToArray());
        eventSummary.Text = (run.Length == 0 ? "Retained history by name; may include earlier registrations." : "Retained history for the verified run.") +
            (gapNotice is null ? "" : " " + gapNotice);
        if (page.GetProperty("hasMore").GetBoolean()) Wake();
    }

    void ResetActivity()
    {
        activityCursor = null;
        activityRun = gapNotice = null;
        activityRows.Clear();
        SetItems(activity, Array.Empty<string>());
    }

    static string? GetString(JsonElement value, string key) =>
        value.ValueKind == JsonValueKind.Object && value.TryGetProperty(key, out var item) && item.ValueKind == JsonValueKind.String ? item.GetString() : null;
    static string Counter(string? value) => ulong.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var n)
        ? n.ToString(CultureInfo.InvariantCulture) : "not reported";
}
