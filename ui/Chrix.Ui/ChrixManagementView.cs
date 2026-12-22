// SPDX-License-Identifier: GPL-2.0-or-later
using System.Collections.Frozen;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.Channels;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Layout;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Chrix.Sdk;
using Chrix.Sdk.Generated;
using static Chrix.Sdk.Generated.MachineMethods;

namespace Chrix.Ui;

/// <summary>Management pages shared by Desktop and a trusted IWorkspacePage adapter.</summary>
public sealed partial class ChrixManagementView : UserControl, IDisposable
{
    static readonly JsonSerializerOptions WireJson = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    sealed class ConnectionScope
    {
        internal readonly CancellationTokenSource Stop = new();
        internal readonly Channel<byte> Dirty = Channel.CreateBounded<byte>(new BoundedChannelOptions(1)
        {
            SingleReader = true,
            FullMode = BoundedChannelFullMode.DropWrite
        });
        internal MachineClient? Client;
        internal bool LiveEvents;
    }

    sealed record MachineRow(ChrixMachineIdentity Key, Architecture Arch, MachineState State, int Cpus, int RamMiB, string Image, bool Live, string? Revision = null)
    {
        public override string ToString() => $"{Key.Name}  •  {State}";
    }

    enum Page { Machines, Images, Terminal, Snapshots, Statistics, Engine, Isolated, Settings, Linux }

    readonly ChrixUiHostOptions host;
    readonly TextBlock connectionLabel = Text("Disconnected", "ConnectionState");
    readonly TextBlock feedback = Text("", "OperationState");
    readonly TextBlock selectedLabel = Text("No machine selected", "SelectedMachine");
    readonly TextBlock machineMessage = Text();
    readonly ListBox machineList = new() { Name = "MachineList", MinWidth = 175 };
    readonly CheckBox showAll = new() { Name = "ShowAll", Content = "Show all machines" };
    readonly TabControl tabs = new() { Name = "ManagementPages" };
    readonly List<(Button Button, Func<bool> Enabled)> actions = [];
    IReadOnlySet<ChrixMachineIdentity> workspace = FrozenSet<ChrixMachineIdentity>.Empty;
    MachineRow[] catalog = [];
    ChrixMachineIdentity? selection, focusAfterRefresh;
    ConnectionScope? connection;
    CancellationTokenSource context = new();
    int revision;
    bool active, attached, disposed, bindingList, busy;

    /// <summary>Construct on the Avalonia UI thread. Call SetActive(true) when the host shows the page.</summary>
    public ChrixManagementView(ChrixUiHostOptions options)
    {
        host = options ?? throw new ArgumentNullException(nameof(options));
        var toolbar = new WrapPanel { Orientation = Orientation.Horizontal, ItemSpacing = 12, LineSpacing = 4 };
        var refresh = new Button { Name = "Refresh", Content = "Refresh" };
        refresh.Click += (_, _) => Wake();
        var reconnect = new Button { Name = "Reconnect", Content = "Reconnect" };
        reconnect.Click += (_, _) => { StopConnection(); EnsureConnection(); };
        showAll.IsVisible = host.IsWorkspace;
        showAll.IsCheckedChanged += (_, _) => ChangeScope();
        toolbar.Children.AddRange([connectionLabel, refresh, reconnect, showAll]);
        machineList.SelectionChanged += (_, _) =>
        {
            if (!bindingList) SelectMachine((machineList.SelectedItem as MachineRow)?.Key);
        };
        var nav = new DockPanel { LastChildFill = true, Margin = new Thickness(0, 0, 12, 0) };
        DockPanel.SetDock(machineMessage, Dock.Top);
        nav.Children.AddRange([machineMessage, machineList]);
        tabs.ItemsSource = new[]
        {
            Tab("Machines", BuildMachines()), Tab("Images", BuildImages()), Tab("Terminal", BuildTerminal()),
            Tab("Snapshots & branches", BuildSnapshots()), Tab("Statistics", BuildStatistics()),
            Tab("Docker engine", BuildDocker(DockerMode.Engine)), Tab("Docker isolated", BuildDocker(DockerMode.Isolated)),
            Tab("Settings", BuildSettings()), Tab("Linux apps", BuildLinux())
        };
        tabs.SelectedIndex = 0;
        tabs.SelectionChanged += (_, e) =>
        {
            if (!ReferenceEquals(e.Source, tabs)) return;
            if (CurrentPage != Page.Terminal) StopTerminal();
            if (CurrentPage != Page.Linux) { DetachLinux(); StopAudio(); }
            Wake();
        };
        var main = new Grid { ColumnDefinitions = new ColumnDefinitions("230,*") };
        Grid.SetColumn(tabs, 1);
        main.Children.AddRange([nav, tabs]);
        var chrome = new DockPanel { LastChildFill = true, Margin = new Thickness(14) };
        var header = Stack(Title("Chrix machines"), toolbar, selectedLabel, feedback);
        header.Margin = new Thickness(0, 0, 0, 10);
        DockPanel.SetDock(header, Dock.Top);
        chrome.Children.AddRange([header, main]);
        Content = chrome;
        UpdateControls();
    }

    /// <summary>Use host-issued workspace bindings, not a name, path or event. Clears the old workspace context.</summary>
    public void SetWorkspaceMachines(IEnumerable<ChrixMachineIdentity> machines)
    {
        Dispatcher.UIThread.VerifyAccess();
        if (disposed) return;
        if (!host.IsWorkspace) throw new InvalidOperationException("Only a workspace view accepts workspace bindings.");
        ArgumentNullException.ThrowIfNull(machines);
        var keys = machines.ToFrozenSet();
        if (keys.Any(k => k is null || !ValidName(k.Name) || !ValidId(k.InstanceId)) ||
            keys.GroupBy(k => k.Name, StringComparer.Ordinal).Any(g => g.Count() != 1))
            throw new ArgumentException("Workspace binding requires exact machine identities.", nameof(machines));
        workspace = keys;
        if (showAll.IsChecked == true) showAll.SetCurrentValue(ToggleButton.IsCheckedProperty, false);
        else ChangeScope();
    }

    /// <summary>Map to Show/Hide; hide releases control/data connections, terminals and P6 attachments.</summary>
    public void SetActive(bool value)
    {
        Dispatcher.UIThread.VerifyAccess();
        if (disposed || active == value) return;
        active = value;
        if (active) EnsureConnection(); else StopConnection();
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        attached = true;
        TrackPresentationWindow();
        EnsureConnection();
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        attached = false;
        UntrackPresentationWindow();
        if (!disposed) StopConnection();
        base.OnDetachedFromVisualTree(e);
    }

    public void Dispose()
    {
        Dispatcher.UIThread.VerifyAccess();
        if (disposed) return;
        disposed = true;
        UntrackPresentationWindow();
        StopConnection();
        context.Cancel();
        context.Dispose();
    }

    Page CurrentPage => tabs.SelectedIndex >= 0 ? (Page)tabs.SelectedIndex : Page.Machines;
    bool IsFullView => !host.IsWorkspace || showAll.IsChecked == true;
    bool CanMutate => !host.IsWorkspace || host.Policy is not null;
    bool Has(string capability) => connection?.Client?.Supports(capability) == true;
    MachineRow? Selected => catalog.FirstOrDefault(x => x.Key == selection && Visible(x.Key));
    bool Visible(ChrixMachineIdentity key) => IsFullView || workspace.Contains(key);
    bool Ready => connection?.Client is not null && !busy;
    bool Editing => Ready && CanMutate;

    void EnsureConnection()
    {
        if (disposed || !active || !attached || connection != null) return;
        var next = new ConnectionScope();
        connection = next;
        _ = MaintainConnectionAsync(next);
    }

    void StopConnection()
    {
        var old = connection;
        connection = null;
        old?.Stop.Cancel();
        catalog = [];
        focusAfterRefresh = null;
        SelectMachine(null, force: true);
        RenderCatalog();
        connectionLabel.Text = "Disconnected";
    }

    void ChangeScope()
    {
        if (disposed) return;
        focusAfterRefresh = null;
        SelectMachine(null, force: true);
        RenderCatalog();
        Wake();
    }

    void SelectMachine(ChrixMachineIdentity? key, bool force = false)
    {
        if (!force && selection == key) return;
        selection = key;
        ++revision;
        context.Cancel();
        context.Dispose();
        context = new();
        StopTerminal(clearScreen: true);
        DetachLinux();
        StopAudio();
        ResetDetails();
        SyncSettingsDraft(Selected, reset: true);
        feedback.Text = "";
        Wake();
    }

    void RenderCatalog()
    {
        var rows = catalog.Where(x => Visible(x.Key)).OrderBy(x => x.Key.Name, StringComparer.Ordinal).ToArray();
        if (focusAfterRefresh is { } target && rows.Any(x => x.Key == target))
        {
            focusAfterRefresh = null;
            SelectMachine(target);
        }
        else if (selection is { } old && !rows.Any(x => x.Key == old)) SelectMachine(null);
        bindingList = true;
        try
        {
            SetItems(machineList, rows);
            machineList.SelectedItem = ((IEnumerable<MachineRow>)machineList.ItemsSource!).FirstOrDefault(x => x.Key == selection);
        }
        finally { bindingList = false; }
        machineMessage.Text = rows.Length != 0 ? $"{rows.Length} machine(s)" : IsFullView
            ? "No machines returned." : "No current machines match the workspace bindings.";
        var selected = Selected;
        SyncSettingsDraft(selected);
        selectedLabel.Text = selected is null ? "No machine selected" :
            $"{selected.Key.Name}  ·  {selected.State}  ·  {ArchitectureName(selected.Arch)}  ·  {selected.Cpus} vCPU  ·  {selected.RamMiB} MiB  ·  {(selected.Live ? "live-enabled" : "cold")}";
        if (selected?.State != MachineState.Running) StopTerminal();
        if (selected?.State is not (MachineState.Running or MachineState.Paused)) DetachLinux();
        else UpdatePresentationActivity();
        if (selected?.State != MachineState.Running) StopAudio();
        UpdateControls();
    }

    void Wake() => connection?.Dirty.Writer.TryWrite(0);

    async Task MaintainConnectionAsync(ConnectionScope scope)
    {
        var stop = scope.Stop.Token;
        try
        {
            while (!stop.IsCancellationRequested)
            {
                try
                {
                    connectionLabel.Text = "Connecting to chrixd…";
                    using var handshake = Deadline(stop, 14);
                    await using var client = await host.Connect(handshake.Token);
                    stop.ThrowIfCancellationRequested();
                    scope.Client = client;
                    scope.LiveEvents = false;
                    string? subscription = null;
                    void Notify(string method, JsonElement data)
                    {
                        if (method == MachineNotifications.EventsItem &&
                            data.TryGetProperty("subscriptionId", out var id) && id.ValueKind == JsonValueKind.String &&
                            id.GetString() == Volatile.Read(ref subscription)) scope.Dirty.Writer.TryWrite(0);
                    }
                    client.Notification += Notify;
                    try
                    {
                        if (client.Supports(MachineCapabilities.Events))
                        {
                            try
                            {
                                var sub = await Read<EventSubscribeResult>(client, EventsSubscribe,
                                    new EventSubscribeParams { Kinds = RefreshKinds(client) }, stop);
                                Volatile.Write(ref subscription, sub.SubscriptionId);
                                scope.LiveEvents = true;
                            }
                            catch (ChrixRpcException) { /* Polling is only a read fallback. */ }
                        }
                        while (true)
                        {
                            stop.ThrowIfCancellationRequested();
                            connectionLabel.Text = scope.LiveEvents ? "Connected · events + reconciliation" : "Connected · polling";
                            try
                            {
                                var machines = await Read<Chrix.Sdk.Generated.MachineList>(client, MachineMethods.MachineList, null, stop);
                                stop.ThrowIfCancellationRequested();
                                catalog = machines.Machines.Select(m => new MachineRow(Identity(m), m.Arch, m.State, m.Cpus, m.RamMiB, m.Image, m.Live, m.Revision)).ToArray();
                                RenderCatalog();
                                using var detail = CancellationTokenSource.CreateLinkedTokenSource(stop, context.Token);
                                var page = CurrentPage;
                                try { await LoadPage(client, page, Selected, revision, detail.Token); }
                                catch (OperationCanceledException) when (detail.IsCancellationRequested) { }
                                catch (ChrixRpcException e) when (!detail.IsCancellationRequested) { PageFailed(e, page); }
                                catch (ChrixRpcException) { /* Reply belongs to a retired selection. */ }
                            }
                            catch (TimeoutException) when (CurrentPage == Page.Linux && linuxAttachment?.IsValid == true)
                            {
                                // A snapshot can hold the daemon's registry across a read deadline.
                                // Keep the broker-owned lease and let the next refresh reconcile it.
                                connectionLabel.Text = "Display status delayed · retrying";
                            }
                            await WaitDirty(scope, stop);
                        }
                    }
                    finally { client.Notification -= Notify; }
                }
                catch (OperationCanceledException) when (stop.IsCancellationRequested) { break; }
                catch (Exception e) when (Recoverable(e))
                {
                    if (!stop.IsCancellationRequested)
                    {
                        scope.Client = null;
                        catalog = [];
                        SelectMachine(null, force: true);
                        RenderCatalog();
                        connectionLabel.Text = $"Unavailable · {Explain(e)} Retrying connection only.";
                        await Task.Delay(TimeSpan.FromSeconds(2), stop);
                    }
                }
                finally { scope.Client = null; }
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        finally
        {
            if (ReferenceEquals(connection, scope)) connection = null;
            scope.Stop.Dispose();
        }
    }

    // A single bounded invalidation wakes a read, not an action. Initial read after subscribe
    // covers the reply/first notification race; periodic reconciliation covers absent/lost events.
    static async Task WaitDirty(ConnectionScope scope, CancellationToken stop)
    {
        using var timeout = Deadline(stop, 2);
        try { await scope.Dirty.Reader.WaitToReadAsync(timeout.Token); }
        catch (OperationCanceledException) when (!stop.IsCancellationRequested) { return; }
        await Task.Delay(140, stop);
        while (scope.Dirty.Reader.TryRead(out _)) { }
    }

    static EventKind[] RefreshKinds(MachineClient client)
    {
        EventKind[] kinds = [EventKind.MachineCreated, EventKind.MachineConfigured, EventKind.MachineStarted,
            EventKind.MachineStopped, EventKind.MachinePaused, EventKind.MachineResumed, EventKind.MachineFailed,
            EventKind.MachineDeleted, EventKind.SnapshotCreated, EventKind.SnapshotDropped, EventKind.SnapshotForked,
            EventKind.SnapshotRestored, EventKind.ExecStarted, EventKind.ExecExited, EventKind.ExecLost];
        return client.Supports(MachineCapabilities.ResourceBudgets) ? [.. kinds, EventKind.MeterSample,
            EventKind.BudgetExceeded, EventKind.BudgetUnavailable] : kinds;
    }

    static async Task<T> Read<T>(MachineClient client, string method, object? parameters, CancellationToken cancellation)
    {
        using var deadline = Deadline(cancellation, 6);
        try { return Decode<T>(await client.CallAsync(method, parameters, deadline.Token)); }
        catch (OperationCanceledException) when (!cancellation.IsCancellationRequested) { throw new TimeoutException(); }
    }

    static T Decode<T>(JsonElement json) => json.Deserialize<T>(WireJson) ?? throw new JsonException("Missing Machine API result.");

    static ChrixMachineIdentity Identity(Machine value) => ValidName(value.Name) && ValidId(value.InstanceId)
        ? new(value.Name, value.InstanceId) : throw new JsonException("Invalid machine identity.");

    static bool ValidId(string? value) => value is { Length: 32 } &&
        value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f') && value.Any(c => c != '0');

    static bool ValidName(string? value) => value is { Length: >= 1 and <= 40 } && value[0] is >= 'a' and <= 'z' &&
        value.All(c => c is >= 'a' and <= 'z' or >= '0' and <= '9' or '-') &&
        value is not ("con" or "prn" or "aux" or "nul") &&
        !(value.Length == 4 && value[3] is >= '1' and <= '9' && value[..3] is "com" or "lpt");

    static string ArchitectureName(Architecture arch) => arch == Architecture.Arm64 ? "arm64" : "amd64";

    static CancellationTokenSource Deadline(CancellationToken token, int seconds)
    {
        var source = CancellationTokenSource.CreateLinkedTokenSource(token);
        source.CancelAfter(TimeSpan.FromSeconds(seconds));
        return source;
    }

    static bool Recoverable(Exception e) => e is IOException or ChrixRpcException or ChrixProtocolException or
        OperationCanceledException or TimeoutException or UnauthorizedAccessException or PlatformNotSupportedException or
        JsonException or ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception or System.Security.SecurityException;

    static string Explain(Exception error) => error switch
    {
        ChrixRpcException { Code: -32003 } => "Backend does not support this operation.",
        ChrixRpcException { Code: -32004 } => "The requested resource is no longer available.",
        ChrixRpcException { Code: -32005 } => "State conflict; check the current machine and try explicitly.",
        ChrixRpcException { Code: -32602 } => "Backend rejected the settings or parameters.",
        ChrixRpcException { Code: -32002 } => "Incompatible Machine API version.",
        ChrixRpcException e => $"Machine API rejected the request ({e.Code}).",
        ChrixProtocolException or JsonException => "Invalid Machine API response.",
        TimeoutException or OperationCanceledException => "The request did not complete in time.",
        UnauthorizedAccessException => "Host policy did not authorize this action.",
        PlatformNotSupportedException => "This Chrix host platform is unsupported.",
        ArgumentException => "Invalid selection or input.",
        _ => "The local daemon or its transport is unavailable."
    };

    async Task<JsonElement> Mutate(MachineClient client, string method, object args,
        ChrixMachineIdentity? key, int capturedRevision, CancellationToken token)
    {
        var parameters = JsonSerializer.SerializeToElement(args, WireJson);
        Action? guard = null;
        if (host.IsWorkspace)
        {
            var policy = host.Policy ?? throw new UnauthorizedAccessException();
            guard = await policy.AuthorizeAsync(new(method, parameters, key), token) ?? throw new UnauthorizedAccessException();
        }
        token.ThrowIfCancellationRequested();
        if (disposed || capturedRevision != revision || !active || !attached ||
            (key != null && (selection != key || !Visible(key)))) throw new UnauthorizedAccessException();
        guard?.Invoke();
        return await client.CallAsync(method, parameters, token);
    }

    void Operate(string success, Func<MachineClient, int, CancellationToken, Task> work)
    {
        if (!Editing || connection?.Client is not { } client) return;
        _ = Execute();
        async Task Execute()
        {
            int rev = revision;
            using var deadline = Deadline(context.Token, 120);
            busy = true;
            UpdateControls();
            feedback.Text = "Working…";
            try
            {
                await work(client, rev, deadline.Token);
                if (rev == revision) feedback.Text = success;
            }
            catch (Exception e) when (Recoverable(e))
            {
                if (rev == revision) feedback.Text = Explain(e) + (e is OperationCanceledException or IOException or TimeoutException
                    ? " Outcome may be unknown. Refresh before retrying." : "");
            }
            finally { busy = false; UpdateControls(); Wake(); }
        }
    }

    void UpdateControls()
    {
        foreach (var action in actions) action.Button.IsEnabled = !disposed && action.Enabled();
        UpdatePageAvailability();
    }

    Button Command(string name, string label, Action invoke, Func<bool> enabled)
    {
        var button = new Button { Name = name, Content = label };
        button.Click += (_, _) => { if (!disposed && enabled()) invoke(); };
        actions.Add((button, enabled));
        return button;
    }

    static TextBlock Text(string text = "", string? name = null) => new()
        { Text = text, Name = name, TextWrapping = Avalonia.Media.TextWrapping.Wrap };
    static TextBlock Title(string text) => new() { Text = text, FontSize = 18, FontWeight = Avalonia.Media.FontWeight.SemiBold };
    static TextBox Field(string name, string watermark, int maxLength, string? initial = null) => new()
        { Name = name, PlaceholderText = watermark, MaxLength = maxLength, Text = initial, MinWidth = 105 };
    static StackPanel Stack(params Control[] controls)
    {
        var panel = new StackPanel { Spacing = 8 };
        panel.Children.AddRange(controls);
        return panel;
    }
    static WrapPanel Row(params Control[] controls)
    {
        var panel = new WrapPanel { ItemSpacing = 8, LineSpacing = 6 };
        panel.Children.AddRange(controls);
        return panel;
    }
    static TabItem Tab(string header, Control content) => new() { Header = header, Content = content };
    static ScrollViewer Scroll(Control content) => new() { Content = content, Padding = new Thickness(12) };
    static ListBox List(string name) => new() { Name = name, MaxHeight = 290, MinHeight = 44 };
    static void SetItems<T>(ItemsControl control, T[] items)
    {
        if (control.ItemsSource is T[] old && old.SequenceEqual(items)) return;
        control.ItemsSource = items;
    }
    static string Display(string? value, int limit = 120) => string.IsNullOrEmpty(value) ? "—" :
        new string(value.Take(limit).Where(c => !char.IsControl(c) && CharUnicodeInfo.GetUnicodeCategory(c) != UnicodeCategory.Format).ToArray());
}
