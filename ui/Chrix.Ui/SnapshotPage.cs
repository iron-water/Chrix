// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text.Json;
using Avalonia.Controls;
using Chrix.Sdk;
using Chrix.Sdk.Generated;
using static Chrix.Sdk.Generated.MachineMethods;

namespace Chrix.Ui;

public sealed partial class ChrixManagementView
{
    sealed record SavedCheckpoint(string Tag, SnapshotKind Kind, string CreatedAt)
    {
        public override string ToString() => $"{Tag}  ·  {Kind}  ·  {CreatedAt}";
    }

    sealed record BranchRow(ChrixMachineIdentity Key, int Depth, string? Parent, string? Tag, SnapshotKind? Kind)
    {
        public override string ToString() => new string(' ', Math.Min(Depth, 12) * 3) +
            (Parent == null ? Key.Name : $"└ {Key.Name}  ←  {Parent}{(Tag == null ? "" : $" / {Tag}")}  ({Kind})");
    }

    readonly TextBlock snapshotState = Text("Select a machine.", "SnapshotState");
    readonly ListBox checkpoints = List("Checkpoints"), branches = List("BranchTree");
    readonly TextBox checkpointTag = Field("CheckpointTag", "New checkpoint tag", 40),
        forkTarget = Field("BranchName", "New machine name", 40);
    readonly CheckBox snapshotLive = new() { Name = "SnapshotLive", Content = "Live capture" },
        dropConfirm = new() { Name = "ConfirmDrop", Content = "Confirm checkpoint removal" };

    Control BuildSnapshots()
    {
        snapshotLive.IsCheckedChanged += (_, _) => UpdateControls();
        dropConfirm.IsCheckedChanged += (_, _) => UpdateControls();
        checkpoints.SelectionChanged += (_, _) => UpdateControls();
        branches.SelectionChanged += (_, _) => UpdateControls();
        return Scroll(Stack(Title("Checkpoints and branches"), snapshotState, checkpoints,
            Row(checkpointTag, snapshotLive, Command("Checkpoint", "Create checkpoint", SaveCheckpoint, CanCapture)),
            Text("Cold capture requires a stopped source. Live capture requires a running live-enabled source and a supporting daemon."),
            Row(dropConfirm, Command("DropCheckpoint", "Drop selected checkpoint", () => SavedOperation(false),
                () => Editing && Has(MachineCapabilities.Snapshots) && Selected != null && checkpoints.SelectedItem is SavedCheckpoint && dropConfirm.IsChecked == true)),
            Title("Branch into a new machine"),
            Row(forkTarget, Command("Fork", "Fork current state", ForkMachine, CanCapture),
                Command("Restore", "Restore selected checkpoint", () => SavedOperation(true), () => Editing &&
                    Has(MachineCapabilities.Snapshots) && Selected != null && checkpoints.SelectedItem is SavedCheckpoint saved &&
                    (saved.Kind != SnapshotKind.Live || Has(MachineCapabilities.LiveFork)))),
            Text("Fork captures current state. Restore uses the selected saved checkpoint. Existing machines are never replaced."),
            Title("Fork tree"), branches,
            Command("SwitchBranch", "Select branch machine", () =>
            {
                if (branches.SelectedItem is BranchRow node && catalog.Any(row => row.Key == node.Key) && Visible(node.Key))
                { SelectMachine(node.Key); RenderCatalog(); }
            }, () => Ready && branches.SelectedItem is BranchRow)));
    }

    bool CanCapture() => Editing && Has(MachineCapabilities.Snapshots) && Selected is { } selected &&
        (snapshotLive.IsChecked == true
            ? Has(MachineCapabilities.LiveFork) && selected.Live && selected.State == MachineState.Running
            : selected.State is MachineState.Stopped or MachineState.Failed);

    SnapshotKind CaptureKind => snapshotLive.IsChecked == true ? SnapshotKind.Live : SnapshotKind.Cold;

    void SaveCheckpoint()
    {
        if (Selected is not { } selectionRow) return;
        var tag = checkpointTag.Text?.Trim();
        if (!ValidName(tag)) { feedback.Text = "Enter a new portable checkpoint tag."; return; }
        var k = selectionRow.Key;
        var request = new SnapshotCheckpointParams { Name = k.Name, ExpectedId = k.InstanceId, Tag = tag!, Kind = CaptureKind };
        Operate("Checkpoint created.", async (client, rev, token) =>
            _ = await Mutate(client, SnapshotCheckpoint, request, k, rev, token));
    }

    void ForkMachine()
    {
        if (Selected is not { } selectionRow) return;
        var k = selectionRow.Key;
        var target = forkTarget.Text?.Trim();
        if (!ValidName(target) || target == k.Name) { feedback.Text = "Enter a new machine name for the branch."; return; }
        var request = new SnapshotForkParams { Name = k.Name, ExpectedId = k.InstanceId, Target = target!, Kind = CaptureKind };
        BranchOperation(k, SnapshotFork, request, target!);
    }

    void SavedOperation(bool restore)
    {
        if (Selected is not { } selectionRow || checkpoints.SelectedItem is not SavedCheckpoint selected) return;
        var k = selectionRow.Key;
        if (restore)
        {
            var target = forkTarget.Text?.Trim();
            if (!ValidName(target) || target == k.Name) { feedback.Text = "Enter a new machine name for the restore target."; return; }
            BranchOperation(k, SnapshotRestore,
                new SnapshotRestoreParams { Name = k.Name, ExpectedId = k.InstanceId, Tag = selected.Tag, Target = target! }, target!);
            return;
        }
        Operate("Checkpoint removed.", async (client, rev, token) =>
        {
            _ = await Mutate(client, SnapshotDrop, new SnapshotDropParams { Name = k.Name, ExpectedId = k.InstanceId, Tag = selected.Tag }, k, rev, token);
            if (rev == revision) dropConfirm.IsChecked = false;
        });
    }

    void BranchOperation(ChrixMachineIdentity source, string method, object request, string target)
    {
        Operate($"Branch {target} created. Use the fork tree to switch to it.", async (client, rev, token) =>
        {
            var result = Identity(Decode<Machine>(await Mutate(client, method, request, source, rev, token)));
            if (result.Name != target || result.InstanceId == source.InstanceId)
                throw new JsonException("Invalid branch identity in response.");
        });
    }

    async Task LoadSnapshots(MachineClient client, MachineRow? machine, int rev, CancellationToken token)
    {
        if (!Has(MachineCapabilities.Snapshots))
        { snapshotState.Text = "Snapshots are unavailable in this daemon."; return; }
        var key = machine?.Key;
        (Snapshot[] Items, bool More) saved = ([], false);
        if (key != null)
            saved = await ReadPages<Snapshot>(client, MachineMethods.SnapshotList, cursor => new SnapshotListParams
                { Name = key.Name, ExpectedId = key.InstanceId, Cursor = cursor, Limit = 64 }, json =>
                { var list = Decode<Chrix.Sdk.Generated.SnapshotList>(json); return (list.Snapshots, list.Cursor); }, token);
        (BranchNode[] Items, bool More) tree = ([], false);
        if (IsFullView || key != null)
            tree = await ReadPages<BranchNode>(client, SnapshotTree, cursor => new SnapshotTreeParams
                { Name = IsFullView ? null : key?.Name, ExpectedId = IsFullView ? null : key?.InstanceId, Cursor = cursor, Limit = 64 }, json =>
                { var list = Decode<BranchTree>(json); return (list.Nodes, list.Cursor); }, token);
        if (!IsCurrent(client, Page.Snapshots, rev, token)) return;
        var known = catalog.Where(x => Visible(x.Key)).ToDictionary(x => x.Key.Name, x => x.Key, StringComparer.Ordinal);
        var nodes = tree.Items.Where(n => known.ContainsKey(n.Name)).DistinctBy(n => n.Name).ToArray();
        var nodeNames = nodes.Select(n => n.Name).ToHashSet(StringComparer.Ordinal);
        var children = nodes.Where(n => n.Parent != null && nodeNames.Contains(n.Parent)).ToLookup(n => n.Parent!, StringComparer.Ordinal);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var ordered = new List<BranchRow>();
        foreach (var n in nodes.Where(n => n.Parent == null || !nodeNames.Contains(n.Parent)).Concat(nodes)) Add(n, 0);
        void Add(BranchNode n, int depth)
        {
            if (!seen.Add(n.Name)) return;
            ordered.Add(new(known[n.Name], depth, n.Parent is { } p && nodeNames.Contains(p) ? p : null,
                n.Parent is { } parent && nodeNames.Contains(parent) ? Display(n.Tag, 40) : null, n.Kind));
            foreach (var child in children[n.Name]) Add(child, depth + 1);
        }
        var last = (checkpoints.SelectedItem as SavedCheckpoint)?.Tag;
        var branch = (branches.SelectedItem as BranchRow)?.Key;
        SetItems(checkpoints, saved.Items.Select(s => new SavedCheckpoint(s.Tag, s.Kind, Display(s.CreatedAt, 40))).ToArray());
        SetItems(branches, ordered.ToArray());
        checkpoints.SelectedItem = ((IEnumerable<SavedCheckpoint>)checkpoints.ItemsSource!).FirstOrDefault(c => c.Tag == last);
        branches.SelectedItem = ((IEnumerable<BranchRow>)branches.ItemsSource!).FirstOrDefault(c => c.Key == branch);
        snapshotState.Text = $"{(key == null ? "Select a machine to view its checkpoints." : PageCount(saved.Items.Length, "checkpoint(s)", saved.More))} {PageCount(ordered.Count, "visible branch node(s)", tree.More)}";
        UpdateControls();
    }
}
