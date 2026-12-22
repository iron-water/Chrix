// SPDX-License-Identifier: GPL-2.0-or-later
using System.Globalization;
using Avalonia.Controls;
using Chrix.Sdk;
using Chrix.Sdk.Generated;
using static Chrix.Sdk.Generated.MachineMethods;

namespace Chrix.Ui;

public sealed partial class ChrixManagementView
{
    static readonly string[] Architectures = ["amd64", "arm64"];
    sealed record ImageRow(string Id, Architecture Arch, string Label, string Detail)
    {
        public override string ToString() => $"{Label} · {Id} · {ArchitectureName(Arch)}{Detail}";
    }

    readonly TextBlock machineDetails = Text();
    readonly TextBox createName = Field("CreateName", "Machine name", 40);
    readonly TextBox createCpus = Field("CreateCpus", "vCPU (default)", 10);
    readonly TextBox createRam = Field("CreateRam", "MiB (default)", 10);
    readonly CheckBox createLive = new() { Name = "CreateLive", Content = "Enable live machine" };
    readonly ComboBox createArch = new() { Name = "CreateArchitecture", ItemsSource = Architectures[..1], SelectedIndex = 0 };
    readonly ComboBox createImage = new() { Name = "CreateImage", MinWidth = 200, PlaceholderText = "Daemon default image" };
    readonly CheckBox deleteConfirm = new() { Name = "ConfirmDelete", Content = "Confirm permanent deletion" };
    readonly ListBox imageList = List("ImageCatalog");
    readonly ComboBox browseArch = new() { Name = "BrowseArchitecture", ItemsSource = Architectures[..1], SelectedIndex = 0 };
    readonly TextBlock imageState = Text("Connecting…", "ImageState"), wizardImages = Text("", "WizardImageState");

    Control BuildMachines()
    {
        createArch.SelectionChanged += (_, _) => { createImage.ItemsSource = null; UpdateControls(); Wake(); };
        createLive.IsCheckedChanged += (_, _) => UpdateControls();
        var defaultImage = new Button { Content = "Use default image" };
        defaultImage.Click += (_, _) => createImage.SelectedIndex = -1;
        var create = Command("CreateMachine", "Create stopped machine", CreateMachine, () => Editing && createArch.SelectedIndex >= 0 &&
            (createLive.IsChecked != true || Has(MachineCapabilities.LiveFork)));
        var start = Command("StartMachine", "Start", () => MachineAction(MachineStart, "Machine started."),
            () => Editing && Selected?.State is MachineState.Stopped or MachineState.Failed);
        var stop = Command("StopMachine", "Stop", () => MachineAction(MachineStop, "Machine stopped."),
            () => Editing && Selected?.State is MachineState.Running or MachineState.Paused);
        var delete = Command("DeleteMachine", "Delete", () => MachineAction(MachineDelete, "Machine deleted."),
            () => Editing && Selected?.State is MachineState.Stopped or MachineState.Failed && deleteConfirm.IsChecked == true);
        deleteConfirm.IsCheckedChanged += (_, _) => UpdateControls();
        return Scroll(Stack(Title("Selected machine"), machineDetails, Row(start, stop, deleteConfirm, delete),
            Title("Create a machine"), Text("1. Name and architecture  ·  2. Image and resources  ·  3. Create"),
            Row(createName, createArch), Row(createImage, defaultImage), wizardImages, Row(createCpus, createRam, createLive),
            Text("Leave resource fields blank for daemon defaults. The daemon enforces actual admission limits."), create));
    }

    Control BuildImages()
    {
        browseArch.SelectionChanged += (_, _) => { imageList.ItemsSource = null; Wake(); };
        imageList.SelectionChanged += (_, _) => UpdateControls();
        var use = Command("UseImage", "Use selected image in create wizard", () =>
        {
            if (imageList.SelectedItem is not ImageRow image) return;
            createArch.SelectedItem = ArchitectureName(image.Arch);
            createImage.ItemsSource = new[] { image };
            createImage.SelectedItem = image;
            tabs.SelectedIndex = (int)Page.Machines;
        }, () => Editing && Has(MachineCapabilities.ImageCatalog) && imageList.SelectedItem is ImageRow);
        return Scroll(Stack(Title("Image catalog"), Row(Text("Architecture"), browseArch), imageState, imageList, use));
    }

    void CreateMachine()
    {
        var name = createName.Text?.Trim();
        if (!ValidName(name) || !OptionalPositive(createCpus, out var cpus) || !OptionalPositive(createRam, out var ram))
        { feedback.Text = "Use a portable machine name and positive whole resource values."; return; }
        var arch = SelectedArch(createArch);
        var args = new MachineCreateParams { Name = name!, Arch = arch, Cpus = cpus, RamMiB = ram,
            Image = (createImage.SelectedItem as ImageRow)?.Id, Live = createLive.IsChecked == true ? true : null };
        Operate("Machine created. Start it when ready.", async (client, rev, token) =>
        {
            var made = Identity(Decode<Machine>(await Mutate(client, MachineCreate, args, null, rev, token)));
            if (made.Name != args.Name) throw new System.Text.Json.JsonException("Unexpected create result identity.");
            if (rev == revision && Visible(made)) focusAfterRefresh = made;
        });
    }

    void MachineAction(string method, string success)
    {
        if (Selected is not { } selected) return;
        var key = selected.Key;
        Operate(success, async (client, rev, token) =>
        {
            _ = await Mutate(client, method, new { key.Name, expectedId = key.InstanceId }, key, rev, token);
            if (rev == revision && method == MachineDelete) deleteConfirm.IsChecked = false;
        });
    }

    static Architecture SelectedArch(ComboBox selector) => Equals(selector.SelectedItem, "arm64") ? Architecture.Arm64 : Architecture.Amd64;

    static bool OptionalPositive(TextBox textBox, out int? value)
    {
        value = null;
        var text = textBox.Text?.Trim();
        if (string.IsNullOrEmpty(text)) return true;
        if (!int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out int n) || n <= 0) return false;
        value = n;
        return true;
    }

    async Task LoadImages(MachineClient client, bool wizard, int rev, CancellationToken token)
    {
        var selector = wizard ? createArch : browseArch;
        var page = wizard ? Page.Machines : Page.Images;
        if (!client.Supports(MachineCapabilities.ImageCatalog))
        {
            imageState.Text = "Image catalog is unavailable in this daemon. The create wizard can request its default image.";
            wizardImages.Text = "Image catalog unavailable; select the daemon default explicitly if needed.";
            imageList.ItemsSource = null;
            return;
        }
        var arch = SelectedArch(selector);
        var result = await ReadPages<Chrix.Sdk.Generated.Image>(client, MachineMethods.ImageList, cursor => new ImageListParams { Arch = arch, Cursor = cursor, Limit = 64 },
            json => { var items = Decode<Chrix.Sdk.Generated.ImageList>(json); return (items.Images, items.Cursor); }, token);
        if (!IsCurrent(client, page, rev, token) || arch != SelectedArch(selector)) return;
        var rows = result.Items.Select(i => new ImageRow(i.ImageValue, i.Arch, Display(i.Label),
            string.IsNullOrEmpty(i.Description) ? (i.Default == true ? " · default" : "") : $" · {Display(i.Description, 220)}" )).ToArray();
        if (wizard)
        {
            var old = createImage.SelectedItem as ImageRow;
            bool missing = old != null && !rows.Any(r => r.Id == old.Id);
            SetItems(createImage, missing ? [.. rows, old!] : rows);
            createImage.SelectedItem = ((IEnumerable<ImageRow>)createImage.ItemsSource!).FirstOrDefault(r => r.Id == old?.Id);
            wizardImages.Text = missing ? "Selected image is not in the latest catalog page. The daemon will validate the exact ID."
                : PageCount(rows.Length, "catalog image(s)", result.More);
        }
        else
        {
            var old = (imageList.SelectedItem as ImageRow)?.Id;
            SetItems(imageList, rows);
            imageList.SelectedItem = ((IEnumerable<ImageRow>)imageList.ItemsSource!).FirstOrDefault(r => r.Id == old);
            imageState.Text = PageCount(rows.Length, "image(s)", result.More);
        }
    }

    static string PageCount(int count, string kind, bool more) => more ? $"First {count} {kind} (view limit reached)." : $"{count} {kind}.";

    static async Task<(T[] Items, bool More)> ReadPages<T>(MachineClient client, string method, Func<string?, object> args,
        Func<System.Text.Json.JsonElement, (IReadOnlyList<T> Items, string? Next)> decode, CancellationToken token)
    {
        var items = new List<T>();
        string? cursor = null;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 0; i < 4; ++i)
        {
            var page = decode(await Read<System.Text.Json.JsonElement>(client, method, args(cursor), token));
            if (page.Items.Count > 64) throw new System.Text.Json.JsonException("Invalid page size.");
            items.AddRange(page.Items);
            cursor = page.Next;
            if (cursor is null) return (items.ToArray(), false);
            if (!seen.Add(cursor)) throw new System.Text.Json.JsonException("Repeated paging cursor.");
        }
        return (items.ToArray(), true);
    }
}
