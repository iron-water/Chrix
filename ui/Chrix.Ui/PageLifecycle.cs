// SPDX-License-Identifier: GPL-2.0-or-later
using Avalonia.Controls;
using Chrix.Sdk;
using Chrix.Sdk.Generated;

namespace Chrix.Ui;

public sealed partial class ChrixManagementView
{
    bool IsCurrent(MachineClient client, Page page, int rev, CancellationToken token) =>
        !token.IsCancellationRequested && rev == revision && client == connection?.Client && page == CurrentPage;

    Task LoadPage(MachineClient client, Page page, MachineRow? machine, int rev, CancellationToken token) => page switch
    {
        Page.Machines => LoadImages(client, wizard: true, rev, token),
        Page.Images => LoadImages(client, wizard: false, rev, token),
        Page.Snapshots => LoadSnapshots(client, machine, rev, token),
        Page.Statistics => LoadStatistics(client, machine, rev, token),
        Page.Engine => LoadDocker(client, DockerMode.Engine, rev, token),
        Page.Isolated => LoadDocker(client, DockerMode.Isolated, rev, token),
        Page.Settings => LoadSettings(client, machine, rev, token),
        Page.Linux => LoadLinux(client, machine, rev, token),
        _ => Task.CompletedTask
    };

    void PageFailed(Exception error, Page page)
    {
        if (page != CurrentPage) return;
        string message = Explain(error);
        switch (page)
        {
            case Page.Images: imageState.Text = message; imageList.ItemsSource = null; break;
            case Page.Machines: wizardImages.Text = message + " No automatic image substitution."; break;
            case Page.Snapshots: snapshotState.Text = message; checkpoints.ItemsSource = branches.ItemsSource = null; break;
            case Page.Statistics: eventSummary.Text = message; ResetActivity(); break;
            case Page.Engine: engine.Status.Text = message; engine.List.ItemsSource = null; break;
            case Page.Isolated: isolated.Status.Text = message; isolated.List.ItemsSource = null; break;
            case Page.Settings: settingsSummary.Text = message; locks.ItemsSource = null; break;
            case Page.Linux: linuxState.Text = message; lastWayland = null; DetachLinux(); StopAudio(); break;
        }
        UpdateControls();
    }

    void ResetDetails()
    {
        checkpoints.ItemsSource = branches.ItemsSource = null;
        deleteConfirm.IsChecked = dropConfirm.IsChecked = snapshotLive.IsChecked = false;
        checkpointTag.Text = forkTarget.Text = statsTask.Text = "";
        statsSummary.Text = "Select a machine to read current counters.";
        snapshotState.Text = "Waiting for checkpoint data.";
        eventSummary.Text = "Waiting for current event history.";
        settingsSummary.Text = "Waiting for settings data.";
        captureState.Text = "No capture configuration has been applied by this page.";
        writePrefixes.Text = retainSeconds.Text = "";
        setPrefixes.IsChecked = enableCapture.IsChecked = false;
        locksSummary.Text = "";
        locks.ItemsSource = null;
        engine.List.ItemsSource = isolated.List.ItemsSource = null;
        lastWayland = null;
        linuxState.Text = "Select a running machine to show Linux applications.";
        linuxEnable.IsChecked = linuxClipboard.IsChecked = false;
        audioPlayback.IsChecked = audioMicrophone.IsChecked = false;
        audioUnavailable = null;
        audioState.Text = host.Audio == null
            ? "Sound controls are available only in the standalone Desktop app."
            : "Select a running machine to control sound.";
        ResetActivity();
    }

    void UpdatePageAvailability()
    {
        var selected = Selected;
        machineDetails.Text = selected is null ? "Select a machine from the left pane." : $"Image: {Display(selected.Image, 140)}";
        SyncArchitectureChoice(createArch);
        SyncArchitectureChoice(browseArch);
        createLive.IsEnabled = Editing && Has(MachineCapabilities.LiveFork);
        bool editResources = Editing && selected?.State == MachineState.Stopped;
        configCpus.IsReadOnly = configRam.IsReadOnly = !editResources;
        configLive.IsEnabled = editResources && (Has(MachineCapabilities.LiveFork) || selected?.Live == true);
        snapshotLive.IsEnabled = Editing && (snapshotLive.IsChecked == true || Has(MachineCapabilities.LiveFork) && selected?.Live == true);
        audioPlayback.IsEnabled = AudioEditable;
        audioMicrophone.IsEnabled = AudioEditable && audioPlayback.IsChecked == true;
        if (!Has(MachineCapabilities.Pty) && terminal is null) terminalState.Text = "Terminal support is not advertised by the daemon.";
        else if (terminal is null && terminalState.Text == "Terminal support is not advertised by the daemon.")
            terminalState.Text = "Select a running machine, then open a guest terminal.";
    }

    void SyncArchitectureChoice(ComboBox combo)
    {
        bool arm = Has(MachineCapabilities.ArchArm64);
        if (combo.Items.Count == (arm ? 2 : 1)) return;
        var value = combo.SelectedItem;
        combo.ItemsSource = arm ? Architectures : Architectures[..1];
        if (ReferenceEquals(combo, createArch) && Equals(value, "arm64") && !arm)
        {
            combo.SelectedIndex = -1;
            feedback.Text = "Choose an architecture again: arm64 is no longer available.";
        }
        else combo.SelectedItem = Equals(value, "arm64") && arm ? "arm64" : "amd64";
    }
}
