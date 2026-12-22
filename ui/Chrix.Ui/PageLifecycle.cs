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
        Page.Files => LoadFiles(client, machine, rev, token),
        Page.Grants => LoadGrants(client, machine, rev, token),
        _ => Task.CompletedTask
    };

    void PageFailed(Exception error, Page page)
    {
        if (page != CurrentPage) return;
        string message = Explain(error);
        switch (page)
        {
            case Page.Images: imagesCount = 0; imagesCatalogMissing = false; imageState.Text = message; imageList.ItemsSource = null; break;
            case Page.Machines: lastWizardError = message; imagesCatalogMissing = false; wizardImages.Text = message + UiStrings.T("images.no_sub"); break;
            case Page.Snapshots: SnapshotsFailed(message); break;
            case Page.Statistics: StatisticsFailed(message); break;
            case Page.Engine: DockerFailed(DockerMode.Engine, message); break;
            case Page.Isolated: DockerFailed(DockerMode.Isolated, message); break;
            case Page.Settings: SettingsFailed(message); break;
            case Page.Linux: LinuxFailed(message); break;
            case Page.Files: FilesFailed(message); break;
            case Page.Grants: GrantsFailed(message); break;
        }
        UpdateControls();
    }

    void ResetDetails()
    {
        deleteConfirm.IsChecked = false;
        ResetSnapshots();
        ResetActivity();
        ResetMonitoring();
        ResetSettings();
        ResetLinux();
        ResetFiles();
        ResetGrants();
    }

    void UpdatePageAvailability()
    {
        UpdateMachinesAvailability();
        UpdateSnapshotsAvailability();
        UpdateTerminalAvailability();
        UpdateSettingsAvailability();
        UpdateLinuxAvailability();
        UpdateFilesAvailability();
        UpdateGrantsAvailability();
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
            feedback.Text = UiStrings.T("machines.msg.arm_gone");
        }
        else combo.SelectedItem = Equals(value, "arm64") && arm ? "arm64" : "amd64";
    }
}
