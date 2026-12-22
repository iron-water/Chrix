// SPDX-License-Identifier: GPL-2.0-or-later
using Avalonia.Controls;
using Chrix.Sdk;
using Chrix.Ui;

namespace Chrix.Wayland;

/// <summary>Local workspace host for the same Chrix management view and presenter used by Desktop.</summary>
public sealed class WaylandWorkspaceHost : IDisposable
{
    readonly ChrixManagementView view;

    public WaylandWorkspaceHost(Func<CancellationToken, Task<MachineClient>> connect, IChrixWorkspacePolicy workspacePolicy,
        Func<ChrixMachineIdentity, bool> displayPolicy)
    {
        ArgumentNullException.ThrowIfNull(workspacePolicy);
        ArgumentNullException.ThrowIfNull(displayPolicy);
        var presenter = new WaylandPresentationPresenter(displayPolicy);
        view = new(ChrixUiHostOptions.Workspace(connect, workspacePolicy, presenter));
    }

    public Control View => view;
    public void Show() => view.SetActive(true);
    public void Hide() => view.SetActive(false);
    public void SetOccluded(bool occluded) => view.SetPresentationOccluded(occluded);

    public void SetMachines(IEnumerable<ChrixMachineIdentity> bindings) => view.SetWorkspaceMachines(bindings);

    public void Dispose() => view.Dispose();
}
