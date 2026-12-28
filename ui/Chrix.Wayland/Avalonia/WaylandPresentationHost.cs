// SPDX-License-Identifier: GPL-2.0-or-later
using Chrix.Ui;

namespace Chrix.Wayland;

internal sealed class AvaloniaWaylandPresentationHost : IAsyncDisposable
{
    readonly WaylandDisplay display;
    readonly CancellationTokenSource stop = new();
    readonly Task serverTask;
    int disposed;

    internal IChrixWaylandPresenter Presenter { get; }

    internal AvaloniaWaylandPresentationHost(string instanceId, string runId, Guid resourceSession,
        Guid lease, uint leaseGeneration, bool allowTextClipboard, bool allowTextInput,
        Func<ChrixMachineIdentity, bool> approved, WaylandDropHandler? drop, Guid pixelSection = default)
    {
        string pipeName = WaylandPresentationChannel.Name(instanceId, runId, lease);
        var endpoint = new WaylandEndpoint(instanceId, runId, resourceSession, leaseGeneration);
        display = endpoint.Attach(allowTextClipboard, allowTextInput);
        Presenter = new AvaloniaWaylandPresenter((machine, cancellation) =>
        {
            cancellation.ThrowIfCancellationRequested();
            if (machine.InstanceId != instanceId || !approved(machine)) throw new UnauthorizedAccessException("Display approval changed.");
            return ValueTask.FromResult(display);
        }, drop);
        serverTask = WaylandPresentationServer.ServeAsync(endpoint, resourceSession, pipeName, stop.Token, pixelSection);
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0) return;
        display.Dispose();
        stop.Cancel();
        try { await serverTask.ConfigureAwait(false); }
        finally { stop.Dispose(); }
    }
}
