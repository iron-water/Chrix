// SPDX-License-Identifier: GPL-2.0-or-later
using System.IO.Pipes;
using System.Text.Json;
using Avalonia.Controls;
using Avalonia.Threading;
using Chrix.Ui;

namespace Chrix.Wayland;

/// <summary>Shared standalone and workspace presenter for the local machine broker.</summary>
public sealed class WaylandPresentationPresenter(Func<ChrixMachineIdentity, bool>? approved = null) : IChrixWaylandPresenter
{
    sealed record Request(string Op, string Path, string? Base64 = null, int Timeout = 5);
    sealed record Reply(int Exit, string Base64);
    sealed record Grant(string InstanceId, string RunId, Guid ResourceSession, Guid Lease, uint LeaseGeneration, bool ClipboardText, Guid PixelSection = default);
    sealed record DropRequest(string InstanceId, string RunId, string Lease, string Epoch, string[] Files);
    sealed record DropFile(string Name, string GuestPath, long Bytes);
    sealed record DropSkip(string Name, string Reason);
    sealed record DropReply(DropFile[]? Delivered, DropSkip[]? Rejected, string? Error);
    static readonly JsonSerializerOptions Wire = new() { PropertyNameCaseInsensitive = true };
    const int MaxDropFiles = 16, MaxDropPathChars = 1024;

    bool Approved(ChrixMachineIdentity machine) => approved?.Invoke(machine) ?? true;

    public async ValueTask<IChrixWaylandAttachment> AttachAsync(ChrixMachineIdentity machine, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(machine);
        Dispatcher.UIThread.VerifyAccess();
        cancellationToken.ThrowIfCancellationRequested();
        if (!WaylandPresentationChannel.IsIdentity(machine.InstanceId) || !Approved(machine))
            throw new UnauthorizedAccessException("The selected machine is outside the host display policy.");
        string brokerPipe = "chrix-" + machine.InstanceId;
        // Complete the short local request so a cancellation racing a successful grant can release it.
        var reply = await ExchangeAsync(brokerPipe, new("wayland-present", "attach"), CancellationToken.None);
        if (reply.Exit == 16) throw new InvalidOperationException("This worker already has a presenter or is pausing.");
        if (reply.Exit != 0 || string.IsNullOrEmpty(reply.Base64))
            throw new UnauthorizedAccessException("This machine has no authorized display session.");
        var grant = JsonSerializer.Deserialize<Grant>(Convert.FromBase64String(reply.Base64), Wire)
            ?? throw new IOException("Missing display grant.");
        if (grant.InstanceId != machine.InstanceId || !WaylandPresentationChannel.IsIdentity(grant.RunId) ||
            grant.ResourceSession == Guid.Empty || grant.Lease == Guid.Empty || grant.LeaseGeneration == 0)
            throw new IOException("Invalid display grant identity.");
        AvaloniaWaylandPresentationHost? host = null;
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!Approved(machine)) throw new UnauthorizedAccessException("The host display policy changed.");
            host = new(grant.InstanceId, grant.RunId, grant.ResourceSession, grant.Lease, grant.LeaseGeneration, grant.ClipboardText,
                allowTextInput: true, Approved, (request, cancellation) => DropAsync(brokerPipe, grant, request, cancellation), grant.PixelSection);
            var attachment = await host.Presenter.AttachAsync(machine, cancellationToken);
            return new Attachment(host, attachment, brokerPipe, grant.Lease, () => Approved(machine));
        }
        catch
        {
            if (host != null) await host.DisposeAsync();
            await ReleaseAsync(brokerPipe, grant.Lease);
            throw;
        }
    }

    static async Task<Reply> ExchangeAsync(string pipeName, Request request, CancellationToken cancellation, int seconds = 4)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        deadline.CancelAfter(TimeSpan.FromSeconds(seconds));
        // The control server assigns the individual SID, not the elevated token's
        // default owner. Match Control.Request and verify the peer before any write.
        using var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut,
            Chrix.Sdk.LocalPipePeer.Options, System.Security.Principal.TokenImpersonationLevel.Identification);
        await pipe.ConnectAsync(3000, deadline.Token).ConfigureAwait(false);
        Chrix.Sdk.LocalPipePeer.Verify(pipe);
        await WaylandPresentationChannel.WriteAsync(pipe, JsonSerializer.SerializeToUtf8Bytes(request), deadline.Token).ConfigureAwait(false);
        byte[] body = await WaylandPresentationChannel.ReadAsync(pipe, 262144, deadline.Token).ConfigureAwait(false);
        return JsonSerializer.Deserialize<Reply>(body) ?? throw new IOException("Missing broker reply.");
    }

    // Drops only travel through the broker control pipe, where the host registry and the
    // machine's active live 9P share binding are re-checked for the exact lease epoch.
    static async ValueTask<WaylandDropResult> DropAsync(string brokerPipe, Grant grant, WaylandDropRequest request, CancellationToken cancellation)
    {
        static WaylandDropResult Deny(string message, int rejected) => new(false, 0, rejected, message);
        var permit = request.Permit;
        if (!permit.IsValid || !StringComparer.Ordinal.Equals(permit.InstanceId, grant.InstanceId) ||
            !StringComparer.Ordinal.Equals(permit.RunId, grant.RunId) ||
            permit.Epoch == 0 || (permit.Epoch >> 32) != grant.LeaseGeneration)
            return Deny("The drop does not belong to the current display lease.", request.Files.Count);
        if (request.Files.Count is < 1 or > MaxDropFiles || request.Files.Any(p => p.Length is < 1 or > MaxDropPathChars))
            return Deny("A drop carries 1 to 16 local file paths.", request.Files.Count);
        var body = new DropRequest(grant.InstanceId, grant.RunId, grant.Lease.ToString("N"),
            permit.Epoch.ToString(System.Globalization.CultureInfo.InvariantCulture), request.Files.ToArray());
        Reply reply;
        try
        {
            reply = await ExchangeAsync(brokerPipe, new("wayland-drop", "",
                Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(body)), 25), cancellation, 30).ConfigureAwait(false);
        }
        catch (Exception e) when (e is IOException or InvalidDataException or TimeoutException or OperationCanceledException or UnauthorizedAccessException or JsonException)
        { return Deny("The broker did not answer the drop request.", request.Files.Count); }
        if (reply.Exit != 0)
            return Deny(reply.Exit switch
            {
                13 => "The guest has no matching approved read-write share for this drop.",
                11 => "The guest share is not ready yet.",
                _ => "The broker rejected the dropped files.",
            }, request.Files.Count);
        DropReply? parsed = null;
        try { if (!string.IsNullOrEmpty(reply.Base64)) parsed = JsonSerializer.Deserialize<DropReply>(Convert.FromBase64String(reply.Base64), Wire); }
        catch (Exception e) when (e is FormatException or JsonException) { parsed = null; }
        if (parsed == null) return Deny("The broker returned no drop result.", request.Files.Count);
        int delivered = parsed.Delivered?.Length ?? 0, rejected = parsed.Rejected?.Length ?? 0;
        if (delivered == 0)
        {
            string reason = rejected > 0 && !string.IsNullOrEmpty(parsed.Rejected![0].Reason) ? ": " + parsed.Rejected![0].Reason : "";
            return new(false, 0, rejected, (parsed.Error ?? "No dropped file reached the guest share") + reason);
        }
        string first = parsed.Delivered![0].GuestPath;
        int cut = first.LastIndexOf('/');
        string where = cut > 0 ? first[..cut] : first;
        string message = delivered == 1 ? $"Dropped {first} into the guest share." : $"Dropped {delivered} files into {where}.";
        if (rejected > 0) message += $" {rejected} file(s) were skipped.";
        return new(true, delivered, rejected, message);
    }

    static async Task ReleaseAsync(string pipe, Guid lease)
    {
        try { _ = await ExchangeAsync(pipe, new("wayland-present", "detach:" + lease.ToString("N")), CancellationToken.None).ConfigureAwait(false); }
        catch (Exception e) when (e is IOException or InvalidDataException or TimeoutException or OperationCanceledException or UnauthorizedAccessException or JsonException) { }
    }

    sealed class Attachment(AvaloniaWaylandPresentationHost host, IChrixWaylandAttachment inner,
        string brokerPipe, Guid lease, Func<bool> approved) : IChrixWaylandAttachment
    {
        bool disposed;
        public Control View => inner.View;
        public bool IsValid => !disposed && inner.IsValid && approved();
        public void SetActive(bool active)
        {
            if (disposed) return;
            if (!IsValid) { Dispose(); return; }
            inner.SetActive(active);
        }
        public void Dispose()
        {
            if (disposed) return;
            disposed = true;
            try { inner.Dispose(); }
            finally
            {
                _ = host.DisposeAsync().AsTask();
                _ = ReleaseAsync(brokerPipe, lease);
            }
        }
    }
}
