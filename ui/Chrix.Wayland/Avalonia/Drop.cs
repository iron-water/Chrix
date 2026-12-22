// SPDX-License-Identifier: GPL-2.0-or-later
namespace Chrix.Wayland;

/// <summary>One host file drop gesture bound to the exact display lease epoch and machine.</summary>
public sealed record WaylandDropRequest(WaylandDropPermit Permit, IReadOnlyList<string> Files);

/// <summary>Host-reported outcome. Only counts and guest-visible relative paths are returned.</summary>
public sealed record WaylandDropResult(bool Ok, int Delivered, int Rejected, string Message);

/// <summary>
/// Trusted host conduit that delivers dropped host files into the guest through the
/// machine's already approved live 9P share. It must reject when no matching approved
/// share exists and must never expose a source parent directory.
/// </summary>
public delegate ValueTask<WaylandDropResult> WaylandDropHandler(WaylandDropRequest request, CancellationToken cancellationToken);
