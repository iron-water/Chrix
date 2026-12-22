// SPDX-License-Identifier: GPL-2.0-or-later
// Minimal Control.Request fixture for the guest-stream read tests.
//
// product/GuestStream.cs is compiled into this test assembly unchanged. Its Control.Request calls
// are routed to an in-process GuestAgent (GuestAgent.cs) instead of a named pipe and broker.
// Operation/Outcome keep the shapes from product/Control.cs; GuestProgram is a stub because the
// read paths (ReadFile/ReadRange) never invoke Run.
using Chrix.Product.Tests;

namespace Chrix.Product;

internal sealed record Operation(string Op, string Path, string? Base64 = null, int Timeout = 30);
internal sealed record Outcome(int Exit, string Base64);

internal static class Control
{
    static readonly Dictionary<string, Func<Operation, Outcome>> Routes = new(StringComparer.Ordinal);

    internal static IDisposable Bind(string pipe, Func<Operation, Outcome> handler)
    {
        lock (Routes) Routes[pipe] = handler;
        return new Unbinder(pipe);
    }

    internal static Task<Outcome> Request(string name, Operation req, CancellationToken c)
    {
        c.ThrowIfCancellationRequested();
        Func<Operation, Outcome>? handler;
        lock (Routes) Routes.TryGetValue(name, out handler);
        if (handler is null) throw new IOException($"no guest fixture bound to pipe {name}");
        return Task.FromResult(handler(req));
    }

    sealed class Unbinder(string pipe) : IDisposable
    {
        public void Dispose() { lock (Routes) Routes.Remove(pipe); }
    }
}

// GuestStream.Run (and WriteFile with a non-zero mode) call GuestProgram; the read paths do not.
internal static class GuestProgram
{
    internal static Operation Pack(string path, string[] args, string cwd, byte[] input, int seconds)
        => throw new NotSupportedException("guest run is outside the guest-stream read fixture");

    internal static (byte[] Out, byte[] Err) Split(Outcome rr)
        => throw new NotSupportedException("guest run is outside the guest-stream read fixture");
}
