// SPDX-License-Identifier: GPL-2.0-or-later
using System.IO.Pipes;

namespace Chrix.Product;

// Deliberately throw for the G1/G2/P1 boundaries. This offline target cannot run a daemon or a guest.
internal sealed class RpcFault(int code, string message) : Exception(message) { internal int Code => code; }
internal sealed class RpcCall
{
    internal string Method => throw new NotSupportedException();
    internal CancellationToken Cancellation => throw new NotSupportedException();
    internal string Str(string key, string fallback = "") => throw new NotSupportedException();
    internal int Int(string key, int fallback = 0) => throw new NotSupportedException();
    internal bool Bool(string key, bool fallback = false) => throw new NotSupportedException();
}
internal sealed record Instance(string Name, string Id, string Architecture);
internal sealed record Operation(string Op, string Path, string? Base64 = null, int Timeout = 30);
internal sealed record Outcome(int Exit, string Base64);
internal static class Workspace
{
    internal static string Home => throw new NotSupportedException();
    internal static Instance Get(string name, string? expectedId = null) => throw new NotSupportedException();
    internal static string Pipe(Instance instance) => throw new NotSupportedException();
    internal static Outcome Call(string name, Operation request, CancellationToken cancel = default, string? expectedId = null) => throw new NotSupportedException();
}
internal static class Control
{
    internal static Task<Outcome> Request(string name, Operation request, CancellationToken ct) => throw new NotSupportedException();
    internal sealed class PersistentClient(string ignored) : IDisposable
    {
        internal Task<Outcome> RequestAsync(Operation request, CancellationToken ct) => throw new NotSupportedException(ignored);
        public void Dispose() { }
    }
}
