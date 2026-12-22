// SPDX-License-Identifier: GPL-2.0-or-later
// Only for the isolated component harness. No server or handler is replaced.
global using System;
global using System.Collections.Generic;
global using System.IO;
global using System.Linq;
global using System.Threading;
global using System.Threading.Tasks;
using System.Text.Json;

namespace Chrix.Product
{
    internal sealed record Instance(string Name, string Id, string Architecture = "amd64");
    internal static class Program { internal static string Runtime => throw new NotSupportedException(); }
    internal static class Workspace
    {
        internal static string Root = null!;
        internal static bool IsIdle(string name) => true;
        internal static string ExistingDir(string name) => Root;
        internal static Instance Get(string name, string id) => new(name, id);
        internal static string Pipe(Instance instance) => throw new NotSupportedException();
        internal static IDisposable AcquireLease(string name) => throw new NotSupportedException();
    }
    internal sealed record Operation(string Op, string Path, string? Base64 = null, int Timeout = 30);
    internal sealed record Outcome(int Exit, string Base64);
    internal static class GuestTcpStream { internal const int MaxWrite = 32768, MaxRead = 49152; }
    internal static class Control
    {
        internal static Task<Outcome> Request(string pipe, Operation op, CancellationToken cancel) => throw new NotSupportedException();
    }
    internal sealed class RpcCall(string method)
    {
        internal Instance Instance => throw new NotSupportedException();
        internal string Method => method;
        internal JsonElement Params => throw new NotSupportedException();
        internal CancellationToken Cancellation => throw new NotSupportedException();
        internal bool Bool(string key) => throw new NotSupportedException();
        internal bool Has(string key) => throw new NotSupportedException();
        internal int Int(string key) => throw new NotSupportedException();
        internal string Str(string key) => throw new NotSupportedException();
    }
    internal sealed class RpcFault(int code, string message) : Exception(message) { internal readonly int Code = code; }
    internal static class Lifecycle
    {
        internal static string RunId(Instance instance) => throw new NotSupportedException();
        internal static void Emit(string kind, string name, object value, string runId) => throw new NotSupportedException();
        internal static void SetRetention(Instance instance, int seconds) => throw new NotSupportedException();
        internal static void PublishKernel(string name, string runId, uint cpu, string revision, Chrix.Devices.KernelRecord row) => throw new NotSupportedException();
        internal static void PublishReport(string name, string runId, Chrix.Devices.OwnerReport report) => throw new NotSupportedException();
        internal static void PublishSourceGap(string name, string runId, uint cpu, string revision, ulong? lost) => throw new NotSupportedException();
        internal static void PublishOwnerGap(string name, string runId, ulong? lost) => throw new NotSupportedException();
    }
}
namespace Chrix.Devices
{
    internal sealed class ResourceClient
    {
        internal byte[] Call(ushort op, ulong off = 0, uint size = 0, byte[]? payload = null) => throw new NotSupportedException();
        internal byte[] CallSpanBody(ushort op, ReadOnlySpan<byte> payload) => throw new NotSupportedException();
    }
}
