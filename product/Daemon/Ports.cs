// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text;
using System.Text.Json;

namespace Chrix.Product;

internal static class Ports
{
    const int Invalid = -32602, Unsupported = -32003, NotFound = -32004, Conflict = -32005;
    static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    static string Encode(object value) => Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(value, Json));

    internal static async Task<object> Handle(RpcCall call)
    {
        Instance instance = call.Instance; // Router checked expectedId under the mutation lock.
        var cancellation = call.Cancellation;
        cancellation.ThrowIfCancellationRequested();
        Operation op = call.Method switch
        {
            "port.publish" => new("ports-publish", "", Encode(new LivePortCheckpoint(call.Str("protocol", "tcp"),
                call.Str("hostIp", "127.0.0.1"), call.Int("hostPort"), call.Int("guestPort")))),
            "port.list" => new("ports-list", "", Encode(new { cursor = call.Has("cursor") ? call.Str("cursor") : null,
                limit = call.Int("limit", 100) })),
            "port.unpublish" => new("ports-unpublish", call.Str("portId")),
            _ => throw new RpcFault(Unsupported, "Unsupported port operation"),
        };
        if (!Catalog.Running(instance) || !instance.Network)
        {
            if (op.Op == "ports-list" && !call.Has("cursor")) return new { ports = Array.Empty<object>() };
            if (op.Op == "ports-list") throw new RpcFault(Invalid, "Port cursor no longer refers to an active machine run");
            if (op.Op == "ports-unpublish") throw new RpcFault(NotFound, "Port publication not found in this machine run");
            throw new RpcFault(instance.Network ? Conflict : Unsupported, "A running network-enabled machine is required");
        }

        Outcome reply;
        try
        {
            // Never resolve a replacement instance by name if this one is retired.
            reply = await Task.Run(() => Workspace.Call(instance.Name, op, cancellation, expectedId: instance.Id), cancellation);
        }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException)
        {
            throw new RpcFault(NotFound, "Machine instance no longer exists");
        }
        catch (Exception e) when (e is IOException or TimeoutException or UnauthorizedAccessException)
        {
            throw new RpcFault(Conflict, "Machine port control is unavailable");
        }

        try
        {
            byte[] content = Convert.FromBase64String(reply.Base64);
            if (reply.Exit is Invalid or Unsupported or NotFound or Conflict)
                throw new RpcFault(reply.Exit, content.Length == 0 ? "Port operation rejected" : Encoding.UTF8.GetString(content));
            if (reply.Exit != 0) throw new RpcFault(Conflict, "Broker port operation failed");
            using var doc = JsonDocument.Parse(content);
            return doc.RootElement.Clone();
        }
        catch (Exception e) when (e is FormatException or JsonException)
        {
            throw new RpcFault(Conflict, "Invalid port response from broker");
        }
    }
}
