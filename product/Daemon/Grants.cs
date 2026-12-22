// SPDX-License-Identifier: GPL-2.0-or-later
using System.ComponentModel;
using System.Security.Cryptography;
using System.Text.Json;
using System.Linq;

namespace Chrix.Product;

internal static class Grants
{
    const int BadRequest = -32602, Unsupported = -32003, NotFound = -32004, Conflict = -32005;

    // Router already validated the OpenRPC shape, negotiated capability and expectedId, and
    // serializes these operations with start, stop, and branch publication. Acquire the same
    // exclusive lease used by the broker before changing durable authorization. There is no
    // hot-attach or deferred-revoke success while the current broker still owns the old grants.
    internal static Task<object> Handle(RpcCall call) => Task.FromResult(Dispatch(call));

    static object Dispatch(RpcCall call)
    {
        try
        {
            call.Cancellation.ThrowIfCancellationRequested();
            var instance = Catalog.Resolve(call.Name, call.Instance.Id);
            if (call.Method == "permissions.get") return new { grants = LiveGrants.ListPermissions(instance) };
            if (call.Method == "share.list") return List(call, instance);

            using var lease = Workspace.AcquireLease(instance.Name);
            instance = Catalog.Resolve(instance.Name, instance.Id);
            call.Cancellation.ThrowIfCancellationRequested();
            return call.Method switch
            {
                "permissions.configure" => new { grants = LiveGrants.BindPermissions(instance, Permissions(call)) },
                "share.add" => Receipt(LiveGrants.BindShare(instance, call.Str("hostPath"), call.Str("path"), call.Str("mode", "ro"))),
                "share.remove" => LiveGrants.RemoveShare(instance, call.Str("shareId"))
                    ? new { removed = true } : throw new RpcFault(NotFound, "Share not found."),
                _ => throw new RpcFault(Unsupported, "Unsupported host authorization operation."),
            };
        }
        catch (ArgumentException) { throw new RpcFault(BadRequest, "Invalid host authorization parameters."); }
        catch (LiveGrants.UnsupportedMountException e) { throw new RpcFault(Unsupported, e.Message); }
        catch (PlatformNotSupportedException) { throw new RpcFault(Unsupported, "Host authorization is unavailable on this platform."); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or JsonException or CryptographicException or Win32Exception)
        {
            // A failure may involve a private path or a policy body. Do not echo exception data.
            throw new RpcFault(Conflict, "Machine is busy or host authorization is unavailable or changed.");
        }
    }

    static LiveGrants.PermissionRef[] Permissions(RpcCall call) => call.Params.GetProperty("grants").EnumerateArray()
        .Select(x => new LiveGrants.PermissionRef(x.GetProperty("kind").GetString()!, x.GetProperty("grantRef").GetString()!)).ToArray();

    static object Receipt(LiveGrants.ShareBinding share) => new
    {
        shareId = share.Reference.GrantRef, hostPath = share.HostPath,
        path = share.Reference.GuestPath, mode = share.Reference.Mode,
    };

    static object List(RpcCall call, Instance machine)
    {
        var ordered = LiveGrants.ListShares(machine).OrderBy(s => s.Reference.GrantRef, StringComparer.Ordinal).ToArray();
        int first = 0;
        if (call.Has("cursor"))
        {
            string cursor = call.Str("cursor");
            int index = Array.FindIndex(ordered, share => Cursor(machine, share) == cursor);
            if (index < 0) throw new RpcFault(BadRequest, "Invalid or stale share cursor.");
            first = index + 1;
        }
        int count = Math.Min(call.Int("limit", 100), ordered.Length - first);
        return new
        {
            shares = ordered.Skip(first).Take(count).Select(Receipt).ToArray(),
            cursor = first + count < ordered.Length ? Cursor(machine, ordered[first + count - 1]) : null,
        };
    }

    static string Cursor(Instance machine, LiveGrants.ShareBinding share) => $"share:{machine.Id}:{share.Reference.GrantRef}";
}
