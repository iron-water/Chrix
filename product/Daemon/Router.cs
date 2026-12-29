// SPDX-License-Identifier: GPL-2.0-or-later
namespace Chrix.Product;

internal static class Router
{
    // A single registration order across connections, including branch publication.
    // Guest I/O never holds this semaphore: a stop or cancel must be able to overtake it.
    static readonly SemaphoreSlim Registry = new(1, 1);

    internal static async Task<object> Dispatch(RpcCall call, StreamTickets tickets)
    {
        var family = call.Method.Split('.', 2)[0];
        bool mutation = family is "machine" or "snapshot" or "share" or "port" or "permissions" or "replay" ||
            call.Method is "events.configure" or "fs.mount" or "fs.umount" or "wayland.configure";
        string? name = call.Has("name") && (Contract.InstanceBound(call.Method) || call.Method == "mcp.open") ? call.Name : null;
        bool launching = call.Method is "exec.run" or "exec.spawn" or "pty.open";
        if (call.Method == "cli.invoke") (name, launching) = Compatibility.ExecutionTarget(call.Params.GetProperty("argv"));
        bool hasGate = mutation || name != null;
        call.Phase("validated");
        if (hasGate) await Registry.WaitAsync(call.Cancellation);
        try
        {
            call.Phase("admitted");
            if (name != null)
                call.Instance = Catalog.Resolve(name, call.Has("expectedId") ? call.Str("expectedId") : null);
            else if (call.Has("expectedId"))
                throw new RpcFault(-32602, "expectedId requires a machine name");
            if (hasGate && !mutation) { Registry.Release(); hasGate = false; }
            if (launching && Telemetry.IsPaused(call.Instance))
                throw new RpcFault(-32005, "The guest is paused by its resource budget.");
            await tickets.Claim(call);
            if (call.Method == "machine.stop" || (call.Method == "machine.delete" && Workspace.IsIdle(call.Name)))
                await GuestFiles.DetachProjection(call.Instance, call.Cancellation);
            call.Phase("routed");
            return family switch
            {
                "machine" or "image" or "wayland" => await Catalog.Handle(call),
                "snapshot" => await Snapshots.Handle(call),
                "share" or "permissions" => await Grants.Handle(call),
                "port" => await Ports.Handle(call),
                "exec" or "pty" => await Execution.Handle(call),
                "fs" => await GuestFiles.Handle(call),
                "cli" or "mcp" => await Compatibility.Handle(call),
                "hostCommands" => await HostCallbacks.Handle(call),
                "guest" or "session" or "shm" => await Extras.Handle(call),
                "events" when call.Method == "events.configure" => await Telemetry.Handle(call),
                "events" => await Lifecycle.Handle(call),
                "metrics" or "budget" => await Telemetry.Handle(call),
                "replay" => await Replay.Handle(call),
                "docker" => await DockerEndpoints.Handle(call),
                _ => throw new RpcFault(-32003, "feature not installed")
            };
        }
        finally { if (hasGate) Registry.Release(); }
    }
}
