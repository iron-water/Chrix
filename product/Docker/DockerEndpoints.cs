// SPDX-License-Identifier: GPL-2.0-or-later
namespace Chrix.Product;

// P0 composition of the two independent Docker modes. Contract method routing and
// capability gating are already enforced by Contract.Check on the negotiated truth;
// this only merges the discovery view and picks the mode-specific owner. Neither
// mode is a fallback for the other, and the Machine RPC pipe remains untouched.
internal static class DockerEndpoints
{
    internal static async Task<object> Handle(RpcCall call)
    {
        switch (call.Method)
        {
            case "docker.endpoints":
            {
                var endpoints = new List<object>(2);
                if (EngineEndpoint.Describe() is { } engine) endpoints.Add(engine);
                if (IsolatedEndpoint.Describe() is { } isolated) endpoints.Add(isolated);
                return new { endpoints = endpoints.ToArray() };
            }
            case "docker.containers":
                return call.Str("mode") switch
                {
                    "engine" => await EngineEndpoint.Handle(call),
                    "isolated" => await IsolatedEndpoint.Handle(call),
                    _ => throw new RpcFault(-32602, "invalid Docker mode"),
                };
            case "docker.template.markReady":
                return await IsolatedEndpoint.Handle(call);
            default:
                throw new RpcFault(-32003, "unsupported Docker method");
        }
    }
}
