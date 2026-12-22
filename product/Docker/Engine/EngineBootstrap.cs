// SPDX-License-Identifier: GPL-2.0-or-later
namespace Chrix.Product;

internal static class EngineBootstrap
{
    internal static Instance Select(string name)
    {
        var registered = Workspace.Get(Workspace.Name(name));
        if (registered.DockerEngine is not { Rebind: true } profile)
            throw new InvalidOperationException("Select an explicitly provisioned, non-fork Engine machine.");
        profile.Validate(registered);
        return registered;
    }
}
