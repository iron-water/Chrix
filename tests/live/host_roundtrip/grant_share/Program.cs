// SPDX-License-Identifier: GPL-2.0-or-later
// Test-trust-boundary helper for tests/live/host_roundtrip/run.py.
//
// It loads the real chrix.dll (path given by the caller) and invokes the product's internal
// Chrix.Product.LiveGrants.ApproveShare + BindShare (or ListShares/ListPermissions) by
// reflection. Only the machine and host directory that the test itself created in its own
// temporary root are passed. Nothing is reimplemented here: path pinning, owner/ACL checks,
// root identity and the DPAPI-sealed grant registry all run inside the real product code.
// This is not a product entrypoint; the operator entrypoint is the interactive
// `chrix grants approve ...` command, which the daemon/CLI compatibility gateway never exposes.
using System.Collections;
using System.Reflection;
using System.Runtime.Loader;
using System.Text.Json;

namespace HostRoundtrip;

internal sealed record Options(string Chrix, string Home, string Machine, string Action, string Host, string Guest, string Mode)
{
    internal static Options Parse(string[] args)
    {
        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        for (int i = 0; i < args.Length; i++)
        {
            if (!args[i].StartsWith("--", StringComparison.Ordinal) || i + 1 >= args.Length)
                throw new ArgumentException("expected --key value pairs");
            map[args[i][2..]] = args[++i];
        }
        string Get(string key) => map.TryGetValue(key, out string? value) && value.Length != 0
            ? value : throw new ArgumentException("missing --" + key);
        string action = Get("action");
        if (action is not ("grant" or "list")) throw new ArgumentException("--action must be grant or list");
        string guest = map.GetValueOrDefault("guest", "/mnt/host") ?? "";
        string mode = map.GetValueOrDefault("mode", "rw") ?? "";
        if (action == "grant" && (!guest.StartsWith('/') || mode is not ("ro" or "rw")))
            throw new ArgumentException("grant requires an absolute --guest path and --mode ro|rw");
        return new(Get("chrix"), Get("home"), Get("machine"), action,
            map.GetValueOrDefault("host", "") ?? "", guest, mode);
    }
}

internal static class Program
{
    const BindingFlags Any = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static;

    static int Main(string[] args)
    {
        try
        {
            var opt = Options.Parse(args);
            // Workspace.Home is read from CHRIX_HOME on every call; set it before touching the product.
            Environment.SetEnvironmentVariable("CHRIX_HOME", opt.Home);
            var assembly = AssemblyLoadContext.Default.LoadFromAssemblyPath(Path.GetFullPath(opt.Chrix));
            var workspace = assembly.GetType("Chrix.Product.Workspace", throwOnError: true)!;
            var grants = assembly.GetType("Chrix.Product.LiveGrants", throwOnError: true)!;
            var get = workspace.GetMethod("Get", Any) ?? throw new MissingMethodException("Workspace.Get");
            object instance = get.Invoke(null, new object?[] { opt.Machine, null })
                ?? throw new InvalidOperationException("Workspace.Get returned null");
            object result = opt.Action == "grant" ? Grant(grants, instance, opt) : List(grants, instance);
            Console.WriteLine(JsonSerializer.Serialize(result));
            return 0;
        }
        catch (TargetInvocationException e) when (e.InnerException is not null)
        {
            Console.Error.WriteLine($"{e.InnerException.GetType().Name}: {e.InnerException.Message}");
            return 1;
        }
        catch (Exception e)
        {
            Console.Error.WriteLine($"{e.GetType().Name}: {e.Message}");
            return 1;
        }
    }

    static object Grant(Type grants, object instance, Options opt)
    {
        if (opt.Host.Length == 0) throw new ArgumentException("grant requires --host");
        var approve = grants.GetMethod("ApproveShare", Any) ?? throw new MissingMethodException("LiveGrants.ApproveShare");
        var parameters = approve.GetParameters();
        if (parameters.Length != 6) throw new InvalidOperationException("unexpected ApproveShare signature");
        object?[] arguments =
        [
            instance, opt.Host, opt.Guest, opt.Mode,
            parameters[4].HasDefaultValue ? parameters[4].DefaultValue : Missing.Value,
            parameters[5].HasDefaultValue ? parameters[5].DefaultValue : Missing.Value,
        ];
        string approved = (string)(approve.Invoke(null, arguments) ?? throw new InvalidOperationException("ApproveShare returned null"));
        var bind = grants.GetMethod("BindShare", Any) ?? throw new MissingMethodException("LiveGrants.BindShare");
        object binding = bind.Invoke(null, new object?[] { instance, opt.Host, opt.Guest, opt.Mode })
            ?? throw new InvalidOperationException("BindShare returned null");
        object launch = grants.GetMethod("OpenForLaunch", Any)!.Invoke(null, new object?[] { instance })!;
        return new Dictionary<string, object?>
        {
            ["action"] = "grant",
            ["machine"] = Prop(instance, "Name"),
            ["instanceId"] = Prop(instance, "Id"),
            ["approved"] = approved,
            ["binding"] = Share(Prop(binding, "Reference"), Prop(binding, "HostPath")),
            ["shares"] = Shares(grants, instance),
            ["permissions"] = Permissions(grants, instance),
            ["launchShares"] = Items(Prop(launch, "Shares"))
                .Select(s => Share(Prop(s, "Reference"), Prop(s, "HostPath"))).ToArray(),
        };
    }

    static object List(Type grants, object instance) => new Dictionary<string, object?>
    {
        ["action"] = "list",
        ["machine"] = Prop(instance, "Name"),
        ["instanceId"] = Prop(instance, "Id"),
        ["shares"] = Shares(grants, instance),
        ["permissions"] = Permissions(grants, instance),
    };

    static object[] Shares(Type grants, object instance) =>
        Items(grants.GetMethod("ListShares", Any)!.Invoke(null, new object?[] { instance }))
            .Select(s => Share(Prop(s, "Reference"), Prop(s, "HostPath"))).ToArray();

    static object[] Permissions(Type grants, object instance) =>
        Items(grants.GetMethod("ListPermissions", Any)!.Invoke(null, new object?[] { instance }))
            .Select(p => (object)new Dictionary<string, object?>
            {
                ["kind"] = Prop(p, "Kind"),
                ["grantRef"] = Prop(p, "GrantRef"),
            }).ToArray();

    static Dictionary<string, object?> Share(object? reference, object? hostPath)
    {
        var root = Prop(reference!, "RootIdentity");
        return new()
        {
            ["grantRef"] = Prop(reference!, "GrantRef"),
            ["mode"] = Prop(reference!, "Mode"),
            ["guestPath"] = Prop(reference!, "GuestPath"),
            ["slot"] = Prop(reference!, "Slot"),
            ["mountTag"] = Prop(reference!, "MountTag"),
            ["hostPath"] = hostPath,
            ["rootIdentity"] = new Dictionary<string, object?>
            {
                ["volumeSerial"] = Prop(root!, "VolumeSerial"),
                ["fileId"] = Prop(root!, "FileId"),
            },
        };
    }

    static object? Prop(object target, string name)
    {
        var property = target.GetType().GetProperty(name, BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)
            ?? throw new MissingMemberException(target.GetType().FullName, name);
        return property.GetValue(target);
    }

    static IEnumerable<object> Items(object? value) => value is IEnumerable items ? items.Cast<object>() : [];
}
