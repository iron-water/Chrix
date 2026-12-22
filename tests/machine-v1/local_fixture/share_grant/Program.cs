// SPDX-License-Identifier: GPL-2.0-or-later
// Test-trust-boundary helper for tests/machine-v1/contract_test.py (G3 real share/port
// contract). It loads the real chrix.dll named by the caller and invokes the product's
// internal Chrix.Product.LiveGrants.ApproveShare (or ListShares/ListPermissions) by
// reflection, so a share can be pre-approved by real production code before the public
// share.add RPC performs BindShare. Only the isolated CHRIX_HOME and host directory that
// the contract test created under its own temporary root are accepted; this helper is not
// a product entrypoint and never touches the user's real CHRIX_HOME.
using System.Collections;
using System.Reflection;
using System.Runtime.Loader;
using System.Text.Json;

namespace MachineV1LocalFixture;

internal sealed record Options(string Chrix, string Home, string Root, string Machine, string Action, string Host, string Guest, string Mode)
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
        if (action is not ("approve" or "list")) throw new ArgumentException("--action must be approve or list");
        string guest = map.GetValueOrDefault("guest", "/mnt/host") ?? "";
        string mode = map.GetValueOrDefault("mode", "rw") ?? "";
        if (action == "approve" && (!guest.StartsWith('/') || mode is not ("ro" or "rw")))
            throw new ArgumentException("approve requires an absolute --guest path and --mode ro|rw");
        return new(Get("chrix"), Get("home"), Get("root"), Get("machine"), action,
            map.GetValueOrDefault("host", "") ?? "", guest, mode);
    }
}

internal static class Program
{
    const BindingFlags Any = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static;

    static string Full(string path) => Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));

    static bool Within(string path, string root) =>
        path.Equals(root, StringComparison.OrdinalIgnoreCase) ||
        path.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);

    static void RejectReparse(string path, string stopAt)
    {
        for (string? current = path; current != null; current = Path.GetDirectoryName(current))
        {
            if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("reparse point is not allowed for the local fixture: " + current);
            if (current.Equals(stopAt, StringComparison.OrdinalIgnoreCase)) return;
        }
    }

    static int Main(string[] args)
    {
        try
        {
            var opt = Options.Parse(args);
            if (!Path.IsPathFullyQualified(opt.Chrix) || !Path.IsPathFullyQualified(opt.Home) || !Path.IsPathFullyQualified(opt.Root))
                throw new ArgumentException("--chrix, --home and --root must be absolute paths");
            string root = Full(opt.Root);
            string home = Full(opt.Home);
            if (!Directory.Exists(root)) throw new ArgumentException("--root must be an existing directory");
            if (!Directory.Exists(home)) throw new ArgumentException("--home must be an existing directory");
            if (!Within(home, root)) throw new ArgumentException("--home must be inside --root (isolated test temp root only)");
            RejectReparse(home, root);
            if (opt.Action == "approve")
            {
                if (opt.Host.Length == 0) throw new ArgumentException("approve requires --host");
                if (!Path.IsPathFullyQualified(opt.Host)) throw new ArgumentException("--host must be absolute");
                string host = Full(opt.Host);
                if (!Directory.Exists(host)) throw new ArgumentException("--host must be an existing directory");
                if (!Within(host, root) || host.Equals(root, StringComparison.OrdinalIgnoreCase))
                    throw new ArgumentException("--host must be a dedicated directory inside --root (test temp root only)");
                RejectReparse(host, root);
            }
            // Workspace.Home is read from CHRIX_HOME on every call; set it before touching the product.
            Environment.SetEnvironmentVariable("CHRIX_HOME", home);
            var assembly = AssemblyLoadContext.Default.LoadFromAssemblyPath(Path.GetFullPath(opt.Chrix));
            var workspace = assembly.GetType("Chrix.Product.Workspace", throwOnError: true)!;
            var grants = assembly.GetType("Chrix.Product.LiveGrants", throwOnError: true)!;
            var get = workspace.GetMethod("Get", Any) ?? throw new MissingMethodException("Workspace.Get");
            object instance = get.Invoke(null, new object?[] { opt.Machine, null })
                ?? throw new InvalidOperationException("Workspace.Get returned null");
            object result = opt.Action == "approve" ? Approve(grants, instance, opt) : List(grants, instance);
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

    static object Approve(Type grants, object instance, Options opt)
    {
        // Pre-approval only: the public share.add RPC is what binds it through
        // LiveGrants.BindShare, so this fixture never bypasses the production path.
        // Snapshot the active sets so the caller can prove ApproveShare itself did not
        // activate anything (other shares may already be bound by earlier contract steps).
        var sharesBefore = Shares(grants, instance);
        var permissionsBefore = Permissions(grants, instance);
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
        return new Dictionary<string, object?>
        {
            ["action"] = "approve",
            ["machine"] = Prop(instance, "Name"),
            ["instanceId"] = Prop(instance, "Id"),
            ["approved"] = approved,
            ["sharesBefore"] = sharesBefore,
            ["shares"] = Shares(grants, instance),
            ["permissionsBefore"] = permissionsBefore,
            ["permissions"] = Permissions(grants, instance),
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
