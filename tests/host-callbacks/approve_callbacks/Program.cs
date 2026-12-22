// SPDX-License-Identifier: GPL-2.0-or-later
// Test-trust-boundary helper for tests/host-callbacks/run.py.
//
// It loads the real chrix.dll and invokes Chrix.Product.LiveGrants.ApproveCallbacks
// (or probes its reflected signature) without compiling against product internals.
// Only the machine created by the host-callbacks driver in its own temporary root
// and the driver's own Python PID are supplied. All authorization logic (callback
// alias vetting, handler process identity, DPAPI-sealed grant registry) runs inside
// the real product code; this is not a product entrypoint.
using System.Reflection;
using System.Runtime.Loader;
using System.Text.Json;

namespace HostCallbacks;

internal sealed record Options(string Action, string Chrix, string Home, string Machine, int Pid, string[] Commands)
{
    internal static Options Parse(string[] args)
    {
        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        var commands = new List<string>();
        for (int i = 0; i < args.Length; i++)
        {
            string key = args[i];
            if (key == "--command")
            {
                if (i + 1 >= args.Length) throw new ArgumentException("missing value for --command");
                commands.Add(args[++i]);
                continue;
            }
            if (!key.StartsWith("--", StringComparison.Ordinal) || i + 1 >= args.Length)
                throw new ArgumentException("expected --key value pairs");
            string value = args[++i];
            if (key == "--commands")
            {
                commands.AddRange(value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
                continue;
            }
            map[key[2..]] = value;
        }
        string action = map.GetValueOrDefault("action", "approve") ?? "approve";
        if (action is not ("approve" or "probe")) throw new ArgumentException("--action must be approve or probe");
        string chrix = map.TryGetValue("chrix", out string? c) && c.Length != 0
            ? c : throw new ArgumentException("missing --chrix");
        if (action == "probe")
            return new(action, chrix, "", "", 0, []);
        string home = map.TryGetValue("home", out string? h) && h.Length != 0
            ? h : throw new ArgumentException("missing --home");
        string machine = map.TryGetValue("machine", out string? m) && m.Length != 0
            ? m : throw new ArgumentException("missing --machine");
        if (!map.TryGetValue("pid", out string? pidText) || !int.TryParse(pidText, out int pid) || pid <= 0)
            throw new ArgumentException("missing or invalid --pid");
        if (commands.Count == 0) throw new ArgumentException("approve requires --commands or --command");
        return new(action, chrix, home, machine, pid, commands.ToArray());
    }
}

internal static class Program
{
    const BindingFlags Any = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static | BindingFlags.Instance;

    static int Main(string[] args)
    {
        try
        {
            var opt = Options.Parse(args);
            string chrix = Path.GetFullPath(opt.Chrix);
            if (!File.Exists(chrix)) throw new FileNotFoundException("chrix.dll not found", chrix);
            if (opt.Action == "probe") return Probe(chrix);
            Environment.SetEnvironmentVariable("CHRIX_HOME", opt.Home);
            var assembly = AssemblyLoadContext.Default.LoadFromAssemblyPath(chrix);
            var grants = assembly.GetType("Chrix.Product.LiveGrants", throwOnError: true)!;
            var workspace = assembly.GetType("Chrix.Product.Workspace", throwOnError: true)!;
            var get = workspace.GetMethod("Get", Any) ?? throw new MissingMethodException("Workspace.Get");
            object instance = get.Invoke(null, [opt.Machine, null])
                ?? throw new InvalidOperationException("Workspace.Get returned null");
            var approve = FindApprove(grants) ?? throw new MissingMethodException("LiveGrants.ApproveCallbacks");
            var parameters = approve.GetParameters();
            if (parameters.Length != 3)
                throw new InvalidOperationException($"unexpected ApproveCallbacks parameter count {parameters.Length}");
            object reference = approve.Invoke(null, [instance, opt.Commands, opt.Pid])
                ?? throw new InvalidOperationException("ApproveCallbacks returned null");
            string kind = Prop(reference, "Kind") as string ?? "";
            string grantRef = Prop(reference, "GrantRef") as string ?? "";
            if (kind != "hostCommands" || grantRef.Length != 32)
                throw new InvalidOperationException($"unexpected PermissionRef kind={kind} grantRef={grantRef}");
            Console.WriteLine(JsonSerializer.Serialize(new Dictionary<string, object?>
            {
                ["action"] = "approve",
                ["machine"] = Prop(instance, "Name"),
                ["instanceId"] = Prop(instance, "Id"),
                ["pid"] = opt.Pid,
                ["commands"] = opt.Commands,
                ["permissionRef"] = new Dictionary<string, object?> { ["kind"] = kind, ["grantRef"] = grantRef },
            }));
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

    static MethodInfo? FindApprove(Type grants) =>
        grants.GetMethods(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static)
            .SingleOrDefault(m => m.Name == "ApproveCallbacks" && m.GetParameters().Length == 3);

    static int Probe(string chrix)
    {
        var assembly = AssemblyLoadContext.Default.LoadFromAssemblyPath(chrix);
        var grants = assembly.GetType("Chrix.Product.LiveGrants", throwOnError: false);
        var approve = grants == null ? null : FindApprove(grants);
        var callbacks = assembly.GetType("Chrix.Product.HostCallbacks", throwOnError: false);
        var parameters = approve?.GetParameters().Select(p => p.ParameterType.FullName ?? p.ParameterType.Name).ToArray() ?? [];
        bool ok = approve != null && parameters.Length == 3 &&
            parameters[0] == "Chrix.Product.Instance" &&
            parameters[1] == "System.String[]" &&
            parameters[2] == "System.Int32" &&
            approve.ReturnType.Name == "PermissionRef";
        Console.WriteLine(JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["action"] = "probe",
            ["exists"] = approve != null,
            ["parameters"] = parameters,
            ["returnType"] = approve?.ReturnType.FullName,
            ["hostCallbacksType"] = callbacks?.FullName,
            ["ok"] = ok,
        }));
        return ok ? 0 : 2;
    }

    static object? Prop(object target, string name)
    {
        var property = target.GetType().GetProperty(name, BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)
            ?? throw new MissingMemberException(target.GetType().FullName, name);
        return property.GetValue(target);
    }
}
