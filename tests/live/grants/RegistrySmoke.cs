// SPDX-License-Identifier: GPL-2.0-or-later
using System.Runtime.InteropServices;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace Chrix.Product;

// Only machine registration is a fixture. LiveGrants, Win32 identities, directory ACLs,
// DPAPI, host command validation and compute policy parsing are the product's actual code.
internal sealed record Instance(string Name, string Id);
internal static class Workspace
{
    internal static string Home = "";
    internal static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    internal static readonly Dictionary<string, Instance> Machines = new(StringComparer.Ordinal);
    internal static string Name(string name) => name is "parent" or "child" or "after" or "invalid" ? name : throw new ArgumentException();
    internal static Instance Get(string name, string? expectedId = null)
    {
        var machine = Machines[Name(name)];
        return expectedId == null || machine.Id == expectedId ? machine : throw new UnauthorizedAccessException();
    }
    internal static FileStream AcquireLease(string name) => new(Path.Combine(Home, Name(name), "lease"), FileMode.OpenOrCreate,
        FileAccess.ReadWrite, FileShare.None);
}

internal static class RegistrySmoke
{
    static Instance Register(string name)
    {
        var x = new Instance(name, Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Path.Combine(Workspace.Home, name));
        Workspace.Machines[name] = x;
        return x;
    }

    static void Check(bool value, string test) { if (!value) throw new InvalidOperationException(test); }
    static void Reject<T>(Action run, string test) where T : Exception
    {
        try { run(); }
        catch (T) { return; }
        throw new InvalidOperationException("Expected rejection: " + test);
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern SafeFileHandle CreateFileW(string path, uint access, FileShare share, nint security, uint creation, uint flags, nint template);

    static void Run(string fixture)
    {
        Workspace.Home = Path.Combine(fixture, "home");
        var parent = Register("parent");
        var child = Register("child");
        var after = Register("after");
        var invalid = Register("invalid");
        string sharePath = Directory.CreateDirectory(Path.Combine(fixture, "share")).FullName;
        string alternate = Directory.CreateDirectory(Path.Combine(fixture, "other")).FullName;
        Check(LiveGrants.OpenForLaunch(parent).Permissions.Length == 0 && LiveGrants.ListShares(parent).Length == 0, "new machine is unprivileged");
        Reject<InvalidDataException>(() => LiveGrants.BindShare(parent, sharePath, "/mnt/host", "rw"), "unapproved host share");
        Reject<LiveGrants.UnsupportedMountException>(() => LiveGrants.ApproveShare(parent, sharePath, "/mnt/project", "rw"),
            "do not approve a mount the real init cannot expose");
        Reject<ArgumentException>(() => LiveGrants.ApproveEgress(parent, ["*.example.invalid"]), "egress scope is exact");

        var host = LiveGrants.ApproveHostCommands(parent, ["hello=builtin:echo"]);
        var proxy = LiveGrants.ApproveEgress(parent, ["sink.example.invalid"]);
        var shm = LiveGrants.ApproveSharedMemory(parent);
        var compute = LiveGrants.ApproveCompute(parent, new(["test=127.0.0.1:4887@18487"], EnableShm: true));
        Check(LiveGrants.ListPermissions(parent).Length == 0, "operator approvals not auto-bound");
        Reject<InvalidDataException>(() => LiveGrants.BindPermissions(child, [host]), "different instance cannot bind reference");
        Reject<InvalidDataException>(() => LiveGrants.BindPermissions(parent, [compute]), "compute cannot implicitly obtain SHM");
        Reject<InvalidDataException>(() => LiveGrants.BindPermissions(parent, [host with { Kind = "egress" }]), "reference type is immutable");
        Check(LiveGrants.BindPermissions(parent, [host, proxy, shm, compute]).Length == 4, "binding commits all four permissions");
        Reject<InvalidDataException>(() => LiveGrants.BindPermissions(parent, [host, proxy with { GrantRef = Guid.NewGuid().ToString("N") }]),
            "reject entire invalid batch");
        Check(LiveGrants.ListPermissions(parent).Length == 4, "invalid change kept prior set");

        string approvedShare = LiveGrants.ApproveShare(parent, sharePath, "/mnt/host", "rw");
        Reject<InvalidDataException>(() => LiveGrants.BindShare(parent, alternate, "/mnt/host", "rw"), "operator authorized exact root");
        var bound = LiveGrants.BindShare(parent, sharePath, "/mnt/host", "rw");
        Check(bound.Reference.GrantRef == approvedShare && LiveGrants.MountArgument(bound.Reference) == " chrix.share=rw:host",
            "same grant meaning preserves reference and matches the actual boot mount");
        using (var anchor = CreateFileW(sharePath, 0xa0, FileShare.ReadWrite, 0, 3, 0x0220_0000, 0))
            LiveGrants.VerifyShareAnchor(bound.Reference, anchor);
        var captured = LiveGrants.OpenForLaunch(parent);
        Check(captured.HostCommands is ["hello=builtin:echo"] && captured.AllowShm && captured.Compute is { EnableShm: true }, "approved runtime configuration");
        Check(captured.Egress is { Mode: "strict", BlockDirectEgress: true, PolicyFile: null, SecretSpecs: null }, "strict egress without secret fields");
        string metadata = JsonSerializer.Serialize(new { grants = captured.Permissions, shares = captured.Shares.Select(s => s.Reference).ToArray() }, Workspace.Json);
        Check(!metadata.Contains("hostPath") && !metadata.Contains("hello") && !metadata.Contains("sink.example.invalid") &&
            !metadata.Contains("127.0.0.1:4887"), "only non-sensitive share and permission metadata");

        // Source may have a live lease of its own. The test reserves the child solely for this operation.
        using (var runningSource = Workspace.AcquireLease(parent.Name))
        {
            var fork = LiveGrants.Reissue(parent, child, captured.Permissions, [bound.Reference],
                p => p.Kind != "sharedMemory", _ => "ro");
            Check(!fork.AllowShm && fork.Compute == null, "child narrowing dropped dependent compute");
            Check(fork.Permissions.Length == 2 && !fork.Permissions.Intersect(captured.Permissions).Any(), "child grants are fresh and reduced");
            Check(fork.Shares is [{ Reference.Mode: "ro" }] && fork.Shares[0].Reference.GrantRef != bound.Reference.GrantRef &&
                fork.Shares[0].Reference.RootIdentity == bound.Reference.RootIdentity, "same root, fresh narrower child share");
            LiveGrants.RetireRuntimeGrants(parent, "network");
        }
        Check(LiveGrants.RevokeApproval(parent, shm.GrantRef), "host revoked the source's SHM");
        var later = LiveGrants.Reissue(parent, after, captured.Permissions, [bound.Reference]);
        Check(later.Permissions is [{ Kind: "hostCommands" }] && later.Egress == null && later.Compute == null,
            "old references could not reissue revoked permissions");
        Check(LiveGrants.ListPermissions(child).Length == 2, "previously issued independent child grants unchanged");

        Directory.Move(sharePath, sharePath + "-saved");
        Directory.CreateDirectory(sharePath);
        Reject<InvalidDataException>(() => LiveGrants.Reissue(parent, invalid, captured.Permissions, [bound.Reference]), "changed object at saved share path");
        Check(LiveGrants.ListPermissions(invalid).Length == 0, "failed restore did not publish permissions");
        Directory.Delete(sharePath);
        Directory.Move(sharePath + "-saved", sharePath);

        LiveGrants.Forget(after);
        Check(LiveGrants.OpenForLaunch(after).Permissions.Length == 0 && LiveGrants.ListShares(after).Length == 0, "roll back only the owned child");
        Check(LiveGrants.ListShares(parent).Length == 1, "parent unchanged by child cleanup");
        Check(LiveGrants.BindPermissions(parent, []).Length == 0, "empty request revokes active permissions");
        Reject<InvalidDataException>(() => LiveGrants.BindPermissions(parent, [host]), "removed reference cannot be reactivated");
        Check(LiveGrants.RemoveShare(parent, bound.Reference.GrantRef), "detach the preapproved share");
        Check(Directory.Exists(sharePath), "detach never deletes host root");
        var replacement = Register("parent");
        Reject<UnauthorizedAccessException>(() => LiveGrants.OpenForLaunch(parent), "replaced instance isn't adopted");
        Check(LiveGrants.OpenForLaunch(replacement).Permissions.Length == 0, "new identity has no ambient grants");
    }

    public static int Main(string[] args)
    {
        if (!OperatingSystem.IsWindows()) { Console.WriteLine("SKIP: requires Windows"); return 0; }
        if (args.Length != 1 || !Directory.Exists(args[0])) throw new ArgumentException("Pass an existing scratch parent.");
        string fixture = Directory.CreateDirectory(Path.Combine(Path.GetFullPath(args[0]), ".p1grants-" + Guid.NewGuid().ToString("N"))).FullName;
        try { Run(fixture); Console.WriteLine("PASS P1grants registry: real ACL/DPAPI, bound identity, revoke/reissue and rollback"); return 0; }
        finally { Directory.Delete(fixture, recursive: true); }
    }
}
