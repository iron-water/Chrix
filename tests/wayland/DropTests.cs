// SPDX-License-Identifier: GPL-2.0-or-later
extern alias ChrixBroker;
using System.Globalization;
using System.Text;
using System.Text.Json;
using Chrix.Sdk;
using Chrix.Wayland;
using ChrixBroker::Chrix.Devices;
using ChrixBroker::Chrix.Product;

// Targeted regression for the broker side of host file drop:
// explicit approval + active 9P share + instanceId/epoch binding, no parent directory exposure.
static class DropTests
{
    static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { PropertyNameCaseInsensitive = true };
    static void Check(bool condition, string context) { if (!condition) throw new InvalidOperationException(context); }

    sealed record Grant(string InstanceId, string RunId, Guid ResourceSession, Guid Lease, uint LeaseGeneration, bool ClipboardText);
    sealed record DropDelivered(string Name, string GuestPath, long Bytes);
    sealed record DropSkipped(string Name, string Reason);
    sealed record DropReply(DropDelivered[]? Delivered, DropSkipped[]? Rejected, string? Error);

    // SYSTEM's temp directory can be inside the protected Windows tree. Use a
    // unique sibling of the test binary directory, outside both app and state.
    static string FixturePath(string kind) => Path.GetFullPath(Path.Combine(AppContext.BaseDirectory,
        "..", "chrix-g7-" + kind + "-" + Guid.NewGuid().ToString("N")));

    internal static async Task Run()
    {
        string root = Path.Combine(AppContext.BaseDirectory, "g7-drop-state-" + Guid.NewGuid().ToString("N"));
        string shareRoot = FixturePath("share");
        string sources = FixturePath("source");
        string? oldHome = Environment.GetEnvironmentVariable("CHRIX_HOME"), oldAssets = Environment.GetEnvironmentVariable("CHRIX_ASSETS");
        try
        {
            Directory.CreateDirectory(root);
            Directory.CreateDirectory(shareRoot);
            Environment.SetEnvironmentVariable("CHRIX_HOME", root);
            string manifest = Path.Combine(root, "manifest.json");
            Environment.SetEnvironmentVariable("CHRIX_ASSETS", manifest);
            string sha = new('a', 64);
            var assets = new Assets(1, "test.cpio", sha, "root.squashfs", sha, "blank.ext4", sha, Architecture: "amd64");
            foreach (string file in new[] { assets.Initrd, assets.Root, assets.Blank }) File.WriteAllBytes(Path.Combine(root, file), [1]);
            Workspace.Write(manifest, assets with { WaylandRelay = true });

            var record = Workspace.New("dropfixture", sha, "restricted", null, false, []) with { Architecture = "amd64" };
            Directory.CreateDirectory(Path.Combine(root, record.Name));
            Workspace.Write(Path.Combine(root, record.Name, "environment.json"), record);
            string grantRef = LiveGrants.ApproveShare(record, shareRoot, "/mnt/host", "rw");
            var binding = LiveGrants.BindShare(record, shareRoot, "/mnt/host", "rw");
            Check(binding.Reference.GrantRef == grantRef && binding.Reference.Mode == "rw", "operator approval binds the share");
            var host = new LiveResources(record, LiveGrants.OpenForLaunch(record), null);
            using var shareServer = new NinePShare(binding.HostPath, writable: true);
            shareServer.ValidateGrantRoot(binding.Reference.RootIdentity.VolumeSerial, binding.Reference.RootIdentity.FileId);
            host.ShareServer = shareServer;
            host.MarkMounted();

            using var lifetime = Workspace.AcquireLease(record.Name);
            string pipe = Workspace.Pipe(record);
            using var control = new Control(pipe, host);
            control.BeginRun(null, 1, false);
            using var runtime = new WaylandRuntime(record.Id, control.RunId, enabled: true, clipboardText: true);
            control.Wayland = runtime;
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            var token = deadline.Token;

            var attach = await Control.Request(pipe, new("wayland-present", "attach"), token);
            Check(attach.Exit == 0 && attach.Base64.Length != 0, "broker grants the display lease");
            var grant = JsonSerializer.Deserialize<Grant>(Convert.FromBase64String(attach.Base64), Json)
                ?? throw new InvalidOperationException("missing display grant");
            Check(grant.InstanceId == record.Id && grant.RunId == control.RunId, "grant belongs to this machine and run");
            using var endpoint = new WaylandEndpoint(grant.InstanceId, grant.RunId, grant.ResourceSession, grant.LeaseGeneration);
            using var display = endpoint.Attach(grant.ClipboardText, allowTextInput: true);
            using var serveStop = new CancellationTokenSource();
            var serve = WaylandPresentationServer.ServeAsync(endpoint, grant.ResourceSession,
                WaylandPresentationChannel.Name(grant.InstanceId, grant.RunId, grant.Lease), serveStop.Token);
            try
            {
                var session = new ResourceSession(null, null, null, runtime.Session, b => b, wayland: runtime.Dispatch);
                byte[] Call(ulong stream, uint command, byte[] body) => session.Dispatch(WaylandResource.Op, stream, command, body);
                var guest = new BrokerTests.Guest(new VsockDevice(b => b, wayland: Call));
                await Until(() => runtime.Status.Attached);
                ulong epoch = await guest.Hello(102, features: 3, expected: Status.Ok, negotiated: 3);
                await Until(() => runtime.Status.Connected && runtime.Status.Epoch == epoch);

                Directory.CreateDirectory(Path.Combine(sources, "secret", "nested"));
                string file1 = Path.Combine(sources, "secret", "nested", "hello.txt");
                File.WriteAllText(file1, "dropped-content-1");

                // Authorized drop: leaf name only, inside the approved share's drop directory.
                var (exit, b64) = await SendDrop(pipe, grant, epoch, record.Id, control.RunId, [file1], token);
                Check(exit == 0, "authorized drop succeeds");
                string raw = Encoding.UTF8.GetString(Convert.FromBase64String(b64));
                var reply = JsonSerializer.Deserialize<DropReply>(Convert.FromBase64String(b64), Json)!;
                Check(reply.Delivered is [{ Name: "hello.txt", GuestPath: "/mnt/host/drop/hello.txt", Bytes: 17 }] && reply.Rejected is { Length: 0 },
                    "drop returns only the guest-visible share path");
                Check(!raw.Contains(shareRoot, StringComparison.OrdinalIgnoreCase) && !raw.Contains(sources, StringComparison.OrdinalIgnoreCase) &&
                    !raw.Contains("secret", StringComparison.OrdinalIgnoreCase) && !raw.Contains("nested", StringComparison.OrdinalIgnoreCase),
                    "drop reply never leaks host or parent directory names");
                string dropDir = Path.Combine(shareRoot, "drop");
                Check(File.ReadAllText(Path.Combine(dropDir, "hello.txt")) == "dropped-content-1", "file copied into the approved share");
                Check(Directory.GetFileSystemEntries(dropDir).Length == 1, "only the leaf name is materialized, no parent directory tree");
                Check(!Directory.Exists(Path.Combine(shareRoot, "secret")) && !Directory.Exists(Path.Combine(shareRoot, "nested")),
                    "source parent directory is not shared or mirrored");

                // Identical re-drop is idempotent; a conflicting file gets a distinct name.
                (exit, b64) = await SendDrop(pipe, grant, epoch, record.Id, control.RunId, [file1], token);
                reply = JsonSerializer.Deserialize<DropReply>(Convert.FromBase64String(b64), Json)!;
                Check(exit == 0 && reply.Delivered is [{ Name: "hello.txt" }] && Directory.GetFileSystemEntries(dropDir).Length == 1,
                    "an identical re-drop reuses the same guest path");
                string other = Path.Combine(sources, "other");
                Directory.CreateDirectory(other);
                string file2 = Path.Combine(other, "hello.txt");
                File.WriteAllText(file2, "dropped-content-2");
                (exit, b64) = await SendDrop(pipe, grant, epoch, record.Id, control.RunId, [file2], token);
                reply = JsonSerializer.Deserialize<DropReply>(Convert.FromBase64String(b64), Json)!;
                Check(exit == 0 && reply.Delivered is [{ Name: "hello (2).txt", GuestPath: "/mnt/host/drop/hello (2).txt" }],
                    "a different file with the same leaf never overwrites the earlier drop");
                Check(File.ReadAllText(Path.Combine(dropDir, "hello.txt")) == "dropped-content-1" &&
                    File.ReadAllText(Path.Combine(dropDir, "hello (2).txt")) == "dropped-content-2", "both contents are preserved");

                // Reserved device names are prefixed; directories are rejected without exposing anything.
                string reserved = Path.Combine(sources, "CON.txt");
                File.WriteAllText(reserved, "reserved");
                (exit, b64) = await SendDrop(pipe, grant, epoch, record.Id, control.RunId, [reserved], token);
                reply = JsonSerializer.Deserialize<DropReply>(Convert.FromBase64String(b64), Json)!;
                Check(exit == 0 && reply.Delivered is [{ Name: "_CON.txt" }], "reserved device name is made safe");
                string folder = Path.Combine(sources, "secret", "nested");
                (exit, b64) = await SendDrop(pipe, grant, epoch, record.Id, control.RunId, [folder], token);
                reply = JsonSerializer.Deserialize<DropReply>(Convert.FromBase64String(b64), Json)!;
                Check(exit == 0 && reply.Delivered is { Length: 0 } && reply.Rejected is [{ } skipped] && skipped.Reason.Length != 0,
                    "a directory path is refused and nothing is written");

                // Unauthorized shapes: wrong epoch, lease, instance or run are all rejected without writing.
                int names = Directory.GetFileSystemEntries(dropDir).Length;
                Check((await SendDrop(pipe, grant, epoch + 1, record.Id, control.RunId, [file1], token)).Exit == 13, "stale epoch rejected");
                Check((await SendDrop(pipe, grant, epoch ^ 1UL << 32, record.Id, control.RunId, [file1], token)).Exit == 13,
                    "epoch with another lease generation rejected");
                Check((await SendDropRaw(pipe, Guid.NewGuid(), epoch, record.Id, control.RunId, [file1], token)).Exit == 13, "foreign lease rejected");
                Check((await SendDrop(pipe, grant, epoch, new string('9', 32), control.RunId, [file1], token)).Exit == 13, "foreign instance rejected");
                Check((await SendDrop(pipe, grant, epoch, record.Id, new string('8', 32), [file1], token)).Exit == 13, "foreign run rejected");
                Check((await SendDrop(pipe, grant, epoch, record.Id, control.RunId, [], token)).Exit == 22, "empty drop rejected");
                Check(Directory.GetFileSystemEntries(dropDir).Length == names, "rejected drops write nothing");

                // Share-variant rejections go through the same internal entry point the control pipe uses.
                var ro = await ReadOnlyShare(root, sha, file1, control.RunId, grant, epoch, runtime, token);
                Check(ro == 13, "read-only approved share refuses a drop");
                var absent = await NoShare(root, sha, control.RunId, grant, epoch, runtime, file1, token);
                Check(absent == 13, "machine without an approved share refuses a drop");
                var notReady = await NotReadyShare(record, host, shareServer, control.RunId, grant, epoch, runtime, file1, token);
                Check(notReady == 11, "unverified share mount refuses a drop");
                var wrongAnchor = await WrongAnchor(record, sha, control.RunId, grant, epoch, runtime, file1, token);
                Check(wrongAnchor == 13, "share anchor identity mismatch refuses a drop");

                // Parking and display revocation end the permit too.
                await runtime.SetParkedAsync(true);
                Check((await SendDrop(pipe, grant, epoch, record.Id, control.RunId, [file1], token)).Exit == 13, "parked display refuses a drop");
                await runtime.SetParkedAsync(false);
                runtime.Configure(false, false);
                Check((await SendDrop(pipe, grant, epoch, record.Id, control.RunId, [file1], token)).Exit == 13, "revoked display refuses a drop");

                // Removing the operator approval removes the authority for the live binding.
                Check(LiveGrants.RemoveShare(record, grantRef), "share approval removal succeeds");
                Check((await SendDrop(pipe, grant, epoch, record.Id, control.RunId, [file1], token)).Exit == 13, "removed approval refuses a drop");
            }
            finally
            {
                serveStop.Cancel();
                try { await serve; } catch (OperationCanceledException) { }
            }
            Console.WriteLine("PASS G7 drop: approved 9P share drop, leaf-only guest path, idempotent re-drop, epoch/instance/lease binding, ro/no-share/unverifed/anchor/park/revoke/removal rejections");
        }
        finally
        {
            Environment.SetEnvironmentVariable("CHRIX_HOME", oldHome);
            Environment.SetEnvironmentVariable("CHRIX_ASSETS", oldAssets);
            try { Directory.Delete(root, recursive: true); } catch (IOException) { }
            try { Directory.Delete(shareRoot, recursive: true); } catch (IOException) { }
            try { Directory.Delete(sources, recursive: true); } catch (IOException) { }
        }
    }

    static byte[] Payload(string instanceId, string runId, Guid lease, ulong epoch, string[] files) =>
        JsonSerializer.SerializeToUtf8Bytes(new { instanceId, runId, lease = lease.ToString("N"), epoch = epoch.ToString(CultureInfo.InvariantCulture), files });

    static async Task<(int Exit, string Base64)> SendDrop(string pipe, Grant grant, ulong epoch, string instanceId, string runId, string[] files, CancellationToken token) =>
        await SendDropRaw(pipe, grant.Lease, epoch, instanceId, runId, files, token);

    static async Task<(int Exit, string Base64)> SendDropRaw(string pipe, Guid lease, ulong epoch, string instanceId, string runId, string[] files, CancellationToken token)
    {
        var operation = new Operation("wayland-drop", "", Convert.ToBase64String(Payload(instanceId, runId, lease, epoch, files)), 25);
        var outcome = await Control.Request(pipe, operation, token);
        return (outcome.Exit, outcome.Base64);
    }

    static Operation DropOperation(string instanceId, string runId, Guid lease, ulong epoch, string[] files) =>
        new("wayland-drop", "", Convert.ToBase64String(Payload(instanceId, runId, lease, epoch, files)), 25);

    static async Task<int> ReadOnlyShare(string root, string sha, string file,
        string runId, Grant grant, ulong epoch, WaylandRuntime runtime, CancellationToken token)
    {
        string share = FixturePath("share-ro");
        Directory.CreateDirectory(share);
        try
        {
            var machine = Workspace.New("dropro", sha, "restricted", null, false, []) with { Architecture = "amd64" };
            Directory.CreateDirectory(Path.Combine(root, machine.Name));
            Workspace.Write(Path.Combine(root, machine.Name, "environment.json"), machine);
            _ = LiveGrants.ApproveShare(machine, share, "/mnt/host", "ro");
            var binding = LiveGrants.BindShare(machine, share, "/mnt/host", "ro");
            var host = new LiveResources(machine, LiveGrants.OpenForLaunch(machine), null);
            using var server = new NinePShare(binding.HostPath, writable: false);
            host.ShareServer = server;
            host.MarkMounted();
            var result = await WaylandDrop.Handle(host, runtime, runId, DropOperation(machine.Id, runId, grant.Lease, epoch, [file]), token);
            return result.Exit;
        }
        finally { try { Directory.Delete(share, recursive: true); } catch (IOException) { } }
    }

    static async Task<int> NoShare(string root, string sha,
        string runId, Grant grant, ulong epoch, WaylandRuntime runtime, string file, CancellationToken token)
    {
        var machine = Workspace.New("dropnone", sha, "restricted", null, false, []) with { Architecture = "amd64" };
        Directory.CreateDirectory(Path.Combine(root, machine.Name));
        Workspace.Write(Path.Combine(root, machine.Name, "environment.json"), machine);
        var host = new LiveResources(machine, new LiveGrants.LaunchGrants([], [], null, false, null, null), null);
        var result = await WaylandDrop.Handle(host, runtime, runId, DropOperation(machine.Id, runId, grant.Lease, epoch, [file]), token);
        return result.Exit;
    }

    static async Task<int> NotReadyShare(Instance record, LiveResources host, NinePShare server,
        string runId, Grant grant, ulong epoch, WaylandRuntime runtime, string file, CancellationToken token)
    {
        var cold = new LiveResources(record, LiveGrants.OpenForLaunch(record), null) { ShareServer = server };
        var result = await WaylandDrop.Handle(cold, runtime, runId, DropOperation(record.Id, runId, grant.Lease, epoch, [file]), token);
        return result.Exit;
    }

    static async Task<int> WrongAnchor(Instance record, string sha,
        string runId, Grant grant, ulong epoch, WaylandRuntime runtime, string file, CancellationToken token)
    {
        string other = FixturePath("share-other");
        Directory.CreateDirectory(other);
        try
        {
            var host = new LiveResources(record, LiveGrants.OpenForLaunch(record), null);
            using var foreign = new NinePShare(other, writable: true);
            host.ShareServer = foreign;
            host.MarkMounted();
            var result = await WaylandDrop.Handle(host, runtime, runId, DropOperation(record.Id, runId, grant.Lease, epoch, [file]), token);
            return result.Exit;
        }
        finally { try { Directory.Delete(other, recursive: true); } catch (IOException) { } }
    }

    static async Task Until(Func<bool> check)
    {
        long until = Environment.TickCount64 + 2000;
        while (!check())
        {
            Check(Environment.TickCount64 < until, "presentation state did not converge");
            await Task.Delay(5);
        }
    }
}
