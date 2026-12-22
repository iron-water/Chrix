// SPDX-License-Identifier: GPL-2.0-or-later
// Real-daemon desktop-flow regression for the shared P5 management view.
//
// Drives the product ChrixManagementView (the same Avalonia control hosted by
// Chrix.Desktop in standalone mode and by the FuFuCode App face in workspace mode)
// in Avalonia Headless against a real chrixd started on a private random pipe with
// a fresh isolated CHRIX_HOME, CHRIX_ASSETS/CHRIX_RUNTIME from a trusted bundle.
// Flow: create -> terminal -> checkpoint -> fork -> branch switch -> two-client
// state sync (standalone operator A + workspace-policy host B).
//
// Safety: never uses the default chrix-<SID> pipe, never reuses the caller's
// CHRIX_HOME, never touches machines outside the fresh isolated home, removes its
// temp root (kept only with --keep or on failure).
//
// Usage: DesktopFlow.Tests CHRIX_BUNDLE_DIR ISOLATED_ARTIFACTS_DIR [--keep]
using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Interactivity;
using Avalonia.LogicalTree;
using Avalonia.Themes.Fluent;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Chrix.Sdk;
using Chrix.Ui;

namespace Chrix.DesktopFlow.Tests;

public sealed class TestApp : Application
{
    public override void Initialize() => Styles.Add(new FluentTheme());
}

internal static class Program
{
    static readonly List<string> Checks = [];
    static readonly List<object> Steps = [];
    static readonly Stopwatch Clock = Stopwatch.StartNew();

    [STAThread]
    static int Main(string[] args)
    {
        if (!OperatingSystem.IsWindows() || args.Length is < 2 or > 3 || (args.Length == 3 && args[2] != "--keep"))
        {
            Console.Error.WriteLine("usage: DesktopFlow.Tests CHRIX_BUNDLE_DIR ISOLATED_ARTIFACTS_DIR [--keep]");
            return 2;
        }
        string bundle = Path.GetFullPath(args[0]);
        string artifacts = Path.GetFullPath(args[1]);
        bool keep = args.Length == 3;
        Directory.CreateDirectory(artifacts);
        AppBuilder.Configure<TestApp>().UseHeadless(new AvaloniaHeadlessPlatformOptions()).SetupWithoutStarting();
        AvaloniaSynchronizationContext.InstallIfNeeded();

        string token = Guid.NewGuid().ToString("N")[..8];
        string parent = "dfp-" + token, child = "dfc-" + token, tag = "cpt-" + token, marker = "dfmark-" + token;
        Daemon? daemon = null;
        PageHost? a = null, b = null;
        MachineClient? observer = null;
        bool failed = false;
        string? failure = null;
        try
        {
            RequireBundle(bundle);
            string tempRoot = Path.Combine(artifacts, "runs", "flow-" + token);
            Directory.CreateDirectory(tempRoot);
            AssertIsolated(tempRoot);
            daemon = new Daemon(bundle, tempRoot, token);
            Check(daemon.Pipe.StartsWith("chrix-p5conf-", StringComparison.Ordinal) && daemon.Pipe != MachineClient.ResolvePipeName(),
                "daemon runs on a private random pipe, never the default chrix-<SID> pipe");
            Check(IsWithin(daemon.Home, tempRoot) && IsWithin(tempRoot, artifacts),
                "daemon CHRIX_HOME is a fresh directory inside the private artifacts dir");
            Note("daemon", new { pipe = daemon.Pipe, home = daemon.Home, temp = tempRoot, bundle, chrixDllSha256 = Sha256(Path.Combine(bundle, "chrix.dll")) });

            observer = WaitForDaemon(daemon);
            var caps = observer.Capabilities;
            Note("capabilities", caps.Order(StringComparer.Ordinal).ToArray());
            foreach (string need in new[] { "pty", "snapshots", "machineRevision", "events", "imageCatalog", "liveFork" })
                Check(caps.Contains(need), "daemon advertises " + need);

            // A: Desktop-style standalone operator. B: FuFuCode-style workspace host with a
            // trusted host policy fixture that binds only the exact created instance.
            var policy = new Policy();
            a = new PageHost(ChrixUiHostOptions.Standalone(ct => MachineClient.ConnectAsync(daemon.Pipe, ct)));
            b = new PageHost(ChrixUiHostOptions.Workspace(ct => MachineClient.ConnectAsync(daemon.Pipe, ct), policy));
            Wait(() => a.Label("ConnectionState").Contains("events + reconciliation", StringComparison.Ordinal), "A negotiates events");
            Wait(() => b.Label("ConnectionState").Contains("events + reconciliation", StringComparison.Ordinal), "B negotiates events");
            Step("clients connected (standalone + workspace, events)");

            // ---- create (A, real chrixd: machine.create copies the blank overlay template) ----
            a.Open(0);
            a.Find<TextBox>("CreateName").Text = parent;
            a.Find<TextBox>("CreateCpus").Text = "1";
            a.Find<TextBox>("CreateRam").Text = "512";
            a.Click("CreateMachine");
            // The created machine is auto-selected (the feedback line is cleared by that selection).
            Wait(() => a.Label("SelectedMachine").StartsWith(parent + " ", StringComparison.Ordinal) &&
                a.Label("SelectedMachine").Contains("Stopped", StringComparison.Ordinal), "A selects the created machine", 120000);
            var made = ReadMachine(observer, parent);
            var parentKey = new ChrixMachineIdentity(Text(made, "name"), Text(made, "instanceId"));
            Check(parentKey.Name == parent && IsInstanceId(parentKey.InstanceId), "machine identity is the exact created instance");
            Check(Text(made, "arch") == "amd64" && made.GetProperty("cpus").GetInt32() == 1 &&
                made.GetProperty("ramMiB").GetInt32() == 512 && Text(made, "state") == "stopped", "created receipt matches the wizard");
            string firstRevision = Text(made, "revision");
            Check(IsHex64(firstRevision), "machine receipt carries a machineRevision");
            Step("create parent machine on real daemon");

            // ---- B workspace binding + dual-client inventory ----
            policy.Bound = parentKey;
            b.View.SetWorkspaceMachines([parentKey]);
            Wait(() => b.HasMachine(parent), "B workspace binding shows the exact instance", 30000);
            b.Select(parent);
            Wait(() => b.Label("SelectedMachine").StartsWith(parent + " ", StringComparison.Ordinal) &&
                b.Label("SelectedMachine").Contains("Stopped", StringComparison.Ordinal), "B selects the bound machine", 20000);
            Check(b.Find<TabControl>("ManagementPages").Items.Count == 9, "all 9 P5 pages hosted in both clients");
            Step("workspace binding created on B from the created identity");

            // ---- terminal (A): real start boots the guest, PTY opens over paired raw streams ----
            a.Click("StartMachine");
            Wait(() => a.Label("SelectedMachine").Contains("Running", StringComparison.Ordinal), "A machine reaches Running", 120000);
            Wait(() => b.Label("SelectedMachine").Contains("Running", StringComparison.Ordinal), "B sees Running (dual-client events)", 30000);
            Check(Text(ReadMachine(observer, parent), "state") == "running", "daemon reports the machine running");
            a.Open(2);
            a.Click("OpenTerminal");
            Wait(() => a.Label("TerminalState").Contains("Guest PTY on " + parent, StringComparison.Ordinal), "A opens a guest PTY", 60000);
            a.Find<TextBox>("TerminalText").Text = "echo " + marker;
            a.Click("SendTerminal");
            Wait(() => a.Find<TextBox>("TerminalOutput").Text?.Contains(marker, StringComparison.Ordinal) == true, "guest shell echoes the marker", 30000);
            a.Click("CloseTerminal");
            Wait(() => a.Label("TerminalState").Contains("disconnected", StringComparison.Ordinal), "terminal closes", 20000);
            Step("guest terminal open/send/close on real guest");

            // ---- checkpoint (cold) ----
            a.Open(0);
            a.Click("StopMachine");
            Wait(() => a.Label("SelectedMachine").Contains("Stopped", StringComparison.Ordinal), "A machine stops", 90000);
            Wait(() => b.Label("SelectedMachine").Contains("Stopped", StringComparison.Ordinal), "B sees Stopped (dual-client events)", 30000);
            a.Open(3);
            a.Find<CheckBox>("SnapshotLive").IsChecked = false;
            a.Find<TextBox>("CheckpointTag").Text = tag;
            a.Click("Checkpoint");
            Wait(() => a.Label("OperationState").Contains("Checkpoint created", StringComparison.Ordinal), "A creates a cold checkpoint", 90000);
            Wait(() => a.Find<ListBox>("Checkpoints").Items.Any(i => i?.ToString()?.StartsWith(tag, StringComparison.Ordinal) == true),
                "checkpoint listed in the shared view", 30000);
            var snapshots = Call(observer, "snapshot.list", new { name = parent, expectedId = parentKey.InstanceId, limit = 64 });
            Check(snapshots.GetProperty("snapshots").EnumerateArray().Any(s => Text(s, "tag") == tag && Text(s, "kind") == "cold" && Text(s, "arch") == "amd64"),
                "daemon confirms the cold checkpoint");
            Step("cold checkpoint on real daemon");

            // ---- fork (cold) ----
            a.Find<TextBox>("BranchName").Text = child;
            a.Click("Fork");
            Wait(() => a.Label("OperationState").Contains("Branch " + child + " created", StringComparison.Ordinal), "A forks a branch machine", 90000);
            var childMachine = ReadMachine(observer, child);
            var childKey = new ChrixMachineIdentity(Text(childMachine, "name"), Text(childMachine, "instanceId"));
            Check(childKey.InstanceId != parentKey.InstanceId && IsInstanceId(childKey.InstanceId), "fork child has a fresh instance");
            Check(Text(childMachine, "state") == "stopped" && childMachine.GetProperty("cpus").GetInt32() == 1 &&
                childMachine.GetProperty("ramMiB").GetInt32() == 512, "fork child inherited the source configuration");
            var tree = Call(observer, "snapshot.tree", new { name = parent });
            Check(tree.GetProperty("nodes").EnumerateArray().Any(n => Text(n, "name") == child && Text(n, "parent") == parent && Text(n, "kind") == "cold"),
                "daemon branch tree links the child to the parent");
            Wait(() => a.HasMachine(child), "A inventory lists the fork child", 30000);
            Step("cold fork on real daemon");

            // ---- branch switch through the visible fork tree (A standalone full view) ----
            Wait(() => a.Find<ListBox>("BranchTree").Items.Any(i => i?.ToString()?.Contains(child, StringComparison.Ordinal) == true),
                "branch tree lists the child", 30000);
            a.SelectTreeItem("BranchTree", text => text.Contains(child, StringComparison.Ordinal));
            a.Click("SwitchBranch");
            Wait(() => a.Label("SelectedMachine").StartsWith(child + " ", StringComparison.Ordinal), "tree switch selects the branch machine", 20000);
            Wait(() => a.Find<ListBox>("BranchTree").Items.Any(i => i?.ToString()?.Trim() == parent),
                "branch tree still lists the parent node", 20000);
            a.SelectTreeItem("BranchTree", text => text.Trim() == parent);
            a.Click("SwitchBranch");
            Wait(() => a.Label("SelectedMachine").StartsWith(parent + " ", StringComparison.Ordinal), "tree switch returns to the parent", 20000);
            Step("fork-tree branch switch (child then parent)");

            // ---- dual-client consistency: binding mask, events, settings patch ----
            b.Find<CheckBox>("ShowAll").IsChecked = true;
            Wait(() => b.HasMachine(child), "B shows the fork child only as inventory under Show All", 30000);
            b.Find<CheckBox>("ShowAll").IsChecked = false;
            Wait(() => !b.HasMachine(child), "B workspace mask hides the child again", 30000);
            b.Select(parent);
            b.Open(7);
            b.Find<TextBox>("ConfigCpus").Text = "2";
            Dispatcher.UIThread.RunJobs();
            b.Click("ApplyConfiguration");
            Wait(() => b.Label("OperationState").Contains("Machine settings applied", StringComparison.Ordinal), "B applies a stopped-machine setting through the host policy", 60000);
            Check(policy.Last?.Parameters.GetProperty("expectedRevision").GetString() == firstRevision,
                "the normal apply pins the loaded edit object's revision");
            Wait(() => a.Label("SelectedMachine").Contains("2 vCPU", StringComparison.Ordinal), "A observes the setting change (dual-client)", 30000);
            var configured = ReadMachine(observer, parent);
            Check(configured.GetProperty("cpus").GetInt32() == 2 && Text(configured, "revision") != firstRevision, "daemon applied the CPU change with a new revision");
            b.Find<TextBox>("ConfigRam").Text = "768";
            Dispatcher.UIThread.RunJobs();
            b.Click("ApplyConfiguration");
            Wait(() => a.Label("SelectedMachine").Contains("768 MiB", StringComparison.Ordinal), "A observes the RAM change (dual-client)", 60000);
            Check(ReadMachine(observer, parent).GetProperty("ramMiB").GetInt32() == 768, "daemon applied the RAM change");
            Check(policy.Last?.Parameters.GetProperty("expectedRevision").GetString() == Text(configured, "revision"),
                "the follow-up apply uses the receipt revision of the previous apply");
            Check(policy.Authorizations >= 2 && policy.Guards >= 2 && policy.Last?.Machine == parentKey, "workspace policy authorized and guarded each mutation");
            Step("two-client state sync (events + settings patch)");

            // ---- concurrent configure must be rejected under the loaded draft revision ----
            string draftRevision = Text(ReadMachine(observer, parent), "revision");
            b.Find<TextBox>("ConfigCpus").Text = "4";
            Dispatcher.UIThread.RunJobs();
            // A concurrent client (raw SDK, real machineRevision CAS) changes CPU and RAM
            // after the draft was loaded from the previous object.
            var concurrent = Call(observer, "machine.configure", new { name = parent, expectedId = parentKey.InstanceId,
                cpus = 1, ramMiB = 640, expectedRevision = draftRevision });
            string concurrentRevision = Text(concurrent, "revision");
            Check(concurrent.GetProperty("cpus").GetInt32() == 1 && concurrent.GetProperty("ramMiB").GetInt32() == 640 &&
                concurrentRevision != draftRevision, "concurrent client changed CPU and RAM with a new revision");
            Wait(() => b.Label("SelectedMachine").Contains("1 vCPU", StringComparison.Ordinal) &&
                b.Label("SelectedMachine").Contains("640 MiB", StringComparison.Ordinal), "B sees the concurrent configuration (events)", 30000);
            Check(b.Find<TextBox>("ConfigCpus").Text == "4", "the active CPU draft survives reconciliation");
            Check(b.Find<TextBox>("ConfigRam").Text == "640", "the untouched RAM field follows the concurrent receipt");
            b.Click("ApplyConfiguration");
            Wait(() => b.Label("OperationState").Contains("State conflict", StringComparison.Ordinal),
                "stale draft revision is rejected by the daemon CAS", 30000);
            Check(policy.Last?.Parameters.GetProperty("expectedRevision").GetString() == draftRevision &&
                policy.Last.Parameters.GetProperty("cpus").GetInt32() == 4 &&
                policy.Last.Parameters.GetProperty("ramMiB").GetInt32() == 640,
                "stale request carried the loaded-object revision and the whole draft");
            var conflicted = ReadMachine(observer, parent);
            Check(conflicted.GetProperty("cpus").GetInt32() == 1 && conflicted.GetProperty("ramMiB").GetInt32() == 640 &&
                Text(conflicted, "revision") == concurrentRevision,
                "rejected stale draft neither overwrote the concurrent change nor applied RAM");
            Dispatcher.UIThread.RunJobs();
            b.Click("ApplyConfiguration");
            Wait(() => b.Label("OperationState").Contains("Machine settings applied", StringComparison.Ordinal),
                "explicit retry after conflict applies the draft", 30000);
            Wait(() => a.Label("SelectedMachine").Contains("4 vCPU", StringComparison.Ordinal) &&
                a.Label("SelectedMachine").Contains("640 MiB", StringComparison.Ordinal), "A observes the rebased apply (dual-client)", 30000);
            var retried = ReadMachine(observer, parent);
            Check(retried.GetProperty("cpus").GetInt32() == 4 && retried.GetProperty("ramMiB").GetInt32() == 640 &&
                Text(retried, "revision") != concurrentRevision, "daemon applied the explicit retry against the observed revision");
            Check(policy.Last?.Parameters.GetProperty("expectedRevision").GetString() == concurrentRevision &&
                !policy.Last.Parameters.TryGetProperty("ramMiB", out _) && policy.Last.Parameters.GetProperty("cpus").GetInt32() == 4,
                "retry used the rebased revision and kept the concurrent RAM value");
            Step("concurrent configure rejected; explicit rebase retry applies without losing the other client's change");

            // ---- clean draft follows the refreshed object: next edit pins the current revision ----
            string retryRevision = Text(ReadMachine(observer, parent), "revision");
            var moved = Call(observer, "machine.configure", new { name = parent, expectedId = parentKey.InstanceId,
                cpus = 2, expectedRevision = retryRevision });
            string movedRevision = Text(moved, "revision");
            Check(movedRevision != retryRevision, "fixture moved the revision with a clean draft");
            Wait(() => b.Find<TextBox>("ConfigCpus").Text == "2" &&
                b.Label("SelectedMachine").Contains("2 vCPU", StringComparison.Ordinal),
                "a clean draft follows the concurrent receipt", 30000);
            b.Find<TextBox>("ConfigRam").Text = "800";
            Dispatcher.UIThread.RunJobs();
            b.Click("ApplyConfiguration");
            Wait(() => b.Label("OperationState").Contains("Machine settings applied", StringComparison.Ordinal),
                "the next edit applies cleanly against the refreshed object", 30000);
            Check(policy.Last?.Parameters.GetProperty("expectedRevision").GetString() == movedRevision &&
                policy.Last.Parameters.GetProperty("ramMiB").GetInt32() == 800 && !policy.Last.Parameters.TryGetProperty("cpus", out _),
                "clean draft baseline followed the refreshed revision without a spurious conflict");
            Wait(() => a.Label("SelectedMachine").Contains("2 vCPU", StringComparison.Ordinal) &&
                a.Label("SelectedMachine").Contains("800 MiB", StringComparison.Ordinal), "A observes the final configuration", 30000);
            Step("clean draft follows the refreshed revision; next edit applies without a spurious conflict");

            // ---- cleanup through the shared view: drop checkpoint, delete child, delete parent ----
            a.Open(3);
            Wait(() => a.Find<ListBox>("Checkpoints").Items.Any(i => i?.ToString()?.StartsWith(tag, StringComparison.Ordinal) == true), "checkpoint still listed", 30000);
            var checkpoints = a.Find<ListBox>("Checkpoints");
            checkpoints.SelectedItem = checkpoints.Items.Single(i => i?.ToString()?.StartsWith(tag, StringComparison.Ordinal) == true);
            a.Find<CheckBox>("ConfirmDrop").IsChecked = true;
            Dispatcher.UIThread.RunJobs();
            a.Click("DropCheckpoint");
            Wait(() => a.Label("OperationState").Contains("Checkpoint removed", StringComparison.Ordinal), "A drops the checkpoint", 60000);
            Check(Call(observer, "snapshot.list", new { name = parent, expectedId = parentKey.InstanceId, limit = 64 })
                .GetProperty("snapshots").GetArrayLength() == 0, "daemon has no checkpoint left");
            a.Open(0);
            a.Select(child);
            Wait(() => a.Label("SelectedMachine").StartsWith(child + " ", StringComparison.Ordinal), "A selects the fork child for deletion", 20000);
            a.Find<CheckBox>("ConfirmDelete").IsChecked = true;
            Dispatcher.UIThread.RunJobs();
            a.Click("DeleteMachine");
            Wait(() => !MachineExists(observer, child), "daemon removes the fork child", 60000);
            Wait(() => !a.HasMachine(child), "child leaves the inventory", 30000);
            a.Select(parent);
            Wait(() => a.Label("SelectedMachine").StartsWith(parent + " ", StringComparison.Ordinal), "A selects the parent for deletion", 20000);
            a.Find<CheckBox>("ConfirmDelete").IsChecked = true;
            Dispatcher.UIThread.RunJobs();
            a.Click("DeleteMachine");
            Wait(() => !MachineExists(observer, parent), "daemon removes the parent", 60000);
            Wait(() => !a.HasMachine(parent), "parent leaves the inventory", 30000);
            Check(Call(observer, "machine.list", new { }).GetProperty("machines").GetArrayLength() == 0, "isolated home has no machines left");
            Step("cleanup: drop checkpoint and delete both machines");
        }
        catch (Exception error)
        {
            failed = true;
            failure = error.GetType().Name + ": " + error.Message;
            Console.Error.WriteLine(error);
            foreach (var (name, host) in new[] { ("A", a), ("B", b) })
            {
                if (host is null) continue;
                try
                {
                    Console.Error.WriteLine($"[{name}] state: connection='{host.Label("ConnectionState")}' selected='{host.Label("SelectedMachine")}' " +
                        $"operation='{host.Label("OperationState")}' terminal='{host.Label("TerminalState")}' snapshot='{host.Label("SnapshotState")}'");
                }
                catch (Exception) { }
            }
        }
        finally
        {
            b?.Dispose();
            a?.Dispose();
            if (observer is not null) try { Await(observer.DisposeAsync().AsTask(), 15000); } catch (Exception) { }
            string? stderrTail = daemon?.Stop(keep || failed);
            if (daemon is not null && !keep && !failed)
            {
                try { Directory.Delete(daemon.TempRoot, true); daemon.Removed = true; } catch (Exception) { }
            }
            WriteReceipt(artifacts, token, bundle, daemon, failed, failure, stderrTail);
        }
        if (failed)
        {
            Console.Error.WriteLine("FAIL desktop-flow: " + failure);
            return 1;
        }
        Console.WriteLine("PASS P5 desktop-flow: real chrixd on an isolated pipe, product ChrixManagementView (Avalonia Headless) " +
            "create -> terminal -> cold checkpoint -> cold fork -> branch switch -> two-client state sync (standalone + workspace host)");
        return 0;
    }

    // ------------------------------------------------------------------ bundle / isolation

    static void RequireBundle(string bundle)
    {
        foreach (string rel in new[] { "chrix.exe", "chrix.dll", "worker/Chrix.Worker.exe", "x64/chrix-kernel.dll", "assets/amd64/manifest.json" })
            if (!File.Exists(Path.Combine(bundle, rel)))
                throw new ArgumentException("bundle is missing " + rel + ": " + bundle);
    }

    static void AssertIsolated(string tempRoot)
    {
        string? local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (local.Length > 0 && IsWithin(tempRoot, Path.Combine(local, "Chrix")))
            throw new InvalidOperationException("refusing a temp root inside the real user Chrix data");
        string? home = Environment.GetEnvironmentVariable("CHRIX_HOME");
        if (!string.IsNullOrEmpty(home) && (IsWithin(tempRoot, home) || PathEquals(tempRoot, home)))
            throw new InvalidOperationException("refusing to reuse the caller's CHRIX_HOME");
    }

    static bool IsWithin(string child, string parent)
    {
        string c = Path.GetFullPath(child).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        string p = Path.GetFullPath(parent).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        return c.Equals(p, StringComparison.OrdinalIgnoreCase) ||
            c.StartsWith(p + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
    }

    static bool PathEquals(string a, string b) =>
        string.Equals(Path.GetFullPath(a).TrimEnd(Path.DirectorySeparatorChar), Path.GetFullPath(b).TrimEnd(Path.DirectorySeparatorChar), StringComparison.OrdinalIgnoreCase);

    static string Sha256(string path)
    {
        using var stream = File.OpenRead(path);
        return Convert.ToHexStringLower(SHA256.HashData(stream));
    }

    // ------------------------------------------------------------------ daemon process

    sealed class Daemon
    {
        static readonly string[] Passthrough =
        [
            "SystemRoot", "SystemDrive", "windir", "ComSpec", "OS", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE",
            "USERPROFILE", "LOCALAPPDATA", "APPDATA", "ProgramData", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432",
            "USERNAME", "USERDOMAIN",
        ];
        readonly Process process;
        readonly StringBuilder stdout = new(), stderr = new();
        readonly object gate = new();
        internal string Pipe { get; }
        internal string TempRoot { get; }
        internal string Home { get; }
        internal bool Removed { get; set; }

        internal Daemon(string bundle, string tempRoot, string token)
        {
            TempRoot = tempRoot;
            Home = Path.Combine(tempRoot, "home");
            string tmp = Path.Combine(tempRoot, "tmp"), mnt = Path.Combine(tempRoot, "mount"),
                stage = Path.Combine(tempRoot, "stage"), cache = Path.Combine(tempRoot, "shared-cache");
            foreach (string dir in new[] { Home, tmp, mnt, stage, cache }) Directory.CreateDirectory(dir);
            Pipe = ChoosePipe(token);
            var start = new ProcessStartInfo(Path.Combine(bundle, "chrix.exe"))
            {
                UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = tempRoot,
                RedirectStandardOutput = true, RedirectStandardError = true,
            };
            foreach (string arg in new[] { "daemon", "--pipe", Pipe, "--idle-seconds", "5" }) start.ArgumentList.Add(arg);
            start.Environment.Clear();
            foreach (string key in Passthrough)
                if (Environment.GetEnvironmentVariable(key) is { Length: > 0 } value) start.Environment[key] = value;
            start.Environment["PATH"] = Path.Combine(Environment.GetEnvironmentVariable("SystemRoot") ?? @"C:\Windows", "System32");
            start.Environment["TEMP"] = tmp;
            start.Environment["TMP"] = tmp;
            string dotnetRoot = DotnetRoot();
            if (dotnetRoot.Length > 0) { start.Environment["DOTNET_ROOT"] = dotnetRoot; start.Environment["DOTNET_ROOT_X64"] = dotnetRoot; }
            start.Environment["CHRIX_HOME"] = Home;
            start.Environment["CHRIX_PIPE"] = Pipe;
            start.Environment["CHRIX_ASSETS"] = Path.Combine(bundle, "assets", "amd64", "manifest.json");
            start.Environment["CHRIX_RUNTIME"] = Path.Combine(bundle, "worker");
            start.Environment["CHRIX_MOUNT_ROOT"] = mnt;
            start.Environment["CHRIX_STAGE_ROOT"] = stage;
            start.Environment["CHRIX_SHARED_CACHE"] = cache;
            start.Environment["CHRIX_CACHE_PIPE"] = "chrix-p5conf-cache-" + token;
            start.Environment["CHRIX_NO_WARM_POOL"] = "1";
            process = Process.Start(start) ?? throw new IOException("cannot start chrix daemon");
            process.OutputDataReceived += (_, e) => { if (e.Data is not null) lock (gate) stdout.AppendLine(e.Data); };
            process.ErrorDataReceived += (_, e) => { if (e.Data is not null) lock (gate) stderr.AppendLine(e.Data); };
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();
        }

        static string ChoosePipe(string token)
        {
            for (int i = 0; i < 8; ++i)
            {
                string name = $"chrix-p5conf-{Environment.ProcessId}-{token}" + (i == 0 ? "" : "-" + i);
                try
                {
                    using var probe = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
                    probe.Connect(40);
                    continue; // occupied by someone else: pick another name
                }
                catch (TimeoutException) { return name; }
                catch (IOException) { return name; }
            }
            throw new IOException("could not find a free isolated pipe name");
        }

        static string DotnetRoot()
        {
            try
            {
                var dir = new DirectoryInfo(RuntimeEnvironment.GetRuntimeDirectory().TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
                return dir.Parent?.Parent?.Parent?.FullName ?? "";
            }
            catch (Exception) { return ""; }
        }

        internal string ErrorTail()
        {
            lock (gate) return stderr.Length <= 4000 ? stderr.ToString() : stderr.ToString()[^4000..];
        }

        internal string? Stop(bool keepLogs)
        {
            string? tail = null;
            try
            {
                if (!process.HasExited && !process.WaitForExit(45_000))
                {
                    try { process.Kill(entireProcessTree: true); } catch (Exception) { }
                    process.WaitForExit(5000);
                }
                tail = ErrorTail();
                if (keepLogs)
                {
                    string logs = Path.Combine(TempRoot, "logs");
                    Directory.CreateDirectory(logs);
                    lock (gate)
                    {
                        File.WriteAllText(Path.Combine(logs, "daemon.stdout.log"), stdout.ToString());
                        File.WriteAllText(Path.Combine(logs, "daemon.stderr.log"), stderr.ToString());
                    }
                }
            }
            catch (Exception) { }
            return tail;
        }
    }

    static MachineClient WaitForDaemon(Daemon daemon)
    {
        var deadline = DateTime.UtcNow.AddSeconds(60);
        Exception? last = null;
        while (DateTime.UtcNow < deadline)
        {
            try
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                var task = MachineClient.ConnectAsync(daemon.Pipe, cts.Token);
                Wait(() => task.IsCompleted, "daemon pipe probe", 7000);
                if (task.IsCompletedSuccessfully) return task.Result;
                last = task.Exception?.GetBaseException();
            }
            catch (Exception error) { last = error; }
            Thread.Sleep(120);
        }
        throw new IOException("daemon pipe did not answer in 60s: " + (last?.Message ?? "") + "\n" + daemon.ErrorTail());
    }

    // ------------------------------------------------------------------ clients and helpers

    sealed class Policy : IChrixWorkspacePolicy
    {
        internal ChrixMachineIdentity? Bound;
        internal int Authorizations, Guards;
        internal ChrixUiMutation? Last;

        public ValueTask<IReadOnlyList<ChrixLockState>> ReadLocksAsync(ChrixMachineIdentity? machine, CancellationToken cancellationToken) =>
            cancellationToken.IsCancellationRequested
                ? ValueTask.FromCanceled<IReadOnlyList<ChrixLockState>>(cancellationToken)
                : ValueTask.FromResult<IReadOnlyList<ChrixLockState>>([new("chrix.machine.cpus", "Bounded", "session", "1–8")]);

        public ValueTask<Action> AuthorizeAsync(ChrixUiMutation mutation, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            ++Authorizations;
            Last = mutation;
            var bound = Bound;
            if (bound is null || mutation.Machine != bound)
                return ValueTask.FromException<Action>(new UnauthorizedAccessException("the fixture policy only binds the exact created instance"));
            return ValueTask.FromResult<Action>(() =>
            {
                if (Bound != bound) throw new UnauthorizedAccessException("the bound instance changed");
                ++Guards;
            });
        }
    }

    sealed class PageHost : IDisposable
    {
        readonly Window window;
        internal ChrixManagementView View { get; }

        internal PageHost(ChrixUiHostOptions options)
        {
            View = new(options);
            window = new() { Width = 1180, Height = 820, Content = View };
            window.Show();
            View.SetActive(true);
            Dispatcher.UIThread.RunJobs();
        }

        internal T Find<T>(string name) where T : Control =>
            View.GetVisualDescendants().Concat(View.GetLogicalDescendants().OfType<Visual>())
                .OfType<T>().FirstOrDefault(c => c.Name == name) ?? throw new InvalidOperationException($"Missing {typeof(T).Name} {name}");

        internal void Open(int index)
        {
            Find<TabControl>("ManagementPages").SelectedIndex = index;
            Dispatcher.UIThread.RunJobs();
        }

        internal string Label(string name) => Find<TextBlock>(name).Text ?? "";

        internal bool HasMachine(string name) =>
            Find<ListBox>("MachineList").Items.Any(i => i?.ToString()?.StartsWith(name + " ", StringComparison.Ordinal) == true);

        internal void Select(string name)
        {
            var list = Find<ListBox>("MachineList");
            list.SelectedItem = list.Items.Single(i => i?.ToString()?.StartsWith(name + " ", StringComparison.Ordinal) == true);
            Dispatcher.UIThread.RunJobs();
        }

        internal void SelectTreeItem(string listName, Func<string, bool> match)
        {
            var list = Find<ListBox>(listName);
            var rows = list.Items.Cast<object?>().Select(i => i?.ToString() ?? "").ToArray();
            int index = Array.FindIndex(rows, text => match(text));
            if (index < 0) throw new InvalidOperationException($"{listName} has no matching row: [{string.Join(" | ", rows)}]");
            list.SelectedItem = list.Items.Cast<object?>().ElementAt(index);
            Dispatcher.UIThread.RunJobs();
        }

        internal void Click(string name)
        {
            var button = Find<Button>(name);
            Wait(() => button.IsEnabled, "button disabled: " + name, 30000);
            button.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Dispatcher.UIThread.RunJobs();
        }

        public void Dispose()
        {
            View.Dispose();
            window.Close();
            Dispatcher.UIThread.RunJobs();
        }
    }

    static JsonElement ReadMachine(MachineClient rpc, string name) => Call(rpc, "machine.get", new { name });

    static bool MachineExists(MachineClient rpc, string name)
    {
        try { _ = Call(rpc, "machine.get", new { name }, 15); return true; }
        catch (Exception error) when (error is not TimeoutException) { return false; }
    }

    static JsonElement Call(MachineClient rpc, string method, object? args, int seconds = 60)
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(seconds));
        var task = rpc.CallAsync(method, args, cts.Token);
        Await(task, (seconds + 10) * 1000);
        return task.Result;
    }

    static string Text(JsonElement value, string name) => value.GetProperty(name).GetString()!;
    static bool IsInstanceId(string? value) => value is { Length: 32 } && value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f') && value.Any(c => c != '0');
    static bool IsHex64(string? value) => value is { Length: 64 } && value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');

    static void Check(bool condition, string label)
    {
        if (!condition) throw new InvalidOperationException(label);
        Checks.Add(label);
    }

    static void Step(string label)
    {
        Steps.Add(new { step = label, seconds = Math.Round(Clock.Elapsed.TotalSeconds, 1) });
        Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] {label} ({Clock.Elapsed.TotalSeconds:F1}s)");
    }

    static void Note(string key, object value) =>
        Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] {key}: {JsonSerializer.Serialize(value)}");

    static void Wait(Func<bool> done, string label, int milliseconds = 60000)
    {
        var watch = Stopwatch.StartNew();
        do
        {
            Dispatcher.UIThread.RunJobs();
            if (done()) return;
            Thread.Sleep(10);
        } while (watch.ElapsedMilliseconds < milliseconds);
        throw new TimeoutException(label);
    }

    static void Await(Task task, int milliseconds = 60000)
    {
        Wait(() => task.IsCompleted, "task timeout", milliseconds);
        task.GetAwaiter().GetResult();
    }

    static void WriteReceipt(string artifacts, string token, string bundle, Daemon? daemon, bool failed, string? failure, string? stderrTail)
    {
        var receipt = new
        {
            kind = "chrix-p5-desktop-flow",
            utc = DateTime.UtcNow.ToString("O"),
            token,
            ok = !failed,
            failure,
            bundle,
            pipe = daemon?.Pipe,
            isolatedHome = daemon?.Home,
            tempKept = daemon is not null && !daemon.Removed,
            checks = Checks.Count,
            steps = Steps,
            daemonStderrTail = failed ? stderrTail : null,
        };
        string path = Path.Combine(artifacts, "receipt-" + token + ".json");
        File.WriteAllText(path, JsonSerializer.Serialize(receipt, new JsonSerializerOptions { WriteIndented = true }));
        Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] receipt: {path}");
    }
}
