// SPDX-License-Identifier: GPL-2.0-or-later
namespace Chrix.Product;

internal static class Replay
{
    const int Unsupported = -32003, NotFound = -32004, Conflict = -32005, InvalidParams = -32602;
    sealed record Recording(string Name, string Tag, string State);

    // The router holds the registration gate through record/start/drop. The
    // per-recording lease belongs to the active broker across daemon restarts.
    internal static Task<object> Handle(RpcCall call) => Task.Run<object>(() =>
    {
        try
        {
            return call.Method switch
            {
                "replay.record" => Record(call),
                "replay.stop" => Stop(call),
                "replay.start" => Start(call),
                "replay.list" => List(call),
                "replay.drop" => Drop(call),
                _ => throw new RpcFault(Unsupported, "Unsupported replay operation."),
            };
        }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException)
        { throw new RpcFault(NotFound, "Recording was not found."); }
        catch (Exception e) when (StateFailure(e))
        { throw new RpcFault(Conflict, "Recording or replay state is busy, inaccessible or incompatible."); }
    }, call.Cancellation);

    static bool StateFailure(Exception error) => error is IOException or UnauthorizedAccessException or InvalidOperationException or
        InvalidDataException or System.Text.Json.JsonException or System.Security.Cryptography.CryptographicException or
        System.ComponentModel.Win32Exception or ArgumentException;

    static Recording Record(RpcCall call)
    {
        var source = call.Instance;
        string tag = call.Str("tag");
        if (!ReplayStore.Supports(source) || ReplayStore.Target(source) != null)
            throw new RpcFault(Unsupported, "Recording requires an offline single-vCPU amd64 live machine.");
        if (!Workspace.IsIdle(source.Name)) throw new RpcFault(Conflict, "Stop the machine before starting a recording.");
        _ = ReplayStore.Capture(source, tag, call.Cancellation);
        _ = Catalog.StartReplay(call, source, new("record", source.Name, source.Id, tag));
        return new(source.Name, tag, "recording");
    }

    static Recording Stop(RpcCall call)
    {
        var source = call.Instance;
        string tag = call.Str("tag"), dir = ReplayStore.PathFor(source, tag);
        _ = ReplayStore.Baseline(source, tag);
        string state = ReplayStore.State(dir);
        if (state == "ready") return new(source.Name, tag, state);
        if (state != "recording") throw new RpcFault(Conflict, "The recording failed before reaching its seal boundary.");
        var answer = Catalog.ReplayControl(source, new("replay-seal", tag, Timeout: 22), call.Cancellation);
        if (answer.Exit != 0 || ReplayStore.State(dir) != "ready")
            throw new RpcFault(Conflict, "The recording did not reach its seal boundary.");
        return new(source.Name, tag, "ready");
    }

    static object Start(RpcCall call)
    {
        var source = call.Instance;
        string tag = call.Str("tag"), target = call.Str("target"), dir = ReplayStore.PathFor(source, tag);
        var baseline = ReplayStore.Baseline(source, tag);
        if (ReplayStore.State(dir) != "ready" || ReplayStore.Active(dir))
            throw new RpcFault(Conflict, "The recording is unavailable for playback.");
        var assets = Workspace.ReadAssets("amd64");
        if (baseline.Runtime != ReplayStore.Runtime(source, assets))
            throw new RpcFault(Conflict, "The recorded amd64 runtime or boot assets have changed.");
        var ready = ReplayStore.Ready(dir);
        using (HotMachineStore.OpenBank(Path.Combine(dir, ReplayStore.TraceFile), ready.Bytes, ready.Sha256)) { }

        var launch = new ReplayLaunch("play", source.Name, source.Id, tag);
        var instance = Workspace.New(target, source.RootSha, "restricted", null, false, []) with
        {
            Architecture = "amd64", Live = true, DefaultCpus = 1, DefaultRam = baseline.RamMiB, Lightweight = baseline.Lightweight,
        };
        string final = Workspace.Dir(target);
        string stage = Workspace.Stage(final);
        try
        {
            using var disk = HotMachineStore.OpenBank(Path.Combine(dir, ReplayStore.BaselineDisk), baseline.DiskBytes, baseline.DiskSha256);
            ReplayStore.CopyDisk(disk, Path.Combine(stage, "overlay.ext4"));
            Workspace.Write(Path.Combine(stage, ReplayStore.TargetFile), launch);
            Workspace.Write(Path.Combine(stage, "environment.json"), instance);
            call.Cancellation.ThrowIfCancellationRequested();
            Directory.Move(stage, final);
        }
        catch
        {
            File.Delete(Path.Combine(stage, ReplayStore.TargetFile));
            Workspace.RemoveStage(stage);
            throw;
        }
        try { return Catalog.StartReplay(call, instance, launch); }
        catch
        {
            // If the owning worker reached a divergence, retain the target and
            // its local diagnostic. An unstarted launch leaves the name vacant.
            if (Workspace.IsIdle(target) && ReplayStore.Result(instance) == null)
            {
                File.Delete(Path.Combine(final, ReplayStore.TargetFile));
                File.Delete(Path.Combine(final, "lease"));
                Workspace.RemoveStage(final);
            }
            throw;
        }
    }

    static object List(RpcCall call)
    {
        var instance = call.Instance;
        string root = ReplayStore.Root(instance);
        var records = new List<Recording>();
        foreach (string dir in Directories(root))
        {
            string tag = Path.GetFileName(dir);
            try
            {
                _ = ReplayStore.Baseline(instance, tag);
                records.Add(new(instance.Name, tag, ReplayStore.State(dir)));
            }
            catch (Exception e) when (StateFailure(e)) { }
        }
        string Cursor(Recording entry) => "replay:" + instance.Id + ":" + entry.Tag;
        int start = 0;
        if (call.Has("cursor"))
        {
            int previous = records.FindIndex(item => Cursor(item) == call.Str("cursor"));
            if (previous < 0) throw new RpcFault(InvalidParams, "Invalid replay cursor.");
            start = previous + 1;
        }
        int count = Math.Min(call.Int("limit", 100), records.Count - start);
        return new { recordings = records.GetRange(start, count), cursor = start + count < records.Count ? Cursor(records[start + count - 1]) : null };
    }

    static IEnumerable<string> Directories(string root)
    {
        if (!Directory.Exists(root)) return [];
        HotMachineStore.RejectLink(root);
        return Directory.EnumerateDirectories(root).Where(path => !Path.GetFileName(path).StartsWith('.')).Order(StringComparer.Ordinal);
    }

    static object Drop(RpcCall call)
    {
        var source = call.Instance;
        string tag = call.Str("tag"), dir = ReplayStore.PathFor(source, tag);
        _ = ReplayStore.Baseline(source, tag);
        if (ReplayStore.Active(dir)) throw new RpcFault(Conflict, "The recording is in use.");
        string tomb = Path.Combine(ReplayStore.Root(source), ".deleting-" + Guid.NewGuid().ToString("N"));
        Directory.Move(dir, tomb);
        ReplayStore.Remove(tomb);
        return new { removed = true };
    }

    internal static void EnsureCanDelete(Instance instance)
    {
        foreach (string dir in Directories(ReplayStore.Root(instance)))
            if (ReplayStore.Active(dir)) throw new RpcFault(Conflict, "A recording is in use by a playback target.");
    }
}
