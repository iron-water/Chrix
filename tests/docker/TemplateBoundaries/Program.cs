// SPDX-License-Identifier: GPL-2.0-or-later
// G6 template-reuse boundary regression fixture against the mainline
// product/Docker/Isolated implementation (no copies, no daemon, no guest, no network).
// It calls the real IsolatedService decision methods (private members reached by
// reflection) and seeds IsolatedState directly, so every verdict is produced by the
// production code path. Companion notes: .work/product-v1/merge-v326/g6-invariants/.
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using Chrix.Product;

const BindingFlags Private = BindingFlags.NonPublic | BindingFlags.Instance;
const BindingFlags StaticPrivate = BindingFlags.NonPublic | BindingFlags.Static;
const string DigestA = "sha256:" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const string DigestB = "sha256:" + "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const string Compat = "compat-template-boundaries";
var imageSet = new HashSet<string> { DigestA, DigestB };

var rows = new List<Dictionary<string, object?>>();
int failed = 0;
string? resultPath = null;
for (int i = 0; i < args.Length - 1; i++) if (args[i] == "--result") resultPath = args[i + 1];

async Task Check(string proof, string name, Func<Task<string>> body)
{
    try
    {
        string detail = await body();
        rows.Add(new() { ["proof"] = proof, ["case"] = name, ["result"] = "pass", ["detail"] = detail });
        Console.WriteLine($"PASS {proof} :: {name} :: {detail}");
    }
    catch (Exception raw)
    {
        Exception e = raw is TargetInvocationException { InnerException: { } inner } ? inner : raw;
        failed++;
        rows.Add(new() { ["proof"] = proof, ["case"] = name, ["result"] = "fail", ["detail"] = e.GetType().Name + ": " + e.Message });
        Console.WriteLine($"FAIL {proof} :: {name} :: {e.GetType().Name}: {e.Message}");
    }
}

static void Need(bool condition, string message) { if (!condition) throw new InvalidOperationException(message); }
static string NewId() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
static MethodInfo M(string name, bool isStatic = false) =>
    typeof(IsolatedService).GetMethod(name, isStatic ? StaticPrivate : Private) ?? throw new MissingMethodException("IsolatedService", name);
static string CallString(IsolatedService s, string name, IsolatedContainer c) => (string)M(name).Invoke(s, [c])!;
static bool CallBool(IsolatedService s, string name, IsolatedContainer c) => (bool)M(name).Invoke(s, [c])!;
static IsolatedState StateOf(IsolatedService s) =>
    ((IsolatedStore)typeof(IsolatedService).GetField("store", Private)!.GetValue(s)!).Data;
static HashSet<string> FieldSet(IsolatedService s, string field) =>
    (HashSet<string>)typeof(IsolatedService).GetField(field, Private)!.GetValue(s)!;
static async Task<IsolatedContainer?> TryTemplateAsync(IsolatedService s, IsolatedContainer c) =>
    await (Task<IsolatedContainer?>)M("TryTemplate").Invoke(s, [c, CancellationToken.None])!;
static async Task<bool> CaptureAsync(IsolatedService s, IsolatedContainer c) =>
    await (Task<bool>)M("Capture").Invoke(s, [c, CancellationToken.None])!;

static IsolatedPlatformStatus Status() => new("amd64", "runtime-id", null, "user-scope", Compat);
static IsolatedMount Anon(string source, string target, bool readOnly = false) => new("anonymous", source, target, readOnly);
static IsolatedMachine MachineOf(string name) => new(name, "inst-" + name, "amd64", Compat);

static IsolatedContainer Container(string id, string[]? env = null, string[]? cmd = null, string[]? entrypoint = null,
    string digest = DigestA, IsolatedMount[]? mounts = null, string workingDir = "/", string hostname = "chrix",
    bool openStdin = false, bool tty = false, Dictionary<string, string>? labels = null,
    IsolatedMachine? machine = null, string state = "created", uint generation = 0, bool? restored = null,
    string? guestId = null, string? ryukSession = null) =>
    new(id, "tb-" + id[..8], "container:" + id, "amd64", "image:tag", digest, "sha256:" + new string('c', 64),
        entrypoint ?? [], cmd ?? ["-c", "postgres"], env ?? ["A=1", "B=2"], "", workingDir, hostname,
        tty, openStdin, false, labels ?? new Dictionary<string, string>(StringComparer.Ordinal), [], mounts ?? [], [], [],
        JsonSerializer.SerializeToElement<object?>(null), "SIGTERM", ryukSession, DateTimeOffset.UnixEpoch,
        machine, guestId, state, null, null, null, 0, generation, restored, null, null);

// Baseline template shape: anonymous data mount, the shape Postgres uses in the live template receipt.
static IsolatedContainer Shape(string id, string[]? env = null, string[]? cmd = null, string[]? entrypoint = null,
    string? digest = null, IsolatedMount[]? mounts = null, string workingDir = "/", string hostname = "chrix",
    Dictionary<string, string>? labels = null) =>
    Container(id, env: env ?? ["A=1", "B=2"], cmd: cmd ?? ["-c", "postgres"], entrypoint: entrypoint ?? [], digest: digest ?? DigestA,
        mounts: mounts ?? [Anon("anon-k", "/data")], workingDir: workingDir, hostname: hostname, labels: labels);

static void SeedTemplate(IsolatedState state, IsolatedService svc, IsolatedContainer shape)
{
    string index = CallString(svc, "TemplateIndex", shape);
    state.Templates[index] = new IsolatedTemplate("key", "scope", "runtime",
        new IsolatedMachine("template-src", "src-instance", "amd64", Compat), "token", shape.GuestId ?? shape.Id,
        new Dictionary<string, string>(StringComparer.Ordinal));
}

static void FreshVolume(IsolatedState state, IsolatedContainer c, string name) =>
    state.Volumes[name] = new IsolatedVolume(name, c.Placement, new Dictionary<string, string>(StringComparer.Ordinal),
        true, DateTimeOffset.UnixEpoch);

async Task<string> WithRig(Func<IsolatedService, FakePlatform, IsolatedState, Task<string>> body)
{
    string dir = Path.Combine(Path.GetTempPath(), "chrix-tb-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(dir);
    var platform = new FakePlatform();
    var svc = new IsolatedService(new IsolatedOptions(platform, dir, [], [], imageSet, new HashSet<string>()), Status(), default);
    try
    {
        await using (svc) { return await body(svc, platform, StateOf(svc)); }
    }
    finally { try { Directory.Delete(dir, true); } catch { } }
}

// ---------------------------------------------------------------- existingMountDataForcesColdStart

async Task<string> MountProbe(string label, Action<IsolatedState, IsolatedContainer> seed, bool expectFork)
{
    return await WithRig(async (svc, platform, state) =>
    {
        var c = Container(NewId(), mounts: [Anon("anon-m", "/data")]);
        SeedTemplate(state, svc, c);
        seed(state, c);
        await TryTemplateAsync(svc, c);
        Need((platform.ForkCalls == 1) == expectFork, $"{label}: fork={platform.ForkCalls} expectedFork={expectFork}");
        return $"fork={platform.ForkCalls}";
    });
}

// ---------------------------------------------------------------- distinctKeyDoesNotHitTemplate

async Task<string> DistinctProbe(string label, IsolatedContainer candidate, bool expectFork, bool expectKeyEqual, bool expectIndexEqual)
{
    return await WithRig(async (svc, platform, state) =>
    {
        var baseline = Shape(NewId());
        SeedTemplate(state, svc, baseline);
        FreshVolume(state, candidate, "anon-k");
        string baseKey = CallString(svc, "Key", baseline), candKey = CallString(svc, "Key", candidate);
        string baseIndex = CallString(svc, "TemplateIndex", baseline), candIndex = CallString(svc, "TemplateIndex", candidate);
        await TryTemplateAsync(svc, candidate);
        Need((platform.ForkCalls == 1) == expectFork, $"{label}: fork={platform.ForkCalls} expectedFork={expectFork}");
        Need((baseKey == candKey) == expectKeyEqual, $"{label}: keyEqual={baseKey == candKey} expected={expectKeyEqual}");
        Need((baseIndex == candIndex) == expectIndexEqual, $"{label}: indexEqual={baseIndex == candIndex} expected={expectIndexEqual}");
        return $"fork={platform.ForkCalls} keyEqual={baseKey == candKey} indexEqual={baseIndex == candIndex}";
    });
}

// ---------------------------------------------------------------- noInheritedExternalRequestState

async Task<string> CaptureProbe(string label, Func<IsolatedState, IsolatedService, IsolatedContainer, IsolatedContainer> prepare, bool expectCapture)
{
    return await WithRig(async (svc, platform, state) =>
    {
        string id = NewId();
        var c = Container(id, machine: MachineOf("m-" + id[..8]), state: "running", generation: 1, restored: false, guestId: id);
        state.Containers[id] = c;
        c = prepare(state, svc, c);
        bool captured = await CaptureAsync(svc, c);
        Need(captured == expectCapture, $"{label}: captured={captured} expected={expectCapture}");
        return $"captured={captured} templates={state.Templates.Count}";
    });
}

// ================================================================ cases

await Check("existingMountDataForcesColdStart", "fresh anonymous volume is template-eligible (control)",
    () => MountProbe("fresh", (state, c) => FreshVolume(state, c, "anon-m"), expectFork: true));

await Check("existingMountDataForcesColdStart", "anonymous volume with guest data forces cold",
    () => MountProbe("guestSource", (state, c) => state.Volumes["anon-m"] = new IsolatedVolume("anon-m", c.Placement,
        new Dictionary<string, string>(StringComparer.Ordinal), true, DateTimeOffset.UnixEpoch,
        GuestSource: "/run/chrix-isolated/volumes/anon-m"), expectFork: false));

await Check("existingMountDataForcesColdStart", "anonymous volume bound to a machine forces cold",
    () => MountProbe("machine", (state, c) => state.Volumes["anon-m"] = new IsolatedVolume("anon-m", c.Placement,
        new Dictionary<string, string>(StringComparer.Ordinal), true, DateTimeOffset.UnixEpoch,
        Machine: MachineOf("vol-owner")), expectFork: false));

await Check("existingMountDataForcesColdStart", "non-anonymous volume record forces cold",
    () => MountProbe("notAnonymous", (state, c) => state.Volumes["anon-m"] = new IsolatedVolume("anon-m", c.Placement,
        new Dictionary<string, string>(StringComparer.Ordinal), false, DateTimeOffset.UnixEpoch), expectFork: false));

await Check("existingMountDataForcesColdStart", "volume from another placement forces cold",
    () => MountProbe("placement", (state, c) => state.Volumes["anon-m"] = new IsolatedVolume("anon-m", "container:" + NewId(),
        new Dictionary<string, string>(StringComparer.Ordinal), true, DateTimeOffset.UnixEpoch), expectFork: false));

await Check("existingMountDataForcesColdStart", "unknown mount state (no volume record) forces cold",
    () => MountProbe("missing", (state, c) => { }, expectFork: false));

await Check("existingMountDataForcesColdStart", "external (bind) mount is never template-eligible",
    async () =>
    {
        return await WithRig(async (svc, platform, state) =>
        {
            var c = Container(NewId(), mounts: [new IsolatedMount("bind", "C:\\host-share", "/mnt/share", false)]);
            SeedTemplate(state, svc, c);
            Need(!CallBool(svc, "Eligible", c), "bind-mounted container reported template-eligible");
            await TryTemplateAsync(svc, c);
            Need(platform.ForkCalls == 0, $"bind-mounted container hit template fork={platform.ForkCalls}");
            return "eligible=false fork=0";
        });
    });

await Check("existingMountDataForcesColdStart", "CanDefer requires a template and a fresh anonymous volume",
    async () =>
    {
        return await WithRig(async (svc, platform, state) =>
        {
            var c = Container(NewId(), mounts: [Anon("anon-d", "/data")]);
            bool withoutTemplate = CallBool(svc, "CanDefer", c);
            SeedTemplate(state, svc, c);
            bool beforeVolume = CallBool(svc, "CanDefer", c);
            FreshVolume(state, c, "anon-d");
            bool afterVolume = CallBool(svc, "CanDefer", c);
            Need(!withoutTemplate && beforeVolume && !afterVolume,
                $"expect CanDefer false/true/false, got {withoutTemplate}/{beforeVolume}/{afterVolume}");
            return "CanDefer=false,true,false";
        });
    });

await Check("distinctKeyDoesNotHitTemplate", "identical shape hits the recorded template (control)",
    () => DistinctProbe("control", Shape(NewId()), expectFork: true, expectKeyEqual: true, expectIndexEqual: true));

await Check("distinctKeyDoesNotHitTemplate", "env value change is a different key",
    () => DistinctProbe("env", Shape(NewId(), env: ["A=9", "B=2"]), expectFork: false, expectKeyEqual: false, expectIndexEqual: false));

await Check("distinctKeyDoesNotHitTemplate", "cmd change is a different key",
    () => DistinctProbe("cmd", Shape(NewId(), cmd: ["-c", "postgres", "fsync=on"]), expectFork: false, expectKeyEqual: false, expectIndexEqual: false));

await Check("distinctKeyDoesNotHitTemplate", "entrypoint change is a different key",
    () => DistinctProbe("entrypoint", Shape(NewId(), entrypoint: ["/bin/sh"]), expectFork: false, expectKeyEqual: false, expectIndexEqual: false));

await Check("distinctKeyDoesNotHitTemplate", "image digest change is a different key",
    () => DistinctProbe("imageDigest", Shape(NewId(), digest: DigestB), expectFork: false, expectKeyEqual: false, expectIndexEqual: false));

await Check("distinctKeyDoesNotHitTemplate", "mount mode change is a different key",
    () => DistinctProbe("mountMode", Shape(NewId(), mounts: [Anon("anon-k", "/data", readOnly: true)]), expectFork: false, expectKeyEqual: false, expectIndexEqual: false));

await Check("distinctKeyDoesNotHitTemplate", "working directory change misses the template index",
    () => DistinctProbe("workingDir", Shape(NewId(), workingDir: "/srv"), expectFork: false, expectKeyEqual: true, expectIndexEqual: false));

await Check("distinctKeyDoesNotHitTemplate", "hostname change misses the template index",
    () => DistinctProbe("hostname", Shape(NewId(), hostname: "other"), expectFork: false, expectKeyEqual: true, expectIndexEqual: false));

await Check("distinctKeyDoesNotHitTemplate", "testcontainers session scope change misses the template index",
    () => DistinctProbe("sessionScope", Shape(NewId(), labels: new Dictionary<string, string> { ["org.testcontainers.sessionId"] = "session-x" }),
        expectFork: false, expectKeyEqual: true, expectIndexEqual: false));

await Check("noInheritedExternalRequestState", "interactive container is not template-eligible",
    async () =>
    {
        return await WithRig(async (svc, platform, state) =>
        {
            string detail = "";
            foreach (var (name, openStdin, tty) in new[] { ("openStdin", true, false), ("tty", false, true) })
            {
                string id = NewId();
                var c = Container(id, openStdin: openStdin, tty: tty, mounts: [Anon("anon-i", "/data")]);
                bool eligible = CallBool(svc, "Eligible", c);
                SeedTemplate(state, svc, c);
                FreshVolume(state, c, "anon-i");
                await TryTemplateAsync(svc, c);
                Need(!eligible, $"{name}: reported template-eligible");
                Need(platform.ForkCalls == 0, $"{name}: hit template fork={platform.ForkCalls}");
                detail += $"{name}:eligible=false,fork=0;";
            }
            return detail;
        });
    });

await Check("noInheritedExternalRequestState", "attached (interactive) container cannot capture or reuse a template",
    async () =>
    {
        return await WithRig(async (svc, platform, state) =>
        {
            string id = NewId();
            var c = Container(id, mounts: [Anon("anon-a", "/data")]);
            SeedTemplate(state, svc, c);
            FreshVolume(state, c, "anon-a");
            FieldSet(svc, "interactiveContainers").Add(id);
            await TryTemplateAsync(svc, c);
            Need(platform.ForkCalls == 0, $"attached container hit template fork={platform.ForkCalls}");
            var running = c with { Machine = MachineOf("m-int"), GuestId = id, State = "running", Generation = 1, Restored = false };
            state.Containers[id] = running;
            bool captured = await CaptureAsync(svc, running);
            Need(!captured, "attached container was captured as a template");
            return "fork=0 captured=false";
        });
    });

await Check("noInheritedExternalRequestState", "capture refused after an exec was admitted",
    () => CaptureProbe("exec", (state, svc, c) =>
    {
        state.Execs["exec-1"] = new IsolatedExec("exec-1", c.Id, new IsolatedProcess(["sh"], [], "", "/", false, false, true, true));
        return c;
    }, expectCapture: false));

await Check("noInheritedExternalRequestState", "capture refused for a restored container and for later generations",
    async () =>
    {
        string restored = await CaptureProbe("restored", (state, svc, c) => c with { Restored = true }, expectCapture: false);
        string generation = await CaptureProbe("generation", (state, svc, c) => c with { Generation = 2 }, expectCapture: false);
        return $"restored:{restored} generation:{generation}";
    });

await Check("noInheritedExternalRequestState", "capture refused before a clean first start",
    () => CaptureProbe("cleanFirstStart", (state, svc, c) => c, expectCapture: false));

// ================================================================ result

var result = new Dictionary<string, object?>
{
    ["schema"] = 1,
    ["kind"] = "chrix-g6-template-boundaries",
    ["generatedAt"] = DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ"),
    ["fixture"] = "tests/docker/TemplateBoundaries/TemplateBoundaries.csproj",
    ["subject"] = "product/Docker/Isolated/IsolatedTemplates.cs; product/Docker/Isolated/IsolatedState.cs",
    ["offline"] = true,
    ["cases"] = rows,
    ["passed"] = rows.Count(r => (string?)r["result"] == "pass"),
    ["failed"] = failed
};
if (resultPath != null)
{
    Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(resultPath))!);
    File.WriteAllText(resultPath, JsonSerializer.Serialize(result, new JsonSerializerOptions { WriteIndented = true }) + "\n");
}
Console.WriteLine($"{result["passed"]} passed, {failed} failed");
return failed == 0 ? 0 : 1;

sealed class FakePlatform : IIsolatedPlatform
{
    internal int ForkCalls;
    public Task<IsolatedPlatformStatus> Probe(CancellationToken ct) => Task.FromResult(new IsolatedPlatformStatus("amd64", "runtime", null, "scope", "compat-template-boundaries"));
    public Task<IsolatedMachine> Provision(string placement, string arch, CancellationToken ct) => throw IsolatedFault.Unavailable("offline fixture: no machine provisioning");
    public Task<bool> Running(IsolatedMachine machine, CancellationToken ct) => Task.FromResult(false);
    public Task Retire(IsolatedMachine machine, CancellationToken ct) => Task.CompletedTask;
    public Task<IIsolatedPublication> Reserve(IsolatedMachine machine, string containerId, IsolatedPort[] ports, CancellationToken ct) => throw IsolatedFault.Unavailable("offline fixture: no publication");
    public Task ConfigureNetworks(IsolatedMachine machine, IsolatedNetwork[] networks, CancellationToken ct) => throw IsolatedFault.Unavailable("offline fixture: no network switch");
    public Task PrepareImage(IsolatedMachine machine, IsolatedImage image, string archive, CancellationToken ct) => throw IsolatedFault.Unavailable("offline fixture: no image preparation");
    public Task<string> Capture(IsolatedMachine machine, string label, CancellationToken ct) => throw IsolatedFault.Unavailable("offline fixture: no capture");
    public Task<IsolatedMachine> Fork(IsolatedTemplate template, string placement, string arch, CancellationToken ct)
    {
        ForkCalls++;
        throw IsolatedFault.Unavailable("offline fixture: fork stops here");
    }
    public Task Drop(IsolatedTemplate template, CancellationToken ct) => Task.CompletedTask;
}
