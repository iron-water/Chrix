// SPDX-License-Identifier: GPL-2.0-or-later
using System.Collections.Concurrent;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Chrix.Sdk;

namespace Chrix.MachineSdk.Driver;

/// <summary>
/// .NET SDK driver for the unified Machine API v1 SDK parity acceptance.
/// Executes the shared seed/operations/assertions in tests/machine-sdk/scenario.json through
/// Chrix.Sdk.MachineClient and prints one normalized observation JSON object on stdout.
/// Target selection (fake/real pipe), assertion checking, cross-SDK parity and the shared
/// machine phase live in tests/machine-sdk/run.py.
/// </summary>
internal static class Program
{
    private static readonly JsonSerializerOptions OutputJson = new() { WriteIndented = false };

    private static async Task<int> Main(string[] args)
    {
        Args parsed;
        try
        {
            parsed = Args.Parse(args);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine(ex.Message);
            return 2;
        }

        JsonElement scenario;
        try
        {
            using var document = JsonDocument.Parse(File.ReadAllText(parsed.ScenarioPath));
            scenario = document.RootElement.Clone();
        }
        catch (Exception ex)
        {
            Emit(new Dictionary<string, object?>
            {
                ["sdk"] = "dotnet",
                ["role"] = parsed.Role,
                ["fatal"] = "scenario: " + ex.Message,
            });
            return 1;
        }

        try
        {
            var driver = new Driver(parsed, scenario);
            object output = parsed.Role switch
            {
                "full" => await driver.RunFullAsync().ConfigureAwait(false),
                "owner" => await driver.RunOwnerAsync().ConfigureAwait(false),
                _ => await driver.RunObserverAsync().ConfigureAwait(false),
            };
            Emit(output);
            return 0;
        }
        catch (Exception ex)
        {
            var stack = ex.StackTrace ?? string.Empty;
            Emit(new Dictionary<string, object?>
            {
                ["sdk"] = "dotnet",
                ["role"] = parsed.Role,
                ["fatal"] = $"{ex.GetType().Name}: {ex.Message}",
                ["stack"] = stack.Length > 2000 ? stack[^2000..] : stack,
            });
            return 1;
        }
    }

    private static void Emit(object value) => Console.WriteLine(JsonSerializer.Serialize(value, OutputJson));

    internal sealed class Args
    {
        public required string Pipe { get; init; }
        public string Role { get; init; } = "full";
        public string Label { get; init; } = "dotnet";
        public string RunId { get; init; } = "local";
        public string? Name { get; init; }
        public string? ExpectInstance { get; init; }
        public bool Cleanup { get; init; }
        public required string ScenarioPath { get; init; }

        public static Args Parse(string[] argv)
        {
            string? pipe = null;
            string role = "full";
            string label = "dotnet";
            string runId = "local";
            string? name = null;
            string? expectInstance = null;
            string? scenario = null;
            bool cleanup = false;

            for (int i = 0; i < argv.Length; i++)
            {
                string arg = argv[i];
                string Next()
                {
                    if (i + 1 >= argv.Length)
                    {
                        throw new ArgumentException($"{arg} requires a value");
                    }

                    return argv[++i];
                }

                switch (arg)
                {
                    case "--pipe":
                        pipe = Next();
                        break;
                    case "--role":
                        role = Next();
                        break;
                    case "--label":
                        label = Next();
                        break;
                    case "--run-id":
                        runId = Next();
                        break;
                    case "--name":
                        name = Next();
                        break;
                    case "--expect-instance":
                        expectInstance = Next();
                        break;
                    case "--cleanup":
                        cleanup = true;
                        break;
                    case "--scenario":
                        scenario = Next();
                        break;
                    default:
                        throw new ArgumentException($"unknown argument: {arg}");
                }
            }

            if (string.IsNullOrEmpty(pipe))
            {
                throw new ArgumentException("--pipe is required");
            }

            if (role is not ("full" or "owner" or "observer"))
            {
                throw new ArgumentException($"invalid role: {role}");
            }

            return new Args
            {
                Pipe = pipe,
                Role = role,
                Label = label,
                RunId = runId,
                Name = name,
                ExpectInstance = expectInstance,
                Cleanup = cleanup,
                ScenarioPath = scenario ?? Path.Combine(Environment.CurrentDirectory, "tests", "machine-sdk", "scenario.json"),
            };
        }
    }
}

internal sealed class Driver
{
    private static readonly Dictionary<string, Func<Driver, Task<Dictionary<string, object?>>>> Handlers = new(StringComparer.Ordinal)
    {
        ["handshake"] = d => d.StepHandshakeAsync(),
        ["create"] = d => d.StepCreateAsync(),
        ["create_duplicate"] = d => d.StepCreateDuplicateAsync(),
        ["observe_second_client"] = d => d.StepObserveSecondClientAsync(),
        ["expected_id_stale"] = d => d.StepExpectedIdStaleAsync(),
        ["exec_echo_stream"] = d => d.StepExecEchoStreamAsync(),
        ["exec_cat_stream"] = d => d.StepExecCatStreamAsync(),
        ["exec_stderr_stream"] = d => d.StepExecStderrStreamAsync(),
        ["fs_roundtrip"] = d => d.StepFsRoundtripAsync(),
        ["errors_surface"] = d => d.StepErrorsSurfaceAsync(),
        ["events_observe"] = d => d.StepEventsObserveAsync(),
        ["start_again"] = d => d.StepStartAgainAsync(),
        ["cancel_cross"] = d => d.StepCancelCrossAsync(),
        ["cancel_local"] = d => d.StepCancelLocalAsync(),
        ["capability_gates"] = d => d.StepCapabilityGatesAsync(),
        ["cleanup"] = d => d.StepCleanupAsync(),
    };

    private readonly Program.Args _args;
    private readonly JsonElement _scenario;
    private readonly Seed _seed;
    private readonly byte[] _payload;
    private readonly string _payloadSha;
    private readonly Dictionary<string, Dictionary<string, object?>> _stepsObs = new(StringComparer.Ordinal);

    private MachineClient? _clientA;
    private MachineClient? _clientB;
    private HashSet<string> _capabilities = new(StringComparer.Ordinal);
    private string? _instanceId;
    private int _aNotifications;

    public Driver(Program.Args args, JsonElement scenario)
    {
        _args = args;
        _scenario = scenario;
        var seedElement = scenario.GetProperty("seed");
        _seed = new Seed(
            seedElement.GetProperty("machinePrefix").GetString()!,
            seedElement.GetProperty("payloadSeed").GetString()!,
            seedElement.GetProperty("payloadBytes").GetInt32(),
            seedElement.GetProperty("payloadSha256").GetString()!,
            seedElement.GetProperty("echoText").GetString()!,
            seedElement.GetProperty("filePath").GetString()!,
            seedElement.GetProperty("cancelSleepSeconds").GetInt32(),
            seedElement.GetProperty("cancelLocalTimeoutMs").GetInt32(),
            seedElement.GetProperty("cancelLocalDelayMs").GetInt32(),
            seedElement.GetProperty("cancelPollSeconds").GetInt32(),
            seedElement.GetProperty("eventWaitSeconds").GetInt32(),
            seedElement.GetProperty("ioTimeoutSeconds").GetInt32());
        _payload = BuildPayload(_seed);
        _payloadSha = Sha256Hex(_payload);
        Machine = args.Name ?? $"{_seed.MachinePrefix}-{args.Label}-{args.RunId}";
    }

    private string Machine { get; }

    // -- full role -----------------------------------------------------------

    public async Task<Dictionary<string, object?>> RunFullAsync()
    {
        foreach (var step in _scenario.GetProperty("steps").EnumerateArray())
        {
            string id = step.GetProperty("id").GetString()!;
            string? requires = step.TryGetProperty("requires", out var req) && req.ValueKind == JsonValueKind.String
                ? req.GetString()
                : null;
            if (id != "handshake" && requires is not null && !_capabilities.Contains(requires))
            {
                _stepsObs[id] = new Dictionary<string, object?> { ["status"] = "skip", ["missing"] = requires };
                continue;
            }

            if (!Handlers.TryGetValue(id, out var handler))
            {
                throw new InvalidOperationException($"no handler for scenario step {id}");
            }

            Dictionary<string, object?> obs;
            try
            {
                obs = await handler(this).ConfigureAwait(false);
                if (!obs.ContainsKey("status"))
                {
                    obs["status"] = "ok";
                }
            }
            catch (Exception ex)
            {
                obs = new Dictionary<string, object?>
                {
                    ["status"] = "error",
                    ["error"] = new Dictionary<string, object?>
                    {
                        ["type"] = ex.GetType().Name,
                        ["code"] = ex is ChrixRpcException rpc ? rpc.Code : null,
                        ["message"] = ex.Message.Length > 500 ? ex.Message[..500] : ex.Message,
                    },
                };
            }

            _stepsObs[id] = obs;
        }

        await CloseClientsAsync().ConfigureAwait(false);
        return new Dictionary<string, object?>
        {
            ["sdk"] = "dotnet",
            ["role"] = "full",
            ["label"] = _args.Label,
            ["pipe"] = _args.Pipe,
            ["runId"] = _args.RunId,
            ["machine"] = Machine,
            ["capabilities"] = _capabilities.OrderBy(c => c, StringComparer.Ordinal).ToList(),
            ["steps"] = _stepsObs,
        };
    }

    // -- owner / observer roles ---------------------------------------------

    public async Task<Dictionary<string, object?>> RunOwnerAsync()
    {
        await using var client = await MachineClient.ConnectAsync(_args.Pipe).ConfigureAwait(false);
        var caps = client.Capabilities.OrderBy(c => c, StringComparer.Ordinal).ToList();
        var created = await client.CallAsync("machine.create", new { name = Machine }).ConfigureAwait(false);
        var started = await client.CallAsync("machine.start", new { name = Machine }).ConfigureAwait(false);
        var echo = await ExecEchoAsync(client).ConfigureAwait(false);
        bool fsWritten = false;
        string? payloadSha = null;
        if (caps.Contains("guestFs"))
        {
            var written = await FsWriteAsync(client).ConfigureAwait(false);
            fsWritten = written.TryGetProperty("bytesWritten", out var bw) && bw.TryGetInt32(out int count) && count == _payload.Length;
            payloadSha = _payloadSha;
        }

        return new Dictionary<string, object?>
        {
            ["sdk"] = "dotnet",
            ["role"] = "owner",
            ["name"] = Machine,
            ["capabilities"] = caps,
            ["instanceId"] = StringProperty(created, "instanceId"),
            ["state"] = StringProperty(started, "state"),
            ["echoText"] = Encoding.UTF8.GetString(echo),
            ["fsWritten"] = fsWritten,
            ["payloadSha256"] = payloadSha,
            ["filePath"] = _seed.FilePath,
        };
    }

    public async Task<Dictionary<string, object?>> RunObserverAsync()
    {
        await using var client = await MachineClient.ConnectAsync(_args.Pipe).ConfigureAwait(false);
        var caps = client.Capabilities.OrderBy(c => c, StringComparer.Ordinal).ToList();
        var got = await client.CallAsync("machine.get", new { name = Machine }).ConfigureAwait(false);
        var listed = await client.CallAsync("machine.list", new Dictionary<string, object?>()).ConfigureAwait(false);
        var names = new List<string>();
        if (listed.TryGetProperty("machines", out var machines) && machines.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in machines.EnumerateArray())
            {
                if (item.TryGetProperty("name", out var nameElement) && nameElement.GetString() is string name)
                {
                    names.Add(name);
                }
            }
        }

        var echo = await ExecEchoAsync(client).ConfigureAwait(false);
        string fsStatus = "skip";
        string? fsSha = null;
        bool? fsMatch = null;
        if (caps.Contains("guestFs"))
        {
            var (_, data) = await FsReadAsync(client).ConfigureAwait(false);
            fsStatus = "ok";
            fsSha = Sha256Hex(data);
            fsMatch = fsSha == _seed.PayloadSha256;
        }

        string? instance = StringProperty(got, "instanceId");
        var obs = new Dictionary<string, object?>
        {
            ["sdk"] = "dotnet",
            ["role"] = "observer",
            ["name"] = Machine,
            ["capabilities"] = caps,
            ["state"] = StringProperty(got, "state"),
            ["instanceId"] = instance,
            ["instanceIdMatch"] = _args.ExpectInstance is null ? null : instance == _args.ExpectInstance,
            ["listed"] = names.Contains(Machine),
            ["echoText"] = Encoding.UTF8.GetString(echo),
            ["fsStatus"] = fsStatus,
            ["fsSha256"] = fsSha,
            ["fsShaMatches"] = fsMatch,
            ["cleanup"] = null,
        };

        if (_args.Cleanup)
        {
            var stopped = await client.CallAsync("machine.stop", new { name = Machine }).ConfigureAwait(false);
            var deleted = await client.CallAsync("machine.delete", new { name = Machine, expectedId = instance }).ConfigureAwait(false);
            var getCode = await CaptureCodeAsync(() => client.CallAsync("machine.get", new { name = Machine })).ConfigureAwait(false);
            var listedAfter = await client.CallAsync("machine.list", new Dictionary<string, object?>()).ConfigureAwait(false);
            bool stillListed = false;
            if (listedAfter.TryGetProperty("machines", out var machines2) && machines2.ValueKind == JsonValueKind.Array)
            {
                stillListed = machines2.EnumerateArray().Any(item =>
                    item.TryGetProperty("name", out var nameElement) && nameElement.GetString() == Machine);
            }

            obs["cleanup"] = new Dictionary<string, object?>
            {
                ["stopState"] = StringProperty(stopped, "state"),
                ["deleted"] = deleted.TryGetProperty("deleted", out var d) && d.ValueKind == JsonValueKind.True,
                ["getAfterDeleteCode"] = getCode,
                ["listedAfterDelete"] = stillListed,
            };
        }

        return obs;
    }

    // -- steps ---------------------------------------------------------------

    private async Task<Dictionary<string, object?>> StepHandshakeAsync()
    {
        _clientA = await MachineClient.ConnectAsync(_args.Pipe).ConfigureAwait(false);
        _clientA.Notification += OnClientANotification;
        var caps = _clientA.Capabilities.OrderBy(c => c, StringComparer.Ordinal).ToList();
        _capabilities = new HashSet<string>(_clientA.Capabilities, StringComparer.Ordinal);
        var repeat = await _clientA.CallAsync("initialize", new { major = 1 }).ConfigureAwait(false);
        List<string>? repeatCaps = null;
        if (repeat.TryGetProperty("capabilities", out var rc) && rc.ValueKind == JsonValueKind.Array)
        {
            repeatCaps = rc.EnumerateArray()
                .Where(e => e.ValueKind == JsonValueKind.String)
                .Select(e => e.GetString()!)
                .OrderBy(c => c, StringComparer.Ordinal)
                .ToList();
        }

        int? major = repeat.TryGetProperty("major", out var maj) && maj.TryGetInt32(out int m) ? m : null;
        return new Dictionary<string, object?>
        {
            ["major"] = major,
            ["capabilities"] = caps,
            ["capabilitiesUnique"] = caps.Distinct(StringComparer.Ordinal).Count() == caps.Count,
            ["capabilitiesStrings"] = caps.All(c => c.Length > 0),
            ["repeatInitializeSame"] = repeatCaps is not null && repeatCaps.SequenceEqual(caps, StringComparer.Ordinal),
            ["pipeMatch"] = _clientA.PipeName == _args.Pipe,
        };
    }

    private void OnClientANotification(string method, JsonElement parameters)
    {
        if (method == "events.item")
        {
            Interlocked.Increment(ref _aNotifications);
        }
    }

    private async Task<Dictionary<string, object?>> StepCreateAsync()
    {
        var m = await _clientA!.CallAsync("machine.create", new { name = Machine }).ConfigureAwait(false);
        _instanceId = StringProperty(m, "instanceId");
        string? arch = StringProperty(m, "arch");
        int? cpus = IntProperty(m, "cpus");
        int? ram = IntProperty(m, "ramMiB");
        string? image = StringProperty(m, "image");
        bool? live = m.TryGetProperty("live", out var liveElement) && liveElement.ValueKind is JsonValueKind.True or JsonValueKind.False
            ? liveElement.GetBoolean()
            : null;
        return new Dictionary<string, object?>
        {
            ["nameMatch"] = StringProperty(m, "name") == Machine,
            ["state"] = StringProperty(m, "state"),
            ["instanceIdShape"] = IsHex32(_instanceId),
            ["arch"] = arch,
            ["archValid"] = arch is "amd64" or "arm64",
            ["cpus"] = cpus,
            ["cpusPositive"] = cpus >= 1,
            ["ramMiB"] = ram,
            ["ramPositive"] = ram >= 1,
            ["image"] = image,
            ["imageNonEmpty"] = !string.IsNullOrEmpty(image),
            ["live"] = live,
            ["liveBool"] = live is not null,
        };
    }

    private async Task<Dictionary<string, object?>> StepCreateDuplicateAsync()
    {
        var code = await CaptureCodeAsync(() => _clientA!.CallAsync("machine.create", new { name = Machine })).ConfigureAwait(false);
        return new Dictionary<string, object?> { ["errorCode"] = code };
    }

    private async Task<Dictionary<string, object?>> StepObserveSecondClientAsync()
    {
        _clientB = await MachineClient.ConnectAsync(_args.Pipe).ConfigureAwait(false);
        var got = await _clientB.CallAsync("machine.get", new { name = Machine }).ConfigureAwait(false);
        var listed = await _clientB.CallAsync("machine.list", new Dictionary<string, object?>()).ConfigureAwait(false);
        bool listIsArray = listed.TryGetProperty("machines", out var machines) && machines.ValueKind == JsonValueKind.Array;
        bool listedName = false;
        if (listIsArray)
        {
            foreach (var item in machines.EnumerateArray())
            {
                if (item.TryGetProperty("name", out var nameElement) && nameElement.GetString() == Machine)
                {
                    listedName = true;
                    break;
                }
            }
        }

        return new Dictionary<string, object?>
        {
            ["state"] = StringProperty(got, "state"),
            ["instanceIdMatch"] = StringProperty(got, "instanceId") == _instanceId,
            ["listed"] = listedName,
            ["listIsArray"] = listIsArray,
        };
    }

    private async Task<Dictionary<string, object?>> StepExpectedIdStaleAsync()
    {
        string stale = _instanceId == new string('f', 32) ? new string('e', 32) : new string('f', 32);
        var staleCode = await CaptureCodeAsync(() =>
            _clientA!.CallAsync("machine.start", new { name = Machine, expectedId = stale })).ConfigureAwait(false);
        var after = await _clientB!.CallAsync("machine.get", new { name = Machine }).ConfigureAwait(false);
        var started = await _clientA!.CallAsync("machine.start", new { name = Machine, expectedId = _instanceId }).ConfigureAwait(false);
        return new Dictionary<string, object?>
        {
            ["staleErrorCode"] = staleCode,
            ["stateAfterStale"] = StringProperty(after, "state"),
            ["startedState"] = StringProperty(started, "state"),
            ["instanceIdMatch"] = StringProperty(started, "instanceId") == _instanceId,
        };
    }

    private async Task<Dictionary<string, object?>> StepExecEchoStreamAsync()
    {
        var (streamId, stream) = await _clientA!.OpenStreamAsync("download").ConfigureAwait(false);
        try
        {
            var readTask = ReadAllAsync(stream);
            var result = await _clientA.CallAsync(
                "exec.run",
                new { name = Machine, argv = new[] { "/bin/echo", _seed.EchoText }, stdout = streamId }).ConfigureAwait(false);
            var data = await readTask.WaitAsync(TimeSpan.FromSeconds(_seed.IoTimeoutSeconds)).ConfigureAwait(false);
            return new Dictionary<string, object?>
            {
                ["exit"] = IntProperty(result, "exit"),
                ["stdoutText"] = Encoding.UTF8.GetString(data),
                ["stdoutBytes"] = data.Length,
                ["streamEof"] = true,
            };
        }
        finally
        {
            await stream.DisposeAsync().ConfigureAwait(false);
        }
    }

    private async Task<Dictionary<string, object?>> StepExecCatStreamAsync()
    {
        var (upId, upStream) = await _clientA!.OpenStreamAsync("upload").ConfigureAwait(false);
        var (downId, downStream) = await _clientA.OpenStreamAsync("download").ConfigureAwait(false);
        try
        {
            var writeTask = WriteUploadAsync(upStream, _payload);
            var readTask = ReadAllAsync(downStream);
            var result = await _clientA.CallAsync(
                "exec.run",
                new { name = Machine, argv = new[] { "/bin/cat" }, stdin = upId, stdout = downId }).ConfigureAwait(false);
            var data = await readTask.WaitAsync(TimeSpan.FromSeconds(_seed.IoTimeoutSeconds)).ConfigureAwait(false);
            await writeTask.WaitAsync(TimeSpan.FromSeconds(_seed.IoTimeoutSeconds)).ConfigureAwait(false);
            return new Dictionary<string, object?>
            {
                ["exit"] = IntProperty(result, "exit"),
                ["bytesIn"] = _payload.Length,
                ["bytesOut"] = data.Length,
                ["sha256"] = Sha256Hex(data),
                ["streamEof"] = true,
            };
        }
        finally
        {
            await upStream.DisposeAsync().ConfigureAwait(false);
            await downStream.DisposeAsync().ConfigureAwait(false);
        }
    }

    private async Task<Dictionary<string, object?>> StepExecStderrStreamAsync()
    {
        var (outId, outStream) = await _clientA!.OpenStreamAsync("download").ConfigureAwait(false);
        var (errId, errStream) = await _clientA.OpenStreamAsync("download").ConfigureAwait(false);
        try
        {
            var outTask = ReadAllAsync(outStream);
            var errTask = ReadAllAsync(errStream);
            var result = await _clientA.CallAsync(
                "exec.run",
                new
                {
                    name = Machine,
                    argv = new[] { "/bin/sh", "-c", "printf out; printf err >&2" },
                    stdout = outId,
                    stderr = errId,
                }).ConfigureAwait(false);
            var outData = await outTask.WaitAsync(TimeSpan.FromSeconds(_seed.IoTimeoutSeconds)).ConfigureAwait(false);
            var errData = await errTask.WaitAsync(TimeSpan.FromSeconds(_seed.IoTimeoutSeconds)).ConfigureAwait(false);
            return new Dictionary<string, object?>
            {
                ["exit"] = IntProperty(result, "exit"),
                ["stdoutText"] = Encoding.UTF8.GetString(outData),
                ["stderrText"] = Encoding.UTF8.GetString(errData),
                ["stdoutEof"] = true,
                ["stderrEof"] = true,
            };
        }
        finally
        {
            await outStream.DisposeAsync().ConfigureAwait(false);
            await errStream.DisposeAsync().ConfigureAwait(false);
        }
    }

    private async Task<Dictionary<string, object?>> StepFsRoundtripAsync()
    {
        var written = await FsWriteAsync(_clientA!).ConfigureAwait(false);
        var stat = await _clientA!.CallAsync("fs.stat", new { name = Machine, path = _seed.FilePath }).ConfigureAwait(false);
        var (read, data) = await FsReadAsync(_clientA).ConfigureAwait(false);
        return new Dictionary<string, object?>
        {
            ["bytesWritten"] = IntProperty(written, "bytesWritten"),
            ["statKind"] = StringProperty(stat, "kind"),
            ["statSizeBytes"] = IntProperty(stat, "sizeBytes"),
            ["bytesRead"] = IntProperty(read, "bytesRead"),
            ["bytesOut"] = data.Length,
            ["sha256"] = Sha256Hex(data),
            ["streamEof"] = true,
        };
    }

    private async Task<Dictionary<string, object?>> StepErrorsSurfaceAsync()
    {
        return new Dictionary<string, object?>
        {
            ["unknownMethod"] = await CaptureCodeAsync(() =>
                _clientA!.CallAsync("zz.noSuchMethod", new Dictionary<string, object?>())).ConfigureAwait(false),
            ["unknownMachine"] = await CaptureCodeAsync(() =>
                _clientA!.CallAsync("machine.get", new { name = "zz-no-such-machine" })).ConfigureAwait(false),
            ["missingRequired"] = await CaptureCodeAsync(() =>
                _clientA!.CallAsync("machine.create", new Dictionary<string, object?>())).ConfigureAwait(false),
            ["extraParam"] = await CaptureCodeAsync(() =>
                _clientA!.CallAsync("machine.get", new { name = Machine, zzUnknown = 1 })).ConfigureAwait(false),
        };
    }

    private async Task<Dictionary<string, object?>> StepEventsObserveAsync()
    {
        var notifications = new ConcurrentQueue<JsonElement>();
        Action<string, JsonElement> handler = (method, parameters) =>
        {
            if (method == "events.item")
            {
                notifications.Enqueue(parameters.Clone());
            }
        };
        _clientB!.Notification += handler;
        try
        {
            var sub = await _clientB.CallAsync("events.subscribe", new { name = Machine }).ConfigureAwait(false);
            string? subId = StringProperty(sub, "subscriptionId");
            JsonElement head = sub.TryGetProperty("head", out var headElement) && headElement.ValueKind == JsonValueKind.Object
                ? headElement
                : default;
            var stopped = await _clientA!.CallAsync("machine.stop", new { name = Machine }).ConfigureAwait(false);
            JsonElement? found = null;
            var deadline = DateTime.UtcNow.AddSeconds(_seed.EventWaitSeconds);
            while (DateTime.UtcNow < deadline && found is null)
            {
                foreach (var p in notifications.ToArray())
                {
                    if (p.ValueKind != JsonValueKind.Object)
                    {
                        continue;
                    }

                    if (!p.TryGetProperty("item", out var item) || item.ValueKind != JsonValueKind.Object)
                    {
                        continue;
                    }

                    if (!item.TryGetProperty("kind", out var kind) || kind.GetString() != "machine.stopped")
                    {
                        continue;
                    }

                    if (!item.TryGetProperty("name", out var itemName) || itemName.GetString() != Machine)
                    {
                        continue;
                    }

                    found = p;
                    break;
                }

                if (found is null)
                {
                    await Task.Delay(20).ConfigureAwait(false);
                }
            }

            await Task.Delay(150).ConfigureAwait(false);
            int other = Volatile.Read(ref _aNotifications);
            var unsubscribe = await _clientB.CallAsync("events.unsubscribe", new { subscriptionId = subId }).ConfigureAwait(false);
            var againCode = await CaptureCodeAsync(() =>
                _clientB.CallAsync("events.unsubscribe", new { subscriptionId = subId })).ConfigureAwait(false);

            JsonElement? itemElement = null;
            bool subscriptionMatch = false;
            if (found is { } f)
            {
                if (f.TryGetProperty("item", out var item) && item.ValueKind == JsonValueKind.Object)
                {
                    itemElement = item;
                }

                subscriptionMatch = f.TryGetProperty("subscriptionId", out var ps) && ps.GetString() == subId;
            }

            bool headSeqDecimal = head.ValueKind == JsonValueKind.Object
                && head.TryGetProperty("seq", out var seq)
                && seq.ValueKind == JsonValueKind.String
                && IsDecimal(seq.GetString());
            bool headEpochShape = head.ValueKind == JsonValueKind.Object
                && head.TryGetProperty("epoch", out var epoch)
                && epoch.ValueKind == JsonValueKind.String
                && IsHex32(epoch.GetString());
            bool unsubscribeEmpty = unsubscribe.ValueKind == JsonValueKind.Object && !unsubscribe.EnumerateObject().Any();
            return new Dictionary<string, object?>
            {
                ["subscriptionShape"] = IsHex32(subId),
                ["headSeqDecimal"] = headSeqDecimal,
                ["headEpochShape"] = headEpochShape,
                ["notified"] = found is not null,
                ["notifiedKind"] = itemElement is { } ie && ie.TryGetProperty("kind", out var k) ? k.GetString() : null,
                ["notifiedNameMatch"] = itemElement is { } ie2 && ie2.TryGetProperty("name", out var nm) && nm.GetString() == Machine,
                ["subscriptionMatch"] = subscriptionMatch,
                ["otherClientNotifications"] = other,
                ["unsubscribeEmpty"] = unsubscribeEmpty,
                ["unsubscribeAgainCode"] = againCode,
                ["stopState"] = StringProperty(stopped, "state"),
            };
        }
        finally
        {
            _clientB.Notification -= handler;
        }
    }

    private async Task<Dictionary<string, object?>> StepStartAgainAsync()
    {
        var started = await _clientA!.CallAsync("machine.start", new { name = Machine }).ConfigureAwait(false);
        return new Dictionary<string, object?>
        {
            ["state"] = StringProperty(started, "state"),
            ["instanceIdMatch"] = StringProperty(started, "instanceId") == _instanceId,
        };
    }

    private async Task<Dictionary<string, object?>> StepCancelCrossAsync()
    {
        string execId = $"msdk-xcan-{_args.RunId}";
        string sleep = _seed.CancelSleepSeconds.ToString(CultureInfo.InvariantCulture);
        var runTask = _clientA!.CallAsync(
            "exec.run",
            new { name = Machine, argv = new[] { "/bin/sleep", sleep }, executionId = execId });
        _ = runTask.ContinueWith(static t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted);

        bool? cancelled = null;
        var deadline = DateTime.UtcNow.AddSeconds(_seed.CancelPollSeconds);
        while (DateTime.UtcNow < deadline)
        {
            try
            {
                var ack = await _clientB!.CallAsync("exec.cancel", new { name = Machine, executionId = execId }).ConfigureAwait(false);
                cancelled = ack.TryGetProperty("cancelled", out var c) && c.ValueKind is JsonValueKind.True or JsonValueKind.False
                    ? c.GetBoolean()
                    : null;
                break;
            }
            catch (ChrixRpcException ex) when (ex.Code == -32004)
            {
                await Task.Delay(20).ConfigureAwait(false);
            }
        }

        int? exitCode = null;
        bool runFailed = false;
        try
        {
            var result = await runTask.WaitAsync(TimeSpan.FromSeconds(_seed.CancelSleepSeconds + 20)).ConfigureAwait(false);
            exitCode = IntProperty(result, "exit");
        }
        catch (Exception)
        {
            runFailed = true;
        }

        var after = await _clientB!.CallAsync("exec.cancel", new { name = Machine, executionId = execId }).ConfigureAwait(false);
        var unknownCode = await CaptureCodeAsync(() =>
            _clientB.CallAsync("exec.cancel", new { name = Machine, executionId = "zz-no-such-exec" })).ConfigureAwait(false);
        var got = await _clientA.CallAsync("machine.get", new { name = Machine }).ConfigureAwait(false);
        return new Dictionary<string, object?>
        {
            ["cancelAck"] = cancelled,
            ["exit"] = exitCode,
            ["exitSignalRange"] = exitCode is int code && code > 128 && code <= 255,
            ["runFailed"] = runFailed,
            ["cancelAfterCompletion"] = after.TryGetProperty("cancelled", out var ac) && ac.ValueKind is JsonValueKind.True or JsonValueKind.False
                ? ac.GetBoolean()
                : null,
            ["cancelUnknownCode"] = unknownCode,
            ["usableAfter"] = StringProperty(got, "state"),
        };
    }

    private async Task<Dictionary<string, object?>> StepCancelLocalAsync()
    {
        using var cts = new CancellationTokenSource();
        var task = _clientA!.CallAsync(
            "exec.run",
            new
            {
                name = Machine,
                argv = new[] { "/bin/sleep", _seed.CancelSleepSeconds.ToString(CultureInfo.InvariantCulture) },
                timeoutMs = _seed.CancelLocalTimeoutMs,
                executionId = $"msdk-lcan-{_args.RunId}",
            },
            cts.Token);
        cts.CancelAfter(_seed.CancelLocalDelayMs);
        bool localCancelled = false;
        try
        {
            await task.ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            localCancelled = true;
        }
        catch (Exception)
        {
            // Not a local cancellation; recorded as localCancelled=false for run.py.
        }

        var listed = await _clientA.CallAsync("machine.list", new Dictionary<string, object?>()).ConfigureAwait(false);
        bool usable = listed.TryGetProperty("machines", out var machines) && machines.ValueKind == JsonValueKind.Array;
        return new Dictionary<string, object?>
        {
            ["localCancelled"] = localCancelled,
            ["usableAfter"] = usable,
        };
    }

    private async Task<Dictionary<string, object?>> StepCapabilityGatesAsync()
    {
        var gates = new Dictionary<string, object?>(StringComparer.Ordinal);
        bool allOk = true;
        int expected = _scenario.GetProperty("gateExpectation").GetProperty("missingErrorCode").GetInt32();
        foreach (var gate in _scenario.GetProperty("gates").EnumerateArray())
        {
            string gid = gate.GetProperty("id").GetString()!;
            string requires = gate.GetProperty("requires").GetString()!;
            if (_capabilities.Contains(requires))
            {
                gates[gid] = new Dictionary<string, object?> { ["declared"] = true };
            }
            else
            {
                string method = gate.GetProperty("method").GetString()!;
                var parameters = GateParams(gate.GetProperty("params"), Machine);
                var code = await CaptureCodeAsync(() => _clientA!.CallAsync(method, parameters)).ConfigureAwait(false);
                gates[gid] = new Dictionary<string, object?> { ["declared"] = false, ["errorCode"] = code };
                if (code != expected)
                {
                    allOk = false;
                }
            }
        }

        return new Dictionary<string, object?>
        {
            ["gates"] = gates,
            ["allGatesMatchCapabilities"] = allOk,
        };
    }

    private async Task<Dictionary<string, object?>> StepCleanupAsync()
    {
        string? stopState = null;
        try
        {
            var stopped = await _clientA!.CallAsync("machine.stop", new { name = Machine }).ConfigureAwait(false);
            stopState = StringProperty(stopped, "state");
        }
        catch (Exception)
        {
            stopState = null;
        }

        bool deleted = false;
        try
        {
            var result = await _clientA!.CallAsync("machine.delete", new { name = Machine, expectedId = _instanceId }).ConfigureAwait(false);
            deleted = result.TryGetProperty("deleted", out var d) && d.ValueKind == JsonValueKind.True;
        }
        catch (Exception)
        {
            deleted = false;
        }

        var getCode = await CaptureCodeAsync(() =>
            _clientA!.CallAsync("machine.get", new { name = Machine })).ConfigureAwait(false);
        bool? listedAfter = null;
        bool listOk = false;
        if (_clientB is not null)
        {
            try
            {
                var listed = await _clientB.CallAsync("machine.list", new Dictionary<string, object?>()).ConfigureAwait(false);
                if (listed.TryGetProperty("machines", out var machines) && machines.ValueKind == JsonValueKind.Array)
                {
                    listOk = true;
                    listedAfter = machines.EnumerateArray().Any(item =>
                        item.TryGetProperty("name", out var nameElement) && nameElement.GetString() == Machine);
                }
            }
            catch (Exception)
            {
                listedAfter = null;
            }
        }

        await CloseClientsAsync().ConfigureAwait(false);
        return new Dictionary<string, object?>
        {
            ["stopState"] = stopState,
            ["deleted"] = deleted,
            ["getAfterDeleteCode"] = getCode,
            ["listedAfterDelete"] = listedAfter,
            ["listOk"] = listOk,
            ["closed"] = true,
        };
    }

    // -- helpers -------------------------------------------------------------

    private async Task<byte[]> ExecEchoAsync(MachineClient client)
    {
        var (streamId, stream) = await client.OpenStreamAsync("download").ConfigureAwait(false);
        try
        {
            var readTask = ReadAllAsync(stream);
            var result = await client.CallAsync(
                "exec.run",
                new { name = Machine, argv = new[] { "/bin/echo", _seed.EchoText }, stdout = streamId }).ConfigureAwait(false);
            _ = result;
            return await readTask.WaitAsync(TimeSpan.FromSeconds(_seed.IoTimeoutSeconds)).ConfigureAwait(false);
        }
        finally
        {
            await stream.DisposeAsync().ConfigureAwait(false);
        }
    }

    private async Task<JsonElement> FsWriteAsync(MachineClient client)
    {
        var (streamId, stream) = await client.OpenStreamAsync("upload").ConfigureAwait(false);
        try
        {
            var writeTask = WriteUploadAsync(stream, _payload);
            var written = await client.CallAsync(
                "fs.write",
                new
                {
                    name = Machine,
                    path = _seed.FilePath,
                    streamId,
                    overwrite = true,
                    expectedBytes = _payload.Length,
                }).ConfigureAwait(false);
            await writeTask.WaitAsync(TimeSpan.FromSeconds(_seed.IoTimeoutSeconds)).ConfigureAwait(false);
            return written;
        }
        finally
        {
            await stream.DisposeAsync().ConfigureAwait(false);
        }
    }

    private async Task<(JsonElement Read, byte[] Data)> FsReadAsync(MachineClient client)
    {
        var (streamId, stream) = await client.OpenStreamAsync("download").ConfigureAwait(false);
        try
        {
            var readTask = ReadAllAsync(stream);
            var read = await client.CallAsync(
                "fs.read",
                new { name = Machine, path = _seed.FilePath, streamId }).ConfigureAwait(false);
            var data = await readTask.WaitAsync(TimeSpan.FromSeconds(_seed.IoTimeoutSeconds)).ConfigureAwait(false);
            return (read, data);
        }
        finally
        {
            await stream.DisposeAsync().ConfigureAwait(false);
        }
    }

    private async Task CloseClientsAsync()
    {
        foreach (var client in new[] { _clientB, _clientA })
        {
            if (client is null)
            {
                continue;
            }

            try
            {
                await client.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception)
            {
                // Best-effort close; cleanup observations already recorded.
            }
        }
    }

    private static async Task WriteUploadAsync(Stream stream, byte[] payload)
    {
        if (payload.Length > 0)
        {
            await stream.WriteAsync(payload).ConfigureAwait(false);
        }

        await stream.DisposeAsync().ConfigureAwait(false);
    }

    private static async Task<byte[]> ReadAllAsync(Stream stream)
    {
        using var buffer = new MemoryStream();
        var chunk = new byte[65536];
        while (true)
        {
            int read = await stream.ReadAsync(chunk).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            buffer.Write(chunk, 0, read);
        }

        return buffer.ToArray();
    }

    private static async Task<int?> CaptureCodeAsync(Func<Task> action)
    {
        try
        {
            await action().ConfigureAwait(false);
            return 0;
        }
        catch (ChrixRpcException ex)
        {
            return ex.Code;
        }
        catch (Exception ex) when (ex is ChrixProtocolException or IOException or OperationCanceledException)
        {
            return null;
        }
    }

    private static string? StringProperty(JsonElement element, string name)
        => element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static int? IntProperty(JsonElement element, string name)
        => element.TryGetProperty(name, out var value) && value.TryGetInt32(out int result) ? result : null;

    private static bool IsHex32(string? value)
    {
        if (value is null || value.Length != 32 || value == new string('0', 32))
        {
            return false;
        }

        foreach (char c in value)
        {
            if (c is not ((>= '0' and <= '9') or (>= 'a' and <= 'f')))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsDecimal(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return false;
        }

        foreach (char c in value)
        {
            if (c is < '0' or > '9')
            {
                return false;
            }
        }

        return true;
    }

    private static string Sha256Hex(byte[] data) => Convert.ToHexStringLower(SHA256.HashData(data));

    private static byte[] BuildPayload(Seed seed)
    {
        using var buffer = new MemoryStream(seed.PayloadBytes);
        for (int k = 0; buffer.Length < seed.PayloadBytes; k++)
        {
            byte[] block = SHA256.HashData(Encoding.UTF8.GetBytes($"{seed.PayloadSeed}:{k}"));
            int take = (int)Math.Min(32, seed.PayloadBytes - buffer.Length);
            buffer.Write(block, 0, take);
        }

        return buffer.ToArray();
    }

    private static Dictionary<string, object?> GateParams(JsonElement parameters, string machine)
    {
        var result = new Dictionary<string, object?>(StringComparer.Ordinal);
        foreach (var property in parameters.EnumerateObject())
        {
            if (property.Name == "name"
                && property.Value.ValueKind == JsonValueKind.String
                && property.Value.GetString() is string text
                && text.StartsWith("$machine", StringComparison.Ordinal))
            {
                result[property.Name] = machine + text["$machine".Length..];
            }
            else
            {
                result[property.Name] = JsonToObject(property.Value);
            }
        }

        return result;
    }

    private static object? JsonToObject(JsonElement element) => element.ValueKind switch
    {
        JsonValueKind.String => element.GetString(),
        JsonValueKind.Number => element.TryGetInt64(out long l) ? l : element.GetDouble(),
        JsonValueKind.True => true,
        JsonValueKind.False => false,
        JsonValueKind.Null or JsonValueKind.Undefined => null,
        JsonValueKind.Array => element.EnumerateArray().Select(JsonToObject).ToList(),
        JsonValueKind.Object => element.EnumerateObject().ToDictionary(p => p.Name, p => JsonToObject(p.Value)),
        _ => null,
    };

    private sealed record Seed(
        string MachinePrefix,
        string PayloadSeed,
        int PayloadBytes,
        string PayloadSha256,
        string EchoText,
        string FilePath,
        int CancelSleepSeconds,
        int CancelLocalTimeoutMs,
        int CancelLocalDelayMs,
        int CancelPollSeconds,
        int EventWaitSeconds,
        int IoTimeoutSeconds);
}
