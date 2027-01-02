// SPDX-License-Identifier: GPL-2.0-or-later
using System.Collections;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Chrix.Sdk;

namespace Chrix.TaskSdk.Tests;

internal sealed class TestFailure : Exception
{
    public TestFailure(string message) : base(message)
    {
    }
}

internal sealed class SkipException : Exception
{
    public SkipException(string message) : base(message)
    {
    }
}

internal sealed class TempDir : IDisposable
{
    public TempDir()
    {
        Path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "chrix-task-dotnet-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Path);
    }

    public string Path { get; }

    public void Dispose()
    {
        try
        {
            Directory.Delete(Path, recursive: true);
        }
        catch (Exception)
        {
        }
    }
}

internal static class Program
{
    private static string _root = "";
    private static string _mock = "";
    private static string _python = "python";
    private static JsonElement _vectors;
    private static string _token = "";
    private static string _home = "";

    public static async Task<int> Main(string[] args)
    {
        string? cliArg = null;
        string? dumpPath = null;
        string filter = "";
        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--cli":
                    if (++i >= args.Length)
                    {
                        Console.Error.WriteLine("missing value for --cli");
                        return 2;
                    }

                    cliArg = args[i];
                    break;
                case "--dump":
                    if (++i >= args.Length)
                    {
                        Console.Error.WriteLine("missing value for --dump");
                        return 2;
                    }

                    dumpPath = args[i];
                    break;
                case "--filter":
                    if (++i >= args.Length)
                    {
                        Console.Error.WriteLine("missing value for --filter");
                        return 2;
                    }

                    filter = args[i];
                    break;
                default:
                    Console.Error.WriteLine($"unknown argument: {args[i]}");
                    return 2;
            }
        }

        try
        {
            Initialize();
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"setup failed: {ex.Message}");
            return 2;
        }

        var tests = new List<(string Name, Func<Task> Run)>
        {
            ("constants_and_constructor_validation", TestConstantsAndConstructorValidation),
            ("invalid_call_arguments_do_not_spawn", TestInvalidCallArgumentsDoNotSpawn),
            ("all_methods_echo_verbatim_params", TestAllMethodsEchoVerbatimParams),
            ("empty_and_rich_params", TestEmptyAndRichParams),
            ("token_and_home_forwarding_and_redaction", TestTokenAndHomeForwardingAndRedaction),
            ("remote_errors_and_tolerant_envelopes", TestRemoteErrorsAndTolerantEnvelopes),
            ("malformed_and_truncated_stdout_rejected", TestMalformedAndTruncatedStdoutRejected),
            ("output_limit", TestOutputLimit),
            ("timeout_kills_and_never_retries", TestTimeoutKillsAndNeverRetries),
            ("cancel_kills_and_never_retries", TestCancelKillsAndNeverRetries),
            ("transport_failures", TestTransportFailures),
            ("cwd_and_split_utf8_and_unicode_params", TestCwdAndSplitUtf8AndUnicodeParams),
            ("concurrent_calls_on_shared_client", TestConcurrentCallsOnSharedClient),
        };

        int passed = 0, failed = 0;
        foreach (var (name, run) in tests)
        {
            if (filter.Length > 0 && !name.Contains(filter, StringComparison.Ordinal))
            {
                continue;
            }

            try
            {
                await run();
                passed++;
                Console.WriteLine($"PASS {name}");
            }
            catch (Exception ex)
            {
                failed++;
                Console.WriteLine($"FAIL {name}: {ex.GetType().Name}: {ex.Message}");
            }
        }

        if (cliArg is not null)
        {
            try
            {
                await RunRealCliAsync(ParseCliPrefix(cliArg));
                passed++;
                Console.WriteLine("PASS real-cli");
            }
            catch (Exception ex)
            {
                failed++;
                Console.WriteLine($"FAIL real-cli: {ex.GetType().Name}: {ex.Message}");
            }
        }
        else
        {
            Console.WriteLine("SKIP real-cli (pass --cli to query a real task RPC CLI)");
        }

        if (dumpPath is not null)
        {
            try
            {
                await WriteDumpAsync(dumpPath);
                passed++;
                Console.WriteLine("PASS dump");
            }
            catch (Exception ex)
            {
                failed++;
                Console.WriteLine($"FAIL dump: {ex.GetType().Name}: {ex.Message}");
            }
        }

        Console.WriteLine($"dotnet task SDK: {passed} passed, {failed} failed");
        return failed > 0 ? 1 : 0;
    }

    private static void Initialize()
    {
        _root = FindRoot();
        _mock = Path.Combine(_root, "tests", "task-sdk", "mock_task_rpc.py");
        _python = Environment.GetEnvironmentVariable("CHRIX_PYTHON") ?? "python";
        using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(_root, "tests", "task-sdk", "vectors.json")));
        _vectors = doc.RootElement.Clone();
        _token = _vectors.GetProperty("token").GetString()!;
        _home = _vectors.GetProperty("home").GetString()!;
    }

    private static string FindRoot()
    {
        var env = Environment.GetEnvironmentVariable("CHRIX_ROOT");
        if (!string.IsNullOrEmpty(env))
        {
            return env;
        }

        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "tests", "task-sdk", "mock_task_rpc.py")))
            {
                return dir.FullName;
            }

            dir = dir.Parent;
        }

        throw new InvalidOperationException("cannot locate repository root (set CHRIX_ROOT)");
    }

    // -- assertions ---------------------------------------------------------

    private static void Check(bool condition, string message)
    {
        if (!condition)
        {
            throw new TestFailure(message);
        }
    }

    private static void Equal<T>(T expected, T actual, string message)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
        {
            throw new TestFailure($"{message}: expected {expected}, got {actual}");
        }
    }

    private static TException Throws<TException>(Action action, string message) where TException : Exception
    {
        try
        {
            action();
        }
        catch (TException ex)
        {
            return ex;
        }
        catch (Exception ex)
        {
            throw new TestFailure($"{message}: expected {typeof(TException).Name}, got {ex.GetType().Name}: {ex.Message}");
        }

        throw new TestFailure($"{message}: expected {typeof(TException).Name}, nothing was thrown");
    }

    private static async Task<TException> ThrowsAsync<TException>(Func<Task> action, string message) where TException : Exception
    {
        try
        {
            await action();
        }
        catch (TException ex)
        {
            return ex;
        }
        catch (Exception ex)
        {
            throw new TestFailure($"{message}: expected {typeof(TException).Name}, got {ex.GetType().Name}: {ex.Message}");
        }

        throw new TestFailure($"{message}: expected {typeof(TException).Name}, nothing was thrown");
    }

    private static bool JsonEquals(JsonElement a, JsonElement b)
    {
        if (a.ValueKind != b.ValueKind)
        {
            return false;
        }

        switch (a.ValueKind)
        {
            case JsonValueKind.Object:
                var aProps = a.EnumerateObject().ToList();
                var bProps = b.EnumerateObject().ToList();
                if (aProps.Count != bProps.Count)
                {
                    return false;
                }

                foreach (var prop in aProps)
                {
                    if (!b.TryGetProperty(prop.Name, out JsonElement other) || !JsonEquals(prop.Value, other))
                    {
                        return false;
                    }
                }

                return true;
            case JsonValueKind.Array:
                var aItems = a.EnumerateArray().ToList();
                var bItems = b.EnumerateArray().ToList();
                if (aItems.Count != bItems.Count)
                {
                    return false;
                }

                for (int i = 0; i < aItems.Count; i++)
                {
                    if (!JsonEquals(aItems[i], bItems[i]))
                    {
                        return false;
                    }
                }

                return true;
            case JsonValueKind.String:
                return string.Equals(a.GetString(), b.GetString(), StringComparison.Ordinal);
            case JsonValueKind.Number:
                return string.Equals(a.GetRawText(), b.GetRawText(), StringComparison.Ordinal);
            default:
                return true;
        }
    }

    private static string Sha256Hex(string text) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)));

    // -- environment / mock helpers ----------------------------------------

    private static Dictionary<string, string> BaseEnv(Dictionary<string, string>? extra = null)
    {
        var env = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (DictionaryEntry entry in Environment.GetEnvironmentVariables())
        {
            if (entry.Key is not string key || entry.Value is not string value)
            {
                continue;
            }

            if (key.Length == 0 || key.StartsWith('=') || key.Contains('=') || key.Contains('\0'))
            {
                continue;
            }

            if (key.StartsWith("MOCK_TASK_", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            env[key] = value;
        }

        env.Remove("CHRIX_TASK_TOKEN");
        env.Remove("CHRIX_HOME");
        if (extra is not null)
        {
            foreach (var pair in extra)
            {
                env[pair.Key] = pair.Value;
            }
        }

        return env;
    }

    private static TaskClient MakeClient(
        string scenario,
        Dictionary<string, string>? extraEnv = null,
        string? token = null,
        string? home = null,
        TimeSpan? timeout = null,
        int maxOutputBytes = TaskClient.DefaultMaxOutputBytes,
        string? workingDirectory = null,
        Dictionary<string, string>? baseEnv = null)
    {
        var env = baseEnv is null
            ? BaseEnv()
            : new Dictionary<string, string>(baseEnv, StringComparer.OrdinalIgnoreCase);
        if (!env.ContainsKey("MOCK_TASK_SCENARIO"))
        {
            env["MOCK_TASK_SCENARIO"] = scenario;
        }

        if (extraEnv is not null)
        {
            foreach (var pair in extraEnv)
            {
                env[pair.Key] = pair.Value;
            }
        }

        return new TaskClient(
            new[] { _python, _mock },
            token: token,
            home: home,
            environment: env,
            timeout: timeout,
            maxOutputBytes: maxOutputBytes,
            workingDirectory: workingDirectory);
    }

    private static int CallCount(string path) =>
        File.Exists(path) ? File.ReadAllLines(path).Length : 0;

    private static bool ProcessAlive(int pid)
    {
        try
        {
            using var process = Process.GetProcessById(pid);
            return !process.HasExited;
        }
        catch (Exception)
        {
            return false;
        }
    }

    private static async Task WaitDeadAsync(int pid, int timeoutMs = 3000)
    {
        var deadline = Environment.TickCount64 + timeoutMs;
        while (Environment.TickCount64 < deadline)
        {
            if (!ProcessAlive(pid))
            {
                return;
            }

            await Task.Delay(50);
        }

        throw new TestFailure($"process {pid} is still alive after {timeoutMs}ms");
    }

    // -- tests --------------------------------------------------------------

    private static Task TestConstantsAndConstructorValidation()
    {
        Equal(15, TaskClient.Methods.Count, "method count");
        Equal("task.run", TaskClient.Methods[0], "first method");
        Equal("effect.send", TaskClient.Methods[^1], "last method");
        Equal(1024 * 1024, TaskClient.DefaultMaxOutputBytes, "default output cap");
        Check(TaskClient.DefaultTimeout > TimeSpan.Zero, "default timeout");
        Check(TaskClient.IsSupportedMethod("case.compare"), "IsSupportedMethod known");
        Check(!TaskClient.IsSupportedMethod("task.unknown"), "IsSupportedMethod unknown");

        Throws<ArgumentException>(() => new TaskClient(Array.Empty<string>()), "empty prefix");
        Throws<ArgumentException>(() => new TaskClient(new[] { "   " }), "blank executable");
        Throws<ArgumentException>(() => new TaskClient(new string[] { null! }), "null prefix item");
        Throws<ArgumentException>(() => new TaskClient(new[] { "python" }, token: ""), "empty token");
        Throws<ArgumentException>(() => new TaskClient(new[] { "python" }, token: "   "), "blank token");
        Throws<ArgumentOutOfRangeException>(() => new TaskClient(new[] { "python" }, timeout: TimeSpan.Zero), "zero timeout");
        Throws<ArgumentOutOfRangeException>(() => new TaskClient(new[] { "python" }, timeout: TimeSpan.FromSeconds(-1)), "negative timeout");
        Throws<ArgumentOutOfRangeException>(() => new TaskClient(new[] { "python" }, maxOutputBytes: 0), "zero cap");
        Throws<ArgumentException>(
            () => new TaskClient(new[] { "python" }, environment: new Dictionary<string, string> { ["A"] = null! }),
            "null env value");
        Throws<ArgumentException>(
            () => new TaskClient(new[] { "python" }, environment: new Dictionary<string, string> { ["A=B"] = "x" }),
            "invalid env key");
        return Task.CompletedTask;
    }

    private static async Task TestInvalidCallArgumentsDoNotSpawn()
    {
        using var tmp = new TempDir();
        string calls = Path.Combine(tmp.Path, "calls.txt");
        var client = MakeClient("echo", new Dictionary<string, string> { ["MOCK_TASK_CALLS_FILE"] = calls });
        await ThrowsAsync<ArgumentException>(() => client.CallAsync("unknown.method", new { }), "unknown method");
        await ThrowsAsync<ArgumentException>(() => client.CallAsync("", new { }), "empty method");
        await ThrowsAsync<ArgumentException>(() => client.CallAsync("task.observe", new[] { 1, 2 }), "array params");
        await ThrowsAsync<ArgumentException>(() => client.CallAsync("task.observe", "text"), "string params");
        using var arrayDoc = JsonDocument.Parse("[]");
        await ThrowsAsync<ArgumentException>(() => client.CallAsync("task.observe", arrayDoc.RootElement), "json array params");
        await ThrowsAsync<ArgumentException>(() => client.CallAsync("task.observe", new { x = double.NaN }), "NaN param");
        await ThrowsAsync<ArgumentOutOfRangeException>(() => client.CallAsync("task.observe", new { }, TimeSpan.Zero), "zero timeout");
        Check(!File.Exists(calls), "local validation must not launch the RPC process");
    }

    private static async Task TestAllMethodsEchoVerbatimParams()
    {
        var client = MakeClient("echo", token: _token, home: _home);
        var wrappers = new Dictionary<string, Func<object?, Task<JsonElement>>>(StringComparer.Ordinal)
        {
            ["task.run"] = p => client.TaskRunAsync(p),
            ["task.observe"] = p => client.TaskObserveAsync(p),
            ["case.capture"] = p => client.CaseCaptureAsync(p),
            ["case.try"] = p => client.CaseTryAsync(p),
            ["case.compare"] = p => client.CaseCompareAsync(p),
            ["artifact.take"] = p => client.ArtifactTakeAsync(p),
            ["task.handover"] = p => client.TaskHandoverAsync(p),
            ["task.release"] = p => client.TaskReleaseAsync(p),
            ["task.cancel"] = p => client.TaskCancelAsync(p),
            ["task.exec"] = p => client.TaskExecAsync(p),
            ["task.output"] = p => client.TaskOutputAsync(p),
            ["effect.request"] = p => client.EffectRequestAsync(p),
            ["effect.status"] = p => client.EffectStatusAsync(p),
            ["effect.decide"] = p => client.EffectDecideAsync(p),
            ["effect.send"] = p => client.EffectSendAsync(p),
        };
        Equal(TaskClient.Methods.Count, wrappers.Count, "wrapper count");
        foreach (var vector in _vectors.GetProperty("requests").EnumerateArray())
        {
            string method = vector.GetProperty("method").GetString()!;
            JsonElement parameters = vector.GetProperty("params");
            JsonElement result = await wrappers[method](parameters);
            Equal(method, result.GetProperty("method").GetString(), $"{method}: method");
            Check(JsonEquals(parameters, result.GetProperty("params")), $"{method}: params must round-trip verbatim");

            string[] expectedKeys = parameters.EnumerateObject().Select(p => p.Name).ToArray();
            string?[] actualKeys = result.GetProperty("paramsKeys").EnumerateArray().Select(e => e.GetString()).ToArray();
            Check(expectedKeys.SequenceEqual(actualKeys), $"{method}: paramsKeys order");
            string?[] topKeys = result.GetProperty("requestTopKeys").EnumerateArray().Select(e => e.GetString()).ToArray();
            Check(topKeys.SequenceEqual(new[] { "method", "params" }), $"{method}: request top-level keys");
            string?[] argv = result.GetProperty("argv").EnumerateArray().Select(e => e.GetString()).ToArray();
            Check(argv.SequenceEqual(new[] { "task", "rpc" }), $"{method}: argv");
            Equal(Sha256Hex(_token), result.GetProperty("tokenSha256").GetString(), $"{method}: token hash");
            Equal(_token.Length, result.GetProperty("tokenLength").GetInt32(), $"{method}: token length");
            Equal(_home, result.GetProperty("home").GetString(), $"{method}: home");
            Check(!result.GetProperty("requestContainsToken").GetBoolean(), $"{method}: token leaked into stdin");
            Check(!result.GetProperty("argvContainsToken").GetBoolean(), $"{method}: token leaked into argv");
        }
    }

    private static async Task TestEmptyAndRichParams()
    {
        var client = MakeClient("echo");
        using var emptyDoc = JsonDocument.Parse("{}");
        JsonElement result = await client.CallAsync("task.observe");
        Check(JsonEquals(result.GetProperty("params"), emptyDoc.RootElement), "null params become {}");
        Equal(0, result.GetProperty("paramsKeys").GetArrayLength(), "empty params keys");
        result = await client.TaskObserveAsync();
        Check(JsonEquals(result.GetProperty("params"), emptyDoc.RootElement), "omitted params become {}");

        var paramsDict = new Dictionary<string, object?>
        {
            ["taskId"] = "t-1",
            ["note"] = null,
            ["options"] = new Dictionary<string, object?>
            {
                ["cwd"] = "/tmp",
                ["text"] = "中文🙂",
                ["line"] = "a\nb",
            },
            ["flags"] = new object?[] { true, false, null, 3, 4.5 },
        };
        result = await client.CallAsync("case.capture", paramsDict);
        using var expectedDoc = JsonDocument.Parse(
            """{"taskId":"t-1","note":null,"options":{"cwd":"/tmp","text":"中文🙂","line":"a\nb"},"flags":[true,false,null,3,4.5]}""");
        Check(JsonEquals(expectedDoc.RootElement, result.GetProperty("params")), "dictionary params must round-trip verbatim");
        string?[] keys = result.GetProperty("paramsKeys").EnumerateArray().Select(e => e.GetString()).ToArray();
        Check(keys.SequenceEqual(new[] { "taskId", "note", "options", "flags" }), "dictionary key order");

        result = await client.CallAsync("task.observe", new { taskId = "t-1", note = (string?)null, nested = new { maxBytes = 4096 } });
        using var anonDoc = JsonDocument.Parse("""{"taskId":"t-1","note":null,"nested":{"maxBytes":4096}}""");
        Check(JsonEquals(anonDoc.RootElement, result.GetProperty("params")), "anonymous camelCase params with nulls");
    }

    private static async Task TestTokenAndHomeForwardingAndRedaction()
    {
        var client = MakeClient("echo", token: _token, home: _home);
        Check(!client.ToString()!.Contains(_token, StringComparison.Ordinal), "ToString leaked token");
        foreach (var prop in typeof(TaskClient).GetProperties())
        {
            string? text = prop.GetValue(client)?.ToString();
            Check(text is null || !text.Contains(_token, StringComparison.Ordinal), $"property {prop.Name} leaked token");
        }

        var error = await ThrowsAsync<TaskRpcException>(
            () => MakeClient("error-token", token: _token).TaskObserveAsync(new { }), "error-token");
        Equal("denied", error.Code, "error code");
        Equal("rejected token [redacted]", error.Message, "redacted message");
        Equal("task.observe", error.Method, "error method");
        Check(error is TaskClientException, "TaskRpcException derives from TaskClientException");
        Check(!error.ToString().Contains(_token, StringComparison.Ordinal), "exception leaked token");
        Check(error.Message.Contains("[redacted]", StringComparison.Ordinal), "redaction marker");

        var transport = await ThrowsAsync<TaskTransportException>(
            () => MakeClient("stderr-token", token: _token).TaskObserveAsync(new { }), "stderr-token");
        Equal(7, transport.ExitCode, "stderr-token exit code");
        Check(transport.Message.Contains('7'), "transport message has exit code");
        Check(transport.Message.Contains("was rejected", StringComparison.Ordinal), "transport message has stderr");
        Check(transport.Message.Contains("[redacted]", StringComparison.Ordinal), "transport stderr redacted");
        Check(!transport.ToString().Contains(_token, StringComparison.Ordinal), "transport exception leaked token");

        var inherited = BaseEnv(new Dictionary<string, string>
        {
            ["CHRIX_TASK_TOKEN"] = _token,
            ["CHRIX_HOME"] = _home,
        });
        JsonElement result = await MakeClient("echo", baseEnv: inherited).TaskObserveAsync(new { });
        Equal(Sha256Hex(_token), result.GetProperty("tokenSha256").GetString(), "inherited token hash");
        Equal(_home, result.GetProperty("home").GetString(), "inherited home");
        var inheritedError = await ThrowsAsync<TaskRpcException>(
            () => MakeClient("error-token", baseEnv: inherited).TaskObserveAsync(new { }), "inherited error-token");
        Equal("rejected token [redacted]", inheritedError.Message, "inherited token redacted");

        var overridden = BaseEnv(new Dictionary<string, string>
        {
            ["CHRIX_TASK_TOKEN"] = "old-token",
            ["CHRIX_HOME"] = "C:/old",
        });
        result = await MakeClient("echo", token: _token, home: _home, baseEnv: overridden).TaskObserveAsync(new { });
        Equal(Sha256Hex(_token), result.GetProperty("tokenSha256").GetString(), "overridden token hash");
        Equal(_home, result.GetProperty("home").GetString(), "overridden home");

        string? savedToken = Environment.GetEnvironmentVariable("CHRIX_TASK_TOKEN");
        string? savedHome = Environment.GetEnvironmentVariable("CHRIX_HOME");
        try
        {
            Environment.SetEnvironmentVariable("CHRIX_TASK_TOKEN", "outer-secret-token");
            Environment.SetEnvironmentVariable("CHRIX_HOME", "C:/outer-home");
            var minimal = new Dictionary<string, string> { ["MOCK_TASK_SCENARIO"] = "echo" };
            string? systemRoot = Environment.GetEnvironmentVariable("SystemRoot");
            if (!string.IsNullOrEmpty(systemRoot))
            {
                minimal["SystemRoot"] = systemRoot;
            }

            result = await MakeClient("echo", baseEnv: minimal).TaskObserveAsync(new { });
            Check(result.GetProperty("tokenSha256").ValueKind == JsonValueKind.Null, "replacement env drops outer token");
            Equal(0, result.GetProperty("tokenLength").GetInt32(), "replacement env token length");
            Check(result.GetProperty("home").ValueKind == JsonValueKind.Null, "replacement env drops outer home");
        }
        finally
        {
            Environment.SetEnvironmentVariable("CHRIX_TASK_TOKEN", savedToken);
            Environment.SetEnvironmentVariable("CHRIX_HOME", savedHome);
        }
    }

    private static async Task TestRemoteErrorsAndTolerantEnvelopes()
    {
        var error = await ThrowsAsync<TaskRpcException>(
            () => MakeClient("error").TaskObserveAsync(new { }), "error");
        Equal("conflict", error.Code, "error code");
        Equal("task is already released", error.Message, "error message");
        Equal("task.observe", error.Method, "error method");

        var busy = await ThrowsAsync<TaskRpcException>(
            () => MakeClient("error-result-null").TaskObserveAsync(new { }), "error-result-null");
        Equal("busy", busy.Code, "busy code");
        Equal("try later", busy.Message, "busy message");

        using var exitDoc = JsonDocument.Parse("""{"exit":3}""");
        Check(JsonEquals(exitDoc.RootElement, await MakeClient("ok-nonzero-exit").TaskObserveAsync(new { })),
            "valid ok envelope is honored despite nonzero exit");
        using var xDoc = JsonDocument.Parse("""{"x":1}""");
        Check(JsonEquals(xDoc.RootElement, await MakeClient("ok-extra").TaskObserveAsync(new { })),
            "extra envelope members and null error are tolerated");
        using var bomDoc = JsonDocument.Parse("""{"bom":true}""");
        Check(JsonEquals(bomDoc.RootElement, await MakeClient("bom-ok").TaskObserveAsync(new { })), "UTF-8 BOM tolerated");
        using var paddedDoc = JsonDocument.Parse("""{"padded":true}""");
        Check(JsonEquals(paddedDoc.RootElement, await MakeClient("padded-ok").TaskObserveAsync(new { })), "padded JSON tolerated");
    }

    private static async Task TestMalformedAndTruncatedStdoutRejected()
    {
        foreach (var scenario in _vectors.GetProperty("malformed").EnumerateArray().Select(e => e.GetString()!))
        {
            var error = await ThrowsAsync<TaskProtocolException>(
                () => MakeClient(scenario, token: _token).TaskObserveAsync(new { }), scenario);
            Check(error.Message.Length > 0, $"{scenario}: message");
            Check(!error.ToString().Contains(_token, StringComparison.Ordinal), $"{scenario}: leaked token");
        }
    }

    private static async Task TestOutputLimit()
    {
        var error = await ThrowsAsync<TaskProtocolException>(
            () => MakeClient("size", new Dictionary<string, string> { ["MOCK_TASK_SIZE"] = "8192" }, maxOutputBytes: 1024)
                .TaskObserveAsync(new { }), "over cap");
        Check(error.Message.Contains("1024", StringComparison.Ordinal) ||
              error.Message.Contains("exceeded", StringComparison.Ordinal), "output limit message");

        JsonElement result = await MakeClient("size", new Dictionary<string, string> { ["MOCK_TASK_SIZE"] = "512" }, maxOutputBytes: 1024)
            .TaskObserveAsync(new { });
        Equal(512, result.GetProperty("size").GetInt32(), "under cap size");
        Equal(512, result.GetProperty("blob").GetString()!.Length, "under cap blob length");

        result = await MakeClient("size", new Dictionary<string, string> { ["MOCK_TASK_SIZE"] = "64" }).TaskObserveAsync(new { });
        Check(JsonEquals(_vectors.GetProperty("outcomes").GetProperty("size").GetProperty("result"), result),
            "default cap result");
    }

    private static async Task TestTimeoutKillsAndNeverRetries()
    {
        using var tmp = new TempDir();
        string calls = Path.Combine(tmp.Path, "calls.txt");
        string pidfile = Path.Combine(tmp.Path, "pid.txt");
        var client = MakeClient(
            "slow",
            new Dictionary<string, string>
            {
                ["MOCK_TASK_SLEEP"] = "30",
                ["MOCK_TASK_CALLS_FILE"] = calls,
                ["MOCK_TASK_PID_FILE"] = pidfile,
            },
            timeout: TimeSpan.FromMilliseconds(300));
        var stopwatch = Stopwatch.StartNew();
        var error = await ThrowsAsync<TaskTimeoutException>(() => client.TaskObserveAsync(new { }), "timeout");
        stopwatch.Stop();
        Check(error.Message.Contains("timed out", StringComparison.Ordinal), "timeout message");
        Check(stopwatch.Elapsed < TimeSpan.FromSeconds(5), $"timeout took {stopwatch.Elapsed.TotalSeconds:0.00}s");
        Equal(1, CallCount(calls), "timeout must not retry");
        Check(File.Exists(pidfile), "mock did not record its pid");
        await WaitDeadAsync(int.Parse(File.ReadAllText(pidfile).Trim()));
    }

    private static async Task TestCancelKillsAndNeverRetries()
    {
        using var tmp = new TempDir();
        string calls = Path.Combine(tmp.Path, "calls.txt");
        string pidfile = Path.Combine(tmp.Path, "pid.txt");
        var client = MakeClient(
            "slow",
            new Dictionary<string, string>
            {
                ["MOCK_TASK_SLEEP"] = "30",
                ["MOCK_TASK_CALLS_FILE"] = calls,
                ["MOCK_TASK_PID_FILE"] = pidfile,
            },
            timeout: TimeSpan.FromSeconds(10));
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));
        var stopwatch = Stopwatch.StartNew();
        await ThrowsAsync<OperationCanceledException>(
            () => client.TaskObserveAsync(new { }, cancellationToken: cts.Token), "cancel");
        stopwatch.Stop();
        Check(stopwatch.Elapsed < TimeSpan.FromSeconds(5), $"cancel took {stopwatch.Elapsed.TotalSeconds:0.00}s");
        Equal(1, CallCount(calls), "cancel must not retry");
        Check(File.Exists(pidfile), "mock did not record its pid");
        await WaitDeadAsync(int.Parse(File.ReadAllText(pidfile).Trim()));
    }

    private static async Task TestTransportFailures()
    {
        var error = await ThrowsAsync<TaskTransportException>(() => MakeClient("empty").TaskObserveAsync(new { }), "empty");
        Equal(0, error.ExitCode, "empty exit code");
        Check(error.Message.Contains("without a response", StringComparison.Ordinal), "empty message");

        error = await ThrowsAsync<TaskTransportException>(() => MakeClient("empty-exit-3").TaskObserveAsync(new { }), "empty-exit-3");
        Equal(3, error.ExitCode, "empty-exit-3 exit code");
        Check(error.Message.Contains('3') && error.Message.Contains("boom", StringComparison.Ordinal), "empty-exit-3 message");

        error = await ThrowsAsync<TaskTransportException>(() => MakeClient("no-read").TaskObserveAsync(new { }), "no-read");
        Equal(3, error.ExitCode, "no-read exit code");

        var missing = new TaskClient(new[] { "definitely-not-a-real-executable-xyz-123" }, environment: BaseEnv());
        error = await ThrowsAsync<TaskTransportException>(() => missing.TaskObserveAsync(new { }), "missing executable");
        Check(error.ExitCode is null, "launch failure has null exit code");
        Check(error.Message.Contains("could not start", StringComparison.Ordinal), "launch failure message");
    }

    private static async Task TestCwdAndSplitUtf8AndUnicodeParams()
    {
        using var tmp = new TempDir();
        JsonElement result = await MakeClient("echo", workingDirectory: tmp.Path).TaskObserveAsync(new { });
        Equal(Path.GetFullPath(tmp.Path), Path.GetFullPath(result.GetProperty("cwd").GetString()!), "working directory");

        result = await MakeClient("split-utf8").TaskObserveAsync(new { });
        using var splitDoc = JsonDocument.Parse("""{"text":"中文🙂","method":"task.observe"}""");
        Check(JsonEquals(splitDoc.RootElement, result), "split UTF-8 response");

        var parameters = new Dictionary<string, object?>
        {
            ["text"] = "中文🙂\nline",
            ["nested"] = new Dictionary<string, object?> { ["escaped"] = "é", ["space"] = "a b" },
        };
        result = await MakeClient("echo").TaskObserveAsync(parameters);
        using var unicodeDoc = JsonDocument.Parse(
            """{"text":"中文🙂\nline","nested":{"escaped":"é","space":"a b"}}""");
        Check(JsonEquals(unicodeDoc.RootElement, result.GetProperty("params")), "unicode params round-trip");
    }

    private static async Task TestConcurrentCallsOnSharedClient()
    {
        var client = MakeClient("echo");
        var tasks = Enumerable.Range(0, 8).Select(async index =>
        {
            var parameters = new Dictionary<string, object?> { ["index"] = index, ["label"] = $"并发-{index}" };
            JsonElement result = await client.TaskObserveAsync(parameters);
            using var expected = JsonDocument.Parse(
                $$"""{"index":{{index}},"label":"并发-{{index}}"}""");
            Check(JsonEquals(expected.RootElement, result.GetProperty("params")), $"concurrent call {index}");
            return index;
        }).ToArray();
        int[] results = await Task.WhenAll(tasks);
        Check(results.SequenceEqual(Enumerable.Range(0, 8)), "concurrent call results");
    }

    // -- interoperability dump ---------------------------------------------

    private static async Task<Dictionary<string, object?>> NormalizeOutcomeAsync(
        string scenario, Dictionary<string, string>? extraEnv = null, string? token = null)
    {
        try
        {
            var client = MakeClient(scenario, extraEnv, token: token);
            JsonElement result = await client.TaskObserveAsync(new { });
            return new Dictionary<string, object?> { ["kind"] = "ok", ["result"] = result };
        }
        catch (TaskRpcException ex)
        {
            return new Dictionary<string, object?> { ["kind"] = "rpc", ["code"] = ex.Code, ["message"] = ex.Message };
        }
        catch (TaskProtocolException)
        {
            return new Dictionary<string, object?> { ["kind"] = "protocol" };
        }
        catch (TaskTransportException ex)
        {
            return new Dictionary<string, object?> { ["kind"] = "transport", ["exitCode"] = ex.ExitCode };
        }
        catch (TaskTimeoutException)
        {
            return new Dictionary<string, object?> { ["kind"] = "timeout" };
        }
        catch (OperationCanceledException)
        {
            return new Dictionary<string, object?> { ["kind"] = "cancelled" };
        }
    }

    private static async Task WriteDumpAsync(string path)
    {
        var requests = new List<Dictionary<string, object?>>();
        var client = MakeClient("echo", token: _token, home: _home);
        foreach (var vector in _vectors.GetProperty("requests").EnumerateArray())
        {
            string method = vector.GetProperty("method").GetString()!;
            JsonElement result = await client.CallAsync(method, vector.GetProperty("params"));
            requests.Add(new Dictionary<string, object?>
            {
                ["method"] = result.GetProperty("method").GetString(),
                ["params"] = result.GetProperty("params"),
                ["paramsKeys"] = result.GetProperty("paramsKeys"),
                ["requestTopKeys"] = result.GetProperty("requestTopKeys"),
                ["argv"] = result.GetProperty("argv"),
                ["requestContainsToken"] = result.GetProperty("requestContainsToken").GetBoolean(),
                ["argvContainsToken"] = result.GetProperty("argvContainsToken").GetBoolean(),
            });
        }

        var outcomes = new Dictionary<string, object?>();
        foreach (var scenario in _vectors.GetProperty("outcomes").EnumerateObject())
        {
            Dictionary<string, string>? extra = scenario.Name == "size"
                ? new Dictionary<string, string> { ["MOCK_TASK_SIZE"] = "64" }
                : null;
            string? token = scenario.Name == "error-token" ? _token : null;
            outcomes[scenario.Name] = await NormalizeOutcomeAsync(scenario.Name, extra, token);
        }

        foreach (var scenario in _vectors.GetProperty("malformed").EnumerateArray().Select(e => e.GetString()!))
        {
            outcomes[scenario] = await NormalizeOutcomeAsync(scenario, null, _token);
        }

        var dump = new Dictionary<string, object?>
        {
            ["language"] = "dotnet",
            ["requests"] = requests,
            ["outcomes"] = outcomes,
        };
        File.WriteAllText(path, JsonSerializer.Serialize(dump, new JsonSerializerOptions { WriteIndented = true }) + "\n");
    }

    // -- real CLI -----------------------------------------------------------

    private static string[] ParseCliPrefix(string value)
    {
        try
        {
            using var doc = JsonDocument.Parse(value);
            if (doc.RootElement.ValueKind == JsonValueKind.Array)
            {
                var items = doc.RootElement.EnumerateArray().ToList();
                if (items.Count > 0 && items.All(item => item.ValueKind == JsonValueKind.String))
                {
                    return items.Select(item => item.GetString()!).ToArray();
                }
            }
            else if (doc.RootElement.ValueKind == JsonValueKind.String)
            {
                string text = doc.RootElement.GetString()!;
                if (!string.IsNullOrWhiteSpace(text))
                {
                    return new[] { text };
                }
            }
        }
        catch (JsonException)
        {
        }

        var parts = new List<string>();
        var current = new StringBuilder();
        char quote = '\0';
        foreach (char ch in value)
        {
            if (quote != '\0')
            {
                if (ch == quote)
                {
                    quote = '\0';
                }
                else
                {
                    current.Append(ch);
                }
            }
            else if (ch == '"' || ch == '\'')
            {
                quote = ch;
            }
            else if (char.IsWhiteSpace(ch))
            {
                if (current.Length > 0)
                {
                    parts.Add(current.ToString());
                    current.Clear();
                }
            }
            else
            {
                current.Append(ch);
            }
        }

        if (current.Length > 0)
        {
            parts.Add(current.ToString());
        }

        if (parts.Count == 0)
        {
            throw new ArgumentException("--cli must not be empty");
        }

        return parts.ToArray();
    }

    private static (string Method, object Parameters) RealCliQuery()
    {
        string? raw = Environment.GetEnvironmentVariable("CHRIX_TASK_QUERY");
        if (string.IsNullOrEmpty(raw))
        {
            return ("task.observe", new { });
        }

        using var doc = JsonDocument.Parse(raw);
        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object ||
            !root.TryGetProperty("method", out JsonElement methodElement) ||
            methodElement.ValueKind != JsonValueKind.String ||
            !TaskClient.IsSupportedMethod(methodElement.GetString()!))
        {
            throw new ArgumentException("CHRIX_TASK_QUERY must be {\"method\": <task method>, \"params\": {...}}");
        }

        if (root.TryGetProperty("params", out JsonElement paramsElement) &&
            paramsElement.ValueKind != JsonValueKind.Object)
        {
            throw new ArgumentException("CHRIX_TASK_QUERY params must be an object");
        }

        object parameters = root.TryGetProperty("params", out JsonElement p) ? p.Clone() : new { };
        return (methodElement.GetString()!, parameters);
    }

    private static async Task RunRealCliAsync(string[] prefix)
    {
        var (method, parameters) = RealCliQuery();
        var client = new TaskClient(prefix);
        try
        {
            JsonElement result = await client.CallAsync(method, parameters);
            Console.WriteLine($"real CLI: {method} -> ok ({result.EnumerateObject().Count()} result keys)");
        }
        catch (TaskRpcException ex)
        {
            Console.WriteLine($"real CLI: {method} -> error {ex.Code}: {ex.Message}");
        }
    }
}
