// SPDX-License-Identifier: GPL-2.0-or-later
using System.Diagnostics;
using System.Text.Json;
using Chrix.Sdk;

namespace Chrix.Sdk.Tests;

/// <summary>
/// Test runner. Fake mode (default) starts tests/machine-v1/fake_server.py on isolated pipe
/// names with several capability sets; real mode (--pipe NAME) runs the same contract cases
/// against a live chrixd control pipe, skipping cases whose capability the server does not declare.
/// </summary>
internal static class Runner
{
    // Real-daemon cases can legitimately take tens of seconds (guests boot, 1 GiB overlay
    // creation); the timeout only caps a hang. Override with --timeout-seconds.
    private const int DefaultTimeoutSeconds = 180;

    public static async Task<int> RunAsync(string[] args)
    {
        string? pipeArg = null;
        string? filter = null;
        string? openrpcArg = null;
        bool json = false;
        var testTimeout = TimeSpan.FromSeconds(DefaultTimeoutSeconds);

        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--pipe":
                    if (i + 1 >= args.Length)
                    {
                        Console.Error.WriteLine("--pipe requires a value");
                        return 2;
                    }

                    pipeArg = args[++i];
                    break;
                case "--filter":
                    if (i + 1 >= args.Length)
                    {
                        Console.Error.WriteLine("--filter requires a value");
                        return 2;
                    }

                    filter = args[++i];
                    break;
                case "--openrpc":
                    if (i + 1 >= args.Length)
                    {
                        Console.Error.WriteLine("--openrpc requires a value");
                        return 2;
                    }

                    openrpcArg = args[++i];
                    break;
                case "--json":
                    json = true;
                    break;
                case "--timeout-seconds":
                    if (i + 1 >= args.Length || !int.TryParse(args[i + 1], out int seconds) || seconds is < 1 or > 3600)
                    {
                        Console.Error.WriteLine("--timeout-seconds requires an integer 1..3600");
                        return 2;
                    }

                    testTimeout = TimeSpan.FromSeconds(seconds);
                    i++;
                    break;
                case "--help":
                case "-h":
                    PrintHelp();
                    return 0;
                default:
                    Console.Error.WriteLine($"unknown argument: {args[i]}");
                    PrintHelp();
                    return 2;
            }
        }

        var repoRoot = FindRepoRoot();
        var openrpcPath = openrpcArg ?? Path.Combine(repoRoot, "api", "machine-v1", "openrpc.json");
        var spec = OpenRpcSpec.Load(openrpcPath);
        var tests = TestCatalog().Where(t => filter is null || t.Name.Contains(filter, StringComparison.Ordinal)).ToList();
        var results = new List<TestResult>();

        foreach (var test in tests.Where(t => t.Targets.Contains("scripted")))
        {
            var ctx = new TestContext { Mode = "scripted", Target = "scripted", Spec = spec, RepoRoot = repoRoot };
            var result = await RunTestAsync(test, ctx, testTimeout).ConfigureAwait(false);
            results.Add(result);
            Report(result, json, fake: null);
        }

        if (pipeArg is not null)
        {
            var pipe = pipeArg == "default" ? MachineClient.ResolvePipeName(null) : pipeArg;
            var target = "real:" + pipe;
            foreach (var test in tests.Where(t => t.Targets.Contains("all")))
            {
                var ctx = new TestContext { Mode = "real", Target = target, Spec = spec, RepoRoot = repoRoot, PipeName = pipe };
                var result = await RunTestAsync(test, ctx, testTimeout).ConfigureAwait(false);
                results.Add(result);
                Report(result, json, fake: null);
            }
        }
        else
        {
            var targets = new (string Target, string Capabilities, string Key)[]
            {
                ("fake:all", "all", "all"),
                ("fake:none", "", "none"),
                ("fake:events", "events", "events"),
                ("fake:snapshots", "snapshots", "snapshots"),
                ("fake:reduced", "arch.arm64", "reduced"),
            };

            foreach (var (target, capabilities, key) in targets)
            {
                var selected = tests
                    .Where(t => t.Targets.Contains(key) || (key == "all" && t.Targets.Contains("fake")))
                    .ToList();
                if (selected.Count == 0)
                {
                    continue;
                }

                FakeServer? fake = null;
                try
                {
                    fake = await FakeServer.StartAsync(repoRoot, capabilities).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    var setupResult = new TestResult
                    {
                        Target = target,
                        Group = "setup",
                        Name = "fake_server_start",
                        Status = "fail",
                        Detail = ex.Message,
                        Seconds = 0,
                    };
                    results.Add(setupResult);
                    Report(setupResult, json, fake: null);
                    continue;
                }

                try
                {
                    foreach (var test in selected)
                    {
                        var ctx = new TestContext { Mode = "fake", Target = target, Spec = spec, RepoRoot = repoRoot, PipeName = fake.Pipe };
                        var result = await RunTestAsync(test, ctx, testTimeout).ConfigureAwait(false);
                        results.Add(result);
                        Report(result, json, fake);
                    }
                }
                finally
                {
                    await fake.DisposeAsync().ConfigureAwait(false);
                }
            }
        }

        var passed = results.Count(r => r.Status == "pass");
        var failed = results.Count(r => r.Status == "fail");
        var skipped = results.Count(r => r.Status == "skip");
        var mode = pipeArg is null ? "fake" : "real";
        if (json)
        {
            var summary = new
            {
                openrpc = openrpcPath,
                openrpcSha256 = spec.Sha256,
                mode,
                passed,
                failed,
                skipped,
                results = results.Select(r => new
                {
                    target = r.Target,
                    group = r.Group,
                    name = r.Name,
                    status = r.Status,
                    detail = r.Detail,
                    seconds = r.Seconds,
                }),
            };
            Console.WriteLine(JsonSerializer.Serialize(summary, new JsonSerializerOptions { WriteIndented = true }));
        }
        else
        {
            Console.WriteLine();
            Console.WriteLine($"{passed} passed, {failed} failed, {skipped} skipped (openrpc sha256 {spec.Sha256[..16]}…, mode {mode})");
        }

        return failed > 0 ? 1 : 0;
    }

    private static async Task<TestResult> RunTestAsync(TestCase test, TestContext ctx, TimeSpan timeout)
    {
        var watch = Stopwatch.StartNew();
        string status = "pass";
        string detail = "";
        try
        {
            var body = test.Body(ctx);
            var completed = await Task.WhenAny(body, Task.Delay(timeout)).ConfigureAwait(false);
            if (completed != body)
            {
                _ = body.ContinueWith(static t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted);
                status = "fail";
                detail = $"timed out after {timeout.TotalSeconds:F0}s";
            }
            else
            {
                await body.ConfigureAwait(false);
            }
        }
        catch (SkipException ex)
        {
            status = "skip";
            detail = ex.Message;
        }
        catch (TestFailure ex)
        {
            status = "fail";
            detail = ex.Message;
        }
        catch (Exception ex)
        {
            status = "fail";
            detail = $"{ex.GetType().Name}: {ex.Message}\n{ex.StackTrace}";
        }

        watch.Stop();
        return new TestResult
        {
            Target = ctx.Target,
            Group = test.Group,
            Name = test.Name,
            Status = status,
            Detail = detail,
            Seconds = Math.Round(watch.Elapsed.TotalSeconds, 3),
        };
    }

    private static void Report(TestResult result, bool json, FakeServer? fake)
    {
        if (json)
        {
            return;
        }

        var line = $"[{result.Status.ToUpperInvariant(),-4}] {result.Target} :: {result.Group}/{result.Name} ({result.Seconds:F2}s)";
        if (result.Detail.Length > 0)
        {
            line += " — " + result.Detail.Split('\n')[0];
        }

        Console.WriteLine(line);
        if (result.Status == "fail" && result.Detail.Contains('\n'))
        {
            foreach (var extra in result.Detail.Split('\n').Skip(1).Take(3))
            {
                Console.WriteLine("         " + extra);
            }
        }

        if (result.Status == "fail" && fake is not null)
        {
            var tail = fake.LogTail();
            if (tail.Length > 0)
            {
                Console.WriteLine("         fake log tail:\n           " + tail.Replace("\n", "\n           "));
            }
        }
    }

    private static List<TestCase> TestCatalog()
    {
        var all = new List<TestCase>();
        all.AddRange(UnitTests.All());
        all.AddRange(FramingTests.All());
        all.AddRange(ContractTests.All());
        all.AddRange(CapabilityTests.All());
        var duplicates = all.GroupBy(t => t.Name, StringComparer.Ordinal).Where(g => g.Count() > 1).Select(g => g.Key).ToArray();
        if (duplicates.Length > 0)
        {
            throw new InvalidOperationException("duplicate test names: " + string.Join(", ", duplicates));
        }

        return all;
    }

    private static string FindRepoRoot()
    {
        var env = Environment.GetEnvironmentVariable("CHRIX_ROOT");
        if (!string.IsNullOrEmpty(env) && File.Exists(Path.Combine(env, "api", "machine-v1", "openrpc.json")))
        {
            return Path.GetFullPath(env);
        }

        foreach (var start in new[] { AppContext.BaseDirectory, Environment.CurrentDirectory })
        {
            var dir = new DirectoryInfo(start);
            while (dir is not null)
            {
                if (File.Exists(Path.Combine(dir.FullName, "api", "machine-v1", "openrpc.json")))
                {
                    return dir.FullName;
                }

                dir = dir.Parent;
            }
        }

        throw new InvalidOperationException("cannot locate the repository root (api/machine-v1/openrpc.json); set CHRIX_ROOT");
    }

    private static void PrintHelp()
    {
        Console.WriteLine("""
            Chrix .NET SDK contract tests (fake and real Machine API v1 endpoints)

            Usage:
              dotnet run --project tests/sdk/dotnet -c Release -- [options]

            Options:
              --pipe NAME      run the contract cases against a real chrixd control pipe.
                               "default" resolves chrix-<SID> (plus the CHRIX_HOME suffix).
                               Omit for fake mode (starts tests/machine-v1/fake_server.py).
              --filter TEXT    only run tests whose name contains TEXT.
              --openrpc PATH   override api/machine-v1/openrpc.json.
              --timeout-seconds N  per-test hang timeout in seconds (default 180, 1..3600).
              --json           emit the result summary as JSON.
              --help           show this help.

            Fake mode starts isolated fake servers with capabilities all / none / events /
            snapshots / arch.arm64 and also runs the scripted framing tests (no external server).
            Exit code 0 = every executed test passed; 1 = at least one failure.
            """);
    }
}
