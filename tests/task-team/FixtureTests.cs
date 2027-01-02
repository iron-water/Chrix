// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text;
using Chrix.Trials;
using StarryTasks;

namespace Chrix.Trials.Tests;

/// <summary>Proves the synthetic project really runs as a process and that each trial has distinct semantics.</summary>
internal static class FixtureTests
{
    public static void Register()
    {
        Program.Add("fixture-real-process-semantics", FixtureRealProcessSemantics);
        Program.Add("check-runner-timeout-is-reported", TimeoutIsReported);
    }

    static async Task FixtureRealProcessSemantics()
    {
        using var tmp = new TempDir("chrix-trials-fixture");
        string baseline = Path.Combine(tmp.Path, "baseline");
        Assert.True(FixtureProject.WriteBaselineIfMissing(baseline, "python"), "baseline should be written");
        Assert.True(!FixtureProject.WriteBaselineIfMissing(baseline, "python"), "existing baseline must not be rewritten");
        CheckDefinition definition = FixtureProject.BuildDefinition("python");
        TimeSpan timeout = TimeSpan.FromSeconds(60);

        CheckRunResult baseRun = await CheckProcessRunner.RunAsync(definition, baseline, timeout);
        Assert.Equal(1, baseRun.ExitCode, "baseline exit code");
        Assert.True(!baseRun.Passed, "baseline check must fail");
        Assert.True(!baseRun.TimedOut, "baseline must not time out");
        Assert.Contains("FAIL test_orders.py::test_sample_orders", baseRun.Stdout, "baseline failure line");
        Assert.Contains("RESULT total=1 pass=0 fail=1", baseRun.Stdout, "baseline summary");
        Assert.Equal("", baseRun.Stderr, "baseline stderr");
        Assert.Equal(64, baseRun.OutputDigest.Length, "output digest length");
        Assert.Equal(CheckProcessRunner.OutputDigest(Encoding.UTF8.GetBytes(baseRun.Stdout), Encoding.UTF8.GetBytes(baseRun.Stderr)),
            baseRun.OutputDigest, "output digest covers stdout and stderr");

        string a = Path.Combine(tmp.Path, "a");
        Cli.CopyDirectory(baseline, a);
        Cli.WriteUtf8(Path.Combine(a, "src", "orders.py"), FixtureProject.FixedOrdersSource);
        CheckRunResult aRun = await CheckProcessRunner.RunAsync(definition, a, timeout);
        Assert.Equal(0, aRun.ExitCode, "trial A exit code");
        Assert.Contains("RESULT total=1 pass=1 fail=0", aRun.Stdout, "trial A summary");

        string b = Path.Combine(tmp.Path, "b");
        Cli.CopyDirectory(baseline, b);
        Cli.WriteUtf8(Path.Combine(b, "config", "pricing.json"), FixtureProject.MaskingConfig);
        CheckRunResult bRun = await CheckProcessRunner.RunAsync(definition, b, timeout);
        Assert.Equal(0, bRun.ExitCode, "trial B masked pass");

        string c = Path.Combine(tmp.Path, "c");
        Cli.CopyDirectory(baseline, c);
        Cli.WriteUtf8(Path.Combine(c, "tests", "test_regression.py"), FixtureProject.RegressionTests);
        CheckRunResult cRun = await CheckProcessRunner.RunAsync(definition, c, timeout);
        Assert.Equal(1, cRun.ExitCode, "trial C exit code");
        Assert.Contains("FAIL test_regression.py::test_missing_discount_treated_as_zero", cRun.Stdout, "trial C regression failure");
        Assert.Contains("RESULT total=4 pass=2 fail=2", cRun.Stdout, "trial C summary");

        string ac = Path.Combine(tmp.Path, "ac");
        Cli.CopyDirectory(baseline, ac);
        Cli.WriteUtf8(Path.Combine(ac, "src", "orders.py"), FixtureProject.FixedOrdersSource);
        Cli.WriteUtf8(Path.Combine(ac, "tests", "test_regression.py"), FixtureProject.RegressionTests);
        CheckRunResult acRun = await CheckProcessRunner.RunAsync(definition, ac, timeout);
        Assert.Equal(0, acRun.ExitCode, "A+C exit code");
        Assert.Contains("RESULT total=4 pass=4 fail=0", acRun.Stdout, "A+C summary");

        Assert.Equal(0, Directory.GetDirectories(tmp.Path, "__pycache__", SearchOption.AllDirectories).Length,
            "python must not write __pycache__ into a checked tree");
        Assert.SequenceEqual(["checks/**", "data/**"], FixtureProject.ProtectedInputs, "checks and data are protected inputs");
        Assert.SequenceEqual(["checks/**", "config/**", "data/**", "src/**", "tests/**"], FixtureProject.AuthorizedPatterns, "authorized roots");
        Assert.True(!FixtureProject.AuthorizedPatterns.Any(p => p.StartsWith("private", StringComparison.Ordinal)),
            "private/** must stay outside the authorized view");
    }

    static async Task TimeoutIsReported()
    {
        using var tmp = new TempDir("chrix-trials-timeout");
        string dir = tmp.Sub("scene");
        CheckDefinition definition = new("slow", "python -c \"import time; time.sleep(30)\"", "argv", ["checks/**"], "chrix-team-host:local",
            ["python", "-c", "import time; time.sleep(30)"]);
        CheckRunResult run = await CheckProcessRunner.RunAsync(definition, dir, TimeSpan.FromMilliseconds(600));
        Assert.True(run.TimedOut, "slow process must time out");
        Assert.Equal(124, run.ExitCode, "timeout exit code");
        Assert.True(!run.Passed, "timed out run is not a pass");
        Assert.True(run.DurationMs < 30_000, "timeout should be enforced quickly");
    }
}
