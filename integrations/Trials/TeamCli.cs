// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text.Json;
using System.Text.Json.Nodes;
using Chrix.Tasks.Inputs;

namespace Chrix.Trials;

public static class TeamCli
{
    static readonly JsonSerializerOptions Indented = new() { WriteIndented = true };

    public const string Usage = """
        chrix-trials - P2-06 team acceptance CLI (A source / B config / C tests / D fresh verification)

        usage:
          chrix-trials team-run --work <dir> [--task <id>] [--budget 5] [--python python] [--check-timeout 60]
              Runs baseline check, parallel trials A/B/C, compose conflict probe, A+C compose,
              fresh D verification (new authorized manifest), default-deny egress, artifact readback.
          chrix-trials status --work <dir> [--task <id>]
              Live status: budget, mainline ref, trial scenes, evidence records, advance query, egress ledger.
          chrix-trials artifact-take --work <dir> [--task <id>] [--select A,C]
              Reads only the delivered artifacts (A and C); B is refused as not selected.
          chrix-trials egress-request --work <dir> [--task <id>] [--policy deny|mock-loopback] [--target-host 127.0.0.1]
              Requests an upload of the release bundle. deny is the default and never touches the ledger.
              mock-loopback only reaches a 127.0.0.1 receiver created inside this process; non-loopback hosts
              are refused by the effect ledger before any socket exists.
          chrix-trials release --work <dir> [--task <id>]
              Releases trial workspaces A and C and the fresh D view; keeps B's scene for diagnosis.
        """;

    public static async Task<int> RunAsync(string[] args, TextWriter stdout, TextWriter stderr, CancellationToken ct = default)
    {
        if (args.Length == 0)
        {
            stdout.WriteLine(Usage);
            return 2;
        }
        if (args[0] is "help" or "--help" or "-h")
        {
            stdout.WriteLine(Usage);
            return 0;
        }
        string command = args[0];
        try
        {
            var options = ParseOptions(args.AsSpan(1).ToArray());
            switch (command)
            {
                case "team-run":
                {
                    RejectUnknown(options, "--work", "--task", "--budget", "--python", "--check-timeout");
                    var layout = new TeamLayout(Require(options, "--work"), Optional(options, "--task", "team-p2-06"));
                    int budget = ParseInt(Optional(options, "--budget", "5"), "--budget");
                    int timeout = ParseInt(Optional(options, "--check-timeout", "60"), "--check-timeout");
                    string python = Optional(options, "--python", "python");
                    var (exit, report) = await TeamRunner.RunAsync(new TeamRunOptions
                    {
                        WorkDir = layout.WorkDir,
                        TaskId = layout.TaskId,
                        BudgetLimit = budget,
                        Python = python,
                        CheckTimeoutSeconds = timeout,
                    }, ct).ConfigureAwait(false);
                    Write(stdout, report);
                    return exit;
                }
                case "status":
                {
                    RejectUnknown(options, "--work", "--task");
                    var layout = new TeamLayout(Require(options, "--work"), Optional(options, "--task", "team-p2-06"));
                    var (exit, result) = await TeamCommands.StatusAsync(layout, ct).ConfigureAwait(false);
                    Write(stdout, result);
                    return exit;
                }
                case "artifact-take":
                {
                    RejectUnknown(options, "--work", "--task", "--select");
                    var layout = new TeamLayout(Require(options, "--work"), Optional(options, "--task", "team-p2-06"));
                    string select = Optional(options, "--select", "A,C");
                    var (exit, result) = await TeamCommands.ArtifactTakeAsync(layout,
                        select.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries), ct).ConfigureAwait(false);
                    Write(stdout, result);
                    return exit;
                }
                case "egress-request":
                {
                    RejectUnknown(options, "--work", "--task", "--policy", "--target-host");
                    var layout = new TeamLayout(Require(options, "--work"), Optional(options, "--task", "team-p2-06"));
                    string policy = Optional(options, "--policy", EgressGate.PolicyDeny);
                    string host = Optional(options, "--target-host", "127.0.0.1");
                    var (exit, result) = await TeamCommands.EgressRequestAsync(layout, policy, host, ct).ConfigureAwait(false);
                    Write(stdout, result);
                    return exit;
                }
                case "release":
                {
                    RejectUnknown(options, "--work", "--task");
                    var layout = new TeamLayout(Require(options, "--work"), Optional(options, "--task", "team-p2-06"));
                    var (exit, result) = await TeamCommands.ReleaseAsync(layout, ct).ConfigureAwait(false);
                    Write(stdout, result);
                    return exit;
                }
                default:
                    return Fail(stdout, stderr, "unknown-command", "unknown command: " + command, 2);
            }
        }
        catch (TeamCliException e)
        {
            return Fail(stdout, stderr, e.Code, e.Message, e.Code is "invalid-arguments" ? 2 : 1);
        }
        catch (InputException e)
        {
            return Fail(stdout, stderr, e.Code, e.Message, 1);
        }
        catch (Exception e)
        {
            return Fail(stdout, stderr, "internal", e.GetType().Name + ": " + e.Message, 1);
        }
    }

    static void Write(TextWriter stdout, JsonObject value) => stdout.WriteLine(value.ToJsonString(Indented));

    static int Fail(TextWriter stdout, TextWriter stderr, string code, string message, int exitCode)
    {
        stdout.WriteLine(new JsonObject { ["ok"] = false, ["error"] = code, ["message"] = message }.ToJsonString(Indented));
        stderr.WriteLine("chrix-trials: " + code + ": " + message);
        return exitCode;
    }

    static Dictionary<string, string> ParseOptions(string[] args)
    {
        var options = new Dictionary<string, string>(StringComparer.Ordinal);
        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            if (!arg.StartsWith("--", StringComparison.Ordinal))
                throw new TeamCliException("invalid-arguments", "unexpected argument: " + arg);
            string key;
            string value;
            int equals = arg.IndexOf('=');
            if (equals > 0)
            {
                key = arg[..equals];
                value = arg[(equals + 1)..];
            }
            else
            {
                key = arg;
                if (i + 1 >= args.Length) throw new TeamCliException("invalid-arguments", "missing value for " + key);
                value = args[++i];
            }
            if (!options.TryAdd(key, value))
                throw new TeamCliException("invalid-arguments", "duplicate option: " + key);
        }
        return options;
    }

    static string Require(Dictionary<string, string> options, string key)
    {
        if (!options.TryGetValue(key, out string? value) || string.IsNullOrWhiteSpace(value))
            throw new TeamCliException("invalid-arguments", "missing required option " + key);
        return value;
    }

    static string Optional(Dictionary<string, string> options, string key, string fallback) =>
        options.TryGetValue(key, out string? value) && !string.IsNullOrWhiteSpace(value) ? value : fallback;

    static int ParseInt(string text, string key)
    {
        if (!int.TryParse(text, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out int value))
            throw new TeamCliException("invalid-arguments", key + " must be an integer");
        return value;
    }

    static void RejectUnknown(Dictionary<string, string> options, params string[] allowed)
    {
        foreach (string key in options.Keys)
            if (!allowed.Contains(key, StringComparer.Ordinal))
                throw new TeamCliException("invalid-arguments", "unknown option: " + key);
    }
}
