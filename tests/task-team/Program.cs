// SPDX-License-Identifier: GPL-2.0-or-later
using Chrix.Trials;

namespace Chrix.Trials.Tests;

internal static class Program
{
    static readonly List<(string Name, Func<Task> Body)> Tests = [];

    public static void Add(string name, Func<Task> body) => Tests.Add((name, body));

    static async Task<int> Main(string[] args)
    {
        BudgetTests.Register();
        FixtureTests.Register();
        EgressTests.Register();
        TeamFlowTests.Register();

        string? filter = null;
        bool list = false;
        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--filter":
                    if (i + 1 >= args.Length)
                    {
                        Console.Error.WriteLine("--filter requires a value");
                        return 2;
                    }
                    filter = args[++i];
                    break;
                case "--list":
                    list = true;
                    break;
                case "--help":
                case "-h":
                    Console.WriteLine("usage: TaskTeam.Tests [--filter substring] [--list]");
                    return 0;
                default:
                    Console.Error.WriteLine("unknown argument: " + args[i]);
                    return 2;
            }
        }
        if (list)
        {
            foreach (var (name, _) in Tests) Console.WriteLine(name);
            return 0;
        }

        int passed = 0, failed = 0;
        foreach (var (name, body) in Tests)
        {
            if (filter is not null && !name.Contains(filter, StringComparison.OrdinalIgnoreCase)) continue;
            var watch = System.Diagnostics.Stopwatch.StartNew();
            try
            {
                await body().WaitAsync(TimeSpan.FromMinutes(4));
                Console.WriteLine($"PASS {name} ({watch.ElapsedMilliseconds} ms)");
                passed++;
            }
            catch (Exception e)
            {
                Console.WriteLine($"FAIL {name} ({watch.ElapsedMilliseconds} ms): {e.GetType().Name}: {e.Message}");
                Console.WriteLine(e.StackTrace);
                failed++;
            }
        }
        Console.WriteLine($"task-team: {passed} passed, {failed} failed");
        return failed == 0 ? 0 : 1;
    }
}
