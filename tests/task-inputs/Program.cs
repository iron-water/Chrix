// SPDX-License-Identifier: GPL-2.0-or-later
using Chrix.Tasks.Inputs.Tests;

return await TestRunner.RunAsync(args).ConfigureAwait(false);

internal static class TestRunner
{
    public static async Task<int> RunAsync(string[] args)
    {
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
                    Console.WriteLine("usage: Chrix.TaskInputs.Tests [--filter substring] [--list]");
                    return 0;
                default:
                    Console.Error.WriteLine("unknown argument: " + args[i]);
                    return 2;
            }
        }

        var cases = new List<(string Name, Func<Task> Body)>();
        cases.AddRange(ManifestTests.Cases());
        cases.AddRange(SelectionTests.Cases());
        cases.AddRange(ImportTests.Cases());
        cases.AddRange(PatchTests.Cases());
        cases.AddRange(RecipeTests.Cases());
        cases.AddRange(AcceptanceTests.Cases());

        if (list)
        {
            foreach (var (name, _) in cases) Console.WriteLine(name);
            return 0;
        }

        int passed = 0, failed = 0;
        foreach (var (name, body) in cases)
        {
            if (filter is not null && !name.Contains(filter, StringComparison.OrdinalIgnoreCase)) continue;
            try
            {
                await body().ConfigureAwait(false);
                Console.WriteLine("PASS " + name);
                passed++;
            }
            catch (Exception e)
            {
                Console.WriteLine($"FAIL {name}: {e.GetType().Name}: {e.Message}");
                failed++;
            }
        }
        Console.WriteLine($"SUMMARY passed={passed} failed={failed}");
        return failed == 0 ? 0 : 1;
    }
}
