// SPDX-License-Identifier: GPL-2.0-or-later
namespace Chrix.TaskEffects.Tests;

internal static class Program
{
    static readonly List<(string Name, Func<Task> Body)> Tests = [];

    public static void Add(string name, Func<Task> body) => Tests.Add((name, body));

    static async Task<int> Main(string[] args)
    {
        ApprovalTests.Register();
        FreezeTests.Register();
        ConcurrencyTests.Register();
        string filter = args.Length > 0 ? args[0] : "";
        int passed = 0, failed = 0;
        foreach (var (name, body) in Tests)
        {
            if (filter.Length > 0 && !name.Contains(filter, StringComparison.OrdinalIgnoreCase)) continue;
            var watch = System.Diagnostics.Stopwatch.StartNew();
            try
            {
                await body().WaitAsync(TimeSpan.FromSeconds(90));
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
        Console.WriteLine($"task-effects: {passed} passed, {failed} failed");
        return failed == 0 ? 0 : 1;
    }
}
