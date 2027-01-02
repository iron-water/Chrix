// SPDX-License-Identifier: GPL-2.0-or-later
using System.Globalization;

namespace StarryTasks.Tests;

internal static class Program
{
    private static async Task<int> Main(string[] args)
    {
        string? filter = null;
        string? runRoot = null;
        string? srbk = null;
        bool list = false;
        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--filter" when i + 1 < args.Length: filter = args[++i]; break;
                case "--root" when i + 1 < args.Length: runRoot = args[++i]; break;
                case "--srbk" when i + 1 < args.Length: srbk = args[++i]; break;
                case "--list": list = true; break;
                default:
                    Console.Error.WriteLine("Usage: StarryTasks.Tests [--filter text] [--root dir] [--srbk path] [--list]");
                    return 2;
            }
        }

        var tests = new List<TestCase>();
        StoreStreamTests.Register(tests);
        BindingTests.Register(tests);
        ComposeExportTests.Register(tests);
        DispatchTests.Register(tests);
        ShirobakoTests.Register(tests);

        if (list)
        {
            foreach (TestCase test in tests) Console.WriteLine(test.Name);
            return 0;
        }

        srbk ??= Environment.GetEnvironmentVariable("SHIROBAKO_SRBK_DLL");
        srbk ??= Environment.GetEnvironmentVariable("SHIROBAKO_CLI");
        srbk ??= ProbeShirobako();
        runRoot = Path.Combine(runRoot ?? Path.Combine(TestPaths.RepoRoot(), ".work", "starry-tasks"),
            "r-" + Guid.NewGuid().ToString("N"));
        runRoot = Path.GetFullPath(runRoot);
        Directory.CreateDirectory(runRoot);
        Console.WriteLine("root: " + runRoot);
        Console.WriteLine("srbk: " + (srbk is not null && File.Exists(srbk) ? srbk : "(not provided - live Shirobako test will skip)"));

        int passed = 0, failed = 0, skipped = 0, index = 0;
        foreach (TestCase test in tests)
        {
            if (filter is not null && !test.Name.Contains(filter, StringComparison.OrdinalIgnoreCase)) continue;
            string directory = Path.Combine(runRoot, "t" + (++index).ToString("00", CultureInfo.InvariantCulture));
            Directory.CreateDirectory(directory);
            try
            {
                await test.Run(new TestContext(directory, srbk)).ConfigureAwait(false);
                Console.WriteLine("PASS " + test.Name);
                passed++;
            }
            catch (SkipTestException e)
            {
                Console.WriteLine("SKIP " + test.Name + ": " + e.Message);
                skipped++;
            }
            catch (Exception e)
            {
                Console.WriteLine("FAIL " + test.Name + ": " + e.GetType().Name + ": " + e.Message);
                Console.WriteLine(e.StackTrace);
                failed++;
            }
        }
        Console.WriteLine($"SUMMARY passed={passed} failed={failed} skipped={skipped} root={runRoot}");
        if (failed == 0 && skipped == 0 && Environment.GetEnvironmentVariable("STARRY_TASKS_KEEP") != "1")
        {
            try { Directory.Delete(runRoot, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
        return failed == 0 ? 0 : 1;
    }

    private static string? ProbeShirobako()
    {
        string[] candidates =
        [
            Path.Combine(TestPaths.RepoRoot(), "..", "Shirobako", "src", "Shirobako.Cli", "bin", "Release", "net11.0", "srbk.dll"),
        ];
        return candidates.Select(Path.GetFullPath).FirstOrDefault(File.Exists);
    }
}
