using System.Diagnostics;

namespace Chrix.FuFuCode.Shell.Tests;

internal static class Program
{
    internal static async Task<int> Main(string[] args)
    {
        // 测试程序集同时充当假 chrix CLI：ChrixSandboxExecutionService 会以 `live exec|cancel ...` 启动它。
        if (args.Length > 0 && args[0] == "live")
            return FakeChrix.Run(args);
        return await TestRunner.RunAsync();
    }
}

internal sealed class AssertionException(string message) : Exception(message);

internal static class Check
{
    internal static void True(bool condition, string message)
    {
        if (!condition) throw new AssertionException(message);
    }

    internal static void Equal<T>(T expected, T actual, string what)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
            throw new AssertionException($"{what}: expected <{expected}>, actual <{actual}>");
    }

    internal static T Throws<T>(Action action, string what) where T : Exception
    {
        try { action(); }
        catch (T ex) { return ex; }
        catch (Exception ex)
        {
            throw new AssertionException($"{what}: expected {typeof(T).Name}, got {ex.GetType().Name}: {ex.Message}");
        }
        throw new AssertionException($"{what}: expected {typeof(T).Name}, nothing was thrown");
    }

    internal static async Task<T> ThrowsAsync<T>(Func<Task> action, string what) where T : Exception
    {
        try { await action(); }
        catch (T ex) { return ex; }
        catch (Exception ex)
        {
            throw new AssertionException($"{what}: expected {typeof(T).Name}, got {ex.GetType().Name}: {ex.Message}");
        }
        throw new AssertionException($"{what}: expected {typeof(T).Name}, nothing was thrown");
    }
}

internal static class TestRunner
{
    internal static async Task<int> RunAsync()
    {
        int passed = 0, failed = 0;
        foreach (var (name, body) in ChrixSandboxExecutionServiceTests.All())
        {
            var watch = Stopwatch.StartNew();
            try
            {
                await body();
                passed++;
                Console.WriteLine($"PASS {name} ({watch.ElapsedMilliseconds} ms)");
            }
            catch (Exception ex)
            {
                failed++;
                Console.WriteLine($"FAIL {name}: {ex.GetType().Name}: {ex.Message}");
                if (ex is not AssertionException) Console.WriteLine(ex.StackTrace);
            }
        }
        Console.WriteLine($"TOTAL {passed} passed, {failed} failed");
        return failed == 0 ? 0 : 1;
    }
}
