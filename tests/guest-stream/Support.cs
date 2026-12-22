// SPDX-License-Identifier: GPL-2.0-or-later
namespace Chrix.Product.Tests;

// One test case: a GuestAgent bound to a fresh pipe name that a GuestStream talks to through
// the injected Control.Request fixture.
internal sealed class Fixture : IDisposable
{
    internal readonly GuestAgent Agent = new();
    internal readonly GuestStream Stream;
    readonly IDisposable binding;

    internal Fixture()
    {
        string pipe = "guest-stream-" + Guid.NewGuid().ToString("N");
        binding = Control.Bind(pipe, Agent.Handle);
        Stream = new GuestStream(pipe);
    }

    public void Dispose() => binding.Dispose();

    internal void Expect(params string[] expected) => Check.Sequence(Agent.Log, expected);
}

internal static class Check
{
    internal static void True(bool condition, string what)
    {
        if (!condition) throw new Exception("assert failed: " + what);
    }

    internal static void Eq<T>(T actual, T expected, string what)
    {
        if (!EqualityComparer<T>.Default.Equals(actual, expected))
            throw new Exception($"{what}: expected {expected}, got {actual}");
    }

    internal static void Bytes(byte[] actual, ReadOnlySpan<byte> expected, string what)
    {
        if (!actual.AsSpan().SequenceEqual(expected))
            throw new Exception($"{what}: bytes differ (got {actual.Length} bytes, expected {expected.Length})");
    }

    internal static void Sequence(IEnumerable<string> actual, string[] expected)
    {
        string[] a = actual.ToArray();
        if (!a.SequenceEqual(expected))
            throw new Exception("request log mismatch\n  expected: " + string.Join(" | ", expected)
                + "\n  actual:   " + string.Join(" | ", a));
    }

    internal static void Throws<T>(Action action, string contains, string what) where T : Exception
    {
        try { action(); }
        catch (T e)
        {
            if (!e.Message.Contains(contains, StringComparison.Ordinal))
                throw new Exception($"{what}: {typeof(T).Name} message '{e.Message}' lacks '{contains}'");
            return;
        }
        catch (Exception e)
        {
            throw new Exception($"{what}: expected {typeof(T).Name}, got {e.GetType().Name}: {e.Message}");
        }
        throw new Exception($"{what}: expected {typeof(T).Name}, nothing was thrown");
    }
}
