// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text.Json;
using Chrix.Sdk;

namespace Chrix.Sdk.Tests;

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

internal static class Assert
{
    public static void True(bool condition, string message)
    {
        if (!condition)
        {
            throw new TestFailure(message);
        }
    }

    public static void False(bool condition, string message) => True(!condition, message);

    public static void Equal<T>(T expected, T actual, string message)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
        {
            throw new TestFailure($"{message}: expected {Format(expected)}, got {Format(actual)}");
        }
    }

    public static void SequenceEqual(ReadOnlySpan<byte> expected, ReadOnlySpan<byte> actual, string message)
    {
        if (!expected.SequenceEqual(actual))
        {
            throw new TestFailure($"{message}: expected {expected.Length} bytes, got {actual.Length} bytes");
        }
    }

    public static void Contains(string expectedSubstring, string actual, string message)
    {
        if (!actual.Contains(expectedSubstring, StringComparison.Ordinal))
        {
            throw new TestFailure($"{message}: {Format(actual)} does not contain {Format(expectedSubstring)}");
        }
    }

    public static TException Throws<TException>(Action action, string message) where TException : Exception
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
            throw new TestFailure($"{message}: expected {typeof(TException).Name}, got {Describe(ex)}");
        }

        throw new TestFailure($"{message}: expected {typeof(TException).Name}, but no exception was thrown");
    }

    public static async Task<TException> ThrowsAsync<TException>(Func<Task> action, string message) where TException : Exception
    {
        Task task;
        try
        {
            task = action();
        }
        catch (TException ex)
        {
            return ex;
        }
        catch (Exception ex)
        {
            throw new TestFailure($"{message}: expected {typeof(TException).Name}, got {Describe(ex)}");
        }

        try
        {
            await task.ConfigureAwait(false);
        }
        catch (TException ex)
        {
            return ex;
        }
        catch (Exception ex)
        {
            throw new TestFailure($"{message}: expected {typeof(TException).Name}, got {Describe(ex)}");
        }

        throw new TestFailure($"{message}: expected {typeof(TException).Name}, but the call succeeded");
    }

    public static Task<TException> ThrowsAsync<TException>(Task task, string message) where TException : Exception
        => ThrowsAsync<TException>(() => task, message);

    public static string Describe(Exception? exception)
    {
        return exception switch
        {
            null => "no exception",
            ChrixRpcException rpc => $"{nameof(ChrixRpcException)}({rpc.Code}: {rpc.Message})",
            _ => $"{exception.GetType().Name}: {exception.Message}",
        };
    }

    private static string Format<T>(T value)
    {
        return value switch
        {
            null => "null",
            string s => $"\"{s}\"",
            _ => value.ToString() ?? "",
        };
    }
}

internal sealed class TestCase
{
    public required string Name { get; init; }

    public required string Group { get; init; }

    /// <summary>Target keys: "scripted" (always), "all" (fake:all + real), "fake" (fake:all only),
    /// "none", "events", "snapshots", "reduced" (capability-matrix fake targets).</summary>
    public required string[] Targets { get; init; }

    public required Func<TestContext, Task> Body { get; init; }
}

internal sealed class TestResult
{
    public required string Target { get; init; }

    public required string Group { get; init; }

    public required string Name { get; init; }

    public required string Status { get; init; }

    public required string Detail { get; init; }

    public required double Seconds { get; init; }
}

internal sealed class TestContext
{
    public required string Mode { get; init; }

    public required string Target { get; init; }

    public required OpenRpcSpec Spec { get; init; }

    public required string RepoRoot { get; init; }

    public string? PipeName { get; init; }

    private int _counter;

    public string Suffix => $"{Environment.ProcessId % 10000}";

    public string NewName(string prefix)
    {
        var counter = Interlocked.Increment(ref _counter);
        var clean = new string(prefix.ToLowerInvariant().Where(c => char.IsAsciiLetterOrDigit(c) || c == '-').ToArray());
        if (clean.Length == 0 || !char.IsAsciiLetter(clean[0]))
        {
            clean = "t" + clean;
        }

        if (clean.Length > 22)
        {
            clean = clean[..22];
        }

        return $"{clean}-{Environment.ProcessId % 10000}-{counter}";
    }

    public async Task<MachineClient> ConnectAsync(CancellationToken cancellationToken = default)
    {
        if (PipeName is null)
        {
            throw new InvalidOperationException("this target has no control pipe");
        }

        return await MachineClient.ConnectAsync(PipeName, cancellationToken).ConfigureAwait(false);
    }

    public void RequireCapability(MachineClient client, string capability)
    {
        if (!client.Capabilities.Contains(capability))
        {
            throw new SkipException($"server does not declare capability '{capability}'");
        }
    }

    public void RequireMethodCapability(MachineClient client, string method)
    {
        if (!Spec.MethodRequires.TryGetValue(method, out var required))
        {
            return;
        }

        foreach (var capability in required)
        {
            RequireCapability(client, capability);
        }
    }
}

internal static class Helpers
{
    public static async Task<byte[]> ReadAllAsync(Stream stream)
    {
        using var buffer = new MemoryStream();
        var chunk = new byte[65536];
        while (true)
        {
            int read = await stream.ReadAsync(chunk).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            buffer.Write(chunk, 0, read);
        }

        return buffer.ToArray();
    }

    public static async Task<string> CreateStartedMachineAsync(TestContext ctx, MachineClient client, string prefix)
    {
        var name = ctx.NewName(prefix);
        await client.CallAsync("machine.create", new { name }).ConfigureAwait(false);
        var started = await client.CallAsync("machine.start", new { name }).ConfigureAwait(false);
        Assert.Equal("running", started.GetProperty("state").GetString(), "machine.start must return state=running");
        return name;
    }

    public static string AssertInstanceId(JsonElement machine)
    {
        Assert.True(machine.TryGetProperty("instanceId", out var element) && element.ValueKind == JsonValueKind.String,
            "machine must carry a string instanceId");
        var instanceId = element.GetString()!;
        Assert.True(instanceId.Length == 32 && instanceId.All(IsLowerHex), $"instanceId must be 32 lowercase hex characters, got '{instanceId}'");
        Assert.True(instanceId != new string('0', 32), "instanceId must not be all zero");
        return instanceId;
    }

    public static bool IsLowerHex(char c) => c is >= '0' and <= '9' or >= 'a' and <= 'f';

    public static bool IsLowerHexString(string value, int? length = null)
        => (length is null || value.Length == length.Value) && value.All(IsLowerHex);

    public static HashSet<string> ReadCapabilities(JsonElement initializeResult)
    {
        var set = new HashSet<string>(StringComparer.Ordinal);
        foreach (var capability in initializeResult.GetProperty("capabilities").EnumerateArray())
        {
            set.Add(capability.GetString()!);
        }

        return set;
    }
}
