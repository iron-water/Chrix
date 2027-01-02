// SPDX-License-Identifier: GPL-2.0-or-later
using Chrix.Tasks.Inputs;

namespace Chrix.Tasks.Inputs.Tests;

internal sealed class TestFailure(string message) : Exception(message);

internal static class Check
{
    public static void True(bool condition, string message)
    {
        if (!condition) throw new TestFailure(message);
    }

    public static void False(bool condition, string message) => True(!condition, message);

    public static void Equal<T>(T expected, T actual, string message)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
            throw new TestFailure($"{message}: expected {Format(expected)}, got {Format(actual)}");
    }

    public static void NotEqual<T>(T unexpected, T actual, string message)
    {
        if (EqualityComparer<T>.Default.Equals(unexpected, actual))
            throw new TestFailure($"{message}: value must differ from {Format(unexpected)}");
    }

    public static void SequenceEqual(ReadOnlySpan<byte> expected, ReadOnlySpan<byte> actual, string message)
    {
        if (!expected.SequenceEqual(actual))
            throw new TestFailure($"{message}: expected {expected.Length} bytes, got {actual.Length} bytes");
    }

    public static void Contains(string expected, string actual, string message)
    {
        if (!actual.Contains(expected, StringComparison.Ordinal))
            throw new TestFailure($"{message}: {Format(actual)} does not contain {Format(expected)}");
    }

    public static void NotContains(string unexpected, string actual, string message)
    {
        if (actual.Contains(unexpected, StringComparison.Ordinal))
            throw new TestFailure($"{message}: {Format(actual)} must not contain {Format(unexpected)}");
    }

    public static TException Throws<TException>(Action action, string message) where TException : Exception
    {
        try
        {
            action();
        }
        catch (TException e)
        {
            return e;
        }
        catch (Exception e)
        {
            throw new TestFailure($"{message}: expected {typeof(TException).Name}, got {e.GetType().Name}: {e.Message}");
        }
        throw new TestFailure($"{message}: expected {typeof(TException).Name}, nothing was thrown");
    }

    public static async Task<TException> ThrowsAsync<TException>(Func<Task> action, string message) where TException : Exception
    {
        try
        {
            await action().ConfigureAwait(false);
        }
        catch (TException e)
        {
            return e;
        }
        catch (Exception e)
        {
            throw new TestFailure($"{message}: expected {typeof(TException).Name}, got {e.GetType().Name}: {e.Message}");
        }
        throw new TestFailure($"{message}: expected {typeof(TException).Name}, nothing was thrown");
    }

    public static TException ThrowsCode<TException>(Action action, string code, string message) where TException : InputException
    {
        var e = Throws<TException>(action, message);
        Equal(code, e.Code, message + " code");
        return e;
    }

    public static async Task<TException> ThrowsCodeAsync<TException>(Func<Task> action, string code, string message)
        where TException : InputException
    {
        var e = await ThrowsAsync<TException>(action, message).ConfigureAwait(false);
        Equal(code, e.Code, message + " code");
        return e;
    }

    public static void ThrowsPath(Action action, string code, string message) =>
        ThrowsCode<InputPathException>(action, code, message);

    public static void ThrowsManifestPath(IEnumerable<InputEntry> entries, string code, string message)
    {
        var e = Throws<InputPathException>(() => InputManifest.Create(entries), message);
        Equal(code, e.Code, message + " code");
    }

    static string Format(object? value) => value switch
    {
        null => "null",
        string text => "\"" + (text.Length > 160 ? text[..160] + "…" : text) + "\"",
        byte[] bytes => $"byte[{bytes.Length}]",
        _ => value.ToString() ?? "null",
    };
}

internal sealed class TempDir : IDisposable
{
    public TempDir()
    {
        Path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "chrix-task-inputs-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Path);
    }

    public string Path { get; }

    public string Combine(params string[] parts) => System.IO.Path.Combine([Path, .. parts]);

    public string Write(string relative, string text)
    {
        string full = Combine(relative.Split('/'));
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(full)!);
        File.WriteAllText(full, text, new System.Text.UTF8Encoding(false));
        return full;
    }

    public string WriteBytes(string relative, byte[] bytes)
    {
        string full = Combine(relative.Split('/'));
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(full)!);
        File.WriteAllBytes(full, bytes);
        return full;
    }

    public void Dispose()
    {
        try
        {
            Directory.Delete(Path, recursive: true);
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}
