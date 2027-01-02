// SPDX-License-Identifier: GPL-2.0-or-later
using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Chrix.Trials;

namespace Chrix.Trials.Tests;

internal sealed class TestFailureException(string message) : Exception(message);

internal static class Assert
{
    public static void True(bool condition, string message)
    {
        if (!condition) throw new TestFailureException(message);
    }

    public static void Equal<T>(T expected, T actual, string label)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
            throw new TestFailureException($"{label}: expected '{expected}', got '{actual}'");
    }

    public static void NotEqual<T>(T unexpected, T actual, string label)
    {
        if (EqualityComparer<T>.Default.Equals(unexpected, actual))
            throw new TestFailureException($"{label}: did not expect '{actual}'");
    }

    public static void Contains(string needle, string? haystack, string label)
    {
        if (haystack is null || !haystack.Contains(needle, StringComparison.Ordinal))
            throw new TestFailureException($"{label}: missing text '{needle}' in '{haystack}'");
    }

    public static void NotContains(string needle, string? haystack, string label)
    {
        if (haystack is not null && haystack.Contains(needle, StringComparison.Ordinal))
            throw new TestFailureException($"{label}: did not expect text '{needle}' in '{haystack}'");
    }

    public static void SequenceEqual<T>(IEnumerable<T> expected, IEnumerable<T> actual, string label)
    {
        T[] left = [.. expected];
        T[] right = [.. actual];
        if (!left.SequenceEqual(right))
            throw new TestFailureException($"{label}: expected [{string.Join(", ", left)}], got [{string.Join(", ", right)}]");
    }

    public static TException Throws<TException>(Action action, string label) where TException : Exception
    {
        try { action(); }
        catch (TException e) { return e; }
        catch (Exception e)
        {
            throw new TestFailureException($"{label}: expected {typeof(TException).Name}, got {e.GetType().Name}: {e.Message}");
        }
        throw new TestFailureException($"{label}: expected {typeof(TException).Name}, but nothing was thrown");
    }
}

internal static class J
{
    public static JsonNode? Get(JsonNode? node, string key) =>
        node is JsonObject obj && obj.TryGetPropertyValue(key, out JsonNode? value) ? value : null;

    public static JsonObject? Obj(JsonNode? node, string key) => Get(node, key) as JsonObject;
    public static JsonArray? Arr(JsonNode? node) => node as JsonArray;

    public static string Str(JsonNode? node) =>
        node is JsonValue value && value.TryGetValue(out string? text) ? text ?? "" : "";

    public static int Int(JsonNode? node)
    {
        if (node is JsonValue value)
        {
            if (value.TryGetValue(out int number)) return number;
            if (value.TryGetValue(out long wide)) return (int)wide;
        }
        throw new TestFailureException("expected integer JSON value, got: " + node?.ToJsonString());
    }

    public static bool Bool(JsonNode? node) =>
        node is JsonValue value && value.TryGetValue(out bool flag) ? flag : throw new TestFailureException("expected boolean JSON value, got: " + node?.ToJsonString());

    public static string[] Strings(JsonNode? node)
    {
        var list = new List<string>();
        if (node is JsonArray array)
            foreach (JsonNode? item in array) list.Add(Str(item));
        return [.. list];
    }
}

internal sealed class TempDir : IDisposable
{
    public string Path { get; }

    public TempDir(string prefix = "chrix-trials")
    {
        Path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), prefix + "-" + Guid.NewGuid().ToString("N")[..12]);
        Directory.CreateDirectory(Path);
    }

    public string Sub(string relative)
    {
        string full = System.IO.Path.Combine(Path, relative);
        Directory.CreateDirectory(full);
        return full;
    }

    public void Dispose()
    {
        try { FileTree.Delete(Path); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
}

internal sealed record CliResult(int ExitCode, JsonObject Json, string Stdout, string Stderr);

internal static class Cli
{
    public static async Task<CliResult> InProcAsync(params string[] args)
    {
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();
        int exit = await TeamCli.RunAsync(args, stdout, stderr);
        string text = stdout.ToString();
        JsonObject json = Parse(text);
        return new CliResult(exit, json, text, stderr.ToString());
    }

    public static JsonObject Parse(string text)
    {
        try { return JsonNode.Parse(text) as JsonObject ?? new JsonObject(); }
        catch (JsonException) { return new JsonObject(); }
    }

    public static string RepoRoot()
    {
        foreach (string start in new[] { Environment.CurrentDirectory, AppContext.BaseDirectory })
        {
            var dir = new DirectoryInfo(start);
            while (dir is not null)
            {
                if (File.Exists(System.IO.Path.Combine(dir.FullName, "integrations", "Trials", "Chrix.Trials.csproj")))
                    return dir.FullName;
                dir = dir.Parent;
            }
        }
        throw new TestFailureException("could not locate integrations/Trials/Chrix.Trials.csproj");
    }

    public static string TrialsDllPath()
    {
        string bin = System.IO.Path.Combine(RepoRoot(), "integrations", "Trials", "bin");
        if (!Directory.Exists(bin))
            throw new TestFailureException("Chrix.Trials build output is missing: " + bin);
        string config = ConfigSegment();
        string? fallback = null;
        foreach (string candidate in Directory.GetFiles(bin, "Chrix.Trials.dll", SearchOption.AllDirectories))
        {
            string? directory = System.IO.Path.GetDirectoryName(candidate);
            if (directory is null || !File.Exists(System.IO.Path.Combine(directory, "Chrix.Trials.runtimeconfig.json"))) continue;
            if (string.Equals(System.IO.Path.GetFileName(System.IO.Path.GetDirectoryName(directory)), config, StringComparison.OrdinalIgnoreCase))
                return candidate;
            fallback ??= candidate;
        }
        return fallback ?? throw new TestFailureException("Chrix.Trials.dll with runtimeconfig.json was not found under " + bin);
    }

    static string ConfigSegment()
    {
        string[] parts = AppContext.BaseDirectory.Split([System.IO.Path.DirectorySeparatorChar, System.IO.Path.AltDirectorySeparatorChar], StringSplitOptions.RemoveEmptyEntries);
        int netIndex = Array.FindIndex(parts, p => p.StartsWith("net", StringComparison.OrdinalIgnoreCase));
        return netIndex > 0 ? parts[netIndex - 1] : "Debug";
    }

    /// <summary>Runs the real CLI executable as a separate process (dotnet Chrix.Trials.dll ...).</summary>
    public static async Task<CliResult> ProcessAsync(params string[] args)
    {
        string dll = TrialsDllPath();
        var start = new ProcessStartInfo
        {
            FileName = "dotnet",
            WorkingDirectory = RepoRoot(),
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        start.ArgumentList.Add(dll);
        foreach (string arg in args) start.ArgumentList.Add(arg);
        using var process = new Process { StartInfo = start };
        if (!process.Start()) throw new TestFailureException("failed to start dotnet " + dll);
        Task<string> stdoutTask = process.StandardOutput.ReadToEndAsync();
        Task<string> stderrTask = process.StandardError.ReadToEndAsync();
        using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(3));
        try
        {
            await process.WaitForExitAsync(deadline.Token);
        }
        catch (OperationCanceledException)
        {
            try { process.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
            throw new TestFailureException("CLI subprocess timed out");
        }
        string stdout = await stdoutTask;
        string stderr = await stderrTask;
        return new CliResult(process.ExitCode, Parse(stdout), stdout, stderr);
    }

    public static void CopyDirectory(string source, string destination)
    {
        Directory.CreateDirectory(destination);
        foreach (string dir in Directory.GetDirectories(source, "*", SearchOption.AllDirectories))
        {
            string relative = System.IO.Path.GetRelativePath(source, dir);
            Directory.CreateDirectory(System.IO.Path.Combine(destination, relative));
        }
        foreach (string file in Directory.GetFiles(source, "*", SearchOption.AllDirectories))
        {
            string relative = System.IO.Path.GetRelativePath(source, file);
            string target = System.IO.Path.Combine(destination, relative);
            Directory.CreateDirectory(System.IO.Path.GetDirectoryName(target)!);
            File.Copy(file, target, overwrite: true);
        }
    }

    public static void WriteUtf8(string path, string content)
    {
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(path)!);
        File.WriteAllText(path, content, new UTF8Encoding(false));
    }
}
