// SPDX-License-Identifier: GPL-2.0-or-later
using System.ComponentModel;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using StarryTasks;

namespace Chrix.Trials;

public sealed record CheckRunResult(int ExitCode, bool TimedOut, string Stdout, string Stderr, string OutputDigest, long DurationMs)
{
    public bool Passed => !TimedOut && ExitCode == 0;
}

/// <summary>Executes a target-owned check definition as a real host process inside a real directory.</summary>
public static class CheckProcessRunner
{
    public static async Task<CheckRunResult> RunAsync(CheckDefinition definition, string workingDirectory,
        TimeSpan timeout, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(definition);
        definition.Validate();
        if (!Directory.Exists(workingDirectory))
            throw new DirectoryNotFoundException("check working directory does not exist: " + workingDirectory);

        var start = new ProcessStartInfo
        {
            WorkingDirectory = workingDirectory,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        switch (definition.Shell)
        {
            case "argv":
                IReadOnlyList<string> argv = definition.Argv ?? throw new InvalidOperationException("argv shell requires Argv");
                start.FileName = argv[0];
                for (int i = 1; i < argv.Count; i++) start.ArgumentList.Add(argv[i]);
                break;
            case "cmd":
                if (!OperatingSystem.IsWindows()) throw new NotSupportedException("cmd shell requires Windows");
                start.FileName = "cmd.exe";
                start.Arguments = "/d /s /c \"" + definition.Command + "\"";
                break;
            case "pwsh":
                start.FileName = OperatingSystem.IsWindows() ? "pwsh.exe" : "pwsh";
                start.ArgumentList.Add("-NoProfile");
                start.ArgumentList.Add("-NonInteractive");
                start.ArgumentList.Add("-Command");
                start.ArgumentList.Add(definition.Command);
                break;
            case "sh":
            case "bash":
                start.FileName = definition.Shell == "bash"
                    ? (OperatingSystem.IsWindows() ? "bash" : "/bin/bash")
                    : (OperatingSystem.IsWindows() ? "sh" : "/bin/sh");
                start.ArgumentList.Add("-c");
                start.ArgumentList.Add(definition.Command);
                break;
            default:
                throw new NotSupportedException("unsupported check shell: " + definition.Shell);
        }
        // Python must never write __pycache__ into a checked tree: the observation must stay clean.
        start.Environment["PYTHONDONTWRITEBYTECODE"] = "1";
        start.Environment["PYTHONIOENCODING"] = "utf-8";
        start.Environment["PYTHONUTF8"] = "1";

        var watch = Stopwatch.StartNew();
        using var process = new Process { StartInfo = start };
        if (!process.Start()) throw new InvalidOperationException("failed to start check process: " + start.FileName);
        try { process.StandardInput.Close(); } catch (IOException) { }

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(timeout);
        Task<byte[]> stdoutTask = ReadAllAsync(process.StandardOutput.BaseStream);
        Task<byte[]> stderrTask = ReadAllAsync(process.StandardError.BaseStream);
        bool timedOut = false;
        try
        {
            await process.WaitForExitAsync(deadline.Token).ConfigureAwait(false);
            await Task.WhenAll(stdoutTask, stderrTask).WaitAsync(TimeSpan.FromSeconds(10), CancellationToken.None).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            timedOut = true;
            KillTree(process);
            try { await process.WaitForExitAsync(CancellationToken.None).ConfigureAwait(false); } catch (InvalidOperationException) { }
            await Task.WhenAny(Task.WhenAll(stdoutTask, stderrTask), Task.Delay(2000)).ConfigureAwait(false);
        }
        catch
        {
            KillTree(process);
            throw;
        }
        watch.Stop();

        byte[] stdout = stdoutTask.IsCompletedSuccessfully ? stdoutTask.Result : [];
        byte[] stderr = stderrTask.IsCompletedSuccessfully ? stderrTask.Result : [];
        int exitCode = timedOut ? 124 : Math.Clamp(process.HasExited ? process.ExitCode : 1, 0, 255);
        return new CheckRunResult(exitCode, timedOut, Encoding.UTF8.GetString(stdout), Encoding.UTF8.GetString(stderr),
            OutputDigest(stdout, stderr), watch.ElapsedMilliseconds);
    }

    public static string OutputDigest(ReadOnlySpan<byte> stdout, ReadOnlySpan<byte> stderr)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData(stdout);
        hash.AppendData(stderr);
        return Convert.ToHexStringLower(hash.GetHashAndReset());
    }

    static void KillTree(Process process)
    {
        try { if (!process.HasExited) process.Kill(entireProcessTree: true); }
        catch (InvalidOperationException) { }
        catch (Win32Exception) { }
    }

    static async Task<byte[]> ReadAllAsync(Stream stream)
    {
        using var memory = new MemoryStream();
        await stream.CopyToAsync(memory).ConfigureAwait(false);
        return memory.ToArray();
    }
}
