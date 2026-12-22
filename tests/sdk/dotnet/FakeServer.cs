// SPDX-License-Identifier: GPL-2.0-or-later
using System.Diagnostics;
using System.Globalization;
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Text;

namespace Chrix.Sdk.Tests;

/// <summary>
/// Runs the zero-dependency Python fake server (tests/machine-v1/fake_server.py) on an isolated
/// pipe name. The fake reads api/machine-v1/openrpc.json at runtime and never touches product
/// code, real machines or user files.
/// </summary>
internal sealed class FakeServer : IAsyncDisposable
{
    private readonly Process _process;
    private readonly string _logPath;
    private readonly StringBuilder _stderr = new();
    private readonly object _stderrGate = new();

    private FakeServer(Process process, string pipe, string capabilities, string logPath)
    {
        _process = process;
        Pipe = pipe;
        Capabilities = capabilities;
        _logPath = logPath;
    }

    public string Pipe { get; }

    public string Capabilities { get; }

    public static async Task<FakeServer> StartAsync(string repoRoot, string capabilities, string? pipeOverride = null, int? streamTtlMs = null)
    {
        var pipe = pipeOverride ?? $"chrix-sdktest-{Environment.ProcessId}-{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(5))}";
        var logPath = Path.Combine(Path.GetTempPath(), $"{pipe}.log");
        try
        {
            File.Delete(logPath);
        }
        catch (IOException)
        {
        }

        var fakeDir = Path.Combine(repoRoot, "tests", "machine-v1");
        var psi = new ProcessStartInfo("python")
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WorkingDirectory = fakeDir,
        };
        psi.ArgumentList.Add("-B");
        psi.ArgumentList.Add("-u");
        psi.ArgumentList.Add(Path.Combine(fakeDir, "fake_server.py"));
        psi.ArgumentList.Add("--pipe");
        psi.ArgumentList.Add(pipe);
        psi.ArgumentList.Add("--openrpc");
        psi.ArgumentList.Add(Path.Combine(repoRoot, "api", "machine-v1", "openrpc.json"));
        psi.ArgumentList.Add("--capabilities");
        psi.ArgumentList.Add(capabilities);
        psi.ArgumentList.Add("--log");
        psi.ArgumentList.Add(logPath);
        if (streamTtlMs is int ttl)
        {
            psi.ArgumentList.Add("--stream-ttl-ms");
            psi.ArgumentList.Add(ttl.ToString(CultureInfo.InvariantCulture));
        }

        var process = Process.Start(psi) ?? throw new TestFailure("failed to start python fake_server.py");
        var server = new FakeServer(process, pipe, capabilities, logPath);
        process.ErrorDataReceived += (_, args) =>
        {
            if (args.Data is not null)
            {
                lock (server._stderrGate)
                {
                    server._stderr.AppendLine(args.Data);
                }
            }
        };
        process.OutputDataReceived += (_, _) => { };
        process.BeginErrorReadLine();
        process.BeginOutputReadLine();

        try
        {
            await server.WaitReadyAsync().ConfigureAwait(false);
            return server;
        }
        catch
        {
            await server.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private async Task WaitReadyAsync()
    {
        var deadline = DateTime.UtcNow.AddSeconds(20);
        while (DateTime.UtcNow < deadline)
        {
            if (_process.HasExited)
            {
                string stderr;
                lock (_stderrGate)
                {
                    stderr = _stderr.ToString();
                }

                throw new TestFailure($"fake_server exited early ({_process.ExitCode}): {stderr}");
            }

            try
            {
                using var probe = new NamedPipeClientStream(".", Pipe, PipeDirection.InOut, PipeOptions.Asynchronous);
                await probe.ConnectAsync(250).ConfigureAwait(false);
                return;
            }
            catch (TimeoutException)
            {
                await Task.Delay(50).ConfigureAwait(false);
            }
            catch (IOException)
            {
                await Task.Delay(50).ConfigureAwait(false);
            }
        }

        throw new TestFailure("fake_server did not start listening within 20s");
    }

    public bool Alive => !_process.HasExited;

    public string LogTail(int lines = 12)
    {
        try
        {
            var all = File.ReadAllLines(_logPath);
            return string.Join("\n", all.Skip(Math.Max(0, all.Length - lines)));
        }
        catch (IOException)
        {
            return "";
        }
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            if (!_process.HasExited)
            {
                _process.Kill(entireProcessTree: true);
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                await _process.WaitForExitAsync(cts.Token).ConfigureAwait(false);
            }
        }
        catch (Exception)
        {
        }

        try
        {
            if (File.Exists(_logPath))
            {
                foreach (var line in File.ReadLines(_logPath))
                {
                    if (line.Contains("VIOLATION", StringComparison.Ordinal))
                    {
                        Console.Error.WriteLine("FAKE SCHEMA VIOLATION LOG: " + line);
                    }
                }

                File.Delete(_logPath);
            }
        }
        catch (IOException)
        {
        }

        _process.Dispose();
    }
}
