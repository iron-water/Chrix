// SPDX-License-Identifier: GPL-2.0-or-later
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text;

namespace Chrix.Tasks.Projection.WhpTests;

sealed class VmmOptions
{
    public required string Exe { get; init; }
    public required string Kernel { get; init; }
    public required string Initrd { get; init; }
    public string Cmdline { get; init; } = "console=ttyS0 quiet loglevel=0 nokaslr panic=1 rdinit=/init";
    public int MemoryMiB { get; init; } = 512;
    public int Cpus { get; init; } = 1;
    public int TimeoutMs { get; init; } = 120000;
    public int Debug { get; init; } = 1;
}

// Owns the chrix-whp.exe child process: raw stdout -> frame parser, queued
// frame writes to stdin (chunked because the VMM pushes stdin in 256-byte
// reads into a 4 KiB UART RX deque), stderr capture and exit status.
sealed class VmmProcess : IDisposable
{
    readonly Process _process;
    readonly BlockingCollection<WireFrame> _frames = new();
    readonly BlockingCollection<byte[]> _outgoing = new();
    readonly StringBuilder _stderr = new();
    readonly object _textLock = new();
    readonly StringBuilder _serialText = new();
    readonly Task _stdoutTask;
    readonly Task _stderrTask;
    readonly Task _writerTask;
    int _exited;
    int _disposed;
    int _writeErrors;

    public VmmProcess(VmmOptions options)
    {
        var psi = new ProcessStartInfo
        {
            FileName = options.Exe,
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        psi.ArgumentList.Add("--kernel");
        psi.ArgumentList.Add(options.Kernel);
        psi.ArgumentList.Add("--initrd");
        psi.ArgumentList.Add(options.Initrd);
        psi.ArgumentList.Add("--cmdline");
        psi.ArgumentList.Add(options.Cmdline);
        psi.ArgumentList.Add("--memory-mib");
        psi.ArgumentList.Add(options.MemoryMiB.ToString());
        psi.ArgumentList.Add("--cpus");
        psi.ArgumentList.Add(options.Cpus.ToString());
        psi.ArgumentList.Add("--timeout-ms");
        psi.ArgumentList.Add(options.TimeoutMs.ToString());
        psi.ArgumentList.Add("--debug");
        psi.ArgumentList.Add(options.Debug.ToString());

        _process = new Process { StartInfo = psi, EnableRaisingEvents = true };
        _process.Exited += (_, _) => Interlocked.Exchange(ref _exited, 1);
        _process.Start();

        _stdoutTask = Task.Run(ReadStdout);
        _stderrTask = Task.Run(ReadStderr);
        _writerTask = Task.Run(WriteStdin);
    }

    public TextAccumulator SerialText { get; } = new();

    readonly MemoryStream _rawCapture = new();
    readonly object _rawLock = new();

    public byte[] RawCapture
    {
        get { lock (_rawLock) return _rawCapture.ToArray(); }
    }

    public string StderrText
    {
        get { lock (_stderr) return _stderr.ToString(); }
    }

    public int WriteErrors => Volatile.Read(ref _writeErrors);

    public bool HasExited => _process.HasExited;

    public int? ExitCode
    {
        get
        {
            try
            {
                if (_process.HasExited) return _process.ExitCode;
            }
            catch (InvalidOperationException)
            {
            }
            return null;
        }
    }

    void ReadStdout()
    {
        var parser = new FrameParser((text, count) => SerialText.Append(text, count));
        byte[] buffer = new byte[8192];
        try
        {
            Stream stream = _process.StandardOutput.BaseStream;
            while (true)
            {
                int n = stream.Read(buffer, 0, buffer.Length);
                if (n <= 0) break;
                lock (_rawLock)
                {
                    if (_rawCapture.Length < 512 * 1024) _rawCapture.Write(buffer, 0, n);
                }
                parser.Append(buffer, 0, n);
                while (parser.TryRead(out WireFrame frame)) _frames.Add(frame);
            }
        }
        catch (Exception e)
        {
            SerialText.Append($"\n[stdout reader failed: {e.GetType().Name}: {e.Message}]\n");
        }
        finally
        {
            _frames.CompleteAdding();
        }
    }

    void ReadStderr()
    {
        try
        {
            Stream stream = _process.StandardError.BaseStream;
            byte[] buffer = new byte[4096];
            while (true)
            {
                int n = stream.Read(buffer, 0, buffer.Length);
                if (n <= 0) break;
                lock (_stderr) _stderr.Append(Encoding.UTF8.GetString(buffer, 0, n));
            }
        }
        catch (Exception)
        {
        }
    }

    void WriteStdin()
    {
        try
        {
            Stream stream = _process.StandardInput.BaseStream;
            foreach (byte[] bytes in _outgoing.GetConsumingEnumerable())
            {
                // The VMM stdin thread reads 256 bytes at a time and pushes
                // them into a 4096-byte UART RX deque; pace larger writes.
                const int chunk = 384;
                for (int offset = 0; offset < bytes.Length; offset += chunk)
                {
                    int count = Math.Min(chunk, bytes.Length - offset);
                    stream.Write(bytes, offset, count);
                    stream.Flush();
                    if (bytes.Length - offset > chunk) Thread.Sleep(2);
                }
            }
        }
        catch (Exception e)
        {
            Interlocked.Increment(ref _writeErrors);
            lock (_stderr) _stderr.Append($"\n[stdin writer failed: {e.GetType().Name}: {e.Message}]\n");
        }
    }

    public void SendFrame(byte type, ReadOnlySpan<byte> payload)
    {
        if (Volatile.Read(ref _disposed) != 0) return;
        _outgoing.Add(Frames.Encode(type, payload));
    }

    public void SendText(byte type, string text) => SendFrame(type, Encoding.UTF8.GetBytes(text));

    public bool TryTakeFrame(out WireFrame frame, int milliseconds)
        => _frames.TryTake(out frame, milliseconds);

    public bool TryTakeFrameImmediate(out WireFrame frame) => _frames.TryTake(out frame, 0);

    public bool FrameReaderCompleted => _frames.IsCompleted;

    public void Kill()
    {
        try
        {
            if (!_process.HasExited)
            {
                _process.Kill(entireProcessTree: true);
                _process.WaitForExit(5000);
            }
        }
        catch (Exception)
        {
        }
    }

    public bool WaitForExit(int milliseconds)
    {
        try
        {
            return _process.WaitForExit(milliseconds);
        }
        catch (Exception)
        {
            return true;
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        try
        {
            _outgoing.CompleteAdding();
        }
        catch (Exception)
        {
        }
        try
        {
            _writerTask.Wait(2000);
        }
        catch (Exception)
        {
        }
        try
        {
            if (!_process.HasExited) _process.Kill(entireProcessTree: true);
        }
        catch (Exception)
        {
        }
        try
        {
            _process.WaitForExit(3000);
        }
        catch (Exception)
        {
        }
        try
        {
            _stdoutTask.Wait(2000);
        }
        catch (Exception)
        {
        }
        try
        {
            _stderrTask.Wait(1000);
        }
        catch (Exception)
        {
        }
        _process.Dispose();
    }
}

// Thread-safe growing text buffer.
sealed class TextAccumulator
{
    readonly StringBuilder _builder = new();
    readonly object _gate = new();

    public void Append(byte[] bytes, int count)
    {
        string text = Encoding.UTF8.GetString(bytes, 0, count);
        lock (_gate) _builder.Append(text);
    }

    public void Append(string text)
    {
        lock (_gate) _builder.Append(text);
    }

    public string Snapshot()
    {
        lock (_gate) return _builder.ToString();
    }
}
