// SPDX-License-Identifier: GPL-2.0-or-later
using System.IO.Pipes;

namespace Chrix.Sdk;

/// <summary>
/// A single-use raw data pipe returned by <see cref="MachineClient.OpenStreamAsync"/>. Upload
/// streams are write-only (the client writes raw bytes; disposing the stream closes the write
/// end and the server sees EOF). Download streams are read-only (reads return 0 at server EOF).
/// The stream carries raw bytes: no length prefix, no JSON, no Base64, no text conversion.
/// </summary>
internal sealed class MachineDataStream : Stream
{
    private readonly NamedPipeClientStream _pipe;
    private readonly bool _canRead;
    private int _disposed;

    public MachineDataStream(NamedPipeClientStream pipe, bool canRead)
    {
        _pipe = pipe;
        _canRead = canRead;
    }

    public override bool CanRead => Volatile.Read(ref _disposed) == 0 && _canRead;

    public override bool CanWrite => Volatile.Read(ref _disposed) == 0 && !_canRead;

    public override bool CanSeek => false;

    public override long Length => throw new NotSupportedException("raw data streams have no length");

    public override long Position
    {
        get => throw new NotSupportedException("raw data streams are not seekable");
        set => throw new NotSupportedException("raw data streams are not seekable");
    }

    public override void Flush()
    {
        // Pipe writes are unbuffered; FlushFileBuffers on the client would block until the
        // server drains the pipe, so Flush is a no-op here.
    }

    public override Task FlushAsync(CancellationToken cancellationToken)
        => cancellationToken.IsCancellationRequested ? Task.FromCanceled(cancellationToken) : Task.CompletedTask;

    public override int Read(byte[] buffer, int offset, int count)
    {
        EnsureReadable();
        return _pipe.Read(buffer, offset, count);
    }

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        EnsureReadable();
        return _pipe.ReadAsync(buffer, cancellationToken);
    }

    public override void Write(byte[] buffer, int offset, int count)
    {
        EnsureWritable();
        _pipe.Write(buffer, offset, count);
    }

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        EnsureWritable();
        return _pipe.WriteAsync(buffer, cancellationToken);
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException("raw data streams are not seekable");

    public override void SetLength(long value) => throw new NotSupportedException("raw data streams are not seekable");

    protected override void Dispose(bool disposing)
    {
        if (disposing && Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _pipe.Dispose();
        }

        base.Dispose(disposing);
    }

    public override ValueTask DisposeAsync()
    {
        Dispose(true);
        return default;
    }

    private void EnsureReadable()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (!_canRead)
        {
            throw new NotSupportedException("This stream is upload-only (the client writes); it cannot be read.");
        }
    }

    private void EnsureWritable()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (_canRead)
        {
            throw new NotSupportedException("This stream is download-only (the server writes); it cannot be written.");
        }
    }
}
