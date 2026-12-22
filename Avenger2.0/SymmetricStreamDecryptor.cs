// Ignore Spelling: Decryptor

using System;
using System.IO;
using System.Security.Cryptography;

/// <summary>
/// Incremental decryptor that accepts arbitrary-sized writes and forwards
/// decrypted bytes to its configured ICryptoStream sink.
/// </summary>
public sealed class SymmetricStreamDecryptor : CryptographicObject, IDisposable
{
    private readonly ICryptoTransform _transform;

    private readonly MemoryStream _pending = new MemoryStream();

    private bool _closed;

    private bool _disposed;

    public SymmetricStreamDecryptor(ICryptoTransform transform)
    {
        _transform = transform ?? throw new ArgumentNullException(nameof(transform));

        if (transform.InputBlockSize <= 0)
        {
            throw new ArgumentException("The transform has an invalid input block size.", nameof(transform));
        }
    }

    public override void Write(byte[] bin, int start, int len)
    {
        ThrowIfUnavailable();
        if (bin == null)
        {
            throw new ArgumentNullException(nameof(bin));
        }

        if (start < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(start));
        }

        if (len < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(len));
        }

        if (start > bin.Length - len)
        {
            throw new ArgumentException("The offset and length exceed the input buffer.");
        }

        if (len == 0)
        {
            return;
        }

        _pending.Position = _pending.Length;
        _pending.Write(bin, start, len);
        ProcessAvailableBlocks();
    }

    private void ProcessAvailableBlocks()
    {
        int blockSize = _transform.InputBlockSize;
        long completeBlocks = _pending.Length / blockSize;

        // Keep one complete block (plus any partial bytes) for TransformFinalBlock,
        // so padding is handled by the transform rather than TransformBlock.
        long blocksToProcess = Math.Max(0, completeBlocks - 1);
        int bytesToProcess = checked((int)(blocksToProcess * blockSize));

        if (bytesToProcess == 0)
        {
            return;
        }

        byte[] input = _pending.ToArray();
        byte[] output = new byte[bytesToProcess + _transform.OutputBlockSize];

        int written = _transform.TransformBlock(input, 0, bytesToProcess, output, 0);

        if (written > 0)
        {
            GetSink()?.Write(output, 0, written);
        }

        _pending.SetLength(0);
        _pending.Write(input, bytesToProcess, input.Length - bytesToProcess);
    }

    public override void CloseStream()
    {
        ThrowIfDisposed();
        if (_closed)
        {
            return;
        }

        byte[] remaining = _pending.ToArray();
        byte[] finalBytes = _transform.TransformFinalBlock(remaining, 0, remaining.Length);

        if (finalBytes.Length > 0)
        {
            GetSink()?.Write(finalBytes, 0, finalBytes.Length);
        }

        _pending.Dispose();
        _transform.Dispose();
        _closed = true;
    }

    public override void CloseStream(object obj)
    {
        CloseStream();
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        if (!_closed)
        {
            _pending.Dispose();
            _transform.Dispose();
            _closed = true;
        }

        _disposed = true;
    }

    private void ThrowIfUnavailable()
    {
        ThrowIfDisposed();
        if (_closed)
        {
            throw new InvalidOperationException("The decryptor stream has already been closed.");
        }
    }

    private void ThrowIfDisposed()
    {
        if (_disposed)
        {
            throw new ObjectDisposedException(nameof(SymmetricStreamDecryptor));
        }
    }
}
