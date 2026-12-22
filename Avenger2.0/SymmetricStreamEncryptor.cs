// Ignore Spelling: Encryptor

using System;
using System.IO;
using System.Security.Cryptography;

public sealed class SymmetricStreamEncryptor : CryptographicObject, IDisposable
{
    private readonly ICryptoTransform transform;

    private readonly MemoryStream pending = new MemoryStream();

    private bool closed;

    private bool disposed;

    public SymmetricStreamEncryptor(ICryptoTransform transform)
    {
        this.transform = transform ?? throw new ArgumentNullException(nameof(transform));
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

        pending.Position = pending.Length;
        pending.Write(bin, start, len);
        ProcessAvailableBlocks();
    }

    private void ProcessAvailableBlocks()
    {
        int blockSize = transform.InputBlockSize;
        long completeBlocks = pending.Length / blockSize;

        // Retain the final complete block for final padding.
        long blocksToProcess = Math.Max(0, completeBlocks - 1);
        int bytesToProcess = checked((int)(blocksToProcess * blockSize));

        if (bytesToProcess == 0)
        {
            return;
        }

        byte[] input = pending.ToArray();
        byte[] output = new byte[bytesToProcess + transform.OutputBlockSize];
        int written = transform.TransformBlock(input, 0, bytesToProcess, output, 0);

        if (written > 0)
        {
            GetSink()?.Write(output, 0, written);
        }

        pending.SetLength(0);
        pending.Write(input, bytesToProcess, input.Length - bytesToProcess);
    }

    public override void CloseStream()
    {
        ThrowIfDisposed();
        if (closed)
        {
            return;
        }

        byte[] remaining = pending.ToArray();
        byte[] finalBytes = transform.TransformFinalBlock(remaining, 0, remaining.Length);

        if (finalBytes.Length > 0)
        {
            GetSink()?.Write(finalBytes, 0, finalBytes.Length);
        }

        pending.Dispose();
        transform.Dispose();
        closed = true;
    }

    public override void CloseStream(object obj)
    {
        CloseStream();
    }

    public void Dispose()
    {
        if (disposed)
        {
            return;
        }

        if (!closed)
        {
            pending.Dispose();
            transform.Dispose();
            closed = true;
        }

        disposed = true;
    }

    private void ThrowIfUnavailable()
    {
        ThrowIfDisposed();
        if (closed)
        {
            throw new InvalidOperationException("The encryptor stream has already been closed.");
        }
    }

    private void ThrowIfDisposed()
    {
        if (disposed)
        {
            throw new ObjectDisposedException(nameof(SymmetricStreamEncryptor));
        }
    }
}
