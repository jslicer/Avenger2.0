// Ignore Spelling: CSP

using System;

using System.Security.Cryptography;

/// <summary>
/// SHA-1 hashing endpoint compatible with the sample's Write/CloseStream/Hash
/// usage. SHA-1 is retained for legacy interoperability only.
/// </summary>
public sealed class SHA1_CSP : CryptographicObject, IDisposable
{
    private readonly IncrementalHash _hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA1);

    private byte[] _result;

    private bool _closed;

    private bool _disposed;

    public byte[] Hash
    {
        get
        {
            if (!_closed)
            {
                throw new InvalidOperationException("The hash is available only after CloseStream().");
            }

            return (byte[])_result.Clone();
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

        _hash.AppendData(bin, start, len);
    }

    public override void CloseStream()
    {
        ThrowIfDisposed();
        if (_closed)
        {
            return;
        }

        _result = _hash.GetHashAndReset();
        _closed = true;
        _hash.Dispose();
    }

    public override void CloseStream(object obj)
    {
        CloseStream();
    }

    private void ThrowIfUnavailable()
    {
        ThrowIfDisposed();
        if (_closed)
        {
            throw new InvalidOperationException("The hash stream has already been closed.");
        }
    }

    private void ThrowIfDisposed()
    {
        if (_disposed)
        {
            throw new ObjectDisposedException(nameof(SHA1_CSP));
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _hash.Dispose();
        _disposed = true;
    }
}
