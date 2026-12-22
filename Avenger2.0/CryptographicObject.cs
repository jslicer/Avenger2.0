// Ignore Spelling: pstm

using System;

/// <summary>
/// Base class for objects participating in the original push-style
/// cryptographic stream pipeline.
/// </summary>
public abstract class CryptographicObject : ICryptoStream
{
    private ICryptoStream _sink;

    private CryptographicObject _source;

    public virtual void SetSink(ICryptoStream pstm)
    {
        _sink = pstm;
    }

    public virtual void SetSource(CryptographicObject co)
    {
        _source = co;
    }

    public virtual ICryptoStream GetSink()
    {
        return _sink;
    }

    protected CryptographicObject GetSource()
    {
        return _source;
    }

    public virtual void CloseStream()
    {
    }

    public virtual void CloseStream(object obj)
    {
        CloseStream();
    }

    public virtual void Write(byte[] bin)
    {
        if (bin == null)
        {
            throw new ArgumentNullException(nameof(bin));
        }

        Write(bin, 0, bin.Length);
    }

    public abstract void Write(byte[] bin, int start, int len);
}
