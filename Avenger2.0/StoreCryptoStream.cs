// Ignore Spelling: Crypto fout pstm

using System;
using System.IO;
using System.Security;
using System.Security.Cryptography;

public class StoreCryptoStream : ICryptoStream
{
    static byte[] tag1 = { (byte)'[', (byte)'S', (byte)'a', (byte)'u', (byte)'d', (byte)'e', (byte)'s', (byte)']' };
    static byte[] tag2 = { (byte)'[', (byte)'S', (byte)'a', (byte)'u', (byte)'r', (byte)'c', (byte)'2', (byte)']' };

    FileStream fs;

    public StoreCryptoStream(FileStream fout)
    {
        fs = fout;
    }

    public virtual void CloseStream() { fs.Close(); }
    public virtual void CloseStream(Object obj) { fs.Close(); }
    public virtual void SetSink(ICryptoStream pstm) { }
    public virtual void SetSource(CryptographicObject co) { }
    public virtual ICryptoStream GetSink() { return null; }

    public virtual void Write(byte[] bin)
    {
        int len = bin.GetLength(0);
        Write(bin, 0, len);
    }

    public virtual void Write(byte[] bin, int start, int len)
    {
        fs.Write(bin, start, len);
    }

}
