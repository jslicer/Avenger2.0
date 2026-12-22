public interface ICryptoStream
{
    void CloseStream();

    void CloseStream(object obj);

    void SetSink(ICryptoStream pstm);

    void SetSource(CryptographicObject co);

    ICryptoStream GetSink();

    void Write(byte[] bin);

    void Write(byte[] bin, int start, int len);
}