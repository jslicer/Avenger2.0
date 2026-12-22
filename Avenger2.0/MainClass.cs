using System.IO;
using System.Security.Cryptography;

#pragma warning disable RCS1102 // Make class static
public class MainClass
#pragma warning restore RCS1102 // Make class static
{
    static byte[] symKey;
    static byte[] symIV;

    private static bool GenerateKey(string password)
    {
        int len;
        char[] cp = password.ToCharArray();
        len = cp.GetLength(0);
        byte[] bt = new byte[len];

        for (int i = 0; i < len; i++)
        {
            bt[i] = (byte)cp[i];
        }
        symKey = new byte[8];
        symIV = new byte[8];
        SHA1_CSP sha = new SHA1_CSP();
        sha.Write(bt);
        sha.CloseStream();
        for (int i = 0; i < 8; i++)
        {
            symKey[i] = sha.Hash[i];
        }
        for (int i = 8; i < 16; i++)
        {
            symIV[i - 8] = sha.Hash[i];
        }

        return true;

    }

    private static void EncryptData(string infile, string outfile)
    {
        FileStream fin = new FileStream(infile, FileMode.Open, FileAccess.Read);
        FileStream fout = new FileStream(outfile, FileMode.OpenOrCreate, FileAccess.Write);
        fout.SetLength(0);

        byte[] bin = new byte[4096];
        long totlen = fin.Length;
        long rdlen = 8;
        int len;

        SymmetricAlgorithm des = new DES_CSP();

        StoreCryptoStream scs = new StoreCryptoStream(fout);
        SymmetricStreamEncryptor ssd = new SymmetricStreamEncryptor(des.CreateEncryptor(symKey, symIV));
        ssd.SetSink(scs);
        scs.SetSource(ssd);

        while (rdlen < totlen)
        {
            len = fin.Read(bin, 0, 4096);
            ssd.Write(bin, 0, len);
            rdlen = rdlen + len;
        }
        ssd.CloseStream();
        fin.Close();
        fout.Close();

    }

    private static void DecryptData(string infile, string outfile)
    {
        FileStream fin = new FileStream(infile, FileMode.Open, FileAccess.Read);
        FileStream fout = new FileStream(outfile, FileMode.OpenOrCreate, FileAccess.Write);
        fout.SetLength(0);

        byte[] bin = new byte[4096];
        long totlen = fin.Length;
        long rdlen = 8;
        int len;

        SymmetricAlgorithm des = new DES_CSP();

        StoreCryptoStream scs = new StoreCryptoStream(fout);
        SymmetricStreamDecryptor ssd = new SymmetricStreamDecryptor(des.CreateDecryptor(symKey, symIV));
        ssd.SetSink(scs);
        scs.SetSource(ssd);

        while (rdlen < totlen)
        {
            len = fin.Read(bin, 0, 4096);
            ssd.Write(bin, 0, len);
            rdlen = rdlen + len;
        }
        ssd.CloseStream();
        fin.Close();
        fout.Close();

    }

    public static void Main(string[] args)
    {
        GenerateKey(args[0]);
        EncryptData(args[1], args[2]);
        DecryptData(args[2], args[3]);
    }
}
