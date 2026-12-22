// Ignore Spelling: DES CSP Encryptor rgb Decryptor

using System;
using System.Security.Cryptography;

/// <summary>
/// DES provider adapter. This preserves the SymmetricAlgorithm inheritance
/// expected by the historical sample while using the platform DES provider.
/// DES is obsolete and should not be used for new security designs.
/// </summary>
public sealed class DES_CSP : SymmetricAlgorithm
{
    public DES_CSP()
    {
        BlockSizeValue = 64;
        FeedbackSizeValue = 8;
        KeySizeValue = 64;
        LegalBlockSizesValue = new[] { new KeySizes(64, 64, 0) };
        LegalKeySizesValue = new[] { new KeySizes(64, 64, 0) };
        ModeValue = CipherMode.CBC;
        PaddingValue = PaddingMode.PKCS7;
    }

    public override ICryptoTransform CreateEncryptor(byte[] rgbKey, byte[] rgbIV)
    {
        return CreateOwnedTransform(rgbKey, rgbIV, encrypting: true);
    }

    public override ICryptoTransform CreateDecryptor(byte[] rgbKey, byte[] rgbIV)
    {
        return CreateOwnedTransform(rgbKey, rgbIV, encrypting: false);
    }

    public override void GenerateIV()
    {
        IV = new byte[BlockSizeValue / 8];

        using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
        {
            rng.GetBytes(IV);
        }
    }

    public override void GenerateKey()
    {
        Key = new byte[KeySizeValue / 8];

        using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
        {
            rng.GetBytes(Key);
        }
    }

    private ICryptoTransform CreateOwnedTransform(byte[] key, byte[] iv, bool encrypting)
    {
        if (key == null)
        {
            throw new ArgumentNullException(nameof(key));
        }

        if (iv == null)
        {
            throw new ArgumentNullException(nameof(iv));
        }

        DES provider = DES.Create();

        try
        {
            provider.Mode = Mode;
            provider.Padding = Padding;
            provider.FeedbackSize = FeedbackSize;
            provider.Key = (byte[])key.Clone();
            provider.IV = (byte[])iv.Clone();

            ICryptoTransform transform = encrypting ? provider.CreateEncryptor() : provider.CreateDecryptor();

            return new OwnedTransform(provider, transform);
        }
        catch
        {
            provider.Dispose();
            throw;
        }
    }

    private sealed class OwnedTransform : ICryptoTransform
    {
        private readonly SymmetricAlgorithm _owner;

        private readonly ICryptoTransform _inner;

        private bool _disposed;

        public OwnedTransform(SymmetricAlgorithm owner, ICryptoTransform inner)
        {
            _owner = owner;
            _inner = inner;
        }

        public bool CanReuseTransform => _inner.CanReuseTransform;

        public bool CanTransformMultipleBlocks => _inner.CanTransformMultipleBlocks;

        public int InputBlockSize => _inner.InputBlockSize;

        public int OutputBlockSize => _inner.OutputBlockSize;

        public int TransformBlock(
            byte[] inputBuffer,
            int inputOffset,
            int inputCount,
            byte[] outputBuffer,
            int outputOffset)
        {
            ThrowIfDisposed();
            return _inner.TransformBlock(inputBuffer, inputOffset, inputCount, outputBuffer, outputOffset);
        }

        public byte[] TransformFinalBlock(byte[] inputBuffer, int inputOffset, int inputCount)
        {
            ThrowIfDisposed();
            return _inner.TransformFinalBlock(inputBuffer, inputOffset, inputCount);
        }

        public void Dispose()
        {
            if (_disposed)
            {
                return;
            }

            _inner.Dispose();
            _owner.Dispose();
            _disposed = true;
        }

        private void ThrowIfDisposed()
        {
            if (_disposed)
            {
                throw new ObjectDisposedException(nameof(OwnedTransform));
            }
        }
    }
}
