using System;

namespace CryptographicAlgorithms.Symmetric;

public enum FileCipherAlgorithm
{
    Rc5,
    Rc6
}

// Application-level policy. The low-level ciphers retain their full parameter ranges.
public static class FileEncryptionFactory
{
    public const int KeySize = 16;

    public static CbcEncryptionService Create(FileCipherAlgorithm algorithm, ReadOnlySpan<byte> key)
    {
        if (key.Length != KeySize)
            throw new ArgumentException($"File encryption requires a {KeySize}-byte key.", nameof(key));

        ISymmetricCipher cipher = algorithm switch
        {
            FileCipherAlgorithm.Rc5 => new Rc5Cipher(64, 16),
            FileCipherAlgorithm.Rc6 => new Rc6Cipher(20),
            _ => throw new ArgumentOutOfRangeException(nameof(algorithm))
        };

        cipher.SetKey(key);
        return new CbcEncryptionService(cipher);
    }
}
