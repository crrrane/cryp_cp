using System;

namespace CryptographicAlgorithms.Symmetric;

public interface ISymmetricCipher
{
    string Name { get; }

    int BlockSize { get; }

    void SetKey(ReadOnlySpan<byte> key);

    void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output);

    void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output);
}
