using System;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace CryptographicAlgorithms.Symmetric;

public sealed class CbcEncryptionService
{
    private const int BufferSize = 64 * 1024;
    private readonly ISymmetricCipher _cipher;

    public CbcEncryptionService(ISymmetricCipher cipher)
    {
        ArgumentNullException.ThrowIfNull(cipher);

        if (cipher.BlockSize is < 1 or > 255)
            throw new ArgumentException("PKCS#7 requires a block size between 1 and 255 bytes.", nameof(cipher));

        _cipher = cipher;
    }

    public byte[] Encrypt(ReadOnlySpan<byte> plaintext)
    {
        var blockSize = _cipher.BlockSize;
        var padding = blockSize - plaintext.Length % blockSize;
        var result = new byte[blockSize + plaintext.Length + padding];

        var iv = result.AsSpan(0, blockSize);
        RandomNumberGenerator.Fill(iv);

        var block = new byte[blockSize];

        for (var offset = 0; offset < plaintext.Length + padding; offset += blockSize)
        {
            for (var i = 0; i < blockSize; i++)
            {
                var position = offset + i;
                var value = position < plaintext.Length ? plaintext[position] : (byte)padding;

                block[i] = (byte)(value ^ result[offset + i]);
            }

            _cipher.EncryptBlock(block, result.AsSpan(blockSize + offset, blockSize));
        }

        return result;
    }

    public byte[] Decrypt(ReadOnlySpan<byte> ciphertext)
    {
        var blockSize = _cipher.BlockSize;

        if (ciphertext.Length < 2 * blockSize || ciphertext.Length % blockSize != 0)
        {
            throw new CryptographicException("Ciphertext has invalid length.");
        }

        var data = new byte[ciphertext.Length - blockSize];
        var block = new byte[blockSize];

        for (var offset = 0; offset < data.Length; offset += blockSize)
        {
            _cipher.DecryptBlock(ciphertext.Slice(blockSize + offset, blockSize), block);

            for (var i = 0; i < blockSize; i++)
            {
                data[offset + i] = (byte)(block[i] ^ ciphertext[offset + i]);
            }
        }

        var padding = GetPaddingLength(data.AsSpan(data.Length - blockSize));
        return data.AsSpan(0, data.Length - padding).ToArray();
    }

    // Format is unchanged: IV followed by CBC ciphertext with PKCS#7 padding.
    // Streams are owned by the caller and remain open.
    public async Task EncryptAsync(Stream input, Stream output, CancellationToken cancellationToken = default)
    {
        ValidateStreams(input, output);
        cancellationToken.ThrowIfCancellationRequested();

        var blockSize = _cipher.BlockSize;
        var chunkSize = BufferSize / blockSize * blockSize;
        var buffer = new byte[chunkSize + blockSize];
        var encrypted = new byte[buffer.Length];
        var previous = RandomNumberGenerator.GetBytes(blockSize);
        await output.WriteAsync(previous.AsMemory(), cancellationToken).ConfigureAwait(false);

        while (true)
        {
            var count = await input.ReadAtLeastAsync(buffer.AsMemory(0, chunkSize), chunkSize,
                throwOnEndOfStream: false, cancellationToken: cancellationToken).ConfigureAwait(false);
            var final = count < chunkSize;
            if (final)
            {
                var padding = blockSize - count % blockSize;
                buffer.AsSpan(count, padding).Fill((byte)padding);
                count += padding;
            }

            for (var offset = 0; offset < count; offset += blockSize)
            {
                cancellationToken.ThrowIfCancellationRequested();
                for (var i = 0; i < blockSize; i++)
                    buffer[offset + i] ^= previous[i];

                _cipher.EncryptBlock(buffer.AsSpan(offset, blockSize), encrypted.AsSpan(offset, blockSize));
                encrypted.AsSpan(offset, blockSize).CopyTo(previous);
            }

            await output.WriteAsync(encrypted.AsMemory(0, count), cancellationToken).ConfigureAwait(false);
            if (final) return;
        }
    }

    // A failed or cancelled operation may leave partial output. Use a temporary file
    // and publish it only after successful completion. CBC does not authenticate data.
    public async Task DecryptAsync(Stream input, Stream output, CancellationToken cancellationToken = default)
    {
        ValidateStreams(input, output);
        cancellationToken.ThrowIfCancellationRequested();

        var blockSize = _cipher.BlockSize;
        var chunkSize = BufferSize / blockSize * blockSize;
        var previous = new byte[blockSize];
        var ivCount = await input.ReadAtLeastAsync(previous.AsMemory(), blockSize,
            throwOnEndOfStream: false, cancellationToken: cancellationToken).ConfigureAwait(false);
        if (ivCount != blockSize) throw new CryptographicException("Ciphertext has invalid length.");

        var buffer = new byte[chunkSize];
        var decrypted = new byte[chunkSize];
        var pending = new byte[blockSize];
        var hasPending = false;

        while (true)
        {
            var count = await input.ReadAtLeastAsync(buffer.AsMemory(), chunkSize,
                throwOnEndOfStream: false, cancellationToken: cancellationToken).ConfigureAwait(false);
            if (count % blockSize != 0) throw new CryptographicException("Ciphertext has invalid length.");

            var written = 0;
            for (var offset = 0; offset < count; offset += blockSize)
            {
                cancellationToken.ThrowIfCancellationRequested();
                // Keep the most recent block until EOF, so padding is never written.
                if (hasPending)
                {
                    pending.AsSpan().CopyTo(decrypted.AsSpan(written, blockSize));
                    written += blockSize;
                }

                _cipher.DecryptBlock(buffer.AsSpan(offset, blockSize), pending);
                for (var i = 0; i < blockSize; i++) pending[i] ^= previous[i];
                buffer.AsSpan(offset, blockSize).CopyTo(previous);
                hasPending = true;
            }

            if (count < chunkSize)
            {
                if (!hasPending) throw new CryptographicException("Ciphertext has invalid length.");
                var padding = GetPaddingLength(pending);
                if (written != 0)
                    await output.WriteAsync(decrypted.AsMemory(0, written), cancellationToken).ConfigureAwait(false);
                await output.WriteAsync(pending.AsMemory(0, blockSize - padding), cancellationToken).ConfigureAwait(false);
                return;
            }

            if (written != 0)
                await output.WriteAsync(decrypted.AsMemory(0, written), cancellationToken).ConfigureAwait(false);
        }
    }

    private static int GetPaddingLength(ReadOnlySpan<byte> finalBlock)
    {
        var padding = finalBlock[^1];
        if (padding == 0 || padding > finalBlock.Length) throw new CryptographicException("Invalid padding.");

        for (var i = finalBlock.Length - padding; i < finalBlock.Length; i++)
        {
            if (finalBlock[i] != padding) throw new CryptographicException("Invalid padding.");
        }

        return padding;
    }

    private static void ValidateStreams(Stream input, Stream output)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(output);
        if (ReferenceEquals(input, output)) throw new ArgumentException("Input and output must be different streams.");
        if (!input.CanRead) throw new ArgumentException("Input stream must be readable.", nameof(input));
        if (!output.CanWrite) throw new ArgumentException("Output stream must be writable.", nameof(output));
    }
}

