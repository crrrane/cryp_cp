using System;
using System.Buffers.Binary;
using System.Numerics;

namespace CryptographicAlgorithms.Symmetric;

public sealed class Rc6Cipher : ISymmetricCipher
{
    public const int MaxKeyLength = 255;

    private const int WordBytes = 4;
    private const int LogWordBits = 5;
    private const uint MagicP = 0xB7E15163;
    private const uint MagicQ = 0x9E3779B9;

    private readonly int _rounds;

    private uint[]? _roundKeys;

    public Rc6Cipher(int rounds = 20)
    {
        if (rounds is < 0 or > 255) throw new ArgumentOutOfRangeException(nameof(rounds), "Rounds must be in range 0..255.");

        _rounds = rounds;
    }

    public string Name => $"RC6-32/{_rounds}";

    public int BlockSize => 4 * WordBytes;

    public void SetKey(ReadOnlySpan<byte> key)
    {
        // Cipher arithmetic intentionally wraps modulo the word size.
        unchecked
        {
            if (key.Length > MaxKeyLength) throw new ArgumentException($"Key must not exceed {MaxKeyLength} bytes.", nameof(key));

            var c = Math.Max(1, (key.Length + WordBytes - 1) / WordBytes);
            var l = new uint[c];

            for (var i = key.Length - 1; i >= 0; i--)
            {
                l[i / WordBytes] = (l[i / WordBytes] << 8) + key[i];
            }

            var t = 2 * _rounds + 4;
            var s = new uint[t];
            s[0] = MagicP;

            for (var i = 1; i < t; i++)
            {
                s[i] = s[i - 1] + MagicQ;
            }

            uint a = 0, b = 0;
            int x = 0, y = 0;

            for (var step = 0; step < 3 * Math.Max(t, c); step++)
            {
                a = s[x] = BitOperations.RotateLeft(s[x] + a + b, 3);
                b = l[y] = BitOperations.RotateLeft(l[y] + a + b, (int)((a + b) & 31));
                x = (x + 1) % t;
                y = (y + 1) % c;
            }

            _roundKeys = s;
        }
    }

    public void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        // Cipher arithmetic intentionally wraps modulo the word size.
        unchecked
        {
            var s = Prepare(input, output);

            var a = BinaryPrimitives.ReadUInt32LittleEndian(input);
            var b = BinaryPrimitives.ReadUInt32LittleEndian(input[4..]) + s[0];
            var c = BinaryPrimitives.ReadUInt32LittleEndian(input[8..]);
            var d = BinaryPrimitives.ReadUInt32LittleEndian(input[12..]) + s[1];

            for (var i = 1; i <= _rounds; i++)
            {
                var t = BitOperations.RotateLeft(b * (2 * b + 1), LogWordBits);
                var u = BitOperations.RotateLeft(d * (2 * d + 1), LogWordBits);

                a = BitOperations.RotateLeft(a ^ t, (int)(u & 31)) + s[2 * i];
                c = BitOperations.RotateLeft(c ^ u, (int)(t & 31)) + s[2 * i + 1];

                (a, b, c, d) = (b, c, d, a);
            }

            a += s[2 * _rounds + 2];
            c += s[2 * _rounds + 3];

            BinaryPrimitives.WriteUInt32LittleEndian(output, a);
            BinaryPrimitives.WriteUInt32LittleEndian(output[4..], b);
            BinaryPrimitives.WriteUInt32LittleEndian(output[8..], c);
            BinaryPrimitives.WriteUInt32LittleEndian(output[12..], d);
        }
    }

    public void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        // Cipher arithmetic intentionally wraps modulo the word size.
        unchecked
        {
            var s = Prepare(input, output);

            var a = BinaryPrimitives.ReadUInt32LittleEndian(input);
            var b = BinaryPrimitives.ReadUInt32LittleEndian(input[4..]);
            var c = BinaryPrimitives.ReadUInt32LittleEndian(input[8..]) - s[2 * _rounds + 3];
            var d = BinaryPrimitives.ReadUInt32LittleEndian(input[12..]);

            a -= s[2 * _rounds + 2];

            for (var i = _rounds; i >= 1; i--)
            {
                (a, b, c, d) = (d, a, b, c);

                var u = BitOperations.RotateLeft(d * (2 * d + 1), LogWordBits);
                var t = BitOperations.RotateLeft(b * (2 * b + 1), LogWordBits);

                c = BitOperations.RotateRight(c - s[2 * i + 1], (int)(t & 31)) ^ u;
                a = BitOperations.RotateRight(a - s[2 * i], (int)(u & 31)) ^ t;
            }

            d -= s[1];
            b -= s[0];

            BinaryPrimitives.WriteUInt32LittleEndian(output, a);
            BinaryPrimitives.WriteUInt32LittleEndian(output[4..], b);
            BinaryPrimitives.WriteUInt32LittleEndian(output[8..], c);
            BinaryPrimitives.WriteUInt32LittleEndian(output[12..], d);
        }
    }

    private uint[] Prepare(ReadOnlySpan<byte> input, Span<byte> output)
    {
        if (_roundKeys is null) throw new InvalidOperationException("Key is not set.");
        if (input.Length != BlockSize) throw new ArgumentException($"Input must be {BlockSize} bytes.", nameof(input));
        if (output.Length < BlockSize) throw new ArgumentException($"Output must be at least {BlockSize} bytes.", nameof(output));

        return _roundKeys;
    }
}
