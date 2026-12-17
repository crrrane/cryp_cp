using System;

namespace CryptographicAlgorithms.Symmetric;

public sealed class Rc5Cipher : ISymmetricCipher
{
    public const int MaxKeyLength = 255;

    private readonly int _wordBits;
    private readonly int _wordBytes;
    private readonly int _rounds;
    private readonly ulong _mask;
    private readonly ulong _magicP;
    private readonly ulong _magicQ;

    private ulong[]? _roundKeys;

    public Rc5Cipher(int wordBits = 32, int rounds = 12)
    {
        switch (wordBits)
        {
            case 16:
                _magicP = 0xB7E1;
                _magicQ = 0x9E37;
                break;
            case 32:
                _magicP = 0xB7E15163;
                _magicQ = 0x9E3779B9;
                break;
            case 64:
                _magicP = 0xB7E151628AED2A6B;
                _magicQ = 0x9E3779B97F4A7C15;
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(wordBits), "Word size must be 16, 32 or 64 bits.");
        }

        if (rounds is < 0 or > 255) throw new ArgumentOutOfRangeException(nameof(rounds), "Rounds must be in range 0..255.");

        _wordBits = wordBits;
        _wordBytes = wordBits / 8;
        _rounds = rounds;
        _mask = wordBits == 64 ? ulong.MaxValue : (1UL << wordBits) - 1;
    }

    public string Name => $"RC5-{_wordBits}/{_rounds}";

    public int BlockSize => 2 * _wordBytes;

    public void SetKey(ReadOnlySpan<byte> key)
    {
        // Cipher arithmetic intentionally wraps modulo the word size.
        unchecked
        {
            if (key.Length > MaxKeyLength) throw new ArgumentException($"Key must not exceed {MaxKeyLength} bytes.", nameof(key));

            var c = Math.Max(1, (key.Length + _wordBytes - 1) / _wordBytes);
            var l = new ulong[c];

            for (var i = key.Length - 1; i >= 0; i--)
            {
                l[i / _wordBytes] = (l[i / _wordBytes] << 8) + key[i];
            }

            var t = 2 * (_rounds + 1);
            var s = new ulong[t];
            s[0] = _magicP;

            for (var i = 1; i < t; i++)
            {
                s[i] = (s[i - 1] + _magicQ) & _mask;
            }

            ulong a = 0, b = 0;
            int x = 0, y = 0;

            for (var step = 0; step < 3 * Math.Max(t, c); step++)
            {
                a = s[x] = RotateLeft((s[x] + a + b) & _mask, 3);
                b = l[y] = RotateLeft((l[y] + a + b) & _mask, a + b);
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

            var a = (ReadWord(input) + s[0]) & _mask;
            var b = (ReadWord(input[_wordBytes..]) + s[1]) & _mask;

            for (var i = 1; i <= _rounds; i++)
            {
                a = (RotateLeft(a ^ b, b) + s[2 * i]) & _mask;
                b = (RotateLeft(b ^ a, a) + s[2 * i + 1]) & _mask;
            }

            WriteWord(a, output);
            WriteWord(b, output[_wordBytes..]);
        }
    }

    public void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        // Cipher arithmetic intentionally wraps modulo the word size.
        unchecked
        {
            var s = Prepare(input, output);

            var a = ReadWord(input);
            var b = ReadWord(input[_wordBytes..]);

            for (var i = _rounds; i >= 1; i--)
            {
                b = RotateRight((b - s[2 * i + 1]) & _mask, a) ^ a;
                a = RotateRight((a - s[2 * i]) & _mask, b) ^ b;
            }

            WriteWord((a - s[0]) & _mask, output);
            WriteWord((b - s[1]) & _mask, output[_wordBytes..]);
        }
    }

    private ulong[] Prepare(ReadOnlySpan<byte> input, Span<byte> output)
    {
        if (_roundKeys is null) throw new InvalidOperationException("Key is not set.");
        if (input.Length != BlockSize) throw new ArgumentException($"Input must be {BlockSize} bytes.", nameof(input));
        if (output.Length < BlockSize) throw new ArgumentException($"Output must be at least {BlockSize} bytes.", nameof(output));

        return _roundKeys;
    }

    private ulong RotateLeft(ulong value, ulong amount)
    {
        var shift = (int)(amount % (ulong)_wordBits);
        if (shift == 0) return value;

        return ((value << shift) | (value >> (_wordBits - shift))) & _mask;
    }

    private ulong RotateRight(ulong value, ulong amount)
    {
        var shift = (int)(amount % (ulong)_wordBits);
        if (shift == 0) return value;

        return ((value >> shift) | (value << (_wordBits - shift))) & _mask;
    }

    private ulong ReadWord(ReadOnlySpan<byte> source)
    {
        ulong value = 0;

        for (var i = _wordBytes - 1; i >= 0; i--)
        {
            value = (value << 8) | source[i];
        }

        return value;
    }

    private void WriteWord(ulong value, Span<byte> destination)
    {
        for (var i = 0; i < _wordBytes; i++)
        {
            destination[i] = unchecked((byte)(value >> (8 * i)));
        }
    }
}
