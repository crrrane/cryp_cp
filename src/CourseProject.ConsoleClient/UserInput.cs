using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using CryptographicAlgorithms.Symmetric;

namespace CourseProject.ConsoleClient;

internal sealed class UserInput
{
    private readonly TextReader _reader;
    private readonly TextWriter _writer;

    public UserInput(TextReader reader, TextWriter writer)
    {
        _reader = reader;
        _writer = writer;
    }

    public string Read(string prompt, string? defaultValue = null, bool secret = false)
    {
        _writer.Write(prompt);
        var value = secret && ReferenceEquals(_reader, Console.In) && !Console.IsInputRedirected
            ? ReadSecret()
            : _reader.ReadLine();

        if (value == null) throw new EndOfStreamException();
        if (!secret) value = value.Trim();
        if (value == "/назад") throw new OperationCanceledException();
        if (value.Length == 0 && defaultValue != null) return defaultValue;
        if (string.IsNullOrWhiteSpace(value)) throw new OperationCanceledException();
        return value;
    }

    public FileCipherAlgorithm ReadAlgorithm()
    {
        while (true)
        {
            switch (Read("Алгоритм   1 — RC5   2 — RC6   > ").ToUpperInvariant())
            {
                case "1" or "RC5": return FileCipherAlgorithm.Rc5;
                case "2" or "RC6": return FileCipherAlgorithm.Rc6;
                default: _writer.WriteLine("Введите 1 или 2."); break;
            }
        }
    }

    public byte[] ReadKey(bool allowGeneration)
    {
        _writer.WriteLine("Ключ состоит из 32 шестнадцатеричных символов (0–9, A–F).");
        if (allowGeneration) _writer.WriteLine("Для создания нового ключа введите +.");

        while (true)
        {
            var value = Read("Ключ > ", secret: true);
            if (allowGeneration && value == "+")
            {
                value = Convert.ToHexString(RandomNumberGenerator.GetBytes(FileEncryptionFactory.KeySize));
                _writer.WriteLine($"Ваш ключ   {value}");
                _writer.WriteLine("Для скачивания на другом компьютере понадобятся этот ключ и название алгоритма.");
            }

            if (value.Length == FileEncryptionFactory.KeySize * 2 && value.All(char.IsAsciiHexDigit))
                return Convert.FromHexString(value);

            _writer.WriteLine("Некорректный ключ. Введите ровно 32 символа из диапазона 0–9, A–F.");
        }
    }

    private string ReadSecret()
    {
        var value = new StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter)
            {
                _writer.WriteLine();
                return value.ToString();
            }

            if (key.Key == ConsoleKey.Escape)
            {
                _writer.WriteLine();
                throw new OperationCanceledException();
            }

            if (key.Key == ConsoleKey.Backspace && value.Length != 0)
            {
                value.Length--;
                _writer.Write("\b \b");
            }
            else if (!char.IsControl(key.KeyChar))
            {
                value.Append(key.KeyChar);
                _writer.Write('*');
            }
        }
    }
}
