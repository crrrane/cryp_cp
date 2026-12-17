using System;
using System.IO;
using CryptographicAlgorithms.Symmetric;
using Microsoft.Data.Sqlite;

namespace CourseProject.ConsoleClient;

public sealed record FileKey(FileCipherAlgorithm Algorithm, byte[] Key);

public sealed class FileKeyStore
{
    private readonly string _server;
    private readonly string _directory;

    public FileKeyStore(Uri server, string directory)
    {
        _server = server.AbsoluteUri.TrimEnd('/') + "/";
        _directory = directory;
    }

    public FileKey? Find(string login, string path)
    {
        using var connection = OpenConnection();
        using var command = CreateCommand(connection, login, path);
        command.CommandText = """
            SELECT Algorithm, KeyHex FROM FileKeys
            WHERE Server = $server AND Login = $login AND Path = $path
            """;

        using var reader = command.ExecuteReader();
        if (!reader.Read()) return null;

        var algorithm = reader.GetString(0) switch
        {
            "RC5" => FileCipherAlgorithm.Rc5,
            "RC6" => FileCipherAlgorithm.Rc6,
            _ => throw new InvalidDataException("Unknown file cipher.")
        };

        var key = Convert.FromHexString(reader.GetString(1));
        if (key.Length != FileEncryptionFactory.KeySize) throw new InvalidDataException("Invalid key size.");
        return new FileKey(algorithm, key);
    }

    public void Save(string login, string path, FileKey fileKey)
    {
        if (fileKey.Key.Length != FileEncryptionFactory.KeySize)
            throw new ArgumentException("Invalid key size.", nameof(fileKey));

        using var connection = OpenConnection();
        using var command = CreateCommand(connection, login, path);
        command.CommandText = """
            INSERT INTO FileKeys (Server, Login, Path, Algorithm, KeyHex)
            VALUES ($server, $login, $path, $algorithm, $key)
            ON CONFLICT (Server, Login, Path) DO UPDATE SET
                Algorithm = excluded.Algorithm, KeyHex = excluded.KeyHex
            """;
        command.Parameters.AddWithValue("$algorithm", fileKey.Algorithm.ToString().ToUpperInvariant());
        command.Parameters.AddWithValue("$key", Convert.ToHexString(fileKey.Key));
        command.ExecuteNonQuery();
    }

    public void Delete(string login, string path)
    {
        using var connection = OpenConnection();
        using var command = CreateCommand(connection, login, path);
        command.CommandText = """
            DELETE FROM FileKeys
            WHERE Server = $server AND Login = $login AND Path = $path
            """;
        command.ExecuteNonQuery();
    }

    private SqliteConnection OpenConnection()
    {
        if (OperatingSystem.IsWindows())
            Directory.CreateDirectory(_directory);
        else
            Directory.CreateDirectory(_directory, UnixFileMode.UserRead | UnixFileMode.UserWrite |
                UnixFileMode.UserExecute);

        var options = new SqliteConnectionStringBuilder
        {
            DataSource = Path.Combine(_directory, "keys.db"),
            Pooling = false,
            DefaultTimeout = 2
        };

        var connection = new SqliteConnection(options.ToString());
        try
        {
            connection.Open();
            using var command = connection.CreateCommand();
            command.CommandText = """
                CREATE TABLE IF NOT EXISTS FileKeys (
                    Server TEXT NOT NULL,
                    Login TEXT NOT NULL,
                    Path TEXT NOT NULL,
                    Algorithm TEXT NOT NULL CHECK (Algorithm IN ('RC5', 'RC6')),
                    KeyHex TEXT NOT NULL CHECK (length(KeyHex) = 32),
                    PRIMARY KEY (Server, Login, Path)
                ) STRICT
                """;
            command.ExecuteNonQuery();
            return connection;
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }

    private SqliteCommand CreateCommand(SqliteConnection connection, string login, string path)
    {
        var command = connection.CreateCommand();
        command.Parameters.AddWithValue("$server", _server);
        command.Parameters.AddWithValue("$login", login.Trim().Normalize().ToUpperInvariant());
        command.Parameters.AddWithValue("$path", path);
        return command;
    }
}
